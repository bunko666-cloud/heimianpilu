use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, SerDes};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::error::{HmpError, Result};
use crate::ratchet::{PrekeyPublicBundle, PrekeySecretBundle};
use crate::wire::{
    ct_eq_str, decode_b64url, decode_b64url_24, decode_b64url_32, encode_b64url, FORMAT_VERSION,
    MAX_SKIPPED_KEYS,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupState {
    pub format: String,
    pub kind: String,
    pub group_id: String,
    pub sender_id: String,
    pub epoch: i32,
    pub key_id: String,
    pub chain_key: String,
    pub iteration: u64,
    pub skipped_keys: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupFrame {
    pub format: String,
    pub kind: String,
    pub group_id: String,
    pub sender_id: String,
    pub epoch: i32,
    pub key_id: String,
    pub iteration: u64,
    pub nonce: String,
    pub ciphertext: String,
    pub frame_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupEncryptOutput {
    pub state: GroupState,
    pub frame: GroupFrame,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupDecryptOutput {
    pub state: GroupState,
    pub plaintext: String,
    pub epoch: i32,
    pub iteration: u64,
    pub was_out_of_order: bool,
}

/// PQ Hybrid distribution envelope sealing a GroupState to a specific active group member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupDistributionEnvelope {
    pub format: String,
    pub kind: String,
    pub group_id: String,
    pub epoch: i32,
    pub recipient_id: String,
    pub recipient_kid: String,
    pub eph_x25519_pk: String,
    pub mlkem768_ct: String,
    pub nonce: String,
    pub ciphertext: String,
}

fn derive_key_id(group_id: &str, sender_id: &str, epoch: i32, chain_key: &[u8; 32]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"hmp-v1-group-kid|");
    h.update(group_id.as_bytes());
    h.update(b"|");
    h.update(sender_id.as_bytes());
    h.update(&epoch.to_be_bytes());
    h.update(chain_key);
    let hex_str = h.finalize().to_hex().to_string();
    format!("gk-{}-{}", epoch, &hex_str[..16])
}

fn group_kdf_step(
    chain_key: &[u8; 32],
    group_id: &str,
    epoch: i32,
    iteration: u64,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let next_ctx = format!("hmp-v1-grp-next|{group_id}|{epoch}|{iteration}");
    let msg_ctx = format!("hmp-v1-grp-msg|{group_id}|{epoch}|{iteration}");
    let next_ck = Zeroizing::new(*blake3::keyed_hash(chain_key, next_ctx.as_bytes()).as_bytes());
    let mk = Zeroizing::new(*blake3::keyed_hash(chain_key, msg_ctx.as_bytes()).as_bytes());
    (next_ck, mk)
}

fn compose_group_aad(
    group_id: &str,
    sender_id: &str,
    epoch: i32,
    key_id: &str,
    iteration: u64,
    user_aad: &str,
) -> Vec<u8> {
    format!("hmp-v1|group|{group_id}|{sender_id}|{epoch}|{key_id}|{iteration}|{user_aad}")
        .into_bytes()
}

fn compute_group_frame_digest(
    group_id: &str,
    sender_id: &str,
    epoch: i32,
    key_id: &str,
    iteration: u64,
    nonce: &str,
    ciphertext: &str,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"hmp-v1-group-frame|");
    h.update(group_id.as_bytes());
    h.update(b"|");
    h.update(sender_id.as_bytes());
    h.update(&epoch.to_be_bytes());
    h.update(key_id.as_bytes());
    h.update(&iteration.to_be_bytes());
    h.update(nonce.as_bytes());
    h.update(b"|");
    h.update(ciphertext.as_bytes());
    h.finalize().to_hex().to_string()
}

pub fn group_init(group_id: &str, sender_id: &str, epoch: i32) -> Result<GroupState> {
    if group_id.is_empty() || group_id.len() > 128 {
        return Err(HmpError::InvalidParameter("group_id length must be 1..=128".into()));
    }
    if sender_id.is_empty() || sender_id.len() > 128 {
        return Err(HmpError::InvalidParameter("sender_id length must be 1..=128".into()));
    }
    if epoch < 1 {
        return Err(HmpError::InvalidParameter("epoch must be >= 1".into()));
    }

    let mut ck = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(ck.as_mut());
    let key_id = derive_key_id(group_id, sender_id, epoch, &ck);

    Ok(GroupState {
        format: FORMAT_VERSION.to_string(),
        kind: "group-state".to_string(),
        group_id: group_id.to_string(),
        sender_id: sender_id.to_string(),
        epoch,
        key_id,
        chain_key: encode_b64url(ck.as_ref()),
        iteration: 0,
        skipped_keys: BTreeMap::new(),
    })
}

pub fn group_rotate(state: &GroupState, new_epoch: i32) -> Result<GroupState> {
    if state.format != FORMAT_VERSION || state.kind != "group-state" {
        return Err(HmpError::InvalidFormat("invalid group state".into()));
    }
    if new_epoch <= state.epoch {
        return Err(HmpError::InvalidParameter(format!(
            "new_epoch ({new_epoch}) must be strictly greater than current epoch ({})",
            state.epoch
        )));
    }
    group_init(&state.group_id, &state.sender_id, new_epoch)
}

pub fn group_encrypt(
    state: &GroupState,
    plaintext: &str,
    aad: &str,
) -> Result<GroupEncryptOutput> {
    if state.format != FORMAT_VERSION || state.kind != "group-state" {
        return Err(HmpError::InvalidFormat("invalid group state".into()));
    }
    let ck = Zeroizing::new(decode_b64url_32(&state.chain_key, "chain_key")?);
    let cur_iter = state.iteration;
    let (next_ck, mk) = group_kdf_step(&ck, &state.group_id, state.epoch, cur_iter);

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce_b64 = encode_b64url(&nonce_bytes);

    let bound_aad = compose_group_aad(
        &state.group_id,
        &state.sender_id,
        state.epoch,
        &state.key_id,
        cur_iter,
        aad,
    );
    let cipher = XChaCha20Poly1305::new(mk.as_ref().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &bound_aad,
            },
        )
        .map_err(|_| HmpError::Crypto("group AEAD encrypt failed".into()))?;
    let ct_b64 = encode_b64url(&ct);

    let frame_digest = compute_group_frame_digest(
        &state.group_id,
        &state.sender_id,
        state.epoch,
        &state.key_id,
        cur_iter,
        &nonce_b64,
        &ct_b64,
    );

    let mut next_state = state.clone();
    next_state.chain_key = encode_b64url(next_ck.as_ref());
    next_state.iteration = cur_iter + 1;

    let frame = GroupFrame {
        format: FORMAT_VERSION.to_string(),
        kind: "group-frame".to_string(),
        group_id: state.group_id.clone(),
        sender_id: state.sender_id.clone(),
        epoch: state.epoch,
        key_id: state.key_id.clone(),
        iteration: cur_iter,
        nonce: nonce_b64,
        ciphertext: ct_b64,
        frame_digest,
    };

    Ok(GroupEncryptOutput {
        state: next_state,
        frame,
    })
}

pub fn group_decrypt(
    state: &GroupState,
    frame: &GroupFrame,
    aad: &str,
) -> Result<GroupDecryptOutput> {
    if state.format != FORMAT_VERSION || state.kind != "group-state" {
        return Err(HmpError::InvalidFormat("invalid group state".into()));
    }
    if frame.format != FORMAT_VERSION || frame.kind != "group-frame" {
        return Err(HmpError::InvalidFormat("invalid group frame".into()));
    }
    if state.group_id != frame.group_id || state.sender_id != frame.sender_id {
        return Err(HmpError::TamperedPayload(
            "group_id or sender_id mismatch".into(),
        ));
    }
    if state.epoch != frame.epoch || !ct_eq_str(&state.key_id, &frame.key_id) {
        return Err(HmpError::EpochMismatch(format!(
            "state epoch {} (key_id={}) cannot decrypt frame epoch {} (key_id={})",
            state.epoch, state.key_id, frame.epoch, frame.key_id
        )));
    }

    let expected_digest = compute_group_frame_digest(
        &frame.group_id,
        &frame.sender_id,
        frame.epoch,
        &frame.key_id,
        frame.iteration,
        &frame.nonce,
        &frame.ciphertext,
    );
    if !ct_eq_str(&expected_digest, &frame.frame_digest) {
        return Err(HmpError::TamperedPayload("group frame_digest mismatch".into()));
    }

    let nonce_bytes = decode_b64url_24(&frame.nonce, "nonce")?;
    let ct_bytes = decode_b64url(&frame.ciphertext)?;
    let bound_aad = compose_group_aad(
        &frame.group_id,
        &frame.sender_id,
        frame.epoch,
        &frame.key_id,
        frame.iteration,
        aad,
    );

    let mut next = state.clone();
    let skip_key = frame.iteration.to_string();

    if let Some(mk_b64) = next.skipped_keys.remove(&skip_key) {
        let mk = Zeroizing::new(decode_b64url_32(&mk_b64, "group_skipped_mk")?);
        let cipher = XChaCha20Poly1305::new(mk.as_ref().into());
        let pt_bytes = cipher
            .decrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct_bytes,
                    aad: &bound_aad,
                },
            )
            .map_err(|_| HmpError::TamperedPayload("group AEAD auth failed".into()))?;
        let plaintext = String::from_utf8(pt_bytes)
            .map_err(|e| HmpError::InvalidFormat(format!("plaintext UTF-8 error: {e}")))?;
        return Ok(GroupDecryptOutput {
            state: next,
            plaintext,
            epoch: frame.epoch,
            iteration: frame.iteration,
            was_out_of_order: true,
        });
    }

    if frame.iteration < next.iteration {
        return Err(HmpError::ReplayDetected(format!(
            "group frame iteration {} already consumed (state.iteration={})",
            frame.iteration, next.iteration
        )));
    }

    let to_skip = (frame.iteration - next.iteration) as usize;
    if next.skipped_keys.len() + to_skip > MAX_SKIPPED_KEYS {
        return Err(HmpError::SkippedKeyLimit(format!(
            "skipping {to_skip} group keys exceeds MAX_SKIPPED_KEYS={MAX_SKIPPED_KEYS}"
        )));
    }

    let mut ck = Zeroizing::new(decode_b64url_32(&next.chain_key, "chain_key")?);
    let was_out_of_order = frame.iteration > next.iteration;
    while next.iteration < frame.iteration {
        let (nck, mk) = group_kdf_step(&ck, &next.group_id, next.epoch, next.iteration);
        next.skipped_keys
            .insert(next.iteration.to_string(), encode_b64url(mk.as_ref()));
        ck = nck;
        next.iteration += 1;
    }

    let (next_ck, mk) = group_kdf_step(&ck, &next.group_id, next.epoch, next.iteration);
    let cipher = XChaCha20Poly1305::new(mk.as_ref().into());
    let pt_bytes = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ct_bytes,
                aad: &bound_aad,
            },
        )
        .map_err(|_| HmpError::TamperedPayload("group AEAD auth failed".into()))?;
    let plaintext = String::from_utf8(pt_bytes)
        .map_err(|e| HmpError::InvalidFormat(format!("plaintext UTF-8 error: {e}")))?;

    next.chain_key = encode_b64url(next_ck.as_ref());
    next.iteration += 1;

    Ok(GroupDecryptOutput {
        state: next,
        plaintext,
        epoch: frame.epoch,
        iteration: frame.iteration,
        was_out_of_order,
    })
}

/// Seal a GroupState for an active member using PQ Hybrid (X25519 + ML-KEM-768).
pub fn group_seal_distribution(
    group_state: &GroupState,
    recipient_pk: &PrekeyPublicBundle,
) -> Result<GroupDistributionEnvelope> {
    let resp_x_pk = decode_b64url_32(&recipient_pk.x25519_pk, "x25519_pk")?;
    let resp_ml_ek_vec = decode_b64url(&recipient_pk.mlkem768_ek)?;
    let resp_ml_ek_arr: [u8; ml_kem_768::EK_LEN] = resp_ml_ek_vec
        .try_into()
        .map_err(|_| HmpError::InvalidFormat("mlkem768_ek invalid length".into()))?;
    let ml_ek = ml_kem_768::EncapsKey::try_from_bytes(resp_ml_ek_arr)
        .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 ek parse failed: {e}")))?;

    let eph_sk = X25519StaticSecret::random_from_rng(OsRng);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let ss_x = Zeroizing::new(*eph_sk.diffie_hellman(&X25519PublicKey::from(resp_x_pk)).as_bytes());
    let (ss_ml_obj, ct_ml_obj) = ml_ek
        .try_encaps()
        .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 encaps failed: {e}")))?;
    let ss_ml = Zeroizing::new(ss_ml_obj.into_bytes());
    let ct_ml = ct_ml_obj.into_bytes();

    let mut ikm = Zeroizing::new(Vec::with_capacity(64 + ct_ml.len() + 64));
    ikm.extend_from_slice(ss_x.as_ref());
    ikm.extend_from_slice(ss_ml.as_ref());
    ikm.extend_from_slice(&ct_ml);
    ikm.extend_from_slice(eph_pk.as_bytes());
    ikm.extend_from_slice(&resp_x_pk);

    let aad = format!(
        "hmp-v1|grp-dist|{}|{}|{}",
        group_state.group_id, group_state.epoch, recipient_pk.peer_id
    );
    let hk = Hkdf::<Sha256>::new(Some(b"heimianpilu-v1-grp-dist"), &ikm);
    let mut dek = Zeroizing::new([0u8; 32]);
    hk.expand(aad.as_bytes(), dek.as_mut())
        .map_err(|e| HmpError::Crypto(format!("HKDF grp-dist failed: {e}")))?;

    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let payload_bytes = serde_json::to_vec(group_state)
        .map_err(|e| HmpError::InvalidFormat(format!("serialize group_state failed: {e}")))?;
    let cipher = XChaCha20Poly1305::new(dek.as_ref().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &payload_bytes,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| HmpError::Crypto("group distribution seal failed".into()))?;

    Ok(GroupDistributionEnvelope {
        format: FORMAT_VERSION.to_string(),
        kind: "group-dist".to_string(),
        group_id: group_state.group_id.clone(),
        epoch: group_state.epoch,
        recipient_id: recipient_pk.peer_id.clone(),
        recipient_kid: recipient_pk.kid.clone(),
        eph_x25519_pk: encode_b64url(eph_pk.as_bytes()),
        mlkem768_ct: encode_b64url(&ct_ml),
        nonce: encode_b64url(&nonce),
        ciphertext: encode_b64url(&ct),
    })
}

/// Open a PQ Hybrid GroupDistributionEnvelope with the recipient's PrekeySecretBundle.
pub fn group_open_distribution(
    recipient_sk: &PrekeySecretBundle,
    env: &GroupDistributionEnvelope,
) -> Result<GroupState> {
    if env.format != FORMAT_VERSION || env.kind != "group-dist" {
        return Err(HmpError::InvalidFormat("invalid group-dist envelope".into()));
    }
    let resp_x_sk = Zeroizing::new(decode_b64url_32(&recipient_sk.x25519_sk, "x25519_sk")?);
    let resp_x_pk = decode_b64url_32(&recipient_sk.x25519_pk, "x25519_pk")?;
    let eph_x_pk = decode_b64url_32(&env.eph_x25519_pk, "eph_x25519_pk")?;

    let ml_dk_vec = Zeroizing::new(decode_b64url(&recipient_sk.mlkem768_dk)?);
    let ml_dk_arr: [u8; ml_kem_768::DK_LEN] = ml_dk_vec
        .as_slice()
        .try_into()
        .map_err(|_| HmpError::InvalidFormat("mlkem768_dk invalid length".into()))?;
    let ml_dk = ml_kem_768::DecapsKey::try_from_bytes(ml_dk_arr)
        .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 dk parse failed: {e}")))?;

    let ct_vec = decode_b64url(&env.mlkem768_ct)?;
    let ct_arr: [u8; ml_kem_768::CT_LEN] = ct_vec
        .try_into()
        .map_err(|_| HmpError::InvalidFormat("mlkem768_ct invalid length".into()))?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 ct parse failed: {e}")))?;

    let ss_ml = Zeroizing::new(
        ml_dk
            .try_decaps(&ct)
            .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 decaps failed: {e}")))?
            .into_bytes(),
    );
    let ss_x = Zeroizing::new(
        *X25519StaticSecret::from(*resp_x_sk)
            .diffie_hellman(&X25519PublicKey::from(eph_x_pk))
            .as_bytes(),
    );

    let mut ikm = Zeroizing::new(Vec::with_capacity(64 + ct_arr.len() + 64));
    ikm.extend_from_slice(ss_x.as_ref());
    ikm.extend_from_slice(ss_ml.as_ref());
    ikm.extend_from_slice(&ct_arr);
    ikm.extend_from_slice(&eph_x_pk);
    ikm.extend_from_slice(&resp_x_pk);

    let aad = format!(
        "hmp-v1|grp-dist|{}|{}|{}",
        env.group_id, env.epoch, recipient_sk.peer_id
    );
    let hk = Hkdf::<Sha256>::new(Some(b"heimianpilu-v1-grp-dist"), &ikm);
    let mut dek = Zeroizing::new([0u8; 32]);
    hk.expand(aad.as_bytes(), dek.as_mut())
        .map_err(|e| HmpError::Crypto(format!("HKDF grp-dist expand failed: {e}")))?;

    let nonce = decode_b64url_24(&env.nonce, "nonce")?;
    let ct_bytes = decode_b64url(&env.ciphertext)?;
    let cipher = XChaCha20Poly1305::new(dek.as_ref().into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ct_bytes,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| HmpError::TamperedPayload("group distribution AEAD auth failed".into()))?;

    serde_json::from_slice(&pt)
        .map_err(|e| HmpError::InvalidFormat(format!("invalid group_state JSON: {e}")))
}
