use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::error::{HmpError, Result};
use crate::wire::{
    ct_eq_str, decode_b64url, decode_b64url_24, decode_b64url_32, encode_b64url, FORMAT_VERSION,
    MAX_SKIPPED_KEYS,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrekeyPublicBundle {
    pub format: String,
    pub kind: String,
    pub peer_id: String,
    pub kid: String,
    pub x25519_pk: String,
    pub mlkem768_ek: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrekeySecretBundle {
    pub format: String,
    pub kind: String,
    pub peer_id: String,
    pub kid: String,
    pub x25519_sk: String,
    pub x25519_pk: String,
    pub mlkem768_dk: String,
    pub mlkem768_ek: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrekeyBundlePair {
    pub format: String,
    pub kind: String,
    pub peer_id: String,
    pub kid: String,
    pub pk_bundle: PrekeyPublicBundle,
    pub sk_bundle: PrekeySecretBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeMessage {
    pub format: String,
    pub kind: String,
    pub session_id: String,
    pub initiator_id: String,
    pub responder_id: String,
    pub responder_kid: String,
    pub eph_x25519_pk: String,
    pub mlkem768_ct: String,
    pub init_dh_pk: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetState {
    pub format: String,
    pub kind: String,
    pub session_id: String,
    pub local_id: String,
    pub peer_id: String,
    pub dh_s_sk: String,
    pub dh_s_pk: String,
    pub dh_r_pk: Option<String>,
    pub rk: String,
    pub cks: Option<String>,
    pub ckr: Option<String>,
    pub ns: u64,
    pub nr: u64,
    pub pn: u64,
    pub dh_step: u64,
    pub skipped_keys: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInitOutput {
    pub state: RatchetState,
    pub handshake_msg: HandshakeMessage,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionAcceptOutput {
    pub state: RatchetState,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetFrame {
    pub format: String,
    pub kind: String,
    pub session_id: String,
    pub sender_id: String,
    pub dh_pk: String,
    pub pn: u64,
    pub msg_num: u64,
    pub dh_step: u64,
    pub nonce: String,
    pub ciphertext: String,
    pub frame_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetEncryptOutput {
    pub state: RatchetState,
    pub frame: RatchetFrame,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetDecryptOutput {
    pub state: RatchetState,
    pub plaintext: String,
    pub dh_step: u64,
    pub msg_num: u64,
    pub was_out_of_order: bool,
}

fn kdf_handshake_root(
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
    ct_mlkem: &[u8],
    eph_x25519_pk: &[u8; 32],
    resp_x25519_pk: &[u8; 32],
    initiator_id: &str,
    responder_id: &str,
) -> Result<(Zeroizing<[u8; 32]>, String)> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64 + ct_mlkem.len() + 64));
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(ss_mlkem);
    ikm.extend_from_slice(ct_mlkem);
    ikm.extend_from_slice(eph_x25519_pk);
    ikm.extend_from_slice(resp_x25519_pk);

    let info = format!("hmp-v1|pq-handshake|{initiator_id}|{responder_id}");
    let hk = Hkdf::<Sha256>::new(Some(b"heimianpilu-v1-pq-hybrid"), &ikm);
    let mut rk = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), rk.as_mut())
        .map_err(|e| HmpError::Crypto(format!("HKDF handshake expand failed: {e}")))?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hmp-v1-session-id|");
    hasher.update(eph_x25519_pk);
    hasher.update(resp_x25519_pk);
    hasher.update(ct_mlkem);
    hasher.update(initiator_id.as_bytes());
    hasher.update(b"|");
    hasher.update(responder_id.as_bytes());
    let sid_full = hasher.finalize().to_hex().to_string();
    let session_id = format!("hmp-{}", &sid_full[..24]);

    Ok((rk, session_id))
}

/// Signal Double Ratchet Root-Key KDF (HKDF-SHA256) -> (new_rk, new_ck)
fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)> {
    let hk = Hkdf::<Sha256>::new(Some(rk), dh_out);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(b"heimianpilu-v1-ratchet-rk", okm.as_mut())
        .map_err(|e| HmpError::Crypto(format!("HKDF kdf_rk failed: {e}")))?;
    let mut new_rk = Zeroizing::new([0u8; 32]);
    let mut new_ck = Zeroizing::new([0u8; 32]);
    new_rk.copy_from_slice(&okm[..32]);
    new_ck.copy_from_slice(&okm[32..]);
    Ok((new_rk, new_ck))
}

/// Symmetric Chain-Key KDF (BLAKE3 keyed hash) -> (next_ck, message_key)
fn kdf_ck(ck: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let next_ck = Zeroizing::new(*blake3::keyed_hash(ck, b"hmp-v1-chain-next").as_bytes());
    let mk = Zeroizing::new(*blake3::keyed_hash(ck, b"hmp-v1-msg-key").as_bytes());
    (next_ck, mk)
}

fn dh_x25519(sk_bytes: &[u8; 32], pk_bytes: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let sk = X25519StaticSecret::from(*sk_bytes);
    let pk = X25519PublicKey::from(*pk_bytes);
    let shared = sk.diffie_hellman(&pk);
    Zeroizing::new(*shared.as_bytes())
}

fn compose_ratchet_aad(
    session_id: &str,
    dh_pk: &str,
    pn: u64,
    msg_num: u64,
    user_aad: &str,
) -> Vec<u8> {
    format!("hmp-v1|ratchet|{session_id}|{dh_pk}|{pn}|{msg_num}|{user_aad}").into_bytes()
}

fn compute_ratchet_frame_digest(
    session_id: &str,
    sender_id: &str,
    dh_pk: &str,
    pn: u64,
    msg_num: u64,
    nonce: &str,
    ciphertext: &str,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"hmp-v1-ratchet-frame|");
    h.update(session_id.as_bytes());
    h.update(b"|");
    h.update(sender_id.as_bytes());
    h.update(b"|");
    h.update(dh_pk.as_bytes());
    h.update(b"|");
    h.update(&pn.to_be_bytes());
    h.update(&msg_num.to_be_bytes());
    h.update(nonce.as_bytes());
    h.update(b"|");
    h.update(ciphertext.as_bytes());
    h.finalize().to_hex().to_string()
}

pub fn prekey_keygen(peer_id: &str, kid: &str) -> Result<PrekeyBundlePair> {
    if peer_id.is_empty() || peer_id.len() > 128 {
        return Err(HmpError::InvalidParameter("peer_id length must be 1..=128".into()));
    }
    if kid.is_empty() || kid.len() > 128 {
        return Err(HmpError::InvalidParameter("kid length must be 1..=128".into()));
    }

    let x_sk = X25519StaticSecret::random_from_rng(OsRng);
    let x_pk = X25519PublicKey::from(&x_sk);
    let x_sk_bytes = Zeroizing::new(x_sk.to_bytes());

    let (ml_ek, ml_dk) = ml_kem_768::KG::try_keygen()
        .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 keygen failed: {e}")))?;
    let ml_ek_bytes = ml_ek.into_bytes();
    let ml_dk_bytes = Zeroizing::new(ml_dk.into_bytes());

    let x25519_pk_b64 = encode_b64url(x_pk.as_bytes());
    let x25519_sk_b64 = encode_b64url(x_sk_bytes.as_ref());
    let mlkem768_ek_b64 = encode_b64url(&ml_ek_bytes);
    let mlkem768_dk_b64 = encode_b64url(ml_dk_bytes.as_ref());

    Ok(PrekeyBundlePair {
        format: FORMAT_VERSION.to_string(),
        kind: "prekey-bundle-pair".to_string(),
        peer_id: peer_id.to_string(),
        kid: kid.to_string(),
        pk_bundle: PrekeyPublicBundle {
            format: FORMAT_VERSION.to_string(),
            kind: "prekey-pk".to_string(),
            peer_id: peer_id.to_string(),
            kid: kid.to_string(),
            x25519_pk: x25519_pk_b64.clone(),
            mlkem768_ek: mlkem768_ek_b64.clone(),
        },
        sk_bundle: PrekeySecretBundle {
            format: FORMAT_VERSION.to_string(),
            kind: "prekey-sk".to_string(),
            peer_id: peer_id.to_string(),
            kid: kid.to_string(),
            x25519_sk: x25519_sk_b64,
            x25519_pk: x25519_pk_b64,
            mlkem768_dk: mlkem768_dk_b64,
            mlkem768_ek: mlkem768_ek_b64,
        },
    })
}

pub fn session_init(
    initiator_id: &str,
    responder_pk_bundle: &PrekeyPublicBundle,
) -> Result<SessionInitOutput> {
    if initiator_id.is_empty() || initiator_id.len() > 128 {
        return Err(HmpError::InvalidParameter("initiator_id length must be 1..=128".into()));
    }
    if responder_pk_bundle.format != FORMAT_VERSION {
        return Err(HmpError::InvalidFormat(format!(
            "unsupported prekey format: {}",
            responder_pk_bundle.format
        )));
    }

    let resp_x_pk = decode_b64url_32(&responder_pk_bundle.x25519_pk, "x25519_pk")?;
    let resp_ml_ek_vec = decode_b64url(&responder_pk_bundle.mlkem768_ek)?;
    let resp_ml_ek_arr: [u8; ml_kem_768::EK_LEN] = resp_ml_ek_vec
        .try_into()
        .map_err(|_| HmpError::InvalidFormat("mlkem768_ek invalid length".into()))?;
    let ml_ek = ml_kem_768::EncapsKey::try_from_bytes(resp_ml_ek_arr)
        .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 ek parse failed: {e}")))?;

    // Ephemeral PQ Hybrid handshake
    let eph_sk = X25519StaticSecret::random_from_rng(OsRng);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let eph_sk_bytes = Zeroizing::new(eph_sk.to_bytes());
    let ss_x25519 = dh_x25519(&eph_sk_bytes, &resp_x_pk);

    let (ss_mlkem_obj, ct_mlkem_obj) = ml_ek
        .try_encaps()
        .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 encaps failed: {e}")))?;
    let ss_mlkem = Zeroizing::new(ss_mlkem_obj.into_bytes());
    let ct_mlkem = ct_mlkem_obj.into_bytes();

    let (rk_0, session_id) = kdf_handshake_root(
        &ss_x25519,
        &ss_mlkem,
        &ct_mlkem,
        eph_pk.as_bytes(),
        &resp_x_pk,
        initiator_id,
        &responder_pk_bundle.peer_id,
    )?;

    // Initial sending DH ratchet keypair for initiator
    let dh_s_sk = X25519StaticSecret::random_from_rng(OsRng);
    let dh_s_pk = X25519PublicKey::from(&dh_s_sk);
    let dh_s_sk_bytes = Zeroizing::new(dh_s_sk.to_bytes());
    let dh_init = dh_x25519(&dh_s_sk_bytes, &resp_x_pk);
    let (rk_1, cks_1) = kdf_rk(&rk_0, &dh_init)?;

    let dh_s_pk_b64 = encode_b64url(dh_s_pk.as_bytes());
    let state = RatchetState {
        format: FORMAT_VERSION.to_string(),
        kind: "ratchet-state".to_string(),
        session_id: session_id.clone(),
        local_id: initiator_id.to_string(),
        peer_id: responder_pk_bundle.peer_id.clone(),
        dh_s_sk: encode_b64url(dh_s_sk_bytes.as_ref()),
        dh_s_pk: dh_s_pk_b64.clone(),
        dh_r_pk: Some(responder_pk_bundle.x25519_pk.clone()),
        rk: encode_b64url(rk_1.as_ref()),
        cks: Some(encode_b64url(cks_1.as_ref())),
        ckr: None,
        ns: 0,
        nr: 0,
        pn: 0,
        dh_step: 1,
        skipped_keys: BTreeMap::new(),
    };

    let handshake_msg = HandshakeMessage {
        format: FORMAT_VERSION.to_string(),
        kind: "handshake-init".to_string(),
        session_id: session_id.clone(),
        initiator_id: initiator_id.to_string(),
        responder_id: responder_pk_bundle.peer_id.clone(),
        responder_kid: responder_pk_bundle.kid.clone(),
        eph_x25519_pk: encode_b64url(eph_pk.as_bytes()),
        mlkem768_ct: encode_b64url(&ct_mlkem),
        init_dh_pk: dh_s_pk_b64,
    };

    Ok(SessionInitOutput {
        state,
        handshake_msg,
        session_id,
    })
}

pub fn session_accept(
    responder_id: &str,
    responder_sk_bundle: &PrekeySecretBundle,
    handshake_msg: &HandshakeMessage,
) -> Result<SessionAcceptOutput> {
    if handshake_msg.format != FORMAT_VERSION || handshake_msg.kind != "handshake-init" {
        return Err(HmpError::InvalidFormat("invalid handshake_msg format or kind".into()));
    }
    if responder_id != handshake_msg.responder_id || responder_id != responder_sk_bundle.peer_id {
        return Err(HmpError::InvalidParameter(
            "responder_id does not match handshake_msg or sk_bundle".into(),
        ));
    }

    let resp_x_sk = Zeroizing::new(decode_b64url_32(&responder_sk_bundle.x25519_sk, "x25519_sk")?);
    let resp_x_pk = decode_b64url_32(&responder_sk_bundle.x25519_pk, "x25519_pk")?;
    let eph_x_pk = decode_b64url_32(&handshake_msg.eph_x25519_pk, "eph_x25519_pk")?;

    let ml_dk_vec = Zeroizing::new(decode_b64url(&responder_sk_bundle.mlkem768_dk)?);
    let ml_dk_arr: [u8; ml_kem_768::DK_LEN] = ml_dk_vec
        .as_slice()
        .try_into()
        .map_err(|_| HmpError::InvalidFormat("mlkem768_dk invalid length".into()))?;
    let ml_dk = ml_kem_768::DecapsKey::try_from_bytes(ml_dk_arr)
        .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 dk parse failed: {e}")))?;

    let ct_vec = decode_b64url(&handshake_msg.mlkem768_ct)?;
    let ct_arr: [u8; ml_kem_768::CT_LEN] = ct_vec
        .try_into()
        .map_err(|_| HmpError::InvalidFormat("mlkem768_ct invalid length".into()))?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 ct parse failed: {e}")))?;

    let ss_mlkem = Zeroizing::new(
        ml_dk
            .try_decaps(&ct)
            .map_err(|e| HmpError::Crypto(format!("ML-KEM-768 decaps failed: {e}")))?
            .into_bytes(),
    );
    let ss_x25519 = dh_x25519(&resp_x_sk, &eph_x_pk);

    let (rk_0, expected_sid) = kdf_handshake_root(
        &ss_x25519,
        &ss_mlkem,
        &ct_arr,
        &eph_x_pk,
        &resp_x_pk,
        &handshake_msg.initiator_id,
        responder_id,
    )?;

    if !ct_eq_str(&expected_sid, &handshake_msg.session_id) {
        return Err(HmpError::TamperedPayload(
            "handshake session_id mismatch".into(),
        ));
    }

    let state = RatchetState {
        format: FORMAT_VERSION.to_string(),
        kind: "ratchet-state".to_string(),
        session_id: expected_sid.clone(),
        local_id: responder_id.to_string(),
        peer_id: handshake_msg.initiator_id.clone(),
        dh_s_sk: responder_sk_bundle.x25519_sk.clone(),
        dh_s_pk: responder_sk_bundle.x25519_pk.clone(),
        dh_r_pk: None,
        rk: encode_b64url(rk_0.as_ref()),
        cks: None,
        ckr: None,
        ns: 0,
        nr: 0,
        pn: 0,
        dh_step: 0,
        skipped_keys: BTreeMap::new(),
    };

    Ok(SessionAcceptOutput {
        state,
        session_id: expected_sid,
    })
}

pub fn ratchet_encrypt(
    state: &RatchetState,
    plaintext: &str,
    aad: &str,
) -> Result<RatchetEncryptOutput> {
    if state.format != FORMAT_VERSION || state.kind != "ratchet-state" {
        return Err(HmpError::InvalidFormat("invalid ratchet state".into()));
    }
    let mut next = state.clone();

    // If sending chain is absent (e.g., after receiving a new peer DH key), perform sending DH ratchet step
    if next.cks.is_none() {
        let peer_pk_b64 = next.dh_r_pk.as_deref().ok_or_else(|| {
            HmpError::InvalidParameter(
                "cannot send before receiving peer DH ratchet public key".into(),
            )
        })?;
        let peer_pk = decode_b64url_32(peer_pk_b64, "dh_r_pk")?;
        let cur_rk = Zeroizing::new(decode_b64url_32(&next.rk, "rk")?);

        let new_dh_sk = X25519StaticSecret::random_from_rng(OsRng);
        let new_dh_pk = X25519PublicKey::from(&new_dh_sk);
        let new_dh_sk_bytes = Zeroizing::new(new_dh_sk.to_bytes());
        let dh_send = dh_x25519(&new_dh_sk_bytes, &peer_pk);
        let (new_rk, new_cks) = kdf_rk(&cur_rk, &dh_send)?;

        next.pn = next.ns;
        next.ns = 0;
        next.dh_s_sk = encode_b64url(new_dh_sk_bytes.as_ref());
        next.dh_s_pk = encode_b64url(new_dh_pk.as_bytes());
        next.rk = encode_b64url(new_rk.as_ref());
        next.cks = Some(encode_b64url(new_cks.as_ref()));
        next.dh_step += 1;
    }

    let cks_b64 = next
        .cks
        .as_deref()
        .ok_or_else(|| HmpError::Crypto("missing sending chain key".into()))?;
    let cks_bytes = Zeroizing::new(decode_b64url_32(cks_b64, "cks")?);
    let (next_cks, mk) = kdf_ck(&cks_bytes);

    let msg_num = next.ns;
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce_b64 = encode_b64url(&nonce_bytes);

    let bound_aad = compose_ratchet_aad(&next.session_id, &next.dh_s_pk, next.pn, msg_num, aad);
    let cipher = XChaCha20Poly1305::new(mk.as_ref().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &bound_aad,
            },
        )
        .map_err(|_| HmpError::Crypto("ratchet AEAD encryption failed".into()))?;
    let ct_b64 = encode_b64url(&ct);

    let frame_digest = compute_ratchet_frame_digest(
        &next.session_id,
        &next.local_id,
        &next.dh_s_pk,
        next.pn,
        msg_num,
        &nonce_b64,
        &ct_b64,
    );

    next.cks = Some(encode_b64url(next_cks.as_ref()));
    next.ns += 1;

    let frame = RatchetFrame {
        format: FORMAT_VERSION.to_string(),
        kind: "ratchet-frame".to_string(),
        session_id: next.session_id.clone(),
        sender_id: next.local_id.clone(),
        dh_pk: next.dh_s_pk.clone(),
        pn: next.pn,
        msg_num,
        dh_step: next.dh_step,
        nonce: nonce_b64,
        ciphertext: ct_b64,
        frame_digest,
    };

    Ok(RatchetEncryptOutput { state: next, frame })
}

fn skip_message_keys(state: &mut RatchetState, until: u64) -> Result<()> {
    if until < state.nr {
        return Ok(());
    }
    let to_skip = (until - state.nr) as usize;
    if state.skipped_keys.len() + to_skip > MAX_SKIPPED_KEYS {
        return Err(HmpError::SkippedKeyLimit(format!(
            "skipping {to_skip} keys would exceed MAX_SKIPPED_KEYS={MAX_SKIPPED_KEYS}"
        )));
    }
    let dh_r_pk = match &state.dh_r_pk {
        Some(pk) => pk.clone(),
        None => return Ok(()),
    };
    let mut ckr = match &state.ckr {
        Some(ck_b64) => Zeroizing::new(decode_b64url_32(ck_b64, "ckr")?),
        None => return Ok(()),
    };

    while state.nr < until {
        let (next_ckr, mk) = kdf_ck(&ckr);
        let key_tag = format!("{dh_r_pk}:{}", state.nr);
        state.skipped_keys.insert(key_tag, encode_b64url(mk.as_ref()));
        ckr = next_ckr;
        state.nr += 1;
    }
    state.ckr = Some(encode_b64url(ckr.as_ref()));
    Ok(())
}

pub fn ratchet_decrypt(
    state: &RatchetState,
    frame: &RatchetFrame,
    aad: &str,
) -> Result<RatchetDecryptOutput> {
    if state.format != FORMAT_VERSION || state.kind != "ratchet-state" {
        return Err(HmpError::InvalidFormat("invalid ratchet state".into()));
    }
    if frame.format != FORMAT_VERSION || frame.kind != "ratchet-frame" {
        return Err(HmpError::InvalidFormat("invalid ratchet frame".into()));
    }
    if !ct_eq_str(&state.session_id, &frame.session_id) {
        return Err(HmpError::TamperedPayload("session_id mismatch".into()));
    }

    let expected_digest = compute_ratchet_frame_digest(
        &frame.session_id,
        &frame.sender_id,
        &frame.dh_pk,
        frame.pn,
        frame.msg_num,
        &frame.nonce,
        &frame.ciphertext,
    );
    if !ct_eq_str(&expected_digest, &frame.frame_digest) {
        return Err(HmpError::TamperedPayload("frame_digest mismatch".into()));
    }

    let nonce_bytes = decode_b64url_24(&frame.nonce, "nonce")?;
    let ct_bytes = decode_b64url(&frame.ciphertext)?;
    let bound_aad = compose_ratchet_aad(
        &frame.session_id,
        &frame.dh_pk,
        frame.pn,
        frame.msg_num,
        aad,
    );

    let mut next = state.clone();
    let skipped_tag = format!("{}:{}", frame.dh_pk, frame.msg_num);

    // 1. Check skipped_keys for out-of-order delivery (and delete immediately after use!)
    if let Some(mk_b64) = next.skipped_keys.remove(&skipped_tag) {
        let mk = Zeroizing::new(decode_b64url_32(&mk_b64, "skipped_mk")?);
        let cipher = XChaCha20Poly1305::new(mk.as_ref().into());
        let pt_bytes = cipher
            .decrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct_bytes,
                    aad: &bound_aad,
                },
            )
            .map_err(|_| HmpError::TamperedPayload("AEAD auth failed (out-of-order)".into()))?;
        let plaintext = String::from_utf8(pt_bytes)
            .map_err(|e| HmpError::InvalidFormat(format!("plaintext not valid UTF-8: {e}")))?;
        return Ok(RatchetDecryptOutput {
            dh_step: next.dh_step,
            msg_num: frame.msg_num,
            was_out_of_order: true,
            state: next,
            plaintext,
        });
    }

    // 2. If peer's DH public key changed, perform receiving DH ratchet step
    if next.dh_r_pk.as_deref() != Some(frame.dh_pk.as_str()) {
        if next.ckr.is_some() {
            skip_message_keys(&mut next, frame.pn)?;
        }
        let dh_s_sk = Zeroizing::new(decode_b64url_32(&next.dh_s_sk, "dh_s_sk")?);
        let peer_dh_pk = decode_b64url_32(&frame.dh_pk, "frame.dh_pk")?;
        let cur_rk = Zeroizing::new(decode_b64url_32(&next.rk, "rk")?);

        let dh_recv = dh_x25519(&dh_s_sk, &peer_dh_pk);
        let (new_rk, new_ckr) = kdf_rk(&cur_rk, &dh_recv)?;

        next.dh_r_pk = Some(frame.dh_pk.clone());
        next.rk = encode_b64url(new_rk.as_ref());
        next.ckr = Some(encode_b64url(new_ckr.as_ref()));
        next.cks = None; // Defer sending DH ratchet to next VOLATILE ratchet_encrypt
        next.nr = 0;
        next.dh_step += 1;
    }

    // 3. Reject replay of already-consumed message number
    if frame.msg_num < next.nr {
        return Err(HmpError::ReplayDetected(format!(
            "frame msg_num {} already consumed (nr={})",
            frame.msg_num, next.nr
        )));
    }

    // 4. Cache skipped message keys if frame arrived ahead of nr
    let was_out_of_order = frame.msg_num > next.nr;
    if was_out_of_order {
        skip_message_keys(&mut next, frame.msg_num)?;
    }

    let ckr_b64 = next
        .ckr
        .as_deref()
        .ok_or_else(|| HmpError::Crypto("missing receiving chain key".into()))?;
    let ckr_bytes = Zeroizing::new(decode_b64url_32(ckr_b64, "ckr")?);
    let (next_ckr, mk) = kdf_ck(&ckr_bytes);

    let cipher = XChaCha20Poly1305::new(mk.as_ref().into());
    let pt_bytes = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ct_bytes,
                aad: &bound_aad,
            },
        )
        .map_err(|_| HmpError::TamperedPayload("AEAD auth failed (tampered frame or AAD)".into()))?;
    let plaintext = String::from_utf8(pt_bytes)
        .map_err(|e| HmpError::InvalidFormat(format!("plaintext not valid UTF-8: {e}")))?;

    next.ckr = Some(encode_b64url(next_ckr.as_ref()));
    next.nr = frame.msg_num + 1;

    Ok(RatchetDecryptOutput {
        dh_step: next.dh_step,
        msg_num: frame.msg_num,
        was_out_of_order,
        state: next,
        plaintext,
    })
}
