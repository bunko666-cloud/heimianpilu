use heimianpilu_core::{
    chunk::{chunk_reassemble, chunk_split, ChunkEnvelope},
    group::{group_decrypt, group_encrypt, group_init, group_rotate, GroupFrame, GroupState},
    info_json,
    ratchet::{
        prekey_keygen, ratchet_decrypt, ratchet_encrypt, session_accept, session_init,
        HandshakeMessage, PrekeyPublicBundle, PrekeySecretBundle, RatchetFrame, RatchetState,
    },
    replay::{replay_check, ReplayWindowState},
    transcript::{transcript_link, transcript_verify, TranscriptEntry},
    VERSION,
};
use pgrx::prelude::*;
use pgrx::JsonB;

::pgrx::pg_module_magic!();

#[pg_extern(immutable, parallel_safe)]
fn hmp_version() -> &'static str {
    VERSION
}

#[pg_extern(immutable, parallel_safe)]
fn hmp_info() -> JsonB {
    JsonB(info_json())
}

#[pg_extern(parallel_safe)]
fn hmp_prekey_keygen(peer_id: &str, kid: default!(&str, "'pk-v1'")) -> JsonB {
    let pair = prekey_keygen(peer_id, kid)
        .unwrap_or_else(|e| error!("hmp_prekey_keygen: {}", e));
    JsonB(
        serde_json::to_value(pair)
            .unwrap_or_else(|e| error!("hmp_prekey_keygen serialization: {}", e)),
    )
}

#[pg_extern(parallel_safe)]
fn hmp_session_init(initiator_id: &str, responder_pk_bundle: JsonB) -> JsonB {
    let pk: PrekeyPublicBundle = serde_json::from_value(responder_pk_bundle.0)
        .unwrap_or_else(|e| error!("hmp_session_init: invalid responder_pk_bundle: {}", e));
    let out = session_init(initiator_id, &pk)
        .unwrap_or_else(|e| error!("hmp_session_init: {}", e));
    JsonB(
        serde_json::to_value(out)
            .unwrap_or_else(|e| error!("hmp_session_init serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn hmp_session_accept(
    responder_id: &str,
    responder_sk_bundle: JsonB,
    handshake_msg: JsonB,
) -> JsonB {
    let sk: PrekeySecretBundle = serde_json::from_value(responder_sk_bundle.0)
        .unwrap_or_else(|e| error!("hmp_session_accept: invalid responder_sk_bundle: {}", e));
    let msg: HandshakeMessage = serde_json::from_value(handshake_msg.0)
        .unwrap_or_else(|e| error!("hmp_session_accept: invalid handshake_msg: {}", e));
    let out = session_accept(responder_id, &sk, &msg)
        .unwrap_or_else(|e| error!("hmp_session_accept: {}", e));
    JsonB(
        serde_json::to_value(out)
            .unwrap_or_else(|e| error!("hmp_session_accept serialization: {}", e)),
    )
}

#[pg_extern(parallel_safe)]
fn hmp_ratchet_encrypt(
    state: JsonB,
    plaintext: &str,
    aad: default!(&str, "''"),
) -> JsonB {
    let st: RatchetState = serde_json::from_value(state.0)
        .unwrap_or_else(|e| error!("hmp_ratchet_encrypt: invalid state: {}", e));
    let out = ratchet_encrypt(&st, plaintext, aad)
        .unwrap_or_else(|e| error!("hmp_ratchet_encrypt: {}", e));
    JsonB(
        serde_json::to_value(out)
            .unwrap_or_else(|e| error!("hmp_ratchet_encrypt serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn hmp_ratchet_decrypt(
    state: JsonB,
    frame: JsonB,
    aad: default!(&str, "''"),
) -> JsonB {
    let st: RatchetState = serde_json::from_value(state.0)
        .unwrap_or_else(|e| error!("hmp_ratchet_decrypt: invalid state: {}", e));
    let fr: RatchetFrame = serde_json::from_value(frame.0)
        .unwrap_or_else(|e| error!("hmp_ratchet_decrypt: invalid frame: {}", e));
    let out = ratchet_decrypt(&st, &fr, aad)
        .unwrap_or_else(|e| error!("hmp_ratchet_decrypt: {}", e));
    JsonB(
        serde_json::to_value(out)
            .unwrap_or_else(|e| error!("hmp_ratchet_decrypt serialization: {}", e)),
    )
}

#[pg_extern(parallel_safe)]
fn hmp_group_init(
    group_id: &str,
    sender_id: &str,
    epoch: default!(i32, 1),
) -> JsonB {
    let st = group_init(group_id, sender_id, epoch)
        .unwrap_or_else(|e| error!("hmp_group_init: {}", e));
    JsonB(
        serde_json::to_value(st)
            .unwrap_or_else(|e| error!("hmp_group_init serialization: {}", e)),
    )
}

#[pg_extern(parallel_safe)]
fn hmp_group_encrypt(
    group_state: JsonB,
    plaintext: &str,
    aad: default!(&str, "''"),
) -> JsonB {
    let st: GroupState = serde_json::from_value(group_state.0)
        .unwrap_or_else(|e| error!("hmp_group_encrypt: invalid group_state: {}", e));
    let out = group_encrypt(&st, plaintext, aad)
        .unwrap_or_else(|e| error!("hmp_group_encrypt: {}", e));
    JsonB(
        serde_json::to_value(out)
            .unwrap_or_else(|e| error!("hmp_group_encrypt serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn hmp_group_decrypt(
    group_state: JsonB,
    frame: JsonB,
    aad: default!(&str, "''"),
) -> JsonB {
    let st: GroupState = serde_json::from_value(group_state.0)
        .unwrap_or_else(|e| error!("hmp_group_decrypt: invalid group_state: {}", e));
    let fr: GroupFrame = serde_json::from_value(frame.0)
        .unwrap_or_else(|e| error!("hmp_group_decrypt: invalid frame: {}", e));
    let out = group_decrypt(&st, &fr, aad)
        .unwrap_or_else(|e| error!("hmp_group_decrypt: {}", e));
    JsonB(
        serde_json::to_value(out)
            .unwrap_or_else(|e| error!("hmp_group_decrypt serialization: {}", e)),
    )
}

#[pg_extern(parallel_safe)]
fn hmp_group_rotate(group_state: JsonB, new_epoch: i32) -> JsonB {
    let st: GroupState = serde_json::from_value(group_state.0)
        .unwrap_or_else(|e| error!("hmp_group_rotate: invalid group_state: {}", e));
    let next = group_rotate(&st, new_epoch)
        .unwrap_or_else(|e| error!("hmp_group_rotate: {}", e));
    JsonB(
        serde_json::to_value(next)
            .unwrap_or_else(|e| error!("hmp_group_rotate serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn hmp_replay_check(
    window_state: JsonB,
    seq: i64,
    window_size: default!(i32, 64),
) -> JsonB {
    let st_opt: Option<ReplayWindowState> = if window_state.0.is_null()
        || window_state.0.as_object().is_some_and(|m| m.is_empty())
    {
        None
    } else {
        Some(
            serde_json::from_value(window_state.0)
                .unwrap_or_else(|e| error!("hmp_replay_check: invalid window_state: {}", e)),
        )
    };
    let out = replay_check(st_opt.as_ref(), seq, window_size)
        .unwrap_or_else(|e| error!("hmp_replay_check: {}", e));
    JsonB(
        serde_json::to_value(out)
            .unwrap_or_else(|e| error!("hmp_replay_check serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn hmp_chunk_split(
    payload: &str,
    msg_id: &str,
    max_chunk_bytes: default!(i32, 4000),
) -> JsonB {
    if max_chunk_bytes < 64 {
        error!("hmp_chunk_split: max_chunk_bytes must be >= 64");
    }
    let chunks = chunk_split(payload, msg_id, max_chunk_bytes as usize)
        .unwrap_or_else(|e| error!("hmp_chunk_split: {}", e));
    JsonB(
        serde_json::to_value(chunks)
            .unwrap_or_else(|e| error!("hmp_chunk_split serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn hmp_chunk_reassemble(chunks: JsonB) -> JsonB {
    let list: Vec<ChunkEnvelope> = serde_json::from_value(chunks.0)
        .unwrap_or_else(|e| error!("hmp_chunk_reassemble: invalid chunks array: {}", e));
    let out = chunk_reassemble(&list)
        .unwrap_or_else(|e| error!("hmp_chunk_reassemble: {}", e));
    JsonB(
        serde_json::to_value(out)
            .unwrap_or_else(|e| error!("hmp_chunk_reassemble serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn hmp_transcript_link(
    prev_hash: &str,
    frame_digest: &str,
    context: default!(&str, "'hmp-tx-v1'"),
) -> String {
    transcript_link(prev_hash, frame_digest, context)
}

#[pg_extern(immutable, parallel_safe)]
fn hmp_transcript_verify(
    entries: JsonB,
    context: default!(&str, "'hmp-tx-v1'"),
) -> JsonB {
    let list: Vec<TranscriptEntry> = serde_json::from_value(entries.0)
        .unwrap_or_else(|e| error!("hmp_transcript_verify: invalid entries array: {}", e));
    let out = transcript_verify(&list, context);
    JsonB(
        serde_json::to_value(out)
            .unwrap_or_else(|e| error!("hmp_transcript_verify serialization: {}", e)),
    )
}
