use serde::{Deserialize, Serialize};

use crate::wire::ct_eq_str;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranscriptEntry {
    pub prev_hash: String,
    pub frame_digest: String,
    pub expected_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranscriptVerifyOutput {
    pub valid: bool,
    pub checked: usize,
    pub broken_at: Option<usize>,
    pub reason: String,
}

pub fn transcript_link(prev_hash: &str, frame_digest: &str, context: &str) -> String {
    let ctx = if context.is_empty() {
        "hmp-tx-v1"
    } else {
        context
    };
    let material = format!("{prev_hash}|{frame_digest}");
    let derived = blake3::derive_key(ctx, material.as_bytes());
    hex::encode(derived)
}

pub fn transcript_verify(entries: &[TranscriptEntry], context: &str) -> TranscriptVerifyOutput {
    if entries.is_empty() {
        return TranscriptVerifyOutput {
            valid: true,
            checked: 0,
            broken_at: None,
            reason: "empty_chain".to_string(),
        };
    }

    for (i, entry) in entries.iter().enumerate() {
        if i > 0 && !ct_eq_str(&entry.prev_hash, &entries[i - 1].expected_hash) {
            return TranscriptVerifyOutput {
                valid: false,
                checked: i,
                broken_at: Some(i),
                reason: format!("broken prev_hash link at index {i}"),
            };
        }
        let computed = transcript_link(&entry.prev_hash, &entry.frame_digest, context);
        if !ct_eq_str(&computed, &entry.expected_hash) {
            return TranscriptVerifyOutput {
                valid: false,
                checked: i,
                broken_at: Some(i),
                reason: format!("hash mismatch at index {i}"),
            };
        }
    }

    TranscriptVerifyOutput {
        valid: true,
        checked: entries.len(),
        broken_at: None,
        reason: "ok".to_string(),
    }
}
