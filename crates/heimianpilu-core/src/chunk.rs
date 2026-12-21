use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{HmpError, Result};
use crate::wire::{ct_eq_str, decode_b64url, encode_b64url, FORMAT_VERSION};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkEnvelope {
    pub format: String,
    pub kind: String,
    pub msg_id: String,
    pub chunk_index: usize,
    pub total_chunks: usize,
    pub payload_b64: String,
    pub whole_blake3: String,
    pub chunk_blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkReassembleOutput {
    pub complete: bool,
    pub msg_id: String,
    pub total_chunks: usize,
    pub received_chunks: usize,
    pub missing_indices: Vec<usize>,
    pub payload: Option<String>,
    pub blake3_hex: String,
}

pub fn chunk_split(
    payload: &str,
    msg_id: &str,
    max_chunk_bytes: usize,
) -> Result<Vec<ChunkEnvelope>> {
    if msg_id.is_empty() || msg_id.len() > 128 {
        return Err(HmpError::InvalidParameter("msg_id length must be 1..=128".into()));
    }
    if max_chunk_bytes < 64 {
        return Err(HmpError::InvalidParameter(
            "max_chunk_bytes must be >= 64".into(),
        ));
    }

    let raw = payload.as_bytes();
    let whole_blake3 = blake3::hash(raw).to_hex().to_string();

    if raw.is_empty() {
        let chunk_blake3 = blake3::hash(b"").to_hex().to_string();
        return Ok(vec![ChunkEnvelope {
            format: FORMAT_VERSION.to_string(),
            kind: "chunk".to_string(),
            msg_id: msg_id.to_string(),
            chunk_index: 0,
            total_chunks: 1,
            payload_b64: String::new(),
            whole_blake3,
            chunk_blake3,
        }]);
    }

    let slices: Vec<&[u8]> = raw.chunks(max_chunk_bytes).collect();
    let total_chunks = slices.len();
    let mut out = Vec::with_capacity(total_chunks);
    for (idx, slice) in slices.into_iter().enumerate() {
        let chunk_blake3 = blake3::hash(slice).to_hex().to_string();
        out.push(ChunkEnvelope {
            format: FORMAT_VERSION.to_string(),
            kind: "chunk".to_string(),
            msg_id: msg_id.to_string(),
            chunk_index: idx,
            total_chunks,
            payload_b64: encode_b64url(slice),
            whole_blake3: whole_blake3.clone(),
            chunk_blake3,
        });
    }
    Ok(out)
}

pub fn chunk_reassemble(chunks: &[ChunkEnvelope]) -> Result<ChunkReassembleOutput> {
    if chunks.is_empty() {
        return Err(HmpError::InvalidParameter("chunks array must not be empty".into()));
    }

    let first = &chunks[0];
    if first.format != FORMAT_VERSION || first.kind != "chunk" {
        return Err(HmpError::InvalidFormat("invalid chunk envelope".into()));
    }
    let msg_id = first.msg_id.clone();
    let total_chunks = first.total_chunks;
    let whole_blake3 = first.whole_blake3.clone();

    if total_chunks == 0 {
        return Err(HmpError::InvalidFormat("total_chunks must be >= 1".into()));
    }

    let mut by_idx: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    for ch in chunks {
        if ch.format != FORMAT_VERSION || ch.kind != "chunk" {
            return Err(HmpError::InvalidFormat("invalid chunk envelope".into()));
        }
        if ch.msg_id != msg_id || ch.total_chunks != total_chunks {
            return Err(HmpError::TamperedPayload(
                "inconsistent msg_id or total_chunks across chunks".into(),
            ));
        }
        if !ct_eq_str(&ch.whole_blake3, &whole_blake3) {
            return Err(HmpError::TamperedPayload(
                "inconsistent whole_blake3 across chunks".into(),
            ));
        }
        if ch.chunk_index >= total_chunks {
            return Err(HmpError::InvalidFormat(format!(
                "chunk_index {} out of range (total_chunks={total_chunks})",
                ch.chunk_index
            )));
        }
        let data = decode_b64url(&ch.payload_b64)?;
        let actual_chunk_hash = blake3::hash(&data).to_hex().to_string();
        if !ct_eq_str(&actual_chunk_hash, &ch.chunk_blake3) {
            return Err(HmpError::TamperedPayload(format!(
                "chunk {} BLAKE3 integrity check failed",
                ch.chunk_index
            )));
        }
        by_idx.entry(ch.chunk_index).or_insert(data);
    }

    let mut missing_indices = Vec::new();
    for idx in 0..total_chunks {
        if !by_idx.contains_key(&idx) {
            missing_indices.push(idx);
        }
    }

    if !missing_indices.is_empty() {
        return Ok(ChunkReassembleOutput {
            complete: false,
            msg_id,
            total_chunks,
            received_chunks: by_idx.len(),
            missing_indices,
            payload: None,
            blake3_hex: whole_blake3,
        });
    }

    let mut full = Vec::new();
    for idx in 0..total_chunks {
        if let Some(part) = by_idx.get(&idx) {
            full.extend_from_slice(part);
        }
    }

    let actual_whole = blake3::hash(&full).to_hex().to_string();
    if !ct_eq_str(&actual_whole, &whole_blake3) {
        return Err(HmpError::TamperedPayload(
            "reassembled payload whole_blake3 mismatch".into(),
        ));
    }

    let payload = String::from_utf8(full)
        .map_err(|e| HmpError::InvalidFormat(format!("reassembled payload UTF-8 error: {e}")))?;

    Ok(ChunkReassembleOutput {
        complete: true,
        msg_id,
        total_chunks,
        received_chunks: total_chunks,
        missing_indices: Vec::new(),
        payload: Some(payload),
        blake3_hex: actual_whole,
    })
}
