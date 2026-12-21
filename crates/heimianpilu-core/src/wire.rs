use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use subtle::ConstantTimeEq;

use crate::error::{HmpError, Result};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const FORMAT_VERSION: &str = "hmp-v1";
pub const MAX_SKIPPED_KEYS: usize = 256;

pub fn encode_b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_b64url(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| HmpError::InvalidFormat(format!("base64url decode failed: {e}")))
}

pub fn decode_b64url_32(s: &str, label: &str) -> Result<[u8; 32]> {
    let v = decode_b64url(s)?;
    if v.len() != 32 {
        return Err(HmpError::InvalidFormat(format!(
            "{label} must be 32 bytes, got {}",
            v.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&v);
    Ok(arr)
}

pub fn decode_b64url_24(s: &str, label: &str) -> Result<[u8; 24]> {
    let v = decode_b64url(s)?;
    if v.len() != 24 {
        return Err(HmpError::InvalidFormat(format!(
            "{label} must be 24 bytes, got {}",
            v.len()
        )));
    }
    let mut arr = [0u8; 24];
    arr.copy_from_slice(&v);
    Ok(arr)
}

pub fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    bool::from(ab.ct_eq(bb))
}

pub fn info_json() -> serde_json::Value {
    serde_json::json!({
        "name": "heimianpilu",
        "chinese_name": "黑面琵鷺",
        "english_name": "Black-faced Spoonbill",
        "version": VERSION,
        "format": FORMAT_VERSION,
        "pure_rust": true,
        "zero_openssl": true,
        "xmpp_ready": true,
        "primitives": {
            "pq_hybrid_handshake": "X25519 + NIST FIPS 203 ML-KEM-768",
            "double_ratchet_aead": "XChaCha20-Poly1305 (256-bit one-time keys)",
            "ratchet_kdf": "HKDF-SHA256 (root) + BLAKE3 keyed KDF (chain)",
            "group_sender_keys": "XChaCha20-Poly1305 + BLAKE3 chain with epoch rotation",
            "anti_replay": "128-bit sliding replay window with gap reporting",
            "chunking": "bounded base64url envelopes + BLAKE3 whole-message digest",
            "transcript_chain": "BLAKE3 domain-separated hash chain"
        },
        "max_skipped_keys": MAX_SKIPPED_KEYS
    })
}
