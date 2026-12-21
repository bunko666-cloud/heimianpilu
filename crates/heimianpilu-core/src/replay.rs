use serde::{Deserialize, Serialize};

use crate::error::{HmpError, Result};
use crate::wire::FORMAT_VERSION;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayWindowState {
    pub format: String,
    pub kind: String,
    pub initialized: bool,
    pub highest_seq: i64,
    pub window_size: i32,
    pub bitmap_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayCheckOutput {
    pub accepted: bool,
    pub reason: String,
    pub state: ReplayWindowState,
    pub missing_seqs: Vec<i64>,
    pub highest_seq: i64,
}

fn window_mask(window_size: u32) -> u128 {
    if window_size >= 128 {
        u128::MAX
    } else {
        (1u128 << window_size) - 1
    }
}

fn parse_bitmap(hex_str: &str) -> Result<u128> {
    u128::from_str_radix(hex_str, 16)
        .map_err(|e| HmpError::InvalidFormat(format!("invalid bitmap_hex: {e}")))
}

fn format_bitmap(val: u128) -> String {
    format!("{val:032x}")
}

fn compute_missing(highest_seq: i64, bitmap: u128, window_size: u32) -> Vec<i64> {
    let span = (highest_seq + 1).min(window_size as i64) as u32;
    let mut missing = Vec::new();
    // Iterate from oldest in window to highest_seq - 1
    for d in (1..span).rev() {
        if ((bitmap >> d) & 1) == 0 {
            missing.push(highest_seq - d as i64);
        }
    }
    missing
}

pub fn replay_check(
    state_opt: Option<&ReplayWindowState>,
    seq: i64,
    window_size: i32,
) -> Result<ReplayCheckOutput> {
    if seq < 0 {
        return Err(HmpError::InvalidParameter("seq must be >= 0".into()));
    }
    if !(1..=128).contains(&window_size) {
        return Err(HmpError::InvalidParameter(
            "window_size must be between 1 and 128".into(),
        ));
    }

    let ws = window_size as u32;
    let mask = window_mask(ws);

    let mut cur = match state_opt {
        Some(s) if s.initialized => s.clone(),
        _ => ReplayWindowState {
            format: FORMAT_VERSION.to_string(),
            kind: "replay-window".to_string(),
            initialized: false,
            highest_seq: 0,
            window_size,
            bitmap_hex: format_bitmap(0),
        },
    };
    cur.window_size = window_size;

    let mut bitmap = parse_bitmap(&cur.bitmap_hex)? & mask;
    let (accepted, reason) = if !cur.initialized {
        cur.initialized = true;
        cur.highest_seq = seq;
        bitmap = 1u128;
        (true, "ok")
    } else if seq > cur.highest_seq {
        let shift = (seq - cur.highest_seq) as u64;
        if shift >= ws as u64 {
            bitmap = 1u128;
        } else {
            bitmap = ((bitmap << (shift as u32)) | 1u128) & mask;
        }
        cur.highest_seq = seq;
        (true, "ok")
    } else {
        let diff = (cur.highest_seq - seq) as u64;
        if diff >= ws as u64 {
            (false, "stale_outside_window")
        } else if ((bitmap >> (diff as u32)) & 1) == 1 {
            (false, "replay_duplicate")
        } else {
            bitmap |= 1u128 << (diff as u32);
            (true, "ok_out_of_order")
        }
    };

    cur.bitmap_hex = format_bitmap(bitmap);
    let missing_seqs = compute_missing(cur.highest_seq, bitmap, ws);
    let highest_seq = cur.highest_seq;

    Ok(ReplayCheckOutput {
        accepted,
        reason: reason.to_string(),
        state: cur,
        missing_seqs,
        highest_seq,
    })
}
