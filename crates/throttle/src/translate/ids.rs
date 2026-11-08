//! Identifier generation for translated payloads.
//!
//! The scheme deliberately does NOT produce a spec-compliant RFC 4122 v4 UUID:
//! it lays out random bytes in the `8-4-4-4-12` hex shape but never forces the
//! version nibble or the variant bits. Only the first 8 hex characters are ever
//! consumed by callers (as the tail of a `chatcmpl-` / `msg_` id), so the extra
//! layout is cosmetic — but it is observable, so it stays exactly as-is.

use crate::oauth::rand_bytes;

/// 16 random bytes rendered in the `8-4-4-4-12` hex layout.
///
/// NOT a real v4 UUID (version/variant bits are left as raw randomness). Callers
/// slice `[..8]` for the short id suffix.
pub fn uuid_v4() -> String {
    let b: [u8; 16] = rand_bytes();
    let group5 = b[10..16]
        .iter()
        .fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_be_bytes([b[4], b[5]]),
        u16::from_be_bytes([b[6], b[7]]),
        u16::from_be_bytes([b[8], b[9]]),
        group5,
    )
}

/// `chatcmpl-` + first 8 hex chars of a fresh id (OpenAI-shaped completion id).
pub fn chatcmpl_id() -> String {
    format!("chatcmpl-{}", &uuid_v4()[..8])
}

/// `msg_` + first 8 hex chars of a fresh id (Anthropic-shaped message id).
pub fn msg_id() -> String {
    format!("msg_{}", &uuid_v4()[..8])
}
