//! `nym-blind:<relay_id>=<nym_address>` announcement parser.

use core_crypto::RelayId;

/// Prefix of a blind-relay announcement line.
pub const ANNOUNCE_PREFIX: &str = "nym-blind:";

/// Format the exact line an operator should paste into `description.toml` `details`.
pub fn format_announce_line(relay_id: RelayId, nym_address: &str) -> String {
    format!("{ANNOUNCE_PREFIX}{relay_id}={}", nym_address.trim())
}

/// Parse one trimmed line. Returns `None` when the line is unrelated or invalid.
pub fn parse_nym_blind_announcement(line: &str) -> Option<(RelayId, String)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix(ANNOUNCE_PREFIX)?;
    let (relay_hex, address) = rest.split_once('=')?;
    let relay_hex = relay_hex.trim();
    let address = address.trim();
    if relay_hex.len() != 64 || !relay_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if !is_valid_nym_address(address) {
        return None;
    }
    let bytes = hex::decode(relay_hex).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some((RelayId::from_bytes(arr), address.to_string()))
}

/// Collect valid announcements from a node's `details` text.
///
/// Unrelated lines are ignored. Invalid `nym-blind:` lines are ignored.
/// The returned vector preserves encounter order and may contain more than one
/// valid line; callers apply the one-entry-per-node rule.
pub fn parse_details_announcements(details: &str) -> Vec<(RelayId, String)> {
    details
        .lines()
        .filter_map(parse_nym_blind_announcement)
        .collect()
}

/// Strict Nym recipient address check: `base58(32).base58(32)@base58(32)`.
pub fn is_valid_nym_address(address: &str) -> bool {
    let Some((left, gateway)) = address.split_once('@') else {
        return false;
    };
    if left.contains('@') || gateway.contains('@') || gateway.contains('.') {
        return false;
    }
    let Some((identity, encryption)) = left.split_once('.') else {
        return false;
    };
    if identity.contains('.') || encryption.contains('.') {
        return false;
    }
    is_base58_32(identity) && is_base58_32(encryption) && is_base58_32(gateway)
}

fn is_base58_32(part: &str) -> bool {
    match bs58::decode(part).into_vec() {
        Ok(bytes) => bytes.len() == 32,
        Err(_) => false,
    }
}
