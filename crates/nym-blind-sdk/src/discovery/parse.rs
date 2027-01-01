//! `nym-blind:<first epoch>=<nym address>` announcements in the description of a Nym node.
//!
//! The epoch is the trick that makes everybody switch together: an operator names a future
//! epoch, so all peers have read the line long before it starts to count. To move a relay,
//! the operator adds a second line and removes the old one after the change.

/// Start of an announcement.
pub const ANNOUNCE_PREFIX: &str = "nym-blind:";

/// One valid announcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    /// First epoch in which the address is used.
    pub from_epoch: u64,
    /// Nym address of the relay.
    pub address: String,
}

/// What a description says about one epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnnouncedRelay {
    /// No announcement at all.
    None,
    /// Only announcements for later epochs. The value is the nearest one.
    Later(u64),
    /// Two addresses for the same epoch. Peers could pick different ones, so none is used.
    Ambiguous,
    /// The address for this epoch.
    Address(String),
}

/// Format the text that an operator adds to the description of the node.
pub fn format_announce_line(from_epoch: u64, nym_address: &str) -> String {
    format!("{ANNOUNCE_PREFIX}{from_epoch}={}", nym_address.trim())
}

/// Parse one announcement. Returns `None` when the text is unrelated or invalid.
pub fn parse_nym_blind_announcement(text: &str) -> Option<Announcement> {
    let (epoch, address) = text.trim().strip_prefix(ANNOUNCE_PREFIX)?.split_once('=')?;
    if !epoch.bytes().all(|b| b.is_ascii_digit()) || !is_valid_nym_address(address) {
        return None;
    }
    Some(Announcement {
        from_epoch: epoch.parse().ok()?,
        address: address.to_string(),
    })
}

/// Find the address that counts in `epoch_id`: the one with the latest start that has begun.
///
/// Announcements may stand anywhere in the text, separated by white space.
pub fn announced_relay(details: &str, epoch_id: u64) -> AnnouncedRelay {
    let all: Vec<Announcement> = details
        .split_whitespace()
        .filter_map(parse_nym_blind_announcement)
        .collect();
    let Some(from) = all
        .iter()
        .map(|a| a.from_epoch)
        .filter(|from| *from <= epoch_id)
        .max()
    else {
        return all
            .iter()
            .map(|a| a.from_epoch)
            .min()
            .map_or(AnnouncedRelay::None, AnnouncedRelay::Later);
    };
    let mut addresses = all
        .into_iter()
        .filter(|a| a.from_epoch == from)
        .map(|a| a.address);
    match addresses.next() {
        Some(first) if addresses.all(|other| other == first) => AnnouncedRelay::Address(first),
        _ => AnnouncedRelay::Ambiguous,
    }
}

/// Strict Nym recipient address check: `base58(32).base58(32)@base58(32)`.
pub fn is_valid_nym_address(address: &str) -> bool {
    let Some((client, gateway)) = address.split_once('@') else {
        return false;
    };
    let Some((identity, encryption)) = client.split_once('.') else {
        return false;
    };
    [identity, encryption, gateway]
        .iter()
        .all(|part| decode_key(part).is_some())
}

/// Decode a base58 key of 32 bytes.
pub(super) fn decode_key(text: &str) -> Option<[u8; 32]> {
    bs58::decode(text).into_vec().ok()?.try_into().ok()
}
