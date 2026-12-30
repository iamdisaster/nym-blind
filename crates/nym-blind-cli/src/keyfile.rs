//! Thin CLI wrapper around [`nym_blind_sdk`] keyfile helpers.

pub use nym_blind_sdk::{
    load_keyfile as load_identity, parse_peer_id_hex, write_keyfile_record as write_keyfile,
    KeyFile,
};
