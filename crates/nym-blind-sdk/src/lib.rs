//! Ergonomic public Rust SDK for **`nym-blind-transport`** over the live [Nym mixnet](https://nymtech.net/).
//!
//! `nym-blind-sdk` lets applications establish mutually anonymous, end-to-end authenticated
//! `tokio::io::AsyncRead + AsyncWrite` streams ([`BlindStream`]), unordered datagrams, and
//! credit-flow-controlled multiplexed logical channels ([`mux::MuxSession`] / [`mux::MuxStream`])
//! using only an Ed25519 [`PeerId`] and an off-chain M-of-N [`SignedTopologyManifest`].
//!
//! # 10-Line Quickstart
//!
//! ```no_run
//! use nym_blind_sdk::{parse_peer_id_hex, BlindNode};
//! use tokio::io::{AsyncReadExt, AsyncWriteExt};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), nym_blind_sdk::SdkError> {
//!     let node = BlindNode::builder().topology_file("live_topology.json").build().await?;
//!     let mut stream = node.dial(parse_peer_id_hex("<64-hex-peer-id>")?).await?;
//!     stream.write_all(b"hello over disjoint blind Nym paths!").await?;
//!     stream.shutdown().await?;
//!     node.shutdown().await
//! }
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![warn(missing_docs)]

pub mod discovery;
mod error;
mod keyfile;
mod manifest;
pub mod mux;
mod node;

pub use bytes::Bytes;
pub use core_crypto::{BlindedPeerId, EpochSeed, IdentityKeypair, PeerId, RelayId};
pub use discovery::{
    discover_unsigned_topology, discover_unsigned_topology_report,
    discover_unsigned_topology_report_with, discover_unsigned_topology_with, follow_topologies,
    format_announce_line, is_valid_nym_address, next_check, parse_nym_blind_announcement,
    resolve_epochs, Announcement, DiscoveredTopology, DiscoveryConfig, DiscoveryError,
    DiscoveryHttp, DiscoveryMetadata, DiscoveryReport, LeftOut, MapDiscoveryHttp,
    ReqwestDiscoveryHttp, ResolvedEpoch, ResolvedEpochPair, DEFAULT_EPOCH_BLOCKS,
    DEFAULT_GRACE_BLOCKS, DEFAULT_MIN_PERFORMANCE_SCORE, DEFAULT_MIN_RELAYS, DEFAULT_MIN_STAKE_NYM,
};
pub use error::SdkError;
pub use keyfile::{
    load_keyfile, load_or_generate_keyfile, parse_peer_id_hex, parse_relay_id_hex, save_keyfile,
    write_keyfile_record, KeyFile,
};
pub use manifest::{
    create_signed_manifest, load_manifest, merge_manifest_files, merge_manifests, relay_descriptor,
    save_manifest, verify_manifest, verify_manifest_file,
};
pub use mixnet_adapter::{MixnetError, NymMixnetMode};
pub use node::{BlindListener, BlindNode, BlindNodeBuilder};
pub use relay::{BlindRelayNode, BlindRelayNodeBuilder, RelayConfig, RelayStats};
pub use transport::{
    load_unsigned_topology_json, unsigned_topology_to_json, UnsignedTopologySnapshot,
};
pub use transport::{
    ActiveRelaySnapshot, AuthoritySignature, BlindStream, BlindStreamHandle, EpochTopology,
    ManifestRelayEntry, RecoveryProfile, RelayDescriptor, SessionStats as SessionMetrics,
    SessionStats, SignedTopologyManifest, Topologies, TransportConfig, DEFAULT_RENDEZVOUS_K,
    DEFAULT_UNSIGNED_INITIAL_TIME_SECS, DEFAULT_UNSIGNED_POW_BITS,
    DEFAULT_UNSIGNED_POW_BUCKET_SECS,
};
pub use wire::TrafficProfile;

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn keyfile_load_or_generate_roundtrip_and_permissions() {
        let dir =
            std::env::temp_dir().join(format!("nym-blind-sdk-keytest-{}", rand::random::<u64>()));
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let key_path = dir.join("peer.json");

        let created = match load_or_generate_keyfile(&key_path, Some("test-peer")) {
            Ok(k) => k,
            Err(e) => panic!("load_or_generate_keyfile create failed: {e}"),
        };
        let reloaded = match load_or_generate_keyfile(&key_path, Some("ignored")) {
            Ok(k) => k,
            Err(e) => panic!("load_or_generate_keyfile reload failed: {e}"),
        };
        assert_eq!(created.peer_id(), reloaded.peer_id());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o600, "saved keyfile must enforce 0600 permissions");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn builder_validates_missing_topology_and_verifies_signed_manifest() {
        let missing = BlindNode::builder().ephemeral_identity().validate_offline();
        assert!(matches!(missing, Err(SdkError::Config(_))));

        let auth1 = IdentityKeypair::generate(&mut OsRng);
        let auth2 = IdentityKeypair::generate(&mut OsRng);
        let auth3 = IdentityKeypair::generate(&mut OsRng);
        let auth_pks = vec![auth1.peer_id(), auth2.peer_id(), auth3.peer_id()];

        let relays = (1u8..=4)
            .map(|i| relay_descriptor(RelayId::from_bytes([i; 32]), format!("nym-relay-addr-{i}")))
            .collect();
        let manifest = match create_signed_manifest(
            1,
            EpochSeed::from_bytes([0x42; 32]),
            relays,
            2,
            &auth_pks,
            &[&auth1, &auth3],
        ) {
            Ok(m) => m,
            Err(e) => panic!("create_signed_manifest failed: {e}"),
        };

        let validated = BlindNode::builder()
            .ephemeral_identity()
            .topology_manifest(manifest)
            .trust_authorities(auth_pks)
            .traffic_profile(TrafficProfile::ConstantRate { interval_ms: 200 })
            .recovery_profile(RecoveryProfile::ConstantRateCoverFec)
            .enable_wake_capsule(false)
            .keepalive(None)
            .nym_mode(NymMixnetMode::NymDefault)
            .validate_offline();
        assert!(validated.is_ok());
        if let Ok((_id, topo, grace, _expires, cfg)) = validated {
            assert!(grace.is_none());
            assert_eq!(topo.len(), 4);
            assert!(!cfg.enable_wake_capsule_fallback);
            assert_eq!(cfg.keepalive_interval, None);
            assert_eq!(
                cfg.default_profile,
                TrafficProfile::ConstantRate { interval_ms: 200 }
            );
            assert_eq!(cfg.recovery_profile, RecoveryProfile::ConstantRateCoverFec);
        }
    }

    #[test]
    fn builder_accepts_unsigned_topology_and_optional_grace_epoch() {
        let relays = (1u8..=4)
            .map(|i| relay_descriptor(RelayId::from_bytes([i; 32]), format!("nym-relay-addr-{i}")))
            .collect::<Vec<_>>();
        let unsigned = match EpochTopology::from_unsigned(
            2,
            EpochSeed::from_bytes([0x22; 32]),
            relays.clone(),
            60,
            0,
            8,
        ) {
            Ok(topo) => topo,
            Err(e) => panic!("unsigned topology failed: {e}"),
        };
        let grace = match EpochTopology::from_unsigned(
            1,
            EpochSeed::from_bytes([0x11; 32]),
            relays,
            60,
            0,
            8,
        ) {
            Ok(topo) => topo,
            Err(e) => panic!("grace topology failed: {e}"),
        };

        let validated = BlindNode::builder()
            .ephemeral_identity()
            .unsigned_topology(unsigned)
            .grace_topology(grace)
            .grace_expires_at_unix_secs(4_000_000_000)
            .validate_offline();
        assert!(validated.is_ok());
        if let Ok((_id, topo, grace, expires, _cfg)) = validated {
            assert_eq!(topo.epoch_id(), 2);
            match grace {
                Some(grace_topo) => assert_eq!(grace_topo.epoch_id(), 1),
                None => panic!("expected grace topology"),
            }
            assert_eq!(expires, Some(4_000_000_000));
        }
    }
}
