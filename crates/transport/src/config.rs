use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use mixnet_adapter::GatewayPoolConfig;
use wire::TrafficProfile;

/// Default number of deterministic HRW epoch rendezvous nodes (`k = 3`).
pub const DEFAULT_RENDEZVOUS_K: usize = 3;

/// Tail-latency and packet-loss recovery profile for [`crate::BlindStream`] sessions.
///
/// Every profile preserves the uniform `1,544 B` [`wire::FixedWireFrame`] ciphertext envelope
/// and strict `Tx ∩ Rx = ∅` disjoint split-path relay blindness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecoveryProfile {
    /// Default baseline profile: Selective-ACK ARQ with adaptive Karn SRTT/RTO,
    /// path-rotated retransmissions, and burst-tail `ACK_NOW`. No ping hedge and no
    /// tail-loss probe: a sparse ping slower than 4.5s would otherwise be duplicated
    /// and poison the Karn RTT sample.
    #[default]
    Standard,
    /// Low-tail-latency interactive profile for `TrafficProfile::ElasticBulk` (recommended
    /// for SSH, chat, RPC, and interactive `expose`/`forward` TCP tunnels):
    /// - Races a fresh-nonce `DataFlags::HEDGED` copy across an alternate `Tx` relay whenever
    ///   `in_flight <= 2` or on `FIN` (`min(T_path1, T_path2)` Poisson tail reduction), while
    ///   automatically stepping aside (`0` duplicates) during sustained `max_in_flight = 128`
    ///   bulk transfers.
    /// - Enables burst-tail `ACK_NOW` with `15 ms` response-piggyback coalescing.
    /// - Arms a conservative Tail Loss Probe (`max(1.3 × SRTT, 4.5s)`) for dropped burst tails.
    Interactive,
    /// Zero-bandwidth-overhead opportunistic `XOR-6` FEC for [`wire::TrafficProfile::ConstantRate`]:
    /// - Upgrades scheduled idle `DummyPadding` cover-traffic ticks into systematic `XOR-6`
    ///   [`wire::FecParityFrame`]s (`0%` extra Sphinx packet emission and `0%` Nym gateway
    ///   Poisson queue / `SRTT` inflation) to reconstruct delayed or lost frames inline.
    /// - Arms conservative idle-slot Tail Loss Probes (`max(1.3 × SRTT, 4.5s)`).
    ConstantRateCoverFec,
}

impl fmt::Display for RecoveryProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => write!(f, "standard"),
            Self::Interactive => write!(f, "interactive"),
            Self::ConstantRateCoverFec => write!(f, "constant-rate-cover-fec"),
        }
    }
}

impl FromStr for RecoveryProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" | "none" | "default" => Ok(Self::Standard),
            "interactive" => Ok(Self::Interactive),
            "constant-rate-cover-fec" | "cover-fec" => Ok(Self::ConstantRateCoverFec),
            other => Err(format!(
                "unknown recovery profile '{other}' (expected 'standard', 'interactive', or 'constant-rate-cover-fec')"
            )),
        }
    }
}

/// Internal per-profile ARQ recovery parameters derived from [`RecoveryProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecoveryTuning {
    pub burst_tail_ack_now: bool,
    pub immediate_hedge_max_in_flight: Option<usize>,
    pub hedge_credit_reserve: u16,
    pub enable_tail_loss_probe: bool,
    pub tlp_srtt_num: u32,
    pub tlp_srtt_den: u32,
    pub tlp_min_delay: Duration,
    pub cover_slot_fec_block_size: Option<u8>,
}

impl RecoveryProfile {
    pub(crate) const fn tuning(self) -> RecoveryTuning {
        match self {
            Self::Standard => RecoveryTuning {
                // ACK the burst tail immediately. Do not probe sparse pings.
                burst_tail_ack_now: true,
                immediate_hedge_max_in_flight: None,
                hedge_credit_reserve: 4,
                enable_tail_loss_probe: false,
                tlp_srtt_num: 13,
                tlp_srtt_den: 10,
                tlp_min_delay: Duration::from_millis(4_500),
                cover_slot_fec_block_size: None,
            },
            Self::Interactive => RecoveryTuning {
                burst_tail_ack_now: true,
                immediate_hedge_max_in_flight: Some(2),
                hedge_credit_reserve: 4,
                enable_tail_loss_probe: true,
                tlp_srtt_num: 13,
                tlp_srtt_den: 10,
                tlp_min_delay: Duration::from_millis(4_500),
                cover_slot_fec_block_size: None,
            },
            Self::ConstantRateCoverFec => RecoveryTuning {
                burst_tail_ack_now: true,
                immediate_hedge_max_in_flight: None,
                hedge_credit_reserve: 4,
                enable_tail_loss_probe: true,
                tlp_srtt_num: 13,
                tlp_srtt_den: 10,
                tlp_min_delay: Duration::from_millis(4_500),
                cover_slot_fec_block_size: Some(6),
            },
        }
    }
}

/// Configuration for [`crate::BlindEndpoint`], [`crate::BlindListener`], and [`crate::BlindStream`].
#[derive(Debug, Clone)]
pub struct TransportConfig {
    /// Number of deterministic HRW epoch rendezvous nodes (`k = 3`).
    pub rendezvous_k: usize,
    /// Number of blind relay paths opened per direction (`>= 2` when topology has `>= 4` relays).
    pub paths_per_direction: usize,
    /// Multi-gateway pool configuration for isolating traffic envelopes across gateways.
    pub gateway_pool: GatewayPoolConfig,
    /// Default traffic shaping profile advertised in `IntroDescriptor`.
    pub default_profile: TrafficProfile,
    /// Initial SURBs stocked on each newly opened blind receive channel.
    pub initial_surbs_per_path: u16,
    /// Target SURB pool depth maintained on each blind receive path.
    pub target_surbs_per_path: u16,
    /// Proactive replenishment low-watermark (triggers top-up when estimated SURBs `<=` this value).
    pub surb_low_watermark: u16,
    /// SURB batch size sent per `ReplenishSurbs` message (`+ 1` ack SURB on wire).
    pub surb_replenish_batch: u16,
    /// Expected SURB lifetime (used to schedule proactive refresh before TTL expiry).
    pub surb_refresh_interval: Duration,
    /// SURB credit reserve under `ConstantRate` below which dummy frames pause so real frames never starve.
    pub dummy_credit_reserve: u16,
    /// Initial SURBs stocked on each `OpenIntro` rendezvous slot.
    pub intro_surbs_per_node: u16,
    /// Requested lease TTL for blind relay channels and intro slots (seconds).
    pub channel_ttl_secs: u32,
    /// Maximum unacknowledged frames in flight (capped at 128 to fit 128-bit `SackBitmap`).
    pub max_in_flight: usize,
    /// Maximum out-of-order frames buffered in receiver reassembly window.
    pub max_recv_window: usize,
    /// Bounded stream write buffer capacity in bytes (applies async backpressure to `AsyncWrite`).
    pub write_buffer_bytes: usize,
    /// Bounded stream read buffer capacity in bytes (applies end-to-end flow control).
    pub read_buffer_bytes: usize,
    /// Bounded inbound datagram queue capacity.
    pub datagram_queue_capacity: usize,
    /// Bounded accept queue capacity for [`crate::BlindListener`].
    pub accept_queue_capacity: usize,
    /// Initial RTO before first RTT measurement.
    pub initial_rto: Duration,
    /// Minimum RTO floor (must exceed mixnet jitter floor to avoid spurious retransmits).
    pub min_rto: Duration,
    /// Maximum RTO ceiling under exponential backoff.
    pub max_rto: Duration,
    /// Constant jitter safety floor added to `SRTT + 4*RTTVAR`.
    pub jitter_floor: Duration,
    /// Send a standalone ACK after receiving this many frames without sending outbound data.
    pub ack_every_n_frames: usize,
    /// Maximum delay before emitting a standalone ACK for newly received frames.
    pub ack_delay: Duration,
    /// Retry interval for relay `OpenChannel` / `OpenIntro` / handshake messages under packet loss.
    pub control_retry_interval: Duration,
    /// Maximum attempts for relay control operations (`OpenChannel`, `OpenIntro`, `DeliverIntro`).
    pub control_max_attempts: usize,
    /// Overall timeout for live `dial()` intro handshake before failing or falling back to `WakeCapsule`.
    pub dial_timeout: Duration,
    /// Maximum PoW solver iterations per attempt.
    pub max_pow_iterations: u64,
    /// Maintenance tick interval inside each active session engine.
    pub session_tick_interval: Duration,

    // --- Phase 4: Hop-Scotch Make-Before-Break Rotation & Failover ---
    /// Optional periodic time interval for scheduled Make-Before-Break Rx relay rotation.
    pub hop_scotch_interval: Option<Duration>,
    /// Optional per-path received-frame threshold triggering scheduled Hop-Scotch rotation.
    pub hop_scotch_frame_threshold: Option<u64>,
    /// Grace period to keep draining an old Rx path after `PathDrain` before sending `CloseChannel`.
    pub path_drain_duration: Duration,
    /// Consecutive unacknowledged `ReplenishSurbs` timeouts before declaring an Rx relay dead.
    pub dead_rx_replenish_threshold: u32,
    /// Consecutive RTO timeouts on a Tx relay before demoting it and requesting replacement.
    pub dead_tx_rto_threshold: u32,
    /// Cooldown duration before a suspected-dead relay is eligible for selection again.
    pub dead_relay_cooldown: Duration,
    /// How long a session waits for any frame from a peer that owes it an answer before it
    /// fails with an error. Idle sessions never time out. Keep this well above `max_rto`.
    pub peer_silence_timeout: Duration,
    /// How long a session may hear nothing before it asks the peer for a sign of life, give or
    /// take 20 %. Without an answer it fails after `peer_silence_timeout`. `None` never asks.
    pub keepalive_interval: Option<Duration>,

    // --- Phase 4: Dual-Mode WakeCapsule Handoff ---
    /// When `true`, `dial()` automatically deposits an encrypted `WakeCapsule` across
    /// `k = 3` HRW nodes if live intro reports `PeerOffline` and waits for reverse connect.
    pub enable_wake_capsule_fallback: bool,
    /// Requested TTL (seconds) for deposited `WakeCapsule` entries.
    pub wake_capsule_ttl_secs: u32,
    /// Maximum time `dial()` waits for an offline peer to wake up and complete reverse handshake.
    pub wake_wait_timeout: Duration,
    /// Polling cadence for `BlindListener` to check its `k = 3` HRW slots for `WakeCapsule`s.
    pub wake_poll_interval: Duration,

    // --- Tail-Latency & Loss-Recovery Profile (`Standard` by default) ---
    /// Optional tail-latency and packet-loss recovery profile ([`RecoveryProfile::Standard`] by default).
    pub recovery_profile: RecoveryProfile,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            rendezvous_k: DEFAULT_RENDEZVOUS_K,
            paths_per_direction: 2,
            gateway_pool: GatewayPoolConfig::default(),
            default_profile: TrafficProfile::default_elastic_bulk(),
            // Every logical SURB credit is backed 1-to-1 by 1 physical Nym RegularPacket SURB
            // because a 1579 B ForwardCell fits in one packet. Keeping `initial_surbs_per_path = 24`
            // and `surb_replenish_batch = 20` bounds `OpenChannel` / `ReplenishSurbs` to ~8-11
            // Sphinx fragments (avoiding 23-fragment head-of-line reassembly stalls in `nym-default`)
            // while maintaining a comfortable reservoir above `RELAY_MIN_SURB_THRESHOLD`.
            initial_surbs_per_path: 24,
            target_surbs_per_path: 48,
            surb_low_watermark: 20,
            surb_replenish_batch: 20,
            surb_refresh_interval: Duration::from_secs(180),
            dummy_credit_reserve: 4,
            intro_surbs_per_node: 8,
            channel_ttl_secs: 600,
            max_in_flight: 64,
            max_recv_window: 128,
            write_buffer_bytes: 128 * 1024,
            read_buffer_bytes: 256 * 1024,
            datagram_queue_capacity: 64,
            accept_queue_capacity: 32,
            // Tuned for real 2x Nym mixnet blind-spliced traversal latency under stock
            // `nym-default` Poisson cover traffic (including multi-client single-host runs):
            // Generous `initial_rto` (16s) + `max_rto` (45s) lets the first `ACK_NOW` frame
            // calibrate `srtt_ms` cleanly without premature RTO invalidation.
            initial_rto: Duration::from_secs(18),
            min_rto: Duration::from_secs(4),
            max_rto: Duration::from_secs(45),
            jitter_floor: Duration::from_millis(1_500),
            ack_every_n_frames: 4,
            // 1-packet cells brought ping RTT down to ~2s. A 500 ms delayed ACK was a
            // large fraction of that RTT and slowed both cwnd growth and SURB credit return.
            ack_delay: Duration::from_millis(150),
            control_retry_interval: Duration::from_secs(10),
            control_max_attempts: 8,
            dial_timeout: Duration::from_secs(120),
            max_pow_iterations: 5_000_000,
            session_tick_interval: Duration::from_millis(50),

            // Hop-Scotch rotation & dead-relay failover defaults for live Nym:
            // 2 consecutive full RTO rounds (~45-60s of zero delivery on one path while
            // sibling path delivers cleanly) reliably detects a killed relay mid-stream.
            hop_scotch_interval: None,
            hop_scotch_frame_threshold: None,
            path_drain_duration: Duration::from_secs(6),
            dead_rx_replenish_threshold: 2,
            dead_tx_rto_threshold: 2,
            dead_relay_cooldown: Duration::from_secs(120),
            // Four full `max_rto` rounds, about three times the slowest answer measured on
            // live Nym (62 s, on a saturated line).
            peer_silence_timeout: Duration::from_secs(180),
            keepalive_interval: Some(Duration::from_secs(300)),

            // Dual-mode WakeCapsule defaults for live Nym:
            enable_wake_capsule_fallback: true,
            wake_capsule_ttl_secs: 600,
            wake_wait_timeout: Duration::from_secs(180),
            wake_poll_interval: Duration::from_secs(30),

            recovery_profile: RecoveryProfile::Standard,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_profile_defaults_to_standard_and_preserves_full_send_window() {
        let cfg = TransportConfig::default();
        assert_eq!(cfg.recovery_profile, RecoveryProfile::Standard);
        assert_eq!(cfg.max_in_flight, 64);

        assert_eq!(
            "standard".parse::<RecoveryProfile>(),
            Ok(RecoveryProfile::Standard)
        );
        assert_eq!(
            "none".parse::<RecoveryProfile>(),
            Ok(RecoveryProfile::Standard)
        );
        assert_eq!(
            "interactive".parse::<RecoveryProfile>(),
            Ok(RecoveryProfile::Interactive)
        );
        assert_eq!(
            "cover-fec".parse::<RecoveryProfile>(),
            Ok(RecoveryProfile::ConstantRateCoverFec)
        );
        assert_eq!(
            "constant-rate-cover-fec".parse::<RecoveryProfile>(),
            Ok(RecoveryProfile::ConstantRateCoverFec)
        );
        assert!("invalid".parse::<RecoveryProfile>().is_err());

        let std_t = RecoveryProfile::Standard.tuning();
        assert!(std_t.burst_tail_ack_now);
        assert!(std_t.immediate_hedge_max_in_flight.is_none());
        assert!(!std_t.enable_tail_loss_probe);
        assert!(std_t.cover_slot_fec_block_size.is_none());
        assert_eq!(cfg.initial_surbs_per_path, 24);
        assert_eq!(cfg.target_surbs_per_path, 48);
        assert_eq!(cfg.surb_low_watermark, 20);
        assert_eq!(cfg.ack_delay, Duration::from_millis(150));

        let int_t = RecoveryProfile::Interactive.tuning();
        assert!(int_t.burst_tail_ack_now);
        assert_eq!(int_t.immediate_hedge_max_in_flight, Some(2));
        assert!(int_t.enable_tail_loss_probe);
        assert!(int_t.cover_slot_fec_block_size.is_none());

        let fec_t = RecoveryProfile::ConstantRateCoverFec.tuning();
        assert!(fec_t.immediate_hedge_max_in_flight.is_none());
        assert_eq!(fec_t.cover_slot_fec_block_size, Some(6));
    }
}
