use std::time::Duration;

use core_crypto::{EpochSeed, PowPolicy, RelayId};

/// Runtime configuration for a RAM-only [`crate::BlindRelay`].
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Public node identifier of this relay in `EpochTopology`.
    pub relay_id: RelayId,
    /// Active epoch identifier.
    pub epoch_id: u64,
    /// Active epoch seed used for stateless PoW challenge derivation.
    pub epoch_seed: EpochSeed,
    /// Logical baseline timestamp (seconds) corresponding to relay startup.
    /// Combined with `tokio::time::Instant` elapsed duration for time-bucketing.
    pub initial_time_secs: u64,
    /// Duration of each stateless PoW challenge bucket in seconds (default `60`).
    pub pow_bucket_secs: u64,
    /// Adaptive PoW policy gating `OpenChannel` and `OpenIntro` admission.
    pub channel_pow_policy: PowPolicy,
    /// Adaptive PoW policy gating `DepositWakeCapsule` admission.
    pub wake_pow_policy: PowPolicy,
    /// Maximum concurrent blind `(RendezvousToken -> SURB queue)` channels in RAM.
    pub max_channels: usize,
    /// Maximum concurrent live `BlindedPeerId` intro slots in RAM.
    pub max_intro_slots: usize,
    /// Maximum buffered single-use SURBs retained per channel or intro slot.
    pub max_surbs_per_slot: usize,
    /// Upper clamp on channel and intro lease TTL.
    pub max_channel_ttl: Duration,
    /// Maximum `WakeCapsule` entries buffered per `BlindedPeerId` ring-buffer.
    pub max_wake_capsules_per_slot: usize,
    /// Maximum total `WakeCapsule` entries across ALL slots in RAM.
    pub max_total_wake_capsules: usize,
    /// Upper clamp on `WakeCapsule` TTL.
    pub max_wake_ttl: Duration,
    /// Periodic TTL eviction sweep interval.
    pub sweep_interval: Duration,
    /// Maximum age of tracked `PollWakeCapsules` nonces for replay defense.
    pub poll_nonce_ttl: Duration,
}

impl RelayConfig {
    /// Construct a production-sensible default configuration for a relay in an epoch.
    pub fn new(relay_id: RelayId, epoch_id: u64, epoch_seed: EpochSeed) -> Self {
        Self {
            relay_id,
            epoch_id,
            epoch_seed,
            initial_time_secs: 0,
            pow_bucket_secs: 60,
            channel_pow_policy: PowPolicy {
                base_bits: 8,
                max_bits: 20,
                ramp_start_percent: 50,
            },
            wake_pow_policy: PowPolicy {
                base_bits: 8,
                max_bits: 20,
                ramp_start_percent: 50,
            },
            max_channels: 1024,
            max_intro_slots: 1024,
            max_surbs_per_slot: 256,
            max_channel_ttl: Duration::from_secs(900),
            max_wake_capsules_per_slot: 8,
            max_total_wake_capsules: 512,
            max_wake_ttl: Duration::from_secs(1800),
            sweep_interval: Duration::from_secs(10),
            poll_nonce_ttl: Duration::from_secs(300),
        }
    }
}
