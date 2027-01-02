use std::time::Duration;

use core_crypto::{EpochSeed, PowPolicy, RelayId};

/// Optional previous/next epoch accepted during a cutover grace window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraceEpoch {
    /// Grace epoch identifier. Must differ from the relay's primary `epoch_id`.
    pub epoch_id: u64,
    /// Seed used to verify PoW and bind blinded identities for the grace epoch.
    pub epoch_seed: EpochSeed,
    /// Unix timestamp after which the grace epoch is rejected. `None` means no expiry.
    pub expires_at_unix_secs: Option<u64>,
}

impl GraceEpoch {
    /// Whether this grace epoch is still acceptable at `now_secs`.
    pub fn is_active_at(&self, now_secs: u64) -> bool {
        self.expires_at_unix_secs
            .map(|expires| now_secs < expires)
            .unwrap_or(true)
    }
}

/// The epochs that a relay accepts at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayEpochs {
    /// Active epoch identifier.
    pub epoch_id: u64,
    /// Active epoch seed.
    pub epoch_seed: EpochSeed,
    /// Second epoch accepted during a transition window.
    pub grace: Option<GraceEpoch>,
}

/// Runtime configuration for a RAM-only [`crate::BlindRelay`].
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Public node identifier of this relay in `EpochTopology`.
    pub relay_id: RelayId,
    /// Active epoch identifier.
    pub epoch_id: u64,
    /// Active epoch seed used for stateless PoW challenge derivation.
    pub epoch_seed: EpochSeed,
    /// Optional second epoch accepted during a transition window.
    pub grace_epoch: Option<GraceEpoch>,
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
    /// How long the nonce of a `PollWakeCapsules` is remembered for replay defense. The signed
    /// timestamp of a poll may differ from the clock of the relay by half of this.
    pub poll_nonce_ttl: Duration,
}

impl RelayConfig {
    /// Construct a production-sensible default configuration for a relay in an epoch.
    pub fn new(relay_id: RelayId, epoch_id: u64, epoch_seed: EpochSeed) -> Self {
        Self {
            relay_id,
            epoch_id,
            epoch_seed,
            grace_epoch: None,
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

    /// Attach a grace epoch. Rejects a grace `epoch_id` equal to the primary epoch.
    pub fn with_grace_epoch(mut self, grace: GraceEpoch) -> Result<Self, &'static str> {
        self.grace_epoch = Some(grace);
        self.validate()?;
        Ok(self)
    }

    /// The epochs in this configuration.
    pub fn epochs(&self) -> RelayEpochs {
        RelayEpochs {
            epoch_id: self.epoch_id,
            epoch_seed: self.epoch_seed,
            grace: self.grace_epoch,
        }
    }

    /// Validate epoch configuration. A grace epoch must not reuse the primary `epoch_id`.
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(grace) = self.grace_epoch {
            if grace.epoch_id == self.epoch_id {
                return Err("grace epoch_id must differ from the primary epoch_id");
            }
        }
        Ok(())
    }

    /// Return the active grace epoch at `now_secs`, if configured and not expired.
    pub fn active_grace_epoch(&self, now_secs: u64) -> Option<&GraceEpoch> {
        self.grace_epoch
            .as_ref()
            .filter(|grace| grace.epoch_id != self.epoch_id && grace.is_active_at(now_secs))
    }
}
