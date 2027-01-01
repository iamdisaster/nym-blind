//! Ergonomic [`BlindRelayNode`] and [`BlindRelayNodeBuilder`] for embedding RAM-only Blind Relays.

use std::fs;
use std::path::{Path, PathBuf};

use core_crypto::{EpochSeed, RelayId};
use mixnet_adapter::{
    MixnetBackend, MixnetError, NymMixnetMode, NymSdkBackend, NymSdkBackendConfig,
};
use rand::rngs::OsRng;
use rand::RngCore;

use crate::{BlindRelay, BlindRelayHandle, GraceEpoch, RelayConfig, RelayEpochs, RelayStats};

const RELAY_ID_FILENAME: &str = "blind_relay_id";

/// Read a previously persisted [`RelayId`] from `<storage_dir>/blind_relay_id` if present.
pub fn read_stored_relay_id(storage_dir: &Path) -> Result<Option<RelayId>, String> {
    let path = storage_dir.join(RELAY_ID_FILENAME);
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed reading stored relay id {}: {err}",
                path.display()
            ));
        }
    };
    let bytes = hex::decode(raw.trim())
        .map_err(|e| format!("invalid hex in stored relay id {}: {e}", path.display()))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        format!(
            "stored relay id {} must be 32 bytes (64 hex chars), got {}",
            path.display(),
            v.len()
        )
    })?;
    Ok(Some(RelayId::from_bytes(arr)))
}

/// Resolve and atomically persist `<storage_dir>/blind_relay_id` (`0700` dir, `0600` file).
///
/// - When `blind_relay_id` already exists and `requested` is `None` or matches the stored ID,
///   returns the stored [`RelayId`] unchanged.
/// - When `blind_relay_id` already exists and `requested` is `Some(other)` (`other != stored`),
///   returns an error unless `force_overwrite` is `true` so accidental CLI/config mistakes
///   never overwrite a published relay's identity.
pub fn resolve_persistent_relay_id(
    storage_dir: &Path,
    requested: Option<RelayId>,
    force_overwrite: bool,
) -> Result<RelayId, String> {
    fs::create_dir_all(storage_dir).map_err(|e| {
        format!(
            "failed creating relay storage dir {}: {e}",
            storage_dir.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(storage_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "failed setting 0700 permissions on relay storage dir {}: {e}",
                storage_dir.display()
            )
        })?;
    }

    let existing = read_stored_relay_id(storage_dir)?;
    let (resolved, needs_write) = match (existing, requested) {
        (Some(stored), None) => (stored, false),
        (Some(stored), Some(req)) if req == stored => (stored, false),
        (Some(stored), Some(req)) => {
            if !force_overwrite {
                return Err(format!(
                    "persistent relay storage {} already holds RelayId {stored}; refusing to overwrite with {req} (pass --force-relay-id to override)",
                    storage_dir.display()
                ));
            }
            (req, true)
        }
        (None, Some(req)) => (req, true),
        (None, None) => {
            let mut b = [0u8; 32];
            OsRng.fill_bytes(&mut b);
            (RelayId::from_bytes(b), true)
        }
    };

    if needs_write {
        let path = storage_dir.join(RELAY_ID_FILENAME);
        let tmp = storage_dir.join("blind_relay_id.tmp");
        let body = format!("{resolved}\n");
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("failed opening {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed setting 0600 on {}: {e}", tmp.display()))?;
        }
        file.write_all(body.as_bytes())
            .map_err(|e| format!("failed writing {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed syncing {}: {e}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, &path).map_err(|e| format!("failed replacing {}: {e}", path.display()))?;
    }

    Ok(resolved)
}

/// Builder for launching a standalone RAM-only [`BlindRelayNode`] on the live Nym mixnet.
#[derive(Debug, Clone)]
pub struct BlindRelayNodeBuilder {
    relay_id: Option<RelayId>,
    epoch_id: u64,
    epoch_seed: Option<EpochSeed>,
    grace_epoch: Option<GraceEpoch>,
    pow_base_bits: u8,
    pow_bucket_secs: u64,
    initial_time_secs: u64,
    max_channels: usize,
    nym_mode: NymMixnetMode,
    surbs_per_frame: u16,
    preferred_gateway: Option<String>,
    relay_storage_dir: Option<PathBuf>,
    force_relay_id: bool,
    rotate_gateway: bool,
    relay_config: Option<RelayConfig>,
}

impl Default for BlindRelayNodeBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl BlindRelayNodeBuilder {
    /// Construct a new [`BlindRelayNodeBuilder`] with production defaults (`NymMixnetMode::NymDefault`).
    pub fn new() -> Self {
        Self {
            relay_id: None,
            epoch_id: 1,
            epoch_seed: None,
            grace_epoch: None,
            pow_base_bits: 8,
            pow_bucket_secs: 60,
            initial_time_secs: 0,
            max_channels: 4096,
            nym_mode: NymMixnetMode::NymDefault,
            surbs_per_frame: NymSdkBackendConfig::default().surbs_per_frame,
            preferred_gateway: None,
            relay_storage_dir: None,
            force_relay_id: false,
            rotate_gateway: false,
            relay_config: None,
        }
    }

    /// Set a deterministic 32-byte [`RelayId`] (generated randomly if omitted).
    pub fn relay_id(mut self, relay_id: RelayId) -> Self {
        self.relay_id = Some(relay_id);
        self
    }

    /// Set the active epoch identifier (default: `1`).
    pub fn epoch_id(mut self, epoch_id: u64) -> Self {
        self.epoch_id = epoch_id;
        self
    }

    /// Set the 32-byte [`EpochSeed`] used for PoW challenge derivation (generated randomly if omitted).
    pub fn epoch_seed(mut self, epoch_seed: EpochSeed) -> Self {
        self.epoch_seed = Some(epoch_seed);
        self
    }

    /// Accept a second epoch during a cutover grace window.
    ///
    /// `expires_at_unix_secs` of `None` keeps the grace epoch active until process restart
    /// or reconfiguration. The grace `epoch_id` must differ from the primary epoch.
    pub fn grace_epoch(
        mut self,
        epoch_id: u64,
        epoch_seed: EpochSeed,
        expires_at_unix_secs: Option<u64>,
    ) -> Self {
        self.grace_epoch = Some(GraceEpoch {
            epoch_id,
            epoch_seed,
            expires_at_unix_secs,
        });
        self
    }

    /// Configure baseline BLAKE3 Hashcash PoW difficulty in leading zero bits (default: `8`).
    pub fn pow_base_bits(mut self, bits: u8) -> Self {
        self.pow_base_bits = bits;
        self
    }

    /// Configure stateless PoW time-bucket duration in seconds (default: `60`).
    pub fn pow_bucket_secs(mut self, secs: u64) -> Self {
        self.pow_bucket_secs = secs.max(1);
        self
    }

    /// Configure logical initial timestamp (seconds) for PoW bucketing fallback (default: `0`).
    pub fn initial_time_secs(mut self, secs: u64) -> Self {
        self.initial_time_secs = secs;
        self
    }

    /// Cap maximum concurrent RAM-only splicing channels (default: `4096`).
    pub fn max_channels(mut self, max_channels: usize) -> Self {
        self.max_channels = max_channels.max(1);
        self
    }

    /// Select the live Nym mixnet runtime profile (`NymDefault` vs `NymDevelopment`).
    pub fn nym_mode(mut self, mode: NymMixnetMode) -> Self {
        self.nym_mode = mode;
        self
    }

    /// Configure physical Nym Sphinx SURBs minted per logical frame (default: `1`).
    pub fn surbs_per_frame(mut self, surbs_per_frame: u16) -> Self {
        self.surbs_per_frame = surbs_per_frame.max(1);
        self
    }

    /// Request a specific Nym gateway identity (base58) when connecting the relay endpoint.
    pub fn preferred_gateway(mut self, gateway: Option<String>) -> Self {
        self.preferred_gateway = gateway;
        self
    }

    /// Persist the relay Nym identity and `blind_relay_id` under `dir`.
    ///
    /// `None` keeps the default ephemeral identity, whose Nym address changes on restart.
    /// `Some(dir)` reloads the same keys, `RelayId`, and gateway registration on the next start.
    pub fn storage_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.relay_storage_dir = dir;
        self
    }

    /// Allow overwriting an existing `<storage_dir>/blind_relay_id` when [`Self::relay_id`] differs.
    pub fn force_relay_id(mut self, force: bool) -> Self {
        self.force_relay_id = force;
        self
    }

    /// Allow migrating `<storage_dir>/gateway_registration.json` to a new Nym gateway.
    pub fn rotate_gateway(mut self, rotate: bool) -> Self {
        self.rotate_gateway = rotate;
        self
    }

    /// Provide a custom [`RelayConfig`] override for advanced tuning.
    pub fn relay_config(mut self, config: RelayConfig) -> Self {
        self.relay_config = Some(config);
        self
    }

    /// Connect a blind relay endpoint to the live Nym mixnet and spawn the RAM-only relay service.
    pub async fn build_and_start(self) -> Result<BlindRelayNode, MixnetError> {
        let requested_id = self
            .relay_id
            .or_else(|| self.relay_config.as_ref().map(|c| c.relay_id));
        let relay_id = match self.relay_storage_dir.as_deref() {
            Some(dir) => resolve_persistent_relay_id(dir, requested_id, self.force_relay_id)
                .map_err(MixnetError::Backend)?,
            None => requested_id.unwrap_or_else(|| {
                let mut b = [0u8; 32];
                OsRng.fill_bytes(&mut b);
                RelayId::from_bytes(b)
            }),
        };
        let epoch_seed = self.epoch_seed.unwrap_or_else(|| {
            let mut b = [0u8; 32];
            OsRng.fill_bytes(&mut b);
            EpochSeed::from_bytes(b)
        });

        let cfg = match self.relay_config {
            Some(mut custom) => {
                custom.relay_id = relay_id;
                custom
            }
            None => {
                let mut c = RelayConfig::new(relay_id, self.epoch_id, epoch_seed);
                c.channel_pow_policy.base_bits = self.pow_base_bits;
                c.wake_pow_policy.base_bits = self.pow_base_bits;
                c.pow_bucket_secs = self.pow_bucket_secs.max(1);
                c.initial_time_secs = self.initial_time_secs;
                c.max_channels = self.max_channels.max(1);
                c.grace_epoch = self.grace_epoch;
                c
            }
        };
        cfg.validate()
            .map_err(|e| MixnetError::Backend(e.to_string()))?;

        let active_relay_id = cfg.relay_id;

        let backend = NymSdkBackend::new(NymSdkBackendConfig {
            mixnet_mode: self.nym_mode,
            surbs_per_frame: self.surbs_per_frame.max(1),
            preferred_gateway_identity: self.preferred_gateway,
            relay_storage_dir: self.relay_storage_dir,
            rotate_relay_gateway: self.rotate_gateway,
            ..NymSdkBackendConfig::default()
        });
        let endpoint = backend.spawn_relay_endpoint(active_relay_id).await?;
        let handle = BlindRelay::spawn(cfg, endpoint);

        Ok(BlindRelayNode {
            handle,
            nym_mode: self.nym_mode,
        })
    }
}

/// Running standalone RAM-only Blind Relay node on the live Nym mixnet.
#[derive(Debug)]
pub struct BlindRelayNode {
    handle: BlindRelayHandle,
    nym_mode: NymMixnetMode,
}

impl BlindRelayNode {
    /// Start configuring a [`BlindRelayNode`] via [`BlindRelayNodeBuilder`].
    pub fn builder() -> BlindRelayNodeBuilder {
        BlindRelayNodeBuilder::new()
    }

    /// Public 32-byte [`RelayId`].
    pub fn relay_id(&self) -> RelayId {
        self.handle.relay_id()
    }

    /// Public Nym mixnet address string published in the epoch topology.
    pub fn public_nym_address(&self) -> String {
        self.handle.relay_address().as_str().to_string()
    }

    /// Active epoch identifier.
    pub fn epoch_id(&self) -> u64 {
        self.handle.epochs().epoch_id
    }

    /// Active 32-byte [`EpochSeed`].
    pub fn epoch_seed(&self) -> EpochSeed {
        self.handle.epochs().epoch_seed
    }

    /// Move the running relay to other epochs. Open channels stay, so nobody is cut off.
    pub fn set_epochs(&self, epochs: RelayEpochs) {
        self.handle.set_epochs(epochs);
    }

    /// Active [`NymMixnetMode`] (`nym-default` or `nym-development`).
    pub fn nym_mode(&self) -> NymMixnetMode {
        self.nym_mode
    }

    /// Latest aggregate operational metrics (contains zero client/peer identities).
    pub fn stats(&self) -> RelayStats {
        self.handle.stats()
    }

    /// Signal graceful shutdown without awaiting task termination.
    pub fn signal_shutdown(&self) {
        self.handle.signal_shutdown();
    }

    /// Gracefully stop the blind relay task and return final [`RelayStats`].
    pub async fn shutdown(self) -> RelayStats {
        self.handle.shutdown().await
    }
}
