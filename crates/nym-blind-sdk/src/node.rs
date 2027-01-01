//! High-level [`BlindNode`], [`BlindNodeBuilder`], and [`BlindListener`] SDK facade.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use core_crypto::{BlindedPeerId, IdentityKeypair, PeerId};
use mixnet_adapter::{
    GatewayPoolConfig, GatewaySelectionStrategy, MixnetBackend, NymMixnetMode, NymSdkBackend,
    NymSdkBackendConfig,
};
use rand::rngs::OsRng;
use transport::{
    ActiveRelaySnapshot, BlindEndpoint, BlindStream, EpochTopology, RecoveryProfile,
    RelayDescriptor, SignedTopologyManifest, Topologies, TransportConfig,
};
use wire::TrafficProfile;

use crate::error::SdkError;
use crate::keyfile::load_keyfile;
use crate::manifest::{load_manifest, verify_manifest};
use crate::mux::{MuxAcceptor, MuxConfig, MuxSession};

#[derive(Debug)]
enum IdentitySource {
    Ephemeral,
    InMemory(Box<IdentityKeypair>),
    File(PathBuf),
}

#[derive(Debug)]
enum TopologySource {
    Manifest(Box<SignedTopologyManifest>),
    File(PathBuf),
    Verified(Box<EpochTopology>),
}

type ValidatedNodeConfig = (
    IdentityKeypair,
    EpochTopology,
    Option<EpochTopology>,
    Option<u64>,
    TransportConfig,
);

/// Ergonomic builder for constructing and connecting a [`BlindNode`] on the live Nym mixnet.
#[derive(Debug)]
pub struct BlindNodeBuilder {
    identity: IdentitySource,
    topology: Option<TopologySource>,
    grace_topology: Option<EpochTopology>,
    grace_expires_at_unix_secs: Option<u64>,
    trust_authorities: Vec<PeerId>,
    min_threshold: Option<usize>,
    traffic_profile: Option<TrafficProfile>,
    enable_wake_capsule: Option<bool>,
    keepalive: Option<Option<Duration>>,
    nym_mode: NymMixnetMode,
    gateways: Option<usize>,
    surbs_per_frame: u16,
    preferred_gateway: Option<String>,
    transport_config: Option<TransportConfig>,
    recovery_profile: Option<RecoveryProfile>,
}

impl Default for BlindNodeBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl BlindNodeBuilder {
    /// Create a new [`BlindNodeBuilder`] with safe production defaults
    /// (`ephemeral_identity`, `NymMixnetMode::NymDefault`, `TrafficProfile::ElasticBulk`).
    pub fn new() -> Self {
        Self {
            identity: IdentitySource::Ephemeral,
            topology: None,
            grace_topology: None,
            grace_expires_at_unix_secs: None,
            trust_authorities: Vec::new(),
            min_threshold: None,
            traffic_profile: None,
            enable_wake_capsule: None,
            keepalive: None,
            nym_mode: NymMixnetMode::NymDefault,
            gateways: None,
            surbs_per_frame: NymSdkBackendConfig::default().surbs_per_frame,
            preferred_gateway: None,
            transport_config: None,
            recovery_profile: None,
        }
    }

    /// Use an explicit in-memory Ed25519 [`IdentityKeypair`].
    pub fn identity(mut self, keypair: IdentityKeypair) -> Self {
        self.identity = IdentitySource::InMemory(Box::new(keypair));
        self
    }

    /// Load the node's Ed25519 [`IdentityKeypair`] from a JSON keyfile on disk.
    pub fn identity_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.identity = IdentitySource::File(path.into());
        self
    }

    /// Generate a fresh ephemeral Ed25519 [`IdentityKeypair`] in RAM (zeroized on drop).
    pub fn ephemeral_identity(mut self) -> Self {
        self.identity = IdentitySource::Ephemeral;
        self
    }

    /// Supply an in-memory M-of-N [`SignedTopologyManifest`] to verify during [`Self::build`].
    pub fn topology_manifest(mut self, manifest: SignedTopologyManifest) -> Self {
        self.topology = Some(TopologySource::Manifest(Box::new(manifest)));
        self
    }

    /// Load and M-of-N verify a [`SignedTopologyManifest`] JSON file during [`Self::build`].
    pub fn topology_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.topology = Some(TopologySource::File(path.into()));
        self
    }

    /// Supply an already-verified [`EpochTopology`].
    pub fn verified_topology(mut self, topology: EpochTopology) -> Self {
        self.topology = Some(TopologySource::Verified(Box::new(topology)));
        self
    }

    /// Supply an unsigned / deterministic [`EpochTopology`].
    ///
    /// This is an explicit alias of [`Self::verified_topology`] for callers that
    /// constructed the topology with [`EpochTopology::from_unsigned`] and are not
    /// using M-of-N [`SignedTopologyManifest`] verification.
    pub fn unsigned_topology(self, topology: EpochTopology) -> Self {
        self.verified_topology(topology)
    }

    /// Accept a second epoch topology during a cutover grace window.
    ///
    /// Listen opens intro and wake slots on both epochs. Dial tries the primary
    /// epoch first and falls back to this grace topology on `PeerOffline` or timeout.
    pub fn grace_topology(mut self, topology: EpochTopology) -> Self {
        self.grace_topology = Some(topology);
        self
    }

    /// Unix timestamp after which [`Self::grace_topology`] is ignored.
    pub fn grace_expires_at_unix_secs(mut self, expires_at_unix_secs: u64) -> Self {
        self.grace_expires_at_unix_secs = Some(expires_at_unix_secs);
        self
    }

    /// Pin trusted Ed25519 directory authority public keys for strict root-of-trust verification.
    pub fn trust_authorities(mut self, pubkeys: impl IntoIterator<Item = PeerId>) -> Self {
        self.trust_authorities = pubkeys.into_iter().collect();
        self
    }

    /// Require at least `min_threshold` valid signatures from [`Self::trust_authorities`].
    pub fn min_threshold(mut self, min_threshold: usize) -> Self {
        self.min_threshold = Some(min_threshold);
        self
    }

    /// Set the default [`TrafficProfile`] (`ElasticBulk` or `ConstantRate`).
    pub fn traffic_profile(mut self, profile: TrafficProfile) -> Self {
        self.traffic_profile = Some(profile);
        self
    }

    /// Enable or disable automatic offline-to-online `WakeCapsule` deposit across `k = 3` HRW relays.
    pub fn enable_wake_capsule(mut self, enabled: bool) -> Self {
        self.enable_wake_capsule = Some(enabled);
        self
    }

    /// Set how long a connection may hear nothing before it asks the peer for a sign of life
    /// (default 5 minutes). If no answer comes, the connection ends with an error.
    ///
    /// `None` turns this off: an idle connection then does not notice when the peer crashes.
    pub fn keepalive(mut self, interval: Option<Duration>) -> Self {
        self.keepalive = Some(interval);
        self
    }

    /// Select the live Nym mixnet runtime profile (`NymDefault` vs `NymDevelopment`).
    pub fn nym_mode(mut self, mode: NymMixnetMode) -> Self {
        self.nym_mode = mode;
        self
    }

    /// Configure the number of concurrent ephemeral Nym gateway clients in `GatewayPool`
    /// (minimum and default `1`).
    pub fn gateways(mut self, gateways: usize) -> Self {
        self.gateways = Some(gateways.max(1));
        self
    }

    /// Configure physical Nym Sphinx SURBs minted per logical `1,544 B` frame (minimum `1`).
    pub fn surbs_per_frame(mut self, surbs_per_frame: u16) -> Self {
        self.surbs_per_frame = surbs_per_frame.max(1);
        self
    }

    /// Request a specific Nym gateway identity (base58) when bootstrapping ephemeral clients.
    pub fn preferred_gateway(mut self, gateway: Option<String>) -> Self {
        self.preferred_gateway = gateway;
        self
    }

    /// Provide a full [`TransportConfig`] for advanced low-level tuning.
    ///
    /// Explicit builder calls such as [`Self::traffic_profile`], [`Self::enable_wake_capsule`],
    /// [`Self::keepalive`], [`Self::recovery_profile`], and [`Self::gateways`] override the corresponding fields on `config`.
    pub fn transport_config(mut self, config: TransportConfig) -> Self {
        self.transport_config = Some(config);
        self
    }

    /// Select the tail-latency and packet-loss recovery profile ([`RecoveryProfile`]).
    ///
    /// Defaults to [`RecoveryProfile::Standard`].
    pub fn recovery_profile(mut self, profile: RecoveryProfile) -> Self {
        self.recovery_profile = Some(profile);
        self
    }

    pub(crate) fn validate_offline(&self) -> Result<ValidatedNodeConfig, SdkError> {
        let identity = match &self.identity {
            IdentitySource::Ephemeral => IdentityKeypair::generate(&mut OsRng),
            IdentitySource::InMemory(kp) => (**kp).clone(),
            IdentitySource::File(path) => load_keyfile(path)?,
        };

        let topo_src = self.topology.as_ref().ok_or_else(|| {
            SdkError::Config(
                "missing epoch topology: call `.topology_file(...)`, `.topology_manifest(...)`, `.verified_topology(...)`, or `.unsigned_topology(...)`"
                    .to_string(),
            )
        })?;

        let topology = match topo_src {
            TopologySource::Manifest(m) => {
                verify_manifest(m, &self.trust_authorities, self.min_threshold)?
            }
            TopologySource::File(path) => {
                let m = load_manifest(path)?;
                verify_manifest(&m, &self.trust_authorities, self.min_threshold)?
            }
            TopologySource::Verified(t) => (**t).clone(),
        };

        let mut cfg = self.transport_config.clone().unwrap_or_default();
        if let Some(profile) = self.traffic_profile {
            profile
                .validate()
                .map_err(|e| SdkError::Config(format!("invalid traffic profile: {e}")))?;
            cfg.default_profile = profile;
        }
        if let Some(wake) = self.enable_wake_capsule {
            cfg.enable_wake_capsule_fallback = wake;
        }
        if let Some(interval) = self.keepalive {
            cfg.keepalive_interval = interval;
        }
        if let Some(gw_count) = self.gateways {
            cfg.gateway_pool = GatewayPoolConfig {
                pool_size: gw_count.max(1),
                strategy: GatewaySelectionStrategy::RoundRobin,
            };
        }
        if let Some(rec_profile) = self.recovery_profile {
            cfg.recovery_profile = rec_profile;
        }

        if let Some(grace) = self.grace_topology.as_ref() {
            if grace.epoch_id() == topology.epoch_id() {
                return Err(SdkError::Config(
                    "grace epoch_id must differ from the primary epoch_id".to_string(),
                ));
            }
        }

        Ok((
            identity,
            topology,
            self.grace_topology.clone(),
            self.grace_expires_at_unix_secs,
            cfg,
        ))
    }

    /// Verify the epoch topology, bootstrap ephemeral Nym mixnet gateway clients, and build [`BlindNode`].
    pub async fn build(self) -> Result<BlindNode, SdkError> {
        let (identity, topology, grace_topology, grace_expires_at_unix_secs, cfg) =
            self.validate_offline()?;
        let backend: Arc<dyn MixnetBackend> = NymSdkBackend::new(NymSdkBackendConfig {
            mixnet_mode: self.nym_mode,
            surbs_per_frame: self.surbs_per_frame.max(1),
            preferred_gateway_identity: self.preferred_gateway,
            ..NymSdkBackendConfig::default()
        });

        let recovery_profile = cfg.recovery_profile;
        let endpoint = BlindEndpoint::new_with_grace(
            identity,
            topology,
            grace_topology,
            grace_expires_at_unix_secs,
            backend,
            cfg,
        )
        .await?;
        Ok(BlindNode {
            endpoint,
            nym_mode: self.nym_mode,
            recovery_profile,
        })
    }
}

/// High-level mutually anonymous P2P endpoint running on the live Nym mixnet.
#[derive(Debug)]
pub struct BlindNode {
    endpoint: BlindEndpoint,
    nym_mode: NymMixnetMode,
    recovery_profile: RecoveryProfile,
}

impl BlindNode {
    /// Start configuring a new [`BlindNode`] via [`BlindNodeBuilder`].
    pub fn builder() -> BlindNodeBuilder {
        BlindNodeBuilder::new()
    }

    /// Local long-term Ed25519 [`PeerId`].
    pub fn peer_id(&self) -> PeerId {
        self.endpoint.peer_id()
    }

    /// Active verified [`EpochTopology`].
    pub fn topology(&self) -> EpochTopology {
        self.endpoint.topology()
    }

    /// Move to other topologies, usually those of the next epoch. Open streams go on, and a
    /// listener can be reached in the new epoch from then on.
    pub fn set_topologies(&self, topologies: Topologies) {
        self.endpoint.set_topologies(topologies);
    }

    /// Active [`NymMixnetMode`] (`nym-default` or `nym-development`).
    pub fn nym_mode(&self) -> NymMixnetMode {
        self.nym_mode
    }

    /// Active [`RecoveryProfile`] (`standard`, `interactive`, or `constant-rate-cover-fec`).
    pub fn recovery_profile(&self) -> RecoveryProfile {
        self.recovery_profile
    }

    /// Register blinded `OpenIntro` slots across `k = 3` deterministic HRW relays and
    /// begin accepting incoming [`BlindStream`]s (including offline `WakeCapsule` handoffs).
    pub async fn listen(&self) -> Result<BlindListener, SdkError> {
        let inner = self.endpoint.listen().await?;
        Ok(BlindListener { inner })
    }

    /// Dial `peer_id` over disjoint `Tx != Rx` blind relays using the node's default [`TrafficProfile`].
    pub async fn dial(&self, peer_id: PeerId) -> Result<BlindStream, SdkError> {
        self.endpoint.dial(peer_id).await.map_err(SdkError::from)
    }

    /// Dial `peer_id` with a per-connection [`TrafficProfile`] override.
    pub async fn dial_with_profile(
        &self,
        peer_id: PeerId,
        profile: TrafficProfile,
    ) -> Result<BlindStream, SdkError> {
        self.endpoint
            .dial_with_profile(peer_id, profile, Vec::new())
            .await
            .map_err(SdkError::from)
    }

    /// Dial `peer_id` and immediately launch a client-side [`MuxSession`] so multiple concurrent
    /// logical [`crate::mux::MuxStream`]s share a single mutually anonymous [`BlindStream`].
    pub async fn dial_mux(&self, peer_id: PeerId, cfg: MuxConfig) -> Result<MuxSession, SdkError> {
        let stream = self.dial(peer_id).await?;
        Ok(MuxSession::spawn_client(stream, cfg))
    }

    /// Gracefully tear down active sessions, send authenticated `CloseChannel` frames to relays,
    /// and disconnect all ephemeral Nym gateway clients.
    pub async fn shutdown(self) -> Result<(), SdkError> {
        self.endpoint.shutdown().await;
        Ok(())
    }
}

/// Listener accepting incoming mutually anonymous [`BlindStream`] connections at `k = 3` HRW relays.
#[derive(Debug)]
pub struct BlindListener {
    inner: transport::BlindListener,
}

impl BlindListener {
    /// Local long-term Ed25519 [`PeerId`].
    pub fn local_peer_id(&self) -> PeerId {
        self.inner.local_peer_id()
    }

    /// Epoch-blinded [`BlindedPeerId`] of the epoch in which the listener started.
    pub fn blinded_peer_id(&self) -> BlindedPeerId {
        self.inner.blinded_peer_id()
    }

    /// The `k = 3` deterministic HRW rendezvous relays of the epoch in which the listener started.
    pub fn rendezvous_relays(&self) -> &[RelayDescriptor] {
        self.inner.rendezvous_relays()
    }

    /// Accept the next mutually authenticated, disjoint (`Tx ∩ Rx = ∅`) [`BlindStream`].
    pub async fn accept(&mut self) -> Result<BlindStream, SdkError> {
        self.inner.accept().await.map_err(SdkError::from)
    }

    /// Accept the next incoming [`BlindStream`] and wrap it in a server-side [`MuxSession`] + [`MuxAcceptor`],
    /// returning `(remote_peer_id, relay_snapshot, mux_session, mux_acceptor)`.
    pub async fn accept_mux(
        &mut self,
        cfg: MuxConfig,
    ) -> Result<(PeerId, ActiveRelaySnapshot, MuxSession, MuxAcceptor), SdkError> {
        let stream = self.accept().await?;
        let remote = stream.remote_peer_id();
        let snapshot = stream.active_relay_snapshot();
        let (session, acceptor) = MuxSession::spawn_server(stream, cfg);
        Ok((remote, snapshot, session, acceptor))
    }
}
