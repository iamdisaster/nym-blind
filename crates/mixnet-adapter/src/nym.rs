//! Live Nym mixnet backend powered by `nym-sdk 4.0`.
//!
//! # Sphinx Packet Fragmentation & SURB-Per-Frame Multiplier
//!
//! Each `FixedWireFrame` is padded to exactly 1544 bytes,
//! so an outer `RelayMessage::ForwardCell` encodes to 1579 bytes. With the 2-byte
//! anonymous-send prefix the peer-to-relay payload is 1581 bytes, which is the
//! measured maximum that fits in one Nym 4.0 RegularPacket when no SURBs are
//! attached to that message. The relay SURB reply is 1579 bytes and also fits in
//! one packet (measured reply maximum: 1601 bytes). One overlay cell therefore
//! consumes one Sphinx packet and one physical reply SURB per hop.
//!
//! [`NymSdkBackendConfig::surbs_per_frame`] (default: `1`) scales each logical
//! `reply_surbs` batch requested by the transport layer into the corresponding
//! physical reply SURBs minted by `nym-sdk`, plus
//! a one-time per-relay initial reserve and
//! [`NymSdkBackendConfig::extra_surb_headroom`] so relays stay above their
//! reserved SURB floor and can use `nym-client-core`'s automatic
//! `AdditionalSurbsRequest` protocol without hitting `available: 0`.
//!
//! # Type-Level Blindness Over Live Nym
//!
//! - [`MixnetClient::send_anonymous`] NEVER puts the sender's Nym address in a message. A message
//!   with reply SURBs carries a random [`nym_sdk::mixnet::AnonymousSenderTag`], which stays the
//!   same for one client and one relay. A message without reply SURBs carries no tag, so the
//!   relay cannot tell which client sent it.
//! - [`BlindRelayEndpoint::recv_blind`] wraps each received opaque 16-byte
//!   [`nym_sdk::mixnet::AnonymousSenderTag`] inside non-`Clone`, single-use [`ReplySurb`]
//!   handles and NEVER exposes any client [`nym_sdk::mixnet::Recipient`].
//! - [`BlindRelayEndpoint::reply_with_surb`] consumes [`ReplySurb`] by value and invokes
//!   [`nym_sdk::mixnet::MixnetMessageSender::send_reply`].

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use core_crypto::RelayId;
use nym_sdk::mixnet::{
    AnonymousSenderTag, EmptyReplyStorage, Ephemeral, InputMessage, MixnetClient as NymClient,
    MixnetClientBuilder, MixnetClientSender, MixnetClientStorage, MixnetMessageSender, Recipient,
    TransmissionLane,
};
use nym_sdk::DebugConfig;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tracing::{debug, info, warn};

use crate::error::MixnetError;
use crate::traits::{BlindRelayEndpoint, MixnetBackend, MixnetClient};
use crate::types::{BlindInboundPacket, GatewayId, MixnetAddress, ReplySurb};

const INBOX_CAPACITY: usize = 512;
const MAX_LOGICAL_SURBS_PER_PACKET: u16 = 256;
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_MAX_ATTEMPTS: usize = 3;

/// Reserved physical reply SURBs kept on blind relays for `nym-client-core`'s
/// built-in `ReceiverReplyController` automatic `AdditionalSurbsRequest` loop.
///
/// Must be `>= 4` because `nym-client-core`'s `get_reply_surb` checks `< min_surb_threshold`
/// and `request_additional_reply_surbs` spends 1 reserved SURB per request (plus possible
/// retransmissions). Keeping 4 reserved prevents `available: 0 required: 1` lockout.
pub(crate) const RELAY_MIN_SURB_THRESHOLD: usize = 4;
pub(crate) const RELAY_MAX_SURB_THRESHOLD: usize = 256;
const RELAY_SURB_THRESHOLD_BUFFER: usize = 4;
const RELAY_MIN_SURB_REQUEST_SIZE: u32 = 12;
const RELAY_MAX_SURB_REQUEST_SIZE: u32 = 24;
const RELAY_INITIAL_SURB_RESERVE: u32 = 14;

/// Minimum Nym mainnet node/gateway performance score (0..=100) used in
/// [`NymMixnetMode::NymDevelopment`].
const MIN_NYM_NODE_PERFORMANCE: u8 = 90;

/// Runtime operating mode for [`NymSdkBackend`] (`nym-sdk 4.0.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NymMixnetMode {
    /// Production default (`nym-default`): runs with **100% stock `nym-sdk 4.0.0`
    /// defaults** (`DebugConfig::default()`) for all traffic, client-side main Poisson
    /// packet distribution (`disable_main_poisson_packet_distribution = false`),
    /// `message_sending_average_delay`, `loop_cover_traffic_average_delay`, topology,
    /// and `acknowledgements` settings — preserving the exact official Nym mixnet
    /// anonymity profile.
    ///
    /// Blind relays apply only the RAM-only `RelayEphemeralStorage` / `reply_surbs`
    /// threshold wiring required so `EmptyReplyStorage` does not stall anonymous replies.
    #[default]
    NymDefault,
    /// Local multi-process development & fast testing mode (`nym-development`):
    /// preserves 3-hop Nym Sphinx mixing and 2s loop cover traffic while disabling
    /// client-side main Poisson packet pacing (`disable_main_poisson_packet_distribution = true`)
    /// and filtering to `>= 90` node/gateway performance for faster local testing
    /// (reduced entry-hop burst hiding).
    NymDevelopment,
}

impl NymMixnetMode {
    /// Canonical CLI / environment variable identifier (`nym-default` or `nym-development`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NymDefault => "nym-default",
            Self::NymDevelopment => "nym-development",
        }
    }
}

impl fmt::Display for NymMixnetMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NymMixnetMode {
    type Err = MixnetError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "nym-default" => Ok(Self::NymDefault),
            "nym-development" => Ok(Self::NymDevelopment),
            other => Err(MixnetError::Backend(format!(
                "invalid Nym mixnet mode '{other}': expected 'nym-default' or 'nym-development'"
            ))),
        }
    }
}

/// Build a Nym 4.0 `DebugConfig` for the requested [`NymMixnetMode`].
///
/// - [`NymMixnetMode::NymDefault`]: preserves 100% stock `DebugConfig::default()` across
///   all traffic, Poisson distribution, cover traffic, topology, and acknowledgement
///   parameters, setting only the RAM-only blind relay `reply_surbs` thresholds when
///   `is_relay == true` so `EmptyReplyStorage` does not stall replies.
/// - [`NymMixnetMode::NymDevelopment`]: applies local development/testing tuning
///   (`disable_main_poisson_packet_distribution = true`, 2s loop cover traffic, `>= 90`
///   node/gateway performance filter, `ack_wait_addition = 2.5s`, `forget_me = true`).
fn build_nym_debug_config(mode: NymMixnetMode, is_relay: bool) -> DebugConfig {
    let mut debug_cfg = DebugConfig::default();

    if mode == NymMixnetMode::NymDevelopment {
        debug_cfg.topology.minimum_mixnode_performance = MIN_NYM_NODE_PERFORMANCE;
        debug_cfg.topology.minimum_gateway_performance = MIN_NYM_NODE_PERFORMANCE;
        debug_cfg.traffic.disable_main_poisson_packet_distribution = true;
        debug_cfg.cover_traffic.loop_cover_traffic_average_delay = Duration::from_secs(2);
        debug_cfg.acknowledgements.ack_wait_addition = Duration::from_millis(2_500);
        debug_cfg.forget_me = true.into();
    }

    if is_relay {
        debug_cfg.reply_surbs.minimum_reply_surb_storage_threshold = RELAY_MIN_SURB_THRESHOLD;
        debug_cfg.reply_surbs.maximum_reply_surb_storage_threshold = RELAY_MAX_SURB_THRESHOLD;
        debug_cfg.reply_surbs.minimum_reply_surb_threshold_buffer = RELAY_SURB_THRESHOLD_BUFFER;
        debug_cfg.reply_surbs.minimum_reply_surb_request_size = RELAY_MIN_SURB_REQUEST_SIZE;
        debug_cfg.reply_surbs.maximum_reply_surb_request_size = RELAY_MAX_SURB_REQUEST_SIZE;
    }

    debug_cfg
}

/// In-memory ephemeral Nym storage that configures `EmptyReplyStorage::min_surb_threshold`
/// to [`RELAY_MIN_SURB_THRESHOLD`] (`4`) instead of `nym-sdk`'s hardcoded `20`.
///
/// `nym-sdk`'s `Ephemeral::default()` uses `EmptyReplyStorage::default()` (`min = 20`),
/// which ignores `DebugConfig::reply_surbs.minimum_reply_surb_storage_threshold`. Setting
/// `min = 4` allows compact control ACKs to be sent immediately while reserving 4 SURBs for
/// `ReceiverReplyController`'s automatic `AdditionalSurbsRequest` loop.
#[derive(Clone)]
struct RelayEphemeralStorage {
    inner: Ephemeral,
    reply_store: EmptyReplyStorage,
}

impl RelayEphemeralStorage {
    fn new(min_surb_threshold: usize, max_surb_threshold: usize) -> Self {
        Self {
            inner: Ephemeral::default(),
            reply_store: EmptyReplyStorage {
                min_surb_threshold,
                max_surb_threshold,
            },
        }
    }
}

impl MixnetClientStorage for RelayEphemeralStorage {
    type KeyStore = <Ephemeral as MixnetClientStorage>::KeyStore;
    type ReplyStore = EmptyReplyStorage;
    type CredentialStore = <Ephemeral as MixnetClientStorage>::CredentialStore;
    type GatewaysDetailsStore = <Ephemeral as MixnetClientStorage>::GatewaysDetailsStore;

    fn into_runtime_stores(
        self,
    ) -> (
        Self::ReplyStore,
        Self::CredentialStore,
        Self::GatewaysDetailsStore,
    ) {
        let (_, cred, gw) = self.inner.into_runtime_stores();
        (self.reply_store, cred, gw)
    }

    fn key_store(&self) -> &Self::KeyStore {
        self.inner.key_store()
    }

    fn reply_store(&self) -> &Self::ReplyStore {
        &self.reply_store
    }

    fn credential_store(&self) -> &Self::CredentialStore {
        self.inner.credential_store()
    }

    fn gateway_details_store(&self) -> &Self::GatewaysDetailsStore {
        self.inner.gateway_details_store()
    }
}

/// Tuning parameters for the live [`NymSdkBackend`].
#[derive(Debug, Clone)]
pub struct NymSdkBackendConfig {
    /// Nym mixnet runtime profile (`nym-default` stock anonymity vs `nym-development` fast local dev).
    pub mixnet_mode: NymMixnetMode,
    /// Physical Nym Sphinx SURBs minted per logical frame credit.
    ///
    /// Default is `1`: a 1579-byte `RelayMessage::ForwardCell` fits in one Nym 4.0
    /// `RegularPacket` (max repliable payload 1581 B including the 2-byte prefix).
    pub surbs_per_frame: u16,
    /// Extra physical SURBs appended whenever `reply_surbs > 0` to absorb control/ack
    /// reply fragmentation headroom on the live Nym mixnet.
    pub extra_surb_headroom: u16,
    /// Optional explicit Nym gateway identity (base58) to request when connecting.
    pub preferred_gateway_identity: Option<String>,
    /// Directory that stores a persistent relay Nym identity.
    ///
    /// `None` keeps the relay ephemeral: keys and gateway registration live in RAM
    /// and the published Nym address changes on every restart. `Some(dir)` loads or
    /// creates on-disk keys and gateway registration so the same Nym address returns
    /// after a restart. Reply SURBs stay in RAM. Peer clients stay ephemeral either way.
    pub relay_storage_dir: Option<PathBuf>,
    /// Allow migrating a persistent relay storage directory to a different Nym gateway
    /// (changes the `@<gateway>` suffix of the relay's public Nym address).
    pub rotate_relay_gateway: bool,
}

impl Default for NymSdkBackendConfig {
    fn default() -> Self {
        Self {
            mixnet_mode: NymMixnetMode::NymDefault,
            surbs_per_frame: 1,
            extra_surb_headroom: 4,
            preferred_gateway_identity: None,
            relay_storage_dir: None,
            rotate_relay_gateway: false,
        }
    }
}

/// Live Nym mixnet backend powered by ephemeral `nym-sdk 4.0` clients.
#[derive(Debug)]
pub struct NymSdkBackend {
    config: NymSdkBackendConfig,
    next_gateway_id: AtomicU64,
}

impl NymSdkBackend {
    /// Construct a new [`NymSdkBackend`] wrapped in `Arc`.
    pub fn new(config: NymSdkBackendConfig) -> Arc<Self> {
        if config.mixnet_mode == NymMixnetMode::NymDevelopment {
            warn!(
                mode = %config.mixnet_mode,
                "nym-development mode selected: client-side Poisson burst hiding is disabled (`disable_main_poisson_packet_distribution = true`); intended for development/testing only — use `nym-default` in production"
            );
        }
        Arc::new(Self {
            config,
            next_gateway_id: AtomicU64::new(1),
        })
    }

    /// Return active backend tuning parameters.
    pub fn config(&self) -> &NymSdkBackendConfig {
        &self.config
    }

    async fn connect_ephemeral(&self, is_relay: bool) -> Result<NymClient, MixnetError> {
        let mut last_err = MixnetError::Backend("failed connecting to Nym mixnet".to_string());
        let mixnet_mode = self.config.mixnet_mode;

        for attempt in 1..=CONNECT_MAX_ATTEMPTS {
            let fut = async {
                let debug_cfg = build_nym_debug_config(mixnet_mode, is_relay);
                if is_relay {
                    if let Some(dir) = self.config.relay_storage_dir.clone() {
                        self.connect_persistent_relay(dir, debug_cfg).await
                    } else {
                        let storage = RelayEphemeralStorage::new(
                            RELAY_MIN_SURB_THRESHOLD,
                            RELAY_MAX_SURB_THRESHOLD,
                        );
                        let mut builder =
                            MixnetClientBuilder::new_with_storage(storage).debug_config(debug_cfg);
                        if let Some(ref gw) = self.config.preferred_gateway_identity {
                            builder = builder.request_gateway(gw.clone());
                        }
                        let disconnected = builder.build().map_err(|e| {
                            MixnetError::Backend(format!("failed building nym relay client: {e}"))
                        })?;
                        disconnected.connect_to_mixnet().await.map_err(|e| {
                            MixnetError::Backend(format!(
                                "failed connecting relay to Nym mixnet: {e}"
                            ))
                        })
                    }
                } else {
                    let mut builder = MixnetClientBuilder::new_ephemeral().debug_config(debug_cfg);
                    if let Some(ref gw) = self.config.preferred_gateway_identity {
                        builder = builder.request_gateway(gw.clone());
                    }
                    let disconnected = builder.build().map_err(|e| {
                        MixnetError::Backend(format!("failed building nym client: {e}"))
                    })?;
                    disconnected.connect_to_mixnet().await.map_err(|e| {
                        MixnetError::Backend(format!("failed connecting to Nym mixnet: {e}"))
                    })
                }
            };

            match tokio::time::timeout(CONNECT_ATTEMPT_TIMEOUT, fut).await {
                Ok(Ok(client)) => return Ok(client),
                Ok(Err(err)) => {
                    warn!(attempt, error = %err, "nym-sdk connect attempt failed; retrying");
                    last_err = err;
                }
                Err(_) => {
                    warn!(
                        attempt,
                        timeout_secs = CONNECT_ATTEMPT_TIMEOUT.as_secs(),
                        "nym-sdk gateway connect timed out; retrying with fresh gateway"
                    );
                    last_err = MixnetError::Backend(format!(
                        "timed out connecting to Nym gateway after {}s",
                        CONNECT_ATTEMPT_TIMEOUT.as_secs()
                    ));
                }
            }
        }

        Err(last_err)
    }

    async fn connect_persistent_relay(
        &self,
        dir: PathBuf,
        debug_cfg: DebugConfig,
    ) -> Result<NymClient, MixnetError> {
        crate::relay_storage::check_or_prepare_gateway_persistence(
            &dir,
            self.config.preferred_gateway_identity.as_deref(),
            self.config.rotate_relay_gateway,
            true,
        )
        .map_err(MixnetError::Backend)?;
        let storage = crate::relay_storage::RelayPersistentStorage::open(&dir)
            .await
            .map_err(MixnetError::Backend)?;
        let mut builder = MixnetClientBuilder::new_with_storage(storage).debug_config(debug_cfg);
        if let Some(ref gw) = self.config.preferred_gateway_identity {
            builder = builder.request_gateway(gw.clone());
        }
        let disconnected = builder.build().map_err(|e| {
            MixnetError::Backend(format!("failed building persistent nym relay client: {e}"))
        })?;
        disconnected.connect_to_mixnet().await.map_err(|e| {
            MixnetError::Backend(format!(
                "failed connecting persistent relay to Nym mixnet: {e}"
            ))
        })
    }
}

struct NymMixnetClient {
    gateway_id: GatewayId,
    sender: MixnetClientSender,
    surbs_per_frame: u16,
    extra_surb_headroom: u16,
    /// Relays whose per-`AnonymousSenderTag` SURB pool has already been seeded with
    /// [`RELAY_INITIAL_SURB_RESERVE`] so subsequent compact control messages avoid
    /// multi-fragment SURB bloat.
    seeded_relays: StdMutex<HashSet<MixnetAddress>>,
    inbox_rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    shutdown_tx: AsyncMutex<Option<oneshot::Sender<()>>>,
    closed: AtomicBool,
}

impl fmt::Debug for NymMixnetClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NymMixnetClient")
            .field("gateway_id", &self.gateway_id)
            .field("surbs_per_frame", &self.surbs_per_frame)
            .field("extra_surb_headroom", &self.extra_surb_headroom)
            .finish_non_exhaustive()
    }
}

/// Neither form carries our Nym address.
///
/// An anonymous message carries a random sender tag, also with 0 SURBs. The tag is the same in
/// all messages of this client to this relay, so the relay can tell that they belong together.
/// It is needed only to answer with the SURBs. Without SURBs, a regular message is sent, which
/// is nothing but the payload.
fn outbound_message(relay: Recipient, data: Vec<u8>, surbs: u32) -> InputMessage {
    let lane = TransmissionLane::General;
    if surbs == 0 {
        InputMessage::new_regular(relay, data, lane, None)
    } else {
        InputMessage::new_anonymous(relay, data, surbs, lane, None)
    }
}

#[async_trait]
impl MixnetClient for NymMixnetClient {
    fn gateway_id(&self) -> GatewayId {
        self.gateway_id
    }

    async fn send_anonymous(
        &self,
        recipient: &MixnetAddress,
        payload: Vec<u8>,
        reply_surbs: u16,
    ) -> Result<(), MixnetError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(MixnetError::EndpointDisconnected);
        }

        let target = Recipient::try_from_base58_string(recipient.as_str())
            .map_err(|_| MixnetError::UnknownEndpoint(recipient.clone()))?;

        // Prepend the 2-byte logical SURB credit count so the receiving NymBlindRelayEndpoint
        // can mint matching affine `ReplySurb` capabilities bound to our `AnonymousSenderTag`.
        let mut framed = Vec::with_capacity(2 + payload.len());
        framed.extend_from_slice(&reply_surbs.to_be_bytes());
        framed.extend_from_slice(&payload);

        let is_first_for_relay = reply_surbs > 0
            && self
                .seeded_relays
                .lock()
                .map(|set| !set.contains(recipient))
                .unwrap_or(true);

        let physical_surbs = if reply_surbs == 0 {
            0u32
        } else {
            // 1 physical SURB backs the compact 1-fragment relay ACK (OpenChannelAck,
            // ReplenishSurbsAck, OpenIntroAck, DeliverIntroAck, PollWakeResponse); each
            // additional logical credit backs a 1579-byte ForwardCell (`surbs_per_frame = 1`
            // Nym 4.0 RegularPacket).
            // On first contact with a relay, include `RELAY_INITIAL_SURB_RESERVE` (6) so
            // the relay's `ReceivedReplySurbsMap` immediately stays above `min_surb_threshold`
            // (4) and forwards every reply in 0ms without parking in `pending_replies`.
            let reserve = if is_first_for_relay {
                RELAY_INITIAL_SURB_RESERVE
            } else {
                u32::from(self.extra_surb_headroom)
            };
            u32::from(reply_surbs - 1)
                .saturating_mul(u32::from(self.surbs_per_frame.max(1)))
                .saturating_add(1)
                .saturating_add(reserve)
        };

        self.sender
            .send(outbound_message(target, framed, physical_surbs))
            .await
            .map_err(|e| MixnetError::Backend(format!("nym send_message failed: {e}")))?;

        if is_first_for_relay {
            if let Ok(mut set) = self.seeded_relays.lock() {
                set.insert(recipient.clone());
            }
        }
        Ok(())
    }

    async fn recv(&self) -> Result<Vec<u8>, MixnetError> {
        let mut rx = self.inbox_rx.lock().await;
        rx.recv().await.ok_or(MixnetError::ChannelClosed)
    }

    async fn close(&self) -> Result<(), MixnetError> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Some(tx) = self.shutdown_tx.lock().await.take() {
                let _ = tx.send(());
            }
        }
        Ok(())
    }
}

struct NymBlindRelayEndpoint {
    relay_address: MixnetAddress,
    sender: MixnetClientSender,
    inbox_rx: AsyncMutex<mpsc::Receiver<BlindInboundPacket>>,
    _shutdown_tx: oneshot::Sender<()>,
}

impl fmt::Debug for NymBlindRelayEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NymBlindRelayEndpoint")
            .field("relay_address", &self.relay_address)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl BlindRelayEndpoint for NymBlindRelayEndpoint {
    fn relay_address(&self) -> MixnetAddress {
        self.relay_address.clone()
    }

    async fn recv_blind(&self) -> Result<BlindInboundPacket, MixnetError> {
        let mut rx = self.inbox_rx.lock().await;
        rx.recv().await.ok_or(MixnetError::ChannelClosed)
    }

    async fn reply_with_surb(&self, surb: ReplySurb, payload: Vec<u8>) -> Result<(), MixnetError> {
        let tag = AnonymousSenderTag::from(surb.nym_tag());
        self.sender
            .send_reply(tag, payload)
            .await
            .map_err(|e| MixnetError::Backend(format!("nym send_reply failed: {e}")))
    }
}

#[async_trait]
impl MixnetBackend for NymSdkBackend {
    async fn spawn_client(
        &self,
        gateway_hint: Option<GatewayId>,
    ) -> Result<Arc<dyn MixnetClient>, MixnetError> {
        let mut client = self.connect_ephemeral(false).await?;
        let sender = client.split_sender();
        let gateway_id = gateway_hint.unwrap_or_else(|| {
            GatewayId::new(self.next_gateway_id.fetch_add(1, Ordering::Relaxed))
        });

        info!(
            %gateway_id,
            mode = %self.config.mixnet_mode,
            "connected ephemeral nym-sdk client to live Nym mixnet"
        );

        let (inbox_tx, inbox_rx) = mpsc::channel(INBOX_CAPACITY);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    batch = client.wait_for_messages() => {
                        let Some(messages) = batch else {
                            break;
                        };
                        for reconstructed in messages {
                            if inbox_tx.send(reconstructed.message).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            debug!(%gateway_id, "disconnecting ephemeral nym-sdk client");
            client.disconnect().await;
        });

        Ok(Arc::new(NymMixnetClient {
            gateway_id,
            sender,
            surbs_per_frame: self.config.surbs_per_frame,
            extra_surb_headroom: self.config.extra_surb_headroom,
            seeded_relays: StdMutex::new(HashSet::new()),
            inbox_rx: AsyncMutex::new(inbox_rx),
            shutdown_tx: AsyncMutex::new(Some(shutdown_tx)),
            closed: AtomicBool::new(false),
        }))
    }

    async fn spawn_relay_endpoint(
        &self,
        relay_id: RelayId,
    ) -> Result<Arc<dyn BlindRelayEndpoint>, MixnetError> {
        let mut client = self.connect_ephemeral(true).await?;
        let relay_address = MixnetAddress::new(client.nym_address().to_string());
        let sender = client.split_sender();

        info!(
            %relay_id,
            mode = %self.config.mixnet_mode,
            "connected blind relay endpoint to live Nym mixnet"
        );

        let (inbox_tx, inbox_rx) = mpsc::channel(INBOX_CAPACITY);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            let mut surb_seq: u32 = 0;
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    batch = client.wait_for_messages() => {
                        let Some(messages) = batch else {
                            break;
                        };
                        for reconstructed in messages {
                            if reconstructed.message.len() < 2 {
                                continue;
                            }
                            let logical_count = u16::from_be_bytes([
                                reconstructed.message[0],
                                reconstructed.message[1],
                            ])
                            .min(MAX_LOGICAL_SURBS_PER_PACKET);
                            let payload = reconstructed.message[2..].to_vec();

                            let mut reply_surbs = Vec::new();
                            if let Some(tag) = reconstructed.sender_tag {
                                let tag_bytes = tag.to_bytes();
                                reply_surbs.reserve(usize::from(logical_count));
                                for _ in 0..logical_count {
                                    surb_seq = surb_seq.wrapping_add(1);
                                    reply_surbs.push(ReplySurb::from_nym_tag(tag_bytes, surb_seq));
                                }
                            }

                            if inbox_tx
                                .send(BlindInboundPacket {
                                    payload,
                                    reply_surbs,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
            warn!(%relay_id, "disconnecting nym-sdk blind relay endpoint");
            client.disconnect().await;
        });

        Ok(Arc::new(NymBlindRelayEndpoint {
            relay_address,
            sender,
            inbox_rx: AsyncMutex::new(inbox_rx),
            _shutdown_tx: shutdown_tx,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_backend_config_uses_nym_default_mode() {
        assert_eq!(NymMixnetMode::default(), NymMixnetMode::NymDefault);
        let cfg = NymSdkBackendConfig::default();
        assert_eq!(cfg.mixnet_mode, NymMixnetMode::NymDefault);
        let backend = NymSdkBackend::new(cfg);
        assert_eq!(backend.config().mixnet_mode, NymMixnetMode::NymDefault);
    }

    #[test]
    fn nym_mixnet_mode_parsing_and_display() {
        assert_eq!(NymMixnetMode::NymDefault.to_string(), "nym-default");
        assert_eq!(NymMixnetMode::NymDevelopment.to_string(), "nym-development");

        assert_eq!(
            "nym-default".parse::<NymMixnetMode>().ok(),
            Some(NymMixnetMode::NymDefault)
        );
        assert_eq!(
            "  NYM-DEFAULT ".parse::<NymMixnetMode>().ok(),
            Some(NymMixnetMode::NymDefault)
        );
        assert_eq!(
            "nym-development".parse::<NymMixnetMode>().ok(),
            Some(NymMixnetMode::NymDevelopment)
        );
        assert_eq!(
            "NYM-DEVELOPMENT".parse::<NymMixnetMode>().ok(),
            Some(NymMixnetMode::NymDevelopment)
        );
        assert!("nym-fast".parse::<NymMixnetMode>().is_err());
        assert!("".parse::<NymMixnetMode>().is_err());
    }

    #[test]
    fn only_a_message_that_needs_an_answer_carries_a_sender_tag() {
        let relay = Recipient::try_from_bytes([0u8; 96]);
        let relay = relay.unwrap_or_else(|_| panic!("address"));
        assert!(matches!(
            outbound_message(relay, vec![1], 0),
            InputMessage::Regular { .. }
        ));
        assert!(matches!(
            outbound_message(relay, vec![1], 5),
            InputMessage::Anonymous { reply_surbs: 5, .. }
        ));
    }

    #[test]
    fn nym_default_preserves_100_percent_stock_nym_sdk_debug_config() {
        let stock = DebugConfig::default();

        let client_cfg = build_nym_debug_config(NymMixnetMode::NymDefault, false);
        assert!(!client_cfg.traffic.disable_main_poisson_packet_distribution);
        assert_eq!(
            client_cfg.traffic.disable_main_poisson_packet_distribution,
            stock.traffic.disable_main_poisson_packet_distribution
        );
        assert_eq!(
            client_cfg.traffic.message_sending_average_delay,
            stock.traffic.message_sending_average_delay
        );
        assert_eq!(
            client_cfg.traffic.average_packet_delay,
            stock.traffic.average_packet_delay
        );
        assert_eq!(
            client_cfg.cover_traffic.loop_cover_traffic_average_delay,
            stock.cover_traffic.loop_cover_traffic_average_delay
        );
        assert_eq!(
            client_cfg.acknowledgements.average_ack_delay,
            stock.acknowledgements.average_ack_delay
        );
        assert_eq!(
            client_cfg.acknowledgements.ack_wait_addition,
            stock.acknowledgements.ack_wait_addition
        );
        assert_eq!(
            client_cfg.topology.minimum_mixnode_performance,
            stock.topology.minimum_mixnode_performance
        );
        assert_eq!(
            client_cfg.topology.minimum_gateway_performance,
            stock.topology.minimum_gateway_performance
        );
        assert_eq!(
            client_cfg.reply_surbs.minimum_reply_surb_storage_threshold,
            stock.reply_surbs.minimum_reply_surb_storage_threshold
        );

        let relay_cfg = build_nym_debug_config(NymMixnetMode::NymDefault, true);
        assert!(!relay_cfg.traffic.disable_main_poisson_packet_distribution);
        assert_eq!(
            relay_cfg.traffic.message_sending_average_delay,
            stock.traffic.message_sending_average_delay
        );
        assert_eq!(
            relay_cfg.cover_traffic.loop_cover_traffic_average_delay,
            stock.cover_traffic.loop_cover_traffic_average_delay
        );
        assert_eq!(
            relay_cfg.acknowledgements.ack_wait_addition,
            stock.acknowledgements.ack_wait_addition
        );
        assert_eq!(
            relay_cfg.topology.minimum_gateway_performance,
            stock.topology.minimum_gateway_performance
        );
        assert_eq!(
            relay_cfg.reply_surbs.minimum_reply_surb_storage_threshold,
            RELAY_MIN_SURB_THRESHOLD
        );
        assert_eq!(
            relay_cfg.reply_surbs.maximum_reply_surb_storage_threshold,
            RELAY_MAX_SURB_THRESHOLD
        );
    }

    #[test]
    fn nym_development_applies_local_testing_tuning() {
        let dev_cfg = build_nym_debug_config(NymMixnetMode::NymDevelopment, false);
        assert!(dev_cfg.traffic.disable_main_poisson_packet_distribution);
        assert_eq!(
            dev_cfg.cover_traffic.loop_cover_traffic_average_delay,
            Duration::from_secs(2)
        );
        assert_eq!(
            dev_cfg.topology.minimum_mixnode_performance,
            MIN_NYM_NODE_PERFORMANCE
        );
        assert_eq!(
            dev_cfg.topology.minimum_gateway_performance,
            MIN_NYM_NODE_PERFORMANCE
        );
        assert_eq!(
            dev_cfg.acknowledgements.ack_wait_addition,
            Duration::from_millis(2_500)
        );
    }
}
