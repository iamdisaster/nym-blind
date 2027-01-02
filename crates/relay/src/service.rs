use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use core_crypto::{
    derive_pow_challenge, pow_digest, verify_pow, BlindedPeerId, EpochSeed, PowSolution, RelayId,
    RendezvousToken,
};
use mixnet_adapter::{
    BlindInboundPacket, BlindRelayEndpoint, MixnetAddress, MixnetError, ReplySurb,
};
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, trace, warn};
use wire::{
    close_channel_commit, deposit_wake_pow_binding, open_channel_pow_binding,
    open_intro_pow_binding, open_intro_signing_bytes, poll_wake_signing_bytes, RelayMessage,
    RelayRejectReason, RequestId, MAX_WAKE_POLL_BATCH,
};

use crate::config::{RelayConfig, RelayEpochs};
use crate::wake_store::{WakeRingBuffer, WakeStoreConfig, WakeStoreStats};

/// Hard cap on tracked `PollWakeCapsules` replay nonces in RAM (anti-DoS bound).
const MAX_POLL_NONCES: usize = 16_384;
/// Hard cap on cached PoW replay digests per time bucket in RAM (anti-DoS bound).
const MAX_POW_REPLAY_PER_BUCKET: usize = 32_768;

/// Read-only operational metrics for a [`BlindRelay`].
///
/// Contains strictly aggregate counts — never any peer or client identities.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub active_channels: usize,
    pub active_intro_slots: usize,
    pub wake_store: WakeStoreStats,
    pub channels_opened: u64,
    pub channels_closed: u64,
    pub channels_expired: u64,
    pub intros_opened: u64,
    pub intros_delivered: u64,
    pub intros_offline: u64,
    pub cells_forwarded: u64,
    pub cells_dropped_unknown_token: u64,
    pub cells_dropped_no_surb: u64,
    pub surbs_expired_on_forward: u64,
    pub pow_rejected_invalid: u64,
    pub pow_rejected_replay: u64,
    pub signatures_rejected: u64,
    pub malformed_packets: u64,
    pub current_channel_difficulty: u8,
    pub current_wake_difficulty: u8,
}

struct ChannelSlot {
    close_commit: [u8; 32],
    surbs: VecDeque<ReplySurb>,
    /// Lease length granted at open; every `ReplenishSurbs` starts it again.
    granted_ttl: Duration,
    expires_at: Instant,
}

impl ChannelSlot {
    fn belongs_to(&self, close_secret: &[u8; 32]) -> bool {
        self.close_commit
            .ct_eq(&close_channel_commit(close_secret))
            .into()
    }
}

struct IntroSlot {
    surbs: VecDeque<ReplySurb>,
    expires_at: Instant,
}

/// RAM-only Blind Rendezvous & `WakeCapsule` relay service.
///
/// Blindness guarantee: this struct ONLY interacts with [`BlindRelayEndpoint`],
/// which delivers anonymous `BlindInboundPacket`s without any sender/receiver
/// `MixnetAddress` and allows forwarding strictly by consuming opaque single-use
/// [`ReplySurb`]s.
pub struct BlindRelay {
    config: RelayConfig,
    endpoint: Arc<dyn BlindRelayEndpoint>,
    channels: HashMap<RendezvousToken, ChannelSlot>,
    intro_slots: HashMap<BlindedPeerId, IntroSlot>,
    wake_store: WakeRingBuffer,
    /// Per-bucket cache of accepted PoW digests to reject replayed PoW solutions.
    pow_replay_cache: HashMap<u64, HashSet<[u8; 32]>>,
    /// Recent `PollWakeCapsules` nonces to prevent poll replay.
    poll_nonces: HashMap<[u8; 16], Instant>,
    stats: RelayStats,
}

impl fmt::Debug for BlindRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindRelay")
            .field("relay_id", &self.config.relay_id)
            .field("epoch_id", &self.config.epoch_id)
            .field("active_channels", &self.channels.len())
            .field("active_intro_slots", &self.intro_slots.len())
            .field("buffered_wake_capsules", &self.wake_store.total_len())
            .finish()
    }
}

/// Handle to a background-running [`BlindRelay`] task.
#[derive(Debug)]
pub struct BlindRelayHandle {
    relay_id: RelayId,
    relay_address: MixnetAddress,
    shutdown_tx: watch::Sender<bool>,
    epochs_tx: watch::Sender<RelayEpochs>,
    stats_rx: watch::Receiver<RelayStats>,
    join_handle: JoinHandle<RelayStats>,
}

impl BlindRelayHandle {
    /// Relay's public `RelayId`.
    pub fn relay_id(&self) -> RelayId {
        self.relay_id
    }

    /// Relay's public `MixnetAddress` (published in `EpochTopology`).
    pub fn relay_address(&self) -> MixnetAddress {
        self.relay_address.clone()
    }

    /// Snapshot of latest relay operational statistics.
    pub fn stats(&self) -> RelayStats {
        self.stats_rx.borrow().clone()
    }

    /// The epochs that the relay accepts now.
    pub fn epochs(&self) -> RelayEpochs {
        *self.epochs_tx.borrow()
    }

    /// Move the running relay to other epochs. Open channels and slots stay.
    pub fn set_epochs(&self, epochs: RelayEpochs) {
        self.epochs_tx.send_replace(epochs);
    }

    /// Signal graceful shutdown without waiting for task termination.
    pub fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signal graceful shutdown and await final [`RelayStats`].
    pub async fn shutdown(self) -> RelayStats {
        let _ = self.shutdown_tx.send(true);
        let fallback = self.stats_rx.borrow().clone();
        self.join_handle.await.unwrap_or(fallback)
    }
}

/// The next change of epochs. Without a sender there is none.
async fn next_epochs(rx: &mut Option<watch::Receiver<RelayEpochs>>) -> Option<RelayEpochs> {
    let rx = rx.as_mut()?;
    rx.changed().await.ok()?;
    Some(*rx.borrow_and_update())
}

impl BlindRelay {
    /// Construct a new `BlindRelay` bound to a strictly blind [`BlindRelayEndpoint`].
    pub fn new(config: RelayConfig, endpoint: Arc<dyn BlindRelayEndpoint>) -> Self {
        let wake_store = WakeRingBuffer::new(WakeStoreConfig {
            max_per_slot: config.max_wake_capsules_per_slot,
            max_total: config.max_total_wake_capsules,
            max_ttl: config.max_wake_ttl,
        });
        let mut relay = Self {
            config,
            endpoint,
            channels: HashMap::new(),
            intro_slots: HashMap::new(),
            wake_store,
            pow_replay_cache: HashMap::new(),
            poll_nonces: HashMap::new(),
            stats: RelayStats::default(),
        };
        relay.refresh_dynamic_stats();
        relay
    }

    /// Spawn this `BlindRelay` as a background Tokio task, returning a [`BlindRelayHandle`].
    pub fn spawn(config: RelayConfig, endpoint: Arc<dyn BlindRelayEndpoint>) -> BlindRelayHandle {
        let relay_id = config.relay_id;
        let relay_address = endpoint.relay_address();
        let (epochs_tx, epochs_rx) = watch::channel(config.epochs());
        let relay = Self::new(config, endpoint);
        let initial_stats = relay.stats();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (stats_tx, stats_rx) = watch::channel(initial_stats);

        let join_handle = tokio::spawn(async move {
            relay
                .run_with_stats(shutdown_rx, Some(stats_tx), Some(epochs_rx))
                .await
        });

        BlindRelayHandle {
            relay_id,
            relay_address,
            shutdown_tx,
            epochs_tx,
            stats_rx,
            join_handle,
        }
    }

    /// Relay's `RelayId`.
    pub fn relay_id(&self) -> RelayId {
        self.config.relay_id
    }

    /// Relay's own public `MixnetAddress`.
    pub fn relay_address(&self) -> MixnetAddress {
        self.endpoint.relay_address()
    }

    /// Current PoW time bucket derived from wall-clock Unix epoch time so independent
    /// relay and client OS processes always agree on stateless PoW challenges.
    pub fn current_time_bucket(&self) -> u64 {
        let bucket_secs = self.config.pow_bucket_secs.max(1);
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(self.config.initial_time_secs);
        unix_secs / bucket_secs
    }

    /// Current adaptive PoW difficulty for `OpenChannel` / `OpenIntro`.
    pub fn current_channel_difficulty(&self) -> u8 {
        let active = self.channels.len().saturating_add(self.intro_slots.len());
        let capacity = self
            .config
            .max_channels
            .saturating_add(self.config.max_intro_slots);
        self.config
            .channel_pow_policy
            .difficulty_for_occupancy(active, capacity)
    }

    /// Current adaptive PoW difficulty for `DepositWakeCapsule`.
    pub fn current_wake_difficulty(&self) -> u8 {
        self.config.wake_pow_policy.difficulty_for_occupancy(
            self.wake_store.total_len(),
            self.config.max_total_wake_capsules,
        )
    }

    /// Return a snapshot of current relay statistics.
    pub fn stats(&self) -> RelayStats {
        let mut s = self.stats.clone();
        s.active_channels = self.channels.len();
        s.active_intro_slots = self.intro_slots.len();
        s.wake_store = self.wake_store.stats();
        s.current_channel_difficulty = self.current_channel_difficulty();
        s.current_wake_difficulty = self.current_wake_difficulty();
        s
    }

    /// Evict expired channels, intro slots, wake capsules, PoW replay buckets, and poll nonces.
    pub fn sweep_expired(&mut self) {
        let now = Instant::now();

        let before_ch = self.channels.len();
        self.channels.retain(|_, slot| slot.expires_at > now);
        self.stats.channels_expired += (before_ch - self.channels.len()) as u64;

        self.intro_slots.retain(|_, slot| slot.expires_at > now);
        let _ = self.wake_store.sweep_expired(now);

        let min_bucket = self.current_time_bucket().saturating_sub(1);
        self.pow_replay_cache.retain(|&b, _| b >= min_bucket);

        self.poll_nonces.retain(|_, exp| *exp > now);
        self.refresh_dynamic_stats();
    }

    /// Run the blind relay loop until `shutdown` triggers or the endpoint closes.
    pub async fn run(self, shutdown: watch::Receiver<bool>) -> RelayStats {
        self.run_with_stats(shutdown, None, None).await
    }

    async fn run_with_stats(
        mut self,
        mut shutdown: watch::Receiver<bool>,
        stats_tx: Option<watch::Sender<RelayStats>>,
        mut epochs_rx: Option<watch::Receiver<RelayEpochs>>,
    ) -> RelayStats {
        let mut sweep_ticker =
            tokio::time::interval(self.config.sweep_interval.max(Duration::from_millis(50)));
        sweep_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                // In this order, so that a new epoch counts for every packet after it.
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        debug!(relay = %self.config.relay_id, "blind relay shutting down");
                        break;
                    }
                }
                Some(epochs) = next_epochs(&mut epochs_rx) => self.set_epochs(epochs),
                _ = sweep_ticker.tick() => {
                    self.sweep_expired();
                    if let Some(ref tx) = stats_tx {
                        let _ = tx.send(self.stats());
                    }
                }
                pkt = self.endpoint.recv_blind() => {
                    match pkt {
                        Ok(packet) => {
                            self.handle_packet(packet).await;
                            if let Some(ref tx) = stats_tx {
                                let _ = tx.send(self.stats());
                            }
                        }
                        Err(err) => {
                            debug!(relay = %self.config.relay_id, error = %err, "blind relay inbox closed");
                            break;
                        }
                    }
                }
            }
        }

        self.stats()
    }

    /// Accept other epochs from now on. Channels do not belong to an epoch, and the slots of
    /// the previous one end with their lease.
    fn set_epochs(&mut self, epochs: RelayEpochs) {
        self.config.epoch_id = epochs.epoch_id;
        self.config.epoch_seed = epochs.epoch_seed;
        self.config.grace_epoch = epochs.grace;
    }

    /// Decode and process a single anonymous inbound packet.
    pub async fn handle_packet(&mut self, packet: BlindInboundPacket) {
        let msg = match RelayMessage::decode(&packet.payload) {
            Ok(msg) => msg,
            Err(err) => {
                trace!(relay = %self.config.relay_id, error = %err, "dropped malformed relay packet");
                self.stats.malformed_packets += 1;
                return;
            }
        };

        let mut surbs: VecDeque<ReplySurb> = packet.reply_surbs.into();

        match msg {
            RelayMessage::OpenChannel {
                token,
                close_commit,
                ttl_secs,
                pow,
            } => {
                self.handle_open_channel(token, close_commit, ttl_secs, pow, &mut surbs)
                    .await;
            }
            RelayMessage::ReplenishSurbs {
                token,
                close_secret,
                surb_count,
            } => {
                self.handle_replenish_surbs(token, close_secret, surb_count, surbs)
                    .await;
            }
            RelayMessage::ForwardCell { token, frame } => {
                self.handle_forward_cell(token, frame).await;
            }
            RelayMessage::CloseChannel {
                token,
                close_secret,
            } => {
                self.handle_close_channel(token, close_secret);
            }
            RelayMessage::OpenIntro {
                request_id,
                blinded_peer_id,
                epoch_id,
                ttl_secs,
                pow,
                signature,
            } => {
                self.handle_open_intro(
                    request_id,
                    blinded_peer_id,
                    epoch_id,
                    ttl_secs,
                    pow,
                    signature,
                    &mut surbs,
                )
                .await;
            }
            RelayMessage::DeliverIntro {
                request_id,
                blinded_target,
                epoch_id,
                frame,
            } => {
                let ack_surb = surbs.pop_front();
                self.handle_deliver_intro(request_id, blinded_target, epoch_id, frame, ack_surb)
                    .await;
            }
            RelayMessage::DepositWakeCapsule {
                request_id,
                capsule,
                pow,
            } => {
                let ack_surb = surbs.pop_front();
                self.handle_deposit_wake(request_id, capsule, pow, ack_surb)
                    .await;
            }
            RelayMessage::PollWakeCapsules {
                blinded_target,
                epoch_id,
                timestamp_secs,
                nonce,
                signature,
            } => {
                let reply_surb = surbs.pop_front();
                self.handle_poll_wake(
                    blinded_target,
                    epoch_id,
                    timestamp_secs,
                    nonce,
                    signature,
                    reply_surb,
                )
                .await;
            }
            // Ack / Response variants are peer-bound, not relay requests.
            RelayMessage::OpenChannelAck { .. }
            | RelayMessage::ReplenishSurbsAck { .. }
            | RelayMessage::OpenIntroAck { .. }
            | RelayMessage::DeliverIntroAck { .. }
            | RelayMessage::DepositWakeAck { .. }
            | RelayMessage::PollWakeResponse { .. }
            | RelayMessage::IncomingIntro { .. } => {
                self.stats.malformed_packets += 1;
            }
        }

        self.refresh_dynamic_stats();
    }

    async fn handle_open_channel(
        &mut self,
        token: RendezvousToken,
        close_commit: [u8; 32],
        ttl_secs: u32,
        pow: PowSolution,
        surbs: &mut VecDeque<ReplySurb>,
    ) {
        let now = Instant::now();
        let ack_surb = surbs.pop_front();

        // Purge expired entry if token previously existed and expired.
        if self
            .channels
            .get(&token)
            .is_some_and(|slot| slot.expires_at <= now)
        {
            self.channels.remove(&token);
            self.stats.channels_expired += 1;
        }

        let required_bits = self.current_channel_difficulty();
        let binding = open_channel_pow_binding(&token, &close_commit, ttl_secs);
        let seeds = self.open_channel_pow_seeds();
        if let Err(reason) = self.verify_and_record_pow(&binding, required_bits, &pow, &seeds) {
            self.send_ack(
                ack_surb,
                RelayMessage::OpenChannelAck {
                    token,
                    accepted: false,
                    granted_ttl_secs: 0,
                    current_difficulty_bits: required_bits,
                    reject_reason: Some(reason),
                },
            )
            .await;
            return;
        }

        if self.channels.contains_key(&token) {
            self.send_ack(
                ack_surb,
                RelayMessage::OpenChannelAck {
                    token,
                    accepted: false,
                    granted_ttl_secs: 0,
                    current_difficulty_bits: required_bits,
                    reject_reason: Some(RelayRejectReason::TokenAlreadyOpen),
                },
            )
            .await;
            return;
        }

        if self.channels.len() >= self.config.max_channels {
            self.sweep_expired();
            if self.channels.len() >= self.config.max_channels {
                self.send_ack(
                    ack_surb,
                    RelayMessage::OpenChannelAck {
                        token,
                        accepted: false,
                        granted_ttl_secs: 0,
                        current_difficulty_bits: self.current_channel_difficulty(),
                        reject_reason: Some(RelayRejectReason::CapacityExhausted),
                    },
                )
                .await;
                return;
            }
        }

        let granted_ttl = Duration::from_secs(u64::from(ttl_secs)).min(self.config.max_channel_ttl);
        let mut stored_surbs =
            VecDeque::with_capacity(surbs.len().min(self.config.max_surbs_per_slot));
        while stored_surbs.len() < self.config.max_surbs_per_slot {
            let Some(s) = surbs.pop_front() else {
                break;
            };
            stored_surbs.push_back(s);
        }

        self.channels.insert(
            token,
            ChannelSlot {
                close_commit,
                surbs: stored_surbs,
                granted_ttl,
                expires_at: now + granted_ttl,
            },
        );
        self.stats.channels_opened += 1;

        let new_diff = self.current_channel_difficulty();
        self.send_ack(
            ack_surb,
            RelayMessage::OpenChannelAck {
                token,
                accepted: true,
                granted_ttl_secs: granted_ttl.as_secs().min(u64::from(u32::MAX)) as u32,
                current_difficulty_bits: new_diff,
                reject_reason: None,
            },
        )
        .await;
    }

    async fn handle_replenish_surbs(
        &mut self,
        token: RendezvousToken,
        close_secret: [u8; 32],
        surb_count: u16,
        mut incoming: VecDeque<ReplySurb>,
    ) {
        let now = Instant::now();
        // If sender attached more SURBs than `surb_count`, reserve the first as an ack SURB
        // so the receiver learns exact remaining queue depth without any identity disclosure.
        let ack_surb = if incoming.len() > usize::from(surb_count) {
            incoming.pop_front()
        } else {
            None
        };

        // The other peer knows the token too. For anybody but the owner there is no such channel.
        let slot = self
            .channels
            .get_mut(&token)
            .filter(|slot| slot.belongs_to(&close_secret));
        let remaining = if let Some(slot) = slot {
            if slot.expires_at <= now {
                self.channels.remove(&token);
                self.stats.channels_expired += 1;
                0u16
            } else {
                while slot.surbs.len() < self.config.max_surbs_per_slot {
                    let Some(s) = incoming.pop_front() else {
                        break;
                    };
                    slot.surbs.push_back(s);
                }
                // The owner refreshes a channel in use; an abandoned one still expires.
                slot.expires_at = now + slot.granted_ttl;
                slot.surbs.len().min(usize::from(u16::MAX)) as u16
            }
        } else {
            0u16
        };

        if ack_surb.is_some() {
            self.send_ack(
                ack_surb,
                RelayMessage::ReplenishSurbsAck {
                    token,
                    remaining_surbs: remaining,
                },
            )
            .await;
        }
    }

    async fn handle_forward_cell(&mut self, token: RendezvousToken, frame: wire::FixedWireFrame) {
        let now = Instant::now();
        let encoded = match (RelayMessage::ForwardCell { token, frame }).encode() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.stats.malformed_packets += 1;
                return;
            }
        };

        let Some(slot) = self.channels.get_mut(&token) else {
            self.stats.cells_dropped_unknown_token += 1;
            return;
        };
        if slot.expires_at <= now {
            self.channels.remove(&token);
            self.stats.channels_expired += 1;
            self.stats.cells_dropped_unknown_token += 1;
            return;
        }

        // Pop SURBs until one succeeds or queue empties (skipping stale expired SURBs).
        loop {
            let Some(surb) = slot.surbs.pop_front() else {
                self.stats.cells_dropped_no_surb += 1;
                return;
            };
            match self.endpoint.reply_with_surb(surb, encoded.clone()).await {
                Ok(()) => {
                    self.stats.cells_forwarded += 1;
                    return;
                }
                Err(MixnetError::SurbExpired) => {
                    self.stats.surbs_expired_on_forward += 1;
                    continue;
                }
                Err(err) => {
                    trace!(relay = %self.config.relay_id, error = %err, "blind forward reply failed");
                    self.stats.cells_dropped_no_surb += 1;
                    return;
                }
            }
        }
    }

    fn handle_close_channel(&mut self, token: RendezvousToken, close_secret: [u8; 32]) {
        let authorized = self
            .channels
            .get(&token)
            .is_some_and(|slot| slot.belongs_to(&close_secret));
        if authorized {
            self.channels.remove(&token);
            self.stats.channels_closed += 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_open_intro(
        &mut self,
        request_id: RequestId,
        blinded_peer_id: BlindedPeerId,
        epoch_id: u64,
        ttl_secs: u32,
        pow: PowSolution,
        signature: core_crypto::SignatureBytes,
        surbs: &mut VecDeque<ReplySurb>,
    ) {
        let now = Instant::now();
        let ack_surb = surbs.pop_front();
        let required_bits = self.current_channel_difficulty();

        let Some(epoch_seed) = self.accepted_epoch_seed(epoch_id) else {
            self.send_ack(
                ack_surb,
                RelayMessage::OpenIntroAck {
                    request_id,
                    accepted: false,
                    granted_ttl_secs: 0,
                    current_difficulty_bits: required_bits,
                    reject_reason: Some(RelayRejectReason::EpochMismatch),
                },
            )
            .await;
            return;
        };

        let binding = open_intro_pow_binding(&blinded_peer_id, epoch_id, ttl_secs);
        if let Err(reason) =
            self.verify_and_record_pow(&binding, required_bits, &pow, &[epoch_seed])
        {
            self.send_ack(
                ack_surb,
                RelayMessage::OpenIntroAck {
                    request_id,
                    accepted: false,
                    granted_ttl_secs: 0,
                    current_difficulty_bits: required_bits,
                    reject_reason: Some(reason),
                },
            )
            .await;
            return;
        }

        let sig_input =
            open_intro_signing_bytes(&self.config.relay_id, &blinded_peer_id, epoch_id, ttl_secs);
        if blinded_peer_id.verify(&sig_input, &signature).is_err() {
            self.stats.signatures_rejected += 1;
            self.send_ack(
                ack_surb,
                RelayMessage::OpenIntroAck {
                    request_id,
                    accepted: false,
                    granted_ttl_secs: 0,
                    current_difficulty_bits: required_bits,
                    reject_reason: Some(RelayRejectReason::InvalidSignature),
                },
            )
            .await;
            return;
        }

        if !self.intro_slots.contains_key(&blinded_peer_id)
            && self.intro_slots.len() >= self.config.max_intro_slots
        {
            self.sweep_expired();
            if self.intro_slots.len() >= self.config.max_intro_slots {
                self.send_ack(
                    ack_surb,
                    RelayMessage::OpenIntroAck {
                        request_id,
                        accepted: false,
                        granted_ttl_secs: 0,
                        current_difficulty_bits: self.current_channel_difficulty(),
                        reject_reason: Some(RelayRejectReason::CapacityExhausted),
                    },
                )
                .await;
                return;
            }
        }

        let granted_ttl = Duration::from_secs(u64::from(ttl_secs)).min(self.config.max_channel_ttl);
        let slot = self
            .intro_slots
            .entry(blinded_peer_id)
            .or_insert_with(|| IntroSlot {
                surbs: VecDeque::new(),
                expires_at: now + granted_ttl,
            });
        slot.expires_at = now + granted_ttl;
        // Replace any older/stale intro SURBs (e.g. from a restarted ephemeral client
        // holding the same epoch BlindedKeypair) so fresh live SURBs sit at the front.
        if !surbs.is_empty() {
            slot.surbs.clear();
        }
        while slot.surbs.len() < self.config.max_surbs_per_slot {
            let Some(s) = surbs.pop_front() else {
                break;
            };
            slot.surbs.push_back(s);
        }
        self.stats.intros_opened += 1;

        let new_diff = self.current_channel_difficulty();
        self.send_ack(
            ack_surb,
            RelayMessage::OpenIntroAck {
                request_id,
                accepted: true,
                granted_ttl_secs: granted_ttl.as_secs().min(u64::from(u32::MAX)) as u32,
                current_difficulty_bits: new_diff,
                reject_reason: None,
            },
        )
        .await;
    }

    async fn handle_deliver_intro(
        &mut self,
        request_id: RequestId,
        blinded_target: BlindedPeerId,
        epoch_id: u64,
        frame: wire::FixedWireFrame,
        ack_surb: Option<ReplySurb>,
    ) {
        let now = Instant::now();
        if self
            .accepted_seed_for_epoch(epoch_id, self.unix_now_secs())
            .is_none()
        {
            self.send_ack(
                ack_surb,
                RelayMessage::DeliverIntroAck {
                    request_id,
                    delivered: false,
                    reject_reason: Some(RelayRejectReason::EpochMismatch),
                },
            )
            .await;
            return;
        }

        let encoded = match (RelayMessage::IncomingIntro { epoch_id, frame }).encode() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.stats.malformed_packets += 1;
                return;
            }
        };

        let delivered = if let Some(slot) = self.intro_slots.get_mut(&blinded_target) {
            if slot.expires_at <= now {
                self.intro_slots.remove(&blinded_target);
                false
            } else {
                let mut sent = false;
                while let Some(surb) = slot.surbs.pop_front() {
                    match self.endpoint.reply_with_surb(surb, encoded.clone()).await {
                        Ok(()) => {
                            sent = true;
                            break;
                        }
                        Err(MixnetError::SurbExpired) => {
                            self.stats.surbs_expired_on_forward += 1;
                            continue;
                        }
                        Err(_) => break,
                    }
                }
                sent
            }
        } else {
            false
        };

        if delivered {
            self.stats.intros_delivered += 1;
            self.send_ack(
                ack_surb,
                RelayMessage::DeliverIntroAck {
                    request_id,
                    delivered: true,
                    reject_reason: None,
                },
            )
            .await;
        } else {
            self.stats.intros_offline += 1;
            self.send_ack(
                ack_surb,
                RelayMessage::DeliverIntroAck {
                    request_id,
                    delivered: false,
                    reject_reason: Some(RelayRejectReason::PeerOffline),
                },
            )
            .await;
        }
    }

    async fn handle_deposit_wake(
        &mut self,
        request_id: RequestId,
        capsule: wire::WakeCapsule,
        pow: PowSolution,
        ack_surb: Option<ReplySurb>,
    ) {
        let now = Instant::now();
        let required_bits = self.current_wake_difficulty();

        let Some(epoch_seed) = self.accepted_epoch_seed(capsule.epoch_id) else {
            self.send_ack(
                ack_surb,
                RelayMessage::DepositWakeAck {
                    request_id,
                    accepted: false,
                    current_difficulty_bits: required_bits,
                    reject_reason: Some(RelayRejectReason::EpochMismatch),
                },
            )
            .await;
            return;
        };

        let binding = deposit_wake_pow_binding(&capsule);
        if let Err(reason) =
            self.verify_and_record_pow(&binding, required_bits, &pow, &[epoch_seed])
        {
            self.send_ack(
                ack_surb,
                RelayMessage::DepositWakeAck {
                    request_id,
                    accepted: false,
                    current_difficulty_bits: required_bits,
                    reject_reason: Some(reason),
                },
            )
            .await;
            return;
        }

        match self.wake_store.deposit(capsule, now) {
            Ok(()) => {
                let new_diff = self.current_wake_difficulty();
                self.send_ack(
                    ack_surb,
                    RelayMessage::DepositWakeAck {
                        request_id,
                        accepted: true,
                        current_difficulty_bits: new_diff,
                        reject_reason: None,
                    },
                )
                .await;
            }
            Err(reason) => {
                self.send_ack(
                    ack_surb,
                    RelayMessage::DepositWakeAck {
                        request_id,
                        accepted: false,
                        current_difficulty_bits: self.current_wake_difficulty(),
                        reject_reason: Some(reason),
                    },
                )
                .await;
            }
        }
    }

    async fn handle_poll_wake(
        &mut self,
        blinded_target: BlindedPeerId,
        epoch_id: u64,
        timestamp_secs: u64,
        nonce: RequestId,
        signature: core_crypto::SignatureBytes,
        reply_surb: Option<ReplySurb>,
    ) {
        let now = Instant::now();
        if self
            .accepted_seed_for_epoch(epoch_id, self.unix_now_secs())
            .is_none()
        {
            return;
        }

        // The nonce of a request is remembered for `poll_nonce_ttl`. A request counts for half of
        // that before and after its timestamp, so it is never accepted a second time.
        let max_skew = self.config.poll_nonce_ttl.as_secs() / 2;
        if self.unix_now_secs().abs_diff(timestamp_secs) > max_skew {
            self.stats.signatures_rejected += 1;
            return;
        }

        // Reject replayed poll requests and bound replay-nonce table size in RAM.
        self.poll_nonces.retain(|_, exp| *exp > now);
        if self.poll_nonces.contains_key(&nonce) {
            self.stats.signatures_rejected += 1;
            return;
        }
        if self.poll_nonces.len() >= MAX_POLL_NONCES {
            if let Some((&oldest_nonce, _)) = self.poll_nonces.iter().min_by_key(|(_, exp)| *exp) {
                self.poll_nonces.remove(&oldest_nonce);
            }
        }

        let sig_input = poll_wake_signing_bytes(
            &self.config.relay_id,
            &blinded_target,
            epoch_id,
            timestamp_secs,
            &nonce,
        );
        if blinded_target.verify(&sig_input, &signature).is_err() {
            self.stats.signatures_rejected += 1;
            return;
        }

        self.poll_nonces
            .insert(nonce, now + self.config.poll_nonce_ttl);

        let capsules = self
            .wake_store
            .poll(&blinded_target, MAX_WAKE_POLL_BATCH, now);
        self.send_ack(
            reply_surb,
            RelayMessage::PollWakeResponse {
                request_id: nonce,
                capsules,
            },
        )
        .await;
    }

    fn unix_now_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(self.config.initial_time_secs)
    }

    /// Return the PoW seed for `epoch_id` when that epoch is currently accepted.
    ///
    /// The primary epoch is always accepted. A configured grace epoch is accepted
    /// only while it has not expired (`expires_at_unix_secs` is `None` or
    /// `now_secs < expires_at`).
    pub fn accepted_seed_for_epoch(&self, epoch_id: u64, now_secs: u64) -> Option<&[u8; 32]> {
        if epoch_id == self.config.epoch_id {
            return Some(self.config.epoch_seed.as_bytes());
        }
        self.config
            .active_grace_epoch(now_secs)
            .filter(|grace| grace.epoch_id == epoch_id)
            .map(|grace| grace.epoch_seed.as_bytes())
    }

    fn accepted_epoch_seed(&self, epoch_id: u64) -> Option<EpochSeed> {
        self.accepted_seed_for_epoch(epoch_id, self.unix_now_secs())
            .copied()
            .map(EpochSeed::from_bytes)
    }

    fn open_channel_pow_seeds(&self) -> Vec<EpochSeed> {
        let mut seeds = vec![self.config.epoch_seed];
        if let Some(grace) = self.config.active_grace_epoch(self.unix_now_secs()) {
            seeds.push(grace.epoch_seed);
        }
        seeds
    }

    /// Verify adaptive PoW against the current bucket (with a 1-bucket grace window)
    /// and enforce replay rejection of previously accepted PoW digests.
    ///
    /// `seeds` is tried in order. `OpenChannel` supplies the primary seed first and,
    /// during an active grace window, the grace seed second. Intro and wake requests
    /// supply only the seed that matches the request `epoch_id`.
    fn verify_and_record_pow(
        &mut self,
        binding: &[u8],
        required_bits: u8,
        pow: &PowSolution,
        seeds: &[EpochSeed],
    ) -> Result<(), RelayRejectReason> {
        let current_bucket = self.current_time_bucket();
        let prev_bucket = current_bucket.saturating_sub(1);
        let next_bucket = current_bucket.saturating_add(1);
        self.pow_replay_cache.retain(|&b, _| b >= prev_bucket);

        let buckets: &[u64] = if prev_bucket == current_bucket {
            &[current_bucket, next_bucket]
        } else {
            &[current_bucket, prev_bucket, next_bucket]
        };

        for seed in seeds {
            for &bucket in buckets {
                let challenge = derive_pow_challenge(&self.config.relay_id, seed, bucket);
                if verify_pow(&challenge, binding, required_bits, pow).is_ok() {
                    let digest = pow_digest(&challenge, binding, pow.nonce);
                    let already_used = self
                        .pow_replay_cache
                        .values()
                        .any(|set| set.contains(&digest));
                    if already_used {
                        self.stats.pow_rejected_replay += 1;
                        return Err(RelayRejectReason::InsufficientPow);
                    }
                    let bucket_set = self.pow_replay_cache.entry(bucket).or_default();
                    if bucket_set.len() >= MAX_POW_REPLAY_PER_BUCKET {
                        return Err(RelayRejectReason::CapacityExhausted);
                    }
                    bucket_set.insert(digest);
                    return Ok(());
                }
            }
        }

        self.stats.pow_rejected_invalid += 1;
        Err(RelayRejectReason::InsufficientPow)
    }

    async fn send_ack(&self, surb: Option<ReplySurb>, msg: RelayMessage) {
        let Some(surb) = surb else {
            return;
        };
        match msg.encode() {
            Ok(bytes) => {
                if let Err(err) = self.endpoint.reply_with_surb(surb, bytes).await {
                    trace!(relay = %self.config.relay_id, error = %err, "failed sending relay ack via SURB");
                }
            }
            Err(err) => {
                warn!(relay = %self.config.relay_id, error = %err, "failed encoding relay ack");
            }
        }
    }

    fn refresh_dynamic_stats(&mut self) {
        self.stats.active_channels = self.channels.len();
        self.stats.active_intro_slots = self.intro_slots.len();
        self.stats.wake_store = self.wake_store.stats();
        self.stats.current_channel_difficulty = self.current_channel_difficulty();
        self.stats.current_wake_difficulty = self.current_wake_difficulty();
    }

    /// Force the configured grace epoch to expire immediately (unit tests only).
    #[cfg(test)]
    pub(crate) fn expire_grace_epoch_for_test(&mut self) {
        if let Some(grace) = self.config.grace_epoch.as_mut() {
            grace.expires_at_unix_secs = Some(0);
        }
    }
}
