use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use core_crypto::{
    derive_pow_challenge, solve_pow, BlindedKeypair, BlindedPeerId, IdentityKeypair,
    NoiseHandshake, PeerId, RelayId, RendezvousToken,
};
use mixnet_adapter::{GatewayPool, MixnetAddress, MixnetBackend};
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::RngCore;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, trace, warn};
use wire::{
    close_channel_commit, deposit_wake_pow_binding, open_channel_pow_binding,
    open_intro_pow_binding, open_intro_signing_bytes, poll_wake_signing_bytes, ControlFrame,
    FixedFrameType, FixedWireFrame, IntroDescriptor, RelayMessage, RelayPathSpec,
    RelayRejectReason, TrafficProfile, WakeCapsule, MAX_WAKE_CAPSULE_SIZE, MAX_WAKE_POLL_BATCH,
    MAX_WAKE_POLL_BYTES, WIRE_PROTOCOL_VERSION,
};

use crate::config::TransportConfig;
use crate::epochs::Topologies;
use crate::error::TransportError;
use crate::recent::Recent;
use crate::session::{
    spawn_session, BlindStream, OpenedRxPath, PathOpenRequest, PathOpenResult, PathOpenerFn,
    RemoteTxPath, SessionInbound, SessionSpawnParams, TokenCleanupFn,
};
use crate::topology::{EpochTopology, RelayDescriptor};

const SESSION_HANDSHAKE_PROLOGUE: &[u8] = b"nym-blind-transport/v1/session-ik";
const WAKE_REVERSE_HANDSHAKE_PROLOGUE: &[u8] = b"nym-blind-transport/v1/wake-reverse-ik";
const SESSION_INBOUND_CHANNEL_CAP: usize = 512;
/// How many calls and how many wake capsules a listener remembers, to answer each only once.
const REMEMBERED_CALLS: usize = 1024;

struct PendingDialHandshake {
    m2_tx: Option<oneshot::Sender<FixedWireFrame>>,
}

struct DemuxTables {
    /// Active sessions indexed by each of their opened Rx `RendezvousToken`s.
    sessions_by_token: HashMap<RendezvousToken, mpsc::Sender<SessionInbound>>,
    /// Pending `OpenChannelAck` waiters indexed by `RendezvousToken`.
    open_channel_waiters: HashMap<RendezvousToken, oneshot::Sender<OpenChannelAckInfo>>,
    /// Pending `OpenIntroAck` waiters indexed by `BlindedPeerId`.
    open_intro_waiters: HashMap<BlindedPeerId, Vec<oneshot::Sender<OpenIntroAckInfo>>>,
    /// Pending `DeliverIntroAck` waiters indexed by `BlindedPeerId`.
    deliver_intro_waiters: HashMap<BlindedPeerId, Vec<oneshot::Sender<DeliverIntroAckInfo>>>,
    /// Pending `DepositWakeAck` waiters indexed by `capsule_id`.
    deposit_wake_waiters: HashMap<[u8; 16], Vec<oneshot::Sender<DepositWakeAckInfo>>>,
    /// Pending `PollWakeResponse` waiters indexed by `BlindedPeerId`.
    poll_wake_waiters: HashMap<BlindedPeerId, Vec<oneshot::Sender<Vec<WakeCapsule>>>>,
    /// Pending dial / reverse-wake handshake frames arriving on newly opened Rx tokens.
    pending_dials: HashMap<RendezvousToken, Arc<Mutex<PendingDialHandshake>>>,
    /// Active listener intro receiver (receives incoming `DeliverIntro` frames).
    intro_inbound_tx: Option<mpsc::Sender<(BlindedPeerId, u64, FixedWireFrame)>>,
    /// Cached adaptive PoW difficulty observed per relay.
    relay_difficulty_hints: HashMap<RelayId, u8>,
    /// Every relay where this endpoint ever registered as a listener.
    registered_at: HashSet<RelayId>,
}

impl DemuxTables {
    fn new() -> Self {
        Self {
            sessions_by_token: HashMap::new(),
            open_channel_waiters: HashMap::new(),
            open_intro_waiters: HashMap::new(),
            deliver_intro_waiters: HashMap::new(),
            deposit_wake_waiters: HashMap::new(),
            poll_wake_waiters: HashMap::new(),
            pending_dials: HashMap::new(),
            intro_inbound_tx: None,
            relay_difficulty_hints: HashMap::new(),
            registered_at: HashSet::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct OpenChannelAckInfo {
    accepted: bool,
    current_difficulty_bits: u8,
    reject_reason: Option<RelayRejectReason>,
}

#[derive(Debug, Clone)]
struct OpenIntroAckInfo {
    accepted: bool,
    current_difficulty_bits: u8,
    reject_reason: Option<RelayRejectReason>,
}

#[derive(Debug, Clone)]
struct DeliverIntroAckInfo {
    delivered: bool,
    reject_reason: Option<RelayRejectReason>,
}

#[derive(Debug, Clone)]
struct DepositWakeAckInfo {
    accepted: bool,
    current_difficulty_bits: u8,
    reject_reason: Option<RelayRejectReason>,
}

struct EndpointCore {
    identity: IdentityKeypair,
    topologies: watch::Sender<Arc<Topologies>>,
    config: TransportConfig,
    gateway_pool: Arc<GatewayPool>,
    demux: Mutex<DemuxTables>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl EndpointCore {
    fn current_logical_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_else(|_| self.topologies().primary().initial_time_secs())
    }

    fn current_time_bucket_for(&self, topology: &EpochTopology) -> u64 {
        let bucket_secs = topology.pow_bucket_secs().max(1);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_else(|_| topology.initial_time_secs());
        now / bucket_secs
    }

    fn pow_bits_for(&self, relay_id: &RelayId, topology: &EpochTopology) -> u8 {
        self.demux
            .lock()
            .ok()
            .and_then(|d| d.relay_difficulty_hints.get(relay_id).copied())
            .unwrap_or_else(|| topology.default_pow_bits())
    }

    fn topologies(&self) -> Arc<Topologies> {
        Arc::clone(&self.topologies.borrow())
    }

    fn topology_for_epoch(&self, epoch_id: u64) -> Option<EpochTopology> {
        self.topologies().for_epoch(epoch_id).cloned()
    }

    /// Where this peer can be met: at some relays of each epoch that counts now.
    fn listen_epochs(&self) -> Result<Vec<ListenEpoch>, TransportError> {
        let topologies = self.topologies();
        [Some(topologies.primary()), topologies.grace()]
            .into_iter()
            .flatten()
            .map(|topology| {
                let (blinded_id, rendezvous) = topology
                    .rendezvous_nodes(&self.identity.peer_id(), self.config.rendezvous_k)?;
                Ok(ListenEpoch {
                    topology: topology.clone(),
                    blinded_id,
                    rendezvous,
                })
            })
            .collect()
    }

    /// Relays that know our blinded id. See [`MeetingPlaces`] for why other requests avoid them.
    fn own_rendezvous(&self) -> HashSet<RelayId> {
        self.demux
            .lock()
            .map(|d| d.registered_at.clone())
            .unwrap_or_default()
    }

    /// Sort the rendezvous relays of a peer we want to call.
    fn meeting_places(&self, rendezvous: Vec<RelayDescriptor>) -> MeetingPlaces {
        let (shared, separate) = match self.demux.lock() {
            Ok(d) => rendezvous
                .into_iter()
                .partition(|relay| d.registered_at.contains(&relay.relay_id)),
            Err(_) => (rendezvous, Vec::new()),
        };
        MeetingPlaces { separate, shared }
    }

    fn update_pow_hint(&self, relay_id: RelayId, bits: u8) {
        if let Ok(mut d) = self.demux.lock() {
            d.relay_difficulty_hints.insert(relay_id, bits);
        }
    }

    /// Open a blind `(RendezvousToken -> SURB queue)` receive channel on `relay`,
    /// automatically adapting to PoW difficulty escalation and retrying on packet loss
    /// (rotating gateway pool slots across retries).
    #[allow(clippy::too_many_arguments)]
    async fn open_blind_rx_channel_with_limit(
        self: &Arc<Self>,
        topology: &EpochTopology,
        relay: &RelayDescriptor,
        path_id: u16,
        generation: u32,
        gateway_idx: usize,
        initial_surbs: u16,
        max_attempts: usize,
    ) -> Result<OpenedRxPath, TransportError> {
        let mut difficulty = self.pow_bits_for(&relay.relay_id, topology);
        let mut last_err = TransportError::Timeout("OpenChannel");
        let pool_size = self.gateway_pool.pool_size().await.max(1);
        // Relay slots accept up to 256 SURBs. Cap the OpenChannel stock at 128 so a
        // 64-credit path plus its ACK SURB fits, while one control message stays bounded.
        let total_surbs = initial_surbs.saturating_add(1).min(128);

        // Keep all previous attempts' tokens registered in `open_channel_waiters` across
        // retries so a delayed `OpenChannelAck` (> `control_retry_interval * 2` under heavy
        // `nym-default` Poisson cover traffic) immediately succeeds instead of being dropped!
        let (multi_tx, mut multi_rx) =
            mpsc::unbounded_channel::<(RendezvousToken, [u8; 32], usize, OpenChannelAckInfo)>();
        let mut pending_tokens: Vec<(RendezvousToken, [u8; 32], usize)> = Vec::new();

        for attempt in 0..max_attempts.max(1) {
            let attempt_gw = (gateway_idx + attempt) % pool_size;
            let token = RendezvousToken::random(&mut OsRng);
            let mut close_secret = [0u8; 32];
            OsRng.fill_bytes(&mut close_secret);
            let close_commit = close_channel_commit(&close_secret);

            let bucket = self.current_time_bucket_for(topology);
            let challenge = derive_pow_challenge(&relay.relay_id, &topology.epoch_seed(), bucket);
            let binding =
                open_channel_pow_binding(&token, &close_commit, self.config.channel_ttl_secs);
            let pow = solve_pow(
                &challenge,
                &binding,
                difficulty,
                self.config.max_pow_iterations,
            )?;

            let (ack_tx, ack_rx) = oneshot::channel::<OpenChannelAckInfo>();
            {
                let mut d = self
                    .demux
                    .lock()
                    .map_err(|_| TransportError::Protocol("demux lock poisoned"))?;
                d.open_channel_waiters.insert(token, ack_tx);
            }
            pending_tokens.push((token, close_secret, attempt_gw));

            let fwd_tx = multi_tx.clone();
            tokio::spawn(async move {
                if let Ok(info) = ack_rx.await {
                    let _ = fwd_tx.send((token, close_secret, attempt_gw, info));
                }
            });

            let msg = RelayMessage::OpenChannel {
                token,
                close_commit,
                ttl_secs: self.config.channel_ttl_secs,
                pow,
            };
            let encoded = msg.encode()?;
            let send_res = self
                .gateway_pool
                .send_anonymous_via(attempt_gw, &relay.address, encoded, total_surbs)
                .await;

            if let Err(err) = send_res {
                if let Ok(mut d) = self.demux.lock() {
                    d.open_channel_waiters.remove(&token);
                }
                pending_tokens.retain(|(t, _, _)| *t != token);
                if matches!(
                    err,
                    mixnet_adapter::MixnetError::UnknownEndpoint(_)
                        | mixnet_adapter::MixnetError::EndpointDisconnected
                ) {
                    if let Ok(mut d) = self.demux.lock() {
                        for (t, _, _) in &pending_tokens {
                            d.open_channel_waiters.remove(t);
                        }
                    }
                    return Err(TransportError::Mixnet(err));
                }
                last_err = TransportError::Mixnet(err);
                tokio::time::sleep(self.config.control_retry_interval).await;
                continue;
            }

            match tokio::time::timeout(self.config.control_retry_interval * 2, multi_rx.recv())
                .await
            {
                Ok(Some((ack_token, ack_secret, ack_gw, info))) => {
                    pending_tokens.retain(|(t, _, _)| *t != ack_token);
                    self.update_pow_hint(relay.relay_id, info.current_difficulty_bits);
                    if info.accepted {
                        // Deregister any other in-flight retry tokens for this slot.
                        if let Ok(mut d) = self.demux.lock() {
                            for (t, _, _) in &pending_tokens {
                                d.open_channel_waiters.remove(t);
                            }
                        }
                        return Ok(OpenedRxPath {
                            spec: RelayPathSpec {
                                path_id,
                                relay_id: relay.relay_id,
                                token: ack_token,
                                initial_surb_credit: total_surbs.saturating_sub(1),
                                generation,
                            },
                            relay_addr: relay.address.clone(),
                            close_secret: ack_secret,
                            gateway_idx: ack_gw,
                        });
                    }
                    if info.reject_reason == Some(RelayRejectReason::InsufficientPow) {
                        difficulty = info.current_difficulty_bits.max(difficulty);
                        last_err =
                            TransportError::RelayRejected(RelayRejectReason::InsufficientPow);
                        continue;
                    }
                    last_err = TransportError::RelayRejected(
                        info.reject_reason
                            .unwrap_or(RelayRejectReason::InvalidRequest),
                    );
                }
                Ok(None) => return Err(TransportError::Closed),
                Err(_) => {
                    last_err = TransportError::Timeout("OpenChannelAck");
                }
            }
        }

        if let Ok(mut d) = self.demux.lock() {
            for (t, _, _) in &pending_tokens {
                d.open_channel_waiters.remove(t);
            }
        }
        Err(last_err)
    }

    /// Open `count` distinct blind receive channels excluding `excluded_relays`, pinning
    /// each path onto a distinct gateway slot in `GatewayPool`. Relays where we are registered
    /// come last, because they could tell whose channel it is. A relay that is slow gets
    /// company from a spare one, and the first of them to answer serves the path.
    async fn open_disjoint_rx_paths(
        self: &Arc<Self>,
        topology: &EpochTopology,
        count: usize,
        excluded_relays: &HashSet<RelayId>,
    ) -> Result<Vec<OpenedRxPath>, TransportError> {
        let own_rendezvous = self.own_rendezvous();
        let (chosen, mut spares) = {
            let mut rng = OsRng;
            let chosen = topology.select_disjoint_relays_avoiding(
                count,
                excluded_relays,
                &own_rendezvous,
                &mut rng,
            )?;
            let mut spares: Vec<RelayDescriptor> = topology
                .relays()
                .iter()
                .filter(|r| {
                    !excluded_relays.contains(&r.relay_id)
                        && chosen.iter().all(|c| c.relay_id != r.relay_id)
                })
                .cloned()
                .collect();
            spares.shuffle(&mut rng);
            // They are taken from the end.
            spares.sort_by_key(|r| !own_rendezvous.contains(&r.relay_id));
            (chosen, spares)
        };

        let pool_size = self.gateway_pool.pool_size().await.max(1);
        let initial_surbs = self.config.initial_surbs_per_path;
        let attempts = if spares.is_empty() {
            self.config.control_max_attempts
        } else {
            2
        };
        let begin = |opening: &mut tokio::task::JoinSet<_>, slot: usize, relay: RelayDescriptor| {
            let core = Arc::clone(self);
            let topology = topology.clone();
            opening.spawn(async move {
                let path_id = (slot as u16) + 1;
                let gateway = slot % pool_size;
                let res = core
                    .open_blind_rx_channel_with_limit(
                        &topology,
                        &relay,
                        path_id,
                        1,
                        gateway,
                        initial_surbs,
                        attempts,
                    )
                    .await;
                (slot, res)
            });
        };

        let mut paths: Vec<Option<OpenedRxPath>> = vec![None; chosen.len()];
        let mut opening = tokio::task::JoinSet::new();
        for (slot, relay) in chosen.into_iter().enumerate() {
            begin(&mut opening, slot, relay);
        }
        let patience = self.config.control_retry_interval;
        let mut too_slow = tokio::time::interval_at(Instant::now() + patience, patience);
        let mut first_err: Option<TransportError> = None;
        while paths.iter().any(Option::is_none) {
            let mut needs_spare: Vec<usize> = Vec::new();
            tokio::select! {
                opened = opening.join_next() => match opened {
                    Some(Ok((slot, Ok(path)))) if paths[slot].is_none() => paths[slot] = Some(path),
                    Some(Ok((_, Ok(too_late)))) => self.close_rx_paths(&[too_late]).await,
                    Some(Ok((slot, Err(err)))) => {
                        first_err.get_or_insert(err);
                        if paths[slot].is_none() {
                            needs_spare.push(slot);
                        }
                    }
                    Some(Err(_)) => {
                        first_err.get_or_insert(TransportError::Protocol("rx open task panicked"));
                    }
                    None => break,
                },
                _ = too_slow.tick() => {
                    needs_spare.extend((0..paths.len()).filter(|&slot| paths[slot].is_none()));
                }
            }
            for slot in needs_spare {
                if let Some(relay) = spares.pop() {
                    begin(&mut opening, slot, relay);
                }
            }
        }

        // A channel that opens after all is closed again.
        let core = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(opened) = opening.join_next().await {
                if let Ok((_, Ok(too_late))) = opened {
                    core.close_rx_paths(&[too_late]).await;
                }
            }
        });

        let complete = paths.iter().all(Option::is_some);
        let paths: Vec<OpenedRxPath> = paths.into_iter().flatten().collect();
        if !complete {
            self.close_rx_paths(&paths).await;
            return Err(first_err.unwrap_or(TransportError::Timeout("OpenChannel")));
        }
        Ok(paths)
    }

    /// Register a blinded `OpenIntro` slot on a deterministic HRW rendezvous relay.
    async fn open_intro_slot(
        self: &Arc<Self>,
        topology: &EpochTopology,
        relay: &RelayDescriptor,
        blinded_kp: &BlindedKeypair,
        gateway_idx: usize,
    ) -> Result<(), TransportError> {
        let blinded_id = blinded_kp.blinded_peer_id();
        let epoch_id = topology.epoch_id();
        let mut difficulty = self.pow_bits_for(&relay.relay_id, topology);
        let mut last_err = TransportError::Timeout("OpenIntro");

        for attempt in 0..self.config.control_max_attempts {
            let ttl_secs = self
                .config
                .channel_ttl_secs
                .saturating_sub(attempt as u32)
                .max(30);
            let bucket = self.current_time_bucket_for(topology);
            let challenge = derive_pow_challenge(&relay.relay_id, &topology.epoch_seed(), bucket);
            let binding = open_intro_pow_binding(&blinded_id, epoch_id, ttl_secs);
            let pow = solve_pow(
                &challenge,
                &binding,
                difficulty,
                self.config.max_pow_iterations,
            )?;

            let sig_input = open_intro_signing_bytes(&blinded_id, epoch_id, ttl_secs);
            let signature = blinded_kp.sign(&sig_input)?;

            let (ack_tx, ack_rx) = oneshot::channel();
            {
                let mut d = self
                    .demux
                    .lock()
                    .map_err(|_| TransportError::Protocol("demux lock poisoned"))?;
                d.open_intro_waiters
                    .entry(blinded_id)
                    .or_default()
                    .push(ack_tx);
            }

            let msg = RelayMessage::OpenIntro {
                blinded_peer_id: blinded_id,
                epoch_id,
                ttl_secs,
                pow,
                signature,
            };
            let encoded = msg.encode()?;
            let total_surbs = self.config.intro_surbs_per_node.saturating_add(1).min(64);
            if let Err(err) = self
                .gateway_pool
                .send_anonymous_via(gateway_idx, &relay.address, encoded, total_surbs)
                .await
            {
                last_err = TransportError::Mixnet(err);
                tokio::time::sleep(self.config.control_retry_interval).await;
                continue;
            }

            match tokio::time::timeout(self.config.control_retry_interval * 2, ack_rx).await {
                Ok(Ok(info)) => {
                    self.update_pow_hint(relay.relay_id, info.current_difficulty_bits);
                    if info.accepted {
                        return Ok(());
                    }
                    if info.reject_reason == Some(RelayRejectReason::InsufficientPow) {
                        difficulty = info.current_difficulty_bits.max(difficulty);
                        last_err =
                            TransportError::RelayRejected(RelayRejectReason::InsufficientPow);
                        continue;
                    }
                    last_err = TransportError::RelayRejected(
                        info.reject_reason
                            .unwrap_or(RelayRejectReason::InvalidRequest),
                    );
                }
                Ok(Err(_)) => return Err(TransportError::Closed),
                Err(_) => {
                    last_err = TransportError::Timeout("OpenIntroAck");
                }
            }
        }

        Err(last_err)
    }

    /// Deposit an encrypted `WakeCapsule` onto a deterministic HRW rendezvous relay with adaptive PoW.
    async fn deposit_wake_capsule_at(
        self: &Arc<Self>,
        topology: &EpochTopology,
        relay: &RelayDescriptor,
        capsule: &WakeCapsule,
    ) -> Result<(), TransportError> {
        let mut difficulty = self.pow_bits_for(&relay.relay_id, topology);
        let mut last_err = TransportError::Timeout("DepositWakeCapsule");
        let binding = deposit_wake_pow_binding(capsule);

        for attempt in 0..self.config.control_max_attempts {
            // Adjust capsule TTL slightly on retry after timeout only if needed; note that
            // WakeCapsule::seal_intro does NOT bind ttl_secs inside the Noise prologue,
            // so PoW binding stays fresh on retry while preserving identical capsule_id!
            let mut attempt_capsule = capsule.clone();
            if attempt > 0 {
                attempt_capsule.ttl_secs = attempt_capsule
                    .ttl_secs
                    .saturating_sub(attempt as u32)
                    .max(10);
            }
            let attempt_binding = if attempt == 0 {
                binding
            } else {
                deposit_wake_pow_binding(&attempt_capsule)
            };

            let bucket = self.current_time_bucket_for(topology);
            let challenge = derive_pow_challenge(&relay.relay_id, &topology.epoch_seed(), bucket);
            let pow = solve_pow(
                &challenge,
                &attempt_binding,
                difficulty,
                self.config.max_pow_iterations,
            )?;

            let (ack_tx, ack_rx) = oneshot::channel();
            {
                let mut d = self
                    .demux
                    .lock()
                    .map_err(|_| TransportError::Protocol("demux lock poisoned"))?;
                d.deposit_wake_waiters
                    .entry(capsule.capsule_id)
                    .or_default()
                    .push(ack_tx);
            }

            let encoded = RelayMessage::DepositWakeCapsule {
                capsule: attempt_capsule,
                pow,
            }
            .encode()?;

            if let Err(err) = self
                .gateway_pool
                .send_anonymous(&relay.address, encoded, 1)
                .await
            {
                last_err = TransportError::Mixnet(err);
                tokio::time::sleep(self.config.control_retry_interval).await;
                continue;
            }

            match tokio::time::timeout(self.config.control_retry_interval * 2, ack_rx).await {
                Ok(Ok(info)) => {
                    self.update_pow_hint(relay.relay_id, info.current_difficulty_bits);
                    if info.accepted {
                        return Ok(());
                    }
                    if info.reject_reason == Some(RelayRejectReason::InsufficientPow) {
                        difficulty = info.current_difficulty_bits.max(difficulty);
                        last_err =
                            TransportError::RelayRejected(RelayRejectReason::InsufficientPow);
                        continue;
                    }
                    return Err(TransportError::RelayRejected(
                        info.reject_reason
                            .unwrap_or(RelayRejectReason::InvalidRequest),
                    ));
                }
                Ok(Err(_)) => return Err(TransportError::Closed),
                Err(_) => {
                    last_err = TransportError::Timeout("DepositWakeAck");
                }
            }
        }

        Err(last_err)
    }

    /// Poll a single HRW rendezvous relay for queued `WakeCapsule`s using our `BlindedKeypair`.
    async fn poll_wake_capsules_at(
        self: &Arc<Self>,
        topology: &EpochTopology,
        relay: &RelayDescriptor,
        blinded_kp: &BlindedKeypair,
    ) -> Result<Vec<WakeCapsule>, TransportError> {
        let blinded_target = blinded_kp.blinded_peer_id();
        let epoch_id = topology.epoch_id();
        let timestamp_secs = self.current_logical_secs();
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);

        let sig_input = poll_wake_signing_bytes(&blinded_target, epoch_id, timestamp_secs, &nonce);
        let signature = blinded_kp.sign(&sig_input)?;

        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut d = self
                .demux
                .lock()
                .map_err(|_| TransportError::Protocol("demux lock poisoned"))?;
            d.poll_wake_waiters
                .entry(blinded_target)
                .or_default()
                .push(resp_tx);
        }

        let encoded = RelayMessage::PollWakeCapsules {
            blinded_target,
            epoch_id,
            timestamp_secs,
            nonce,
            signature,
        }
        .encode()?;

        // 6 reply SURBs still fit inside a single outbound Nym RegularPacket, and can carry the
        // `MAX_WAKE_POLL_BYTES` of one response. What does not fit waits for the next poll.
        const POLL_WAKE_REPLY_SURBS: u16 = 6;
        self.gateway_pool
            .send_anonymous(&relay.address, encoded, POLL_WAKE_REPLY_SURBS)
            .await?;

        match tokio::time::timeout(self.config.control_retry_interval * 2, resp_rx).await {
            Ok(Ok(capsules)) => Ok(capsules),
            Ok(Err(_)) => Err(TransportError::Closed),
            Err(_) => Err(TransportError::Timeout("PollWakeResponse")),
        }
    }

    fn register_session_tokens(
        self: &Arc<Self>,
        rx_paths: &[OpenedRxPath],
    ) -> (mpsc::Sender<SessionInbound>, mpsc::Receiver<SessionInbound>) {
        let (tx, rx) = mpsc::channel(SESSION_INBOUND_CHANNEL_CAP);
        if let Ok(mut d) = self.demux.lock() {
            for p in rx_paths {
                d.sessions_by_token.insert(p.spec.token, tx.clone());
            }
        }
        (tx, rx)
    }

    fn make_token_cleanup_callback(self: &Arc<Self>) -> TokenCleanupFn {
        let core = Arc::clone(self);
        Arc::new(move |tokens: &[RendezvousToken]| {
            if let Ok(mut d) = core.demux.lock() {
                for tok in tokens {
                    d.sessions_by_token.remove(tok);
                }
            }
        })
    }

    /// Build a non-blocking `PathOpenerFn` for Make-Before-Break Hop-Scotch rotation and failover.
    ///
    /// Automatically iterates across shuffled disjoint candidate relays so dead relays are
    /// skipped cleanly without stalling the active `SessionEngine`.
    fn make_path_opener_callback(
        self: &Arc<Self>,
        session_tx: mpsc::Sender<SessionInbound>,
    ) -> PathOpenerFn {
        let core = Arc::clone(self);
        Arc::new(move |req: PathOpenRequest| {
            let core = Arc::clone(&core);
            let session_tx = session_tx.clone();
            tokio::spawn(async move {
                // The session can be older than the current epoch.
                let topologies = core.topologies();
                let topology = topologies.primary();
                let mut candidates: Vec<RelayDescriptor> = topology
                    .relays()
                    .iter()
                    .filter(|r| !req.excluded_relays.contains(&r.relay_id))
                    .cloned()
                    .collect();
                {
                    let mut rng = OsRng;
                    candidates.shuffle(&mut rng);
                }
                let own_rendezvous = core.own_rendezvous();
                candidates.sort_by_key(|r| own_rendezvous.contains(&r.relay_id));
                // The peer may still have the other list, so relays in both come first.
                if let Some(other) = topologies.grace() {
                    candidates.sort_by_key(|r| other.address_of(&r.relay_id).is_none());
                }

                if candidates.is_empty() {
                    let _ = session_tx
                        .send(SessionInbound::PathOpened(Box::new(PathOpenResult {
                            replacing_path_id: req.replacing_path_id,
                            is_failover: req.is_failover,
                            outcome: Err(TransportError::InsufficientDisjointRelays {
                                needed: 1,
                                available: 0,
                            }),
                        })))
                        .await;
                    return;
                }

                let mut last_err = TransportError::Timeout("HopScotch OpenChannel");
                let per_candidate_attempts = if candidates.len() > 1 {
                    2
                } else {
                    core.config.control_max_attempts
                };
                for candidate in candidates {
                    match core
                        .open_blind_rx_channel_with_limit(
                            topology,
                            &candidate,
                            req.new_path_id,
                            req.generation,
                            req.gateway_idx,
                            core.config.initial_surbs_per_path,
                            per_candidate_attempts,
                        )
                        .await
                    {
                        Ok(opened) => {
                            // Register token into endpoint demux BEFORE notifying SessionEngine.
                            if let Ok(mut d) = core.demux.lock() {
                                d.sessions_by_token
                                    .insert(opened.spec.token, session_tx.clone());
                            }
                            let _ = session_tx
                                .send(SessionInbound::PathOpened(Box::new(PathOpenResult {
                                    replacing_path_id: req.replacing_path_id,
                                    is_failover: req.is_failover,
                                    outcome: Ok(opened),
                                })))
                                .await;
                            return;
                        }
                        Err(err) => {
                            last_err = err;
                        }
                    }
                }

                let _ = session_tx
                    .send(SessionInbound::PathOpened(Box::new(PathOpenResult {
                        replacing_path_id: req.replacing_path_id,
                        is_failover: req.is_failover,
                        outcome: Err(last_err),
                    })))
                    .await;
            });
        })
    }

    fn resolve_remote_paths(
        &self,
        topology: &EpochTopology,
        specs: &[RelayPathSpec],
    ) -> Result<Vec<RemoteTxPath>, TransportError> {
        let mut out = Vec::with_capacity(specs.len());
        let mut unknown = None;
        for spec in specs {
            match topology.address_of(&spec.relay_id) {
                Some(addr) => out.push(RemoteTxPath {
                    spec: *spec,
                    relay_addr: addr.clone(),
                }),
                None => unknown = Some(spec.relay_id),
            }
        }
        // The lists of two peers can differ by a relay that one of them has not seen yet.
        // One path that both know is enough; the peer replaces the silent one later.
        match unknown {
            Some(relay) if out.is_empty() => Err(TransportError::UnknownRelay(relay)),
            Some(relay) => {
                warn!(%relay, "the peer also uses a relay that is not in our topology");
                Ok(out)
            }
            None => Ok(out),
        }
    }

    async fn close_rx_paths(&self, rx_paths: &[OpenedRxPath]) {
        for p in rx_paths {
            if let Ok(enc) = (RelayMessage::CloseChannel {
                token: p.spec.token,
                close_secret: p.close_secret,
            })
            .encode()
            {
                let _ = self
                    .gateway_pool
                    .send_anonymous_via(p.gateway_idx, &p.relay_addr, enc, 0)
                    .await;
            }
        }
    }
}

/// Anonymous P2P transport endpoint managing a multi-gateway `GatewayPool`,
/// deterministic HRW discovery, blind session multiplexing, and WakeCapsule handoff.
pub struct BlindEndpoint {
    core: Arc<EndpointCore>,
    demux_task: JoinHandle<()>,
}

impl fmt::Debug for BlindEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindEndpoint")
            .field("peer_id", &self.core.identity.peer_id())
            .field("epoch_id", &self.core.topologies().primary().epoch_id())
            .finish_non_exhaustive()
    }
}

impl BlindEndpoint {
    /// Initialize a `BlindEndpoint` backed by `backend` with a multi-gateway `GatewayPool`.
    pub async fn new(
        identity: IdentityKeypair,
        topology: EpochTopology,
        backend: Arc<dyn MixnetBackend>,
        config: TransportConfig,
    ) -> Result<Self, TransportError> {
        Self::new_with_grace(identity, topology, None, None, backend, config).await
    }

    /// Initialize a `BlindEndpoint` that also accepts an optional grace epoch topology.
    ///
    /// When `grace_topology` is `None`, behavior is identical to [`Self::new`].
    /// The grace epoch id must differ from the primary topology epoch id.
    pub async fn new_with_grace(
        identity: IdentityKeypair,
        topology: EpochTopology,
        grace_topology: Option<EpochTopology>,
        grace_expires_at_unix_secs: Option<u64>,
        backend: Arc<dyn MixnetBackend>,
        config: TransportConfig,
    ) -> Result<Self, TransportError> {
        let topologies = Topologies::new(topology, grace_topology, grace_expires_at_unix_secs)?;
        let gateway_pool = Arc::new(GatewayPool::new(backend, config.gateway_pool).await?);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let core = Arc::new(EndpointCore {
            identity,
            topologies: watch::Sender::new(Arc::new(topologies)),
            config,
            gateway_pool,
            demux: Mutex::new(DemuxTables::new()),
            shutdown_tx,
            shutdown_rx: shutdown_rx.clone(),
        });

        let demux_task = spawn_demux_loop(Arc::clone(&core), shutdown_rx);
        Ok(Self { core, demux_task })
    }

    /// Return this endpoint's long-term `PeerId`.
    pub fn peer_id(&self) -> PeerId {
        self.core.identity.peer_id()
    }

    /// Return the active `EpochTopology`.
    pub fn topology(&self) -> EpochTopology {
        self.core.topologies().primary().clone()
    }

    /// Move to other topologies, usually those of the next epoch. Open sessions go on and take
    /// their next paths from the new list, and a listener registers at its new relays.
    pub fn set_topologies(&self, topologies: Topologies) {
        self.core.topologies.send_replace(Arc::new(topologies));
    }

    /// Return the `GatewayPool` managing this endpoint's ephemeral mixnet clients.
    pub fn gateway_pool(&self) -> &Arc<GatewayPool> {
        &self.core.gateway_pool
    }

    /// Bind a [`BlindListener`] by registering blinded `OpenIntro` slots at this
    /// peer's `k = 3` deterministic HRW epoch rendezvous nodes and automatically
    /// polling for queued `WakeCapsule`s.
    pub async fn listen(&self) -> Result<BlindListener, TransportError> {
        let listen_epochs = self.core.listen_epochs()?;
        let (blinded_id, rendezvous) = (
            listen_epochs[0].blinded_id,
            listen_epochs[0].rendezvous.clone(),
        );

        let (intro_tx, intro_rx) = mpsc::channel(self.core.config.accept_queue_capacity * 2);
        {
            let mut d = self
                .core
                .demux
                .lock()
                .map_err(|_| TransportError::Protocol("demux lock poisoned"))?;
            d.intro_inbound_tx = Some(intro_tx);
        }

        // One relay is enough to be found. The others go on in the background, so that one that
        // is down does not hold up the start.
        let mut registering = register_at_relays(&self.core, listen_epochs).await;
        loop {
            match registering.join_next().await {
                Some(Ok(Ok(()))) => break,
                Some(_) => {}
                None => {
                    return Err(TransportError::Timeout(
                        "failed to open intro slot at any HRW rendezvous relay",
                    ));
                }
            }
        }
        registering.detach_all();

        let (accept_tx, accept_rx) = mpsc::channel(self.core.config.accept_queue_capacity);
        let listener_task = spawn_listener_accept_loop(
            Arc::clone(&self.core),
            intro_rx,
            accept_tx,
            self.core.shutdown_rx.clone(),
        );

        Ok(BlindListener {
            local_peer_id: self.core.identity.peer_id(),
            blinded_peer_id: blinded_id,
            rendezvous_relays: rendezvous,
            accept_rx,
            _listener_task: listener_task,
        })
    }

    /// Dial `remote_peer` using default traffic profile and empty ALPN.
    pub async fn dial(&self, remote_peer: PeerId) -> Result<BlindStream, TransportError> {
        self.dial_with_profile(remote_peer, self.core.config.default_profile, Vec::new())
            .await
    }

    /// Dial `remote_peer` via deterministic HRW epoch rendezvous + 1-RTT `Noise_IK`,
    /// automatically falling back to depositing an encrypted `WakeCapsule` across
    /// `k = 3` HRW nodes when `enable_wake_capsule_fallback` is enabled and the peer is offline.
    pub async fn dial_with_profile(
        &self,
        remote_peer: PeerId,
        traffic_profile: TrafficProfile,
        alpn: Vec<u8>,
    ) -> Result<BlindStream, TransportError> {
        traffic_profile.validate()?;

        let topologies = self.core.topologies();
        let primary = topologies.primary().clone();
        let grace = topologies.grace().cloned();

        // Single-epoch mode (no active grace topology) keeps the original live-then-wake path.
        let Some(grace) = grace else {
            return self
                .dial_on_topology(remote_peer, traffic_profile, alpn, primary, true)
                .await;
        };

        match self
            .dial_on_topology(
                remote_peer,
                traffic_profile,
                alpn.clone(),
                primary.clone(),
                false,
            )
            .await
        {
            Ok(stream) => Ok(stream),
            Err(err) => {
                let retry_grace = matches!(
                    err,
                    TransportError::PeerOffline | TransportError::Timeout(_)
                );
                if !retry_grace {
                    return Err(err);
                }
                match self
                    .dial_on_topology(
                        remote_peer,
                        traffic_profile,
                        alpn.clone(),
                        grace.clone(),
                        false,
                    )
                    .await
                {
                    Ok(stream) => Ok(stream),
                    Err(grace_live_err) => {
                        if !self.core.config.enable_wake_capsule_fallback {
                            return Err(grace_live_err);
                        }
                        match self
                            .dial_on_topology(
                                remote_peer,
                                traffic_profile,
                                alpn.clone(),
                                primary,
                                true,
                            )
                            .await
                        {
                            Ok(stream) => Ok(stream),
                            Err(_) => {
                                self.dial_on_topology(
                                    remote_peer,
                                    traffic_profile,
                                    alpn,
                                    grace,
                                    true,
                                )
                                .await
                            }
                        }
                    }
                }
            }
        }
    }

    async fn dial_on_topology(
        &self,
        remote_peer: PeerId,
        traffic_profile: TrafficProfile,
        alpn: Vec<u8>,
        topology: EpochTopology,
        allow_wake: bool,
    ) -> Result<BlindStream, TransportError> {
        // 1. Open our own blind Rx paths (`paths_per_direction` distinct relays).
        let rx_paths = self
            .core
            .open_disjoint_rx_paths(
                &topology,
                self.core.config.paths_per_direction,
                &HashSet::new(),
            )
            .await?;

        let mut session_id = [0u8; 16];
        OsRng.fill_bytes(&mut session_id);

        let intro = IntroDescriptor {
            version: WIRE_PROTOCOL_VERSION,
            initiator_peer_id: self.core.identity.peer_id(),
            session_id,
            epoch_id: topology.epoch_id(),
            return_paths: rx_paths.iter().map(|p| p.spec).collect(),
            traffic_profile,
            alpn,
        };
        let intro_bytes = intro.encode()?;

        // 2. Construct live Noise_IK message 1 padded to exact FIXED_FRAME_SIZE (1544 B) FixedWireFrame.
        let mut hs = NoiseHandshake::new_ik_initiator(
            &self.core.identity,
            &remote_peer,
            SESSION_HANDSHAKE_PROLOGUE,
        )?;
        let m1_raw = hs.write_message(&intro_bytes)?;
        let m1_frame = FixedWireFrame::pack_handshake(&m1_raw, &mut OsRng)?;

        // 3. Register a temporary oneshot waiter on all of our Rx tokens to catch responder's reply.
        let (m2_tx, mut m2_rx) = oneshot::channel::<FixedWireFrame>();
        let pending_handle = Arc::new(Mutex::new(PendingDialHandshake { m2_tx: Some(m2_tx) }));
        {
            let mut d = self
                .core
                .demux
                .lock()
                .map_err(|_| TransportError::Protocol("demux lock poisoned"))?;
            for p in &rx_paths {
                d.pending_dials
                    .insert(p.spec.token, Arc::clone(&pending_handle));
            }
        }

        // 4. Deterministically locate remote_peer's k=3 HRW rendezvous nodes (ZERO DHT lookups!).
        let (blinded_target, rendezvous_nodes) =
            topology.rendezvous_nodes(&remote_peer, self.core.config.rendezvous_k)?;
        let places = self.core.meeting_places(rendezvous_nodes);
        let call_order = places.call_order();

        let deliver_msg = RelayMessage::DeliverIntro {
            blinded_target,
            epoch_id: topology.epoch_id(),
            frame: m1_frame,
        }
        .encode()?;

        let deadline = Instant::now() + self.core.config.dial_timeout;
        let mut offline_nodes: HashSet<RelayId> = HashSet::new();
        let mut m2_frame_opt: Option<FixedWireFrame> = None;
        let mut peer_offline = false;
        let mut node_cursor = 0usize;

        while Instant::now() < deadline {
            let target_relay = call_order[node_cursor % call_order.len()];
            node_cursor = node_cursor.wrapping_add(1);

            let (ack_tx, ack_rx) = oneshot::channel();
            {
                if let Ok(mut d) = self.core.demux.lock() {
                    d.deliver_intro_waiters
                        .entry(blinded_target)
                        .or_default()
                        .push(ack_tx);
                }
            }

            let _ = self
                .core
                .gateway_pool
                .send_anonymous(&target_relay.address, deliver_msg.clone(), 1)
                .await;

            let mut retry_sleep =
                Box::pin(tokio::time::sleep(self.core.config.control_retry_interval));
            tokio::pin!(ack_rx);

            let mut got_ack = false;
            loop {
                tokio::select! {
                    biased;
                    m2_res = &mut m2_rx => {
                        if let Ok(frame) = m2_res {
                            m2_frame_opt = Some(frame);
                        }
                        break;
                    }
                    ack_res = &mut ack_rx, if !got_ack => {
                        got_ack = true;
                        if let Ok(info) = ack_res {
                            if info.delivered {
                                offline_nodes.clear();
                                // Relay confirmed m1 was forwarded to the listener's intro slot;
                                // give the responder ample time to open its disjoint Rx channels
                                // and return Noise_IK m2 before consuming another intro SURB.
                                let extended = self.core.config.control_retry_interval * 3;
                                retry_sleep.as_mut().reset(Instant::now() + extended);
                            } else if info.reject_reason == Some(RelayRejectReason::PeerOffline) {
                                offline_nodes.insert(target_relay.relay_id);
                                peer_offline = places
                                    .preferred()
                                    .iter()
                                    .all(|relay| offline_nodes.contains(&relay.relay_id));
                                break;
                            }
                        }
                    }
                    _ = &mut retry_sleep => {
                        break;
                    }
                }
            }

            if m2_frame_opt.is_some() || peer_offline {
                break;
            }
        }

        // 5A. Live intro succeeded!
        if let Some(m2_frame) = m2_frame_opt {
            self.clear_pending_dial_tokens(&rx_paths);
            return self
                .finish_live_dial(hs, m2_frame, session_id, remote_peer, rx_paths, &topology)
                .await;
        }

        // 5B. Peer is offline (or live intro timed out) — check WakeCapsule fallback!
        if !allow_wake || !self.core.config.enable_wake_capsule_fallback {
            self.cleanup_pending_dial(&rx_paths).await;
            return if peer_offline {
                Err(TransportError::PeerOffline)
            } else {
                Err(TransportError::Timeout("waiting for responder IntroAccept"))
            };
        }

        debug!(
            target = %remote_peer,
            separate = places.separate.len(),
            shared = places.shared.len(),
            "live intro unreachable; depositing encrypted WakeCapsule across HRW slots"
        );

        let mut capsule_id = [0u8; 16];
        OsRng.fill_bytes(&mut capsule_id);
        let capsule = WakeCapsule::seal_intro(
            &self.core.identity,
            &remote_peer,
            topology.epoch_id(),
            blinded_target,
            capsule_id,
            self.core.config.wake_capsule_ttl_secs,
            &intro,
        )?;

        let mut deposited = 0usize;
        for relays in [&places.separate, &places.shared] {
            for relay in relays {
                if self
                    .core
                    .deposit_wake_capsule_at(&topology, relay, &capsule)
                    .await
                    .is_ok()
                {
                    deposited += 1;
                }
            }
            if deposited > 0 {
                break;
            }
        }
        if deposited == 0 {
            self.cleanup_pending_dial(&rx_paths).await;
            return Err(TransportError::Timeout(
                "failed to deposit WakeCapsule at any HRW rendezvous relay",
            ));
        }

        // Wait for woken peer's reverse Noise_IK m1 on our open Rx paths, refreshing SURBs
        // periodically so channels stay alive during long sleeps!
        let wake_deadline = Instant::now() + self.core.config.wake_wait_timeout;
        let mut last_refresh = Instant::now();
        let mut rev_m1_opt = None;

        while Instant::now() < wake_deadline {
            let remaining = wake_deadline.saturating_duration_since(Instant::now());
            let step = remaining.min(
                self.core
                    .config
                    .surb_refresh_interval
                    .max(Duration::from_millis(500)),
            );
            match tokio::time::timeout(step, &mut m2_rx).await {
                Ok(Ok(frame)) => {
                    rev_m1_opt = Some(frame);
                    break;
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    if last_refresh.elapsed() >= self.core.config.surb_refresh_interval {
                        last_refresh = Instant::now();
                        for p in &rx_paths {
                            if let Ok(enc) = (RelayMessage::ReplenishSurbs {
                                token: p.spec.token,
                                surb_count: 8,
                            })
                            .encode()
                            {
                                let _ = self
                                    .core
                                    .gateway_pool
                                    .send_anonymous_via(p.gateway_idx, &p.relay_addr, enc, 8)
                                    .await;
                            }
                        }
                    }
                }
            }
        }

        self.clear_pending_dial_tokens(&rx_paths);

        let Some(rev_m1_frame) = rev_m1_opt else {
            self.core.close_rx_paths(&rx_paths).await;
            return Err(TransportError::Timeout(
                "timed out waiting for offline peer to wake from WakeCapsule",
            ));
        };

        // Peer may have answered EITHER via reverse wake Noise_IK (normal wake path) OR via
        // live Noise_IK m2 if peer came online right as WakeCapsule was being deposited!
        if let Ok(rev_stream) = self
            .try_finish_wake_reverse_dial(
                &rev_m1_frame,
                session_id,
                remote_peer,
                &rx_paths,
                &topology,
            )
            .await
        {
            return Ok(rev_stream);
        }

        // Fallback check: try live m2 if peer happened to respond via live intro.
        self.finish_live_dial(
            hs,
            rev_m1_frame,
            session_id,
            remote_peer,
            rx_paths,
            &topology,
        )
        .await
    }

    async fn finish_live_dial(
        &self,
        mut hs: NoiseHandshake,
        m2_frame: FixedWireFrame,
        session_id: [u8; 16],
        remote_peer: PeerId,
        rx_paths: Vec<OpenedRxPath>,
        topology: &EpochTopology,
    ) -> Result<BlindStream, TransportError> {
        let m2_raw = m2_frame.unpack_handshake()?;
        let accept_bytes = hs.read_message(m2_raw)?;
        hs.verify_remote_peer(&remote_peer)?;

        let accept_frame = wire::SessionFrame::decode_bounded(&accept_bytes)?;
        let wire::SessionFrame::Control(ControlFrame::IntroAccept {
            session_id: resp_sid,
            responder_peer_id,
            return_paths: peer_rx_specs,
            accepted_profile,
        }) = accept_frame
        else {
            self.core.close_rx_paths(&rx_paths).await;
            return Err(TransportError::Protocol(
                "expected ControlFrame::IntroAccept in Noise m2",
            ));
        };

        if resp_sid != session_id || responder_peer_id != remote_peer {
            self.core.close_rx_paths(&rx_paths).await;
            return Err(TransportError::Protocol(
                "IntroAccept session_id or responder_peer_id mismatch",
            ));
        }

        let tx_relay_ids: Vec<RelayId> = peer_rx_specs.iter().map(|p| p.relay_id).collect();
        let rx_relay_ids: Vec<RelayId> = rx_paths.iter().map(|p| p.spec.relay_id).collect();
        if let Err(err) = topology.verify_disjoint(&tx_relay_ids, &rx_relay_ids) {
            self.core.close_rx_paths(&rx_paths).await;
            return Err(err);
        }

        let tx_paths = self.core.resolve_remote_paths(topology, &peer_rx_specs)?;
        let noise = hs.into_transport()?;
        let (session_tx, inbound_rx) = self.core.register_session_tokens(&rx_paths);
        let path_opener = self.core.make_path_opener_callback(session_tx);

        Ok(spawn_session(SessionSpawnParams {
            local_peer_id: self.core.identity.peer_id(),
            remote_peer_id: remote_peer,
            session_id,
            topologies: self.core.topologies.subscribe(),
            noise,
            tx_paths,
            rx_paths,
            profile: accepted_profile,
            config: self.core.config.clone(),
            gateway_pool: Arc::clone(&self.core.gateway_pool),
            inbound_rx,
            endpoint_shutdown: self.core.shutdown_rx.clone(),
            on_close_tokens: self.core.make_token_cleanup_callback(),
            path_opener,
            responder_m2_resend: None,
            established: None,
            send_initial_ack: true,
        }))
    }

    async fn try_finish_wake_reverse_dial(
        &self,
        rev_m1_frame: &FixedWireFrame,
        session_id: [u8; 16],
        remote_peer: PeerId,
        rx_paths: &[OpenedRxPath],
        topology: &EpochTopology,
    ) -> Result<BlindStream, TransportError> {
        let rev_m1_raw = rev_m1_frame.unpack_handshake()?;
        let mut rev_hs =
            NoiseHandshake::new_ik_responder(&self.core.identity, WAKE_REVERSE_HANDSHAKE_PROLOGUE)?;
        let accept_bytes = rev_hs.read_message(rev_m1_raw)?;
        rev_hs.verify_remote_peer(&remote_peer)?;

        let accept_frame = wire::SessionFrame::decode_bounded(&accept_bytes)?;
        let wire::SessionFrame::Control(ControlFrame::IntroAccept {
            session_id: resp_sid,
            responder_peer_id,
            return_paths: peer_rx_specs,
            accepted_profile,
        }) = accept_frame
        else {
            return Err(TransportError::Protocol(
                "expected ControlFrame::IntroAccept in reverse wake m1",
            ));
        };

        if resp_sid != session_id || responder_peer_id != remote_peer {
            return Err(TransportError::Protocol(
                "reverse wake IntroAccept session_id or responder_peer_id mismatch",
            ));
        }

        let tx_relay_ids: Vec<RelayId> = peer_rx_specs.iter().map(|p| p.relay_id).collect();
        let rx_relay_ids: Vec<RelayId> = rx_paths.iter().map(|p| p.spec.relay_id).collect();
        topology.verify_disjoint(&tx_relay_ids, &rx_relay_ids)?;

        let tx_paths = self.core.resolve_remote_paths(topology, &peer_rx_specs)?;

        // Send reverse Noise_IK m2 across ALL of woken peer's Rx paths!
        let rev_m2_raw = rev_hs.write_message(b"wake-ack")?;
        let rev_m2_frame = FixedWireFrame::pack_handshake(&rev_m2_raw, &mut OsRng)?;
        let noise = rev_hs.into_transport()?;

        let (session_tx, inbound_rx) = self.core.register_session_tokens(rx_paths);
        let path_opener = self.core.make_path_opener_callback(session_tx);

        for tx in &tx_paths {
            if let Ok(enc) = (RelayMessage::ForwardCell {
                token: tx.spec.token,
                frame: rev_m2_frame.clone(),
            })
            .encode()
            {
                let _ = self
                    .core
                    .gateway_pool
                    .send_anonymous(&tx.relay_addr, enc, 0)
                    .await;
            }
        }

        Ok(spawn_session(SessionSpawnParams {
            local_peer_id: self.core.identity.peer_id(),
            remote_peer_id: remote_peer,
            session_id,
            topologies: self.core.topologies.subscribe(),
            noise,
            tx_paths,
            rx_paths: rx_paths.to_vec(),
            profile: accepted_profile,
            config: self.core.config.clone(),
            gateway_pool: Arc::clone(&self.core.gateway_pool),
            inbound_rx,
            endpoint_shutdown: self.core.shutdown_rx.clone(),
            on_close_tokens: self.core.make_token_cleanup_callback(),
            path_opener,
            responder_m2_resend: Some(rev_m2_frame),
            established: None,
            send_initial_ack: false,
        }))
    }

    fn clear_pending_dial_tokens(&self, rx_paths: &[OpenedRxPath]) {
        if let Ok(mut d) = self.core.demux.lock() {
            for p in rx_paths {
                d.pending_dials.remove(&p.spec.token);
            }
        }
    }

    async fn cleanup_pending_dial(&self, rx_paths: &[OpenedRxPath]) {
        self.clear_pending_dial_tokens(rx_paths);
        self.core.close_rx_paths(rx_paths).await;
    }

    /// Gracefully shut down this endpoint, all active sessions, and its `GatewayPool`.
    pub async fn shutdown(self) {
        let _ = self.core.shutdown_tx.send(true);
        // Allow active SessionEngine tasks to flush authenticated `CloseChannel`
        // frames into the gateway pool before disconnecting ephemeral Nym clients.
        tokio::time::sleep(Duration::from_millis(200)).await;
        self.core.gateway_pool.shutdown().await;
        let _ = self.demux_task.await;
    }
}

/// Listener accepting incoming mutually anonymous [`BlindStream`] connections
/// (both live intro handshakes and woken `WakeCapsule` reverse handshakes).
pub struct BlindListener {
    local_peer_id: PeerId,
    blinded_peer_id: BlindedPeerId,
    rendezvous_relays: Vec<RelayDescriptor>,
    accept_rx: mpsc::Receiver<BlindStream>,
    _listener_task: JoinHandle<()>,
}

impl fmt::Debug for BlindListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindListener")
            .field("local_peer_id", &self.local_peer_id)
            .field("blinded_peer_id", &self.blinded_peer_id)
            .field("rendezvous_count", &self.rendezvous_relays.len())
            .finish()
    }
}

impl BlindListener {
    /// Local peer identity of this listener.
    pub fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// Epoch-blinded identity of the epoch in which this listener started.
    pub fn blinded_peer_id(&self) -> BlindedPeerId {
        self.blinded_peer_id
    }

    /// Deterministic HRW rendezvous nodes of the epoch in which this listener started.
    pub fn rendezvous_relays(&self) -> &[RelayDescriptor] {
        &self.rendezvous_relays
    }

    /// Accept the next mutually authenticated, disjoint split-path [`BlindStream`].
    pub async fn accept(&mut self) -> Result<BlindStream, TransportError> {
        self.accept_rx.recv().await.ok_or(TransportError::Closed)
    }
}

fn spawn_demux_loop(
    core: Arc<EndpointCore>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                pkt = core.gateway_pool.recv() => {
                    let Ok(raw) = pkt else {
                        break;
                    };
                    let Ok(msg) = RelayMessage::decode(&raw) else {
                        trace!("endpoint demux dropped malformed RelayMessage");
                        continue;
                    };
                    route_inbound_message(&core, msg);
                }
            }
        }
    })
}

fn deliver_to_live_waiter<T>(waiters: &mut Vec<oneshot::Sender<T>>, value: T) {
    let mut pending = Some(value);
    while !waiters.is_empty() {
        let waiter = waiters.remove(0);
        if let Some(val) = pending.take() {
            match waiter.send(val) {
                Ok(()) => break,
                Err(returned) => {
                    pending = Some(returned);
                }
            }
        }
    }
}

fn route_inbound_message(core: &Arc<EndpointCore>, msg: RelayMessage) {
    let Ok(mut d) = core.demux.lock() else {
        return;
    };

    match msg {
        RelayMessage::OpenChannelAck {
            token,
            accepted,
            current_difficulty_bits,
            reject_reason,
            ..
        } => {
            if let Some(waiter) = d.open_channel_waiters.remove(&token) {
                let _ = waiter.send(OpenChannelAckInfo {
                    accepted,
                    current_difficulty_bits,
                    reject_reason,
                });
            }
        }
        RelayMessage::OpenIntroAck {
            blinded_peer_id,
            accepted,
            current_difficulty_bits,
            reject_reason,
            ..
        } => {
            if let Some(waiters) = d.open_intro_waiters.get_mut(&blinded_peer_id) {
                deliver_to_live_waiter(
                    waiters,
                    OpenIntroAckInfo {
                        accepted,
                        current_difficulty_bits,
                        reject_reason,
                    },
                );
                if waiters.is_empty() {
                    d.open_intro_waiters.remove(&blinded_peer_id);
                }
            }
        }
        RelayMessage::DeliverIntroAck {
            blinded_target,
            delivered,
            reject_reason,
        } => {
            if let Some(waiters) = d.deliver_intro_waiters.get_mut(&blinded_target) {
                deliver_to_live_waiter(
                    waiters,
                    DeliverIntroAckInfo {
                        delivered,
                        reject_reason,
                    },
                );
                if waiters.is_empty() {
                    d.deliver_intro_waiters.remove(&blinded_target);
                }
            }
        }
        RelayMessage::DepositWakeAck {
            capsule_id,
            accepted,
            current_difficulty_bits,
            reject_reason,
        } => {
            if let Some(waiters) = d.deposit_wake_waiters.get_mut(&capsule_id) {
                deliver_to_live_waiter(
                    waiters,
                    DepositWakeAckInfo {
                        accepted,
                        current_difficulty_bits,
                        reject_reason,
                    },
                );
                if waiters.is_empty() {
                    d.deposit_wake_waiters.remove(&capsule_id);
                }
            }
        }
        RelayMessage::PollWakeResponse {
            blinded_target,
            capsules,
        } => {
            if let Some(waiters) = d.poll_wake_waiters.get_mut(&blinded_target) {
                deliver_to_live_waiter(waiters, capsules);
                if waiters.is_empty() {
                    d.poll_wake_waiters.remove(&blinded_target);
                }
            }
        }
        RelayMessage::DeliverIntro {
            blinded_target,
            epoch_id,
            frame,
        } => {
            if let Some(ref tx) = d.intro_inbound_tx {
                let _ = tx.try_send((blinded_target, epoch_id, frame));
            }
        }
        RelayMessage::ForwardCell { token, frame } => {
            if frame.frame_type() == FixedFrameType::NoiseHandshake {
                if let Some(pending) = d.pending_dials.get(&token) {
                    if let Ok(mut guard) = pending.lock() {
                        if let Some(tx) = guard.m2_tx.take() {
                            let _ = tx.send(frame);
                            return;
                        }
                    }
                    return;
                }
            }
            if let Some(session_tx) = d.sessions_by_token.get(&token) {
                let _ = session_tx.try_send(SessionInbound::Cell {
                    token,
                    frame: Box::new(frame),
                });
            }
        }
        RelayMessage::ReplenishSurbsAck {
            token,
            remaining_surbs,
        } => {
            if let Some(session_tx) = d.sessions_by_token.get(&token) {
                let _ = session_tx.try_send(SessionInbound::ReplenishAck {
                    token,
                    remaining_surbs,
                });
            }
        }
        RelayMessage::OpenChannel { .. }
        | RelayMessage::ReplenishSurbs { .. }
        | RelayMessage::CloseChannel { .. }
        | RelayMessage::OpenIntro { .. }
        | RelayMessage::DepositWakeCapsule { .. }
        | RelayMessage::PollWakeCapsules { .. } => {}
    }
}

struct CachedIntroAccept {
    m2_frame: FixedWireFrame,
    return_targets: Vec<(MixnetAddress, RendezvousToken)>,
}

/// The relays where a peer can be called.
///
/// Nym puts the same random sender tag in every message to a relay that carries reply SURBs.
/// A call needs an answer, and so does our own registration. A relay that receives both can
/// tell that they come from the same peer, so it learns who calls whom.
struct MeetingPlaces {
    /// Relays that never saw a registration of ours.
    separate: Vec<RelayDescriptor>,
    /// Relays that did. They are used only when the others do not help.
    shared: Vec<RelayDescriptor>,
}

impl MeetingPlaces {
    /// The relays that decide whether the peer is offline.
    fn preferred(&self) -> &[RelayDescriptor] {
        if self.separate.is_empty() {
            &self.shared
        } else {
            &self.separate
        }
    }

    /// A single separate relay is asked twice, because one message may be slow or lost.
    fn call_order(&self) -> Vec<&RelayDescriptor> {
        let again = self.separate.iter().filter(|_| self.separate.len() == 1);
        self.separate
            .iter()
            .chain(again)
            .chain(&self.shared)
            .collect()
    }
}

#[derive(Clone)]
struct ListenEpoch {
    topology: EpochTopology,
    blinded_id: BlindedPeerId,
    rendezvous: Vec<RelayDescriptor>,
}

struct ListenerSharedState {
    seen_sessions: Recent<Option<CachedIntroAccept>>,
    seen_wake_capsules: Recent<()>,
    seen_wake_sessions: Recent<()>,
}

impl ListenerSharedState {
    fn new() -> Self {
        Self {
            seen_sessions: Recent::new(REMEMBERED_CALLS),
            seen_wake_capsules: Recent::new(REMEMBERED_CALLS),
            seen_wake_sessions: Recent::new(REMEMBERED_CALLS),
        }
    }
}

/// Register the listener at its rendezvous relays, all at the same time.
async fn register_at_relays(
    core: &Arc<EndpointCore>,
    listen_epochs: Vec<ListenEpoch>,
) -> tokio::task::JoinSet<Result<(), TransportError>> {
    if let Ok(mut d) = core.demux.lock() {
        let relays = listen_epochs.iter().flat_map(|epoch| &epoch.rendezvous);
        d.registered_at.extend(relays.map(|relay| relay.relay_id));
    }
    let pool_size = core.gateway_pool.pool_size().await.max(1);
    let mut registering = tokio::task::JoinSet::new();
    let mut slot_idx = 0usize;
    for listen_epoch in listen_epochs {
        for relay in listen_epoch.rendezvous {
            let core = Arc::clone(core);
            let topology = listen_epoch.topology.clone();
            let gw = slot_idx % pool_size;
            slot_idx = slot_idx.saturating_add(1);
            registering.spawn(async move {
                let bkp = core
                    .identity
                    .derive_blinded(topology.epoch_id(), &topology.epoch_seed())?;
                let res = core.open_intro_slot(&topology, &relay, &bkp, gw).await;
                if let Err(err) = &res {
                    debug!(relay = %relay.relay_id, error = %err, "cannot register at this relay");
                }
                res
            });
        }
    }
    registering
}

/// Register the listener again, in the background: this brings fresh intro SURBs and starts
/// the lease of each slot again.
fn spawn_intro_restock(core: &Arc<EndpointCore>) {
    let core = Arc::clone(core);
    tokio::spawn(async move {
        if let Ok(listen_epochs) = core.listen_epochs() {
            register_at_relays(&core, listen_epochs).await.detach_all();
        }
    });
}

fn spawn_listener_accept_loop(
    core: Arc<EndpointCore>,
    mut intro_rx: mpsc::Receiver<(BlindedPeerId, u64, FixedWireFrame)>,
    accept_tx: mpsc::Sender<BlindStream>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let shared = Arc::new(Mutex::new(ListenerSharedState::new()));

    // Run WakeCapsule polling in an independent background task so slow or unresponsive
    // `PollWakeResponse` calls NEVER block `intro_rx.recv()` on live incoming handshakes!
    let wake_core = Arc::clone(&core);
    let wake_shared = Arc::clone(&shared);
    let wake_accept_tx = accept_tx.clone();
    let mut wake_shutdown_rx = shutdown_rx.clone();
    let wake_task = tokio::spawn(async move {
        let poll_period = wake_core
            .config
            .wake_poll_interval
            .max(Duration::from_millis(50));
        let mut wake_poll_ticker = tokio::time::interval_at(
            Instant::now() + Duration::from_secs(2).min(poll_period),
            poll_period,
        );
        wake_poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                changed = wake_shutdown_rx.changed() => {
                    if changed.is_err() || *wake_shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = wake_poll_ticker.tick() => {
                    poll_and_spawn_wake_sessions(
                        &wake_core,
                        &wake_shared,
                        &wake_accept_tx,
                    )
                    .await;
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut last_intro_restock = Instant::now();
        let mut topologies_rx = core.topologies.subscribe();
        // At 40 % of the lease, a failed renewal leaves time for a second one.
        let intro_renewal =
            Duration::from_secs(u64::from(core.config.channel_ttl_secs).max(1)).mul_f64(0.4);

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                // Renew the slots before their lease ends, also when nobody calls.
                () = tokio::time::sleep_until(last_intro_restock + intro_renewal) => {
                    if accept_tx.is_closed() {
                        break;
                    }
                    last_intro_restock = Instant::now();
                    spawn_intro_restock(&core);
                }
                // Another epoch has other relays to meet at.
                Ok(()) = topologies_rx.changed() => {
                    last_intro_restock = Instant::now();
                    spawn_intro_restock(&core);
                }
                incoming = intro_rx.recv() => {
                    let Some((_blinded_target, epoch_id, frame)) = incoming else {
                        break;
                    };
                    if core.topology_for_epoch(epoch_id).is_none() {
                        continue;
                    }
                    let Ok(m1_raw) = frame.unpack_handshake() else {
                        continue;
                    };
                    let Ok(mut hs) = NoiseHandshake::new_ik_responder(
                        &core.identity,
                        SESSION_HANDSHAKE_PROLOGUE,
                    ) else {
                        continue;
                    };
                    let Ok(intro_bytes) = hs.read_message(m1_raw) else {
                        trace!("listener rejected unauthenticated Noise_IK m1");
                        continue;
                    };
                    let Ok(intro) = IntroDescriptor::decode(&intro_bytes) else {
                        continue;
                    };
                    if hs.verify_remote_peer(&intro.initiator_peer_id).is_err() {
                        warn!("listener rejected IntroDescriptor with mismatched PeerId");
                        continue;
                    }

                    // Atomically deduplicate live intros (including ones currently opening Rx paths).
                    let existing_cached = {
                        let Ok(mut state) = shared.lock() else {
                            continue;
                        };
                        if state.seen_wake_sessions.get(&intro.session_id).is_some() {
                            continue;
                        }
                        if let Some(entry) = state.seen_sessions.get(&intro.session_id) {
                            match entry {
                                Some(cached) => Some((
                                    cached.m2_frame.clone(),
                                    cached.return_targets.clone(),
                                )),
                                // Handshake for this session_id is already in progress.
                                None => continue,
                            }
                        } else {
                            state.seen_sessions.insert(intro.session_id, None);
                            None
                        }
                    };

                    if let Some((m2_frame, return_targets)) = existing_cached {
                        let resend_core = Arc::clone(&core);
                        tokio::spawn(async move {
                            for (addr, token) in return_targets {
                                if let Ok(enc) = (RelayMessage::ForwardCell {
                                    token,
                                    frame: m2_frame.clone(),
                                })
                                .encode()
                                {
                                    let _ = resend_core
                                        .gateway_pool
                                        .send_anonymous(&addr, enc, 0)
                                        .await;
                                }
                            }
                        });
                        continue;
                    }

                    // Spawn handshake completion concurrently so `intro_rx.recv()` stays non-blocking.
                    let hs_core = Arc::clone(&core);
                    let hs_shared = Arc::clone(&shared);
                    let hs_accept_tx = accept_tx.clone();
                    let Some(handshake_topology) = core.topology_for_epoch(epoch_id) else {
                        continue;
                    };
                    if intro.epoch_id != epoch_id {
                        if let Ok(mut s) = shared.lock() {
                            s.seen_sessions.remove(&intro.session_id);
                        }
                        continue;
                    }
                    tokio::spawn(async move {
                        let Ok(tx_paths) =
                            hs_core.resolve_remote_paths(&handshake_topology, &intro.return_paths)
                        else {
                            if let Ok(mut s) = hs_shared.lock() {
                                s.seen_sessions.remove(&intro.session_id);
                            }
                            return;
                        };

                        let excluded: HashSet<RelayId> =
                            intro.return_paths.iter().map(|p| p.relay_id).collect();
                        let rx_paths = match hs_core
                            .open_disjoint_rx_paths(
                                &handshake_topology,
                                hs_core.config.paths_per_direction,
                                &excluded,
                            )
                            .await
                        {
                            Ok(paths) => paths,
                            Err(err) => {
                                debug!(error = %err, "listener failed opening disjoint Rx paths");
                                if let Ok(mut s) = hs_shared.lock() {
                                    s.seen_sessions.remove(&intro.session_id);
                                }
                                return;
                            }
                        };

                        let accept_ctrl = wire::SessionFrame::Control(ControlFrame::IntroAccept {
                            session_id: intro.session_id,
                            responder_peer_id: hs_core.identity.peer_id(),
                            return_paths: rx_paths.iter().map(|p| p.spec).collect(),
                            accepted_profile: intro.traffic_profile,
                        });
                        let Ok(accept_bytes) = accept_ctrl.encode_bounded() else {
                            hs_core.close_rx_paths(&rx_paths).await;
                            if let Ok(mut s) = hs_shared.lock() {
                                s.seen_sessions.remove(&intro.session_id);
                            }
                            return;
                        };
                        let Ok(m2_raw) = hs.write_message(&accept_bytes) else {
                            hs_core.close_rx_paths(&rx_paths).await;
                            if let Ok(mut s) = hs_shared.lock() {
                                s.seen_sessions.remove(&intro.session_id);
                            }
                            return;
                        };
                        let Ok(m2_frame) = FixedWireFrame::pack_handshake(&m2_raw, &mut OsRng)
                        else {
                            hs_core.close_rx_paths(&rx_paths).await;
                            if let Ok(mut s) = hs_shared.lock() {
                                s.seen_sessions.remove(&intro.session_id);
                            }
                            return;
                        };
                        let Ok(noise) = hs.into_transport() else {
                            hs_core.close_rx_paths(&rx_paths).await;
                            if let Ok(mut s) = hs_shared.lock() {
                                s.seen_sessions.remove(&intro.session_id);
                            }
                            return;
                        };

                        let (session_tx, inbound_rx) = hs_core.register_session_tokens(&rx_paths);
                        let path_opener = hs_core.make_path_opener_callback(session_tx);

                        let return_targets: Vec<(MixnetAddress, RendezvousToken)> = tx_paths
                            .iter()
                            .map(|p| (p.relay_addr.clone(), p.spec.token))
                            .collect();
                        for (addr, token) in &return_targets {
                            if let Ok(enc) = (RelayMessage::ForwardCell {
                                token: *token,
                                frame: m2_frame.clone(),
                            })
                            .encode()
                            {
                                let _ = hs_core.gateway_pool.send_anonymous(addr, enc, 0).await;
                            }
                        }

                        if let Ok(mut s) = hs_shared.lock() {
                            s.seen_sessions.insert(
                                intro.session_id,
                                Some(CachedIntroAccept {
                                    m2_frame: m2_frame.clone(),
                                    return_targets,
                                }),
                            );
                        }

                        let (established_tx, established_rx) = oneshot::channel();
                        let stream = spawn_session(SessionSpawnParams {
                            local_peer_id: hs_core.identity.peer_id(),
                            remote_peer_id: intro.initiator_peer_id,
                            session_id: intro.session_id,
                            topologies: hs_core.topologies.subscribe(),
                            noise,
                            tx_paths,
                            rx_paths,
                            profile: intro.traffic_profile,
                            config: hs_core.config.clone(),
                            gateway_pool: Arc::clone(&hs_core.gateway_pool),
                            inbound_rx,
                            endpoint_shutdown: hs_core.shutdown_rx.clone(),
                            on_close_tokens: hs_core.make_token_cleanup_callback(),
                            path_opener,
                            responder_m2_resend: Some(m2_frame),
                            established: Some(established_tx),
                            send_initial_ack: false,
                        });

                        // A call can be recorded and repeated, but only the real caller can
                        // answer. Without an answer the session ends by itself.
                        if established_rx.await.is_ok() {
                            let _ = hs_accept_tx.send(stream).await;
                        }
                    });

                    // Periodically restock OpenIntro SURBs across k=3 HRW relays in the background
                    // so multi-connection listeners never exhaust intro SURBs.
                    if last_intro_restock.elapsed() >= Duration::from_secs(15) {
                        last_intro_restock = Instant::now();
                        spawn_intro_restock(&core);
                    }
                }
            }
        }
        wake_task.abort();
    })
}

/// How often a listener asks the same relay in a row, whatever that answers.
const MAX_WAKE_POLL_ROUNDS: usize = 8;

/// Whether a relay that sent these capsules may have held back another one.
fn more_may_wait(capsules: &[WakeCapsule]) -> bool {
    let bytes: usize = capsules
        .iter()
        .map(|capsule| capsule.encode_bounded().map_or(0, |bytes| bytes.len()))
        .sum();
    capsules.len() >= MAX_WAKE_POLL_BATCH || bytes + MAX_WAKE_CAPSULE_SIZE > MAX_WAKE_POLL_BYTES
}

/// Poll ALL `k` deterministic HRW rendezvous nodes concurrently for queued `WakeCapsule`s,
/// strictly deduplicate identical capsules fetched across multiple nodes by
/// `capsule_id` and `session_id`, and spawn one reverse live handshake per unique wake.
async fn poll_and_spawn_wake_sessions(
    core: &Arc<EndpointCore>,
    shared: &Arc<Mutex<ListenerSharedState>>,
    accept_tx: &mpsc::Sender<BlindStream>,
) {
    let Ok(listen_epochs) = core.listen_epochs() else {
        return;
    };
    let mut join_set = tokio::task::JoinSet::new();
    let poll = |join_set: &mut tokio::task::JoinSet<_>,
                topology: EpochTopology,
                relay: RelayDescriptor,
                round: usize| {
        let c = Arc::clone(core);
        join_set.spawn(async move {
            let bkp = c
                .identity
                .derive_blinded(topology.epoch_id(), &topology.epoch_seed())
                .ok()?;
            let capsules = c
                .poll_wake_capsules_at(&topology, &relay, &bkp)
                .await
                .ok()?;
            Some((capsules, topology, relay, round))
        });
    };
    for listen_epoch in &listen_epochs {
        for relay in &listen_epoch.rendezvous {
            let topology = listen_epoch.topology.clone();
            poll(&mut join_set, topology, relay.clone(), 1);
        }
    }

    while let Some(joined) = join_set.join_next().await {
        let Ok(Some((capsules, topology, relay, round))) = joined else {
            continue;
        };
        if round < MAX_WAKE_POLL_ROUNDS && more_may_wait(&capsules) {
            poll(&mut join_set, topology, relay, round + 1);
        }
        for capsule in capsules {
            // Deduplicate identical capsules replicated across all k=3 HRW relays!
            {
                let Ok(mut state) = shared.lock() else {
                    continue;
                };
                if !state.seen_wake_capsules.insert(capsule.capsule_id, ()) {
                    continue;
                }
            }

            let Ok(intro) = capsule.open_intro(&core.identity) else {
                trace!("listener ignored undecryptable or unauthenticated WakeCapsule");
                continue;
            };
            {
                let Ok(mut state) = shared.lock() else {
                    continue;
                };
                if !state.seen_wake_sessions.insert(intro.session_id, ()) {
                    continue;
                }
            }

            let core = Arc::clone(core);
            let accept_tx = accept_tx.clone();
            tokio::spawn(async move {
                if let Ok(stream) = complete_reverse_wake_handshake(&core, intro).await {
                    let _ = accept_tx.send(stream).await;
                }
            });
        }
    }
}

async fn complete_reverse_wake_handshake(
    core: &Arc<EndpointCore>,
    intro: IntroDescriptor,
) -> Result<BlindStream, TransportError> {
    let topology =
        core.topology_for_epoch(intro.epoch_id)
            .ok_or(TransportError::InvalidTopology(
                "wake intro epoch_id is not the primary or active grace epoch",
            ))?;
    let tx_paths = core.resolve_remote_paths(&topology, &intro.return_paths)?;
    let excluded: HashSet<RelayId> = intro.return_paths.iter().map(|p| p.relay_id).collect();
    let rx_paths = core
        .open_disjoint_rx_paths(&topology, core.config.paths_per_direction, &excluded)
        .await?;

    let accept_ctrl = wire::SessionFrame::Control(ControlFrame::IntroAccept {
        session_id: intro.session_id,
        responder_peer_id: core.identity.peer_id(),
        return_paths: rx_paths.iter().map(|p| p.spec).collect(),
        accepted_profile: intro.traffic_profile,
    });
    let accept_bytes = accept_ctrl.encode_bounded()?;

    let mut rev_hs = NoiseHandshake::new_ik_initiator(
        &core.identity,
        &intro.initiator_peer_id,
        WAKE_REVERSE_HANDSHAKE_PROLOGUE,
    )?;
    let rev_m1_raw = rev_hs.write_message(&accept_bytes)?;
    let rev_m1_frame = FixedWireFrame::pack_handshake(&rev_m1_raw, &mut OsRng)?;

    let (m2_tx, mut m2_rx) = oneshot::channel::<FixedWireFrame>();
    let pending = Arc::new(Mutex::new(PendingDialHandshake { m2_tx: Some(m2_tx) }));
    {
        let mut d = core
            .demux
            .lock()
            .map_err(|_| TransportError::Protocol("demux lock poisoned"))?;
        for p in &rx_paths {
            d.pending_dials.insert(p.spec.token, Arc::clone(&pending));
        }
    }

    let deadline = Instant::now() + core.config.dial_timeout;
    let mut rev_m2_opt = None;

    while Instant::now() < deadline {
        for tx in &tx_paths {
            if let Ok(enc) = (RelayMessage::ForwardCell {
                token: tx.spec.token,
                frame: rev_m1_frame.clone(),
            })
            .encode()
            {
                let _ = core
                    .gateway_pool
                    .send_anonymous(&tx.relay_addr, enc, 0)
                    .await;
            }
        }

        match tokio::time::timeout(core.config.control_retry_interval, &mut m2_rx).await {
            Ok(Ok(frame)) => {
                rev_m2_opt = Some(frame);
                break;
            }
            Ok(Err(_)) => break,
            Err(_) => continue,
        }
    }

    if let Ok(mut d) = core.demux.lock() {
        for p in &rx_paths {
            d.pending_dials.remove(&p.spec.token);
        }
    }

    let Some(rev_m2_frame) = rev_m2_opt else {
        core.close_rx_paths(&rx_paths).await;
        return Err(TransportError::Timeout(
            "timed out completing reverse WakeCapsule handshake",
        ));
    };

    let rev_m2_raw = rev_m2_frame.unpack_handshake()?;
    let _ = rev_hs.read_message(rev_m2_raw)?;
    rev_hs.verify_remote_peer(&intro.initiator_peer_id)?;
    let noise = rev_hs.into_transport()?;

    let (session_tx, inbound_rx) = core.register_session_tokens(&rx_paths);
    let path_opener = core.make_path_opener_callback(session_tx);

    Ok(spawn_session(SessionSpawnParams {
        local_peer_id: core.identity.peer_id(),
        remote_peer_id: intro.initiator_peer_id,
        session_id: intro.session_id,
        topologies: core.topologies.subscribe(),
        noise,
        tx_paths,
        rx_paths,
        profile: intro.traffic_profile,
        config: core.config.clone(),
        gateway_pool: Arc::clone(&core.gateway_pool),
        inbound_rx,
        endpoint_shutdown: core.shutdown_rx.clone(),
        on_close_tokens: core.make_token_cleanup_callback(),
        path_opener,
        responder_m2_resend: None,
        established: None,
        send_initial_ack: true,
    }))
}
