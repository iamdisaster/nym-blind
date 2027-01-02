use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use core_crypto::{NoiseSession, PeerId, RelayId, RendezvousToken};
use mixnet_adapter::{GatewayPool, MixnetAddress, MixnetError};
use rand::{rngs::OsRng, Rng};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, trace, warn};
use wire::{
    ControlFrame, DataFlags, DataFrame, FecParityFrame, FixedFrameType, FixedWireFrame,
    RelayMessage, RelayPathSpec, SessionFrame, SurbCreditHeader, TrafficProfile,
    MAX_DATA_PAYLOAD_SIZE, MAX_FEC_BLOCK_LEN,
};

use crate::arq::{PiggybackMeta, RecvInsertStatus, RecvReorderBuffer, RttEstimator, SendWindow};
use crate::config::TransportConfig;
use crate::epochs::TopologiesRx;
use crate::error::TransportError;

const PRIMARY_STREAM_ID: u32 = 0;
const MAX_RECENT_UNTRACKED_SENDS: usize = 128;

/// Reconcile a receiver's `remaining_surbs` report with frames still in flight on that
/// `Tx` path that the receiver had not yet observed when sampling the report.
///
/// Subtracting only the currently unseen in-flight sends from `reported_remaining`
/// preserves exact in-flight deductions without the cumulative credit leak of net-delta
/// `(reported - previous_report)` accounting when intermediate frames are consumed
/// between reports or ACKs arrive out of order.
pub(crate) fn reconcile_surb_credit(reported_remaining: u16, unseen_in_flight: usize) -> u16 {
    let in_flight = u16::try_from(unseen_in_flight).unwrap_or(u16::MAX);
    reported_remaining.saturating_sub(in_flight)
}

/// Vary the keepalive interval by up to 20 %, so that idle sessions have no fixed rhythm.
/// Zero means off.
fn keepalive_with_jitter(interval: Duration) -> Option<Duration> {
    (!interval.is_zero()).then(|| {
        let varied = interval.as_secs_f64() * OsRng.gen_range(0.8..1.2);
        Duration::try_from_secs_f64(varied).unwrap_or(interval)
    })
}

/// Callback invoked when a session closes or retires old Rx tokens to deregister them from demux.
pub(crate) type TokenCleanupFn = Arc<dyn Fn(&[RendezvousToken]) + Send + Sync>;

/// Non-blocking request sent from `SessionEngine` to `EndpointCore` to open a replacement blind Rx path.
#[derive(Debug, Clone)]
pub(crate) struct PathOpenRequest {
    pub replacing_path_id: u16,
    pub new_path_id: u16,
    pub generation: u32,
    pub gateway_idx: usize,
    pub excluded_relays: HashSet<RelayId>,
    pub is_failover: bool,
}

/// Async result returned into `SessionEngine` after attempting to open a replacement blind Rx path.
#[derive(Debug)]
pub(crate) struct PathOpenResult {
    pub replacing_path_id: u16,
    pub is_failover: bool,
    pub outcome: Result<OpenedRxPath, TransportError>,
}

/// Callback spawning an async disjoint Rx path open and posting [`SessionInbound::PathOpened`] back.
pub(crate) type PathOpenerFn = Arc<dyn Fn(PathOpenRequest) + Send + Sync>;

/// Inbound event routed from [`crate::BlindEndpoint`]'s demuxer (or path opener) into a live session.
#[derive(Debug)]
pub(crate) enum SessionInbound {
    /// An opaque `FIXED_FRAME_SIZE`-byte `FixedWireFrame` arrived on one of this session's Rx tokens.
    Cell {
        token: RendezvousToken,
        frame: Box<FixedWireFrame>,
    },
    /// Ground-truth SURB count acknowledgement from one of this session's Rx relays.
    ReplenishAck {
        token: RendezvousToken,
        remaining_surbs: u16,
    },
    /// Result of an asynchronous Make-Before-Break replacement Rx path open.
    PathOpened(Box<PathOpenResult>),
}

/// Control commands issued from [`BlindStream`] to its background [`SessionEngine`].
#[derive(Debug)]
enum StreamCommand {
    TriggerRotation,
    SetProfile(TrafficProfile),
}

/// Local Rx blind relay channel opened for receiving frames from the remote peer.
#[derive(Debug, Clone)]
pub(crate) struct OpenedRxPath {
    pub spec: RelayPathSpec,
    pub relay_addr: MixnetAddress,
    pub close_secret: [u8; 32],
    pub gateway_idx: usize,
}

/// Remote Tx blind relay path advertised by the remote peer.
#[derive(Debug, Clone)]
pub(crate) struct RemoteTxPath {
    pub spec: RelayPathSpec,
    pub relay_addr: MixnetAddress,
}

/// Live snapshot of active and transitioning relay sets on a [`BlindStream`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActiveRelaySnapshot {
    /// Currently active outbound (`Tx`) relay IDs.
    pub tx_active: Vec<RelayId>,
    /// Currently active inbound (`Rx`) relay IDs.
    pub rx_active: Vec<RelayId>,
    /// All outbound relay IDs including paths currently draining.
    pub tx_all: Vec<RelayId>,
    /// All inbound relay IDs including paths pending `PathReady` or draining.
    pub rx_all: Vec<RelayId>,
}

/// Observable per-session metrics snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub frames_sent: u64,
    pub frames_retransmitted: u64,
    pub frames_received: u64,
    pub control_acks_sent: u64,
    pub dummy_frames_sent: u64,
    pub dummy_frames_received: u64,
    pub datagrams_sent: u64,
    pub datagrams_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub surb_replenishments_sent: u64,
    pub surb_replenish_acks_received: u64,
    pub hop_scotch_rotations_completed: u64,
    pub failovers_completed: u64,
    pub old_channels_closed: u64,
    pub per_tx_relay_sent: HashMap<RelayId, u64>,
    pub per_rx_relay_received: HashMap<RelayId, u64>,
    pub srtt_ms: Option<u64>,
    pub rto_ms: u64,
    /// Duplicate hedged/TLP frames transmitted onto alternate `Tx` relays.
    pub hedged_dups_sent: u64,
    /// Inbound `DataFlags::HEDGED` duplicate copies deduplicated & dropped at receiver.
    pub hedged_dups_dropped: u64,
    /// Delayed Hedge / Tail Loss Probe copies fired before RTO expiry.
    pub tlp_probes_sent: u64,
    /// Total `ControlFrame::FecParity` frames transmitted.
    pub fec_parity_sent: u64,
    /// `ConstantRate` idle cover-traffic slots upgraded into `FecParity` frames (0% extra overhead).
    pub fec_parity_from_cover_slots: u64,
    /// Missing data frames reconstructed inline via `FecParity` without waiting for RTO.
    pub fec_frames_recovered: u64,
}

/// Shared bounded I/O buffer state bridging `BlindStream` (`AsyncRead`/`AsyncWrite`)
/// and the background `SessionEngine` task.
struct StreamIoState {
    write_buf: VecDeque<u8>,
    max_write_bytes: usize,
    write_fin_requested: bool,
    write_fin_queued: bool,
    all_sent_acked: bool,
    write_waker: Option<Waker>,
    flush_waker: Option<Waker>,

    read_buf: VecDeque<u8>,
    max_read_bytes: usize,
    read_eof: bool,
    read_waker: Option<Waker>,

    fatal_error: Option<String>,
}

impl StreamIoState {
    fn new(max_write_bytes: usize, max_read_bytes: usize) -> Self {
        Self {
            write_buf: VecDeque::new(),
            max_write_bytes: max_write_bytes.max(MAX_DATA_PAYLOAD_SIZE),
            write_fin_requested: false,
            write_fin_queued: false,
            all_sent_acked: true,
            write_waker: None,
            flush_waker: None,
            read_buf: VecDeque::new(),
            max_read_bytes: max_read_bytes.max(MAX_DATA_PAYLOAD_SIZE * 4),
            read_eof: false,
            read_waker: None,
            fatal_error: None,
        }
    }

    fn available_read_capacity(&self) -> usize {
        self.max_read_bytes.saturating_sub(self.read_buf.len())
    }

    fn wake_all(&mut self) {
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
        if let Some(w) = self.flush_waker.take() {
            w.wake();
        }
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
    }
}

/// Mutually anonymous, end-to-end encrypted P2P stream over disjoint blind relays.
///
/// Implements [`tokio::io::AsyncRead`] and [`tokio::io::AsyncWrite`] with bounded
/// backpressure, an unordered datagram API, transparent Make-Before-Break
/// Hop-Scotch relay rotation / failover, and pluggable traffic shaping profiles.
pub struct BlindStream {
    local_peer_id: PeerId,
    remote_peer_id: PeerId,
    session_id: [u8; 16],
    relays_rx: watch::Receiver<ActiveRelaySnapshot>,
    io: Arc<Mutex<StreamIoState>>,
    engine_notify: Arc<Notify>,
    cmd_tx: mpsc::Sender<StreamCommand>,
    dgram_tx: mpsc::Sender<Bytes>,
    dgram_rx: AsyncMutex<mpsc::Receiver<Bytes>>,
    stats_rx: watch::Receiver<SessionStats>,
    dropped: Arc<AtomicBool>,
    _engine_task: JoinHandle<()>,
}

impl fmt::Debug for BlindStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let relays = self.relays_rx.borrow().clone();
        f.debug_struct("BlindStream")
            .field("local_peer_id", &self.local_peer_id)
            .field("remote_peer_id", &self.remote_peer_id)
            .field("tx_relays", &relays.tx_active)
            .field("rx_relays", &relays.rx_active)
            .finish_non_exhaustive()
    }
}

impl Drop for BlindStream {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
        self.engine_notify.notify_one();
    }
}

/// Cloneable observer and control handle for a [`BlindStream`].
///
/// Obtained via [`BlindStream::handle`] before passing ownership of a [`BlindStream`]
/// to a stream multiplexer (such as `MuxSession`), allowing callers to inspect live
/// [`ActiveRelaySnapshot`]s and [`SessionStats`], trigger Make-Before-Break Hop-Scotch
/// relay rotations, or switch [`TrafficProfile`]s mid-session.
#[derive(Clone)]
pub struct BlindStreamHandle {
    local_peer_id: PeerId,
    remote_peer_id: PeerId,
    session_id: [u8; 16],
    relays_rx: watch::Receiver<ActiveRelaySnapshot>,
    stats_rx: watch::Receiver<SessionStats>,
    cmd_tx: mpsc::Sender<StreamCommand>,
    engine_notify: Arc<Notify>,
}

impl fmt::Debug for BlindStreamHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let relays = self.relays_rx.borrow().clone();
        f.debug_struct("BlindStreamHandle")
            .field("local_peer_id", &self.local_peer_id)
            .field("remote_peer_id", &self.remote_peer_id)
            .field("tx_relays", &relays.tx_active)
            .field("rx_relays", &relays.rx_active)
            .finish()
    }
}

impl BlindStreamHandle {
    /// Local peer identity.
    pub fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// Authenticated remote peer identity.
    pub fn remote_peer_id(&self) -> PeerId {
        self.remote_peer_id
    }

    /// 16-byte session correlation identifier.
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// Full snapshot of active and transitioning (pending/draining) relay sets.
    pub fn active_relay_snapshot(&self) -> ActiveRelaySnapshot {
        self.relays_rx.borrow().clone()
    }

    /// Latest session metrics snapshot.
    pub fn stats(&self) -> SessionStats {
        self.stats_rx.borrow().clone()
    }

    /// Request an immediate Make-Before-Break Hop-Scotch rotation of the oldest active Rx relay.
    pub async fn trigger_rotation(&self) -> Result<(), TransportError> {
        self.cmd_tx
            .send(StreamCommand::TriggerRotation)
            .await
            .map_err(|_| TransportError::Closed)?;
        self.engine_notify.notify_one();
        Ok(())
    }

    /// Dynamically switch this session's traffic shaping profile (`ConstantRate` / `ElasticBulk`).
    pub async fn set_traffic_profile(&self, profile: TrafficProfile) -> Result<(), TransportError> {
        profile.validate()?;
        self.cmd_tx
            .send(StreamCommand::SetProfile(profile))
            .await
            .map_err(|_| TransportError::Closed)?;
        self.engine_notify.notify_one();
        Ok(())
    }
}

impl BlindStream {
    /// Create a cloneable [`BlindStreamHandle`] for inspecting live relay circuits/metrics
    /// and issuing rotation or traffic-profile commands after moving [`BlindStream`] into a multiplexer.
    pub fn handle(&self) -> BlindStreamHandle {
        BlindStreamHandle {
            local_peer_id: self.local_peer_id,
            remote_peer_id: self.remote_peer_id,
            session_id: self.session_id,
            relays_rx: self.relays_rx.clone(),
            stats_rx: self.stats_rx.clone(),
            cmd_tx: self.cmd_tx.clone(),
            engine_notify: Arc::clone(&self.engine_notify),
        }
    }

    /// Local peer identity.
    pub fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// Authenticated remote peer identity.
    pub fn remote_peer_id(&self) -> PeerId {
        self.remote_peer_id
    }

    /// 16-byte session correlation identifier.
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// Currently active blind relay IDs used for outbound (`Tx`) traffic.
    pub fn tx_relays(&self) -> Vec<RelayId> {
        self.relays_rx.borrow().tx_active.clone()
    }

    /// Currently active blind relay IDs used for inbound (`Rx`) traffic.
    pub fn rx_relays(&self) -> Vec<RelayId> {
        self.relays_rx.borrow().rx_active.clone()
    }

    /// Full snapshot of active and transitioning (pending/draining) relay sets.
    pub fn active_relay_snapshot(&self) -> ActiveRelaySnapshot {
        self.relays_rx.borrow().clone()
    }

    /// Latest session metrics snapshot.
    pub fn stats(&self) -> SessionStats {
        self.stats_rx.borrow().clone()
    }

    /// Request an immediate Make-Before-Break Hop-Scotch rotation of the oldest active Rx relay.
    pub async fn trigger_rotation(&self) -> Result<(), TransportError> {
        self.cmd_tx
            .send(StreamCommand::TriggerRotation)
            .await
            .map_err(|_| TransportError::Closed)?;
        self.engine_notify.notify_one();
        Ok(())
    }

    /// Dynamically switch this session's traffic shaping profile (`ConstantRate` / `ElasticBulk`).
    pub async fn set_traffic_profile(&self, profile: TrafficProfile) -> Result<(), TransportError> {
        profile.validate()?;
        self.cmd_tx
            .send(StreamCommand::SetProfile(profile))
            .await
            .map_err(|_| TransportError::Closed)?;
        self.engine_notify.notify_one();
        Ok(())
    }

    /// Send an unordered, encrypted, fixed-size-padded datagram (`<= MAX_DATA_PAYLOAD_SIZE`).
    pub async fn send_datagram(&self, payload: Bytes) -> Result<(), TransportError> {
        if payload.len() > MAX_DATA_PAYLOAD_SIZE {
            return Err(TransportError::DatagramTooLarge {
                max: MAX_DATA_PAYLOAD_SIZE,
                actual: payload.len(),
            });
        }
        self.dgram_tx
            .send(payload)
            .await
            .map_err(|_| TransportError::Closed)?;
        self.engine_notify.notify_one();
        Ok(())
    }

    /// Receive the next unordered encrypted datagram from the remote peer.
    pub async fn recv_datagram(&self) -> Result<Bytes, TransportError> {
        let mut rx = self.dgram_rx.lock().await;
        rx.recv().await.ok_or(TransportError::Closed)
    }
}

impl AsyncRead for BlindStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Ok(mut io_state) = self.io.lock() else {
            return Poll::Ready(Err(io::Error::other("stream io mutex poisoned")));
        };

        if !io_state.read_buf.is_empty() {
            let to_copy = buf.remaining().min(io_state.read_buf.len());
            let (front, back) = io_state.read_buf.as_slices();
            let first = to_copy.min(front.len());
            buf.put_slice(&front[..first]);
            if first < to_copy {
                buf.put_slice(&back[..(to_copy - first)]);
            }
            io_state.read_buf.drain(..to_copy);
            drop(io_state);
            self.engine_notify.notify_one();
            return Poll::Ready(Ok(()));
        }

        if io_state.read_eof {
            return Poll::Ready(Ok(()));
        }

        if let Some(ref err) = io_state.fatal_error {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone())));
        }

        io_state.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for BlindStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Ok(mut io_state) = self.io.lock() else {
            return Poll::Ready(Err(io::Error::other("stream io mutex poisoned")));
        };

        if let Some(ref err) = io_state.fatal_error {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone())));
        }
        if io_state.write_fin_requested {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream write half shut down",
            )));
        }

        let free = io_state
            .max_write_bytes
            .saturating_sub(io_state.write_buf.len());
        if free == 0 {
            io_state.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }

        let to_write = buf.len().min(free);
        io_state.write_buf.extend(&buf[..to_write]);
        io_state.all_sent_acked = false;
        drop(io_state);
        self.engine_notify.notify_one();
        Poll::Ready(Ok(to_write))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Ok(mut io_state) = self.io.lock() else {
            return Poll::Ready(Err(io::Error::other("stream io mutex poisoned")));
        };

        if io_state.write_buf.is_empty() && io_state.all_sent_acked {
            return Poll::Ready(Ok(()));
        }

        if let Some(ref err) = io_state.fatal_error {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone())));
        }

        io_state.flush_waker = Some(cx.waker().clone());
        drop(io_state);
        self.engine_notify.notify_one();
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Ok(mut io_state) = self.io.lock() else {
            return Poll::Ready(Err(io::Error::other("stream io mutex poisoned")));
        };

        if !io_state.write_fin_requested {
            io_state.write_fin_requested = true;
            io_state.all_sent_acked = false;
        }

        if io_state.write_buf.is_empty() && io_state.write_fin_queued && io_state.all_sent_acked {
            return Poll::Ready(Ok(()));
        }

        if let Some(ref err) = io_state.fatal_error {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone())));
        }

        io_state.flush_waker = Some(cx.waker().clone());
        drop(io_state);
        self.engine_notify.notify_one();
        Poll::Pending
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RxPathLifecycle {
    /// Opened and offered via `ControlFrame::PathOffer`; awaiting peer's `PathReady`.
    PendingReady {
        replacing_path_id: u16,
        is_failover: bool,
        last_offer_sent_at: Instant,
    },
    /// Actively receiving spliced traffic.
    Active,
    /// Peer was told to stop sending via `PathDrain`; draining remaining in-flight frames
    /// before sending authenticated `CloseChannel`.
    Draining {
        is_failover: bool,
        drain_until: Instant,
        last_drain_sent_at: Instant,
        peer_confirmed_closed: bool,
    },
}

struct TxPathState {
    spec: RelayPathSpec,
    relay_addr: MixnetAddress,
    remote_surb_credit: u16,
    last_credit_seq: u32,
    /// Bounded timestamps of frames transmitted on this path outside `SendWindow`'s
    /// primary `last_path_id` tracking (`Ack`, `DummyPadding`, `FecParity`, `DATAGRAM`,
    /// hedged/TLP duplicates, or failover reroutes) still potentially in flight.
    recent_untracked_sends: VecDeque<Instant>,
    frames_sent: u64,
    last_probe_at: Instant,
    consecutive_rto_failures: u32,
    last_rto_noted_at: Option<Instant>,
    suspected_dead: bool,
    dead_notified_at: Option<Instant>,
}

struct PendingReplenish {
    sent_at: Instant,
}

struct RxPathState {
    spec: RelayPathSpec,
    relay_addr: MixnetAddress,
    close_secret: [u8; 32],
    gateway_idx: usize,
    opened_at: Instant,
    lifecycle: RxPathLifecycle,
    estimated_surbs: u16,
    last_reported_surbs: u16,
    credit_seq: u32,
    frames_received: u64,
    frames_since_sync: u16,
    last_inbound_at: Instant,
    last_sync_at: Instant,
    in_flight_replenish: Option<PendingReplenish>,
    consecutive_replenish_failures: u32,
    /// The relay answered but no longer knows this channel (it restarted or the lease ended).
    lost: bool,
    replacement_requested_at: Option<Instant>,
}

pub(crate) struct SessionSpawnParams {
    pub local_peer_id: PeerId,
    pub remote_peer_id: PeerId,
    pub session_id: [u8; 16],
    pub topologies: TopologiesRx,
    pub noise: NoiseSession,
    pub tx_paths: Vec<RemoteTxPath>,
    pub rx_paths: Vec<OpenedRxPath>,
    pub profile: TrafficProfile,
    pub config: TransportConfig,
    pub gateway_pool: Arc<GatewayPool>,
    pub inbound_rx: mpsc::Receiver<SessionInbound>,
    pub endpoint_shutdown: watch::Receiver<bool>,
    pub on_close_tokens: TokenCleanupFn,
    pub path_opener: PathOpenerFn,
    /// Optional responder handshake `m2` frame to retransmit until peer's first encrypted frame arrives.
    pub responder_m2_resend: Option<FixedWireFrame>,
    /// Fires with the first encrypted frame of the peer. Until then, whoever started this session
    /// may only have repeated an old call.
    pub established: Option<oneshot::Sender<()>>,
    /// Whether this side is the initiator (should immediately send an encrypted `Ack` to confirm `m2`).
    pub send_initial_ack: bool,
}

/// Spawn a live [`SessionEngine`] background task and return its [`BlindStream`].
pub(crate) fn spawn_session(params: SessionSpawnParams) -> BlindStream {
    let initial_tx: Vec<RelayId> = params.tx_paths.iter().map(|p| p.spec.relay_id).collect();
    let initial_rx: Vec<RelayId> = params.rx_paths.iter().map(|p| p.spec.relay_id).collect();
    let initial_relays = ActiveRelaySnapshot {
        tx_active: initial_tx.clone(),
        rx_active: initial_rx.clone(),
        tx_all: initial_tx,
        rx_all: initial_rx,
    };

    let io = Arc::new(Mutex::new(StreamIoState::new(
        params.config.write_buffer_bytes,
        params.config.read_buffer_bytes,
    )));
    let engine_notify = Arc::new(Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let (cmd_tx, cmd_rx) = mpsc::channel(16);
    let (dgram_tx, dgram_out_rx) = mpsc::channel(params.config.datagram_queue_capacity);
    let (dgram_in_tx, dgram_rx) = mpsc::channel(params.config.datagram_queue_capacity);
    let (stats_tx, stats_rx) = watch::channel(SessionStats::default());
    let (relays_tx, relays_rx) = watch::channel(initial_relays);

    let now = Instant::now();
    let max_in_flight = match params.profile {
        TrafficProfile::ElasticBulk { max_in_flight, .. } => {
            usize::from(max_in_flight).min(params.config.max_in_flight)
        }
        TrafficProfile::ConstantRate { .. } => params.config.max_in_flight,
    };

    let next_rx_path_id = params
        .rx_paths
        .iter()
        .map(|p| p.spec.path_id)
        .max()
        .unwrap_or(0)
        .saturating_add(1);

    let tx_paths: Vec<TxPathState> = params
        .tx_paths
        .into_iter()
        .map(|p| TxPathState {
            remote_surb_credit: p.spec.initial_surb_credit,
            recent_untracked_sends: VecDeque::with_capacity(MAX_RECENT_UNTRACKED_SENDS),
            spec: p.spec,
            relay_addr: p.relay_addr,
            last_credit_seq: 0,
            frames_sent: 0,
            last_probe_at: now,
            consecutive_rto_failures: 0,
            last_rto_noted_at: None,
            suspected_dead: false,
            dead_notified_at: None,
        })
        .collect();

    let rx_paths: Vec<RxPathState> = params
        .rx_paths
        .into_iter()
        .map(|p| RxPathState {
            estimated_surbs: p.spec.initial_surb_credit,
            last_reported_surbs: p.spec.initial_surb_credit,
            spec: p.spec,
            relay_addr: p.relay_addr,
            close_secret: p.close_secret,
            gateway_idx: p.gateway_idx,
            opened_at: now,
            lifecycle: RxPathLifecycle::Active,
            credit_seq: 0,
            frames_received: 0,
            frames_since_sync: 0,
            last_inbound_at: now,
            last_sync_at: now,
            in_flight_replenish: None,
            consecutive_replenish_failures: 0,
            lost: false,
            replacement_requested_at: None,
        })
        .collect();

    let rtt = RttEstimator::new(
        params.config.initial_rto,
        params.config.min_rto,
        params.config.max_rto,
        params.config.jitter_floor,
    );

    let engine = SessionEngine {
        local_peer_id: params.local_peer_id,
        remote_peer_id: params.remote_peer_id,
        session_id: params.session_id,
        topologies: params.topologies,
        noise: params.noise,
        tx_paths,
        rx_paths,
        retired_tx_ids: HashSet::new(),
        dead_relays: HashMap::new(),
        opening_replacements: HashSet::new(),
        next_rx_path_id,
        tx_rr_cursor: 0,
        credit_report_cursor: 0,
        profile: params.profile,
        last_constant_rate_emit: now,
        last_scheduled_rotation_at: now,
        config: params.config.clone(),
        gateway_pool: params.gateway_pool,
        inbound_rx: params.inbound_rx,
        cmd_rx,
        endpoint_shutdown: params.endpoint_shutdown,
        on_close_tokens: params.on_close_tokens,
        path_opener: params.path_opener,
        io: Arc::clone(&io),
        engine_notify: Arc::clone(&engine_notify),
        dropped: Arc::clone(&dropped),
        dgram_out_rx,
        dgram_in_tx,
        stats_tx,
        relays_tx,
        send_window: SendWindow::new(PRIMARY_STREAM_ID, max_in_flight),
        recv_buffer: RecvReorderBuffer::new(params.config.max_recv_window),
        rtt,
        dgram_seq: 0,
        frames_since_ack: 0,
        ack_deadline: None,
        dirty_credit_paths: VecDeque::new(),
        urgent_control_queue: VecDeque::new(),
        peer_requested_replenish: false,
        responder_m2_resend: params.responder_m2_resend,
        established: params.established,
        last_m2_sent_at: now,
        last_handshake_ack_at: now,
        send_initial_ack: params.send_initial_ack,
        last_rto_backoff_at: None,
        time_wait_deadline: None,
        awaiting_peer_since: None,
        failure: None,
        last_peer_frame_at: now,
        keepalive_after: params
            .config
            .keepalive_interval
            .and_then(keepalive_with_jitter),
        keepalive_asked_at: None,
        keepalives_sent: 0,
        last_outbound_ack_at: now,
        last_cover_fec_end_seq: 0,
        stats: SessionStats::default(),
    };

    let task = tokio::spawn(async move {
        engine.run().await;
    });

    BlindStream {
        local_peer_id: params.local_peer_id,
        remote_peer_id: params.remote_peer_id,
        session_id: params.session_id,
        relays_rx,
        io,
        engine_notify,
        cmd_tx,
        dgram_tx,
        dgram_rx: AsyncMutex::new(dgram_rx),
        stats_rx,
        dropped,
        _engine_task: task,
    }
}

struct SessionEngine {
    local_peer_id: PeerId,
    remote_peer_id: PeerId,
    session_id: [u8; 16],
    topologies: TopologiesRx,
    noise: NoiseSession,
    tx_paths: Vec<TxPathState>,
    rx_paths: Vec<RxPathState>,
    retired_tx_ids: HashSet<u16>,
    dead_relays: HashMap<RelayId, Instant>,
    /// `replacing_path_id`s currently awaiting async `PathOpenResult`.
    opening_replacements: HashSet<u16>,
    next_rx_path_id: u16,
    tx_rr_cursor: usize,
    credit_report_cursor: usize,
    profile: TrafficProfile,
    last_constant_rate_emit: Instant,
    last_scheduled_rotation_at: Instant,
    config: TransportConfig,
    gateway_pool: Arc<GatewayPool>,
    inbound_rx: mpsc::Receiver<SessionInbound>,
    cmd_rx: mpsc::Receiver<StreamCommand>,
    endpoint_shutdown: watch::Receiver<bool>,
    on_close_tokens: TokenCleanupFn,
    path_opener: PathOpenerFn,
    io: Arc<Mutex<StreamIoState>>,
    engine_notify: Arc<Notify>,
    dropped: Arc<AtomicBool>,
    dgram_out_rx: mpsc::Receiver<Bytes>,
    dgram_in_tx: mpsc::Sender<Bytes>,
    stats_tx: watch::Sender<SessionStats>,
    relays_tx: watch::Sender<ActiveRelaySnapshot>,
    send_window: SendWindow,
    recv_buffer: RecvReorderBuffer,
    rtt: RttEstimator,
    dgram_seq: u64,
    frames_since_ack: usize,
    ack_deadline: Option<Instant>,
    dirty_credit_paths: VecDeque<u16>,
    urgent_control_queue: VecDeque<ControlFrame>,
    peer_requested_replenish: bool,
    responder_m2_resend: Option<FixedWireFrame>,
    established: Option<oneshot::Sender<()>>,
    last_m2_sent_at: Instant,
    last_handshake_ack_at: Instant,
    send_initial_ack: bool,
    last_rto_backoff_at: Option<Instant>,
    time_wait_deadline: Option<Instant>,
    /// Since when the peer owes us a frame; see `check_peer_silence`.
    awaiting_peer_since: Option<Instant>,
    /// Set when the session gives up; reported to the application as the stream error.
    failure: Option<String>,
    last_peer_frame_at: Instant,
    /// Silence after which the next keepalive is due; `None` when keepalives are off.
    keepalive_after: Option<Duration>,
    /// When the current, still unanswered keepalive was last sent.
    keepalive_asked_at: Option<Instant>,
    keepalives_sent: usize,
    last_outbound_ack_at: Instant,
    last_cover_fec_end_seq: u64,
    stats: SessionStats,
}

impl SessionEngine {
    fn is_constant_rate(&self) -> Option<Duration> {
        match self.profile {
            TrafficProfile::ConstantRate { interval_ms } => {
                Some(Duration::from_millis(u64::from(interval_ms.max(1))))
            }
            TrafficProfile::ElasticBulk { .. } => None,
        }
    }

    fn effective_surb_batch(&self) -> u16 {
        match self.profile {
            TrafficProfile::ElasticBulk {
                surb_batch_size, ..
            } => surb_batch_size
                .max(self.config.surb_replenish_batch)
                .min(60),
            TrafficProfile::ConstantRate { .. } => self.config.surb_replenish_batch.min(60),
        }
    }

    async fn run(mut self) {
        if self.send_initial_ack {
            self.send_standalone_ack(None).await;
        }

        let tick_ms = self
            .config
            .session_tick_interval
            .clamp(Duration::from_millis(10), Duration::from_millis(100));
        let mut ticker = tokio::time::interval(tick_ms);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;

                changed = self.endpoint_shutdown.changed() => {
                    if changed.is_err() || *self.endpoint_shutdown.borrow() {
                        break;
                    }
                }

                cmd = self.cmd_rx.recv() => {
                    if let Some(cmd) = cmd {
                        self.handle_command(cmd).await;
                    }
                }

                inbound = self.inbound_rx.recv() => {
                    let Some(ev) = inbound else {
                        break;
                    };
                    self.handle_inbound(ev).await;
                    for _ in 0..32 {
                        match self.inbound_rx.try_recv() {
                            Ok(ev2) => self.handle_inbound(ev2).await,
                            Err(_) => break,
                        }
                    }
                    if self.is_constant_rate().is_none() {
                        self.drive_elastic_outbound().await;
                    }
                    self.publish_state();
                }

                _ = self.engine_notify.notified() => {
                    while let Ok(cmd) = self.cmd_rx.try_recv() {
                        self.handle_command(cmd).await;
                    }
                    self.drain_recv_into_io();
                    if self.is_constant_rate().is_none() {
                        self.drive_elastic_outbound().await;
                    }
                    self.publish_state();
                }

                _ = ticker.tick() => {
                    while let Ok(cmd) = self.cmd_rx.try_recv() {
                        self.handle_command(cmd).await;
                    }
                    self.on_maintenance_tick().await;
                    self.publish_state();
                    if self.should_terminate() {
                        break;
                    }
                }
            }

            if self.failure.is_some() || self.should_terminate() {
                break;
            }
        }

        // Nothing drives the stream any more, so pending reads, writes and flushes must end.
        if let Ok(mut io) = self.io.lock() {
            if self.failure.is_none() {
                io.read_eof = true;
            }
            io.fatal_error = Some(
                self.failure
                    .take()
                    .unwrap_or_else(|| "session closed".to_string()),
            );
            io.wake_all();
        }
        self.cleanup_channels().await;
    }

    /// Ask a peer we have not heard from for a sign of life.
    ///
    /// The question is a `PathOffer` for a receive path the peer already uses. Peers always
    /// confirm an offer, so this needs no message of its own. Any frame counts as the answer.
    async fn drive_keepalive(&mut self, now: Instant) {
        let Some(keepalive_after) = self.keepalive_after else {
            return;
        };
        if self.dropped.load(Ordering::Acquire) {
            return;
        }
        let due = match self.keepalive_asked_at {
            // The question or its answer may have been lost: repeat it, over other paths.
            Some(asked_at) => now.saturating_duration_since(asked_at) >= self.config.max_rto,
            None => now.saturating_duration_since(self.last_peer_frame_at) >= keepalive_after,
        };
        if !due {
            return;
        }
        let usable: Vec<RelayPathSpec> = self
            .rx_paths
            .iter()
            .filter(|p| p.lifecycle == RxPathLifecycle::Active && !p.lost)
            .map(|p| p.spec)
            .collect();
        if usable.is_empty() {
            return;
        }
        let path = usable[self.keepalives_sent % usable.len()];
        self.keepalives_sent = self.keepalives_sent.wrapping_add(1);
        self.keepalive_asked_at = Some(now);
        self.keepalive_after = self
            .config
            .keepalive_interval
            .and_then(keepalive_with_jitter);
        trace!(
            path_id = path.path_id,
            "asking a quiet peer for a sign of life"
        );
        self.enqueue_or_send_control(ControlFrame::PathOffer { path })
            .await;
    }

    /// Fail the session when the peer owes an answer and stays silent for
    /// `peer_silence_timeout`. Any frame from the peer, even a bare ACK, restarts the wait.
    fn check_peer_silence(&mut self, now: Instant) {
        // A dropped stream ends through `should_terminate` instead.
        if self.dropped.load(Ordering::Acquire) {
            return;
        }
        let has_unsent = self.io.lock().is_ok_and(|io| !io.write_buf.is_empty());
        let offer_pending = self
            .rx_paths
            .iter()
            .any(|p| matches!(p.lifecycle, RxPathLifecycle::PendingReady { .. }));
        let unreachable = !self.rx_paths.iter().any(|p| {
            p.lifecycle == RxPathLifecycle::Active
                && !p.lost
                && p.consecutive_replenish_failures < self.config.dead_rx_replenish_threshold
        });
        let owes_answer = self.responder_m2_resend.is_some()
            || has_unsent
            || offer_pending
            || unreachable
            || self.keepalive_asked_at.is_some()
            || !self.send_window.is_fully_acked();
        if !owes_answer {
            self.awaiting_peer_since = None;
            return;
        }
        let since = *self.awaiting_peer_since.get_or_insert(now);
        let silent_for = now.saturating_duration_since(since);
        if silent_for >= self.config.peer_silence_timeout {
            debug!(
                session = ?&self.session_id[..4],
                unreachable,
                "peer stayed silent; closing the session with an error"
            );
            self.failure = Some(format!(
                "connection lost: no answer from the peer for {} s",
                silent_for.as_secs()
            ));
        }
    }

    async fn handle_command(&mut self, cmd: StreamCommand) {
        let now = Instant::now();
        match cmd {
            StreamCommand::TriggerRotation => {
                self.initiate_oldest_rx_rotation(now, false);
            }
            StreamCommand::SetProfile(profile) => {
                self.profile = profile;
                self.last_constant_rate_emit = now;
                self.urgent_control_queue
                    .push_back(ControlFrame::ProfileUpdate {
                        stream_id: PRIMARY_STREAM_ID,
                        profile,
                    });
            }
        }
    }

    fn should_terminate(&mut self) -> bool {
        if !self.dropped.load(Ordering::Acquire) {
            return false;
        }
        let now = Instant::now();
        // RFC-style TIME_WAIT linger so a peer whose final FIN-ACK dropped under mixnet loss
        // can still retransmit FIN and receive our ACK before we send CloseChannel.
        // (`endpoint.shutdown()` still cancels this immediately.)
        let linger = (self.rtt.rto() * 3).clamp(Duration::from_secs(4), Duration::from_secs(20));
        match self.time_wait_deadline {
            None => {
                if self.send_window.is_fully_acked() && !self.recv_buffer.is_fin_delivered() {
                    let has_buffered_write = self
                        .io
                        .lock()
                        .map(|io| !io.write_buf.is_empty())
                        .unwrap_or(false);
                    if !has_buffered_write {
                        return true;
                    }
                }
                self.time_wait_deadline = Some(now + linger);
                false
            }
            Some(deadline) => now >= deadline,
        }
    }

    async fn handle_inbound(&mut self, event: SessionInbound) {
        let now = Instant::now();

        match event {
            SessionInbound::PathOpened(result) => {
                self.handle_path_opened(*result, now).await;
            }
            SessionInbound::ReplenishAck {
                token,
                remaining_surbs,
            } => {
                self.stats.surb_replenish_acks_received += 1;
                let mut lost_path = None;
                if let Some(rx) = self.rx_paths.iter_mut().find(|p| p.spec.token == token) {
                    let prev_estimated = rx.estimated_surbs;
                    rx.in_flight_replenish = None;
                    rx.consecutive_replenish_failures = 0;
                    rx.estimated_surbs = remaining_surbs;
                    rx.frames_since_sync = 0;
                    rx.last_inbound_at = now;
                    rx.last_sync_at = now;
                    rx.credit_seq = rx.credit_seq.wrapping_add(1);
                    let pid = rx.spec.path_id;
                    // Notify the remote sender immediately whenever SURBs were added or
                    // last-reported credit was low so one-way senders never stall at 0 credit.
                    if (remaining_surbs > prev_estimated
                        || rx.last_reported_surbs <= self.config.surb_low_watermark)
                        && !self.dirty_credit_paths.contains(&pid)
                    {
                        self.dirty_credit_paths.push_back(pid);
                    }
                    // A live channel holds at least the SURBs that were just attached to it.
                    if remaining_surbs == 0 && rx.lifecycle == RxPathLifecycle::Active && !rx.lost {
                        rx.lost = true;
                        lost_path = Some((pid, rx.spec.relay_id));
                    }
                }
                if let Some((pid, relay_id)) = lost_path {
                    debug!(path_id = pid, relay = %relay_id, "relay lost our Rx channel; replacing it");
                    // The relay itself just answered, so it may carry the replacement.
                    self.dead_relays.remove(&relay_id);
                    self.request_rx_replacement(pid, true, now);
                }
                self.maybe_replenish_rx_paths(now).await;
                if self.is_constant_rate().is_none() {
                    self.flush_dirty_credit_updates().await;
                }
            }
            SessionInbound::Cell { token, frame } => {
                let mut delivered_path_id = None;
                let mut threshold_hit_pid = None;

                if let Some(rx) = self.rx_paths.iter_mut().find(|p| p.spec.token == token) {
                    rx.estimated_surbs = rx.estimated_surbs.saturating_sub(1);
                    rx.frames_received += 1;
                    rx.frames_since_sync = rx.frames_since_sync.saturating_add(1);
                    rx.last_inbound_at = now;
                    rx.consecutive_replenish_failures = 0;
                    delivered_path_id = Some(rx.spec.path_id);
                    *self
                        .stats
                        .per_rx_relay_received
                        .entry(rx.spec.relay_id)
                        .or_insert(0) += 1;

                    if rx.lifecycle == RxPathLifecycle::Active {
                        if let Some(thresh) = self.config.hop_scotch_frame_threshold {
                            if thresh > 0 && rx.frames_received >= thresh {
                                threshold_hit_pid = Some(rx.spec.path_id);
                            }
                        }
                    }
                }

                if frame.frame_type() == FixedFrameType::NoiseHandshake {
                    // Only re-ACK a duplicate responder m2 if we haven't already seen encrypted
                    // transport traffic from the peer AND we haven't just sent an ACK.
                    if self.stats.frames_received == 0
                        && self.is_constant_rate().is_none()
                        && now.saturating_duration_since(self.last_handshake_ack_at)
                            >= self.config.control_retry_interval
                    {
                        self.last_handshake_ack_at = now;
                        self.send_standalone_ack(delivered_path_id).await;
                    }
                    self.maybe_replenish_rx_paths(now).await;
                    return;
                }

                let session_frame = match frame.open_session_frame(&mut self.noise) {
                    Ok(sf) => sf,
                    Err(err) => {
                        trace!(error = %err, "failed to open inbound session frame");
                        self.maybe_replenish_rx_paths(now).await;
                        return;
                    }
                };

                let was_awaiting_first_encrypted = self.responder_m2_resend.take().is_some();
                if let Some(established) = self.established.take() {
                    let _ = established.send(());
                }
                self.stats.frames_received += 1;
                self.awaiting_peer_since = None;
                self.last_peer_frame_at = now;
                self.keepalive_asked_at = None;

                match session_frame {
                    SessionFrame::Data(df) => self.handle_data_frame(df, now).await,
                    SessionFrame::Control(cf) => self.handle_control_frame(cf, now).await,
                }

                // Confirm encrypted transport readiness once so initiator suppresses any late duplicate m2.
                if was_awaiting_first_encrypted && self.is_constant_rate().is_none() {
                    self.send_standalone_ack(None).await;
                }

                if let Some(pid) = threshold_hit_pid {
                    if self.can_start_scheduled_rotation() {
                        self.request_rx_replacement(pid, false, now);
                    }
                }

                self.maybe_replenish_rx_paths(now).await;
            }
        }
    }

    async fn handle_data_frame(&mut self, df: DataFrame, now: Instant) {
        self.apply_ack(df.ack_base, df.sack_bitmap, now);
        self.apply_remote_credit(&df.surb_credit, Some((df.ack_base, df.sack_bitmap)), now);

        if df.flags.contains(DataFlags::DATAGRAM) {
            self.stats.datagrams_received += 1;
            let _ = self.dgram_in_tx.try_send(Bytes::from(df.payload));
            return;
        }

        let is_fin = df.flags.contains(DataFlags::FIN);
        let is_hedged = df.flags.contains(DataFlags::HEDGED);
        let mut ack_now = df.flags.contains(DataFlags::ACK_NOW) || is_fin;
        let mut fec_gap_healed = false;
        let payload_len = df.payload.len() as u64;
        let prev_expected = self.recv_buffer.next_expected();

        match self
            .recv_buffer
            .insert(df.seq, Bytes::from(df.payload), is_fin)
        {
            RecvInsertStatus::Accepted => {
                self.stats.bytes_received += payload_len;
                let recovered = self.recv_buffer.try_recover_from_pending_parities();
                if !recovered.is_empty() {
                    for (_rec_seq, rec_len, rec_fin) in recovered {
                        self.stats.fec_frames_recovered += 1;
                        self.stats.bytes_received += rec_len as u64;
                        if rec_fin {
                            ack_now = true;
                            fec_gap_healed = true;
                        }
                    }
                    // Immediately ACK when FEC heals a contiguous gap so the sender cancels RTO.
                    if self.recv_buffer.next_expected() > prev_expected + 1 {
                        ack_now = true;
                        fec_gap_healed = true;
                    }
                }
                self.drain_recv_into_io();
                self.frames_since_ack += 1;
            }
            RecvInsertStatus::Duplicate => {
                // If a duplicate FIN arrives while in TIME_WAIT, extend the linger window slightly.
                if is_fin && self.time_wait_deadline.is_some() {
                    let ext =
                        (self.rtt.rto() * 2).clamp(Duration::from_secs(2), Duration::from_secs(10));
                    self.time_wait_deadline = Some(now + ext);
                }
                if is_hedged {
                    // Losing hedged/TLP copy: increment `hedged_dups_dropped` and suppress
                    // immediate duplicate ACK when we recently transmitted an ACK/reply (`< 1.5s`),
                    // while still replying to late TLP probes (`>= 1.5s`) after a lost ACK!
                    self.stats.hedged_dups_dropped += 1;
                    if now.saturating_duration_since(self.last_outbound_ack_at)
                        < Duration::from_millis(1_500)
                    {
                        return;
                    }
                }
                // Non-hedged duplicate (genuine RTO retransmission) or late TLP after lost ACK:
                self.frames_since_ack += 1;
                if self.ack_deadline.is_none() {
                    self.ack_deadline = Some(now + self.config.ack_delay);
                }
            }
            RecvInsertStatus::WindowExceeded => {
                self.frames_since_ack += 1;
            }
        }

        if self.is_constant_rate().is_none() {
            if ack_now || self.frames_since_ack >= self.config.ack_every_n_frames {
                // When `burst_tail_ack_now` is active on a normal in-order data frame (`!is_fin`
                // and `!fec_gap_healed`), give the woken reader task a 15 ms coalescing window to
                // write its application response and piggyback the ACK for free (avoiding a
                // redundant standalone ACK + response double-send on interactive ping-pong/SSH).
                if self.config.recovery_profile.tuning().burst_tail_ack_now
                    && ack_now
                    && !is_fin
                    && !fec_gap_healed
                    && self.frames_since_ack < self.config.ack_every_n_frames
                {
                    let quick_deadline = now + Duration::from_millis(15);
                    self.ack_deadline = Some(
                        self.ack_deadline
                            .map_or(quick_deadline, |cur| cur.min(quick_deadline)),
                    );
                } else {
                    self.send_standalone_ack(None).await;
                }
            } else if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now + self.config.ack_delay);
            }
        } else if ack_now {
            self.ack_deadline = Some(now);
        }
    }

    async fn handle_control_frame(&mut self, cf: ControlFrame, now: Instant) {
        match cf {
            ControlFrame::Ack {
                ack_base,
                sack_bitmap,
                surb_credit,
                ..
            } => {
                self.apply_ack(ack_base, sack_bitmap, now);
                self.apply_remote_credit(&surb_credit, Some((ack_base, sack_bitmap)), now);
            }
            ControlFrame::SurbReplenished {
                path_id,
                added_surbs,
                credit_seq,
            } => {
                if path_id != 0 {
                    if let Some(tx) = self
                        .tx_paths
                        .iter_mut()
                        .find(|p| p.spec.path_id == path_id)
                    {
                        if credit_seq > tx.last_credit_seq {
                            tx.remote_surb_credit =
                                tx.remote_surb_credit.saturating_add(added_surbs);
                            tx.last_credit_seq = credit_seq;
                        }
                    }
                }
            }
            ControlFrame::DummyPadding { surb_credit } => {
                self.stats.dummy_frames_received += 1;
                if let Some(ref credit) = surb_credit {
                    self.apply_remote_credit(credit, None, now);
                }
            }
            ControlFrame::PathOffer { path } => {
                self.handle_path_offer(path, now).await;
            }
            ControlFrame::PathReady {
                path_id,
                generation,
            } => {
                self.handle_path_ready(path_id, generation, now).await;
            }
            ControlFrame::PathDrain { path_id, .. } => {
                self.handle_path_drain(path_id).await;
            }
            ControlFrame::PathClosed { path_id } => {
                self.handle_path_closed(path_id, now).await;
            }
            ControlFrame::ProfileUpdate { profile, .. } => {
                if profile.validate().is_ok() {
                    self.profile = profile;
                    self.last_constant_rate_emit = now;
                }
            }
            ControlFrame::CloseSession { .. } => {
                if let Ok(mut io) = self.io.lock() {
                    io.read_eof = true;
                    io.wake_all();
                }
            }
            ControlFrame::FecParity(parity) => {
                self.apply_remote_credit(&parity.surb_credit, None, now);
                let prev_expected = self.recv_buffer.next_expected();
                if let Some((_rec_seq, rec_len, rec_fin)) = self.recv_buffer.on_fec_parity(parity) {
                    self.stats.fec_frames_recovered += 1;
                    self.stats.bytes_received += rec_len as u64;
                    // Check if recovering one block cascaded into another pending parity block.
                    for (_, casc_len, _) in self.recv_buffer.try_recover_from_pending_parities() {
                        self.stats.fec_frames_recovered += 1;
                        self.stats.bytes_received += casc_len as u64;
                    }
                    self.drain_recv_into_io();
                    self.frames_since_ack += 1;
                    let gap_healed = self.recv_buffer.next_expected() > prev_expected;
                    if self.is_constant_rate().is_none() {
                        if gap_healed
                            || rec_fin
                            || self.frames_since_ack >= self.config.ack_every_n_frames
                        {
                            self.send_standalone_ack(None).await;
                        } else if self.ack_deadline.is_none() {
                            self.ack_deadline = Some(now + self.config.ack_delay);
                        }
                    } else if gap_healed || rec_fin {
                        self.ack_deadline = Some(now);
                    }
                }
            }
            ControlFrame::IntroAccept { .. } => {}
        }
    }

    // -------------------------------------------------------------------------
    // Hop-Scotch Make-Before-Break & Reactive Failover State Machine
    // -------------------------------------------------------------------------

    fn all_excluded_relays(&mut self, now: Instant) -> HashSet<RelayId> {
        self.dead_relays.retain(|_, until| *until > now);
        let mut excluded: HashSet<RelayId> = HashSet::new();
        for tx in &self.tx_paths {
            excluded.insert(tx.spec.relay_id);
        }
        for rx in &self.rx_paths {
            excluded.insert(rx.spec.relay_id);
        }
        for &dead_id in self.dead_relays.keys() {
            excluded.insert(dead_id);
        }
        excluded
    }

    fn can_start_scheduled_rotation(&self) -> bool {
        // Only one scheduled rotation in flight at a time so at least one Rx path stays stable.
        if !self.opening_replacements.is_empty() {
            return false;
        }
        let has_in_flight_transition = self
            .rx_paths
            .iter()
            .any(|p| p.lifecycle != RxPathLifecycle::Active);
        if has_in_flight_transition {
            return false;
        }
        // Need at least 1 spare disjoint relay outside current tx ∪ rx.
        let used: HashSet<RelayId> = self
            .tx_paths
            .iter()
            .map(|p| p.spec.relay_id)
            .chain(self.rx_paths.iter().map(|p| p.spec.relay_id))
            .collect();
        self.relay_count() > used.len()
    }

    fn relay_count(&self) -> usize {
        self.topologies.borrow().primary().len()
    }

    fn initiate_oldest_rx_rotation(&mut self, now: Instant, is_failover: bool) {
        if !is_failover && !self.can_start_scheduled_rotation() {
            return;
        }
        let oldest = self
            .rx_paths
            .iter()
            .filter(|p| {
                p.lifecycle == RxPathLifecycle::Active
                    && !self.opening_replacements.contains(&p.spec.path_id)
            })
            .min_by_key(|p| p.opened_at)
            .map(|p| p.spec.path_id);

        if let Some(pid) = oldest {
            self.request_rx_replacement(pid, is_failover, now);
        }
    }

    fn request_rx_replacement(&mut self, replacing_path_id: u16, is_failover: bool, now: Instant) {
        if self.opening_replacements.contains(&replacing_path_id) {
            return;
        }
        // Don't start a second replacement if one is already PendingReady for `replacing_path_id`.
        if self.rx_paths.iter().any(|p| {
            matches!(
                p.lifecycle,
                RxPathLifecycle::PendingReady {
                    replacing_path_id: r,
                    ..
                } if r == replacing_path_id
            )
        }) {
            return;
        }

        let Some(old) = self
            .rx_paths
            .iter_mut()
            .find(|p| p.spec.path_id == replacing_path_id)
        else {
            return;
        };
        old.replacement_requested_at = Some(now);
        let generation = old.spec.generation.saturating_add(1);
        let gateway_idx = old.gateway_idx;
        let reusable_relay = old.lost.then_some(old.spec.relay_id);
        let new_path_id = self.next_rx_path_id;
        self.next_rx_path_id = self.next_rx_path_id.saturating_add(1);

        let mut excluded_relays = self.all_excluded_relays(now);
        if let Some(relay_id) = reusable_relay {
            // A lost channel leaves its relay free. Without this, a topology with no spare
            // relay could never replace it.
            let in_use = self
                .rx_paths
                .iter()
                .any(|p| p.spec.relay_id == relay_id && p.spec.path_id != replacing_path_id);
            if !in_use && !self.dead_relays.contains_key(&relay_id) {
                excluded_relays.remove(&relay_id);
            }
        }
        self.opening_replacements.insert(replacing_path_id);
        self.last_scheduled_rotation_at = now;

        debug!(
            session = ?&self.session_id[..4],
            replacing_path_id,
            new_path_id,
            is_failover,
            "launching Make-Before-Break Rx path replacement"
        );

        (self.path_opener)(PathOpenRequest {
            replacing_path_id,
            new_path_id,
            generation,
            gateway_idx,
            excluded_relays,
            is_failover,
        });
    }

    async fn handle_path_opened(&mut self, res: PathOpenResult, now: Instant) {
        self.opening_replacements.remove(&res.replacing_path_id);

        let opened = match res.outcome {
            Ok(p) => p,
            Err(err) => {
                debug!(
                    replacing = res.replacing_path_id,
                    error = %err,
                    "Make-Before-Break replacement open failed; will retry on next tick if needed"
                );
                return;
            }
        };

        // Re-verify strict disjointness in case remote peer concurrently offered this relay!
        let overlaps_tx = self
            .tx_paths
            .iter()
            .any(|tx| tx.spec.relay_id == opened.spec.relay_id);
        if self.relay_count() >= 4 && overlaps_tx {
            self.close_single_rx_channel(&opened).await;
            self.request_rx_replacement(res.replacing_path_id, res.is_failover, now);
            return;
        }

        let offer = ControlFrame::PathOffer { path: opened.spec };
        self.rx_paths.push(RxPathState {
            estimated_surbs: opened.spec.initial_surb_credit,
            last_reported_surbs: opened.spec.initial_surb_credit,
            spec: opened.spec,
            relay_addr: opened.relay_addr,
            close_secret: opened.close_secret,
            gateway_idx: opened.gateway_idx,
            opened_at: now,
            lifecycle: RxPathLifecycle::PendingReady {
                replacing_path_id: res.replacing_path_id,
                is_failover: res.is_failover,
                last_offer_sent_at: now,
            },
            credit_seq: 0,
            frames_received: 0,
            frames_since_sync: 0,
            last_inbound_at: now,
            last_sync_at: now,
            in_flight_replenish: None,
            consecutive_replenish_failures: 0,
            lost: false,
            replacement_requested_at: None,
        });

        self.enqueue_or_send_control(offer).await;
        self.publish_state();
    }

    async fn handle_path_offer(&mut self, path: RelayPathSpec, now: Instant) {
        let relay_addr = self.topologies.borrow().address_of(&path.relay_id).cloned();
        let Some(relay_addr) = relay_addr else {
            warn!(relay = %path.relay_id, "ignoring PathOffer for unknown relay");
            self.enqueue_or_send_control(ControlFrame::PathClosed {
                path_id: path.path_id,
            })
            .await;
            return;
        };

        // Enforce strict disjoint invariant `(old_tx ∪ new_tx) ∩ (old_rx ∪ new_rx) == ∅`.
        let mut yielded_replacement: Option<(u16, bool)> = None;
        if self.relay_count() >= 4 {
            if let Some(rx_pos) = self
                .rx_paths
                .iter()
                .position(|r| r.spec.relay_id == path.relay_id)
            {
                let rx_lifecycle = self.rx_paths[rx_pos].lifecycle;
                // Deterministic collision resolution if BOTH peers concurrently picked the same relay:
                // smaller PeerId keeps its PendingReady Rx path; larger PeerId yields, accepts the offer,
                // and immediately re-picks a different disjoint relay for its own replacement!
                if let RxPathLifecycle::PendingReady {
                    replacing_path_id,
                    is_failover,
                    ..
                } = rx_lifecycle
                {
                    if self.local_peer_id > self.remote_peer_id {
                        let yielded = self.rx_paths.remove(rx_pos);
                        self.close_rx_state(&yielded).await;
                        yielded_replacement = Some((replacing_path_id, is_failover));
                    } else {
                        self.enqueue_or_send_control(ControlFrame::PathClosed {
                            path_id: path.path_id,
                        })
                        .await;
                        return;
                    }
                } else {
                    self.enqueue_or_send_control(ControlFrame::PathClosed {
                        path_id: path.path_id,
                    })
                    .await;
                    return;
                }
            }
        }

        // Idempotent activation: if already active, re-confirm PathReady.
        if !self.tx_paths.iter().any(|t| t.spec.path_id == path.path_id)
            && !self.retired_tx_ids.contains(&path.path_id)
        {
            self.tx_paths.push(TxPathState {
                remote_surb_credit: path.initial_surb_credit,
                recent_untracked_sends: VecDeque::with_capacity(MAX_RECENT_UNTRACKED_SENDS),
                spec: path,
                relay_addr,
                last_credit_seq: 0,
                frames_sent: 0,
                last_probe_at: now,
                consecutive_rto_failures: 0,
                last_rto_noted_at: None,
                suspected_dead: false,
                dead_notified_at: None,
            });
            debug!(
                path_id = path.path_id,
                relay = %path.relay_id,
                "activated new Hop-Scotch Tx path"
            );
        }

        // If we yielded our own colliding PendingReady path, immediately re-launch replacement
        // (now that `path.relay_id` is in `self.tx_paths`, it is automatically excluded!).
        if let Some((replacing_path_id, is_failover)) = yielded_replacement {
            self.request_rx_replacement(replacing_path_id, is_failover, now);
        }

        let ready = ControlFrame::PathReady {
            path_id: path.path_id,
            generation: path.generation,
        };
        // Confirm over the offered path itself: the older ones may be the ones that failed.
        let offered_idx = self
            .tx_paths
            .iter()
            .position(|t| t.spec.path_id == path.path_id);
        match offered_idx {
            Some(idx) if self.is_constant_rate().is_none() => {
                let _ = self
                    .send_session_frame_on(idx, &SessionFrame::Control(ready))
                    .await;
            }
            _ => self.enqueue_or_send_control(ready).await,
        }
        self.publish_state();
    }

    async fn handle_path_ready(&mut self, new_path_id: u16, _generation: u32, now: Instant) {
        let mut replacing = None;
        let mut failover_flag = false;

        if let Some(new_rx) = self
            .rx_paths
            .iter_mut()
            .find(|p| p.spec.path_id == new_path_id)
        {
            if let RxPathLifecycle::PendingReady {
                replacing_path_id,
                is_failover,
                ..
            } = new_rx.lifecycle
            {
                new_rx.lifecycle = RxPathLifecycle::Active;
                replacing = Some(replacing_path_id);
                failover_flag = is_failover;
            }
        }

        if let Some(old_pid) = replacing {
            if let Some(old_rx) = self.rx_paths.iter_mut().find(|p| p.spec.path_id == old_pid) {
                let drain_dur = if failover_flag {
                    Duration::from_millis(500)
                } else {
                    self.config.path_drain_duration
                };
                old_rx.lifecycle = RxPathLifecycle::Draining {
                    is_failover: failover_flag,
                    drain_until: now + drain_dur,
                    last_drain_sent_at: now,
                    peer_confirmed_closed: false,
                };
                let old_gen = old_rx.spec.generation;
                self.enqueue_or_send_control(ControlFrame::PathDrain {
                    path_id: old_pid,
                    generation: old_gen,
                })
                .await;
            }
        }
        self.publish_state();
    }

    async fn handle_path_drain(&mut self, path_id: u16) {
        if let Some(pos) = self.tx_paths.iter().position(|t| t.spec.path_id == path_id) {
            // Only remove if at least one other Tx path exists (Make-Before-Break safety).
            if self.tx_paths.len() > 1 {
                let removed = self.tx_paths.remove(pos);
                self.retired_tx_ids.insert(removed.spec.path_id);
                debug!(
                    path_id,
                    relay = %removed.spec.relay_id,
                    "retired drained Tx path on peer PathDrain"
                );
            }
        }
        self.enqueue_or_send_control(ControlFrame::PathClosed { path_id })
            .await;
        self.publish_state();
    }

    async fn handle_path_closed(&mut self, path_id: u16, now: Instant) {
        let Some(pos) = self.rx_paths.iter().position(|p| p.spec.path_id == path_id) else {
            return;
        };

        match self.rx_paths[pos].lifecycle {
            RxPathLifecycle::PendingReady {
                replacing_path_id,
                is_failover,
                ..
            } => {
                // Peer rejected our PathOffer (e.g. concurrent relay collision); close & re-pick!
                let rejected = self.rx_paths.remove(pos);
                self.close_rx_state(&rejected).await;
                self.dead_relays.insert(
                    rejected.spec.relay_id,
                    now + self.rtt.rto().max(Duration::from_secs(5)),
                );
                self.request_rx_replacement(replacing_path_id, is_failover, now);
            }
            RxPathLifecycle::Draining {
                ref mut peer_confirmed_closed,
                ..
            } => {
                *peer_confirmed_closed = true;
            }
            RxPathLifecycle::Active => {
                // Proactive peer distress signal: remote sender detected OUR Rx relay died!
                let dead_relay = self.rx_paths[pos].spec.relay_id;
                self.dead_relays
                    .insert(dead_relay, now + self.config.dead_relay_cooldown);
                debug!(
                    path_id,
                    relay = %dead_relay,
                    "peer reported our Rx relay dead; triggering immediate failover"
                );
                self.request_rx_replacement(path_id, true, now);
            }
        }
    }

    async fn drive_hop_scotch_maintenance(&mut self, now: Instant) {
        // 1. Re-send PendingReady PathOffers until peer confirms PathReady.
        let mut resend_offers = Vec::new();
        for rx in &mut self.rx_paths {
            if let RxPathLifecycle::PendingReady {
                ref mut last_offer_sent_at,
                ..
            } = rx.lifecycle
            {
                if now.saturating_duration_since(*last_offer_sent_at)
                    >= self.config.control_retry_interval
                {
                    *last_offer_sent_at = now;
                    resend_offers.push(ControlFrame::PathOffer { path: rx.spec });
                }
            }
        }
        for offer in resend_offers {
            self.enqueue_or_send_control(offer).await;
        }

        // 2. Re-send PathDrain for Draining paths & finalize paths whose drain finished!
        let mut resend_drains = Vec::new();
        let mut finalize_indices = Vec::new();

        for (idx, rx) in self.rx_paths.iter_mut().enumerate() {
            if let RxPathLifecycle::Draining {
                drain_until,
                ref mut last_drain_sent_at,
                peer_confirmed_closed,
                ..
            } = rx.lifecycle
            {
                let max_drain_deadline =
                    drain_until + (self.rtt.rto() * 2).max(Duration::from_secs(10));
                if (peer_confirmed_closed && now >= drain_until) || now >= max_drain_deadline {
                    finalize_indices.push(idx);
                } else if !peer_confirmed_closed
                    && now.saturating_duration_since(*last_drain_sent_at)
                        >= self.config.control_retry_interval
                {
                    *last_drain_sent_at = now;
                    resend_drains.push(ControlFrame::PathDrain {
                        path_id: rx.spec.path_id,
                        generation: rx.spec.generation,
                    });
                }
            }
        }
        for drain in resend_drains {
            self.enqueue_or_send_control(drain).await;
        }

        // Finalize in reverse index order: send authenticated CloseChannel & free token.
        for idx in finalize_indices.into_iter().rev() {
            let old = self.rx_paths.remove(idx);
            let was_failover = matches!(
                old.lifecycle,
                RxPathLifecycle::Draining {
                    is_failover: true,
                    ..
                }
            );
            self.close_rx_state(&old).await;
            self.stats.hop_scotch_rotations_completed += 1;
            if was_failover {
                self.stats.failovers_completed += 1;
            }
        }

        // 3. Re-notify peer about suspected-dead Tx paths until peer replaces & drains them.
        let mut dead_tx_notices = Vec::new();
        for tx in &mut self.tx_paths {
            if tx.suspected_dead {
                let should_notify = tx.dead_notified_at.map_or(true, |t| {
                    now.saturating_duration_since(t) >= self.config.control_retry_interval * 2
                });
                if should_notify {
                    tx.dead_notified_at = Some(now);
                    dead_tx_notices.push(ControlFrame::PathClosed {
                        path_id: tx.spec.path_id,
                    });
                }
            }
        }
        for notice in dead_tx_notices {
            self.enqueue_or_send_control(notice).await;
        }

        // 4. Retry replacements of lost Rx paths whose first attempt failed.
        let retry_lost: Vec<u16> = self
            .rx_paths
            .iter()
            .filter(|p| {
                p.lost
                    && p.lifecycle == RxPathLifecycle::Active
                    && p.replacement_requested_at.map_or(true, |t| {
                        now.saturating_duration_since(t) >= self.config.control_retry_interval
                    })
            })
            .map(|p| p.spec.path_id)
            .collect();
        for path_id in retry_lost {
            self.request_rx_replacement(path_id, true, now);
        }

        // 5. Scheduled time-based Hop-Scotch rotation.
        if let Some(interval) = self.config.hop_scotch_interval {
            if !interval.is_zero()
                && now.saturating_duration_since(self.last_scheduled_rotation_at) >= interval
                && self.can_start_scheduled_rotation()
            {
                self.initiate_oldest_rx_rotation(now, false);
            }
        }
    }

    async fn close_rx_state(&mut self, rx: &RxPathState) {
        (self.on_close_tokens)(&[rx.spec.token]);
        if let Ok(encoded) = (RelayMessage::CloseChannel {
            token: rx.spec.token,
            close_secret: rx.close_secret,
        })
        .encode()
        {
            let _ = self
                .gateway_pool
                .send_anonymous_via(rx.gateway_idx, &rx.relay_addr, encoded, 0)
                .await;
        }
        self.stats.old_channels_closed += 1;
        debug!(
            path_id = rx.spec.path_id,
            relay = %rx.spec.relay_id,
            "sent authenticated CloseChannel for retired Rx path"
        );
    }

    async fn close_single_rx_channel(&mut self, opened: &OpenedRxPath) {
        (self.on_close_tokens)(&[opened.spec.token]);
        if let Ok(encoded) = (RelayMessage::CloseChannel {
            token: opened.spec.token,
            close_secret: opened.close_secret,
        })
        .encode()
        {
            let _ = self
                .gateway_pool
                .send_anonymous_via(opened.gateway_idx, &opened.relay_addr, encoded, 0)
                .await;
        }
        self.stats.old_channels_closed += 1;
    }

    async fn enqueue_or_send_control(&mut self, cf: ControlFrame) {
        if self.is_constant_rate().is_some() {
            if self.urgent_control_queue.len() < 32 {
                self.urgent_control_queue.push_back(cf);
            }
        } else {
            let now = Instant::now();
            if let Some(tx_idx) = self.select_healthy_tx_any(now) {
                let _ = self
                    .send_session_frame_on(tx_idx, &SessionFrame::Control(cf))
                    .await;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Credit, ACK, Reassembly & Maintenance
    // -------------------------------------------------------------------------

    fn apply_remote_credit(
        &mut self,
        credit: &SurbCreditHeader,
        peer_ack: Option<(u64, wire::SackBitmap)>,
        now: Instant,
    ) {
        if credit.requested_replenish > 0 {
            self.peer_requested_replenish = true;
        }
        if credit.path_id == 0 {
            return;
        }
        let untracked_horizon = self
            .rtt
            .srtt()
            .map_or(self.config.initial_rto / 2, |srtt| srtt + srtt / 4)
            .clamp(Duration::from_secs(1), Duration::from_secs(10));
        let window_unseen = self
            .send_window
            .unseen_by_peer_on_path(credit.path_id, peer_ack);

        if let Some(tx) = self
            .tx_paths
            .iter_mut()
            .find(|p| p.spec.path_id == credit.path_id)
        {
            tx.recent_untracked_sends
                .retain(|&sent_at| now.saturating_duration_since(sent_at) < untracked_horizon);
            if credit.credit_seq > tx.last_credit_seq {
                let total_unseen = window_unseen.saturating_add(tx.recent_untracked_sends.len());
                tx.remote_surb_credit = reconcile_surb_credit(credit.remaining_surbs, total_unseen);
                tx.last_credit_seq = credit.credit_seq;
            }
        }
    }

    fn apply_ack(&mut self, ack_base: u64, sack_bitmap: wire::SackBitmap, now: Instant) {
        let outcome = self
            .send_window
            .process_ack(ack_base, sack_bitmap, now, &mut self.rtt);
        if !outcome.acked_path_ids.is_empty() {
            // Only clear consecutive RTO failures on the specific Tx path(s) whose frames
            // actually got delivered; never clear a dead relay's counter just because a
            // healthy sibling Tx relay delivered retransmissions!
            for tx in &mut self.tx_paths {
                if !tx.suspected_dead && outcome.acked_path_ids.contains(&tx.spec.path_id) {
                    tx.consecutive_rto_failures = 0;
                }
            }
        }
        if outcome.newly_cumulatively_acked > 0 || self.send_window.is_fully_acked() {
            if let Ok(mut io) = self.io.lock() {
                let empty_write = io.write_buf.is_empty();
                let fin_not_yet_queued = io.write_fin_requested && !io.write_fin_queued;
                if empty_write && !fin_not_yet_queued && self.send_window.is_fully_acked() {
                    io.all_sent_acked = true;
                    if let Some(w) = io.flush_waker.take() {
                        w.wake();
                    }
                }
            }
        }
    }

    fn drain_recv_into_io(&mut self) {
        let Ok(mut io) = self.io.lock() else {
            return;
        };
        let avail = io.available_read_capacity();
        let (chunks, reached_fin) = self.recv_buffer.drain_contiguous(avail);
        let mut woke = false;
        for chunk in chunks {
            io.read_buf.extend(chunk.as_ref());
            woke = true;
        }
        if reached_fin {
            io.read_eof = true;
            woke = true;
        }
        if woke {
            if let Some(w) = io.read_waker.take() {
                w.wake();
            }
        }
    }

    async fn on_maintenance_tick(&mut self) {
        let now = Instant::now();

        // 1. Responder handshake m2 retransmit until peer confirms transport state.
        if let Some(ref m2) = self.responder_m2_resend.clone() {
            if now.saturating_duration_since(self.last_m2_sent_at)
                >= self.config.control_retry_interval
            {
                self.last_m2_sent_at = now;
                if let Some(idx) = self.select_healthy_tx_any(now) {
                    let tx = &self.tx_paths[idx];
                    if let Ok(bytes) = (RelayMessage::ForwardCell {
                        token: tx.spec.token,
                        frame: m2.clone(),
                    })
                    .encode()
                    {
                        let _ = self
                            .gateway_pool
                            .send_anonymous(&tx.relay_addr, bytes, 0)
                            .await;
                    }
                }
            }
        }

        // 2. Drain buffered receive chunks if upper reader freed space.
        self.drain_recv_into_io();

        // 3. Proactive SURB replenishment + dead-Rx detection.
        self.maybe_replenish_rx_paths(now).await;

        // 4. Hop-Scotch Make-Before-Break state machine & scheduled/reactive rotation.
        self.drive_hop_scotch_maintenance(now).await;

        // 5. A session that cannot reach its peer must not stay silent forever.
        self.drive_keepalive(now).await;
        self.check_peer_silence(now);
        if self.failure.is_some() {
            return;
        }

        // 6. Outbound emission per active traffic profile.
        if let Some(interval) = self.is_constant_rate() {
            if now.saturating_duration_since(self.last_constant_rate_emit) >= interval {
                self.last_constant_rate_emit = now;
                self.emit_one_constant_rate_frame(now).await;
            }
        } else {
            self.flush_dirty_credit_updates().await;
            if let Some(deadline) = self.ack_deadline {
                if now >= deadline {
                    self.send_standalone_ack(None).await;
                }
            }
            self.drive_elastic_outbound().await;
        }
    }

    /// Emit exactly ONE fixed-size encrypted frame per pacing tick under `TrafficProfile::ConstantRate`,
    /// prioritizing real control/data traffic and seamlessly injecting encrypted `DummyPadding` when idle
    /// while respecting `dummy_credit_reserve` so dummy traffic never causes SURB starvation.
    async fn emit_one_constant_rate_frame(&mut self, now: Instant) {
        // Priority 1: Urgent Hop-Scotch / profile control frame.
        if let Some(cf) = self.urgent_control_queue.pop_front() {
            if let Some(tx_idx) = self.select_healthy_tx_any(now) {
                let _ = self
                    .send_session_frame_on(tx_idx, &SessionFrame::Control(cf))
                    .await;
                return;
            }
        }

        // Priority 2: Due retransmission rotated onto an alternate healthy Tx relay.
        if let Some((seq, prev_pid)) = self.send_window.expired_frames(now, 1).into_iter().next() {
            self.note_tx_rto(prev_pid, now);
            if let Some(tx_idx) = self.select_tx_path(Some(prev_pid), now) {
                let new_pid = self.tx_paths[tx_idx].spec.path_id;
                let piggyback = self.build_piggyback(None);
                if let Some(df) = self
                    .send_window
                    .prepare_retransmit(seq, new_pid, now, &self.rtt, piggyback)
                {
                    if self
                        .send_session_frame_on(tx_idx, &SessionFrame::Data(df))
                        .await
                    {
                        self.stats.frames_retransmitted += 1;
                        self.frames_since_ack = 0;
                        self.ack_deadline = None;
                        return;
                    }
                }
            }
        }

        // Priority 3: Queued datagram.
        if let Some(tx_idx) = self.select_tx_path(None, now) {
            if let Ok(payload) = self.dgram_out_rx.try_recv() {
                let piggyback = self.build_piggyback(None);
                let seq = self.dgram_seq;
                self.dgram_seq = self.dgram_seq.wrapping_add(1);
                let df = DataFrame {
                    stream_id: PRIMARY_STREAM_ID,
                    seq,
                    ack_base: piggyback.ack_base,
                    sack_bitmap: piggyback.sack_bitmap,
                    surb_credit: piggyback.surb_credit,
                    flags: DataFlags::DATAGRAM,
                    payload: payload.to_vec(),
                };
                if self
                    .send_session_frame_on(tx_idx, &SessionFrame::Data(df))
                    .await
                {
                    self.stats.datagrams_sent += 1;
                    return;
                }
            }

            // Priority 4: New stream chunk from write_buf.
            if self.send_window.can_send_new() {
                if let Some((chunk, mut flags, is_tail)) = self.pop_next_stream_chunk() {
                    let tuning = self.config.recovery_profile.tuning();
                    if tuning.burst_tail_ack_now && is_tail {
                        flags = flags.union(DataFlags::ACK_NOW);
                    }
                    if self.is_frame_hedge_marked(is_tail, flags) {
                        flags = flags.union(DataFlags::HEDGED);
                    }
                    let pid = self.tx_paths[tx_idx].spec.path_id;
                    let piggyback = self.build_piggyback(None);
                    let chunk_len = chunk.len() as u64;
                    let df = self.send_window.push_new_with_meta(
                        chunk,
                        flags,
                        pid,
                        now,
                        self.rtt.rto(),
                        piggyback,
                        is_tail,
                    );
                    if self
                        .send_session_frame_on(tx_idx, &SessionFrame::Data(df))
                        .await
                    {
                        self.stats.bytes_sent += chunk_len;
                        self.frames_since_ack = 0;
                        self.ack_deadline = None;
                        return;
                    }
                }
            }
        }

        // Priority 5: Pending ACK owed to remote sender.
        if self.frames_since_ack > 0 || self.ack_deadline.is_some_and(|d| now >= d) {
            let dirty_pid = self.dirty_credit_paths.pop_front();
            self.send_standalone_ack(dirty_pid).await;
            return;
        }

        // Priority 5.5: Conservative Tail Loss Probe inside an idle cover slot.
        if self.try_emit_one_tlp_probe(now).await {
            return;
        }

        // Priority 6: Encrypted DummyPadding cover traffic (or 0%-overhead opportunistic FEC
        // parity substitution when unacked frames are still in flight!).
        if let Some(tx_idx) = self.select_tx_for_dummy() {
            if let Some(raw_k) = self
                .config
                .recovery_profile
                .tuning()
                .cover_slot_fec_block_size
            {
                let k = usize::from(raw_k).clamp(2, MAX_FEC_BLOCK_LEN);
                if let Some((base_seq, members)) = self
                    .send_window
                    .unacked_block_for_cover_fec(k, self.last_cover_fec_end_seq)
                {
                    let dirty_pid = self.dirty_credit_paths.pop_front();
                    let credit = self.next_credit_header(dirty_pid);
                    let refs: Vec<(DataFlags, &[u8])> =
                        members.iter().map(|(f, b)| (*f, b.as_ref())).collect();
                    if let Ok(parity) =
                        FecParityFrame::from_frames(PRIMARY_STREAM_ID, base_seq, credit, &refs)
                    {
                        let frame = SessionFrame::Control(ControlFrame::FecParity(parity));
                        if self.send_session_frame_on(tx_idx, &frame).await {
                            self.last_cover_fec_end_seq = base_seq + members.len() as u64;
                            self.stats.fec_parity_sent += 1;
                            self.stats.fec_parity_from_cover_slots += 1;
                            return;
                        }
                    }
                }
            }

            let dirty_pid = self.dirty_credit_paths.pop_front();
            let credit = self.next_credit_header(dirty_pid);
            let dummy = SessionFrame::Control(ControlFrame::DummyPadding {
                surb_credit: Some(credit),
            });
            if self.send_session_frame_on(tx_idx, &dummy).await {
                self.stats.dummy_frames_sent += 1;
            }
            return;
        }

        // Fallback if cover traffic is paused on low remote credit while local SURB credit updated.
        if let Some(pid) = self.dirty_credit_paths.pop_front() {
            self.send_standalone_ack(Some(pid)).await;
        }
    }

    /// Burst-friendly outbound emission for `TrafficProfile::ElasticBulk` (zero idle dummy frames).
    async fn drive_elastic_outbound(&mut self) {
        let now = Instant::now();

        // 0. Urgent Hop-Scotch / profile control frames.
        while let Some(cf) = self.urgent_control_queue.pop_front() {
            if let Some(tx_idx) = self.select_healthy_tx_any(now) {
                let _ = self
                    .send_session_frame_on(tx_idx, &SessionFrame::Control(cf))
                    .await;
            } else {
                break;
            }
        }

        // 1. Retransmit expired un-SACKed frames, explicitly rotating off their previous Tx relay.
        let due = self.send_window.expired_frames(now, 16);
        for (seq, prev_path_id) in due {
            self.note_tx_rto(prev_path_id, now);
            let Some(tx_idx) = self.select_tx_path(Some(prev_path_id), now) else {
                break;
            };
            let new_path_id = self.tx_paths[tx_idx].spec.path_id;
            let piggyback = self.build_piggyback(None);
            if let Some(df) =
                self.send_window
                    .prepare_retransmit(seq, new_path_id, now, &self.rtt, piggyback)
            {
                if self
                    .send_session_frame_on(tx_idx, &SessionFrame::Data(df))
                    .await
                {
                    self.stats.frames_retransmitted += 1;
                    self.frames_since_ack = 0;
                    self.ack_deadline = None;
                }
            }
        }

        let tuning = self.config.recovery_profile.tuning();

        // 1.5. Conservative Tail Loss Probes (fires before full RTO without cwnd halving).
        if tuning.enable_tail_loss_probe {
            let _ = self.try_emit_one_tlp_probe(now).await;
        }

        // 2. Drain queued unordered datagrams.
        for _ in 0..8 {
            let Some(tx_idx) = self.select_tx_path(None, now) else {
                break;
            };
            let Ok(payload) = self.dgram_out_rx.try_recv() else {
                break;
            };
            let piggyback = self.build_piggyback(None);
            let seq = self.dgram_seq;
            self.dgram_seq = self.dgram_seq.wrapping_add(1);
            let df = DataFrame {
                stream_id: PRIMARY_STREAM_ID,
                seq,
                ack_base: piggyback.ack_base,
                sack_bitmap: piggyback.sack_bitmap,
                surb_credit: piggyback.surb_credit,
                flags: DataFlags::DATAGRAM,
                payload: payload.to_vec(),
            };
            if self
                .send_session_frame_on(tx_idx, &SessionFrame::Data(df))
                .await
            {
                self.stats.datagrams_sent += 1;
            }
        }

        // 3. Pull new chunks from `StreamIoState.write_buf` while window & SURB credit allow.
        while self.send_window.can_send_new() {
            let frame_now = Instant::now();
            let Some(tx_idx) = self.select_tx_path(None, frame_now) else {
                break;
            };
            let Some((chunk, mut flags, is_tail)) = self.pop_next_stream_chunk() else {
                break;
            };

            if tuning.burst_tail_ack_now && is_tail {
                flags = flags.union(DataFlags::ACK_NOW);
            }
            if self.is_frame_hedge_marked(is_tail, flags) {
                flags = flags.union(DataFlags::HEDGED);
            }

            let path_id = self.tx_paths[tx_idx].spec.path_id;
            let piggyback = self.build_piggyback(None);
            let chunk_len = chunk.len() as u64;
            let df = self.send_window.push_new_with_meta(
                chunk,
                flags,
                path_id,
                frame_now,
                self.rtt.rto(),
                piggyback,
                is_tail,
            );
            let sent_seq = df.seq;
            let sent_fin = df.flags.contains(DataFlags::FIN);

            if self
                .send_session_frame_on(tx_idx, &SessionFrame::Data(df.clone()))
                .await
            {
                self.stats.bytes_sent += chunk_len;
                self.frames_since_ack = 0;
                self.ack_deadline = None;

                // Immediate Selective Hedging (`in_flight <= max` or `FIN`) onto alternate Tx relay.
                if let Some(max_hedge_inflight) = tuning.immediate_hedge_max_in_flight {
                    if self.send_window.in_flight_len() <= max_hedge_inflight || sent_fin {
                        if let Some(alt_idx) = self
                            .select_alternate_tx_with_reserve(path_id, tuning.hedge_credit_reserve)
                        {
                            let mut hedge_df = df;
                            hedge_df.flags = hedge_df.flags.union(DataFlags::HEDGED);
                            if self
                                .send_session_frame_on(alt_idx, &SessionFrame::Data(hedge_df))
                                .await
                            {
                                self.send_window.mark_immediately_hedged(sent_seq);
                                self.stats.hedged_dups_sent += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    fn is_frame_hedge_marked(&self, is_tail: bool, flags: DataFlags) -> bool {
        let tuning = self.config.recovery_profile.tuning();
        let is_fin = flags.contains(DataFlags::FIN);
        if let Some(limit) = tuning.immediate_hedge_max_in_flight {
            if self.send_window.in_flight_len() < limit || is_fin {
                return true;
            }
        }
        tuning.enable_tail_loss_probe && (self.send_window.in_flight_len() < 2 || is_tail || is_fin)
    }

    fn select_alternate_tx_with_reserve(
        &mut self,
        avoid_path_id: u16,
        credit_reserve: u16,
    ) -> Option<usize> {
        let n = self.tx_paths.len();
        for step in 0..n {
            let idx = (self.tx_rr_cursor + step) % n;
            let p = &self.tx_paths[idx];
            if !p.suspected_dead
                && p.spec.path_id != avoid_path_id
                && p.remote_surb_credit > credit_reserve
            {
                self.tx_rr_cursor = (idx + 1) % n;
                return Some(idx);
            }
        }
        None
    }

    async fn try_emit_one_tlp_probe(&mut self, now: Instant) -> bool {
        let tuning = self.config.recovery_profile.tuning();
        if !tuning.enable_tail_loss_probe {
            return false;
        }
        let tlp_delay = match self.rtt.srtt() {
            Some(srtt) => {
                let num = u128::from(tuning.tlp_srtt_num.max(1));
                let den = u128::from(tuning.tlp_srtt_den.max(1));
                let scaled = Duration::from_micros(((srtt.as_micros() * num) / den) as u64);
                scaled.max(tuning.tlp_min_delay)
            }
            None => tuning.tlp_min_delay,
        };
        let Some((seq, prev_pid)) = self
            .send_window
            .due_tlp_candidates(now, tlp_delay)
            .into_iter()
            .next()
        else {
            return false;
        };
        let Some(alt_idx) =
            self.select_alternate_tx_with_reserve(prev_pid, tuning.hedge_credit_reserve)
        else {
            return false;
        };
        let piggyback = self.build_piggyback(None);
        let Some(probe_df) = self.send_window.prepare_tlp_probe(seq, piggyback) else {
            return false;
        };
        if self
            .send_session_frame_on(alt_idx, &SessionFrame::Data(probe_df))
            .await
        {
            self.stats.hedged_dups_sent += 1;
            self.stats.tlp_probes_sent += 1;
            self.frames_since_ack = 0;
            self.ack_deadline = None;
            return true;
        }
        false
    }

    fn pop_next_stream_chunk(&self) -> Option<(Bytes, DataFlags, bool)> {
        let Ok(mut io) = self.io.lock() else {
            return None;
        };
        if !io.write_buf.is_empty() {
            let take = io.write_buf.len().min(MAX_DATA_PAYLOAD_SIZE);
            let mut chunk = Vec::with_capacity(take);
            for _ in 0..take {
                if let Some(b) = io.write_buf.pop_front() {
                    chunk.push(b);
                }
            }
            let is_tail = io.write_buf.is_empty();
            let mut flags = DataFlags::NONE;
            if is_tail && io.write_fin_requested && !io.write_fin_queued {
                flags = flags.union(DataFlags::FIN);
                io.write_fin_queued = true;
            }
            io.all_sent_acked = false;
            if let Some(w) = io.write_waker.take() {
                w.wake();
            }
            Some((Bytes::from(chunk), flags, is_tail))
        } else if io.write_fin_requested && !io.write_fin_queued {
            io.write_fin_queued = true;
            io.all_sent_acked = false;
            Some((Bytes::new(), DataFlags::FIN, true))
        } else {
            None
        }
    }

    fn build_piggyback(&mut self, prefer_rx_path_id: Option<u16>) -> PiggybackMeta {
        let (ack_base, sack_bitmap) = self.recv_buffer.ack_state();
        let surb_credit = self.next_credit_header(prefer_rx_path_id);
        PiggybackMeta {
            ack_base,
            sack_bitmap,
            surb_credit,
        }
    }

    fn note_tx_rto(&mut self, path_id: u16, now: Instant) {
        let rto_window = self.rtt.rto();
        // Karn's Rule 2 + congestion backoff (at most once per active RTO window so a
        // burst of simultaneously expiring frames counts as a single backoff round).
        let fresh_global_round = self.last_rto_backoff_at.map_or(true, |prev| {
            now.saturating_duration_since(prev) >= rto_window
        });
        if fresh_global_round {
            self.last_rto_backoff_at = Some(now);
            self.rtt.on_rto_timeout();
            self.send_window.on_rto_backoff();
        }

        let threshold = self.config.dead_tx_rto_threshold;
        // Never demote the last remaining healthy Tx path based solely on RTOs (which may be
        // caused by a temporary return-path ACK disruption rather than this Tx relay dying).
        let healthy_count = self.tx_paths.iter().filter(|p| !p.suspected_dead).count();
        if healthy_count <= 1 {
            return;
        }
        if let Some(tx) = self.tx_paths.iter_mut().find(|p| p.spec.path_id == path_id) {
            // Count at most one RTO round per `rto_window` so a burst of frames expiring
            // together in one tick does not falsely trigger failover on a healthy relay.
            let fresh_round = tx.last_rto_noted_at.map_or(true, |prev| {
                now.saturating_duration_since(prev) >= rto_window
            });
            if !fresh_round {
                return;
            }
            tx.last_rto_noted_at = Some(now);
            tx.consecutive_rto_failures = tx.consecutive_rto_failures.saturating_add(1);
            if !tx.suspected_dead && tx.consecutive_rto_failures >= threshold {
                tx.suspected_dead = true;
                self.dead_relays
                    .insert(tx.spec.relay_id, now + self.config.dead_relay_cooldown);
                debug!(
                    path_id,
                    relay = %tx.spec.relay_id,
                    "demoted Tx path after consecutive RTO rounds; requesting peer replacement"
                );
            }
        }
    }

    /// Select a healthy Tx relay path with SURB credit above `dummy_credit_reserve` for `DummyPadding`.
    fn select_tx_for_dummy(&mut self) -> Option<usize> {
        let n = self.tx_paths.len();
        if n == 0 {
            return None;
        }
        let reserve = self.config.dummy_credit_reserve;
        for step in 0..n {
            let idx = (self.tx_rr_cursor + step) % n;
            let p = &self.tx_paths[idx];
            if !p.suspected_dead && p.remote_surb_credit > reserve {
                self.tx_rr_cursor = (idx + 1) % n;
                return Some(idx);
            }
        }
        None
    }

    /// Select any healthy Tx path for urgent control messages (even if credit estimate is temporarily 0).
    fn select_healthy_tx_any(&mut self, now: Instant) -> Option<usize> {
        if let Some(idx) = self.select_tx_path(None, now) {
            return Some(idx);
        }
        let n = self.tx_paths.len();
        for step in 0..n {
            let idx = (self.tx_rr_cursor + step) % n;
            if !self.tx_paths[idx].suspected_dead {
                self.tx_rr_cursor = (idx + 1) % n;
                return Some(idx);
            }
        }
        if n > 0 {
            let idx = self.tx_rr_cursor % n;
            self.tx_rr_cursor = (idx + 1) % n;
            Some(idx)
        } else {
            None
        }
    }

    /// Select a healthy Tx relay path using round-robin striping over paths with available
    /// remote SURB credit. When `avoid_path_id` is set (retransmission), strictly prefers
    /// an alternate healthy Tx relay.
    fn select_tx_path(&mut self, avoid_path_id: Option<u16>, now: Instant) -> Option<usize> {
        let n = self.tx_paths.len();
        if n == 0 {
            return None;
        }

        // Pass 1: healthy (non-suspected-dead) paths with credit > 0, avoiding `avoid_path_id`.
        for step in 0..n {
            let idx = (self.tx_rr_cursor + step) % n;
            let p = &self.tx_paths[idx];
            if !p.suspected_dead
                && p.remote_surb_credit > 0
                && Some(p.spec.path_id) != avoid_path_id
            {
                self.tx_rr_cursor = (idx + 1) % n;
                return Some(idx);
            }
        }

        // Pass 2: healthy `avoid_path_id` if it is the only healthy path with credit > 0.
        if let Some(avoid) = avoid_path_id {
            for idx in 0..n {
                let p = &self.tx_paths[idx];
                if !p.suspected_dead && p.spec.path_id == avoid && p.remote_surb_credit > 0 {
                    self.tx_rr_cursor = (idx + 1) % n;
                    return Some(idx);
                }
            }
        }

        // Pass 3: anti-deadlock probe on healthy paths even when credit estimate hit 0.
        let probe_interval = (self.rtt.rto() / 2).max(Duration::from_secs(1));
        let mut best_idx = None;
        for step in 0..n {
            let idx = (self.tx_rr_cursor + step) % n;
            let p = &self.tx_paths[idx];
            if !p.suspected_dead && now.saturating_duration_since(p.last_probe_at) >= probe_interval
            {
                if Some(p.spec.path_id) != avoid_path_id {
                    best_idx = Some(idx);
                    break;
                } else if best_idx.is_none() {
                    best_idx = Some(idx);
                }
            }
        }
        if let Some(idx) = best_idx {
            self.tx_paths[idx].last_probe_at = now;
            self.tx_rr_cursor = (idx + 1) % n;
            return Some(idx);
        }

        None
    }

    async fn send_session_frame_on(&mut self, tx_idx: usize, frame: &SessionFrame) -> bool {
        let fixed = match FixedWireFrame::seal_session_frame(&mut self.noise, frame) {
            Ok(f) => f,
            Err(err) => {
                debug!(error = %err, "failed sealing session frame");
                return false;
            }
        };

        // Attempt transmission on `tx_idx`; if relay is dead (`UnknownEndpoint` / `EndpointDisconnected`),
        // mark it suspected_dead immediately, notify peer to replace it, and seamlessly reroute onto a
        // surviving healthy Tx relay without losing this Noise nonce!
        let mut attempt_idx = tx_idx;
        let max_attempts = self.tx_paths.len().clamp(1, 3);

        for _ in 0..max_attempts {
            let (token, relay_id, path_id, addr) = {
                let tx = &self.tx_paths[attempt_idx];
                (
                    tx.spec.token,
                    tx.spec.relay_id,
                    tx.spec.path_id,
                    tx.relay_addr.clone(),
                )
            };

            let encoded = match (RelayMessage::ForwardCell {
                token,
                frame: fixed.clone(),
            })
            .encode()
            {
                Ok(bytes) => bytes,
                Err(_) => return false,
            };

            match self.gateway_pool.send_anonymous(&addr, encoded, 0).await {
                Ok(_) => {
                    let sent_at = Instant::now();
                    if matches!(
                        frame,
                        SessionFrame::Data(_) | SessionFrame::Control(ControlFrame::Ack { .. })
                    ) {
                        self.last_outbound_ack_at = sent_at;
                    }
                    let tracked_on_this_path = match frame {
                        SessionFrame::Data(df) if !df.flags.contains(DataFlags::DATAGRAM) => {
                            self.send_window.is_tracked_on_path(df.seq, path_id)
                        }
                        _ => false,
                    };
                    let tx = &mut self.tx_paths[attempt_idx];
                    if !tracked_on_this_path {
                        if tx.recent_untracked_sends.len() >= MAX_RECENT_UNTRACKED_SENDS {
                            tx.recent_untracked_sends.pop_front();
                        }
                        tx.recent_untracked_sends.push_back(sent_at);
                    }
                    tx.remote_surb_credit = tx.remote_surb_credit.saturating_sub(1);
                    tx.frames_sent += 1;
                    self.stats.frames_sent += 1;
                    *self.stats.per_tx_relay_sent.entry(relay_id).or_insert(0) += 1;
                    return true;
                }
                Err(MixnetError::UnknownEndpoint(_) | MixnetError::EndpointDisconnected) => {
                    let now = Instant::now();
                    let tx = &mut self.tx_paths[attempt_idx];
                    if !tx.suspected_dead {
                        tx.suspected_dead = true;
                        self.dead_relays
                            .insert(relay_id, now + self.config.dead_relay_cooldown);
                        debug!(
                            path_id,
                            relay = %relay_id,
                            "Tx relay disconnected; rerouting immediately and notifying peer"
                        );
                        self.urgent_control_queue
                            .push_back(ControlFrame::PathClosed { path_id });
                    }
                    // Pick an alternate healthy Tx relay to carry the already-sealed frame immediately!
                    let Some(alt) = self.tx_paths.iter().position(|p| !p.suspected_dead) else {
                        return false;
                    };
                    attempt_idx = alt;
                }
                Err(_) => return false,
            }
        }

        false
    }

    async fn send_standalone_ack(&mut self, prefer_rx_path_id: Option<u16>) {
        let now = Instant::now();
        let Some(tx_idx) = self.select_healthy_tx_any(now) else {
            return;
        };
        let piggyback = self.build_piggyback(prefer_rx_path_id);
        let ack = SessionFrame::Control(ControlFrame::Ack {
            stream_id: PRIMARY_STREAM_ID,
            ack_base: piggyback.ack_base,
            sack_bitmap: piggyback.sack_bitmap,
            surb_credit: piggyback.surb_credit,
        });
        if self.send_session_frame_on(tx_idx, &ack).await {
            self.stats.control_acks_sent += 1;
            self.frames_since_ack = 0;
            self.ack_deadline = None;
        }
    }

    async fn flush_dirty_credit_updates(&mut self) {
        while let Some(pid) = self.dirty_credit_paths.pop_front() {
            self.send_standalone_ack(Some(pid)).await;
        }
    }

    fn next_credit_header(&mut self, prefer_rx_path_id: Option<u16>) -> SurbCreditHeader {
        let any_tx_low = self.tx_paths.iter().any(|p| {
            !p.suspected_dead && p.remote_surb_credit <= self.config.surb_low_watermark / 2
        });
        let requested_replenish = if any_tx_low {
            self.effective_surb_batch()
        } else {
            0
        };

        let active_rx: Vec<usize> = self
            .rx_paths
            .iter()
            .enumerate()
            .filter(|(_, p)| p.lifecycle == RxPathLifecycle::Active)
            .map(|(i, _)| i)
            .collect();

        if active_rx.is_empty() {
            return SurbCreditHeader {
                path_id: 0,
                remaining_surbs: 0,
                requested_replenish,
                credit_seq: 0,
            };
        }

        let chosen_idx = if let Some(pid) = prefer_rx_path_id {
            self.rx_paths
                .iter()
                .position(|p| p.spec.path_id == pid)
                .unwrap_or(active_rx[0])
        } else {
            let pick = active_rx[self.credit_report_cursor % active_rx.len()];
            self.credit_report_cursor = self.credit_report_cursor.wrapping_add(1);
            pick
        };

        let rx = &mut self.rx_paths[chosen_idx];
        rx.last_reported_surbs = rx.estimated_surbs;
        // Advance on every emitted report. `credit_seq` used to move only on
        // replenish ACK, so reports between refills were ignored (`seq > last`)
        // and the first post-refill report overwrote the sender's in-flight deduction.
        rx.credit_seq = rx.credit_seq.wrapping_add(1);

        SurbCreditHeader {
            path_id: rx.spec.path_id,
            remaining_surbs: rx.estimated_surbs,
            requested_replenish,
            credit_seq: rx.credit_seq,
        }
    }

    async fn maybe_replenish_rx_paths(&mut self, now: Instant) {
        let replenish_retry_rto = self.rtt.rto().max(self.config.control_retry_interval);
        let stall_threshold = (self.rtt.rto() * 2).max(Duration::from_secs(6));
        let peer_nudge = std::mem::take(&mut self.peer_requested_replenish);
        let batch_default = self.effective_surb_batch();

        let mut dead_rx_to_replace: Vec<(u16, RelayId)> = Vec::new();

        for rx in &mut self.rx_paths {
            if rx.lifecycle != RxPathLifecycle::Active || rx.lost {
                continue;
            }

            let retry_expired = rx
                .in_flight_replenish
                .as_ref()
                .is_some_and(|p| now.saturating_duration_since(p.sent_at) >= replenish_retry_rto);
            if retry_expired {
                rx.in_flight_replenish = None;
                rx.consecutive_replenish_failures =
                    rx.consecutive_replenish_failures.saturating_add(1);
                if rx.consecutive_replenish_failures >= self.config.dead_rx_replenish_threshold {
                    dead_rx_to_replace.push((rx.spec.path_id, rx.spec.relay_id));
                    continue;
                }
            }
            if rx.in_flight_replenish.is_some() {
                continue;
            }

            let low_watermark = rx.estimated_surbs <= self.config.surb_low_watermark;
            let drift_sync_due = rx.frames_since_sync >= 12;
            let ttl_refresh_due =
                now.saturating_duration_since(rx.last_sync_at) >= self.config.surb_refresh_interval;
            // Run stall self-heal whenever outbound data is unacked, out-of-order frames are
            // buffered, OR frames arrived since the last ground-truth relay SURB sync (preventing
            // silent Hop-2 SURB starvation on one-way receivers), while staying 100% silent when idle!
            let stream_active = !self.send_window.is_fully_acked()
                || self.recv_buffer.buffered_len() > 0
                || rx.frames_since_sync > 0;
            let stall_heal = stream_active
                && !self.recv_buffer.is_fin_delivered()
                && now.saturating_duration_since(rx.last_inbound_at) >= stall_threshold
                && now.saturating_duration_since(rx.last_sync_at) >= stall_threshold;

            if !(low_watermark || drift_sync_due || ttl_refresh_due || peer_nudge || stall_heal) {
                continue;
            }

            let deficit = self
                .config
                .target_surbs_per_path
                .saturating_sub(rx.estimated_surbs);
            let batch = if low_watermark {
                deficit.max(batch_default)
            } else if ttl_refresh_due {
                batch_default.min(32)
            } else if deficit > 0 {
                deficit.clamp(4, batch_default)
            } else {
                1
            };
            let batch = batch.clamp(1, 60);

            let msg = RelayMessage::ReplenishSurbs {
                token: rx.spec.token,
                close_secret: rx.close_secret,
                surb_count: batch,
            };
            let Ok(encoded) = msg.encode() else {
                continue;
            };

            let gw_idx = rx.gateway_idx;
            match self
                .gateway_pool
                .send_anonymous_via(gw_idx, &rx.relay_addr, encoded, batch + 1)
                .await
            {
                Ok(_) => {
                    rx.in_flight_replenish = Some(PendingReplenish { sent_at: now });
                    self.stats.surb_replenishments_sent += 1;
                }
                Err(MixnetError::UnknownEndpoint(_) | MixnetError::EndpointDisconnected) => {
                    debug!(
                        path_id = rx.spec.path_id,
                        relay = %rx.spec.relay_id,
                        "Rx relay disconnected during ReplenishSurbs; triggering immediate failover"
                    );
                    dead_rx_to_replace.push((rx.spec.path_id, rx.spec.relay_id));
                }
                Err(_) => {
                    trace!(
                        path_id = rx.spec.path_id,
                        batch,
                        "ReplenishSurbs transient send failure; will retry"
                    );
                }
            }
        }

        for (pid, relay_id) in dead_rx_to_replace {
            self.dead_relays
                .insert(relay_id, now + self.config.dead_relay_cooldown);
            self.request_rx_replacement(pid, true, now);
        }
    }

    fn publish_state(&mut self) {
        self.stats.srtt_ms = self.rtt.srtt().map(|d| d.as_millis() as u64);
        self.stats.rto_ms = self.rtt.rto().as_millis() as u64;
        let _ = self.stats_tx.send(self.stats.clone());

        let snapshot = ActiveRelaySnapshot {
            tx_active: self
                .tx_paths
                .iter()
                .filter(|p| !p.suspected_dead)
                .map(|p| p.spec.relay_id)
                .collect(),
            rx_active: self
                .rx_paths
                .iter()
                .filter(|p| p.lifecycle == RxPathLifecycle::Active)
                .map(|p| p.spec.relay_id)
                .collect(),
            tx_all: self.tx_paths.iter().map(|p| p.spec.relay_id).collect(),
            rx_all: self.rx_paths.iter().map(|p| p.spec.relay_id).collect(),
        };
        let _ = self.relays_tx.send(snapshot);
    }

    async fn cleanup_channels(&mut self) {
        let tokens: Vec<RendezvousToken> = self.rx_paths.iter().map(|p| p.spec.token).collect();
        (self.on_close_tokens)(&tokens);

        for rx in &self.rx_paths {
            if let Ok(encoded) = (RelayMessage::CloseChannel {
                token: rx.spec.token,
                close_secret: rx.close_secret,
            })
            .encode()
            {
                let _ = self
                    .gateway_pool
                    .send_anonymous_via(rx.gateway_idx, &rx.relay_addr, encoded, 0)
                    .await;
            }
        }
        debug!(session = ?&self.session_id[..4], "session closed and blind Rx channels released");
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use tokio::time::Instant;
    use wire::{DataFlags, SackBitmap};

    use super::reconcile_surb_credit;
    use crate::arq::{PiggybackMeta, RttEstimator, SendWindow};

    #[test]
    fn credit_reconcile_keeps_in_flight_deduction_when_replenish_report_arrives() {
        // Sender started at 14, emitted 10 frames (seq 0..10) on path 1, local credit is 4.
        // Receiver had observed 4 of those sends (seq 0..4), replenished by +12, and reports
        // remaining_surbs = 22 alongside ack_base = 4.
        // The 12 newly stocked SURBs are added while the 6 still-unseen sends stay deducted: 16.
        let now = Instant::now();
        let rto = Duration::from_secs(10);
        let mut rtt = RttEstimator::new(rto, Duration::from_secs(4), Duration::from_secs(25), Duration::from_secs(1));
        let mut win = SendWindow::new(0, 32);
        for _ in 0..10 {
            let _ = win.push_new(
                Bytes::from_static(b"x"),
                DataFlags::NONE,
                1,
                now,
                rto,
                PiggybackMeta::default(),
            );
        }
        let _ = win.process_ack(4, SackBitmap::EMPTY, now + Duration::from_secs(2), &mut rtt);
        let unseen = win.unseen_by_peer_on_path(1, Some((4, SackBitmap::EMPTY)));
        assert_eq!(unseen, 6);
        assert_eq!(reconcile_surb_credit(22, unseen), 16);
    }

    #[test]
    fn credit_reconcile_clamps_down_when_receiver_reports_fewer_surbs() {
        assert_eq!(reconcile_surb_credit(6, 0), 6);
        assert_eq!(reconcile_surb_credit(8, 4), 4);
        assert_eq!(reconcile_surb_credit(3, 8), 0);
    }

    #[test]
    fn credit_reconcile_never_leaks_credit_across_multiple_refills_and_reordered_acks() {
        let mut now = Instant::now();
        let rto = Duration::from_secs(10);
        let mut rtt = RttEstimator::new(rto, Duration::from_secs(4), Duration::from_secs(25), Duration::from_secs(1));
        let mut win = SendWindow::new(0, 128);

        let mut relay_true_surbs: u16 = 64;
        let mut sender_credit: u16 = 64;

        // Simulate 10 burst + refill cycles where intermediate ACKs drop and consumption
        // happens between reports before each +40 replenishment.
        for cycle in 0..10u64 {
            let base = cycle * 16;
            for _ in 0..16 {
                let _ = win.push_new(
                    Bytes::from_static(b"chunk"),
                    DataFlags::NONE,
                    1,
                    now,
                    rto,
                    PiggybackMeta::default(),
                );
                sender_credit = sender_credit.saturating_sub(1);
            }
            now += Duration::from_secs(1);

            // 12 of the 16 frames arrive at relay/receiver (consuming 12 SURBs), 4 still in flight;
            // intermediate pre-refill ACKs were dropped, then relay adds +40 SURBs!
            relay_true_surbs = (relay_true_surbs - 12 + 40).min(96);
            let ack_base = base + 12;
            let _ = win.process_ack(ack_base, SackBitmap::EMPTY, now, &mut rtt);
            let unseen = win.unseen_by_peer_on_path(1, Some((ack_base, SackBitmap::EMPTY)));
            assert_eq!(unseen, 4);
            sender_credit = reconcile_surb_credit(relay_true_surbs, unseen);
            assert_eq!(sender_credit, relay_true_surbs - 4);

            // Remaining 4 frames arrive at relay/receiver:
            now += Duration::from_secs(1);
            relay_true_surbs -= 4;
            let full_ack = base + 16;
            let _ = win.process_ack(full_ack, SackBitmap::EMPTY, now, &mut rtt);
            let unseen_end = win.unseen_by_peer_on_path(1, Some((full_ack, SackBitmap::EMPTY)));
            assert_eq!(unseen_end, 0);
            sender_credit = reconcile_surb_credit(relay_true_surbs, unseen_end);
            assert_eq!(sender_credit, relay_true_surbs);
        }

        // Also verify out-of-order multi-path ACK: Ack_2 (ack_base = 162, path 2) arrives
        // BEFORE Ack_1 (ack_base = 160, sack = {161}, path 1, remaining = 58).
        for _ in 0..4 {
            let _ = win.push_new(
                Bytes::from_static(b"m"),
                DataFlags::NONE,
                1,
                now,
                rto,
                PiggybackMeta::default(),
            );
        }
        // seq 160, 161, 162, 163 all sent on path 1. Ack_2 cumulatively ACKs up to 162 first:
        let _ = win.process_ack(162, SackBitmap::EMPTY, now + Duration::from_secs(1), &mut rtt);
        // Late Ack_1 had ack_base = 160 and SACKed 161 (so 160, 162, 163 were unseen when Ack_1 was sampled!):
        let mut sack = SackBitmap::EMPTY;
        assert!(sack.set(1)); // 160 + 1 = 161 was SACKed
        let unseen_at_ack1 = win.unseen_by_peer_on_path(1, Some((160, sack)));
        assert_eq!(unseen_at_ack1, 3); // seq 160 (in recent_acked) + seq 162, 163 (in in_flight)!
        assert_eq!(reconcile_surb_credit(58, unseen_at_ack1), 55);
    }
}
