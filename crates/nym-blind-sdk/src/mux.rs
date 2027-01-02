//! Bounded, credit-flow-controlled stream multiplexer over a single [`crate::BlindStream`].
//!
//! Multiplexes up to [`MuxConfig::max_concurrent_streams`] full-duplex logical [`MuxStream`]s
//! (`tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin`) over one already-established
//! mutually anonymous `Noise_IK` + split-path transport session without paying a fresh mixnet
//! handshake per logical connection.
//!
//! # Security & Anti-DoS Guarantees
//! - `#![forbid(unsafe_code)]` and zero `.unwrap()` / `.expect()` on runtime paths.
//! - Frame payload lengths are validated against [`MuxConfig::max_frame_payload`] (capped at
//!   [`MAX_MUX_PAYLOAD`] = `16 KiB`) **before** allocating buffers.
//! - Concurrent active streams are capped at [`MuxConfig::max_concurrent_streams`] (default `64`);
//!   excess `OPEN` frames receive an immediate `RST` without disturbing existing streams.
//! - Explicit per-stream credit flow control ([`INITIAL_STREAM_WINDOW`] = `64 KiB` initial window,
//!   [`WINDOW_UPDATE_THRESHOLD`] = `16 KiB` `WINDOW_UPDATE` threshold) prevents a slow consumer
//!   on one stream from starving sibling streams or exhausting memory. The reader never waits
//!   for an application: a peer that sends more than its credit loses that stream (`RST`).
//! - Full TCP-style independent half-close (`FIN` <-> `AsyncWriteExt::shutdown`) and graceful
//!   session teardown (`GOAWAY`).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify};
use tracing::{debug, trace, warn};

/// Fixed binary header size: `[kind: u8][stream_id: u32 BE][len_or_credit: u32 BE]`.
const MUX_HEADER_LEN: usize = 9;

/// Hard upper bound on payload bytes carried in a single `DATA` frame (`16 KiB`).
pub const MAX_MUX_PAYLOAD: usize = 16 * 1024;

/// Initial per-stream receive credit window advertised on `OPEN` (`64 KiB`).
pub const INITIAL_STREAM_WINDOW: u32 = 64 * 1024;

/// Consumed-byte threshold triggering an automatic `WINDOW_UPDATE` credit frame (`16 KiB`).
pub const WINDOW_UPDATE_THRESHOLD: u32 = 16 * 1024;

/// Maximum buffered frames queued for the shared underlying transport writer.
const OUTBOUND_QUEUE_CAP: usize = 64;

/// Bounded accept queue for incoming logical streams.
const ACCEPT_QUEUE_CAP: usize = 32;

/// How long [`MuxSession::go_away`] waits for a peer that may never answer.
const GO_AWAY_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum concurrent logical streams multiplexed over one `BlindStream`.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 64;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Open = 1,
    Data = 2,
    WindowUpdate = 3,
    Fin = 4,
    Rst = 5,
    GoAway = 6,
}

impl FrameKind {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Open),
            2 => Some(Self::Data),
            3 => Some(Self::WindowUpdate),
            4 => Some(Self::Fin),
            5 => Some(Self::Rst),
            6 => Some(Self::GoAway),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct MuxFrame {
    kind: FrameKind,
    stream_id: u32,
    val: u32,
    payload: Bytes,
}

impl MuxFrame {
    fn control(kind: FrameKind, stream_id: u32, val: u32) -> Self {
        Self {
            kind,
            stream_id,
            val,
            payload: Bytes::new(),
        }
    }

    fn data(stream_id: u32, payload: Bytes) -> Self {
        Self {
            kind: FrameKind::Data,
            stream_id,
            val: payload.len() as u32,
            payload,
        }
    }
}

/// Role of a [`MuxSession`] endpoint (determines odd vs. even stream ID allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MuxRole {
    /// Initiator / dialer role (opens odd stream IDs `1, 3, 5, ...`).
    Client,
    /// Responder / listener role (opens even stream IDs `2, 4, 6, ...` and accepts odd streams).
    Server,
}

/// Multiplexer configuration and anti-DoS bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxConfig {
    /// Maximum simultaneous open logical streams permitted on this session (minimum `1`).
    pub max_concurrent_streams: usize,
    /// Maximum payload bytes per `DATA` frame (`256..=MAX_MUX_PAYLOAD`).
    pub max_frame_payload: usize,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            max_frame_payload: MAX_MUX_PAYLOAD,
        }
    }
}

impl MuxConfig {
    fn effective_max_streams(self) -> usize {
        self.max_concurrent_streams.max(1)
    }

    fn effective_max_payload(self) -> usize {
        self.max_frame_payload.clamp(256, MAX_MUX_PAYLOAD)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundEnd {
    Fin,
    Rst,
    /// The stream or the whole session went away without a word from the peer.
    Cut,
}

#[derive(Debug, PartialEq, Eq)]
enum InboundEvent {
    Data(Bytes),
    End(InboundEnd),
}

/// Why a stream cannot take more data. Both end in an `RST`.
#[derive(Debug, PartialEq, Eq)]
enum InboundRefused {
    ReaderGone,
    OverCredit,
}

/// What the peer sent on one stream and the application has not read yet.
///
/// It is one run of bytes and not a list of frames, so its size is bounded by the credit of the
/// peer, also when that sends frames of a single byte.
struct Inbound(StdMutex<InboundState>);

struct InboundState {
    unread: BytesMut,
    /// How many bytes the peer may still send.
    credit: u32,
    end: Option<InboundEnd>,
    reader_gone: bool,
    reader: Option<Waker>,
}

impl Inbound {
    fn pair() -> (InboundWriter, InboundReader) {
        let inbound = Arc::new(Self(StdMutex::new(InboundState {
            unread: BytesMut::new(),
            credit: INITIAL_STREAM_WINDOW,
            end: None,
            reader_gone: false,
            reader: None,
        })));
        (InboundWriter(Arc::clone(&inbound)), InboundReader(inbound))
    }

    fn state(&self) -> MutexGuard<'_, InboundState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn finish(&self, end: InboundEnd) {
        let mut state = self.state();
        state.end.get_or_insert(end);
        if let Some(reader) = state.reader.take() {
            reader.wake();
        }
    }
}

/// The side of the session reader. It never waits.
struct InboundWriter(Arc<Inbound>);

impl InboundWriter {
    fn push(&self, data: &[u8]) -> Result<(), InboundRefused> {
        let mut state = self.0.state();
        if state.reader_gone {
            return Err(InboundRefused::ReaderGone);
        }
        if data.is_empty() || state.end.is_some() {
            return Ok(());
        }
        let left = u32::try_from(data.len())
            .ok()
            .and_then(|len| state.credit.checked_sub(len));
        state.credit = left.ok_or(InboundRefused::OverCredit)?;
        state.unread.extend_from_slice(data);
        if let Some(reader) = state.reader.take() {
            reader.wake();
        }
        Ok(())
    }

    fn finish(&self, end: InboundEnd) {
        self.0.finish(end);
    }
}

impl Drop for InboundWriter {
    fn drop(&mut self) {
        self.0.finish(InboundEnd::Cut);
    }
}

/// The side of the application.
struct InboundReader(Arc<Inbound>);

impl InboundReader {
    /// Up to `max` unread bytes, and after the last of them how the stream ended.
    fn poll_next(&self, cx: &mut Context<'_>, max: usize) -> Poll<InboundEvent> {
        let mut state = self.0.state();
        if !state.unread.is_empty() {
            let take = state.unread.len().min(max);
            return Poll::Ready(InboundEvent::Data(state.unread.split_to(take).freeze()));
        }
        if let Some(end) = state.end {
            return Poll::Ready(InboundEvent::End(end));
        }
        state.reader = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Allow the peer to send `credit` more bytes. Call this before telling it so.
    fn allow(&self, credit: u32) {
        let mut state = self.0.state();
        state.credit = state.credit.saturating_add(credit);
    }
}

impl Drop for InboundReader {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.reader_gone = true;
        state.unread = BytesMut::new();
    }
}

struct StreamWindowState {
    available: AtomicU32,
    write_waker: StdMutex<Option<Waker>>,
}

impl StreamWindowState {
    fn new(initial: u32) -> Self {
        Self {
            available: AtomicU32::new(initial),
            write_waker: StdMutex::new(None),
        }
    }

    fn wake(&self) {
        if let Ok(mut guard) = self.write_waker.lock() {
            if let Some(waker) = guard.take() {
                waker.wake();
            }
        }
    }

    fn register_waker(&self, waker: &Waker) {
        if let Ok(mut guard) = self.write_waker.lock() {
            *guard = Some(waker.clone());
        }
    }
}

struct StreamEntry {
    inbound: InboundWriter,
    window: Arc<StreamWindowState>,
    local_closed: bool,
    remote_closed: bool,
}

struct MuxShared {
    streams: StdMutex<HashMap<u32, StreamEntry>>,
    closed: AtomicBool,
    goaway_received: AtomicBool,
    closed_tx: watch::Sender<bool>,
    closed_notify: Notify,
    /// Wider than an id on the wire, so that it never wraps around.
    next_stream_id: AtomicU64,
    max_concurrent_streams: usize,
    max_frame_payload: usize,
}

impl MuxShared {
    fn new(role: MuxRole, config: MuxConfig) -> (Self, watch::Receiver<bool>) {
        let start_id = match role {
            MuxRole::Client => 1,
            MuxRole::Server => 2,
        };
        let (closed_tx, closed_rx) = watch::channel(false);
        (
            Self {
                streams: StdMutex::new(HashMap::new()),
                closed: AtomicBool::new(false),
                goaway_received: AtomicBool::new(false),
                closed_tx,
                closed_notify: Notify::new(),
                next_stream_id: AtomicU64::new(start_id),
                max_concurrent_streams: config.effective_max_streams(),
                max_frame_payload: config.effective_max_payload(),
            },
            closed_rx,
        )
    }

    fn mark_closed(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.closed_tx.send(true);
            if let Ok(mut map) = self.streams.lock() {
                for (_, entry) in map.drain() {
                    entry.window.wake();
                }
            }
            self.closed_notify.notify_waiters();
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn is_closing_or_closed(&self) -> bool {
        self.is_closed() || self.goaway_received.load(Ordering::Acquire)
    }

    fn mark_local_closed(&self, stream_id: u32) {
        if let Ok(mut map) = self.streams.lock() {
            let remove = if let Some(entry) = map.get_mut(&stream_id) {
                entry.local_closed = true;
                entry.remote_closed
            } else {
                false
            };
            if remove {
                map.remove(&stream_id);
            }
        }
    }

    fn mark_remote_closed(&self, stream_id: u32) {
        if let Ok(mut map) = self.streams.lock() {
            let remove = if let Some(entry) = map.get_mut(&stream_id) {
                entry.remote_closed = true;
                entry.local_closed
            } else {
                false
            };
            if remove {
                map.remove(&stream_id);
            }
        }
    }

    /// Drop a stream, so that the application sees a reset after the last bytes.
    fn reset_stream(&self, stream_id: u32) {
        if let Ok(mut map) = self.streams.lock() {
            if let Some(entry) = map.remove(&stream_id) {
                entry.inbound.finish(InboundEnd::Rst);
                entry.window.wake();
            }
        }
    }

    /// The application has read everything that the peer sent on this stream.
    fn ended(&self, stream_id: u32, end: InboundEnd) -> io::Result<()> {
        match end {
            InboundEnd::Fin => {
                self.mark_remote_closed(stream_id);
                Ok(())
            }
            InboundEnd::Rst => {
                self.remove_stream(stream_id);
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "multiplexed stream reset by peer",
                ))
            }
            InboundEnd::Cut if self.is_closed() => Ok(()),
            InboundEnd::Cut => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "multiplexed stream closed unexpectedly",
            )),
        }
    }

    fn remove_stream(&self, stream_id: u32) {
        if let Ok(mut map) = self.streams.lock() {
            if let Some(entry) = map.remove(&stream_id) {
                entry.window.wake();
            }
        }
    }
}

/// Cloneable handle to a running client or server multiplexed session.
#[derive(Clone)]
pub struct MuxSession {
    role: MuxRole,
    shared: Arc<MuxShared>,
    out_tx: mpsc::Sender<MuxFrame>,
}

impl std::fmt::Debug for MuxSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxSession")
            .field("role", &self.role)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl MuxSession {
    /// Spawn a multiplexer with explicit [`MuxRole`], returning both the [`MuxSession`]
    /// handle and a [`MuxAcceptor`] for incoming peer-opened streams.
    pub fn spawn<T>(transport: T, role: MuxRole, config: MuxConfig) -> (Self, MuxAcceptor)
    where
        T: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (session, accept_rx) = spawn_mux_core(transport, role, config);
        (session, MuxAcceptor { accept_rx })
    }

    /// Spawn a client-side multiplexer over an already-connected transport stream `T`.
    pub fn spawn_client<T>(transport: T, config: MuxConfig) -> Self
    where
        T: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (session, _accept_rx) = spawn_mux_core(transport, MuxRole::Client, config);
        session
    }

    /// Spawn a server-side multiplexer over an accepted transport stream `T`.
    pub fn spawn_server<T>(transport: T, config: MuxConfig) -> (Self, MuxAcceptor)
    where
        T: AsyncRead + AsyncWrite + Send + 'static,
    {
        Self::spawn(transport, MuxRole::Server, config)
    }

    /// Endpoint [`MuxRole`] (`Client` or `Server`).
    pub fn role(&self) -> MuxRole {
        self.role
    }

    /// Current number of active logical streams tracked on this session.
    pub fn active_streams(&self) -> usize {
        self.shared.streams.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// Open a new outbound full-duplex logical [`MuxStream`] over the shared transport.
    pub async fn open_stream(&self) -> io::Result<MuxStream> {
        if self.shared.is_closing_or_closed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "multiplexer session is closed or shutting down",
            ));
        }

        // An id is never used twice. A session that ran out of them has to be replaced.
        let next_id = self.shared.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let stream_id = u32::try_from(next_id).map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "multiplexer session has no stream ids left",
            )
        })?;
        let (in_tx, in_rx) = Inbound::pair();
        let window = Arc::new(StreamWindowState::new(INITIAL_STREAM_WINDOW));

        {
            let mut map = self
                .shared
                .streams
                .lock()
                .map_err(|_| io::Error::other("mux stream table poisoned"))?;
            if map.len() >= self.shared.max_concurrent_streams {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "max concurrent multiplexed streams reached",
                ));
            }
            map.insert(
                stream_id,
                StreamEntry {
                    inbound: in_tx,
                    window: Arc::clone(&window),
                    local_closed: false,
                    remote_closed: false,
                },
            );
        }

        if self
            .out_tx
            .send(MuxFrame::control(
                FrameKind::Open,
                stream_id,
                INITIAL_STREAM_WINDOW,
            ))
            .await
            .is_err()
        {
            self.shared.remove_stream(stream_id);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "multiplexer writer closed",
            ));
        }

        Ok(MuxStream::new(
            stream_id,
            self.shared.max_frame_payload,
            Arc::clone(&self.shared),
            self.out_tx.clone(),
            in_rx,
            window,
        ))
    }

    /// Returns `true` if the underlying multiplexed session has closed.
    pub fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    /// Resolves once the underlying multiplexed session terminates.
    pub async fn closed(&self) {
        if self.is_closed() {
            return;
        }
        let notified = self.shared.closed_notify.notified();
        if !self.is_closed() {
            notified.await;
        }
    }

    /// Send a graceful `GOAWAY` frame and close the multiplexer session.
    ///
    /// Waits at most 10 seconds for the peer to confirm, then closes the session anyway.
    pub async fn go_away(&self) {
        self.go_away_within(GO_AWAY_TIMEOUT).await;
    }

    async fn go_away_within(&self, limit: Duration) {
        self.shared.goaway_received.store(true, Ordering::Release);
        // The writer task marks `shared` closed once the transport confirms `GoAway`.
        let confirmed = tokio::time::timeout(limit, async {
            let goaway = MuxFrame::control(FrameKind::GoAway, 0, 0);
            if self.out_tx.send(goaway).await.is_ok() {
                self.closed().await;
            }
        })
        .await;
        if confirmed.is_err() {
            debug!("peer did not confirm GOAWAY in time; closing anyway");
        }
        self.shared.mark_closed();
    }
}

/// Acceptor yielding inbound logical [`MuxStream`]s opened by the remote peer.
#[derive(Debug)]
pub struct MuxAcceptor {
    accept_rx: mpsc::Receiver<MuxStream>,
}

impl MuxAcceptor {
    /// Accept the next logical [`MuxStream`], or `None` once the session closes or receives `GOAWAY`.
    pub async fn accept(&mut self) -> Option<MuxStream> {
        self.accept_rx.recv().await
    }
}

type ReservePermitFuture = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<MuxFrame>, mpsc::error::SendError<()>>> + Send,
    >,
>;

/// Full-duplex logical stream multiplexed over a shared transport (`AsyncRead + AsyncWrite + Send + Unpin`).
pub struct MuxStream {
    stream_id: u32,
    max_frame_payload: usize,
    shared: Arc<MuxShared>,
    out_tx: mpsc::Sender<MuxFrame>,
    in_rx: Option<InboundReader>,
    window: Arc<StreamWindowState>,
    unreported_consumed: u32,
    read_eof: bool,
    write_closed: bool,
    handed_off: bool,
    reserve_fut: Option<ReservePermitFuture>,
}

impl std::fmt::Debug for MuxStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxStream")
            .field("stream_id", &self.stream_id)
            .field("read_eof", &self.read_eof)
            .field("write_closed", &self.write_closed)
            .finish()
    }
}

impl MuxStream {
    fn new(
        stream_id: u32,
        max_frame_payload: usize,
        shared: Arc<MuxShared>,
        out_tx: mpsc::Sender<MuxFrame>,
        in_rx: InboundReader,
        window: Arc<StreamWindowState>,
    ) -> Self {
        Self {
            stream_id,
            max_frame_payload,
            shared,
            out_tx,
            in_rx: Some(in_rx),
            window,
            unreported_consumed: 0,
            read_eof: false,
            write_closed: false,
            handed_off: false,
            reserve_fut: None,
        }
    }

    /// Numeric logical stream identifier within the parent [`MuxSession`].
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Current available outbound send window credit in bytes.
    pub fn available_send_window(&self) -> u32 {
        self.window.available.load(Ordering::Acquire)
    }

    /// Abort this logical stream immediately by sending an `RST` frame.
    pub async fn reset(&mut self) {
        if self.write_closed {
            return;
        }
        self.write_closed = true;
        self.read_eof = true;
        self.reserve_fut = None;
        let _ = self
            .out_tx
            .send(MuxFrame::control(FrameKind::Rst, self.stream_id, 0))
            .await;
        self.shared.remove_stream(self.stream_id);
    }

    /// Split into independent owned [`MuxReadHalf`] and [`MuxWriteHalf`] handles for
    /// lock-free concurrent bidirectional reading, writing, and independent half-close.
    pub fn split(mut self) -> (MuxReadHalf, MuxWriteHalf) {
        self.handed_off = true;
        let in_rx = self.in_rx.take();
        let unreported_consumed = self.unreported_consumed;
        let read_eof = self.read_eof;
        let write_closed = self.write_closed;

        let read = MuxReadHalf {
            stream_id: self.stream_id,
            shared: Arc::clone(&self.shared),
            out_tx: self.out_tx.clone(),
            in_rx,
            unreported_consumed,
            eof: read_eof,
        };
        let write = MuxWriteHalf {
            stream_id: self.stream_id,
            max_frame_payload: self.max_frame_payload,
            shared: Arc::clone(&self.shared),
            out_tx: self.out_tx.clone(),
            window: Arc::clone(&self.window),
            finished: write_closed,
        };
        (read, write)
    }

    fn dispatch_window_update(&mut self, credit: u32) {
        if credit == 0 {
            return;
        }
        if let Some(inbound) = &self.in_rx {
            inbound.allow(credit);
        }
        let frame = MuxFrame::control(FrameKind::WindowUpdate, self.stream_id, credit);
        match self.out_tx.try_send(frame) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(deferred)) => {
                let tx = self.out_tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(deferred).await;
                });
            }
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        if self.handed_off {
            return;
        }
        if !self.read_eof {
            self.shared.mark_remote_closed(self.stream_id);
        }
        if !self.write_closed {
            let fin = MuxFrame::control(FrameKind::Fin, self.stream_id, 0);
            if let Err(mpsc::error::TrySendError::Full(deferred)) = self.out_tx.try_send(fin) {
                if !self.shared.is_closed() {
                    let tx = self.out_tx.clone();
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn(async move {
                            let _ = tx.send(deferred).await;
                        });
                    }
                }
            }
            self.shared.mark_local_closed(self.stream_id);
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.read_eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let Some(inbound) = &this.in_rx else {
            this.read_eof = true;
            return Poll::Ready(Ok(()));
        };
        let data = match inbound.poll_next(cx, buf.remaining()) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(InboundEvent::Data(data)) => data,
            Poll::Ready(InboundEvent::End(end)) => {
                this.read_eof = true;
                return Poll::Ready(this.shared.ended(this.stream_id, end));
            }
        };
        buf.put_slice(&data);

        this.unreported_consumed = this.unreported_consumed.saturating_add(data.len() as u32);
        if this.unreported_consumed >= WINDOW_UPDATE_THRESHOLD {
            let credit = std::mem::take(&mut this.unreported_consumed);
            this.dispatch_window_update(credit);
        }

        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux stream write side already shut down",
            )));
        }
        if this.shared.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "multiplexer session is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Wait for per-stream flow-control send window credit before reserving outbound queue space.
        if this.window.available.load(Ordering::Acquire) == 0 {
            this.window.register_waker(cx.waker());
            if this.shared.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "multiplexer session closed while waiting for stream window credit",
                )));
            }
            if this.window.available.load(Ordering::Acquire) == 0 {
                return Poll::Pending;
            }
        }

        if this.reserve_fut.is_none() {
            this.reserve_fut = Some(Box::pin(this.out_tx.clone().reserve_owned()));
        }
        let permit_res = match this.reserve_fut.as_mut() {
            Some(fut) => match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(res) => res,
            },
            None => return Poll::Pending,
        };
        this.reserve_fut = None;

        let Ok(permit) = permit_res else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "multiplexer writer closed",
            )));
        };

        let max_chunk = buf.len().min(this.max_frame_payload) as u32;
        let granted = loop {
            let avail = this.window.available.load(Ordering::Acquire);
            if avail == 0 {
                this.window.register_waker(cx.waker());
                if this.window.available.load(Ordering::Acquire) == 0 {
                    return Poll::Pending;
                }
                continue;
            }
            let take = avail.min(max_chunk);
            if this
                .window
                .available
                .compare_exchange(avail, avail - take, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break take as usize;
            }
        };

        permit.send(MuxFrame::data(
            this.stream_id,
            Bytes::copy_from_slice(&buf[..granted]),
        ));
        Poll::Ready(Ok(granted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }

        if this.reserve_fut.is_none() {
            this.reserve_fut = Some(Box::pin(this.out_tx.clone().reserve_owned()));
        }
        let permit_res = match this.reserve_fut.as_mut() {
            Some(fut) => match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(res) => res,
            },
            None => return Poll::Pending,
        };
        this.reserve_fut = None;

        this.write_closed = true;
        if let Ok(permit) = permit_res {
            permit.send(MuxFrame::control(FrameKind::Fin, this.stream_id, 0));
        }
        this.shared.mark_local_closed(this.stream_id);
        Poll::Ready(Ok(()))
    }
}

/// Owned read half of a [`MuxStream`], emitting `WINDOW_UPDATE` credits as data is consumed.
pub struct MuxReadHalf {
    stream_id: u32,
    shared: Arc<MuxShared>,
    out_tx: mpsc::Sender<MuxFrame>,
    in_rx: Option<InboundReader>,
    unreported_consumed: u32,
    eof: bool,
}

impl std::fmt::Debug for MuxReadHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxReadHalf")
            .field("stream_id", &self.stream_id)
            .field("eof", &self.eof)
            .finish()
    }
}

impl MuxReadHalf {
    /// Receive the next bytes, at most [`MAX_MUX_PAYLOAD`] at once (`Ok(None)` on clean remote
    /// `FIN`, `Err` on `RST`). Chunks do not keep the sizes in which the peer wrote them.
    pub async fn recv(&mut self) -> io::Result<Option<Bytes>> {
        if self.eof {
            return Ok(None);
        }
        let Some(inbound) = &self.in_rx else {
            self.eof = true;
            return Ok(None);
        };
        match std::future::poll_fn(|cx| inbound.poll_next(cx, MAX_MUX_PAYLOAD)).await {
            InboundEvent::Data(data) => {
                self.account_consumed(data.len() as u32).await;
                Ok(Some(data))
            }
            InboundEvent::End(end) => {
                self.eof = true;
                self.shared.ended(self.stream_id, end).map(|()| None)
            }
        }
    }

    async fn account_consumed(&mut self, len: u32) {
        self.unreported_consumed = self.unreported_consumed.saturating_add(len);
        if self.unreported_consumed >= WINDOW_UPDATE_THRESHOLD {
            let credit = std::mem::take(&mut self.unreported_consumed);
            if let Some(inbound) = &self.in_rx {
                inbound.allow(credit);
            }
            let _ = self
                .out_tx
                .send(MuxFrame::control(
                    FrameKind::WindowUpdate,
                    self.stream_id,
                    credit,
                ))
                .await;
        }
    }
}

impl Drop for MuxReadHalf {
    fn drop(&mut self) {
        if !self.eof {
            self.shared.mark_remote_closed(self.stream_id);
        }
    }
}

/// Owned write half of a [`MuxStream`], enforcing per-stream send window credit and `FIN`/`RST`.
pub struct MuxWriteHalf {
    stream_id: u32,
    max_frame_payload: usize,
    shared: Arc<MuxShared>,
    out_tx: mpsc::Sender<MuxFrame>,
    window: Arc<StreamWindowState>,
    finished: bool,
}

impl std::fmt::Debug for MuxWriteHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxWriteHalf")
            .field("stream_id", &self.stream_id)
            .field("finished", &self.finished)
            .finish()
    }
}

impl MuxWriteHalf {
    /// Write all bytes of `data`, chunking to `max_frame_payload` and waiting for peer window credit.
    pub async fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
        if self.finished {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux write half already finished",
            ));
        }

        while !data.is_empty() {
            if self.shared.is_closed() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "multiplexer session closed",
                ));
            }

            let max_chunk = data.len().min(self.max_frame_payload) as u32;
            let granted = std::future::poll_fn(|cx| loop {
                let avail = self.window.available.load(Ordering::Acquire);
                if avail > 0 {
                    let take = avail.min(max_chunk);
                    if self
                        .window
                        .available
                        .compare_exchange(avail, avail - take, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return Poll::Ready(Ok::<usize, io::Error>(take as usize));
                    }
                    continue;
                }
                self.window.register_waker(cx.waker());
                if self.shared.is_closed() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "multiplexer session closed while waiting for stream window credit",
                    )));
                }
                if self.window.available.load(Ordering::Acquire) == 0 {
                    return Poll::Pending;
                }
            })
            .await?;

            let chunk = Bytes::copy_from_slice(&data[..granted]);
            self.out_tx
                .send(MuxFrame::data(self.stream_id, chunk))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "multiplexer writer closed")
                })?;
            data = &data[granted..];
        }
        Ok(())
    }

    /// Cleanly half-close the write side (`FIN`), keeping the read half open.
    pub async fn finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let _ = self
            .out_tx
            .send(MuxFrame::control(FrameKind::Fin, self.stream_id, 0))
            .await;
        self.shared.mark_local_closed(self.stream_id);
        Ok(())
    }

    /// Abort the logical stream immediately (`RST`).
    pub async fn reset(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let _ = self
            .out_tx
            .send(MuxFrame::control(FrameKind::Rst, self.stream_id, 0))
            .await;
        self.shared.remove_stream(self.stream_id);
    }
}

impl Drop for MuxWriteHalf {
    fn drop(&mut self) {
        if !self.finished {
            let fin = MuxFrame::control(FrameKind::Fin, self.stream_id, 0);
            if let Err(mpsc::error::TrySendError::Full(deferred)) = self.out_tx.try_send(fin) {
                if !self.shared.is_closed() {
                    let tx = self.out_tx.clone();
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn(async move {
                            let _ = tx.send(deferred).await;
                        });
                    }
                }
            }
            self.shared.mark_local_closed(self.stream_id);
        }
    }
}

/// Bidirectionally proxy a standard OS [`TcpStream`] over a multiplexed [`MuxStream`],
/// preserving clean TCP half-close (`FIN` <-> `shutdown`) and bounded per-stream backpressure.
pub async fn proxy_tcp_and_mux(tcp: TcpStream, mux: MuxStream) -> io::Result<(u64, u64)> {
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let (mut mux_read, mut mux_write) = mux.split();

    let tcp_to_mux = async move {
        let mut buf = vec![0u8; MAX_MUX_PAYLOAD];
        let mut total = 0u64;
        loop {
            match tcp_read.read(&mut buf).await {
                Ok(0) => {
                    let _ = mux_write.finish().await;
                    return Ok::<u64, io::Error>(total);
                }
                Ok(n) => {
                    mux_write.write_all(&buf[..n]).await?;
                    total += n as u64;
                }
                Err(err) => {
                    mux_write.reset().await;
                    return Err(err);
                }
            }
        }
    };

    let mux_to_tcp = async move {
        let mut total = 0u64;
        while let Some(chunk) = mux_read.recv().await? {
            tcp_write.write_all(&chunk).await?;
            total += chunk.len() as u64;
        }
        let _ = tcp_write.shutdown().await;
        Ok::<u64, io::Error>(total)
    };

    let (r1, r2) = tokio::join!(tcp_to_mux, mux_to_tcp);
    let sent = r1.unwrap_or(0);
    let recv = r2.unwrap_or(0);
    Ok((sent, recv))
}

fn spawn_mux_core<T>(
    transport: T,
    role: MuxRole,
    config: MuxConfig,
) -> (MuxSession, mpsc::Receiver<MuxStream>)
where
    T: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(transport);
    let (shared_inner, closed_rx) = MuxShared::new(role, config);
    let shared = Arc::new(shared_inner);
    let (out_tx, mut out_rx) = mpsc::channel::<MuxFrame>(OUTBOUND_QUEUE_CAP);
    let (accept_tx, accept_rx) = mpsc::channel::<MuxStream>(ACCEPT_QUEUE_CAP);

    let w_shared = Arc::clone(&shared);
    let mut w_closed_rx = closed_rx.clone();
    tokio::spawn(async move {
        let mut hdr = [0u8; MUX_HEADER_LEN];
        loop {
            let frame_opt = tokio::select! {
                biased;
                f = out_rx.recv() => f,
                changed = w_closed_rx.changed() => {
                    if changed.is_err() || *w_closed_rx.borrow() {
                        break;
                    }
                    continue;
                }
            };
            let Some(frame) = frame_opt else {
                break;
            };
            hdr[0] = frame.kind as u8;
            hdr[1..5].copy_from_slice(&frame.stream_id.to_be_bytes());
            hdr[5..9].copy_from_slice(&frame.val.to_be_bytes());
            if writer.write_all(&hdr).await.is_err() {
                break;
            }
            if !frame.payload.is_empty() && writer.write_all(&frame.payload).await.is_err() {
                break;
            }
            if frame.kind == FrameKind::GoAway {
                let _ = writer.shutdown().await;
                break;
            }
        }
        let _ = writer.shutdown().await;
        w_shared.mark_closed();
    });

    let r_shared = Arc::clone(&shared);
    let r_out_tx = out_tx.clone();
    let mut r_closed_rx = closed_rx;
    tokio::spawn(async move {
        let mut hdr = [0u8; MUX_HEADER_LEN];
        let max_payload = r_shared.max_frame_payload;

        loop {
            let read_res = tokio::select! {
                changed = r_closed_rx.changed() => {
                    if changed.is_err() || *r_closed_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = reader.read_exact(&mut hdr) => res,
            };
            if let Err(err) = read_res {
                if err.kind() != io::ErrorKind::UnexpectedEof {
                    trace!(error = %err, "mux reader stopped");
                }
                break;
            }
            let Some(kind) = FrameKind::from_byte(hdr[0]) else {
                warn!(
                    kind = hdr[0],
                    "mux received unknown frame kind; closing session"
                );
                break;
            };
            let stream_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
            let val = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);

            match kind {
                FrameKind::Open => {
                    let valid_peer_parity = match role {
                        MuxRole::Client => stream_id % 2 == 0,
                        MuxRole::Server => stream_id % 2 == 1,
                    };
                    if stream_id == 0
                        || !valid_peer_parity
                        || r_shared.goaway_received.load(Ordering::Acquire)
                    {
                        let _ = r_out_tx
                            .send(MuxFrame::control(FrameKind::Rst, stream_id, 0))
                            .await;
                        continue;
                    }
                    let init_win = val.clamp(4096, 4 * INITIAL_STREAM_WINDOW);
                    let (in_tx, in_rx) = Inbound::pair();
                    let window = Arc::new(StreamWindowState::new(init_win));

                    let inserted = {
                        let Ok(mut map) = r_shared.streams.lock() else {
                            break;
                        };
                        if map.len() >= r_shared.max_concurrent_streams
                            || map.contains_key(&stream_id)
                        {
                            false
                        } else {
                            map.insert(
                                stream_id,
                                StreamEntry {
                                    inbound: in_tx,
                                    window: Arc::clone(&window),
                                    local_closed: false,
                                    remote_closed: false,
                                },
                            );
                            true
                        }
                    };

                    if !inserted {
                        debug!(
                            stream_id,
                            "mux rejected OPEN (stream limit or duplicate id)"
                        );
                        let _ = r_out_tx
                            .send(MuxFrame::control(FrameKind::Rst, stream_id, 0))
                            .await;
                        continue;
                    }

                    let stream = MuxStream::new(
                        stream_id,
                        max_payload,
                        Arc::clone(&r_shared),
                        r_out_tx.clone(),
                        in_rx,
                        window,
                    );
                    if accept_tx.try_send(stream).is_err() {
                        r_shared.remove_stream(stream_id);
                        let _ = r_out_tx
                            .send(MuxFrame::control(FrameKind::Rst, stream_id, 0))
                            .await;
                    }
                }
                FrameKind::Data => {
                    let payload_len = val as usize;
                    if payload_len > max_payload {
                        warn!(
                            payload_len,
                            max = max_payload,
                            "mux rejected oversized DATA frame; closing session"
                        );
                        break;
                    }
                    let mut buf = vec![0u8; payload_len];
                    if payload_len > 0 && reader.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    let pushed = match r_shared.streams.lock() {
                        Ok(map) => map.get(&stream_id).map(|entry| entry.inbound.push(&buf)),
                        Err(_) => break,
                    };
                    // The other streams go on, whatever happens to this one.
                    if let Some(Err(refused)) = pushed {
                        if refused == InboundRefused::OverCredit {
                            warn!(stream_id, "mux peer ignores flow control; resetting stream");
                        }
                        r_shared.reset_stream(stream_id);
                        let _ = r_out_tx
                            .send(MuxFrame::control(FrameKind::Rst, stream_id, 0))
                            .await;
                    }
                }
                FrameKind::WindowUpdate => {
                    if val == 0 {
                        continue;
                    }
                    if let Ok(map) = r_shared.streams.lock() {
                        if let Some(entry) = map.get(&stream_id) {
                            loop {
                                let cur = entry.window.available.load(Ordering::Acquire);
                                let next = cur.saturating_add(val).min(4 * INITIAL_STREAM_WINDOW);
                                if entry
                                    .window
                                    .available
                                    .compare_exchange(
                                        cur,
                                        next,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    break;
                                }
                            }
                            entry.window.wake();
                        }
                    }
                }
                FrameKind::Fin => {
                    if let Ok(map) = r_shared.streams.lock() {
                        if let Some(entry) = map.get(&stream_id) {
                            entry.inbound.finish(InboundEnd::Fin);
                        }
                    }
                }
                FrameKind::Rst => r_shared.reset_stream(stream_id),
                FrameKind::GoAway => {
                    debug!("mux received GOAWAY from peer");
                    r_shared.goaway_received.store(true, Ordering::Release);
                    break;
                }
            }
        }
        r_shared.mark_closed();
    });

    (
        MuxSession {
            role,
            shared,
            out_tx,
        },
        accept_rx,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const _: fn() = || {
        fn assert_stream_traits<T: AsyncRead + AsyncWrite + Send + Unpin>() {}
        assert_stream_traits::<MuxStream>();
    };

    /// Accepts writes but never confirms them, like a tunnel whose peer is gone.
    struct SilentTransport;

    impl AsyncRead for SilentTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for SilentTransport {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn go_away_returns_when_the_peer_never_answers() {
        let session = MuxSession::spawn_client(SilentTransport, MuxConfig::default());
        let limit = Duration::from_millis(50);
        let closed = tokio::time::timeout(limit * 40, session.go_away_within(limit)).await;
        assert!(closed.is_ok(), "go_away hangs");
        assert!(session.is_closed());
    }

    #[tokio::test]
    async fn concurrent_bidirectional_streams_over_single_underlying_stream() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let client = MuxSession::spawn_client(a, MuxConfig::default());
        let (_server_sess, mut acceptor) = MuxSession::spawn_server(b, MuxConfig::default());

        let server_task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            while let Some(mut stream) = acceptor.accept().await {
                tasks.spawn(async move {
                    let mut received = Vec::new();
                    stream.read_to_end(&mut received).await.ok()?;
                    stream.write_all(&received).await.ok()?;
                    stream.shutdown().await.ok()?;
                    Some(received.len())
                });
            }
            let mut count = 0usize;
            while let Some(res) = tasks.join_next().await {
                if matches!(res, Ok(Some(_))) {
                    count += 1;
                }
            }
            count
        });

        let mut client_tasks = tokio::task::JoinSet::new();
        for idx in 0u8..8 {
            let c = client.clone();
            client_tasks.spawn(async move {
                let mut stream = c.open_stream().await.ok()?;
                let payload = vec![idx.wrapping_mul(19).wrapping_add(7); 24 * 1024];
                stream.write_all(&payload).await.ok()?;
                stream.shutdown().await.ok()?;

                let mut echoed = Vec::with_capacity(payload.len());
                stream.read_to_end(&mut echoed).await.ok()?;
                Some(echoed == payload)
            });
        }

        let mut verified = 0usize;
        while let Some(res) = client_tasks.join_next().await {
            assert_eq!(res.ok().flatten(), Some(true));
            verified += 1;
        }
        assert_eq!(verified, 8);

        client.go_away().await;
        assert_eq!(server_task.await.ok(), Some(8));
    }

    #[tokio::test]
    async fn credit_flow_control_backpressure_and_window_update_resume() {
        let (a, b) = tokio::io::duplex(256 * 1024);
        let client = MuxSession::spawn_client(a, MuxConfig::default());
        let (_server_sess, mut acceptor) = MuxSession::spawn_server(b, MuxConfig::default());

        let mut c_stream = match client.open_stream().await {
            Ok(s) => s,
            Err(e) => panic!("open_stream failed: {e}"),
        };
        let mut s_stream = match acceptor.accept().await {
            Some(s) => s,
            None => panic!("server accept returned None"),
        };

        // Write 192 KiB (3x the 64 KiB initial stream credit window) while server pauses reading.
        let payload: Vec<u8> = (0..(192 * 1024)).map(|i| (i % 251) as u8).collect();
        let send_copy = payload.clone();
        let mut writer_task = tokio::spawn(async move {
            c_stream.write_all(&send_copy).await?;
            c_stream.shutdown().await?;
            Ok::<_, io::Error>(())
        });

        // Writer must stall on the 64 KiB credit window until the server consumes bytes.
        let premature = tokio::time::timeout(Duration::from_millis(80), &mut writer_task).await;
        assert!(
            premature.is_err(),
            "writer should apply credit backpressure once 64 KiB window is exhausted"
        );

        // Now consume on the server: `WINDOW_UPDATE`s unlock the remaining 128 KiB seamlessly.
        let mut received = Vec::with_capacity(payload.len());
        let read_res = s_stream.read_to_end(&mut received).await;
        assert!(read_res.is_ok());
        assert_eq!(writer_task.await.ok().and_then(Result::ok), Some(()));
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn independent_half_close_allows_response_after_client_fin() {
        let (a, b) = tokio::io::duplex(32 * 1024);
        let client = MuxSession::spawn_client(a, MuxConfig::default());
        let (_server_sess, mut acceptor) = MuxSession::spawn_server(b, MuxConfig::default());

        let server = tokio::spawn(async move {
            let mut s = acceptor.accept().await?;
            let mut req = Vec::new();
            s.read_to_end(&mut req).await.ok()?;
            assert_eq!(req, b"GET /blind-resource HTTP/1.0\r\n\r\n");

            // Client write half is closed (EOF observed), yet server -> client remains open!
            s.write_all(b"HTTP/1.0 200 OK\r\n\r\nmutually-anonymous-body")
                .await
                .ok()?;
            s.shutdown().await.ok()?;
            Some(())
        });

        let mut c = match client.open_stream().await {
            Ok(s) => s,
            Err(e) => panic!("open_stream failed: {e}"),
        };
        assert!(c
            .write_all(b"GET /blind-resource HTTP/1.0\r\n\r\n")
            .await
            .is_ok());
        assert!(c.shutdown().await.is_ok());

        let mut resp = Vec::new();
        assert!(c.read_to_end(&mut resp).await.is_ok());
        assert_eq!(resp, b"HTTP/1.0 200 OK\r\n\r\nmutually-anonymous-body");
        assert_eq!(server.await.ok().flatten(), Some(()));
    }

    #[tokio::test]
    async fn enforces_max_concurrent_streams_against_local_and_wire_flood() {
        // Part A: local `open_stream` respects `max_concurrent_streams`.
        let cfg = MuxConfig {
            max_concurrent_streams: 2,
            max_frame_payload: 4096,
        };
        let (a, b) = tokio::io::duplex(32 * 1024);
        let client = MuxSession::spawn_client(a, cfg);
        let (_server, mut acceptor) = MuxSession::spawn_server(b, cfg);

        let mut s1 = match client.open_stream().await {
            Ok(s) => s,
            Err(e) => panic!("stream 1 failed: {e}"),
        };
        let _s2 = match client.open_stream().await {
            Ok(s) => s,
            Err(e) => panic!("stream 2 failed: {e}"),
        };
        assert!(
            client.open_stream().await.is_err(),
            "3rd stream must be rejected while 2 are open"
        );

        // Part B: malicious peer flooding raw `OPEN` frames on the wire gets `RST`s while
        // legitimate streams keep working, and an oversized `DATA` frame terminates cleanly.
        let (mut raw_peer, srv_io) = tokio::io::duplex(32 * 1024);
        let (srv_sess, mut srv_acc) = MuxSession::spawn_server(srv_io, cfg);

        let open_frame = |sid: u32| -> [u8; MUX_HEADER_LEN] {
            let mut h = [0u8; MUX_HEADER_LEN];
            h[0] = FrameKind::Open as u8;
            h[1..5].copy_from_slice(&sid.to_be_bytes());
            h[5..9].copy_from_slice(&INITIAL_STREAM_WINDOW.to_be_bytes());
            h
        };

        // Flood 6 OPEN frames onto a server capped at 2 concurrent streams.
        for sid in [1u32, 3, 5, 7, 9, 11] {
            assert!(raw_peer.write_all(&open_frame(sid)).await.is_ok());
        }
        let _accepted_1 = srv_acc.accept().await;
        let _accepted_2 = srv_acc.accept().await;
        assert!(
            tokio::time::timeout(Duration::from_millis(60), srv_acc.accept())
                .await
                .is_err(),
            "excess flooded OPEN frames must be RST-rejected, never accepted"
        );

        // Inject oversized DATA frame (`4097 > max_frame_payload = 4096`) -> server drops session.
        let mut bad_hdr = [0u8; MUX_HEADER_LEN];
        bad_hdr[0] = FrameKind::Data as u8;
        bad_hdr[1..5].copy_from_slice(&1u32.to_be_bytes());
        bad_hdr[5..9].copy_from_slice(&4097u32.to_be_bytes());
        assert!(raw_peer.write_all(&bad_hdr).await.is_ok());

        srv_sess.closed().await;
        assert!(srv_sess.is_closed());
        let _ = s1.shutdown().await;
        let _ = acceptor.accept().await;
    }

    fn raw_frame(kind: FrameKind, stream_id: u32, val: u32, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![kind as u8];
        frame.extend_from_slice(&stream_id.to_be_bytes());
        frame.extend_from_slice(&val.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn raw_open(stream_id: u32) -> Vec<u8> {
        raw_frame(FrameKind::Open, stream_id, INITIAL_STREAM_WINDOW, &[])
    }

    fn raw_data(stream_id: u32, payload: &[u8]) -> Vec<u8> {
        raw_frame(FrameKind::Data, stream_id, payload.len() as u32, payload)
    }

    #[tokio::test]
    async fn a_stream_that_nobody_reads_does_not_stop_the_others() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let client = MuxSession::spawn_client(a, MuxConfig::default());
        let (_server, mut acceptor) = MuxSession::spawn_server(b, MuxConfig::default());

        let mut slow = client.open_stream().await.unwrap_or_else(|e| panic!("{e}"));
        let mut slow_srv = acceptor.accept().await.unwrap_or_else(|| panic!("slow"));
        let mut busy = client.open_stream().await.unwrap_or_else(|e| panic!("{e}"));
        let mut busy_srv = acceptor.accept().await.unwrap_or_else(|| panic!("busy"));

        // Far more small frames than any queue of frames would hold, and nobody reads them.
        let small = 500usize;
        for i in 0..small {
            assert!(slow.write_all(&[i as u8]).await.is_ok());
        }
        // The other stream still gets through, in both directions and over several windows.
        let payload = vec![7u8; 3 * INITIAL_STREAM_WINDOW as usize];
        let echo = tokio::spawn(async move {
            let mut got = vec![0u8; 3 * INITIAL_STREAM_WINDOW as usize];
            busy_srv.read_exact(&mut got).await.ok()?;
            busy_srv.write_all(b"done").await.ok()?;
            Some(got.len())
        });
        let mut answer = [0u8; 4];
        let exchanged = tokio::time::timeout(Duration::from_secs(5), async {
            busy.write_all(&payload).await?;
            busy.read_exact(&mut answer).await
        })
        .await;
        assert!(matches!(exchanged, Ok(Ok(_))), "{exchanged:?}");
        assert_eq!(&answer, b"done");
        assert_eq!(echo.await.ok().flatten(), Some(payload.len()));

        // Nothing of the slow stream was lost.
        let mut late = vec![0u8; small];
        assert!(slow_srv.read_exact(&mut late).await.is_ok());
        assert!(late.iter().enumerate().all(|(i, byte)| *byte == i as u8));
    }

    #[tokio::test]
    async fn a_peer_that_ignores_its_credit_loses_only_that_stream() {
        let (mut peer, io) = tokio::io::duplex(1024 * 1024);
        let (session, mut acceptor) = MuxSession::spawn_server(io, MuxConfig::default());
        for id in [1, 3] {
            assert!(peer.write_all(&raw_open(id)).await.is_ok());
        }
        let mut greedy = acceptor.accept().await.unwrap_or_else(|| panic!("1"));
        let mut honest = acceptor.accept().await.unwrap_or_else(|| panic!("3"));

        // Exactly the credit is fine, empty frames cost nothing, one more byte is too much.
        let chunk = vec![1u8; MAX_MUX_PAYLOAD];
        for _ in 0..INITIAL_STREAM_WINDOW as usize / MAX_MUX_PAYLOAD {
            assert!(peer.write_all(&raw_data(1, &chunk)).await.is_ok());
        }
        assert!(peer.write_all(&raw_data(1, &[])).await.is_ok());
        assert!(peer.write_all(&raw_data(1, &[2])).await.is_ok());
        assert!(peer.write_all(&raw_data(3, b"hello")).await.is_ok());

        let mut hello = [0u8; 5];
        assert!(honest.read_exact(&mut hello).await.is_ok());
        assert_eq!(&hello, b"hello");

        let mut reset = [0u8; MUX_HEADER_LEN];
        assert!(peer.read_exact(&mut reset).await.is_ok());
        assert_eq!(reset.to_vec(), raw_frame(FrameKind::Rst, 1, 0, &[]));

        // The application gets what was allowed, and then the error.
        let mut got = Vec::new();
        let err = greedy.read_to_end(&mut got).await.err().map(|e| e.kind());
        assert_eq!(err, Some(io::ErrorKind::ConnectionReset));
        assert_eq!(got.len(), INITIAL_STREAM_WINDOW as usize);
        assert!(!session.is_closed());
    }

    #[tokio::test]
    async fn a_session_without_stream_ids_says_so() {
        let (a, _b) = tokio::io::duplex(1024);
        let (session, _acceptor) = MuxSession::spawn_server(a, MuxConfig::default());
        session
            .shared
            .next_stream_id
            .store(u64::from(u32::MAX - 1), Ordering::Relaxed);
        let last = session.open_stream().await.map(|s| s.stream_id());
        assert_eq!(last.ok(), Some(u32::MAX - 1));
        for _ in 0..2 {
            let err = session.open_stream().await.err().map(|e| e.kind());
            assert_eq!(err, Some(io::ErrorKind::BrokenPipe));
        }
    }

    #[tokio::test]
    async fn graceful_goaway_notifies_peer_and_rejects_new_streams() {
        let (a, b) = tokio::io::duplex(32 * 1024);
        let client = MuxSession::spawn_client(a, MuxConfig::default());
        let (server, mut acceptor) = MuxSession::spawn_server(b, MuxConfig::default());

        server.go_away().await;
        assert!(server.is_closed());

        let wait_client = tokio::time::timeout(Duration::from_secs(1), client.closed()).await;
        assert!(
            wait_client.is_ok(),
            "client must observe peer GOAWAY promptly"
        );
        assert!(client.is_closed());
        assert!(client.open_stream().await.is_err());
        assert!(acceptor.accept().await.is_none());
    }
}
