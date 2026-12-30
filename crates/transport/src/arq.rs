use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use wire::{DataFlags, DataFrame, FecParityFrame, SackBitmap, SurbCreditHeader, MAX_FEC_BLOCK_LEN};

/// Maximum frames tracked simultaneously inside [`SendWindow`] so every unacked
/// frame fits cleanly inside the 128-bit [`SackBitmap`].
pub const MAX_SACK_COVERED_WINDOW: usize = 128;

/// Recently drained contiguous frames retained in [`RecvReorderBuffer`] so an arriving
/// [`FecParityFrame`] can XOR out already-delivered prefix frames of a block.
const MAX_FEC_RECENT_HISTORY: usize = 32;

/// Maximum out-of-order [`FecParityFrame`] blocks cached while awaiting the remaining
/// `K - 1` member frames under mixnet packet reordering.
const MAX_PENDING_FEC_PARITIES: usize = 8;

/// Mixnet-aware RFC 6298 RTT/jitter estimator with Karn's backoff and jitter floor.
///
/// Designed for high-variance Poisson mixnets:
/// - Computes conservative RTOs without triggering TCP-style 3-dup-ACK fast retransmits.
/// - Implements **both** rules of Karn's algorithm:
///   1. Never samples RTT from retransmitted frames.
///   2. Backs off the active RTO (`backoff_shift`) on RTO timeouts so an underestimated
///      `initial_rto` cannot trap a connection in perpetual `srtt = None` spurious retransmits,
///      resetting `backoff_shift` to 0 once an unambiguous first-transmission ACK arrives.
#[derive(Debug, Clone)]
pub struct RttEstimator {
    srtt: Option<Duration>,
    rttvar: Duration,
    initial_rto: Duration,
    min_rto: Duration,
    max_rto: Duration,
    jitter_floor: Duration,
    backoff_shift: u32,
}

impl RttEstimator {
    /// Create a new RTT estimator with explicit mixnet bounds.
    pub fn new(
        initial_rto: Duration,
        min_rto: Duration,
        max_rto: Duration,
        jitter_floor: Duration,
    ) -> Self {
        Self {
            srtt: None,
            rttvar: initial_rto / 2,
            initial_rto,
            min_rto,
            max_rto: max_rto.max(min_rto),
            jitter_floor,
            backoff_shift: 0,
        }
    }

    /// Update SRTT and RTTVAR with an unambiguous RTT sample (Karn's algorithm:
    /// callers must only pass samples from non-retransmitted frames) and clear any
    /// active RTO backoff shift.
    pub fn observe(&mut self, sample: Duration) {
        let sample_us = sample.as_micros() as i128;
        match self.srtt {
            None => {
                self.srtt = Some(sample);
                self.rttvar = sample / 2;
            }
            Some(prev_srtt) => {
                let srtt_us = prev_srtt.as_micros() as i128;
                let var_us = self.rttvar.as_micros() as i128;
                let diff = (srtt_us - sample_us).abs();
                let new_var = ((3 * var_us + diff) / 4).max(0) as u64;
                let new_srtt = ((7 * srtt_us + sample_us) / 8).max(0) as u64;
                self.rttvar = Duration::from_micros(new_var);
                self.srtt = Some(Duration::from_micros(new_srtt));
            }
        }
        self.backoff_shift = 0;
    }

    /// Karn's Rule 2: back off the active RTO after a timeout round so newly sent
    /// frames get enough headroom to produce an unambiguous RTT sample.
    pub fn on_rto_timeout(&mut self) {
        self.backoff_shift = self.backoff_shift.saturating_add(1).min(4);
    }

    /// Current smoothed RTT if at least one unambiguous sample has been observed.
    pub fn srtt(&self) -> Option<Duration> {
        self.srtt
    }

    /// Unscaled base RTO (`SRTT + 4*RTTVAR + jitter_floor` or `initial_rto`).
    fn unbacked_rto(&self) -> Duration {
        let raw = match self.srtt {
            Some(srtt) => srtt
                .saturating_add(self.rttvar.saturating_mul(4))
                .saturating_add(self.jitter_floor),
            None => self.initial_rto,
        };
        raw.clamp(self.min_rto, self.max_rto)
    }

    /// Current active retransmission timeout (including any Karn backoff shift, clamped).
    pub fn rto(&self) -> Duration {
        let base = self.unbacked_rto();
        if self.backoff_shift == 0 {
            return base;
        }
        let factor = 1.5_f64.powi(self.backoff_shift as i32);
        let scaled =
            Duration::from_millis((base.as_millis() as f64 * factor).round().max(1.0) as u64);
        scaled.clamp(self.min_rto, self.max_rto)
    }

    /// Compute gently backed-off RTO for retry attempt `retries` (0-indexed).
    pub fn rto_for_retry(&self, retries: u32) -> Duration {
        let base_ms = self.unbacked_rto().as_millis() as f64;
        // 1.5x per retry (capped at 6 shifts) keeps recovery snappy under mixnet loss.
        let factor = 1.5_f64.powi(retries.min(6) as i32);
        let scaled = Duration::from_millis((base_ms * factor).round().max(1.0) as u64);
        scaled.clamp(self.min_rto, self.max_rto)
    }
}

/// Piggybacked ACK/SACK and SURB credit metadata carried on outbound `DataFrame`s.
#[derive(Debug, Clone, Copy, Default)]
pub struct PiggybackMeta {
    pub ack_base: u64,
    pub sack_bitmap: SackBitmap,
    pub surb_credit: SurbCreditHeader,
}

/// Metadata for a single unacknowledged frame inside [`SendWindow`].
#[derive(Debug, Clone)]
pub struct InFlightFrame {
    pub seq: u64,
    pub flags: DataFlags,
    pub payload: Bytes,
    pub first_sent_at: Instant,
    pub last_sent_at: Instant,
    pub next_rto_at: Instant,
    pub last_path_id: u16,
    pub retransmits: u32,
    pub sacked: bool,
    /// True if this frame drained the outbound write buffer (burst tail) or carried `FIN`.
    pub is_tail: bool,
    /// True if raced across multiple `Tx` relays (suppresses ambiguous per-path `acked_path_ids`).
    pub multi_path_hedged: bool,
    /// True once an immediate hedge or delayed TLP probe has been emitted for this frame.
    pub tlp_sent: bool,
    /// True when a delayed TLP probe created RTT sampling ambiguity (Karn's Rule 1).
    pub rtt_ambiguous: bool,
}

/// Summary of an ACK/SACK update applied to [`SendWindow`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AckOutcome {
    /// Number of frames newly cumulatively acknowledged and freed from the window.
    pub newly_cumulatively_acked: usize,
    /// Number of frames newly marked selectively acknowledged via `SackBitmap`.
    pub newly_sacked: usize,
    /// Distinct Tx `path_id`s whose frames were confirmed delivered by this ACK/SACK.
    pub acked_path_ids: Vec<u16>,
}

/// Bounded Selective-ACK ARQ send window with gentle mixnet slow-start ramp-up.
///
/// Guarantees every unacknowledged frame `[una_seq .. next_seq)` fits within the
/// 128-bit `SackBitmap` and never fires TCP 3-dup-ACK spurious fast retransmits.
#[derive(Debug)]
pub struct SendWindow {
    stream_id: u32,
    next_seq: u64,
    una_seq: u64,
    max_in_flight: usize,
    cwnd: usize,
    in_flight: BTreeMap<u64, InFlightFrame>,
    /// Bounded ring of recently cumulatively ACKed `(seq, last_path_id)` pairs so
    /// out-of-order multi-path SURB credit reports accurately deduct frames that had
    /// not yet reached the peer when an earlier `ack_base` report was sampled.
    recent_acked: VecDeque<(u64, u16)>,
}

impl SendWindow {
    /// Construct a bounded `SendWindow` (`max_in_flight` clamped to `1..=128`),
    /// starting with a conservative cold-start congestion window of `min(8, max_in_flight)`
    /// (4 frames per Tx path) so the initial `ACK_NOW` probe calibrates `SRTT` without
    /// saturating Poisson mixnet queues, then jumping to `>= 16` and ramping smoothly
    /// to `max_in_flight` as soon as the first unambiguous RTT sample arrives.
    pub fn new(stream_id: u32, max_in_flight: usize) -> Self {
        let max_in_flight = max_in_flight.clamp(1, MAX_SACK_COVERED_WINDOW);
        Self {
            stream_id,
            next_seq: 0,
            una_seq: 0,
            max_in_flight,
            cwnd: max_in_flight.min(8),
            in_flight: BTreeMap::new(),
            recent_acked: VecDeque::with_capacity(MAX_SACK_COVERED_WINDOW),
        }
    }

    /// Current adaptive congestion window (`1..=max_in_flight`).
    pub fn cwnd(&self) -> usize {
        self.cwnd
    }

    /// Reduce congestion window gently after an RTO timeout round.
    pub fn on_rto_backoff(&mut self) {
        self.cwnd = (self.cwnd / 2).max(self.max_in_flight.min(4));
    }

    /// Next sequence number to be assigned.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Lowest unacknowledged sequence number (cumulative ACK watermark).
    pub fn una_seq(&self) -> u64 {
        self.una_seq
    }

    /// Number of unacknowledged frames currently tracked (including SACKed frames awaiting gap fill).
    pub fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }

    /// Whether ALL sent frames have been cumulatively acknowledged.
    pub fn is_fully_acked(&self) -> bool {
        self.in_flight.is_empty() && self.una_seq == self.next_seq
    }

    /// Whether the send window has capacity to transmit another new frame.
    pub fn can_send_new(&self) -> bool {
        let span = self.next_seq.saturating_sub(self.una_seq) as usize;
        span < self.cwnd && self.in_flight.len() < self.cwnd
    }

    /// Allocate the next sequence number, insert into `in_flight`, and construct its [`DataFrame`].
    pub fn push_new(
        &mut self,
        payload: Bytes,
        flags: DataFlags,
        path_id: u16,
        now: Instant,
        rto: Duration,
        piggyback: PiggybackMeta,
    ) -> DataFrame {
        self.push_new_with_meta(payload, flags, path_id, now, rto, piggyback, false)
    }

    /// Allocate the next sequence number with explicit `is_tail` burst-end metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn push_new_with_meta(
        &mut self,
        payload: Bytes,
        mut flags: DataFlags,
        path_id: u16,
        now: Instant,
        rto: Duration,
        piggyback: PiggybackMeta,
        is_tail: bool,
    ) -> DataFrame {
        let seq = self.next_seq;
        self.next_seq += 1;

        // Request an immediate ACK on the very first frame (`seq == 0`) so SRTT/RTO
        // calibrates on the first roundtrip without waiting for delayed-ACK coalescing.
        if seq == 0 {
            flags = flags.union(DataFlags::ACK_NOW);
        }

        let is_tail = is_tail || flags.contains(DataFlags::FIN);
        let entry = InFlightFrame {
            seq,
            flags,
            payload: payload.clone(),
            first_sent_at: now,
            last_sent_at: now,
            next_rto_at: now + rto,
            last_path_id: path_id,
            retransmits: 0,
            sacked: false,
            is_tail,
            multi_path_hedged: false,
            tlp_sent: false,
            rtt_ambiguous: false,
        };
        self.in_flight.insert(seq, entry);

        DataFrame {
            stream_id: self.stream_id,
            seq,
            ack_base: piggyback.ack_base,
            sack_bitmap: piggyback.sack_bitmap,
            surb_credit: piggyback.surb_credit,
            flags,
            payload: payload.to_vec(),
        }
    }

    /// Record that `seq` was immediately hedged across a second `Tx` path at `first_sent_at`.
    ///
    /// Preserves `rtt_ambiguous = false` and `retransmits = 0` so `min(RTT_path1, RTT_path2)`
    /// calibrates SRTT cleanly, while suppressing ambiguous per-path `acked_path_ids` credit
    /// and preventing a redundant 3rd TLP copy.
    pub fn mark_immediately_hedged(&mut self, seq: u64) {
        if let Some(entry) = self.in_flight.get_mut(&seq) {
            entry.multi_path_hedged = true;
            entry.tlp_sent = true;
        }
    }

    /// Return `(seq, last_path_id)` for un-SACKed, first-transmission frames eligible for a
    /// Delayed Hedge / Tail Loss Probe after `tlp_delay` (when `in_flight <= 2` or `is_tail`/`FIN`).
    pub fn due_tlp_candidates(&self, now: Instant, tlp_delay: Duration) -> Vec<(u64, u16)> {
        let sparse_window = self.in_flight.len() <= 2;
        self.in_flight
            .values()
            .filter(|f| {
                !f.sacked
                    && !f.tlp_sent
                    && f.retransmits == 0
                    && (sparse_window || f.is_tail)
                    && now.saturating_duration_since(f.first_sent_at) >= tlp_delay
                    && now < f.next_rto_at
            })
            .map(|f| (f.seq, f.last_path_id))
            .collect()
    }

    /// Prepare a Delayed Hedge / Tail Loss Probe [`DataFrame`] (`DataFlags::HEDGED | ACK_NOW`)
    /// without incrementing `retransmits`, halving `cwnd`, or backing off `RttEstimator`, while
    /// marking `rtt_ambiguous = true` so Karn's Rule 1 is strictly respected.
    pub fn prepare_tlp_probe(&mut self, seq: u64, piggyback: PiggybackMeta) -> Option<DataFrame> {
        let entry = self.in_flight.get_mut(&seq)?;
        entry.tlp_sent = true;
        entry.multi_path_hedged = true;
        entry.rtt_ambiguous = true;

        Some(DataFrame {
            stream_id: self.stream_id,
            seq: entry.seq,
            ack_base: piggyback.ack_base,
            sack_bitmap: piggyback.sack_bitmap,
            surb_credit: piggyback.surb_credit,
            flags: entry
                .flags
                .union(DataFlags::HEDGED)
                .union(DataFlags::ACK_NOW),
            payload: entry.payload.to_vec(),
        })
    }

    /// Extract `2..=max_k` consecutive unacknowledged stream frames starting at `>= min_start_seq`
    /// so `TrafficProfile::ConstantRate` can upgrade an idle `DummyPadding` slot into an
    /// opportunistic `FecParityFrame` at 0% extra wire overhead.
    pub fn unacked_block_for_cover_fec(
        &self,
        max_k: usize,
        min_start_seq: u64,
    ) -> Option<(u64, Vec<(DataFlags, Bytes)>)> {
        let cap = max_k.clamp(2, MAX_FEC_BLOCK_LEN);
        let start_floor = min_start_seq.max(self.una_seq);
        let mut base_opt: Option<u64> = None;
        let mut expected_next: u64 = 0;
        let mut members: Vec<(DataFlags, Bytes)> = Vec::new();

        for (&seq, frame) in self.in_flight.range(start_floor..) {
            if frame.sacked || frame.flags.contains(DataFlags::DATAGRAM) {
                if members.len() >= 2 {
                    break;
                }
                base_opt = None;
                members.clear();
                continue;
            }
            match base_opt {
                None => {
                    base_opt = Some(seq);
                    expected_next = seq + 1;
                    members.push((frame.flags, frame.payload.clone()));
                }
                Some(_) if seq == expected_next => {
                    expected_next = seq + 1;
                    members.push((frame.flags, frame.payload.clone()));
                    if members.len() >= cap {
                        break;
                    }
                }
                Some(_) => {
                    if members.len() >= 2 {
                        break;
                    }
                    base_opt = Some(seq);
                    expected_next = seq + 1;
                    members.clear();
                    members.push((frame.flags, frame.payload.clone()));
                }
            }
        }

        if members.len() >= 2 {
            base_opt.map(|base| (base, members))
        } else {
            None
        }
    }

    /// Whether `seq` is currently tracked as an in-flight stream frame on `path_id`.
    pub fn is_tracked_on_path(&self, seq: u64, path_id: u16) -> bool {
        self.in_flight
            .get(&seq)
            .is_some_and(|f| f.last_path_id == path_id)
    }

    /// Count stream frames transmitted on `path_id` that had not yet arrived at the peer
    /// when `peer_ack` (`Some((ack_base, sack_bitmap))`) was sampled.
    ///
    /// When `peer_ack` is `None` (e.g., credit piggybacked on `DummyPadding` or `FecParity`),
    /// counts all currently un-SACKed frames in `in_flight` assigned to `path_id`.
    pub fn unseen_by_peer_on_path(
        &self,
        path_id: u16,
        peer_ack: Option<(u64, SackBitmap)>,
    ) -> usize {
        match peer_ack {
            Some((ack_base, sack)) => {
                let is_acked = |seq: u64| -> bool {
                    if seq < ack_base {
                        return true;
                    }
                    let offset = seq - ack_base;
                    offset <= 128 && sack.is_set(offset as u8)
                };
                let active_unseen = self
                    .in_flight
                    .values()
                    .filter(|f| f.last_path_id == path_id && !is_acked(f.seq))
                    .count();
                let recent_unseen = self
                    .recent_acked
                    .iter()
                    .filter(|&&(seq, pid)| pid == path_id && !is_acked(seq))
                    .count();
                active_unseen + recent_unseen
            }
            None => self
                .in_flight
                .values()
                .filter(|f| f.last_path_id == path_id && !f.sacked)
                .count(),
        }
    }

    /// Apply cumulative `ack_base` and selective `sack_bitmap` received from the peer.
    ///
    /// Strictly omits TCP-style 3-dup-ACK fast retransmit so mixnet Poisson reordering
    /// never causes spurious retransmissions.
    pub fn process_ack(
        &mut self,
        ack_base: u64,
        sack_bitmap: SackBitmap,
        now: Instant,
        rtt: &mut RttEstimator,
    ) -> AckOutcome {
        let rtt_was_uncalibrated = rtt.srtt().is_none();
        let mut outcome = AckOutcome::default();

        if ack_base > self.una_seq {
            let effective_ack = ack_base.min(self.next_seq);
            let to_remove: Vec<u64> = self
                .in_flight
                .range(..effective_ack)
                .map(|(&seq, _)| seq)
                .collect();
            for seq in to_remove {
                if let Some(frame) = self.in_flight.remove(&seq) {
                    if self.recent_acked.len() >= MAX_SACK_COVERED_WINDOW {
                        self.recent_acked.pop_front();
                    }
                    self.recent_acked.push_back((seq, frame.last_path_id));
                    outcome.newly_cumulatively_acked += 1;
                    if !frame.multi_path_hedged
                        && !outcome.acked_path_ids.contains(&frame.last_path_id)
                    {
                        outcome.acked_path_ids.push(frame.last_path_id);
                    }
                    // Karn's algorithm: only update RTT on unambiguous first-try frames not previously SACKed.
                    if frame.retransmits == 0 && !frame.rtt_ambiguous && !frame.sacked {
                        rtt.observe(now.saturating_duration_since(frame.first_sent_at));
                    }
                }
            }
            self.una_seq = effective_ack;
        }

        for sacked_seq in sack_bitmap.iter_acked(ack_base) {
            if let Some(frame) = self.in_flight.get_mut(&sacked_seq) {
                if !frame.sacked {
                    frame.sacked = true;
                    outcome.newly_sacked += 1;
                    if !frame.multi_path_hedged
                        && !outcome.acked_path_ids.contains(&frame.last_path_id)
                    {
                        outcome.acked_path_ids.push(frame.last_path_id);
                    }
                    if frame.retransmits == 0 && !frame.rtt_ambiguous {
                        rtt.observe(now.saturating_duration_since(frame.first_sent_at));
                    }
                }
            }
        }

        let newly_confirmed = outcome.newly_cumulatively_acked + outcome.newly_sacked;
        if newly_confirmed > 0 {
            if rtt_was_uncalibrated && rtt.srtt().is_some() {
                self.cwnd = self.cwnd.max(self.max_in_flight.min(16));
            }
            self.cwnd = self
                .cwnd
                .saturating_add(newly_confirmed)
                .min(self.max_in_flight);
        }

        outcome
    }

    /// Collect up to `max_batch` non-SACKed frames whose RTO deadline has expired.
    /// Returns `(seq, previous_path_id)` so the caller can rotate onto an alternate Tx relay.
    pub fn expired_frames(&self, now: Instant, max_batch: usize) -> Vec<(u64, u16)> {
        self.in_flight
            .values()
            .filter(|f| !f.sacked && now >= f.next_rto_at)
            .take(max_batch)
            .map(|f| (f.seq, f.last_path_id))
            .collect()
    }

    /// Build a retransmission [`DataFrame`] for `seq`, updating its path, retry count, and next RTO.
    ///
    /// Explicitly strips `DataFlags::HEDGED` and sets `DataFlags::ACK_NOW` so the receiver
    /// distinguishes genuine RTO retransmissions (e.g. after a lost ACK) from losing hedge copies.
    pub fn prepare_retransmit(
        &mut self,
        seq: u64,
        new_path_id: u16,
        now: Instant,
        rtt: &RttEstimator,
        piggyback: PiggybackMeta,
    ) -> Option<DataFrame> {
        let entry = self.in_flight.get_mut(&seq)?;
        entry.retransmits = entry.retransmits.saturating_add(1);
        entry.last_sent_at = now;
        entry.last_path_id = new_path_id;
        entry.multi_path_hedged = false;
        entry.rtt_ambiguous = true;
        entry.next_rto_at = now + rtt.rto_for_retry(entry.retransmits);

        Some(DataFrame {
            stream_id: self.stream_id,
            seq: entry.seq,
            ack_base: piggyback.ack_base,
            sack_bitmap: piggyback.sack_bitmap,
            surb_credit: piggyback.surb_credit,
            flags: entry
                .flags
                .without(DataFlags::HEDGED)
                .union(DataFlags::ACK_NOW),
            payload: entry.payload.to_vec(),
        })
    }

    /// Earliest upcoming RTO deadline across all non-SACKed in-flight frames.
    pub fn earliest_rto(&self) -> Option<Instant> {
        self.in_flight
            .values()
            .filter(|f| !f.sacked)
            .map(|f| f.next_rto_at)
            .min()
    }
}

/// Outcome of inserting an incoming `DataFrame` into [`RecvReorderBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvInsertStatus {
    /// Frame was newly accepted (in-order or buffered out-of-order).
    Accepted,
    /// Frame was already received or already delivered (caller should still ACK).
    Duplicate,
    /// Frame fell beyond the bounded receive window and was dropped safely.
    WindowExceeded,
}

#[derive(Debug)]
struct BufferedChunk {
    payload: Bytes,
    is_fin: bool,
}

/// Bounded out-of-order receive reassembly buffer with 128-bit [`SackBitmap`] reporting
/// and a bounded history/parity ring for 0-RTT inline [`FecParityFrame`] erasure recovery.
#[derive(Debug)]
pub struct RecvReorderBuffer {
    next_expected: u64,
    max_window: usize,
    buffered: BTreeMap<u64, BufferedChunk>,
    /// Bounded 32-slot ring of recently drained `(seq, semantic_flags_bits, payload)` chunks
    /// so arriving parity blocks can XOR out already-delivered prefix frames.
    recent_history: VecDeque<(u64, u8, Bytes)>,
    /// Bounded 8-slot queue of out-of-order `FecParityFrame`s awaiting 1 more member frame.
    pending_parities: VecDeque<FecParityFrame>,
    fin_delivered: bool,
}

impl RecvReorderBuffer {
    /// Construct a bounded reassembly buffer.
    pub fn new(max_window: usize) -> Self {
        Self {
            next_expected: 0,
            max_window: max_window.max(16),
            buffered: BTreeMap::new(),
            recent_history: VecDeque::with_capacity(MAX_FEC_RECENT_HISTORY),
            pending_parities: VecDeque::with_capacity(MAX_PENDING_FEC_PARITIES),
            fin_delivered: false,
        }
    }

    /// Next contiguous sequence number expected (`ack_base`).
    pub fn next_expected(&self) -> u64 {
        self.next_expected
    }

    /// Number of out-of-order frames currently buffered awaiting missing earlier sequences.
    pub fn buffered_len(&self) -> usize {
        self.buffered.len()
    }

    /// Whether the end-of-stream `FIN` frame has been delivered contiguously.
    pub fn is_fin_delivered(&self) -> bool {
        self.fin_delivered
    }

    /// Insert a received stream frame into the reorder buffer.
    pub fn insert(&mut self, seq: u64, payload: Bytes, is_fin: bool) -> RecvInsertStatus {
        if seq < self.next_expected {
            return RecvInsertStatus::Duplicate;
        }
        if seq >= self.next_expected.saturating_add(self.max_window as u64) {
            return RecvInsertStatus::WindowExceeded;
        }
        if self.buffered.contains_key(&seq) {
            return RecvInsertStatus::Duplicate;
        }
        self.buffered.insert(seq, BufferedChunk { payload, is_fin });
        RecvInsertStatus::Accepted
    }

    /// Drain contiguous frames starting at `next_expected`, respecting `max_bytes`
    /// backpressure from the upper read buffer.
    ///
    /// Returns `(chunks, fin_reached)`.
    pub fn drain_contiguous(&mut self, max_bytes: usize) -> (Vec<Bytes>, bool) {
        let mut out = Vec::new();
        let mut drained_bytes = 0usize;

        while let Some(front) = self.buffered.get(&self.next_expected) {
            // Respect read-buffer backpressure (allow zero-length FIN frame even when full).
            if !front.payload.is_empty() && drained_bytes + front.payload.len() > max_bytes {
                break;
            }
            if let Some(chunk) = self.buffered.remove(&self.next_expected) {
                let drained_seq = self.next_expected;
                self.next_expected += 1;
                let sem_flags = if chunk.is_fin {
                    DataFlags::FIN.bits()
                } else {
                    0
                };
                if self.recent_history.len() >= MAX_FEC_RECENT_HISTORY {
                    self.recent_history.pop_front();
                }
                self.recent_history
                    .push_back((drained_seq, sem_flags, chunk.payload.clone()));

                if !chunk.payload.is_empty() {
                    drained_bytes += chunk.payload.len();
                    out.push(chunk.payload);
                }
                if chunk.is_fin {
                    self.fin_delivered = true;
                    return (out, true);
                }
            }
        }

        (out, false)
    }

    /// Compute `(ack_base, sack_bitmap)` representing current cumulative + selective ACKs.
    pub fn ack_state(&self) -> (u64, SackBitmap) {
        let base = self.next_expected;
        let mut sack = SackBitmap::EMPTY;
        for &seq in self.buffered.keys() {
            if seq > base {
                let offset = seq - base;
                if offset <= 128 {
                    let _ = sack.set(offset as u8);
                } else {
                    break;
                }
            }
        }
        (base, sack)
    }

    fn lookup_known_frame(&self, seq: u64) -> Option<(u8, &[u8])> {
        if let Some(chunk) = self.buffered.get(&seq) {
            let flags = if chunk.is_fin {
                DataFlags::FIN.bits()
            } else {
                0
            };
            return Some((flags, chunk.payload.as_ref()));
        }
        self.recent_history
            .iter()
            .rev()
            .find(|(s, _, _)| *s == seq)
            .map(|(_, flags, bytes)| (*flags, bytes.as_ref()))
    }

    /// Attempt to reconstruct a single missing frame from `parity`.
    ///
    /// Returns `(Some((recovered_seq, payload_len, is_fin)), block_resolved)` where
    /// `block_resolved == true` means 0 or 1 frames were missing (so `parity` need not be cached).
    fn try_apply_parity(&mut self, parity: &FecParityFrame) -> (Option<(u64, usize, bool)>, bool) {
        if parity.validate().is_err() {
            return (None, true);
        }
        let k = usize::from(parity.block_len);
        let Some(block_end) = parity.block_base_seq.checked_add(k as u64) else {
            return (None, true);
        };
        if block_end <= self.next_expected {
            return (None, true);
        }

        let mut missing_idx: Option<usize> = None;
        for idx in 0..k {
            let seq = parity.block_base_seq + idx as u64;
            match self.lookup_known_frame(seq) {
                Some((_, bytes)) => {
                    if bytes.len() != usize::from(parity.payload_lens[idx]) {
                        return (None, true);
                    }
                }
                None => {
                    // If a sequence `< next_expected` already scrolled past our 32-frame history
                    // ring, we can no longer XOR this block.
                    if seq < self.next_expected {
                        return (None, true);
                    }
                    if missing_idx.is_some() {
                        // >= 2 frames missing right now; keep cached in case reordering delivers the rest.
                        return (None, false);
                    }
                    missing_idx = Some(idx);
                }
            }
        }

        let Some(miss_i) = missing_idx else {
            // All K frames already received!
            return (None, true);
        };

        let missing_seq = parity.block_base_seq + miss_i as u64;
        if missing_seq >= self.next_expected.saturating_add(self.max_window as u64) {
            return (None, false);
        }

        let target_len = usize::from(parity.payload_lens[miss_i]);
        if target_len > parity.payload_xor.len() {
            return (None, true);
        }

        let mut recovered = parity.payload_xor[..target_len].to_vec();
        let mut rec_flags = parity.flags_xor;
        for idx in 0..k {
            if idx == miss_i {
                continue;
            }
            let seq = parity.block_base_seq + idx as u64;
            let Some((f_bits, bytes)) = self.lookup_known_frame(seq) else {
                return (None, false);
            };
            rec_flags ^= f_bits;
            for (dst, &src) in recovered.iter_mut().zip(bytes.iter()) {
                *dst ^= src;
            }
        }

        let is_fin = (rec_flags & DataFlags::FIN.bits()) != 0;
        if self.insert(missing_seq, Bytes::from(recovered), is_fin) == RecvInsertStatus::Accepted {
            (Some((missing_seq, target_len, is_fin)), true)
        } else {
            (None, true)
        }
    }

    /// Process an incoming [`FecParityFrame`]: reconstruct immediately if `K - 1` frames are
    /// present, or cache briefly in the bounded 8-slot pending queue if mixnet reordering
    /// delivered the parity frame ahead of the final data frame(s) in the block.
    pub fn on_fec_parity(&mut self, parity: FecParityFrame) -> Option<(u64, usize, bool)> {
        let (recovered, resolved) = self.try_apply_parity(&parity);
        if !resolved {
            let duplicate = self.pending_parities.iter().any(|p| {
                p.block_base_seq == parity.block_base_seq && p.block_len == parity.block_len
            });
            if !duplicate {
                if self.pending_parities.len() >= MAX_PENDING_FEC_PARITIES {
                    self.pending_parities.pop_front();
                }
                self.pending_parities.push_back(parity);
            }
        }
        recovered
    }

    /// Re-evaluate cached out-of-order [`FecParityFrame`]s after a new data frame arrives.
    pub fn try_recover_from_pending_parities(&mut self) -> Vec<(u64, usize, bool)> {
        let mut out = Vec::new();
        if self.pending_parities.is_empty() {
            return out;
        }
        loop {
            let mut progressed = false;
            let mut remaining = VecDeque::with_capacity(self.pending_parities.len());
            while let Some(p) = self.pending_parities.pop_front() {
                let (rec, resolved) = self.try_apply_parity(&p);
                if let Some(item) = rec {
                    out.push(item);
                    progressed = true;
                } else if !resolved {
                    remaining.push_back(p);
                }
            }
            self.pending_parities = remaining;
            if !progressed || self.pending_parities.is_empty() {
                break;
            }
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rtt_estimator_adapts_with_jitter_floor_and_clamps() {
        let mut est = RttEstimator::new(
            Duration::from_millis(250),
            Duration::from_millis(80),
            Duration::from_secs(4),
            Duration::from_millis(40),
        );
        assert_eq!(est.rto(), Duration::from_millis(250));

        // Observe steady 50ms RTT -> SRTT=50ms, RTTVAR=25ms -> 50 + 100 + 40 = 190ms.
        est.observe(Duration::from_millis(50));
        assert_eq!(est.srtt(), Some(Duration::from_millis(50)));
        assert_eq!(est.rto(), Duration::from_millis(190));

        // Jitter spike to 170ms increases RTTVAR and RTO smoothly.
        est.observe(Duration::from_millis(170));
        assert!(est.rto() > Duration::from_millis(190));
        assert!(est.rto_for_retry(2) > est.rto());
        assert!(est.rto_for_retry(20) <= Duration::from_secs(4));
    }

    #[test]
    fn send_window_uses_sack_without_spurious_3dup_retransmit() {
        let mut rtt = RttEstimator::new(
            Duration::from_millis(200),
            Duration::from_millis(80),
            Duration::from_secs(4),
            Duration::from_millis(40),
        );
        let mut win = SendWindow::new(0, 64);
        let t0 = Instant::now();

        for i in 0u8..6 {
            let _ = win.push_new(
                Bytes::from(vec![i; 10]),
                DataFlags::NONE,
                1,
                t0,
                rtt.rto(),
                PiggybackMeta::default(),
            );
        }

        // Simulate heavy reordering: frames 1..=5 all arrive before frame 0!
        // Under TCP 3-dup-ACK, frame 0 would immediately fast-retransmit; here it MUST NOT
        // retransmit until RTO expires!
        let mut sack = SackBitmap::EMPTY;
        for offset in 1..=5 {
            assert!(sack.set(offset));
        }
        let outcome = win.process_ack(0, sack, t0 + Duration::from_millis(40), &mut rtt);
        assert_eq!(outcome.newly_sacked, 5);
        assert!(
            win.expired_frames(t0 + Duration::from_millis(100), 10)
                .is_empty(),
            "must NOT fast-retransmit before RTO expires"
        );

        // Once RTO passes, ONLY seq 0 expires (seqs 1..=5 were SACKed!).
        let expired = win.expired_frames(t0 + Duration::from_millis(250), 10);
        assert_eq!(expired, vec![(0, 1)]);

        // Retransmit seq 0 rotated onto path 2.
        let retx = win
            .prepare_retransmit(
                0,
                2,
                t0 + Duration::from_millis(250),
                &rtt,
                PiggybackMeta::default(),
            )
            .expect("retx");
        assert_eq!(retx.seq, 0);
        assert!(retx.flags.contains(DataFlags::ACK_NOW));

        // Cumulative ACK up to 6 clears entire window.
        let outcome2 = win.process_ack(
            6,
            SackBitmap::EMPTY,
            t0 + Duration::from_millis(300),
            &mut rtt,
        );
        assert_eq!(outcome2.newly_cumulatively_acked, 6);
        assert!(win.is_fully_acked());
    }

    #[test]
    fn recv_reorder_buffer_reassembles_out_of_order_and_respects_backpressure() {
        let mut buf = RecvReorderBuffer::new(32);

        assert_eq!(
            buf.insert(2, Bytes::from_static(b"CC"), false),
            RecvInsertStatus::Accepted
        );
        assert_eq!(
            buf.insert(4, Bytes::from_static(b"EE"), true),
            RecvInsertStatus::Accepted
        );
        assert_eq!(
            buf.insert(1, Bytes::from_static(b"BB"), false),
            RecvInsertStatus::Accepted
        );
        // Duplicate ignored.
        assert_eq!(
            buf.insert(2, Bytes::from_static(b"CC"), false),
            RecvInsertStatus::Duplicate
        );
        // Beyond bounded window rejected.
        assert_eq!(
            buf.insert(100, Bytes::from_static(b"XX"), false),
            RecvInsertStatus::WindowExceeded
        );

        let (base, sack) = buf.ack_state();
        assert_eq!(base, 0);
        assert_eq!(sack.iter_acked(base).collect::<Vec<_>>(), vec![1, 2, 4]);

        // Arrive seq 0 -> contiguous [0, 1, 2] available; constrain max_bytes=4 -> drains only [0, 1].
        assert_eq!(
            buf.insert(0, Bytes::from_static(b"AA"), false),
            RecvInsertStatus::Accepted
        );
        let (chunks, fin) = buf.drain_contiguous(4);
        assert!(!fin);
        assert_eq!(
            chunks,
            vec![Bytes::from_static(b"AA"), Bytes::from_static(b"BB")]
        );
        assert_eq!(buf.next_expected(), 2);

        // Drain rest + arrive seq 3 -> delivers 2, 3, 4 and FIN!
        assert_eq!(
            buf.insert(3, Bytes::from_static(b"DD"), false),
            RecvInsertStatus::Accepted
        );
        let (chunks2, fin2) = buf.drain_contiguous(1024);
        assert!(fin2);
        assert!(buf.is_fin_delivered());
        assert_eq!(
            chunks2,
            vec![
                Bytes::from_static(b"CC"),
                Bytes::from_static(b"DD"),
                Bytes::from_static(b"EE")
            ]
        );
    }

    #[test]
    fn srtt_rto_updates_accurately_under_mixed_clean_retransmitted_and_ooo_sacks() {
        // Deliberately underestimate initial_rto (8s) vs true live Nym RTT (10s) to reproduce
        // the exact Karn's Rule 1/2 scenario we hit on live mainnet.
        let mut rtt = RttEstimator::new(
            Duration::from_secs(8),
            Duration::from_secs(6),
            Duration::from_secs(45),
            Duration::from_millis(2_500),
        );
        let t0 = Instant::now();

        // Slow-start begins at cwnd=8 and seq 0 sets ACK_NOW.
        let mut win = SendWindow::new(0, 16);
        assert_eq!(win.cwnd(), 8);
        let f0 = win.push_new(
            Bytes::from_static(b"frame-0"),
            DataFlags::NONE,
            1,
            t0,
            rtt.rto(),
            PiggybackMeta::default(),
        );
        assert!(f0.flags.contains(DataFlags::ACK_NOW));
        let _f1 = win.push_new(
            Bytes::from_static(b"frame-1"),
            DataFlags::NONE,
            2,
            t0,
            rtt.rto(),
            PiggybackMeta::default(),
        );

        // At t = 8s, true RTT (10s) has not finished yet -> seq 0 & 1 expire and retransmit!
        let t_retx = t0 + Duration::from_secs(8);
        let expired = win.expired_frames(t_retx, 8);
        assert_eq!(expired, vec![(0, 1), (1, 2)]);

        // Karn Rule 2 backs off active RTO (8s -> 12s) so new frames won't suffer the same fate!
        rtt.on_rto_timeout();
        win.on_rto_backoff();
        assert_eq!(rtt.rto(), Duration::from_secs(12));
        assert!(rtt.srtt().is_none());
        assert_eq!(win.cwnd(), 4);

        // Retransmit seq 0 rotated onto path 2 and seq 1 onto path 1.
        let _ = win
            .prepare_retransmit(0, 2, t_retx, &rtt, PiggybackMeta::default())
            .expect("retx 0");
        let _ = win
            .prepare_retransmit(1, 1, t_retx, &rtt, PiggybackMeta::default())
            .expect("retx 1");

        // Cumulative ACK for 0..2 arrives at t = 10s: Karn Rule 1 ignores retransmitted frames.
        let t_ack1 = t0 + Duration::from_secs(10);
        let out1 = win.process_ack(2, SackBitmap::EMPTY, t_ack1, &mut rtt);
        assert_eq!(out1.newly_cumulatively_acked, 2);
        assert!(
            rtt.srtt().is_none(),
            "Karn Rule 1 must not sample retransmitted frames"
        );
        assert_eq!(
            rtt.rto(),
            Duration::from_secs(12),
            "Karn Rule 2 keeps backed-off RTO active until an unambiguous sample arrives"
        );
        // Slow-start grew cwnd (4 + 2 = 6).
        assert_eq!(win.cwnd(), 6);

        // Send seq 2 (path 1, simulating a dead relay) and seq 3 & 4 (path 2, alive) with 12s RTO.
        let _ = win.push_new(
            Bytes::from_static(b"frame-2-lost"),
            DataFlags::NONE,
            1,
            t_ack1,
            rtt.rto(),
            PiggybackMeta::default(),
        );
        let _ = win.push_new(
            Bytes::from_static(b"frame-3-clean"),
            DataFlags::NONE,
            2,
            t_ack1,
            rtt.rto(),
            PiggybackMeta::default(),
        );
        let _ = win.push_new(
            Bytes::from_static(b"frame-4-clean"),
            DataFlags::NONE,
            2,
            t_ack1,
            rtt.rto(),
            PiggybackMeta::default(),
        );

        // Out-of-order SACK for seq 3 & 4 arrives cleanly at t_ack1 + 9.5s (< 12s RTO!).
        let mut sack = SackBitmap::EMPTY;
        assert!(sack.set(1)); // seq 2 + 1 = 3
        assert!(sack.set(2)); // seq 2 + 2 = 4
        let out2 = win.process_ack(2, sack, t_ack1 + Duration::from_millis(9_500), &mut rtt);
        assert_eq!(out2.newly_sacked, 2);
        assert_eq!(
            out2.acked_path_ids,
            vec![2],
            "only path 2 confirmed delivery; dead path 1 must NOT be credited"
        );
        assert_eq!(
            rtt.srtt(),
            Some(Duration::from_millis(9_500)),
            "clean OOO SACK frames must populate SRTT and clear Karn backoff"
        );
        // After clean sample: SRTT = 9.5s, RTTVAR ~ 4.75s -> RTO = 9.5 + 19 + 2.5 = 31s (<= 45s).
        assert!(rtt.rto() >= Duration::from_secs(20) && rtt.rto() <= Duration::from_secs(45));

        // Now seq 2 expires and retransmits onto path 2; later cumulative ACK up to 5 must NOT
        // double-sample SACKed frames 3 & 4 nor sample retransmitted frame 2!
        let srtt_before = rtt.srtt();
        let t_retx2 = t_ack1 + Duration::from_secs(13);
        let _ = win
            .prepare_retransmit(2, 2, t_retx2, &rtt, PiggybackMeta::default())
            .expect("retx 2");
        let out3 = win.process_ack(
            5,
            SackBitmap::EMPTY,
            t_retx2 + Duration::from_secs(5),
            &mut rtt,
        );
        assert_eq!(out3.newly_cumulatively_acked, 3);
        assert_eq!(out3.acked_path_ids, vec![2]);
        assert_eq!(
            rtt.srtt(),
            srtt_before,
            "cumulative ACK of already-SACKed + retransmitted frames must not skew SRTT"
        );

        // Subsequent clean frame at 7.0s RTT smoothly moves SRTT downward via RFC 6298 EWMA.
        let t_next = t_retx2 + Duration::from_secs(6);
        let _ = win.push_new(
            Bytes::from_static(b"frame-5-clean"),
            DataFlags::NONE,
            2,
            t_next,
            rtt.rto(),
            PiggybackMeta::default(),
        );
        let _ = win.process_ack(
            6,
            SackBitmap::EMPTY,
            t_next + Duration::from_secs(7),
            &mut rtt,
        );
        let srtt_after = rtt.srtt().expect("srtt present");
        assert!(
            srtt_after < srtt_before.expect("srtt_before") && srtt_after > Duration::from_secs(7),
            "EWMA should smoothly pull SRTT from 9.5s toward 7.0s, got {srtt_after:?}"
        );
    }

    #[test]
    fn immediate_hedge_preserves_srtt_while_delayed_tlp_avoids_karn_poisoning_and_cwnd_halving() {
        let mut rtt = RttEstimator::new(
            Duration::from_secs(10),
            Duration::from_secs(4),
            Duration::from_secs(25),
            Duration::from_millis(1_500),
        );
        let mut win = SendWindow::new(0, 16);
        let t0 = Instant::now();

        // 1) Immediate hedge on seq 0: raced at t0 across paths 1 & 2.
        let _ = win.push_new_with_meta(
            Bytes::from_static(b"ping-0"),
            DataFlags::HEDGED.union(DataFlags::ACK_NOW),
            1,
            t0,
            rtt.rto(),
            PiggybackMeta::default(),
            true,
        );
        win.mark_immediately_hedged(0);
        // Should NOT also appear as a TLP candidate (already hedged!).
        assert!(win
            .due_tlp_candidates(t0 + Duration::from_secs(3), Duration::from_secs(2))
            .is_empty());

        let out0 = win.process_ack(1, SackBitmap::EMPTY, t0 + Duration::from_secs(3), &mut rtt);
        assert_eq!(out0.newly_cumulatively_acked, 1);
        assert!(
            out0.acked_path_ids.is_empty(),
            "multi-path hedged frame must not credit an ambiguous single Tx path"
        );
        assert_eq!(
            rtt.srtt(),
            Some(Duration::from_secs(3)),
            "immediate same-timestamp hedge must populate SRTT with min(RTT_1, RTT_2)"
        );

        // 2) Delayed TLP on seq 1: sent on path 1 at t1, TLP fires at t1 + 2.5s without halving cwnd.
        let t1 = t0 + Duration::from_secs(4);
        let cwnd_before = win.cwnd();
        let _ = win.push_new_with_meta(
            Bytes::from_static(b"ping-1"),
            DataFlags::ACK_NOW,
            1,
            t1,
            rtt.rto(),
            PiggybackMeta::default(),
            true,
        );
        let due = win.due_tlp_candidates(t1 + Duration::from_millis(2_500), Duration::from_secs(2));
        assert_eq!(due, vec![(1, 1)]);
        let probe = win
            .prepare_tlp_probe(1, PiggybackMeta::default())
            .expect("tlp probe");
        assert!(probe.flags.contains(DataFlags::HEDGED));
        assert!(probe.flags.contains(DataFlags::ACK_NOW));
        assert_eq!(win.cwnd(), cwnd_before, "TLP must not halve cwnd");
        // Must fire at most once per frame!
        assert!(win
            .due_tlp_candidates(t1 + Duration::from_secs(4), Duration::from_secs(2))
            .is_empty());

        // ACK arriving after TLP must NOT distort SRTT (Karn Rule 1 ambiguity).
        let srtt_before = rtt.srtt();
        let _ = win.process_ack(2, SackBitmap::EMPTY, t1 + Duration::from_secs(4), &mut rtt);
        assert_eq!(rtt.srtt(), srtt_before);

        // 3) Genuine RTO retransmission strips HEDGED flag so receiver immediately ACKs lost-ACK retries.
        let t2 = t1 + Duration::from_secs(5);
        let _ = win.push_new_with_meta(
            Bytes::from_static(b"ping-2"),
            DataFlags::HEDGED.union(DataFlags::ACK_NOW),
            1,
            t2,
            rtt.rto(),
            PiggybackMeta::default(),
            true,
        );
        let retx = win
            .prepare_retransmit(
                2,
                2,
                t2 + Duration::from_secs(12),
                &rtt,
                PiggybackMeta::default(),
            )
            .expect("rto retx");
        assert!(!retx.flags.contains(DataFlags::HEDGED));
        assert!(retx.flags.contains(DataFlags::ACK_NOW));
    }

    #[test]
    fn fec_parity_recovers_missing_middle_and_fin_tail_across_drained_history_and_reordered_parity()
    {
        let mut buf = RecvReorderBuffer::new(32);

        // Block 0..4 with variable lengths + FIN on frame 3.
        let f0 = b"frame-zero-1900-ish".as_slice();
        let f1 = b"frame-one".as_slice();
        let f2 = b"dropped-middle-frame-payload!".as_slice();
        let f3 = b"short-fin".as_slice();

        let parity = FecParityFrame::from_frames(
            0,
            0,
            SurbCreditHeader::default(),
            &[
                (DataFlags::NONE, f0),
                (DataFlags::NONE, f1),
                (DataFlags::NONE, f2),
                (DataFlags::FIN, f3),
            ],
        )
        .expect("parity");

        // Frames 0 and 1 arrive in order and are IMMEDIATELY DRAINED by upper AsyncRead!
        assert_eq!(
            buf.insert(0, Bytes::copy_from_slice(f0), false),
            RecvInsertStatus::Accepted
        );
        assert_eq!(
            buf.insert(1, Bytes::copy_from_slice(f1), false),
            RecvInsertStatus::Accepted
        );
        let (drained_prefix, fin0) = buf.drain_contiguous(4096);
        assert!(!fin0);
        assert_eq!(drained_prefix.len(), 2);
        assert_eq!(buf.next_expected(), 2);

        // Mixnet reordering: `parity` arrives BEFORE `f3` while `f2` is lost!
        assert_eq!(
            buf.on_fec_parity(parity),
            None,
            "2 frames missing (2 & 3), so parity caches cleanly waiting for frame 3"
        );

        // Now frame 3 (FIN) arrives -> pending parity immediately reconstructs missing frame 2!
        assert_eq!(
            buf.insert(3, Bytes::copy_from_slice(f3), true),
            RecvInsertStatus::Accepted
        );
        let recovered = buf.try_recover_from_pending_parities();
        assert_eq!(recovered, vec![(2, f2.len(), false)]);

        let (drained_rest, fin_done) = buf.drain_contiguous(4096);
        assert!(fin_done);
        assert_eq!(
            drained_rest,
            vec![Bytes::copy_from_slice(f2), Bytes::copy_from_slice(f3)]
        );
    }

    #[test]
    fn cover_fec_extracts_contiguous_unacked_block_without_repeating() {
        let mut win = SendWindow::new(0, 16);
        let t0 = Instant::now();
        for i in 0u8..5 {
            let _ = win.push_new(
                Bytes::from(vec![i + 1; 32]),
                DataFlags::NONE,
                1,
                t0,
                Duration::from_secs(10),
                PiggybackMeta::default(),
            );
        }
        let (base1, m1) = win.unacked_block_for_cover_fec(3, 0).expect("block 1");
        assert_eq!(base1, 0);
        assert_eq!(m1.len(), 3);

        let next_floor = base1 + m1.len() as u64;
        let (base2, m2) = win
            .unacked_block_for_cover_fec(3, next_floor)
            .expect("block 2");
        assert_eq!(base2, 3);
        assert_eq!(m2.len(), 2);

        assert!(win
            .unacked_block_for_cover_fec(3, base2 + m2.len() as u64)
            .is_none());
    }
}
