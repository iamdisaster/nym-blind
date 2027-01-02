use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use core_crypto::BlindedPeerId;
use tokio::time::Instant;
use wire::{
    RelayRejectReason, WakeCapsule, MAX_WAKE_CAPSULE_SIZE, MAX_WAKE_POLL_BATCH, MAX_WAKE_POLL_BYTES,
};

/// Capacity and TTL configuration for [`WakeRingBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeStoreConfig {
    /// Maximum live capsules retained per `BlindedPeerId` slot (ring-buffer depth).
    pub max_per_slot: usize,
    /// Global cap on live capsules buffered across all `BlindedPeerId` slots.
    pub max_total: usize,
    /// Maximum TTL granted to any stored capsule.
    pub max_ttl: Duration,
}

/// Observable eviction and occupancy statistics for [`WakeRingBuffer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WakeStoreStats {
    pub total_buffered: usize,
    pub active_slots: usize,
    pub accepted: u64,
    pub deduplicated: u64,
    pub rejected_oversized: u64,
    pub evicted_capacity: u64,
    pub evicted_ttl: u64,
    pub polled: u64,
}

#[derive(Debug)]
struct StoredWakeCapsule {
    capsule: WakeCapsule,
    encoded_len: usize,
    expires_at: Instant,
}

/// Bounded RAM-only ring-buffer storing encrypted `WakeCapsule` entries keyed
/// strictly by [`BlindedPeerId`].
///
/// Guarantees:
/// - Rejects any capsule whose encoded wire size exceeds `MAX_WAKE_CAPSULE_SIZE` (4 KiB).
/// - Enforces per-slot ring-buffer eviction (oldest dropped when slot is full).
/// - Enforces global capacity eviction (globally oldest dropped when store is full).
/// - Purges expired entries lazily and on periodic sweeps.
#[derive(Debug)]
pub struct WakeRingBuffer {
    config: WakeStoreConfig,
    slots: HashMap<BlindedPeerId, VecDeque<StoredWakeCapsule>>,
    global_fifo: VecDeque<(BlindedPeerId, [u8; 16])>,
    total_buffered: usize,
    stats: WakeStoreStats,
}

impl WakeRingBuffer {
    /// Create an empty bounded `WakeRingBuffer`.
    pub fn new(config: WakeStoreConfig) -> Self {
        Self {
            config,
            slots: HashMap::new(),
            global_fifo: VecDeque::new(),
            total_buffered: 0,
            stats: WakeStoreStats::default(),
        }
    }

    /// Current total number of buffered capsules across all slots.
    pub fn total_len(&self) -> usize {
        self.total_buffered
    }

    /// Number of non-empty `BlindedPeerId` slots currently stored.
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Return current store statistics snapshot.
    pub fn stats(&self) -> WakeStoreStats {
        let mut s = self.stats;
        s.total_buffered = self.total_buffered;
        s.active_slots = self.slots.len();
        s
    }

    /// Insert a `WakeCapsule`, enforcing the 4 KiB bound, TTL clamping,
    /// deduplication, per-slot ring-buffer cap, and global cap.
    pub fn deposit(&mut self, capsule: WakeCapsule, now: Instant) -> Result<(), RelayRejectReason> {
        // Strict 4 KiB wire-size check before storing anything in RAM.
        let encoded = match capsule.encode_bounded() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.stats.rejected_oversized += 1;
                return Err(RelayRejectReason::CapsuleTooLarge);
            }
        };
        if encoded.len() > MAX_WAKE_CAPSULE_SIZE {
            self.stats.rejected_oversized += 1;
            return Err(RelayRejectReason::CapsuleTooLarge);
        }

        if self.config.max_per_slot == 0 || self.config.max_total == 0 {
            return Err(RelayRejectReason::CapacityExhausted);
        }

        // Purge expired entries from target slot first.
        let target = capsule.blinded_target;
        self.evict_expired_in_slot(&target, now);

        // Deduplicate by capsule_id within the target slot.
        if let Some(queue) = self.slots.get(&target) {
            if queue
                .iter()
                .any(|e| e.capsule.capsule_id == capsule.capsule_id)
            {
                self.stats.deduplicated += 1;
                return Ok(());
            }
        }

        // Enforce per-slot ring-buffer bound (evict oldest entry in this slot).
        if let Some(queue) = self.slots.get_mut(&target) {
            while queue.len() >= self.config.max_per_slot {
                if queue.pop_front().is_some() {
                    self.total_buffered = self.total_buffered.saturating_sub(1);
                    self.stats.evicted_capacity += 1;
                }
            }
        }

        // Enforce global cap: first sweep expired entries across all slots; if still full,
        // evict the globally oldest live capsule.
        if self.total_buffered >= self.config.max_total {
            self.sweep_expired(now);
        }
        while self.total_buffered >= self.config.max_total {
            if !self.evict_globally_oldest() {
                break;
            }
        }

        let granted_ttl = Duration::from_secs(u64::from(capsule.ttl_secs)).min(self.config.max_ttl);
        let expires_at = now + granted_ttl;
        let capsule_id = capsule.capsule_id;
        let encoded_len = encoded.len();

        self.slots
            .entry(target)
            .or_default()
            .push_back(StoredWakeCapsule {
                capsule,
                encoded_len,
                expires_at,
            });
        self.global_fifo.push_back((target, capsule_id));
        self.total_buffered += 1;
        self.stats.accepted += 1;
        Ok(())
    }

    /// Pop up to `max_batch` (clamped to [`MAX_WAKE_POLL_BATCH`]) non-expired
    /// capsules for `blinded_target` in FIFO order, and not more than [`MAX_WAKE_POLL_BYTES`].
    /// A capsule is deleted here, so one that cannot be sent at once has to wait.
    pub fn poll(
        &mut self,
        blinded_target: &BlindedPeerId,
        max_batch: usize,
        now: Instant,
    ) -> Vec<WakeCapsule> {
        self.evict_expired_in_slot(blinded_target, now);

        let limit = max_batch.min(MAX_WAKE_POLL_BATCH);
        let mut out = Vec::new();

        if let Some(queue) = self.slots.get_mut(blinded_target) {
            let mut bytes = 0usize;
            while out.len() < limit {
                let fits = |next: &StoredWakeCapsule| {
                    bytes.saturating_add(next.encoded_len) <= MAX_WAKE_POLL_BYTES
                };
                if !queue.front().is_some_and(fits) {
                    break;
                }
                let Some(entry) = queue.pop_front() else {
                    break;
                };
                bytes += entry.encoded_len;
                self.total_buffered = self.total_buffered.saturating_sub(1);
                out.push(entry.capsule);
            }
            if queue.is_empty() {
                self.slots.remove(blinded_target);
            }
        }

        self.stats.polled += out.len() as u64;
        out
    }

    /// Sweep and evict all expired capsules across every slot.
    pub fn sweep_expired(&mut self, now: Instant) -> usize {
        let mut removed_total = 0usize;
        self.slots.retain(|_, queue| {
            let before = queue.len();
            queue.retain(|entry| entry.expires_at > now);
            let removed = before - queue.len();
            removed_total += removed;
            !queue.is_empty()
        });
        if removed_total > 0 {
            self.total_buffered = self.total_buffered.saturating_sub(removed_total);
            self.stats.evicted_ttl += removed_total as u64;
        }
        // Compact global_fifo if it has accumulated stale tombstones.
        if self.global_fifo.len() > self.config.max_total.saturating_mul(4).max(64) {
            self.compact_global_fifo();
        }
        removed_total
    }

    fn evict_expired_in_slot(&mut self, target: &BlindedPeerId, now: Instant) {
        let mut removed = 0usize;
        let mut remove_slot = false;
        if let Some(queue) = self.slots.get_mut(target) {
            let before = queue.len();
            queue.retain(|entry| entry.expires_at > now);
            removed = before - queue.len();
            remove_slot = queue.is_empty();
        }
        if remove_slot {
            self.slots.remove(target);
        }
        if removed > 0 {
            self.total_buffered = self.total_buffered.saturating_sub(removed);
            self.stats.evicted_ttl += removed as u64;
        }
    }

    fn evict_globally_oldest(&mut self) -> bool {
        while let Some((slot_key, capsule_id)) = self.global_fifo.pop_front() {
            let mut evicted = false;
            let mut remove_slot = false;
            if let Some(queue) = self.slots.get_mut(&slot_key) {
                if let Some(pos) = queue
                    .iter()
                    .position(|e| e.capsule.capsule_id == capsule_id)
                {
                    let _ = queue.remove(pos);
                    evicted = true;
                }
                remove_slot = queue.is_empty();
            }
            if remove_slot {
                self.slots.remove(&slot_key);
            }
            if evicted {
                self.total_buffered = self.total_buffered.saturating_sub(1);
                self.stats.evicted_capacity += 1;
                return true;
            }
        }
        false
    }

    fn compact_global_fifo(&mut self) {
        self.global_fifo.retain(|(slot_key, cid)| {
            self.slots
                .get(slot_key)
                .is_some_and(|q| q.iter().any(|e| e.capsule.capsule_id == *cid))
        });
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use core_crypto::{EpochSeed, IdentityKeypair};
    use rand::rngs::OsRng;
    use wire::{MAX_WAKE_SEALED_PAYLOAD_SIZE, WIRE_PROTOCOL_VERSION};

    use super::*;

    fn make_capsule(
        target: BlindedPeerId,
        id_byte: u8,
        ttl_secs: u32,
        payload_len: usize,
    ) -> WakeCapsule {
        WakeCapsule {
            version: WIRE_PROTOCOL_VERSION,
            epoch_id: 1,
            blinded_target: target,
            capsule_id: [id_byte; 16],
            ttl_secs,
            sealed_payload: vec![id_byte; payload_len],
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_poll_takes_only_what_its_reply_surbs_can_carry() {
        let peer = IdentityKeypair::generate(&mut OsRng);
        let seed = EpochSeed::from_bytes([0x56u8; 32]);
        let target = peer.peer_id().derive_blinded(1, &seed).expect("target");
        let mut store = WakeRingBuffer::new(WakeStoreConfig {
            max_per_slot: 8,
            max_total: 8,
            max_ttl: Duration::from_secs(30),
        });
        let now = Instant::now();
        for (id, len) in [
            (1, MAX_WAKE_SEALED_PAYLOAD_SIZE),
            (2, 2000),
            (3, MAX_WAKE_SEALED_PAYLOAD_SIZE),
            (4, 100),
        ] {
            store
                .deposit(make_capsule(target, id, 20, len), now)
                .expect("deposit");
        }

        // Nothing is skipped or lost, the rest comes with the next poll.
        let mut polls = Vec::new();
        while store.total_len() > 0 {
            let capsules = store.poll(&target, MAX_WAKE_POLL_BATCH, now);
            let bytes: usize = capsules
                .iter()
                .map(|c| c.encode_bounded().expect("encode").len())
                .sum();
            assert!(bytes <= MAX_WAKE_POLL_BYTES, "{bytes}");
            polls.push(capsules.iter().map(|c| c.capsule_id[0]).collect::<Vec<_>>());
        }
        assert_eq!(polls, [vec![1, 2], vec![3, 4]]);
        assert_eq!(store.stats().polled, 4);
    }

    #[tokio::test(start_paused = true)]
    async fn enforces_4kb_bound_ring_buffer_eviction_and_ttl_expiry() {
        let peer_a = IdentityKeypair::generate(&mut OsRng);
        let peer_b = IdentityKeypair::generate(&mut OsRng);
        let seed = EpochSeed::from_bytes([0x55u8; 32]);
        let target_a = peer_a.peer_id().derive_blinded(1, &seed).expect("a");
        let target_b = peer_b.peer_id().derive_blinded(1, &seed).expect("b");

        let mut store = WakeRingBuffer::new(WakeStoreConfig {
            max_per_slot: 3,
            max_total: 4,
            max_ttl: Duration::from_secs(30),
        });

        let t0 = Instant::now();

        // 1. Oversized > 4 KiB capsule must be rejected.
        let oversized = make_capsule(target_a, 99, 10, MAX_WAKE_SEALED_PAYLOAD_SIZE + 1);
        assert_eq!(
            store.deposit(oversized, t0),
            Err(RelayRejectReason::CapsuleTooLarge)
        );
        assert_eq!(store.total_len(), 0);

        // 2. Per-slot ring-buffer (cap 3) evicts oldest when 4th capsule is pushed to target_a.
        for i in 1u8..=4 {
            store
                .deposit(make_capsule(target_a, i, 20, 64), t0)
                .expect("deposit");
        }
        assert_eq!(store.total_len(), 3);
        assert_eq!(store.stats().evicted_capacity, 1);

        // 3. Global cap (4): adding 2 capsules to target_b must evict the globally oldest (capsule #2 in target_a).
        store
            .deposit(make_capsule(target_b, 10, 60, 64), t0)
            .expect("b1");
        store
            .deposit(make_capsule(target_b, 11, 60, 64), t0)
            .expect("b2");
        assert_eq!(store.total_len(), 4);
        assert_eq!(store.stats().evicted_capacity, 2);

        // Target A should now hold only [3, 4].
        let polled_a = store.poll(&target_a, 8, t0);
        let ids_a: Vec<u8> = polled_a.iter().map(|c| c.capsule_id[0]).collect();
        assert_eq!(ids_a, vec![3, 4]);

        // 4. Target B capsules requested ttl=60s, clamped to max_ttl=30s -> expire after 31s.
        tokio::time::advance(Duration::from_secs(31)).await;
        let t1 = Instant::now();
        let polled_b = store.poll(&target_b, 8, t1);
        assert!(polled_b.is_empty());
        assert_eq!(store.total_len(), 0);
        assert_eq!(store.stats().evicted_ttl, 2);
    }
}
