use std::collections::{HashMap, HashSet};

use core_crypto::{hrw_weight, BlindedPeerId, EpochSeed, PeerId, RelayId};
use mixnet_adapter::MixnetAddress;
use rand::seq::SliceRandom;
use rand::Rng;

use crate::error::TransportError;

/// Default PoW bucket duration for unsigned / deterministic topologies.
///
/// Clients and relays that load an unsigned snapshot must share this value
/// (or the same explicit override) so stateless PoW challenges stay aligned.
pub const DEFAULT_UNSIGNED_POW_BUCKET_SECS: u64 = 60;
/// Default PoW difficulty hint for unsigned / deterministic topologies.
pub const DEFAULT_UNSIGNED_POW_BITS: u8 = 8;
/// Default logical initial timestamp for unsigned / deterministic topologies.
pub const DEFAULT_UNSIGNED_INITIAL_TIME_SECS: u64 = 0;

/// Public descriptor of an active blind relay in an [`EpochTopology`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayDescriptor {
    /// Canonical 32-byte relay node identifier.
    pub relay_id: RelayId,
    /// Public reachable mixnet address of the blind relay.
    pub address: MixnetAddress,
}

/// Canonical per-epoch list of blind relays supporting Zero-DHT HRW discovery
/// and strict disjoint Tx/Rx path selection.
#[derive(Debug, Clone)]
pub struct EpochTopology {
    epoch_id: u64,
    epoch_seed: EpochSeed,
    relays: Vec<RelayDescriptor>,
    by_id: HashMap<RelayId, MixnetAddress>,
    pow_bucket_secs: u64,
    initial_time_secs: u64,
    default_pow_bits: u8,
}

impl EpochTopology {
    /// Construct a canonical, deduplicated `EpochTopology` sorted by `RelayId`.
    pub fn new(
        epoch_id: u64,
        epoch_seed: EpochSeed,
        mut relays: Vec<RelayDescriptor>,
    ) -> Result<Self, TransportError> {
        if relays.is_empty() {
            return Err(TransportError::InvalidTopology(
                "epoch topology must contain at least one relay",
            ));
        }

        relays.sort_by_key(|r| r.relay_id);
        relays.dedup_by_key(|r| r.relay_id);

        let by_id = relays
            .iter()
            .map(|r| (r.relay_id, r.address.clone()))
            .collect();

        Ok(Self {
            epoch_id,
            epoch_seed,
            relays,
            by_id,
            pow_bucket_secs: 60,
            initial_time_secs: 0,
            default_pow_bits: 8,
        })
    }

    /// Construct an [`EpochTopology`] from an unsigned snapshot.
    ///
    /// This path performs the same structural checks as [`Self::new`] and then
    /// applies the supplied PoW parameters. It does **not** verify M-of-N
    /// [`crate::SignedTopologyManifest`] signatures. Callers that require
    /// authority authentication must continue to use the signed-manifest
    /// verification APIs.
    pub fn from_unsigned(
        epoch_id: u64,
        epoch_seed: EpochSeed,
        relays: Vec<RelayDescriptor>,
        pow_bucket_secs: u64,
        initial_time_secs: u64,
        default_pow_bits: u8,
    ) -> Result<Self, TransportError> {
        Ok(Self::new(epoch_id, epoch_seed, relays)?.with_pow_params(
            initial_time_secs,
            pow_bucket_secs,
            default_pow_bits,
        ))
    }

    /// Construct an unsigned topology using the shared default PoW parameters.
    pub fn from_unsigned_with_defaults(
        epoch_id: u64,
        epoch_seed: EpochSeed,
        relays: Vec<RelayDescriptor>,
    ) -> Result<Self, TransportError> {
        Self::from_unsigned(
            epoch_id,
            epoch_seed,
            relays,
            DEFAULT_UNSIGNED_POW_BUCKET_SECS,
            DEFAULT_UNSIGNED_INITIAL_TIME_SECS,
            DEFAULT_UNSIGNED_POW_BITS,
        )
    }

    /// Configure PoW challenge bucketing and baseline difficulty hint matching the epoch relays.
    pub fn with_pow_params(
        mut self,
        initial_time_secs: u64,
        pow_bucket_secs: u64,
        default_pow_bits: u8,
    ) -> Self {
        self.initial_time_secs = initial_time_secs;
        self.pow_bucket_secs = pow_bucket_secs.max(1);
        self.default_pow_bits = default_pow_bits;
        self
    }

    /// Active epoch identifier.
    pub fn epoch_id(&self) -> u64 {
        self.epoch_id
    }

    /// Active epoch seed.
    pub fn epoch_seed(&self) -> EpochSeed {
        self.epoch_seed
    }

    /// Baseline PoW bucket duration in seconds.
    pub fn pow_bucket_secs(&self) -> u64 {
        self.pow_bucket_secs
    }

    /// Logical initial timestamp (seconds) for PoW bucket calculation.
    pub fn initial_time_secs(&self) -> u64 {
        self.initial_time_secs
    }

    /// Baseline PoW difficulty hint (clients automatically adapt if a relay reports higher).
    pub fn default_pow_bits(&self) -> u8 {
        self.default_pow_bits
    }

    /// Total number of distinct blind relays in this epoch.
    pub fn len(&self) -> usize {
        self.relays.len()
    }

    /// Whether the topology has no relays (always `false` after `new`).
    pub fn is_empty(&self) -> bool {
        self.relays.is_empty()
    }

    /// All canonical relays sorted by `RelayId`.
    pub fn relays(&self) -> &[RelayDescriptor] {
        &self.relays
    }

    /// Look up the public `MixnetAddress` of a relay by its `RelayId`.
    pub fn address_of(&self, relay_id: &RelayId) -> Option<&MixnetAddress> {
        self.by_id.get(relay_id)
    }

    /// Deterministically map `peer_id` -> `(BlindedPeerId, top-k HRW rendezvous relays)`
    /// with ZERO network lookups.
    pub fn rendezvous_nodes(
        &self,
        peer_id: &PeerId,
        k: usize,
    ) -> Result<(BlindedPeerId, Vec<RelayDescriptor>), TransportError> {
        let blinded = peer_id.derive_blinded(self.epoch_id, &self.epoch_seed)?;
        let selected = self.rendezvous_nodes_for_blinded(&blinded, k);
        Ok((blinded, selected))
    }

    /// Deterministically select the top-`k` HRW relays for an already-derived `BlindedPeerId`.
    pub fn rendezvous_nodes_for_blinded(
        &self,
        blinded: &BlindedPeerId,
        k: usize,
    ) -> Vec<RelayDescriptor> {
        let mut scored: Vec<([u8; 32], &RelayDescriptor)> = self
            .relays
            .iter()
            .map(|r| {
                let w = hrw_weight(blinded, &r.relay_id, self.epoch_id, &self.epoch_seed);
                (w, r)
            })
            .collect();

        // Highest Random Weight descending; deterministic tie-break by RelayId.
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.relay_id.cmp(&b.1.relay_id)));

        scored
            .into_iter()
            .take(k.min(self.relays.len()))
            .map(|(_, desc)| desc.clone())
            .collect()
    }

    /// Select `count` distinct blind relays strictly excluding every relay in `excluded`.
    ///
    /// When the topology has `>= 4` relays, strict disjointness is enforced: if fewer
    /// than `count` relays remain after excluding `excluded`, returns
    /// [`TransportError::InsufficientDisjointRelays`].
    pub fn select_disjoint_relays<R: Rng + ?Sized>(
        &self,
        count: usize,
        excluded: &HashSet<RelayId>,
        rng: &mut R,
    ) -> Result<Vec<RelayDescriptor>, TransportError> {
        self.select_disjoint_relays_avoiding(count, excluded, &HashSet::new(), rng)
    }

    /// Like [`Self::select_disjoint_relays`], but takes relays from `avoid` only when there are
    /// not enough others.
    pub(crate) fn select_disjoint_relays_avoiding<R: Rng + ?Sized>(
        &self,
        count: usize,
        excluded: &HashSet<RelayId>,
        avoid: &HashSet<RelayId>,
        rng: &mut R,
    ) -> Result<Vec<RelayDescriptor>, TransportError> {
        let last = |relay: &RelayDescriptor| avoid.contains(&relay.relay_id);
        let mut candidates: Vec<RelayDescriptor> = self
            .relays
            .iter()
            .filter(|r| !excluded.contains(&r.relay_id))
            .cloned()
            .collect();

        if self.relays.len() >= 4 {
            if candidates.len() < count {
                return Err(TransportError::InsufficientDisjointRelays {
                    needed: count,
                    available: candidates.len(),
                });
            }
            candidates.shuffle(rng);
            candidates.sort_by_key(last);
            candidates.truncate(count);
            return Ok(candidates);
        }

        // Degenerate tiny topology (< 4 relays): still prefer strictly disjoint relays
        // whenever possible before falling back.
        if !candidates.is_empty() {
            candidates.shuffle(rng);
            candidates.sort_by_key(last);
            candidates.truncate(count.min(candidates.len()));
            return Ok(candidates);
        }

        let mut fallback = self.relays.clone();
        fallback.shuffle(rng);
        fallback.sort_by_key(last);
        fallback.truncate(count.min(fallback.len()));
        Ok(fallback)
    }

    /// Verify the strict `tx_relays ∩ rx_relays == ∅` invariant whenever this topology
    /// contains `>= 4` relays.
    pub fn verify_disjoint(&self, tx: &[RelayId], rx: &[RelayId]) -> Result<(), TransportError> {
        if self.relays.len() < 4 {
            return Ok(());
        }
        let tx_set: HashSet<RelayId> = tx.iter().copied().collect();
        if rx.iter().any(|r| tx_set.contains(r)) {
            return Err(TransportError::PathsNotDisjoint);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use core_crypto::IdentityKeypair;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use super::*;

    fn sample_topology(n: usize) -> EpochTopology {
        let relays = (0..n)
            .map(|i| RelayDescriptor {
                relay_id: RelayId::from_bytes([(i as u8) + 1; 32]),
                address: MixnetAddress::new(format!("nym-relay-{i}.example")),
            })
            .collect();
        EpochTopology::new(7, EpochSeed::from_bytes([0x42u8; 32]), relays).expect("topology")
    }

    #[test]
    fn from_unsigned_applies_explicit_pow_params_and_defaults() {
        let relays = vec![RelayDescriptor {
            relay_id: RelayId::from_bytes([0x11; 32]),
            address: MixnetAddress::new("nym-unsigned.example"),
        }];
        let seed = EpochSeed::from_bytes([0x42; 32]);
        let explicit = EpochTopology::from_unsigned(9, seed, relays.clone(), 90, 1_700_000_000, 12)
            .expect("unsigned");
        assert_eq!(explicit.epoch_id(), 9);
        assert_eq!(explicit.pow_bucket_secs(), 90);
        assert_eq!(explicit.initial_time_secs(), 1_700_000_000);
        assert_eq!(explicit.default_pow_bits(), 12);

        let defaults =
            EpochTopology::from_unsigned_with_defaults(9, seed, relays).expect("defaults");
        assert_eq!(defaults.pow_bucket_secs(), DEFAULT_UNSIGNED_POW_BUCKET_SECS);
        assert_eq!(
            defaults.initial_time_secs(),
            DEFAULT_UNSIGNED_INITIAL_TIME_SECS
        );
        assert_eq!(defaults.default_pow_bits(), DEFAULT_UNSIGNED_POW_BITS);
    }

    #[test]
    fn hrw_discovery_is_deterministic_and_independent_of_input_order() {
        let mut rng = StdRng::seed_from_u64(1);
        let peer = IdentityKeypair::generate(&mut rng);
        let seed = EpochSeed::from_bytes([0x99u8; 32]);

        let relays_fwd: Vec<RelayDescriptor> = (1u8..=8)
            .map(|i| RelayDescriptor {
                relay_id: RelayId::from_bytes([i; 32]),
                address: MixnetAddress::new(format!("r-{i}")),
            })
            .collect();
        let mut relays_rev = relays_fwd.clone();
        relays_rev.reverse();

        let t1 = EpochTopology::new(3, seed, relays_fwd).expect("t1");
        let t2 = EpochTopology::new(3, seed, relays_rev).expect("t2");

        let (b1, nodes1) = t1.rendezvous_nodes(&peer.peer_id(), 3).expect("hrw1");
        let (b2, nodes2) = t2.rendezvous_nodes(&peer.peer_id(), 3).expect("hrw2");

        assert_eq!(b1, b2);
        assert_eq!(nodes1, nodes2);
        assert_eq!(nodes1.len(), 3);
    }

    #[test]
    fn strict_disjoint_selection_enforced_for_4_or_more_relays() {
        let topo = sample_topology(6);
        let mut rng = StdRng::seed_from_u64(77);

        let rx = topo
            .select_disjoint_relays(2, &HashSet::new(), &mut rng)
            .expect("rx");
        let rx_ids: HashSet<RelayId> = rx.iter().map(|r| r.relay_id).collect();
        assert_eq!(rx_ids.len(), 2);

        let tx = topo
            .select_disjoint_relays(2, &rx_ids, &mut rng)
            .expect("tx");
        let tx_ids: Vec<RelayId> = tx.iter().map(|r| r.relay_id).collect();
        let rx_vec: Vec<RelayId> = rx.iter().map(|r| r.relay_id).collect();

        assert!(topo.verify_disjoint(&tx_ids, &rx_vec).is_ok());

        // Overlapping set must fail verify_disjoint.
        assert!(matches!(
            topo.verify_disjoint(&tx_ids, &tx_ids),
            Err(TransportError::PathsNotDisjoint)
        ));

        // Asking for more disjoint relays than remain must error instead of overlapping.
        let excluded_five: HashSet<RelayId> =
            topo.relays()[..5].iter().map(|r| r.relay_id).collect();
        assert!(matches!(
            topo.select_disjoint_relays(2, &excluded_five, &mut rng),
            Err(TransportError::InsufficientDisjointRelays {
                needed: 2,
                available: 1
            })
        ));
    }
}
