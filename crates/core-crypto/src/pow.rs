use serde::{Deserialize, Serialize};

use crate::blinding::EpochSeed;
use crate::error::CryptoError;
use crate::identity::RelayId;

const POW_CHALLENGE_DOMAIN: &str = "nym-blind-transport/v1/relay-pow-challenge";
const POW_HASH_DOMAIN: &str = "nym-blind-transport/v1/relay-pow-digest";

/// Maximum supported PoW leading-zero difficulty in bits.
pub const MAX_POW_DIFFICULTY_BITS: u8 = 64;

/// Proof-of-Work solution attached to relay admission requests (`OpenChannel`,
/// `OpenIntro`, `DepositWakeCapsule`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PowSolution {
    /// Winning 64-bit nonce.
    pub nonce: u64,
    /// Difficulty target (leading zero bits) this solution claims to satisfy.
    pub difficulty_bits: u8,
}

/// Adaptive PoW policy used by blind relays to scale admission cost with RAM occupancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowPolicy {
    /// Baseline difficulty when relay occupancy is at or below `ramp_start_percent`.
    pub base_bits: u8,
    /// Maximum difficulty when relay occupancy reaches 100%.
    pub max_bits: u8,
    /// Occupancy percentage (0..=100) at which difficulty begins ramping up.
    pub ramp_start_percent: u8,
}

impl Default for PowPolicy {
    fn default() -> Self {
        Self {
            base_bits: 10,
            max_bits: 22,
            ramp_start_percent: 50,
        }
    }
}

impl PowPolicy {
    /// Compute the required leading-zero difficulty bits for the current relay occupancy.
    pub fn difficulty_for_occupancy(&self, active: usize, capacity: usize) -> u8 {
        let base = self.base_bits.min(MAX_POW_DIFFICULTY_BITS);
        let max = self.max_bits.min(MAX_POW_DIFFICULTY_BITS).max(base);
        if capacity == 0 || active >= capacity {
            return max;
        }
        let ramp_start = u128::from(self.ramp_start_percent.min(100));
        let occupancy_pct = (active as u128).saturating_mul(100) / (capacity as u128);
        if occupancy_pct <= ramp_start {
            return base;
        }
        let span = 100u128.saturating_sub(ramp_start).max(1);
        let progress = occupancy_pct - ramp_start;
        let delta = u128::from(max - base);
        let added = (progress.saturating_mul(delta) + span / 2) / span;
        base.saturating_add(added as u8).min(max)
    }
}

/// Deterministically derive a stateless PoW challenge for a relay and time bucket.
///
/// Clients and relays can compute the same challenge offline without an extra
/// mixnet round-trip.
pub fn derive_pow_challenge(
    relay_id: &RelayId,
    epoch_seed: &EpochSeed,
    time_bucket: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(POW_CHALLENGE_DOMAIN);
    hasher.update(relay_id.as_bytes());
    hasher.update(epoch_seed.as_bytes());
    hasher.update(&time_bucket.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Compute the BLAKE3 PoW digest for `(challenge, binding, nonce)`.
pub fn pow_digest(challenge: &[u8; 32], binding: &[u8], nonce: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(POW_HASH_DOMAIN);
    hasher.update(challenge);
    hasher.update(&(binding.len() as u64).to_le_bytes());
    hasher.update(binding);
    hasher.update(&nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Count the number of leading zero bits in a 32-byte digest (0..=256).
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut total = 0u32;
    for &byte in digest {
        if byte == 0 {
            total += 8;
        } else {
            total += byte.leading_zeros();
            break;
        }
    }
    total
}

/// Solve a Hashcash-style BLAKE3 Proof-of-Work puzzle.
///
/// Searches `nonce` starting at 0 up to `max_iterations` for a digest with at
/// least `difficulty_bits` leading zero bits.
pub fn solve_pow(
    challenge: &[u8; 32],
    binding: &[u8],
    difficulty_bits: u8,
    max_iterations: u64,
) -> Result<PowSolution, CryptoError> {
    if difficulty_bits > MAX_POW_DIFFICULTY_BITS {
        return Err(CryptoError::InvalidPowDifficulty {
            bits: difficulty_bits,
            max: MAX_POW_DIFFICULTY_BITS,
        });
    }
    let target = u32::from(difficulty_bits);
    for nonce in 0..max_iterations {
        let digest = pow_digest(challenge, binding, nonce);
        if leading_zero_bits(&digest) >= target {
            return Ok(PowSolution {
                nonce,
                difficulty_bits,
            });
        }
    }
    Err(CryptoError::PowExhausted)
}

/// Verify that `solution` satisfies at least `min_difficulty_bits` (and its own
/// claimed `solution.difficulty_bits`) for `(challenge, binding)`.
pub fn verify_pow(
    challenge: &[u8; 32],
    binding: &[u8],
    min_difficulty_bits: u8,
    solution: &PowSolution,
) -> Result<(), CryptoError> {
    if min_difficulty_bits > MAX_POW_DIFFICULTY_BITS {
        return Err(CryptoError::InvalidPowDifficulty {
            bits: min_difficulty_bits,
            max: MAX_POW_DIFFICULTY_BITS,
        });
    }
    if solution.difficulty_bits < min_difficulty_bits
        || solution.difficulty_bits > MAX_POW_DIFFICULTY_BITS
    {
        return Err(CryptoError::PowVerificationFailed);
    }
    let digest = pow_digest(challenge, binding, solution.nonce);
    let required = u32::from(solution.difficulty_bits.max(min_difficulty_bits));
    if leading_zero_bits(&digest) >= required {
        Ok(())
    } else {
        Err(CryptoError::PowVerificationFailed)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn leading_zero_bits_edge_cases() {
        assert_eq!(leading_zero_bits(&[0u8; 32]), 256);

        let mut d = [0u8; 32];
        d[0] = 0x80;
        assert_eq!(leading_zero_bits(&d), 0);

        d[0] = 0x01;
        assert_eq!(leading_zero_bits(&d), 7);

        d[0] = 0x00;
        d[1] = 0x80;
        assert_eq!(leading_zero_bits(&d), 8);

        d[1] = 0x0F;
        assert_eq!(leading_zero_bits(&d), 12);

        d[1] = 0x00;
        d[2] = 0x01;
        assert_eq!(leading_zero_bits(&d), 23);
    }

    #[test]
    fn solve_and_verify_pow_roundtrip() {
        let relay = RelayId::from_bytes([0xAAu8; 32]);
        let seed = EpochSeed::from_bytes([0xBBu8; 32]);
        let challenge = derive_pow_challenge(&relay, &seed, 1234);
        let binding = b"open-channel:token-xyz";

        let sol = solve_pow(&challenge, binding, 12, 1_000_000).expect("solve 12-bit PoW");
        assert!(verify_pow(&challenge, binding, 12, &sol).is_ok());
        assert!(verify_pow(&challenge, binding, 8, &sol).is_ok());

        // Fails if binding is modified.
        assert!(verify_pow(&challenge, b"other-binding", 12, &sol).is_err());
        // Fails if min difficulty exceeds solution's claimed difficulty.
        assert!(verify_pow(&challenge, binding, 13, &sol).is_err());
        // Fails if nonce is tampered (unless coincidental collision — check claimed higher).
        let fake = PowSolution {
            nonce: sol.nonce,
            difficulty_bits: 60,
        };
        assert!(verify_pow(&challenge, binding, 12, &fake).is_err());
    }

    #[test]
    fn adaptive_policy_ramps_monotonically() {
        let policy = PowPolicy {
            base_bits: 10,
            max_bits: 22,
            ramp_start_percent: 50,
        };
        assert_eq!(policy.difficulty_for_occupancy(0, 1000), 10);
        assert_eq!(policy.difficulty_for_occupancy(500, 1000), 10);
        assert_eq!(policy.difficulty_for_occupancy(750, 1000), 16);
        assert_eq!(policy.difficulty_for_occupancy(1000, 1000), 22);
        assert_eq!(policy.difficulty_for_occupancy(1500, 1000), 22);
        assert_eq!(policy.difficulty_for_occupancy(0, 0), 22);

        let mut prev = 0u8;
        for active in (0..=1000).step_by(25) {
            let bits = policy.difficulty_for_occupancy(active, 1000);
            assert!(bits >= prev);
            prev = bits;
        }
    }
}
