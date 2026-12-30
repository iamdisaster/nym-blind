#![allow(clippy::expect_used, clippy::unwrap_used)]

use core_crypto::{
    derive_pow_challenge, pad_random, pad_zero, solve_pow, unpad_random, unpad_zero, verify_pow,
    EpochSeed, IdentityKeypair, NoiseHandshake, PowPolicy, RelayId, ReplayWindow,
};
use proptest::prelude::*;
use rand::rngs::StdRng;
use rand::SeedableRng;
use x25519_dalek::PublicKey as X25519PublicKey;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_epoch_blinding_consistency_and_unlinkability(
        secret in any::<[u8; 32]>(),
        epoch_id in any::<u64>(),
        seed_bytes in any::<[u8; 32]>(),
        msg in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let id = IdentityKeypair::from_secret_bytes(secret);
        let seed = EpochSeed::from_bytes(seed_bytes);

        // X25519 birational map must match derived public key for every possible seed.
        let x_pub_from_secret = X25519PublicKey::from(&id.to_x25519_secret());
        let x_pub_mapped = id.peer_id().to_x25519_public();
        prop_assert_eq!(x_pub_from_secret.as_bytes(), x_pub_mapped.as_bytes());

        // Public blinding must equal private blinding's public key.
        let peer_id = id.peer_id();
        let pub_blinded = peer_id.derive_blinded(epoch_id, &seed).expect("pub blind");
        let priv_blinded = id.derive_blinded(epoch_id, &seed).expect("priv blind");
        prop_assert_eq!(pub_blinded, priv_blinded.blinded_peer_id());
        prop_assert_ne!(pub_blinded.as_bytes(), peer_id.as_bytes());

        // Blinded signatures verify under BlindedPeerId, never under PeerId or next epoch.
        let sig = priv_blinded.sign(&msg).expect("sign");
        prop_assert!(pub_blinded.verify(&msg, &sig).is_ok());
        prop_assert!(id.peer_id().verify(&msg, &sig).is_err());

        let other_epoch = id.peer_id().derive_blinded(epoch_id.wrapping_add(1), &seed).expect("other");
        prop_assert_ne!(pub_blinded, other_epoch);
        prop_assert!(other_epoch.verify(&msg, &sig).is_err());
    }

    #[test]
    fn prop_zero_and_random_padding_exact_size_and_roundtrip(
        payload in prop::collection::vec(any::<u8>(), 0..=2020),
        rng_seed in any::<[u8; 32]>(),
        flip_offset in 0usize..2022,
    ) {
        let block_size = 2022;
        let padded = pad_zero(&payload, block_size).expect("pad_zero");
        prop_assert_eq!(padded.len(), block_size);
        prop_assert_eq!(unpad_zero(&padded, block_size).expect("unpad_zero"), payload.as_slice());

        // Corrupting any byte in the zero-padding tail must fail unpad_zero.
        let tail_start = 2 + payload.len();
        if tail_start < block_size {
            let tail_len = block_size - tail_start;
            let idx = tail_start + (flip_offset % tail_len);
            let mut corrupted = padded.clone();
            corrupted[idx] ^= 0x01;
            prop_assert!(unpad_zero(&corrupted, block_size).is_err());
        }

        let mut rng = StdRng::from_seed(rng_seed);
        let rand_padded = pad_random(&payload, block_size, &mut rng).expect("pad_random");
        prop_assert_eq!(rand_padded.len(), block_size);
        prop_assert_eq!(
            unpad_random(&rand_padded, block_size).expect("unpad_random"),
            payload.as_slice()
        );
    }

    #[test]
    fn prop_pow_solve_verify_and_adaptive_monotonicity(
        relay_bytes in any::<[u8; 32]>(),
        seed_bytes in any::<[u8; 32]>(),
        bucket in any::<u64>(),
        binding in prop::collection::vec(any::<u8>(), 0..128),
        bits in 0u8..=10,
        base_bits in 0u8..=16,
        extra_bits in 0u8..=16,
        ramp_start in 0u8..=100,
        capacity in 1usize..=5000,
    ) {
        let challenge = derive_pow_challenge(
            &RelayId::from_bytes(relay_bytes),
            &EpochSeed::from_bytes(seed_bytes),
            bucket,
        );
        let sol = solve_pow(&challenge, &binding, bits, 100_000).expect("solve pow");
        prop_assert!(verify_pow(&challenge, &binding, bits, &sol).is_ok());

        let policy = PowPolicy {
            base_bits,
            max_bits: base_bits + extra_bits,
            ramp_start_percent: ramp_start,
        };
        let d_empty = policy.difficulty_for_occupancy(0, capacity);
        let d_half = policy.difficulty_for_occupancy(capacity / 2, capacity);
        let d_full = policy.difficulty_for_occupancy(capacity, capacity);
        prop_assert_eq!(d_empty, base_bits);
        prop_assert!(d_empty <= d_half);
        prop_assert!(d_half <= d_full);
        prop_assert_eq!(d_full, base_bits + extra_bits);
    }

    #[test]
    fn prop_noise_out_of_order_delivery_and_replay_rejection(
        seed_a in any::<[u8; 32]>(),
        seed_b in any::<[u8; 32]>(),
        payloads in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..128), 1..24),
        shuffle_seed in any::<u64>(),
    ) {
        let alice = IdentityKeypair::from_secret_bytes(seed_a);
        let bob = IdentityKeypair::from_secret_bytes(seed_b);

        let mut init = NoiseHandshake::new_ik_initiator(&alice, &bob.peer_id(), b"prop-ik").expect("init");
        let mut resp = NoiseHandshake::new_ik_responder(&bob, b"prop-ik").expect("resp");

        let m1 = init.write_message(b"m1").expect("m1");
        let _ = resp.read_message(&m1).expect("r1");
        let m2 = resp.write_message(b"m2").expect("m2");
        let _ = init.read_message(&m2).expect("r2");

        let mut a_sess = init.into_transport().expect("a");
        let mut b_sess = resp.into_transport().expect("b");

        let mut encrypted: Vec<(u64, Vec<u8>, Vec<u8>)> = payloads
            .into_iter()
            .map(|pt| {
                let (n, ct) = a_sess.encrypt(&pt).expect("enc");
                (n, ct, pt)
            })
            .collect();

        // Permute delivery order deterministically.
        use rand::seq::SliceRandom;
        let mut rng = StdRng::seed_from_u64(shuffle_seed);
        encrypted.shuffle(&mut rng);

        for (nonce, ct, expected_pt) in &encrypted {
            let pt = b_sess.decrypt(*nonce, ct).expect("decrypt out of order");
            prop_assert_eq!(&pt, expected_pt);
            // Immediate replay must be rejected.
            prop_assert!(b_sess.decrypt(*nonce, ct).is_err());
        }
    }

    #[test]
    fn prop_replay_window_accepts_each_unique_in_window_nonce_once(
        nonces in prop::collection::vec(0u64..1500, 1..64),
    ) {
        let mut w = ReplayWindow::new();
        let mut seen = std::collections::HashSet::new();
        for n in nonces {
            if seen.insert(n) {
                prop_assert!(w.accept(n).is_ok());
            } else {
                prop_assert!(w.accept(n).is_err());
            }
        }
    }
}
