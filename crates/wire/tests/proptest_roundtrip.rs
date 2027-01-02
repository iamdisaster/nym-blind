#![allow(clippy::expect_used, clippy::unwrap_used)]

use core_crypto::{
    EpochSeed, IdentityKeypair, NoiseHandshake, PowSolution, RelayId, RendezvousToken,
    SignatureBytes,
};
use proptest::prelude::*;
use rand::rngs::StdRng;
use rand::SeedableRng;
use wire::{
    ControlFrame, DataFlags, DataFrame, FecParityFrame, FixedWireFrame, IntroDescriptor,
    RelayMessage, RelayPathSpec, RelayRejectReason, SackBitmap, SessionFrame, SurbCreditHeader,
    TrafficProfile, WakeCapsule, FIXED_FRAME_SIZE, MAX_ALPN_LEN, MAX_DATA_PAYLOAD_SIZE,
    MAX_FEC_BLOCK_LEN, MAX_PATHS_PER_DIRECTION, MAX_WAKE_CAPSULE_SIZE, WIRE_PROTOCOL_VERSION,
};

fn arb_surb_credit() -> impl Strategy<Value = SurbCreditHeader> {
    (any::<u16>(), any::<u16>(), any::<u16>(), any::<u32>()).prop_map(
        |(path_id, remaining_surbs, requested_replenish, credit_seq)| SurbCreditHeader {
            path_id,
            remaining_surbs,
            requested_replenish,
            credit_seq,
        },
    )
}

fn arb_traffic_profile() -> impl Strategy<Value = TrafficProfile> {
    prop_oneof![
        (1u32..=10_000).prop_map(|interval_ms| TrafficProfile::ConstantRate { interval_ms }),
        (1u16..=4096, 1u16..=512).prop_map(|(max_in_flight, surb_batch_size)| {
            TrafficProfile::ElasticBulk {
                max_in_flight,
                surb_batch_size,
            }
        }),
    ]
}

fn arb_distinct_paths() -> impl Strategy<Value = Vec<RelayPathSpec>> {
    (1usize..=MAX_PATHS_PER_DIRECTION).prop_flat_map(|count| {
        prop::collection::vec((any::<[u8; 32]>(), any::<u16>(), any::<u32>()), count).prop_map(
            |items| {
                items
                    .into_iter()
                    .enumerate()
                    .map(|(i, (token_bytes, credit, gen))| {
                        let mut relay_bytes = [0u8; 32];
                        relay_bytes[0] = (i as u8) + 1;
                        relay_bytes[1..32].copy_from_slice(&token_bytes[1..32]);
                        RelayPathSpec {
                            path_id: (i as u16) + 1,
                            relay_id: RelayId::from_bytes(relay_bytes),
                            token: RendezvousToken::from_bytes(token_bytes),
                            initial_surb_credit: credit,
                            generation: gen,
                        }
                    })
                    .collect()
            },
        )
    })
}

fn arb_sack_bitmap() -> impl Strategy<Value = SackBitmap> {
    (any::<u64>(), any::<u64>()).prop_map(|(lo, hi)| SackBitmap::from_words([lo, hi]))
}

fn arb_data_flags() -> impl Strategy<Value = DataFlags> {
    (0u8..32).prop_map(|bits| DataFlags::from_bits(bits).expect("valid 5-bit flags"))
}

fn arb_fec_parity_frame() -> impl Strategy<Value = FecParityFrame> {
    (
        any::<u32>(),
        0u64..(u64::MAX - 32),
        arb_surb_credit(),
        prop::collection::vec(
            (0usize..=MAX_DATA_PAYLOAD_SIZE, any::<u8>(), prop::bool::ANY),
            2..=MAX_FEC_BLOCK_LEN,
        ),
    )
        .prop_map(|(stream_id, block_base_seq, surb_credit, specs)| {
            let owned: Vec<(DataFlags, Vec<u8>)> = specs
                .into_iter()
                .map(|(len, fill, is_fin)| {
                    let flags = if is_fin {
                        DataFlags::FIN.union(DataFlags::HEDGED)
                    } else {
                        DataFlags::NONE
                    };
                    (flags, vec![fill; len])
                })
                .collect();
            let refs: Vec<(DataFlags, &[u8])> =
                owned.iter().map(|(f, b)| (*f, b.as_slice())).collect();
            FecParityFrame::from_frames(stream_id, block_base_seq, surb_credit, &refs)
                .expect("valid FecParityFrame")
        })
}

fn arb_session_frame() -> impl Strategy<Value = SessionFrame> {
    prop_oneof![
        (
            any::<u32>(),
            any::<u64>(),
            any::<u64>(),
            arb_sack_bitmap(),
            arb_surb_credit(),
            arb_data_flags(),
            prop::collection::vec(any::<u8>(), 0..=MAX_DATA_PAYLOAD_SIZE),
        )
            .prop_map(
                |(stream_id, seq, ack_base, sack_bitmap, surb_credit, flags, payload)| {
                    SessionFrame::Data(DataFrame {
                        stream_id,
                        seq,
                        ack_base,
                        sack_bitmap,
                        surb_credit,
                        flags,
                        payload,
                    })
                }
            ),
        (
            any::<[u8; 16]>(),
            any::<[u8; 32]>(),
            arb_distinct_paths(),
            arb_traffic_profile(),
        )
            .prop_map(|(session_id, seed, return_paths, accepted_profile)| {
                let id = IdentityKeypair::from_secret_bytes(seed);
                SessionFrame::Control(ControlFrame::IntroAccept {
                    session_id,
                    responder_peer_id: id.peer_id(),
                    return_paths,
                    accepted_profile,
                })
            }),
        (
            any::<u32>(),
            any::<u64>(),
            arb_sack_bitmap(),
            arb_surb_credit()
        )
            .prop_map(|(stream_id, ack_base, sack_bitmap, surb_credit)| {
                SessionFrame::Control(ControlFrame::Ack {
                    stream_id,
                    ack_base,
                    sack_bitmap,
                    surb_credit,
                })
            }),
        (any::<u16>(), any::<u16>(), any::<u32>()).prop_map(
            |(path_id, added_surbs, credit_seq)| {
                SessionFrame::Control(ControlFrame::SurbReplenished {
                    path_id,
                    added_surbs,
                    credit_seq,
                })
            }
        ),
        (
            any::<u16>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<u16>(),
            any::<u32>(),
        )
            .prop_map(|(path_id, r, t, credit, generation)| {
                SessionFrame::Control(ControlFrame::PathOffer {
                    path: RelayPathSpec {
                        path_id,
                        relay_id: RelayId::from_bytes(r),
                        token: RendezvousToken::from_bytes(t),
                        initial_surb_credit: credit,
                        generation,
                    },
                })
            }),
        (any::<u16>(), any::<u32>()).prop_map(|(path_id, generation)| {
            SessionFrame::Control(ControlFrame::PathReady {
                path_id,
                generation,
            })
        }),
        (any::<u16>(), any::<u32>()).prop_map(|(path_id, generation)| {
            SessionFrame::Control(ControlFrame::PathDrain {
                path_id,
                generation,
            })
        }),
        any::<u16>()
            .prop_map(|path_id| SessionFrame::Control(ControlFrame::PathClosed { path_id })),
        (any::<u32>(), arb_traffic_profile()).prop_map(|(stream_id, profile)| {
            SessionFrame::Control(ControlFrame::ProfileUpdate { stream_id, profile })
        }),
        prop::option::of(arb_surb_credit()).prop_map(|surb_credit| SessionFrame::Control(
            ControlFrame::DummyPadding { surb_credit }
        )),
        any::<u16>().prop_map(
            |reason_code| SessionFrame::Control(ControlFrame::CloseSession { reason_code })
        ),
        arb_fec_parity_frame().prop_map(|p| SessionFrame::Control(ControlFrame::FecParity(p))),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_session_frame_roundtrip_and_exact_1544_byte_encrypted_wire(
        frame in arb_session_frame(),
    ) {
        // Plaintext bounded postcard roundtrip.
        let raw = frame.encode_bounded().expect("encode_bounded");
        let decoded = SessionFrame::decode_bounded(&raw).expect("decode_bounded");
        prop_assert_eq!(&decoded, &frame);

        // Encrypted FixedWireFrame roundtrip MUST always be exactly FIXED_FRAME_SIZE (1544 bytes).
        let alice = IdentityKeypair::from_secret_bytes([0x11u8; 32]);
        let bob = IdentityKeypair::from_secret_bytes([0x22u8; 32]);
        let mut init = NoiseHandshake::new_ik_initiator(&alice, &bob.peer_id(), b"prop-wire").expect("init");
        let mut resp = NoiseHandshake::new_ik_responder(&bob, b"prop-wire").expect("resp");
        let m1 = init.write_message(b"").expect("m1");
        let _ = resp.read_message(&m1).expect("r1");
        let m2 = resp.write_message(b"").expect("m2");
        let _ = init.read_message(&m2).expect("r2");
        let mut a_sess = init.into_transport().expect("a");
        let mut b_sess = resp.into_transport().expect("b");

        let wire = FixedWireFrame::seal_session_frame(&mut a_sess, &frame).expect("seal");
        prop_assert_eq!(wire.as_bytes().len(), FIXED_FRAME_SIZE);

        let reparsed = FixedWireFrame::from_bytes(wire.as_bytes()).expect("from_bytes");
        let opened = reparsed.open_session_frame(&mut b_sess).expect("open");
        prop_assert_eq!(opened, frame);
    }

    #[test]
    fn prop_intro_and_wake_capsule_roundtrip_within_4kb(
        sender_seed in any::<[u8; 32]>(),
        recipient_seed in any::<[u8; 32]>(),
        epoch_seed_bytes in any::<[u8; 32]>(),
        epoch_id in any::<u64>(),
        issued_at_secs in any::<u64>(),
        session_id in any::<[u8; 16]>(),
        capsule_id in any::<[u8; 16]>(),
        ttl_secs in 1u32..=3600,
        return_paths in arb_distinct_paths(),
        traffic_profile in arb_traffic_profile(),
        alpn in prop::collection::vec(any::<u8>(), 0..=MAX_ALPN_LEN),
    ) {
        let sender = IdentityKeypair::from_secret_bytes(sender_seed);
        let recipient = IdentityKeypair::from_secret_bytes(recipient_seed);
        let epoch_seed = EpochSeed::from_bytes(epoch_seed_bytes);
        let blinded_target = recipient.peer_id().derive_blinded(epoch_id, &epoch_seed).expect("blinded");

        let intro = IntroDescriptor {
            version: WIRE_PROTOCOL_VERSION,
            initiator_peer_id: sender.peer_id(),
            session_id,
            epoch_id,
            issued_at_secs,
            return_paths,
            traffic_profile,
            alpn,
        };

        let intro_bytes = intro.encode().expect("intro encode");
        prop_assert_eq!(IntroDescriptor::decode(&intro_bytes).expect("intro decode"), intro.clone());

        let capsule = WakeCapsule::seal_intro(
            &sender,
            &recipient.peer_id(),
            epoch_id,
            blinded_target,
            capsule_id,
            ttl_secs,
            &intro,
        )
        .expect("seal_intro");

        let encoded = capsule.encode_bounded().expect("capsule encode");
        prop_assert!(encoded.len() <= MAX_WAKE_CAPSULE_SIZE);

        // Neither peer's raw PeerId may appear in plaintext on the wire.
        prop_assert!(!encoded.windows(32).any(|w| w == sender.peer_id().as_bytes()));
        prop_assert!(!encoded.windows(32).any(|w| w == recipient.peer_id().as_bytes()));

        let decoded = WakeCapsule::decode_bounded(&encoded).expect("capsule decode");
        prop_assert_eq!(&decoded, &capsule);

        let opened = decoded.open_intro(&recipient).expect("open_intro");
        prop_assert_eq!(opened, intro);
    }

    #[test]
    fn prop_relay_message_roundtrip_and_trailing_byte_rejection(
        token_bytes in any::<[u8; 32]>(),
        close_commit in any::<[u8; 32]>(),
        ttl_secs in 1u32..=3600,
        nonce in any::<u64>(),
        difficulty_bits in 0u8..=32,
        hs_bytes in prop::collection::vec(any::<u8>(), 0..512),
        rng_seed in any::<[u8; 32]>(),
    ) {
        let token = RendezvousToken::from_bytes(token_bytes);
        let mut rng = StdRng::from_seed(rng_seed);
        let frame = FixedWireFrame::pack_handshake(&hs_bytes, &mut rng).expect("pack");
        let peer = IdentityKeypair::from_secret_bytes(close_commit);
        let blinded = peer
            .peer_id()
            .derive_blinded(1, &EpochSeed::from_bytes(token_bytes))
            .expect("b");

        let msgs = vec![
            RelayMessage::OpenChannel {
                token,
                close_commit,
                ttl_secs,
                pow: PowSolution {
                    nonce,
                    difficulty_bits,
                },
            },
            RelayMessage::OpenChannelAck {
                token,
                accepted: false,
                granted_ttl_secs: 0,
                current_difficulty_bits: 14,
                reject_reason: Some(RelayRejectReason::InsufficientPow),
            },
            RelayMessage::ReplenishSurbs {
                token,
                close_secret: close_commit,
                surb_count: 32,
            },
            RelayMessage::ForwardCell {
                token,
                frame: frame.clone(),
            },
            RelayMessage::CloseChannel {
                token,
                close_secret: close_commit,
            },
            RelayMessage::DeliverIntro {
                request_id: [0x5Bu8; 16],
                blinded_target: blinded,
                epoch_id: 1,
                frame: frame.clone(),
            },
            RelayMessage::IncomingIntro {
                epoch_id: 1,
                frame,
            },
            RelayMessage::PollWakeCapsules {
                blinded_target: blinded,
                epoch_id: 1,
                timestamp_secs: 1_700_000_000,
                nonce: [0x5Au8; 16],
                signature: SignatureBytes::from_bytes([0xCCu8; 64]),
            },
        ];

        for msg in msgs {
            let mut enc = msg.encode().expect("encode");
            let dec = RelayMessage::decode(&enc).expect("decode");
            prop_assert_eq!(dec, msg);

            // Trailing garbage byte must always be rejected.
            enc.push(0x42);
            prop_assert!(RelayMessage::decode(&enc).is_err());
        }
    }

    #[test]
    fn prop_decoders_never_panic_on_arbitrary_input(
        garbage in prop::collection::vec(any::<u8>(), 0..=5000),
    ) {
        let _ = FixedWireFrame::from_bytes(&garbage);
        let _ = SessionFrame::decode_bounded(&garbage);
        let _ = IntroDescriptor::decode(&garbage);
        let _ = WakeCapsule::decode_bounded(&garbage);
        let _ = RelayMessage::decode(&garbage);
    }
}
