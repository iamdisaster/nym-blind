#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use core_crypto::{
    derive_pow_challenge, solve_pow, EpochSeed, IdentityKeypair, RelayId, RendezvousToken,
};
use mixnet_adapter::{MixnetBackend, NymSdkBackend, NymSdkBackendConfig};
use rand::rngs::OsRng;
use rand::RngCore;
use relay::{BlindRelay, RelayConfig};
use wire::{
    close_channel_commit, deposit_wake_pow_binding, open_channel_pow_binding,
    poll_wake_signing_bytes, FixedFrameType, FixedWireFrame, IntroDescriptor, RelayMessage,
    RelayPathSpec, TrafficProfile, WakeCapsule, WIRE_PROTOCOL_VERSION,
};

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

#[tokio::test]
#[ignore = "requires live Nym mixnet network"]
async fn live_nym_blind_relay_splice_and_wake_capsule_roundtrip() {
    let backend: Arc<dyn MixnetBackend> = NymSdkBackend::new(NymSdkBackendConfig::default());

    let epoch_id = 1u64;
    let mut seed_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut seed_bytes);
    let epoch_seed = EpochSeed::from_bytes(seed_bytes);

    let mut rid_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut rid_bytes);
    let relay_id = RelayId::from_bytes(rid_bytes);

    let relay_ep = backend
        .spawn_relay_endpoint(relay_id)
        .await
        .expect("spawn live Nym relay endpoint");
    let relay_cfg = RelayConfig::new(relay_id, epoch_id, epoch_seed);
    let relay_handle = BlindRelay::spawn(relay_cfg, relay_ep);
    let relay_addr = relay_handle.relay_address();

    let (anna_res, john_res) = tokio::join!(backend.spawn_client(None), backend.spawn_client(None));
    let anna_client = anna_res.expect("spawn Anna Nym client");
    let john_client = john_res.expect("spawn John Nym client");

    // 1. John opens a blind splicing channel with authenticated close_commit + PoW.
    let token = RendezvousToken::random(&mut OsRng);
    let mut close_secret = [0u8; 32];
    OsRng.fill_bytes(&mut close_secret);
    let close_commit = close_channel_commit(&close_secret);
    let ttl_secs = 300u32;

    let now_bucket = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 60)
        .unwrap_or(0);
    let challenge = derive_pow_challenge(&relay_id, &epoch_seed, now_bucket);
    let binding = open_channel_pow_binding(&token, &close_commit, ttl_secs);
    let pow = solve_pow(&challenge, &binding, 8, 5_000_000).expect("solve channel PoW");

    let open_msg = RelayMessage::OpenChannel {
        token,
        close_commit,
        ttl_secs,
        pow,
    };
    john_client
        .send_anonymous(&relay_addr, open_msg.encode().expect("encode"), 6)
        .await
        .expect("send OpenChannel");

    let raw_ack = tokio::time::timeout(Duration::from_secs(30), john_client.recv())
        .await
        .expect("OpenChannel ack timeout")
        .expect("recv OpenChannel ack");
    match RelayMessage::decode(&raw_ack).expect("decode ack") {
        RelayMessage::OpenChannelAck {
            token: t, accepted, ..
        } => {
            assert_eq!(t, token);
            assert!(accepted);
        }
        other => panic!("expected OpenChannelAck, got {other:?}"),
    }

    // 2. Anna anonymously forwards a 2048-byte FixedWireFrame through the blind relay to John.
    let frame = FixedWireFrame::pack_handshake(b"live-nym-blind-splice-check", &mut OsRng)
        .expect("fixed wire frame");
    assert_eq!(frame.frame_type(), FixedFrameType::NoiseHandshake);
    let fwd = RelayMessage::ForwardCell {
        token,
        frame: frame.clone(),
    };
    anna_client
        .send_anonymous(&relay_addr, fwd.encode().expect("encode fwd"), 0)
        .await
        .expect("send ForwardCell");

    let raw_delivered = tokio::time::timeout(Duration::from_secs(30), john_client.recv())
        .await
        .expect("ForwardCell timeout")
        .expect("recv ForwardCell");
    match RelayMessage::decode(&raw_delivered).expect("decode ForwardCell") {
        RelayMessage::ForwardCell {
            token: t,
            frame: delivered,
        } => {
            assert_eq!(t, token);
            assert_eq!(delivered.as_bytes(), frame.as_bytes());
        }
        other => panic!("expected ForwardCell, got {other:?}"),
    }

    // 3. Anna deposits an encrypted WakeCapsule for John; John polls it with his blinded key.
    let anna_id = IdentityKeypair::generate(&mut OsRng);
    let john_id = IdentityKeypair::generate(&mut OsRng);
    let john_blinded_kp = john_id
        .derive_blinded(epoch_id, &epoch_seed)
        .expect("blinded kp");
    let john_blinded_id = john_blinded_kp.blinded_peer_id();

    let intro = IntroDescriptor {
        version: WIRE_PROTOCOL_VERSION,
        initiator_peer_id: anna_id.peer_id(),
        session_id: [7u8; 16],
        epoch_id,
        issued_at_secs: unix_now(),
        return_paths: vec![RelayPathSpec {
            path_id: 1,
            relay_id,
            token,
            initial_surb_credit: 16,
            generation: 1,
        }],
        traffic_profile: TrafficProfile::default_elastic_bulk(),
        alpn: b"live-wake-test".to_vec(),
    };
    let capsule = WakeCapsule::seal_intro(
        &anna_id,
        &john_id.peer_id(),
        epoch_id,
        john_blinded_id,
        [9u8; 16],
        120,
        &intro,
    )
    .expect("seal WakeCapsule");

    let wake_binding = deposit_wake_pow_binding(&capsule);
    let wake_pow = solve_pow(&challenge, &wake_binding, 8, 5_000_000).expect("wake PoW");
    let deposit_msg = RelayMessage::DepositWakeCapsule {
        request_id: [3; 16],
        capsule,
        pow: wake_pow,
    };
    anna_client
        .send_anonymous(
            &relay_addr,
            deposit_msg.encode().expect("encode deposit"),
            2,
        )
        .await
        .expect("send DepositWakeCapsule");

    let raw_dep_ack = tokio::time::timeout(Duration::from_secs(30), anna_client.recv())
        .await
        .expect("DepositWakeCapsule ack timeout")
        .expect("recv deposit ack");
    assert!(matches!(
        RelayMessage::decode(&raw_dep_ack).expect("decode deposit ack"),
        RelayMessage::DepositWakeAck { accepted: true, .. }
    ));

    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let timestamp_secs = unix_now();
    let poll_sig = john_blinded_kp
        .sign(&poll_wake_signing_bytes(
            &relay_id,
            &john_blinded_id,
            epoch_id,
            timestamp_secs,
            &nonce,
        ))
        .expect("sign poll");
    let poll_msg = RelayMessage::PollWakeCapsules {
        blinded_target: john_blinded_id,
        epoch_id,
        timestamp_secs,
        nonce,
        signature: poll_sig,
    };
    john_client
        .send_anonymous(&relay_addr, poll_msg.encode().expect("encode poll"), 2)
        .await
        .expect("send PollWakeCapsules");

    let raw_poll_resp = tokio::time::timeout(Duration::from_secs(30), john_client.recv())
        .await
        .expect("PollWakeCapsules response timeout")
        .expect("recv poll resp");
    match RelayMessage::decode(&raw_poll_resp).expect("decode poll resp") {
        RelayMessage::PollWakeResponse {
            request_id,
            capsules,
        } => {
            assert_eq!(request_id, nonce);
            assert_eq!(capsules.len(), 1);
            let opened_intro = capsules[0].open_intro(&john_id).expect("open WakeCapsule");
            assert_eq!(opened_intro.initiator_peer_id, anna_id.peer_id());
            assert_eq!(opened_intro.alpn, b"live-wake-test");
        }
        other => panic!("expected PollWakeResponse, got {other:?}"),
    }

    // 4. Close channel cleanly via close_secret.
    let close_msg = RelayMessage::CloseChannel {
        token,
        close_secret,
    };
    john_client
        .send_anonymous(&relay_addr, close_msg.encode().expect("encode close"), 0)
        .await
        .expect("send CloseChannel");

    let _ = anna_client.close().await;
    let _ = john_client.close().await;
    let stats = relay_handle.shutdown().await;
    assert_eq!(stats.channels_opened, 1);
    assert_eq!(stats.cells_forwarded, 1);
}
