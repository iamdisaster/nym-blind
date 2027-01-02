//! Channel lease lifetime: replenished channels stay open, abandoned ones expire.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use core_crypto::{derive_pow_challenge, solve_pow, EpochSeed, RelayId, RendezvousToken};
use mixnet_adapter::{BlindRelayEndpoint, LoopbackMixnet, MixnetBackend, MixnetClient};
use wire::{close_channel_commit, open_channel_pow_binding, RelayMessage};

use crate::{BlindRelay, RelayConfig};

const LEASE: Duration = Duration::from_millis(600);
const TTL_SECS: u32 = 600;
const SECRET: [u8; 32] = [0x44; 32];

struct Harness {
    relay: BlindRelay,
    endpoint: Arc<dyn BlindRelayEndpoint>,
    client: Arc<dyn MixnetClient>,
}

impl Harness {
    /// A relay that caps every lease at [`LEASE`], with one channel open under `token`.
    async fn with_open_channel(token: RendezvousToken) -> Self {
        let mixnet = LoopbackMixnet::new();
        let relay_id = RelayId::from_bytes([0xB2; 32]);
        let seed = EpochSeed::from_bytes([0x33; 32]);
        let endpoint = mixnet
            .spawn_relay_endpoint(relay_id)
            .await
            .expect("loopback relay");
        let mut cfg = RelayConfig::new(relay_id, 1, seed);
        cfg.max_channel_ttl = LEASE;
        let relay = BlindRelay::new(cfg, Arc::clone(&endpoint));
        let client = mixnet.spawn_client(None).await.expect("loopback client");
        let mut harness = Self {
            relay,
            endpoint,
            client,
        };

        let close_commit = close_channel_commit(&SECRET);
        let bucket = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            / 60;
        let pow = solve_pow(
            &derive_pow_challenge(&relay_id, &seed, bucket),
            &open_channel_pow_binding(&token, &close_commit, TTL_SECS),
            8,
            1_000_000,
        )
        .expect("pow");
        let ack = harness
            .roundtrip(
                RelayMessage::OpenChannel {
                    token,
                    close_commit,
                    ttl_secs: TTL_SECS,
                    pow,
                },
                5,
            )
            .await;
        assert!(
            matches!(ack, RelayMessage::OpenChannelAck { accepted: true, .. }),
            "{ack:?}"
        );
        harness
    }

    async fn roundtrip(&mut self, msg: RelayMessage, surbs: u16) -> RelayMessage {
        self.client
            .send_anonymous(
                &self.endpoint.relay_address(),
                msg.encode().expect("encode"),
                surbs,
            )
            .await
            .expect("send");
        let packet = self.endpoint.recv_blind().await.expect("recv_blind");
        self.relay.handle_packet(packet).await;
        let raw = tokio::time::timeout(Duration::from_secs(2), self.client.recv())
            .await
            .expect("ack timeout")
            .expect("ack");
        RelayMessage::decode(&raw).expect("decode ack")
    }

    /// Adds one SURB and returns how many the relay reports for the channel.
    async fn replenish(&mut self, token: RendezvousToken) -> u16 {
        self.replenish_with(token, SECRET).await
    }

    async fn replenish_with(&mut self, token: RendezvousToken, close_secret: [u8; 32]) -> u16 {
        match self
            .roundtrip(
                RelayMessage::ReplenishSurbs {
                    token,
                    close_secret,
                    surb_count: 1,
                },
                2,
            )
            .await
        {
            RelayMessage::ReplenishSurbsAck {
                remaining_surbs, ..
            } => remaining_surbs,
            other => panic!("unexpected ack {other:?}"),
        }
    }
}

#[tokio::test]
async fn replenished_channel_outlives_its_first_lease() {
    let token = RendezvousToken::from_bytes([0x55; 32]);
    let mut harness = Harness::with_open_channel(token).await;

    // Three leases long, with a replenishment in every half lease.
    for round in 1..=6u16 {
        tokio::time::sleep(LEASE / 2).await;
        assert_eq!(
            harness.replenish(token).await,
            4 + round,
            "channel was lost in round {round}"
        );
    }
}

#[tokio::test]
async fn channel_without_replenishment_still_expires() {
    let token = RendezvousToken::from_bytes([0x66; 32]);
    let mut harness = Harness::with_open_channel(token).await;

    tokio::time::sleep(LEASE / 2).await;
    assert_eq!(harness.replenish(token).await, 5);
    tokio::time::sleep(LEASE + LEASE / 4).await;
    assert_eq!(harness.replenish(token).await, 0);
}

#[tokio::test]
async fn only_the_owner_can_replenish_a_channel() {
    let token = RendezvousToken::from_bytes([0x77; 32]);
    let mut harness = Harness::with_open_channel(token).await;

    // The other peer knows the token, but not the secret. It adds nothing and learns nothing.
    for _ in 0..3 {
        assert_eq!(harness.replenish_with(token, [0x45; 32]).await, 0);
    }
    assert_eq!(harness.replenish(token).await, 5);

    // It cannot keep an abandoned channel open either.
    tokio::time::sleep(LEASE * 2 / 3).await;
    assert_eq!(harness.replenish_with(token, [0x45; 32]).await, 0);
    tokio::time::sleep(LEASE * 2 / 3).await;
    assert_eq!(harness.replenish(token).await, 0);
}
