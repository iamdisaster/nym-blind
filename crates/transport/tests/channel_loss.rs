//! A session whose relay channels are lost must recover or fail, never go silent.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use core_crypto::{EpochSeed, IdentityKeypair, PeerId, RelayId};
use mixnet_adapter::{BlindRelayEndpoint, LoopbackMixnet, MixnetBackend};
use rand::rngs::OsRng;
use relay::{BlindRelay, BlindRelayHandle, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use transport::{BlindEndpoint, BlindStream, EpochTopology, RelayDescriptor, TransportConfig};

const PEER_SILENCE: Duration = Duration::from_secs(3);
/// Upper bound for a session to recover or to report the loss.
const PATIENCE: Duration = Duration::from_secs(20);

fn config() -> TransportConfig {
    TransportConfig {
        peer_silence_timeout: PEER_SILENCE,
        surb_refresh_interval: Duration::from_millis(900),
        control_retry_interval: Duration::from_millis(100),
        dial_timeout: Duration::from_secs(4),
        initial_rto: Duration::from_millis(400),
        min_rto: Duration::from_millis(200),
        max_rto: Duration::from_millis(800),
        jitter_floor: Duration::from_millis(20),
        ack_delay: Duration::from_millis(20),
        path_drain_duration: Duration::from_millis(200),
        enable_wake_capsule_fallback: false,
        ..TransportConfig::default()
    }
}

struct Cluster {
    mixnet: LoopbackMixnet,
    topology: EpochTopology,
    relays: Vec<(Arc<dyn BlindRelayEndpoint>, BlindRelayHandle)>,
}

impl Cluster {
    /// Four relays, so no relay is spare.
    async fn new() -> Self {
        Self::with_relays(4).await
    }

    async fn with_relays(count: u8) -> Self {
        let mixnet = LoopbackMixnet::new();
        let seed = EpochSeed::from_bytes([0x66; 32]);
        let mut relays = Vec::new();
        for i in 1..=count {
            let id = RelayId::from_bytes([i; 32]);
            let endpoint = mixnet.spawn_relay_endpoint(id).await.expect("relay");
            let relay = BlindRelay::spawn(RelayConfig::new(id, 1, seed), Arc::clone(&endpoint));
            relays.push((endpoint, relay));
        }
        let descriptors = relays
            .iter()
            .map(|(_, r)| RelayDescriptor {
                relay_id: r.relay_id(),
                address: r.relay_address(),
            })
            .collect();
        let topology =
            EpochTopology::from_unsigned(1, seed, descriptors, 60, 0, 8).expect("topology");
        Self {
            mixnet,
            topology,
            relays,
        }
    }

    /// Restart relays under the same address. Every channel they held is forgotten.
    async fn restart(&mut self, ids: &[RelayId]) {
        for (endpoint, relay) in &mut self.relays {
            let id = relay.relay_id();
            if ids.contains(&id) {
                relay.signal_shutdown();
                let config = RelayConfig::new(id, 1, self.topology.epoch_seed());
                let fresh = BlindRelay::spawn(config, Arc::clone(endpoint));
                std::mem::replace(relay, fresh).shutdown().await;
            }
        }
    }

    async fn restart_all(&mut self) {
        let ids: Vec<RelayId> = self.relays.iter().map(|(_, r)| r.relay_id()).collect();
        self.restart(&ids).await;
    }

    async fn endpoint(&self) -> (BlindEndpoint, PeerId) {
        self.endpoint_with(config()).await
    }

    async fn endpoint_with(&self, config: TransportConfig) -> (BlindEndpoint, PeerId) {
        let identity = IdentityKeypair::generate(&mut OsRng);
        let peer_id = identity.peer_id();
        let backend: Arc<dyn MixnetBackend> = Arc::new(self.mixnet.clone());
        let endpoint = BlindEndpoint::new(identity, self.topology.clone(), backend, config)
            .await
            .expect("endpoint");
        (endpoint, peer_id)
    }

    /// Two connected peers. The endpoints are returned to keep them alive.
    async fn connect(&self) -> (BlindEndpoint, BlindStream, BlindEndpoint, BlindStream) {
        let (server, server_id) = self.endpoint().await;
        let (client, _) = self.endpoint().await;
        let mut listener = server.listen().await.expect("listen");
        let accept = tokio::spawn(async move { listener.accept().await.expect("accept") });
        let client_stream = client.dial(server_id).await.expect("dial");
        let server_stream = accept.await.expect("join");
        (client, client_stream, server, server_stream)
    }
}

fn spawn_echo(mut stream: BlindStream) {
    tokio::spawn(async move {
        let mut buf = [0u8; 4];
        while stream.read_exact(&mut buf).await.is_ok() {
            if stream.write_all(&buf).await.is_err() {
                break;
            }
        }
    });
}

async fn ping(stream: &mut BlindStream) {
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    timeout(PATIENCE, stream.read_exact(&mut buf))
        .await
        .expect("session went silent")
        .expect("read");
    assert_eq!(&buf, b"ping");
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_receive_channels_are_reopened() {
    let mut cluster = Cluster::new().await;
    let (_client, mut stream, _server, server_stream) = cluster.connect().await;
    spawn_echo(server_stream);
    ping(&mut stream).await;

    cluster.restart(&stream.rx_relays()).await;

    for _ in 0..5 {
        ping(&mut stream).await;
    }
    let (tx, rx) = (stream.tx_relays(), stream.rx_relays());
    assert!(tx.iter().all(|id| !rx.contains(id)), "{tx:?} {rx:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_session_recovers_its_lost_receive_channels() {
    let mut cluster = Cluster::new().await;
    let (_client, mut stream, _server, server_stream) = cluster.connect().await;
    spawn_echo(server_stream);
    ping(&mut stream).await;

    cluster.restart(&stream.rx_relays()).await;
    tokio::time::sleep(PEER_SILENCE * 2).await;

    ping(&mut stream).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn losing_every_channel_is_reported_to_both_peers() {
    let mut cluster = Cluster::new().await;
    let (_client, mut client_stream, _server, mut server_stream) = cluster.connect().await;

    cluster.restart_all().await;

    let mut client_buf = [0u8; 4];
    let mut server_buf = [0u8; 4];
    let (client_read, server_read) = tokio::join!(
        timeout(PATIENCE, client_stream.read_exact(&mut client_buf)),
        timeout(PATIENCE, server_stream.read_exact(&mut server_buf)),
    );
    for read in [client_read, server_read] {
        let err = read.expect("session went silent").expect_err("no data");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }
    let write = timeout(PATIENCE, client_stream.write_all(b"late")).await;
    assert!(write.expect("write hangs").is_err());
    let close = timeout(PATIENCE, client_stream.shutdown()).await;
    assert!(close.expect("shutdown hangs").is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_session_is_not_cut() {
    let cluster = Cluster::new().await;
    let (_client, mut stream, _server, server_stream) = cluster.connect().await;
    spawn_echo(server_stream);

    tokio::time::sleep(PEER_SILENCE * 3).await;

    ping(&mut stream).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_that_reads_late_is_not_cut() {
    let cluster = Cluster::new().await;
    let (_client, mut stream, _server, mut server_stream) = cluster.connect().await;
    // More than both stream buffers and the send window hold together.
    let payload = vec![0x5a; 800 * 1024];
    let expected = payload.len();
    let writer = tokio::spawn(async move {
        stream.write_all(&payload).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    tokio::time::sleep(PEER_SILENCE * 3).await;

    let mut received = Vec::new();
    timeout(PATIENCE * 3, server_stream.read_to_end(&mut received))
        .await
        .expect("session went silent")
        .expect("read");
    assert_eq!(received.len(), expected);
    writer.await.expect("writer");
}

#[tokio::test(flavor = "multi_thread")]
async fn endpoint_shutdown_releases_a_waiting_flush() {
    let mut cluster = Cluster::new().await;
    let (client, mut stream, _server, _server_stream) = cluster.connect().await;
    cluster.restart_all().await;
    stream.write_all(b"ping").await.expect("write");
    let flush = tokio::spawn(async move { stream.flush().await });
    tokio::time::sleep(Duration::from_millis(200)).await;

    client.shutdown().await;

    let result = timeout(Duration::from_secs(2), flush).await;
    assert!(result.expect("flush hangs").expect("join").is_err());
}

/// Nobody waits for a relay that is down while others can take its place: not the listener, not
/// the caller, and not the listener when it answers a call. The fifth relay is the spare.
#[tokio::test(flavor = "multi_thread")]
async fn a_relay_that_is_down_does_not_hold_up_anybody() {
    let mut cluster = Cluster::with_relays(5).await;
    // Its address stays valid, so messages to it get lost without an error, as on Nym.
    let (_address, down) = cluster.relays.remove(0);
    down.shutdown().await;

    let round = Duration::from_secs(1);
    let patient = TransportConfig {
        control_retry_interval: round,
        dial_timeout: Duration::from_secs(30),
        ..config()
    };
    for _ in 0..6 {
        let (server, server_id) = cluster.endpoint_with(patient.clone()).await;
        let (client, _) = cluster.endpoint_with(patient.clone()).await;
        let begun = Instant::now();
        let mut listener = server.listen().await.expect("listen");
        assert!(begun.elapsed() < round, "the listener waits");

        let accept = tokio::spawn(async move { listener.accept().await.expect("accept") });
        let begun = Instant::now();
        let mut stream = client.dial(server_id).await.expect("dial");
        // One round each for the paths of the caller, the introduction and the paths back.
        // Waiting until the relay counts as dead takes four rounds for the paths alone.
        assert!(begun.elapsed() < round * 4, "the call waits");
        spawn_echo(accept.await.expect("join"));
        ping(&mut stream).await;
    }
}
