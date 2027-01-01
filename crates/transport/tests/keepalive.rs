//! An idle session must notice that its peer crashed, unless keepalives are turned off.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use core_crypto::{EpochSeed, IdentityKeypair, PeerId, RelayId};
use mixnet_adapter::{LoopbackMixnet, MixnetBackend};
use rand::rngs::OsRng;
use relay::{BlindRelay, BlindRelayHandle, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::time::timeout;
use transport::{BlindEndpoint, BlindStream, EpochTopology, RelayDescriptor, TransportConfig};

const KEEPALIVE: Duration = Duration::from_millis(500);
const PEER_SILENCE: Duration = Duration::from_secs(1);
/// Well above the longest keepalive interval plus the silence that follows it.
const IDLE: Duration = Duration::from_secs(5);

fn config(keepalive_interval: Option<Duration>) -> TransportConfig {
    TransportConfig {
        keepalive_interval,
        peer_silence_timeout: PEER_SILENCE,
        control_retry_interval: Duration::from_millis(100),
        dial_timeout: Duration::from_secs(4),
        initial_rto: Duration::from_millis(200),
        min_rto: Duration::from_millis(100),
        max_rto: Duration::from_millis(300),
        jitter_floor: Duration::from_millis(20),
        ack_delay: Duration::from_millis(20),
        enable_wake_capsule_fallback: false,
        ..TransportConfig::default()
    }
}

async fn cluster(mixnet: &LoopbackMixnet) -> (EpochTopology, Vec<BlindRelayHandle>) {
    let seed = EpochSeed::from_bytes([0x55; 32]);
    let mut relays = Vec::new();
    for i in 1..=4u8 {
        let id = RelayId::from_bytes([i; 32]);
        let endpoint = mixnet.spawn_relay_endpoint(id).await.expect("relay");
        relays.push(BlindRelay::spawn(RelayConfig::new(id, 1, seed), endpoint));
    }
    let descriptors = relays
        .iter()
        .map(|r| RelayDescriptor {
            relay_id: r.relay_id(),
            address: r.relay_address(),
        })
        .collect();
    let topology = EpochTopology::from_unsigned(1, seed, descriptors, 60, 0, 8).expect("topology");
    (topology, relays)
}

async fn endpoint(
    mixnet: &LoopbackMixnet,
    topology: &EpochTopology,
    config: TransportConfig,
) -> (BlindEndpoint, PeerId) {
    let identity = IdentityKeypair::generate(&mut OsRng);
    let peer_id = identity.peer_id();
    let backend: Arc<dyn MixnetBackend> = Arc::new(mixnet.clone());
    let endpoint = BlindEndpoint::new(identity, topology.clone(), backend, config)
        .await
        .expect("endpoint");
    (endpoint, peer_id)
}

/// A server and a client that runs in its own runtime, so that it can crash like a process.
struct Pair {
    _relays: Vec<BlindRelayHandle>,
    _server: BlindEndpoint,
    server_stream: BlindStream,
    client: (Runtime, BlindEndpoint, BlindStream),
}

impl Pair {
    async fn connect(
        server_keepalive: Option<Duration>,
        client_keepalive: Option<Duration>,
    ) -> Self {
        let mixnet = LoopbackMixnet::new();
        let (topology, relays) = cluster(&mixnet).await;
        let (server, server_id) = endpoint(&mixnet, &topology, config(server_keepalive)).await;
        let mut listener = server.listen().await.expect("listen");

        let runtime = Runtime::new().expect("client runtime");
        let dialing = runtime.spawn(async move {
            let (client, _) = endpoint(&mixnet, &topology, config(client_keepalive)).await;
            let stream = client.dial(server_id).await.expect("dial");
            (client, stream)
        });
        let server_stream = listener.accept().await.expect("accept");
        let (client, client_stream) = dialing.await.expect("join");
        let mut pair = Self {
            _relays: relays,
            _server: server,
            server_stream,
            client: (runtime, client, client_stream),
        };
        pair.ping().await;
        // Let the last acknowledgements pass, so that nobody owes an answer.
        tokio::time::sleep(Duration::from_millis(200)).await;
        pair
    }

    async fn ping(&mut self) {
        let client_stream = &mut self.client.2;
        client_stream.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        timeout(IDLE, self.server_stream.read_exact(&mut buf))
            .await
            .expect("session went silent")
            .expect("read");
        assert_eq!(&buf, b"ping");
    }

    /// Stop the client at once: it closes nothing and says nothing.
    fn crash_client(self) -> (Vec<BlindRelayHandle>, BlindEndpoint, BlindStream) {
        let (runtime, client, stream) = self.client;
        runtime.shutdown_background();
        std::mem::forget((client, stream));
        (self._relays, self._server, self.server_stream)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_session_notices_a_crashed_peer() {
    let pair = Pair::connect(Some(KEEPALIVE), Some(KEEPALIVE)).await;
    let (_relays, _server, mut stream) = pair.crash_client();

    let mut buf = [0u8; 4];
    let read = timeout(IDLE, stream.read_exact(&mut buf)).await;

    let err = read.expect("crash went unnoticed").expect_err("no data");
    assert_eq!(err.kind(), ErrorKind::BrokenPipe);
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_session_with_a_live_peer_stays_open() {
    // One side that asks is enough.
    let mut pair = Pair::connect(Some(KEEPALIVE), None).await;
    let before = pair.server_stream.stats().frames_sent;

    tokio::time::sleep(IDLE).await;

    let asked = pair.server_stream.stats().frames_sent - before;
    let most = (IDLE.as_millis() / (KEEPALIVE.as_millis() * 8 / 10)) as u64 + 1;
    assert!(
        (2..=most).contains(&asked),
        "{asked} frames, at most {most}"
    );
    pair.ping().await;
    // A runtime cannot be dropped inside another one; this stops it in the background.
    pair.crash_client();
}

#[tokio::test(flavor = "multi_thread")]
async fn keepalive_can_be_turned_off() {
    let pair = Pair::connect(None, None).await;
    let before = pair.server_stream.stats().frames_sent;
    let (_relays, _server, mut stream) = pair.crash_client();

    let mut buf = [0u8; 4];
    let read = timeout(IDLE, stream.read_exact(&mut buf)).await;

    assert!(read.is_err(), "session ended without a keepalive");
    assert_eq!(
        stream.stats().frames_sent,
        before,
        "idle session sent frames"
    );
}
