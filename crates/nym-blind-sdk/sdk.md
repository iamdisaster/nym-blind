# nym-blind-sdk

`nym-blind-sdk` is the public Rust API for nym-blind-transport. It exposes authenticated streams, datagrams, multiplexed tunnels, embeddable relays, signed or unsigned topologies, and experimental deterministic discovery. Live discovery from Nym nodes is not usable on mainnet yet.

CLI usage lives in [`../nym-blind-cli/cli.md`](../nym-blind-cli/cli.md). Architecture lives in [`../../nym-blind.md`](../../nym-blind.md).

## Add the crate

From a program built next to this workspace:

```toml
[dependencies]
nym-blind-sdk = { path = "crates/nym-blind-sdk" }
tokio = { version = "1", features = ["rt-multi-thread", "macros", "io-util", "net", "signal", "time"] }
```

The crate re-exports `bytes::Bytes` as `nym_blind_sdk::Bytes`.

## First listener and dialer

Listener:

```rust,no_run
use nym_blind_sdk::{load_or_generate_keyfile, BlindNode, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let key = load_or_generate_keyfile("anna.key.json", Some("anna"))?;
    let node = BlindNode::builder()
        .identity(key)
        .topology_file("live_topology.json")
        .build()
        .await?;

    let mut listener = node.listen().await?;
    let mut stream = listener.accept().await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    stream.write_all(&buf).await?;
    stream.shutdown().await?;
    node.shutdown().await
}
```

Dialer:

```rust,no_run
use nym_blind_sdk::{parse_peer_id_hex, BlindNode, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let anna = parse_peer_id_hex("<ANNA_64_HEX_PEER_ID>")?;
    let node = BlindNode::builder()
        .topology_file("live_topology.json")
        .build()
        .await?;
    let mut stream = node.dial(anna).await?;
    stream.write_all(b"hello").await?;
    stream.shutdown().await?;
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await?;
    node.shutdown().await
}
```

`BlindStream` implements `AsyncRead + AsyncWrite`. Call `stream.shutdown()` to half-close, then `node.shutdown()` so relays can drop RAM channel state.

## Identity

A peer is a 64-hex Ed25519 `PeerId`. Keyfiles are JSON with `peer_id` and `secret_seed`, written with Unix `0600` permissions.

```rust,no_run
use nym_blind_sdk::{load_or_generate_keyfile, parse_peer_id_hex, SdkError};

fn load() -> Result<(), SdkError> {
    let identity = load_or_generate_keyfile("keys/service.key.json", Some("hidden-api"))?;
    let _peer = parse_peer_id_hex(&identity.peer_id().to_string())?;
    Ok(())
}
```

## Topology

Exactly one primary topology is required:

| Builder method | Meaning |
|---|---|
| `.topology_file(path)` | Load and M-of-N verify a signed manifest |
| `.topology_manifest(m)` | Verify an in-memory signed manifest |
| `.verified_topology(t)` | Use an already verified `EpochTopology` |
| `.unsigned_topology(t)` | Use an `EpochTopology` built without signatures |

Pin authorities in production:

```rust,ignore
BlindNode::builder()
    .topology_file("live_topology.json")
    .trust_authorities(pinned_pubkeys)
    .min_threshold(2)
```

If `trust_authorities` is empty, verification accepts the authority set written inside the manifest.

Unsigned load:

```rust,no_run
use nym_blind_sdk::{load_unsigned_topology_json, BlindNode, SdkError};

async fn start() -> Result<(), SdkError> {
    let json = std::fs::read_to_string("unsigned_topology.json").map_err(SdkError::Io)?;
    let topology = load_unsigned_topology_json(&json)?;
    let node = BlindNode::builder().unsigned_topology(topology).build().await?;
    node.shutdown().await
}
```

During a cutover:

```rust,ignore
BlindNode::builder()
    .unsigned_topology(primary)
    .grace_topology(previous)
    .grace_expires_at_unix_secs(grace_until)
```

The grace `epoch_id` must differ from the primary epoch.

## Discovery

> **Experimental / upcoming.** Live discovery from Nym nodes does not produce a usable mainnet topology yet. It relies on active Nym node operators publishing `nym-blind:` announcements in their `description.toml`, which is not yet adopted on the network. We hope to enable live community discovery in the future as operators opt in. Until then, load a signed manifest or a manually shared unsigned snapshot.

```rust,no_run
use nym_blind_sdk::{discover_unsigned_topology_report, DiscoveryConfig, SdkError};

async fn discover() -> Result<(), SdkError> {
    let report = discover_unsigned_topology_report(&DiscoveryConfig::default()).await?;
    println!(
        "epoch={} active={} announcements={} relays={}",
        report.metadata.epoch_id,
        report.metadata.active_high_score_nodes,
        report.metadata.valid_announcements_found,
        report.metadata.valid_blind_relays
    );
    if let Some(discovered) = report.discovered {
        let _primary = discovered.primary;
        let _grace = discovered.grace;
    }
    Ok(())
}
```

`discover_unsigned_topology` returns `SdkError::Discovery` when no relays survive. `discover_unsigned_topology_report` still returns the live counters in that case.

`format_announce_line(relay_id, nym_address)` prints the `nym-blind:` line an operator pastes into `description.toml`.

## BlindNodeBuilder

| Method | Default | Meaning |
|---|---|---|
| `.ephemeral_identity()` | default | Fresh in-RAM identity |
| `.identity(kp)` / `.identity_file(path)` | | Explicit identity |
| `.nym_mode(mode)` | `NymDefault` | Mixnet client profile |
| `.traffic_profile(p)` | `ElasticBulk` | `ElasticBulk` or `ConstantRate` |
| `.recovery_profile(r)` | `Standard` | `Standard`, `Interactive`, or `ConstantRateCoverFec` |
| `.enable_wake_capsule(b)` | `true` | Deposit wake capsules when the peer is offline |
| `.gateways(n)` | `2` | Concurrent Nym gateway clients |
| `.grace_topology(t)` | none | Previous epoch during cutover |
| `.transport_config(cfg)` | `TransportConfig::default()` | ARQ, Hop-Scotch, and buffer tuning |

Use `RecoveryProfile::Interactive` for SSH, chat, and RPC. Use `RecoveryProfile::ConstantRateCoverFec` with `TrafficProfile::ConstantRate`.

Scheduled Hop-Scotch rotation is off until `TransportConfig::hop_scotch_interval` or `hop_scotch_frame_threshold` is set. Rotation needs a spare relay outside the current Tx and Rx sets.

## Streams, datagrams, and mux

- `node.listen()` registers intro slots and returns a `BlindListener`.
- `listener.accept()` yields a `BlindStream`.
- `node.dial(peer)` opens a disjoint session. With wake fallback enabled, an offline peer can come back and complete the handshake.
- `stream.send_datagram` / `recv_datagram` carry unordered payloads up to 1448 bytes.
- `node.dial_mux` and `listener.accept_mux` open a `MuxSession` so later TCP or RPC streams reuse one handshake.

`nym_blind_sdk::mux::proxy_tcp_and_mux` copies bytes between a `TcpStream` and a `MuxStream`.

## Embed a relay

```rust,no_run
use nym_blind_sdk::{BlindRelayNode, EpochSeed, SdkError};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let relay = BlindRelayNode::builder()
        .epoch_id(1)
        .epoch_seed(EpochSeed::from_bytes([0x11; 32]))
        .build_and_start()
        .await?;
    println!("{} {}", relay.relay_id(), relay.public_nym_address());
    tokio::signal::ctrl_c().await.ok();
    let _ = relay.shutdown().await;
    Ok(())
}
```

`.storage_dir(dir)` keeps the same Nym address and `RelayId` across restarts.

## Errors

| Variant | Meaning |
|---|---|
| `Config` | Missing topology, bad hex id, or identical grace epoch |
| `Keyfile` | Missing, unreadable, or invalid identity file |
| `Manifest` | Signed topology parse or quorum failure |
| `Discovery` | Nyx, directory, or empty announcement set. Live mainnet currently has no adopted `nym-blind:` announcements. |
| `PeerOffline` | Peer missing on all HRW relays and wake fallback is disabled |
| `Timeout` | Handshake, relay control, or wake wait expired |
| `Mixnet` | Nym bootstrap or gateway failure |
| `Transport` / `Mux` / `Io` / `Crypto` | Session, multiplexer, OS, or cryptographic failure |

## Examples

```bash
cargo build -p nym-blind-sdk --examples
```

| Example | Needs live Nym? |
|---|---|
| `multi_party_topology_ceremony` | no |
| `echo_server`, `echo_client` | yes, plus a topology file |
| `embedded_network` | yes |
| `mux_streams`, `full_duplex_rpc`, `tcp_tunnel` | yes |
| `offline_wake_handoff` | yes |
| `hop_scotch_rotation` | yes, at least 5 relays |
| `constant_rate_cover_fec`, `bench_ab` | yes |

## Production checklist

1. Use `NymMixnetMode::NymDefault`.
2. Prefer a signed topology and pin `.trust_authorities(...)`.
3. List at least 4 relays, preferably 6 or more.
4. Match the recovery profile to the workload.
5. Reuse one `MuxSession` for many TCP or RPC streams.
6. Call `stream.shutdown()` and `node.shutdown()` on exit.
