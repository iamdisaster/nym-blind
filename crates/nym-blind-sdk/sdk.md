# nym-blind-sdk

The Rust API of nym-blind. You give it a key and a topology; it gives you encrypted streams to any `PeerId`, over the Nym mixnet, without either side revealing its address.

This is the crate applications should use. To use nym-blind without writing Rust, see the [CLI](../nym-blind-cli/cli.md).

## Contents

- [Adding it to a project](#adding-it-to-a-project)
- [First connection](#first-connection)
- [Concepts](#concepts)
- [BlindNode builder](#blindnode-builder)
- [Identities and key files](#identities-and-key-files)
- [Topologies and trust](#topologies-and-trust)
- [Streams](#streams)
- [Datagrams](#datagrams)
- [Multiplexing](#multiplexing)
- [Calling offline peers](#calling-offline-peers)
- [Long-running applications](#long-running-applications)
- [Tuning](#tuning)
- [Running relays in your program](#running-relays-in-your-program)
- [Discovery](#discovery)
- [Errors](#errors)
- [Examples](#examples)
- [Tests](#tests)

## Adding it to a project

The crate is used from the repository:

```toml
[dependencies]
nym-blind-sdk = { path = "../nym-blind/crates/nym-blind-sdk" }
tokio = { version = "1", features = ["full"] }
```

It needs Rust 1.81 or later and a Tokio runtime. The first build compiles the whole of `nym-sdk` and takes several minutes.

## First connection

You need a topology with at least four running relays. The [project README](../../README.md#quick-start) shows how to start them on one machine.

A server that returns what it receives:

```rust,no_run
use nym_blind_sdk::{load_or_generate_keyfile, parse_peer_id_hex, BlindNode, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let authority = parse_peer_id_hex("<64 hex>")?;
    let node = BlindNode::builder()
        .identity(load_or_generate_keyfile("server.json", Some("server"))?)
        .topology_file("topology.json")
        .trust_authorities([authority])
        .build()
        .await?;
    println!("my PeerId: {}", node.peer_id());

    let mut listener = node.listen().await?;
    loop {
        let mut stream = listener.accept().await?;
        println!("call from {}", stream.remote_peer_id());
        tokio::spawn(async move {
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await?;
            stream.write_all(&data).await?;
            stream.shutdown().await
        });
    }
}
```

A client:

```rust,no_run
use nym_blind_sdk::{parse_peer_id_hex, BlindNode, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let authority = parse_peer_id_hex("<64 hex>")?;
    let server = parse_peer_id_hex("<64 hex>")?;
    let node = BlindNode::builder()
        .topology_file("topology.json")
        .trust_authorities([authority])
        .build()
        .await?;

    let mut stream = node.dial(server).await?;
    stream.write_all(b"hello").await?;
    stream.shutdown().await?;

    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await?;
    println!("{}", String::from_utf8_lossy(&answer));
    node.shutdown().await
}
```

Everything crosses the mixnet twice, so expect to wait: in our tests, connecting took about 10 seconds and a small request about 2. Both take much longer if the line has too little upload. A node needs about 1.1 Mbit/s all the time. See the [measurements](../../nym-development_vs_nym_default.md#what-it-means-for-the-connection).

## Concepts

| Term | Meaning |
| --- | --- |
| `PeerId` | A peer's public key, and the only address you need to reach it |
| Topology | List of relays for one epoch. Both peers need the same one |
| Blind relay | Passes frames on without knowing the peers |
| Epoch | Period in which a topology is valid. Peers use different blinded ids in each epoch |
| `BlindNode` | Your endpoint: listens and dials |
| `BlindStream` | One connection to one peer |

The [architecture overview](../../nym-blind.md) explains how they work together.

## BlindNode builder

`BlindNode::builder()` accepts:

| Method | Default | Meaning |
| --- | --- | --- |
| `identity(keypair)` | | Use this key |
| `identity_file(path)` | | Load the key from a file |
| `ephemeral_identity()` | Yes | New key at every start |
| `topology_file(path)` | | Signed manifest, verified by `build` |
| `topology_manifest(manifest)` | | The same, already in memory |
| `verified_topology(topology)` | | An `EpochTopology` you have checked yourself |
| `unsigned_topology(topology)` | | The same as `verified_topology`, for code that says what it does |
| `trust_authorities(keys)` | None | Authorities you trust |
| `min_threshold(n)` | Threshold in the file | Smallest quorum. **Ignored without `trust_authorities`** |
| `grace_topology(topology)` | None | Second epoch during a change |
| `grace_expires_at_unix_secs(t)` | No end | When the second epoch ends |
| `traffic_profile(profile)` | `ElasticBulk` | See [Tuning](#tuning) |
| `recovery_profile(profile)` | `Standard` | See [Tuning](#tuning) |
| `enable_wake_capsule(bool)` | `true` | See [Calling offline peers](#calling-offline-peers) |
| `keepalive(interval)` | 5 minutes | How long an idle connection waits before it checks that the peer is still there. `None` turns it off. See [Long-running applications](#long-running-applications) |
| `nym_mode(mode)` | `NymDefault` | See [Nym modes](../../nym-development_vs_nym_default.md) |
| `gateways(n)` | 1 | Nym clients used in parallel. Each needs about 1.1 Mbit/s upload in `nym-default` |
| `preferred_gateway(id)` | Automatic | Nym gateway for **all** clients of this node |
| `surbs_per_frame(n)` | 1 | Leave at 1 unless you change the frame size |
| `transport_config(config)` | | All transport settings; explicit builder calls override it |

A topology is required. `build()` verifies it and connects to Nym.

`BlindNode` then offers `peer_id`, `topology`, `set_topologies`, `nym_mode`, `recovery_profile`, `listen`, `dial`, `dial_with_profile`, `dial_mux` and `shutdown`. `set_topologies` [changes the relays](../transport/transport.md#changing-topology-while-connected) without closing anything. Call `shutdown` at the end, so that channels close on the relays and the Nym clients disconnect properly.

## Identities and key files

```json
{
  "label": "server",
  "peer_id": "<64 hex, public>",
  "secret_seed": "<64 hex, secret>"
}
```

| Function | What it does |
| --- | --- |
| `load_or_generate_keyfile(path, label)` | Loads the key, or creates it if the file does not exist |
| `load_keyfile(path)` | Loads it and checks that `peer_id` matches the secret |
| `save_keyfile(path, keypair, label)` | Writes it. **Overwrites an existing file without asking** |
| `KeyFile`, `write_keyfile_record` | The record itself |
| `parse_peer_id_hex`, `parse_relay_id_hex` | Text to id |

Files are created with mode `0600` on Unix. They are not encrypted. Whoever has the file can act as that peer.

## Topologies and trust

| You have | Use |
| --- | --- |
| A signed file from authorities you know | `topology_file` **and** `trust_authorities` |
| A file you made yourself, or a test | `unsigned_topology` with `load_unsigned_topology_json` |

> Without `trust_authorities`, a signed file is checked only against the authorities it names itself. Anyone can produce such a file, with their own relays in it.

Helpers for signed manifests:

| Function | What it does |
| --- | --- |
| `create_signed_manifest(epoch_id, seed, relays, m, authorities, signers)` | Creates and signs |
| `relay_descriptor(relay_id, address)` | One entry of the list |
| `verify_manifest(manifest, trusted, min_threshold)` | Checks, returns an `EpochTopology` |
| `verify_manifest_file(path, trusted, min_threshold)` | The same from a file |
| `merge_manifests`, `merge_manifest_files` | Combine signatures |
| `load_manifest`, `save_manifest` | Read and write. **`load_manifest` verifies nothing** |

```rust
use nym_blind_sdk::{
    create_signed_manifest, relay_descriptor, verify_manifest, EpochSeed, IdentityKeypair, RelayId,
    SdkError,
};

fn main() -> Result<(), SdkError> {
    let authorities: Vec<_> = (1..=3u8)
        .map(|i| IdentityKeypair::from_secret_bytes([i; 32]))
        .collect();
    let public_keys: Vec<_> = authorities.iter().map(|a| a.peer_id()).collect();
    let relays = (1..=4u8)
        .map(|i| relay_descriptor(RelayId::from_bytes([i; 32]), format!("address-{i}")))
        .collect();

    // 2 of 3 authorities sign.
    let manifest = create_signed_manifest(
        1,
        EpochSeed::from_bytes([7u8; 32]),
        relays,
        2,
        &public_keys,
        &[&authorities[0], &authorities[2]],
    )?;

    let topology = verify_manifest(&manifest, &public_keys, Some(2))?;
    assert_eq!(topology.len(), 4);
    Ok(())
}
```

## Streams

`BlindStream` is a normal Tokio stream (`AsyncRead + AsyncWrite`). It is reliable and ordered. What is different from TCP:

- `flush` and `shutdown` wait for the **peer's acknowledgement**, which takes a full round trip. Avoid `flush` after every small write.
- `remote_peer_id()` tells you who is on the other side. It is already authenticated. A listener accepts everybody, so check it if you serve only some peers.
- A lost connection returns `BrokenPipe` after the peer has owed an answer for 3 minutes. An idle connection notices a crashed peer after about 8 minutes; see [`keepalive`](#long-running-applications). If you need to know sooner, use `tokio::time::timeout` around reads.

`stream.handle()` gives a `BlindStreamHandle` that can be cloned, with `stats()`, `active_relay_snapshot()`, `trigger_rotation()` and `set_traffic_profile()`. Take it before you hand the stream to a multiplexer.

## Datagrams

```rust,no_run
use nym_blind_sdk::{BlindStream, Bytes};

async fn ping(stream: &BlindStream) -> Result<(), Box<dyn std::error::Error>> {
    stream.send_datagram(Bytes::from_static(b"ping")).await?;
    let reply = stream.recv_datagram().await?;
    println!("{} bytes", reply.len());
    Ok(())
}
```

At most 1448 bytes each. They are encrypted, but may be lost or arrive out of order.

## Multiplexing

Opening a connection is slow, so do it once and run many independent streams over it. Each `MuxStream` is again a normal Tokio stream.

- Client: `node.dial_mux(peer, MuxConfig::default())`, then `session.open_stream()`.
- Server: `listener.accept_mux(config)` returns `(peer_id, relays, session, acceptor)`, then `acceptor.accept()`.

The multiplexer runs over any Tokio stream, so it can be tried without a network:

```rust
use nym_blind_sdk::mux::{MuxConfig, MuxSession};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let client = MuxSession::spawn_client(a, MuxConfig::default());
    let (_server, mut acceptor) = MuxSession::spawn_server(b, MuxConfig::default());

    tokio::spawn(async move {
        while let Some(mut stream) = acceptor.accept().await {
            tokio::spawn(async move {
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await?;
                stream.write_all(&data).await?;
                stream.shutdown().await
            });
        }
    });

    let mut stream = client.open_stream().await?;
    stream.write_all(b"one of many").await?;
    stream.shutdown().await?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await?;
    assert_eq!(answer, b"one of many");
    client.go_away().await;
    Ok(())
}
```

| Setting or limit | Value |
| --- | --- |
| `max_concurrent_streams` | 64. `open_stream` returns `WouldBlock` above it; streams the peer opens are refused |
| `max_frame_payload` | 16 KiB. **Must be the same on both sides** |
| Window per stream | 64 KiB |
| Streams waiting for `accept` | 32 |

Good to know:

- `go_away` closes the session **at once**, including streams still open. Finish them first. It waits up to 10 seconds for the peer to confirm.
- When the session ends, open streams read as finished, not as failed. If you must know that the data is complete, put a length or an end marker in your protocol.
- `dial_mux` gives a client that only opens streams. If the server should open some too, use `MuxSession::spawn` with `MuxRole::Client` and keep the acceptor.
- A stream that is not read, and that receives many small pieces, can hold up the others. Keep reading all of them.
- `proxy_tcp_and_mux(tcp, mux)` connects a TCP socket to a stream and returns the bytes sent and received.

## Calling offline peers

With `enable_wake_capsule(true)`, the default, `dial` leaves an encrypted message on the relays when the peer is offline. When the peer starts listening, it finds the message and calls back. `dial` then returns as usual.

`dial` waits up to 3 minutes for this. If you would rather know at once that the peer is offline, disable it; you then get `SdkError::PeerOffline`.

## Long-running applications

Connections and listeners stay open as long as both programs run. The SDK renews them on the relays by itself.

If a relay is restarted and keeps its address, the connection repairs itself. If all its relays go down at once, reads and writes return an error after about 3 minutes, and you have to dial again.

If the peer crashes while the connection is **idle**, the keepalive finds out: after about 5 minutes of silence it asks the peer for a sign of life, and after 3 more minutes without an answer the connection ends with the same error. Change the 5 minutes with `keepalive(Some(duration))`. With `keepalive(None)`, a crash stays unnoticed until you write something. This does not make an idle connection silent: both sides still exchange a few small frames per minute.

To react sooner, put your own timeout on reads:

```rust,no_run
use std::time::Duration;

use nym_blind_sdk::{BlindNode, BlindStream, PeerId, SdkError};
use tokio::io::AsyncReadExt;

async fn read_or_reconnect(
    node: &BlindNode,
    peer: PeerId,
    stream: &mut BlindStream,
    buffer: &mut [u8],
) -> Result<usize, SdkError> {
    match tokio::time::timeout(Duration::from_secs(120), stream.read(buffer)).await {
        Ok(Ok(read)) => Ok(read),
        // The connection is lost, or the peer has been quiet for too long.
        Ok(Err(_)) | Err(_) => {
            *stream = node.dial(peer).await?;
            Ok(0)
        }
    }
}
```

After reconnecting, the stream is new. What had been sent but not answered must be sent again by your application.

To change relays during a long connection, set `hop_scotch_interval` in the `transport_config`. This needs a topology with at least 6 relays, better 7 or more. Each side replaces only its own receive paths, so set it on **both** peers. See [Relay rotation](../transport/transport.md#relay-rotation-and-failover).

## Tuning

| You want | Use |
| --- | --- |
| Large transfers, general use | Defaults |
| Short waits for chat, SSH or small requests | `RecoveryProfile::Interactive` |
| To hide when you are active | `TrafficProfile::ConstantRate { interval_ms: 250 }` |
| The same with better loss repair | Also `RecoveryProfile::ConstantRateCoverFec` |
| Faster tests | `NymMixnetMode::NymDevelopment`; weaker privacy |

With `ConstantRate` at 250 ms, throughput is at most 4 frames per second, or about 5.6 KiB/s in each direction.

For everything else there is `transport_config`. The fields are listed in the [configuration reference](../transport/transport.md#configuration-reference).

## Running relays in your program

`BlindRelayNode::builder()` starts a relay inside your process. The example `embedded_network` starts four, signs a topology and connects two peers through them. See the [relay documentation](../relay/relay.md#using-it-from-rust).

Relays that all run on your machine do not protect you from yourself as their operator. They are for tests and for contributing relays to a network.

## Discovery

> **Experimental.** No operator of a Nym node announces a relay yet, so on the live network it finds none.

The idea: every peer computes the same topology from public data, without authorities and without a shared file.

1. **Epoch:** taken from the height of the Nyx chain. An epoch lasts 100,000 blocks, about six and a half days. Its seed comes from the hash of its first block.
2. **Announcements:** the description of a Nym node contains `nym-blind:<first epoch>=<nym address>`. The line counts from that epoch on. Operators name a future one, so every peer has read the line before it counts, and all change together.
3. **Who takes part:** the chain decides, as it was **at the first block of the epoch**. The node must be bonded, have at least 100,000 NYM of stake and a mean score of at least 90% over the 24 hours before, and only one node counts for each wallet. The past does not change, so the answer is the same for everybody at any time.
4. **Names:** the `RelayId` is the identity key of the Nym node, also from the chain. An operator cannot choose it, and copying the announcement of somebody else does not replace that relay.
5. **Grace:** for 14,400 blocks after a change, the previous epoch is returned as well, with the relays it had.

The descriptions are the only part that is not on the chain. Two peers can see a small difference, for example when a server hides one. That does no harm: peers meet at three relays, and a session goes on if the other side also names a relay that is not in the own list.

```rust,no_run
use nym_blind_sdk::{discover_unsigned_topology, BlindNode, DiscoveryConfig, SdkError};

async fn discover() -> Result<BlindNode, SdkError> {
    let found = discover_unsigned_topology(&DiscoveryConfig::default()).await?;
    let mut builder = BlindNode::builder().unsigned_topology(found.primary);
    if let Some(grace) = found.grace {
        builder = builder.grace_topology(grace);
    }
    builder.build().await
}
```

`discover_unsigned_topology_report` also returns the result when there are fewer than `min_relays`, with the reason for each announced relay that is not used. `format_announce_line` and `parse_nym_blind_announcement` handle the announcement. The functions ending in `_with` take your own HTTP client.

Within an epoch the result does not change, so you can keep it. Reading all descriptions takes about 3.5 MB. `resolve_epochs` is enough to find out whether a new epoch has begun, and `next_check` says when to ask again.

A program that runs for longer than an epoch has to follow. When `resolve_epochs` gives a new epoch, run the discovery again and hand the result to the node:

```rust,ignore
node.set_topologies(Topologies::new(found.primary, found.grace, Some(grace_ends))?);
```

There is no hurry, because relays accept the previous epoch for 14,400 blocks. Wait for a random time, so that not all peers ask the servers at once. Relays follow by themselves when they are started with [`--nym-node`](../relay/relay.md#on-a-nym-node).

Requests go directly to the public Nym and Nyx servers, **not** through the mixnet. Those servers see your IP address. You also trust them: a wrong answer leads to a wrong topology. If you set several RPC servers, those that answer must agree. Stake makes it expensive to run many relays, not impossible.

## Errors

| `SdkError` | Meaning |
| --- | --- |
| `Config` | A setting is missing or contradictory |
| `Keyfile` | The key file cannot be read, or is invalid |
| `Manifest` | The topology is invalid or not sufficiently signed |
| `PeerOffline` | The peer is not listening |
| `Timeout` | No answer in time. Trying again may help |
| `Mixnet` | The connection to Nym failed |
| `Transport` | The protocol or the relays reported an error |
| `Discovery` | Discovery failed or found nothing |
| `Crypto`, `Mux`, `Io` | Errors of the layers below |

## Examples

```bash
cargo run -p nym-blind-sdk --example <name> -- <arguments>
```

All of them except `multi_party_topology_ceremony` use the **real Nym network**. Topology files here are signed manifests.

| Example | Arguments | Shows |
| --- | --- | --- |
| `embedded_network` | `[nym-default\|nym-development]` | Everything in one process: 4 relays, 2 peers. **Start here** |
| `echo_server` | `<topology> [key]` | Listening |
| `echo_client` | `<topology> <peer>` | Dialing |
| `mux_streams` | `listen <topology> [key]` or `dial <topology> <peer>` | Several streams over one connection |
| `tcp_tunnel` | `expose <topology> <target> [key]`, `forward <topology> <peer> <bind>` or `self-test [topology]` | TCP through nym-blind |
| `offline_wake_handoff` | `[topology]` | Calling a peer that is offline |
| `full_duplex_rpc` | `[topology]` | Requests in both directions |
| `constant_rate_cover_fec` | `[topology]` | Constant rate with parity frames |
| `hop_scotch_rotation` | `[topology]` | Changing relays during a transfer. Starts 6 relays |
| `multi_party_topology_ceremony` | | 3 of 5 authorities sign. Offline |
| `bench_ab` | `--help` | Compares settings; runs long |

Where `[topology]` is left out, the example starts its own relays in `nym-development` mode.

## Tests

```bash
cargo test -p nym-blind-sdk
```

They run offline.
