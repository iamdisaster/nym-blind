# `nym-blind-sdk` — Comprehensive Developer & Integration Guide

`nym-blind-sdk` is the official public Rust SDK facade for **`nym-blind-transport`** (`v1.0.0`), providing mutually anonymous, end-to-end authenticated peer-to-peer streams, unordered datagrams, credit-flow-controlled stream multiplexing, and embeddable RAM-only blind relays over the live [Nym mixnet](https://nymtech.net/) (`nym-sdk 4.0`).

---

## Table of Contents

1. [Design Guarantees & Architecture Overview](#1-design-guarantees--architecture-overview)
2. [Installation & `Cargo.toml` Setup](#2-installation--cargotoml-setup)
3. [10-Line Quickstart (Listener & Dialer)](#3-10-line-quickstart-listener--dialer)
4. [Identity & `0600` Keyfile Management](#4-identity--0600-keyfile-management)
5. [Off-Chain M-of-N Signed `EpochTopology` Manifests](#5-off-chain-m-of-n-signed-epochtopology-manifests)
   - [Unsigned topology snapshots](#51-unsigned-topology-snapshots)
   - [Dual-epoch grace window](#52-dual-epoch-grace-window)
6. [Configuring `BlindNode` (`BlindNodeBuilder` Reference)](#6-configuring-blindnode-blindnodebuilder-reference)
   - [Runtime Nym Modes (`NymMixnetMode`)](#61-runtime-nym-modes-nymmixnetmode)
   - [Traffic Shaping Profiles (`TrafficProfile`)](#62-traffic-shaping-profiles-trafficprofile)
   - [Tail-Latency & Loss-Recovery Profiles (`RecoveryProfile`)](#63-tail-latency--loss-recovery-profiles-recoveryprofile)
   - [Advanced Low-Level Escape Hatch (`TransportConfig`)](#64-advanced-low-level-escape-hatch-transportconfig)
7. [`BlindListener` & `BlindStream` (Streams, Datagrams, Live Rotation & Telemetry)](#7-blindlistener--blindstream-streams-datagrams-live-rotation--telemetry)
   - [Accepting & Dialing Connections (Including Offline `WakeCapsule` Handoff)](#71-accepting--dialing-connections-including-offline-wakecapsule-handoff)
   - [Reliable `AsyncRead + AsyncWrite` Lifecycle & Half-Close Semantics](#72-reliable-asyncread--asyncwrite-lifecycle--half-close-semantics)
   - [Unordered Encrypted Datagrams](#73-unordered-encrypted-datagrams)
   - [Live Relay Inspection, Dynamic Traffic Profiles & Hop-Scotch Rotation](#74-live-relay-inspection-dynamic-traffic-profiles--hop-scotch-rotation)
   - [Session Telemetry (`SessionMetrics` / `SessionStats` Reference)](#75-session-telemetry-sessionmetrics--sessionstats-reference)
8. [Stream Multiplexing (`nym_blind_sdk::mux`) & Custom TCP Tunnels](#8-stream-multiplexing-nym_blind_sdkmux--custom-tcp-tunnels)
   - [Multiplexing Concurrent `MuxStream`s Over One `BlindStream`](#81-multiplexing-concurrent-muxstreams-over-one-blindstream)
   - [Lock-Free Split Halves (`MuxReadHalf` & `MuxWriteHalf`) & Half-Close](#82-lock-free-split-halves-muxreadhalf--muxwritehalf--half-close)
   - [Recipe: Application-Agnostic TCP Tunnel (`proxy_tcp_and_mux` + Auto-Reconnect)](#83-recipe-application-agnostic-tcp-tunnel-proxy_tcp_and_mux--auto-reconnect)
9. [Embedding a RAM-Only Blind Relay (`BlindRelayNode`)](#9-embedding-a-ram-only-blind-relay-blindrelaynode)
   - [Standalone Relay Example](#91-standalone-relay-example)
   - [Self-Contained Programmatic Network (4 Relays + M-of-N Manifest + Peers)](#92-self-contained-programmatic-network-4-relays--m-of-n-manifest--peers)
10. [Error Handling (`SdkError` Reference)](#10-error-handling-sdkerror-reference)
11. [Runnable SDK Examples Catalog (`crates/nym-blind-sdk/examples/`)](#11-runnable-sdk-examples-catalog-cratesnym-blind-sdkexamples)
12. [Production Checklist & Operational Best Practices](#12-production-checklist--operational-best-practices)

---

## 1. Design Guarantees & Architecture Overview

`nym-blind-sdk` wraps the internal cryptographic, wire, mixnet-adapter, relay, and transport crates behind a stable, SemVer-clean API while enforcing every security invariant of `nym-blind-transport`:

- **Memory & Panic Safety:** Compiled with `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, and `#![warn(missing_docs)]`. All private key material (`IdentityKeypair`, `KeyFile`, Noise session secrets) implements `ZeroizeOnDrop` and redacts secrets in `Debug` output.
- **100% Real Nym Mixnet (`nym-sdk 4.0`):** Every packet traverses the live 3-hop Nym Sphinx mixnet using anonymous SURB replies (`IncludedSurbs::Amount`) — never `ExposeSelfAddress` and zero mock backends.
- **Zero-DHT Blinded Discovery:** Peers discover each other deterministically using Highest-Random-Weight (HRW) rendezvous hashing over Tor v3-style epoch-blinded Ed25519 keys (`BlindedPeerId`) across `k = 3` relays (`DEFAULT_RENDEZVOUS_K = 3`), requiring zero network lookups or central directory queries.
- **Strict Split-Path Relay Blindness (`Tx ∩ Rx == ∅`):** Whenever the epoch topology has $\ge 4$ relays, outbound (`Tx`) and inbound (`Rx`) frames are striped across strictly disjoint blind relay sets. Relays store state in RAM only, see only uniform `1,544 B` `Noise_IK` ciphertexts, 32-byte `RendezvousToken`s, and single-use `ReplySurb` handles, and never learn either peer's `PeerId` or Nym address.
- **Self-Healing & Flow-Controlled:** Built-in Selective-ACK ARQ (128-bit `SackBitmap`, Karn SRTT/RTO), relay ground-truth SURB replenishment (`ReplenishSurbsAck`), Make-Before-Break "Hop-Scotch" relay rotation and dead-relay failover, bounded async backpressure, and `64 KiB` credit-flow-controlled logical stream multiplexing.

---

## 2. Installation & `Cargo.toml` Setup

This guide lives at `crates/nym-blind-sdk/sdk.md`. The snippets below are written for a program built from the workspace root.

```toml
[dependencies]
nym-blind-sdk = { path = "crates/nym-blind-sdk" }
tokio = { version = "1.38", features = ["rt-multi-thread", "macros", "io-util", "net", "signal", "time"] }
```

The embedded-network example also generates authority keys with `rand`, so that recipe needs `rand = "0.8"` as well.

If you use raw `Bytes` for unordered datagrams, `nym-blind-sdk` re-exports `bytes::Bytes` directly as `nym_blind_sdk::Bytes` so no extra dependency is required.

### Public Re-Export Surface

```rust
use nym_blind_sdk::{
    // Core Node & Listener builders/handles
    BlindNode, BlindNodeBuilder, BlindListener, BlindStream,
    // Embeddable Blind Relay builder/handle
    BlindRelayNode, BlindRelayNodeBuilder, RelayConfig, RelayStats,
    // Runtime Nym, Traffic & Recovery profiles
    NymMixnetMode, TrafficProfile, RecoveryProfile, TransportConfig,
    // Identities & cryptographic primitives
    IdentityKeypair, PeerId, BlindedPeerId, RelayId, EpochSeed,
    // Keyfile helpers (0600 permissions + ZeroizeOnDrop)
    KeyFile, load_keyfile, load_or_generate_keyfile, save_keyfile,
    write_keyfile_record, parse_peer_id_hex, parse_relay_id_hex,
    // M-of-N Signed Topology Manifest helpers
    SignedTopologyManifest, EpochTopology, RelayDescriptor,
    AuthoritySignature, ManifestRelayEntry, DEFAULT_RENDEZVOUS_K,
    create_signed_manifest, load_manifest, save_manifest,
    verify_manifest, verify_manifest_file, relay_descriptor,
    // Unsigned topology helpers
    UnsignedTopologySnapshot, load_unsigned_topology_json,
    DEFAULT_UNSIGNED_POW_BUCKET_SECS, DEFAULT_UNSIGNED_POW_BITS,
    DEFAULT_UNSIGNED_INITIAL_TIME_SECS,
    // Telemetry & unified error
    ActiveRelaySnapshot, SessionMetrics, SessionStats, SdkError, Bytes,
    // Credit-flow-controlled stream multiplexer
    mux::{
        MuxSession, MuxAcceptor, MuxStream, MuxReadHalf, MuxWriteHalf,
        MuxConfig, MuxRole, proxy_tcp_and_mux,
        DEFAULT_MAX_CONCURRENT_STREAMS, INITIAL_STREAM_WINDOW,
        MAX_MUX_PAYLOAD, WINDOW_UPDATE_THRESHOLD,
    },
};
```

---

## 3. 10-Line Quickstart (Listener & Dialer)

### Listener (Anna)

```rust,no_run
use nym_blind_sdk::{load_or_generate_keyfile, BlindNode, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let key = load_or_generate_keyfile("anna.key.json", Some("anna"))?;
    let node = BlindNode::builder().identity(key).topology_file("live_topology.json").build().await?;
    println!("Anna PeerId: {}", node.peer_id());

    let mut listener = node.listen().await?;
    let mut stream = listener.accept().await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    stream.write_all(&buf).await?;
    stream.shutdown().await?;
    drop((stream, listener));
    node.shutdown().await
}
```

### Dialer (John)

```rust,no_run
use nym_blind_sdk::{parse_peer_id_hex, BlindNode, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let anna: nym_blind_sdk::PeerId = parse_peer_id_hex("<ANNA_64_HEX_PEER_ID>")?;
    let node = BlindNode::builder().topology_file("live_topology.json").build().await?;
    let mut stream = node.dial(anna).await?;
    stream.write_all(b"hello over disjoint blind Nym relays!").await?;
    stream.shutdown().await?;

    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await?;
    assert_eq!(echoed, b"hello over disjoint blind Nym relays!");
    drop(stream);
    node.shutdown().await
}
```

---

## 4. Identity & `0600` Keyfile Management

Every endpoint is identified solely by a torsion-free, prime-order Ed25519 public key (`PeerId`, 32 bytes / 64 hex characters). During `Noise_IK` handshakes, Ed25519 keys are birationally mapped to X25519 static keys, while HRW rendezvous registration blinds the Ed25519 keypair per epoch into an unlinkable `BlindedPeerId`.

### Key Generation, Persistence & Parsing

```rust,no_run
use nym_blind_sdk::{
    load_keyfile, load_or_generate_keyfile, parse_peer_id_hex, parse_relay_id_hex,
    save_keyfile, KeyFile, SdkError,
};

fn manage_identities() -> Result<(), SdkError> {
    // 1. Load an existing keyfile or atomically create one with Unix `0600` permissions:
    let identity = load_or_generate_keyfile("keys/service.key.json", Some("hidden-api"))?;
    println!("Public PeerId (shareable): {}", identity.peer_id());

    // 2. Or generate in RAM and save explicitly:
    let (fresh_kp, record) = KeyFile::generate(Some("ephemeral-worker".to_string()));
    save_keyfile("keys/worker.key.json", &fresh_kp, Some("ephemeral-worker"))?;

    // `Debug` output automatically redacts `secret_seed`:
    println!("Safe debug output: {:?}", record);

    // 3. Reload and verify (checks derived public key == declared `peer_id` & rejects torsion points):
    let reloaded = load_keyfile("keys/worker.key.json")?;
    assert_eq!(fresh_kp.peer_id(), reloaded.peer_id());

    // 4. Parse hex strings from CLI / config / environment variables:
    let parsed_peer = parse_peer_id_hex(&identity.peer_id().to_string())?;
    let _parsed_relay = parse_relay_id_hex(
        "0101010101010101010101010101010101010101010101010101010101010101",
    )?;
    assert_eq!(parsed_peer, identity.peer_id());
    Ok(())
}
```

### On-Disk Keyfile JSON Format (`0600`)

```json
{
  "label": "hidden-api",
  "peer_id": "8b6579c4fd6c8c30a1e47b8e1c9d0b2f3a4e5f60718293a4b5c6d7e8f9012345",
  "secret_seed": "<64-hex-32-byte-ed25519-seed>"
}
```

---

## 5. Off-Chain M-of-N Signed `EpochTopology` Manifests

`nym-blind-transport` requires **no blockchain, smart contracts, or central directory servers**. Instead, an off-chain M-of-N quorum of directory authorities signs a compact JSON `SignedTopologyManifest` listing the active epoch's blind relays (`RelayId` + Nym base58 address) and `EpochSeed`.

### Creating & Multi-Party Co-Signing a Manifest

```rust,no_run
use nym_blind_sdk::{
    create_signed_manifest, load_manifest, parse_relay_id_hex, relay_descriptor,
    save_manifest, verify_manifest_file, EpochSeed, KeyFile, SdkError,
};

fn build_and_verify_2_of_3_manifest() -> Result<(), SdkError> {
    // 3 offline directory authorities (M = 2 quorum required):
    let (auth1, _) = KeyFile::generate(Some("auth-1".into()));
    let (auth2, _) = KeyFile::generate(Some("auth-2".into()));
    let (auth3, _) = KeyFile::generate(Some("auth-3".into()));
    let authority_pubkeys = vec![auth1.peer_id(), auth2.peer_id(), auth3.peer_id()];

    // At least 4 blind relays are recommended so `Tx` (2) and `Rx` (2) sets are strictly disjoint:
    let relays = vec![
        relay_descriptor(parse_relay_id_hex(&"01".repeat(32))?, "<nym-relay-1-base58-addr>"),
        relay_descriptor(parse_relay_id_hex(&"02".repeat(32))?, "<nym-relay-2-base58-addr>"),
        relay_descriptor(parse_relay_id_hex(&"03".repeat(32))?, "<nym-relay-3-base58-addr>"),
        relay_descriptor(parse_relay_id_hex(&"04".repeat(32))?, "<nym-relay-4-base58-addr>"),
    ];

    // Step 1: Create and sign directly with 2 of the 3 authorities:
    let epoch_id = 42;
    let epoch_seed = EpochSeed::from_bytes([0xAB; 32]);
    let manifest = create_signed_manifest(
        epoch_id,
        epoch_seed,
        relays,
        2, // threshold_m
        &authority_pubkeys,
        &[&auth1, &auth3],
    )?;
    save_manifest("live_topology.json", &manifest)?;

    // Optional incremental co-signing workflow:
    let mut loaded = load_manifest("live_topology.json")?;
    loaded.sign_with(&auth2).map_err(|e| SdkError::Manifest(e.to_string()))?;
    save_manifest("live_topology.json", &loaded)?;

    // Step 2: Verify against pinned authority public keys (rejects tampering, unknown signers,
    // duplicate-signer forgery, or insufficient quorum):
    let verified_topology = verify_manifest_file(
        "live_topology.json",
        &authority_pubkeys,
        Some(2),
    )?;
    println!(
        "Verified epoch={} with {} blind relays",
        verified_topology.epoch_id(),
        verified_topology.len()
    );
    Ok(())
}
```

> **Security Tip:** Always pass `.trust_authorities(pinned_pubkeys)` (and optionally `.min_threshold(M)`) to `BlindNode::builder()` in production. When `trust_authorities` is empty, `verify_manifest` checks the quorum against the authority set declared inside the manifest itself, so a self-signed manifest can pass.

### 5.1 Unsigned topology snapshots

`EpochTopology::from_unsigned(...)` builds the same structural topology without M-of-N signatures. `from_unsigned_with_defaults(...)` applies `DEFAULT_UNSIGNED_POW_BUCKET_SECS = 60`, `DEFAULT_UNSIGNED_INITIAL_TIME_SECS = 0`, and `DEFAULT_UNSIGNED_POW_BITS = 8`. `load_unsigned_topology_json` parses the JSON snapshot used by the CLI `--unsigned-topology` flag.

```rust,no_run
use nym_blind_sdk::{
    load_unsigned_topology_json, relay_descriptor, BlindNode, EpochSeed, EpochTopology,
    RelayId, SdkError,
};

fn load_unsigned() -> Result<EpochTopology, SdkError> {
    let json = std::fs::read_to_string("unsigned_topology.json")
        .map_err(SdkError::Io)?;
    Ok(load_unsigned_topology_json(&json)?)
}

fn build_unsigned() -> Result<EpochTopology, SdkError> {
    let relays = vec![
        relay_descriptor(RelayId::from_bytes([0x01; 32]), "<nym-relay-1-base58-addr>"),
        relay_descriptor(RelayId::from_bytes([0x02; 32]), "<nym-relay-2-base58-addr>"),
        relay_descriptor(RelayId::from_bytes([0x03; 32]), "<nym-relay-3-base58-addr>"),
        relay_descriptor(RelayId::from_bytes([0x04; 32]), "<nym-relay-4-base58-addr>"),
    ];
    Ok(EpochTopology::from_unsigned_with_defaults(
        1,
        EpochSeed::from_bytes([0x11; 32]),
        relays,
    )?)
}

async fn start_unsigned(topology: EpochTopology) -> Result<(), SdkError> {
    let node = BlindNode::builder()
        .unsigned_topology(topology)
        .build()
        .await?;
    node.shutdown().await
}
```

Unsigned JSON requires `epoch_id`, a 64-hex `epoch_seed`, and `relays[{relay_id, address}]`. Unknown fields are rejected, so a signed manifest cannot be loaded on this path. This path does **not** authenticate the relay set. Keep signed manifests as the production trust path.

### 5.2 Dual-epoch grace window

During a cutover, supply a second topology whose `epoch_id` differs from the primary epoch:

```rust,ignore
BlindNode::builder()
    .unsigned_topology(primary)
    .grace_topology(previous)
    .grace_expires_at_unix_secs(grace_until)
```

Listen opens intro and wake slots on both epochs. Dial tries the primary epoch first and falls back to the grace topology on `PeerOffline` or timeout. After `grace_expires_at_unix_secs`, the grace topology is ignored. Relays accept the previous epoch with `BlindRelayNodeBuilder::grace_epoch(epoch_id, epoch_seed, until)`.

---

## 6. Configuring `BlindNode` (`BlindNodeBuilder` Reference)

`BlindNode::builder()` validates configuration and, on the signed path, M-of-N topology signatures before connecting ephemeral Nym mixnet gateway clients.

### Complete `BlindNodeBuilder` Method Reference

| Builder Method | Default | Description |
|---|---|---|
| `.ephemeral_identity()` | **Default** | Generates a fresh in-RAM Ed25519 `IdentityKeypair` (`ZeroizeOnDrop`). |
| `.identity(kp)` | — | Uses an explicit in-memory `IdentityKeypair`. |
| `.identity_file(path)` | — | Loads and validates a JSON keyfile from `path`. |
| `.topology_file(path)` | *Required*\* | Loads and M-of-N verifies a `SignedTopologyManifest` JSON file. |
| `.topology_manifest(m)` | *Required*\* | Verifies an in-memory `SignedTopologyManifest`. |
| `.verified_topology(t)` | *Required*\* | Uses a pre-verified `EpochTopology`. |
| `.unsigned_topology(t)` | *Required*\* | Uses an `EpochTopology` built with `from_unsigned`. Does not verify M-of-N signatures. |
| `.grace_topology(t)` | `None` | Accepts a second epoch topology during cutover. Its `epoch_id` must differ from the primary epoch. |
| `.grace_expires_at_unix_secs(ts)` | `None` | Unix timestamp after which `.grace_topology(...)` is ignored. |
| `.trust_authorities(pks)` | `[]` (self-quorum) | Pins trusted Ed25519 authority `PeerId`s for root-of-trust verification. |
| `.min_threshold(m)` | `manifest.threshold_m` | Minimum valid signatures required from pinned `trust_authorities`. Ignored when `trust_authorities` is empty. |
| `.nym_mode(mode)` | `NymMixnetMode::NymDefault` | Selects stock Nym production anonymity vs. local dev fast mode. |
| `.traffic_profile(p)` | `TrafficProfile::ElasticBulk` | Selects `ElasticBulk` or `ConstantRate { interval_ms }`. |
| `.recovery_profile(r)` | `RecoveryProfile::Standard` | Selects `Standard`, `Interactive`, or `ConstantRateCoverFec`. |
| `.enable_wake_capsule(b)` | `true` | Enables automatic offline `WakeCapsule` deposit & reverse connect on `dial()`. |
| `.gateways(n)` | `2` | Number of concurrent ephemeral Nym clients in `GatewayPool` ($\ge 1$). |
| `.surbs_per_frame(k)` | `1` | Physical Nym Sphinx SURBs minted per logical `1,544 B` frame ($\ge 1$). |
| `.preferred_gateway(gw)` | `None` | Optional Nym gateway base58 identity. When set, every pool client calls `request_gateway` and connects to that gateway. |
| `.transport_config(cfg)` | `TransportConfig::default()` | Escape hatch for advanced ARQ, SURB, Hop-Scotch, and buffer tuning. |

*\*Exactly one of `.topology_file(...)`, `.topology_manifest(...)`, `.verified_topology(...)`, or `.unsigned_topology(...)` must be provided.*

---

### 6.1 Runtime Nym Modes (`NymMixnetMode`)

```rust
use nym_blind_sdk::NymMixnetMode;

// Parse from CLI / environment string ("nym-default" | "nym-development"):
let mode: NymMixnetMode = "nym-default".parse()?;
```

- **`NymMixnetMode::NymDefault` (`#[default]` — Production):**
  Runs with **100% stock `nym-sdk 4.0.0` `DebugConfig::default()`** across all traffic, client-side `50 pkt/s` Poisson packet distribution (`disable_main_poisson_packet_distribution = false`), packet delays, loop cover traffic, and acknowledgements.
  > **Bandwidth Note:** Each stock `nym-default` gateway client emits `~50 Sphinx packets/s` (`~0.97 Mbps` continuous upload cover stream). On constrained residential upload links (`<= 5 Mbps`), prefer `.gateways(1)` if co-locating multiple nodes on the same uplink.
- **`NymMixnetMode::NymDevelopment` (Local Multi-Process Dev / CI):**
  Preserves live 3-hop Nym mainnet Sphinx routing and `2s` loop cover traffic, but sets `disable_main_poisson_packet_distribution = true` and filters for `>= 90` node/gateway performance so 6–10 co-located processes on one machine do not saturate local upload queues. Emits a startup `tracing::warn!`.

---

### 6.2 Traffic Shaping Profiles (`TrafficProfile`)

- **`TrafficProfile::default_elastic_bulk()`** (`TrafficProfile::ElasticBulk { max_in_flight: 64, surb_batch_size: 20 }`):
  Burst-friendly streaming with **zero idle dummy frames** (ideal for file transfers, HTTP/APIs, git, database replication, and general interactive tunnels).
- **`TrafficProfile::default_constant_rate()`** (`TrafficProfile::ConstantRate { interval_ms: 250 }`):
  Emits exactly one uniform `1,544 B` encrypted `FixedWireFrame` every `interval_ms` (`>= 1`), seamlessly injecting encrypted `DummyPadding` frames whenever no application data or control frame is pending while respecting `dummy_credit_reserve` so cover traffic never starves real frames of SURBs.

---

### 6.3 Tail-Latency & Loss-Recovery Profiles (`RecoveryProfile`)

Three `RecoveryProfile` presets are available. Throughput depends on the live mixnet, so the table describes behavior rather than a fixed KiB/s result.

| Profile | Recommended Pairing | Behavior |
|---|---|---|
| **`RecoveryProfile::Standard`** *(default)* | General `ElasticBulk` transfers | Selective-ACK ARQ with adaptive Karn SRTT/RTO, alternate-path retransmission, and burst-tail `ACK_NOW`. No hedge and no tail-loss probe. |
| **`RecoveryProfile::Interactive`** | SSH, chat, RPC, interactive `MuxSession` tunnels over `ElasticBulk` | Races a fresh-nonce `DataFlags::HEDGED` duplicate across an alternate `Tx` relay **only** when `in_flight <= 2` or on `FIN`, enables burst-tail `ACK_NOW` with a `15 ms` coalescing window, and arms a Tail Loss Probe (`max(1.3 × SRTT, 4.5s)`). The hedge stops once more than 2 frames are in flight. |
| **`RecoveryProfile::ConstantRateCoverFec`** | `TrafficProfile::ConstantRate` sessions | Upgrades scheduled idle `DummyPadding` cover-traffic ticks into systematic `XOR-6` `FecParityFrame`s and arms idle-slot TLPs. The parity frame replaces the dummy slot, so it adds no extra cover-slot packet. |

```rust,no_run
use nym_blind_sdk::{BlindNode, NymMixnetMode, RecoveryProfile, SdkError, TrafficProfile};

async fn build_low_latency_interactive_node() -> Result<BlindNode, SdkError> {
    BlindNode::builder()
        .identity_file("keys/client.key.json")
        .topology_file("live_topology.json")
        .nym_mode(NymMixnetMode::NymDefault)
        .traffic_profile(TrafficProfile::default_elastic_bulk())
        .recovery_profile(RecoveryProfile::Interactive)
        .build()
        .await
}

async fn build_constant_rate_cover_fec_node() -> Result<BlindNode, SdkError> {
    BlindNode::builder()
        .identity_file("keys/high_sec.key.json")
        .topology_file("live_topology.json")
        .nym_mode(NymMixnetMode::NymDefault)
        .traffic_profile(TrafficProfile::ConstantRate { interval_ms: 250 })
        .recovery_profile(RecoveryProfile::ConstantRateCoverFec)
        .build()
        .await
}
```

---

### 6.4 Advanced Low-Level Escape Hatch (`TransportConfig`)

For specialized deployments (e.g., aggressive Hop-Scotch relay rotation every 120 seconds or every 200 frames, custom buffer capacities, or custom `WakeCapsule` timeouts), customize `TransportConfig` directly:

```rust,no_run
use std::time::Duration;
use nym_blind_sdk::{BlindNode, RecoveryProfile, SdkError, TransportConfig};

async fn build_rotating_node() -> Result<BlindNode, SdkError> {
    let mut tcfg = TransportConfig::default();
    // Automatically rotate active Rx blind relays via Make-Before-Break every 3 minutes
    // OR every 250 frames without dropping a single byte:
    tcfg.hop_scotch_interval = Some(Duration::from_secs(180));
    tcfg.hop_scotch_frame_threshold = Some(250);
    tcfg.write_buffer_bytes = 256 * 1024;
    tcfg.read_buffer_bytes = 512 * 1024;
    tcfg.wake_wait_timeout = Duration::from_secs(300);

    BlindNode::builder()
        .topology_file("live_topology.json")
        .transport_config(tcfg)
        .recovery_profile(RecoveryProfile::Interactive) // explicit builder methods override `tcfg`
        .build()
        .await
}
```

---

## 7. `BlindListener` & `BlindStream` (Streams, Datagrams, Live Rotation & Telemetry)

### 7.1 Accepting & Dialing Connections (Including Offline `WakeCapsule` Handoff)

When `node.listen().await?` runs:
1. It derives the epoch-blinded `BlindedPeerId` and deterministically selects `k = 3` HRW intro relays from `EpochTopology`.
2. It registers anonymous SURB-backed `OpenIntro` slots at all 3 HRW relays.
3. It immediately polls those 3 HRW relays for any pending `<= 4 KiB` `Noise_IK`-encrypted `WakeCapsule`s deposited while the node was offline, deduplicates identical capsules (`3 -> 1`), and transparently completes reverse handshakes into `listener.accept().await?`.

When `node.dial(remote_peer_id).await?` runs:
1. It derives the target's `BlindedPeerId` and queries the `k = 3` HRW intro relays.
2. If the target is online, it opens `paths_per_direction = 2` blind `Rx` channels strictly disjoint from the target's advertised `Tx` relays (`Tx ∩ Rx = ∅`) and completes a 1-RTT mutual `Noise_IK` handshake.
3. If all `k = 3` HRW relays report `PeerOffline`:
   - When `.enable_wake_capsule(true)` (default): `dial()` automatically opens temporary reverse rendezvous channels, deposits encrypted epoch-bound `WakeCapsule`s across all `k = 3` HRW relays, and awaits the woken peer's reverse handshake (up to `wake_wait_timeout`, default `180s`).
   - When `.enable_wake_capsule(false)`: `dial()` immediately returns `Err(SdkError::PeerOffline)`.

```rust,no_run
use nym_blind_sdk::{BlindNode, PeerId, SdkError, TrafficProfile};

async fn dial_with_custom_profile(node: &BlindNode, peer: PeerId) -> Result<(), SdkError> {
    match node
        .dial_with_profile(peer, TrafficProfile::ConstantRate { interval_ms: 250 })
        .await
    {
        Ok(mut stream) => {
            println!(
                "Connected to {} | NymMode={} | Recovery={}",
                stream.remote_peer_id(),
                node.nym_mode(),
                node.recovery_profile()
            );
            tokio::io::AsyncWriteExt::shutdown(&mut stream).await?;
            Ok(())
        }
        Err(SdkError::PeerOffline) => {
            eprintln!("Peer {peer} is currently offline (wake fallback disabled)");
            Ok(())
        }
        Err(e) => Err(e),
    }
}
```

---

### 7.2 Reliable `AsyncRead + AsyncWrite` Lifecycle & Half-Close Semantics

`BlindStream` implements `tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin`, making it directly compatible with `tokio::io::copy_bidirectional`, `tokio_util::codec::Framed`, TLS/HTTP wrappers, or `MuxSession`.

- **Bounded Backpressure:** `poll_write` applies async backpressure once `write_buffer_bytes` (`128 KiB` default) is full; `poll_read` applies end-to-end flow control across `read_buffer_bytes` (`256 KiB` default).
- **`stream.flush().await`:** Resolves once **all** buffered bytes have been transmitted *and* cumulatively acknowledged by the remote peer's ARQ engine.
- **`stream.shutdown().await` (Half-Close `FIN`):** Queues an in-order encrypted `DataFlags::FIN` frame and awaits cumulative acknowledgement of the entire stream including `FIN`, while leaving the **read half open** so you can continue reading the peer's response until `EOF` (`0` bytes read).
- **`node.shutdown().await` (Clean Relay Teardown):** Always call `node.shutdown().await` before process exit so every active blind relay channel receives its authenticated `CloseChannel` (`close_commit`) message and wipes its RAM slot immediately.

---

### 7.3 Unordered Encrypted Datagrams

Alongside the reliable byte stream, every `BlindStream` supports unordered, fixed-size-padded (`1,544 B` on wire) encrypted datagrams up to `1,448 B` (`MAX_DATA_PAYLOAD_SIZE`):

```rust,no_run
use nym_blind_sdk::{BlindStream, Bytes, SdkError};

async fn exchange_datagrams(stream: &BlindStream) -> Result<(), SdkError> {
    // Maximum payload per datagram is 1,448 bytes (returns `SdkError::Transport` if exceeded):
    stream.send_datagram(Bytes::from_static(b"heartbeat-ts=1735420000")).await?;

    let inbound: Bytes = stream.recv_datagram().await?;
    println!("Received {} B encrypted datagram", inbound.len());
    Ok(())
}
```

---

### 7.4 Live Relay Inspection, Dynamic Traffic Profiles & Hop-Scotch Rotation

```rust,no_run
use std::collections::HashSet;
use nym_blind_sdk::{BlindStream, RelayId, SdkError, TrafficProfile};

async fn inspect_and_rotate(stream: &BlindStream) -> Result<(), SdkError> {
    // 1. Verify strict split-path disjointness (`Tx ∩ Rx == ∅`):
    let snap = stream.active_relay_snapshot();
    let tx: HashSet<RelayId> = snap.tx_all.iter().copied().collect();
    let rx: HashSet<RelayId> = snap.rx_all.iter().copied().collect();
    assert!(tx.is_disjoint(&rx), "Tx and Rx blind relay sets never overlap");

    // 2. Trigger an immediate Make-Before-Break Hop-Scotch rotation of the oldest Rx relay
    //    (zero dropped or duplicated stream bytes):
    stream.trigger_rotation().await?;

    // 3. Dynamically switch between ElasticBulk and ConstantRate mid-session
    //    (notifies the remote peer in-band via an encrypted `ControlFrame::ProfileUpdate`):
    stream
        .set_traffic_profile(TrafficProfile::ConstantRate { interval_ms: 250 })
        .await?;

    Ok(())
}
```

---

### 7.5 Session Telemetry (`SessionMetrics` / `SessionStats` Reference)

Call `let m: SessionMetrics = stream.stats();` at any time (non-blocking `watch` snapshot):

| Field | Type | Meaning |
|---|---|---|
| `frames_sent` / `frames_received` | `u64` | Total `1,544 B` encrypted session frames sent / received. |
| `control_acks_sent` | `u64` | Standalone control ACK frames sent. |
| `bytes_sent` / `bytes_received` | `u64` | Application stream payload bytes transmitted / delivered. |
| `frames_retransmitted` | `u64` | ARQ RTO retransmissions (automatically rotated onto alternate healthy `Tx` relays). |
| `srtt_ms` | `Option<u64>` | Karn-unambiguous smoothed round-trip time across the 2× Nym blind splice (`ms`). |
| `rto_ms` | `u64` | Current adaptive retransmission timeout (`SRTT + 4*RTTVAR + jitter_floor`, `ms`). |
| `hedged_dups_sent` | `u64` | Selective hedge + TLP duplicate copies transmitted onto alternate `Tx` relays. |
| `hedged_dups_dropped` | `u64` | Losing `DataFlags::HEDGED` copies silently deduplicated at the receiver. |
| `tlp_probes_sent` | `u64` | Tail Loss Probes fired before full RTO expiry (without halving `cwnd`). |
| `fec_parity_sent` | `u64` | Total `ControlFrame::FecParity` frames emitted. |
| `fec_parity_from_cover_slots` | `u64` | `ConstantRate` idle cover slots replaced by `FecParity` frames. |
| `fec_frames_recovered` | `u64` | Missing/straggler data frames reconstructed inline via XOR parity in `0` extra RTTs. |
| `dummy_frames_sent` / `dummy_frames_received` | `u64` | Encrypted `ConstantRate` cover-traffic dummy frames sent / received. |
| `datagrams_sent` / `datagrams_received` | `u64` | Unordered encrypted datagrams sent / received. |
| `surb_replenishments_sent` / `surb_replenish_acks_received` | `u64` | Proactive `ReplenishSurbs` batches sent and relay ground-truth ACKs received. |
| `hop_scotch_rotations_completed` | `u64` | Completed Make-Before-Break mid-stream relay rotations. |
| `failovers_completed` | `u64` | Completed reactive dead-relay failovers. |
| `old_channels_closed` | `u64` | Retired relay channels explicitly wiped via authenticated `CloseChannel`. |
| `per_tx_relay_sent` / `per_rx_relay_received` | `HashMap<RelayId, u64>` | Per-relay frame distribution counters across active and rotated relays. |

---

## 8. Stream Multiplexing (`nym_blind_sdk::mux`) & Custom TCP Tunnels

Establishing a new `BlindStream` over the live Nym mixnet requires an HRW intro, `OpenChannel` setup, and a `Noise_IK` handshake, so each fresh dial pays multiple mixnet round trips. `nym_blind_sdk::mux` lets you dial **once** and open additional full-duplex logical `MuxStream`s over that single `BlindStream` without repeating that handshake.

### Key Multiplexer Properties
- **Trait Compatibility:** `MuxStream` implements `tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin`.
- **Per-Stream Credit Flow Control:** Each stream starts with `INITIAL_STREAM_WINDOW = 64 KiB` receive credit and emits `WINDOW_UPDATE` every `WINDOW_UPDATE_THRESHOLD = 16 KiB` consumed, preventing a stalled reader on stream `#1` from blocking stream `#3` or exhausting RAM.
- **Strict Anti-DoS Bounds:** Frame headers are validated against `max_frame_payload` (`<= MAX_MUX_PAYLOAD = 16 KiB`) prior to allocation; concurrent streams are capped at `max_concurrent_streams` (`DEFAULT_MAX_CONCURRENT_STREAMS = 64`, excess `OPEN` frames receive immediate `RST`).

---

### 8.1 Multiplexing Concurrent `MuxStream`s Over One `BlindStream`

```rust,no_run
use nym_blind_sdk::mux::{MuxConfig, DEFAULT_MAX_CONCURRENT_STREAMS, MAX_MUX_PAYLOAD};
use nym_blind_sdk::{BlindListener, BlindNode, PeerId, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn run_mux_server(listener: &mut BlindListener) -> Result<(), SdkError> {
    let cfg = MuxConfig {
        max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
        max_frame_payload: MAX_MUX_PAYLOAD,
    };
    let (remote_peer, relay_snap, mux_session, mut acceptor) = listener.accept_mux(cfg).await?;
    println!(
        "Accepted MuxSession from {remote_peer} (tx={:?}, rx={:?})",
        relay_snap.tx_active, relay_snap.rx_active
    );

    let mut tasks = tokio::task::JoinSet::new();
    while let Some(mut stream) = acceptor.accept().await {
        let sid = stream.stream_id();
        tasks.spawn(async move {
            let mut req = Vec::new();
            stream.read_to_end(&mut req).await?; // waits for client half-close (`FIN`)
            stream.write_all(&req).await?;
            stream.shutdown().await
        });
    }
    while tasks.join_next().await.is_some() {}
    mux_session.go_away().await;
    Ok(())
}

async fn run_mux_client(node: &BlindNode, server_peer: PeerId) -> Result<(), SdkError> {
    let mux = node.dial_mux(server_peer, MuxConfig::default()).await?;

    // Open multiple concurrent logical streams over the same warm BlindStream:
    let mut rpc_stream = mux.open_stream().await?;
    let mut bulk_stream = mux.open_stream().await?;

    let rpc_fut = async move {
        rpc_stream.write_all(b"GET /status").await?;
        rpc_stream.shutdown().await?;
        let mut resp = Vec::new();
        rpc_stream.read_to_end(&mut resp).await?;
        Ok::<Vec<u8>, std::io::Error>(resp)
    };
    let bulk_fut = async move {
        let blob = vec![0x7F; 64 * 1024];
        bulk_stream.write_all(&blob).await?;
        bulk_stream.shutdown().await?;
        let mut resp = Vec::new();
        bulk_stream.read_to_end(&mut resp).await?;
        Ok::<usize, std::io::Error>(resp.len())
    };

    let (rpc_resp, bulk_len) = tokio::try_join!(rpc_fut, bulk_fut)?;
    println!("RPC={:?}, Bulk echoed={} B", String::from_utf8_lossy(&rpc_resp), bulk_len);

    // Graceful session teardown (`GOAWAY`):
    mux.go_away().await;
    Ok(())
}
```

---

### 8.2 Lock-Free Split Halves (`MuxReadHalf` & `MuxWriteHalf`) & Half-Close

For full-duplex protocols (such as WebSockets, SSH, or interactive chat) where one task reads continuously while another task writes concurrently:

```rust,no_run
use nym_blind_sdk::mux::MuxStream;

async fn full_duplex_split(stream: MuxStream) -> std::io::Result<()> {
    let (mut reader, mut writer) = stream.split();

    let writer_task = tokio::spawn(async move {
        writer.write_all(b"stream chunk 1\n").await?;
        writer.write_all(b"stream chunk 2\n").await?;
        writer.finish().await // sends TCP-style `FIN` while `reader` stays open!
    });

    while let Some(chunk) = reader.recv().await? {
        println!("Inbound chunk: {} B", chunk.len());
    }

    writer_task.await.map_err(std::io::Error::other)??;
    Ok(())
}
```

If an upstream target fails mid-stream, call `stream.reset().await` (or `writer.reset().await`) to emit an immediate `RST` frame without affecting any other multiplexed streams on the session.

---

### 8.3 Recipe: Application-Agnostic TCP Tunnel (`proxy_tcp_and_mux` + Auto-Reconnect)

`nym_blind_sdk::mux::proxy_tcp_and_mux(tcp_stream, mux_stream)` bridges any `tokio::net::TcpStream` and `MuxStream` bidirectionally with proper half-close (`FIN` $\leftrightarrow$ `shutdown`) and `RST` propagation:

```rust,no_run
use std::sync::Arc;
use std::time::Duration;
use nym_blind_sdk::mux::{proxy_tcp_and_mux, MuxConfig, MuxSession};
use nym_blind_sdk::{BlindNode, PeerId, RecoveryProfile, SdkError};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

pub async fn forward_local_tcp_port(
    topology_path: &str,
    remote_service_peer: PeerId,
    local_bind: &str,
) -> Result<(), SdkError> {
    let node = Arc::new(
        BlindNode::builder()
            .topology_file(topology_path)
            .recovery_profile(RecoveryProfile::Interactive)
            .enable_wake_capsule(true)
            .build()
            .await?,
    );

    let initial_mux = node.dial_mux(remote_service_peer, MuxConfig::default()).await?;
    let active_mux: Arc<RwLock<Option<MuxSession>>> = Arc::new(RwLock::new(Some(initial_mux)));

    // Background auto-reconnect supervisor watching `sess.closed().await`:
    {
        let sup_node = Arc::clone(&node);
        let sup_mux = Arc::clone(&active_mux);
        tokio::spawn(async move {
            loop {
                if let Some(sess) = sup_mux.read().await.clone() {
                    sess.closed().await;
                    *sup_mux.write().await = None;
                }
                match sup_node.dial_mux(remote_service_peer, MuxConfig::default()).await {
                    Ok(fresh) => *sup_mux.write().await = Some(fresh),
                    Err(_) => tokio::time::sleep(Duration::from_secs(3)).await,
                }
            }
        });
    }

    let listener = TcpListener::bind(local_bind).await?;
    loop {
        let (tcp, _) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        if let Some(mux) = active_mux.read().await.clone().filter(|m| !m.is_closed()) {
            tokio::spawn(async move {
                if let Ok(mux_stream) = mux.open_stream().await {
                    let _ = proxy_tcp_and_mux(tcp, mux_stream).await;
                }
            });
        }
    }
}
```

---

## 9. Embedding a RAM-Only Blind Relay (`BlindRelayNode`)

Operators and integration tests can embed RAM-only, type-level blind rendezvous & splicing relays programmatically using `BlindRelayNode::builder()`.

### `BlindRelayNodeBuilder` Reference

| Builder Method | Default | Description |
|---|---|---|
| `.relay_id(id)` | Random 32-byte `RelayId` | Explicit 32-byte public `RelayId`. |
| `.epoch_id(id)` | `1` | Active epoch number. |
| `.epoch_seed(seed)` | Random `EpochSeed` | 32-byte epoch seed used for BLAKE3 Hashcash PoW challenge derivation. |
| `.pow_base_bits(bits)` | `8` | Baseline leading-zero-bit PoW difficulty (ramps adaptively under flood). |
| `.max_channels(cap)` | `4096` | Hard cap on concurrent RAM-only splicing channels. |
| `.nym_mode(mode)` | `NymMixnetMode::NymDefault` | `NymDefault` (production) or `NymDevelopment` (local multi-process dev). |
| `.surbs_per_frame(k)` | `1` | Physical Nym SURBs per logical frame. |
| `.preferred_gateway(gw)` | `None` | Optional Nym gateway base58 identity. When set, the relay calls `request_gateway` and connects to that gateway. |
| `.storage_dir(dir)` | `None` (ephemeral) | `Some(dir)` persists Nym keys, gateway registration, and `blind_relay_id` under `dir`. |
| `.force_relay_id(force)` | `false` | Allows overwriting an existing `<storage_dir>/blind_relay_id` when `.relay_id(...)` differs. |
| `.rotate_gateway(rotate)` | `false` | Allows migrating `<storage_dir>/gateway_registration.json` to a new Nym gateway. |
| `.pow_bucket_secs(secs)` | `60` | Stateless PoW time-bucket duration in seconds. |
| `.initial_time_secs(secs)` | `0` | Logical initial timestamp used by the PoW bucketing fallback. |
| `.relay_config(cfg)` | `None` | Full `RelayConfig` override (custom TTLs, wake-store caps, PoW window). |

---

### 9.1 Standalone Relay Example

```rust,no_run
use nym_blind_sdk::{BlindRelayNode, EpochSeed, NymMixnetMode, SdkError};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let relay = BlindRelayNode::builder()
        .epoch_id(1)
        .epoch_seed(EpochSeed::from_bytes([0x11; 32]))
        .pow_base_bits(10)
        .max_channels(4096)
        .nym_mode(NymMixnetMode::NymDefault)
        .build_and_start()
        .await?;

    println!("RelayId     : {}", relay.relay_id());
    println!("Nym Address : {}", relay.public_nym_address());

    tokio::signal::ctrl_c().await?;
    let final_stats = relay.shutdown().await;
    println!(
        "Stopped cleanly: channels_opened={} cells_forwarded={} wake_stored={}",
        final_stats.channels_opened,
        final_stats.cells_forwarded,
        final_stats.wake_store.accepted
    );
    Ok(())
}
```

---

### 9.2 Self-Contained Programmatic Network (4 Relays + M-of-N Manifest + Peers)

```rust,no_run
use nym_blind_sdk::{
    create_signed_manifest, relay_descriptor, BlindNode, BlindRelayNode, EpochSeed, IdentityKeypair,
    NymMixnetMode, RecoveryProfile, RelayDescriptor, SdkError,
};
use rand::rngs::OsRng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let epoch_id = 1;
    let epoch_seed = EpochSeed::from_bytes([0x55; 32]);

    // 1. Spawn 4 RAM-only Blind Relays concurrently:
    let mut relays = Vec::new();
    for _ in 0..4 {
        relays.push(
            BlindRelayNode::builder()
                .epoch_id(epoch_id)
                .epoch_seed(epoch_seed)
                .nym_mode(NymMixnetMode::NymDevelopment)
                .build_and_start()
                .await?,
        );
    }

    // 2. Sign an off-chain 2-of-2 topology manifest in memory:
    let descriptors: Vec<RelayDescriptor> =
        relays
            .iter()
            .map(|relay| relay_descriptor(relay.relay_id(), relay.public_nym_address()))
            .collect();
    let auth1 = IdentityKeypair::generate(&mut OsRng);
    let auth2 = IdentityKeypair::generate(&mut OsRng);
    let auth_pks = vec![auth1.peer_id(), auth2.peer_id()];
    let manifest = create_signed_manifest(
        epoch_id,
        epoch_seed,
        descriptors,
        2,
        &auth_pks,
        &[&auth1, &auth2],
    )?;

    // 3. Build Anna (listener) and John (dialer) with pinned trust authorities.
    //    `NymDevelopment` is only for this co-located demo. Production peers use `NymDefault`.
    let anna = BlindNode::builder()
        .topology_manifest(manifest.clone())
        .trust_authorities(auth_pks.clone())
        .nym_mode(NymMixnetMode::NymDevelopment)
        .recovery_profile(RecoveryProfile::Interactive)
        .build()
        .await?;
    let john = BlindNode::builder()
        .topology_manifest(manifest)
        .trust_authorities(auth_pks)
        .nym_mode(NymMixnetMode::NymDevelopment)
        .recovery_profile(RecoveryProfile::Interactive)
        .build()
        .await?;

    let anna_id = anna.peer_id();
    let mut listener = anna.listen().await?;

    let (mut j_stream, mut a_stream) =
        tokio::try_join!(john.dial(anna_id), listener.accept())?;

    j_stream.write_all(b"ping").await?;
    j_stream.shutdown().await?;

    let mut received = Vec::new();
    a_stream.read_to_end(&mut received).await?;
    assert_eq!(received, b"ping");

    drop((j_stream, a_stream, listener));
    tokio::try_join!(john.shutdown(), anna.shutdown())?;
    for r in relays {
        let _ = r.shutdown().await;
    }
    Ok(())
}
```

---

## 10. Error Handling (`SdkError` Reference)

Every fallible API in `nym-blind-sdk` returns `Result<T, SdkError>` (except `MuxSession::open_stream` and `AsyncRead`/`AsyncWrite` methods, which return `std::io::Result` for direct `tokio::io` composability, convertible via `?` into `SdkError::Io`).

| `SdkError` Variant | Retryable? | Cause & Recommended Handling |
|---|---|---|
| `SdkError::Config(msg)` | No | Missing topology source, identical primary/grace `epoch_id`, invalid `TrafficProfile` interval, or malformed hex ID. Fix builder inputs. |
| `SdkError::Keyfile(msg)` | No | Missing file, permission error, invalid hex seed, torsion Ed25519 point, or mismatched `peer_id`. |
| `SdkError::Manifest(msg)` | No (until refreshed) | JSON parse failure, unknown/duplicate signer, tampered relay list, or quorum $< M$. Fetch a valid signed manifest. |
| `SdkError::Crypto(msg)` | No | Ed25519/Noise AEAD verification failure or PoW iteration cap exceeded. |
| `SdkError::Mixnet(msg)` | Yes (with backoff) | Nym directory/gateway bootstrap timeout or transient websocket disconnect. |
| `SdkError::PeerOffline` | Yes (later) | Target peer has no active `OpenIntro` slots across all `k = 3` HRW relays (only returned when `.enable_wake_capsule(false)`). |
| `SdkError::Timeout(op)` | Yes (with backoff) | Handshake, relay control exchange, or `WakeCapsule` reverse-connect wait exceeded configured deadline. |
| `SdkError::Transport(msg)` | Context-dependent | Session closed, datagram $> 1,448\text{ B}$, or topology has insufficient healthy relays. |
| `SdkError::Mux(msg)` | Re-dial session | Multiplexer framing violation or session closed; open a fresh `MuxSession`. |
| `SdkError::Io(io_err)` | Context-dependent | Underlying OS file/socket error or `BrokenPipe` on closed `BlindStream`/`MuxStream`. |

---

## 11. Runnable SDK Examples Catalog (`crates/nym-blind-sdk/examples/`)

Build all 11 runnable examples at once with `cargo build -p nym-blind-sdk --examples`:

| Example | Network Required? | Capabilities Demonstrated |
|---|---|---|
| `multi_party_topology_ceremony` | **Offline (`<100 ms`)** | `0600` keyfiles, 3-of-5 air-gapped M-of-N manifest signing ceremony, tamper rejection, and epoch-blinded HRW `k = 3` unlinkability. |
| `echo_server` & `echo_client` | Live Nym (`topology.json`) | Minimal `BlindNode` listener & dialer exchanging reliable `BlindStream` bytes + unordered encrypted datagrams. |
| `embedded_network` | Live Nym (zero config) | Programmatically spawns 4 RAM-only `BlindRelayNode`s, signs a 2-of-3 manifest, pins `.trust_authorities(...)`, verifies SHA-256 + datagrams, and prints `RelayStats`. |
| `mux_streams` | Live Nym (`topology.json`) | Concurrent chat + `64 KiB` bulk `MuxStream`s multiplexed over one shared `BlindStream`. |
| `full_duplex_rpc` | Live Nym (auto or file) | Length-prefixed JSON-RPC request/response + concurrent lock-free full-duplex `MuxStream::split()` (`MuxReadHalf` + `MuxWriteHalf`) streaming. |
| `tcp_tunnel` | Live Nym (`expose`/`forward`/`self-test`) | Embeddable Tor-style TCP service exposer + local TCP port forwarder (`proxy_tcp_and_mux`) with bounded concurrency and auto-reconnect supervisor. |
| `offline_wake_handoff` | Live Nym (auto or file) | Dialing an offline `PeerId`, depositing `k = 3` encrypted `WakeCapsule`s, booting the peer later, deduplicating `3 -> 1`, and completing reverse `BlindStream` handoff. |
| `hop_scotch_rotation` | Live Nym ($\ge 5$ relays) | Live mid-stream `trigger_rotation()` Make-Before-Break relay rotation + dynamic `set_traffic_profile()` switching during a `48 KiB` SHA-256-verified stream. |
| `constant_rate_cover_fec` | Live Nym (auto or file) | `TrafficProfile::ConstantRate` fixed-cadence cover traffic + `RecoveryProfile::ConstantRateCoverFec` cover-slot `XOR-6` parity that replaces the idle dummy frame. |
| `bench_ab` | Live Nym (`nym-default`) | Crash-safe JSONL interleaved A/B benchmark evaluating interactive tail latency (`p50`/`p95`/`p99`) and bulk SHA-256 throughput across `RecoveryProfile`s. |

---

## 12. Production Checklist & Operational Best Practices

1. **Always Use `NymMixnetMode::NymDefault` in Production:** Reserve `NymMixnetMode::NymDevelopment` strictly for local multi-process laptop/CI testing where 6–10 Nym clients share one host.
2. **Pin Trusted Directory Authorities:** Always configure `.trust_authorities(pinned_authority_pubkeys)` and `.min_threshold(M)` on `BlindNode::builder()` so manifests are verified against an immutable root of trust. Treat `.unsigned_topology(...)` as an explicit unauthenticated path, not as a replacement for signed manifests.
3. **Ensure $\ge 4$ Relays ($\ge 6$ Recommended) in `EpochTopology`:** `4` relays guarantee strict `Tx ∩ Rx = ∅` disjoint split paths (`2 Tx` + `2 Rx`); `6+` relays additionally provide spare disjoint relays for zero-downtime Make-Before-Break Hop-Scotch rotation and mid-stream dead-relay failover.
4. **Match `RecoveryProfile` to Your Workload:**
   - Interactive tunnels / SSH / RPC over `ElasticBulk` $\rightarrow$ `RecoveryProfile::Interactive`.
   - Pure bulk batch sync over `ElasticBulk` $\rightarrow$ `RecoveryProfile::Standard` (or `Interactive`, which hedges a frame only while `in_flight <= 2` or on `FIN`).
   - Cover-traffic-hardened `TrafficProfile::ConstantRate` $\rightarrow$ `RecoveryProfile::ConstantRateCoverFec` (parity replaces the idle dummy slot, inline XOR recovery).
5. **Multiplex Concurrent Connections via `MuxSession`:** Never call `node.dial(peer)` per HTTP request or per database query — establish one `MuxSession` (`node.dial_mux(...)`) and open lightweight `MuxStream`s (`mux.open_stream().await?`).
6. **Shut Down Cleanly (`stream.shutdown()` $\rightarrow$ `node.shutdown()`):** Half-close streams with `AsyncWriteExt::shutdown` so `FIN` is delivered reliably, and call `node.shutdown().await` on `SIGINT`/`SIGTERM` so relays immediately purge RAM channel state via authenticated `CloseChannel`.
