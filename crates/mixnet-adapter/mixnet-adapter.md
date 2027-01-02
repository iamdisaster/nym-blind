# mixnet-adapter

The only crate that talks to Nym. It hides `nym-sdk` 4.0 behind three small traits, so that `relay` and `transport` never touch a Nym type and can also run on an in-process mixnet in tests.

## Contents

- [Design](#design)
- [Traits](#traits)
- [Types](#types)
- [NymSdkBackend](#nymsdkbackend)
- [Nym modes](#nym-modes)
- [SURB accounting](#surb-accounting)
- [Gateway pool](#gateway-pool)
- [Persistent relay identity](#persistent-relay-identity)
- [Loopback mixnet](#loopback-mixnet)
- [Errors](#errors)
- [Tests](#tests)

## Design

A SURB (single-use reply block) lets someone answer a message without knowing who sent it. nym-blind depends on this: peers attach SURBs, relays consume them.

The traits make the rule part of the type system:

| Side | Can do | Cannot do |
| --- | --- | --- |
| Peer (`MixnetClient`) | Send to a relay address, attach SURBs, receive replies | See who replied |
| Relay (`BlindRelayEndpoint`) | Receive packets, answer by using up a SURB | Send to an address, see the sender's address |

A relay built on `BlindRelayEndpoint` has no method that reveals or accepts a client address. The adapter also never asks Nym to include the sender's own address in a message.

A message with SURBs carries a random **sender tag** from Nym. It does not reveal the address, but it is the same in all messages of one client to one relay, so whoever runs the relay can tell that they belong together. Nym adds the tag even to an anonymous message with 0 SURBs. The adapter therefore sends a message without SURBs as a regular Nym message, which contains only the payload.

## Traits

```rust,ignore
pub trait MixnetBackend: Send + Sync {
    async fn spawn_client(&self, gateway_hint: Option<GatewayId>)
        -> Result<Arc<dyn MixnetClient>, MixnetError>;
    async fn spawn_relay_endpoint(&self, relay_id: RelayId)
        -> Result<Arc<dyn BlindRelayEndpoint>, MixnetError>;
}

pub trait MixnetClient: Send + Sync {
    fn gateway_id(&self) -> GatewayId;
    async fn send_anonymous(&self, recipient: &MixnetAddress, payload: Vec<u8>, reply_surbs: u16)
        -> Result<(), MixnetError>;
    async fn recv(&self) -> Result<Vec<u8>, MixnetError>;
    async fn close(&self) -> Result<(), MixnetError>;
}

pub trait BlindRelayEndpoint: Send + Sync {
    fn relay_address(&self) -> MixnetAddress;
    async fn recv_blind(&self) -> Result<BlindInboundPacket, MixnetError>;
    async fn reply_with_surb(&self, surb: ReplySurb, payload: Vec<u8>) -> Result<(), MixnetError>;
}
```

There are two backends: `NymSdkBackend` (the real network) and `LoopbackMixnet` (tests).

## Types

| Type | Meaning |
| --- | --- |
| `MixnetAddress` | Address of a relay as text. On Nym: `<identity>.<encryption>@<gateway>` |
| `GatewayId` | A local number for a client slot. It is **not** a Nym gateway identity |
| `ReplySurb` | Permission to answer once. It cannot be cloned, and using it consumes it |
| `BlindInboundPacket` | `{ payload, reply_surbs }`, all a relay receives |

Inside `ReplySurb` is the 16-byte anonymous tag Nym gives each sender. It is private to this crate, and its `Debug` output shows only the first 4 bytes.

## NymSdkBackend

`NymSdkBackend::new(config)` returns an `Arc`. It connects only when a client or a relay endpoint is spawned.

| `NymSdkBackendConfig` field | Default | Meaning |
| --- | --- | --- |
| `mixnet_mode` | `NymDefault` | See [Nym modes](#nym-modes) |
| `surbs_per_frame` | 1 | Physical SURBs per frame |
| `extra_surb_headroom` | 4 | Extra SURBs added to each request |
| `preferred_gateway_identity` | `None` | Nym gateway to use (base58). Otherwise `nym-sdk` chooses |
| `relay_storage_dir` | `None` | Folder for a permanent relay address. `None` means a new address at every start |
| `rotate_relay_gateway` | `false` | Allow a permanent relay to change gateway |

Behavior:

- Each connection attempt may take 30 seconds. There are 3 attempts.
- Peer clients are always ephemeral: their Nym keys live in RAM and are new each time.
- `preferred_gateway_identity` applies to every client of the backend. With a pool of two, both clients then use the same gateway, and the pool stops spreading traffic.
- Each connection has a 512-message inbox.
- A connection that is lost comes back by itself. See [Lost connections](#lost-connections).

## Lost connections

`nym-sdk` closes its client for good after 20 packets in a row that the gateway did not take. It happens when the network is gone for a while, or when the gateway gives the client no bandwidth. The adapter then connects a new client, with pauses that grow from 1 to 10 seconds.

The new client has the same keys, the same gateway and the same reply SURBs as the old one, so its Nym address is the same. Open channels and sessions go on, and the transport sends again what was lost. All of this stays in memory.

| Who | Comes back as |
| --- | --- |
| Peer | The same client. After 180 seconds without success it also tries as a new client, possibly at another gateway. It does so at once if the gateway accepted the last connection but delivered nothing, and nothing has arrived for 170 seconds |
| Relay | Always the same client, because its address is in the topology. It tries until it works |

A connection can also die without an error, for example when a phone changes network. After 20 seconds in which nothing arrived, a client sends a small message to itself through the mixnet, and again every 20 seconds. If nothing has arrived after 90 seconds, the connection counts as lost. The limit is that long because these messages take longer on a slow line.

While a connection is lost, sending through it returns `MixnetError::Backend`, and `recv` waits.

## Nym modes

`NymMixnetMode` selects the Nym client settings.

| Mode | Use |
| --- | --- |
| `nym-default` | Real use. Stock `nym-sdk` settings |
| `nym-development` | Tests. Faster, with weaker traffic hiding; logs a warning at start |

Parsing ignores case and surrounding spaces. Any other text is an error. The exact settings are compared in [nym-development vs nym-default](../../nym-development_vs_nym_default.md).

In both modes, relays also set their own reply-SURB thresholds (at least 4 and at most 256 in storage, requests of 12 to 24). Without this, `nym-sdk` would keep 20 SURBs per sender in reserve and short replies would wait.

## SURB accounting

The upper layers count **logical** SURBs: one means "the relay can send me one frame". The adapter converts them to the **physical** SURBs of Nym:

```text
physical = (logical − 1) × surbs_per_frame + 1 + reserve
reserve  = 14 on the first message to a relay, afterwards extra_surb_headroom (4)
physical = 0 when logical = 0
```

One SURB pays for the relay's acknowledgement and the rest pay for frames. The larger first reserve keeps the relay above Nym's own minimum from the start, so its first replies leave at once.

Every packet starts with the logical count as a 2-byte big-endian number. The relay endpoint reads it and creates that many `ReplySurb` handles, at most 256 per packet.

The count is only what the peer claims. `nym-sdk` keeps an answer without a SURB in memory, so the relay endpoint compares with the SURBs that are really there. Once 64 answers more than that wait for one peer, `reply_with_surb` returns `SurbExhausted`.

## Gateway pool

A peer can use several Nym clients at once, so that no single gateway sees all of its traffic. The default is one, because each client sends about 1.1 Mbit/s [all the time](../../nym-development_vs_nym_default.md#what-it-means-for-the-connection).

`GatewayPool::new(backend, GatewayPoolConfig { pool_size, strategy })`

| Setting | Default | Options |
| --- | --- | --- |
| `pool_size` | 1 | At least 1 |
| `strategy` | `RoundRobin` | `RoundRobin`, `Random { seed }` |

| Method | What it does |
| --- | --- |
| `send_anonymous` | Sends through the next client and returns its `GatewayId` |
| `send_anonymous_via(index, …)` | Sends through one particular client |
| `recv` | Next message from any client |
| `rotate_gateway(index, hint)` | Connects a new client first, then retires the old one |
| `pool_size`, `gateway_ids` | Current state |
| `shutdown` | Closes every client |

- All clients connect in parallel. If one fails, the pool closes the others and returns the error.
- All messages arrive in one shared queue of 1024.
- The pool does not check that the clients landed on different Nym gateways. `nym-sdk` chooses for each client separately.

## Persistent relay identity

With `relay_storage_dir` set, a relay keeps the same Nym address across restarts. The folder holds the Nym client keys and `gateway_registration.json`.

- On Unix, the folder is created with mode `0700` and the registration file with `0600`. The file is replaced atomically.
- Reply SURBs are never written to disk. After a restart, peers have to open their channels again.
- The gateway is part of the address. If the folder is registered with one gateway and the configuration asks for another, startup fails, unless `rotate_relay_gateway` is set. Rotation changes the address, so every topology that lists the relay needs an update.

`check_or_prepare_gateway_persistence(dir, preferred, rotate, apply)` performs this check. With `apply = false` it changes nothing.

Anyone who can read the folder can take over the relay's Nym address. Protect it like a private key.

## Loopback mixnet

`LoopbackMixnet` runs everything inside one process, with no network and no delays. It keeps the same separation between peers and relays. Relay addresses look like `loopback:<relay_id>`.

```rust
use core_crypto::RelayId;
use mixnet_adapter::{LoopbackMixnet, MixnetBackend};

#[tokio::main]
async fn main() -> Result<(), mixnet_adapter::MixnetError> {
    let mixnet = LoopbackMixnet::new();
    let relay = mixnet.spawn_relay_endpoint(RelayId::from_bytes([1u8; 32])).await?;
    let peer = mixnet.spawn_client(None).await?;

    peer.send_anonymous(&relay.relay_address(), b"ping".to_vec(), 1).await?;

    let mut packet = relay.recv_blind().await?;
    assert_eq!(packet.payload, b"ping");
    let surb = packet.reply_surbs.pop().expect("one SURB was attached");
    relay.reply_with_surb(surb, b"pong".to_vec()).await?;

    assert_eq!(peer.recv().await?, b"pong");
    Ok(())
}
```

It loses, delays and reorders nothing, so it cannot tell you how the transport behaves on the real network.

## Errors

| `MixnetError` | When |
| --- | --- |
| `UnknownEndpoint` | The address is malformed or does not exist |
| `EndpointDisconnected` | The client or relay is closed |
| `SurbAlreadyUsed` | The SURB was already used (loopback) |
| `SurbBatchTooLarge` | More than 256 SURBs in one packet (loopback) |
| `GatewayPoolEmpty` | The pool size is 0, or the pool is shut down |
| `InvalidGatewayIndex` | No client at that index |
| `ChannelClosed` | The inbox is closed |
| `Backend` | An error from `nym-sdk`, or an invalid mode name |
| `SurbExhausted` | Too many answers already wait for SURBs of this peer (Nym) |
| `SurbExpired`, `InvalidSurb` | Defined for backends; the two included here never return them |

## Tests

```bash
cargo test -p mixnet-adapter
```

The tests run offline. Two of them compare both modes, field by field, with the stock `nym-sdk` configuration. If a new `nym-sdk` changes its defaults, they show what changed.
