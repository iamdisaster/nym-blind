# Architecture

How nym-blind connects two peers that do not know each other's address. This document explains the whole; the details are in the documents of the [crates](#crates).

## Contents

- [The problem](#the-problem)
- [The parts](#the-parts)
- [A connection, step by step](#a-connection-step-by-step)
- [Who sees what](#who-sees-what)
- [Topology and epochs](#topology-and-epochs)
- [When the peer is offline](#when-the-peer-is-offline)
- [One frame on its way](#one-frame-on-its-way)
- [Staying connected](#staying-connected)
- [Crates](#crates)
- [Glossary](#glossary)

## The problem

Nym hides who talks to whom from observers of the network. But to send someone a message over Nym, you need their Nym address, and that address names the gateway they use. Two peers who do not want to give each other this information need something in between.

Nym has reply blocks (**SURBs**) for this purpose: they allow an answer to be sent to someone without knowing who it is. nym-blind puts a relay in the middle that receives messages from one peer and passes them on with SURBs supplied by the other. The relay has a public address; the peers keep theirs to themselves.

## The parts

| Part | Role |
| --- | --- |
| **Peer** | Has a permanent key. Its public half is the `PeerId` |
| **Blind relay** | Has a public Nym address. Passes frames on and keeps everything in RAM only |
| **Topology** | The list of relays for one epoch, known to all. Usually signed by several authorities |
| **Nym** | Carries every message between peers and relays |

There is no server that knows which peers exist or where they are.

## A connection, step by step

Anna listens, John calls. Both have the same topology, and John knows Anna's `PeerId`.

**1. Anna registers.** From her key and the epoch she computes a **blinded id**, and from that her three **rendezvous relays**. There she leaves a few SURBs under the blinded id. The relays can verify her signature, but not who she is.

**2. John prepares to receive.** He opens a channel on each of two relays of his choice. A channel is a random **token** with a stock of SURBs. Whatever is sent to the token, the relay passes on to John.

**3. John calls.** From Anna's `PeerId` he computes the same blinded id and the same three relays. He gives one of them an encrypted introduction: who he is, and on which relays and tokens he can be reached. The relay hands it to Anna with one of her SURBs.

**4. Anna answers.** She checks that the message really comes from John, opens two channels of her own on **other** relays, and sends their tokens to John's channels.

**5. Both talk.** Each sends into the other's channels:

```text
           ┌──▶ relay 1 ──▶┐
John ──────┤               ├────▶ Anna        Anna's channels
           └──▶ relay 2 ──▶┘

           ┌◀── relay 3 ◀──┐
John ◀─────┤               ├───── Anna        John's channels
           └◀── relay 4 ◀──┘
```

Every arrow is a path through the Nym mixnet.

The steps use these mechanisms:

| Step | Mechanism | Details |
| --- | --- | --- |
| 1 | Ed25519 key blinding, selection by highest weight | [core-crypto](crates/core-crypto/core-crypto.md#epoch-blinding) |
| 1, 2 | Proof of work against overload | [core-crypto](crates/core-crypto/core-crypto.md#proof-of-work) |
| 3, 4 | Noise IK handshake | [core-crypto](crates/core-crypto/core-crypto.md#noise-sessions) |
| 5 | Reliable stream | [transport](crates/transport/transport.md#reliability) |

## Who sees what

| | John's IP | John's Nym address | John's `PeerId` | Content |
| --- | --- | --- | --- | --- |
| John's Nym gateway | **Yes** | **Yes** | No | No |
| Mixnodes | No | No | No | No |
| Blind relays | No | No | No, unless known already | No |
| Anna | No | No | **Yes** | **Yes** |
| Topology authorities | No | No | No | No |

The same holds for Anna with the roles reversed.

- **Equal size.** Every session frame has 1544 bytes, whether it carries data, an acknowledgement or nothing.
- **Separate directions.** With at least 4 relays, no relay carries both directions of a connection.
- **No sender on the frames.** A relay can tell for whom a frame is, if that peer is also registered there, but not who sent it.
- **A new id in each epoch.** Without the `PeerId`, two blinded ids of the same peer cannot be linked, except by a [changed relay](crates/relay/relay.md#what-a-relay-knows) that got both while the peer stayed connected.

What remains visible:

- A relay sees when frames pass and how many.
- A relay that knows a `PeerId` can compute its blinded id and see when that peer listens or is called.
- A relay that is a rendezvous relay of both peers can see that one calls the other. Peers call through other relays where possible. See [Dialing](crates/transport/transport.md#dialing).
- Relays of the same operator can compare notes.
- With the default settings, a peer sends only when it has something to send. The `ConstantRate` [traffic profile](crates/transport/transport.md#traffic-profiles) hides that from the relays. Towards the gateway, Nym itself adds cover traffic in [`nym-default`](nym-development_vs_nym_default.md) mode.

## Topology and epochs

A topology contains the epoch id, the epoch seed, the settings for proof of work, and the relays with their Nym addresses. **Peers and relays that belong together must use the same one.** With a different seed, they compute different ids and cannot find each other.

There are three ways to get one:

| Way | Trust | Use |
| --- | --- | --- |
| [Signed](crates/transport/transport.md#signed-manifest) | M of N authorities that you pin | Real use |
| [Unsigned](crates/transport/transport.md#unsigned-topology) | Whoever gave you the file | Tests, small groups |
| [Discovered](crates/nym-blind-sdk/sdk.md#discovery) | Public Nym and Nyx servers | Experimental; nobody announces a relay yet |

The topology decides which relays you use. Whoever controls it can give you nothing but their own relays. That is why authorities have to be pinned: a signed file alone proves only that somebody signed it.

An epoch ends when you distribute a new topology. With discovery, it ends after a fixed number of blocks on the Nyx chain. During the change, peers and relays can accept the old one as well, which is called the **grace epoch**. Listeners then register in both, and callers try the new one first. Open connections [move along](crates/transport/transport.md#changing-topology-while-connected).

## When the peer is offline

If nobody is registered under the blinded id, John can leave an encrypted **wake capsule** on her rendezvous relays and wait. When Anna comes online, she asks her relays for capsules, opens John's, and connects back to him.

Capsules live only in the RAM of the relays and expire after minutes (10 by default, 30 at most). They carry only the information needed to connect, never application data. This is not a mailbox.

## One frame on its way

```text
application data                  up to 1448 B
└─ SessionFrame                   sequence number, acknowledgements, SURB report
   └─ padded to 1518 B
      └─ encrypted for the peer   1534 B
         └─ FixedWireFrame        1544 B, with version, type and nonce
            └─ ForwardCell        1579 B, with the token for the relay
               └─ one Nym packet
```

The sizes are chosen so that one frame fits into exactly one Nym packet. [wire](crates/wire/wire.md#sizes-and-limits) explains the calculation.

## Staying connected

- **Loss and reordering:** missing frames are sent again, preferably over another relay.
- **SURBs run out:** each frame costs the receiver one SURB. Peers refill their channels continuously.
- **A relay fails:** a replacement channel is opened on a spare relay and takes over. This requires more than 4 relays in the topology.
- **Planned rotation:** optionally, relays are changed at regular intervals.

Channels on relays have a limited lifetime, 10 minutes by default. Each refill of SURBs starts it again, so a connection in use stays open, and what a vanished peer leaves behind disappears by itself. See also [Known limits](crates/transport/transport.md#known-limits).

## Crates

```text
nym-blind-cli          programs
└─ nym-blind-sdk       public API, multiplexer, discovery
   ├─ transport        endpoints, sessions, topologies
   └─ relay            relay service
      ├─ wire          message formats
      ├─ mixnet-adapter  nym-sdk behind small traits
      └─ core-crypto   keys, Noise, proof of work
```

`transport` uses the same three crates at the bottom as `relay`, but not `relay` itself. `wire` and `mixnet-adapter` are both built on `core-crypto` and do not know each other.

| Crate | Document |
| --- | --- |
| `core-crypto` | [core-crypto.md](crates/core-crypto/core-crypto.md) |
| `wire` | [wire.md](crates/wire/wire.md) |
| `mixnet-adapter` | [mixnet-adapter.md](crates/mixnet-adapter/mixnet-adapter.md) |
| `relay` | [relay.md](crates/relay/relay.md) |
| `transport` | [transport.md](crates/transport/transport.md) |
| `nym-blind-sdk` | [sdk.md](crates/nym-blind-sdk/sdk.md) |
| `nym-blind-cli` | [cli.md](crates/nym-blind-cli/cli.md) |

## Glossary

| Term | Meaning |
| --- | --- |
| `PeerId` | Permanent public key of a peer, 64 hex characters |
| Blinded id | Form of the `PeerId` valid for one epoch; what relays see |
| `RelayId` | Name of a relay in the topology, 64 hex characters |
| Token | Random name of a channel on a relay |
| SURB | Single-use reply block of Nym |
| Rendezvous relay | Relay where a peer can be called in this epoch |
| Receive path | Channel on a relay through which a peer receives |
| Epoch | Period in which one topology is valid |
| Grace epoch | Second epoch accepted during a change |
| Wake capsule | Encrypted call for an offline peer |
| Hop-Scotch | Name in the code for replacing a relay during a connection |
