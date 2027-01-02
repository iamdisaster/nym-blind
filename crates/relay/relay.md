# relay

The blind relay: a node that passes encrypted frames from one peer to another without knowing who either of them is. This crate contains the relay service, a builder to embed it, and the `blind_relay` program.

## Contents

- [What a relay knows](#what-a-relay-knows)
- [Quick start](#quick-start)
- [Running a real relay](#running-a-real-relay)
- [On a Nym node](#on-a-nym-node)
- [Joining a topology](#joining-a-topology)
- [Changing epoch](#changing-epoch)
- [Options](#options)
- [Config file](#config-file)
- [How it works](#how-it-works)
- [Limits and defaults](#limits-and-defaults)
- [Statistics](#statistics)
- [Using it from Rust](#using-it-from-rust)
- [Troubleshooting](#troubleshooting)
- [Tests](#tests)

## What a relay knows

```text
Peer A ──▶ Nym ──▶ relay ──▶ Nym ──▶ Peer B
                    │
                    └─ knows: a token, 1544 opaque bytes, a SURB for the answer
```

| A relay sees | A relay does not see |
| --- | --- |
| Random channel tokens | The `PeerId` of either side |
| Blinded ids, different in every epoch | The Nym address of any peer |
| Frames of fixed size and the time they arrive | The content or kind of session frames |
| Requested lifetimes and proofs of work | Who sends the frames that arrive for a channel |
| Which registrations, channels and calls come from the same peer | To whom a call belongs, if the caller is not registered here |

Channels, slots and capsules live only in RAM. A restart forgets them all.

Limits of this protection:

- A relay that already knows a `PeerId` can compute its blinded id, and so learn when that peer is listening or being called.
- Nym puts a random **sender tag** in every message that carries SURBs, so that the SURBs of different senders are kept apart. A peer uses the same tag towards a relay until it restarts. `blind_relay` does not record it, but a changed relay could, and so recognise the registration, the channels and the calls of one peer. Frames of a session carry no SURBs and no tag.
- A relay that gets the registration of a peer and also a call from it can therefore tell who calls whom, if it knows both `PeerId`s. Peers avoid this where they can, see [Dialing](../transport/transport.md#dialing).
- Session traffic uses different relays for each direction. If one operator runs both, they can compare timing. Use relays from different operators.

## Quick start

```bash
cargo build --release -p relay
./target/release/blind_relay
```

The relay connects to the real Nym network and prints:

```text
Blind Relay started on live Nym mixnet (strictly blind):
  NymMode    : nym-default
  Identity   : ephemeral
  RelayId    : <64 hex>
  Address    : <nym address>
  Epoch      : 1
  EpochSeed  : 1111111111111111111111111111111111111111111111111111111111111111
  Topology   : --relay <64 hex>=<nym address>
READY
```

- `READY` on its own line means that the relay accepts traffic. Scripts can wait for it.
- `Topology` is ready to paste into `nym-blind sign-topology`.

Stop it with Ctrl-C or SIGTERM. It prints a line of statistics on exit.

`nym-blind relay` runs the same program with the same options.

> Without options, the epoch seed is a fixed test value (`0x11` repeated) and the address changes at every start. Do not use this for anything but tests.

## Running a real relay

A real relay needs an address that stays the same:

```bash
./target/release/blind_relay \
  --identity persistent \
  --storage-dir ~/blind-relay \
  --topology topology.json \
  --trust-authority <authority 1> \
  --trust-authority <authority 2> \
  --trust-authority <authority 3> \
  --min-threshold 2
```

With `--identity persistent`, the folder keeps:

| File | Content |
| --- | --- |
| Nym client keys | The relay's Nym identity |
| `gateway_registration.json` | The gateway, which is part of the address |
| `blind_relay_id` | The `RelayId` |

Keep this folder private and back it up. If it is lost, the relay gets a new address and a new id, and every topology that lists it needs an update.

The relay refuses to change identity by accident:

| You ask for | Result |
| --- | --- |
| A `--relay-id` different from the stored one | Error, unless you add `--force-relay-id` |
| A `--gateway` different from the stored one | Error, unless you add `--rotate-gateway`. The address changes |

In `nym-default`, a relay sends at least 1.1 Mbit/s **all the time**, about 12 GB a day. A server suits it better than a home line with a slow upload. See [Nym modes](../../nym-development_vs_nym_default.md#what-it-means-for-the-connection).

Keep the system clock correct. Proof-of-work challenges change every 60 seconds and are derived from the clock; the relay accepts the current, the previous and the next one.

## On a Nym node

If you run a Nym node, peers can find your relay without a topology file, through the experimental [automatic topology](../../auto-topology.md). You need one option, the identity key of the node in base58:

```bash
./target/release/blind_relay \
  --nym-node <identity key of your Nym node> \
  --storage-dir ~/blind-relay
```

The relay then prints one more line:

```text
  Announce   : nym-blind:<epoch>=<nym address>
```

1. Add this line to `details` in the description of your Nym node, `~/.nym/nym-nodes/<node id>/data/description.toml`. Other text may stand before and after it.
2. Restart the Nym node.

That is all. To keep the relay running, see the [system service](../../auto-topology.md#for-operators-of-a-nym-node). The line counts from the next epoch on and stays valid. After a restart, the relay prints it with a later epoch, but the first one is still right as long as the address is the same.

With `--nym-node`, the relay:

- takes the identity key as its `RelayId`,
- keeps its Nym address, as with `--identity persistent`,
- reads the epoch from the Nyx chain, and waits with the start until the chain answers,
- moves to each new epoch by itself, and accepts the previous one for another day. Open channels stay open.

If the chain does not answer later on, the relay keeps its epoch and asks again every 30 seconds.

The relay can run on another machine than the Nym node. It does not need the private key of the node. Peers use it only if the node has enough stake and a good score; see [who takes part](../../auto-topology.md#how-it-works).

`--nym-node` does not go together with a topology, `--relay-id` or the epoch options.

## Joining a topology

All relays and peers must use the same epoch id and epoch seed. A topology, on the other hand, needs the address of each relay, which is known only once the relay has started. Therefore:

1. Choose an epoch id and a random seed: `openssl rand -hex 32`.
2. Start each relay with `--identity persistent --epoch-id <id> --epoch-seed <seed>` and note its `Topology` line.
3. Create the topology with the **same** `--epoch-id` and `--epoch-seed`, and sign it. See the [CLI guide](../nym-blind-cli/cli.md#signed-topology).
4. Distribute the file. From the next start, give the relay `--topology` instead of the epoch options.

If you do not pass `--epoch-seed` to `sign-topology`, it makes up a random one. The relays would then reject every request.

With a topology, the relay:

- takes the epoch id, the seed and the proof-of-work settings from it,
- rejects an `--epoch-id` or `--epoch-seed` that disagrees with it,
- stops if it is listed there with a different address than the one it got. If it is not listed at all, it starts without a warning.

> Always add `--trust-authority`. Without it, the relay checks the signatures only against the authorities named in the file itself, which proves nothing about who wrote it.

`--unsigned-topology` reads the unsigned format. Use it for tests, or for files you already trust.

## Changing epoch

With [`--nym-node`](#on-a-nym-node), this happens by itself. With a topology, you restart the relay. It can serve two epochs at the same time, so peers do not all have to switch at the same moment:

```bash
./target/release/blind_relay ... \
  --topology epoch-2.json \
  --grace-topology epoch-1.json \
  --grace-until "$(date -d '+1 day' +%s)"
```

`--grace-until` is a Unix time. After it, the old epoch is refused. Without it, the old epoch is accepted for as long as the relay runs.

Instead of a file you can give `--grace-epoch-id` together with `--grace-epoch-seed`. The two epoch ids must differ.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--from-config <file>` | | Read a [config file](#config-file) |
| `--nym-node <key>` | | Identity key of your [Nym node](#on-a-nym-node), in base58 |
| `--nyx-rpc <url>` | `https://rpc.nymtech.net` | With `--nym-node`: server to read the epoch from; repeatable, and all that answer must agree |
| `--epoch-blocks <n>` | 100000 | With `--nym-node`: length of an epoch. Must be the same for everybody |
| `--grace-blocks <n>` | 14400 | With `--nym-node`: how long the previous epoch also counts |
| `--topology <file>` | | Signed topology |
| `--unsigned-topology <file>` | | Unsigned topology; not together with `--topology` |
| `--trust-authority <hex>` | | Authority key you trust; repeatable |
| `--min-threshold <n>` | Threshold in the file | Smallest quorum to accept |
| `--grace-topology <file>` | | Signed topology of the second epoch |
| `--grace-unsigned-topology <file>` | | The same, unsigned |
| `--grace-epoch-id <n>`, `--grace-epoch-seed <hex>` | | Second epoch without a file; give both |
| `--grace-until <unix time>` | No end | When the second epoch ends |
| `--epoch-id <n>` | 1 | Epoch without a topology |
| `--epoch-seed <hex>` | `11…11` | Seed without a topology |
| `--relay-id <hex>` | Random, or the stored one | Id of this relay |
| `--force-relay-id` | | Replace the stored id |
| `--identity ephemeral\|persistent` | `ephemeral`; `persistent` with `--nym-node` | Keep the Nym address or not |
| `--storage-dir <dir>` | `blind_relay_data` | Folder for `persistent`; an error with `ephemeral` |
| `--gateway <id>` | Automatic | Nym gateway |
| `--rotate-gateway` | | Allow a stored gateway to change |
| `--pow-base-bits <n>` | 8, or from the topology | Base difficulty |
| `--max-channels <n>` | 4096 | Most channels at once |
| `--nym-mode <mode>` | `nym-default` | See [Nym modes](../../nym-development_vs_nym_default.md) |
| `-v`, `--verbose` | | More log output |

`--surbs-per-frame` is accepted but has no effect on a relay; the setting matters only for peers.

The log level is `warn`. `RUST_LOG` overrides it.

## Config file

```json
{
  "mode": "nym-default",
  "identity": "persistent",
  "storage_dir": "/var/lib/blind-relay",
  "topology": "/etc/blind-relay/topology.json",
  "trust_authorities": ["<64 hex>", "<64 hex>", "<64 hex>"],
  "min_threshold": 2,
  "gateway": "",
  "max_channels": 4096
}
```

```bash
./target/release/blind_relay --from-config relay.json
```

- The keys are the option names with `_` instead of `-`. Two differ: `mode` (or `nym_mode`) and `trust_authorities`. `--nyx-rpc`, `--epoch-blocks` and `--grace-blocks` work only on the command line.
- Options on the command line win over the file.
- Unknown keys are errors, so a typing mistake does not go unnoticed.
- An empty `gateway`, `relay_id` or `epoch_seed` means "not set".
- The Nym mode is taken from `--nym-mode`, then the file, then `NYM_MIXNET_MODE`, then `nym-default`.

## How it works

The messages are defined in [`wire`](../wire/wire.md#relay-messages). In short:

### Channels

`OpenChannel` creates a channel under a token chosen by the peer, if the proof of work is good, the token is free and there is room. The attached SURBs become the channel's stock; the first one pays for the answer.

`ForwardCell` uses one SURB to pass one frame on. If the token is unknown or there is no SURB left, the frame is dropped and the sender is not told.

`ReplenishSurbs` adds SURBs and reports how many there are. For an unknown or expired token it reports 0. It also starts the lifetime of the channel again, with the length granted at opening. A channel in use therefore stays open, and an abandoned one expires.

Relays built before this renewal was added (January 2027) drop every channel after its first lifetime, which is 10 minutes by default. Peers cannot prevent that, so update such relays.

`CloseChannel` closes early. It needs the secret whose commitment was given at opening, so nobody else can close the channel.

### Introductions

`OpenIntro` registers a listener under its blinded id. It needs proof of work and a signature with the blinded key. Repeating it replaces the SURBs and renews the lifetime.

`DeliverIntro` uses one SURB of the listener to hand over an introduction. It needs no proof of work. The caller learns whether the message was delivered or the listener is offline.

### Wake capsules

`DepositWakeCapsule` stores a capsule for an offline peer, against proof of work. A second copy with the same id is not stored again. When a slot or the whole store is full, the oldest capsule makes room.

`PollWakeCapsules` returns up to 8 capsules with at most 7500 bytes together, oldest first, and deletes them. Capsules that do not fit stay for the next poll. It needs a signature with the blinded key, a nonce not seen before, and a timestamp at most 150 seconds away from the clock of the relay (half of `poll_nonce_ttl`). Other polls get no answer.

### Protection against overload

- Proof of work starts at 8 bits. When more than half of the room is in use, it rises gradually to 20 bits.
- A solution works once. Used solutions are remembered while their time window is valid.
- Every table has a fixed maximum size.
- A peer that claims more SURBs than it gave cannot fill the memory: few answers may [wait for SURBs](../mixnet-adapter/mixnet-adapter.md#surb-accounting). Further ones are dropped.

## Limits and defaults

`RelayConfig::new`:

| Field | Default | Meaning |
| --- | --- | --- |
| `pow_bucket_secs` | 60 | How long a challenge is valid |
| `channel_pow_policy` | 8 / 20 / 50 | Base bits, maximum bits, start of the rise in percent |
| `wake_pow_policy` | 8 / 20 / 50 | The same for capsules |
| `max_channels` | 1024 | Channels. The program and the builder use 4096 |
| `max_intro_slots` | 1024 | Listeners |
| `max_surbs_per_slot` | 256 | SURBs per channel or listener |
| `max_channel_ttl` | 900 s | Longest lifetime of a channel or listener |
| `max_wake_capsules_per_slot` | 8 | Capsules per peer |
| `max_total_wake_capsules` | 512 | Capsules in total |
| `max_wake_ttl` | 1800 s | Longest lifetime of a capsule |
| `sweep_interval` | 10 s | How often expired entries are removed |
| `poll_nonce_ttl` | 300 s | How long poll nonces are remembered. The timestamp of a poll may be off by half of it |

Peers ask for 600 seconds by default. A longer request is shortened to the maximum.

## Statistics

`RelayStats` contains only totals. It holds no token, id or address.

| Group | Fields |
| --- | --- |
| Channels | `active_channels`, `channels_opened`, `channels_closed`, `channels_expired` |
| Introductions | `active_intro_slots`, `intros_opened`, `intros_delivered`, `intros_offline` |
| Frames | `cells_forwarded`, `cells_dropped_unknown_token`, `cells_dropped_no_surb`, `surbs_expired_on_forward` |
| Capsules | `wake_store` |
| Rejections | `pow_rejected_invalid`, `pow_rejected_replay`, `signatures_rejected`, `malformed_packets` |
| Difficulty | `current_channel_difficulty`, `current_wake_difficulty` |

## Using it from Rust

On the real network, with the builder:

```rust,no_run
use relay::BlindRelayNode;

#[tokio::main]
async fn main() -> Result<(), mixnet_adapter::MixnetError> {
    let node = BlindRelayNode::builder()
        .epoch_id(1)
        .epoch_seed(core_crypto::EpochSeed::from_bytes([7u8; 32]))
        .storage_dir(Some("blind_relay_data".into()))
        .build_and_start()
        .await?;

    println!("{}={}", node.relay_id(), node.public_nym_address());

    let stats = node.shutdown().await;
    println!("forwarded {} cells", stats.cells_forwarded);
    Ok(())
}
```

If you leave out `epoch_seed`, the builder makes up a **random** one. The program uses the fixed test value instead. Read the seed in use with `epoch_seed()`.

A running relay changes epoch with `set_epochs(RelayEpochs { .. })`. The module `epoch` reads the epoch from the Nyx chain: `resolve_epochs` once, `follow_epochs` for as long as the relay runs.

For full control, pass a `RelayConfig` with `relay_config(...)`. For tests, run the service on any backend with `BlindRelay::spawn(config, endpoint)`; the [transport example](../transport/transport.md#example) does this on the loopback mixnet.

## Troubleshooting

| Symptom | Cause and remedy |
| --- | --- |
| Peers time out although the relay says `READY` | Epoch id or seed differ between relay and topology. Compare `EpochSeed` in the output with the file |
| Peers time out after a relay restart | The address changed. Use `--identity persistent` and update the topology |
| `does not match signed topology address` | The relay got a different address than the one listed. Same remedy |
| `already holds RelayId` | The folder belongs to another relay id. Use the right folder, or `--force-relay-id` |
| `already pinned to gateway` | Keep the old gateway, or use `--rotate-gateway` and update the topology |
| `Cannot read the epoch from the Nyx chain` | The server does not answer or is behind. The relay goes on trying; `--nyx-rpc` names another one |
| `is not the identity key of a Nym node` | `--nym-node` takes the identity key in base58, as the Nym explorer shows it |
| `storage_dir requires identity 'persistent'` | Add `--identity persistent` |
| `unknown field` when reading a topology | A signed file was given to `--unsigned-topology` |
| `pow_rejected_invalid` keeps growing | The clock of the relay or of the peers is wrong, or the seeds differ |

## Tests

```bash
cargo test -p relay                    # offline
cargo test -p relay -- --ignored       # needs the real Nym network
```
