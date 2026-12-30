# nym-blind CLI

`nym-blind` is the command-line interface for nym-blind-transport. The same package also builds `keygen`, `sign_topology`, `merge_topology`, and `verify_topology`. The standalone relay binary is `blind_relay`.

Start with the repository [`README.md`](../../README.md) for the first local session. This file is the command reference.

## Build

```bash
cargo build --release -p relay -p nym-blind-cli
./target/release/nym-blind --help
```

`nym-blind-cli` sets `default-run = "nym-blind"`, so `cargo run -p nym-blind-cli -- <command>` runs the main binary.

Global flags, accepted before or after a subcommand:

| Flag | Default | Meaning |
|---|---|---|
| `--nym-mode nym-default\|nym-development` | `nym-default` | Mixnet client profile. Overrides `NYM_MIXNET_MODE`. |
| `-v`, `--verbose` | off | More logs. `RUST_LOG` overrides this. |

## Commands

| Command | Purpose |
|---|---|
| `listen` | Accept incoming `BlindStream` connections |
| `dial` | Connect to a remote `PeerId` |
| `expose` | Publish a local TCP service behind a `PeerId` |
| `forward` | Bind a local TCP port to a remote `PeerId` |
| `relay` / `blind-relay` | Run a RAM-only blind relay |
| `discover-topology` | Experimental: build an unsigned topology from Nyx and Nym announcements. Not usable on live mainnet yet. |
| `announce-line` | Print the `nym-blind:` line for `description.toml` |
| `keygen` / `pubkey` | Create a keyfile, or print its public `PeerId` |
| `sign-topology` / `merge-topology` / `verify-topology` | Create, merge, and check a signed manifest |
| `live-smoke` | In-process live mixnet echo test with 4 embedded relays |

Standalone binaries `keygen`, `sign_topology`, `merge_topology`, and `verify_topology` run the same offline tools.

## Topology flags

`listen`, `dial`, `expose`, `forward`, and `relay` need exactly one primary topology:

| Flag | Meaning |
|---|---|
| `--topology <FILE>` | Signed M-of-N manifest |
| `--unsigned-topology <FILE>` | Unsigned JSON snapshot |
| `--trust-authority <64-HEX>` | Pin a signed-manifest authority. Repeatable. |
| `--min-threshold <M>` | Minimum signatures when authorities are pinned |
| `--grace-topology <FILE>` | Previous signed epoch during cutover |
| `--grace-unsigned-topology <FILE>` | Previous unsigned epoch during cutover |
| `--grace-until <UNIX_SECS>` | Ignore the grace epoch after this time |

Unsigned JSON:

```json
{
  "epoch_id": 1,
  "epoch_seed": "1111111111111111111111111111111111111111111111111111111111111111",
  "relays": [
    { "relay_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "address": "<nym-address>" }
  ]
}
```

Optional fields `pow_bucket_secs`, `initial_time_secs`, and `default_pow_bits` default to `60`, `0`, and `8`.

## Discover an unsigned topology

> **Experimental / upcoming.** Live discovery from Nym nodes does not produce a usable mainnet topology yet. It relies on active Nym node operators publishing `nym-blind:` announcements in their `description.toml`, which is not yet adopted on the network. We hope to enable live community discovery in the future as operators opt in. Until then, use a signed manifest (`--topology`) or a manually shared unsigned snapshot (`--unsigned-topology`) with your own relays.

Operators paste one announcement into the Nym node's `description.toml` `details`:

```text
nym-blind:<64-hex-relay-id>=<nym-address>
```

A running relay prints that line as `Announce`. You can also generate it:

```bash
./target/release/nym-blind announce-line \
  --relay-id <64-HEX> \
  --nym-address <identity.encryption@gateway>
```

Then discover:

```bash
./target/release/nym-blind discover-topology --out unsigned_topology.json
```

If the grace window is active:

```bash
./target/release/nym-blind discover-topology \
  --out unsigned_topology.json \
  --out-grace unsigned_topology_grace.json
```

Discovery always prints a live summary, including when zero announcements survive:

```text
latest_height
epoch_id
boundary_height
boundary_block_hash
epoch_seed
grace_epoch_active
explorer_nodes_fetched
skimmed_nodes_fetched
active_high_score_nodes
valid_announcements_found
valid_blind_relays
```

If `valid_blind_relays` is 0, the command still prints that summary and then exits with an error.

Defaults:

| Flag | Default |
|---|---|
| `--nyx-rpc` | `https://rpc.nymtech.net` |
| `--nym-api` | `https://validator.nymtech.net/api` |
| `--node-status` | `https://mainnet-node-status-api.nymtech.cc` |
| `--epoch-blocks` | `100000` |
| `--grace-blocks` | `14400` |
| `--min-performance` | `0.90` |
| `--allow-inactive` | off; active-set roles are required |

`--nyx-rpc`, `--nym-api`, and `--node-status` are repeatable.

A node is kept only when it is bonded, has stake, is in the active set, meets the performance floor, and publishes exactly one valid announcement. Collision dropping runs after those filters, so an inactive or low-score copy of an honest announcement cannot knock the honest node out.

Load the result with `--unsigned-topology`. During grace, also pass `--grace-unsigned-topology`.

## listen and dial

```bash
nym-blind listen --topology live_topology.json --key keys/anna.key.json --mode echo
nym-blind dial --topology live_topology.json --peer <ANNA_PEER_ID> --message "hello" --verify-echo
```

Useful `listen` flags:

| Flag | Default | Meaning |
|---|---|---|
| `--key` | ephemeral | Listener keyfile |
| `--mode echo\|recv-file\|stdio` | `echo` | How to handle the stream |
| `--output` | none | Required for `recv-file` |
| `--max-connections` | `0` | `0` means run until stopped |
| `--recovery` | `standard` | `standard`, `interactive`, or `cover-fec` |
| `--profile` | `elastic-bulk` | `elastic-bulk` or `constant-rate` |

Useful `dial` flags:

| Flag | Default | Meaning |
|---|---|---|
| `--peer` | required | Remote 64-hex `PeerId` |
| `--message` / `--file` | stdin | Payload to send |
| `--wait-reply` | off | Read the reply after half-close |
| `--verify-echo` | off | Require a bit-exact reply |
| `--enable-wake` | off | Deposit wake capsules if the peer is offline |

SDK `dial()` enables wake fallback by default. The CLI leaves it off unless `--enable-wake` is set.

## expose and forward

Publish SSH on the remote host:

```bash
nym-blind expose \
  --target 127.0.0.1:22 \
  --key keys/ssh_server.key.json \
  --topology live_topology.json \
  --recovery interactive
```

Bind a local port on the client:

```bash
nym-blind forward \
  --peer <SSH_SERVER_PEER_ID> \
  --bind 127.0.0.1:2222 \
  --topology live_topology.json \
  --recovery interactive \
  --enable-wake
```

Then `ssh -p 2222 user@127.0.0.1`. `forward` dials once and multiplexes later TCP connections over that session.

Defaults: `--max-sessions 16` on `expose`, `--max-streams 64` on both.

## Signed topology tools

```bash
nym-blind keygen --label anna --out keys/anna.key.json
nym-blind pubkey --key keys/anna.key.json

nym-blind sign-topology \
  --epoch-id 1 \
  --epoch-seed <64-HEX> \
  --threshold-m 2 \
  --relay <RID1>=<ADDR1> \
  --relay <RID2>=<ADDR2> \
  --relay <RID3>=<ADDR3> \
  --relay <RID4>=<ADDR4> \
  --signer-key keys/auth1.key.json \
  --signer-key keys/auth2.key.json \
  --out live_topology.json

nym-blind verify-topology --manifest live_topology.json \
  --trust-authority <AUTH1> --trust-authority <AUTH2> --min-threshold 2
```

For a multi-operator ceremony, create a draft with `--authority-pubkey` and no `--signer-key`, let each operator sign `--in-manifest`, then merge:

```bash
nym-blind merge-topology --in op1.signed.json --in op2.signed.json --out live_topology.json
```

`merge-topology` only combines signatures that share one canonical topology body.

## Relay

```bash
blind_relay --identity persistent --storage-dir ./blind_relay_data
nym-blind relay --topology live_topology.json
```

Relay flags and persistent storage are documented in [`../relay/relay.md`](../relay/relay.md).

## live-smoke

```bash
nym-blind --nym-mode nym-development live-smoke --bytes 32768
```

This starts 4 embedded relays, signs a 2-of-3 manifest, and checks a BLAKE3 echo. It needs live Nym network access.

## Recovery and profile

| Workload | Flags |
|---|---|
| SSH, HTTP, chat | `--recovery interactive` |
| Bulk file transfer | `--recovery standard` |
| Constant-rate cover tunnel | `--profile constant-rate --interval-ms 250 --recovery cover-fec` |
| Local multi-process test | `--nym-mode nym-development` on the co-located processes |

`--interval-ms` values below 25 are raised to 25.

## Common errors

| Message | What to check |
|---|---|
| `pass --topology ... or --unsigned-topology` | Client commands need exactly one primary topology |
| `remote peer is offline across all epoch rendezvous nodes` | The listener is down, or the two sides loaded different topologies. `--enable-wake` waits for a peer that starts shortly after. |
| `topology manifest error` | Pinned authorities or signature count do not match the file |
| discovery prints counters, then `no usable relays` | Directory fetch worked, but no eligible node published a unique `nym-blind:` line. Live discovery is experimental and is not usable on mainnet yet. |
| `--out-grace` outside the grace window | Omit `--out-grace`, or wait until Nyx is inside `grace_blocks` of the boundary |
