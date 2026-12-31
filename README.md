# nym-blind-transport

Anonymous peer-to-peer streams and TCP tunnels over the live Nym mixnet. Two parties connect by Ed25519 `PeerId` and a shared relay topology. Neither side publishes its own Nym address, and neither side needs the other side's IP address.

The public library is `nym-blind-sdk`. The command-line tools are `nym-blind`, `blind_relay`, `keygen`, `sign_topology`, `merge_topology`, and `verify_topology`.

## How a session moves

```text
Peer A  →  Nym mixnet  →  blind relay  →  Nym mixnet / SURB  →  Peer B
```

Peers learn relay addresses from an epoch topology. Both peers must load the same topology. A usable topology lists at least 4 relays.

There are two ways to load that topology:

- **Signed manifest** (`--topology`): M-of-N directory signatures. This is the production trust path.
- **Unsigned snapshot** (`--unsigned-topology`): the same `epoch_id`, `epoch_seed`, and relay list, without signatures. Automated live discovery from Nym nodes (`nym-blind discover-topology`) is experimental and is not active on mainnet yet.

## What you can do

- `nym-blind listen` and `nym-blind dial` move messages, files, or stdio between two `PeerId`s.
- `nym-blind expose` publishes a local TCP service behind a `PeerId`.
- `nym-blind forward` binds a local TCP port and carries those connections to a remote `PeerId`.
- `nym-blind-sdk` embeds the same transport in another program.
- `blind_relay` runs one RAM-only forwarding node.

`nym-default` is the mode for real use. `nym-development` is for a local multi-process test on one machine.

## Requirements

- Rust 1.81 or newer
- Network access to the live Nym mixnet

## Build

From the repository root:

```bash
cargo build --release -p relay -p nym-blind-cli
```

That produces:

```text
./target/release/nym-blind
./target/release/blind_relay
./target/release/keygen
./target/release/sign_topology
./target/release/merge_topology
./target/release/verify_topology
```

## Quickstart with an unsigned topology

This local demo starts four relays, writes an unsigned topology, and echoes one message. Run the commands from the repository root.

An unsigned file is not authenticated. Anyone who can replace it can change the relay list. Use this path for a local test. Both sides must load the same file: the same relays, the same `epoch_id`, and the same `epoch_seed`.

Generate the two peer keys:

```bash
mkdir -p keys
./target/release/keygen --label anna --out keys/anna.key.json
./target/release/keygen --label john --out keys/john.key.json
```

Start the four relays and write the unsigned topology with the existing script. On one computer, put the relays on `nym-development`. The script needs `jq`. It waits for `READY`, writes `unsigned_topology.json`, and leaves the relays running.

```bash
NYM_MODE=nym-development ./scripts/setup_unsigned_topology.sh
```

Start Anna:

```bash
./target/release/nym-blind listen \
  --key keys/anna.key.json \
  --unsigned-topology unsigned_topology.json \
  --recovery interactive \
  --mode echo
```

In another terminal, dial Anna from John:

```bash
ANNA_PEER="$(./target/release/nym-blind pubkey --key keys/anna.key.json)"

./target/release/nym-blind dial \
  --key keys/john.key.json \
  --unsigned-topology unsigned_topology.json \
  --peer "$ANNA_PEER" \
  --recovery interactive \
  --message "Hello over live Nym blind relays." \
  --verify-echo
```

Stop the relays with the `kill` line printed by the script, or with `pkill -x blind_relay`. The default relay identity is ephemeral, so a restart needs `./scripts/setup_unsigned_topology.sh` again and the new `unsigned_topology.json`.

## Quickstart with a signed topology

This local demo starts four relays, signs a topology, and echoes one message. Run the commands from the repository root.

Generate authority and peer keys:

```bash
mkdir -p keys
./target/release/keygen --label auth1 --out keys/auth1.key.json
./target/release/keygen --label auth2 --out keys/auth2.key.json
./target/release/keygen --label anna  --out keys/anna.key.json
./target/release/keygen --label john  --out keys/john.key.json
```

Start four relays. On one computer, put the relays on `nym-development` so they do not saturate the local uplink. Keep the clients on `nym-default`.

```bash
EPOCH_SEED="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

./target/release/blind_relay --nym-mode nym-development --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay1.log 2>&1 &
./target/release/blind_relay --nym-mode nym-development --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay2.log 2>&1 &
./target/release/blind_relay --nym-mode nym-development --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay3.log 2>&1 &
./target/release/blind_relay --nym-mode nym-development --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay4.log 2>&1 &
```

Wait until each log contains a line that is exactly `READY`, then sign the topology:

```bash
./target/release/sign_topology \
  --epoch-id 1 \
  --epoch-seed "$EPOCH_SEED" \
  --threshold-m 2 \
  $(grep -h -- '--relay ' relay1.log relay2.log relay3.log relay4.log | awk '{print $3, $4}') \
  --signer-key keys/auth1.key.json \
  --signer-key keys/auth2.key.json \
  --out live_topology.json
```

Pin the authority keys, then start Anna:

```bash
AUTH1="$(./target/release/nym-blind pubkey --key keys/auth1.key.json)"
AUTH2="$(./target/release/nym-blind pubkey --key keys/auth2.key.json)"

./target/release/nym-blind listen \
  --key keys/anna.key.json \
  --topology live_topology.json \
  --trust-authority "$AUTH1" \
  --trust-authority "$AUTH2" \
  --min-threshold 2 \
  --recovery interactive \
  --mode echo
```

In another terminal, dial Anna from John:

```bash
AUTH1="$(./target/release/nym-blind pubkey --key keys/auth1.key.json)"
AUTH2="$(./target/release/nym-blind pubkey --key keys/auth2.key.json)"
ANNA_PEER="$(./target/release/nym-blind pubkey --key keys/anna.key.json)"

./target/release/nym-blind dial \
  --key keys/john.key.json \
  --topology live_topology.json \
  --trust-authority "$AUTH1" \
  --trust-authority "$AUTH2" \
  --min-threshold 2 \
  --peer "$ANNA_PEER" \
  --recovery interactive \
  --message "Hello over live Nym blind relays." \
  --verify-echo
```

Stop the relays with `pkill -x blind_relay`. The default relay identity is ephemeral, so a restart needs a newly signed topology.

## Discover an unsigned topology

> **Experimental / upcoming.** Live discovery from Nym nodes does not produce a usable mainnet topology yet. It relies on active Nym node operators publishing `nym-blind:` announcements in their `description.toml`, which is not yet adopted on the network. We hope to enable live community discovery in the future as operators opt in. Until then, use a signed manifest (`--topology`) or a manually shared unsigned snapshot (`--unsigned-topology`) with your own relays.

A relay prints an `Announce` line after `READY`. Paste that line into the Nym node's `description.toml` `details`. After enough bonded, active, high-score nodes publish unique announcements, build the snapshot:

```bash
./target/release/nym-blind discover-topology --out unsigned_topology.json
```

Then load it:

```bash
./target/release/nym-blind listen \
  --key keys/anna.key.json \
  --unsigned-topology unsigned_topology.json \
  --mode echo
```

Unsigned loading skips M-of-N signatures. Anyone who can replace the file can change the relay set.

## Limits

The mixnet hides the client IP from the other peer and from the relays. The Nym entry gateway still sees the client IP. A reused `PeerId` remains an identifier. Pin topology authorities before trusting a signed manifest. An unsigned file is not authenticated.

This overlay carries a live session. A wake capsule can wait for a peer that comes back shortly. It does not store application messages for later delivery. Mixnet delay is measured in seconds.

## Documentation

| File | Read it for |
|---|---|
| [`nym-blind.md`](nym-blind.md) | How a session, topology, and discovery fit together |
| [`crates/nym-blind-cli/cli.md`](crates/nym-blind-cli/cli.md) | CLI commands and operator recipes |
| [`crates/relay/relay.md`](crates/relay/relay.md) | Running a blind relay |
| [`crates/nym-blind-sdk/sdk.md`](crates/nym-blind-sdk/sdk.md) | Embedding the transport in Rust |
| [`nym-development_vs_nym_default.md`](nym-development_vs_nym_default.md) | Mixnet mode differences |

## License

Licensed under either of Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT ([LICENSE-MIT](LICENSE-MIT)), at your option.
