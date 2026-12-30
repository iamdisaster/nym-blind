# nym-blind-transport

Anonymous P2P streams and TCP tunnels over the Nym mixnet. Connect by PeerId and a relay topology.

`nym-blind-transport` is a peer-to-peer overlay on the live Nym mixnet. Two parties connect by Ed25519 `PeerId` and a topology of blind relays. The production trust path is an M-of-N signed manifest. An explicit unsigned JSON snapshot can load the same epoch parameters without directory signatures. Neither side publishes its own Nym address, and neither side needs the other side's IP address.

The public library is `nym-blind-sdk`. The command-line tools are `nym-blind`, `blind_relay`, `keygen`, `sign_topology`, `merge_topology`, and `verify_topology`.

## How a session moves

```text
Peer A  →  Nym mixnet  →  blind relay  →  Nym mixnet / SURB  →  Peer B
```

Peers learn relay addresses from an epoch topology. The production path is an off-chain M-of-N signed manifest loaded with `--topology`. An unsigned snapshot loaded with `--unsigned-topology` carries the same `epoch_id`, `epoch_seed`, and relay list, but it is not authenticated by directory signatures. A usable topology lists at least 4 relays. Both peers must load the same topology. During an epoch cutover, clients and relays can also accept a previous grace topology until `--grace-until`.

Each peer is identified by a 64-hex `PeerId`. Discovery uses epoch-blinded peer ids and local HRW rendezvous on the relays. There is no directory server and no DHT.

Blind relays keep channel state in RAM. They forward fixed-size 1544-byte cells and reply with single-use SURBs. Honest relay code sees a rendezvous token and ciphertext. Session traffic is authenticated and encrypted end to end with `Noise_IK`.

## What you can do with it

- `nym-blind listen` and `nym-blind dial` move messages, files, or stdio between two `PeerId`s.
- `nym-blind expose` publishes a local TCP service, such as SSH, HTTP, git, or a database, behind a `PeerId`.
- `nym-blind forward` binds a local TCP port and carries those connections to that remote `PeerId`.
- `nym-blind-sdk` embeds the same transport in another program: a messenger, a custom RPC service, or a relay.
- `blind_relay` runs one RAM-only forwarding node. Relays are started separately from clients.

`nym-default` is the mode for real use. `nym-development` is for a local multi-process test on one machine. Modes: [`nym-development_vs_nym_default.md`](nym-development_vs_nym_default.md)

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

## Quickstart

This local demo starts four relays, signs a topology, and echoes one message. Run the commands from the repository root.

Generate authority and peer keys:

```bash
mkdir -p keys
./target/release/keygen --label auth1 --out keys/auth1.key.json
./target/release/keygen --label auth2 --out keys/auth2.key.json
./target/release/keygen --label anna  --out keys/anna.key.json
./target/release/keygen --label john  --out keys/john.key.json
```

Start four relays. On one computer, `nym-development` on the relays avoids saturating the local uplink. Clients stay on `nym-default`. 

```bash
EPOCH_SEED="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

./target/release/blind_relay --nym-mode nym-development --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay1.log 2>&1 &
./target/release/blind_relay --nym-mode nym-development --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay2.log 2>&1 &
./target/release/blind_relay --nym-mode nym-development --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay3.log 2>&1 &
./target/release/blind_relay --nym-mode nym-development --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay4.log 2>&1 &
```

Wait until each log contains a line that is exactly `READY`, then sign the topology from those relay lines:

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

Stop the relays with:

```bash
pkill -x blind_relay
```

The default relay identity is ephemeral. After the relays restart, sign a new topology from the new relay logs and use that new file.

## Unsigned topology

`--unsigned-topology` loads a JSON snapshot with `epoch_id`, `epoch_seed`, and `relays`. Optional PoW fields default to `pow_bucket_secs = 60`, `initial_time_secs = 0`, and `default_pow_bits = 8`. Unknown fields are rejected, so a signed manifest cannot be loaded on this path. Pass exactly one of `--topology` or `--unsigned-topology`.

```bash
./target/release/nym-blind listen \
  --key keys/anna.key.json \
  --unsigned-topology unsigned_topology.json \
  --mode echo
```

Unsigned loading does not verify M-of-N signatures. Anyone who can replace the file can change the relay set. Keep signed manifests as the production trust path.

During a cutover, add `--grace-topology` or `--grace-unsigned-topology`, plus `--grace-until <UNIX_SECS>` if the previous epoch should expire. The grace `epoch_id` must differ from the primary epoch.

## Limits

The mixnet hides the client IP from the other peer and from the relays. The Nym entry gateway still sees the client IP. A reused `PeerId` remains an identifier. Pin the topology authorities before trusting a manifest. An empty authority list accepts the authority set written inside the manifest itself. An unsigned topology file is not authenticated.

This overlay carries a live session. A wake capsule can wait for a peer that comes back shortly. It does not store application messages for later delivery. Mixnet delay is measured in seconds.

## Documentation

- Overview: [`nym-blind.md`](nym-blind.md)
- CLI and operator recipes: [`crates/nym-blind-cli/cli.md`](crates/nym-blind-cli/cli.md)
- Relay operation: [`crates/relay/relay.md`](crates/relay/relay.md)
- SDK embedding: [`crates/nym-blind-sdk/sdk.md`](crates/nym-blind-sdk/sdk.md)

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
