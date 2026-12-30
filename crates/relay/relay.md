# Blind relay

A blind relay is a RAM-only forwarding node. Peers do not send session traffic directly to each other:

```text
Peer A  →  Nym mixnet  →  blind relay  →  Nym mixnet / SURB  →  Peer B
```

The standalone binary is `blind_relay`. The same node can also start with `nym-blind relay` or `nym-blind blind-relay`. `nym-blind-sdk` re-exports `BlindRelayNode` for embedding.

## What the relay sees

The relay connects to the live Nym mixnet as its own Nym client and publishes a Nym address.

Honest relay code:

- receives packets through Nym, after the mixnet strips the sender address
- indexes live channels by an opaque 32-byte `RendezvousToken`
- forwards a 1544-byte cell by replying with a single-use SURB
- keeps channels, SURB queues, intro slots, and wake capsules in RAM

Two identifiers matter:

- `RelayId`: overlay id written into the topology, 32 bytes / 64 hex characters
- Nym address: mixnet address of the form `identity.encryption@gateway`

These are separate. Changing one does not by itself change the other.

A session uses separate transmit and receive relays. Run at least four relays, preferably on separate hosts.

## Start a relay

```bash
cargo build --release -p relay -p nym-blind-cli
./target/release/blind_relay
```

Wait for `READY`. Startup prints:

```text
Blind Relay started on live Nym mixnet (strictly blind):
  NymMode    : nym-default
  Identity   : ephemeral
  RelayId    : <64-hex>
  Address    : <nym-address>
  Epoch      : 1
  EpochSeed  : <64-hex>
  Topology   : --relay <64-hex>=<nym-address>
  Announce   : nym-blind:<64-hex>=<nym-address>
READY
```

- Copy `Topology` into `sign-topology --relay ...` for a signed manifest.
- Paste `Announce` into the Nym node's `description.toml` `details` if this relay should appear in `discover-topology`. Live discovery from Nym nodes is experimental and is not usable on mainnet yet.

The default identity is ephemeral. Nym keys stay in RAM, so the Nym address changes on the next start. If `--epoch-seed` is omitted, the seed is 32 bytes of `0x11`. The topology must use that same seed.

Stop the process with `Ctrl-C` or `SIGTERM`.

## Keep the same address across restarts

```bash
./target/release/blind_relay \
  --identity persistent \
  --storage-dir ./blind_relay_data
```

Persistent mode stores Nym keys, `gateway_registration.json`, and `blind_relay_id` in that directory. A later start with the same directory returns the same Nym address and `RelayId`. Channel state is still RAM-only, so connected peers must open channels again.

`--storage-dir` is valid only with `--identity persistent`. If persistent identity is set and the directory is omitted, the relay uses `blind_relay_data`.

Give each persistent relay its own storage directory.

## Load epoch settings from a topology

```bash
./target/release/blind_relay --topology topology.json
./target/release/blind_relay --unsigned-topology unsigned_topology.json
```

Both flags synchronize `epoch_id`, `epoch_seed`, and PoW parameters. `--topology` also verifies M-of-N signatures. Both paths check that this relay's live Nym address matches the listed entry when the `RelayId` is present.

During a cutover, add `--grace-topology` or `--grace-unsigned-topology`, and `--grace-until` if the previous epoch should expire.

## JSON config

```bash
./target/release/blind_relay --from-config relay_config.json
```

```json
{
  "mode": "nym-default",
  "identity": "persistent",
  "storage_dir": "blind_relay_data",
  "gateway": "",
  "relay_id": "",
  "epoch_id": 1,
  "epoch_seed": "1111111111111111111111111111111111111111111111111111111111111111",
  "pow_base_bits": 8,
  "max_channels": 4096,
  "surbs_per_frame": 1
}
```

- `mode` may also be written as `nym_mode`.
- Empty `gateway`, `relay_id`, or `epoch_seed` means automatic or the built-in default.
- Explicit CLI flags override the file.
- A `mode` in the file wins over `NYM_MIXNET_MODE`. An explicit `--nym-mode` wins over the file.
- Unknown JSON fields are rejected.

## Useful flags

| Option | Default | Meaning |
|---|---|---|
| `--from-config` | none | Load settings from JSON |
| `--topology` / `--unsigned-topology` | none | Synchronize epoch settings from a file |
| `--grace-topology` / `--grace-unsigned-topology` | none | Accept the previous epoch during cutover |
| `--grace-until` | none | Unix time after which the grace epoch is rejected |
| `--trust-authority` / `--min-threshold` | manifest self-quorum | Pin signed-manifest authorities |
| `--relay-id` | random, or stored id | Overlay `RelayId` |
| `--force-relay-id` | off | Overwrite an existing `blind_relay_id` |
| `--epoch-id` | `1`, or from topology | Epoch identifier |
| `--epoch-seed` | 32 bytes of `0x11`, or from topology | Epoch seed |
| `--pow-base-bits` | `8`, or from topology | Baseline PoW difficulty |
| `--max-channels` | `4096` | RAM channel cap |
| `--gateway` | Nym chooses | Preferred gateway base58 identity |
| `--rotate-gateway` | off | Allow a persistent relay to change gateway |
| `--identity` | `ephemeral` | `ephemeral` or `persistent` |
| `--storage-dir` | `blind_relay_data` when persistent | Persistent key directory |
| `--nym-mode` | `nym-default` | Mixnet client profile |

`--gateway` takes a Nym gateway identity, not an IP address.

## Put relays into a topology

Start four relays with the same epoch seed, wait for `READY`, then either:

1. Sign a manifest from the four `Topology` lines, or
2. Write an unsigned JSON snapshot with the same epoch values and relay list, or
3. Experimental, not usable on live mainnet yet: publish each `Announce` line on the matching Nym node and run `nym-blind discover-topology`.

An ephemeral relay needs a new topology entry after restart. A persistent relay can reuse the same address and `RelayId`.

## Embed a relay

```rust,no_run
use relay::BlindRelayNode;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let relay = BlindRelayNode::builder()
        .epoch_id(1)
        .build_and_start()
        .await?;

    println!("RelayId : {}", relay.relay_id());
    println!("Address : {}", relay.public_nym_address());

    tokio::signal::ctrl_c().await?;
    let _stats = relay.shutdown().await;
    Ok(())
}
```

The SDK exposes the same type as `nym_blind_sdk::BlindRelayNode`.

## Common problems

| Symptom | What to check |
|---|---|
| `blind_relay` is missing | Build with `-p relay` from the repository root |
| The relay never prints `READY` | The host needs outbound access to the live Nym mixnet |
| Peers cannot use the relay | Topology `RelayId`, Nym address, `epoch_id`, and `epoch_seed` must match the running relay |
| `--unsigned-topology` rejects the file | The JSON must contain `epoch_id`, `epoch_seed`, and `relays`. Signed-manifest fields are rejected. |
| The Nym address changed after restart | The relay was ephemeral. Use `--identity persistent` and the same `--storage-dir`. |
| `storage_dir requires identity 'persistent'` | `--storage-dir` was set while the identity was ephemeral |
