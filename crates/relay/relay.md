# Blind Relay

This note describes the relay in `crates/relay`: what it is, and how to run or embed one.

The standalone binary is `blind_relay`. The same node can also be started with `nym-blind relay` or `nym-blind blind-relay`.

## What a relay is

A blind relay is a forwarding node between two peers. Peers do not send session traffic directly to each other. One overlay hop goes:

```text
Peer A  →  Nym mixnet  →  blind relay  →  Nym mixnet / SURB  →  Peer B
```

The relay connects to the live Nym mixnet as its own Nym client and publishes a Nym address. Peers learn that address from an epoch topology. The production path is a signed manifest. An unsigned JSON snapshot can carry the same relay list without directory signatures. Peers open a channel on the relay and send fixed-size cells through it.

The relay is blind in these specific ways:

- It receives packets through a Nym client. The mixnet strips the sender address before delivery.
- It indexes live channels by an opaque 32-byte `RendezvousToken`.
- It forwards a `FixedWireFrame` by replying with a single-use SURB that the sender previously deposited. It does not learn the destination Nym address.
- Session frames are sealed to `FIXED_FRAME_SIZE = 1544`, so the relay cannot tell data, ACK, control, handshake, or dummy frames apart by length.
- Channel state, SURB queues, intro slots, and wake capsules live in RAM. A restart drops that in-memory state.

The relay does see its own Nym address, the arrival of cells on a token, and the gateway it is connected to. An operator who controls the process can observe that local traffic. The blindness guarantee is about what the relay protocol exposes to honest relay code, and about Nym SURBs hiding the return path.

A session uses separate transmit and receive relays. When the topology has at least four relays, the client selects disjoint sets so that `Tx ∩ Rx = ∅`. One relay then sees only one direction of a session. For a usable epoch, run at least four relays, preferably on separate hosts.

Two identifiers matter:

- `RelayId` is the overlay identifier written into the topology. It is 32 bytes, shown as 64 hex characters.
- The Nym address is the mixnet address peers use to reach this relay. It has the form `identity.encryption@gateway`.

These are separate. Changing one does not by itself change the other.

## What this crate contains

| Path | Role |
|---|---|
| `src/service.rs` | RAM-only `BlindRelay` service: channels, intro slots, forwarding, wake capsules. |
| `src/node.rs` | `BlindRelayNode`, which connects to Nym and starts the service. |
| `src/cli.rs` | Shared command-line startup for `blind_relay` and `nym-blind relay`. |
| `src/bin/blind_relay.rs` | The `blind_relay` binary. |
| `src/config.rs` | `RelayConfig` limits and PoW policy. |
| `src/wake_store.rs` | Bounded RAM wake-capsule store. |

`nym-blind-sdk` re-exports `BlindRelayNode` so applications can embed a relay without depending on this crate directly.

## How to run a relay

Build from the repository root:

```bash
cargo build --release -p relay -p nym-blind-cli
```

That produces:

```text
./target/release/blind_relay
./target/release/nym-blind
```

Run the commands below from the repository root, or use the absolute path of the binary.

### Start one relay

```bash
./target/release/blind_relay
```

The default identity is ephemeral. Nym keys stay in RAM, so the Nym address changes on the next start. If `--relay-id` is omitted, the process generates a random `RelayId`. If `--epoch-seed` is omitted, the seed is 32 bytes of `0x11`.

Wait for the `READY` line. The process then prints:

```text
Blind Relay started on live Nym mixnet (strictly blind):
  NymMode    : nym-default
  Identity   : ephemeral
  RelayId    : <64-hex>
  Address    : <nym-address>
  Epoch      : 1
  EpochSeed  : <64-hex>
  Topology   : --relay <64-hex>=<nym-address>
READY
```

Stop it with `Ctrl-C` or `SIGTERM`.

The same node can be started with:

```bash
./target/release/nym-blind relay
```

### Keep the same address across restarts

Persistent mode stores the Nym keys and the gateway registration on disk. A later start with the same storage directory returns the same Nym address. The overlay `RelayId` is stored in that directory as `blind_relay_id`. If `--relay-id` is omitted, the first persistent start creates one and later starts reload it.

```bash
./target/release/blind_relay \
  --identity persistent \
  --storage-dir ./blind_relay_data
```

On the next start, run the same command again. The printed `Address` and `RelayId` should match the previous run, as long as `./blind_relay_data` is unchanged.

Persistent mode writes:

| File | Contents |
|---|---|
| Nym client keys under the storage directory | Keys reused for the same Nym address |
| `gateway_registration.json` | Gateway registration reused on the next start |
| `blind_relay_id` | Overlay `RelayId` reused on the next start |

`--storage-dir` is valid only with `--identity persistent`. If the identity is persistent and the directory is omitted, the relay uses `blind_relay_data`. Channel state, SURBs, and wake capsules stay RAM-only in both identity modes.

### Choose the gateway

`--gateway` takes a Nym gateway base58 identity, not an IP address or hostname. If it is omitted, Nym chooses the gateway. After startup, the printed Nym address ends with `@<gateway>`.

```bash
./target/release/blind_relay --gateway <BASE58_GATEWAY_IDENTITY>
```

### Choose the mixnet mode

The default is `nym-default`, which keeps stock `nym-sdk` cover traffic and Poisson settings. `nym-development` still uses the live Nym mixnet. It only disables client-side Poisson pacing, which is useful when several relays run on one host.

```bash
./target/release/blind_relay --nym-mode nym-default
```

`nym-blind relay` accepts `--nym-mode` before or after the subcommand.

### Load settings from a JSON file

```bash
./target/release/blind_relay --from-config relay_config.json
```

Example:

```json
{
  "mode": "nym-default",
  "identity": "ephemeral",
  "storage_dir": "",
  "gateway": "",
  "relay_id": "",
  "epoch_id": 1,
  "epoch_seed": "1111111111111111111111111111111111111111111111111111111111111111",
  "pow_base_bits": 8,
  "max_channels": 4096,
  "surbs_per_frame": 1
}
```

Persistent example:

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

Rules:

- `mode` may also be written as `nym_mode`.
- An empty `gateway` leaves gateway selection to Nym.
- An empty `relay_id` means a random id for an ephemeral relay, or load/create `blind_relay_id` for a persistent relay.
- An empty `epoch_seed` uses the default seed of 32 bytes of `0x11`.
- An empty `storage_dir` with `"identity": "persistent"` uses `blind_relay_data`.
- Explicit CLI flags override the file.
- A `mode` in the file wins over `NYM_MIXNET_MODE`. An explicit `--nym-mode` wins over the file.
- Unknown JSON fields are rejected.
- `relay_id` and `epoch_seed` must be exactly 64 hex characters.

### Command-line options

| Option | Default | Meaning |
|---|---|---|
| `--from-config <PATH>` | none | Load relay settings from JSON. |
| `--topology <PATH>` | none | Verify a signed `topology.json` and automatically synchronize `epoch_id`, `epoch_seed`, `pow_bucket_secs`, and `pow_base_bits` (also validates the relay's connected Nym address if listed). Conflicts with `--unsigned-topology`. |
| `--unsigned-topology <PATH>` | none | Load an unsigned epoch JSON snapshot and synchronize the same parameters without verifying M-of-N signatures. Still checks this relay's live Nym address against the file. |
| `--grace-topology <PATH>` | none | Signed topology whose epoch is accepted as the grace epoch during cutover. |
| `--grace-unsigned-topology <PATH>` | none | Unsigned topology whose epoch is accepted as the grace epoch. Conflicts with `--grace-topology`. |
| `--grace-epoch-id <U64>` | from grace topology | Grace epoch identifier accepted alongside the primary epoch. |
| `--grace-epoch-seed <64-HEX>` | from grace topology | 64-char hex seed for the grace epoch. |
| `--grace-until <UNIX_SECS>` | none | Unix timestamp after which the grace epoch is rejected. |
| `--trust-authority <64-HEX>` | manifest self-quorum | Pinned trusted authority pubkey when `--topology` is set (repeatable). |
| `--min-threshold <USIZE>` | `manifest.threshold_m` | Minimum authority quorum required when `--trust-authority` is set. |
| `--relay-id <64-HEX>` | random, or stored id when persistent | Overlay `RelayId` (refuses to overwrite an existing `blind_relay_id` unless `--force-relay-id` is set). |
| `--force-relay-id` | off | Explicitly overwrite an existing `<storage-dir>/blind_relay_id`. |
| `--epoch-id <U64>` | `1` (or from `--topology`) | Epoch identifier. Must match the topology. |
| `--epoch-seed <64-HEX>` | 32 bytes of `0x11` (or from `--topology`) | Epoch seed. Must match `sign-topology --epoch-seed`. |
| `--pow-base-bits <U8>` | `8` (or from `--topology`) | Baseline PoW difficulty. |
| `--max-channels <USIZE>` | `4096` | Maximum concurrent RAM channels. |
| `--surbs-per-frame <U16>` | `1` | Physical Nym SURBs minted per logical frame. |
| `--gateway <BASE58>` | Nym chooses | Preferred gateway identity (refuses to conflict with a pinned persistent gateway unless `--rotate-gateway` is set). |
| `--rotate-gateway` | off | Allow migrating a persistent relay's `gateway_registration.json` to a new Nym gateway. |
| `--identity <MODE>` | `ephemeral` | `ephemeral` or `persistent`. |
| `--storage-dir <PATH>` | `blind_relay_data` when persistent | Directory for persistent keys, gateway registration, and `blind_relay_id` (`0700`). |
| `--nym-mode <MODE>` | `nym-default` | `nym-default` or `nym-development`. |
| `-v`, `--verbose` | off | More log output. `RUST_LOG` overrides this. |

## How to put relays into a topology

Peers do not discover relays by themselves. After each relay prints `READY`, copy its `Topology` line into a signed manifest, or into an unsigned JSON snapshot if you are using `--unsigned-topology`.

Start four relays with the same epoch seed:

```bash
EPOCH_SEED="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

./target/release/blind_relay --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay1.log 2>&1 &
./target/release/blind_relay --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay2.log 2>&1 &
./target/release/blind_relay --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay3.log 2>&1 &
./target/release/blind_relay --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay4.log 2>&1 &
```

Wait until each log contains `READY`. Then sign a topology that lists those four `--relay <id>=<address>` values, using the same `--epoch-id` and `--epoch-seed`.

An unsigned snapshot uses the same epoch values and relay list, without signatures:

```json
{
  "epoch_id": 1,
  "epoch_seed": "<same 64-hex EPOCH_SEED>",
  "relays": [
    { "relay_id": "<RID1>", "address": "<ADDR1>" },
    { "relay_id": "<RID2>", "address": "<ADDR2>" },
    { "relay_id": "<RID3>", "address": "<ADDR3>" },
    { "relay_id": "<RID4>", "address": "<ADDR4>" }
  ]
}
```

Start a relay against that file with `--unsigned-topology unsigned_topology.json`. Optional PoW fields default to `pow_bucket_secs = 60`, `initial_time_secs = 0`, and `default_pow_bits = 8`. This path does not authenticate the file. During a cutover, pass `--grace-topology` or `--grace-unsigned-topology` so the previous epoch stays accepted until `--grace-until`.

If a relay was started without `--epoch-seed`, it used the default seed of 64 hex `1` characters. The topology must use that same seed.

An ephemeral relay gets a new Nym address after restart. The topology must then be signed again with the new address. A persistent relay can keep the same address and `RelayId`, so the same topology entry can be reused after restart. The in-memory channels from before the restart are still gone, and connected peers have to open channels again.

For a persistent four-relay setup, give each relay its own storage directory:

```bash
./target/release/blind_relay --identity persistent --storage-dir ./relay1_data --epoch-seed "$EPOCH_SEED"
./target/release/blind_relay --identity persistent --storage-dir ./relay2_data --epoch-seed "$EPOCH_SEED"
./target/release/blind_relay --identity persistent --storage-dir ./relay3_data --epoch-seed "$EPOCH_SEED"
./target/release/blind_relay --identity persistent --storage-dir ./relay4_data --epoch-seed "$EPOCH_SEED"
```

### Multi-Operator Setup (4 Independent Machines, Zero Shared Private Keys)

1. **Each operator (1..4) generates an authority keypair and boots their persistent relay once** to obtain a stable `Topology : --relay <id>=<nym_addr>` line and their public 64-hex `authority_pubkey`:
   ```bash
   ./target/release/nym-blind keygen --label op1 --out op1.key.json
   ./target/release/nym-blind pubkey --key op1.key.json
   ./target/release/blind_relay --identity persistent --storage-dir /var/lib/blind-relay
   ```
2. **Draft the unsigned 3-of-4 epoch proposal** using the 4 public keys and 4 `--relay` descriptors:
   ```bash
   ./target/release/nym-blind sign-topology \
     --epoch-id 1 \
     --threshold-m 3 \
     --authority-pubkey <OP1_PUBKEY> --authority-pubkey <OP2_PUBKEY> \
     --authority-pubkey <OP3_PUBKEY> --authority-pubkey <OP4_PUBKEY> \
     --relay <RID1>=<ADDR1> --relay <RID2>=<ADDR2> \
     --relay <RID3>=<ADDR3> --relay <RID4>=<ADDR4> \
     --out epoch1.draft.json
   ```
3. **Each operator inspects the draft's canonical BLAKE3 fingerprint and signs independently** on their own machine:
   ```bash
   ./target/release/nym-blind verify-topology --manifest epoch1.draft.json --allow-partial
   ./target/release/nym-blind sign-topology \
     --in-manifest epoch1.draft.json \
     --signer-key op1.key.json \
     --out op1.signed.json
   ```
4. **Merge any 3 (or all 4) signed files into the final canonical `topology.json`** and restart each relay synchronized to `--topology topology.json`:
   ```bash
   ./target/release/nym-blind merge-topology \
     --in op1.signed.json --in op2.signed.json --in op3.signed.json \
     --out topology.json
   ./target/release/nym-blind verify-topology --manifest topology.json
   ./target/release/blind_relay \
     --identity persistent \
     --storage-dir /var/lib/blind-relay \
     --topology topology.json
   ```

## How to embed a relay in Rust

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

The SDK exposes the same type as `nym_blind_sdk::BlindRelayNode`. A topology descriptor is built from the two public values:

```rust,ignore
relay_descriptor(relay.relay_id(), relay.public_nym_address())
```

## Common problems

| Symptom | What to check |
|---|---|
| `No such file or directory` for `./target/release/blind_relay` | The shell is not in the repository root, or the release binary has not been built with `-p relay`. |
| The relay never prints `READY` | The host needs outbound access to the live Nym mixnet. |
| Peers cannot use the relay | The topology must list the current `RelayId` and Nym address, and must use the same `epoch_id` and `epoch_seed`. |
| `--unsigned-topology` rejects the file | The JSON must contain `epoch_id`, `epoch_seed`, and `relays`. Signed-manifest fields such as `signatures` are rejected. |
| The Nym address changed after restart | The relay was started in ephemeral mode. Use `--identity persistent` and the same `--storage-dir`. |
| `storage_dir requires identity 'persistent'` | `--storage-dir` was set while the identity was ephemeral. |
