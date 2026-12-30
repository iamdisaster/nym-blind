# `nym-blind` — Comprehensive CLI & Operator Reference Guide

This guide lives at `crates/nym-blind-cli/cli.md`. `nym-blind` (`crates/nym-blind-cli`) is the production command-line interface for **`nym-blind-transport`** (`v1.0.0`), built as a thin wrapper on top of [`nym-blind-sdk`](../nym-blind-sdk/sdk.md) and running 100% on the live [Nym mixnet](https://nymtech.net/) (`nym-sdk 4.0`). The standard relay daemon `blind_relay` is built from `crates/relay`.

It lets you operate standalone RAM-only **Blind Relays**, manage **Ed25519 identities**, load **off-chain M-of-N signed `EpochTopology` manifests** or an explicit **unsigned topology JSON**, exchange **files / messages / stdio streams**, and **expose or forward any unmodified TCP application** (OpenSSH, HTTP/HTTPS, `git`, PostgreSQL, Redis, chat) mutually anonymously over a single multiplexed `BlindStream`.

---

## Table of Contents

1. [Command Map at a Glance](#1-command-map-at-a-glance)
2. [Building, Global Flags & Environment Variables](#2-building-global-flags--environment-variables)
3. [5-Minute End-to-End Quickstart (Relays + Manifest + Echo)](#3-5-minute-end-to-end-quickstart-relays--manifest--echo)
4. [Complete Subcommand Reference](#4-complete-subcommand-reference)
   - [`keygen` — Generate Ed25519 Identity / Authority Keys](#41-keygen--generate-ed25519-identity--authority-keys)
   - [`sign-topology` — Create or Co-Sign M-of-N Topology Manifests](#42-sign-topology--create-or-co-sign-m-of-n-topology-manifests)
   - [`pubkey`, `merge-topology` & `verify-topology`](#42b-pubkey-merge-topology--verify-topology--multi-operator-ceremony-tools)
   - [Unsigned topology JSON & dual-epoch grace](#42c-unsigned-topology-json--dual-epoch-grace)
   - [`blind_relay` — Run a RAM-Only Blind Relay Node](#43-blind_relay--run-a-ram-only-blind-relay-node)
   - [`listen` — Accept Incoming `BlindStream` Connections](#44-listen--accept-incoming-blindstream-connections)
   - [`dial` — Connect to a Remote `PeerId` & Stream Data](#45-dial--connect-to-a-remote-peerid--stream-data)
   - [`expose` — Expose a Local TCP Service Anonymously](#46-expose--expose-a-local-tcp-service-anonymously)
   - [`forward` — Forward a Local TCP Port Over a Multiplexed Tunnel](#47-forward--forward-a-local-tcp-port-over-a-multiplexed-tunnel)
   - [`live-smoke` — Self-Contained Live Nym Mainnet Smoke Test](#48-live-smoke--self-contained-live-nym-mainnet-smoke-test)
5. [Operator Cheat Sheet: Choosing `--nym-mode`, `--profile`, and `--recovery`](#5-operator-cheat-sheet-choosing---nym-mode---profile-and---recovery)
6. [Real-World Recipes](#6-real-world-recipes)
   - [Recipe 1: Mutually Anonymous OpenSSH (`ssh`, `scp`, `git`)](#recipe-1-mutually-anonymous-openssh-ssh-scp-git)
   - [Recipe 2: Hidden HTTP / REST API Service (`expose` + `forward` + `curl`)](#recipe-2-hidden-http--rest-api-service-expose--forward--curl)
   - [Recipe 3: High-Anonymity Constant-Rate Tunnel with Cover FEC](#recipe-3-high-anonymity-constant-rate-tunnel-with-cover-fec)
   - [Recipe 4: Direct Encrypted File Transfer & Full-Duplex `stdio` Pipe](#recipe-4-direct-encrypted-file-transfer--full-duplex-stdio-pipe)
   - [Recipe 5: Offline-to-Online Asynchronous `WakeCapsule` Handoff](#recipe-5-offline-to-online-asynchronous-wakecapsule-handoff)
   - [Recipe 6: Distributed Multi-Party 2-of-3 Manifest Signing Ceremony](#recipe-6-distributed-multi-party-2-of-3-manifest-signing-ceremony)
   - [Recipe 7: Hardened `systemd` Unit for a Production Blind Relay](#recipe-7-hardened-systemd-unit-for-a-production-blind-relay)
7. [Automated Live Mainnet Test & Benchmark Suites](#7-automated-live-mainnet-test--benchmark-suites)
8. [Troubleshooting & Operational Notes](#8-troubleshooting--operational-notes)

---

## 1. Command Map at a Glance

| Subcommand | Role | Summary |
|---|---|---|
| `keygen` | Offline utility | Generates a `0600`-permissioned Ed25519 peer or directory-authority JSON keyfile. `nym-blind keygen` runs the same tool. |
| `sign_topology` | Offline utility | Creates a new off-chain M-of-N `SignedTopologyManifest` JSON or appends co-signatures. `nym-blind sign-topology` runs the same tool. |
| `nym-blind pubkey` | Offline utility | Prints the 64-hex public `PeerId` of a keyfile. |
| `merge_topology` | Offline utility | Merges parallel authority signatures that share one canonical topology body. `nym-blind merge-topology` runs the same tool. |
| `verify_topology` | Offline utility | Inspects and M-of-N verifies a manifest, and prints its canonical BLAKE3 fingerprint. `nym-blind verify-topology` runs the same tool. |
| `blind_relay` | Network daemon | Standard CLI for a strictly blind, RAM-only rendezvous & splicing relay on the live Nym mixnet. `nym-blind relay` and `nym-blind blind-relay` run the same node. |
| `nym-blind listen` | Server endpoint | Registers `k = 3` blinded HRW intro slots and handles incoming `BlindStream`s (`echo`, `recv-file`, `stdio`). Pass `--topology` or `--unsigned-topology`. |
| `nym-blind dial` | Client endpoint | Dials a target `PeerId` over disjoint `Tx ∩ Rx = ∅` relays (supports `--message`, `--file`, `stdin`, `--enable-wake`). |
| `nym-blind expose` | Hidden TCP service | Exposes any local `127.0.0.1:<port>` TCP app anonymously over a multiplexed `BlindStream` (like Tor Onion Services). |
| `nym-blind forward` | Local TCP client proxy | Binds a local TCP port, dials a remote `PeerId` once (with auto-reconnect), and multiplexes all local TCP connections. |
| `nym-blind live-smoke` | Verification | Spawns 4 live Nym relays + 2-of-3 manifest + Anna + John in one process and runs a BLAKE3-verified roundtrip. |

---

## 2. Building, Global Flags & Environment Variables

### Build Optimized Release Binary

```bash
cargo build --release -p relay -p nym-blind-cli
./target/release/nym-blind --help
./target/release/blind_relay --help
./target/release/keygen --help
./target/release/sign_topology --help
./target/release/merge_topology --help
./target/release/verify_topology --help
```

### Global CLI Flags (Accepted Before or After Any Subcommand)

| Flag | Environment Override | Default | Description |
|---|---|---|---|
| `--nym-mode <nym-default\|nym-development>` | `NYM_MIXNET_MODE` | `nym-default` | Selects the live Nym mixnet runtime profile (explicit `--nym-mode` overrides `NYM_MIXNET_MODE`). |
| `-v`, `--verbose` | `RUST_LOG` | `warn` (`debug` if `-v`) | Increases tracing verbosity (`RUST_LOG=info` or `RUST_LOG=transport=debug` overrides `-v`). |
| `-h`, `--help` | — | — | Prints help for `nym-blind` or any subcommand (`nym-blind expose --help`). |
| `-V`, `--version` | — | — | Prints binary version (`1.0.0`). |

### Graceful Signal Handling (`Ctrl-C` / `SIGTERM`)

Every long-running subcommand (`relay`, `listen`, `expose`, `forward`) traps both `SIGINT` (`Ctrl-C`) and Unix `SIGTERM`:
- `expose` and `forward` transmit a multiplexer `GOAWAY` frame, drain active tasks, send authenticated `CloseChannel` (`close_commit`) frames to active blind relays so RAM state is immediately purged, and disconnect Nym gateway websockets cleanly.
- `relay` stops accepting packets, disconnects its ephemeral Nym endpoint, wipes all RAM tables, and prints privacy-preserving aggregate counters.

---

## 3. 5-Minute End-to-End Quickstart (Relays + Manifest + Echo)

### Step 1: Generate Authority & Peer Keys

```bash
mkdir -p keys
./target/release/keygen --label auth1 --out keys/auth1.key.json
./target/release/keygen --label auth2 --out keys/auth2.key.json
./target/release/keygen --label anna  --out keys/anna.key.json
./target/release/keygen --label john  --out keys/john.key.json
```

Extract each public 64-hex `PeerId` from `keys/*.key.json` (`"peer_id"` field).

### Step 2: Start 4 Blind Relays (Minimum 4 Required for Disjoint `Tx ∩ Rx = ∅`)

Run each relay (ideally on separate hosts/VPSes; if testing all 4 locally on one laptop, add `--nym-mode nym-development` so 6 co-located processes don't saturate your local upload pipe):

```bash
EPOCH_SEED="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

./target/release/blind_relay --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay1.log 2>&1 &
./target/release/blind_relay --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay2.log 2>&1 &
./target/release/blind_relay --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay3.log 2>&1 &
./target/release/blind_relay --epoch-id 1 --epoch-seed "$EPOCH_SEED" > relay4.log 2>&1 &
```

Wait until each `relay*.log` prints `READY` (~5–15s) and copy its printed `Topology : --relay <64-hex-id>=<nym-addr>` line.

### Step 3: Create & 2-of-2 Sign `live_topology.json`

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

### Step 4: Start Anna (`listen`)

```bash
./target/release/nym-blind listen \
  --key keys/anna.key.json \
  --topology live_topology.json \
  --recovery interactive \
  --mode echo
```

Wait for `LISTENING for incoming BlindStream connections (mode=Echo)...` and copy Anna's printed `PeerId`.

### Step 5: Connect from John (`dial`) & Verify Bit-Exact BLAKE3 Echo

```bash
./target/release/nym-blind dial \
  --key keys/john.key.json \
  --topology live_topology.json \
  --peer <ANNA_64_HEX_PEER_ID> \
  --recovery interactive \
  --message "Hello over strictly disjoint live Nym blind relays!" \
  --verify-echo
```

---

## 4. Complete Subcommand Reference

### 4.1 `keygen` — Generate Ed25519 Identity / Authority Keys

```bash
keygen [--label <LABEL>] [--out <PATH>]
nym-blind keygen [--label <LABEL>] [--out <PATH>]
```

| Option | Default | Description |
|---|---|---|
| `--label <STRING>` | Omitted | Optional human-readable label stored inside the JSON keyfile. |
| `-o`, `--out <PATH>` | `stdout` | Writes keyfile to `<PATH>` with Unix `0600` permissions (prints pretty JSON to `stdout` if omitted). |

---

### 4.2 `sign-topology` — Create or Co-Sign M-of-N Topology Manifests

```bash
sign_topology [OPTIONS]
nym-blind sign-topology [OPTIONS]
```

| Option | Default | Description |
|---|---|---|
| `--in-manifest <PATH>` | None (create new) | Existing unsigned or partially signed manifest JSON to append signatures to. |
| `--epoch-id <U64>` | `1` | Monotonic epoch identifier (used when creating a new manifest). |
| `--epoch-seed <64-HEX>` | Random 32 bytes | 32-byte hex epoch seed (must match the `--epoch-seed` configured on the epoch's relays). |
| `--threshold-m <USIZE>` | `1` | Required Ed25519 signature quorum $M$ ($1 \le M \le N$). |
| `--relay <ID_HEX=NYM_ADDR>` | *(Repeatable)* | Adds a blind relay descriptor (`64-hex-relay-id=base58-nym-address`). Provide $\ge 4$ ($\ge 6$ recommended for Hop-Scotch failover). |
| `--authority-pubkey <64-HEX>` | Derived from `--signer-key` | Authorized Ed25519 directory-authority public key (repeatable; list all $N$ authorities when $M < N$). |
| `--signer-key <PATH>` | *(Repeatable)* | Path(s) to authority keyfile(s) signing in this invocation (omit to create an unsigned `0/M` proposal draft). |
| `--default-pow-bits <U8>` | `8` | Baseline BLAKE3 Hashcash PoW difficulty advertised to clients. |
| `--pow-bucket-secs <U64>` | `60` | PoW time-bucket rotation interval in seconds. |
| `--initial-time-secs <U64>` | `0` | Logical initial timestamp for PoW bucketing. |
| `-o`, `--out <PATH>` | `stdout` | Destination file for the signed manifest JSON. |

`sign-topology` always validates the manifest body and any pre-existing signatures, prints the canonical 64-hex BLAKE3 `fingerprint`, and runs full quorum self-verification once `signatures.len() >= threshold_m`.

---

### 4.2b `pubkey`, `merge-topology` & `verify-topology` — Multi-Operator Ceremony Tools

```bash
# Print the 64-hex public PeerId / authority pubkey from a keyfile:
nym-blind pubkey --key keys/op1.key.json

# Inspect an unsigned/partial draft or verify a completed M-of-N manifest:
nym-blind verify-topology --manifest epoch1.draft.json --allow-partial
verify_topology --manifest topology.json [--trust-authority <64-HEX> ...] [--min-threshold <M>]

# Merge parallel authority signatures sharing the same canonical topology body:
nym-blind merge-topology --in op1.signed.json --in op2.signed.json --in op3.signed.json --out topology.json
merge_topology --in op1.signed.json --in op2.signed.json --in op3.signed.json [--allow-partial] --out topology.json
```

`pubkey` loads the keyfile and prints only the public `PeerId`.

| `verify-topology` option | Default | Description |
|---|---|---|
| `--manifest <PATH>` | *Required* | Manifest JSON to inspect. `--topology` is an alias. |
| `--trust-authority <64-HEX>` | Manifest self-quorum | Pinned trusted authority pubkey (repeatable). |
| `--min-threshold <USIZE>` | `manifest.threshold_m` | Minimum required quorum when `--trust-authority` is set. |
| `--allow-partial` | `false` | Succeed on a valid unsigned or partially signed draft. |

| `merge-topology` option | Default | Description |
|---|---|---|
| `--in <PATH>` | *Required* | Partial or signed manifest JSON (repeatable). `--in-manifest` is an alias. |
| `--trust-authority <64-HEX>` | Manifest self-quorum | Pinned trusted authority pubkey (repeatable). |
| `--min-threshold <USIZE>` | `manifest.threshold_m` | Minimum required quorum when `--trust-authority` is set. |
| `--allow-partial` | `false` | Allow a merged manifest that has not yet reached `threshold_m`. |
| `-o`, `--out <PATH>` | `stdout` | Destination file for the merged manifest JSON. |

---

### 4.2c Unsigned topology JSON & dual-epoch grace

`--unsigned-topology` loads an epoch snapshot without M-of-N signatures. Signed `--topology` remains the production trust path. Pass exactly one of `--topology` or `--unsigned-topology` on `listen`, `dial`, `expose`, `forward`, and `relay`.

Unsigned JSON:

```json
{
  "epoch_id": 1,
  "epoch_seed": "1111111111111111111111111111111111111111111111111111111111111111",
  "relays": [
    { "relay_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "address": "<nym-address>" }
  ],
  "pow_bucket_secs": 60,
  "initial_time_secs": 0,
  "default_pow_bits": 8
}
```

`pow_bucket_secs`, `initial_time_secs`, and `default_pow_bits` are optional and default to `60`, `0`, and `8`. Unknown fields are rejected, so a `SignedTopologyManifest` cannot be loaded as unsigned JSON. Relays still check that their live Nym address matches the listed entry when the relay id is present.

```bash
nym-blind listen --unsigned-topology unsigned_topology.json --mode echo
nym-blind dial --unsigned-topology unsigned_topology.json --peer <64-HEX-PEER-ID> --message "hello"
blind_relay --unsigned-topology unsigned_topology.json
```

During an epoch cutover, keep the previous epoch accepted as a grace topology:

| Flag | Meaning |
|---|---|
| `--grace-topology <PATH>` | Signed manifest for the previous epoch. |
| `--grace-unsigned-topology <PATH>` | Unsigned JSON for the previous epoch. Conflicts with `--grace-topology`. |
| `--grace-until <UNIX_SECS>` | Unix timestamp after which the grace epoch is ignored. Omit for no expiry. |

The grace `epoch_id` must differ from the primary epoch. Listen opens intro and wake slots on both epochs. Dial tries the primary epoch first and falls back to the grace topology on `PeerOffline` or timeout. Relays can also take `--grace-epoch-id` and `--grace-epoch-seed` when no grace topology file is supplied.

Unsigned files are not authenticated. Anyone who can replace the file can change the relay set.

---

### 4.3 `blind_relay` — Run a RAM-Only Blind Relay Node

```bash
blind_relay [--nym-mode <MODE>] [OPTIONS]
blind_relay --from-config blind_relay.json
nym-blind [--nym-mode <MODE>] relay [OPTIONS]
nym-blind [--nym-mode <MODE>] blind-relay [OPTIONS]
```

| Option | Default | Description |
|---|---|---|
| `--from-config <PATH>` | None | Load `mode`, `topology`, `unsigned_topology`, grace settings, `gateway`, and the other relay settings from a JSON file. Explicit CLI flags override the file. |
| `--topology <PATH>` | None | Verify a signed `SignedTopologyManifest` JSON and synchronize `epoch_id`, `epoch_seed`, `pow_bucket_secs`, and `pow_base_bits` automatically (also validates the relay's connected Nym address if listed). Conflicts with `--unsigned-topology`. |
| `--unsigned-topology <PATH>` | None | Load an unsigned epoch JSON snapshot and synchronize the same epoch parameters without verifying M-of-N signatures. Still checks this relay's live Nym address against the file. |
| `--grace-topology <PATH>` | None | Signed topology whose epoch is accepted as the grace epoch during cutover. |
| `--grace-unsigned-topology <PATH>` | None | Unsigned topology whose epoch is accepted as the grace epoch. Conflicts with `--grace-topology`. |
| `--grace-epoch-id <U64>` | From grace topology | Grace epoch identifier accepted alongside the primary epoch. |
| `--grace-epoch-seed <64-HEX>` | From grace topology | 64-char hex seed for the grace epoch. |
| `--grace-until <UNIX_SECS>` | None | Unix timestamp after which the grace epoch is rejected. |
| `--trust-authority <64-HEX>` | Manifest self-quorum | Pinned trusted authority pubkey when `--topology` is used (repeatable). |
| `--min-threshold <USIZE>` | `manifest.threshold_m` | Minimum required quorum when `--trust-authority` is set. |
| `--relay-id <64-HEX>` | Random / stored | Explicit 32-byte hex `RelayId` (refuses to overwrite an existing persistent `blind_relay_id` unless `--force-relay-id` is set). |
| `--force-relay-id` | `false` | Explicitly allow overwriting an existing `<storage-dir>/blind_relay_id`. |
| `--epoch-id <U64>` | `1` (or `--topology`) | Active epoch identifier. |
| `--epoch-seed <64-HEX>` | `1111..1111` (or `--topology`) | 32-byte hex epoch seed (must match `sign-topology --epoch-seed`). |
| `--pow-base-bits <U8>` | `8` (or `--topology`) | Baseline PoW difficulty in leading zero bits for `OpenChannel`/`OpenIntro`/`DepositWake` (scales up automatically under flood). |
| `--max-channels <USIZE>` | `4096` | Maximum concurrent RAM-only splicing channels. |
| `--surbs-per-frame <U16>` | `1` | Physical Nym Sphinx SURBs minted per logical frame. |
| `--gateway <BASE58>` | Auto-selected | Optional preferred Nym gateway base58 identity (refuses to conflict with a pinned persistent gateway unless `--rotate-gateway` is set). |
| `--rotate-gateway` | `false` | Explicitly allow migrating a persistent relay's `gateway_registration.json` to a new Nym gateway. |
| `--identity <MODE>` | `ephemeral` | `ephemeral` keeps Nym keys in RAM, so the address changes on restart. `persistent` stores keys and gateway registration on disk, so the same Nym address returns. |
| `--storage-dir <PATH>` | `blind_relay_data` | Directory used when `--identity persistent` (`0700`). The overlay `RelayId` is also stored there as `blind_relay_id` (`0600`). |

Example config. Save this as `blind_relay.example.json` before passing it to `--from-config`; the file is not shipped in the repository:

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

Persistent example. Save this as `blind_relay.persistent.json` before running it; the file is not shipped in the repository:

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

```bash
blind_relay --from-config blind_relay.persistent.json
```

`mode` may also be written as `nym_mode`. Empty `gateway`, `relay_id`, or `epoch_seed` means automatic or the built-in default. Explicit CLI flags override the file. A `mode` in the file wins over `NYM_MIXNET_MODE`; an explicit `--nym-mode` wins over the file. Channel state stays RAM-only in both identity modes.

**Startup Output Markers:**
Prints `NymMode`, `Identity`, `RelayId`, `Address`, `Epoch`, `EpochSeed`, a ready-to-paste `Topology : --relay <id>=<addr>` flag, and a standalone `READY` line once connected to the live Nym mixnet. Persistent relays also print `StorageDir`.

---

### 4.4 `listen` — Accept Incoming `BlindStream` Connections

```bash
nym-blind [--nym-mode <MODE>] listen --topology <MANIFEST.json> [OPTIONS]
nym-blind [--nym-mode <MODE>] listen --unsigned-topology <UNSIGNED.json> [OPTIONS]
```

| Option | Default | Description |
|---|---|---|
| `--topology <PATH>` | *Required unless `--unsigned-topology`* | Path to M-of-N signed `SignedTopologyManifest` JSON. Conflicts with `--unsigned-topology`. |
| `--unsigned-topology <PATH>` | *Required unless `--topology`* | Path to unsigned epoch topology JSON (`epoch_id`, `epoch_seed`, `relays`). Does not verify M-of-N signatures. |
| `--grace-topology <PATH>` | None | Signed topology accepted as the grace epoch during cutover. |
| `--grace-unsigned-topology <PATH>` | None | Unsigned topology accepted as the grace epoch. Conflicts with `--grace-topology`. |
| `--grace-until <UNIX_SECS>` | None | Unix timestamp after which the grace topology is ignored. |
| `--key <PATH>` | Ephemeral RAM key | Path to listener's JSON keyfile (use a saved keyfile so dialers know your stable `PeerId`). |
| `--trust-authority <64-HEX>` | Manifest self-quorum | Pinned trusted authority public key (repeatable; enables strict root-of-trust verification). |
| `--min-threshold <USIZE>` | `manifest.threshold_m` | Minimum valid signatures required from `--trust-authority`. |
| `--profile <elastic-bulk\|constant-rate>` | `elastic-bulk` | Traffic shaping profile advertised in `IntroDescriptor`. |
| `--interval-ms <U32>` | `250` | Frame emission cadence in ms when `--profile constant-rate` is active. The CLI raises any value below `25` to `25`. |
| `--recovery <PROFILE>` | `standard` | Recovery preset: `standard` (alias `none`), `interactive`, or `constant-rate-cover-fec` (alias `cover-fec`). |
| `--mode <echo\|recv-file\|stdio>` | `echo` | Stream handler: `echo` (echoes stream + prints BLAKE3), `recv-file` (streams to `--output`), or `stdio` (interactive stdin/stdout pipe). |
| `-o`, `--output <PATH>` | None | Output file path (required when `--mode recv-file`). |
| `--max-connections <USIZE>` | `0` (unlimited) | Exit cleanly after serving $N$ connections (`0` = run until `Ctrl-C`/`SIGTERM`). |
| `--gateways <USIZE>` | `2` | Number of concurrent ephemeral Nym gateway clients in `GatewayPool`. |
| `--surbs-per-frame <U16>` | `1` | Physical Nym Sphinx SURBs minted per logical frame. |
| `--gateway <BASE58>` | Auto-selected | Optional preferred Nym gateway base58 identity. |

---

### 4.5 `dial` — Connect to a Remote `PeerId` & Stream Data

```bash
nym-blind [--nym-mode <MODE>] dial --topology <MANIFEST.json> --peer <64-HEX-PEER-ID> [OPTIONS]
nym-blind [--nym-mode <MODE>] dial --unsigned-topology <UNSIGNED.json> --peer <64-HEX-PEER-ID> [OPTIONS]
```

| Option | Default | Description |
|---|---|---|
| `--peer <64-HEX>` | *Required* | Target listener's 64-character hex Ed25519 `PeerId`. |
| `--topology <PATH>` | *Required unless `--unsigned-topology`* | Path to M-of-N signed `SignedTopologyManifest` JSON. Conflicts with `--unsigned-topology`. |
| `--unsigned-topology <PATH>` | *Required unless `--topology`* | Path to unsigned epoch topology JSON. Does not verify M-of-N signatures. |
| `--grace-topology <PATH>` | None | Signed topology accepted as the grace epoch during cutover. |
| `--grace-unsigned-topology <PATH>` | None | Unsigned topology accepted as the grace epoch. Conflicts with `--grace-topology`. |
| `--grace-until <UNIX_SECS>` | None | Unix timestamp after which the grace topology is ignored. |
| `--key <PATH>` | Ephemeral RAM key | Path to dialer's JSON keyfile (authenticated to the listener via `Noise_IK`). |
| `--trust-authority <64-HEX>` | Manifest self-quorum | Pinned trusted authority public key (repeatable). |
| `--min-threshold <USIZE>` | `manifest.threshold_m` | Minimum valid signatures required from `--trust-authority`. |
| `--profile <elastic-bulk\|constant-rate>` | `elastic-bulk` | Outbound session traffic shaping profile. |
| `--interval-ms <U32>` | `250` | Frame emission cadence in ms when `--profile constant-rate` is active. The CLI raises any value below `25` to `25`. |
| `--recovery <PROFILE>` | `standard` | Recovery preset: `standard` (`none`), `interactive`, or `constant-rate-cover-fec` (`cover-fec`). |
| `--message <UTF8_STRING>` | Read from `stdin` | Sends a UTF-8 string and half-closes write side (`conflicts_with = --file`). |
| `--file <PATH>` | Read from `stdin` | Streams an arbitrary binary file in `16 KiB` chunks and half-closes write side (`conflicts_with = --message`). |
| *(neither `--message` nor `--file`)* | `stdin` until EOF | Streams standard input (`stdin`) over `BlindStream` until EOF (`Ctrl-D` or pipe close). |
| `--wait-reply` | `false` | After half-closing outbound stream, reads the remote peer's response until EOF and prints its BLAKE3 hash. |
| `--verify-echo` | `false` | Implies `--wait-reply` and exits non-zero unless the peer's reply matches the sent bytes bit-for-bit (BLAKE3 + byte length). |
| `--enable-wake` | `false` | If target peer is offline across all `k = 3` HRW relays, deposits encrypted `WakeCapsule`s and awaits reverse connect. |
| `--gateways <USIZE>` | `2` | Number of concurrent ephemeral Nym gateway clients in `GatewayPool`. |
| `--surbs-per-frame <U16>` | `1` | Physical Nym Sphinx SURBs minted per logical frame. |
| `--gateway <BASE58>` | Auto-selected | Optional preferred Nym gateway base58 identity. |

---

### 4.6 `expose` — Expose a Local TCP Service Anonymously

Accepts incoming mutually anonymous `BlindStream` sessions, runs the server side of `MuxSession`, and connects each opened logical `MuxStream` to `--target` (`127.0.0.1:<port>`):

```bash
nym-blind [--nym-mode <MODE>] expose --target <HOST:PORT> --topology <MANIFEST.json> [OPTIONS]
nym-blind [--nym-mode <MODE>] expose --target <HOST:PORT> --unsigned-topology <UNSIGNED.json> [OPTIONS]
```

| Option | Default | Description |
|---|---|---|
| `--target <HOST:PORT>` | *Required* | Local TCP service address to expose (e.g. `127.0.0.1:22` or `127.0.0.1:8080`). |
| `--topology <PATH>` | *Required unless `--unsigned-topology`* | Path to M-of-N signed `SignedTopologyManifest` JSON. Conflicts with `--unsigned-topology`. |
| `--unsigned-topology <PATH>` | *Required unless `--topology`* | Path to unsigned epoch topology JSON. Does not verify M-of-N signatures. |
| `--grace-topology <PATH>` | None | Signed topology accepted as the grace epoch during cutover. |
| `--grace-unsigned-topology <PATH>` | None | Unsigned topology accepted as the grace epoch. Conflicts with `--grace-topology`. |
| `--grace-until <UNIX_SECS>` | None | Unix timestamp after which the grace topology is ignored. |
| `--key <PATH>` | Ephemeral RAM key | Path to service's JSON keyfile (strongly recommended so clients have a stable `PeerId`). |
| `--trust-authority <64-HEX>` | Manifest self-quorum | Pinned trusted authority public key (repeatable). |
| `--min-threshold <USIZE>` | `manifest.threshold_m` | Minimum valid signatures required from `--trust-authority`. |
| `--profile <elastic-bulk\|constant-rate>` | `elastic-bulk` | Traffic shaping profile advertised for tunnel sessions. |
| `--interval-ms <U32>` | `250` | Frame pacing interval in ms when `--profile constant-rate`. The CLI raises any value below `25` to `25`. |
| `--recovery <PROFILE>` | `standard` | Recovery preset (`standard`/`none`, `interactive`, `constant-rate-cover-fec`/`cover-fec`). |
| `--max-sessions <USIZE>` | `16` | Anti-DoS cap on simultaneous client `BlindStream` sessions. |
| `--max-streams <USIZE>` | `64` | Anti-DoS cap on concurrent multiplexed TCP streams per client `BlindStream`. |
| `--gateways <USIZE>` | `2` | Number of concurrent ephemeral Nym gateway clients in `GatewayPool`. |
| `--surbs-per-frame <U16>` | `1` | Physical Nym Sphinx SURBs minted per logical frame. |
| `--gateway <BASE58>` | Auto-selected | Optional preferred Nym gateway base58 identity. |

---

### 4.7 `forward` — Forward a Local TCP Port Over a Multiplexed Tunnel

Dials the remote service's `PeerId` **once** over live Nym, binds a local TCP port (`--bind`), multiplexes every local TCP client connection over that single warm `BlindStream`, and automatically reconnects in the background (with `2s -> 30s` exponential backoff) if the underlying session ever closes:

```bash
nym-blind [--nym-mode <MODE>] forward --peer <64-HEX-PEER-ID> --bind <IP:PORT> --topology <MANIFEST.json> [OPTIONS]
nym-blind [--nym-mode <MODE>] forward --peer <64-HEX-PEER-ID> --bind <IP:PORT> --unsigned-topology <UNSIGNED.json> [OPTIONS]
```

| Option | Default | Description |
|---|---|---|
| `--peer <64-HEX>` | *Required* | Remote exposed service's 64-character hex `PeerId`. |
| `--bind <IP:PORT>` | *Required* | Local TCP listen socket to bind (e.g. `127.0.0.1:9090` or `127.0.0.1:2222`). |
| `--topology <PATH>` | *Required unless `--unsigned-topology`* | Path to M-of-N signed `SignedTopologyManifest` JSON. Conflicts with `--unsigned-topology`. |
| `--unsigned-topology <PATH>` | *Required unless `--topology`* | Path to unsigned epoch topology JSON. Does not verify M-of-N signatures. |
| `--grace-topology <PATH>` | None | Signed topology accepted as the grace epoch during cutover. |
| `--grace-unsigned-topology <PATH>` | None | Unsigned topology accepted as the grace epoch. Conflicts with `--grace-topology`. |
| `--grace-until <UNIX_SECS>` | None | Unix timestamp after which the grace topology is ignored. |
| `--key <PATH>` | Ephemeral RAM key | Path to client's JSON keyfile. |
| `--trust-authority <64-HEX>` | Manifest self-quorum | Pinned trusted authority public key (repeatable). |
| `--min-threshold <USIZE>` | `manifest.threshold_m` | Minimum valid signatures required from `--trust-authority`. |
| `--profile <elastic-bulk\|constant-rate>` | `elastic-bulk` | Traffic shaping profile for the tunnel session. |
| `--interval-ms <U32>` | `250` | Frame pacing interval in ms when `--profile constant-rate`. The CLI raises any value below `25` to `25`. |
| `--recovery <PROFILE>` | `standard` | Recovery preset (`standard`/`none`, `interactive`, `constant-rate-cover-fec`/`cover-fec`). |
| `--enable-wake` | `false` | Automatically deposits `WakeCapsule`s across `k = 3` HRW nodes if the exposed service is offline. |
| `--max-streams <USIZE>` | `64` | Maximum concurrent multiplexed TCP connections over the shared `BlindStream`. |
| `--gateways <USIZE>` | `2` | Number of concurrent ephemeral Nym gateway clients in `GatewayPool`. |
| `--surbs-per-frame <U16>` | `1` | Physical Nym Sphinx SURBs minted per logical frame. |
| `--gateway <BASE58>` | Auto-selected | Optional preferred Nym gateway base58 identity. |

---

### 4.8 `live-smoke` — Self-Contained Live Nym Mainnet Smoke Test

Spawns 4 embedded Blind Relays on the live Nym mixnet, creates & verifies a 2-of-3 manifest, connects Anna and John over strictly disjoint `Tx ∩ Rx = ∅` paths, and performs a bit-exact BLAKE3 roundtrip transfer — requiring zero pre-existing config files:

```bash
./target/release/nym-blind --nym-mode nym-development live-smoke --bytes 32768 --gateways 2
```

| Option | Default | Description |
|---|---|---|
| `--bytes <USIZE>` | `32768` (`32 KiB`) | Random binary payload size echoed end-to-end and verified with BLAKE3. |
| `--gateways <USIZE>` | `2` | Ephemeral Nym gateway pool size per peer. |
| `--surbs-per-frame <U16>` | `1` | Physical Nym Sphinx SURBs minted per logical frame. |

---

## 5. Operator Cheat Sheet: Choosing `--nym-mode`, `--profile`, and `--recovery`

| Scenario | Recommended CLI Flags | Why |
|---|---|---|
| **Interactive SSH / HTTP / Database / API Tunnel (Production)** | `--nym-mode nym-default --profile elastic-bulk --recovery interactive` | Full stock Nym anonymity. Interactive recovery hedges a frame only while `in_flight <= 2` or on `FIN`, and arms a tail-loss probe. |
| **Pure Bulk Backup / Large File Sync (Production)** | `--nym-mode nym-default --profile elastic-bulk --recovery standard` *(or `interactive`)* | Zero idle dummy traffic. Throughput depends on the live mixnet. |
| **Maximum Traffic-Analysis Resistance (Cover-Padded Tunnel)** | `--nym-mode nym-default --profile constant-rate --interval-ms 250 --recovery cover-fec` | Fixed-cadence `1,544 B` encrypted frames hide active/idle bursts. `cover-fec` replaces a scheduled idle dummy slot with an `XOR-6` parity frame. |
| **Co-Located Multi-Process Local Laptop Testing / CI** | `--nym-mode nym-development` *(or `NYM_MIXNET_MODE=nym-development`)* | Each stock `nym-default` client emits `~1 Mbps` (`50 pkt/s`) continuous upload cover traffic; running 6–8 processes on one `< 5 Mbps` residential uplink causes local modem bufferbloat unless `nym-development` (or `--gateways 1` on distributed relays) is used. |

---

## 6. Real-World Recipes

### Recipe 1: Mutually Anonymous OpenSSH (`ssh`, `scp`, `git`)

**On the remote server (no open firewall ports, behind NAT/CGNAT):**

```bash
./target/release/nym-blind expose \
  --target 127.0.0.1:22 \
  --key keys/ssh_server.key.json \
  --topology live_topology.json \
  --trust-authority <AUTH1_64_HEX> \
  --trust-authority <AUTH2_64_HEX> \
  --min-threshold 2 \
  --profile elastic-bulk \
  --recovery interactive
```

**On your laptop:**

```bash
./target/release/nym-blind forward \
  --peer <SSH_SERVER_64_HEX_PEER_ID> \
  --bind 127.0.0.1:2222 \
  --key keys/laptop.key.json \
  --topology live_topology.json \
  --trust-authority <AUTH1_64_HEX> \
  --trust-authority <AUTH2_64_HEX> \
  --min-threshold 2 \
  --profile elastic-bulk \
  --recovery interactive \
  --enable-wake
```

Optional `~/.ssh/config` entry so multiple `ssh`, `scp`, and `git` sessions share the warm Nym tunnel seamlessly:

```sshconfig
Host blind-box
    HostName 127.0.0.1
    Port 2222
    User ubuntu
    ServerAliveInterval 30
    ServerAliveCountMax 6
```

```bash
ssh blind-box
scp archive.tar.zst blind-box:/tmp/
git clone ssh://blind-box/srv/git/private-repo.git
```

---

### Recipe 2: Hidden HTTP / REST API Service (`expose` + `forward` + `curl`)

**Server side (Anna):**

```bash
python3 -m http.server 8080 --bind 127.0.0.1 &

./target/release/nym-blind expose \
  --target 127.0.0.1:8080 \
  --key keys/web.key.json \
  --topology live_topology.json \
  --recovery interactive
```

**Client side (John):**

```bash
./target/release/nym-blind forward \
  --peer <WEB_64_HEX_PEER_ID> \
  --bind 127.0.0.1:9090 \
  --topology live_topology.json \
  --recovery interactive
```

Once `FORWARDING 127.0.0.1:9090 -> ...` appears, concurrent requests reuse the already-established `BlindStream` with zero per-request Nym handshake:

```bash
curl -i http://127.0.0.1:9090/
curl --fail -o payload.bin http://127.0.0.1:9090/payload.bin
```

---

### Recipe 3: High-Anonymity Constant-Rate Tunnel with Cover FEC

```bash
# Hidden service:
./target/release/nym-blind expose \
  --target 127.0.0.1:22 \
  --key keys/highsec_host.key.json \
  --topology live_topology.json \
  --profile constant-rate \
  --interval-ms 250 \
  --recovery cover-fec

# Workstation:
./target/release/nym-blind forward \
  --peer <HIGHSEC_HOST_64_HEX_PEER_ID> \
  --bind 127.0.0.1:2222 \
  --key keys/highsec_client.key.json \
  --topology live_topology.json \
  --profile constant-rate \
  --interval-ms 250 \
  --recovery cover-fec
```

---

### Recipe 4: Direct Encrypted File Transfer & Full-Duplex `stdio` Pipe

**One-shot BLAKE3-verified file drop (receiver exits cleanly after 1 transfer):**

```bash
# Receiver:
./target/release/nym-blind listen \
  --key keys/receiver.key.json \
  --topology live_topology.json \
  --mode recv-file \
  --output received_backup.tar.zst \
  --max-connections 1

# Sender:
./target/release/nym-blind dial \
  --topology live_topology.json \
  --peer <RECEIVER_64_HEX_PEER_ID> \
  --file backup.tar.zst
```

**Streaming Unix pipes (`tar | zstd | nym-blind dial`):**

```bash
tar -cf - ./secrets | zstd -3 | ./target/release/nym-blind dial \
  --topology live_topology.json \
  --peer <RECEIVER_64_HEX_PEER_ID>
```

**Interactive terminal-to-terminal chat (`stdio`):**

```bash
# Peer A:
./target/release/nym-blind listen --key keys/anna.key.json --topology live_topology.json --mode stdio --recovery interactive

# Peer B:
./target/release/nym-blind dial --topology live_topology.json --peer <ANNA_64_HEX_PEER_ID> --recovery interactive
```

---

### Recipe 5: Offline-to-Online Asynchronous `WakeCapsule` Handoff

You can dial a peer **before** they come online:

1. **John dials while Anna is offline** (with `--enable-wake`):
   ```bash
   ./target/release/nym-blind dial \
     --key keys/john.key.json \
     --topology live_topology.json \
     --peer <ANNA_64_HEX_PEER_ID> \
     --enable-wake \
     --message "Queued wake handshake -> live split-path session!" \
     --verify-echo
   ```
   John probes Anna's `k = 3` HRW relays, detects `PeerOffline`, opens temporary reverse channels, deposits bounded `<= 4 KiB` `Noise_IK` `WakeCapsule`s across all 3 HRW relays, and waits up to `180s`.
2. **Anna starts `listen` up to 3 minutes later:**
   ```bash
   ./target/release/nym-blind listen \
     --key keys/anna.key.json \
     --topology live_topology.json \
     --mode echo
   ```
   Anna polls her `k = 3` HRW wake slots on startup, deduplicates the 3 capsules into **one** reverse `BlindStream` (`Tx ∩ Rx = ∅`), receives John's message, and echoes it back cleanly.

---

### Recipe 6: Distributed Multi-Party 2-of-3 Manifest Signing Ceremony

Three independent operators sign `live_topology.json` on separate air-gapped machines without ever sharing secret keys:

```bash
# Authority 1 creates the manifest and adds signature 1/2:
./target/release/sign_topology \
  --epoch-id 10 \
  --epoch-seed 9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0 \
  --threshold-m 2 \
  --relay <RID1>=<NYM_ADDR1> \
  --relay <RID2>=<NYM_ADDR2> \
  --relay <RID3>=<NYM_ADDR3> \
  --relay <RID4>=<NYM_ADDR4> \
  --authority-pubkey <AUTH1_64_HEX> \
  --authority-pubkey <AUTH2_64_HEX> \
  --authority-pubkey <AUTH3_64_HEX> \
  --signer-key auth1.key.json \
  --out partial_topology.json

# Authority 3 verifies fields and appends signature 2/2 (quorum 2/3 reached & self-verified!):
./target/release/sign_topology \
  --in-manifest partial_topology.json \
  --signer-key auth3.key.json \
  --out live_topology.json
```

---

### Recipe 7: Hardened `systemd` Unit for a Production Blind Relay

```ini
[Unit]
Description=nym-blind-transport RAM-Only Blind Relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=blindrelay
Group=blindrelay
ExecStart=/usr/local/bin/blind_relay --nym-mode nym-default \
  --relay-id 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --epoch-id 10 \
  --epoch-seed 9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0 \
  --pow-base-bits 10 \
  --max-channels 4096
KillSignal=SIGTERM
TimeoutStopSec=15
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
MemorySwapMax=0

[Install]
WantedBy=multi-user.target
```

*(Note `MemorySwapMax=0`: disables swap for the relay service so ephemeral channel tokens and `ReplySurb` tags stay strictly in volatile RAM.)*

---

## 7. Automated Live Mainnet Test & Benchmark Suites

All scripts include strict `trap` cleanup (`SIGINT` $\rightarrow$ `SIGTERM` $\rightarrow$ `SIGKILL`) so zero stray processes remain on exit:

```bash
# 1. Multi-process live smoke test (4 relays + 2-of-3 manifest + echo + 32 KiB BLAKE3 check)
NYM_MIXNET_MODE=nym-development ./scripts/live_smoke_test.sh
NYM_MIXNET_MODE=nym-default     ./scripts/live_smoke_test.sh

# 2. Full 4-scenario live mainnet torture suite:
#    - Scenario A: 64 KiB roundtrip & Karn SRTT/RTO telemetry check
#    - Scenario B: Live `kill -9` of an active Tx relay mid-stream -> disjoint Hop-Scotch failover
#    - Scenario C: Live offline-to-online WakeCapsule k=3 deposit & 3->1 dedup handoff
#    - Scenario D: Real Python HTTP server + `curl` over `nym-blind expose` & `nym-blind forward`
NYM_MIXNET_MODE=nym-development ./scripts/live_torture_test.sh

# 3. Interleaved live `nym-default` RecoveryProfile A/B confirmation benchmark (Test A & Test B)
RELAY_COUNT=4 ./scripts/run_bench_ab.sh
```

---

## 8. Troubleshooting & Operational Notes

- **Slow transfers when running 6–8 `nym-default` processes on a single home connection:**
  Each stock `nym-default` Nym client continuously transmits `50 Sphinx packets/s` (`~1 Mbps` upload cover stream). Running 4 relays + listener + dialer (`--gateways 2`) on a single residential connection (`<= 5 Mbps` upload) exceeds physical upload capacity and fills kernel TCP `Send-Q` buffers. When co-locating everything on one machine for local testing, set `NYM_MIXNET_MODE=nym-development` (or pass `--gateways 1` when relays run remotely).
- **`remote peer is offline across all epoch rendezvous nodes`:**
  The listener is either not running yet or using a different `live_topology.json` (`epoch_id` / `epoch_seed` mismatch). Pass `--enable-wake` on `dial` or `forward` if you want the client to deposit `WakeCapsule`s and wait automatically for the listener to boot.
- **`topology manifest error` on startup:**
  Ensure `--trust-authority` lists the exact 64-hex `peer_id`s of your directory authorities and that `signatures.len() >= min_threshold`.
- **`pass --topology <SIGNED.json> or --unsigned-topology <FILE>`:**
  Client commands need exactly one primary topology. Do not pass both flags. A signed manifest is rejected by `--unsigned-topology` because unknown fields such as `signatures` are not allowed.
- **Grace epoch rejected:**
  The grace `epoch_id` must differ from the primary epoch. After `--grace-until`, the previous epoch is ignored.
- **Inspecting live ARQ / Hop-Scotch / Nym logs without leaking secrets:**
  Pass `-v` (or `RUST_LOG=transport=debug,relay=info`) — secret seeds and client Nym addresses are redacted by type-level blindness and custom `Debug` implementations.
