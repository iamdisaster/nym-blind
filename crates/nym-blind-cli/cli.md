# nym-blind CLI

`nym-blind` is the command-line program of the project. It sends messages and files, tunnels TCP, runs relays, and creates keys and topologies.

## Contents

- [Building](#building)
- [Commands](#commands)
- [Keys](#keys)
- [Unsigned topology](#unsigned-topology)
- [Signed topology](#signed-topology)
- [Sending messages and files](#sending-messages-and-files)
- [Tunneling TCP](#tunneling-tcp)
- [Connection options](#connection-options)
- [Running a relay](#running-a-relay)
- [Testing the network](#testing-the-network)
- [Discovery](#discovery)
- [Logs, environment and exit codes](#logs-environment-and-exit-codes)
- [Troubleshooting](#troubleshooting)

## Building

```bash
cargo build --release -p relay -p nym-blind-cli
```

The programs are in `target/release/`:

| Program | Purpose |
| --- | --- |
| `nym-blind` | Everything below |
| `blind_relay` | Only the relay, from the [`relay`](../relay/relay.md) crate |
| `keygen`, `sign_topology`, `merge_topology`, `verify_topology` | The offline commands as separate programs, for machines that should hold nothing else |

The examples below assume that `target/release` is in your `PATH`:

```bash
export PATH="$PWD/target/release:$PATH"
```

## Commands

| Command | Needs the network | Purpose |
| --- | --- | --- |
| `listen` | Yes | Accept connections |
| `dial` | Yes | Send a message or file |
| `expose` | Yes | Make a local TCP service reachable |
| `forward` | Yes | Open a local port to an exposed service |
| `relay` (or `blind-relay`) | Yes | Run a relay |
| `live-smoke` | Yes | Test everything at once |
| `discover-topology` (or `discover`) | Yes | Find relays; experimental |
| `keygen`, `pubkey` | No | Keys |
| `sign-topology`, `merge-topology`, `verify-topology` | No | Signed topologies |
| `announce-line` | Only without `--from-epoch` | Announcement line for a Nym node |

`nym-blind <command> --help` lists every option.

## Keys

```bash
nym-blind keygen --label anna --out anna.json
nym-blind pubkey --key anna.json
```

`pubkey` prints the 64-character `PeerId`. That is what you give to others. Peers and topology authorities use the same kind of key.

- The file is created with mode `0600`. It is not encrypted; keep it secret.
- `--out` **overwrites** an existing file without asking.
- Without `--out`, the whole key, **including the secret**, is printed on the screen.

## Unsigned topology

For tests on one machine. The script starts four relays and writes `unsigned_topology.json`:

```bash
./scripts/setup_unsigned_topology.sh
```

It needs `jq` and the release build. On success, the relays keep running, and the script prints the `kill` command that stops them. Their logs are in `logs/`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `STORAGE_DIR` | None | Folder for the keys of the relays. With it, they are [the same after a restart](../../README.md#keeping-the-same-relays). Needs `flock` |
| `OUT` | `unsigned_topology.json`, or `topology.json` in `STORAGE_DIR` | Output file |
| `LOG_DIR` | `logs`, here or in `STORAGE_DIR` | Logs |
| `EPOCH_ID` | 1, or as in the kept file | Epoch |
| `EPOCH_SEED` | Random, or as in the kept file | Seed |
| `NYM_MODE` | `nym-default` | Nym mode of the relays |
| `READY_TIMEOUT` | 120 | Seconds to wait for the relays |

Use the file with `--unsigned-topology`. Its [format](../transport/transport.md#unsigned-topology) is simple enough to write by hand.

## Signed topology

For real use. Several authorities each sign the same list of relays, and peers accept it only with enough signatures. This example uses 2 of 3.

**1. Each authority creates a key** and passes on only its public part:

```bash
nym-blind keygen --label authority-1 --out authority-1.json
nym-blind pubkey --key authority-1.json
```

**2. All agree on an epoch seed, and the relays start with it.** See [Joining a topology](../relay/relay.md#joining-a-topology).

```bash
SEED=$(openssl rand -hex 32)
blind_relay --identity persistent --storage-dir relay-1 --epoch-id 1 --epoch-seed "$SEED"
```

Each relay prints a line `--relay <id>=<address>`.

**3. One person writes the draft:**

```bash
nym-blind sign-topology \
  --epoch-id 1 --epoch-seed "$SEED" --threshold-m 2 \
  --authority-pubkey <key 1> --authority-pubkey <key 2> --authority-pubkey <key 3> \
  --relay <id 1>=<address 1> \
  --relay <id 2>=<address 2> \
  --relay <id 3>=<address 3> \
  --relay <id 4>=<address 4> \
  --out draft.json
```

> Always pass `--epoch-seed`. Without it, the command makes up a random seed that the running relays do not know.

**4. Each authority checks the draft and signs it:**

```bash
nym-blind verify-topology --manifest draft.json --allow-partial
nym-blind sign-topology --in-manifest draft.json --signer-key authority-1.json --out signed-1.json
```

Compare the relay list and the `Fingerprint` with the other authorities before you sign. With `--in-manifest`, options that would change the content are ignored.

**5. Merge the signatures:**

```bash
nym-blind merge-topology --in signed-1.json --in signed-2.json --out topology.json
```

This fails if there are not enough signatures. `--allow-partial` permits an intermediate result.

**6. Anyone can check the result:**

```bash
nym-blind verify-topology --manifest topology.json \
  --trust-authority <key 1> --trust-authority <key 2> --trust-authority <key 3> \
  --min-threshold 2
```

```text
Topology Manifest Inspection (topology.json):
  Status         : VERIFIED (quorum met)
  Fingerprint    : 3a2b60f917c67564…
  Epoch          : 1
  ...
  Quorum         : 2/2 required (3 total authorities)
```

List **all** authorities named in the file with `--trust-authority`. One that you do not list makes the check fail.

> Without `--trust-authority`, only the file's own authorities are checked. `VERIFIED` then means that the file is consistent, **not** that it comes from someone you trust. The same applies to `listen`, `dial`, `expose`, `forward` and `relay`.

If one person holds all the keys, for example in a test, one command is enough: repeat `--signer-key`. If you leave out `--authority-pubkey`, the signing keys become the authorities.

## Sending messages and files

Anna listens:

```bash
nym-blind listen --key anna.json --unsigned-topology unsigned_topology.json
```

John sends, and checks that the same bytes come back:

```bash
nym-blind dial --peer <Anna's PeerId> --unsigned-topology unsigned_topology.json \
  --message "hello" --verify-echo
```

What `listen` does with a connection:

| `--mode` | Behavior |
| --- | --- |
| `echo` (default) | Reads everything, prints its hash, sends it back |
| `recv-file` | Writes to the file given with `--output` |
| `stdio` | Connects the terminal with the other side |

- `--output` is required for `recv-file`, but this is noticed only when a connection arrives. **Every connection overwrites the same file.** For one file, add `--max-connections 1`.
- `--max-connections n` ends the program after `n` connections. 0 means no limit.

What `dial` sends: `--message`, or `--file`, or otherwise its standard input.

- `--wait-reply` prints the answer.
- `--verify-echo` also compares it with what was sent and fails if it differs.

Sending a file:

```bash
nym-blind listen --key anna.json --unsigned-topology unsigned_topology.json \
  --mode recv-file --output received.bin --max-connections 1

nym-blind dial --peer <Anna's PeerId> --unsigned-topology unsigned_topology.json --file photo.jpg
```

Both sides print a BLAKE3 hash. Compare them.

Without `--key`, the program uses a new identity each time. That suits `dial`. With `listen` and `expose`, others need a `PeerId` that stays the same, so use `--key`.

## Tunneling TCP

Similar to an onion service: a local service becomes reachable through a `PeerId`, without an open port and without revealing the address.

On the machine with the service:

```bash
nym-blind expose --key service.json --unsigned-topology unsigned_topology.json \
  --target 127.0.0.1:8080
```

On the other machine:

```bash
nym-blind forward --peer <service PeerId> --unsigned-topology unsigned_topology.json \
  --bind 127.0.0.1:9090 --enable-wake
curl http://127.0.0.1:9090/
```

| Option | Command | Default | Meaning |
| --- | --- | --- | --- |
| `--max-sessions` | `expose` | 16 | Clients at once; more are turned away |
| `--max-streams` | Both | 64 | TCP connections per client |

- The local port of `forward` opens only after the tunnel is up. Wait for the line `FORWARDING`. If the first attempt fails, the program ends.
- All TCP connections share one tunnel.
- If a relay is restarted and keeps its address (`--identity persistent`), the tunnel repairs itself.
- If the tunnel is lost, for example because all relays went down at once, `forward` notices within a few minutes of the next request and connects again by itself. Requests made meanwhile fail.
- If a client crashes, `expose` frees its place after about 8 minutes. With `--keepalive 0` on `expose`, the place of a client that crashed while idle stays taken until `expose` is restarted.
- Ctrl-C ends `expose` and `forward` within about 20 seconds, even when the other side does not answer.
- **Anyone who knows the `PeerId` and has the topology can connect.** `expose` has no access list. The service itself must ask for a login if it needs one.
- Do not bind `forward` to `0.0.0.0` unless the whole network should have access.

## Connection options

For `listen`, `dial`, `expose` and `forward`:

| Option | Default | Meaning |
| --- | --- | --- |
| `--key <file>` | New identity | Key file |
| `--topology <file>` | | Signed topology |
| `--unsigned-topology <file>` | | Unsigned topology |
| `--auto-topology` | | Find the relays [without a file](#without-a-file), experimental. Give exactly one of the three |
| `--trust-authority <hex>` | | Authority you trust; repeatable |
| `--min-threshold <n>` | Threshold in the file | Smallest quorum. No effect without `--trust-authority` |
| `--grace-topology`, `--grace-unsigned-topology` | | Second epoch during a change |
| `--grace-until <unix time>` | No end | When the second epoch ends |
| `--profile elastic-bulk\|constant-rate` | `elastic-bulk` | Send when needed, or at a constant rate |
| `--interval-ms <n>` | 250 | Interval of `constant-rate`; at least 25 |
| `--recovery standard\|interactive\|constant-rate-cover-fec` | `standard` | See [Recovery profiles](../transport/transport.md#recovery-profiles) |
| `--keepalive <seconds>` | 300 | Silence after which an idle connection asks the peer for a sign of life. If no answer comes within 3 minutes, it ends. `0` turns this off |
| `--gateways <n>` | 1 | Nym clients in parallel. Each needs about 1.1 Mbit/s upload in `nym-default`. See [Nym modes](../../nym-development_vs_nym_default.md#what-it-means-for-the-connection) |
| `--gateway <id>` | Automatic | One Nym gateway for all of them |
| `--surbs-per-frame <n>` | 1 | Leave at 1 |
| `--nym-mode <mode>` | `nym-default` | See [Nym modes](../../nym-development_vs_nym_default.md) |

Only for `dial` and `forward`:

| Option | Default | Meaning |
| --- | --- | --- |
| `--enable-wake` | Off | Leave a message for an offline peer and wait up to 3 minutes for it |

The traffic profile of a connection is chosen by the caller, that is by `dial` or `forward`.

## Running a relay

```bash
nym-blind relay --help
```

It takes the same options as `blind_relay`. Everything about relays is in the [relay guide](../relay/relay.md).

## Testing the network

```bash
nym-blind live-smoke
```

Starts four relays and two peers in one process, signs a topology, connects the peers over the real Nym network, sends 32 KiB back and forth and compares the hash. Use it to find out whether your machine and the Nym network work, before you look for errors in your own setup.

Options: `--bytes` (32768), `--gateways` (1), `--surbs-per-frame` (1).

## Discovery

> **Experimental.** No operator of a Nym node announces a relay yet, so on the live network it finds none.

```bash
nym-blind discover-topology --out unsigned_topology.json
```

It finds the relays that operators of Nym nodes announce, and everybody who runs it in the same epoch gets the same file. The summary goes to standard error, with the reason for each announced relay that is not used. The topology goes to standard output or to `--out`. [How it works](../../auto-topology.md).

| Option | Default |
| --- | --- |
| `--nyx-rpc <url>` | `https://rpc.nymtech.net`. With several, all that answer must agree |
| `--node-status <url>` | `https://mainnet-node-status-api.nymtech.cc` |
| `--epoch-blocks <n>` | 100000 |
| `--grace-blocks <n>` | 14400 |
| `--min-stake <NYM>` | 100000 |
| `--min-performance <0..1>` | 0.9 |
| `--min-relays <n>` | 4. With fewer, the command fails |
| `--out <file>` | Standard output |
| `--out-grace <file>` | None. Fails outside the grace period |

The URL options can be repeated. People who want to meet must use the same epoch length, stake and score. The requests do **not** go through the mixnet, so the servers see your IP address.

### Without a file

`listen`, `dial`, `expose` and `forward` can look for the relays themselves:

```bash
nym-blind expose --key service.json --auto-topology --target 127.0.0.1:8080
nym-blind forward --peer <service PeerId> --auto-topology --bind 127.0.0.1:9090
```

When a new epoch begins, the program moves to its relays by itself and prints `Epoch … has begun`. Open connections go on, and the `PeerId` stays the same.

- A file from `discover-topology` is valid only until the end of its epoch, about six and a half days, and for about a day after it. A program that was started with a file does not get a new one by itself. For anything that runs longer, use `--auto-topology`.
- The first six options of the table above work here as well.
- With fewer than 4 relays, the program does not start. If this happens in a later epoch, or if the servers do not answer, it logs a warning, keeps the relays it has, and goes on looking.
- It does not go together with the options for signed and grace topologies.

### Announcing a relay

For operators, a relay started with [`--nym-node`](../relay/relay.md#on-a-nym-node) prints the line for the description of the Nym node. This command makes the same line for any address:

```bash
nym-blind announce-line --nym-address <address of the relay>
```

It counts from the **next** epoch, so that everybody has seen it by then. `--from-epoch <n>` names another one. To move a relay, add a second line, and remove the old one after the change.

## Logs, environment and exit codes

- Log messages are off except for warnings. `-v` shows more. `RUST_LOG` overrides both.
- `NYM_MIXNET_MODE` sets the Nym mode. `--nym-mode` wins over it.
- Exit code 0 means success. Errors print `error: …` and return 1. Wrong options return 2.

## Troubleshooting

| Symptom | Cause and remedy |
| --- | --- |
| `remote peer is offline at all rendezvous nodes` | The peer is not listening, or uses a different topology. With `--enable-wake`, `dial` waits for it |
| `transport operation timed out` | Relays do not answer. Check that they are running, that epoch id and seed match, and that relays and peers were built from the same code. Otherwise try again |
| `insufficient valid signatures` | The manifest lacks signatures |
| `manifest declares untrusted authority` | Add the missing `--trust-authority`, or do not use the file |
| ``unknown field `version` `` | A signed file was given to `--unsigned-topology`. Use `--topology` |
| A tunnel stops responding | It repairs itself or connects again within a few minutes. To avoid the wait, restart `forward` |
| Everything is slow, or the log says `Trying to increase delay multipler higher than allowed` | The line has too little upload. Leave `--gateways` at 1, and run relays elsewhere. See [Nym modes](../../nym-development_vs_nym_default.md#what-it-means-for-the-connection) |
| `Address already in use` | Another program, or another `forward`, uses the `--bind` port |
