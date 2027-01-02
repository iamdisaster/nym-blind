# nym-blind

Encrypted connections between two peers over the [Nym](https://nym.com) mixnet, in which neither peer learns the other's IP or Nym address.

You reach someone by their `PeerId`, which is a public key. Between the two of you stand **blind relays**: programs that pass fixed-size encrypted frames on without knowing who sends or receives them.

```text
Peer A ──▶ Nym ──▶ blind relay ──▶ Nym ──▶ Peer B
```

What you can do with it:

- send messages and files,
- make a local TCP service reachable without opening a port, similar to an onion service,
- build it into a Rust program as an ordinary Tokio stream,
- run relays for others.

## Contents

- [Status](#status)
- [Requirements](#requirements)
- [Build](#build)
- [Quick start](#quick-start)
- [Documentation](#documentation)
- [Privacy: what it covers and what it does not](#privacy-what-it-covers-and-what-it-does-not)
- [Development](#development)
- [License](#license)

## Status

Version 0.1.0-dev, not ready for production. Before you rely on it, you should know:

- There is no public set of relays. You run your own, or agree on one with others.
- A connection survives the restart of some of its relays. If all of them go down at once, it ends with an error after about 3 minutes and has to be opened again; `forward` does that by itself. See [When the peer cannot be reached](crates/transport/transport.md#when-the-peer-cannot-be-reached).
- Finding relays without a file is experimental. It works, but no Nym node runs a blind relay yet, so on the live network it finds none. See [Automatic topology](auto-topology.md).
- Everything crosses a mixnet, so expect to wait: a small request through a tunnel took about 2 seconds in our tests, and much longer on a line with too little upload. See [Requirements](#requirements).

## Requirements

- Rust 1.81 or later
- Internet access to the Nym network, with enough upload. In the normal mode, a peer sends about 1.1 Mbit/s **all the time**, and a relay at least as much. See [Nym modes](nym-development_vs_nym_default.md#what-it-means-for-the-connection)
- `jq` for the quick start
- At least 5 relays. 4 are enough to start, but then no new connection can be opened while one of them is down

## Build

```bash
git clone https://github.com/iamdisaster/nym-blind.git
cd nym-blind
cargo build --release -p relay -p nym-blind-cli
```

The first build takes several minutes. The programs are then in `target/release/`.

## Quick start

Everything on one machine, over the real Nym network. This setup is for trying things out: all relays are yours, and the relay list is not signed.

**1. Start four relays.** The script waits until they are ready and writes `unsigned_topology.json`:

```bash
NYM_MODE=nym-development ./scripts/setup_unsigned_topology.sh
```

`nym-development` lowers the traffic of the relays, because several Nym clients can overload one line.

**2. Create a key for Anna and let her listen:**

```bash
./target/release/nym-blind keygen --label anna --out anna.json
./target/release/nym-blind listen --key anna.json --unsigned-topology unsigned_topology.json
```

**3. In a second terminal, send her a message:**

```bash
./target/release/nym-blind dial \
  --peer "$(./target/release/nym-blind pubkey --key anna.json)" \
  --unsigned-topology unsigned_topology.json \
  --message "hello" --verify-echo
```

Anna sends back what she receives. `Echo BLAKE3 VERIFIED` means that it arrived unchanged.

**4. Stop the relays** with the `kill` command that the script printed.

### Keeping the same relays

The relays of the quick start keep their keys only in memory. After a restart they are different relays, and everybody needs a new topology file. To hand out the file **only once**, give the script a folder for the keys:

```bash
STORAGE_DIR=~/my-relays NYM_MODE=nym-development ./scripts/setup_unsigned_topology.sh
```

1. The first start creates the keys and writes `~/my-relays/topology.json`. Give this file to everybody who takes part.
2. To start the relays again, for example after a reboot, run the **same command**. They come back with the same names and addresses, and the script says that the file is still valid. Nobody has to do anything.

Good to know:

- **Keep the folder secret**, and outside of the repository. Whoever has the keys can pretend to be your relays. Only `topology.json` is meant for others.
- Make a backup. If a relay loses its keys, it becomes a new one. The script then warns you that everybody needs the new file.
- The relays must be running while people talk to each other.
- All four relays are still yours, and the file is not signed. For real use, see [Signed topology](crates/nym-blind-cli/cli.md#signed-topology).

What next:

- [Tunnel a TCP service](crates/nym-blind-cli/cli.md#tunneling-tcp)
- [Create a signed topology](crates/nym-blind-cli/cli.md#signed-topology) for real use
- [Use it from Rust](crates/nym-blind-sdk/sdk.md#first-connection)

## Documentation

Start here:

| Document | Content |
| --- | --- |
| [Architecture](nym-blind.md) | How the parts work together |
| [CLI guide](crates/nym-blind-cli/cli.md) | All commands |
| [Relay guide](crates/relay/relay.md) | Running a relay |
| [Automatic topology](auto-topology.md) | Finding relays without a file, and what operators of Nym nodes do for it |
| [SDK guide](crates/nym-blind-sdk/sdk.md) | Using it from Rust |
| [Nym modes](nym-development_vs_nym_default.md) | `nym-default` and `nym-development` |

Internals, one document per crate:

| Crate | Content |
| --- | --- |
| [core-crypto](crates/core-crypto/core-crypto.md) | Keys, blinding, Noise, padding, proof of work |
| [wire](crates/wire/wire.md) | Message formats and sizes |
| [mixnet-adapter](crates/mixnet-adapter/mixnet-adapter.md) | Connection to Nym |
| [relay](crates/relay/relay.md) | The blind relay |
| [transport](crates/transport/transport.md) | Dialing, listening, streams, reliability |
| [nym-blind-sdk](crates/nym-blind-sdk/sdk.md) | Public Rust API |
| [nym-blind-cli](crates/nym-blind-cli/cli.md) | Command-line programs |

## Privacy: what it covers and what it does not

Covered:

- The peers do not see each other's IP or Nym address. Neither do the relays.
- Content is encrypted from peer to peer. Each connection confirms the `PeerId` of the other side.
- Relays see frames of equal size, random tokens, and ids that change in every epoch.
- With at least 4 relays, no single relay sees both directions of a connection.

Not covered:

- **Your Nym entry gateway sees your IP address**, as with any use of Nym.
- **A `PeerId` is a permanent name.** Whoever knows yours can recognise you under it, and a relay that knows it can tell when you are listening.
- **Relays run by the same operator can work together** and compare timing. Use relays from different operators.
- **An unsigned topology is not protected.** Whoever can change the file can choose your relays. Use signed topologies with pinned authorities.
- The other peer learns your `PeerId`. Use a new one for each contact if that matters.

No independent security audit is documented in this repository.

## Development

```bash
cargo test --workspace                     # offline
cargo test --workspace -- --ignored        # needs the real Nym network
cargo clippy --workspace --all-targets
```

`unsafe` code is forbidden in the whole workspace. Clippy rejects `unwrap` and `expect` outside of tests.

## License

[Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your choice.
