# nym-blind

`nym-blind-transport` is a peer-to-peer overlay on the live Nym mixnet. Two parties connect by Ed25519 `PeerId` and a relay topology. The production trust path is an M-of-N signed manifest. An explicit unsigned JSON snapshot can load the same epoch without directory signatures. Neither side publishes its own Nym address, and neither side needs the other side's IP address.

The public library is `nym-blind-sdk`. The command-line tools are `nym-blind`, `blind_relay`, `keygen`, `sign_topology`, `merge_topology`, and `verify_topology`.

## What it is

A session does not go directly from one peer to the other. One overlay hop goes:

```text
Peer A  →  Nym mixnet  →  blind relay  →  Nym mixnet / SURB  →  Peer B
```

Peers learn relay addresses from an epoch topology. The production path is an off-chain M-of-N signed manifest. An unsigned snapshot lists the same relays, `epoch_id`, and `epoch_seed`, but it is not authenticated by directory signatures. A usable topology lists at least 4 relays. Both peers must load the same topology. During a cutover, a previous grace topology can stay accepted until an optional expiry time.

Each peer is identified by a 64-hex `PeerId`. Discovery uses epoch-blinded peer ids and local HRW rendezvous on the relays. There is no directory server and no DHT.

Blind relays keep channel state in RAM. They forward fixed-size 1544-byte cells and reply with single-use SURBs. Honest relay code sees a rendezvous token and ciphertext. It does not see either peer's `PeerId` or Nym address. When the topology has at least 4 relays, transmit and receive paths are kept disjoint, so one relay sees only one direction of a session.

Session traffic is authenticated and encrypted end to end with `Noise_IK`. Sends use anonymous SURB replies. The sender Nym address is not exposed on that path.

## Where it can be used

Use the CLI when you want a stream or a tunnel without writing an application:

- `nym-blind listen` and `nym-blind dial` move messages, files, or stdio between two `PeerId`s.
- `nym-blind expose` publishes a local TCP service, such as SSH, HTTP, git, or a database, behind a `PeerId`.
- `nym-blind forward` binds a local TCP port and carries those connections to that remote `PeerId`.

Use `nym-blind-sdk` when the transport should live inside another program: a messenger, a custom RPC service, or an embedded relay. The SDK exposes `BlindNode`, `BlindStream`, multiplexed streams, and `BlindRelayNode`.

Use `blind_relay` when you operate the overlay itself. Relays are started separately from clients. After the relays are up, authorities sign a topology that lists each relay id and Nym address. Clients import that file with `--topology` and connect. The same relay list can also be loaded from an unsigned JSON file with `--unsigned-topology`. That path skips signature checks.

`nym-default` is the mode for real use. `nym-development` is for a local multi-process test on one machine.

## Why use it

Use nym-blind when the useful property is mutual reachability without a public address:

- A client can reach a peer or a local TCP service by `PeerId`.
- The other peer does not learn the caller's IP or Nym address from the overlay.
- An existing TCP program can be tunneled without changing that program.
- There is no account server that maps users to network locations.
- Relay operators can run RAM-only forwarders that do not store session history.

The mixnet hides the client IP from the other peer and from the relays. The Nym entry gateway still sees the client IP. A stable `PeerId` remains an identifier if it is reused and shared. Pin the topology authorities before trusting a manifest. An empty authority list accepts the authority set written inside the manifest itself. An unsigned topology is not authenticated: whoever can replace the file can change the relay set.

This overlay carries a live session. A wake capsule can wait for a peer that comes back shortly. It does not store application messages for later delivery the way a mailbox server does. Mixnet delay is measured in seconds, so the transport fits anonymous streams and tunnels better than low-latency bulk transfer.

## Further reading

- CLI and operator recipes: `crates/nym-blind-cli/cli.md`
- Relay operation: `crates/relay/relay.md`
- SDK embedding: `crates/nym-blind-sdk/sdk.md`
