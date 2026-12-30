# How nym-blind works

This note is the short architecture map. Commands live in [`crates/nym-blind-cli/cli.md`](crates/nym-blind-cli/cli.md). Relay operation lives in [`crates/relay/relay.md`](crates/relay/relay.md). Embedding lives in [`crates/nym-blind-sdk/sdk.md`](crates/nym-blind-sdk/sdk.md).

## Session path

A session does not go directly from one peer to the other. One overlay hop goes:

```text
Peer A  →  Nym mixnet  →  blind relay  →  Nym mixnet / SURB  →  Peer B
```

Each peer is a 64-hex Ed25519 `PeerId`. Discovery uses epoch-blinded peer ids and local HRW rendezvous on the relays. There is no directory server and no DHT for peer lookup.

Blind relays keep channel state in RAM. They forward fixed-size 1544-byte cells and reply with single-use SURBs. Honest relay code sees a rendezvous token and ciphertext. Session traffic is authenticated and encrypted end to end with `Noise_IK`.

When the topology has at least 4 relays, transmit and receive paths stay disjoint, so one relay sees only one direction of a session. Extra relays are spares for rotation and failover. Production setups should list 6 or more relays.

## Topology

Every client and relay in an epoch must share:

- `epoch_id`
- `epoch_seed`
- the same relay list (`RelayId` + Nym address)

### Signed manifest

`sign-topology` writes an off-chain M-of-N `SignedTopologyManifest`. Clients and relays load it with `--topology`. Pin the authority public keys with `--trust-authority`. If no authority is pinned, verification accepts the authority set written inside the manifest itself.

### Unsigned snapshot

`--unsigned-topology` loads JSON with `epoch_id`, `epoch_seed`, and `relays`. Optional PoW fields default to `pow_bucket_secs = 60`, `initial_time_secs = 0`, and `default_pow_bits = 8`. Unknown fields are rejected, so a signed manifest cannot be loaded on this path. Pass exactly one of `--topology` or `--unsigned-topology`.

An unsigned file is not authenticated.

### Deterministic discovery

> **Experimental / upcoming.** Live discovery from Nym nodes does not produce a usable mainnet topology yet. It relies on active Nym node operators publishing `nym-blind:` announcements in their `description.toml`, which is not yet adopted on the network. Until then, use a signed manifest or a manually shared unsigned snapshot.

`nym-blind discover-topology` builds an unsigned snapshot from live data:

1. Read the latest Nyx height and derive `epoch_id = latest_height / epoch_blocks`.
2. Fetch the boundary block hash and derive `epoch_seed` with BLAKE3.
3. Fetch Nym node descriptions and skimmed role/performance rows.
4. Keep bonded, active-set, high-score nodes that publish exactly one valid `nym-blind:<relay_id>=<nym_address>` line.
5. Drop collisions among those already eligible nodes, then write the unsigned JSON.

During the grace window after an epoch boundary, discovery can also emit the previous epoch. Clients keep that previous topology with `--grace-unsigned-topology`.

A relay operator publishes with the `Announce` line printed at startup, or with `nym-blind announce-line`.

## Grace window

During a cutover, pass `--grace-topology` or `--grace-unsigned-topology`, plus `--grace-until <UNIX_SECS>` if the previous epoch should expire. The grace `epoch_id` must differ from the primary epoch. Listen opens intro slots on both epochs. Dial tries the primary epoch first.

## Limits

The mixnet hides the client IP from the other peer and from the relays. The Nym entry gateway still sees the client IP. A stable `PeerId` remains an identifier if it is reused and shared.

This overlay carries a live session. It does not store application messages for later delivery. Mixnet delay is measured in seconds.
