# transport

The engine of nym-blind. It finds a peer without a directory lookup, connects to it through blind relays, and gives you an encrypted, reliable byte stream that survives loss and dead relays.

Most applications should use the [SDK](../nym-blind-sdk/sdk.md), which wraps this crate. Use `transport` directly if you need your own mixnet backend or full control of the settings.

## Contents

- [Module map](#module-map)
- [Example](#example)
- [Topology](#topology)
- [Signed manifest](#signed-manifest)
- [Unsigned topology](#unsigned-topology)
- [Opening receive paths](#opening-receive-paths)
- [Listening](#listening)
- [Dialing](#dialing)
- [Wake capsules](#wake-capsules)
- [Using a stream](#using-a-stream)
- [Reliability](#reliability)
- [Traffic profiles](#traffic-profiles)
- [Recovery profiles](#recovery-profiles)
- [SURB supply](#surb-supply)
- [Relay rotation and failover](#relay-rotation-and-failover)
- [Grace epoch](#grace-epoch)
- [Known limits](#known-limits)
- [Configuration reference](#configuration-reference)
- [Statistics](#statistics)
- [Errors](#errors)
- [Tests](#tests)

## Module map

| Module | Provides |
| --- | --- |
| `endpoint` | `BlindEndpoint`, `BlindListener`: listen, dial, wake |
| `session` | `BlindStream`, `BlindStreamHandle`, `SessionStats`, `ActiveRelaySnapshot` |
| `topology` | `EpochTopology`, `RelayDescriptor` |
| `manifest` | `SignedTopologyManifest` |
| `unsigned` | `UnsignedTopologySnapshot` and its JSON helpers |
| `config` | `TransportConfig`, `RecoveryProfile` |
| `arq` | Send window, reorder buffer, RTT estimator |
| `error` | `TransportError` |

## Example

Two peers and four relays in one process, on the loopback mixnet. It needs no network. The [`relay`](../relay/relay.md) crate supplies the relays.

```rust
use std::sync::Arc;

use core_crypto::{EpochSeed, IdentityKeypair, RelayId};
use mixnet_adapter::{LoopbackMixnet, MixnetBackend};
use rand::rngs::OsRng;
use relay::{BlindRelay, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::{BlindEndpoint, EpochTopology, RelayDescriptor, TransportConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mixnet = LoopbackMixnet::new();
    let seed = EpochSeed::from_bytes([7u8; 32]);

    let mut relays = Vec::new();
    let mut handles = Vec::new();
    for i in 1..=4u8 {
        let relay_id = RelayId::from_bytes([i; 32]);
        let endpoint = mixnet.spawn_relay_endpoint(relay_id).await?;
        let handle = BlindRelay::spawn(RelayConfig::new(relay_id, 1, seed), endpoint);
        relays.push(RelayDescriptor { relay_id, address: handle.relay_address() });
        handles.push(handle);
    }
    let topology = EpochTopology::new(1, seed, relays)?;

    let backend: Arc<dyn MixnetBackend> = Arc::new(mixnet);
    let config = TransportConfig::default();
    let bob_key = IdentityKeypair::generate(&mut OsRng);
    let bob_id = bob_key.peer_id();
    let bob = BlindEndpoint::new(bob_key, topology.clone(), backend.clone(), config.clone()).await?;
    let alice_key = IdentityKeypair::generate(&mut OsRng);
    let alice = BlindEndpoint::new(alice_key, topology, backend, config).await?;

    let mut listener = bob.listen().await?;
    let server = tokio::spawn(async move {
        let mut stream = listener.accept().await.expect("accept");
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.expect("read");
        received
    });

    let mut stream = alice.dial(bob_id).await?;
    stream.write_all(b"hello").await?;
    stream.shutdown().await?;
    assert_eq!(server.await?, b"hello");
    Ok(())
}
```

## Topology

`EpochTopology` is the list of relays for one epoch, together with the epoch id, the epoch seed and the proof-of-work settings. Both peers and all relays must use the same one. Nothing is fetched at run time.

- **Rendezvous relays:** `rendezvous_nodes(peer_id, k)` returns the peer's blinded id and its `k` relays (3 by default). Caller and callee compute the same answer independently.
- **Disjoint relays:** the relays a peer receives through and the relays it sends through must never overlap, otherwise one relay would see both directions. `select_disjoint_relays` and `verify_disjoint` enforce it.

The number of relays matters:

| Relays | Effect |
| --- | --- |
| 1–3 | Works, but the separation of the two directions is **not** guaranteed |
| 4 | Full separation with 2 paths per direction. No spare relay |
| 5 | One spare relay: enough to replace a failed relay, **not** for scheduled rotation |
| 6 | Minimum for scheduled rotation; short pauses are possible |
| 7 or more | Recommended with scheduled rotation |

`EpochTopology::new` sorts relays by id, removes duplicates and uses 60-second proof-of-work buckets with 8 bits. `with_pow_params` changes these.

## Signed manifest

`SignedTopologyManifest` is a topology in JSON that M of N authorities have signed.

```json
{
  "version": 1,
  "epoch_id": 1,
  "epoch_seed": "<64 hex>",
  "initial_time_secs": 0,
  "pow_bucket_secs": 60,
  "default_pow_bits": 8,
  "threshold_m": 2,
  "authority_pubkeys": ["<64 hex>", "<64 hex>", "<64 hex>"],
  "relays": [{ "relay_id": "<64 hex>", "address": "<nym address>" }],
  "signatures": [{ "authority_pubkey": "<64 hex>", "signature": "<128 hex>" }]
}
```

| Method | What it does |
| --- | --- |
| `new_unsigned` | Draft without signatures |
| `sign_with` | Adds one signature, after checking those already present |
| `create_and_sign` | Both steps with several keys |
| `merge_signatures`, `merge_all` | Combine signatures on copies with the same body |
| `canonical_fingerprint_hex` | Fingerprint for people to compare |
| `verify_existing_signatures` | Checks what is present, without asking for a quorum |
| `verify_and_into_topology` | Checks the quorum against the authorities **named in the file** |
| `verify_with_trust_root` | Checks the quorum against authorities **you** supply |
| `to_json_pretty`, `from_json` | JSON |

> **Use `verify_with_trust_root` for any file you did not create.** `verify_and_into_topology` only proves that the file agrees with itself. An attacker can write a file with their own relays, name themselves as the authority and sign it.

`verify_with_trust_root(trusted, min_threshold)` also rejects a manifest that names an authority outside your list, or whose own threshold is below `min_threshold`.

## Unsigned topology

`UnsignedTopologySnapshot` is the same information without authorities or signatures. Use it for tests, or when the file reaches you through a channel you already trust.

```json
{
  "epoch_id": 1,
  "epoch_seed": "<64 hex>",
  "relays": [{ "relay_id": "<64 hex>", "address": "<nym address>" }],
  "pow_bucket_secs": 60,
  "initial_time_secs": 0,
  "default_pow_bits": 8
}
```

The last three fields are optional. Unknown fields are errors, so a signed manifest is never accepted here by mistake. Read with `load_unsigned_topology_json`, write with `unsigned_topology_to_json`.

## Opening receive paths

Before a peer can receive anything, it opens channels on relays of its choice (2 by default):

1. Create a random token and a random close secret.
2. Solve the proof of work of that relay.
3. Send `OpenChannel` with the initial SURBs (24, plus 1 for the acknowledgement).
4. Wait for the acknowledgement. If it does not arrive, try again, through another gateway client if there is one. If the relay asks for more work, do more work.

All paths open in parallel. If a chosen relay does not answer, another unused relay takes its place when there is one.

## Listening

`BlindEndpoint::listen` registers the peer on its rendezvous relays under its blinded id and returns a `BlindListener`. It succeeds if at least one relay accepts.

`accept` returns the next connected stream. For every introduction the listener:

1. Opens the Noise IK message and checks that the caller owns the `PeerId` it claims. Ignores a call that says it was made more than 10 minutes ago, or in the future. For a wake capsule the limit is 40 minutes.
2. Ignores repeats of the same session id. If the caller repeats the message because the answer was lost, it gets the same answer again. The last 1024 calls are remembered.
3. Opens its own receive paths on relays that the caller does not use to receive.
4. Answers over all of the caller's paths.
5. Waits for the first encrypted frame of the caller. Only then does `accept` return the stream.

Step 5 is there because a relay can record an introduction and deliver it again later, for example after the listener restarted. Only the real caller can go on from there. Without a frame, the session ends after `peer_silence_timeout` and the application never sees it.

The caller's identity is available as `stream.remote_peer_id()`. The listener accepts every caller; deciding whom to serve is up to the application. The ALPN tag and the traffic profile come from the caller. The profile is used as requested, and the ALPN tag is not checked.

The registration has a limited lifetime. The listener renews it when 40 % of `channel_ttl_secs` has passed (every 4 minutes by default), also when nobody calls. This ends when the `BlindListener` is dropped.

Use one listener per endpoint at a time. A new call to `listen` takes over incoming introductions, and the previous listener receives no more.

## Dialing

`dial(peer_id)` uses the default traffic profile. `dial_with_profile(peer_id, profile, alpn)` sets it explicitly.

1. Open receive paths, if possible on relays where the caller is not registered itself.
2. Compute the peer's rendezvous relays.
3. Send the introduction to one of them, then to the next, until the peer answers. Relays where the caller is not registered itself come first.
4. Check that the answer comes from the expected `PeerId` and that the two directions do not overlap.

The result is a `BlindStream`, `PeerOffline` if the peer is not there, or `Timeout` after `dial_timeout` (120 s).

The order in step 3 protects the caller. A call needs an answer, so it carries the same Nym sender tag as the caller's own registration. A relay that gets both can tell [who calls whom](../relay/relay.md#what-a-relay-knows). Therefore:

- **Separate relays** never saw a registration of the caller since it started. If all of them say that the peer is not there, the result is `PeerOffline`, and no other relay is asked.
- **Shared relays** are asked only when the separate ones bring no connection, or when there are none. Two peers can have the same three rendezvous relays: with 5 relays this happens to 1 pair in 10, with 10 relays to fewer than 1 in 100.

A relay that is separate today can become one of the caller's own in a later epoch. If the caller has not restarted in between, that relay can then tell who made the earlier call.

On a slow line, a relay often answers when the next one has already been asked. Such late answers count as well.

On the real network, dialing takes several seconds or more, because each step crosses the mixnet.

## Wake capsules

With `enable_wake_capsule_fallback` (on by default), dialing an offline peer leaves a sealed message for it:

1. The caller deposits a `WakeCapsule` on all [separate](#dialing) rendezvous relays, or on the shared ones if that fails, and keeps its receive paths open.
2. When the peer starts listening, it polls its rendezvous relays: first after about 2 seconds, then every `wake_poll_interval` (30 s). If an answer was full, it asks that relay again at once, up to 8 times in a row.
3. It opens the capsule and connects **back** to the caller.
4. The caller's `dial` returns the stream as if the peer had been online.

`dial` waits up to `wake_wait_timeout` (180 s). If nothing happens by then, it returns an error. The capsule remains on the relays until its TTL ends, but nobody is waiting for the answer any more.

Any listening peer polls for capsules, whether or not it has the fallback enabled for its own calls.

## Using a stream

`BlindStream` implements Tokio's `AsyncRead` and `AsyncWrite`.

- `write` copies into a buffer of 128 KiB and waits when it is full.
- `flush` waits until the peer has **acknowledged** everything written. It is a round trip over the mixnet, so do not call it after every small write.
- `shutdown` sends the end-of-stream mark and waits for its acknowledgement. The other direction stays open.
- Dropping the stream sends what is left for a limited time (4 to 20 seconds), then closes the channels.

`send_datagram` and `recv_datagram` carry messages of up to 1448 bytes that are encrypted like everything else but may be lost or arrive out of order. If the application does not read them fast enough, new ones are dropped.

`handle()` returns a `BlindStreamHandle` that can be cloned and kept after the stream has been given to other code. It can read `stats()` and `active_relay_snapshot()`, change the traffic profile and start a rotation.

## Reliability

Nym delivers packets late and out of order, and sometimes not at all. The stream therefore works differently from TCP:

- Every frame has a sequence number. The receiver reports what has arrived with a base number and a 128-bit map.
- Reordering is normal here, so it never causes a retransmission. Only a timeout does.
- The timeout is the smoothed round-trip time, plus four times its variation, plus 1.5 seconds. It starts at 18 s and stays between 4 and 45 s. Each retry waits 1.5 times longer.
- Retransmitted frames give no round-trip samples.
- A retransmission prefers a different relay from the one that failed.
- The window starts at 8 frames, grows with each acknowledgement up to `max_in_flight`, and halves after a timeout. Its ceiling is 128 frames.

## Traffic profiles

| Profile | Behavior | Use |
| --- | --- | --- |
| `ElasticBulk` (default) | Sends whenever there is something to send | Files, tunnels, requests |
| `ConstantRate { interval_ms }` | Exactly one frame per interval. If there is nothing to send, a dummy | Hiding when you are active |

Dummies look like any other frame to the relays. They also consume SURBs, so they pause when few are left. During such a pause the rate is no longer constant.

The caller chooses the profile. Each side can change its own sending profile later with `set_traffic_profile`.

## Recovery profiles

| Profile | What it adds | Use |
| --- | --- | --- |
| `Standard` (default) | Nothing beyond the above | General use |
| `Interactive` | Sends a second copy over another relay when at most 2 frames are in flight or the stream ends; probes early for a lost last frame | Chat, SSH, short requests |
| `ConstantRateCoverFec` | Turns idle dummies into parity over up to 6 frames, so a single loss is repaired without a retransmission; same early probe | `ConstantRate` only |

Text names: `standard` (also `none`, `default`), `interactive`, `constant-rate-cover-fec` (also `cover-fec`).

`Interactive` uses more SURBs and more traffic in exchange for fewer long waits. The parity frames of `ConstantRateCoverFec` take slots that would have been dummies, so they add no traffic.

## SURB supply

A peer receives only as long as its relays hold SURBs for it. The session estimates the stock on each path and sends more when:

- the estimate drops to `surb_low_watermark` (20),
- 12 frames have arrived since the last check,
- the peer reports that it is running low,
- or `surb_refresh_interval` (180 s) has passed.

The relay's answer states how many SURBs it really holds, which corrects the estimate.

Each refill also renews the lifetime of the channel on the relay. `surb_refresh_interval` must therefore stay well below `channel_ttl_secs`, otherwise an idle session loses its channels.

## Relay rotation and failover

Each peer manages its own receive paths. Replacing one takes four steps, and the old path keeps working until the new one is ready:

```text
open a channel on a new relay
PathOffer  ──▶                     "send here as well"
           ◀── PathReady           "done"
PathDrain  ──▶                     "stop using the old one"
           ◀── PathClosed          "done"
close the old channel
```

| Trigger | When |
| --- | --- |
| `hop_scotch_interval` | At a fixed interval (off by default) |
| `hop_scotch_frame_threshold` | After a number of frames (off by default) |
| `trigger_rotation()` | On request |
| Failover | The relay seems dead: 2 unanswered SURB deliveries, or the peer reports 2 rounds of timeouts on that path |
| Lost channel | The relay answers a SURB delivery with "0 left": it no longer knows the channel, usually because it was restarted |

Scheduled rotation replaces one path at a time. The new relay must not be in use in either direction, so a spare relay is required. If both peers pick the same spare, the one with the larger `PeerId` gives way.

A lost channel needs no spare: it can be opened again on the same relay. This works only if the relay comes back under the same address (`--identity persistent`); with a new address it counts as dead. A failed attempt is repeated every `control_retry_interval`.

A peer notices a lost channel when it waits for data, or at the latest when it next refreshes its SURBs, within 3 minutes.

### When the peer cannot be reached

The offer for a new path travels to the peer over the other direction. If both directions are down at once, for example because all relays were restarted, the session cannot be repaired. It then **ends with an error** instead of waiting forever:

- The wait starts when the peer owes an answer: the answer to its call is not confirmed, data is not acknowledged, a path offer or a [keepalive](#keepalive) is not answered, or no receive path works.
- Any frame from the peer starts it again, even a bare acknowledgement. A slow peer, or one that does not read, is not cut off.
- After `peer_silence_timeout` (180 s) without any frame, reads, writes and `flush` return `BrokenPipe`. Data that had already arrived can still be read.
- An idle session has no such wait and stays open.

### Keepalive

An idle session would not notice that the other program crashed. So a peer that has heard nothing for `keepalive_interval` (5 minutes, give or take 20 %) asks for a sign of life. If nothing arrives within `peer_silence_timeout`, the session ends with an error, which makes about 8 minutes in total.

- The question is a `PathOffer` for a path that is already in use. Peers always answer it with `PathReady`, including versions without keepalive.
- While waiting, it is repeated every `max_rto` (45 s), in case a packet was lost.
- Any frame from the peer postpones it, so a busy session never sends one. With `ConstantRate`, dummy frames have the same effect.
- Usually one question serves both sides, because the peer that receives it has also heard something.

In practice a live peer is seldom asked. An idle session is not silent: both sides keep reporting their SURB supply to each other, a few frames per minute, and these count as signs of life. The question is for a peer whose reports have stopped.

`None` turns the question off. The SURB reports continue, but they expect no answer, so a crashed peer is noticed only when there is data to send.

## Grace epoch

When the relays change, peers do not all switch at the same moment. `BlindEndpoint::new_with_grace` takes the old topology (or the next one) in addition to the current one:

- A listener registers in both epochs.
- A caller tries: current epoch, grace epoch, wake capsule in the current epoch, wake capsule in the grace epoch.
- After `grace_expires_at_unix_secs`, the grace epoch is no longer used.

The two epoch ids must differ.

### Changing topology while connected

`BlindEndpoint::set_topologies` moves an endpoint to other topologies while it is in use, usually to those of the next epoch:

```rust,ignore
endpoint.set_topologies(Topologies::new(next, Some(current), Some(grace_ends))?);
```

- Open sessions go on. Their channels stay where they are, and each new one is opened on a relay of the new topology. During the grace epoch, relays that are in both come first, because the other side may not have changed yet.
- A listener registers at once at its relays in the new epoch. Nobody has to call `listen` again.
- The next `dial` uses the new topology.

Change before the relays stop accepting the old epoch. After that, a session that stayed behind cannot open new channels.

## Known limits

- A connection uses 4 different relays. With exactly 4 in the topology, no new connection can be opened while one of them is down. Open ones go on. With 5 or more, a spare relay takes its place.
- A restarted relay has also forgotten the listeners registered on it. They register again within 4 minutes. Until then, callers can get `PeerOffline` if this happened to all the relays that they [ask](#dialing). A wake capsule still reaches the peer.
- A session belongs to one pair of peers and does not survive a restart of either process.
- There is no rekeying during a session.

## Configuration reference

`TransportConfig::default()`:

| Field | Default | Meaning |
| --- | --- | --- |
| `rendezvous_k` | 3 | Rendezvous relays per peer |
| `paths_per_direction` | 2 | Receive paths per peer |
| `gateway_pool` | 1, round robin | See [mixnet-adapter](../mixnet-adapter/mixnet-adapter.md#gateway-pool) |
| `default_profile` | `ElasticBulk` 64 / 20 | Profile used by `dial` |
| `initial_surbs_per_path` | 24 | SURBs when opening a path |
| `target_surbs_per_path` | 48 | Stock to aim for |
| `surb_low_watermark` | 20 | Refill at or below this |
| `surb_replenish_batch` | 20 | SURBs per refill |
| `surb_refresh_interval` | 180 s | Refill at least this often; also renews the channel |
| `dummy_credit_reserve` | 4 | Dummies pause at this many SURBs |
| `intro_surbs_per_node` | 8 | SURBs per rendezvous slot |
| `channel_ttl_secs` | 600 | Requested lifetime of channels and slots |
| `max_in_flight` | 64 | Unacknowledged frames, at most 128 |
| `max_recv_window` | 128 | Frames held for reordering |
| `write_buffer_bytes` | 128 KiB | Write buffer |
| `read_buffer_bytes` | 256 KiB | Read buffer |
| `datagram_queue_capacity` | 64 | Datagrams waiting to be read |
| `accept_queue_capacity` | 32 | Connections waiting for `accept` |
| `initial_rto` | 18 s | First timeout |
| `min_rto` | 4 s | Smallest timeout |
| `max_rto` | 45 s | Largest timeout |
| `jitter_floor` | 1.5 s | Constant part of the timeout |
| `ack_every_n_frames` | 4 | Acknowledge at least every N frames |
| `ack_delay` | 150 ms | Longest delay of an acknowledgement |
| `control_retry_interval` | 10 s | Repeat unanswered relay requests |
| `control_max_attempts` | 8 | Attempts per relay request |
| `dial_timeout` | 120 s | Limit for a live dial |
| `max_pow_iterations` | 5,000,000 | Limit for the proof-of-work search |
| `session_tick_interval` | 50 ms | Internal timer |
| `hop_scotch_interval` | `None` | Scheduled rotation |
| `hop_scotch_frame_threshold` | `None` | Rotation by frame count |
| `path_drain_duration` | 6 s | How long a replaced path stays open |
| `dead_rx_replenish_threshold` | 2 | Unanswered refills before a relay counts as dead |
| `dead_tx_rto_threshold` | 2 | Timeout rounds before a relay counts as dead |
| `dead_relay_cooldown` | 120 s | How long a dead relay is avoided |
| `peer_silence_timeout` | 180 s | How long a peer that owes an answer may stay silent. Keep it well above `max_rto` |
| `keepalive_interval` | 300 s | Silence after which an idle session asks the peer for a sign of life. `None` turns it off |
| `enable_wake_capsule_fallback` | `true` | Leave a capsule for offline peers |
| `wake_capsule_ttl_secs` | 600 | Requested lifetime of a capsule |
| `wake_wait_timeout` | 180 s | How long `dial` waits for the peer to wake |
| `wake_poll_interval` | 30 s | How often a listener polls |
| `recovery_profile` | `Standard` | See [Recovery profiles](#recovery-profiles) |

The timeouts are tuned for the real mixnet. On the loopback mixnet, shorten them if a test should react quickly to failures; `tests/dual_epoch_cutover.rs` shows a working set.

## Statistics

`stream.stats()` returns a `SessionStats` snapshot:

| Group | Fields |
| --- | --- |
| Traffic | `frames_sent`, `frames_received`, `bytes_sent`, `bytes_received`, `datagrams_sent`, `datagrams_received` |
| Reliability | `frames_retransmitted`, `control_acks_sent`, `srtt_ms`, `rto_ms` |
| Cover traffic | `dummy_frames_sent`, `dummy_frames_received` |
| SURBs | `surb_replenishments_sent`, `surb_replenish_acks_received` |
| Relays | `hop_scotch_rotations_completed`, `failovers_completed`, `old_channels_closed`, `per_tx_relay_sent`, `per_rx_relay_received` |
| Recovery | `hedged_dups_sent`, `hedged_dups_dropped`, `tlp_probes_sent`, `fec_parity_sent`, `fec_parity_from_cover_slots`, `fec_frames_recovered` |

`ActiveRelaySnapshot` lists the relays in use: `tx_active`, `rx_active`, and `tx_all`, `rx_all`, which include paths that are being opened or retired.

## Errors

| `TransportError` | Meaning |
| --- | --- |
| `PeerOffline` | The rendezvous relays that were asked have no live slot for the peer |
| `Timeout` | No answer in time; the text names the step |
| `RelayRejected` | A relay refused, with its reason |
| `InsufficientDisjointRelays` | Too few relays for separate directions |
| `PathsNotDisjoint` | The peer offered relays we already receive through |
| `UnknownRelay` | The peer named only relays that are not in the topology |
| `InvalidTopology`, `InvalidTopologyOwned` | Bad topology |
| `InvalidManifest` | Bad manifest or signatures |
| `DatagramTooLarge` | More than 1448 bytes |
| `Closed` | The session or listener has ended |
| `Protocol` | The peer broke a protocol rule |
| `Crypto`, `Wire`, `Mixnet` | Errors from the crates below |

An open `BlindStream` reports errors as `std::io::Error`. `BrokenPipe` means that the session is over: the peer could not be reached any more, or the endpoint was shut down. Dial again.

## Tests

```bash
cargo test -p transport                    # offline
cargo test -p transport -- --ignored       # needs the real Nym network
```

`tests/dual_epoch_cutover.rs` runs complete sessions on the loopback mixnet. `tests/lease_renewal.rs` checks there, with short lifetimes, that sessions and idle listeners outlive the lifetime of their channels. `tests/channel_loss.rs` restarts relays under a running session and checks that it recovers or reports an error. `tests/keepalive.rs` does the same for a peer that crashes while the session is idle. `tests/separate_relays.rs` checks which relays learn of a call. `tests/epoch_change.rs` moves relays and peers to the next epoch under a running session. `tests/transport_integration.rs` and `tests/phase4_integration.rs` run on the real network and are ignored by default.
