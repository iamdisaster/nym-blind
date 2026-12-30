# nym-development vs nym-default

Both modes use the live Nym mixnet. The mode changes local `nym-sdk` client settings. It does not switch to a mock network, and it does not turn mix hops off.

The default is `nym-default`. Use that mode for real traffic. `nym-development` is for a local test where several Nym clients share one machine.

## What stays the same

Both modes:

- connect to the live Nym mixnet with `nym-sdk` 4.0
- route Sphinx packets through mix hops
- send with anonymous SURB replies
- keep the overlay path: peer, Nym, blind relay, SURB, peer
- use the same epoch topology, `PeerId`, and `Noise_IK` session

A client in one mode can talk to a peer or relay in the other mode. The mode is a local client setting. It is not written into the topology.

## `nym-default`

`nym-default` keeps the stock `nym-sdk` 4.0 `DebugConfig`.

On that stock profile:

- the main packet stream uses Poisson pacing
- the average main-stream delay is 20 ms, about 50 packets per second
- when no real packet is waiting, that stream sends cover traffic so the rate stays filled
- loop cover traffic uses an average delay of 200 ms
- mixnodes and gateways need a performance score of at least 50
- acknowledgement wait addition is 1500 ms

Blind relays in `nym-default` change only the reply-SURB storage thresholds needed for RAM-only reply handling.

## `nym-development`

`nym-development` still uses the live mixnet. It changes these local settings:

| Setting | `nym-default` | `nym-development` |
|---|---|---|
| Main-stream Poisson pacing | on | off |
| Idle main-stream cover | sent to keep the Poisson rate | not sent by that stream |
| Real packet send | waits for the Poisson slot | sent as soon as it is ready |
| Loop cover average delay | 200 ms | 2 s |
| Minimum mixnode performance | 50 | 90 |
| Minimum gateway performance | 50 | 90 |
| Acknowledgement wait addition | 1500 ms | 2500 ms |
| `forget_me` | off | on |

The process logs a warning when this mode starts.

## Why the development mode exists

Each stock `nym-default` client keeps a continuous main-stream packet rate. Four relays plus a listener and a dialer can fill a single home uplink. `nym-development` removes that constant main-stream rate so a co-located computer or CI run can finish. The packets still cross the live mixnet.

## Anonymity difference

`nym-default` hides send bursts on the client by pacing packets and filling idle slots. `nym-development` sends real packets immediately and stops that idle fill on the main stream. An observer of the client gateway can see that difference in timing.

For anonymity measurements, keep the clients on `nym-default`. A local demo may put only the relays on `nym-development`. That mixed setup is a lab convenience.

## How to select the mode

The CLI default is `nym-default`. An explicit flag wins over the environment:

```bash
./target/release/nym-blind --nym-mode nym-default listen --topology live_topology.json --key keys/anna.key.json
./target/release/blind_relay --nym-mode nym-development
```

`NYM_MIXNET_MODE` accepts the same two values when the flag is omitted.

A relay config file can set `"mode": "nym-default"` or `"mode": "nym-development"`. The file wins over `NYM_MIXNET_MODE`. An explicit `--nym-mode` wins over the file.

In `nym-blind-sdk`, the builder default is `NymMixnetMode::NymDefault`.

Accepted names are `nym-default` and `nym-development`. Parsing ignores surrounding space and letter case.
