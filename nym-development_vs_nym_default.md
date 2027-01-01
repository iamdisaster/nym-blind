# nym-default and nym-development

Every program in this project connects to Nym in one of two modes. Both use the real Nym network. They differ only in the settings of the local Nym client.

**In short:** use `nym-default`. Use `nym-development` only for tests, above all when several peers and relays run on one machine.

## The difference

| Setting | `nym-default` | `nym-development` |
| --- | --- | --- |
| Sending of packets | At random intervals, 20 ms on average | As soon as they are ready |
| When there is nothing to send | Cover packets fill the gaps | Nothing |
| Additional cover traffic | Every 200 ms on average | Every 2 s on average |
| Lowest performance of the Nym nodes used | 50 | 90 |
| Extra wait for acknowledgements | 1.5 s | 2.5 s |
| `forget_me` | Off | On |
| Warning at start | No | Yes |

`nym-default` uses the settings of `nym-sdk` 4.0 unchanged. A test in [`mixnet-adapter`](crates/mixnet-adapter/mixnet-adapter.md#tests) compares them with those of the library.

In both modes, relays also set their own thresholds for stored reply blocks. This has no influence on when packets are sent.

## What it means for privacy

With `nym-default`, a client sends a steady stream of about 50 packets per second, whether you are doing something or not. That makes it hard for your gateway, or for someone watching your connection, to tell when you are active.

With `nym-development`, packets leave when there is something to send. Both can then see when you are active and roughly how much you send.

Unchanged in both modes:

- packets go through the same kind of route in the mixnet,
- the content is encrypted,
- relays and the other peer do not learn your address.

## What it means for the connection

The steady stream of `nym-default` costs bandwidth all the time, for every client. A relay is one client and a peer is two by default. Four relays and two peers on one machine are therefore eight clients, which can overload a home connection. Connections then become slow or fail.

Measured on 1 January 2027: a small HTTP request through an `expose`/`forward` tunnel on the real Nym network, with four relays and both peers on **one machine**. One run per row.

| Relays | Peers | Requests | Median | Range | Failed |
| --- | --- | --- | --- | --- | --- |
| `nym-development` | `nym-development` | 13 | 1.4 s | 0.7–3.4 s | 0 |
| `nym-development` | `nym-default` | 8 | 12 s | 7–50 s | 1, after 90 s |
| `nym-default` | `nym-default` | 8 | 39 s | 37–54 s | 0 |

In the last row, the Nym clients reported overload all the time, so part of the delay comes from running everything on one machine. In the second row they hardly did, and it was still much slower than the first. Expect `nym-default` to be clearly slower, and measure your own setup before you rely on it.

For tests on one machine there are two options:

- everything in `nym-development`, or
- only the relays in `nym-development` and the peers in `nym-default`.

The mode is a local matter. Peers and relays in different modes work together, and it does not appear in the topology.

## Choosing the mode

| Where | How |
| --- | --- |
| Command line | `--nym-mode nym-development` |
| Environment | `NYM_MIXNET_MODE=nym-development` |
| Relay config file | `"mode": "nym-development"` |
| Script `setup_unsigned_topology.sh` | `NYM_MODE=nym-development` |
| SDK | `.nym_mode(NymMixnetMode::NymDevelopment)` |

The command line wins over the relay config file, and the file wins over the environment. Without any of them, the mode is `nym-default`. In the SDK, only the builder counts; the environment is not read.

Write the names in lower case. Any other name is an error.
