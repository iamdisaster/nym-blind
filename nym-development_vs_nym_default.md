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

`nym-default` uses your **upload** all the time, even when you do nothing. We measured about 137 kB/s for each Nym client of a peer. The table is calculated from that; a relay also sends the traffic it passes on:

| You run | Nym clients | Constant upload | Per day |
| --- | --- | --- | --- |
| A relay, or a peer | 1 | 1.1 Mbit/s | 12 GB |
| A peer with `--gateways 2` | 2 | 2.2 Mbit/s | 24 GB |
| `expose` and `forward` on one line | 2 | 2.2 Mbit/s | 24 GB |

In `nym-development`, a client without much to do uses about 3 kB/s.

**If the line cannot carry this, everything becomes slow.** Your own packets then wait in the same queue as the cover packets. Typical signs are long waits and the log message `Trying to increase delay multipler higher than allowed`.

Measured on 1 January 2027 on the real Nym network, with a small HTTP request through an `expose`/`forward` tunnel. Both peers and all four relays shared **one home line** with a slow upload of a few Mbit/s:

| Relays | Peers | Gateways per peer | Upload needed | Requests | Median | Range |
| --- | --- | --- | --- | --- | --- | --- |
| `nym-development` | `nym-development` | 2 | 0.2 Mbit/s | 8 | 1.7 s | 0.7–2.3 s |
| `nym-development` | `nym-default` | 1 | 2.2 Mbit/s | 16 | 2.1 s | 1.2–2.9 s |
| `nym-development` | `nym-default` | 2 | 4.4 Mbit/s | 24, one failed | 13 s | 3–50 s |
| `nym-default` | `nym-default` | 1 | 6.6 Mbit/s | 8 | 28 s | 16–38 s |
| `nym-default` | `nym-default` | 2 | 8.8 Mbit/s | 16 | 42 s | 37–62 s |

The upload needed is calculated from the number of Nym clients on the line. The delay follows it, not the mode: while the line could carry the traffic, `nym-default` was about as fast as `nym-development`. When more was needed, the peers together never got more than about 2.2 Mbit/s through, and seconds of data were waiting in the queues.

The last two rows therefore do not show what `nym-default` costs in normal use, where relays and peers run on different lines and each needs only its own part. We have not measured that setup yet.

What to do on a slow line:

- Leave `--gateways` at 1, the default.
- Run relays somewhere else, for example on a small server.
- For tests on one machine, run the relays, or everything, in `nym-development`.

On a fast line, `--gateways 2` can be worth its traffic: each of two Nym clients then carries about half of your packets, so a single Nym gateway sees only that half, provided the clients got different gateways. Opening a channel can also be tried again through the second client if the first gets no answer. In either case, a gateway sees neither the content nor whom you talk to.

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
