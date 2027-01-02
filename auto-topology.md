# Automatic topology

How peers find the same blind relays by themselves, without a file that somebody has to hand out.

> **Experimental.** The code is finished and tested with relays of our own, but **no Nym node runs a blind relay yet**. On the live network, the automatic topology therefore finds no relays today, and you need a [topology file](nym-blind.md#topology-and-epochs). It starts to work once at least 4 nodes take part. If you run a Nym node, see [For operators of a Nym node](#for-operators-of-a-nym-node).

## Contents

- [What it is](#what-it-is)
- [Using it](#using-it)
- [How it works](#how-it-works)
- [For operators of a Nym node](#for-operators-of-a-nym-node)
- [What you have to trust](#what-you-have-to-trust)
- [Settings](#settings)

## What it is

A **topology** is the list of blind relays that peers use. Two peers can find each other only if both have the same one. Normally somebody runs the relays, writes the list into a file, and gives it to everybody.

The automatic topology needs no file and nobody who hands it out. Operators of Nym nodes run a blind relay next to their node and say so in the public description of the node. Each peer reads this public information, applies the same fixed rules, and arrives at the same list:

```text
Nyx blockchain        which nodes may take part, and the current epoch ──┐
                                                                         ├──▶ same rules ──▶ same list
Nym node descriptions the addresses of their blind relays ───────────────┘
```

Anna and John do not have to agree on anything. Anna only needs John's `PeerId`.

## Using it

On the command line, use `--auto-topology` in place of a file:

```bash
nym-blind listen --key anna.json --auto-topology
nym-blind dial --peer <Anna's PeerId> --auto-topology --message "hello"
```

It works with `listen`, `dial`, `expose` and `forward`. To see only the list, run `nym-blind discover-topology`. See the [CLI guide](crates/nym-blind-cli/cli.md#discovery).

In Rust, use `discover_unsigned_topology`, and `follow_topologies` for programs that keep running. See the [SDK guide](crates/nym-blind-sdk/sdk.md#discovery).

Both peers have to use it. Somebody with a topology file and somebody with the automatic one usually have different relays, and do not find each other.

## How it works

**1. The epoch.** Time is divided into epochs of 100,000 blocks of the Nyx blockchain, about six and a half days. The number of the newest block says which epoch it is. The hash of the first block of the epoch gives the **seed**, which nobody can know in advance.

**2. The announcements.** The description of a Nym node is public text that its operator writes. A node with a blind relay has this line in it:

```text
nym-blind:<first epoch>=<nym address of the relay>
```

The line counts from the epoch that it names, and from then on. That is always a future one, so that every peer has read the line before it counts.

**3. Who takes part.** An announcement alone is not enough. The blockchain must say that, **at the first block of the epoch**, the node

- was bonded,
- had at least 100,000 NYM of stake, its own and delegated,
- had a mean performance score of at least 90 % over the 24 hours before.

Only one node for each wallet takes part. All this lies in the past and cannot change any more, so every peer gets the same answer, no matter when it asks.

**4. The names.** The `RelayId` of a relay is the identity key of its Nym node, also from the blockchain. An operator cannot choose it, and nobody can take the place of a relay by copying its line.

**5. The next epoch.** A new epoch has a new seed, and maybe other relays. Programs move to it by themselves:

- Each one looks at a random time after the change, so that they do not all ask at once.
- Open connections go on.
- The previous epoch also counts for another 14,400 blocks, about a day. So it does no harm that some move earlier than others.
- With too few relays in the new epoch, or without an answer, a program keeps the relays that it has, logs a warning, and tries again.

**If two lists differ.** The descriptions are the only part that is not on the blockchain, so one peer may miss a relay that the other one sees. Small differences do no harm: each peer can be reached at three relays, and a connection also works over relays that are not in both lists.

## For operators of a Nym node

Your node can help with one more small program, `blind_relay`. It passes encrypted frames of fixed size from one peer to another. It cannot read them, and it stores nothing on disk about the peers. See [What a relay knows](crates/relay/relay.md#what-a-relay-knows).

What you need:

- a bonded Nym node that meets the [conditions above](#how-it-works). It can be a mixnode, an entry gateway or an exit gateway,
- about 1.1 Mbit/s of upload all the time, which is about 12 GB a day, plus the traffic that it passes on,
- no open port and no private key of your node. The relay connects to Nym like any other client.

**The relay does not have to run on the same server as your Nym node.** Any machine that is always on will do. The two never talk to each other: the relay needs only the public identity key of the node, and the node needs only one line in its description. Steps 1, 2 and 5 belong to the machine of the relay, steps 3 and 4 to the server of the node. If both run on one server, they share its upload.

**1. Build the relay**, and the `nym-blind` command to check it later:

```bash
git clone https://github.com/iamdisaster/nym-blind.git
cd nym-blind
cargo build --release -p relay -p nym-blind-cli
```

**2. Start it** with the identity key of your node, as the Nym explorer shows it:

```bash
./target/release/blind_relay \
  --nym-node <identity key of your Nym node> \
  --storage-dir ~/blind-relay
```

It prints a line like this:

```text
  Announce   : nym-blind:<next epoch>=<nym address>
```

**3. Copy the part after `Announce   :`** into `details` in the description of your node, `~/.nym/nym-nodes/<node id>/data/description.toml`. Other text may stand before and after it:

```toml
details = "Run by Anna. nym-blind:<next epoch>=<nym address>"
```

**4. Restart the Nym node.** It reads the description only when it starts.

**5. Keep the relay running.** As a system service, it also starts again after a reboot. Stop the relay from step 2 with Ctrl-C and create `/etc/systemd/system/blind-relay.service`:

```ini
[Unit]
Description=Blind relay
Wants=network-online.target
After=network-online.target

[Service]
User=<your user>
ExecStart=/home/<your user>/nym-blind/target/release/blind_relay \
  --nym-node <identity key of your Nym node> \
  --storage-dir /home/<your user>/blind-relay
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

The folder must be the one from step 2, because it holds the address. If you work as root, both paths begin with `/root` instead. Then start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now blind-relay
journalctl -u blind-relay
```

The last command shows what the relay prints. `READY` means that it works, and `Address` must be the one in your description.

You do all this only once. The relay follows the epochs by itself, and the line stays valid as long as the address is the same.

**Is it used?** Run `./target/release/nym-blind discover-topology` in the `nym-blind` folder. Your relay takes part if its address is in the list. Otherwise the summary gives the reason:

| The summary says | Meaning |
| --- | --- |
| `counts from epoch …` | All is well, it starts with that epoch |
| `had only … NYM of stake` | Less than 100,000 NYM when the epoch began |
| `had a score of only …` | Less than 90 % in the 24 hours before the epoch |
| `was not bonded when the epoch began` | It can take part from the next epoch on |
| `has the same owner as node …` | Only one node for each wallet |
| `announces two addresses for the same epoch` | Remove the wrong line |
| `has an invalid identity key` | The key of the node on the blockchain cannot be read |
| Nothing about your node | The line is missing or damaged, or the directory has not read the description again yet |

**Moving the relay.** Keep the folder of `--storage-dir`, and the address stays the same. If you get a new address, add a second line with the next epoch, and remove the old one after the change.

**Stopping.** Remove the line and restart the Nym node. Keep the relay running until the next epoch has begun, and one day longer.

More in the [relay guide](crates/relay/relay.md#on-a-nym-node).

## What you have to trust

- **Public servers.** The blockchain and the descriptions are read from public Nym and Nyx servers. A wrong answer leads to wrong relays. With several `--nyx-rpc` servers, those that answer must agree.
- **They see your IP address.** These requests do not go through the mixnet. They do not contain your `PeerId` or whom you talk to.
- **The operators.** The stake makes it expensive to run many relays, not impossible. Relays of the same person can compare notes. See [Who sees what](nym-blind.md#who-sees-what).
- **Nobody signs the list.** If your group has people it trusts to choose the relays, a [signed topology](crates/nym-blind-cli/cli.md#signed-topology) is the better choice.

## Settings

Peers and relays who want to meet must use the same values. The defaults are right for the live network; change them only for tests.

| Value | Default | Option |
| --- | --- | --- |
| Length of an epoch | 100,000 blocks | `--epoch-blocks` |
| Time in which the previous epoch also counts | 14,400 blocks | `--grace-blocks` |
| Smallest stake | 100,000 NYM | `--min-stake` |
| Smallest score | 90 % | `--min-performance` |

A relay knows only the first two. The servers can differ: `--nyx-rpc` for the blockchain and `--node-status` for the descriptions.
