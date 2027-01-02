# wire

The binary protocol of nym-blind: what peers and blind relays send each other, and what peers say to each other inside the encryption.

This crate defines message types, their encoding, their size limits and their validation. It sends nothing itself. It depends only on [`core-crypto`](../core-crypto/core-crypto.md).

## Contents

- [Two layers](#two-layers)
- [Sizes and limits](#sizes-and-limits)
- [Fixed wire frame](#fixed-wire-frame)
- [Session frames](#session-frames)
- [Relay messages](#relay-messages)
- [Proof-of-work and signature inputs](#proof-of-work-and-signature-inputs)
- [Intro descriptor](#intro-descriptor)
- [Wake capsule](#wake-capsule)
- [Encoding rules](#encoding-rules)
- [Errors](#errors)
- [Tests and size check](#tests-and-size-check)

## Two layers

```text
RelayMessage                      read by the relay
└── ForwardCell { token, frame }
    └── FixedWireFrame, 1544 B    opaque to the relay
        └── SessionFrame          read only by the other peer
            ├── DataFrame
            └── ControlFrame
```

- **Relay layer:** a peer opens channels, adds reply blocks (SURBs), delivers introductions and stores wake capsules. A relay sees random tokens and blinded ids, never a `PeerId`.
- **Session layer:** data, acknowledgements and path changes between the two peers. To the relay, every one of these looks like the same 1544 bytes.

## Sizes and limits

| Constant | Value | Meaning |
| --- | --- | --- |
| `WIRE_PROTOCOL_VERSION` | 1 | First byte of every frame |
| `FIXED_FRAME_SIZE` | 1544 B | Size of every frame |
| `FIXED_FRAME_HEADER_LEN` | 10 B | Version, type, nonce |
| `FIXED_FRAME_BODY_LEN` | 1534 B | Ciphertext or handshake |
| `ENCRYPTED_PLAINTEXT_BLOCK_LEN` | 1518 B | Body without the 16-byte tag |
| `MAX_SERIALIZED_SESSION_FRAME` | 1516 B | Block without the 2-byte length prefix |
| `MAX_HANDSHAKE_MSG_LEN` | 1532 B | Largest Noise handshake message |
| `MAX_DATA_PAYLOAD_SIZE` | 1448 B | Application bytes in one frame |
| `MAX_PATHS_PER_DIRECTION` | 8 | Paths one peer may advertise |
| `MAX_ALPN_LEN` | 64 B | ALPN tag in an introduction |
| `MAX_FEC_BLOCK_LEN` | 16 | Frames covered by one parity frame |
| `MAX_WAKE_CAPSULE_SIZE` | 4096 B | Encoded wake capsule |
| `MAX_WAKE_SEALED_PAYLOAD_SIZE` | 3968 B | Ciphertext inside a capsule |
| `MAX_WAKE_POLL_BATCH` | 8 | Capsules in one poll response |
| `MAX_WAKE_POLL_BYTES` | 7500 B | All capsules in one poll response. That is what the reply SURBs of a poll can carry |
| `MAX_RELAY_MESSAGE_SIZE` | 36 KiB | Any relay message |

**Why 1544.** A `ForwardCell` adds 35 bytes to the frame, which makes 1579. The mixnet adapter adds a 2-byte prefix, which makes 1581. That is the most that fits in one regular Nym packet together with the reply information, so one frame costs one packet.

**Why 1448.** With this payload, both a data frame with every field at its maximum and a parity frame over 16 members still fit in the 1516 bytes available.

## Fixed wire frame

```text
 0        1        2                 10                                1544
 ├────────┼────────┼─────────────────┼───────────────────────────────────┤
 │version │ type   │ nonce (u64 BE)  │ body, 1534 B                      │
 └────────┴────────┴─────────────────┴───────────────────────────────────┘
```

| Type | Byte | Body | Nonce |
| --- | --- | --- | --- |
| `EncryptedSession` | `0x01` | Noise ciphertext of a zero-padded `SessionFrame` | Noise transport nonce |
| `NoiseHandshake` | `0x02` | Handshake message with random padding | Must be 0 |

| Method | What it does |
| --- | --- |
| `from_bytes` | Checks length, version, type and the zero nonce of handshakes |
| `seal_session_frame` | Encode, pad, encrypt |
| `open_session_frame` | Decrypt, unpad, decode |
| `pack_handshake`, `unpack_handshake` | The same for handshake messages |

The header is not encrypted. A relay can tell a handshake from session traffic and can see the nonce, which counts up per session and direction. It cannot tell data from acknowledgements, cover traffic or path changes.

## Session frames

`SessionFrame` is either `Data(DataFrame)` or `Control(ControlFrame)`.

### DataFrame

| Field | Type | Meaning |
| --- | --- | --- |
| `stream_id` | u32 | 0 for the primary stream |
| `seq` | u64 | Sequence number of this frame |
| `ack_base` | u64 | Next sequence expected from the peer; everything below it has arrived |
| `sack_bitmap` | 128 bits | Frames received out of order, `ack_base + 1` to `ack_base + 128` |
| `surb_credit` | `SurbCreditHeader` | SURB report for one path |
| `flags` | u8 | See below |
| `payload` | bytes | At most 1448 |

Every data frame carries an acknowledgement, so traffic in both directions needs few separate `Ack` frames.

| Flag | Bit | Meaning |
| --- | --- | --- |
| `SYN` | `0x01` | First frame of the stream |
| `FIN` | `0x02` | No more data from this side |
| `DATAGRAM` | `0x04` | Unreliable and unordered; outside the byte stream |
| `ACK_NOW` | `0x08` | Ask for an immediate acknowledgement |
| `HEDGED` | `0x10` | A second copy sent over another relay |

Unknown bits are rejected.

`SurbCreditHeader { path_id, remaining_surbs, requested_replenish, credit_seq }` tells the peer how many SURBs remain on a path. `credit_seq` grows per path, so a late report does not overwrite a newer one.

### ControlFrame

| Variant | Purpose |
| --- | --- |
| `IntroAccept` | Second handshake message: session id, responder's `PeerId`, its return paths, the agreed traffic profile |
| `Ack` | Acknowledgement and SURB report without data |
| `SurbReplenished` | SURBs were added to a path |
| `PathOffer` → `PathReady` → `PathDrain` → `PathClosed` | Replacing a relay path without a gap |
| `ProfileUpdate` | Change the traffic profile of a stream |
| `DummyPadding` | Cover traffic, with an optional SURB report |
| `CloseSession` | End of session with a reason code |
| `FecParity` | Parity frame |

### FecParityFrame

An XOR of 2 to 16 consecutive reliable frames. If exactly one of them is lost, the receiver rebuilds it from the others. It holds the payload length of each member, the XOR of the payloads (each extended with zeros to the longest) and the XOR of their `SYN` and `FIN` flags. Datagrams cannot be members.

Use `FecParityFrame::from_frames` to build one. It validates everything that `validate` checks on arrival.

### TrafficProfile

| Variant | Default | Meaning |
| --- | --- | --- |
| `ConstantRate { interval_ms }` | 250 | One frame per interval, dummies when idle |
| `ElasticBulk { max_in_flight, surb_batch_size }` | 64 / 20 | Send as fast as the window allows |

All values must be at least 1.

## Relay messages

Requests go from a peer to a relay. Replies come back through a SURB that the peer attached. Answers arrive in any order, so each one repeats the token or the random `request_id` of its request. The id says nothing about the peer.

| Request | Reply | Purpose |
| --- | --- | --- |
| `OpenChannel { token, close_commit, ttl_secs, pow }` | `OpenChannelAck` | Open a channel named by a random token |
| `ReplenishSurbs { token, close_secret, surb_count }` | `ReplenishSurbsAck { token, remaining_surbs }` | Give the channel more SURBs. Only its owner knows the secret; the peer that sends into it knows just the token |
| `ForwardCell { token, frame }` | None | Push one frame to the owner of the channel |
| `CloseChannel { token, close_secret }` | None | Close early by revealing the secret behind `close_commit` |
| `OpenIntro { request_id, blinded_peer_id, epoch_id, ttl_secs, pow, signature }` | `OpenIntroAck` | Register as reachable under a blinded id |
| `DeliverIntro { request_id, blinded_target, epoch_id, frame }` | `DeliverIntroAck { request_id, delivered, reject_reason }` | Hand an introduction to a listener |
| `DepositWakeCapsule { request_id, capsule, pow }` | `DepositWakeAck` | Leave a capsule for an offline peer |
| `PollWakeCapsules { blinded_target, epoch_id, timestamp_secs, nonce, signature }` | `PollWakeResponse { request_id, capsules }` | Collect stored capsules. The nonce is the id of the request |

A relay hands a call to the listener as `IncomingIntro { epoch_id, frame }`, through a SURB of its registration.

`OpenChannelAck` and `OpenIntroAck` carry `accepted`, `granted_ttl_secs`, `current_difficulty_bits` and `reject_reason`. `DepositWakeAck` has the same fields except the TTL. The difficulty in the reply lets the sender retry with enough work.

`RelayRejectReason`:

| Reason | Meaning |
| --- | --- |
| `InsufficientPow` | Work missing, too weak, or already used |
| `CapacityExhausted` | The relay's table is full |
| `TokenAlreadyOpen` | The token is taken |
| `InvalidSignature` | The signature does not match the blinded id |
| `PeerOffline` | No live listener slot, or no SURB left in it |
| `EpochMismatch` | The relay does not serve this epoch |
| `CapsuleTooLarge` | Capsule above 4 KiB |
| `InvalidRequest` | Malformed or not allowed |

How a relay acts on each message is described in [`relay`](../relay/relay.md).

## Proof-of-work and signature inputs

These helpers build the exact bytes that are hashed or signed. Integers are little-endian.

| Helper | Binds |
| --- | --- |
| `close_channel_commit(secret)` | The close secret (BLAKE3 commitment) |
| `open_channel_pow_binding` | Token, close commitment, TTL |
| `open_intro_pow_binding` | Blinded id, epoch, TTL |
| `open_intro_signing_bytes` | Relay, blinded id, epoch, TTL |
| `deposit_wake_pow_binding` | The whole capsule |
| `poll_wake_signing_bytes` | Relay, blinded id, epoch, timestamp, nonce |

Work done for one request cannot be moved to another, because the request itself is part of the input. The signatures name the relay, so a relay that receives one cannot use it at another. Each helper has its own domain string.

## Intro descriptor

`IntroDescriptor` is what the caller tells the callee. It always travels encrypted.

| Field | Meaning |
| --- | --- |
| `version` | Wire version |
| `initiator_peer_id` | Who is calling |
| `session_id` | 16 random bytes; duplicates are recognised by it |
| `epoch_id` | Epoch of the call |
| `issued_at_secs` | Unix time of the call. `is_recent` checks it |
| `return_paths` | 1 to 8 `RelayPathSpec`: where the callee must send |
| `traffic_profile` | Requested profile |
| `alpn` | Application tag, at most 64 bytes |

`RelayPathSpec` is `{ path_id, relay_id, token, initial_surb_credit, generation }`. Path ids and relay ids must be unique within a list, so two paths never share a relay.

## Wake capsule

A `WakeCapsule` is an `IntroDescriptor` sealed for a peer that is offline.

| Field | Visible to the relay | Meaning |
| --- | --- | --- |
| `version` | Yes | Wire version |
| `epoch_id` | Yes | Epoch of the deposit |
| `blinded_target` | Yes | Slot of the recipient |
| `capsule_id` | Yes | 16 random bytes; the same on every relay that holds a copy |
| `ttl_secs` | Yes | Requested lifetime, at least 1 |
| `sealed_payload` | No | Noise IK ciphertext |

- `seal_intro` checks that the descriptor names the sender and the same epoch, and that the result fits in 4 KiB.
- `open_intro` decrypts, then checks that the sender's Noise key matches `initiator_peer_id` and that the epochs agree.
- `epoch_id` and `blinded_target` are bound to the ciphertext. `capsule_id` and `ttl_secs` are not, so a dishonest relay can change them. This does not expose the content.

## Encoding rules

- Structures are encoded with `postcard`, which uses variable-length integers.
- Decoders reject oversized input before they parse it, trailing bytes, and values that fail `validate()`.
- `RelayMessage`: `encode`, `decode`. `SessionFrame` and `WakeCapsule`: `encode_bounded`, `decode_bounded`. `IntroDescriptor`: `encode`, `decode`.
- Enum variants are identified by position. Reordering or inserting one breaks compatibility and needs a new `WIRE_PROTOCOL_VERSION`.

```rust
use core_crypto::RendezvousToken;
use rand::rngs::OsRng;
use wire::{FixedWireFrame, RelayMessage, FIXED_FRAME_SIZE};

fn main() -> Result<(), wire::WireError> {
    let frame = FixedWireFrame::pack_handshake(b"noise message 1", &mut OsRng)?;
    assert_eq!(frame.as_bytes().len(), FIXED_FRAME_SIZE);
    assert_eq!(frame.unpack_handshake()?, b"noise message 1");

    let message = RelayMessage::ForwardCell {
        token: RendezvousToken::random(&mut OsRng),
        frame,
    };
    let bytes = message.encode()?;
    assert_eq!(bytes.len(), FIXED_FRAME_SIZE + 35);
    assert_eq!(RelayMessage::decode(&bytes)?, message);
    Ok(())
}
```

## Errors

| `WireError` | When |
| --- | --- |
| `UnsupportedVersion` | The version is not 1 |
| `InvalidFrameType` | Unknown frame type |
| `InvalidFixedFrameLength` | The frame is not 1544 bytes |
| `MessageTooLarge` | A size limit was exceeded |
| `TrailingBytes` | Bytes remained after decoding |
| `Serialize`, `Deserialize` | `postcard` failed |
| `Validation` | The values break a rule of the format |
| `Crypto` | An error from `core-crypto` |

## Tests and size check

```bash
cargo test -p wire
cargo run -p wire --example measure_sizes
```

`measure_sizes` prints the real encoded sizes behind the numbers above. Run it after any change to a frame. `tests/proptest_roundtrip.rs` also checks that the decoders never panic on arbitrary input.
