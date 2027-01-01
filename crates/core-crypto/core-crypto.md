# core-crypto

Cryptographic primitives for nym-blind. Everything above this crate (`wire`, `relay`, `transport`, the SDK and the CLI) gets its keys, sessions, padding and proof-of-work from here.

The crate does no I/O, has no async code and knows nothing about Nym. It depends on no other workspace crate.

## Contents

- [Module map](#module-map)
- [Identities](#identities)
- [Epoch blinding](#epoch-blinding)
- [Rendezvous weight (HRW)](#rendezvous-weight-hrw)
- [Noise sessions](#noise-sessions)
- [Wake payload sealing](#wake-payload-sealing)
- [Padding](#padding)
- [Proof of work](#proof-of-work)
- [Topology manifest signatures](#topology-manifest-signatures)
- [Errors](#errors)
- [Secret handling](#secret-handling)
- [Domain strings](#domain-strings)
- [Tests](#tests)

## Module map

| Module | Provides |
| --- | --- |
| `identity` | `PeerId`, `IdentityKeypair`, `SignatureBytes`, `RelayId`, `RendezvousToken` |
| `blinding` | `EpochSeed`, `BlindedPeerId`, `BlindedKeypair`, `hrw_weight` |
| `noise` | `NoiseHandshake`, `NoiseSession`, `ReplayWindow`, `seal_wake_payload`, `open_wake_payload` |
| `padding` | `pad_zero`, `unpad_zero`, `pad_random`, `unpad_random` |
| `pow` | `PowPolicy`, `PowSolution`, `derive_pow_challenge`, `solve_pow`, `verify_pow` |
| `manifest_auth` | Canonical bytes and signature checks for signed topologies |
| `error` | `CryptoError` |

All public items are re-exported from the crate root.

## Identities

| Type | Size | Meaning |
| --- | --- | --- |
| `PeerId` | 32 B | Long-term Ed25519 public key of a peer |
| `IdentityKeypair` | 32 B seed | The matching private key |
| `SignatureBytes` | 64 B | Ed25519 signature |
| `RelayId` | 32 B | Identifier of a blind relay. Any 32 bytes are valid; it is not a key |
| `RendezvousToken` | 32 B | Random name of one channel on a relay |

`PeerId::from_bytes` accepts only a canonical encoding of a point in the prime-order subgroup. It rejects malformed encodings with `InvalidPublicKey`, and the identity point or any point with a torsion component with `TorsionOrWeakPoint`. Once you hold a `PeerId`, it is safe to verify signatures with it and to convert it to X25519.

One Ed25519 seed serves both purposes:

- **Signing:** `IdentityKeypair::sign` and `PeerId::verify` (strict verification).
- **Key agreement:** `to_x25519_secret` and `to_x25519_public` convert the same key to X25519 for Noise. `PeerId::matches_x25519_public` compares, in constant time, a Noise static key with the one expected for a peer.

```rust
use core_crypto::IdentityKeypair;
use rand::rngs::OsRng;

fn main() {
    let alice = IdentityKeypair::generate(&mut OsRng);
    let signature = alice.sign(b"hello");
    assert!(alice.peer_id().verify(b"hello", &signature).is_ok());

    // Restore the same identity from its 32-byte seed.
    let restored = IdentityKeypair::from_secret_bytes(*alice.secret_bytes());
    assert_eq!(restored.peer_id(), alice.peer_id());
}
```

## Epoch blinding

A relay must be able to check that a listener owns its slot without learning who the listener is. Each peer therefore uses a different public key in every epoch.

For a peer with public key `A`, private scalar `a` and epoch `(epoch_id, epoch_seed)`:

```text
b  = H(PeerId ‖ epoch_id ‖ epoch_seed ‖ counter) mod ℓ      (never zero)
A' = b · A        BlindedPeerId, computed by anyone who knows the PeerId
a' = a · b        BlindedKeypair, computed only by the owner
```

`H` is BLAKE3 in key-derivation mode with a 64-byte output. Integers are little-endian. `counter` starts at 0 and only increases in the practically impossible case that `b` is zero.

What follows from this:

- Anyone who knows a `PeerId` can compute its `BlindedPeerId` offline. Dialing needs no lookup.
- `BlindedKeypair::sign` produces ordinary Ed25519 signatures that `BlindedPeerId::verify` accepts.
- Without the `PeerId`, the blinded ids of two epochs cannot be linked to each other.
- A relay that already knows a `PeerId` **can** compute its blinded id and recognise it. Blinding hides unknown peers; it does not hide a peer from someone who has its `PeerId`.

Each blinded keypair also gets its own nonce prefix, so signatures from different epochs share no nonce material.

```rust
use core_crypto::{EpochSeed, IdentityKeypair};
use rand::rngs::OsRng;

fn main() -> Result<(), core_crypto::CryptoError> {
    let peer = IdentityKeypair::generate(&mut OsRng);
    let seed = EpochSeed::from_bytes([7u8; 32]);

    let public_side = peer.peer_id().derive_blinded(42, &seed)?;
    let private_side = peer.derive_blinded(42, &seed)?;
    assert_eq!(public_side, private_side.blinded_peer_id());

    let signature = private_side.sign(b"open intro slot")?;
    public_side.verify(b"open intro slot", &signature)?;
    Ok(())
}
```

## Rendezvous weight (HRW)

`hrw_weight(blinded_id, relay_id, epoch_id, epoch_seed)` returns a 32-byte BLAKE3 score. The relays with the highest scores are the rendezvous relays of that peer for the epoch (highest random weight). Both sides compute the same answer from the same topology, so there is nothing to look up. The selection itself is `EpochTopology::rendezvous_nodes` in [`transport`](../transport/transport.md).

## Noise sessions

Two handshakes are available, both built on `snow`:

| Pattern | String | Messages | Used for |
| --- | --- | --- | --- |
| XX | `Noise_XX_25519_ChaChaPoly_BLAKE2s` | 3 | Available; not used by `transport` |
| IK | `Noise_IK_25519_ChaChaPoly_BLAKE2s` | 2 | Sessions and wake capsules; the initiator knows the peer's `PeerId` |

`NoiseHandshake` runs the handshake: `new_ik_initiator`, `new_ik_responder`, `new_xx_initiator`, `new_xx_responder`, then `write_message` and `read_message` in turn. Calling them out of turn returns `NoiseState`. When `is_handshake_finished()` is true, `into_transport()` gives a `NoiseSession`.

Always call `verify_remote_peer(&expected)` where you know whom you are talking to. It compares the authenticated static key with the expected `PeerId` and returns `PeerIdMismatch` if they differ.

`NoiseSession` is made for a network that loses and reorders packets:

- `encrypt` returns `(nonce, ciphertext)`. The 64-bit nonce travels with the packet, so every packet can be decrypted on its own, in any order.
- `decrypt` takes that nonce and checks a 2048-bit sliding `ReplayWindow`. Packets already seen, or too far behind the newest one, return `ReplayDetected`.
- The window changes only **after** the AEAD tag has been verified. A forged packet cannot move it.
- Nonces stop at `u64::MAX - 16` with `NonceExhausted`. There is no rekey.
- `encrypt_into` and `decrypt_into` do the same with a buffer you supply.
- `handshake_hash()` returns the transcript hash for channel binding.

Limits: messages up to 65,535 bytes (`MAX_NOISE_MESSAGE_LEN`), tag 16 bytes (`NOISE_TAG_LEN`).

```rust
use core_crypto::{IdentityKeypair, NoiseHandshake};
use rand::rngs::OsRng;

fn main() -> Result<(), core_crypto::CryptoError> {
    let alice = IdentityKeypair::generate(&mut OsRng);
    let bob = IdentityKeypair::generate(&mut OsRng);

    let mut initiator = NoiseHandshake::new_ik_initiator(&alice, &bob.peer_id(), b"demo/v1")?;
    let mut responder = NoiseHandshake::new_ik_responder(&bob, b"demo/v1")?;

    let m1 = initiator.write_message(b"hello")?;
    assert_eq!(responder.read_message(&m1)?, b"hello");
    responder.verify_remote_peer(&alice.peer_id())?;
    let m2 = responder.write_message(b"")?;
    initiator.read_message(&m2)?;

    let mut tx = initiator.into_transport()?;
    let mut rx = responder.into_transport()?;

    let (n0, c0) = tx.encrypt(b"first")?;
    let (n1, c1) = tx.encrypt(b"second")?;
    assert_eq!(rx.decrypt(n1, &c1)?, b"second"); // order does not matter
    assert_eq!(rx.decrypt(n0, &c0)?, b"first");
    assert!(rx.decrypt(n0, &c0).is_err()); // replays are refused
    Ok(())
}
```

The crate supplies `snow` with its own resolver. It rejects Diffie-Hellman results that are all zero and wipes the output buffer when decryption fails.

## Wake payload sealing

`seal_wake_payload` encrypts a message for a peer that is offline. It is the first message of a Noise IK handshake: the relay that stores it sees neither the content nor the sender. The prologue contains the epoch id and the blinded target, so a capsule cannot be moved to another epoch or to another slot.

`open_wake_payload` returns the plaintext and the sender's X25519 static key. The caller must check that this key belongs to the `PeerId` named inside the plaintext. `WakeCapsule::open_intro` in [`wire`](../wire/wire.md) does it.

A single message gives the recipient no forward secrecy. Whoever later obtains the recipient's identity key can open capsules they have stored. A capsule carries only connection details, and the session that follows runs a full handshake of its own.

## Padding

Padding gives every frame the same size. The format is always:

```text
[payload length: u16 big-endian][payload][padding up to the block size]
```

| Functions | Padding bytes | Use |
| --- | --- | --- |
| `pad_zero` / `unpad_zero` | Zeros; `unpad_zero` rejects anything else | Inside encryption |
| `pad_random` / `unpad_random` | Random | Outside encryption, for handshake frames |

The block size can be from 2 to 65,537 bytes. `unpad_*` also requires the block to have exactly the expected length.

## Proof of work

Relays ask for a small proof of work before they give away memory. It is a hashcash over BLAKE3: find a `nonce` for which the digest of `(challenge, binding, nonce)` starts with enough zero bits.

- `derive_pow_challenge(relay_id, epoch_seed, time_bucket)` gives the challenge. Client and relay compute it separately, so no extra round trip is needed.
- `binding` ties the work to one request (see [`wire`](../wire/wire.md#proof-of-work-and-signature-inputs)).
- `solve_pow(challenge, binding, bits, max_iterations)` tries nonces from 0 and returns `PowExhausted` if it reaches the limit.
- `verify_pow(challenge, binding, min_bits, solution)` requires the claimed difficulty to be at least `min_bits` **and** to be met by the digest.
- The maximum difficulty is 64 bits.

Each extra bit doubles the average work: 8 bits need about 256 hashes, 20 bits about a million.

`PowPolicy { base_bits, max_bits, ramp_start_percent }` raises the difficulty as a relay fills up. `difficulty_for_occupancy(active, capacity)` returns `base_bits` up to `ramp_start_percent` occupancy, then grows linearly to `max_bits` at 100%. `PowPolicy::default()` is 10 / 22 / 50. The relay uses its own values, 8 / 20 / 50.

```rust
use core_crypto::{derive_pow_challenge, solve_pow, verify_pow, EpochSeed, RelayId};

fn main() -> Result<(), core_crypto::CryptoError> {
    let relay = RelayId::from_bytes([1u8; 32]);
    let seed = EpochSeed::from_bytes([2u8; 32]);
    let challenge = derive_pow_challenge(&relay, &seed, 29_000_000);

    let solution = solve_pow(&challenge, b"my request", 8, 1_000_000)?;
    verify_pow(&challenge, b"my request", 8, &solution)?;
    assert!(verify_pow(&challenge, b"my request", 20, &solution).is_err());
    Ok(())
}
```

## Topology manifest signatures

A signed topology is a list of relays approved by M of N authorities. This module defines the exact bytes the authorities sign. The JSON format and the merge logic are in [`transport`](../transport/transport.md#signed-manifest).

`build_canonical_topology_signing_bytes` writes the fields in this order, with all integers big-endian:

| Field | Encoding |
| --- | --- |
| Domain | `nym-blind-transport/v1/signed-epoch-topology` |
| `version` | u16, always 1 |
| `epoch_id` | u64 |
| `epoch_seed` | 32 bytes |
| `initial_time_secs` | u64 |
| `pow_bucket_secs` | u64, at least 1 |
| `default_pow_bits` | u8 |
| `threshold_m` | u32, from 1 to the number of authorities |
| Authorities | u32 count, then 32 bytes each |
| Relays | u32 count, then for each: 32-byte id, u32 address length, address |

The caller must pass authorities and relays already sorted and without duplicates. The function does not check the order.

`topology_canonical_blake3` hashes these bytes. That is the fingerprint people compare before signing.

`verify_topology_signatures(payload, signatures, allowed, required)` returns the number of valid signatures. It fails if **any** signature is invalid, comes from a key outside `allowed`, or repeats a signer, even when enough good signatures remain. With `required = 0` it checks the signatures that are present without asking for a quorum.

These functions return `Result<_, String>`, not `CryptoError`.

## Errors

| `CryptoError` | When |
| --- | --- |
| `InvalidKeyLength` | A slice has the wrong length |
| `InvalidPublicKey`, `TorsionOrWeakPoint` | The bytes are not an acceptable public key |
| `InvalidSignature` | Signature verification failed |
| `Noise`, `NoiseState` | `snow` returned an error, or a call was made out of turn |
| `NoiseMessageTooLarge` | More than 65,535 bytes |
| `PeerIdMismatch` | The remote static key belongs to someone else |
| `NonceExhausted` | No nonces left in this session |
| `ReplayDetected` | The nonce was already used or is too old |
| `BufferTooSmall` | The buffer given to `*_into` is too short |
| `InvalidBlockSize`, `PayloadTooLarge`, `InvalidPadding` | Padding failures |
| `InvalidPowDifficulty`, `PowExhausted`, `PowVerificationFailed` | Proof-of-work failures |

## Secret handling

- `IdentityKeypair`, `BlindedKeypair`, `NoiseHandshake` and `NoiseSession` wipe their secrets on drop.
- `IdentityKeypair::secret_bytes` returns a `Zeroizing` buffer.
- `Debug` output of these types never includes secret material.
- `unsafe` code is forbidden in the whole workspace.

## Domain strings

Every hash, signature and prologue has its own domain string, so a value made for one purpose is useless for another.

| Purpose | Domain |
| --- | --- |
| Blinding factor | `nym-blind-transport/v1/ed25519-blinding-factor` |
| Blinded nonce prefix | `nym-blind-transport/v1/ed25519-blinding-nonce-prefix` |
| HRW weight | `nym-blind-transport/v1/epoch-hrw-weight` |
| PoW challenge | `nym-blind-transport/v1/relay-pow-challenge` |
| PoW digest | `nym-blind-transport/v1/relay-pow-digest` |
| Wake capsule prologue | `nym-blind-transport/v1/wake-capsule-ik` |
| Signed topology | `nym-blind-transport/v1/signed-epoch-topology` |

Changing any of them breaks compatibility with every deployed peer and relay.

## Tests

```bash
cargo test -p core-crypto
```

Unit tests sit next to the code. `tests/proptest_crypto.rs` holds the property tests. Nothing here uses the network.
