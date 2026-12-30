use std::fmt;

use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Key, Nonce, Tag,
};
use snow::{
    params::{CipherChoice, DHChoice, HashChoice},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Random},
    Builder, HandshakeState, StatelessTransportState,
};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::blinding::BlindedPeerId;
use crate::error::CryptoError;
use crate::identity::{IdentityKeypair, PeerId};

/// Noise_XX pattern: 3-message mutual authentication with identity hiding.
pub const NOISE_XX_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// Noise_IK pattern: 1-RTT mutual authentication when initiator knows responder's `PeerId`.
pub const NOISE_IK_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// AEAD authentication tag length (ChaCha20-Poly1305 = 16 bytes).
pub const NOISE_TAG_LEN: usize = 16;

/// Noise protocol maximum wire message size (per Noise specification).
pub const MAX_NOISE_MESSAGE_LEN: usize = 65535;

/// Number of recent nonces tracked by the out-of-order anti-replay window.
pub const REPLAY_WINDOW_BITS: usize = 2048;

const REPLAY_WORDS: usize = REPLAY_WINDOW_BITS / 64;

/// Stop encrypting well before `u64::MAX` to avoid nonce wraparound.
const MAX_SAFE_NONCE: u64 = u64::MAX - 16;

const WAKE_CAPSULE_PROLOGUE_DOMAIN: &[u8] = b"nym-blind-transport/v1/wake-capsule-ik";

/// X25519 `snow::types::Dh` implementation that zeroizes private key material on drop.
struct ZeroizingDh25519 {
    privkey: Zeroizing<[u8; 32]>,
    pubkey: [u8; 32],
}

impl Default for ZeroizingDh25519 {
    fn default() -> Self {
        Self {
            privkey: Zeroizing::new([0u8; 32]),
            pubkey: [0u8; 32],
        }
    }
}

impl ZeroizingDh25519 {
    fn refresh_pubkey(&mut self) {
        let secret = X25519StaticSecret::from(*self.privkey);
        self.pubkey = X25519PublicKey::from(&secret).to_bytes();
    }
}

impl Dh for ZeroizingDh25519 {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        32
    }

    fn priv_len(&self) -> usize {
        32
    }

    fn set(&mut self, privkey: &[u8]) {
        if privkey.len() >= 32 {
            self.privkey.copy_from_slice(&privkey[..32]);
            self.refresh_pubkey();
        }
    }

    fn generate(&mut self, rng: &mut dyn Random) {
        let mut raw = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *raw);
        let secret = X25519StaticSecret::from(*raw);
        self.privkey.copy_from_slice(&secret.to_bytes());
        self.pubkey = X25519PublicKey::from(&secret).to_bytes();
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn privkey(&self) -> &[u8] {
        &*self.privkey
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        if pubkey.len() < 32 || out.len() < 32 {
            return Err(snow::Error::Input);
        }
        let mut remote_bytes = [0u8; 32];
        remote_bytes.copy_from_slice(&pubkey[..32]);
        let secret = X25519StaticSecret::from(*self.privkey);
        let shared = secret.diffie_hellman(&X25519PublicKey::from(remote_bytes));
        // Reject contributory-less all-zero shared secrets (small-order peer public keys).
        if bool::from(shared.as_bytes().ct_eq(&[0u8; 32])) {
            return Err(snow::Error::Dh);
        }
        out[..32].copy_from_slice(shared.as_bytes());
        Ok(())
    }
}

/// ChaCha20-Poly1305 `snow::types::Cipher` implementation backed by `Zeroizing<[u8; 32]>`.
struct ZeroizingChaChaPoly {
    key: Zeroizing<[u8; 32]>,
}

impl Default for ZeroizingChaChaPoly {
    fn default() -> Self {
        Self {
            key: Zeroizing::new([0u8; 32]),
        }
    }
}

impl Cipher for ZeroizingChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8]) {
        if key.len() >= 32 {
            self.key.copy_from_slice(&key[..32]);
        }
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&nonce.to_le_bytes());

        out[..plaintext.len()].copy_from_slice(plaintext);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.key));
        match cipher.encrypt_in_place_detached(
            Nonce::from_slice(&nonce_bytes),
            authtext,
            &mut out[..plaintext.len()],
        ) {
            Ok(tag) => {
                out[plaintext.len()..plaintext.len() + NOISE_TAG_LEN].copy_from_slice(&tag);
                plaintext.len() + NOISE_TAG_LEN
            }
            Err(_) => 0,
        }
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        if ciphertext.len() < NOISE_TAG_LEN {
            return Err(snow::Error::Decrypt);
        }
        let pt_len = ciphertext.len() - NOISE_TAG_LEN;
        if out.len() < pt_len {
            return Err(snow::Error::Input);
        }

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&nonce.to_le_bytes());

        out[..pt_len].copy_from_slice(&ciphertext[..pt_len]);
        let tag = Tag::from_slice(&ciphertext[pt_len..]);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.key));
        if cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                authtext,
                &mut out[..pt_len],
                tag,
            )
            .is_err()
        {
            // Scrub unauthenticated decrypted bytes before returning error.
            out[..pt_len].zeroize();
            return Err(snow::Error::Decrypt);
        }
        Ok(pt_len)
    }
}

/// Custom `snow::resolvers::CryptoResolver` ensuring DH private keys and AEAD
/// cipher keys are held inside `Zeroizing` buffers and scrubbed on drop.
struct ZeroizingResolver;

impl CryptoResolver for ZeroizingResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match choice {
            DHChoice::Curve25519 => Some(Box::new(ZeroizingDh25519::default())),
            _ => DefaultResolver.resolve_dh(choice),
        }
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        match choice {
            CipherChoice::ChaChaPoly => Some(Box::new(ZeroizingChaChaPoly::default())),
            _ => DefaultResolver.resolve_cipher(choice),
        }
    }
}

/// Supported Noise handshake patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoisePattern {
    /// 3-message `Noise_XX_25519_ChaChaPoly_BLAKE2s`.
    XX,
    /// 2-message (1-RTT) `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
    IK,
}

impl NoisePattern {
    fn as_str(self) -> &'static str {
        match self {
            Self::XX => NOISE_XX_PATTERN,
            Self::IK => NOISE_IK_PATTERN,
        }
    }
}

/// RFC 6479-style 2048-bit sliding anti-replay window for out-of-order mixnet delivery.
///
/// Callers MUST invoke [`ReplayWindow::check`] prior to AEAD decryption and
/// [`ReplayWindow::accept`] ONLY after AEAD authentication succeeds, preventing
/// unauthenticated attackers from shifting the window forward.
#[derive(Clone, Debug)]
pub struct ReplayWindow {
    highest: Option<u64>,
    bitmap: [u64; REPLAY_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// Create a fresh empty anti-replay window.
    pub fn new() -> Self {
        Self {
            highest: None,
            bitmap: [0u64; REPLAY_WORDS],
        }
    }

    /// Highest authenticated nonce seen so far, if any.
    pub fn highest_nonce(&self) -> Option<u64> {
        self.highest
    }

    /// Read-only check verifying `nonce` is neither replayed nor too old.
    pub fn check(&self, nonce: u64) -> Result<(), CryptoError> {
        let Some(highest) = self.highest else {
            return Ok(());
        };
        if nonce > highest {
            return Ok(());
        }
        let diff = highest - nonce;
        if diff >= REPLAY_WINDOW_BITS as u64 {
            return Err(CryptoError::ReplayDetected { nonce });
        }
        let word_idx = (diff / 64) as usize;
        let bit_idx = (diff % 64) as u32;
        if (self.bitmap[word_idx] & (1u64 << bit_idx)) != 0 {
            return Err(CryptoError::ReplayDetected { nonce });
        }
        Ok(())
    }

    /// Record an authenticated `nonce` in the window, advancing if needed.
    pub fn accept(&mut self, nonce: u64) -> Result<(), CryptoError> {
        self.check(nonce)?;
        match self.highest {
            None => {
                self.highest = Some(nonce);
                self.bitmap = [0u64; REPLAY_WORDS];
                self.bitmap[0] = 1;
            }
            Some(highest) if nonce > highest => {
                let shift = nonce - highest;
                self.shift_bitmap(shift);
                self.highest = Some(nonce);
                self.bitmap[0] |= 1;
            }
            Some(highest) => {
                let diff = highest - nonce;
                let word_idx = (diff / 64) as usize;
                let bit_idx = (diff % 64) as u32;
                self.bitmap[word_idx] |= 1u64 << bit_idx;
            }
        }
        Ok(())
    }

    fn shift_bitmap(&mut self, shift: u64) {
        if shift >= REPLAY_WINDOW_BITS as u64 {
            self.bitmap = [0u64; REPLAY_WORDS];
            return;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;

        if word_shift > 0 {
            for i in (word_shift..REPLAY_WORDS).rev() {
                self.bitmap[i] = self.bitmap[i - word_shift];
            }
            for word in &mut self.bitmap[..word_shift] {
                *word = 0;
            }
        }

        if bit_shift > 0 {
            for i in (1..REPLAY_WORDS).rev() {
                self.bitmap[i] =
                    (self.bitmap[i] << bit_shift) | (self.bitmap[i - 1] >> (64 - bit_shift));
            }
            self.bitmap[0] <<= bit_shift;
        }
    }
}

/// Noise Protocol handshake driver supporting both `Noise_XX` and `Noise_IK`.
///
/// Backed by `ZeroizingResolver` so all static/ephemeral X25519 private keys
/// and handshake AEAD keys are zeroized automatically on drop.
pub struct NoiseHandshake {
    state: HandshakeState,
    pattern: NoisePattern,
}

impl ZeroizeOnDrop for NoiseHandshake {}

impl NoiseHandshake {
    /// Start a `Noise_XX` handshake as initiator.
    pub fn new_xx_initiator(local: &IdentityKeypair, prologue: &[u8]) -> Result<Self, CryptoError> {
        let priv_key = local.x25519_private_key_bytes();
        let params = NOISE_XX_PATTERN.parse()?;
        let state = Builder::with_resolver(params, Box::new(ZeroizingResolver))
            .local_private_key(&*priv_key)
            .prologue(prologue)
            .build_initiator()?;
        Ok(Self {
            state,
            pattern: NoisePattern::XX,
        })
    }

    /// Start a `Noise_XX` handshake as responder.
    pub fn new_xx_responder(local: &IdentityKeypair, prologue: &[u8]) -> Result<Self, CryptoError> {
        let priv_key = local.x25519_private_key_bytes();
        let params = NOISE_XX_PATTERN.parse()?;
        let state = Builder::with_resolver(params, Box::new(ZeroizingResolver))
            .local_private_key(&*priv_key)
            .prologue(prologue)
            .build_responder()?;
        Ok(Self {
            state,
            pattern: NoisePattern::XX,
        })
    }

    /// Start a 1-RTT `Noise_IK` handshake as initiator knowing `remote_peer`.
    pub fn new_ik_initiator(
        local: &IdentityKeypair,
        remote_peer: &PeerId,
        prologue: &[u8],
    ) -> Result<Self, CryptoError> {
        let priv_key = local.x25519_private_key_bytes();
        let remote_pub = remote_peer.to_x25519_public();
        let params = NOISE_IK_PATTERN.parse()?;
        let state = Builder::with_resolver(params, Box::new(ZeroizingResolver))
            .local_private_key(&*priv_key)
            .remote_public_key(remote_pub.as_bytes())
            .prologue(prologue)
            .build_initiator()?;
        Ok(Self {
            state,
            pattern: NoisePattern::IK,
        })
    }

    /// Start a 1-RTT `Noise_IK` handshake as responder.
    pub fn new_ik_responder(local: &IdentityKeypair, prologue: &[u8]) -> Result<Self, CryptoError> {
        let priv_key = local.x25519_private_key_bytes();
        let params = NOISE_IK_PATTERN.parse()?;
        let state = Builder::with_resolver(params, Box::new(ZeroizingResolver))
            .local_private_key(&*priv_key)
            .prologue(prologue)
            .build_responder()?;
        Ok(Self {
            state,
            pattern: NoisePattern::IK,
        })
    }

    /// Return the Noise pattern used by this handshake.
    pub fn pattern(&self) -> NoisePattern {
        self.pattern
    }

    /// Whether it is currently the local side's turn to emit a handshake message.
    pub fn is_my_turn(&self) -> bool {
        self.state.is_my_turn()
    }

    /// Whether all handshake messages have been exchanged.
    pub fn is_handshake_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Write the next Noise handshake message embedding `payload`.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if !self.state.is_my_turn() {
            return Err(CryptoError::NoiseState(
                "not our turn to write handshake message",
            ));
        }
        // Upper bound for Noise message expansion (ephemeral + static + tags <= 128 bytes).
        let cap = payload.len().saturating_add(128).min(MAX_NOISE_MESSAGE_LEN);
        if payload.len() + 96 > MAX_NOISE_MESSAGE_LEN {
            return Err(CryptoError::NoiseMessageTooLarge {
                max: MAX_NOISE_MESSAGE_LEN,
                actual: payload.len() + 96,
            });
        }
        let mut out = vec![0u8; cap];
        let written = self.state.write_message(payload, &mut out)?;
        out.truncate(written);
        Ok(out)
    }

    /// Read and authenticate the next Noise handshake message, returning its payload.
    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if self.state.is_my_turn() {
            return Err(CryptoError::NoiseState(
                "not our turn to read handshake message",
            ));
        }
        if message.len() > MAX_NOISE_MESSAGE_LEN {
            return Err(CryptoError::NoiseMessageTooLarge {
                max: MAX_NOISE_MESSAGE_LEN,
                actual: message.len(),
            });
        }
        let mut out = vec![0u8; message.len()];
        let read_len = self.state.read_message(message, &mut out)?;
        out.truncate(read_len);
        Ok(out)
    }

    /// Return the remote party's authenticated X25519 static public key if received.
    pub fn remote_static_x25519(&self) -> Option<[u8; 32]> {
        self.state
            .get_remote_static()
            .and_then(|s| <[u8; 32]>::try_from(s).ok())
    }

    /// Verify that the remote static key matches `expected`'s X25519 public key.
    pub fn verify_remote_peer(&self, expected: &PeerId) -> Result<(), CryptoError> {
        let remote = self.remote_static_x25519().ok_or(CryptoError::NoiseState(
            "remote static key not yet received",
        ))?;
        if expected.matches_x25519_public(&remote) {
            Ok(())
        } else {
            Err(CryptoError::PeerIdMismatch)
        }
    }

    /// Transition a completed handshake into an out-of-order `NoiseSession`.
    pub fn into_transport(self) -> Result<NoiseSession, CryptoError> {
        if !self.state.is_handshake_finished() {
            return Err(CryptoError::NoiseState("handshake is not finished"));
        }
        let remote_static = self
            .remote_static_x25519()
            .ok_or(CryptoError::NoiseState("missing remote static key"))?;
        let handshake_hash = <[u8; 32]>::try_from(self.state.get_handshake_hash())
            .map_err(|_| CryptoError::NoiseState("unexpected handshake hash length"))?;
        let transport = self.state.into_stateless_transport_mode()?;
        Ok(NoiseSession {
            transport,
            tx_nonce: 0,
            replay_window: ReplayWindow::new(),
            handshake_hash,
            remote_static,
            pattern: self.pattern,
        })
    }
}

impl fmt::Debug for NoiseHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseHandshake")
            .field("pattern", &self.pattern.as_str())
            .field("is_my_turn", &self.state.is_my_turn())
            .field("is_finished", &self.state.is_handshake_finished())
            .finish_non_exhaustive()
    }
}

/// Post-handshake Noise transport session designed for high-jitter, out-of-order
/// mixnet delivery.
///
/// Uses `snow::StatelessTransportState` with explicit 64-bit nonces, a
/// 2048-bit sliding anti-replay window, and `ZeroizingResolver` + explicit
/// `Drop` scrubbing so symmetric transport keys are zeroized on drop.
pub struct NoiseSession {
    transport: StatelessTransportState,
    tx_nonce: u64,
    replay_window: ReplayWindow,
    handshake_hash: [u8; 32],
    remote_static: [u8; 32],
    pattern: NoisePattern,
}

impl Drop for NoiseSession {
    fn drop(&mut self) {
        let zero_key = [0u8; 32];
        // Explicitly overwrite both egress/ingress symmetric keys in addition to
        // `ZeroizingChaChaPoly`'s own `Zeroizing` drop guard.
        self.transport
            .rekey_manually(Some(&zero_key), Some(&zero_key));
        self.handshake_hash.zeroize();
        self.remote_static.zeroize();
        self.tx_nonce.zeroize();
    }
}

impl ZeroizeOnDrop for NoiseSession {}

impl NoiseSession {
    /// Encrypt `plaintext`, assigning the next monotonic 64-bit nonce.
    ///
    /// Returns `(nonce, ciphertext)` where `ciphertext.len() == plaintext.len() + NOISE_TAG_LEN`.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<(u64, Vec<u8>), CryptoError> {
        let out_len = plaintext.len().saturating_add(NOISE_TAG_LEN);
        if out_len > MAX_NOISE_MESSAGE_LEN {
            return Err(CryptoError::NoiseMessageTooLarge {
                max: MAX_NOISE_MESSAGE_LEN,
                actual: out_len,
            });
        }
        let mut out = vec![0u8; out_len];
        let (nonce, written) = self.encrypt_into(plaintext, &mut out)?;
        out.truncate(written);
        Ok((nonce, out))
    }

    /// Encrypt `plaintext` directly into `out`, returning `(nonce, bytes_written)`.
    pub fn encrypt_into(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(u64, usize), CryptoError> {
        if self.tx_nonce >= MAX_SAFE_NONCE {
            return Err(CryptoError::NonceExhausted);
        }
        let required = plaintext.len().saturating_add(NOISE_TAG_LEN);
        if required > MAX_NOISE_MESSAGE_LEN {
            return Err(CryptoError::NoiseMessageTooLarge {
                max: MAX_NOISE_MESSAGE_LEN,
                actual: required,
            });
        }
        if out.len() < required {
            return Err(CryptoError::BufferTooSmall {
                required,
                available: out.len(),
            });
        }
        let nonce = self.tx_nonce;
        let written = self.transport.write_message(nonce, plaintext, out)?;
        self.tx_nonce += 1;
        Ok((nonce, written))
    }

    /// Authenticate and decrypt `ciphertext` under `nonce`, enforcing sliding-window
    /// replay protection.
    ///
    /// Replay window state is only updated AFTER AEAD verification succeeds.
    pub fn decrypt(&mut self, nonce: u64, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() < NOISE_TAG_LEN {
            return Err(CryptoError::Noise(snow::Error::Decrypt));
        }
        if ciphertext.len() > MAX_NOISE_MESSAGE_LEN {
            return Err(CryptoError::NoiseMessageTooLarge {
                max: MAX_NOISE_MESSAGE_LEN,
                actual: ciphertext.len(),
            });
        }
        let mut out = vec![0u8; ciphertext.len() - NOISE_TAG_LEN];
        let written = self.decrypt_into(nonce, ciphertext, &mut out)?;
        out.truncate(written);
        Ok(out)
    }

    /// Authenticate and decrypt `ciphertext` directly into `out`.
    pub fn decrypt_into(
        &mut self,
        nonce: u64,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if ciphertext.len() < NOISE_TAG_LEN {
            return Err(CryptoError::Noise(snow::Error::Decrypt));
        }
        if ciphertext.len() > MAX_NOISE_MESSAGE_LEN {
            return Err(CryptoError::NoiseMessageTooLarge {
                max: MAX_NOISE_MESSAGE_LEN,
                actual: ciphertext.len(),
            });
        }
        let required = ciphertext.len() - NOISE_TAG_LEN;
        if out.len() < required {
            return Err(CryptoError::BufferTooSmall {
                required,
                available: out.len(),
            });
        }

        // Pre-check replay window before invoking AEAD (does NOT mutate window).
        self.replay_window.check(nonce)?;

        let written = self.transport.read_message(nonce, ciphertext, out)?;

        // Commit nonce only after AEAD tag verification succeeded.
        self.replay_window.accept(nonce)?;
        Ok(written)
    }

    /// Return the 32-byte Noise handshake transcript hash (channel binding).
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.handshake_hash
    }

    /// Return the remote peer's authenticated X25519 static public key.
    pub fn remote_static_x25519(&self) -> [u8; 32] {
        self.remote_static
    }

    /// Verify in constant time that the remote static key matches `expected`.
    pub fn verify_remote_peer(&self, expected: &PeerId) -> Result<(), CryptoError> {
        if bool::from(
            expected
                .to_x25519_public()
                .as_bytes()
                .ct_eq(&self.remote_static),
        ) {
            Ok(())
        } else {
            Err(CryptoError::PeerIdMismatch)
        }
    }

    /// Return the next outbound nonce that will be assigned.
    pub fn next_tx_nonce(&self) -> u64 {
        self.tx_nonce
    }

    /// Return the Noise pattern that established this session.
    pub fn pattern(&self) -> NoisePattern {
        self.pattern
    }
}

impl fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseSession")
            .field("pattern", &self.pattern.as_str())
            .field("tx_nonce", &self.tx_nonce)
            .field("highest_rx_nonce", &self.replay_window.highest_nonce())
            .finish_non_exhaustive()
    }
}

/// Build the domain-separated Noise prologue binding a `WakeCapsule` to its exact
/// epoch and blinded rendezvous slot.
fn wake_capsule_prologue(epoch_id: u64, blinded_target: &BlindedPeerId) -> Vec<u8> {
    let mut prologue = Vec::with_capacity(WAKE_CAPSULE_PROLOGUE_DOMAIN.len() + 8 + 32);
    prologue.extend_from_slice(WAKE_CAPSULE_PROLOGUE_DOMAIN);
    prologue.extend_from_slice(&epoch_id.to_le_bytes());
    prologue.extend_from_slice(blinded_target.as_bytes());
    prologue
}

/// Seal a `WakeCapsule` payload to `recipient` using `Noise_IK` message 1.
///
/// The ciphertext hides both the plaintext and the sender's static identity from
/// blind relays, and binds `(epoch_id, blinded_target)` into the Noise prologue so
/// relays cannot replay or relocate a capsule across epochs or blinded slots.
pub fn seal_wake_payload(
    sender: &IdentityKeypair,
    recipient: &PeerId,
    epoch_id: u64,
    blinded_target: &BlindedPeerId,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let prologue = wake_capsule_prologue(epoch_id, blinded_target);
    let mut hs = NoiseHandshake::new_ik_initiator(sender, recipient, &prologue)?;
    hs.write_message(plaintext)
}

/// Open a `WakeCapsule` payload sealed via [`seal_wake_payload`].
///
/// Returns `(plaintext, sender_x25519_static_public)`. Callers should verify that
/// the sender's `PeerId` inside `plaintext` matches `sender_x25519_static_public`.
pub fn open_wake_payload(
    recipient: &IdentityKeypair,
    epoch_id: u64,
    blinded_target: &BlindedPeerId,
    sealed: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), CryptoError> {
    let prologue = wake_capsule_prologue(epoch_id, blinded_target);
    let mut hs = NoiseHandshake::new_ik_responder(recipient, &prologue)?;
    let plaintext = hs.read_message(sealed)?;
    let sender_static = hs
        .remote_static_x25519()
        .ok_or(CryptoError::NoiseState("missing sender static key"))?;
    Ok((plaintext, sender_static))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use rand::rngs::OsRng;

    use super::*;
    use crate::blinding::{BlindedKeypair, EpochSeed};

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn all_secret_key_types_implement_zeroize_on_drop() {
        assert_zeroize_on_drop::<IdentityKeypair>();
        assert_zeroize_on_drop::<BlindedKeypair>();
        assert_zeroize_on_drop::<NoiseHandshake>();
        assert_zeroize_on_drop::<NoiseSession>();
    }

    #[test]
    fn noise_xx_handshake_and_out_of_order_transport() {
        let alice = IdentityKeypair::generate(&mut OsRng);
        let bob = IdentityKeypair::generate(&mut OsRng);
        let prologue = b"nym-blind-transport/v1/test-xx";

        let mut init = NoiseHandshake::new_xx_initiator(&alice, prologue).expect("init");
        let mut resp = NoiseHandshake::new_xx_responder(&bob, prologue).expect("resp");

        let m1 = init.write_message(b"hello-1").expect("m1");
        assert_eq!(resp.read_message(&m1).expect("r1"), b"hello-1");

        let m2 = resp.write_message(b"hello-2").expect("m2");
        assert_eq!(init.read_message(&m2).expect("r2"), b"hello-2");
        assert!(init.verify_remote_peer(&bob.peer_id()).is_ok());

        let m3 = init.write_message(b"hello-3").expect("m3");
        assert_eq!(resp.read_message(&m3).expect("r3"), b"hello-3");
        assert!(resp.verify_remote_peer(&alice.peer_id()).is_ok());

        let mut alice_sess = init.into_transport().expect("alice transport");
        let mut bob_sess = resp.into_transport().expect("bob transport");
        assert_eq!(alice_sess.handshake_hash(), bob_sess.handshake_hash());

        // Encrypt 5 packets and deliver them out of order (4, 1, 3, 0, dropping 2).
        let mut packets = Vec::new();
        for i in 0u8..5 {
            let msg = vec![i; 64];
            let (nonce, ct) = alice_sess.encrypt(&msg).expect("encrypt");
            packets.push((nonce, ct, msg));
        }

        for idx in [4, 1, 3, 0] {
            let (nonce, ref ct, ref expected) = packets[idx];
            let pt = bob_sess.decrypt(nonce, ct).expect("out-of-order decrypt");
            assert_eq!(&pt, expected);
        }

        // Replaying any previously received packet must fail.
        let (nonce, ref ct, _) = packets[1];
        assert!(matches!(
            bob_sess.decrypt(nonce, ct),
            Err(CryptoError::ReplayDetected { nonce: 1 })
        ));

        // Forged packet with a high nonce must fail decryption AND NOT advance replay window.
        let (_, mut forged_ct, _) = packets[4].clone();
        forged_ct[0] ^= 0xFF;
        assert!(bob_sess.decrypt(10_000, &forged_ct).is_err());

        // Packet 2 (still inside original window) must STILL decrypt after the forged attack!
        let (n2, ref ct2, ref msg2) = packets[2];
        assert_eq!(&bob_sess.decrypt(n2, ct2).expect("valid packet 2"), msg2);
    }

    #[test]
    fn noise_ik_1rtt_handshake_and_bidirectional_traffic() {
        let alice = IdentityKeypair::generate(&mut OsRng);
        let bob = IdentityKeypair::generate(&mut OsRng);
        let prologue = b"nym-blind-transport/v1/test-ik";

        let mut init =
            NoiseHandshake::new_ik_initiator(&alice, &bob.peer_id(), prologue).expect("init");
        let mut resp = NoiseHandshake::new_ik_responder(&bob, prologue).expect("resp");

        let m1 = init.write_message(b"intro-descriptor").expect("m1");
        assert_eq!(resp.read_message(&m1).expect("r1"), b"intro-descriptor");
        assert!(resp.verify_remote_peer(&alice.peer_id()).is_ok());

        let m2 = resp.write_message(b"intro-accept").expect("m2");
        assert_eq!(init.read_message(&m2).expect("r2"), b"intro-accept");
        assert!(init.verify_remote_peer(&bob.peer_id()).is_ok());

        let mut a_sess = init.into_transport().expect("a");
        let mut b_sess = resp.into_transport().expect("b");
        assert_eq!(a_sess.handshake_hash(), b_sess.handshake_hash());

        // Bidirectional exchange.
        let (n1, c1) = a_sess.encrypt(b"ping").expect("enc");
        assert_eq!(b_sess.decrypt(n1, &c1).expect("dec"), b"ping");
        let (n2, c2) = b_sess.encrypt(b"pong").expect("enc");
        assert_eq!(a_sess.decrypt(n2, &c2).expect("dec"), b"pong");
    }

    #[test]
    fn replay_window_boundaries_and_large_jumps() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(0).is_ok());
        assert!(w.accept(0).is_err());

        // Accept 2047; nonce 0 is still inside [0..2047] (already seen -> err).
        assert!(w.accept(2047).is_ok());
        assert!(w.accept(0).is_err());
        // Nonce 1 has not been seen and is within window (diff = 2046 < 2048).
        assert!(w.accept(1).is_ok());
        assert!(w.accept(1).is_err());

        // Advance to 2048 -> nonce 0 falls off the back of the window (diff = 2048).
        assert!(w.accept(2048).is_ok());
        assert!(w.check(0).is_err());
        // Nonce 2 is still accepted (diff = 2046).
        assert!(w.accept(2).is_ok());

        // Large jump > REPLAY_WINDOW_BITS resets bitmap cleanly.
        assert!(w.accept(100_000).is_ok());
        assert!(w.check(97_952).is_err());
        assert!(w.accept(97_953).is_ok());
        assert!(w.accept(100_000).is_err());
    }

    #[test]
    fn wake_capsule_seal_open_binds_epoch_and_blinded_slot() {
        let alice = IdentityKeypair::generate(&mut OsRng);
        let bob = IdentityKeypair::generate(&mut OsRng);
        let mallory = IdentityKeypair::generate(&mut OsRng);
        let seed = EpochSeed::from_bytes([0x77u8; 32]);
        let epoch_id = 42;
        let bob_blinded = bob.peer_id().derive_blinded(epoch_id, &seed).expect("b");

        let sealed = seal_wake_payload(&alice, &bob.peer_id(), epoch_id, &bob_blinded, b"wake-up")
            .expect("seal");

        let (pt, sender_static) =
            open_wake_payload(&bob, epoch_id, &bob_blinded, &sealed).expect("open");
        assert_eq!(pt, b"wake-up");
        assert!(alice.peer_id().matches_x25519_public(&sender_static));

        // Wrong recipient cannot decrypt.
        assert!(open_wake_payload(&mallory, epoch_id, &bob_blinded, &sealed).is_err());
        // Replaying into a different epoch fails prologue authentication.
        assert!(open_wake_payload(&bob, epoch_id + 1, &bob_blinded, &sealed).is_err());
        // Replaying into a different blinded slot fails prologue authentication.
        let other_slot = bob
            .peer_id()
            .derive_blinded(epoch_id + 1, &seed)
            .expect("other");
        assert!(open_wake_payload(&bob, epoch_id, &other_slot, &sealed).is_err());
    }
}
