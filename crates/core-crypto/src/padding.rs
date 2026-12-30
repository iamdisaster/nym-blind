use rand::{CryptoRng, RngCore};

use crate::error::CryptoError;

/// Fixed 2-byte big-endian payload length prefix in padded frames.
pub const PADDING_HEADER_LEN: usize = 2;

/// Maximum block size addressable by the 2-byte payload length prefix.
pub const MAX_PADDED_BLOCK_SIZE: usize = (u16::MAX as usize) + PADDING_HEADER_LEN;

/// Pad `payload` to an exact `target_size` using zero-filled trailing bytes.
///
/// Format: `[payload_len: u16 BE][payload][0x00; target_size - 2 - payload.len()]`.
///
/// Ideal inside AEAD encryption (Noise), where ciphertext hides padding bytes
/// and [`unpad_zero`] strictly rejects any non-zero trailing byte.
pub fn pad_zero(payload: &[u8], target_size: usize) -> Result<Vec<u8>, CryptoError> {
    let max_payload = validate_block_size(target_size)?;
    if payload.len() > max_payload {
        return Err(CryptoError::PayloadTooLarge {
            max: max_payload,
            actual: payload.len(),
        });
    }
    let mut out = vec![0u8; target_size];
    let len_u16 = payload.len() as u16;
    out[..PADDING_HEADER_LEN].copy_from_slice(&len_u16.to_be_bytes());
    out[PADDING_HEADER_LEN..PADDING_HEADER_LEN + payload.len()].copy_from_slice(payload);
    Ok(out)
}

/// Strictly unpad a zero-padded fixed-size block of exact length `expected_size`.
///
/// Verifies exact block length, valid length prefix, and that every trailing
/// padding byte is `0x00`.
pub fn unpad_zero(block: &[u8], expected_size: usize) -> Result<&[u8], CryptoError> {
    let max_payload = validate_block_size(expected_size)?;
    if block.len() != expected_size {
        return Err(CryptoError::InvalidPadding);
    }
    let payload_len = u16::from_be_bytes([block[0], block[1]]) as usize;
    if payload_len > max_payload {
        return Err(CryptoError::InvalidPadding);
    }
    let payload_end = PADDING_HEADER_LEN + payload_len;
    // Constant-style accumulation across all padding bytes to avoid short-circuit leaks.
    let mut nonzero = 0u8;
    for &b in &block[payload_end..] {
        nonzero |= b;
    }
    if nonzero != 0 {
        return Err(CryptoError::InvalidPadding);
    }
    Ok(&block[PADDING_HEADER_LEN..payload_end])
}

/// Pad `payload` to an exact `target_size` using CSPRNG random trailing bytes.
///
/// Format: `[payload_len: u16 BE][payload][random bytes]`.
///
/// Suitable for outer fixed-size envelopes (e.g. handshake messages) that are
/// not wrapped in an outer stream cipher.
pub fn pad_random<R: RngCore + CryptoRng>(
    payload: &[u8],
    target_size: usize,
    rng: &mut R,
) -> Result<Vec<u8>, CryptoError> {
    let max_payload = validate_block_size(target_size)?;
    if payload.len() > max_payload {
        return Err(CryptoError::PayloadTooLarge {
            max: max_payload,
            actual: payload.len(),
        });
    }
    let mut out = vec![0u8; target_size];
    let len_u16 = payload.len() as u16;
    out[..PADDING_HEADER_LEN].copy_from_slice(&len_u16.to_be_bytes());
    let payload_end = PADDING_HEADER_LEN + payload.len();
    out[PADDING_HEADER_LEN..payload_end].copy_from_slice(payload);
    rng.fill_bytes(&mut out[payload_end..]);
    Ok(out)
}

/// Unpad a random-padded fixed-size block of exact length `expected_size`.
pub fn unpad_random(block: &[u8], expected_size: usize) -> Result<&[u8], CryptoError> {
    let max_payload = validate_block_size(expected_size)?;
    if block.len() != expected_size {
        return Err(CryptoError::InvalidPadding);
    }
    let payload_len = u16::from_be_bytes([block[0], block[1]]) as usize;
    if payload_len > max_payload {
        return Err(CryptoError::InvalidPadding);
    }
    Ok(&block[PADDING_HEADER_LEN..PADDING_HEADER_LEN + payload_len])
}

fn validate_block_size(size: usize) -> Result<usize, CryptoError> {
    if !(PADDING_HEADER_LEN..=MAX_PADDED_BLOCK_SIZE).contains(&size) {
        return Err(CryptoError::InvalidBlockSize { size });
    }
    Ok(size - PADDING_HEADER_LEN)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use rand::rngs::OsRng;

    use super::*;

    #[test]
    fn zero_padding_roundtrip_and_strict_validation() {
        let block_size = 2022;
        for len in [0, 1, 17, 512, 2020] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let padded = pad_zero(&payload, block_size).expect("pad_zero");
            assert_eq!(padded.len(), block_size);
            let unpadded = unpad_zero(&padded, block_size).expect("unpad_zero");
            assert_eq!(unpadded, payload.as_slice());
        }

        // Reject oversized payload.
        assert!(matches!(
            pad_zero(&vec![0u8; 2021], block_size),
            Err(CryptoError::PayloadTooLarge { .. })
        ));

        // Reject non-zero trailing byte.
        let mut corrupted = pad_zero(b"abc", block_size).expect("pad");
        corrupted[block_size - 1] = 1;
        assert!(matches!(
            unpad_zero(&corrupted, block_size),
            Err(CryptoError::InvalidPadding)
        ));

        // Reject length prefix exceeding capacity.
        let mut bad_len = vec![0u8; block_size];
        bad_len[0..2].copy_from_slice(&2021u16.to_be_bytes());
        assert!(matches!(
            unpad_zero(&bad_len, block_size),
            Err(CryptoError::InvalidPadding)
        ));

        // Reject wrong total block length.
        let padded = pad_zero(b"abc", block_size).expect("pad");
        assert!(matches!(
            unpad_zero(&padded[..block_size - 1], block_size),
            Err(CryptoError::InvalidPadding)
        ));
    }

    #[test]
    fn random_padding_roundtrip_and_exact_size() {
        let block_size = 2038;
        let payload = b"handshake-message";
        let p1 = pad_random(payload, block_size, &mut OsRng).expect("p1");
        let p2 = pad_random(payload, block_size, &mut OsRng).expect("p2");
        assert_eq!(p1.len(), block_size);
        assert_eq!(p2.len(), block_size);
        assert_ne!(p1, p2);
        assert_eq!(unpad_random(&p1, block_size).expect("u1"), payload);
        assert_eq!(unpad_random(&p2, block_size).expect("u2"), payload);
    }
}
