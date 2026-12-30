//! Ed25519 identity keyfile utilities with zeroization and `0600` Unix permissions.

use std::fs;
use std::path::Path;

use core_crypto::{IdentityKeypair, PeerId, RelayId};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::SdkError;

/// JSON schema for an Ed25519 peer or directory-authority keypair stored on disk.
///
/// Implements [`ZeroizeOnDrop`] so `secret_seed` is automatically wiped from RAM on drop,
/// and redacts `secret_seed` in its [`std::fmt::Debug`] output.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeyFile {
    /// Optional human-readable label (e.g. `"anna"`, `"john"`, `"authority-1"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Canonical 64-character hex-encoded Ed25519 public key ([`PeerId`]).
    pub peer_id: String,
    /// 64-character hex-encoded 32-byte Ed25519 secret seed (zeroized on drop).
    pub secret_seed: String,
}

impl std::fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyFile")
            .field("label", &self.label)
            .field("peer_id", &self.peer_id)
            .field("secret_seed", &"<redacted>")
            .finish()
    }
}

impl KeyFile {
    /// Encode an existing [`IdentityKeypair`] into a [`KeyFile`] record.
    pub fn from_keypair(keypair: &IdentityKeypair, label: Option<String>) -> Self {
        let seed = keypair.secret_bytes();
        Self {
            label,
            peer_id: hex::encode(keypair.peer_id().as_bytes()),
            secret_seed: hex::encode(*seed),
        }
    }

    /// Generate a fresh random Ed25519 [`IdentityKeypair`] and its [`KeyFile`] record.
    pub fn generate(label: Option<String>) -> (IdentityKeypair, Self) {
        let kp = IdentityKeypair::generate(&mut OsRng);
        let record = Self::from_keypair(&kp, label);
        (kp, record)
    }

    /// Serialize this [`KeyFile`] as pretty-printed JSON wrapped in [`Zeroizing`].
    pub fn to_json_pretty(&self) -> Result<Zeroizing<String>, SdkError> {
        serde_json::to_string_pretty(self)
            .map(Zeroizing::new)
            .map_err(|e| SdkError::Keyfile(format!("failed serializing keyfile JSON: {e}")))
    }
}

/// Save an [`IdentityKeypair`] as a JSON keyfile at `path` with `0600` permissions on Unix.
pub fn save_keyfile(
    path: impl AsRef<Path>,
    keypair: &IdentityKeypair,
    label: Option<&str>,
) -> Result<(), SdkError> {
    let path = path.as_ref();
    let record = KeyFile::from_keypair(keypair, label.map(ToOwned::to_owned));
    write_keyfile_record(path, &record)
}

/// Write a prepared [`KeyFile`] record to `path` with `0600` permissions on Unix.
pub fn write_keyfile_record(path: impl AsRef<Path>, keyfile: &KeyFile) -> Result<(), SdkError> {
    let path = path.as_ref();
    let json = keyfile.to_json_pretty()?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                SdkError::Keyfile(format!(
                    "failed creating parent directory {}: {e}",
                    parent.display()
                ))
            })?;
        }
    }

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| {
                SdkError::Keyfile(format!("failed opening keyfile {}: {e}", path.display()))
            })?;
        file.write_all(json.as_bytes()).map_err(|e| {
            SdkError::Keyfile(format!("failed writing keyfile {}: {e}", path.display()))
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            SdkError::Keyfile(format!(
                "failed setting 0600 permissions on {}: {e}",
                path.display()
            ))
        })?;
    }

    #[cfg(not(unix))]
    {
        fs::write(path, json.as_bytes()).map_err(|e| {
            SdkError::Keyfile(format!("failed writing keyfile {}: {e}", path.display()))
        })?;
    }

    Ok(())
}

/// Load and validate an [`IdentityKeypair`] from a JSON keyfile on disk.
///
/// Verifies that the public [`PeerId`] derived from `secret_seed` matches the declared
/// `peer_id` field and zeroizes all intermediate secret buffers before returning.
pub fn load_keyfile(path: impl AsRef<Path>) -> Result<IdentityKeypair, SdkError> {
    let path = path.as_ref();
    let raw = Zeroizing::new(fs::read_to_string(path).map_err(|e| {
        SdkError::Keyfile(format!("failed reading keyfile {}: {e}", path.display()))
    })?);
    let parsed: KeyFile = serde_json::from_str(&raw).map_err(|e| {
        SdkError::Keyfile(format!("failed parsing keyfile {}: {e}", path.display()))
    })?;

    let seed_vec = Zeroizing::new(hex::decode(parsed.secret_seed.trim()).map_err(|e| {
        SdkError::Keyfile(format!(
            "invalid hex secret_seed in {}: {e}",
            path.display()
        ))
    })?);
    let seed_arr: [u8; 32] = seed_vec.as_slice().try_into().map_err(|_| {
        SdkError::Keyfile(format!(
            "secret_seed in {} must be exactly 32 bytes",
            path.display()
        ))
    })?;
    let seed_zero = Zeroizing::new(seed_arr);
    let kp = IdentityKeypair::from_secret_bytes(*seed_zero);

    let declared_peer = parse_peer_id_hex(&parsed.peer_id)?;
    if kp.peer_id() != declared_peer {
        return Err(SdkError::Keyfile(format!(
            "keyfile {} has mismatched peer_id (derived {}, declared {})",
            path.display(),
            kp.peer_id(),
            declared_peer
        )));
    }

    Ok(kp)
}

/// Load an existing [`IdentityKeypair`] from `path`, or generate and save a new one
/// (with `0600` Unix permissions) if `path` does not yet exist.
pub fn load_or_generate_keyfile(
    path: impl AsRef<Path>,
    label: Option<&str>,
) -> Result<IdentityKeypair, SdkError> {
    let path = path.as_ref();
    if path.exists() {
        load_keyfile(path)
    } else {
        let kp = IdentityKeypair::generate(&mut OsRng);
        save_keyfile(path, &kp, label)?;
        Ok(kp)
    }
}

/// Parse a 64-character hex string into a validated torsion-free prime-order [`PeerId`].
pub fn parse_peer_id_hex(input: &str) -> Result<PeerId, SdkError> {
    let bytes = hex::decode(input.trim())
        .map_err(|e| SdkError::Keyfile(format!("invalid hex PeerId '{input}': {e}")))?;
    PeerId::from_slice(&bytes)
        .map_err(|e| SdkError::Keyfile(format!("invalid Ed25519 PeerId '{input}': {e}")))
}

/// Parse a 64-character hex string into a 32-byte [`RelayId`].
pub fn parse_relay_id_hex(input: &str) -> Result<RelayId, SdkError> {
    let bytes = hex::decode(input.trim())
        .map_err(|e| SdkError::Config(format!("invalid hex RelayId '{input}': {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        SdkError::Config(format!(
            "RelayId must be 32 bytes (64 hex chars), got {} bytes",
            v.len()
        ))
    })?;
    Ok(RelayId::from_bytes(arr))
}
