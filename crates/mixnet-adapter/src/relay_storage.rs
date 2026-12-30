//! On-disk Nym identity for a persistent blind relay.
//!
//! Keys and the gateway registration survive restarts, so the published Nym
//! address stays the same. Reply SURBs stay in RAM, matching the ephemeral relay.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use nym_client_core::config::disk_persistence::ClientKeysPaths;
use nym_client_core_gateways_storage::{
    ActiveGateway, BadGateway, GatewayDetails, GatewayPublishedData, GatewayRegistration,
    GatewaysDetailsStore, GenerationId, InMemGatewaysDetails, InMemStorageError,
    RawRemoteGatewayDetails, RemoteGatewayDetails,
};
use nym_gateway_requests::shared_key::SharedSymmetricKey;
use nym_sdk::mixnet::{
    EmptyReplyStorage, EphemeralCredentialStorage, MixnetClientStorage, OnDiskKeys,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::Mutex;

use crate::nym::{RELAY_MAX_SURB_THRESHOLD, RELAY_MIN_SURB_THRESHOLD};

#[derive(Debug, thiserror::Error)]
pub(crate) enum RelayGatewayStoreError {
    #[error("gateway {gateway_id} does not exist")]
    GatewayDoesNotExist { gateway_id: String },
    #[error("gateway store I/O failed: {0}")]
    Io(String),
    #[error("gateway store JSON failed: {0}")]
    Json(String),
    #[error(transparent)]
    MalformedGateway(#[from] BadGateway),
    #[error("in-memory gateway store failed: {0}")]
    Memory(String),
    #[error("persistent relays store remote gateway registrations only")]
    CustomGateway,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredGatewayFile {
    active_gateway: Option<String>,
    gateways: Vec<StoredGateway>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredGateway {
    registration_unix: i64,
    registration_nanos: u32,
    remote: RawRemoteGatewayDetails,
}

#[derive(Clone)]
pub(crate) struct FileGatewaysDetails {
    path: PathBuf,
    inner: InMemGatewaysDetails,
    save_lock: Arc<Mutex<()>>,
}

impl FileGatewaysDetails {
    async fn open(path: PathBuf) -> Result<Self, RelayGatewayStoreError> {
        let store = Self {
            path,
            inner: InMemGatewaysDetails::default(),
            save_lock: Arc::new(Mutex::new(())),
        };
        store.load().await?;
        Ok(store)
    }

    fn read_stored_active_gateway(path: &Path) -> Result<Option<String>, String> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(format!("failed reading {}: {err}", path.display()));
            }
        };
        let stored: StoredGatewayFile = serde_json::from_slice(&bytes)
            .map_err(|err| format!("invalid {}: {err}", path.display()))?;
        Ok(stored.active_gateway)
    }

    async fn load(&self) -> Result<(), RelayGatewayStoreError> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(RelayGatewayStoreError::Io(format!(
                    "failed reading {}: {err}",
                    self.path.display()
                )))
            }
        };
        let stored: StoredGatewayFile = serde_json::from_slice(&bytes).map_err(|err| {
            RelayGatewayStoreError::Json(format!("invalid {}: {err}", self.path.display()))
        })?;
        for gateway in stored.gateways {
            let registration = stored_to_registration(gateway)?;
            self.inner
                .store_gateway_details(&registration)
                .await
                .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))?;
        }
        if let Some(active) = stored.active_gateway {
            self.inner
                .set_active_gateway(&active)
                .await
                .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))?;
        }
        Ok(())
    }

    async fn persist(&self) -> Result<(), RelayGatewayStoreError> {
        let _guard = self.save_lock.lock().await;
        let active = self
            .inner
            .active_gateway()
            .await
            .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))?
            .registration
            .map(|registration| registration.gateway_id().to_base58_string());
        let gateways = self
            .inner
            .all_gateways()
            .await
            .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))?
            .into_iter()
            .map(registration_to_stored)
            .collect::<Result<Vec<_>, _>>()?;
        let body = serde_json::to_vec_pretty(&StoredGatewayFile {
            active_gateway: active,
            gateways,
        })
        .map_err(|err| RelayGatewayStoreError::Json(err.to_string()))?;
        let tmp = self.path.with_extension("json.tmp");
        write_private_file_atomic(&tmp, &self.path, &body)?;
        Ok(())
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|err| format!("failed creating relay storage dir {}: {err}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|err| {
            format!(
                "failed setting 0700 permissions on relay storage dir {}: {err}",
                dir.display()
            )
        })?;
    }
    Ok(())
}

fn write_private_file_atomic(
    tmp: &Path,
    dest: &Path,
    body: &[u8],
) -> Result<(), RelayGatewayStoreError> {
    use std::io::Write;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(tmp).map_err(|err| {
        RelayGatewayStoreError::Io(format!("failed opening {}: {err}", tmp.display()))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|err| {
                RelayGatewayStoreError::Io(format!(
                    "failed setting 0600 permissions on {}: {err}",
                    tmp.display()
                ))
            })?;
    }
    file.write_all(body).map_err(|err| {
        RelayGatewayStoreError::Io(format!("failed writing {}: {err}", tmp.display()))
    })?;
    file.sync_all().map_err(|err| {
        RelayGatewayStoreError::Io(format!("failed syncing {}: {err}", tmp.display()))
    })?;
    drop(file);
    std::fs::rename(tmp, dest).map_err(|err| {
        RelayGatewayStoreError::Io(format!("failed replacing {}: {err}", dest.display()))
    })?;
    Ok(())
}

fn timestamp_from_parts(secs: i64, nanos: u32) -> Result<OffsetDateTime, RelayGatewayStoreError> {
    OffsetDateTime::from_unix_timestamp(secs)
        .and_then(|ts| ts.replace_nanosecond(nanos))
        .map_err(|err| RelayGatewayStoreError::Json(format!("invalid timestamp: {err}")))
}

fn registration_to_stored(
    registration: GatewayRegistration,
) -> Result<StoredGateway, RelayGatewayStoreError> {
    match registration.details {
        GatewayDetails::Remote(details) => Ok(StoredGateway {
            registration_unix: registration.registration_timestamp.unix_timestamp(),
            registration_nanos: registration.registration_timestamp.nanosecond(),
            remote: RawRemoteGatewayDetails::from(&details),
        }),
        GatewayDetails::Custom(_) => Err(RelayGatewayStoreError::CustomGateway),
    }
}

fn stored_to_registration(
    stored: StoredGateway,
) -> Result<GatewayRegistration, RelayGatewayStoreError> {
    Ok(GatewayRegistration {
        details: GatewayDetails::Remote(RemoteGatewayDetails::try_from(stored.remote)?),
        registration_timestamp: timestamp_from_parts(
            stored.registration_unix,
            stored.registration_nanos,
        )?,
    })
}

#[async_trait]
impl GatewaysDetailsStore for FileGatewaysDetails {
    type StorageError = RelayGatewayStoreError;

    async fn active_gateway(&self) -> Result<ActiveGateway, Self::StorageError> {
        self.inner
            .active_gateway()
            .await
            .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))
    }

    async fn set_active_gateway(&self, gateway_id: &str) -> Result<(), Self::StorageError> {
        self.inner
            .set_active_gateway(gateway_id)
            .await
            .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))?;
        self.persist().await
    }

    async fn all_gateways(&self) -> Result<Vec<GatewayRegistration>, Self::StorageError> {
        self.inner
            .all_gateways()
            .await
            .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))
    }

    async fn has_gateway_details(&self, gateway_id: &str) -> Result<bool, Self::StorageError> {
        self.inner
            .has_gateway_details(gateway_id)
            .await
            .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))
    }

    async fn load_gateway_details(
        &self,
        gateway_id: &str,
    ) -> Result<GatewayRegistration, Self::StorageError> {
        self.inner
            .load_gateway_details(gateway_id)
            .await
            .map_err(|err| match err {
                InMemStorageError::GatewayDoesNotExist { gateway_id } => {
                    RelayGatewayStoreError::GatewayDoesNotExist { gateway_id }
                }
                other => RelayGatewayStoreError::Memory(other.to_string()),
            })
    }

    async fn store_gateway_details(
        &self,
        details: &GatewayRegistration,
    ) -> Result<(), Self::StorageError> {
        if matches!(details.details, GatewayDetails::Custom(_)) {
            return Err(RelayGatewayStoreError::CustomGateway);
        }
        self.inner
            .store_gateway_details(details)
            .await
            .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))?;
        self.persist().await
    }

    async fn update_gateway_published_data(
        &self,
        gateway_id: &nym_crypto::asymmetric::ed25519::PublicKey,
        published_data: &GatewayPublishedData,
    ) -> Result<(), Self::StorageError> {
        self.inner
            .update_gateway_published_data(gateway_id, published_data)
            .await
            .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))?;
        self.persist().await
    }

    async fn update_gateway_keys(
        &self,
        gateway_id: &nym_crypto::asymmetric::ed25519::PublicKey,
        generation_id: GenerationId,
        shared_key: Arc<SharedSymmetricKey>,
    ) -> Result<(), Self::StorageError> {
        self.inner
            .update_gateway_keys(gateway_id, generation_id, shared_key)
            .await
            .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))?;
        self.persist().await
    }

    async fn remove_gateway_details(&self, gateway_id: &str) -> Result<(), Self::StorageError> {
        self.inner
            .remove_gateway_details(gateway_id)
            .await
            .map_err(|err| RelayGatewayStoreError::Memory(err.to_string()))?;
        self.persist().await
    }
}

/// Persistent relay storage: on-disk keys and gateway registration, RAM reply SURBs.
#[derive(Clone)]
pub(crate) struct RelayPersistentStorage {
    key_store: OnDiskKeys,
    reply_store: EmptyReplyStorage,
    credential_store: EphemeralCredentialStorage,
    gateway_details_store: FileGatewaysDetails,
}

/// Inspect `<dir>/gateway_registration.json` (if present) and verify that `preferred_gateway`
/// does not conflict with an already-registered `active_gateway` unless `rotate_gateway` is `true`.
///
/// Read-only when `apply_rotation` is `false`; removes `gateway_registration.json` when
/// `rotate_gateway && apply_rotation` so `nym-sdk` registers a fresh gateway for the existing keys.
pub fn check_or_prepare_gateway_persistence(
    dir: &Path,
    preferred_gateway: Option<&str>,
    rotate_gateway: bool,
    apply_rotation: bool,
) -> Result<(), String> {
    let gw_file = dir.join("gateway_registration.json");
    let stored_active = FileGatewaysDetails::read_stored_active_gateway(&gw_file)?;
    if let Some(ref active) = stored_active {
        if let Some(req) = preferred_gateway.map(str::trim).filter(|s| !s.is_empty()) {
            if req != active && !rotate_gateway {
                return Err(format!(
                    "persistent relay storage {} is already pinned to gateway '{active}', which conflicts with requested gateway '{req}' (changing gateway alters the relay's public Nym address; pass --rotate-gateway to migrate)",
                    dir.display()
                ));
            }
        }
        if rotate_gateway && apply_rotation {
            let should_remove = match preferred_gateway.map(str::trim).filter(|s| !s.is_empty()) {
                Some(req) => req != active,
                None => true,
            };
            if should_remove {
                match std::fs::remove_file(&gw_file) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(format!(
                            "failed removing old gateway registration {}: {err}",
                            gw_file.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

impl RelayPersistentStorage {
    pub async fn open(dir: &Path) -> Result<Self, String> {
        ensure_private_dir(dir)?;
        let key_store = OnDiskKeys::new(ClientKeysPaths::new_base(dir));
        let gateway_details_store =
            FileGatewaysDetails::open(dir.join("gateway_registration.json"))
                .await
                .map_err(|err| format!("failed opening relay gateway store: {err}"))?;
        Ok(Self {
            key_store,
            reply_store: EmptyReplyStorage {
                min_surb_threshold: RELAY_MIN_SURB_THRESHOLD,
                max_surb_threshold: RELAY_MAX_SURB_THRESHOLD,
            },
            credential_store: EphemeralCredentialStorage::default(),
            gateway_details_store,
        })
    }
}

impl MixnetClientStorage for RelayPersistentStorage {
    type KeyStore = OnDiskKeys;
    type ReplyStore = EmptyReplyStorage;
    type CredentialStore = EphemeralCredentialStorage;
    type GatewaysDetailsStore = FileGatewaysDetails;

    fn into_runtime_stores(
        self,
    ) -> (
        Self::ReplyStore,
        Self::CredentialStore,
        Self::GatewaysDetailsStore,
    ) {
        (
            self.reply_store,
            self.credential_store,
            self.gateway_details_store,
        )
    }

    fn key_store(&self) -> &Self::KeyStore {
        &self.key_store
    }

    fn reply_store(&self) -> &Self::ReplyStore {
        &self.reply_store
    }

    fn credential_store(&self) -> &Self::CredentialStore {
        &self.credential_store
    }

    fn gateway_details_store(&self) -> &Self::GatewaysDetailsStore {
        &self.gateway_details_store
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[tokio::test]
    async fn persistent_storage_enforces_0700_dir_and_0600_gateway_file() {
        let dir = std::env::temp_dir().join(format!(
            "nym-blind-relay-store-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let storage = match RelayPersistentStorage::open(&dir).await {
            Ok(s) => s,
            Err(e) => panic!("open failed: {e}"),
        };
        if let Err(e) = storage.gateway_details_store.persist().await {
            panic!("persist failed: {e}");
        }

        let dir_mode = match std::fs::metadata(&dir) {
            Ok(m) => m.permissions().mode() & 0o777,
            Err(e) => panic!("dir metadata: {e}"),
        };
        assert_eq!(dir_mode, 0o700, "relay storage dir must be 0700");

        let gw_path = dir.join("gateway_registration.json");
        let file_mode = match std::fs::metadata(&gw_path) {
            Ok(m) => m.permissions().mode() & 0o777,
            Err(e) => panic!("file metadata: {e}"),
        };
        assert_eq!(file_mode, 0o600, "gateway_registration.json must be 0600");

        // Write a synthetic active_gateway and verify conflict detection vs --rotate-gateway.
        let sample_gw_json = r#"{"active_gateway":"GatewayAAA111","gateways":[]}"#;
        assert!(std::fs::write(&gw_path, sample_gw_json).is_ok());
        assert!(
            check_or_prepare_gateway_persistence(&dir, Some("GatewayAAA111"), false, false).is_ok(),
            "matching gateway must succeed"
        );
        assert!(
            check_or_prepare_gateway_persistence(&dir, Some("GatewayBBB222"), false, false)
                .is_err(),
            "conflicting gateway without rotate_gateway must be rejected"
        );
        assert!(
            check_or_prepare_gateway_persistence(&dir, Some("GatewayBBB222"), true, true).is_ok(),
            "conflicting gateway with rotate_gateway=true must succeed and clear old registration"
        );
        assert!(!gw_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
