//! The topologies that count now. They can change while an endpoint is in use.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use core_crypto::RelayId;
use mixnet_adapter::MixnetAddress;
use tokio::sync::watch;

use crate::error::TransportError;
use crate::topology::EpochTopology;

/// Current value, for everybody who has to follow a change.
pub(crate) type TopologiesRx = watch::Receiver<Arc<Topologies>>;

/// The topology of this epoch, and around a change also the one of the other epoch.
#[derive(Debug, Clone)]
pub struct Topologies {
    primary: EpochTopology,
    grace: Option<EpochTopology>,
    grace_expires_at_unix_secs: Option<u64>,
}

impl Topologies {
    /// The epoch of `grace` must differ from the one of `primary`. Without an expiry it
    /// counts until the next change.
    pub fn new(
        primary: EpochTopology,
        grace: Option<EpochTopology>,
        grace_expires_at_unix_secs: Option<u64>,
    ) -> Result<Self, TransportError> {
        if grace.as_ref().map(EpochTopology::epoch_id) == Some(primary.epoch_id()) {
            return Err(TransportError::InvalidTopology(
                "grace epoch_id must differ from the primary epoch_id",
            ));
        }
        Ok(Self {
            primary,
            grace,
            grace_expires_at_unix_secs,
        })
    }

    /// The topology of the current epoch.
    pub fn primary(&self) -> &EpochTopology {
        &self.primary
    }

    /// The topology of the other epoch, as long as it counts.
    pub fn grace(&self) -> Option<&EpochTopology> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |passed| passed.as_secs());
        let over = self
            .grace_expires_at_unix_secs
            .is_some_and(|expires| now >= expires);
        self.grace.as_ref().filter(|_| !over)
    }

    pub(crate) fn for_epoch(&self, epoch_id: u64) -> Option<&EpochTopology> {
        [Some(&self.primary), self.grace()]
            .into_iter()
            .flatten()
            .find(|topology| topology.epoch_id() == epoch_id)
    }

    /// Around a change, a peer may already or still use the other list.
    pub(crate) fn address_of(&self, relay: &RelayId) -> Option<&MixnetAddress> {
        self.primary
            .address_of(relay)
            .or_else(|| self.grace()?.address_of(relay))
    }
}
