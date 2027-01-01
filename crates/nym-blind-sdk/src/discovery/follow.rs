//! Staying on the relays of the current epoch.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::Rng;
use tracing::warn;
use transport::Topologies;

use super::{
    discover_unsigned_topology_report_with, next_check, resolve_epochs, DiscoveredTopology,
    DiscoveryConfig, DiscoveryHttp,
};

/// A Nyx block takes a little less, so the previous epoch is not dropped too early.
const SECONDS_PER_BLOCK: u64 = 6;
/// When a server did not answer, ask again after this time.
const WITHOUT_ANSWER: Duration = Duration::from_secs(300);

impl DiscoveredTopology {
    /// Unix time until which the previous epoch also counts. `None` outside of a change.
    ///
    /// Counted from now, so ask right after the discovery.
    pub fn grace_until(&self, config: &DiscoveryConfig) -> Option<u64> {
        self.grace.as_ref()?;
        let passed = self
            .metadata
            .latest_height
            .saturating_sub(self.metadata.boundary_height);
        let left = config.grace_blocks.saturating_sub(passed) * SECONDS_PER_BLOCK;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        Some(now + left)
    }
}

/// Look for the relays of each new epoch, and hand them to `changed`. Never returns.
///
/// `in_use` is the epoch that the program already knows. There is no hurry after a change,
/// because the previous epoch still counts for a while. Every program takes a small part of
/// that time at random, so that they do not all ask the servers at once. While the servers
/// are silent, or the new epoch has too few relays, nothing changes and a warning is logged.
pub async fn follow_topologies(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
    in_use: u64,
    mut changed: impl FnMut(Topologies),
) {
    let mut in_use = in_use;
    let mut trouble = None;
    let mut wait = some_time(config);
    loop {
        tokio::time::sleep(wait).await;
        match look(config, http, in_use, &mut wait).await {
            Ok(found) => {
                trouble = None;
                if let Some(topologies) = found {
                    in_use = topologies.primary().epoch_id();
                    changed(topologies);
                }
            }
            Err(problem) => {
                if trouble.as_ref() != Some(&problem) {
                    warn!("still using the relays of epoch {in_use}: {problem}");
                }
                trouble = Some(problem);
            }
        }
    }
}

/// Between one and two hundredths of the time in which both epochs count.
fn some_time(config: &DiscoveryConfig) -> Duration {
    let part = Duration::from_secs(config.grace_blocks * SECONDS_PER_BLOCK / 100 + 1);
    part + part.mul_f64(rand::thread_rng().gen())
}

/// The relays of an epoch after `in_use`, if one has begun. Also says how long to `wait`
/// before the next look.
async fn look(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
    in_use: u64,
    wait: &mut Duration,
) -> Result<Option<Topologies>, String> {
    *wait = WITHOUT_ANSWER;
    let epochs = resolve_epochs(config, http)
        .await
        .map_err(|e| e.to_string())?;
    let next = next_check(&epochs, &config.epoch_rules()).max(some_time(config));
    // A lower number comes from a server that is a few blocks behind.
    if epochs.primary.epoch_id <= in_use {
        *wait = next;
        return Ok(None);
    }
    let report = discover_unsigned_topology_report_with(config, http)
        .await
        .map_err(|e| e.to_string())?;
    *wait = next;
    let Some(found) = report.discovered else {
        return Err(format!(
            "epoch {} has {} relays, at least {} are needed",
            report.metadata.epoch_id, report.metadata.usable_relays, config.min_relays
        ));
    };
    let until = found.grace_until(config);
    Topologies::new(found.primary, found.grace, until)
        .map(Some)
        .map_err(|e| e.to_string())
}
