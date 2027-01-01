//! Keeping up with the chain while a relay or a peer runs.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::{info, warn};

use super::{resolve_epochs, DiscoveryHttp, EpochRules, ResolvedEpochPair};
use crate::{GraceEpoch, RelayEpochs};

/// A Nyx block takes a little longer, so the estimated time of a change is rather too early.
const BLOCK_AT_LEAST: Duration = Duration::from_secs(4);
/// A Nyx block takes a little less, so the previous epoch is not dropped too early.
const BLOCK_AT_MOST: Duration = Duration::from_secs(6);
/// Right before a change, and after a failure.
const SHORTEST_WAIT: Duration = Duration::from_secs(10);
const LONGEST_WAIT: Duration = Duration::from_secs(3600);
/// Relays keep the previous epoch a little longer than peers use it.
const GRACE_MARGIN: Duration = Duration::from_secs(600);

/// How long to wait before looking at the chain again. The waits get shorter towards the
/// next epoch.
pub fn next_check(epochs: &ResolvedEpochPair, rules: &EpochRules) -> Duration {
    let next = epochs
        .primary
        .boundary_height
        .saturating_add(rules.epoch_blocks);
    let left = next.saturating_sub(epochs.primary.latest_height);
    BLOCK_AT_LEAST
        .saturating_mul(u32::try_from(left).unwrap_or(u32::MAX))
        .clamp(SHORTEST_WAIT, LONGEST_WAIT)
}

impl RelayEpochs {
    /// The epochs that a relay accepts after this look at the chain.
    pub fn from_chain(epochs: &ResolvedEpochPair, rules: &EpochRules) -> Self {
        let passed = epochs
            .primary
            .latest_height
            .saturating_sub(epochs.primary.boundary_height);
        let left = u32::try_from(rules.grace_blocks.saturating_sub(passed)).unwrap_or(u32::MAX);
        let until = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_add(BLOCK_AT_MOST.saturating_mul(left))
            .saturating_add(GRACE_MARGIN);
        Self {
            epoch_id: epochs.primary.epoch_id,
            epoch_seed: epochs.primary.epoch_seed,
            grace: epochs.grace.as_ref().map(|previous| GraceEpoch {
                epoch_id: previous.epoch_id,
                epoch_seed: previous.epoch_seed,
                expires_at_unix_secs: Some(until.as_secs()),
            }),
        }
    }
}

/// Look at the chain until it answers, then call `changed` for each new epoch. Never returns.
///
/// `first` is what is already known. Without an answer the current epoch simply stays.
pub async fn follow_epochs(
    rules: &EpochRules,
    http: &dyn DiscoveryHttp,
    first: ResolvedEpochPair,
    mut changed: impl FnMut(&ResolvedEpochPair),
) {
    let mut current = first;
    let mut silent = false;
    let mut wait = next_check(&current, rules);
    loop {
        tokio::time::sleep(wait).await;
        let found = match resolve_epochs(rules, http).await {
            Ok(found) => found,
            Err(err) => {
                if !silent {
                    warn!("cannot read the epoch, trying again: {err}");
                }
                silent = true;
                wait = SHORTEST_WAIT * 3;
                continue;
            }
        };
        if silent {
            info!("the Nyx chain answers again");
            silent = false;
        }
        wait = next_check(&found, rules);
        let (old, new) = (&current.primary, &found.primary);
        if new.epoch_id > old.epoch_id {
            info!("epoch {} has begun", new.epoch_id);
            changed(&found);
            current = found;
        } else if new.epoch_id < old.epoch_id {
            // A server that is a few blocks behind.
            wait = SHORTEST_WAIT;
        } else if new.epoch_seed != old.epoch_seed {
            warn!(
                "the Nyx RPC server now gives another seed for epoch {}; keeping the first",
                old.epoch_id
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::epoch::{derive_epoch_seed, EpochError};

    const RULES: EpochRules = EpochRules {
        nyx_rpc_urls: Vec::new(),
        epoch_blocks: 100,
        grace_blocks: 10,
    };

    fn rules() -> EpochRules {
        EpochRules {
            nyx_rpc_urls: vec!["http://rpc.test".to_string()],
            ..RULES
        }
    }

    /// A chain that shows the next of these heights at every look. `None` is an outage.
    struct Chain(Mutex<Vec<Option<u64>>>);

    #[async_trait]
    impl DiscoveryHttp for Chain {
        async fn get_text(&self, url: &str) -> Result<String, EpochError> {
            if let Some(height) = url.strip_prefix("http://rpc.test/block?height=") {
                let hash = format!("{:02x}", height.parse::<u64>().unwrap() / 100).repeat(32);
                return Ok(format!(
                    r#"{{"result":{{"block_id":{{"hash":"{hash}"}}}}}}"#
                ));
            }
            let next = self.0.lock().unwrap().pop();
            match next {
                Some(Some(height)) => Ok(format!(
                    r#"{{"result":{{"sync_info":{{"latest_block_height":"{height}"}}}}}}"#
                )),
                Some(None) => Err(EpochError::Http("down".to_string())),
                None => std::future::pending().await,
            }
        }
    }

    fn chain(heights: &[Option<u64>]) -> Chain {
        Chain(Mutex::new(heights.iter().rev().copied().collect()))
    }

    #[tokio::test(start_paused = true)]
    async fn each_new_epoch_is_reported_once_and_never_an_older_one() {
        let heights = [250, 299, 301, 298, 305, 420].map(Some);
        let mut heights = heights.to_vec();
        heights.insert(2, None);
        let chain = chain(&heights);
        let first = resolve_epochs(&rules(), &chain).await.unwrap();
        let seen = Mutex::new(Vec::new());
        let rules = rules();
        let follow = follow_epochs(&rules, &chain, first, |epochs| {
            seen.lock()
                .unwrap()
                .push(RelayEpochs::from_chain(epochs, &RULES));
        });
        let _ = tokio::time::timeout(Duration::from_secs(36_000), follow).await;

        let seen = seen.into_inner().unwrap();
        assert_eq!(seen.iter().map(|e| e.epoch_id).collect::<Vec<_>>(), [3, 4]);
        assert_eq!(seen[0].epoch_seed, derive_epoch_seed(3, 300, &[3; 32]));
        let grace = seen[0].grace.expect("the previous epoch still counts");
        assert_eq!(grace.epoch_id, 2);
        assert_eq!(grace.epoch_seed, derive_epoch_seed(2, 200, &[2; 32]));
        assert!(seen[1].grace.is_none(), "20 blocks after the change");
    }

    #[tokio::test]
    async fn the_waits_get_shorter_towards_the_change() {
        let mut waits = Vec::new();
        for height in [200, 270, 299] {
            let epochs = resolve_epochs(&rules(), &chain(&[Some(height)]))
                .await
                .unwrap();
            waits.push(next_check(&epochs, &RULES).as_secs());
        }
        assert_eq!(waits, [400, 120, 10]);
    }

    #[tokio::test]
    async fn a_relay_keeps_the_previous_epoch_longer_than_peers_need_it() {
        let epochs = resolve_epochs(&rules(), &chain(&[Some(304)]))
            .await
            .unwrap();
        let grace = RelayEpochs::from_chain(&epochs, &RULES).grace.unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let left = grace.expires_at_unix_secs.unwrap() - now;
        assert!(
            (634..=636).contains(&left),
            "6 blocks and the margin, got {left}"
        );
    }
}
