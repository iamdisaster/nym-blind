use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::error::MixnetError;
use crate::traits::{MixnetBackend, MixnetClient};
use crate::types::{GatewayId, MixnetAddress};

const DEFAULT_INBOX_CAPACITY: usize = 1024;

/// Strategy for distributing outbound anonymous packets across gateways in a [`GatewayPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewaySelectionStrategy {
    /// Deterministic round-robin striping across active gateways.
    RoundRobin,
    /// Uniform random selection per packet using a seeded PRNG.
    Random { seed: u64 },
}

/// Configuration for [`GatewayPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayPoolConfig {
    /// Number of independent/ephemeral mixnet clients maintained concurrently.
    ///
    /// Defaults to 1: with stock Nym settings every client sends cover traffic all the
    /// time (about 1.1 Mbit/s), and a saturated uplink delays every packet by seconds.
    pub pool_size: usize,
    /// Outbound gateway selection strategy.
    pub strategy: GatewaySelectionStrategy,
}

impl Default for GatewayPoolConfig {
    fn default() -> Self {
        Self {
            pool_size: 1,
            strategy: GatewaySelectionStrategy::RoundRobin,
        }
    }
}

struct GatewaySlot {
    client: Arc<dyn MixnetClient>,
    pump: JoinHandle<()>,
}

/// Multi-gateway client pool managing independent/ephemeral mixnet client instances
/// so no single Gateway observes a peer's full traffic envelope.
///
/// Inbound payloads arriving via SURBs minted by ANY gateway in the pool are
/// multiplexed into a single [`GatewayPool::recv`] stream.
pub struct GatewayPool {
    backend: Arc<dyn MixnetBackend>,
    slots: RwLock<Vec<GatewaySlot>>,
    strategy: GatewaySelectionStrategy,
    rr_cursor: AtomicUsize,
    rng: std::sync::Mutex<StdRng>,
    inbox_tx: mpsc::Sender<Vec<u8>>,
    inbox_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl fmt::Debug for GatewayPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayPool")
            .field("strategy", &self.strategy)
            .finish_non_exhaustive()
    }
}

impl GatewayPool {
    /// Initialize a `GatewayPool` with `config.pool_size` independent mixnet clients
    /// connected through distinct gateways.
    pub async fn new(
        backend: Arc<dyn MixnetBackend>,
        config: GatewayPoolConfig,
    ) -> Result<Self, MixnetError> {
        if config.pool_size == 0 {
            return Err(MixnetError::GatewayPoolEmpty);
        }

        let (inbox_tx, inbox_rx) = mpsc::channel(DEFAULT_INBOX_CAPACITY);

        // Spawn all ephemeral Nym gateway clients concurrently so multi-gateway bootstrap
        // completes in ~1x connect latency rather than pool_size * connect latency.
        let mut join_set = tokio::task::JoinSet::new();
        for i in 0..config.pool_size {
            let b = Arc::clone(&backend);
            join_set.spawn(async move {
                let hint = Some(GatewayId::new((i as u64) + 1));
                let client = b.spawn_client(hint).await?;
                Ok::<(usize, Arc<dyn MixnetClient>), MixnetError>((i, client))
            });
        }

        let mut ordered: Vec<(usize, Arc<dyn MixnetClient>)> = Vec::with_capacity(config.pool_size);
        let mut first_err: Option<MixnetError> = None;
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(pair)) => ordered.push(pair),
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(MixnetError::Backend(format!(
                            "gateway client spawn task panicked: {e}"
                        )));
                    }
                }
            }
        }

        if let Some(err) = first_err {
            for (_, client) in ordered {
                let _ = client.close().await;
            }
            return Err(err);
        }

        ordered.sort_by_key(|(idx, _)| *idx);
        let mut slots = Vec::with_capacity(ordered.len());
        for (_, client) in ordered {
            let pump = spawn_inbox_pump(Arc::clone(&client), inbox_tx.clone());
            slots.push(GatewaySlot { client, pump });
        }

        let rng_seed = match config.strategy {
            GatewaySelectionStrategy::Random { seed } => seed,
            GatewaySelectionStrategy::RoundRobin => 0,
        };

        Ok(Self {
            backend,
            slots: RwLock::new(slots),
            strategy: config.strategy,
            rr_cursor: AtomicUsize::new(0),
            rng: std::sync::Mutex::new(StdRng::seed_from_u64(rng_seed)),
            inbox_tx,
            inbox_rx: Mutex::new(inbox_rx),
        })
    }

    /// Return the number of active gateways in the pool.
    pub async fn pool_size(&self) -> usize {
        self.slots.read().await.len()
    }

    /// Return the `GatewayId`s currently active in the pool.
    pub async fn gateway_ids(&self) -> Vec<GatewayId> {
        self.slots
            .read()
            .await
            .iter()
            .map(|s| s.client.gateway_id())
            .collect()
    }

    /// Send an anonymous packet to `recipient` using the configured striping strategy.
    ///
    /// Returns the `GatewayId` chosen for this transmission.
    pub async fn send_anonymous(
        &self,
        recipient: &MixnetAddress,
        payload: Vec<u8>,
        reply_surbs: u16,
    ) -> Result<GatewayId, MixnetError> {
        let client = {
            let slots = self.slots.read().await;
            if slots.is_empty() {
                return Err(MixnetError::GatewayPoolEmpty);
            }
            let idx = self.select_index(slots.len());
            Arc::clone(&slots[idx].client)
        };
        let gw = client.gateway_id();
        client
            .send_anonymous(recipient, payload, reply_surbs)
            .await?;
        Ok(gw)
    }

    /// Send an anonymous packet through a specific gateway slot index (useful for
    /// pinning disjoint blind receive paths onto distinct gateways).
    pub async fn send_anonymous_via(
        &self,
        gateway_idx: usize,
        recipient: &MixnetAddress,
        payload: Vec<u8>,
        reply_surbs: u16,
    ) -> Result<GatewayId, MixnetError> {
        let client = {
            let slots = self.slots.read().await;
            if gateway_idx >= slots.len() {
                return Err(MixnetError::InvalidGatewayIndex {
                    index: gateway_idx,
                    pool_size: slots.len(),
                });
            }
            Arc::clone(&slots[gateway_idx].client)
        };
        let gw = client.gateway_id();
        client
            .send_anonymous(recipient, payload, reply_surbs)
            .await?;
        Ok(gw)
    }

    /// Receive the next payload arriving via any gateway's reply SURBs.
    pub async fn recv(&self) -> Result<Vec<u8>, MixnetError> {
        let mut rx = self.inbox_rx.lock().await;
        rx.recv().await.ok_or(MixnetError::ChannelClosed)
    }

    /// Make-Before-Break ephemeral rotation of gateway slot `index`:
    /// spawns a fresh client on a new gateway, starts pumping its inbox,
    /// swaps it into the slot, and closes the retired client.
    pub async fn rotate_gateway(
        &self,
        index: usize,
        new_gateway_hint: Option<GatewayId>,
    ) -> Result<GatewayId, MixnetError> {
        let new_client = self.backend.spawn_client(new_gateway_hint).await?;
        let new_gw = new_client.gateway_id();
        let new_pump = spawn_inbox_pump(Arc::clone(&new_client), self.inbox_tx.clone());

        let old_slot = {
            let mut slots = self.slots.write().await;
            if index >= slots.len() {
                new_pump.abort();
                let _ = new_client.close().await;
                return Err(MixnetError::InvalidGatewayIndex {
                    index,
                    pool_size: slots.len(),
                });
            }
            std::mem::replace(
                &mut slots[index],
                GatewaySlot {
                    client: new_client,
                    pump: new_pump,
                },
            )
        };

        let _ = old_slot.client.close().await;
        old_slot.pump.abort();
        Ok(new_gw)
    }

    /// Gracefully close all gateway clients and stop inbox pump tasks.
    pub async fn shutdown(&self) {
        let old_slots = {
            let mut slots = self.slots.write().await;
            std::mem::take(&mut *slots)
        };
        for slot in old_slots {
            let _ = slot.client.close().await;
            slot.pump.abort();
        }
    }

    fn select_index(&self, pool_size: usize) -> usize {
        match self.strategy {
            GatewaySelectionStrategy::RoundRobin => {
                self.rr_cursor.fetch_add(1, Ordering::Relaxed) % pool_size
            }
            GatewaySelectionStrategy::Random { .. } => match self.rng.lock() {
                Ok(mut rng) => rng.gen_range(0..pool_size),
                Err(_) => self.rr_cursor.fetch_add(1, Ordering::Relaxed) % pool_size,
            },
        }
    }
}

fn spawn_inbox_pump(client: Arc<dyn MixnetClient>, tx: mpsc::Sender<Vec<u8>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let gw = client.gateway_id();
        loop {
            match client.recv().await {
                Ok(payload) => {
                    if tx.send(payload).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    debug!(gateway = %gw, error = %err, "gateway inbox pump stopped");
                    break;
                }
            }
        }
    })
}
