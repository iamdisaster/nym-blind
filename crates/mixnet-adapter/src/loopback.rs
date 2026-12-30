//! In-process mixnet used by local tests.
//!
//! This backend preserves the same [`MixnetClient`] / [`BlindRelayEndpoint`]
//! blindness split as the live Nym adapter: relays receive only payloads plus
//! opaque single-use [`ReplySurb`]s, never a client address.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use core_crypto::RelayId;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::sync::mpsc;

use crate::error::MixnetError;
use crate::traits::{BlindRelayEndpoint, MixnetBackend, MixnetClient};
use crate::types::{BlindInboundPacket, GatewayId, MixnetAddress, ReplySurb};

const INBOX_CAPACITY: usize = 1024;
const MAX_LOGICAL_SURBS_PER_PACKET: u16 = 256;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SurbKey {
    tag: [u8; 16],
    seq: u32,
}

struct ClientSlot {
    inbox: mpsc::Sender<Vec<u8>>,
    closed: AtomicBool,
}

struct LoopbackInner {
    next_client_id: AtomicU64,
    next_surb_seq: AtomicU64,
    relays: Mutex<HashMap<String, mpsc::Sender<BlindInboundPacket>>>,
    clients: Mutex<HashMap<u64, Arc<ClientSlot>>>,
    surbs: Mutex<HashMap<SurbKey, u64>>,
}

/// Shared in-process mixnet fabric for local relay and transport tests.
#[derive(Clone)]
pub struct LoopbackMixnet {
    inner: Arc<LoopbackInner>,
}

impl fmt::Debug for LoopbackMixnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackMixnet").finish_non_exhaustive()
    }
}

impl Default for LoopbackMixnet {
    fn default() -> Self {
        Self::new()
    }
}

impl LoopbackMixnet {
    /// Create an empty loopback mixnet.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(LoopbackInner {
                next_client_id: AtomicU64::new(1),
                next_surb_seq: AtomicU64::new(1),
                relays: Mutex::new(HashMap::new()),
                clients: Mutex::new(HashMap::new()),
                surbs: Mutex::new(HashMap::new()),
            }),
        }
    }

    fn lock_relays(
        &self,
    ) -> Result<
        std::sync::MutexGuard<'_, HashMap<String, mpsc::Sender<BlindInboundPacket>>>,
        MixnetError,
    > {
        self.inner
            .relays
            .lock()
            .map_err(|_| MixnetError::Backend("loopback relay map poisoned".to_string()))
    }

    fn lock_clients(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<u64, Arc<ClientSlot>>>, MixnetError> {
        self.inner
            .clients
            .lock()
            .map_err(|_| MixnetError::Backend("loopback client map poisoned".to_string()))
    }

    fn lock_surbs(&self) -> Result<std::sync::MutexGuard<'_, HashMap<SurbKey, u64>>, MixnetError> {
        self.inner
            .surbs
            .lock()
            .map_err(|_| MixnetError::Backend("loopback SURB map poisoned".to_string()))
    }
}

struct LoopbackClient {
    mixnet: LoopbackMixnet,
    client_id: u64,
    gateway_id: GatewayId,
    inbox_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    closed: AtomicBool,
}

impl fmt::Debug for LoopbackClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackClient")
            .field("client_id", &self.client_id)
            .field("gateway_id", &self.gateway_id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl MixnetClient for LoopbackClient {
    fn gateway_id(&self) -> GatewayId {
        self.gateway_id
    }

    async fn send_anonymous(
        &self,
        recipient: &MixnetAddress,
        payload: Vec<u8>,
        reply_surbs: u16,
    ) -> Result<(), MixnetError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(MixnetError::EndpointDisconnected);
        }
        if reply_surbs > MAX_LOGICAL_SURBS_PER_PACKET {
            return Err(MixnetError::SurbBatchTooLarge {
                requested: reply_surbs,
                max: MAX_LOGICAL_SURBS_PER_PACKET,
            });
        }

        let relay_tx = {
            let relays = self.mixnet.lock_relays()?;
            relays
                .get(recipient.as_str())
                .cloned()
                .ok_or_else(|| MixnetError::UnknownEndpoint(recipient.clone()))?
        };

        let mut minted = Vec::with_capacity(usize::from(reply_surbs));
        if reply_surbs > 0 {
            let mut surbs = self.mixnet.lock_surbs()?;
            for _ in 0..reply_surbs {
                let mut tag = [0u8; 16];
                OsRng.fill_bytes(&mut tag);
                let seq = self
                    .mixnet
                    .inner
                    .next_surb_seq
                    .fetch_add(1, Ordering::Relaxed) as u32;
                let key = SurbKey { tag, seq };
                surbs.insert(key, self.client_id);
                minted.push(ReplySurb::from_nym_tag(tag, seq));
            }
        }

        relay_tx
            .send(BlindInboundPacket {
                payload,
                reply_surbs: minted,
            })
            .await
            .map_err(|_| MixnetError::UnknownEndpoint(recipient.clone()))
    }

    async fn recv(&self) -> Result<Vec<u8>, MixnetError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(MixnetError::EndpointDisconnected);
        }
        let mut rx = self.inbox_rx.lock().await;
        rx.recv().await.ok_or(MixnetError::ChannelClosed)
    }

    async fn close(&self) -> Result<(), MixnetError> {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut clients) = self.mixnet.inner.clients.lock() {
            if let Some(slot) = clients.get(&self.client_id) {
                slot.closed.store(true, Ordering::Release);
            }
            clients.remove(&self.client_id);
        }
        Ok(())
    }
}

struct LoopbackRelayEndpoint {
    mixnet: LoopbackMixnet,
    relay_address: MixnetAddress,
    inbox_rx: tokio::sync::Mutex<mpsc::Receiver<BlindInboundPacket>>,
}

impl fmt::Debug for LoopbackRelayEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackRelayEndpoint")
            .field("relay_address", &self.relay_address)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl BlindRelayEndpoint for LoopbackRelayEndpoint {
    fn relay_address(&self) -> MixnetAddress {
        self.relay_address.clone()
    }

    async fn recv_blind(&self) -> Result<BlindInboundPacket, MixnetError> {
        let mut rx = self.inbox_rx.lock().await;
        rx.recv().await.ok_or(MixnetError::ChannelClosed)
    }

    async fn reply_with_surb(&self, surb: ReplySurb, payload: Vec<u8>) -> Result<(), MixnetError> {
        let key = SurbKey {
            tag: surb.nym_tag(),
            seq: surb.seq(),
        };
        let client_id = {
            let mut surbs = self.mixnet.lock_surbs()?;
            surbs.remove(&key).ok_or(MixnetError::SurbAlreadyUsed)?
        };
        let slot = {
            let clients = self.mixnet.lock_clients()?;
            clients
                .get(&client_id)
                .cloned()
                .ok_or(MixnetError::EndpointDisconnected)?
        };
        if slot.closed.load(Ordering::Acquire) {
            return Err(MixnetError::EndpointDisconnected);
        }
        slot.inbox
            .send(payload)
            .await
            .map_err(|_| MixnetError::EndpointDisconnected)
    }
}

#[async_trait]
impl MixnetBackend for LoopbackMixnet {
    async fn spawn_client(
        &self,
        gateway_hint: Option<GatewayId>,
    ) -> Result<Arc<dyn MixnetClient>, MixnetError> {
        let client_id = self.inner.next_client_id.fetch_add(1, Ordering::Relaxed);
        let gateway_id = gateway_hint.unwrap_or_else(|| GatewayId::new(client_id));
        let (inbox_tx, inbox_rx) = mpsc::channel(INBOX_CAPACITY);
        let slot = Arc::new(ClientSlot {
            inbox: inbox_tx,
            closed: AtomicBool::new(false),
        });
        self.lock_clients()?.insert(client_id, slot);
        Ok(Arc::new(LoopbackClient {
            mixnet: self.clone(),
            client_id,
            gateway_id,
            inbox_rx: tokio::sync::Mutex::new(inbox_rx),
            closed: AtomicBool::new(false),
        }))
    }

    async fn spawn_relay_endpoint(
        &self,
        relay_id: RelayId,
    ) -> Result<Arc<dyn BlindRelayEndpoint>, MixnetError> {
        let relay_address = MixnetAddress::new(format!("loopback:{relay_id}"));
        let (inbox_tx, inbox_rx) = mpsc::channel(INBOX_CAPACITY);
        {
            let mut relays = self.lock_relays()?;
            if relays.contains_key(relay_address.as_str()) {
                return Err(MixnetError::Backend(format!(
                    "loopback relay {relay_id} already spawned"
                )));
            }
            relays.insert(relay_address.as_str().to_string(), inbox_tx);
        }
        Ok(Arc::new(LoopbackRelayEndpoint {
            mixnet: self.clone(),
            relay_address,
            inbox_rx: tokio::sync::Mutex::new(inbox_rx),
        }))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn loopback_delivers_anonymous_payload_and_surb_reply() {
        let mixnet = LoopbackMixnet::new();
        let relay_id = RelayId::from_bytes([0x42; 32]);
        let relay = mixnet.spawn_relay_endpoint(relay_id).await.expect("relay");
        let client = mixnet.spawn_client(None).await.expect("client");

        client
            .send_anonymous(&relay.relay_address(), b"hello-loopback".to_vec(), 1)
            .await
            .expect("send");
        let packet = relay.recv_blind().await.expect("recv_blind");
        assert_eq!(packet.payload, b"hello-loopback");
        assert_eq!(packet.reply_surbs.len(), 1);
        let surb = packet.reply_surbs.into_iter().next().expect("surb");
        relay
            .reply_with_surb(surb, b"ack".to_vec())
            .await
            .expect("reply");
        let ack = client.recv().await.expect("client recv");
        assert_eq!(ack, b"ack");
    }
}
