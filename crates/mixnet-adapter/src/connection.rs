//! One connection to the Nym mixnet, which comes back by itself when it is lost.
//!
//! `nym-sdk` closes its client for good when the gateway fails to take 20 packets in a row,
//! for example because the network was gone, or because the gateway ran the client out of
//! bandwidth. A new `nym-sdk` client then takes over with the same keys, the same gateway and
//! the same reply SURBs, all of which stay in memory here. It has the same Nym address, so open
//! channels and sessions go on. What was lost in between is sent again by the transport.

use std::convert::Infallible;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nym_sdk::mixnet::{
    AnonymousSenderTag, CombinedReplyStorage, EmptyReplyStorage, Ephemeral, InputMessage,
    MixnetClient as NymClient, MixnetClientBuilder, MixnetClientSender, MixnetClientStorage,
    MixnetMessageSender, ReconstructedMessage, ReplyStorageBackend, TransmissionLane,
};
use rand::Rng;
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{debug, info, warn};

use crate::error::MixnetError;
use crate::nym::{
    build_nym_debug_config, NymSdkBackendConfig, RELAY_MAX_SURB_THRESHOLD, RELAY_MIN_SURB_THRESHOLD,
};
use crate::relay_storage::{check_or_prepare_gateway_persistence, RelayPersistentStorage};

const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_MAX_ATTEMPTS: usize = 3;
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_RETRY_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_RETRY_PAUSE: Duration = Duration::from_secs(10);

/// How long a peer tries to come back only as the same client. The sessions of the transport end
/// after this much silence, so nothing is left to keep, and another gateway may work.
const KEEP_PEER_IDENTITY: Duration = Duration::from_secs(180);

/// A gateway can take a connection and still never deliver anything. When a new connection
/// brought nothing at all, and nothing arrived for this long, a peer stops going back to it.
///
/// Two silent connections in a row take a little less than [`KEEP_PEER_IDENTITY`].
const DEAF_AFTER: Duration = Duration::from_secs(170);

/// How often to look whether anything arrived.
const LISTEN_TICK: Duration = Duration::from_secs(5);
/// Each time that so many silent ticks have passed, a client sends a message to itself.
const CHECK_EVERY_TICKS: u32 = 4;
/// After this many silent ticks, no check came back either, so the connection is dead.
///
/// On an upload line with a quarter of the speed that the client wants, a check took up to
/// 58 seconds on live Nym. The sessions of the transport end after 180 seconds of silence.
const LOST_AFTER_TICKS: u32 = 18;
const CHECK_MESSAGE: &[u8] = b"nym-blind connection check";
/// A lane of its own, so that the check does not wait behind data.
const CHECK_LANE: TransmissionLane = TransmissionLane::ConnectionId(u64::MAX);

/// The reply SURBs of one client: the keys of those that it gave out, and those that it got.
/// All clones share them.
#[derive(Clone, Debug)]
pub(crate) struct SharedReplies(CombinedReplyStorage);

impl SharedReplies {
    pub(crate) fn for_relay() -> Self {
        Self(CombinedReplyStorage::new(
            RELAY_MIN_SURB_THRESHOLD,
            RELAY_MAX_SURB_THRESHOLD,
        ))
    }

    fn for_peer() -> Self {
        let stock = EmptyReplyStorage::default();
        Self(CombinedReplyStorage::new(
            stock.min_surb_threshold,
            stock.max_surb_threshold,
        ))
    }

    /// Reply SURBs of one peer that can carry an answer now. The client keeps the last
    /// [`RELAY_MIN_SURB_THRESHOLD`] to ask for more.
    pub(crate) fn usable(&self, tag: &AnonymousSenderTag) -> usize {
        let surbs = self.0.surbs_storage_ref();
        surbs
            .available_surbs(tag)
            .saturating_sub(surbs.min_surb_threshold())
    }
}

#[async_trait]
impl ReplyStorageBackend for SharedReplies {
    type StorageError = Infallible;

    async fn flush_surb_storage(&mut self, _: &CombinedReplyStorage) -> Result<(), Infallible> {
        Ok(())
    }

    async fn init_fresh(&mut self, _: &CombinedReplyStorage) -> Result<(), Infallible> {
        Ok(())
    }

    /// The running client drops what is too old by itself.
    async fn load_surb_storage(
        &self,
        _: OffsetDateTime,
    ) -> Result<CombinedReplyStorage, Infallible> {
        Ok(self.0.clone())
    }
}

/// Keys, gateway registration and reply SURBs, only in memory. All clones share them.
///
/// The SURB thresholds are set here because `nym-sdk` ignores those of its `DebugConfig` for
/// storage in memory, and keeps 20 SURBs in reserve. A relay needs a smaller reserve, so that
/// it can send short answers at once.
#[derive(Clone)]
pub(crate) struct MemoryStorage {
    inner: Ephemeral,
    replies: SharedReplies,
}

impl MemoryStorage {
    fn new(replies: SharedReplies) -> Self {
        Self {
            inner: Ephemeral::default(),
            replies,
        }
    }
}

impl MixnetClientStorage for MemoryStorage {
    type KeyStore = <Ephemeral as MixnetClientStorage>::KeyStore;
    type ReplyStore = SharedReplies;
    type CredentialStore = <Ephemeral as MixnetClientStorage>::CredentialStore;
    type GatewaysDetailsStore = <Ephemeral as MixnetClientStorage>::GatewaysDetailsStore;

    fn into_runtime_stores(
        self,
    ) -> (
        Self::ReplyStore,
        Self::CredentialStore,
        Self::GatewaysDetailsStore,
    ) {
        let (_, credentials, gateways) = self.inner.into_runtime_stores();
        (self.replies, credentials, gateways)
    }

    fn key_store(&self) -> &Self::KeyStore {
        self.inner.key_store()
    }

    fn reply_store(&self) -> &Self::ReplyStore {
        &self.replies
    }

    fn credential_store(&self) -> &Self::CredentialStore {
        self.inner.credential_store()
    }

    fn gateway_details_store(&self) -> &Self::GatewaysDetailsStore {
        self.inner.gateway_details_store()
    }
}

/// Who a client is on the mixnet. With the same identity it gets the same Nym address.
#[derive(Clone)]
enum Identity {
    Memory(MemoryStorage),
    Disk(RelayPersistentStorage),
}

/// Connects clients of one kind: peers, or relays.
#[derive(Clone)]
pub(crate) struct Connector {
    config: NymSdkBackendConfig,
    is_relay: bool,
}

/// A connected client, and what it needs to connect again.
pub(crate) struct Connection {
    pub(crate) client: NymClient,
    identity: Identity,
    connector: Connector,
}

impl Connector {
    pub(crate) fn new(config: NymSdkBackendConfig, is_relay: bool) -> Self {
        Self { config, is_relay }
    }

    /// Connect for the first time. Each attempt uses a new identity, unless it is on the disk.
    pub(crate) async fn connect(self) -> Result<Connection, MixnetError> {
        let mut last_err = MixnetError::Backend("failed connecting to Nym mixnet".to_string());
        for attempt in 1..=CONNECT_MAX_ATTEMPTS {
            let identity = self.new_identity().await?;
            match self.connect_as(&identity).await {
                Ok(client) => {
                    return Ok(Connection {
                        client,
                        identity,
                        connector: self,
                    })
                }
                Err(err) => {
                    warn!(attempt, error = %err, "could not connect to the Nym mixnet");
                    last_err = err;
                }
            }
        }
        Err(last_err)
    }

    async fn new_identity(&self) -> Result<Identity, MixnetError> {
        if !self.is_relay {
            return Ok(Identity::Memory(MemoryStorage::new(
                SharedReplies::for_peer(),
            )));
        }
        let Some(dir) = self.config.relay_storage_dir.as_deref() else {
            return Ok(Identity::Memory(MemoryStorage::new(
                SharedReplies::for_relay(),
            )));
        };
        check_or_prepare_gateway_persistence(
            dir,
            self.config.preferred_gateway_identity.as_deref(),
            self.config.rotate_relay_gateway,
            true,
        )
        .map_err(MixnetError::Backend)?;
        RelayPersistentStorage::open(dir)
            .await
            .map(Identity::Disk)
            .map_err(MixnetError::Backend)
    }

    async fn connect_as(&self, identity: &Identity) -> Result<NymClient, MixnetError> {
        let connecting = async {
            match identity.clone() {
                Identity::Memory(storage) => self.connect_with(storage).await,
                Identity::Disk(storage) => self.connect_with(storage).await,
            }
        };
        tokio::time::timeout(CONNECT_ATTEMPT_TIMEOUT, connecting)
            .await
            .unwrap_or_else(|_| {
                Err(MixnetError::Backend(format!(
                    "timed out connecting to Nym gateway after {}s",
                    CONNECT_ATTEMPT_TIMEOUT.as_secs()
                )))
            })
    }

    async fn connect_with<S>(&self, storage: S) -> Result<NymClient, MixnetError>
    where
        S: MixnetClientStorage + Clone + 'static,
        S::ReplyStore: Send + Sync,
        S::CredentialStore: Send + Sync,
        S::GatewaysDetailsStore: Send + Sync,
    {
        let debug_cfg = build_nym_debug_config(self.config.mixnet_mode, self.is_relay);
        let mut builder = MixnetClientBuilder::new_with_storage(storage).debug_config(debug_cfg);
        if let Some(gateway) = &self.config.preferred_gateway_identity {
            builder = builder.request_gateway(gateway.clone());
        }
        builder
            .build()
            .map_err(|e| MixnetError::Backend(format!("failed building nym client: {e}")))?
            .connect_to_mixnet()
            .await
            .map_err(|e| MixnetError::Backend(format!("failed connecting to Nym mixnet: {e}")))
    }
}

/// What is needed to connect again. Tests replace it, because it needs the live network.
#[async_trait]
trait Dial: Sync {
    type Identity: Clone + Send + Sync;
    type Client: Send;

    async fn new_identity(&self) -> Result<Self::Identity, MixnetError>;
    async fn connect_as(&self, identity: &Self::Identity) -> Result<Self::Client, MixnetError>;
}

#[async_trait]
impl Dial for Connector {
    type Identity = Identity;
    type Client = NymClient;

    async fn new_identity(&self) -> Result<Identity, MixnetError> {
        Connector::new_identity(self).await
    }

    async fn connect_as(&self, identity: &Identity) -> Result<NymClient, MixnetError> {
        Connector::connect_as(self, identity).await
    }
}

/// Connect again after a loss. `keep` is how long to come back only as `known`; without it, the
/// identity never changes. `deaf` means that `known` connects, but receives nothing.
async fn come_back<D: Dial>(
    dial: &D,
    known: &D::Identity,
    keep: Option<Duration>,
    deaf: bool,
) -> (D::Client, D::Identity) {
    let deaf = deaf && keep.is_some();
    retry(keep, |fresh| async move {
        if !deaf {
            // Also after a long time: if only the network was gone, this works at once.
            match dial.connect_as(known).await {
                Ok(client) => return Ok((client, known.clone())),
                Err(err) if !fresh => return Err(err),
                Err(_) => {}
            }
        }
        let identity = dial.new_identity().await?;
        let client = dial.connect_as(&identity).await?;
        Ok((client, identity))
    })
    .await
}

/// The way to send through a connection. Empty while it is lost.
#[derive(Clone)]
pub(crate) struct Outlet(Arc<Mutex<Option<MixnetClientSender>>>);

impl Outlet {
    pub(crate) fn sender(&self) -> Result<MixnetClientSender, MixnetError> {
        self.0
            .lock()
            .ok()
            .and_then(|sender| sender.clone())
            .ok_or_else(|| MixnetError::Backend("connecting to the Nym mixnet again".to_string()))
    }

    fn set(&self, sender: Option<MixnetClientSender>) {
        if let Ok(mut current) = self.0.lock() {
            *current = sender;
        }
    }
}

enum Ended {
    Closed,
    Lost,
}

/// When something last arrived, over all connections of one client.
struct Heard {
    last: Instant,
    on_this_connection: bool,
}

impl Heard {
    fn new() -> Self {
        Self {
            last: Instant::now(),
            on_this_connection: false,
        }
    }

    fn something(&mut self) {
        self.last = Instant::now();
        self.on_this_connection = true;
    }

    fn nothing_for_too_long(&self) -> bool {
        !self.on_this_connection && self.last.elapsed() >= DEAF_AFTER
    }
}

impl Connection {
    /// The SURBs that this client shares. They stay the same as long as its identity does, for
    /// a relay forever.
    pub(crate) fn replies(&self) -> SharedReplies {
        match &self.identity {
            Identity::Memory(storage) => storage.reply_store().clone(),
            Identity::Disk(storage) => storage.reply_store().clone(),
        }
    }

    pub(crate) fn outlet(&self) -> Outlet {
        Outlet(Arc::new(Mutex::new(Some(self.client.split_sender()))))
    }

    /// Put what arrives into `inbox`, until `closed` fires or nobody reads the inbox any more.
    /// `reconnected` runs each time the connection is back, before anything is sent over it.
    pub(crate) async fn serve<T>(
        mut self,
        outlet: Outlet,
        inbox: mpsc::Sender<T>,
        mut closed: oneshot::Receiver<()>,
        mut convert: impl FnMut(ReconstructedMessage) -> Option<T>,
        reconnected: impl Fn(),
    ) {
        let mut heard = Heard::new();
        loop {
            heard.on_this_connection = false;
            let ended = receive(
                &mut self.client,
                &inbox,
                &mut closed,
                &mut convert,
                &mut heard,
            )
            .await;
            outlet.set(None);
            let disconnect = self.client.disconnect();
            if matches!(ended, Ended::Closed) {
                disconnect.await;
                return;
            }
            warn!("the connection to the Nym mixnet was lost, connecting again");
            let _ = tokio::time::timeout(DISCONNECT_TIMEOUT, disconnect).await;

            let lost_at = Instant::now();
            let connector = &self.connector;
            let keep = (!connector.is_relay).then_some(KEEP_PEER_IDENTITY);
            let deaf = heard.nothing_for_too_long();
            if deaf && connector.is_relay {
                warn!("the gateway connects but delivers nothing; if this stays, the relay needs another gateway");
            } else if deaf {
                warn!("the gateway connects but delivers nothing, trying another one");
            }
            let back = come_back(connector, &self.identity, keep, deaf);
            let (client, identity) = tokio::select! {
                _ = &mut closed => return,
                back = back => back,
            };
            (self.client, self.identity) = (client, identity);
            reconnected();
            outlet.set(Some(self.client.split_sender()));
            info!(
                seconds = lost_at.elapsed().as_secs(),
                "connected to the Nym mixnet again"
            );
        }
    }
}

/// A phone that changes network can leave its connection behind without an error. What it sends
/// then goes nowhere, and the system notices only after many minutes.
///
/// Ticks are counted, not time: after a pause of the whole app, the first tick must not find
/// a check that had no chance to come back.
#[derive(Default)]
struct Silence(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Listen {
    Wait,
    Check,
    Lost,
}

impl Silence {
    fn broken(&mut self) {
        self.0 = 0;
    }

    fn tick(&mut self) -> Listen {
        self.0 += 1;
        match self.0 {
            LOST_AFTER_TICKS.. => Listen::Lost,
            ticks if ticks % CHECK_EVERY_TICKS == 0 => Listen::Check,
            _ => Listen::Wait,
        }
    }
}

fn send_to_itself(client: &NymClient) {
    let sender = client.split_sender();
    let check = InputMessage::new_regular(
        *client.nym_address(),
        CHECK_MESSAGE.to_vec(),
        CHECK_LANE,
        None,
    );
    // Sending may wait, and must not stop the receiving.
    tokio::spawn(async move {
        if let Err(err) = sender.send(check).await {
            debug!(error = %err, "could not check the connection");
        }
    });
}

async fn receive<T>(
    client: &mut NymClient,
    inbox: &mpsc::Sender<T>,
    closed: &mut oneshot::Receiver<()>,
    convert: &mut impl FnMut(ReconstructedMessage) -> Option<T>,
    heard: &mut Heard,
) -> Ended {
    let stopped = client.cancellation_token();
    let mut silence = Silence::default();
    let mut ticks = tokio::time::interval(LISTEN_TICK);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticks.reset();
    loop {
        let messages = tokio::select! {
            biased;
            _ = &mut *closed => return Ended::Closed,
            messages = client.wait_for_messages() => messages,
            _ = stopped.cancelled() => None,
            _ = ticks.tick() => match silence.tick() {
                Listen::Wait => continue,
                Listen::Check => {
                    send_to_itself(client);
                    continue;
                }
                Listen::Lost => {
                    debug!("nothing arrives from the Nym mixnet, not even the check");
                    None
                }
            },
        };
        let Some(messages) = messages else {
            return Ended::Lost;
        };
        silence.broken();
        heard.something();
        let messages = messages.into_iter().filter(|m| m.message != CHECK_MESSAGE);
        for message in messages.filter_map(&mut *convert) {
            if inbox.send(message).await.is_err() {
                return Ended::Closed;
            }
        }
    }
}

/// Call `connect` until it works, with longer and longer pauses. It gets `true` once `keep` has
/// passed, which means that it may come back as somebody else.
async fn retry<T, F, Fut>(keep: Option<Duration>, mut connect: F) -> T
where
    F: FnMut(bool) -> Fut,
    Fut: Future<Output = Result<T, MixnetError>>,
{
    let started = Instant::now();
    let mut pause = FIRST_RETRY_PAUSE;
    loop {
        let fresh = keep.is_some_and(|keep| started.elapsed() >= keep);
        match connect(fresh).await {
            Ok(connected) => return connected,
            Err(err) => debug!(error = %err, "still not connected to the Nym mixnet"),
        }
        // Many clients can lose their gateway at the same moment.
        let spread = rand::thread_rng().gen_range(0.75..1.25);
        tokio::time::sleep(pause.mul_f64(spread)).await;
        pause = (pause * 2).min(LONGEST_RETRY_PAUSE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn failure() -> MixnetError {
        MixnetError::Backend("no network".to_string())
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_comes_back_as_itself_and_only_later_as_somebody_else() {
        let calls = RefCell::new(Vec::new());
        let started = Instant::now();
        let fresh = retry(Some(KEEP_PEER_IDENTITY), |fresh| {
            calls.borrow_mut().push(started.elapsed());
            async move { fresh.then_some(fresh).ok_or_else(failure) }
        })
        .await;
        assert!(fresh);

        let calls = calls.into_inner();
        let (last, before) = calls.split_last().unwrap_or_else(|| panic!("no call"));
        assert!(*last >= KEEP_PEER_IDENTITY);
        assert!(before.iter().all(|at| *at < KEEP_PEER_IDENTITY));
        // Quick at first, and never a pause much longer than the longest one.
        assert!(calls[1] < Duration::from_secs(2), "{calls:?}");
        let longest = LONGEST_RETRY_PAUSE.mul_f64(1.25) + Duration::from_millis(10);
        assert!(calls.windows(2).all(|w| w[1] - w[0] <= longest));
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_never_gives_up_its_address() {
        let calls = RefCell::new(0);
        retry(None, |fresh| {
            assert!(!fresh);
            *calls.borrow_mut() += 1;
            let done = *calls.borrow() == 200;
            async move { done.then_some(()).ok_or_else(failure) }
        })
        .await;
    }

    /// Every connection works, but it depends on the identity whether anything arrives.
    struct Gateways {
        reachable: bool,
        made: std::sync::atomic::AtomicU32,
    }

    #[async_trait]
    impl Dial for Gateways {
        type Identity = u32;
        type Client = u32;

        async fn new_identity(&self) -> Result<u32, MixnetError> {
            use std::sync::atomic::Ordering::Relaxed;
            Ok(self.made.fetch_add(1, Relaxed) + 1)
        }

        async fn connect_as(&self, identity: &u32) -> Result<u32, MixnetError> {
            self.reachable.then_some(*identity).ok_or_else(failure)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_leaves_a_gateway_that_connects_but_delivers_nothing() {
        let gateways = Gateways {
            reachable: true,
            made: Default::default(),
        };
        let keep = Some(KEEP_PEER_IDENTITY);
        assert_eq!(come_back(&gateways, &0, keep, false).await, (0, 0));
        assert_eq!(come_back(&gateways, &0, keep, true).await, (1, 1));
        // A relay would lose its address, so it stays.
        assert_eq!(come_back(&gateways, &0, None, true).await, (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_connection_that_brought_nothing_makes_a_gateway_deaf() {
        let silent_connection = LISTEN_TICK * LOST_AFTER_TICKS;
        let mut heard = Heard::new();
        heard.something();

        // The line went dead after it had worked: first try the same gateway again.
        tokio::time::advance(silent_connection - LISTEN_TICK).await;
        assert!(!heard.nothing_for_too_long());

        // A whole second connection was silent as well.
        heard.on_this_connection = false;
        tokio::time::advance(silent_connection).await;
        assert!(heard.nothing_for_too_long());

        // A computer that slept for an hour finds its old connection dead. That says nothing
        // about the gateway.
        heard.something();
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert!(!heard.nothing_for_too_long());

        // A network that comes and goes does not count while the sessions may still live.
        heard.something();
        heard.on_this_connection = false;
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(!heard.nothing_for_too_long());
    }

    #[test]
    fn silence_is_checked_and_only_later_means_lost() {
        let mut silence = Silence::default();
        for tick in 1..LOST_AFTER_TICKS {
            let expected = match tick % CHECK_EVERY_TICKS {
                0 => Listen::Check,
                _ => Listen::Wait,
            };
            assert_eq!(silence.tick(), expected, "tick {tick}");
        }
        assert_eq!(silence.tick(), Listen::Lost);

        silence.broken();
        assert_eq!(silence.tick(), Listen::Wait);
    }

    #[test]
    fn a_slow_check_has_time_to_come_back_while_the_sessions_are_alive() {
        let lost_after = LISTEN_TICK * LOST_AFTER_TICKS;
        let first_check = LISTEN_TICK * CHECK_EVERY_TICKS;
        assert!(lost_after - first_check > Duration::from_secs(58));
        assert!(lost_after + CONNECT_ATTEMPT_TIMEOUT < KEEP_PEER_IDENTITY);
    }

    #[tokio::test]
    async fn the_next_client_finds_the_surbs_of_the_last_one() {
        let now = OffsetDateTime::now_utc();
        for replies in [SharedReplies::for_peer(), SharedReplies::for_relay()] {
            let storage = MemoryStorage::new(replies);
            let first = storage.clone().into_runtime_stores().0;
            let Ok(first) = first.load_surb_storage(now).await;
            let relay = nym_sdk::mixnet::Recipient::try_from_bytes([0u8; 96])
                .unwrap_or_else(|_| panic!("address"));
            let tag = nym_sdk::mixnet::AnonymousSenderTag::from([7u8; 16]);
            first.tags_storage().insert_new(&relay, tag);

            let second = storage.clone().into_runtime_stores().0;
            let Ok(second) = second.load_surb_storage(now).await;
            assert_eq!(second.tags_storage().try_get_existing(&relay), Some(tag));
            assert_eq!(
                first.surbs_storage().min_surb_threshold(),
                second.surbs_storage().min_surb_threshold()
            );
        }
        assert_eq!(
            SharedReplies::for_relay()
                .0
                .surbs_storage()
                .min_surb_threshold(),
            RELAY_MIN_SURB_THRESHOLD
        );
    }
}
