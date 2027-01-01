//! Application-agnostic multiplexed TCP tunneling (`expose` & `forward`) built on [`nym_blind_sdk`].

use std::collections::HashSet;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Args;
use nym_blind_sdk::mux::{
    proxy_tcp_and_mux, MuxConfig, MuxSession, DEFAULT_MAX_CONCURRENT_STREAMS, MAX_MUX_PAYLOAD,
};
use nym_blind_sdk::{
    BlindNode, IdentityKeypair, NymMixnetMode, RecoveryProfile, RelayId, DEFAULT_RENDEZVOUS_K,
};
use rand::rngs::OsRng;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore};
use tracing::{debug, info, warn};

use crate::commands::{
    apply_cli_topologies, format_short_relays, keepalive_from_secs, load_cli_grace_topology,
    load_cli_topology, CliRecoveryProfile, ProfileKind, DEFAULT_KEEPALIVE_SECS,
};
use crate::keyfile::{load_identity, parse_peer_id_hex};

/// Default maximum concurrent blind sessions accepted by `expose` (anti-DoS bound).
const DEFAULT_MAX_SESSIONS: usize = 16;

#[derive(Debug, Args)]
pub struct ExposeArgs {
    /// Local TCP service address to expose anonymously (e.g. `127.0.0.1:8080` or `127.0.0.1:22`).
    #[arg(long)]
    pub target: String,
    /// Path to service's Ed25519 JSON keyfile (generates an ephemeral identity if omitted).
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Path to M-of-N signed epoch topology manifest JSON.
    #[arg(
        long,
        required_unless_present = "unsigned_topology",
        conflicts_with = "unsigned_topology"
    )]
    pub topology: Option<PathBuf>,
    /// Path to an unsigned epoch topology JSON snapshot (`epoch_id`, `epoch_seed`, `relays`).
    #[arg(long = "unsigned-topology")]
    pub unsigned_topology: Option<PathBuf>,
    /// Optional signed topology accepted as the grace epoch during cutover.
    #[arg(long = "grace-topology")]
    pub grace_topology: Option<PathBuf>,
    /// Optional unsigned topology accepted as the grace epoch during cutover.
    #[arg(long = "grace-unsigned-topology", conflicts_with = "grace_topology")]
    pub grace_unsigned_topology: Option<PathBuf>,
    /// Unix timestamp after which the grace topology is ignored.
    #[arg(long = "grace-until")]
    pub grace_until: Option<u64>,
    /// Optional pinned trusted authority pubkey hex (repeatable).
    #[arg(long = "trust-authority")]
    pub trust_authorities: Vec<String>,
    /// Minimum required quorum when `--trust-authority` is set.
    #[arg(long)]
    pub min_threshold: Option<usize>,
    /// Traffic shaping profile advertised for incoming sessions.
    #[arg(long, value_enum, default_value_t = ProfileKind::ElasticBulk)]
    pub profile: ProfileKind,
    /// Frame pacing interval in ms when `--profile constant-rate` is selected.
    #[arg(long, default_value_t = 250)]
    pub interval_ms: u32,
    /// Tail-latency & loss-recovery profile (`standard`/`none`, `interactive`, `constant-rate-cover-fec`/`cover-fec`).
    #[arg(long, value_enum, default_value_t = CliRecoveryProfile::Standard)]
    pub recovery: CliRecoveryProfile,
    /// Maximum concurrent multiplexed TCP streams per client `BlindStream` (anti-DoS).
    #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_STREAMS)]
    pub max_streams: usize,
    /// Maximum concurrent client `BlindStream` sessions served simultaneously (anti-DoS).
    #[arg(long, default_value_t = DEFAULT_MAX_SESSIONS)]
    pub max_sessions: usize,
    /// Seconds of silence after which an idle connection asks the peer for a sign of life.
    /// Without an answer it ends. `0` turns this off.
    #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_KEEPALIVE_SECS)]
    pub keepalive: u64,
    /// Number of parallel Nym gateway clients. In `nym-default`, each one sends about
    /// 1.1 Mbit/s all the time.
    #[arg(long, default_value_t = 1)]
    pub gateways: usize,
    /// Physical Nym Sphinx SURBs minted per logical frame.
    #[arg(long, default_value_t = 1)]
    pub surbs_per_frame: u16,
    /// Optional preferred Nym gateway base58 identity.
    #[arg(long)]
    pub gateway: Option<String>,
}

#[derive(Debug, Args)]
pub struct ForwardArgs {
    /// Remote exposed service's 64-char hex Ed25519 PeerId.
    #[arg(long)]
    pub peer: String,
    /// Local TCP listen address to bind (e.g. `127.0.0.1:9090`).
    #[arg(long)]
    pub bind: SocketAddr,
    /// Path to client's Ed25519 JSON keyfile (generates an ephemeral identity if omitted).
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Path to M-of-N signed epoch topology manifest JSON.
    #[arg(
        long,
        required_unless_present = "unsigned_topology",
        conflicts_with = "unsigned_topology"
    )]
    pub topology: Option<PathBuf>,
    /// Path to an unsigned epoch topology JSON snapshot (`epoch_id`, `epoch_seed`, `relays`).
    #[arg(long = "unsigned-topology")]
    pub unsigned_topology: Option<PathBuf>,
    /// Optional signed topology accepted as the grace epoch during cutover.
    #[arg(long = "grace-topology")]
    pub grace_topology: Option<PathBuf>,
    /// Optional unsigned topology accepted as the grace epoch during cutover.
    #[arg(long = "grace-unsigned-topology", conflicts_with = "grace_topology")]
    pub grace_unsigned_topology: Option<PathBuf>,
    /// Unix timestamp after which the grace topology is ignored.
    #[arg(long = "grace-until")]
    pub grace_until: Option<u64>,
    /// Optional pinned trusted authority pubkey hex (repeatable).
    #[arg(long = "trust-authority")]
    pub trust_authorities: Vec<String>,
    /// Minimum required quorum when `--trust-authority` is set.
    #[arg(long)]
    pub min_threshold: Option<usize>,
    /// Traffic shaping profile for the blind tunnel.
    #[arg(long, value_enum, default_value_t = ProfileKind::ElasticBulk)]
    pub profile: ProfileKind,
    /// Frame pacing interval in ms when `--profile constant-rate` is selected.
    #[arg(long, default_value_t = 250)]
    pub interval_ms: u32,
    /// Tail-latency & loss-recovery profile (`standard`/`none`, `interactive`, `constant-rate-cover-fec`/`cover-fec`).
    #[arg(long, value_enum, default_value_t = CliRecoveryProfile::Standard)]
    pub recovery: CliRecoveryProfile,
    /// Automatically deposit encrypted `WakeCapsule` across `k = 3` HRW nodes if peer is offline.
    #[arg(long)]
    pub enable_wake: bool,
    /// Maximum concurrent multiplexed TCP streams over the shared `BlindStream` (anti-DoS).
    #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_STREAMS)]
    pub max_streams: usize,
    /// Seconds of silence after which an idle connection asks the peer for a sign of life.
    /// Without an answer it ends. `0` turns this off.
    #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_KEEPALIVE_SECS)]
    pub keepalive: u64,
    /// Number of parallel Nym gateway clients. In `nym-default`, each one sends about
    /// 1.1 Mbit/s all the time.
    #[arg(long, default_value_t = 1)]
    pub gateways: usize,
    /// Physical Nym Sphinx SURBs minted per logical frame.
    #[arg(long, default_value_t = 1)]
    pub surbs_per_frame: u16,
    /// Optional preferred Nym gateway base58 identity.
    #[arg(long)]
    pub gateway: Option<String>,
}

/// Run `nym-blind expose`: accept mutually anonymous `BlindStream`s and multiplex every
/// incoming logical stream bidirectionally to `--target`.
pub async fn cmd_expose(args: ExposeArgs, nym_mode: NymMixnetMode) -> Result<(), String> {
    let identity = match args.key {
        Some(ref path) => load_identity(path).map_err(|e| e.to_string())?,
        None => IdentityKeypair::generate(&mut OsRng),
    };
    let loaded = load_cli_topology(
        args.topology.as_ref(),
        args.unsigned_topology.as_ref(),
        &args.trust_authorities,
        args.min_threshold,
    )?;
    let topology = loaded.topology;
    let grace = load_cli_grace_topology(
        args.grace_topology.as_ref(),
        args.grace_unsigned_topology.as_ref(),
        &args.trust_authorities,
        args.min_threshold,
        topology.epoch_id(),
    )?;

    let (blinded, hrw_nodes) = topology
        .rendezvous_nodes(&identity.peer_id(), DEFAULT_RENDEZVOUS_K)
        .map_err(|e| format!("HRW derivation failed: {e}"))?;

    let recovery_profile = RecoveryProfile::from(args.recovery);
    if loaded.signed {
        println!("BlindTunnel EXPOSE verified M-of-N EpochTopology (live Nym mixnet):");
    } else {
        println!("BlindTunnel EXPOSE loaded unsigned EpochTopology (live Nym mixnet):");
    }
    println!("  NymMode        : {nym_mode}");
    println!("  Recovery       : {recovery_profile}");
    println!("  Target         : {}", args.target);
    println!("  Epoch          : {}", topology.epoch_id());
    if let Some(ref grace_topo) = grace {
        println!("  Grace Epoch    : {}", grace_topo.epoch_id());
    }
    println!("  Relays         : {}", topology.len());
    println!("  PeerId         : {}", identity.peer_id());
    println!("  BlindedPeerId  : {blinded}");
    println!(
        "  Max Sessions   : {} (max {} streams/session)",
        args.max_sessions.max(1),
        args.max_streams.max(1)
    );
    println!("  HRW k=3 Nodes  :");
    for (idx, node) in hrw_nodes.iter().enumerate() {
        println!("    [{}] {:.12}..", idx + 1, node.relay_id);
    }
    let _ = std::io::stdout().flush();

    let node = apply_cli_topologies(
        BlindNode::builder().identity(identity),
        loaded.signed,
        topology,
        grace,
        args.grace_until,
    )
    .nym_mode(nym_mode)
    .traffic_profile(args.profile.to_wire_profile(args.interval_ms))
    .recovery_profile(recovery_profile)
    .keepalive(keepalive_from_secs(args.keepalive))
    .gateways(args.gateways)
    .surbs_per_frame(args.surbs_per_frame)
    .preferred_gateway(args.gateway)
    .build()
    .await
    .map_err(|e| format!("failed creating BlindNode on Nym mixnet: {e}"))?;

    let mut listener = node
        .listen()
        .await
        .map_err(|e| format!("failed opening k=3 HRW intro slots: {e}"))?;

    println!(
        "EXPOSING {} anonymously as PeerId {}",
        args.target,
        node.peer_id()
    );
    let _ = std::io::stdout().flush();

    let session_limit = Arc::new(Semaphore::new(args.max_sessions.max(1)));
    let mux_cfg = MuxConfig {
        max_concurrent_streams: args.max_streams.max(1),
        max_frame_payload: MAX_MUX_PAYLOAD,
    };
    let target = Arc::new(args.target);
    let mut active_sessions: Vec<MuxSession> = Vec::new();
    let mut session_tasks = tokio::task::JoinSet::new();
    let mut conn_seq = 0u64;
    let shutdown = crate::cli_util::wait_shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                println!("Shutdown signal received; tearing down exposed blind tunnel...");
                let _ = std::io::stdout().flush();
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok(stream) => {
                        let Ok(permit) = Arc::clone(&session_limit).try_acquire_owned() else {
                            warn!("max concurrent blind tunnel sessions reached; dropping new session");
                            drop(stream);
                            continue;
                        };
                        conn_seq += 1;
                        let tx = stream.tx_relays();
                        let rx = stream.rx_relays();
                        let tx_set: HashSet<RelayId> = tx.iter().copied().collect();
                        let rx_set: HashSet<RelayId> = rx.iter().copied().collect();
                        println!(
                            "Accepted BlindTunnel session #{conn_seq} from peer={} (tx={}, rx={}, disjoint={})",
                            stream.remote_peer_id(),
                            format_short_relays(&tx),
                            format_short_relays(&rx),
                            tx_set.is_disjoint(&rx_set),
                        );
                        let _ = std::io::stdout().flush();

                        let (mux_sess, mut acceptor) = MuxSession::spawn_server(stream, mux_cfg);
                        active_sessions.retain(|s| !s.is_closed());
                        active_sessions.push(mux_sess);

                        let target_addr = Arc::clone(&target);
                        session_tasks.spawn(async move {
                            let _permit = permit;
                            let mut stream_tasks = tokio::task::JoinSet::new();
                            while let Some(mut mux_stream) = acceptor.accept().await {
                                let sid = mux_stream.stream_id();
                                let t_addr = Arc::clone(&target_addr);
                                stream_tasks.spawn(async move {
                                    match TcpStream::connect(t_addr.as_str()).await {
                                        Ok(tcp) => {
                                            let _ = tcp.set_nodelay(true);
                                            match proxy_tcp_and_mux(tcp, mux_stream).await {
                                                Ok((up, down)) => {
                                                    debug!(session = conn_seq, stream_id = sid, up, down, "proxied stream completed");
                                                }
                                                Err(err) => {
                                                    debug!(session = conn_seq, stream_id = sid, error = %err, "proxied stream ended with error");
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            warn!(session = conn_seq, stream_id = sid, error = %err, "failed connecting to local target");
                                            mux_stream.reset().await;
                                        }
                                    }
                                });
                            }
                            while stream_tasks.join_next().await.is_some() {}
                            info!(session = conn_seq, "blind tunnel session ended");
                        });
                    }
                    Err(e) => {
                        return Err(format!("listener accept error: {e}"));
                    }
                }
            }
        }
    }

    within_teardown_limit(async move {
        let mut closing = tokio::task::JoinSet::new();
        for sess in active_sessions {
            closing.spawn(async move { sess.go_away().await });
        }
        while closing.join_next().await.is_some() {}
        session_tasks.abort_all();
        drop(listener);
        let _ = node.shutdown().await;
    })
    .await;
    Ok(())
}

/// Run `nym-blind forward`: dial remote `PeerId` once over live Nym, bind local TCP `--bind`,
/// and multiplex every local TCP connection over the shared long-lived `BlindStream`.
pub async fn cmd_forward(args: ForwardArgs, nym_mode: NymMixnetMode) -> Result<(), String> {
    let remote_peer = parse_peer_id_hex(&args.peer).map_err(|e| e.to_string())?;
    let identity = match args.key {
        Some(ref path) => load_identity(path).map_err(|e| e.to_string())?,
        None => IdentityKeypair::generate(&mut OsRng),
    };
    let loaded = load_cli_topology(
        args.topology.as_ref(),
        args.unsigned_topology.as_ref(),
        &args.trust_authorities,
        args.min_threshold,
    )?;
    let topology = loaded.topology;
    let grace = load_cli_grace_topology(
        args.grace_topology.as_ref(),
        args.grace_unsigned_topology.as_ref(),
        &args.trust_authorities,
        args.min_threshold,
        topology.epoch_id(),
    )?;

    let (blinded, hrw_nodes) = topology
        .rendezvous_nodes(&remote_peer, DEFAULT_RENDEZVOUS_K)
        .map_err(|e| format!("HRW derivation failed: {e}"))?;

    let recovery_profile = RecoveryProfile::from(args.recovery);
    println!("BlindTunnel FORWARD -> Remote Peer (live Nym mixnet):");
    println!("  NymMode        : {nym_mode}");
    println!("  Recovery       : {recovery_profile}");
    println!("  Bind           : {}", args.bind);
    println!("  Local PeerId   : {}", identity.peer_id());
    println!("  Remote PeerId  : {remote_peer}");
    println!("  Epoch          : {}", topology.epoch_id());
    if let Some(ref grace_topo) = grace {
        println!("  Grace Epoch    : {}", grace_topo.epoch_id());
    }
    println!("  BlindedPeerId  : {blinded}");
    println!(
        "  HRW k=3 Nodes  : {}",
        hrw_nodes
            .iter()
            .map(|r| format!("{:.12}..", r.relay_id))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = std::io::stdout().flush();

    let node = Arc::new(
        apply_cli_topologies(
            BlindNode::builder().identity(identity),
            loaded.signed,
            topology,
            grace,
            args.grace_until,
        )
        .nym_mode(nym_mode)
        .traffic_profile(args.profile.to_wire_profile(args.interval_ms))
        .recovery_profile(recovery_profile)
        .enable_wake_capsule(args.enable_wake)
        .keepalive(keepalive_from_secs(args.keepalive))
        .gateways(args.gateways)
        .surbs_per_frame(args.surbs_per_frame)
        .preferred_gateway(args.gateway)
        .build()
        .await
        .map_err(|e| format!("failed creating BlindNode on Nym mixnet: {e}"))?,
    );

    let mux_cfg = MuxConfig {
        max_concurrent_streams: args.max_streams.max(1),
        max_frame_payload: MAX_MUX_PAYLOAD,
    };

    let initial_stream = node
        .dial(remote_peer)
        .await
        .map_err(|e| format!("initial blind tunnel dial failed: {e}"))?;
    let tx = initial_stream.tx_relays();
    let rx = initial_stream.rx_relays();
    let tx_set: HashSet<RelayId> = tx.iter().copied().collect();
    let rx_set: HashSet<RelayId> = rx.iter().copied().collect();
    if !tx_set.is_disjoint(&rx_set) {
        return Err("split-path invariant violated on forward tunnel".to_string());
    }
    println!(
        "Tunnel ESTABLISHED via Noise_IK + disjoint blind paths (Tx={}, Rx={}, Tx ∩ Rx = ∅)",
        format_short_relays(&tx),
        format_short_relays(&rx)
    );
    let _ = std::io::stdout().flush();

    let initial_mux = MuxSession::spawn_client(initial_stream, mux_cfg);
    let current_mux: Arc<RwLock<Option<MuxSession>>> = Arc::new(RwLock::new(Some(initial_mux)));

    let tcp_listener = TcpListener::bind(args.bind)
        .await
        .map_err(|e| format!("failed binding local TCP port {}: {e}", args.bind))?;
    let bound_addr = tcp_listener
        .local_addr()
        .map_err(|e| format!("failed reading bound local address: {e}"))?;
    println!("FORWARDING {bound_addr} -> {remote_peer} (multiplexed over live Nym)");
    let _ = std::io::stdout().flush();

    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let sup_node = Arc::clone(&node);
    let sup_mux = Arc::clone(&current_mux);
    let supervisor = tokio::spawn(async move {
        let mut backoff = Duration::from_secs(2);
        loop {
            let active = sup_mux.read().await.clone();
            if let Some(sess) = active {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = sess.closed() => {
                        warn!("blind tunnel session closed; scheduling automatic reconnect");
                        *sup_mux.write().await = None;
                    }
                }
            }
            if *stop_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = stop_rx.changed() => break,
                res = sup_node.dial(remote_peer) => {
                    match res {
                        Ok(stream) => {
                            let tx = stream.tx_relays();
                            let rx = stream.rx_relays();
                            println!(
                                "Tunnel RECONNECTED (Tx={}, Rx={})",
                                format_short_relays(&tx),
                                format_short_relays(&rx)
                            );
                            let _ = std::io::stdout().flush();
                            *sup_mux.write().await = Some(MuxSession::spawn_client(stream, mux_cfg));
                            backoff = Duration::from_secs(2);
                        }
                        Err(err) => {
                            warn!(error = %err, backoff_secs = backoff.as_secs(), "tunnel reconnect failed; backing off");
                            tokio::select! {
                                _ = stop_rx.changed() => break,
                                _ = tokio::time::sleep(backoff) => {}
                            }
                            backoff = (backoff * 2).min(Duration::from_secs(30));
                        }
                    }
                }
            }
        }
    });

    let mut proxy_tasks = tokio::task::JoinSet::new();
    let mut tcp_seq = 0u64;
    let shutdown = crate::cli_util::wait_shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                println!("Shutdown signal received; closing blind forward tunnel...");
                let _ = std::io::stdout().flush();
                break;
            }
            accept_res = tcp_listener.accept() => {
                match accept_res {
                    Ok((tcp, _peer_addr)) => {
                        let _ = tcp.set_nodelay(true);
                        tcp_seq += 1;
                        let mux_opt = current_mux.read().await.clone();
                        let Some(mux_sess) = mux_opt.filter(|m| !m.is_closed()) else {
                            warn!(conn = tcp_seq, "tunnel currently reconnecting; rejecting local TCP connection");
                            drop(tcp);
                            continue;
                        };
                        proxy_tasks.spawn(async move {
                            match mux_sess.open_stream().await {
                                Ok(mux_stream) => {
                                    let sid = mux_stream.stream_id();
                                    match proxy_tcp_and_mux(tcp, mux_stream).await {
                                        Ok((up, down)) => {
                                            debug!(conn = tcp_seq, stream_id = sid, up, down, "forwarded TCP connection finished");
                                        }
                                        Err(err) => {
                                            debug!(conn = tcp_seq, stream_id = sid, error = %err, "forwarded TCP connection error");
                                        }
                                    }
                                }
                                Err(err) => {
                                    warn!(conn = tcp_seq, error = %err, "failed opening multiplexed stream");
                                }
                            }
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "local TCP accept error");
                    }
                }
            }
        }
    }

    within_teardown_limit(async move {
        let _ = stop_tx.send(true);
        if let Some(sess) = current_mux.write().await.take() {
            sess.go_away().await;
        }
        proxy_tasks.abort_all();
        let _ = supervisor.await;

        if let Ok(owned_node) = Arc::try_unwrap(node) {
            let _ = owned_node.shutdown().await;
        }
    })
    .await;
    Ok(())
}

/// Longest time a tunnel command may take to exit after a shutdown signal.
const TEARDOWN_LIMIT: Duration = Duration::from_secs(20);

/// Close politely, but never let an unreachable peer, relay or gateway block the exit.
async fn within_teardown_limit(teardown: impl std::future::Future<Output = ()>) {
    if tokio::time::timeout(TEARDOWN_LIMIT, teardown)
        .await
        .is_err()
    {
        warn!("some connections did not close in time; exiting anyway");
    }
}
