use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, ValueEnum};
use nym_blind_sdk::{
    load_unsigned_topology_json, verify_manifest_file, BlindNode, BlindNodeBuilder, BlindStream,
    EpochTopology, IdentityKeypair, NymMixnetMode, RecoveryProfile, RelayId, TrafficProfile,
    DEFAULT_RENDEZVOUS_K,
};
use rand::rngs::OsRng;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};

use crate::keyfile::{load_identity, parse_peer_id_hex};

/// Default of `--keepalive`.
pub const DEFAULT_KEEPALIVE_SECS: u64 = 300;

/// Translate `--keepalive`, where `0` means off.
pub fn keepalive_from_secs(secs: u64) -> Option<Duration> {
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// Selectable traffic shaping profile for `listen` and `dial`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProfileKind {
    /// Burst-friendly bulk transfer with zero idle dummy traffic.
    ElasticBulk,
    /// Constant-cadence fixed-frame emission with encrypted dummy padding during idle gaps.
    ConstantRate,
}

impl ProfileKind {
    pub fn to_wire_profile(self, interval_ms: u32) -> TrafficProfile {
        match self {
            Self::ElasticBulk => TrafficProfile::default_elastic_bulk(),
            Self::ConstantRate => TrafficProfile::ConstantRate {
                interval_ms: interval_ms.max(25),
            },
        }
    }
}

/// Selectable tail-latency & packet-loss recovery profile for `listen`, `dial`, `expose`, and `forward`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum CliRecoveryProfile {
    /// Baseline Selective-ACK ARQ (`0%` hedging or parity overhead).
    #[default]
    #[value(name = "standard", alias = "none")]
    Standard,
    /// Low-tail-latency 2-path selective hedging (`in_flight <= 2` + `FIN`) + burst-tail ACK/TLP.
    #[value(name = "interactive")]
    Interactive,
    /// Zero-overhead opportunistic XOR-6 FEC inside `ConstantRate` dummy cover-traffic slots.
    #[value(name = "constant-rate-cover-fec", alias = "cover-fec")]
    ConstantRateCoverFec,
}

impl From<CliRecoveryProfile> for RecoveryProfile {
    fn from(value: CliRecoveryProfile) -> Self {
        match value {
            CliRecoveryProfile::Standard => Self::Standard,
            CliRecoveryProfile::Interactive => Self::Interactive,
            CliRecoveryProfile::ConstantRateCoverFec => Self::ConstantRateCoverFec,
        }
    }
}

/// Stream handling mode for `listen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ListenMode {
    /// Echo all received bytes back to the remote peer and print a BLAKE3 summary.
    Echo,
    /// Save incoming stream bytes to `--output` and print the BLAKE3 digest.
    RecvFile,
    /// Full-duplex interactive pipe between the accepted `BlindStream` and stdin/stdout.
    Stdio,
}

#[derive(Debug, Args)]
pub struct ListenArgs {
    /// Path to listener's JSON keyfile (generates an ephemeral identity if omitted).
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
    /// Optional pinned trusted authority pubkey hex (repeatable); enables trust-root verification.
    #[arg(long = "trust-authority")]
    pub trust_authorities: Vec<String>,
    /// Minimum required quorum when `--trust-authority` is set (defaults to manifest `threshold_m`).
    #[arg(long)]
    pub min_threshold: Option<usize>,
    /// Traffic shaping profile advertised by this listener.
    #[arg(long, value_enum, default_value_t = ProfileKind::ElasticBulk)]
    pub profile: ProfileKind,
    /// Frame pacing interval in ms when `--profile constant-rate` is selected.
    #[arg(long, default_value_t = 250)]
    pub interval_ms: u32,
    /// Tail-latency & loss-recovery profile (`standard`/`none`, `interactive`, `constant-rate-cover-fec`/`cover-fec`).
    #[arg(long, value_enum, default_value_t = CliRecoveryProfile::Standard)]
    pub recovery: CliRecoveryProfile,
    /// How to handle accepted `BlindStream` connections.
    #[arg(long, value_enum, default_value_t = ListenMode::Echo)]
    pub mode: ListenMode,
    /// Destination file path when `--mode recv-file` is used.
    #[arg(long, short)]
    pub output: Option<PathBuf>,
    /// Exit cleanly after serving this many streams (`0` = serve until Ctrl-C).
    #[arg(long, default_value_t = 0)]
    pub max_connections: usize,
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
pub struct DialArgs {
    /// Target remote peer's 64-char hex Ed25519 PeerId.
    #[arg(long)]
    pub peer: String,
    /// Path to dialer's JSON keyfile (generates an ephemeral identity if omitted).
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
    /// Traffic shaping profile for this outbound session.
    #[arg(long, value_enum, default_value_t = ProfileKind::ElasticBulk)]
    pub profile: ProfileKind,
    /// Frame pacing interval in ms when `--profile constant-rate` is selected.
    #[arg(long, default_value_t = 250)]
    pub interval_ms: u32,
    /// Tail-latency & loss-recovery profile (`standard`/`none`, `interactive`, `constant-rate-cover-fec`/`cover-fec`).
    #[arg(long, value_enum, default_value_t = CliRecoveryProfile::Standard)]
    pub recovery: CliRecoveryProfile,
    /// Send a UTF-8 message string over `BlindStream`.
    #[arg(long, conflicts_with = "file")]
    pub message: Option<String>,
    /// Stream a file over `BlindStream`.
    #[arg(long, conflicts_with = "message")]
    pub file: Option<PathBuf>,
    /// After sending payload and half-closing write side, read peer's reply until EOF.
    #[arg(long)]
    pub wait_reply: bool,
    /// Require the peer's reply to match the sent bytes bit-for-bit (implies `--wait-reply`).
    #[arg(long)]
    pub verify_echo: bool,
    /// Automatically deposit encrypted `WakeCapsule` across `k = 3` HRW nodes if peer is offline.
    #[arg(long)]
    pub enable_wake: bool,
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

pub async fn cmd_listen(args: ListenArgs, nym_mode: NymMixnetMode) -> Result<(), String> {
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
        println!("BlindListener verified M-of-N EpochTopology (live Nym mixnet):");
    } else {
        println!("BlindListener loaded unsigned EpochTopology (live Nym mixnet):");
    }
    println!("  NymMode        : {nym_mode}");
    println!("  Recovery       : {recovery_profile}");
    println!("  Epoch          : {}", topology.epoch_id());
    if let Some(ref grace_topo) = grace {
        println!("  Grace Epoch    : {}", grace_topo.epoch_id());
    }
    println!("  Relays         : {}", topology.len());
    println!("  PeerId         : {}", identity.peer_id());
    println!("  BlindedPeerId  : {blinded}");
    println!("  HRW k=3 Nodes  :");
    for (idx, node) in hrw_nodes.iter().enumerate() {
        println!("    [{}] {} ({})", idx + 1, node.relay_id, node.address);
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
        "LISTENING for incoming BlindStream connections (mode={:?})...",
        args.mode
    );
    let _ = std::io::stdout().flush();

    let mode = args.mode;
    let output_path = args.output;
    let mut accepted = 0usize;
    let mut handler_tasks = tokio::task::JoinSet::new();

    loop {
        if args.max_connections > 0 && accepted >= args.max_connections {
            break;
        }

        tokio::select! {
            _ = crate::cli_util::wait_shutdown_signal() => {
                println!("Shutting down listener...");
                let _ = std::io::stdout().flush();
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok(stream) => {
                        accepted += 1;
                        let conn_id = accepted;
                        let tx = stream.tx_relays();
                        let rx = stream.rx_relays();
                        let tx_set: HashSet<RelayId> = tx.iter().copied().collect();
                        let rx_set: HashSet<RelayId> = rx.iter().copied().collect();
                        let disjoint = tx_set.is_disjoint(&rx_set);
                        println!(
                            "Accepted BlindStream #{conn_id} from peer={} (tx={}, rx={}, disjoint={})",
                            stream.remote_peer_id(),
                            format_short_relays(&tx),
                            format_short_relays(&rx),
                            disjoint
                        );
                        let _ = std::io::stdout().flush();
                        if mode == ListenMode::Stdio {
                            handle_accepted_stream(stream, mode, output_path.clone()).await?;
                        } else {
                            let out = output_path.clone();
                            handler_tasks.spawn(async move {
                                if let Err(err) = handle_accepted_stream(stream, mode, out).await {
                                    eprintln!("stream #{conn_id} handler error: {err}");
                                }
                            });
                        }
                    }
                    Err(e) => {
                        return Err(format!("listener accept error: {e}"));
                    }
                }
            }
        }
    }

    while !handler_tasks.is_empty() {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            res = handler_tasks.join_next() => {
                if res.is_none() {
                    break;
                }
            }
        }
    }
    if args.max_connections > 0 && accepted >= args.max_connections {
        println!("Served {accepted} connection(s); exiting cleanly.");
        let _ = std::io::stdout().flush();
    }

    drop(listener);
    let _ = node.shutdown().await;
    Ok(())
}

async fn handle_accepted_stream(
    mut stream: BlindStream,
    mode: ListenMode,
    output_path: Option<PathBuf>,
) -> Result<(), String> {
    match mode {
        ListenMode::Echo => {
            let mut buf = Vec::new();
            stream
                .read_to_end(&mut buf)
                .await
                .map_err(|e| format!("read error: {e}"))?;
            let hash = blake3::hash(&buf);
            if let Ok(text) = std::str::from_utf8(&buf) {
                if buf.len() <= 256 {
                    println!(
                        "  Received text ({} B, BLAKE3={hash}): {:?}",
                        buf.len(),
                        text
                    );
                } else {
                    println!("  Received {} bytes (BLAKE3={hash})", buf.len());
                }
            } else {
                println!("  Received {} binary bytes (BLAKE3={hash})", buf.len());
            }
            let _ = std::io::stdout().flush();

            stream
                .write_all(&buf)
                .await
                .map_err(|e| format!("echo write error: {e}"))?;
            match tokio::time::timeout(std::time::Duration::from_secs(240), stream.shutdown()).await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(format!("echo shutdown error: {e}")),
                Err(_) => {}
            }
            println!("  Echoed {} bytes back cleanly (BLAKE3={hash}).", buf.len());
            let _ = std::io::stdout().flush();
        }
        ListenMode::RecvFile => {
            let out = output_path.ok_or_else(|| {
                "`--output <PATH>` is required for `--mode recv-file`".to_string()
            })?;
            let mut file = tokio::fs::File::create(&out)
                .await
                .map_err(|e| format!("failed creating {}: {e}", out.display()))?;
            let mut hasher = blake3::Hasher::new();
            let mut chunk = vec![0u8; 32 * 1024];
            let mut total = 0u64;
            loop {
                let n = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| format!("stream read failed: {e}"))?;
                if n == 0 {
                    break;
                }
                hasher.update(&chunk[..n]);
                file.write_all(&chunk[..n])
                    .await
                    .map_err(|e| format!("file write failed: {e}"))?;
                total += n as u64;
            }
            file.flush()
                .await
                .map_err(|e| format!("file flush failed: {e}"))?;
            println!(
                "  Saved {total} bytes to {} (BLAKE3={})",
                out.display(),
                hasher.finalize()
            );
            let _ = std::io::stdout().flush();
        }
        ListenMode::Stdio => {
            let mut stdin = io::stdin();
            let mut stdout = io::stdout();
            let mut in_buf = vec![0u8; 4096];
            let mut net_buf = vec![0u8; 4096];
            let mut stdin_eof = false;
            loop {
                tokio::select! {
                    res = stream.read(&mut net_buf) => {
                        let n = res.map_err(|e| format!("stream read failed: {e}"))?;
                        if n == 0 {
                            break;
                        }
                        stdout.write_all(&net_buf[..n]).await.map_err(|e| format!("stdout write failed: {e}"))?;
                        stdout.flush().await.map_err(|e| format!("stdout flush failed: {e}"))?;
                    }
                    res = stdin.read(&mut in_buf), if !stdin_eof => {
                        let n = res.map_err(|e| format!("stdin read failed: {e}"))?;
                        if n == 0 {
                            stdin_eof = true;
                            stream.shutdown().await.map_err(|e| format!("stream shutdown failed: {e}"))?;
                        } else {
                            stream.write_all(&in_buf[..n]).await.map_err(|e| format!("stream write failed: {e}"))?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn cmd_dial(args: DialArgs, nym_mode: NymMixnetMode) -> Result<(), String> {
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
    println!("Dialer -> Target Peer (live Nym mixnet):");
    println!("  NymMode        : {nym_mode}");
    println!("  Recovery       : {recovery_profile}");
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
    .enable_wake_capsule(args.enable_wake)
    .keepalive(keepalive_from_secs(args.keepalive))
    .gateways(args.gateways)
    .surbs_per_frame(args.surbs_per_frame)
    .preferred_gateway(args.gateway)
    .build()
    .await
    .map_err(|e| format!("failed creating BlindNode on Nym mixnet: {e}"))?;

    let mut stream = node
        .dial(remote_peer)
        .await
        .map_err(|e| format!("dial failed: {e}"))?;

    let tx = stream.tx_relays();
    let rx = stream.rx_relays();
    let tx_set: HashSet<RelayId> = tx.iter().copied().collect();
    let rx_set: HashSet<RelayId> = rx.iter().copied().collect();
    if !tx_set.is_disjoint(&rx_set) {
        return Err(format!(
            "split-path invariant violated: Tx={} overlaps Rx={}",
            format_short_relays(&tx),
            format_short_relays(&rx)
        ));
    }

    println!(
        "Connected via Noise_IK + strict disjoint blind paths (Tx={}, Rx={}, Tx ∩ Rx = ∅)",
        format_short_relays(&tx),
        format_short_relays(&rx)
    );
    println!(
        "ACTIVE_TX_RELAYS={}",
        tx.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    println!(
        "ACTIVE_RX_RELAYS={}",
        rx.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    let _ = std::io::stdout().flush();

    let mut sent_hasher = blake3::Hasher::new();
    let mut total_sent = 0u64;

    if let Some(ref msg) = args.message {
        let bytes = msg.as_bytes();
        sent_hasher.update(bytes);
        stream
            .write_all(bytes)
            .await
            .map_err(|e| format!("stream write failed: {e}"))?;
        total_sent += bytes.len() as u64;
    } else if let Some(ref path) = args.file {
        let mut file = tokio::fs::File::open(path)
            .await
            .map_err(|e| format!("failed opening {}: {e}", path.display()))?;
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .await
                .map_err(|e| format!("file read failed: {e}"))?;
            if n == 0 {
                break;
            }
            sent_hasher.update(&buf[..n]);
            stream
                .write_all(&buf[..n])
                .await
                .map_err(|e| format!("stream write failed: {e}"))?;
            total_sent += n as u64;
        }
    } else {
        let mut stdin = io::stdin();
        let mut buf = vec![0u8; 8192];
        loop {
            let n = stdin
                .read(&mut buf)
                .await
                .map_err(|e| format!("stdin read failed: {e}"))?;
            if n == 0 {
                break;
            }
            sent_hasher.update(&buf[..n]);
            stream
                .write_all(&buf[..n])
                .await
                .map_err(|e| format!("stream write failed: {e}"))?;
            total_sent += n as u64;
        }
    }

    stream
        .shutdown()
        .await
        .map_err(|e| format!("stream shutdown failed: {e}"))?;
    let sent_hash = sent_hasher.finalize();
    println!("Sent {total_sent} bytes (BLAKE3={sent_hash})");
    let _ = std::io::stdout().flush();

    if args.wait_reply || args.verify_echo {
        let mut reply = Vec::new();
        stream
            .read_to_end(&mut reply)
            .await
            .map_err(|e| format!("reply read failed: {e}"))?;
        let reply_hash = blake3::hash(&reply);
        if let Ok(text) = std::str::from_utf8(&reply) {
            if reply.len() <= 256 {
                println!("Reply ({} B, BLAKE3={reply_hash}): {:?}", reply.len(), text);
            } else {
                println!("Reply ({} B, BLAKE3={reply_hash})", reply.len());
            }
        } else {
            println!("Reply ({} binary B, BLAKE3={reply_hash})", reply.len());
        }

        if args.verify_echo {
            if reply.len() as u64 != total_sent || reply_hash != sent_hash {
                return Err(format!(
                    "echo verification FAILED: sent {total_sent} B ({sent_hash}), got {} B ({reply_hash})",
                    reply.len()
                ));
            }
            println!("Echo BLAKE3 VERIFIED (BIT-EXACT MATCH: {sent_hash})");
        }
    }

    let final_tx = stream.tx_relays();
    let final_rx = stream.rx_relays();
    let final_tx_set: HashSet<RelayId> = final_tx.iter().copied().collect();
    let final_rx_set: HashSet<RelayId> = final_rx.iter().copied().collect();
    let final_disjoint = final_tx_set.is_disjoint(&final_rx_set);
    let stats = stream.stats();
    println!(
        "FINAL_TX_RELAYS={} FINAL_RX_RELAYS={} disjoint={}",
        final_tx
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
        final_rx
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
        final_disjoint
    );
    println!(
        "Session metrics: frames_sent={} retrans={} frames_recv={} srtt_ms={:?} rto_ms={} surb_replenish={} rotations={} failovers={} old_closed={}",
        stats.frames_sent,
        stats.frames_retransmitted,
        stats.frames_received,
        stats.srtt_ms,
        stats.rto_ms,
        stats.surb_replenishments_sent,
        stats.hop_scotch_rotations_completed,
        stats.failovers_completed,
        stats.old_channels_closed,
    );
    let _ = std::io::stdout().flush();

    drop(stream);
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    let _ = node.shutdown().await;
    Ok(())
}

pub(crate) struct LoadedCliTopology {
    pub topology: EpochTopology,
    pub signed: bool,
}

pub(crate) fn load_and_verify_topology(
    path: &PathBuf,
    trust_authorities: &[String],
    min_threshold: Option<usize>,
) -> Result<EpochTopology, String> {
    let mut pinned = Vec::with_capacity(trust_authorities.len());
    for hex_pk in trust_authorities {
        pinned.push(parse_peer_id_hex(hex_pk).map_err(|e| e.to_string())?);
    }
    let _ = fs::metadata(path)
        .map_err(|e| format!("failed reading topology manifest {}: {e}", path.display()))?;
    verify_manifest_file(path, &pinned, min_threshold).map_err(|e| e.to_string())
}

pub(crate) fn load_unsigned_cli_topology(path: &PathBuf) -> Result<EpochTopology, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed reading unsigned topology {}: {e}", path.display()))?;
    load_unsigned_topology_json(&text).map_err(|e| e.to_string())
}

pub(crate) fn load_cli_topology(
    topology: Option<&PathBuf>,
    unsigned_topology: Option<&PathBuf>,
    trust_authorities: &[String],
    min_threshold: Option<usize>,
) -> Result<LoadedCliTopology, String> {
    match (topology, unsigned_topology) {
        (Some(path), None) => Ok(LoadedCliTopology {
            topology: load_and_verify_topology(path, trust_authorities, min_threshold)?,
            signed: true,
        }),
        (None, Some(path)) => Ok(LoadedCliTopology {
            topology: load_unsigned_cli_topology(path)?,
            signed: false,
        }),
        (Some(_), Some(_)) => Err("pass only one of --topology or --unsigned-topology".to_string()),
        (None, None) => {
            Err("pass --topology <SIGNED.json> or --unsigned-topology <FILE>".to_string())
        }
    }
}

pub(crate) fn load_cli_grace_topology(
    grace_topology: Option<&PathBuf>,
    grace_unsigned_topology: Option<&PathBuf>,
    trust_authorities: &[String],
    min_threshold: Option<usize>,
    primary_epoch_id: u64,
) -> Result<Option<EpochTopology>, String> {
    let loaded = match (grace_topology, grace_unsigned_topology) {
        (None, None) => return Ok(None),
        (Some(path), None) => load_and_verify_topology(path, trust_authorities, min_threshold)?,
        (None, Some(path)) => load_unsigned_cli_topology(path)?,
        (Some(_), Some(_)) => {
            return Err(
                "pass only one of --grace-topology or --grace-unsigned-topology".to_string(),
            );
        }
    };
    if loaded.epoch_id() == primary_epoch_id {
        return Err("grace epoch_id must differ from the primary epoch_id".to_string());
    }
    Ok(Some(loaded))
}

pub(crate) fn apply_cli_topologies(
    builder: BlindNodeBuilder,
    signed: bool,
    topology: EpochTopology,
    grace: Option<EpochTopology>,
    grace_until: Option<u64>,
) -> BlindNodeBuilder {
    let mut builder = if signed {
        builder.verified_topology(topology)
    } else {
        builder.unsigned_topology(topology)
    };
    if let Some(grace_topo) = grace {
        builder = builder.grace_topology(grace_topo);
    }
    if let Some(until) = grace_until {
        builder = builder.grace_expires_at_unix_secs(until);
    }
    builder
}

pub(crate) fn format_short_relays(ids: &[RelayId]) -> String {
    let mut parts: Vec<String> = ids
        .iter()
        .map(|id| format!("{}..", &id.to_string()[..8]))
        .collect();
    parts.sort();
    format!("[{}]", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_default_matches_the_sdk_and_zero_turns_it_off() {
        assert_eq!(
            keepalive_from_secs(DEFAULT_KEEPALIVE_SECS),
            nym_blind_sdk::TransportConfig::default().keepalive_interval
        );
        assert_eq!(keepalive_from_secs(0), None);
    }
}
