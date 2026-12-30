//! Live `NymMixnetMode::NymDefault` Confirmation A/B Benchmark (`bench_ab.rs`).
//!
//! Verifies the production [`RecoveryProfile`] presets exclusively through the public
//! `nym-blind-sdk` facade (`BlindNodeBuilder::recovery_profile(...)`) over 100% stock
//! `NymMixnetMode::NymDefault` (`DebugConfig::default()`):
//!
//! - **Test A (`ElasticBulk`, `max_in_flight = 128`, `--rounds-a 3` interleaved rounds):**
//!   `baseline` ([`RecoveryProfile::Standard`]) vs `interactive` ([`RecoveryProfile::Interactive`])
//!   Confirming low interactive tail latency (`p95 ~ 3.1s`) **together** with full `>= 8 KiB/s`
//!   bulk throughput on `max_in_flight = 128`.
//! - **Test B (`ConstantRate`, `--rounds-b 2` interleaved rounds):**
//!   `constant-rate-standard` ([`RecoveryProfile::Standard`], FEC=OFF) vs
//!   `constant-rate-cover-fec` ([`RecoveryProfile::ConstantRateCoverFec`])
//!   Confirming that upgrading scheduled `DummyPadding` cover-traffic ticks into `XOR-6`
//!   `FecParityFrame`s adds `~0%` `SRTT` bloat (`100%` of parity frames from cover slots)
//!   while delivering real inline frame reconstructions.
//!
//! Appends each completed trial immediately (`sync_all`) to `--out bench_ab_confirmation.jsonl`.

#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::Parser;
use nym_blind_sdk::{
    create_signed_manifest, relay_descriptor, verify_manifest, verify_manifest_file, BlindNode,
    BlindRelayNode, EpochSeed, EpochTopology, IdentityKeypair, NymMixnetMode, PeerId,
    RecoveryProfile, RelayDescriptor, RelayId, SdkError, TrafficProfile,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing_subscriber::EnvFilter;

const MAX_DATA_PAYLOAD_BYTES: usize = wire::MAX_DATA_PAYLOAD_SIZE;
const CONSTANT_RATE_INTERVAL_MS: u32 = 220;
const CONSTANT_RATE_BURST_BYTES: usize = 5 * MAX_DATA_PAYLOAD_BYTES;

#[derive(Debug, Parser)]
#[command(
    name = "bench_ab",
    about = "Live NymMixnetMode::NymDefault confirmation benchmark for RecoveryProfile presets"
)]
struct Args {
    /// Path to M-of-N signed epoch topology manifest JSON (ignored if `--spawn-relays` is set).
    #[arg(long, default_value = "live_topology.json")]
    topology: PathBuf,

    /// Interleaved rounds for Test A (`ElasticBulk`: `baseline` vs `interactive`).
    #[arg(long, default_value_t = 3)]
    rounds_a: usize,

    /// Interleaved rounds for Test B (`ConstantRate`: `constant-rate-standard` vs `constant-rate-cover-fec`).
    #[arg(long, default_value_t = 2)]
    rounds_b: usize,

    /// Sequential 64 B ping-pong round trips per interactive trial.
    #[arg(long, default_value_t = 10)]
    pings: usize,

    /// Bulk payload size in KiB streamed per bulk trial (SHA-256 verified end-to-end).
    #[arg(long, default_value_t = 128)]
    bulk_kib: usize,

    /// Crash-safe JSONL output file appended after every completed trial.
    #[arg(long, default_value = "bench_ab_confirmation.jsonl")]
    out: PathBuf,

    /// Per-trial safety timeout in seconds.
    #[arg(long, default_value_t = 480)]
    trial_timeout_secs: u64,

    /// Spawn 4 embedded `nym-default` Blind Relays instead of using `--topology`.
    #[arg(long)]
    spawn_relays: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Variant {
    Baseline,
    Interactive,
    ConstantRateStandard,
    ConstantRateCoverFec,
}

impl Variant {
    const fn slug(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Interactive => "interactive",
            Self::ConstantRateStandard => "constant-rate-standard",
            Self::ConstantRateCoverFec => "constant-rate-cover-fec",
        }
    }

    const fn test_group(self) -> &'static str {
        match self {
            Self::Baseline | Self::Interactive => "TestA_ElasticBulk",
            Self::ConstantRateStandard | Self::ConstantRateCoverFec => "TestB_ConstantRate",
        }
    }

    fn profiles(self) -> (TrafficProfile, RecoveryProfile, bool) {
        match self {
            Self::Baseline => (
                TrafficProfile::default_elastic_bulk(),
                RecoveryProfile::Standard,
                false,
            ),
            Self::Interactive => (
                TrafficProfile::default_elastic_bulk(),
                RecoveryProfile::Interactive,
                false,
            ),
            Self::ConstantRateStandard => (
                TrafficProfile::ConstantRate {
                    interval_ms: CONSTANT_RATE_INTERVAL_MS,
                },
                RecoveryProfile::Standard,
                true,
            ),
            Self::ConstantRateCoverFec => (
                TrafficProfile::ConstantRate {
                    interval_ms: CONSTANT_RATE_INTERVAL_MS,
                },
                RecoveryProfile::ConstantRateCoverFec,
                true,
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct InteractiveMetricsRecord {
    pings: usize,
    ping_rtts_ms: Vec<f64>,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
    mean_ms: f64,
    handshake_ms: f64,
    frames_sent_total: u64,
    dummy_frames_sent_total: u64,
    retrans_total: u64,
    hedged_dups_sent: u64,
    hedged_dups_dropped: u64,
    tlp_probes_sent: u64,
    fec_parity_sent: u64,
    fec_frames_recovered: u64,
    client_srtt_ms: Option<u64>,
    client_rto_ms: u64,
    overhead_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
struct BulkMetricsRecord {
    bytes: usize,
    sha256_verified: bool,
    handshake_ms: f64,
    transfer_ms: f64,
    effective_kib_per_sec: f64,
    client_frames_sent: u64,
    client_dummy_frames_sent: u64,
    client_retrans: u64,
    hedged_dups_sent: u64,
    hedged_dups_dropped: u64,
    tlp_probes_sent: u64,
    fec_parity_sent: u64,
    fec_parity_from_cover_slots: u64,
    fec_frames_recovered: u64,
    client_srtt_ms: Option<u64>,
    client_rto_ms: u64,
    overhead_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
struct TrialRecord {
    timestamp_unix: u64,
    test_group: String,
    round: usize,
    variant: String,
    traffic_profile: String,
    recovery_profile: String,
    nym_mode: String,
    gateways: usize,
    status: String,
    error: Option<String>,
    bootstrap_ms: f64,
    interactive: Option<InteractiveMetricsRecord>,
    bulk: Option<BulkMetricsRecord>,
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((p / 100.0) * ((sorted.len() - 1) as f64)).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

fn summarize_rtts(samples: &[f64]) -> (f64, f64, f64, f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0, 0.0, 0.0, 0.0);
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let mean = s.iter().sum::<f64>() / (s.len() as f64);
    let max = s[s.len() - 1];
    (
        percentile_sorted(&s, 50.0),
        percentile_sorted(&s, 95.0),
        percentile_sorted(&s, 99.0),
        max,
        mean,
    )
}

fn append_jsonl(file: &mut File, record: &TrialRecord) -> Result<(), SdkError> {
    let line = serde_json::to_string(record)
        .map_err(|e| SdkError::Config(format!("failed serializing trial JSON: {e}")))?;
    writeln!(file, "{line}")?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

async fn maybe_spawn_embedded_relays(
    enabled: bool,
    topology_path: &PathBuf,
) -> Result<(EpochTopology, Vec<BlindRelayNode>), SdkError> {
    if !enabled {
        let topo = verify_manifest_file(topology_path, &[], None)?;
        return Ok((topo, Vec::new()));
    }

    println!("[Setup] Spawning 4 embedded BlindRelayNodes in NymMixnetMode::NymDefault...");
    let epoch_id = 1u64;
    let mut seed_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut seed_bytes);
    let epoch_seed = EpochSeed::from_bytes(seed_bytes);

    let mut tasks = tokio::task::JoinSet::new();
    for i in 0u8..4 {
        tasks.spawn(async move {
            let mut rid = [0u8; 32];
            OsRng.fill_bytes(&mut rid);
            rid[0] = i + 1;
            BlindRelayNode::builder()
                .relay_id(RelayId::from_bytes(rid))
                .epoch_id(epoch_id)
                .epoch_seed(epoch_seed)
                .nym_mode(NymMixnetMode::NymDefault)
                .build_and_start()
                .await
        });
    }

    let mut relays = Vec::with_capacity(4);
    while let Some(joined) = tasks.join_next().await {
        let node = joined.map_err(|e| SdkError::Transport(format!("relay join error: {e}")))??;
        relays.push(node);
    }

    let descriptors: Vec<RelayDescriptor> = relays
        .iter()
        .map(|relay| relay_descriptor(relay.relay_id(), relay.public_nym_address()))
        .collect();
    let auth1 = IdentityKeypair::generate(&mut OsRng);
    let auth2 = IdentityKeypair::generate(&mut OsRng);
    let auth_pks: Vec<PeerId> = vec![auth1.peer_id(), auth2.peer_id()];
    let manifest = create_signed_manifest(
        epoch_id,
        epoch_seed,
        descriptors,
        2,
        &auth_pks,
        &[&auth1, &auth2],
    )?;
    let topo = verify_manifest(&manifest, &auth_pks, Some(2))?;
    Ok((topo, relays))
}

async fn run_interactive_workload(
    client_node: &BlindNode,
    listener: &mut nym_blind_sdk::BlindListener,
    server_peer: PeerId,
    pings: usize,
) -> Result<InteractiveMetricsRecord, SdkError> {
    let hs_start = Instant::now();
    let (mut c_stream, mut s_stream) =
        tokio::try_join!(client_node.dial(server_peer), listener.accept())?;
    let handshake_ms = hs_start.elapsed().as_secs_f64() * 1_000.0;

    let tx_set: HashSet<RelayId> = c_stream.tx_relays().into_iter().collect();
    let rx_set: HashSet<RelayId> = c_stream.rx_relays().into_iter().collect();
    if !tx_set.is_disjoint(&rx_set) {
        return Err(SdkError::Transport(
            "disjoint Tx ∩ Rx = ∅ invariant violated".to_string(),
        ));
    }

    let server_echo = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        for _ in 0..pings {
            s_stream.read_exact(&mut buf).await?;
            s_stream.write_all(&buf).await?;
        }
        let mut eof = [0u8; 1];
        let _ = tokio::time::timeout(Duration::from_secs(30), s_stream.read(&mut eof)).await;
        let stats = s_stream.stats();
        let _ = tokio::time::timeout(Duration::from_secs(15), s_stream.shutdown()).await;
        Ok::<_, std::io::Error>(stats)
    });

    let mut rtts_ms = Vec::with_capacity(pings);
    let mut tx_buf = [0u8; 64];
    let mut rx_buf = [0u8; 64];

    for idx in 0..pings {
        OsRng.fill_bytes(&mut tx_buf);
        tx_buf[..8].copy_from_slice(&(idx as u64).to_be_bytes());

        let t0 = Instant::now();
        c_stream.write_all(&tx_buf).await?;
        c_stream.read_exact(&mut rx_buf).await?;
        let rtt_ms = t0.elapsed().as_secs_f64() * 1_000.0;

        if rx_buf != tx_buf {
            return Err(SdkError::Transport(format!("ping #{idx} payload mismatch")));
        }
        rtts_ms.push(rtt_ms);
        if (idx + 1) % 5 == 0 || idx + 1 == pings {
            eprint!("[p{}/{}:{:.0}ms] ", idx + 1, pings, rtt_ms);
        }
    }

    let c_stats = c_stream.stats();
    let _ = tokio::time::timeout(Duration::from_secs(30), c_stream.shutdown()).await;
    let s_stats = server_echo
        .await
        .map_err(|e| SdkError::Transport(format!("server echo task failed: {e}")))??;

    let (p50_ms, p95_ms, p99_ms, max_ms, mean_ms) = summarize_rtts(&rtts_ms);
    let frames_sent_total = c_stats.frames_sent + s_stats.frames_sent;
    let dummy_frames_sent_total = c_stats.dummy_frames_sent + s_stats.dummy_frames_sent;
    let baseline_min_frames = (2 * pings).max(1) as f64;
    let overhead_pct =
        ((frames_sent_total as f64 - baseline_min_frames).max(0.0) / baseline_min_frames) * 100.0;

    Ok(InteractiveMetricsRecord {
        pings,
        ping_rtts_ms: rtts_ms,
        p50_ms,
        p95_ms,
        p99_ms,
        max_ms,
        mean_ms,
        handshake_ms,
        frames_sent_total,
        dummy_frames_sent_total,
        retrans_total: c_stats.frames_retransmitted + s_stats.frames_retransmitted,
        hedged_dups_sent: c_stats.hedged_dups_sent + s_stats.hedged_dups_sent,
        hedged_dups_dropped: c_stats.hedged_dups_dropped + s_stats.hedged_dups_dropped,
        tlp_probes_sent: c_stats.tlp_probes_sent + s_stats.tlp_probes_sent,
        fec_parity_sent: c_stats.fec_parity_sent + s_stats.fec_parity_sent,
        fec_frames_recovered: c_stats.fec_frames_recovered + s_stats.fec_frames_recovered,
        client_srtt_ms: c_stats.srtt_ms,
        client_rto_ms: c_stats.rto_ms,
        overhead_pct,
    })
}

async fn run_bulk_workload(
    client_node: &BlindNode,
    listener: &mut nym_blind_sdk::BlindListener,
    server_peer: PeerId,
    bulk_bytes: usize,
    burst_paced_constant_rate: bool,
) -> Result<BulkMetricsRecord, SdkError> {
    let hs_start = Instant::now();
    let (mut c_stream, mut s_stream) =
        tokio::try_join!(client_node.dial(server_peer), listener.accept())?;
    let handshake_ms = hs_start.elapsed().as_secs_f64() * 1_000.0;

    let mut payload = vec![0u8; bulk_bytes];
    OsRng.fill_bytes(&mut payload);
    let expected_digest: [u8; 32] = Sha256::digest(&payload).into();

    let server_sink = tokio::spawn(async move {
        let mut received = Vec::with_capacity(bulk_bytes);
        s_stream.read_to_end(&mut received).await?;
        let digest: [u8; 32] = Sha256::digest(&received).into();
        s_stream.write_all(&digest).await?;
        s_stream.shutdown().await?;
        Ok::<_, std::io::Error>((received.len(), s_stream.stats()))
    });

    let t_start = Instant::now();
    if burst_paced_constant_rate {
        // Identical chunked burst pattern for both ConstantRate variants (5-frame bursts
        // separated by 1 scheduled ConstantRate cover tick once the burst drains onto the wire).
        let mut offset = 0usize;
        while offset < payload.len() {
            let end = (offset + CONSTANT_RATE_BURST_BYTES).min(payload.len());
            c_stream.write_all(&payload[offset..end]).await?;
            offset = end;
            if offset < payload.len() {
                while c_stream.stats().bytes_sent < offset as u64 {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                tokio::time::sleep(Duration::from_millis(
                    u64::from(CONSTANT_RATE_INTERVAL_MS) + 60,
                ))
                .await;
            }
        }
    } else {
        c_stream.write_all(&payload).await?;
    }
    c_stream.shutdown().await?;
    let mut remote_digest = [0u8; 32];
    c_stream.read_exact(&mut remote_digest).await?;
    let transfer_elapsed = t_start.elapsed();
    let transfer_ms = transfer_elapsed.as_secs_f64() * 1_000.0;

    let c_stats = c_stream.stats();
    let (srv_len, s_stats) = server_sink
        .await
        .map_err(|e| SdkError::Transport(format!("server bulk task failed: {e}")))??;

    if srv_len != bulk_bytes || remote_digest != expected_digest {
        return Err(SdkError::Transport(format!(
            "bulk SHA-256 verification failed (got {srv_len} B)"
        )));
    }

    let min_data_frames = bulk_bytes.div_ceil(MAX_DATA_PAYLOAD_BYTES).max(1) as f64;
    let overhead_pct =
        ((c_stats.frames_sent as f64 - min_data_frames).max(0.0) / min_data_frames) * 100.0;
    let effective_kib_per_sec =
        (bulk_bytes as f64 / 1024.0) / transfer_elapsed.as_secs_f64().max(0.001);

    Ok(BulkMetricsRecord {
        bytes: bulk_bytes,
        sha256_verified: true,
        handshake_ms,
        transfer_ms,
        effective_kib_per_sec,
        client_frames_sent: c_stats.frames_sent,
        client_dummy_frames_sent: c_stats.dummy_frames_sent,
        client_retrans: c_stats.frames_retransmitted,
        hedged_dups_sent: c_stats.hedged_dups_sent + s_stats.hedged_dups_sent,
        hedged_dups_dropped: c_stats.hedged_dups_dropped + s_stats.hedged_dups_dropped,
        tlp_probes_sent: c_stats.tlp_probes_sent + s_stats.tlp_probes_sent,
        fec_parity_sent: c_stats.fec_parity_sent,
        fec_parity_from_cover_slots: c_stats.fec_parity_from_cover_slots,
        fec_frames_recovered: s_stats.fec_frames_recovered,
        client_srtt_ms: c_stats.srtt_ms,
        client_rto_ms: c_stats.rto_ms,
        overhead_pct,
    })
}

async fn run_one_variant_trial(
    round: usize,
    variant: Variant,
    topology: &EpochTopology,
    pings: usize,
    bulk_bytes: usize,
    timeout_dur: Duration,
) -> TrialRecord {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let gateways = 1usize;
    let (traffic_profile, recovery_profile, burst_paced_constant_rate) = variant.profiles();
    let traffic_str = match traffic_profile {
        TrafficProfile::ElasticBulk { max_in_flight, .. } => {
            format!("elastic-bulk(max_in_flight={max_in_flight})")
        }
        TrafficProfile::ConstantRate { interval_ms } => {
            format!("constant-rate(interval_ms={interval_ms})")
        }
    };

    let boot_start = Instant::now();
    let boot_res = tokio::time::timeout(timeout_dur, async {
        let server_id = IdentityKeypair::generate(&mut OsRng);
        let server_peer = server_id.peer_id();

        let (srv_node, cli_node) = tokio::try_join!(
            BlindNode::builder()
                .identity(server_id)
                .verified_topology(topology.clone())
                .nym_mode(NymMixnetMode::NymDefault)
                .gateways(gateways)
                .traffic_profile(traffic_profile)
                .recovery_profile(recovery_profile)
                .enable_wake_capsule(false)
                .build(),
            BlindNode::builder()
                .ephemeral_identity()
                .verified_topology(topology.clone())
                .nym_mode(NymMixnetMode::NymDefault)
                .gateways(gateways)
                .traffic_profile(traffic_profile)
                .recovery_profile(recovery_profile)
                .enable_wake_capsule(false)
                .build()
        )?;
        let listener = srv_node.listen().await?;
        Ok::<_, SdkError>((srv_node, cli_node, listener, server_peer))
    })
    .await;

    let bootstrap_ms = boot_start.elapsed().as_secs_f64() * 1_000.0;
    let (srv_node, cli_node, mut listener, server_peer) = match boot_res {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) => {
            return TrialRecord {
                timestamp_unix: ts,
                test_group: variant.test_group().to_string(),
                round,
                variant: variant.slug().to_string(),
                traffic_profile: traffic_str,
                recovery_profile: recovery_profile.to_string(),
                nym_mode: NymMixnetMode::NymDefault.to_string(),
                gateways,
                status: "bootstrap_error".to_string(),
                error: Some(err.to_string()),
                bootstrap_ms,
                interactive: None,
                bulk: None,
            };
        }
        Err(_) => {
            return TrialRecord {
                timestamp_unix: ts,
                test_group: variant.test_group().to_string(),
                round,
                variant: variant.slug().to_string(),
                traffic_profile: traffic_str,
                recovery_profile: recovery_profile.to_string(),
                nym_mode: NymMixnetMode::NymDefault.to_string(),
                gateways,
                status: "bootstrap_timeout".to_string(),
                error: Some("timed out bootstrapping NymDefault nodes".to_string()),
                bootstrap_ms,
                interactive: None,
                bulk: None,
            };
        }
    };

    let work_res = tokio::time::timeout(timeout_dur, async {
        let interactive = if pings > 0 {
            Some(run_interactive_workload(&cli_node, &mut listener, server_peer, pings).await?)
        } else {
            None
        };
        let bulk = if bulk_bytes > 0 {
            Some(
                run_bulk_workload(
                    &cli_node,
                    &mut listener,
                    server_peer,
                    bulk_bytes,
                    burst_paced_constant_rate,
                )
                .await?,
            )
        } else {
            None
        };
        Ok::<_, SdkError>((interactive, bulk))
    })
    .await;

    drop(listener);
    let _ = tokio::join!(cli_node.shutdown(), srv_node.shutdown());

    match work_res {
        Ok(Ok((interactive, bulk))) => TrialRecord {
            timestamp_unix: ts,
            test_group: variant.test_group().to_string(),
            round,
            variant: variant.slug().to_string(),
            traffic_profile: traffic_str,
            recovery_profile: recovery_profile.to_string(),
            nym_mode: NymMixnetMode::NymDefault.to_string(),
            gateways,
            status: "ok".to_string(),
            error: None,
            bootstrap_ms,
            interactive,
            bulk,
        },
        Ok(Err(err)) => TrialRecord {
            timestamp_unix: ts,
            test_group: variant.test_group().to_string(),
            round,
            variant: variant.slug().to_string(),
            traffic_profile: traffic_str,
            recovery_profile: recovery_profile.to_string(),
            nym_mode: NymMixnetMode::NymDefault.to_string(),
            gateways,
            status: "workload_error".to_string(),
            error: Some(err.to_string()),
            bootstrap_ms,
            interactive: None,
            bulk: None,
        },
        Err(_) => TrialRecord {
            timestamp_unix: ts,
            test_group: variant.test_group().to_string(),
            round,
            variant: variant.slug().to_string(),
            traffic_profile: traffic_str,
            recovery_profile: recovery_profile.to_string(),
            nym_mode: NymMixnetMode::NymDefault.to_string(),
            gateways,
            status: "workload_timeout".to_string(),
            error: Some(format!("trial exceeded {}s timeout", timeout_dur.as_secs())),
            bootstrap_ms,
            interactive: None,
            bulk: None,
        },
    }
}

fn print_group_summary(title: &str, variants: &[Variant], records: &[TrialRecord]) {
    println!();
    println!("==========================================================================================");
    println!("  {title}");
    println!("==========================================================================================");
    println!();
    println!("### Interactive Workload (Sequential 64 B Ping-Pong)");
    println!(
        "| Variant | OK/Runs | p50 (ms) | p95 (ms) | p99 (ms) | Max Stall (ms) | Mean (ms) | Retrans | Hedge Sent/Drop | TLP | Overhead % |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

    for &v in variants {
        let slug = v.slug();
        let v_recs: Vec<&TrialRecord> = records.iter().filter(|r| r.variant == slug).collect();
        let total_runs = v_recs.len();
        let mut all_rtts = Vec::new();
        let mut ok_runs = 0usize;
        let mut retrans = 0u64;
        let mut h_sent = 0u64;
        let mut h_drop = 0u64;
        let mut tlp = 0u64;
        let mut ovh_sum = 0.0f64;

        for r in &v_recs {
            if let Some(ref im) = r.interactive {
                ok_runs += 1;
                all_rtts.extend_from_slice(&im.ping_rtts_ms);
                retrans += im.retrans_total;
                h_sent += im.hedged_dups_sent;
                h_drop += im.hedged_dups_dropped;
                tlp += im.tlp_probes_sent;
                ovh_sum += im.overhead_pct;
            }
        }
        let (p50, p95, p99, max, mean) = summarize_rtts(&all_rtts);
        let avg_ovh = if ok_runs > 0 {
            ovh_sum / (ok_runs as f64)
        } else {
            0.0
        };
        println!(
            "| `{slug}` | {ok_runs}/{total_runs} | {p50:.0} | {p95:.0} | {p99:.0} | {max:.0} | {mean:.0} | {retrans} | {h_sent}/{h_drop} | {tlp} | {avg_ovh:.1}% |"
        );
    }

    println!();
    println!("### Bulk Stream Workload (128 KiB SHA-256 Verified)");
    println!(
        "| Variant | OK/Runs | Mean Time (s) | Median Time (s) | Effective KiB/s | Mean SRTT (ms) | Retrans | Dummy Sent | Cover-FEC / Recov | TLP | Overhead % |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

    for &v in variants {
        let slug = v.slug();
        let v_recs: Vec<&TrialRecord> = records.iter().filter(|r| r.variant == slug).collect();
        let total_runs = v_recs.len();
        let mut times_s = Vec::new();
        let mut tput_sum = 0.0f64;
        let mut srtt_samples = Vec::new();
        let mut retrans = 0u64;
        let mut dummy_s = 0u64;
        let mut fec_cover = 0u64;
        let mut fec_r = 0u64;
        let mut tlp = 0u64;
        let mut ovh_sum = 0.0f64;

        for r in &v_recs {
            if let Some(ref bm) = r.bulk {
                times_s.push(bm.transfer_ms / 1_000.0);
                tput_sum += bm.effective_kib_per_sec;
                if let Some(s) = bm.client_srtt_ms {
                    srtt_samples.push(s as f64);
                }
                retrans += bm.client_retrans;
                dummy_s += bm.client_dummy_frames_sent;
                fec_cover += bm.fec_parity_from_cover_slots;
                fec_r += bm.fec_frames_recovered;
                tlp += bm.tlp_probes_sent;
                ovh_sum += bm.overhead_pct;
            }
        }
        let ok_runs = times_s.len();
        let (med_s, _, _, _, mean_s) = summarize_rtts(&times_s);
        let avg_tput = if ok_runs > 0 {
            tput_sum / (ok_runs as f64)
        } else {
            0.0
        };
        let avg_srtt = if !srtt_samples.is_empty() {
            srtt_samples.iter().sum::<f64>() / (srtt_samples.len() as f64)
        } else {
            0.0
        };
        let avg_ovh = if ok_runs > 0 {
            ovh_sum / (ok_runs as f64)
        } else {
            0.0
        };
        println!(
            "| `{slug}` | {ok_runs}/{total_runs} | {mean_s:.2} | {med_s:.2} | {avg_tput:.2} | {avg_srtt:.0} | {retrans} | {dummy_s} | {fec_cover}/{fec_r} | {tlp} | {avg_ovh:.1}% |"
        );
    }
    println!();
}

struct SuiteContext<'a> {
    topology: &'a EpochTopology,
    pings: usize,
    bulk_bytes: usize,
    timeout_dur: Duration,
    out_file: &'a mut File,
    all_records: &'a mut Vec<TrialRecord>,
}

async fn run_suite(
    label: &str,
    rounds: usize,
    variants: &[Variant],
    ctx: &mut SuiteContext<'_>,
) -> Result<(), SdkError> {
    if rounds == 0 {
        return Ok(());
    }
    println!("\n==========================================================================================");
    println!("  STARTING {label} ({rounds} Interleaved Rounds)");
    println!("==========================================================================================");

    for round in 1..=rounds {
        println!("\n--- [{label} :: Round {round}/{rounds}] ---");
        for &variant in variants {
            print!(
                "  Running round={round} variant={:<24} ... ",
                variant.slug()
            );
            let _ = std::io::stdout().flush();

            let rec = run_one_variant_trial(
                round,
                variant,
                ctx.topology,
                ctx.pings,
                ctx.bulk_bytes,
                ctx.timeout_dur,
            )
            .await;

            append_jsonl(ctx.out_file, &rec)?;

            if rec.status == "ok" {
                let im_str = match rec.interactive {
                    Some(ref im) => format!(
                        "ping p50={:.0}ms p95={:.0}ms max={:.0}ms retx={} hedge={}/{}",
                        im.p50_ms,
                        im.p95_ms,
                        im.max_ms,
                        im.retrans_total,
                        im.hedged_dups_sent,
                        im.hedged_dups_dropped,
                    ),
                    None => "ping=skipped".to_string(),
                };
                let bm_str = match rec.bulk {
                    Some(ref bm) => format!(
                        "bulk {:.1}s ({:.2} KiB/s) srtt={:?}ms retx={} dummy={} cover_fec={}/{}",
                        bm.transfer_ms / 1_000.0,
                        bm.effective_kib_per_sec,
                        bm.client_srtt_ms,
                        bm.client_retrans,
                        bm.client_dummy_frames_sent,
                        bm.fec_parity_from_cover_slots,
                        bm.fec_frames_recovered,
                    ),
                    None => "bulk=skipped".to_string(),
                };
                println!("OK | {im_str} | {bm_str}");
            } else {
                println!(
                    "FAILED ({}): {}",
                    rec.status,
                    rec.error.as_deref().unwrap_or("unknown")
                );
            }
            let _ = std::io::stdout().flush();
            ctx.all_records.push(rec);
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("error"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();

    let args = Args::parse();
    let (topology, embedded_relays) =
        maybe_spawn_embedded_relays(args.spawn_relays, &args.topology).await?;

    let mut out_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&args.out)?;

    let bulk_bytes = args.bulk_kib * 1024;
    let timeout_dur = Duration::from_secs(args.trial_timeout_secs.max(60));

    println!("==========================================================================================");
    println!(
        "  nym-blind-transport :: Live NymMixnetMode::NymDefault RecoveryProfile Confirmation"
    );
    println!("==========================================================================================");
    println!("  NymMode      : nym-default (100% stock nym-sdk 4.0.0 DebugConfig::default())");
    println!(
        "  Topology     : epoch={} relays={}",
        topology.epoch_id(),
        topology.len()
    );
    println!(
        "  Test A       : {} rounds (ElasticBulk, max_in_flight=128: baseline vs interactive)",
        args.rounds_a
    );
    println!(
        "  Test B       : {} rounds (ConstantRate {}ms: constant-rate-standard vs constant-rate-cover-fec)",
        args.rounds_b, CONSTANT_RATE_INTERVAL_MS
    );
    println!("  Pings/Trial  : {} x 64 B", args.pings);
    println!(
        "  Bulk/Trial   : {} KiB ({} B, SHA-256 verified)",
        args.bulk_kib, bulk_bytes
    );
    println!("  JSONL Output : {}", args.out.display());
    println!("==========================================================================================");
    let _ = std::io::stdout().flush();

    let test_a_variants = [Variant::Baseline, Variant::Interactive];
    let test_b_variants = [Variant::ConstantRateStandard, Variant::ConstantRateCoverFec];
    let mut all_records = Vec::new();
    {
        let mut ctx = SuiteContext {
            topology: &topology,
            pings: args.pings,
            bulk_bytes,
            timeout_dur,
            out_file: &mut out_file,
            all_records: &mut all_records,
        };

        run_suite(
            "TEST A (ElasticBulk max_in_flight=128: Baseline vs Interactive)",
            args.rounds_a,
            &test_a_variants,
            &mut ctx,
        )
        .await?;

        run_suite(
            "TEST B (ConstantRate: Standard FEC=OFF vs ConstantRateCoverFec)",
            args.rounds_b,
            &test_b_variants,
            &mut ctx,
        )
        .await?;
    }

    if args.rounds_a > 0 {
        print_group_summary(
            "TEST A RESULTS :: ElasticBulk (max_in_flight = 128) — Baseline vs Interactive",
            &test_a_variants,
            &all_records,
        );
    }
    if args.rounds_b > 0 {
        print_group_summary(
            "TEST B RESULTS :: ConstantRate — Standard (FEC=OFF) vs ConstantRateCoverFec",
            &test_b_variants,
            &all_records,
        );
    }

    for relay in embedded_relays {
        let _ = relay.shutdown().await;
    }
    Ok(())
}
