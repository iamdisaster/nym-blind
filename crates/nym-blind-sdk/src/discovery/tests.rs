use super::directory::DirectorySnapshot;
use super::filter::select_blind_relays;
use super::schema::{ExplorerNode, NodeDescription};
use super::*;
use crate::node::BlindNodeBuilder;
use core_crypto::RelayId;
use transport::{
    load_unsigned_topology_json, unsigned_topology_to_json, DEFAULT_UNSIGNED_POW_BITS,
    DEFAULT_UNSIGNED_POW_BUCKET_SECS,
};

fn nym_addr(seed: u8) -> String {
    let identity = bs58::encode([seed; 32]).into_string();
    let encryption = bs58::encode([seed.wrapping_add(1); 32]).into_string();
    let gateway = bs58::encode([seed.wrapping_add(2); 32]).into_string();
    format!("{identity}.{encryption}@{gateway}")
}

fn relay_hex(seed: u8) -> String {
    hex::encode([seed; 32])
}

fn explorer_node(
    node_id: u32,
    identity: &str,
    bonded: bool,
    stake: &str,
    details: &str,
) -> ExplorerNode {
    ExplorerNode {
        node_id,
        identity_key: identity.to_string(),
        bonded,
        total_stake: stake.to_string(),
        description: Some(NodeDescription {
            details: details.to_string(),
        }),
    }
}

fn skimmed_map(
    rows: &[(u32, serde_json::Value, Option<f64>)],
) -> std::collections::HashMap<u32, super::directory::SkimmedView> {
    rows.iter()
        .map(|(id, role, perf)| {
            (
                *id,
                directory::SkimmedView {
                    role: role.clone(),
                    performance: *perf,
                },
            )
        })
        .collect()
}

fn test_config() -> DiscoveryConfig {
    DiscoveryConfig {
        nyx_rpc_urls: vec!["http://rpc.test".to_string()],
        nym_api_urls: vec!["http://nym-api.test".to_string()],
        node_status_urls: vec!["http://node-status.test".to_string()],
        epoch_blocks: 100,
        grace_blocks: 10,
        min_performance_score: 0.90,
        require_active_set: true,
    }
}

#[test]
fn epoch_from_height_computes_id_and_boundary_and_rejects_pre_first_epoch() {
    assert_eq!(epoch_from_height(200, 100).unwrap(), (2, 200));
    assert_eq!(epoch_from_height(250, 100).unwrap(), (2, 200));
    assert_eq!(epoch_from_height(100, 100).unwrap(), (1, 100));
    assert!(epoch_from_height(99, 100).is_err());
    assert!(epoch_from_height(100, 0).is_err());
}

#[test]
fn derive_epoch_seed_is_deterministic_blake3() {
    let hash = [0xABu8; 32];
    let seed = derive_epoch_seed(2, 200, &hash);
    let mut hasher = blake3::Hasher::new();
    hasher.update(EPOCH_SEED_DOMAIN);
    hasher.update(&2u64.to_le_bytes());
    hasher.update(&200u64.to_le_bytes());
    hasher.update(&hash);
    assert_eq!(seed.as_bytes(), hasher.finalize().as_bytes());
    assert_eq!(seed, derive_epoch_seed(2, 200, &hash));
    assert_ne!(seed, derive_epoch_seed(3, 300, &hash));
}

#[test]
fn decode_block_hash_accepts_uppercase_tendermint_hex() {
    let hex_hash = "AB".repeat(32);
    let decoded = decode_block_hash(&hex_hash).unwrap();
    assert_eq!(decoded, [0xABu8; 32]);
    assert!(decode_block_hash("abcd").is_err());
}

#[test]
fn parser_accepts_valid_line_inside_noisy_details() {
    let addr = nym_addr(7);
    let details = format!(
        "operator notes\n  nym-blind:{}={}  \nunrelated=text\n",
        relay_hex(0x11),
        addr
    );
    let parsed = parse_details_announcements(&details);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].0, RelayId::from_bytes([0x11; 32]));
    assert_eq!(parsed[0].1, addr);
}

#[test]
fn parser_rejects_invalid_hex_and_invalid_address() {
    let addr = nym_addr(8);
    assert!(
        parse_nym_blind_announcement(&format!("nym-blind:zz{}={addr}", "11".repeat(31))).is_none()
    );
    assert!(
        parse_nym_blind_announcement(&format!("nym-blind:{}=not-a-nym-address", relay_hex(1)))
            .is_none()
    );
    assert!(parse_nym_blind_announcement("nym-blind:short=abc").is_none());
    assert!(!is_valid_nym_address("foo.bar@baz"));
    assert!(is_valid_nym_address(&addr));
}

#[test]
fn format_announce_line_matches_parser() {
    let addr = nym_addr(9);
    let line = format_announce_line(RelayId::from_bytes([0x22; 32]), &addr);
    assert_eq!(line, format!("nym-blind:{}={addr}", relay_hex(0x22)));
    let parsed = parse_nym_blind_announcement(&line).unwrap();
    assert_eq!(parsed.0, RelayId::from_bytes([0x22; 32]));
    assert_eq!(parsed.1, addr);
}

#[test]
fn filter_rejects_multi_line_nodes_low_score_inactive_and_collisions() {
    let config = test_config();
    let addr_a = nym_addr(10);
    let addr_b = nym_addr(20);
    let addr_c = nym_addr(30);
    let addr_d = nym_addr(40);
    let addr_e = nym_addr(50);

    let snapshot = DirectorySnapshot {
        explorer: vec![
            explorer_node(
                1,
                "id-a",
                true,
                "1000",
                &format!("hello\nnym-blind:{}={addr_a}\n", relay_hex(0xA1)),
            ),
            explorer_node(
                2,
                "id-b",
                true,
                "1000",
                &format!(
                    "nym-blind:{}={addr_b}\nnym-blind:{}={addr_c}\n",
                    relay_hex(0xB2),
                    relay_hex(0xB3)
                ),
            ),
            explorer_node(
                3,
                "id-c",
                true,
                "1000",
                &format!("nym-blind:{}={addr_c}\n", relay_hex(0xC3)),
            ),
            explorer_node(
                4,
                "id-d",
                true,
                "1000",
                &format!("nym-blind:{}={addr_d}\n", relay_hex(0xA1)),
            ),
            explorer_node(
                5,
                "id-e",
                false,
                "1000",
                &format!("nym-blind:{}={addr_e}\n", relay_hex(0xE5)),
            ),
        ],
        skimmed: skimmed_map(&[
            (1, serde_json::json!("EntryGateway"), Some(0.99)),
            (2, serde_json::json!({"Mixnode": {"layer": 1}}), Some(0.95)),
            (3, serde_json::json!("Inactive"), Some(0.99)),
            (4, serde_json::json!("ExitGateway"), Some(0.50)),
            (5, serde_json::json!("EntryGateway"), Some(0.99)),
        ]),
    };

    // Node 1 is the only survivor: node 2 has two valid lines, node 3 is inactive,
    // node 4 is below the score floor (and would also collide on relay_id with node 1),
    // node 5 is unbonded.
    let (relays, stats) = select_blind_relays(&config, &snapshot).unwrap();
    assert_eq!(stats.total_nodes_scanned, 5);
    assert_eq!(stats.explorer_nodes_fetched, 5);
    assert_eq!(stats.skimmed_nodes_fetched, 5);
    assert_eq!(stats.active_high_score_nodes, 2);
    assert_eq!(relays.len(), 1);
    assert_eq!(relays[0].relay_id, RelayId::from_bytes([0xA1; 32]));
    assert_eq!(relays[0].address.as_str(), addr_a);
}

#[test]
fn filter_drops_duplicate_relay_id_and_sorts_canonically() {
    let config = test_config();
    let addr_a = nym_addr(11);
    let addr_b = nym_addr(21);
    let addr_c = nym_addr(31);
    let snapshot = DirectorySnapshot {
        explorer: vec![
            explorer_node(
                3,
                "id-c",
                true,
                "9",
                &format!("nym-blind:{}={addr_c}\n", relay_hex(0x33)),
            ),
            explorer_node(
                1,
                "id-a",
                true,
                "9",
                &format!("nym-blind:{}={addr_a}\n", relay_hex(0x11)),
            ),
            explorer_node(
                2,
                "id-b",
                true,
                "9",
                &format!("nym-blind:{}={addr_b}\n", relay_hex(0x11)),
            ),
        ],
        skimmed: skimmed_map(&[
            (1, serde_json::json!("EntryGateway"), Some(0.99)),
            (2, serde_json::json!("ExitGateway"), Some(0.99)),
            (3, serde_json::json!({"Mixnode": {"layer": 2}}), Some(0.91)),
        ]),
    };
    let (relays, _) = select_blind_relays(&config, &snapshot).unwrap();
    assert_eq!(relays.len(), 1);
    assert_eq!(relays[0].relay_id, RelayId::from_bytes([0x33; 32]));
}

#[test]
fn inactive_sybil_copying_honest_announcement_cannot_knock_honest_node_out() {
    let config = test_config();
    let honest_addr = nym_addr(14);
    let snapshot = DirectorySnapshot {
        explorer: vec![
            explorer_node(
                1,
                "honest",
                true,
                "100000000",
                &format!("nym-blind:{}={honest_addr}\n", relay_hex(0xA1)),
            ),
            explorer_node(
                2,
                "sybil-inactive",
                true,
                "100",
                &format!("nym-blind:{}={honest_addr}\n", relay_hex(0xA1)),
            ),
            explorer_node(
                3,
                "sybil-unbonded",
                false,
                "100",
                &format!("nym-blind:{}={honest_addr}\n", relay_hex(0xA1)),
            ),
            explorer_node(
                4,
                "sybil-low-score",
                true,
                "100",
                &format!("nym-blind:{}={honest_addr}\n", relay_hex(0xA1)),
            ),
        ],
        skimmed: skimmed_map(&[
            (1, serde_json::json!("EntryGateway"), Some(0.99)),
            (2, serde_json::json!("Inactive"), Some(0.99)),
            (3, serde_json::json!("EntryGateway"), Some(0.99)),
            (4, serde_json::json!("ExitGateway"), Some(0.10)),
        ]),
    };

    let (relays, stats) = select_blind_relays(&config, &snapshot).unwrap();
    assert_eq!(stats.active_high_score_nodes, 1);
    assert_eq!(stats.valid_announcements_found, 1);
    assert_eq!(relays.len(), 1);
    assert_eq!(relays[0].relay_id, RelayId::from_bytes([0xA1; 32]));
    assert_eq!(relays[0].address.as_str(), honest_addr);
}

#[test]
fn filter_canonical_sort_orders_surviving_relays_by_relay_id() {
    let config = test_config();
    let addr_hi = nym_addr(12);
    let addr_lo = nym_addr(22);
    let snapshot = DirectorySnapshot {
        explorer: vec![
            explorer_node(
                1,
                "id-hi",
                true,
                "9",
                &format!("nym-blind:{}={addr_hi}\n", relay_hex(0xEE)),
            ),
            explorer_node(
                2,
                "id-lo",
                true,
                "9",
                &format!("nym-blind:{}={addr_lo}\n", relay_hex(0x01)),
            ),
        ],
        skimmed: skimmed_map(&[
            (1, serde_json::json!("EntryGateway"), Some(0.99)),
            (2, serde_json::json!("ExitGateway"), Some(0.99)),
        ]),
    };
    let (relays, stats) = select_blind_relays(&config, &snapshot).unwrap();
    assert_eq!(stats.valid_blind_relays, 2);
    assert_eq!(relays[0].relay_id, RelayId::from_bytes([0x01; 32]));
    assert_eq!(relays[1].relay_id, RelayId::from_bytes([0xEE; 32]));
}

fn rpc_status(height: u64) -> String {
    format!(r#"{{"jsonrpc":"2.0","result":{{"sync_info":{{"latest_block_height":"{height}"}}}}}}"#)
}

fn rpc_block(hash_byte: u8) -> String {
    let hash = hex::encode_upper([hash_byte; 32]);
    format!(r#"{{"jsonrpc":"2.0","result":{{"block_id":{{"hash":"{hash}"}}}}}}"#)
}

fn explorer_page(nodes: &[ExplorerNode]) -> String {
    let items: Vec<serde_json::Value> = nodes
        .iter()
        .map(|node| {
            serde_json::json!({
                "node_id": node.node_id,
                "identity_key": node.identity_key,
                "bonded": node.bonded,
                "total_stake": node.total_stake,
                "description": {
                    "details": node.description.as_ref().map(|d| d.details.clone()).unwrap_or_default()
                }
            })
        })
        .collect();
    serde_json::json!({
        "page": 0,
        "size": items.len(),
        "total": items.len(),
        "items": items
    })
    .to_string()
}

fn skimmed_page(rows: &[(u32, serde_json::Value, &str)]) -> String {
    let data: Vec<serde_json::Value> = rows
        .iter()
        .map(|(id, role, perf)| {
            serde_json::json!({
                "node_id": id,
                "role": role,
                "performance": perf
            })
        })
        .collect();
    serde_json::json!({
        "nodes": {
            "pagination": { "total": data.len(), "page": 0, "size": data.len() },
            "data": data
        }
    })
    .to_string()
}

fn fixture_http(latest: u64, include_prev_boundary: bool) -> MapDiscoveryHttp {
    let mut http = MapDiscoveryHttp::new();
    http.insert("http://rpc.test/status", rpc_status(latest));
    http.insert("http://rpc.test/block?height=200", rpc_block(0xAA));
    if include_prev_boundary {
        http.insert("http://rpc.test/block?height=100", rpc_block(0xBB));
    }
    let addr_a = nym_addr(13);
    let addr_b = nym_addr(23);
    let nodes = vec![
        explorer_node(
            2,
            "id-b",
            true,
            "5000",
            &format!("notes\nnym-blind:{}={addr_b}\n", relay_hex(0xBB)),
        ),
        explorer_node(
            1,
            "id-a",
            true,
            "5000",
            &format!("nym-blind:{}={addr_a}\n", relay_hex(0xAA)),
        ),
    ];
    http.insert(
        explorer_page_url("http://node-status.test", 0, EXPLORER_PAGE_SIZE),
        explorer_page(&nodes),
    );
    http.insert(
        skimmed_page_url("http://nym-api.test", 0, SKIMMED_PAGE_SIZE),
        skimmed_page(&[
            (1, serde_json::json!("EntryGateway"), "0.99"),
            (2, serde_json::json!({"Mixnode": {"layer": 3}}), "0.97"),
        ]),
    );
    http
}

#[tokio::test]
async fn resolve_epochs_rejects_rpc_hash_disagreement() {
    let mut config = test_config();
    config.nyx_rpc_urls = vec![
        "http://rpc-a.test".to_string(),
        "http://rpc-b.test".to_string(),
    ];
    let mut http = MapDiscoveryHttp::new();
    http.insert("http://rpc-a.test/status", rpc_status(250));
    http.insert("http://rpc-b.test/status", rpc_status(250));
    http.insert("http://rpc-a.test/block?height=200", rpc_block(0xAA));
    http.insert("http://rpc-b.test/block?height=200", rpc_block(0xCC));
    let err = resolve_epochs(&config, &http).await.unwrap_err();
    assert!(err.to_string().contains("disagree"));
}

#[tokio::test]
async fn resolve_epochs_activates_and_expires_grace_window() {
    let config = test_config();
    let mut in_grace = MapDiscoveryHttp::new();
    in_grace.insert("http://rpc.test/status", rpc_status(205));
    in_grace.insert("http://rpc.test/block?height=200", rpc_block(0xAA));
    in_grace.insert("http://rpc.test/block?height=100", rpc_block(0xBB));
    let pair = resolve_epochs(&config, &in_grace).await.unwrap();
    assert_eq!(pair.primary.epoch_id, 2);
    assert_eq!(pair.primary.boundary_height, 200);
    assert_eq!(pair.grace.as_ref().map(|g| g.epoch_id), Some(1));
    assert_eq!(
        pair.primary.epoch_seed,
        derive_epoch_seed(2, 200, &[0xAA; 32])
    );

    let mut expired = MapDiscoveryHttp::new();
    expired.insert("http://rpc.test/status", rpc_status(210));
    expired.insert("http://rpc.test/block?height=200", rpc_block(0xAA));
    let pair = resolve_epochs(&config, &expired).await.unwrap();
    assert_eq!(pair.primary.latest_height, 210);
    assert!(pair.grace.is_none());
}

#[tokio::test]
async fn discover_unsigned_topology_e2e_loads_via_builder_and_cli_json() {
    let config = test_config();
    let http = fixture_http(205, true);
    let discovered = discover_unsigned_topology_with(&config, &http)
        .await
        .unwrap();

    assert_eq!(discovered.metadata.latest_height, 205);
    assert_eq!(discovered.metadata.epoch_id, 2);
    assert_eq!(discovered.metadata.boundary_height, 200);
    assert_eq!(discovered.metadata.boundary_block_hash, [0xAA; 32]);
    assert_eq!(discovered.metadata.grace_epoch_id, Some(1));
    assert_eq!(discovered.metadata.total_nodes_scanned, 2);
    assert_eq!(discovered.metadata.explorer_nodes_fetched, 2);
    assert_eq!(discovered.metadata.skimmed_nodes_fetched, 2);
    assert_eq!(discovered.metadata.active_high_score_nodes, 2);
    assert_eq!(discovered.metadata.valid_announcements_found, 2);
    assert_eq!(discovered.metadata.valid_blind_relays, 2);
    assert_eq!(
        discovered.metadata.epoch_seed,
        derive_epoch_seed(2, 200, &[0xAA; 32])
    );
    assert!(discovered.metadata.grace_active());
    assert_eq!(discovered.primary.epoch_id(), 2);
    assert_eq!(
        discovered.primary.pow_bucket_secs(),
        DEFAULT_UNSIGNED_POW_BUCKET_SECS
    );
    assert_eq!(
        discovered.primary.default_pow_bits(),
        DEFAULT_UNSIGNED_POW_BITS
    );
    assert_eq!(
        discovered.primary.relays()[0].relay_id,
        RelayId::from_bytes([0xAA; 32])
    );
    assert_eq!(
        discovered.primary.relays()[1].relay_id,
        RelayId::from_bytes([0xBB; 32])
    );

    let grace = discovered.grace.as_ref().unwrap();
    assert_eq!(grace.epoch_id(), 1);
    assert_eq!(grace.relays().len(), 2);
    assert_eq!(grace.epoch_seed(), derive_epoch_seed(1, 100, &[0xBB; 32]));

    let json = unsigned_topology_to_json(&discovered.primary).unwrap();
    let loaded = load_unsigned_topology_json(&json).unwrap();
    assert_eq!(loaded.epoch_id(), discovered.primary.epoch_id());
    assert_eq!(loaded.epoch_seed(), discovered.primary.epoch_seed());
    assert_eq!(loaded.len(), 2);

    let grace_json = unsigned_topology_to_json(grace).unwrap();
    let loaded_grace = load_unsigned_topology_json(&grace_json).unwrap();
    assert_eq!(loaded_grace.epoch_id(), 1);

    let validated = BlindNodeBuilder::new()
        .ephemeral_identity()
        .unsigned_topology(loaded)
        .grace_topology(loaded_grace)
        .validate_offline();
    assert!(validated.is_ok());
}

#[tokio::test]
async fn discover_report_keeps_diagnostics_when_no_announcements_survive() {
    let config = test_config();
    let mut http = MapDiscoveryHttp::new();
    http.insert("http://rpc.test/status", rpc_status(250));
    http.insert("http://rpc.test/block?height=200", rpc_block(0xAA));
    let nodes = vec![explorer_node(
        1,
        "id-a",
        true,
        "5000",
        "no announcement here",
    )];
    http.insert(
        explorer_page_url("http://node-status.test", 0, EXPLORER_PAGE_SIZE),
        explorer_page(&nodes),
    );
    http.insert(
        skimmed_page_url("http://nym-api.test", 0, SKIMMED_PAGE_SIZE),
        skimmed_page(&[(1, serde_json::json!("EntryGateway"), "0.99")]),
    );

    let report = discover_unsigned_topology_report_with(&config, &http)
        .await
        .unwrap();
    assert!(report.discovered.is_none());
    assert_eq!(report.metadata.latest_height, 250);
    assert_eq!(report.metadata.epoch_id, 2);
    assert_eq!(report.metadata.boundary_height, 200);
    assert_eq!(
        report.metadata.epoch_seed,
        derive_epoch_seed(2, 200, &[0xAA; 32])
    );
    assert!(!report.metadata.grace_active());
    assert_eq!(report.metadata.explorer_nodes_fetched, 1);
    assert_eq!(report.metadata.skimmed_nodes_fetched, 1);
    assert_eq!(report.metadata.active_high_score_nodes, 1);
    assert_eq!(report.metadata.valid_announcements_found, 0);
    assert_eq!(report.metadata.valid_blind_relays, 0);

    let err = discover_unsigned_topology_with(&config, &http)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no usable relays"));
}
