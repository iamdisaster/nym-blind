use base64::Engine as _;
use core_crypto::RelayId;
use relay::epoch::{derive_epoch_seed, EpochError};
use serde_json::{json, Value};
use transport::{load_unsigned_topology_json, unsigned_topology_to_json};

use super::chain::parse_fixed;
use super::*;
use crate::node::BlindNodeBuilder;

fn key(seed: u8) -> String {
    bs58::encode([seed; 32]).into_string()
}

fn nym_addr(seed: u8) -> String {
    format!(
        "{}.{}@{}",
        key(seed),
        key(seed.wrapping_add(1)),
        key(seed.wrapping_add(2))
    )
}

fn test_config() -> DiscoveryConfig {
    DiscoveryConfig {
        nyx_rpc_urls: vec!["http://rpc.test".to_string()],
        node_status_urls: vec!["http://node-status.test".to_string()],
        mixnet_contract: "n1mixnet".to_string(),
        performance_contract: "n1performance".to_string(),
        epoch_blocks: 100,
        grace_blocks: 10,
        min_relays: 2,
        ..DiscoveryConfig::default()
    }
}

/// A Nym node as the chain and the directory show it.
#[derive(Clone)]
struct Node {
    id: u32,
    owner: String,
    identity: u8,
    stake_nym: u64,
    score: &'static str,
    details: String,
}

/// A node that may take part, with a relay that counts from epoch 1.
fn good(id: u32, identity: u8) -> Node {
    Node {
        id,
        owner: format!("owner-{id}"),
        identity,
        stake_nym: 100_000,
        score: "0.9",
        details: format_announce_line(1, &nym_addr(identity)),
    }
}

const SCORING_EPOCH: u64 = 500;

fn contract_answer(answer: &Value) -> String {
    let data = answer.to_string();
    let mut raw = vec![0x0A];
    let mut len = data.len();
    while len >= 0x80 {
        raw.push((len & 0x7F) as u8 | 0x80);
        len >>= 7;
    }
    raw.push(len as u8);
    raw.extend_from_slice(data.as_bytes());
    let value = base64::engine::general_purpose::STANDARD.encode(raw);
    json!({ "result": { "response": { "code": 0, "log": "", "value": value } } }).to_string()
}

/// Write what the chain says about `nodes` at block `height`.
fn add_chain(http: &mut MapDiscoveryHttp, rpc: &str, height: u64, nodes: &[Node]) {
    http.insert(
        contract_query_url(
            rpc,
            "n1performance",
            &json!({ "last_submitted_measurement": {} }),
            height,
        ),
        contract_answer(&json!({ "data": { "epoch_id": SCORING_EPOCH } })),
    );
    for node in nodes {
        http.insert(
            contract_query_url(
                rpc,
                "n1mixnet",
                &json!({ "get_nym_node_details": { "node_id": node.id } }),
                height,
            ),
            contract_answer(&json!({ "node_id": node.id, "details": {
                "bond_information": {
                    "owner": node.owner,
                    "is_unbonding": false,
                    "node": { "identity_key": key(node.identity) }
                },
                "rewarding_details": {
                    "operator": "1000000.987654321",
                    "delegates": format!("{}.5", u128::from(node.stake_nym) * 1_000_000 - 1_000_000)
                }
            } })),
        );
        let scores: Vec<Value> = (SCORING_EPOCH - 24..SCORING_EPOCH)
            .map(|epoch| json!({ "epoch_id": epoch, "score": node.score }))
            .collect();
        http.insert(
            contract_query_url(
                rpc,
                "n1performance",
                &json!({ "node_performance_paged": {
                    "node_id": node.id, "start_after": SCORING_EPOCH - 25, "limit": 24 } }),
                height,
            ),
            contract_answer(&json!({ "node_id": node.id, "performance": scores })),
        );
    }
}

fn add_directory(http: &mut MapDiscoveryHttp, nodes: &[Node]) {
    let items: Vec<Value> = nodes
        .iter()
        .map(|n| json!({ "node_id": n.id, "description": { "details": n.details } }))
        .collect();
    http.insert(
        explorer_page_url("http://node-status.test", 0, EXPLORER_PAGE_SIZE),
        json!({ "page": 0, "size": 100, "total": items.len(), "items": items }).to_string(),
    );
}

/// Epoch 2 began at block 200; the newest block is `latest`.
fn network(latest: u64, nodes: &[Node]) -> MapDiscoveryHttp {
    let mut http = MapDiscoveryHttp::new();
    http.insert("http://rpc.test/status", rpc_status(latest));
    http.insert("http://rpc.test/block?height=200", rpc_block(0xAA));
    http.insert("http://rpc.test/block?height=100", rpc_block(0xBB));
    add_chain(&mut http, "http://rpc.test", 200, nodes);
    add_directory(&mut http, nodes);
    http
}

async fn report(http: &MapDiscoveryHttp) -> DiscoveryReport {
    discover_unsigned_topology_report_with(&test_config(), http)
        .await
        .unwrap()
}

fn rpc_status(height: u64) -> String {
    format!(r#"{{"jsonrpc":"2.0","result":{{"sync_info":{{"latest_block_height":"{height}"}}}}}}"#)
}

fn rpc_block(hash_byte: u8) -> String {
    let hash = hex::encode_upper([hash_byte; 32]);
    format!(r#"{{"jsonrpc":"2.0","result":{{"block_id":{{"hash":"{hash}"}}}}}}"#)
}

#[test]
fn fixed_point_numbers_are_cut_not_rounded() {
    assert_eq!(parse_fixed("0.9999999", 6), Some(999_999));
    assert_eq!(parse_fixed("1", 6), Some(1_000_000));
    assert_eq!(parse_fixed("28787352600.528216", 0), Some(28_787_352_600));
    for wrong in ["", ".5", "-1", "1e3", "1.2.3", "NaN"] {
        assert_eq!(parse_fixed(wrong, 6), None, "{wrong}");
    }
}

#[test]
fn contract_question_is_encoded_like_the_live_one() {
    // Protobuf: field 1 is the contract, field 2 the question.
    let url = contract_query_url(
        "https://rpc.example/",
        "n1abc",
        &json!({ "a": {} }),
        27_200_000,
    );
    assert_eq!(
        url,
        "https://rpc.example/abci_query?path=%22%2Fcosmwasm.wasm.v1.Query%2FSmartContractState%22\
         &data=0x0a056e3161626312087b2261223a7b7d7d&height=27200000&prove=false"
    );
}

#[test]
fn announcement_round_trip_and_invalid_ones() {
    let line = format_announce_line(274, &nym_addr(9));
    assert_eq!(
        parse_nym_blind_announcement(&line),
        Some(Announcement {
            from_epoch: 274,
            address: nym_addr(9)
        })
    );
    let good = nym_addr(8);
    for wrong in [
        format!("nym-blind:={good}"),
        format!("nym-blind:+5={good}"),
        format!("nym-blind:99999999999999999999999={good}"),
        "nym-blind:5=foo.bar@baz".to_string(),
        format!("nym-blind:5={good}@x"),
        format!("blind:5={good}"),
    ] {
        assert_eq!(parse_nym_blind_announcement(&wrong), None, "{wrong}");
    }
}

#[test]
fn an_announcement_counts_from_its_epoch_and_replaces_the_older_one() {
    let (old, new) = (nym_addr(1), nym_addr(2));
    let details = format!(
        "Run by Anna. {} and\n{}\nbye",
        format_announce_line(5, &old),
        format_announce_line(8, &new)
    );
    assert_eq!(announced_relay(&details, 4), AnnouncedRelay::Later(5));
    assert_eq!(
        announced_relay(&details, 5),
        AnnouncedRelay::Address(old.clone())
    );
    assert_eq!(
        announced_relay(&details, 7),
        AnnouncedRelay::Address(old.clone())
    );
    assert_eq!(
        announced_relay(&details, 8),
        AnnouncedRelay::Address(new.clone())
    );
    assert_eq!(announced_relay("nothing here", 8), AnnouncedRelay::None);

    let both = format!(
        "{} {}",
        format_announce_line(5, &old),
        format_announce_line(5, &new)
    );
    assert_eq!(announced_relay(&both, 6), AnnouncedRelay::Ambiguous);
    let twice = format!(
        "{} {}",
        format_announce_line(5, &old),
        format_announce_line(5, &old)
    );
    assert_eq!(announced_relay(&twice, 6), AnnouncedRelay::Address(old));
}

#[tokio::test]
async fn only_nodes_with_stake_and_score_take_part_and_the_reasons_are_told() {
    let low_stake = Node {
        stake_nym: 99_999,
        ..good(3, 0x03)
    };
    let low_score = Node {
        score: "0.899999",
        ..good(4, 0x04)
    };
    let same_owner = Node {
        owner: "owner-1".to_string(),
        ..good(5, 0x05)
    };
    let waits = Node {
        details: format_announce_line(3, &nym_addr(6)),
        ..good(6, 0x06)
    };
    let silent = Node {
        details: "Hello".to_string(),
        ..good(7, 0x07)
    };
    let nodes = [
        good(1, 0x11),
        good(2, 0x22),
        low_stake,
        low_score,
        same_owner,
        waits,
        silent,
    ];
    let mut http = network(250, &nodes);
    http.insert(
        contract_query_url(
            "http://rpc.test",
            "n1mixnet",
            &json!({ "get_nym_node_details": { "node_id": 2 } }),
            200,
        ),
        contract_answer(&json!({ "node_id": 2, "details": null })),
    );

    let report = report(&http).await;
    assert_eq!(report.metadata.nodes_read, 7);
    assert_eq!(report.metadata.usable_relays, 1);
    assert_eq!(
        report.metadata.left_out,
        vec![
            (2, LeftOut::NotBonded),
            (3, LeftOut::LowStake(99_999)),
            (4, LeftOut::LowScore(899_999)),
            (5, LeftOut::SameOwner(1)),
            (6, LeftOut::Waits(3)),
        ]
    );
    assert!(report.discovered.is_none(), "one relay is below min_relays");
    let err = discover_unsigned_topology_with(&test_config(), &http)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("found 1 of at least 2"), "{err}");
}

#[tokio::test]
async fn the_same_epoch_gives_the_same_topology_at_any_time() {
    let nodes = [good(1, 0x33), good(2, 0x11), good(3, 0x22)];
    let early = report(&network(215, &nodes)).await.discovered.unwrap();
    // Later in the epoch the directory lists the nodes in another order, one operator has
    // announced a change for the next epoch, and a new node has appeared.
    let mut later = [
        nodes[2].clone(),
        nodes[0].clone(),
        nodes[1].clone(),
        good(9, 0x44),
    ];
    later[1].details += &format!(" {}", format_announce_line(3, &nym_addr(0x77)));
    later[3].details = format_announce_line(3, &nym_addr(0x44));
    let late = report(&network(299, &later)).await.discovered.unwrap();

    let json = unsigned_topology_to_json(&early.primary).unwrap();
    assert_eq!(json, unsigned_topology_to_json(&late.primary).unwrap());
    let ids: Vec<RelayId> = early.primary.relays().iter().map(|r| r.relay_id).collect();
    assert_eq!(
        ids,
        [0x11, 0x22, 0x33].map(|b| RelayId::from_bytes([b; 32]))
    );
    assert!(early.grace.is_none());
}

#[tokio::test]
async fn copying_an_announcement_neither_removes_nor_renames_the_honest_relay() {
    let thief = Node {
        details: good(1, 0x11).details,
        ..good(8, 0x66)
    };
    let found = report(&network(250, &[good(1, 0x11), good(2, 0x22), thief]))
        .await
        .discovered
        .unwrap();
    let honest = RelayId::from_bytes([0x11; 32]);
    assert_eq!(
        found
            .primary
            .address_of(&honest)
            .map(|a| a.as_str().to_string()),
        Some(nym_addr(0x11))
    );
}

#[tokio::test]
async fn the_grace_epoch_has_its_own_relays_and_the_result_loads() {
    let mut nodes = [good(1, 0x11), good(2, 0x22), good(3, 0x33)];
    nodes[2].details = format_announce_line(2, &nym_addr(0x33));
    let mut http = network(205, &nodes);
    add_chain(&mut http, "http://rpc.test", 100, &nodes);
    let found = discover_unsigned_topology_with(&test_config(), &http)
        .await
        .unwrap();
    assert!(found.metadata.grace_active());
    assert_eq!((found.primary.epoch_id(), found.primary.len()), (2, 3));
    let grace = found.grace.as_ref().unwrap();
    assert_eq!((grace.epoch_id(), grace.len()), (1, 2));
    assert_eq!(grace.epoch_seed(), derive_epoch_seed(1, 100, &[0xBB; 32]));

    let load = |t| load_unsigned_topology_json(&unsigned_topology_to_json(t).unwrap()).unwrap();
    assert!(BlindNodeBuilder::new()
        .ephemeral_identity()
        .unsigned_topology(load(&found.primary))
        .grace_topology(load(grace))
        .validate_offline()
        .is_ok());
}

/// Serves pages from a cache. The first page of the usual size was put there before the list
/// was sorted anew, and the other ones after it.
struct Cached(std::sync::atomic::AtomicUsize);

#[async_trait::async_trait]
impl DiscoveryHttp for Cached {
    async fn get_text(&self, url: &str) -> Result<String, EpochError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let count = 3 * EXPLORER_PAGE_SIZE as usize;
        let (page, size) = (0..5)
            .flat_map(|page| (150..=EXPLORER_PAGE_SIZE).map(move |size| (page, size)))
            .find(|(page, size)| url == explorer_page_url("http://node-status.test", *page, *size))
            .unwrap();
        let old = page == 0 && size == EXPLORER_PAGE_SIZE;
        let start = (page * size) as usize;
        let items: Vec<Value> = (start..count.min(start + size as usize))
            .map(|i| if old { i } else { count - 1 - i })
            .map(|id| json!({ "node_id": id, "description": null }))
            .collect();
        Ok(json!({ "total": count, "items": items }).to_string())
    }
}

#[tokio::test]
async fn all_nodes_are_read_although_cached_pages_do_not_fit_together() {
    let http = Cached(std::sync::atomic::AtomicUsize::new(0));
    let nodes = fetch_descriptions(&http, &["http://node-status.test".to_string()])
        .await
        .unwrap();
    assert_eq!(nodes.len(), 3 * EXPLORER_PAGE_SIZE as usize);
    assert_eq!(http.0.into_inner(), 3 + 4, "pages of 200, then of 199");
}

#[tokio::test]
async fn servers_that_disagree_about_a_node_stop_discovery() {
    let nodes = [good(1, 0x11), good(2, 0x22)];
    let mut http = network(250, &nodes);
    http.insert("http://liar.test/status", rpc_status(250));
    http.insert("http://liar.test/block?height=200", rpc_block(0xAA));
    let richer = [
        Node {
            stake_nym: 500_000,
            ..good(1, 0x11)
        },
        good(2, 0x22),
    ];
    add_chain(&mut http, "http://liar.test", 200, &richer);
    let mut config = test_config();
    config.nyx_rpc_urls.push("http://liar.test".to_string());
    let err = discover_unsigned_topology_with(&config, &http)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("disagree"), "{err}");

    config.nyx_rpc_urls[1] = "http://down.test".to_string();
    assert!(discover_unsigned_topology_with(&config, &http)
        .await
        .is_ok());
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

/// Shows the next of these networks each time somebody asks for the newest block.
struct Passing(std::sync::Mutex<(MapDiscoveryHttp, Vec<MapDiscoveryHttp>)>);

impl Passing {
    fn new(mut networks: Vec<MapDiscoveryHttp>) -> Self {
        networks.reverse();
        Self(std::sync::Mutex::new((MapDiscoveryHttp::new(), networks)))
    }
}

#[async_trait::async_trait]
impl DiscoveryHttp for Passing {
    async fn get_text(&self, url: &str) -> Result<String, EpochError> {
        let now = {
            let mut state = self.0.lock().unwrap();
            if url.ends_with("/status") {
                match state.1.pop() {
                    Some(next) => state.0 = next,
                    None => state.0 = MapDiscoveryHttp::new(),
                }
            }
            state.0.clone()
        };
        now.get_text(url).await
    }
}

/// The epochs handed over while `networks` pass by, with the number of relays in each.
async fn followed(networks: Vec<MapDiscoveryHttp>) -> Vec<(u64, usize, Option<u64>)> {
    let http = Passing::new(networks);
    let seen = std::sync::Mutex::new(Vec::new());
    let config = test_config();
    let follow = follow_topologies(&config, &http, 2, |topologies| {
        let (now, before) = (topologies.primary(), topologies.grace());
        let before = before.map(EpochTopology::epoch_id);
        seen.lock()
            .unwrap()
            .push((now.epoch_id(), now.len(), before));
    });
    let _ = tokio::time::timeout(std::time::Duration::from_secs(36_000), follow).await;
    seen.into_inner().unwrap()
}

/// Epoch 3 began at block 300, and the chain knows `nodes` in both epochs.
fn third_epoch(latest: u64, nodes: &[Node]) -> MapDiscoveryHttp {
    let mut http = network(latest, nodes);
    http.insert("http://rpc.test/block?height=300", rpc_block(0xCC));
    add_chain(&mut http, "http://rpc.test", 300, nodes);
    http
}

#[tokio::test(start_paused = true)]
async fn each_new_epoch_is_handed_over_once_together_with_the_previous_one() {
    let nodes = [good(1, 0x11), good(2, 0x22), good(3, 0x33)];
    let down = MapDiscoveryHttp::new;
    let seen = followed(vec![
        network(250, &nodes),
        down(),
        // The first answer shows the new epoch, the second one comes with the relays.
        third_epoch(304, &nodes),
        third_epoch(304, &nodes),
        // A server that is behind, and the same epoch again.
        network(299, &nodes),
        third_epoch(340, &nodes),
    ])
    .await;
    assert_eq!(seen, [(3, 3, Some(2))]);
}

#[tokio::test(start_paused = true)]
async fn an_epoch_with_too_few_relays_changes_nothing_until_there_are_enough() {
    let nodes = [good(1, 0x11), good(2, 0x22)];
    let alone = [good(1, 0x11)];
    let seen = followed(vec![
        third_epoch(304, &alone),
        third_epoch(304, &alone),
        third_epoch(330, &nodes),
        third_epoch(330, &nodes),
    ])
    .await;
    assert_eq!(seen, [(3, 2, None)], "the previous epoch no longer counts");
}

#[tokio::test]
async fn the_previous_epoch_ends_with_its_last_blocks() {
    let nodes = [good(1, 0x11), good(2, 0x22)];
    let config = test_config();
    let found = report(&third_epoch(304, &nodes)).await.discovered.unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let left = found.grace_until(&config).unwrap() - now;
    assert!((35..=36).contains(&left), "6 blocks are left, got {left} s");

    let found = report(&third_epoch(350, &nodes)).await.discovered.unwrap();
    assert_eq!(found.grace_until(&config), None);
}
