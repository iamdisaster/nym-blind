//! JSON schemas confirmed against live Nyx / Nym / Node Status responses.
//!
//! Confirmed 2026-12-30:
//! - `GET {rpc}/status` → JSON-RPC `result.sync_info.latest_block_height` (decimal string)
//! - `GET {rpc}/block?height=N` → JSON-RPC `result.block_id.hash` (64 hex chars)
//! - `GET {nym-api}/v1/nym-nodes/described` and `/v2/.../described` do **not** include
//!   `description.toml` `details`
//! - `GET {nym-api}/v1/nym-nodes/bonded` includes stake, not `details` / role / performance
//! - `GET {node-status}/explorer/v3/nym-nodes?page=&size=` → `items[].description.details`,
//!   `bonded`, `total_stake`, `identity_key`, `node_id`
//! - `GET {nym-api}/v2/unstable/nym-nodes/skimmed` → `nodes.data[]` with `role` + `performance`
//!
//! `GET https://validator.nymtech.net/api/explorer/v3/nym-nodes` returned HTTP 404; the
//! explorer route is served by the Node Status API, not the validator API.

use serde::Deserialize;
use serde_json::Value;

/// `/status` result.
#[derive(Debug, Deserialize)]
pub struct StatusResult {
    /// Sync metadata including latest height.
    pub sync_info: SyncInfo,
}

/// Tendermint `sync_info`.
#[derive(Debug, Deserialize)]
pub struct SyncInfo {
    /// Latest block height. Live RPC encodes this as a decimal string.
    pub latest_block_height: Value,
}

/// `/block` result.
#[derive(Debug, Deserialize)]
pub struct BlockResult {
    /// Canonical block identifier.
    pub block_id: BlockId,
}

/// Tendermint block ID.
#[derive(Debug, Deserialize)]
pub struct BlockId {
    /// 32-byte block hash as hex.
    pub hash: String,
}

/// Node Status `/explorer/v3/nym-nodes` page.
#[derive(Debug, Deserialize)]
pub struct ExplorerPage {
    /// Zero-based page index.
    #[serde(default)]
    #[allow(dead_code)]
    pub page: u32,
    /// Page size.
    #[serde(default)]
    #[allow(dead_code)]
    pub size: u32,
    /// Total matching nodes.
    #[serde(default)]
    pub total: u32,
    /// Page items.
    #[serde(default)]
    pub items: Vec<ExplorerNode>,
}

/// One Node Status explorer node.
#[derive(Debug, Clone, Deserialize)]
pub struct ExplorerNode {
    /// Mixnet contract node id.
    pub node_id: u32,
    /// Base58 ed25519 identity.
    pub identity_key: String,
    /// Whether the node is currently bonded.
    #[serde(default)]
    pub bonded: bool,
    /// Total stake as a decimal string (unym + rewards).
    #[serde(default)]
    pub total_stake: String,
    /// Operator description from `description.toml`.
    pub description: Option<NodeDescription>,
}

/// `description.toml` fields published by a Nym Node.
#[derive(Debug, Clone, Deserialize)]
pub struct NodeDescription {
    /// Free-form details text that may contain `nym-blind:` announcement lines.
    #[serde(default)]
    pub details: String,
}

/// Nym API `/v2/unstable/nym-nodes/skimmed` response.
#[derive(Debug, Deserialize)]
pub struct SkimmedResponse {
    /// Paginated skimmed nodes.
    pub nodes: SkimmedNodes,
}

/// Paginated skimmed node list. Live mainnet currently returns the full set in one page.
#[derive(Debug, Deserialize)]
pub struct SkimmedNodes {
    /// Pagination metadata.
    #[serde(default)]
    pub pagination: Pagination,
    /// Skimmed node rows.
    #[serde(default)]
    pub data: Vec<SkimmedNode>,
}

/// Pagination block used by Nym API list endpoints.
#[derive(Debug, Default, Deserialize)]
pub struct Pagination {
    /// Total rows.
    #[serde(default)]
    pub total: usize,
    /// Current page.
    #[serde(default)]
    #[allow(dead_code)]
    pub page: u32,
    /// Page size.
    #[serde(default)]
    #[allow(dead_code)]
    pub size: usize,
}

/// Skimmed node row: role + performance, no `details`.
#[derive(Debug, Deserialize)]
pub struct SkimmedNode {
    /// Mixnet contract node id.
    pub node_id: u32,
    /// Active-set role. Live values include `"Inactive"`, `"Standby"`, `"EntryGateway"`,
    /// `"ExitGateway"`, and `{"Mixnode":{"layer":N}}`.
    pub role: Value,
    /// Last-24h performance. Live API encodes this as a decimal string (`"0.99"`).
    pub performance: Value,
}

/// Parse a JSON body that may be a raw object or a Tendermint JSON-RPC envelope.
pub fn unwrap_rpc_result(body: &str) -> Result<Value, super::DiscoveryError> {
    let value: Value = serde_json::from_str(body)
        .map_err(|e| super::DiscoveryError::Rpc(format!("RPC JSON parse failed: {e}")))?;
    if let Some(result) = value.get("result") {
        return Ok(result.clone());
    }
    Ok(value)
}

/// Parse a height that may be a JSON number or a decimal string.
pub fn parse_u64_value(value: &Value, field: &str) -> Result<u64, super::DiscoveryError> {
    if let Some(n) = value.as_u64() {
        return Ok(n);
    }
    if let Some(s) = value.as_str() {
        return s
            .parse::<u64>()
            .map_err(|e| super::DiscoveryError::Rpc(format!("invalid {field} '{s}': {e}")));
    }
    Err(super::DiscoveryError::Rpc(format!(
        "{field} must be a u64 or decimal string"
    )))
}

/// Parse a performance score encoded as a JSON number or decimal string.
pub fn parse_score(value: &Value) -> Option<f64> {
    if let Some(n) = value.as_f64() {
        return Some(n);
    }
    value.as_str()?.parse::<f64>().ok()
}

/// Whether a skimmed `role` value is in the active routing set.
///
/// Active means entry/exit gateway or mix layer 1/2/3. `Inactive` and `Standby` are rejected.
pub fn role_is_active(role: &Value) -> bool {
    if let Some(name) = role.as_str() {
        return matches!(
            name,
            "EntryGateway" | "ExitGateway" | "entry" | "exit" | "gateway"
        );
    }
    role.get("Mixnode")
        .and_then(|m| m.get("layer"))
        .and_then(Value::as_u64)
        .is_some_and(|layer| (1..=3).contains(&layer))
}
