//! JSON schemas confirmed against live Nyx and Node Status responses.
//!
//! - `GET {rpc}/status` → JSON-RPC `result.sync_info.latest_block_height` (decimal string)
//! - `GET {rpc}/block?height=N` → JSON-RPC `result.block_id.hash` (64 hex chars)
//! - `GET {rpc}/abci_query?path=&data=&height=N` → JSON-RPC `result.response.value` (base64)
//! - `GET {node-status}/explorer/v3/nym-nodes?page=&size=` → `items[].node_id` and
//!   `items[].description.details`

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

/// `/abci_query` result.
#[derive(Debug, Deserialize)]
pub struct AbciQueryResult {
    /// Answer of the application.
    pub response: AbciResponse,
}

/// Answer to one contract query.
#[derive(Debug, Deserialize)]
pub struct AbciResponse {
    /// Zero on success.
    #[serde(default)]
    pub code: u32,
    /// Error text.
    #[serde(default)]
    pub log: String,
    /// Base64 protobuf.
    #[serde(default)]
    pub value: Option<String>,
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
