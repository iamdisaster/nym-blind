//! JSON schemas confirmed against live Nyx and Node Status responses.
//!
//! - `GET {rpc}/abci_query?path=&data=&height=N` → JSON-RPC `result.response.value` (base64)
//! - `GET {node-status}/explorer/v3/nym-nodes?page=&size=` → `items[].node_id` and
//!   `items[].description.details`

use serde::Deserialize;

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
