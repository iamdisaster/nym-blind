//! Fetch Node Status explorer pages and Nym API skimmed role/performance rows.

use std::collections::{HashMap, HashSet};

use super::http::{join_url, DiscoveryHttp};
use super::schema::{parse_score, ExplorerNode, ExplorerPage, SkimmedNode, SkimmedResponse};
use super::DiscoveryError;

/// Explorer page size requested from the Node Status API.
pub const EXPLORER_PAGE_SIZE: u32 = 100;
/// Skimmed page size requested from the Nym validator API.
pub const SKIMMED_PAGE_SIZE: u32 = 500;
const MAX_PAGES: u32 = 10_000;

/// Role + performance for one mixnet node id.
#[derive(Debug, Clone)]
pub struct SkimmedView {
    /// Raw skimmed `role` JSON.
    pub role: serde_json::Value,
    /// Parsed last-24h performance score, if present.
    pub performance: Option<f64>,
}

/// Combined directory snapshot used by the Sybil / announcement filters.
#[derive(Debug, Clone)]
pub struct DirectorySnapshot {
    /// Explorer nodes, including `description.details`.
    pub explorer: Vec<ExplorerNode>,
    /// Skimmed role/performance keyed by `node_id`.
    pub skimmed: HashMap<u32, SkimmedView>,
}

/// Build the Node Status explorer URL for one page.
pub fn explorer_page_url(base: &str, page: u32, size: u32) -> String {
    format!(
        "{}?page={page}&size={size}",
        join_url(base, "explorer/v3/nym-nodes")
    )
}

/// Build the Nym API skimmed URL for one page.
pub fn skimmed_page_url(base: &str, page: u32, per_page: u32) -> String {
    format!(
        "{}?page={page}&per_page={per_page}",
        join_url(base, "v2/unstable/nym-nodes/skimmed")
    )
}

/// Fetch explorer + skimmed data, failing over across configured base URLs.
pub async fn fetch_directory(
    http: &dyn DiscoveryHttp,
    nym_api_urls: &[String],
    node_status_urls: &[String],
) -> Result<DirectorySnapshot, DiscoveryError> {
    let explorer = fetch_explorer_with_failover(http, node_status_urls).await?;
    let skimmed = fetch_skimmed_with_failover(http, nym_api_urls).await?;
    Ok(DirectorySnapshot { explorer, skimmed })
}

async fn fetch_explorer_with_failover(
    http: &dyn DiscoveryHttp,
    bases: &[String],
) -> Result<Vec<ExplorerNode>, DiscoveryError> {
    let mut last_err = DiscoveryError::Directory("no Node Status URLs succeeded".to_string());
    for base in bases {
        if base.trim().is_empty() {
            continue;
        }
        match fetch_all_explorer(http, base).await {
            Ok(nodes) => return Ok(nodes),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

async fn fetch_skimmed_with_failover(
    http: &dyn DiscoveryHttp,
    bases: &[String],
) -> Result<HashMap<u32, SkimmedView>, DiscoveryError> {
    let mut last_err = DiscoveryError::Directory("no Nym API URLs succeeded".to_string());
    for base in bases {
        if base.trim().is_empty() {
            continue;
        }
        match fetch_all_skimmed(http, base).await {
            Ok(nodes) => return Ok(nodes),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

async fn fetch_all_explorer(
    http: &dyn DiscoveryHttp,
    base: &str,
) -> Result<Vec<ExplorerNode>, DiscoveryError> {
    let mut nodes = Vec::new();
    let mut seen = HashSet::new();
    let mut page = 0u32;
    loop {
        if page >= MAX_PAGES {
            return Err(DiscoveryError::Directory(
                "explorer pagination exceeded safety limit".to_string(),
            ));
        }
        let url = explorer_page_url(base, page, EXPLORER_PAGE_SIZE);
        let body = http.get_text(&url).await?;
        let parsed: ExplorerPage = serde_json::from_str(&body).map_err(|e| {
            DiscoveryError::Directory(format!("invalid explorer page from {url}: {e}"))
        })?;
        if parsed.items.is_empty() {
            break;
        }
        let mut new_ids = 0usize;
        for item in parsed.items {
            if seen.insert(item.node_id) {
                new_ids += 1;
                nodes.push(item);
            }
        }
        if new_ids == 0 {
            break;
        }
        if parsed.total > 0 && nodes.len() as u32 >= parsed.total {
            break;
        }
        page = page.saturating_add(1);
    }
    Ok(nodes)
}

async fn fetch_all_skimmed(
    http: &dyn DiscoveryHttp,
    base: &str,
) -> Result<HashMap<u32, SkimmedView>, DiscoveryError> {
    let mut nodes: HashMap<u32, SkimmedView> = HashMap::new();
    let mut conflicted = HashSet::new();
    let mut page = 0u32;
    loop {
        if page >= MAX_PAGES {
            return Err(DiscoveryError::Directory(
                "skimmed pagination exceeded safety limit".to_string(),
            ));
        }
        let url = skimmed_page_url(base, page, SKIMMED_PAGE_SIZE);
        let body = http.get_text(&url).await?;
        let parsed: SkimmedResponse = serde_json::from_str(&body).map_err(|e| {
            DiscoveryError::Directory(format!("invalid skimmed page from {url}: {e}"))
        })?;
        if parsed.nodes.data.is_empty() {
            break;
        }
        let mut new_ids = 0usize;
        for item in parsed.nodes.data {
            if conflicted.contains(&item.node_id) {
                continue;
            }
            let view = skimmed_view(&item);
            match nodes.get(&item.node_id) {
                Some(existing)
                    if existing.role != view.role || existing.performance != view.performance =>
                {
                    nodes.remove(&item.node_id);
                    conflicted.insert(item.node_id);
                }
                Some(_) => {}
                None => {
                    new_ids += 1;
                    nodes.insert(item.node_id, view);
                }
            }
        }
        if new_ids == 0 {
            break;
        }
        if parsed.nodes.pagination.total > 0 && nodes.len() >= parsed.nodes.pagination.total {
            break;
        }
        page = page.saturating_add(1);
    }
    Ok(nodes)
}

fn skimmed_view(item: &SkimmedNode) -> SkimmedView {
    SkimmedView {
        role: item.role.clone(),
        performance: parse_score(&item.performance),
    }
}
