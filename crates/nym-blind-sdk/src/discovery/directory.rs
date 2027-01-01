//! Descriptions of the Nym nodes, from the Node Status API.

use std::collections::HashMap;

use relay::epoch::{join_url, DiscoveryHttp};
use tracing::warn;

use super::schema::{ExplorerNode, ExplorerPage};
use super::DiscoveryError;

/// Explorer page size requested from the Node Status API, which allows at most 200.
pub const EXPLORER_PAGE_SIZE: u32 = 200;
const MAX_PAGES: u32 = 1_000;
const MAX_PASSES: u32 = 4;

/// Build the Node Status explorer URL for one page.
pub fn explorer_page_url(base: &str, page: u32, size: u32) -> String {
    format!(
        "{}?page={page}&size={size}",
        join_url(base, "explorer/v3/nym-nodes")
    )
}

/// Fetch all descriptions from the first server that answers.
pub async fn fetch_descriptions(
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

/// Read every page until all nodes have been seen.
///
/// The server sorts its list anew from time to time, and a cache in front of it keeps each
/// page for a while. Pages from different moments do not fit together: some nodes come twice
/// and others not at all. The same question would bring the same pages from the cache, so
/// each further pass asks for pages of another size.
async fn fetch_all_explorer(
    http: &dyn DiscoveryHttp,
    base: &str,
) -> Result<Vec<ExplorerNode>, DiscoveryError> {
    let mut nodes: HashMap<u32, ExplorerNode> = HashMap::new();
    let mut total = 0usize;
    for pass in 0..MAX_PASSES {
        let size = EXPLORER_PAGE_SIZE - pass;
        let mut rows = 0usize;
        for page in 0..MAX_PAGES {
            let url = explorer_page_url(base, page, size);
            let body = http.get_text(&url).await?;
            let parsed: ExplorerPage = serde_json::from_str(&body).map_err(|e| {
                DiscoveryError::Directory(format!("invalid explorer page from {url}: {e}"))
            })?;
            total = parsed.total as usize;
            rows += parsed.items.len();
            let last = parsed.items.is_empty() || rows >= total;
            // A later pass is newer, so it replaces what an earlier one said.
            nodes.extend(parsed.items.into_iter().map(|node| (node.node_id, node)));
            if last {
                break;
            }
        }
        if nodes.len() >= total {
            break;
        }
    }
    if nodes.len() < total {
        warn!(
            read = nodes.len(),
            total, "the list of Nym nodes is incomplete"
        );
    }
    Ok(nodes.into_values().collect())
}
