//! HTTP abstraction so discovery can run against live endpoints or offline fixtures.

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;

use super::DiscoveryError;

/// Minimal GET client used by epoch resolution and node discovery.
#[async_trait]
pub trait DiscoveryHttp: Send + Sync {
    /// Fetch `url` and return the response body as UTF-8 text.
    async fn get_text(&self, url: &str) -> Result<String, DiscoveryError>;
}

/// Production [`DiscoveryHttp`] backed by `reqwest` (already present in the workspace lockfile).
#[derive(Debug, Clone)]
pub struct ReqwestDiscoveryHttp {
    client: reqwest::Client,
}

impl ReqwestDiscoveryHttp {
    /// Build a client with a 30s timeout.
    pub fn new() -> Result<Self, DiscoveryError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("nym-blind-discovery/1.0")
            .build()
            .map_err(|e| DiscoveryError::Http(format!("failed building HTTP client: {e}")))?;
        Ok(Self { client })
    }
}

#[async_trait]
impl DiscoveryHttp for ReqwestDiscoveryHttp {
    async fn get_text(&self, url: &str) -> Result<String, DiscoveryError> {
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| DiscoveryError::Http(format!("GET {url} failed: {e}")))?;
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| DiscoveryError::Http(format!("GET {url} body read failed: {e}")))?;
        if !status.is_success() {
            return Err(DiscoveryError::Http(format!(
                "GET {url} returned HTTP {status}"
            )));
        }
        Ok(body)
    }
}

/// In-memory fixture client for offline tests.
#[derive(Debug, Default, Clone)]
pub struct MapDiscoveryHttp {
    responses: HashMap<String, String>,
}

impl MapDiscoveryHttp {
    /// Create an empty fixture map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a canned response for an exact URL.
    pub fn insert(&mut self, url: impl Into<String>, body: impl Into<String>) {
        self.responses.insert(url.into(), body.into());
    }
}

#[async_trait]
impl DiscoveryHttp for MapDiscoveryHttp {
    async fn get_text(&self, url: &str) -> Result<String, DiscoveryError> {
        self.responses
            .get(url)
            .cloned()
            .ok_or_else(|| DiscoveryError::Http(format!("no fixture registered for GET {url}")))
    }
}

/// Join a base URL and a path without duplicating slashes.
pub fn join_url(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim().trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}
