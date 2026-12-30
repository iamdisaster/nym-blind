/// Decode a 32-byte value written as 64 hex characters.
pub(crate) fn decode_32_hex(input: &str, field: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(input.trim()).map_err(|e| format!("invalid hex for {field}: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("{field} must be 32 bytes (64 hex chars), got {}", v.len()))
}

/// Wait for either `SIGINT` (`Ctrl-C`) or Unix `SIGTERM` for graceful teardown.
pub async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
