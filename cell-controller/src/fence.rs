//! Persistent revision fence re-exported from `snapshot-protocol` so the
//! controller and every other snapshot verifier share one durable store.
//! The control-plane URL policy remains controller-specific.

pub use snapshot_protocol::fence::{
    FenceAttestation, FenceError, FenceState, FenceStore, FileFenceStore, MemoryFenceStore,
};

/// Control-plane URL policy: HTTPS required. Plain HTTP is accepted only
/// when the deployment explicitly opts into local/test mode
/// (`allow_insecure_http = true` in the controller config).
pub fn validate_control_plane_url(url: &str, allow_insecure_http: bool) -> Result<(), String> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if url.starts_with("http://") && allow_insecure_http {
        return Ok(());
    }
    Err(format!(
        "control_plane_url must be https:// (got '{}...'); set allow_insecure_http = true only for local/test",
        url.split("://").next().unwrap_or(url)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_policy() {
        assert!(validate_control_plane_url("https://cp.internal", false).is_ok());
        assert!(validate_control_plane_url("http://cp.internal", false).is_err());
        assert!(validate_control_plane_url("http://127.0.0.1:3000", true).is_ok());
        assert!(validate_control_plane_url("ftp://x", true).is_err());
    }
}
