//! Client side of the of-host control-listener bearer token.
//!
//! Each of-host writes a random token to `control-token` in its
//! pod-delivery directory (the `[[pods]].dir` this controller already
//! writes envelopes into) and requires it as `Authorization: Bearer` on
//! its control admin routes. This module maps a pod's control base URL
//! (`[[pods]].readyz`) to that file and attaches the header to outgoing
//! requests.
//!
//! The file is re-read on every request: of-host may create it after the
//! controller starts, and it is a few bytes on a local directory. A
//! missing or invalid file means no header is sent, which keeps an older
//! of-host (that does not check the token yet) working during a rolling
//! upgrade. The token value is never logged.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

/// File name of the control token inside a pod-delivery directory.
/// Must match `of_host::control_auth::TOKEN_FILE_NAME`.
pub const TOKEN_FILE_NAME: &str = "control-token";

/// Upper bound on an accepted token file (bytes, before trimming).
const MAX_TOKEN_BYTES: u64 = 512;

fn registry() -> &'static RwLock<HashMap<String, PathBuf>> {
    static REGISTRY: OnceLock<RwLock<HashMap<String, PathBuf>>> = OnceLock::new();
    REGISTRY.get_or_init(|| RwLock::new(HashMap::new()))
}

fn normalize(base: &str) -> &str {
    base.trim_end_matches('/')
}

/// Remember that requests to `base` (a control listener base URL such
/// as `http://127.0.0.1:9091`) authenticate with the token stored at
/// `token_file`. Re-registering a base replaces the previous path.
pub fn register(base: &str, token_file: impl Into<PathBuf>) {
    let mut map = registry().write().unwrap_or_else(|e| e.into_inner());
    map.insert(normalize(base).to_string(), token_file.into());
}

/// [`register`] for a pod-delivery directory: the token file is
/// `<dir>/control-token`.
pub fn register_pod_dir(base: &str, dir: &Path) {
    register(base, dir.join(TOKEN_FILE_NAME));
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= 256 && token.bytes().all(|b| b.is_ascii_graphic())
}

/// Read a token file; `None` when missing, oversized or malformed.
pub fn read_token_file(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    let token = raw.trim();
    valid_token(token).then(|| token.to_string())
}

/// Current token for the control listener at `base`, if one is
/// registered and its file is readable.
pub fn token_for(base: &str) -> Option<String> {
    let path = {
        let map = registry().read().unwrap_or_else(|e| e.into_inner());
        map.get(normalize(base))?.clone()
    };
    read_token_file(&path)
}

/// Attach the control-listener bearer token for `base` to a request.
pub trait ControlAuth {
    /// Add `Authorization: Bearer <token>` when a token is known for
    /// `base`; otherwise return the request unchanged.
    fn control_auth(self, base: &str) -> Self;
}

impl ControlAuth for reqwest::RequestBuilder {
    fn control_auth(self, base: &str) -> Self {
        match token_for(base) {
            Some(token) => self.bearer_auth(token),
            None => self,
        }
    }
}

/// `POST {base}{path}` on `client` with the control token for `base`.
pub fn post(client: &reqwest::Client, base: &str, path: &str) -> reqwest::RequestBuilder {
    client.post(format!("{base}{path}")).control_auth(base)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_base_reads_token_file() {
        let dir = tempfile::tempdir().unwrap();
        let base = "http://127.0.0.1:65001/";
        register_pod_dir(base, dir.path());
        assert_eq!(token_for("http://127.0.0.1:65001"), None);
        std::fs::write(dir.path().join(TOKEN_FILE_NAME), "abc123\n").unwrap();
        assert_eq!(
            token_for("http://127.0.0.1:65001").as_deref(),
            Some("abc123")
        );
        assert_eq!(token_for(base).as_deref(), Some("abc123"));
        // Rotation is picked up on the next request.
        std::fs::write(dir.path().join(TOKEN_FILE_NAME), "def456").unwrap();
        assert_eq!(token_for(base).as_deref(), Some("def456"));
    }

    #[test]
    fn unknown_base_or_bad_file_sends_nothing() {
        assert_eq!(token_for("http://127.0.0.1:65002"), None);
        let dir = tempfile::tempdir().unwrap();
        register_pod_dir("http://127.0.0.1:65003", dir.path());
        std::fs::write(dir.path().join(TOKEN_FILE_NAME), "has space").unwrap();
        assert_eq!(token_for("http://127.0.0.1:65003"), None);
        std::fs::write(dir.path().join(TOKEN_FILE_NAME), "  \n").unwrap();
        assert_eq!(token_for("http://127.0.0.1:65003"), None);
    }

    #[test]
    fn request_builder_gets_bearer_header() {
        let dir = tempfile::tempdir().unwrap();
        register_pod_dir("http://127.0.0.1:65004", dir.path());
        std::fs::write(dir.path().join(TOKEN_FILE_NAME), "tok").unwrap();
        let req = reqwest::Client::new()
            .post("http://127.0.0.1:65004/v1/wfops")
            .control_auth("http://127.0.0.1:65004")
            .build()
            .unwrap();
        assert_eq!(
            req.headers().get(reqwest::header::AUTHORIZATION).unwrap(),
            "Bearer tok"
        );
        let req = reqwest::Client::new()
            .post("http://127.0.0.1:65005/v1/wfops")
            .control_auth("http://127.0.0.1:65005")
            .build()
            .unwrap();
        assert!(req.headers().get(reqwest::header::AUTHORIZATION).is_none());
    }
}
