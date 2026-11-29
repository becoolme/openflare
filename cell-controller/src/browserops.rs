//! `BROWSER_RUN` cell-op executor — control-plane-initiated Browser Run
//! quick actions through a tenant-local runner worker.
//!
//! Trust boundary: the op row carries the runner worker id; the payload
//! carries only routing + action input (`host`, `action`, `input`, `token`).
//! The executor never lets the payload choose a host header outside strict
//! hostname syntax, never follows redirects, and only ever posts to the
//! configured loopback tenant-ingress base. The runner itself performs the
//! tenant-scoped `env.BROWSER` work; this process is only an authenticated
//! control-plane transport bridge.
//!
//! Rolling compatibility: the capability bit is emitted only when the
//! executor is configured and validates. Cells without `[browser_run]`
//! never pull the kind to a fake failure — it remains pending server-side
//! until the control plane expires it.

use std::time::Duration;

use serde::Deserialize;

use crate::execset::{CellOp, CellOpAck};

pub const BROWSER_RUN_KIND: &str = "BROWSER_RUN";
pub const BROWSER_RUN_ACTIONS: [&str; 3] = ["content", "screenshot", "pdf"];
const MAX_INPUT_BYTES: usize = 256 * 1024;
const MAX_HOST_CHARS: usize = 253;
const MAX_ERROR_CHARS: usize = 512;

pub fn is_browser_run_kind(kind: &str) -> bool {
    kind == BROWSER_RUN_KIND
}

fn truncate(s: &str, max: usize) -> String {
    crate::execset::truncate_utf16(s, max).0
}

fn failed(op: &CellOp, error: &str) -> CellOpAck {
    CellOpAck {
        seq: op.seq,
        status: "FAILED",
        result: None,
        error: Some(truncate(error, MAX_ERROR_CHARS)),
    }
}

/// `[browser_run]` — tenant-ingress bridge wiring. `ingressBase` must be
/// loopback HTTP because production runs cell-controller in the same pod /
/// network namespace as vrt-host; accepting a remote base would make this a
/// confused-deputy primitive. `maxResultBytes` bounds the JSON result before
/// it enters the op journal.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrowserRunConfig {
    pub ingress_base: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_result_bytes")]
    pub max_result_bytes: usize,
}

fn default_timeout_ms() -> u64 {
    30_000
}
fn default_max_result_bytes() -> usize {
    1024 * 1024
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunPayload {
    host: String,
    action: String,
    input: serde_json::Value,
    token: String,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn expected_runner_host(worker_id: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(worker_id.as_bytes());
    format!("br-{}.browser-run.internal", hex::encode(&digest[..8]))
}

fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_HOST_CHARS || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn valid_token(token: &str) -> bool {
    (32..=128).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn validate_loopback_base(base: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(base).map_err(|e| format!("browser_run ingressBase: {e}"))?;
    if url.scheme() != "http" {
        return Err("browser_run ingressBase must be http (loopback)".to_string());
    }
    if url.username() != ""
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
    {
        return Err("browser_run ingressBase must be an origin only".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "browser_run ingressBase has no host".to_string())?;
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    if !loopback {
        return Err("browser_run ingressBase must be loopback".to_string());
    }
    Ok(base.trim_end_matches('/').to_string())
}

pub struct BrowserRunExecutor {
    ingress_base: String,
    http: reqwest::Client,
    max_result_bytes: usize,
}

impl BrowserRunExecutor {
    pub fn connect(config: &BrowserRunConfig) -> Result<Self, String> {
        let ingress_base = validate_loopback_base(&config.ingress_base)?;
        if config.timeout_ms == 0 || config.timeout_ms > 120_000 {
            return Err("browser_run timeoutMs must be 1..120000".to_string());
        }
        // The control plane's cell-op ack endpoint reads at most 2 MiB,
        // including the ack envelope and JSON escaping. Keep results well
        // below that boundary; larger screenshots/PDFs need a future artifact
        // handoff rather than silent redelivery loops.
        if config.max_result_bytes == 0 || config.max_result_bytes > 1024 * 1024 {
            return Err("browser_run maxResultBytes must be 1..1048576".to_string());
        }
        let timeout = Duration::from_millis(config.timeout_ms);
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("browser_run http client: {e}"))?;
        Ok(Self {
            ingress_base,
            http,
            max_result_bytes: config.max_result_bytes,
        })
    }

    async fn bounded_json(
        mut response: reqwest::Response,
        max: usize,
    ) -> Result<serde_json::Value, &'static str> {
        if response.content_length().is_some_and(|n| n as usize > max) {
            return Err("runner result too large");
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "runner response read failed")?
        {
            if bytes.len() + chunk.len() > max {
                return Err("runner result too large");
            }
            bytes.extend_from_slice(&chunk);
        }
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| "runner returned non-json")?;
        if !value.is_object() {
            return Err("runner result must be an object");
        }
        Ok(value)
    }

    pub async fn execute(&self, op: &CellOp) -> CellOpAck {
        if let Some(deadline) = op.expires_at {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            if now >= deadline {
                return CellOpAck {
                    seq: op.seq,
                    status: "EXPIRED",
                    result: None,
                    error: Some("dispatch deadline passed".into()),
                };
            }
        }
        if !valid_id(&op.worker_id) {
            return failed(op, "invalid worker scope");
        }
        let payload: RunPayload = match serde_json::from_value(op.payload.clone()) {
            Ok(p) => p,
            Err(_) => return failed(op, "malformed browser run payload"),
        };
        // The control plane derives the runner route from the op's worker
        // scope. Enforcing that relation here means a malformed/forged op
        // cannot be steered at an arbitrary tenant worker hostname.
        if !valid_host(&payload.host) || payload.host != expected_runner_host(&op.worker_id) {
            return failed(op, "invalid runner host");
        }
        if !BROWSER_RUN_ACTIONS.contains(&payload.action.as_str()) {
            return failed(op, "unsupported browser run action");
        }
        if !valid_token(&payload.token) {
            return failed(op, "invalid runner token");
        }
        let input_size = match serde_json::to_vec(&payload.input) {
            Ok(v) => v.len(),
            Err(_) => return failed(op, "invalid action input"),
        };
        if input_size > MAX_INPUT_BYTES {
            return failed(op, "action input too large");
        }
        let url = format!("{}/__openflare/browser-run", self.ingress_base);
        let body = serde_json::json!({
            "action": payload.action,
            "input": payload.input,
        });
        let response = match self
            .http
            .post(&url)
            .header(reqwest::header::HOST, payload.host)
            .header("x-openflare-browser-run-token", payload.token)
            .json(&body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return failed(op, "runner transport failed"),
        };
        let status = response.status();
        if !status.is_success() {
            return failed(
                op,
                &format!("runner rejected action: HTTP {}", status.as_u16()),
            );
        }
        match Self::bounded_json(response, self.max_result_bytes).await {
            Ok(result) => CellOpAck {
                seq: op.seq,
                status: "DONE",
                result: Some(result),
                error: None,
            },
            Err(e) => failed(op, e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_validation_is_strict() {
        assert!(valid_host("br-a.browser-run.internal"));
        assert!(valid_host("a-b.example.com"));
        assert!(!valid_host("evil@example.com"));
        assert!(!valid_host("example.com:443"));
        assert!(!valid_host("a..example.com"));
        assert!(!valid_host("-bad.example.com"));
        assert!(!valid_host("Bad.example.com"));
    }

    #[test]
    fn loopback_base_is_required() {
        assert!(validate_loopback_base("http://127.0.0.1:8080").is_ok());
        assert!(validate_loopback_base("http://localhost:8080").is_ok());
        assert!(validate_loopback_base("https://127.0.0.1:8080").is_err());
        assert!(validate_loopback_base("http://example.com:8080").is_err());
        assert!(validate_loopback_base("http://127.0.0.1:8080/path").is_err());
    }

    #[test]
    fn runner_host_is_bound_to_worker_scope() {
        let host = expected_runner_host("team:of-browser-run-runner");
        assert!(host.starts_with("br-"));
        assert!(host.ends_with(".browser-run.internal"));
        assert_eq!(
            host.len(),
            "br-".len() + 16 + ".browser-run.internal".len()
        );
        assert_ne!(host, expected_runner_host("other:of-browser-run-runner"));
    }

    #[test]
    fn token_shape_is_bounded() {
        assert!(valid_token(&"a".repeat(32)));
        assert!(valid_token(&"a-B_09".repeat(10)));
        assert!(!valid_token("short"));
        assert!(!valid_token(&format!("{}!", "a".repeat(31))));
    }
}
