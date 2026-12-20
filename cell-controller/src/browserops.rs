//! `BROWSER_RUN` cell-op executor — control-plane-initiated Browser Run
//! quick actions through a tenant-local runner worker.
//!
//! Trust boundary: the op row carries the runner worker id; the payload
//! carries only routing + action input (`host`, `action`, `input`, `token`).
//! The executor derives the runner hostname from the row's worker scope,
//! proves that exact hostname and a browser binding still belong to that
//! worker in the installed signed `compute.desired`, never follows
//! redirects, and only ever posts to the configured loopback tenant-ingress
//! base. The runner itself performs the tenant-scoped `env.BROWSER` work;
//! this process is only an authenticated control-plane transport bridge.
//!
//! Authority-not-yet-converged states are retried as PENDING rather than
//! terminal failures: validation errors are terminal, but a missing/expired
//! desired snapshot, absent route/binding, or an excluded local pod means no
//! browser action was consumed and a later tick may honestly execute the op.
//! Terminal outcomes are journaled by the generic cell-op loop before ack.
//!
//! Rolling compatibility: the capability bit is emitted only when the
//! executor is configured and validates. Cells without `[browser_run]`
//! never pull the kind to a fake failure — it remains pending server-side
//! until the control plane expires it.

use crate::token::{IntoTokenProvider, SharedTokenProvider};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use snapshot_protocol::compute_desired::{BindingDesired, ComputeDesired};

use crate::execset::{CellOp, CellOpAck};
use crate::lease::{LeaseOutcome, LeaseStore};

pub const BROWSER_RUN_KIND: &str = "BROWSER_RUN";
pub const BROWSER_RUN_ACTIONS: [&str; 3] = ["content", "screenshot", "pdf"];
const MAX_INPUT_BYTES: usize = 256 * 1024;
const MAX_INLINE_HTML_BYTES: usize = 128 * 1024;
const MAX_URL_CHARS: usize = 2048;
const MAX_HOST_CHARS: usize = 253;
const MAX_ERROR_CHARS: usize = 512;
const MAX_CONTENT_TYPE_CHARS: usize = 128;
const RUNNER_RESPONSE_OVERHEAD_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_ARTIFACT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
pub const BROWSER_RUN_ARTIFACT_KIND: &str = "plane-browser-run-artifact";
pub const ARTIFACT_SHA256_HEADER: &str = "x-openflare-browser-artifact-sha256";
pub const ARTIFACT_BYTES_HEADER: &str = "x-openflare-browser-artifact-bytes";
pub const ARTIFACT_CONTENT_TYPE_HEADER: &str = "x-openflare-browser-artifact-content-type";

pub fn is_browser_run_kind(kind: &str) -> bool {
    kind == BROWSER_RUN_KIND
}

fn truncate(s: &str, max: usize) -> String {
    crate::execset::truncate_utf16(s, max).0
}

fn failed(op: &CellOp, error: &str) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "FAILED",
        result: None,
        error: Some(truncate(error, MAX_ERROR_CHARS)),
    }
}

fn expired(op: &CellOp) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "EXPIRED",
        result: None,
        error: Some("dispatch deadline passed".into()),
    }
}

/// Executor outcome. `Defer` means validation/dispatch proved no browser
/// action was consumed, so the generic op loop must leave the row PENDING.
#[derive(Debug, PartialEq)]
pub enum BrowserRunExecution {
    Terminal(CellOpAck),
    Defer,
}

/// `[browser_run]` — tenant-ingress bridge wiring. `ingressBase` must be
/// loopback HTTP because production runs cell-controller in the same pod /
/// network namespace as of-host; accepting a remote base would make this a
/// confused-deputy primitive. `maxResultBytes` bounds the serialized JSON
/// result before it enters the op journal. Larger truthful outputs move to
/// the plane artifact side channel, bounded as decoded bytes by
/// `maxArtifactBytes`; they are never truncated to fit the journal.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrowserRunConfig {
    pub ingress_base: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_result_bytes")]
    pub max_result_bytes: usize,
    #[serde(default = "default_max_artifact_bytes")]
    pub max_artifact_bytes: usize,
}

fn default_timeout_ms() -> u64 {
    30_000
}
fn default_max_result_bytes() -> usize {
    1024 * 1024
}
fn default_max_artifact_bytes() -> usize {
    DEFAULT_MAX_ARTIFACT_BYTES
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

/// Validate the control-plane quick-action input contract locally. The
/// runner validates it again, but the op row is transport input and must
/// never depend on tenant-modifiable runner code for basic shape safety.
fn validate_action_input(input: &serde_json::Value) -> Result<(), &'static str> {
    let obj = input.as_object().ok_or("action input must be an object")?;
    if obj.keys().any(|k| {
        !matches!(
            k.as_str(),
            "url"
                | "html"
                | "timeout"
                | "waitForTimeout"
                | "viewport"
                | "screenshotOptions"
                | "pdfOptions"
        )
    }) {
        return Err("action input carries unknown fields");
    }
    let has_url = obj.contains_key("url");
    let has_html = obj.contains_key("html");
    if has_url == has_html {
        return Err("exactly one of url or html is required");
    }
    if let Some(raw) = obj.get("url") {
        let url = raw.as_str().ok_or("url must be a string")?;
        if url.is_empty() || url.len() > MAX_URL_CHARS {
            return Err("invalid url");
        }
        let parsed = reqwest::Url::parse(url).map_err(|_| "invalid url")?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err("url must be http or https");
        }
    }
    if let Some(raw) = obj.get("html") {
        let html = raw.as_str().ok_or("html must be a string")?;
        if html.is_empty() || html.len() > MAX_INLINE_HTML_BYTES {
            return Err("invalid html");
        }
    }
    for key in ["viewport", "screenshotOptions", "pdfOptions"] {
        if obj.get(key).is_some_and(|v| !v.is_object()) {
            return Err("action options must be objects");
        }
    }
    if let Some(v) = obj.get("timeout") {
        if !v.as_u64().is_some_and(|n| (1000..=25_000).contains(&n)) {
            return Err("invalid timeout");
        }
    }
    if let Some(v) = obj.get("waitForTimeout") {
        if !v.as_u64().is_some_and(|n| n <= 5_000) {
            return Err("invalid waitForTimeout");
        }
    }
    Ok(())
}

/// Validated runner output. `body` is the exact wire string used by the
/// inline JSON contract; `bytes` is the decoded binary payload (or the UTF-8
/// bytes for content) used by the artifact side channel and its integrity
/// digest. The two forms are never mixed: a reference result omits `body`.
struct ValidatedRunnerResult {
    content_type: String,
    encoding: String,
    body: String,
    bytes: Vec<u8>,
}

/// Project the runner response into the exact quick-action input contract.
/// Unknown fields never enter the durable op journal; missing or conflicting
/// required fields mean the runner is not speaking the platform contract.
fn validate_runner_result(
    value: serde_json::Value,
    action: &str,
) -> Result<ValidatedRunnerResult, &'static str> {
    let obj = value.as_object().ok_or("runner result must be an object")?;
    if obj.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err("runner result malformed");
    }
    if obj.get("action").and_then(|v| v.as_str()) != Some(action) {
        return Err("runner result action mismatch");
    }
    let content_type = obj
        .get("contentType")
        .and_then(|v| v.as_str())
        .ok_or("runner result malformed")?;
    if content_type.len() > MAX_CONTENT_TYPE_CHARS
        || content_type.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("runner result malformed");
    }
    let content_type_ok = match action {
        "content" => content_type == "text/html",
        "screenshot" => matches!(content_type, "image/png" | "image/jpeg"),
        "pdf" => content_type == "application/pdf",
        _ => false,
    };
    if !content_type_ok {
        return Err("runner result contentType mismatch");
    }
    let encoding = obj
        .get("encoding")
        .and_then(|v| v.as_str())
        .ok_or("runner result malformed")?;
    let expected_encoding = if action == "content" {
        "utf8"
    } else {
        "base64"
    };
    if encoding != expected_encoding {
        return Err("runner result encoding mismatch");
    }
    let body = obj
        .get("body")
        .and_then(|v| v.as_str())
        .ok_or("runner result malformed")?;
    let bytes = if encoding == "base64" {
        base64::engine::general_purpose::STANDARD
            .decode(body.as_bytes())
            .map_err(|_| "runner result body encoding invalid")?
    } else {
        body.as_bytes().to_vec()
    };
    Ok(ValidatedRunnerResult {
        content_type: content_type.to_string(),
        encoding: encoding.to_string(),
        body: body.to_string(),
        bytes,
    })
}

fn inline_result(validated: &ValidatedRunnerResult, action: &str) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "action": action,
        "contentType": validated.content_type,
        "encoding": validated.encoding,
        "body": validated.body,
    })
}

/// Upper bound for the runner's JSON response. Binary quick-action bytes
/// inflate by exactly 4/3 in base64; ordinary UTF-8 HTML is well below this
/// bound too. The margin covers the small object envelope while keeping a
/// hostile or malformed runner from streaming unbounded JSON into memory.
fn runner_response_budget(max_result_bytes: usize, max_artifact_bytes: usize) -> usize {
    let encoded = max_artifact_bytes
        .saturating_add(2)
        .saturating_div(3)
        .saturating_mul(4);
    max_result_bytes
        .max(encoded)
        .saturating_add(RUNNER_RESPONSE_OVERHEAD_BYTES)
}

/// One decoded quick-action artifact uploaded outside the op journal.
pub struct BrowserRunArtifact {
    pub op_id: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

/// Control-plane artifact side channel. Implementations must make the bytes
/// durable/queryable before returning success; the executor only then mints
/// a reference result, so an ack never points at bytes that were not accepted.
#[async_trait]
pub trait BrowserRunArtifactSink: Send + Sync {
    async fn upload(&self, artifact: BrowserRunArtifact) -> Result<(), String>;
}

/// HTTP artifact uploader using the same scoped cell credential as op pull/ack.
pub struct HttpBrowserRunArtifactSink {
    base_url: String,
    cell_id: String,
    http: reqwest::Client,
    token: SharedTokenProvider,
}

impl HttpBrowserRunArtifactSink {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
    ) -> Result<Self, String> {
        reqwest::Url::parse(base_url).map_err(|e| format!("browser artifact base: {e}"))?;
        if !valid_id(cell_id) {
            return Err("browser artifact cell id is invalid".into());
        }
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .build()
            .map_err(|e| format!("browser artifact http client: {e}"))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            cell_id: cell_id.to_string(),
            http,
            token: token.into_token_provider(),
        })
    }

    fn url(&self, op_id: &str) -> String {
        format!(
            "{}/api/internal/clusters/{}/of/browser-run-artifacts/{}",
            self.base_url, self.cell_id, op_id
        )
    }
}

#[async_trait]
impl BrowserRunArtifactSink for HttpBrowserRunArtifactSink {
    async fn upload(&self, artifact: BrowserRunArtifact) -> Result<(), String> {
        if !valid_id(&artifact.op_id) {
            return Err("browser artifact op id is invalid".into());
        }
        let response = self
            .http
            .put(self.url(&artifact.op_id))
            .bearer_auth(self.token.token())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(ARTIFACT_SHA256_HEADER, artifact.sha256.as_str())
            .header(ARTIFACT_BYTES_HEADER, artifact.bytes.len().to_string())
            .header(ARTIFACT_CONTENT_TYPE_HEADER, artifact.content_type.as_str())
            .body(artifact.bytes)
            .send()
            .await
            .map_err(|e| format!("browser artifact upload transport failed: {e}"))?;
        let status = response.status();
        if !status.is_success() {
            return Err(
                if status == reqwest::StatusCode::NOT_FOUND
                    || status == reqwest::StatusCode::METHOD_NOT_ALLOWED
                    || status == reqwest::StatusCode::NOT_IMPLEMENTED
                {
                    format!("control plane has no browser artifact endpoint (HTTP {status})")
                } else {
                    format!("browser artifact upload rejected: HTTP {status}")
                },
            );
        }
        Ok(())
    }
}

pub struct BrowserRunExecutor {
    ingress_base: String,
    http: reqwest::Client,
    max_result_bytes: usize,
    max_artifact_bytes: usize,
    artifact_sink: Option<Arc<dyn BrowserRunArtifactSink>>,
    /// Identity of the one co-located pod whose tenant ingress
    /// `ingress_base` reaches. Production wiring refuses multi-pod cells:
    /// one loopback base cannot rendezvous across several host pods.
    pod_id: String,
    exclusions: Option<Arc<crate::pod_exclusion::PodExclusions>>,
    /// Shared cell leadership lease. Browser navigation is an externally
    /// visible side effect, so multi-replica controllers must not race a
    /// redelivered quick-action row in every replica.
    lease: Option<(Arc<dyn LeaseStore>, String, chrono::Duration)>,
}

impl BrowserRunExecutor {
    pub fn connect(config: &BrowserRunConfig, pod_id: &str) -> Result<Self, String> {
        if !valid_id(pod_id) {
            return Err("browser_run pod id is invalid".to_string());
        }
        let ingress_base = validate_loopback_base(&config.ingress_base)?;
        if config.timeout_ms == 0 || config.timeout_ms > 120_000 {
            return Err("browser_run timeoutMs must be 1..120000".to_string());
        }
        // Inline results enter the durable op journal and the ack JSON.
        // Keep that channel small; larger outputs use the artifact side
        // channel instead of inflating the journal or being truncated.
        if config.max_result_bytes == 0 || config.max_result_bytes > 1024 * 1024 {
            return Err("browser_run maxResultBytes must be 1..1048576".to_string());
        }
        if config.max_artifact_bytes == 0 || config.max_artifact_bytes > MAX_ARTIFACT_BYTES {
            return Err(format!(
                "browser_run maxArtifactBytes must be 1..{MAX_ARTIFACT_BYTES}"
            ));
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
            max_artifact_bytes: config.max_artifact_bytes,
            artifact_sink: None,
            pod_id: pod_id.to_string(),
            exclusions: None,
            lease: None,
        })
    }

    /// Gate dispatch on the same cell leadership lease used by manual
    /// cron. The lease is not a browser idempotency primitive — the
    /// durable op journal remains the crash/redelivery boundary — but it
    /// prevents every active controller replica from consuming one row
    /// concurrently.
    pub fn with_lease(
        mut self,
        lease: Arc<dyn LeaseStore>,
        holder: String,
        ttl: chrono::Duration,
    ) -> Self {
        self.lease = Some((lease, holder, ttl));
        self
    }

    /// Attach the control-plane artifact side channel. Inline-sized results
    /// keep the original contract even when this is present.
    pub fn with_artifact_sink(mut self, sink: Arc<dyn BrowserRunArtifactSink>) -> Self {
        self.artifact_sink = Some(sink);
        self
    }

    /// Use the live operator/automatic pod-exclusion view. An excluded
    /// co-located pod must not receive new browser work even if its old
    /// generation is still serving.
    pub fn with_exclusions(mut self, exclusions: Arc<crate::pod_exclusion::PodExclusions>) -> Self {
        self.exclusions = Some(exclusions);
        self
    }

    fn local_pod_excluded(&self) -> bool {
        self.exclusions
            .as_ref()
            .map(|e| e.excluded().contains(&self.pod_id))
            .unwrap_or(false)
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

    /// Execute one op against signed-desired authority, or defer it when the
    /// pre-dispatch proof is not yet available. Terminal validation happens
    /// before every authority/network step so a malformed row can never cause
    /// a browser navigation.
    pub async fn execute(
        &self,
        op: &CellOp,
        desired: Option<&ComputeDesired>,
        desired_expires_at: Option<DateTime<Utc>>,
    ) -> BrowserRunExecution {
        let now_epoch = Utc::now().timestamp();
        let Some(deadline) = op.expires_at else {
            return BrowserRunExecution::Terminal(failed(op, "missing expiresAt"));
        };
        if now_epoch >= deadline {
            return BrowserRunExecution::Terminal(expired(op));
        }
        if !valid_id(&op.worker_id) {
            return BrowserRunExecution::Terminal(failed(op, "invalid worker scope"));
        }
        let payload: RunPayload = match serde_json::from_value(op.payload.clone()) {
            Ok(p) => p,
            Err(_) => {
                return BrowserRunExecution::Terminal(failed(op, "malformed browser run payload"))
            }
        };
        // The control plane derives the runner route from the op's worker
        // scope. Enforcing that relation here means a malformed/forged op
        // cannot be steered at an arbitrary tenant worker hostname.
        let expected_host = expected_runner_host(&op.worker_id);
        if !valid_host(&payload.host) || payload.host != expected_host {
            return BrowserRunExecution::Terminal(failed(op, "invalid runner host"));
        }
        if !BROWSER_RUN_ACTIONS.contains(&payload.action.as_str()) {
            return BrowserRunExecution::Terminal(failed(op, "unsupported browser run action"));
        }
        if !valid_token(&payload.token) {
            return BrowserRunExecution::Terminal(failed(op, "invalid runner token"));
        }
        let input_size = match serde_json::to_vec(&payload.input) {
            Ok(v) => v.len(),
            Err(_) => return BrowserRunExecution::Terminal(failed(op, "invalid action input")),
        };
        if input_size > MAX_INPUT_BYTES {
            return BrowserRunExecution::Terminal(failed(op, "action input too large"));
        }
        if let Err(e) = validate_action_input(&payload.input) {
            return BrowserRunExecution::Terminal(failed(op, e));
        }

        // Signed-desired authority. These are convergence states, not
        // payload verdicts: nothing was consumed, so leave the row pending
        // until the applied snapshot catches up or the op expires.
        let Some(desired) = desired else {
            return BrowserRunExecution::Defer;
        };
        if desired_expires_at.map_or(true, |expires| Utc::now() >= expires) {
            return BrowserRunExecution::Defer;
        }
        let Some(worker) = desired
            .tenants
            .iter()
            .flat_map(|t| t.workers.iter())
            .find(|w| w.worker_id == op.worker_id)
        else {
            return BrowserRunExecution::Defer;
        };
        if !worker.routes.iter().any(|r| r.hostname == expected_host) {
            return BrowserRunExecution::Defer;
        }
        if !worker
            .bindings
            .iter()
            .any(|b| matches!(b, BindingDesired::Browser(_)))
        {
            return BrowserRunExecution::Defer;
        }
        if self.local_pod_excluded() {
            return BrowserRunExecution::Defer;
        }

        // Lease gate: validation and authority resolution above are
        // side-effect free. Losing the claim before dispatch consumes
        // nothing, so the row remains PENDING for the leader/expire path.
        if let Some((lease, holder, ttl)) = &self.lease {
            let now = Utc::now();
            let claim = match lease.claim(holder, *ttl, now).await {
                Ok(LeaseOutcome::Held(claim)) => claim,
                _ => return BrowserRunExecution::Defer,
            };
            if !lease.held(&claim, Utc::now() + chrono::Duration::seconds(1)) {
                return BrowserRunExecution::Defer;
            }
        }

        let url = format!("{}/__openflare/browser-run", self.ingress_base);
        let action = payload.action.clone();
        let body = serde_json::json!({
            "action": payload.action,
            "input": payload.input,
        });
        let response = match self
            .http
            .post(&url)
            .header(reqwest::header::HOST, payload.host)
            // Tenant ingress deliberately strips every x-openflare-* header
            // before a request reaches a Worker (S5 platform-header hygiene).
            // The runner credential therefore uses the standard Authorization
            // header, which is ordinary tenant input and survives routing.
            // Keep the legacy internal header for rollback compatibility with
            // already-provisioned runners; new runners accept either form.
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", payload.token),
            )
            .header("x-openflare-browser-run-token", payload.token)
            .json(&body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) if e.is_connect() => {
                // A connect failure happens before the request bytes leave
                // the process, so no browser action was consumed. Ingress may
                // simply not be listening yet during pod startup.
                return BrowserRunExecution::Defer;
            }
            Err(_) => return BrowserRunExecution::Terminal(failed(op, "runner transport failed")),
        };
        let status = response.status();
        if !status.is_success() {
            return BrowserRunExecution::Terminal(failed(
                op,
                &format!("runner rejected action: HTTP {}", status.as_u16()),
            ));
        }
        let response_budget =
            runner_response_budget(self.max_result_bytes, self.max_artifact_bytes);
        let runner_value = match Self::bounded_json(response, response_budget).await {
            Ok(v) => v,
            Err(e) => return BrowserRunExecution::Terminal(failed(op, e)),
        };
        let validated = match validate_runner_result(runner_value, &action) {
            Ok(v) => v,
            Err(e) => return BrowserRunExecution::Terminal(failed(op, e)),
        };
        let inline = inline_result(&validated, &action);
        let inline_len = match serde_json::to_vec(&inline) {
            Ok(v) => v.len(),
            Err(_) => return BrowserRunExecution::Terminal(failed(op, "runner result malformed")),
        };
        if inline_len <= self.max_result_bytes {
            return BrowserRunExecution::Terminal(CellOpAck {
                bookmark: None,
                seq: op.seq,
                status: "DONE",
                result: Some(inline),
                error: None,
            });
        }
        if validated.bytes.len() > self.max_artifact_bytes {
            return BrowserRunExecution::Terminal(failed(
                op,
                "runner result exceeds artifact byte budget",
            ));
        }
        let Some(sink) = &self.artifact_sink else {
            return BrowserRunExecution::Terminal(failed(op, "runner result too large"));
        };
        use sha2::Digest;
        let sha256 = hex::encode(sha2::Sha256::digest(&validated.bytes));
        let artifact_len = validated.bytes.len();
        let artifact_content_type = validated.content_type.clone();
        let artifact = BrowserRunArtifact {
            op_id: op.id.clone(),
            content_type: artifact_content_type.clone(),
            bytes: validated.bytes,
            sha256: sha256.clone(),
        };
        if let Err(e) = sink.upload(artifact).await {
            return BrowserRunExecution::Terminal(failed(op, &e));
        }
        let result = serde_json::json!({
            "ok": true,
            "action": action,
            "contentType": artifact_content_type,
            "encoding": "artifact",
            "bodyBytes": artifact_len,
            "bodySha256": sha256,
            "bodyRef": {
                "kind": BROWSER_RUN_ARTIFACT_KIND,
                "opId": op.id,
            },
        });
        BrowserRunExecution::Terminal(CellOpAck {
            bookmark: None,
            seq: op.seq,
            status: "DONE",
            result: Some(result),
            error: None,
        })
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
        assert_eq!(host.len(), "br-".len() + 16 + ".browser-run.internal".len());
        assert_ne!(host, expected_runner_host("other:of-browser-run-runner"));
    }

    #[test]
    fn token_shape_is_bounded() {
        assert!(valid_token(&"a".repeat(32)));
        assert!(valid_token(&"a-B_09".repeat(10)));
        assert!(!valid_token("short"));
        assert!(!valid_token(&format!("{}!", "a".repeat(31))));
    }

    #[test]
    fn action_input_contract_is_strict() {
        assert!(validate_action_input(&serde_json::json!({"html": "<h1>x</h1>"})).is_ok());
        assert!(validate_action_input(&serde_json::json!({"url": "https://example.com/"})).is_ok());
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"url": "https://example.com/", "html": "x"}),
            serde_json::json!({"url": "javascript:alert(1)"}),
            serde_json::json!({"html": ""}),
            serde_json::json!({"html": "x", "timeout": 999}),
            serde_json::json!({"html": "x", "waitForTimeout": 5001}),
            serde_json::json!({"html": "x", "viewport": []}),
            serde_json::json!({"html": "x", "surprise": true}),
        ] {
            assert!(validate_action_input(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn runner_result_validation_enforces_action_contract() {
        let good = serde_json::json!({
            "ok": true,
            "action": "content",
            "contentType": "text/html",
            "encoding": "utf8",
            "body": "<h1>x</h1>",
            "secret": "dropped",
        });
        let validated = validate_runner_result(good, "content").unwrap();
        let out = inline_result(&validated, "content");
        assert_eq!(out["body"], "<h1>x</h1>");
        assert!(out.get("secret").is_none());
        for (value, action) in [
            (
                serde_json::json!({"ok": false, "action": "content", "contentType": "text/html", "encoding": "utf8", "body": "x"}),
                "content",
            ),
            (
                serde_json::json!({"ok": true, "action": "screenshot", "contentType": "text/html", "encoding": "utf8", "body": "x"}),
                "content",
            ),
            (
                serde_json::json!({"ok": true, "action": "screenshot", "contentType": "image/png", "encoding": "base64", "body": "x"}),
                "content",
            ),
            (
                serde_json::json!({"ok": true, "action": "pdf", "contentType": "application/pdf", "encoding": "base64"}),
                "pdf",
            ),
            (
                serde_json::json!({"ok": true, "action": "pdf", "contentType": "application/pdf", "encoding": "base64", "body": "not base64!"}),
                "pdf",
            ),
        ] {
            assert!(validate_runner_result(value, action).is_err());
        }
    }

    const WORKER: &str = "team:of-browser-run-runner";

    fn desired(route: bool, browser_binding: bool) -> ComputeDesired {
        let host = expected_runner_host(WORKER);
        let mut bindings = Vec::new();
        if browser_binding {
            bindings.push(serde_json::json!({"type": "browser", "name": "BROWSER"}));
        }
        let routes = if route {
            vec![serde_json::json!({"hostname": host})]
        } else {
            Vec::new()
        };
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "cellId": "cell-1",
            "revision": 7,
            "tenants": [{
                "tenantId": "team",
                "workers": [{
                    "workerId": WORKER,
                    "name": "of-browser-run-runner",
                    "activeVersion": {
                        "versionId": "of_v1",
                        "artifactDigest": "a".repeat(64),
                        "compatibilityDate": "2025-01-01",
                        "compatibilityFlags": []
                    },
                    "bindings": bindings,
                    "routes": routes,
                    "crons": [],
                    "quotas": {"cpuMs": 10, "memoryMb": 32, "outboundConnections": 4, "subrequests": 10}
                }]
            }]
        }))
        .unwrap()
    }

    fn op(host: String) -> CellOp {
        CellOp {
            id: "op-browser-1".into(),
            seq: 42,
            kind: BROWSER_RUN_KIND.into(),
            worker_id: WORKER.into(),
            resource_key: host.clone(),
            payload: serde_json::json!({
                "host": host,
                "action": "content",
                "input": {"html": "<h1>Hello</h1>"},
                "token": "a".repeat(40),
            }),
            tenant_id: None,
            expires_at: Some(Utc::now().timestamp() + 60),
        }
    }

    fn executor(base: String) -> BrowserRunExecutor {
        BrowserRunExecutor::connect(
            &BrowserRunConfig {
                ingress_base: base,
                timeout_ms: 2_000,
                max_result_bytes: 1024 * 1024,
                max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            },
            "pod-0",
        )
        .unwrap()
    }

    async fn runner_server(
        status: &str,
        body: String,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_task = seen.clone();
        let status = status.to_string();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = vec![0u8; 64 * 1024];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            seen_task
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).to_string());
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(response.as_bytes()).await;
        });
        (format!("http://127.0.0.1:{port}"), seen)
    }

    fn future_desired_expiry() -> Option<DateTime<Utc>> {
        Some(Utc::now() + chrono::Duration::minutes(5))
    }

    #[tokio::test]
    async fn execute_posts_scoped_runner_request_and_whitelists_result() {
        let host = expected_runner_host(WORKER);
        let runner_body = serde_json::json!({
            "ok": true,
            "action": "content",
            "contentType": "text/html",
            "encoding": "utf8",
            "body": "<h1>Hello</h1>",
            "runnerInternals": "never journaled",
        })
        .to_string();
        let (base, requests) = runner_server("200 OK", runner_body).await;
        let exec = executor(base);
        let d = desired(true, true);
        let out = exec
            .execute(&op(host.clone()), Some(&d), future_desired_expiry())
            .await;
        let BrowserRunExecution::Terminal(ack) = out else {
            panic!("successful runner response must terminate");
        };
        assert_eq!(ack.status, "DONE");
        let result = ack.result.unwrap();
        assert_eq!(result["body"], "<h1>Hello</h1>");
        assert!(result.get("runnerInternals").is_none());

        let request = requests.lock().unwrap()[0].clone();
        assert!(
            request.starts_with("POST /__openflare/browser-run HTTP/1.1"),
            "{request}"
        );
        let lower = request.to_ascii_lowercase();
        assert!(lower.contains(&format!("host: {host}")), "{request}");
        assert!(lower.contains("authorization: bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(lower
            .contains("x-openflare-browser-run-token: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(request.contains("\"action\":\"content\""), "{request}");
    }

    #[derive(Default)]
    struct MemoryArtifactSink {
        uploads: std::sync::Mutex<Vec<(String, String, Vec<u8>, String)>>,
    }

    #[async_trait]
    impl BrowserRunArtifactSink for MemoryArtifactSink {
        async fn upload(&self, artifact: BrowserRunArtifact) -> Result<(), String> {
            self.uploads.lock().unwrap().push((
                artifact.op_id,
                artifact.content_type,
                artifact.bytes,
                artifact.sha256,
            ));
            Ok(())
        }
    }

    #[tokio::test]
    async fn large_result_uploads_artifact_and_acks_honest_reference() {
        let host = expected_runner_host(WORKER);
        let raw: Vec<u8> = (0..2048u32).map(|i| (i * 31 % 251) as u8).collect();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
        let runner_body = serde_json::json!({
            "ok": true,
            "action": "screenshot",
            "contentType": "image/png",
            "encoding": "base64",
            "body": encoded,
        })
        .to_string();
        let (base, _requests) = runner_server("200 OK", runner_body).await;
        let sink = std::sync::Arc::new(MemoryArtifactSink::default());
        let mut exec = executor(base).with_artifact_sink(sink.clone());
        exec.max_result_bytes = 128;
        let mut large_op = op(host);
        large_op.payload["action"] = serde_json::json!("screenshot");
        let d = desired(true, true);
        let out = exec
            .execute(&large_op, Some(&d), future_desired_expiry())
            .await;
        let BrowserRunExecution::Terminal(ack) = out else {
            panic!("large runner response must terminate");
        };
        assert_eq!(ack.status, "DONE");
        let result = ack.result.unwrap();
        assert_eq!(result["encoding"], "artifact");
        assert_eq!(result["bodyBytes"], raw.len());
        assert_eq!(result["bodyRef"]["kind"], BROWSER_RUN_ARTIFACT_KIND);
        assert_eq!(result["bodyRef"]["opId"], large_op.id);
        assert!(result.get("body").is_none());
        let uploads = sink.uploads.lock().unwrap();
        assert_eq!(uploads.len(), 1);
        assert_eq!(uploads[0].1, "image/png");
        assert_eq!(uploads[0].2, raw);
        use sha2::Digest;
        assert_eq!(
            uploads[0].3,
            hex::encode(sha2::Sha256::digest(&uploads[0].2))
        );
        assert_eq!(result["bodySha256"], uploads[0].3);
    }

    #[tokio::test]
    async fn overlarge_result_without_sink_is_an_honest_failure() {
        let host = expected_runner_host(WORKER);
        let encoded = base64::engine::general_purpose::STANDARD.encode(vec![7u8; 1024]);
        let runner_body = serde_json::json!({
            "ok": true,
            "action": "screenshot",
            "contentType": "image/png",
            "encoding": "base64",
            "body": encoded,
        })
        .to_string();
        let (base, _requests) = runner_server("200 OK", runner_body).await;
        let mut exec = executor(base);
        exec.max_result_bytes = 128;
        let mut large_op = op(host);
        large_op.payload["action"] = serde_json::json!("screenshot");
        let d = desired(true, true);
        let BrowserRunExecution::Terminal(ack) = exec
            .execute(&large_op, Some(&d), future_desired_expiry())
            .await
        else {
            panic!("oversized runner response must terminate");
        };
        assert_eq!(ack.status, "FAILED");
        assert_eq!(ack.error.as_deref(), Some("runner result too large"));
    }

    #[tokio::test]
    async fn authority_states_defer_before_network() {
        let host = expected_runner_host(WORKER);
        let exec = executor("http://127.0.0.1:1".into());
        let o = op(host);
        assert_eq!(
            exec.execute(&o, None, None).await,
            BrowserRunExecution::Defer
        );
        let missing_route = desired(false, true);
        assert_eq!(
            exec.execute(&o, Some(&missing_route), future_desired_expiry())
                .await,
            BrowserRunExecution::Defer
        );
        let missing_binding = desired(true, false);
        assert_eq!(
            exec.execute(&o, Some(&missing_binding), future_desired_expiry())
                .await,
            BrowserRunExecution::Defer
        );
        let d = desired(true, true);
        assert_eq!(
            exec.execute(
                &o,
                Some(&d),
                Some(Utc::now() - chrono::Duration::seconds(1))
            )
            .await,
            BrowserRunExecution::Defer
        );
    }

    #[tokio::test]
    async fn excluded_local_pod_defers_before_network() {
        let host = expected_runner_host(WORKER);
        let exclusions =
            std::sync::Arc::new(crate::pod_exclusion::PodExclusions::open(None).unwrap());
        exclusions
            .exclude("pod-0", &["pod-0".to_string(), "pod-1".to_string()])
            .unwrap();
        let exec = executor("http://127.0.0.1:1".into()).with_exclusions(exclusions);
        let d = desired(true, true);
        assert_eq!(
            exec.execute(&op(host), Some(&d), future_desired_expiry())
                .await,
            BrowserRunExecution::Defer
        );
    }

    #[tokio::test]
    async fn malformed_host_fails_before_network() {
        let wrong = expected_runner_host("other:of-browser-run-runner");
        let exec = executor("http://127.0.0.1:1".into());
        let d = desired(true, true);
        let BrowserRunExecution::Terminal(ack) = exec
            .execute(&op(wrong), Some(&d), future_desired_expiry())
            .await
        else {
            panic!("host mismatch is terminal validation");
        };
        assert_eq!(ack.status, "FAILED");
        assert_eq!(ack.error.as_deref(), Some("invalid runner host"));
    }

    #[tokio::test]
    async fn connect_refusal_defers_but_redirect_is_terminal() {
        let host = expected_runner_host(WORKER);
        let d = desired(true, true);
        let closed = executor("http://127.0.0.1:1".into());
        assert_eq!(
            closed
                .execute(&op(host.clone()), Some(&d), future_desired_expiry())
                .await,
            BrowserRunExecution::Defer
        );

        let (base, requests) = runner_server("302 Found", String::new()).await;
        let exec = executor(base);
        let BrowserRunExecution::Terminal(ack) = exec
            .execute(&op(host), Some(&d), future_desired_expiry())
            .await
        else {
            panic!("redirect must not be followed");
        };
        assert_eq!(ack.status, "FAILED");
        assert_eq!(
            ack.error.as_deref(),
            Some("runner rejected action: HTTP 302")
        );
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn lost_cell_leadership_defers_before_network() {
        let lease = std::sync::Arc::new(crate::lease::MemoryLeaseStore::default());
        let first = lease
            .claim(
                "other-controller",
                chrono::Duration::seconds(30),
                Utc::now(),
            )
            .await;
        assert!(matches!(first, Ok(LeaseOutcome::Held(_))));
        let exec = executor("http://127.0.0.1:1".into()).with_lease(
            lease,
            "this-controller".to_string(),
            chrono::Duration::seconds(30),
        );
        let d = desired(true, true);
        assert_eq!(
            exec.execute(
                &op(expected_runner_host(WORKER)),
                Some(&d),
                future_desired_expiry()
            )
            .await,
            BrowserRunExecution::Defer
        );
    }
}
