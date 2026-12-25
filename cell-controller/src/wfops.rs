//! W3: workflow cell-op executor.
//!
//! Pulls `of_cell_ops` rows (kinds `WF_*`) from the control plane over
//! `GET /of/cell-ops` and executes them against the tenant workerd's
//! platform wfops facade:
//!
//!   POST {pod}/v1/wfops → of-host → sock-wfops-<workerId> unix socket
//!   → facade-wfops-<workerId> → engine `WorkflowBinding` JSRPC.
//!
//! W3-r2 trust boundary: the op payload carries ONLY `{workflow,
//! instanceId?, action?, params?}` — no uniqueKey/binding/tenantId.
//! Identity is resolved here against the CELL'S INSTALLED SIGNED
//! `compute.desired` (the same document the supervisor serves): an
//! undeclared workflow name or undeployed worker fails closed before
//! any network call. The op channel carries NO token material at all —
//! `x-of-wfop-token` is injected by of-host at the `/v1/wfops` hop
//! from the serving spec's map (HMAC-SHA256 with the host's
//! in-process pepper); the facade re-verifies it against its own env.
//!
//! W3-r2 delivery semantics: at-most-once for replayed ops. Executed
//! outcomes are journaled per-op (`wfops-executed.journal`, append +
//! sync_data) and periodically compacted into `wfops-executed.json`
//! dir BEFORE the ack is posted — a crash between execute and ack
//! replays the stored terminal ack on redelivery instead of
//! re-executing (create/restart cannot double-run). The residual
//! window is execute→persist (~µs): a crash inside that window
//! re-executes once (documented at-least-once gap).
//!
//! Results are whitelisted + size-bounded before ACK: `output` is cut
//! at 64KiB / `error` at 2KiB with `truncated: true`; unknown fields
//! never propagate to the control plane.

use crate::control_auth::ControlAuth;
use crate::token::{IntoTokenProvider, SharedTokenProvider};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::time::Duration;

/// Output blob cap — mirrored by the server-side result schema.
pub const MAX_OUTPUT_CHARS: usize = 64 * 1024;
pub const MAX_ERROR_CHARS: usize = 2 * 1024;
const MAX_ID_CHARS: usize = 100;
const MAX_WF_NAME_CHARS: usize = 64;

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_CHARS
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':' || c == '-')
}
fn valid_wf_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_WF_NAME_CHARS
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}
fn valid_worker_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':')
}

/// Truncate in UTF-16 code units — the metric the control plane's
/// zod `.max()` counts (RV-R68). Never splits a surrogate pair.
fn truncate(s: &str, max: usize) -> (String, bool) {
    crate::execset::truncate_utf16(s, max)
}

/// `error.name` bound (UTF-16 units) — engine error classes are short
/// identifiers (`NonRetryableError`, `WorkflowFatalError`, …).
const MAX_ERROR_NAME_CHARS: usize = 128;

// W4: the wire types + executed-set journal moved to `execset` (shared
// with the D1 ops channel) — re-exported here so existing
// `crate::wfops::{CellOp,CellOpAck,ExecutedSet}` paths keep working.
#[cfg(test)]
pub(crate) use crate::execset::{now_secs, EXECUTED_CAP};
pub use crate::execset::{CellOp, CellOpAck, ExecutedSet};

fn done(op: &CellOp, result: serde_json::Value) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "DONE",
        result: Some(result),
        error: None,
    }
}
fn fail(op: &CellOp, error: &str) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "FAILED",
        result: None,
        error: Some(truncate(error, MAX_ERROR_CHARS).0),
    }
}

/// W3-r2: typed op payloads (`deny_unknown_fields`) — the op channel
/// carries workflow-op arguments only; routing/identity material
/// (tenant, binding, uniqueKey) is NEVER accepted from it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WfCreatePayload {
    workflow: String,
    #[serde(default)]
    instance_id: Option<String>,
    #[serde(default)]
    params: Option<serde_json::Value>,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WfGetPayload {
    workflow: String,
    instance_id: String,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WfActionPayload {
    workflow: String,
    instance_id: String,
    action: String,
}
/// W6-r2: persistent instance deletion — binding `delete()` commits
/// the logical wipe; the facade confirms via a bounded get() poll
/// (instance.not_found). Physical file reclaim is the host's
/// safe-point job, not this op's.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WfDeletePayload {
    workflow: String,
    instance_id: String,
}
/// W6: `sendEvent` — eventType bounded charset/length (the vendored
/// engine itself validates nothing; the bounds are ours), payload is
/// an arbitrary JSON value capped below.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WfEventPayload {
    workflow: String,
    instance_id: String,
    event_type: String,
    #[serde(default)]
    payload: Option<serde_json::Value>,
}
/// Serialized event-payload cap — mirrors the server zod bound; keeps
/// the op journal and the DO storage write bounded.
const MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_EVENT_TYPE_CHARS: usize = 128;

fn valid_event_type(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= MAX_EVENT_TYPE_CHARS
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Result whitelist — only these engine fields ever leave the cell.
/// `output`/`error` are truncated (UTF-16 units) with a `truncated`
/// marker. `pub` for the cross-language wire-fixture tests (RV-R68).
pub fn whitelist(v: &serde_json::Value, allowed: &[&str]) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    for k in allowed {
        if let Some(val) = v.get(*k) {
            // `optional()` in the server schema accepts absent, never
            // explicit null — drop it (facade also omits; belt+braces).
            if val.is_null() {
                continue;
            }
            out.insert(k.to_string(), val.clone());
        }
    }
    let mut truncated = v
        .get("truncated")
        .and_then(|t| t.as_bool())
        .unwrap_or(false);
    if let Some(o) = out.get_mut("output") {
        let text = o
            .as_str()
            .map(|s| s.to_string())
            .unwrap_or_else(|| o.to_string());
        let (t, tr) = truncate(&text, MAX_OUTPUT_CHARS);
        truncated |= tr;
        *o = serde_json::Value::String(t);
    }
    if let Some(e) = out.get_mut("error") {
        if e.is_string() {
            let (t, tr) = truncate(e.as_str().unwrap_or_default(), MAX_ERROR_CHARS);
            truncated |= tr;
            *e = serde_json::Value::String(t);
        } else if e.is_object() {
            // Engine error objects surface as typed {name,message}
            // (the workflow facade exposes this shape — a plain
            // object here would fail the strict server schema and
            // wedge WF_GET forever; RV-R68). Both fields bounded;
            // non-string members are stringified, never dropped.
            let name = e
                .get("name")
                .map(|v| {
                    v.as_str()
                        .map(String::from)
                        .unwrap_or_else(|| v.to_string())
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Error".to_string());
            let message = e
                .get("message")
                .map(|v| {
                    v.as_str()
                        .map(String::from)
                        .unwrap_or_else(|| v.to_string())
                })
                .unwrap_or_default();
            let (n, tr1) = truncate(&name, MAX_ERROR_NAME_CHARS);
            let (m, tr2) = truncate(&message, MAX_ERROR_CHARS);
            truncated |= tr1 | tr2;
            *e = serde_json::json!({ "name": n, "message": m });
        } else {
            // Unexpected scalar/array — stringify, bounded. An errored
            // instance must surface its failure, never silently drop.
            let (t, tr) = truncate(&e.to_string(), MAX_ERROR_CHARS);
            truncated |= tr;
            *e = serde_json::Value::String(t);
        }
    }
    if truncated {
        out.insert("truncated".into(), serde_json::Value::Bool(true));
    }
    serde_json::Value::Object(out)
}

/// Executor — posts `{tenantId, workerId, token, op}` to the pod's
/// of-host `/v1/wfops`. One bounded retry on transport errors only.
pub struct WfOpsExecutor {
    /// `podId → loopback base` (same `[[pods]]` map as queue dispatch).
    pods: BTreeMap<String, String>,
    http: reqwest::Client,
    timeout: Duration,
    /// DO failover: operator/auto-excluded pods are skipped so the op
    /// lands on the pod the (exclusion-aware) assignment actually chose.
    exclusions: Option<std::sync::Arc<crate::pod_exclusion::PodExclusions>>,
}

impl WfOpsExecutor {
    /// Route ops with the live (non-excluded) pod set — identical to
    /// `assign_workers` over `ExcludingPodChannel::pods()`.
    pub fn with_exclusions(
        mut self,
        exclusions: std::sync::Arc<crate::pod_exclusion::PodExclusions>,
    ) -> Self {
        self.exclusions = Some(exclusions);
        self
    }

    pub fn new(pods: &[(String, String)], timeout: Duration) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for (id, base) in pods {
            let url = reqwest::Url::parse(base).map_err(|e| format!("pod {id} base: {e}"))?;
            if url.scheme() != "http" {
                return Err(format!("pod {id} base must be http (loopback)"));
            }
            let host = url
                .host_str()
                .ok_or_else(|| format!("pod {id} base: no host"))?;
            let loopback = host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            if !loopback {
                return Err(format!("pod {id} base {host} is not loopback"));
            }
            map.insert(id.clone(), base.trim_end_matches('/').to_string());
        }
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .build()
            .map_err(|e| format!("wfops http client: {e}"))?;
        Ok(Self {
            pods: map,
            http,
            timeout,
            exclusions: None,
        })
    }

    /// Rendezvous pod for this tenant/worker — identical to the
    /// delivery assignment (`assign.rs`), so the call lands on the
    /// of-host actually serving this generation.
    fn pod_for(&self, tenant_id: &str, worker_id: &str) -> Option<String> {
        let excluded = self
            .exclusions
            .as_ref()
            .map(|e| e.excluded())
            .unwrap_or_default();
        let ids: Vec<String> = self
            .pods
            .keys()
            .filter(|p| !excluded.contains(*p))
            .cloned()
            .collect();
        crate::assign::rendezvous_pick(tenant_id, worker_id, &ids).map(|s| s.to_string())
    }

    async fn call(&self, base: &str, req: &serde_json::Value) -> Result<serde_json::Value, String> {
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(format!("{base}/v1/wfops"))
                .control_auth(base)
                .json(req)
                .send(),
        )
        .await
        .map_err(|_| "request timeout".to_string())?
        .map_err(|e| format!("transport: {e}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| format!("read body: {e}"))?;
        if !status.is_success() {
            // Host/facade typed errors carry `error`/`error.code` —
            // surface the code (bounded) as the failure reason.
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                let msg = v
                    .get("error")
                    .and_then(|e| {
                        e.as_str().map(|s| s.to_string()).or_else(|| {
                            e.get("code")
                                .and_then(|c| c.as_str())
                                .map(|s| s.to_string())
                        })
                    })
                    .unwrap_or_else(|| format!("status {status}"));
                return Err(msg.chars().take(300).collect());
            }
            return Err(format!("status {status}"));
        }
        serde_json::from_slice(&bytes).map_err(|_| "facade non-JSON response".to_string())
    }

    /// Execute one op → terminal ack. Never panics. `desired` is the
    /// cell's installed signed `compute.desired` — the sole authority
    /// for worker→tenant resolution and workflow declaration checks.
    pub async fn execute(
        &self,
        op: &CellOp,
        desired: Option<&snapshot_protocol::compute_desired::ComputeDesired>,
    ) -> CellOpAck {
        if !valid_worker_id(&op.worker_id) {
            return fail(op, "invalid workerId");
        }
        if let Some(deadline) = op.expires_at {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            if now >= deadline {
                return CellOpAck {
                    bookmark: None,
                    seq: op.seq,
                    status: "EXPIRED",
                    result: None,
                    error: Some("dispatch deadline passed".into()),
                };
            }
        }
        // W3-r2: identity resolves from the installed SIGNED desired —
        // the op payload is never trusted for routing material.
        let Some(desired) = desired else {
            return fail(op, "no desired installed");
        };
        let Some((tenant_id, _worker)) = desired
            .tenants
            .iter()
            .flat_map(|t| t.workers.iter().map(move |w| (t.tenant_id.as_str(), w)))
            .find(|(_, w)| w.worker_id == op.worker_id)
        else {
            return fail(op, "worker.undeployed");
        };

        // Typed payload per kind (P0-2) — `deny_unknown_fields`
        // rejects smuggled identity material (wfUniqueKey/binding/
        // tenantId) as malformed, not ignored.
        let (workflow, fwd, allowed): (String, serde_json::Value, &[&str]) = match op.kind.as_str()
        {
            "WF_CREATE" => {
                let Ok(p) = serde_json::from_value::<WfCreatePayload>(op.payload.clone()) else {
                    return fail(op, "malformed payload");
                };
                if !valid_wf_name(&p.workflow) {
                    return fail(op, "invalid workflow name");
                }
                let params = p.params.unwrap_or(serde_json::json!({}));
                if !params.is_object() {
                    return fail(op, "params must be an object");
                }
                let mut fwd = serde_json::json!({
                    "op": "create", "workflow": p.workflow, "params": params,
                });
                if let Some(id) = p.instance_id {
                    if !valid_id(&id) {
                        return fail(op, "invalid instanceId");
                    }
                    fwd["instanceId"] = serde_json::json!(id);
                }
                (p.workflow, fwd, &["instanceId", "status"])
            }
            "WF_GET" => {
                let Ok(p) = serde_json::from_value::<WfGetPayload>(op.payload.clone()) else {
                    return fail(op, "malformed payload");
                };
                if !valid_wf_name(&p.workflow) {
                    return fail(op, "invalid workflow name");
                }
                if !valid_id(&p.instance_id) {
                    return fail(op, "invalid instanceId");
                }
                (
                    p.workflow.clone(),
                    serde_json::json!({"op":"get","workflow":p.workflow,"instanceId":p.instance_id}),
                    &["status", "output", "error"],
                )
            }
            "WF_ACTION" => {
                let Ok(p) = serde_json::from_value::<WfActionPayload>(op.payload.clone()) else {
                    return fail(op, "malformed payload");
                };
                if !valid_wf_name(&p.workflow) {
                    return fail(op, "invalid workflow name");
                }
                if !valid_id(&p.instance_id) {
                    return fail(op, "invalid instanceId");
                }
                if !["pause", "resume", "restart", "terminate"].contains(&p.action.as_str()) {
                    return fail(op, "invalid action");
                }
                (
                    p.workflow.clone(),
                    serde_json::json!({"op":"action","workflow":p.workflow,"instanceId":p.instance_id,"action":p.action}),
                    &["status"],
                )
            }
            "WF_DELETE" => {
                let Ok(p) = serde_json::from_value::<WfDeletePayload>(op.payload.clone()) else {
                    return fail(op, "malformed payload");
                };
                if !valid_wf_name(&p.workflow) {
                    return fail(op, "invalid workflow name");
                }
                if !valid_id(&p.instance_id) {
                    return fail(op, "invalid instanceId");
                }
                (
                    p.workflow.clone(),
                    serde_json::json!({"op":"delete","workflow":p.workflow,"instanceId":p.instance_id}),
                    &["status"],
                )
            }
            "WF_EVENT" => {
                let Ok(p) = serde_json::from_value::<WfEventPayload>(op.payload.clone()) else {
                    return fail(op, "malformed payload");
                };
                if !valid_wf_name(&p.workflow) {
                    return fail(op, "invalid workflow name");
                }
                if !valid_id(&p.instance_id) {
                    return fail(op, "invalid instanceId");
                }
                if !valid_event_type(&p.event_type) {
                    return fail(op, "invalid event type");
                }
                let payload = p.payload.unwrap_or(serde_json::Value::Null);
                let too_big = serde_json::to_string(&payload)
                    .map(|s| s.len() > MAX_EVENT_PAYLOAD_BYTES)
                    .unwrap_or(true);
                if too_big {
                    return fail(op, "event payload too large");
                }
                (
                    p.workflow.clone(),
                    serde_json::json!({"op":"sendEvent","workflow":p.workflow,"instanceId":p.instance_id,"eventType":p.event_type,"payload":payload}),
                    &["status"],
                )
            }
            _ => return fail(op, "unknown op kind"),
        };

        // Signed-desired authority check (W3-r2): the workflow must be
        // declared in the applied snapshot — never from op-channel
        // claims. W7: ops dispatch under the DEFINING worker's id
        // (`service_worker_id`, else the declarer) — the declaration
        // itself may live on a sibling worker's spec, so the match is
        // tenant-wide on (defining worker, name). Two decls sharing a
        // (target, name) pair are rejected by desired validation, so
        // this match is unambiguous. The search stays scoped to the
        // op's own tenant even though worker ids are globally unique —
        // a match outside it must never satisfy the check.
        let owned = desired
            .tenants
            .iter()
            .filter(|t| t.tenant_id == tenant_id)
            .flat_map(|t| t.workers.iter())
            .any(|w| {
                w.workflows.iter().any(|wf| {
                    wf.name == workflow
                        && wf
                            .service_worker_id
                            .as_deref()
                            .unwrap_or(w.worker_id.as_str())
                            == op.worker_id
                })
            });
        if !owned {
            return fail(op, "workflow.undeclared");
        }

        let Some(pod_id) = self.pod_for(tenant_id, &op.worker_id) else {
            return fail(op, "no pod available");
        };
        let Some(base) = self.pods.get(&pod_id).cloned() else {
            return fail(op, "no pod available");
        };
        // No token crosses this channel — of-host injects it at the
        // `/v1/wfops` hop from the serving spec's HMAC map.
        let req = serde_json::json!({
            "tenantId": tenant_id,
            "workerId": op.worker_id,
            "op": fwd,
        });
        // One bounded retry on pure-transport failures (connect refused
        // during a generation swap); typed errors never retry.
        let mut last_err = String::new();
        for attempt in 0..2 {
            match self.call(&base, &req).await {
                Ok(v) => return done(op, whitelist(&v, allowed)),
                Err(e) => {
                    if e.starts_with("transport:") || e == "request timeout" {
                        last_err = e;
                        if attempt == 0 {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                        continue;
                    }
                    return fail(op, &e);
                }
            }
        }
        fail(op, &last_err)
    }
}

/// HTTP source/sink for `/of/cell-ops` — same auth and page shape as
/// the D1 ops channel (re-declared here because the row shape differs:
/// `workerId` instead of `databaseId`, TEXT kind).
pub struct HttpCellOpsSource {
    url: String,
    http: reqwest::Client,
    token: SharedTokenProvider,
}

#[derive(Deserialize)]
struct OpsEnvelope {
    data: OpsData,
}
#[derive(Deserialize)]
struct OpsData {
    // RV-R58: raw rows — decoded one by one (crate::execset::decode_ops_page)
    // so one undecodable row cannot stall the page.
    ops: Vec<serde_json::Value>,
}

impl HttpCellOpsSource {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
    ) -> Result<Self, String> {
        let url = reqwest::Url::parse(base_url)
            .map_err(|e| format!("cell-ops base: {e}"))?
            .join(&format!("api/internal/clusters/{cell_id}/of/cell-ops"))
            .map_err(|e| format!("cell-ops url: {e}"))?
            .to_string();
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .build()
            .map_err(|e| format!("cell-ops http client: {e}"))?;
        Ok(Self {
            url,
            http,
            token: token.into_token_provider(),
        })
    }

    pub async fn fetch(&self, limit: u32) -> Result<Vec<CellOp>, String> {
        let resp = self
            .http
            .get(&self.url)
            .bearer_auth(self.token.token())
            .query(&[("limit", limit.to_string())])
            .send()
            .await
            .map_err(|e| format!("fetch: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("fetch status {}", resp.status()));
        }
        let env: OpsEnvelope = resp.json().await.map_err(|e| format!("fetch json: {e}"))?;
        Ok(crate::execset::decode_ops_page(env.data.ops).ops)
    }
}

#[derive(Clone)]
pub struct HttpCellOpsAckSink {
    url: String,
    http: reqwest::Client,
    token: SharedTokenProvider,
}

impl HttpCellOpsAckSink {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
    ) -> Result<Self, String> {
        let url = reqwest::Url::parse(base_url)
            .map_err(|e| format!("cell-ops base: {e}"))?
            .join(&format!("api/internal/clusters/{cell_id}/of/cell-ops/ack"))
            .map_err(|e| format!("cell-ops url: {e}"))?
            .to_string();
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .build()
            .map_err(|e| format!("cell-ops http client: {e}"))?;
        Ok(Self {
            url,
            http,
            token: token.into_token_provider(),
        })
    }

    pub async fn ack(&self, acks: &[CellOpAck]) -> Result<(), String> {
        let resp = self
            .http
            .post(&self.url)
            .bearer_auth(self.token.token())
            .json(&serde_json::json!({ "acks": acks }))
            .send()
            .await
            .map_err(|e| format!("ack: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("ack status {}", resp.status()));
        }
        Ok(())
    }
}

/// One executor tick — W3-r2 delivery semantics: persisted
/// executed-set replay + in-memory pull dedup.
///
/// Per op: replay the stored terminal outcome when present (no engine
/// call); otherwise execute and stage the outcome. Outcomes are
/// persisted BEFORE the ack POST, so a crash or failed ack never
/// re-executes an op — the next tick replays stored acks.
/// One executor tick — W3-r2 delivery semantics + W4 kind routing.
///
/// Per op: replay the stored terminal outcome when present (no engine
/// call); otherwise route by `kind` — `EXECUTE`/`MIGRATIONS_APPLY`/
/// `DROP` go to the D1 executor (resourceKey → databaseId), everything
/// else to the workflow executor. `KV_*` kinds route to the KV data
/// executor. A kind with no wired executor is SKIPPED (left PENDING
/// for the control plane to expire — never acked, never half-executed). Outcomes are persisted BEFORE the ack
/// POST, so a crash or failed ack never re-executes an op.
/// Data-plane read kinds whose outcome is never journaled (see the
/// record() call in `wfops_tick`).
pub fn is_pure_read_kind(kind: &str) -> bool {
    crate::kvops::KV_READ_KINDS.contains(&kind)
        || crate::r2ops::R2_READ_KINDS.contains(&kind)
        || kind == crate::ae_query::AE_QUERY_KIND
}

/// Explicit workflow-op kind set. Anything outside this list is unknown
/// to the workflow engine and must stay PENDING for a newer cell rather
/// than fall into `WfOpsExecutor`'s honest-but-terminal "unknown op
/// kind" failure.
pub fn is_wf_kind(kind: &str) -> bool {
    matches!(
        kind,
        "WF_CREATE" | "WF_GET" | "WF_ACTION" | "WF_DELETE" | "WF_EVENT"
    )
}

fn note_volume_backup_receipt(
    volume_backup_exec: Option<&crate::volume_backup::VolumeBackupExecutor>,
    op: &CellOp,
) {
    if crate::volume_backup::is_volume_backup_kind(&op.kind) {
        if let Some(exec) = volume_backup_exec {
            exec.receipt_persisted(&op.id);
        }
    }
}

fn note_volume_backup_acked(
    volume_backup_exec: Option<&crate::volume_backup::VolumeBackupExecutor>,
    op_id: &str,
) {
    if let Some(exec) = volume_backup_exec {
        exec.receipt_acked(op_id);
    }
}

fn note_volume_restore_receipt(
    volume_restore_exec: Option<&crate::volume_restore::VolumeRestoreExecutor>,
    op: &CellOp,
) {
    if crate::volume_restore::is_volume_restore_kind(&op.kind) {
        if let Some(exec) = volume_restore_exec {
            exec.receipt_persisted(&op.id);
        }
    }
}

fn note_volume_restore_acked(
    volume_restore_exec: Option<&crate::volume_restore::VolumeRestoreExecutor>,
    op_id: &str,
) {
    if let Some(exec) = volume_restore_exec {
        exec.receipt_acked(op_id);
    }
}

fn note_migration_prepare_receipt(
    migration_prepare_exec: Option<&crate::migration_prepare::MigrationPrepareExecutor>,
    op: &CellOp,
) {
    if crate::migration_prepare::is_migration_prepare_kind(&op.kind) {
        if let Some(exec) = migration_prepare_exec {
            exec.receipt_persisted(&op.id);
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct StandaloneCellOps<'a> {
    pub volume_backup: Option<&'a crate::volume_backup::VolumeBackupExecutor>,
    pub volume_restore: Option<&'a crate::volume_restore::VolumeRestoreExecutor>,
    pub container_exec: Option<&'a crate::container_exec::ContainerExecExecutor>,
    pub migration_prepare: Option<&'a crate::migration_prepare::MigrationPrepareExecutor>,
}

pub async fn wfops_tick(
    source: &HttpCellOpsSource,
    sink: &HttpCellOpsAckSink,
    wf_exec: Option<&WfOpsExecutor>,
    d1_exec: Option<&crate::d1ops::D1OpsExecutor>,
    storage_exec: Option<&crate::storagepurge::StoragePurgeExecutor>,
    cache_exec: Option<&crate::cachepurge::CachePurgeExecutor>,
    pod_exec: Option<&crate::pod_exclusion::PodExclusionExecutor>,
    kv_exec: Option<&crate::kvops::KvOpsExecutor>,
    r2_exec: Option<&crate::r2ops::R2OpsExecutor>,
    queue_exec: Option<&crate::queueops::QueueOpsExecutor>,
    ae_spawner: Option<&crate::ae_query::AeQuerySpawner>,
    cronrun_exec: Option<&crate::cronrun::CronRunExecutor>,
    browser_run_exec: Option<&crate::browserops::BrowserRunExecutor>,
    standalone: StandaloneCellOps<'_>,
    do_predeploy_exec: Option<&crate::do_predeploy::DoPreDeployExecutor>,
    do_export_exec: Option<&crate::do_export::DoExportExecutor>,
    do_failover_exec: Option<&crate::do_failover::DoFailoverFenceExecutor>,
    seen: &mut crate::execset::SeenSet,
    executed: &mut ExecutedSet,
    desired: Option<&snapshot_protocol::compute_desired::ComputeDesired>,
    desired_expires_at: Option<DateTime<Utc>>,
    order: &crate::d1ops::D1OrderGuard,
    d1_long_ops: &mut crate::d1ops::D1LongOpTracker,
    limit: u32,
) -> Result<usize, String> {
    let volume_backup_exec = standalone.volume_backup;
    let volume_restore_exec = standalone.volume_restore;
    let container_exec_exec = standalone.container_exec;
    let migration_prepare_exec = standalone.migration_prepare;
    // Volume uploads keep running after their op leaves the pending page
    // (short poll outage or expiry). Maintain them before the fetch so even
    // an empty page reaps expired tasks and frees their permits.
    if let Some(exec) = volume_backup_exec {
        exec.reap().await;
    }
    if let Some(exec) = volume_restore_exec {
        exec.reap().await;
    }
    // Issue #880: land finished D1 long-poll ops (TAKEOVER /
    // TIME_TRAVEL / EXPORT / IMPORT run in spawned tasks so their 15–20 min polls
    // cannot freeze this serial loop) — journal, ack, release the
    // per-database order block. A failed ack leaves the journaled
    // outcome to replay on redelivery via the executed path below.
    let mut acked = 0usize;
    let completed = d1_long_ops.poll_completed().await;
    if !completed.is_empty() {
        let mut cacks: Vec<CellOpAck> = Vec::with_capacity(completed.len());
        let mut cdbs: Vec<(String, String)> = Vec::with_capacity(completed.len());
        for (id, db, ack) in completed {
            let cell_ack = CellOpAck {
                seq: ack.seq,
                status: ack.status,
                result: ack.result,
                bookmark: ack.bookmark,
                error: ack.error,
            };
            executed.record(&id, &cell_ack);
            cdbs.push((db, id.clone()));
            cacks.push(cell_ack);
        }
        for range in ack_batches(&cacks, CELL_OPS_ACK_BATCH_BYTES) {
            sink.ack(&cacks[range.clone()]).await?;
            for i in range {
                acked += 1;
                seen.insert(cdbs[i].1.clone(), ());
                order.release(&cdbs[i].0, &cdbs[i].1);
            }
        }
    }
    let ops = source.fetch(limit).await?;
    if ops.is_empty() {
        return Ok(acked);
    }
    let mut acks = Vec::with_capacity(ops.len());
    let mut done_ids: Vec<String> = Vec::with_capacity(ops.len());
    let mut done_dbs: Vec<(String, String)> = Vec::with_capacity(ops.len());
    // Databases whose D1 long op could not spawn this page (cap
    // saturated): later D1 ops for them defer too, so a short op never
    // runs ahead of an earlier long op for the same database.
    let mut deferred_dbs: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for op in &ops {
        if seen.contains_key(&op.id) {
            continue;
        }
        let ack = if let Some(rec) = executed.get(&op.id) {
            // Already executed — replay the persisted outcome, never
            // re-enter the engine (at-most-once for replayed ops). A volume
            // upload keeps its outcome/files until this durable receipt exists;
            // replay is also the cleanup point after a crash in the narrow
            // journal-to-cleanup window.
            note_volume_backup_receipt(volume_backup_exec, op);
            note_volume_restore_receipt(volume_restore_exec, op);
            note_migration_prepare_receipt(migration_prepare_exec, op);
            CellOpAck {
                seq: op.seq,
                status: match rec.status.as_str() {
                    "DONE" => "DONE",
                    "EXPIRED" => "EXPIRED",
                    _ => "FAILED",
                },
                result: rec.result.clone(),
                bookmark: rec.bookmark.clone(),
                error: rec.error.clone(),
            }
        } else {
            // Issue #880: a D1 long-poll op already running in a
            // spawned task stays pending (never re-spawned, never run
            // inline); a short D1 op for the same database defers
            // behind it. The completion drain at the top of a later
            // tick journals + acks the long op.
            if crate::d1ops::is_d1_kind(&op.kind) && d1_long_ops.is_inflight(&op.id) {
                continue;
            }
            if crate::d1ops::is_d1_kind(&op.kind)
                && !crate::d1ops::is_d1_long_kind(&op.kind)
                && d1_long_ops.db_inflight(&op.resource_key)
            {
                continue;
            }
            if crate::d1ops::is_d1_kind(&op.kind) && deferred_dbs.contains(&op.resource_key) {
                continue;
            }
            // W4-r2: same-database cross-channel ordering — while a
            // legacy-channel op for this database is unfinished on
            // this cell, defer (no record, no seen mark): the op stays
            // PENDING and is re-pulled next tick.
            if crate::d1ops::is_d1_kind(&op.kind) && order.is_blocked(&op.resource_key) {
                continue;
            }
            // AE_QUERY: spawn-and-continue. Analytics queries run up to
            // 30 s; inline execution would stall every op behind them in
            // this serial loop. Pure reads carry no ordering coupling to
            // writes, so the spawner runs them concurrently and each task
            // acks its own op. No spawner (or a saturated one) leaves the
            // op PENDING — fail closed, never a fake outcome.
            if op.kind == crate::ae_query::AE_QUERY_KIND {
                if let Some(sp) = ae_spawner {
                    sp.try_spawn(op);
                }
                continue;
            }
            let ack = match op.kind.as_str() {
                k if crate::d1ops::is_d1_kind(k) => match d1_exec {
                    Some(d) => {
                        // Issue #880: TAKEOVER/TIME_TRAVEL/EXPORT/IMPORT poll
                        // for up to 15–20 minutes — spawn them so the
                        // serial loop keeps serving short ops. The
                        // order block holds the database (cross-channel
                        // and same-db short ops defer) until the
                        // completion drain acks the outcome.
                        if crate::d1ops::is_d1_long_kind(k) {
                            if d1_long_ops.db_inflight(&op.resource_key) {
                                continue;
                            }
                            let Some(dop) = crate::d1ops::D1Op::from_cell_op(op) else {
                                continue;
                            };
                            if d1_long_ops.try_spawn(d, &dop) {
                                order.block(&op.resource_key, &op.id, op.expires_at);
                            } else {
                                deferred_dbs.insert(op.resource_key.clone());
                            }
                            continue;
                        }
                        let a = d.execute_cell(op).await;
                        CellOpAck {
                            seq: a.seq,
                            status: a.status,
                            result: a.result,
                            bookmark: a.bookmark,
                            error: a.error,
                        }
                    }
                    // No d1 executor on this cell — the op stays
                    // PENDING and expires control-plane side (fail
                    // closed; a fake FAILED would be wrong, a fake
                    // DONE worse).
                    None => continue,
                },
                // RV-R70: explicit branch — STORAGE_PURGE must never
                // fall into the workflow executor (which FAILs unknown
                // kinds and would strand the registry row DELETING).
                "STORAGE_PURGE" => match storage_exec {
                    Some(s) => s.execute(op).await,
                    // No purge executor on this cell — op stays
                    // PENDING (fail closed; never a fake outcome).
                    None => continue,
                },
                // CACHE_PURGE: Workers Cache invalidation fan-out to
                // every pod's loopback purge endpoint. No executor ⇒
                // stays PENDING (fail closed; never a fake outcome).
                crate::cachepurge::CACHE_PURGE_KIND => match cache_exec {
                    Some(x) => x.execute(op).await,
                    None => continue,
                },
                // DO failover: operator pod exclusion/readmission. No
                // executor ⇒ stays PENDING (fail closed).
                k if crate::pod_exclusion::is_pod_exclusion_kind(k) => match pod_exec {
                    Some(x) => x.execute(op),
                    None => continue,
                },
                // KV1: namespace data ops — routed to the shared
                // KvDataBackend executor; never to the wf fallback.
                k if crate::kvops::is_kv_kind(k) => match kv_exec {
                    Some(x) => x.execute(op).await,
                    None => continue,
                },
                // R2 data ops — shared R2 backend executor; never the
                // wf fallback (which would FAIL the unknown kind).
                k if crate::r2ops::is_r2_kind(k) => match r2_exec {
                    Some(x) => x.execute(op).await,
                    None => continue,
                },
                // Q-PUB: control-plane queue publish — signed of-sql
                // send with deterministic ids; never the wf fallback.
                k if crate::queueops::is_queueop_kind(k) => match queue_exec {
                    Some(x) => x.execute(op).await,
                    None => continue,
                },
                // BROWSER_RUN: tenant-ingress runner bridge. No executor ⇒
                // remains pending; never fall into the workflow fallback.
                // `Defer` likewise proves no browser action was consumed
                // (authority or loopback ingress not yet converged).
                k if crate::browserops::is_browser_run_kind(k) => match browser_run_exec {
                    Some(x) => match x.execute(op, desired, desired_expires_at).await {
                        crate::browserops::BrowserRunExecution::Terminal(a) => a,
                        crate::browserops::BrowserRunExecution::Defer => continue,
                    },
                    None => continue,
                },
                // K2 stream data ops — same signed data plane as D1
                // (one endpoint, one signer), kind-scoped /streams/*
                // path. No d1 executor → stays PENDING (fail closed).
                k if crate::d1ops::is_k2_kind(k) => match d1_exec {
                    Some(d) => {
                        let a = d.execute_k2_cell(op).await;
                        CellOpAck {
                            seq: a.seq,
                            status: a.status,
                            result: a.result,
                            bookmark: a.bookmark,
                            error: a.error,
                        }
                    }
                    None => continue,
                },
                // CRON_RUN: manual "Run now" — lease-gated, journaled
                // like every mutating op. `Defer` means the executor
                // proved nothing was consumed (not leader / host not yet
                // dispatchable), so the op is re-pulled until expiry.
                crate::cronrun::CRON_RUN_KIND => match cronrun_exec {
                    Some(x) => match x.execute(op, desired, desired_expires_at).await {
                        crate::cronrun::CronRunExecution::Terminal(a) => a,
                        crate::cronrun::CronRunExecution::Defer => continue,
                    },
                    None => continue,
                },
                // CONTAINER_VOLUME_BACKUP: long-running (runner archive +
                // multipart upload) — the executor never blocks this loop;
                // `Defer` until the backup reaches a terminal outcome.
                k if crate::volume_backup::is_volume_backup_kind(k) => match volume_backup_exec {
                    Some(x) => match x.execute(op).await {
                        crate::volume_backup::VolumeBackupExecution::Terminal(a) => a,
                        crate::volume_backup::VolumeBackupExecution::Defer => continue,
                    },
                    None => continue,
                },
                // CONTAINER_VOLUME_RESTORE: prepare downloads happen in a
                // bounded background task and both phases hand off to the
                // co-located runner. `Defer` until a terminal runner/download
                // outcome exists; never let the workflow fallback consume it.
                k if crate::volume_restore::is_volume_restore_kind(k) => {
                    match volume_restore_exec {
                        Some(x) => match x.execute(op).await {
                            crate::volume_restore::VolumeRestoreExecution::Terminal(a) => a,
                            crate::volume_restore::VolumeRestoreExecution::Defer => continue,
                        },
                        None => continue,
                    }
                }
                k if crate::container_exec::is_container_exec_kind(k) => {
                    match container_exec_exec {
                        Some(x) => match x.execute(op).await {
                            crate::container_exec::ContainerExecExecution::Terminal(a) => a,
                            crate::container_exec::ContainerExecExecution::Defer => continue,
                        },
                        None => continue,
                    }
                }
                k if crate::migration_prepare::is_migration_prepare_kind(k) => {
                    match migration_prepare_exec {
                        Some(x) => match x.execute(op).await {
                            crate::migration_prepare::MigrationPrepareExecution::Terminal(a) => a,
                            crate::migration_prepare::MigrationPrepareExecution::Defer => continue,
                        },
                        None => continue,
                    }
                }
                // DO pre-deploy snapshot list/restore relay — the host
                // admin endpoints are loopback-only, so the control plane
                // reaches them through this channel. `Defer` proves nothing
                // was consumed (pod still converging, or the placement is
                // held/reserved elsewhere); a confirmed restore otherwise
                // ends in a journaled terminal outcome, never re-driven.
                k if crate::do_predeploy::is_do_pre_deploy_kind(k) => match do_predeploy_exec {
                    Some(x) => match x.execute(op, desired, desired_expires_at).await {
                        crate::do_predeploy::DoPreDeployExecution::Terminal(a) => a,
                        crate::do_predeploy::DoPreDeployExecution::Defer => continue,
                    },
                    None => continue,
                },
                // DO_EXPORT: cold read-only reconstruction plus artifact
                // upload. No executor means the plane must keep the op
                // pending rather than let the workflow fallback consume it.
                k if crate::do_export::is_do_export_kind(k) => match do_export_exec {
                    Some(x) => match x.execute(op, desired, desired_expires_at).await {
                        crate::do_export::DoExportExecution::Terminal(a) => a,
                        crate::do_export::DoExportExecution::Defer => continue,
                    },
                    None => continue,
                },
                // DO_FAILOVER_FENCE: cross-cell placement fence relay. The
                // operation is idempotent but still journaled after its
                // terminal outcome like every other mutating op.
                k if crate::do_failover::is_do_failover_kind(k) => match do_failover_exec {
                    Some(x) => match x.execute(op, desired, desired_expires_at).await {
                        crate::do_failover::DoFailoverExecution::Terminal(a) => a,
                        crate::do_failover::DoFailoverExecution::Defer => continue,
                    },
                    None => continue,
                },
                // Workflow kinds are explicit. Any other unknown/future
                // kind remains PENDING untouched — old cells must not
                // consume a newer control plane's op merely because a
                // workflow executor happens to be wired.
                k if is_wf_kind(k) => match wf_exec {
                    Some(w) => w.execute(op, desired).await,
                    None => continue,
                },
                _ => continue,
            };
            // record() is per-op durable (journal append + sync_data) —
            // a crash anywhere after this line replays the stored
            // outcome on redelivery, never re-executes. Pure reads are
            // not recorded: re-running one is harmless, while keeping
            // multi-MiB read results on disk and in memory (up to
            // EXECUTED_CAP entries) is not.
            if !is_pure_read_kind(&op.kind) {
                executed.record(&op.id, &ack);
            }
            // Volume-backup upload outcomes are independent of the op page:
            // now that the receipt is durable, the runner files can go. The
            // in-memory outcome stays until the ack lands or the op expires.
            // Deferred ops never reach this line.
            note_volume_backup_receipt(volume_backup_exec, op);
            note_volume_restore_receipt(volume_restore_exec, op);
            note_migration_prepare_receipt(migration_prepare_exec, op);
            ack
        };
        acks.push(ack);
        done_ids.push(op.id.clone());
        done_dbs.push((op.resource_key.clone(), op.id.clone()));
    }
    if !acks.is_empty() {
        // A failed ack POST only replays stored outcomes on the next
        // fetch — the engine is never re-entered for these ids.
        // KV1-r: one page can carry up to `limit` KV results of
        // ~1.9 MiB each — far past the control plane's 16 MiB ack
        // body cap — so POST in byte-budgeted batches. Ids are marked
        // seen only after THEIR batch lands; a failed later batch
        // replays just its own stored outcomes next tick.
        for range in ack_batches(&acks, CELL_OPS_ACK_BATCH_BYTES) {
            sink.ack(&acks[range.clone()]).await?;
            for i in range {
                seen.insert(done_ids[i].clone(), ());
                // Release any per-database order block this ack
                // discharges (spawned D1 long ops block at spawn;
                // the completion-replay path lands here too).
                order.release(&done_dbs[i].0, &done_dbs[i].1);
                note_volume_backup_acked(volume_backup_exec, &done_ids[i]);
                note_volume_restore_acked(volume_restore_exec, &done_ids[i]);
            }
        }
        while seen.len() > crate::execset::SEEN_CAP {
            if let Some(k) = seen.keys().next().cloned() {
                seen.remove(&k);
            }
        }
    }
    Ok(acked + acks.len())
}

/// Byte budget for one cell-ops ack POST — headroom under the control
/// plane's `MAX_CELL_OPS_ACK_BODY_BYTES` (16 MiB).
pub const CELL_OPS_ACK_BATCH_BYTES: usize = 12 * 1024 * 1024;

/// Split acks into contiguous ranges whose serialized size stays within
/// `budget`. A single ack is always its own batch (each result is
/// already capped well below the budget by its executor).
pub fn ack_batches(acks: &[CellOpAck], budget: usize) -> Vec<std::ops::Range<usize>> {
    crate::execset::ack_batches(acks, budget)
}

#[cfg(test)]
mod tests;
