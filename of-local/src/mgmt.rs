//! `of serve` management API — axum over a unix socket (0600 dir,
//! token-authenticated). Every handler is a thin adapter onto the
//! typed [`OfLocal`] ops; input validation lives in the library, the
//! wire layer only enforces shape, body cap, token and timeout.
//!
//! An OPTIONAL TCP listener (`--mgmt-tcp-listen`) shares the same
//! management API under a SEPARATE bearer token and a per-source-IP
//! rate limit, except that server-local-path deploys stay unix-only;
//! remote deploys ship bytes to `/v1/deploy/upload`. The listener is
//! off by default, and the unix socket's security level is never
//! lowered to accommodate it.

use crate::{keys, worker_pkg, LocalError, OfLocal};
use axum::{
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::Arc;

/// Max JSON body (deploy/rollback/secret payloads are tiny).
const MAX_BODY: usize = 64 * 1024;
/// Per-request deadline — library ops are sub-second; deploy packing
/// is bounded by bundle size caps.
const REQ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Shared API state — `renewal` is what `serve` reports on /healthz.
/// The bearer token is NOT here: it lives in the auth middleware
/// state so the unix and TCP listeners can hold different tokens on
/// the same routes.
pub struct Api {
    root: PathBuf,
    renewal: std::sync::RwLock<RenewalView>,
}

/// Last renewal outcome, surfaced on /healthz.
#[derive(Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewalView {
    /// Last successful renewal revision.
    pub last_revision: Option<u64>,
    /// Last failure message (typed, no secrets).
    pub last_error: Option<String>,
    /// Failure streak; >0 while the envelope approaches expiry.
    pub consecutive_failures: u64,
}

/// Management API socket path. Relocation-aware: when the root is
/// too deep for AF_UNIX the socket lives in the short runtime base
/// (see [`crate::sockroot`]) — a pure function of the root, so this
/// one derivation is the bind side (`serve`) and the dial side
/// (every `of` op) at once, with no coordination state. Only the
/// socket moves; the management token is persistent secret material
/// and always stays at `<root>/mgmt/token`.
///
/// This is the *pure* derivation: use it on the bind side after
/// [`crate::sockroot::SockTree::resolve`] has validated/created the
/// base (and in tests). A caller about to connect — above all one
/// that sends the bearer token — must use [`socket_path_checked`]
/// instead, so a squatted runtime base in the shared `/tmp` is
/// refused before any credential reaches it.
pub fn socket_path(root: &std::path::Path) -> PathBuf {
    crate::sockroot::SockTree::paths(root)
        .mgmt_sock_dir(root)
        .join("of.sock")
}

/// Management API socket path for dialers: [`socket_path`], plus
/// validation of an existing relocated runtime base (euid-owned,
/// `0700`, correct `.of-root` marker — see
/// [`crate::sockroot::SockTree::paths_checked`]). Errors when the
/// relocated base is absent or untrusted; callers must not connect
/// (and must not send the management token) in that case.
pub fn socket_path_checked(root: &std::path::Path) -> Result<PathBuf, LocalError> {
    Ok(crate::sockroot::SockTree::paths_checked(root)?
        .mgmt_sock_dir(root)
        .join("of.sock"))
}

/// Max body on `/v1/deploy/upload` — the wire cap, not a content
/// cap: module bytes (96MB) + assets (8MB) base64-inflate ~4/3, and
/// `assemble` re-applies the real content caps after decode.
const UPLOAD_MAX_BODY: usize = 200 * 1024 * 1024;

/// Build the unix-socket router (bind/listen lives in `serve` so
/// tests can attach their own listener).
/// Returns the router plus the shared [`Api`] so `serve`'s renewal
/// loop can record outcomes onto the same /healthz view.
pub fn router(root: PathBuf) -> Result<(Router, Arc<Api>), LocalError> {
    let token = keys::load_mgmt_token(&root)?;
    let api = Arc::new(Api {
        root,
        renewal: std::sync::RwLock::new(RenewalView::default()),
    });
    Ok((
        routes(api.clone(), true).layer(middleware::from_fn_with_state(token, auth)),
        api,
    ))
}

/// The TCP management listener's router: the shared routes on the
/// SHARED [`Api`] (so /healthz reports the real renewal view), except
/// local-path deploys, under a different bearer token plus a
/// per-source-IP rate limit. Never mounted unless `serve` was
/// explicitly told to listen on TCP.
pub fn tcp_router(api: Arc<Api>, token: Vec<u8>, limiter: Arc<RateLimit>) -> Router {
    routes(api, false)
        .layer(middleware::from_fn_with_state(token, auth))
        .layer(middleware::from_fn_with_state(limiter, rate_limit))
}

/// Route table shared by both listeners, body caps included. The
/// unix socket alone exposes `/v1/deploy`: it names a server-local
/// directory, while remote callers must ship their bytes through
/// `/v1/deploy/upload`.
fn routes(api: Arc<Api>, local_path_deploy: bool) -> Router {
    let mut router = Router::new()
        .route("/v1/status", get(status))
        .route("/v1/versions", get(versions))
        // A2: remote deploy — the packed bundle + meta + secrets
        // travel in one body; the route-level body limit overrides
        // the global 64KiB below (innermost DefaultBodyLimit wins).
        .route(
            "/v1/deploy/upload",
            post(deploy_upload)
                .layer(DefaultBodyLimit::max(UPLOAD_MAX_BODY))
                // Declared-oversize bodies die before a byte is read —
                // DefaultBodyLimit alone still buffers up to the cap.
                .route_layer(middleware::from_fn(content_length_gate)),
        )
        .route("/v1/rollback", post(rollback))
        .route("/v1/promote", post(promote))
        .route("/v1/hostnames", get(hostnames_list).post(hostname_set))
        .route("/v1/secrets", get(secrets_list).put(secret_put))
        .route("/v1/secrets/{secret_ref}", delete(secret_rm))
        .route("/v1/workers/{worker}", delete(worker_rm))
        .route("/v1/renew", post(renew))
        .route("/healthz", get(healthz))
        // T37b-r: dispatcher metrics live in THIS process's
        // cell-controller registry (standalone runs the
        // dispatcher in-process) — host /metrics can't see them.
        .route("/v1/metrics", get(metrics_text));
    if local_path_deploy {
        router = router.route("/v1/deploy", post(deploy));
    }
    router
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(api)
}

/// Bearer check — constant-time, the token arrives as middleware
/// state so the same `auth` serves both listeners under different
/// credentials.
async fn auth(
    State(token): State<Vec<u8>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let ok = bearer.is_some_and(|t| {
        t.len() == token.len()
            && subtle::ConstantTimeEq::ct_eq(t.as_bytes(), token.as_slice()).into()
    });
    if !ok {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(next.run(req).await)
}

/// Early reject for declared-oversize uploads (Content-Length >
/// UPLOAD_MAX_BODY → 413 without reading the body).
async fn content_length_gate(req: Request, next: Next) -> Result<Response, StatusCode> {
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n as usize > UPLOAD_MAX_BODY) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(next.run(req).await)
}

/// Per-source-IP rate limiting for the TCP listener only — a fixed
/// 60s window; the unix socket is owner-only and needs none. Windows
/// are pruned as new requests arrive, IPv6 peers share one counter per
/// /64 (the usual host allocation) while IPv4-mapped peers are keyed as
/// the IPv4 address they carry, and the table is capped so pre-auth
/// address diversity cannot grow memory without bound.
pub struct RateLimit {
    inner:
        std::sync::Mutex<std::collections::BTreeMap<std::net::IpAddr, (std::time::Instant, u32)>>,
}

impl RateLimit {
    /// Requests per source IP per 60s window.
    pub const MAX_PER_MIN: u32 = 60;
    /// Maximum distinct source keys retained at once. A new source
    /// beyond the cap is itself rate-limited rather than evicting an
    /// existing entry, so rotation cannot launder a blocked source.
    pub const MAX_TRACKED_SOURCES: usize = 4096;
    const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

    /// New empty limiter.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        })
    }

    /// The rate-limit identity of one peer. IPv6 uses its /64 prefix:
    /// privacy-address rotation inside one host allocation must not
    /// multiply either the request budget or the memory footprint.
    ///
    /// IPv4-mapped addresses (`::ffff:a.b.c.d`) are IPv4 peers seen
    /// through a dual-stack socket. They are keyed as the IPv4 address
    /// they carry: their first 64 bits are zero, so masking would fold
    /// every mapped client into the single key `::` and let one peer
    /// exhaust the bucket for all of them.
    fn source_key(ip: std::net::IpAddr) -> std::net::IpAddr {
        match ip {
            std::net::IpAddr::V4(_) => ip,
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => std::net::IpAddr::V4(v4),
                None => {
                    let prefix = u128::from(v6) & (u128::MAX << 64);
                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(prefix))
                }
            },
        }
    }

    fn check(&self, ip: std::net::IpAddr) -> bool {
        self.check_at(ip, std::time::Instant::now())
    }

    fn check_at(&self, ip: std::net::IpAddr, now: std::time::Instant) -> bool {
        let key = Self::source_key(ip);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, (window_start, _)| {
            now.checked_duration_since(*window_start)
                .is_some_and(|elapsed| elapsed < Self::WINDOW)
        });
        if !g.contains_key(&key) && g.len() >= Self::MAX_TRACKED_SOURCES {
            return false;
        }
        let entry = g.entry(key).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= Self::MAX_PER_MIN
    }
}

async fn rate_limit(
    State(limiter): State<Arc<RateLimit>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    // ConnectInfo is guaranteed by `into_make_service_with_connect_info`
    // on the TCP listener; absent it (tests calling the router
    // directly) the limiter simply does not engage.
    if let Some(axum::extract::ConnectInfo(addr)) = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
    {
        if !limiter.check(addr.ip()) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
    }
    Ok(next.run(req).await)
}

/// `LocalError` → stable wire shape `{error:{code,field}}`.
fn fail(err: LocalError) -> Response {
    let (status, code, field) = match &err {
        LocalError::Locked => (StatusCode::CONFLICT, "locked", None),
        LocalError::NotFound(f) => (StatusCode::NOT_FOUND, "notFound", Some(*f)),
        LocalError::WrongTenant => (StatusCode::FORBIDDEN, "wrongTenant", None),
        LocalError::Worker(f) => (StatusCode::BAD_REQUEST, "worker", Some(*f)),
        LocalError::NoWorkerConfig(_) => (StatusCode::BAD_REQUEST, "worker", Some("of.toml")),
        LocalError::Preview(f) => (StatusCode::BAD_REQUEST, "preview", Some(*f)),
        LocalError::WorkerOwned(f) => {
            return err_body(StatusCode::BAD_REQUEST, "worker", Some(f.clone()))
        }
        LocalError::Desired(f) => (StatusCode::BAD_REQUEST, "desired", Some(*f)),
        LocalError::State(f) => (StatusCode::BAD_REQUEST, "state", Some(*f)),
        LocalError::Bundle(e) => {
            return err_body(StatusCode::BAD_REQUEST, "bundle", Some(e.to_string()))
        }
        LocalError::Layout(f) => (StatusCode::INTERNAL_SERVER_ERROR, "layout", Some(*f)),
        LocalError::Protocol(_) | LocalError::Io(_) | LocalError::Op(_, _) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal", None)
        }
    };
    err_body(status, code, field.map(str::to_string))
}

fn err_body(status: StatusCode, code: &'static str, field: Option<String>) -> Response {
    (
        status,
        Json(serde_json::json!({"error": {"code": code, "field": field}})),
    )
        .into_response()
}

/// Run a sync `OfLocal` op off the reactor thread with a deadline.
async fn op<T, F>(f: F) -> Result<T, LocalError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, LocalError> + Send + 'static,
{
    match tokio::time::timeout(REQ_TIMEOUT, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_join)) => Err(LocalError::Io(std::io::Error::other("join"))),
        Err(_elapsed) => Err(LocalError::Locked),
    }
}

fn local(root: &std::path::Path) -> Result<OfLocal, LocalError> {
    OfLocal::open(root)
}

async fn status(State(api): State<Arc<Api>>) -> Result<Json<serde_json::Value>, Response> {
    let root = api.root.clone();
    let st = op(move || local(&root)?.status()).await.map_err(fail)?;
    let mut value = serde_json::to_value(&st)
        .map_err(|_| err_body(StatusCode::INTERNAL_SERVER_ERROR, "internal", None))?;
    // G1: cron state is observable — disabled is a typed field, not a
    // one-shot log line. Written by `cron_loop` (serve.rs).
    let cron = std::fs::read(crate::layout::state_dir(&api.root).join("cron-status.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .unwrap_or_else(|| serde_json::json!({ "enabled": false, "reason": "not running" }));
    if let Some(obj) = value.as_object_mut() {
        obj.insert("cron".to_string(), cron);
    }
    Ok(Json(value))
}

#[derive(Deserialize)]
struct WorkerQuery {
    worker: String,
}

async fn versions(
    State(api): State<Arc<Api>>,
    Query(q): Query<WorkerQuery>,
) -> Result<Json<serde_json::Value>, Response> {
    let root = api.root.clone();
    let worker = q.worker.clone();
    let details = op(move || local(&root)?.versions(&worker))
        .await
        .map_err(fail)?;
    let ids: Vec<String> = details
        .versions
        .iter()
        .map(|v| v.version_id.clone())
        .collect();
    Ok(Json(serde_json::json!({
        "worker": details.worker,
        "workerId": details.worker_id,
        "activeVersionId": details.active_version_id,
        // Legacy shape: ids only.
        "versions": ids,
        // Versioning MVP: lifecycle, timestamps, bundle/config refs.
        "versionDetails": details.versions,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeployBody {
    worker_dir: String,
    /// Optional worker name override (`of.toml name` otherwise).
    name: Option<String>,
    /// Store the version without switching traffic.
    #[serde(default)]
    preview: bool,
}

async fn deploy(
    State(api): State<Arc<Api>>,
    body: Result<Json<DeployBody>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<serde_json::Value>, Response> {
    let Json(b) = body.map_err(|_| err_body(StatusCode::BAD_REQUEST, "body", None))?;
    // The worker dir is a LOCAL path resolved server-side — restrict
    // to absolute paths under an existing directory; traversal is
    // impossible by construction (canonicalize + must-be-dir).
    let dir = std::path::Path::new(&b.worker_dir)
        .canonicalize()
        .map_err(|_| fail(LocalError::NotFound("workerDir")))?;
    if !dir.is_dir() {
        return Err(fail(LocalError::NotFound("workerDir")));
    }
    let root = api.root.clone();
    let name = b.name.clone();
    let preview = b.preview;
    let r = op(move || {
        let l = local(&root)?;
        let overrides = worker_pkg::DeployOverrides {
            name,
            ..Default::default()
        };
        if preview {
            l.deploy_preview(&dir, &overrides)
        } else {
            l.deploy(&dir, &overrides)
        }
    })
    .await
    .map_err(fail)?;
    serde_json::to_value(&r)
        .map(Json)
        .map_err(|_| err_body(StatusCode::INTERNAL_SERVER_ERROR, "internal", None))
}

/// A2: remote deploy — one JSON body carries meta + module bytes +
/// `[assets]` objects + secret values. The rejection status is kept
/// (413 for over-cap bodies) but its detail is NOT: secrets ride in
/// the body and error text never echoes it.
async fn deploy_upload(
    State(api): State<Arc<Api>>,
    body: Result<Json<worker_pkg::DeployUpload>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<serde_json::Value>, Response> {
    let Json(b) = body.map_err(|r| err_body(r.status(), "body", None))?;
    let root = api.root.clone();
    let r = op(move || local(&root)?.deploy_upload(&b))
        .await
        .map_err(fail)?;
    serde_json::to_value(&r)
        .map(Json)
        .map_err(|_| err_body(StatusCode::INTERNAL_SERVER_ERROR, "internal", None))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RollbackBody {
    worker: String,
    version_id: String,
}

async fn rollback(
    State(api): State<Arc<Api>>,
    body: Result<Json<RollbackBody>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<serde_json::Value>, Response> {
    let Json(b) = body.map_err(|_| err_body(StatusCode::BAD_REQUEST, "body", None))?;
    let root = api.root.clone();
    let revision = op(move || local(&root)?.rollback(&b.worker, &b.version_id))
        .await
        .map_err(fail)?;
    Ok(Json(serde_json::json!({"revision": revision})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PromoteBody {
    version_id: String,
    /// Optional owner; omitted means the version id must be unique
    /// across all workers.
    worker: Option<String>,
}

async fn promote(
    State(api): State<Arc<Api>>,
    body: Result<Json<PromoteBody>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<serde_json::Value>, Response> {
    let Json(b) = body.map_err(|_| err_body(StatusCode::BAD_REQUEST, "body", None))?;
    let root = api.root.clone();
    let result = op(move || local(&root)?.promote_version(&b.version_id, b.worker.as_deref()))
        .await
        .map_err(fail)?;
    serde_json::to_value(&result)
        .map(Json)
        .map_err(|_| err_body(StatusCode::INTERNAL_SERVER_ERROR, "internal", None))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostnameBody {
    worker: String,
    hostname: String,
    /// `true` add, `false` remove.
    add: bool,
}

async fn hostname_set(
    State(api): State<Arc<Api>>,
    body: Result<Json<HostnameBody>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<serde_json::Value>, Response> {
    let Json(b) = body.map_err(|_| err_body(StatusCode::BAD_REQUEST, "body", None))?;
    let root = api.root.clone();
    let revision = op(move || {
        let l = local(&root)?;
        if b.add {
            l.set_hostname(&b.worker, &b.hostname)
        } else {
            l.remove_hostname(&b.worker, &b.hostname)
        }
    })
    .await
    .map_err(fail)?;
    Ok(Json(serde_json::json!({"revision": revision})))
}

async fn hostnames_list(
    State(api): State<Arc<Api>>,
    Query(q): Query<WorkerQuery>,
) -> Result<Json<serde_json::Value>, Response> {
    let root = api.root.clone();
    let st = op(move || local(&root)?.status()).await.map_err(fail)?;
    let w = st
        .workers
        .iter()
        .find(|w| w.name == q.worker || w.worker_id == q.worker)
        .ok_or_else(|| fail(LocalError::NotFound("worker")))?;
    Ok(Json(serde_json::json!({"hostnames": w.hostnames})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecretBody {
    /// Tenant id — must match the root's single tenant.
    tenant_id: Option<String>,
    secret_ref: String,
    value: String,
}

async fn secret_put(
    State(api): State<Arc<Api>>,
    body: Result<Json<SecretBody>, axum::extract::rejection::JsonRejection>,
) -> Result<StatusCode, Response> {
    let Json(b) = body.map_err(|_| err_body(StatusCode::BAD_REQUEST, "body", None))?;
    let root = api.root.clone();
    op(move || {
        let l = local(&root)?;
        let st = l.status()?;
        let tenant = b.tenant_id.as_deref().unwrap_or(&st.tenant_id);
        l.put_secret(tenant, &b.secret_ref, &b.value)
    })
    .await
    .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn secret_rm(
    State(api): State<Arc<Api>>,
    axum::extract::Path(secret_ref): axum::extract::Path<String>,
) -> Result<StatusCode, Response> {
    let root = api.root.clone();
    op(move || {
        let l = local(&root)?;
        let st = l.status()?;
        l.delete_secret(&st.tenant_id, &secret_ref)
    })
    .await
    .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete one standalone worker (#438): drops its record and publishes
/// tombstones for every DO key it ever served, so the host sweep
/// purges those storage dirs. This is the purge path after a worker
/// rename. Fails closed (404 unknown worker; 400 when another worker
/// still references it and the resulting desired would not validate).
async fn worker_rm(
    State(api): State<Arc<Api>>,
    axum::extract::Path(worker): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, Response> {
    let root = api.root.clone();
    let name = worker.clone();
    let revision = op(move || local(&root)?.delete_worker(&name))
        .await
        .map_err(fail)?;
    Ok(Json(serde_json::json!({
        "deleted": true,
        "worker": worker,
        "revision": revision,
    })))
}

async fn secrets_list(State(api): State<Arc<Api>>) -> Result<Json<serde_json::Value>, Response> {
    let root = api.root.clone();
    let st = op(move || local(&root)?.status()).await.map_err(fail)?;
    Ok(Json(serde_json::json!({"secretRefs": st.secret_refs})))
}

async fn renew(State(api): State<Arc<Api>>) -> Result<Json<serde_json::Value>, Response> {
    let root = api.root.clone();
    let revision = op(move || local(&root)?.renew()).await.map_err(fail)?;
    Ok(Json(serde_json::json!({"revision": revision})))
}

/// `of serve` liveness: envelope fresh + renewal loop healthy.
/// NOT readiness — it reports the control-plane's own health; the
/// host's /readyz is authoritative for serving state.
async fn healthz(State(api): State<Arc<Api>>) -> Response {
    let expiry = crate::desired::read_envelope_expiry_ms(&api.root);
    let now = chrono::Utc::now().timestamp_millis();
    let renewal = api
        .renewal
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    // No envelope → nothing deployed yet → control plane is healthy
    // (there is nothing to keep fresh); with an envelope it must be
    // unexpired AND the renewal loop must not be failing.
    let fresh = expiry.is_none_or(|e| e > now);
    let healthy = fresh && renewal.consecutive_failures == 0;
    let body = serde_json::json!({
        "healthy": healthy,
        "envelope": {
            "expiresAtMs": expiry,
            "remainingMs": expiry.map(|e| e - now),
        },
        "renewal": renewal,
    });
    (
        if healthy {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(body),
    )
        .into_response()
}

/// Record a renewal outcome for /healthz.
pub fn record_renewal(api: &Arc<Api>, result: &Result<u64, LocalError>) {
    let mut view = api.renewal.write().unwrap_or_else(|e| e.into_inner());
    match result {
        Ok(revision) => {
            view.last_revision = Some(*revision);
            view.last_error = None;
            view.consecutive_failures = 0;
        }
        Err(e) => {
            view.last_error = Some(e.to_string());
            view.consecutive_failures += 1;
        }
    }
}

/// Prometheus text for the in-process dispatcher/registry — the
/// queue counters (`of_queue_*`) only exist here in standalone.
async fn metrics_text() -> Response {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        cell_controller::metrics::registry().render(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, Instant};

    #[test]
    fn rate_limit_prunes_stale_windows_on_insert() {
        let limiter = RateLimit::new();
        let now = Instant::now();
        let first = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let second = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        assert!(limiter.check_at(first, now));
        assert_eq!(limiter.inner.lock().unwrap().len(), 1);

        assert!(limiter.check_at(second, now + Duration::from_secs(61)));
        let g = limiter.inner.lock().unwrap();
        assert_eq!(g.len(), 1);
        assert!(!g.contains_key(&first));
        assert!(g.contains_key(&second));
    }

    #[test]
    fn rate_limit_never_exceeds_source_cap() {
        let limiter = RateLimit::new();
        let now = Instant::now();
        for n in 0..RateLimit::MAX_TRACKED_SOURCES {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, (n / 256) as u8, (n % 256) as u8));
            assert!(limiter.check_at(ip, now));
        }
        assert_eq!(
            limiter.inner.lock().unwrap().len(),
            RateLimit::MAX_TRACKED_SOURCES
        );

        let new_source = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        assert!(!limiter.check_at(new_source, now + Duration::from_secs(1)));
        assert_eq!(
            limiter.inner.lock().unwrap().len(),
            RateLimit::MAX_TRACKED_SOURCES
        );
    }

    #[test]
    fn ipv6_peers_share_one_counter_per_64() {
        let limiter = RateLimit::new();
        let now = Instant::now();
        let first: IpAddr = "2001:db8::1".parse::<Ipv6Addr>().unwrap().into();
        let same_prefix: IpAddr = "2001:db8::ffff".parse::<Ipv6Addr>().unwrap().into();
        let other_prefix: IpAddr = "2001:db8:0:1::1".parse::<Ipv6Addr>().unwrap().into();
        for _ in 0..RateLimit::MAX_PER_MIN {
            assert!(limiter.check_at(first, now));
        }
        assert!(!limiter.check_at(same_prefix, now));
        assert!(limiter.check_at(other_prefix, now));
        assert_eq!(limiter.inner.lock().unwrap().len(), 2);
    }

    /// Issue #633: an IPv4-mapped peer is an IPv4 peer. Masking it to a
    /// /64 yields `::` for every mapped client, which lets one peer
    /// exhaust the shared bucket for all of them.
    #[test]
    fn ipv4_mapped_peers_key_as_their_ipv4_address() {
        let mapped: IpAddr = "::ffff:192.0.2.1".parse::<Ipv6Addr>().unwrap().into();
        let native: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        assert_eq!(RateLimit::source_key(mapped), native);

        let other_mapped: IpAddr = "::ffff:192.0.2.2".parse::<Ipv6Addr>().unwrap().into();
        assert_eq!(
            RateLimit::source_key(other_mapped),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))
        );
    }

    /// One mapped client must not deny the listener to the others, and
    /// its bucket is shared with the same peer arriving as native IPv4.
    #[test]
    fn ipv4_mapped_peer_exhaustion_does_not_block_other_mapped_peers() {
        let limiter = RateLimit::new();
        let now = Instant::now();
        let first: IpAddr = "::ffff:192.0.2.1".parse::<Ipv6Addr>().unwrap().into();
        let second: IpAddr = "::ffff:192.0.2.2".parse::<Ipv6Addr>().unwrap().into();
        for _ in 0..RateLimit::MAX_PER_MIN {
            assert!(limiter.check_at(first, now));
        }
        assert!(!limiter.check_at(first, now));
        assert!(
            limiter.check_at(second, now),
            "a mapped peer inherited an unrelated mapped peer's exhausted bucket"
        );
        assert!(
            !limiter.check_at(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), now),
            "the mapped and native form of one peer must share a bucket"
        );
        assert_eq!(limiter.inner.lock().unwrap().len(), 2);
    }
}
