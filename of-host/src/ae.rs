//! Analytics Engine ingest — the receiving half of workerd's
//! `analyticsEngine` binding (`env.<binding>.writeDataPoint()`).
//!
//! workerd serializes one `AnalyticsEngineEvent` per call as Cap'n
//! Proto JSON and POSTs it to `https://fake-host/` over the binding's
//! service-designator channel. The designator name IS the event's
//! `dataset` field (workerd `bindings.rs`
//! `engine.set_dataset(name)`), so rendering emits one `external`
//! service per distinct dataset, all resolving — via a single
//! `--external-addr=<dataset>=unix:<sock>` entry per dataset — to this
//! tenant's AE unix socket, bound by the supervisor actor like the
//! Cache API socket. Tenant identity is the socket; nothing on the
//! wire authenticates it.
//!
//! Durability: accepted events are appended as raw JSON lines to a
//! per-`(tenant,dataset)` spool file, then converted in batches to
//! canonical Parquet files under
//! `<dir>/out/<seg(tenant)>/<dataset>/dt=<YYYY-MM-DD>/part-*.parquet`.
//! The spool survives process crashes; a rename-then-convert flush is
//! crash-atomic, and leftover `.flushing` files are recovered on the
//! next run. Parquet is the query contract — DuckDB, ClickHouse
//! `s3()`, Spark and pandas all read it natively; the layout is
//! identical under an S3 prefix, so an operator sync job or a later
//! object-store writer can lift the same files into a bucket.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, Response, StatusCode};
use axum::routing::any;
use axum::Router;
use sha2::Digest;
use tokio::net::{TcpListener, UnixListener};

/// `unix:<path>` `--external-addr` string shared by assemble (emit)
/// and the supervisor (bind) — same single-source rule as the cache
/// socket derivation.
pub fn tenant_socket_path(ae_root: &Path, tenant_id: &str) -> PathBuf {
    of_securefs::socket_path(ae_root, tenant_id)
}

/// `unix:<path>` external-addr for this tenant's AE socket.
pub fn tenant_socket_addr(ae_root: &Path, tenant_id: &str) -> std::io::Result<String> {
    let p = tenant_socket_path(ae_root, tenant_id);
    let s = p.to_str().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "ae socket path utf8")
    })?;
    Ok(format!("unix:{s}"))
}

/// Hard limits — every bound required >0 at `AeService::new`.
#[derive(Clone, Copy, Debug)]
pub struct AeLimits {
    /// POST body cap — workerd's event is schema-bounded (~64 KiB
    /// worst case); anything larger is malformed, not a datapoint.
    pub max_body_bytes: usize,
    /// Per `(tenant,dataset)` spool file cap. Exceeding it rejects the
    /// write with 503 — workerd logs internally, the JS API stays
    /// fire-and-forget (CF's lossy contract); the drop is observable
    /// via `of_host_ae_errors_total{stage="overflow"}`.
    pub max_spool_bytes: u64,
    /// Spool→Parquet flush cadence.
    pub flush_interval: std::time::Duration,
}

impl AeLimits {
    fn validate(&self) -> std::io::Result<()> {
        if self.max_body_bytes == 0 || self.max_spool_bytes == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ae limits must be > 0",
            ));
        }
        Ok(())
    }
}

/// Process-wide service: per-tenant unix listeners + shared spool
/// writer + flush loop. `sock_root` is the 0711 socket dir (same
/// traverse-only contract as the cache root); `data_root` holds
/// `spool/` + `out/`, host-only 0700.
pub struct AeService {
    sock_root: Option<PathBuf>,
    inner: Arc<AeInner>,
}

struct AeInner {
    data_root: PathBuf,
    limits: AeLimits,
    /// Serializes appends, claim renames, tail restoration and per-tenant
    /// spool-byte accounting. One lock for all datasets: correctness of
    /// acknowledged lines matters more than the brief backpressure during
    /// a bounded tail copy, and AE is a lossy telemetry path, not a hot
    /// data plane.
    write: Mutex<BTreeMap<String /*seg(tenant)*/, u64>>,
}

/// Same degrade-observable contract as `cache::record_cache_init` —
/// AE init failure downgrades the feature rather than failing the
/// host, so it MUST be observable: warn log + error counter +
/// `of_host_ae_degraded{reason}` gauge (1 = degraded, 0 = serving).
pub fn record_ae_init<T>(result: &std::io::Result<T>) {
    let reg = crate::metrics::registry();
    match result {
        Ok(_) => reg.set("of_host_ae_degraded", &[("reason", "none")], 0.0),
        Err(e) => {
            tracing::warn!(
                event = "ae_degraded",
                error = %e,
                remediation = "workDir/ae must be a host-owned 0711 directory; check PV permissions",
                "ae service init failed - degraded to unconfigured (analyticsEngine bindings fail closed)"
            );
            reg.inc(
                "of_host_ae_listener_errors_total",
                &[("tenant", "*"), ("stage", "init")],
                1.0,
            );
            reg.set("of_host_ae_degraded", &[("reason", "init")], 1.0);
        }
    }
}

impl AeService {
    /// `limits.validate()` failing is a startup error — a zero-cap
    /// spool would fake the feature while dropping everything.
    pub fn new(
        sock_root: Option<PathBuf>,
        data_root: PathBuf,
        limits: AeLimits,
    ) -> std::io::Result<Self> {
        limits.validate()?;
        if let Some(r) = &sock_root {
            crate::cache::ensure_traverse_dir(r, "ae socket root")?;
        }
        // Tenant datapoints — 0700 like every other tenant-data dir in
        // the crate, set explicitly (never left to the process umask).
        // `ensure_private_dir` also narrows a 0755 dir left by an older
        // release instead of failing every append after an upgrade.
        of_securefs::ensure_private_dir(&data_root.join("spool"))?;
        of_securefs::ensure_private_dir(&data_root.join("out"))?;
        Ok(Self {
            sock_root,
            inner: Arc::new(AeInner {
                data_root,
                limits,
                write: Mutex::new(BTreeMap::new()),
            }),
        })
    }

    /// The ingest socket address this tenant's `external` services
    /// resolve to (`unix:` in production).
    pub fn tenant_addr(&self, tenant_id: &str) -> std::io::Result<String> {
        let root = self.sock_root.as_ref().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "ae sock root unset")
        })?;
        tenant_socket_addr(root, tenant_id)
    }

    /// Bind this tenant's production unix listener — SYNC variant for
    /// the supervisor actor loop (`start_pending_launch` is not
    /// async). `owner` = the tenant's process uid/gid: the socket is
    /// chowned so ONLY that tenant's workerd can connect (cross-tenant
    /// writes die on EACCES).
    pub fn serve_tenant(
        &self,
        tenant_id: &str,
        owner: Option<(u32, u32)>,
    ) -> std::io::Result<AeListener> {
        let root = self.sock_root.as_ref().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "ae sock root unset")
        })?;
        let path = tenant_socket_path(root, tenant_id);
        let listener = Self::bind_unix(&path)?;
        if let Some((uid, gid)) = owner {
            let cpath =
                std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "socket path nul")
                })?;
            // SAFETY: path is a valid NUL-terminated CString; uid/gid are plain integers and the result is checked.
            if unsafe { libc::chown(cpath.as_ptr(), uid, gid) } != 0 {
                let _ = std::fs::remove_file(&path);
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(self.spawn_serve(tenant_id, ListenerKind::Unix(listener), Some(path)))
    }

    /// Test-facing TCP bind (unix binds are sandbox-denied on some
    /// hosts — same escape hatch as the cache listener).
    pub async fn serve_tenant_tcp(
        &self,
        tenant_id: &str,
        addr: SocketAddr,
    ) -> std::io::Result<AeListener> {
        self.ensure_tenant_dir(tenant_id)?;
        let listener = TcpListener::bind(addr).await?;
        Ok(self.spawn_serve(tenant_id, ListenerKind::Tcp(listener), None))
    }

    /// Unix bind with stale-socket takeover; a non-socket file at the
    /// path fails closed (never unlink foreign files).
    fn bind_unix(path: &Path) -> std::io::Result<UnixListener> {
        match std::fs::metadata(path) {
            Ok(m) => {
                use std::os::unix::fs::FileTypeExt;
                if !m.file_type().is_socket() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AddrInUse,
                        "ae socket path holds a non-socket file",
                    ));
                }
                std::fs::remove_file(path)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        // 0600 from birth — the sock root is 0711, so a
        // bind-then-chmod window here would be real.
        let std_listener = of_securefs::bind_unix_private(path, 0o600)?;
        std_listener.set_nonblocking(true)?;
        UnixListener::from_std(std_listener)
    }

    /// `<data_root>/spool/<seg(tenant)>/` — created lazily on first
    /// write AND at listener bind (a tenant with a bound socket but
    /// zero writes still has a predictable dir). Must be 0700 from
    /// birth: the umask is not part of the contract, and a dir left
    /// 0755 by an older release is narrowed (the append path
    /// re-validates the same way).
    fn ensure_tenant_dir(&self, tenant_id: &str) -> std::io::Result<()> {
        of_securefs::ensure_private_dir(
            &self
                .inner
                .data_root
                .join("spool")
                .join(of_securefs::segment_encode(tenant_id)),
        )
    }

    /// Shared accept-loop spawn — tenant identity is pinned to THIS
    /// listener scope; request fields can never select one.
    fn spawn_serve(
        &self,
        tenant_id: &str,
        listener: ListenerKind,
        guard_path: Option<PathBuf>,
    ) -> AeListener {
        let scope = Arc::new(TenantScope {
            inner: self.inner.clone(),
            tenant: tenant_id.to_string(),
        });
        let router = Router::new().fallback(any(handle)).with_state(scope);
        let svc = router.into_make_service();
        let task = tokio::spawn(async move {
            match listener {
                ListenerKind::Unix(l) => {
                    let _ = axum::serve(l, svc).await;
                }
                ListenerKind::Tcp(l) => {
                    let _ = axum::serve(l, svc).await;
                }
            }
        });
        AeListener {
            task: Some(task),
            socket_path: guard_path,
        }
    }

    /// Spawn the periodic spool→Parquet flush — exits on the shutdown
    /// watch like the other host background tasks. One final flush runs before
    /// exit so a restart loses at most the last buffered writes, not
    /// the whole spool window.
    pub fn spawn_flush(
        self: &Arc<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let inner = self.inner.clone();
        let interval = self.inner.limits.flush_interval;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Claim-read + decode + 45-column Arrow/Parquet build run on
            // the blocking pool — on the async worker a 256 MiB spool
            // would stall ingress for every tenant on the runtime.
            let flush =
                |inner: Arc<AeInner>| tokio::task::spawn_blocking(move || flush_all(&inner));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let _ = flush(inner.clone()).await;
                    }
                    _ = shutdown.changed() => {
                        let _ = flush(inner.clone()).await;
                        return;
                    }
                }
            }
        })
    }
}

enum ListenerKind {
    Unix(UnixListener),
    Tcp(TcpListener),
}

/// RAII handle for one bound socket — aborts the accept task and
/// unlinks the socket file on drop (actor drop / undeploy).
pub struct AeListener {
    task: Option<tokio::task::JoinHandle<()>>,
    socket_path: Option<PathBuf>,
}

impl Drop for AeListener {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
        if let Some(p) = &self.socket_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

struct TenantScope {
    inner: Arc<AeInner>,
    tenant: String,
}

// ============================ event decode ============================

/// One parsed `AnalyticsEngineEvent` — the Cap'n Proto JSON body
/// workerd POSTs. `dataset`/`index1`/`blob*` are `Data` fields → JSON
/// byte arrays; doubles are optional (unpopulated slots stay null
/// in storage, matching CF's columnar null semantics).
#[derive(Debug, Default)]
pub struct AeEvent {
    /// Dataset name (required) — already charset-bound upstream; the
    /// endpoint re-validates before it ever reaches a path.
    pub dataset: Vec<u8>,
    /// ns since epoch (required, must be >0).
    pub timestamp_ns: i64,
    /// Sampling/index dimension, ≤64 bytes upstream.
    pub index1: Option<Vec<u8>>,
    /// double1..20 positional.
    pub doubles: [Option<f64>; 20],
    /// blob1..20 positional.
    pub blobs: [Option<Vec<u8>>; 20],
}

impl AeEvent {
    /// Strict decode of the workerd body. Unknown fields are ignored
    /// (capnp JSON may carry `accountId`/`schemaVersion`); field TYPE
    /// mismatches reject — never coerce a malformed event.
    pub fn from_json(body: &[u8]) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_slice(body).ok()?;
        let obj = v.as_object()?;
        let mut ev = AeEvent {
            dataset: bytes_field(obj, "dataset")?,
            timestamp_ns: int64_field(obj, "timestamp")?,
            index1: opt_bytes_field(obj, "index1")?,
            ..Default::default()
        };
        if ev.timestamp_ns <= 0 || ev.dataset.is_empty() || ev.dataset.len() > 256 {
            return None;
        }
        for i in 0..20 {
            let dk = format!("double{}", i + 1);
            ev.doubles[i] = match obj.get(&dk) {
                None | Some(serde_json::Value::Null) => None,
                Some(x) => Some(x.as_f64()?),
            };
            let bk = format!("blob{}", i + 1);
            ev.blobs[i] = opt_bytes_field(obj, &bk)?;
        }
        Some(ev)
    }

    /// Lossy UTF-8 view for Parquet `Utf8` columns — workerd only ever
    /// produces valid UTF-8 blobs (JS strings), the lossy path exists
    /// for a hand-crafted socket peer.
    fn lossy(b: &[u8]) -> String {
        String::from_utf8_lossy(b).into_owned()
    }
}

/// capnp JSON encodes Int64 (`timestamp`, `accountId`,
/// `schemaVersion`) as a decimal STRING — the wire carries
/// `"timestamp":"1795237029144"`. Accept the number form too for
/// forward tolerance, reject everything else.
fn int64_field(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<i64> {
    match obj.get(key)? {
        serde_json::Value::String(s) => s.parse().ok(),
        serde_json::Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

fn bytes_field(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<Vec<u8>> {
    opt_bytes_field(obj, key)?
}

/// `None` = malformed shape (reject the event); `Some(None)` = field
/// absent/null (column null); `Some(Some(v))` = decoded bytes.
fn opt_bytes_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<Option<Vec<u8>>> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Some(None),
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(u8::try_from(it.as_u64()?).ok()?);
            }
            Some(Some(out))
        }
        Some(_) => None,
    }
}

/// Dataset charset — identical to the desired validation
/// (`[A-Za-z0-9_]{1,256}`): the value lands in a filesystem path, so
/// the socket-side check is defense in depth for a peer that bypasses
/// workerd's compiled binding.
fn valid_dataset(ds: &[u8]) -> bool {
    !ds.is_empty() && ds.len() <= 256 && ds.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

// ============================ endpoint ============================

async fn handle(State(scope): State<Arc<TenantScope>>, req: Request<Body>) -> Response<Body> {
    if req.method() != Method::POST {
        return respond(StatusCode::METHOD_NOT_ALLOWED);
    }
    let limit = scope.inner.limits.max_body_bytes;
    let body = match http_body_util::BodyExt::collect(http_body_util::Limited::new(
        req.into_body(),
        limit,
    ))
    .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            metric_err(&scope.tenant, "body");
            return respond(StatusCode::PAYLOAD_TOO_LARGE);
        }
    };
    let ev = match AeEvent::from_json(&body) {
        Some(ev) if valid_dataset(&ev.dataset) => ev,
        _ => {
            metric_err(&scope.tenant, "parse");
            return respond(StatusCode::BAD_REQUEST);
        }
    };
    let dataset = match std::str::from_utf8(&ev.dataset) {
        Ok(d) => d.to_string(),
        // Charset proof above makes this unreachable in practice —
        // charset is ASCII so lossy never actually alters bytes.
        Err(_) => AeEvent::lossy(&ev.dataset),
    };
    match append(&scope.inner, &scope.tenant, &dataset, &body) {
        Ok(()) => {
            crate::metrics::registry().inc(
                "of_host_ae_events_total",
                &[("tenant", &*scope.tenant), ("dataset", &*dataset)],
                1.0,
            );
            respond(StatusCode::OK)
        }
        Err(AppendError::Overflow) => {
            metric_err(&scope.tenant, "overflow");
            respond(StatusCode::SERVICE_UNAVAILABLE)
        }
        Err(AppendError::Io(e)) => {
            metric_err(&scope.tenant, "write");
            tracing::warn!(tenant = %scope.tenant, %e, "ae spool append failed");
            respond(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

fn respond(code: StatusCode) -> Response<Body> {
    Response::builder()
        .status(code)
        .body(Body::empty())
        .unwrap()
}

fn metric_err(tenant: &str, stage: &'static str) {
    crate::metrics::registry().inc(
        "of_host_ae_errors_total",
        &[("tenant", tenant), ("stage", stage)],
        1.0,
    );
}

#[derive(Debug)]
enum AppendError {
    /// Per-file spool cap reached — 503 backpressure (explicit loss,
    /// observable; workerd keeps serving).
    Overflow,
    Io(std::io::Error),
}

/// Append the raw event line to `<spool>/<seg>/<dataset>.jsonl`.
/// The raw body is stored verbatim — the flush parser is the same
/// strict decoder, so a validated line always re-parses.
fn append(inner: &AeInner, tenant: &str, dataset: &str, body: &[u8]) -> Result<(), AppendError> {
    let seg = of_securefs::segment_encode(tenant);
    let dir = inner.data_root.join("spool").join(&seg);
    of_securefs::ensure_private_dir(&dir).map_err(AppendError::Io)?;
    let path = dir.join(format!("{dataset}.jsonl"));

    let mut guard = inner.write.lock().unwrap_or_else(|p| p.into_inner());
    let tracked = guard.entry(seg.clone()).or_insert_with(|| {
        // Restart seed: count existing bytes once so the cap survives
        // a process bounce (in-memory counters would silently reset).
        // Retained `.flushing` claims are still unflushed spool bytes.
        spool_dir_bytes(&dir)
    });
    if *tracked + body.len() as u64 > inner.limits.max_spool_bytes {
        return Err(AppendError::Overflow);
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(AppendError::Io)?;
    // One `write_all` under the shared lock — lines never interleave
    // AND a crash can never strand a body without its newline (two
    // separate writes concatenated the next event onto the partial
    // line, corrupting both).
    let mut line = Vec::with_capacity(body.len() + 1);
    line.extend_from_slice(body.as_ref());
    line.push(b'\n');
    f.write_all(&line).map_err(AppendError::Io)?;
    *tracked += body.len() as u64 + 1;
    crate::metrics::registry().set(
        "of_host_ae_spool_bytes",
        &[("tenant", tenant)],
        *tracked as f64,
    );
    Ok(())
}

fn scan_spool_dir_bytes(dir: &Path) -> std::io::Result<u64> {
    let mut total = 0u64;
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        if e.path()
            .extension()
            .is_some_and(|x| x == "jsonl" || x == "flushing")
        {
            let metadata = std::fs::metadata(e.path())?;
            if metadata.is_file() {
                total += metadata.len();
            }
        }
    }
    Ok(total)
}

fn spool_dir_bytes(dir: &Path) -> u64 {
    scan_spool_dir_bytes(dir).unwrap_or(0)
}

/// Re-seed one tenant's in-memory spool total from the directory while
/// the write lock is held. Flush error paths can leave both a retained
/// claim and a partially/fully restored tail on disk; arithmetic based
/// on the happy path cannot know how many bytes a failed copy wrote,
/// whereas this scan observes the actual bytes that still consume the
/// tenant's budget. A scan failure keeps the previous total — stale but
/// conservative — rather than opening the cap because accounting broke.
fn refresh_spool_accounting(
    inner: &AeInner,
    seg_name: &str,
    accounting: &mut BTreeMap<String, u64>,
) {
    let dir = inner.data_root.join("spool").join(seg_name);
    if let Ok(bytes) = scan_spool_dir_bytes(&dir) {
        accounting.insert(seg_name.to_string(), bytes);
    }
}

// ============================ flush ============================

/// One flush pass over every pending spool file. Claim via atomic
/// rename (`x.jsonl` → `x.flushing`), convert, delete the claim.
/// `.flushing` files left by a crash are re-processed — the part-file
/// name is content-derived so a rewrite is idempotent.
fn flush_all(inner: &AeInner) {
    let spool_root = inner.data_root.join("spool");
    let Ok(segs) = std::fs::read_dir(&spool_root) else {
        return;
    };
    for seg in segs.flatten() {
        let seg_name = seg.file_name();
        let Some(seg_name) = seg_name.to_str() else {
            continue;
        };
        let tenant = match of_securefs::segment_decode(seg_name) {
            Some(t) => t,
            None => continue,
        };
        let dir = seg.path();
        // Collect claims BEFORE converting any of them: a budget-capped
        // claim restores its unread tail as a fresh `<ds>.jsonl` in this
        // same directory, and that tail belongs to the NEXT pass, not
        // this one (the per-pass byte budget must actually bound one
        // pass).
        let claims = claim_spool_files(inner, &dir);
        for (dataset, claim_path) in claims {
            match flush_one(inner, &tenant, &dataset, &claim_path) {
                Ok((rows, tail)) => finish_flushed_claim(
                    inner,
                    seg_name,
                    &tenant,
                    &dataset,
                    &claim_path,
                    rows,
                    tail,
                ),
                Err(e) => {
                    crate::metrics::registry().inc(
                        "of_host_ae_flush_errors_total",
                        &[("tenant", &*tenant), ("dataset", &*dataset)],
                        1.0,
                    );
                    tracing::warn!(%tenant, %dataset, %e, "ae flush failed; claim retained for retry");
                }
            }
        }
    }
}

/// Settle a converted claim. A budget-capped claim hands its unread
/// tail back to the spool BEFORE the claim is deleted; either failure
/// keeps the claim for retry instead of losing the tail. Hold the write
/// lock across both steps so the tail copy cannot interleave with append
/// lines and the claim's final state is serialized with appends. The
/// tenant byte budget is then re-read from disk: a removal failure means
/// the claim still consumes budget, and a partial or completed tail copy
/// may consume additional live-spool bytes until the retry succeeds.
fn finish_flushed_claim(
    inner: &AeInner,
    seg_name: &str,
    tenant: &str,
    dataset: &str,
    claim_path: &Path,
    rows: usize,
    tail: Option<std::io::BufReader<std::fs::File>>,
) {
    let mut g = inner.write.lock().unwrap_or_else(|p| p.into_inner());
    let restored = match tail {
        None => Ok(0u64),
        Some(mut t) => restore_spool_tail(inner, tenant, dataset, &mut t),
    };
    if let Err(e) = restored {
        refresh_spool_accounting(inner, seg_name, &mut g);
        crate::metrics::registry().inc(
            "of_host_ae_flush_errors_total",
            &[("tenant", tenant), ("dataset", dataset)],
            1.0,
        );
        tracing::warn!(%tenant, %dataset, %e,
            "ae flush tail restore failed; claim retained for retry");
        return;
    }
    let removed = match std::fs::remove_file(claim_path) {
        Ok(()) => true,
        // The desired end state is already present: conversion finished
        // and no claim remains to retry. Anything else keeps the byte
        // budget charged because the claim is still pending.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            crate::metrics::registry().inc(
                "of_host_ae_flush_errors_total",
                &[("tenant", tenant), ("dataset", dataset)],
                1.0,
            );
            tracing::warn!(%tenant, %dataset, %e,
                "ae flush claim removal failed; claim retained for retry");
            false
        }
    };
    refresh_spool_accounting(inner, seg_name, &mut g);
    if !removed {
        return;
    }
    if rows > 0 {
        crate::metrics::registry().inc(
            "of_host_ae_flushed_events_total",
            &[("tenant", tenant), ("dataset", dataset)],
            rows as f64,
        );
    }
}

/// Claim one tenant directory's pending spool files. Existing
/// `.flushing` claims are older than any live `.jsonl` with the same
/// dataset and are processed first; such a live file is left untouched
/// for the next pass. Scanning and renaming run under the write lock:
/// `append` holds the same lock across open+write, so a live file cannot
/// be renamed out from under an acknowledged append, and the check for
/// an existing claim cannot race another claim scan or rename.
fn claim_spool_files(inner: &AeInner, dir: &Path) -> Vec<(String, PathBuf)> {
    let _guard = inner.write.lock().unwrap_or_else(|p| p.into_inner());
    let Ok(files) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut retained: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut live: BTreeMap<String, PathBuf> = BTreeMap::new();
    for f in files.flatten() {
        let path = f.path();
        let name = f.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(ds) = name.strip_suffix(".flushing") {
            retained.insert(ds.to_string(), path);
        } else if let Some(ds) = name.strip_suffix(".jsonl") {
            live.insert(ds.to_string(), path);
        }
    }

    let mut claims: Vec<(String, PathBuf)> = retained
        .iter()
        .map(|(ds, path)| (ds.clone(), path.clone()))
        .collect();
    for (ds, path) in live {
        if retained.contains_key(&ds) {
            continue;
        }
        let claim = dir.join(format!("{ds}.flushing"));
        // Never replace an existing claim. The scan above is serialized
        // with flush and append, but fail closed even if a foreign or
        // dangling entry appeared at the destination.
        let occupied = match std::fs::symlink_metadata(&claim) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        };
        if occupied {
            continue;
        }
        if std::fs::rename(&path, &claim).is_ok() {
            claims.push((ds, claim));
        }
    }
    claims
}

/// CF retention is ~3 months; the event timestamp is tenant-controlled
/// and only checked for `> 0` at ingest, so an unbounded `dt=` key would
/// let one 21 MiB spool mint ~100k dirs (inode DoS) and break the
/// `dt=*` glob contract. Events outside `now-MAX_AGE .. now+FUTURE_SKEW`
/// fold into a single `dt=_invalid` partition — partitions are bounded
/// and the data is preserved rather than dropped, up to the
/// per-(tenant,dataset) `_invalid` byte cap in `flush_one_with_budget`
/// (past the cap the lossy overflow contract applies) and the
/// mtime-based `_invalid` sweep in `ae_retention`.
const AE_MAX_AGE_DAYS: i64 = 92;
const AE_FUTURE_SKEW_DAYS: i64 = 2;
/// Defense-in-depth: even inside the window, distinct partitions per
/// claim stay bounded; overflow days merge into `dt=_invalid`.
const MAX_PARTITIONS_PER_CLAIM: usize = 128;
/// Bound on rows per part file — a multi-MB day writes several
/// bounded parts instead of one giant batch.
const MAX_ROWS_PER_PART: usize = 1_000_000;
/// Spool bytes decoded per claim per tick. The blocking pool already
/// keeps this off the async workers, but an unbounded pass over a full
/// 256 MiB tenant spool would still be a multi-second block and a
/// multi-hundred-MB decoded-event spike (the events, not the raw
/// bytes, are what the Arrow build holds). The unread tail is restored
/// to the spool instead of dropped, so the budget caps THROUGHPUT, not
/// data — the next tick continues where this one stopped.
const MAX_CLAIM_BYTES_PER_FLUSH: u64 = 32 * 1024 * 1024;

fn partition_day(now: chrono::DateTime<chrono::Utc>, ts_ns: i64) -> String {
    let ts = chrono::DateTime::from_timestamp_nanos(ts_ns);
    let min = now - chrono::Duration::days(AE_MAX_AGE_DAYS);
    let max = now + chrono::Duration::days(AE_FUTURE_SKEW_DAYS);
    if ts < min || ts > max {
        "_invalid".into()
    } else {
        ts.format("%Y-%m-%d").to_string()
    }
}

/// Total bytes currently held in one `dt=_invalid` partition dir.
/// Missing/unreadable dirs count as empty; individual unreadable
/// entries are skipped (the cap is a backstop, retention is the
/// primary bound).
fn invalid_part_bytes(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .fold(0u64, u64::saturating_add)
}

fn invalid_over_cap(existing_bytes: u64, cap_bytes: u64) -> bool {
    existing_bytes >= cap_bytes
}

/// Convert one claimed spool file into per-day Parquet part files.
/// Returns the number of converted events plus, when
/// [`MAX_CLAIM_BYTES_PER_FLUSH`] stopped the pass early, the reader
/// positioned at the unread tail (the caller restores it to the
/// spool). Runs on the blocking pool (`spawn_flush` wraps it) —
/// decoding + Arrow/Parquet must not stall the async worker that also
/// serves ingress.
fn flush_one(
    inner: &AeInner,
    tenant: &str,
    dataset: &str,
    claim: &Path,
) -> std::io::Result<(usize, Option<std::io::BufReader<std::fs::File>>)> {
    flush_one_with_budget(inner, tenant, dataset, claim, MAX_CLAIM_BYTES_PER_FLUSH)
}

/// [`flush_one`] with an explicit byte budget — the budget is a
/// constant in production and a test knob for the truncation path.
fn flush_one_with_budget(
    inner: &AeInner,
    tenant: &str,
    dataset: &str,
    claim: &Path,
    budget: u64,
) -> std::io::Result<(usize, Option<std::io::BufReader<std::fs::File>>)> {
    // Stream line-by-line: the processed prefix is hashed for
    // idempotent part names without holding the raw file plus the
    // decoded events in memory.
    let file = std::fs::File::open(claim)?;
    let mut reader = std::io::BufReader::new(file);
    let mut hasher = sha2::Sha256::new();
    let mut line = Vec::new();
    let now = chrono::Utc::now();
    let mut by_day: BTreeMap<String, Vec<AeEvent>> = BTreeMap::new();
    let mut bad = 0usize;
    let mut read_bytes = 0u64;
    let mut budget_hit = false;
    loop {
        line.clear();
        let n = std::io::BufRead::read_until(&mut reader, b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        read_bytes += n as u64;
        hasher.update(&line);
        let trimmed = if line.last() == Some(&b'\n') {
            &line[..line.len() - 1]
        } else {
            &line[..]
        };
        if !trimmed.is_empty() {
            match AeEvent::from_json(trimmed) {
                Some(ev) => {
                    let day = partition_day(now, ev.timestamp_ns);
                    by_day.entry(day).or_default().push(ev);
                }
                None => bad += 1,
            }
        }
        // Stop on a line boundary: the tail is restored verbatim, so
        // a partial line can never be produced.
        if read_bytes >= budget {
            budget_hit = true;
            break;
        }
    }
    if bad > 0 {
        metric_err(tenant, "spoolLine");
    }
    // Partition-count bound: an adversarial claim inside the window
    // still cannot exceed MAX partitions — overflow days fold into
    // `_invalid` (a deterministic merge: sorted days, keep first N-1).
    if by_day.len() > MAX_PARTITIONS_PER_CLAIM {
        let overflow: Vec<String> = by_day
            .keys()
            .filter(|d| d.as_str() != "_invalid")
            .skip(MAX_PARTITIONS_PER_CLAIM - 1)
            .cloned()
            .collect();
        for day in overflow {
            let mut ev = by_day.remove(&day).unwrap_or_default();
            by_day.entry("_invalid".into()).or_default().append(&mut ev);
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let mut written = 0usize;
    for (day, events) in by_day {
        let out_dir = inner
            .data_root
            .join("out")
            .join(of_securefs::segment_encode(tenant))
            .join(dataset)
            .join(format!("dt={day}"));
        of_securefs::ensure_private_dir(&out_dir)?;
        // `dt=_invalid` is retention-exempt by day name, so it needs
        // its own bound or out-of-window events accumulate forever:
        // cap the partition per (tenant,dataset) at the spool cap —
        // past it the lossy overflow contract applies (observable
        // metric, claim still settles). Retention additionally
        // sweeps aged `_invalid` parts by mtime (ae_retention).
        let mut invalid_bytes: Option<u64> =
            (day == "_invalid").then(|| invalid_part_bytes(&out_dir));
        let mut invalid_logged = false;
        // Content-derived name → a crashed/repeated flush of the SAME
        // bytes lands on the same part files (idempotent rewrite).
        for (i, chunk) in events.chunks(MAX_ROWS_PER_PART).enumerate() {
            let part = out_dir.join(format!("part-{}-{i}.parquet", hex::encode(&digest[..8])));
            // A retried flush rewrites this same content-derived
            // name; the seeded total already counts the old copy, so
            // the cap check compares against the total minus the
            // copy about to be replaced. The deduction is only
            // committed once the chunk is actually written — a
            // dropped chunk leaves the old file (and its bytes) in
            // place, so later chunks must still count it.
            let invalid_effective = invalid_bytes.map(|existing| {
                let replaced_len = match std::fs::symlink_metadata(&part) {
                    Ok(m) if m.is_file() => m.len(),
                    _ => 0,
                };
                existing.saturating_sub(replaced_len)
            });
            if let Some(effective) = invalid_effective {
                if invalid_over_cap(effective, inner.limits.max_spool_bytes) {
                    crate::metrics::registry().inc(
                        "of_host_ae_invalid_overflow_total",
                        &[("tenant", tenant), ("dataset", dataset)],
                        chunk.len() as f64,
                    );
                    metric_err(tenant, "overflow");
                    if !invalid_logged {
                        invalid_logged = true;
                        tracing::warn!(%tenant, %dataset,
                            existing_bytes = effective,
                            cap_bytes = inner.limits.max_spool_bytes,
                            "ae dt=_invalid partition at cap; dropping out-of-window events");
                    }
                    continue;
                }
            }
            write_parquet(&part, tenant, dataset, chunk)?;
            written += chunk.len();
            // Commit the replaced-copy deduction only now that the
            // rewrite landed (see above): the running total becomes
            // the effective total plus the new part's size. The
            // check precedes each part, so the partition can exceed
            // the cap by at most one part already in flight.
            if let Some(effective) = invalid_effective {
                let part_len = std::fs::symlink_metadata(&part)
                    .map(|m| m.len())
                    .unwrap_or(0);
                invalid_bytes = Some(effective.saturating_add(part_len));
            }
            crate::metrics::registry().inc(
                "of_host_ae_parquet_files_total",
                &[("tenant", tenant), ("dataset", dataset)],
                1.0,
            );
        }
    }
    Ok((written, budget_hit.then_some(reader)))
}

/// Hand the unprocessed tail of a budget-capped claim back to the
/// spool (`<spool>/<seg>/<dataset>.jsonl`, append-only) and return the
/// restored byte count. The caller must hold `inner.write` across this
/// copy and the following claim removal — the tail is data, never a
/// drop, and its bytes must not interleave with concurrent appends.
fn restore_spool_tail(
    inner: &AeInner,
    tenant: &str,
    dataset: &str,
    tail: &mut std::io::BufReader<std::fs::File>,
) -> std::io::Result<u64> {
    let dir = inner
        .data_root
        .join("spool")
        .join(of_securefs::segment_encode(tenant));
    of_securefs::ensure_private_dir(&dir)?;
    let path = dir.join(format!("{dataset}.jsonl"));
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    std::io::copy(tail, &mut out)
}

// ============================ parquet ============================

fn ae_schema() -> Arc<arrow::datatypes::Schema> {
    use arrow::datatypes::{DataType, Field, Schema, TimeUnit};
    let mut fields = Vec::with_capacity(23 + 20);
    fields.push(Field::new("tenant", DataType::Utf8, false));
    fields.push(Field::new("dataset", DataType::Utf8, false));
    fields.push(Field::new(
        "ts",
        DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
        false,
    ));
    fields.push(Field::new("index1", DataType::Utf8, true));
    // CF's query schema carries `_sample_interval` (rows-represented).
    // Storage is full-fidelity, so it is constant 1 — emitting it keeps
    // CF-shaped queries (`SELECT _sample_interval ...`) runnable verbatim.
    fields.push(Field::new("_sample_interval", DataType::Int64, false));
    for i in 1..=20 {
        fields.push(Field::new(format!("double{i}"), DataType::Float64, true));
    }
    for i in 1..=20 {
        fields.push(Field::new(format!("blob{i}"), DataType::Utf8, true));
    }
    Arc::new(Schema::new(fields))
}

/// Build the RecordBatch + write one part file via `.part` → rename —
/// a reader only ever sees complete Parquet files.
fn write_parquet(
    path: &Path,
    tenant: &str,
    dataset: &str,
    events: &[AeEvent],
) -> std::io::Result<()> {
    use arrow::array::{ArrayRef, Float64Builder, StringBuilder, TimestampNanosecondBuilder};
    let n = events.len();
    let mut tenant_b = StringBuilder::with_capacity(n, n * tenant.len());
    let mut ds_b = StringBuilder::with_capacity(n, n * dataset.len());
    let mut ts_b = TimestampNanosecondBuilder::with_capacity(n);
    let mut ix_b = StringBuilder::with_capacity(n, n * 16);
    for e in events {
        tenant_b.append_value(tenant);
        ds_b.append_value(dataset);
        ts_b.append_value(e.timestamp_ns);
        match &e.index1 {
            Some(b) => ix_b.append_value(AeEvent::lossy(b)),
            None => ix_b.append_null(),
        }
    }
    use arrow::array::Int64Builder;
    let mut si_b = Int64Builder::with_capacity(n);
    for _ in events {
        si_b.append_value(1);
    }
    let mut cols: Vec<ArrayRef> = vec![
        Arc::new(tenant_b.finish()),
        Arc::new(ds_b.finish()),
        Arc::new(ts_b.finish().with_timezone("UTC")),
        Arc::new(ix_b.finish()),
        Arc::new(si_b.finish()),
    ];
    for i in 0..20 {
        let mut b = Float64Builder::with_capacity(n);
        for e in events {
            match e.doubles[i] {
                Some(v) => b.append_value(v),
                None => b.append_null(),
            }
        }
        cols.push(Arc::new(b.finish()));
    }
    for i in 0..20 {
        let mut b = StringBuilder::with_capacity(n, n * 8);
        for e in events {
            match &e.blobs[i] {
                Some(v) => b.append_value(AeEvent::lossy(v)),
                None => b.append_null(),
            }
        }
        cols.push(Arc::new(b.finish()));
    }
    let schema = ae_schema();
    let batch = arrow::record_batch::RecordBatch::try_new(schema.clone(), cols)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    let tmp = path.with_extension("part");
    let write_result = (|| -> std::io::Result<()> {
        let file = std::fs::File::create(&tmp)?;
        let props = parquet::file::properties::WriterProperties::builder()
            .set_compression(parquet::basic::Compression::ZSTD(
                parquet::basic::ZstdLevel::default(),
            ))
            .build();
        let mut w = parquet::arrow::ArrowWriter::try_new(file, schema, Some(props))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        // `close` finishes (and drops) the underlying file, so fsync
        // through a fresh handle on the temp path BEFORE the rename:
        // a crash must never leave a torn part at the final name —
        // AE sync head-then-upload would trust it forever, and the
        // spool claim is already deleted by the time this runs.
        w.write(&batch)
            .and_then(|_| w.close())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&tmp)?
            .sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result?;
    // Sync the parent directory so the rename itself is durable.
    // (An empty parent means the current directory — nothing to sync.)
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::File::open(parent)?.sync_all()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event_json() -> serde_json::Value {
        // The real workerd wire shape: Int64 fields (`accountId`,
        // `schemaVersion`, `timestamp`) are decimal STRINGS in capnp
        // JSON; `Data` fields are byte arrays.
        serde_json::json!({
            "accountId": "1",
            "dataset": [119,101,97,116,104,101,114],
            "schemaVersion": "0",
            "index1": [97],
            "timestamp": "1700000000000000000",
            "double1": 25.5,
            "double3": -1,
            "blob1": [84,101,115,116],
            "blob20": [240,159,152,128],
        })
    }

    #[test]
    fn event_decode_wire_shape() {
        let body = serde_json::to_vec(&event_json()).unwrap();
        let ev = AeEvent::from_json(&body).unwrap();
        assert_eq!(ev.dataset, b"weather");
        assert_eq!(ev.timestamp_ns, 1_700_000_000_000_000_000);
        assert_eq!(ev.index1.as_deref(), Some(b"a".as_slice()));
        assert_eq!(ev.doubles[0], Some(25.5));
        assert_eq!(ev.doubles[2], Some(-1.0));
        assert_eq!(ev.doubles[1], None);
        assert_eq!(ev.blobs[0].as_deref(), Some(b"Test".as_slice()));
        assert_eq!(ev.blobs[19].as_deref(), Some("\u{1F600}".as_bytes()));
    }

    #[test]
    fn event_decode_rejects() {
        // Missing dataset / timestamp, wrong shapes.
        for v in [
            serde_json::json!({"timestamp": 1}),
            serde_json::json!({"dataset": [65], "timestamp": 0}),
            serde_json::json!({"dataset": [65], "timestamp": -5}),
            serde_json::json!({"dataset": "weather", "timestamp": 1}),
            serde_json::json!({"dataset": [65], "timestamp": "x"}),
            serde_json::json!({"dataset": [300], "timestamp": 1}),
        ] {
            assert!(
                AeEvent::from_json(&serde_json::to_vec(&v).unwrap()).is_none(),
                "{v}"
            );
        }
        // Unknown extra fields are fine.
        let mut v = event_json();
        v["futureField"] = serde_json::json!(true);
        assert!(AeEvent::from_json(&serde_json::to_vec(&v).unwrap()).is_some());
    }

    #[test]
    fn dataset_charset_bound() {
        assert!(valid_dataset(b"weather_2024"));
        assert!(!valid_dataset(b""));
        assert!(!valid_dataset(b"a/b"));
        assert!(!valid_dataset(b"a=b"));
        assert!(!valid_dataset(b"a.b"));
        assert!(!valid_dataset(&vec![b'x'; 257]));
    }

    #[test]
    fn parquet_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let events = vec![
            AeEvent {
                dataset: b"weather".to_vec(),
                timestamp_ns: 1_700_000_000_000_000_000,
                index1: Some(b"r1".to_vec()),
                doubles: {
                    let mut d = [None; 20];
                    d[0] = Some(1.5);
                    d
                },
                blobs: {
                    let mut b: [Option<Vec<u8>>; 20] = Default::default();
                    b[0] = Some(b"hello".to_vec());
                    b
                },
            },
            AeEvent {
                dataset: b"weather".to_vec(),
                timestamp_ns: 1_700_000_100_000_000_000,
                index1: None,
                doubles: [None; 20],
                blobs: Default::default(),
            },
        ];
        let part = dir.path().join("p.parquet");
        write_parquet(&part, "tenantA", "weather", &events).unwrap();
        let file = std::fs::File::open(&part).unwrap();
        let mut reader =
            parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(file)
                .unwrap()
                .build()
                .unwrap();
        let batch = reader.next().unwrap().unwrap();
        assert_eq!(batch.num_rows(), 2);
        assert_eq!(batch.num_columns(), 45);
        use arrow::array::Array;
        let ds = batch
            .column(1)
            .as_any()
            .downcast_ref::<arrow::array::StringArray>()
            .unwrap();
        assert_eq!(ds.value(0), "weather");
        let si = batch
            .column(4)
            .as_any()
            .downcast_ref::<arrow::array::Int64Array>()
            .unwrap();
        assert_eq!(si.value(0), 1);
        assert_eq!(si.value(1), 1);
        let d1 = batch
            .column(5)
            .as_any()
            .downcast_ref::<arrow::array::Float64Array>()
            .unwrap();
        assert_eq!(d1.value(0), 1.5);
        assert!(d1.is_null(1));
        let b1 = batch
            .column(25)
            .as_any()
            .downcast_ref::<arrow::array::StringArray>()
            .unwrap();
        assert_eq!(b1.value(0), "hello");
        assert!(b1.is_null(1));
    }

    #[test]
    fn append_and_flush_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let svc = AeService::new(
            None,
            dir.path().join("ae"),
            AeLimits {
                max_body_bytes: 1 << 20,
                max_spool_bytes: 1 << 20,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        let mut ev = event_json();
        ev["timestamp"] = serde_json::json!(1_700_000_000_000_000_000i64);
        let body = serde_json::to_vec(&ev).unwrap();
        append(&svc.inner, "t1", "weather", &body).unwrap();
        append(&svc.inner, "t1", "weather", &body).unwrap();
        let spool = dir
            .path()
            .join("ae/spool")
            .join(of_securefs::segment_encode("t1"))
            .join("weather.jsonl");
        assert!(spool.exists());
        flush_all(&svc.inner);
        assert!(!spool.exists());
        // Nov 2023 is outside the 92-day window — tenant-controlled
        // timestamps cannot mint unbounded partitions; it folds into
        // the single `dt=_invalid` overflow bucket (data preserved).
        let out_dir = dir
            .path()
            .join("ae/out")
            .join(of_securefs::segment_encode("t1"))
            .join("weather/dt=_invalid");
        let parts: Vec<_> = std::fs::read_dir(&out_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "parquet"))
            .collect();
        assert_eq!(parts.len(), 1);
        // Two events in the single part file.
        let file = std::fs::File::open(parts[0].path()).unwrap();
        let mut reader =
            parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(file)
                .unwrap()
                .build()
                .unwrap();
        let batch = reader.next().unwrap().unwrap();
        assert_eq!(batch.num_rows(), 2);
    }

    /// `dt=_invalid` output is byte-capped per (tenant,dataset) at
    /// the spool cap: with the partition already over cap, an
    /// out-of-window event is dropped (lossy overflow) instead of
    /// minting another part file.
    #[test]
    fn invalid_partition_cap_drops_overflow_events() {
        let dir = tempfile::tempdir().unwrap();
        let svc = AeService::new(
            None,
            dir.path().join("ae"),
            AeLimits {
                max_body_bytes: 1 << 20,
                max_spool_bytes: 1 << 20,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        // Pre-seed the _invalid partition past the 1 MiB cap.
        let seg = of_securefs::segment_encode("t1");
        let invalid_dir = dir
            .path()
            .join("ae/out")
            .join(&seg)
            .join("weather/dt=_invalid");
        of_securefs::ensure_private_dir(&invalid_dir).unwrap();
        let seed = invalid_dir.join("part-seed-0.parquet");
        std::fs::write(&seed, vec![b'x'; (1 << 20) + 1]).unwrap();

        let mut ev = event_json();
        ev["timestamp"] = serde_json::json!(1_700_000_000_000_000_000i64);
        let body = serde_json::to_vec(&ev).unwrap();
        append(&svc.inner, "t1", "weather", &body).unwrap();
        flush_all(&svc.inner);

        let parts: Vec<_> = std::fs::read_dir(&invalid_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(parts, vec!["part-seed-0.parquet".to_string()]);
        assert!(invalid_over_cap((1 << 20) + 1, 1 << 20));
        assert!(!invalid_over_cap(0, 1 << 20));
    }

    fn flushed_blob1_values(data_root: &Path, tenant: &str, dataset: &str) -> Vec<String> {
        use arrow::array::Array;
        let base = data_root
            .join("out")
            .join(of_securefs::segment_encode(tenant))
            .join(dataset);
        let mut values = Vec::new();
        let Ok(days) = std::fs::read_dir(base) else {
            return values;
        };
        for day in days.flatten() {
            let Ok(parts) = std::fs::read_dir(day.path()) else {
                continue;
            };
            for part in parts.flatten() {
                if !part.path().extension().is_some_and(|x| x == "parquet") {
                    continue;
                }
                let file = std::fs::File::open(part.path()).unwrap();
                let mut reader =
                    parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(file)
                        .unwrap()
                        .build()
                        .unwrap();
                for batch in &mut reader {
                    let batch = batch.unwrap();
                    let blob1 = batch
                        .column(25)
                        .as_any()
                        .downcast_ref::<arrow::array::StringArray>()
                        .unwrap();
                    for row in 0..batch.num_rows() {
                        if !blob1.is_null(row) {
                            values.push(blob1.value(row).to_string());
                        }
                    }
                }
            }
        }
        values.sort();
        values
    }

    fn pipe() -> std::io::Result<(std::fs::File, std::fs::File)> {
        use std::os::fd::FromRawFd;
        let mut fds = [0; 2];
        // SAFETY: `fds` is a valid two-element output buffer for `pipe`.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a successful `pipe` returned two fresh descriptors, and
        // each descriptor is moved into exactly one owning `File`.
        Ok(unsafe {
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        })
    }

    /// The write lock must cover the whole tail copy, not just be taken
    /// somewhere near it. A pipe whose writer stays open pauses `io::copy`
    /// after its first chunk without closing the reader; once the copied
    /// bytes are visible, the copy is definitely in progress. The lock
    /// must still be unavailable at that point, because `append` uses the
    /// same mutex to serialize lines.
    #[test]
    fn tail_restore_holds_write_lock_until_copy_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let svc = AeService::new(
            None,
            dir.path().join("ae"),
            AeLimits {
                max_body_bytes: 1 << 20,
                max_spool_bytes: 1 << 20,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        let body = serde_json::to_vec(&event_json()).unwrap();
        append(&svc.inner, "t1", "weather", &body).unwrap();
        let spool_dir = dir
            .path()
            .join("ae/spool")
            .join(of_securefs::segment_encode("t1"));
        let live = spool_dir.join("weather.jsonl");
        let claim = spool_dir.join("weather.flushing");
        std::fs::rename(&live, &claim).unwrap();

        let mut tail_bytes = body.clone();
        tail_bytes.push(b'\n');
        let tail_len = tail_bytes.len() as u64;
        let (tail_read, mut tail_write) = pipe().unwrap();
        tail_write.write_all(&tail_bytes).unwrap();

        let inner = svc.inner.clone();
        let finish_claim = claim.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            finish_flushed_claim(
                &inner,
                &of_securefs::segment_encode("t1"),
                "t1",
                "weather",
                &finish_claim,
                0,
                Some(std::io::BufReader::new(tail_read)),
            );
            done_tx.send(()).unwrap();
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let copied = std::fs::metadata(&live).map(|m| m.len()).unwrap_or(0);
            if copied == tail_len {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "tail copy did not reach the live spool"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        match svc.inner.write.try_lock() {
            Err(std::sync::TryLockError::WouldBlock) => {}
            Ok(_) => panic!("tail copy ran without the append/flush write lock"),
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("write lock poisoned"),
        }

        drop(tail_write);
        done_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tail copy must finish after the pipe writer closes");
        worker.join().unwrap();
        assert!(!claim.exists(), "claim removed after the tail copy");
        assert_eq!(std::fs::read(&live).unwrap(), tail_bytes);
    }

    /// A retained `.flushing` claim is older than the live `.jsonl` and
    /// must win: the live file is deferred to the next pass instead of
    /// replacing the claim (and destroying the retained events).
    #[test]
    fn retained_flushing_claim_is_not_overwritten_by_live_spool() {
        let dir = tempfile::tempdir().unwrap();
        let data_root = dir.path().join("ae");
        let svc = AeService::new(
            None,
            data_root.clone(),
            AeLimits {
                max_body_bytes: 1 << 20,
                max_spool_bytes: 1 << 20,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        let spool_dir = data_root
            .join("spool")
            .join(of_securefs::segment_encode("t1"));
        let live = spool_dir.join("weather.jsonl");
        let claim = spool_dir.join("weather.flushing");

        let old_body = serde_json::to_vec(&event_json()).unwrap();
        append(&svc.inner, "t1", "weather", &old_body).unwrap();
        std::fs::rename(&live, &claim).unwrap();

        let mut new_event = event_json();
        new_event["blob1"] = serde_json::json!(b"new".to_vec());
        let new_body = serde_json::to_vec(&new_event).unwrap();
        append(&svc.inner, "t1", "weather", &new_body).unwrap();

        flush_all(&svc.inner);

        assert!(!claim.exists(), "the retained claim should be processed");
        assert!(
            live.exists(),
            "the live spool must be deferred, not claimed over it"
        );
        let mut expected_live = new_body.clone();
        expected_live.push(b'\n');
        assert_eq!(std::fs::read(&live).unwrap(), expected_live);
        let first_pass = flushed_blob1_values(&data_root, "t1", "weather");
        assert!(
            first_pass.iter().any(|v| v == "Test"),
            "retained rows missing: {first_pass:?}"
        );
        assert!(
            !first_pass.iter().any(|v| v == "new"),
            "deferred rows flushed early: {first_pass:?}"
        );

        flush_all(&svc.inner);
        assert!(
            !live.exists(),
            "the deferred spool should flush on the next pass"
        );
        let second_pass = flushed_blob1_values(&data_root, "t1", "weather");
        assert!(
            second_pass.iter().any(|v| v == "Test"),
            "retained rows missing: {second_pass:?}"
        );
        assert!(
            second_pass.iter().any(|v| v == "new"),
            "deferred rows missing: {second_pass:?}"
        );
    }

    #[test]
    fn spool_cap_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let body = serde_json::to_vec(&event_json()).unwrap();
        let svc = AeService::new(
            None,
            dir.path().join("ae"),
            AeLimits {
                max_body_bytes: 1 << 20,
                // First line fits, second overflows the tenant cap.
                max_spool_bytes: body.len() as u64 + 8,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        assert!(append(&svc.inner, "t1", "weather", &body).is_ok());
        assert!(matches!(
            append(&svc.inner, "t1", "weather", &body),
            Err(AppendError::Overflow)
        ));
    }

    /// A retained claim is still unflushed spool data after a process
    /// restart: it must occupy the tenant's byte budget before any new
    /// live line is admitted, then release that budget when flushed.
    #[test]
    fn retained_claim_counts_toward_restart_spool_cap() {
        let dir = tempfile::tempdir().unwrap();
        let data_root = dir.path().join("ae");
        let body = serde_json::to_vec(&event_json()).unwrap();
        let line_bytes = body.len() as u64 + 1;
        let limits = AeLimits {
            max_body_bytes: 1 << 20,
            max_spool_bytes: line_bytes,
            flush_interval: std::time::Duration::from_secs(60),
        };
        let svc = AeService::new(None, data_root.clone(), limits).unwrap();
        append(&svc.inner, "t1", "weather", &body).unwrap();
        let spool_dir = data_root
            .join("spool")
            .join(of_securefs::segment_encode("t1"));
        std::fs::rename(
            spool_dir.join("weather.jsonl"),
            spool_dir.join("weather.flushing"),
        )
        .unwrap();

        // A new service over the same root simulates the process bounce:
        // its in-memory accounting starts empty and is seeded from disk.
        let restarted = AeService::new(None, data_root.clone(), limits).unwrap();
        assert!(matches!(
            append(&restarted.inner, "t1", "weather", &body),
            Err(AppendError::Overflow)
        ));
        flush_all(&restarted.inner);
        assert!(append(&restarted.inner, "t1", "weather", &body).is_ok());
    }

    /// If claim removal itself fails, the bytes are still sitting in a
    /// retryable `.flushing` file. They must stay charged to the tenant
    /// instead of being released as if the claim had drained.
    #[test]
    fn claim_removal_failure_keeps_spool_bytes_accounted() {
        let dir = tempfile::tempdir().unwrap();
        let svc = AeService::new(
            None,
            dir.path().join("ae"),
            AeLimits {
                max_body_bytes: 1 << 20,
                max_spool_bytes: 1 << 20,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        let body = serde_json::to_vec(&event_json()).unwrap();
        append(&svc.inner, "t1", "weather", &body).unwrap();
        let line_bytes = body.len() as u64 + 1;
        let spool_dir = dir
            .path()
            .join("ae/spool")
            .join(of_securefs::segment_encode("t1"));
        std::fs::rename(
            spool_dir.join("weather.jsonl"),
            spool_dir.join("weather.flushing"),
        )
        .unwrap();
        let unremovable_claim = dir.path().join("unremovable.flushing");
        std::fs::create_dir(&unremovable_claim).unwrap();
        finish_flushed_claim(
            &svc.inner,
            &of_securefs::segment_encode("t1"),
            "t1",
            "weather",
            &unremovable_claim,
            1,
            None,
        );
        let g = svc.inner.write.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(
            g.get(&of_securefs::segment_encode("t1")),
            Some(&line_bytes),
            "failed claim removal must not release the tenant byte budget"
        );
    }

    /// A tail copied back to the live spool is extra on-disk data while
    /// its source claim remains retryable. If deleting that claim then
    /// fails, both copies must be charged; otherwise repeated retries
    /// could grow the spool while the tenant cap stays artificially low.
    #[test]
    fn claim_removal_failure_charges_restored_tail_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let svc = AeService::new(
            None,
            dir.path().join("ae"),
            AeLimits {
                max_body_bytes: 1 << 20,
                max_spool_bytes: 1 << 20,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        let body = serde_json::to_vec(&event_json()).unwrap();
        append(&svc.inner, "t1", "weather", &body).unwrap();
        let line_bytes = body.len() as u64 + 1;
        let spool_dir = dir
            .path()
            .join("ae/spool")
            .join(of_securefs::segment_encode("t1"));
        std::fs::rename(
            spool_dir.join("weather.jsonl"),
            spool_dir.join("weather.flushing"),
        )
        .unwrap();

        let tail_path = dir.path().join("tail-source");
        let mut tail_bytes = body.clone();
        tail_bytes.push(b'\n');
        std::fs::write(&tail_path, tail_bytes).unwrap();
        let tail = std::io::BufReader::new(std::fs::File::open(&tail_path).unwrap());
        let unremovable_claim = dir.path().join("unremovable-with-tail.flushing");
        std::fs::create_dir(&unremovable_claim).unwrap();
        finish_flushed_claim(
            &svc.inner,
            &of_securefs::segment_encode("t1"),
            "t1",
            "weather",
            &unremovable_claim,
            1,
            Some(tail),
        );

        let g = svc.inner.write.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(
            g.get(&of_securefs::segment_encode("t1")),
            Some(&(line_bytes * 2)),
            "retained claim plus copied tail must both occupy the byte budget"
        );
    }

    #[test]
    fn partition_day_window_bounds() {
        let now = chrono::Utc::now();
        // Inside the window → the real day.
        let inside = now - chrono::Duration::days(10);
        assert_eq!(
            partition_day(now, inside.timestamp_nanos_opt().unwrap()),
            inside.format("%Y-%m-%d").to_string()
        );
        // Boundary: exactly MAX_AGE days old / FUTURE_SKEW ahead pass.
        for d in [-AE_MAX_AGE_DAYS, AE_FUTURE_SKEW_DAYS] {
            let t = now + chrono::Duration::days(d);
            assert_ne!(
                partition_day(now, t.timestamp_nanos_opt().unwrap()),
                "_invalid"
            );
        }
        // Outside → the single overflow bucket, never a new dir.
        for d in [-(AE_MAX_AGE_DAYS + 1), AE_FUTURE_SKEW_DAYS + 1, 80_000] {
            let t = now + chrono::Duration::days(d);
            assert_eq!(
                partition_day(now, t.timestamp_nanos_opt().unwrap()),
                "_invalid"
            );
        }
        // Garbage timestamps (0 / pre-epoch-negative) also fold — never
        // a panic or a dir like `dt=1969-12-31`.
        assert_eq!(partition_day(now, 0), "_invalid");
        assert_eq!(partition_day(now, -1), "_invalid");
    }

    /// The per-pass byte budget stops mid-file on a line boundary and
    /// hands the unread tail back to the spool: no partial line, no
    /// dropped event, and the next pass continues from there.
    #[test]
    fn flush_budget_caps_one_pass_and_restores_the_tail() {
        let dir = tempfile::tempdir().unwrap();
        let svc = AeService::new(
            None,
            dir.path().join("ae"),
            AeLimits {
                max_body_bytes: 1 << 20,
                max_spool_bytes: 1 << 20,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        let body = serde_json::to_vec(&event_json()).unwrap();
        for _ in 0..5 {
            append(&svc.inner, "t1", "weather", &body).unwrap();
        }
        let spool_dir = dir
            .path()
            .join("ae/spool")
            .join(of_securefs::segment_encode("t1"));
        let claim = spool_dir.join("weather.flushing");
        std::fs::rename(spool_dir.join("weather.jsonl"), &claim).unwrap();

        // budget = 1 byte ⇒ exactly one line per pass.
        let (rows, tail) = flush_one_with_budget(&svc.inner, "t1", "weather", &claim, 1).unwrap();
        assert_eq!(rows, 1);
        let mut tail = tail.expect("budget must stop the pass");
        let restored = {
            let _guard = svc.inner.write.lock().unwrap_or_else(|p| p.into_inner());
            let restored = restore_spool_tail(&svc.inner, "t1", "weather", &mut tail).unwrap();
            std::fs::remove_file(&claim).unwrap();
            restored
        };
        assert_eq!(restored, (body.len() as u64 + 1) * 4);
        let rest = std::fs::read_to_string(spool_dir.join("weather.jsonl")).unwrap();
        assert_eq!(rest.lines().count(), 4);
        assert!(rest.ends_with('\n'), "restored tail must stay line-framed");

        // Unbounded pass consumes the remainder and stops cleanly.
        let claim2 = spool_dir.join("weather2.flushing");
        std::fs::rename(spool_dir.join("weather.jsonl"), &claim2).unwrap();
        let (rows2, tail2) = flush_one(&svc.inner, "t1", "weather", &claim2).unwrap();
        assert_eq!(rows2, 4);
        assert!(tail2.is_none());
    }

    #[test]
    fn data_dirs_are_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let svc = AeService::new(
            None,
            dir.path().join("ae"),
            AeLimits {
                max_body_bytes: 1 << 20,
                max_spool_bytes: 1 << 20,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        let body = serde_json::to_vec(&event_json()).unwrap();
        append(&svc.inner, "t1", "weather", &body).unwrap();
        use std::os::unix::fs::PermissionsExt;
        for sub in ["spool", "out", "spool/t1"] {
            let mode = std::fs::metadata(dir.path().join("ae").join(sub))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "{sub} must be owner-only");
        }
    }

    /// Binding the listener pre-creates `spool/<seg>`; that dir must
    /// already be 0700 AND still accept appends. It used to be created
    /// with `create_dir_all` (0755 under the default umask), which made
    /// the fail-closed `ensure_secure_dir` in `append` reject every
    /// write with a 500 — the real-workerd smoke caught it.
    #[test]
    fn listener_bind_dir_accepts_appends() {
        let dir = tempfile::tempdir().unwrap();
        let svc = AeService::new(
            None,
            dir.path().join("ae"),
            AeLimits {
                max_body_bytes: 1 << 20,
                max_spool_bytes: 1 << 20,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let listener = rt
            .block_on(svc.serve_tenant_tcp("t1", "127.0.0.1:0".parse().unwrap()))
            .unwrap();
        let tenant_dir = dir
            .path()
            .join("ae/spool")
            .join(of_securefs::segment_encode("t1"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&tenant_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let body = serde_json::to_vec(&event_json()).unwrap();
        append(&svc.inner, "t1", "weather", &body).expect("append after bind");
        drop(listener);
    }

    /// Upgrade path: an older release created the spool/subdirs with
    /// `create_dir_all` (0755). The first append after the upgrade must
    /// narrow them (and keep working), not fail.
    #[test]
    fn legacy_wide_spool_dir_is_narrowed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let svc = AeService::new(
            None,
            dir.path().join("ae"),
            AeLimits {
                max_body_bytes: 1 << 20,
                max_spool_bytes: 1 << 20,
                flush_interval: std::time::Duration::from_secs(60),
            },
        )
        .unwrap();
        let tenant_dir = dir
            .path()
            .join("ae/spool")
            .join(of_securefs::segment_encode("t1"));
        std::fs::create_dir_all(&tenant_dir).unwrap();
        std::fs::set_permissions(&tenant_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A legacy 0755 out-day dir is healed by the flush too. The
        // snapshot event is from 2023 → outside the partition window,
        // so it lands in the single `dt=_invalid` bucket.
        let legacy_day = dir
            .path()
            .join("ae/out")
            .join(of_securefs::segment_encode("t1"))
            .join("weather/dt=_invalid");
        std::fs::create_dir_all(&legacy_day).unwrap();
        std::fs::set_permissions(&legacy_day, std::fs::Permissions::from_mode(0o755)).unwrap();

        let body = serde_json::to_vec(&event_json()).unwrap();
        append(&svc.inner, "t1", "weather", &body).expect("append into a legacy-wide dir");
        assert_eq!(
            std::fs::metadata(&tenant_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        flush_all(&svc.inner);
        assert_eq!(
            std::fs::metadata(&legacy_day).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
