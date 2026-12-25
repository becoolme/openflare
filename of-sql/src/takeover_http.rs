//! Authenticated online writer-takeover endpoint.
//!
//! `POST /internal/dbs/{id}/takeover` starts a bounded background rebuild from
//! the object-store chain and `GET .../takeover/{takeoverId}` polls it. The
//! endpoint is asynchronous for the same reason as time travel: downloading a
//! large snapshot/segment chain cannot fit inside the control-plane request
//! timeout. The local writer gate is held for the whole rebuild so a cold open
//! cannot race adoption.

use axum::extract::{DefaultBodyLimit, Path as AxumPath, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use crate::engine::EngineRegistry;
use crate::paths::ResourceKind;
use crate::service::ServiceAuth;
use crate::takeover::{preflight, takeover_from_store_with_before_cas, TakeoverOutcome};
use crate::wire::{read_body, AppState, BodyReadError};

pub const MAX_BODY: usize = 4 * 1024;
/// Pre-auth body-read concurrency. At most this many small bodies can be
/// buffered before the service HMAC is checked.
pub const MAX_CONCURRENT: usize = 4;
/// Concurrent rebuild jobs. Each one may download a full database image.
pub const MAX_RUNNING: usize = 4;
const STATUS_CAP: usize = 256;
const DRAIN: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct TakeoverState {
    app: AppState,
    auth: ServiceAuth,
    db_root: std::path::PathBuf,
    /// Opaque shared-store fingerprint reported to the cell controller.
    d1_store: Option<String>,
    jobs: Arc<Mutex<HashMap<(String, String), JobStatus>>>,
    preauth: Arc<Semaphore>,
    /// Dedicated rebuild concurrency. Takeover downloads can run for minutes,
    /// so they must not hold the general writer-request permits that foreground
    /// queries need.
    job_permits: Arc<Semaphore>,
}

#[derive(Clone)]
enum JobStatus {
    Running,
    Done {
        outcome: serde_json::Value,
        finished_at: Instant,
    },
    Failed {
        error: String,
        finished_at: Instant,
    },
}

impl JobStatus {
    fn finished_at(&self) -> Option<Instant> {
        match self {
            Self::Running => None,
            Self::Done { finished_at, .. } | Self::Failed { finished_at, .. } => Some(*finished_at),
        }
    }
}

/// Router merged into the writer service. The service auth secret is required:
/// this endpoint must never inherit the unit-test-only unauthenticated mode of
/// the public wire router.
pub fn router(
    app: AppState,
    auth: ServiceAuth,
    db_root: std::path::PathBuf,
    d1_store: Option<String>,
) -> axum::Router {
    router_with_state(TakeoverState {
        app,
        auth,
        db_root,
        d1_store,
        jobs: Arc::new(Mutex::new(HashMap::new())),
        preauth: Arc::new(Semaphore::new(MAX_CONCURRENT)),
        job_permits: Arc::new(Semaphore::new(MAX_RUNNING)),
    })
}

fn router_with_state(state: TakeoverState) -> axum::Router {
    axum::Router::new()
        .route("/internal/d1/capabilities", get(d1_capabilities))
        .route("/internal/dbs/{id}/takeover", post(start_takeover))
        .route(
            "/internal/dbs/{id}/takeover/{takeover_id}",
            get(takeover_status),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

fn err(status: StatusCode, code: &'static str, msg: &str) -> Response {
    (
        status,
        Json(json!({"success": false, "error": code, "message": msg})),
    )
        .into_response()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct D1CapabilitiesResponse {
    d1_takeover: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    d1_store: Option<String>,
}

/// Signed capability discovery for the cell controller. A pre-takeover of-sql
/// answers 404 because this route does not exist there; this generation reports
/// takeover support only when a D1 object-store persister is installed. The
/// store value is already an opaque hash, so the response never carries an
/// endpoint, bucket, prefix or credential material.
async fn d1_capabilities(State(state): State<TakeoverState>, request: Request) -> Response {
    const PATH: &str = "/internal/d1/capabilities";
    if !state
        .auth
        .verify(request.headers(), &Method::GET, PATH, b"")
    {
        return err(
            StatusCode::UNAUTHORIZED,
            "OF_TAKEOVER_UNAUTHORIZED",
            "invalid service auth",
        );
    }
    Json(D1CapabilitiesResponse {
        d1_takeover: state.app.registry.persister_for(ResourceKind::D1).is_some(),
        d1_store: state.d1_store.clone(),
    })
    .into_response()
}

fn valid_takeover_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Kernel-random job id. A timestamp plus process-local counter can repeat
/// after a restart; a stale poll must never be able to attach to a different
/// takeover that happens to reuse the same id.
fn new_takeover_id() -> std::io::Result<String> {
    use std::io::Read;
    let mut random = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    Ok(hex::encode(random))
}

/// Make room for one new job by evicting the oldest terminal outcomes first.
/// Running jobs are never dropped: their ids are the only way a client can
/// observe an operation that may already have committed writer-side.
fn evict_finished_for_insert(jobs: &mut HashMap<(String, String), JobStatus>) {
    while jobs.len() >= STATUS_CAP {
        let oldest = jobs
            .iter()
            .filter_map(|(key, status)| {
                status
                    .finished_at()
                    .map(|finished_at| (key.clone(), finished_at))
            })
            .min_by_key(|(_, finished_at)| *finished_at)
            .map(|(key, _)| key);
        let Some(oldest) = oldest else {
            break;
        };
        jobs.remove(&oldest);
    }
}

fn insert_job(jobs: &mut HashMap<(String, String), JobStatus>, key: (String, String)) -> bool {
    evict_finished_for_insert(jobs);
    if jobs.len() >= STATUS_CAP {
        return false;
    }
    jobs.insert(key, JobStatus::Running);
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TakeoverBody {
    expected_epoch: u64,
}

async fn start_takeover(
    State(state): State<TakeoverState>,
    AxumPath(id): AxumPath<String>,
    request: Request,
) -> Response {
    if let Some(cl) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > MAX_BODY {
            return err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "OF_TAKEOVER_OVERSIZED",
                "takeover body exceeds the bound",
            );
        }
    }
    if crate::paths::validate_database_id(&id).is_err() {
        return err(
            StatusCode::BAD_REQUEST,
            "OF_TAKEOVER_BAD_ID",
            "invalid database id",
        );
    }
    let permit = match state.preauth.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "OF_TAKEOVER_TOO_MANY_REQUESTS",
                "too many takeover requests in progress",
            )
        }
    };
    let headers = request.headers().clone();
    let body = match read_body(request.into_body(), MAX_BODY, state.app.body_read_timeout).await {
        Ok(body) => body,
        Err(BodyReadError::TooLarge) => {
            return err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "OF_TAKEOVER_OVERSIZED",
                "takeover body exceeds the bound",
            )
        }
        Err(BodyReadError::TimedOut) => {
            return err(
                StatusCode::REQUEST_TIMEOUT,
                "OF_TAKEOVER_TIMEOUT",
                "takeover body read timed out",
            )
        }
    };
    let path = format!("/internal/dbs/{id}/takeover");
    if !state.auth.verify(&headers, &Method::POST, &path, &body) {
        return err(
            StatusCode::UNAUTHORIZED,
            "OF_TAKEOVER_UNAUTHORIZED",
            "invalid service auth",
        );
    }
    drop(permit);
    let parsed: TakeoverBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return err(
                StatusCode::BAD_REQUEST,
                "OF_TAKEOVER_MALFORMED",
                "takeover body must be JSON with expectedEpoch",
            )
        }
    };
    let Some(persister) = state.app.registry.persister_for(ResourceKind::D1) else {
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            "OF_TAKEOVER_NO_PERSISTENCE",
            "takeover requires object-store persistence",
        );
    };
    let inflight = match state.app.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "OF_TAKEOVER_DRAINING",
                "of-sql is draining",
            )
        }
    };
    let job_permit = match state.job_permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "OF_TAKEOVER_TOO_MANY_JOBS",
                "too many takeover jobs",
            )
        }
    };

    let takeover_id = match new_takeover_id() {
        Ok(id) => id,
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "OF_TAKEOVER_NO_ID",
                &format!("takeover id randomness unavailable: {e}"),
            )
        }
    };
    {
        let mut jobs = state.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if !insert_job(&mut jobs, (id.clone(), takeover_id.clone())) {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "OF_TAKEOVER_TOO_MANY_JOBS",
                "too many takeover jobs",
            );
        }
    }

    let registry = state.app.registry.clone();
    let db_root = state.db_root.clone();
    let jobs = state.jobs.clone();
    let db = id.clone();
    let rid = takeover_id.clone();
    tokio::task::spawn_blocking(move || {
        let _inflight = inflight;
        let _job_permit = job_permit;
        let mut guard = JobGuard {
            registry: registry.clone(),
            db: db.clone(),
            jobs: jobs.clone(),
            rid: rid.clone(),
            gated: false,
            finished: false,
        };
        let result = run_job(
            &registry,
            &persister,
            &db_root,
            &db,
            parsed.expected_epoch,
            &mut guard,
        );
        let finished_at = Instant::now();
        let status = match result {
            Ok(outcome) => JobStatus::Done {
                outcome,
                finished_at,
            },
            Err(error) => JobStatus::Failed { error, finished_at },
        };
        jobs.lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((db, rid), status);
        guard.finish();
    });

    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "accepted",
            "takeoverId": takeover_id,
            "databaseId": id,
        })),
    )
        .into_response()
}

fn run_job(
    registry: &Arc<EngineRegistry>,
    persister: &Arc<crate::persist::Persister>,
    db_root: &std::path::Path,
    db: &str,
    expected_epoch: u64,
    guard: &mut JobGuard,
) -> Result<serde_json::Value, String> {
    // Fail stale/conflicting input before touching the serving engine. The
    // object-store head is checked again by the CAS; this preflight exists only
    // to keep a bad control-plane op from needlessly fencing a live writer.
    preflight(persister, db, expected_epoch).map_err(|e| e.to_string())?;
    let evicted = registry
        .begin_writer_takeover(ResourceKind::D1, db)
        .map_err(|e| format!("writer takeover gate: {e}"))?;
    guard.gated = true;
    run_gated_job(registry, persister, db_root, db, expected_epoch, evicted)
}

fn run_gated_job(
    registry: &Arc<EngineRegistry>,
    persister: &Arc<crate::persist::Persister>,
    db_root: &std::path::Path,
    db: &str,
    expected_epoch: u64,
    evicted: Option<Arc<crate::engine::RusqliteEngine>>,
) -> Result<serde_json::Value, String> {
    run_gated_job_with_drain(
        registry,
        persister,
        db_root,
        db,
        expected_epoch,
        evicted,
        DRAIN,
    )
}

fn run_gated_job_with_drain(
    registry: &Arc<EngineRegistry>,
    persister: &Arc<crate::persist::Persister>,
    db_root: &std::path::Path,
    db: &str,
    expected_epoch: u64,
    evicted: Option<Arc<crate::engine::RusqliteEngine>>,
    drain: Duration,
) -> Result<serde_json::Value, String> {
    let lease = if let Some(engine) = evicted {
        // Give in-flight Arcs a bounded chance to finish before the writer
        // flock is probed. Unlike a plain eviction, timing out here is not a
        // reason to continue: replacing the image under a still-open SQLite
        // file would fail with LockBusy after the lease had already been
        // released. No write is fenced before this drain succeeds.
        let deadline = Instant::now() + drain;
        while Arc::strong_count(&engine) > 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        if Arc::strong_count(&engine) > 1 {
            registry.restore_writer_takeover_engine(ResourceKind::D1, db, engine);
            return Err("live writer did not drain; takeover aborted before lease release".into());
        }
        let lease = match engine.prepare_takeover_lease() {
            Ok(lease) => lease,
            Err(e) => {
                registry.restore_writer_takeover_engine(ResourceKind::D1, db, engine);
                return Err(format!("live writer shutdown preparation failed; takeover aborted before lease release: {e}"));
            }
        };
        // The last Arc close releases the writer flock. The registry gate is
        // still held, so no in-process cold open can race the rebuild lock.
        drop(engine);
        lease
    } else {
        None
    };
    let work_parent = crate::takeover::default_work_parent(db_root);
    let release_db = db.to_string();
    let outcome = takeover_from_store_with_before_cas(
        persister,
        db,
        expected_epoch,
        &work_parent,
        move || {
            if let Some((lease_persister, mut handle)) = lease {
                let now = lease_persister.clock().now_ms();
                if let Err(e) = lease_persister.release(&release_db, &mut handle, now) {
                    tracing::warn!(db = %release_db, error = %e,
                        "takeover old lease release failed; promotion CAS remains the fence");
                }
            }
        },
    )
    .map_err(|e| e.to_string())?;
    // Unlike the offline CLI, this endpoint is already inside the serving
    // writer process. Keep the lease held: a later cold open uses the same
    // persister holder, while a restarted old writer remains fenced for the
    // whole lease instead of getting a release window before the new writer
    // has opened.
    Ok(outcome_json(db, &outcome))
}

fn outcome_json(db: &str, outcome: &TakeoverOutcome) -> serde_json::Value {
    let writer = &outcome.writer;
    json!({
        "success": true,
        "databaseId": db,
        "previousEpoch": writer.previous_epoch,
        "previousLsn": writer.previous_lsn,
        "epoch": writer.epoch,
        "lsn": writer.lsn,
        "resumed": writer.resumed,
        "segmentsReplayed": outcome.segments_replayed,
        "bootstrapped": outcome.bootstrapped,
    })
}

/// Panic guard for the detached job: record a terminal failure if the closure
/// panics and always release the database gate once it was acquired. A panic
/// after the manifest CAS is still safe: a rerun performs the promotion resume.
struct JobGuard {
    registry: Arc<EngineRegistry>,
    db: String,
    jobs: Arc<Mutex<HashMap<(String, String), JobStatus>>>,
    rid: String,
    gated: bool,
    finished: bool,
}

impl JobGuard {
    fn finish(&mut self) {
        self.finished = true;
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        if !self.finished {
            let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            let entry = jobs
                .entry((self.db.clone(), self.rid.clone()))
                .or_insert_with(|| JobStatus::Failed {
                    error: "takeover task panicked".into(),
                    finished_at: Instant::now(),
                });
            if matches!(entry, JobStatus::Running) {
                *entry = JobStatus::Failed {
                    error: "takeover task panicked".into(),
                    finished_at: Instant::now(),
                };
            }
        }
        if self.gated {
            self.registry
                .end_writer_takeover(ResourceKind::D1, &self.db);
        }
    }
}

async fn takeover_status(
    State(state): State<TakeoverState>,
    AxumPath((id, takeover_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    if crate::paths::validate_database_id(&id).is_err() || !valid_takeover_id(&takeover_id) {
        return err(
            StatusCode::BAD_REQUEST,
            "OF_TAKEOVER_BAD_ID",
            "invalid database or takeover id",
        );
    }
    let path = format!("/internal/dbs/{id}/takeover/{takeover_id}");
    if !state
        .auth
        .verify(request.headers(), &Method::GET, &path, b"")
    {
        return err(
            StatusCode::UNAUTHORIZED,
            "OF_TAKEOVER_UNAUTHORIZED",
            "invalid service auth",
        );
    }
    let jobs = state.jobs.lock().unwrap_or_else(|e| e.into_inner());
    match jobs.get(&(id, takeover_id)) {
        Some(JobStatus::Running) => Json(json!({"status": "running"})).into_response(),
        Some(JobStatus::Done { outcome, .. }) => {
            Json(json!({"status": "done", "outcome": outcome})).into_response()
        }
        Some(JobStatus::Failed { error, .. }) => {
            Json(json!({"status": "failed", "error": error})).into_response()
        }
        None => err(
            StatusCode::NOT_FOUND,
            "OF_TAKEOVER_UNKNOWN_JOB",
            "unknown takeoverId",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{Clock, TestClock};
    use crate::engine::{PersisterPair, ResultsFormat, SqlStmt, TxnCtx};
    use crate::paths::{k2_root_for, queue_root_for};
    use crate::persist::{PersistConfig, Persister};
    use of_objstore::{MemoryStore, ObjectStore, StoreError};
    use std::path::PathBuf;
    use tower::ServiceExt;

    const DB: &str = "abcdefghijklmnopqrstuvwxyz";

    fn bare_state() -> TakeoverState {
        let root = PathBuf::from("takeover-http-test");
        TakeoverState {
            app: AppState::new(root.clone(), [9u8; 32]),
            auth: ServiceAuth::new(b"takeover-test-secret".to_vec()),
            db_root: root,
            d1_store: None,
            jobs: Arc::new(Mutex::new(HashMap::new())),
            preauth: Arc::new(Semaphore::new(MAX_CONCURRENT)),
            job_permits: Arc::new(Semaphore::new(MAX_RUNNING)),
        }
    }

    fn signed_request(
        auth: &ServiceAuth,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> axum::http::Request<axum::body::Body> {
        let sig = auth.sign(method, path, &body, Some(0), Some(0));
        axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header(crate::service::AUTH_HEADER, sig)
            .header(crate::wire::EPOCH_HEADER, "0")
            .header(crate::wire::SEQ_HEADER, "0")
            .body(axum::body::Body::from(body))
            .unwrap()
    }

    async fn response_json(res: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn stmt(sql: &str) -> SqlStmt {
        SqlStmt {
            sql: sql.into(),
            params: None,
        }
    }

    fn ctx() -> TxnCtx {
        TxnCtx {
            epoch: 1,
            deadline: Instant::now() + Duration::from_secs(30),
            dedup: None,
            query_source: crate::qstats::QuerySource::Worker,
        }
    }

    fn write(e: &crate::engine::RusqliteEngine, sql: &str) {
        e.query_batch_sync(&[stmt(sql)], &ctx(), ResultsFormat::ArrayOfObjects)
            .unwrap();
    }

    fn read_count(e: &crate::engine::RusqliteEngine) -> i64 {
        let out = e
            .query_batch_sync(
                &[stmt("SELECT count(*) AS count FROM t")],
                &ctx(),
                ResultsFormat::ArrayOfObjects,
            )
            .unwrap();
        out[0].results[0]["count"].as_i64().unwrap()
    }

    fn persister(
        store: Arc<dyn ObjectStore>,
        clock: Arc<TestClock>,
        root: PathBuf,
        holder: &str,
    ) -> Arc<Persister> {
        Arc::new(Persister::new(
            store,
            PersistConfig {
                lease_ms: 10_000,
                clock_skew_margin_ms: 500,
                holder: holder.into(),
                checkpoint_every_commits: 0,
                retention_ms: 60_000,
                snapshot_max_bytes: 1 << 30,
            },
            clock as Arc<dyn Clock>,
            root,
            ResourceKind::D1,
        ))
    }

    fn persister_pair(
        store: Arc<dyn ObjectStore>,
        clock: Arc<TestClock>,
        root: PathBuf,
        holder: &str,
    ) -> PersisterPair {
        let d1 = persister(store, clock, root.clone(), holder);
        let queue = Arc::new(Persister::new(
            d1.store().clone(),
            d1.config().clone(),
            d1.clock().clone(),
            queue_root_for(&root),
            ResourceKind::Queue,
        ));
        let k2 = Arc::new(Persister::new(
            d1.store().clone(),
            d1.config().clone(),
            d1.clock().clone(),
            k2_root_for(&root),
            ResourceKind::K2,
        ));
        PersisterPair { d1, queue, k2 }
    }

    #[tokio::test]
    async fn capability_route_is_signed_and_reports_the_opaque_store_fingerprint() {
        let state = bare_state();
        let auth = state.auth.clone();
        let app = router_with_state(state);
        let path = "/internal/d1/capabilities";

        let unsigned = axum::http::Request::builder()
            .method("GET")
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.clone().oneshot(unsigned).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let req = signed_request(&auth, "GET", path, Vec::new());
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = response_json(res).await;
        assert_eq!(body["d1Takeover"], false);
        assert!(body.get("d1Store").is_none());
    }

    #[tokio::test]
    async fn capability_route_reports_takeover_only_with_a_d1_persister() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("writer");
        let object_store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
        let clock = Arc::new(TestClock::new(1_000_000));
        let pair = persister_pair(object_store, clock, root.clone(), "writer-a");
        let mut state = bare_state();
        state.app.registry = Arc::new(EngineRegistry::new(root).with_persisters(pair));
        state.d1_store = Some("ab".repeat(32));
        let auth = state.auth.clone();
        let app = router_with_state(state);

        let path = "/internal/d1/capabilities";
        let req = signed_request(&auth, "GET", path, Vec::new());
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = response_json(res).await;
        assert_eq!(body["d1Takeover"], true);
        assert_eq!(body["d1Store"], serde_json::json!("ab".repeat(32)));
    }

    #[tokio::test]
    async fn finished_jobs_evict_oldest_first_and_late_poll_still_returns_outcome() {
        let state = bare_state();
        let jobs = state.jobs.clone();
        let auth = state.auth.clone();
        let app = router_with_state(state);
        let base = Instant::now();
        let newest_id = format!("{:064x}", STATUS_CAP - 1);
        {
            let mut guard = jobs.lock().unwrap();
            for i in 0..STATUS_CAP {
                guard.insert(
                    (DB.into(), format!("{i:064x}")),
                    JobStatus::Done {
                        outcome: json!({"epoch": 8, "lsn": 42, "slot": i}),
                        finished_at: base + Duration::from_millis(i as u64),
                    },
                );
            }
            assert!(insert_job(&mut guard, (DB.into(), "e".repeat(64))));
            assert_eq!(guard.len(), STATUS_CAP);
            assert!(!guard.contains_key(&(DB.into(), format!("{:064x}", 0))));
            assert!(guard.contains_key(&(DB.into(), format!("{:064x}", 1))));
            assert!(guard.contains_key(&(DB.into(), newest_id.clone())));
        }

        let path = format!("/internal/dbs/{DB}/takeover/{newest_id}");
        let req = signed_request(&auth, "GET", &path, Vec::new());
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = response_json(res).await;
        assert_eq!(body["status"], "done");
        assert_eq!(body["outcome"]["slot"], STATUS_CAP - 1);
    }

    #[test]
    fn drain_failure_aborts_before_fencing_or_releasing_the_live_writer() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
        let clock = Arc::new(TestClock::new(1_000_000));
        let root = tmp.path().join("writer");
        let pair = persister_pair(store, clock, root.clone(), "writer-a");
        let registry = Arc::new(EngineRegistry::new(root.clone()).with_persisters(pair));
        let engine = registry.get(ResourceKind::D1, DB).unwrap();
        write(&engine, "CREATE TABLE t(v INTEGER)");

        let evicted = registry
            .begin_writer_takeover(ResourceKind::D1, DB)
            .unwrap()
            .expect("serving writer");
        let persister = registry.persister_for(ResourceKind::D1).unwrap();
        let err = run_gated_job_with_drain(
            &registry,
            &persister,
            &root,
            DB,
            1,
            Some(evicted),
            Duration::from_millis(30),
        )
        .expect_err("a still-referenced writer must stop the takeover before destructive steps");
        assert!(err.contains("did not drain"), "{err}");

        // The failed job did not release or fence the live writer. Because no
        // destructive step ran, the evicted engine is put back into the
        // registry and new requests keep using it instead of hitting a flock
        // conflict with the in-flight Arc.
        assert!(!engine.is_fenced());
        write(&engine, "INSERT INTO t VALUES (1)");
        assert_eq!(read_count(&engine), 1);
        registry.end_writer_takeover(ResourceKind::D1, DB);
        let reopened = registry.get(ResourceKind::D1, DB).unwrap();
        assert!(Arc::ptr_eq(&reopened, &engine));
        assert_eq!(read_count(&reopened), 1);
    }

    #[test]
    fn shutdown_preparation_does_not_certify_an_intent_only_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
        let clock = Arc::new(TestClock::new(1_000_000));
        let root = tmp.path().join("writer");
        let pair = persister_pair(store, clock, root.clone(), "writer-a");
        let persister = pair.d1.clone();
        let registry = Arc::new(EngineRegistry::new(root.clone()).with_persisters(pair));
        let engine = registry.get(ResourceKind::D1, DB).unwrap();
        write(&engine, "CREATE TABLE t(v INTEGER)");
        write(&engine, "INSERT INTO t VALUES (1)");
        drop(engine);

        // Simulate the crash/unknown-outcome window after the intent marker for
        // lsn 3 was written but before its segment publish completed. Shutdown
        // must preserve that evidence rather than folding the WAL and marking
        // the file as clean at lsn 2.
        persister.mark_intent(DB, 3).unwrap();
        let evicted = registry
            .begin_writer_takeover(ResourceKind::D1, DB)
            .unwrap()
            .expect("serving writer");
        let err = run_gated_job_with_drain(
            &registry,
            &persister,
            &root,
            DB,
            1,
            Some(evicted),
            Duration::from_millis(30),
        )
        .expect_err("an intent-only commit must not be certified as clean local state");
        assert!(err.contains("not trusted"), "{err}");
        registry.end_writer_takeover(ResourceKind::D1, DB);

        let db_file = crate::paths::derive_db_file(&root, DB).unwrap();
        let sidecar: serde_json::Value = serde_json::from_slice(
            &std::fs::read(db_file.parent().unwrap().join(".of-lsn")).unwrap(),
        )
        .unwrap();
        assert_eq!(sidecar["lsn"], 3);
        assert_eq!(sidecar["intent"], true);
    }

    #[test]
    fn promotion_upload_failure_leaves_the_old_lease_unreleased() {
        let tmp = tempfile::tempdir().unwrap();
        let mem = Arc::new(MemoryStore::new());
        let store: Arc<dyn ObjectStore> = mem.clone();
        let clock = Arc::new(TestClock::new(1_000_000));
        let root = tmp.path().join("writer");
        let pair = persister_pair(store, clock.clone(), root.clone(), "writer-a");
        let persister = pair.d1.clone();
        let registry = Arc::new(EngineRegistry::new(root.clone()).with_persisters(pair));
        let engine = registry.get(ResourceKind::D1, DB).unwrap();
        write(&engine, "CREATE TABLE t(v INTEGER)");
        // Fill and flush the bounded in-memory timeline tail before fault
        // injection. Materialization only reads objects after that, so the
        // single injected write failure lands exactly on the promotion
        // baseline snapshot upload rather than on best-effort history.
        for v in 0..crate::timeline::FLUSH_COMMITS - 1 {
            write(&engine, &format!("INSERT INTO t VALUES ({v})"));
        }
        drop(engine);
        mem.inject_put_failures(vec![StoreError::unavailable(
            true,
            "injected snapshot upload failure",
        )]);
        let evicted = registry
            .begin_writer_takeover(ResourceKind::D1, DB)
            .unwrap()
            .expect("serving writer");
        let err = run_gated_job_with_drain(
            &registry,
            &persister,
            &root,
            DB,
            1,
            Some(evicted),
            Duration::from_millis(30),
        )
        .expect_err("the injected promotion upload failure must stop the takeover");
        assert!(err.contains("injected snapshot upload failure"), "{err}");
        registry.end_writer_takeover(ResourceKind::D1, DB);

        let manifest = persister.read_manifest_doc(DB).unwrap().unwrap();
        assert_eq!(
            (manifest.epoch, manifest.lsn),
            (1, crate::timeline::FLUSH_COMMITS as u64)
        );
        assert!(manifest.expires_at_ms > clock.now_ms());
        let reopened = registry.get(ResourceKind::D1, DB).unwrap();
        assert_eq!(
            read_count(&reopened),
            crate::timeline::FLUSH_COMMITS as i64 - 1
        );
        write(&reopened, "INSERT INTO t VALUES (100)");
        assert_eq!(read_count(&reopened), crate::timeline::FLUSH_COMMITS as i64);
    }

    #[test]
    fn online_takeover_of_an_empty_live_writer_still_promotes() {
        let tmp = tempfile::tempdir().unwrap();
        let mem = Arc::new(MemoryStore::new());
        let store: Arc<dyn ObjectStore> = mem.clone();
        let clock = Arc::new(TestClock::new(1_000_000));
        let root = tmp.path().join("writer");
        let pair = persister_pair(store, clock, root.clone(), "writer-a");
        let persister = pair.d1.clone();
        let registry = Arc::new(EngineRegistry::new(root.clone()).with_persisters(pair));
        let engine = registry.get(ResourceKind::D1, DB).unwrap();
        drop(engine);

        let evicted = registry
            .begin_writer_takeover(ResourceKind::D1, DB)
            .unwrap()
            .expect("serving writer");
        let puts_before = mem.put_calls();
        let outcome = run_gated_job_with_drain(
            &registry,
            &persister,
            &root,
            DB,
            1,
            Some(evicted),
            Duration::from_millis(30),
        )
        .expect("an empty live writer has no local bytes that must be trusted");
        registry.end_writer_takeover(ResourceKind::D1, DB);
        assert_eq!(outcome["epoch"], 2);
        assert_eq!(outcome["lsn"], 0);
        // Exactly four object writes: the baseline snapshot, its metadata
        // sidecar, the old-lease release and the promotion CAS. Releasing the
        // lease invalidates the manifest etag that was read before it; if the
        // promotion loop spent a CAS attempt on that stale precondition it
        // would retry the whole upload (a precondition-failed snapshot put plus
        // a re-download verification of the full image) and this count would
        // grow to seven.
        assert_eq!(mem.put_calls() - puts_before, 4);
    }

    #[tokio::test]
    async fn takeover_jobs_do_not_consume_general_writer_permits() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
        let clock = Arc::new(TestClock::new(1_000_000));
        let root = tmp.path().join("writer");
        let pair = persister_pair(store, clock, root.clone(), "writer-a");
        let registry = Arc::new(EngineRegistry::new(root.clone()).with_persisters(pair));
        let engine = registry.get(ResourceKind::D1, DB).unwrap();
        write(&engine, "CREATE TABLE t(v INTEGER)");
        drop(engine);

        let mut app_state = AppState::new(root.clone(), [4u8; 32]).with_permits(1);
        app_state.registry = registry;
        let general_permit = app_state
            .permits
            .clone()
            .try_acquire_owned()
            .expect("single general writer permit");
        let auth = ServiceAuth::new(b"takeover-test-secret".to_vec());
        let app = router(app_state, auth.clone(), root, None);

        let path = format!("/internal/dbs/{DB}/takeover");
        let body = br#"{"expectedEpoch":1}"#.to_vec();
        let req = signed_request(&auth, "POST", &path, body);
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let accepted = response_json(res).await;
        let takeover_id = accepted["takeoverId"].as_str().unwrap().to_string();
        let poll_path = format!("{path}/{takeover_id}");

        let mut terminal = serde_json::Value::Null;
        for _ in 0..100 {
            let req = signed_request(&auth, "GET", &poll_path, Vec::new());
            let res = app.clone().oneshot(req).await.unwrap();
            let status = response_json(res).await;
            if status["status"] == "done" || status["status"] == "failed" {
                terminal = status;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(terminal["status"], "done", "{terminal}");
        drop(general_permit);
    }
}
