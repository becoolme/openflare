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
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use crate::engine::EngineRegistry;
use crate::paths::ResourceKind;
use crate::service::ServiceAuth;
use crate::takeover::{preflight, takeover_from_store, TakeoverOutcome};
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
    jobs: Arc<Mutex<HashMap<(String, String), JobStatus>>>,
    preauth: Arc<Semaphore>,
}

#[derive(Clone)]
enum JobStatus {
    Running,
    Done(serde_json::Value),
    Failed(String),
}

/// Router merged into the writer service. The service auth secret is required:
/// this endpoint must never inherit the unit-test-only unauthenticated mode of
/// the public wire router.
pub fn router(app: AppState, auth: ServiceAuth, db_root: std::path::PathBuf) -> axum::Router {
    axum::Router::new()
        .route("/internal/dbs/{id}/takeover", post(start_takeover))
        .route(
            "/internal/dbs/{id}/takeover/{takeover_id}",
            get(takeover_status),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(TakeoverState {
            app,
            auth,
            db_root,
            jobs: Arc::new(Mutex::new(HashMap::new())),
            preauth: Arc::new(Semaphore::new(MAX_CONCURRENT)),
        })
}

fn err(status: StatusCode, code: &'static str, msg: &str) -> Response {
    (
        status,
        Json(json!({"success": false, "error": code, "message": msg})),
    )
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
    let writer_permit = match state.app.permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "OF_TAKEOVER_OVERLOADED",
                "of-sql is overloaded",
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
        if jobs.len() >= STATUS_CAP {
            jobs.retain(|_, status| matches!(status, JobStatus::Running));
        }
        let running = jobs
            .values()
            .filter(|status| matches!(status, JobStatus::Running))
            .count();
        if jobs.len() >= STATUS_CAP || running >= MAX_RUNNING {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "OF_TAKEOVER_TOO_MANY_JOBS",
                "too many takeover jobs",
            );
        }
        jobs.insert((id.clone(), takeover_id.clone()), JobStatus::Running);
    }

    let registry = state.app.registry.clone();
    let db_root = state.db_root.clone();
    let jobs = state.jobs.clone();
    let db = id.clone();
    let rid = takeover_id.clone();
    tokio::task::spawn_blocking(move || {
        let _inflight = inflight;
        let _writer_permit = writer_permit;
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
        let status = match result {
            Ok(outcome) => JobStatus::Done(outcome),
            Err(error) => JobStatus::Failed(error),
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
    run_gated_job(persister, db_root, db, expected_epoch, evicted)
}

fn run_gated_job(
    persister: &Arc<crate::persist::Persister>,
    db_root: &std::path::Path,
    db: &str,
    expected_epoch: u64,
    evicted: Option<Arc<crate::engine::RusqliteEngine>>,
) -> Result<serde_json::Value, String> {
    if let Some(engine) = evicted {
        // Stop writes immediately, flush the final timeline metadata, and give
        // in-flight Arcs a bounded chance to close the SQLite file before the
        // image replacement rename.
        engine.release_lease();
        let deadline = Instant::now() + DRAIN;
        while Arc::strong_count(&engine) > 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    let work_parent = crate::takeover::default_work_parent(db_root);
    let outcome = takeover_from_store(persister, db, expected_epoch, &work_parent)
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
                .or_insert_with(|| JobStatus::Failed("takeover task panicked".into()));
            if matches!(entry, JobStatus::Running) {
                *entry = JobStatus::Failed("takeover task panicked".into());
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
        Some(JobStatus::Done(outcome)) => {
            Json(json!({"status": "done", "outcome": outcome})).into_response()
        }
        Some(JobStatus::Failed(message)) => {
            Json(json!({"status": "failed", "error": message})).into_response()
        }
        None => err(
            StatusCode::NOT_FOUND,
            "OF_TAKEOVER_UNKNOWN_JOB",
            "unknown takeoverId",
        ),
    }
}
