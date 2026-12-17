//! Read-only instance introspection for the control-plane stats report.
//!
//! The cell controller knows which `(tenant, worker, classKey)` pairs the
//! signed desired declares; it asks each pod for the sqlite instance files in
//! that class directory. This is the runtime-side instance index the console
//! needs for Workflow/Durable Object listings — the host already owns the
//! directory layout (`<tenant_dir>/<workerId>/<uniqueKey>/<hex>.sqlite`), so no
//! new registry or index is required.
//!
//! Trust model: same loopback control listener as `/v1/wfops` and
//! `/v1/queue/dispatch`; identity is resolved through the serving tenant's
//! `DoStorageView`, never from a path in the request. A class that is not
//! declared for that worker answers `declared:false` (not a filesystem probe).
//!
//! #464: every view also carries `usage` — the host-process-cumulative
//! DO counters (rows, requests, active seconds, completeness) for the
//! queried worker, keyed by DO class name, plus `processStartedAtMs`
//! so consumers can detect a host restart (which resets the counters)
//! apart from a generation switch (which does not).

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Json;
use rusqlite::OpenFlags;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use crate::supervisor::TenantRegistry;

/// One sqlite file in a class directory.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InstanceFile {
    /// File stem — the engine's instance id (workerd `localDisk` layout).
    pub id: String,
    /// Main `.sqlite` file bytes.
    pub bytes: u64,
    /// Durable Object alarm time (unix ms), when the alarm index scan read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm_at_ms: Option<u64>,
    /// Whether `alarm_at_ms` is authoritative. `false` means the read failed
    /// or was not requested; alarm-based sleeping must treat it as unknown.
    #[serde(default, skip_serializing_if = "is_false")]
    pub alarm_known: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InstancesView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_instances: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_states: Option<crate::instance_stats::WorkflowStateCounts>,
    pub tenant_id: String,
    pub worker_id: String,
    pub class_key: String,
    /// `false` when the serving desired does not declare this class (no probe).
    pub declared: bool,
    pub instances: Vec<InstanceFile>,
    /// All regular-file bytes in the class dir (main + wal/shm sidecars).
    pub storage_bytes: u64,
    /// Set when the scan is incomplete: it hit [`MAX_SCAN_ENTRIES`]/
    /// [`MAX_INSTANCES`], or the [`READ_BUDGET`] ran out before every
    /// per-instance SQLite read finished.
    pub truncated: bool,
    pub sampled_at_ms: i64,
    /// #464: cumulative DO usage for this worker in this host process
    /// (per class name), with the process start instant. Always
    /// present; `workers` is empty until the tenant's DO classes
    /// have been metered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<crate::do_usage::DoUsageView>,
}

/// Request from the cell controller. Shapes are validated before any path is
/// derived; `deny_unknown_fields` keeps a forged `path`/`prefix` out.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstancesQuery {
    pub tenant_id: String,
    pub worker_id: String,
    pub class_key: String,
}

/// Bounds: a runaway class dir must never stall the control listener.
pub const MAX_SCAN_ENTRIES: usize = 50_000;
pub const MAX_INSTANCES: usize = 10_000;

/// Concurrent scans allowed per control listener. Scans run on the blocking
/// pool, not on tokio workers; the cap keeps a burst of stats requests from
/// occupying that pool while still allowing the controller to pipeline them.
pub const MAX_CONCURRENT_SCANS: usize = 2;

/// Wall-clock budget for the per-instance SQLite reads (alarm and workflow
/// state). Every read waits up to 100 ms on a locked file, so thousands of
/// locked instances would otherwise hold a blocking thread for minutes. When
/// the budget is spent, the remaining entries stay unknown and the response
/// is marked `truncated`.
pub const READ_BUDGET: Duration = Duration::from_millis(2_000);

fn valid_tenant(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

fn valid_worker(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 160
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

fn valid_class_key(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Engine instance ids are workerd `localDisk` file stems: 64 lowercase hex.
/// Anything else (legacy `sqlite.db`, user scratch files) is not an instance.
fn valid_instance_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[derive(Clone)]
struct ScanState {
    registry: Arc<TenantRegistry>,
    permits: Arc<Semaphore>,
}

pub fn router(registry: Arc<TenantRegistry>) -> axum::Router {
    let state = ScanState {
        registry,
        permits: Arc::new(Semaphore::new(MAX_CONCURRENT_SCANS)),
    };
    axum::Router::new()
        .route("/v1/introspect/instances", post(instances))
        .route("/v1/introspect/alarms", post(alarms))
        .with_state(state)
}

#[derive(Deserialize, Default)]
struct ScanMode {
    #[serde(default)]
    workflow: bool,
}

async fn instances(
    State(state): State<ScanState>,
    Query(mode): Query<ScanMode>,
    Json(query): Json<InstancesQuery>,
) -> Response {
    scan(state, query, false, mode.workflow).await
}

async fn alarms(State(state): State<ScanState>, Json(query): Json<InstancesQuery>) -> Response {
    scan(state, query, true, false).await
}

/// A scan canonicalizes paths, walks a class directory and opens up to
/// [`MAX_INSTANCES`] SQLite files, so it must never run on a tokio worker
/// thread. The semaphore is acquired asynchronously and bounds how many
/// scans occupy the blocking pool at once.
async fn scan(
    state: ScanState,
    query: InstancesQuery,
    with_alarms: bool,
    with_workflows: bool,
) -> Response {
    let Ok(permit) = state.permits.clone().acquire_owned().await else {
        return scan_failed("scan limiter closed");
    };
    let registry = state.registry;
    // The permit moves into the blocking task: if the client disconnects and
    // this future is dropped, the scan keeps running and must keep its slot.
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        scan_response(registry, query, with_alarms, with_workflows)
    })
    .await
    {
        Ok(response) => response,
        Err(error) => scan_failed(error),
    }
}

fn scan_failed(error: impl std::fmt::Display) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({"error": {"code": "scan_failed", "error": error.to_string()}})),
    )
        .into_response()
}

fn deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

fn scan_response(
    registry: Arc<TenantRegistry>,
    query: InstancesQuery,
    with_alarms: bool,
    with_workflows: bool,
) -> Response {
    if !valid_tenant(&query.tenant_id)
        || !valid_worker(&query.worker_id)
        || !valid_class_key(&query.class_key)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": {"code": "invalid_request"}})),
        )
            .into_response();
    }
    let Some(runtime) = registry.get(&query.tenant_id) else {
        return Json(empty(&query, false, crate::do_usage::DoUsageView::empty())).into_response();
    };
    let Some(view) = runtime.do_storage_view() else {
        return Json(empty(
            &query,
            false,
            runtime.do_usage_view(&query.worker_id),
        ))
        .into_response();
    };
    let Some(dir) = view.class_dir(&query.worker_id, &query.class_key) else {
        return Json(empty(
            &query,
            false,
            runtime.do_usage_view(&query.worker_id),
        ))
        .into_response();
    };
    // The class dir is assembled from trusted parts, but a filesystem symlink
    // could still point outside the tenant root. Canonicalize both and refuse
    // an escape; a missing dir is simply an empty class.
    let root = match std::fs::canonicalize(&view.tenant_dir) {
        Ok(root) => root,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut view = empty(&query, true, runtime.do_usage_view(&query.worker_id));
            if with_workflows {
                view.workflow_states = Some(Default::default());
                view.active_instances = None;
            }
            return Json(view).into_response();
        }
        Err(error) => return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": {"code": "scan_failed", "error": error.to_string()}})),
        )
            .into_response(),
    };
    let dir = match std::fs::canonicalize(&dir) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut view = empty(&query, true, runtime.do_usage_view(&query.worker_id));
            if with_workflows {
                view.workflow_states = Some(Default::default());
                view.active_instances = None;
            }
            return Json(view).into_response();
        }
        Err(error) => return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": {"code": "scan_failed", "error": error.to_string()}})),
        )
            .into_response(),
    };
    if !dir.starts_with(&root) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": {"code": "class_dir_escape"}})),
        )
            .into_response();
    }
    let deadline = Instant::now() + READ_BUDGET;
    match scan_class_dir(&dir, with_alarms, Some(deadline)) {
        Ok((mut instances, storage_bytes, mut truncated)) => {
            let mut workflow_states = None;
            if with_workflows && !truncated {
                let mut states = crate::instance_stats::WorkflowStateCounts::default();
                let mut live = vec![true; instances.len()];
                let mut complete = true;
                for (index, instance) in instances.iter().enumerate() {
                    if deadline_expired(Some(deadline)) {
                        complete = false;
                        break;
                    }
                    let path = dir.join(format!("{}.sqlite", instance.id));
                    match crate::instance_stats::workflow_state(&path) {
                        Ok(Some(state)) => states.observe(state),
                        Ok(None) => live[index] = false,
                        Err(e) => {
                            // One unreadable instance (deleted mid-scan,
                            // busy past the 100 ms timeout, corrupt) must
                            // not fail the whole listing: report the
                            // view as incomplete and keep the file list,
                            // exactly like an exhausted deadline.
                            tracing::debug!(path = %path.display(), error = %e,
                                "workflow state read failed; reporting listing as incomplete");
                            complete = false;
                            break;
                        }
                    }
                }
                if complete {
                    instances = instances
                        .into_iter()
                        .zip(live)
                        .filter_map(|(instance, keep)| keep.then_some(instance))
                        .collect();
                    workflow_states = Some(states);
                } else {
                    // Partial counts would understate live objects. Keep the
                    // full file list and report the listing as incomplete
                    // instead of fabricating a split.
                    truncated = true;
                }
            }
            let pid = runtime.active_pid();
            let active_instances = if with_workflows || with_alarms || truncated {
                None
            } else {
                crate::instance_stats::active_instances(pid, &dir)
                    .ok()
                    .flatten()
            };
            let active_instances = active_instances.filter(|n| *n <= instances.len() as u64);
            let active_instances = if runtime.active_pid() == pid {
                active_instances
            } else {
                None
            };
            let usage = runtime.do_usage_view(&query.worker_id);
            Json(InstancesView {
                active_instances,
                workflow_states,
                tenant_id: query.tenant_id,
                worker_id: query.worker_id,
                class_key: query.class_key,
                declared: true,
                instances,
                storage_bytes,
                truncated,
                sampled_at_ms: now_ms(),
                usage: Some(usage),
            })
            .into_response()
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": {"code": "scan_failed", "error": error}})),
        )
            .into_response(),
    }
}

fn empty(
    query: &InstancesQuery,
    declared: bool,
    usage: crate::do_usage::DoUsageView,
) -> InstancesView {
    InstancesView {
        active_instances: Some(0),
        workflow_states: None,
        tenant_id: query.tenant_id.clone(),
        worker_id: query.worker_id.clone(),
        class_key: query.class_key.clone(),
        declared,
        instances: Vec::new(),
        storage_bytes: 0,
        truncated: false,
        sampled_at_ms: now_ms(),
        usage: Some(usage),
    }
}

/// Scan one class dir. Hard bounds keep a runaway directory from holding the
/// listener; a missing dir is an empty class, not an error. Once `deadline`
/// passes, remaining alarm reads are skipped (reported unknown) rather than
/// waiting out one 100 ms busy timeout per file.
fn scan_class_dir(
    dir: &Path,
    with_alarms: bool,
    deadline: Option<Instant>,
) -> Result<(Vec<InstanceFile>, u64, bool), String> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), 0, false)),
        Err(e) => return Err(e.to_string()),
    };
    let mut instances = Vec::new();
    let mut storage_bytes = 0u64;
    let mut seen = 0usize;
    let mut truncated = false;
    let mut budget_exhausted = false;
    for entry in rd.flatten() {
        seen += 1;
        if seen > MAX_SCAN_ENTRIES {
            truncated = true;
            break;
        }
        // `file_type()` never follows symlinks: a link in the class dir is
        // neither counted nor allowed to report an arbitrary target's size.
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        storage_bytes = storage_bytes.saturating_add(meta.len());
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(id) = name.strip_suffix(".sqlite") {
            if !valid_instance_id(id) {
                continue;
            }
            if instances.len() >= MAX_INSTANCES {
                truncated = true;
                continue;
            }
            let (alarm_at_ms, alarm_known) = if with_alarms {
                if budget_exhausted || deadline_expired(deadline) {
                    budget_exhausted = true;
                    (None, false)
                } else {
                    match read_alarm_at_ms(&entry.path()) {
                        Ok(at) => (at, true),
                        Err(e) => {
                            tracing::debug!(path = %entry.path().display(), error = %e,
                                "durable object alarm read failed; reporting unknown");
                            (None, false)
                        }
                    }
                }
            } else {
                (None, false)
            };
            instances.push(InstanceFile {
                id: id.to_string(),
                bytes: meta.len(),
                alarm_at_ms,
                alarm_known,
            });
        }
    }
    if budget_exhausted {
        truncated = true;
    }
    instances.sort_by(|a, b| a.id.cmp(&b.id));
    Ok((instances, storage_bytes, truncated))
}

/// Read the Durable Object alarm time from a workerd SQLite file.
///
/// workerd stores the alarm in `_cf_METADATA` (key 1) as unix nanoseconds;
/// the table is absent until the object first writes. The connection is
/// read-only so a scan can never mutate a live object; a busy or WAL-broken
/// read is an error (the caller reports `known:false` and fails closed).
fn read_alarm_at_ms(path: &Path) -> Result<Option<u64>, String> {
    let conn = rusqlite::Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open: {e}"))?;
    let _ = conn.busy_timeout(std::time::Duration::from_millis(100));
    let has_table: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='_cf_METADATA'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| format!("metadata probe: {e}"))?;
    if has_table == 0 {
        return Ok(None);
    }
    let value: Option<i64> = conn
        .query_row("SELECT value FROM _cf_METADATA WHERE key = 1", [], |row| {
            row.get(0)
        })
        .map_err(|e| format!("alarm read: {e}"))?;
    Ok(value
        .and_then(|ns| u64::try_from(ns).ok())
        .map(|ns| ns / 1_000_000))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::{DoStorageView, TenantRuntime};
    use std::collections::BTreeMap;

    fn view(tenant_dir: std::path::PathBuf, worker: &str, key: &str) -> DoStorageView {
        DoStorageView {
            tenant_dir,
            worker_classes: BTreeMap::from([(worker.to_string(), vec![key.to_string()])]),
        }
    }

    #[test]
    fn scans_files_and_bounds_instances() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "a".repeat(64);
        let dir = tmp.path().join("team:w").join(&key);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("b".repeat(64) + ".sqlite"), b"12345").unwrap();
        std::fs::write(dir.join("a".repeat(64) + ".sqlite"), b"123").unwrap();
        std::fs::write(dir.join("a".repeat(64) + ".sqlite-wal"), b"wal").unwrap();
        std::fs::write(dir.join("notes.txt"), b"x").unwrap();
        std::fs::write(dir.join("legacy.sqlite"), b"legacy").unwrap();

        let (instances, bytes, truncated) = scan_class_dir(&dir, false, None).unwrap();
        assert_eq!(instances.len(), 2);
        assert_eq!(instances[0].id, "a".repeat(64));
        assert_eq!(instances[0].bytes, 3);
        assert_eq!(instances[1].id, "b".repeat(64));
        assert!(!truncated);
        // main files + wal + notes + the non-instance legacy sqlite
        assert_eq!(bytes, 3 + 5 + 3 + 1 + 6);
        // missing dir is an empty class, never an error
        let (none, zero, _) = scan_class_dir(&tmp.path().join("absent"), false, None).unwrap();
        assert!(none.is_empty());
        assert_eq!(zero, 0);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_never_followed_or_counted() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("class");
        std::fs::create_dir_all(&dir).unwrap();
        let outside = tmp.path().join("outside.sqlite");
        std::fs::write(&outside, b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join(format!("{}.sqlite", "e".repeat(64))))
            .unwrap();
        let (instances, bytes, _) = scan_class_dir(&dir, false, None).unwrap();
        assert!(instances.is_empty());
        assert_eq!(bytes, 0);
    }

    #[test]
    fn alarm_scan_reads_cf_metadata_and_marks_unreadable_instances_unknown() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("class");
        std::fs::create_dir_all(&dir).unwrap();
        let armed = format!("{}.sqlite", "a".repeat(64));
        let unarmed = format!("{}.sqlite", "b".repeat(64));
        let corrupt = format!("{}.sqlite", "c".repeat(64));
        let conn = rusqlite::Connection::open(dir.join(&armed)).unwrap();
        conn.execute_batch(
            "CREATE TABLE _cf_METADATA (key INTEGER PRIMARY KEY, value BLOB);\
             INSERT INTO _cf_METADATA VALUES (1, 1700000000123000000);",
        )
        .unwrap();
        drop(conn);
        rusqlite::Connection::open(dir.join(&unarmed))
            .unwrap()
            .execute_batch("CREATE TABLE t(v INTEGER)")
            .unwrap();
        std::fs::write(dir.join(&corrupt), b"not a database").unwrap();

        let (instances, _, _) = scan_class_dir(&dir, true, None).unwrap();
        let by_id = |prefix: &str| {
            instances
                .iter()
                .find(|i| i.id == prefix.repeat(64))
                .unwrap()
        };
        assert_eq!(by_id("a").alarm_at_ms, Some(1_700_000_000_123));
        assert!(by_id("a").alarm_known);
        assert_eq!(by_id("b").alarm_at_ms, None);
        assert!(by_id("b").alarm_known);
        assert_eq!(by_id("c").alarm_at_ms, None);
        assert!(!by_id("c").alarm_known);
    }

    #[test]
    fn exhausted_read_budget_marks_remaining_alarms_unknown() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("class");
        std::fs::create_dir_all(&dir).unwrap();
        let armed = format!("{}.sqlite", "a".repeat(64));
        let conn = rusqlite::Connection::open(dir.join(&armed)).unwrap();
        conn.execute_batch(
            "CREATE TABLE _cf_METADATA (key INTEGER PRIMARY KEY, value BLOB);\
             INSERT INTO _cf_METADATA VALUES (1, 1700000000123000000);",
        )
        .unwrap();
        drop(conn);

        // An already-expired budget must not open the file at all.
        let expired = Some(Instant::now() - Duration::from_secs(1));
        let (instances, _, truncated) = scan_class_dir(&dir, true, expired).unwrap();
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0].alarm_at_ms, None);
        assert!(!instances[0].alarm_known);
        assert!(truncated);
    }

    #[test]
    fn declared_lookup_is_authoritative() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = TenantRegistry::new();
        let rt = TenantRuntime::new("team");
        let key = "c".repeat(64);
        rt.set_do_storage_view(Some(view(tmp.path().to_path_buf(), "team:w", &key)));
        registry.insert("team".into(), rt);

        let got = registry.get("team").unwrap();
        let v = got.do_storage_view().unwrap();
        assert!(v.class_dir("team:w", &key).is_some());
        assert!(v.class_dir("team:w", &"d".repeat(64)).is_none());
        assert!(v.class_dir("other:w", &key).is_none());
    }
}
