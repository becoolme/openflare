use super::*;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const CELL: &str = "cell-1";
const TOKEN: &str = "cell-token-xyz";
const SIGNATURE: &str = "X-Amz-Signature=SECRETSIGNATURE";
const RECIPIENT: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

#[derive(Default)]
struct Mock {
    /// `(path, body)` of every plane call, in order.
    calls: Mutex<Vec<(String, serde_json::Value)>>,
    /// Part bodies received by the fake S3, by part number.
    puts: Mutex<BTreeMap<u32, Vec<u8>>>,
    s3_base: Mutex<String>,
    /// Part URLs point at a closed port (transport errors).
    dead_s3: AtomicBool,
    /// The fake S3 never answers.
    hang_s3: AtomicBool,
    bad_auth: AtomicU32,
    /// Pending rows served by the fake cell-ops pull endpoint.
    cell_ops: Mutex<Vec<serde_json::Value>>,
    /// Successfully decoded ack POST bodies.
    ack_bodies: Mutex<Vec<serde_json::Value>>,
    /// Number of ack POSTs to reject with HTTP 500.
    fail_acks: AtomicU32,
    /// Plane-side abort calls never answer.
    hang_abort: AtomicBool,
}

impl Mock {
    fn paths(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.0.clone())
            .collect()
    }
    fn body(&self, suffix: &str) -> serde_json::Value {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.0.ends_with(suffix))
            .map(|c| c.1.clone())
            .unwrap_or_else(|| panic!("no call ending in {suffix}"))
    }
}

async fn handler(
    State(mock): State<Arc<Mock>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_string();
    if method == Method::PUT && path.starts_with("/s3/") {
        assert!(
            uri.query().unwrap_or_default().contains(SIGNATURE),
            "part PUT must use the presigned URL as given"
        );
        if mock.hang_s3.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let n: u32 = path.trim_start_matches("/s3/").parse().unwrap();
        mock.puts.lock().unwrap().insert(n, body.to_vec());
        return (StatusCode::OK, [("etag", format!("\"etag-{n}\""))]).into_response();
    }
    if headers.get("authorization").and_then(|v| v.to_str().ok())
        != Some(&format!("Bearer {TOKEN}"))
    {
        mock.bad_auth.fetch_add(1, Ordering::SeqCst);
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let ops_path = format!("/api/internal/clusters/{CELL}/of/cell-ops");
    if method == Method::GET && path == ops_path {
        let now = now_secs();
        let ops: Vec<serde_json::Value> = mock
            .cell_ops
            .lock()
            .unwrap()
            .iter()
            .filter(|op| {
                op.get("expiresAt")
                    .and_then(|v| v.as_i64())
                    .is_none_or(|expires| now < expires)
            })
            .cloned()
            .collect();
        return axum::Json(serde_json::json!({"data": {"ops": ops}})).into_response();
    }
    if method == Method::POST && path == format!("{ops_path}/ack") {
        if mock.fail_acks.load(Ordering::SeqCst) > 0 {
            mock.fail_acks.fetch_sub(1, Ordering::SeqCst);
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        mock.ack_bodies.lock().unwrap().push(json);
        return axum::Json(serde_json::json!({"ok": true})).into_response();
    }

    let prefix = format!("/api/internal/clusters/{CELL}/of/volume-backups/");
    assert!(path.starts_with(&prefix), "unexpected path {path}");
    let rest = path[prefix.len()..].to_string();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    mock.calls.lock().unwrap().push((rest.clone(), json));
    let segments: Vec<&str> = rest.split('/').collect();
    match segments.as_slice() {
        // Enveloped, like the real API.
        [_, "start"] => axum::Json(serde_json::json!({
            "data": {"objectKey": "t1/backups/b1.tar.zst.age"}
        }))
        .into_response(),
        [_, "parts", n] => {
            let base = if mock.dead_s3.load(Ordering::SeqCst) {
                "http://127.0.0.1:1".to_string()
            } else {
                mock.s3_base.lock().unwrap().clone()
            };
            // Bare object: also accepted.
            axum::Json(serde_json::json!({
                "url": format!("{base}/s3/{n}?X-Amz-Expires=900&{SIGNATURE}")
            }))
            .into_response()
        }
        [_, "complete"] => axum::Json(serde_json::json!({"ok": true})).into_response(),
        [_, "abort"] => {
            if mock.hang_abort.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            axum::Json(serde_json::json!({"ok": true})).into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

struct Harness {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    base: String,
    mock: Arc<Mock>,
    exec: VolumeBackupExecutor,
}

async fn harness() -> Harness {
    let mock = Arc::new(Mock::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    *mock.s3_base.lock().unwrap() = base.clone();
    let app = axum::Router::new()
        .fallback(handler)
        .layer(axum::extract::DefaultBodyLimit::disable())
        .with_state(mock.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let plane = BackupPlane::new(
        &format!("{base}/"),
        CELL,
        TOKEN.into(),
        Duration::from_secs(5),
        Duration::from_secs(30),
    )
    .unwrap();
    let exec = VolumeBackupExecutor::new(&root, Arc::new(plane)).unwrap();
    Harness {
        dir: root.join(DIR),
        base,
        _tmp: tmp,
        mock,
        exec,
    }
}

impl Harness {
    fn mark_runner(&self) {
        std::fs::write(self.dir.join(RUNNER_MARKER), b"{}").unwrap();
    }
    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n != RUNNER_MARKER)
            .collect();
        names.sort();
        names
    }
    fn write_result(&self, op_id: &str, result: &RunnerResult) {
        std::fs::write(
            self.dir.join(format!("{op_id}{RESULT_SUFFIX}")),
            serde_json::to_vec(result).unwrap(),
        )
        .unwrap();
    }
    /// A spool file of `len` bytes; returns its sha256.
    fn write_spool(&self, op_id: &str, len: usize) -> (Vec<u8>, String) {
        let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        std::fs::write(self.dir.join(format!("{op_id}{SPOOL_SUFFIX}")), &data).unwrap();
        let sha = hex::encode(Sha256::digest(&data));
        (data, sha)
    }
    /// Drive `execute` until terminal (the upload runs in a task).
    async fn settle(&self, op: &CellOp) -> CellOpAck {
        for _ in 0..400 {
            if let VolumeBackupExecution::Terminal(ack) = self.exec.execute(op).await {
                // Direct executor tests use the same journal and ack
                // boundaries as the generic cell-ops loop before expecting
                // the receipt entry to be dropped.
                self.exec.receipt_persisted(&op.id);
                self.exec.receipt_acked(&op.id);
                return ack;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("volume backup op never settled");
    }

    /// Wait until the spawned task for `op_id` has actually exited (and thus
    /// released its concurrency permit), without consuming its outcome.
    async fn wait_task_end(&self, op_id: &str) {
        for _ in 0..200 {
            let done = {
                let uploads = self.exec.uploads.lock().unwrap();
                match uploads.get(op_id).map(|upload| &upload.state) {
                    Some(UploadState::Running(running)) => running.handle.is_finished(),
                    Some(UploadState::Aborted(handle)) => handle.is_finished(),
                    Some(UploadState::Finished(_)) => true,
                    None => false,
                }
            };
            if done {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("upload task for {op_id} never exited");
    }

    /// Wait until the mock plane records a call.
    async fn wait_path(&self, path: &str) {
        for _ in 0..200 {
            if self.paths_contains(path) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("plane call {path} never arrived");
    }

    fn paths_contains(&self, path: &str) -> bool {
        self.mock.paths().iter().any(|p| p == path)
    }

    /// Run maintenance until aborted tasks have exited and every permit is
    /// back in the semaphore.
    async fn reap_until_empty(&self) {
        for _ in 0..200 {
            self.exec.reap().await;
            if self.exec.uploads.lock().unwrap().is_empty()
                && self.exec.permits.available_permits() == MAX_UPLOADS
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("aborted uploads never exited");
    }

    fn enqueue_op(&self, op: &CellOp) {
        let mut row = serde_json::json!({
            "id": op.id.clone(),
            "seq": op.seq,
            "kind": op.kind.clone(),
            "workerId": op.worker_id.clone(),
            "resourceKey": op.resource_key.clone(),
            "payload": op.payload.clone(),
        });
        if let Some(expires_at) = op.expires_at {
            row["expiresAt"] = serde_json::json!(expires_at);
        }
        if let Some(tenant_id) = &op.tenant_id {
            row["tenantId"] = serde_json::json!(tenant_id);
        }
        self.mock.cell_ops.lock().unwrap().push(row);
    }

    async fn ops_tick(
        &self,
        seen: &mut crate::execset::SeenSet,
        executed: &mut crate::execset::ExecutedSet,
    ) -> Result<usize, String> {
        let src = crate::wfops::HttpCellOpsSource::new(
            &self.base,
            CELL,
            TOKEN.into(),
            Duration::from_secs(2),
        )?;
        let sink = crate::wfops::HttpCellOpsAckSink::new(
            &self.base,
            CELL,
            TOKEN.into(),
            Duration::from_secs(2),
        )?;
        let order = crate::d1ops::D1OrderGuard::default();
        crate::wfops::wfops_tick(
            &src,
            &sink,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&self.exec),
            None,
            None,
            seen,
            executed,
            None,
            None,
            &order,
            &mut crate::d1ops::D1LongOpTracker::default(),
            8,
        )
        .await
    }
}

fn now_secs() -> i64 {
    (now_ms() / 1000) as i64
}

fn payload() -> serde_json::Value {
    serde_json::json!({
        "backupId": "b1",
        "tenant": "t1",
        "containerId": "c1",
        "volumeId": "vol1",
        "mountPath": "/data",
        "stopContainer": true,
        "recipients": [RECIPIENT],
        "compression": "zstd",
        "partSizeBytes": MIN_PART_BYTES,
    })
}

fn op_with(id: &str, payload: serde_json::Value, expires_at: Option<i64>) -> CellOp {
    CellOp {
        id: id.into(),
        seq: 42,
        kind: VOLUME_BACKUP_KIND.into(),
        worker_id: String::new(),
        resource_key: "vol1".into(),
        payload,
        tenant_id: None,
        expires_at,
    }
}

fn mkop(id: &str) -> CellOp {
    op_with(id, payload(), Some(now_secs() + 6 * 3600))
}

fn done_result(op_id: &str, bytes: u64, sha256: &str) -> RunnerResult {
    RunnerResult {
        op_id: op_id.into(),
        status: "DONE".into(),
        spool_file: Some(format!("{op_id}{SPOOL_SUFFIX}")),
        bytes: Some(bytes),
        sha256: Some(sha256.into()),
        stopped_container: true,
        duration_ms: 1234,
        code: None,
        message: None,
    }
}

fn failed_code(exec: VolumeBackupExecution) -> String {
    match exec {
        VolumeBackupExecution::Terminal(ack) => {
            assert_eq!(ack.status, "FAILED");
            assert!(ack.result.is_none());
            ack.error.unwrap()
        }
        other => panic!("expected terminal FAILED, got {other:?}"),
    }
}

#[tokio::test]
async fn invalid_payloads_fail_fast_without_touching_the_runner() {
    let h = harness().await;
    h.mark_runner();
    let mut cases: Vec<(&str, CellOp)> = Vec::new();
    let with = |field: &str, value: serde_json::Value| {
        let mut p = payload();
        p[field] = value;
        op_with("op1", p, Some(now_secs() + 3600))
    };
    cases.push(("unknown field", with("extra", serde_json::json!(1))));
    cases.push(("bad tenant", with("tenant", serde_json::json!("../t"))));
    cases.push((
        "relative mount",
        with("mountPath", serde_json::json!("data")),
    ));
    cases.push((
        "dotdot mount",
        with("mountPath", serde_json::json!("/a/../b")),
    ));
    cases.push((
        "compression",
        with("compression", serde_json::json!("gzip")),
    ));
    cases.push(("no recipients", with("recipients", serde_json::json!([]))));
    cases.push((
        "ssh recipient",
        with("recipients", serde_json::json!(["ssh-ed25519 AAAA"])),
    ));
    cases.push(("tiny parts", with("partSizeBytes", serde_json::json!(1024))));
    cases.push((
        "huge parts",
        with("partSizeBytes", serde_json::json!(MAX_PART_BYTES + 1)),
    ));
    let mut mismatch = mkop("op1");
    mismatch.resource_key = "other".into();
    cases.push(("resourceKey", mismatch));
    cases.push(("no expiry", op_with("op1", payload(), None)));
    cases.push((
        "bad op id",
        op_with("../op", payload(), Some(now_secs() + 60)),
    ));
    for (label, case) in cases {
        let error = failed_code(h.exec.execute(&case).await);
        assert!(error.starts_with(E_INVALID), "{label}: {error}");
    }
    assert!(h.files().is_empty(), "no request may be written");
    assert!(h.mock.paths().is_empty());
}

#[tokio::test]
async fn waits_for_the_runner_marker() {
    let h = harness().await;
    let op = mkop("op1");
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    assert!(h.files().is_empty());
    assert!(!h.exec.runner_ready());
    h.mark_runner();
    assert!(h.exec.runner_ready());
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    assert_eq!(h.files(), vec!["op1.request.json".to_string()]);
}

#[tokio::test]
async fn hands_the_request_to_the_runner_once() {
    let h = harness().await;
    h.mark_runner();
    let expires = now_secs() + 4 * 3600;
    let op = op_with("op1", payload(), Some(expires));
    let before = now_ms();
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    let after = now_ms();
    let path = h.dir.join("op1.request.json");
    let request: RunnerRequest = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(request.op_id, "op1");
    assert_eq!(request.backup_id, "b1");
    assert_eq!(request.tenant, "t1");
    assert_eq!(request.container_id, "c1");
    assert_eq!(request.volume_id, "vol1");
    assert_eq!(request.mount_path, "/data");
    assert!(request.stop_container);
    assert_eq!(request.recipients, vec![RECIPIENT.to_string()]);
    // A quarter of what is left (just under four hours here) is kept for
    // the upload.
    // The executor reads the clock somewhere between `before` and `after`;
    // a later read leaves less time, so a smaller reserve and a later
    // deadline. Bound it on both sides instead of assuming the same
    // millisecond.
    let expires_ms = expires as u64 * 1000;
    assert!(request.deadline_unix_ms <= expires_ms - (expires_ms - after) / 4);
    assert!(request.deadline_unix_ms >= expires_ms - (expires_ms - before) / 4);
    assert!(request.deadline_unix_ms >= expires_ms - 3600 * 1000);
    assert!(request.deadline_unix_ms > before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Re-pulls while the runner works never rewrite the request.
    std::fs::write(&path, b"sentinel").unwrap();
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    assert_eq!(std::fs::read(&path).unwrap(), b"sentinel");
    assert!(h.mock.paths().is_empty());
}

#[tokio::test]
async fn runner_failure_becomes_a_failed_ack_and_cleans_up() {
    let h = harness().await;
    h.mark_runner();
    let op = mkop("op1");
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    std::fs::write(h.dir.join("op1.tar.zst.age.part"), b"partial").unwrap();
    h.write_result(
        "op1",
        &RunnerResult {
            op_id: "op1".into(),
            status: "FAILED".into(),
            spool_file: None,
            bytes: None,
            sha256: None,
            stopped_container: true,
            duration_ms: 10,
            code: Some("E_VOLUME_BACKUP_NO_SPACE".into()),
            message: Some("need 10 GiB".into()),
        },
    );
    let error = failed_code(h.exec.execute(&op).await);
    assert_eq!(error, "E_VOLUME_BACKUP_NO_SPACE: need 10 GiB");
    assert!(h.files().is_empty(), "left behind: {:?}", h.files());

    // A code outside the backup namespace is not forwarded verbatim.
    let op2 = mkop("op2");
    h.write_result(
        "op2",
        &RunnerResult {
            op_id: "op2".into(),
            status: "FAILED".into(),
            spool_file: None,
            bytes: None,
            sha256: None,
            stopped_container: false,
            duration_ms: 10,
            code: Some("E_SOMETHING_ELSE".into()),
            message: Some("boom".into()),
        },
    );
    assert_eq!(
        failed_code(h.exec.execute(&op2).await),
        format!("{E_RUNNER}: boom")
    );

    // A result for another op is refused.
    let op3 = mkop("op3");
    h.write_result("op3", &done_result("op9", 1, &"a".repeat(64)));
    assert!(failed_code(h.exec.execute(&op3).await).starts_with(E_RUNNER));
    assert!(h.files().is_empty());
    assert!(h.mock.paths().is_empty());
}

#[tokio::test]
async fn oversized_runner_result_is_a_terminal_runner_failure() {
    let h = harness().await;
    h.mark_runner();
    let op = mkop("op1");
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    // A buggy runner generation writes a valid FAILED result whose
    // message blows past the 64 KiB result bound.
    let mut big = done_result("op1", 1, &"a".repeat(64));
    big.status = "FAILED".into();
    big.message = Some("x".repeat(128 * 1024));
    std::fs::write(
        h.dir.join(format!("op1{RESULT_SUFFIX}")),
        serde_json::to_vec(&big).unwrap(),
    )
    .unwrap();
    let error = failed_code(h.exec.execute(&op).await);
    assert!(
        error.starts_with(E_RUNNER) && error.contains("exceeds the 64 KiB bound"),
        "{error}"
    );
    assert!(h.files().is_empty(), "left behind: {:?}", h.files());
}

#[tokio::test]
async fn read_part_retries_share_one_allocation() {
    // Each PUT attempt clones the part body; with `Bytes` the clones
    // share the one allocation read from disk instead of doubling the
    // peak memory of a ≤256 MiB part on every attempt.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spool");
    std::fs::write(&path, b"abcdef").unwrap();
    let body = read_part(&path, 2, 3).await.unwrap();
    let retry = body.clone();
    assert_eq!(&body[..], b"cde");
    assert_eq!(
        body.as_ptr(),
        retry.as_ptr(),
        "a retry clone must not copy the part body"
    );
}

#[tokio::test]
async fn done_result_is_uploaded_in_parts() {
    let h = harness().await;
    h.mark_runner();
    let op = mkop("op1");
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    let len = 2 * MIN_PART_BYTES as usize + 1000;
    let (data, sha) = h.write_spool("op1", len);
    h.write_result("op1", &done_result("op1", len as u64, &sha));

    let ack = h.settle(&op).await;
    assert_eq!(ack.status, "DONE", "{:?}", ack.error);
    assert_eq!(ack.seq, 42);
    assert!(ack.error.is_none());
    assert_eq!(
        ack.result.unwrap(),
        serde_json::json!({
            "bytes": len,
            "sha256": sha,
            "stoppedContainer": true,
            "durationMs": 1234,
        })
    );
    assert_eq!(
        h.mock.paths(),
        vec![
            "op1/start",
            "op1/parts/1",
            "op1/parts/2",
            "op1/parts/3",
            "op1/complete"
        ]
    );
    assert_eq!(
        h.mock.body("start"),
        serde_json::json!({"bytes": len, "sha256": sha, "parts": 3})
    );
    assert_eq!(
        h.mock.body("complete"),
        serde_json::json!({
            "parts": [
                {"n": 1, "etag": "\"etag-1\""},
                {"n": 2, "etag": "\"etag-2\""},
                {"n": 3, "etag": "\"etag-3\""},
            ],
            "bytes": len,
            "sha256": sha,
        })
    );
    let puts = h.mock.puts.lock().unwrap().clone();
    assert_eq!(puts[&1].len(), MIN_PART_BYTES as usize);
    assert_eq!(puts[&3].len(), 1000);
    let joined: Vec<u8> = puts.into_values().flatten().collect();
    assert_eq!(joined, data);
    assert_eq!(h.mock.bad_auth.load(Ordering::SeqCst), 0);
    assert!(h.files().is_empty(), "left behind: {:?}", h.files());
}

#[tokio::test]
async fn empty_spool_is_one_empty_part() {
    let h = harness().await;
    h.mark_runner();
    let op = mkop("op1");
    let (_, sha) = h.write_spool("op1", 0);
    h.write_result("op1", &done_result("op1", 0, &sha));
    let ack = h.settle(&op).await;
    assert_eq!(ack.status, "DONE", "{:?}", ack.error);
    assert_eq!(h.mock.body("start")["parts"], 1);
    assert_eq!(h.mock.puts.lock().unwrap()[&1].len(), 0);
}

#[tokio::test]
async fn spool_mismatch_fails_before_any_upload() {
    let h = harness().await;
    h.mark_runner();
    let op = mkop("op1");
    let (_, _sha) = h.write_spool("op1", 4096);
    h.write_result("op1", &done_result("op1", 4096, &"0".repeat(64)));
    let ack = h.settle(&op).await;
    assert_eq!(ack.status, "FAILED");
    assert!(ack.error.unwrap().starts_with(E_INTEGRITY));
    assert!(h.mock.paths().is_empty());
    assert!(h.files().is_empty());

    // Malformed DONE results never start an upload either.
    let op2 = mkop("op2");
    let mut bad = done_result("op2", 1, "not-a-sha");
    h.write_result("op2", &bad);
    assert!(failed_code(h.exec.execute(&op2).await).starts_with(E_RUNNER));
    let op3 = mkop("op3");
    bad = done_result("op3", 1, &"a".repeat(64));
    bad.spool_file = Some("../etc/passwd".into());
    h.write_result("op3", &bad);
    assert!(failed_code(h.exec.execute(&op3).await).starts_with(E_RUNNER));
    assert!(h.mock.paths().is_empty());
}

#[tokio::test]
async fn upload_failure_aborts_and_never_leaks_the_signature() {
    let h = harness().await;
    h.mark_runner();
    h.mock.dead_s3.store(true, Ordering::SeqCst);
    let op = mkop("op1");
    let (_, sha) = h.write_spool("op1", 1024);
    h.write_result("op1", &done_result("op1", 1024, &sha));
    let ack = h.settle(&op).await;
    assert_eq!(ack.status, "FAILED");
    let error = ack.error.unwrap();
    assert!(error.starts_with(E_UPLOAD), "{error}");
    assert!(error.contains("part 1"), "{error}");
    assert!(!error.contains("SECRET"), "signature leaked: {error}");
    assert!(!error.contains("X-Amz"), "query leaked: {error}");
    let paths = h.mock.paths();
    assert_eq!(paths.first().map(String::as_str), Some("op1/start"));
    // Every attempt gets a fresh presigned URL.
    assert_eq!(
        paths.iter().filter(|p| p.as_str() == "op1/parts/1").count(),
        PART_ATTEMPTS as usize
    );
    assert_eq!(paths.last().map(String::as_str), Some("op1/abort"));
    assert!(!paths.iter().any(|p| p.ends_with("complete")));
    assert!(h.files().is_empty());
}

#[tokio::test]
async fn expired_ops_are_terminal_and_abort_running_uploads() {
    let h = harness().await;
    h.mark_runner();
    // Already past expiry: nothing is handed to the runner.
    let late = op_with("op0", payload(), Some(now_secs() - 1));
    match h.exec.execute(&late).await {
        VolumeBackupExecution::Terminal(ack) => assert_eq!(ack.status, "EXPIRED"),
        other => panic!("{other:?}"),
    }
    assert!(h.files().is_empty());

    // Expiry while the upload hangs: the task is dropped and the plane
    // upload aborted.
    h.mock.hang_s3.store(true, Ordering::SeqCst);
    let op = op_with("op1", payload(), Some(now_secs() + 2));
    let (_, sha) = h.write_spool("op1", 1024);
    h.write_result("op1", &done_result("op1", 1024, &sha));
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    let ack = h.settle(&op).await;
    assert_eq!(ack.status, "EXPIRED");
    h.wait_path("op1/abort").await;
    assert!(h.files().is_empty());
    h.reap_until_empty().await;
}

#[tokio::test]
async fn concurrent_uploads_are_bounded() {
    let h = harness().await;
    h.mark_runner();
    h.mock.hang_s3.store(true, Ordering::SeqCst);
    for i in 0..=MAX_UPLOADS {
        let id = format!("op{i}");
        let (_, sha) = h.write_spool(&id, 128);
        h.write_result(&id, &done_result(&id, 128, &sha));
        assert_eq!(
            h.exec.execute(&mkop(&id)).await,
            VolumeBackupExecution::Defer
        );
    }
    assert_eq!(h.exec.uploads.lock().unwrap().len(), MAX_UPLOADS);
    assert_eq!(h.exec.permits.available_permits(), 0);
    // The over-limit op keeps its result for a later pull.
    assert!(h
        .dir
        .join(format!("op{MAX_UPLOADS}{RESULT_SUFFIX}"))
        .exists());
}

#[tokio::test]
async fn empty_page_reaps_expired_uploads_and_frees_slots() {
    let h = harness().await;
    h.mark_runner();
    let deadline = now_secs() + 2;
    for i in 0..MAX_UPLOADS {
        let id = format!("op{i}");
        let (_, sha) = h.write_spool(&id, 128);
        h.write_result(&id, &done_result(&id, 128, &sha));
        let op = op_with(&id, payload(), Some(deadline));
        assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    }
    assert_eq!(h.exec.uploads.lock().unwrap().len(), MAX_UPLOADS);
    for i in 0..MAX_UPLOADS {
        h.wait_task_end(&format!("op{i}")).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;

    // The plane no longer returns either expired op. Maintenance still runs
    // before the empty page is handled, so both outcomes expire and are reaped.
    let mut seen = crate::execset::SeenSet::default();
    let mut executed = crate::execset::ExecutedSet::memory();
    assert_eq!(h.ops_tick(&mut seen, &mut executed).await.unwrap(), 0);
    assert!(h.exec.uploads.lock().unwrap().is_empty());
    assert_eq!(h.exec.permits.available_permits(), MAX_UPLOADS);
    assert!(h.files().is_empty(), "left behind: {:?}", h.files());

    // A later upload can start immediately; the two expired entries are gone.
    let (_, sha) = h.write_spool("newop", 128);
    h.write_result("newop", &done_result("newop", 128, &sha));
    let op = mkop("newop");
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    assert!(h.exec.uploads.lock().unwrap().contains_key("newop"));
    assert_eq!(h.settle(&op).await.status, "DONE");
}

#[tokio::test]
async fn expiry_mid_upload_is_reaped_without_redelivery() {
    let h = harness().await;
    h.mark_runner();
    h.mock.hang_s3.store(true, Ordering::SeqCst);
    let op = op_with("op1", payload(), Some(now_secs() + 2));
    let (_, sha) = h.write_spool("op1", 1024);
    h.write_result("op1", &done_result("op1", 1024, &sha));
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);

    tokio::time::sleep(Duration::from_secs(3)).await;
    // No redelivery of op1 happens here: maintenance alone must cancel the
    // task, abort the multipart upload and clean the runner files.
    h.exec.reap().await;
    h.wait_path("op1/abort").await;
    assert!(h.files().is_empty(), "left behind: {:?}", h.files());
    h.reap_until_empty().await;
}

#[tokio::test]
async fn expiry_abort_does_not_block_ops_maintenance() {
    let h = harness().await;
    h.mark_runner();
    h.mock.hang_s3.store(true, Ordering::SeqCst);
    h.mock.hang_abort.store(true, Ordering::SeqCst);
    let op = op_with("op1", payload(), Some(now_secs() + 2));
    let (_, sha) = h.write_spool("op1", 1024);
    h.write_result("op1", &done_result("op1", 1024, &sha));
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);

    tokio::time::sleep(Duration::from_secs(3)).await;
    let started = Instant::now();
    h.exec.reap().await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "expiry maintenance blocked on the plane abort: {:?}",
        started.elapsed()
    );
    assert!(h.files().is_empty(), "left behind: {:?}", h.files());

    // The best-effort plane abort is still issued, just outside the tick.
    h.wait_path("op1/abort").await;
}

#[tokio::test]
async fn expiry_after_completion_drops_the_expired_receipt_without_aborting() {
    let h = harness().await;
    h.mark_runner();
    let op = op_with("op1", payload(), Some(now_secs() + 2));
    let (_, sha) = h.write_spool("op1", 1024);
    h.write_result("op1", &done_result("op1", 1024, &sha));
    assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
    h.wait_task_end("op1").await;

    tokio::time::sleep(Duration::from_secs(3)).await;
    h.exec.reap().await;
    assert!(h.exec.uploads.lock().unwrap().is_empty());
    assert_eq!(h.exec.permits.available_permits(), MAX_UPLOADS);
    assert!(h.files().is_empty(), "left behind: {:?}", h.files());
    let paths = h.mock.paths();
    assert!(paths.iter().any(|p| p == "op1/complete"));
    assert!(!paths.iter().any(|p| p == "op1/abort"));
}

#[tokio::test]
async fn ack_failure_replays_stored_outcome_without_reuploading() {
    let h = harness().await;
    h.mark_runner();
    let op = op_with("op1", payload(), Some(now_secs() + 30));
    let (_, sha) = h.write_spool("op1", 1024);
    h.write_result("op1", &done_result("op1", 1024, &sha));
    h.enqueue_op(&op);
    let mut seen = crate::execset::SeenSet::default();
    let mut executed = crate::execset::ExecutedSet::memory();

    // First pull starts the upload and defers; second pull journals DONE but
    // the control-plane ack POST fails once.
    assert_eq!(h.ops_tick(&mut seen, &mut executed).await.unwrap(), 0);
    h.wait_task_end("op1").await;
    h.mock.fail_acks.store(1, Ordering::SeqCst);
    let error = h
        .ops_tick(&mut seen, &mut executed)
        .await
        .expect_err("the forced ack failure must surface");
    assert!(error.contains("ack status 500"), "{error}");
    assert!(executed.get("op1").is_some());
    assert!(
        h.exec.uploads.lock().unwrap().contains_key("op1"),
        "the outcome is still awaiting ack"
    );

    // The redelivery replays the journaled outcome. It does not enter the
    // executor again, so no second multipart upload starts.
    assert_eq!(h.ops_tick(&mut seen, &mut executed).await.unwrap(), 1);
    let paths = h.mock.paths();
    assert_eq!(
        paths.iter().filter(|p| p.as_str() == "op1/start").count(),
        1
    );
    assert_eq!(h.mock.puts.lock().unwrap().len(), 1);
    let bodies = h.mock.ack_bodies.lock().unwrap();
    assert_eq!(bodies.len(), 1);
    let acks = bodies[0]["acks"].as_array().unwrap();
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0]["seq"], 42);
    assert_eq!(acks[0]["status"], "DONE");
    drop(bodies);
    assert!(h.exec.uploads.lock().unwrap().is_empty());
    assert!(h.files().is_empty(), "left behind: {:?}", h.files());
}

#[tokio::test]
async fn finished_receipt_is_retained_until_ack() {
    let h = harness().await;
    h.mark_runner();
    let op = mkop("op1");
    let (_, sha) = h.write_spool("op1", 1024);
    h.write_result("op1", &done_result("op1", 1024, &sha));

    let mut ack = None;
    for _ in 0..400 {
        if let VolumeBackupExecution::Terminal(a) = h.exec.execute(&op).await {
            ack = Some(a);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ack = ack.expect("upload never finished");
    assert_eq!(ack.status, "DONE");

    // Terminal alone must not consume the receipt: the generic loop has not
    // journaled it yet. Re-executing the same redelivery returns the same
    // outcome instead of starting a second upload.
    assert!(h.exec.uploads.lock().unwrap().contains_key("op1"));
    assert!(!h.files().is_empty());
    match h.exec.execute(&op).await {
        VolumeBackupExecution::Terminal(again) => assert_eq!(again, ack),
        other => panic!("expected retained terminal outcome, got {other:?}"),
    }
    assert_eq!(
        h.mock
            .paths()
            .iter()
            .filter(|p| p.as_str() == "op1/start")
            .count(),
        1
    );

    h.exec.receipt_persisted("op1");
    assert!(h.files().is_empty(), "left behind: {:?}", h.files());
    assert!(
        h.exec.uploads.lock().unwrap().contains_key("op1"),
        "journaled but unacked outcome must still be retained"
    );
    match h.exec.execute(&op).await {
        VolumeBackupExecution::Terminal(again) => assert_eq!(again, ack),
        other => panic!("expected retained journaled outcome, got {other:?}"),
    }

    h.exec.receipt_acked("op1");
    assert!(h.exec.uploads.lock().unwrap().is_empty());
}

#[test]
fn receipt_persistence_cleans_files_even_without_in_memory_state() {
    let tmp = tempfile::tempdir().unwrap();
    let mock_plane = Arc::new(
        BackupPlane::new(
            "http://127.0.0.1:1",
            CELL,
            TOKEN.into(),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    let exec = VolumeBackupExecutor::new(tmp.path(), mock_plane).unwrap();
    let dir = tmp.path().join(DIR);
    std::fs::write(dir.join(format!("op1{RESULT_SUFFIX}")), b"{}").unwrap();
    std::fs::write(dir.join(format!("op1{SPOOL_SUFFIX}")), b"spool").unwrap();

    // This is the post-restart replay shape: the journal proves the receipt,
    // while the executor has no in-memory upload state for the op.
    exec.receipt_persisted("op1");
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

#[tokio::test]
async fn finished_outcomes_release_permits_for_a_third_upload() {
    let h = harness().await;
    h.mark_runner();
    let mut ops = Vec::new();
    for i in 0..MAX_UPLOADS {
        let id = format!("op{i}");
        let (_, sha) = h.write_spool(&id, 128);
        h.write_result(&id, &done_result(&id, 128, &sha));
        let op = mkop(&id);
        assert_eq!(h.exec.execute(&op).await, VolumeBackupExecution::Defer);
        ops.push(op);
    }
    for op in &ops {
        h.wait_task_end(&op.id).await;
    }
    // Both outcomes are still waiting for redelivery, but their tasks have
    // exited and therefore no longer hold either concurrency permit.
    assert_eq!(h.exec.permits.available_permits(), MAX_UPLOADS);

    let (_, sha) = h.write_spool("op2", 128);
    h.write_result("op2", &done_result("op2", 128, &sha));
    let third = mkop("op2");
    assert_eq!(h.exec.execute(&third).await, VolumeBackupExecution::Defer);
    {
        let uploads = h.exec.uploads.lock().unwrap();
        assert_eq!(uploads.len(), 3);
        assert!(uploads.contains_key("op2"));
        assert_eq!(
            uploads
                .values()
                .filter(|upload| matches!(upload.state, UploadState::Finished(_)))
                .count(),
            2
        );
    }

    for op in ops.iter().chain([&third]) {
        assert_eq!(h.settle(op).await.status, "DONE");
    }
    let paths = h.mock.paths();
    for id in ["op0", "op1", "op2"] {
        assert_eq!(
            paths
                .iter()
                .filter(|p| p.as_str() == &format!("{id}/start"))
                .count(),
            1,
            "{id} was uploaded more than once"
        );
    }
}

#[test]
fn volume_backup_metrics_are_exposed() {
    crate::metrics::volume_backup_slots(0.0, 0, 0);
    let rendered = crate::metrics::registry().render();
    for metric in [
        "of_cell_volume_backup_oldest_slot_age_seconds",
        "of_cell_volume_backup_running",
        "of_cell_volume_backup_awaiting_ack",
    ] {
        assert!(
            rendered.contains(&format!("# TYPE {metric} gauge")),
            "missing {metric}"
        );
    }
}

#[test]
fn redact_strips_secrets() {
    assert_eq!(
        redact("https://user:pw@bucket.s3.example.com/k/obj?X-Amz-Signature=abc&x=1#frag"),
        "https://bucket.s3.example.com/k/obj"
    );
    assert_eq!(redact("not a url ?sig=1"), "<invalid url>");
    let url =
        PresignedUrl(reqwest::Url::parse("https://s3.example.com/o?X-Amz-Signature=abc").unwrap());
    assert!(!format!("{url:?}").contains("abc"));
    assert!(!format!("{url}").contains("abc"));
}

#[test]
fn runner_deadline_keeps_a_quarter_up_to_an_hour() {
    let h = 3600 * 1000;
    assert_eq!(runner_deadline_ms(0, 6 * h), 5 * h);
    assert_eq!(runner_deadline_ms(0, 2 * h), 2 * h - h / 2);
    assert_eq!(runner_deadline_ms(10, 10), 10);
    assert_eq!(runner_deadline_ms(20, 10), 10);
}

#[test]
fn plane_rejects_bad_config() {
    assert!(BackupPlane::new(
        "not a url",
        CELL,
        "t".into(),
        Duration::from_secs(1),
        Duration::from_secs(1)
    )
    .is_err());
    assert!(BackupPlane::new(
        "http://x",
        "../c",
        "t".into(),
        Duration::from_secs(1),
        Duration::from_secs(1)
    )
    .is_err());
}
