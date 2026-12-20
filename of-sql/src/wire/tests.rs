use super::*;

fn stmt(sql: &str) -> SqlStmt {
    SqlStmt {
        sql: sql.to_string(),
        params: None,
    }
}

/// The exec() happy path: workerd's line-split fragments reassemble
/// into the exact original multi-statement text.
#[test]
fn execute_batch_reassembles_line_fragments() {
    let fragments = vec![
        stmt("CREATE TABLE IF NOT EXISTS entries ("),
        stmt("  id INTEGER PRIMARY KEY,"),
        stmt("  name TEXT"),
        stmt(");"),
        stmt("CREATE INDEX IF NOT EXISTS idx ON entries (id);"),
    ];
    let out = reassemble_execute_batch(fragments)
        .ok()
        .expect("reassemble");
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].sql,
        "CREATE TABLE IF NOT EXISTS entries (\n  id INTEGER PRIMARY KEY,\n  name TEXT\n);\nCREATE INDEX IF NOT EXISTS idx ON entries (id);"
    );
    assert!(out[0].params.is_none());
}

/// Single-entry batches pass through untouched — a one-line exec()
/// text must not gain or lose anything.
#[test]
fn execute_batch_single_entry_passthrough() {
    let out = reassemble_execute_batch(vec![stmt("select 1; select 2;")])
        .ok()
        .expect("reassemble");
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].sql, "select 1; select 2;");
}

/// Params in an /execute batch are outside the exec() contract —
/// fail closed rather than drop the bindings by reassembly.
#[test]
fn execute_batch_with_params_fails_closed() {
    let mut parameterized = stmt("select ?");
    parameterized.params = Some(vec![]);
    // Empty params array is tolerable shape; non-empty is the violation.
    let mut bad = stmt("select ?");
    bad.params = Some(vec![crate::engine::SqlValue::Null]);
    assert!(reassemble_execute_batch(vec![stmt("select 1"), bad]).is_err());
    // The parameterized single entry never reaches reassembly semantics.
    assert!(reassemble_execute_batch(vec![parameterized]).is_ok());
}

fn running_job(
    jobs: &Arc<
        std::sync::Mutex<std::collections::HashMap<(String, &'static str, String), TransferJob>>,
    >,
    key: &(String, &'static str, String),
    spool_path: std::path::PathBuf,
) {
    jobs.lock().unwrap().insert(
        key.clone(),
        TransferJob {
            status: TransferStatus::Running,
            fingerprint: "fp".into(),
            tenant: "tenant".into(),
            charge_bytes: 10,
            spool_path,
            terminal_at: None,
        },
    );
}

/// Issue #1001: a transfer guard dropped without `finish` (the panic
/// path) must terminally fail the job and remove stranded spool files,
/// instead of leaking `Running` against the job/byte caps.
#[test]
fn transfer_guard_drop_fails_unfinished_job_and_cleans_spool() {
    let dir = tempfile::TempDir::new().unwrap();
    let part = dir.path().join("job1.export.sql.part");
    let fin = dir.path().join("job1.export.sql");
    std::fs::write(&part, b"partial").unwrap();
    std::fs::write(&fin, b"final").unwrap();
    let jobs = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let key = ("db".to_string(), "export", "job1".to_string());
    running_job(&jobs, &key, fin.clone());
    {
        let _guard =
            TransferFinishGuard::new(jobs.clone(), key.clone(), vec![part.clone(), fin.clone()]);
        // No finish: this is exactly the state a panicking closure drops in.
    }
    let map = jobs.lock().unwrap();
    let job = &map[&key];
    assert!(matches!(&job.status, TransferStatus::Failed(msg) if msg.contains("panicked")));
    assert!(
        job.terminal_at.is_some(),
        "terminal jobs are evictable again"
    );
    assert_eq!(job.charge_bytes, 0);
    assert!(
        !part.exists() && !fin.exists(),
        "stranded spool must be removed"
    );
}

/// The normal path keeps its artifact: a finished guard changes nothing
/// on drop.
#[test]
fn transfer_guard_finished_job_keeps_artifact() {
    let dir = tempfile::TempDir::new().unwrap();
    let fin = dir.path().join("job2.export.sql");
    std::fs::write(&fin, b"final").unwrap();
    let jobs = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let key = ("db".to_string(), "export", "job2".to_string());
    running_job(&jobs, &key, fin.clone());
    {
        let mut guard = TransferFinishGuard::new(jobs.clone(), key.clone(), vec![fin.clone()]);
        guard.finish(TransferStatus::Done(json!({"bytes": 5})));
    }
    let map = jobs.lock().unwrap();
    assert!(matches!(map[&key].status, TransferStatus::Done(_)));
    assert!(
        fin.exists(),
        "finished export artifact must be kept for download"
    );
}

/// Issue #1001: a time-travel guard dropped unfinished must record a
/// terminal failure instead of leaving the status `Running` forever;
/// a finished guard leaves the recorded outcome alone.
#[test]
fn tt_guard_drop_fails_unfinished_restore() {
    let dir = tempfile::TempDir::new().unwrap();
    let registry = Arc::new(EngineRegistry::new(dir.path().join("dbs")));
    let tt_status = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let key = ("db".to_string(), "restore1".to_string());
    tt_status
        .lock()
        .unwrap()
        .insert(key.clone(), TtStatus::Running);
    {
        let _guard = TtRestoreGuard {
            registry: registry.clone(),
            db: "db".into(),
            tt_status: tt_status.clone(),
            rid: "restore1".into(),
            finished: false,
        };
    }
    let map = tt_status.lock().unwrap();
    assert!(matches!(&map[&key], TtStatus::Failed(msg) if msg.contains("panicked")));

    // Finished: a recorded Done survives the drop.
    drop(map);
    tt_status
        .lock()
        .unwrap()
        .insert(key.clone(), TtStatus::Done(json!({"ok": true})));
    {
        let mut guard = TtRestoreGuard {
            registry,
            db: "db".into(),
            tt_status: tt_status.clone(),
            rid: "restore1".into(),
            finished: false,
        };
        guard.finish();
    }
    let map = tt_status.lock().unwrap();
    assert!(matches!(map[&key], TtStatus::Done(_)));
}
