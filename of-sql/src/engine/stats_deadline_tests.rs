use super::*;

#[test]
fn failed_begin_does_not_leave_an_expired_progress_handler() {
    let tmp = tempfile::tempdir().unwrap();
    let engine =
        RusqliteEngine::open_file(&tmp.path().join("deadline.sqlite"), "deadline-test").unwrap();
    let mut inner = engine.inner.lock().unwrap();
    inner.conn.execute_batch("BEGIN").unwrap();
    {
        let guard = DeadlineGuard::new(&mut inner, Instant::now());
        assert!(guard.0.conn.transaction().is_err());
    }
    inner.conn.execute_batch("ROLLBACK").unwrap();
    // Execute more than one progress interval on the same connection.
    let count: i64 = inner.conn.query_row(
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<20000) SELECT count(*) FROM n",
        [],
        |row| row.get(0),
    ).unwrap();
    assert_eq!(count, 20000);
}

/// Issue #999: the bounded stats path must fail fast on an expired
/// deadline instead of waiting on the engine mutex unboundedly.
#[test]
fn stats_sync_until_rejects_an_expired_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let e =
        RusqliteEngine::open_file(&tmp.path().join("stats.sqlite"), "stats-deadline-test").unwrap();
    assert!(matches!(
        e.stats_sync_until(Some(std::time::Instant::now())),
        Err(EngineError::DeadlineExceeded)
    ));
    assert!(e
        .stats_sync_until(Some(
            std::time::Instant::now() + std::time::Duration::from_secs(5)
        ))
        .is_ok());
    assert!(e.stats_sync().is_ok());
}
