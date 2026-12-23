//! A large DO class through an unclean and a clean restart with a real
//! workerd (opencounter outage, 2026-12-23).

use super::*;

fn tenant_counter(name: &str) -> u64 {
    let prefix = format!("{name}{{tenant=\"t1\"}} ");
    of_host::metrics::registry()
        .render()
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()).map(str::to_owned))
        .map_or(0, |v| v.trim().parse::<f64>().unwrap() as u64)
}

/// The largest database under `dir` — the class's DO storage.
fn largest_sqlite(dir: &Path) -> PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "sqlite"))
        .max_by_key(|p| std::fs::metadata(p).unwrap().len())
        .unwrap_or_else(|| panic!("no database in {}", dir.display()))
}

/// Grow a stopped DO's database to about `mb` MiB, in bounded
/// transactions so the WAL never holds more than one batch. A quarter
/// is small rows under two secondary indexes with random keys, the
/// shape of a counter-style DO: `integrity_check` looks every row up
/// in every index, which is what made the cold scan take minutes. The
/// rest is incompressible blobs. Returns (blob rows, indexed rows).
fn grow_sqlite(db: &Path, mb: u64) -> (u64, u64) {
    let c = rusqlite::Connection::open(db).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    c.execute_batch(
        "PRAGMA cache_size = -262144;
         CREATE TABLE IF NOT EXISTS of_ci_bulk(id INTEGER PRIMARY KEY, b BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS of_ci_idx(id INTEGER PRIMARY KEY, k INTEGER NOT NULL, v TEXT NOT NULL);
         CREATE INDEX IF NOT EXISTS of_ci_idx_k ON of_ci_idx(k);
         CREATE INDEX IF NOT EXISTS of_ci_idx_v ON of_ci_idx(v);",
    )
    .unwrap();
    // ~100 bytes per row across the table and both indexes.
    let mut idx_left = (mb / 4) * 10_000;
    while idx_left > 0 {
        let n = idx_left.min(250_000);
        c.execute_batch("BEGIN").unwrap();
        c.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1) \
             INSERT INTO of_ci_idx(k, v) SELECT random(), hex(randomblob(8)) FROM n",
            [n as i64],
        )
        .unwrap();
        c.execute_batch("COMMIT").unwrap();
        idx_left -= n;
    }
    let mut left = mb - mb / 4;
    while left > 0 {
        let n = left.min(64);
        c.execute_batch("BEGIN").unwrap();
        c.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1) \
             INSERT INTO of_ci_bulk(b) SELECT randomblob(1048576) FROM n",
            [n as i64],
        )
        .unwrap();
        c.execute_batch("COMMIT").unwrap();
        left -= n;
    }
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    drop(c);
    bulk_rows(db)
}

fn bulk_rows(db: &Path) -> (u64, u64) {
    let c = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    let count = |t: &str| -> u64 {
        let n: i64 = c
            .query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))
            .unwrap();
        n as u64
    };
    (count("of_ci_bulk"), count("of_ci_idx"))
}

/// Flush `p` and evict it from the page cache (GNU dd, best effort), so
/// the restart reads the class from disk like a host that just booted.
/// A scan right after the write otherwise runs from memory and hides
/// the cost (1.7 s here, against 76-94 s cold in production).
fn drop_page_cache(p: &Path) -> bool {
    std::fs::File::open(p).unwrap().sync_all().unwrap();
    std::process::Command::new("dd")
        .arg(format!("if={}", p.display()))
        .args(["iflag=nocache", "count=0", "status=none"])
        .status()
        .is_ok_and(|s| s.success())
}

/// Test params whose stops can end cleanly under CI load. The shared
/// 200 ms kill grace SIGKILLs a workerd that is slow to exit while other
/// tests run, and a killed generation rightly writes no clean-exit proof.
fn graceful_params() -> of_host::supervisor::SupervisorParams {
    let mut p = test_params();
    p.kill_grace = Duration::from_secs(60);
    p
}

async fn wait_complete(port: u16, inst: &str, within: Duration) {
    let t0 = std::time::Instant::now();
    loop {
        let (_, _, body) = http_get(
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            "wf.test",
            &format!("/status?id={inst}"),
            &[],
        )
        .await;
        if body.contains("\"status\":\"complete\"") {
            assert!(
                body.contains("\"output\":\"a-b-done\""),
                "output wrong: {body}"
            );
            return;
        }
        assert!(!body.contains("errored"), "{inst}: {body}");
        assert!(t0.elapsed() < within, "{inst} not complete: {body}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// opencounter outage (2026-12-23): a host upgrade restarted a tenant
/// whose DO class held ~1.6 GiB of SQLite. The old host wrote no
/// clean-exit proof, so the new one scanned the class in full; the cold
/// scan took ~90 s, past the pipeline's 30 s total budget, and the claim
/// gate refused the whole tenant (503 for ~4 minutes) until a retry ran
/// on a warm page cache.
///
/// One large class (`OF_LARGE_DO_MB`, default 2048) through both restart
/// paths with a real workerd:
/// 1. no proof (pre-proof host or crash), page cache dropped → full
///    check that outlasts a deliberately tiny total budget; the tenant
///    must come up on the first attempt, within a bound that the
///    unbounded `integrity_check` of a cold class does not meet, with
///    every row intact;
/// 2. graceful restart → proof → no scan; the tenant must be serving
///    again within seconds regardless of the class size.
const UNCLEAN_READY_BOUND: Duration = Duration::from_secs(45);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn large_do_restart_comes_back_quickly() {
    init_logs();
    let bin = std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset");
    assert!(Path::new(&bin).exists(), "OF_WORKERD_BIN missing: {bin}");
    let _wd_guard = WORKERD_TEST_LOCK.lock().await;
    let size_mb: u64 = std::env::var("OF_LARGE_DO_MB")
        .ok()
        .map(|v| v.parse().expect("OF_LARGE_DO_MB"))
        .unwrap_or(2048);

    let fx = Fixture::new();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let r1 = render_wf_spec(&fx, 1, WF_MODULE, "2026-09-08");
    let tenant_dir = r1.tenant_dir.clone();
    let clean_marker = tenant_dir.join(WORKER_ID).join(format!(
        "{WF_UKEY}{}",
        of_host::do_placement::CLEAN_EXIT_SUFFIX
    ));
    let engine_dir = tenant_dir.join(WORKER_ID).join(WF_UKEY);
    let snap_tmp = fx.dir.path().join("snap-tmp");

    // --- gen 1: a finished instance + a committed baseline ---
    let plc_a = holder("big-a", store.clone());
    let h1 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r1.spec,
        deps(store.clone(), plc_a.clone(), &snap_tmp),
        graceful_params(),
    );
    let rt1 = h1.runtime();
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(20)).await;
    let port = worker_port(&rt1);
    let (st, _, body) = http_get(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        "wf.test",
        "/create",
        &[],
    )
    .await;
    assert_eq!(st, 200, "create failed: {body}");
    let inst = body
        .split("\"id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("instance id")
        .to_string();
    wait_complete(port, &inst, Duration::from_secs(30)).await;
    let scope = of_host::do_placement::PlacementScope {
        tenant: "t1".into(),
        worker: WORKER_ID.into(),
        class_key: WF_UKEY.into(),
        class_dir: engine_dir.clone(),
    };
    let epoch = plc_a.record(&scope).unwrap().expect("gen-1 lease").epoch;
    of_host::do_snapshot::upload_snapshot(
        &store,
        &plc_a,
        &scope,
        of_host::do_placement::PlacementEpoch(epoch),
        1,
        &fx.dir.path().join("baseline-tmp"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .expect("baseline snapshot");
    h1.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(90)).await;
    h1.join().await;

    // The class grows far past its snapshot, as a busy DO does between
    // periodic snapshots.
    let db = largest_sqlite(&engine_dir);
    let t_grow = std::time::Instant::now();
    let rows = grow_sqlite(&db, size_mb);
    let db_len = std::fs::metadata(&db).unwrap().len();
    eprintln!(
        "grew {} to {} MiB ({rows:?} blob/indexed rows) in {:?}",
        db.display(),
        db_len >> 20,
        t_grow.elapsed()
    );
    assert!(
        db_len >= (size_mb << 20) * 9 / 10,
        "database only {db_len} bytes"
    );

    // --- gen 2: no proof → full content scan ---
    assert!(clean_marker.exists(), "clean stop wrote no proof");
    std::fs::remove_file(&clean_marker).unwrap();
    let mut tight = graceful_params();
    tight.do_pipeline.total_budget = Duration::from_secs(1);
    let budget = tight.do_pipeline.total_budget;
    let skipped_before = scans_skipped();
    let newer_before = tenant_counter("of_host_do_restore_local_newer_total");
    let unfinished_before = tenant_counter("of_host_do_restore_integrity_unfinished_total");
    let cold = drop_page_cache(&db);
    eprintln!("page cache dropped before the unclean restart: {cold}");
    let plc_b = holder("big-b", store.clone());
    let r2 = render_wf_spec(&fx, 2, WF_MODULE, "2026-09-08");
    let t0 = std::time::Instant::now();
    let h2 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r2.spec,
        deps(store.clone(), plc_b.clone(), &snap_tmp),
        tight,
    );
    let rt2 = h2.runtime();
    // Before the fix this never became Ready: every attempt's scan
    // spent the budget and the claim gate refused the tenant.
    wait_state(&rt2, TenantState::Ready, Duration::from_secs(600)).await;
    let scanned_launch = t0.elapsed();
    let unfinished =
        tenant_counter("of_host_do_restore_integrity_unfinished_total") - unfinished_before;
    eprintln!(
        "unclean restart (full check of {size_mb} MiB, cold={cold}) Ready in \
         {scanned_launch:?}; integrity_check cut off for {unfinished} database(s)"
    );
    assert_eq!(
        tenant_counter("of_host_do_restore_local_newer_total") - newer_before,
        1,
        "the proof-less restart must scan the class and keep it"
    );
    assert_eq!(
        scans_skipped(),
        skipped_before,
        "nothing may skip the scan here"
    );
    assert!(
        scanned_launch > budget,
        "the scan finished inside the {budget:?} budget, so this run no longer \
         reproduces the outage; raise OF_LARGE_DO_MB"
    );
    // `quick_check` reads the class once; `integrity_check` stops after
    // its 5 s budget. Unbounded, the cold check took 76-94 s.
    assert!(
        scanned_launch < UNCLEAN_READY_BOUND,
        "unclean restart of a {size_mb} MiB class took {scanned_launch:?}"
    );
    let port = worker_port(&rt2);
    wait_complete(port, &inst, Duration::from_secs(30)).await;
    h2.send(SupervisorCmd::Stop).await;
    wait_state(&rt2, TenantState::Stopped, Duration::from_secs(90)).await;
    h2.join().await;

    // --- gen 3: graceful restart → proof → no scan ---
    assert!(clean_marker.exists(), "clean stop wrote no proof");
    let plc_c = holder("big-c", store.clone());
    let r3 = render_wf_spec(&fx, 3, WF_MODULE, "2026-09-08");
    let t0 = std::time::Instant::now();
    let h3 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r3.spec,
        deps(store.clone(), plc_c.clone(), &snap_tmp),
        graceful_params(),
    );
    let rt3 = h3.runtime();
    wait_state(&rt3, TenantState::Ready, Duration::from_secs(20)).await;
    let clean_launch = t0.elapsed();
    eprintln!("clean restart of a {size_mb} MiB class Ready in {clean_launch:?}");
    assert_eq!(
        scans_skipped() - skipped_before,
        1,
        "a graceful restart must skip the content scan"
    );
    assert!(
        clean_launch < Duration::from_secs(10),
        "graceful restart of a large class took {clean_launch:?}"
    );
    assert!(
        !clean_marker.exists(),
        "the one-shot proof survived the launch"
    );
    wait_complete(worker_port(&rt3), &inst, Duration::from_secs(30)).await;
    h3.send(SupervisorCmd::Stop).await;
    wait_state(&rt3, TenantState::Stopped, Duration::from_secs(90)).await;
    h3.join().await;

    assert_eq!(bulk_rows(&db), rows, "rows lost across the restarts");
    assert_databases_sound(&engine_dir, "after the large-class restarts");
}
