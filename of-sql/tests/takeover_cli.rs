//! CLI smoke: `of-sql takeover` against a real fs persistence root, with no
//! follower and without waiting for the lost writer's lease to expire.

use of_objstore::{FsStore, ObjectStore};
use of_sql::clock::TestClock;
use of_sql::engine::{EngineRegistry, PersisterPair, ResultsFormat, SqlStmt, TxnCtx};
use of_sql::paths::queue_root_for;
use of_sql::paths::ResourceKind::D1;
use of_sql::persist::{PersistConfig, Persister};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DB: &str = "abcdefghijklmnopqrstuvwxyz";

fn write(e: &of_sql::engine::RusqliteEngine, sql: &str) {
    e.query_batch_sync(
        &[SqlStmt {
            sql: sql.into(),
            params: None,
        }],
        &TxnCtx {
            epoch: 1,
            deadline: Instant::now() + Duration::from_secs(30),
            dedup: None,
            query_source: of_sql::qstats::QuerySource::Worker,
        },
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
}

fn secret(path: &std::path::Path) {
    std::fs::write(
        path,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn cli_takeover_uses_the_object_store_without_a_follower() {
    let tmp = tempfile::tempdir().unwrap();
    let persist_root = tmp.path().join("persist");
    let old_root = tmp.path().join("writer-a-dbs");
    let new_root = tmp.path().join("writer-b-dbs");
    std::fs::create_dir_all(&persist_root).unwrap();
    std::fs::create_dir_all(&old_root).unwrap();
    std::fs::create_dir_all(&new_root).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(FsStore::new(persist_root.clone()).unwrap());
    let clock = Arc::new(TestClock::new(1_000_000));
    let cfg = PersistConfig {
        lease_ms: 60_000,
        clock_skew_margin_ms: 500,
        holder: "writer-a".into(),
        checkpoint_every_commits: 0,
        retention_ms: 60_000,
        snapshot_max_bytes: 1 << 30,
    };
    let d1 = Arc::new(Persister::new(
        store.clone(),
        cfg.clone(),
        clock.clone(),
        old_root.clone(),
        D1,
    ));
    let queue = Arc::new(Persister::new(
        store.clone(),
        cfg.clone(),
        clock.clone(),
        queue_root_for(&old_root),
        of_sql::paths::ResourceKind::Queue,
    ));
    let k2 = Arc::new(Persister::new(
        store,
        cfg,
        clock,
        of_sql::paths::k2_root_for(&old_root),
        of_sql::paths::ResourceKind::K2,
    ));
    let reg = EngineRegistry::new(old_root).with_persisters(PersisterPair { d1, queue, k2 });
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)");
    write(&e, "INSERT INTO t VALUES (1)");
    // Stop A without releasing its lease and without creating any follower.
    drop(e);
    drop(reg);

    let bookmark = tmp.path().join("bookmark-secret");
    let auth = tmp.path().join("auth-secret");
    secret(&bookmark);
    secret(&auth);
    let config = tmp.path().join("writer.toml");
    std::fs::write(
        &config,
        format!(
            r#"
dbRoot = "{new_root}"
listenTcp = "127.0.0.1:0"
bookmarkSecretFile = "{bookmark}"
authSecretFile = "{auth}"

[persistence]
backend = "fs"
allowSameDeviceDurability = true
holder = "writer-b"

[persistence.fs]
root = "{persist_root}"
"#,
            new_root = new_root.display(),
            bookmark = bookmark.display(),
            auth = auth.display(),
            persist_root = persist_root.display(),
        ),
    )
    .unwrap();

    let stale = std::process::Command::new(env!("CARGO_BIN_EXE_of-sql"))
        .args([
            "takeover",
            "--config",
            config.to_str().unwrap(),
            "--database",
            DB,
            "--expect-epoch",
            "0",
            "--json",
        ])
        .output()
        .expect("run stale of-sql takeover");
    assert!(
        !stale.status.success(),
        "stale --expect-epoch unexpectedly succeeded: {}",
        String::from_utf8_lossy(&stale.stdout)
    );

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_of-sql"))
        .args([
            "takeover",
            "--config",
            config.to_str().unwrap(),
            "--database",
            DB,
            "--expect-epoch",
            "1",
            "--json",
        ])
        .output()
        .expect("run of-sql takeover");
    assert!(
        out.status.success(),
        "status {:?}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["takeover"]["epoch"], 2);
    assert_eq!(v["takeover"]["lsn"], 2);
    assert_eq!(v["takeover"]["resumed"], false);
    assert_eq!(v["released"], true);

    let db_file = of_sql::paths::derive_db_file(&new_root, DB).unwrap();
    let conn = rusqlite::Connection::open(db_file).unwrap();
    let count: i64 = conn
        .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}
