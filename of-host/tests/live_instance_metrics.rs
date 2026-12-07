use of_host::instance_stats::{decode_engine_state, workflow_state, WorkflowStateCounts};
use serde_json::Value;
#[test]
fn definition_driven_engine_state_decoder() {
    let defs: Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-live-metrics.v1.json"
    ))
    .unwrap();
    for case in defs["cases"].as_array().unwrap() {
        let bytes = hex::decode(case["hex"].as_str().unwrap()).unwrap();
        let result = decode_engine_state(&bytes);
        if case["reject"] == true {
            assert!(result.is_err(), "{}", case["id"]);
            continue;
        }
        let state = result.unwrap();
        assert_eq!(state as u64, case["state"].as_u64().unwrap());
        let mut counts = WorkflowStateCounts::default();
        counts.observe(state);
        assert_eq!(
            serde_json::to_value(counts).unwrap(),
            case["counts"],
            "{}",
            case["id"]
        );
    }
}
#[test]
fn workflow_state_reads_committed_wal_and_excludes_deleted_instances() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("state.sqlite");
    let mut db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE TABLE _cf_KV(key TEXT PRIMARY KEY,value BLOB);",
    )
    .unwrap();
    assert_eq!(workflow_state(&path).unwrap(), None);
    db.execute("INSERT INTO _cf_KV VALUES('INSTANCE_METADATA',X'00')", [])
        .unwrap();
    assert_eq!(workflow_state(&path).unwrap(), Some(0));
    db.execute(
        "INSERT INTO _cf_KV VALUES('ENGINE_STATUS',?1)",
        [vec![255, 15, 73, 10]],
    )
    .unwrap();
    assert_eq!(workflow_state(&path).unwrap(), Some(5));
    let tx = db.transaction().unwrap();
    tx.execute(
        "UPDATE _cf_KV SET value=?1 WHERE key='ENGINE_STATUS'",
        [vec![255, 15, 73, 6]],
    )
    .unwrap();
    assert_eq!(workflow_state(&path).unwrap(), Some(5));
    tx.commit().unwrap();
    assert_eq!(workflow_state(&path).unwrap(), Some(3));
    drop(db);
    assert_eq!(workflow_state(&path).unwrap(), Some(3));
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("DELETE FROM _cf_KV WHERE key='INSTANCE_METADATA'", [])
        .unwrap();
    assert_eq!(workflow_state(&path).unwrap(), None);
    db.execute("INSERT INTO _cf_KV VALUES('INSTANCE_METADATA',X'00')", [])
        .unwrap();
    db.execute(
        "UPDATE _cf_KV SET value=X'ff104900' WHERE key='ENGINE_STATUS'",
        [],
    )
    .unwrap();
    assert!(workflow_state(&path).is_err());
}
#[test]
#[cfg(target_os = "linux")]
fn active_instances_follow_actual_open_handles_not_persisted_file_count() {
    use of_host::instance_stats::active_instances;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let path = root.join(format!("{}.sqlite", "a".repeat(64)));
    std::fs::write(&path, []).unwrap();
    assert_eq!(
        active_instances(std::process::id(), &root).unwrap(),
        Some(0)
    );
    let a = std::fs::File::open(&path).unwrap();
    let b = std::fs::File::open(&path).unwrap();
    let side = std::fs::File::create(path.with_extension("sqlite-wal")).unwrap();
    assert_eq!(
        active_instances(std::process::id(), &root).unwrap(),
        Some(1)
    );
    drop(a);
    assert_eq!(
        active_instances(std::process::id(), &root).unwrap(),
        Some(1)
    );
    drop(b);
    drop(side);
    assert_eq!(
        active_instances(std::process::id(), &root).unwrap(),
        Some(0)
    );
    assert_eq!(active_instances(0, &root).unwrap(), Some(0));
}
