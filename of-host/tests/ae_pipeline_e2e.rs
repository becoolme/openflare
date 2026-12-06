//! AE pipeline integration: spool JSONL (wire format) → flush → immutable
//! parquet part → object-store sync → DataFusion SQL query — one process,
//! three subsystems, byte-exact verification of the layout contract that
//! connects them (`ae/<seg>/<dataset>/dt=<day>/part-*.parquet`).

#![cfg(unix)]

use of_host::ae::{AeLimits, AeService};
use std::path::Path;
use std::sync::Arc;

fn wire_event(ts: &str, blob1: &str, double1: f64) -> String {
    let dataset_bytes: Vec<u8> = b"weather".to_vec();
    let blob_bytes: Vec<u8> = blob1.as_bytes().to_vec();
    serde_json::json!({
        "accountId": "1",
        "dataset": dataset_bytes,
        "schemaVersion": "0",
        "timestamp": ts,
        "double1": double1,
        "blob1": blob_bytes,
    })
    .to_string()
}

#[tokio::test]
async fn spool_to_queryable_object_store() {
    let work = tempfile::tempdir().unwrap();
    let data_root = work.path().join("ae");
    let svc = AeService::new(
        None,
        data_root.clone(),
        AeLimits {
            max_body_bytes: 64 * 1024,
            max_spool_bytes: 16 * 1024 * 1024,
            flush_interval: std::time::Duration::from_millis(150),
        },
    )
    .expect("ae service");
    let svc = Arc::new(svc);

    // Spool three events in the exact capnp-JSON wire shape, across two
    // blob1 groups so the aggregation has something to prove.
    let tenant = "team-e2e";
    let seg = of_securefs::segment_encode(tenant);
    let spool_dir = data_root.join("spool").join(&seg);
    std::fs::create_dir_all(&spool_dir).unwrap();
    let lines = [
        wire_event("1700000000000000000", "alpha", 1.0),
        wire_event("1700000001000000000", "beta", 2.0),
        wire_event("1700000002000000000", "alpha", 3.0),
    ];
    std::fs::write(spool_dir.join("weather.jsonl"), lines.join("\n") + "\n").unwrap();

    // Flush: run the real loop briefly, then shut it down (final pass
    // guaranteed on shutdown).
    let (tx, rx) = tokio::sync::watch::channel(false);
    let handle = svc.spawn_flush(rx);
    let out_dir = data_root.join("out").join(&seg).join("weather");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let has_part = out_dir
            .read_dir()
            .map(|mut days| {
                days.any(|d| {
                    d.ok()
                        .map(|d| {
                            d.path()
                                .read_dir()
                                .map(|mut r| {
                                    r.any(|p| {
                                        p.ok()
                                            .map(|p| {
                                                p.file_name()
                                                    .to_string_lossy()
                                                    .ends_with(".parquet")
                                            })
                                            .unwrap_or(false)
                                    })
                                })
                                .unwrap_or(false)
                        })
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        if has_part || std::time::Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tx.send(true).unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), handle).await;
    assert!(out_dir.exists(), "flush produced no day partition");

    // Sync: fs object store stands in for s3 (same key semantics).
    let store_root = tempfile::tempdir().unwrap();
    let store: Arc<dyn of_objstore::ObjectStore> =
        Arc::new(of_objstore::FsStore::new(store_root.path().to_path_buf()).unwrap());
    let mut sync = of_host::ae_sync::AeSync::new(store.clone(), &data_root);
    let (uploaded, errors, scanned) = of_host::ae_sync::sync_pass(&mut sync).await;
    assert_eq!(errors, 0, "sync errors");
    assert!(uploaded >= 1, "nothing uploaded (scanned {scanned})");
    // Key layout: ae/<seg>/<dataset>/dt=<day>/part-*.parquet — the exact
    // contract the query path registers.
    let mut part_keys = Vec::new();
    for e in std::fs::read_dir(store_root.path().join("ae").join(&seg).join("weather"))
        .expect("synced dataset prefix exists")
        .flatten()
    {
        let day = e.file_name().to_string_lossy().to_string();
        assert!(day.starts_with("dt="), "unexpected layout segment {day}");
        for p in std::fs::read_dir(e.path()).unwrap().flatten() {
            part_keys.push(format!("{day}/{}", p.file_name().to_string_lossy()));
        }
    }
    assert!(!part_keys.is_empty(), "no part files in the store");

    // Query: full-fidelity aggregation over the synced copy.
    let out = cell_controller::ae_query::run_query(
        store,
        tenant,
        "weather",
        "SELECT blob1, sum(double1) AS total, count(*) AS n FROM weather GROUP BY 1 ORDER BY 1",
    )
    .await
    .expect("query over synced parts");
    assert_eq!(out.rows, 2);
    let rows: serde_json::Value = serde_json::from_str(&out.rows_json).unwrap();
    assert_eq!(rows[0]["blob1"], "alpha");
    assert_eq!(rows[0]["total"], 4.0);
    assert_eq!(rows[0]["n"], 2);
    assert_eq!(rows[1]["blob1"], "beta");
    assert_eq!(rows[1]["total"], 2.0);
}
