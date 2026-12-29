//! RV-R68: cross-language wire contract fixtures -- the cell side's real output.
//!
//! Every fixture is REAL serialization (serde output / the real whitelist /
//! the real normalize_execute_body), not a hand-written object:
//! - `cell-op-ack-*.json`: serde_json output of `CellOpAck` --
//!   `Option::None` for `result`/`error` must be omitted (never null);
//! - `cell-op-ack-done-legacy-null.json`: the real on-the-wire shape of an old cell
//!   (serde output before the fix); the control plane must still accept it during a rolling upgrade;
//! - `d1-ack-*.json`: the committed `d1-wire-*.json` (real of-sql
//!   output) normalized by `normalize_execute_body` and wrapped into the
//!   appropriate op-ack type (`CellOpAck`, or `D1OpAck` for the legacy shape);
//! - `wf-ack-*.json`: the real normalization of facade results by `whitelist()`;
//! - `desired-ack-partial.json`: the real serialization of `AckReport`
//!   (PARTIAL + bounded reason + capabilities).
//!
//! `UPDATE_FIXTURES=1` rewrites `server/src/test/fixtures/of-wire/`;
//! otherwise values are compared against the committed fixtures. `d1-ack-*` depends on `d1-wire-*`
//! being generated first (`UPDATE_FIXTURES=1 cargo test -p of-sql`).

use cell_controller::ack::{AckCapabilities, AckReport, AckStatus};
use cell_controller::d1ops::{normalize_execute_body, D1OpAck};
use cell_controller::execset::CellOpAck;
use cell_controller::wfops::whitelist;
use chrono::{TimeZone, Utc};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/of-wire")
}

fn check(name: &str, actual: Value) {
    let path = fixture_dir().join(name);
    if std::env::var("UPDATE_FIXTURES").is_ok() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&actual).unwrap()),
        )
        .unwrap();
        return;
    }
    let committed: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|_| {
            panic!("fixture {name} missing — run UPDATE_FIXTURES=1 (of-sql first)")
        }))
        .unwrap();
    assert_eq!(committed, actual, "wire fixture {name} drifted");
}

fn contract_fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../contract/fixtures")
}

fn check_contract(name: &str, actual: Value) {
    let path = contract_fixture_dir().join(name);
    if std::env::var("UPDATE_FIXTURES").is_ok() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&actual).unwrap()),
        )
        .unwrap();
        return;
    }
    let committed: Value = serde_json::from_str(
        &std::fs::read_to_string(&path)
            .unwrap_or_else(|_| panic!("contract fixture {name} missing - run UPDATE_FIXTURES=1")),
    )
    .unwrap();
    assert_eq!(committed, actual, "contract fixture {name} drifted");
}

fn read_committed(name: &str) -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(fixture_dir().join(name)).unwrap_or_else(|_| {
            panic!("fixture {name} missing — first run UPDATE_FIXTURES=1 cargo test -p of-sql")
        }),
    )
    .unwrap()
}

/// The serde output of `CellOpAck` = a single entry of the cell's real POST body.
fn ack(seq: i64, status: &'static str, result: Option<Value>, error: Option<String>) -> Value {
    serde_json::to_value(CellOpAck {
        bookmark: None,
        seq,
        status,
        result,
        error,
    })
    .unwrap()
}

#[test]
fn cell_op_ack_fixtures() {
    // DONE: result has a value, error omitted -- "error":null is never allowed on the wire
    // (top-level optional fields must be omitted when None; null values inside result are legal).
    let v = ack(7, "DONE", Some(json!({"status": "running"})), None);
    let s = serde_json::to_string(&v).unwrap();
    assert!(v.get("error").is_none(), "error:null leaked: {s}");
    assert!(v.get("result").is_some(), "result dropped: {s}");
    check("cell-op-ack-done.json", v);

    // FAILED: error has a value, result omitted.
    let v = ack(8, "FAILED", None, Some("boom".to_string()));
    check("cell-op-ack-failed.json", v);

    // EXPIRED.
    let v = ack(
        9,
        "EXPIRED",
        None,
        Some("dispatch deadline passed".to_string()),
    );
    check("cell-op-ack-expired.json", v);

    // D1 EXECUTE can carry the data plane's session bookmark as
    // top-level optional metadata. Like result/error, it is omitted
    // entirely when absent; when present it must survive serialization
    // exactly for session chaining.
    let v = serde_json::to_value(CellOpAck {
        seq: 11,
        status: "DONE",
        result: Some(json!({"results": []})),
        bookmark: Some("0000000000000001-000000000000002a-0123456789abcdef".to_string()),
        error: None,
    })
    .unwrap();
    check("cell-op-ack-done-bookmark.json", v);

    // An old cell (pre-fix serde output) writes None as null -- that shape is
    // legal during a rolling upgrade, and the control plane must accept it and treat it as default.
    check(
        "cell-op-ack-done-legacy-null.json",
        json!({"seq": 7, "status": "DONE", "result": {"status": "running"}, "error": null}),
    );
    check(
        "cell-op-ack-failed-legacy-null.json",
        json!({"seq": 8, "status": "FAILED", "result": null, "error": "boom"}),
    );
}

#[test]
fn d1_ack_fixtures() {
    // Success: of-sql bare array -> normalized {results:[...]} -> DONE ack.
    for (wire, name) in [
        ("d1-wire-execute.json", "d1-ack-execute.json"),
        ("d1-wire-execute-batch.json", "d1-ack-execute-batch.json"),
    ] {
        let body = read_committed(wire);
        let result = normalize_execute_body(body);
        assert!(result.get("results").is_some(), "{wire} not normalized");
        check(name, ack(1, "DONE", Some(result), None));
    }

    // EXECUTE with a session also reports the data plane bookmark. This is
    // the legacy-channel D1OpAck serialization, distinct from the generic
    // CellOpAck fixture above even though the field shape is the same.
    let body = read_committed("d1-wire-execute.json");
    let bookmarked = serde_json::to_value(D1OpAck {
        seq: 1,
        status: "DONE",
        result: Some(normalize_execute_body(body)),
        bookmark: Some("0000000000000001-000000000000002a-0123456789abcdef".to_string()),
        error: None,
    })
    .unwrap();
    check("d1-ack-execute-bookmark.json", bookmarked);

    // The SQL error body ({success:false,error}) is an engine OUTCOME -> DONE +
    // result verbatim; the control plane passes it through as 200 per the existing contract.
    let body = read_committed("d1-wire-sql-error.json");
    check(
        "d1-ack-sql-error.json",
        ack(2, "DONE", Some(normalize_execute_body(body)), None),
    );

    // fenced/unavailable: {status,body} -- the cell passes the typed body through as the
    // DONE result (retryable/code are mapped to HTTP semantics by the control plane).
    for (wire, name, seq) in [
        ("d1-wire-fenced.json", "d1-ack-fenced.json", 3),
        ("d1-wire-unavailable.json", "d1-ack-unavailable.json", 4),
    ] {
        let body = read_committed(wire).get("body").unwrap().clone();
        check(
            name,
            ack(seq, "DONE", Some(normalize_execute_body(body)), None),
        );
    }
}

#[test]
fn wf_ack_fixtures() {
    // running: the real projection of the facade response by whitelist.
    let out = whitelist(
        &json!({"status": "running", "output": "hello", "secret": "nope"}),
        &["status", "output", "error"],
    );
    check("wf-ack-running.json", ack(5, "DONE", Some(out), None));

    // errored: the facade's {name,message} object keeps its structure through the whitelist,
    // both fields bounded (before the fix the object was passed through verbatim and rejected by the strict schema, so WF_GET
    // always failed).
    let out = whitelist(
        &json!({"status": "errored", "error": {"name": "WorkflowFatalError", "message": "step blew up", "extra": "dropped"}}),
        &["status", "output", "error"],
    );
    assert_eq!(out["error"]["name"], "WorkflowFatalError");
    assert_eq!(out["error"]["message"], "step blew up");
    assert!(out["error"].get("extra").is_none());
    check(
        "wf-ack-errored-object.json",
        ack(6, "DONE", Some(out), None),
    );
}

#[test]
fn cron_run_ack_fixtures() {
    // CRON_RUN terminal success: real bounded result constructor + real
    // CellOpAck serialization. The same shape is used for outcome:"ok"
    // and outcome:"exception" — a throwing scheduled() handler is still
    // a delivered manual trigger, not a transport failure.
    for (outcome, name) in [
        ("ok", "cron-run-ack-done-ok.json"),
        ("exception", "cron-run-ack-done-exception.json"),
    ] {
        let result = cell_controller::cronrun::manual_run_result(
            true,
            outcome,
            "*/5 * * * *",
            "2026-01-01T00:20:00.000Z",
        );
        check(name, ack(10, "DONE", Some(result), None));
    }
}

/// DO pre-deploy snapshot cell-ops (issue #1317): the control plane mints
/// the op payloads, the cell relays them to the pod's loopback host admin
/// endpoints and answers with these typed, whitelisted DONE results.
#[test]
fn do_pre_deploy_fixtures() {
    use cell_controller::do_predeploy::{
        DoPreDeployListPayload, DoPreDeployRestorePayload, PreDeployRestoreConfirmation,
        PreDeployRestoreResult, PreDeploySnapshot, PreDeploySnapshotListResult,
    };
    let key = "a".repeat(64);

    // Op payloads the control plane mints (real serde wire names).
    check(
        "do-pre-deploy-list-op-payload.json",
        serde_json::to_value(DoPreDeployListPayload {
            unique_key: key.clone(),
        })
        .unwrap(),
    );
    check(
        "do-pre-deploy-restore-op-payload.json",
        serde_json::to_value(DoPreDeployRestorePayload {
            unique_key: key.clone(),
            epoch: 2,
            seq: 1234567890,
            confirm: true,
        })
        .unwrap(),
    );
    // The unconfirmed round trip may omit `confirm` entirely — it
    // defaults to false (estimate-only, nothing changes).
    let parsed: DoPreDeployRestorePayload = serde_json::from_value(json!({
        "uniqueKey": key,
        "epoch": 2,
        "seq": 1234567890_u64
    }))
    .unwrap();
    assert!(!parsed.confirm);

    // List DONE result: one pinned snapshot with its write-loss estimate.
    check(
        "do-pre-deploy-ack-list-done.json",
        ack(
            11,
            "DONE",
            Some(
                serde_json::to_value(PreDeploySnapshotListResult {
                    snapshots: vec![PreDeploySnapshot {
                        epoch: 2,
                        seq: 1234567890,
                        manifest: format!("do/{key}/2/snap-1234567890.json"),
                        files: 3,
                        bytes: 4096,
                        snapshot_at_ms: 1234567000,
                        pinned_at_ms: 1234567100,
                        expires_at_ms: 123456789000,
                        replaced_version: "v-old".into(),
                        version: "v-new".into(),
                        writes_lost_ms: 890,
                        writes_lost_ms_at_ms: 1234567890,
                    }],
                })
                .unwrap(),
            ),
            None,
        ),
    );

    // Unconfirmed-restore DONE result: confirmation still required, carries
    // the write-loss estimate; nothing was restored.
    check(
        "do-pre-deploy-ack-restore-confirmation.json",
        ack(
            12,
            "DONE",
            Some(
                serde_json::to_value(PreDeployRestoreConfirmation {
                    confirmation_required: true,
                    writes_lost_ms: 1234,
                    snapshot_at_ms: 1234567000,
                    replaced_version: "v-old".into(),
                    version: "v-new".into(),
                })
                .unwrap(),
            ),
            None,
        ),
    );

    // Confirmed-restore DONE result: the fence/resume epochs and whether
    // the replaced directory was kept as a backup generation.
    check(
        "do-pre-deploy-ack-restore-done.json",
        ack(
            13,
            "DONE",
            Some(
                serde_json::to_value(PreDeployRestoreResult {
                    epoch: 2,
                    seq: 1234567890,
                    manifest: format!("do/{key}/2/snap-1234567890.json"),
                    writes_lost_ms: 1234,
                    replaced_version: "v-old".into(),
                    version: "v-new".into(),
                    fenced_epoch: 4,
                    resumed_epoch: Some(5),
                    backup_kept: true,
                })
                .unwrap(),
            ),
            None,
        ),
    );
}

/// CONTAINER_EXEC: terminal ack and controller<->runner file protocol.
/// The command template is fixed; output bytes are always base64.
#[test]
fn container_exec_fixtures() {
    use cell_controller::container_exec::{ExecCommand, RunnerRequest, RunnerResult};
    use cell_controller::execset::CellOpAck;

    check(
        "container-exec-ack-done.json",
        serde_json::to_value(CellOpAck {
            bookmark: None,
            seq: 13,
            status: "DONE",
            result: Some(json!({
                "instance": "ofc-0123456789abcdef-abcdef12-r0-g0",
                "exitCode": 0,
                "stdoutBase64": "TkFNRT1wb3N0Z2lzCg==",
                "stderrBase64": "",
                "stdoutBytes": 13,
                "stderrBytes": 0,
                "stdoutTruncated": false,
                "stderrTruncated": false,
                "durationMs": 42
            })),
            error: None,
        })
        .unwrap(),
    );
    check(
        "container-exec-runner-request.json",
        serde_json::to_value(RunnerRequest {
            op_id: "op_exec_01".into(),
            exec_id: "cex_01".into(),
            tenant: "tn_01".into(),
            container_id: "ct_01".into(),
            replica: Some(0),
            command: ExecCommand {
                kind: "readFile".into(),
                path: Some("/etc/os-release".into()),
                database: None,
                user: None,
            },
            timeout_ms: 5_000,
            deadline_unix_ms: 1_767_225_600_000,
        })
        .unwrap(),
    );
    check(
        "container-exec-runner-result-done.json",
        serde_json::to_value(RunnerResult {
            op_id: "op_exec_01".into(),
            status: "DONE".into(),
            instance: Some("ofc-0123456789abcdef-abcdef12-r0-g0".into()),
            exit_code: Some(0),
            stdout_base64: Some("TkFNRT1wb3N0Z2lzCg==".into()),
            stderr_base64: Some(String::new()),
            stdout_bytes: Some(13),
            stderr_bytes: Some(0),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 42,
            code: None,
            message: None,
        })
        .unwrap(),
    );
    check(
        "container-exec-runner-result-failed.json",
        serde_json::to_value(RunnerResult {
            op_id: "op_exec_01".into(),
            status: "FAILED".into(),
            instance: None,
            exit_code: None,
            stdout_base64: None,
            stderr_base64: None,
            stdout_bytes: None,
            stderr_bytes: None,
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 3,
            code: Some("E_CONTAINER_EXEC_INVALID".into()),
            message: Some("invalid path".into()),
        })
        .unwrap(),
    );
}

/// CONTAINER_VOLUME_BACKUP: terminal acks, the plane upload bodies, and the
/// controller<->runner file protocol (the runner parses the same files in
/// `of-container-agent`'s tests).
#[test]
fn volume_backup_fixtures() {
    use cell_controller::volume_backup::{
        complete_body, done_ack, failed_ack, start_body, CompletedPart, RunnerRequest,
        RunnerResult, E_UPLOAD,
    };
    let sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    check(
        "volume-backup-ack-done.json",
        serde_json::to_value(done_ack(11, 15_728_640, sha, true, 48_211)).unwrap(),
    );
    check(
        "volume-backup-ack-failed.json",
        serde_json::to_value(failed_ack(
            12,
            E_UPLOAD,
            "part 2: part upload rejected: HTTP 403",
        ))
        .unwrap(),
    );
    check(
        "volume-backup-start-body.json",
        start_body(15_728_640, sha, 3),
    );
    let parts: Vec<CompletedPart> = (1..=3)
        .map(|n| CompletedPart {
            n,
            etag: format!("\"etag-{n}\""),
        })
        .collect();
    check(
        "volume-backup-complete-body.json",
        complete_body(&parts, 15_728_640, sha),
    );
    check(
        "volume-backup-runner-request.json",
        serde_json::to_value(RunnerRequest {
            op_id: "op_01".into(),
            backup_id: "bk_01".into(),
            tenant: "tn_01".into(),
            container_id: "ct_01".into(),
            volume_id: "vol_01".into(),
            mount_path: "/data".into(),
            stop_container: true,
            recipients: vec![
                "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".into(),
            ],
            compression: "zstd".into(),
            deadline_unix_ms: 1_767_225_600_000,
        })
        .unwrap(),
    );
    check(
        "volume-backup-runner-result-done.json",
        serde_json::to_value(RunnerResult {
            op_id: "op_01".into(),
            status: "DONE".into(),
            spool_file: Some("op_01.tar.zst.age".into()),
            bytes: Some(15_728_640),
            sha256: Some(sha.into()),
            stopped_container: true,
            duration_ms: 48_211,
            code: None,
            message: None,
        })
        .unwrap(),
    );
    check(
        "volume-backup-runner-result-failed.json",
        serde_json::to_value(RunnerResult {
            op_id: "op_01".into(),
            status: "FAILED".into(),
            spool_file: None,
            bytes: None,
            sha256: None,
            stopped_container: false,
            duration_ms: 12,
            code: Some("E_VOLUME_BACKUP_NO_SPACE".into()),
            message: Some("need 2147483648 bytes, 1073741824 free".into()),
        })
        .unwrap(),
    );
}

/// CONTAINER_VOLUME_RESTORE: terminal acks and the controller<->runner file
/// protocol. The op payload itself is control-plane input; these fixtures pin
/// what the controller writes and what the runner/controller return.
#[test]
fn volume_restore_fixtures() {
    use cell_controller::execset::CellOp;
    use cell_controller::volume_restore::{
        done_ack, failed_ack, RestoreDoneResult, RestorePayload, RunnerRequest, RunnerResult,
        E_CONFLICT, VOLUME_RESTORE_KIND,
    };
    let sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    let payload = |phase: &str| RestorePayload {
        phase: phase.into(),
        restore_id: "vres_01".into(),
        backup_id: "vbk_01".into(),
        tenant: "tn_01".into(),
        container_id: "ct_01".into(),
        volume_id: "vol_01".into(),
        bytes: 15_728_640,
        sha256: sha.into(),
        payload_kind: "volume-tar".into(),
        validation: "volume-shape".into(),
        recipient_public_key: recipient.into(),
        apply_mode: "swap-existing".into(),
        pre_restore_grace_days: 7,
        stage_id: (phase == "apply").then(|| "ofrestore-stage-01".into()),
    };
    let op = CellOp {
        id: "op_restore_01".into(),
        seq: 21,
        kind: VOLUME_RESTORE_KIND.into(),
        worker_id: String::new(),
        resource_key: "vol_01".into(),
        payload: serde_json::json!({}),
        tenant_id: None,
        expires_at: Some(1_767_225_600),
    };
    let prepare_result = RestoreDoneResult {
        phase: "prepare".into(),
        restore_id: "vres_01".into(),
        stage_id: "ofrestore-stage-01".into(),
        validation: "volume-shape".into(),
        bytes: 15_204_352,
        file_count: 1_204,
        duration_ms: 48_211,
        pre_restore_volume: None,
    };
    check(
        "volume-restore-ack-prepare-done.json",
        serde_json::to_value(done_ack(21, &prepare_result)).unwrap(),
    );
    let apply_result = RestoreDoneResult {
        phase: "apply".into(),
        restore_id: "vres_01".into(),
        stage_id: "ofrestore-stage-01".into(),
        validation: "volume-shape".into(),
        bytes: 15_204_352,
        file_count: 1_204,
        duration_ms: 12_204,
        pre_restore_volume: Some("of-prerestore-vol-01-01".into()),
    };
    check(
        "volume-restore-ack-apply-done.json",
        serde_json::to_value(done_ack(22, &apply_result)).unwrap(),
    );
    check(
        "volume-restore-ack-failed.json",
        serde_json::to_value(failed_ack(
            23,
            E_CONFLICT,
            "target volume is in use by a running container",
        ))
        .unwrap(),
    );
    check(
        "volume-restore-runner-prepare-request.json",
        serde_json::to_value(
            RunnerRequest::from_payload(
                &payload("prepare"),
                &op,
                Some("op_restore_01.tar.zst.age".into()),
                1_767_225_600_000,
            )
            .unwrap(),
        )
        .unwrap(),
    );
    check(
        "volume-restore-runner-apply-request.json",
        serde_json::to_value(
            RunnerRequest::from_payload(&payload("apply"), &op, None, 1_767_225_600_000).unwrap(),
        )
        .unwrap(),
    );
    check(
        "volume-restore-runner-result-prepare-done.json",
        serde_json::to_value(RunnerResult {
            op_id: "op_restore_01".into(),
            status: "DONE".into(),
            phase: "prepare".into(),
            restore_id: "vres_01".into(),
            stage_id: Some("ofrestore-stage-01".into()),
            validation: Some("volume-shape".into()),
            bytes: Some(15_204_352),
            file_count: Some(1_204),
            pre_restore_volume: None,
            duration_ms: 48_211,
            code: None,
            message: None,
        })
        .unwrap(),
    );
    check(
        "volume-restore-runner-result-apply-done.json",
        serde_json::to_value(RunnerResult {
            op_id: "op_restore_01".into(),
            status: "DONE".into(),
            phase: "apply".into(),
            restore_id: "vres_01".into(),
            stage_id: Some("ofrestore-stage-01".into()),
            validation: Some("volume-shape".into()),
            bytes: Some(15_204_352),
            file_count: Some(1_204),
            pre_restore_volume: Some("of-prerestore-vol-01-01".into()),
            duration_ms: 12_204,
            code: None,
            message: None,
        })
        .unwrap(),
    );
    check(
        "volume-restore-runner-result-failed.json",
        serde_json::to_value(RunnerResult {
            op_id: "op_restore_01".into(),
            status: "FAILED".into(),
            phase: "apply".into(),
            restore_id: "vres_01".into(),
            stage_id: Some("ofrestore-stage-01".into()),
            validation: None,
            bytes: None,
            file_count: None,
            pre_restore_volume: None,
            duration_ms: 12,
            code: Some(E_CONFLICT.into()),
            message: Some("target volume is in use by a running container".into()),
        })
        .unwrap(),
    );
}

#[test]
fn desired_ack_fixture() {
    // PARTIAL: real AckReport serialization (reason bounded, capabilities all bits).
    let report = AckReport {
        revision: 7,
        payload_digest: "a".repeat(64),
        envelope_digest: "b".repeat(64),
        fence_revision: 5,
        fence_proof: None,
        status: AckStatus::Partial,
        reason: Some("pods-not-applied:pod-1,pod-2".to_string()),
        applied_at: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        // MIG-6: `Some` always emits the key — `[]` is the explicit
        // "no tenant failures" clear for this revision.
        tenant_failures: Some(Vec::new()),
        capabilities: Some(AckCapabilities {
            cron: true,
            placement_generation: true,
            assets: true,
            d1: true,
            queue: true,
            queue_http_pull: true,
            queue_http_dlq: true,
            workflows: true,
            workflows_ops: true,
            d1_cell_ops: true,
            d1_transfer: false,
            d1_takeover: false,
            d1_store: None,
            workflows_cross_worker: true,
            workflows_queue_admission: true,
            storage_purge: true,
            cache: true,
            cache_purge: false,
            vectorize_purge: false,
            kv: false,
            r2: false,
            service_entrypoint: true,
            service_props: true,
            queue_delivery_delay: true,
            queue_message_retention: true,
            worker_loader: true,
            quotas: true,
            quotas_outbound_connections: true,
            analytics_engine: true,
            containers: true,
            container_instance_types: true,
            container_max_instances: true,
            container_registry_credentials: true,
            edge_security: false,
            edge_security_v2: false,
            standalone_containers: false,
            container_tcp_ports: false,
            standalone_containers_public_tcp: None,
            unsafe_eval: true,
            observability: true,
            streaming_tail_consumers: true,
            tail_consumers: false,
            flagship: true,
            k2: true,
            email: true,
            images: true,
            secrets_store: true,
            version_metadata: true,
            json_bindings: true,
            vectorize: true,
            browser: true,
            ai: true,
            browser_run: false,
            container_volume_backup: false,
            container_volume_restore: false,
            container_exec: false,
            container_migration_prepare: false,
            container_stopped_state: false,
            container_stopped_volume_archive: false,
            mtls_certificates: true,
            version_traffic_splits: true,
            do_pre_deploy_restore: true,
            do_export: true,
            storage_domain: None,
            do_failover_fence: false,
            do_placement_store: None,
            tcp_ingress: false,
            tcp_ingress_ports: None,
        }),
    };
    let mut edge = report.capabilities.clone().unwrap();
    assert!(serde_json::to_value(&edge)
        .unwrap()
        .get("edgeSecurityV2")
        .is_none());
    edge.edge_security_v2 = true;
    assert_eq!(serde_json::to_value(&edge).unwrap()["edgeSecurityV2"], true);
    check(
        "desired-ack-partial.json",
        serde_json::to_value(&report).unwrap(),
    );

    // MIG-4: the real wire shape of tenantFailures -- both the named workerIds and the omitted
    // workerIds (tenant-wide) shapes must be pinned; a named set never appears as an
    // empty array, and the server decides tenant-wide by the field's absence.
    use cell_controller::pod::TenantFailure;
    let mut named = report.clone();
    named.status = AckStatus::Partial;
    named.reason = Some("tenant-failed".to_string());
    named.tenant_failures = Some(vec![
        TenantFailure {
            tenant: "team-a".to_string(),
            worker_ids: vec!["w-bad".to_string(), "w-also-bad".to_string()],
            code: "config-load".to_string(),
            detail: Some("top-level error".to_string()),
        },
        TenantFailure {
            tenant: "team-b".to_string(),
            worker_ids: Vec::new(),
            code: "switch-failed".to_string(),
            detail: None,
        },
    ]);
    let v = serde_json::to_value(&named).unwrap();
    assert_eq!(
        v["tenantFailures"][0]["workerIds"],
        json!(["w-bad", "w-also-bad"])
    );
    assert!(
        v["tenantFailures"][1].get("workerIds").is_none(),
        "tenant-wide failure must omit workerIds entirely"
    );
    check("desired-ack-tenant-failures.json", v);

    // MIG-6: `Some([])` is explicitly serialized as `[]` -- the server persists it as
    // the empty diagnostic set of that revision (overriding leftovers from the PARTIAL phase); `None`
    // is the one that disappears from the wire (used only for the pre-MIG-1 control plane 400 downgrade).
    let mut empty = report.clone();
    empty.tenant_failures = Some(Vec::new());
    assert_eq!(
        serde_json::to_value(&empty).unwrap()["tenantFailures"],
        json!([])
    );
    let mut stripped = report.clone();
    stripped.tenant_failures = None;
    assert!(serde_json::to_value(&stripped)
        .unwrap()
        .get("tenantFailures")
        .is_none());

    // A reason over 256 UTF-16 units must be truncated -- otherwise the whole ack is
    // rejected with a server 400 and converge is stuck forever (companion fix of RV-R68).
    let long = "pods-not-applied:".to_string() + &"pod-x,".repeat(200);
    let bounded = cell_controller::ack::bounded_reason(Some(long));
    assert!(bounded.unwrap().encode_utf16().count() <= 256);
}

#[test]
fn truncation_is_utf16_units_and_never_splits_pairs() {
    use cell_controller::execset::truncate_utf16;
    // ~40k emoji (2 UTF-16 units per char): the control plane zod `.max` counts by
    // JS `.length` (UTF-16 units), and both sides must measure the same -- the old implementation
    // truncating by Unicode scalar would let through a payload twice over the limit.
    let emoji = "😀".repeat(40_000);
    let (out, truncated) = truncate_utf16(&emoji, 64 * 1024);
    assert!(truncated);
    assert_eq!(out.encode_utf16().count(), 64 * 1024); // exactly at the limit
    assert_eq!(out.chars().count(), 32_768); // exactly whole chars -- surrogate pairs are never split
                                             // Odd boundary: the next char is 2 units -> not taken, output is under the limit but never mangled.
    let (out, truncated) = truncate_utf16("ab😀cd", 3);
    assert!(truncated);
    assert_eq!(out, "ab");
    // CJK (1 UTF-16 unit per char) weighs the same as ASCII.
    let (out, truncated) = truncate_utf16("\u{4f60}\u{597d}\u{4e16}\u{754c}", 3);
    assert!(truncated);
    assert_eq!(out, "\u{4f60}\u{597d}\u{4e16}");
}

/// `kv` is omitted while false (old strict control planes keep parsing
/// acks) and present once claimed; an absent field parses as false.
#[test]
fn kv_capability_wire_shape() {
    let off = serde_json::to_value(AckCapabilities::default()).unwrap();
    assert!(off.get("kv").is_none(), "kv must be omitted while false");
    let on = serde_json::to_value(AckCapabilities {
        kv: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(on["kv"], serde_json::json!(true));
    // R2 object data ops: same omit-while-false rolling-upgrade shape.
    assert!(off.get("r2").is_none(), "r2 must be omitted while false");
    let r2_on = serde_json::to_value(AckCapabilities {
        r2: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(r2_on["r2"], serde_json::json!(true));
    assert!(r2_on.get("kv").is_none());
    // Vectorize purge: same omit-while-false shape.
    assert!(off.get("vectorizePurge").is_none());
    let vx_on = serde_json::to_value(AckCapabilities {
        vectorize_purge: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(vx_on["vectorizePurge"], serde_json::json!(true));
    // Named service entrypoints: same omit-while-false shape.
    assert!(off.get("serviceEntrypoint").is_none());
    let ep_on = serde_json::to_value(AckCapabilities {
        service_entrypoint: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(ep_on["serviceEntrypoint"], serde_json::json!(true));
    // WorkerLoader bindings: same omit-while-false shape.
    assert!(off.get("workerLoader").is_none());
    let wl_on = serde_json::to_value(AckCapabilities {
        worker_loader: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(wl_on["workerLoader"], serde_json::json!(true));
    // Per-worker quotas: same omit-while-false shape — a cell on a stock
    // workerd must never make the control plane admit declared limits.
    assert!(off.get("quotas").is_none());
    let q_on = serde_json::to_value(AckCapabilities {
        quotas: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(q_on["quotas"], serde_json::json!(true));
    // Analytics Engine: same omit-while-false shape — a pre-AE cell
    // would reject the binding field, so dataset bindings only land on
    // cells that claim it.
    assert!(off.get("analyticsEngine").is_none());
    let ae_on = serde_json::to_value(AckCapabilities {
        analytics_engine: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(ae_on["analyticsEngine"], serde_json::json!(true));
    // Browser Run execution: same omit-while-false rolling-upgrade shape,
    // separate from the browser-binding capability.
    assert!(off.get("browserRun").is_none());
    let br_on = serde_json::to_value(AckCapabilities {
        browser_run: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(br_on["browserRun"], serde_json::json!(true));
    assert!(br_on.get("browser").is_none());
    // Container volume backup: same omit-while-false shape.
    assert!(off.get("containerVolumeBackup").is_none());
    let vb_on = serde_json::to_value(AckCapabilities {
        container_volume_backup: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(vb_on["containerVolumeBackup"], serde_json::json!(true));
    // Stopped-container volume archive through the read-only helper: same
    // omit-while-false rolling-upgrade shape — a cell that omits it must not
    // receive stopped-volume backup or migration ops.
    assert!(off.get("containerStoppedVolumeArchive").is_none());
    let sv_on = serde_json::to_value(AckCapabilities {
        container_stopped_volume_archive: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        sv_on["containerStoppedVolumeArchive"],
        serde_json::json!(true)
    );
    // Staged container volume restore: protocol capability, still omitted
    // while false and reported only by a generation with the executor wired.
    assert!(off.get("containerVolumeRestore").is_none());
    let vr_on = serde_json::to_value(AckCapabilities {
        container_volume_restore: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(vr_on["containerVolumeRestore"], serde_json::json!(true));
    // Typed JSON vars: same omit-while-false rolling-upgrade shape.
    assert!(off.get("jsonBindings").is_none());
    let json_on = serde_json::to_value(AckCapabilities {
        json_bindings: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(json_on["jsonBindings"], serde_json::json!(true));
    // Mediated read-only container exec: same omit-while-false shape.
    assert!(off.get("containerExec").is_none());
    let ce_on = serde_json::to_value(AckCapabilities {
        container_exec: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(ce_on["containerExec"], serde_json::json!(true));
    let back: AckCapabilities =
        serde_json::from_value(serde_json::json!({"cron": true, "assets": true})).unwrap();
    assert!(!back.kv);
    assert!(!back.service_entrypoint);
    assert!(!back.worker_loader);
    assert!(!back.quotas);
    assert!(!back.analytics_engine);
    assert!(!back.browser_run);
    assert!(!back.container_volume_backup);
    assert!(!back.container_stopped_volume_archive);
    assert!(!back.json_bindings);
    assert!(!back.container_exec);
}

/// `ai` and `quotasOutboundConnections` are explicit booleans on the
/// current wire (the control plane schema already knows both keys), parse
/// as false when an older cell omits them, and keep their camelCase names.
#[test]
fn ai_and_outbound_quota_capabilities_wire_shape() {
    let off = serde_json::to_value(AckCapabilities::default()).unwrap();
    assert_eq!(off["ai"], serde_json::json!(false));
    assert_eq!(off["quotasOutboundConnections"], serde_json::json!(false));
    assert!(off.get("quotas_outbound_connections").is_none());

    let on = serde_json::to_value(AckCapabilities {
        ai: true,
        quotas_outbound_connections: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(on["ai"], serde_json::json!(true));
    assert_eq!(on["quotasOutboundConnections"], serde_json::json!(true));

    let back: AckCapabilities =
        serde_json::from_value(serde_json::json!({"cron": true, "assets": true})).unwrap();
    assert!(!back.ai);
    assert!(!back.quotas_outbound_connections);
}

#[test]
fn batched_tail_capability_is_optional_and_has_the_control_plane_wire_name() {
    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-tail-capability.v1.json"
    ))
    .unwrap();
    for case in definition["cases"].as_array().unwrap() {
        let parsed =
            serde_json::from_value::<cell_controller::ack::AckCapabilities>(case["input"].clone());
        assert_eq!(
            parsed.is_ok(),
            case["accept"].as_bool().unwrap(),
            "case {}",
            case["id"]
        );
        if let Ok(caps) = parsed {
            assert_eq!(caps.tail_consumers, case["value"].as_bool().unwrap());
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("tailConsumers").is_some(),
                case["emits"].as_bool().unwrap()
            );
            assert!(wire.get("tail_consumers").is_none());
        }
    }
}

#[test]
fn mtls_certificates_capability_is_optional_and_has_the_control_plane_wire_name() {
    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-mtls-certificates-capability.v1.json"
    ))
    .unwrap();
    for case in definition["cases"].as_array().unwrap() {
        let parsed =
            serde_json::from_value::<cell_controller::ack::AckCapabilities>(case["input"].clone());
        assert_eq!(
            parsed.is_ok(),
            case["accept"].as_bool().unwrap(),
            "case {}",
            case["id"]
        );
        if let Ok(caps) = parsed {
            assert_eq!(caps.mtls_certificates, case["value"].as_bool().unwrap());
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("mtlsCertificates").is_some(),
                case["emits"].as_bool().unwrap()
            );
            assert!(wire.get("mtls_certificates").is_none());
        }
    }
}

#[test]
fn production_cell_controller_claims_mtls_certificates() {
    let source = include_str!("../src/bin/cell-controller.rs");
    let start = source
        .find("let capabilities = cell_controller::ack::AckCapabilities {")
        .expect("production AckCapabilities literal missing");
    let end = source[start..]
        .find("\n    };")
        .expect("production AckCapabilities literal end missing");
    let literal = &source[start..start + end];
    assert!(
        literal.contains("mtls_certificates: true,"),
        "the production capability set must claim mtlsCertificates"
    );
}

#[test]
fn do_pre_deploy_restore_capability_is_optional_and_has_the_control_plane_wire_name() {
    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-do-pre-deploy-restore-capability.v1.json"
    ))
    .unwrap();
    for case in definition["cases"].as_array().unwrap() {
        let parsed =
            serde_json::from_value::<cell_controller::ack::AckCapabilities>(case["input"].clone());
        assert_eq!(
            parsed.is_ok(),
            case["accept"].as_bool().unwrap(),
            "case {}",
            case["id"]
        );
        if let Ok(caps) = parsed {
            assert_eq!(caps.do_pre_deploy_restore, case["value"].as_bool().unwrap());
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("doPreDeployRestore").is_some(),
                case["emits"].as_bool().unwrap()
            );
            assert!(wire.get("do_pre_deploy_restore").is_none());
        }
    }
}

#[test]
fn do_export_capability_is_optional_and_has_the_control_plane_wire_name() {
    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-do-export-capability.v1.json"
    ))
    .unwrap();
    for case in definition["cases"].as_array().unwrap() {
        let parsed =
            serde_json::from_value::<cell_controller::ack::AckCapabilities>(case["input"].clone());
        assert_eq!(
            parsed.is_ok(),
            case["accept"].as_bool().unwrap(),
            "case {}",
            case["id"]
        );
        if let Ok(caps) = parsed {
            assert_eq!(caps.do_export, case["value"].as_bool().unwrap());
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("doExport").is_some(),
                case["emits"].as_bool().unwrap()
            );
            assert!(wire.get("do_export").is_none());
        }
    }
}

#[test]
fn storage_domain_capability_is_optional_and_has_the_control_plane_wire_name() {
    let off = serde_json::to_value(AckCapabilities::default()).unwrap();
    assert!(
        off.get("storageDomain").is_none(),
        "local storage must omit storageDomain"
    );
    let domain = "ab".repeat(32);
    let on = serde_json::to_value(AckCapabilities {
        storage_domain: Some(domain.clone()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(on["storageDomain"], serde_json::json!(domain));
    assert!(on.get("storage_domain").is_none());

    let back: AckCapabilities =
        serde_json::from_value(serde_json::json!({"cron": true, "assets": true})).unwrap();
    assert_eq!(back.storage_domain, None);
    let parsed: AckCapabilities = serde_json::from_value(serde_json::json!({
        "cron": true,
        "assets": true,
        "storageDomain": domain
    }))
    .unwrap();
    assert_eq!(parsed.storage_domain.as_deref(), Some(domain.as_str()));
    let explicit_null: AckCapabilities = serde_json::from_value(serde_json::json!({
        "cron": true,
        "assets": true,
        "storageDomain": null
    }))
    .unwrap();
    assert_eq!(explicit_null.storage_domain, None);
}

#[test]
fn production_cell_controller_reports_storage_domain_capability() {
    let source = include_str!("../src/bin/cell-controller.rs");
    let start = source
        .find("let capabilities = cell_controller::ack::AckCapabilities {")
        .expect("production AckCapabilities literal missing");
    let end = source[start..]
        .find("\n    };")
        .expect("production AckCapabilities literal end missing");
    let literal = &source[start..start + end];
    assert!(
        literal.contains("storage_domain: cell_controller::storage_domain::from_config(&config),"),
        "the production capability set must report the configured storage domain"
    );
}

#[test]
fn production_cell_controller_reports_do_export_capability() {
    let source = include_str!("../src/bin/cell-controller.rs");
    let start = source
        .find("let capabilities = cell_controller::ack::AckCapabilities {")
        .expect("production AckCapabilities literal missing");
    let end = source[start..]
        .find("\n    };")
        .expect("production AckCapabilities literal end missing");
    let literal = &source[start..start + end];
    assert!(
        literal.contains("do_export: do_export_exec.is_some(),"),
        "the production capability set must report doExport only when the export executor initialised"
    );
}

#[test]
fn production_cell_controller_reports_do_pre_deploy_restore_capability() {
    let source = include_str!("../src/bin/cell-controller.rs");
    let start = source
        .find("let capabilities = cell_controller::ack::AckCapabilities {")
        .expect("production AckCapabilities literal missing");
    let end = source[start..]
        .find("\n    };")
        .expect("production AckCapabilities literal end missing");
    let literal = &source[start..start + end];
    assert!(
        literal.contains("do_pre_deploy_restore: do_predeploy_exec.is_some(),"),
        "the production capability set must report doPreDeployRestore only when the relay executor initialised"
    );
}

#[test]
fn cell_report_queue_message_retention_is_optional_and_has_the_control_plane_wire_name() {
    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-cell-report-queue-retention.v1.json"
    ))
    .unwrap();
    for case in definition["cases"].as_array().unwrap() {
        let parsed = serde_json::from_value::<cell_controller::report::OfQueueMetrics>(
            case["input"].clone(),
        );
        assert_eq!(
            parsed.is_ok(),
            case["accept"].as_bool().unwrap(),
            "case {}",
            case["id"]
        );
        if let Ok(metrics) = parsed {
            assert_eq!(
                metrics.message_retention_ms,
                case["value"].as_i64(),
                "case {}",
                case["id"]
            );
            let stats = cell_controller::report::QueueStats {
                delivered: metrics.delivered_count,
                backlog: metrics.backlog_count,
                backlog_bytes: metrics.backlog_bytes,
                oldest_message_timestamp_ms: metrics.oldest_message_timestamp_ms,
                visible: metrics.visible_count,
                in_flight: metrics.in_flight_count,
                delayed: metrics.delayed_count,
                dead: metrics.dead_count,
                message_retention_ms: metrics.message_retention_ms,
            };
            let wire = serde_json::to_value(stats).unwrap();
            assert_eq!(
                wire.get("messageRetentionMs").is_some(),
                case["emits"].as_bool().unwrap(),
                "case {}",
                case["id"]
            );
            assert!(wire.get("message_retention_ms").is_none());
            if case["emits"].as_bool().unwrap() {
                assert_eq!(wire["messageRetentionMs"], case["value"]);
            }
        }
    }
}

#[test]
fn queue_message_retention_capability_is_optional_and_has_the_control_plane_wire_name() {
    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-queue-retention-capability.v1.json"
    ))
    .unwrap();
    for case in definition["cases"].as_array().unwrap() {
        let parsed =
            serde_json::from_value::<cell_controller::ack::AckCapabilities>(case["input"].clone());
        assert_eq!(
            parsed.is_ok(),
            case["accept"].as_bool().unwrap(),
            "case {}",
            case["id"]
        );
        if let Ok(caps) = parsed {
            assert_eq!(
                caps.queue_message_retention,
                case["value"].as_bool().unwrap()
            );
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("queueMessageRetention").is_some(),
                case["emits"].as_bool().unwrap()
            );
            assert!(wire.get("queue_message_retention").is_none());
        }
    }
}

#[test]
fn workflows_queue_admission_capability_is_optional_and_has_the_control_plane_wire_name() {
    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-workflows-queue-admission-capability.v1.json"
    ))
    .unwrap();
    for case in definition["cases"].as_array().unwrap() {
        let parsed =
            serde_json::from_value::<cell_controller::ack::AckCapabilities>(case["input"].clone());
        assert_eq!(
            parsed.is_ok(),
            case["accept"].as_bool().unwrap(),
            "case {}",
            case["id"]
        );
        if let Ok(caps) = parsed {
            assert_eq!(
                caps.workflows_queue_admission,
                case["value"].as_bool().unwrap()
            );
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("workflowsQueueAdmission").is_some(),
                case["emits"].as_bool().unwrap()
            );
            assert!(wire.get("workflows_queue_admission").is_none());
        }
    }
}

#[tokio::test]
async fn definition_driven_meter_sources() {
    use cell_controller::{
        file_channel::FilePodSpec,
        meter::{HttpMeterSource, MeterSourceConfig},
    };
    use serde_json::Value;
    use std::time::Duration;

    let definition: Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-meter-sources.v1.json"
    ))
    .unwrap();
    for case in definition["cases"].as_array().unwrap() {
        let parsed = serde_json::from_value::<Vec<MeterSourceConfig>>(case["sources"].clone());
        if case["parseError"] == true {
            assert!(parsed.is_err(), "{}", case["id"]);
            continue;
        }
        let pods: Vec<FilePodSpec> =
            serde_json::from_value(case.get("pods").cloned().unwrap_or(serde_json::json!([])))
                .unwrap();
        let result = HttpMeterSource::for_cell(&pods, &parsed.unwrap(), Duration::from_secs(1));
        if let Some(error) = case["error"].as_str() {
            assert!(result.err().unwrap().contains(error), "{}", case["id"]);
        } else {
            assert_eq!(
                serde_json::json!(result.unwrap().pod_ids()),
                case["expected"],
                "{}",
                case["id"]
            );
        }
    }
}

/// Observability P0: the enriched worker-log record as serialized by the
/// cell's real `LogRecord` type. Camel-case names are the plane contract;
/// absent optional fields stay absent for legacy compatibility.
#[test]
fn runtime_log_enriched_record_fixture() {
    let record = cell_controller::logs::LogRecord {
        seq: 7,
        worker_id: "team:worker".into(),
        ts_ms: 1_700_000_000_123,
        level: "info".into(),
        kind: "outcome".into(),
        message: "GET https://example.com/?token=[REDACTED]".into(),
        invocation_id: Some("inv-1".into()),
        meta: Some(json!({
            "trigger":"fetch",
            "method":"GET",
            "url":"https://example.com/?token=[REDACTED]",
            "status":200,
            "outcome":"ok",
            "cpuMs":3,
            "wallMs":8,
            "scriptVersion":"version-1",
            "entrypoint":"default",
            "colo":"cell-a",
            "clientIp":"203.0.113.7",
            "geo":{"country":"US"},
            "headers":{"user-agent":"ua"},
            "cron":null,
            "queue":null,
            "batchSize":null
        })),
        fields: None,
        outcome: Some("ok".into()),
        status: Some(200),
        code: None,
        truncated: false,
    };
    check_contract(
        "runtime-log-record-enriched.json",
        serde_json::to_value(record).unwrap(),
    );
}

/// The plane's optional fast-drain response field. The fixture is the
/// direct response body; the parser also accepts the plane's data envelope
/// and treats absent/malformed advisory metadata as no fast-drain signal.
#[test]
fn runtime_log_fast_drain_fixture() {
    let body = json!({"fastDrain":["team:worker"]});
    check_contract("runtime-log-push-fast-drain.json", body.clone());
    let encoded = serde_json::to_vec(&body).unwrap();
    assert_eq!(
        cell_controller::logs::parse_fast_drain_response(&encoded),
        Some(vec!["team:worker".into()])
    );
    assert_eq!(
        cell_controller::logs::parse_fast_drain_response(
            br#"{"data":{"fastDrain":["team:worker"]}}"#
        ),
        Some(vec!["team:worker".into()])
    );
    assert_eq!(
        cell_controller::logs::parse_fast_drain_response(br#"{"data":{}}"#),
        None
    );
    assert_eq!(
        cell_controller::logs::parse_fast_drain_response(br#"{"fastDrain":"team:worker"}"#),
        None
    );
}
