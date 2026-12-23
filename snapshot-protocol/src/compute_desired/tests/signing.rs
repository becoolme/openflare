//! Signing and verification round trips, plus the cron, hostname and shared boundary vectors.

use super::*;

fn sign_desired(payload: &ComputeDesired, cell: &str, revision: u64) -> Vec<u8> {
    sign(
        &SignParams {
            kind: KIND,
            scope: &cell_scope(cell),
            revision,
            issued_at: now(),
            expires_at: now() + std::time::Duration::from_secs(3600),
            payload,
        },
        &key(),
    )
    .unwrap()
    .bytes
}

#[test]
fn signer_rejects_oversized_valid_desired_snapshot() {
    let mut value = valid_payload();
    let json_value = format!("\"{}\"", "x".repeat(MAX_JSON_BINDING_BYTES - 2));
    let bindings: Vec<serde_json::Value> = (0..MAX_BINDINGS_PER_WORKER)
        .map(|i| {
            json!({
                "type": "json",
                "name": format!("J{i}"),
                "value": json_value.clone(),
            })
        })
        .collect();
    value["tenants"][0]["workers"][0]["bindings"] = json!(bindings);

    let payload: ComputeDesired = desired(&value).unwrap();
    payload.validate().unwrap();
    assert!(
        serde_json::to_vec(&payload).unwrap().len() > crate::envelope::MAX_SNAPSHOT_BYTES,
        "the fixture must exercise the oversized-snapshot path"
    );
    assert_eq!(
        sign(
            &SignParams {
                kind: KIND,
                scope: &cell_scope("cell-01"),
                revision: 7,
                issued_at: now(),
                expires_at: now() + std::time::Duration::from_secs(3600),
                payload: &payload,
            },
            &key(),
        )
        .err(),
        Some(SnapshotError::TooLarge)
    );
}

#[test]
fn end_to_end_sign_verify() {
    let payload: ComputeDesired = desired(&valid_payload()).unwrap();
    let raw = sign_desired(&payload, "cell-01", 7);
    let keys = [key().trusted_key()];
    let mut guard = RevisionGuard::new();
    let verified = verify_compute_desired(&raw, "cell-01", &keys, &mut guard, now()).unwrap();
    assert_eq!(verified.payload, payload);
    assert_eq!(guard.last_accepted(), 7);

    // Wrong cell scope → ScopeMismatch envelope error.
    assert!(matches!(
        verify_compute_desired(&raw, "cell-02", &keys, &mut RevisionGuard::new(), now()),
        Err(ComputeDesiredError::Snapshot(SnapshotError::ScopeMismatch))
    ));

    // Payload cellId diverges from envelope scope → EnvelopeBinding.
    let mut tampered = payload.clone();
    tampered.cell_id = "cell-02".into();
    let raw2 = sign_desired(&tampered, "cell-01", 8);
    let mut guard2 = RevisionGuard::new();
    assert_eq!(
        verify_compute_desired(&raw2, "cell-01", &keys, &mut guard2, now())
            .err()
            .map(|e| e.code()),
        Some("DESIRED_ENVELOPE_BINDING")
    );

    // Payload revision diverges from envelope revision → EnvelopeBinding.
    let mut tampered = payload.clone();
    tampered.revision = 9;
    let raw3 = sign_desired(&tampered, "cell-01", 8);
    assert_eq!(
        verify_compute_desired(&raw3, "cell-01", &keys, &mut RevisionGuard::new(), now())
            .err()
            .map(|e| e.code()),
        Some("DESIRED_ENVELOPE_BINDING")
    );

    // Semantically invalid payload keeps the fence unmoved.
    let mut bad = payload.clone();
    bad.tenants[0].workers[0].quotas.cpu_ms = 0;
    let raw4 = sign_desired(&bad, "cell-01", 10);
    let mut guard3 = RevisionGuard::new();
    assert_eq!(
        verify_compute_desired(&raw4, "cell-01", &keys, &mut guard3, now())
            .err()
            .map(|e| e.code()),
        Some("DESIRED_QUOTA_BOUNDS")
    );
    assert_eq!(
        guard3.last_accepted(),
        0,
        "invalid payload must not advance the fence"
    );
}

#[test]
fn cron_expressions_accept_standard_forms() {
    for expr in [
        "* * * * *",
        "*/5 * * * *",
        "0 0 * * *",
        "30 14 1 * *",
        "0 0 * * 1",
        "0 0 * * 7",
        "0 0 * * SUN",
        "0 9 * * MON-FRI",
        "0 0 L * *",
        "0 0 LW * *",
        "0 0 15W * *",
        "0 0 1W * *",
        "0 0 * * 6L",
        "0 0 * * FRIL",
        "0 0 * * MON#2",
        "0 0 * * 5#3",
        "0,30 * * * *",
        "0 0 1 jan *",
        "0 0 * jan-mar *",
        "15/45 * * * *",
        "0 0 29 feb *",
    ] {
        assert!(valid_cron_expression(expr), "rejected {expr}");
    }
    for expr in [
        "",
        "* * * *",
        "* * * * * *",
        "60 * * * *",
        "* 24 * * *",
        "* * 0 * *",
        "* * * 13 *",
        "* * * * 0",
        "* * * * 8",
        "0 0 32W * *",
        "0 0 1-5W * *",
        "0 0 * * L",
        "0 0 * * #2",
        "0 0 * * MON#0",
        "0 0 * * 1#6",
        "*/0 * * * *",
        "*/61 * * * *",
        "5-1 * * * *",
        "a b c d e",
        "*/* * * * *",
        "mon-fry * * * *",
    ] {
        assert!(!valid_cron_expression(expr), "accepted {expr}");
    }
}

#[test]
fn hostname_validation_edges() {
    assert!(valid_hostname("api--team.example.app"));
    assert!(valid_hostname("a.b"));
    assert!(!valid_hostname("no_dots"));
    assert!(!valid_hostname("-bad.example.com"));
    assert!(!valid_hostname("bad-.example.com"));
    assert!(!valid_hostname("a..b.com"));
    assert!(!valid_hostname(&format!("{}.com", "a".repeat(64))));
    assert!(!valid_hostname("UPPER.com"));
}

/// T11/F6: shared TS↔Rust boundary vectors — both runtimes must
/// agree on EVERY verdict. The fixture lives at the repo `shared/`
/// root so drift between implementations fails both suites.
#[test]
fn shared_boundary_vectors() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../shared/of-desired-boundary-vectors.json");
    let raw =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let cases = doc["cases"].as_array().expect("cases array");
    assert!(cases.len() >= 50, "fixture shrank — regression?");
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let field = case["field"].as_str().unwrap();
        let value = case["value"].as_str().unwrap();
        let expect = case["expect"].as_str().unwrap();
        let actual = match field {
            "identifier" => valid_identifier(value, MAX_IDENTIFIER_LEN),
            "workerName" => valid_worker_name(value),
            "bindingName" | "doClassName" => valid_binding_name(value),
            "bucket" => valid_bucket_name(value),
            "hostname" => valid_hostname(value),
            "cron" => valid_cron_expression(value),
            "compatDate" => valid_compat_date(value),
            "compatFlag" => valid_compat_flag(value),
            "lowerHex64" => is_lower_hex(value, 64),
            "workflowName" => valid_workflow_name(value),
            other => panic!("unknown field {other} in case {name}"),
        };
        assert_eq!(
            actual,
            expect == "accept",
            "case {name}: field={field} value={value:?} expected {expect}"
        );
    }
}
