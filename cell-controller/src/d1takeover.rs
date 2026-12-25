//! Cell-side execution of D1 writer-takeover ops.
//!
//! Unlike PROMOTE (which targets a follower endpoint), TAKEOVER targets the
//! local writer of-sql on the cell where the replacement writer must come up.
//! The data plane owns the local root and object-store credentials, rebuilds
//! the newest committed image, and returns the new epoch/lsn for the control
//! plane to publish with writerAddr.

use serde_json::Value;
use std::time::Duration;

use crate::d1ops::{read_body_capped, CappedBody};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const POLL_CAP: Duration = Duration::from_secs(15 * 60);

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Validate the strict control-plane payload and return the epoch the caller
/// expects to take over. `writerAddr` and `reason` are control-plane
/// audit/routing metadata and are never forwarded to of-sql.
pub fn takeover_payload(payload: &Value) -> Result<u64, String> {
    let Some(obj) = payload.as_object() else {
        return Err("takeover payload must be an object".into());
    };
    for key in obj.keys() {
        if !matches!(key.as_str(), "expectedEpoch" | "writerAddr" | "reason") {
            return Err(format!("takeover payload key '{key}' unknown"));
        }
    }
    let epoch = obj
        .get("expectedEpoch")
        .and_then(|v| v.as_u64())
        .ok_or("expectedEpoch must be u64")?;
    if epoch == 0 || epoch > 9_007_199_254_740_991 {
        return Err("expectedEpoch must be a positive JSON safe integer".into());
    }
    if let Some(v) = obj.get("writerAddr") {
        let addr = v.as_str().ok_or("writerAddr must be a string")?;
        if addr.is_empty()
            || addr.len() > 256
            || addr.ends_with('/')
            || addr.chars().any(|c| c.is_whitespace())
            || !(addr.starts_with("http://") || addr.starts_with("https://"))
        {
            return Err("writerAddr must be an http(s) URL without a trailing slash".into());
        }
    }
    if let Some(v) = obj.get("reason") {
        let reason = v.as_str().ok_or("reason must be a string")?;
        if reason.len() > 512 {
            return Err("reason must be at most 512 bytes".into());
        }
    }
    Ok(epoch)
}

async fn read_json(resp: reqwest::Response) -> Result<Value, String> {
    match read_body_capped(resp, MAX_RESPONSE_BYTES).await? {
        CappedBody::Complete(bytes) => serde_json::from_slice(&bytes)
            .map_err(|_| "of-sql takeover non-JSON response".to_string()),
        CappedBody::Oversized { .. } => Err("of-sql takeover response too large".into()),
    }
}

fn response_error(value: &Value, fallback: &str) -> String {
    let code = value
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or(fallback);
    match value.get("message").and_then(|v| v.as_str()) {
        Some(message) if !message.is_empty() => format!("{code}: {message}"),
        _ => code.to_string(),
    }
}

/// Writer-generated job ids are lowercase hex. The id becomes part of the
/// signed poll path, so never interpolate slashes, control characters or
/// query text returned over the wire.
fn valid_takeover_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// A takeover that reports success must have advanced exactly the epoch the
/// control plane attested and must carry the committed lsn it will publish.
fn valid_outcome(outcome: &Value, expected_epoch: u64) -> bool {
    outcome.get("epoch").and_then(|v| v.as_u64()) == Some(expected_epoch + 1)
        && outcome.get("lsn").and_then(|v| v.as_u64()).is_some()
}

/// Start `/internal/dbs/<id>/takeover` on the local writer endpoint and poll
/// it to a terminal state. The op deadline bounds the whole operation; if the
/// poll times out, of-sql may still finish writer-side and a retry resumes by
/// the manifest promotion marker.
pub async fn takeover_db(
    http: &reqwest::Client,
    endpoint: &str,
    signer: &of_provider::d1::SqlAuthSigner,
    timeout: Duration,
    database_id: &str,
    payload: &Value,
    expires_at: Option<i64>,
) -> Result<Value, String> {
    if let Some(deadline) = expires_at {
        if unix_now_secs() >= deadline {
            return Err("dispatch deadline passed".into());
        }
    }
    let expected_epoch = takeover_payload(payload)?;
    let path = format!("/internal/dbs/{database_id}/takeover");
    let body = serde_json::to_vec(&serde_json::json!({"expectedEpoch": expected_epoch}))
        .map_err(|e| format!("takeover payload: {e}"))?;
    let auth = signer.sign("POST", &path, &body, 0, 0);
    let resp = tokio::time::timeout(
        timeout,
        http.post(format!("{endpoint}{path}"))
            .header(of_provider::d1::SQL_AUTH_HEADER, auth)
            .header(of_provider::d1::SQL_EPOCH_HEADER, "0")
            .header(of_provider::d1::SQL_SEQ_HEADER, "0")
            .header("content-type", "application/json")
            .body(body)
            .send(),
    )
    .await
    .map_err(|_| "request timeout".to_string())?
    .map_err(|e| format!("transport: {e}"))?;
    let status = resp.status();
    let value = read_json(resp).await?;
    if status.as_u16() != 202 {
        return Err(format!(
            "{} (HTTP {})",
            response_error(&value, "takeover rejected"),
            status.as_u16()
        ));
    }
    let takeover_id = value
        .get("takeoverId")
        .and_then(|v| v.as_str())
        .ok_or("takeover response missing takeoverId")?;
    if !valid_takeover_id(takeover_id) {
        return Err("takeover response invalid takeoverId".into());
    }

    let cap = std::time::Instant::now() + POLL_CAP;
    let deadline = expires_at
        .map(|secs| {
            let remaining =
                (secs.saturating_sub(unix_now_secs()).max(0) as u64).min(POLL_CAP.as_secs());
            std::time::Instant::now() + Duration::from_secs(remaining)
        })
        .map(|d| d.min(cap))
        .unwrap_or(cap);
    let poll_path = format!("{path}/{takeover_id}");
    let mut pause = Duration::from_millis(250);
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(
                "takeover did not finish within the op deadline; it may still complete writer-side (check database state before retrying)"
                    .into(),
            );
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(Duration::from_secs(2));
        let auth = signer.sign("GET", &poll_path, b"", 0, 0);
        let resp = match tokio::time::timeout(
            timeout,
            http.get(format!("{endpoint}{poll_path}"))
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "0")
                .header(of_provider::d1::SQL_SEQ_HEADER, "0")
                .send(),
        )
        .await
        {
            Ok(Ok(resp)) => resp,
            // Poll transport failures are not the takeover outcome.
            _ => continue,
        };
        let status = resp.status();
        let value = read_json(resp).await.unwrap_or_default();
        if status == reqwest::StatusCode::NOT_FOUND {
            // Job state is deliberately in memory. After an of-sql restart the
            // job will never reappear; fail the op promptly so the control
            // plane can retry it. The retry is the safe resume path: it either
            // starts from the unchanged pre-takeover head or completes the
            // post-CAS adoption through the manifest promotion marker.
            return Err(format!(
                "takeover job lost writer-side ({}); retry the op to resume",
                response_error(&value, "unknown takeoverId")
            ));
        }
        match value.get("status").and_then(|v| v.as_str()) {
            Some("done") => {
                let outcome = value.get("outcome").cloned().unwrap_or(value);
                if !valid_outcome(&outcome, expected_epoch) {
                    return Err("takeover outcome has wrong or missing epoch/lsn".into());
                }
                return Ok(outcome);
            }
            Some("failed") => {
                return Err(value
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("takeover failed")
                    .to_string())
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::takeover_payload;

    #[test]
    fn takeover_id_validation_rejects_path_text() {
        assert!(super::valid_takeover_id("abc123"));
        assert!(!super::valid_takeover_id("../status"));
        assert!(!super::valid_takeover_id("abc?x=1"));
        assert!(!super::valid_takeover_id("ABC123"));
        assert!(!super::valid_takeover_id(""));
    }

    #[test]
    fn outcome_must_advance_the_expected_epoch_and_carry_lsn() {
        assert!(super::valid_outcome(
            &serde_json::json!({"epoch": 8, "lsn": 42}),
            7
        ));
        assert!(!super::valid_outcome(
            &serde_json::json!({"epoch": 7, "lsn": 42}),
            7
        ));
        assert!(!super::valid_outcome(
            &serde_json::json!({"epoch": 9, "lsn": 42}),
            7
        ));
        assert!(!super::valid_outcome(&serde_json::json!({"epoch": 8}), 7));
    }

    #[test]
    fn payload_is_strict() {
        assert_eq!(
            takeover_payload(&serde_json::json!({
                "expectedEpoch": 7,
                "writerAddr": "http://of-sql-writer-1:8082",
                "reason": "node lost"
            }))
            .unwrap(),
            7
        );
        assert!(takeover_payload(&serde_json::json!({})).is_err());
        assert!(takeover_payload(&serde_json::json!({"expectedEpoch": 0})).is_err());
        assert!(takeover_payload(&serde_json::json!({"expectedEpoch": u64::MAX})).is_err());
        assert!(
            takeover_payload(&serde_json::json!({"expectedEpoch": 1, "generation": "x"})).is_err()
        );
        assert!(takeover_payload(&serde_json::json!({
            "expectedEpoch": 1,
            "writerAddr": "https://example.test/"
        }))
        .is_err());
        assert!(takeover_payload(&serde_json::json!({
            "expectedEpoch": 1,
            "reason": {"not": "text"}
        }))
        .is_err());
        assert!(takeover_payload(&serde_json::json!({
            "expectedEpoch": 1,
            "reason": "x".repeat(513)
        }))
        .is_err());
    }
    #[tokio::test]
    async fn unknown_poll_job_fails_fast_so_the_op_can_resume() {
        use axum::response::IntoResponse;
        use axum::routing::{get, post};
        use axum::Json;

        async fn start() -> impl IntoResponse {
            (
                axum::http::StatusCode::ACCEPTED,
                Json(serde_json::json!({"status": "accepted", "takeoverId": "abc123"})),
            )
        }
        async fn missing() -> impl IntoResponse {
            (
                axum::http::StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "error": "OF_TAKEOVER_UNKNOWN_JOB",
                    "message": "unknown takeoverId"
                })),
            )
        }
        let app = axum::Router::new()
            .route("/internal/dbs/{id}/takeover", post(start))
            .route("/internal/dbs/{id}/takeover/{takeover_id}", get(missing));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let err = super::takeover_db(
            &reqwest::Client::new(),
            &format!("http://{addr}"),
            &of_provider::d1::SqlAuthSigner::new(b"test-secret".to_vec()),
            std::time::Duration::from_secs(1),
            "abcdefghijklmnopqrstuvwxyz",
            &serde_json::json!({"expectedEpoch": 7}),
            Some(now + 2),
        )
        .await
        .expect_err("a lost writer-side job must fail instead of polling forever");
        assert!(err.contains("lost"), "{err}");
    }

    #[tokio::test]
    async fn expired_op_sends_no_start_request() {
        use axum::extract::State;
        use axum::response::IntoResponse;
        use axum::routing::post;
        use axum::Json;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Fake {
            posts: Arc<Mutex<usize>>,
        }
        async fn start(State(fake): State<Fake>) -> impl IntoResponse {
            *fake.posts.lock().unwrap() += 1;
            (
                axum::http::StatusCode::ACCEPTED,
                Json(serde_json::json!({"status": "accepted", "takeoverId": "abc123"})),
            )
        }
        let fake = Fake::default();
        let app = axum::Router::new()
            .route("/internal/dbs/{id}/takeover", post(start))
            .with_state(fake.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let now = super::unix_now_secs();
        let err = super::takeover_db(
            &reqwest::Client::new(),
            &format!("http://{addr}"),
            &of_provider::d1::SqlAuthSigner::new(b"test-secret".to_vec()),
            std::time::Duration::from_secs(1),
            "abcdefghijklmnopqrstuvwxyz",
            &serde_json::json!({"expectedEpoch": 7}),
            Some(now - 1),
        )
        .await
        .expect_err("an expired op must stop before starting writer-side work");
        assert!(err.contains("dispatch deadline passed"), "{err}");
        assert_eq!(*fake.posts.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn posts_only_expected_epoch_and_polls_epoch_lsn() {
        use axum::extract::{Path, State};
        use axum::response::IntoResponse;
        use axum::routing::{get, post};
        use axum::Json;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Fake {
            posts: Arc<Mutex<Vec<serde_json::Value>>>,
            polls: Arc<Mutex<usize>>,
        }
        async fn start(
            State(fake): State<Fake>,
            Path(_id): Path<String>,
            Json(body): Json<serde_json::Value>,
        ) -> impl IntoResponse {
            fake.posts.lock().unwrap().push(body);
            (
                axum::http::StatusCode::ACCEPTED,
                Json(serde_json::json!({"status": "accepted", "takeoverId": "abc123"})),
            )
        }
        async fn poll(State(fake): State<Fake>) -> impl IntoResponse {
            *fake.polls.lock().unwrap() += 1;
            Json(serde_json::json!({
                "status": "done",
                "outcome": {"success": true, "epoch": 8, "lsn": 42}
            }))
        }
        let fake = Fake::default();
        let app = axum::Router::new()
            .route("/internal/dbs/{id}/takeover", post(start))
            .route("/internal/dbs/{id}/takeover/{takeover_id}", get(poll))
            .with_state(fake.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Exercise the D1OpsExecutor dispatch as well as the helper: if the
        // TAKEOVER match arm is disconnected, this test fails even though the
        // writer-side endpoint contract above is correct.
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        of_securefs::atomic_write(&secret, b"d1ops-test-secret-0123456789abcdef-Q7", 0o600)
            .unwrap();
        let exec = crate::d1ops::D1OpsExecutor::new(&crate::d1ops::D1SqlConfig {
            endpoint: format!("http://{addr}"),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 2,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let ack = exec
            .execute(&crate::d1ops::D1Op {
                id: "op-takeover".into(),
                seq: 1,
                kind: crate::d1ops::D1OpKind::Takeover,
                database_id: "abcdefghijklmnopqrstuvwxyz".into(),
                payload: serde_json::json!({
                    "expectedEpoch": 7,
                    "writerAddr": "http://of-sql-writer-1:8082",
                    "reason": "node lost"
                }),
                tenant_id: None,
                // A far-future control-plane deadline must clamp to the polling
                // cap instead of overflowing Instant arithmetic.
                expires_at: Some(i64::MAX),
                chan: 0,
            })
            .await;
        assert_eq!(ack.status, "DONE", "{:?}", ack.error);
        let result = ack.result.unwrap();
        assert_eq!(result["epoch"], 8);
        assert_eq!(result["lsn"], 42);
        assert_eq!(
            fake.posts.lock().unwrap().as_slice(),
            &[serde_json::json!({"expectedEpoch": 7})]
        );
        assert!(*fake.polls.lock().unwrap() >= 1);
    }
}
