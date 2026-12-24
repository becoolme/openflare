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

    let cap = std::time::Instant::now() + POLL_CAP;
    let deadline = expires_at
        .map(|secs| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let remaining = (secs.saturating_sub(now).max(0) as u64).min(POLL_CAP.as_secs());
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
        let value = read_json(resp).await.unwrap_or_default();
        match value.get("status").and_then(|v| v.as_str()) {
            Some("done") => {
                let outcome = value.get("outcome").cloned().unwrap_or(value);
                if outcome.get("epoch").and_then(|v| v.as_u64()).is_none()
                    || outcome.get("lsn").and_then(|v| v.as_u64()).is_none()
                {
                    return Err("takeover outcome missing epoch/lsn".into());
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

        let http = reqwest::Client::new();
        let signer = of_provider::d1::SqlAuthSigner::new(b"test-secret".to_vec());
        let result = super::takeover_db(
            &http,
            &format!("http://{addr}"),
            &signer,
            std::time::Duration::from_secs(2),
            "abcdefghijklmnopqrstuvwxyz",
            &serde_json::json!({
                "expectedEpoch": 7,
                "writerAddr": "http://of-sql-writer-1:8082",
                "reason": "node lost"
            }),
            // A far-future control-plane deadline must clamp to the polling
            // cap instead of overflowing Instant arithmetic.
            Some(i64::MAX),
        )
        .await
        .unwrap();
        assert_eq!(result["epoch"], 8);
        assert_eq!(result["lsn"], 42);
        assert_eq!(
            fake.posts.lock().unwrap().as_slice(),
            &[serde_json::json!({"expectedEpoch": 7})]
        );
        assert!(*fake.polls.lock().unwrap() >= 1);
    }
}
