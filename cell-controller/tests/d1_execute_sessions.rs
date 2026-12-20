//! D1 EXECUTE session propagation and engine-wire behavior against loopback
//! of-sql stand-ins, plus one real signed of-sql round trip.

use cell_controller::d1ops::{D1Op, D1OpKind, D1OpsExecutor, D1SqlConfig};
use of_sql::service::ServiceAuth;
use of_sql::wire::{self, AppState};

const SECRET: &[u8] = b"d1-execute-session-test-secret-0123456789ab";
const DB: &str = "01jqqm3b4y6zq8f0v2w5x7k9ah";

fn write_test_secret(path: &std::path::Path) {
    of_securefs::atomic_write(path, SECRET, 0o600).unwrap();
}

fn op(seq: i64, kind: D1OpKind, db: &str, payload: serde_json::Value) -> D1Op {
    D1Op {
        id: format!("op-{seq}"),
        seq,
        chan: 0,
        kind,
        database_id: db.to_string(),
        payload,
        tenant_id: None,
        expires_at: None,
    }
}

/// Executor against a local stub endpoint. The stub is the only peer;
/// nothing leaves loopback.
fn exec_at(endpoint: &str, dir: &tempfile::TempDir, timeout_secs: u64) -> D1OpsExecutor {
    let secret = dir.path().join("d1.secret");
    write_test_secret(&secret);
    D1OpsExecutor::new(&D1SqlConfig {
        endpoint: endpoint.to_string(),
        auth_secret_file: secret.to_string_lossy().into(),
        timeout_secs,
        promote_endpoint: None,
        auto_failover: Vec::new(),
    })
    .unwrap()
}

fn exec_at_unused_port(dir: &tempfile::TempDir) -> D1OpsExecutor {
    exec_at("http://127.0.0.1:1", dir, 1)
}

struct RecordedExecute {
    session: Option<String>,
    body_text: String,
    body_json: serde_json::Value,
}

type RecordedRequests = std::sync::Arc<std::sync::Mutex<Vec<RecordedExecute>>>;

#[derive(Clone)]
struct RecordingExecuteState {
    requests: RecordedRequests,
    bookmark: Option<&'static str>,
}

/// Recording of-sql stand-in for the EXECUTE wire: captures the session
/// header and exact JSON batch, and can answer with the bookmark header
/// of-sql emits on a successful write.
async fn recording_execute_server(
    bookmark: Option<&'static str>,
) -> (String, RecordedRequests, tokio::task::JoinHandle<()>) {
    async fn record(
        axum::extract::State(state): axum::extract::State<RecordingExecuteState>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;

        let session = headers
            .get(of_provider::d1::BOOKMARK_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body_text = String::from_utf8(body.to_vec()).unwrap();
        let body_json: serde_json::Value = serde_json::from_str(&body_text).unwrap();
        state.requests.lock().unwrap().push(RecordedExecute {
            session,
            body_text,
            body_json,
        });
        let mut response = axum::Json(serde_json::json!({"success": true})).into_response();
        if let Some(bookmark) = state.bookmark {
            response.headers_mut().insert(
                of_provider::d1::BOOKMARK_HEADER,
                axum::http::HeaderValue::from_static(bookmark),
            );
        }
        response
    }

    let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let state = RecordingExecuteState {
        requests: requests.clone(),
        bookmark,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new()
        .route("/dbs/{id}/execute", axum::routing::post(record))
        .with_state(state);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), requests, server)
}

#[tokio::test]
async fn execute_with_session_sends_header_and_strips_session_from_statement() {
    let (base, requests, server) = recording_execute_server(None).await;
    let dir = tempfile::tempdir().unwrap();
    let exec = exec_at(&base, &dir, 2);
    let ack = exec
        .execute(&op(
            1,
            D1OpKind::Execute,
            &"a".repeat(26),
            serde_json::json!({
                "sql": "select 1",
                "params": [],
                "session": "first-primary"
            }),
        ))
        .await;
    assert_eq!(ack.status, "DONE", "{:?}", ack.error);
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].session.as_deref(), Some("first-primary"));
    assert_eq!(
        requests[0].body_json,
        serde_json::json!([{ "sql": "select 1", "params": [] }]),
        "session is transport metadata, never part of the SqlStmt body"
    );
    server.abort();
}

#[tokio::test]
async fn execute_ack_carries_engine_bookmark() {
    const BOOKMARK: &str = "0000000000000001-000000000000002a-0123456789abcdef";
    let (base, requests, server) = recording_execute_server(Some(BOOKMARK)).await;
    let dir = tempfile::tempdir().unwrap();
    let exec = exec_at(&base, &dir, 2);
    let ack = exec
        .execute(&op(
            1,
            D1OpKind::Execute,
            &"a".repeat(26),
            serde_json::json!({"sql": "select 1", "session": "first-unconstrained"}),
        ))
        .await;
    assert_eq!(ack.status, "DONE", "{:?}", ack.error);
    assert_eq!(ack.bookmark.as_deref(), Some(BOOKMARK));
    assert_eq!(requests.lock().unwrap().len(), 1);
    server.abort();
}

#[tokio::test]
async fn execute_without_session_sends_the_same_request_as_before() {
    let (base, requests, server) = recording_execute_server(None).await;
    let dir = tempfile::tempdir().unwrap();
    let exec = exec_at(&base, &dir, 2);
    let ack = exec
        .execute(&op(
            1,
            D1OpKind::Execute,
            &"a".repeat(26),
            serde_json::json!({"sql": "select 1", "params": []}),
        ))
        .await;
    assert_eq!(ack.status, "DONE", "{:?}", ack.error);
    assert_eq!(ack.bookmark, None);
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].session, None);
    assert_eq!(
        requests[0].body_text,
        serde_json::json!([serde_json::json!({"sql": "select 1", "params": []})]).to_string(),
        "a payload without session is byte-for-byte the pre-session request"
    );
    server.abort();
}

#[tokio::test]
async fn execute_rejects_invalid_session_before_network() {
    let dir = tempfile::tempdir().unwrap();
    let exec = exec_at_unused_port(&dir);
    for session in [
        serde_json::json!(null),
        serde_json::json!(1),
        serde_json::json!(""),
        serde_json::json!("bad\nbookmark"),
        serde_json::json!("x".repeat(513)),
    ] {
        let ack = exec
            .execute(&op(
                1,
                D1OpKind::Execute,
                &"a".repeat(26),
                serde_json::json!({"sql": "select 1", "session": session}),
            ))
            .await;
        assert_eq!(ack.status, "FAILED");
        assert!(
            ack.error
                .as_deref()
                .unwrap_or_default()
                .contains("execute session"),
            "{:?}",
            ack.error
        );
    }
}

#[tokio::test]
async fn execute_session_round_trips_a_real_engine_bookmark() {
    let tmp = tempfile::tempdir().unwrap();
    let secret_file = tmp.path().join("service.secret");
    of_securefs::atomic_write(&secret_file, SECRET, 0o600).unwrap();

    let mut state = AppState::new(tmp.path().join("dbs"), [7u8; 32]);
    state.auth = Some(ServiceAuth::new(SECRET.to_vec()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = wire::app(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let exec = D1OpsExecutor::new(&D1SqlConfig {
        endpoint: format!("http://{addr}"),
        auth_secret_file: secret_file.to_string_lossy().into(),
        timeout_secs: 5,
        promote_endpoint: None,
        auto_failover: Vec::new(),
    })
    .unwrap();
    let ack = exec
        .execute(&op(
            1,
            D1OpKind::Execute,
            DB,
            serde_json::json!({
                "sql": "select 1",
                "session": "first-primary"
            }),
        ))
        .await;

    assert_eq!(ack.status, "DONE", "{:?}", ack.error);
    let bookmark = ack.bookmark.expect("of-sql success carries a bookmark");
    assert_eq!(
        bookmark.len(),
        50,
        "epoch-lsn-signature bookmark: {bookmark}"
    );
    assert!(
        bookmark.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'),
        "unexpected bookmark shape: {bookmark}"
    );
}

#[tokio::test]
async fn execute_rejects_bad_database_id_without_network() {
    // Executor with an unreachable endpoint — bad id must fail BEFORE any
    // socket call (no transport error possible).
    let dir = tempfile::tempdir().unwrap();
    let exec = exec_at_unused_port(&dir);
    let ack = exec
        .execute(&op(
            1,
            D1OpKind::Execute,
            "../escape",
            serde_json::json!({"sql":"select 1"}),
        ))
        .await;
    assert_eq!(ack.status, "FAILED");
    assert_eq!(ack.error.as_deref(), Some("invalid resourceId"));
}

#[tokio::test]
async fn execute_unreachable_backend_fails_op_not_process() {
    let dir = tempfile::tempdir().unwrap();
    let exec = exec_at_unused_port(&dir);
    let ack = exec
        .execute(&op(
            9,
            D1OpKind::Execute,
            &"a".repeat(26),
            serde_json::json!({"sql":"select 1","params":[]}),
        ))
        .await;
    assert_eq!(ack.status, "FAILED");
    assert!(ack.error.unwrap().contains("transport"));
}

#[tokio::test]
async fn expired_op_is_never_executed() {
    let dir = tempfile::tempdir().unwrap();
    let exec = exec_at_unused_port(&dir);
    let mut o = op(
        1,
        D1OpKind::Execute,
        &"a".repeat(26),
        serde_json::json!({"sql":"select 1"}),
    );
    // Deadline already passed -> EXPIRED before any socket call (the
    // endpoint is unreachable; a transport attempt would fail differently).
    o.expires_at = Some(1);
    let ack = exec.execute(&o).await;
    assert_eq!(ack.status, "EXPIRED");
    assert_eq!(ack.error.as_deref(), Some("dispatch deadline passed"));
    // Future deadline -> proceeds (fails on transport, not EXPIRED).
    o.expires_at = Some(i64::MAX / 2);
    let ack = exec.execute(&o).await;
    assert_eq!(ack.status, "FAILED");
    assert!(ack.error.unwrap().contains("transport"));
    // DROP ops carry no expiry (cleanup must not be abandoned).
    let o = op(2, D1OpKind::Drop, &"a".repeat(26), serde_json::json!({}));
    assert!(o.expires_at.is_none());
}

/// RV-R68: a typed `{success:false}` body on a 5xx is an OUTCOME the op
/// carries, not a transport error.
#[tokio::test]
async fn typed_engine_failure_survives_the_capped_read() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            axum::Router::new().route(
                "/dbs/{id}/execute",
                axum::routing::post(|| async {
                    (
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(serde_json::json!({
                            "success": false,
                            "error": "writer unavailable",
                            "code": "OF_UNAVAILABLE",
                            "retryable": true
                        })),
                    )
                }),
            ),
        )
        .await
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let exec = exec_at(&format!("http://{addr}"), &dir, 2);
    let ack = exec
        .execute(&op(
            1,
            D1OpKind::Execute,
            &"a".repeat(26),
            serde_json::json!({"sql": "select 1"}),
        ))
        .await;
    assert_eq!(ack.status, "DONE", "{:?}", ack.error);
    let result = ack.result.unwrap();
    assert_eq!(result["success"], serde_json::json!(false));
    assert_eq!(result["code"], serde_json::json!("OF_UNAVAILABLE"));
    assert_eq!(result["retryable"], serde_json::json!(true));
    server.abort();
}
