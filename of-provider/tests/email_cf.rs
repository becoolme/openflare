//! CF email adapter: upstream error codes only pass through when they
//! are on the documented allowlist, and response bodies are read with a
//! hard cap.

use std::time::Duration;

use axum::http::{header::CONTENT_TYPE, StatusCode};
use axum::routing::post;
use axum::Router;
use of_provider::email::{
    validate_send, CfEmailBackend, EmailBackend, NormalizedEmail, EMAIL_MAX_RESPONSE_BYTES,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Serve `status` + `body` on a loopback `/send` endpoint.
async fn spawn_cf(status: StatusCode, body: String) -> (String, oneshot::Sender<()>) {
    let app = Router::new().route(
        "/send",
        post(move || {
            let body = body.clone();
            async move { (status, [(CONTENT_TYPE, "application/json")], body) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                rx.await.ok();
            })
            .await
            .ok();
    });
    (format!("http://{addr}/send"), stop)
}

fn message() -> NormalizedEmail {
    validate_send(
        br#"{
            "from": {"email": "hello@example.com"},
            "to": [{"email": "user@example.com"}],
            "subject": "hi",
            "text": "hello"
        }"#,
    )
    .unwrap()
}

async fn cf_error(status: StatusCode, body: String) -> (String, bool) {
    let (endpoint, stop) = spawn_cf(status, body).await;
    let backend =
        CfEmailBackend::new(endpoint, "token".to_string(), Duration::from_secs(5)).expect("client");
    let err = backend.send(&message()).await.expect_err("must fail");
    stop.send(()).ok();
    (err.code.into_owned(), err.retryable)
}

#[tokio::test]
async fn cf_error_code_from_allowlist_is_passed_through() {
    let (code, retryable) = cf_error(
        StatusCode::TOO_MANY_REQUESTS,
        r#"{"errors":[{"code_name":"E_RATE_LIMIT_EXCEEDED","message":"slow down"}]}"#.to_string(),
    )
    .await;
    assert_eq!(code, "E_RATE_LIMIT_EXCEEDED");
    assert!(retryable);
}

#[tokio::test]
async fn cf_error_code_field_uses_the_same_allowlist() {
    let (code, retryable) = cf_error(
        StatusCode::BAD_REQUEST,
        r#"{"errors":[{"code":"E_SENDER_NOT_VERIFIED","message":"verify it"}]}"#.to_string(),
    )
    .await;
    assert_eq!(code, "E_SENDER_NOT_VERIFIED");
    assert!(!retryable);
}

#[tokio::test]
async fn cf_unknown_error_code_falls_back() {
    let (code, retryable) = cf_error(
        StatusCode::BAD_REQUEST,
        r#"{"errors":[{"code_name":"E_NOT_A_REAL_CODE","message":"nope"}]}"#.to_string(),
    )
    .await;
    assert_eq!(code, "E_DELIVERY_FAILED");
    assert!(!retryable);
}

#[tokio::test]
async fn cf_overlong_error_code_falls_back() {
    // Identifier-shaped but far past any documented code.
    let long = format!("E_{}", "A".repeat(128));
    let body = serde_json::json!({"errors": [{"code_name": long, "message": "nope"}]}).to_string();
    let (code, _) = cf_error(StatusCode::BAD_REQUEST, body).await;
    assert_eq!(code, "E_DELIVERY_FAILED");
}

#[tokio::test]
async fn cf_oversized_error_body_is_capped() {
    // A valid code after the cap must not be parsed from an oversized
    // body; the capped read yields the generic fallback instead.
    let mut body = String::from(r#"{"errors":[{"code_name":"E_RATE_LIMIT_EXCEEDED","message":""#);
    body.push_str(&"x".repeat(EMAIL_MAX_RESPONSE_BYTES));
    body.push_str(r#""}]}"#);
    let (code, retryable) = cf_error(StatusCode::TOO_MANY_REQUESTS, body).await;
    assert_eq!(code, "E_DELIVERY_FAILED");
    assert!(retryable);
}
