//! Resend email adapter: upstream response bodies are read with a hard
//! cap, while ordinary success responses still parse normally.

use std::time::Duration;

use axum::http::{header::CONTENT_TYPE, StatusCode};
use axum::routing::post;
use axum::Router;
use of_provider::email::{
    validate_send, EmailBackend, EmailError, NormalizedEmail, ResendBackend,
    EMAIL_MAX_RESPONSE_BYTES,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Serve `status` + `body` on a loopback `/emails` endpoint and return
/// the base endpoint the adapter expects.
async fn spawn_resend(status: StatusCode, body: String) -> (String, oneshot::Sender<()>) {
    let app = Router::new().route(
        "/emails",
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
    (format!("http://{addr}"), stop)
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

async fn resend_send(status: StatusCode, body: String) -> Result<String, EmailError> {
    let (endpoint, stop) = spawn_resend(status, body).await;
    let backend =
        ResendBackend::new(endpoint, "token".to_string(), Duration::from_secs(5)).expect("client");
    let result = backend.send(&message()).await;
    stop.send(()).ok();
    result
}

#[tokio::test]
async fn resend_success_id_is_used() {
    let id = resend_send(StatusCode::OK, r#"{"id":"resend-123"}"#.to_string())
        .await
        .expect("send succeeds");
    assert_eq!(id, "resend-123");
}

#[tokio::test]
async fn resend_oversized_error_body_uses_the_generic_rejection() {
    let mut body = String::from(r#"{"message":"uncapped-message","padding":""#);
    body.push_str(&"x".repeat(EMAIL_MAX_RESPONSE_BYTES));
    body.push_str(r#""}"#);
    let err = resend_send(StatusCode::UNPROCESSABLE_ENTITY, body)
        .await
        .expect_err("upstream rejection");
    assert_eq!(err.code, "E_VALIDATION_ERROR");
    assert_eq!(err.message, "resend rejected the send");
}

#[tokio::test]
async fn resend_oversized_success_body_is_capped() {
    // A valid id inside a body over EMAIL_MAX_RESPONSE_BYTES must not be
    // parsed: the bounded reader discards the over-cap response and the
    // success path falls back to the generic acceptance id.
    let mut body = String::from(r#"{"id":"uncapped-id","padding":""#);
    body.push_str(&"x".repeat(EMAIL_MAX_RESPONSE_BYTES));
    body.push_str(r#""}"#);
    let id = resend_send(StatusCode::OK, body)
        .await
        .expect("oversized upstream body does not fail the send");
    assert_eq!(id, "resend-accepted");
}
