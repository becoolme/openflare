//! Issue #544: a peer that sends headers and then stalls (or drips) the
//! request body must not hold one of the bounded writer concurrency permits,
//! and every body-reading route must give up at the configured deadline.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use of_sql::wire::{self, AppState};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncWriteExt, DuplexStream};
use tower::ServiceExt;

const DBID: &str = "01jqqm3b4y6zq8f0v2w5x7k9ae";
const STREAM_ID: &str = "0123456789abcdef0123456789abcdef";
const QUEUE_ID: &str = "01jqqm3b4y6zq8f0v2w5x7k9ae";
const BODY_READ_TIMEOUT: Duration = Duration::from_millis(200);

fn state(tmp: &TempDir) -> AppState {
    AppState::new(tmp.path().join("dbs"), [9u8; 32])
        // One permit makes it unambiguous whether a request grabbed it.
        .with_permits(1)
        .with_body_read_timeout(BODY_READ_TIMEOUT)
}

/// A request body that delivers one byte and then never finishes (the writer
/// half stays open, so the reader sees neither more data nor EOF).
async fn stalled_request(uri: &str) -> (Request<Body>, DuplexStream) {
    let (mut tx, rx) = tokio::io::duplex(64);
    tx.write_all(b"{").await.unwrap();
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(rx));
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_LENGTH, "64")
        .body(body)
        .unwrap();
    (req, tx)
}

async fn expect_bounded_body(st: &AppState, app: axum::Router, uri: &str) {
    let (req, _writer) = stalled_request(uri).await;
    let task = tokio::spawn(async move { app.oneshot(req).await.unwrap() });
    // Give the handler time to start the body read. If a permit were taken
    // before the read, the single-permit pool would now be empty.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        st.permits.available_permits(),
        1,
        "{uri}: a stalled pre-auth body must not hold a writer permit"
    );
    let res = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap_or_else(|_| panic!("{uri}: body read was not bounded"))
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::REQUEST_TIMEOUT,
        "{uri}: expected the body deadline to refuse the request"
    );
    assert_eq!(st.permits.available_permits(), 1, "{uri}");
}

#[tokio::test]
async fn stalled_pre_auth_body_is_bounded_and_never_takes_a_writer_permit() {
    let tmp = TempDir::new().unwrap();
    let st = state(&tmp);
    let app = wire::app(st.clone());
    // Every route that collects a request body, across all resource kinds.
    let routes = [
        format!("/dbs/{DBID}/execute"),
        format!("/dbs/{DBID}/query"),
        format!("/dbs/{DBID}/dump"),
        format!("/dbs/{DBID}/drop"),
        "/internal/stats".to_string(),
        format!("/streams/{STREAM_ID}/produce"),
        format!("/queues/{QUEUE_ID}/send"),
        format!("/internal/dbs/{DBID}/time-travel"),
        format!("/internal/dbs/{DBID}/export"),
        format!("/internal/dbs/{DBID}/import?jobId=job-1"),
    ];
    for uri in routes {
        expect_bounded_body(&st, app.clone(), &uri).await;
    }
    // No refused request reached allocation, lookup or deletion.
    assert!(st.registry.diagnostics().is_empty());
}
