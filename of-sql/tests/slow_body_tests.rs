//! Issue #544: a peer that sends headers and then stalls (or drips) the
//! request body must not hold one of the bounded writer concurrency permits,
//! and every body-reading route must give up at the configured deadline.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use of_sql::service::{ServiceAuth, AUTH_HEADER};
use of_sql::wire::{self, AppState};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::sync::Semaphore;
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
        // The import route reads under the longer of the two deadlines.
        .with_transfer(BODY_READ_TIMEOUT, 4 * 1024 * 1024, tmp.path().join("spool"))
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

/// Issue #859: the drop routes buffered a pre-auth body without any bound on
/// how many unauthenticated peers could do that at once, so enough concurrent
/// slow bodies could exhaust process memory. A small permit pool now admits
/// them, and the request is registered for the drain before the read.
#[tokio::test]
async fn pre_auth_drop_bodies_are_bounded_in_count() {
    let tmp = TempDir::new().unwrap();
    // A generous body deadline makes the difference visible: a refused drop
    // must answer long before a body read would give up.
    let st = state(&tmp)
        .with_body_read_timeout(Duration::from_secs(2))
        .with_drop_permits(1);
    let app = wire::app(st.clone());
    let (req, _writer1) = stalled_request(&format!("/dbs/{DBID}/drop")).await;
    let first_app = app.clone();
    let first = tokio::spawn(async move { first_app.oneshot(req).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        st.drop_permits.available_permits(),
        0,
        "a stalled pre-auth drop body must hold the pre-auth slot"
    );
    assert_eq!(
        st.inflight.available_permits(),
        Semaphore::MAX_PERMITS - 1,
        "a drop must be registered for the drain before its body is read"
    );
    // A second drop is refused outright instead of buffering another body and
    // waiting for its own read deadline.
    let (req, _writer2) = stalled_request(&format!("/streams/{STREAM_ID}/drop")).await;
    let res = tokio::time::timeout(Duration::from_secs(1), app.oneshot(req))
        .await
        .expect("an excess pre-auth drop must be refused without reading a body")
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        st.inflight.available_permits(),
        Semaphore::MAX_PERMITS - 1,
        "the refused drop must not leave its drain slot behind"
    );
    let res = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .expect("drop body read was not bounded")
        .unwrap();
    assert_eq!(res.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(st.drop_permits.available_permits(), 1);
    assert_eq!(st.inflight.available_permits(), Semaphore::MAX_PERMITS);
}

/// The pre-auth slot is held only across the body read and the signature
/// check: both a rejected and an accepted drop must return it.
#[tokio::test]
async fn drop_returns_the_pre_auth_slot_after_auth() {
    let tmp = TempDir::new().unwrap();
    let auth = ServiceAuth::new(b"drop-test-secret".to_vec());
    let st = state(&tmp).with_auth(auth.clone()).with_drop_permits(1);
    let app = wire::app(st.clone());
    let path = format!("/dbs/{DBID}/drop");
    let unsigned = Request::builder()
        .method("POST")
        .uri(&path)
        .header(header::CONTENT_LENGTH, "0")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(unsigned).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        st.drop_permits.available_permits(),
        1,
        "a rejected drop must return its pre-auth slot"
    );
    let token = auth.sign("POST", &path, b"", None, None);
    let signed = Request::builder()
        .method("POST")
        .uri(&path)
        .header(header::CONTENT_LENGTH, "0")
        .header(AUTH_HEADER, token)
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(signed).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        st.drop_permits.available_permits(),
        1,
        "an accepted drop must return its pre-auth slot"
    );
}

#[tokio::test]
async fn import_body_read_uses_the_transfer_deadline() {
    // A large import over a slow link must not be cut off at the general
    // body deadline; it is bounded by the (generous) transfer deadline.
    let tmp = TempDir::new().unwrap();
    let st = AppState::new(tmp.path().join("dbs"), [9u8; 32])
        .with_permits(1)
        .with_body_read_timeout(Duration::from_millis(100))
        .with_transfer(
            Duration::from_millis(800),
            4 * 1024 * 1024,
            tmp.path().join("spool"),
        );
    let app = wire::app(st.clone());
    let (req, _writer) = stalled_request(&format!("/internal/dbs/{DBID}/import?jobId=job-1")).await;
    let task = tokio::spawn(async move { app.oneshot(req).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !task.is_finished(),
        "import body read was cut off at the general body deadline"
    );
    assert_eq!(st.permits.available_permits(), 1);
    let res = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("import body read was not bounded by the transfer deadline")
        .unwrap();
    assert_eq!(res.status(), StatusCode::REQUEST_TIMEOUT);
}

#[tokio::test]
async fn stalled_pre_auth_replica_body_is_bounded_and_never_takes_a_read_permit() {
    use of_objstore::{MemoryStore, ObjectStore};
    use of_sql::clock::{Clock, TestClock};
    use of_sql::follower::Follower;
    use of_sql::paths::ResourceKind::D1;
    use of_sql::replica::{self, ReplicaState};
    use std::sync::Arc;

    let tmp = TempDir::new().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let follower = Arc::new(
        Follower::new(
            store,
            D1,
            DBID,
            tmp.path().join("replica"),
            clock as Arc<dyn Clock>,
        )
        .unwrap(),
    );
    let st = ReplicaState::new(follower)
        .with_permits(1)
        .with_body_read_timeout(BODY_READ_TIMEOUT);
    let permits = st.permits.clone();
    let app = replica::app(st);
    let (req, _writer) = stalled_request(&format!("/dbs/{DBID}/query")).await;
    let task = tokio::spawn(async move { app.oneshot(req).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        permits.available_permits(),
        1,
        "a stalled pre-auth body must not hold a replica read permit"
    );
    let res = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("replica body read was not bounded")
        .unwrap();
    assert_eq!(res.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(permits.available_permits(), 1);
}

/// Issue #861: the stats route buffered a pre-auth body without any bound on
/// how many unauthenticated peers could do that at once, so enough concurrent
/// slow bodies could exhaust process memory. A small permit pool now admits
/// them, and the request is registered for the drain before the read.
#[tokio::test]
async fn pre_auth_stats_bodies_are_bounded_in_count() {
    let tmp = TempDir::new().unwrap();
    // A generous body deadline makes the difference visible: a refused stats
    // request must answer long before a body read would give up.
    let st = state(&tmp)
        .with_body_read_timeout(Duration::from_secs(2))
        .with_stats_permits(1);
    let app = wire::app(st.clone());
    let (req, _writer1) = stalled_request("/internal/stats").await;
    let first_app = app.clone();
    let first = tokio::spawn(async move { first_app.oneshot(req).await.unwrap() });
    // Wait (bounded, well inside the 2s body deadline) for the handler to
    // take its slot instead of assuming a fixed startup delay.
    for _ in 0..100 {
        if st.stats_permits.available_permits() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        st.stats_permits.available_permits(),
        0,
        "a stalled pre-auth stats body must hold the pre-auth slot"
    );
    assert_eq!(
        st.inflight.available_permits(),
        Semaphore::MAX_PERMITS - 1,
        "a stats request must be registered for the drain before its body is read"
    );
    assert_eq!(
        st.permits.available_permits(),
        1,
        "a stalled pre-auth stats body must not hold a writer permit"
    );
    // A second stats request is refused outright instead of buffering another
    // body and waiting for its own read deadline.
    let (req, _writer2) = stalled_request("/internal/stats").await;
    let res = tokio::time::timeout(Duration::from_secs(1), app.oneshot(req))
        .await
        .expect("an excess pre-auth stats request must be refused without reading a body")
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    let bytes = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
    let refused: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        refused["success"],
        serde_json::Value::Bool(false),
        "{refused}"
    );
    assert_eq!(
        refused["error"], "too many stats requests in progress",
        "{refused}"
    );
    assert_eq!(
        st.stats_permits.available_permits(),
        0,
        "the refused stats request must not consume a second pre-auth slot"
    );
    assert_eq!(
        st.inflight.available_permits(),
        Semaphore::MAX_PERMITS - 1,
        "the refused stats request must not leave its drain slot behind"
    );
    let res = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .expect("stats body read was not bounded")
        .unwrap();
    assert_eq!(res.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(st.stats_permits.available_permits(), 1);
    assert_eq!(st.inflight.available_permits(), Semaphore::MAX_PERMITS);
}
