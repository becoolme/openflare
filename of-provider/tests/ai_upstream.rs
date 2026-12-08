//! Buffered upstream deadline coverage for `OpenAiCompatBackend`: an
//! upstream that sends response headers and then stalls the body must
//! produce a typed timeout instead of pinning the request forever. The
//! SSE path stays exempt from the buffered body deadline.

mod support;

use of_provider::ai::{parse_run, run, AiBackend, AiOutcome, OpenAiCompatBackend, UpstreamResult};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Short enough to keep the suite fast, long enough that a loopback
/// headers round trip comfortably finishes first.
const BOUND: Duration = Duration::from_millis(200);

#[tokio::test]
async fn stalled_json_body_times_out() {
    let endpoint = support::spawn_stalling_upstream(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 4096\r\n\r\n",
    )
    .await;
    let backend = OpenAiCompatBackend::new(endpoint, None, BOUND).unwrap();

    let started = Instant::now();
    let err = backend
        .invoke("chat/completions", &json!({"model": "m", "messages": []}))
        .await
        .err()
        .expect("stalled body must fail");
    assert_eq!(err.status, 504, "{err:?}");
    assert_eq!(err.code, 5004, "{err:?}");
    assert!(err.message.contains("body timeout"), "{err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn stalled_error_body_returns_status_only() {
    let endpoint = support::spawn_stalling_upstream(
        "HTTP/1.1 500 Internal Server Error\r\ncontent-type: application/json\r\ncontent-length: 4096\r\n\r\n",
    )
    .await;
    let backend = OpenAiCompatBackend::new(endpoint, None, BOUND).unwrap();

    let started = Instant::now();
    let err = backend
        .invoke("chat/completions", &json!({"model": "m", "messages": []}))
        .await
        .err()
        .expect("stalled error body must fail");
    // The rejected reply keeps its bad-gateway surface; the stalled
    // body is dropped rather than quoted.
    assert_eq!(err.status, 502, "{err:?}");
    assert_eq!(
        err.message,
        "ai upstream rejected the request (HTTP 500 Internal Server Error)"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn sse_headers_are_not_subject_to_the_buffered_body_deadline() {
    let endpoint = support::spawn_stalling_upstream(
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n",
    )
    .await;
    let backend = OpenAiCompatBackend::new(endpoint, None, BOUND).unwrap();

    // invoke() only waits for headers on the streaming path; the body
    // runs under the SSE idle pump, not the buffered exchange budget.
    let out = tokio::time::timeout(
        Duration::from_secs(1),
        backend.invoke(
            "chat/completions",
            &json!({"model": "m", "messages": [], "stream": true}),
        ),
    )
    .await
    .expect("invoke must not wait for an SSE body")
    .expect("SSE headers are accepted");
    assert!(matches!(out, UpstreamResult::Sse(_)));
}

/// A one-shot SSE upstream that sends one event per `gap` and closes
/// after the list ends.
async fn spawn_sse_upstream(events: Vec<&'static str>, gap: Duration) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let head =
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
        if stream.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        for event in events {
            if stream.write_all(event.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            tokio::time::sleep(gap).await;
        }
        let _ = stream.shutdown().await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn progressing_sse_stream_outlives_the_buffered_body_budget() {
    let events = vec![
        "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"b\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"c\"}}]}\n\n",
        "data: [DONE]\n\n",
    ];
    // The whole stream takes longer than the buffered body budget while
    // every individual read stays well inside the SSE idle bound.
    let endpoint = spawn_sse_upstream(events, Duration::from_millis(80)).await;
    let backend: Arc<dyn AiBackend> =
        Arc::new(OpenAiCompatBackend::new(endpoint, None, BOUND).unwrap());
    let input = parse_run(
        "m",
        br#"{"inputs":{"messages":[{"role":"user","content":"hi"}],"stream":true}}"#,
    )
    .unwrap();

    let outcome = run(
        &backend,
        &std::collections::BTreeMap::new(),
        false,
        Duration::from_millis(500),
        &input,
    )
    .await
    .expect("streaming call succeeds");
    let AiOutcome::Sse(mut stream) = outcome else {
        panic!("expected an SSE outcome");
    };
    let mut collected = Vec::new();
    while let Some(item) = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
        collected.extend_from_slice(&item.expect("upstream stream stays healthy"));
    }
    let text = String::from_utf8(collected).unwrap();
    for chunk in ["a", "b", "c"] {
        assert!(
            text.contains(&format!("data: {{\"response\":\"{chunk}\"}}\n\n")),
            "{text}"
        );
    }
    assert!(text.ends_with("data: [DONE]\n\n"), "{text}");
}
