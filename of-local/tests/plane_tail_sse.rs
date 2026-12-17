//! Regression test for #619: the `of tail` SSE reader must bound the
//! bytes it buffers for an unfinished line or an unfinished event.
//!
//! The control-plane endpoint is the least-trusted principal for this
//! client, so a stream that sends one endless line (no `\n`) must not
//! make `tail_run` grow the heap until the process dies, and must not
//! be retried as if it were a transient transport drop.
//!
//! The fixture is a loopback SSE stub: no deployed endpoint, no real
//! credential, no external service. The stub writes one well-formed
//! event, then one line far over the frame cap, and records how many
//! connections it accepted. `tail_run` is expected to return the limit
//! error after the first connection instead of reconnecting forever.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use of_local::plane::{PlaneClient, PlaneProfile};
use of_local::plane_tail::{tail_run, TailFormat};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Read one HTTP request head so the reply is only sent after the client
/// has asked for the stream.
async fn read_request_head(socket: &mut tokio::net::TcpStream) {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), socket.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tail_closes_the_stream_on_an_oversized_line_instead_of_buffering_it() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&accepts);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            read_request_head(&mut socket).await;
            let head =
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
            let first = "data: {\"seq\":1,\"workerId\":\"t:w\",\"tsMs\":1,\"level\":\"info\",\"kind\":\"log\",\"message\":\"before\",\"truncated\":false}\n\n";
            if socket.write_all(head.as_bytes()).await.is_err()
                || socket.write_all(first.as_bytes()).await.is_err()
            {
                continue;
            }
            // One line with no newline, far over the per-line cap. A client
            // that buffers it all keeps reading; the test client stops.
            let hostile = vec![b'x'; 2 * 1024 * 1024];
            let _ = socket.write_all(&hostile).await;
            let _ = socket.shutdown().await;
        }
    });

    let profile = PlaneProfile {
        url: format!("http://{addr}"),
        token: TOKEN.to_string(),
        cell_id: Some("local".into()),
        team_id: Some("local".into()),
    };
    let client = PlaneClient::new(&profile).unwrap();
    let path = "/api/v1/observability/tail?workers=t%3Aw";
    let mut out: Vec<u8> = Vec::new();

    let result = tokio::time::timeout(
        Duration::from_secs(10),
        tail_run(&mut out, &client, path, TailFormat::Json),
    )
    .await
    .expect("tail_run kept buffering the oversized line instead of returning");

    let err = result.expect_err("an oversized SSE line must end the tail, not be accepted");
    assert!(
        err.contains("SSE line exceeds"),
        "unexpected tail error: {err}"
    );

    // The event before the hostile line was delivered, and the client did
    // not reconnect after refusing the frame.
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("\"message\":\"before\""), "got: {text}");

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "tail must not retry a stream that overflowed the frame caps"
    );
    server.abort();
}
