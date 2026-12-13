//! Render-inputs pull body cap over a real socket. The source must refuse or
//! cut an oversized response before buffering it in full (issue #616).

use std::time::Duration;

use cell_controller::render_inputs::HttpRenderInputsSource;
use cell_controller::retry::RetryPlan;

const CAP: usize = 512;

fn source(base: &str) -> HttpRenderInputsSource {
    HttpRenderInputsSource::with_body_cap(
        base,
        "cell-1",
        "token".to_string(),
        Duration::from_secs(5),
        RetryPlan {
            max_attempts: 1,
            ..RetryPlan::default()
        },
        CAP,
    )
    .unwrap()
}

/// A chunked body already over the cap must fail as soon as the cap is
/// crossed, not after the peer finishes the body. The server stalls after
/// the first oversized chunk, so a full-buffer read would hang until the
/// timeout instead of returning immediately.
#[tokio::test]
async fn chunked_body_over_cap_is_cut_before_buffering() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .unwrap();
        let chunk = vec![b'x'; CAP * 4];
        let head = format!("{:x}\r\n", chunk.len());
        sock.write_all(head.as_bytes()).await.unwrap();
        sock.write_all(&chunk).await.unwrap();
        let _ = sock.write_all(b"\r\n").await;
        // Hold the body open: buffering it would block here.
        tokio::time::sleep(Duration::from_secs(3)).await;
    });

    let src = source(&format!("http://{addr}"));
    let err = tokio::time::timeout(Duration::from_secs(2), src.fetch())
        .await
        .expect("cap must fail before the body ends")
        .err()
        .expect("oversized body must fail");
    assert!(err.contains("too large"), "unexpected error: {err}");
    server.abort();
}

/// A truthful Content-Length over the cap is refused before any body byte is
/// read. The server never sends the body, so a read would time out.
#[tokio::test]
async fn declared_body_over_cap_is_refused_before_read() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        sock.write_all(
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", CAP * 8).as_bytes(),
        )
        .await
        .unwrap();
        // Keep the socket open without sending the declared body.
        tokio::time::sleep(Duration::from_secs(3)).await;
    });

    let src = source(&format!("http://{addr}"));
    let err = tokio::time::timeout(Duration::from_secs(2), src.fetch())
        .await
        .expect("declared cap must be refused immediately")
        .err()
        .expect("oversized body must fail");
    assert!(err.contains("too large"), "unexpected error: {err}");
    server.abort();
}

/// A body inside the cap still parses and validates.
#[tokio::test]
async fn body_under_cap_is_accepted() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body = br#"{"fingerprint":"fp-1","tenants":{}}"#;
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        sock.write_all(
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes(),
        )
        .await
        .unwrap();
        sock.write_all(body).await.unwrap();
    });

    let src = source(&format!("http://{addr}"));
    let fetched = src.fetch().await.unwrap().expect("new payload");
    assert_eq!(fetched.payload.fingerprint, "fp-1");
    server.await.unwrap();
}
