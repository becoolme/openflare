use super::*;

#[tokio::test]
async fn redis_tier_lazy_connect_degrades_fast_and_backs_off() {
    // Nothing listens on port 1: the first lazy connect must fail within
    // the command timeout, and an immediate retry must be suppressed by
    // the backoff (no second blocking connect).
    let tier = RedisSharedTier::new("redis://127.0.0.1:1", 100).unwrap();
    let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/lazy?";
    let first = std::time::Instant::now();
    assert!(tier
        .get(base, &HeaderMap::new(), SystemTime::now())
        .await
        .is_err());
    assert!(first.elapsed() < Duration::from_secs(2));
    let second = std::time::Instant::now();
    assert!(tier
        .get(base, &HeaderMap::new(), SystemTime::now())
        .await
        .is_err());
    assert!(second.elapsed() < Duration::from_millis(100));
}

/// The configured timeout is the only bound: the client library's
/// 500 ms response default must not cut a slower command short.
#[tokio::test]
async fn slow_reply_within_the_configured_timeout_succeeds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        while let Ok(n) = sock.read(&mut buf).await {
            if n == 0 {
                return;
            }
            let text = String::from_utf8_lossy(&buf[..n]).to_uppercase();
            let mut out = Vec::new();
            for cmd in text.split('*').filter(|c| !c.trim().is_empty()) {
                if cmd.contains("PING") {
                    tokio::time::sleep(Duration::from_millis(800)).await;
                    out.extend_from_slice(b"+PONG\r\n");
                } else {
                    out.extend_from_slice(b"+OK\r\n");
                }
            }
            if sock.write_all(&out).await.is_err() {
                return;
            }
        }
    });
    let tier = RedisSharedTier::new(&format!("redis://127.0.0.1:{port}"), 5_000).unwrap();
    let mut conn = tier.connection().await.unwrap();
    let pong: String = tier
        .cmd(redis::cmd("PING").query_async(&mut conn))
        .await
        .unwrap();
    assert_eq!(pong, "PONG");
    server.abort();
}
