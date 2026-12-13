//! Issue #597 regression: the optional TCP management listener bounds
//! pre-authentication connection work.
//!
//! The bearer check and the per-source rate limit only run after a
//! complete request head is parsed, so the listener itself must bound
//! what an unauthenticated peer can hold: a connection cap and a
//! header-read timeout (idle keep-alive connections included). These
//! tests drive the production `mgmt_tcp::serve` loop with small limits
//! over real loopback connections.

use of_local::mgmt_tcp::{self, TcpLimits};
use of_local::{InitParams, OfLocal};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct TmpDir(PathBuf);
impl std::ops::Deref for TmpDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn root() -> TmpDir {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "of-mgmt-tcp-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    TmpDir(dir)
}

fn init(root: &Path) -> OfLocal {
    OfLocal::init(
        root,
        &InitParams {
            cell_id: "local".into(),
            tenant_id: "local".into(),
            facade_manifest: None,
            facade_dist_root: None,
            max_versions_per_worker: None,
        },
    )
    .unwrap();
    OfLocal::open(root).unwrap()
}

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Start the production TCP listener with explicit limits.
async fn serve(root: &Path, limits: TcpLimits) -> std::net::SocketAddr {
    let (_unix_router, api) = of_local::mgmt::router(root.to_path_buf()).unwrap();
    let tcp = of_local::mgmt::tcp_router(
        api,
        TOKEN.as_bytes().to_vec(),
        of_local::mgmt::RateLimit::new(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        mgmt_tcp::serve(listener, tcp, limits).await;
    });
    addr
}

/// Read until the peer closes; `None` when the connection outlived
/// `wait` (the failure this suite is about).
async fn read_until_eof(stream: &mut TcpStream, wait: Duration) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let closed = tokio::time::timeout(wait, async {
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    })
    .await;
    closed.ok().map(|()| buf)
}

/// A partial request head — written without the terminating CRLFCRLF
/// and then left alone — is closed by the header-read timeout. Before
/// the fix it stayed open, holding a task and a descriptor without any
/// credential being checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_header_is_closed_before_auth() {
    let root = root();
    let _local = init(&root);
    let addr = serve(
        &root,
        TcpLimits {
            max_connections: 16,
            header_read_timeout: Duration::from_millis(300),
        },
    )
    .await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nhost: x\r\n")
        .await
        .unwrap();
    let body = read_until_eof(&mut stream, Duration::from_secs(5))
        .await
        .expect("partial pre-auth request head kept the connection open past the header timeout");
    assert!(
        body.is_empty(),
        "an incomplete request must not be answered: {}",
        String::from_utf8_lossy(&body)
    );
}

/// Connections are capped: while the cap is reached (here by two silent
/// peers that never authenticate) further connections stay in the
/// kernel backlog instead of spawning unbounded tasks, and are served
/// once a permit is released. No permanent starvation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_cap_bounds_concurrent_peers() {
    let root = root();
    let _local = init(&root);
    let addr = serve(
        &root,
        TcpLimits {
            max_connections: 2,
            // Long enough that the silent peers cannot be reclaimed by
            // the header timeout while this test holds them.
            header_read_timeout: Duration::from_secs(60),
        },
    )
    .await;

    let _idle_one = TcpStream::connect(addr).await.unwrap();
    let idle_two = TcpStream::connect(addr).await.unwrap();
    // Let the accept loop pick both up and reach the cap.
    tokio::time::sleep(Duration::from_secs(1)).await;

    let mut third = TcpStream::connect(addr).await.unwrap();
    third
        .write_all(
            format!(
                "GET /healthz HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {TOKEN}\r\nconnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    assert!(
        tokio::time::timeout(Duration::from_secs(1), third.read(&mut buf))
            .await
            .is_err(),
        "a connection beyond the cap was served instead of queued"
    );

    // Releasing one permit must let the queued connection through.
    drop(idle_two);
    let text = read_until_eof(&mut third, Duration::from_secs(5))
        .await
        .expect("queued connection was never served after a permit was released");
    let text = String::from_utf8_lossy(&text);
    assert!(text.contains(" 200 "), "queued request failed: {text}");
}

/// Keep-alive is not a way around the timeout: after a response the
/// connection goes idle while hyper waits for the next request head, so
/// the header-read timeout closes it. The authenticated request itself
/// still succeeds (auth and connect info keep working through the
/// bounded accept loop).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_keep_alive_connection_is_closed() {
    let root = root();
    let _local = init(&root);
    let addr = serve(
        &root,
        TcpLimits {
            max_connections: 8,
            header_read_timeout: Duration::from_millis(500),
        },
    )
    .await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            format!("GET /healthz HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {TOKEN}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let body = read_until_eof(&mut stream, Duration::from_secs(5))
        .await
        .expect("idle keep-alive connection outlived the header timeout");
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains(" 200 "),
        "authenticated request failed: {text}"
    );
}
