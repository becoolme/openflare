//! Issue #633 regression: the TCP management listener's per-source rate
//! limit must not collapse IPv4-mapped peers into one bucket.
//!
//! Dual-stack sockets report IPv4 peers as `::ffff:a.b.c.d`. Masking
//! such an address to its IPv6 /64 yields all zeros (`::`), so before
//! the fix one mapped peer could exhaust the 60 requests/minute bucket
//! and every other mapped peer received 429. These tests drive the
//! production `tcp_router` with synthetic connect information: the
//! unauthenticated request is refused by the rate limit or by auth
//! before any handler (tenant lookup, allocation, delete) runs.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use of_local::mgmt::RateLimit;
use of_local::{InitParams, OfLocal};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use tower::ServiceExt;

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
        "of-mgmt-ratelimit-{}-{}",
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

/// The production TCP router (auth + rate limit layers) over an
/// initialized root.
fn tcp_router(root: &Path, limiter: std::sync::Arc<RateLimit>) -> Router {
    let (_unix, api) = of_local::mgmt::router(root.to_path_buf()).unwrap();
    of_local::mgmt::tcp_router(api, TOKEN.as_bytes().to_vec(), limiter)
}

/// One unauthenticated request as `peer`, the way the bounded TCP
/// listener would present it (connect info in the request extensions).
async fn request(router: &Router, peer: IpAddr) -> StatusCode {
    let mut req = Request::builder()
        .uri("/v1/status")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(peer, 40000)));
    router.clone().oneshot(req).await.unwrap().status()
}

fn mapped(s: &str) -> IpAddr {
    format!("::ffff:{s}").parse().unwrap()
}

/// A mapped peer that exhausts its own bucket must not deny the
/// listener to other mapped peers, and the same peer arriving as
/// native IPv4 shares its bucket.
#[tokio::test]
async fn mapped_peer_exhaustion_does_not_block_other_mapped_peers() {
    let root = root();
    let _local = init(&root);
    let tcp = tcp_router(&root, RateLimit::new());
    let first = mapped("192.0.2.1");
    let second = mapped("192.0.2.2");

    // Unauthenticated requests still reach the auth middleware (401)
    // until the window budget is spent.
    for n in 0..RateLimit::MAX_PER_MIN {
        assert_eq!(
            request(&tcp, first).await,
            StatusCode::UNAUTHORIZED,
            "request {n} from the first mapped peer was refused before auth"
        );
    }
    assert_eq!(request(&tcp, first).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        request(&tcp, second).await,
        StatusCode::UNAUTHORIZED,
        "a second mapped peer inherited the first peer's exhausted bucket"
    );
    assert_eq!(
        request(&tcp, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))).await,
        StatusCode::TOO_MANY_REQUESTS,
        "the mapped and native form of one peer must share a bucket"
    );
}

/// Native IPv6 peers still share one bucket per /64: privacy-address
/// rotation inside one allocation must not multiply the budget.
#[tokio::test]
async fn native_ipv6_peers_still_share_one_bucket_per_64() {
    let root = root();
    let _local = init(&root);
    let tcp = tcp_router(&root, RateLimit::new());
    let first: IpAddr = "2001:db8::1".parse().unwrap();
    let same_prefix: IpAddr = "2001:db8::ffff".parse().unwrap();
    let other_prefix: IpAddr = "2001:db8:0:1::1".parse().unwrap();

    for _ in 0..RateLimit::MAX_PER_MIN {
        assert_eq!(request(&tcp, first).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        request(&tcp, same_prefix).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(request(&tcp, other_prefix).await, StatusCode::UNAUTHORIZED);
}
