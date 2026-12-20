//! Ingress tests — host normalization, route-table-driven dispatch,
//! forged internal header stripping, typed errors, body cap, and a
//! real supervisor+stub worker behind the proxy.

mod common;

use common::*;
use of_host::ingress::IngressState;
use of_host::route::RouteTable;
use of_host::state::TenantState;
use of_host::supervisor::{SupervisorCmd, SupervisorHandle, TenantRegistry, TenantRuntime};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

fn desired_with_routes() -> snapshot_protocol::compute_desired::ComputeDesired {
    snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![
            tenant("t1", vec![worker("w1", "App.Example.com", "d1")]),
            tenant("t2", vec![worker("w2", "b.example.com", "d2")]),
        ],
        deletions: vec![],
    }
}

/// State whose `app.example.com` route points at a closed loopback port:
/// every dispatched request ends in the typed `502 upstream_connect`.
fn dead_ingress_state() -> Arc<IngressState> {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    rt.test_install(BTreeMap::from([(
        "w1".to_string(),
        of_host::endpoint::WorkerEndpoint::Tcp("127.0.0.1:9".parse().unwrap()),
    )]));
    let state = IngressState::new(
        registry,
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    state
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_normalization_and_exact_routing() {
    let registry = TenantRegistry::new();
    let rt1 = TenantRuntime::new("t1");
    let rt2 = TenantRuntime::new("t2");
    registry.insert("t1".to_string(), rt1.clone());
    registry.insert("t2".to_string(), rt2.clone());
    // t1 ready behind a real stub; t2 ready pointing at a dead port.
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt1, spec);
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(8)).await;
    let dead: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap(); // discard port, closed
    rt2.test_install(BTreeMap::from([(
        "w2".to_string(),
        of_host::endpoint::WorkerEndpoint::Tcp(dead),
    )]));

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    // Exact host, lowercase+dotted.
    let (status, _, body) = http_get(addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 200);
    assert!(body.contains("stub ok"));

    // Case + port normalization.
    let (status, _, _) = http_get(addr, "APP.Example.COM:8443", "/", &[]).await;
    assert_eq!(status, 200);

    // Unknown host → 404 typed.
    let (status, _, body) = http_get(addr, "unknown.test", "/", &[]).await;
    assert_eq!(status, 404);
    assert!(body.contains("unknown_host"));

    // No fuzzy/fallback: `sub.app.example.com` must NOT hit app.example.com.
    let (status, _, _) = http_get(addr, "sub.app.example.com", "/", &[]).await;
    assert_eq!(status, 404);

    // Upstream connect failure → 502 typed.
    let (status, _, body) = http_get(addr, "b.example.com", "/", &[]).await;
    assert_eq!(status, 502);
    assert!(body.contains("upstream_connect"));

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn platform_errors_negotiate_html_vs_json_and_worker_responses_pass_through() {
    let registry = TenantRegistry::new();
    let rt1 = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt1.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt1, spec);
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;
    let hdr = |hs: &[(String, String)], name: &str| -> Option<String> {
        hs.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };

    // Browser: HTML page, same status and x-of-error, host escaped.
    let (status, hs, body) = http_get(
        addr,
        "unknown.test",
        "/",
        &[("accept", "text/html,application/xhtml+xml,*/*;q=0.8")],
    )
    .await;
    assert_eq!(status, 404);
    assert!(hdr(&hs, "content-type").unwrap().starts_with("text/html"));
    assert_eq!(hdr(&hs, "x-of-error").as_deref(), Some("unknown_host"));
    assert!(body.contains("<h1>Nothing is hosted at this address.</h1>"));
    assert!(body.contains("unknown.test"));
    let rid = hdr(&hs, "x-request-id").expect("request id header");
    assert!(body.contains(&rid), "page shows the same request id");

    // API client (no Accept / JSON): JSON body keeps code + message, adds request_id.
    for accept in [None, Some("application/json")] {
        let extra: Vec<(&str, &str)> = accept.map(|a| ("accept", a)).into_iter().collect();
        let (status, hs, body) = http_get(addr, "unknown.test", "/", &extra).await;
        assert_eq!(status, 404);
        assert!(hdr(&hs, "content-type")
            .unwrap()
            .starts_with("application/json"));
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], "unknown_host");
        assert_eq!(v["error"]["message"], "no route for host");
        assert!(v["error"]["request_id"]
            .as_str()
            .unwrap()
            .starts_with("of_"));
    }

    // A worker's own response is never replaced, even for a browser.
    let (status, hs, body) =
        http_get(addr, "app.example.com", "/", &[("accept", "text/html")]).await;
    assert_eq!(status, 200);
    assert!(body.contains("stub ok"));
    assert!(hdr(&hs, "x-of-error").is_none());

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_500_carries_the_same_invocation_id_sent_to_the_worker() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;
    let hdr = |hs: &[(String, String)], name: &str| -> Option<String> {
        hs.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };

    // The stub stands in for workerd's uncaught-exception 500. A forged
    // inbound internal id and a worker-emitted public id must both lose
    // to the host-authored correlation value.
    let (status, hs, body) = http_get(
        addr,
        "app.example.com",
        "/",
        &[
            ("x-stub-status", "500"),
            ("x-stub-emit-header", "x-request-id=forged-response-id"),
            ("x-of-invocation-id", "forged-inbound-id"),
        ],
    )
    .await;
    assert_eq!(status, 500);
    let request_id = hdr(&hs, "x-request-id").expect("500 request id header");
    assert_ne!(request_id, "forged-response-id");
    assert_eq!(request_id.len(), 36, "{request_id}");
    assert!(
        body.contains(&format!("hdr x-of-invocation-id={request_id}")),
        "worker saw a different invocation id; body: {body}"
    );
    assert!(!body.contains("forged-inbound-id"), "body: {body}");

    // Successful responses keep the previous response-header shape, but
    // still carry a fresh internal invocation id for their log rows.
    let (status, hs, ok_body) = http_get(addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 200);
    assert!(hdr(&hs, "x-request-id").is_none());
    let ok_line = ok_body
        .lines()
        .find(|line| line.starts_with("hdr x-of-invocation-id="))
        .expect("success invocation header");
    assert_ne!(
        ok_line,
        format!("hdr x-of-invocation-id={request_id}"),
        "invocation ids must be per request"
    );

    // A worker-supplied request id on a successful response is still the
    // worker's own response metadata and passes through unchanged.
    let (status, hs, _) = http_get(
        addr,
        "app.example.com",
        "/",
        &[("x-stub-emit-header", "x-request-id=worker-success-id")],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        hdr(&hs, "x-request-id").as_deref(),
        Some("worker-success-id")
    );

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_internal_headers_are_stripped_and_rewritten() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    // The stub echoes every `x-*` request header it sees — forged values
    // must never reach it; our rewritten identity headers must.
    let (status, _, body) = http_get(
        addr,
        "app.example.com",
        "/",
        &[
            ("x-of-tenant-id", "evil-tenant"),
            ("x-of-worker-id", "evil-worker"),
            ("x-open-compute-worker-id", "spoofed"),
            ("x-custom", "kept"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("hdr x-of-tenant-id=t1"), "body: {body}");
    assert!(body.contains("hdr x-of-worker-id=w1"), "body: {body}");
    assert!(
        !body.contains("evil"),
        "forged header reached worker: {body}"
    );
    assert!(!body.contains("spoofed"), "body: {body}");
    assert!(body.contains("hdr x-custom=kept"), "body: {body}");

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// MIG-7: `request.url`'s scheme comes from workerd's
/// `forwardedProtoHeader` = the `x-forwarded-proto` value of-host
/// writes — only the trusted-source policy may promote it to https.
/// The stub echoes `x-*` headers back as `hdr <name>=<value>` lines.
async fn proto_fixture(
    policy: of_host::ingress::ForwardedProto,
) -> (IngressGuard, Arc<TenantRuntime>, SupervisorHandle) {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    )
    .with_forwarded_proto(policy);
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    (ig, rt, handle)
}

async fn proto_teardown(ig: IngressGuard, rt: Arc<TenantRuntime>, handle: SupervisorHandle) {
    drop(ig);
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

// ---- MIG-9: typed upstream client-IP trust (`cf-connecting-ip`) ----

/// Same shape as `proto_fixture`, but installs a [`ClientIpPolicy`].
/// The test peer is always loopback — `127.0.0.0/8` in `trusted`
/// means "trusted", any other range means "untrusted".
async fn client_ip_fixture(
    policy: of_host::ingress::ClientIpPolicy,
) -> (IngressGuard, Arc<TenantRuntime>, SupervisorHandle) {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    )
    .with_client_ip(policy);
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    (ig, rt, handle)
}

fn cidr(text: &str) -> of_config::Cidr {
    of_config::Cidr::parse(text).unwrap()
}

/// The Cloudflare-mode policy used by most cases: loopback peer
/// trusted; CF edge ranges = the two real published shapes.
fn cf_policy() -> of_host::ingress::ClientIpPolicy {
    of_host::ingress::ClientIpPolicy::Cloudflare {
        trusted: vec![cidr("127.0.0.0/8")],
        cloudflare: vec![cidr("172.64.0.0/13"), cidr("2400:cb00::/32")],
    }
}

/// `cf-connecting-ip` the worker echoed back (the stub emits `cf-*`
/// headers as `hdr <name>=<value>` lines), or None when absent.
fn echoed_client_ip(body: &str) -> Option<String> {
    body.lines()
        .find_map(|l| l.strip_prefix("hdr cf-connecting-ip=").map(str::to_string))
}

/// Trusted peer + CF-shaped XFF + `cf-connecting-ip` → the header
/// value is the client IP the worker sees.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_cloudflare_trusted_cf_hop_honors_header() {
    let (ig, rt, handle) = client_ip_fixture(cf_policy()).await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "203.0.113.7, 172.70.80.147"),
            ("cf-connecting-ip", "203.0.113.7"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        echoed_client_ip(&body).as_deref(),
        Some("203.0.113.7"),
        "body: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// `true-client-ip` is honored when `cf-connecting-ip` is absent
/// (Enterprise alternate header), still under the CF-adjacent gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_cloudflare_true_client_ip_fallback() {
    let (ig, rt, handle) = client_ip_fixture(cf_policy()).await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "203.0.113.7, 172.70.80.147"),
            ("true-client-ip", "198.51.100.9"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        echoed_client_ip(&body).as_deref(),
        Some("198.51.100.9"),
        "body: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// Trusted peer, but the adjacent XFF hop is NOT a Cloudflare edge —
/// a direct client or non-CF front. The upstream `cf-connecting-ip`
/// is never believed; the injected value is the XFF-derived rightmost
/// untrusted hop (the non-CF edge itself).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_cloudflare_non_cf_hop_never_honors_header() {
    let (ig, rt, handle) = client_ip_fixture(cf_policy()).await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "203.0.113.7, 8.8.8.8"),
            ("cf-connecting-ip", "203.0.113.7"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        echoed_client_ip(&body).as_deref(),
        Some("8.8.8.8"),
        "must inject the derived non-CF edge, not the forged header: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// An UNTRUSTED TCP peer can never inject anything — even a perfectly
/// CF-shaped chain with a `cf-connecting-ip`. The peer's own address
/// stays the only identity the worker sees (no header at all).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_untrusted_peer_cannot_forge_anything() {
    let (ig, rt, handle) = client_ip_fixture(of_host::ingress::ClientIpPolicy::Cloudflare {
        trusted: vec![cidr("10.96.0.0/12")], // excludes the loopback test peer
        cloudflare: vec![cidr("172.64.0.0/13")],
    })
    .await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "203.0.113.7, 172.70.80.147"),
            ("cf-connecting-ip", "203.0.113.7"),
            ("x-real-ip", "203.0.113.7"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        echoed_client_ip(&body).is_none(),
        "untrusted peer injected cf-connecting-ip: {body}"
    );
    assert!(
        !body.contains("203.0.113.7"),
        "forged identity leaked into any echo: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// A malformed `cf-connecting-ip` under a CF-adjacent chain is skipped
/// (counted via `of_host_client_ip_invalid_total`), never injected —
/// the derived edge IP is the fallback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_malformed_header_falls_back_to_derived() {
    let (ig, rt, handle) = client_ip_fixture(cf_policy()).await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "203.0.113.7, 172.70.80.147"),
            ("cf-connecting-ip", "definitely-not-an-ip"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        echoed_client_ip(&body).as_deref(),
        Some("172.70.80.147"),
        "malformed header must fall back to the derived edge IP: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// IPv6 end-to-end: CF v6 edge + v6 client address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_cloudflare_ipv6() {
    let (ig, rt, handle) = client_ip_fixture(cf_policy()).await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "2001:db8::7, 2400:cb00::1"),
            ("cf-connecting-ip", "2001:db8::7"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        echoed_client_ip(&body).as_deref(),
        Some("2001:db8::7"),
        "body: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// IPv4-mapped IPv6 input is canonicalized — the worker sees the
/// plain v4 literal and v4 CIDR matching applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_ipv4_mapped_is_canonicalized() {
    let (ig, rt, handle) = client_ip_fixture(cf_policy()).await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "::ffff:203.0.113.7, 172.70.80.147"),
            ("cf-connecting-ip", "::ffff:203.0.113.7"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        echoed_client_ip(&body).as_deref(),
        Some("203.0.113.7"),
        "mapped v6 must inject the canonical v4: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// A chain whose LAST entry is itself a trusted proxy (a second
/// internal hop appended after the CF edge): the adjacent hop is the
/// rightmost entry that is not trusted, here the CF edge, so the
/// header is believed exactly as with a single trusted proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_trailing_trusted_hop_still_finds_cf_edge() {
    let (ig, rt, handle) = client_ip_fixture(cf_policy()).await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "203.0.113.7, 172.70.80.147, 127.0.0.2"),
            ("cf-connecting-ip", "203.0.113.7"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        echoed_client_ip(&body).as_deref(),
        Some("203.0.113.7"),
        "CF edge behind a trailing trusted hop → the header: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// A trailing trusted hop does not launder a non-CF adjacent hop: the
/// rightmost untrusted entry is not a CF edge, so the header is not
/// believed and the fallback lands on that untrusted entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_trailing_trusted_hop_defeats_cf_header_from_non_edge() {
    let (ig, rt, handle) = client_ip_fixture(cf_policy()).await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "203.0.113.7, 198.51.100.9, 127.0.0.2"),
            ("cf-connecting-ip", "203.0.113.7"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        echoed_client_ip(&body).as_deref(),
        Some("198.51.100.9"),
        "non-edge behind a trailing trusted hop → derived hop, never the header: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// `mode = "none"` — even a fully CF-shaped request injects nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_mode_none_never_injects() {
    let (ig, rt, handle) = client_ip_fixture(of_host::ingress::ClientIpPolicy::None).await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "203.0.113.7, 172.70.80.147"),
            ("cf-connecting-ip", "203.0.113.7"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        echoed_client_ip(&body).is_none(),
        "mode=none must not inject: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// `mode = "trusted-xff"`: the client IP is the rightmost non-trusted
/// XFF hop — the upstream `cf-connecting-ip` is never honored (a
/// non-CF front can send arbitrary values).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_trusted_xff_derives_and_ignores_cf_header() {
    let (ig, rt, handle) = client_ip_fixture(of_host::ingress::ClientIpPolicy::TrustedXff {
        trusted: vec![cidr("127.0.0.0/8")],
    })
    .await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-for", "203.0.113.7, 172.70.80.147"),
            ("cf-connecting-ip", "66.66.66.66"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        echoed_client_ip(&body).as_deref(),
        Some("172.70.80.147"),
        "trusted-xff derives from the chain, never the header: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

/// Trusted peer (loopback ∈ 127.0.0.0/8) reporting https reaches the
/// worker as https — the Traefik-terminated path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_proto_trusted_peer_reports_https() {
    let (ig, rt, handle) = proto_fixture(of_host::ingress::ForwardedProto::TrustedHeader {
        trusted: vec![of_config::Cidr::parse("127.0.0.0/8").unwrap()],
    })
    .await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[("x-forwarded-proto", "https")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("hdr x-forwarded-proto=https"), "body: {body}");
    proto_teardown(ig, rt, handle).await;
}

/// The SAME header from a peer outside the trusted range stays http —
/// a forged `x-forwarded-proto: https` never promotes the scheme.
/// (Loopback is the only test peer, so "untrusted" = a CIDR that
/// excludes it.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_proto_untrusted_peer_cannot_forge_https() {
    let (ig, rt, handle) = proto_fixture(of_host::ingress::ForwardedProto::TrustedHeader {
        trusted: vec![of_config::Cidr::parse("10.96.0.0/12").unwrap()],
    })
    .await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("x-forwarded-proto", "https"),
            ("cf-visitor", "{\"scheme\":\"https\"}"),
            ("cf-connecting-ip", "203.0.113.9"),
            ("cf-ray", "8f8f8f-SJC"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("hdr x-forwarded-proto=http"), "body: {body}");
    // cf-* never passes through, whatever the peer.
    for forged in ["cf-visitor", "cf-connecting-ip", "cf-ray"] {
        assert!(
            !body.contains(&format!("hdr {forged}=")),
            "forged {forged} reached worker: {body}"
        );
    }
    proto_teardown(ig, rt, handle).await;
}

/// Trusted peer but a garbage/missing header value fails closed to
/// http — only the exact `https` token promotes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_proto_trusted_garbage_value_stays_http() {
    let (ig, rt, handle) = proto_fixture(of_host::ingress::ForwardedProto::TrustedHeader {
        trusted: vec![of_config::Cidr::parse("127.0.0.0/8").unwrap()],
    })
    .await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[("x-forwarded-proto", "https,http")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("hdr x-forwarded-proto=http"), "body: {body}");
    proto_teardown(ig, rt, handle).await;
}

/// Missing policy — the default `fixed-http` never promotes, forged
/// header or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_proto_default_policy_is_http() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;

    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[("x-forwarded-proto", "https")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("hdr x-forwarded-proto=http"), "body: {body}");

    drop(ig);
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// `fixed-https` — every request reports https regardless of inbound
/// headers (websecure-only deployments).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_proto_fixed_https_mode() {
    let (ig, rt, handle) = proto_fixture(of_host::ingress::ForwardedProto::FixedHttps).await;
    let (status, _, body) = http_get(ig.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 200);
    assert!(body.contains("hdr x-forwarded-proto=https"), "body: {body}");
    proto_teardown(ig, rt, handle).await;
}

/// A trusted proxy's `x-forwarded-for` chain passes through; an
/// untrusted client's chain is replaced by the peer IP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_for_trusted_chain_only() {
    let (ig, rt, handle) = proto_fixture(of_host::ingress::ForwardedProto::TrustedHeader {
        trusted: vec![of_config::Cidr::parse("127.0.0.0/8").unwrap()],
    })
    .await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[("x-forwarded-for", "203.0.113.7, 10.1.2.3")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        body.contains("hdr x-forwarded-for=203.0.113.7, 10.1.2.3"),
        "trusted chain must pass: {body}"
    );
    proto_teardown(ig, rt, handle).await;

    let (ig, rt, handle) = proto_fixture(of_host::ingress::ForwardedProto::FixedHttp).await;
    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[("x-forwarded-for", "203.0.113.7")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        body.contains("hdr x-forwarded-for=127.0.0.1"),
        "untrusted chain must be replaced by peer: {body}"
    );
    proto_teardown(ig, rt, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tenant_state_maps_to_typed_errors() {
    let registry = TenantRegistry::new();
    let starting = TenantRuntime::new("t1");
    let circuit = TenantRuntime::new("t2");
    registry.insert("t1".to_string(), starting);
    registry.insert("t2".to_string(), circuit.clone());
    circuit.test_set_state(TenantState::CircuitOpen);

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        64, // tiny body cap
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    // t1 registered but still Starting → 503 tenant_unavailable.
    let (status, _, body) = http_get(addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 503);
    assert!(body.contains("tenant_unavailable"), "body: {body}");

    // t2 circuit-open → 503 tenant_circuit_open.
    let (status, _, body) = http_get(addr, "b.example.com", "/", &[]).await;
    assert_eq!(status, 503);
    assert!(body.contains("tenant_circuit_open"), "body: {body}");
}

/// T37b-r2: a tenant latched `SwitchFailed` keeps serving the OLD
/// generation — matching `Ready` alone 503'd every sibling worker when
/// one bad spec latched (the standalone blast radius). Ingress must use
/// `can_serve()` (Ready | SwitchFailed); the tenant-state matrix keeps
/// 503s for genuinely unserving states.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switch_failed_tenant_keeps_serving_old_generation() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    // Real stub generation installs Ready, then force the latched state.
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    rt.test_set_state(TenantState::SwitchFailed);

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;

    // The old generation answers through ingress under SwitchFailed.
    let (status, _, body) = http_get(ig.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 200, "SwitchFailed must serve old gen: {body}");
    assert!(body.contains("stub ok"), "{body}");

    drop(ig);
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_body_rejected_before_proxying() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        64,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"POST / HTTP/1.1\r\nhost: app.example.com\r\ncontent-length: 4096\r\nconnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    stream.write_all(&vec![b'x'; 256]).await.unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("413"), "response: {text}");
    assert!(text.contains("payload_too_large"), "response: {text}");

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_response_cannot_forge_internal_markers() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    // The worker emits forged internal markers; the proxy must strip all
    // x-of-*/x-open-compute-* from the upstream response while keeping
    // ordinary headers.
    let (status, headers, _body) = http_get(
        addr,
        "app.example.com",
        "/",
        &[(
            "x-stub-emit-header",
            "x-of-error=forged,x-of-tenant-id=evil,x-open-compute-worker-id=spoof",
        )],
    )
    .await;
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
    assert_eq!(status, 200);
    let names: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
    for forged in ["x-of-error", "x-of-tenant-id", "x-open-compute-worker-id"] {
        assert!(
            !names.contains(&forged),
            "forged marker leaked to client: {names:?}"
        );
    }
    assert!(names.contains(&"x-stub-worker"), "{names:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_panic_returns_typed_500_not_reset() {
    // Regression: a panic inside the handler must surface as a typed
    // 500 — a connection-task abort would show up as a bare TCP reset
    // (the same symptom a unix-socket client saw when the test harness
    // dropped its shutdown sender early).
    init_logs();
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    rt.test_install(BTreeMap::from([(
        "w1".to_string(),
        of_host::endpoint::WorkerEndpoint::Tcp("127.0.0.1:9".parse().unwrap()),
    )]));
    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;

    state
        .panic_once
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, headers, body) = http_get(ig.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 500, "status/body: {status} {body}");
    assert!(body.contains("internal"), "typed body: {body}");
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "x-of-error" && v == "internal"),
        "x-of-error: {headers:?}"
    );

    // Injection consumed: the NEXT request follows normal typed paths
    // (Ready tenant, dead upstream → 502), proving the connection
    // stayed usable rather than the listener dying with the panic.
    let (status, _, body) = http_get(ig.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 502, "status/body: {status} {body}");
    assert!(body.contains("upstream_connect"), "body: {body}");

    // After a clean stop the serve task itself must have finished —
    // the deterministic "listener is gone" signal (a fresh connect's
    // errno depends on the kernel's backlog state, so don't probe that).
    assert!(ig.stop().await, "serve task did not finish after shutdown");
}

/// Issue #1128: a client that sends only part of the request line or
/// headers is disconnected after the configured header-read timeout
/// (the hyper timer installed by the ingress server is required for
/// `header_read_timeout` to fire at all).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_request_head_is_closed_by_header_timeout() {
    let state = dead_ingress_state();
    let limits = of_host::ingress::ServeLimits {
        header_read_timeout: Duration::from_millis(250),
        ..Default::default()
    };
    let ig = start_ingress_with_limits(&state, limits).await;

    for partial in [
        b"GET / HTT".as_slice(),
        b"GET / HTTP/1.1\r\nhost: app.example.com\r\n".as_slice(),
    ] {
        let mut stream = tokio::net::TcpStream::connect(ig.addr).await.unwrap();
        stream.write_all(partial).await.unwrap();
        let started = std::time::Instant::now();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .expect("partial request head kept the connection open past the timeout")
            .unwrap_or(0);
        assert_eq!(n, 0, "partial request must be closed without a response");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "connection was not closed by the configured timeout"
        );
    }
    assert!(ig.stop().await, "serve task did not finish after shutdown");
}

/// Issue #1128: connections beyond the configured cap are closed
/// immediately; connections under the cap keep serving and a released
/// permit admits the next connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_cap_refuses_over_limit_connections() {
    let state = dead_ingress_state();
    let limits = of_host::ingress::ServeLimits {
        max_connections: 1,
        header_read_timeout: Duration::from_secs(60),
        ..Default::default()
    };
    let ig = start_ingress_with_limits(&state, limits).await;
    let request = b"GET / HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n";

    let mut first = tokio::net::TcpStream::connect(ig.addr).await.unwrap();
    // Let the accept loop take the only permit.
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut second = tokio::net::TcpStream::connect(ig.addr).await.unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), second.read(&mut buf))
        .await
        .expect("an over-cap connection must be closed, not left waiting")
        .unwrap_or(0);
    assert_eq!(n, 0, "an over-cap connection must see EOF");

    // The existing connection still works while the cap is reached.
    first.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), first.read_to_end(&mut response))
        .await
        .expect("existing connection was starved by the cap")
        .unwrap();
    let head = String::from_utf8_lossy(&response);
    assert!(head.contains(" 502 "), "existing request failed: {head}");

    // Releasing the first connection returns its permit.
    drop(first);
    let mut admitted = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut third = tokio::net::TcpStream::connect(ig.addr).await.unwrap();
        if third.write_all(request).await.is_err() {
            continue;
        }
        let mut response = Vec::new();
        let read =
            tokio::time::timeout(Duration::from_millis(300), third.read_to_end(&mut response))
                .await;
        if let Ok(Ok(_)) = read {
            let head = String::from_utf8_lossy(&response);
            if head.contains(" 502 ") {
                admitted = true;
                break;
            }
        }
    }
    assert!(
        admitted,
        "a released connection permit must admit a new connection"
    );
    assert!(ig.stop().await, "serve task did not finish after shutdown");
}

/// Issue #1128: the explicit server builder still negotiates HTTP/2
/// (prior knowledge over cleartext) and proxies the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_request_is_proxied() {
    let state = dead_ingress_state();
    let ig = start_ingress(&state).await;

    let stream = tokio::net::TcpStream::connect(ig.addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .expect("HTTP/2 handshake failed");
    let conn_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = hyper::Request::builder()
        .method("GET")
        .uri("http://app.example.com/")
        .header("host", "app.example.com")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
        .await
        .expect("HTTP/2 request timed out")
        .expect("HTTP/2 request failed");
    assert_eq!(response.version(), axum::http::Version::HTTP_2);
    assert_eq!(response.status().as_u16(), 502);
    drop(sender);
    let _ = tokio::time::timeout(Duration::from_secs(5), conn_task).await;
    assert!(ig.stop().await, "serve task did not finish after shutdown");
}

/// Issue #1128: graceful shutdown stops accepting new connections while
/// letting an in-flight proxied request finish, then the serve task ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_drains_in_flight_request() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = socket.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let _ = started_tx.send(());
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await;
    });

    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    rt.test_install(BTreeMap::from([(
        "w1".to_string(),
        of_host::endpoint::WorkerEndpoint::Tcp(upstream_addr),
    )]));
    let state = IngressState::new(
        registry,
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    let request = tokio::spawn(http_get(addr, "app.example.com", "/", &[]));
    tokio::time::timeout(Duration::from_secs(3), started_rx)
        .await
        .expect("request never reached upstream")
        .unwrap();
    let stop = tokio::spawn(async move { ig.stop().await });
    tokio::time::sleep(Duration::from_millis(100)).await;

    // New connections do not get served while draining.
    if let Ok(mut refused) = tokio::net::TcpStream::connect(addr).await {
        let _ = refused
            .write_all(b"GET / HTTP/1.1\r\nhost: app.example.com\r\n\r\n")
            .await;
        let mut buf = [0u8; 64];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(200), refused.read(&mut buf)).await
        {
            assert_eq!(n, 0, "new connection was served during shutdown");
        }
    }

    let (status, _, body) = tokio::time::timeout(Duration::from_secs(3), request)
        .await
        .expect("in-flight request did not finish draining")
        .unwrap();
    assert_eq!(status, 200, "body: {body}");
    assert!(
        tokio::time::timeout(Duration::from_secs(3), stop)
            .await
            .expect("serve task did not finish after drain")
            .unwrap(),
        "serve task reported a timeout"
    );
}

/// T25/C1: requests whose authority lives in the URI (h2 `:authority`
/// shape; here via h1 absolute-form) route identically to Host-header
/// requests — no Host is synthesized by hyper in that shape, so the
/// ingress falls back to `uri.authority()`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uri_authority_routes_when_host_header_absent() {
    let registry = TenantRegistry::new();
    let rt1 = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt1.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt1, spec);
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;

    // Absolute-form request-target, NO Host header — authority only in
    // the URI (the same shape an h2 request has post-translation).
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(ig.addr)
        .await
        .expect("connect");
    stream
        .write_all(b"GET http://app.example.com/ HTTP/1.1\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// #1138: RFC 9110 §7.6.1 — every header name listed in a `Connection`
/// header is hop-by-hop and must not reach the worker. Fields the host
/// re-synthesizes after the scrub are still emitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_nominated_headers_are_not_forwarded() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;

    let (status, _, body) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            (
                "connection",
                "x-foo, X-Bar, x-of-tenant-id, x-forwarded-for",
            ),
            ("x-foo", "1"),
            ("x-bar", "2"),
            ("x-keep", "kept"),
            ("x-of-tenant-id", "evil"),
            ("x-forwarded-for", "6.6.6.6"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert!(!body.contains("hdr x-foo="), "body: {body}");
    assert!(!body.contains("hdr x-bar="), "body: {body}");
    assert!(body.contains("hdr x-keep=kept"), "body: {body}");
    assert!(body.contains("hdr x-of-tenant-id=t1"), "body: {body}");
    assert!(
        body.contains("hdr x-forwarded-for=127.0.0.1"),
        "body: {body}"
    );
    assert!(!body.contains("evil"), "body: {body}");
    assert!(!body.contains("6.6.6.6"), "body: {body}");

    drop(ig);
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// #1138: an absolute-form request-target's authority wins over Host
/// for routing (RFC 9112 §3.2.2), so of-host and an intermediary that
/// routes by authority agree on the target host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absolute_form_authority_wins_over_host_header() {
    let registry = TenantRegistry::new();
    let rt1 = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt1.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt1, spec);
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn raw(addr: std::net::SocketAddr, request: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    // Authority a.example (routable worker) with Host b.example (dead
    // tenant t2 in `desired_with_routes`): must route to a.example.
    let text = raw(
        ig.addr,
        "GET http://app.example.com/ HTTP/1.1\r\nhost: b.example.com\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("stub ok"), "{text}");

    // The reverse: authority b.example (not serving) with Host
    // app.example must not route to app.example.
    let text = raw(
        ig.addr,
        "GET http://b.example.com/ HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(!text.starts_with("HTTP/1.1 200"), "{text}");

    drop(ig);
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b12_metrics_count_requests_and_stay_off_facade() {
    // Registry is process-global — unique worker/tenant ids keep the
    // series exact for this test.
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("tm");
    registry.insert("tm".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("tm", &["wmetrics"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant(
            "tm",
            vec![worker("wmetrics", "m.example.com", "dm")],
        )],
        deletions: vec![],
    };
    state.set_routes(RouteTable::from_desired(&desired));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    // Two proxied 200s, one routed 502 (dead upstream not needed —
    // an unrouted host produces no series at all).
    for _ in 0..2 {
        let (st, _, _) = http_get(addr, "m.example.com", "/", &[]).await;
        assert_eq!(st, 200);
    }
    let (st, _, _) = http_get(addr, "unrouted.test", "/", &[]).await;
    assert_eq!(st, 404);

    // The public facade must NOT answer /metrics itself — a routed
    // request to /metrics is proxied to the worker like any path.
    let (st, _, body) = http_get(addr, "m.example.com", "/metrics", &[]).await;
    assert_eq!(st, 200);
    assert!(
        body.contains("stub ok"),
        "facade /metrics must proxy, got {body}"
    );
    assert!(!body.contains("of_worker_requests_total"));

    // The control-plane metrics router exposes the exposition text.
    let router = of_host::metrics::router(registry.clone());
    use tower::ServiceExt;
    let resp = router
        .oneshot(
            axum::http::Request::builder()
                .uri("/metrics")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let text = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    // 2 routed requests + the facade /metrics probe = 3 (the probe is
    // proxied to the worker like any path — counted, not exempted).
    assert!(
        text.contains("of_worker_requests_total{status_class=\"2xx\",worker_id=\"wmetrics\"} 3"),
        "request series missing: {text}"
    );
    assert!(
        text.contains("of_worker_request_duration_seconds_count{worker_id=\"wmetrics\"} 3"),
        "duration histogram missing: {text}"
    );
    assert!(
        text.contains("of_worker_response_bytes_total{worker_id=\"wmetrics\"}"),
        "response bytes missing: {text}"
    );
    assert!(
        !text.contains("unrouted.test"),
        "no request data may appear as a label: {text}"
    );
    assert!(
        text.contains("of_host_tenant_processes"),
        "instance metrics missing: {text}"
    );

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_asset_route_marker_never_relabels_worker_metrics() {
    // T31c: `x-of-asset-route` is honored only for routes that front a
    // `router-<id>` — a legacy worker emitting the header keeps Worker
    // metrics, and the marker never reaches the client.
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["wforge"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    // Route a distinct worker id so the process-global registry never
    // collides with other tests in this binary.
    let mut d = desired_with_routes();
    d.tenants[0].workers = vec![worker("wforge", "app.example.com", "d1")];
    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&d));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    // The worker forges the asset marker; the route is worker-first so
    // the proxy must ignore it for metrics and strip it for the client.
    let (status, headers, _body) = http_get(
        addr,
        "app.example.com",
        "/",
        &[("x-stub-emit-header", "x-of-asset-route=assets")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        !headers.iter().any(|(k, _)| k == "x-of-asset-route"),
        "marker leaked to client: {headers:?}"
    );

    let router = of_host::metrics::router(registry.clone());
    let res = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::builder()
            .uri("/metrics")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    let text = String::from_utf8(
        axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        text.contains("of_worker_requests_total{status_class=\"2xx\",worker_id=\"wforge\"} 1"),
        "worker metric missing: {text}"
    );
    assert!(
        !text.contains(
            "of_worker_assets_route_requests_total{status_class=\"2xx\",worker_id=\"wforge\"}"
        ),
        "forged marker relabeled metrics: {text}"
    );

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assets_first_route_counts_marker_as_asset_hit() {
    // Same forged header, but on a route that actually fronts a router:
    // the response counts as an asset hit, not a Worker invocation.
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["wassets"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let mut w = worker("wassets", "app.example.com", "d1");
    w.bindings
        .push(snapshot_protocol::compute_desired::BindingDesired::Assets(
            snapshot_protocol::compute_desired::AssetsBinding {
                name: "ASSETS".into(),
                manifest_digest: "b".repeat(64),
                permissions: snapshot_protocol::compute_desired::BindingPermissions {
                    read: true,
                    write: false,
                },
                assets_first: Some(true),
                run_worker_first: None,
                base_path: None,
            },
        ));
    let mut d = desired_with_routes();
    d.tenants[0].workers = vec![w];

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&d));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    let (status, _, _body) = http_get(
        addr,
        "app.example.com",
        "/",
        &[("x-stub-emit-header", "x-of-asset-route=assets")],
    )
    .await;
    assert_eq!(status, 200);

    let router = of_host::metrics::router(registry.clone());
    let res = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::builder()
            .uri("/metrics")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    let text = String::from_utf8(
        axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        text.contains("of_worker_assets_route_requests_total{reason=\"none\",status_class=\"2xx\",worker_id=\"wassets\"}"),
        "assets-route metric missing: {text}"
    );
    assert!(
        !text.contains("of_worker_requests_total{status_class=\"2xx\",worker_id=\"wassets\"}"),
        "asset hit counted as worker request: {text}"
    );

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// T31f/F0.4: a router 503 carrying a bounded `x-of-route-error`
/// reason counts under the `reason` label of the assets-route metric.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assets_route_error_reason_lands_on_metric_label() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["wreason"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let mut w = worker("wreason", "app.example.com", "d1");
    w.bindings
        .push(snapshot_protocol::compute_desired::BindingDesired::Assets(
            snapshot_protocol::compute_desired::AssetsBinding {
                name: "ASSETS".into(),
                manifest_digest: "b".repeat(64),
                permissions: snapshot_protocol::compute_desired::BindingPermissions {
                    read: true,
                    write: false,
                },
                assets_first: Some(true),
                run_worker_first: None,
                base_path: None,
            },
        ));
    let mut d = desired_with_routes();
    d.tenants[0].workers = vec![w];

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&d));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    // The stub worker emits both the route marker and the bounded
    // reason header — ingress maps the whitelisted value onto the
    // metric's `reason` label.
    let (status, headers, _body) = http_get(
        addr,
        "app.example.com",
        "/",
        &[(
            "x-stub-emit-header",
            "x-of-asset-route=assets,x-of-route-error=route_index_rpc_failed",
        )],
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        !headers.iter().any(|(k, _)| k == "x-of-route-error"),
        "reason header leaked to client: {headers:?}"
    );

    let router = of_host::metrics::router(registry.clone());
    let res = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::builder()
            .uri("/metrics")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    let text = String::from_utf8(
        axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        text.contains(
            "of_worker_assets_route_requests_total{reason=\"route_index_rpc_failed\",status_class=\"2xx\",worker_id=\"wreason\"}"
        ),
        "reason label missing: {text}"
    );
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// W4-r2: during a serialized DO switch the gate holds requests
/// (bounded) instead of 503ing — a sibling worker's assets must not
/// die because one worker's class dirs are switching.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switch_hold_bridges_the_serialized_window() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    let endpoint = rt.endpoint_slot("w1").unwrap().endpoint().clone();

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    // Open the switch window: routes emptied + gate active.
    rt.switch_gate.begin();
    rt.test_install(BTreeMap::new());

    // The request must be HELD (no instant 503) until routes return.
    let req = tokio::spawn(http_get(addr, "app.example.com", "/", &[]));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!req.is_finished(), "request 503'd instead of holding");

    // Generation installed → gate clears → held request forwards.
    rt.test_install(BTreeMap::from([("w1".to_string(), endpoint)]));
    rt.switch_gate.end();
    let (status, _, _) = tokio::time::timeout(Duration::from_secs(5), req)
        .await
        .expect("held request never resolved")
        .unwrap();
    assert_eq!(status, 200);

    // Budget expiry → honest 503 (+Retry-After already on the type).
    rt.switch_gate.begin();
    rt.test_install(BTreeMap::new());
    let short = state.with_switch_hold(Duration::from_millis(150), 256, 1 << 20);
    let ig2 = start_ingress(&short).await;
    let (status, _, _) = http_get(ig2.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 503);
    rt.switch_gate.end();
    ig2.stop().await;

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// #1268: a switch-hold rejection surfaces as `worker_unavailable`
/// (503) and its platform log event in the hub names the reject reason
/// (`timeout` for budget expiry, `capacity` at the hold ceiling) so
/// `of logs` can tell them apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switch_hold_rejects_include_reason_in_platform_event() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let mut limits = of_host::logs::HubLimits::default();
    limits.platform_min_interval = Duration::ZERO;
    let hub = of_host::logs::LogHub::with_pepper(limits, "pep");
    hub.register_tenant(&["w1".into()], &[]);

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    )
    .with_switch_hold(Duration::from_millis(80), 256, 1 << 20);
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    state.set_log_hub(hub.clone());
    let ig = start_ingress(&state).await;

    // Open the switch window: routes empty, gate active.
    rt.switch_gate.begin();
    rt.test_install(BTreeMap::new());
    let (status, _, _) = http_get(ig.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 503);

    // Capacity rejection on a second switch window with maxReqs = 1 and
    // the single permit already held.
    rt.switch_gate.end();
    let capped = state.with_switch_hold(Duration::from_secs(5), 1, 1 << 20);
    capped.set_log_hub(hub.clone());
    let ig2 = start_ingress(&capped).await;
    rt.switch_gate.begin();
    rt.test_install(BTreeMap::new());
    assert!(
        rt.switch_gate.try_hold(0, 1, 1 << 20),
        "occupy the only permit"
    );
    let (status, _, _) = http_get(ig2.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 503);
    rt.switch_gate.end();
    ig.stop().await;
    ig2.stop().await;

    let d = hub.drain(None, 0, 20);
    let worker_unavailable: Vec<_> = d
        .records
        .iter()
        .filter(|r| r.level == "platform" && r.code.as_deref() == Some("worker_unavailable"))
        .collect();
    assert_eq!(
        worker_unavailable.len(),
        2,
        "expected timeout and capacity platform events: {:?}",
        d.records
    );
    assert!(
        worker_unavailable
            .iter()
            .any(|r| r.status == Some(503) && r.message.contains("reason=timeout")),
        "timeout reject event missing: {:?}",
        worker_unavailable
    );
    assert!(
        worker_unavailable
            .iter()
            .any(|r| r.status == Some(503) && r.message.contains("reason=capacity")),
        "capacity reject event missing: {:?}",
        worker_unavailable
    );

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// W4-r3 P0-1: a held request dropped mid-wait (client disconnect /
/// hyper abort) must release its hold slot — the RAII permit frees
/// on Drop where a manual unhold branch never runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switch_hold_permit_releases_on_cancellation() {
    async fn held_settles(rt: &Arc<TenantRuntime>, n: usize) -> bool {
        // Time-based poll — a yield loop outruns the HTTP roundtrip.
        for _ in 0..500 {
            if rt.switch_gate.held() == n {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    let endpoint = rt.endpoint_slot("w1").unwrap().endpoint().clone();

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;

    rt.switch_gate.begin();
    rt.test_install(BTreeMap::new());

    // One cancellation: held() must return to 0.
    let req = tokio::spawn(http_get(ig.addr, "app.example.com", "/", &[]));
    assert!(
        held_settles(&rt, 1).await,
        "request never reached held state"
    );
    req.abort();
    let _ = req.await;
    assert!(held_settles(&rt, 0).await, "cancelled hold leaked its slot");

    // 300 cancellations back-to-back — accounting must not accumulate.
    for _ in 0..300 {
        let req = tokio::spawn(http_get(ig.addr, "app.example.com", "/", &[]));
        let _ = held_settles(&rt, 1).await;
        req.abort();
        let _ = req.await;
        assert!(held_settles(&rt, 0).await, "hold accounting leaked");
    }
    assert_eq!(rt.switch_gate.held(), 0);

    // Capacity is intact — a fresh request still holds (not a
    // capacity-503) and forwards when the gate clears.
    let req = tokio::spawn(http_get(ig.addr, "app.example.com", "/", &[]));
    assert!(
        held_settles(&rt, 1).await,
        "hold must still admit after cancellations"
    );
    rt.test_install(BTreeMap::from([("w1".to_string(), endpoint)]));
    rt.switch_gate.end();
    let (status, _, _) = tokio::time::timeout(Duration::from_secs(5), req)
        .await
        .expect("held request never resolved")
        .unwrap();
    assert_eq!(status, 200);

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// #412: an oversized declared body must be rejected with 413 BEFORE
/// it charges the serialized-switch hold. Otherwise an upload that can
/// never be forwarded either consumes hold capacity (starving real
/// requests) or answers 503 `capacity` instead of the honest 413.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_body_rejected_before_switch_hold_charge() {
    /// POST with a declared Content-Length far above the body cap and
    /// no body bytes: only the fast reject can answer.
    async fn post_declared_oversize(addr: std::net::SocketAddr, declared: usize) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let req = format!(
            "POST / HTTP/1.1\r\nhost: app.example.com\r\ncontent-length: {declared}\r\nconnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).to_string()
    }

    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        64,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;

    // Open the serialized-switch window: gate active, routes emptied.
    // The hold ceilings are generous, so the buggy path HOLDS the
    // request (instead of a capacity reject) and only answers once the
    // budget expires.
    rt.switch_gate.begin();
    rt.test_install(BTreeMap::new());

    let text = tokio::time::timeout(
        Duration::from_secs(2),
        post_declared_oversize(ig.addr, 4096),
    )
    .await
    .expect("oversized request was held instead of rejected");
    assert!(
        text.starts_with("HTTP/1.1 413"),
        "expected an immediate 413, got: {text}"
    );
    assert!(text.contains("payload_too_large"), "response: {text}");
    assert_eq!(
        rt.switch_gate.held(),
        0,
        "hold request slot charged for a rejected body"
    );
    assert_eq!(
        rt.switch_gate.held_bytes(),
        0,
        "hold bytes charged for a rejected body"
    );

    rt.switch_gate.end();
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// W4-r3 P0-2: `end()` landing between the gate's `active()` check
/// and the notified await must STILL wake the held request — the
/// reservation was `enable()`d before `active()` was read, so the
/// clear cannot be lost. The `SwitchGate::pre_wait_hook` seam (MIG-11:
/// moved from IngressState onto the gate so every held entry point —
/// ingress, cron trigger, queue dispatch, wfops — shares it) fires
/// inside that exact window; without the fix this test burns the full
/// 10s budget before forwarding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switch_hold_end_between_check_and_await_wakes_immediately() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    let endpoint = rt.endpoint_slot("w1").unwrap().endpoint().clone();

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));

    // The seam: restore routes + clear the gate INSIDE the window —
    // after `active()` read true, before the Notified is awaited.
    // (Install path stores routes before ending the gate.)
    let rt2 = rt.clone();
    let ep = endpoint.clone();
    let once = std::sync::atomic::AtomicBool::new(false);
    *rt.switch_gate.pre_wait_hook.lock().unwrap() = Some(std::sync::Arc::new(move || {
        if !once.swap(true, std::sync::atomic::Ordering::SeqCst) {
            rt2.test_install(BTreeMap::from([("w1".to_string(), ep.clone())]));
            rt2.switch_gate.end();
        }
    }));
    let ig = start_ingress(&state).await;

    rt.switch_gate.begin();
    rt.test_install(BTreeMap::new());

    let (status, _, _) = tokio::time::timeout(
        Duration::from_secs(4),
        http_get(ig.addr, "app.example.com", "/", &[]),
    )
    .await
    .expect("request burned its budget — the end() was lost");
    assert_eq!(status, 200);

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

// ---------------------------------------------------------------------
// WebSocket upgrade passthrough. The fake upstream is a bare TCP
// listener speaking just enough HTTP/1.1 to 101 and echo.
// ---------------------------------------------------------------------

use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy)]
enum FakeMode {
    /// 101 + echo every byte.
    Echo,
    /// 403, no upgrade.
    Reject,
}

/// Spawns the fake upstream; returns its address and a channel that
/// receives each request head it saw.
async fn fake_ws_upstream(
    mode: FakeMode,
) -> (
    std::net::SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<String>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    let mut c = [0u8; 4096];
                    let n = s.read(&mut c).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&c[..n]);
                    if find_sub(&buf, b"\r\n\r\n").is_some() {
                        break;
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&buf).to_string());
                match mode {
                    FakeMode::Reject => {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 403 Forbidden\r\ncontent-length: 4\r\nconnection: close\r\n\r\nnope",
                            )
                            .await;
                    }
                    FakeMode::Echo => {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: abc=\r\nsec-websocket-protocol: chat\r\n\r\n",
                            )
                            .await;
                        let mut c = [0u8; 4096];
                        loop {
                            let n = s.read(&mut c).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            if s.write_all(&c[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, rx)
}

fn find_sub(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

async fn ws_state(
    worker_id: &str,
    upstream: std::net::SocketAddr,
    idle: Duration,
    max_sessions: usize,
) -> (Arc<TenantRuntime>, Arc<IngressState>, IngressGuard) {
    ws_state_pt(worker_id, upstream, idle, max_sessions, 256).await
}

async fn ws_state_pt(
    worker_id: &str,
    upstream: std::net::SocketAddr,
    idle: Duration,
    max_sessions: usize,
    per_tenant: usize,
) -> (Arc<TenantRuntime>, Arc<IngressState>, IngressGuard) {
    ws_state_pt_limits(
        worker_id,
        upstream,
        idle,
        max_sessions,
        per_tenant,
        of_host::ingress::ServeLimits::default(),
    )
    .await
}

async fn ws_state_pt_limits(
    worker_id: &str,
    upstream: std::net::SocketAddr,
    idle: Duration,
    max_sessions: usize,
    per_tenant: usize,
    limits: of_host::ingress::ServeLimits,
) -> (Arc<TenantRuntime>, Arc<IngressState>, IngressGuard) {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    rt.test_install(BTreeMap::from([(
        worker_id.to_string(),
        of_host::endpoint::WorkerEndpoint::Tcp(upstream),
    )]));
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant(
            "t1",
            vec![worker(worker_id, "app.example.com", "d1")],
        )],
        deletions: vec![],
    };
    let state = IngressState::new(
        registry,
        Duration::from_millis(800),
        Duration::from_millis(500),
        1024,
    )
    .with_ws_limits(idle, Duration::from_secs(60), max_sessions, per_tenant);
    state.set_routes(RouteTable::from_desired(&desired));
    let ig = start_ingress_with_limits(&state, limits).await;
    (rt, state, ig)
}

/// Sends a ws handshake, returns (stream, response head).
async fn ws_handshake(addr: std::net::SocketAddr) -> (tokio::net::TcpStream, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(
        b"GET /chat HTTP/1.1\r\nhost: app.example.com\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\nsec-websocket-protocol: chat\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    loop {
        let mut c = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut c))
            .await
            .expect("handshake response timed out")
            .unwrap();
        assert!(n > 0, "closed before response head");
        buf.extend_from_slice(&c[..n]);
        if let Some(i) = find_sub(&buf, b"\r\n\r\n") {
            buf.truncate(i + 4);
            break;
        }
    }
    (s, String::from_utf8_lossy(&buf).to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_upgrade_echo_and_in_flight_lifecycle() {
    let (up, mut seen) = fake_ws_upstream(FakeMode::Echo).await;
    let (rt, _state, ig) = ws_state("wws1", up, Duration::from_secs(30), 16).await;

    let (mut s, head) = ws_handshake(ig.addr).await;
    let lower = head.to_ascii_lowercase();
    assert!(head.starts_with("HTTP/1.1 101"), "head: {head}");
    assert!(lower.contains("upgrade: websocket"), "head: {head}");
    assert!(lower.contains("connection: upgrade"), "head: {head}");
    assert!(lower.contains("sec-websocket-accept: abc="), "head: {head}");
    assert!(
        lower.contains("sec-websocket-protocol: chat"),
        "head: {head}"
    );

    // Upstream saw normalized upgrade headers + passthrough sec-* and
    // our rewritten identity.
    let req = seen.recv().await.unwrap().to_ascii_lowercase();
    assert!(req.contains("upgrade: websocket"), "req: {req}");
    assert!(req.contains("connection: upgrade"), "req: {req}");
    assert!(req.contains("sec-websocket-key: "), "req: {req}");
    assert!(req.contains("x-of-tenant-id: t1"), "req: {req}");

    // Bidirectional bytes.
    s.write_all(b"hello-ws").await.unwrap();
    let mut got = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
        .await
        .expect("echo timed out")
        .unwrap();
    assert_eq!(&got, b"hello-ws");

    // The session holds the in-flight guard (drain/hibernate accounting)
    // well past the 800 ms request_timeout.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(rt.in_flight(), 1, "session must hold the slot");
    s.write_all(b"again").await.unwrap();
    let mut got = [0u8; 5];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"again");

    drop(s);
    wait_for(
        || rt.in_flight() == 0,
        Duration::from_secs(5),
        "in_flight to return to 0 after client close",
    )
    .await;
    ig.stop().await;
}

/// Issue #1128: an upgraded WebSocket keeps its ingress connection
/// permit until the tunnel closes, so it still counts against the
/// connection cap after hyper hands the socket off to the tunnel task.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_upgrade_holds_connection_permit_until_closed() {
    let (up, _seen) = fake_ws_upstream(FakeMode::Echo).await;
    let limits = of_host::ingress::ServeLimits {
        max_connections: 1,
        header_read_timeout: Duration::from_secs(30),
        ..Default::default()
    };
    let (rt, _state, ig) =
        ws_state_pt_limits("wws-conn-cap", up, Duration::from_secs(30), 16, 256, limits).await;

    let (mut s, head) = ws_handshake(ig.addr).await;
    assert!(head.starts_with("HTTP/1.1 101"), "head: {head}");

    let mut second = tokio::net::TcpStream::connect(ig.addr).await.unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), second.read(&mut buf))
        .await
        .expect("an upgraded connection must keep holding its connection permit")
        .unwrap_or(0);
    assert_eq!(n, 0, "over-cap connection must be closed");

    // The upgraded tunnel still works while the cap is reached.
    s.write_all(b"still-here").await.unwrap();
    let mut got = [0u8; 10];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"still-here");

    drop(s);
    wait_for(
        || rt.in_flight() == 0,
        Duration::from_secs(5),
        "session to release its slot",
    )
    .await;
    let mut admitted = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut probe = tokio::net::TcpStream::connect(ig.addr).await.unwrap();
        let mut byte = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(100), probe.read(&mut byte)).await {
            // Still open: the closed tunnel released the permit.
            Err(_) => {
                admitted = true;
                break;
            }
            Ok(Ok(0)) | Ok(Err(_)) => continue,
            Ok(Ok(_)) => {}
        }
    }
    assert!(
        admitted,
        "closing the upgraded tunnel must release the permit"
    );
    ig.stop().await;
}

/// #410: a serialized DO-switch drain force-closes upgraded
/// sessions on the old generation. The client must receive a
/// WebSocket close frame with status 1001 ("going away") — not an
/// abrupt TCP drop — and the slot guard must release with the
/// session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_force_close_sends_1001_going_away() {
    let (up, _seen) = fake_ws_upstream(FakeMode::Echo).await;
    let (rt, _state, ig) = ws_state("wws-force", up, Duration::from_secs(30), 16).await;

    let (mut s, head) = ws_handshake(ig.addr).await;
    assert!(head.starts_with("HTTP/1.1 101"), "head: {head}");
    assert_eq!(rt.in_flight(), 1, "session must hold the slot");

    // The do_switch drain's signal: counted once, latched after.
    let slot = rt.endpoint_slot("wws-force").unwrap();
    assert_eq!(slot.force_close_upgraded(), 1);
    assert_eq!(slot.force_close_upgraded(), 0, "signal latches");

    let mut frame = [0u8; 14];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut frame))
        .await
        .expect("going-away frame timed out")
        .unwrap();
    assert_eq!(
        &frame, b"\x88\x0c\x03\xe9going away",
        "client must see close 1001 going away"
    );
    // Then the tunnel drops upstream → EOF, guard released.
    let mut c = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut c))
        .await
        .expect("session never ended after going away")
        .unwrap();
    assert_eq!(n, 0, "expected EOF after going away");
    wait_for(
        || rt.in_flight() == 0,
        Duration::from_secs(5),
        "in_flight to return to 0 after force-close",
    )
    .await;
    ig.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_idle_timeout_closes_session() {
    let (up, _seen) = fake_ws_upstream(FakeMode::Echo).await;
    let (rt, _state, ig) = ws_state("wws2", up, Duration::from_millis(400), 16).await;

    let (mut s, head) = ws_handshake(ig.addr).await;
    assert!(head.starts_with("HTTP/1.1 101"), "head: {head}");
    assert_eq!(rt.in_flight(), 1);

    // No traffic: the ingress must close the client side.
    let mut c = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut c))
        .await
        .expect("idle session was not closed")
        .unwrap_or(0);
    assert_eq!(n, 0, "expected EOF after idle timeout");
    wait_for(
        || rt.in_flight() == 0,
        Duration::from_secs(5),
        "in_flight to return to 0 after idle close",
    )
    .await;
    ig.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_concurrency_cap_returns_typed_503() {
    let (up, _seen) = fake_ws_upstream(FakeMode::Echo).await;
    let (rt, _state, ig) = ws_state("wws3", up, Duration::from_secs(30), 1).await;

    let (s1, head) = ws_handshake(ig.addr).await;
    assert!(head.starts_with("HTTP/1.1 101"), "head: {head}");

    let (_s2, head2) = ws_handshake(ig.addr).await;
    assert!(head2.starts_with("HTTP/1.1 503"), "head2: {head2}");
    assert_eq!(rt.in_flight(), 1, "rejected attempt must not leak a guard");

    // Releasing the first frees the slot for a new session.
    drop(s1);
    wait_for(
        || rt.in_flight() == 0,
        Duration::from_secs(5),
        "first session to release",
    )
    .await;
    let (_s3, head3) = ws_handshake(ig.addr).await;
    assert!(head3.starts_with("HTTP/1.1 101"), "head3: {head3}");
    ig.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_upstream_non_101_passes_through_and_releases() {
    let (up, _seen) = fake_ws_upstream(FakeMode::Reject).await;
    let (rt, _state, ig) = ws_state("wws4", up, Duration::from_secs(30), 1).await;

    let (_s, head) = ws_handshake(ig.addr).await;
    assert!(head.starts_with("HTTP/1.1 403"), "head: {head}");
    wait_for(
        || rt.in_flight() == 0,
        Duration::from_secs(5),
        "in_flight to return to 0 after rejected upgrade",
    )
    .await;
    // The cap permit was returned: with cap=1 a second attempt is still
    // answered by the upstream (403), not by the capacity gate.
    let (_s2, head2) = ws_handshake(ig.addr).await;
    assert!(head2.starts_with("HTTP/1.1 403"), "head2: {head2}");
    ig.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_websocket_upgrade_is_stripped_not_tunnelled() {
    let (up, mut seen) = fake_ws_upstream(FakeMode::Reject).await;
    let (_rt, _state, ig) = ws_state("wws5", up, Duration::from_secs(30), 4).await;

    let (status, _, _) = http_get(
        ig.addr,
        "app.example.com",
        "/",
        &[
            ("upgrade", "h2c"),
            ("connection", "Upgrade, HTTP2-Settings"),
        ],
    )
    .await;
    assert_eq!(status, 403);
    let req = seen.recv().await.unwrap().to_ascii_lowercase();
    assert!(!req.contains("upgrade:"), "req: {req}");
    assert!(!req.contains("h2c"), "req: {req}");
    ig.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_per_tenant_cap_rejects_with_503_and_frees_on_close() {
    let (up, _seen) = fake_ws_upstream(FakeMode::Echo).await;
    // Global cap is generous; the tenant cap (1) is what must bite.
    let (rt, _state, ig) = ws_state_pt("wws6", up, Duration::from_secs(30), 100, 1).await;

    let (s1, head) = ws_handshake(ig.addr).await;
    assert!(head.starts_with("HTTP/1.1 101"), "head: {head}");
    let (_s2, head2) = ws_handshake(ig.addr).await;
    assert!(head2.starts_with("HTTP/1.1 503"), "head2: {head2}");
    assert_eq!(rt.in_flight(), 1, "refused attempt must not leak a guard");

    drop(s1);
    wait_for(
        || rt.in_flight() == 0,
        Duration::from_secs(5),
        "first session to release",
    )
    .await;
    let (_s3, head3) = ws_handshake(ig.addr).await;
    assert!(head3.starts_with("HTTP/1.1 101"), "head3: {head3}");
    ig.stop().await;
}

/// `of dev` only: `ingress.devCatchAll` routes allow-listed loopback
/// Hosts to the desired doc's single worker. Production strictness
/// holds in every other direction — flag off → `unknown_host`,
/// unlisted Hosts → `unknown_host`, and flag on with >1 worker →
/// still `unknown_host` (never a guess between workers).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_catch_all_routes_only_allowlisted_single_worker_desired() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let single = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant("t1", vec![worker("w1", "app.example.com", "d1")])],
        deletions: vec![],
    };
    let allowed_hosts = || {
        vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "dev.example.test".to_string(),
        ]
    };

    // Flag OFF (production default): unmatched Host is a typed 404 —
    // proves the catch-all never engages without the dev switch.
    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&single));
    let ig = start_ingress(&state).await;
    let (status, _, body) = http_get(ig.addr, "localhost", "/", &[]).await;
    assert_eq!(status, 404);
    assert!(body.contains("unknown_host"), "strict routing: {body}");
    let (status, _, body) = http_get(ig.addr, "[::1]", "/", &[]).await;
    assert_eq!(
        status, 400,
        "production keeps IPv6 authorities invalid: {body}"
    );
    assert!(body.contains("bad_host"), "strict routing: {body}");
    ig.stop().await;

    // Flag ON (dev): only the explicit loopback/dev.host allow-list
    // catches through to the single worker. Arbitrary names — the DNS
    // rebinding shape — still fail closed.
    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_dev_catch_all(allowed_hosts());
    state.set_routes(RouteTable::from_desired(&single));
    let ig = start_ingress(&state).await;
    for host in [
        "localhost",
        "127.0.0.1",
        "[::1]",
        "dev.example.test",
        "app.localhost",
    ] {
        let (status, _, body) = http_get(ig.addr, host, "/", &[]).await;
        assert_eq!(status, 200, "{host} must catch-all to the worker: {body}");
        assert!(body.contains("stub ok"), "{host}: {body}");
    }
    for host in [
        "anything.example.com",
        "unmatched.test",
        "notlocalhost",
        "localhost.example.com",
    ] {
        let (status, _, body) = http_get(ig.addr, host, "/", &[]).await;
        assert_eq!(status, 404, "{host} must not catch-all: {body}");
        assert!(body.contains("unknown_host"), "{host}: {body}");
    }
    ig.stop().await;

    // Flag ON but TWO workers in the desired doc: no guess — even an
    // allow-listed unmatched Host still fails closed with unknown_host.
    // Exact matches keep working.
    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_dev_catch_all(allowed_hosts());
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    let ig = start_ingress(&state).await;
    let (status, _, body) = http_get(ig.addr, "localhost", "/", &[]).await;
    assert_eq!(status, 404);
    assert!(
        body.contains("unknown_host"),
        "two-worker doc must not guess: {body}"
    );
    let (status, _, _) = http_get(ig.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 200, "exact route unaffected");
    ig.stop().await;

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// Regression for DNS rebinding through a browser: once the dev
/// catch-all is enabled, browser metadata that cannot prove a local
/// initiator is refused before the request reaches the worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_catch_all_rejects_cross_site_browser_requests() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let single = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant("t1", vec![worker("w1", "app.example.com", "d1")])],
        deletions: vec![],
    };
    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_dev_catch_all(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "dev.example.test".to_string(),
    ]);
    state.set_routes(RouteTable::from_desired(&single));
    let ig = start_ingress(&state).await;

    for (name, host, headers) in [
        (
            "cross-site fetch metadata",
            "localhost",
            vec![("sec-fetch-site", "cross-site")],
        ),
        (
            "unknown fetch metadata",
            "localhost",
            vec![("sec-fetch-site", "attacker-controlled")],
        ),
        (
            "cross-site origin",
            "localhost",
            vec![("origin", "https://evil.example")],
        ),
        (
            "cross-site origin with same-site metadata",
            "localhost",
            vec![
                ("sec-fetch-site", "same-site"),
                ("origin", "https://evil.example"),
            ],
        ),
        (
            "unparseable origin",
            "localhost",
            vec![("origin", "not-a-url")],
        ),
    ] {
        let (status, _, body) = http_get(ig.addr, host, "/", &headers).await;
        assert_eq!(status, 403, "{name}: {body}");
        assert!(body.contains("dev_browser_forbidden"), "{name}: {body}");
    }

    for (name, headers) in [
        (
            "same-origin metadata",
            vec![("sec-fetch-site", "same-origin")],
        ),
        (
            "direct navigation metadata",
            vec![("sec-fetch-site", "none")],
        ),
        ("loopback origin", vec![("origin", "http://127.0.0.1:8787")]),
        (
            "ipv6 loopback origin",
            vec![("origin", "http://[::1]:8787")],
        ),
        (
            "dev.host origin",
            vec![("origin", "http://dev.example.test:8787")],
        ),
    ] {
        let (status, _, body) = http_get(ig.addr, "localhost", "/", &headers).await;
        assert_eq!(status, 200, "{name}: {body}");
        assert!(body.contains("stub ok"), "{name}: {body}");
    }

    ig.stop().await;
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// POST a JSON body with one auth header; returns (status, body).
/// Local helper — the cache-purge admin endpoint is the only POST the
/// ingress tests drive.
async fn http_post_json(
    addr: std::net::SocketAddr,
    path: &str,
    token: &str,
    json: &str,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let req = format!(
        "POST {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\nx-of-cache-token: {token}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{json}",
        json.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

/// Workers Cache round trip — the ingress-level integration the wc.rs
/// unit tests cannot cover: a cache-enabled route serves MISS then HIT
/// out of the pod-local store (the body proves the upstream is never
/// recontacted), and a purge through the admin HTTP endpoint forces the
/// next request back upstream. One `wc::Store` instance backs lookup,
/// single-flight and invalidation — this exercises the wiring, not the
/// units.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workers_cache_hit_then_purge_then_miss() {
    let registry = TenantRegistry::new();
    let rt1 = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt1.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt1, spec);
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(8)).await;

    // Same fixture as the routing tests but with the entrypoint cache on.
    let mut w = worker("w1", "app.example.com", "d1");
    w.cache = Some(snapshot_protocol::compute_desired::CacheDesired {
        enabled: true,
        cross_version_cache: false,
        key: None,
    });
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant("t1", vec![w])],
        deletions: vec![],
    };

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;

    // The stub emits `cache-control: max-age=60` through its emit hook,
    // making the 200 explicitly storable; its body carries a per-connection
    // sequence number, so a served-from-cache copy is byte-identical while
    // any upstream recontact advances it.
    let emit = [("x-stub-emit-header", "cache-control=max-age=60")];
    fn status_of<'a>(headers: &'a [(String, String)]) -> &'a str {
        headers
            .iter()
            .find(|(k, _)| k == "cf-cache-status")
            .map(|(_, v)| v.as_str())
            .unwrap_or("<absent>")
    }

    // Cold: proxied upstream and stored — MISS.
    let (status, headers, cold_body) = http_get(addr, "app.example.com", "/", &emit).await;
    assert_eq!(status, 200);
    assert_eq!(status_of(&headers), "MISS", "headers: {headers:?}");
    assert!(cold_body.contains("stub ok"), "{cold_body}");

    // Warm: served from the pod-local store without upstream contact —
    // the byte-identical body (same conn seq) proves it.
    let (status, headers, warm_body) = http_get(addr, "app.example.com", "/", &emit).await;
    assert_eq!(status, 200);
    assert_eq!(status_of(&headers), "HIT", "headers: {headers:?}");
    assert_eq!(warm_body, cold_body, "HIT must serve the stored copy");

    // Purge through the admin endpoint wired to the SAME store instance
    // the ingress serves — the production topology in miniature.
    let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let admin_app = of_host::wc_admin::router(of_host::wc_admin::AdminState {
        store: state.cache_store().clone(),
        token: "test-token".into(),
    });
    let admin_task = tokio::spawn(async move {
        axum::serve(admin_listener, admin_app).await.unwrap();
    });
    let (status, body) = http_post_json(
        admin_addr,
        "/internal/cache/purge",
        "test-token",
        r#"{"tenantId":"t1","workerId":"w1"}"#,
    )
    .await;
    assert_eq!(status, 200, "purge: {body}");
    assert!(body.contains("\"purged\":1"), "one entry purged: {body}");

    // Cold again: the purge invalidated the entry, so the upstream is
    // recontacted — the conn sequence advances and the status is MISS.
    let (status, headers, repurge_body) = http_get(addr, "app.example.com", "/", &emit).await;
    assert_eq!(status, 200);
    assert_eq!(status_of(&headers), "MISS", "headers: {headers:?}");
    assert_ne!(
        repurge_body, cold_body,
        "post-purge response must come from a fresh upstream fetch"
    );

    admin_task.abort();
    ig.stop().await;
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// The control repository's e2e-edge-security script supplies fresh signed
/// snapshots from the browser test. Build the binary before minting them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the control console and PostgreSQL publication fixture"]
async fn edge_security_signed_console_publications() {
    use snapshot_protocol::{compute_desired::verify_compute_desired, RevisionGuard, TrustedKey};
    let path = std::env::var("OF_EDGE_FIXTURE").unwrap();
    let fixture: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let keys = [TrustedKey::from_public_key(fixture["publicKey"].as_str().unwrap()).unwrap()];
    let cell = fixture["cell"].as_str().unwrap();
    let team = fixture["team"].as_str().unwrap();
    let worker_id = fixture["worker"].as_str().unwrap();
    let host = fixture["host"].as_str().unwrap();
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new(team);
    registry.insert(team.into(), rt.clone());
    let mut fx = Fixture::new();
    let handle = spawn(&rt, fx.stub_spec(team, &[worker_id], &[]));
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    let state = IngressState::new(
        registry,
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    let ingress = start_ingress(&state).await;
    let mut guard = RevisionGuard::new();
    let samples = fixture["snapshots"].as_array().unwrap();
    assert_eq!(samples.len(), 4);
    for (envelope, expected) in samples
        .iter()
        .zip([[200, 200], [403, 403], [200, 429], [200, 200]])
    {
        let raw = serde_json::to_vec(envelope).unwrap();
        let desired = verify_compute_desired(&raw, cell, &keys, &mut guard, chrono::Utc::now())
            .unwrap()
            .payload;
        state.set_routes(RouteTable::from_desired(&desired));
        for status in expected {
            let (actual, _, body) = http_get(ingress.addr, host, "/.env", &[]).await;
            assert_eq!(actual, status, "{body}");
            if actual == 200 {
                assert!(body.contains("stub ok"));
            }
        }
        assert_eq!(http_get(ingress.addr, host, "/public", &[]).await.0, 200);
    }
    let events = state.traffic().collect().await.security_events;
    assert_eq!(events.len(), 5);
    assert_eq!(events[0]["simulate"], true);
    assert_eq!(events[4]["action"], "limit");
    handle.send(SupervisorCmd::Stop).await;
    handle.join().await;
}
