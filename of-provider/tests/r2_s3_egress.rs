//! Egress hardening for the S3-backed R2 provider (incl. externally
//! mounted buckets):
//!
//! - 3xx responses are never followed — a signed request only ever
//!   reaches the configured endpoint;
//! - a tenant-supplied mount endpoint is held to the public-only
//!   address policy at connect time (the resolved address, not the
//!   configured text), and IP-literal / `localhost` endpoints are
//!   refused up front;
//! - response bodies are read under a hard cap: an oversized object or
//!   control response is rejected mid-stream, never buffered whole and
//!   never pre-sized from the upstream `Content-Length`.

mod support;

use of_provider::context::ResourceKind;
use of_provider::egress_guard::PublicOnlyResolver;
use of_provider::error::ProviderError;
use of_provider::r2::s3::{S3Config, S3R2Provider, SecretString};
use of_provider::r2::wire::R2PutOptions;
use of_provider::r2::R2Provider;
use of_provider::BindingContext;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use support::*;

fn ctx() -> BindingContext {
    let f = fixture();
    let store = store_with(
        &f,
        &desired(
            7,
            vec![tenant(
                TENANT,
                vec![worker(
                    WORKER,
                    VERSION,
                    DIGEST,
                    vec![r2_binding("BUCKET", BUCKET)],
                )],
            )],
        ),
        7,
    );
    let auth = authorizer(store, 30_000);
    let id = identity(WORKER, "BUCKET", WORKER, VERSION, DIGEST, BUCKET, 7);
    authorize(&auth, TENANT, &id, ResourceKind::R2).unwrap()
}

type Handler = dyn Fn(&str, &mut TcpStream) + Send + Sync;

/// Minimal HTTP/1.1 server: reads one request per connection (headers
/// and `content-length` body) and hands the method and stream to
/// `handler`. Returns the address and a per-request counter.
fn serve(handler: Arc<Handler>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            counter.fetch_add(1, Ordering::SeqCst);
            let handler = handler.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let method = line.split(' ').next().unwrap_or_default().to_string();
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; len];
                let _ = reader.read_exact(&mut body);
                handler(&method, &mut stream);
            });
        }
    });
    (addr, hits)
}

fn config(endpoint: String, max_object_bytes: u64) -> S3Config {
    S3Config {
        endpoint,
        region: "auto".into(),
        bucket: "physical".into(),
        access_key: "ak".into(),
        secret_key: SecretString::new("sk"),
        timeout: std::time::Duration::from_secs(10),
        max_object_bytes,
        conditional_writes: true,
        multipart_ttl_ms: 60_000,
    }
}

const META: &str = "x-amz-meta-of-schema: 1\r\n\
x-amz-meta-of-version: v-0\r\n\
x-amz-meta-of-uploaded: 1700000000000\r\n\
x-amz-meta-of-md5: aa\r\n\
x-amz-meta-of-sha1: aa\r\n\
x-amz-meta-of-sha256: aa\r\n\
x-amz-meta-of-sha384: aa\r\n\
x-amz-meta-of-sha512: aa\r\n\
x-amz-meta-of-class: standard\r\n\
etag: \"obj-etag\"\r\n";

fn egress_denied(err: &ProviderError) -> bool {
    matches!(err, ProviderError::R2ProviderUnavailable(Some(d)) if d.code == "egress_denied")
}

// ---------------------------------------------------------------- redirects

#[tokio::test]
async fn redirects_are_never_followed() {
    let (canary, canary_hits) = serve(Arc::new(|_, s: &mut TcpStream| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    }));
    for status in [
        "301 Moved Permanently",
        "302 Found",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        let location = format!("http://{canary}/physical/x");
        let (addr, hits) = serve(Arc::new(move |_, s: &mut TcpStream| {
            let raw = format!(
                "HTTP/1.1 {status}\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
            let _ = s.write_all(raw.as_bytes());
        }));
        let p = S3R2Provider::new(config(format!("http://{addr}"), 1024 * 1024)).unwrap();
        let c = ctx();
        assert!(p.head(&c, "k").await.is_err(), "{status} head");
        assert!(
            p.get(&c, "k", None, None, None).await.is_err(),
            "{status} get"
        );
        assert!(
            p.put(&c, "k", b"payload", &R2PutOptions::default())
                .await
                .is_err(),
            "{status} put"
        );
        assert!(
            p.delete(&c, &["k".to_string()]).await.is_err(),
            "{status} delete"
        );
        assert!(
            p.list(&c, "", None, None, false, 10).await.is_err(),
            "{status} list"
        );
        assert!(
            hits.load(Ordering::SeqCst) >= 5,
            "{status}: origin saw the requests"
        );
    }
    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "a redirect target was contacted"
    );
}

// ------------------------------------------------------ connect-time policy

/// Resolver answering every name with a fixed address — stands in for
/// a tenant-controlled DNS name.
struct Fixed(IpAddr);
impl Resolve for Fixed {
    fn resolve(&self, _name: Name) -> Resolving {
        let addr = SocketAddr::new(self.0, 0);
        Box::pin(async move { Ok(Box::new(std::iter::once(addr)) as Addrs) })
    }
}

fn guarded(ip: &str) -> Arc<PublicOnlyResolver> {
    Arc::new(PublicOnlyResolver::with_inner(Arc::new(Fixed(
        ip.parse().unwrap(),
    ))))
}

fn ok_server() -> (SocketAddr, Arc<AtomicUsize>) {
    serve(Arc::new(|_, s: &mut TcpStream| {
        let _ = s
            .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    }))
}

#[tokio::test]
async fn tenant_endpoint_resolving_to_non_public_address_is_refused_at_connect() {
    let (addr, hits) = ok_server();
    let endpoint = format!("http://bucket.tenant-dns.example:{}", addr.port());
    for ip in [
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
    ] {
        // Endpoint text is a public-looking name; only its resolution
        // at connect time reveals the target.
        let p = S3R2Provider::mounted(
            config(endpoint.clone(), 1024 * 1024),
            "pfx/".into(),
            false,
            Some(guarded(ip)),
        )
        .expect("a DNS name passes the endpoint check");
        let err = p.head(&ctx(), "k").await.unwrap_err();
        assert!(egress_denied(&err), "{ip}: {err:?}");
        let err = p
            .put(&ctx(), "k", b"payload", &R2PutOptions::default())
            .await
            .unwrap_err();
        assert!(
            egress_denied(&err) || matches!(err, ProviderError::R2ResultUnknown(_)),
            "{ip}: {err:?}"
        );
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a refused address was dialed"
    );

    // Control: the same loopback server is reachable through an
    // operator-trusted (unguarded) mount, so the zero above is real.
    let p = S3R2Provider::mounted(
        config(
            endpoint.replace("bucket.tenant-dns.example", "127.0.0.1"),
            1024,
        ),
        "pfx/".into(),
        true,
        None,
    )
    .unwrap();
    assert!(p.head(&ctx(), "k").await.unwrap().is_none());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn tenant_endpoint_literal_or_localhost_is_refused_up_front() {
    let (addr, hits) = ok_server();
    let port = addr.port();
    for endpoint in [
        format!("http://127.0.0.1:{port}"),
        format!("http://[::1]:{port}"),
        format!("http://localhost:{port}"),
        "http://169.254.169.254".to_string(),
        "https://10.0.0.5:9000".to_string(),
        "https://192.168.10.10".to_string(),
    ] {
        let err = S3R2Provider::mounted(
            config(endpoint.clone(), 1024),
            "pfx/".into(),
            false,
            Some(Arc::new(PublicOnlyResolver::system())),
        )
        .unwrap_err();
        assert!(egress_denied(&err), "{endpoint}: {err:?}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

// ------------------------------------------------------------- body bounds

/// Serves HEAD with valid object metadata; GET with `get_headers`
/// followed by up to `body_bytes` of body (chunk-framed when
/// `chunked`). Counts body bytes actually written.
fn object_server(
    get_headers: &'static str,
    chunked: bool,
    body_bytes: usize,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let written = Arc::new(AtomicUsize::new(0));
    let w = written.clone();
    let (addr, _) = serve(Arc::new(move |method, s: &mut TcpStream| {
        if method == "HEAD" {
            let raw = format!(
                "HTTP/1.1 200 OK\r\n{META}content-length: 5368709120\r\nconnection: close\r\n\r\n"
            );
            let _ = s.write_all(raw.as_bytes());
            return;
        }
        let raw = format!("HTTP/1.1 200 OK\r\n{META}{get_headers}connection: close\r\n\r\n");
        if s.write_all(raw.as_bytes()).is_err() {
            return;
        }
        let chunk = vec![b'x'; 64 * 1024];
        let mut sent = 0;
        while sent < body_bytes {
            let framed = if chunked {
                [
                    format!("{:x}\r\n", chunk.len()).as_bytes(),
                    &chunk[..],
                    b"\r\n",
                ]
                .concat()
            } else {
                chunk.clone()
            };
            if s.write_all(&framed).is_err() {
                return;
            }
            sent += chunk.len();
            w.store(sent, Ordering::SeqCst);
        }
        if chunked {
            let _ = s.write_all(b"0\r\n\r\n");
        }
    }));
    (addr, written)
}

const BIG: usize = 512 * 1024 * 1024;

fn mounted_trusted(addr: SocketAddr) -> S3R2Provider {
    S3R2Provider::mounted(
        config(format!("http://{addr}"), 1024 * 1024),
        "pfx/".into(),
        true,
        None,
    )
    .unwrap()
}

#[tokio::test]
async fn oversized_declared_length_is_rejected_before_reading() {
    // Upstream claims a 5 GiB object and starts streaming it; the
    // declared length alone fails the read — nothing is allocated.
    let (addr, written) = object_server("content-length: 5368709120\r\n", false, BIG);
    let err = mounted_trusted(addr)
        .get(&ctx(), "k", None, None, None)
        .await
        .unwrap_err();
    assert_eq!(err, ProviderError::R2ObjectTooLarge);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        written.load(Ordering::SeqCst) < 64 * 1024 * 1024,
        "client kept reading: {}",
        written.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn undeclared_length_body_is_refused_without_reading() {
    // A chunked body of unknown size is refused on its headers.
    let (addr, written) = object_server("transfer-encoding: chunked\r\n", true, BIG);
    let err = mounted_trusted(addr)
        .get(&ctx(), "k", None, None, None)
        .await
        .unwrap_err();
    assert_eq!(err, ProviderError::R2ObjectMetadataInvalid);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(written.load(Ordering::SeqCst) < 64 * 1024 * 1024);
}

#[tokio::test]
async fn body_past_declared_length_is_not_buffered() {
    // Declared size is within the cap but the upstream keeps sending:
    // the read stops at the declared size.
    let (addr, written) = object_server("content-length: 1048576\r\n", false, BIG);
    match mounted_trusted(addr)
        .get(&ctx(), "k", None, None, None)
        .await
        .unwrap()
    {
        of_provider::r2::R2GetResult::Body(_, body) => assert_eq!(body.len(), 1024 * 1024),
        _ => panic!("expected a body"),
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(written.load(Ordering::SeqCst) < 64 * 1024 * 1024);
}

#[tokio::test]
async fn oversized_list_response_is_rejected() {
    const TOTAL: usize = 512 * 1024 * 1024;
    let written = Arc::new(AtomicUsize::new(0));
    let w = written.clone();
    let (addr, _) = serve(Arc::new(move |_, s: &mut TcpStream| {
        let head = "HTTP/1.1 200 OK\r\ncontent-type: application/xml\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n";
        if s.write_all(head.as_bytes()).is_err() {
            return;
        }
        let chunk = vec![b' '; 64 * 1024];
        let mut sent = 0;
        while sent < TOTAL {
            let framed = [
                format!("{:x}\r\n", chunk.len()).as_bytes(),
                &chunk[..],
                b"\r\n",
            ]
            .concat();
            if s.write_all(&framed).is_err() {
                return;
            }
            sent += chunk.len();
            w.store(sent, Ordering::SeqCst);
        }
        let _ = s.write_all(b"0\r\n\r\n");
    }));
    let p = S3R2Provider::new(config(format!("http://{addr}"), 1024 * 1024)).unwrap();
    let err = p.list(&ctx(), "", None, None, false, 10).await.unwrap_err();
    assert!(
        matches!(err, ProviderError::R2ProviderUnavailable(_)),
        "{err:?}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(written.load(Ordering::SeqCst) < 128 * 1024 * 1024);
}

#[tokio::test]
async fn oversized_error_body_still_classifies_by_status() {
    let (addr, _) = serve(Arc::new(|_, s: &mut TcpStream| {
        let body = vec![b'x'; 4 * 1024 * 1024];
        let head = format!(
            "HTTP/1.1 503 Service Unavailable\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(head.as_bytes());
        let _ = s.write_all(&body);
    }));
    let p = S3R2Provider::new(config(format!("http://{addr}"), 1024 * 1024)).unwrap();
    let err = p.list(&ctx(), "", None, None, false, 10).await.unwrap_err();
    let ProviderError::R2ProviderUnavailable(Some(detail)) = &err else {
        panic!("expected unavailable, got {err:?}");
    };
    assert_eq!(detail.status, Some(503));
    assert!(detail.message.is_empty());
}
