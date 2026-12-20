//! mTLS binding dispatch over the real per-tenant listener: the wire
//! metadata facade-mtls mints is re-validated at the trust boundary,
//! authorization uses the signed binding, and an unconfigured or empty
//! credential channel fails closed with the typed code (never a silent
//! 200).

mod support;

use of_provider::server::TenantService;
use snapshot_protocol::compute_desired::{BindingDesired, BindingPermissions};
use std::sync::Arc;
use support::*;

fn mtls_service(bindings: Vec<BindingDesired>) -> Arc<TenantService> {
    let f = fixture();
    let store = store_with(
        &f,
        &desired(
            7,
            vec![tenant(
                TENANT,
                vec![worker(WORKER, VERSION, DIGEST, bindings)],
            )],
        ),
        7,
    );
    Arc::new(TenantService {
        tenant_id: TENANT.to_string(),
        authorizer: Arc::new(authorizer(store, 30_000)),
        kv: None,
        assets: None,
        r2: None,
        signer: Arc::new(of_provider::cursor::CursorSigner::new(b"cursor-secret")),
        r2_max_object_bytes: 1024 * 1024,
        permits: Arc::new(tokio::sync::Semaphore::new(64)),
        global_permits: Arc::new(tokio::sync::Semaphore::new(512)),
        body_read_timeout: std::time::Duration::from_secs(30),
        d1: None,
        queue: None,
        k2: None,
        email: None,
        ai: None,
        pg: None,
        vectorize: None,
        mtls: Some(Arc::new(of_provider::mtls::MtlsBackend::new(Arc::new(
            of_provider::mtls::MtlsCredentialStore::new(std::env::temp_dir().join(format!(
                "of-mtls-empty-{}-{}.json",
                std::process::id(),
                line!()
            ))),
        )))),
    })
}

/// mTLS binding dispatch: the wire metadata the facade mints is
/// re-validated at the trust boundary, authorization uses the signed
/// binding, and an unconfigured backend fails closed with the typed
/// certificate-unavailable code (never a silent 200).
#[tokio::test]
async fn mtls_fetch_validates_metadata_and_fails_closed_without_backend() {
    let cert_id = "abcdefghijklmnopqrstuvwxyz";
    let svc = mtls_service(vec![BindingDesired::MtlsCertificate(
        snapshot_protocol::compute_desired::MtlsCertificateBinding {
            name: "MTLS".to_string(),
            certificate_id: cert_id.to_string(),
            certificate_revision: 3,
            permissions: BindingPermissions {
                read: true,
                write: false,
            },
        },
    )]);
    let (socket, shutdown) = spawn_tenant(svc).await;

    let binding = of_provider::identity::binding_id(WORKER, "MTLS");
    let base = standard_headers(&binding, WORKER, VERSION, DIGEST, cert_id, 7);
    let path = format!("/internal/bindings/v1/mtls/{WORKER}~MTLS/fetch");
    let with = |extra: &[(&str, &str)]| {
        let mut h = base.clone();
        for (k, v) in extra {
            h.push((k.to_string(), v.to_string()));
        }
        h
    };

    // Well-formed metadata, no backend configured: typed 503.
    let headers = with(&[
        ("x-of-mtls-url", "https://api.example.com/"),
        ("x-of-mtls-method", "GET"),
        ("x-of-mtls-timeout-ms", "5000"),
    ]);
    let (status, _, body) = http_request(socket, "POST", &path, &header_ref(&headers), &[]).await;
    assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
    let err: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err["error"]["code"], "MTLS_CERTIFICATE_UNAVAILABLE");
    assert_eq!(err["error"]["retryable"], true);

    // Missing target metadata is a protocol error, not a guessed URL.
    let headers = with(&[("x-of-mtls-method", "GET")]);
    let (status, _, body) = http_request(socket, "POST", &path, &header_ref(&headers), &[]).await;
    assert_eq!(status, 400, "{}", String::from_utf8_lossy(&body));
    let err: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err["error"]["code"], "BINDING_PROTOCOL_ERROR");

    // Non-http(s) schemes and userinfo are refused at the boundary.
    for url in ["ftp://api.example.com/", "https://user:pw@api.example.com/"] {
        let headers = with(&[("x-of-mtls-url", url), ("x-of-mtls-method", "GET")]);
        let (status, _, _) = http_request(socket, "POST", &path, &header_ref(&headers), &[]).await;
        assert_eq!(status, 400, "{url}");
    }

    // CONNECT/TRACE cannot be smuggled through the method metadata.
    for method in ["CONNECT", "TRACE"] {
        let headers = with(&[
            ("x-of-mtls-url", "https://api.example.com/"),
            ("x-of-mtls-method", method),
        ]);
        let (status, _, _) = http_request(socket, "POST", &path, &header_ref(&headers), &[]).await;
        assert_eq!(status, 400, "{method}");
    }

    // Only the `/fetch` op exists for this family.
    let headers = with(&[
        ("x-of-mtls-url", "https://api.example.com/"),
        ("x-of-mtls-method", "GET"),
    ]);
    let (status, _, _) = http_request(
        socket,
        "POST",
        &format!("/internal/bindings/v1/mtls/{WORKER}~MTLS/list"),
        &header_ref(&headers),
        &[],
    )
    .await;
    assert_eq!(status, 400);

    // A binding that is not in the signed desired state is denied even
    // with otherwise valid identity headers.
    let other = of_provider::identity::binding_id(WORKER, "OTHER");
    let mut headers = standard_headers(&other, WORKER, VERSION, DIGEST, cert_id, 7);
    headers.push(("x-of-mtls-url".into(), "https://api.example.com/".into()));
    headers.push(("x-of-mtls-method".into(), "GET".into()));
    let (status, _, body) = http_request(
        socket,
        "POST",
        &format!("/internal/bindings/v1/mtls/{WORKER}~OTHER/fetch"),
        &header_ref(&headers),
        &[],
    )
    .await;
    assert_eq!(status, 403, "{}", String::from_utf8_lossy(&body));

    // The certificate id in the props must match the signed binding.
    let mut headers = standard_headers(
        &binding,
        WORKER,
        VERSION,
        DIGEST,
        "bbbbbbbbbbbbbbbbbbbbbbbbbb",
        7,
    );
    headers.push(("x-of-mtls-url".into(), "https://api.example.com/".into()));
    headers.push(("x-of-mtls-method".into(), "GET".into()));
    let (status, _, _) = http_request(socket, "POST", &path, &header_ref(&headers), &[]).await;
    assert_eq!(status, 403);

    let _ = shutdown.send(());
}

fn mtls_fetch_request(
    path: &str,
    headers: &[(String, String)],
    framing: &[(&str, &str)],
) -> axum::http::Request<axum::body::Body> {
    let mut builder = axum::http::Request::builder().method("POST").uri(path);
    for (name, value) in framing {
        builder = builder.header(*name, *value);
    }
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    builder
        .header("x-of-mtls-url", "https://api.example.com/")
        .header("x-of-mtls-method", "GET")
        .body(axum::body::Body::empty())
        .expect("request builds")
}

async fn response_json(response: axum::response::Response) -> serde_json::Value {
    use http_body_util::BodyExt;
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes();
    serde_json::from_slice(&body).expect("json body")
}

/// RFC 9112 section 6.1: a request carrying both Content-Length and
/// Transfer-Encoding is ambiguous and must be rejected with 400 before
/// any upstream fetch.
#[tokio::test]
async fn mtls_fetch_rejects_conflicting_framing_headers() {
    let cert_id = "abcdefghijklmnopqrstuvwxyz";
    let svc = mtls_service(vec![BindingDesired::MtlsCertificate(
        snapshot_protocol::compute_desired::MtlsCertificateBinding {
            name: "MTLS".to_string(),
            certificate_id: cert_id.to_string(),
            certificate_revision: 3,
            permissions: BindingPermissions {
                read: true,
                write: false,
            },
        },
    )]);
    let binding = of_provider::identity::binding_id(WORKER, "MTLS");
    let headers = standard_headers(&binding, WORKER, VERSION, DIGEST, cert_id, 7);
    let path = format!("/internal/bindings/v1/mtls/{WORKER}~MTLS/fetch");
    // Build the request at the router boundary: the HTTP/1 parser in
    // front of the listener resolves Content-Length + Transfer-Encoding
    // by dropping Content-Length, so drive the route directly with both
    // headers still present to cover alternate transports and future
    // parser changes.
    for (label, framing) in [
        (
            "zero content-length",
            vec![("content-length", "0"), ("transfer-encoding", "chunked")],
        ),
        (
            "sized content-length",
            vec![("content-length", "5"), ("transfer-encoding", "chunked")],
        ),
        (
            "non-chunked transfer-encoding",
            vec![("content-length", "5"), ("transfer-encoding", "gzip")],
        ),
    ] {
        let request = mtls_fetch_request(&path, &headers, &framing);
        let response =
            tower::ServiceExt::oneshot(of_provider::server::tenant_router(svc.clone()), request)
                .await
                .expect("router is infallible");
        assert_eq!(response.status(), 400, "{label}");
        let err = response_json(response).await;
        assert_eq!(err["error"]["code"], "BINDING_PROTOCOL_ERROR", "{label}");
    }

    // A chunked-only request is not rejected by the framing guard: it
    // reaches the empty credential store and fails closed as unavailable.
    let request = mtls_fetch_request(&path, &headers, &[("transfer-encoding", "chunked")]);
    let response =
        tower::ServiceExt::oneshot(of_provider::server::tenant_router(svc.clone()), request)
            .await
            .expect("router is infallible");
    assert_eq!(response.status(), 503);
    let err = response_json(response).await;
    assert_eq!(err["error"]["code"], "MTLS_CERTIFICATE_UNAVAILABLE");
}
