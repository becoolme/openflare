//! Upstream error classification for the S3-backed R2 provider.
//!
//! Production incident shape: a Cloudflare R2 token losing permission
//! makes every backend call fail `403 AccessDenied` — which the old
//! catch-all collapsed into `R2_PROVIDER_UNAVAILABLE` ("service fault,
//! retryable"), indistinguishable from an outage and stripped of the
//! upstream `<Code>`/`<Message>`. These tests pin the repaired
//! contract:
//!
//! - authn/authz/bucket-binding rejections → `R2_PROVIDER_AUTH`,
//!   never retryable, never confused with a service fault;
//! - the upstream status + `<Code>` + truncated `<Message>` survive
//!   in the error's detail payload and its operator-facing text,
//!   while `Display`/`code()` stay the bare stable token (the
//!   binding-facing wire contract is unchanged);
//! - transient faults stay `R2_PROVIDER_UNAVAILABLE` and retryable;
//! - multipart client errors keep their typed shape;
//! - typed rejections are never retried inside the provider.

mod support;

use of_provider::context::ResourceKind;
use of_provider::error::{ProviderError, UpstreamDetail, UPSTREAM_MESSAGE_MAX_CHARS};
use of_provider::r2::s3::{S3Config, S3R2Provider, SecretString};
use of_provider::r2::R2Provider;
use of_provider::BindingContext;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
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

#[derive(Default)]
struct MockState {
    /// Canned `(status line, body)` per method (`HEAD`/`PUT`/`GET`/
    /// `DELETE`/`POST`). A method without an entry answers `404` with
    /// an empty body — enough for the pre-write existence HEADs.
    responses: BTreeMap<String, (String, String)>,
    /// Request count per method — retry assertions.
    counts: BTreeMap<String, usize>,
    /// Never respond — drives the client-side timeout path.
    hang: bool,
    /// Answer purge enumeration with an empty multipart page followed
    /// by a truncated, tokenless, empty object page.
    purge_empty_truncated: bool,
    /// Answer purge enumeration slowly, so the overall purge deadline
    /// is consumed across more than one request.
    purge_slow: bool,
    /// Answer purge enumeration with a continuation-token page.
    purge_token: bool,
    /// Repeat the same token and object key on every object-list page.
    purge_repeating_token: bool,
    /// Request targets, for cursor assertions.
    targets: Vec<String>,
}

fn read_request(
    reader: &mut BufReader<impl Read>,
) -> (String, String, Vec<(String, String)>, Vec<u8>) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).unwrap();
        let h = h.trim();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let mut body = vec![0u8; content_length];
    let _ = reader.read_exact(&mut body);
    (method, target, headers, body)
}

fn respond(stream: &mut impl Write, status: &str, body: &[u8]) {
    let out = format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(out.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
}

/// Mock S3 answering every request with the per-method canned
/// response. Returns the address and the shared state.
fn mock_s3() -> (std::net::SocketAddr, Arc<Mutex<MockState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(MockState::default()));
    let st = state.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut stream = match conn {
                Ok(s) => s,
                Err(_) => continue,
            };
            let st = st.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (method, target, _headers, _body) = read_request(&mut reader);
                let (canned, hang, purge_empty_truncated, purge_slow, purge_token, purge_repeating) = {
                    let mut g = st.lock().unwrap();
                    *g.counts.entry(method.clone()).or_insert(0) += 1;
                    g.targets.push(format!("{method} {target}"));
                    (
                        g.responses.get(&method).cloned(),
                        g.hang,
                        g.purge_empty_truncated,
                        g.purge_slow,
                        g.purge_token,
                        g.purge_repeating_token,
                    )
                };
                if hang {
                    // Park the connection until the client drops it.
                    std::thread::sleep(std::time::Duration::from_secs(30));
                    return;
                }
                if purge_empty_truncated && method == "GET" {
                    let body = if target.contains("uploads") {
                        "<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>"
                    } else {
                        "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>"
                    };
                    respond(&mut stream, "200 OK", body.as_bytes());
                    return;
                }
                if purge_slow && method == "GET" {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    let body = if target.contains("uploads") {
                        "<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>"
                    } else {
                        "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
                    };
                    respond(&mut stream, "200 OK", body.as_bytes());
                    return;
                }
                if (purge_token || purge_repeating) && method == "GET" {
                    let key = "of/team-1/of-0123456789abcdef/object";
                    let body = if target.contains("uploads") {
                        "<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>".to_string()
                    } else if purge_token && target.contains("continuation-token=tok1") {
                        "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
                            .to_string()
                    } else {
                        format!(
                            "<ListBucketResult><Contents><Key>{key}</Key></Contents><IsTruncated>true</IsTruncated><NextContinuationToken>tok1</NextContinuationToken></ListBucketResult>"
                        )
                    };
                    respond(&mut stream, "200 OK", body.as_bytes());
                    return;
                }
                let (status, body) =
                    canned.unwrap_or_else(|| ("404 Not Found".to_string(), String::new()));
                respond(&mut stream, &status, body.as_bytes());
            });
        }
    });
    (addr, state)
}

fn provider(addr: std::net::SocketAddr) -> S3R2Provider {
    provider_timeout(addr, 5)
}

fn provider_timeout(addr: std::net::SocketAddr, timeout_secs: u64) -> S3R2Provider {
    S3R2Provider::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "auto".into(),
        bucket: "physical".into(),
        access_key: "ak".into(),
        secret_key: SecretString::new("sk"),
        timeout: std::time::Duration::from_secs(timeout_secs),
        max_object_bytes: 8 * 1024 * 1024,
        conditional_writes: true,
        multipart_ttl_ms: 60_000,
    })
    .unwrap()
}

fn s3_error_xml(code: &str, message: &str) -> String {
    format!("<Error><Code>{code}</Code><Message>{message}</Message></Error>")
}

fn fail(
    method: &str,
    status: &str,
    code: &str,
    message: &str,
) -> (Arc<Mutex<MockState>>, S3R2Provider) {
    let (addr, state) = mock_s3();
    state.lock().unwrap().responses.insert(
        method.to_string(),
        (status.to_string(), s3_error_xml(code, message)),
    );
    (state, provider(addr))
}

#[tokio::test]
async fn list_skips_an_object_deleted_before_its_head() {
    let (addr, state) = mock_s3();
    let key = "of/team-1/bucket-1/churned";
    state.lock().unwrap().responses.insert(
        "GET".to_string(),
        (
            "200 OK".to_string(),
            format!(
                "<ListBucketResult><Contents><Key>{key}</Key></Contents><IsTruncated>false</IsTruncated></ListBucketResult>"
            ),
        ),
    );
    let p = provider(addr);

    // HEAD defaults to 404 in the mock: the object disappeared between
    // ListObjects and the metadata fanout. Normal delete churn must not
    // fail the whole page.
    let page = p.list(&ctx(), "", None, None, false, 10).await.unwrap();
    assert!(page.objects.is_empty());
    assert!(page.delimited_prefixes.is_empty());
    assert_eq!(state.lock().unwrap().counts.get("HEAD"), Some(&1));
}

#[tokio::test]
async fn purge_fails_closed_on_a_truncated_empty_tokenless_page() {
    let (addr, state) = mock_s3();
    state.lock().unwrap().purge_empty_truncated = true;
    let p = provider(addr);

    // Without a progress guard this sequence repeats the same object-list
    // request forever. The overall test timeout makes that regression a
    // failure instead of a hung test process.
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        p.purge_prefix(
            "team-1",
            "of-0123456789abcdef",
            10,
            std::time::Duration::from_secs(5),
        ),
    )
    .await
    .expect("purge must fail closed instead of looping");
    assert!(matches!(
        result,
        Err(ProviderError::R2ProviderUnavailable(_))
    ));
    assert_eq!(state.lock().unwrap().counts.get("GET"), Some(&2));
}

#[tokio::test]
async fn purge_echoes_continuation_tokens_in_the_token_parameter() {
    let (addr, state) = mock_s3();
    {
        let mut g = state.lock().unwrap();
        g.purge_token = true;
        g.responses.insert(
            "POST".to_string(),
            ("200 OK".to_string(), "<DeleteResult/>".to_string()),
        );
    }
    let p = provider(addr);

    let outcome = p
        .purge_prefix(
            "team-1",
            "of-0123456789abcdef",
            10,
            std::time::Duration::from_secs(5),
        )
        .await
        .expect("token-pagination purge completes");
    assert!(outcome.complete);
    assert_eq!(outcome.deleted, 1);
    let targets = state.lock().unwrap().targets.clone();
    assert!(
        targets
            .iter()
            .any(|target| target.contains("continuation-token=tok1")),
        "continuation token must be echoed as continuation-token: {targets:?}"
    );
    assert!(
        !targets
            .iter()
            .any(|target| target.contains("start-after=tok1")),
        "opaque continuation token must not be used as an object key: {targets:?}"
    );
}

#[tokio::test]
async fn purge_fails_closed_when_token_and_key_stop_advancing() {
    let (addr, state) = mock_s3();
    {
        let mut g = state.lock().unwrap();
        g.purge_repeating_token = true;
        g.responses.insert(
            "POST".to_string(),
            ("200 OK".to_string(), "<DeleteResult/>".to_string()),
        );
    }
    let p = provider(addr);

    // The second object page repeats both the token and the last key.
    // Treating either cursor shape as new merely because the request
    // parameter changed would alternate cursors until the overall purge
    // deadline instead of failing closed immediately.
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        p.purge_prefix(
            "team-1",
            "of-0123456789abcdef",
            10,
            std::time::Duration::from_secs(5),
        ),
    )
    .await
    .expect("a repeated cursor must fail before the purge deadline");
    assert!(matches!(
        result,
        Err(ProviderError::R2ProviderUnavailable(_))
    ));
    assert_eq!(state.lock().unwrap().counts.get("GET"), Some(&3));
}

#[tokio::test]
async fn purge_uses_one_overall_deadline_across_pages() {
    let (addr, state) = mock_s3();
    state.lock().unwrap().purge_slow = true;
    let p = provider(addr);

    // Each response takes 150ms. A fresh 200ms budget per request would
    // let both complete; one overall 200ms purge budget leaves only
    // about 50ms for the second and fails the pass instead.
    let started = std::time::Instant::now();
    let result = p
        .purge_prefix(
            "team-1",
            "of-0123456789abcdef",
            10,
            std::time::Duration::from_millis(200),
        )
        .await;
    assert!(matches!(
        result,
        Err(ProviderError::R2ProviderUnavailable(_))
    ));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    assert!(
        state
            .lock()
            .unwrap()
            .counts
            .get("GET")
            .copied()
            .unwrap_or(0)
            >= 1
    );
}

#[tokio::test]
async fn access_denied_is_auth_error_with_upstream_detail() {
    // The incident itself: a list against a token without permission.
    let (_state, p) = fail("GET", "403 Forbidden", "AccessDenied", "Access Denied");
    let err = p
        .list(&ctx(), "", None, None, false, 10)
        .await
        .expect_err("must fail");
    let ProviderError::R2ProviderAuth(ref detail) = err else {
        panic!("expected R2ProviderAuth, got {err:?}");
    };
    assert_eq!(detail.status, Some(403));
    assert_eq!(detail.code, "AccessDenied");
    assert_eq!(detail.message, "Access Denied");
    // Operator-facing text carries everything needed to diagnose —
    // with the stable code as a strict prefix.
    assert_eq!(
        err.op_error_text(),
        "R2_PROVIDER_AUTH: upstream 403 AccessDenied: Access Denied"
    );
    // …while the binding-facing wire shape is the bare stable token.
    assert_eq!(err.to_string(), "R2_PROVIDER_AUTH");
    assert_eq!(err.code(), "R2_PROVIDER_AUTH");
    // 502, not 503: a definitive upstream rejection, nothing transient.
    assert_eq!(err.status().as_u16(), 502);
    assert!(!err.result_unknown());
}

#[tokio::test]
async fn auth_error_is_never_retryable() {
    let (_state, p) = fail("GET", "403 Forbidden", "AccessDenied", "Access Denied");
    let err = p
        .list(&ctx(), "", None, None, false, 10)
        .await
        .expect_err("must fail");
    assert!(
        !err.retryable_in(ResourceKind::R2),
        "an auth rejection must never be marked retryable"
    );
    // …and unavailable stays retryable — the semantic contract the
    // old catch-all violated in both directions.
    let (_state2, p2) = fail(
        "GET",
        "503 Service Unavailable",
        "ServiceUnavailable",
        "slow down",
    );
    let err2 = p2
        .list(&ctx(), "", None, None, false, 10)
        .await
        .expect_err("must fail");
    assert!(matches!(err2, ProviderError::R2ProviderUnavailable(_)));
    assert!(err2.retryable_in(ResourceKind::R2));
}

#[tokio::test]
async fn credential_error_codes_classify_as_auth() {
    for code in ["InvalidAccessKeyId", "SignatureDoesNotMatch"] {
        let (_state, p) = fail("GET", "403 Forbidden", code, "bad creds");
        let err = p
            .list(&ctx(), "", None, None, false, 10)
            .await
            .expect_err("must fail");
        assert!(
            matches!(err, ProviderError::R2ProviderAuth(_)),
            "{code} must classify as auth, got {err:?}"
        );
        assert_eq!(err.upstream_detail().unwrap().code, code);
    }
}

#[tokio::test]
async fn missing_or_invalid_bucket_is_auth_not_unavailable() {
    // NoSuchBucket arrives as a 404 — the status alone would suggest
    // a multipart-style invalid; the code is what classifies.
    for code in ["NoSuchBucket", "InvalidBucketName"] {
        let (_state, p) = fail("GET", "404 Not Found", code, "no such bucket");
        let err = p
            .list(&ctx(), "", None, None, false, 10)
            .await
            .expect_err("must fail");
        assert!(
            matches!(err, ProviderError::R2ProviderAuth(_)),
            "{code} must classify as auth, got {err:?}"
        );
    }
}

#[tokio::test]
async fn bare_403_with_unknown_code_is_still_auth() {
    // A 403 IS an authorization rejection even when the body speaks
    // a code this build does not know (or nothing parseable at all).
    let (_state, p) = fail("GET", "403 Forbidden", "FutureUnicornCode", "x");
    let err = p
        .list(&ctx(), "", None, None, false, 10)
        .await
        .expect_err("must fail");
    assert!(matches!(err, ProviderError::R2ProviderAuth(_)));
    // Unknown codes on other statuses stay service faults — with the
    // detail preserved either way.
    let (_state2, p2) = fail("GET", "500 Internal Server Error", "FutureUnicornCode", "x");
    let err2 = p2
        .list(&ctx(), "", None, None, false, 10)
        .await
        .expect_err("must fail");
    assert!(matches!(err2, ProviderError::R2ProviderUnavailable(_)));
    assert_eq!(err2.upstream_detail().unwrap().code, "FutureUnicornCode");
}

#[tokio::test]
async fn service_faults_keep_detail() {
    let (_state, p) = fail(
        "GET",
        "503 Service Unavailable",
        "ServiceUnavailable",
        "please retry",
    );
    let err = p
        .list(&ctx(), "", None, None, false, 10)
        .await
        .expect_err("must fail");
    assert_eq!(
        err.op_error_text(),
        "R2_PROVIDER_UNAVAILABLE: upstream 503 ServiceUnavailable: please retry"
    );
}

#[tokio::test]
async fn put_rejection_is_definite_failure_never_result_unknown() {
    // PUT is atomic upstream: a typed rejection cannot be an ambiguous
    // commit — auth must surface as itself, not R2_RESULT_UNKNOWN.
    let (_state, p) = fail("PUT", "403 Forbidden", "AccessDenied", "Access Denied");
    let err = p
        .put(&ctx(), "k", b"body", &Default::default())
        .await
        .expect_err("must fail");
    assert!(
        matches!(err, ProviderError::R2ProviderAuth(_)),
        "got {err:?}"
    );
    assert!(!err.result_unknown());
}

#[tokio::test]
async fn head_failure_classifies_by_status_without_a_body() {
    // HEAD error responses carry no body — a 403 is still auth.
    let (_state, p) = fail("HEAD", "403 Forbidden", "", "");
    let err = p.head(&ctx(), "k").await.expect_err("must fail");
    let ProviderError::R2ProviderAuth(ref detail) = err else {
        panic!("expected R2ProviderAuth, got {err:?}");
    };
    assert_eq!(detail.status, Some(403));
    assert!(detail.code.is_empty());
    assert_eq!(err.op_error_text(), "R2_PROVIDER_AUTH: upstream 403");
}

#[tokio::test]
async fn delete_batch_rejection_is_auth() {
    let (_state, p) = fail("POST", "403 Forbidden", "AccessDenied", "Access Denied");
    let err = p
        .delete(&ctx(), &["k".to_string()])
        .await
        .expect_err("must fail");
    assert!(matches!(err, ProviderError::R2ProviderAuth(_)));
}

#[tokio::test]
async fn per_key_delete_errors_classify_by_their_code() {
    // DeleteObjects reports per-key failures inside a 200 batch — an
    // embedded AccessDenied is still a credential failure.
    let (addr, state) = mock_s3();
    state.lock().unwrap().responses.insert(
        "POST".to_string(),
        (
            "200 OK".to_string(),
            "<DeleteResult><Error><Code>AccessDenied</Code><Message>denied</Message></Error></DeleteResult>"
                .to_string(),
        ),
    );
    let p = provider(addr);
    let err = p
        .delete(&ctx(), &["k".to_string()])
        .await
        .expect_err("must fail");
    assert!(
        matches!(err, ProviderError::R2ProviderAuth(_)),
        "got {err:?}"
    );
    assert_eq!(
        err.op_error_text(),
        "R2_PROVIDER_AUTH: upstream AccessDenied: denied"
    );
}

#[tokio::test]
async fn multipart_invalid_shape_is_unchanged() {
    // NoSuchUpload stays the typed client error — auth classification
    // must not swallow multipart semantics.
    let (_state, p) = fail("PUT", "404 Not Found", "NoSuchUpload", "gone");
    let err = p
        .upload_part(&ctx(), "k", "upload-1", 1, b"x", None)
        .await
        .expect_err("must fail");
    assert!(matches!(err, ProviderError::R2MultipartInvalid));
}

#[tokio::test]
async fn auth_failure_is_not_retried_but_service_fault_is() {
    // upload_part's one bounded retry exists for transient faults.
    // A deterministic auth rejection must NOT double the upstream load.
    let (state, p) = fail("PUT", "403 Forbidden", "AccessDenied", "Access Denied");
    let _ = p
        .upload_part(&ctx(), "k", "upload-1", 1, b"x", None)
        .await
        .expect_err("must fail");
    assert_eq!(
        state.lock().unwrap().counts.get("PUT"),
        Some(&1),
        "auth rejection retried"
    );

    let (state2, p2) = fail("PUT", "503 Service Unavailable", "ServiceUnavailable", "x");
    let _ = p2
        .upload_part(&ctx(), "k", "upload-1", 1, b"x", None)
        .await
        .expect_err("must fail");
    assert_eq!(
        state2.lock().unwrap().counts.get("PUT"),
        Some(&2),
        "transient fault must get its one bounded retry"
    );
}

#[tokio::test]
async fn connect_failure_is_unavailable_with_transport_detail() {
    // Nothing listening on this port — a connect-class transport fault.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let p = provider(addr);
    let err = p
        .list(&ctx(), "", None, None, false, 10)
        .await
        .expect_err("must fail");
    let ProviderError::R2ProviderUnavailable(Some(ref detail)) = err else {
        panic!("expected detailed unavailable, got {err:?}");
    };
    assert_eq!(detail.status, None);
    assert_eq!(detail.code, "connect");
    assert_eq!(
        err.op_error_text(),
        "R2_PROVIDER_UNAVAILABLE: upstream connect"
    );
}

#[tokio::test]
async fn timeout_is_unavailable_with_transport_detail() {
    let (addr, state) = mock_s3();
    state.lock().unwrap().hang = true;
    let p = provider_timeout(addr, 1);
    let err = p
        .list(&ctx(), "", None, None, false, 10)
        .await
        .expect_err("must fail");
    let ProviderError::R2ProviderUnavailable(Some(ref detail)) = err else {
        panic!("expected detailed unavailable, got {err:?}");
    };
    assert_eq!(detail.code, "timeout");
}

#[tokio::test]
async fn upstream_message_is_truncated_and_control_stripped() {
    let long = "x".repeat(UPSTREAM_MESSAGE_MAX_CHARS + 100);
    let messy = format!("{long}\u{1b}[31m\u{0}");
    let (_state, p) = fail("GET", "403 Forbidden", "AccessDenied", &messy);
    let err = p
        .list(&ctx(), "", None, None, false, 10)
        .await
        .expect_err("must fail");
    let detail = err.upstream_detail().unwrap().clone();
    assert_eq!(detail.message.chars().count(), UPSTREAM_MESSAGE_MAX_CHARS);
    assert!(detail.message.chars().all(|c| !c.is_control()));
    // The whole operator-facing string stays comfortably inside the
    // cell-op error budget (512 UTF-16 units).
    assert!(err.op_error_text().len() < 400);
}

/// Issue #543 regression: a tenant-controlled S3 endpoint answering a
/// list with a start tag carrying thousands of attributes (or
/// namespace declarations) must be refused by the bounded pre-scan
/// before quick-xml deserializes it — never reaching the quadratic
/// duplicate-attribute check or the unbounded namespace allocation
/// of quick-xml 0.38. The refusal surfaces as the same unavailable
/// outcome any other unparseable list page produces, after exactly
/// one upstream request.
#[tokio::test]
async fn list_rejects_attribute_and_namespace_floods_before_parsing() {
    let attr_flood = (0..5_000)
        .map(|i| format!(" a{i}=\"{i}\""))
        .collect::<Vec<_>>()
        .join("");
    let ns_flood = (0..5_000)
        .map(|i| format!(" xmlns:n{i}=\"urn:example:{i}\""))
        .collect::<Vec<_>>()
        .join("");
    for root_attrs in [attr_flood, ns_flood] {
        let (addr, state) = mock_s3();
        let body = format!(
            "<ListBucketResult{root_attrs}><IsTruncated>false</IsTruncated></ListBucketResult>"
        );
        state
            .lock()
            .unwrap()
            .responses
            .insert("GET".to_string(), ("200 OK".to_string(), body));
        let p = provider(addr);
        let err = p
            .list(&ctx(), "", None, None, false, 10)
            .await
            .expect_err("over-bound list page must be refused");
        assert!(
            matches!(err, ProviderError::R2ProviderUnavailable(_)),
            "expected refusal as unavailable, got {err:?}"
        );
        assert_eq!(
            state.lock().unwrap().counts.get("GET"),
            Some(&1),
            "refusal must happen on the first (only) fetched page"
        );
    }
}

#[test]
fn detail_display_shape() {
    assert_eq!(
        UpstreamDetail::response(403, "AccessDenied", "Access Denied").to_string(),
        "upstream 403 AccessDenied: Access Denied"
    );
    assert_eq!(
        UpstreamDetail::without_status("AccessDenied", "denied").to_string(),
        "upstream AccessDenied: denied"
    );
    assert_eq!(
        UpstreamDetail::transport("timeout").to_string(),
        "upstream timeout"
    );
    assert_eq!(
        UpstreamDetail::response(403, "", "").to_string(),
        "upstream 403"
    );
}
