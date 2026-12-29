//! S3 ListObjectsV2 pagination regression tests.
//!
//! The provider scans raw keys internally so its public cursor stays a
//! real object key. Physical S3 pages, however, must be resumed with
//! the opaque continuation token exactly as S3 returned it.

mod support;

use of_provider::context::ResourceKind;
use of_provider::cursor::CursorSigner;
use of_provider::error::ProviderError;
use of_provider::limits::R2_JSON_CONTENT_TYPE;
use of_provider::r2::s3::{S3Config, S3R2Provider, SecretString, R2_LIST_METADATA_CONCURRENCY};
use of_provider::r2::{MemoryR2Provider, R2Provider, R2PutOptions};
use of_provider::server::TenantService;
use of_provider::BindingContext;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use support::*;

const TOKEN: &str = "opaque-token-one";
const TOKEN_TWO: &str = "opaque-token-two";
const ROOT: &str = "of/team-1/bucket-1/";

#[derive(Clone, Copy)]
enum ListMode {
    /// First page returns `a0` and `a1` plus an opaque token; the
    /// token request returns `b` and completes the enumeration.
    TokenPages,
    /// First page returns `a0` and `a1` with no token; a real-key
    /// `start-after` request returns `b` and completes the enumeration.
    KeyFallbackPages,
    /// Every page repeats the same object key and continuation token.
    RepeatingToken,
    /// The same object key alternates between two continuation tokens.
    AlternatingToken,
}

struct MockState {
    mode: ListMode,
    targets: Vec<String>,
}

fn ctx_for(tenant_id: &str, timeout_ms: u64) -> BindingContext {
    let f = fixture();
    let store = store_with(
        &f,
        &desired(
            7,
            vec![
                tenant(
                    TENANT,
                    vec![worker(
                        WORKER,
                        VERSION,
                        DIGEST,
                        vec![r2_binding("BUCKET", BUCKET)],
                    )],
                ),
                tenant(
                    OTHER_TENANT,
                    vec![worker(
                        "w-other",
                        VERSION,
                        DIGEST,
                        vec![r2_binding("BUCKET", BUCKET)],
                    )],
                ),
            ],
        ),
        7,
    );
    let auth = authorizer(store, timeout_ms);
    let worker_id = if tenant_id == TENANT {
        WORKER
    } else {
        "w-other"
    };
    let id = identity(worker_id, "BUCKET", worker_id, VERSION, DIGEST, BUCKET, 7);
    authorize(&auth, tenant_id, &id, ResourceKind::R2).unwrap()
}

fn ctx() -> BindingContext {
    ctx_for(TENANT, 30_000)
}

fn provider(addr: std::net::SocketAddr) -> S3R2Provider {
    S3R2Provider::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "auto".into(),
        bucket: "physical".into(),
        access_key: "ak".into(),
        secret_key: SecretString::new("sk"),
        timeout: std::time::Duration::from_secs(5),
        max_object_bytes: 8 * 1024 * 1024,
        conditional_writes: true,
        multipart_ttl_ms: 60_000,
    })
    .unwrap()
}

fn service_with_s3(provider: S3R2Provider) -> (Fixture, Arc<TenantService>) {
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
    let svc = Arc::new(TenantService {
        tenant_id: TENANT.to_string(),
        authorizer: Arc::new(authorizer(store, 30_000)),
        kv: None,
        assets: None,
        r2: Some(Arc::new(provider)),
        signer: Arc::new(CursorSigner::new(b"cursor-secret")),
        r2_max_object_bytes: 8 * 1024 * 1024,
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
        mtls: None,
    });
    (f, svc)
}

fn http_r2_headers() -> Vec<(String, String)> {
    let binding = of_provider::identity::binding_id(WORKER, "BUCKET");
    let mut headers = standard_headers(&binding, WORKER, VERSION, DIGEST, BUCKET, 7);
    headers.push(("content-type".to_string(), R2_JSON_CONTENT_TYPE.to_string()));
    headers
}

fn http_r2_path() -> String {
    format!("/internal/bindings/v1/r2/{WORKER}~BUCKET/list")
}

fn read_request(reader: &mut BufReader<impl Read>) -> (String, String, usize) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap().to_string();
    let target = parts.next().unwrap_or_default().to_string();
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
        }
    }
    (method, target, content_length)
}

fn respond(stream: &mut impl Write, status: &str, headers: &[(String, String)], body: &[u8]) {
    let declared = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| body.len().to_string());
    let mut out =
        format!("HTTP/1.1 {status}\r\ncontent-length: {declared}\r\nconnection: close\r\n");
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("content-length") {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
}

fn physical_key(logical: &str) -> String {
    format!("{ROOT}{logical}")
}

fn list_page(logical_keys: &[&str], truncated: bool, next_token: Option<&str>) -> String {
    let contents = logical_keys
        .iter()
        .map(|key| format!("<Contents><Key>{}</Key></Contents>", physical_key(key)))
        .collect::<String>();
    let token = next_token
        .map(|token| format!("<NextContinuationToken>{token}</NextContinuationToken>"))
        .unwrap_or_default();
    format!(
        "<ListBucketResult>{contents}<IsTruncated>{truncated}</IsTruncated>{token}</ListBucketResult>"
    )
}

fn object_head_headers() -> Vec<(String, String)> {
    [
        ("x-amz-meta-of-schema", "1"),
        ("x-amz-meta-of-version", "v-1"),
        ("x-amz-meta-of-uploaded", "1700000000000"),
        ("x-amz-meta-of-md5", "aa"),
        ("x-amz-meta-of-sha1", "aa"),
        ("x-amz-meta-of-sha256", "aa"),
        ("x-amz-meta-of-sha384", "aa"),
        ("x-amz-meta-of-sha512", "aa"),
        ("x-amz-meta-of-class", "standard"),
        ("etag", "\"list-etag\""),
        ("content-length", "1"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// Mock S3 with just enough ListObjectsV2 and HEAD behaviour for list
/// pagination tests. Request targets are recorded for cursor assertions.
fn mock_s3(mode: ListMode) -> (std::net::SocketAddr, Arc<Mutex<MockState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(MockState {
        mode,
        targets: Vec::new(),
    }));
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
                let (method, target, content_length) = read_request(&mut reader);
                let mut body = vec![0u8; content_length];
                reader.read_exact(&mut body).unwrap();
                let mode = {
                    let mut g = st.lock().unwrap();
                    g.targets.push(format!("{method} {target}"));
                    g.mode
                };
                if method == "GET" && target.contains("list-type=2") {
                    let key_fallback_start = "start-after=of%2Fteam-1%2Fbucket-1%2Fa1";
                    let body = match mode {
                        ListMode::TokenPages => {
                            if target.contains(&format!("continuation-token={TOKEN}")) {
                                list_page(&["b"], false, None)
                            } else {
                                list_page(&["a0", "a1"], true, Some(TOKEN))
                            }
                        }
                        ListMode::KeyFallbackPages => {
                            if target.contains(key_fallback_start) {
                                list_page(&["b"], false, None)
                            } else {
                                list_page(&["a0", "a1"], true, None)
                            }
                        }
                        ListMode::RepeatingToken => list_page(&["a"], true, Some(TOKEN)),
                        ListMode::AlternatingToken => {
                            if target.contains(&format!("continuation-token={TOKEN}")) {
                                list_page(&["a"], true, Some(TOKEN_TWO))
                            } else if target.contains(&format!("continuation-token={TOKEN_TWO}")) {
                                list_page(&["a"], true, Some(TOKEN))
                            } else {
                                list_page(&["a"], true, Some(TOKEN))
                            }
                        }
                    };
                    respond(&mut stream, "200 OK", &[], body.as_bytes());
                } else if method == "HEAD" {
                    respond(&mut stream, "200 OK", &object_head_headers(), &[]);
                } else {
                    respond(&mut stream, "404 Not Found", &[], &[]);
                }
            });
        }
    });
    (addr, state)
}

fn list_targets(state: &Arc<Mutex<MockState>>) -> Vec<String> {
    state
        .lock()
        .unwrap()
        .targets
        .iter()
        .filter(|target| target.starts_with("GET ") && target.contains("list-type=2"))
        .cloned()
        .collect()
}

/// Serve a sorted in-memory key set with real 1,000-key ListObjectsV2
/// pagination. Numeric continuation tokens are still opaque to the
/// provider, which is all this contract needs.
fn mock_s3_store(mut logical_keys: Vec<String>) -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    logical_keys.sort();
    let keys = Arc::new(logical_keys);
    let targets = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let thread_keys = keys.clone();
    let thread_targets = targets.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut stream = match conn {
                Ok(s) => s,
                Err(_) => continue,
            };
            let keys = thread_keys.clone();
            let targets = thread_targets.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (method, target, content_length) = read_request(&mut reader);
                let mut body = vec![0u8; content_length];
                reader.read_exact(&mut body).unwrap();
                targets.lock().unwrap().push(format!("{method} {target}"));
                if method == "GET" && target.contains("list-type=2") {
                    let url = reqwest::Url::parse(&format!("http://mock{target}")).unwrap();
                    let query = url
                        .query_pairs()
                        .into_owned()
                        .collect::<std::collections::HashMap<_, _>>();
                    let prefix = query.get("prefix").cloned().unwrap_or_default();
                    let matching = keys
                        .iter()
                        .map(|key| physical_key(key))
                        .filter(|key| key.starts_with(&prefix))
                        .collect::<Vec<_>>();
                    let start = if let Some(token) = query.get("continuation-token") {
                        token.parse::<usize>().unwrap()
                    } else if let Some(after) = query.get("start-after") {
                        matching
                            .iter()
                            .position(|key| key > after)
                            .unwrap_or(matching.len())
                    } else {
                        0
                    };
                    let end = start.saturating_add(1000).min(matching.len());
                    let page_keys = matching[start..end]
                        .iter()
                        .map(|key| format!("<Contents><Key>{key}</Key></Contents>"))
                        .collect::<String>();
                    let truncated = end < matching.len();
                    let token = truncated
                        .then(|| format!("<NextContinuationToken>{end}</NextContinuationToken>"))
                        .unwrap_or_default();
                    let body = format!(
                        "<ListBucketResult>{page_keys}<IsTruncated>{truncated}</IsTruncated>{token}</ListBucketResult>"
                    );
                    respond(&mut stream, "200 OK", &[], body.as_bytes());
                } else if method == "HEAD" {
                    respond(&mut stream, "200 OK", &object_head_headers(), &[]);
                } else {
                    respond(&mut stream, "404 Not Found", &[], &[]);
                }
            });
        }
    });
    (addr, targets)
}

fn store_list_targets(targets: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    targets
        .lock()
        .unwrap()
        .iter()
        .filter(|target| target.starts_with("GET ") && target.contains("list-type=2"))
        .cloned()
        .collect()
}

fn group_keys(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("a/{index:04}")).collect()
}

struct Traversal {
    objects: Vec<String>,
    prefixes: Vec<String>,
    shapes: Vec<(usize, usize, bool)>,
}

async fn traverse(provider: &dyn R2Provider) -> Traversal {
    let c = ctx();
    let mut after = None;
    let mut objects = Vec::new();
    let mut prefixes = Vec::new();
    let mut shapes = Vec::new();
    for _ in 0..10 {
        let page = provider
            .list(&c, "", Some("/"), after.as_deref(), after.is_some(), 10)
            .await
            .unwrap();
        shapes.push((
            page.objects.len(),
            page.delimited_prefixes.len(),
            page.next_after.is_some(),
        ));
        objects.extend(page.objects.iter().map(|object| object.key.clone()));
        prefixes.extend(page.delimited_prefixes.iter().cloned());
        let Some(next) = page.next_after else {
            return Traversal {
                objects,
                prefixes,
                shapes,
            };
        };
        after = Some(next);
    }
    panic!("delimiter traversal did not terminate in ten pages: {shapes:?}")
}

async fn memory_backed_traversal(keys: &[String]) -> Traversal {
    let provider = MemoryR2Provider::new();
    let c = ctx();
    let options = R2PutOptions::default();
    for key in keys {
        provider.put(&c, key, b"x", &options).await.unwrap();
    }
    traverse(&provider).await
}

#[tokio::test]
async fn list_echoes_next_continuation_token_in_the_token_parameter() {
    let (addr, state) = mock_s3(ListMode::TokenPages);
    let p = provider(addr);

    let page = p
        .list(&ctx(), "", None, Some("0"), false, 10)
        .await
        .unwrap();

    let keys: Vec<&str> = page
        .objects
        .iter()
        .map(|object| object.key.as_str())
        .collect();
    assert_eq!(keys, vec!["a0", "a1", "b"]);
    assert!(page.next_after.is_none());
    let targets = list_targets(&state);
    assert_eq!(
        targets.len(),
        2,
        "list must span exactly two physical pages"
    );
    assert!(
        targets[0].contains("start-after=of%2Fteam-1%2Fbucket-1%2F0"),
        "the caller cursor is the first real-key start-after: {targets:?}"
    );
    assert!(
        !targets[0].contains("continuation-token="),
        "the first request has no continuation token: {targets:?}"
    );
    assert!(
        !targets[1].contains("start-after="),
        "a continuation-token request must not also carry start-after: {targets:?}"
    );
    assert!(
        targets[1].contains(&format!("continuation-token={TOKEN}")),
        "the opaque token must be echoed as continuation-token: {targets:?}"
    );
    assert!(
        !targets
            .iter()
            .any(|target| target.contains(&format!("start-after={TOKEN}"))),
        "the opaque token must not be used as an object key: {targets:?}"
    );
}

#[tokio::test]
async fn list_falls_back_to_the_pages_last_key_when_no_token_is_returned() {
    let (addr, state) = mock_s3(ListMode::KeyFallbackPages);
    let p = provider(addr);

    let page = p.list(&ctx(), "", None, None, false, 10).await.unwrap();

    let keys: Vec<&str> = page
        .objects
        .iter()
        .map(|object| object.key.as_str())
        .collect();
    assert_eq!(keys, vec!["a0", "a1", "b"]);
    assert!(page.next_after.is_none());
    let targets = list_targets(&state);
    assert_eq!(targets.len(), 2);
    assert!(
        targets[1].contains("start-after=of%2Fteam-1%2Fbucket-1%2Fa1"),
        "tokenless pages must resume from the real last key: {targets:?}"
    );
}

#[tokio::test]
async fn repeated_token_without_key_progress_ends_the_scan_truncated() {
    let (addr, state) = mock_s3(ListMode::RepeatingToken);
    let p = provider(addr);

    let page = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        p.list(&ctx(), "", None, None, false, 10),
    )
    .await
    .expect("a repeated cursor must end the scan promptly")
    .unwrap();

    let keys: Vec<&str> = page
        .objects
        .iter()
        .map(|object| object.key.as_str())
        .collect();
    assert_eq!(keys, vec!["a"]);
    assert_eq!(page.next_after.as_deref(), Some("a"));
    let targets = list_targets(&state);
    assert_eq!(
        targets.len(),
        2,
        "the scan must stop when the repeated token makes no key progress: {targets:?}"
    );
    assert!(
        targets[1].contains(&format!("continuation-token={TOKEN}")),
        "the first retry still uses the token parameter: {targets:?}"
    );
}

#[tokio::test]
async fn nonconsecutive_repeated_token_without_key_progress_also_stops() {
    let (addr, state) = mock_s3(ListMode::AlternatingToken);
    let p = provider(addr);

    let page = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        p.list(&ctx(), "", None, None, false, 10),
    )
    .await
    .expect("an alternating repeated cursor must end the scan promptly")
    .unwrap();

    assert_eq!(page.next_after.as_deref(), Some("a"));
    let targets = list_targets(&state);
    assert_eq!(
        targets.len(),
        3,
        "a token seen earlier in the same scan must not be treated as progress: {targets:?}"
    );
    assert!(
        targets[1].contains(&format!("continuation-token={TOKEN}")),
        "the second request follows the first token: {targets:?}"
    );
    assert!(
        targets[2].contains(&format!("continuation-token={TOKEN_TWO}")),
        "the third request follows the replacement token: {targets:?}"
    );
}

#[tokio::test]
async fn delimiter_group_resume_suppresses_the_prefix_already_emitted() {
    let mut keys = group_keys(4001);
    keys.push("b/0".to_string());
    let (addr, _) = mock_s3_store(keys);
    let p = provider(addr);

    let first = p
        .list(&ctx(), "", Some("/"), None, false, 10)
        .await
        .unwrap();
    assert_eq!(first.delimited_prefixes, ["a/"]);
    assert_eq!(first.next_after.as_deref(), Some("a/3999"));

    let second = p
        .list(&ctx(), "", Some("/"), first.next_after.as_deref(), true, 10)
        .await
        .unwrap();
    assert_eq!(second.delimited_prefixes, ["b/"]);
    assert!(second.next_after.is_none());
}

#[tokio::test]
async fn caller_supplied_start_after_still_restarts_inside_a_group() {
    let mut keys = group_keys(4001);
    keys.push("b/0".to_string());
    let (addr, _) = mock_s3_store(keys);
    let p = provider(addr);

    let page = p
        .list(&ctx(), "", Some("/"), Some("a/2000"), false, 10)
        .await
        .unwrap();

    assert_eq!(page.delimited_prefixes, ["a/", "b/"]);
    assert!(page.next_after.is_none());
}

#[tokio::test]
async fn group_ending_exactly_at_the_scan_boundary_does_not_hide_the_next_group() {
    let mut keys = group_keys(4000);
    keys.push("b/0".to_string());
    let (addr, _) = mock_s3_store(keys);
    let p = provider(addr);

    let first = p
        .list(&ctx(), "", Some("/"), None, false, 10)
        .await
        .unwrap();
    assert_eq!(first.delimited_prefixes, ["a/"]);
    assert_eq!(first.next_after.as_deref(), Some("a/3999"));

    let second = p
        .list(&ctx(), "", Some("/"), first.next_after.as_deref(), true, 10)
        .await
        .unwrap();
    assert_eq!(second.delimited_prefixes, ["b/"]);
    assert!(second.next_after.is_none());
}

#[tokio::test]
async fn eight_thousand_key_group_advances_through_an_empty_resume_page() {
    let mut keys = group_keys(8001);
    keys.push("b/0".to_string());
    let (addr, targets) = mock_s3_store(keys);
    let p = provider(addr);

    let traversal = traverse(&p).await;

    assert_eq!(traversal.prefixes, ["a/", "b/"]);
    assert_eq!(
        traversal.shapes,
        [(0, 1, true), (0, 0, true), (0, 1, false)]
    );
    assert_eq!(store_list_targets(&targets).len(), 9);
}

#[tokio::test]
async fn consecutive_empty_resume_pages_still_advance_and_terminate() {
    let mut keys = group_keys(12_001);
    keys.push("b/0".to_string());
    let (addr, targets) = mock_s3_store(keys);
    let p = provider(addr);

    let traversal = traverse(&p).await;

    assert_eq!(traversal.prefixes, ["a/", "b/"]);
    assert_eq!(
        traversal.shapes,
        [(0, 1, true), (0, 0, true), (0, 0, true), (0, 1, false)]
    );
    assert_eq!(store_list_targets(&targets).len(), 13);
}

#[tokio::test]
async fn mixed_objects_and_prefixes_match_the_memory_backend() {
    let mut keys = vec!["0".to_string()];
    keys.extend(group_keys(4001));
    keys.extend(["b".to_string(), "c/0".to_string(), "d".to_string()]);
    let (addr, _) = mock_s3_store(keys.clone());
    let p = provider(addr);

    let s3 = traverse(&p).await;
    let memory = memory_backed_traversal(&keys).await;

    assert_eq!(s3.objects, memory.objects);
    assert_eq!(s3.prefixes, memory.prefixes);
    assert_eq!(s3.objects, ["0", "b", "d"]);
    assert_eq!(s3.prefixes, ["a/", "c/"]);
}

#[tokio::test]
async fn server_cursor_resumes_inside_a_group_without_repeating_it() {
    let mut keys = group_keys(8001);
    keys.push("b/0".to_string());
    let (addr, _) = mock_s3_store(keys);
    let (_f, svc) = service_with_s3(provider(addr));
    let (socket, shutdown) = spawn_tenant(svc).await;
    let headers = http_r2_headers();
    let path = http_r2_path();
    let list = |cursor: Option<&str>| {
        serde_json::to_vec(&serde_json::json!({
            "limit": 10,
            "delimiter": "/",
            "cursor": cursor,
        }))
        .unwrap()
    };

    let (status, _, body) = http_post(socket, &path, &header_ref(&headers), &list(None)).await;
    assert_eq!(status, 200, "first list failed");
    let first: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(first["delimitedPrefixes"], serde_json::json!(["a/"]));
    assert_eq!(first["truncated"], true);
    let first_cursor = first["cursor"].as_str().unwrap().to_string();

    let (status, _, body) = http_post(
        socket,
        &path,
        &header_ref(&headers),
        &list(Some(&first_cursor)),
    )
    .await;
    assert_eq!(status, 200, "second list failed");
    let second: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(second["objects"], serde_json::json!([]));
    assert_eq!(second["delimitedPrefixes"], serde_json::json!([]));
    assert_eq!(second["truncated"], true);
    let second_cursor = second["cursor"].as_str().unwrap().to_string();

    let (status, _, body) = http_post(
        socket,
        &path,
        &header_ref(&headers),
        &list(Some(&second_cursor)),
    )
    .await;
    assert_eq!(status, 200, "third list failed");
    let third: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(third["delimitedPrefixes"], serde_json::json!(["b/"]));
    assert_eq!(third["truncated"], false);

    let _ = shutdown.send(());
}

// Concurrent metadata fixture: one complete list page, concurrent
// connection handling, a per-HEAD delay, and counters for request totals,
// peak in-flight HEADs and per-tenant peak concurrency.

struct HeadArrivalGate {
    closed: bool,
    waiting: usize,
}

struct MetadataMockState {
    keys: Vec<String>,
    delay_ms: AtomicU64,
    missing: Mutex<HashSet<String>>,
    fail_key: Mutex<Option<String>>,
    list_requests: AtomicUsize,
    head_requests: AtomicUsize,
    head_current: AtomicUsize,
    head_peak: AtomicUsize,
    tenant_current_peak: Mutex<HashMap<String, (usize, usize)>>,
    head_gate: Mutex<HeadArrivalGate>,
    head_gate_cv: Condvar,
}

impl MetadataMockState {
    fn tenant_peak(&self, tenant: &str) -> usize {
        self.tenant_current_peak
            .lock()
            .unwrap()
            .get(tenant)
            .map(|(_, peak)| *peak)
            .unwrap_or(0)
    }

    fn close_head_gate(&self) {
        self.head_gate.lock().unwrap().closed = true;
    }

    fn open_head_gate(&self) {
        let mut gate = self.head_gate.lock().unwrap();
        gate.closed = false;
        self.head_gate_cv.notify_all();
    }

    fn waiting_at_head_gate(&self) -> usize {
        self.head_gate.lock().unwrap().waiting
    }

    /// Mimic a HEAD that was put on the wire before the request stopped but
    /// only reaches the mock later: the handler blocks before it counts the
    /// request.
    fn wait_at_head_gate(&self) {
        let mut gate = self.head_gate.lock().unwrap();
        if !gate.closed {
            return;
        }
        gate.waiting += 1;
        while gate.closed {
            gate = self.head_gate_cv.wait(gate).unwrap();
        }
        gate.waiting -= 1;
    }
}

fn respond_lenient(
    stream: &mut impl Write,
    status: &str,
    headers: &[(String, String)],
    body: &[u8],
) {
    let declared = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| body.len().to_string());
    let mut out =
        format!("HTTP/1.1 {status}\r\ncontent-length: {declared}\r\nconnection: close\r\n");
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("content-length") {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.write_all(body);
}

fn update_peak(peak: &AtomicUsize, current: usize) {
    let mut seen = peak.load(Ordering::SeqCst);
    while current > seen {
        match peak.compare_exchange(seen, current, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(next) => seen = next,
        }
    }
}

fn list_prefix_from_target(target: &str) -> String {
    target
        .split_once('?')
        .map(|(_, query)| query)
        .unwrap_or("")
        .split('&')
        .find_map(|part| part.strip_prefix("prefix="))
        .map(|value| value.replace("%2F", "/").replace("%3A", ":"))
        .unwrap_or_default()
}

fn tenant_from_head_target(target: &str) -> String {
    target
        .strip_prefix("/physical/of/")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("")
        .to_string()
}

fn metadata_mock(keys: Vec<String>, delay_ms: u64) -> (SocketAddr, Arc<MetadataMockState>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(MetadataMockState {
        keys,
        delay_ms: AtomicU64::new(delay_ms),
        missing: Mutex::default(),
        fail_key: Mutex::default(),
        list_requests: AtomicUsize::new(0),
        head_requests: AtomicUsize::new(0),
        head_current: AtomicUsize::new(0),
        head_peak: AtomicUsize::new(0),
        tenant_current_peak: Mutex::default(),
        head_gate: Mutex::new(HeadArrivalGate {
            closed: false,
            waiting: 0,
        }),
        head_gate_cv: Condvar::new(),
    });
    let st = state.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            let st = st.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (method, target, content_length) = read_request(&mut reader);
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                if method == "GET" && target.contains("list-type=2") {
                    st.list_requests.fetch_add(1, Ordering::SeqCst);
                    let prefix = list_prefix_from_target(&target);
                    let contents = st
                        .keys
                        .iter()
                        .map(|key| format!("<Contents><Key>{prefix}{key}</Key></Contents>"))
                        .collect::<String>();
                    let body = format!(
                        "<ListBucketResult>{contents}<IsTruncated>false</IsTruncated></ListBucketResult>"
                    );
                    respond_lenient(&mut stream, "200 OK", &[], body.as_bytes());
                } else if method == "HEAD" {
                    st.wait_at_head_gate();
                    st.head_requests.fetch_add(1, Ordering::SeqCst);
                    let current = st.head_current.fetch_add(1, Ordering::SeqCst) + 1;
                    update_peak(&st.head_peak, current);
                    let tenant = tenant_from_head_target(&target);
                    {
                        let mut per_tenant = st.tenant_current_peak.lock().unwrap();
                        let entry = per_tenant.entry(tenant.clone()).or_insert((0, 0));
                        entry.0 += 1;
                        entry.1 = entry.1.max(entry.0);
                    }
                    let delay = st.delay_ms.load(Ordering::SeqCst);
                    if delay > 0 {
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                    let logical = target
                        .strip_prefix(&format!("/physical/{ROOT}"))
                        .unwrap_or("")
                        .to_string();
                    let missing = st.missing.lock().unwrap().contains(&logical);
                    let fail = st.fail_key.lock().unwrap().as_deref() == Some(logical.as_str());
                    st.head_current.fetch_sub(1, Ordering::SeqCst);
                    {
                        let mut per_tenant = st.tenant_current_peak.lock().unwrap();
                        if let Some(entry) = per_tenant.get_mut(&tenant) {
                            entry.0 = entry.0.saturating_sub(1);
                        }
                    }
                    if fail {
                        respond_lenient(&mut stream, "403 Forbidden", &[], &[]);
                    } else if missing {
                        respond_lenient(&mut stream, "404 Not Found", &[], &[]);
                    } else {
                        respond_lenient(&mut stream, "200 OK", &object_head_headers(), &[]);
                    }
                } else {
                    respond_lenient(&mut stream, "404 Not Found", &[], &[]);
                }
            });
        }
    });
    (addr, state)
}

#[tokio::test]
async fn full_page_list_resolves_metadata_concurrently_within_the_deadline() {
    let keys: Vec<String> = (0..1000).map(|i| format!("key-{i:04}")).collect();
    let (addr, state) = metadata_mock(keys.clone(), 35);
    let p = provider(addr);
    let c = ctx();
    let started = Instant::now();

    let page = tokio::time::timeout(c.remaining(), p.list(&c, "", None, None, false, 1000))
        .await
        .expect("a full page must meet the shared operation deadline")
        .expect("valid list response");

    let got: Vec<&str> = page.objects.iter().map(|o| o.key.as_str()).collect();
    let expected: Vec<&str> = keys.iter().map(String::as_str).collect();
    assert_eq!(got, expected, "objects must stay in listing order");
    assert!(page.next_after.is_none());
    assert!(page.delimited_prefixes.is_empty());
    assert_eq!(state.list_requests.load(Ordering::SeqCst), 1);
    assert_eq!(state.head_requests.load(Ordering::SeqCst), 1000);

    let peak = state.head_peak.load(Ordering::SeqCst);
    assert!(peak > 1, "metadata lookups must overlap: peak {peak}");
    assert!(
        peak <= R2_LIST_METADATA_CONCURRENCY,
        "metadata fanout must be bounded: peak {peak}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "controlled 35 ms HEADs at concurrency {peak} took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn small_page_preserves_order_delimiters_and_skips_vanished_objects() {
    let keys: Vec<String> = ["a/1", "a/2", "b", "c", "d/1"]
        .iter()
        .map(|key| key.to_string())
        .collect();
    let (addr, state) = metadata_mock(keys, 5);
    state.lock_missing(&["b"]);
    let p = provider(addr);

    let page = p
        .list(&ctx(), "", Some("/"), None, false, 10)
        .await
        .unwrap();

    let got: Vec<&str> = page.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(got, vec!["c"], "vanished object must be skipped");
    assert_eq!(page.delimited_prefixes, vec!["a/", "d/"]);
    assert!(page.next_after.is_none());
    assert_eq!(
        state.head_requests.load(Ordering::SeqCst),
        2,
        "delimited prefixes must not trigger metadata HEADs"
    );
}

impl MetadataMockState {
    fn lock_missing(&self, keys: &[&str]) {
        let mut missing = self.missing.lock().unwrap();
        for key in keys {
            missing.insert((*key).to_string());
        }
    }
}

#[tokio::test]
async fn concurrent_list_callers_respect_tenant_and_global_metadata_limits() {
    let keys: Vec<String> = (0..16).map(|i| format!("key-{i:02}")).collect();
    let (addr, state) = metadata_mock(keys.clone(), 30);
    let p = provider(addr).with_metadata_limits(4, 6);
    let c1 = ctx_for(TENANT, 30_000);
    let c2 = ctx_for(OTHER_TENANT, 30_000);

    let (a, b, c) = tokio::join!(
        p.list(&c1, "", None, None, false, 16),
        p.list(&c1, "", None, None, false, 16),
        p.list(&c2, "", None, None, false, 16),
    );

    for page in [
        a.expect("tenant A first"),
        b.expect("tenant A second"),
        c.expect("tenant B"),
    ] {
        let got: Vec<&str> = page.objects.iter().map(|o| o.key.as_str()).collect();
        let expected: Vec<&str> = keys.iter().map(String::as_str).collect();
        assert_eq!(got, expected);
    }
    let global_peak = state.head_peak.load(Ordering::SeqCst);
    assert!(
        global_peak <= 6 && global_peak > 4,
        "global metadata limit 6 must be respected and shared: peak {global_peak}"
    );
    assert!(
        state.tenant_peak(TENANT) <= 4,
        "tenant A metadata limit 4 exceeded: {}",
        state.tenant_peak(TENANT)
    );
    assert!(
        state.tenant_peak(OTHER_TENANT) <= 4,
        "tenant B metadata limit 4 exceeded: {}",
        state.tenant_peak(OTHER_TENANT)
    );
}

/// Wait until at least `expected` HEAD handlers are parked at the arrival
/// gate. This synchronizes the test with requests dispatched before expiry
/// or cancellation, including arrivals delayed by load.
async fn wait_for_head_gate(state: &MetadataMockState, expected: usize) -> usize {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let waiting = state.waiting_at_head_gate();
        if waiting >= expected {
            return waiting;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "only {waiting} of {expected} in-flight HEADs reached the mock"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Wait for the handlers released from the arrival gate to record their HEAD
/// and leave the in-flight set.
async fn wait_for_head_gate_drain(state: &MetadataMockState, released: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let waiting = state.waiting_at_head_gate();
        let current = state.head_current.load(Ordering::SeqCst);
        let requests = state.head_requests.load(Ordering::SeqCst);
        if waiting == 0 && current == 0 && requests >= released {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "released HEADs did not drain: waiting {waiting}, in flight {current}, total {requests}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn expired_list_stops_scheduling_and_releases_capacity() {
    let keys: Vec<String> = (0..200).map(|i| format!("key-{i:04}")).collect();
    let (addr, state) = metadata_mock(keys, 0);
    // Hold every HEAD at the mock until after expiry, so the count changes
    // after the list returns even though the requests were dispatched before
    // expiry. The gate makes pre-expiry in-flight work observable without
    // relying on when the mock happens to count an arrival.
    state.close_head_gate();
    let p = provider(addr);
    let short = ctx_for(TENANT, 500);
    let started = Instant::now();

    let (result, arrived) = tokio::join!(
        p.list(&short, "", None, None, false, 200),
        wait_for_head_gate(&state, R2_LIST_METADATA_CONCURRENCY),
    );
    let err = result.expect_err("expired list must fail");
    match err {
        ProviderError::R2ProviderUnavailable(Some(detail)) => {
            assert_eq!(detail.code, "timeout");
        }
        other => panic!("expected timeout unavailable, got {other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        arrived, R2_LIST_METADATA_CONCURRENCY,
        "expiry must stop scheduling before the whole concurrency window: {arrived}"
    );
    assert_eq!(
        state.waiting_at_head_gate(),
        arrived,
        "no metadata work may be scheduled after expiry: {}",
        state.waiting_at_head_gate()
    );

    // Releasing the gate after expiry delivers the delayed pre-expiry
    // arrivals. Any additional HEAD from here on was scheduled after expiry.
    state.open_head_gate();
    wait_for_head_gate_drain(&state, arrived).await;
    assert_eq!(
        state.head_requests.load(Ordering::SeqCst),
        arrived,
        "no metadata work may be scheduled after expiry"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        state.head_requests.load(Ordering::SeqCst),
        arrived,
        "no metadata work may be scheduled after expiry"
    );
    assert_eq!(state.waiting_at_head_gate(), 0);
    assert_eq!(state.head_current.load(Ordering::SeqCst), 0);

    state.delay_ms.store(5, Ordering::SeqCst);
    state.head_peak.store(0, Ordering::SeqCst);
    let fresh = ctx_for(TENANT, 30_000);
    let page = tokio::time::timeout(
        Duration::from_secs(2),
        p.list(&fresh, "", None, None, false, 100),
    )
    .await
    .expect("metadata capacity was not released after expiry")
    .expect("fresh list response");
    assert_eq!(page.objects.len(), 100);
    assert!(state.head_peak.load(Ordering::SeqCst) <= R2_LIST_METADATA_CONCURRENCY);
}

#[tokio::test]
async fn cancelled_list_stops_scheduling_and_releases_capacity() {
    let keys: Vec<String> = (0..200).map(|i| format!("key-{i:04}")).collect();
    let (addr, state) = metadata_mock(keys, 0);
    state.close_head_gate();
    let p = provider(addr);
    let c = ctx_for(TENANT, 30_000);

    let arrived = {
        let list = p.list(&c, "", None, None, false, 200);
        tokio::pin!(list);
        tokio::select! {
            result = &mut list => panic!("list must still be in flight: {result:?}"),
            arrived = wait_for_head_gate(&state, R2_LIST_METADATA_CONCURRENCY) => arrived,
        }
    };
    // Dropping the future at the end of the block cancels the list while
    // its metadata HEADs are still in flight.
    assert_eq!(
        arrived, R2_LIST_METADATA_CONCURRENCY,
        "cancellation must keep in-flight work bounded: {arrived}"
    );
    assert_eq!(
        state.waiting_at_head_gate(),
        arrived,
        "a cancelled list must not schedule more metadata work: {}",
        state.waiting_at_head_gate()
    );

    // Release the delayed pre-cancel arrivals after cancellation. Any extra
    // HEAD from here on was scheduled after the list was cancelled.
    state.open_head_gate();
    wait_for_head_gate_drain(&state, arrived).await;
    assert_eq!(
        state.head_requests.load(Ordering::SeqCst),
        arrived,
        "a cancelled list must not schedule more metadata work"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        state.head_requests.load(Ordering::SeqCst),
        arrived,
        "a cancelled list must not schedule more metadata work"
    );
    assert_eq!(state.waiting_at_head_gate(), 0);
    assert_eq!(state.head_current.load(Ordering::SeqCst), 0);

    state.delay_ms.store(5, Ordering::SeqCst);
    state.head_peak.store(0, Ordering::SeqCst);
    let page = tokio::time::timeout(
        Duration::from_secs(2),
        p.list(&ctx(), "", None, None, false, 64),
    )
    .await
    .expect("metadata capacity was not released after cancellation")
    .expect("fresh list response");
    assert_eq!(page.objects.len(), 64);
    assert!(state.head_peak.load(Ordering::SeqCst) <= R2_LIST_METADATA_CONCURRENCY);
}

/// Return the mock's HEAD count once no HEAD is in flight and the count has
/// stayed the same for a short window, so requests sent before a failure are
/// counted before a test compares against later activity.
async fn settled_head_requests(state: &MetadataMockState) -> usize {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut last = state.head_requests.load(Ordering::SeqCst);
    loop {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let now = state.head_requests.load(Ordering::SeqCst);
        if now == last && state.head_current.load(Ordering::SeqCst) == 0 {
            return now;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "metadata HEADs kept starting after the failure: {now}"
        );
        last = now;
    }
}

#[tokio::test]
async fn metadata_error_fails_the_page_and_cancels_remaining_heads() {
    let keys: Vec<String> = (0..100).map(|i| format!("key-{i:04}")).collect();
    let (addr, state) = metadata_mock(keys, 20);
    *state.fail_key.lock().unwrap() = Some("key-0005".to_string());
    let p = provider(addr);

    let err = p
        .list(&ctx(), "", None, None, false, 100)
        .await
        .expect_err("a rejected metadata HEAD must fail the page");
    assert!(matches!(err, ProviderError::R2ProviderAuth(_)));
    // The mock counts a HEAD when its handler thread reads the request, so a
    // request the client sent before the failure can still be counted a
    // moment after `list` returns. Wait for the in-flight count to drain and
    // the total to stay unchanged before taking the baseline.
    let started = settled_head_requests(&state).await;
    assert!(
        started < 100,
        "the failing page must not run every HEAD: {started}"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        state.head_requests.load(Ordering::SeqCst),
        started,
        "no new HEADs may start after the failure"
    );
}
