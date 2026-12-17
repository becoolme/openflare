//! S3 ListObjectsV2 pagination regression tests.
//!
//! The provider scans raw keys internally so its public cursor stays a
//! real object key. Physical S3 pages, however, must be resumed with
//! the opaque continuation token exactly as S3 returned it.

mod support;

use of_provider::context::ResourceKind;
use of_provider::r2::s3::{S3Config, S3R2Provider, SecretString};
use of_provider::r2::R2Provider;
use of_provider::BindingContext;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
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

#[tokio::test]
async fn list_echoes_next_continuation_token_in_the_token_parameter() {
    let (addr, state) = mock_s3(ListMode::TokenPages);
    let p = provider(addr);

    let page = p.list(&ctx(), "", None, Some("0"), 10).await.unwrap();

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

    let page = p.list(&ctx(), "", None, None, 10).await.unwrap();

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
        p.list(&ctx(), "", None, None, 10),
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
        p.list(&ctx(), "", None, None, 10),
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
