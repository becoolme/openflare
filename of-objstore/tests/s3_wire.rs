//! RV-R8 #1 + #7: S3 wire-level regression --
//! * `send()` must really send the signed body: the mock S3 asserts that the received
//!   bytes match the hash declared by `x-amz-content-sha256`, and a GET round trip
//!   returns the same data. (Before the fix, PUT always uploaded an empty object.)
//! * when `list` hits the pagination bound it must report it explicitly via `ListPage.truncated`,
//!   never silently dropping tail keys.

use of_objstore::sigv4::{sha256_hex, SecretString};
use of_objstore::{ObjectStore, S3Store, S3StoreConfig, MAX_BUFFERED_OBJECT_BYTES};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn block<T: Send>(f: impl std::future::Future<Output = T> + Send) -> T {
    of_objstore::block_on_store(async move { Ok::<T, ()>(f.await) }).unwrap()
}

/// Per-request timeout for the complete-timeout tests: small enough that the
/// client gives up on a stalled complete, large enough that streaming a
/// multipart object to the mock is never cut off while tests run in parallel.
const COMPLETE_TIMEOUT_TEST: Duration = Duration::from_millis(500);

/// How long the mock keeps a complete response open after committing the
/// object. The client's complete timeout is six times the request timeout
/// (3 s here), so this must be comfortably longer; the test itself finishes at
/// the client timeout, not when the mock finally answers.
const SLOW_COMPLETE: Duration = Duration::from_secs(5);

/// Mirrors the (unexported) XML body cap in `src/s3.rs`.
const MAX_XML_BYTES_FOR_TEST: u64 = 16 * 1024 * 1024;

#[derive(Default)]
struct MockState {
    /// key -> stored bytes (the key part of the path-style `/{bucket}/{key}`).
    objects: BTreeMap<String, Vec<u8>>,
    /// upload id -> (part number -> bytes) for in-flight multipart uploads.
    uploads: BTreeMap<String, BTreeMap<u32, Vec<u8>>>,
    /// Upload ids that received an abort request.
    aborted_uploads: Vec<String>,
    /// When set, complete-multipart answers HTTP 200 with an `<Error>` body
    /// (some S3-compatible backends report failures that way).
    complete_error: bool,
    /// When set, complete-multipart commits the object but answers malformed
    /// XML (with an ETag header, so a parse failure must still fail closed).
    complete_malformed_xml: bool,
    /// When set, complete-multipart answers an empty body with only the ETag
    /// header, the one legitimate no-XML success shape.
    complete_empty_body: bool,
    /// When set, complete-multipart answers well-formed XML that contains no
    /// ETag and sends no ETag header either.
    complete_without_etag: bool,
    /// Full record of (method, path+query, headers, body).
    requests: Vec<(String, String, Vec<(String, String)>, Vec<u8>)>,
    /// list behavior: true -> always IsTruncated+token (probes truncation reporting).
    list_forever_truncated: bool,
    list_pages: usize,
    /// When set, list responses are paginated at this many items (contents
    /// plus common prefixes) with a continuation token, like real S3.
    list_page_size: Option<usize>,
    /// When set, a GET body is written in eight chunks with this delay between
    /// them, so the whole download takes longer than the client timeout while
    /// no single read stalls for that long.
    slow_body_chunk_delay: Option<Duration>,
    /// When set, CompleteMultipartUpload commits the object and then waits this
    /// long before answering (simulating an S3 keeping the connection alive
    /// while it finalizes a large upload).
    slow_complete: Option<Duration>,
    /// When true, part uploads answer with the MD5 of the part body and a
    /// complete stores the S3 composite multipart ETag, so a HEAD can prove
    /// which upload produced the object. Otherwise part ETags are opaque
    /// (`part-N`), which cannot be used to prove ownership.
    md5_etags: bool,
    /// key -> ETag of the object written by a completed multipart upload.
    object_etags: BTreeMap<String, String>,
    /// When set, HEAD reports this ETag instead of the stored one (a competing
    /// writer that committed a same-sized object under the same key).
    head_etag_override: Option<String>,
    /// When true, GET honors the `Range` header with a 206 slice. The
    /// default mock ignores `Range` and answers 200 with the whole object,
    /// like the backends the ranged-read slicing defends against.
    honor_range: bool,
    /// When set, object GET responses declare this Content-Length instead
    /// of the actual body length (a backend lying about its body size).
    get_declared_content_length: Option<u64>,
    /// When true, slow object GET responses omit Content-Length, so the body
    /// is delimited by connection close (exercises the no-declared-length path).
    slow_body_omit_content_length: bool,
    /// When set, list responses declare this Content-Length instead of the
    /// actual XML body length.
    list_declared_content_length: Option<u64>,
    /// When set, every request answers this status with this `Location`
    /// instead of its normal response. The target is a canary server: a store
    /// that follows the redirect contacts it.
    redirect: Option<(&'static str, String)>,
}

/// S3 composite multipart ETag: `hex(md5(concat(raw part md5s)))-N`.
fn composite_etag(part_md5s: &[String]) -> String {
    let mut concat = Vec::with_capacity(part_md5s.len() * 16);
    for md5_hex in part_md5s {
        concat.extend_from_slice(&hex::decode(md5_hex).unwrap());
    }
    format!("{:x}-{}", md5::compute(&concat), part_md5s.len())
}

/// One query parameter from the raw request target, percent-decoded for the
/// characters the mock cares about (`%2F` in prefixes).
fn query_param(query: &str, name: &str) -> Option<String> {
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == name {
                return Some(v.replace("%2F", "/").replace("%2f", "/"));
            }
        }
    }
    None
}

fn read_request(
    reader: &mut BufReader<impl Read>,
) -> (String, String, Vec<(String, String)>, Vec<u8>) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut it = line.split(' ');
    let method = it.next().unwrap().to_string();
    let path = it.next().unwrap_or_default().to_string();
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
    reader.read_exact(&mut body).unwrap();
    (method, path, headers, body)
}

fn try_respond(
    stream: &mut impl Write,
    status: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<()> {
    respond_with_length(stream, status, headers, body.len(), body)
}

fn respond_with_length(
    stream: &mut impl Write,
    status: &str,
    headers: &[(&str, &str)],
    length: usize,
    body: &[u8],
) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {status}\r\ncontent-length: {length}\r\nconnection: close\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn respond(stream: &mut impl Write, status: &str, headers: &[(&str, &str)], body: &[u8]) {
    try_respond(stream, status, headers, body).unwrap();
}

fn serve(state: Arc<Mutex<MockState>>, listener: TcpListener) {
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        // One thread per connection: a slow complete must not block the HEAD
        // that verifies whether it actually committed the object.
        let state = state.clone();
        std::thread::spawn(move || handle_connection(state, stream));
    }
}

fn handle_connection(state: Arc<Mutex<MockState>>, mut stream: std::net::TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let (method, path, headers, body) = read_request(&mut reader);
    let mut st = state.lock().unwrap();
    st.requests
        .push((method.clone(), path.clone(), headers.clone(), body.clone()));
    // The backend chooses the 3xx status and Location; the store must surface
    // it as a failure rather than follow it.
    if let Some((status, location)) = st.redirect.clone() {
        drop(st);
        respond(&mut stream, status, &[("location", location.as_str())], b"");
        return;
    }
    // path-style: /{bucket}/{key}
    let key = path
        .split('?')
        .next()
        .unwrap()
        .trim_start_matches("/b/")
        .to_string();
    let is_list = path.split('?').nth(1).unwrap_or("").contains("list-type=2");
    let query = path.split('?').nth(1).unwrap_or("").to_string();
    if method == "POST" && query_param(&query, "uploads").is_some() {
        let id = format!("u{}", st.uploads.len() + 1);
        st.uploads.insert(id.clone(), BTreeMap::new());
        drop(st);
        let xml = format!(
                "<?xml version=\"1.0\"?><InitiateMultipartUploadResult><UploadId>{id}</UploadId></InitiateMultipartUploadResult>"
            );
        respond(
            &mut stream,
            "200 OK",
            &[("content-type", "application/xml")],
            xml.as_bytes(),
        );
    } else if method == "POST" && query_param(&query, "uploadId").is_some() {
        let id = query_param(&query, "uploadId").unwrap();
        let conditional = headers
            .iter()
            .any(|(k, v)| k == "if-none-match" && v == "*");
        let parts = st.uploads.remove(&id).unwrap_or_default();
        let complete_error = st.complete_error;
        if complete_error {
            drop(st);
            let xml = "<?xml version=\"1.0\"?><Error><Code>PreconditionFailed</Code><Message>conditional write conflict</Message></Error>";
            respond(
                &mut stream,
                "200 OK",
                &[("content-type", "application/xml")],
                xml.as_bytes(),
            );
        } else if conditional && st.objects.contains_key(&key) {
            drop(st);
            respond(&mut stream, "412 Precondition Failed", &[], b"");
        } else {
            let mut assembled = Vec::new();
            let mut part_md5s: Vec<String> = Vec::new();
            let md5_etags = st.md5_etags;
            for (_, part) in parts {
                if md5_etags {
                    part_md5s.push(format!("{:x}", md5::compute(&part)));
                }
                assembled.extend_from_slice(&part);
            }
            let etag = if md5_etags {
                composite_etag(&part_md5s)
            } else {
                format!("final-{id}")
            };
            st.objects.insert(key.clone(), assembled);
            st.object_etags.insert(key, etag.clone());
            let slow = st.slow_complete;
            let malformed_xml = st.complete_malformed_xml;
            let empty_body = st.complete_empty_body;
            let without_etag = st.complete_without_etag;
            drop(st);
            // A slow backend commits the object and only then holds the
            // connection open while finalizing; the client may time out
            // even though the object is already there.
            if let Some(delay) = slow {
                std::thread::sleep(delay);
            }
            let quoted = format!("\"{etag}\"");
            if malformed_xml {
                let xml = "<CompleteMultipartUploadResult><ETag>truncated";
                let _ = try_respond(
                    &mut stream,
                    "200 OK",
                    &[
                        ("etag", quoted.as_str()),
                        ("content-type", "application/xml"),
                    ],
                    xml.as_bytes(),
                );
            } else if empty_body {
                let _ = try_respond(&mut stream, "200 OK", &[("etag", quoted.as_str())], b"");
            } else if without_etag {
                let xml = "<?xml version=\"1.0\"?><CompleteMultipartUploadResult/>";
                let _ = try_respond(
                    &mut stream,
                    "200 OK",
                    &[("content-type", "application/xml")],
                    xml.as_bytes(),
                );
            } else {
                let xml = format!(
                        "<?xml version=\"1.0\"?><CompleteMultipartUploadResult><ETag>\"{etag}\"</ETag></CompleteMultipartUploadResult>"
                    );
                let _ = try_respond(
                    &mut stream,
                    "200 OK",
                    &[
                        ("etag", quoted.as_str()),
                        ("content-type", "application/xml"),
                    ],
                    xml.as_bytes(),
                );
            }
        }
    } else if method == "DELETE" && query_param(&query, "uploadId").is_some() {
        let id = query_param(&query, "uploadId").unwrap();
        st.uploads.remove(&id);
        st.aborted_uploads.push(id);
        drop(st);
        respond(&mut stream, "204 No Content", &[], b"");
    } else if method == "PUT" && query_param(&query, "uploadId").is_some() {
        let id = query_param(&query, "uploadId").unwrap();
        let number: u32 = query_param(&query, "partNumber")
            .and_then(|n| n.parse().ok())
            .expect("upload part must carry partNumber");
        st.uploads
            .entry(id)
            .or_default()
            .insert(number, body.clone());
        let md5_etags = st.md5_etags;
        drop(st);
        let etag = if md5_etags {
            format!("\"{:x}\"", md5::compute(&body))
        } else {
            format!("\"part-{number}\"")
        };
        respond(&mut stream, "200 OK", &[("etag", etag.as_str())], b"");
    } else if method == "PUT" {
        st.objects.insert(key, body);
        drop(st);
        respond(&mut stream, "200 OK", &[("etag", "\"deadbeef\"")], b"");
    } else if method == "GET" && is_list {
        st.list_pages += 1;
        let page = st.list_pages;
        let forever = st.list_forever_truncated;
        // RV-R28 #3: functional list mock — honors prefix /
        // start-after / delimiter like real S3 so wire tests
        // can observe the signed query params and the response
        // shape the store parses (Contents + CommonPrefixes).
        let query = path.split('?').nth(1).unwrap_or("").to_string();
        let qp = |name: &str| -> Option<String> {
            for part in query.split('&') {
                if let Some((k, v)) = part.split_once('=') {
                    if k == name {
                        return Some(v.replace("%2F", "/").replace("%2f", "/"));
                    }
                }
            }
            None
        };
        let (pfx, after, delim) = (
            qp("prefix").unwrap_or_default(),
            qp("start-after"),
            qp("delimiter"),
        );
        let mut xml = String::from("<?xml version=\"1.0\"?><ListBucketResult><IsTruncated>");
        if forever {
            xml.push_str(&format!(
                "true</IsTruncated>\
                     <NextContinuationToken>tok-{page}</NextContinuationToken>\
                     <Contents><Key>k-{page}-a</Key><Size>1</Size></Contents>\
                     <Contents><Key>k-{page}-b</Key><Size>2</Size></Contents>\
                     </ListBucketResult>"
            ));
        } else {
            // (key, Some(size)) for an object, (prefix, None) for a
            // folded common prefix, in key order like S3. The mock's
            // continuation token is the last item it returned; keys
            // folded into a returned prefix are skipped on resume.
            let resume = qp("continuation-token");
            let limit = st.list_page_size.unwrap_or(usize::MAX);
            let start = resume.clone().unwrap_or_else(|| pfx.clone());
            let mut items: Vec<(String, Option<usize>)> = Vec::new();
            for (k, v) in st.objects.range(start..) {
                if !k.starts_with(pfx.as_str()) {
                    break;
                }
                if let Some(a) = &after {
                    if k.as_str() <= a.as_str() {
                        continue;
                    }
                }
                if let Some(r) = &resume {
                    if k.as_str() <= r.as_str() || k.starts_with(r.as_str()) {
                        continue;
                    }
                }
                let rest = &k[pfx.len()..];
                let item = match delim
                    .as_ref()
                    .and_then(|d| rest.find(d.as_str()).map(|i| (d, i)))
                {
                    Some((d, i)) => (format!("{}{}", pfx, &rest[..i + d.len()]), None),
                    None => (k.clone(), Some(v.len())),
                };
                // Keys under one folded prefix are contiguous.
                if items.last().map(|(last, _)| last) != Some(&item.0) {
                    items.push(item);
                }
                // One extra item tells whether another page follows.
                if items.len() > limit {
                    break;
                }
            }
            let more = items.len() > limit;
            items.truncate(limit);
            let mut body = String::new();
            let mut last = None;
            for (k, size) in items {
                match size {
                    Some(size) => body.push_str(&format!(
                        "<Contents><Key>{k}</Key><Size>{size}</Size>\
                         <LastModified>2026-01-02T03:04:05.000Z</LastModified></Contents>"
                    )),
                    None => body.push_str(&format!(
                        "<CommonPrefixes><Prefix>{k}</Prefix></CommonPrefixes>"
                    )),
                }
                last = Some(k);
            }
            match (more, last) {
                (true, Some(last)) => xml.push_str(&format!(
                    "true</IsTruncated><NextContinuationToken>{last}</NextContinuationToken>"
                )),
                _ => xml.push_str("false</IsTruncated>"),
            }
            xml.push_str(&body);
            xml.push_str("</ListBucketResult>");
        }
        let declared_cl = st.list_declared_content_length.map(|v| v as usize);
        drop(st);
        match declared_cl {
            Some(cl) => {
                let _ = respond_with_length(
                    &mut stream,
                    "200 OK",
                    &[("content-type", "application/xml")],
                    cl,
                    xml.as_bytes(),
                );
            }
            None => respond(
                &mut stream,
                "200 OK",
                &[("content-type", "application/xml")],
                xml.as_bytes(),
            ),
        }
    } else if method == "HEAD" {
        match st.objects.get(&key) {
            Some(bytes) => {
                let len = bytes.len();
                let etag = st
                    .head_etag_override
                    .clone()
                    .or_else(|| st.object_etags.get(&key).cloned())
                    .unwrap_or_else(|| "deadbeef".to_string());
                drop(st);
                let _ = respond_with_length(
                    &mut stream,
                    "200 OK",
                    &[("etag", format!("\"{etag}\"").as_str())],
                    len,
                    b"",
                );
            }
            None => {
                drop(st);
                respond(&mut stream, "404 Not Found", &[], b"");
            }
        }
    } else if method == "GET" {
        match st.objects.get(&key) {
            Some(bytes) => {
                let bytes = bytes.clone();
                let slow = st.slow_body_chunk_delay;
                let honor_range = st.honor_range;
                let declared_cl = st.get_declared_content_length.map(|v| v as usize);
                let omit_cl = st.slow_body_omit_content_length;
                let range_header = headers
                    .iter()
                    .find(|(k, _)| k == "range")
                    .map(|(_, v)| v.clone());
                drop(st);
                // Ranged mode: answer 206 with exactly the requested slice
                // (or 416 past the end), declaring any overridden length.
                let ranged = honor_range.then(|| {
                    let spec = range_header?;
                    let (start, end) = spec.strip_prefix("bytes=")?.split_once('-')?;
                    let start: usize = start.parse().ok()?;
                    let end: usize = end.parse().ok()?;
                    Some((start, end))
                });
                if let Some(Some((start, end))) = ranged {
                    if start >= bytes.len() {
                        let _ = respond_with_length(
                            &mut stream,
                            "416 Range Not Satisfiable",
                            &[("etag", "\"deadbeef\"")],
                            0,
                            b"",
                        );
                    } else {
                        let slice_end = (end + 1).min(bytes.len());
                        let slice = &bytes[start..slice_end];
                        let content_range =
                            format!("bytes {start}-{}/{}", slice_end - 1, bytes.len());
                        let _ = respond_with_length(
                            &mut stream,
                            "206 Partial Content",
                            &[
                                ("etag", "\"deadbeef\""),
                                ("content-range", content_range.as_str()),
                            ],
                            declared_cl.unwrap_or(slice.len()),
                            slice,
                        );
                    }
                } else if let Some(delay) = slow {
                    // Eight writes with pauses: the whole body takes
                    // 8*delay, well past the client's per-request timeout,
                    // but no single read stalls for that long.
                    if omit_cl {
                        let head =
                            "HTTP/1.1 200 OK\r\nconnection: close\r\netag: \"deadbeef\"\r\n\r\n";
                        stream
                            .write_all(head.as_bytes())
                            .and_then(|()| stream.flush())
                            .unwrap();
                    } else {
                        respond_with_length(
                            &mut stream,
                            "200 OK",
                            &[("etag", "\"deadbeef\"")],
                            bytes.len(),
                            b"",
                        )
                        .unwrap();
                    }
                    let chunk = bytes.len().div_ceil(8).max(1);
                    for part in bytes.chunks(chunk) {
                        // The client may give up (and close) during the slow
                        // body; that is the case under test, not a failure.
                        if stream
                            .write_all(part)
                            .and_then(|()| stream.flush())
                            .is_err()
                        {
                            break;
                        }
                        std::thread::sleep(delay);
                    }
                } else if let Some(cl) = declared_cl {
                    let _ = respond_with_length(
                        &mut stream,
                        "200 OK",
                        &[("etag", "\"deadbeef\"")],
                        cl,
                        &bytes,
                    );
                } else {
                    respond(&mut stream, "200 OK", &[("etag", "\"deadbeef\"")], &bytes);
                }
            }
            None => {
                drop(st);
                respond(&mut stream, "404 Not Found", &[], b"");
            }
        }
    } else {
        drop(st);
        respond(&mut stream, "400 Bad Request", &[], b"");
    }
}

fn store_at_with_timeout(addr: std::net::SocketAddr, timeout: Duration) -> S3Store {
    S3Store::new(S3StoreConfig {
        endpoint: format!("http://{addr}"),
        region: "auto".into(),
        bucket: "b".into(),
        access_key: "ak".into(),
        secret_key: SecretString::new("sk"),
        timeout,
        conditional_writes: true,
        retries: 1,
        prefix: String::new(),
    })
    .unwrap()
}

fn spawn_mock(list_forever_truncated: bool) -> (S3Store, Arc<Mutex<MockState>>) {
    spawn_mock_with(MockState {
        list_forever_truncated,
        ..Default::default()
    })
}

fn spawn_mock_with(state: MockState) -> (S3Store, Arc<Mutex<MockState>>) {
    spawn_mock_with_timeout(state, Duration::from_secs(5))
}

fn spawn_mock_with_timeout(
    state: MockState,
    timeout: Duration,
) -> (S3Store, Arc<Mutex<MockState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(state));
    let st = state.clone();
    std::thread::spawn(move || serve(st, listener));
    (store_at_with_timeout(addr, timeout), state)
}

/// A redirect target that records every connection. The S3 client must never
/// send it a request, whichever status or method the backend used to redirect.
fn spawn_canary() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            counter.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let _ = read_request(&mut reader);
            respond(&mut stream, "200 OK", &[], b"leaked");
        }
    });
    (addr, hits)
}

/// The backend (or an intermediary that can return its responses) controls
/// the 3xx status and Location, so following a redirect would let it make the
/// host issue requests to an internal address, ship a signed PUT body there,
/// and feed the internal response back as object data. Every operation must
/// fail on the 3xx and the redirect target must never be contacted.
#[test]
fn redirects_are_never_followed() {
    let (canary, canary_hits) = spawn_canary();
    for status in [
        "301 Moved Permanently",
        "302 Found",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        let (store, state) = spawn_mock_with(MockState {
            redirect: Some((status, format!("http://{canary}/b/exfiltrated"))),
            ..Default::default()
        });
        assert!(block(store.head("k")).is_err(), "{status} head");
        assert!(block(store.get("k")).is_err(), "{status} get");
        assert!(block(store.put("k", b"payload")).is_err(), "{status} put");
        assert!(block(store.delete("k")).is_err(), "{status} delete");
        assert!(block(store.list("k/")).is_err(), "{status} list");
        assert!(
            state.lock().unwrap().requests.len() >= 5,
            "{status}: the configured endpoint saw the requests"
        );
    }
    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "a redirect target was contacted"
    );
}

#[test]
fn put_transmits_the_signed_body_and_get_roundtrips() {
    let (store, state) = spawn_mock(false);
    let payload: Vec<u8> = (0u8..=255).cycle().take(37_001).collect();

    block(store.put("w/seg-1.seg", &payload)).unwrap();

    let st = state.lock().unwrap();
    let (method, _path, headers, wire_body) = st
        .requests
        .iter()
        .find(|(m, p, _, _)| m == "PUT" && p.starts_with("/b/w/seg-1.seg"))
        .expect("PUT must reach the mock");
    assert_eq!(method, "PUT");
    // On-the-wire body == original bytes, and matches the payload hash committed to in the signature --
    // before the fix this was 0 bytes (the signature said one thing, the wire carried another).
    assert_eq!(wire_body, &payload, "PUT body must be transmitted");
    let sha_header = headers
        .iter()
        .find(|(k, _)| k == "x-amz-content-sha256")
        .map(|(_, v)| v.as_str())
        .expect("payload-hash header signed");
    assert_eq!(sha_header, sha256_hex(&payload).as_str());
    let cl = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .map(|(_, v)| v.clone());
    assert_eq!(cl.as_deref(), Some(payload.len().to_string().as_str()));
    drop(st);

    // GET round trip: what the mock stored is what arrived on the wire.
    let obj = block(store.get("w/seg-1.seg"))
        .unwrap()
        .expect("object exists");
    assert_eq!(obj.body, payload);
}

#[test]
fn put_if_none_match_also_transmits_body() {
    let (store, state) = spawn_mock(false);
    block(store.put_if_none_match("once", b"hello")).unwrap();
    let st = state.lock().unwrap();
    let (_, _, headers, wire_body) = st
        .requests
        .iter()
        .find(|(m, p, _, _)| m == "PUT" && p == "/b/once")
        .unwrap();
    assert_eq!(wire_body, b"hello");
    assert!(headers
        .iter()
        .any(|(k, v)| k == "if-none-match" && v == "*"));
}

#[test]
fn empty_body_put_declares_content_length_zero() {
    // R2 returns 411 Length Required for an empty-body PUT without an
    // explicit Content-Length (of-sql self_check probe).
    let (store, state) = spawn_mock(false);
    block(store.put_if_none_match("probe", b"")).unwrap();
    block(store.put_if_none_match("probe2", b"abc")).unwrap();
    let st = state.lock().unwrap();
    let cl = |path: &str| -> Option<String> {
        st.requests
            .iter()
            .find(|(m, p, _, _)| m == "PUT" && p == path)
            .and_then(|(_, _, h, _)| h.iter().find(|(k, _)| k == "content-length"))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(cl("/b/probe").as_deref(), Some("0"));
    assert_eq!(cl("/b/probe2").as_deref(), Some("3"));
    // Signature unaffected: content-length is not a signed header.
    let (_, _, headers, _) = st
        .requests
        .iter()
        .find(|(m, p, _, _)| m == "PUT" && p == "/b/probe")
        .unwrap();
    let auth = headers.iter().find(|(k, _)| k == "authorization").unwrap();
    assert!(!auth.1.contains("content-length"));
    assert!(auth.1.contains("x-amz-content-sha256"));
}

#[test]
fn list_reports_truncation_instead_of_silent_prefix() {
    let (store, state) = spawn_mock(true);
    let page = block(store.list("k-")).unwrap();
    // The mock gives IsTruncated+token on every page -> after filling LIST_FETCH_BOUND=64 pages
    // it must truthfully report truncation, never return a "looks complete" short list.
    assert!(page.truncated, "bounded listing must surface truncation");
    assert_eq!(page.entries.len(), 64 * 2);
    assert_eq!(state.lock().unwrap().list_pages, 64);
}

#[test]
fn list_complete_page_is_not_truncated() {
    let (store, _state) = spawn_mock(false);
    block(store.put("w/a", b"1")).unwrap();
    block(store.put("w/b", b"2")).unwrap();
    let page = block(store.list("w/")).unwrap();
    assert!(!page.truncated);
    assert_eq!(page.entries.len(), 2);
    // The mock's fixed LastModified (2026-01-02T03:04:05Z) must reach
    // the caller parsed, not dropped: age-based sweeps (AE retention
    // of dt=_invalid objects) gate deletion on this field, and an
    // unparsed timestamp would silently exempt every S3 object from
    // ageing. 1767323045 = that instant's Unix seconds.
    let expected = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1767323045);
    for entry in &page.entries {
        assert_eq!(entry.last_modified, Some(expected), "{}", entry.key);
    }
}

#[test]
fn put_file_rejects_source_over_single_object_bound() {
    // RV-R8 #7: the default put_file is the whole-file buffering path -- an oversized file must be refused
    // at the stat stage, without allocating equivalent memory for it.
    let store = of_objstore::MemoryStore::new();
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.bin");
    let f = std::fs::File::create(&src).unwrap();
    f.set_len(of_objstore::MAX_PUT_FILE_BYTES + 1).unwrap(); // sparse
    let err = block(store.put_file("k/big", &src, false)).unwrap_err();
    match err {
        of_objstore::StoreError::Unavailable { retryable, reason } => {
            assert!(!retryable, "oversized put_file is a hard reject");
            assert!(reason.contains("MAX_PUT_FILE_BYTES"), "reason: {reason}");
        }
        other => panic!("expected Unavailable, got {other:?}"),
    }
    // A file within the limit goes through (control).
    let small = dir.path().join("small.bin");
    std::fs::write(&small, b"payload").unwrap();
    let out = block(store.put_file("k/ok", &small, false)).unwrap();
    assert_eq!(out.len, 7);
    assert_eq!(out.sha256, sha256_hex(b"payload"));
}

/// RV-R28 #3: `list_children` must send `delimiter=` on the wire and
/// fold `<CommonPrefixes>` into `common_prefixes` — WAL stem
/// discovery depends on this instead of a boundable flat list.
#[test]
fn list_children_sends_delimiter_and_folds_common_prefixes() {
    let (store, state) = spawn_mock(false);
    block(store.put("w/a/1", b"1")).unwrap();
    block(store.put("w/a/2", b"22")).unwrap();
    block(store.put("w/b/1", b"1")).unwrap();
    block(store.put("w/top", b"t")).unwrap();

    let page = block(store.list_children("w/", "/")).unwrap();
    assert!(!page.truncated);
    assert_eq!(
        page.common_prefixes,
        vec!["w/a/".to_string(), "w/b/".to_string()]
    );
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].key, "w/top");

    let st = state.lock().unwrap();
    let (_, path, _, _) = st
        .requests
        .iter()
        .find(|(m, p, _, _)| m == "GET" && p.contains("list-type=2"))
        .expect("list request must reach the mock");
    assert!(
        path.contains("delimiter="),
        "delimiter must be on the wire: {path}"
    );
}

/// RV-R28 #3: `list_after` must send `start-after=` and only return
/// keys strictly past the cursor — the GC sweep resumes there
/// instead of restarting at the head of a truncated page.
#[test]
fn list_after_sends_start_after_cursor() {
    let (store, state) = spawn_mock(false);
    block(store.put("w/a", b"1")).unwrap();
    block(store.put("w/b", b"2")).unwrap();
    block(store.put("w/c", b"3")).unwrap();

    let page = block(store.list_after("w/", Some("w/a"))).unwrap();
    let keys: Vec<String> = page.entries.iter().map(|e| e.key.clone()).collect();
    assert_eq!(keys, vec!["w/b".to_string(), "w/c".to_string()]);

    let st = state.lock().unwrap();
    let (_, path, _, _) = st
        .requests
        .iter()
        .find(|(m, p, _, _)| m == "GET" && p.contains("list-type=2"))
        .expect("list request must reach the mock");
    assert!(
        path.contains("start-after="),
        "start-after must be on the wire: {path}"
    );
}

/// Seeds `n` classes as `do/c{i:06}/placement` plus one data object each, so a
/// delimiter listing of `do/` yields exactly `n` common prefixes.
fn seed_classes(state: &Arc<Mutex<MockState>>, n: usize) {
    let mut st = state.lock().unwrap();
    for i in 0..n {
        st.objects
            .insert(format!("do/c{i:06}/placement"), b"{}".to_vec());
        st.objects
            .insert(format!("do/c{i:06}/1/snap-1.json"), b"x".to_vec());
    }
}

/// A complete listing keeps following continuation tokens past the bounded
/// listing's 64-page / 65,536-item cap and returns every item, where the
/// bounded `list_children` reports truncation at that cap.
#[test]
fn list_children_complete_pages_past_the_bounded_cap() {
    const CLASSES: usize = 70_000;
    let (store, state) = spawn_mock_with(MockState {
        list_page_size: Some(1000),
        ..Default::default()
    });
    seed_classes(&state, CLASSES);

    let bounded = block(store.list_children("do/", "/")).unwrap();
    assert!(bounded.truncated, "bounded listing must surface truncation");
    assert_eq!(bounded.common_prefixes.len(), 64 * 1000);

    state.lock().unwrap().list_pages = 0;
    let page = block(store.list_children_complete("do/", "/", 100_000)).unwrap();
    assert!(!page.truncated);
    assert_eq!(page.common_prefixes.len(), CLASSES);
    assert_eq!(page.common_prefixes[0], "do/c000000/");
    assert_eq!(
        page.common_prefixes[CLASSES - 1],
        format!("do/c{:06}/", CLASSES - 1)
    );
    assert!(page.entries.is_empty());
    assert_eq!(state.lock().unwrap().list_pages, CLASSES / 1000);
}

/// More than one page, exactly at the limit: complete. One past it: an
/// error, never a partial set.
#[test]
fn list_children_complete_errors_past_its_limit() {
    let (store, state) = spawn_mock_with(MockState {
        list_page_size: Some(2),
        ..Default::default()
    });
    seed_classes(&state, 5);

    let page = block(store.list_children_complete("do/", "/", 5)).unwrap();
    assert!(!page.truncated);
    assert_eq!(page.common_prefixes.len(), 5);
    assert_eq!(state.lock().unwrap().list_pages, 3);

    assert!(block(store.list_children_complete("do/", "/", 4)).is_err());
}

/// A backend that never stops answering "truncated" yields an error from the
/// complete listing instead of the items seen so far.
#[test]
fn list_children_complete_errors_on_endless_truncation() {
    let (store, _state) = spawn_mock(true);
    assert!(block(store.list_children_complete("k-", "/", 10)).is_err());
}

/// RV-R71: an S3 that always returns 503; returns the request counter.
fn spawn_always_503(retries: u32) -> (S3Store, Arc<Mutex<usize>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(Mutex::new(0usize));
    let c = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let _ = read_request(&mut reader);
            *c.lock().unwrap() += 1;
            respond(&mut stream, "503 Service Unavailable", &[], b"");
        }
    });
    let store = S3Store::new(S3StoreConfig {
        endpoint: format!("http://{addr}"),
        region: "auto".into(),
        bucket: "b".into(),
        access_key: "ak".into(),
        secret_key: SecretString::new("sk"),
        timeout: std::time::Duration::from_secs(5),
        conditional_writes: true,
        retries,
        prefix: String::new(),
    })
    .unwrap();
    (store, count)
}

#[test]
fn rv_r71_idempotent_get_retries_bounded_conditional_write_does_not() {
    let (store, count) = spawn_always_503(3);
    let r = block(async { Ok::<_, ()>(store.get("k").await) });
    assert!(r.unwrap().is_err());
    assert_eq!(
        *count.lock().unwrap(),
        3,
        "GET is retried exactly `retries` times"
    );

    *count.lock().unwrap() = 0;
    let r = block(async { Ok::<_, ()>(store.put_if_none_match("k2", b"x").await) });
    assert!(r.unwrap().is_err());
    assert_eq!(
        *count.lock().unwrap(),
        1,
        "conditional write must be single-shot"
    );

    *count.lock().unwrap() = 0;
    let r = block(async { Ok::<_, ()>(store.put_if_match("k3", "etag", b"x").await) });
    assert!(r.unwrap().is_err());
    assert_eq!(*count.lock().unwrap(), 1, "CAS must be single-shot");
}

/// 2026-11-15 regression: the sha256 returned by S3 `get_to_file` must be the sha256 of the downloaded content,
/// and match what `put_file` reported at upload. Before the fix the s3 backend fed
/// `hasher.finalize()` (the raw digest) into `sha256_hex` again -- returning
/// sha256(sha256(x)), which made of-sql restore always fail with "snapshot sha256
/// mismatch".
#[test]
fn get_to_file_sha256_matches_content_and_put_file_report() {
    let (store, _state) = spawn_mock(false);
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src.bin");
    let payload: Vec<u8> = (0u8..=255).cycle().take(100_003).collect();
    std::fs::write(&src, &payload).unwrap();

    let put = block(store.put_file("w/snap-0.snap", &src, true)).unwrap();
    assert_eq!(put.sha256, sha256_hex(&payload));

    let dst = dir.path().join("dst.bin");
    let got = block(store.get_to_file("w/snap-0.snap", &dst))
        .unwrap()
        .expect("object exists");
    assert_eq!(std::fs::read(&dst).unwrap(), payload);
    assert_eq!(got.len, payload.len() as u64);
    assert_eq!(
        got.sha256,
        sha256_hex(&payload),
        "sha must hash the content once"
    );
    assert_eq!(
        got.sha256, put.sha256,
        "put_file and get_to_file must agree"
    );
}

/// A snapshot larger than the in-memory PUT bound is streamed through the
/// multipart API: parts arrive in order, the completed object holds exactly the
/// source bytes, and the reported sha256 covers the whole content once.
#[test]
fn put_file_streams_large_sources_through_multipart() {
    let (store, state) = spawn_mock(false);
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.snap");
    // One full 16 MiB part plus a 3-byte tail.
    let payload: Vec<u8> = (0u8..=255).cycle().take(16 * 1024 * 1024 + 3).collect();
    std::fs::write(&src, &payload).unwrap();

    let put = block(store.put_file("w/snap-big.snap", &src, true)).unwrap();
    assert_eq!(put.len, payload.len() as u64);
    assert_eq!(put.sha256, sha256_hex(&payload));

    let st = state.lock().unwrap();
    // One create, two parts, one complete.
    let creates = st
        .requests
        .iter()
        .filter(|(m, p, _, _)| m == "POST" && p.contains("uploads"))
        .count();
    assert_eq!(creates, 1);
    let part_numbers: Vec<String> = st
        .requests
        .iter()
        .filter(|(m, _, _, _)| m == "PUT")
        .filter_map(|(_, p, _, _)| query_param(p.split('?').nth(1).unwrap_or(""), "partNumber"))
        .collect();
    assert_eq!(part_numbers, vec!["1", "2"]);
    assert_eq!(
        st.objects.get("w/snap-big.snap"),
        Some(&payload),
        "completed object must hold every byte"
    );
    assert!(
        st.aborted_uploads.is_empty(),
        "successful upload is not aborted"
    );
}

/// Some S3-compatible backends report a failed complete as HTTP 200 with an
/// `<Error>` body; that must map to its semantic error, not a stored object.
#[test]
fn put_file_multipart_maps_error_body_on_complete() {
    let (store, state) = spawn_mock_with(MockState {
        complete_error: true,
        ..Default::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.snap");
    std::fs::write(&src, vec![7u8; 9 * 1024 * 1024]).unwrap();

    let err = block(store.put_file("w/snap-big.snap", &src, true)).unwrap_err();
    assert!(
        matches!(err, of_objstore::StoreError::PreconditionFailed),
        "error body must map by code: {err:?}"
    );
    let st = state.lock().unwrap();
    assert_eq!(st.aborted_uploads, vec!["u1".to_string()]);
    assert!(st.objects.is_empty(), "a failed complete stores nothing");
}

/// Malformed or truncated XML in a 200 complete response is not a success,
/// even when the response also carries an ETag header: the body parse failure
/// means the backend's completion state cannot be trusted.
#[test]
fn put_file_multipart_rejects_malformed_complete_xml() {
    let (store, state) = spawn_mock_with(MockState {
        complete_malformed_xml: true,
        ..Default::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.snap");
    std::fs::write(&src, vec![7u8; 8 * 1024 * 1024 + 1]).unwrap();

    let err = block(store.put_file("w/snap-big.snap", &src, true)).unwrap_err();
    assert!(
        matches!(err, of_objstore::StoreError::Corrupt(_)),
        "malformed complete XML must be corrupt, not success: {err:?}"
    );
    assert!(
        err.to_string().contains("complete multipart xml"),
        "reason: {err}"
    );
    assert_eq!(
        state.lock().unwrap().aborted_uploads,
        vec!["u1".to_string()]
    );
}

/// A well-formed complete response without an ETag anywhere must fail closed;
/// returning `Ok("")` would let the caller record a commit it cannot identify.
#[test]
fn put_file_multipart_rejects_complete_without_etag() {
    let (store, state) = spawn_mock_with(MockState {
        complete_without_etag: true,
        ..Default::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.snap");
    std::fs::write(&src, vec![7u8; 8 * 1024 * 1024 + 1]).unwrap();

    let err = block(store.put_file("w/snap-big.snap", &src, true)).unwrap_err();
    assert!(
        matches!(err, of_objstore::StoreError::Corrupt(_)),
        "an ETag-less complete must be corrupt, not Ok(empty): {err:?}"
    );
    assert!(err.to_string().contains("has no etag"), "reason: {err}");
    assert_eq!(
        state.lock().unwrap().aborted_uploads,
        vec!["u1".to_string()]
    );
}

/// The narrow compatibility exception: a backend that legitimately sends no
/// XML document at all can still succeed when it provides a header ETag.
#[test]
fn put_file_multipart_accepts_empty_complete_body_with_header_etag() {
    let (store, state) = spawn_mock_with(MockState {
        complete_empty_body: true,
        ..Default::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.snap");
    let payload = vec![7u8; 8 * 1024 * 1024 + 1];
    std::fs::write(&src, &payload).unwrap();

    let out = block(store.put_file("w/snap-big.snap", &src, true)).unwrap();
    assert_eq!(out.etag, "final-u1");
    assert_eq!(out.len, payload.len() as u64);
    assert_eq!(
        state.lock().unwrap().objects.get("w/snap-big.snap"),
        Some(&payload)
    );
}

#[test]
fn put_file_multipart_enforces_if_none_match_on_complete() {
    let (store, state) = spawn_mock(false);
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.snap");
    let payload: Vec<u8> = (0u8..=255).cycle().take(9 * 1024 * 1024).collect();
    std::fs::write(&src, &payload).unwrap();
    block(store.put("w/snap-big.snap", b"existing")).unwrap();

    let err = block(store.put_file("w/snap-big.snap", &src, true)).unwrap_err();
    assert!(
        matches!(err, of_objstore::StoreError::PreconditionFailed),
        "conditional completion mismatch must surface as PreconditionFailed: {err:?}"
    );

    let st = state.lock().unwrap();
    let (_, complete_path, complete_headers, _) = st
        .requests
        .iter()
        .find(|(m, p, _, _)| m == "POST" && p.contains("uploadId="))
        .expect("complete must be attempted");
    assert!(complete_path.contains("uploadId="));
    assert!(
        complete_headers
            .iter()
            .any(|(k, v)| k == "if-none-match" && v == "*"),
        "complete must be conditional"
    );
    assert_eq!(st.aborted_uploads, vec!["u1".to_string()]);
    assert_eq!(
        st.objects.get("w/snap-big.snap").map(|v| v.as_slice()),
        Some(b"existing".as_slice()),
        "the losing upload must not replace the existing object"
    );
}

/// A snapshot download may legitimately take far longer than one HTTP request
/// timeout: the configured timeout bounds an idle read, while the size-scaled
/// overall budget is generous enough for sustained progress. With an ordinary
/// total-request timeout a large restore would fail once the body took longer
/// than `timeout`, even while bytes kept arriving.
#[test]
fn get_to_file_completes_when_download_exceeds_request_timeout() {
    let timeout = Duration::from_millis(500);
    let (store, _state) = spawn_mock_with_timeout(
        MockState {
            slow_body_chunk_delay: Some(Duration::from_millis(150)),
            ..Default::default()
        },
        timeout,
    );
    // One MiB spreads the size-scaled budget over several seconds at the
    // conservative throughput floor, so this slow but sustained transfer fits
    // even though it outlasts the per-request timeout.
    let payload: Vec<u8> = (0u8..=255).cycle().take(1024 * 1024).collect();
    block(store.put("w/slow.bin", &payload)).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("dst.bin");
    let started = Instant::now();
    let got = block(store.get_to_file("w/slow.bin", &dst))
        .unwrap()
        .expect("object exists");
    assert!(
        started.elapsed() > timeout * 2,
        "the download must really outlast the request timeout, took {:?}",
        started.elapsed()
    );
    assert_eq!(std::fs::read(&dst).unwrap(), payload);
    assert_eq!(got.len, payload.len() as u64);
    assert_eq!(got.sha256, sha256_hex(&payload));
}

/// A backend (or an intermediary) may stream the body chunked, without a
/// Content-Length. A sustained transfer must still be able to outlast the
/// two-slice floor: its budget grows with the bytes actually received.
#[test]
fn get_to_file_completes_unlengthed_download_that_exceeds_the_floor() {
    let timeout = Duration::from_millis(500);
    let (store, _state) = spawn_mock_with_timeout(
        MockState {
            slow_body_chunk_delay: Some(Duration::from_millis(150)),
            slow_body_omit_content_length: true,
            ..Default::default()
        },
        timeout,
    );
    let payload: Vec<u8> = (0u8..=255).cycle().take(1024 * 1024).collect();
    block(store.put("w/slow-no-len.bin", &payload)).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("dst.bin");
    let started = Instant::now();
    let got = block(store.get_to_file("w/slow-no-len.bin", &dst))
        .unwrap()
        .expect("object exists");
    assert!(
        started.elapsed() > timeout * 2,
        "the download must really outlast the two-slice floor, took {:?}",
        started.elapsed()
    );
    assert_eq!(std::fs::read(&dst).unwrap(), payload);
    assert_eq!(got.len, payload.len() as u64);
    assert_eq!(got.sha256, sha256_hex(&payload));
}

/// A backend can otherwise keep every individual read below the idle timeout
/// while dripping bytes forever. The overall deadline must stop that attempt
/// and remove the partial destination so a retried restore never consumes a
/// torn file or leaves unbounded bytes behind.
#[test]
fn get_to_file_overall_deadline_stops_byte_dripping_and_removes_partial() {
    let timeout = Duration::from_millis(200);
    let (store, _state) = spawn_mock_with_timeout(
        MockState {
            // Eight chunks at 150 ms each: every read is faster than the
            // 200 ms idle timeout, but the 1.2 s body far exceeds the
            // size-scaled budget for this small object (about 460 ms).
            slow_body_chunk_delay: Some(Duration::from_millis(150)),
            ..Default::default()
        },
        timeout,
    );
    let payload: Vec<u8> = (0u8..=255).cycle().take(16 * 1024).collect();
    block(store.put("w/drip.bin", &payload)).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("dst.bin");
    std::fs::write(&dst, b"preexisting").unwrap();
    let started = Instant::now();
    let err = block(store.get_to_file("w/drip.bin", &dst)).unwrap_err();
    match err {
        of_objstore::StoreError::Unavailable { retryable, reason } => {
            assert!(retryable, "overall timeout is retryable: {reason}");
            assert!(reason.contains("overall deadline"), "reason: {reason}");
        }
        other => panic!("expected overall deadline error, got {other:?}"),
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the drip must stop at the scaled deadline, took {:?}",
        started.elapsed()
    );
    assert!(
        !dst.exists(),
        "a failed streaming download must remove its partial destination"
    );
}

/// The fallback deadline applies when the backend declares no Content-Length
/// at all: an EOF-delimited response must not be able to drip forever either.
#[test]
fn get_to_file_overall_deadline_stops_unlengthed_byte_dripping() {
    let timeout = Duration::from_millis(200);
    let (store, _state) = spawn_mock_with_timeout(
        MockState {
            slow_body_chunk_delay: Some(Duration::from_millis(150)),
            slow_body_omit_content_length: true,
            ..Default::default()
        },
        timeout,
    );
    let payload: Vec<u8> = (0u8..=255).cycle().take(16 * 1024).collect();
    block(store.put("w/drip-no-len.bin", &payload)).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("dst.bin");
    let started = Instant::now();
    let err = block(store.get_to_file("w/drip-no-len.bin", &dst)).unwrap_err();
    match err {
        of_objstore::StoreError::Unavailable { retryable, reason } => {
            assert!(retryable, "overall timeout is retryable: {reason}");
            assert!(reason.contains("overall deadline"), "reason: {reason}");
        }
        other => panic!("expected overall deadline error, got {other:?}"),
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the unlengthed drip must stop at the fallback deadline, took {:?}",
        started.elapsed()
    );
    assert!(
        !dst.exists(),
        "a failed unlengthed download must remove its partial destination"
    );
}

/// A body that ends before its declared Content-Length is a failed download,
/// and the partial destination must not remain for a later restore attempt.
#[test]
fn get_to_file_short_body_removes_partial_destination() {
    let (store, state) = spawn_mock(false);
    let payload: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    block(store.put("w/short.bin", &payload)).unwrap();
    state.lock().unwrap().get_declared_content_length = Some((payload.len() * 2) as u64);

    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("dst.bin");
    std::fs::write(&dst, b"preexisting").unwrap();
    let err = block(store.get_to_file("w/short.bin", &dst)).unwrap_err();
    assert!(
        matches!(
            err,
            of_objstore::StoreError::Unavailable {
                retryable: true,
                ..
            } | of_objstore::StoreError::Corrupt(_)
        ),
        "a short body must fail the download: {err:?}"
    );
    assert!(
        !dst.exists(),
        "a failed length validation must remove the partial destination"
    );
}

/// CompleteMultipartUpload can outlive the regular request timeout while the
/// backend finalizes a large object. When the client times out after the
/// backend already committed the object, `put_file` must HEAD the key and
/// report success instead of aborting a completed upload.
#[test]
fn put_file_multipart_heads_object_after_complete_timeout() {
    let timeout = COMPLETE_TIMEOUT_TEST;
    let (store, state) = spawn_mock_with_timeout(
        MockState {
            md5_etags: true,
            slow_complete: Some(SLOW_COMPLETE),
            ..Default::default()
        },
        timeout,
    );
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.snap");
    let payload: Vec<u8> = (0u8..=255).cycle().take(9 * 1024 * 1024).collect();
    std::fs::write(&src, &payload).unwrap();

    let out = block(store.put_file("w/snap-big.snap", &src, true)).unwrap();
    assert_eq!(out.len, payload.len() as u64);
    assert_eq!(out.sha256, sha256_hex(&payload));

    let st = state.lock().unwrap();
    assert!(
        st.aborted_uploads.is_empty(),
        "a completed upload must not be aborted after the client timed out"
    );
    assert_eq!(
        st.objects.get("w/snap-big.snap"),
        Some(&payload),
        "the committed object must survive"
    );
    assert!(
        st.requests
            .iter()
            .any(|(m, p, _, _)| m == "HEAD" && p.starts_with("/b/w/snap-big.snap")),
        "a timed-out complete must be verified with HEAD"
    );
}

/// After a complete timeout, HEAD only proves the object is ours when it has
/// the same size AND the composite ETag of the part ETags we uploaded. A
/// backend that answers HEAD with that proof lets the upload report success.
#[test]
fn put_file_multipart_accepts_head_proving_composite_etag() {
    let timeout = COMPLETE_TIMEOUT_TEST;
    let (store, state) = spawn_mock_with_timeout(
        MockState {
            md5_etags: true,
            slow_complete: Some(SLOW_COMPLETE),
            ..Default::default()
        },
        timeout,
    );
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.snap");
    let payload: Vec<u8> = (0u8..=255).cycle().take(9 * 1024 * 1024).collect();
    std::fs::write(&src, &payload).unwrap();

    let out = block(store.put_file("w/snap-big.snap", &src, true)).unwrap();
    assert_eq!(out.len, payload.len() as u64);
    assert_eq!(out.sha256, sha256_hex(&payload));

    // One 9 MiB part: etag = md5(md5(part)) "-1".
    let part_md5 = format!("{:x}", md5::compute(&payload));
    let expected = format!("{:x}-1", md5::compute(hex::decode(&part_md5).unwrap()));
    assert_eq!(
        out.etag, expected,
        "the reported etag must be the one proven by HEAD"
    );

    let st = state.lock().unwrap();
    assert!(
        st.aborted_uploads.is_empty(),
        "a proven upload must not be aborted"
    );
    assert_eq!(st.objects.get("w/snap-big.snap"), Some(&payload));
}

/// A same-sized object at the key is not proof that our conditional create
/// won: another writer's identical-length object has a different ETag, and
/// reporting `Ok` would let a CAS caller believe it won the create.
#[test]
fn put_file_multipart_rejects_head_with_foreign_etag() {
    let timeout = COMPLETE_TIMEOUT_TEST;
    let (store, state) = spawn_mock_with_timeout(
        MockState {
            md5_etags: true,
            slow_complete: Some(SLOW_COMPLETE),
            // A competing writer's same-sized object now sits at the key.
            head_etag_override: Some(format!("{:x}-1", md5::compute(b"someone else"))),
            ..Default::default()
        },
        timeout,
    );
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.snap");
    let payload: Vec<u8> = (0u8..=255).cycle().take(9 * 1024 * 1024).collect();
    std::fs::write(&src, &payload).unwrap();

    let err = block(store.put_file("w/snap-big.snap", &src, true)).unwrap_err();
    assert!(
        matches!(
            err,
            of_objstore::StoreError::Unavailable {
                retryable: true,
                ..
            }
        ),
        "a foreign same-sized object must fail closed, not report success: {err:?}"
    );
    let st = state.lock().unwrap();
    assert!(
        st.requests
            .iter()
            .any(|(m, p, _, _)| m == "HEAD" && p.starts_with("/b/w/snap-big.snap")),
        "the timeout recovery must consult HEAD before failing"
    );
}

/// Part ETags that are not plain MD5s cannot be folded into the composite
/// ETag, so ownership of a same-sized object cannot be proven: fail closed.
#[test]
fn put_file_multipart_rejects_unprovable_part_etags() {
    let timeout = COMPLETE_TIMEOUT_TEST;
    let (store, state) = spawn_mock_with_timeout(
        MockState {
            // Opaque `part-N` ETags, and HEAD reports the etag the complete
            // would have returned, so only the missing proof can fail this.
            md5_etags: false,
            slow_complete: Some(SLOW_COMPLETE),
            ..Default::default()
        },
        timeout,
    );
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("big.snap");
    let payload: Vec<u8> = (0u8..=255).cycle().take(9 * 1024 * 1024).collect();
    std::fs::write(&src, &payload).unwrap();

    let err = block(store.put_file("w/snap-big.snap", &src, true)).unwrap_err();
    assert!(
        matches!(
            err,
            of_objstore::StoreError::Unavailable {
                retryable: true,
                ..
            }
        ),
        "unprovable part ETags must fail closed: {err:?}"
    );
    let st = state.lock().unwrap();
    assert!(
        st.requests
            .iter()
            .any(|(m, p, _, _)| m == "HEAD" && p.starts_with("/b/w/snap-big.snap")),
        "the timeout recovery must consult HEAD before failing"
    );
    assert_eq!(
        st.objects.get("w/snap-big.snap"),
        Some(&payload),
        "the mock committed the bytes; the client still must not claim them"
    );
}

/// Regression for the ranged-read audit finding: a backend that answers a
/// ranged GET with 200 and the whole object must not leak the whole body to
/// the caller -- `get_range` returns exactly `[start, start+len)`, cut while
/// streaming, plus the short tail past the end. The default mock ignores
/// `Range`, which is the backend behavior under test.
#[test]
fn get_range_slices_whole_object_when_backend_ignores_range() {
    let (store, state) = spawn_mock(false);
    let payload: Vec<u8> = (0u8..100).collect();
    block(store.put("w/data.bin", &payload)).unwrap();

    let slice = block(store.get_range("w/data.bin", 10, 5))
        .unwrap()
        .expect("object exists");
    assert_eq!(slice.as_slice(), &payload[10..15]);

    // The Range header really went on the wire.
    let st = state.lock().unwrap();
    assert!(
        st.requests.iter().any(|(m, p, h, _)| {
            m == "GET"
                && p.starts_with("/b/w/data.bin")
                && h.iter().any(|(k, v)| k == "range" && v == "bytes=10-14")
        }),
        "ranged GET must carry bytes=10-14"
    );
    drop(st);

    // A range reaching past the end returns the short tail, never the whole
    // object and never an error.
    let tail = block(store.get_range("w/data.bin", 95, 50))
        .unwrap()
        .expect("object exists");
    assert_eq!(tail.as_slice(), &payload[95..]);

    // A range starting past the end is the empty tail.
    let past = block(store.get_range("w/data.bin", 200, 50))
        .unwrap()
        .expect("object exists");
    assert!(past.is_empty());

    // Zero-length reads distinguish missing from empty-result.
    assert_eq!(
        block(store.get_range("w/data.bin", 5, 0)).unwrap(),
        Some(Vec::new())
    );
    assert_eq!(block(store.get_range("w/missing", 0, 0)).unwrap(), None);

    // Missing objects stay missing on the ordinary path too.
    assert_eq!(block(store.get_range("w/missing", 0, 5)).unwrap(), None);
}

/// The 206 path: the body already starts at `start`, so it must not be
/// sliced a second time, and a 416 (range past the end) is the empty tail.
#[test]
fn get_range_honors_206_and_416() {
    let (store, _state) = spawn_mock_with(MockState {
        honor_range: true,
        ..Default::default()
    });
    let payload: Vec<u8> = (0u8..100).collect();
    block(store.put("w/data.bin", &payload)).unwrap();

    let slice = block(store.get_range("w/data.bin", 10, 5))
        .unwrap()
        .expect("object exists");
    assert_eq!(slice.as_slice(), &payload[10..15]);

    let tail = block(store.get_range("w/data.bin", 95, 50))
        .unwrap()
        .expect("object exists");
    assert_eq!(tail.as_slice(), &payload[95..]);

    let past = block(store.get_range("w/data.bin", 200, 5))
        .unwrap()
        .expect("object exists");
    assert!(past.is_empty(), "416 is the empty tail, not an error");

    assert_eq!(block(store.get_range("w/missing", 0, 5)).unwrap(), None);
}

/// A 206 whose declared Content-Length exceeds the requested range is a
/// backend contract violation: refused from the header, before any body
/// bytes are buffered.
#[test]
fn get_range_rejects_206_declaring_more_than_requested() {
    let (store, state) = spawn_mock_with(MockState {
        honor_range: true,
        ..Default::default()
    });
    block(store.put("w/data.bin", &[7u8; 100])).unwrap();
    // The 206 slice is 5 bytes, but the backend declares 999.
    state.lock().unwrap().get_declared_content_length = Some(999);

    let err = block(store.get_range("w/data.bin", 10, 5)).unwrap_err();
    match err {
        of_objstore::StoreError::Unavailable { retryable, reason } => {
            assert!(!retryable, "oversized range body is a hard reject");
            assert!(reason.contains("range body too large"), "reason: {reason}");
        }
        other => panic!("expected Unavailable, got {other:?}"),
    }
}

/// A range wider than the in-memory object bound is refused before any
/// request reaches the backend -- no allocation is authorized by it.
#[test]
fn get_range_refuses_len_over_cap_before_any_request() {
    let (store, state) = spawn_mock(false);
    block(store.put("w/data.bin", b"data")).unwrap();
    let before = state.lock().unwrap().requests.len();

    let err = block(store.get_range("w/data.bin", 0, MAX_BUFFERED_OBJECT_BYTES + 1)).unwrap_err();
    match err {
        of_objstore::StoreError::Unavailable { retryable, reason } => {
            assert!(!retryable, "oversized range request is a hard reject");
            assert!(reason.contains("range too large"), "reason: {reason}");
        }
        other => panic!("expected Unavailable, got {other:?}"),
    }
    assert_eq!(
        state.lock().unwrap().requests.len(),
        before,
        "refusal must happen before any request is sent"
    );
}

/// `get` refuses a declared Content-Length over the object bound from the
/// header, without buffering the body (the stored body here is tiny, so only
/// the precheck can produce this hard reject).
#[test]
fn get_refuses_declared_content_length_over_cap() {
    let (store, state) = spawn_mock(false);
    block(store.put("w/data.bin", b"tiny")).unwrap();
    state.lock().unwrap().get_declared_content_length = Some(MAX_BUFFERED_OBJECT_BYTES + 1);

    let err = block(store.get("w/data.bin")).unwrap_err();
    match err {
        of_objstore::StoreError::Unavailable { retryable, reason } => {
            assert!(!retryable, "oversized get body is a hard reject");
            assert!(reason.contains("body too large"), "reason: {reason}");
        }
        other => panic!("expected Unavailable, got {other:?}"),
    }
}

/// A list page whose declared Content-Length exceeds the XML cap is refused
/// from the header, before the body is buffered or parsed.
#[test]
fn list_refuses_declared_content_length_over_cap() {
    let (store, state) = spawn_mock(false);
    block(store.put("w/a", b"1")).unwrap();
    state.lock().unwrap().list_declared_content_length = Some(MAX_XML_BYTES_FOR_TEST + 1);

    let err = block(store.list("w/")).unwrap_err();
    match err {
        of_objstore::StoreError::Unavailable { retryable, reason } => {
            assert!(!retryable, "oversized list body is a hard reject");
            assert!(reason.contains("list body too large"), "reason: {reason}");
        }
        other => panic!("expected Unavailable, got {other:?}"),
    }
}
