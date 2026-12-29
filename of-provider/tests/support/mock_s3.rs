//! Shared mock S3 server for multipart tests.

use of_provider::r2::s3::{S3Config, S3R2Provider, SecretString};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

fn part_md5(b: &[u8]) -> String {
    format!("{:x}", md5::compute(b))
}

type RequestLog = Vec<(String, String, Vec<(String, String)>)>;

#[derive(Default)]
pub struct MockMp {
    /// physical key → (of headers captured at create, etag, body).
    objects: HashMapCompat,
    /// uploadId → staging.
    uploads: BTreeMap<String, MockUpload>,
    next: usize,
    pub embedded_error: Option<String>,
    pub drop_next_complete: Option<bool>,
    pub complete_fault: Option<(CompleteFault, bool)>,
    pub drop_next_part: bool,
    pub drop_next_head: bool,
    pub log: RequestLog,
}

/// Complete-response fault modes the mock can inject (W5-r3).
#[derive(Clone, Copy, Debug)]
pub enum CompleteFault {
    /// 500 + `<Error><Code>InternalError</Code></Error>`.
    Status500,
    /// 200 + embedded `<Error><Code>InternalError</Code></Error>`.
    EmbeddedInternal,
    /// 200 + non-XML garbage body.
    GarbageXml,
    /// 200 + `<CompleteMultipartUploadResult><ETag></ETag>…`.
    EmptyEtag,
    /// 403 + `<Error><Code>AccessDenied</Code>…` — credential failure.
    AccessDenied,
    /// 400 + `<Error><Code>InvalidPart</Code>…` — rejected part list.
    InvalidPart,
}
type HashMapCompat = BTreeMap<String, (Vec<(String, String)>, String, Vec<u8>)>;

pub struct MockUpload {
    key: String,
    meta: Vec<(String, String)>,
    parts: BTreeMap<i32, (String, Vec<u8>)>,
}

fn read_req(reader: &mut BufReader<impl Read>) -> (String, String, Vec<(String, String)>, Vec<u8>) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut it = line.split_whitespace();
    let method = it.next().unwrap().to_string();
    let path = it.next().unwrap().to_string();
    let mut headers = Vec::new();
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).unwrap();
        let h = h.trim();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap_or(0);
            }
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).unwrap();
    (method, path, headers, body)
}

fn respond(s: &mut impl Write, status: &str, headers: &[(&str, &str)], body: &[u8]) {
    let declared = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| body.len().to_string());
    let mut out =
        format!("HTTP/1.1 {status}\r\ncontent-length: {declared}\r\nconnection: close\r\n");
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("content-length") {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    s.write_all(out.as_bytes()).unwrap();
    s.write_all(body).unwrap();
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&value[i + 1..i + 3], 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query(path: &str) -> BTreeMap<String, String> {
    path.split_once('?')
        .map(|(_, q)| {
            q.split('&')
                .filter_map(|kv| {
                    kv.split_once('=')
                        .map(|(k, v)| (percent_decode(k), percent_decode(v)))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn physical(path: &str) -> String {
    path.split('?')
        .next()
        .unwrap()
        .trim_start_matches('/')
        .split_once('/')
        .map(|(_, rest)| rest.to_string())
        .unwrap_or_default()
}

/// Mock S3 honoring the multipart API surface the provider uses.
pub fn mock_s3() -> (std::net::SocketAddr, Arc<Mutex<MockMp>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(MockMp::default()));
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
                let (method, path, headers, body) = read_req(&mut reader);
                let q = query(&path);
                let key = physical(&path);
                let mut g = st.lock().unwrap();
                g.log.push((method.clone(), path.clone(), headers.clone()));
                if method == "POST" && q.contains_key("uploads") {
                    g.next += 1;
                    let id = format!("mu-{}", g.next);
                    let meta = headers
                        .iter()
                        .filter(|(k, _)| k.starts_with("x-amz-meta-of-"))
                        .cloned()
                        .collect();
                    g.uploads.insert(
                        id.clone(),
                        MockUpload {
                            key,
                            meta,
                            parts: BTreeMap::new(),
                        },
                    );
                    let xml = format!(
                        "<InitiateMultipartUploadResult><UploadId>{id}</UploadId></InitiateMultipartUploadResult>"
                    );
                    respond(&mut stream, "200 OK", &[], xml.as_bytes());
                    return;
                }
                if let Some(upload_id) = q.get("uploadId").cloned() {
                    match (method.as_str(), q.contains_key("partNumber")) {
                        ("PUT", true) => {
                            if g.drop_next_part {
                                g.drop_next_part = false;
                                return; // connection drop
                            }
                            let n: i32 = q["partNumber"].parse().unwrap();
                            match g.uploads.get_mut(&upload_id) {
                                Some(u) if u.key == key => {
                                    let etag = part_md5(&body);
                                    u.parts.insert(n, (etag.clone(), body));
                                    respond(
                                        &mut stream,
                                        "200 OK",
                                        &[("etag", &format!("\"{etag}\""))],
                                        &[],
                                    );
                                }
                                _ => respond(
                                    &mut stream,
                                    "404 Not Found",
                                    &[],
                                    b"<Error><Code>NoSuchUpload</Code></Error>",
                                ),
                            }
                        }
                        ("GET", false) => match g.uploads.get(&upload_id) {
                            Some(u) => {
                                let mut xml =
                                    "<ListPartsResult><IsTruncated>false</IsTruncated>".to_string();
                                for (n, (etag, bytes)) in &u.parts {
                                    xml.push_str(&format!(
                                        "<Part><PartNumber>{n}</PartNumber><ETag>{etag}</ETag><Size>{}</Size></Part>",
                                        bytes.len()
                                    ));
                                }
                                xml.push_str("</ListPartsResult>");
                                respond(&mut stream, "200 OK", &[], xml.as_bytes());
                            }
                            None => respond(
                                &mut stream,
                                "404 Not Found",
                                &[],
                                b"<Error><Code>NoSuchUpload</Code></Error>",
                            ),
                        },
                        ("POST", false) => {
                            if let Some(commit) = g.drop_next_complete.take() {
                                if commit {
                                    commit_upload(&mut g, &upload_id, &key, &body);
                                }
                                return; // connection drop — ambiguous
                            }
                            if let Some(code) = g.embedded_error.take() {
                                let xml = format!("<Error><Code>{code}</Code></Error>");
                                respond(&mut stream, "200 OK", &[], xml.as_bytes());
                                return;
                            }
                            if let Some((fault, commit)) = g.complete_fault.take() {
                                if commit {
                                    commit_upload(&mut g, &upload_id, &key, &body);
                                }
                                match fault {
                                    CompleteFault::Status500 => respond(
                                        &mut stream,
                                        "500 Internal Server Error",
                                        &[],
                                        b"<Error><Code>InternalError</Code></Error>",
                                    ),
                                    CompleteFault::EmbeddedInternal => respond(
                                        &mut stream,
                                        "200 OK",
                                        &[],
                                        b"<Error><Code>InternalError</Code></Error>",
                                    ),
                                    CompleteFault::GarbageXml => respond(
                                        &mut stream,
                                        "200 OK",
                                        &[],
                                        b"this is not valid xml <<<",
                                    ),
                                    CompleteFault::EmptyEtag => respond(
                                        &mut stream,
                                        "200 OK",
                                        &[],
                                        b"<CompleteMultipartUploadResult><ETag></ETag></CompleteMultipartUploadResult>",
                                    ),
                                    CompleteFault::AccessDenied => respond(
                                        &mut stream,
                                        "403 Forbidden",
                                        &[],
                                        b"<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>",
                                    ),
                                    CompleteFault::InvalidPart => respond(
                                        &mut stream,
                                        "400 Bad Request",
                                        &[],
                                        b"<Error><Code>InvalidPart</Code><Message>bad part</Message></Error>",
                                    ),
                                }
                                return;
                            }
                            if g.uploads.get(&upload_id).map(|u| &u.key) != Some(&key) {
                                respond(
                                    &mut stream,
                                    "404 Not Found",
                                    &[],
                                    b"<Error><Code>NoSuchUpload</Code></Error>",
                                );
                                return;
                            }
                            let etag = commit_upload(&mut g, &upload_id, &key, &body);
                            let xml = format!(
                                "<CompleteMultipartUploadResult><ETag>\"{etag}\"</ETag></CompleteMultipartUploadResult>"
                            );
                            respond(&mut stream, "200 OK", &[], xml.as_bytes());
                        }
                        ("DELETE", false) => {
                            if g.uploads.remove(&upload_id).is_some() {
                                respond(&mut stream, "204 No Content", &[], &[]);
                            } else {
                                respond(
                                    &mut stream,
                                    "404 Not Found",
                                    &[],
                                    b"<Error><Code>NoSuchUpload</Code></Error>",
                                );
                            }
                        }
                        _ => respond(&mut stream, "400 Bad Request", &[], &[]),
                    }
                    return;
                }
                match method.as_str() {
                    "HEAD" if g.drop_next_head => {
                        g.drop_next_head = false;
                    }
                    "HEAD" => match g.objects.get(&key) {
                        Some((meta, etag, body)) => {
                            let mut hs: Vec<(String, String)> = meta.clone();
                            hs.push(("etag".into(), format!("\"{etag}\"")));
                            hs.push(("content-length".into(), body.len().to_string()));
                            let pairs: Vec<(&str, &str)> =
                                hs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                            respond(&mut stream, "200 OK", &pairs, &[]);
                        }
                        None => respond(&mut stream, "404 Not Found", &[], &[]),
                    },
                    "GET" if q.get("list-type").map(String::as_str) == Some("2") => {
                        let prefix = q.get("prefix").cloned().unwrap_or_default();
                        let mut xml =
                            String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                        let now = chrono::Utc::now().to_rfc3339();
                        for (k, (_, etag, _)) in &g.objects {
                            if k.starts_with(&prefix) {
                                xml.push_str(&format!(
                                    "<Contents><Key>{k}</Key><ETag>\"{etag}\"</ETag><LastModified>{now}</LastModified></Contents>"
                                ));
                            }
                        }
                        xml.push_str("</ListBucketResult>");
                        respond(&mut stream, "200 OK", &[], xml.as_bytes());
                    }
                    "GET" => match g.objects.get(&key) {
                        Some((meta, etag, body)) => {
                            let mut hs: Vec<(String, String)> = meta.clone();
                            hs.push(("etag".into(), format!("\"{etag}\"")));
                            let pairs: Vec<(&str, &str)> =
                                hs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                            respond(&mut stream, "200 OK", &pairs, body);
                        }
                        None => respond(&mut stream, "404 Not Found", &[], &[]),
                    },
                    "PUT" => {
                        if let Some(expected) = headers
                            .iter()
                            .find(|(k, _)| k == "if-match")
                            .map(|(_, v)| v.trim_matches('"').to_string())
                        {
                            let current = g.objects.get(&key).map(|(_, etag, _)| etag.clone());
                            if current.as_deref() != Some(expected.as_str()) {
                                respond(&mut stream, "412 Precondition Failed", &[], &[]);
                                return;
                            }
                        }
                        let meta = headers
                            .iter()
                            .filter(|(k, _)| k.starts_with("x-amz-meta-of-"))
                            .cloned()
                            .collect();
                        let etag = part_md5(&body);
                        g.objects.insert(key.clone(), (meta, etag.clone(), body));
                        respond(
                            &mut stream,
                            "200 OK",
                            &[("etag", &format!("\"{etag}\""))],
                            &[],
                        );
                    }
                    "DELETE" => {
                        g.objects.remove(&key);
                        respond(&mut stream, "204 No Content", &[], &[]);
                    }
                    _ => respond(&mut stream, "405 Method Not Allowed", &[], &[]),
                }
            });
        }
    });
    (addr, state)
}

/// S3 CompleteMultipartUpload: concat listed parts into the object,
/// composite etag `md5(concat(md5s))-N`, headers from create.
fn commit_upload(g: &mut MockMp, upload_id: &str, key: &str, xml: &[u8]) -> String {
    let mut upload = g.uploads.remove(upload_id).expect("upload exists");
    let text = String::from_utf8_lossy(xml);
    let mut md5s = Vec::new();
    let mut body = Vec::new();
    for seg in text.split("<Part>").skip(1) {
        let num: i32 = seg
            .split("<PartNumber>")
            .nth(1)
            .and_then(|s| s.split("</PartNumber>").next())
            .unwrap()
            .parse()
            .unwrap();
        let (etag, bytes) = upload.parts.remove(&num).expect("part stored");
        md5s.extend_from_slice(&md5::compute(&bytes).0);
        body.extend_from_slice(&bytes);
        let _ = etag;
    }
    let etag = format!(
        "{:x}-{}",
        md5::compute(&md5s),
        text.matches("<Part>").count()
    );
    g.objects
        .insert(key.to_string(), (upload.meta.clone(), etag.clone(), body));
    etag
}

pub fn s3_provider(addr: std::net::SocketAddr) -> S3R2Provider {
    s3_provider_with_ttl(addr, 60_000)
}

pub fn s3_provider_with_ttl(addr: std::net::SocketAddr, ttl_ms: i64) -> S3R2Provider {
    S3R2Provider::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "auto".to_string(),
        bucket: "b".to_string(),
        access_key: "ak".to_string(),
        secret_key: SecretString::new("sk".to_string()),
        timeout: std::time::Duration::from_secs(10),
        max_object_bytes: 64 * 1024 * 1024,
        conditional_writes: true,
        multipart_ttl_ms: ttl_ms,
    })
    .unwrap()
}
