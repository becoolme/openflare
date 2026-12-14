//! S3-compatible object store: shares the [`crate::sigv4`] signing, path-style addressing,
//! If-Match / If-None-Match conditional writes, ListObjectsV2 with bounded pagination.
//! `put_file` streams files above a small threshold through CreateMultipartUpload /
//! UploadPart / CompleteMultipartUpload (conditional completion for CAS), so a snapshot
//! upload never buffers the whole object. `get_to_file` streams the body with a per-read
//! idle timeout plus an overall deadline scaled by the declared Content-Length
//! (or, without one, by the bytes received so far), so restoring a snapshot is not capped at one per-request timeout but also
//! cannot drip bytes forever.
//!
//! Compatibility (section 12 unproven item): S3 conditional-write semantics differ across backends (R2/MinIO/newer AWS);
//! when `conditional_writes=false`, CAS calls return
//! `Unavailable{retryable:false}` directly -- fail closed, never degrade to a non-atomic write.

use super::{
    sigv4::{sha256_hex, uri_escape, SecretString, SignedRequest, Signer},
    FileGetOutcome, ListEntry, ListPage, ObjectMeta, ObjectStore, StoreError, StoredObject,
};
use crate::xml::from_str_bounded as xml_from_str;
use reqwest::Client;
use serde::Deserialize;
use std::time::{Duration, Instant};

/// S3 store configuration.
#[derive(Clone)]
pub struct S3StoreConfig {
    /// Base endpoint, e.g. `https://s3.internal:9000` (no path).
    pub endpoint: String,
    /// Signing region.
    pub region: String,
    /// Physical bucket.
    pub bucket: String,
    /// Access key id.
    pub access_key: String,
    /// Secret access key.
    pub secret_key: SecretString,
    /// Per-request timeout for ordinary (non-streaming) calls. A streaming
    /// download applies it per read and also has an overall deadline scaled by
    /// the declared Content-Length, so a large snapshot may take
    /// longer than this while a stalled or byte-dripping body remains bounded.
    pub timeout: Duration,
    /// The backend supports S3 conditional-write headers; `false` -> CAS fails closed.
    pub conditional_writes: bool,
    /// Retry count for idempotent operations (GET/HEAD/list/delete).
    pub retries: u32,
    /// Optional key prefix (isolates deployments sharing a bucket).
    pub prefix: String,
}

impl std::fmt::Debug for S3StoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3StoreConfig")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("access_key", &self.access_key)
            .field("timeout", &self.timeout)
            .field("conditional_writes", &self.conditional_writes)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

/// S3 store.
pub struct S3Store {
    client: Client,
    signer: Signer,
    cfg: S3StoreConfig,
}

impl std::fmt::Debug for S3Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Store").field("cfg", &self.cfg).finish()
    }
}

// RV-R8 #7: the cap on the bounded listing (`list`, `list_after`, `list_children`) is only a resource guardrail --
// when hit, the caller is told explicitly via `ListPage.truncated`, and tail keys are never silently dropped.
// 64 pages x 1000 keys covers a reasonable size for a single class/db. Callers that need the whole set use
// `list_children_complete`, which keeps paging up to its own caller-chosen limit and errors past it.
const LIST_FETCH_BOUND: usize = 64;
const LIST_KEY_BOUND: usize = 65_536;
/// Items requested per ListObjectsV2 page.
const LIST_PAGE_KEYS: usize = 1000;

/// Pagination bounds for one `list_v2` walk.
#[derive(Clone, Copy)]
struct ListBounds {
    /// Maximum ListObjectsV2 requests.
    fetches: usize,
    /// Stop once this many items (entries + common prefixes) were collected.
    items: usize,
}

impl ListBounds {
    /// The historical bounded listing (reports `truncated` when hit).
    const BOUNDED: Self = Self {
        fetches: LIST_FETCH_BOUND,
        items: LIST_KEY_BOUND,
    };

    /// Bounds for a complete listing of at most `max_items` items. The item
    /// bound is one past the limit so that "exactly `max_items` and done" is
    /// distinguishable from "more than `max_items`". Every non-final page
    /// makes progress of at least one item in practice, so the fetch bound
    /// only exists to stop a backend that keeps answering empty truncated
    /// pages.
    fn complete(max_items: usize) -> Self {
        Self {
            fetches: max_items.saturating_add(LIST_FETCH_BOUND),
            items: max_items.saturating_add(1),
        }
    }
}
/// Cap on one S3 XML response body (a ListObjectsV2 page, a multipart
/// initiate/complete answer). A list page holds at most [`LIST_PAGE_KEYS`]
/// keys (at most 1024 bytes each by `validate_key`) plus per-entry XML
/// overhead, so 16 MiB is generous headroom while still refusing a backend
/// that streams an unbounded XML body into memory.
const MAX_XML_BYTES: u64 = 16 * 1024 * 1024;
/// Files at or below this size are uploaded with one buffered PUT (a single
/// round trip, at most this much memory). Larger files stream through the
/// multipart API in bounded part-sized chunks, so the memory ceiling does not
/// scale with the object size -- snapshots may be as large as a database grows.
const MULTIPART_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;
/// Part size for multipart uploads. S3 requires at least 5 MiB for every part
/// except the last; the size also grows with the object so that a single
/// upload never exceeds the 10,000-part limit.
const MULTIPART_PART_BYTES: u64 = 16 * 1024 * 1024;
/// S3 caps one multipart upload at 10,000 parts.
const MULTIPART_MAX_PARTS: u64 = 10_000;
/// CompleteMultipartUpload is not bounded by the ordinary per-request timeout:
/// a backend finalizing a multi-GiB object can legitimately keep the connection
/// open longer than that. It gets this multiple of the configured timeout.
const COMPLETE_TIMEOUT_FACTOR: u32 = 6;
/// Conservative sustained-throughput floor used to scale one streaming
/// download's overall deadline by its declared size. 256 KiB/s is far below a
/// healthy object-store path (and below a slow cross-region link), so
/// legitimate large snapshots retain a generous budget -- a restore that
/// times out restarts from byte zero, so a too-tight floor would never
/// finish -- while a byte-at-a-time backend cannot reset the per-read idle
/// timeout forever.
const DOWNLOAD_MIN_BYTES_PER_SEC: u64 = 256 * 1024;
/// Part size that keeps `len` within the S3 part-count limit while never going
/// below [`MULTIPART_PART_BYTES`]. Rounded up to whole MiB.
fn multipart_part_size(len: u64) -> u64 {
    let by_cap = len.div_ceil(MULTIPART_MAX_PARTS).max(MULTIPART_PART_BYTES);
    by_cap.div_ceil(1024 * 1024) * 1024 * 1024
}

/// Composite multipart ETag of an upload, computed from the part ETags the
/// backend returned: `hex(md5(concat(raw part md5))) + "-" + part count`. This
/// is what S3/R2 report as the object's ETag after a multipart complete, so a
/// HEAD can prove which upload produced an object.
///
/// `None` when any part ETag is not a plain 32-hex MD5: such an ETag cannot be
/// folded into the composite form, so ownership of the object cannot be proven
/// and the caller must fail closed rather than guess.
fn proven_multipart_etag(parts: &[(u32, String)]) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let mut concat = Vec::with_capacity(parts.len() * 16);
    for (_, etag) in parts {
        let raw = hex::decode(etag.trim_matches('"')).ok()?;
        if raw.len() != 16 {
            return None;
        }
        concat.extend_from_slice(&raw);
    }
    Some(format!("{:x}-{}", md5::compute(&concat), parts.len()))
}

/// Overall budget for one download attempt. The floor is two idle-timeout
/// slices (even a small object can require a slow first read plus trailing
/// reads); when the backend declares a length, the budget grows linearly at a
/// very conservative sustained-throughput floor. The download loop passes
/// the bytes received so far when no length is declared, so an EOF-delimited
/// (chunked) body keeps a budget that grows with real progress instead of a
/// hard two-slice cap that would fail every large chunked restore.
fn streaming_download_budget(per_read_timeout: Duration, declared_len: Option<u64>) -> Duration {
    let mut budget = per_read_timeout.saturating_mul(2);
    if let Some(bytes) = declared_len {
        let millis = (bytes as u128)
            .saturating_mul(1000)
            .saturating_add((DOWNLOAD_MIN_BYTES_PER_SEC - 1) as u128)
            / DOWNLOAD_MIN_BYTES_PER_SEC as u128;
        let millis = u64::try_from(millis).unwrap_or(u64::MAX);
        budget = budget.saturating_add(Duration::from_millis(millis));
    }
    budget
}

/// Remaining wait for the next read, or `None` once the overall budget is
/// exhausted. The idle timeout can shrink to the remaining budget, but it never
/// grows to the whole (potentially enormous) scaled budget: tokio only ever
/// receives a duration at most `per_read_timeout` long.
fn streaming_read_wait(
    per_read_timeout: Duration,
    budget: Duration,
    elapsed: Duration,
) -> Option<Duration> {
    let remaining = budget.saturating_sub(elapsed);
    if remaining.is_zero() {
        return None;
    }
    Some(per_read_timeout.min(remaining))
}

fn overall_download_error(budget: Duration) -> StoreError {
    StoreError::unavailable(
        true,
        format!(
            "get_to_file overall deadline after {} ms",
            budget.as_millis()
        ),
    )
}

fn validate_download_len(declared: u64, actual: u64) -> Result<(), StoreError> {
    if actual != declared {
        return Err(StoreError::Corrupt(format!(
            "get_to_file content-length mismatch: declared {declared}, received {actual}"
        )));
    }
    Ok(())
}

impl S3Store {
    /// Build (timeout is enforced at the client level).
    pub fn new(cfg: S3StoreConfig) -> Result<Self, StoreError> {
        if cfg.endpoint.is_empty() || cfg.bucket.is_empty() {
            return Err(StoreError::unavailable(false, "s3 endpoint/bucket empty"));
        }
        if super::sigv4::host_of(&cfg.endpoint).is_err() {
            return Err(StoreError::unavailable(false, "s3 endpoint has no host"));
        }
        // No client-wide total timeout: each request below applies one, except
        // streaming downloads, whose body is bounded per read and by an
        // overall deadline scaled to the declared object size.
        let client = Client::builder()
            .connect_timeout(cfg.timeout.min(Duration::from_secs(5)))
            // Redirects are never followed: a backend (or an intermediary that
            // can return its responses) chooses the Location, and following it
            // would send the signed request -- including a 307/308 upload body
            // -- to an address it picked. This also keeps an internal response
            // from being returned as object data.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| StoreError::unavailable(false, "reqwest client build"))?;
        let signer = Signer {
            endpoint: cfg.endpoint.trim_end_matches('/').to_string(),
            region: cfg.region.clone(),
            access_key: cfg.access_key.clone(),
            secret_key: cfg.secret_key.clone(),
        };
        Ok(Self {
            client,
            signer,
            cfg,
        })
    }

    fn object_path(&self, key: &str) -> Result<String, StoreError> {
        super::validate_key(key)?;
        let full = if self.cfg.prefix.is_empty() {
            key.to_string()
        } else {
            format!("{}/{}", self.cfg.prefix.trim_matches('/'), key)
        };
        // path-style: /{bucket}/{key}, escape key segment by segment to keep slashes.
        let mut p = String::with_capacity(full.len() + self.cfg.bucket.len() + 2);
        p.push('/');
        p.push_str(&self.cfg.bucket);
        for seg in full.split('/') {
            p.push('/');
            p.push_str(&uri_escape(seg, true));
        }
        Ok(p)
    }

    async fn send(&self, req: SignedRequest) -> Result<reqwest::Response, StoreError> {
        self.send_with_timeout(req, Some(self.cfg.timeout)).await
    }

    /// Send one signed request with an optional total timeout. `None` is only
    /// for streaming downloads, where the caller bounds each read and applies
    /// its own size-scaled overall deadline instead.
    async fn send_with_timeout(
        &self,
        req: SignedRequest,
        timeout: Option<Duration>,
    ) -> Result<reqwest::Response, StoreError> {
        let headers = self
            .signer
            .sign(&req)
            .map_err(|_| StoreError::unavailable(false, "sign"))?;
        let url = self.signer.url_of(&req);
        // T12/G7 fail-closed (same as provider send): the signed path must
        // equal the on-the-wire path; key already has `.`/`..` rejected by validate_key, so any divergence
        // is a bug rather than input.
        let parsed =
            reqwest::Url::parse(&url).map_err(|_| StoreError::unavailable(false, "url parse"))?;
        if parsed.path() != req.path {
            return Err(StoreError::unavailable(false, "signed path diverged"));
        }
        let mut b = self.client.request(req.method.clone(), url);
        if let Some(timeout) = timeout {
            b = b.timeout(timeout);
        }
        for (name, value) in headers.iter() {
            b = b.header(name, value);
        }
        // RV-R8 #1: the payload hash committed to in the signature is exactly these bytes -- they must
        // really be attached to the request; omitting them would make every PUT upload an empty object.
        // R2 answers 411 to an empty-body PUT/POST lacking Content-Length: methods with a body
        // (including empty bodies) always declare the length explicitly (0 for empty). content-length
        // is not in the SigV4 SignedHeaders (unrelated to the payload hash, the signature is unchanged).
        if matches!(req.method, reqwest::Method::PUT | reqwest::Method::POST) {
            b = b.header(reqwest::header::CONTENT_LENGTH, req.body.len().to_string());
        }
        b.body(req.body).send().await.map_err(|e| {
            StoreError::unavailable(e.is_timeout() || e.is_connect(), format!("send: {e}"))
        })
    }

    async fn head_raw(&self, key: &str) -> Result<Option<(u16, ObjectMeta)>, StoreError> {
        let path = self.object_path(key)?;
        let req = SignedRequest {
            method: reqwest::Method::HEAD,
            path,
            query: Vec::new(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let resp = self.send(req).await?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(status_err(status));
        }
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let size = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        Ok(Some((status, ObjectMeta { etag, size })))
    }

    async fn put_raw(
        &self,
        key: &str,
        body: &[u8],
        cond_header: Option<(String, String)>,
    ) -> Result<String, StoreError> {
        if body.len() as u64 > super::MAX_BUFFERED_OBJECT_BYTES {
            return Err(StoreError::unavailable(false, "object too large"));
        }
        let path = self.object_path(key)?;
        let headers: Vec<(String, String)> = match cond_header {
            Some((k, v)) => vec![(k, v)],
            None => Vec::new(),
        };
        let req = SignedRequest {
            method: reqwest::Method::PUT,
            path,
            query: Vec::new(),
            headers,
            body: body.to_vec(),
        };
        let resp = self.send(req).await?;
        let status = resp.status().as_u16();
        match status {
            200..=299 => {
                let etag = resp
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim_matches('"').to_string())
                    .unwrap_or_else(|| sha256_hex(body));
                Ok(etag)
            }
            404 | 412 => Err(StoreError::PreconditionFailed),
            s => Err(status_err(s)),
        }
    }
}

/// Multipart XML responses: `InitiateMultipartUpload` returns the upload id,
/// `CompleteMultipartUpload` returns the final ETag. Several S3-compatible
/// backends answer a failed complete with HTTP 200 and an `<Error>` body, so
/// the same struct captures the error code as well.
#[derive(Deserialize)]
struct InitiateMultipartUploadResult {
    #[serde(rename = "UploadId")]
    upload_id: String,
}

#[derive(Deserialize, Default)]
struct CompleteMultipartUploadResult {
    #[serde(rename = "ETag")]
    etag: Option<String>,
    #[serde(rename = "Code")]
    code: Option<String>,
    #[serde(rename = "Message")]
    message: Option<String>,
}

impl S3Store {
    /// Start a multipart upload (`POST ?uploads`) and return its upload id.
    async fn create_multipart(&self, key: &str) -> Result<String, StoreError> {
        let path = self.object_path(key)?;
        let req = SignedRequest {
            method: reqwest::Method::POST,
            path,
            // Canonical form of the valueless `?uploads` flag is `uploads=`.
            query: vec![("uploads".to_string(), String::new())],
            headers: Vec::new(),
            body: Vec::new(),
        };
        let resp = self.send(req).await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(status_err(status));
        }
        let bytes = read_body_bounded(resp, MAX_XML_BYTES, "create multipart body").await?;
        let parsed: InitiateMultipartUploadResult = xml_from_str(
            std::str::from_utf8(&bytes)
                .map_err(|_| StoreError::Corrupt("create multipart xml not utf8".into()))?,
        )
        .map_err(|_| StoreError::Corrupt("create multipart xml parse".into()))?;
        if parsed.upload_id.is_empty() {
            return Err(StoreError::Corrupt("create multipart xml has no id".into()));
        }
        Ok(parsed.upload_id)
    }

    /// Upload one part (`PUT ?partNumber=N&uploadId=...`); returns the part
    /// ETag exactly as the backend sent it (quotes included) for the complete
    /// request.
    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Vec<u8>,
    ) -> Result<String, StoreError> {
        let path = self.object_path(key)?;
        let req = SignedRequest {
            method: reqwest::Method::PUT,
            path,
            query: vec![
                ("partNumber".to_string(), part_number.to_string()),
                ("uploadId".to_string(), upload_id.to_string()),
            ],
            headers: Vec::new(),
            body,
        };
        let resp = self.send(req).await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(status_err(status));
        }
        resp.headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| StoreError::Corrupt("upload part has no etag".into()))
    }

    /// Complete the upload (`POST ?uploadId=...`). With `if_none_match` the
    /// completion is conditional (`If-None-Match: *`), so a racing writer can
    /// never be silently overwritten. A precondition miss returns
    /// [`StoreError::PreconditionFailed`]; callers abort the upload.
    async fn complete_multipart(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
        if_none_match: bool,
    ) -> Result<String, StoreError> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (number, etag) in parts {
            // Part numbers and ETags are backend-issued ASCII tokens.
            xml.push_str(&format!(
                "<Part><PartNumber>{number}</PartNumber><ETag>{etag}</ETag></Part>"
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let path = self.object_path(key)?;
        let headers = if if_none_match {
            vec![("if-none-match".to_string(), "*".to_string())]
        } else {
            Vec::new()
        };
        let req = SignedRequest {
            method: reqwest::Method::POST,
            path,
            query: vec![("uploadId".to_string(), upload_id.to_string())],
            headers,
            body: xml.into_bytes(),
        };
        // Finalizing a large object can take far longer than a normal request;
        // timing it out at the regular per-request value used to abort uploads
        // that had in fact completed (see the HEAD check in put_file_multipart).
        let timeout = self.cfg.timeout.saturating_mul(COMPLETE_TIMEOUT_FACTOR);
        let resp = self.send_with_timeout(req, Some(timeout)).await?;
        let status = resp.status().as_u16();
        if status == 412 {
            return Err(StoreError::PreconditionFailed);
        }
        if !(200..300).contains(&status) {
            return Err(status_err(status));
        }
        let header_etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim_matches('"').to_string());
        let bytes = read_body_bounded(resp, MAX_XML_BYTES, "complete multipart body").await?;
        // Some backends omit the XML document entirely and return only the
        // header ETag. That is the only empty-body success shape; malformed or
        // truncated XML must fail closed rather than be treated as a successful
        // completion with an empty ETag.
        if bytes.is_empty() {
            return header_etag.filter(|e| !e.is_empty()).ok_or_else(|| {
                StoreError::Corrupt("complete multipart empty body without etag".into())
            });
        }
        let parsed: CompleteMultipartUploadResult = xml_from_str(
            std::str::from_utf8(&bytes)
                .map_err(|_| StoreError::Corrupt("complete multipart xml not utf8".into()))?,
        )
        .map_err(|_| StoreError::Corrupt("complete multipart xml parse".into()))?;
        if let Some(code) = parsed.code {
            let reason = format!(
                "complete multipart: {code} {}",
                parsed.message.unwrap_or_default()
            );
            return match code.as_str() {
                "PreconditionFailed" => Err(StoreError::PreconditionFailed),
                _ => Err(StoreError::unavailable(false, reason)),
            };
        }
        header_etag
            .or_else(|| parsed.etag.map(|e| e.trim_matches('"').to_string()))
            .filter(|e| !e.is_empty())
            .ok_or_else(|| StoreError::Corrupt("complete multipart has no etag".into()))
    }

    /// Abort an upload (`DELETE ?uploadId=...`), best effort: it only releases
    /// unfinished parts, so a failure must not mask the original error.
    async fn abort_multipart(&self, key: &str, upload_id: &str) {
        let Ok(path) = self.object_path(key) else {
            return;
        };
        let req = SignedRequest {
            method: reqwest::Method::DELETE,
            path,
            query: vec![("uploadId".to_string(), upload_id.to_string())],
            headers: Vec::new(),
            body: Vec::new(),
        };
        if let Ok(resp) = self.send(req).await {
            let _ = read_body_bounded(resp, MAX_XML_BYTES, "abort multipart body").await;
        }
    }

    /// Stream `src` through the multipart API: at most one part (plus the
    /// final ETag list) is held in memory at a time.
    async fn put_file_multipart(
        &self,
        key: &str,
        src: &std::path::Path,
        len: u64,
        if_none_match: bool,
    ) -> Result<super::FilePutOutcome, StoreError> {
        if if_none_match && !self.cfg.conditional_writes {
            return Err(StoreError::unavailable(
                false,
                "s3 conditional writes unsupported",
            ));
        }
        let upload_id = self.create_multipart(key).await?;
        let (parts, sha256) = match self.upload_parts(key, &upload_id, src, len).await {
            Ok(uploaded) => uploaded,
            Err(e) => {
                self.abort_multipart(key, &upload_id).await;
                return Err(e);
            }
        };
        // Fold the part ETags into the composite ETag the backend would report
        // for our upload before `parts` is consumed by the complete request.
        let expected_etag = proven_multipart_etag(&parts);
        match self
            .complete_multipart(key, &upload_id, &parts, if_none_match)
            .await
        {
            Ok(etag) => Ok(super::FilePutOutcome { etag, sha256, len }),
            Err(e) => {
                // A timeout or 5xx can arrive after the backend already
                // committed the object (S3 keeps the connection open while it
                // finalizes). HEAD before declaring failure and aborting, so a
                // completed upload is not reported as an error -- but only
                // when HEAD proves the object is the one we uploaded. A
                // same-sized object can be a competing writer's, which for a
                // conditional create must not be reported as our success.
                if matches!(
                    e,
                    StoreError::Unavailable {
                        retryable: true,
                        ..
                    }
                ) {
                    if let Ok(Some(meta)) = self.head(key).await {
                        let proven = expected_etag.as_deref().is_some_and(|expected| {
                            meta.etag.eq_ignore_ascii_case(expected) && meta.size == len
                        });
                        if proven {
                            return Ok(super::FilePutOutcome {
                                etag: meta.etag,
                                sha256,
                                len,
                            });
                        }
                    }
                }
                self.abort_multipart(key, &upload_id).await;
                Err(e)
            }
        }
    }

    /// Upload every part and return their ETags plus the content sha256.
    async fn upload_parts(
        &self,
        key: &str,
        upload_id: &str,
        src: &std::path::Path,
        len: u64,
    ) -> Result<(Vec<(u32, String)>, String), StoreError> {
        use sha2::Digest;
        use std::io::Read;
        let mut file = std::fs::File::open(src)
            .map_err(|e| StoreError::unavailable(false, format!("put_file src: {e}")))?;
        let part_size = multipart_part_size(len);
        let mut hasher = sha2::Sha256::new();
        let mut parts: Vec<(u32, String)> = Vec::new();
        let mut offset = 0u64;
        while offset < len {
            let want = part_size.min(len - offset) as usize;
            let mut buf = vec![0u8; want];
            file.read_exact(&mut buf)
                .map_err(|e| StoreError::unavailable(false, format!("put_file read: {e}")))?;
            hasher.update(&buf);
            let number = parts.len() as u32 + 1;
            let etag = self.upload_part(key, upload_id, number, buf).await?;
            parts.push((number, etag));
            offset += want as u64;
        }
        Ok((parts, hex::encode(hasher.finalize())))
    }
}

impl S3Store {
    /// One streaming download attempt: the response headers and every read are
    /// bounded by the configured timeout, and the body also has an overall
    /// deadline scaled by its declared Content-Length. A partial destination
    /// file is removed before the attempt returns an error.
    async fn get_to_file_once(
        &self,
        key: &str,
        dest: &std::path::Path,
    ) -> Result<Option<FileGetOutcome>, StoreError> {
        let path = self.object_path(key)?;
        let req = SignedRequest {
            method: reqwest::Method::GET,
            path,
            query: Vec::new(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        // No client-level total timeout on the request: the wait for the
        // response head uses the configured timeout, and the body below is
        // bounded per read plus by the size-scaled overall deadline.
        let resp = tokio::time::timeout(self.cfg.timeout, self.send_with_timeout(req, None))
            .await
            .map_err(|_| StoreError::unavailable(true, "get_to_file headers timeout"))??;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(status_err(status));
        }
        let declared = content_length_of(resp.headers());
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        use futures_util::StreamExt;
        use sha2::Digest;
        use std::io::Write;
        let mut w = std::fs::File::create(dest)
            .map_err(|e| StoreError::unavailable(true, format!("get_to_file dst: {e}")))?;
        let mut hasher = sha2::Sha256::new();
        let mut len = 0u64;
        let mut stream = resp.bytes_stream();
        let started = Instant::now();
        let result = async {
            loop {
                // Without a declared length the budget scales with the bytes
                // received so far: sustained progress at the throughput floor
                // keeps the attempt alive, a drip below it still times out.
                let budget =
                    streaming_download_budget(self.cfg.timeout, Some(declared.unwrap_or(len)));
                // Never hand the potentially enormous whole-body budget to
                // tokio's timer: this read wait is bounded by both the idle
                // timeout and the overall time left, so backend-controlled
                // lengths cannot overflow deadline arithmetic away.
                let Some(read_wait) =
                    streaming_read_wait(self.cfg.timeout, budget, started.elapsed())
                else {
                    return Err(overall_download_error(budget));
                };
                let next = match tokio::time::timeout(read_wait, stream.next()).await {
                    Ok(next) => next,
                    Err(_) => {
                        if started.elapsed() >= budget {
                            return Err(overall_download_error(budget));
                        }
                        return Err(StoreError::unavailable(
                            true,
                            "get_to_file body read timeout",
                        ));
                    }
                };
                match next {
                    None => break,
                    Some(Err(e)) => {
                        return Err(StoreError::unavailable(true, format!("body stream: {e}")))
                    }
                    Some(Ok(c)) => {
                        if let Some(cl) = declared {
                            if len.saturating_add(c.len() as u64) > cl {
                                return Err(StoreError::Corrupt(format!(
                                    "get_to_file body exceeds content-length {cl}"
                                )));
                            }
                        }
                        hasher.update(&c);
                        w.write_all(&c).map_err(|e| {
                            StoreError::unavailable(true, format!("get_to_file write: {e}"))
                        })?;
                        len = len.saturating_add(c.len() as u64);
                    }
                }
            }
            if let Some(cl) = declared {
                validate_download_len(cl, len)?;
            }
            Ok::<(), StoreError>(())
        }
        .await;
        if let Err(e) = result {
            // Drop the handle before unlinking (required on some platforms);
            // cleanup is best effort and must not mask the original error.
            drop(w);
            let _ = std::fs::remove_file(dest);
            return Err(e);
        }
        Ok(Some(FileGetOutcome {
            etag,
            // 2026-11-15: finalize() is already a digest -- it must not go through sha256_hex again
            // (that would compute sha256(sha256(x)), and restore would never match the sha).
            sha256: hex::encode(hasher.finalize()),
            len,
        }))
    }
}

fn status_err(status: u16) -> StoreError {
    match status {
        // 5xx/429 are retryable; other 4xx are configuration/semantic errors.
        429 | 500..=599 => StoreError::unavailable(true, format!("s3 status {status}")),
        s => StoreError::unavailable(false, format!("s3 status {s}")),
    }
}

fn content_length_of(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
}

/// Read a whole response body under a hard cap, mirroring the provider S3
/// client (`of-provider/src/r2/s3.rs`): refuse a declared `Content-Length`
/// over the cap before reading anything, then stream chunk by chunk and
/// refuse as soon as the accumulated bytes pass the cap (a backend whose
/// declared length lies, or that sends no length at all, is still bounded).
/// Oversize is non-retryable: re-reading the same body would only spend the
/// same memory again. Transport failures stay retryable.
async fn read_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: u64,
    context: &str,
) -> Result<Vec<u8>, StoreError> {
    if let Some(cl) = content_length_of(resp.headers()) {
        if cl > max_bytes {
            return Err(StoreError::unavailable(
                false,
                format!("{context} too large: content-length {cl} exceeds {max_bytes} bytes"),
            ));
        }
    }
    let mut body = Vec::new();
    loop {
        let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| StoreError::unavailable(true, format!("{context}: {e}")))?
        else {
            break;
        };
        if body.len() as u64 + chunk.len() as u64 > max_bytes {
            return Err(StoreError::unavailable(
                false,
                format!("{context} too large: exceeds {max_bytes} bytes"),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Stream a ranged response down to at most `len` stored bytes: discard the
/// first `skip` bytes without storing them (a backend that ignored the
/// `Range` header and answered 200 sends the whole object from byte 0), store
/// the next `len` bytes, and stop reading as soon as the slice is complete --
/// the rest of a multi-GiB body is never buffered. Memory is therefore
/// bounded by the caller's requested `len`, not by the object's size, and a
/// body that ends early yields the short tail (the trait contract), never a
/// zero-filled pad.
async fn read_range_bounded(
    mut resp: reqwest::Response,
    skip: u64,
    len: u64,
    capacity_hint: u64,
    context: &str,
) -> Result<Vec<u8>, StoreError> {
    let capacity = capacity_hint.min(len).min(usize::MAX as u64) as usize;
    let mut body = Vec::with_capacity(capacity);
    let mut remaining_skip = skip;
    while (body.len() as u64) < len {
        let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| StoreError::unavailable(true, format!("{context}: {e}")))?
        else {
            break;
        };
        let mut slice = &chunk[..];
        if remaining_skip > 0 {
            let skipped = remaining_skip.min(slice.len() as u64) as usize;
            slice = &slice[skipped..];
            remaining_skip -= skipped as u64;
        }
        if slice.is_empty() {
            continue;
        }
        let take = slice.len().min((len - body.len() as u64) as usize);
        body.extend_from_slice(&slice[..take]);
    }
    Ok(body)
}

impl S3Store {
    /// Shared ListObjectsV2 walk (RV-R28 #3): `start_after` maps to
    /// the S3 `start-after` param (exclusive resume cursor) and
    /// `delimiter` folds deeper keys into `CommonPrefixes`. Pages are
    /// followed through `NextContinuationToken` until the backend reports
    /// the end or `bounds` is hit; hitting a bound reports `truncated`.
    async fn list_v2(
        &self,
        prefix: &str,
        start_after: Option<&str>,
        delimiter: Option<&str>,
        bounds: ListBounds,
    ) -> Result<super::ListChildrenPage, StoreError> {
        #[derive(Deserialize)]
        struct ListBucketResult {
            #[serde(rename = "Contents", default)]
            contents: Vec<Contents>,
            // S3 emits one <CommonPrefixes><Prefix>…</Prefix></CommonPrefixes>
            // element per folded prefix (repeated siblings).
            #[serde(rename = "CommonPrefixes", default)]
            common_prefixes: Vec<CommonPrefixEntry>,
            #[serde(rename = "IsTruncated", default)]
            truncated: bool,
            #[serde(rename = "NextContinuationToken")]
            next_token: Option<String>,
        }
        #[derive(Deserialize)]
        struct CommonPrefixEntry {
            #[serde(rename = "Prefix")]
            prefix: String,
        }
        #[derive(Deserialize)]
        struct Contents {
            #[serde(rename = "Key")]
            key: String,
            #[serde(rename = "Size", default)]
            size: u64,
            #[serde(rename = "LastModified", default)]
            last_modified: Option<String>,
        }
        fn parse_last_modified(raw: Option<&str>) -> Option<std::time::SystemTime> {
            let raw = raw?;
            let dt = chrono::DateTime::parse_from_rfc3339(raw).ok()?;
            let unix = dt.timestamp();
            if unix >= 0 {
                std::time::SystemTime::UNIX_EPOCH
                    .checked_add(std::time::Duration::from_secs(unix as u64))
            } else {
                std::time::SystemTime::UNIX_EPOCH
                    .checked_sub(std::time::Duration::from_secs(unix.unsigned_abs()))
            }
        }
        let full_prefix = if self.cfg.prefix.is_empty() {
            prefix.to_string()
        } else {
            format!("{}/{}", self.cfg.prefix.trim_matches('/'), prefix)
        };
        let strip = self.cfg.prefix.trim_matches('/');
        let strip_logical = |physical: String| -> Option<String> {
            if strip.is_empty() {
                Some(physical)
            } else {
                physical
                    .strip_prefix(format!("{strip}/").as_str())
                    .map(|s| s.to_string())
            }
        };
        let full_start_after = start_after.map(|a| {
            if self.cfg.prefix.is_empty() {
                a.to_string()
            } else {
                format!("{}/{}", self.cfg.prefix.trim_matches('/'), a)
            }
        });
        let mut out: Vec<ListEntry> = Vec::new();
        // A set, not a Vec: complete listings can collect many prefixes and
        // a linear `contains` per prefix would be quadratic.
        let mut commons: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut token: Option<String> = None;
        let mut fetches = 0usize;
        // Assume truncation by default: only clear it when a page declares "no more" and we did not hit the bound
        // -- any path that hits the bound keeps truncated=true and hands it to the
        // caller to fail closed (RV-R8 #7).
        let mut truncated = true;
        while fetches < bounds.fetches && out.len() + commons.len() < bounds.items {
            fetches += 1;
            let mut query = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), full_prefix.clone()),
                ("max-keys".to_string(), LIST_PAGE_KEYS.to_string()),
            ];
            if let Some(d) = delimiter {
                query.push(("delimiter".to_string(), d.to_string()));
            }
            if let Some(a) = &full_start_after {
                query.push(("start-after".to_string(), a.clone()));
            }
            if let Some(t) = &token {
                query.push(("continuation-token".to_string(), t.clone()));
            }
            let req = SignedRequest {
                method: reqwest::Method::GET,
                path: format!("/{}", self.cfg.bucket),
                query,
                headers: Vec::new(),
                body: Vec::new(),
            };
            let resp = self.send(req).await?;
            if !resp.status().is_success() {
                return Err(status_err(resp.status().as_u16()));
            }
            let bytes = read_body_bounded(resp, MAX_XML_BYTES, "list body").await?;
            let page: ListBucketResult = xml_from_str(
                std::str::from_utf8(&bytes)
                    .map_err(|_| StoreError::Corrupt("list xml not utf8".into()))?,
            )
            .map_err(|_| StoreError::Corrupt("list xml parse".into()))?;
            for c in page.contents {
                let Some(logical) = strip_logical(c.key) else {
                    continue;
                };
                if logical.starts_with(prefix) {
                    out.push(ListEntry {
                        key: logical,
                        size: c.size,
                        last_modified: parse_last_modified(c.last_modified.as_deref()),
                    });
                }
                if out.len() + commons.len() >= bounds.items {
                    break;
                }
            }
            for cp in page.common_prefixes {
                if let Some(logical) = strip_logical(cp.prefix) {
                    if logical.starts_with(prefix) {
                        commons.insert(logical);
                    }
                }
                if out.len() + commons.len() >= bounds.items {
                    break;
                }
            }
            if out.len() + commons.len() >= bounds.items {
                break;
            }
            if !page.truncated || page.next_token.is_none() {
                truncated = false;
                break;
            }
            // A backend that hands back the token it was just given would
            // replay the same page forever; stop and report truncation.
            if page.next_token == token {
                break;
            }
            token = page.next_token;
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(super::ListChildrenPage {
            entries: out,
            common_prefixes: commons.into_iter().collect(),
            truncated,
        })
    }
}

impl S3Store {
    /// RV-R71: bounded, jittered, deadline-limited retry for IDEMPOTENT
    /// requests only (GET/HEAD/DELETE/streamed GET). Conditional writes
    /// (`put_if_*`) and plain `put` never go through here — a retried
    /// CAS could mask a lost-race and is single-shot by design.
    /// Total window = 2 x per-request timeout (cap 60 s), so one slow
    /// object store cannot pin a caller for `retries x timeout`.
    async fn idempotent<F, Fut, T>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, StoreError>>,
    {
        let plan = super::deadline::RetryPlan {
            max_attempts: self.cfg.retries.max(1),
            ..super::deadline::RetryPlan::default()
        };
        let budget = self
            .cfg
            .timeout
            .saturating_mul(2)
            .min(Duration::from_secs(60));
        super::deadline::retry_until(&plan, super::deadline::Deadline::after(budget), f).await
    }
}

#[async_trait::async_trait]
impl ObjectStore for S3Store {
    async fn get(&self, key: &str) -> Result<Option<StoredObject>, StoreError> {
        self.idempotent(|| async {
            let path = self.object_path(key)?;
            let req = SignedRequest {
                method: reqwest::Method::GET,
                path,
                query: Vec::new(),
                headers: Vec::new(),
                body: Vec::new(),
            };
            let resp = self.send(req).await?;
            let status = resp.status().as_u16();
            if status == 404 {
                return Ok(None);
            }
            if !(200..300).contains(&status) {
                return Err(status_err(status));
            }
            let etag = resp
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .trim_matches('"')
                .to_string();
            // Buffered reads are capped at the single-object bound (the
            // same bound `put_raw` enforces on writes): a backend streaming
            // a larger object into `get` is refused -- by its declared
            // Content-Length when it sends one, otherwise as soon as the
            // accumulated bytes pass the cap -- instead of materializing
            // the whole body in memory. Large snapshots go through
            // `get_to_file`, which streams to disk.
            let body = read_body_bounded(resp, super::MAX_BUFFERED_OBJECT_BYTES, "body").await?;
            Ok(Some(StoredObject {
                meta: ObjectMeta {
                    etag,
                    size: body.len() as u64,
                },
                body,
            }))
        })
        .await
    }

    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StoreError> {
        self.idempotent(|| async { Ok(self.head_raw(key).await?.map(|(_, m)| m)) })
            .await
    }

    /// Ranged read: sends a `Range` header, then cuts exactly
    /// `[start, start+len)` out of the streamed body (see
    /// `read_range_bounded`), so the stored slice never exceeds the
    /// requested length no matter what the backend sends.
    async fn get_range(
        &self,
        key: &str,
        start: u64,
        len: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        // The returned slice is buffered in memory, so a request wider than
        // the single-object bound is refused before any request is sent --
        // the caller asked for that allocation, and this is its ceiling.
        if len > super::MAX_BUFFERED_OBJECT_BYTES {
            return Err(StoreError::unavailable(
                false,
                format!(
                    "range too large: requested {len} bytes exceeds {} bytes",
                    super::MAX_BUFFERED_OBJECT_BYTES
                ),
            ));
        }
        self.idempotent(|| async {
            if len == 0 {
                // A Range header cannot express an empty slice
                // (`bytes=start-(start-1)` would be malformed); HEAD
                // distinguishes a missing object from an empty result.
                return Ok(self.head_raw(key).await?.map(|_| Vec::new()));
            }
            let path = self.object_path(key)?;
            let end = start.saturating_add(len).saturating_sub(1);
            let req = SignedRequest {
                method: reqwest::Method::GET,
                path,
                query: Vec::new(),
                headers: vec![("range".into(), format!("bytes={start}-{end}"))],
                body: Vec::new(),
            };
            let resp = self.send(req).await?;
            let status = resp.status().as_u16();
            if status == 404 {
                return Ok(None);
            }
            if status == 416 {
                // The range starts past the end of the object: the trait
                // contract returns the short tail (here empty), never an
                // error.
                return Ok(Some(Vec::new()));
            }
            if !(200..300).contains(&status) {
                return Err(status_err(status));
            }
            let declared = content_length_of(resp.headers());
            // 206 partial content is the success path and its body already
            // starts at `start`; some backends answer 200 with the whole
            // object from byte 0 instead. Either way the slice is cut
            // locally while streaming -- skipped bytes are discarded chunk
            // by chunk, at most `len` bytes are stored, and reading stops
            // once the slice is complete -- so a small range read can never
            // materialize the whole object in memory.
            if status == 206 {
                // A 206 promises exactly the requested range: a declared
                // length beyond it is a backend contract violation, refused
                // before the body is read rather than silently truncated.
                if let Some(cl) = declared {
                    if cl > len {
                        return Err(StoreError::unavailable(
                            false,
                            format!(
                                "range body too large: content-length {cl} exceeds requested {len} bytes"
                            ),
                        ));
                    }
                }
                let hint = declared.unwrap_or(len);
                Ok(Some(
                    read_range_bounded(resp, 0, len, hint, "range body").await?,
                ))
            } else if status == 200 {
                if let Some(cl) = declared {
                    if cl <= start {
                        // The whole object ends at or before `start`: the
                        // requested slice is empty without reading the body.
                        return Ok(Some(Vec::new()));
                    }
                }
                let hint = declared
                    .map(|cl| cl.saturating_sub(start).min(len))
                    .unwrap_or(len);
                Ok(Some(
                    read_range_bounded(resp, start, len, hint, "range body").await?,
                ))
            } else {
                Ok(Some(
                    read_range_bounded(resp, 0, len, len, "range body").await?,
                ))
            }
        })
        .await
    }

    async fn get_to_file(
        &self,
        key: &str,
        dest: &std::path::Path,
    ) -> Result<Option<FileGetOutcome>, StoreError> {
        // Downloads are not bounded by the ordinary total-request timeout: a
        // multi-GiB snapshot cannot finish within one request timeout even on
        // a healthy link, and failing it after `gc_orphans` removed older
        // segments would lose the database. Each read is bounded by the
        // configured timeout and the whole body by a deadline scaled to the
        // declared length, so a download fails when it stalls or drips bytes.
        let plan = super::deadline::RetryPlan {
            max_attempts: self.cfg.retries.max(1),
            ..super::deadline::RetryPlan::default()
        };
        let mut last = StoreError::unavailable(true, "get_to_file failed");
        for attempt in 0..plan.max_attempts {
            match self.get_to_file_once(key, dest).await {
                Ok(outcome) => return Ok(outcome),
                Err(
                    e @ StoreError::Unavailable {
                        retryable: true, ..
                    },
                ) => {
                    last = e;
                    if attempt + 1 >= plan.max_attempts {
                        break;
                    }
                    tokio::time::sleep(plan.delay_for(attempt + 1)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    /// T36b/RV-R8 #7: stream a local file into the store. Small files take the
    /// single buffered PUT; large files (snapshot images) go through multipart
    /// upload, so memory stays bounded by the part size no matter how large the
    /// database grows. `if_none_match` is enforced on the final completion, which
    /// keeps the write a real CAS.
    async fn put_file(
        &self,
        key: &str,
        src: &std::path::Path,
        if_none_match: bool,
    ) -> Result<super::FilePutOutcome, StoreError> {
        let len = std::fs::metadata(src)
            .map_err(|e| StoreError::unavailable(false, format!("put_file stat: {e}")))?
            .len();
        if len > MULTIPART_THRESHOLD_BYTES {
            return self.put_file_multipart(key, src, len, if_none_match).await;
        }
        let body = std::fs::read(src)
            .map_err(|e| StoreError::unavailable(false, format!("put_file read: {e}")))?;
        let sha256 = sha256_hex(&body);
        let etag = if if_none_match {
            self.put_if_none_match(key, &body).await?
        } else {
            self.put(key, &body).await?
        };
        Ok(super::FilePutOutcome {
            etag,
            sha256,
            len: body.len() as u64,
        })
    }

    async fn put_if_none_match(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        if !self.cfg.conditional_writes {
            return Err(StoreError::unavailable(
                false,
                "s3 conditional writes unsupported",
            ));
        }
        // If-None-Match: * -- write only if the key does not exist.
        self.put_raw(key, body, Some(("if-none-match".into(), "*".into())))
            .await
    }

    async fn put_if_match(
        &self,
        key: &str,
        expected: &str,
        body: &[u8],
    ) -> Result<String, StoreError> {
        if !self.cfg.conditional_writes {
            return Err(StoreError::unavailable(
                false,
                "s3 conditional writes unsupported",
            ));
        }
        self.put_raw(
            key,
            body,
            Some(("if-match".into(), format!("\"{expected}\""))),
        )
        .await
    }

    async fn put(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        self.put_raw(key, body, None).await
    }

    async fn list(&self, prefix: &str) -> Result<ListPage, StoreError> {
        let page = self
            .list_v2(prefix, None, None, ListBounds::BOUNDED)
            .await?;
        Ok(ListPage {
            entries: page.entries,
            truncated: page.truncated,
        })
    }

    /// RV-R28 #3: native `start-after` cursor — the GC sweep resumes
    /// past a truncated page instead of restarting at the head.
    async fn list_after(
        &self,
        prefix: &str,
        start_after: Option<&str>,
    ) -> Result<ListPage, StoreError> {
        let page = self
            .list_v2(prefix, start_after, None, ListBounds::BOUNDED)
            .await?;
        Ok(ListPage {
            entries: page.entries,
            truncated: page.truncated,
        })
    }

    /// RV-R28 #3: native delimiter listing — WAL stem discovery
    /// enumerates `{wpfx}{stem}/` CommonPrefixes, bounded by stem
    /// count, not by total segment count.
    async fn list_children(
        &self,
        prefix: &str,
        delimiter: &str,
    ) -> Result<super::ListChildrenPage, StoreError> {
        self.list_v2(prefix, None, Some(delimiter), ListBounds::BOUNDED)
            .await
    }

    /// Complete delimiter listing: follows continuation tokens past the
    /// bounded-listing cap and errors (never returns a partial view) when the
    /// listing holds more than `max_items` items or cannot be finished.
    async fn list_children_complete(
        &self,
        prefix: &str,
        delimiter: &str,
        max_items: usize,
    ) -> Result<super::ListChildrenPage, StoreError> {
        let page = self
            .list_v2(
                prefix,
                None,
                Some(delimiter),
                ListBounds::complete(max_items),
            )
            .await?;
        super::ensure_complete_listing(prefix, &page, max_items)?;
        Ok(page)
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.idempotent(|| async {
            let path = self.object_path(key)?;
            let req = SignedRequest {
                method: reqwest::Method::DELETE,
                path,
                query: Vec::new(),
                headers: Vec::new(),
                body: Vec::new(),
            };
            let resp = self.send(req).await?;
            let status = resp.status().as_u16();
            match status {
                200..=299 | 404 => Ok(()),
                s => Err(status_err(s)),
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_download_budget_is_bounded_and_scales_with_length() {
        let per_read = Duration::from_secs(10);
        assert_eq!(streaming_download_budget(per_read, None), per_read * 2);
        assert_eq!(streaming_download_budget(per_read, Some(0)), per_read * 2);
        assert_eq!(
            streaming_download_budget(per_read, Some(DOWNLOAD_MIN_BYTES_PER_SEC)),
            per_read * 2 + Duration::from_secs(1)
        );
        assert!(
            streaming_download_budget(per_read, Some(10 * DOWNLOAD_MIN_BYTES_PER_SEC))
                > streaming_download_budget(per_read, Some(DOWNLOAD_MIN_BYTES_PER_SEC))
        );
        assert!(
            streaming_download_budget(per_read, Some(u64::MAX))
                > Duration::from_secs(365 * 24 * 60 * 60),
            "very large declared lengths still scale instead of collapsing the budget"
        );
    }

    #[test]
    fn streaming_read_wait_is_never_larger_than_the_idle_timeout() {
        let per_read = Duration::from_secs(10);
        let budget = streaming_download_budget(per_read, Some(u64::MAX));
        assert_eq!(
            streaming_read_wait(per_read, budget, Duration::ZERO),
            Some(per_read)
        );
        assert_eq!(
            streaming_read_wait(per_read, Duration::from_secs(30), Duration::from_secs(25)),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            streaming_read_wait(per_read, Duration::from_secs(30), Duration::from_secs(30)),
            None
        );
    }

    #[test]
    fn download_length_must_match_the_declared_length_exactly() {
        validate_download_len(10, 10).unwrap();
        for actual in [0, 9, 11] {
            let err = validate_download_len(10, actual).unwrap_err();
            assert!(matches!(err, StoreError::Corrupt(_)), "{err:?}");
            assert!(err.to_string().contains("content-length mismatch"));
        }
    }
}
