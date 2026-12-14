//! `HttpBundleSource` — control-plane bundle pull (T15/B2).
//!
//! The host fetches `GET {base}/of/bundles/{digest}` with the scoped
//! cell token (`Authorization: Bearer`, loaded from a `0600` file,
//! never logged). The response is untrusted until verified:
//!
//! - `Content-Length` is pre-checked against `max_bytes` and the body
//!   is accumulated chunked with the same cap — an oversized object is
//!   aborted before it can exhaust memory.
//! - Content verification is deliberately NOT done here: the address
//!   is a bundle-manifest digest (`sha256(canonical manifest)`), not
//!   `sha256(body)` — only `VersionBundle::parse_stored` can check it.
//!   `BundleCache::write_verified` re-derives it on write and deletes
//!   mismatches, so a forged body can never be cached or launched.
//! - Retries are bounded: full-jitter exponential backoff and a
//!   per-attempt timeout clamped to the remaining deadline, transport
//!   errors and 5xx/429 only — 4xx answers are authoritative and
//!   never retried.
//!   `404` maps to `Missing`; other 4xx to `Unauthorized`.
//!
//! `BundleSource::fetch` is synchronous; the reqwest call is async. On
//! a multi-thread tokio runtime the fetch uses `block_in_place`; in
//! sync contexts (tests, tools) it runs on a scoped thread with its
//! own current-thread runtime — either way the contract stays sync.

use crate::artifact::{valid_digest, ArtifactError, BundleSource};
use futures_util::StreamExt;
use std::time::{Duration, Instant};

/// Configuration for [`HttpBundleSource`].
#[derive(Clone)]
pub struct HttpBundleConfig {
    /// Route base, e.g. `https://cp.internal/api/internal/clusters/<id>`
    /// — https, or loopback http only (validated at config load).
    pub base_url: String,
    /// Scoped cell token (kept out of logs — passed only as a header).
    pub token: String,
    /// Per-attempt request timeout.
    pub request_timeout: Duration,
    /// Hard deadline for the whole retry loop.
    pub deadline: Duration,
    /// Total attempts including the first.
    pub max_attempts: u32,
    /// Hard cap on the object body (same bound as the upload cap).
    pub max_bytes: usize,
}

impl std::fmt::Debug for HttpBundleConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Token must never reach logs — redact it unconditionally.
        f.debug_struct("HttpBundleConfig")
            .field("base_url", &self.base_url)
            .field("token", &"<redacted>")
            .field("request_timeout", &self.request_timeout)
            .field("deadline", &self.deadline)
            .field("max_attempts", &self.max_attempts)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

/// Bundle pull over HTTP(S) — see module docs for the trust model.
pub struct HttpBundleSource {
    client: reqwest::Client,
    config: HttpBundleConfig,
}

impl HttpBundleSource {
    /// New source; builds a redirect-refusing client.
    pub fn new(config: HttpBundleConfig) -> Result<Self, ArtifactError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ArtifactError::Unavailable(format!("client: {e}")))?;
        Ok(Self { client, config })
    }

    /// Per-attempt timeout clamped to the remaining overall deadline,
    /// so an attempt started just before the deadline cannot overrun
    /// it by a full `request_timeout`.
    fn attempt_timeout(&self, remaining: Duration) -> Duration {
        self.config.request_timeout.min(remaining)
    }

    async fn fetch_once(
        &self,
        digest: &str,
        attempt_timeout: Duration,
    ) -> Result<Vec<u8>, FetchOutcome> {
        let url = format!("{}/of/bundles/{digest}", self.config.base_url);
        let res = self
            .client
            .get(&url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", self.config.token),
            )
            .header(reqwest::header::ACCEPT, "application/octet-stream")
            .timeout(attempt_timeout)
            .send()
            .await
            .map_err(|e| {
                if e.is_status() {
                    FetchOutcome::status(e.status().unwrap_or_default())
                } else {
                    // timeouts/connect/request errors are retryable
                    FetchOutcome::Retryable
                }
            })?;
        let status = res.status();
        if !status.is_success() {
            return Err(FetchOutcome::status(status));
        }
        // Content-Length pre-check — a declared-oversized object is
        // refused without consuming a byte (T15/B2).
        if let Some(len) = res.content_length() {
            if len as usize > self.config.max_bytes {
                return Err(FetchOutcome::TooLarge);
            }
        }
        // Bounded chunked accumulation — an undeclared or lying
        // Content-Length cannot bypass the cap.
        let mut body = Vec::new();
        let mut stream = res.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| FetchOutcome::Retryable)?;
            if body.len() + chunk.len() > self.config.max_bytes {
                return Err(FetchOutcome::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn fetch_bounded(&self, digest: &str) -> Result<Vec<u8>, ArtifactError> {
        let deadline = Instant::now() + self.config.deadline;
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ArtifactError::Unavailable("deadline exceeded".into()));
            }
            match self
                .fetch_once(digest, self.attempt_timeout(remaining))
                .await
            {
                Ok(bytes) => return Ok(bytes),
                Err(FetchOutcome::TooLarge) => return Err(ArtifactError::TooLarge),
                Err(FetchOutcome::Missing) => return Err(ArtifactError::Missing),
                Err(FetchOutcome::Unauthorized) => {
                    return Err(ArtifactError::Unavailable("unauthorized".into()));
                }
                Err(FetchOutcome::Retryable) => {
                    if attempt >= self.config.max_attempts {
                        return Err(ArtifactError::Unavailable("attempts exhausted".into()));
                    }
                    // Full-jitter exponential backoff bounded by the
                    // deadline — never sleep past it, and never retry
                    // in lockstep with every other fetcher that hit
                    // the same outage tick.
                    let ceiling_ms = backoff_ceiling_ms(attempt);
                    let jitter_ms = crate::backoff::random_below(ceiling_ms);
                    let backoff = backoff_delay(attempt, jitter_ms)
                        .min(deadline.saturating_duration_since(Instant::now()));
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }
}

/// Exponential backoff ceiling for a 1-based attempt: 100, 200, 400,
/// 800, then capped at 1600 ms.
fn backoff_ceiling_ms(attempt: u32) -> u64 {
    100u64 << attempt.saturating_sub(1).min(4)
}

/// The actual sleep for one retry: the jitter draw clamped to the
/// attempt ceiling. Callers draw uniformly from `[0, ceiling]` (full
/// jitter, see `crate::backoff::random_below`) so concurrent fetchers
/// decorrelate instead of retrying in synchronized waves.
fn backoff_delay(attempt: u32, jitter_ms: u64) -> Duration {
    Duration::from_millis(jitter_ms.min(backoff_ceiling_ms(attempt)))
}

/// Internal attempt classification.
enum FetchOutcome {
    Retryable,
    TooLarge,
    Missing,
    Unauthorized,
}

impl FetchOutcome {
    fn status(s: reqwest::StatusCode) -> Self {
        match s.as_u16() {
            404 => Self::Missing,
            _ if s.is_server_error() || s.as_u16() == 429 => Self::Retryable,
            _ => Self::Unauthorized, // every other 4xx — authoritative, no retry
        }
    }
}

/// Run an async future to completion from sync call sites.
/// Multi-thread tokio → `block_in_place`; otherwise a scoped thread
/// with a private current-thread runtime.
fn run_blocking<F, T>(fut: F) -> T
where
    F: std::future::Future<Output = T> + Send,
    T: Send,
{
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| h.block_on(fut))
        }
        Ok(_) => panic!("HttpBundleSource requires a multi-thread runtime or sync context"),
        Err(_) => {
            // No runtime — drive the future on a scoped thread with its
            // own tiny runtime (sync/test contexts).
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .expect("mini runtime")
                            .block_on(fut)
                    })
                    .join()
                    .expect("fetch thread")
            })
        }
    }
}

impl BundleSource for HttpBundleSource {
    fn fetch(&self, digest: &str) -> Result<Vec<u8>, ArtifactError> {
        if !valid_digest(digest) {
            return Err(ArtifactError::BadDigest);
        }
        run_blocking(self.fetch_bounded(digest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(request_timeout: Duration) -> HttpBundleSource {
        HttpBundleSource {
            client: reqwest::Client::new(),
            config: HttpBundleConfig {
                base_url: "http://127.0.0.1:1".into(),
                token: "t".into(),
                request_timeout,
                deadline: Duration::from_secs(30),
                max_attempts: 3,
                max_bytes: 1024,
            },
        }
    }

    /// An attempt near the deadline gets only the remaining time, not
    /// the full per-request timeout (which would let one fetch block
    /// the synchronous converge caller for ~2x the deadline).
    #[test]
    fn attempt_timeout_is_clamped_to_remaining_deadline() {
        let src = source(Duration::from_secs(30));
        assert_eq!(
            src.attempt_timeout(Duration::from_secs(2)),
            Duration::from_secs(2)
        );
        assert_eq!(
            src.attempt_timeout(Duration::from_secs(90)),
            Duration::from_secs(30)
        );
        assert_eq!(src.attempt_timeout(Duration::ZERO), Duration::ZERO);
    }

    /// Backoff ceilings double 100 -> 1600 and cap; the slept delay
    /// honors a jitter draw inside the ceiling and never exceeds it,
    /// so fetchers sharing a ceiling spread over `[0, ceiling]`
    /// instead of waking in lockstep.
    #[test]
    fn backoff_is_full_jitter_within_a_capped_ceiling() {
        let ceilings: Vec<u64> = (1..=8).map(backoff_ceiling_ms).collect();
        assert_eq!(ceilings, vec![100, 200, 400, 800, 1600, 1600, 1600, 1600]);
        assert_eq!(backoff_delay(1, 0), Duration::ZERO);
        assert_eq!(backoff_delay(1, 42), Duration::from_millis(42));
        assert_eq!(backoff_delay(1, u64::MAX), Duration::from_millis(100));
        assert_eq!(backoff_delay(6, u64::MAX), Duration::from_millis(1600));
        // Real draws at one ceiling spread instead of clustering.
        let mut lo = u64::MAX;
        let mut hi = 0u64;
        for _ in 0..256 {
            let d = backoff_delay(4, crate::backoff::random_below(backoff_ceiling_ms(4)))
                .as_millis() as u64;
            assert!(d <= 800);
            lo = lo.min(d);
            hi = hi.max(d);
        }
        assert!(hi - lo >= 600, "jitter draws clustered: [{lo}, {hi}]");
    }
}
