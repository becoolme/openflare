//! Resolve managed bucket incarnations through the cell-authenticated plane.
//! Ordinary buckets keep using the configured cell backend without a network lookup.
use super::s3::{MetadataLimiter, S3Config, SecretString, SsecUploadKeys};
use super::*;
use crate::context::BindingResource;
use crate::egress_guard::PublicOnlyResolver;
use serde::Deserialize;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub fn is_mount(id: &str) -> bool {
    id.strip_prefix("ofp-")
        .or_else(|| id.strip_prefix("ofp_probe_"))
        .is_some_and(|s| s.len() == 26 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Mount {
    #[serde(rename = "type")]
    kind: String,
    endpoint: String,
    region: String,
    bucket: String,
    prefix: String,
    access_key_id: String,
    secret_access_key: String,
    version: String,
}

pub struct MountedR2 {
    default: Arc<dyn R2Provider>,
    url: Option<String>,
    token_path: PathBuf,
    http: reqwest::Client,
    clients: Mutex<ClientCache<Arc<S3R2Provider>>>,
    /// SSE-C keys of unfinished multipart uploads, shared by every
    /// mounted client so replacing or dropping a cached client never
    /// loses a key (partitioned and capped per bucket owner).
    upload_keys: Arc<SsecUploadKeys>,
    /// Metadata HEAD limiter shared by every mounted S3 client.
    metadata_limiter: Arc<MetadataLimiter>,
    /// Single-part object cap for mounted buckets — the provider's
    /// configured R2 cap, never larger.
    max_object_bytes: u64,
    /// Connect-time guard for tenant-supplied mount endpoints.
    resolver: Arc<PublicOnlyResolver>,
    /// How long a cached mount incarnation may serve before its version
    /// is refreshed against the mount service.
    refresh_ttl: Duration,
}

/// Mounted incarnations are revalidated at most this often. Five seconds
/// keeps control-plane lookup traffic independent of data-plane QPS while
/// still picking up credential or endpoint rotations promptly.
const MOUNT_REFRESH_TTL: Duration = Duration::from_secs(5);

/// After a failed refresh, serve the cached incarnation briefly before
/// paying for another control-plane attempt. This bounds lookup traffic
/// during an outage without hiding recovery for long.
const MOUNT_FAILURE_RETRY: Duration = Duration::from_secs(1);

/// A cached mount is revalidated with a bounded budget independent of
/// the caller's own data-operation deadline. While one revalidation is
/// in flight, other stale-cache reads keep serving instead of joining
/// a control-plane stall.
const MOUNT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const MOUNT_REFRESH_IN_FLIGHT: Duration = Duration::from_secs(3);

/// Most mounted-bucket clients cached on one host.
const MAX_CACHED_CLIENTS: usize = 1024;
/// Most mounted-bucket clients cached for one bucket owner.
const MAX_CACHED_CLIENTS_PER_OWNER: usize = 64;

/// Mounted-bucket clients keyed by (owner, mount id).
///
/// Each owner has its own cap with least-recently-used eviction inside
/// that owner. When the host-wide cap is reached, the least recently
/// used client of the owner holding the most entries is dropped, and
/// only when that owner holds more entries than the requesting owner;
/// otherwise the requester's own oldest client goes. Heavy use by one
/// owner therefore never pushes out a lighter owner's clients. Clients
/// carry no state that outlives them (upload keys live in
/// [`SsecUploadKeys`]), so dropping one is always safe and inserting
/// never fails.
struct ClientCache<T> {
    entries: HashMap<(String, String), CachedClient<T>>,
    max_total: usize,
    max_per_owner: usize,
    tick: u64,
}

struct CachedClient<T> {
    version: String,
    client: T,
    last_used: u64,
    refreshed_at: Instant,
    failed_at: Option<Instant>,
    refreshing_until: Option<Instant>,
}

struct CachedLookup<T> {
    client: T,
    refreshed_at: Instant,
    failed_at: Option<Instant>,
    refreshing_until: Option<Instant>,
}

impl<T> Default for ClientCache<T> {
    fn default() -> Self {
        Self::new(MAX_CACHED_CLIENTS, MAX_CACHED_CLIENTS_PER_OWNER)
    }
}

impl<T> ClientCache<T> {
    fn new(max_total: usize, max_per_owner: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_total: max_total.max(1),
            max_per_owner: max_per_owner.max(1),
            tick: 0,
        }
    }
}

impl<T: Clone> ClientCache<T> {
    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    /// The cached client for this mount at `version`, marking it used.
    fn get(&mut self, owner: &str, mount: &str, version: &str) -> Option<T> {
        let tick = self.next_tick();
        let entry = self
            .entries
            .get_mut(&(owner.to_string(), mount.to_string()))?;
        if entry.version != version {
            return None;
        }
        entry.last_used = tick;
        Some(entry.client.clone())
    }

    /// The cached client regardless of its version. Resolution uses this
    /// before the lookup: a fresh entry can serve without contacting the
    /// mount service, and a stale one is an availability fallback when
    /// that service is unreachable.
    fn get_any(&mut self, owner: &str, mount: &str) -> Option<CachedLookup<T>> {
        let tick = self.next_tick();
        let entry = self
            .entries
            .get_mut(&(owner.to_string(), mount.to_string()))?;
        entry.last_used = tick;
        Some(CachedLookup {
            client: entry.client.clone(),
            refreshed_at: entry.refreshed_at,
            failed_at: entry.failed_at,
            refreshing_until: entry.refreshing_until,
        })
    }

    /// A successful control-plane refresh validates this entry's freshness
    /// even when the mount version did not change.
    fn mark_refreshed(&mut self, owner: &str, mount: &str) {
        if let Some(entry) = self
            .entries
            .get_mut(&(owner.to_string(), mount.to_string()))
        {
            entry.refreshed_at = Instant::now();
            entry.failed_at = None;
            entry.refreshing_until = None;
        }
    }

    fn remove(&mut self, owner: &str, mount: &str) {
        self.entries.remove(&(owner.to_string(), mount.to_string()));
    }

    /// Rate-limit retries while a cached client serves through a
    /// control-plane outage.
    fn mark_failed(&mut self, owner: &str, mount: &str) {
        if let Some(entry) = self
            .entries
            .get_mut(&(owner.to_string(), mount.to_string()))
        {
            entry.failed_at = Some(Instant::now());
            entry.refreshing_until = None;
        }
    }

    /// Claim the right to revalidate this entry. Other requests serve
    /// the stale client while the claim is visible; the time bound lets
    /// a cancelled caller's claim expire instead of wedging refreshes.
    fn begin_refresh(&mut self, owner: &str, mount: &str, claim: Duration) -> bool {
        let now = Instant::now();
        let Some(entry) = self
            .entries
            .get_mut(&(owner.to_string(), mount.to_string()))
        else {
            return true;
        };
        if entry
            .refreshing_until
            .is_some_and(|refreshing_until| refreshing_until > now)
        {
            return false;
        }
        entry.refreshing_until = Some(now + claim);
        true
    }

    fn owner_len(&self, owner: &str) -> usize {
        self.entries.keys().filter(|(o, _)| o == owner).count()
    }

    /// Least recently used entry of `owner`.
    fn owner_lru(&self, owner: &str) -> Option<(String, String)> {
        self.entries
            .iter()
            .filter(|((o, _), _)| o == owner)
            .min_by_key(|(_, e)| e.last_used)
            .map(|(k, _)| k.clone())
    }

    fn insert(&mut self, owner: &str, mount: &str, version: String, client: T) {
        let key = (owner.to_string(), mount.to_string());
        let tick = self.next_tick();
        if !self.entries.contains_key(&key) {
            let own = self.owner_len(owner);
            let victim = if own >= self.max_per_owner {
                self.owner_lru(owner)
            } else if self.entries.len() >= self.max_total {
                let mut counts: HashMap<&str, usize> = HashMap::new();
                for (o, _) in self.entries.keys() {
                    *counts.entry(o.as_str()).or_default() += 1;
                }
                let heaviest = counts
                    .into_iter()
                    .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)))
                    .filter(|(_, n)| *n > own)
                    .map(|(o, _)| o.to_string());
                match heaviest {
                    Some(heaviest) => self.owner_lru(&heaviest),
                    None => self.owner_lru(owner),
                }
            } else {
                None
            };
            if let Some(victim) = victim {
                self.entries.remove(&victim);
            }
        }
        self.entries.insert(
            key,
            CachedClient {
                version,
                client,
                last_used: tick,
                refreshed_at: Instant::now(),
                failed_at: None,
                refreshing_until: None,
            },
        );
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Default mounted-bucket object cap (matches the provider's default
/// `max_object_bytes`).
pub const DEFAULT_MOUNT_MAX_OBJECT_BYTES: u64 = 256 * 1024 * 1024;
impl std::fmt::Debug for MountedR2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MountedR2")
    }
}
impl MountedR2 {
    pub fn new(default: Arc<dyn R2Provider>) -> Self {
        Self {
            default,
            url: std::env::var("OF_R2_MOUNTS_URL").ok(),
            token_path: std::env::var_os("OF_R2_MOUNTS_TOKEN_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| "/run/of/secrets/cell-token".into()),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("HTTP client"),
            clients: Mutex::default(),
            upload_keys: Arc::default(),
            metadata_limiter: Arc::default(),
            max_object_bytes: DEFAULT_MOUNT_MAX_OBJECT_BYTES,
            resolver: Arc::new(PublicOnlyResolver::system()),
            refresh_ttl: MOUNT_REFRESH_TTL,
        }
    }

    /// Cap mounted-bucket objects at the provider's configured R2
    /// object size (bodies are buffered in memory up to this size).
    pub fn with_max_object_bytes(mut self, max_object_bytes: u64) -> Self {
        self.max_object_bytes = max_object_bytes;
        self
    }

    /// Share one metadata HEAD limiter across the default provider and
    /// mounted bucket clients.
    pub fn with_metadata_limiter(mut self, limiter: Arc<MetadataLimiter>) -> Self {
        self.metadata_limiter = limiter;
        self
    }

    /// Point mount lookups at a fixed service and token file (tests).
    #[cfg(test)]
    fn with_mounts_service(mut self, url: String, token_path: PathBuf) -> Self {
        self.url = Some(url);
        self.token_path = token_path;
        self
    }

    #[cfg(test)]
    fn with_mount_refresh_ttl(mut self, refresh_ttl: Duration) -> Self {
        self.refresh_ttl = refresh_ttl;
        self
    }

    async fn resolve(&self, ctx: &BindingContext) -> Result<Arc<dyn R2Provider>, ProviderError> {
        let BindingResource::R2Bucket { name } = ctx.resource() else {
            return Err(ProviderError::Internal);
        };
        if !is_mount(name) {
            return Ok(self.default.clone());
        }
        let unavailable = || ProviderError::R2ProviderUnavailable(None);
        let owner = ctx.tenant_id();
        let probe = name.starts_with("ofp_probe_");

        // Probe records are single-use and never cached. For ordinary
        // mounts, consult the cache before the network: fresh entries do
        // not turn data-plane QPS into mount-service QPS, and stale
        // entries remain available if that control-plane service is down.
        let cached = if probe {
            None
        } else {
            let mut cache = self.clients.lock().map_err(|_| unavailable())?;
            cache.get_any(owner, name)
        };
        if let Some(hit) = &cached {
            let retrying_too_soon = hit
                .failed_at
                .is_some_and(|failed_at| failed_at.elapsed() < MOUNT_FAILURE_RETRY);
            let refresh_in_flight = hit
                .refreshing_until
                .is_some_and(|until| until > Instant::now());
            if hit.refreshed_at.elapsed() < self.refresh_ttl
                || retrying_too_soon
                || refresh_in_flight
            {
                return Ok(hit.client.clone());
            }
        }
        let url = self.url.as_ref().ok_or_else(unavailable)?;
        let base = reqwest::Url::parse(url).map_err(|_| unavailable())?;
        if base.scheme() != "https"
            && !(base.scheme() == "http"
                && matches!(base.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")))
        {
            return Err(unavailable());
        }
        let token = of_securefs::load_service_secret(
            &self.token_path,
            of_securefs::SecretPurpose::Credential,
        )
        .map_err(|_| unavailable())?;
        let token = std::str::from_utf8(token.as_bytes()).map_err(|_| unavailable())?;
        if let Some(hit) = &cached {
            let refreshing_cached = {
                let mut cache = self.clients.lock().map_err(|_| unavailable())?;
                cache.begin_refresh(owner, name, MOUNT_REFRESH_IN_FLIGHT)
            };
            if !refreshing_cached {
                return Ok(hit.client.clone());
            }
        }
        let lookup_budget = if cached.is_some() {
            ctx.remaining().min(MOUNT_LOOKUP_TIMEOUT)
        } else {
            ctx.remaining()
        };
        let response = self
            .http
            .get(format!("{url}/{name}"))
            .query(&[("team", ctx.tenant_id())])
            .bearer_auth(token.trim())
            .timeout(lookup_budget)
            .send()
            .await;

        // Only control-plane unavailability falls back to a stale cached
        // incarnation. A definitive client error, or a syntactically valid
        // but unusable mount record below, fails closed so deleting or
        // replacing a mount cannot be bypassed by its old client. Timeouts
        // and rate limiting remain retryable control-plane pressure.
        let lookup_error = |response: Option<&reqwest::Response>| {
            if let Some(hit) = &cached {
                let hard_rejection = response.is_some_and(|response| {
                    response.status().is_client_error()
                        && !matches!(response.status().as_u16(), 408 | 429)
                });
                if hard_rejection {
                    // A definitive rejection invalidates the incarnation:
                    // a later outage must not resurrect a mount that was
                    // already observed as removed or unauthorized.
                    if let Ok(mut cache) = self.clients.lock() {
                        cache.remove(owner, name);
                    }
                } else {
                    if let Ok(mut cache) = self.clients.lock() {
                        cache.mark_failed(owner, name);
                    }
                    return Some(hit.client.clone());
                }
            }
            None
        };
        let response = match response {
            Ok(response) => response,
            Err(_) => {
                if let Some(provider) = lookup_error(None) {
                    return Ok(provider);
                }
                return Err(unavailable());
            }
        };
        if !response.status().is_success() {
            if let Some(provider) = lookup_error(Some(&response)) {
                return Ok(provider);
            }
            return Err(unavailable());
        }
        let invalidate_cached = || {
            if cached.is_some() {
                if let Ok(mut cache) = self.clients.lock() {
                    cache.remove(owner, name);
                }
            }
        };
        let m: Mount = match response.json().await {
            Ok(mount) => mount,
            Err(_) => {
                // A malformed body is control-plane unavailability, not
                // evidence that the mount changed. Serve the validated
                // stale incarnation; definitive unusable records below
                // still invalidate it.
                if let Some(provider) = lookup_error(None) {
                    return Ok(provider);
                }
                return Err(unavailable());
            }
        };
        {
            let mut cache = self.clients.lock().map_err(|_| unavailable())?;
            if let Some(provider) = cache.get(owner, name, &m.version) {
                cache.mark_refreshed(owner, name);
                return Ok(provider);
            }
        }
        let operator_endpoint = if m.kind == "s3" {
            std::env::var("OF_R2_MOUNT_S3_ENDPOINT").ok()
        } else {
            None
        };
        let scan_uploads_locally = operator_endpoint.is_some();
        // The operator override is trusted as configured (it may be an
        // in-cluster store). A tenant-supplied endpoint must satisfy the
        // shared object-store endpoint policy — https with no credentials,
        // query, fragment or path — so the signed request and object body
        // are never sent over cleartext HTTP.
        let endpoint = match operator_endpoint {
            Some(endpoint) => endpoint,
            None => {
                if of_objstore::endpoint::validate_object_store_endpoint(&m.endpoint, false)
                    .is_err()
                {
                    invalidate_cached();
                    return Err(unavailable());
                }
                m.endpoint
            }
        };
        // A tenant-supplied endpoint is held to the public-only policy on
        // every connection.
        let guard = if scan_uploads_locally {
            None
        } else {
            Some(self.resolver.clone())
        };
        let provider = match S3R2Provider::mounted(
            S3Config {
                endpoint,
                region: m.region,
                bucket: m.bucket,
                access_key: m.access_key_id,
                secret_key: SecretString::new(m.secret_access_key),
                timeout: Duration::from_secs(30),
                max_object_bytes: self.max_object_bytes,
                conditional_writes: true,
                multipart_ttl_ms: 604800000,
            },
            m.prefix,
            scan_uploads_locally,
            guard,
        ) {
            Ok(provider) => provider,
            Err(_) => {
                invalidate_cached();
                return Err(unavailable());
            }
        }
        .with_upload_keys(self.upload_keys.clone())
        .with_metadata_limiter(self.metadata_limiter.clone());
        let provider = Arc::new(provider);
        // Probe ids are single-use and carry candidate credentials.
        if !probe {
            let mut cache = self.clients.lock().map_err(|_| unavailable())?;
            cache.insert(owner, name, m.version, provider.clone());
        }
        Ok(provider)
    }
}

#[async_trait]
impl R2Provider for MountedR2 {
    async fn has_uploads(&self, ctx: &BindingContext) -> Result<bool, ProviderError> {
        self.resolve(ctx).await?.has_uploads(ctx).await
    }

    async fn head(
        &self,
        ctx: &BindingContext,
        key: &str,
    ) -> Result<Option<R2ObjectMetadata>, ProviderError> {
        self.resolve(ctx).await?.head(ctx, key).await
    }
    async fn get(
        &self,
        ctx: &BindingContext,
        key: &str,
        range: Option<R2Range>,
        only_if: Option<&R2Condition>,
        ssec_key: Option<&R2SsecKey>,
    ) -> Result<R2GetResult, ProviderError> {
        self.resolve(ctx)
            .await?
            .get(ctx, key, range, only_if, ssec_key)
            .await
    }
    async fn put(
        &self,
        ctx: &BindingContext,
        key: &str,
        body: &[u8],
        options: &R2PutOptions,
    ) -> Result<Option<R2ObjectMetadata>, ProviderError> {
        self.resolve(ctx).await?.put(ctx, key, body, options).await
    }
    async fn delete(&self, ctx: &BindingContext, keys: &[String]) -> Result<(), ProviderError> {
        self.resolve(ctx).await?.delete(ctx, keys).await
    }
    async fn list(
        &self,
        ctx: &BindingContext,
        prefix: &str,
        delimiter: Option<&str>,
        after: Option<&str>,
        resume: bool,
        limit: u16,
    ) -> Result<R2ListPage, ProviderError> {
        self.resolve(ctx)
            .await?
            .list(ctx, prefix, delimiter, after, resume, limit)
            .await
    }
    async fn create_multipart(
        &self,
        ctx: &BindingContext,
        key: &str,
        options: &wire::R2MultipartCreateOptions,
    ) -> Result<wire::MultipartCreateResult, ProviderError> {
        self.resolve(ctx)
            .await?
            .create_multipart(ctx, key, options)
            .await
    }
    async fn upload_part(
        &self,
        ctx: &BindingContext,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
        ssec_key: Option<&R2SsecKey>,
    ) -> Result<wire::R2UploadedPart, ProviderError> {
        self.resolve(ctx)
            .await?
            .upload_part(ctx, key, upload_id, part_number, body, ssec_key)
            .await
    }
    async fn complete_multipart(
        &self,
        ctx: &BindingContext,
        key: &str,
        upload_id: &str,
        parts: &[R2UploadedPart],
    ) -> Result<Option<R2ObjectMetadata>, ProviderError> {
        self.resolve(ctx)
            .await?
            .complete_multipart(ctx, key, upload_id, parts)
            .await
    }
    async fn abort_multipart(
        &self,
        ctx: &BindingContext,
        key: &str,
        upload_id: &str,
    ) -> Result<(), ProviderError> {
        self.resolve(ctx)
            .await?
            .abort_multipart(ctx, key, upload_id)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_owner_filling_the_cache_keeps_other_owners_clients() {
        let mut cache: ClientCache<u32> = ClientCache::new(8, 4);
        cache.insert("owner-b", "ofp-b", "v1".into(), 7);
        for i in 0..2_000u32 {
            cache.insert("owner-a", &format!("ofp-a{i}"), "v1".into(), i);
        }
        assert_eq!(cache.get("owner-b", "ofp-b", "v1"), Some(7));
        assert_eq!(cache.owner_len("owner-a"), 4);
        assert!(cache.len() <= 8);
        // Least recently used within the owner goes first.
        assert_eq!(cache.get("owner-a", "ofp-a1999", "v1"), Some(1999));
        assert_eq!(cache.get("owner-a", "ofp-a0", "v1"), None);
    }

    #[test]
    fn full_cache_takes_room_from_the_heaviest_owner_and_never_refuses() {
        let mut cache: ClientCache<u32> = ClientCache::new(6, 4);
        for i in 0..4u32 {
            cache.insert("heavy", &format!("ofp-h{i}"), "v1".into(), i);
        }
        cache.insert("light", "ofp-l0", "v1".into(), 100);
        cache.insert("light", "ofp-l1", "v1".into(), 101);
        assert_eq!(cache.len(), 6);
        // A new owner gets in; room comes from the heaviest owner's
        // least recently used client, not from the light owner.
        cache.get("heavy", "ofp-h0", "v1");
        cache.insert("new", "ofp-n0", "v1".into(), 200);
        assert_eq!(cache.get("new", "ofp-n0", "v1"), Some(200));
        assert_eq!(cache.get("heavy", "ofp-h1", "v1"), None);
        assert_eq!(cache.get("heavy", "ofp-h0", "v1"), Some(0));
        assert_eq!(cache.get("light", "ofp-l0", "v1"), Some(100));
        assert_eq!(cache.get("light", "ofp-l1", "v1"), Some(101));
        assert_eq!(cache.len(), 6);
    }

    #[test]
    fn cache_entries_are_scoped_by_owner_and_version() {
        let mut cache: ClientCache<u32> = ClientCache::new(8, 4);
        cache.insert("owner-a", "ofp-x", "v1".into(), 1);
        assert_eq!(cache.get("owner-b", "ofp-x", "v1"), None);
        assert_eq!(cache.get("owner-a", "ofp-x", "v2"), None);
        cache.insert("owner-a", "ofp-x", "v2".into(), 2);
        assert_eq!(cache.get("owner-a", "ofp-x", "v2"), Some(2));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn mount_object_cap_follows_provider_config() {
        let backend: Arc<dyn R2Provider> = Arc::new(super::super::memory::MemoryR2Provider::new());
        let m = MountedR2::new(backend.clone());
        assert_eq!(m.max_object_bytes, DEFAULT_MOUNT_MAX_OBJECT_BYTES);
        assert!(m.max_object_bytes < 5 * 1024 * 1024 * 1024);
        let m = MountedR2::new(backend).with_max_object_bytes(8 * 1024 * 1024);
        assert_eq!(m.max_object_bytes, 8 * 1024 * 1024);
    }

    fn mount_ctx(name: &str) -> BindingContext {
        BindingContext::grant(
            "tenant-fixture".to_string(),
            "w-fixture".to_string(),
            "v-fixture".to_string(),
            "w-fixture~BUCKET".to_string(),
            "BUCKET".to_string(),
            BindingResource::R2Bucket {
                name: name.to_string(),
            },
            crate::context::Permissions {
                read: true,
                write: true,
            },
            1,
            1,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
    }

    /// Local mount service returning one record for every lookup. The
    /// returned counter is the number of mount-record lookups.
    fn mount_service(endpoint: &str) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        mount_service_with_status(endpoint, "200 OK")
    }

    fn mount_service_with_status(
        endpoint: &str,
        status: &str,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        mount_service_with_status_and_version(endpoint, status, "v1")
    }

    fn mount_service_with_status_and_version(
        endpoint: &str,
        status: &str,
        version: &str,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let record = serde_json::json!({
            "type": "s3",
            "endpoint": endpoint,
            "region": "auto",
            "bucket": "physical",
            "prefix": "pfx/",
            "accessKeyId": "ak",
            "secretAccessKey": "sk",
            "version": version,
        })
        .to_string();
        let status = status.to_string();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let lookups = Arc::new(AtomicUsize::new(0));
        let counter = lookups.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut stream) = conn else { continue };
                counter.fetch_add(1, Ordering::SeqCst);
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                let head = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    record.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(record.as_bytes());
            }
        });
        (format!("http://{addr}"), lookups)
    }

    /// Local mount service that accepts but never answers, used to
    /// prove concurrent refreshes do not join the same stall.
    fn hanging_mount_service() -> String {
        use std::io::Read;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut stream) = conn else { continue };
                std::thread::spawn(move || {
                    let mut request = [0u8; 4096];
                    let _ = stream.read(&mut request);
                    std::thread::sleep(Duration::from_secs(30));
                });
            }
        });
        format!("http://{addr}")
    }

    fn mount_token() -> tempfile::NamedTempFile {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let mut token = tempfile::NamedTempFile::new().unwrap();
        token
            .write_all(b"0123456789abcdef0123456789abcdef")
            .unwrap();
        token.flush().unwrap();
        std::fs::set_permissions(token.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        token
    }

    #[tokio::test]
    async fn stale_cached_mount_survives_a_mount_service_outage() {
        use std::sync::atomic::Ordering;

        let token = mount_token();
        let token_path = token.path().to_path_buf();
        let backend: Arc<dyn R2Provider> = Arc::new(super::super::memory::MemoryR2Provider::new());
        let (url, lookups) = mount_service("https://s3.example.com");
        let mut mounted = MountedR2::new(backend)
            .with_mounts_service(url, token_path)
            .with_mount_refresh_ttl(Duration::ZERO);
        let ctx = mount_ctx("ofp-00000000000000000000000003");
        let first = mounted.resolve(&ctx).await.expect("initial mount resolves");
        assert_eq!(lookups.load(Ordering::SeqCst), 1);

        // Replace the service address with a closed localhost port. The
        // next refresh cannot connect, but the already validated client
        // continues to serve the data plane instead of failing every op.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        mounted.url = Some(format!("http://{closed_addr}"));
        let second = mounted
            .resolve(&ctx)
            .await
            .expect("stale cached client survives lookup outage");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(lookups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn failed_mount_refresh_is_rate_limited_while_cached_client_serves() {
        use std::sync::atomic::Ordering;

        let token = mount_token();
        let token_path = token.path().to_path_buf();
        let backend: Arc<dyn R2Provider> = Arc::new(super::super::memory::MemoryR2Provider::new());
        let (initial_url, _) = mount_service("https://s3.example.com");
        let (outage_url, outage_lookups) =
            mount_service_with_status("https://s3.example.com", "500 Internal Server Error");
        let mut mounted = MountedR2::new(backend)
            .with_mounts_service(initial_url, token_path)
            .with_mount_refresh_ttl(Duration::ZERO);
        let ctx = mount_ctx("ofp-00000000000000000000000004");
        let first = mounted.resolve(&ctx).await.expect("initial mount resolves");

        mounted.url = Some(outage_url);
        let second = mounted
            .resolve(&ctx)
            .await
            .expect("cached client serves through the failed refresh");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(outage_lookups.load(Ordering::SeqCst), 1);

        // Retry backoff keeps the outage from turning every data-plane op
        // back into a mount-service connection attempt. The cached client
        // is still the exact validated incarnation.
        let third = mounted
            .resolve(&ctx)
            .await
            .expect("retry backoff serves the cached client immediately");
        assert!(Arc::ptr_eq(&first, &third));
        assert_eq!(outage_lookups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_stale_reads_do_not_join_an_in_flight_mount_refresh() {
        let token = mount_token();
        let token_path = token.path().to_path_buf();
        let backend: Arc<dyn R2Provider> = Arc::new(super::super::memory::MemoryR2Provider::new());
        let (initial_url, _) = mount_service("https://s3.example.com");
        let mut mounted = MountedR2::new(backend)
            .with_mounts_service(initial_url, token_path)
            .with_mount_refresh_ttl(Duration::ZERO);
        let ctx = mount_ctx("ofp-00000000000000000000000007");
        let first_client = mounted.resolve(&ctx).await.expect("initial mount resolves");

        mounted.url = Some(hanging_mount_service());
        let mut first_refresh = Box::pin(mounted.resolve(&ctx));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut first_refresh)
                .await
                .is_err(),
            "the first refresh waits for the hanging mount service"
        );

        // The refresh claim is already visible, so a concurrent read uses
        // the validated stale client instead of joining the control-plane
        // stall. Dropping the first future then simulates caller timeout;
        // the time-bounded claim eventually permits one retry.
        let second = tokio::time::timeout(Duration::from_millis(200), mounted.resolve(&ctx))
            .await
            .expect("concurrent read does not join the hanging refresh")
            .expect("cached client remains available");
        assert!(Arc::ptr_eq(&first_client, &second));
        drop(first_refresh);
    }

    #[tokio::test]
    async fn definite_mount_removal_does_not_fall_back_to_the_stale_client() {
        let token = mount_token();
        let token_path = token.path().to_path_buf();
        let backend: Arc<dyn R2Provider> = Arc::new(super::super::memory::MemoryR2Provider::new());
        let (initial_url, _) = mount_service("https://s3.example.com");
        let (removed_url, _) = mount_service_with_status("https://s3.example.com", "404 Not Found");
        let (outage_url, _) =
            mount_service_with_status("https://s3.example.com", "500 Internal Server Error");
        let mut mounted = MountedR2::new(backend)
            .with_mounts_service(initial_url, token_path)
            .with_mount_refresh_ttl(Duration::ZERO);
        let ctx = mount_ctx("ofp-00000000000000000000000005");
        mounted.resolve(&ctx).await.expect("initial mount resolves");

        mounted.url = Some(removed_url);
        assert!(matches!(
            mounted.resolve(&ctx).await,
            Err(ProviderError::R2ProviderUnavailable(_))
        ));

        // The definitive removal invalidates the cache entry. A later
        // control-plane outage must not resurrect the removed mount.
        mounted.url = Some(outage_url);
        assert!(matches!(
            mounted.resolve(&ctx).await,
            Err(ProviderError::R2ProviderUnavailable(_))
        ));
    }

    #[tokio::test]
    async fn unusable_refreshed_mount_invalidates_the_stale_client() {
        let token = mount_token();
        let token_path = token.path().to_path_buf();
        let backend: Arc<dyn R2Provider> = Arc::new(super::super::memory::MemoryR2Provider::new());
        let (initial_url, _) = mount_service("https://s3.example.com");
        let (invalid_url, _) =
            mount_service_with_status_and_version("http://s3.example.com:9000", "200 OK", "v2");
        let (outage_url, _) =
            mount_service_with_status("https://s3.example.com", "500 Internal Server Error");
        let mut mounted = MountedR2::new(backend)
            .with_mounts_service(initial_url, token_path)
            .with_mount_refresh_ttl(Duration::ZERO);
        let ctx = mount_ctx("ofp-00000000000000000000000006");
        mounted.resolve(&ctx).await.expect("initial mount resolves");

        // A successful control-plane response whose replacement record is
        // unusable fails closed and invalidates the prior incarnation.
        mounted.url = Some(invalid_url);
        assert!(matches!(
            mounted.resolve(&ctx).await,
            Err(ProviderError::R2ProviderUnavailable(_))
        ));
        mounted.url = Some(outage_url);
        assert!(matches!(
            mounted.resolve(&ctx).await,
            Err(ProviderError::R2ProviderUnavailable(_))
        ));
    }

    #[tokio::test]
    async fn tenant_mount_endpoint_must_be_https_before_a_client_is_built() {
        use std::sync::atomic::Ordering;

        let token = mount_token();
        let token_path = token.path().to_path_buf();
        let backend: Arc<dyn R2Provider> = Arc::new(super::super::memory::MemoryR2Provider::new());

        // https passes the shared endpoint policy and is cached without
        // any request to the object store.
        let (url, lookups) = mount_service("https://s3.example.com");
        let mounted = MountedR2::new(backend.clone()).with_mounts_service(url, token_path.clone());
        let ctx = mount_ctx("ofp-00000000000000000000000001");
        mounted
            .resolve(&ctx)
            .await
            .expect("https endpoint accepted");
        assert_eq!(mounted.clients.lock().unwrap().len(), 1);
        assert_eq!(lookups.load(Ordering::SeqCst), 1);
        // A fresh cache entry serves without another mount-service
        // lookup, so data-plane operation rates do not become
        // control-plane lookup rates.
        mounted
            .resolve(&ctx)
            .await
            .expect("fresh cached client serves without a lookup");
        assert_eq!(lookups.load(Ordering::SeqCst), 1);

        // A tenant-supplied cleartext endpoint is refused before a client
        // exists: no object request is issued and nothing is cached.
        let (url, lookups) = mount_service("http://s3.example.com:9000");
        let mounted = MountedR2::new(backend).with_mounts_service(url, token_path);
        let ctx = mount_ctx("ofp-00000000000000000000000002");
        assert!(matches!(
            mounted.head(&ctx, "k").await,
            Err(ProviderError::R2ProviderUnavailable(_))
        ));
        assert!(matches!(
            mounted
                .put(&ctx, "k", b"payload", &R2PutOptions::default())
                .await,
            Err(ProviderError::R2ProviderUnavailable(_))
        ));
        assert!(matches!(
            mounted.delete(&ctx, &["k".to_string()]).await,
            Err(ProviderError::R2ProviderUnavailable(_))
        ));
        assert_eq!(mounted.clients.lock().unwrap().len(), 0);
        assert_eq!(lookups.load(Ordering::SeqCst), 3);
    }
}
