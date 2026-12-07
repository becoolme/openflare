//! Resolve managed bucket incarnations through the cell-authenticated plane.
//! Ordinary buckets keep using the configured cell backend without a network lookup.
use super::s3::{S3Config, SecretString};
use super::*;
use crate::context::BindingResource;
use crate::egress_guard::PublicOnlyResolver;
use serde::Deserialize;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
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
    http: reqwest::Client,
    clients: Mutex<HashMap<String, (String, Arc<S3R2Provider>)>>,
    /// Single-part object cap for mounted buckets — the provider's
    /// configured R2 cap, never larger.
    max_object_bytes: u64,
    /// Connect-time guard for tenant-supplied mount endpoints.
    resolver: Arc<PublicOnlyResolver>,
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
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("HTTP client"),
            clients: Mutex::default(),
            max_object_bytes: DEFAULT_MOUNT_MAX_OBJECT_BYTES,
            resolver: Arc::new(PublicOnlyResolver::system()),
        }
    }

    /// Cap mounted-bucket objects at the provider's configured R2
    /// object size (bodies are buffered in memory up to this size).
    pub fn with_max_object_bytes(mut self, max_object_bytes: u64) -> Self {
        self.max_object_bytes = max_object_bytes;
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
        let url = self.url.as_ref().ok_or_else(unavailable)?;
        let path = std::env::var("OF_R2_MOUNTS_TOKEN_FILE")
            .unwrap_or_else(|_| "/run/of/secrets/cell-token".into());
        let base = reqwest::Url::parse(url).map_err(|_| unavailable())?;
        if base.scheme() != "https"
            && !(base.scheme() == "http"
                && matches!(base.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")))
        {
            return Err(unavailable());
        }
        let token = of_securefs::load_service_secret(
            std::path::Path::new(&path),
            of_securefs::SecretPurpose::Credential,
        )
        .map_err(|_| unavailable())?;
        let token = std::str::from_utf8(token.as_bytes()).map_err(|_| unavailable())?;
        let res = self
            .http
            .get(format!("{url}/{name}"))
            .query(&[("team", ctx.tenant_id())])
            .bearer_auth(token.trim())
            .timeout(ctx.remaining())
            .send()
            .await
            .map_err(|_| unavailable())?;
        if !res.status().is_success() {
            return Err(unavailable());
        }
        let m: Mount = res.json().await.map_err(|_| unavailable())?;
        let mut cache = self.clients.lock().map_err(|_| unavailable())?;
        if let Some((version, provider)) = cache.get(name) {
            if version == &m.version {
                return Ok(provider.clone());
            }
        }
        let custom_endpoint = if m.kind == "s3" {
            std::env::var("OF_R2_MOUNT_S3_ENDPOINT").ok()
        } else {
            None
        };
        let scan_uploads_locally = custom_endpoint.is_some();
        // The operator override is trusted as configured (it may be an
        // in-cluster store); a tenant-supplied endpoint is held to the
        // public-only policy on every connection.
        let guard = if custom_endpoint.is_some() {
            None
        } else {
            Some(self.resolver.clone())
        };
        let mut provider = S3R2Provider::mounted(
            S3Config {
                endpoint: custom_endpoint.unwrap_or(m.endpoint),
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
        )?;
        if let Some((_, previous)) = cache.get(name) {
            provider.retain_uploads_from(previous);
        }
        let provider = Arc::new(provider);
        // Probe ids are single-use and carry candidate credentials.
        if !name.starts_with("ofp_probe_") {
            if cache.len() >= 1024 && !cache.contains_key(name) {
                cache.retain(|_, (_, client)| {
                    Arc::strong_count(client) > 1 || client.has_encrypted_uploads()
                });
            }
            if cache.len() >= 1024 && !cache.contains_key(name) {
                return Err(unavailable());
            }
            cache.insert(name.clone(), (m.version, provider.clone()));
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
        limit: u16,
    ) -> Result<R2ListPage, ProviderError> {
        self.resolve(ctx)
            .await?
            .list(ctx, prefix, delimiter, after, limit)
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
    fn mount_object_cap_follows_provider_config() {
        let backend: Arc<dyn R2Provider> = Arc::new(super::super::memory::MemoryR2Provider::new());
        let m = MountedR2::new(backend.clone());
        assert_eq!(m.max_object_bytes, DEFAULT_MOUNT_MAX_OBJECT_BYTES);
        assert!(m.max_object_bytes < 5 * 1024 * 1024 * 1024);
        let m = MountedR2::new(backend).with_max_object_bytes(8 * 1024 * 1024);
        assert_eq!(m.max_object_bytes, 8 * 1024 * 1024);
    }
}
