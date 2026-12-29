//! Durable, bounded completion evidence for S3 multipart retries.
//!
//! Each upload attempt gets one small marker object under a reserved
//! top-level prefix. Create saves the upload identity, Complete adds the
//! expected composite etag, and only a matching HEAD can add metadata.
//! A definitively rejected Complete clears only that etag again so another
//! replica can still retry the open upload. Markers are keyed per exact
//! upload id, carry their own expiry, and are garbage-collected on later
//! writes (expired first, then oldest past the per-bucket cap).

use super::{now_ms, S3R2Provider, S3_MAX_ERROR_BODY_BYTES, S3_MAX_XML_BODY_BYTES};
use crate::context::BindingContext;
use crate::encoding::segment_encode;
use crate::error::ProviderError;
use crate::r2::completion::{CompletedMultipart, MAX_COMPLETION_RECORDS};
use crate::r2::wire::{etag_matches, R2ObjectMetadata, R2SsecKey};
use crate::upstream_body::read_body_capped;
use of_objstore::sigv4::{self, SignedRequest};
use of_objstore::xml::from_str_bounded as xml_from_str;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

const COMPLETION_PREFIX: &str = "of-mp-complete";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CompletionMarker {
    upload_id: String,
    key: String,
    expected_etag: String,
    expires_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_uploaded: Option<i64>,
    /// Present only once this exact upload is proven committed.
    metadata: Option<R2ObjectMetadata>,
}

impl CompletionMarker {
    fn matches_object(&self, metadata: &R2ObjectMetadata) -> bool {
        self.expected_version.as_ref() == Some(&metadata.version)
            && self.expected_uploaded == Some(metadata.uploaded)
            && etag_matches(&self.expected_etag, &metadata.etag)
    }
}

/// Create-time identity for in-flight uploads on this provider instance.
/// The uuid version and create timestamp are stored in the completed
/// object's headers by S3, so matching them proves the object came from
/// this exact upload's create session.
#[derive(Debug, Default)]
pub(super) struct UploadSessions {
    state: Mutex<HashMap<(String, String, String), UploadSession>>,
}

#[derive(Debug)]
struct UploadSession {
    version: String,
    uploaded: i64,
    expires_at_ms: i64,
}

const MAX_UPLOAD_SESSIONS: usize = 2048;

impl UploadSessions {
    pub(super) fn remember(
        &self,
        scope: (&str, &str),
        upload_id: &str,
        version: String,
        uploaded: i64,
        expires_at_ms: i64,
        now_ms: i64,
    ) {
        let mut map = self.state.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, session| session.expires_at_ms > now_ms);
        if map.len() >= MAX_UPLOAD_SESSIONS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, session)| session.expires_at_ms)
                .map(|(id, _)| id.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(
            (
                scope.0.to_string(),
                scope.1.to_string(),
                upload_id.to_string(),
            ),
            UploadSession {
                version,
                uploaded,
                expires_at_ms,
            },
        );
    }

    pub(super) fn get(
        &self,
        owner: &str,
        bucket: &str,
        upload_id: &str,
        now_ms: i64,
    ) -> Option<(String, i64)> {
        let mut map = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = (owner.to_string(), bucket.to_string(), upload_id.to_string());
        let session = map.get(&id)?;
        if session.expires_at_ms <= now_ms {
            map.remove(&id);
            return None;
        }
        Some((session.version.clone(), session.uploaded))
    }

    pub(super) fn forget(&self, owner: &str, bucket: &str, upload_id: &str) {
        let mut map = self.state.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&(owner.to_string(), bucket.to_string(), upload_id.to_string()));
    }
}

impl S3R2Provider {
    fn completion_bucket_prefix(&self, ctx: &BindingContext) -> String {
        use sha2::Digest;
        let mount = self.mount_prefix.as_deref().unwrap_or("");
        let mount_hash = hex::encode(&sha2::Sha256::digest(mount.as_bytes())[..8]);
        let (tenant, bucket) = Self::upload_scope(ctx);
        format!(
            "{COMPLETION_PREFIX}/{mount_hash}/{}/{}/",
            segment_encode(tenant),
            segment_encode(bucket)
        )
    }

    fn completion_marker_key(&self, ctx: &BindingContext, upload_id: &str) -> String {
        use sha2::Digest;
        format!(
            "{}{}",
            self.completion_bucket_prefix(ctx),
            hex::encode(sha2::Sha256::digest(upload_id.as_bytes()))
        )
    }

    async fn write_completion_marker(
        &self,
        ctx: &BindingContext,
        marker: &CompletionMarker,
        if_match: Option<&str>,
        deadline: Duration,
    ) -> Result<(), ProviderError> {
        let key = self.completion_marker_key(ctx, &marker.upload_id);
        let body =
            serde_json::to_vec(marker).map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
        if let Some(etag) = if_match {
            headers.push(("if-match".to_string(), etag.to_string()));
        }
        let req = SignedRequest {
            method: Method::PUT,
            path: format!("/{}/{}", self.config.bucket, sigv4::uri_escape(&key, false)),
            query: Vec::new(),
            headers,
            body,
        };
        let response = self.send(req, deadline).await?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(self.s3_error(response, deadline).await)
        }
    }

    async fn read_completion_marker(
        &self,
        ctx: &BindingContext,
        upload_id: &str,
        deadline: Duration,
    ) -> Result<Option<(CompletionMarker, Option<String>)>, ProviderError> {
        let key = self.completion_marker_key(ctx, upload_id);
        let req = SignedRequest {
            method: Method::GET,
            path: format!("/{}/{}", self.config.bucket, sigv4::uri_escape(&key, false)),
            query: Vec::new(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = self.send(req, deadline).await?;
        if response.status().as_u16() == 404 {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(self.s3_error(response, deadline).await);
        }
        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = tokio::time::timeout(
            deadline,
            read_body_capped(response, S3_MAX_ERROR_BODY_BYTES),
        )
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        Ok(serde_json::from_slice(&bytes)
            .ok()
            .map(|marker| (marker, etag)))
    }

    async fn delete_marker_key(&self, key: &str, deadline: Duration) {
        let req = SignedRequest {
            method: Method::DELETE,
            path: format!("/{}/{}", self.config.bucket, sigv4::uri_escape(key, false)),
            query: Vec::new(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let _ = self.send(req, deadline).await;
    }

    async fn delete_completion_marker(
        &self,
        ctx: &BindingContext,
        upload_id: &str,
        deadline: Duration,
    ) {
        let key = self.completion_marker_key(ctx, upload_id);
        self.delete_marker_key(&key, deadline).await;
    }

    async fn gc_completion_markers(&self, ctx: &BindingContext) {
        #[derive(Deserialize)]
        struct ListBucketResult {
            #[serde(rename = "Contents", default)]
            contents: Vec<CompletionObject>,
        }
        #[derive(Deserialize)]
        struct CompletionObject {
            #[serde(rename = "Key")]
            key: String,
            #[serde(rename = "LastModified", default)]
            last_modified: String,
        }
        let prefix = self.completion_bucket_prefix(ctx);
        let started = tokio::time::Instant::now();
        let budget = ctx.remaining();
        let left = || {
            budget
                .checked_sub(started.elapsed())
                .filter(|remaining| !remaining.is_zero())
        };
        let Some(deadline) = left() else {
            return;
        };
        let req = SignedRequest {
            method: Method::GET,
            path: format!("/{}", self.config.bucket),
            query: vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), prefix),
                ("max-keys".to_string(), "1000".to_string()),
            ],
            headers: Vec::new(),
            body: Vec::new(),
        };
        let Ok(response) = self.send(req, deadline).await else {
            return;
        };
        if !response.status().is_success() {
            return;
        }
        let Some(deadline) = left() else {
            return;
        };
        let Some(bytes) =
            tokio::time::timeout(deadline, read_body_capped(response, S3_MAX_XML_BODY_BYTES))
                .await
                .ok()
                .and_then(Result::ok)
        else {
            return;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return;
        };
        let Ok(page) = xml_from_str::<ListBucketResult>(text) else {
            return;
        };
        let now = now_ms();
        let ttl = self.config.multipart_ttl_ms;
        let mut live: Vec<(i64, String)> = Vec::new();
        for object in page.contents {
            let modified = chrono::DateTime::parse_from_rfc3339(&object.last_modified)
                .map(|d| d.timestamp_millis())
                .unwrap_or(now);
            if modified.saturating_add(ttl) <= now {
                let Some(deadline) = left() else {
                    return;
                };
                self.delete_marker_key(&object.key, deadline).await;
            } else {
                live.push((modified, object.key));
            }
        }
        if live.len() >= MAX_COMPLETION_RECORDS {
            live.sort_by_key(|(modified, _)| *modified);
            let remove = live.len() + 1 - MAX_COMPLETION_RECORDS;
            for (_, key) in live.into_iter().take(remove) {
                let Some(deadline) = left() else {
                    return;
                };
                self.delete_marker_key(&key, deadline).await;
            }
        }
    }

    // Persist the create-time identity before handing the id to a caller.
    // An empty etag represents a creation, never evidence of a completion.
    // The in-memory session also works when durable markers are unavailable.
    pub(super) async fn record_upload_intent(
        &self,
        ctx: &BindingContext,
        upload_id: &str,
        key: &str,
        expected_etag: Option<&str>,
    ) -> Result<CompletionMarker, ProviderError> {
        let now = now_ms();
        let (tenant, bucket) = Self::upload_scope(ctx);
        let (version, uploaded) = match self.sessions.get(tenant, bucket, upload_id, now) {
            Some(identity) => identity,
            None => {
                // A different replica may have created the upload. Never
                // replace its identity with an etag-only pending marker.
                let previous = self
                    .read_completion_marker(ctx, upload_id, ctx.remaining())
                    .await?
                    .map(|(marker, _)| marker)
                    .filter(|m| m.upload_id == upload_id && m.key == key && m.expires_at_ms > now)
                    .ok_or(ProviderError::R2ResultUnknown(None))?;
                previous
                    .expected_version
                    .zip(previous.expected_uploaded)
                    .ok_or(ProviderError::R2ResultUnknown(None))?
            }
        };
        let marker = CompletionMarker {
            upload_id: upload_id.to_string(),
            key: key.to_string(),
            expected_etag: expected_etag.unwrap_or_default().to_string(),
            expires_at_ms: uploaded.saturating_add(self.config.multipart_ttl_ms),
            expected_version: Some(version),
            expected_uploaded: Some(uploaded),
            metadata: None,
        };
        // Collect before adding a new marker. Never wait for another
        // tenant's LIST or evict our own identity during confirmation.
        if expected_etag.is_none() {
            if let Ok(_gc) = self.completion_markers.try_lock() {
                self.gc_completion_markers(ctx).await;
            }
        }
        let _ = self
            .write_completion_marker(ctx, &marker, None, ctx.remaining())
            .await;
        Ok(marker)
    }

    /// Both a successful Complete and a lost response race with other
    /// writers to this key. Identical part bytes alone cannot select a writer.
    pub(super) async fn confirm_completion_head(
        &self,
        ctx: &BindingContext,
        physical: &str,
        marker: &CompletionMarker,
        result_etag: Option<&str>,
        ssec: Option<&R2SsecKey>,
    ) -> Result<Option<R2ObjectMetadata>, ProviderError> {
        let headers = match self.s3_head(physical, ssec, ctx.remaining()).await {
            Ok(Some(headers)) => headers,
            Ok(None) if result_etag.is_none() => {
                // A still-live upload can retry on another replica.
                return Err(ProviderError::R2ProviderUnavailable(None));
            }
            Ok(None) => return Err(ProviderError::R2ResultUnknown(None)),
            Err(e) => return Err(ProviderError::R2ResultUnknown(e.upstream_detail().cloned())),
        };
        let committed = self.decode_head(&marker.key, &headers, None)?;
        if !marker.matches_object(&committed)
            || result_etag.is_some_and(|etag| !etag_matches(etag, &committed.etag))
        {
            return Err(ProviderError::R2ResultUnknown(None));
        }
        self.record_committed_completion(
            ctx,
            &marker.upload_id,
            &marker.key,
            &marker.expected_etag,
            &committed,
        )
        .await;
        self.forget_upload_key(ctx, &marker.upload_id);
        Ok(Some(committed.completed_multipart()))
    }

    pub(super) async fn record_committed_completion(
        &self,
        ctx: &BindingContext,
        upload_id: &str,
        key: &str,
        expected_etag: &str,
        metadata: &R2ObjectMetadata,
    ) {
        let expires_at_ms = metadata
            .uploaded
            .saturating_add(self.config.multipart_ttl_ms);
        let (tenant, bucket) = Self::upload_scope(ctx);
        self.sessions.forget(tenant, bucket, upload_id);
        self.completions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(
                tenant,
                bucket,
                CompletedMultipart {
                    upload_id: upload_id.to_string(),
                    key: key.to_string(),
                    metadata: metadata.clone(),
                    expires_at_ms,
                },
                now_ms(),
            );
        let marker = CompletionMarker {
            upload_id: upload_id.to_string(),
            key: key.to_string(),
            expected_etag: expected_etag.to_string(),
            expires_at_ms,
            expected_version: Some(metadata.version.clone()),
            expected_uploaded: Some(metadata.uploaded),
            metadata: Some(metadata.clone()),
        };
        let _ = self
            .write_completion_marker(ctx, &marker, None, ctx.remaining())
            .await;
    }

    pub(super) fn forget_completion_session(&self, ctx: &BindingContext, upload_id: &str) {
        let (tenant, bucket) = Self::upload_scope(ctx);
        self.sessions.forget(tenant, bucket, upload_id);
    }

    pub(super) async fn clear_completion_marker(&self, ctx: &BindingContext, upload_id: &str) {
        self.delete_completion_marker(ctx, upload_id, ctx.remaining())
            .await;
    }

    /// A Complete was definitively rejected before execution. Discard only
    /// that attempt's completion evidence and keep the create-time identity
    /// so another replica can retry the still-open upload until abort or
    /// expiry. Skip the rewrite if a concurrent attempt already cleared,
    /// replaced or committed the marker.
    pub(super) async fn clear_rejected_completion(
        &self,
        ctx: &BindingContext,
        marker: &CompletionMarker,
    ) {
        let Ok(Some((current, marker_etag))) = self
            .read_completion_marker(ctx, &marker.upload_id, ctx.remaining())
            .await
        else {
            return;
        };
        if current.upload_id != marker.upload_id
            || current.key != marker.key
            || current.expires_at_ms != marker.expires_at_ms
            || current.expected_version != marker.expected_version
            || current.expected_uploaded != marker.expected_uploaded
            || current.metadata.is_some()
            || !etag_matches(&current.expected_etag, &marker.expected_etag)
        {
            return;
        }
        let pending = CompletionMarker {
            upload_id: current.upload_id,
            key: current.key,
            expected_etag: String::new(),
            expires_at_ms: current.expires_at_ms,
            expected_version: current.expected_version,
            expected_uploaded: current.expected_uploaded,
            metadata: None,
        };
        let if_match = if self.config.conditional_writes {
            let Some(etag) = marker_etag else { return };
            Some(etag)
        } else {
            None
        };
        let _ = self
            .write_completion_marker(ctx, &pending, if_match.as_deref(), ctx.remaining())
            .await;
    }

    /// Missing-upload retry check: only evidence for this exact upload id
    /// and this request's part etags can acknowledge the retry.
    pub(super) async fn confirm_completed_retry(
        &self,
        ctx: &BindingContext,
        physical: &str,
        key: &str,
        upload_id: &str,
        expected_etag: &str,
        ssec: Option<&R2SsecKey>,
    ) -> Result<Option<R2ObjectMetadata>, ProviderError> {
        let now = now_ms();
        let (tenant, bucket) = Self::upload_scope(ctx);
        if let Some(record) = self
            .completions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lookup(tenant, bucket, upload_id, key, expected_etag, now)
        {
            return Ok(Some(record.metadata.completed_multipart()));
        }
        let marker = match self
            .read_completion_marker(ctx, upload_id, ctx.remaining())
            .await
        {
            Ok(Some((marker, _))) => marker,
            Ok(None) => return Err(ProviderError::R2MultipartInvalid),
            Err(e) => return Err(ProviderError::R2ResultUnknown(e.upstream_detail().cloned())),
        };
        if marker.upload_id != upload_id
            || marker.key != key
            || marker.expires_at_ms <= now
            || !etag_matches(&marker.expected_etag, expected_etag)
        {
            return Err(ProviderError::R2MultipartInvalid);
        }
        if let Some(metadata) = marker.metadata {
            return Ok(Some(metadata.completed_multipart()));
        }
        // Pending marker: the Complete call may have committed before its
        // response was lost. Confirm against the object (and only an object
        // whose body matches this exact upload attempt).
        match self.s3_head(physical, ssec, ctx.remaining()).await {
            Ok(Some(headers)) => {
                let metadata = self.decode_head(key, &headers, None)?;
                if !marker.matches_object(&metadata) {
                    return Err(ProviderError::R2MultipartInvalid);
                }
                self.record_committed_completion(ctx, upload_id, key, expected_etag, &metadata)
                    .await;
                Ok(Some(metadata.completed_multipart()))
            }
            Ok(None) => {
                self.forget_completion_session(ctx, upload_id);
                self.clear_completion_marker(ctx, upload_id).await;
                Err(ProviderError::R2MultipartInvalid)
            }
            Err(e) => Err(ProviderError::R2ResultUnknown(e.upstream_detail().cloned())),
        }
    }
}
