//! Bounded completion evidence for idempotent multipart retries.
//!
//! A missing upload id is only acknowledged when this ledger proves that
//! exact upload committed. The committed object's content and metadata
//! are stored with the record, so a later overwrite cannot make an older
//! or different upload look like a successful retry.

use super::wire::{etag_matches, R2ObjectMetadata};
use std::collections::{BTreeMap, HashMap};

/// Maximum completion records kept for one tenant scope (or one S3 bucket
/// prefix). Oldest-expiring records are evicted past this bound.
pub(crate) const MAX_COMPLETION_RECORDS: usize = 512;

/// Evidence that one specific multipart upload committed.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CompletedMultipart {
    pub upload_id: String,
    pub key: String,
    pub metadata: R2ObjectMetadata,
    pub expires_at_ms: i64,
}

impl CompletedMultipart {
    pub(crate) fn matches(
        &self,
        upload_id: &str,
        key: &str,
        expected_etag: &str,
        now_ms: i64,
    ) -> bool {
        self.expires_at_ms > now_ms
            && self.upload_id == upload_id
            && self.key == key
            && etag_matches(&self.metadata.etag, expected_etag)
    }
}

/// Bounded in-memory completion ledger scoped by `(tenant, bucket)`.
#[derive(Debug, Default)]
pub(crate) struct CompletionLedger {
    records: HashMap<(String, String), BTreeMap<String, CompletedMultipart>>,
}

impl CompletionLedger {
    pub(crate) fn record(
        &mut self,
        tenant: &str,
        bucket: &str,
        record: CompletedMultipart,
        now_ms: i64,
    ) {
        self.prune_tenant(tenant, now_ms);
        let mut tenant_count = self
            .records
            .iter()
            .filter(|((t, _), _)| t == tenant)
            .map(|(_, uploads)| uploads.len())
            .sum::<usize>();
        while tenant_count >= MAX_COMPLETION_RECORDS {
            let Some(oldest) = self
                .records
                .iter()
                .filter(|((t, _), _)| t == tenant)
                .flat_map(|(scope, uploads)| {
                    uploads
                        .iter()
                        .map(move |(id, r)| (r.expires_at_ms, scope.clone(), id.clone()))
                })
                .min()
            else {
                break;
            };
            let (_, scope, id) = oldest;
            if let Some(uploads) = self.records.get_mut(&scope) {
                uploads.remove(&id);
                if uploads.is_empty() {
                    self.records.remove(&scope);
                }
            }
            tenant_count = tenant_count.saturating_sub(1);
        }
        self.records
            .entry((tenant.to_string(), bucket.to_string()))
            .or_default()
            .insert(record.upload_id.clone(), record);
    }

    pub(crate) fn lookup(
        &mut self,
        tenant: &str,
        bucket: &str,
        upload_id: &str,
        key: &str,
        expected_etag: &str,
        now_ms: i64,
    ) -> Option<CompletedMultipart> {
        let scope = (tenant.to_string(), bucket.to_string());
        let uploads = self.records.get_mut(&scope)?;
        let record = uploads.get(upload_id)?;
        if record.expires_at_ms <= now_ms {
            uploads.remove(upload_id);
            if uploads.is_empty() {
                self.records.remove(&scope);
            }
            return None;
        }
        record
            .matches(upload_id, key, expected_etag, now_ms)
            .then(|| record.clone())
    }

    pub(crate) fn prune_tenant(&mut self, tenant: &str, now_ms: i64) {
        self.records.retain(|(t, _), uploads| {
            if t != tenant {
                return true;
            }
            uploads.retain(|_, record| record.expires_at_ms > now_ms);
            !uploads.is_empty()
        });
    }
}
