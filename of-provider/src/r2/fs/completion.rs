//! Filesystem persistence for bounded multipart completion evidence.
//!
//! Records live beside staging under `<bucket>/.multipart-completed/`,
//! are written atomically after a commit, and survive restarts. They are
//! removed on expiry or when the per-bucket bound evicts the oldest ones.

use super::{valid_upload_id, ProviderError, R2ObjectMetadata, R2UploadedPart};
use crate::r2::completion::CompletedMultipart;
use crate::r2::completion::MAX_COMPLETION_RECORDS;
use crate::r2::wire::multipart_etag;

const COMPLETED_DIR: &str = ".multipart-completed";

fn completed_dir(bdir: &std::path::Path) -> std::path::PathBuf {
    bdir.join(COMPLETED_DIR)
}

fn record_path(bdir: &std::path::Path, upload_id: &str) -> std::path::PathBuf {
    completed_dir(bdir).join(format!("{upload_id}.json"))
}

fn read_record(bdir: &std::path::Path, upload_id: &str) -> Option<CompletedMultipart> {
    let bytes = std::fs::read(record_path(bdir, upload_id)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn prune_completions(bdir: &std::path::Path, now_ms: i64) {
    let dir = completed_dir(bdir);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut live = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.ends_with(".json") || name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let record = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<CompletedMultipart>(&bytes).ok());
        match record {
            Some(record) if record.expires_at_ms > now_ms => {
                live.push((record.expires_at_ms, path));
            }
            _ => {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    if live.len() >= MAX_COMPLETION_RECORDS {
        live.sort_by_key(|(expires, _)| *expires);
        let remove = live.len() + 1 - MAX_COMPLETION_RECORDS;
        for (_, path) in live.into_iter().take(remove) {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub(super) fn record_completion(
    bdir: &std::path::Path,
    record: &CompletedMultipart,
) -> Result<(), ProviderError> {
    if !valid_upload_id(&record.upload_id) {
        return Err(ProviderError::R2MultipartInvalid);
    }
    let now = super::now_ms();
    of_securefs::ensure_secure_dir(&completed_dir(bdir))
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
    prune_completions(bdir, now);
    let bytes =
        serde_json::to_vec(record).map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
    of_securefs::atomic_write(&record_path(bdir, &record.upload_id), &bytes, 0o600)
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))
}

pub(super) fn complete_multipart_missing(
    bdir: &std::path::Path,
    key: &str,
    upload_id: &str,
    parts: &[R2UploadedPart],
) -> Result<Option<R2ObjectMetadata>, ProviderError> {
    let expected = multipart_etag(
        &parts
            .iter()
            .map(|p| p.etag.trim_matches('"').to_string())
            .collect::<Vec<_>>(),
    )?;
    if !valid_upload_id(upload_id) {
        return Err(ProviderError::R2MultipartInvalid);
    }
    let now = super::now_ms();
    match read_record(bdir, upload_id) {
        Some(record) if record.matches(upload_id, key, &expected, now) => {
            Ok(Some(record.metadata.completed_multipart()))
        }
        Some(record) if record.expires_at_ms <= now => {
            let _ = std::fs::remove_file(record_path(bdir, upload_id));
            Err(ProviderError::R2MultipartInvalid)
        }
        _ => Err(ProviderError::R2MultipartInvalid),
    }
}

pub(super) fn sweep_completions(root: &std::path::Path, now_ms: i64) {
    let Ok(tenants) = std::fs::read_dir(root) else {
        return;
    };
    for tenant in tenants.flatten() {
        let Ok(buckets) = std::fs::read_dir(tenant.path()) else {
            continue;
        };
        for bucket in buckets.flatten() {
            prune_completions(&bucket.path(), now_ms);
        }
    }
}
