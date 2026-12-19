//! Deterministic queue / stream / Vectorize index ids for standalone
//! deploys. Split out of `worker_pkg.rs` to keep that file inside its
//! file-size budget; re-exported from `worker_pkg` unchanged.

use crate::LocalError;
use sha2::Digest;

/// T37/T37b: `of-q:{tenant}:{name}` -> first 26 hex chars of sha256
/// (hex is a subset of `[a-z0-9]{26}`, of-sql path rules). standalone has no control-plane
/// provisioning -- queue names with the same name are unique within the instance.
pub fn derive_queue_id(tenant_id: &str, queue_name: &str) -> Result<String, LocalError> {
    if queue_name.is_empty()
        || queue_name.len() > 64
        || !queue_name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(LocalError::Worker(
            "queue name must be 1-64 chars of [A-Za-z0-9_-]",
        ));
    }
    let digest = hex::encode(sha2::Sha256::digest(
        format!("of-q:{tenant_id}:{queue_name}").as_bytes(),
    ));
    Ok(digest[..26].to_string())
}

/// CF K2 `^[0-9a-f]{32}$` stream id: first 32 hex chars of
/// sha256("of-k2:{tenant}:{stream}") — same derivation rule as
/// `derive_queue_id` (hex is a subset of the id charset; the signed
/// snapshot covers the derived value).
pub fn derive_stream_id(tenant_id: &str, stream_name: &str) -> Result<String, LocalError> {
    if stream_name.is_empty()
        || stream_name.len() > 256
        || !stream_name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(LocalError::Worker(
            "stream name must be 1-256 chars of [A-Za-z0-9_-]",
        ));
    }
    let digest = hex::encode(sha2::Sha256::digest(
        format!("of-k2:{tenant_id}:{stream_name}").as_bytes(),
    ));
    Ok(digest[..32].to_string())
}

/// Vectorize index id: first 26 hex chars of
/// sha256("of-vx:{tenant}:{index_name}") — hex ⊂ the `[a-z0-9]{26}`
/// id charset; the signed snapshot covers the derived value.
pub fn derive_index_id(tenant_id: &str, index_name: &str) -> Result<String, LocalError> {
    if index_name.is_empty()
        || index_name.len() > 64
        || !index_name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return Err(LocalError::Worker(
            "index name must be 1-64 chars of lowercase kebab-case",
        ));
    }
    let digest = hex::encode(sha2::Sha256::digest(
        format!("of-vx:{tenant_id}:{index_name}").as_bytes(),
    ));
    Ok(digest[..26].to_string())
}
