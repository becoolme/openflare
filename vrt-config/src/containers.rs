//! Container runtime render constants and shared derivations.
//!
//! The signed snapshot never carries Docker privileges. The renderer emits
//! this fixed empty privilege set explicitly so a future schema/input change
//! cannot silently widen tenant containers into host capabilities.

use sha2::{Digest, Sha256};

/// Docker-safe per-tenant workerd container session id. Tenant ids may
/// contain `:` (not valid in Docker container names), so the session is a
/// cryptographic derivation rather than an escaped concatenation. Agent,
/// reaper and renderer must all use this one function.
pub fn session_id_for_tenant(tenant_id: &str) -> String {
    format!("vrt-{}", hex::encode(Sha256::digest(tenant_id.as_bytes())))
}

/// Workerd `sessionId` charset documented by `DockerConfiguration`.
pub fn valid_session_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Immutable digest-pinned image shape required on the signed/rendered path.
pub fn valid_digest_image_reference(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 512
        || value.contains("://")
        || value
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'"' || b == b'\\')
    {
        return false;
    }
    let mut parts = value.split('@');
    let reference = parts.next().unwrap_or_default();
    let digest = parts.next().unwrap_or_default();
    if parts.next().is_some() || reference.is_empty() {
        return false;
    }
    let Some(hex_digest) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex_digest.len() == 64
        && hex_digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Explicit platform-owned privilege set emitted into every container-enabled
/// namespace. Keep this empty: workerd passes these fields to Docker verbatim.
pub const EMPTY_PRIVILEGES_CAPNP: &str =
    "privileges = (capabilities = [], devices = [], securityOpt = [])";
