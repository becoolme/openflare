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
    format!("of-{}", hex::encode(Sha256::digest(tenant_id.as_bytes())))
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

/// Normalize the registry/repository portion of an immutable reference using
/// Docker Hub's legacy shorthand rules. The digest remains exact and separate.
/// This is only an identity comparison helper; the original signed reference is
/// still what gets pulled. Repository normalization must not merge different
/// registries or namespaces because local presence of a same-digest private
/// image must not become cross-repository authorization evidence.
pub fn normalized_image_identity(reference: &str) -> Option<(String, &str)> {
    if !valid_digest_image_reference(reference) {
        return None;
    }
    let (repository, digest) = reference.rsplit_once('@')?;
    // A tag belongs to the final path component. Strip it before registry
    // detection; otherwise the colon in docker.io shorthand such as
    // `alpine:3.22@sha256:...` looks like a registry port and the image can
    // never match Docker's tagless `RepoDigests` entry.
    let repository = match repository.rfind(':') {
        Some(colon) if repository.rfind('/').is_none_or(|slash| colon > slash) => {
            &repository[..colon]
        }
        _ => repository,
    };
    let mut parts = repository.split('/');
    let first = parts.next()?;
    let (registry, path) = if first.contains('.') || first.contains(':') || first == "localhost" {
        let path = parts.collect::<Vec<_>>().join("/");
        (first, path)
    } else {
        ("docker.io", repository.to_string())
    };
    if path.is_empty() {
        return None;
    }
    let registry = if registry == "index.docker.io" {
        "docker.io"
    } else {
        registry
    };
    let path = if registry == "docker.io" && !path.contains('/') {
        format!("library/{path}")
    } else {
        path
    };
    Some((format!("{registry}/{path}"), digest))
}

/// Docker-normalized registry identity (`host[:port]`) for an immutable
/// image reference. This helper is for credential-scope checks only and never
/// implies pull authorization.
pub fn normalized_image_registry(reference: &str) -> Option<String> {
    let (repository, _) = normalized_image_identity(reference)?;
    let (registry, _) = repository.split_once('/')?;
    Some(registry.to_string())
}

/// Explicit platform-owned privilege set emitted into every container-enabled
/// namespace. Keep this empty: workerd passes these fields to Docker verbatim.
pub const EMPTY_PRIVILEGES_CAPNP: &str =
    "privileges = (capabilities = [], devices = [], securityOpt = [])";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_hub_shorthand_normalizes_without_merging_repository_authority() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let short = format!("nginx@{digest}");
        for equivalent in [
            format!("library/nginx@{digest}"),
            format!("docker.io/library/nginx@{digest}"),
            format!("index.docker.io/library/nginx@{digest}"),
        ] {
            assert_eq!(
                normalized_image_identity(&short),
                normalized_image_identity(&equivalent)
            );
        }
        let tagged = format!("alpine:3.22@{digest}");
        assert_eq!(
            normalized_image_identity(&tagged),
            normalized_image_identity(&format!("docker.io/library/alpine@{digest}"))
        );
        let tagged_with_registry = format!("example.test:5000/ns/image:1.0@{digest}");
        assert_eq!(
            normalized_image_identity(&tagged_with_registry),
            normalized_image_identity(&format!("example.test:5000/ns/image@{digest}"))
        );
        for different in [
            format!("other/nginx@{digest}"),
            format!("evil.example/library/nginx@{digest}"),
            format!("docker.io/attacker/nginx@{digest}"),
        ] {
            assert_ne!(
                normalized_image_identity(&short),
                normalized_image_identity(&different)
            );
        }
    }
}
