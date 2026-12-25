//! Storage-domain fingerprint reported in every desired-state ACK.
//!
//! Cells that share the same object store (DO placement, snapshots/WAL) and
//! the same external Kvrocks can take over each other's stateful workers.
//! The fingerprint tells the control plane (and any out-of-process reader of
//! the cell list) which cells share that storage, without exposing
//! endpoints, bucket names or credentials in clear.
//!
//! Only shared external storage is fingerprinted: an S3-backed `[objstore]`
//! plus a `[storage_purge.kvrocks]` URL. A cell on a local filesystem store
//! or local KV (or missing either half) reports nothing, because it can
//! never share its storage with another cell.

use crate::prod::ObjstoreToml;
use crate::storagepurge::StoragePurgeConfig;
use of_provider::config::KvrocksConfig;
use sha2::{Digest, Sha256};

/// Compute the storage-domain fingerprint for a loaded controller config.
///
/// Returns `None` when the cell does not use shared external storage.
pub fn from_config(config: &crate::prod::ProdConfig) -> Option<String> {
    from_sections(config.objstore.as_ref(), config.storage_purge.as_ref())
}

/// Compute the storage-domain fingerprint from the two relevant config
/// sections. Mechanically separated from [`from_config`] so config reloads
/// can recompute it from fresh sections without rebuilding the controller.
///
/// `None` unless `[objstore]` is an S3 backend and `[storage_purge]` carries
/// a resolvable Kvrocks URL.
pub fn from_sections(
    objstore: Option<&ObjstoreToml>,
    storage_purge: Option<&StoragePurgeConfig>,
) -> Option<String> {
    let objstore = objstore?;
    if objstore.backend.as_deref() != Some("s3") {
        return None;
    }
    let s3 = objstore.s3.as_ref()?;
    let endpoint = normalize_endpoint(&s3.endpoint)?;
    let bucket = s3.bucket.trim();
    if bucket.is_empty() {
        return None;
    }
    let prefix = normalize_prefix(s3.prefix.as_deref().unwrap_or(""));
    let kvrocks = storage_purge?.kvrocks.as_ref()?;
    let kv_endpoint = kvrocks_endpoint(kvrocks)?;
    Some(fingerprint(&endpoint, bucket, &prefix, &kv_endpoint))
}

/// Resolve the configured Kvrocks URL and strip any credentials or query
/// material. Mirrors the precedence used when connecting: `urlEnv` first,
/// then the inline `url`.
fn kvrocks_endpoint(cfg: &KvrocksConfig) -> Option<String> {
    let raw = match cfg.url_env.as_deref() {
        Some(name) => match std::env::var(name) {
            Ok(value) if !value.trim().is_empty() => value,
            _ => cfg.url.clone()?,
        },
        None => cfg.url.clone()?,
    };
    normalize_endpoint(&raw)
}

/// Normalize an endpoint URL to `scheme://host[:port][/path]`:
/// lower-case scheme and host, default port omitted, userinfo/query/fragment
/// dropped, and trailing slashes removed. This makes semantically identical
/// endpoints hash identically and guarantees credentials (including an
/// accidental URL userinfo) never influence or leak into the fingerprint.
fn normalize_endpoint(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw.trim()).ok()?;
    let host = match url.host()? {
        url::Host::Domain(domain) => domain.to_ascii_lowercase(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => format!("[{ip}]"),
    };
    if host.is_empty() {
        return None;
    }
    let mut out = format!("{}://{}", url.scheme().to_ascii_lowercase(), host);
    if let Some(port) = url.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    let path = url.path().trim_end_matches('/');
    if !path.is_empty() {
        if !path.starts_with('/') {
            out.push('/');
        }
        out.push_str(path);
    }
    Some(out)
}

/// Object keys are built with the S3 store trimming `/` from the prefix;
/// normalize the same way so `team` and `/team/` mean one storage domain.
fn normalize_prefix(prefix: &str) -> String {
    prefix.trim_matches('/').to_string()
}

fn fingerprint(endpoint: &str, bucket: &str, prefix: &str, kv_endpoint: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(endpoint.as_bytes());
    hasher.update(b"\0");
    hasher.update(bucket.as_bytes());
    hasher.update(b"\0");
    hasher.update(prefix.as_bytes());
    hasher.update(b"\0");
    hasher.update(kv_endpoint.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prod::{ObjstoreS3Toml, ObjstoreToml};
    use std::path::PathBuf;

    fn s3_objstore(
        endpoint: &str,
        bucket: &str,
        prefix: Option<&str>,
        access_key_file: &str,
    ) -> ObjstoreToml {
        ObjstoreToml {
            backend: Some("s3".to_string()),
            fs: None,
            s3: Some(ObjstoreS3Toml {
                endpoint: endpoint.to_string(),
                region: "of".to_string(),
                bucket: bucket.to_string(),
                access_key_file: PathBuf::from(access_key_file),
                secret_key_file: PathBuf::from("/secrets/secret-key"),
                timeout_ms: 10_000,
                prefix: prefix.map(str::to_string),
                conditional_writes: true,
            }),
        }
    }

    fn with_kvrocks(url: Option<&str>, url_env: Option<&str>) -> StoragePurgeConfig {
        StoragePurgeConfig {
            kvrocks: Some(KvrocksConfig {
                url: url.map(str::to_string),
                url_env: url_env.map(str::to_string),
                timeout_ms: 5_000,
                connect_timeout_ms: 5_000,
                disable_read_retry: false,
                sweep_interval_ms: 60_000,
                sweep_batch: 1024,
            }),
            s3: None,
            kv: None,
            r2: None,
            vectorize: None,
            max_items_per_op: 2_000,
            timeout_secs: 15,
        }
    }

    fn assert_hex_fingerprint(value: &str) {
        assert_eq!(value.len(), 64, "full sha256 hex");
        assert!(
            value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "fingerprint must be lowercase hex: {value}"
        );
    }

    #[test]
    fn identical_shared_storage_reports_identical_fingerprints() {
        let objstore = s3_objstore("https://s3.internal:9000", "of-prod", Some("team-a"), "/k1");
        let kv = with_kvrocks(Some("redis://kv.internal:6379/0"), None);
        let a = from_sections(Some(&objstore), Some(&kv)).expect("shared storage fingerprint");
        let b = from_sections(Some(&objstore), Some(&kv)).expect("shared storage fingerprint");
        assert_eq!(a, b);
        assert_hex_fingerprint(&a);
        // Pin the exact specification:
        // sha256(endpoint + NUL + bucket + NUL + prefix + NUL + kv endpoint).
        assert_eq!(
            a,
            "b2d3c1ee36775b2a796dafeaa57b67c5339e2314309a66874283199d6cb95b66"
        );
    }

    #[test]
    fn different_prefix_bucket_endpoint_or_kv_changes_the_fingerprint() {
        let base_obj = s3_objstore("https://s3.internal:9000", "of-prod", Some("team-a"), "/k1");
        let base_kv = with_kvrocks(Some("redis://kv.internal:6379/0"), None);
        let base = from_sections(Some(&base_obj), Some(&base_kv)).expect("base fingerprint");

        let other_prefix =
            s3_objstore("https://s3.internal:9000", "of-prod", Some("team-b"), "/k1");
        let p = from_sections(Some(&other_prefix), Some(&base_kv)).expect("prefix fingerprint");
        assert_ne!(base, p, "a different prefix must be a different domain");

        let other_bucket = s3_objstore(
            "https://s3.internal:9000",
            "of-other",
            Some("team-a"),
            "/k1",
        );
        let b = from_sections(Some(&other_bucket), Some(&base_kv)).expect("bucket fingerprint");
        assert_ne!(base, b);

        let other_endpoint = s3_objstore(
            "https://s3-b.internal:9000",
            "of-prod",
            Some("team-a"),
            "/k1",
        );
        let e = from_sections(Some(&other_endpoint), Some(&base_kv)).expect("endpoint fingerprint");
        assert_ne!(base, e);

        let other_kv = with_kvrocks(Some("redis://kv-b.internal:6379/0"), None);
        let k = from_sections(Some(&base_obj), Some(&other_kv)).expect("kv fingerprint");
        assert_ne!(base, k);
    }

    #[test]
    fn local_or_partial_storage_omits_the_fingerprint() {
        let mut fs_obj = s3_objstore("https://s3.internal:9000", "of-prod", None, "/k1");
        fs_obj.backend = Some("fs".to_string());
        fs_obj.s3 = None;
        let kv = with_kvrocks(Some("redis://kv.internal:6379"), None);
        assert_eq!(from_sections(Some(&fs_obj), Some(&kv)), None);

        let no_objstore = ObjstoreToml {
            backend: None,
            fs: None,
            s3: None,
        };
        assert_eq!(from_sections(Some(&no_objstore), Some(&kv)), None);
        assert_eq!(from_sections(None, Some(&kv)), None);

        let s3 = s3_objstore("https://s3.internal:9000", "of-prod", None, "/k1");
        assert_eq!(from_sections(Some(&s3), None), None);

        let local_kv = StoragePurgeConfig {
            kvrocks: None,
            s3: None,
            kv: None,
            r2: None,
            vectorize: None,
            max_items_per_op: 2_000,
            timeout_secs: 15,
        };
        assert_eq!(from_sections(Some(&s3), Some(&local_kv)), None);

        // urlEnv that does not resolve is not a usable endpoint.
        let unresolved = with_kvrocks(None, Some("OF_TEST_STORAGE_DOMAIN_MISSING_ENV_1383"));
        assert_eq!(from_sections(Some(&s3), Some(&unresolved)), None);
    }

    #[test]
    fn credentials_do_not_change_or_leak_into_the_fingerprint() {
        let base_obj = s3_objstore("https://s3.internal:9000", "of-prod", Some("team-a"), "/k1");
        let base_kv = with_kvrocks(Some("redis://kv.internal:6379/0"), None);
        let base = from_sections(Some(&base_obj), Some(&base_kv)).expect("base fingerprint");

        // Different credential-file paths never enter the fingerprint.
        let other_files = s3_objstore(
            "https://s3.internal:9000",
            "of-prod",
            Some("team-a"),
            "/rotated/access-key",
        );
        assert_eq!(
            from_sections(Some(&other_files), Some(&base_kv)),
            Some(base.clone())
        );

        // Passwords, usernames and query material in the Kvrocks URL are
        // stripped before hashing.
        for credential_url in [
            "redis://:s3cret-pass@kv.internal:6379/0",
            "redis://user:s3cret-pass@kv.internal:6379/0",
            "redis://user@kv.internal:6379/0",
            "redis://kv.internal:6379/0?password=s3cret-pass#frag",
        ] {
            let kv = with_kvrocks(Some(credential_url), None);
            assert_eq!(
                from_sections(Some(&base_obj), Some(&kv)),
                Some(base.clone()),
                "credentials changed the fingerprint: {credential_url}"
            );
        }

        // URL userinfo on the object-store endpoint is likewise stripped.
        let cred_endpoint = s3_objstore(
            "https://AKIAEXAMPLE:s3cret-pass@s3.internal:9000",
            "of-prod",
            Some("team-a"),
            "/k1",
        );
        assert_eq!(
            from_sections(Some(&cred_endpoint), Some(&base_kv)),
            Some(base.clone())
        );

        // urlEnv resolution uses the same credential-stripping path.
        let env_name = "OF_TEST_STORAGE_DOMAIN_KV_URL_1383";
        std::env::set_var(env_name, "redis://:s3cret-pass@kv.internal:6379/0");
        let env_kv = with_kvrocks(None, Some(env_name));
        let from_env = from_sections(Some(&objstore_with_same_store()), Some(&env_kv));
        std::env::remove_var(env_name);
        assert_eq!(from_env, Some(base.clone()));

        // The public fingerprint is hex only: no endpoints, buckets or
        // secrets appear in clear.
        for secret in [
            "s3.internal",
            "kv.internal",
            "of-prod",
            "team-a",
            "s3cret-pass",
            "AKIAEXAMPLE",
        ] {
            assert!(
                !base.contains(secret),
                "fingerprint leaked {secret}: {base}"
            );
        }
    }

    fn objstore_with_same_store() -> ObjstoreToml {
        s3_objstore("https://s3.internal:9000", "of-prod", Some("team-a"), "/k1")
    }

    #[test]
    fn endpoints_and_prefixes_normalize_to_the_same_domain() {
        let canonical_obj =
            s3_objstore("https://s3.internal:9000", "of-prod", Some("team-a"), "/k1");
        let canonical_kv = with_kvrocks(Some("redis://kv.internal:6379/0"), None);
        let canonical =
            from_sections(Some(&canonical_obj), Some(&canonical_kv)).expect("canonical");

        // Same endpoint/prefix/Kvrocks with different host casing, trailing
        // slashes and a trailing slash on the prefix.
        let variant_obj = s3_objstore(
            "HTTPS://S3.INTERNAL:9000/",
            "of-prod",
            Some("/team-a/"),
            "/k1",
        );
        let variant_kv = with_kvrocks(Some("REDIS://KV.INTERNAL:6379/0/"), None);
        assert_eq!(
            from_sections(Some(&variant_obj), Some(&variant_kv)),
            Some(canonical)
        );

        // Default scheme port and trailing slash normalize too.
        let default_port_a = s3_objstore("https://s3.internal/", "of-prod", None, "/k1");
        let default_port_b = s3_objstore("HTTPS://S3.INTERNAL:443", "of-prod", Some("/"), "/k1");
        let kv_a = with_kvrocks(Some("redis://kv.internal:6379"), None);
        let kv_b = with_kvrocks(Some("redis://kv.internal:6379/"), None);
        assert_eq!(
            from_sections(Some(&default_port_a), Some(&kv_a)),
            from_sections(Some(&default_port_b), Some(&kv_b))
        );
    }
}
