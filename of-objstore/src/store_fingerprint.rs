//! Canonical storage fingerprints shared by runtime components.
//!
//! The control plane needs to know whether two cells address the same
//! object store without learning endpoints, bucket names or credentials.
//! Every component therefore normalizes the non-secret coordinates here and
//! hashes the parts in one canonical order. Credential-file paths and URL
//! userinfo are deliberately not inputs.

use sha2::{Digest, Sha256};

/// Normalize an endpoint URL to `scheme://host[:port][/path]`:
/// lower-case scheme and host, default port omitted, userinfo/query/fragment
/// dropped, and trailing slashes removed. Semantically identical endpoints
/// hash identically, and credentials never influence or leak into a
/// fingerprint.
pub fn normalize_endpoint(raw: &str) -> Option<String> {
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

/// Object keys are built with the store trimming `/` from the prefix;
/// normalize the same way so `team` and `/team/` mean one store.
pub fn normalize_prefix(prefix: &str) -> String {
    prefix.trim_matches('/').to_string()
}

/// Hash already-normalized parts with NUL separators. The separator makes
/// part boundaries unambiguous for ordinary endpoint/bucket/prefix text and
/// the output stays lowercase hex, safe to expose in a cell capability.
pub fn fingerprint_parts(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for (index, part) in parts.iter().enumerate() {
        if index != 0 {
            hasher.update(b"\0");
        }
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Fingerprint one S3-compatible object store as `endpoint`, `bucket` and
/// `prefix` only. The access/secret key files and signing region are not
/// coordinates of the stored data, so rotating credentials must not change
/// the value.
pub fn s3_store_fingerprint(endpoint: &str, bucket: &str, prefix: &str) -> Option<String> {
    let endpoint = normalize_endpoint(endpoint)?;
    let bucket = bucket.trim();
    if bucket.is_empty() {
        return None;
    }
    let prefix = normalize_prefix(prefix);
    Some(fingerprint_parts(&[&endpoint, bucket, &prefix]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_fingerprint_ignores_credentials_and_normalizes_equivalent_urls() {
        let plain = s3_store_fingerprint("https://S3.internal:443/team/", "of-prod", "/cell/")
            .expect("fingerprint");
        for endpoint in [
            "https://user:secret@S3.internal/team",
            "https://s3.internal:443/team/?x=secret#frag",
        ] {
            assert_eq!(
                s3_store_fingerprint(endpoint, "of-prod", "cell"),
                Some(plain.clone()),
                "{endpoint} must normalize to the same store"
            );
        }
        assert_eq!(plain.len(), 64);
        assert!(plain
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert!(!plain.contains("secret"));
        assert!(!plain.contains("s3.internal"));
    }

    #[test]
    fn coordinates_change_the_fingerprint() {
        let base = s3_store_fingerprint("https://s3.internal", "of-prod", "team").unwrap();
        assert_ne!(
            s3_store_fingerprint("https://s3.internal", "of-other", "team").unwrap(),
            base
        );
        assert_ne!(
            s3_store_fingerprint("https://s3.internal", "of-prod", "other").unwrap(),
            base
        );
        assert_ne!(
            s3_store_fingerprint("https://s3-b.internal", "of-prod", "team").unwrap(),
            base
        );
        assert!(s3_store_fingerprint("not a url", "of-prod", "team").is_none());
        assert!(s3_store_fingerprint("https://s3.internal", " ", "team").is_none());
    }
}
