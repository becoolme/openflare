//! `MtlsBackend` — outbound HTTPS/TLS fetch presenting a tenant's client
//! certificate (CF `[[mtls_certificates]]` binding data plane).
//!
//! The isolate holds only a fetcher-shaped binding object; the certificate
//! chain and private key live exclusively in `mtls-certificates.json`
//! (0600, written by cell-controller from the control-plane render-inputs
//! channel, or by the operator in standalone mode) and in this provider's
//! memory. Signed desired state carries only `certificateId` plus the
//! `certificateRevision` rotation fence.
//!
//! Wire protocol (facade-mtls → provider):
//!   POST /internal/bindings/v1/mtls/{bindingId}/fetch
//!   x-of-mtls-url / x-of-mtls-method / x-of-mtls-timeout-ms /
//!   x-of-mtls-allow-nonpublic metadata headers; tenant headers ride as
//!   ordinary wire headers (re-filtered here); the body streams both ways.
//!
//! Egress posture: the target URL is tenant-chosen, so resolution is
//! public-only at connect time (same guard as the PG credential endpoint)
//! — except when the operator egress policy whitelisted the exact
//! `{host,port}`, in which case the facade marks the request trusted with
//! `x-of-mtls-allow-nonpublic`. Redirects are never followed provider-side
//! (`manual` pass-through), so a redirect cannot skip the facade's policy
//! re-evaluation.

use crate::context::{BindingContext, BindingResource};
use crate::error::ProviderError;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default upstream timeout when the metadata header omits it.
pub const MTLS_DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard ceiling on the caller-requested timeout.
pub const MTLS_MAX_TIMEOUT: Duration = Duration::from_secs(120);
/// Credential file byte cap — bounds parse work. Worst-case legitimate
/// inventory is a handful of PEM chains per tenant (the control plane
/// caps a team at 100 certificates, but only referenced certificates
/// are distributed).
const MTLS_CREDENTIAL_FILE_MAX: u64 = 16 * 1024 * 1024;
/// One certificate chain PEM cap (mirrors the control-plane upload cap).
const MTLS_CHAIN_MAX: usize = 64 * 1024;
/// Private key PEM cap.
const MTLS_KEY_MAX: usize = 32 * 1024;
/// Bounded cache of constructed TLS clients, keyed by tenant, certificate
/// identity, key-material digest, and egress posture. On overflow the map is
/// reset; construction cost is one TLS config build per cache entry.
const MTLS_CLIENT_CACHE_MAX: usize = 256;
/// Tenant header count ceiling relayed upstream (matches the facade cap).
pub const MTLS_MAX_HEADER_COUNT: usize = 128;
/// Tenant header byte ceiling relayed upstream.
pub const MTLS_MAX_HEADERS_BYTES: usize = 16 * 1024;

/// One certificate payload, mirroring the credential file shape.
/// `revision` is the control-plane rotation fence; it is OPTIONAL only
/// because hand-written standalone credential files have no monotonic
/// revision source — an absent revision disables the fence for that
/// entry (standalone rotation is a file edit picked up by hot reload).
/// The render-inputs channel always carries a positive revision.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MtlsCredential {
    #[serde(default)]
    pub revision: Option<u64>,
    pub certificate_pem: String,
    pub private_key_pem: String,
}

/// File shape: `{tenants: {tenantId: {certificateId: MtlsCredential}}}`.
#[derive(Debug, Deserialize)]
struct MtlsCredentialFile {
    #[serde(default)]
    tenants: BTreeMap<String, BTreeMap<String, MtlsCredential>>,
}

/// Hot-reloading credential store. `load` re-stats the file every call,
/// re-validates its permissions every time, and re-parses when the file
/// fingerprint changes — rotation converges within the cell-controller's
/// render-inputs poll. Missing/insecure/unparseable → empty map → lookups
/// fail closed (PgCredentialStore precedent).
#[derive(Debug)]
pub struct MtlsCredentialStore {
    path: PathBuf,
    state: Mutex<MtlsCredentialState>,
}

#[derive(Debug, Default)]
struct MtlsCredentialState {
    fingerprint: Option<MtlsCredentialFingerprint>,
    tenants: BTreeMap<String, BTreeMap<String, MtlsCredential>>,
}

/// Change detector for the credential file. Device and inode catch atomic
/// replacement; length and mtime catch ordinary rewrites; ctime catches an
/// in-place rewrite even when the writer preserves mtime; and mode makes a
/// chmod away from (and back to) a secure mode a reload boundary. The mode
/// is still checked on every stat before the fingerprint cache is consulted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MtlsCredentialFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    device: u64,
    inode: u64,
    changed: (i64, i64),
    mode: u32,
}

fn credential_fingerprint(meta: &std::fs::Metadata) -> MtlsCredentialFingerprint {
    #[cfg(unix)]
    let (device, inode, changed, mode) = {
        use std::os::unix::fs::MetadataExt;
        (
            meta.dev(),
            meta.ino(),
            (meta.ctime(), meta.ctime_nsec()),
            meta.mode() & 0o7777,
        )
    };
    #[cfg(not(unix))]
    let (device, inode, changed, mode) = (0, 0, (0, 0), 0);
    MtlsCredentialFingerprint {
        len: meta.len(),
        modified: meta.modified().ok(),
        device,
        inode,
        changed,
        mode,
    }
}

impl MtlsCredentialStore {
    /// Create a store over `path` (0600 file, same dir as
    /// render-inputs.json / pg-credentials.json).
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            state: Mutex::new(MtlsCredentialState::default()),
        }
    }

    /// Current credential for `tenant`/`certificate_id` — `None` when
    /// the file is absent, unparseable, insecure, or the certificate
    /// was rotated away or deleted. Never errors: absence is the
    /// signal, and absence fails closed.
    pub fn lookup(&self, tenant: &str, certificate_id: &str) -> Option<MtlsCredential> {
        self.reload();
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.tenants.get(tenant)?.get(certificate_id).cloned()
    }

    fn reject_file(&self, fingerprint: MtlsCredentialFingerprint, message: &'static str) {
        let should_log = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let should_log = state.fingerprint != Some(fingerprint);
            state.tenants.clear();
            state.fingerprint = Some(fingerprint);
            should_log
        };
        if should_log {
            tracing::error!("{}", message);
        }
    }

    fn reload(&self) {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(_) => {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                state.tenants.clear();
                state.fingerprint = None;
                return;
            }
        };
        let fingerprint = credential_fingerprint(&meta);
        // Permissions: key material must be owner-only (0600) — a
        // world-readable private key file is treated as absent
        // (fail closed). This check intentionally runs before the
        // fingerprint cache on every stat, so a chmod regression is
        // never hidden by an unchanged content fingerprint.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o077 != 0 {
                self.reject_file(
                    fingerprint,
                    "mtls credentials file has insecure permissions — refused",
                );
                return;
            }
        }
        if meta.len() > MTLS_CREDENTIAL_FILE_MAX {
            self.reject_file(fingerprint, "mtls credentials file too large — refused");
            return;
        }
        {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.fingerprint == Some(fingerprint) {
                return;
            }
        }
        let parsed = std::fs::read(&self.path)
            .ok()
            .and_then(|b| serde_json::from_slice::<MtlsCredentialFile>(&b).ok())
            .filter(|f| {
                // Shape validation beyond serde: bounds and PEM markers.
                // A malformed entry poisons the whole file (fail closed)
                // rather than silently dropping one tenant's rotation.
                f.tenants.values().all(|certs| {
                    certs.values().all(|c| {
                        c.revision.is_none_or(|r| r > 0)
                            && !c.certificate_pem.is_empty()
                            && c.certificate_pem.len() <= MTLS_CHAIN_MAX
                            && c.certificate_pem.contains("-----BEGIN CERTIFICATE-----")
                            && !c.private_key_pem.is_empty()
                            && c.private_key_pem.len() <= MTLS_KEY_MAX
                            && c.private_key_pem.contains("PRIVATE KEY-----")
                    })
                })
            });
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match parsed {
            Some(f) => {
                state.tenants = f.tenants;
            }
            None => {
                tracing::error!("mtls credentials file unreadable/invalid — refusing");
                state.tenants.clear();
            }
        }
        state.fingerprint = Some(fingerprint);
    }
}

/// Validity window extracted from the leaf certificate, unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidityWindow {
    /// `notBefore` of the leaf certificate.
    pub not_before: i64,
    /// `notAfter` of the leaf certificate.
    pub not_after: i64,
}

/// Parse the leaf-first PEM chain: certificate count within the
/// control-plane contract (1..=10), then the leaf's validity window.
/// The full x509 parse also proves the chain bytes are real DER —
/// a corrupt payload fails closed here rather than at TLS time.
pub fn parse_chain_validity(pem: &str) -> Option<ValidityWindow> {
    let mut certs = Vec::new();
    let mut cursor = std::io::Cursor::new(pem.as_bytes());
    loop {
        match rustls_pki_types::pem::from_buf(&mut cursor) {
            Ok(Some((rustls_pki_types::pem::SectionKind::Certificate, der))) => certs.push(der),
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    if certs.is_empty() || certs.len() > 10 {
        return None;
    }
    let (_, cert) = x509_parser::parse_x509_certificate(&certs[0]).ok()?;
    Some(ValidityWindow {
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
    })
}

/// A constructed client plus the certificate's validity window.
struct CachedClient {
    client: reqwest::Client,
    validity: ValidityWindow,
}

/// `(tenant_id, certificate_id, key-material digest, egress posture)` for the
/// client cache.
type ClientCacheKey = (String, String, [u8; 32], bool);

/// mTLS upstream fetch backend. One instance per provider process.
#[derive(Debug)]
pub struct MtlsBackend {
    creds: Arc<MtlsCredentialStore>,
    cache: Mutex<std::collections::HashMap<ClientCacheKey, CachedClient>>,
    enforce_public: bool,
    /// Test-only trust-root injection — always empty in production
    /// builds, where the webpki root store is the only trust anchor.
    extra_roots: Vec<reqwest::Certificate>,
}

impl std::fmt::Debug for CachedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CachedClient(..)")
    }
}

impl MtlsBackend {
    /// Build a backend over `creds`. Client construction is lazy per
    /// certificate — the network is only touched per request.
    pub fn new(creds: Arc<MtlsCredentialStore>) -> Self {
        Self {
            creds,
            cache: Mutex::new(std::collections::HashMap::new()),
            enforce_public: true,
            extra_roots: Vec::new(),
        }
    }

    #[cfg(test)]
    fn new_for_test(
        creds: Arc<MtlsCredentialStore>,
        extra_roots: Vec<reqwest::Certificate>,
        enforce_public: bool,
    ) -> Self {
        Self {
            creds,
            cache: Mutex::new(std::collections::HashMap::new()),
            enforce_public,
            extra_roots,
        }
    }

    fn build_client(
        identity_pem: &[u8],
        public_only: bool,
        extra_roots: &[reqwest::Certificate],
    ) -> Result<reqwest::Client, ProviderError> {
        let identity = reqwest::Identity::from_pem(identity_pem)
            .map_err(|_| ProviderError::MtlsCertificateUnavailable)?;
        let mut builder = reqwest::Client::builder()
            .identity(identity)
            // The timeout is applied per request (the cache key cannot
            // carry it without exploding cardinality).
            // Redirects never follow provider-side: the facade returns
            // the 3xx to the tenant, whose re-issued fetch re-runs the
            // whole egress policy evaluation.
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        if public_only {
            builder =
                builder.dns_resolver(Arc::new(crate::egress_guard::PublicOnlyResolver::system()));
        }
        for root in extra_roots {
            builder = builder.add_root_certificate(root.clone());
        }
        builder
            .build()
            .map_err(|_| ProviderError::MtlsCertificateUnavailable)
    }

    /// Client for `(tenant, certificate, material generation, posture)`.
    /// Constructed once per tenant, credential generation, and posture; the
    /// validity window rides along so the per-request check never
    /// re-parses the chain. The cache key carries a full digest of the key
    /// material itself rather than the revision, because standalone
    /// entries are unfenced: a rotation that only rewrites the PEMs
    /// must still mint a fresh client.
    fn client_for(
        &self,
        tenant_id: &str,
        certificate_id: &str,
        cred: &MtlsCredential,
        public_only: bool,
    ) -> Result<(reqwest::Client, ValidityWindow), ProviderError> {
        use sha2::Digest as _;
        let mut hasher = sha2::Sha256::new();
        hasher.update(cred.certificate_pem.as_bytes());
        hasher.update([0]);
        hasher.update(cred.private_key_pem.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        let key = (
            tenant_id.to_string(),
            certificate_id.to_string(),
            digest,
            public_only,
        );
        {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = cache.get(&key) {
                return Ok((entry.client.clone(), entry.validity));
            }
        }
        let validity = parse_chain_validity(&cred.certificate_pem)
            .ok_or(ProviderError::MtlsCertificateUnavailable)?;
        let mut pem =
            String::with_capacity(cred.certificate_pem.len() + cred.private_key_pem.len() + 1);
        pem.push_str(&cred.certificate_pem);
        if !pem.ends_with('\n') {
            pem.push('\n');
        }
        pem.push_str(&cred.private_key_pem);
        let client = Self::build_client(pem.as_bytes(), public_only, &self.extra_roots)?;
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MTLS_CLIENT_CACHE_MAX {
            // Bounded reset — a tenant fleet cannot grow the map without
            // bound; rebuild cost is one TLS config per cache entry.
            cache.clear();
        }
        let entry = CachedClient { client, validity };
        cache.insert(
            key,
            CachedClient {
                client: entry.client.clone(),
                validity: entry.validity,
            },
        );
        Ok((entry.client, entry.validity))
    }

    /// Authorize + execute one upstream fetch. `meta` is the trusted
    /// metadata the facade minted; `headers` the pre-filtered tenant
    /// header set; `body` the streamed request body (`None` when the
    /// tenant sent no body framing, so `GET`/`HEAD` never grow a
    /// chunked body); `content_length` preserves a sized body's declared
    /// length instead of re-framing it as chunked.
    pub async fn execute(
        &self,
        ctx: &BindingContext,
        meta: &MtlsRequestMeta,
        headers: &[(String, String)],
        body: Option<reqwest::Body>,
        content_length: Option<u64>,
    ) -> Result<MtlsUpstream, ProviderError> {
        let (certificate_id, expected_revision) = match ctx.resource() {
            BindingResource::MtlsCertificate { id, revision } => (id.clone(), *revision),
            _ => return Err(ProviderError::Protocol),
        };
        // The fetch itself is the certificate-use grant (`read`).
        if !ctx.permissions().read {
            return Err(ProviderError::Forbidden(
                crate::error::ForbiddenReason::PermissionDenied,
            ));
        }
        let cred = self
            .creds
            .lookup(ctx.tenant_id(), &certificate_id)
            .ok_or(ProviderError::MtlsCertificateUnavailable)?;
        // Rotation fence: a control-plane credential generation must
        // equal the signed binding's revision exactly — a mismatch means
        // the render-inputs generation and the snapshot generation have
        // not converged yet (or the certificate was rotated/deleted under
        // an unpinned binding). Never present the wrong generation. An
        // entry without a revision is a hand-written standalone file —
        // unfenced by design (rotation there is a plain file edit).
        if let Some(revision) = cred.revision {
            if revision != expected_revision {
                return Err(ProviderError::MtlsCertificateUnavailable);
            }
        }
        let public_only = self.enforce_public && !meta.allow_non_public;
        let (client, validity) =
            self.client_for(ctx.tenant_id(), &certificate_id, &cred, public_only)?;
        // Certificate validity window — checked per request against the
        // leaf so expiry and not-yet-valid are distinguishable typed
        // errors rather than opaque TLS handshake failures upstream.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if now < validity.not_before {
            return Err(ProviderError::MtlsCertificateNotYetValid);
        }
        if now >= validity.not_after {
            return Err(ProviderError::MtlsCertificateExpired);
        }

        if public_only && crate::egress_guard::check_endpoint_host(&meta.url).is_err() {
            return Err(ProviderError::MtlsTargetDenied);
        }

        let mut request = client
            .request(meta.method.clone(), &meta.url)
            .timeout(meta.timeout);
        if let Some(len) = content_length {
            // The tenant's declared length is authoritative for framing:
            // hyper honours an explicit content-length over chunked
            // re-encoding, so sized uploads keep their wire shape.
            request = request.header(reqwest::header::CONTENT_LENGTH, len);
        }
        if let Some(body) = body {
            request = request.body(body);
        }
        for (name, value) in headers {
            if let (Ok(name), Ok(value)) = (
                reqwest::header::HeaderName::from_bytes(name.as_bytes()),
                reqwest::header::HeaderValue::from_str(value),
            ) {
                request = request.header(name, value);
            }
        }
        let response = request.send().await.map_err(|e| {
            if crate::egress_guard::is_egress_denied(&e) {
                ProviderError::MtlsTargetDenied
            } else if e.is_timeout() {
                ProviderError::MtlsUpstreamTimeout
            } else if e.is_connect() {
                ProviderError::MtlsUpstreamConnect
            } else {
                ProviderError::MtlsUpstreamError
            }
        })?;
        Ok(MtlsUpstream {
            status: response.status(),
            headers: response.headers().clone(),
            body: response,
        })
    }
}

/// Trusted request metadata minted by facade-mtls (never tenant-reachable).
#[derive(Clone, Debug)]
pub struct MtlsRequestMeta {
    /// Absolute target URL (`http`/`https`, no userinfo).
    pub url: String,
    /// Upstream method.
    pub method: reqwest::Method,
    /// Whole-request timeout, clamped to [`MTLS_MAX_TIMEOUT`].
    pub timeout: Duration,
    /// Operator-whitelisted target — skip the public-only egress guard.
    pub allow_non_public: bool,
}

/// Relayed upstream response: status/headers plus the streaming body.
pub struct MtlsUpstream {
    /// Upstream status code.
    pub status: reqwest::StatusCode,
    /// Upstream headers, pre-filtering (relay strips at build time).
    pub headers: reqwest::header::HeaderMap,
    /// Streaming response body.
    pub body: reqwest::Response,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{BindingContext, BindingResource, Permissions};
    use rustls_pki_types::{pem::PemObject, CertificateDer, PrivatePkcs8KeyDer};

    // ---------- test certificate material ----------

    struct TestCa {
        issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
        pem: String,
    }

    fn mint_ca() -> TestCa {
        let mut params = rcgen::CertificateParams::new(Vec::default()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .key_usages
            .push(rcgen::KeyUsagePurpose::DigitalSignature);
        params.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
        params.key_usages.push(rcgen::KeyUsagePurpose::CrlSign);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = cert.pem();
        TestCa {
            issuer: rcgen::Issuer::new(params, key),
            pem,
        }
    }

    /// (cert pem, key pem) for a leaf signed by `ca` with the given
    /// extended usage. `window` picks the validity window: CurrentlyValid,
    /// Expired (both ends in the past) or NotYetValid (both in the future)
    /// — fixed absolute dates keep the tests deterministic.
    #[derive(Clone, Copy)]
    enum Window {
        CurrentlyValid,
        Expired,
        NotYetValid,
    }

    fn mint_leaf(
        ca: &TestCa,
        usage: rcgen::ExtendedKeyUsagePurpose,
        window: Window,
    ) -> (String, String) {
        let mut params = rcgen::CertificateParams::new(vec!["mtls-test".to_string()]).unwrap();
        params.subject_alt_names = vec![rcgen::SanType::DnsName("mtls-test".try_into().unwrap())];
        params.extended_key_usages.push(usage);
        let (not_before, not_after) = match window {
            Window::CurrentlyValid => (
                rcgen::date_time_ymd(2020, 1, 1),
                rcgen::date_time_ymd(2999, 1, 1),
            ),
            Window::Expired => (
                rcgen::date_time_ymd(2020, 1, 1),
                rcgen::date_time_ymd(2021, 1, 1),
            ),
            Window::NotYetValid => (
                rcgen::date_time_ymd(2998, 1, 1),
                rcgen::date_time_ymd(2999, 1, 1),
            ),
        };
        params.not_before = not_before;
        params.not_after = not_after;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca.issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn ctx_for_tenant(tenant: &str, revision: u64, cert_id: &str) -> BindingContext {
        BindingContext::grant(
            tenant.into(),
            "w-1".into(),
            "w-1:v1".into(),
            "w-1~MTLS".into(),
            "MTLS".into(),
            BindingResource::MtlsCertificate {
                id: cert_id.into(),
                revision,
            },
            Permissions {
                read: true,
                write: true,
            },
            1,
            1,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        )
    }

    fn ctx(revision: u64, cert_id: &str) -> BindingContext {
        ctx_for_tenant("team-a", revision, cert_id)
    }

    fn write_store(entries: serde_json::Value) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mtls-certificates.json");
        std::fs::write(&path, serde_json::to_vec(&entries).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        (dir, path)
    }

    fn store_json(cert_pem: &str, key_pem: &str, revision: serde_json::Value) -> serde_json::Value {
        let mut entry = serde_json::json!({
            "certificatePem": cert_pem,
            "privateKeyPem": key_pem,
        });
        if !revision.is_null() {
            entry["revision"] = revision;
        }
        serde_json::json!({"tenants": {"team-a": {"aaaaaaaaaaaaaaaaaaaaaaaaaa": entry}}})
    }

    fn private_key_pem_with_len(len: usize) -> String {
        let begin = "-----BEGIN PRIVATE KEY-----";
        let end = "-----END PRIVATE KEY-----";
        let suffix = format!("\n{end}\n");
        let mut pem = format!("{begin}\n");
        pem.push_str(&"A".repeat(len - pem.len() - suffix.len()));
        pem.push_str(&suffix);
        pem
    }

    const CERT_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn credential_store_enforces_private_key_size_boundary() {
        let cert_pem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n";
        for (len, expected) in [(32 * 1024, true), (32 * 1024 + 1, false)] {
            let key_pem = private_key_pem_with_len(len);
            assert_eq!(key_pem.len(), len);
            let (_dir, path) = write_store(store_json(cert_pem, &key_pem, serde_json::json!(1)));
            let store = MtlsCredentialStore::new(path);
            assert_eq!(
                store.lookup("team-a", CERT_ID).is_some(),
                expected,
                "key length {len}"
            );
        }
    }

    #[test]
    fn credential_store_reloads_in_place_rewrite_with_preserved_mtime() {
        let cert_pem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n";
        let key_pem = "-----BEGIN PRIVATE KEY-----\ny\n-----END PRIVATE KEY-----\n";
        let (_dir, path) = write_store(store_json(cert_pem, key_pem, serde_json::json!(1)));
        let original_meta = std::fs::metadata(&path).unwrap();
        let original_mtime = original_meta.modified().unwrap();
        let store = MtlsCredentialStore::new(path.clone());
        assert_eq!(
            store.lookup("team-a", CERT_ID).and_then(|c| c.revision),
            Some(1)
        );

        // Truncate and rewrite the same inode. Both revisions serialize to
        // the same length, so only a stronger fingerprint than
        // `(mtime, len)` can observe this rotation once mtime is restored.
        let rotated =
            serde_json::to_vec(&store_json(cert_pem, key_pem, serde_json::json!(2))).unwrap();
        assert_eq!(rotated.len() as u64, original_meta.len());
        std::fs::write(&path, rotated).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(original_mtime))
            .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            original_mtime
        );

        assert_eq!(
            store.lookup("team-a", CERT_ID).and_then(|c| c.revision),
            Some(2)
        );
    }

    #[cfg(unix)]
    #[test]
    fn credential_store_rechecks_permissions_on_every_stat() {
        use std::os::unix::fs::PermissionsExt;

        let cert_pem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n";
        let key_pem = "-----BEGIN PRIVATE KEY-----\ny\n-----END PRIVATE KEY-----\n";
        let (_dir, path) = write_store(store_json(cert_pem, key_pem, serde_json::json!(1)));
        let store = MtlsCredentialStore::new(path.clone());
        assert!(store.lookup("team-a", CERT_ID).is_some());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(store.lookup("team-a", CERT_ID).is_none());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(store.lookup("team-a", CERT_ID).is_some());
    }

    fn meta(url: &str) -> MtlsRequestMeta {
        MtlsRequestMeta {
            url: url.into(),
            method: reqwest::Method::GET,
            timeout: std::time::Duration::from_secs(10),
            allow_non_public: false,
        }
    }

    // ---------- validity window parsing ----------

    #[test]
    fn parse_chain_validity_leaf_first() {
        let ca = mint_ca();
        let (pem, _key) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let validity = parse_chain_validity(&pem).expect("a minted chain parses");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(validity.not_before < now && validity.not_after > now);
        let parsed_pem = x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&parsed_pem.contents).unwrap();
        assert_eq!(validity.not_after, cert.validity().not_after.timestamp());
    }

    #[test]
    fn parse_chain_validity_rejects_key_only_and_unparseable() {
        assert!(parse_chain_validity("").is_none());
        assert!(parse_chain_validity("not a pem").is_none());
        let key_only =
            "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIDz7\n-----END PRIVATE KEY-----\n";
        assert!(parse_chain_validity(key_only).is_none());
    }

    #[test]
    fn client_cache_scopes_identical_material_by_tenant() {
        use sha2::Digest as _;

        let ca = mint_ca();
        let (certificate_pem, private_key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let cred = MtlsCredential {
            revision: Some(1),
            certificate_pem,
            private_key_pem,
        };
        let (_dir, path) = write_store(serde_json::json!({"tenants": {}}));
        let backend =
            MtlsBackend::new_for_test(Arc::new(MtlsCredentialStore::new(path)), Vec::new(), false);

        backend.client_for("team-a", CERT_ID, &cred, false).unwrap();
        backend.client_for("team-b", CERT_ID, &cred, false).unwrap();
        backend.client_for("team-a", CERT_ID, &cred, false).unwrap();

        let mut hasher = sha2::Sha256::new();
        hasher.update(cred.certificate_pem.as_bytes());
        hasher.update([0]);
        hasher.update(cred.private_key_pem.as_bytes());
        let expected_digest: [u8; 32] = hasher.finalize().into();
        let cache = backend.cache.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(cache.len(), 2);
        for tenant in ["team-a", "team-b"] {
            assert!(
                cache.contains_key(&(
                    tenant.to_string(),
                    CERT_ID.to_string(),
                    expected_digest,
                    false,
                )),
                "missing cache entry for {tenant}"
            );
        }
    }

    #[tokio::test]
    async fn execute_scopes_identical_material_cache_by_tenant() {
        let ca = mint_ca();
        let (certificate_pem, private_key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let entry = serde_json::json!({
            "revision": 1,
            "certificatePem": certificate_pem,
            "privateKeyPem": private_key_pem,
        });
        let (_dir, path) = write_store(serde_json::json!({
            "tenants": {
                "team-a": {"aaaaaaaaaaaaaaaaaaaaaaaaaa": entry.clone()},
                "team-b": {"aaaaaaaaaaaaaaaaaaaaaaaaaa": entry},
            }
        }));
        let backend =
            MtlsBackend::new_for_test(Arc::new(MtlsCredentialStore::new(path)), Vec::new(), true);

        for tenant in ["team-a", "team-b"] {
            let err = backend
                .execute(
                    &ctx_for_tenant(tenant, 1, CERT_ID),
                    &meta("http://127.0.0.1:80/"),
                    &[],
                    None,
                    None,
                )
                .await
                .err()
                .expect("the loopback target must be denied before network I/O");
            assert_eq!(err.code(), "MTLS_TARGET_DENIED");
        }
        let cache = backend.cache.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(cache.len(), 2);
    }

    // ---------- end-to-end against a client-auth TLS server ----------

    use std::sync::Arc as StdArc;

    /// Minimal HTTP/1.1 server over TLS that REQUIRES a client
    /// certificate chaining to `ca`. Reports whether the handshake
    /// carried one and relays a fixed JSON body.
    async fn mtls_server(
        ca: &TestCa,
    ) -> (
        u16,
        StdArc<std::sync::atomic::AtomicU64>,
        tokio::task::JoinHandle<()>,
    ) {
        let (server_pem, server_key_pem) = {
            let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            params.subject_alt_names = vec![
                rcgen::SanType::DnsName("localhost".try_into().unwrap()),
                rcgen::SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    127, 0, 0, 1,
                ))),
            ];
            params
                .extended_key_usages
                .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, &ca.issuer).unwrap();
            (cert.pem(), key.serialize_pem())
        };
        let mut roots = rustls::RootCertStore::empty();
        let ca_der = CertificateDer::pem_slice_iter(ca.pem.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        roots.add(ca_der).unwrap();
        let provider = StdArc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            StdArc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(server_pem.as_bytes())
                .map(|c| c.unwrap())
                .collect();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::pem_slice_iter(server_key_pem.as_bytes())
                .next()
                .unwrap()
                .unwrap(),
        );
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(StdArc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = StdArc::new(std::sync::atomic::AtomicU64::new(0));
        let hits2 = hits.clone();
        let handle = tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let acceptor = acceptor.clone();
                let hits = hits2.clone();
                tokio::spawn(async move {
                    let tls = match acceptor.accept(stream).await {
                        Ok(t) => t,
                        Err(_) => return,
                    };
                    let client_authed = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .is_some_and(|c| !c.is_empty());
                    if client_authed {
                        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut tls = tls;
                    let mut buf = vec![0u8; 8192];
                    let mut read = 0usize;
                    // read request headers (body ignored — tests use GET
                    // or small bodies terminated by connection close)
                    loop {
                        let n = tls.read(&mut buf[read..]).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        read += n;
                        if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                        if read == buf.len() {
                            return;
                        }
                    }
                    let body = format!("{{\"clientAuthed\":{client_authed}}}");
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nx-upstream-marker: yes\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(body.as_bytes()).await;
                    let _ = tls.flush().await;
                });
            }
        });
        (port, hits, handle)
    }

    fn backend_with_ca(store: Arc<MtlsCredentialStore>, ca: &TestCa) -> MtlsBackend {
        let pem = ca.pem.as_bytes();
        let certs: Vec<reqwest::Certificate> = CertificateDer::pem_slice_iter(pem)
            .map(|c| reqwest::Certificate::from_der(&c.unwrap()).unwrap())
            .collect();
        MtlsBackend::new_for_test(store, certs, false)
    }

    #[tokio::test]
    async fn presents_client_certificate_and_relays_response() {
        let ca = mint_ca();
        let (port, hits, _server) = mtls_server(&ca).await;
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let (_d, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(1)));
        let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path)), &ca);
        let out = backend
            .execute(
                &ctx(1, CERT_ID),
                &meta(&format!("https://127.0.0.1:{port}/")),
                &[],
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(out.status, reqwest::StatusCode::OK);
        assert!(
            hits.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the upstream must observe a client certificate"
        );
    }

    #[tokio::test]
    async fn expired_certificate_fails_before_any_network_io() {
        let ca = mint_ca();
        let (port, _hits, _server) = mtls_server(&ca).await;
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::Expired,
        );
        let (_d, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(1)));
        let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path)), &ca);
        let err = backend
            .execute(
                &ctx(1, CERT_ID),
                &meta(&format!("https://127.0.0.1:{port}/")),
                &[],
                None,
                None,
            )
            .await
            .err()
            .expect("the call must fail");
        assert_eq!(err.code(), "MTLS_CERTIFICATE_EXPIRED");
        assert_eq!(err.status(), axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn not_yet_valid_certificate_fails_closed() {
        let ca = mint_ca();
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::NotYetValid,
        );
        let (_d, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(1)));
        let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path)), &ca);
        let err = backend
            .execute(
                &ctx(1, CERT_ID),
                &meta("https://127.0.0.1:1/"),
                &[],
                None,
                None,
            )
            .await
            .err()
            .expect("the call must fail");
        assert_eq!(err.code(), "MTLS_CERTIFICATE_NOT_YET_VALID");
    }

    #[tokio::test]
    async fn revision_mismatch_fails_closed() {
        let ca = mint_ca();
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let (_d, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(2)));
        let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path)), &ca);
        let err = backend
            .execute(
                &ctx(1, CERT_ID),
                &meta("https://127.0.0.1:1/"),
                &[],
                None,
                None,
            )
            .await
            .err()
            .expect("the call must fail");
        assert_eq!(err.code(), "MTLS_CERTIFICATE_UNAVAILABLE");
    }

    #[tokio::test]
    async fn unfenced_standalone_entry_without_revision_is_accepted() {
        let ca = mint_ca();
        let (port, _hits, _server) = mtls_server(&ca).await;
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let (_d, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::Value::Null));
        let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path)), &ca);
        backend
            .execute(
                &ctx(1, CERT_ID),
                &meta(&format!("https://127.0.0.1:{port}/")),
                &[],
                None,
                None,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn absent_certificate_material_fails_closed() {
        let ca = mint_ca();
        let (_d, path) = write_store(serde_json::json!({"tenants": {"team-a": {}}}));
        let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path)), &ca);
        let err = backend
            .execute(
                &ctx(1, CERT_ID),
                &meta("https://127.0.0.1:1/"),
                &[],
                None,
                None,
            )
            .await
            .err()
            .expect("the call must fail");
        assert_eq!(err.code(), "MTLS_CERTIFICATE_UNAVAILABLE");
    }

    #[tokio::test]
    async fn insecure_file_permissions_fail_closed() {
        let ca = mint_ca();
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let (dir, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(1)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path.clone())), &ca);
            let err = backend
                .execute(
                    &ctx(1, CERT_ID),
                    &meta("https://127.0.0.1:1/"),
                    &[],
                    None,
                    None,
                )
                .await
                .err()
                .expect("the call must fail");
            assert_eq!(err.code(), "MTLS_CERTIFICATE_UNAVAILABLE");
        }
        drop(dir);
    }

    #[tokio::test]
    async fn deletion_after_rotation_window_fails_closed() {
        let ca = mint_ca();
        let (port, _hits, _server) = mtls_server(&ca).await;
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let (_d, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(1)));
        let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path.clone())), &ca);
        backend
            .execute(
                &ctx(1, CERT_ID),
                &meta(&format!("https://127.0.0.1:{port}/")),
                &[],
                None,
                None,
            )
            .await
            .unwrap();
        // delete the entry — the next lookup must fail closed even
        // though a client for the old generation is cached.
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({"tenants":{}})).unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = backend
            .execute(
                &ctx(1, CERT_ID),
                &meta(&format!("https://127.0.0.1:{port}/")),
                &[],
                None,
                None,
            )
            .await
            .err()
            .expect("the call must fail");
        assert_eq!(err.code(), "MTLS_CERTIFICATE_UNAVAILABLE");
    }

    #[tokio::test]
    async fn rotation_mints_a_fresh_client_generation() {
        let ca = mint_ca();
        let (port, _hits, _server) = mtls_server(&ca).await;
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let (_d, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(1)));
        let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path.clone())), &ca);
        let url = format!("https://127.0.0.1:{port}/");
        backend
            .execute(&ctx(1, CERT_ID), &meta(&url), &[], None, None)
            .await
            .unwrap();
        // rotate: new material at revision 2 — the binding pins revision
        // 2 and the fetch must succeed against the fresh generation.
        let (cert2, key2) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        std::fs::write(
            &path,
            serde_json::to_vec(&store_json(&cert2, &key2, serde_json::json!(2))).unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        backend
            .execute(&ctx(2, CERT_ID), &meta(&url), &[], None, None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn plaintext_http_target_needs_no_certificate_handshake() {
        // h1 plaintext upstream — the client identity simply never comes
        // into play, but the chain must still be valid and the response
        // must relay.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 4096];
                    let mut read = 0usize;
                    loop {
                        let n = stream.read(&mut buf[read..]).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        read += n;
                        if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let body = "plain-ok";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body.as_bytes()).await;
                });
            }
        });
        let ca = mint_ca();
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let (_d, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(1)));
        let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path)), &ca);
        let out = backend
            .execute(
                &ctx(1, CERT_ID),
                &meta(&format!("http://127.0.0.1:{port}/")),
                &[],
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(out.status, reqwest::StatusCode::OK);
    }

    #[tokio::test]
    async fn non_public_target_is_refused_under_the_default_posture() {
        let ca = mint_ca();
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let (_d, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(1)));
        // enforce_public = true — the loopback target must be refused
        // before connect.
        let store = Arc::new(MtlsCredentialStore::new(path));
        let pem = ca.pem.as_bytes();
        let certs: Vec<reqwest::Certificate> = CertificateDer::pem_slice_iter(pem)
            .map(|c| reqwest::Certificate::from_der(&c.unwrap()).unwrap())
            .collect();
        let backend = MtlsBackend::new_for_test(store, certs, true);
        let err = backend
            .execute(
                &ctx(1, CERT_ID),
                &meta("http://127.0.0.1:80/"),
                &[],
                None,
                None,
            )
            .await
            .err()
            .expect("the call must fail");
        assert_eq!(err.code(), "MTLS_TARGET_DENIED");
    }

    #[tokio::test]
    async fn operator_allowlisted_nonpublic_target_is_connectable() {
        // The allowlist grant comes from the facade (operator egress
        // policy) — the provider honours it by skipping the public-only
        // posture for this one fetch.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = "ok";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body.as_bytes()).await;
                });
            }
        });
        let ca = mint_ca();
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let (_d, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(1)));
        let backend = backend_with_ca(Arc::new(MtlsCredentialStore::new(path)), &ca);
        let mut m = meta(&format!("http://127.0.0.1:{port}/"));
        m.allow_non_public = true;
        backend
            .execute(&ctx(1, CERT_ID), &m, &[], None, None)
            .await
            .unwrap();
    }

    /// Raw TCP capture server — records the exact request head and body
    /// bytes the provider puts on the wire, then answers 200.
    async fn capture_server() -> (
        u16,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let handle = tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let seen = seen2.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = stream.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        // head complete and (chunked terminator seen or
                        // body bytes reached the declared length)
                        let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                        let body_len = buf.len() - head_end - 4;
                        let declared = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok());
                        let chunked = head.contains("transfer-encoding: chunked");
                        if chunked {
                            if buf[head_end + 4..].windows(5).any(|w| w == b"0\r\n\r\n") {
                                break;
                            }
                        } else if declared.is_some_and(|d| body_len >= d) || declared.is_none() {
                            break;
                        }
                    }
                    seen.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf).into_owned());
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        (port, seen, handle)
    }

    /// Backend over a valid credential file — the returned tempdir keeps
    /// the file alive for the test (the store re-reads on every lookup).
    fn plain_backend() -> (MtlsBackend, tempfile::TempDir) {
        let ca = mint_ca();
        let (cert_pem, key_pem) = mint_leaf(
            &ca,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            Window::CurrentlyValid,
        );
        let (dir, path) = write_store(store_json(&cert_pem, &key_pem, serde_json::json!(1)));
        (
            backend_with_ca(Arc::new(MtlsCredentialStore::new(path)), &ca),
            dir,
        )
    }

    #[tokio::test]
    async fn sized_body_keeps_its_declared_content_length() {
        let (port, seen, _server) = capture_server().await;
        let (backend, _dir) = plain_backend();
        let mut m = meta(&format!("http://127.0.0.1:{port}/upload"));
        m.method = reqwest::Method::POST;
        m.allow_non_public = true;
        backend
            .execute(
                &ctx(1, CERT_ID),
                &m,
                &[],
                Some(reqwest::Body::from(b"hello".to_vec())),
                Some(5),
            )
            .await
            .unwrap();
        let raw = seen.lock().unwrap()[0].clone();
        assert!(
            raw.to_ascii_lowercase().contains("content-length: 5"),
            "{raw}"
        );
        assert!(
            !raw.to_ascii_lowercase().contains("transfer-encoding"),
            "{raw}"
        );
        assert!(raw.ends_with("hello"), "{raw}");
    }

    #[tokio::test]
    async fn bodyless_request_carries_no_body_framing() {
        let (port, seen, _server) = capture_server().await;
        let (backend, _dir) = plain_backend();
        let mut m = meta(&format!("http://127.0.0.1:{port}/thing"));
        m.allow_non_public = true;
        backend
            .execute(&ctx(1, CERT_ID), &m, &[], None, None)
            .await
            .unwrap();
        let raw = seen.lock().unwrap()[0].to_ascii_lowercase();
        assert!(!raw.contains("content-length"), "{raw}");
        assert!(!raw.contains("transfer-encoding"), "{raw}");
    }
}
