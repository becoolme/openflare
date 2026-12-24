//! B7 — platform render-inputs pull (vars + secrets) for the cell.
//!
//! Contract with `of-host`'s `FileRenderInputs` (combined mode): ONE
//! file `render-inputs.json` under a private dir —
//! `{ "vars": {tenantId: {varRef: value}}, "secrets": {tenantId:
//! {secretRef: value}} }`, 0600, atomically replaced. A single file is the only
//! shape giving the host a consistent snapshot: two files written
//! independently could leave a mixed generation behind (B4).
//!
//! Pull semantics (B1): `fetch()` NEVER mutates committed state —
//! `commit(fetched)` is called only after `write_render_inputs`
//! succeeds. A failed write therefore re-fetches next tick (no
//! permanent skip), and a 304 keeps everything untouched.
//!
//! Transport security (B2): HTTPS + scoped token + field whitelist.
//! `http` is accepted ONLY for loopback hosts (127.0.0.1/::1/localhost)
//! — plaintext secrets over the network are never allowed.
//! Bounded: RetryPlan backoff per fetch, body byte cap, field caps.
//!
//! Failure keeps the previous file — stale render inputs serve old
//! generations; nothing deletes it (fail closed, same rule as desired).

use crate::token::{IntoTokenProvider, SharedTokenProvider};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::Deserialize;

use crate::retry::RetryPlan;

/// `tenants[teamId] = { vars, secrets, unavailable }` — wire shape of
/// the platform render-inputs endpoint (B5: `unavailable` lists typed
/// failure codes for a tenant whose inputs could not be assembled;
/// its secrets are omitted entirely so referencing generations hit
/// the host's render-inputs-unavailable path instead of a half state).
#[derive(Deserialize)]
pub struct RenderInputsPayload {
    pub fingerprint: String,
    /// Host-only container registry credentials keyed by credentialRef.
    /// Every entry carries its owning `tenantId` as authorization metadata.
    /// Entries without that ownership evidence are accepted only so a
    /// pre-upgrade producer remains parseable; they are not redistributed.
    /// Kept top-level so tenant maps remain isolate-scoped; written to a
    /// separate artifact by `write_render_inputs`.
    #[serde(rename = "containerRegistry", default)]
    pub container_registry: std::collections::BTreeMap<String, ContainerRegistryCredential>,
    #[serde(default)]
    pub tenants: std::collections::BTreeMap<String, TenantInputs>,
}

impl std::fmt::Debug for RenderInputsPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenderInputsPayload")
            .field("fingerprint", &self.fingerprint)
            .field("container_registry", &self.container_registry)
            .field("tenants", &self.tenants)
            .finish()
    }
}

/// A map whose values are always secrets; `Debug` prints the keys but
/// redacts every value.
struct RedactedSecretMap<'a>(&'a std::collections::BTreeMap<String, String>);

impl std::fmt::Debug for RedactedSecretMap<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|key| (key, "***")))
            .finish()
    }
}

#[derive(Deserialize, Default)]
pub struct TenantInputs {
    #[serde(default)]
    pub vars: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub secrets: std::collections::BTreeMap<String, String>,
    /// P1: `credentialRef → provider credential payload` for PG
    /// bindings. Written to `pg-credentials.json` — provider-side only,
    /// never enters an isolate's env.
    #[serde(default)]
    pub pg: std::collections::BTreeMap<String, PgCredential>,
    /// `certificateId → provider certificate payload` for mTLS
    /// certificate bindings. Written to `mtls-certificates.json` —
    /// provider-side only; the private key never enters an isolate's
    /// env or the signed snapshot.
    #[serde(default)]
    pub mtls: std::collections::BTreeMap<String, MtlsCredential>,
    #[serde(default)]
    pub unavailable: Vec<String>,
}

impl std::fmt::Debug for TenantInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantInputs")
            .field("vars", &self.vars)
            .field("secrets", &RedactedSecretMap(&self.secrets))
            .field("pg", &self.pg)
            .field("mtls", &self.mtls)
            .field("unavailable", &self.unavailable)
            .finish()
    }
}

/// Host-only registry credential plus the owning tenant and repository scope
/// the host may authorize it for. The runtime credential file consumed by the
/// container agent carries only schema/registry/username/password; the
/// prefix/revision metadata stays in this distribution artifact for
/// descriptor authorization and rotation evidence.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerRegistryCredential {
    pub schema: String,
    /// Owning tenant for this team credential. Optional only so a pre-upgrade
    /// producer can be rolled forward; consumers must refuse entries without it.
    #[serde(rename = "tenantId", default)]
    pub tenant_id: Option<String>,
    pub registry: String,
    pub username: String,
    pub password: String,
    #[serde(rename = "repositoryPrefix")]
    pub repository_prefix: String,
    #[serde(rename = "credentialRevision")]
    pub credential_revision: u64,
}

impl std::fmt::Debug for ContainerRegistryCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerRegistryCredential")
            .field("schema", &self.schema)
            .field("tenant_id", &self.tenant_id)
            .field("registry", &self.registry)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("repository_prefix", &self.repository_prefix)
            .field("credential_revision", &self.credential_revision)
            .finish()
    }
}

/// P1: one PG credential payload — trusted-side only (token is the
/// tenant's HTTP gateway JWT).
#[derive(Deserialize)]
pub struct PgCredential {
    pub token: String,
    pub endpoint: String,
    #[serde(rename = "tenantSlug", default)]
    pub tenant_slug: String,
    #[serde(rename = "credentialVersion", default)]
    pub credential_version: u64,
    #[serde(rename = "readOnly", default)]
    pub read_only: bool,
    /// MIG-15 / hyperdrive database target: upstream pg-wire entry +
    /// login for the provider's pg proxy. Previously dropped here, which
    /// made every TCP session fail closed `PG_CREDENTIAL_UNAVAILABLE`.
    /// `deny_unknown_fields` on the inner struct keeps a future wire
    /// addition from being silently discarded (fail closed instead).
    #[serde(default)]
    pub tcp: Option<PgTcpCredential>,
    /// Explicit TCP block marker (e.g. `migration_read_only`).
    #[serde(rename = "tcpBlocked", default)]
    pub tcp_blocked: Option<String>,
}

impl std::fmt::Debug for PgCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgCredential")
            .field("token", &"<redacted>")
            .field("endpoint", &self.endpoint)
            .field("tenant_slug", &self.tenant_slug)
            .field("credential_version", &self.credential_version)
            .field("read_only", &self.read_only)
            .field("tcp", &self.tcp)
            .field("tcp_blocked", &self.tcp_blocked)
            .finish()
    }
}

/// Upstream pg-wire target + real login — trusted-side only; mirrors
/// `of_provider::pg::PgTcpCredential` field for field.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgTcpCredential {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub database: String,
    /// libpq `sslmode` — optional; absent means the runtime default
    /// (`prefer`). Validated against the exact libpq vocabulary in
    /// [`RenderInputsPayload::validate`]: an unknown value must never
    /// reach the credential file, where it would fail the whole file
    /// closed at the provider instead.
    #[serde(default)]
    pub sslmode: Option<String>,
    /// PEM-encoded CA certificate pin (libpq `sslrootcert`) — opaque
    /// here, parsed and enforced provider-side.
    #[serde(default)]
    pub sslrootcert: Option<String>,
}

impl std::fmt::Debug for PgTcpCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgTcpCredential")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .field("database", &self.database)
            .field("sslmode", &self.sslmode)
            .field("sslrootcert", &self.sslrootcert)
            .finish()
    }
}

/// One mTLS certificate payload — trusted-side only. `certificate_pem`
/// is the leaf-first PEM chain the upstream expects; `private_key_pem`
/// is the unencrypted PKCS#8/SEC1/PKCS#1 key. `revision` is the rotation
/// fence the signed binding's `certificateRevision` must equal — a
/// mismatch or absence fails the binding closed provider-side.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MtlsCredential {
    pub revision: u64,
    pub certificate_pem: String,
    pub private_key_pem: String,
}

impl std::fmt::Debug for MtlsCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtlsCredential")
            .field("revision", &self.revision)
            .field("certificate_pem", &self.certificate_pem)
            .field("private_key_pem", &"<redacted>")
            .finish()
    }
}

/// The exact libpq `sslmode` vocabulary the runtime honors.
const SSLMODES: &[&str] = &[
    "disable",
    "allow",
    "prefer",
    "require",
    "verify-ca",
    "verify-full",
];

/// Bounds (B3): generous ceilings that stop abuse/pathology without
/// shrinking real payloads.
pub const DEFAULT_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_TENANTS: usize = 1024;
const MAX_REF_LEN: usize = 256;
const MAX_VALUE_LEN: usize = 64 * 1024;
const MAX_MTLS_CHAIN_LEN: usize = 64 * 1024;
const MAX_MTLS_KEY_LEN: usize = 32 * 1024;
const MAX_FINGERPRINT_LEN: usize = 128;
/// Mirrors the control-plane per-team certificate cap — the payload
/// must never carry more than a team's full inventory.
const MAX_MTLS_PER_TENANT: usize = 100;

impl RenderInputsPayload {
    pub fn validate(&self) -> Result<(), String> {
        if self.fingerprint.is_empty() || self.fingerprint.len() > MAX_FINGERPRINT_LEN {
            return Err("fingerprint invalid".into());
        }
        if self.tenants.len() > MAX_TENANTS {
            return Err("too many tenants".into());
        }
        for (team, t) in &self.tenants {
            if team.len() > MAX_REF_LEN {
                return Err("tenant id too long".into());
            }
            for (k, v) in t.vars.iter().chain(t.secrets.iter()) {
                if k.len() > MAX_REF_LEN {
                    return Err("ref too long".into());
                }
                if v.len() > MAX_VALUE_LEN {
                    return Err("value too large".into());
                }
            }
            if t.mtls.len() > MAX_MTLS_PER_TENANT {
                return Err("too many mtls certificates".into());
            }
            for (certificate_id, cert) in &t.mtls {
                if certificate_id.len() != 26
                    || !certificate_id
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                {
                    return Err("mtls certificate id invalid".into());
                }
                if cert.revision == 0 {
                    return Err("mtls certificate revision invalid".into());
                }
                if cert.certificate_pem.len() > MAX_MTLS_CHAIN_LEN
                    || !cert.certificate_pem.contains("-----BEGIN CERTIFICATE-----")
                {
                    return Err("mtls certificate pem outside bounds".into());
                }
                if cert.private_key_pem.len() > MAX_MTLS_KEY_LEN
                    || !cert.private_key_pem.contains("PRIVATE KEY-----")
                {
                    return Err("mtls private key pem outside bounds".into());
                }
            }
            for credential in t.pg.values() {
                if let Some(tcp) = &credential.tcp {
                    if let Some(sslmode) = &tcp.sslmode {
                        if !SSLMODES.contains(&sslmode.as_str()) {
                            return Err("tcp sslmode outside the libpq vocabulary".into());
                        }
                    }
                    if let Some(pin) = &tcp.sslrootcert {
                        // A CA pin is a handful of PEM blocks; bound it
                        // like any other secret-sized field so the
                        // credential file stays small.
                        if pin.is_empty() || pin.len() > MAX_VALUE_LEN {
                            return Err("tcp sslrootcert outside bounds".into());
                        }
                        if !pin.contains("-----BEGIN CERTIFICATE-----") {
                            return Err("tcp sslrootcert is not PEM certificate content".into());
                        }
                    }
                }
            }
        }
        for (credential_ref, credential) in &self.container_registry {
            if credential_ref.is_empty()
                || credential_ref.len() > 128
                || !credential_ref.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b':')
                })
            {
                return Err("container registry credential ref invalid".into());
            }
            if credential.schema != "of-container-registry-credential/v1" {
                return Err("container registry credential schema mismatch".into());
            }
            if let Some(tenant) = &credential.tenant_id {
                if tenant.is_empty()
                    || tenant.len() > 128
                    || !tenant.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b':')
                    })
                {
                    return Err("container registry credential tenant invalid".into());
                }
            }
            for (value, max) in [
                (&credential.registry, 253usize),
                (&credential.username, 256usize),
                (&credential.password, 1024usize),
                (&credential.repository_prefix, 256usize),
            ] {
                if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
                    return Err("container registry credential field outside bounds".into());
                }
            }
        }
        Ok(())
    }
}

/// A fetched payload awaiting commit — holds the ETag to store ONLY
/// after the write lands (B1).
pub struct Fetched {
    pub payload: RenderInputsPayload,
    etag: Option<String>,
}

#[derive(Default)]
struct Committed {
    etag: Option<String>,
    fingerprint: Option<String>,
}

/// HTTP puller with ETag caching — same token/timeout posture as
/// `HttpDesiredSource`, plus a real RetryPlan (B3).
pub struct HttpRenderInputsSource {
    client: reqwest::Client,
    url: reqwest::Url,
    token: SharedTokenProvider,
    committed: Mutex<Committed>,
    retry: RetryPlan,
    max_body_bytes: usize,
}

/// Stream the render-inputs response under a hard `cap` and abort as soon as
/// the cap is crossed, instead of buffering the whole body first (issue #616).
/// A truthful Content-Length over the cap is refused before any body byte is
/// read; a missing or lying one is still caught by the streaming bound, so the
/// peer controls at most `cap` plus one chunk of memory.
async fn read_render_inputs_body(
    mut res: reqwest::Response,
    cap: usize,
) -> Result<Vec<u8>, String> {
    let declared = res.content_length();
    if declared.map(|len| len > cap as u64).unwrap_or(false) {
        return Err("body too large".into());
    }
    // Never reserve more than the cap, even for a declared length.
    let mut body = Vec::with_capacity(declared.unwrap_or(0).min(cap as u64) as usize);
    while let Some(chunk) = res.chunk().await.map_err(|e| format!("body: {e}"))? {
        let total = body.len().saturating_add(chunk.len());
        if total > cap {
            return Err("body too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "::1" || h.ends_with(".localhost")
}

impl HttpRenderInputsSource {
    pub fn new(
        base: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
        retry: RetryPlan,
    ) -> Result<Self, String> {
        Self::with_body_cap(base, cell_id, token, timeout, retry, DEFAULT_MAX_BODY_BYTES)
    }

    pub fn with_body_cap(
        base: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
        retry: RetryPlan,
        max_body_bytes: usize,
    ) -> Result<Self, String> {
        let url = reqwest::Url::parse(&format!(
            "{}/api/internal/clusters/{}/of/render-inputs",
            base.trim_end_matches('/'),
            cell_id
        ))
        .map_err(|e| format!("render-inputs url: {e}"))?;
        // B2: secrets must travel TLS-only. http is allowed solely for
        // loopback (local dev/tests) — anything else fails closed.
        match url.scheme() {
            "https" => {}
            "http" => {
                let host = url.host_str().unwrap_or_default();
                if !is_loopback_host(host) {
                    return Err("render-inputs url must be https (http only for loopback)".into());
                }
            }
            other => return Err(format!("render-inputs url scheme {other:?} unsupported")),
        }
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| format!("client: {e}"))?;
        Ok(Self {
            client,
            url,
            token: token.into_token_provider(),
            committed: Mutex::new(Committed::default()),
            retry,
            max_body_bytes,
        })
    }

    /// Fetch with bounded retry → `Some(Fetched)` when new content
    /// arrived. Committed state is NEVER touched here — the caller
    /// must `commit` only after `write_render_inputs` succeeds (B1).
    pub async fn fetch(&self) -> Result<Option<Fetched>, String> {
        let mut attempt = 0usize;
        loop {
            match self.try_fetch().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    attempt += 1;
                    if !self.retry.can_retry(attempt) {
                        return Err(e);
                    }
                    tokio::time::sleep(self.retry.delay_for(attempt)).await;
                }
            }
        }
    }

    async fn try_fetch(&self) -> Result<Option<Fetched>, String> {
        let mut req = self
            .client
            .get(self.url.clone())
            .bearer_auth(self.token.token());
        if let Some(tag) = self
            .committed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .etag
            .clone()
        {
            req = req.header("if-none-match", tag);
        }
        let res = req.send().await.map_err(|e| format!("send: {e}"))?;
        if res.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        if !res.status().is_success() {
            return Err(format!("status {}", res.status()));
        }
        let new_etag = res
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body = read_render_inputs_body(res, self.max_body_bytes).await?;
        let payload: RenderInputsPayload =
            serde_json::from_slice(&body).map_err(|e| format!("json: {e}"))?;
        payload.validate()?;
        if self
            .committed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fingerprint
            .as_deref()
            == Some(payload.fingerprint.as_str())
        {
            return Ok(None); // same content, different ETag — skip write
        }
        Ok(Some(Fetched {
            payload,
            etag: new_etag,
        }))
    }

    /// Record the fetch as applied — call ONLY after the write landed.
    pub fn commit(&self, fetched: &Fetched) {
        let mut c = self.committed.lock().unwrap_or_else(|e| e.into_inner());
        c.etag = fetched.etag.clone();
        c.fingerprint = Some(fetched.payload.fingerprint.clone());
    }
}

/// The single combined file the host reads (B4).
pub const RENDER_INPUTS_FILE: &str = "render-inputs.json";
/// Host-only worker-container registry credential artifact. This file is
/// consumed by of-host/descriptor provisioning only; it is never part of
/// the isolate-facing render-inputs document.
pub const CONTAINER_REGISTRY_CREDENTIALS_FILE: &str = "container-registry-credentials.json";

/// P1: provider-facing PG credentials file — `{tenantId: {credentialRef:
/// {token, endpoint, tenantSlug, credentialVersion, readOnly}}}`, 0600,
/// atomically replaced (same rules as render-inputs.json).
pub const PG_CREDENTIALS_FILE: &str = "pg-credentials.json";

/// Provider-facing mTLS certificate file — `{tenants: {tenantId:
/// {certificateId: {revision, certificatePem, privateKeyPem}}}}`, 0600,
/// atomically replaced (same rules as pg-credentials.json). Consumed
/// only by of-provider; the private key never enters an isolate.
pub const MTLS_CREDENTIALS_FILE: &str = "mtls-certificates.json";

fn serialize_document<T: serde::Serialize>(name: &str, doc: &T) -> Result<String, String> {
    serde_json::to_string(doc).map_err(|e| format!("{name}: serialize: {e}"))
}

/// Materialize a payload into `<dir>/render-inputs.json` together with
/// the PG, container-registry and mTLS credential files. All four
/// documents are staged as fsynced temp files first and renamed (credentials
/// before render-inputs) only once every stage succeeded, so a failed
/// write leaves the previous four-file generation untouched and the
/// host never renders new vars/secrets against stale credentials.
/// Secrets for `unavailable` tenants are dropped (B5): referencing
/// generations then hit host's render-inputs-unavailable, unaffected
/// tenants keep working.
pub fn write_render_inputs(dir: &Path, payload: &RenderInputsPayload) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("mkdir: {e}"))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir: {e}"))?;
    let mut vars = serde_json::Map::new();
    let mut secrets = serde_json::Map::new();
    for (team, t) in &payload.tenants {
        // Vars live under the tenant id like secrets (T13/M6): a flat
        // merge let one tenant's binding resolve another tenant's
        // varRef — same-named keys collided across tenants.
        if !t.vars.is_empty() {
            vars.insert(
                team.clone(),
                serde_json::Value::Object(
                    t.vars
                        .iter()
                        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
        if t.unavailable.is_empty() {
            secrets.insert(
                team.clone(),
                serde_json::Value::Object(
                    t.secrets
                        .iter()
                        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
    }
    let doc = serde_json::json!({ "vars": vars, "secrets": secrets });

    // P1: provider credentials in a SEPARATE file — the host's render
    // path must stay byte-compatible (it knows only vars/secrets).
    // Unavailable tenants lose their pg map entirely (same B5 rule).
    let mut pg = serde_json::Map::new();
    for (team, t) in &payload.tenants {
        if t.unavailable.is_empty() && !t.pg.is_empty() {
            pg.insert(
                team.clone(),
                serde_json::Value::Object(
                    t.pg.iter()
                        .map(|(k, v)| {
                            let mut cred = serde_json::json!({
                                "token": v.token,
                                "endpoint": v.endpoint,
                                "tenantSlug": v.tenant_slug,
                                "credentialVersion": v.credential_version,
                                "readOnly": v.read_only,
                            });
                            if let Some(tcp) = &v.tcp {
                                let mut tcp_doc = serde_json::json!({
                                    "host": tcp.host,
                                    "port": tcp.port,
                                    "user": tcp.user,
                                    "password": tcp.password,
                                    "database": tcp.database,
                                });
                                if let Some(sslmode) = &tcp.sslmode {
                                    tcp_doc["sslmode"] = serde_json::Value::String(sslmode.clone());
                                }
                                if let Some(pin) = &tcp.sslrootcert {
                                    tcp_doc["sslrootcert"] = serde_json::Value::String(pin.clone());
                                }
                                cred["tcp"] = tcp_doc;
                            }
                            if let Some(marker) = &v.tcp_blocked {
                                cred["tcpBlocked"] = serde_json::Value::String(marker.clone());
                            }
                            (k.clone(), cred)
                        })
                        .collect(),
                ),
            );
        }
    }
    let pg_doc = serde_json::json!({ "tenants": pg });

    // mTLS certificate material in its own provider-only file (same
    // rule as pg). Unavailable tenants lose their mtls map entirely.
    let mut mtls = serde_json::Map::new();
    for (team, t) in &payload.tenants {
        if t.unavailable.is_empty() && !t.mtls.is_empty() {
            mtls.insert(
                team.clone(),
                serde_json::Value::Object(
                    t.mtls
                        .iter()
                        .map(|(k, v)| {
                            (
                                k.clone(),
                                serde_json::json!({
                                    "revision": v.revision,
                                    "certificatePem": v.certificate_pem,
                                    "privateKeyPem": v.private_key_pem,
                                }),
                            )
                        })
                        .collect(),
                ),
            );
        }
    }
    let mtls_doc = serde_json::json!({ "tenants": mtls });

    let registry_credentials =
        serde_json::Map::from_iter(payload.container_registry.iter().filter_map(
            |(credential_ref, credential)| {
                // A credential without ownership evidence is not a tenant
                // capability. Drop it here as well as at consumers so a
                // mixed-version rollout cannot fall back to cell-global use.
                let tenant = credential.tenant_id.as_ref()?;
                let value = serde_json::json!({
                    "schema": credential.schema,
                    "tenantId": tenant,
                    "registry": credential.registry,
                    "username": credential.username,
                    "password": credential.password,
                    "repositoryPrefix": credential.repository_prefix,
                    "credentialRevision": credential.credential_revision,
                });
                Some((credential_ref.clone(), value))
            },
        ));
    let registry_doc = serde_json::json!({ "credentials": registry_credentials });

    // Serialize every document before creating any temp file: a
    // serialization failure must abort the whole update, never commit
    // an empty file over a good generation.
    let render_json = serialize_document(RENDER_INPUTS_FILE, &doc)?;
    let pg_json = serialize_document(PG_CREDENTIALS_FILE, &pg_doc)?;
    let registry_json = serialize_document(CONTAINER_REGISTRY_CREDENTIALS_FILE, &registry_doc)?;
    let mtls_json = serialize_document(MTLS_CREDENTIALS_FILE, &mtls_doc)?;

    // Stage all four documents as fsynced temp files FIRST: every
    // fallible write (disk full, permissions) fails here, before any
    // target is replaced, so the previous four-file set stays intact
    // as one generation. The rename phase then replaces the credential
    // files first and render-inputs.json LAST — the host renders new
    // vars/secrets only after the credentials they reference are
    // already in place, never against a stale pg-credentials.json.
    let staged_render =
        of_securefs::stage_write(&dir.join(RENDER_INPUTS_FILE), render_json.as_bytes(), 0o600)
            .map_err(|e| format!("{RENDER_INPUTS_FILE}: {e}"))?;
    let staged_pg =
        of_securefs::stage_write(&dir.join(PG_CREDENTIALS_FILE), pg_json.as_bytes(), 0o600)
            .map_err(|e| format!("{PG_CREDENTIALS_FILE}: {e}"))?;
    let staged_registry = of_securefs::stage_write(
        &dir.join(CONTAINER_REGISTRY_CREDENTIALS_FILE),
        registry_json.as_bytes(),
        0o600,
    )
    .map_err(|e| format!("{CONTAINER_REGISTRY_CREDENTIALS_FILE}: {e}"))?;
    let staged_mtls = of_securefs::stage_write(
        &dir.join(MTLS_CREDENTIALS_FILE),
        mtls_json.as_bytes(),
        0o600,
    )
    .map_err(|e| format!("{MTLS_CREDENTIALS_FILE}: {e}"))?;
    staged_pg
        .commit()
        .map_err(|e| format!("{PG_CREDENTIALS_FILE}: {e}"))?;
    staged_registry
        .commit()
        .map_err(|e| format!("{CONTAINER_REGISTRY_CREDENTIALS_FILE}: {e}"))?;
    staged_mtls
        .commit()
        .map_err(|e| format!("{MTLS_CREDENTIALS_FILE}: {e}"))?;
    staged_render
        .commit()
        .map_err(|e| format!("{RENDER_INPUTS_FILE}: {e}"))
}

/// Default render-inputs dir under the host work dir (the config maps
/// host's `renderInputsFile` at `<dir>/render-inputs.json`).
pub fn default_dir(host_work_dir: &Path) -> PathBuf {
    host_work_dir.join("render-inputs")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload() -> RenderInputsPayload {
        // t1 and t2 share the SAME varRef key on purpose — the old flat
        // output let t2's value overwrite t1's (cross-tenant leak);
        // the scoped shape must keep both.
        serde_json::from_str(
            r#"{"fingerprint":"abc","tenants":{"t1":{"vars":{"ofvar:w:k":"val"},"secrets":{"ofsec:w:s":"pw"}},"t2":{"vars":{"ofvar:w:k":"val-t2"},"secrets":{"ofsec:w2:s2":"x"}}}}"#,
        )
        .unwrap()
    }

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ri-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn write_produces_single_combined_file() {
        let dir = tmp("single");
        write_render_inputs(&dir, &payload()).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(RENDER_INPUTS_FILE)).unwrap())
                .unwrap();
        assert_eq!(doc["vars"]["t1"]["ofvar:w:k"], "val");
        assert_eq!(doc["vars"]["t2"]["ofvar:w:k"], "val-t2");
        assert_eq!(doc["secrets"]["t1"]["ofsec:w:s"], "pw");
        assert_eq!(doc["secrets"]["t2"]["ofsec:w2:s2"], "x");
        // exactly ONE file — no vars.json/secrets.json split (B4)
        assert!(!dir.join("vars.json").exists());
        assert!(!dir.join("secrets.json").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700,
                "render-input directory must be created owner-only"
            );
            assert_eq!(
                std::fs::metadata(dir.join(RENDER_INPUTS_FILE))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_output_redacts_every_secret_field() {
        let p: RenderInputsPayload = serde_json::from_str(
            r#"{
                "fingerprint":"fp",
                "containerRegistry":{"cred":{"schema":"of-container-registry-credential/v1",
                    "tenantId":"tenant:alpha","registry":"ghcr.io","username":"builder",
                    "password":"registry-secret-value","repositoryPrefix":"x/",
                    "credentialRevision":1}},
                "tenants":{"t":{"vars":{"ofvar:w:k":"public"},"secrets":{
                    "ofsec:w:s":"tenant-secret-value",
                    "ofsec:w:s2":"second-tenant-secret"},
                    "pg":{"ofpgcred:t-1":{"token":"pg-jwt-secret","endpoint":"http://gw",
                        "tcp":{"host":"h","port":5432,"user":"u",
                               "password":"pg-tcp-password","database":"d"}}},
                    "mtls":{"aaaaaaaaaaaaaaaaaaaaaaaaaa":{"revision":1,
                        "certificatePem":"-----BEGIN CERTIFICATE-----\ncert\n-----END CERTIFICATE-----\n",
                        "privateKeyPem":"-----BEGIN PRIVATE KEY-----\nprivate-key-secret\n-----END PRIVATE KEY-----\n"}}}
                }
            }"#,
        )
        .unwrap();
        let debug = format!("{p:?}");
        for secret in [
            "registry-secret-value",
            "tenant-secret-value",
            "second-tenant-secret",
            "pg-jwt-secret",
            "pg-tcp-password",
            "private-key-secret",
        ] {
            assert!(!debug.contains(secret), "Debug leaked {secret}: {debug}");
        }
        assert!(debug.contains("RenderInputsPayload"));
        assert!(debug.contains("ContainerRegistryCredential"));
        assert!(debug.contains("TenantInputs"));
        assert!(debug.contains("PgCredential"));
        assert!(debug.contains("PgTcpCredential"));
        assert!(debug.contains("MtlsCredential"));
        assert!(debug.contains("public"));
        assert!(debug.contains("ofsec:w:s"));
    }

    #[test]
    fn serialization_failure_is_returned_not_replaced_with_an_empty_document() {
        struct Failing;
        impl serde::Serialize for Failing {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("injected failure"))
            }
        }
        let err = serialize_document(RENDER_INPUTS_FILE, &Failing).unwrap_err();
        assert!(err.contains(RENDER_INPUTS_FILE), "{err}");
        assert!(err.contains("injected failure"), "{err}");
    }

    #[test]
    fn unavailable_tenant_secrets_are_omitted() {
        let dir = tmp("unavail");
        let p: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","tenants":{"bad":{"vars":{"ofvar:w:k":"v"},"secrets":{"ofsec:w:s":"pw"},"unavailable":["secret-decrypt-failed"]},"good":{"vars":{},"secrets":{"ofsec:g:s":"ok"}}}}"#,
        )
        .unwrap();
        write_render_inputs(&dir, &p).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(RENDER_INPUTS_FILE)).unwrap())
                .unwrap();
        assert!(doc["secrets"].get("bad").is_none());
        assert_eq!(doc["secrets"]["good"]["ofsec:g:s"], "ok");
        assert_eq!(doc["vars"]["bad"]["ofvar:w:k"], "v");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_failure_leaves_previous_file_untouched() {
        // B1/B6: an actual failing write (read-only dir) must leave the
        // previously committed file intact — and since commit() is
        // skipped by the caller, the next fetch retries for real.
        let dir = tmp("keep");
        write_render_inputs(&dir, &payload()).unwrap();
        let before = std::fs::read(dir.join(RENDER_INPUTS_FILE)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let changed: RenderInputsPayload = serde_json::from_str(
                r#"{"fingerprint":"new","tenants":{"t1":{"vars":{"ofvar:w:k":"v2"},"secrets":{}}}}"#,
            )
            .unwrap();
            let res = write_render_inputs(&dir, &changed);
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            // root (tests may run as root) can still write — if the write
            // somehow succeeded the content must at least be consistent.
            if res.is_err() {
                assert_eq!(std::fs::read(dir.join(RENDER_INPUTS_FILE)).unwrap(), before);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mid_sequence_failure_keeps_all_three_files_on_previous_generation() {
        // pg-credentials.json as a directory makes its rename fail. The
        // old sequential write replaced render-inputs.json first, so a
        // failure here left new vars/secrets against stale PG
        // credentials. Staging must leave all three files untouched
        // (render-inputs is renamed last, after the credentials).
        let dir = tmp("mixedgen");
        write_render_inputs(&dir, &payload()).unwrap();
        let before_render = std::fs::read(dir.join(RENDER_INPUTS_FILE)).unwrap();
        let before_registry = std::fs::read(dir.join(CONTAINER_REGISTRY_CREDENTIALS_FILE)).unwrap();
        std::fs::remove_file(dir.join(PG_CREDENTIALS_FILE)).unwrap();
        std::fs::create_dir(dir.join(PG_CREDENTIALS_FILE)).unwrap();
        let changed: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"new","tenants":{"t1":{"vars":{"ofvar:w:k":"v2"},"secrets":{}}}}"#,
        )
        .unwrap();
        assert!(write_render_inputs(&dir, &changed).is_err());
        assert_eq!(
            std::fs::read(dir.join(RENDER_INPUTS_FILE)).unwrap(),
            before_render,
            "render-inputs must stay on the previous generation"
        );
        assert_eq!(
            std::fs::read(dir.join(CONTAINER_REGISTRY_CREDENTIALS_FILE)).unwrap(),
            before_registry
        );
        assert!(dir.join(PG_CREDENTIALS_FILE).is_dir());
        // No staged temp files may linger.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn payload_validation_bounds() {
        assert!(
            serde_json::from_str::<RenderInputsPayload>(r#"{"fingerprint":"","tenants":{}}"#)
                .unwrap_or_else(|_| panic!())
                .validate()
                .is_err()
        );
        let big = format!(
            r#"{{"fingerprint":"x","tenants":{{"t":{{"vars":{{"k":"{}"}},"secrets":{{}}}}}}}}"#,
            "v".repeat(MAX_VALUE_LEN + 1)
        );
        let p: RenderInputsPayload = serde_json::from_str(&big).unwrap();
        assert!(p.validate().is_err());
    }

    #[test]
    fn https_required_except_loopback() {
        assert!(HttpRenderInputsSource::new(
            "http://10.0.0.5:3000",
            "c1",
            "t",
            Duration::from_secs(1),
            RetryPlan::default(),
        )
        .is_err());
        assert!(HttpRenderInputsSource::new(
            "http://127.0.0.1:3000",
            "c1",
            "t",
            Duration::from_secs(1),
            RetryPlan::default(),
        )
        .is_ok());
        assert!(HttpRenderInputsSource::new(
            "https://cp.example.com",
            "c1",
            "t",
            Duration::from_secs(1),
            RetryPlan::default(),
        )
        .is_ok());
        assert!(HttpRenderInputsSource::new(
            "ftp://127.0.0.1",
            "c1",
            "t",
            Duration::from_secs(1),
            RetryPlan::default(),
        )
        .is_err());
    }

    #[test]
    fn pg_credentials_landed_in_separate_0600_file() {
        let dir = tmp("pgcred");
        let p: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","tenants":{"good":{"vars":{},"secrets":{},
               "pg":{"ofpgcred:t-1":{"token":"jwt","endpoint":"http://gw",
                 "tenantSlug":"good-x","credentialVersion":3,"readOnly":false}}},
               "bad":{"vars":{},"secrets":{},"unavailable":["decrypt-failed"],
               "pg":{"ofpgcred:t-2":{"token":"jwt2","endpoint":"http://gw2",
                 "tenantSlug":"bad-x","credentialVersion":1,"readOnly":false}}}}}"#,
        )
        .unwrap();
        write_render_inputs(&dir, &p).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(PG_CREDENTIALS_FILE)).unwrap())
                .unwrap();
        // available tenant lands with full payload
        let cred = &doc["tenants"]["good"]["ofpgcred:t-1"];
        assert_eq!(cred["token"], "jwt");
        assert_eq!(cred["endpoint"], "http://gw");
        assert_eq!(cred["tenantSlug"], "good-x");
        assert_eq!(cred["credentialVersion"], 3);
        assert_eq!(cred["readOnly"], false);
        // unavailable tenant loses the whole pg map (B5 parity)
        assert!(doc["tenants"].get("bad").is_none());
        // credentials never enter the isolate-facing render file
        let ri: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(RENDER_INPUTS_FILE)).unwrap())
                .unwrap();
        assert!(!ri.to_string().contains("jwt"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(dir.join(PG_CREDENTIALS_FILE))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pg_tcp_payload_passes_through_to_provider_file() {
        let dir = tmp("pgtcp");
        let p: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","tenants":{"t":{"vars":{},"secrets":{},
               "pg":{"ofdbcred:db-1":{"token":"","endpoint":"",
                 "credentialVersion":7,"readOnly":false,
                 "tcp":{"host":"c-rw.ns.svc.cluster.local","port":5432,
                        "user":"app","password":"pw-xyz","database":"app"}},
                     "ofpgcred:t-1":{"token":"jwt","endpoint":"http://gw",
                 "tcpBlocked":"migration_read_only"}}}}}"#,
        )
        .unwrap();
        write_render_inputs(&dir, &p).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(PG_CREDENTIALS_FILE)).unwrap())
                .unwrap();
        let tcp = &doc["tenants"]["t"]["ofdbcred:db-1"]["tcp"];
        assert_eq!(tcp["host"], "c-rw.ns.svc.cluster.local");
        assert_eq!(tcp["port"], 5432);
        assert_eq!(tcp["user"], "app");
        assert_eq!(tcp["password"], "pw-xyz");
        assert_eq!(tcp["database"], "app");
        assert_eq!(doc["tenants"]["t"]["ofdbcred:db-1"]["credentialVersion"], 7);
        // a ref without tcp carries no tcp key; the block marker survives
        assert!(doc["tenants"]["t"]["ofpgcred:t-1"].get("tcp").is_none());
        assert_eq!(
            doc["tenants"]["t"]["ofpgcred:t-1"]["tcpBlocked"],
            "migration_read_only"
        );
        // the password never enters the isolate-facing render file
        let ri = std::fs::read_to_string(dir.join(RENDER_INPUTS_FILE)).unwrap();
        assert!(!ri.contains("pw-xyz"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pg_tcp_unknown_field_fails_closed() {
        // A future wire addition must not be silently discarded.
        let r: Result<RenderInputsPayload, _> = serde_json::from_str(
            r#"{"fingerprint":"fp","tenants":{"t":{"pg":{"r":{"token":"","endpoint":"",
               "tcp":{"host":"h","port":5432,"user":"u","password":"p","database":"d","sslcert":"x"}}}}}}"#,
        );
        assert!(r.is_err());
    }

    #[test]
    fn pg_tcp_sslmode_passes_through_and_is_validated() {
        let dir = tmp("pgsslmode");
        let p: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","tenants":{"t":{"vars":{},"secrets":{},
               "pg":{"ofdbcred:db-1":{"token":"","endpoint":"",
                 "credentialVersion":7,"readOnly":false,
                 "tcp":{"host":"db.example.com","port":5432,
                        "user":"app","password":"pw-xyz","database":"app",
                        "sslmode":"verify-full",
                        "sslrootcert":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"}},
                     "ofdbcred:db-2":{"token":"","endpoint":"",
                 "tcp":{"host":"c-rw.ns.svc.cluster.local","port":5432,
                        "user":"app","password":"pw-xyz","database":"app"}}}}}}"#,
        )
        .unwrap();
        p.validate().unwrap();
        write_render_inputs(&dir, &p).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(PG_CREDENTIALS_FILE)).unwrap())
                .unwrap();
        // sslmode + the CA pin ride the tcp payload verbatim…
        let tcp = &doc["tenants"]["t"]["ofdbcred:db-1"]["tcp"];
        assert_eq!(tcp["sslmode"], "verify-full");
        assert!(tcp["sslrootcert"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE"));
        // …and are absent entirely when not rendered.
        let plain = &doc["tenants"]["t"]["ofdbcred:db-2"]["tcp"];
        assert!(plain.get("sslmode").is_none());
        assert!(plain.get("sslrootcert").is_none());
        let _ = std::fs::remove_dir_all(&dir);

        // Every libpq value validates; anything else fails the payload.
        const TPL: &str = r#"{"fingerprint":"fp","tenants":{"t":{"pg":{"r":{"token":"","endpoint":"",
               "tcp":{"host":"h","port":5432,"user":"u","password":"p","database":"d",
               "sslmode":"MODE"}}}}}}"#;
        for good in [
            "disable",
            "allow",
            "prefer",
            "require",
            "verify-ca",
            "verify-full",
        ] {
            let doc = TPL.replace("MODE", good);
            let payload: RenderInputsPayload = serde_json::from_str(&doc).unwrap();
            payload.validate().unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        for bad in ["REQUIRE", "Prefer", "ssl", "true", ""] {
            let doc = TPL.replace("MODE", bad);
            let payload: RenderInputsPayload = serde_json::from_str(&doc).unwrap();
            assert!(payload.validate().is_err(), "{bad:?} must fail closed");
        }

        // A file path or other non-PEM value is meaningless in this
        // credential payload and must fail before it reaches the provider.
        for bad_pin in ["/etc/ssl/ca.crt", "not-a-pem", ""] {
            let doc = serde_json::json!({
                "fingerprint": "fp",
                "tenants": {"t": {"pg": {"r": {
                    "token": "",
                    "endpoint": "",
                    "tcp": {
                        "host": "h",
                        "port": 5432,
                        "user": "u",
                        "password": "p",
                        "database": "d",
                        "sslmode": "verify-ca",
                        "sslrootcert": bad_pin
                    }
                }}}}
            });
            let payload: RenderInputsPayload = serde_json::from_value(doc).unwrap();
            assert!(
                payload.validate().is_err(),
                "sslrootcert {bad_pin:?} must fail closed"
            );
        }
    }

    #[test]
    fn container_registry_credentials_landed_in_separate_0600_file() {
        let dir = tmp("registrycred");
        let p: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","containerRegistry":{"platform-registry-credential":{
               "schema":"of-container-registry-credential/v1","tenantId":"tenant:alpha",
               "registry":"ghcr.io","username":"builder","password":"registry-secret",
               "repositoryPrefix":"vibeploy/of-containers/","credentialRevision":7},
               "legacy":{"schema":"of-container-registry-credential/v1",
               "registry":"ghcr.io","username":"builder","password":"legacy-secret",
               "repositoryPrefix":"vibeploy/of-containers/","credentialRevision":7}},
               "tenants":{"t":{"vars":{},"secrets":{}}}}"#,
        )
        .unwrap();
        p.validate().unwrap();
        write_render_inputs(&dir, &p).unwrap();
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(CONTAINER_REGISTRY_CREDENTIALS_FILE)).unwrap(),
        )
        .unwrap();
        let credential = &doc["credentials"]["platform-registry-credential"];
        assert_eq!(credential["tenantId"], "tenant:alpha");
        assert_eq!(credential["registry"], "ghcr.io");
        assert_eq!(credential["password"], "registry-secret");
        assert_eq!(credential["repositoryPrefix"], "vibeploy/of-containers/");
        assert_eq!(credential["credentialRevision"], 7);
        assert!(doc["credentials"].get("legacy").is_none());
        let artifact =
            std::fs::read_to_string(dir.join(CONTAINER_REGISTRY_CREDENTIALS_FILE)).unwrap();
        assert!(!artifact.contains("legacy-secret"));
        let ri = std::fs::read_to_string(dir.join(RENDER_INPUTS_FILE)).unwrap();
        assert!(!ri.contains("registry-secret"));
        assert!(!ri.contains("containerRegistry"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(dir.join(CONTAINER_REGISTRY_CREDENTIALS_FILE))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn container_registry_absent_writes_empty_artifact_and_validation_fails_closed() {
        let dir = tmp("registryempty");
        write_render_inputs(&dir, &payload()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(CONTAINER_REGISTRY_CREDENTIALS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(doc["credentials"], serde_json::json!({}));

        let bad_schema: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","containerRegistry":{"platform-registry-credential":{
               "schema":"wrong","registry":"ghcr.io","username":"u","password":"p",
               "repositoryPrefix":"vibeploy/of-containers/","credentialRevision":1}},"tenants":{}}"#,
        )
        .unwrap();
        assert!(bad_schema.validate().is_err());
        let bad_ref: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","containerRegistry":{"bad/ref":{
               "schema":"of-container-registry-credential/v1","registry":"ghcr.io",
               "username":"u","password":"p","repositoryPrefix":"x/","credentialRevision":1}},"tenants":{}}"#,
        )
        .unwrap();
        assert!(bad_ref.validate().is_err());
        let bad_tenant: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","containerRegistry":{"platform-registry-credential":{
               "schema":"of-container-registry-credential/v1","tenantId":"bad/tenant",
               "registry":"ghcr.io","username":"u","password":"p","repositoryPrefix":"x/",
               "credentialRevision":1}},"tenants":{}}"#,
        )
        .unwrap();
        assert!(bad_tenant.validate().is_err());
        let unknown: Result<RenderInputsPayload, _> = serde_json::from_str(
            r#"{"fingerprint":"fp","containerRegistry":{"platform-registry-credential":{
               "schema":"of-container-registry-credential/v1","registry":"ghcr.io",
               "username":"u","password":"p","repositoryPrefix":"x/","credentialRevision":1,
               "extra":true}},"tenants":{}}"#,
        );
        assert!(unknown.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn mtls_payload() -> RenderInputsPayload {
        serde_json::from_str(
            r#"{"fingerprint":"fp","tenants":{"t1":{"vars":{},"secrets":{},"mtls":{"aaaaaaaaaaaaaaaaaaaaaaaaaa":{"revision":3,"certificatePem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n","privateKeyPem":"-----BEGIN PRIVATE KEY-----\nMC4CAQ\n-----END PRIVATE KEY-----\n"}}}}}"#,
        )
        .unwrap()
    }

    fn pem_with_len(begin: &str, end: &str, len: usize) -> String {
        let suffix = format!("\n{end}\n");
        let mut pem = format!("{begin}\n");
        pem.push_str(&"A".repeat(len - pem.len() - suffix.len()));
        pem.push_str(&suffix);
        pem
    }

    fn mtls_cert_mut(payload: &mut RenderInputsPayload) -> &mut MtlsCredential {
        payload
            .tenants
            .get_mut("t1")
            .unwrap()
            .mtls
            .get_mut("aaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap()
    }

    #[test]
    fn mtls_validation_enforces_private_key_limit() {
        let certificate_pem = pem_with_len(
            "-----BEGIN CERTIFICATE-----",
            "-----END CERTIFICATE-----",
            64 * 1024,
        );
        assert_eq!(certificate_pem.len(), 64 * 1024);

        let mut payload = mtls_payload();
        mtls_cert_mut(&mut payload).certificate_pem = certificate_pem;
        mtls_cert_mut(&mut payload).private_key_pem = pem_with_len(
            "-----BEGIN PRIVATE KEY-----",
            "-----END PRIVATE KEY-----",
            32 * 1024,
        );
        assert!(payload.validate().is_ok());

        for len in [32 * 1024 + 1, 33 * 1024] {
            mtls_cert_mut(&mut payload).private_key_pem = pem_with_len(
                "-----BEGIN PRIVATE KEY-----",
                "-----END PRIVATE KEY-----",
                len,
            );
            assert!(payload.validate().is_err(), "key length {len} must fail");
        }
    }

    #[test]
    fn mtls_certificates_written_provider_side_only() {
        let dir = tmp("mtls-write");
        write_render_inputs(&dir, &mtls_payload()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(MTLS_CREDENTIALS_FILE)).unwrap(),
        )
        .unwrap();
        let entry = &doc["tenants"]["t1"]["aaaaaaaaaaaaaaaaaaaaaaaaaa"];
        assert_eq!(entry["revision"], 3);
        assert!(entry["certificatePem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE"));
        assert!(entry["privateKeyPem"]
            .as_str()
            .unwrap()
            .contains("PRIVATE KEY"));
        // 0600 — private key material
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(dir.join(MTLS_CREDENTIALS_FILE))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        // the host-visible render inputs must NEVER carry key material:
        // neither the mtls map nor any PEM bytes leak across.
        let host_doc = std::fs::read_to_string(dir.join(RENDER_INPUTS_FILE)).unwrap();
        assert!(!host_doc.contains("PRIVATE KEY"));
        assert!(!host_doc.contains("BEGIN CERTIFICATE"));
        assert!(!host_doc.contains("aaaaaaaaaaaaaaaaaaaaaaaaaa"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_tenant_mtls_is_omitted() {
        let dir = tmp("mtls-unavail");
        let p: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","tenants":{"bad":{"vars":{},"secrets":{},"unavailable":["x"],"mtls":{"aaaaaaaaaaaaaaaaaaaaaaaaaa":{"revision":1,"certificatePem":"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n","privateKeyPem":"-----BEGIN PRIVATE KEY-----\ny\n-----END PRIVATE KEY-----\n"}}},"good":{"vars":{},"secrets":{},"mtls":{"bbbbbbbbbbbbbbbbbbbbbbbbbb":{"revision":1,"certificatePem":"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n","privateKeyPem":"-----BEGIN PRIVATE KEY-----\ny\n-----END PRIVATE KEY-----\n"}}}}}"#,
        )
        .unwrap();
        write_render_inputs(&dir, &p).unwrap();
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(MTLS_CREDENTIALS_FILE)).unwrap(),
        )
        .unwrap();
        assert!(doc["tenants"].get("bad").is_none());
        assert!(doc["tenants"]["good"]["bbbbbbbbbbbbbbbbbbbbbbbbbb"].is_object());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mtls_validation_rejects_bad_shape() {
        // revision 0 — the fence could never match a positive control-
        // plane revision, silently bricking the binding.
        let bad_revision: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","tenants":{"t":{"vars":{},"secrets":{},"mtls":{"aaaaaaaaaaaaaaaaaaaaaaaaaa":{"revision":0,"certificatePem":"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n","privateKeyPem":"-----BEGIN PRIVATE KEY-----\ny\n-----END PRIVATE KEY-----\n"}}}}}"#,
        )
        .unwrap();
        assert!(bad_revision.validate().is_err());
        // non-canonical certificate id
        let bad_id: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","tenants":{"t":{"vars":{},"secrets":{},"mtls":{"short":{"revision":1,"certificatePem":"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n","privateKeyPem":"-----BEGIN PRIVATE KEY-----\ny\n-----END PRIVATE KEY-----\n"}}}}}"#,
        )
        .unwrap();
        assert!(bad_id.validate().is_err());
        // certificate pem without a certificate block
        let bad_pem: RenderInputsPayload = serde_json::from_str(
            r#"{"fingerprint":"fp","tenants":{"t":{"vars":{},"secrets":{},"mtls":{"aaaaaaaaaaaaaaaaaaaaaaaaaa":{"revision":1,"certificatePem":"garbage","privateKeyPem":"-----BEGIN PRIVATE KEY-----\ny\n-----END PRIVATE KEY-----\n"}}}}}"#,
        )
        .unwrap();
        assert!(bad_pem.validate().is_err());
        // unknown fields in the entry fail closed (deny_unknown_fields)
        assert!(serde_json::from_str::<RenderInputsPayload>(
            r#"{"fingerprint":"fp","tenants":{"t":{"vars":{},"secrets":{},"mtls":{"aaaaaaaaaaaaaaaaaaaaaaaaaa":{"revision":1,"certificatePem":"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n","privateKeyPem":"-----BEGIN PRIVATE KEY-----\ny\n-----END PRIVATE KEY-----\n","extra":1}}}}}"#,
        )
        .is_err());
        // the well-formed payload validates
        assert!(mtls_payload().validate().is_ok());
    }
}
