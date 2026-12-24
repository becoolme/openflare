//! Env-variable, service and socket naming, var and secret resolution, and bundle matching.

use super::*;

/// `OF_S_<enc(workerId)>__<enc(bindingName)>` — the environment
/// variable name backing a `fromEnvironment` secret binding.
///
/// `enc` keeps `[A-Za-z0-9]` and byte-escapes everything else as
/// `_x<hh>`: `_`→`_x5f`, `-`→`_x2d`, `.`→`_x2e`, `:`→`_x3a`, `$`→`_x24`.
/// Escaped output contains `_` only inside `_xHH` sequences, so the
/// `__` separator can never appear inside an encoded half — the mapping
/// `(workerId, bindingName) → envName` is injective (no two bindings can
/// collide on an env name), deterministic, and composed solely of
/// `[A-Za-z0-9_]` (valid env-name charset).
pub fn secret_env_name(worker_id: &str, binding_name: &str) -> String {
    fn enc(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() {
                out.push(b as char);
            } else {
                out.push_str(&format!("_x{b:02x}"));
            }
        }
        out
    }
    format!("OF_S_{}__{}", enc(worker_id), enc(binding_name))
}

/// Env var name backing a Secrets Store binding's `env:<secret_name>`
/// `fromEnvironment` on the bundled secrets-store worker — scoped by
/// worker so two workers' same-named secrets never collide in the one
/// process env.
pub(super) fn secrets_store_env_name(worker_id: &str, secret_name: &str) -> String {
    secret_env_name(worker_id, &format!("secrets-store:{secret_name}"))
}

/// `worker-<workerId>-secrets-store` capnp service name — the
/// per-worker bundled-module worker that serves `SecretsStoreSecret`
/// entrypoints for that worker's bindings.
pub(super) fn secrets_store_service_name(worker_id: &str) -> String {
    format!("worker-{worker_id}-secrets-store")
}

/// T17/F1: shared `var` binding resolution — ONE lookup used by both
/// the capnp emitter and the stub/standalone env path. A missing ref
/// fails closed, never silently renders empty. Tenant-scoped ONLY
/// (T13/M6, same rule as [`resolve_secret`]): a ref in another
/// tenant's namespace never resolves.
pub fn resolve_var<'m>(
    vars: &'m std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    tenant_id: &str,
    var_ref: &str,
) -> Result<&'m str, ConfigError> {
    vars.get(tenant_id)
        .and_then(|m| m.get(var_ref))
        .map(|v| v.as_str())
        .ok_or(ConfigError::UnresolvedReference("varRef"))
}

/// T17/F1: shared `secret` binding resolution — tenant-scoped ONLY
/// (T13/M6): a ref in another tenant's namespace never resolves.
pub fn resolve_secret<'m>(
    secrets: &'m std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<String, SecretValue>,
    >,
    tenant_id: &str,
    secret_ref: &str,
) -> Result<&'m SecretValue, ConfigError> {
    secrets
        .get(tenant_id)
        .and_then(|m| m.get(secret_ref))
        .ok_or(ConfigError::UnresolvedReference("secretRef"))
}

/// T17/F1: resolve every `secret` binding of a tenant's workers into
/// the child-env map (`envName → value`). Shared by the capnp emitter
/// and the stub/standalone assembler so env resolution has exactly
/// one implementation. `vars` are also existence-checked (a stub has
/// no config text to fail at launch time).
pub fn resolve_tenant_env(
    tenant: &snapshot_protocol::compute_desired::TenantDesired,
    vars: &std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    secrets: &std::collections::BTreeMap<String, std::collections::BTreeMap<String, SecretValue>>,
) -> Result<std::collections::BTreeMap<String, SecretValue>, ConfigError> {
    let mut env = std::collections::BTreeMap::new();
    for worker in &tenant.workers {
        for binding in &worker.bindings {
            // PREVIEW: same boundary as the capnp renderer — the stub
            // env path must never resolve a tenant secret into a
            // preview instance, whichever binding variant carries it.
            if worker.preview.is_some() && binding.delivers_tenant_secret() {
                return Err(ConfigError::Identifier("previewSecretBinding"));
            }
            match binding {
                snapshot_protocol::compute_desired::BindingDesired::Var(var) => {
                    resolve_var(vars, &tenant.tenant_id, &var.var_ref)?;
                }
                snapshot_protocol::compute_desired::BindingDesired::Secret(secret) => {
                    let value = resolve_secret(secrets, &tenant.tenant_id, &secret.secret_ref)?;
                    let env_name = secret_env_name(&worker.worker_id, &secret.name);
                    if env.insert(env_name, value.clone()).is_some() {
                        return Err(ConfigError::Identifier("secretEnv"));
                    }
                }
                snapshot_protocol::compute_desired::BindingDesired::SecretsStore(ss) => {
                    let value = resolve_secret(secrets, &tenant.tenant_id, &ss.secret_ref)?;
                    let env_name = secrets_store_env_name(&worker.worker_id, &ss.secret_name);
                    match env.entry(env_name) {
                        std::collections::btree_map::Entry::Vacant(v) => {
                            v.insert(value.clone());
                        }
                        // Same secret_name via two bindings shares the
                        // env slot — the render already refused
                        // divergent refs for one name.
                        std::collections::btree_map::Entry::Occupied(o) if o.get() == value => {}
                        std::collections::btree_map::Entry::Occupied(_) => {
                            return Err(ConfigError::Identifier("secretEnv"));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(env)
}

/// `sock-<workerId>` socket name (of-host maps Host → this socket).
pub(super) fn worker_socket_name(worker_id: &str) -> String {
    format!("sock-{worker_id}")
}

/// Socket **file** name for a segment. Two deterministic shapes:
///
/// - short segments keep the legible `%XX` encoding (the same escaping as
///   `of_securefs::socket_path`, implemented locally because of-config
///   does not depend on of-securefs) — `<enc(segment)>.sock`;
/// - segments whose encoded form would exceed [`SOCKET_FILE_BUDGET`] render
///   as `h<sha256-hex32>.sock` — fixed-width regardless of input length.
///
/// The unix path budget is unforgiving: Linux `SUN_LEN` is 108 bytes and
/// the socket lives at `<runRoot>/<enc(tenant)>/gen-<n>/sock/<file>`, so a
/// composite worker id like `team-…:assets-…` plus an aux suffix
/// (`-qconsumer`) overflows the whole path even though each piece looks
/// reasonable. workerd answers an overflow with a crash loop
/// (`parseAddress: path must be shorter than SUN_LEN`) — the hash shape
/// removes the input-length amplification entirely, and the render-time
/// guard in `unix_socket_addr` fails closed for the residue (deep roots,
/// pathological tenant ids) instead of ever reaching workerd.
///
/// Both shapes are pure functions of the segment, so every consumer
/// composing through this helper stays consistent; the socket NAME remains
/// `sock-<workerId>` regardless.
pub const SOCKET_FILE_BUDGET: usize = 48;

pub fn socket_file(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len() + 5);
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    if out.len() + 5 <= SOCKET_FILE_BUDGET {
        out.push_str(".sock");
        return out;
    }
    let digest = Sha256::digest(segment.as_bytes());
    let mut hashed = String::with_capacity(38);
    hashed.push('h');
    for byte in &digest[..16] {
        hashed.push_str(&format!("{byte:02x}"));
    }
    hashed.push_str(".sock");
    hashed
}

/// Conservative cross-platform unix-socket path budget. Linux allows 108
/// bytes including the NUL; macOS/BSD sits at 104. workerd runs on Linux in
/// production, but a render that only fits Linux is a macOS dev-machine
/// crash loop — validate against the smaller common denominator minus NUL.
pub const UNIX_PATH_BUDGET: usize = 103;

/// `<socketDir>/<file>` joined with traversal and length guards. Returning
/// an error here is fail-closed: the tenant's render — and with it the
/// generation switch — stops with an actionable message instead of emitting
/// a path that escapes its root or crash-looping workerd on SUN_LEN.
pub fn unix_socket_addr(socket_dir: &str, file: &str) -> Result<String, ConfigError> {
    if file.is_empty()
        || file
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(ConfigError::Identifier("socketPathSegments"));
    }
    let addr = format!("{socket_dir}/{file}");
    if addr.len() > UNIX_PATH_BUDGET {
        return Err(ConfigError::Identifier("socketPathSUNLEN"));
    }
    Ok(addr)
}

/// T37b: `facade-qconsumer-<workerId>` capnp service name — the
/// dispatch delivery facade bound `CONSUMER → worker-<id>`.
pub fn qconsumer_service_name(worker_id: &str) -> String {
    format!("facade-qconsumer-{worker_id}")
}

/// T37b: `sock-qconsumer-<workerId>` socket name (of-host
/// `/v1/queue/dispatch` proxies here).
pub(super) fn qconsumer_socket_name(worker_id: &str) -> String {
    format!("sock-qconsumer-{worker_id}")
}

/// System-worker manifest template for the qconsumer facade.
pub(super) const QCONSUMER_SYSTEM_SERVICE: &str = "facade-qconsumer";
/// Service binding through which the facade invokes
/// `Fetcher.queue()` on the consumer worker.
pub(super) const QCONSUMER_BINDING: &str = "CONSUMER";

/// Match each worker's `artifactDigest` to a provided bundle. Missing or
/// extra bundles fail closed; two workers may share one bundle.
pub(super) fn match_bundles<'a, 't>(
    tenant: &'t TenantDesired,
    bundles: &'a [VersionBundle],
) -> Result<std::collections::HashMap<&'t str, &'a VersionBundle>, ConfigError> {
    let mut by_digest = std::collections::HashMap::new();
    for bundle in bundles {
        if !by_digest.insert(bundle.digest(), bundle).is_none() {
            return Err(ConfigError::BundleMismatch("duplicateBundle"));
        }
    }
    let mut matched = std::collections::HashMap::new();
    let mut used = HashSet::new();
    for worker in &tenant.workers {
        let digest = worker.active_version.artifact_digest.as_str();
        let bundle = by_digest
            .get(digest)
            .ok_or(ConfigError::BundleMismatch("missing"))?;
        used.insert(bundle.digest());
        matched.insert(worker.worker_id.as_str(), *bundle);
    }
    for bundle in bundles {
        if !used.contains(bundle.digest()) {
            return Err(ConfigError::BundleMismatch("extra"));
        }
    }
    Ok(matched)
}
