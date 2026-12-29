//! Startup construction of the DO placement backend from `[placement]`.

/// P3c-2: construct the placement impl from `[placement]`.
/// Returns the placement trait object plus the object store itself
/// (shared by the DO snapshot/restore paths — one store, one
/// namespace family `do/`).
pub fn build_placement(
    config: &crate::config::HostConfig,
) -> Result<
    (
        std::sync::Arc<dyn crate::do_placement::DoPlacement>,
        Option<(
            std::sync::Arc<dyn of_objstore::ObjectStore>,
            std::sync::Arc<crate::do_placement_store::ManifestDoPlacement>,
        )>,
    ),
    String,
> {
    use std::sync::Arc;
    let Some(p) = &config.placement else {
        return Ok((Arc::new(crate::do_placement::LocalPlacement), None));
    };
    match p.backend.as_str() {
        "none" | "local" => Ok((Arc::new(crate::do_placement::LocalPlacement), None)),
        "fs" | "s3" => {
            let store: Arc<dyn of_objstore::ObjectStore> = match p.backend.as_str() {
                "fs" => {
                    let fs = p.fs.as_ref().ok_or("placement.fs missing")?;
                    match of_objstore::FsStore::new(fs.root.clone()) {
                        Ok(s) => {
                            tracing::info!(root = %fs.root.display(), "placement backend = fs");
                            Arc::new(s)
                        }
                        Err(e) => return Err(format!("placement fs store init: {e}")),
                    }
                }
                "s3" => {
                    let s3 = p.s3.as_ref().ok_or("placement.s3 missing")?;
                    let access = of_sql::service::load_secret_0600(
                        &s3.access_key_file,
                        of_securefs::SecretPurpose::Credential,
                    )
                    .map_err(|e| format!("placement s3 access key file: {e}"))?;
                    let secret = of_sql::service::load_secret_0600(
                        &s3.secret_key_file,
                        of_securefs::SecretPurpose::Credential,
                    )
                    .map_err(|e| format!("placement s3 secret key file: {e}"))?;
                    let cfg = of_objstore::S3StoreConfig {
                        endpoint: s3.endpoint.clone(),
                        region: s3.region.clone(),
                        bucket: s3.bucket.clone(),
                        access_key: String::from_utf8_lossy(&access).trim().to_string(),
                        secret_key: of_objstore::sigv4::SecretString::new(
                            String::from_utf8_lossy(&secret).trim().to_string(),
                        ),
                        timeout: std::time::Duration::from_millis(s3.timeout_ms),
                        conditional_writes: s3.conditional_writes,
                        retries: 2,
                        prefix: s3.prefix.clone(),
                    };
                    match of_objstore::S3Store::new(cfg) {
                        Ok(s) => {
                            tracing::info!(
                                endpoint = %s3.endpoint,
                                bucket = %s3.bucket,
                                "placement backend = s3"
                            );
                            Arc::new(s)
                        }
                        Err(e) => return Err(format!("placement s3 store init: {e}")),
                    }
                }
                _ => unreachable!("matched above"),
            };
            // MIG-10: startup self-check — conditional write + read +
            // delete on a placement-namespaced probe key, retried
            // through the SHARED bounded primitive
            // (`of-objstore::self_check`, the same one of-sql's
            // MIG-9 persistence check uses — not a copy). Real-cluster
            // evidence 2026-11-17: a transient pod-network/TLS stall
            // (3-6 s handshake) crashed the single 5 s attempt and
            // CrashLooped the pod 6× before recovering.
            //   - only `Unavailable{retryable:true}` retries (transient
            //     network/5xx/timeout); 401/403/authz and every other
            //     error fails closed IMMEDIATELY — a misconfig never
            //     heals inside the budget;
            //   - budget/backoff come from `[placement] selfCheck*`
            //     (default 60 s, same fields of-sql exposes — the
            //     placement table reuses PersistenceConfig);
            //   - the per-request timeout is `placement.s3.timeoutMs`
            //     (store-level, already configurable — not a hardcoded
            //     5 s);
            //   - while retrying no listener is bound → readyz stays
            //     not-ready by construction; the startupProbe (70 ×
            //     10 s = 700 s) covers the budget so liveness never
            //     kills the pod mid-check;
            //   - logged errors pass sanitize_self_check_error so a
            //     backend URL (path/query) never reaches logs.
            let retry = of_objstore::self_check::SelfCheckRetry {
                budget: std::time::Duration::from_millis(p.self_check_budget_ms),
                initial_backoff: std::time::Duration::from_millis(p.self_check_initial_backoff_ms),
                max_backoff: std::time::Duration::from_millis(p.self_check_max_backoff_ms),
            };
            crate::placement_self_check::run(
                &store,
                &retry,
                |attempt, elapsed, next_backoff, e| {
                    tracing::warn!(
                        attempt,
                        elapsed_ms = elapsed.as_millis() as u64,
                        next_backoff_ms = next_backoff.as_millis() as u64,
                        error = %of_objstore::self_check::sanitize_self_check_error(
                            &e.to_string()
                        ),
                        "placement self-check retryable failure, backing off"
                    );
                },
            )
            .map_err(|e| {
                format!(
                    "placement self-check: {}",
                    of_objstore::self_check::sanitize_self_check_error(&e.to_string())
                )
            })?;
            let holder = std::env::var("HOSTNAME").unwrap_or_else(|_| "of-host".into());
            let holder = format!(
                "{}:{}:{}:{:x}",
                config.cell_id,
                holder,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            );
            let manifest =
                std::sync::Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
                    store.clone(),
                    holder,
                    p.lease_ms,
                    p.clock_skew_margin_ms,
                ));
            Ok((manifest.clone(), Some((store, manifest))))
        }
        other => Err(format!("placement.backend {other}")),
    }
}
