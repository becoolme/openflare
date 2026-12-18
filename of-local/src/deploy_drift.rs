//! Shape-drift warning for control-plane `of deploy`.
//!
//! A worker name is the identity on the control plane, so redeploying over an
//! existing worker replaces its active version. When the existing active
//! version's entrypoint, compatibility date or binding names clearly do not
//! match the local deploy config, the CLI prints a warning before the upload
//! starts. The deploy still proceeds: the warning is not a gate.

use crate::terminal_text::sanitize_terminal_text;

pub mod deploy_vars;
use std::collections::{BTreeMap, BTreeSet};

const DEFAULT_COMPATIBILITY_DATE: &str = "2025-01-01";

fn field_str<'a>(value: &'a serde_json::Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| {
        value
            .get(*key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    })
}

fn active_version(detail: &serde_json::Value) -> Option<&serde_json::Value> {
    let active_id = detail
        .get("worker")
        .and_then(|worker| field_str(worker, &["activeVersionId", "active_version_id"]))?;
    detail
        .get("versions")?
        .as_array()?
        .iter()
        .find(|version| field_str(version, &["versionId", "version_id"]) == Some(active_id))
}

fn has_active_version(detail: &serde_json::Value) -> bool {
    detail
        .get("worker")
        .and_then(|worker| field_str(worker, &["activeVersionId", "active_version_id"]))
        .is_some()
}

fn reported_entrypoint<'a>(
    version: Option<&'a serde_json::Value>,
    worker: Option<&'a serde_json::Value>,
    detail: &'a serde_json::Value,
) -> Option<&'a str> {
    version
        .and_then(|v| field_str(v, &["entrypoint", "mainModule", "main_module"]))
        .or_else(|| worker.and_then(|v| field_str(v, &["entrypoint", "mainModule", "main_module"])))
        .or_else(|| field_str(detail, &["entrypoint", "mainModule", "main_module"]))
}

fn reported_compatibility_date<'a>(
    version: Option<&'a serde_json::Value>,
    worker: Option<&'a serde_json::Value>,
    detail: &'a serde_json::Value,
) -> Option<&'a str> {
    version
        .and_then(|v| field_str(v, &["compatibilityDate", "compatibility_date"]))
        .or_else(|| worker.and_then(|v| field_str(v, &["compatibilityDate", "compatibility_date"])))
        .or_else(|| field_str(detail, &["compatibilityDate", "compatibility_date"]))
}

fn binding_names(value: &serde_json::Value) -> Option<BTreeSet<&str>> {
    let rows = value.get("bindings")?.as_array()?;
    Some(
        rows.iter()
            .filter_map(|binding| binding.get("name").and_then(|v| v.as_str()))
            .filter(|name| !name.is_empty())
            .collect(),
    )
}

fn reported_binding_names<'a>(
    version: Option<&'a serde_json::Value>,
    detail: &'a serde_json::Value,
) -> Option<BTreeSet<&'a str>> {
    // The top-level `bindings` row is the plane's current active binding
    // projection (same precedence as `plane::worker_detail_active_bindings`);
    // older responses only carry the array on the active version record.
    binding_names(detail).or_else(|| version.and_then(binding_names))
}

/// Keep only binding names the plane stores in a version's `bindings` array.
/// Vars, secrets, workflow bindings and version metadata are separate fields
/// on the version record, so including them here would invent drift on a
/// matching worker.
fn local_resource_binding_names(
    meta: &serde_json::Value,
    local_env_names: &BTreeSet<String>,
    local_vars: &serde_json::Map<String, serde_json::Value>,
    secret_uploads: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut excluded: BTreeSet<String> = BTreeSet::new();
    for key in ["vars", "secrets"] {
        if let Some(rows) = meta.get(key).and_then(|v| v.as_object()) {
            excluded.extend(rows.keys().cloned());
        }
    }
    // `--var` overrides and direct `--secrets-file` keys are env bindings that
    // need not appear in meta, so subtract the deploy's actual env maps too.
    excluded.extend(local_vars.keys().cloned());
    excluded.extend(secret_uploads.keys().cloned());
    if let Some(rows) = meta.get("workflows").and_then(|v| v.as_array()) {
        excluded.extend(
            rows.iter()
                .filter_map(|row| row.get("binding").and_then(|v| v.as_str()))
                .map(str::to_string),
        );
    }
    if let Some(name) = meta
        .get("bindings")
        .and_then(|bindings| bindings.get("versionMetadata"))
        .and_then(|v| v.as_str())
    {
        excluded.insert(name.to_string());
    }
    local_env_names
        .iter()
        .filter(|name| !excluded.contains(*name))
        .cloned()
        .collect()
}

fn normalize_entrypoint(path: &str) -> &str {
    path.strip_prefix("./").unwrap_or(path)
}

/// Return the stderr warning for deploying over an existing worker whose active
/// version shape diverges from the local deploy config, or `None` when the
/// worker has no active version or the reported shape matches.
pub fn worker_shape_drift_warning(
    worker: &str,
    detail: &serde_json::Value,
    local_entrypoint: &str,
    local_compatibility_date: &str,
    local_binding_names: &BTreeSet<String>,
) -> Option<String> {
    if !has_active_version(detail) {
        return None;
    }
    let version = active_version(detail);
    let worker_row = detail.get("worker");
    let mut reasons = Vec::new();
    if !local_entrypoint.is_empty() {
        if let Some(reported) = reported_entrypoint(version, worker_row, detail) {
            if normalize_entrypoint(reported) != normalize_entrypoint(local_entrypoint) {
                reasons.push(format!(
                    "entrypoint {} vs local {}",
                    sanitize_terminal_text(reported),
                    sanitize_terminal_text(local_entrypoint)
                ));
            }
        }
    }
    if !local_compatibility_date.is_empty() {
        if let Some(reported) = reported_compatibility_date(version, worker_row, detail) {
            if reported != local_compatibility_date {
                reasons.push(format!(
                    "compatibility date {} vs local {}",
                    sanitize_terminal_text(reported),
                    sanitize_terminal_text(local_compatibility_date)
                ));
            }
        }
    }
    if let Some(reported) = reported_binding_names(version, detail) {
        let overlaps = reported
            .iter()
            .any(|name| local_binding_names.contains(*name));
        let both_empty = reported.is_empty() && local_binding_names.is_empty();
        if !overlaps && !both_empty {
            reasons.push("bindings disjoint".to_string());
        }
    }
    if reasons.is_empty() {
        return None;
    }
    Some(format!(
        "of: warning: worker '{}' already exists with a different shape ({}) - if this is not your project, stop now; the deploy will replace its code",
        sanitize_terminal_text(worker),
        reasons.join(", ")
    ))
}

/// Emit the shape-drift warning to stderr when the plane worker detail shows
/// an active version that diverges from the local deploy config.
pub fn warn_worker_shape_drift(
    worker: &str,
    detail: &serde_json::Value,
    meta: &serde_json::Value,
    local_env_names: &BTreeSet<String>,
    local_vars: &serde_json::Map<String, serde_json::Value>,
    secret_uploads: &BTreeMap<String, String>,
) {
    let local_entrypoint = meta
        .get("mainModule")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let local_compatibility_date = meta
        .get("compatibilityDate")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_COMPATIBILITY_DATE);
    let local_binding_names =
        local_resource_binding_names(meta, local_env_names, local_vars, secret_uploads);
    if let Some(warning) = worker_shape_drift_warning(
        worker,
        detail,
        local_entrypoint,
        local_compatibility_date,
        &local_binding_names,
    ) {
        eprintln!("{warning}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn warns_when_entrypoint_and_bindings_diverge() {
        let detail = json!({
            "worker": {"activeVersionId": "v1"},
            "versions": [{
                "versionId": "v1",
                "entrypoint": "src/api.ts",
                "compatibilityDate": "2024-09-25",
                "bindings": [{"name": "OLD_DATA", "type": "KV"}],
            }],
        });
        let warning = worker_shape_drift_warning(
            "web",
            &detail,
            "src/index.ts",
            "2024-09-25",
            &names(&["NEW_DATA"]),
        )
        .expect("warning");
        assert!(
            warning.starts_with("of: warning: worker 'web' already exists"),
            "{warning}"
        );
        assert!(
            warning.contains("entrypoint src/api.ts vs local src/index.ts"),
            "{warning}"
        );
        assert!(warning.contains("bindings disjoint"), "{warning}");
        assert!(
            warning.contains("if this is not your project, stop now"),
            "{warning}"
        );
    }

    #[test]
    fn matching_shape_is_quiet() {
        let detail = json!({
            "worker": {"activeVersionId": "v1"},
            "versions": [{
                "versionId": "v1",
                "entrypoint": "./src/index.ts",
                "compatibilityDate": "2024-09-25",
                "bindings": [{"name": "CACHE", "type": "KV"}],
            }],
        });
        assert_eq!(
            worker_shape_drift_warning(
                "web",
                &detail,
                "src/index.ts",
                "2024-09-25",
                &names(&["CACHE", "API_KEY"]),
            ),
            None
        );
    }

    #[test]
    fn warns_when_only_compatibility_date_diverges() {
        let detail = json!({
            "worker": {"activeVersionId": "v1"},
            "versions": [{
                "versionId": "v1",
                "mainModule": "src/index.ts",
                "compatibilityDate": "2023-01-01",
                "bindings": [{"name": "CACHE", "type": "KV"}],
            }],
        });
        let warning = worker_shape_drift_warning(
            "web",
            &detail,
            "src/index.ts",
            "2024-09-25",
            &names(&["CACHE"]),
        )
        .expect("warning");
        assert!(
            warning.contains("compatibility date 2023-01-01 vs local 2024-09-25"),
            "{warning}"
        );
    }

    #[test]
    fn worker_without_active_version_is_quiet() {
        let detail = json!({
            "worker": {"activeVersionId": null, "entrypoint": "src/api.ts"},
            "versions": [],
        });
        assert_eq!(
            worker_shape_drift_warning(
                "web",
                &detail,
                "src/index.ts",
                "2024-09-25",
                &names(&["CACHE"]),
            ),
            None
        );
    }

    #[test]
    fn reported_control_characters_are_sanitized() {
        let detail = json!({
            "worker": {"activeVersionId": "v1"},
            "versions": [{
                "versionId": "v1",
                "entrypoint": "src/\u{1b}]0;owned.ts",
                "bindings": [],
            }],
        });
        let warning = worker_shape_drift_warning(
            "web",
            &detail,
            "src/index.ts",
            "2024-09-25",
            &names(&["CACHE"]),
        )
        .expect("warning");
        assert!(!warning.contains('\u{1b}'), "{warning:?}");
        assert!(warning.contains("src/\\u{1b}]0;owned.ts"), "{warning}");
    }

    #[test]
    fn empty_local_bindings_still_warn_against_existing_bindings() {
        let detail = json!({
            "worker": {"activeVersionId": "v1"},
            "versions": [{
                "versionId": "v1",
                "entrypoint": "src/index.ts",
                "compatibilityDate": "2024-09-25",
                "bindings": [{"name": "OLD_DATA", "type": "KV"}],
            }],
        });
        let warning = worker_shape_drift_warning(
            "web",
            &detail,
            "src/index.ts",
            "2024-09-25",
            &BTreeSet::new(),
        )
        .expect("warning");
        assert!(warning.contains("bindings disjoint"), "{warning}");
    }

    #[test]
    fn vars_secrets_and_workflows_are_not_resource_bindings() {
        let meta = json!({
            "bindings": {"versionMetadata": "CF_VERSION_METADATA"},
            "vars": {"MODE": "prod"},
            "secrets": {"API_KEY": "API_REF"},
            "workflows": [{"name": "orders", "binding": "ORDERS", "className": "Orders"}],
        });
        let env_names = names(&["MODE", "API_KEY", "ORDERS", "CF_VERSION_METADATA", "CACHE"]);
        let local = local_resource_binding_names(
            &meta,
            &env_names,
            &serde_json::Map::new(),
            &BTreeMap::new(),
        );
        assert_eq!(local, names(&["CACHE"]));
    }

    #[test]
    fn cli_var_and_secret_overrides_are_not_resource_bindings() {
        let meta = json!({});
        let vars = json!({"EXTRA_VAR": "1"})
            .as_object()
            .expect("vars object")
            .clone();
        let uploads = BTreeMap::from([("DIRECT_SECRET".to_string(), "value".to_string())]);
        let env_names = names(&["EXTRA_VAR", "DIRECT_SECRET", "CACHE"]);
        let local = local_resource_binding_names(&meta, &env_names, &vars, &uploads);
        assert_eq!(local, names(&["CACHE"]));
    }

    #[test]
    fn top_level_active_bindings_take_precedence() {
        let detail = json!({
            "worker": {"activeVersionId": "v2"},
            "bindings": [{"name": "CURRENT", "type": "KV"}],
            "versions": [{
                "versionId": "v1",
                "bindings": [{"name": "OLD", "type": "KV"}],
            }],
        });
        let warning = worker_shape_drift_warning(
            "web",
            &detail,
            "src/index.ts",
            "2024-09-25",
            &names(&["LOCAL_ONLY"]),
        )
        .expect("warning");
        assert!(warning.contains("bindings disjoint"), "{warning}");
    }

    #[test]
    fn snake_case_plane_fields_are_supported() {
        let detail = json!({
            "worker": {"active_version_id": "v1"},
            "versions": [{
                "version_id": "v1",
                "main_module": "src/api.ts",
                "compatibility_date": "2024-09-25",
                "bindings": [{"name": "OLD"}],
            }],
        });
        let warning = worker_shape_drift_warning(
            "web",
            &detail,
            "src/index.ts",
            "2024-09-25",
            &names(&["NEW"]),
        )
        .expect("warning");
        assert!(warning.contains("entrypoint src/api.ts"), "{warning}");
        assert!(warning.contains("bindings disjoint"), "{warning}");
    }
}
