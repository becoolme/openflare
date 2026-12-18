//! Project-confined file resolution for bundler inputs: wrangler module
//! aliasing (`alias`) normalization/resolution plus the fallback reader
//! for file-backed externals resolved under the worker directory.

use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

use crate::module_path::dot_file_path_allowed;
use crate::project_cfg::ProjectConfigError;
use crate::LocalError;

fn invalid_config(field: &str, what: &str) -> ProjectConfigError {
    ProjectConfigError {
        code: "OF_CONFIG_INVALID",
        message: format!("{field}: {what}"),
        field: Some(field.into()),
    }
}

/// Field path for one module-alias entry (`alias.<specifier>`).
pub(crate) fn alias_field(spec: &str) -> String {
    format!("alias.{spec}")
}

/// Validate a wrangler `alias` key: an exact module specifier, printable
/// ASCII, non-empty, bounded, no backslash/NUL.
pub(crate) fn validate_alias_specifier(spec: &str) -> Result<(), ProjectConfigError> {
    if spec.is_empty()
        || spec.len() > 512
        || !spec.is_ascii()
        || spec.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(invalid_config(
            "alias",
            "module specifier keys must be non-empty printable ASCII",
        ));
    }
    Ok(())
}

/// Validate and normalize one `alias` target to a clean project-relative
/// path. Absolute paths, drive/URL prefixes, backslashes, NUL and `.`/`..`
/// segments fail closed; a leading `./` is folded like `main`.
pub(crate) fn validate_alias_target_for_spec(
    spec: &str,
    raw: &str,
) -> Result<String, ProjectConfigError> {
    let field = alias_field(spec);
    let bad = || {
        invalid_config(
            &field,
            "target must be a clean relative file path inside the project",
        )
    };
    if raw.is_empty()
        || raw.len() > 1024
        || raw.starts_with('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(bad());
    }
    let mut target = raw;
    while let Some(rest) = target.strip_prefix("./") {
        target = rest;
    }
    if target.is_empty()
        || target.ends_with('/')
        || target
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(bad());
    }
    Ok(target.to_string())
}

/// `alias` has no effect when bundling is disabled; reject the ignored
/// combination instead of silently dropping it.
pub(crate) fn alias_disabled_error() -> ProjectConfigError {
    invalid_config(
        "alias",
        "cannot be combined with `no_bundle = true` — module aliases only apply while bundling",
    )
}

/// Normalize the top-level wrangler `alias` table into the `bundle.alias`
/// map consumed by the packer, rejecting the ignored `no_bundle` combo.
pub(crate) fn apply_alias(
    obj: &Map<String, Value>,
    bundle: &mut Map<String, Value>,
) -> Result<(), ProjectConfigError> {
    if let Some(value) = obj.get("alias") {
        let aliases = value.as_object().ok_or_else(|| {
            invalid_config(
                "alias",
                "must be a table of module specifier -> project-relative path",
            )
        })?;
        if aliases.len() > 128 {
            return Err(invalid_config("alias", "must declare at most 128 entries"));
        }
        let mut out_alias = Map::new();
        for (spec, target) in aliases {
            validate_alias_specifier(spec)?;
            let field = alias_field(spec);
            let raw = target
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| invalid_config(&field, "must be a non-empty string"))?;
            let target = validate_alias_target_for_spec(spec, raw)?;
            out_alias.insert(spec.clone(), Value::from(target));
        }
        if !out_alias.is_empty() {
            bundle.insert("alias".into(), Value::Object(out_alias));
        }
    }
    if obj.get("no_bundle").and_then(Value::as_bool) == Some(true) && bundle.contains_key("alias") {
        return Err(alias_disabled_error());
    }
    Ok(())
}

/// Native `of.toml` can carry `[bundle] alias` without going through
/// wrangler normalization; reject the ignored disabled-bundling combo at
/// the pack boundary too.
pub(crate) fn ensure_alias_bundling(bundle: Option<&super::BundleToml>) -> Result<(), LocalError> {
    if bundle.is_some_and(|b| !b.enabled && !b.alias.is_empty()) {
        return Err(LocalError::WorkerOwned(alias_disabled_error().to_string()));
    }
    Ok(())
}

/// Resolve wrangler `alias` entries to the bundler's exact-key wire map
/// (`<specifier>$` -> absolute file path). Targets are project-relative
/// files resolved from the worker directory, with extension probing like
/// Node's resolver (`.js`, `.ts`, ...). Symlinks, hidden paths, traversal
/// and anything escaping the canonical worker root fail closed with a
/// field-specific `alias.<specifier>` diagnostic. The resulting map is
/// applied by the bundler to every import, including transitive ones.
pub(crate) fn resolve_bundle_aliases(
    worker_dir: &Path,
    aliases: &BTreeMap<String, String>,
    dot_roots: &[String],
) -> Result<BTreeMap<String, String>, LocalError> {
    if aliases.is_empty() {
        return Ok(BTreeMap::new());
    }
    let root_canon =
        std::fs::canonicalize(worker_dir).map_err(|_| LocalError::Worker("worker dir"))?;
    let mut out = BTreeMap::new();
    for (spec, raw_target) in aliases {
        validate_alias_specifier(spec).map_err(|e| LocalError::WorkerOwned(e.to_string()))?;
        let target = validate_alias_target_for_spec(spec, raw_target)
            .map_err(|e| LocalError::WorkerOwned(e.to_string()))?;
        let field = alias_field(spec);
        let alias_err =
            |what: &str| LocalError::WorkerOwned(invalid_config(&field, what).to_string());
        if !dot_file_path_allowed(&target, dot_roots) {
            return Err(alias_err("target must not point into a hidden directory"));
        }
        let mut candidates = vec![target.clone()];
        if Path::new(&target).extension().is_none() {
            for ext in ["js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx", "json"] {
                candidates.push(format!("{target}.{ext}"));
            }
        }
        let mut found = None;
        let mut saw_directory = false;
        for candidate in &candidates {
            let full = worker_dir.join(candidate);
            let Ok(meta) = std::fs::symlink_metadata(&full) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                return Err(alias_err(&format!(
                    "target `{target}` must not be a symlink"
                )));
            }
            if meta.is_dir() {
                saw_directory = true;
                continue;
            }
            if !meta.is_file() {
                return Err(alias_err(&format!(
                    "target `{target}` is not a regular file"
                )));
            }
            let canon = std::fs::canonicalize(&full)
                .map_err(|_| alias_err(&format!("target `{target}` cannot be resolved")))?;
            if !canon.starts_with(&root_canon) {
                return Err(alias_err(&format!(
                    "target `{target}` escapes the project root"
                )));
            }
            let canon_rel = canon
                .strip_prefix(&root_canon)
                .map_err(|_| alias_err(&format!("target `{target}` escapes the project root")))?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().replace('\\', "/"))
                .collect::<Vec<_>>()
                .join("/");
            if !dot_file_path_allowed(&canon_rel, dot_roots) {
                return Err(alias_err("target must not point into a hidden directory"));
            }
            found = Some(canon);
            break;
        }
        let Some(path) = found else {
            let what = if saw_directory {
                format!("target `{target}` is a directory, not a regular file")
            } else {
                format!("target `{target}` does not exist in the project")
            };
            return Err(alias_err(&what));
        };
        // Rolldown's `$` suffix selects exact-key matching, matching
        // wrangler's exact `alias[args.path]` lookup (not prefix/subpaths).
        out.insert(format!("{spec}$"), path.to_string_lossy().into_owned());
    }
    Ok(out)
}

/// Read an external module resolved inside `worker_dir` (e.g. `node_modules/`),
/// refusing symlinks, hidden trees the module scan skips, and any path that
/// escapes the canonicalized `worker_dir`. Both the lexical project-relative
/// path and its canonical resolution are checked: a visible-looking
/// `node_modules` path must not resolve through `.git` or `.of`.
pub(crate) fn read_confined_external(
    worker_dir: &Path,
    rel: &str,
    dot_roots: &[String],
) -> Result<Vec<u8>, LocalError> {
    if !dot_file_path_allowed(rel, dot_roots) {
        return Err(LocalError::Worker("external module hidden"));
    }
    let root_canon =
        std::fs::canonicalize(worker_dir).map_err(|_| LocalError::Worker("external module"))?;
    let full = worker_dir.join(rel);
    let meta =
        std::fs::symlink_metadata(&full).map_err(|_| LocalError::Worker("external module"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(LocalError::Worker("external module symlink forbidden"));
    }
    let canon = std::fs::canonicalize(&full).map_err(|_| LocalError::Worker("external module"))?;
    if !canon.starts_with(&root_canon) {
        return Err(LocalError::Worker("external module escapes project root"));
    }
    let canon_rel = canon
        .strip_prefix(&root_canon)
        .map_err(|_| LocalError::Worker("external module escapes project root"))?
        .components()
        .map(|c| c.as_os_str().to_string_lossy().replace('\\', "/"))
        .collect::<Vec<_>>()
        .join("/");
    if !dot_file_path_allowed(&canon_rel, dot_roots) {
        return Err(LocalError::Worker("external module hidden"));
    }
    std::fs::read(&canon).map_err(|_| LocalError::Worker("external module"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn alias_normalizes_into_bundle_and_rejects_bad_paths() {
        let cfg = serde_json::json!({
            "name": "svc",
            "main": "src/index.ts",
            "compatibility_date": "2025-01-01",
            "alias": {
                "demo-lib": "./replacement.js",
                "fs": "polyfills/fs.ts"
            }
        });
        let out = crate::project_cfg::normalize_wrangler_config(&cfg, "wrangler.json").unwrap();
        assert_eq!(
            out["bundle"]["alias"],
            serde_json::json!({
                "demo-lib": "replacement.js",
                "fs": "polyfills/fs.ts"
            })
        );

        // A config without `alias` keeps its prior normalized shape.
        let plain = serde_json::json!({
            "name": "svc",
            "main": "src/index.ts",
            "compatibility_date": "2025-01-01"
        });
        let plain_out =
            crate::project_cfg::normalize_wrangler_config(&plain, "wrangler.json").unwrap();
        assert!(plain_out.get("bundle").is_none());

        for target in [
            "../outside.js",
            "/etc/passwd",
            "C:\\\\secret.js",
            "sub/../other.js",
            "dir/",
            "with\\\\slash.js",
            "bad\u{1b}name.js",
        ] {
            let bad = serde_json::json!({
                "name": "svc",
                "main": "src/index.ts",
                "compatibility_date": "2025-01-01",
                "alias": { "demo-lib": target }
            });
            let err =
                crate::project_cfg::normalize_wrangler_config(&bad, "wrangler.json").unwrap_err();
            assert_eq!(err.code, "OF_CONFIG_INVALID", "{target}: {err:?}");
            assert_eq!(err.field.as_deref(), Some("alias.demo-lib"), "{target}");
        }

        let non_string = serde_json::json!({
            "name": "svc",
            "main": "src/index.ts",
            "compatibility_date": "2025-01-01",
            "alias": { "demo-lib": 42 }
        });
        let err = crate::project_cfg::normalize_wrangler_config(&non_string, "wrangler.json")
            .unwrap_err();
        assert_eq!(err.code, "OF_CONFIG_INVALID");
        assert_eq!(err.field.as_deref(), Some("alias.demo-lib"));
    }

    #[test]
    fn alias_with_no_bundle_fails_closed() {
        let cfg = serde_json::json!({
            "name": "svc",
            "main": "src/index.ts",
            "compatibility_date": "2025-01-01",
            "no_bundle": true,
            "alias": { "demo-lib": "./replacement.js" }
        });
        let err = crate::project_cfg::normalize_wrangler_config(&cfg, "wrangler.json").unwrap_err();
        assert_eq!(err.code, "OF_CONFIG_INVALID");
        assert_eq!(err.field.as_deref(), Some("alias"));
        assert!(err.message.contains("no_bundle"), "{err:?}");
    }
}
