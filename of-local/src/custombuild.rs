//! wrangler `[build]` custom builds — a user-declared shell command
//! wrangler runs before dev/deploy (`command`, with optional `cwd`
//! and `watch_dir`). Documented as not applicable to vite-plugin
//! projects, so the vite orchestration takes precedence and this
//! module only fires for plain/framework projects.
//!
//! The strict translation layer ignores the `build` table entirely
//! (zero runtime semantics); this orchestration layer reads project
//! intent straight from the raw config, same as `viteproj` does with
//! package.json.

use crate::project_cfg::WRANGLER_CANDIDATES;
use crate::LocalError;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomBuild {
    pub command: String,
    /// Project-relative directory the command runs in (default:
    /// project root).
    pub cwd: Option<String>,
    /// Project-relative directories whose changes trigger a rebuild in
    /// dev. Empty means the default: the whole project root.
    pub watch_dirs: Vec<String>,
}

/// Parse the top-level `[build]` table of the project's wrangler
/// config, if any. Env-specific `build` tables are not merged (rare in
/// practice; the top-level table is the documented shape). Unknown
/// keys inside the table are ignored for forward compatibility;
/// wrong-typed known keys are a config error, matching wrangler's own
/// validation posture.
pub fn parse(worker_dir: &Path) -> Result<Option<CustomBuild>, LocalError> {
    let mut value: Option<serde_json::Value> = None;
    for name in WRANGLER_CANDIDATES {
        let path = worker_dir.join(name);
        if !path.is_file() {
            continue;
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| LocalError::Op("build", format!("cannot read {name}: {e}")))?;
        let parsed = if name.ends_with(".toml") {
            let v: toml::Value = toml::from_str(&raw)
                .map_err(|e| LocalError::Op("build", format!("{name} parse: {e}")))?;
            serde_json::to_value(v)
                .map_err(|e| LocalError::Op("build", format!("{name} convert: {e}")))?
        } else {
            let json = crate::project_cfg::jsonc_to_json_pub(&raw)
                .map_err(|e| LocalError::Op("build", format!("{name}: {e}")))?;
            serde_json::from_str(&json)
                .map_err(|e| LocalError::Op("build", format!("{name} parse: {e}")))?
        };
        value = Some(parsed);
        break;
    }
    let Some(root) = value else { return Ok(None) };
    let Some(build) = root.get("build") else {
        return Ok(None);
    };
    if build.is_null() {
        return Ok(None);
    }
    let obj = build
        .as_object()
        .ok_or_else(|| LocalError::Op("build", "`build` must be a table/object".into()))?;
    let get_str = |key: &str| -> Result<Option<String>, LocalError> {
        match obj.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(LocalError::Op(
                "build",
                format!("`build.{key}` must be a string"),
            )),
        }
    };
    let command = get_str("command")?;
    let cwd = get_str("cwd")?;
    let watch_dirs = match obj.get("watch_dir") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::new();
            for it in items {
                match it {
                    serde_json::Value::String(s) => out.push(s.clone()),
                    _ => {
                        return Err(LocalError::Op(
                            "build",
                            "`build.watch_dir` entries must be strings".into(),
                        ))
                    }
                }
            }
            out
        }
        Some(_) => {
            return Err(LocalError::Op(
                "build",
                "`build.watch_dir` must be a string or string array".into(),
            ))
        }
    };
    match command {
        Some(command) if !command.trim().is_empty() => Ok(Some(CustomBuild {
            command,
            cwd,
            watch_dirs: watch_dirs
                .into_iter()
                .map(|d| d.trim_start_matches("./").trim_end_matches('/').to_string())
                .filter(|d| !d.is_empty() && d != ".")
                .collect(),
        })),
        // A build table without a command is inert in wrangler too.
        _ => Ok(None),
    }
}

/// Run the command in `sh -c` (wrangler's documented shell on
/// Linux/macOS), in `cwd` when set else the project root.
pub fn run(worker_dir: &Path, build: &CustomBuild) -> Result<(), LocalError> {
    let root_canon = std::fs::canonicalize(worker_dir)
        .map_err(|e| LocalError::Op("build", format!("cannot resolve worker dir: {e}")))?;
    let cwd = match &build.cwd {
        Some(c) => {
            let candidate = worker_dir.join(c);
            let canon = std::fs::canonicalize(&candidate)
                .map_err(|e| LocalError::Op("build", format!("cannot resolve build cwd: {e}")))?;
            if !canon.starts_with(&root_canon) {
                return Err(LocalError::Op(
                    "build",
                    "custom build cwd must stay inside the project root".to_string(),
                ));
            }
            canon
        }
        None => root_canon,
    };
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(&build.command)
        .current_dir(&cwd)
        .output()
        .map_err(|e| LocalError::Op("build", format!("cannot run sh: {e}")))?;
    if !out.status.success() {
        let tail = String::from_utf8_lossy(&out.stderr);
        let tail = tail.lines().last().unwrap_or("build failed");
        return Err(LocalError::Op(
            "build",
            format!(
                "custom build failed ({}): {}",
                build.command,
                &tail[..tail.len().min(200)]
            ),
        ));
    }
    Ok(())
}

/// Convenience for the deploy/check/build paths: parse and run when
/// declared. Returns true when a custom build ran.
pub fn prepare(worker_dir: &Path) -> Result<bool, LocalError> {
    match parse(worker_dir)? {
        Some(b) => {
            run(worker_dir, &b)?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// True when `rel` (a project-relative watch-signature key) sits inside
/// one of the watch dirs. Empty `watch_dirs` means the whole project.
pub fn in_watch_dirs(rel: &str, watch_dirs: &[String]) -> bool {
    if watch_dirs.is_empty() {
        return true;
    }
    watch_dirs
        .iter()
        .any(|d| rel == d || rel.starts_with(&format!("{d}/")))
}

#[allow(dead_code)]
fn _assert_pathbuf(_: &PathBuf) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> PathBuf {
        // Counter, not just the clock: macOS timestamps are µs-granular,
        // so parallel tests could otherwise share (and clobber) a dir.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ofcustombuild-{}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_json_build_table() {
        let dir = tmpdir();
        std::fs::write(
            dir.join("wrangler.json"),
            r#"{"name":"x","main":"dist/index.js","build":{"command":"make worker","cwd":"sub","watch_dir":["src","vendor/x"]}}"#,
        )
        .unwrap();
        let b = parse(&dir).unwrap().expect("build table");
        assert_eq!(b.command, "make worker");
        assert_eq!(b.cwd.as_deref(), Some("sub"));
        assert_eq!(
            b.watch_dirs,
            vec!["src".to_string(), "vendor/x".to_string()]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_toml_and_scalar_watch_dir() {
        let dir = tmpdir();
        std::fs::write(
            dir.join("wrangler.toml"),
            "name = \"x\"\nmain = \"dist/index.js\"\n\n[build]\ncommand = \"make\"\nwatch_dir = \"./src/\"\n",
        )
        .unwrap();
        let b = parse(&dir).unwrap().expect("build table");
        assert_eq!(b.command, "make");
        // ./-prefix and trailing slash normalize away.
        assert_eq!(b.watch_dirs, vec!["src".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn absent_or_commandless_build_is_inert() {
        let dir = tmpdir();
        std::fs::write(dir.join("wrangler.json"), r#"{"name":"x","main":"a.js"}"#).unwrap();
        assert!(parse(&dir).unwrap().is_none());
        std::fs::write(
            dir.join("wrangler.json"),
            r#"{"name":"x","main":"a.js","build":{"cwd":"sub"}}"#,
        )
        .unwrap();
        assert!(parse(&dir).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_types_are_config_errors() {
        let dir = tmpdir();
        std::fs::write(
            dir.join("wrangler.json"),
            r#"{"name":"x","main":"a.js","build":{"command":42}}"#,
        )
        .unwrap();
        assert!(parse(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_dir_membership() {
        let dirs = vec!["src".to_string()];
        assert!(in_watch_dirs("src", &dirs));
        assert!(in_watch_dirs("src/index.ts", &dirs));
        assert!(!in_watch_dirs("srcx/index.ts", &dirs));
        assert!(!in_watch_dirs("dist/index.js", &dirs));
        // Empty means everything.
        assert!(in_watch_dirs("anything/at.all", &[]));
    }

    #[test]
    fn run_rejects_cwd_escaping_project_root() {
        let dir = tmpdir();
        let build = CustomBuild {
            command: "true".to_string(),
            cwd: Some("..".to_string()),
            watch_dirs: vec![],
        };
        assert!(
            run(&dir, &build).is_err(),
            "custom build cwd outside worker_dir must be rejected"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
