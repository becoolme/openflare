//! Local-root and worker-directory helpers shared by the `of` commands.

use super::args::arg;
use crate::{LocalError, OfLocal};
use std::path::{Path, PathBuf};

/// The Worker directory for check/build/deploy: the first positional, or
/// the current directory (like `of dev` and `wrangler`). Fails early with
/// a wrangler-style explanation when the directory holds no Worker config.
pub(crate) fn worker_dir_arg(pos: &[String], cmd: &str) -> Result<String, String> {
    let dir = pos.first().cloned().unwrap_or_else(|| ".".to_string());
    let p = std::path::Path::new(&dir);
    if !p.is_dir() {
        return Err(format!("{dir} is not a directory"));
    }
    if !crate::has_worker_config(p) {
        return Err(crate::missing_config_message(p, Some(cmd)));
    }
    Ok(dir)
}

pub fn root_of(args: &[String]) -> Result<PathBuf, String> {
    arg(args, "--root")
        .map(PathBuf::from)
        .ok_or_else(|| "--root required".to_string())
}

/// `--config-sandbox node|worker` (also `--config-sandbox=worker`).
/// Defaults to `node` — the historical loader child — so existing projects
/// and scripts keep byte-identical behaviour.
pub(crate) fn config_sandbox(args: &[String]) -> Result<crate::ConfigSandbox, String> {
    let mut value: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--config-sandbox" {
            let next = args.get(i + 1).map(String::as_str);
            match next {
                Some(v) if !v.starts_with("--") => {
                    value = Some(v);
                    i += 2;
                    continue;
                }
                _ => return Err("--config-sandbox requires node|worker".into()),
            }
        }
        if let Some(v) = a.strip_prefix("--config-sandbox=") {
            value = Some(v);
        }
        i += 1;
    }
    match value {
        None => Ok(crate::ConfigSandbox::Node),
        Some(v) => crate::ConfigSandbox::parse(v)
            .ok_or_else(|| format!("--config-sandbox must be node|worker (got '{v}')")),
    }
}

/// Open the root and run one library op. The writer lock inside every
/// op serializes against a live `of serve` — same code path as the
/// management API.
pub fn direct<T, F>(root: &Path, f: F) -> Result<T, String>
where
    F: FnOnce(&OfLocal) -> Result<T, LocalError>,
{
    let l = OfLocal::open(root).map_err(|e| e.to_string())?;
    f(&l).map_err(|e| e.to_string())
}
