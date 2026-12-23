//! Deploy-target flag checks and plane token loading.

use super::args::arg;
use crate::hidden_input::prompt_hidden_line;
use std::io::Read;

fn present_flags(args: &[String], names: &[&'static str]) -> Vec<&'static str> {
    names
        .iter()
        .copied()
        .filter(|name| arg(args, name).is_some())
        .collect()
}

/// Mode selection is explicit and fail-closed. `--url` is kept as the
/// legacy standalone management endpoint for compatibility; it is never
/// reinterpreted as a control-plane URL just because a profile exists.
/// Plane-only target flags therefore cannot be combined with `--url` or
/// `--root` and then silently ignored.
pub(crate) fn check_deploy_target_flag_mix(args: &[String]) -> Result<(), String> {
    let plane_flags = present_flags(args, &["--profile", "--site", "--cell", "--team"]);
    let has_token_file = arg(args, "--token-file").is_some();
    if arg(args, "--root").is_some() {
        let mut bad = plane_flags.clone();
        if has_token_file {
            bad.push("--token-file");
        }
        if !bad.is_empty() {
            return Err(format!(
                "--root selects a standalone local deploy; control-plane target flag(s) {} do not apply",
                bad.join(", ")
            ));
        }
    }
    if arg(args, "--url").is_some() && !plane_flags.is_empty() {
        return Err(format!(
            "--url selects the standalone management endpoint; control-plane target flag(s) {} do not apply (use --site without --url for a plane target override)",
            plane_flags.join(", ")
        ));
    }
    Ok(())
}

fn plane_token_file_error(error: of_securefs::PrivateFileError) -> String {
    use of_securefs::PrivateFileError;
    match error {
        PrivateFileError::Open(e) => format!("open token file: {e}"),
        PrivateFileError::Stat(e) => format!("stat token file: {e}"),
        PrivateFileError::Read(e) => format!("read token file: {e}"),
        PrivateFileError::NotRegularFile => "token file must be a regular file".into(),
        PrivateFileError::BadMode(mode) => {
            format!("token file must be mode 0600 (got {mode:03o})")
        }
        PrivateFileError::BadOwner => "token file must be owned by the effective user".into(),
        PrivateFileError::TooLarge => "token file is too large".into(),
    }
}

pub(crate) fn read_plane_token_file(path: &str) -> Result<String, String> {
    const PLANE_TOKEN_FILE_MAX_BYTES: u64 = 4096;
    let raw = of_securefs::read_private_file_nofollow(
        std::path::Path::new(path),
        PLANE_TOKEN_FILE_MAX_BYTES,
    )
    .map_err(plane_token_file_error)?;
    let raw = String::from_utf8(raw).map_err(|e| format!("read token file: {e}"))?;
    let token = raw.trim().to_string();
    if token.is_empty() {
        return Err("token file is empty".into());
    }
    crate::plane::validate_token(&token)?;
    Ok(token)
}

pub(crate) fn read_plane_token(args: &[String]) -> Result<String, String> {
    let raw = if let Some(path) = arg(args, "--token-file") {
        return read_plane_token_file(path);
    } else if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        prompt_hidden_line(
            "Paste a plane API key or admin token (input hidden; or use `of login --browser`): ",
        )?
    } else {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("read token stdin: {e}"))?;
        s
    };
    let token = raw.trim().to_string();
    if token.is_empty() {
        return Err("no token given; paste one, pass --token-file, or use --browser".into());
    }
    crate::plane::validate_token(&token)?;
    Ok(token)
}

pub(crate) fn json_ids(data: &serde_json::Value, list_key: &str, id_key: &str) -> Vec<String> {
    data.get(list_key)
        .and_then(|v| v.as_array())
        .map(|rows| {
            rows.iter()
                .filter_map(|row| row.get(id_key).and_then(|v| v.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::argv;

    #[test]
    fn plane_token_file_accepts_valid_owner_only_file() {
        let root = of_securefs::ShortRoot::new("of1137tok").unwrap();
        let path = root.path().join("plane-token");
        let token = "a".repeat(32);
        of_securefs::atomic_write(&path, format!("{token}\n").as_bytes(), 0o600).unwrap();
        assert_eq!(
            read_plane_token_file(path.to_str().unwrap()).unwrap(),
            token
        );
    }

    #[test]
    fn plane_token_file_rejects_symlink_leaf() {
        let root = of_securefs::ShortRoot::new("of1137sym").unwrap();
        let target = root.path().join("target");
        let token = "a".repeat(32);
        of_securefs::atomic_write(&target, token.as_bytes(), 0o600).unwrap();
        let link = root.path().join("plane-token-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = read_plane_token_file(link.to_str().unwrap()).unwrap_err();
        assert!(err.contains("token file"), "{err}");
    }

    #[test]
    fn plane_token_file_rejects_non_regular_file() {
        let root = of_securefs::ShortRoot::new("of1137dir").unwrap();
        let err = read_plane_token_file(root.path().to_str().unwrap()).unwrap_err();
        assert_eq!(err, "token file must be a regular file");
    }

    #[test]
    fn deploy_target_mode_mixing_is_an_explicit_error() {
        let err = check_deploy_target_flag_mix(&argv(&["--root", "root", "--profile", "prod"]))
            .unwrap_err();
        assert!(err.contains("--root"), "{err}");
        assert!(err.contains("--profile"), "{err}");

        let err = check_deploy_target_flag_mix(&argv(&[
            "--url",
            "http://127.0.0.1:9090",
            "--team",
            "ci",
        ]))
        .unwrap_err();
        assert!(err.contains("standalone management"), "{err}");
        assert!(err.contains("--team"), "{err}");

        assert!(check_deploy_target_flag_mix(&argv(&[
            "--url",
            "http://127.0.0.1:9090",
            "--token-file",
            "mgmt-token",
        ]))
        .is_ok());
        assert!(check_deploy_target_flag_mix(&argv(&[
            "--profile",
            "prod",
            "--site",
            "http://127.0.0.1:8787",
            "--token-file",
            "plane-token",
            "--cell",
            "local",
            "--team",
            "ci",
        ]))
        .is_ok());
    }
}
