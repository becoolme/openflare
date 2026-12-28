//! Bearer token for the of-host control listener, as seen by the `of`
//! CLI and `of serve` / `of dev`.
//!
//! of-host writes its control token to `control-token` beside
//! `[desired] path` (for an `of init` root: `<root>/desired/control-token`)
//! and requires it on every control route except probes, metrics and the
//! workerd-facing externals. This module locates and reads that file from
//! `config/of-host.toml`.

use std::path::{Path, PathBuf};

/// File name of the control token; matches of-host and cell-controller.
pub const TOKEN_FILE_NAME: &str = cell_controller::control_auth::TOKEN_FILE_NAME;

/// `control-token` beside `[desired] path` from `root/config/of-host.toml`,
/// falling back to the standard `of init` layout when the config cannot
/// be parsed.
pub fn token_path(root: &Path) -> PathBuf {
    let from_config = std::fs::read_to_string(crate::layout::config_dir(root).join("of-host.toml"))
        .ok()
        .and_then(|text| toml::from_str::<toml::Value>(&text).ok())
        .and_then(|value| {
            value
                .get("desired")?
                .get("path")?
                .as_str()
                .map(PathBuf::from)
        })
        .and_then(|desired| desired.parent().map(|dir| dir.join(TOKEN_FILE_NAME)));
    from_config.unwrap_or_else(|| crate::layout::desired_dir(root).join(TOKEN_FILE_NAME))
}

/// The current control token for the of-host under `root`, if its file
/// exists and is well-formed. `None` → requests go out without the header
/// (an older of-host that does not check it still answers).
pub fn token(root: &Path) -> Option<String> {
    cell_controller::control_auth::read_token_file(&token_path(root))
}

/// Raw HTTP/1.0 header line (`authorization: Bearer …\r\n`) for the
/// hand-rolled control-listener requests, or `""` without a token.
pub fn header_line(token: Option<&str>) -> String {
    match token {
        Some(t) => format!("authorization: Bearer {t}\r\n"),
        None => String::new(),
    }
}

/// Let the cell-controller HTTP clients built in-process by `of serve`
/// (cron, queue dispatch) authenticate to `base`.
pub fn register_for(root: &Path, base: &str) {
    cell_controller::control_auth::register(base, token_path(root));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_path_follows_desired_path() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(crate::layout::config_dir(root)).unwrap();
        std::fs::write(
            crate::layout::config_dir(root).join("of-host.toml"),
            "controlListen = \"127.0.0.1:9\"\n[desired]\npath = \"/srv/of/delivery/envelope.json\"\n",
        )
        .unwrap();
        assert_eq!(
            token_path(root),
            PathBuf::from("/srv/of/delivery/control-token")
        );
    }

    #[test]
    fn token_path_falls_back_to_layout() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            token_path(tmp.path()),
            crate::layout::desired_dir(tmp.path()).join(TOKEN_FILE_NAME)
        );
    }

    #[test]
    fn token_reads_file_and_formats_header() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        assert_eq!(token(root), None);
        assert_eq!(header_line(None), "");
        std::fs::create_dir_all(crate::layout::desired_dir(root)).unwrap();
        std::fs::write(
            crate::layout::desired_dir(root).join(TOKEN_FILE_NAME),
            "abc\n",
        )
        .unwrap();
        let t = token(root);
        assert_eq!(t.as_deref(), Some("abc"));
        assert_eq!(header_line(t.as_deref()), "authorization: Bearer abc\r\n");
    }
}
