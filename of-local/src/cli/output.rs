//! Shared CLI output helpers.

/// Whether `--json` appears before the POSIX end-of-options marker. Tokens
/// after `--` are positional resource names or values, never output-mode flags.
pub fn json_mode(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "--json")
}

pub fn print_json(value: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_default()
    );
}

fn valid_plane_error_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 128
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn plane_error_parts(message: &str) -> Option<(u16, Option<String>)> {
    let index = message.find("plane API HTTP ")?;
    let rest = &message[index + "plane API HTTP ".len()..];
    let end = rest
        .find(|ch: char| ch.is_ascii_whitespace() || ch == ':')
        .unwrap_or(rest.len());
    let status = rest[..end].parse().ok()?;
    let mut code = None;
    if let Some(bracketed) = rest[end..].trim_start().strip_prefix('[') {
        if let Some(close) = bracketed.find(']') {
            let candidate = &bracketed[..close];
            if valid_plane_error_code(candidate) {
                code = Some(candidate.to_string());
            }
        }
    }
    Some((status, code))
}

/// Structured stderr document for a failed `--json` invocation. Plane error
/// codes are already part of the plane contract, so propagate them when the
/// CLI carries one through; client-side failures keep deliberately coarse
/// stable codes until command implementations grow typed errors.
pub fn error_json(message: &str) -> serde_json::Value {
    let (code, details) = if let Some((status, plane_code)) = plane_error_parts(message) {
        (
            plane_code.unwrap_or_else(|| "PLANE_API".to_string()),
            Some(serde_json::json!({"status": status})),
        )
    } else if message.starts_with("cannot reach the plane at ")
        || message.starts_with("control-plane deploy could not reach the plane at ")
    {
        ("PLANE_UNREACHABLE".to_string(), None)
    } else if message.starts_with("usage:") || message.starts_with("unknown command") {
        ("USAGE".to_string(), None)
    } else {
        ("CLI_ERROR".to_string(), None)
    };
    let mut error = serde_json::json!({
        "code": code,
        "message": message,
    });
    if let Some(details) = details {
        error["details"] = details;
    }
    serde_json::json!({"error": error})
}

pub fn print_error_json(message: &str) {
    println_stderr(&error_json(message));
}

fn println_stderr(value: &serde_json::Value) {
    eprintln!("{}", serde_json::to_string(value).unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use super::{error_json, json_mode};

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| part.to_string()).collect()
    }

    #[test]
    fn json_mode_stops_at_end_of_options() {
        assert!(json_mode(&argv(&["status", "--json"])));
        assert!(!json_mode(&argv(&["kv", "key", "get", "--", "--json"])));
        assert!(!json_mode(&argv(&["artifact", "verify", "--json=true"])));
    }

    #[test]
    fn plane_error_code_and_status_are_structured() {
        let value = error_json("plane API HTTP 403 [OF_FORBIDDEN]: missing scope");
        assert_eq!(value["error"]["code"], "OF_FORBIDDEN");
        assert_eq!(value["error"]["details"]["status"], 403);
    }

    #[test]
    fn invalid_plane_code_falls_back_to_plane_api() {
        let value = error_json("plane API HTTP 500 [not safe]: boom");
        assert_eq!(value["error"]["code"], "PLANE_API");
        assert_eq!(value["error"]["details"]["status"], 500);
        let uncoded = error_json("plane API HTTP 502: bad gateway");
        assert_eq!(uncoded["error"]["code"], "PLANE_API");
        assert_eq!(uncoded["error"]["details"]["status"], 502);
    }

    #[test]
    fn client_error_codes_are_coarse_and_stable() {
        assert_eq!(error_json("usage: of status")["error"]["code"], "USAGE");
        assert_eq!(
            error_json("cannot reach the plane at http://localhost: connection refused")["error"]
                ["code"],
            "PLANE_UNREACHABLE"
        );
        assert_eq!(
            error_json(
                "control-plane deploy could not reach the plane at http://localhost: refused"
            )["error"]["code"],
            "PLANE_UNREACHABLE"
        );
        assert_eq!(error_json("state is corrupt")["error"]["code"], "CLI_ERROR");
    }
}
