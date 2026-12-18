//! Shared control-plane profile resolution for CLI command modules.

pub const INVALID_CREDENTIAL_HINT: &str = "the plane rejected this credential; check the token, or mint a fresh API key (console, or POST /api/v1/api-keys with the master admin token)";

use std::path::PathBuf;

use crate::terminal_text::sanitize_terminal_text;

use super::args::{arg, num_flag};

/// Render a plane reachability failure without the HTTP client's nested
/// request representation. The URL is already the operator-facing target;
/// repeating reqwest's `error sending request for url (...)` chain adds noise
/// and can make a default loopback target look like an application bug.
pub fn plane_unreachable_message(url: &str, transport_error: impl std::fmt::Display) -> String {
    let raw = transport_error.to_string().to_ascii_lowercase();
    let reason = if raw.contains("timed out") {
        "the request timed out"
    } else if raw.contains("certificate") {
        "TLS certificate verification failed"
    } else if raw.contains("tls handshake") {
        "TLS handshake failed"
    } else if raw.contains("dns error")
        || raw.contains("failed to lookup")
        || raw.contains("name or service not known")
        || raw.contains("nodename nor servname")
    {
        "DNS lookup failed"
    } else if raw.contains("connection refused") {
        "connection refused"
    } else if raw.contains("client error (connect)")
        || raw.contains("tcp connect error")
        || raw.contains("connect error")
        || raw.contains("connection reset")
        || raw.contains("connection closed")
    {
        "connection failed"
    } else {
        "transport error"
    };
    let target = if url == crate::plane::LOCAL_ALL_IN_ONE_PLANE_URL {
        format!("{url} (the default local all-in-one plane address)")
    } else {
        url.to_string()
    };
    format!(
        "cannot reach the plane at {target}: {reason}; check that the plane is running and the URL is correct"
    )
}

pub fn plane_config_path() -> Result<PathBuf, String> {
    crate::plane::config_path()
}

pub fn load_plane_config() -> Result<crate::plane::PlaneConfig, String> {
    crate::plane::load_config(&plane_config_path()?)
}

pub fn selected_plane_profile(
    args: &[String],
) -> Result<(String, crate::plane::PlaneProfile), String> {
    let cfg = load_plane_config()?;
    let (name, profile) = crate::plane::resolve_profile(&cfg, arg(args, "--profile"))?;
    Ok((name, profile.clone()))
}

pub async fn plane_context(
    args: &[String],
) -> Result<(crate::plane::PlaneClient, String, String), String> {
    let (_, profile) = selected_plane_profile(args)?;
    let cell = profile
        .cell_id
        .clone()
        .ok_or("selected profile has no cellId; run `of login` again")?;
    let team = profile
        .team_id
        .clone()
        .ok_or("selected profile has no teamId; run `of login` again")?;
    crate::plane::valid_plane_id("cell id", &cell)?;
    crate::plane::valid_plane_id("team id", &team)?;
    let client = crate::plane::PlaneClient::new(&profile)?;
    Ok((client, cell, team))
}

pub fn plane_worker_name(args: &[String]) -> Result<String, String> {
    let worker = arg(args, "--worker")
        .or_else(|| arg(args, "--name"))
        .ok_or("control-plane secret commands require --worker <name> (or --name <name>)")?;
    crate::plane::valid_plane_id("worker name", worker)?;
    Ok(worker.to_string())
}

pub async fn plane_worker_base(
    args: &[String],
) -> Result<(crate::plane::PlaneClient, String), String> {
    let worker = plane_worker_name(args)?;
    let (client, cell, team) = plane_context(args).await?;
    Ok((
        client,
        format!(
            "/api/v1/cells/{cell}/teams/{team}/workers/{}",
            crate::plane::id_segment(&worker)?
        ),
    ))
}

pub async fn resource_list(
    client: &crate::plane::PlaneClient,
    path: &str,
) -> Result<serde_json::Value, String> {
    client.get(path).await
}

pub fn cell_op_wait_ms(args: &[String]) -> Result<u64, String> {
    let wait = num_flag::<u64>(args, "--wait-ms")?.unwrap_or(10_000);
    if wait > 30_000 {
        return Err("--wait-ms must be at most 30000 (the plane's long-poll limit)".into());
    }
    Ok(wait)
}

/// Wait for one already-submitted plane op through the unified lookup.
/// The caller owns the submit endpoint shape; this helper owns the terminal
/// status semantics shared by D1, KV, R2 and workflow-style async ops.
pub async fn wait_plane_op(
    client: &crate::plane::PlaneClient,
    cell: &str,
    op_id: &str,
    wait_ms: u64,
    label: &str,
    kind: &str,
) -> Result<serde_json::Value, String> {
    let op_seg = crate::plane::id_segment(op_id)?;
    let found = client
        .get(&format!(
            "/api/v1/cells/{cell}/ops/{op_seg}?waitMs={wait_ms}"
        ))
        .await?;
    let op = found
        .get("op")
        .ok_or("plane op response has no op object")?;
    let status = sanitize_terminal_text(
        op.get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN"),
    );
    let op_id = sanitize_terminal_text(op_id);
    match status.as_str() {
        "DONE" => Ok(op.get("result").cloned().unwrap_or(serde_json::Value::Null)),
        "FAILED" | "EXPIRED" => {
            let detail = op
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("no error detail");
            let mut message = format!(
                "{label} {kind} op {op_id} {status}: {}",
                sanitize_terminal_text(detail)
            );
            if kind == "MIGRATIONS_APPLY" {
                if let Some(applied) = op
                    .get("result")
                    .and_then(|v| v.get("applied"))
                    .and_then(|v| v.as_array())
                {
                    let prefix = serde_json::to_string(applied)
                        .unwrap_or_else(|_| "<unrepresentable>".to_string());
                    message.push_str(&format!(
                        "; committed migration prefix before failure: {prefix}"
                    ));
                }
            }
            Err(message)
        }
        "PENDING" => Err(format!(
            "{label} {kind} op {op_id} is still PENDING after {wait_ms}ms; the cell may be offline or lack the storage backend (the operation may still complete later)"
        )),
        other => Err(format!(
            "{label} {kind} op {op_id} returned unknown status {other}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plane::{PlaneClient, PlaneProfile};

    #[test]
    fn unreachable_message_names_the_default_plane_without_reqwest_wording() {
        let err = plane_unreachable_message(
            crate::plane::LOCAL_ALL_IN_ONE_PLANE_URL,
            "plane request failed: error sending request for url (http://127.0.0.1:8787/api/v1/identity): client error (Connect): tcp connect error: Connection refused (os error 61)",
        );
        assert!(err.contains("http://127.0.0.1:8787"), "{err}");
        assert!(
            err.contains("default local all-in-one plane address"),
            "{err}"
        );
        assert!(err.contains("connection refused"), "{err}");
        assert!(!err.contains("error sending request"), "{err}");
        assert!(!err.contains("/api/v1/identity"), "{err}");
    }

    #[test]
    fn unreachable_message_classifies_without_copying_transport_details() {
        for (raw, reason) in [
            ("plane request failed: operation timed out", "timed out"),
            (
                "plane request failed: dns error: failed to lookup address",
                "DNS lookup failed",
            ),
            (
                "plane request failed: tls certificate verify failed",
                "TLS certificate verification failed",
            ),
            (
                "plane request failed: tls handshake eof",
                "TLS handshake failed",
            ),
        ] {
            let err = plane_unreachable_message("https://plane.example.com", raw);
            assert!(err.contains(reason), "{err}");
            assert!(err.contains("https://plane.example.com"), "{err}");
            assert!(!err.contains("plane request failed:"), "{err}");
        }
    }

    #[test]
    fn unreachable_message_does_not_classify_from_url_words() {
        let err = plane_unreachable_message(
            "https://tls.dns.example.com",
            "plane request failed: error sending request for url (https://tls.dns.example.com/api/v1/identity): client error (Connect): tcp connect error: Connection refused (os error 61)",
        );
        assert!(err.contains("connection refused"), "{err}");
        assert!(!err.contains("TLS"), "{err}");
        assert!(!err.contains("DNS"), "{err}");

        let err = plane_unreachable_message(
            "https://connect.example.com",
            "plane request failed: error sending request for url (https://connect.example.com/api/v1/identity): builder error",
        );
        assert!(err.contains("transport error"), "{err}");
        assert!(!err.contains("connection failed"), "{err}");
    }

    #[tokio::test]
    async fn failed_op_detail_cannot_emit_terminal_escapes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();
            // The JSON escapes decode to real ESC, BEL and C1 CSI bytes.
            let body = concat!(
                r#"{"op":{"status":"FAILED","error":"boom "#,
                "\\u001b]0;owned\\u0007\\u009b2J",
                r#""}}"#
            );
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let profile = PlaneProfile {
            url: format!("http://{addr}"),
            token: "a".repeat(64),
            cell_id: Some("local".into()),
            team_id: Some("local".into()),
        };
        let client = PlaneClient::new(&profile).unwrap();
        let err = wait_plane_op(&client, "local", "op-1", 10, "kv", "DROP")
            .await
            .unwrap_err();
        assert!(err.contains("boom \\u{1b}]0;owned"), "{err:?}");
        assert!(
            !err.chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "{err:?}"
        );
        server.await.unwrap();
    }
}
