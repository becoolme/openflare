//! Browser-based `of login`: the loopback callback page, PKCE and the CLI auth request registration and exchange with the plane.

use super::args::arg;
use super::login::login_console_url;
use super::plane::plane_unreachable_message;
use crate::terminal_text::sanitize_terminal_text;

/// `of login` stores one plane credential profile. The token is verified
/// before it is written; cells are never created implicitly (they are
/// infrastructure), while a missing selected team is created explicitly so
/// a fresh local all-in-one has a usable account namespace.
/// Browser login: loopback listener + PKCE. The console shows an approval
/// page; on approval the browser is redirected to 127.0.0.1 with a one-time
/// code that only this process (holder of the PKCE verifier) can redeem.
pub(crate) async fn browser_login(args: &[String], plane_url: &str) -> Result<String, String> {
    browser_login_with_opener(args, plane_url, |auth_url| {
        let opener = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        let _ = std::process::Command::new(opener)
            .arg(auth_url.as_str())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    })
    .await
}

/// Which page the loopback listener shows the browser after the console
/// redirects back to `of login --browser`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallbackPage {
    /// The console approved; the CLI is redeeming the one-time code.
    Approved,
    /// The user pressed Deny in the console.
    Denied,
    /// The callback did not carry this login's state nonce.
    Mismatch,
}

fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Self-contained page (inline CSS and SVG, no external assets) for the
/// browser-login callback. Colors, type and radii follow the console's
/// design tokens (`apps/console/app/assets/css/shell.css` in
/// openflare-control) so approval and callback read as one flow: dark by
/// default like the console, light under `prefers-color-scheme: light`.
fn callback_page_html(page: CallbackPage, console_host: &str, profile: &str) -> String {
    let host = html_escape(console_host);
    let profile = html_escape(profile);
    let (title, tone, icon, heading, detail) = match page {
        CallbackPage::Approved => (
            "Signed in",
            "ok",
            r#"<path d="M7 12.5l3.2 3.2L17 9" />"#,
            "You're signed in".to_string(),
            format!(
                "Approved <code>of</code> for <strong>{host}</strong> as profile \
                 <code>{profile}</code>. Your terminal is finishing up; \
                 you can close this tab."
            ),
        ),
        CallbackPage::Denied => (
            "Sign-in denied",
            "err",
            r#"<path d="M8.5 8.5l7 7M15.5 8.5l-7 7" />"#,
            "Sign-in denied".to_string(),
            format!(
                "No key was created for <strong>{host}</strong>. \
                 You can close this tab; run <code>of login --browser</code> again to retry."
            ),
        ),
        CallbackPage::Mismatch => (
            "Sign-in not completed",
            "err",
            r#"<path d="M12 7.5v5.5M12 16.5v.01" />"#,
            "Sign-in not completed".to_string(),
            "This approval does not match the <code>of login</code> waiting in your \
             terminal. Return to your terminal and run <code>of login --browser</code> again."
                .to_string(),
        ),
    };
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{title} · OpenFlare</title>
<style>
:root {{
  --bg: #09090b; --s1: #111113; --b1: #232327; --t1: #fafafa; --t2: #c9c9cf;
  --t3: #8a8a93; --t4: #6b6b73; --ok: #3dd68c; --err: #ff5c57;
  --logo-ring: #fafaf8; --logo-flame: #ff7a45;
}}
@media (prefers-color-scheme: light) {{
  :root {{
    --bg: #fafaf8; --s1: #ffffff; --b1: #e3e3de; --t1: #0e0e10; --t2: #3a3a40;
    --t3: #66666e; --t4: #8a8a92; --ok: #138a50; --err: #d3302b;
    --logo-ring: #0e0e10; --logo-flame: #f6501e;
  }}
}}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; min-height: 100%; }}
body {{
  background: var(--bg); color: var(--t1);
  font: 14px/1.55 Geist, Inter, system-ui, -apple-system, "Segoe UI", sans-serif;
  display: flex; align-items: center; justify-content: center;
  min-height: 100vh; padding: 24px 16px;
  -webkit-font-smoothing: antialiased;
}}
main {{ width: 100%; max-width: 440px; display: flex; flex-direction: column; gap: 18px; }}
.brand {{ display: flex; align-items: center; gap: 10px; font-weight: 600; letter-spacing: -0.01em; }}
.gl {{
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 10.5px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--t4);
}}
.card {{
  background: var(--s1); border: 1px solid var(--b1); border-radius: 12px;
  padding: 22px 22px 20px; display: flex; flex-direction: column; gap: 12px;
}}
.icon {{
  width: 36px; height: 36px; border-radius: 999px; display: grid; place-items: center;
  border: 1px solid currentColor;
}}
.icon svg {{ width: 20px; height: 20px; fill: none; stroke: currentColor; stroke-width: 2;
  stroke-linecap: round; stroke-linejoin: round; }}
.ok {{ color: var(--ok); }}
.err {{ color: var(--err); }}
h1 {{ margin: 0; font-size: 22px; font-weight: 600; letter-spacing: -0.03em; color: var(--t1); }}
p {{ margin: 0; color: var(--t2); overflow-wrap: anywhere; }}
strong {{ color: var(--t1); font-weight: 500; }}
code {{
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12.5px; color: var(--t1);
}}
.foot {{ font-size: 12.5px; color: var(--t3); }}
</style>
</head>
<body>
<main>
  <div class="brand">
    <svg width="26" height="26" viewBox="0 0 64 64" aria-hidden="true">
      <path d="M44.62 17.98A22 22 0 1 1 19.38 17.98" fill="none" style="stroke: var(--logo-ring)" stroke-width="7" stroke-linecap="round"/>
      <path d="M34 4C35.5 15 43 22 43 36A11 11 0 0 1 21 36C21 27.5 25.5 22 28 16C29 20.5 30.6 22.6 32 23.6C32.4 17 33 10.5 34 4Z" style="fill: var(--logo-flame)"/>
    </svg>
    <span>OpenFlare</span>
  </div>
  <section class="card" role="status">
    <div class="icon {tone}"><svg viewBox="0 0 24 24" aria-hidden="true">{icon}</svg></div>
    <div class="gl">CLI login</div>
    <h1>{heading}</h1>
    <p>{detail}</p>
  </section>
  <div class="foot">Return to your terminal to continue.</div>
</main>
</body>
</html>
"##
    )
}

fn new_pkce_verifier_challenge() -> Result<(String, String), String> {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let rand = ring::rand::SystemRandom::new();
    let mut raw = [0u8; 48];
    ring::rand::SecureRandom::fill(&rand, &mut raw).map_err(|_| "no randomness")?;
    let verifier = b64.encode(raw); // 64 chars, within PKCE 43..128
    let challenge = b64.encode(Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

/// Answer the loopback client and close without a TCP reset: half-close the
/// write side, then briefly drain unread request bytes so the peer can read
/// the response before the socket is dropped.
async fn close_loopback_with_response(sock: &mut tokio::net::TcpStream, response: &[u8]) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _ = sock.write_all(response).await;
    let _ = sock.shutdown().await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
    let mut discard = [0u8; 1024];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, sock.read(&mut discard)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(_)) => continue,
        }
    }
}

/// Browser-login implementation with the opener seam separated so tests
/// can drive the loopback callback without starting a desktop browser.
async fn browser_login_with_opener<F>(
    args: &[String],
    plane_url: &str,
    open_auth_url: F,
) -> Result<String, String>
where
    F: FnOnce(&reqwest::Url),
{
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let console_raw = login_console_url(args)
        .ok_or("--browser needs --console-url <console origin> (or OF_CONSOLE_URL)")?;
    let console = crate::plane::validate_plane_url(&console_raw)?;
    let console_host = reqwest::Url::parse(&console)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| u.port().map_or(h.to_string(), |p| format!("{h}:{p}")))
        })
        .unwrap_or_else(|| console.clone());
    let profile_name = arg(args, "--profile").unwrap_or("default");
    let (mut verifier, mut challenge) = new_pkce_verifier_challenge()?;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let rand = ring::rand::SystemRandom::new();
    let mut st = [0u8; 24];
    ring::rand::SecureRandom::fill(&rand, &mut st).map_err(|_| "no randomness")?;
    let state = b64.encode(st);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind loopback listener: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .unwrap_or_else(|_| "this computer".into());
    let label: String = format!("of on {host}").chars().take(80).collect();
    let mut duplicate_retries = 0u8;
    let mut rate_limit_retries = 0u8;
    let registration = loop {
        match cli_auth_register(plane_url, &challenge, port, &label).await {
            Ok(registration) => break registration,
            Err(CliAuthRegisterError::Duplicate) => {
                if duplicate_retries >= CLI_AUTH_REGISTER_MAX_DUPLICATE_RETRIES {
                    return Err(
                        "plane repeatedly reported duplicate login registrations; run `of login` again"
                            .into(),
                    );
                }
                duplicate_retries += 1;
                (verifier, challenge) = new_pkce_verifier_challenge()?;
            }
            Err(CliAuthRegisterError::RateLimited { retry_after }) => {
                if retry_after > CLI_AUTH_REGISTER_MAX_RETRY_AFTER_SECONDS {
                    return Err(format!(
                        "plane rate limited login registration for {retry_after} seconds; run `of login` again later"
                    ));
                }
                if rate_limit_retries >= CLI_AUTH_REGISTER_MAX_RATE_LIMIT_RETRIES {
                    return Err(
                        "plane repeatedly rate limited login registration; run `of login` again later"
                            .into(),
                    );
                }
                rate_limit_retries += 1;
                if retry_after > 0 {
                    eprintln!(
                        "Plane rate limited login registration; retrying in {retry_after} seconds."
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(retry_after)).await;
                }
            }
            Err(CliAuthRegisterError::Failure(err)) => return Err(err),
        }
    };
    let approval_wait_seconds = registration.expires_in_seconds;
    let mut auth_url =
        reqwest::Url::parse(&format!("{console}/cli-auth")).map_err(|e| e.to_string())?;
    auth_url
        .query_pairs_mut()
        .append_pair("id", &registration.id)
        .append_pair("state", &state);
    eprintln!(
        "Opening your browser to authorize the CLI.\nIf it does not open, visit:\n  {auth_url}\n"
    );
    open_auth_url(&auth_url);

    let code = tokio::time::timeout(std::time::Duration::from_secs(approval_wait_seconds), async {
        loop {
            let (mut sock, _) = listener.accept().await.map_err(|e| e.to_string())?;
            let bad_request = b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            let head = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let mut buf = vec![0u8; 8192];
                let mut filled = 0usize;
                loop {
                    if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                        return Ok(Some(buf[..filled].to_vec()));
                    }
                    if filled == buf.len() {
                        return Ok(None);
                    }
                    match sock.read(&mut buf[filled..]).await {
                        Ok(0) => return Ok(None),
                        Ok(n) => filled += n,
                        Err(_) => return Err(()),
                    }
                }
            })
            .await;
            let head = match head {
                Ok(Ok(Some(head))) => head,
                Ok(Ok(None)) | Err(_) => {
                    close_loopback_with_response(&mut sock, bad_request).await;
                    continue;
                }
                Ok(Err(())) => continue,
            };
            let req = String::from_utf8_lossy(&head);
            let request_line = req.split("\r\n").next().unwrap_or("");
            let mut parts = request_line.split(' ');
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let version = parts.next().unwrap_or("");
            if parts.next().is_some()
                || method.is_empty()
                || !target.starts_with('/')
                || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
            {
                close_loopback_with_response(&mut sock, bad_request).await;
                continue;
            }
            let Ok(u) = reqwest::Url::parse(&format!("http://127.0.0.1{target}")) else {
                close_loopback_with_response(&mut sock, bad_request).await;
                continue;
            };
            if u.path() != "/callback" {
                let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                continue;
            }
            let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
            let respond = |page: CallbackPage| {
                let body = callback_page_html(page, &console_host, profile_name);
                format!("HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n{body}", body.len())
            };
            if q.get("state").map(String::as_str) != Some(state.as_str()) {
                let _ = sock.write_all(respond(CallbackPage::Mismatch).as_bytes()).await;
                continue; // wrong/forged state: keep waiting for the real callback
            }
            if let Some(err) = q.get("error") {
                let _ = sock.write_all(respond(CallbackPage::Denied).as_bytes()).await;
                return Err(format!(
                    "login denied in browser ({})",
                    sanitize_terminal_text(err)
                ));
            }
            if let Some(code) = q.get("code") {
                let _ = sock.write_all(respond(CallbackPage::Approved).as_bytes()).await;
                return Ok::<String, String>(code.clone());
            }
        }
    })
    .await
    .map_err(|_| {
        format!(
            "timed out waiting for browser approval; the login request expires after {approval_wait_seconds} seconds, so run `of login` again"
        )
    })??;

    let body = cli_auth_exchange(plane_url, &code, &verifier).await?;
    let token = body["data"]["token"]
        .as_str()
        .ok_or("exchange returned no token")?
        .to_string();
    crate::plane::validate_token(&token)?;
    eprintln!(
        "Authorized. API key expires {}.",
        sanitize_terminal_text(body["data"]["expiresAt"].as_str().unwrap_or("?"))
    );
    Ok(token)
}

const CLI_AUTH_REGISTER_MAX_DUPLICATE_RETRIES: u8 = 3;

const CLI_AUTH_REGISTER_MAX_RATE_LIMIT_RETRIES: u8 = 3;

const CLI_AUTH_REGISTER_MAX_RETRY_AFTER_SECONDS: u64 = 60;

const CLI_AUTH_REGISTER_MAX_EXPIRY_SECONDS: u64 = 300;

#[derive(Debug)]
struct CliAuthRegistration {
    id: String,
    expires_in_seconds: u64,
}

#[derive(Debug)]
enum CliAuthRegisterError {
    Duplicate,
    RateLimited { retry_after: u64 },
    Failure(String),
}

fn valid_cli_auth_request_id(id: &str) -> bool {
    id.len() == 22
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Register the pending browser login with the plane. Registration is
/// unauthenticated: the approval page, not this request, is the privileged
/// step. Redirects are never followed, matching the exchange client below.
async fn cli_auth_register(
    plane_url: &str,
    challenge: &str,
    port: u16,
    label: &str,
) -> Result<CliAuthRegistration, CliAuthRegisterError> {
    let http = plane_one_off_client(plane_url, std::time::Duration::from_secs(30))
        .map_err(CliAuthRegisterError::Failure)?;
    let resp = http
        .post(format!("{plane_url}/api/v1/cli-auth/requests"))
        .json(&serde_json::json!({
            "challenge": challenge,
            "port": port,
            "label": label,
        }))
        .send()
        .await
        .map_err(|e| CliAuthRegisterError::Failure(format!("registration request: {e}")))?;
    let status = resp.status();
    if status.is_redirection() {
        return Err(CliAuthRegisterError::Failure(format!(
            "registration endpoint returned {status}; refusing to follow redirects"
        )));
    }
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        return Err(match retry_after {
            Some(retry_after) => CliAuthRegisterError::RateLimited { retry_after },
            None => CliAuthRegisterError::Failure(
                "registration rate limited (429) without a valid Retry-After header".into(),
            ),
        });
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| CliAuthRegisterError::Failure(format!("registration response: {e}")))?;
    if status == reqwest::StatusCode::CONFLICT
        && body["error"]["code"].as_str() == Some("OF_CLI_AUTH_REQUEST_EXISTS")
    {
        return Err(CliAuthRegisterError::Duplicate);
    }
    if !status.is_success() {
        return Err(CliAuthRegisterError::Failure(format!(
            "registration failed ({status}): {}",
            body["error"]["message"].as_str().unwrap_or("unknown error")
        )));
    }
    let id = body["data"]["id"]
        .as_str()
        .ok_or_else(|| CliAuthRegisterError::Failure("registration returned no id".into()))?;
    if !valid_cli_auth_request_id(id) {
        return Err(CliAuthRegisterError::Failure(
            "registration returned a malformed id".into(),
        ));
    }
    let expires_in_seconds = body["data"]["expiresInSeconds"]
        .as_u64()
        .filter(|seconds| (1..=CLI_AUTH_REGISTER_MAX_EXPIRY_SECONDS).contains(seconds))
        .ok_or_else(|| {
            CliAuthRegisterError::Failure(
                "registration returned an invalid expiresInSeconds".into(),
            )
        })?;
    Ok(CliAuthRegistration {
        id: id.to_string(),
        expires_in_seconds,
    })
}

/// One-off client for a validated plane URL. Loopback targets bypass
/// system proxies, exactly as in `PlaneClient`: the login exchange
/// below posts a one-time code and PKCE verifier to this URL, and a
/// plaintext loopback profile routed through `HTTP_PROXY`/`ALL_PROXY`
/// would hand both to the proxy, where they can be redeemed for a
/// bearer token. Remote HTTPS targets keep the system proxy.
fn plane_one_off_client(
    plane_url: &str,
    timeout: std::time::Duration,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout);
    if crate::plane::plane_url_is_loopback(plane_url) {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|e| e.to_string())
}

/// Redeem the browser login's one-time code. Redirects are never
/// followed: a 307/308 would otherwise replay the code and PKCE
/// verifier to a different origin.
async fn cli_auth_exchange(
    plane_url: &str,
    code: &str,
    verifier: &str,
) -> Result<serde_json::Value, String> {
    let http = plane_one_off_client(plane_url, std::time::Duration::from_secs(30))?;
    let resp = http
        .post(format!("{plane_url}/api/v1/cli-auth/exchange"))
        .json(&serde_json::json!({"code": code, "verifier": verifier}))
        .send()
        .await
        .map_err(|e| format!("exchange request: {e}"))?;
    let status = resp.status();
    if status.is_redirection() {
        return Err(format!(
            "exchange endpoint returned {status}; refusing to follow redirects"
        ));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("exchange response: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "exchange failed ({status}): {}",
            body["error"]["message"].as_str().unwrap_or("unknown error")
        ));
    }
    Ok(body)
}

/// Reachability probe for the plane before a browser login starts.
pub(crate) async fn plane_preflight(plane_url: &str) -> Result<(), String> {
    let http = plane_one_off_client(plane_url, std::time::Duration::from_secs(10))?;
    let resp = http
        .get(format!("{plane_url}/healthz"))
        .send()
        .await
        .map_err(|e| plane_unreachable_message(plane_url, e))?;
    if resp.status().is_redirection() {
        return Err(format!(
            "plane at {plane_url} returned {}; refusing to follow redirects (check --url)",
            resp.status()
        ));
    }
    resp.error_for_status()
        .map_err(|e| format!("plane at {plane_url} is not healthy: {e} (check --url)"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::argv;

    const MOCK_CLI_AUTH_TOKEN: &str = "ofk_test_token_0123456789abcdef0123456789";

    #[derive(Clone)]
    struct MockPlaneResponse {
        status: axum::http::StatusCode,
        body: serde_json::Value,
        headers: Vec<(axum::http::HeaderName, String)>,
    }

    impl MockPlaneResponse {
        fn with_header(mut self, name: axum::http::HeaderName, value: &str) -> Self {
            self.headers.push((name, value.to_string()));
            self
        }

        fn into_axum_response(self) -> axum::response::Response {
            use axum::response::IntoResponse;
            let mut response = (self.status, axum::Json(self.body)).into_response();
            for (name, value) in self.headers {
                response
                    .headers_mut()
                    .insert(name, axum::http::HeaderValue::from_str(&value).unwrap());
            }
            response
        }
    }

    fn mock_json_response(
        status: axum::http::StatusCode,
        body: serde_json::Value,
    ) -> MockPlaneResponse {
        MockPlaneResponse {
            status,
            body,
            headers: Vec::new(),
        }
    }

    fn mock_registration_success(expires_in_seconds: u64) -> MockPlaneResponse {
        use base64::Engine;
        let rand = ring::rand::SystemRandom::new();
        let mut raw = [0u8; 16];
        ring::rand::SecureRandom::fill(&rand, &mut raw).unwrap();
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        mock_json_response(
            axum::http::StatusCode::OK,
            serde_json::json!({
                "data": {
                    "id": id,
                    "expiresInSeconds": expires_in_seconds,
                }
            }),
        )
    }

    fn mock_exchange_success() -> MockPlaneResponse {
        mock_json_response(
            axum::http::StatusCode::OK,
            serde_json::json!({
                "data": {
                    "token": MOCK_CLI_AUTH_TOKEN,
                    "expiresAt": "2027-01-01T00:00:00Z",
                }
            }),
        )
    }

    #[derive(Clone)]
    struct CompletedRegistration {
        body: serde_json::Value,
        id: String,
    }

    #[derive(Clone)]
    struct MockBrowserPlaneState {
        registration_attempts: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        registration_attempt_times: std::sync::Arc<std::sync::Mutex<Vec<std::time::Instant>>>,
        completed_registrations: std::sync::Arc<std::sync::Mutex<Vec<CompletedRegistration>>>,
        exchanges: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        registration_responses:
            std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<MockPlaneResponse>>>,
        exchange_response: MockPlaneResponse,
    }

    struct MockBrowserPlane {
        plane_url: String,
        state: MockBrowserPlaneState,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockBrowserPlane {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn mock_browser_plane_register(
        axum::extract::State(state): axum::extract::State<MockBrowserPlaneState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::response::Response {
        state
            .registration_attempts
            .lock()
            .unwrap()
            .push(body.clone());
        state
            .registration_attempt_times
            .lock()
            .unwrap()
            .push(std::time::Instant::now());
        let response = state
            .registration_responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| mock_registration_success(300));
        if response.status.is_success() {
            let id = response.body["data"]["id"].as_str().unwrap().to_string();
            state
                .completed_registrations
                .lock()
                .unwrap()
                .push(CompletedRegistration { body, id });
        }
        response.into_axum_response()
    }

    async fn mock_browser_plane_exchange(
        axum::extract::State(state): axum::extract::State<MockBrowserPlaneState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::response::Response {
        state.exchanges.lock().unwrap().push(body);
        state.exchange_response.clone().into_axum_response()
    }

    async fn mock_browser_plane(
        registration_responses: Vec<MockPlaneResponse>,
        exchange_response: MockPlaneResponse,
    ) -> MockBrowserPlane {
        let state = MockBrowserPlaneState {
            registration_attempts: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            registration_attempt_times: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            completed_registrations: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            exchanges: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            registration_responses: std::sync::Arc::new(std::sync::Mutex::new(
                registration_responses.into_iter().collect(),
            )),
            exchange_response,
        };
        let app = axum::Router::new()
            .route(
                "/api/v1/cli-auth/requests",
                axum::routing::post(mock_browser_plane_register),
            )
            .route(
                "/api/v1/cli-auth/exchange",
                axum::routing::post(mock_browser_plane_exchange),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        MockBrowserPlane {
            plane_url: format!("http://{addr}"),
            state,
            server,
        }
    }

    fn assert_base64url(value: &str, len: usize) {
        assert_eq!(value.len(), len);
        assert!(
            value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "not base64url: {value}"
        );
    }

    fn assert_mock_auth_url(auth_url: &reqwest::Url, expected_id: &str) -> String {
        assert_eq!(auth_url.path(), "/cli-auth");
        assert!(auth_url.fragment().is_none());
        let mut keys: Vec<String> = auth_url
            .query_pairs()
            .map(|(key, _)| key.into_owned())
            .collect();
        keys.sort();
        assert_eq!(keys, ["id", "state"]);
        let query: std::collections::HashMap<_, _> = auth_url.query_pairs().into_owned().collect();
        assert_eq!(query["id"], expected_id);
        assert_base64url(&query["state"], 32);
        query["state"].clone()
    }

    async fn send_browser_callback(port: u16, state: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let request = format!(
            "GET /callback?state={state}&code=one-time-code HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    async fn send_raw_request(port: u16, request: &[u8]) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        socket.write_all(request).await.unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    /// Drive the real browser-login state machine: capture the console URL
    /// instead of opening a browser, then run `callback` with the registered
    /// loopback port and the real callback state.
    async fn drive_mock_browser_login<C, Fut, R>(
        plane_url: &str,
        state: MockBrowserPlaneState,
        callback: C,
    ) -> (Result<String, String>, reqwest::Url, R)
    where
        C: FnOnce(u16, String) -> Fut,
        Fut: std::future::Future<Output = R>,
    {
        let args = argv(&["--console-url", plane_url]);
        let (auth_tx, mut auth_rx) = tokio::sync::mpsc::unbounded_channel();
        let completed = state.completed_registrations.clone();
        let opener_completed = completed.clone();
        let login = browser_login_with_opener(&args, plane_url, move |url| {
            assert_eq!(
                opener_completed.lock().unwrap().len(),
                1,
                "opener ran before the registration completed"
            );
            auth_tx.send(url.clone()).unwrap();
        });
        let callback = async move {
            let auth_url = auth_rx.recv().await.unwrap();
            let (port, expected_id) = {
                let registrations = completed.lock().unwrap();
                let registration = registrations.last().unwrap();
                (
                    registration.body["port"].as_u64().unwrap() as u16,
                    registration.id.clone(),
                )
            };
            let callback_state = assert_mock_auth_url(&auth_url, &expected_id);
            let result = callback(port, callback_state).await;
            (auth_url, result)
        };
        let (login_result, (auth_url, result)) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(login, callback)
            })
            .await
            .expect("browser-login mock plane test timed out");
        (login_result, auth_url, result)
    }

    /// Drive the real browser-login state machine: capture the console URL
    /// instead of opening a browser, then complete the loopback callback on
    /// the port present in the successful registration body.
    async fn complete_mock_browser_login(
        plane_url: &str,
        state: MockBrowserPlaneState,
    ) -> (Result<String, String>, reqwest::Url) {
        let (login_result, auth_url, ()) =
            drive_mock_browser_login(plane_url, state, |port, callback_state| async move {
                let wrong_state = send_browser_callback(port, "wrong-state").await;
                assert!(
                    wrong_state.contains("Sign-in not completed"),
                    "forged state was not rejected: {wrong_state}"
                );
                let response = send_browser_callback(port, &callback_state).await;
                assert!(response.contains("200 OK"), "{response}");
            })
            .await;
        (login_result, auth_url)
    }

    fn assert_exchange_matches_registration(
        registration: &serde_json::Value,
        exchange: &serde_json::Value,
    ) {
        use base64::Engine;
        use sha2::{Digest, Sha256};

        assert_eq!(exchange["code"].as_str(), Some("one-time-code"));
        let verifier = exchange["verifier"].as_str().unwrap();
        assert_base64url(verifier, 64);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(registration["challenge"].as_str(), Some(challenge.as_str()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_registers_request_before_opening_console() {
        let plane = mock_browser_plane(Vec::new(), mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, auth_url) =
            complete_mock_browser_login(&plane.plane_url, state.clone()).await;
        let token = login_result.unwrap();
        assert_eq!(token, MOCK_CLI_AUTH_TOKEN);
        let registrations = state.completed_registrations.lock().unwrap();
        assert_eq!(registrations.len(), 1);
        assert_mock_auth_url(&auth_url, &registrations[0].id);
        let registration = &registrations[0].body;
        let mut keys: Vec<&str> = registration
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort();
        assert_eq!(keys, ["challenge", "label", "port"]);
        assert_base64url(registration["challenge"].as_str().unwrap(), 43);
        let port = registration["port"].as_u64().unwrap();
        assert!((1024..=65535).contains(&port), "registered port {port}");
        let label = registration["label"].as_str().unwrap();
        assert!(label.starts_with("of on "), "{label}");
        assert!(label.chars().count() <= 80);

        let exchanges = state.exchanges.lock().unwrap();
        assert_eq!(exchanges.len(), 1);
        assert_exchange_matches_registration(registration, &exchanges[0]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_retries_duplicate_registration_with_fresh_challenge() {
        let duplicate = mock_json_response(
            axum::http::StatusCode::CONFLICT,
            serde_json::json!({
                "data": null,
                "error": {
                    "code": "OF_CLI_AUTH_REQUEST_EXISTS",
                    "message": "This login request was already registered.",
                }
            }),
        );
        let plane = mock_browser_plane(vec![duplicate], mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, _) = complete_mock_browser_login(&plane.plane_url, state.clone()).await;
        login_result.unwrap();

        let attempts = state.registration_attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_ne!(
            attempts[0]["challenge"].as_str(),
            attempts[1]["challenge"].as_str(),
            "a duplicate registration must be retried with a fresh PKCE challenge"
        );
        assert_eq!(
            attempts[0]["port"].as_u64(),
            attempts[1]["port"].as_u64(),
            "the retry keeps the same loopback listener"
        );
        let exchanges = state.exchanges.lock().unwrap();
        assert_eq!(exchanges.len(), 1);
        assert_exchange_matches_registration(&attempts[1], &exchanges[0]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_honors_registration_retry_after() {
        let limited = mock_json_response(
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({
                "data": null,
                "error": {
                    "code": "OF_CLI_AUTH_RATE_LIMITED",
                    "message": "Too many login requests; try again later",
                }
            }),
        )
        .with_header(axum::http::header::RETRY_AFTER, "1");
        let plane = mock_browser_plane(vec![limited], mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, _) = complete_mock_browser_login(&plane.plane_url, state.clone()).await;
        login_result.unwrap();
        let attempt_times = state.registration_attempt_times.lock().unwrap();
        assert_eq!(attempt_times.len(), 2);
        assert!(
            attempt_times[1].duration_since(attempt_times[0]) >= std::time::Duration::from_secs(1),
            "Retry-After was not honored"
        );
        drop(attempt_times);

        let attempts = state.registration_attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(
            attempts[0]["challenge"].as_str(),
            attempts[1]["challenge"].as_str(),
            "a rate-limited registration is retried, not replaced"
        );
        let exchanges = state.exchanges.lock().unwrap();
        assert_eq!(exchanges.len(), 1);
        assert_exchange_matches_registration(&attempts[1], &exchanges[0]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_stops_when_registered_request_expires() {
        let plane =
            mock_browser_plane(vec![mock_registration_success(1)], mock_exchange_success()).await;
        let args = argv(&["--console-url", &plane.plane_url]);
        let login = browser_login_with_opener(&args, &plane.plane_url, |_| {});
        let err = tokio::time::timeout(std::time::Duration::from_secs(4), login)
            .await
            .expect("browser-login expiry test timed out")
            .unwrap_err();
        assert!(err.contains("login request expires"), "{err}");
        assert!(err.contains("run `of login` again"), "{err}");
        assert!(plane.state.exchanges.lock().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_completes_split_callback_request() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let plane = mock_browser_plane(Vec::new(), mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, _, ()) =
            drive_mock_browser_login(&plane.plane_url, state, |port, callback_state| async move {
                let request = format!(
                    "GET /callback?state={callback_state}&code=one-time-code HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n"
                );
                let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                for chunk in request.as_bytes().chunks(16) {
                    socket.write_all(chunk).await.unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                let mut response = Vec::new();
                socket.read_to_end(&mut response).await.unwrap();
                let response = String::from_utf8_lossy(&response);
                assert!(response.contains("200 OK"), "{response}");
            })
            .await;
        assert_eq!(login_result.unwrap(), MOCK_CLI_AUTH_TOKEN);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_rejects_oversized_callback_request_head() {
        let plane = mock_browser_plane(Vec::new(), mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, _, ()) =
            drive_mock_browser_login(&plane.plane_url, state, |port, callback_state| async move {
                let mut request = format!(
                    "GET /callback?state={callback_state}&code=one-time-code HTTP/1.1\r\nhost: 127.0.0.1\r\nx-pad: "
                );
                while request.len() <= 8192 {
                    request.push_str("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
                }
                request.push_str("\r\n\r\n");
                let response = send_raw_request(port, request.as_bytes()).await;
                assert!(
                    response.starts_with("HTTP/1.1 400 Bad Request"),
                    "oversized request head was not rejected: {response}"
                );
                let response = send_browser_callback(port, &callback_state).await;
                assert!(response.contains("200 OK"), "{response}");
            })
            .await;
        assert_eq!(login_result.unwrap(), MOCK_CLI_AUTH_TOKEN);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_rejects_malformed_callback_request() {
        let plane = mock_browser_plane(Vec::new(), mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, _, ()) =
            drive_mock_browser_login(&plane.plane_url, state, |port, callback_state| async move {
                let response = send_raw_request(port, b"GARBAGE\r\n\r\n").await;
                assert!(
                    response.starts_with("HTTP/1.1 400 Bad Request"),
                    "malformed request was not rejected: {response}"
                );
                let response = send_browser_callback(port, &callback_state).await;
                assert!(response.contains("200 OK"), "{response}");
            })
            .await;
        assert_eq!(login_result.unwrap(), MOCK_CLI_AUTH_TOKEN);
    }

    struct RedirectTarget {
        location: String,
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for RedirectTarget {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn redirect_target() -> RedirectTarget {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_hits = hits.clone();
        let server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                server_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 8192];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                    )
                    .await;
            }
        });
        RedirectTarget {
            location: format!("http://{addr}/redirected"),
            hits,
            server,
        }
    }

    struct RedirectRig {
        plane_url: String,
        target_hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        _target: RedirectTarget,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for RedirectRig {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn redirect_any(
        axum::extract::State((status, location)): axum::extract::State<(
            axum::http::StatusCode,
            String,
        )>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        let mut response = status.into_response();
        response.headers_mut().insert(
            axum::http::header::LOCATION,
            axum::http::HeaderValue::from_str(&location).unwrap(),
        );
        response
    }

    async fn redirect_rig(status: axum::http::StatusCode) -> RedirectRig {
        let target = redirect_target().await;
        let app = axum::Router::new()
            .fallback(redirect_any)
            .with_state((status, target.location.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        RedirectRig {
            plane_url: format!("http://{addr}"),
            target_hits: target.hits.clone(),
            _target: target,
            server,
        }
    }

    /// The plane exchange answers 307 elsewhere; login must fail and the
    /// credential-bearing POST must never be replayed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_rejects_exchange_redirect_without_replaying_body() {
        let target = redirect_target().await;
        let redirect = mock_json_response(
            axum::http::StatusCode::TEMPORARY_REDIRECT,
            serde_json::json!({"data": null}),
        )
        .with_header(axum::http::header::LOCATION, &target.location);
        let plane = mock_browser_plane(Vec::new(), redirect).await;
        let state = plane.state.clone();
        let (login_result, _) = complete_mock_browser_login(&plane.plane_url, state.clone()).await;
        let err = login_result.unwrap_err();
        assert!(err.contains("refusing to follow redirects"), "{err}");
        assert_eq!(state.exchanges.lock().unwrap().len(), 1);
        assert_eq!(
            target.hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "redirect target received the credential-bearing exchange"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_registration_rejects_redirect_without_replaying_body() {
        let rig = redirect_rig(axum::http::StatusCode::TEMPORARY_REDIRECT).await;
        let challenge = "A".repeat(43);
        let err = cli_auth_register(&rig.plane_url, &challenge, 49152, "of on test")
            .await
            .unwrap_err();
        let CliAuthRegisterError::Failure(message) = err else {
            panic!("registration redirect did not fail as a plain error: {err:?}");
        };
        assert!(
            message.contains("refusing to follow redirects"),
            "{message}"
        );
        assert_eq!(
            rig.target_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "redirect target received the registration"
        );
    }

    #[test]
    fn callback_pages_escape_and_mark_their_state() {
        let ok = callback_page_html(CallbackPage::Approved, "dash.example.com", "prod");
        assert!(ok.starts_with("<!doctype html>"));
        assert!(ok.contains("You're signed in"));
        assert!(ok.contains("<strong>dash.example.com</strong>"));
        assert!(ok.contains("<code>prod</code>"));
        assert!(ok.contains("prefers-color-scheme: light"));
        // Self-contained: no external stylesheets, scripts, images or fonts.
        for needle in ["<link", "<script", "src=", "@import", "url("] {
            assert!(!ok.contains(needle), "callback page references {needle}");
        }

        let hostile =
            callback_page_html(CallbackPage::Denied, "<script>alert(1)</script>", "a\"b'&");
        assert!(!hostile.contains("<script>alert"));
        assert!(hostile.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(hostile.contains("Sign-in denied"));

        let mismatch = callback_page_html(CallbackPage::Mismatch, "h", "p");
        assert!(mismatch.contains("Sign-in not completed"));
        assert!(mismatch.contains("class=\"icon err\""));
        assert!(html_escape("a\"b'&<>") == "a&quot;b&#39;&amp;&lt;&gt;");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plane_preflight_rejects_redirect_without_following_it() {
        let rig = redirect_rig(axum::http::StatusCode::PERMANENT_REDIRECT).await;
        let err = plane_preflight(&rig.plane_url).await.unwrap_err();
        assert!(err.contains("refusing to follow redirects"), "{err}");
        assert_eq!(
            rig.target_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "redirect target received the preflight request"
        );
    }
}
