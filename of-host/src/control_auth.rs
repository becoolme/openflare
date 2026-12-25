//! Bearer-token gate for the loopback control listener.
//!
//! The control listener (`controlListen`) is bound to loopback only, but
//! loopback is shared by every process in the host's network namespace.
//! This module adds an explicit credential on top of that: every route
//! merged into the control router requires
//! `Authorization: Bearer <token>`, except a short allowlist of paths
//! that are either read-only probes or are called by workerd itself
//! (which cannot hold the token):
//!
//! - `/healthz`, `/readyz`, `/metrics` — liveness/readiness probes and
//!   metrics scraping;
//! - `/v1/logs/ingest` — the `of-logsink` external service;
//! - `/core/workflow-storage[/...]` — the `of-wfdel` external service;
//! - `/internal/...` — cache purge / traffic collection, which already
//!   carry their own dedicated tokens.
//!
//! Anything else — including routes added later — is denied unless the
//! token matches (default deny).
//!
//! The token lives in a `0600` file named [`TOKEN_FILE_NAME`] in the
//! directory of `[desired] path` (the pod-delivery directory shared with
//! the cell-controller, which already requires it to be `0700` and owned
//! by the runtime uid). [`load_or_create`] reuses an existing valid file
//! and otherwise writes a fresh random one atomically, so upgrades need
//! no manual provisioning: in-repo clients (cell-controller, the `of`
//! CLI) read the same file.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};

/// File name of the control token inside the pod-delivery directory.
pub const TOKEN_FILE_NAME: &str = "control-token";

/// Upper bound on an accepted token file (bytes, before trimming).
const MAX_TOKEN_BYTES: u64 = 512;

/// Where the control token for a host with `[desired] path =
/// desired_path` lives: the same directory, file [`TOKEN_FILE_NAME`].
pub fn token_path(desired_path: &Path) -> PathBuf {
    match desired_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(TOKEN_FILE_NAME),
        _ => PathBuf::from(TOKEN_FILE_NAME),
    }
}

/// A token is accepted when it is non-empty, bounded, and visible ASCII
/// (so it can travel in an HTTP header unchanged).
fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= 256 && token.bytes().all(|b| b.is_ascii_graphic())
}

/// Read an existing token file. `None` when it is missing, unreadable,
/// oversized, malformed, or readable by group/other (it is then
/// regenerated with owner-only permissions).
fn read_existing(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_TOKEN_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return None;
        }
    }
    let raw = std::fs::read_to_string(path).ok()?;
    let token = raw.trim();
    valid_token(token).then(|| token.to_string())
}

/// 64 hex characters from two v4 UUIDs (OS randomness, 244 random bits).
fn generate() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Reuse the token at `path` when valid, otherwise write a fresh one
/// (`0600`, atomic rename). A write failure is returned to the caller,
/// which should still gate the listener with an in-memory token so the
/// admin routes stay closed rather than open.
pub fn load_or_create(path: &Path) -> std::io::Result<String> {
    if let Some(token) = read_existing(path) {
        return Ok(token);
    }
    let token = generate();
    // The delivery dir normally exists already (pod channel / `of init`);
    // if of-host starts first, create it owner-only like those do.
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if !dir.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(dir)?;
        }
    }
    of_securefs::atomic_write(path, format!("{token}\n").as_bytes(), 0o600)?;
    Ok(token)
}

/// Like [`load_or_create`], but never fails: when the file cannot be
/// written a process-local random token is used instead (logged without
/// the value), which keeps every non-exempt route denied.
pub fn load_or_ephemeral(path: &Path) -> String {
    match load_or_create(path) {
        Ok(token) => token,
        Err(e) => {
            tracing::error!(
                path = %path.display(),
                error = %e,
                "control token file could not be written; control admin routes stay closed"
            );
            generate()
        }
    }
}

/// Paths reachable without the bearer token (see module docs).
pub fn is_exempt(path: &str) -> bool {
    matches!(
        path,
        "/healthz" | "/readyz" | "/metrics" | "/v1/logs/ingest"
    ) || path == "/core/workflow-storage"
        || path.starts_with("/core/workflow-storage/")
        || path.starts_with("/internal/")
}

/// Constant-time comparison (length is not secret).
fn token_eq(want: &str, got: &str) -> bool {
    if want.len() != got.len() {
        return false;
    }
    want.bytes()
        .zip(got.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn bearer(req: &Request) -> Option<&str> {
    let value = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

async fn require_token(State(token): State<Arc<str>>, req: Request, next: Next) -> Response {
    if is_exempt(req.uri().path()) {
        return next.run(req).await;
    }
    let authorized = bearer(&req).is_some_and(|got| token_eq(&token, got));
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(serde_json::json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    next.run(req).await
}

/// Wrap the fully merged control router with the bearer gate. Apply
/// this after every `merge` so all routes are covered.
pub fn layer(router: Router, token: &str) -> Router {
    let state: Arc<str> = Arc::from(token);
    router.layer(axum::middleware::from_fn_with_state(state, require_token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::routing::{get, post};
    use tower::ServiceExt;

    fn app() -> Router {
        let inner = Router::new()
            .route("/healthz", get(|| async { "ok" }))
            .route("/readyz", get(|| async { "ok" }))
            .route("/metrics", get(|| async { "m" }))
            .route("/v1/logs/ingest", post(|| async { "ingest" }))
            .route("/core/workflow-storage/{uk}", post(|| async { "wf" }))
            .route("/internal/cache/purge", post(|| async { "purge" }))
            .route("/v1/do/failover-fence", post(|| async { "fence" }))
            .route("/v1/do/export", post(|| async { "export" }))
            .route("/v1/logs/drain", post(|| async { "drain" }));
        layer(inner, "s3cret-token")
    }

    async fn status(method: &str, path: &str, auth: Option<&str>) -> StatusCode {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(a) = auth {
            req = req.header(header::AUTHORIZATION, a);
        }
        app()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn admin_routes_reject_missing_token() {
        for path in ["/v1/do/failover-fence", "/v1/do/export", "/v1/logs/drain"] {
            assert_eq!(
                status("POST", path, None).await,
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn admin_routes_reject_wrong_token() {
        for auth in [
            "Bearer wrong",
            "Bearer s3cret-tokeX",
            "Bearer s3cret-token-longer",
            "Basic s3cret-token",
            "s3cret-token",
            "Bearer ",
        ] {
            assert_eq!(
                status("POST", "/v1/do/failover-fence", Some(auth)).await,
                StatusCode::UNAUTHORIZED,
                "{auth}"
            );
        }
    }

    #[tokio::test]
    async fn admin_routes_accept_matching_token() {
        for path in ["/v1/do/failover-fence", "/v1/do/export", "/v1/logs/drain"] {
            assert_eq!(
                status("POST", path, Some("Bearer s3cret-token")).await,
                StatusCode::OK,
                "{path}"
            );
        }
        assert_eq!(
            status("POST", "/v1/logs/drain", Some("bearer s3cret-token")).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn exempt_routes_pass_without_token() {
        for (method, path) in [
            ("GET", "/healthz"),
            ("GET", "/readyz"),
            ("GET", "/metrics"),
            ("POST", "/v1/logs/ingest"),
            ("POST", "/core/workflow-storage/abc"),
            ("POST", "/internal/cache/purge"),
        ] {
            assert_eq!(status(method, path, None).await, StatusCode::OK, "{path}");
        }
    }

    #[test]
    fn exempt_list_is_exact() {
        assert!(!is_exempt("/healthz/x"));
        assert!(!is_exempt("/v1/logs/ingestx"));
        assert!(!is_exempt("/core/workflow-storagex"));
        assert!(!is_exempt("/v1/do/export"));
        assert!(!is_exempt("/"));
    }

    #[test]
    fn token_path_is_beside_desired_envelope() {
        assert_eq!(
            token_path(Path::new("/run/of/pod-delivery/envelope.json")),
            PathBuf::from("/run/of/pod-delivery/control-token")
        );
        assert_eq!(
            token_path(Path::new("envelope.json")),
            PathBuf::from("control-token")
        );
    }

    #[test]
    fn load_or_create_generates_then_reuses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(TOKEN_FILE_NAME);
        let first = load_or_create(&path).unwrap();
        assert_eq!(first.len(), 64);
        assert!(valid_token(&first));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(load_or_create(&path).unwrap(), first);
    }

    #[cfg(unix)]
    #[test]
    fn load_or_create_makes_missing_dir_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery").join(TOKEN_FILE_NAME);
        let token = load_or_create(&path).unwrap();
        assert!(valid_token(&token));
        let mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn load_or_create_replaces_loose_or_invalid_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(TOKEN_FILE_NAME);

        std::fs::write(&path, "readable-by-others\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let replaced = load_or_create(&path).unwrap();
        assert_ne!(replaced, "readable-by-others");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        std::fs::write(&path, "   \n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let regenerated = load_or_create(&path).unwrap();
        assert!(valid_token(&regenerated));
    }
}
