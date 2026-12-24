//! Acceptance coverage for issue #1129: a plane client must pick up a
//! rewritten cell-token file on its next request without a process restart.

use axum::{extract::State, http::HeaderMap, response::IntoResponse, routing::get, Router};
use cell_controller::retry::RetryPlan;
use cell_controller::source::{DesiredSource, HttpDesiredSource};
use cell_controller::token::FileTokenProvider;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn one_attempt() -> RetryPlan {
    RetryPlan {
        max_attempts: 1,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(1),
        jitter_seed: 0,
    }
}

async fn desired_handler(
    State(seen): State<Arc<Mutex<Vec<String>>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    seen.lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(authorization);
    axum::Json(serde_json::json!({"ok": true}))
}

#[tokio::test]
async fn desired_fetch_uses_rewritten_token_without_restart() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("cell-token");
    std::fs::write(&token_path, "old-token\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let provider = FileTokenProvider::open(&token_path).unwrap();

    let seen = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/desired", get(desired_handler))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let url = format!("http://{addr}/desired");
    let source =
        HttpDesiredSource::new(&url, provider, Duration::from_secs(2), one_attempt()).unwrap();
    assert!(source.fetch().await.unwrap().is_some());

    // Direct rewrite (not only atomic rename) with the same token length:
    // the provider must still notice through the file fingerprint.
    std::fs::write(&token_path, "new-token\n").unwrap();
    assert!(source.fetch().await.unwrap().is_some());

    let seen = seen.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(
        seen.as_slice(),
        [
            "Bearer old-token".to_string(),
            "Bearer new-token".to_string(),
        ]
    );
}

#[tokio::test]
async fn unreadable_token_at_startup_exits_nonzero_with_clean_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing_token = dir.path().join("missing-token");
    let config_path = dir.path().join("cell-controller.toml");
    std::fs::write(
        &config_path,
        format!(
            concat!(
                "cell_id = \"c1\"\n",
                "control_plane_url = \"http://127.0.0.1:1\"\n",
                "allow_insecure_http = true\n",
                "token_file = \"{}\"\n",
                "trusted_keys = []\n",
            ),
            missing_token.display()
        ),
    )
    .unwrap();

    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_cell-controller"));
    command
        .arg(&config_path)
        .env_remove("RUST_LOG")
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(10), command.output())
        .await
        .expect("cell-controller startup did not exit within 10 seconds")
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("token_file unusable"),
        "stdout missing structured startup error: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("token_file unusable"),
        "stderr missing clean startup error: {stderr}"
    );
    assert!(
        !stderr.contains("panicked"),
        "startup failure must not panic: {stderr}"
    );
}
