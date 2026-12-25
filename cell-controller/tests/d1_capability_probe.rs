//! The production capability probe consumes the signed of-sql internal route:
//! a current endpoint yields only the opaque store fingerprint, while an older
//! endpoint without the route is fail-closed.

use cell_controller::d1capabilities::D1CapabilityProbe;
use cell_controller::d1ops::D1SqlConfig;

fn write_secret(dir: &tempfile::TempDir) -> String {
    let path = dir.path().join("d1.secret");
    of_securefs::atomic_write(&path, b"d1ops-test-secret-0123456789abcdef-Q7", 0o600).unwrap();
    path.to_string_lossy().into_owned()
}

fn probe_at(endpoint: &str, secret_file: String) -> D1CapabilityProbe {
    D1CapabilityProbe::new(&D1SqlConfig {
        endpoint: endpoint.into(),
        auth_secret_file: secret_file,
        timeout_secs: 2,
        promote_endpoint: None,
        auto_failover: Vec::new(),
    })
    .unwrap()
}

async fn serve(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn probe_reads_the_signed_of_sql_capability_route() {
    let tmp = tempfile::tempdir().unwrap();
    let secret_file = write_secret(&tmp);
    let root = tmp.path().join("writer");
    let app_state = of_sql::wire::AppState::new(root.clone(), [7u8; 32]);
    let auth = of_sql::service::ServiceAuth::new(b"d1ops-test-secret-0123456789abcdef-Q7".to_vec());
    let store = "ab".repeat(32);
    let app = of_sql::takeover_http::router(app_state, auth, root, Some(store.clone()));
    let endpoint = serve(app).await;

    let capabilities = probe_at(&endpoint, secret_file).probe().await.unwrap();
    assert!(
        !capabilities.takeover,
        "no persister is installed in this fixture"
    );
    assert_eq!(capabilities.store.as_deref(), Some(store.as_str()));
}

#[tokio::test]
async fn probe_fails_closed_when_the_endpoint_is_a_pre_takeover_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let secret_file = write_secret(&tmp);
    let app = axum::Router::new().route(
        "/healthz",
        axum::routing::get(|| async { axum::Json(serde_json::json!({"ok": true})) }),
    );
    let endpoint = serve(app).await;

    let err = probe_at(&endpoint, secret_file)
        .probe()
        .await
        .expect_err("an endpoint without the capability route is not takeover-capable");
    assert!(
        err.contains("capability route missing"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn probe_bounds_a_stalled_response_body() {
    use futures::StreamExt;

    let tmp = tempfile::tempdir().unwrap();
    let secret_file = write_secret(&tmp);
    let app = axum::Router::new().route(
        "/internal/d1/capabilities",
        axum::routing::get(|| async {
            let first = futures::stream::once(async {
                Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from_static(b"{\"d1Takeover\":"))
            });
            let never_finishes = futures::stream::pending::<Result<bytes::Bytes, std::io::Error>>();
            axum::body::Body::from_stream(first.chain(never_finishes))
        }),
    );
    let endpoint = serve(app).await;

    let started = std::time::Instant::now();
    let err = probe_at(&endpoint, secret_file)
        .probe()
        .await
        .expect_err("a response body that never finishes must fail closed");
    assert!(
        err.contains("timeout") || err.contains("transport") || err.contains("read body"),
        "unexpected error: {err}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "probe stayed blocked on the stalled body"
    );
}

#[test]
fn probe_init_matches_the_executor_config_fail_closed_surface() {
    let tmp = tempfile::tempdir().unwrap();
    let secret_file = write_secret(&tmp);
    for (promote_endpoint, auto_failover, expected) in [
        (
            Some("https://example.com".to_string()),
            Vec::new(),
            "d1sql.promote_endpoint",
        ),
        (
            None,
            vec![cell_controller::d1_auto::AutoFailoverConfig {
                database_id: "not-a-database-id".into(),
                writer_probe: "http://localhost:18702".into(),
                writer_addr: "http://localhost:18703".into(),
                promote_endpoint: "http://localhost:18704".into(),
                failure_threshold: 1,
                cooldown_secs: 30,
                probe_interval_secs: 2,
            }],
            "d1sql.auto_failover.database_id",
        ),
    ] {
        let err = cell_controller::d1capabilities::D1CapabilityProbe::new(
            &cell_controller::d1ops::D1SqlConfig {
                endpoint: "http://localhost:18701".into(),
                auth_secret_file: secret_file.clone(),
                timeout_secs: 2,
                promote_endpoint,
                auto_failover,
            },
        )
        .err()
        .expect("config that disables the shared D1 op executor must not probe as capable");
        assert!(err.contains(expected), "unexpected error: {err}");
    }
}
