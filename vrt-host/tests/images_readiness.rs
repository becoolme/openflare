mod common;
use common::*;
use std::time::Duration;
use vrt_host::{
    endpoint::WorkerEndpoint,
    state::TenantState,
    supervisor::{SupervisorCmd, TenantRuntime},
};

async fn image_socket_case(declared: bool, emitted: bool, correct_address: bool, ready: bool) {
    let mut fx = Fixture::new();
    let mut spec = fx.stub_spec("t-images", &["w1"], &[]);
    let mut config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&spec.config_path).unwrap()).unwrap();
    if emitted {
        config["sockets"]["sock-images-w1"] = serde_json::json!("tcp:127.0.0.1:0");
    }
    if declared {
        spec.images_endpoints.insert(
            "w1".into(),
            WorkerEndpoint::Tcp(
                if correct_address {
                    "127.0.0.1:0"
                } else {
                    "127.0.0.1:1"
                }
                .parse()
                .unwrap(),
            ),
        );
    }
    std::fs::write(&spec.config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let runtime = TenantRuntime::new("t-images");
    let handle = spawn(&runtime, spec);
    if ready {
        wait_state(&runtime, TenantState::Ready, Duration::from_secs(8)).await;
    } else {
        wait_for(
            || {
                runtime
                    .stats()
                    .launch_fails
                    .load(std::sync::atomic::Ordering::Relaxed)
                    > 0
                    || runtime
                        .stats()
                        .ready_timeouts
                        .load(std::sync::atomic::Ordering::Relaxed)
                        > 0
            },
            Duration::from_secs(8),
            "image readiness rejection",
        )
        .await;
        assert_ne!(runtime.state(), TenantState::Ready);
    }
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&runtime, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}
#[tokio::test]
async fn declared_images_socket_is_probed() {
    image_socket_case(true, true, true, true).await;
}
#[tokio::test]
async fn undeclared_images_socket_is_rejected() {
    image_socket_case(false, true, true, false).await;
}
#[tokio::test]
async fn missing_images_socket_is_not_ready() {
    image_socket_case(true, false, true, false).await;
}
#[tokio::test]
async fn mismatched_images_address_is_rejected() {
    image_socket_case(true, true, false, false).await;
}
