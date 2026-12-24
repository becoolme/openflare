//! The standby switch with real stub processes that lock a stand-in for
//! the Durable Object storage.

mod common;

use common::*;
use of_host::state::TenantState;
use of_host::supervisor::{SupervisorCmd, SupervisorDeps, TenantRuntime};
use std::time::Duration;

/// Re-assembles the last applied spec into a fresh generation dir, as
/// the real assembler does for every launch after a tenant's first.
#[derive(Default)]
struct FreshDirAssembler(std::sync::Mutex<Option<(of_host::spec::TenantLaunchSpec, u32)>>);

impl of_host::supervisor::TenantAssembler for FreshDirAssembler {
    fn assemble(
        &self,
        _tenant: &snapshot_protocol::compute_desired::TenantDesired,
        _revision: u64,
        _generation: u64,
    ) -> Result<of_host::spec::TenantLaunchSpec, of_host::assemble::AssembleError> {
        let mut last = self.0.lock().unwrap();
        let (spec, n) = last.as_mut().expect("a spec was applied");
        *n += 1;
        let mut fresh = spec.clone();
        let name = spec.work_dir.file_name().unwrap().to_str().unwrap();
        fresh.work_dir = spec.work_dir.with_file_name(format!("{name}-{n}"));
        mkdir700(&fresh.work_dir);
        fresh.config_path = fresh.work_dir.join("config.capnp");
        std::fs::write(
            &fresh.config_path,
            serde_json::json!({"sockets": {"sock-w1": "tcp:127.0.0.1:0"}}).to_string(),
        )
        .unwrap();
        Ok(fresh)
    }

    fn params_fingerprint(&self) -> Result<String, of_host::assemble::AssembleError> {
        Ok("stub".to_string())
    }
}

/// `doStandbySwitch` end to end: the new process waits beside the old
/// one, opens the storage only after that one is gone, and a process
/// that fails at the activation is replaced by a cold launch. No two
/// processes ever hold the storage at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standby_switch_never_has_two_storage_holders() {
    init_logs();
    for (activate, opened) in [
        ("answer", vec!["cold", "standby"]),
        ("exit", vec!["cold", "standby", "cold"]),
        ("silent", vec!["cold", "standby", "cold"]),
    ] {
        let mut fx = Fixture::new();
        let do_dir = fx.dir.path().join("do").join("t1");
        std::fs::create_dir_all(&do_dir).unwrap();
        let log = fx.dir.path().join("storage.log");
        let log_env = log.to_str().unwrap().to_string();
        let storage = Some(of_host::spec::DoStorageSpec {
            tenant_dir: do_dir.clone(),
            worker_classes: std::collections::BTreeMap::from([(
                "w1".to_string(),
                vec!["a".repeat(64)],
            )]),
            transfer_sources: std::collections::BTreeMap::new(),
        });
        // The old process outlives SIGTERM, so a new one that did not
        // wait for its exit would meet it at the storage.
        let mut spec_a = fx.stub_spec(
            "t1",
            &["w1"],
            &[
                ("OF_STUB_IGNORE_SIGTERM", "1"),
                ("OF_STUB_STORAGE_LOG", &log_env),
            ],
        );
        spec_a.do_storage = storage.clone();
        let runtime = TenantRuntime::new("t1");
        let mut params = test_params();
        params.do_standby = true;
        params.ready_timeout = Duration::from_millis(1_500);
        let assembler = std::sync::Arc::new(FreshDirAssembler::default());
        let handle = of_host::supervisor::spawn_supervisor(
            runtime.clone(),
            spec_a,
            SupervisorDeps {
                assembler: Some(assembler.clone()),
                ..SupervisorDeps::default()
            },
            params,
        );
        wait_state(&runtime, TenantState::Ready, Duration::from_secs(8)).await;

        let mut spec_b = fx.stub_spec(
            "t1",
            &["w1"],
            &[
                ("OF_STUB_STORAGE_LOG", &log_env),
                ("OF_STUB_ACTIVATE", activate),
            ],
        );
        spec_b.do_storage = storage;
        spec_b.relaunch = Some(of_host::spec::RelaunchCtx {
            tenant: tenant("t1", vec![worker("w1", "a.test", "d1")]),
            revision: 2,
        });
        // Only an assembled config (by its name) is warmed.
        let config = spec_b.work_dir.join("config.capnp");
        std::fs::rename(&spec_b.config_path, &config).unwrap();
        spec_b.config_path = config;
        *assembler.0.lock().unwrap() = Some((spec_b.clone(), 0));
        let digest_b = spec_b.config_digest.clone();
        handle.send(SupervisorCmd::Apply(Box::new(spec_b))).await;
        wait_for(
            || runtime.serving_digest().as_deref() == Some(digest_b.as_str()),
            Duration::from_secs(15),
            "new generation serving",
        )
        .await;
        let lines = std::fs::read_to_string(&log).unwrap();
        let how: Vec<&str> = lines
            .lines()
            .map(|l| l.split(' ').next().unwrap())
            .collect();
        assert_eq!(how, opened, "activation: {activate}\n{lines}");
        handle.send(SupervisorCmd::Stop).await;
        wait_state(&runtime, TenantState::Stopped, Duration::from_secs(8)).await;
        handle.join().await;
    }
}
