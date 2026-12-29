//! workerd launch-argv derivation shared by every config-loading path.
//!
//! A rendered config may carry `$experimental`-gated surfaces — the
//! `service_binding_extra_handlers` flag on `facade-qconsumer-*` /
//! `facade-cron-*`, `workerLoader` bindings, `localDisk` DO storage,
//! and any system compat flag the vendored snapshot marks
//! `$experimental`. workerd refuses to load such a config unless
//! `--experimental` is on the command line, so every caller that
//! renders the same tenant must derive the same argv.
//!
//! Before this module existed the derivation was duplicated in
//! `of-host::assemble` (the serve path) and `of-local`'s deploy
//! preflight; the cron case was added to the former only, so the
//! preflight refused every cron deployment with
//! `The compatibility flag service_binding_extra_handlers is
//! experimental ... you must pass --experimental`. The predicate now
//! has exactly one implementation.

use snapshot_protocol::compute_desired::{BindingDesired, TenantDesired};

use crate::capnp::{SystemBinding, SystemWorkerRef};

/// Tenant launch-shape facts that force `$experimental` workerd
/// surfaces. Derived from the desired snapshot, never from rendered
/// text, so callers cannot disagree about the same tenant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExperimentalNeeds {
    /// Any worker declares `[[queues.consumers]]` — emits
    /// `facade-qconsumer-*` carrying `service_binding_extra_handlers`.
    pub queue_consumers: bool,
    /// Any worker declares DO classes or workflows — `localDisk` DO
    /// storage is `$experimental` in workerd.
    pub durable_objects_or_workflows: bool,
    /// Any active worker materializes `facade-cron-*` carrying
    /// `service_binding_extra_handlers` (`Fetcher.scheduled()`). Facades
    /// are unconditional so manual ad hoc triggers can run before the
    /// first configured schedule exists.
    pub crons: bool,
    /// Any worker binds a `workerLoader` — the binding is
    /// `$experimental`-gated upstream.
    pub worker_loaders: bool,
    /// Any worker binds an `analyticsEngine` — `experimental_feature(
    /// "AnalyticsEngine")` in workerd's bindings.
    pub analytics_engine: bool,
}

impl ExperimentalNeeds {
    /// Scan the tenant's desired state for `$experimental` surfaces.
    pub fn of_tenant(tenant: &TenantDesired) -> Self {
        Self {
            queue_consumers: tenant.workers.iter().any(|w| !w.queue_consumers.is_empty()),
            durable_objects_or_workflows: tenant
                .workers
                .iter()
                .any(|w| !w.durable_object_classes.is_empty() || !w.workflows.is_empty()),
            crons: !tenant.workers.is_empty(),
            worker_loaders: tenant.workers.iter().any(|w| {
                w.bindings
                    .iter()
                    .any(|b| matches!(b, BindingDesired::WorkerLoader(_)))
            }),
            analytics_engine: tenant.workers.iter().any(|w| {
                w.bindings
                    .iter()
                    .any(|b| matches!(b, BindingDesired::AnalyticsEngine(_)))
            }),
        }
    }

    /// Scan the manifest's system workers for `$experimental` surfaces —
    /// `facade-kitesurf`'s LOADER is a `workerLoader` binding, and
    /// manifest bindings never appear in the tenant desired snapshot the
    /// [`Self::of_tenant`] scan reads.
    pub fn of_system_workers(workers: &[SystemWorkerRef]) -> Self {
        Self {
            worker_loaders: workers.iter().any(|w| {
                w.bindings
                    .iter()
                    .any(|b| matches!(b, SystemBinding::WorkerLoader { .. }))
            }),
            ..Self::default()
        }
    }
}

/// Extra workerd argv required by `needs` plus the host's system
/// compat flags. The literal `experimental` catch-all is deliberately
/// NOT derived — it stays an operator opt-in (the host config gate in
/// `of-host::assemble` refuses a config that carries it without the
/// arg), while every `$experimental` surface this module knows about
/// forces `--experimental` on its own.
pub fn experimental_extra_args(
    system_compat_flags: &[String],
    needs: ExperimentalNeeds,
) -> Vec<String> {
    let needs = needs.queue_consumers
        || needs.durable_objects_or_workflows
        || needs.crons
        || needs.worker_loaders
        || needs.analytics_engine
        || system_compat_flags
            .iter()
            .any(|f| f != "experimental" && crate::is_experimental_compat_flag(f));
    if needs {
        vec!["--experimental".to_string()]
    } else {
        Vec::new()
    }
}

/// [`experimental_extra_args`] for a whole tenant — the form every
/// production launch/deploy path uses.
pub fn tenant_experimental_extra_args(
    system_compat_flags: &[String],
    tenant: &TenantDesired,
) -> Vec<String> {
    experimental_extra_args(system_compat_flags, ExperimentalNeeds::of_tenant(tenant))
}

/// [`experimental_extra_args`] for a tenant plus the manifest's system
/// workers — the form every capnp-render path (serve assemble, deploy
/// preflight) uses. System workers ride every tenant generation, so
/// their `$experimental` surfaces (`facade-kitesurf`'s LOADER today)
/// bound every launch; [`tenant_experimental_extra_args`] alone misses
/// them because manifest bindings live outside the desired snapshot.
pub fn runtime_experimental_extra_args(
    system_compat_flags: &[String],
    tenant: &TenantDesired,
    system_workers: &[SystemWorkerRef],
) -> Vec<String> {
    let mut needs = ExperimentalNeeds::of_tenant(tenant);
    let sys = ExperimentalNeeds::of_system_workers(system_workers);
    needs.queue_consumers |= sys.queue_consumers;
    needs.durable_objects_or_workflows |= sys.durable_objects_or_workflows;
    needs.crons |= sys.crons;
    needs.worker_loaders |= sys.worker_loaders;
    needs.analytics_engine |= sys.analytics_engine;
    experimental_extra_args(system_compat_flags, needs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use snapshot_protocol::compute_desired::{
        CronDesired, QueueConsumerDesired, VersionDesired, WorkerDesired, WorkerLoaderBinding,
        WorkerQuotas,
    };

    fn tenant(workers: Vec<WorkerDesired>) -> TenantDesired {
        TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: "t1".into(),
            workers,
            flagship_apps: Vec::new(),
        }
    }

    /// Minimal worker carrying no `$experimental` surface.
    fn worker() -> WorkerDesired {
        WorkerDesired {
            network_id: None,
            tcp_routes: Vec::new(),
            cache: None,
            worker_id: "w_0123456789abcdef".into(),
            name: "w1".into(),
            active_version: VersionDesired {
                version_id: "v1".into(),
                artifact_digest: "0".repeat(64),
                compatibility_date: "2024-09-25".into(),
                compatibility_flags: Vec::new(),
                tag: String::new(),
                created_at: String::new(),
            },
            bindings: Vec::new(),
            routes: Vec::new(),
            crons: Vec::new(),
            queue_consumers: Vec::new(),
            durable_object_classes: Vec::new(),
            containers: Vec::new(),
            workflows: Vec::new(),
            tail_consumers: Vec::new(),
            observability: None,
            streaming_tail_consumers: Vec::new(),
            preview: None,
            quotas: WorkerQuotas::platform_default(),
            traffic_split: Vec::new(),
            placement_generation: 0,
        }
    }

    #[test]
    fn active_worker_needs_experimental_even_without_triggers() {
        // Every active worker now carries the loopback cron facade so
        // manual ad hoc runs are deliverable before the first configured
        // schedule. That facade uses service_binding_extra_handlers, so
        // even an otherwise plain tenant needs workerd --experimental.
        let args = tenant_experimental_extra_args(&[], &tenant(vec![worker()]));
        assert_eq!(args, vec!["--experimental".to_string()]);
    }

    #[test]
    fn empty_tenant_needs_no_experimental_arg() {
        assert!(tenant_experimental_extra_args(&[], &tenant(Vec::new())).is_empty());
    }

    #[test]
    fn cron_only_tenant_derives_experimental_arg() {
        // The conformance `cron-basic` shape: one cron-carrying worker,
        // no DO / queues / loaders. Its rendered `facade-cron-*` service
        // carries `service_binding_extra_handlers`, so the deploy
        // preflight must launch workerd with `--experimental`.
        let mut w = worker();
        w.crons = vec![CronDesired {
            schedule_id: "c1".into(),
            expression: "* * * * *".into(),
        }];
        let args = tenant_experimental_extra_args(&[], &tenant(vec![w]));
        assert_eq!(args, vec!["--experimental".to_string()]);
    }

    #[test]
    fn worker_loader_only_tenant_derives_experimental_arg() {
        let mut w = worker();
        w.bindings = vec![BindingDesired::WorkerLoader(WorkerLoaderBinding {
            name: "LOADER".into(),
        })];
        let args = tenant_experimental_extra_args(&[], &tenant(vec![w]));
        assert_eq!(args, vec!["--experimental".to_string()]);
    }

    #[test]
    fn analytics_engine_tenant_derives_experimental_arg() {
        // `analyticsEngine` is `$experimental`-gated upstream too
        // (`experimental_feature("AnalyticsEngine")` in bindings) — a
        // tenant declaring `[[analytics_engine_datasets]]` must get
        // `--experimental` in argv or workerd refuses the config.
        let mut w = worker();
        w.bindings = vec![BindingDesired::AnalyticsEngine(
            snapshot_protocol::compute_desired::AnalyticsEngineBinding {
                name: "AE".into(),
                dataset: "weather".into(),
            },
        )];
        let args = tenant_experimental_extra_args(&[], &tenant(vec![w]));
        assert_eq!(args, vec!["--experimental".to_string()]);
    }

    #[test]
    fn queue_consumer_tenant_derives_experimental_arg() {
        let mut w = worker();
        w.queue_consumers = vec![QueueConsumerDesired {
            queue_id: "q0123456789abcdefghijklmn".into(),
            queue_name: "q1".into(),
            dead_letter_queue_id: None,
            max_batch_size: None,
            max_batch_timeout_secs: None,
            max_retries: None,
            retry_delay_secs: None,
            max_concurrency: None,
        }];
        let args = tenant_experimental_extra_args(&[], &tenant(vec![w]));
        assert_eq!(args, vec!["--experimental".to_string()]);
    }

    /// Minimal system worker — the facade-kitesurf LOADER shape drives
    /// the only `$experimental` surface the manifest knows today.
    fn system_worker(bindings: Vec<crate::capnp::SystemBinding>) -> SystemWorkerRef {
        SystemWorkerRef {
            service_name: "facade-x".into(),
            main_module: "m.js".into(),
            modules: vec![crate::capnp::SystemModuleRef {
                name: "m.js".into(),
                digest: "0".repeat(64),
                module_type: crate::manifest::ModuleType::EsModule,
            }],
            needs_binding_backend: false,
            compatibility_flags: Vec::new(),
            compatibility_date: None,
            bindings,
            outbound: crate::capnp::SystemOutbound::Deny,
            cpu_ms: 0,
            memory_mb: 0,
            sub_requests: 0,
        }
    }

    #[test]
    fn system_worker_loader_derives_experimental_arg() {
        // facade-kitesurf's LOADER binding lives in the manifest — the
        // tenant-level scan never sees it, so without the system scan
        // every generation would lose `--experimental` and workerd
        // would refuse to load the facade.
        let w = system_worker(vec![crate::capnp::SystemBinding::WorkerLoader {
            name: "LOADER".into(),
            max_workers: 32,
        }]);
        let args = runtime_experimental_extra_args(&[], &tenant(vec![worker()]), &[w]);
        assert_eq!(args, vec!["--experimental".to_string()]);
    }

    #[test]
    fn plain_system_workers_add_no_experimental_arg_beyond_cron_facade() {
        let w = system_worker(vec![crate::capnp::SystemBinding::Text {
            name: "V".into(),
            value: "x".into(),
        }]);
        // The active tenant worker contributes the unconditional cron
        // facade's one `--experimental`; a plain system worker adds none.
        assert_eq!(
            runtime_experimental_extra_args(&[], &tenant(vec![worker()]), &[w]),
            vec!["--experimental".to_string()]
        );
    }

    #[test]
    fn experimental_system_flag_derives_arg_but_literal_experimental_does_not() {
        // Use an empty tenant so this test isolates SYSTEM-FLAG
        // derivation from the per-active-worker cron-facade baseline.
        let t = tenant(Vec::new());
        // A system flag the snapshot marks `$experimental` forces the
        // arg even for an otherwise plain tenant.
        let flags = vec!["service_binding_extra_handlers".to_string()];
        assert_eq!(tenant_experimental_extra_args(&flags, &t).len(), 1);
        // The `experimental` catch-all is the operator's opt-in — it is
        // never derived automatically (of-host refuses a config that
        // carries it without the arg).
        assert!(tenant_experimental_extra_args(&["experimental".to_string()], &t).is_empty());
    }
}
