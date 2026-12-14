//! T13/M5: `ListenerSet::reconcile` — tenant-set diff binds new
//! listeners, drains removed ones, isolates per-tenant bind failures.
//! Spawn is injected so tests drive real TcpListeners.

use of_provider::listeners::{partition_registered, ListenerSet, TenantUids};
use std::collections::HashSet;
use std::io;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Spawn a trivial axum service on a bound TcpListener.
fn tcp_spawn(
    bound: Arc<Mutex<HashSet<String>>>,
) -> impl Fn(&str) -> io::Result<(watch::Sender<bool>, JoinHandle<io::Result<()>>)> {
    move |tenant: &str| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let (tx, mut rx) = watch::channel(false);
        let tenant = tenant.to_string();
        let bound = bound.clone();
        bound.lock().unwrap().insert(tenant.clone());
        let task = tokio::spawn(async move {
            let listener = TcpListener::from_std(listener)?;
            let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
            axum::serve(listener, app.into_make_service())
                .with_graceful_shutdown(async move {
                    let _ = rx.changed().await;
                })
                .await
        });
        Ok((tx, task))
    }
}

fn ids(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[tokio::test]
async fn reconcile_adds_and_removes_tenants() {
    let bound = Arc::new(Mutex::new(HashSet::new()));
    let mut set = ListenerSet::new();
    let cleaned = Arc::new(Mutex::new(Vec::<String>::new()));
    let cl = cleaned.clone();

    let (added, removed, failed) =
        set.reconcile(&ids(&["t1", "t2"]), tcp_spawn(bound.clone()), |t| {
            cl.lock().unwrap().push(t.to_string())
        });
    assert_eq!(added, ids(&["t1", "t2"]));
    assert!(removed.is_empty() && failed.is_empty());
    assert_eq!(set.tenants().len(), 2);

    // Diff: t2 removed, t3 added — t1 untouched.
    let cl = cleaned.clone();
    let (added, removed, failed) =
        set.reconcile(&ids(&["t1", "t3"]), tcp_spawn(bound.clone()), move |t| {
            cl.lock().unwrap().push(t.to_string())
        });
    assert_eq!(added, ids(&["t3"]));
    assert_eq!(removed, ids(&["t2"]));
    assert!(failed.is_empty());
    assert_eq!(set.tenants().len(), 2);
    assert_eq!(*cleaned.lock().unwrap(), vec!["t2".to_string()]);
    // The removed tenant's task drained and ended.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(set.draining_count(), 0);
}

#[tokio::test]
async fn reconcile_respawns_a_listener_whose_task_finished() {
    let mut set = ListenerSet::new();
    let spawns = Arc::new(Mutex::new(0usize));
    let spawn = {
        let spawns = spawns.clone();
        move |_tenant: &str| {
            let n = {
                let mut spawns = spawns.lock().unwrap();
                *spawns += 1;
                *spawns
            };
            let (tx, mut rx) = watch::channel(false);
            let task = tokio::spawn(async move {
                if n == 1 {
                    // A listener error/panic path ends the serve task
                    // while the tenant remains desired.
                    return Ok(());
                }
                let _ = rx.changed().await;
                Ok(())
            });
            Ok((tx, task))
        }
    };

    let (added, _, failed) = set.reconcile(&ids(&["t-live"]), &spawn, |_| {});
    assert_eq!(added, ids(&["t-live"]));
    assert!(failed.is_empty());
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let (added, removed, failed) = set.reconcile(&ids(&["t-live"]), &spawn, |_| {});
    assert_eq!(added, ids(&["t-live"]));
    assert!(removed.is_empty() && failed.is_empty());
    assert_eq!(*spawns.lock().unwrap(), 2, "the dead listener was replaced");
    assert_eq!(set.tenants(), ids(&["t-live"]));
    set.shutdown_all().await;
}

#[tokio::test]
async fn reconcile_cleans_a_finished_listener_that_is_no_longer_wanted() {
    let mut set = ListenerSet::new();
    let spawn = |_tenant: &str| {
        let (tx, _rx) = watch::channel(false);
        let task = tokio::spawn(async move { Ok(()) });
        Ok((tx, task))
    };
    let (added, _, failed) = set.reconcile(&ids(&["t-dead"]), &spawn, |_| {});
    assert_eq!(added, ids(&["t-dead"]));
    assert!(failed.is_empty());
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let cleaned = Arc::new(Mutex::new(Vec::<String>::new()));
    let cl = cleaned.clone();
    let (added, removed, failed) = set.reconcile(&ids(&[]), &spawn, move |t| {
        cl.lock().unwrap().push(t.to_string());
    });
    assert!(added.is_empty() && failed.is_empty());
    assert_eq!(removed, ids(&["t-dead"]));
    assert_eq!(*cleaned.lock().unwrap(), vec!["t-dead".to_string()]);
}

#[tokio::test]
async fn reconcile_isolates_bind_failures() {
    let bound = Arc::new(Mutex::new(HashSet::new()));
    let mut set = ListenerSet::new();
    // Bind t-fail's port first so its spawn errors out.
    let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let blocked_port = blocker.local_addr().unwrap().port();
    let spawn = move |tenant: &str| {
        if tenant == "t-fail" {
            // Simulate a bind failure (port held by us).
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("port {blocked_port} held"),
            ));
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let (tx, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let listener = TcpListener::from_std(listener)?;
            axum::serve(
                listener,
                axum::Router::new()
                    .route("/", axum::routing::get(|| async { "ok" }))
                    .into_make_service(),
            )
            .with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            })
            .await
        });
        bound.lock().unwrap().insert(tenant.to_string());
        Ok((tx, task))
    };
    let (added, _removed, failed) = set.reconcile(&ids(&["t-ok", "t-fail"]), spawn, |_| {});
    assert_eq!(added, ids(&["t-ok"]));
    assert_eq!(failed, ids(&["t-fail"]));
    // Healthy tenant unaffected by its sibling's bind failure.
    assert_eq!(set.tenants(), ids(&["t-ok"]));
    drop(blocker);
    set.shutdown_all().await;
}

// ------------------------------------------------------------------
// Isolation: only tenants the host has registered a uid for are bound;
// colliding tenant ids each get their own uid from the registry.
// ------------------------------------------------------------------

/// Brute-force a real colliding pair inside a production-sized span.
fn colliding_pair(base: u32, span: u32) -> (String, String) {
    let mut seen = std::collections::HashMap::new();
    for i in 0..(span as u64 * 4) {
        let t = format!("tenant-{i}");
        let uid = of_securefs::tenant_uid(base, span, &t);
        if let Some(other) = seen.insert(uid, t.clone()) {
            return (other, t);
        }
    }
    panic!("no collision found in span {span}");
}

/// A registry in a fresh directory (removed on drop).
struct RegistryDir(std::path::PathBuf);

impl RegistryDir {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("of-provider-uids-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    fn registry(&self, base: u32, span: u32) -> of_securefs::UidRegistry {
        of_securefs::UidRegistry::new(self.0.join("registry"), base, span).unwrap()
    }
}

impl Drop for RegistryDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn partition_no_isolation_serves_all() {
    let wanted = ids(&["ta", "tb"]);
    let (serveable, unregistered) = partition_registered(None, &wanted);
    assert_eq!(serveable, wanted);
    assert!(unregistered.is_empty());
}

#[test]
fn partition_withholds_tenants_without_a_registered_uid() {
    let dir = RegistryDir::new("withhold");
    let host = dir.registry(60_000, 2_000);
    let uids = TenantUids::new(dir.registry(60_000, 2_000));

    // No registry file yet: nothing is serveable.
    uids.refresh().unwrap();
    let wanted = ids(&["ta", "tb"]);
    let (serveable, unregistered) = partition_registered(Some(&uids), &wanted);
    assert!(serveable.is_empty());
    assert_eq!(unregistered, wanted.iter().cloned().collect());

    // The host registers ta only.
    host.allocate(&ids(&["ta"])).unwrap();
    uids.refresh().unwrap();
    let (serveable, unregistered) = partition_registered(Some(&uids), &wanted);
    assert_eq!(serveable, ids(&["ta"]));
    assert_eq!(unregistered, ids(&["tb"]).into_iter().collect());
    assert_eq!(
        uids.uid("ta"),
        Some(of_securefs::tenant_uid(60_000, 2_000, "ta"))
    );
}

#[test]
fn colliding_tenant_ids_are_served_under_distinct_uids() {
    let (a, b) = colliding_pair(60_000, 2_000);
    let dir = RegistryDir::new("colliding");
    let host = dir.registry(60_000, 2_000);
    let allocation = host.allocate(&ids(&["solo", &a, &b])).unwrap();
    let uids = TenantUids::new(dir.registry(60_000, 2_000));
    uids.refresh().unwrap();

    let wanted = ids(&["solo", &a, &b]);
    let (serveable, unregistered) = partition_registered(Some(&uids), &wanted);
    assert_eq!(serveable, wanted);
    assert!(unregistered.is_empty());
    // The provider expects exactly the uids the host allocated.
    for t in &wanted {
        assert_eq!(uids.uid(t), allocation.uids.get(t).copied(), "{t}");
    }
    assert_ne!(uids.uid(&a), uids.uid(&b));
}

#[test]
fn unreadable_registry_keeps_the_last_read_uids() {
    let dir = RegistryDir::new("keep");
    let host = dir.registry(60_000, 2_000);
    host.allocate(&ids(&["ta"])).unwrap();
    let uids = TenantUids::new(dir.registry(60_000, 2_000));
    uids.refresh().unwrap();
    let ta = uids.uid("ta").unwrap();

    std::fs::write(dir.0.join("registry"), "garbage\n").unwrap();
    assert!(uids.refresh().is_err());
    assert_eq!(uids.uid("ta"), Some(ta));
}

#[tokio::test]
async fn reconcile_binds_tenants_once_registered() {
    // Driving the REAL reconcile path with the filtered wanted set: an
    // unregistered tenant gets no spawn call, then binds on the first
    // reconcile after the host registers it; a colliding newcomer
    // never displaces the live tenant.
    let (a, b) = colliding_pair(60_000, 2_000);
    let dir = RegistryDir::new("reconcile");
    let host = dir.registry(60_000, 2_000);
    let uids = TenantUids::new(dir.registry(60_000, 2_000));
    let spawned = Arc::new(Mutex::new(Vec::<String>::new()));
    let cleaned = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut set = ListenerSet::new();

    let spawn = {
        let spawned = spawned.clone();
        move |tenant: &str| {
            spawned.lock().unwrap().push(tenant.to_string());
            tcp_spawn_noop()
        }
    };
    let mut tick = |wanted: &[String]| {
        uids.refresh().unwrap();
        let (serveable, _) = partition_registered(Some(&uids), wanted);
        let cl = cleaned.clone();
        set.reconcile(&serveable, &spawn, |t| {
            cl.lock().unwrap().push(t.to_string())
        })
    };

    // Desired {a}, not yet registered: nothing bound.
    let (added, _r, _f) = tick(&ids(&[&a]));
    assert!(added.is_empty());
    assert!(spawned.lock().unwrap().is_empty());

    // Host registers a → bound on the next tick.
    host.allocate(&ids(&[&a])).unwrap();
    let (added, _r, _f) = tick(&ids(&[&a]));
    assert_eq!(added, ids(&[&a]));

    // b (same hashed uid) arrives and is registered: both served, a
    // is never drained.
    host.allocate(&ids(&[&a, &b])).unwrap();
    let (added, removed, _f) = tick(&ids(&[&a, &b]));
    assert_eq!(added, ids(&[&b]));
    assert!(removed.is_empty());
    assert!(cleaned.lock().unwrap().is_empty());
    assert_ne!(uids.uid(&a), uids.uid(&b));

    set.shutdown_all().await;
}

/// Regression (#964): one tenant's initial bind failure must not
/// crash-loop the whole provider while other tenants bound fine.
/// Fatal only when tenants were wanted, at least one bind failed,
/// and nothing bound at all.
#[test]
fn startup_bind_failure_is_fatal_only_when_nothing_bound() {
    use of_provider::listeners::startup_failure_is_fatal;

    // No tenants wanted (standby / all withheld): never fatal.
    assert!(!startup_failure_is_fatal(0, 0, 0));
    // Everything bound: never fatal.
    assert!(!startup_failure_is_fatal(3, 3, 0));
    // One tenant failed but others serve: keep serving, retry on reload.
    assert!(!startup_failure_is_fatal(3, 2, 1));
    assert!(!startup_failure_is_fatal(2, 1, 1));
    // Wanted tenants, every bind failed: fatal (serve nobody).
    assert!(startup_failure_is_fatal(1, 0, 1));
    assert!(startup_failure_is_fatal(3, 0, 3));
}

/// Spawn a trivial listener that stays up until shutdown fires —
/// records nothing (the `spawned` log is written by the caller's
/// wrapper), returns the same shape `reconcile` expects.
fn tcp_spawn_noop() -> io::Result<(watch::Sender<bool>, JoinHandle<io::Result<()>>)> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let (tx, mut rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let listener = TcpListener::from_std(listener)?;
        axum::serve(listener, axum::Router::new())
            .with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            })
            .await
    });
    Ok((tx, task))
}
