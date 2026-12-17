//! T13/M5: per-tenant listener reconciliation — snapshot reload diffs
//! the wanted tenant set against live listeners: new tenants get a
//! bound+spawned listener, removed tenants get a graceful shutdown and
//! their socket file is unlinked. A failed bind for one tenant never
//! disturbs the others.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// One live tenant listener: shutdown channel + serve task.
struct Entry {
    shutdown: watch::Sender<bool>,
    task: JoinHandle<io::Result<()>>,
}

/// Live listener set keyed by tenant id.
#[derive(Default)]
pub struct ListenerSet {
    live: HashMap<String, Entry>,
    /// Tasks of tenants whose shutdown was requested — reaped lazily.
    draining: Vec<JoinHandle<io::Result<()>>>,
}

impl ListenerSet {
    /// Empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Live tenant ids (diagnostics).
    pub fn tenants(&self) -> Vec<String> {
        self.live.keys().cloned().collect()
    }

    /// Reconcile `wanted` against live listeners.
    ///
    /// `spawn` is called once per NEW tenant and must bind the listener
    /// and start its serve task, returning the per-tenant shutdown
    /// sender plus the task. `cleanup(tenant)` runs after a removed
    /// tenant's shutdown fires (socket unlink).
    ///
    /// Returns `(added, removed, failed)` tenant ids — bind failures
    /// are isolated per tenant, never aborting the reconcile.
    pub fn reconcile<S, C>(
        &mut self,
        wanted: &[String],
        spawn: S,
        cleanup: C,
    ) -> (Vec<String>, Vec<String>, Vec<String>)
    where
        S: Fn(&str) -> io::Result<(watch::Sender<bool>, JoinHandle<io::Result<()>>)>,
        C: Fn(&str),
    {
        let want: HashSet<&str> = wanted.iter().map(String::as_str).collect();

        // A live-map entry is not proof that its listener still exists:
        // the serve task may have ended after a listener error or panic.
        // Finished tasks are already complete, so polling them here does
        // not block the reconcile loop. Dropping the entry lets the
        // wanted-tenant pass below bind a replacement on this same tick.
        let stopped: Vec<String> = self
            .live
            .iter()
            .filter(|(_, entry)| entry.task.is_finished())
            .map(|(tenant, _)| tenant.clone())
            .collect();
        let mut removed = Vec::new();
        for tenant in stopped {
            let Some(entry) = self.live.remove(&tenant) else {
                continue;
            };
            let respawning = want.contains(tenant.as_str());
            let mut task = entry.task;
            let waker = std::task::Waker::noop().clone();
            let mut cx = Context::from_waker(&waker);
            match Pin::new(&mut task).poll(&mut cx) {
                Poll::Ready(Ok(Ok(()))) => {
                    tracing::warn!(tenant = %tenant, respawning, "tenant listener stopped")
                }
                Poll::Ready(Ok(Err(e))) => {
                    tracing::warn!(tenant = %tenant, error = %e, respawning, "tenant listener failed")
                }
                Poll::Ready(Err(e)) => {
                    tracing::warn!(tenant = %tenant, error = %e, respawning, "tenant listener task failed")
                }
                // `is_finished` was observed first, so this is not
                // expected. Drop the handle rather than keeping the
                // tenant unreachable behind a zombie live entry.
                Poll::Pending => {
                    tracing::warn!(tenant = %tenant, respawning, "tenant listener state changed during reconcile")
                }
            }
            if !respawning {
                cleanup(&tenant);
                removed.push(tenant);
            }
        }

        removed.extend(
            self.live
                .keys()
                .filter(|t| !want.contains(t.as_str()))
                .cloned(),
        );
        for tenant in &removed {
            let Some(entry) = self.live.remove(tenant) else {
                continue;
            };
            // Graceful per-tenant shutdown — the task drains in-flight
            // requests and ends; socket cleanup runs immediately (the
            // kernel keeps the bound fd alive until the task exits).
            let _ = entry.shutdown.send(true);
            self.draining.push(entry.task);
            cleanup(tenant);
        }

        let mut added = Vec::new();
        let mut failed = Vec::new();
        for tenant in wanted {
            if self.live.contains_key(tenant) {
                continue;
            }
            match spawn(tenant) {
                Ok((shutdown, task)) => {
                    self.live.insert(tenant.clone(), Entry { shutdown, task });
                    added.push(tenant.clone());
                }
                Err(_) => failed.push(tenant.clone()),
            }
        }
        self.reap();
        (added, removed, failed)
    }

    /// Drop finished drain tasks; log nothing (caller logs spawns).
    fn reap(&mut self) {
        self.draining.retain(|t| !t.is_finished());
    }

    /// Tenants whose removal is still draining.
    pub fn draining_count(&self) -> usize {
        self.draining.iter().filter(|t| !t.is_finished()).count()
    }

    /// Signal every listener to shut down and await all tasks —
    /// used at provider shutdown.
    pub async fn shutdown_all(mut self) {
        for (_, entry) in self.live.drain() {
            let _ = entry.shutdown.send(true);
            self.draining.push(entry.task);
        }
        for task in self.draining {
            let _ = task.await;
        }
    }
}

/// Whether an initial (startup) reconcile bind failure is fatal.
///
/// Per-tenant isolation: one tenant's failed bind must never take
/// down tenants that bound fine — the caller logs the failures and
/// the reload tick retries them. Fatal only when the wanted set was
/// non-empty, at least one bind failed, and NOTHING bound: then the
/// provider would serve nobody, and exiting fails fast instead of
/// idling with zero listeners.
pub fn startup_failure_is_fatal(wanted: usize, bound: usize, failed: usize) -> bool {
    wanted > 0 && bound == 0 && failed > 0
}

/// Socket unlink for a removed tenant — idempotent.
pub fn cleanup_socket(dir: &std::path::Path, tenant_id: &str) {
    let _ = std::fs::remove_file(crate::unixsock::socket_path(dir, tenant_id));
}

/// Tenant isolation uids as the provider sees them: the tenant -> uid
/// map of the registry the host allocates into
/// (`of_securefs::UidRegistry`). The provider only ever reads it, so
/// its SO_PEERCRED gate expects exactly the uid the host setuids the
/// tenant's workerd to.
#[derive(Debug)]
pub struct TenantUids {
    registry: of_securefs::UidRegistry,
    current: std::sync::Mutex<std::collections::BTreeMap<String, u32>>,
}

impl TenantUids {
    /// Empty until the first successful [`Self::refresh`] — every
    /// tenant is withheld until then.
    pub fn new(registry: of_securefs::UidRegistry) -> Self {
        Self {
            registry,
            current: Default::default(),
        }
    }

    /// Re-read the registry. On error the last successfully read map
    /// is kept: registry entries never change once written, so it is
    /// still exact for every tenant it holds, and tenants registered
    /// since stay withheld until a read succeeds.
    pub fn refresh(&self) -> std::io::Result<()> {
        let map = self.registry.load()?;
        if let Ok(mut current) = self.current.lock() {
            *current = map;
        }
        Ok(())
    }

    /// The registered uid of `tenant`, if any.
    pub fn uid(&self, tenant: &str) -> Option<u32> {
        self.current.lock().ok()?.get(tenant).copied()
    }
}

/// Split `wanted` into `(serveable, unregistered)`. Under
/// `[isolation]` a tenant is serveable only once the host has
/// registered its uid — without one there is no uid to gate its
/// socket on, so it gets no listener until a later reconcile finds it
/// registered (the host registers every desired tenant before it
/// launches any). When `isolation` is `None` every tenant is serveable.
pub fn partition_registered(
    isolation: Option<&TenantUids>,
    wanted: &[String],
) -> (Vec<String>, std::collections::BTreeSet<String>) {
    let Some(uids) = isolation else {
        return (wanted.to_vec(), Default::default());
    };
    let (serveable, unregistered): (Vec<String>, Vec<String>) =
        wanted.iter().cloned().partition(|t| uids.uid(t).is_some());
    (serveable, unregistered.into_iter().collect())
}
