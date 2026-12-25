//! Cold-start request hold.
//!
//! After a host restart a tenant's hostnames stay `pending` until its
//! first generation is ready (and before the first route table every
//! hostname is unanswerable). Answering each of those requests with an
//! immediate `host_starting` 503 turns a ten-second launch into ten
//! seconds of client errors. Instead the ingress holds the request until
//! one of these happens:
//!
//! - the hostname goes live: the request continues with the new table;
//! - the hostname turns out to be unknown once a table is installed:
//!   the usual definitive 404;
//! - the owning tenant cannot plausibly serve before the request's
//!   deadline (assembly or non-retryable launch failure recorded,
//!   next retry due after the deadline, circuit open, draining or
//!   stopped): fail fast with the retryable `host_starting` 503
//!   instead of waiting out the budget. A launch waiting out a DO
//!   lease/handoff or a crash with a retry due before the deadline
//!   keeps holding;
//! - `ingress.coldStartHoldMs` runs out: the retryable `host_starting`
//!   503, as before.
//!
//! Held requests are bounded per tenant by the switch-hold caps
//! (`switchHoldMaxReqs` / `switchHoldMaxBytes`). A request that arrives
//! before any table names its hostname has no tenant to charge and is
//! counted in one shared "unattributed" bucket with the same caps. Its
//! hold budget is 1/12 of the configured budget, so junk Host values
//! cannot occupy that shared bucket for the full cold-start wait.

use super::{dev_catch_all_target, IngressError, IngressState};
use crate::route::RouteTable;
use arc_swap::Guard;
use axum::http::{header, HeaderMap};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// Bucket key for requests no published table attributes to a tenant
/// yet. Tenant ids are never empty, so it cannot collide.
const UNATTRIBUTED: &str = "";
/// Metric label used for [`UNATTRIBUTED`].
const UNATTRIBUTED_LABEL: &str = "_unattributed";
/// Unattributed requests wait at most `coldStartHoldMs / 12` (5 s at
/// the 60 s default) before the retryable 503.
const UNATTRIBUTED_BUDGET_DIVISOR: u32 = 12;

/// Hold budget for one request: the configured budget for a tenant
/// attributed by a published table, a shorter one when unattributed.
fn hold_budget(params: &ColdStartHoldParams, attributed: bool) -> Duration {
    if attributed {
        params.budget
    } else {
        params.budget / UNATTRIBUTED_BUDGET_DIVISOR
    }
}

/// Bounds of the cold-start hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdStartHoldParams {
    /// Longest one request waits for its hostname. Zero disables the
    /// hold (an immediate `host_starting` 503).
    pub budget: Duration,
    /// Per-tenant bound on simultaneously held requests.
    pub max_reqs: usize,
    /// Per-tenant bound on declared (`Content-Length`) held bytes.
    pub max_bytes: usize,
}

impl Default for ColdStartHoldParams {
    fn default() -> Self {
        Self {
            budget: Duration::from_secs(60),
            max_reqs: 256,
            max_bytes: 32 * 1024 * 1024,
        }
    }
}

#[derive(Default)]
struct Held {
    reqs: usize,
    bytes: usize,
}

/// Shared state of the hold: the bounds, a wake for route publication
/// and the per-tenant held counters.
#[derive(Default)]
pub(crate) struct ColdStartHold {
    params: Mutex<ColdStartHoldParams>,
    routes_changed: Notify,
    held: Mutex<HashMap<String, Held>>,
}

impl ColdStartHold {
    fn params(&self) -> ColdStartHoldParams {
        *self.params.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wake every held request so it looks up its hostname again.
    pub(crate) fn notify_routes_changed(&self) {
        self.routes_changed.notify_waiters();
    }

    fn admit(&self, key: &str, bytes: usize, params: &ColdStartHoldParams) -> Option<Permit<'_>> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let entry = held.entry(key.to_owned()).or_default();
        if entry.reqs >= params.max_reqs || entry.bytes.saturating_add(bytes) > params.max_bytes {
            if entry.reqs == 0 {
                held.remove(key);
            }
            return None;
        }
        entry.reqs += 1;
        entry.bytes += bytes;
        set_inflight(key, entry.reqs);
        Some(Permit {
            hold: self,
            key: key.to_owned(),
            bytes,
        })
    }
}

/// One held request's slot; frees on drop, whatever the outcome.
struct Permit<'a> {
    hold: &'a ColdStartHold,
    key: String,
    bytes: usize,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut held = self.hold.held.lock().unwrap_or_else(|e| e.into_inner());
        let mut left = 0;
        if let Some(entry) = held.get_mut(&self.key) {
            entry.reqs = entry.reqs.saturating_sub(1);
            entry.bytes = entry.bytes.saturating_sub(self.bytes);
            left = entry.reqs;
            if left == 0 {
                held.remove(&self.key);
            }
        }
        set_inflight(&self.key, left);
    }
}

fn label(key: &str) -> &str {
    if key == UNATTRIBUTED {
        UNATTRIBUTED_LABEL
    } else {
        key
    }
}

fn set_inflight(key: &str, reqs: usize) {
    crate::metrics::registry().set(
        "of_host_cold_start_held_inflight",
        &[("tenant", label(key))],
        reqs as f64,
    );
}

fn record_reject(key: &str, reason: &str) {
    crate::metrics::registry().inc(
        "of_host_cold_start_hold_rejects_total",
        &[("tenant", label(key)), ("reason", reason)],
        1.0,
    );
}

/// What one look at the published table says about a hostname.
enum Probe {
    /// The hostname resolves (a route or the dev catch-all).
    Ready(Guard<Arc<RouteTable>>),
    /// A table is installed and does not name the hostname.
    Unknown,
    /// Still starting; carries the owning tenant when a table names it.
    Starting(Option<String>),
}

fn probe(state: &IngressState, host: &str) -> Probe {
    let routes = state.routes.load();
    if routes.lookup(host).is_some() || dev_catch_all_target(state, &routes, host).is_some() {
        return Probe::Ready(routes);
    }
    if routes.is_installed() && !routes.host_pending(host) {
        return Probe::Unknown;
    }
    Probe::Starting(routes.pending_tenant(host).map(str::to_owned))
}

/// Route table that resolves `host`, holding a cold-start miss for up
/// to the configured budget.
///
/// The wake is registered and enabled BEFORE the table is looked at
/// again (`notify_waiters` keeps no permit), so a publication landing
/// between the miss and the wait is never lost.
pub(super) async fn resolve_routes(
    state: &IngressState,
    host: &str,
    headers: &HeaderMap,
) -> Result<Guard<Arc<RouteTable>>, IngressError> {
    let tenant = match probe(state, host) {
        Probe::Ready(routes) => return Ok(routes),
        Probe::Unknown => return Err(IngressError::UnknownHost),
        Probe::Starting(tenant) => tenant,
    };
    let hold = &state.cold_hold;
    let params = hold.params();
    if params.budget.is_zero() {
        return Err(IngressError::HostStarting);
    }
    let attributed = tenant.is_some();
    let deadline = tokio::time::Instant::now() + hold_budget(&params, attributed);
    if let Some(tenant_id) = tenant.as_deref() {
        if state
            .registry
            .get(tenant_id)
            .is_some_and(|rt| rt.cold_start_failing(deadline.into_std()))
        {
            record_reject(tenant_id, "tenant_failing");
            return Err(IngressError::HostStarting);
        }
    }
    // Bodies stay unread while held; the declared size is what they pin.
    let declared_bytes = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let key = tenant.clone().unwrap_or_else(|| UNATTRIBUTED.to_owned());
    let Some(_permit) = hold.admit(&key, declared_bytes, &params) else {
        record_reject(&key, "capacity");
        return Err(IngressError::HostStarting);
    };
    crate::metrics::registry().inc(
        "of_host_cold_start_held_requests_total",
        &[("tenant", label(&key))],
        1.0,
    );
    loop {
        // Register and enable every wake BEFORE re-reading the table or
        // runtime state so no publication, transition or failure can
        // land between the check and the wait and be lost.
        let routes_notified = hold.routes_changed.notified();
        tokio::pin!(routes_notified);
        routes_notified.as_mut().enable();
        let current_tenant = match probe(state, host) {
            Probe::Ready(routes) => return Ok(routes),
            Probe::Unknown => return Err(IngressError::UnknownHost),
            Probe::Starting(tenant) => tenant,
        };
        let observed = current_tenant.as_deref().or(tenant.as_deref());
        let runtime = observed.and_then(|tenant_id| state.registry.get(tenant_id));
        let timed_out = if let Some(rt) = runtime {
            let state_notified = rt.state_changed_notified();
            tokio::pin!(state_notified);
            state_notified.as_mut().enable();
            if rt.cold_start_failing(deadline.into_std()) {
                record_reject(&key, "tenant_failing");
                return Err(IngressError::HostStarting);
            }
            tokio::time::timeout_at(deadline, async {
                tokio::select! {
                    _ = &mut routes_notified => {}
                    _ = &mut state_notified => {}
                }
            })
            .await
            .is_err()
        } else {
            tokio::time::timeout_at(deadline, &mut routes_notified)
                .await
                .is_err()
        };
        if timed_out {
            return match probe(state, host) {
                Probe::Ready(routes) => Ok(routes),
                Probe::Unknown => Err(IngressError::UnknownHost),
                Probe::Starting(_) => {
                    record_reject(&key, "timeout");
                    Err(IngressError::HostStarting)
                }
            };
        }
    }
}

impl IngressState {
    /// Install the cold-start hold bounds from `[ingress]` config.
    pub fn set_cold_start_hold(&self, params: ColdStartHoldParams) {
        *self
            .cold_hold
            .params
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = params;
    }

    /// Requests currently held for a cold start, charged to `tenant`
    /// (`None`: the unattributed bucket). Diagnostics and tests.
    pub fn cold_start_held(&self, tenant: Option<&str>) -> usize {
        let held = self
            .cold_hold
            .held
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        held.get(tenant.unwrap_or(UNATTRIBUTED))
            .map_or(0, |h| h.reqs)
    }
}
