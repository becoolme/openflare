//! Per-worker endpoint slots and the RAII guards that account in-flight and held requests.

use super::*;

/// #410: latched force-close signal for upgraded (WebSocket)
/// sessions on one slot. Set once, by the serialized-DO-switch drain
/// only; ingress tunnels waiting on it close the client side with
/// WebSocket 1001 ("going away") so clients reconnect to the new
/// generation instead of pinning the old one for their whole life.
/// The latch (not just `notify_waiters`, which stores no permit)
/// makes a tunnel that starts pumping after the signal still close.
pub struct UpgradedCloseSignal {
    closed: AtomicBool,
    notify: Notify,
}

impl UpgradedCloseSignal {
    pub(super) fn new() -> Self {
        Self {
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    /// Whether the force-close has fired.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Latch the signal; `true` only on the first call.
    fn close(&self) -> bool {
        let first = !self.closed.swap(true, Ordering::AcqRel);
        self.notify.notify_waiters();
        first
    }

    /// Wait until the signal fires. The wake is registered+enabled
    /// before the latch is re-checked, so a close racing this wait
    /// can never be lost.
    pub async fn wait_closed(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }
}

/// One worker's routable slot inside a generation. Requests hold an
/// [`InFlightGuard`] so a draining generation knows when its last request
/// finished. `closed` is set when the generation starts draining so new
/// acquisitions fail fast instead of landing on a dying process.
///
/// #410: in-flight work splits in two — ordinary requests
/// (`regular_in_flight`) and upgraded WebSocket sessions
/// (`upgraded_in_flight`, via [`InFlightGuard::mark_upgraded`]). A
/// serialized-DO-switch drain does not wait for upgraded sessions:
/// it force-closes them (1001, see [`Self::force_close_upgraded`])
/// and judges idleness on regular work alone. Every other drain
/// (plain switch, undeploy, hibernate) still counts both.
pub struct EndpointSlot {
    pub(super) endpoint: WorkerEndpoint,
    pub(super) regular_in_flight: AtomicUsize,
    pub(super) upgraded_in_flight: AtomicUsize,
    pub(super) upgraded_close: Arc<UpgradedCloseSignal>,
    pub(super) closed: AtomicBool,
    pub(super) drain_notify: Arc<Notify>,
}

impl EndpointSlot {
    /// The endpoint this slot connects to.
    pub fn endpoint(&self) -> &WorkerEndpoint {
        &self.endpoint
    }

    /// Acquire an in-flight slot; `None` once the generation is draining.
    /// Released on guard drop (also on client disconnect — the response
    /// body owns the guard).
    pub fn acquire(self: &Arc<Self>) -> Option<InFlightGuard> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.regular_in_flight.fetch_add(1, Ordering::SeqCst);
        if self.closed.load(Ordering::Acquire) {
            self.release(false);
            return None;
        }
        Some(InFlightGuard {
            slot: self.clone(),
            upgraded: false,
        })
    }

    fn release(&self, upgraded: bool) {
        if upgraded {
            self.upgraded_in_flight.fetch_sub(1, Ordering::SeqCst);
            // Wake the drain service when no regular work remains
            // (a do_switch drain is idle then) — covers the
            // all-work-gone transition for plain drains too.
            if self.regular_in_flight.load(Ordering::SeqCst) == 0 {
                self.drain_notify.notify_waiters();
            }
        } else if self.regular_in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.drain_notify.notify_waiters();
        }
    }

    /// #410: reclassify this guard's hold as an upgraded session.
    /// Increment-first so the combined count never dips through
    /// zero mid-promotion (a plain drain must not see a false idle).
    fn promote_upgraded(&self) {
        self.upgraded_in_flight.fetch_add(1, Ordering::SeqCst);
        self.regular_in_flight.fetch_sub(1, Ordering::SeqCst);
    }

    /// #410: force-close every upgraded session on this slot.
    /// Latches the shared signal (ingress tunnels answer with a
    /// 1001 close frame) and counts the sessions caught by this
    /// first signal in `of_host_ws_force_closed_total`. Returns how
    /// many upgraded guards were live at signal time.
    pub fn force_close_upgraded(&self) -> usize {
        if !self.upgraded_close.close() {
            return 0;
        }
        let n = self.upgraded_in_flight.load(Ordering::SeqCst);
        if n > 0 {
            crate::metrics::registry().inc("of_host_ws_force_closed_total", &[], n as f64);
        }
        n
    }

    /// The slot's upgraded-session force-close signal (ingress
    /// tunnels await it for their whole session).
    pub fn upgraded_close_signal(&self) -> Arc<UpgradedCloseSignal> {
        self.upgraded_close.clone()
    }

    /// Whether upgraded sessions on this slot were force-closed.
    pub fn upgraded_force_closed(&self) -> bool {
        self.upgraded_close.is_closed()
    }

    /// Whether the slot still accepts new requests (T14 readyz).
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Stop new acquisitions (drain begins).
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Scale-to-zero only: undo a `close()` when a hibernation attempt
    /// is abandoned before commit (the generation is still alive and
    /// its routes were never withdrawn). Never used for a slot of a
    /// generation that entered draining.
    pub(crate) fn reopen(&self) {
        self.closed.store(false, Ordering::Release);
    }

    /// Ordinary (non-upgraded) requests currently holding this slot.
    pub(crate) fn regular_in_flight(&self) -> usize {
        self.regular_in_flight.load(Ordering::SeqCst)
    }

    /// Upgraded (WebSocket) sessions currently holding this slot.
    pub(crate) fn upgraded_in_flight(&self) -> usize {
        self.upgraded_in_flight.load(Ordering::SeqCst)
    }

    /// All work currently holding this slot, upgraded included.
    pub(crate) fn total_in_flight(&self) -> usize {
        self.regular_in_flight() + self.upgraded_in_flight()
    }
}

/// W4-r3 P0-1: RAII lease on one held-request accounting slot. A
/// request future can be dropped at ANY await point (client
/// disconnect, hyper task abort, caller timeout) — manual `unhold`
/// branches at each exit inevitably leak on the cancellation paths
/// nobody wrote. `Drop` returns the slot and refreshes the tenant
/// gauge unconditionally; the only way to leak is `mem::forget`
/// (never used).
pub struct HoldPermit {
    pub(super) runtime: Arc<TenantRuntime>,
    /// Bytes this permit charged against `held_bytes` (declared
    /// Content-Length — chunked bodies count 0; the request body is
    /// never read while held so memory does not grow with the body —
    /// TCP backpressure bounds the socket buffer).
    pub(super) bytes: usize,
}

impl Drop for HoldPermit {
    fn drop(&mut self) {
        self.runtime.switch_gate.unhold(self.bytes);
        crate::metrics::registry().set(
            "of_host_switch_held_inflight",
            &[("tenant", self.runtime.tenant_id())],
            self.runtime.switch_gate.held() as f64,
        );
    }
}

/// RAII in-flight counter; notifies the supervisor when a generation's
/// count reaches zero.
pub struct InFlightGuard {
    slot: Arc<EndpointSlot>,
    upgraded: bool,
}

impl InFlightGuard {
    /// #410: the request behind this guard completed a WebSocket
    /// upgrade (ingress 101) — reclassify the hold so a serialized
    /// DO-switch drain force-closes the session (1001) instead of
    /// waiting for it. Idempotent.
    pub fn mark_upgraded(&mut self) {
        if !self.upgraded {
            self.upgraded = true;
            self.slot.promote_upgraded();
        }
    }

    /// Whether this guard has been promoted to an upgraded session.
    pub fn is_upgraded(&self) -> bool {
        self.upgraded
    }

    /// The slot's upgraded-session force-close signal.
    pub fn upgraded_close_signal(&self) -> Arc<UpgradedCloseSignal> {
        self.slot.upgraded_close_signal()
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.slot.release(self.upgraded);
    }
}
