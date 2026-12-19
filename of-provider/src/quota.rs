//! RV-R67: per-tenant QPS + byte/s quota applied ONCE at the provider's
//! shared orchestration entry ([`crate::server::tenant_router_with_quota`]),
//! so KV / R2 / D1 / Queue / PG / assets are all covered without any
//! per-product copy. One [`TenantQuota`] lives inside one tenant
//! listener (tenant identity is the unix-socket binding, never a request
//! field), so the bucket table is bounded by live listeners and dies with
//! them — no unbounded map keyed by request data.
//!
//! UNCOMPILED (RV-R67): written without a cargo run; first compile may
//! need small signature fixes. Tests below are the intended contract.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Default sustained requests/second per tenant (burst = 2 s worth).
pub const DEFAULT_TENANT_QPS: u32 = 2_000;
/// Default sustained request bytes/second per tenant (burst = 2 s
/// worth; always >= the R2 single-part cap default). Content-Length
/// bytes are charged at admission; streamed bytes are charged as read.
pub const DEFAULT_TENANT_BYTES_PER_SEC: u64 = 256 * 1024 * 1024;
/// Default aggregate logical request-body bytes one tenant may have
/// buffered in the provider at once. Two seconds at the default byte
/// rate admits two maximum-size R2 puts, never one per concurrency
/// permit.
pub const DEFAULT_TENANT_INFLIGHT_BODY_BYTES: u64 = 512 * 1024 * 1024;
const BURST_SECONDS: f64 = 2.0;

/// Shared per-tenant in-flight body-byte ledger. Bytes are counted as
/// the request stream yields them and released only when the whole
/// dispatch completes, because the buffered frame remains referenced
/// until the backend call returns.
#[derive(Debug)]
struct InflightBodyBytes {
    limit: u64,
    used: AtomicU64,
}

impl InflightBodyBytes {
    fn new(limit: u64) -> Self {
        Self {
            limit,
            used: AtomicU64::new(0),
        }
    }

    fn try_charge(&self, bytes: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = used.checked_add(bytes) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(current) => used = current,
            }
        }
    }

    fn release(&self, bytes: u64) {
        if bytes != 0 {
            self.used.fetch_sub(bytes, Ordering::Relaxed);
        }
    }
}

/// One request's charge against the tenant in-flight byte ledger. The
/// charge is cumulative for the lifetime of dispatch: `to_bytes` copies
/// stream frames into a contiguous buffer, so releasing a frame's bytes
/// at frame drop would undercount the buffer still held by the backend
/// operation.
#[derive(Debug)]
pub(crate) struct InflightBodyLease {
    ledger: Arc<InflightBodyBytes>,
    held: AtomicU64,
}

impl InflightBodyLease {
    fn new(ledger: Arc<InflightBodyBytes>) -> Self {
        Self {
            ledger,
            held: AtomicU64::new(0),
        }
    }

    /// Reserve `bytes` for this request, or fail without charging when
    /// the tenant aggregate would cross its ceiling.
    pub(crate) fn charge(&self, bytes: u64) -> bool {
        if !self.ledger.try_charge(bytes) {
            return false;
        }
        self.held.fetch_add(bytes, Ordering::Relaxed);
        true
    }
}

impl Drop for InflightBodyLease {
    fn drop(&mut self) {
        self.ledger.release(self.held.load(Ordering::Relaxed));
    }
}

/// Which dimension ran out (typed `QuotaExceeded`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaExceeded {
    /// Request-rate bucket empty.
    Qps,
    /// Request-bytes bucket empty.
    Bytes,
}

impl QuotaExceeded {
    /// Fixed, bounded metric/log label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Qps => "qps",
            Self::Bytes => "bytes",
        }
    }
}

#[derive(Debug)]
struct State {
    qps: f64,
    bytes: f64,
    last: Instant,
}

/// Token buckets for one tenant. `check` is atomic: both buckets must
/// admit the request or neither is charged.
#[derive(Debug)]
pub struct TenantQuota {
    enabled: bool,
    qps_rate: f64,
    qps_cap: f64,
    byte_rate: f64,
    byte_cap: f64,
    inflight: Arc<InflightBodyBytes>,
    state: Mutex<State>,
}

impl TenantQuota {
    /// Quota with the given sustained rates (both must be >= 1;
    /// config validation enforces the range) and the default aggregate
    /// in-flight body-byte ceiling.
    pub fn new(qps: u32, bytes_per_sec: u64, now: Instant) -> Self {
        Self::new_with_inflight(qps, bytes_per_sec, DEFAULT_TENANT_INFLIGHT_BODY_BYTES, now)
    }

    /// Quota with explicit sustained rates and aggregate in-flight
    /// body-byte ceiling. The byte ceiling counts logical request-body
    /// bytes, not allocator overhead; the binding protocols buffer one
    /// contiguous copy, so it is the application-level memory bound.
    pub fn new_with_inflight(
        qps: u32,
        bytes_per_sec: u64,
        inflight_body_bytes: u64,
        now: Instant,
    ) -> Self {
        let qps_rate = f64::from(qps.max(1));
        let byte_rate = (bytes_per_sec.max(1)) as f64;
        let qps_cap = qps_rate * BURST_SECONDS;
        let byte_cap = byte_rate * BURST_SECONDS;
        Self {
            enabled: true,
            qps_rate,
            qps_cap,
            byte_rate,
            byte_cap,
            inflight: Arc::new(InflightBodyBytes::new(inflight_body_bytes.max(1))),
            state: Mutex::new(State {
                qps: qps_cap,
                bytes: byte_cap,
                last: now,
            }),
        }
    }

    /// No limits (library default for `tenant_router`; production
    /// wiring passes configured limits via `tenant_router_with_quota`).
    pub fn unlimited() -> Self {
        let mut q = Self::new_with_inflight(1, 1, u64::MAX, Instant::now());
        q.enabled = false;
        q
    }

    /// Admit one request carrying `declared_bytes` (Content-Length; a
    /// chunked body declares 0 and is charged as its frames are read).
    /// The whole declaration is charged. A request larger than the whole
    /// byte burst cannot be satisfied from tokens; it is admitted only
    /// while the bucket is in credit and pushes the bucket into debt, so
    /// later requests repay the over-read instead of the burst price
    /// buying an arbitrarily large body.
    pub fn check(&self, now: Instant, declared_bytes: u64) -> Result<(), QuotaExceeded> {
        if !self.enabled {
            return Ok(());
        }
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if now > s.last {
            let dt = now.duration_since(s.last).as_secs_f64();
            s.qps = (s.qps + dt * self.qps_rate).min(self.qps_cap);
            s.bytes = (s.bytes + dt * self.byte_rate).min(self.byte_cap);
            s.last = now;
        }
        let charge = declared_bytes as f64;
        if s.qps < 1.0 {
            return Err(QuotaExceeded::Qps);
        }
        if s.bytes < charge {
            // Only a single request bigger than the whole burst may run
            // on debt, and only while the bucket is not already in debt;
            // ordinary requests still need their bytes available.
            let oversized = charge > self.byte_cap;
            if !oversized || s.bytes <= 0.0 {
                return Err(QuotaExceeded::Bytes);
            }
        }
        s.qps -= 1.0;
        s.bytes -= charge;
        Ok(())
    }

    /// Charge bytes actually read from a request body. Unlike `check`,
    /// this is not an admission decision made before the bytes exist:
    /// the frame has already entered the process, so the full charge is
    /// always applied. If it crosses the bucket the balance goes into
    /// debt and the stream is refused; later requests wait for that debt
    /// to refill rather than getting the over-read bytes for free.
    pub(crate) fn charge_body_bytes(&self, now: Instant, bytes: u64) -> Result<(), QuotaExceeded> {
        if !self.enabled || bytes == 0 {
            return Ok(());
        }
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if now > s.last {
            let dt = now.duration_since(s.last).as_secs_f64();
            s.qps = (s.qps + dt * self.qps_rate).min(self.qps_cap);
            s.bytes = (s.bytes + dt * self.byte_rate).min(self.byte_cap);
            s.last = now;
        }
        s.bytes -= bytes as f64;
        if s.bytes < 0.0 {
            return Err(QuotaExceeded::Bytes);
        }
        Ok(())
    }

    /// Start a request-body charge against this tenant's aggregate
    /// in-flight byte ledger.
    pub(crate) fn body_lease(&self) -> Arc<InflightBodyLease> {
        Arc::new(InflightBodyLease::new(self.inflight.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn qps_burst_then_refuse_then_refill() {
        let t0 = Instant::now();
        let q = TenantQuota::new(10, 1 << 30, t0);
        for _ in 0..20 {
            assert_eq!(q.check(t0, 0), Ok(()));
        }
        assert_eq!(q.check(t0, 0), Err(QuotaExceeded::Qps));
        // 0.5 s refills 5 tokens.
        let t1 = t0 + Duration::from_millis(500);
        for _ in 0..5 {
            assert_eq!(q.check(t1, 0), Ok(()));
        }
        assert_eq!(q.check(t1, 0), Err(QuotaExceeded::Qps));
    }

    #[test]
    fn bytes_exhaust_independently_and_are_not_charged_on_refusal() {
        let t0 = Instant::now();
        let q = TenantQuota::new(1000, 100, t0); // byte cap 200
        assert_eq!(q.check(t0, 150), Ok(()));
        assert_eq!(q.check(t0, 100), Err(QuotaExceeded::Bytes));
        // The refused request did not consume a qps token or bytes.
        assert_eq!(q.check(t0, 50), Ok(()));
    }

    #[test]
    fn oversized_request_is_charged_in_full_and_carries_debt() {
        let t0 = Instant::now();
        let q = TenantQuota::new(1000, 100, t0); // byte cap 200

        // A request larger than the whole burst is admitted while the
        // bucket is in credit, but it pays for every declared byte.
        assert_eq!(q.check(t0, 1000), Ok(()));
        // 800 bytes of debt: one second of refill (100) cannot clear it.
        assert_eq!(
            q.check(t0 + Duration::from_secs(1), 1),
            Err(QuotaExceeded::Bytes)
        );
        // Nothing is admitted while the bucket is in debt, including
        // another oversized request.
        assert_eq!(
            q.check(t0 + Duration::from_secs(5), 1000),
            Err(QuotaExceeded::Bytes)
        );
        // After 9 s the debt is repaid and a small request fits again.
        assert_eq!(q.check(t0 + Duration::from_secs(9), 50), Ok(()));
    }

    #[test]
    fn huge_declared_length_is_admitted_once_then_refused() {
        let t0 = Instant::now();
        let q = TenantQuota::new(1000, 100, t0); // byte cap 200

        // `u64::MAX` as f64 must not panic or saturate the bucket to a
        // positive balance; it is one oversized request against credit.
        assert_eq!(q.check(t0, u64::MAX), Ok(()));
        assert_eq!(q.check(t0, 0), Err(QuotaExceeded::Bytes));
        assert_eq!(q.check(t0, u64::MAX), Err(QuotaExceeded::Bytes));
    }

    #[test]
    fn tenants_are_isolated() {
        let t0 = Instant::now();
        let a = TenantQuota::new(1, 1 << 30, t0);
        let b = TenantQuota::new(1, 1 << 30, t0);
        while a.check(t0, 0).is_ok() {}
        assert_eq!(a.check(t0, 0), Err(QuotaExceeded::Qps));
        assert_eq!(b.check(t0, 0), Ok(()));
    }

    #[test]
    fn clock_going_backwards_never_refills_or_panics() {
        let t0 = Instant::now() + Duration::from_secs(10);
        let q = TenantQuota::new(1, 1 << 30, t0);
        while q.check(t0, 0).is_ok() {}
        assert_eq!(
            q.check(t0 - Duration::from_secs(5), 0),
            Err(QuotaExceeded::Qps)
        );
    }

    #[test]
    fn streamed_bytes_are_charged_and_overrun_is_repaid() {
        let t0 = Instant::now();
        let q = TenantQuota::new(1000, 100, t0); // byte cap 200
        assert_eq!(q.check(t0, 0), Ok(()));
        assert_eq!(q.charge_body_bytes(t0, 150), Ok(()));
        assert_eq!(
            q.charge_body_bytes(t0, 100),
            Err(QuotaExceeded::Bytes),
            "the whole over-read frame is charged, leaving 50 bytes of debt"
        );
        // 0.25 s refills only 25 bytes of the 50-byte debt.
        assert_eq!(
            q.check(t0 + Duration::from_millis(250), 0),
            Err(QuotaExceeded::Bytes)
        );
        // After another 0.5 s the debt is repaid and the bucket is positive.
        assert_eq!(q.check(t0 + Duration::from_millis(750), 0), Ok(()));
    }

    #[test]
    fn inflight_body_leases_are_aggregate_and_release_together() {
        let t0 = Instant::now();
        let q = TenantQuota::new_with_inflight(1000, 1 << 30, 100, t0);
        let a = q.body_lease();
        let b = q.body_lease();
        assert!(a.charge(70));
        assert!(!b.charge(31));
        assert!(b.charge(30));
        assert_eq!(q.inflight.used.load(Ordering::Relaxed), 100);
        drop(a);
        assert_eq!(q.inflight.used.load(Ordering::Relaxed), 30);
        let c = q.body_lease();
        assert!(c.charge(70));
        assert_eq!(q.inflight.used.load(Ordering::Relaxed), 100);
        drop((b, c));
        assert_eq!(q.inflight.used.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn unlimited_never_refuses() {
        let q = TenantQuota::unlimited();
        for _ in 0..10_000 {
            assert_eq!(q.check(Instant::now(), u64::MAX), Ok(()));
            assert_eq!(q.charge_body_bytes(Instant::now(), u64::MAX), Ok(()));
        }
    }
}
