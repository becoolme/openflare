//! Bounded exponential restart backoff + rolling failure window.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Uniform draw in `0..=max` from the kernel RNG (`/dev/urandom`, the
/// same source the assemble/logs pepper helpers read), falling back to
/// a SplitMix64 stream keyed by time, pid and a process-wide counter
/// when the kernel source is unavailable. The counter keeps even the
/// fallback decorrelated for calls made inside the same instant —
/// the failure mode of the previous clock-only source. Modulo bias is
/// negligible at jitter scales and irrelevant here (not key material).
pub fn random_below(max: u64) -> u64 {
    random_below_with(max, raw_random_u64)
}

fn random_below_with(max: u64, mut raw: impl FnMut() -> u64) -> u64 {
    if max == 0 {
        return 0;
    }
    if max == u64::MAX {
        return raw();
    }
    raw() % (max + 1)
}

fn raw_random_u64() -> u64 {
    let mut buf = [0u8; 8];
    use std::io::Read;
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok()
    {
        return u64::from_le_bytes(buf);
    }
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut z = COUNTER
        .fetch_add(0x9e37_79b9_7f4a_7c15, std::sync::atomic::Ordering::Relaxed)
        .wrapping_add(nanos ^ ((std::process::id() as u64) << 32));
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Exponential backoff with FULL jitter (issue #401): the delay for
/// attempt `n` is drawn uniformly from `[0, min(max, base * 2^n)]`, so
/// the spread grows with the ceiling instead of being a fixed additive
/// millisecond or two whatever the attempt. Jitter is injected
/// (deterministic in tests); the cap is hard — retries never grow
/// unbounded.
#[derive(Clone, Debug)]
pub struct RestartBackoff {
    base: Duration,
    max: Duration,
    attempt: u32,
}

impl RestartBackoff {
    /// `base..=max` delay bounds.
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base: base.min(max),
            max,
            attempt: 0,
        }
    }

    /// The current attempt's ceiling, `min(max, base * 2^attempt)`,
    /// without consuming the attempt. Callers draw their jitter in
    /// `[0, ceiling]` (see [`RestartBackoff::next_delay`]).
    pub fn ceiling(&self) -> Duration {
        let factor = 1u64.checked_shl(self.attempt.min(20)).unwrap_or(u64::MAX);
        self.base.saturating_mul(factor as u32).min(self.max)
    }

    /// Next delay: `jitter_ms` clamped to this attempt's ceiling
    /// (full jitter — the caller draws uniformly in
    /// `[0, ceiling().as_millis()]`, e.g. via [`random_below`], so the
    /// returned delay is that draw). Saturates on overflow; the
    /// attempt counter advances exactly once. Millisecond granularity:
    /// sub-millisecond remainders of the ceiling truncate.
    pub fn next_delay(&mut self, jitter_ms: u64) -> Duration {
        let ceiling_ms = self.ceiling().as_millis().min(u64::MAX as u128) as u64;
        let delay = Duration::from_millis(jitter_ms.min(ceiling_ms));
        self.attempt = self.attempt.saturating_add(1);
        delay
    }

    /// Clear attempt count after a successful ready.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Attempts consumed so far.
    pub fn attempts(&self) -> u32 {
        self.attempt
    }
}

/// Rolling window counting launch failures; when `record` reaches the
/// threshold the supervisor trips the circuit.
#[derive(Debug)]
pub struct FailureWindow {
    window: Duration,
    threshold: usize,
    events: VecDeque<Instant>,
}

impl FailureWindow {
    /// `threshold` failures inside `window` → trip.
    pub fn new(window: Duration, threshold: usize) -> Self {
        Self {
            window,
            threshold: threshold.max(1),
            events: VecDeque::new(),
        }
    }

    /// Record one failure at `now`; returns the in-window count.
    pub fn record(&mut self, now: Instant) -> usize {
        self.events.push_back(now);
        self.prune(now)
    }

    /// In-window failure count at `now`.
    pub fn count(&mut self, now: Instant) -> usize {
        self.prune(now)
    }

    /// Whether the threshold has been reached.
    pub fn tripped(&mut self, now: Instant) -> bool {
        self.count(now) >= self.threshold
    }

    /// Clear all events (after a successful ready or a fresh cooldown).
    pub fn reset(&mut self) {
        self.events.clear();
    }

    fn prune(&mut self, now: Instant) -> usize {
        while let Some(&front) = self.events.front() {
            if now.duration_since(front) > self.window {
                self.events.pop_front();
            } else {
                break;
            }
        }
        self.events.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_bounded_and_exponential() {
        // Full jitter: a draw at the ceiling reproduces the plain
        // exponential sequence; a draw of 0 relaunches immediately.
        let mut b = RestartBackoff::new(Duration::from_millis(100), Duration::from_secs(2));
        assert_eq!(b.ceiling(), Duration::from_millis(100));
        assert_eq!(b.next_delay(100), Duration::from_millis(100));
        assert_eq!(b.next_delay(200), Duration::from_millis(200));
        assert_eq!(b.next_delay(400), Duration::from_millis(400));
        assert_eq!(b.next_delay(0), Duration::ZERO);
        for _ in 0..30 {
            let d = b.next_delay(u64::MAX);
            assert!(d <= Duration::from_secs(2), "delay {d:?} over the cap");
        }
        b.reset();
        assert_eq!(b.ceiling(), Duration::from_millis(100));
        assert_eq!(b.next_delay(100), Duration::from_millis(100));
    }

    /// Issue #401: the jitter spread must scale with the current
    /// ceiling, not stay a fixed additive window. N tenants whose
    /// backoffs sit at the same attempt (they crashed together) draw
    /// in `[0, ceiling]` and spread across most of that range.
    #[test]
    fn full_jitter_spreads_across_the_ceiling() {
        let tenants = 512;
        let ceiling_ms = 8_000u64;
        // Deterministic SplitMix64 stand-in for the kernel draw.
        let mut state: u64 = 0x853c_49e6_748f_ea9b;
        let mut next = move || {
            state = state
                .wrapping_add(0x9e37_79b9_7f4a_7c15)
                .wrapping_mul(0xbf58_476d_1ce4_e5b9);
            (state >> 11) % (ceiling_ms + 1)
        };
        let mut delays_ms: Vec<u64> = Vec::with_capacity(tenants);
        for _ in 0..tenants {
            // base 250 ms, max 8 s: advance to the attempt whose
            // ceiling first reaches the cap (250 * 2^5 = 8000).
            let mut backoff = RestartBackoff::new(
                Duration::from_millis(250),
                Duration::from_millis(ceiling_ms),
            );
            for _ in 0..5 {
                backoff.next_delay(0);
            }
            assert_eq!(backoff.ceiling().as_millis() as u64, ceiling_ms);
            delays_ms.push(backoff.next_delay(next()).as_millis() as u64);
        }
        let lo = *delays_ms.iter().min().unwrap();
        let hi = *delays_ms.iter().max().unwrap();
        assert!(hi <= ceiling_ms, "delays in [{lo}, {hi}] over the ceiling");
        let spread = hi - lo;
        assert!(
            spread >= ceiling_ms * 4 / 5,
            "relaunch spread {spread} ms is under 80% of the {ceiling_ms} ms ceiling"
        );
        let mut distinct: Vec<u64> = delays_ms.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert!(
            distinct.len() >= tenants / 2,
            "only {} distinct delays for {tenants} tenants",
            distinct.len()
        );
    }

    #[test]
    fn random_below_is_bounded_and_decorrelated() {
        // Deterministic raw source: exact modulo contract.
        let raws = [0u64, 1, 999, 1000, u64::MAX];
        let mut i = 0;
        let mut raw = || {
            let v = raws[i % raws.len()];
            i += 1;
            v
        };
        assert_eq!(random_below_with(0, &mut raw), 0);
        assert_eq!(random_below_with(999, &mut raw), 0);
        assert_eq!(random_below_with(999, &mut raw), 1);
        assert_eq!(random_below_with(999, &mut raw), 999);
        assert_eq!(random_below_with(999, &mut raw), 0); // 1000 % 1000
        assert_eq!(random_below_with(u64::MAX, &mut raw), u64::MAX);

        // Real kernel draws: always in range, and 512 draws at the
        // same instant spread across the range instead of clustering
        // on the clock value (the pre-#401 failure mode: every draw
        // derived from `subsec_nanos` of roughly the same instant).
        let mut lo = u64::MAX;
        let mut hi = 0u64;
        for _ in 0..512 {
            let v = random_below(1_000);
            assert!(v <= 1_000, "draw {v} over its bound");
            lo = lo.min(v);
            hi = hi.max(v);
        }
        assert!(
            hi - lo >= 800,
            "kernel draws clustered: [{lo}, {hi}] over 512 samples"
        );
        assert_eq!(random_below(0), 0);
    }

    /// Soak scale: `OF_SOAK_OPS` overrides the default iteration count
    /// (clamped by the caller to its meaningful minimum).
    fn soak_ops(default: u64) -> u64 {
        std::env::var("OF_SOAK_OPS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// Growth soak (#402, relaunch spread + failure-window bound): many
    /// tenants failing at the same moment must not relaunch in lockstep --
    /// with full jitter (#401) their delays at a shared attempt ceiling
    /// stay inside `[0, ceiling]` yet spread across most of that range,
    /// and the spread grows with the ceiling instead of staying a fixed
    /// additive window -- and a long failure stream must not grow the
    /// rolling window past the events that fit inside it. The jitter
    /// sequence is a deterministic stand-in for caller entropy: this
    /// guards the backoff composition (cap + jitter), not the entropy
    /// source the supervisor plugs in.
    #[test]
    #[ignore = "soak growth test; run with --ignored via scripts/soak.sh"]
    fn growth_soak_relaunch_spread_and_failure_window_stay_bounded() {
        let tenants = soak_ops(512).max(256) as usize;
        let base = Duration::from_millis(250);
        let ceiling_ms = 30_000u64;
        let mut delays_ms: Vec<u64> = Vec::with_capacity(tenants);
        // SplitMix64-style deterministic jitter sequence.
        let mut state: u64 = 0x853c_49e6_748f_ea9b;
        for _ in 0..tenants {
            state = state
                .wrapping_add(0x9e37_79b9_7f4a_7c15)
                .wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let mut backoff = RestartBackoff::new(base, Duration::from_millis(ceiling_ms));
            // Advance to the capped attempt (250 ms * 2^7 = 32 s > cap).
            for _ in 0..7 {
                backoff.next_delay(0);
            }
            assert_eq!(backoff.ceiling().as_millis() as u64, ceiling_ms);
            let jitter_ms = (state >> 11) % (ceiling_ms + 1);
            delays_ms.push(backoff.next_delay(jitter_ms).as_millis() as u64);
        }
        let lo = *delays_ms.iter().min().unwrap();
        let hi = *delays_ms.iter().max().unwrap();
        assert!(hi <= ceiling_ms, "delays in [{lo}, {hi}] over the ceiling");
        let spread = hi - lo;
        assert!(
            spread >= ceiling_ms * 4 / 5,
            "relaunch spread {spread} ms over {tenants} tenants"
        );
        let mut distinct: Vec<u64> = delays_ms.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert!(
            distinct.len() >= tenants / 2,
            "only {} distinct delays for {tenants} tenants",
            distinct.len()
        );
        println!(
            "OF_SOAK_SAMPLE {{\"metric\":\"of_host_relaunch_spread_ms\",\"value\":{spread},\"max\":{ceiling_ms},\"round\":0}}"
        );

        // Attempt counter saturates instead of overflowing, delay capped.
        let mut stubborn = RestartBackoff::new(base, Duration::from_secs(2));
        for _ in 0..10_000 {
            let d = stubborn.next_delay(999);
            assert!(d <= Duration::from_secs(2), "delay {d:?} over the cap");
        }

        // One failure per second for a long simulated run: the window
        // holds at most the events inside its 60 s span, and ages out
        // completely once the stream stops.
        let steps = soak_ops(20_000).max(5_000);
        let t0 = Instant::now();
        let mut window = FailureWindow::new(Duration::from_secs(60), 5);
        let mut max_events = 0usize;
        for i in 0..steps {
            let now = t0 + Duration::from_secs(i);
            window.record(now);
            max_events = max_events.max(window.events.len());
            assert!(
                window.events.len() <= 61,
                "window grew to {} events at step {i}",
                window.events.len()
            );
        }
        let after = window.count(t0 + Duration::from_secs(steps + 61));
        assert_eq!(after, 0, "window must drain after the stream stops");
        println!(
            "OF_SOAK_SAMPLE {{\"metric\":\"of_host_failure_window_events\",\"value\":{max_events},\"max\":61,\"round\":0,\"constant\":true,\"max_growth\":0}}"
        );
    }

    #[test]
    fn failure_window_trips_at_threshold() {
        let mut w = FailureWindow::new(Duration::from_secs(60), 3);
        let t0 = Instant::now();
        assert_eq!(w.record(t0), 1);
        assert_eq!(w.record(t0 + Duration::from_secs(10)), 2);
        assert!(!w.tripped(t0 + Duration::from_secs(10)));
        assert_eq!(w.record(t0 + Duration::from_secs(20)), 3);
        assert!(w.tripped(t0 + Duration::from_secs(20)));
        // Old events age out (only `> window` is pruned — t0 and t0+10
        // are still inside at t0+70? t0 is 70 s out → pruned, t0+10 is
        // exactly 60 s → kept, t0+20 is 50 s → kept).
        assert_eq!(w.count(t0 + Duration::from_secs(70)), 2);
        assert_eq!(w.count(t0 + Duration::from_secs(80)), 1);
        w.reset();
        assert_eq!(w.count(t0 + Duration::from_secs(80)), 0);
    }
}
