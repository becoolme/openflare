//! Bounded exponential restart backoff + rolling failure window.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Exponential backoff: `min(max, base * 2^attempt) + jitter`. Jitter is
/// injected (deterministic in tests); the cap is hard — retries never
/// grow unbounded.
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

    /// Next delay including `jitter_ms` (caller-drawn, e.g. OS entropy or
    /// a test sequence). Saturates on overflow.
    pub fn next_delay(&mut self, jitter_ms: u64) -> Duration {
        let factor = 1u64.checked_shl(self.attempt.min(20)).unwrap_or(u64::MAX);
        let delay = self
            .base
            .saturating_mul(factor as u32)
            .min(self.max)
            .saturating_add(Duration::from_millis(jitter_ms % 1_000));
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
        let mut b = RestartBackoff::new(Duration::from_millis(100), Duration::from_secs(2));
        assert_eq!(b.next_delay(0), Duration::from_millis(100));
        assert_eq!(b.next_delay(0), Duration::from_millis(200));
        assert_eq!(b.next_delay(0), Duration::from_millis(400));
        for _ in 0..30 {
            let d = b.next_delay(0);
            assert!(d <= Duration::from_secs(2) + Duration::from_millis(0));
        }
        b.reset();
        assert_eq!(b.next_delay(0), Duration::from_millis(100));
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
    /// first-retry delays drawn with a caller jitter bound of 1000 ms stay
    /// inside `[base, base + 1000 ms)` yet spread across most of that
    /// range -- and a long failure stream must not grow the rolling
    /// window past the events that fit inside it. The jitter sequence is
    /// a deterministic stand-in for caller entropy: this guards the
    /// backoff composition (cap + jitter), not the entropy source the
    /// supervisor plugs in.
    #[test]
    #[ignore = "soak growth test; run with --ignored via scripts/soak.sh"]
    fn growth_soak_relaunch_spread_and_failure_window_stay_bounded() {
        let tenants = soak_ops(512).max(256) as usize;
        let base = Duration::from_millis(250);
        let mut delays_ms: Vec<u64> = Vec::with_capacity(tenants);
        // SplitMix64-style deterministic jitter sequence in [0, 1000).
        let mut state: u64 = 0x853c_49e6_748f_ea9b;
        for _ in 0..tenants {
            state = state
                .wrapping_add(0x9e37_79b9_7f4a_7c15)
                .wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let jitter_ms = (state >> 11) % 1_000;
            let mut backoff = RestartBackoff::new(base, Duration::from_secs(30));
            delays_ms.push(backoff.next_delay(jitter_ms).as_millis() as u64);
        }
        let lo = *delays_ms.iter().min().unwrap();
        let hi = *delays_ms.iter().max().unwrap();
        assert!(lo >= 250 && hi < 250 + 1_000, "delays in [{lo}, {hi}]");
        let spread = hi - lo;
        assert!(
            spread >= 800,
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
            "OF_SOAK_SAMPLE {{\"metric\":\"of_host_relaunch_spread_ms\",\"value\":{spread},\"max\":999,\"round\":0}}"
        );

        // Attempt counter saturates instead of overflowing, delay capped.
        let mut stubborn = RestartBackoff::new(base, Duration::from_secs(2));
        for _ in 0..10_000 {
            let d = stubborn.next_delay(999);
            assert!(
                d <= Duration::from_millis(2_999),
                "delay {d:?} over cap + jitter"
            );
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
