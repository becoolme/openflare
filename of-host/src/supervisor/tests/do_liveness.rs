//! DO liveness watchdog tests (stage 4a).

use super::*;

// ---- Stage 4a: DO liveness watchdog ----

/// Counts `renew` calls and always succeeds with a fresh expiry.
struct CountingPlacement(Arc<std::sync::atomic::AtomicU32>);
impl DoPlacement for CountingPlacement {
    fn authoritative(&self) -> bool {
        true
    }
    fn renew_margin_ms(&self) -> u64 {
        120_000
    }
    fn kill_margin_ms(&self) -> u64 {
        60_000
    }
    fn acquire(
        &self,
        _s: &crate::do_placement::PlacementScope,
    ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
        Ok(crate::do_placement::PlacementLease {
            epoch: PlacementEpoch(1),
            expires_at_ms: wall_now_ms() + 300_000,
        })
    }
    fn renew(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<u64, PlacementError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(wall_now_ms() + 300_000)
    }
    fn fence(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        Ok(())
    }
}

fn live_actor(
    name: &str,
    liveness: Option<Duration>,
) -> (Actor, Arc<std::sync::atomic::AtomicU32>, std::path::PathBuf) {
    let n = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let deps = SupervisorDeps {
        placement: Arc::new(CountingPlacement(n.clone())),
        ..Default::default()
    };
    let mut a = test_actor(deps);
    a.do_liveness = liveness;
    (a, n, tmpdir(name))
}

fn renews(n: &Arc<std::sync::atomic::AtomicU32>) -> u32 {
    n.load(std::sync::atomic::Ordering::SeqCst)
}

fn ago(secs: u64) -> Instant {
    Instant::now() - Duration::from_secs(secs)
}

/// Watchdog OFF (default): renewal is exactly as before, even if a
/// stale `live_ok` were present.
#[tokio::test]
async fn do_liveness_off_renews_as_before() {
    let (mut a, n, dir) = live_actor("live-off", None);
    a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
    a.live_ok = Some((1, ago(3600)));
    a.service_do_leases(Instant::now());
    assert_eq!(renews(&n), 1);
    assert!(a.active.is_some());
}

/// Healthy proof of life: renewal proceeds.
#[tokio::test]
async fn do_liveness_healthy_renews() {
    let (mut a, n, dir) = live_actor("live-ok", Some(Duration::from_secs(5)));
    a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
    a.live_ok = Some((1, Instant::now()));
    a.service_do_leases(Instant::now());
    assert_eq!(renews(&n), 1);
}

/// workerd stall: renewal is withheld, the writer survives while
/// still before kill_due, and a re-check is armed.
#[tokio::test]
async fn do_liveness_stall_withholds_renewal_and_writer_survives() {
    let (mut a, n, dir) = live_actor("live-stall", Some(Duration::from_secs(5)));
    a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
    a.live_ok = Some((1, ago(30)));
    a.service_do_leases(Instant::now());
    assert_eq!(renews(&n), 0, "stalled host must not renew");
    assert!(a.active.is_some(), "kill_due is a minute out");
    assert!(a.do_lease_wake.is_some(), "re-check armed");
}

/// A late proof (recovery) before kill_due resumes renewal.
#[tokio::test]
async fn do_liveness_recovery_resumes_renewal() {
    let (mut a, n, dir) = live_actor("live-recover", Some(Duration::from_secs(5)));
    a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
    a.live_ok = Some((1, ago(30)));
    a.service_do_leases(Instant::now());
    assert_eq!(renews(&n), 0);
    a.live_probe = Some((1, 7, Instant::now()));
    a.on_live_probe_result(1, 7, true);
    assert!(a.live_probe.is_none());
    a.service_do_leases(Instant::now());
    assert_eq!(renews(&n), 1);
}

/// A failed probe never counts as proof.
#[tokio::test]
async fn do_liveness_failed_probe_is_not_proof() {
    let (mut a, _n, dir) = live_actor("live-fail", Some(Duration::from_secs(5)));
    a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
    let old = ago(30);
    a.live_ok = Some((1, old));
    a.on_live_probe_result(1, 1, false);
    assert_eq!(a.live_ok, Some((1, old)));
    assert!(a.do_workerd_stalled(Instant::now()));
}

/// Stall inside the kill margin: the existing renew-fail path
/// stops the writer before the lease can be relied on.
#[tokio::test]
async fn do_liveness_stall_inside_kill_margin_kills_writer() {
    let (mut a, n, dir) = live_actor("live-kill", Some(Duration::from_secs(5)));
    a.active = Some(fake_live_gen(&dir, wall_now_ms() + 1_000).await);
    a.live_ok = Some((1, ago(30)));
    a.service_do_leases(Instant::now());
    assert_eq!(renews(&n), 0);
    assert!(a.active.is_none(), "writer stopped by the kill path");
}

/// Actor-loop lateness: the lease wake fired far later than armed.
#[tokio::test]
async fn do_liveness_actor_lateness_withholds_renewal() {
    let (mut a, n, dir) = live_actor("live-late", Some(Duration::from_secs(5)));
    a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
    a.live_ok = Some((1, Instant::now()));
    a.do_lease_wake = Some(ago(30));
    a.service_do_leases(Instant::now());
    assert_eq!(renews(&n), 0);
    assert!(a.active.is_some());
}

/// A proof for another generation neither vouches for nor stalls
/// the active one (the first sight of a generation is re-seeded).
#[tokio::test]
async fn do_liveness_proof_is_per_generation() {
    let (mut a, _n, dir) = live_actor("live-gen", Some(Duration::from_secs(5)));
    a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
    a.live_ok = Some((99, ago(30)));
    assert!(!a.do_workerd_stalled(Instant::now()));
    a.on_live_probe_result(99, 1, true);
    assert_eq!(
        a.live_ok.map(|(g, _)| g),
        Some(99),
        "other gen result ignored"
    );
}

/// The withheld counter counts actual withheld renewals: a stalled
/// host whose lease is not yet inside the renew window withholds
/// nothing; inside it, exactly one per attempt.
#[tokio::test]
async fn do_liveness_withheld_metric_counts_only_withheld_renewals() {
    let (mut a, n, dir) = live_actor("live-metric", Some(Duration::from_secs(5)));
    a.tenant_id = "withheld-metric-tenant".into();
    let line = |a: &Actor| {
        crate::metrics::registry()
            .render()
            .lines()
            .filter(|l| {
                l.starts_with("of_host_do_liveness_withheld_total")
                    && l.contains(a.tenant_id.as_str())
            })
            .count()
    };
    a.active = Some(fake_live_gen(&dir, wall_now_ms() + 36_000_000).await);
    a.live_ok = Some((1, ago(30)));
    a.service_do_leases(Instant::now());
    assert_eq!(line(&a), 0, "outside the renew window nothing is withheld");
    a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
    a.live_ok = Some((1, ago(30)));
    a.service_do_leases(Instant::now());
    assert_eq!(renews(&n), 0);
    assert_eq!(line(&a), 1);
}

/// No heartbeat/waituntil endpoint: the watchdog is inert (renews as
/// before) and says so once.
#[tokio::test]
async fn do_liveness_without_signal_endpoint_warns_once_and_stays_inert() {
    let (mut a, n, dir) = live_actor("live-nosig", Some(Duration::from_secs(5)));
    let mut g = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    g.spec.heartbeat_endpoint = None;
    g.spec.waituntil_endpoint = None;
    a.active = Some(g);
    assert!(!a.live_no_signal_warned);
    a.drive_do_liveness(Instant::now());
    assert!(a.live_no_signal_warned);
    a.service_do_leases(Instant::now());
    assert_eq!(renews(&n), 1, "inert watchdog never withholds");
}
