//! `Host -> RouteTarget` route table, built exclusively from a verified
//! `compute.desired` snapshot. A hostname resolves either to a worker
//! (`worker.routes[].hostname`) or to a standalone container port
//! (`standaloneContainers[].routes[]`); hostnames are globally unique
//! across both per the snapshot validator. Exact-match only — no fuzzy
//! matching, no wildcard, no cross-tenant fallback.

use snapshot_protocol::compute_desired::ComputeDesired;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Where a hostname routes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteTarget {
    /// A worker served by the tenant's workerd process.
    Worker(WorkerRoute),
    /// A standalone container port, reached through the runner's
    /// per-port unix socket
    /// (`<runtime_dir>/<tenantId>/<containerId>/<portName>.sock`).
    Container(ContainerRoute),
}

impl RouteTarget {
    /// Owning tenant, whatever the target kind.
    pub fn tenant_id(&self) -> &str {
        match self {
            Self::Worker(w) => &w.tenant_id,
            Self::Container(c) => &c.tenant_id,
        }
    }

    /// The worker route, when this is one.
    pub fn as_worker(&self) -> Option<&WorkerRoute> {
        match self {
            Self::Worker(w) => Some(w),
            Self::Container(_) => None,
        }
    }
}

/// A standalone container port target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerRoute {
    /// Tenant owning the container.
    pub tenant_id: String,
    /// Container id (`[A-Za-z0-9_.:-]`, validated by the snapshot).
    pub container_id: String,
    /// Declared port name the route targets.
    pub port_name: String,
}

/// A worker target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkerRoute {
    /// Tenant owning the worker.
    pub tenant_id: String,
    /// Worker serving this hostname.
    pub worker_id: String,
    /// T31c: the worker's socket fronts a `router-<id>` system worker —
    /// only then is the `x-of-asset-route` response marker honored for
    /// metrics (a legacy worker cannot self-label as an asset hit).
    pub assets_first: bool,
    /// IMG1: the worker declares an `images` binding — the ingress owns
    /// `/cdn-cgi/image/` for its hostnames (transforms run through the
    /// per-worker `facade-images` socket). Without the binding the path
    /// falls through to tenant code untouched.
    pub images: bool,
    /// PREVIEW: the version this route serves AS A PREVIEW (either a
    /// preview instance or the active version reached through a preview
    /// hostname). `None` for production hostnames. The ingress stamps
    /// `x-of-preview-version` on every such response so a preview can
    /// never be mistaken for production traffic, and requires a signed
    /// token bound to this `(version_id, worker_id)` pair.
    pub preview: Option<PreviewBinding>,
    /// Version currently serving this route (cache key input; previews
    /// carry the preview version).
    pub version_id: String,
    /// Internal workerd instance that actually serves this route. Equal
    /// to `worker_id` normally; a weighted traffic split may pick a
    /// deterministic synthetic instance for one of the alternate versions
    /// while metrics/logs stay attributed to `worker_id`.
    pub endpoint_worker_id: String,
    /// Weighted traffic split candidates. Empty for the single-version
    /// case (the route serves `activeVersion` as before).
    pub traffic_split: Vec<TrafficSplitRoute>,
    /// Workers Cache config (absent = cache off). Resolved from the
    /// signed snapshot per worker; never from a client header.
    pub cache: Option<snapshot_protocol::compute_desired::CacheDesired>,
    /// Include normalized paths in per-host traffic analytics for this
    /// worker. Off unless the signed observability config opts in.
    pub traffic_collect_paths: bool,
}

/// What a preview route is authorized to serve. `worker_id` is the
/// PRODUCTION worker (the token audience), not the preview instance id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewBinding {
    pub version_id: String,
    pub worker_id: String,
}

/// One weighted traffic-split route candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficSplitRoute {
    /// Version served by this candidate.
    pub version_id: String,
    /// Workerd instance endpoint for this version (the production worker
    /// for `activeVersion`, a synthetic instance for other versions).
    pub endpoint_worker_id: String,
    /// Integer request share; the snapshot validator proves the entries
    /// sum to 100.
    pub percentage: u32,
}

impl WorkerRoute {
    /// Resolve a production request: single-version routes and preview
    /// routes borrow unchanged; a weighted split picks one entry per
    /// request.
    pub fn route_for_request(&self) -> std::borrow::Cow<'_, WorkerRoute> {
        if self.preview.is_some() || self.traffic_split.is_empty() {
            std::borrow::Cow::Borrowed(self)
        } else {
            std::borrow::Cow::Owned(self.select_version(traffic_split_sample()))
        }
    }

    /// Resolve a per-request route: for a single-version route this is a
    /// clone of the same route; for a weighted split it picks one entry
    /// proportional to `percentage` from a caller-supplied uniform sample.
    pub fn select_version(&self, sample: u32) -> WorkerRoute {
        if self.traffic_split.is_empty() {
            return self.clone();
        }
        let total: u64 = self
            .traffic_split
            .iter()
            .map(|e| u64::from(e.percentage))
            .sum();
        if total == 0 {
            return self.clone();
        }
        let mut pick = u64::from(sample) % total;
        for entry in &self.traffic_split {
            let weight = u64::from(entry.percentage);
            if pick < weight {
                let mut route = self.clone();
                route.version_id = entry.version_id.clone();
                route.endpoint_worker_id = entry.endpoint_worker_id.clone();
                return route;
            }
            pick -= weight;
        }
        self.clone()
    }
}

/// Uniform random sample for one request's traffic-split choice. Uses the
/// existing UUID v4 OS-random source; `select_version` takes it modulo the
/// total weight (100).
pub fn traffic_split_sample() -> u32 {
    let bytes = uuid::Uuid::new_v4();
    u32::from_le_bytes([
        bytes.as_bytes()[0],
        bytes.as_bytes()[1],
        bytes.as_bytes()[2],
        bytes.as_bytes()[3],
    ])
}

/// Immutable host→target map. Swapped atomically (`ArcSwap`) on each
/// converge — never mutated in place.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteTable {
    pub(crate) security: HashMap<String, Arc<crate::edge_security::Compiled>>,
    // Workers can be held on the previous generation while App routes advance.
    held_security: HashMap<String, Arc<crate::edge_security::Compiled>>,
    // Tenants whose policy from `next` failed to compile; publishing keeps
    // their previously applied policy rather than silently dropping it.
    rejected_security: HashSet<String>,
    map: Arc<HashMap<String, RouteTarget>>,
    /// Configured worker hostnames withheld until their tenant first
    /// serves. They are temporary cold-start gaps, never unknown hosts,
    /// even when another tenant has already installed the first table.
    /// Each maps to its tenant so a held cold-start request is charged
    /// to the tenant that owns the hostname.
    pending: Arc<HashMap<String, String>>,
    /// Whether this table is the first usable installation (or a later
    /// one). The default table is not installed: a cold start whose
    /// routes are all withheld has no definitive host answer yet.
    installed: bool,
    /// Dev-only catch-all target — populated when the desired doc
    /// contains exactly ONE worker (the `of dev` shape). The ingress
    /// consults it only when its `devCatchAll` allow-list matches the
    /// request Host, so production routing is byte-identical to before.
    catch_all: Option<RouteTarget>,
}

/// Host header bounds: 253 chars total (DNS hostname limit).
pub const MAX_HOST_LEN: usize = 253;

/// Normalize a `Host` header value into a lookup key:
/// lowercase, strip any port suffix or IPv6 brackets, reject empty,
/// over-length, or non-DNS characters (`[a-z0-9.-]`; spaces, `@`, `/` …
/// are not hostnames). Returns `None` on any malformed input —
/// fail closed.
///
/// `_` is accepted here for exactly one reason: preview hostnames are
/// `<versionId>--<worker>.<previewDomain>` and version ids carry a
/// `of_` prefix. Production hostnames are validated by
/// `compute_desired::valid_hostname` (which never allows `_`), so
/// accepting `_` can only ever match a preview route — it cannot widen
/// or shadow production routing.
pub fn normalize_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_HOST_LEN + 64 {
        return None;
    }
    // Strip `:<port>` — a single trailing colon+digits suffix. Bracketed
    // IPv6 literals are not valid route hostnames here; reject '['.
    if raw.contains('[') || raw.contains(']') {
        return None;
    }
    let host = match raw.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => raw,
    };
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return None;
    }
    let allowed =
        |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_';
    if !host.bytes().all(allowed) {
        // Lowercase first, then re-check.
        let lower = host.to_ascii_lowercase();
        if !lower.bytes().all(allowed) {
            return None;
        }
        return finish_host(lower);
    }
    finish_host(host.to_string())
}

fn finish_host(host: String) -> Option<String> {
    // Labels must be non-empty (rejects `..`, leading/trailing dots).
    if host.split('.').any(|label| label.is_empty()) {
        return None;
    }
    Some(host)
}

impl RouteTable {
    pub(crate) fn security_for(
        &self,
        target: &RouteTarget,
    ) -> Option<&crate::edge_security::Compiled> {
        let team = target.tenant_id();
        if matches!(target, RouteTarget::Worker(_)) {
            if let Some(old) = self.held_security.get(team) {
                return Some(old);
            }
        }
        self.security.get(team).map(Arc::as_ref)
    }

    pub(crate) fn is_installed(&self) -> bool {
        self.installed
    }

    pub(crate) fn host_pending(&self, host: &str) -> bool {
        self.pending.contains_key(host)
    }

    /// Tenant owning a pending (cold-start) hostname.
    pub(crate) fn pending_tenant(&self, host: &str) -> Option<&str> {
        self.pending.get(host).map(String::as_str)
    }

    pub(crate) fn mark_installed(&mut self) {
        self.installed = true;
    }

    #[cfg(test)]
    pub(crate) fn test_route(host: &str, target: RouteTarget) -> Self {
        Self {
            map: Arc::new(HashMap::from([(host.to_owned(), target)])),
            ..Self::default()
        }
    }

    /// Build from a verified snapshot, production hostnames only.
    ///
    /// Preview hostnames stay unroutable here: the preview domain is host
    /// configuration, so a caller that does not know it must not invent
    /// one. `of-host` uses [`Self::from_desired_with_preview_domain`].
    pub fn from_desired(desired: &ComputeDesired) -> Self {
        Self::from_desired_with_preview_domain(desired, None)
    }

    /// Build from a verified snapshot plus the host's `[preview] domain`.
    ///
    /// Production routing is byte-identical whether or not a preview
    /// domain is configured; with `preview_domain = None` no preview
    /// hostname resolves at all (every `<…>.preview` request is a 404 —
    /// the feature is off by default).
    ///
    /// When configured, each preview instance and each worker's ACTIVE
    /// version earns one derived hostname:
    /// `<versionId>--<productionWorkerName>.<previewDomain>`. The host is
    /// never taken from the snapshot, so a signed snapshot can neither
    /// invent a preview domain nor shadow a production hostname: derived
    /// entries never overwrite an existing route, and production
    /// hostnames cannot contain the `_` that every version id carries.
    pub fn from_desired_with_preview_domain(
        desired: &ComputeDesired,
        preview_domain: Option<&str>,
    ) -> Self {
        Self::from_snapshot(desired, desired, preview_domain)
    }

    /// Build for a pod that serves `served` (the verified snapshot
    /// narrowed to its assignment) out of the full `verified` snapshot.
    ///
    /// Worker routes come from `served` only: an unassigned worker is not
    /// running here. Standalone-container routes come from `verified`:
    /// containers are not partitioned across pods (the runner owns them
    /// and every pod reaches its per-port sockets), and a container-only
    /// tenant has no worker to pull it into any pod's assignment — so
    /// every pod serves every container hostname. `verified` is already
    /// signed authority; reading it never widens what the snapshot says.
    pub fn from_snapshot(
        served: &ComputeDesired,
        verified: &ComputeDesired,
        preview_domain: Option<&str>,
    ) -> Self {
        let desired = served;
        let mut map = HashMap::new();
        // Single-worker desired docs get a catch-all candidate; the
        // ingress decides (via the devCatchAll allow-list) whether to
        // honor it.
        let mut only_target: Option<WorkerRoute> = None;
        let mut worker_count = 0usize;
        for tenant in &desired.tenants {
            for worker in &tenant.workers {
                worker_count += 1;
                let target = Self::target_for(tenant, worker);
                only_target = Some(target.clone());
                for route in &worker.routes {
                    // Snapshot validation guarantees global uniqueness;
                    // a duplicate still fails closed (first wins, never
                    // overwrites — the snapshot itself is trusted).
                    map.entry(route.hostname.to_ascii_lowercase())
                        .or_insert_with(|| RouteTarget::Worker(target.clone()));
                }
            }
        }
        // Standalone containers: one entry per declared route, inserted
        // only after EVERY tenant's worker routes so a container can never
        // shadow a worker hostname (or another container's) even if a
        // duplicate slipped past validation — first wins, never overwrites.
        // NOTE: a container hostname that collides with a worker assigned
        // to ANOTHER pod is not shadowed here either: validation already
        // rejects cross-kind duplicates, and the cell-router owns pod
        // selection for worker hostnames.
        for tenant in &verified.tenants {
            for ctr in &tenant.standalone_containers {
                for route in &ctr.routes {
                    map.entry(route.hostname.to_ascii_lowercase())
                        .or_insert_with(|| {
                            RouteTarget::Container(ContainerRoute {
                                tenant_id: tenant.tenant_id.clone(),
                                container_id: ctr.container_id.clone(),
                                port_name: route.port_name.clone(),
                            })
                        });
                }
            }
        }
        if let Some(domain) = preview_domain.filter(|d| !d.is_empty()) {
            for tenant in &desired.tenants {
                for worker in &tenant.workers {
                    // A preview instance is named after the PRODUCTION
                    // worker it previews (`preview.workerId`); the
                    // active version is named after its own worker. The
                    // token audience is always the production worker id.
                    let (version_id, owner_id, name) = match &worker.preview {
                        Some(preview) => (
                            preview.version_id.clone(),
                            preview.worker_id.clone(),
                            tenant
                                .workers
                                .iter()
                                .find(|w| w.worker_id == preview.worker_id)
                                .map(|w| w.name.as_str())
                                .unwrap_or(worker.name.as_str()),
                        ),
                        None => (
                            worker.active_version.version_id.clone(),
                            worker.worker_id.clone(),
                            worker.name.as_str(),
                        ),
                    };
                    let host = format!("{}--{}.{}", version_id, name, domain).to_ascii_lowercase();
                    if map.contains_key(&host) {
                        // Never overwrite a production hostname (or an
                        // earlier preview) with a derived one.
                        continue;
                    }
                    let mut target = Self::target_for(tenant, worker);
                    target.preview = Some(PreviewBinding {
                        version_id,
                        worker_id: owner_id,
                    });
                    map.insert(host, RouteTarget::Worker(target));
                }
            }
        }
        let mut security = HashMap::new();
        let mut rejected_security = HashSet::new();
        for tenant in &verified.tenants {
            let Some(policy) = &tenant.edge_security else {
                continue;
            };
            match crate::edge_security::Compiled::new(policy) {
                Ok(compiled) => {
                    security.insert(tenant.tenant_id.clone(), Arc::new(compiled));
                }
                Err(err) => {
                    rejected_security.insert(tenant.tenant_id.clone());
                    tracing::error!(
                        tenant = %tenant.tenant_id,
                        error = %err,
                        "refusing invalid edge security policy"
                    );
                }
            }
        }
        Self {
            held_security: HashMap::new(),
            security,
            rejected_security,
            map: Arc::new(map),
            pending: Arc::new(HashMap::new()),
            installed: false,
            catch_all: (worker_count == 1)
                .then_some(only_target)
                .flatten()
                .map(RouteTarget::Worker),
        }
    }

    /// Publish `next` without letting a tenant whose applied generation
    /// is not ready yet take its routes live.
    ///
    /// `hold_back(tenant_id)` must answer `true` for tenants that are
    /// part of the new snapshot but whose current generation cannot
    /// serve it yet (still switching, or latched `SwitchFailed`); it
    /// must answer `false` for tenants that left the snapshot, or that
    /// have no workers to gate (container-only / explicitly empty).
    ///
    /// For a held-back tenant:
    ///
    /// - a hostname only `next` knows is NOT published — the old
    ///   generation does not serve it;
    /// - every hostname this table already routes keeps its previous
    ///   target, including hostnames `next` dropped or moved.
    ///
    /// Every other route comes verbatim from `next`. Container routes
    /// are never gated: the runner owns them, and worker readiness does
    /// not describe them.
    ///
    /// A withheld hostname on a tenant with no previously published
    /// worker route is a cold-start `pending` entry: the ingress can
    /// answer a retryable startup error instead of the definitive
    /// unknown-host one. Once the tenant has worker routes live, new
    /// hostnames stay invisible instead, preserving the exact previous
    /// generation table through a switch. The table as a whole counts
    /// as installed once it carries one hostname, or immediately when
    /// the desired snapshot intentionally declares none.
    pub fn publish_when_ready(
        previous: &RouteTable,
        next: RouteTable,
        hold_back: impl Fn(&str) -> bool,
    ) -> RouteTable {
        let mut map: HashMap<String, RouteTarget> = HashMap::new();
        let mut pending = HashMap::new();
        let previously_serving: HashSet<&str> = previous
            .map
            .values()
            .chain(previous.catch_all.iter())
            .filter_map(|target| match target {
                RouteTarget::Worker(_) => Some(target.tenant_id()),
                RouteTarget::Container(_) => None,
            })
            .collect();
        let next_empty = next.map.is_empty() && next.catch_all.is_none();
        // `next` is authoritative except for a held-back tenant's
        // worker routes: those resolve to the entry the previous
        // generation published, if any.
        for (host, target) in next.map.iter() {
            let held = matches!(target, RouteTarget::Worker(_)) && hold_back(target.tenant_id());
            if held {
                let previous_worker = previous.map.get(host).filter(|prev| {
                    matches!(prev, RouteTarget::Worker(_)) && prev.tenant_id() == target.tenant_id()
                });
                if let Some(prev) = previous_worker {
                    map.insert(host.clone(), prev.clone());
                } else if !previously_serving.contains(target.tenant_id()) {
                    // Cold-start gap only. A served tenant's new route
                    // stays invisible (404) until its generation flips,
                    // preserving the issue #411 previous-generation table.
                    pending.insert(host.clone(), target.tenant_id().to_owned());
                }
            } else {
                map.insert(host.clone(), target.clone());
            }
        }
        // A held-back tenant's previous worker routes survive even when
        // `next` dropped or renamed them: the old generation still
        // answers those hostnames.
        for (host, target) in previous.map.iter() {
            if !matches!(target, RouteTarget::Worker(_)) || !hold_back(target.tenant_id()) {
                continue;
            }
            map.entry(host.clone()).or_insert_with(|| target.clone());
        }
        let catch_all = match next.catch_all {
            Some(ref target) if !hold_back(target.tenant_id()) => next.catch_all.clone(),
            // The single worker `next` would make catch-all is held back:
            // keep the previous single-worker fallback until it serves.
            Some(_) => previous.catch_all.clone(),
            // `next` has no single-worker shape; a held-back previous
            // catch-all (dev only) stays until its generation serves.
            None => match previous.catch_all {
                Some(ref target) if hold_back(target.tenant_id()) => previous.catch_all.clone(),
                _ => None,
            },
        };
        let mut held_security = HashMap::new();
        for target in map.values().chain(catch_all.iter()) {
            let team = target.tenant_id();
            if matches!(target, RouteTarget::Worker(_)) && hold_back(team) {
                if let Some(policy) = previous
                    .held_security
                    .get(team)
                    .or_else(|| previous.security.get(team))
                {
                    held_security
                        .entry(team.to_owned())
                        .or_insert_with(|| policy.clone());
                }
            }
        }
        let mut security = next.security;
        for team in &next.rejected_security {
            if let Some(policy) = previous
                .held_security
                .get(team)
                .or_else(|| previous.security.get(team))
            {
                security.insert(team.clone(), policy.clone());
            }
        }
        let installed = previous.installed || !map.is_empty() || catch_all.is_some() || next_empty;
        Self {
            held_security,
            security,
            rejected_security: next.rejected_security,
            map: Arc::new(map),
            pending: Arc::new(pending),
            installed,
            catch_all,
        }
    }

    /// Route target for one desired worker entry.
    pub(crate) fn target_for(
        tenant: &snapshot_protocol::compute_desired::TenantDesired,
        worker: &snapshot_protocol::compute_desired::WorkerDesired,
    ) -> WorkerRoute {
        let assets_first = worker.bindings.iter().any(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::Assets(a) => {
                a.assets_first_enabled()
            }
            _ => false,
        });
        let images = worker.bindings.iter().any(|b| {
            matches!(
                b,
                snapshot_protocol::compute_desired::BindingDesired::Images(_)
            )
        });
        let traffic_split: Vec<TrafficSplitRoute> = worker
            .traffic_split
            .iter()
            .map(|entry| TrafficSplitRoute {
                version_id: entry.version_id.clone(),
                endpoint_worker_id: if entry.version_id == worker.active_version.version_id {
                    worker.worker_id.clone()
                } else {
                    snapshot_protocol::traffic_split::traffic_split_instance_id(
                        &worker.worker_id,
                        &entry.version_id,
                    )
                },
                percentage: entry.percentage,
            })
            .collect();
        WorkerRoute {
            tenant_id: tenant.tenant_id.clone(),
            worker_id: worker.worker_id.clone(),
            assets_first,
            images,
            preview: None,
            version_id: worker.active_version.version_id.clone(),
            endpoint_worker_id: worker.worker_id.clone(),
            traffic_split,
            cache: worker.cache.clone(),
            traffic_collect_paths: worker
                .observability
                .as_ref()
                .and_then(|o| o.traffic_analytics.as_ref())
                .is_some_and(|t| t.collect_paths),
        }
    }

    /// Exact-match lookup on a normalized host.
    pub fn lookup(&self, normalized_host: &str) -> Option<&RouteTarget> {
        self.map.get(normalized_host)
    }

    /// Worker-only lookup (tests / diagnostics).
    #[cfg(test)]
    pub fn lookup_worker(&self, normalized_host: &str) -> Option<&WorkerRoute> {
        self.lookup(normalized_host)
            .and_then(RouteTarget::as_worker)
    }

    /// Dev-mode fallback: the single worker this desired doc contains,
    /// if and only if there is exactly one — never a guess between
    /// multiple tenants/workers.
    pub fn catch_all(&self) -> Option<&RouteTarget> {
        self.catch_all.as_ref()
    }

    /// Route count (diagnostics).
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Empty check.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_port_and_form() {
        assert_eq!(
            normalize_host("App.Example.COM"),
            Some("app.example.com".into())
        );
        assert_eq!(
            normalize_host("app.example.com:443"),
            Some("app.example.com".into())
        );
        assert_eq!(
            normalize_host("app.example.com:0"),
            Some("app.example.com".into())
        );
        assert_eq!(normalize_host("a.b.c"), Some("a.b.c".into()));
        // PREVIEW: version ids carry a `of_` prefix, so a preview Host
        // needs `_`. Production hostnames can never contain it (the
        // snapshot validator refuses), so this cannot widen routing.
        assert_eq!(
            normalize_host("of_abc123--edge-api.preview.example.com:443"),
            Some("of_abc123--edge-api.preview.example.com".into())
        );
        assert_eq!(
            normalize_host("OF_ABC123--Edge-API.Preview.Example.COM"),
            Some("of_abc123--edge-api.preview.example.com".into())
        );
        // Invalid charset / shape → reject.
        for bad in [
            "",
            " ",
            "app..example.com",
            ".app.com",
            "app.com.",
            "app example.com",
            "app/example.com",
            "user@app.com",
            "[::1]",
            "[::1]:80",
            "app.com:abc",
            ":80",
            &"a".repeat(300),
        ] {
            assert_eq!(normalize_host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn edge_security_survives_repeated_worker_holdbacks() {
        let mut old = RouteTable::from_desired(&preview_desired());
        let team = old
            .lookup("api.example.com")
            .unwrap()
            .tenant_id()
            .to_owned();
        let policy = serde_json::from_str(r#"{"lists":{},"rules":[]}"#).unwrap();
        old.security.insert(
            team,
            Arc::new(crate::edge_security::Compiled::new(&policy).unwrap()),
        );
        for _ in 0..2 {
            old = RouteTable::publish_when_ready(&old, RouteTable::default(), |_| true);
            assert!(old
                .security_for(old.lookup("api.example.com").unwrap())
                .is_some());
        }
        let ready = RouteTable::publish_when_ready(
            &old,
            RouteTable::from_desired(&preview_desired()),
            |_| false,
        );
        assert!(ready
            .security_for(ready.lookup("api.example.com").unwrap())
            .is_none());
    }

    #[test]
    fn edge_security_invalid_policy_is_not_silently_applied() {
        let policy = |cidr: &str| {
            serde_json::from_value(serde_json::json!({
                "lists": {},
                "rules": [{
                    "id": "r", "action": "block", "resource": "", "port": "", "host": "",
                    "rate": 1, "period": 60, "burst": 1, "simulate": false,
                    "groups": [[{"field": "ip", "name": "", "op": "is", "value": cidr}]]
                }]
            }))
            .unwrap()
        };
        let valid = policy("192.0.2.0/24");
        let invalid = policy("192.0.2.5/24");
        let mut desired = preview_desired();
        desired.tenants[0].edge_security = Some(valid);
        let previous = RouteTable::from_desired(&desired);
        let applied = previous.security.get("t1").cloned().unwrap();

        let mut desired = preview_desired();
        desired.tenants[0].edge_security = Some(invalid);
        let next = RouteTable::from_desired(&desired);
        assert!(next
            .security_for(next.lookup("api.example.com").unwrap())
            .is_none());
        let published = RouteTable::publish_when_ready(&previous, next, |_| false);
        assert_eq!(published.security.get("t1"), Some(&applied));
    }

    #[test]
    fn traffic_split_target_selects_versions_by_weight() {
        let desired: ComputeDesired = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "cellId": "cell",
            "revision": 1,
            "tenants": [{
                "tenantId": "t1",
                "workers": [{
                    "workerId": "w1",
                    "name": "api",
                    "activeVersion": {
                        "versionId": "v1",
                        "artifactDigest": "a".repeat(64),
                        "compatibilityDate": "2026-01-01",
                        "compatibilityFlags": []
                    },
                    "bindings": [],
                    "routes": [{"hostname": "api.example.com"}],
                    "crons": [],
                    "trafficSplit": [
                        {"versionId": "v1", "artifactDigest": "a".repeat(64), "percentage": 25},
                        {"versionId": "v2", "artifactDigest": "b".repeat(64), "percentage": 75}
                    ],
                    "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 0, "outboundConnections": 0}
                }]
            }]
        }))
        .expect("split desired decodes");
        let table = RouteTable::from_desired(&desired);
        let route = table.lookup_worker("api.example.com").unwrap();
        assert_eq!(route.worker_id, "w1");
        assert_eq!(route.endpoint_worker_id, "w1");
        assert_eq!(route.version_id, "v1");
        assert_eq!(route.traffic_split.len(), 2);
        assert_eq!(route.traffic_split[0].endpoint_worker_id, "w1");
        let synthetic = snapshot_protocol::traffic_split::traffic_split_instance_id("w1", "v2");
        assert_eq!(route.traffic_split[1].endpoint_worker_id, synthetic);

        let mut v1 = 0;
        let mut v2 = 0;
        for sample in 0..100u32 {
            let picked = route.select_version(sample);
            assert_eq!(picked.worker_id, "w1");
            if picked.version_id == "v1" {
                v1 += 1;
                assert_eq!(picked.endpoint_worker_id, "w1");
            } else {
                assert_eq!(picked.version_id, "v2");
                assert_eq!(picked.endpoint_worker_id, synthetic);
                v2 += 1;
            }
        }
        assert_eq!((v1, v2), (25, 75));
        // A zero-weight entry is never picked.
        let zero = route.select_version(24);
        assert_eq!(zero.version_id, "v1");
        let zero = route.select_version(25);
        assert_eq!(zero.version_id, "v2");
    }

    #[test]
    fn single_version_target_keeps_active_behavior() {
        let desired = desired_routes(1, &[("w1", "api.example.com")]);
        let table = RouteTable::from_desired(&desired);
        let route = table.lookup_worker("api.example.com").unwrap();
        assert!(route.traffic_split.is_empty());
        assert_eq!(route.endpoint_worker_id, "w1");
        let picked = route.select_version(42);
        assert_eq!(picked.version_id, route.version_id);
        assert_eq!(picked.endpoint_worker_id, "w1");
    }

    #[test]
    fn split_without_active_version_uses_synthetic_instances_only() {
        let mut desired = desired_routes(1, &[("w1", "api.example.com")]);
        desired.tenants[0].workers[0].traffic_split =
            vec![snapshot_protocol::compute_desired::TrafficSplitDesired {
                version_id: "v-new".into(),
                artifact_digest: "b".repeat(64),
                percentage: 100,
            }];
        let table = RouteTable::from_desired(&desired);
        let route = table.lookup_worker("api.example.com").unwrap();
        let synthetic = snapshot_protocol::traffic_split::traffic_split_instance_id("w1", "v-new");
        let picked = route.select_version(0);
        assert_eq!(picked.version_id, "v-new");
        assert_eq!(picked.endpoint_worker_id, synthetic);
    }

    fn preview_desired() -> ComputeDesired {
        use snapshot_protocol::compute_desired::{
            BindingDesired, PreviewDesired, RouteDesired, TenantDesired, VersionDesired,
            WorkerDesired, WorkerQuotas,
        };
        let version = |id: &str| VersionDesired {
            version_id: id.into(),
            artifact_digest: "d".repeat(64),
            compatibility_date: "2024-01-01".into(),
            compatibility_flags: vec![],
            tag: String::new(),
            created_at: String::new(),
        };
        let quotas = WorkerQuotas {
            cpu_ms: 50,
            memory_mb: 128,
            subrequests: 0,
            outbound_connections: 0,
        };
        ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 3,
            tenants: vec![TenantDesired {
                networks: Vec::new(),
                edge_security: None,
                standalone_containers: Vec::new(),
                tenant_id: "t1".into(),
                workers: vec![
                    WorkerDesired {
                        network_id: None,
                        tcp_routes: Vec::new(),
                        cache: None,
                        containers: vec![],
                        worker_id: "w1".into(),
                        name: "edge-api".into(),
                        active_version: version("of_active"),
                        bindings: vec![],
                        routes: vec![RouteDesired {
                            hostname: "api.example.com".into(),
                        }],
                        crons: vec![],
                        queue_consumers: vec![],
                        durable_object_classes: vec![],
                        workflows: vec![],
                        tail_consumers: vec![],
                        streaming_tail_consumers: vec![],
                        observability: None,
                        quotas: quotas.clone(),
                        preview: None,
                        traffic_split: Vec::new(),
                        placement_generation: 0,
                    },
                    WorkerDesired {
                        network_id: None,
                        tcp_routes: Vec::new(),
                        cache: None,
                        containers: vec![],
                        worker_id: "w1.pv01234567".into(),
                        name: "edge-api-pv01234567".into(),
                        active_version: version("of_preview"),
                        bindings: vec![],
                        routes: vec![],
                        crons: vec![],
                        queue_consumers: vec![],
                        durable_object_classes: vec![],
                        workflows: vec![],
                        tail_consumers: vec![],
                        streaming_tail_consumers: vec![],
                        observability: None,
                        quotas: quotas.clone(),
                        preview: Some(PreviewDesired {
                            worker_id: "w1".into(),
                            version_id: "of_preview".into(),
                        }),
                        traffic_split: Vec::new(),
                        placement_generation: 0,
                    },
                    WorkerDesired {
                        network_id: None,
                        tcp_routes: Vec::new(),
                        cache: None,
                        containers: vec![],
                        worker_id: "w2".into(),
                        name: "assets".into(),
                        active_version: version("of_active2"),
                        bindings: vec![BindingDesired::Images(
                            snapshot_protocol::compute_desired::ImagesBinding {
                                name: "IMAGES".into(),
                            },
                        )],
                        routes: vec![RouteDesired {
                            hostname: "img.example.com".into(),
                        }],
                        crons: vec![],
                        queue_consumers: vec![],
                        durable_object_classes: vec![],
                        workflows: vec![],
                        tail_consumers: vec![],
                        streaming_tail_consumers: vec![],
                        observability: None,
                        quotas,
                        preview: None,
                        traffic_split: Vec::new(),
                        placement_generation: 0,
                    },
                ],
                flagship_apps: vec![],
            }],
            deletions: vec![],
        }
    }

    #[test]
    fn preview_routes_are_off_without_a_configured_domain() {
        let desired = preview_desired();
        let table = RouteTable::from_desired(&desired);
        // Production routing is unchanged.
        assert_eq!(
            table.lookup_worker("api.example.com").unwrap().worker_id,
            "w1"
        );
        assert!(table
            .lookup_worker("api.example.com")
            .unwrap()
            .preview
            .is_none());
        // No preview domain → the preview hostname is unknown (404).
        assert!(table
            .lookup_worker("of_preview--edge-api.preview.example.com")
            .is_none());
        assert!(table
            .lookup_worker("of_active--edge-api.preview.example.com")
            .is_none());
    }

    #[test]
    fn preview_routes_select_the_version_without_touching_production() {
        let desired = preview_desired();
        let table =
            RouteTable::from_desired_with_preview_domain(&desired, Some("preview.example.com"));
        // Preview instance: routed to ITS OWN instance, labelled with the
        // version, while production still points at the active version.
        let pv = table
            .lookup_worker("of_preview--edge-api.preview.example.com")
            .expect("preview route");
        assert_eq!(pv.worker_id, "w1.pv01234567");
        assert_eq!(
            pv.preview.as_ref().map(|p| p.version_id.as_str()),
            Some("of_preview")
        );
        assert_eq!(
            pv.preview.as_ref().map(|p| p.worker_id.as_str()),
            Some("w1"),
            "the token audience is the production worker id"
        );
        let prod = table.lookup_worker("api.example.com").expect("prod route");
        assert_eq!(prod.worker_id, "w1");
        assert!(prod.preview.is_none());
        // The ACTIVE version is reachable through its preview hostname and
        // is served by the production instance.
        let active = table
            .lookup_worker("of_active--edge-api.preview.example.com")
            .expect("active preview route");
        assert_eq!(active.worker_id, "w1");
        assert_eq!(
            active.preview.as_ref().map(|p| p.version_id.as_str()),
            Some("of_active")
        );
        // A version that is neither preview nor active has no route.
        assert!(table
            .lookup_worker("of_archived--edge-api.preview.example.com")
            .is_none());
        // Preview hosts are case-insensitive and never the production host.
        assert!(table
            .lookup_worker("of_preview--edge-api.preview.example.com")
            .is_some());
        assert_ne!(
            pv.worker_id,
            table.lookup_worker("api.example.com").unwrap().worker_id
        );
        // Other workers keep their own preview plumbing.
        assert_eq!(
            table
                .lookup_worker("of_active2--assets.preview.example.com")
                .unwrap()
                .images,
            true
        );
    }

    #[test]
    fn derived_preview_route_never_overwrites_a_production_hostname() {
        use snapshot_protocol::compute_desired::{
            PreviewDesired, RouteDesired, TenantDesired, VersionDesired, WorkerDesired,
            WorkerQuotas,
        };
        let version = |id: &str| VersionDesired {
            version_id: id.into(),
            artifact_digest: "d".repeat(64),
            compatibility_date: "2024-01-01".into(),
            compatibility_flags: vec![],
            tag: String::new(),
            created_at: String::new(),
        };
        // A worker whose production hostname is EXACTLY what the derived
        // preview host would be. First-wins keeps production semantics.
        let desired = ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 1,
            tenants: vec![TenantDesired {
                networks: Vec::new(),
                edge_security: None,
                standalone_containers: Vec::new(),
                tenant_id: "t1".into(),
                workers: vec![
                    WorkerDesired {
                        network_id: None,
                        tcp_routes: Vec::new(),
                        cache: None,
                        containers: vec![],
                        worker_id: "w1".into(),
                        name: "edge-api".into(),
                        active_version: version("of_preview"),
                        bindings: vec![],
                        routes: vec![RouteDesired {
                            hostname: "of_preview--edge-api.preview.example.com".into(),
                        }],
                        crons: vec![],
                        queue_consumers: vec![],
                        durable_object_classes: vec![],
                        workflows: vec![],
                        tail_consumers: vec![],
                        streaming_tail_consumers: vec![],
                        observability: None,
                        quotas: WorkerQuotas::platform_default(),
                        preview: None,
                        traffic_split: Vec::new(),
                        placement_generation: 0,
                    },
                    WorkerDesired {
                        network_id: None,
                        tcp_routes: Vec::new(),
                        cache: None,
                        containers: vec![],
                        worker_id: "w1.pv01234567".into(),
                        name: "edge-api-pv01234567".into(),
                        active_version: version("of_preview2"),
                        bindings: vec![],
                        routes: vec![],
                        crons: vec![],
                        queue_consumers: vec![],
                        durable_object_classes: vec![],
                        workflows: vec![],
                        tail_consumers: vec![],
                        streaming_tail_consumers: vec![],
                        observability: None,
                        quotas: WorkerQuotas::platform_default(),
                        preview: Some(PreviewDesired {
                            worker_id: "w1".into(),
                            version_id: "of_preview".into(),
                        }),
                        traffic_split: Vec::new(),
                        placement_generation: 0,
                    },
                ],
                flagship_apps: vec![],
            }],
            deletions: vec![],
        };
        let table =
            RouteTable::from_desired_with_preview_domain(&desired, Some("preview.example.com"));
        // The production route wins and is NOT relabelled as a preview.
        let prod = table
            .lookup_worker("of_preview--edge-api.preview.example.com")
            .unwrap();
        assert_eq!(prod.worker_id, "w1");
        assert!(prod.preview.is_none());
    }

    #[test]
    fn table_is_exact_match_only() {
        let desired = ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 1,
            tenants: vec![snapshot_protocol::compute_desired::TenantDesired {
                networks: Vec::new(),
                edge_security: None,
                standalone_containers: Vec::new(),
                tenant_id: "t1".into(),
                workers: vec![snapshot_protocol::compute_desired::WorkerDesired {
                    network_id: None,
                    tcp_routes: Vec::new(),
                    cache: None,
                    containers: vec![],
                    worker_id: "w1".into(),
                    name: "w1".into(),
                    active_version: snapshot_protocol::compute_desired::VersionDesired {
                        version_id: "v1".into(),
                        artifact_digest: "d".repeat(64),
                        compatibility_date: "2024-01-01".into(),
                        compatibility_flags: vec![],
                        tag: String::new(),
                        created_at: String::new(),
                    },
                    bindings: vec![],
                    routes: vec![snapshot_protocol::compute_desired::RouteDesired {
                        hostname: "app.example.com".into(),
                    }],
                    crons: vec![],
                    queue_consumers: vec![],
                    observability: None,
                    durable_object_classes: vec![],
                    workflows: vec![],
                    tail_consumers: vec![],
                    streaming_tail_consumers: vec![],
                    preview: None,
                    quotas: snapshot_protocol::compute_desired::WorkerQuotas {
                        cpu_ms: 50,
                        memory_mb: 128,
                        subrequests: 0,
                        outbound_connections: 0,
                    },
                    traffic_split: Vec::new(),
                    placement_generation: 0,
                }],
                flagship_apps: vec![],
            }],
            deletions: vec![],
        };
        let table = RouteTable::from_desired(&desired);
        assert_eq!(
            table.lookup_worker("app.example.com").unwrap().tenant_id,
            "t1"
        );
        assert!(table.lookup_worker("x.app.example.com").is_none());
        assert!(table.lookup_worker("app.example.com.evil.com").is_none());
        assert!(table.lookup_worker("").is_none());
    }

    fn standalone_desired() -> ComputeDesired {
        let worker = |id: &str, host: &str| {
            serde_json::json!({
                "workerId": id, "name": id,
                "activeVersion": {"versionId": "v1", "artifactDigest": "a".repeat(64),
                    "compatibilityDate": "2026-11-01", "compatibilityFlags": []},
                "bindings": [], "routes": [{"hostname": host}], "crons": [],
                "quotas": {"cpuMs": 10, "memoryMb": 64, "subrequests": 0, "outboundConnections": 0}
            })
        };
        let container = |id: &str, hosts: &[(&str, &str)]| {
            serde_json::json!({
                "containerId": id, "name": id.replace('_', "-"), "networkId": "env_a",
                "deploymentId": "dep_1",
                "image": format!("ghcr.io/a/b@sha256:{}", "a".repeat(64)),
                "ports": [
                    {"name": "http", "containerPort": 8080, "protocol": "http"},
                    {"name": "admin", "containerPort": 9090, "protocol": "http"}
                ],
                "routes": hosts.iter().map(|(h, p)| serde_json::json!({"hostname": h, "portName": p}))
                    .collect::<Vec<_>>(),
                "instance": {"vcpuMicros": 1000000, "memoryMib": 512, "diskMb": 1000},
                "replicas": 1, "restartPolicy": "always"
            })
        };
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1, "cellId": "cell", "revision": 1,
            "tenants": [
                {
                    "tenantId": "t1",
                    "workers": [worker("w1", "web.example.com")],
                    "networks": [{"networkId": "env_a", "egress": "internet"}],
                    "standaloneContainers": [container("ctr_1", &[
                        ("API.example.com", "http"),
                        ("admin.example.com", "admin"),
                        // duplicate of a LATER tenant's worker host: must lose
                        ("other.example.com", "http"),
                    ])]
                },
                {
                    "tenantId": "t2",
                    "workers": [worker("w2", "other.example.com")]
                }
            ]
        }))
        .expect("typed decode")
    }

    /// Assignment mode: a pod serves only its assigned workers, but every
    /// container hostname — including a container-only tenant's, which no
    /// assignment ever names.
    #[test]
    fn traffic_path_collection_is_snapshot_opt_in() {
        let mut desired = standalone_desired();
        assert!(
            !RouteTable::from_desired(&desired)
                .lookup_worker("web.example.com")
                .unwrap()
                .traffic_collect_paths
        );
        desired.tenants[0].workers[0].observability =
            Some(snapshot_protocol::compute_desired::ObservabilityDesired {
                enabled: true,
                logs_enabled: true,
                head_sampling_rate_ppm: 1_000_000,
                invocation_logs: true,
                request_body_capture: false,
                request_body_max_bytes: None,
                request_body_mask_contact: true,
                traffic_analytics: Some(
                    snapshot_protocol::compute_desired::TrafficAnalyticsDesired {
                        collect_paths: true,
                    },
                ),
            });
        assert!(
            RouteTable::from_desired(&desired)
                .lookup_worker("web.example.com")
                .unwrap()
                .traffic_collect_paths
        );
    }

    #[test]
    fn container_routes_come_from_the_full_verified_snapshot() {
        let verified = standalone_desired();
        let mut served = verified.clone();
        served.tenants.retain(|t| t.tenant_id == "t2");
        served.tenants[0].standalone_containers.clear();
        let table = RouteTable::from_snapshot(&served, &verified, None);
        assert!(
            matches!(table.lookup("api.example.com"), Some(RouteTarget::Container(c)) if c.tenant_id == "t1"),
            "t1 has no worker on this pod; its container still routes"
        );
        assert!(
            table.lookup("web.example.com").is_none(),
            "unassigned worker"
        );
        assert!(matches!(
            table.lookup("other.example.com"),
            Some(RouteTarget::Worker(_))
        ));
    }

    #[test]
    fn container_routes_resolve_to_runner_targets() {
        let table = RouteTable::from_desired(&standalone_desired());
        match table.lookup("api.example.com") {
            Some(RouteTarget::Container(c)) => {
                assert_eq!(c.tenant_id, "t1");
                assert_eq!(c.container_id, "ctr_1");
                assert_eq!(c.port_name, "http");
            }
            other => panic!("expected container target, got {other:?}"),
        }
        match table.lookup("admin.example.com") {
            Some(RouteTarget::Container(c)) => assert_eq!(c.port_name, "admin"),
            other => panic!("expected container target, got {other:?}"),
        }
        assert_eq!(table.lookup("api.example.com").unwrap().tenant_id(), "t1");
        assert!(table.lookup_worker("api.example.com").is_none());
        assert_eq!(
            table.lookup_worker("web.example.com").unwrap().worker_id,
            "w1"
        );
    }

    /// Two revisions of one tenant: `(worker_id, hostname)` per route.
    fn desired_routes(revision: u64, routes: &[(&str, &str)]) -> ComputeDesired {
        let workers: Vec<serde_json::Value> = routes
            .iter()
            .map(|(worker_id, hostname)| {
                serde_json::json!({
                    "workerId": worker_id, "name": worker_id,
                    "activeVersion": {
                        "versionId": format!("v-{worker_id}-r{revision}"),
                        "artifactDigest": "a".repeat(64),
                        "compatibilityDate": "2026-11-01", "compatibilityFlags": []
                    },
                    "bindings": [], "routes": [{"hostname": hostname}], "crons": [],
                    "quotas": {"cpuMs": 10, "memoryMb": 64, "subrequests": 0,
                        "outboundConnections": 0}
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1, "cellId": "cell", "revision": revision,
            "tenants": [{"tenantId": "t1", "workers": workers}]
        }))
        .expect("typed decode")
    }

    /// Issue #411: a route that only the NEW revision declares must not
    /// be published while that revision's generation is not ready, and
    /// the previously published target for an existing hostname must
    /// survive (it is still what the old generation serves).
    #[test]
    fn publish_holds_back_new_routes_until_the_generation_is_ready() {
        let previous = RouteTable::from_desired(&desired_routes(1, &[("w1", "old.example.com")]));
        let next = RouteTable::from_desired(&desired_routes(
            2,
            &[("w1", "old.example.com"), ("w2", "new.example.com")],
        ));
        let held = RouteTable::publish_when_ready(&previous, next.clone(), |t| t == "t1");
        assert_eq!(
            held.lookup("old.example.com"),
            previous.lookup("old.example.com"),
            "the old generation's target stays live"
        );
        assert!(
            held.lookup("new.example.com").is_none(),
            "a new route must wait for its generation"
        );
        // A ready tenant takes the new table verbatim.
        let ready = RouteTable::publish_when_ready(&previous, next.clone(), |_| false);
        let mut want = next.clone();
        want.mark_installed();
        assert_eq!(ready, want);
    }

    /// A held-back tenant keeps hostnames the new revision DROPPED; a
    /// tenant that left the snapshot is not held back (its routes go).
    #[test]
    fn publish_holds_back_dropped_hostnames_only_for_present_tenants() {
        let previous = RouteTable::from_desired(&desired_routes(
            1,
            &[("w1", "old.example.com"), ("w1", "gone.example.com")],
        ));
        let next = RouteTable::from_desired(&desired_routes(2, &[("w1", "old.example.com")]));
        let held = RouteTable::publish_when_ready(&previous, next.clone(), |t| t == "t1");
        assert!(held.lookup("gone.example.com").is_some());
        // The caller answers false for a tenant no longer in the
        // snapshot — old entries must not be resurrected.
        let removed = RouteTable::publish_when_ready(&previous, next.clone(), |_| false);
        assert!(removed.lookup("gone.example.com").is_none());
    }

    /// Container routes are owned by the runner, not a worker
    /// generation: holding a tenant's worker routes back must not keep
    /// its container hostnames off the table.
    #[test]
    fn publish_never_holds_back_container_routes() {
        let previous = RouteTable::from_desired(&desired_routes(1, &[("w1", "web.example.com")]));
        let next = RouteTable::from_desired(&standalone_desired());
        let held = RouteTable::publish_when_ready(&previous, next.clone(), |t| t == "t1");
        assert!(
            matches!(
                held.lookup("api.example.com"),
                Some(RouteTarget::Container(_))
            ),
            "container routes publish immediately"
        );
        assert_eq!(
            held.lookup("web.example.com"),
            previous.lookup("web.example.com"),
            "the held-back worker keeps its previous target"
        );
    }

    #[test]
    fn container_route_never_shadows_a_worker_hostname() {
        // Even across tenants (validation should already reject this;
        // the table fails closed on the worker side regardless).
        let table = RouteTable::from_desired(&standalone_desired());
        let w = table
            .lookup_worker("other.example.com")
            .expect("worker wins");
        assert_eq!(w.tenant_id, "t2");
        assert_eq!(w.worker_id, "w2");
    }

    #[test]
    fn containers_do_not_count_toward_the_dev_catch_all() {
        let mut d = standalone_desired();
        d.tenants.truncate(1);
        let table = RouteTable::from_desired(&d);
        match table.catch_all() {
            Some(RouteTarget::Worker(w)) => assert_eq!(w.worker_id, "w1"),
            other => panic!("expected the single worker, got {other:?}"),
        }
    }
}
