//! Per-hostname traffic analytics counters.
//!
//! Request-path accounting uses atomics plus immutable lock-free hash
//! chains. Completed responses are aggregated into minute tables. The
//! authenticated collection endpoint swaps a completed table out, seals
//! it, waits for recorders already inside it, and exports it; collecting
//! is therefore read-and-delete while concurrent collectors cannot
//! duplicate a window. Client IPs are inputs to the visitor hash only —
//! they are never stored in a key or exported.

use arc_swap::ArcSwap;
use axum::body::Body;
use bytes::Bytes;
use http_body::Frame;
use serde::Serialize;
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hash};
use std::io::Read;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

/// Completed minute tables kept before slot reuse. Uncollected older
/// tables are dropped so memory stays bounded when a collector is down.
pub const WINDOW_SLOTS: usize = 8;
/// Hard cap on distinct hostnames recorded in one minute window. Past
/// the cap new hostnames are not recorded and the window is marked
/// approximate; hostnames already recorded in the window keep counting.
/// This cap alone bounds the per-host state and total series: they are
/// not charged to any byte budget, so path, visitor or dimension detail
/// from one tenant can never stop another tenant's hostname from being
/// admitted and counted. At the estimate of `192 + hostname length` bytes
/// per series and the 253-byte hostname maximum, the two series cost at
/// most about 3.5 MiB per window at the cap.
pub const MAX_HOSTS_PER_WINDOW: usize = 4096;
/// Hard path cardinality cap required by the analytics contract.
pub const MAX_PATHS_PER_HOST_WINDOW: usize = 2000;
/// Exported hashes also bound response size; overflow is approximate.
pub const MAX_VISITORS_PER_HOST_WINDOW: usize = 4096;
/// Default memory budgets. They count conservative key/node estimates,
/// not live allocator RSS. The per-host and window budgets bound path and
/// visitor detail only.
pub const PER_HOST_MEMORY_BUDGET_BYTES: usize = 768 * 1024;
pub const WINDOW_MEMORY_BUDGET_BYTES: usize = 4 * 1024 * 1024;
/// Default per-window allowance for the status, method and country
/// series, kept separate from the path/visitor detail budgets so detail
/// pressure cannot cost any host its breakdowns. Status (5 classes) and
/// method (8 keys) are tiny; country is the dimension that needs a bound,
/// since one host can see up to 677 two-letter codes (26 * 26 plus
/// `unknown`). At a typical 32-byte hostname a series is estimated at
/// 224 bytes, so 4 MiB holds about 18,700 series: roughly 4.5 per host
/// with every host at the 4096-host cap, or about 1,300 hosts with a
/// realistic 2 statuses, 2 methods and 10 countries each. Past it the
/// dimension is skipped for that request and the window is approximate;
/// host totals keep counting.
pub const FIXED_WINDOW_MEMORY_BUDGET_BYTES: usize = 4 * 1024 * 1024;
const MAP_BUCKETS: usize = 1024;
const APPROXIMATE_FLAG: u64 = 1;

/// Runtime bounds used by every minute table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrafficLimits {
    pub max_hosts_per_window: usize,
    pub max_paths_per_host: usize,
    pub max_visitors_per_host: usize,
    /// Path and visitor detail budget for one host in one window.
    pub per_host_memory_bytes: usize,
    /// Path and visitor detail budget shared by all hosts in one window.
    pub window_memory_bytes: usize,
    /// Status, method and country budget shared by all hosts in one
    /// window. Separate from the detail budgets above.
    pub fixed_window_memory_bytes: usize,
}

impl Default for TrafficLimits {
    fn default() -> Self {
        Self {
            max_hosts_per_window: MAX_HOSTS_PER_WINDOW,
            max_paths_per_host: MAX_PATHS_PER_HOST_WINDOW,
            max_visitors_per_host: MAX_VISITORS_PER_HOST_WINDOW,
            per_host_memory_bytes: PER_HOST_MEMORY_BUDGET_BYTES,
            window_memory_bytes: WINDOW_MEMORY_BUDGET_BYTES,
            fixed_window_memory_bytes: FIXED_WINDOW_MEMORY_BUDGET_BYTES,
        }
    }
}

/// Fixed method dimension. Less common methods fold into `OTHER` so the
/// method dimension itself can never be a cardinality source.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum MethodKey {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
    Other,
}

impl MethodKey {
    pub fn parse(method: &http::Method) -> Self {
        match *method {
            http::Method::GET => Self::Get,
            http::Method::HEAD => Self::Head,
            http::Method::POST => Self::Post,
            http::Method::PUT => Self::Put,
            http::Method::PATCH => Self::Patch,
            http::Method::DELETE => Self::Delete,
            http::Method::OPTIONS => Self::Options,
            _ => Self::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
            Self::Other => "OTHER",
        }
    }
}

/// Fixed status-class dimension.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum StatusClassKey {
    S1xx,
    S2xx,
    S3xx,
    S4xx,
    S5xx,
}

impl StatusClassKey {
    pub fn new(status: http::StatusCode) -> Self {
        match status.as_u16() {
            100..=199 => Self::S1xx,
            200..=299 => Self::S2xx,
            300..=399 => Self::S3xx,
            400..=499 => Self::S4xx,
            _ => Self::S5xx,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::S1xx => "1xx",
            Self::S2xx => "2xx",
            Self::S3xx => "3xx",
            Self::S4xx => "4xx",
            Self::S5xx => "5xx",
        }
    }
}

/// Country dimension. Lookup failures and malformed values fold to
/// `unknown`.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum CountryKey {
    Unknown,
    Code([u8; 2]),
}

impl CountryKey {
    pub fn parse(value: Option<&str>) -> Self {
        let Some(value) = value else {
            return Self::Unknown;
        };
        let bytes = value.as_bytes();
        if bytes.len() == 2 && bytes.iter().all(|b| b.is_ascii_uppercase()) {
            Self::Code([bytes[0], bytes[1]])
        } else {
            Self::Unknown
        }
    }

    fn as_string(self) -> String {
        match self {
            Self::Unknown => "unknown".to_string(),
            Self::Code(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        }
    }
}

/// One flat series key. Flat keys avoid nested map locks; hostnames are
/// already validated by the signed route table before reaching this type.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct TrafficKey {
    host: Arc<str>,
    dimension: Dimension,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum Dimension {
    Total,
    Status(StatusClassKey),
    Method(MethodKey),
    Path(Arc<str>),
    Country(CountryKey),
    Visitor(u64),
    HostState,
}

impl TrafficKey {
    fn new(host: &Arc<str>, dimension: Dimension) -> Self {
        Self {
            host: host.clone(),
            dimension,
        }
    }

    /// Conservative allocation estimate for memory-budget accounting.
    fn estimated_bytes(&self) -> usize {
        let path = match &self.dimension {
            Dimension::Path(path) => path.len(),
            _ => 0,
        };
        192 + self.host.len() + path
    }
}

/// Atomic counters for one series. Under `HostState`, `path_count`,
/// `visitor_count`, `memory_bytes` and `flags` are per-host metadata.
struct Series {
    requests: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    path_count: AtomicU64,
    visitor_count: AtomicU64,
    memory_bytes: AtomicUsize,
    flags: AtomicU64,
}

impl Series {
    fn new() -> Self {
        Self {
            requests: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            path_count: AtomicU64::new(0),
            visitor_count: AtomicU64::new(0),
            memory_bytes: AtomicUsize::new(0),
            flags: AtomicU64::new(0),
        }
    }

    fn add(&self, bytes_in: u64, bytes_out: u64) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
        self.bytes_out.fetch_add(bytes_out, Ordering::Relaxed);
    }
}

struct LfNode<K, V> {
    key: K,
    value: V,
    next: *mut LfNode<K, V>,
}

/// Append-only separate-chained concurrent map. Nodes are never removed
/// or mutated after publication. The owning minute table drops chains
/// only after collection has sealed it and no recorder can still use it.
struct LfMap<K, V> {
    buckets: Box<[std::sync::atomic::AtomicPtr<LfNode<K, V>>]>,
    hasher: std::hash::RandomState,
}

// SAFETY: a published node's key, value and next pointer are immutable
// for the lifetime of the map. Insertion publishes with release ordering
// and readers pair it with acquire loads; deallocation happens only in
// `Drop`, when no shared map reference can exist.
unsafe impl<K: Send + Sync, V: Send + Sync> Send for LfMap<K, V> {}
// SAFETY: as above; concurrent readers never observe mutable node state.
unsafe impl<K: Send + Sync, V: Send + Sync> Sync for LfMap<K, V> {}

impl<K: Hash + Eq + Clone, V> LfMap<K, V> {
    fn new(bucket_count: usize) -> Self {
        let mut buckets = Vec::with_capacity(bucket_count);
        for _ in 0..bucket_count {
            buckets.push(std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()));
        }
        Self {
            buckets: buckets.into_boxed_slice(),
            hasher: std::hash::RandomState::new(),
        }
    }

    fn bucket_index(&self, key: &K) -> usize {
        (self.hasher.hash_one(key) as usize) % self.buckets.len()
    }

    fn get<'a>(&'a self, key: &K) -> Option<&'a V> {
        let index = self.bucket_index(key);
        let mut current = self.buckets[index].load(Ordering::Acquire);
        while !current.is_null() {
            // SAFETY: nodes in a live chain are immutable and cannot be
            // deallocated while `self` is alive.
            let node = unsafe { &*current };
            if node.key == *key {
                return Some(&node.value);
            }
            current = node.next;
        }
        None
    }

    fn get_or_insert_with<'a>(&'a self, key: &K, make: impl Fn() -> V) -> (&'a V, bool) {
        let index = self.bucket_index(key);
        loop {
            // Scan from the same head the compare-exchange below expects.
            // Reloading the head after the scan would let a node for `key`
            // that another thread published in between go unseen, and the
            // exchange would then succeed and publish a duplicate key.
            let head = self.buckets[index].load(Ordering::Acquire);
            let mut current = head;
            while !current.is_null() {
                // SAFETY: nodes in a live chain are immutable and cannot be
                // deallocated while `self` is alive.
                let node = unsafe { &*current };
                if node.key == *key {
                    return (&node.value, false);
                }
                current = node.next;
            }

            let node = Box::new(LfNode {
                key: key.clone(),
                value: make(),
                next: head,
            });
            let ptr = Box::into_raw(node);
            match self.buckets[index].compare_exchange(
                head,
                ptr,
                Ordering::Release,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // SAFETY: the compare-exchange published exactly this
                    // node, which is immutable and owned by the map.
                    return (unsafe { &(*ptr).value }, true);
                }
                Err(_) => {
                    // SAFETY: the failed node was never published and this
                    // thread uniquely owns it.
                    drop(unsafe { Box::from_raw(ptr) });
                }
            }
        }
    }

    fn for_each(&self, mut f: impl FnMut(&K, &V)) {
        for bucket in self.buckets.iter() {
            let mut current = bucket.load(Ordering::Acquire);
            while !current.is_null() {
                // SAFETY: nodes are immutable and remain allocated for the
                // lifetime of the map. Export calls this only after sealing
                // and draining active recorders.
                let node = unsafe { &*current };
                f(&node.key, &node.value);
                current = node.next;
            }
        }
    }
}

impl<K, V> Drop for LfMap<K, V> {
    fn drop(&mut self) {
        for bucket in self.buckets.iter_mut() {
            let mut current = *bucket.get_mut();
            while !current.is_null() {
                // SAFETY: drop has exclusive ownership. Every pointer was
                // created by Box::into_raw, published at most once, and is
                // deallocated exactly here.
                let node = unsafe { Box::from_raw(current) };
                current = node.next;
            }
        }
    }
}

struct MinuteTable {
    minute: u64,
    entries: LfMap<TrafficKey, Series>,
    /// Charged path/visitor detail, bounded by `window_memory_bytes`.
    memory_bytes: AtomicUsize,
    /// Charged status/method/country series, bounded by
    /// `fixed_window_memory_bytes`.
    fixed_memory_bytes: AtomicUsize,
    /// Monotonic tickets handed to first-seen hostnames in this window.
    /// A ticket is never handed back, so the distinct-host count can
    /// never exceed `max_hosts_per_window` under concurrent first
    /// requests; a lost same-host insertion race can only burn a ticket.
    host_count: AtomicUsize,
    active_recorders: AtomicUsize,
    sealed: AtomicBool,
    approximate: AtomicBool,
    has_traffic: AtomicBool,
}

impl MinuteTable {
    fn new(minute: u64) -> Self {
        Self {
            minute,
            entries: LfMap::new(MAP_BUCKETS),
            memory_bytes: AtomicUsize::new(0),
            fixed_memory_bytes: AtomicUsize::new(0),
            host_count: AtomicUsize::new(0),
            active_recorders: AtomicUsize::new(0),
            sealed: AtomicBool::new(false),
            approximate: AtomicBool::new(false),
            has_traffic: AtomicBool::new(false),
        }
    }
}

struct ActiveRecorder<'a> {
    table: &'a MinuteTable,
}

impl<'a> ActiveRecorder<'a> {
    fn begin(table: &'a MinuteTable) -> Option<Self> {
        // SeqCst on both sides: this is a store-then-load handshake with
        // `collect` (which stores `sealed`, then loads `active_recorders`).
        // With acquire/release alone both sides may read the stale value,
        // and collection could export a window a recorder is still filling.
        table.active_recorders.fetch_add(1, Ordering::SeqCst);
        if table.sealed.load(Ordering::SeqCst) {
            table.active_recorders.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self { table })
    }
}

impl Drop for ActiveRecorder<'_> {
    fn drop(&mut self) {
        self.table.active_recorders.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Immutable request dimensions plus completion state shared by the
/// upstream request-body counter and the downstream response wrapper.
pub struct TrafficExchange {
    analytics: Arc<TrafficAnalytics>,
    host: Arc<str>,
    method: MethodKey,
    path: Option<Arc<str>>,
    country: CountryKey,
    visitor_hash: u64,
    status: AtomicU16,
    request_bytes: AtomicU64,
    response_bytes: AtomicU64,
    request_tracked: AtomicBool,
    request_done: AtomicBool,
    response_done: AtomicBool,
    recorded: AtomicBool,
}

impl TrafficExchange {
    pub fn request_counter(self: &Arc<Self>) -> TrafficRequestCounter {
        self.request_tracked.store(true, Ordering::Release);
        TrafficRequestCounter {
            exchange: self.clone(),
        }
    }

    pub fn set_status(&self, status: http::StatusCode) {
        self.status.store(status.as_u16(), Ordering::Relaxed);
    }

    pub fn add_response_bytes(&self, bytes: u64) {
        self.response_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn finish_response(self: &Arc<Self>) {
        self.response_done.store(true, Ordering::Release);
        self.maybe_record();
    }

    fn finish_request(self: &Arc<Self>) {
        self.request_done.store(true, Ordering::Release);
        self.maybe_record();
    }

    fn maybe_record(self: &Arc<Self>) {
        if !self.response_done.load(Ordering::Acquire) {
            return;
        }
        if self.request_tracked.load(Ordering::Acquire)
            && !self.request_done.load(Ordering::Acquire)
        {
            return;
        }
        if self
            .recorded
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.analytics.record(self, now);
    }
}

/// Shared counter installed in the upstream request body. Its drop marks
/// the request byte count final even when upstream closes the body early.
pub struct TrafficRequestCounter {
    exchange: Arc<TrafficExchange>,
}

impl TrafficRequestCounter {
    pub fn add(&self, bytes: u64) {
        self.exchange
            .request_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }
}

impl Drop for TrafficRequestCounter {
    fn drop(&mut self) {
        self.exchange.clone().finish_request();
    }
}

/// Process-wide minute-slot aggregator. The salt exists only in memory;
/// the day number is mixed into every hash, so identifiers are unlinkable
/// across UTC days and disappear with process memory.
pub struct TrafficAnalytics {
    pub(crate) security: crate::edge_security::Engine,
    slots: Vec<ArcSwap<MinuteTable>>,
    salt: [u8; 32],
    limits: TrafficLimits,
    collection_lock: tokio::sync::Mutex<()>,
}

impl TrafficAnalytics {
    pub fn new(limits: TrafficLimits) -> Arc<Self> {
        let mut salt = [0u8; 32];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut salt))
            .is_err()
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seed = format!("of-traffic-analytics:{now}:{}", std::process::id());
            salt.copy_from_slice(&sha2::Sha256::digest(seed.as_bytes())[..32]);
        }
        let slots = (0..WINDOW_SLOTS)
            .map(|_| ArcSwap::from_pointee(MinuteTable::new(u64::MAX)))
            .collect();
        Arc::new(Self {
            slots,
            salt,
            limits,
            security: Default::default(),
            collection_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Build the immutable exchange dimensions for one routed request.
    /// `country` is the already-validated local GeoIP result, if any.
    pub fn begin_exchange(
        self: &Arc<Self>,
        host: &str,
        method: &http::Method,
        path: Option<String>,
        country: Option<&str>,
        client_ip: Option<std::net::IpAddr>,
        user_agent: Option<&[u8]>,
    ) -> Arc<TrafficExchange> {
        let host: Arc<str> = Arc::from(host);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let visitor_hash = client_ip
            .map(|ip| self.visitor_hash(ip, user_agent.unwrap_or(&[]), &host, now))
            .unwrap_or(0);
        Arc::new(TrafficExchange {
            analytics: self.clone(),
            host,
            method: MethodKey::parse(method),
            path: path.map(Arc::from),
            country: CountryKey::parse(country),
            visitor_hash,
            status: AtomicU16::new(500),
            request_bytes: AtomicU64::new(0),
            response_bytes: AtomicU64::new(0),
            request_tracked: AtomicBool::new(false),
            request_done: AtomicBool::new(false),
            response_done: AtomicBool::new(false),
            recorded: AtomicBool::new(false),
        })
    }

    fn visitor_hash(
        &self,
        ip: std::net::IpAddr,
        user_agent: &[u8],
        host: &str,
        now_secs: u64,
    ) -> u64 {
        let day = now_secs / 86_400;
        let mut h = sha2::Sha256::new();
        h.update(b"of-traffic-visitor-v1");
        h.update(self.salt);
        h.update(day.to_be_bytes());
        match ip {
            std::net::IpAddr::V4(v4) => h.update(v4.octets()),
            std::net::IpAddr::V6(v6) => h.update(v6.octets()),
        }
        h.update([0]);
        h.update(user_agent);
        h.update([0]);
        h.update(host.as_bytes());
        let digest = h.finalize();
        u64::from_be_bytes(digest[..8].try_into().unwrap_or([0; 8]))
    }

    fn minute_table(&self, minute: u64) -> Arc<MinuteTable> {
        let slot_index = (minute as usize) % WINDOW_SLOTS;
        let slot = &self.slots[slot_index];
        loop {
            let current = slot.load_full();
            if current.minute == minute {
                return current;
            }
            if current.minute != u64::MAX && current.has_traffic.load(Ordering::Relaxed) {
                crate::metrics::registry().inc(
                    "of_host_traffic_analytics_dropped_windows_total",
                    &[],
                    1.0,
                );
            }
            let fresh = Arc::new(MinuteTable::new(minute));
            // Compare-and-swap is essential: two first requests of a new
            // minute must never overwrite each other's already-populated
            // table. On a lost race the reloaded table is either the winner
            // for this minute or a newer rotation input for the next loop.
            slot.compare_and_swap(&current, fresh);
            let winner = slot.load_full();
            if winner.minute == minute {
                return winner;
            }
        }
    }

    /// Return the per-host state series for `host`, admitting the
    /// hostname to this window on first sight. Admission takes a
    /// monotonic host ticket (never handed back, so concurrent first
    /// requests can never admit more distinct hostnames than the cap).
    /// The HostState series is bounded by that cap alone and is not
    /// charged to any byte budget, so detail pressure from other hosts
    /// cannot keep a hostname out. Past the cap the hostname is not
    /// recorded in this window and the window is marked approximate. A
    /// hostname already admitted in the window always resolves here, so
    /// it keeps counting after the cap is reached.
    fn host_state<'a>(&self, table: &'a MinuteTable, host: &Arc<str>) -> Option<&'a Series> {
        let key = TrafficKey::new(host, Dimension::HostState);
        if let Some(existing) = table.entries.get(&key) {
            return Some(existing);
        }
        let host_no = table.host_count.fetch_add(1, Ordering::Relaxed) + 1;
        if host_no > self.limits.max_hosts_per_window {
            table.approximate.store(true, Ordering::Relaxed);
            return None;
        }
        // A lost same-host insertion race returns the winner's series;
        // the burned host ticket can only reduce capacity below the hard
        // cap, never exceed it. Nothing was reserved, so nothing to undo.
        Some(table.entries.get_or_insert_with(&key, Series::new).0)
    }

    /// Return the series for one breakdown dimension (status, method or
    /// country), creating it on first sight. Each insertion is charged to
    /// the separate per-window `fixed_window_memory_bytes` allowance, not
    /// to the path/visitor detail budgets. When the allowance is
    /// exhausted the dimension is skipped for this request and the host
    /// and window are marked approximate.
    fn fixed_series<'a>(
        &self,
        table: &'a MinuteTable,
        host_state: &Series,
        host: &Arc<str>,
        dimension: Dimension,
    ) -> Option<&'a Series> {
        let key = TrafficKey::new(host, dimension);
        if let Some(existing) = table.entries.get(&key) {
            return Some(existing);
        }
        let estimate = key.estimated_bytes();
        if !self.reserve_fixed_memory(table, estimate) {
            self.mark_approximate(table, host_state);
            return None;
        }
        let (series, created) = table.entries.get_or_insert_with(&key, Series::new);
        if !created {
            // Another thread won insertion for the same key. Roll back
            // only the speculative reservation on the fixed allowance;
            // the existing series is used as-is.
            self.unreserve_fixed_memory(table, estimate);
        }
        Some(series)
    }

    /// Reserve path/visitor detail memory for a host-scoped key. A failed
    /// reservation is rolled back; concurrent overshoot is small and
    /// self-correcting.
    fn reserve_memory(&self, table: &MinuteTable, host_state: &Series, bytes: usize) -> bool {
        let host_before = host_state.memory_bytes.fetch_add(bytes, Ordering::Relaxed);
        let table_before = table.memory_bytes.fetch_add(bytes, Ordering::Relaxed);
        if host_before + bytes <= self.limits.per_host_memory_bytes
            && table_before + bytes <= self.limits.window_memory_bytes
        {
            return true;
        }
        host_state.memory_bytes.fetch_sub(bytes, Ordering::Relaxed);
        table.memory_bytes.fetch_sub(bytes, Ordering::Relaxed);
        false
    }

    fn unreserve_memory(&self, table: &MinuteTable, host_state: &Series, bytes: usize) {
        host_state.memory_bytes.fetch_sub(bytes, Ordering::Relaxed);
        table.memory_bytes.fetch_sub(bytes, Ordering::Relaxed);
    }

    /// Reserve status/method/country memory against the per-window fixed
    /// allowance. A failed reservation is rolled back; concurrent
    /// overshoot is small and self-correcting, as in `reserve_memory`.
    fn reserve_fixed_memory(&self, table: &MinuteTable, bytes: usize) -> bool {
        let before = table.fixed_memory_bytes.fetch_add(bytes, Ordering::Relaxed);
        if before + bytes <= self.limits.fixed_window_memory_bytes {
            return true;
        }
        table.fixed_memory_bytes.fetch_sub(bytes, Ordering::Relaxed);
        false
    }

    fn unreserve_fixed_memory(&self, table: &MinuteTable, bytes: usize) {
        table.fixed_memory_bytes.fetch_sub(bytes, Ordering::Relaxed);
    }

    fn mark_approximate(&self, table: &MinuteTable, host_state: &Series) {
        host_state
            .flags
            .fetch_or(APPROXIMATE_FLAG, Ordering::Relaxed);
        table.approximate.store(true, Ordering::Relaxed);
    }

    fn record(&self, exchange: &TrafficExchange, now_secs: u64) {
        let minute = now_secs / 60;
        let table = self.minute_table(minute);
        let Some(_active) = ActiveRecorder::begin(&table) else {
            return;
        };
        table.has_traffic.store(true, Ordering::Relaxed);
        let host = &exchange.host;
        let bytes_in = exchange.request_bytes.load(Ordering::Relaxed);
        let bytes_out = exchange.response_bytes.load(Ordering::Relaxed);
        // Hosts past the per-window host cap are not recorded at all in
        // this window; recording stops before any series for the
        // hostname is created.
        let Some(host_state) = self.host_state(&table, host) else {
            return;
        };

        // Like the host state, the total is bounded by the host cap (one
        // per admitted hostname) and is never charged to a byte budget,
        // so an admitted hostname always gets its request/byte totals.
        table
            .entries
            .get_or_insert_with(&TrafficKey::new(host, Dimension::Total), Series::new)
            .0
            .add(bytes_in, bytes_out);

        for dimension in [
            Dimension::Status(StatusClassKey::new(
                http::StatusCode::from_u16(exchange.status.load(Ordering::Relaxed))
                    .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR),
            )),
            Dimension::Method(exchange.method),
            Dimension::Country(exchange.country),
        ] {
            if let Some(series) = self.fixed_series(&table, host_state, host, dimension) {
                series.add(bytes_in, bytes_out);
            }
        }

        if let Some(path) = &exchange.path {
            let path_key = TrafficKey::new(host, Dimension::Path(path.clone()));
            if let Some(series) = table.entries.get(&path_key) {
                series.add(bytes_in, bytes_out);
            } else {
                let path_no = host_state.path_count.fetch_add(1, Ordering::Relaxed) + 1;
                let estimate = path_key.estimated_bytes();
                let mut key_to_insert = (path_key, estimate);
                if path_no > self.limits.max_paths_per_host as u64 {
                    // Tickets are monotonic: never hand a path ticket back.
                    // That is what makes the hard cap race-safe; a duplicate
                    // insertion race can burn a slot, but can never exceed it.
                    // The shared `other` series is intentionally uncharged:
                    // there is at most one per admitted hostname, so the
                    // host cap bounds it.
                    self.mark_approximate(&table, host_state);
                    key_to_insert = (
                        TrafficKey::new(host, Dimension::Path(Arc::from("other"))),
                        0,
                    );
                } else if !self.reserve_memory(&table, host_state, estimate) {
                    self.mark_approximate(&table, host_state);
                    key_to_insert = (
                        TrafficKey::new(host, Dimension::Path(Arc::from("other"))),
                        0,
                    );
                }
                let reserved_bytes = key_to_insert.1;
                let (series, created) = table
                    .entries
                    .get_or_insert_with(&key_to_insert.0, Series::new);
                if !created && reserved_bytes != 0 {
                    // Another thread won insertion for the same path.
                    // Roll back only the speculative memory reservation.
                    self.unreserve_memory(&table, host_state, reserved_bytes);
                    // A lost same-key race burned one path ticket. That can
                    // only reduce capacity below the hard cap, never exceed it.
                    self.mark_approximate(&table, host_state);
                }
                series.add(bytes_in, bytes_out);
            }
        }

        let visitor_key = TrafficKey::new(host, Dimension::Visitor(exchange.visitor_hash));
        if let Some(series) = table.entries.get(&visitor_key) {
            series.add(bytes_in, bytes_out);
        } else {
            let visitor_no = host_state.visitor_count.fetch_add(1, Ordering::Relaxed) + 1;
            let estimate = visitor_key.estimated_bytes();
            if visitor_no > self.limits.max_visitors_per_host as u64
                || !self.reserve_memory(&table, host_state, estimate)
            {
                self.mark_approximate(&table, host_state);
            } else {
                let (series, created) = table.entries.get_or_insert_with(&visitor_key, Series::new);
                if !created {
                    self.unreserve_memory(&table, host_state, estimate);
                    self.mark_approximate(&table, host_state);
                }
                series.add(bytes_in, bytes_out);
            }
        }
    }

    /// Collect and delete every completed minute table. A one-minute grace
    /// period lets responses that began near the boundary finish; tables
    /// not collected before slot reuse are dropped and counted.
    pub async fn collect(&self) -> TrafficCollection {
        let _collector = self.collection_lock.lock().await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let current_minute = now / 60;
        let mut windows = Vec::new();
        for slot in &self.slots {
            let candidate = slot.load_full();
            if candidate.minute == u64::MAX || candidate.minute + 1 >= current_minute {
                continue;
            }
            let observed = slot.compare_and_swap(&candidate, Arc::new(MinuteTable::new(u64::MAX)));
            if !Arc::ptr_eq(&observed, &candidate) {
                // A rotation won the race. The compare-and-swap did not
                // replace it, so the active table is untouched.
                continue;
            }
            let old = candidate.clone();
            old.sealed.store(true, Ordering::SeqCst);
            while old.active_recorders.load(Ordering::SeqCst) != 0 {
                tokio::task::yield_now().await;
            }
            windows.push(export_window(&old));
        }
        windows.sort_by_key(|w| w.minute_start);
        let (security_events, security_counts) = self.security.drain();
        TrafficCollection {
            security_events,
            security_counts,
            version: 1,
            collected_at: now,
            windows,
        }
    }
}

fn export_window(table: &MinuteTable) -> MinuteWindow {
    let mut hosts: BTreeMap<String, HostBuilder> = BTreeMap::new();
    table.entries.for_each(|key, series| {
        let host = hosts
            .entry(key.host.to_string())
            .or_insert_with(HostBuilder::default);
        match &key.dimension {
            Dimension::Total => {
                host.requests = series.requests.load(Ordering::Relaxed);
                host.bytes_in = series.bytes_in.load(Ordering::Relaxed);
                host.bytes_out = series.bytes_out.load(Ordering::Relaxed);
            }
            Dimension::Status(status) => host
                .statuses
                .entry(status.as_str().to_string())
                .or_default()
                .add(series),
            Dimension::Method(method) => host
                .methods
                .entry(method.as_str().to_string())
                .or_default()
                .add(series),
            Dimension::Path(path) => host.paths.entry(path.to_string()).or_default().add(series),
            Dimension::Country(country) => host
                .countries
                .entry(country.as_string())
                .or_default()
                .add(series),
            Dimension::Visitor(hash) => {
                host.visitor_hashes.insert(format!("{hash:016x}"));
            }
            Dimension::HostState => {
                if series.flags.load(Ordering::Relaxed) & APPROXIMATE_FLAG != 0 {
                    host.approximate = true;
                }
            }
        }
    });
    MinuteWindow {
        minute_start: table.minute * 60,
        approximate: table.approximate.load(Ordering::Relaxed),
        hosts: hosts
            .into_iter()
            .filter(|(_, h)| h.requests != 0)
            .map(|(hostname, h)| h.finish(hostname))
            .collect(),
    }
}

#[derive(Default)]
struct HostBuilder {
    requests: u64,
    bytes_in: u64,
    bytes_out: u64,
    approximate: bool,
    statuses: BTreeMap<String, ExportSeries>,
    methods: BTreeMap<String, ExportSeries>,
    paths: BTreeMap<String, ExportSeries>,
    countries: BTreeMap<String, ExportSeries>,
    visitor_hashes: BTreeSet<String>,
}

impl HostBuilder {
    fn finish(self, hostname: String) -> HostTrafficExport {
        let unique_visitors = self.visitor_hashes.len() as u64;
        let mut paths = self.paths;
        if self.approximate {
            // Cardinality/memory overflow is explicitly approximate. Fold
            // one-hit paths into `other` in the exported representation so
            // the payload cannot remain dominated by low-volume keys.
            let low_volume: Vec<String> = paths
                .iter()
                .filter(|(path, series)| path.as_str() != "other" && series.requests <= 1)
                .map(|(path, _)| path.clone())
                .collect();
            if !low_volume.is_empty() {
                let mut folded = ExportSeries::default();
                for key in low_volume {
                    if let Some(series) = paths.remove(&key) {
                        folded.requests += series.requests;
                        folded.bytes_in += series.bytes_in;
                        folded.bytes_out += series.bytes_out;
                    }
                }
                let other = paths.entry("other".to_string()).or_default();
                other.requests += folded.requests;
                other.bytes_in += folded.bytes_in;
                other.bytes_out += folded.bytes_out;
            }
        }
        HostTrafficExport {
            hostname,
            requests: self.requests,
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            approximate: self.approximate,
            statuses: self.statuses,
            methods: self.methods,
            paths,
            countries: self.countries,
            unique_visitors,
            visitor_hashes: self.visitor_hashes.into_iter().collect(),
        }
    }
}

/// One exported dimension counter.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExportSeries {
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl ExportSeries {
    fn add(&mut self, series: &Series) {
        self.requests += series.requests.load(Ordering::Relaxed);
        self.bytes_in += series.bytes_in.load(Ordering::Relaxed);
        self.bytes_out += series.bytes_out.load(Ordering::Relaxed);
    }
}

/// Per-host traffic in one minute window.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostTrafficExport {
    pub hostname: String,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub approximate: bool,
    pub statuses: BTreeMap<String, ExportSeries>,
    pub methods: BTreeMap<String, ExportSeries>,
    pub paths: BTreeMap<String, ExportSeries>,
    pub countries: BTreeMap<String, ExportSeries>,
    pub unique_visitors: u64,
    pub visitor_hashes: Vec<String>,
}

/// One minute of read-and-delete traffic data.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MinuteWindow {
    pub minute_start: u64,
    pub approximate: bool,
    pub hosts: Vec<HostTrafficExport>,
}

/// Collection response consumed by the cell traffic collector.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrafficCollection {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub security_events: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub security_counts: Vec<serde_json::Value>,
    pub version: u32,
    pub collected_at: u64,
    pub windows: Vec<MinuteWindow>,
}

/// Request-body wrapper for targets that do not already use the
/// Prometheus byte-counting body. It counts streaming frames and its
/// drop marks the count final (including early upstream closure).
pub struct TrafficRequestBody<B> {
    inner: B,
    counter: Option<TrafficRequestCounter>,
}

impl<B> TrafficRequestBody<B> {
    pub fn new(inner: B, counter: TrafficRequestCounter) -> Self {
        Self {
            inner,
            counter: Some(counter),
        }
    }
}

impl<B: http_body::Body + Unpin> http_body::Body for TrafficRequestBody<B>
where
    B::Data: bytes::Buf,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        use bytes::Buf;
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        match &poll {
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(data), Some(counter)) = (frame.data_ref(), &self.counter) {
                    counter.add(data.remaining() as u64);
                }
            }
            Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                // Taking the counter drops it, finalizing the byte count as
                // soon as upstream reaches a terminal frame state.
                self.counter.take();
            }
            Poll::Pending => {}
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl<B> Drop for TrafficRequestBody<B> {
    fn drop(&mut self) {
        self.counter.take();
    }
}

/// Response-body wrapper that records final bytes and completion even
/// when the downstream client disconnects. The record is emitted exactly
/// once, after the response is complete (or dropped) and the upstream
/// request body counter is final.
pub struct TrafficBody {
    inner: Pin<Box<Body>>,
    exchange: Arc<TrafficExchange>,
    finished: bool,
}

impl TrafficBody {
    pub fn new(body: Body, exchange: Arc<TrafficExchange>) -> Self {
        Self {
            inner: Box::pin(body),
            exchange,
            finished: false,
        }
    }

    fn finish(&mut self) {
        if !self.finished {
            self.finished = true;
            self.exchange.clone().finish_response();
        }
    }
}

impl http_body::Body for TrafficBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = self.inner.as_mut().poll_frame(cx);
        match poll {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.exchange.add_response_bytes(data.len() as u64);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.finish();
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                self.finish();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for TrafficBody {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Wrap an axum response body for traffic completion tracking.
pub fn wrap_response(
    response: axum::response::Response,
    exchange: Arc<TrafficExchange>,
) -> axum::response::Response {
    exchange.set_status(response.status());
    let (parts, body) = response.into_parts();
    axum::response::Response::from_parts(parts, Body::new(TrafficBody::new(body, exchange)))
}

/// Normalize a request path for analytics. Queries never reach this
/// function. Numeric, UUID/hash-like and long opaque segments fold to
/// `:id`; output is capped so a pathological URI cannot dominate memory.
pub fn normalize_path(path: &str) -> String {
    let input = if path.is_empty() { "/" } else { path };
    let mut out = String::with_capacity(input.len().min(512));
    for (index, segment) in input.split('/').enumerate() {
        if index > 0 {
            out.push('/');
        }
        if segment.is_empty() {
            continue;
        }
        if is_opaque_segment(segment) {
            out.push_str(":id");
        } else {
            out.push_str(segment);
        }
        if out.len() > 512 {
            out.truncate(512);
            out.push_str(":truncated");
            break;
        }
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        out
    }
}

fn is_opaque_segment(segment: &str) -> bool {
    if segment.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let hexish = segment.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    if hexish && segment.len() >= 16 {
        return true;
    }
    segment.len() >= 32
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
        && segment.bytes().any(|b| b.is_ascii_digit())
        && segment.bytes().any(|b| b.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_get_or_insert_never_publishes_duplicate_keys() {
        // One bucket forces every insertion to race on the same head.
        for _ in 0..50 {
            let map: Arc<LfMap<u32, ()>> = Arc::new(LfMap::new(1));
            let barrier = Arc::new(std::sync::Barrier::new(8));
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    let map = map.clone();
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        let mut created = 0usize;
                        for key in 0..64u32 {
                            created += usize::from(map.get_or_insert_with(&key, || ()).1);
                        }
                        created
                    })
                })
                .collect();
            let created: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
            let mut seen = 0usize;
            map.for_each(|_, _| seen += 1);
            assert_eq!(created, 64, "each key is created exactly once");
            assert_eq!(seen, 64, "the map holds each key exactly once");
        }
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn exchange_for(
        analytics: &Arc<TrafficAnalytics>,
        path: Option<String>,
        ip: std::net::IpAddr,
    ) -> Arc<TrafficExchange> {
        exchange_for_host(analytics, "example.com", path, ip)
    }

    fn exchange_for_host(
        analytics: &Arc<TrafficAnalytics>,
        host: &str,
        path: Option<String>,
        ip: std::net::IpAddr,
    ) -> Arc<TrafficExchange> {
        let exchange = analytics.begin_exchange(
            host,
            &http::Method::GET,
            path,
            Some("US"),
            Some(ip),
            Some(b"agent"),
        );
        exchange.set_status(http::StatusCode::OK);
        exchange.request_bytes.store(11, Ordering::Relaxed);
        exchange.response_bytes.store(23, Ordering::Relaxed);
        exchange
    }

    fn total_requests(table: &MinuteTable, host: &str) -> Option<u64> {
        let host: Arc<str> = Arc::from(host);
        let key = TrafficKey::new(&host, Dimension::Total);
        table
            .entries
            .get(&key)
            .map(|series| series.requests.load(Ordering::Relaxed))
    }

    fn has_series(table: &MinuteTable, host: &str, dimension: Dimension) -> bool {
        let host: Arc<str> = Arc::from(host);
        table
            .entries
            .get(&TrafficKey::new(&host, dimension))
            .is_some()
    }

    #[test]
    fn normalizes_numeric_uuid_hash_and_query_free_paths() {
        assert_eq!(normalize_path("/users/123"), "/users/:id");
        assert_eq!(
            normalize_path("/users/550e8400-e29b-41d4-a716-446655440000"),
            "/users/:id"
        );
        assert_eq!(normalize_path("/objects/0123456789abcdef"), "/objects/:id");
        assert_eq!(normalize_path("/users/alice"), "/users/alice");
        assert_eq!(normalize_path("/"), "/");
    }

    #[test]
    fn lock_free_map_handles_many_keys() {
        let map = LfMap::<String, AtomicU64>::new(64);
        for i in 0..10_000 {
            let key = format!("k{i}");
            let (value, _) = map.get_or_insert_with(&key, || AtomicU64::new(0));
            value.fetch_add(1, Ordering::Relaxed);
        }
        let mut count = 0usize;
        map.for_each(|_, _| count += 1);
        assert_eq!(count, 10_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_million_random_paths_stay_cardinality_and_memory_bounded() {
        let analytics = TrafficAnalytics::new(TrafficLimits {
            max_hosts_per_window: MAX_HOSTS_PER_WINDOW,
            max_paths_per_host: MAX_PATHS_PER_HOST_WINDOW,
            max_visitors_per_host: MAX_VISITORS_PER_HOST_WINDOW,
            per_host_memory_bytes: PER_HOST_MEMORY_BUDGET_BYTES,
            window_memory_bytes: WINDOW_MEMORY_BUDGET_BYTES,
            fixed_window_memory_bytes: FIXED_WINDOW_MEMORY_BUDGET_BYTES,
        });
        let at = now_secs() - 180;
        let mut tasks = Vec::new();
        for worker in 0..8usize {
            let analytics = analytics.clone();
            tasks.push(tokio::spawn(async move {
                for i in 0..125_000usize {
                    // The `u` prefix keeps these outside the numeric/hash
                    // folding rules, so they are genuinely distinct paths.
                    let n = worker * 125_000 + i;
                    let exchange = exchange_for(
                        &analytics,
                        Some(format!("/p/u{n}")),
                        std::net::IpAddr::from([203, 0, 113, (n % 250) as u8]),
                    );
                    analytics.record(&exchange, at);
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let minute = at / 60;
        let table = analytics.minute_table(minute);
        let mut paths = 0usize;
        table.entries.for_each(|key, _| {
            if matches!(key.dimension, Dimension::Path(_)) {
                paths += 1;
            }
        });
        assert!(paths <= MAX_PATHS_PER_HOST_WINDOW + 1, "paths={paths}");
        assert!(table.memory_bytes.load(Ordering::Relaxed) <= WINDOW_MEMORY_BUDGET_BYTES);
        assert!(table.approximate.load(Ordering::Relaxed));
    }

    #[test]
    fn hosts_beyond_window_cap_are_not_recorded_and_window_is_marked_approximate() {
        let analytics = TrafficAnalytics::new(TrafficLimits {
            max_hosts_per_window: 3,
            max_paths_per_host: MAX_PATHS_PER_HOST_WINDOW,
            max_visitors_per_host: MAX_VISITORS_PER_HOST_WINDOW,
            // Large budgets isolate the host-count cap: memory must not
            // be what stops recording here.
            per_host_memory_bytes: 64 * 1024 * 1024,
            window_memory_bytes: 64 * 1024 * 1024,
            fixed_window_memory_bytes: FIXED_WINDOW_MEMORY_BUDGET_BYTES,
        });
        let at = now_secs() - 180;
        let ip = std::net::IpAddr::from([203, 0, 113, 9]);
        for i in 0..10 {
            let exchange = exchange_for_host(&analytics, &format!("h{i}.example.com"), None, ip);
            analytics.record(&exchange, at);
        }
        // An admitted hostname keeps counting after the cap is reached,
        // and a rejected hostname stays rejected.
        analytics.record(
            &exchange_for_host(&analytics, "h0.example.com", None, ip),
            at,
        );
        analytics.record(
            &exchange_for_host(&analytics, "h9.example.com", None, ip),
            at,
        );

        let table = analytics.minute_table(at / 60);
        let mut host_states = 0usize;
        table.entries.for_each(|key, _| {
            if matches!(key.dimension, Dimension::HostState) {
                host_states += 1;
            }
        });
        assert_eq!(host_states, 3, "only admitted hostnames get a series");
        assert_eq!(total_requests(&table, "h0.example.com"), Some(2));
        assert_eq!(total_requests(&table, "h1.example.com"), Some(1));
        assert_eq!(total_requests(&table, "h2.example.com"), Some(1));
        for i in 3..10 {
            assert_eq!(total_requests(&table, &format!("h{i}.example.com")), None);
        }
        assert!(table.approximate.load(Ordering::Relaxed));

        let window = export_window(&table);
        assert!(window.approximate);
        let exported: Vec<&str> = window
            .hosts
            .iter()
            .map(|host| host.hostname.as_str())
            .collect();
        assert_eq!(
            exported,
            ["h0.example.com", "h1.example.com", "h2.example.com"]
        );
    }

    #[test]
    fn status_method_country_series_are_charged_to_the_fixed_window_allowance() {
        // One host with no path records three series against the fixed
        // allowance (status, method, country). Budget exactly two such
        // hosts: later hostnames are still admitted and counted, only
        // their breakdowns are skipped.
        let host: Arc<str> = Arc::from("h0.example.com");
        let per_series = TrafficKey::new(&host, Dimension::Total).estimated_bytes();
        let two_hosts = per_series * 3 * 2;
        let analytics = TrafficAnalytics::new(TrafficLimits {
            max_hosts_per_window: 1000,
            max_paths_per_host: MAX_PATHS_PER_HOST_WINDOW,
            max_visitors_per_host: MAX_VISITORS_PER_HOST_WINDOW,
            per_host_memory_bytes: 64 * 1024 * 1024,
            window_memory_bytes: 64 * 1024 * 1024,
            fixed_window_memory_bytes: two_hosts,
        });
        let at = now_secs() - 180;
        let ip = std::net::IpAddr::from([203, 0, 113, 9]);
        for i in 0..4 {
            let exchange = exchange_for_host(&analytics, &format!("h{i}.example.com"), None, ip);
            analytics.record(&exchange, at);
        }

        let table = analytics.minute_table(at / 60);
        assert_eq!(table.fixed_memory_bytes.load(Ordering::Relaxed), two_hosts);
        // Only the four visitor series are charged to the detail budget;
        // host state and total are bounded by the host cap alone.
        assert_eq!(table.memory_bytes.load(Ordering::Relaxed), per_series * 4);
        for i in 0..4 {
            let host = format!("h{i}.example.com");
            assert_eq!(total_requests(&table, &host), Some(1));
            let charged = i < 2;
            assert_eq!(
                has_series(&table, &host, Dimension::Status(StatusClassKey::S2xx)),
                charged
            );
            assert_eq!(
                has_series(&table, &host, Dimension::Method(MethodKey::Get)),
                charged
            );
            assert_eq!(
                has_series(
                    &table,
                    &host,
                    Dimension::Country(CountryKey::parse(Some("US")))
                ),
                charged
            );
        }
        assert!(table.approximate.load(Ordering::Relaxed));

        let window = export_window(&table);
        assert_eq!(window.hosts.len(), 4);
        let h2 = &window.hosts[2];
        assert_eq!(h2.hostname, "h2.example.com");
        assert_eq!(h2.requests, 1);
        assert!(h2.statuses.is_empty());
        assert!(h2.approximate);
        assert!(!window.hosts[0].approximate);
    }

    #[test]
    fn detail_budget_exhaustion_by_one_host_does_not_block_other_hosts() {
        // A small window detail budget, exhausted by one tenant with
        // long distinct paths, must not stop a different, newly seen
        // hostname from being admitted with its totals and status.
        let window_budget = 64 * 1024;
        let analytics = TrafficAnalytics::new(TrafficLimits {
            max_hosts_per_window: MAX_HOSTS_PER_WINDOW,
            max_paths_per_host: MAX_PATHS_PER_HOST_WINDOW,
            max_visitors_per_host: MAX_VISITORS_PER_HOST_WINDOW,
            per_host_memory_bytes: 64 * 1024 * 1024,
            window_memory_bytes: window_budget,
            fixed_window_memory_bytes: FIXED_WINDOW_MEMORY_BUDGET_BYTES,
        });
        let at = now_secs() - 180;
        let ip = std::net::IpAddr::from([203, 0, 113, 9]);
        let long = "x".repeat(200);
        for i in 0..1000 {
            let exchange = exchange_for_host(
                &analytics,
                "noisy.example.com",
                Some(format!("/p/{i}/{long}")),
                ip,
            );
            analytics.record(&exchange, at);
        }
        let table = analytics.minute_table(at / 60);
        assert!(
            has_series(
                &table,
                "noisy.example.com",
                Dimension::Path(Arc::from("other"))
            ),
            "the detail budget must be exhausted before the second host"
        );
        assert!(table.memory_bytes.load(Ordering::Relaxed) <= window_budget);

        let exchange =
            exchange_for_host(&analytics, "quiet.example.com", Some("/".to_string()), ip);
        analytics.record(&exchange, at);

        assert_eq!(total_requests(&table, "quiet.example.com"), Some(1));
        assert!(has_series(
            &table,
            "quiet.example.com",
            Dimension::Status(StatusClassKey::S2xx)
        ));
        assert!(table.memory_bytes.load(Ordering::Relaxed) <= window_budget);

        let window = export_window(&table);
        assert!(window.approximate);
        let quiet = window
            .hosts
            .iter()
            .find(|host| host.hostname == "quiet.example.com")
            .expect("second hostname is exported");
        assert_eq!(quiet.requests, 1);
        assert_eq!(quiet.bytes_in, 11);
        assert_eq!(quiet.bytes_out, 23);
        assert_eq!(quiet.statuses.get("2xx").map(|s| s.requests), Some(1));
        assert_eq!(quiet.methods.get("GET").map(|s| s.requests), Some(1));
        let noisy = window
            .hosts
            .iter()
            .find(|host| host.hostname == "noisy.example.com")
            .expect("noisy hostname is exported");
        assert_eq!(noisy.requests, 1000);
        assert_eq!(noisy.statuses.get("2xx").map(|s| s.requests), Some(1000));
    }

    #[test]
    fn concurrent_distinct_hosts_never_exceed_window_cap() {
        let analytics = TrafficAnalytics::new(TrafficLimits {
            max_hosts_per_window: 64,
            max_paths_per_host: MAX_PATHS_PER_HOST_WINDOW,
            max_visitors_per_host: MAX_VISITORS_PER_HOST_WINDOW,
            per_host_memory_bytes: 64 * 1024 * 1024,
            window_memory_bytes: 64 * 1024 * 1024,
            fixed_window_memory_bytes: FIXED_WINDOW_MEMORY_BUDGET_BYTES,
        });
        let at = now_secs() - 180;
        let mut threads = Vec::new();
        for worker in 0..4usize {
            let analytics = analytics.clone();
            threads.push(std::thread::spawn(move || {
                for i in 0..250usize {
                    let n = worker * 250 + i;
                    let exchange = exchange_for_host(
                        &analytics,
                        &format!("h{n}.example.com"),
                        None,
                        std::net::IpAddr::from([203, 0, 113, 9]),
                    );
                    analytics.record(&exchange, at);
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }

        let table = analytics.minute_table(at / 60);
        let mut host_states = 0usize;
        let mut totals = 0usize;
        table.entries.for_each(|key, _| match key.dimension {
            Dimension::HostState => host_states += 1,
            Dimension::Total => totals += 1,
            _ => {}
        });
        assert_eq!(host_states, 64);
        assert_eq!(totals, 64);
        assert!(table.approximate.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn response_completion_waits_for_request_counter_drop() {
        use http_body_util::BodyExt;
        let analytics = TrafficAnalytics::new(TrafficLimits::default());
        let exchange = exchange_for(
            &analytics,
            Some("/users/:id".to_string()),
            std::net::IpAddr::from([203, 0, 113, 9]),
        );
        exchange.response_bytes.store(0, Ordering::Relaxed);
        let counter = exchange.request_counter();
        let response = wrap_response(
            axum::response::Response::new(Body::from("hello")),
            exchange.clone(),
        );
        let collected = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(collected.len(), 5);
        let minute = now_secs() / 60;
        let table = analytics.minute_table(minute);
        let host: Arc<str> = Arc::from("example.com");
        let total_key = TrafficKey::new(&host, Dimension::Total);
        assert!(table.entries.get(&total_key).is_none());
        counter.add(11);
        drop(counter);
        let total = table.entries.get(&total_key).unwrap();
        assert_eq!(total.requests.load(Ordering::Relaxed), 1);
        assert_eq!(total.bytes_out.load(Ordering::Relaxed), 5);
    }

    #[tokio::test]
    async fn collection_is_read_and_delete_under_concurrent_collectors() {
        let analytics = TrafficAnalytics::new(TrafficLimits::default());
        let at = now_secs() - 180;
        let exchange = exchange_for(
            &analytics,
            Some("/users/:id".to_string()),
            std::net::IpAddr::from([203, 0, 113, 9]),
        );
        analytics.record(&exchange, at);

        let (one, two) = tokio::join!(analytics.collect(), analytics.collect());
        let windows_one = one.windows.len();
        let windows_two = two.windows.len();
        assert_eq!(windows_one + windows_two, 1);
        let collected = if windows_one == 1 { one } else { two };
        assert_eq!(collected.windows[0].hosts.len(), 1);
        let host = &collected.windows[0].hosts[0];
        assert_eq!(host.hostname, "example.com");
        assert_eq!(host.requests, 1);
        assert_eq!(host.bytes_in, 11);
        assert_eq!(host.bytes_out, 23);
        assert_eq!(host.statuses["2xx"].requests, 1);
        assert_eq!(host.methods["GET"].requests, 1);
        assert_eq!(host.paths["/users/:id"].requests, 1);
        assert_eq!(host.countries["US"].requests, 1);
        assert_eq!(host.unique_visitors, 1);

        let empty = analytics.collect().await;
        assert!(empty.windows.is_empty());
    }

    #[tokio::test]
    async fn exported_data_contains_no_raw_ip_or_user_agent() {
        let analytics = TrafficAnalytics::new(TrafficLimits::default());
        let at = now_secs() - 180;
        let exchange = exchange_for(
            &analytics,
            Some("/users/:id".to_string()),
            std::net::IpAddr::from([203, 0, 113, 9]),
        );
        analytics.record(&exchange, at);
        let collection = analytics.collect().await;
        let json = serde_json::to_string(&collection).unwrap();
        assert!(!json.contains("203.0.113.9"));
        assert!(!json.contains("agent"));
    }

    #[test]
    fn visitor_hash_changes_by_input_and_day() {
        let analytics = TrafficAnalytics::new(TrafficLimits::default());
        let ip = std::net::IpAddr::from([203, 0, 113, 9]);
        let one = analytics.visitor_hash(ip, b"a", "example.com", 86_400);
        let two = analytics.visitor_hash(ip, b"b", "example.com", 86_400);
        let other_day = analytics.visitor_hash(ip, b"a", "example.com", 172_800);
        assert_ne!(one, two);
        assert_ne!(one, other_day);
        assert_ne!(one, u64::from_be_bytes([203, 0, 113, 9, 0, 0, 0, 0]));
    }
}
