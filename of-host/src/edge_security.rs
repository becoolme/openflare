//! HTTP-only rules, evaluated before dispatch or cache access.
//!
//! Path and query conditions do not compare the request-target spelling
//! byte for byte. Percent triplets are decoded once on both sides, so a rule
//! may be written as `/admin` or `/%61dmin`. Query order, repeated keys and
//! `+` characters are left unchanged.
//!
//! Upstreams disagree on how a path resolves, so a path has up to three
//! canonical forms (see `canonical_paths`) and a condition holds when it
//! holds for any of them. A malformed percent triplet or invalid UTF-8 has no
//! canonical form and matches every condition on that field. Both choices
//! fail closed, which is sound because every action restricts or observes.
use crate::route::RouteTarget;
use axum::extract::Request;
use of_config::Cidr;
use snapshot_protocol::edge::{Action, Condition, Field, Op, Policy, Rule};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv6Addr},
    sync::{Mutex, OnceLock},
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompileError;
impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid network in edge security policy")
    }
}
impl std::error::Error for CompileError {}

#[derive(Debug, PartialEq, Eq)]
pub struct Compiled {
    policy: Policy,
    nets: HashMap<String, Vec<Cidr>>,
    inline: HashMap<String, Cidr>,
    // Path and query condition values in canonical form, keyed by the value
    // as written in the rule.
    paths: HashMap<String, String>,
    queries: HashMap<String, String>,
}
impl Compiled {
    pub fn new(policy: &Policy) -> Result<Self, CompileError> {
        let mut nets = HashMap::new();
        for (name, values) in &policy.lists {
            let mut parsed = Vec::with_capacity(values.len());
            for value in values {
                parsed.push(network(value).ok_or(CompileError)?);
            }
            nets.insert(name.clone(), parsed);
        }
        let mut inline = HashMap::new();
        let mut paths = HashMap::new();
        let mut queries = HashMap::new();
        for rule in &policy.rules {
            for group in &rule.groups {
                for condition in group {
                    if condition.field == Field::Ip && condition.op != Op::Missing {
                        let cidr = network(&condition.value).ok_or(CompileError)?;
                        inline.insert(condition.value.clone(), cidr);
                    }
                    let value = &condition.value;
                    match condition.field {
                        Field::Path => {
                            paths.insert(value.clone(), path_value(value));
                        }
                        Field::Query => {
                            queries.insert(value.clone(), decoded_or_raw(value));
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(Self {
            inline,
            policy: policy.clone(),
            nets,
            paths,
            queries,
        })
    }
}
fn network(s: &str) -> Option<Cidr> {
    let addr = s.split_once('/').map_or(s, |(a, _)| a);
    let ip = addr.parse::<IpAddr>().ok()?;
    if ip.to_canonical() != ip {
        return None;
    }
    if s.contains('/') {
        Cidr::parse(s).ok()
    } else {
        Cidr::parse(&format!("{}/{}", ip, if ip.is_ipv4() { 32 } else { 128 })).ok()
    }
}

// Host equality has one wildcard form: `*.example.org` matches subdomains
// at any depth, but not the apex. Prefix and contains are always literal
// string operators, even when the value starts with `*.`.
fn host_equals(host: &str, value: &str) -> bool {
    if let Some(suffix) = value.strip_prefix("*.") {
        return host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'));
    }
    host == value
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CanonicalText {
    Missing,
    Invalid,
    Valid(Vec<String>),
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// Percent-decode one layer into bytes, then require UTF-8. Malformed
// triplets and invalid UTF-8 have no canonical form.
fn percent_decode(raw: &str) -> Option<String> {
    let input = raw.as_bytes();
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' {
            let hi = hex_digit(*input.get(i + 1)?)?;
            let lo = hex_digit(*input.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn collapse_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        if ch != '/' || !out.ends_with('/') {
            out.push(ch);
        }
    }
    out
}

// Remove `.` and `..` segments. `is_dots` says how many dots a segment
// stands for, if any. Empty segments count as segments, as in URL parsing.
fn resolve_dots(path: &str, dots: fn(&str) -> Option<u8>) -> String {
    let path = path.strip_prefix('/').unwrap_or(path);
    let mut kept: Vec<&str> = Vec::new();
    let mut open = false;
    for segment in path.split('/') {
        open = true;
        match dots(segment) {
            Some(1) => {}
            Some(_) => {
                kept.pop();
            }
            None => {
                kept.push(segment);
                open = false;
            }
        }
    }
    // A trailing dot segment names a directory: `/a/b/..` is `/a/`.
    if open {
        kept.push("");
    }
    format!("/{}", kept.join("/"))
}

fn plain_dots(segment: &str) -> Option<u8> {
    match segment {
        "." => Some(1),
        ".." => Some(2),
        _ => None,
    }
}

// URL parsing treats `%2e` in a dot segment like `.`.
fn url_dots(segment: &str) -> Option<u8> {
    if segment.len() > 6 {
        return None;
    }
    plain_dots(&segment.to_ascii_lowercase().replace("%2e", "."))
}

// The forms an upstream may resolve a path to:
//
// 1. The URL parser (`new URL(request.url).pathname`) followed by the asset
//    router: `\` separates segments, dot segments are removed before
//    decoding and repeated slashes are collapsed last.
// 2. Form 1 with the dot segments that decoding revealed (`..%2f`) removed.
// 3. Decode, collapse slashes, then remove dot segments, as file servers and
//    reverse proxies do. Unlike form 1, `/a//../b` is `/b` rather than `/a/b`.
//
// `*` is the asterisk-form request target, not a path.
fn canonical_paths(raw: &str) -> Option<Vec<String>> {
    if raw == "*" {
        return Some(vec![raw.into()]);
    }
    let decoded = percent_decode(raw)?;
    let url = percent_decode(&resolve_dots(&raw.replace('\\', "/"), url_dots))?;
    let url = collapse_slashes(&url);
    let mut forms = vec![
        resolve_dots(&url, plain_dots),
        resolve_dots(&collapse_slashes(&decoded), plain_dots),
        url,
    ];
    forms.sort();
    forms.dedup();
    Some(forms)
}

fn decoded_or_raw(value: &str) -> String {
    percent_decode(value).unwrap_or_else(|| value.into())
}

// Dot segments in a rule value stay as written, because `contains` values are
// fragments rather than whole paths.
fn path_value(value: &str) -> String {
    collapse_slashes(&decoded_or_raw(&value.replace('\\', "/")))
}

pub struct Visitor<'a> {
    pub ip: Option<IpAddr>,
    pub country: Option<&'a str>,
    pub asn: Option<u32>,
    pub host: &'a str,
    pub req: &'a Request,
    path: OnceLock<CanonicalText>,
    query: OnceLock<CanonicalText>,
}
impl<'a> Visitor<'a> {
    pub fn new(
        ip: Option<IpAddr>,
        country: Option<&'a str>,
        asn: Option<u32>,
        host: &'a str,
        req: &'a Request,
    ) -> Self {
        Self {
            ip,
            country,
            asn,
            host,
            req,
            path: OnceLock::new(),
            query: OnceLock::new(),
        }
    }
}
impl Visitor<'_> {
    fn path(&self) -> &CanonicalText {
        self.path.get_or_init(|| {
            canonical_paths(self.req.uri().path())
                .map_or(CanonicalText::Invalid, CanonicalText::Valid)
        })
    }

    fn query(&self) -> &CanonicalText {
        self.query.get_or_init(|| match self.req.uri().query() {
            None => CanonicalText::Missing,
            Some(raw) => percent_decode(raw).map_or(CanonicalText::Invalid, |query| {
                CanonicalText::Valid(vec![query])
            }),
        })
    }

    fn matches(&self, c: &Condition, policy: &Compiled) -> bool {
        let value = c.value.as_str();
        let text = |s: &str| match c.op {
            Op::Prefix => s.starts_with(value),
            Op::Contains => s.contains(value),
            _ => s == value,
        };
        // Path and query: true when any canonical form satisfies the
        // operator, and always true without a canonical form.
        let canonical = |text: &CanonicalText, values: &HashMap<String, String>| {
            let value = values.get(value).map_or(value, String::as_str);
            match text {
                CanonicalText::Invalid => true,
                CanonicalText::Missing => c.op == Op::Missing,
                CanonicalText::Valid(forms) => forms.iter().any(|s| match c.op {
                    Op::Missing => false,
                    Op::Not => s != value,
                    Op::Prefix => s.starts_with(value),
                    Op::Contains => s.contains(value),
                    Op::Is => s == value,
                }),
            }
        };
        let found = match c.field {
            Field::Ip => self
                .ip
                .map(|ip| policy.inline.get(value).is_some_and(|n| n.contains(&ip))),
            Field::List => self.ip.map(|ip| {
                policy
                    .nets
                    .get(value)
                    .is_some_and(|v| v.iter().any(|n| n.contains(&ip)))
            }),
            Field::Country => self.country.map(|s| s == value),
            Field::Asn => self.asn.map(|n| Some(n) == value.parse().ok()),
            Field::Host => Some(if matches!(c.op, Op::Is | Op::Not) {
                host_equals(self.host, value)
            } else {
                text(self.host)
            }),
            Field::Method => Some(text(self.req.method().as_str())),
            Field::Path => return canonical(self.path(), &policy.paths),
            Field::Query => return canonical(self.query(), &policy.queries),
            Field::Header | Field::Agent => {
                let name = if c.field == Field::Agent {
                    "user-agent"
                } else {
                    &c.name
                };
                let headers = self.req.headers();
                headers.contains_key(name).then(|| {
                    headers
                        .get_all(name)
                        .iter()
                        .any(|v| v.to_str().is_ok_and(text))
                })
            }
        };
        match c.op {
            Op::Missing => found.is_none(),
            Op::Not => found == Some(false),
            _ => found == Some(true),
        }
    }
}
#[derive(Default)]
struct Buckets {
    map: HashMap<Key, (Instant, f64)>,
    // Global and per-team bounds. Overflow only recycles the inserting
    // team's oldest bucket while it is over its own allocation, and never
    // a bucket that is still cooling down.
    order: HashMap<String, VecDeque<Key>>,
    teams: VecDeque<String>,
}
type Key = (String, String, String, Option<IpAddr>, bool, u32, u32, u32);
const TEAM_BUCKETS: usize = 10_000;
const MAX_BUCKETS: usize = 100_000;
// Buckets examined per insertion when the table is full. Bounds the work
// done under the lock; buckets passed over rotate to the back of their
// queue, so the next insertion examines different ones.
const EVICTION_SCAN: usize = 64;
#[derive(Debug, PartialEq)]
enum Take {
    Allowed,
    Limited,
    // Allowed without a bucket, because the table had no room for one.
    Untracked,
}
impl Buckets {
    fn take(&mut self, key: Key, now: Instant) -> Take {
        let (_, _, _, _, _, rate, period, burst) = key;
        if !self.map.contains_key(&key) {
            let team = &key.0;
            let mut budget = EVICTION_SCAN;
            let room = if self
                .order
                .get(team)
                .is_some_and(|q| q.len() >= TEAM_BUCKETS)
            {
                self.evict_from(team, &mut budget, now)
            } else if self.map.len() >= MAX_BUCKETS {
                self.evict_any(&mut budget, now)
            } else {
                true
            };
            // Every bucket examined is still cooling down. Evicting one
            // would hand its key a fresh burst before its penalty ends, and
            // refusing the new key would let a flood of addresses lock out
            // unrelated clients. So this one request passes without a
            // bucket, and the key's next request tries again.
            if !room {
                return Take::Untracked;
            }
            self.order
                .entry(team.clone())
                .or_insert_with(|| {
                    self.teams.push_back(team.clone());
                    VecDeque::new()
                })
                .push_back(key.clone());
        }
        let (last, tokens) = self.map.entry(key).or_insert((now, burst as f64));
        *tokens = refilled(*tokens, *last, now, rate, period, burst);
        *last = now;
        if *tokens < 1.0 {
            return Take::Limited;
        }
        *tokens -= 1.0;
        Take::Allowed
    }
    // A cooling bucket would refuse its key's next request. Dropping it
    // would reset the key to a full burst, so eviction skips it.
    fn cooling(&self, key: &Key, now: Instant) -> bool {
        let (_, _, _, _, _, rate, period, burst) = *key;
        self.map
            .get(key)
            .is_some_and(|&(last, tokens)| refilled(tokens, last, now, rate, period, burst) < 1.0)
    }
    // Evict the team's oldest bucket that is not cooling, examining at most
    // `budget` buckets. Returns whether one was evicted.
    fn evict_from(&mut self, team: &str, budget: &mut usize, now: Instant) -> bool {
        let Some(mut q) = self.order.remove(team) else {
            return false;
        };
        let mut evicted = false;
        let mut left = q.len();
        while *budget > 0 && left > 0 {
            *budget -= 1;
            left -= 1;
            let Some(old) = q.pop_front() else { break };
            if self.cooling(&old, now) {
                q.push_back(old);
            } else {
                self.map.remove(&old);
                evicted = true;
                break;
            }
        }
        if q.is_empty() {
            self.teams.retain(|t| t != team);
        } else {
            self.order.insert(team.to_string(), q);
        }
        evicted
    }
    // Global pressure: take teams round-robin, as before, and evict the
    // first bucket that is not cooling, sharing one scan budget.
    fn evict_any(&mut self, budget: &mut usize, now: Instant) -> bool {
        for _ in 0..self.teams.len() {
            let Some(team) = self.teams.pop_front() else {
                break;
            };
            self.teams.push_back(team.clone());
            if self.evict_from(&team, budget, now) {
                return true;
            }
            if *budget == 0 {
                break;
            }
        }
        false
    }
}
fn refilled(tokens: f64, last: Instant, now: Instant, rate: u32, period: u32, burst: u32) -> f64 {
    (tokens + now.saturating_duration_since(last).as_secs_f64() * rate as f64 / period as f64)
        .min(burst as f64)
}
// The address a rate-limit bucket is keyed on. IPv4-mapped IPv6 addresses
// count as IPv4, and IPv6 is masked to its /64 prefix, because one host
// usually holds a whole /64 and could otherwise rotate through it.
fn rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        v4 => v4,
    }
}
#[derive(Default)]
pub struct Engine {
    buckets: Mutex<Buckets>,
    events: Mutex<Vec<serde_json::Value>>,
}
impl Engine {
    pub fn drain(&self) -> Vec<serde_json::Value> {
        std::mem::take(&mut *self.events.lock().unwrap_or_else(|e| e.into_inner()))
    }
    pub fn check(&self, p: &Compiled, t: &RouteTarget, v: Visitor<'_>) -> Option<u16> {
        let team = t.tenant_id();
        let (resource, port) = match t {
            RouteTarget::Container(c) => (c.container_id.as_str(), c.port_name.as_str()),
            RouteTarget::Worker(w) => (
                w.preview
                    .as_ref()
                    .map_or(w.worker_id.as_str(), |p| p.worker_id.as_str()),
                "",
            ),
        };
        // An enforced deny takes precedence over throttling, regardless of creation order.
        for limit in [false, true] {
            for r in &p.policy.rules {
                if (r.action == Action::Limit) != limit || !applies(r, resource, port, v.host) {
                    continue;
                }
                if !r.groups.is_empty()
                    && !r.groups.iter().any(|g| g.iter().all(|c| v.matches(c, p)))
                {
                    continue;
                }
                if limit {
                    let key = (
                        team.into(),
                        resource.into(),
                        r.id.clone(),
                        v.ip.map(rate_limit_ip),
                        r.simulate,
                        r.rate,
                        r.period,
                        r.burst,
                    );
                    let taken = self
                        .buckets
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take(key, Instant::now());
                    if taken == Take::Untracked {
                        crate::metrics::registry().inc(
                            "of_host_edge_rate_limit_untracked_total",
                            &[("tenant_id", team)],
                            1.0,
                        );
                    }
                    if taken != Take::Limited {
                        continue;
                    }
                }
                let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
                if events.len() < 512 {
                    let time = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    events.push(serde_json::json!({
                        "team":team,"resource":resource,"host":v.host,"rule":r.id,
                        "action":r.action,"simulate":r.simulate,"country":v.country,"asn":v.asn,
                        "time":time
                    }));
                }
                if !r.simulate && r.action != Action::Log {
                    return Some(if limit { 429 } else { 403 });
                }
            }
        }
        None
    }
}
fn applies(r: &Rule, resource: &str, port: &str, host: &str) -> bool {
    (r.resource.is_empty() || r.resource == resource)
        && (r.port.is_empty() || r.port == port)
        && (r.host.is_empty() || r.host == host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(uri: &str) -> Request {
        Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap()
    }

    fn string_rule(action: Action, field: Field, op: Op, value: &str) -> Policy {
        Policy {
            lists: Default::default(),
            rules: vec![Rule {
                id: "r".into(),
                resource: String::new(),
                host: String::new(),
                port: String::new(),
                action,
                simulate: false,
                rate: 1,
                period: 60,
                burst: 1,
                groups: vec![vec![Condition {
                    field,
                    op,
                    name: String::new(),
                    value: value.into(),
                }]],
            }],
        }
    }

    fn status(engine: &Engine, policy: &Compiled, uri: &str) -> Option<u16> {
        let req = request(uri);
        let target = RouteTarget::Worker(crate::route::WorkerRoute {
            tenant_id: "t".into(),
            worker_id: "w".into(),
            ..Default::default()
        });
        engine.check(
            policy,
            &target,
            Visitor::new(None, None, None, "app.example.com", &req),
        )
    }

    #[test]
    fn edge_security_bucket_refills_and_isolates() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let mut k: Key = (
            "t".into(),
            "app".into(),
            "rule".into(),
            None,
            false,
            60,
            60,
            1,
        );
        assert_eq!(b.take(k.clone(), now), Take::Allowed);
        assert_eq!(b.take(k.clone(), now), Take::Limited);
        assert_eq!(
            b.take(k.clone(), now + std::time::Duration::from_secs(1)),
            Take::Allowed
        );
        k.1 = "other".into();
        assert_eq!(b.take(k, now), Take::Allowed);
    }
    #[test]
    fn edge_security_match_fields_and_unknowns() {
        let req = Request::builder()
            .uri("/login?q=1")
            .method("POST")
            .header("user-agent", "example")
            .header("x-tag", "a")
            .header("x-tag", "b")
            .body(axum::body::Body::empty())
            .unwrap();
        let visitor = Visitor::new(None, None, None, "www.example.org", &req);
        let p = Compiled::new(&Policy {
            rules: vec![],
            lists: Default::default(),
        })
        .unwrap();
        let check = |field, op, value: &str| {
            visitor.matches(
                &Condition {
                    field,
                    op,
                    value: value.into(),
                    name: "X-Tag".into(),
                },
                &p,
            )
        };
        assert!(check(Field::Host, Op::Is, "*.example.org"));
        assert!(!check(Field::Host, Op::Is, "*.ample.org"));
        assert!(check(Field::Method, Op::Is, "POST"));
        assert!(check(Field::Path, Op::Prefix, "/log"));
        assert!(!check(Field::Path, Op::Contains, "q="));
        assert!(check(Field::Query, Op::Contains, "q="));
        assert!(check(Field::Header, Op::Is, "b"));
        assert!(!check(Field::Header, Op::Not, "a"));
        assert!(check(Field::Agent, Op::Contains, "amp"));
        for f in [Field::Country, Field::Asn, Field::Ip] {
            assert!(check(f, Op::Missing, ""));
            assert!(!check(f, Op::Not, "unknown"));
        }
    }

    #[test]
    fn edge_security_canonicalizes_paths_and_queries() {
        let path_cases: &[(&str, &[&str])] = &[
            ("/", &["/"]),
            ("", &["/"]),
            ("*", &["*"]),
            ("//", &["/"]),
            ("/..", &["/"]),
            ("/admin", &["/admin"]),
            ("/%61dmin", &["/admin"]),
            ("/%2eenv", &["/.env"]),
            ("/%2E%2e%2Fadmin", &["/../admin", "/admin"]),
            ("/%2fadmin", &["/admin"]),
            ("/foo/../admin", &["/admin"]),
            ("/foo/../../admin", &["/admin"]),
            ("/foo/%2e%2E/admin", &["/admin"]),
            ("/foo/./admin/", &["/foo/admin/"]),
            ("/a/b/..", &["/a/"]),
            ("/a/b/.", &["/a/b/"]),
            ("//admin", &["/admin"]),
            ("/foo//admin//", &["/foo/admin/"]),
            // A URL parser removes the empty segment, a proxy that merges
            // slashes first removes `foo`.
            ("/foo//../admin", &["/admin", "/foo/admin"]),
            ("/a%2f..%2fadmin", &["/a/../admin", "/admin"]),
            ("/a\\..\\admin", &["/a\\..\\admin", "/admin"]),
            ("/%e4%b8%ad", &["/\u{4e2d}"]),
        ];
        for (raw, expected) in path_cases {
            assert_eq!(
                canonical_paths(raw).unwrap_or_default(),
                *expected,
                "path {raw:?}"
            );
        }
        for raw in ["/%", "/%2", "/%zz", "/%ff", "/%c3%28"] {
            assert_eq!(canonical_paths(raw), None, "path {raw:?}");
        }

        let query_cases: &[(&str, &str)] = &[
            ("", ""),
            ("q=%61", "q=a"),
            ("x=%2f%2E", "x=/."),
            ("plus+stays", "plus+stays"),
            ("unicode=%e4%b8%ad", "unicode=\u{4e2d}"),
        ];
        for (raw, expected) in query_cases {
            assert_eq!(
                percent_decode(raw).as_deref(),
                Some(*expected),
                "query {raw:?}"
            );
        }
        for raw in ["%", "%2", "q=%zz", "q=%ff", "q=%c3%28"] {
            assert_eq!(percent_decode(raw), None, "query {raw:?}");
        }
    }

    #[test]
    fn edge_security_encoded_and_normalized_spellings_match_block_rules() {
        let cases: &[(&str, &[&str])] = &[
            (
                "/admin",
                &[
                    "/%61dmin",
                    "/%2e%2e/admin",
                    "/foo/../admin",
                    "//admin",
                    "/%2fadmin",
                    "/%2E%2e%2Fadmin",
                ],
            ),
            (
                "/.env",
                &["/%2eenv", "/%2Eenv", "/foo/../.env", "//.env", "/%2f.env"],
            ),
        ];
        for (protected, aliases) in cases {
            let policy = string_rule(Action::Block, Field::Path, Op::Is, protected);
            let compiled = Compiled::new(&policy).unwrap();
            let engine = Engine::default();
            assert_eq!(status(&engine, &compiled, protected), Some(403));
            for uri in *aliases {
                assert_eq!(
                    status(&engine, &compiled, uri),
                    Some(403),
                    "{uri} must canonicalize to {protected}"
                );
            }
        }

        let policy = string_rule(Action::Block, Field::Path, Op::Is, "/admin");
        let compiled = Compiled::new(&policy).unwrap();
        let engine = Engine::default();
        for uri in ["/public", "/foo/admin", "/administrator"] {
            assert_eq!(status(&engine, &compiled, uri), None, "{uri}");
        }
    }

    #[test]
    fn edge_security_encoded_queries_match_block_rules() {
        let policy = string_rule(Action::Block, Field::Query, Op::Is, "token=secret");
        let compiled = Compiled::new(&policy).unwrap();
        let engine = Engine::default();
        for uri in ["/public?token=%73ecret", "/public?token=%73%65cret"] {
            assert_eq!(status(&engine, &compiled, uri), Some(403), "{uri}");
        }
        assert_eq!(status(&engine, &compiled, "/public?token=other"), None);

        let policy = string_rule(Action::Block, Field::Query, Op::Is, "token=/");
        let compiled = Compiled::new(&policy).unwrap();
        let engine = Engine::default();
        assert_eq!(status(&engine, &compiled, "/public?token=%2F"), Some(403));
    }

    #[test]
    fn edge_security_condition_values_may_be_encoded() {
        let blocked = |field, op, value: &str, uri: &str| {
            let compiled = Compiled::new(&string_rule(Action::Block, field, op, value)).unwrap();
            status(&Engine::default(), &compiled, uri) == Some(403)
        };
        for uri in ["/caf%C3%A9", "/caf%c3%a9", "/%63af%C3%A9"] {
            assert!(blocked(Field::Path, Op::Is, "/caf%C3%A9", uri), "{uri}");
        }
        assert!(blocked(Field::Path, Op::Contains, "%2Fsecret", "/a/secret"));
        assert!(blocked(Field::Query, Op::Is, "q=a%20b", "/?q=a%20b"));
        // Only one layer is decoded, and a value that is not valid percent
        // encoding is taken literally.
        assert!(!blocked(Field::Path, Op::Is, "/admin", "/%2561dmin"));
        assert!(blocked(Field::Query, Op::Contains, "100%", "/?q=100%25"));
    }

    #[test]
    fn edge_security_path_conditions_hold_for_any_upstream_form() {
        let blocked = |op, value: &str, uri: &str| {
            let policy = string_rule(Action::Block, Field::Path, op, value);
            let compiled = Compiled::new(&policy).unwrap();
            status(&Engine::default(), &compiled, uri) == Some(403)
        };
        // Both resolutions of one ambiguous path are covered.
        for value in ["/admin", "/foo/admin"] {
            assert!(blocked(Op::Is, value, "/foo//../admin"), "{value}");
            assert!(blocked(Op::Prefix, value, "/foo//../admin"), "{value}");
            // A negative condition passes only when every form equals it.
            assert!(blocked(Op::Not, value, "/foo//../admin"), "{value}");
        }
        assert!(blocked(Op::Is, "/admin", "/x\\..\\admin"));
        assert!(!blocked(Op::Not, "/admin", "/x/%2e%2e/%61dmin"));
        assert!(!blocked(Op::Missing, "", "/admin"));
        for uri in ["/ADMIN", "/x/admin", "/administrator", "/admin/.."] {
            assert!(!blocked(Op::Is, "/admin", uri), "{uri}");
        }
    }

    #[test]
    fn edge_security_encoded_paths_consume_limit_budget() {
        let policy = string_rule(Action::Limit, Field::Path, Op::Is, "/admin");
        let compiled = Compiled::new(&policy).unwrap();
        let engine = Engine::default();
        assert_eq!(status(&engine, &compiled, "/%61dmin"), None);
        assert_eq!(status(&engine, &compiled, "/foo/../admin"), Some(429));

        let policy = string_rule(Action::Limit, Field::Path, Op::Is, "/admin");
        let compiled = Compiled::new(&policy).unwrap();
        let engine = Engine::default();
        assert_eq!(status(&engine, &compiled, "/public"), None);
        assert_eq!(status(&engine, &compiled, "/public"), None);
    }

    #[test]
    fn edge_security_malformed_path_and_query_fail_closed() {
        let policy = string_rule(Action::Block, Field::Path, Op::Is, "/admin");
        let compiled = Compiled::new(&policy).unwrap();
        let engine = Engine::default();
        for uri in ["/%ff", "/%zz", "/%"] {
            assert_eq!(status(&engine, &compiled, uri), Some(403), "{uri}");
        }

        let policy = string_rule(Action::Block, Field::Query, Op::Is, "token=secret");
        let compiled = Compiled::new(&policy).unwrap();
        let engine = Engine::default();
        for uri in ["/public?token=%ff", "/public?token=%zz", "/public?token=%"] {
            assert_eq!(status(&engine, &compiled, uri), Some(403), "{uri}");
        }

        let req = request("/%ff?token=%ff");
        let empty = Compiled::new(&Policy {
            rules: vec![],
            lists: Default::default(),
        })
        .unwrap();
        let visitor = Visitor::new(None, None, None, "app.example.com", &req);
        for (field, op, value) in [
            (Field::Path, Op::Is, "/admin"),
            (Field::Path, Op::Not, "/public"),
            (Field::Path, Op::Prefix, "/admin"),
            (Field::Path, Op::Contains, "admin"),
            (Field::Query, Op::Missing, ""),
            (Field::Query, Op::Not, "token=public"),
        ] {
            assert!(
                visitor.matches(
                    &Condition {
                        field,
                        op,
                        name: String::new(),
                        value: value.into(),
                    },
                    &empty,
                ),
                "{field:?} {op:?} must fail closed"
            );
        }
    }

    #[test]
    fn edge_security_host_operators_are_explicit_for_wildcards_and_literals() {
        let req = Request::new(axum::body::Body::empty());
        let policy = Compiled::new(&Policy {
            rules: vec![],
            lists: Default::default(),
        })
        .unwrap();
        let matches = |host: &str, op: &str, value: &str| {
            let condition: Condition = serde_json::from_value(serde_json::json!({
                "field": "host",
                "op": op,
                "value": value,
                "name": ""
            }))
            .unwrap();
            Visitor::new(None, None, None, host, &req).matches(&condition, &policy)
        };
        let cases: &[(&str, &str, &str, bool)] = &[
            // A wildcard host pattern matches subdomains at any depth, but
            // never the apex. `not` is the exact inverse of `is`.
            ("example.org", "is", "*.example.org", false),
            ("example.org", "not", "*.example.org", true),
            ("example.org", "prefix", "*.example.org", false),
            ("example.org", "contains", "*.example.org", false),
            ("www.example.org", "is", "*.example.org", true),
            ("www.example.org", "not", "*.example.org", false),
            ("www.example.org", "prefix", "*.example.org", false),
            ("www.example.org", "contains", "*.example.org", false),
            ("deep.www.example.org", "is", "*.example.org", true),
            ("deep.www.example.org", "not", "*.example.org", false),
            ("deep.www.example.org", "prefix", "*.example.org", false),
            ("deep.www.example.org", "contains", "*.example.org", false),
            ("badexample.org", "is", "*.example.org", false),
            ("badexample.org", "not", "*.example.org", true),
            ("badexample.org", "prefix", "*.example.org", false),
            ("badexample.org", "contains", "*.example.org", false),
            ("unrelated.org", "is", "*.example.org", false),
            ("unrelated.org", "not", "*.example.org", true),
            ("unrelated.org", "prefix", "*.example.org", false),
            ("unrelated.org", "contains", "*.example.org", false),
            // Ordinary values keep ordinary string-operator semantics.
            ("example.org", "is", "example.org", true),
            ("example.org", "not", "example.org", false),
            ("example.org", "prefix", "example.org", true),
            ("example.org", "contains", "example.org", true),
            ("www.example.org", "is", "example.org", false),
            ("www.example.org", "not", "example.org", true),
            ("www.example.org", "prefix", "example.org", false),
            ("www.example.org", "contains", "example.org", true),
            ("example.org.evil.net", "is", "example.org", false),
            ("example.org.evil.net", "not", "example.org", true),
            ("example.org.evil.net", "prefix", "example.org", true),
            ("example.org.evil.net", "contains", "example.org", true),
            ("unrelated.org", "is", "example.org", false),
            ("unrelated.org", "not", "example.org", true),
            ("unrelated.org", "prefix", "example.org", false),
            ("unrelated.org", "contains", "example.org", false),
        ];
        for (host, op, value, expected) in cases {
            assert_eq!(
                matches(host, op, value),
                *expected,
                "host {host:?}, op {op:?}, value {value:?}"
            );
        }
    }

    #[test]
    fn edge_security_rate_limit_keys_canonicalize_and_mask_ipv6() {
        let target = RouteTarget::Container(crate::route::ContainerRoute {
            tenant_id: "t".into(),
            container_id: "app".into(),
            port_name: "web".into(),
        });
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "lists": {},
            "rules": [{
                "id": "r", "action": "limit", "resource": "", "port": "", "host": "",
                "rate": 1, "period": 60, "burst": 1, "simulate": false, "groups": []
            }]
        }))
        .unwrap();
        let compiled = Compiled::new(&policy).unwrap();
        let req = Request::new(axum::body::Body::empty());
        let check = |engine: &Engine, ip: &str| {
            engine.check(
                &compiled,
                &target,
                Visitor::new(
                    Some(ip.parse().unwrap()),
                    None,
                    None,
                    "app.example.com",
                    &req,
                ),
            )
        };
        let engine = Engine::default();
        assert_eq!(check(&engine, "2001:db8:1:2::1"), None);
        assert_eq!(
            check(&engine, "2001:db8:1:2:abcd:ef01:2345:6789"),
            Some(429)
        );
        assert_eq!(check(&engine, "2001:db8:1:3::1"), None);

        let engine = Engine::default();
        assert_eq!(check(&engine, "::ffff:203.0.113.10"), None);
        assert_eq!(check(&engine, "203.0.113.10"), Some(429));
    }

    fn bucket(team: &str, n: u32, burst: u32) -> Key {
        (
            team.into(),
            "w".into(),
            "r".into(),
            Some(IpAddr::V4(n.into())),
            false,
            1,
            60,
            burst,
        )
    }

    #[test]
    fn edge_security_team_pressure_preserves_other_buckets() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let other = bucket("other", 0, 1);
        assert_eq!(b.take(other.clone(), now), Take::Allowed);
        for n in 0..10_002 {
            assert_eq!(b.take(bucket("busy", n, 2), now), Take::Allowed);
        }
        assert_eq!(b.map.len(), 10_001);
        assert_eq!(b.take(other, now), Take::Limited);
    }

    #[test]
    fn edge_security_team_eviction_keeps_cooling_buckets() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let limited = bucket("t", u32::MAX, 1);
        assert_eq!(b.take(limited.clone(), now), Take::Allowed);
        assert_eq!(b.take(limited.clone(), now), Take::Limited);
        // Buckets with a token left fill the team's allocation and keep
        // recycling each other; the cooling bucket stays.
        for n in 0..10_050 {
            assert_eq!(b.take(bucket("t", n, 2), now), Take::Allowed);
        }
        assert_eq!(b.map.len(), 10_000);
        assert_eq!(b.take(limited, now), Take::Limited);
    }

    #[test]
    fn edge_security_full_cooling_table_admits_new_keys_untracked() {
        let mut b = Buckets::default();
        let now = Instant::now();
        for n in 0..10_000 {
            assert_eq!(b.take(bucket("t", n, 1), now), Take::Allowed);
        }
        // No bucket can be recycled without ending a cooldown early, so a
        // new key passes without one, every time, and the table is unchanged.
        let new = bucket("t", 10_000, 1);
        for _ in 0..3 {
            assert_eq!(b.take(new.clone(), now), Take::Untracked);
        }
        assert_eq!(b.map.len(), 10_000);
        for n in 0..10_000 {
            assert_eq!(b.take(bucket("t", n, 1), now), Take::Limited);
        }
        // Once cooldowns end, the key gets a bucket and is limited by it.
        let later = now + std::time::Duration::from_secs(60);
        assert_eq!(b.take(new.clone(), later), Take::Allowed);
        assert_eq!(b.take(new, later), Take::Limited);
        assert_eq!(b.map.len(), 10_000);
    }

    #[test]
    fn edge_security_global_eviction_keeps_cooling_buckets() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let limited = bucket("a", u32::MAX, 1);
        assert_eq!(b.take(limited.clone(), now), Take::Allowed);
        assert_eq!(b.take(limited.clone(), now), Take::Limited);
        for n in 0..100_100u32 {
            let team = format!("b{}", n % 11);
            assert_eq!(b.take(bucket(&team, n, 2), now), Take::Allowed);
        }
        assert_eq!(b.map.len(), 100_000);
        assert_eq!(b.take(limited, now), Take::Limited);
    }

    #[test]
    fn edge_security_untracked_requests_pass_and_are_counted() {
        let team = "edge-untracked-metric-team";
        let engine = Engine::default();
        let mut policy = string_rule(Action::Limit, Field::Path, Op::Prefix, "/");
        (policy.rules[0].rate, policy.rules[0].period) = (1, 3600);
        let policy = Compiled::new(&policy).unwrap();
        let target = RouteTarget::Worker(crate::route::WorkerRoute {
            tenant_id: team.into(),
            worker_id: "w".into(),
            ..Default::default()
        });
        let req = request("/");
        let check = |n: u32| {
            let ip = Some(IpAddr::V4(n.into()));
            engine.check(
                &policy,
                &target,
                Visitor::new(ip, None, None, "app.example.com", &req),
            )
        };
        let counted = || {
            crate::metrics::registry()
                .render()
                .lines()
                .filter(|l| {
                    l.starts_with("of_host_edge_rate_limit_untracked_total{") && l.contains(team)
                })
                .filter_map(|l| l.rsplit(' ').next()?.parse::<f64>().ok())
                .sum::<f64>()
        };
        for n in 0..10_000 {
            assert_eq!(check(n), None);
        }
        assert_eq!(counted(), 0.0);
        assert_eq!(check(10_000), None);
        assert_eq!(check(10_000), None);
        assert_eq!(counted(), 2.0);
        // Tracked addresses stay limited and are not counted.
        assert_eq!(check(0), Some(429));
        assert_eq!(counted(), 2.0);
        // Passing without a bucket is not a rule hit.
        assert_eq!(engine.drain().len(), 1);
    }

    #[test]
    fn edge_security_scope_and_geo() {
        let mut p:Policy=serde_json::from_value(serde_json::json!({"lists":{"office":["192.0.2.0/24"]},"rules":[{
 "id":"a","action":"block","resource":"app","port":"web","host":"example.com","rate":1,"period":1,"burst":1,"simulate":false,
 "groups":[[{"field":"list","name":"","op":"is","value":"office"},{"field":"asn","name":"","op":"is","value":"123"},{"field":"country","name":"","op":"not","value":"US"}]]}]})).unwrap();
        let t = RouteTarget::Container(crate::route::ContainerRoute {
            tenant_id: "t".into(),
            container_id: "app".into(),
            port_name: "web".into(),
        });
        let req = Request::new(axum::body::Body::empty());
        let engine = Engine::default();
        let check = |p: &Policy, country, host| {
            engine.check(
                &Compiled::new(p).unwrap(),
                &t,
                Visitor::new("192.0.2.5".parse().ok(), country, Some(123), host, &req),
            )
        };
        assert_eq!(check(&p, None, "example.com"), None);
        assert_eq!(check(&p, Some("CA"), "other.com"), None);
        assert_eq!(check(&p, Some("CA"), "example.com"), Some(403));
        p.rules[0].simulate = true;
        assert_eq!(check(&p, Some("CA"), "example.com"), None);
        assert_eq!(engine.drain().len(), 2);
        assert!(engine.drain().is_empty());
    }

    fn ip_policy(list: &[&str], inline: Option<&str>) -> Policy {
        let condition = match inline {
            Some(value) => serde_json::json!({
                "field": "ip", "name": "", "op": "is", "value": value
            }),
            None => serde_json::json!({
                "field": "list", "name": "", "op": "is", "value": "office"
            }),
        };
        serde_json::from_value(serde_json::json!({
            "lists": {"office": list},
            "rules": [{
                "id": "r", "action": "block", "resource": "", "port": "", "host": "",
                "rate": 1, "period": 60, "burst": 1, "simulate": false,
                "groups": [[condition]]
            }]
        }))
        .unwrap()
    }

    fn blocked(policy: &Policy, ip: &str) -> bool {
        let target = RouteTarget::Container(crate::route::ContainerRoute {
            tenant_id: "t".into(),
            container_id: "app".into(),
            port_name: "web".into(),
        });
        let req = Request::new(axum::body::Body::empty());
        Engine::default().check(
            &Compiled::new(policy).unwrap(),
            &target,
            Visitor::new(
                Some(ip.parse().unwrap()),
                None,
                None,
                "app.example.com",
                &req,
            ),
        ) == Some(403)
    }

    #[test]
    fn edge_security_matches_canonical_cidrs_and_rejects_invalid_ones() {
        let valid_inline = ip_policy(&[], Some("192.0.2.0/24"));
        assert!(blocked(&valid_inline, "192.0.2.5"));
        assert!(!blocked(&valid_inline, "192.0.3.5"));
        let valid_list = ip_policy(&["192.0.2.0/24"], None);
        assert!(blocked(&valid_list, "192.0.2.5"));
        let valid_v6_inline = ip_policy(&[], Some("2001:db8::/32"));
        assert!(blocked(&valid_v6_inline, "2001:db8::5"));
        let valid_v6_list = ip_policy(&["2001:db8::/32"], None);
        assert!(blocked(&valid_v6_list, "2001:db8::5"));
        for bad in [
            "192.0.2.5/24",
            "2001:db8::1/64",
            "2001:db8::/129",
            "::ffff:192.0.2.0/120",
            "::ffff:192.0.2.1",
        ] {
            assert!(
                Compiled::new(&ip_policy(&[bad], None)).is_err(),
                "list compiled {bad}"
            );
            assert!(
                Compiled::new(&ip_policy(&["192.0.2.0/24", bad], None)).is_err(),
                "mixed list compiled {bad}"
            );
            assert!(
                Compiled::new(&ip_policy(&[], Some(bad))).is_err(),
                "inline compiled {bad}"
            );
            let mut mixed = ip_policy(&[], Some("192.0.2.0/24"));
            let extra: Condition = serde_json::from_value(serde_json::json!({
                "field": "ip", "name": "", "op": "is", "value": bad
            }))
            .unwrap();
            mixed.rules[0].groups[0].push(extra);
            assert!(
                Compiled::new(&mixed).is_err(),
                "mixed inline compiled {bad}"
            );
        }
        let missing: Policy = serde_json::from_value(serde_json::json!({
            "lists": {},
            "rules": [{
                "id": "r", "action": "block", "resource": "", "port": "", "host": "",
                "rate": 1, "period": 60, "burst": 1, "simulate": false,
                "groups": [[{"field": "ip", "name": "", "op": "missing", "value": ""}]]
            }]
        }))
        .unwrap();
        assert!(Compiled::new(&missing).is_ok());
    }
}
