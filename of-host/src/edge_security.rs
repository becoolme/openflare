//! HTTP-only rules, evaluated before dispatch or cache access.
use crate::route::RouteTarget;
use axum::extract::Request;
use of_config::Cidr;
use snapshot_protocol::edge::{Action, Condition, Field, Op, Policy, Rule};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::Mutex,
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
    // Path condition values in the form `normalized_path` produces, keyed
    // by the value as written in the rule.
    paths: HashMap<String, String>,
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
        for rule in &policy.rules {
            for group in &rule.groups {
                for condition in group {
                    if condition.field == Field::Ip && condition.op != Op::Missing {
                        let cidr = network(&condition.value).ok_or(CompileError)?;
                        inline.insert(condition.value.clone(), cidr);
                    }
                    if condition.field == Field::Path {
                        paths.insert(condition.value.clone(), normalized_value(&condition.value));
                    }
                }
            }
        }
        Ok(Self {
            inline,
            policy: policy.clone(),
            nets,
            paths,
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

// Path conditions compare the path the way the asset router
// (`facade/router-core.ts`) and URL-parsing worker code resolve it, so
// equivalent spellings of one path match the same rules:
//
// 1. `\` is a path separator, and `.`/`..` segments (including their
//    percent-encoded `%2e` forms) are removed, as WHATWG URL parsing does
//    for `new URL(request.url).pathname`.
// 2. Each segment is percent-decoded like `decodeURIComponent`; a
//    malformed escape or non-UTF-8 result keeps the segment as written
//    (`of_provider::assets::decode_segment`, shared with asset routing).
// 3. Repeated slashes collapse to one, as the router does after decoding.
fn normalized_path(raw: &str) -> String {
    let Some(rest) = raw.strip_prefix('/') else {
        // Only the asterisk form (`OPTIONS *`) has no leading slash.
        return raw.to_string();
    };
    let rest = rest.replace('\\', "/");
    let parts: Vec<&str> = rest.split('/').collect();
    let mut kept: Vec<&str> = Vec::with_capacity(parts.len());
    for (i, part) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        if is_double_dot(part) {
            kept.pop();
            if last {
                kept.push("");
            }
        } else if is_single_dot(part) {
            if last {
                kept.push("");
            }
        } else {
            kept.push(part);
        }
    }
    let mut out = String::with_capacity(raw.len());
    for part in kept {
        out.push('/');
        out.push_str(&of_provider::assets::decode_segment(part));
    }
    if out.is_empty() {
        out.push('/');
    }
    collapse_slashes(out)
}
// A rule value gets the same separator, decoding and slash treatment as
// the request path. It is left otherwise as written, because `contains`
// values are fragments rather than whole paths.
fn normalized_value(raw: &str) -> String {
    let raw = raw.replace('\\', "/");
    let decoded: Vec<String> = raw
        .split('/')
        .map(of_provider::assets::decode_segment)
        .collect();
    collapse_slashes(decoded.join("/"))
}
fn collapse_slashes(mut s: String) -> String {
    while s.contains("//") {
        s = s.replace("//", "/");
    }
    s
}
fn is_single_dot(s: &str) -> bool {
    s == "." || s.eq_ignore_ascii_case("%2e")
}
fn is_double_dot(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        ".." | ".%2e" | "%2e." | "%2e%2e"
    )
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

pub struct Visitor<'a> {
    pub ip: Option<IpAddr>,
    pub country: Option<&'a str>,
    pub asn: Option<u32>,
    pub host: &'a str,
    pub req: &'a Request,
}
impl Visitor<'_> {
    fn matches(&self, c: &Condition, policy: &Compiled) -> bool {
        let value = c.value.as_str();
        let compare = |s: &str, value: &str| match c.op {
            Op::Prefix => s.starts_with(value),
            Op::Contains => s.contains(value),
            _ => s == value,
        };
        let text = |s: &str| compare(s, value);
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
            Field::Path => Some(compare(
                &normalized_path(self.req.uri().path()),
                policy.paths.get(value).map_or(value, String::as_str),
            )),
            Field::Query => self.req.uri().query().map(text),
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
impl Buckets {
    fn take(&mut self, key: Key, now: Instant) -> bool {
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
            // would hand its key a fresh burst before its penalty ends,
            // so the new key is refused instead: it gets a bucket once a
            // cooldown ends or an idle bucket can be recycled. The table
            // stays within its bounds either way.
            if !room {
                return false;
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
            return false;
        }
        *tokens -= 1.0;
        true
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
#[derive(Default)]
pub struct Engine {
    buckets: Mutex<Buckets>,
    events: Mutex<Vec<serde_json::Value>>,
}
impl Engine {
    pub fn drain(&self) -> Vec<serde_json::Value> {
        std::mem::take(&mut *self.events.lock().unwrap())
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
                if limit
                    && self.buckets.lock().unwrap().take(
                        (
                            team.into(),
                            resource.into(),
                            r.id.clone(),
                            v.ip,
                            r.simulate,
                            r.rate,
                            r.period,
                            r.burst,
                        ),
                        Instant::now(),
                    )
                {
                    continue;
                }
                let mut events = self.events.lock().unwrap();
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
        assert!(b.take(k.clone(), now));
        assert!(!b.take(k.clone(), now));
        assert!(b.take(k.clone(), now + std::time::Duration::from_secs(1)));
        k.1 = "other".into();
        assert!(b.take(k, now));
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
        let visitor = Visitor {
            req: &req,
            ip: None,
            country: None,
            asn: None,
            host: "www.example.org",
        };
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
            Visitor {
                req: &req,
                ip: None,
                country: None,
                asn: None,
                host,
            }
            .matches(&condition, &policy)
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
    fn edge_security_team_pressure_preserves_other_buckets() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let other: Key = (
            "other".into(),
            "w".into(),
            "r".into(),
            None,
            false,
            1,
            60,
            1,
        );
        assert!(b.take(other.clone(), now));
        for n in 0..10002 {
            assert!(b.take(
                (
                    "busy".into(),
                    "w".into(),
                    "r".into(),
                    Some(IpAddr::V4(n.into())),
                    false,
                    1,
                    60,
                    2
                ),
                now
            ));
        }
        assert_eq!(b.map.len(), 10001);
        assert!(!b.take(other, now));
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
                Visitor {
                    req: &req,
                    ip: "192.0.2.5".parse().ok(),
                    host,
                    country,
                    asn: Some(123),
                },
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
    fn edge_security_team_eviction_keeps_cooling_buckets() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let limited = bucket("t", u32::MAX, 1);
        assert!(b.take(limited.clone(), now));
        assert!(!b.take(limited.clone(), now));
        // Idle-enough buckets (one token left) fill the team's allocation
        // and keep recycling each other; the cooling bucket stays.
        for n in 0..10_050 {
            assert!(b.take(bucket("t", n, 2), now));
        }
        assert!(b.map.len() <= 10_000);
        assert!(!b.take(limited, now));
    }

    #[test]
    fn edge_security_team_of_cooling_buckets_refuses_new_keys() {
        let mut b = Buckets::default();
        let now = Instant::now();
        for n in 0..10_000 {
            assert!(b.take(bucket("t", n, 1), now));
        }
        // No bucket can be recycled without ending a cooldown early, so
        // the new key is refused and the table does not grow.
        assert!(!b.take(bucket("t", 10_000, 1), now));
        assert_eq!(b.map.len(), 10_000);
        // Once cooldowns end, buckets are recycled again.
        let later = now + std::time::Duration::from_secs(60);
        assert!(b.take(bucket("t", 10_000, 1), later));
        assert_eq!(b.map.len(), 10_000);
    }

    #[test]
    fn edge_security_global_eviction_keeps_cooling_buckets() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let limited = bucket("a", u32::MAX, 1);
        assert!(b.take(limited.clone(), now));
        assert!(!b.take(limited.clone(), now));
        for n in 0..100_100u32 {
            let team = format!("b{}", n % 11);
            assert!(b.take(bucket(&team, n, 2), now));
        }
        assert!(b.map.len() <= 100_000);
        assert!(!b.take(limited, now));
    }

    #[test]
    fn edge_security_path_rules_match_the_normalized_path() {
        let policy = |op: &str, value: &str| {
            Compiled::new(
                &serde_json::from_value(serde_json::json!({
                    "lists": {},
                    "rules": [{
                        "id": "r", "action": "block", "resource": "", "port": "", "host": "",
                        "rate": 1, "period": 60, "burst": 1, "simulate": false,
                        "groups": [[{"field": "path", "name": "", "op": op, "value": value}]]
                    }]
                }))
                .unwrap(),
            )
            .unwrap()
        };
        let blocked = |p: &Compiled, path: &str| {
            let req = Request::builder()
                .uri(path)
                .body(axum::body::Body::empty())
                .unwrap();
            let target = RouteTarget::Container(crate::route::ContainerRoute {
                tenant_id: "t".into(),
                container_id: "app".into(),
                port_name: "web".into(),
            });
            Engine::default().check(
                p,
                &target,
                Visitor {
                    req: &req,
                    ip: None,
                    country: None,
                    asn: None,
                    host: "app.example.com",
                },
            ) == Some(403)
        };
        let is = policy("is", "/admin");
        let prefix = policy("prefix", "/admin/");
        let not = policy("not", "/admin");
        for path in [
            "/admin",
            "/%61dmin",
            "/%61%64%6D%69%6E",
            "//admin",
            "/./admin",
            "/x/../admin",
            "/x/%2e%2E/admin",
            "/%2e/admin",
            "/../admin",
            "/x/.%2e/admin",
        ] {
            assert!(blocked(&is, path), "is {path:?}");
            assert!(!blocked(&not, path), "not {path:?}");
            let nested = format!("{path}/panel");
            assert!(blocked(&prefix, &nested), "prefix {nested:?}");
            let doubled = format!("{path}//panel");
            assert!(blocked(&prefix, &doubled), "prefix {doubled:?}");
        }
        for path in [
            "/administrator",
            "/ADMIN",
            "/x/admin",
            "/admin%zz",
            "/admin/..",
        ] {
            assert!(!blocked(&is, path), "is {path:?}");
            assert!(blocked(&not, path), "not {path:?}");
        }
        // Rule values are decoded the same way, so an encoded value keeps
        // matching both spellings of its path.
        let encoded = policy("is", "/caf%C3%A9");
        assert!(blocked(&encoded, "/caf%c3%a9"));
        assert!(blocked(&encoded, "/caf%C3%A9"));
        let contains = policy("contains", "%2Fsecret");
        assert!(blocked(&contains, "/a/secret"));
        assert!(blocked(&contains, "/a%2Fsecret"));
    }

    #[test]
    fn edge_security_normalized_path_matches_router_resolution() {
        // Expected values are what `new URL(url).pathname` followed by
        // `normalizePath` in `facade/router-core.ts` resolves.
        for (raw, want) in [
            ("/", "/"),
            ("//", "/"),
            ("/a/", "/a/"),
            ("/a//b///c", "/a/b/c"),
            ("/a/./b", "/a/b"),
            ("/a/b/..", "/a/"),
            ("/a/b/.", "/a/b/"),
            ("/..", "/"),
            ("/a/%2E%2e/b", "/b"),
            ("/a%2Fb", "/a/b"),
            ("/%2F%2Fevil", "/evil"),
            ("/a%20b", "/a b"),
            ("/a%zzb/%41", "/a%zzb/A"),
            ("/%ff", "/%ff"),
            ("/a%2f..", "/a/.."),
            ("/a\\b", "/a/b"),
            ("/x\\..\\admin", "/admin"),
        ] {
            assert_eq!(normalized_path(raw), want, "{raw:?}");
        }
        assert_eq!(normalized_path("*"), "*");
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
            Visitor {
                req: &req,
                ip: Some(ip.parse().unwrap()),
                country: None,
                asn: None,
                host: "app.example.com",
            },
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
