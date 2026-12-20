//! HTTP-only rules, evaluated before dispatch or cache access.
use crate::route::RouteTarget;
use axum::extract::Request;
use of_config::Cidr;
use snapshot_protocol::edge::{Action, Condition, Field, Op, Policy, Rule};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv6Addr},
    sync::Mutex,
    time::{Duration, Instant},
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
        for rule in &policy.rules {
            for group in &rule.groups {
                for condition in group {
                    if condition.field == Field::Ip && condition.op != Op::Missing {
                        let cidr = network(&condition.value).ok_or(CompileError)?;
                        inline.insert(condition.value.clone(), cidr);
                    }
                }
            }
        }
        Ok(Self {
            inline,
            policy: policy.clone(),
            nets,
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
        let text = |s: &str| match c.op {
            Op::Prefix => s.starts_with(value),
            Op::Contains => s.contains(value),
            _ => s == value,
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
            Field::Path => Some(text(self.req.uri().path())),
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
struct TeamBuckets {
    order: VecDeque<Key>,
    // Lower bound on the first time any tracked bucket can become fully
    // refilled. `None` means no finite refill time is known.
    idle_at: Option<Instant>,
}
#[derive(Default)]
struct Buckets {
    map: HashMap<Key, (Instant, f64)>,
    // Global and per-team bounds. Overflow prefers a refilled bucket from the
    // inserting team while it is over its own allocation, and otherwise
    // prefers a refilled bucket from the oldest team at the global bound,
    // falling back to the oldest bucket when none is idle.
    order: HashMap<String, TeamBuckets>,
    teams: VecDeque<String>,
}
type Key = (String, String, String, Option<IpAddr>, bool, u32, u32, u32);

// Canonicalize IPv4-mapped IPv6 addresses and mask IPv6 to its /64 prefix so
// one host allocation cannot obtain fresh buckets by rotating source addresses.
fn rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let prefix = u128::from(v6) & (u128::MAX << 64);
            IpAddr::V6(Ipv6Addr::from(prefix))
        }
    }
}

impl Buckets {
    fn full_at(key: &Key, (last, tokens): (Instant, f64)) -> Option<Instant> {
        let (_, _, _, _, _, rate, period, burst) = *key;
        let missing = burst as f64 - tokens;
        let deadline = if missing <= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(missing * period as f64 / rate as f64)
        };
        last.checked_add(deadline)
    }
    fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
        match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }
    fn evict_from_team(&mut self, team: &str, now: Instant) -> bool {
        let Some(entry) = self.order.get_mut(team) else {
            return false;
        };
        let mut evicted = None;
        if entry.idle_at.is_some_and(|at| now >= at) {
            let mut next_deadline = None;
            let mut idle = None;
            for (index, key) in entry.order.iter().enumerate() {
                let deadline = self
                    .map
                    .get(key)
                    .and_then(|state| Self::full_at(key, *state));
                match deadline {
                    Some(at) if at <= now => {
                        idle = Some(index);
                        break;
                    }
                    Some(at) => next_deadline = Self::earliest(next_deadline, Some(at)),
                    None => {}
                }
            }
            if let Some(index) = idle {
                evicted = entry.order.remove(index);
            } else {
                entry.idle_at = next_deadline;
            }
        }
        if evicted.is_none() {
            evicted = entry.order.pop_front();
        }
        let empty = entry.order.is_empty();
        if empty {
            self.order.remove(team);
        }
        if let Some(key) = evicted {
            self.map.remove(&key);
        }
        empty
    }
    fn take(&mut self, mut key: Key, now: Instant) -> bool {
        key.3 = key.3.map(rate_limit_ip);
        let (_, _, _, _, _, rate, period, burst) = key;
        if let Some((last, tokens)) = self.map.get_mut(&key) {
            *tokens = (*tokens
                + now.saturating_duration_since(*last).as_secs_f64() * rate as f64 / period as f64)
                .min(burst as f64);
            *last = now;
            let allowed = *tokens >= 1.0;
            if allowed {
                *tokens -= 1.0;
            }
            let state = (*last, *tokens);
            let deadline = Self::full_at(&key, state);
            if let Some(entry) = self.order.get_mut(&key.0) {
                entry.idle_at = Self::earliest(entry.idle_at, deadline);
            }
            return allowed;
        }
        let team = key.0.clone();
        let at_team_limit = self
            .order
            .get(&team)
            .is_some_and(|entry| entry.order.len() >= 10_000);
        if at_team_limit {
            self.evict_from_team(&team, now);
        } else if self.map.len() >= 100_000 {
            while let Some(first) = self.teams.pop_front() {
                let Some(entry) = self.order.get(&first) else {
                    continue;
                };
                if entry.order.is_empty() {
                    self.order.remove(&first);
                    continue;
                }
                if !self.evict_from_team(&first, now) {
                    self.teams.push_back(first);
                }
                break;
            }
        }
        let allowed = burst >= 1;
        let tokens = if allowed { burst as f64 - 1.0 } else { 0.0 };
        let state = (now, tokens);
        let deadline = Self::full_at(&key, state);
        let entry = self.order.entry(team.clone()).or_insert_with(|| {
            self.teams.push_back(team.clone());
            TeamBuckets::default()
        });
        entry.order.push_back(key.clone());
        entry.idle_at = Self::earliest(entry.idle_at, deadline);
        self.map.insert(key, state);
        allowed
    }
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
                Visitor {
                    req: &req,
                    ip: Some(ip.parse().unwrap()),
                    country: None,
                    asn: None,
                    host: "app.example.com",
                },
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

    #[test]
    fn edge_security_evicts_refilled_buckets_before_depleted_ones() {
        let mut b = Buckets::default();
        let start = Instant::now();
        let later = start + Duration::from_secs(120);
        let key = |octet: u32| -> Key {
            (
                "t".into(),
                "app".into(),
                "r".into(),
                Some(IpAddr::V4(octet.into())),
                false,
                1,
                60,
                1,
            )
        };
        let victim = key(1);
        let idle = key(2);
        assert!(b.take(victim.clone(), start));
        assert!(b.take(idle, start));
        for n in 3..10001 {
            assert!(b.take(key(n), start));
        }
        assert_eq!(b.map.len(), 10_000);
        // Refill and immediately deplete the victim so it is active at
        // `later`; the other buckets stay idle and are safe to recycle.
        assert!(b.take(victim.clone(), later));
        assert!(!b.take(victim.clone(), later));
        for n in 20_000..20_100 {
            assert!(b.take(key(n), later));
        }
        assert!(b.map.contains_key(&victim));
        assert!(!b.take(victim.clone(), later));
        assert_eq!(b.map.len(), 10_000);
    }

    #[test]
    fn edge_security_eviction_finds_idle_buckets_behind_active_ones() {
        let mut b = Buckets::default();
        let start = Instant::now();
        let later = start + Duration::from_secs(120);
        let key = |octet: u32, period: u32| -> Key {
            (
                "t".into(),
                "app".into(),
                "r".into(),
                Some(IpAddr::V4(octet.into())),
                false,
                1,
                period,
                1,
            )
        };
        let victim = key(1, 3600);
        assert!(b.take(victim.clone(), start));
        for n in 2..10_000 {
            assert!(b.take(key(n, 3600), start));
        }
        let idle = key(10_000, 60);
        assert!(b.take(idle.clone(), start));
        assert_eq!(b.map.len(), 10_000);
        assert!(!b.take(victim.clone(), later));
        let replacement = key(20_000, 3600);
        assert!(b.take(replacement.clone(), later));
        assert!(b.map.contains_key(&victim));
        assert!(b.map.contains_key(&replacement));
        assert!(!b.map.contains_key(&idle));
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
                    1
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
