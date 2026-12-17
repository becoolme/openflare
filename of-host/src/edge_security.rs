//! HTTP-only rules, evaluated before dispatch or cache access.
use crate::route::RouteTarget;
use axum::extract::Request;
use of_config::Cidr;
use sha2::{Digest, Sha256};
use snapshot_protocol::edge::CountBy;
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
        f.write_str("invalid edge security policy")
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
        if !policy.valid() {
            return Err(CompileError);
        }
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
        let mut policy = policy.clone();
        // Stable ordering preserves the v1 firewall-before-limits contract.
        policy.rules.sort_by_key(Rule::order);
        Ok(Self {
            inline,
            policy,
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
    pub identity: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub country: Option<&'a str>,
    pub asn: Option<u32>,
    pub host: &'a str,
    pub req: &'a Request,
}
impl Visitor<'_> {
    fn dimension(&self, rule: &Rule) -> Dimension {
        let by = rule.count_by.unwrap_or_default();
        let mut ip = self.ip;
        let hash = match by {
            CountBy::Ip => None,
            CountBy::Identity => self.identity.map(|value| {
                ip = None;
                Sha256::digest(value.as_bytes()).into()
            }),
            _ => {
                let mut digest = Sha256::new();
                if matches!(by, CountBy::IpHost | CountBy::IpHostPath) {
                    digest.update(self.host.as_bytes());
                }
                digest.update([0]);
                if matches!(by, CountBy::IpPath | CountBy::IpHostPath) {
                    digest.update(self.req.uri().path().as_bytes());
                }
                Some(digest.finalize().into())
            }
        };
        Dimension {
            by,
            ip,
            hash,
            cooldown: rule.mitigation_seconds.unwrap_or_default(),
        }
    }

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
struct Buckets {
    map: HashMap<Key, (Instant, f64, Option<Instant>)>,
    // Global and per-team bounds. Overflow only recycles the inserting
    // team's oldest bucket while it is over its own allocation.
    order: HashMap<String, VecDeque<Key>>,
    teams: VecDeque<String>,
}
#[derive(Clone, Copy, Default, Debug, Hash, Eq, PartialEq)]
struct Dimension {
    by: CountBy,
    ip: Option<IpAddr>,
    hash: Option<[u8; 32]>,
    cooldown: u32,
}
type Key = (String, String, String, Dimension, bool, u32, u32, u32);
impl Buckets {
    fn take(&mut self, key: Key, now: Instant) -> bool {
        let (_, _, _, dimension, _, rate, period, burst) = key;
        if !self.map.contains_key(&key) {
            let team = &key.0;
            if self.order.get(team).is_some_and(|q| q.len() >= 10_000) {
                if let Some(old) = self.order.get_mut(team).and_then(VecDeque::pop_front) {
                    self.map.remove(&old);
                }
            } else if self.map.len() >= 100_000 {
                if let Some(first) = self.teams.pop_front() {
                    if let Some(q) = self.order.get_mut(&first) {
                        if let Some(old) = q.pop_front() {
                            self.map.remove(&old);
                        }
                        if q.is_empty() {
                            self.order.remove(&first);
                        } else {
                            self.teams.push_back(first);
                        }
                    }
                }
            }
            self.order
                .entry(team.clone())
                .or_insert_with(|| {
                    self.teams.push_back(team.clone());
                    VecDeque::new()
                })
                .push_back(key.clone());
        }
        let (last, tokens, blocked_until) =
            self.map.entry(key).or_insert((now, burst as f64, None));
        if let Some(until) = *blocked_until {
            if now < until {
                return false;
            }
            // The configured penalty is fixed. Traffic during it cannot extend it.
            *blocked_until = None;
            *tokens = burst as f64;
            *last = now;
        }
        *tokens = (*tokens
            + now.saturating_duration_since(*last).as_secs_f64() * rate as f64 / period as f64)
            .min(burst as f64);
        *last = now;
        if *tokens < 1.0 {
            if dimension.cooldown > 0 {
                *blocked_until =
                    now.checked_add(std::time::Duration::from_secs(dimension.cooldown.into()));
            }
            return false;
        }
        *tokens -= 1.0;
        true
    }
}
#[derive(Default)]
struct Observations {
    samples: Vec<serde_json::Value>,
    totals: HashMap<Series, i32>,
}
#[derive(Hash, PartialEq, Eq)]
struct Series {
    team: String,
    resource: String,
    host: String,
    rule: String,
    action: Action,
    simulate: bool,
    country: Option<String>,
    asn: Option<u32>,
    minute: u64,
}
impl Series {
    fn event(&self, time: u64) -> serde_json::Value {
        serde_json::json!({"team":self.team,"resource":self.resource,"host":self.host,"rule":self.rule,
           "action":self.action,"simulate":self.simulate,"country":self.country,"asn":self.asn,"time":time})
    }
}
#[derive(Default)]
pub struct Engine {
    buckets: Mutex<Buckets>,
    events: Mutex<Observations>,
}
impl Engine {
    pub fn drain(&self) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
        let observations = std::mem::take(&mut *self.events.lock().unwrap());
        let totals = observations
            .totals
            .into_iter()
            .map(|(key, count)| {
                let mut event = key.event(key.minute * 60000);
                event["count"] = count.into();
                event
            })
            .collect();
        (observations.samples, totals)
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
        let mut skipped = std::collections::HashSet::new();
        for r in &p.policy.rules {
            if skipped.contains(&r.id) || !applies(r, resource, port, v.host) {
                continue;
            }
            let limit = r.action == Action::Limit;
            if !r.groups.is_empty() && !r.groups.iter().any(|g| g.iter().all(|c| v.matches(c, p))) {
                continue;
            }
            if limit {
                // Hash paths and identities outside the shared bucket lock.
                let key = (
                    team.into(),
                    resource.into(),
                    r.id.clone(),
                    v.dimension(r),
                    r.simulate,
                    r.rate,
                    r.period,
                    r.burst,
                );
                if self.buckets.lock().unwrap().take(key, Instant::now()) {
                    continue;
                }
            }
            let time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let series = Series {
                team: team.into(),
                resource: resource.into(),
                host: v.host.into(),
                rule: r.id.clone(),
                action: r.action,
                simulate: r.simulate,
                country: v.country.map(str::to_owned),
                asn: v.asn,
                minute: time / 60000,
            };
            {
                let mut events = self.events.lock().unwrap();
                if events.samples.len() < 512 {
                    events.samples.push(series.event(time));
                }
                // Keep counting known series after the distinct-series cap.
                // Stay within the signed 32-bit wire bound even on stalled collection.
                if let Some(count) = events.totals.get_mut(&series) {
                    *count = count.saturating_add(1);
                } else if events.totals.len() < 2048 {
                    events.totals.insert(series, 1);
                }
            }
            if r.simulate {
                continue;
            }
            match r.action {
                Action::Log => {}
                Action::Skip => skipped.extend(r.skip_rules.iter()),
                Action::Limit => return Some(429),
                Action::Block => return Some(403),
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
            Dimension::default(),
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
            identity: None,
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
                identity: None,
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
            Dimension::default(),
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
                    Dimension {
                        ip: Some(IpAddr::V4(n.into())),
                        ..Default::default()
                    },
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
 "id":"a","action":"block","resource":"app","port":"","host":"example.com","rate":1,"period":1,"burst":1,"simulate":false,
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
                    identity: None,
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
        assert_eq!(engine.drain().0.len(), 2);
        assert!(engine.drain().0.is_empty());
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
            "lists": if list.is_empty(){serde_json::json!({})}else{serde_json::json!({"office": list})},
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
                identity: None,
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

    fn test_policy(action: &str) -> Policy {
        serde_json::from_value(serde_json::json!({"lists":{},"rules":[{"id":"base","resource":"app","host":"","port":"","rate":1,"period":60,"burst":1,"groups":[],"simulate":false,"action":action}]})).unwrap()
    }
    fn hit(
        engine: &Engine,
        p: &Policy,
        host: &str,
        path: &str,
        identity: Option<&str>,
    ) -> Option<u16> {
        let target = RouteTarget::Container(crate::route::ContainerRoute {
            tenant_id: "t".into(),
            container_id: "app".into(),
            port_name: "web".into(),
        });
        let mut req = Request::new(axum::body::Body::empty());
        *req.uri_mut() = path.parse().unwrap();
        engine.check(
            &Compiled::new(p).unwrap(),
            &target,
            Visitor {
                identity,
                ip: "192.0.2.1".parse().ok(),
                country: None,
                asn: None,
                host,
                req: &req,
            },
        )
    }
    #[test]
    fn dimensions_ignore_queries_and_fall_back_to_ip() {
        for (by, other_host, other_path) in [
            (CountBy::Ip, Some(429), Some(429)),
            (CountBy::IpHost, None, Some(429)),
            (CountBy::IpPath, Some(429), None),
            (CountBy::IpHostPath, None, None),
        ] {
            let mut p = test_policy("limit");
            p.rules[0].count_by = Some(by);
            let e = Engine::default();
            assert_eq!(hit(&e, &p, "a", "/one", None), None);
            assert_eq!(hit(&e, &p, "a", "/one?q=2", None), Some(429));
            assert_eq!(hit(&e, &p, "b", "/one", None), other_host);
            assert_eq!(hit(&e, &p, "a", "/two", None), other_path);
        }
        let mut p = test_policy("limit");
        p.rules[0].count_by = Some(CountBy::Identity);
        let e = Engine::default();
        for who in [Some("alice"), Some("bob"), None] {
            assert_eq!(hit(&e, &p, "a", "/", who), None);
            assert_eq!(hit(&e, &p, "b", "/other", who), Some(429));
        }
        assert!(!format!("{:?}", e.drain()).contains("alice"));
    }
    #[test]
    fn fixed_cooldown_does_not_slide() {
        let key: Key = (
            "t".into(),
            "app".into(),
            "r".into(),
            Dimension {
                cooldown: 10,
                ..Default::default()
            },
            false,
            100,
            1,
            1,
        );
        let mut buckets = Buckets::default();
        let start = Instant::now();
        for (seconds, accepted) in [(0, true), (0, false), (1, false), (9, false), (10, true)] {
            assert_eq!(
                buckets.take(key.clone(), start + std::time::Duration::from_secs(seconds)),
                accepted
            );
        }
    }
    #[test]
    fn skip_only_affects_selected_later_rules_when_enforced() {
        let mut p = test_policy("block");
        let skip = serde_json::json!({"id":"skip","resource":"app","action":"skip","skipRules":["base"],"priority":5,"host":"","port":"","rate":1,"period":60,"burst":1,"simulate":false,"groups":[[{"field":"path","name":"","op":"is","value":"/ok"}]]});
        p.rules.push(serde_json::from_value(skip).unwrap());
        let e = Engine::default();
        assert_eq!(hit(&e, &p, "a", "/ok", None), None);
        assert_eq!(hit(&e, &p, "a", "/other", None), Some(403));
        p.rules[1].simulate = true;
        assert_eq!(hit(&e, &p, "a", "/ok", None), Some(403));
        p.rules[1].simulate = false;
        p.rules[0].priority = Some(5);
        assert!(Compiled::new(&p).is_err());
        p.rules[0].priority = None;
        p.rules[1].resource.clear();
        assert!(Compiled::new(&p).is_err());
        p.rules[1].resource = "app".into();
        let mut limit = test_policy("limit").rules.remove(0);
        limit.id = "quota".into();
        limit.priority = Some(0);
        p.rules.push(limit);
        assert_eq!(hit(&e, &p, "a", "/ok", None), None);
        assert_eq!(hit(&e, &p, "a", "/ok", None), Some(429));
        p.rules[1].skip_rules.push("quota".into());
        assert_eq!(hit(&e, &p, "a", "/ok", None), None);
    }
    #[test]
    fn saturated_series_remains_reportable() {
        let engine = Engine::default();
        let p = test_policy("block");
        hit(&engine, &p, "a", "/", None);
        *engine
            .events
            .lock()
            .unwrap()
            .totals
            .values_mut()
            .next()
            .unwrap() = i32::MAX;
        hit(&engine, &p, "a", "/", None);
        let counts = engine.drain().1;
        assert!(counts.iter().any(|row| row["count"] == i32::MAX));
        assert!(counts
            .iter()
            .all(|row| row["count"].as_i64().unwrap() <= i32::MAX as i64));
    }
    #[test]
    fn aggregates_continue_when_samples_are_full() {
        let e = Engine::default();
        let p = test_policy("block");
        for _ in 0..600 {
            assert_eq!(hit(&e, &p, "a", "/", None), Some(403));
        }
        let (samples, counts) = e.drain();
        assert_eq!(samples.len(), 512);
        assert_eq!(
            counts
                .iter()
                .map(|x| x["count"].as_u64().unwrap())
                .sum::<u64>(),
            600
        );
        assert!(e.drain().1.is_empty());
    }
}
