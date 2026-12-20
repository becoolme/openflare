//! Signed HTTP policy. Absence preserves the original snapshot bytes.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub lists: BTreeMap<String, Vec<String>>,
    pub rules: Vec<Rule>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub resource: String,
    pub host: String,
    pub port: String,
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count_by: Option<CountBy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitigation_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip_rules: Vec<String>,
    pub simulate: bool,
    pub rate: u32,
    pub period: u32,
    pub burst: u32,
    pub groups: Vec<Vec<Condition>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    Block,
    Log,
    Limit,
    Skip,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Copy, Default, Hash)]
#[serde(rename_all = "camelCase")]
pub enum CountBy {
    #[default]
    Ip,
    IpHost,
    IpPath,
    IpHostPath,
    Identity,
}
impl Rule {
    pub fn order(&self) -> (bool, u16) {
        (self.action == Action::Limit, self.priority.unwrap_or(1000))
    }
    fn valid_options(&self, index: usize, rules: &[Rule]) -> bool {
        if self.priority.is_some_and(|v| v > 10000)
            || self.mitigation_seconds.is_some_and(|v| v > 86400)
            || (self.action != Action::Limit
                && (self.count_by.is_some() || self.mitigation_seconds.is_some()))
        {
            return false;
        }
        if self.action != Action::Skip {
            return self.skip_rules.is_empty();
        }
        // Exceptions are explicit, forward-only and cannot override inherited rules.
        let mut unique = std::collections::HashSet::new();
        !self.groups.is_empty()
            && (1..=100).contains(&self.skip_rules.len())
            && self.skip_rules.iter().all(|id| {
                unique.insert(id)
                    && rules.iter().enumerate().any(|(j, target)| {
                        target.id == *id
                            && target.action != Action::Skip
                            && self.resource == target.resource
                            && (self.order(), index) < (target.order(), j)
                    })
            })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Field {
    Ip,
    List,
    Country,
    Asn,
    /// Hostname. For `is` and `not`, a leading `*.` makes the value a
    /// wildcard that matches subdomains at any depth, but not the apex.
    /// `prefix` and `contains` compare the value literally.
    Host,
    /// Path after one percent-decoding pass, duplicate-slash collapsing,
    /// and dot-segment resolution. Where upstreams resolve a path
    /// differently, the condition holds if it holds for any resolution.
    /// Values are percent-decoded too. Malformed request encodings match
    /// every condition. A `skip` rule lifts other rules, so there the
    /// condition must hold for every resolution and malformed encodings
    /// match none.
    Path,
    Method,
    Agent,
    Header,
    /// Query after one percent-decoding pass, which values also get.
    /// Malformed request encodings match every condition, but none in a
    /// `skip` rule.
    Query,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Op {
    Is,
    Not,
    Prefix,
    Contains,
    Missing,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Condition {
    pub field: Field,
    pub op: Op,
    pub name: String,
    pub value: String,
}
fn valid_network(raw: &str) -> bool {
    let (addr, prefix) = raw
        .split_once('/')
        .map_or((raw, None), |(a, b)| (a, Some(b)));
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
        return false;
    };
    // Client IPs are canonicalized, so an IPv4-mapped IPv6 CIDR would
    // never match a canonical IPv4 client. Reject it instead of accepting
    // a rule that silently does nothing.
    if ip.to_canonical() != ip {
        return false;
    }
    let Some(bits) = prefix else {
        return true;
    };
    if bits.is_empty() || bits.len() > 3 || !bits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix) = bits.parse::<u8>() else {
        return false;
    };
    let width = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > width {
        return false;
    }
    let host_bits = u32::from(width - prefix);
    if host_bits == 0 {
        return true;
    }
    let value = match ip {
        std::net::IpAddr::V4(v) => u128::from(u32::from(v)),
        std::net::IpAddr::V6(v) => u128::from(v),
    };
    let mask = if host_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    value & mask == 0
}
fn identifier(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
impl Condition {
    fn valid(&self, p: &Policy) -> bool {
        use Field::*;
        let f = self.field;
        if self.name.encode_utf16().count() > 64
            || self.value.encode_utf16().count() > 256
            || (f == Header && !identifier(&self.name))
        {
            return false;
        }
        if self.op == Op::Missing {
            return matches!(f, Ip | Country | Asn | Agent | Header | Query);
        }
        if self.value.is_empty()
            || (matches!(f, Ip | List | Country | Asn) && !matches!(self.op, Op::Is | Op::Not))
        {
            return false;
        }
        match f {
            Ip => valid_network(&self.value),
            List => p.lists.contains_key(&self.value),
            Country => self.value.len() == 2 && self.value.bytes().all(|b| b.is_ascii_uppercase()),
            Asn => {
                self.value.len() <= 10
                    && self.value.bytes().all(|b| b.is_ascii_digit())
                    && self.value.parse::<u32>().is_ok()
            }
            _ => true,
        }
    }
}
impl Policy {
    pub fn valid(&self) -> bool {
        let mut seen = std::collections::HashSet::new();
        self.rules.len() <= 100
            && self.lists.len() <= 32
            && self.lists.iter().all(|(id, v)| {
                identifier(id) && (1..=512).contains(&v.len()) && v.iter().all(|s| valid_network(s))
            })
            && self.rules.iter().enumerate().all(|(i, r)| {
                r.valid_options(i, &self.rules)
                    && identifier(&r.id)
                    && seen.insert(&r.id)
                    && !self.lists.contains_key(&r.id)
                    && r.resource.len() <= 256
                    && r.host.len() <= 253
                    && r.port.len() <= 128
                    && (r.host.is_empty() || r.port.is_empty())
                    && (!r.resource.is_empty() || (r.host.is_empty() && r.port.is_empty()))
                    && (1..=1_000_000).contains(&r.rate)
                    && (1..=86400).contains(&r.period)
                    && (1..=1_000_000).contains(&r.burst)
                    && r.groups.len() <= 8
                    && r.groups
                        .iter()
                        .all(|g| (1..=8).contains(&g.len()) && g.iter().all(|c| c.valid(self)))
            })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_inconsistent_signed_policies() {
        let base:Policy=serde_json::from_value(serde_json::json!({
 "lists":{"a":["2001:db8::/32","192.0.2.1"]},
 "rules":[{"id":"test","resource":"app","host":"","port":"web","action":"limit","simulate":true,"rate":1,"burst":1,"period":60,
 "groups":[[{"field":"list","name":"","op":"is","value":"a"}]]}]
 })).unwrap();
        assert!(base.valid());
        let mut p = base.clone();
        p.rules.push(p.rules[0].clone());
        assert!(!p.valid());
        let mut p = base.clone();
        p.lists.clear();
        assert!(!p.valid());
        let mut p = base.clone();
        p.lists.get_mut("a").unwrap().push("192.0.2.1/33".into());
        assert!(!p.valid());
        let mut p = base.clone();
        p.rules[0].groups[0][0].op = Op::Contains;
        assert!(!p.valid());
        let mut p = base.clone();
        p.rules[0].period = 0;
        assert!(!p.valid());
        let mut p = base;
        p.rules[0].resource.clear();
        assert!(!p.valid());
    }

    #[test]
    fn host_wildcard_values_remain_valid_for_all_string_operators() {
        for op in ["is", "not", "prefix", "contains"] {
            let policy: Policy = serde_json::from_value(serde_json::json!({
                "lists": {},
                "rules": [{
                    "id": "test", "resource": "app", "host": "", "port": "web",
                    "action": "block", "simulate": true, "rate": 1, "burst": 1, "period": 60,
                    "groups": [[{"field": "host", "name": "", "op": op, "value": "*.example.org"}]]
                }]
            }))
            .unwrap();
            let condition = &policy.rules[0].groups[0][0];
            assert_eq!(
                serde_json::to_value(condition).unwrap()["op"],
                serde_json::json!(op),
                "host operator {op} did not round trip"
            );
            assert!(policy.valid(), "host operator {op} rejected");
        }
    }

    #[test]
    fn rejects_non_canonical_and_ipv4_mapped_networks() {
        let list_policy = |cidr: &str| -> Policy {
            serde_json::from_value(serde_json::json!({
                "lists": {"a": [cidr]},
                "rules": [{"id": "test", "resource": "app", "host": "", "port": "web", "action": "limit", "simulate": true, "rate": 1, "burst": 1, "period": 60,
                    "groups": [[{"field": "list", "name": "", "op": "is", "value": "a"}]]}]
            }))
            .unwrap()
        };
        let inline_policy = |cidr: &str| -> Policy {
            serde_json::from_value(serde_json::json!({
                "lists": {},
                "rules": [{"id": "test", "resource": "app", "host": "", "port": "web", "action": "limit", "simulate": true, "rate": 1, "burst": 1, "period": 60,
                    "groups": [[{"field": "ip", "name": "", "op": "is", "value": cidr}]]}]
            }))
            .unwrap()
        };
        for valid in ["192.0.2.0/24", "2001:db8::/32", "192.0.2.1", "2001:db8::1"] {
            assert!(list_policy(valid).valid(), "list rejected {valid}");
            assert!(inline_policy(valid).valid(), "inline rejected {valid}");
        }
        for bad in [
            "192.0.2.5/24",
            "2001:db8::1/64",
            "2001:db8::/129",
            "::ffff:192.0.2.0/120",
            "::ffff:192.0.2.1",
        ] {
            assert!(!list_policy(bad).valid(), "list accepted {bad}");
            assert!(!inline_policy(bad).valid(), "inline accepted {bad}");
        }
    }
}
