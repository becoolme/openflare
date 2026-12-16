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
    pub simulate: bool,
    pub rate: u32,
    pub period: u32,
    pub burst: u32,
    pub groups: Vec<Vec<Condition>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    Block,
    Log,
    Limit,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Field {
    Ip,
    List,
    Country,
    Asn,
    Host,
    Path,
    Method,
    Agent,
    Header,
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
    addr.parse::<std::net::IpAddr>().is_ok_and(|ip| {
        prefix.is_none_or(|bits| {
            bits.len() <= 3
                && bits.bytes().all(|b| b.is_ascii_digit())
                && bits
                    .parse::<u8>()
                    .is_ok_and(|n| n <= if ip.is_ipv4() { 32 } else { 128 })
        })
    })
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
            && self.rules.iter().all(|r| {
                identifier(&r.id)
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
}
