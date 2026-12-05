//! Project-network DNS (containers-unified-design §5.3), packet side.
//!
//! Pure functions: parse one query, decide, build the reply. Socket handling
//! and upstream forwarding live in [`crate::server`].
//!
//! - `<name>.internal`: a container on this network → its addresses; any
//!   other label → the gateway address (a Worker candidate — whether a Worker
//!   by that name is on this network is enforced by vrt-host's per-network
//!   ingress, which 404s anything else).
//! - `<name>` (short): a container on this network → its addresses
//!   (compose-style `redis:6379`); otherwise it is an ordinary name.
//! - Everything else is forwarded upstream — unless the network has no
//!   egress, where forwarding would be a DNS exfiltration channel; those
//!   names get NXDOMAIN.

use std::net::Ipv4Addr;

use crate::map::{valid_dns_label, EgressMode, NetworkView};

pub const TYPE_A: u16 = 1;
pub const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;
/// Short: names follow deployments.
pub const TTL: u32 = 5;
pub const INTERNAL_SUFFIX: &str = ".internal";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    /// Recursion desired (echoed back).
    pub rd: bool,
    /// Lowercased, no trailing dot.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Byte length of header + question (the question is echoed verbatim).
    question_end: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Not even a header: drop silently.
    Garbage,
    /// A header we can answer with an error code.
    Reject { id: u16, rcode: u8 },
}

pub fn parse_query(packet: &[u8]) -> Result<Query, ParseError> {
    if packet.len() < 12 {
        return Err(ParseError::Garbage);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = packet[2];
    if flags & 0x80 != 0 {
        // A response: never answer it (reflection loops).
        return Err(ParseError::Garbage);
    }
    let opcode = (flags >> 3) & 0x0f;
    if opcode != 0 {
        return Err(ParseError::Reject {
            id,
            rcode: RCODE_NOTIMP,
        });
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let formerr = ParseError::Reject { id, rcode: 1 };
    if qdcount != 1 {
        return Err(formerr);
    }
    let mut pos = 12;
    let mut labels: Vec<String> = Vec::new();
    let mut total = 0usize;
    loop {
        let len = *packet.get(pos).ok_or(ParseError::Reject { id, rcode: 1 })? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // Queries carry no compression pointers.
        if len & 0xc0 != 0 || len > 63 {
            return Err(ParseError::Reject { id, rcode: 1 });
        }
        let label = packet
            .get(pos..pos + len)
            .ok_or(ParseError::Reject { id, rcode: 1 })?;
        total += len + 1;
        if total > 255 {
            return Err(ParseError::Reject { id, rcode: 1 });
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += len;
    }
    let tail = packet
        .get(pos..pos + 4)
        .ok_or(ParseError::Reject { id, rcode: 1 })?;
    Ok(Query {
        id,
        rd: flags & 0x01 != 0,
        name: labels.join("."),
        qtype: u16::from_be_bytes([tail[0], tail[1]]),
        qclass: u16::from_be_bytes([tail[2], tail[3]]),
        question_end: pos + 4,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Authoritative answer (possibly empty = NODATA).
    Answer(Vec<Ipv4Addr>),
    NxDomain,
    Refused,
    Forward,
}

pub fn decide(net: &NetworkView, query: &Query) -> Decision {
    if query.qclass != CLASS_IN {
        return Decision::Refused;
    }
    let wants_a = matches!(query.qtype, TYPE_A | TYPE_ANY);
    let answer = |ips: &[Ipv4Addr]| Decision::Answer(if wants_a { ips.to_vec() } else { vec![] });
    if query.name == "internal" {
        return Decision::Answer(vec![]);
    }
    if let Some(label) = query.name.strip_suffix(INTERNAL_SUFFIX) {
        if !valid_dns_label(label) {
            return Decision::NxDomain;
        }
        return match net.names.get(label) {
            Some(ips) => answer(ips),
            None => answer(&[net.gateway]),
        };
    }
    if let Some(ips) = net.names.get(query.name.as_str()) {
        return answer(ips);
    }
    match net.egress {
        EgressMode::Internet => Decision::Forward,
        EgressMode::None => Decision::NxDomain,
    }
}

fn header(id: u16, rd: bool, aa: bool, rcode: u8, qd: u16, an: u16) -> [u8; 12] {
    let mut h = [0u8; 12];
    h[0..2].copy_from_slice(&id.to_be_bytes());
    h[2] = 0x80 | if aa { 0x04 } else { 0 } | u8::from(rd);
    // RA: we do resolve (by forwarding) when the network allows it.
    h[3] = 0x80 | (rcode & 0x0f);
    h[4..6].copy_from_slice(&qd.to_be_bytes());
    h[6..8].copy_from_slice(&an.to_be_bytes());
    h
}

/// Reply to a parsed query. `Forward` is the caller's job; here it maps to
/// SERVFAIL (no upstream available).
pub fn reply(packet: &[u8], query: &Query, decision: &Decision) -> Vec<u8> {
    let (rcode, aa, ips): (u8, bool, &[Ipv4Addr]) = match decision {
        Decision::Answer(ips) => (0, true, ips),
        Decision::NxDomain => (RCODE_NXDOMAIN, true, &[]),
        Decision::Refused => (RCODE_REFUSED, false, &[]),
        Decision::Forward => (RCODE_SERVFAIL, false, &[]),
    };
    let mut out = Vec::with_capacity(query.question_end + ips.len() * 16);
    out.extend_from_slice(&header(query.id, query.rd, aa, rcode, 1, ips.len() as u16));
    out.extend_from_slice(&packet[12..query.question_end]);
    for ip in ips {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&TTL.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

/// Header-only error reply (no question) for queries we could not parse.
pub fn error_reply(id: u16, rcode: u8) -> Vec<u8> {
    header(id, false, false, rcode, 0, 0).to_vec()
}

pub fn servfail(packet: &[u8], query: &Query) -> Vec<u8> {
    reply(packet, query, &Decision::Forward)
}

pub fn refused(id: u16) -> Vec<u8> {
    error_reply(id, RCODE_REFUSED)
}

pub fn servfail_id(id: u16) -> Vec<u8> {
    error_reply(id, RCODE_SERVFAIL)
}

/// Is `response` a reply to `query` (same id, QR set)?
pub fn matches_response(query: &Query, response: &[u8]) -> bool {
    response.len() >= 12
        && u16::from_be_bytes([response[0], response[1]]) == query.id
        && response[2] & 0x80 != 0
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::map::{tests::sample, Index};

    pub fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.').filter(|l| !l.is_empty()) {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&CLASS_IN.to_be_bytes());
        p
    }

    fn net() -> NetworkView {
        Index::build(&sample())
            .by_gateway
            .remove(&Ipv4Addr::new(10, 200, 0, 1))
            .unwrap()
    }

    fn decide_name(net: &NetworkView, name: &str, qtype: u16) -> Decision {
        decide(net, &parse_query(&query(name, qtype)).unwrap())
    }

    #[test]
    fn resolves_containers_workers_and_short_names() {
        let net = net();
        let api = Decision::Answer(vec![Ipv4Addr::new(10, 200, 0, 2)]);
        assert_eq!(decide_name(&net, "api.internal", TYPE_A), api);
        assert_eq!(decide_name(&net, "API.Internal.", TYPE_A), api);
        assert_eq!(decide_name(&net, "api", TYPE_A), api);
        // A non-container `.internal` name is a Worker candidate → gateway.
        assert_eq!(
            decide_name(&net, "web.internal", TYPE_A),
            Decision::Answer(vec![Ipv4Addr::new(10, 200, 0, 1)])
        );
        // AAAA for a known name: NODATA, not NXDOMAIN.
        assert_eq!(
            decide_name(&net, "api.internal", 28),
            Decision::Answer(vec![])
        );
        assert_eq!(
            decide_name(&net, "a.b.internal", TYPE_A),
            Decision::NxDomain
        );
        assert_eq!(decide_name(&net, "example.com", TYPE_A), Decision::Forward);
        assert_eq!(decide_name(&net, "web", TYPE_A), Decision::Forward);
    }

    #[test]
    fn no_egress_network_never_forwards() {
        let mut net = net();
        net.egress = EgressMode::None;
        assert_eq!(decide_name(&net, "example.com", TYPE_A), Decision::NxDomain);
        assert_eq!(
            decide_name(&net, "redis", TYPE_A),
            Decision::Answer(vec![Ipv4Addr::new(10, 200, 0, 4)])
        );
    }

    #[test]
    fn reply_echoes_question_and_encodes_answers() {
        let packet = query("api.internal", TYPE_A);
        let q = parse_query(&packet).unwrap();
        let out = reply(
            &packet,
            &q,
            &Decision::Answer(vec![
                Ipv4Addr::new(10, 200, 0, 2),
                Ipv4Addr::new(10, 200, 0, 3),
            ]),
        );
        assert_eq!(&out[0..2], &[0x12, 0x34]);
        assert_eq!(out[2] & 0x80, 0x80, "QR");
        assert_eq!(out[2] & 0x04, 0x04, "AA");
        assert_eq!(out[2] & 0x01, 0x01, "RD echoed");
        assert_eq!(out[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 2);
        assert_eq!(&out[12..packet.len()], &packet[12..]);
        assert_eq!(&out[out.len() - 4..], &[10, 200, 0, 3]);
        assert!(matches_response(&q, &out));

        let nx = reply(&packet, &q, &Decision::NxDomain);
        assert_eq!(nx[3] & 0x0f, 3);
        assert_eq!(u16::from_be_bytes([nx[6], nx[7]]), 0);
    }

    #[test]
    fn parse_rejects_malformed_queries() {
        assert_eq!(parse_query(&[0; 4]), Err(ParseError::Garbage));
        let mut response = query("a", TYPE_A);
        response[2] |= 0x80;
        assert_eq!(parse_query(&response), Err(ParseError::Garbage));
        let mut two = query("a", TYPE_A);
        two[5] = 2;
        assert!(matches!(
            parse_query(&two),
            Err(ParseError::Reject { rcode: 1, .. })
        ));
        let mut pointer = query("a", TYPE_A);
        pointer[12] = 0xc0;
        assert!(matches!(
            parse_query(&pointer),
            Err(ParseError::Reject { .. })
        ));
        let mut truncated = query("api.internal", TYPE_A);
        truncated.truncate(truncated.len() - 2);
        assert!(matches!(
            parse_query(&truncated),
            Err(ParseError::Reject { .. })
        ));
        let mut opcode = query("a", TYPE_A);
        opcode[2] |= 0x10;
        assert!(matches!(
            parse_query(&opcode),
            Err(ParseError::Reject { rcode: 4, .. })
        ));
    }
}
