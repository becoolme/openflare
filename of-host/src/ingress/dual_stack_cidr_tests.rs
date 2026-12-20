//! Dual-stack trust-boundary tests: a dual-stack listener reports IPv4
//! peers as `::ffff:a.b.c.d`, which must canonicalize before matching
//! IPv4 trusted CIDRs.

use super::*;
use std::str::FromStr;

fn cidr(text: &str) -> of_config::Cidr {
    of_config::Cidr::parse(text).unwrap()
}

fn ip(text: &str) -> std::net::IpAddr {
    std::net::IpAddr::from_str(text).unwrap()
}

fn xff(value: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        axum::http::HeaderName::from_static("x-forwarded-for"),
        HeaderValue::from_str(value).unwrap(),
    );
    h
}

#[test]
fn forwarded_proto_trusts_canonicalized_dual_stack_peer() {
    let policy = ForwardedProto::TrustedHeader {
        trusted: vec![cidr("10.0.0.0/8")],
    };
    assert!(policy.peer_is_trusted(&ip("::ffff:10.0.0.1")));
    assert!(policy.peer_is_trusted(&ip("::ffff:10.255.255.254")));
    assert!(!policy.peer_is_trusted(&ip("::ffff:192.0.2.1")));
    assert!(!ForwardedProto::FixedHttp.peer_is_trusted(&ip("::ffff:10.0.0.1")));
    assert!(!ForwardedProto::FixedHttps.peer_is_trusted(&ip("::ffff:10.0.0.1")));
    // Native IPv6 peers still match IPv6 trusted ranges.
    let v6 = ForwardedProto::TrustedHeader {
        trusted: vec![cidr("2001:db8::/32")],
    };
    assert!(v6.peer_is_trusted(&ip("2001:db8::1")));
    assert!(!v6.peer_is_trusted(&ip("::ffff:10.0.0.1")));
}

#[test]
fn geoip_lookup_treats_canonicalized_dual_stack_peer_as_trusted() {
    let trusted = vec![cidr("10.0.0.0/8")];
    let policy = ClientIpPolicy::TrustedXff {
        trusted: trusted.clone(),
    };
    let mapped = ip("::ffff:10.0.0.1");
    let client = ip("203.0.113.9");

    // Trusted mapped proxy with no usable XFF must not be looked up as
    // if it were an untrusted client.
    assert_eq!(geoip_lookup_ip(&policy, &mapped, &HeaderMap::new()), None);
    assert_eq!(
        geoip_lookup_ip(&policy, &mapped, &xff("unknown,junk")),
        None
    );
    assert_eq!(
        geoip_lookup_ip(&policy, &mapped, &xff("203.0.113.9")),
        Some(client)
    );

    // Cloudflare mode shares the same canonicalized peer gate.
    let cf_policy = ClientIpPolicy::Cloudflare {
        trusted,
        cloudflare: vec![cidr("104.16.0.0/13")],
    };
    assert_eq!(
        geoip_lookup_ip(&cf_policy, &mapped, &HeaderMap::new()),
        None
    );
    let mut cf_headers = xff("203.0.113.7, 104.16.1.2");
    cf_headers.insert(
        axum::http::HeaderName::from_static("cf-connecting-ip"),
        HeaderValue::from_static("198.51.100.7"),
    );
    assert_eq!(
        geoip_lookup_ip(&cf_policy, &mapped, &cf_headers),
        Some(ip("198.51.100.7"))
    );

    // An untrusted mapped peer is the client, canonicalized for lookup.
    let direct = ip("::ffff:192.0.2.55");
    assert_eq!(
        geoip_lookup_ip(&policy, &direct, &HeaderMap::new()),
        Some(ip("192.0.2.55"))
    );
    assert_eq!(
        geoip_lookup_ip(&ClientIpPolicy::None, &mapped, &HeaderMap::new()),
        Some(ip("10.0.0.1"))
    );
}

#[test]
fn scrubbed_headers_trust_dual_stack_proxy_for_scheme_and_chain() {
    let target = crate::route::WorkerRoute {
        tenant_id: "t".into(),
        worker_id: "w".into(),
        version_id: "v-test".into(),
        ..Default::default()
    };
    let mut inbound = xff("203.0.113.7, 10.0.0.2");
    inbound.insert(
        axum::http::HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("https"),
    );
    let peer: std::net::SocketAddr = "[::ffff:10.0.0.1]:443".parse().unwrap();
    let trusted = vec![cidr("10.0.0.0/8")];
    let out = scrubbed_headers(
        &inbound,
        "app.example.com",
        Some(&target),
        peer,
        &ForwardedProto::TrustedHeader {
            trusted: trusted.clone(),
        },
        &ClientIpPolicy::TrustedXff { trusted },
        None,
        axum::http::Version::HTTP_11,
        false,
    );
    assert_eq!(out.get("x-forwarded-proto").unwrap(), "https");
    assert_eq!(out.get("x-forwarded-for").unwrap(), "203.0.113.7, 10.0.0.2");
    assert_eq!(out.get("cf-connecting-ip").unwrap(), "203.0.113.7");
}
