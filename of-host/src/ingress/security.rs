//! Evaluate HTTP policy after preview authorization and before dispatch.
use super::{
    cf_metadata, geoip_lookup_ip, IngressState, IntoResponse, Request, ResolvedGeo, Response,
    RouteTable, SocketAddr, StatusCode,
};
use crate::route::RouteTarget;

pub(super) fn enforce(
    state: &IngressState,
    routes: &RouteTable,
    target: &RouteTarget,
    peer: SocketAddr,
    host: &str,
    req: &mut Request,
) -> Option<Response> {
    // Only an explicitly configured direct identity proxy may assert this
    // value. XFF trust by itself never authenticates a user.
    let identity = take_edge_identity(req, peer.ip(), &state.identity_proxies);
    if let Some(policy) = routes.security_for(target) {
        let ip = geoip_lookup_ip(&state.client_ip, &peer.ip(), req.headers());
        let record = ip.and_then(|ip| state.geoip.as_ref()?.lookup(ip));
        let mut cf = cf_metadata(&state.client_ip, &peer.ip(), req.headers());
        if let Some(r) = &record {
            cf.merge_geo(r);
        }
        let visitor = crate::edge_security::Visitor {
            identity: identity.as_deref(),
            ip,
            country: cf.country.as_deref(),
            asn: cf.asn,
            host,
            req,
        };
        if let Some(status) = state.traffic.security.check(policy, target, visitor) {
            return Some(
                (
                    if status == 429 {
                        StatusCode::TOO_MANY_REQUESTS
                    } else {
                        StatusCode::FORBIDDEN
                    },
                    [("cache-control", "no-store")],
                )
                    .into_response(),
            );
        }
        req.extensions_mut().insert(ResolvedGeo(record));
    }
    None
}

fn take_edge_identity(
    req: &mut axum::extract::Request,
    peer: std::net::IpAddr,
    proxies: &[std::net::IpAddr],
) -> Option<String> {
    if proxies.is_empty() {
        return None;
    }
    const HEADER: &str = "x-openflare-identity";
    let unique = req.headers().get_all(HEADER).iter().count() == 1;
    let value = req.headers_mut().remove(HEADER)?;
    if !unique || !proxies.contains(&peer.to_canonical()) {
        return None;
    }
    let v = value.to_str().ok()?.trim();
    // Some intermediaries coalesce duplicate header lines into a single list.
    (!v.is_empty() && v.len() <= 256 && !v.contains(',')).then(|| v.to_owned())
}

#[test]
fn identity_requires_a_trusted_direct_peer_and_unique_header() {
    let trusted = "192.0.2.1".parse().unwrap();
    for value in ["alice, bob", "   ", &"x".repeat(257)] {
        let mut req = axum::extract::Request::new(axum::body::Body::empty());
        req.headers_mut()
            .insert("x-openflare-identity", value.parse().unwrap());
        assert_eq!(take_edge_identity(&mut req, trusted, &[trusted]), None);
        assert!(!req.headers().contains_key("x-openflare-identity"));
    }
    for (ip, n, expected) in [
        (trusted, 1, Some("alice")),
        (trusted, 2, None),
        ("192.0.2.2".parse().unwrap(), 1, None),
    ] {
        let mut req = axum::extract::Request::new(axum::body::Body::empty());
        req.headers_mut()
            .insert("x-forwarded-for", "192.0.2.1".parse().unwrap());
        for _ in 0..n {
            req.headers_mut()
                .append("x-openflare-identity", "alice".parse().unwrap());
        }
        assert_eq!(
            take_edge_identity(&mut req, ip, &[trusted]).as_deref(),
            expected
        );
        assert!(!req.headers().contains_key("x-openflare-identity"));
    }
}
