//! Local HTTP ingress — the Pod-internal entry point.
//!
//! `Host` header → [`RouteTable`] (exact match, verified snapshot only)
//! → tenant runtime → worker [`EndpointSlot`] → hyper/1.1 client over
//! the worker's unix socket (loopback TCP in tests).
//!
//! Discipline:
//! - Inbound forged internal headers (`x-of-*`, `x-open-compute-*`)
//!   are stripped unconditionally, then trusted `x-of-*` identity
//!   headers are written by us.
//! - Hop-by-hop headers are removed in both directions.
//! - Request bodies stream with a hard size cap; response bodies stream
//!   while holding the generation's in-flight guard, so a draining
//!   process is never killed mid-response.
//! - WebSocket upgrades (HTTP/1.1 `GET` + `Upgrade: websocket` only) are
//!   tunnelled byte-for-byte after the worker answers `101`; the tunnel
//!   holds the in-flight guard, is bounded by idle / max-duration /
//!   concurrency limits, and every other `Upgrade` is stripped.
//! - Every failure is a typed status (`502 upstream_connect`,
//!   `503 tenant_unavailable|tenant_circuit_open`, …) — never a bare 500.
//!
//! Traefik / tenant-gateway integration and its exact contract are
//! future work (documented in `workers-runtime-host.md`).

use crate::route::{normalize_host, PreviewBinding, RouteTable};
use crate::supervisor::{InFlightGuard, TenantRegistry};
use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper_util::service::TowerToHyperService;
use snapshot_protocol::preview_token;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;

/// Hop-by-hop + forged headers removed before forwarding.
///
/// MIG-7: proxy-derived headers are platform-owned in the request
/// direction — the values a workerd sees are ALWAYS written by
/// `scrubbed_headers` from the trusted-source policy below, so a
/// client (or a non-Traefik pod on the ingress port) can never inject
/// a scheme, client-IP chain, or Cloudflare edge header. `cf-*` is
/// stripped unconditionally: the front proxy does not sanitize it
/// and MIG-10/MIG-31 synthesize `request.cf` only from the verified
/// Cloudflare chain.
const STRIP_REQUEST: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "cdn-loop",
    "cf-connecting-ip",
    "cf-ew-via",
    "cf-ipcountry",
    // MIG-31: visitor-location managed-transform headers. Inbound
    // copies are always dropped; only the verified CF chain's values
    // are re-injected below (and mirrored into `request.cf`).
    "cf-ipcity",
    "cf-ipcontinent",
    "cf-iplatitude",
    "cf-iplongitude",
    "cf-metro-code",
    "cf-postal-code",
    "cf-ray",
    "cf-region",
    "cf-region-code",
    "cf-timezone",
    "cf-visitor",
    "true-client-ip",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-proto",
    "x-real-ip",
];

/// Internal prefixes stripped from inbound requests — a client can never
/// forge identity/ownership headers into the worker plane.
///
/// `x-openflare-` (S5): platform-internal headers (console / build /
/// git-runner control traffic) never travel on the public data path —
/// cell-router only forwards client headers and appends XFF, and no
/// worker or container reads an inbound `x-openflare-*` — so the whole
/// prefix is reserved and stripped in both directions.
const STRIP_PREFIXES: &[&str] = &["x-of-", "x-open-compute-", "x-openflare-"];

/// Default runner socket root for standalone containers
/// (`<dir>/<tenantId>/<containerId>/<portName>.sock`).
pub const DEFAULT_CONTAINER_RUNTIME_DIR: &str = "/run/openflare/containers";

/// WebSocket tunnel defaults: idle 300 s, lifetime 4 h, 4096 sessions
/// per ingress.
pub const WS_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const WS_DEFAULT_MAX_DURATION: Duration = Duration::from_secs(4 * 60 * 60);
pub const WS_DEFAULT_MAX_SESSIONS: usize = 4096;
/// Default per-tenant cap on concurrent WebSocket sessions.
pub const WS_DEFAULT_MAX_PER_TENANT: usize = 256;

/// T31f: bounded route-failure reasons the in-workerd router emits on
/// `x-of-route-error` — must match facade `router-wire.ts`
/// `ROUTE_ERROR_REASONS` (cross-pinned by a of-config test).
const ROUTE_ERROR_REASONS: &[&str] = &[
    "route_index_rpc_failed",
    "route_index_invalid",
    "route_index_digest_mismatch",
    "route_index_timeout",
    "can_fetch_rpc_failed",
    "can_fetch_timeout",
];

/// Public response header carrying the same invocation id the worker log
/// records carry. The internal request header name is shared with the
/// tail worker through `of_config::logs::INVOCATION_ID_HEADER`.
const PUBLIC_REQUEST_ID_HEADER: &str = "x-request-id";

/// Per-invocation correlation id minted by the ingress. The id is not a
/// secret; it is observability data shared with the HTTP caller and the
/// worker's own log stream.
fn new_worker_invocation_id() -> String {
    uuid::Uuid::new_v4().hyphenated().to_string()
}

/// MIG-7: how the `x-forwarded-proto` value written to workerd is
/// derived. workerd's `forwardedProtoHeader` makes `request.url`'s
/// scheme this header's value, so the value must come from a trusted
/// source only — a forged client header must never reach the worker
/// (Cloudflare-compatible semantics: `new URL(request.url).protocol`
/// reflects the client's real TLS state).
#[derive(Clone, Debug)]
pub enum ForwardedProto {
    /// Fail-closed default: every request is reported `http`.
    FixedHttp,
    /// Every request is reported `https` — only for deployments where
    /// the sole network path to the ingress is already TLS-terminated
    /// at the edge (e.g. a `websecure`-only Traefik Ingress) and no
    /// cleartext route can ever be added. Drift risk: adding an http
    /// entrypoint later would mislabel cleartext requests — prefer
    /// [`Self::TrustedHeader`] when the edge handles mixed schemes.
    FixedHttps,
    /// Honor the inbound `x-forwarded-proto` only when the TCP peer is
    /// inside `trusted` (the front proxy's source ranges — the same
    /// set NetworkPolicy allows to the ingress port). Only the exact
    /// value `https` (ASCII case-insensitive, trimmed) promotes the
    /// scheme; missing, malformed, or untrusted values fail closed to
    /// `http`.
    TrustedHeader { trusted: Vec<of_config::Cidr> },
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
impl ForwardedProto {
    /// Whether `peer` may supply the trusted `x-forwarded-*` values.
    fn peer_is_trusted(&self, peer: &std::net::IpAddr) -> bool {
        match self {
            Self::TrustedHeader { trusted } => trusted.iter().any(|c| c.contains(peer)),
            Self::FixedHttp | Self::FixedHttps => false,
        }
    }
}

/// MIG-9: typed upstream client-IP trust — which sources may supply
/// proxy-derived client identity, and how the value injected for the
/// worker (`cf-connecting-ip`, Cloudflare-compatible) is derived.
/// Orthogonal to [`ForwardedProto`]: scheme trust and client-IP trust
/// are separate policies, each carrying its own explicit trusted-proxy
/// CIDR set (the deployment sources both from the same addresses the
/// ingress-port NetworkPolicy `from` peers enumerate).
#[derive(Clone, Debug)]
pub enum ClientIpPolicy {
    /// Fail-closed default: `cf-connecting-ip` is never synthesized —
    /// the worker sees only the platform-written `x-forwarded-for`.
    None,
    /// A trusted TCP peer may supply the client IP via its XFF chain:
    /// the value is the rightmost chain entry that is not itself a
    /// trusted proxy (walking right-to-left past proxy hops).
    /// Upstream `cf-connecting-ip`/`true-client-ip` are NEVER
    /// honored — anything in front of the proxy can forge them.
    TrustedXff { trusted: Vec<of_config::Cidr> },
    /// Cloudflare-compatible semantics: a trusted TCP peer AND the
    /// XFF hop adjacent to the trusted proxies (the rightmost chain
    /// entry that is not itself a trusted proxy — what the outermost
    /// trusted proxy appended) inside `cloudflare` — only then is the upstream
    /// `cf-connecting-ip` (fallback `true-client-ip`) believed and
    /// injected for the worker. Any mismatch or unparseable value
    /// falls back to the XFF-derived rightmost untrusted hop; an
    /// untrusted peer never injects anything.
    Cloudflare {
        trusted: Vec<of_config::Cidr>,
        cloudflare: Vec<of_config::Cidr>,
    },
}

impl ClientIpPolicy {
    /// The trusted-proxy CIDR set for modes that have one.
    fn trusted_cidrs(&self) -> Option<&[of_config::Cidr]> {
        match self {
            Self::None => None,
            Self::TrustedXff { trusted } | Self::Cloudflare { trusted, .. } => Some(trusted),
        }
    }
}

/// Canonicalize for comparison/injection — `::ffff:a.b.c.d` (the form
/// a dual-stack listener reports for a v4 peer) becomes the plain v4
/// address so it can satisfy a v4 CIDR and reads cleanly to workers.
fn canon_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    ip.to_canonical()
}

/// Parse a single-IP header (`cf-connecting-ip`, `true-client-ip`),
/// canonicalized. `Err(true)` when the header was PRESENT but
/// unparseable — the caller counts it, never injects it.
fn parse_ip_header(inbound: &HeaderMap, name: &str) -> Result<Option<std::net::IpAddr>, bool> {
    let Some(v) = inbound.get(name) else {
        return Ok(None);
    };
    match v
        .to_str()
        .ok()
        .and_then(|t| t.trim().parse::<std::net::IpAddr>().ok())
    {
        Some(ip) => Ok(Some(canon_ip(ip))),
        None => Err(true),
    }
}

/// All inbound `x-forwarded-for` entries — comma-split, parsed,
/// canonicalized. Unparseable entries (`unknown`, junk) are skipped:
/// they can be neither a trusted hop nor an injectable value.
fn xff_chain(inbound: &HeaderMap) -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    for v in inbound.get_all("x-forwarded-for").iter() {
        let Ok(text) = v.to_str() else { continue };
        for part in text.split(',') {
            if let Ok(ip) = part.trim().parse::<std::net::IpAddr>() {
                out.push(canon_ip(ip));
            }
        }
    }
    out
}

/// The rightmost XFF entry that is not itself a trusted proxy — the
/// identity of the last untrusted downstream hop.
fn xff_derived_client(
    chain: &[std::net::IpAddr],
    trusted: &[of_config::Cidr],
) -> Option<std::net::IpAddr> {
    chain
        .iter()
        .rev()
        .copied()
        .find(|ip| !trusted.iter().any(|c| c.contains(ip)))
}

/// MIG-9: the client IP to inject as `cf-connecting-ip`, or `None`
/// to inject nothing. Fail closed at every step: an untrusted TCP
/// peer can never supply proxy-derived identity; a trusted peer is
/// believed only for what its mode allows; every injected value is a
/// parsed, canonicalized IP — a malformed candidate is skipped and
/// counted (`of_host_client_ip_invalid_total`), never passed through.
fn resolve_client_ip(
    policy: &ClientIpPolicy,
    peer: &std::net::IpAddr,
    inbound: &HeaderMap,
) -> Option<std::net::IpAddr> {
    let trusted = policy.trusted_cidrs()?;
    let peer = canon_ip(*peer);
    if !trusted.iter().any(|c| c.contains(&peer)) {
        return None;
    }
    let chain = xff_chain(inbound);
    let derived = xff_derived_client(&chain, trusted);
    match policy {
        ClientIpPolicy::None => None,
        ClientIpPolicy::TrustedXff { .. } => derived,
        ClientIpPolicy::Cloudflare { .. } => {
            // The hop ADJACENT to our trusted proxies is the rightmost
            // untrusted chain entry — the address the outermost trusted
            // proxy appended for its own downstream (each further
            // trusted hop appends the previous one). Only when that hop
            // is a Cloudflare edge may
            // the upstream `cf-connecting-ip`/`true-client-ip` be
            // believed; anything else (a direct client, a non-CF
            // front, a forged chain tail) must not propagate.
            if upstream_is_cloudflare(policy, &peer, inbound) {
                for name in ["cf-connecting-ip", "true-client-ip"] {
                    match parse_ip_header(inbound, name) {
                        Ok(Some(ip)) => return Some(ip),
                        Ok(None) => {}
                        Err(_) => {
                            crate::metrics::registry().inc(
                                "of_host_client_ip_invalid_total",
                                &[("source", name)],
                                1.0,
                            );
                        }
                    }
                }
            }
            derived
        }
    }
}

/// MIG-10: request header carrying the synthesized `request.cf` JSON
/// — workerd's `cfBlobHeader` (rendered by of-config) reads it.
/// `x-of-` is a STRIP_PREFIXES prefix, so only this host can set the
/// value; cross-pinned with `of_config::capnp::CF_BLOB_HEADER`.
const CF_BLOB_HEADER: &str = of_config::capnp::CF_BLOB_HEADER;

/// Bound on the synthesized blob — far above the whitelist's real
/// size; a regression that would emit more is cut to `{}`.
const MAX_CF_BLOB_BYTES: usize = 1024;

/// MIG-10: whether the request arrived through the trusted-proxy →
/// Cloudflare-edge chain — the same peer+adjacent-hop test that gates
/// `cf-connecting-ip` injection. Only then may upstream `cf-*`
/// metadata (country/colo/ray) be believed for the worker.
///
/// The "adjacent hop" is the rightmost XFF entry that is NOT itself a
/// trusted proxy: with more than one trusted proxy in front of the
/// host (e.g. TLS terminator → edge router → host), each trusted hop
/// appends its own downstream, so the bare last entry is the previous
/// trusted proxy, not the address that reached the first one. Walking
/// right-to-left past trusted entries only skips addresses a trusted
/// proxy wrote; the first untrusted one is what the outermost trusted
/// proxy saw, and only that may be a Cloudflare edge.
fn upstream_is_cloudflare(
    policy: &ClientIpPolicy,
    peer: &std::net::IpAddr,
    inbound: &HeaderMap,
) -> bool {
    let ClientIpPolicy::Cloudflare {
        trusted,
        cloudflare,
    } = policy
    else {
        return false;
    };
    if !trusted.iter().any(|c| c.contains(&canon_ip(*peer))) {
        return false;
    }
    xff_derived_client(&xff_chain(inbound), trusted)
        .is_some_and(|ip| cloudflare.iter().any(|c| c.contains(&ip)))
}

/// `cf-ipcountry` value shape — two-letter region code, or CF's
/// sentinels. Anything else is dropped, never passed through.
fn valid_cf_country(s: &str) -> bool {
    s == "T1" || s == "XX" || (s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
}

/// Split a `cf-ray` value into (id, colo). The real format is
/// `<hex>-<AAA>`; a malformed value yields NOTHING — the whole ray is
/// dropped rather than passing a forged tail through.
fn parse_cf_ray(raw: &str) -> Option<(&str, &str)> {
    let (id, colo) = raw.rsplit_once('-')?;
    let ok = (6..=32).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_hexdigit())
        && colo.len() == 3
        && colo.bytes().all(|b| b.is_ascii_uppercase());
    ok.then_some((id, colo))
}

/// MIG-10: trusted Cloudflare request metadata — synthesized ONLY
/// from a verified CF chain; every field independently validated.
/// Absent/invalid upstream values are dropped, never echoed.
#[derive(Default)]
struct CfMetadata {
    /// `cf-ipcountry` → request.cf.country AND the re-injected header.
    country: Option<String>,
    /// Last `-AAA` segment of `cf-ray` → request.cf.colo.
    colo: Option<String>,
    /// Full validated `cf-ray` for header pass-through.
    ray: Option<String>,
    // MIG-31: visitor location managed transform (`Add visitor location
    // headers`). Every value is independently validated; CF exposes all
    // of them as strings in `request.cf` and forwards the headers.
    city: Option<String>,
    continent: Option<String>,
    region: Option<String>,
    region_code: Option<String>,
    metro_code: Option<String>,
    postal_code: Option<String>,
    timezone: Option<String>,
    latitude: Option<String>,
    longitude: Option<String>,
    // Local-MMDB-only fields (upstream `cf-*` headers never carry
    // them; Cloudflare derives them edge-side). `asn` is a JSON
    // NUMBER in `request.cf`, not a string.
    asn: Option<u32>,
    as_org: Option<String>,
}

impl CfMetadata {
    /// Fill fields a verified upstream chain did NOT provide from a
    /// local [`crate::geoip::GeoRecord`]. Verified upstream values
    /// always win — the MMDB only covers what the edge in front of
    /// us did not describe (direct ingress, non-CF proxy, mirror
    /// deployments), which is exactly what `request.cf` on
    /// Cloudflare itself reports for the connecting client.
    fn merge_geo(&mut self, r: &crate::geoip::GeoRecord) {
        self.country = self.country.take().or_else(|| r.country.clone());
        self.continent = self.continent.take().or_else(|| r.continent.clone());
        self.city = self.city.take().or_else(|| r.city.clone());
        self.region = self.region.take().or_else(|| r.region.clone());
        self.region_code = self.region_code.take().or_else(|| r.region_code.clone());
        self.metro_code = self.metro_code.take().or_else(|| r.metro_code.clone());
        self.postal_code = self.postal_code.take().or_else(|| r.postal_code.clone());
        self.timezone = self.timezone.take().or_else(|| r.timezone.clone());
        self.latitude = self.latitude.take().or_else(|| r.latitude.clone());
        self.longitude = self.longitude.take().or_else(|| r.longitude.clone());
        self.asn = self.asn.or(r.asn);
        self.as_org = self.as_org.take().or_else(|| r.as_org.clone());
    }
}

/// MIG-31: bounded, control-free UTF-8 header value (Cloudflare encodes
/// non-ASCII location names as UTF-8, so `HeaderValue::to_str` — visible
/// ASCII only — is not enough).
fn cf_header_text(inbound: &HeaderMap, name: &str, max: usize) -> Option<String> {
    let raw = inbound.get(name)?.as_bytes();
    let s = std::str::from_utf8(raw).ok()?.trim();
    if s.is_empty() || s.len() > max || s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s.to_string())
}

/// `ip.src.continent` is one of the seven continent codes.
fn valid_cf_continent(s: &str) -> bool {
    matches!(s, "AF" | "AN" | "AS" | "EU" | "NA" | "OC" | "SA")
}

/// ISO 3166-2 first-level region code (`13`, `JP-13`, `TX`, ...).
fn valid_cf_region_code(s: &str) -> bool {
    s.len() <= 16
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

/// `ip.src.metro_code` (US DMA), digits only.
fn valid_cf_metro_code(s: &str) -> bool {
    s.len() <= 8 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Postal codes are alphanumeric with optional spaces/hyphens.
fn valid_cf_postal_code(s: &str) -> bool {
    s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b' ' || b == b'-')
}

/// IANA timezone name (`Asia/Tokyo`, `UTC`, `America/Argentina/Buenos_Aires`).
fn valid_cf_timezone(s: &str) -> bool {
    s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'/'))
}

/// Coordinate string: parses as a finite float inside the axis range.
fn valid_cf_coord(s: &str, min: f64, max: f64) -> bool {
    s.len() <= 24
        && s.parse::<f64>()
            .map(|v| v.is_finite() && (min..=max).contains(&v))
            .unwrap_or(false)
}

/// EU member states (as used for `request.cf.isEUCountry`).
const EU_COUNTRIES: &[&str] = &[
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV",
    "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
];

fn cf_metadata(
    policy: &ClientIpPolicy,
    peer: &std::net::IpAddr,
    inbound: &HeaderMap,
) -> CfMetadata {
    let mut m = CfMetadata::default();
    if !upstream_is_cloudflare(policy, peer, inbound) {
        return m;
    }
    if let Some(v) = inbound.get("cf-ipcountry").and_then(|v| v.to_str().ok()) {
        if valid_cf_country(v) {
            m.country = Some(v.to_string());
        }
    }
    if let Some(v) = inbound.get("cf-ray").and_then(|v| v.to_str().ok()) {
        if let Some((id, colo)) = parse_cf_ray(v) {
            m.ray = Some(format!("{id}-{colo}"));
            m.colo = Some(colo.to_string());
        }
    }
    // MIG-31: visitor location managed transform. Only the verified CF
    // chain is read, so a direct client can never inject any of these.
    m.city = cf_header_text(inbound, "cf-ipcity", 96);
    m.continent = cf_header_text(inbound, "cf-ipcontinent", 2).filter(|v| valid_cf_continent(v));
    m.region = cf_header_text(inbound, "cf-region", 96);
    m.region_code =
        cf_header_text(inbound, "cf-region-code", 16).filter(|v| valid_cf_region_code(v));
    m.metro_code = cf_header_text(inbound, "cf-metro-code", 8).filter(|v| valid_cf_metro_code(v));
    m.postal_code =
        cf_header_text(inbound, "cf-postal-code", 32).filter(|v| valid_cf_postal_code(v));
    m.timezone = cf_header_text(inbound, "cf-timezone", 64).filter(|v| valid_cf_timezone(v));
    m.latitude =
        cf_header_text(inbound, "cf-iplatitude", 24).filter(|v| valid_cf_coord(v, -90.0, 90.0));
    m.longitude =
        cf_header_text(inbound, "cf-iplongitude", 24).filter(|v| valid_cf_coord(v, -180.0, 180.0));
    m
}

/// The `request.cf` JSON injected via [`CF_BLOB_HEADER`]. Whitelist
/// fields only — `clientPid`/`clientUid` (the unix-peer credentials)
/// can never appear here; workerd replaces cf wholesale with this
/// blob. Bounded by [`MAX_CF_BLOB_BYTES`].
fn cf_blob_json(meta: &CfMetadata, http_protocol: &str) -> String {
    let mut map = serde_json::Map::new();
    map.insert(
        "httpProtocol".to_string(),
        serde_json::Value::String(http_protocol.to_string()),
    );
    if let Some(c) = &meta.country {
        map.insert("country".to_string(), serde_json::Value::String(c.clone()));
        // `isEUCountry` is the string "1" when true (CF omits it
        // otherwise), never a boolean.
        if EU_COUNTRIES.contains(&c.as_str()) {
            map.insert(
                "isEUCountry".to_string(),
                serde_json::Value::String("1".to_string()),
            );
        }
    }
    if let Some(c) = &meta.colo {
        map.insert("colo".to_string(), serde_json::Value::String(c.clone()));
    }
    // Local-MMDB fields — `asn` is a NUMBER in `request.cf` (CF
    // emits `395747`, not `"395747"`).
    if let Some(a) = meta.asn {
        map.insert("asn".to_string(), serde_json::Value::Number(a.into()));
    }
    if let Some(o) = &meta.as_org {
        map.insert(
            "asOrganization".to_string(),
            serde_json::Value::String(o.clone()),
        );
    }
    // MIG-31: visitor location fields are strings in `request.cf`.
    for (key, value) in [
        ("city", &meta.city),
        ("continent", &meta.continent),
        ("region", &meta.region),
        ("regionCode", &meta.region_code),
        ("metroCode", &meta.metro_code),
        ("postalCode", &meta.postal_code),
        ("timezone", &meta.timezone),
        ("latitude", &meta.latitude),
        ("longitude", &meta.longitude),
    ] {
        if let Some(v) = value {
            map.insert(key.to_string(), serde_json::Value::String(v.clone()));
        }
    }
    let s =
        serde_json::to_string(&serde_json::Value::Object(map)).unwrap_or_else(|_| "{}".to_string());
    if s.len() > MAX_CF_BLOB_BYTES {
        return "{}".to_string();
    }
    s
}

/// `request.cf.httpProtocol` spelling — CF's `HTTP/1.1`/`HTTP/2` form.
fn http_protocol(version: axum::http::Version) -> &'static str {
    match version {
        axum::http::Version::HTTP_10 => "HTTP/1.0",
        axum::http::Version::HTTP_2 => "HTTP/2",
        axum::http::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
}

/// Reloadable preview-token verifier (issue #685).
///
/// The key is loaded from `[preview] tokenSecretFile` at startup, but
/// the file is the rotation mechanism: rotating the signing key
/// rewrites it, and a running host must stop accepting tokens minted
/// under the old key (and start accepting tokens minted under the new
/// one) without a restart. So every preview request stats the file
/// and, when its fingerprint changed (mtime/length/inode/mode — an
/// atomic rewrite changes the inode, a chmod changes the mode),
/// re-loads and re-validates it through
/// [`crate::config::load_preview_token_key`]. A missing, unreadable,
/// malformed or wrongly-moded file CLEARS the key (fail closed: every
/// preview request is then a 403) instead of keeping the startup key;
/// the next request retries, so restoring a valid file re-enables
/// previews. A static key installed with `set_preview_auth` (tests,
/// embedding) has no file to watch and is used as-is until replaced.
#[derive(Default)]
struct PreviewAuth {
    inner: Mutex<PreviewAuthInner>,
}

#[derive(Default)]
struct PreviewAuthInner {
    /// Key file to watch for rotation; `None` for a static key.
    path: Option<std::path::PathBuf>,
    /// Currently trusted verification key; `None` = previews closed.
    key: Option<preview_token::PreviewTokenKey>,
    /// Fingerprint of the file `key` was loaded from (or of the bad
    /// file that cleared it, so a broken rotation is not re-read on
    /// every request — any later change re-triggers the reload).
    fingerprint: Option<PreviewAuthFingerprint>,
}

/// Change detector for the key file: everything `stat` reports that a
/// rotation (rewrite, replace, chmod, delete-then-recreate) changes.
#[derive(Clone, PartialEq, Eq)]
struct PreviewAuthFingerprint {
    modified: Option<std::time::SystemTime>,
    len: u64,
    /// Inode on unix (atomic rename replaces it); 0 elsewhere.
    inode: u64,
    /// Permission bits on unix; 0 elsewhere.
    mode: u32,
}

impl PreviewAuth {
    fn fingerprint(path: &std::path::Path) -> std::io::Result<PreviewAuthFingerprint> {
        let meta = std::fs::metadata(path)?;
        #[cfg(unix)]
        let (inode, mode) = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            (meta.ino(), meta.permissions().mode() & 0o777)
        };
        #[cfg(not(unix))]
        let (inode, mode) = (0u64, 0u32);
        Ok(PreviewAuthFingerprint {
            modified: meta.modified().ok(),
            len: meta.len(),
            inode,
            mode,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PreviewAuthInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Install (or replace) a static key with no file to watch.
    fn set_static(&self, key: Option<preview_token::PreviewTokenKey>) {
        let mut inner = self.lock();
        inner.path = None;
        inner.key = key;
        inner.fingerprint = None;
    }

    /// Install the startup key together with its file: from now on the
    /// file is re-validated on every preview request and a rotation
    /// takes effect without a restart.
    ///
    /// The fingerprint is deliberately left unset: the startup key was
    /// read earlier (before the initial snapshot wait), so the file may
    /// already have been rotated. Pairing the current file's fingerprint
    /// with the earlier key would keep trusting the rotated-out key until
    /// the next change; leaving it empty forces the first preview request
    /// to re-read the file.
    fn set_file(&self, path: std::path::PathBuf, key: preview_token::PreviewTokenKey) {
        let mut inner = self.lock();
        inner.path = Some(path);
        inner.key = Some(key);
        inner.fingerprint = None;
    }

    /// The currently trusted key, reloading the file first when it
    /// changed. `None` (previews closed) when no key is configured or
    /// the file no longer validates — never the stale startup key.
    fn current_key(&self) -> Option<preview_token::PreviewTokenKey> {
        let mut inner = self.lock();
        let Some(path) = inner.path.clone() else {
            return inner.key.clone();
        };
        match Self::fingerprint(&path) {
            Ok(fingerprint) if inner.fingerprint.as_ref() == Some(&fingerprint) => {
                inner.key.clone()
            }
            Ok(fingerprint) => match crate::config::load_preview_token_key(&path) {
                Ok(key) => {
                    inner.key = Some(key.clone());
                    inner.fingerprint = Some(fingerprint);
                    Some(key)
                }
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "preview token secret reload failed; previews stay closed until a valid key file is restored"
                    );
                    inner.key = None;
                    inner.fingerprint = Some(fingerprint);
                    None
                }
            },
            Err(_) => {
                if inner.key.is_some() {
                    tracing::warn!(
                        "preview token secret file is gone; previews stay closed until a valid key file is restored"
                    );
                }
                inner.key = None;
                inner.fingerprint = None;
                None
            }
        }
    }
}

/// Shared ingress state.
pub struct IngressState {
    /// Test instrumentation (`#[doc(hidden)]`): when set, the next
    /// request panics inside the handler — proves the catch_unwind
    /// boundary turns panics into typed 500s, never into a reset.
    pub panic_once: std::sync::atomic::AtomicBool,
    routes: ArcSwap<RouteTable>,
    registry: Arc<TenantRegistry>,
    request_timeout: Duration,
    connect_timeout: Duration,
    max_body_bytes: usize,
    /// W4-r2: serialized-switch request-hold budget (per request).
    switch_hold_budget: Duration,
    /// W4-r2: per-tenant bound on simultaneously held requests.
    switch_hold_max_reqs: usize,
    /// W4-r2: per-tenant bound on declared bytes held.
    switch_hold_max_bytes: usize,
    /// MIG-7: trusted-source policy for the forwarded scheme.
    forwarded_proto: ForwardedProto,
    /// MIG-9: typed upstream client-IP trust (`cf-connecting-ip`).
    identity_proxies: Vec<std::net::IpAddr>,
    client_ip: ClientIpPolicy,
    /// Local GeoIP database for `request.cf` geo/ASN fields —
    /// `None` disables lookups (config `geoip.enabled = false`).
    /// The handle itself hot-reloads; the Option is fixed at
    /// startup like every other policy field.
    geoip: Option<Arc<crate::geoip::GeoIp>>,
    /// WebSocket tunnel: close after this long with no bytes in either
    /// direction.
    ws_idle_timeout: Duration,
    /// WebSocket tunnel: hard ceiling on one session's lifetime.
    ws_max_duration: Duration,
    /// WebSocket tunnel: per-ingress cap on concurrent sessions.
    ws_max_sessions: usize,
    /// Live + reserved WebSocket sessions (see [`WsPermit`]).
    ws_active: Arc<AtomicUsize>,
    /// WebSocket tunnel: per-tenant cap on concurrent sessions, so one
    /// tenant cannot exhaust the ingress-wide cap.
    ws_max_per_tenant: usize,
    /// Live + reserved sessions per tenant. A key is removed when its
    /// count reaches zero, so the map is bounded by live tenants.
    ws_tenant_active: Arc<Mutex<HashMap<String, usize>>>,
    /// Worker-log hub: host-observed routing failures are recorded as
    /// `level=platform` records. Set once after construction; unset =
    /// log collection disabled (zero overhead).
    logs: std::sync::OnceLock<Arc<crate::logs::LogHub>>,
    /// `of dev` only: normalized Host names allowed to fall back to the
    /// route table's single-worker catch-all target. Absent means the
    /// dev fallback is off — `RouteTable::lookup` stays exact-match.
    dev_catch_all: std::sync::OnceLock<Vec<String>>,
    /// PREVIEW ACCESS: reloadable HMAC verifier for signed preview
    /// tokens, resolved from `[preview] tokenSecretFile` and re-loaded
    /// when that file rotates (see [`PreviewAuth`]). No trusted key
    /// means preview routing is off; if a preview route still exists
    /// (a bug), every request 403s rather than serving anonymously.
    preview_auth: Arc<PreviewAuth>,
    /// Workers Cache (`[cache]`): per-pod ingress response cache. Always
    /// constructed; only consulted for routes whose snapshot enables it.
    wc: Arc<crate::wc::Store>,
    /// Single-flight collapsing for cache misses (per pod).
    flights: crate::wc::Flights,
    /// Per-host traffic analytics minute counters. The store is immutable
    /// after startup and shared across policy rebuilds.
    traffic: Arc<crate::traffic::TrafficAnalytics>,
    /// Standalone containers: runner socket root. Unset =
    /// [`DEFAULT_CONTAINER_RUNTIME_DIR`].
    container_runtime_dir: std::sync::OnceLock<std::path::PathBuf>,
    /// Test seam: runs after the wake/state checks and immediately before
    /// route resolution. Never set in production.
    pre_resolve_hook: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

impl IngressState {
    /// Workers Cache store (control-plane purge + diagnostics).
    pub fn cache_store(&self) -> &Arc<crate::wc::Store> {
        &self.wc
    }

    /// Shared per-host traffic analytics store.
    pub fn traffic(&self) -> Arc<crate::traffic::TrafficAnalytics> {
        self.traffic.clone()
    }

    /// New state. `routes` is replaced wholesale on each converge.
    pub fn new(
        registry: Arc<TenantRegistry>,
        request_timeout: Duration,
        connect_timeout: Duration,
        max_body_bytes: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            routes: ArcSwap::from_pointee(RouteTable::default()),
            registry,
            request_timeout,
            connect_timeout,
            max_body_bytes,
            panic_once: std::sync::atomic::AtomicBool::new(false),
            // W4-r2 defaults — see `with_switch_hold` for the rationale.
            switch_hold_budget: Duration::from_secs(10),
            switch_hold_max_reqs: 256,
            switch_hold_max_bytes: 32 * 1024 * 1024,
            // MIG-7 fail closed: `fixed-http` until config proves a
            // trusted source — a client can never fake https.
            forwarded_proto: ForwardedProto::FixedHttp,
            // MIG-9 fail closed: `none` until config proves a trusted
            // source — `cf-connecting-ip` is never forged for clients.
            identity_proxies: vec![],
            client_ip: ClientIpPolicy::None,
            geoip: None,
            ws_idle_timeout: WS_DEFAULT_IDLE_TIMEOUT,
            ws_max_duration: WS_DEFAULT_MAX_DURATION,
            ws_max_sessions: WS_DEFAULT_MAX_SESSIONS,
            ws_active: Arc::new(AtomicUsize::new(0)),
            ws_tenant_active: Arc::new(Mutex::new(HashMap::new())),
            ws_max_per_tenant: WS_DEFAULT_MAX_PER_TENANT,
            logs: std::sync::OnceLock::new(),
            dev_catch_all: std::sync::OnceLock::new(),
            preview_auth: Arc::new(PreviewAuth::default()),
            wc: Arc::new(crate::wc::Store::new()),
            flights: crate::wc::Flights::default(),
            traffic: crate::traffic::TrafficAnalytics::new(Default::default()),
            container_runtime_dir: std::sync::OnceLock::new(),
            pre_resolve_hook: std::sync::OnceLock::new(),
        })
    }

    /// Attach a static preview-token verifier. Later calls REPLACE the
    /// previous key (`None` closes previews) — a rotation must never be
    /// silently ignored. The running host uses
    /// [`Self::set_preview_auth_file`] instead, which additionally
    /// watches the key file for rotations.
    pub fn set_preview_auth(&self, key: Option<preview_token::PreviewTokenKey>) {
        self.preview_auth.set_static(key);
    }

    /// Attach the preview-token verifier loaded from
    /// `[preview] tokenSecretFile`: `key` is the startup-validated key
    /// and `path` is watched on every preview request, so rewriting
    /// the file (key rotation) revokes outstanding tokens and enables
    /// freshly minted ones without a host restart. A file that stops
    /// validating closes previews (fail closed) until a valid file is
    /// restored.
    pub fn set_preview_auth_file(
        &self,
        path: std::path::PathBuf,
        key: preview_token::PreviewTokenKey,
    ) {
        self.preview_auth.set_file(path, key);
    }

    /// Attach the dev-mode catch-all allow-list (once; default off).
    /// `of dev` sets it after construction, like `set_log_hub`.
    pub fn set_dev_catch_all(&self, allowed_hosts: Vec<String>) {
        let _ = self.dev_catch_all.set(allowed_hosts);
    }

    /// Standalone containers: set the runner socket root (once; later
    /// calls are ignored).
    pub fn set_container_runtime_dir(&self, dir: std::path::PathBuf) {
        let _ = self.container_runtime_dir.set(dir);
    }

    /// Install the pre-resolve test hook (tests only; later calls are ignored).
    #[doc(hidden)]
    pub fn set_pre_resolve_hook_for_tests(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.pre_resolve_hook.set(hook);
    }

    /// Runner socket path for one container port:
    /// `<runtime_dir>/<tenantId>/<containerId>/<portName>.sock`. Every
    /// tenant-controlled piece must be one normal path component before the
    /// join (defense in depth behind compute.desired validation), so a
    /// malformed route can never dial a `.`/`..`-escaped socket.
    fn container_socket(
        &self,
        target: &crate::route::ContainerRoute,
    ) -> Option<std::path::PathBuf> {
        let file = format!("{}.sock", target.port_name);
        if !crate::wf_delete::is_single_component(&target.tenant_id)
            || !crate::wf_delete::is_single_component(&target.container_id)
            || !crate::wf_delete::is_single_component(&file)
        {
            return None;
        }
        Some(
            self.container_runtime_dir
                .get()
                .cloned()
                .unwrap_or_else(|| std::path::PathBuf::from(DEFAULT_CONTAINER_RUNTIME_DIR))
                .join(&target.tenant_id)
                .join(&target.container_id)
                .join(file),
        )
    }

    /// Attach the worker-log hub (once; later calls are ignored).
    pub fn set_log_hub(&self, hub: Arc<crate::logs::LogHub>) {
        let _ = self.logs.set(hub);
    }

    /// W4-r2: bound the serialized-switch hold. Default 10s covers a
    /// workerd drain+launch+ready gap (~5s observed) with margin, while
    /// never exceeding one client-visible retry cadence; 256 reqs /
    /// 32MiB declared per tenant bounds memory under a burst.
    pub fn with_switch_hold(
        self: &Arc<Self>,
        budget: Duration,
        max_reqs: usize,
        max_bytes: usize,
    ) -> Arc<Self> {
        // Rebuild with overrides — IngressState is created once at
        // startup, so a rebuild is cheaper than interior mutability.
        let next = Self::new(
            self.registry.clone(),
            self.request_timeout,
            self.connect_timeout,
            self.max_body_bytes,
        );
        // SAFETY-of-shape: fields are private; construct directly.
        Arc::new(IngressState {
            routes: ArcSwap::new(self.routes.load_full()),
            registry: next.registry.clone(),
            request_timeout: next.request_timeout,
            connect_timeout: next.connect_timeout,
            max_body_bytes: next.max_body_bytes,
            switch_hold_budget: budget,
            switch_hold_max_reqs: max_reqs,
            switch_hold_max_bytes: max_bytes,
            forwarded_proto: self.forwarded_proto.clone(),
            identity_proxies: self.identity_proxies.clone(),
            client_ip: self.client_ip.clone(),
            geoip: self.geoip.clone(),
            ws_idle_timeout: self.ws_idle_timeout,
            ws_max_duration: self.ws_max_duration,
            ws_max_sessions: self.ws_max_sessions,
            ws_active: self.ws_active.clone(),
            ws_tenant_active: self.ws_tenant_active.clone(),
            ws_max_per_tenant: self.ws_max_per_tenant,
            panic_once: std::sync::atomic::AtomicBool::new(false),
            logs: match self.logs.get() {
                Some(h) => {
                    let c = std::sync::OnceLock::new();
                    let _ = c.set(h.clone());
                    c
                }
                None => std::sync::OnceLock::new(),
            },
            dev_catch_all: copy_once_lock(&self.dev_catch_all),
            preview_auth: self.preview_auth.clone(),
            wc: self.wc.clone(),
            flights: self.flights.clone(),
            traffic: self.traffic.clone(),
            container_runtime_dir: copy_once_lock(&self.container_runtime_dir),
            pre_resolve_hook: copy_once_lock(&self.pre_resolve_hook),
        })
    }

    /// MIG-7: install the forwarded-proto policy resolved from
    /// `[ingress]` config (rebuild pattern, same as
    /// [`Self::with_switch_hold`]).
    pub fn with_forwarded_proto(self: &Arc<Self>, policy: ForwardedProto) -> Arc<Self> {
        Arc::new(IngressState {
            routes: ArcSwap::new(self.routes.load_full()),
            registry: self.registry.clone(),
            request_timeout: self.request_timeout,
            connect_timeout: self.connect_timeout,
            max_body_bytes: self.max_body_bytes,
            switch_hold_budget: self.switch_hold_budget,
            switch_hold_max_reqs: self.switch_hold_max_reqs,
            switch_hold_max_bytes: self.switch_hold_max_bytes,
            forwarded_proto: policy,
            identity_proxies: self.identity_proxies.clone(),
            client_ip: self.client_ip.clone(),
            geoip: self.geoip.clone(),
            ws_idle_timeout: self.ws_idle_timeout,
            ws_max_duration: self.ws_max_duration,
            ws_max_sessions: self.ws_max_sessions,
            ws_active: self.ws_active.clone(),
            ws_tenant_active: self.ws_tenant_active.clone(),
            ws_max_per_tenant: self.ws_max_per_tenant,
            panic_once: std::sync::atomic::AtomicBool::new(false),
            logs: match self.logs.get() {
                Some(h) => {
                    let c = std::sync::OnceLock::new();
                    let _ = c.set(h.clone());
                    c
                }
                None => std::sync::OnceLock::new(),
            },
            dev_catch_all: copy_once_lock(&self.dev_catch_all),
            preview_auth: self.preview_auth.clone(),
            wc: self.wc.clone(),
            flights: self.flights.clone(),
            traffic: self.traffic.clone(),
            container_runtime_dir: copy_once_lock(&self.container_runtime_dir),
            pre_resolve_hook: copy_once_lock(&self.pre_resolve_hook),
        })
    }

    /// MIG-9: install the client-IP policy resolved from
    /// `[ingress.clientIp]` config (rebuild pattern, same as
    /// [`Self::with_forwarded_proto`]).
    pub fn with_client_ip(self: &Arc<Self>, policy: ClientIpPolicy) -> Arc<Self> {
        self.with_client_ip_and_identity_proxies(policy, self.identity_proxies.clone())
    }

    pub fn with_client_ip_and_identity_proxies(
        self: &Arc<Self>,
        policy: ClientIpPolicy,
        identity_proxies: Vec<std::net::IpAddr>,
    ) -> Arc<Self> {
        Arc::new(IngressState {
            routes: ArcSwap::new(self.routes.load_full()),
            registry: self.registry.clone(),
            request_timeout: self.request_timeout,
            connect_timeout: self.connect_timeout,
            max_body_bytes: self.max_body_bytes,
            switch_hold_budget: self.switch_hold_budget,
            switch_hold_max_reqs: self.switch_hold_max_reqs,
            switch_hold_max_bytes: self.switch_hold_max_bytes,
            forwarded_proto: self.forwarded_proto.clone(),
            identity_proxies,
            client_ip: policy,
            geoip: self.geoip.clone(),
            ws_idle_timeout: self.ws_idle_timeout,
            ws_max_duration: self.ws_max_duration,
            ws_max_sessions: self.ws_max_sessions,
            ws_active: self.ws_active.clone(),
            ws_tenant_active: self.ws_tenant_active.clone(),
            ws_max_per_tenant: self.ws_max_per_tenant,
            panic_once: std::sync::atomic::AtomicBool::new(false),
            logs: match self.logs.get() {
                Some(h) => {
                    let c = std::sync::OnceLock::new();
                    let _ = c.set(h.clone());
                    c
                }
                None => std::sync::OnceLock::new(),
            },
            dev_catch_all: copy_once_lock(&self.dev_catch_all),
            preview_auth: self.preview_auth.clone(),
            wc: self.wc.clone(),
            flights: self.flights.clone(),
            traffic: self.traffic.clone(),
            container_runtime_dir: copy_once_lock(&self.container_runtime_dir),
            pre_resolve_hook: copy_once_lock(&self.pre_resolve_hook),
        })
    }

    /// Install the local GeoIP handle resolved from `[geoip]` config
    /// (rebuild pattern, same as [`Self::with_client_ip`]). `None`
    /// disables lookups entirely — `request.cf` then carries only the
    /// upstream-verified fields, exactly as before.
    pub fn with_geoip(self: &Arc<Self>, geo: Option<Arc<crate::geoip::GeoIp>>) -> Arc<Self> {
        Arc::new(IngressState {
            routes: ArcSwap::new(self.routes.load_full()),
            registry: self.registry.clone(),
            request_timeout: self.request_timeout,
            connect_timeout: self.connect_timeout,
            max_body_bytes: self.max_body_bytes,
            switch_hold_budget: self.switch_hold_budget,
            switch_hold_max_reqs: self.switch_hold_max_reqs,
            switch_hold_max_bytes: self.switch_hold_max_bytes,
            forwarded_proto: self.forwarded_proto.clone(),
            identity_proxies: self.identity_proxies.clone(),
            client_ip: self.client_ip.clone(),
            geoip: geo,
            ws_idle_timeout: self.ws_idle_timeout,
            ws_max_duration: self.ws_max_duration,
            ws_max_sessions: self.ws_max_sessions,
            ws_active: self.ws_active.clone(),
            ws_tenant_active: self.ws_tenant_active.clone(),
            ws_max_per_tenant: self.ws_max_per_tenant,
            panic_once: std::sync::atomic::AtomicBool::new(false),
            logs: match self.logs.get() {
                Some(h) => {
                    let c = std::sync::OnceLock::new();
                    let _ = c.set(h.clone());
                    c
                }
                None => std::sync::OnceLock::new(),
            },
            dev_catch_all: copy_once_lock(&self.dev_catch_all),
            preview_auth: self.preview_auth.clone(),
            wc: self.wc.clone(),
            flights: self.flights.clone(),
            traffic: self.traffic.clone(),
            container_runtime_dir: copy_once_lock(&self.container_runtime_dir),
            pre_resolve_hook: copy_once_lock(&self.pre_resolve_hook),
        })
    }

    /// WebSocket tunnel bounds (rebuild pattern, same as
    /// [`Self::with_client_ip`]). Zero values are clamped so a
    /// misconfiguration can never mean "unbounded".
    pub fn with_ws_limits(
        self: &Arc<Self>,
        idle_timeout: Duration,
        max_duration: Duration,
        max_sessions: usize,
        max_per_tenant: usize,
    ) -> Arc<Self> {
        let at_least = |d: Duration| d.max(Duration::from_millis(1));
        Arc::new(IngressState {
            routes: ArcSwap::new(self.routes.load_full()),
            registry: self.registry.clone(),
            request_timeout: self.request_timeout,
            connect_timeout: self.connect_timeout,
            max_body_bytes: self.max_body_bytes,
            switch_hold_budget: self.switch_hold_budget,
            switch_hold_max_reqs: self.switch_hold_max_reqs,
            switch_hold_max_bytes: self.switch_hold_max_bytes,
            forwarded_proto: self.forwarded_proto.clone(),
            identity_proxies: self.identity_proxies.clone(),
            client_ip: self.client_ip.clone(),
            geoip: self.geoip.clone(),
            ws_idle_timeout: at_least(idle_timeout),
            ws_max_duration: at_least(max_duration),
            ws_max_sessions: max_sessions.max(1),
            ws_active: self.ws_active.clone(),
            ws_tenant_active: self.ws_tenant_active.clone(),
            ws_max_per_tenant: max_per_tenant.max(1),
            panic_once: std::sync::atomic::AtomicBool::new(false),
            logs: match self.logs.get() {
                Some(h) => {
                    let c = std::sync::OnceLock::new();
                    let _ = c.set(h.clone());
                    c
                }
                None => std::sync::OnceLock::new(),
            },
            dev_catch_all: copy_once_lock(&self.dev_catch_all),
            preview_auth: self.preview_auth.clone(),
            wc: self.wc.clone(),
            flights: self.flights.clone(),
            traffic: self.traffic.clone(),
            container_runtime_dir: copy_once_lock(&self.container_runtime_dir),
            pre_resolve_hook: copy_once_lock(&self.pre_resolve_hook),
        })
    }

    /// Swap the route table (converge output).
    pub fn set_routes(&self, table: RouteTable) {
        self.routes.store(Arc::new(table));
    }

    /// Converge-time publication (issue #411).
    ///
    /// `served`/`verified` are the snapshot pair [`RouteTable::from_snapshot`]
    /// takes. `routes_ready` answers whether a tenant's currently
    /// expected generation is live: when it is not, that tenant's
    /// PREVIOUS worker routes stay published — a new hostname never
    /// goes live before the generation that serves it, and a switch
    /// that latches `SwitchFailed` leaves the old table in place.
    /// Container routes and tenants without workers are published as
    /// they converge (no worker readiness applies).
    pub fn publish_converged_routes(
        &self,
        served: &snapshot_protocol::compute_desired::ComputeDesired,
        verified: &snapshot_protocol::compute_desired::ComputeDesired,
        preview_domain: Option<&str>,
        routes_ready: impl Fn(&str) -> bool,
    ) {
        let next = RouteTable::from_snapshot(served, verified, preview_domain);
        self.publish_routes(next, |tenant_id| {
            served
                .tenants
                .iter()
                .find(|t| t.tenant_id == tenant_id)
                .is_some_and(|t| !t.workers.is_empty() && !routes_ready(tenant_id))
        });
    }

    /// Publish `next`, holding back the worker routes of every tenant
    /// `hold_back` names (see [`RouteTable::publish_when_ready`]). The
    /// swap itself is atomic: a request sees either the previous table
    /// or the merged one, never a half-written map.
    pub fn publish_routes(&self, next: RouteTable, hold_back: impl Fn(&str) -> bool) {
        let previous = self.routes.load_full();
        let merged = RouteTable::publish_when_ready(&previous, next, hold_back);
        self.routes.store(Arc::new(merged));
    }

    /// Currently published route table — diagnostics and tests.
    pub fn route_table(&self) -> Arc<RouteTable> {
        self.routes.load_full()
    }
}

/// Copy a set-once value into a rebuilt [`IngressState`] (the
/// `with_*` builders construct a new struct, so every optional handle
/// must be carried over explicitly).
fn copy_once_lock<T: Clone>(src: &std::sync::OnceLock<T>) -> std::sync::OnceLock<T> {
    let out = std::sync::OnceLock::new();
    if let Some(value) = src.get() {
        let _ = out.set(value.clone());
    }
    out
}

/// Typed ingress failure → status + machine-readable code.
#[derive(Debug, thiserror::Error)]
pub enum IngressError {
    /// Malformed `Host` header.
    #[error("bad_host")]
    BadHost,
    /// Hostname has no route in the snapshot.
    #[error("unknown_host")]
    UnknownHost,
    /// Dev ingress browser request cross-site initiator metadata cannot
    /// prove a local initiator.
    #[error("dev_browser_forbidden")]
    DevBrowserForbidden,
    /// Tenant exists but cannot serve right now.
    #[error("tenant_unavailable")]
    TenantUnavailable(&'static str),
    /// Tenant circuit breaker open.
    #[error("tenant_circuit_open")]
    CircuitOpen,
    /// Scale-to-zero: the wake exceeded its deadline.
    #[error("tenant_wake_timeout")]
    WakeTimeout,
    /// Scale-to-zero: the wake launch / ready probe failed.
    #[error("tenant_wake_failed")]
    WakeFailed,
    /// Scale-to-zero: host wake capacity exhausted.
    #[error("wake_capacity")]
    WakeCapacity,
    /// Preview request without a valid token (403) — a hard stop, never a
    /// fallback to the production instance. The payload is a stable
    /// token-error code (`preview_token_missing|expired|invalid|...`).
    #[error("preview_forbidden")]
    PreviewForbidden(&'static str),
    /// Worker socket missing on the live generation.
    #[error("worker_unavailable")]
    WorkerUnavailable,
    /// Request body exceeds the configured cap.
    #[error("payload_too_large")]
    PayloadTooLarge,
    /// Could not connect / handshake to the worker process.
    #[error("upstream_connect")]
    UpstreamConnect,
    /// Upstream did not respond inside the request timeout.
    #[error("upstream_timeout")]
    UpstreamTimeout,
    /// Upstream I/O / protocol failure mid-request.
    #[error("upstream_error")]
    UpstreamError,
    /// Standalone container port socket missing / refusing (runner not
    /// up, container stopped). 503, never a crash.
    #[error("container_unavailable")]
    ContainerUnavailable,
    /// WebSocket session limit reached on this ingress.
    #[error("ws_capacity")]
    WsCapacity,
    /// Handler panic or other internal fault (boundary-caught).
    #[error("internal")]
    Internal,
}

impl IngressError {
    /// B12: stable reason token for `of_worker_exceptions_total` —
    /// only failures the host itself can attribute (never guessed).
    /// HTTP status + detail returned to the client for this error.
    pub fn status_and_detail(&self) -> (StatusCode, &str) {
        match self {
            Self::BadHost => (StatusCode::BAD_REQUEST, "malformed Host header"),
            Self::UnknownHost => (StatusCode::NOT_FOUND, "no route for host"),
            Self::DevBrowserForbidden => (
                StatusCode::FORBIDDEN,
                "cross-site browser requests are forbidden on the dev ingress",
            ),
            Self::TenantUnavailable(reason) => (StatusCode::SERVICE_UNAVAILABLE, reason),
            Self::CircuitOpen => (
                StatusCode::SERVICE_UNAVAILABLE,
                "tenant circuit breaker open",
            ),
            Self::WakeTimeout => (StatusCode::SERVICE_UNAVAILABLE, "tenant wake timed out"),
            Self::WakeFailed => (StatusCode::SERVICE_UNAVAILABLE, "tenant wake failed"),
            Self::WakeCapacity => (
                StatusCode::SERVICE_UNAVAILABLE,
                "tenant wake capacity exhausted",
            ),
            Self::PreviewForbidden(reason) => (StatusCode::FORBIDDEN, *reason),
            Self::WorkerUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "worker unavailable on this generation",
            ),
            Self::WsCapacity => (
                StatusCode::SERVICE_UNAVAILABLE,
                "websocket session capacity exhausted",
            ),
            Self::ContainerUnavailable => {
                (StatusCode::SERVICE_UNAVAILABLE, "container unavailable")
            }
            Self::PayloadTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
            Self::UpstreamConnect => (StatusCode::BAD_GATEWAY, "cannot reach worker"),
            Self::UpstreamTimeout => (StatusCode::GATEWAY_TIMEOUT, "worker response timeout"),
            Self::UpstreamError => (StatusCode::BAD_GATEWAY, "worker protocol error"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal ingress error"),
        }
    }

    /// Platform log-event code (typed, stable). None for pre-route /
    /// client-fault errors that are not worker-attributable events.
    pub fn platform_code(&self) -> Option<crate::logs::PlatformCode> {
        use crate::logs::PlatformCode as C;
        match self {
            Self::BadHost
            | Self::UnknownHost
            | Self::DevBrowserForbidden
            | Self::PayloadTooLarge
            | Self::PreviewForbidden(_)
            | Self::ContainerUnavailable => None,
            Self::TenantUnavailable(_) => Some(C::TenantUnavailable),
            Self::CircuitOpen => Some(C::CircuitOpen),
            Self::WakeTimeout => Some(C::WakeTimeout),
            Self::WakeFailed => Some(C::WakeFailed),
            Self::WakeCapacity => Some(C::WakeCapacity),
            Self::WsCapacity => Some(C::WsCapacity),
            Self::WorkerUnavailable => Some(C::WorkerUnavailable),
            Self::UpstreamConnect => Some(C::UpstreamConnect),
            Self::UpstreamTimeout => Some(C::UpstreamTimeout),
            Self::UpstreamError => Some(C::UpstreamError),
            Self::Internal => Some(C::Internal),
        }
    }

    pub fn metric_reason(&self) -> Option<&'static str> {
        match self {
            Self::UpstreamConnect => Some("connect"),
            Self::UpstreamTimeout => Some("timeout"),
            Self::UpstreamError => Some("upstream"),
            Self::WorkerUnavailable => Some("worker_unavailable"),
            Self::TenantUnavailable(_) => Some("tenant_unavailable"),
            Self::CircuitOpen => Some("circuit_open"),
            Self::WakeTimeout => Some("wake_timeout"),
            Self::WakeFailed => Some("wake_failed"),
            Self::WakeCapacity => Some("wake_capacity"),
            Self::WsCapacity => Some("ws_capacity"),
            Self::ContainerUnavailable => Some("container_unavailable"),
            Self::PayloadTooLarge => Some("payload_too_large"),
            Self::PreviewForbidden(_) => Some("preview_forbidden"),
            _ => Some("error"),
        }
    }
}

impl IntoResponse for IngressError {
    fn into_response(self) -> Response {
        let (status, detail) = self.status_and_detail();
        let code = self.to_string();
        let mut response = (
            status,
            axum::Json(serde_json::json!({
                "error": { "code": code, "message": detail }
            })),
        )
            .into_response();
        response.headers_mut().insert(
            "x-of-error",
            HeaderValue::from_str(&code).unwrap_or(HeaderValue::from_static("ingress")),
        );
        response.headers_mut().insert(
            header::RETRY_AFTER,
            HeaderValue::from_static(if status == StatusCode::SERVICE_UNAVAILABLE {
                "1"
            } else {
                "0"
            }),
        );
        response
    }
}

/// Axum router over `state`; serve with
/// `into_make_service_with_connect_info::<SocketAddr>()`.
pub fn router(state: Arc<IngressState>) -> Router {
    Router::new().fallback(any(proxy)).with_state(state)
}

/// Default deadline for reading a complete HTTP/1 request head on a new
/// connection or the next keep-alive request.
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Default cap on concurrent TCP connections served by the ingress.
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;
/// Default interval between HTTP/2 keep-alive probes.
pub const DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Default time an HTTP/2 peer may fail to answer a keep-alive probe.
pub const DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default maximum concurrent HTTP/2 streams per connection.
pub const DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS: u32 = 128;
/// Backoff after an `accept` error so a persistent failure cannot spin.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Connection bounds for the tenant HTTP ingress listener.
#[derive(Clone, Debug)]
pub struct ServeLimits {
    /// Concurrent TCP connections served at once. A connection over the
    /// cap is closed immediately; the permit is held for its lifetime.
    pub max_connections: usize,
    /// HTTP/1 request-head read deadline.
    pub header_read_timeout: Duration,
    /// HTTP/2 keep-alive probe interval.
    pub http2_keep_alive_interval: Duration,
    /// HTTP/2 keep-alive probe timeout.
    pub http2_keep_alive_timeout: Duration,
    /// HTTP/2 maximum concurrent streams per connection.
    pub http2_max_concurrent_streams: u32,
}

impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            http2_keep_alive_interval: DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL,
            http2_keep_alive_timeout: DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
            http2_max_concurrent_streams: DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS,
        }
    }
}

/// Serve the ingress on `listener` with default connection limits until
/// `shutdown` resolves.
pub async fn serve(
    listener: TcpListener,
    state: Arc<IngressState>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    serve_with_limits(listener, state, shutdown, ServeLimits::default()).await
}

/// Serve the ingress on `listener` with explicit connection limits until
/// `shutdown` resolves; stops accepting first so in-flight proxied
/// requests can drain.
///
/// `axum::serve` accepts every connection and starts an unbounded task
/// without installing a hyper timer: hyper's HTTP/1 `header_read_timeout`
/// is inert without one. This loop installs a timer on both protocol
/// builders, enforces a connection semaphore for the connection's whole
/// lifetime, and keeps WebSocket upgrades working.
pub async fn serve_with_limits(
    listener: TcpListener,
    state: Arc<IngressState>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    limits: ServeLimits,
) -> io::Result<()> {
    use futures_util::FutureExt;
    use tower::Service as _;

    let max_connections = limits.max_connections.max(1);
    let permits = Arc::new(tokio::sync::Semaphore::new(max_connections));
    let mut make_service = router(state).into_make_service_with_connect_info::<SocketAddr>();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (close_tx, close_rx) = tokio::sync::watch::channel(());
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        let (stream, peer) = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!(%error, "ingress accept failed; retrying");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            },
        };
        // The permit rides inside the IO wrapper, so it is held for the
        // life of the connection including a promoted WebSocket upgrade
        // and released when the socket/upgraded tunnel ends. At the cap
        // the accepted socket is dropped immediately instead of spawning
        // unbounded tasks and descriptors.
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            crate::metrics::registry().inc("of_host_ingress_connection_rejected_total", &[], 1.0);
            tracing::debug!(
                %peer,
                cap = max_connections,
                "ingress connection cap reached"
            );
            drop(stream);
            continue;
        };
        let stream = IngressStream {
            inner: stream,
            _permit: permit,
        };
        let service = match make_service.call(peer).await {
            Ok(service) => service,
            // `IntoMakeServiceWithConnectInfo` is infallible.
            Err(error) => match error {},
        };
        let hyper_service = TowerToHyperService::new(service);
        let mut conn_shutdown = shutdown_rx.clone();
        let close_rx = close_rx.clone();
        let limits = limits.clone();
        tokio::spawn(async move {
            let mut builder =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
            builder
                .http1()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(limits.header_read_timeout)
                .http2()
                .timer(hyper_util::rt::TokioTimer::new())
                .enable_connect_protocol()
                .keep_alive_interval(Some(limits.http2_keep_alive_interval))
                .keep_alive_timeout(limits.http2_keep_alive_timeout)
                .max_concurrent_streams(Some(limits.http2_max_concurrent_streams.max(1)));
            let conn = builder.serve_connection_with_upgrades(
                hyper_util::rt::TokioIo::new(stream),
                hyper_service,
            );
            let mut conn = std::pin::pin!(conn);
            let mut signal_closed = std::pin::pin!(async move {
                let _ = conn_shutdown.changed().await;
            }
            .fuse());
            loop {
                tokio::select! {
                    result = conn.as_mut() => {
                        if let Err(error) = result {
                            tracing::debug!(%peer, %error, "ingress connection ended");
                        }
                        break;
                    }
                    _ = &mut signal_closed => {
                        conn.as_mut().graceful_shutdown();
                    }
                }
            }
            drop(close_rx);
        });
    }

    // Stop accepting, tell live connections to drain, then wait for them.
    drop(listener);
    let _ = shutdown_tx.send(true);
    drop(close_rx);
    close_tx.closed().await;
    Ok(())
}

/// TCP stream wrapper holding the connection-cap permit. Keeping the
/// permit on the IO object makes it survive a hyper upgrade, where the
/// connection future resolves and the raw socket moves to the tunnel
/// task, and release only when that final owner drops the socket.
struct IngressStream {
    inner: tokio::net::TcpStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl AsyncRead for IngressStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for IngressStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

type UpstreamBody = http_body_util::combinators::UnsyncBoxBody<Bytes, axum::Error>;

/// Raw request host before normalization. RFC 9112 §3.2.2: when the
/// request-target is absolute-form, the origin server MUST ignore the
/// `Host` header and use the URI authority; origin-form requests
/// (HTTP/1.1) carry the host in `Host`, and h2/h3 carry `:authority`
/// which hyper exposes as `uri.authority()`.
fn raw_request_host(req: &Request) -> Option<String> {
    req.uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            req.headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
}

fn request_host(req: &Request) -> Option<String> {
    normalize_host(&raw_request_host(req)?)
}

fn bracketed_ipv6_loopback(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > crate::route::MAX_HOST_LEN + 64 || !raw.starts_with('[') {
        return None;
    }
    let end = raw.find(']')?;
    let rest = &raw[end + 1..];
    let valid_tail = rest.is_empty()
        || rest
            .strip_prefix(':')
            .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
    if !valid_tail {
        return None;
    }
    let ip: std::net::Ipv6Addr = raw[1..end].parse().ok()?;
    ip.is_loopback().then(|| ip.to_string())
}

/// Host normalization for the ingress. Production keeps the route
/// parser's strict authority shape; bracketed IPv6 loopback is
/// recognized only while the dev catch-all is explicitly enabled.
fn ingress_request_host(state: &IngressState, req: &Request) -> Option<String> {
    request_host(req).or_else(|| {
        state.dev_catch_all.get()?;
        bracketed_ipv6_loopback(&raw_request_host(req)?)
    })
}

/// Whether `host` is on the dev allow-list. Besides exact entries, any
/// `*.localhost` name passes when `localhost` itself is listed: resolvers
/// and browsers pin that whole namespace to loopback (RFC 6761), so it is
/// not a DNS-rebinding vector, and `app.localhost:8787` is a common way to
/// reach `of dev`.
fn dev_host_allowed(allowed: &[String], host: &str) -> bool {
    allowed.iter().any(|candidate| candidate == host)
        || (host.len() > ".localhost".len()
            && host.ends_with(".localhost")
            && allowed.iter().any(|candidate| candidate == "localhost"))
}

fn dev_catch_all_target<'a>(
    state: &IngressState,
    routes: &'a RouteTable,
    host: &str,
) -> Option<&'a crate::route::RouteTarget> {
    let allowed = state.dev_catch_all.get()?;
    if !dev_host_allowed(allowed, host) {
        return None;
    }
    routes.catch_all()
}

fn origin_host(origin: &str) -> Option<String> {
    let url = reqwest::Url::parse(origin).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let host = url.host_str()?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(ip.to_string());
    }
    normalize_host(host).or_else(|| bracketed_ipv6_loopback(host))
}

fn dev_browser_request_forbidden(state: &IngressState, req: &Request) -> bool {
    let Some(allowed_hosts) = state.dev_catch_all.get() else {
        return false;
    };
    let Some(host) = ingress_request_host(state, req) else {
        return false;
    };

    for value in req.headers().get_all("sec-fetch-site").iter() {
        let Ok(text) = value.to_str() else {
            return true;
        };
        match text.trim().to_ascii_lowercase().as_str() {
            "cross-site" => return true,
            "same-origin" | "same-site" | "none" => {}
            _ => return true,
        }
    }

    let mut origins = req.headers().get_all(header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return false;
    };
    if origins.next().is_some() {
        return true;
    }
    let Ok(origin) = origin.to_str() else {
        return true;
    };
    let Some(origin_host) = origin_host(origin) else {
        return true;
    };
    origin_host != host && !dev_host_allowed(allowed_hosts, &origin_host)
}

/// Build the immutable traffic-analytics dimensions for a routable
/// request. This intentionally repeats the lightweight host/route lookup
/// done by `proxy_inner`: it never influences routing, and an atomic route
/// swap can only make one boundary sample missing or attributed to the
/// older route's path gate.
fn traffic_exchange_for(
    state: &Arc<IngressState>,
    peer: &SocketAddr,
    req: &Request,
) -> Option<Arc<crate::traffic::TrafficExchange>> {
    let host = ingress_request_host(state, req)?;
    let routes = state.routes.load();
    let target = routes
        .lookup(&host)
        .or_else(|| dev_catch_all_target(state, routes.as_ref(), &host))?;
    let collect_paths = target
        .as_worker()
        .is_some_and(|worker| worker.traffic_collect_paths);
    let path = collect_paths.then(|| crate::traffic::normalize_path(req.uri().path()));
    let client_ip = geoip_lookup_ip(&state.client_ip, &peer.ip(), req.headers());
    let country = client_ip.and_then(|ip| {
        state
            .geoip
            .as_deref()
            .and_then(|geo| geo.lookup(ip))
            .and_then(|record| record.country)
    });
    let user_agent = req
        .headers()
        .get(header::USER_AGENT)
        .map(|value| value.as_bytes());
    Some(state.traffic().begin_exchange(
        &host,
        req.method(),
        path,
        country.as_deref(),
        client_ip,
        user_agent,
    ))
}

async fn proxy(
    State(state): State<Arc<IngressState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
) -> Result<Response, IngressError> {
    // Hard boundary: a panic inside the handler must surface as a typed
    // 500 — never as an aborted connection task (which shows up client-
    // side as a bare TCP reset with no typed error).
    use futures_util::FutureExt;
    // Captured before `req` moves: only platform-generated errors are
    // ever rendered as an HTML page (worker responses pass through).
    let html = crate::error_page::wants_html(req.headers());
    let host_hint = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let dev_forbidden = dev_browser_request_forbidden(&state, &req);
    let traffic = if dev_forbidden {
        None
    } else {
        traffic_exchange_for(&state, &peer, &req)
    };
    if let Some(exchange) = &traffic {
        req.extensions_mut().insert(exchange.clone());
    }
    let result = if dev_forbidden {
        Err(IngressError::DevBrowserForbidden)
    } else {
        let inner = std::panic::AssertUnwindSafe(proxy_inner(state, peer, req));
        match inner.catch_unwind().await {
            Ok(result) => result,
            Err(_) => {
                tracing::error!("ingress handler panicked");
                Err(IngressError::Internal)
            }
        }
    };
    match result {
        Ok(response) => Ok(match traffic {
            Some(exchange) => crate::traffic::wrap_response(response, exchange),
            None => response,
        }),
        Err(err) => {
            let response = error_response(err, html, host_hint.as_deref());
            Ok(match traffic {
                Some(exchange) => crate::traffic::wrap_response(response, exchange),
                None => response,
            })
        }
    }
}

/// Build the response for a platform-generated error: JSON by default,
/// the branded HTML page for browsers. Both carry `x-of-error` and the
/// same request id.
fn error_response(err: IngressError, html: bool, host: Option<&str>) -> Response {
    let request_id = crate::error_page::new_request_id();
    let code = err.to_string();
    let (status, detail) = err.status_and_detail();
    let detail = detail.to_owned();
    let mut response = if html {
        let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let body = crate::error_page::render(status.as_u16(), &code, host, &request_id, &now);
        let mut r = (status, body).into_response();
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        r.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    } else {
        (
            status,
            axum::Json(serde_json::json!({
                "error": { "code": code, "message": detail, "request_id": request_id }
            })),
        )
            .into_response()
    };
    let headers = response.headers_mut();
    headers.insert(
        "x-of-error",
        HeaderValue::from_str(&code).unwrap_or(HeaderValue::from_static("ingress")),
    );
    headers.insert(
        header::RETRY_AFTER,
        HeaderValue::from_static(if status == StatusCode::SERVICE_UNAVAILABLE {
            "1"
        } else {
            "0"
        }),
    );
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        headers.insert("x-request-id", v);
    }
    response
}

/// Validate the signed preview token for `binding` and strip it from the
/// request before it reaches the worker.
///
/// The token can arrive in the query string (a shareable link) or in the
/// host-scoped bootstrap cookie. Either way it is removed from the
/// forwarded request: preview credentials are host-internal. Returns the
/// `Set-Cookie` value to add when the token came from the query string,
/// so a browser can load the page's subresources without re-attaching the
/// query parameter.
fn authorize_preview(
    state: &IngressState,
    req: &mut Request,
    binding: &PreviewBinding,
) -> Result<Option<String>, IngressError> {
    // Re-loads (and re-validates) the key file when it rotated since
    // the previous preview request, and fails closed when it no
    // longer validates — a revoked key never keeps verifying.
    let key = state
        .preview_auth
        .current_key()
        .ok_or(IngressError::PreviewForbidden("preview_auth_unconfigured"))?;
    let now = chrono::Utc::now().timestamp().max(0) as u64;

    // 1. Query token (and remove the parameter unconditionally: a
    //    malformed/duplicate token must not reach the worker either).
    let original_query = req.uri().query().unwrap_or_default().to_string();
    let (query_token, remaining_query) = preview_token::take_from_query(&original_query);
    if remaining_query != original_query {
        rewrite_query(req.uri_mut(), &remaining_query)?;
    }

    // 2. Bootstrap cookie (read, then strip from the forwarded headers).
    let raw_cookie = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let cookie_token = raw_cookie
        .as_deref()
        .and_then(preview_token::take_from_cookie);
    if let Some(raw) = raw_cookie {
        match preview_token::strip_cookie(&raw) {
            Some(rest) if rest == raw => {} // no credential in this header
            Some(rest) => {
                let value = HeaderValue::from_str(&rest).map_err(|_| IngressError::Internal)?;
                req.headers_mut().insert(header::COOKIE, value);
            }
            None => {
                req.headers_mut().remove(header::COOKIE);
            }
        }
    }

    let (token, from_query) = match (query_token, cookie_token) {
        (Some(token), _) => (token, true),
        (None, Some(token)) => (token, false),
        (None, None) => {
            return Err(IngressError::PreviewForbidden("preview_token_missing"));
        }
    };
    key.verify(&binding.version_id, &binding.worker_id, &token, now)
        .map_err(|e| IngressError::PreviewForbidden(e.code()))?;
    Ok(from_query.then(|| preview_token::bootstrap_cookie(&token, now)))
}

/// Replace a request URI's query string, preserving the path.
fn rewrite_query(uri: &mut axum::http::Uri, query: &str) -> Result<(), IngressError> {
    let mut parts = uri.clone().into_parts();
    let path = parts
        .path_and_query
        .as_ref()
        .map(|pq| pq.path())
        .unwrap_or("/");
    let path_and_query = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    parts.path_and_query = Some(path_and_query.parse().map_err(|_| IngressError::Internal)?);
    *uri = axum::http::Uri::from_parts(parts).map_err(|_| IngressError::Internal)?;
    Ok(())
}

#[derive(Clone)]
struct ResolvedGeo(Option<crate::geoip::GeoRecord>);
impl crate::geoip::GeoLookup for ResolvedGeo {
    fn lookup(&self, _: std::net::IpAddr) -> Option<crate::geoip::GeoRecord> {
        self.0.clone()
    }
}

async fn proxy_inner(
    state: Arc<IngressState>,
    peer: SocketAddr,
    mut req: Request,
) -> Result<Response, IngressError> {
    if state
        .panic_once
        .swap(false, std::sync::atomic::Ordering::SeqCst)
    {
        panic!("ingress panic injection");
    }
    // Host resolution: origin-form carries `Host`; absolute-form and
    // h2/h3 `:authority` expose the target in `uri.authority()`, which
    // wins over `Host` per RFC 9112 §3.2.2.
    let host = ingress_request_host(&state, &req).ok_or(IngressError::BadHost)?;
    let routes = state.routes.load();
    let target = routes
        .lookup(&host)
        .or_else(|| dev_catch_all_target(&state, routes.as_ref(), &host))
        .ok_or(IngressError::UnknownHost)?;
    // PREVIEW ACCESS: a preview hostname is authenticated BEFORE any
    // tenant work. Missing/expired/mismatched tokens are a hard 403 —
    // there is no anonymous mode and no fallback to the production
    // instance. The token is accepted from the query string (a shareable
    // link) or from the host-scoped bootstrap cookie, and is stripped
    // from the forwarded request either way.
    let preview_set_cookie = match target.as_worker().and_then(|w| w.preview.as_ref()) {
        Some(binding) => authorize_preview(&state, &mut req, binding)?,
        None => None,
    };

    // Only an explicitly configured direct identity proxy may assert this
    // value. XFF trust by itself never authenticates a user.
    let identity = take_edge_identity(&mut req, peer.ip(), &state.identity_proxies);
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
            host: &host,
            req: &req,
        };
        if let Some(status) = state.traffic.security.check(policy, target, visitor) {
            return Ok((
                if status == 429 {
                    StatusCode::TOO_MANY_REQUESTS
                } else {
                    StatusCode::FORBIDDEN
                },
                [("cache-control", "no-store")],
            )
                .into_response());
        }
        req.extensions_mut().insert(ResolvedGeo(record));
    }
    let target = match target {
        crate::route::RouteTarget::Worker(w) => w,
        crate::route::RouteTarget::Container(ctr) => {
            let ctr = ctr.clone();
            drop(routes);
            return proxy_container(state, peer, req, &host, &ctr).await;
        }
    };

    // B12: request accounting starts once routing resolves to a
    // concrete platform worker_id — pre-route failures (bad/unknown
    // host) have no worker label and are not worker metrics.
    let mut metric = crate::metrics::RequestMetric::begin(&target.worker_id);
    let logs = state.logs.get().cloned();
    // Workers Cache: preview hosts stay uncached (their auth/stamp contract
    // is applied after the proxy and must never be bypassed). HEAD is not
    // converted yet, so only GET participates.
    let cache = match (&target.preview, target.cache.clone()) {
        (None, Some(cfg)) if cfg.enabled => crate::wc::key_plan(
            &target.tenant_id,
            &target.worker_id,
            &target.version_id,
            cfg.cross_version_cache,
            crate::wc::DEFAULT_ENTRYPOINT,
            cfg.key
                .as_ref()
                .map(|k| k.include_query.as_slice())
                .unwrap_or(&[]),
            cfg.key
                .as_ref()
                .map(|k| k.exclude_query.as_slice())
                .unwrap_or(&[]),
            req.uri(),
            req.method(),
        )
        .map(|plan| (plan, req.headers().clone(), req.uri().path().to_string())),
        _ => None,
    };
    let now = std::time::SystemTime::now();
    let mut flight = None;
    let mut stale_entry: Option<crate::wc::Entry> = None;
    let req_range = req
        .headers()
        .get(axum::http::header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let cache_head = cache.as_ref().map(|(p, _, _)| p.head).unwrap_or(false);
    let req_bypass = crate::wc::request_bypass(req.headers());
    if let Some((plan, headers, path)) = &cache {
        if !req_bypass {
            match state.wc.get_tiered(&plan.key, headers, now).await {
                crate::wc::Lookup::Hit(entry) => {
                    wc_metric("hit");
                    return Ok(crate::wc::response(
                        &entry,
                        plan.head,
                        crate::wc::Status::Hit,
                        now,
                        req_range.as_deref(),
                    ));
                }
                crate::wc::Lookup::Updating(entry) => {
                    // Serve the stale copy now; refresh it once per key in the background
                    // (single-flight). Followers share the in-flight refresh and still get
                    // the stored copy immediately.
                    if let crate::wc::FlightEntry::Leader(guard) = state.flights.enter(&plan.key) {
                        let bg_state = state.clone();
                        let mut bg_req = clone_get(&req);
                        if plan.head {
                            *bg_req.method_mut() = Method::GET;
                        }
                        let bg_host = host.clone();
                        let bg_target = target.clone();
                        let bg_plan = plan.clone();
                        let bg_headers = headers.clone();
                        let bg_path = path.clone();
                        tokio::spawn(async move {
                            let mut m = crate::metrics::RequestMetric::begin(&bg_target.worker_id);
                            if let Ok(r) = handle_routed(
                                bg_state.clone(),
                                peer,
                                bg_req,
                                &bg_host,
                                &bg_target,
                                &mut m,
                            )
                            .await
                            {
                                let _ = cache_store(
                                    &bg_state,
                                    &bg_plan,
                                    &bg_headers,
                                    &bg_path,
                                    r,
                                    bg_plan.head,
                                    false,
                                )
                                .await;
                            }
                            drop(guard);
                        });
                    }
                    wc_metric("updating");
                    return Ok(crate::wc::response(
                        &entry,
                        plan.head,
                        crate::wc::Status::Updating,
                        now,
                        req_range.as_deref(),
                    ));
                }
                crate::wc::Lookup::Stale(entry) => stale_entry = Some(entry),
                _ => {}
            }
        }
        // Collapse concurrent misses for this key on this pod.
        match state.flights.enter(&plan.key) {
            crate::wc::FlightEntry::Follower(n) => {
                crate::wc::Flights::wait(n, std::time::Duration::from_secs(10)).await;
                if !req_bypass {
                    match state
                        .wc
                        .get_tiered(&plan.key, headers, std::time::SystemTime::now())
                        .await
                    {
                        crate::wc::Lookup::Hit(entry) => {
                            wc_metric("hit");
                            return Ok(crate::wc::response(
                                &entry,
                                plan.head,
                                crate::wc::Status::Hit,
                                std::time::SystemTime::now(),
                                req_range.as_deref(),
                            ));
                        }
                        crate::wc::Lookup::Updating(entry) => {
                            // Serve the stale copy now; refresh it once per key in the background
                            // (single-flight). Followers share the in-flight refresh and still get
                            // the stored copy immediately.
                            if let crate::wc::FlightEntry::Leader(guard) =
                                state.flights.enter(&plan.key)
                            {
                                let bg_state = state.clone();
                                let mut bg_req = clone_get(&req);
                                if plan.head {
                                    *bg_req.method_mut() = Method::GET;
                                }
                                let bg_host = host.clone();
                                let bg_target = target.clone();
                                let bg_plan = plan.clone();
                                let bg_headers = headers.clone();
                                let bg_path = path.clone();
                                tokio::spawn(async move {
                                    let mut m =
                                        crate::metrics::RequestMetric::begin(&bg_target.worker_id);
                                    if let Ok(r) = handle_routed(
                                        bg_state.clone(),
                                        peer,
                                        bg_req,
                                        &bg_host,
                                        &bg_target,
                                        &mut m,
                                    )
                                    .await
                                    {
                                        let _ = cache_store(
                                            &bg_state,
                                            &bg_plan,
                                            &bg_headers,
                                            &bg_path,
                                            r,
                                            bg_plan.head,
                                            false,
                                        )
                                        .await;
                                    }
                                    drop(guard);
                                });
                            }
                            wc_metric("updating");
                            return Ok(crate::wc::response(
                                &entry,
                                plan.head,
                                crate::wc::Status::Updating,
                                now,
                                req_range.as_deref(),
                            ));
                        }
                        crate::wc::Lookup::Stale(entry) => stale_entry = Some(entry),
                        _ => {}
                    }
                }
                // Leader failed to store: fall through as an uncached
                // request rather than blocking again.
            }
            crate::wc::FlightEntry::Leader(g) => flight = Some(g),
        }
        // CF converts a cold HEAD to GET so the full body is stored.
        if plan.head {
            *req.method_mut() = Method::GET;
        }
    }
    match handle_routed(
        state.clone(),
        peer,
        req,
        host.as_str(),
        &target,
        &mut metric,
    )
    .await
    {
        Ok(mut r) => {
            if r.status().is_server_error() {
                if let Some(entry) = &stale_entry {
                    wc_metric("stale");
                    return Ok(crate::wc::response(
                        entry,
                        cache_head,
                        crate::wc::Status::Stale,
                        now,
                        req_range.as_deref(),
                    ));
                }
            }
            if let Some((plan, req_headers, path)) = &cache {
                r = cache_store(&state, plan, req_headers, path, r, plan.head, req_bypass).await?;
            }
            // PREVIEW: a preview response is ALWAYS labelled, so a client
            // (or the app itself) can never mistake preview output for
            // production. Worker-supplied `x-of-*` headers were scrubbed
            // upstream, so these values are host-authored.
            if let Some(binding) = &target.preview {
                if let Ok(value) = HeaderValue::from_str(&binding.version_id) {
                    r.headers_mut().insert(
                        axum::http::HeaderName::from_static("x-of-preview-version"),
                        value,
                    );
                }
                r.headers_mut().insert(
                    axum::http::HeaderName::from_static("x-of-preview"),
                    HeaderValue::from_static("1"),
                );
                // The preview URL carries a bearer token in its query
                // string: never leak it to third parties through the
                // Referer header, and keep tokenized preview URLs out of
                // search indexes.
                r.headers_mut().insert(
                    axum::http::HeaderName::from_static("referrer-policy"),
                    HeaderValue::from_static("strict-origin-when-cross-origin"),
                );
                r.headers_mut().insert(
                    axum::http::HeaderName::from_static("x-robots-tag"),
                    HeaderValue::from_static("noindex, nofollow"),
                );
                // Bootstrap the host-scoped cookie so a browser can load
                // subresources without re-attaching the query token.
                if let Some(cookie) = preview_set_cookie {
                    if let Ok(value) = HeaderValue::from_str(&cookie) {
                        r.headers_mut().append(header::SET_COOKIE, value);
                    }
                }
            }
            Ok(r)
        }
        Err(e) => {
            if let Some(entry) = &stale_entry {
                wc_metric("stale");
                return Ok(crate::wc::response(
                    entry,
                    cache_head,
                    crate::wc::Status::Stale,
                    now,
                    req_range.as_deref(),
                ));
            }
            metric.finish(None, e.metric_reason());
            // Platform-authored record (never tenant text); the hub
            // coalesces per (worker, code) and bounds everything, so a
            // flood of failing requests cannot grow memory or slow
            // this path beyond one short critical section.
            if let (Some(hub), Some(code)) = (logs, e.platform_code()) {
                hub.platform_event(
                    &target.worker_id,
                    code,
                    Some(e.status_and_detail().0.as_u16()),
                    &format!("request failed: {e}"),
                );
            }
            Err(e)
        }
    }
}

fn wc_metric(status: &'static str) {
    crate::metrics::registry().inc("of_host_cache_lookups_total", &[("status", status)], 1.0);
}

/// Workers Cache store path: evaluate the response, buffer a bounded body
/// and store it. `Cf-Cache-Status` is always authored by the host.
async fn cache_store(
    state: &IngressState,
    plan: &crate::wc::KeyPlan,
    req_headers: &axum::http::HeaderMap,
    path: &str,
    resp: Response,
    head: bool,
    req_bypass: bool,
) -> Result<Response, IngressError> {
    use axum::http::header;
    let store = &state.wc;
    let (mut parts, body) = resp.into_parts();
    let bypass = |mut parts: axum::http::response::Parts, body: Body| {
        wc_metric("bypass");
        parts.headers.insert(
            "cf-cache-status",
            axum::http::HeaderValue::from_static("BYPASS"),
        );
        parts.headers.remove("cache-tag");
        let body = if head { Body::empty() } else { body };
        Ok(Response::from_parts(parts, body))
    };
    // Request-side no-store refuses the response before response evaluation
    // and body buffering. `evaluate` also reports the bypass as a backstop.
    if crate::wc::request_no_store(req_headers) {
        return bypass(parts, body);
    }
    let policy = crate::wc::evaluate(req_headers, parts.status, &parts.headers, path);
    if policy.bypass {
        return bypass(parts, body);
    }
    let Some(len) = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    else {
        // Chunked/unknown length: do not buffer (phase 1).
        return bypass(parts, body);
    };
    if len > crate::wc::MAX_ENTRY_BYTES {
        return bypass(parts, body);
    }
    // The store's tenant/global caps apply at put time, after the whole
    // body is resident; this reservation bounds the transient memory of
    // concurrent fills instead. An exhausted budget streams the response
    // (BYPASS) rather than buffering it on speculation.
    let Some(_reservation) = store.try_reserve_collect(plan.tenant(), len) else {
        return bypass(parts, body);
    };
    // A worker that sends headers and then stalls its body must not pin
    // the fill (and the key's flight guard) forever: bound the collect
    // by the same request timeout that bounds the upstream exchange, and
    // report a typed upstream timeout when it expires.
    let bytes = match tokio::time::timeout(state.request_timeout, body.collect()).await {
        Ok(Ok(c)) => c.to_bytes(),
        Ok(Err(_)) => return Err(IngressError::Internal),
        Err(_) => return Err(IngressError::UpstreamTimeout),
    };
    let Some(stored_headers) = crate::wc::storable_headers(&parts.headers) else {
        return bypass(parts, body_or_bytes(bytes));
    };
    let now = std::time::SystemTime::now();
    let stored = store
        .put_tiered(
            &plan.key,
            crate::wc::Entry {
                status: parts.status,
                version: parts.version,
                headers: stored_headers,
                body: bytes.clone(),
                stored_at: now,
                fresh_for: policy.ttl.unwrap_or_default(),
                stale_for: policy.stale_for,
                swr_for: policy.swr_for,
                no_cache: policy.no_cache,
                vary: crate::wc::vary_values(&policy.vary, req_headers),
                tags: policy.tags.clone(),
                size: 0,
            },
        )
        .await;
    wc_metric(if req_bypass {
        "bypass"
    } else if stored {
        "miss"
    } else {
        "bypass"
    });
    let (entries, stored_bytes, _) = store.stats();
    crate::metrics::registry().set("of_host_cache_entries", &[], entries as f64);
    crate::metrics::registry().set("of_host_cache_bytes", &[], stored_bytes as f64);
    parts.headers.insert(
        "cf-cache-status",
        axum::http::HeaderValue::from_static(if req_bypass {
            "BYPASS"
        } else if stored {
            "MISS"
        } else {
            "BYPASS"
        }),
    );
    parts.headers.remove("cache-tag");
    let body = if head {
        Body::empty()
    } else {
        body_or_bytes(bytes)
    };
    Ok(Response::from_parts(parts, body))
}

fn body_or_bytes(bytes: bytes::Bytes) -> Body {
    Body::from(bytes)
}

/// Scale-to-zero: map a wake failure onto its typed 503.
fn wake_error_to_ingress(e: crate::hibernate::WakeError) -> IngressError {
    use crate::hibernate::WakeError as W;
    match e {
        W::Timeout => IngressError::WakeTimeout,
        W::Failed(_) => IngressError::WakeFailed,
        W::Capacity => IngressError::WakeCapacity,
        W::CircuitOpen => IngressError::CircuitOpen,
    }
}

/// If the tenant is hibernating / hibernated / waking, join the
/// single-flight wake and wait for the actor's verdict (held-request
/// accounting applies). `Ok(true)` = a wake was awaited and succeeded;
/// `Ok(false)` = the tenant was not asleep (nothing done — the only
/// path taken when scale-to-zero is off).
async fn wake_if_asleep(
    state: &IngressState,
    runtime: &Arc<crate::supervisor::TenantRuntime>,
    hold_bytes: usize,
) -> Result<bool, IngressError> {
    let s = runtime.state();
    if !(s.is_asleep() || s == crate::state::TenantState::Hibernating) {
        return Ok(false);
    }
    runtime
        .await_wake(
            hold_bytes,
            state.switch_hold_max_reqs,
            state.switch_hold_max_bytes,
            crate::hibernate::WakeSourceKind::Http,
        )
        .await
        .map(|()| true)
        .map_err(wake_error_to_ingress)
}

/// One routed request may pay for at most one wake. A generation that goes
/// back to sleep after that wake fails fast instead of multiplying the
/// worst-case wait by the resolve retry count.
async fn wake_once(
    state: &IngressState,
    runtime: &Arc<crate::supervisor::TenantRuntime>,
    hold_bytes: usize,
    used: &mut bool,
) -> Result<bool, IngressError> {
    if *used {
        return Ok(false);
    }
    let woke = wake_if_asleep(state, runtime, hold_bytes).await?;
    if woke {
        *used = true;
    }
    Ok(woke)
}

fn self_pre_resolve_hook(state: &IngressState) -> Option<Arc<dyn Fn() + Send + Sync>> {
    state.pre_resolve_hook.get().cloned()
}

/// Header carrying the container caller on the internal network path.
pub const INTERNAL_CALLER_HEADER: &str = "x-openflare-caller";

/// Request extension set by the network ingress: the already-validated
/// `x-openflare-caller` value to re-stamp after header scrubbing.
#[derive(Clone, Debug)]
pub(crate) struct InternalCaller(pub(crate) HeaderValue);

/// Container -> Worker entry point used by [`crate::network_ingress`]:
/// the same dispatch as a public routed request (wake, WebSocket, limits,
/// metrics), minus host routing, preview auth and the Workers Cache. The
/// peer is loopback: the real caller is identified by `caller`.
pub(crate) async fn serve_internal(
    state: Arc<IngressState>,
    mut req: Request,
    host: &str,
    target: &crate::route::WorkerRoute,
    caller: HeaderValue,
) -> Response {
    use futures_util::FutureExt;
    req.extensions_mut().insert(InternalCaller(caller));
    let peer = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut metric = crate::metrics::RequestMetric::begin(&target.worker_id);
    let routed =
        std::panic::AssertUnwindSafe(handle_routed(state, peer, req, host, target, &mut metric));
    let result = match routed.catch_unwind().await {
        Ok(result) => result,
        Err(_) => {
            tracing::error!("internal ingress handler panicked");
            Err(IngressError::Internal)
        }
    };
    match result {
        Ok(response) => response,
        Err(err) => {
            metric.finish(None, err.metric_reason());
            error_response(err, false, Some(host))
        }
    }
}

/// Routed request path — the caller owns `metric` so EVERY error exit
/// is accounted with the typed reason.
async fn handle_routed(
    state: Arc<IngressState>,
    peer: SocketAddr,
    req: Request,
    host: &str,
    target: &crate::route::WorkerRoute,
    metric: &mut crate::metrics::RequestMetric,
) -> Result<Response, IngressError> {
    let runtime = state
        .registry
        .get(&target.tenant_id)
        .ok_or(IngressError::TenantUnavailable("tenant not running"))?;
    // T37b-r2: `can_serve` — Ready AND SwitchFailed both serve the old
    // generation. Matching `Ready` alone 503'd the ENTIRE tenant once a
    // bad spec latched SwitchFailed — one worker's launch failure took
    // down every sibling worker (the T37b-r2 blast radius).
    // Scale-to-zero: every request is activity (cheap atomics; a no-op
    // when the feature is off), and a sleeping tenant is woken through
    // the single-flight wake path before the normal resolve.
    runtime.touch();
    // #412: reject an oversized declared body BEFORE it is charged to
    // the wake/hold budgets. A request that can never be forwarded must
    // not consume serialized-switch hold bytes (starving peers) and must
    // get the honest 413 instead of a hold-budget `capacity` 503.
    // Chunked bodies declare no length and stay covered by `Limited`.
    let declared_len = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if let Some(len) = declared_len {
        if len > state.max_body_bytes {
            return Err(IngressError::PayloadTooLarge);
        }
    }
    // WebSocket: decide once, up front. The permit is reserved BEFORE any
    // wake / upstream work so an over-limit client cannot wake a sleeping
    // tenant or open an upstream connection.
    let is_ws = is_websocket_upgrade(req.method(), req.version(), req.headers());
    let mut ws_permit = None;
    if is_ws {
        match WsPermit::try_acquire(&state, &target.tenant_id, &target.worker_id) {
            Ok(p) => ws_permit = Some(p),
            Err(denied) => {
                ws_outcome(&target.worker_id, denied.outcome());
                return Err(IngressError::WsCapacity);
            }
        }
    }
    // Chunked/no-length requests charge 0 bytes (the body is never read
    // while held).
    let hold_bytes = declared_len.unwrap_or(0);
    let mut wake_used = wake_if_asleep(&state, &runtime, hold_bytes).await?;
    if wake_used {
        // Woken (or the hibernation attempt was aborted): fall through.
    }
    match runtime.state() {
        s if s.can_serve() => {}
        crate::state::TenantState::CircuitOpen => return Err(IngressError::CircuitOpen),
        _ => return Err(IngressError::TenantUnavailable("tenant not ready")),
    }

    // IMG1: `/cdn-cgi/image/` — request-path transforms owned by the
    // host (same-origin fetch through the tenant socket, transform via
    // the `<workerId>-images.sock` facade). Only workers carrying an
    // `images` binding are intercepted; everything else falls through
    // to tenant code untouched.
    if let Some(result) = crate::cdn_cgi::maybe_handle(
        req.method(),
        req.uri().path(),
        req.headers(),
        host,
        target,
        &runtime,
    )
    .await
    {
        return result;
    }

    // Slot acquire with one re-lookup: between `endpoint_slot` and
    // `acquire` the generation may close (switch/drain) — retry once on
    // the freshly swapped map.
    // W4-r2/MIG-11: while the serialized DO switch holds the gate,
    // route misses are HELD through the shared bounded wait
    // (`TenantRuntime::resolve_through_switch`) instead of an
    // immediate 503 — the gap is seconds, and an asset fetch on a
    // non-DO sibling must not die because one worker's class dirs are
    // switching. Chunked/no-length requests charge 0 bytes — the body
    // is never read while held (TCP backpressure bounds the socket
    // buffer). The hold permit drops inside the resolver — after
    // `slot`+`guard` are acquired but BEFORE the body is streamed — so
    // a held request frees its slot exactly once on every path,
    // including a future dropped mid-await (W4-r3 P0-1).
    if let Some(hook) = self_pre_resolve_hook(&state) {
        hook();
    }
    // MIG-11-r2: ONE deadline shared by the initial resolve AND the
    // post-`acquire()`-failure re-lookup — a fresh budget per pass
    // would double the worst-case hold under a switch storm.
    let hold_deadline = tokio::time::Instant::now() + state.switch_hold_budget;
    let (slot, guard) = {
        let mut attempt = 0;
        loop {
            let resolved = match runtime
                .resolve_through_switch(
                    hold_bytes,
                    hold_deadline.saturating_duration_since(tokio::time::Instant::now()),
                    state.switch_hold_max_reqs,
                    state.switch_hold_max_bytes,
                    |rt| rt.endpoint_slot(&target.worker_id),
                )
                .await
            {
                Ok(v) => v,
                Err(reason) => {
                    crate::metrics::registry().inc(
                        "of_host_switch_hold_rejects_total",
                        &[
                            ("tenant", &target.tenant_id),
                            (
                                "reason",
                                match reason {
                                    crate::supervisor::SwitchHoldReject::Capacity => "capacity",
                                    crate::supervisor::SwitchHoldReject::Timeout => "timeout",
                                },
                            ),
                        ],
                        1.0,
                    );
                    return Err(IngressError::WorkerUnavailable);
                }
            };
            let slot = match resolved {
                crate::supervisor::SwitchResolve::Hit(slot) => slot,
                // MIG-11-r2: both miss classes keep the existing
                // `worker_unavailable` 503 — ingress never reported a
                // typed "not declared" and the tenant-level outage is
                // the same shape to clients.
                crate::supervisor::SwitchResolve::NotDeclared
                | crate::supervisor::SwitchResolve::NoServing => {
                    // The tenant may have gone to sleep between the
                    // state check and the resolve: wake, then retry.
                    attempt += 1;
                    if attempt < 3
                        && wake_once(&state, &runtime, hold_bytes, &mut wake_used).await?
                    {
                        continue;
                    }
                    return Err(IngressError::WorkerUnavailable);
                }
            };
            match slot.acquire() {
                Some(guard) => break (slot, guard),
                None => {
                    attempt += 1;
                    // A slot closed by a hibernation attempt: wake
                    // (aborts the attempt / relaunches) and retry.
                    if attempt < 3
                        && wake_once(&state, &runtime, hold_bytes, &mut wake_used).await?
                    {
                        continue;
                    }
                    if attempt >= 2 {
                        return Err(IngressError::WorkerUnavailable);
                    }
                    tokio::task::yield_now().await;
                }
            }
        }
    };

    let mut req = req;
    let client_upgrade = if is_ws {
        match req.extensions_mut().remove::<hyper::upgrade::OnUpgrade>() {
            Some(u) => Some(u),
            None => {
                // The serving stack always attaches it for h1; absence
                // means we cannot complete the handshake - fail closed
                // before the worker is told to accept a session.
                ws_outcome(&target.worker_id, "client_upgrade_failed");
                return Err(IngressError::Internal);
            }
        }
    } else {
        None
    };
    let (parts, body) = req.into_parts();
    let limited = Limited::new(body, state.max_body_bytes);
    let counted = crate::metrics::CountedBody::new(
        limited,
        target.worker_id.clone(),
        crate::metrics::ByteDir::Request,
    );
    let counted = match parts
        .extensions
        .get::<Arc<crate::traffic::TrafficExchange>>()
    {
        Some(exchange) => counted.with_traffic_counter(exchange.request_counter()),
        None => counted,
    };
    let upstream_body: UpstreamBody = counted.map_err(axum::Error::new).boxed_unsync();

    let mut upstream_req = hyper::Request::builder()
        .method(parts.method.clone())
        .uri(path_and_query(&parts.uri))
        .body(upstream_body)
        .map_err(|_| IngressError::UpstreamError)?;
    *upstream_req.headers_mut() = scrubbed_headers(
        &parts.headers,
        host,
        Some(target),
        peer,
        &state.forwarded_proto,
        &state.client_ip,
        parts
            .extensions
            .get::<ResolvedGeo>()
            .map(|g| g as &dyn crate::geoip::GeoLookup)
            .or_else(|| {
                state
                    .geoip
                    .as_deref()
                    .map(|g| g as &dyn crate::geoip::GeoLookup)
            }),
        parts.version,
        is_ws,
    );
    // Host-authored invocation identity: inbound `x-of-*` was stripped by
    // the scrub, so tenant input cannot choose the id its own log rows
    // carry. The tail worker reads the same header from the TraceItem.
    let invocation_id = new_worker_invocation_id();
    if let Ok(value) = HeaderValue::from_str(&invocation_id) {
        upstream_req
            .headers_mut()
            .insert(of_config::logs::INVOCATION_ID_HEADER, value);
    }
    // Container -> Worker (network ingress): the caller identity is
    // host-authored, re-stamped after the scrub stripped every inbound
    // `x-openflare-*` header. Only `serve_internal` attaches it.
    if let Some(InternalCaller(caller)) = parts.extensions.get::<InternalCaller>() {
        upstream_req
            .headers_mut()
            .insert(INTERNAL_CALLER_HEADER, caller.clone());
    }

    let endpoint = slot.endpoint().clone();
    let log_hub = state.logs.get().cloned();
    // `request_timeout` bounds connect + response headers only; a
    // WebSocket tunnel that follows a 101 is governed by the ws limits.
    let connect_timeout = state.connect_timeout;
    let response = tokio::time::timeout(state.request_timeout, async move {
        let io = tokio::time::timeout(connect_timeout, endpoint.connect())
            .await
            .map_err(|_| IngressError::UpstreamConnect)?
            .map_err(|_| IngressError::UpstreamConnect)?;
        upstream_call(io, upstream_req).await
    })
    .await
    .map_err(|_| IngressError::UpstreamTimeout)??;

    if is_ws {
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return finish_ws_upgrade(
                &state,
                response,
                client_upgrade,
                guard,
                ws_permit,
                &target.worker_id,
                metric,
            );
        }
        // Worker declined the upgrade: ordinary response below. Release
        // the session reservation now; the body keeps the guard.
        ws_outcome(&target.worker_id, "rejected_upstream");
        drop(ws_permit.take());
    } else if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        // 101 to a request that never asked for a tunnel: protocol
        // violation (and we hold no OnUpgrade) - fail closed.
        return Err(IngressError::UpstreamError);
    }

    let (mut resp_parts, resp_body) = response.into_parts();
    // T31c: the in-workerd router marks asset-served responses before
    // scrubbing removes the internal header. The marker is trusted
    // because only the facade-router system worker can emit it — it
    // strips the header from every user-worker response it proxies.
    // The marker is honored only when this route's socket fronts a
    // router — a legacy worker that forges the header cannot relabel
    // its own Worker metrics as asset hits.
    let served_by_assets = target.assets_first
        && resp_parts
            .headers
            .get("x-of-asset-route")
            .and_then(|v| v.to_str().ok())
            .map(|v| v == "assets")
            .unwrap_or(false);
    // T31f/F0.4: the router emits a bounded `x-of-route-error` enum on
    // its fail-closed 503s — map it onto the metric's `reason` label.
    // Whitelist-gated: an unlisted value folds to "other", a missing
    // header to "none"; the header is scrubbed before the response
    // leaves and forgeable user responses never reach this path (the
    // router strips it, like the route marker itself).
    let route_error_reason: &'static str = if served_by_assets {
        match resp_parts
            .headers
            .get("x-of-route-error")
            .and_then(|v| v.to_str().ok())
        {
            Some(v) if ROUTE_ERROR_REASONS.contains(&v) => {
                // SAFETY-of-cardinality: values come from a fixed const
                // list — cast to 'static is safe because the header
                // value is compared against string literals and the
                // literal is stored, not the input.
                match v {
                    "route_index_rpc_failed" => "route_index_rpc_failed",
                    "route_index_invalid" => "route_index_invalid",
                    "route_index_digest_mismatch" => "route_index_digest_mismatch",
                    "route_index_timeout" => "route_index_timeout",
                    "can_fetch_rpc_failed" => "can_fetch_rpc_failed",
                    "can_fetch_timeout" => "can_fetch_timeout",
                    _ => unreachable!(),
                }
            }
            Some(_) => "other",
            None => "none",
        }
    } else {
        "none"
    };
    scrub_response_headers(&mut resp_parts.headers);
    let counted = crate::metrics::CountedBody::new(
        resp_body,
        target.worker_id.clone(),
        crate::metrics::ByteDir::Response,
    );
    let guarded = GuardedBody {
        inner: counted,
        _guard: guard,
    };
    let status = resp_parts.status;
    // A workerd uncaught exception surfaces as a worker-generated 500 whose
    // body is owned by the runtime. Leave the body untouched, but give the
    // caller the invocation id that the platform tail worker puts on the
    // exception/outcome log rows. This intentionally overrides any worker
    // `x-request-id` on a 500 so the correlation value is host-authored.
    if status == StatusCode::INTERNAL_SERVER_ERROR {
        if let Ok(value) = HeaderValue::from_str(&invocation_id) {
            resp_parts.headers.insert(PUBLIC_REQUEST_ID_HEADER, value);
        }
    }
    // 5xx from the worker counts as a surfaced exception (the runtime
    // boundary turns uncaught exceptions/timeouts into 5xx — finer
    // classification needs workerd internals; see the metrics doc).
    if served_by_assets {
        if route_error_reason != "none" && route_error_reason != "other" {
            if let (Some(hub), Some(code)) = (
                &log_hub,
                crate::logs::PlatformCode::from_route_error(route_error_reason),
            ) {
                hub.platform_event(
                    &target.worker_id,
                    code,
                    Some(status.as_u16()),
                    &format!("router fail-closed: {route_error_reason}"),
                );
            }
        }
        metric.finish_assets_route(Some(status), route_error_reason);
    } else {
        let exc = (status.is_server_error()).then_some("worker_error");
        metric.finish(Some(status), exc);
    }
    let mut response = Response::new(Body::new(guarded));
    *response.status_mut() = status;
    *response.headers_mut() = resp_parts.headers;
    Ok(response)
}

/// Standalone container target: proxy over the runner's per-port unix
/// socket (`<runtime_dir>/<tenantId>/<containerId>/<portName>.sock`).
/// Same public-ingress contract as a worker route — scrubbed and
/// rewritten forwarding headers (S5), the body cap, the request/connect
/// timeouts and the WebSocket session caps — but no workerd identity
/// headers, no Workers Cache and no tenant wake: the runner owns the
/// container lifecycle. A missing or refusing socket is a typed 503.
async fn proxy_container(
    state: Arc<IngressState>,
    peer: SocketAddr,
    req: Request,
    host: &str,
    target: &crate::route::ContainerRoute,
) -> Result<Response, IngressError> {
    let result = proxy_container_inner(&state, peer, req, host, target).await;
    let status = match &result {
        Ok(r) => r.status(),
        Err(e) => e.status_and_detail().0,
    };
    let class = match status.as_u16() {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    };
    crate::metrics::registry().inc(
        "of_container_requests_total",
        &[
            ("tenant", target.tenant_id.as_str()),
            ("container_id", target.container_id.as_str()),
            ("status_class", class),
        ],
        1.0,
    );
    if let Err(err) = &result {
        tracing::warn!(
            tenant = %target.tenant_id,
            container = %target.container_id,
            port = %target.port_name,
            error = %err,
            "container route failed"
        );
    }
    result
}

async fn proxy_container_inner(
    state: &Arc<IngressState>,
    peer: SocketAddr,
    mut req: Request,
    host: &str,
    target: &crate::route::ContainerRoute,
) -> Result<Response, IngressError> {
    let is_ws = is_websocket_upgrade(req.method(), req.version(), req.headers());
    let ws_permit = if is_ws {
        Some(
            WsPermit::try_acquire(state, &target.tenant_id, &target.container_id)
                .map_err(|_| IngressError::WsCapacity)?,
        )
    } else {
        None
    };
    if let Some(len) = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if len > state.max_body_bytes {
            return Err(IngressError::PayloadTooLarge);
        }
    }
    let Some(socket) = state.container_socket(target) else {
        return Err(IngressError::ContainerUnavailable);
    };
    // Fail fast (and cheaply) when the runner has not published the
    // port socket: the container is stopped / not yet started.
    if !socket.exists() {
        return Err(IngressError::ContainerUnavailable);
    }
    let client_upgrade = if is_ws {
        Some(
            req.extensions_mut()
                .remove::<hyper::upgrade::OnUpgrade>()
                .ok_or(IngressError::Internal)?,
        )
    } else {
        None
    };
    let (parts, body) = req.into_parts();
    let limited = Limited::new(body, state.max_body_bytes);
    let upstream_body: UpstreamBody = match parts
        .extensions
        .get::<Arc<crate::traffic::TrafficExchange>>()
    {
        Some(exchange) => {
            crate::traffic::TrafficRequestBody::new(limited, exchange.request_counter())
                .map_err(axum::Error::new)
                .boxed_unsync()
        }
        None => limited.map_err(axum::Error::new).boxed_unsync(),
    };
    let mut upstream_req = hyper::Request::builder()
        .method(parts.method.clone())
        .uri(path_and_query(&parts.uri))
        .body(upstream_body)
        .map_err(|_| IngressError::UpstreamError)?;
    *upstream_req.headers_mut() = scrubbed_headers(
        &parts.headers,
        host,
        None,
        peer,
        &state.forwarded_proto,
        &state.client_ip,
        parts
            .extensions
            .get::<ResolvedGeo>()
            .map(|g| g as &dyn crate::geoip::GeoLookup)
            .or_else(|| {
                state
                    .geoip
                    .as_deref()
                    .map(|g| g as &dyn crate::geoip::GeoLookup)
            }),
        parts.version,
        is_ws,
    );

    let endpoint = crate::endpoint::WorkerEndpoint::Unix(socket);
    let connect_timeout = state.connect_timeout;
    let mut response = tokio::time::timeout(state.request_timeout, async move {
        let io = tokio::time::timeout(connect_timeout, endpoint.connect())
            .await
            .map_err(|_| IngressError::ContainerUnavailable)?
            .map_err(|_| IngressError::ContainerUnavailable)?;
        upstream_call(io, upstream_req).await.map_err(|e| match e {
            IngressError::UpstreamConnect => IngressError::ContainerUnavailable,
            other => other,
        })
    })
    .await
    .map_err(|_| IngressError::UpstreamTimeout)??;

    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let (Some(client_upgrade), Some(permit)) = (client_upgrade, ws_permit) else {
            // 101 to a request that never asked for a tunnel.
            return Err(IngressError::UpstreamError);
        };
        let confirmed = response
            .headers()
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().eq_ignore_ascii_case("websocket"))
            .unwrap_or(false);
        if !confirmed {
            return Err(IngressError::UpstreamError);
        }
        let upstream_upgrade = hyper::upgrade::on(&mut response);
        let mut headers = std::mem::take(response.headers_mut());
        scrub_upgrade_response_headers(&mut headers);
        tokio::spawn(container_tunnel(
            client_upgrade,
            upstream_upgrade,
            permit,
            state.request_timeout,
            state.ws_idle_timeout,
            state.ws_max_duration,
        ));
        let mut out = Response::new(Body::empty());
        *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        *out.headers_mut() = headers;
        return Ok(out);
    }
    // Declined upgrade (or plain request): the session reservation, if
    // any, is released here.
    drop(ws_permit);
    let (mut resp_parts, resp_body) = response.into_parts();
    scrub_response_headers(&mut resp_parts.headers);
    let mut out = Response::new(Body::new(resp_body));
    *out.status_mut() = resp_parts.status;
    *out.headers_mut() = resp_parts.headers;
    Ok(out)
}

/// Container WebSocket tunnel: a plain duplex relay bounded by the same
/// idle / lifetime limits as a worker session (no hibernation — the
/// runner, not the host, owns container residency). Holds the session
/// permit for its whole life.
async fn container_tunnel(
    client: hyper::upgrade::OnUpgrade,
    upstream: hyper::upgrade::OnUpgrade,
    _permit: WsPermit,
    upgrade_wait: Duration,
    idle_timeout: Duration,
    max_duration: Duration,
) {
    use hyper_util::rt::TokioIo;
    use tokio::io::AsyncWriteExt;
    let Ok(Ok(client)) = tokio::time::timeout(upgrade_wait, client).await else {
        return;
    };
    let Ok(Ok(upstream)) = tokio::time::timeout(upgrade_wait, upstream).await else {
        return;
    };
    let mut client = TokioIo::new(client);
    let mut up = TokioIo::new(upstream);
    let max_at = tokio::time::Instant::now() + max_duration;
    container_relay(&mut client, &mut up, idle_timeout, max_at).await;
    let _ = client.shutdown().await;
    let _ = up.shutdown().await;
}

/// Duplex relay for a container session, bounded by the same idle and
/// lifetime limits as a worker session. Writes race those deadlines
/// (see [`relay_write`]): a container peer that stops reading must not
/// pin the relay, and with it the session permit, forever.
async fn container_relay<T, U>(
    client: &mut T,
    up: &mut U,
    idle: Duration,
    max_at: tokio::time::Instant,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut cbuf = [0u8; 8192];
    let mut ubuf = [0u8; 8192];
    loop {
        tokio::select! {
            r = client.read(&mut cbuf) => match r {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if relay_write(up, &cbuf[..n], container_deadline(idle, max_at))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            },
            r = up.read(&mut ubuf) => match r {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if relay_write(client, &ubuf[..n], container_deadline(idle, max_at))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            },
            _ = tokio::time::sleep(idle) => break,
            _ = tokio::time::sleep_until(max_at) => break,
        }
    }
}

/// Deadline set for a container session (no going-away signal: the
/// runner, not the host, owns container residency).
async fn container_deadline(idle: Duration, max_at: tokio::time::Instant) -> &'static str {
    tokio::select! {
        _ = tokio::time::sleep(idle) => "idle_timeout",
        _ = tokio::time::sleep_until(max_at) => "max_duration",
    }
}

/// Cloudflare-compatible upgrade detection: HTTP/1.1 `GET`, a single
/// `Upgrade: websocket` token (case-insensitive), a `Connection` header
/// listing `upgrade`, and no request-body framing. Everything else,
/// including other protocols (`h2c`) and mixed lists, is NOT an
/// upgrade and keeps being stripped (fail closed).
fn is_websocket_upgrade(method: &Method, version: axum::http::Version, h: &HeaderMap) -> bool {
    if method != Method::GET || version != axum::http::Version::HTTP_11 {
        return false;
    }
    let has_body = h
        .get(header::CONTENT_LENGTH)
        .map(|v| v.as_bytes() != b"0")
        .unwrap_or(false)
        || h.contains_key(header::TRANSFER_ENCODING);
    if has_body {
        return false;
    }
    let tokens = |name: header::HeaderName| -> Option<Vec<String>> {
        let mut out = Vec::new();
        for v in h.get_all(name) {
            for t in v.to_str().ok()?.split(',') {
                let t = t.trim();
                if !t.is_empty() {
                    out.push(t.to_ascii_lowercase());
                }
            }
        }
        Some(out)
    };
    let upgrade_ok = matches!(tokens(header::UPGRADE).as_deref(), Some([t]) if t == "websocket");
    let connection_ok = tokens(header::CONNECTION)
        .map(|ts| ts.iter().any(|t| t == "upgrade"))
        .unwrap_or(false);
    upgrade_ok && connection_ok
}

fn ws_outcome(worker_id: &str, outcome: &'static str) {
    crate::metrics::registry().inc(
        "of_host_ws_sessions_total",
        &[("worker_id", worker_id), ("outcome", outcome)],
        1.0,
    );
}

/// RAII reservation against the per-ingress WebSocket session cap.
/// Taken before any upstream work, released on every exit path (and
/// held by the tunnel task for the whole session).
struct WsPermit {
    active: Arc<AtomicUsize>,
    tenants: Arc<Mutex<HashMap<String, usize>>>,
    tenant_id: String,
    worker_id: String,
    counted: bool,
}

/// Which cap refused a [`WsPermit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WsDenied {
    /// Ingress-wide cap.
    Global,
    /// Per-tenant cap.
    Tenant,
}

impl WsDenied {
    fn outcome(self) -> &'static str {
        match self {
            WsDenied::Global => "rejected_capacity",
            WsDenied::Tenant => "rejected_tenant_capacity",
        }
    }
}

impl WsPermit {
    /// Reserves one slot against BOTH the global and the per-tenant cap.
    /// Either refusal rolls back whatever was already reserved.
    fn try_acquire(
        state: &IngressState,
        tenant_id: &str,
        worker_id: &str,
    ) -> Result<Self, WsDenied> {
        // Reserve-then-check: never exceeds the cap under races.
        let prev = state.ws_active.fetch_add(1, Ordering::SeqCst);
        if prev >= state.ws_max_sessions {
            state.ws_active.fetch_sub(1, Ordering::SeqCst);
            return Err(WsDenied::Global);
        }
        {
            // A poisoned lock only means another thread panicked while
            // holding plain counters; the counts themselves stay valid.
            let mut map = state
                .ws_tenant_active
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let n = map.entry(tenant_id.to_string()).or_insert(0);
            if *n >= state.ws_max_per_tenant {
                // ws_max_per_tenant >= 1, so an existing entry here is
                // always > 0 and a fresh zero entry is never refused.
                drop(map);
                state.ws_active.fetch_sub(1, Ordering::SeqCst);
                return Err(WsDenied::Tenant);
            }
            *n += 1;
        }
        Ok(Self {
            active: state.ws_active.clone(),
            tenants: state.ws_tenant_active.clone(),
            tenant_id: tenant_id.to_string(),
            worker_id: worker_id.to_string(),
            counted: false,
        })
    }

    /// The session is live: surface it on the active-sessions gauge.
    fn activate(&mut self) {
        if !self.counted {
            self.counted = true;
            crate::metrics::registry().add(
                "of_host_ws_active_sessions",
                &[("worker_id", &self.worker_id)],
                1.0,
            );
        }
    }
}

impl Drop for WsPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
        let mut map = self.tenants.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&self.tenant_id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.tenant_id);
            }
        }
        drop(map);
        if self.counted {
            crate::metrics::registry().add(
                "of_host_ws_active_sessions",
                &[("worker_id", &self.worker_id)],
                -1.0,
            );
        }
    }
}

/// Upstream answered 101: answer the client with a normalized 101 and
/// hand both upgraded halves to the tunnel task.
#[allow(clippy::too_many_arguments)]
fn finish_ws_upgrade(
    state: &IngressState,
    mut response: hyper::Response<hyper::body::Incoming>,
    client_upgrade: Option<hyper::upgrade::OnUpgrade>,
    mut guard: InFlightGuard,
    permit: Option<WsPermit>,
    worker_id: &str,
    metric: &mut crate::metrics::RequestMetric,
) -> Result<Response, IngressError> {
    let (Some(client_upgrade), Some(mut permit)) = (client_upgrade, permit) else {
        return Err(IngressError::Internal);
    };
    // The worker must confirm the protocol we asked for.
    let confirmed = response
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    if !confirmed {
        return Err(IngressError::UpstreamError);
    }
    let upstream_upgrade = hyper::upgrade::on(&mut response);
    let mut headers = std::mem::take(response.headers_mut());
    scrub_upgrade_response_headers(&mut headers);

    permit.activate();
    // #410: the guard now represents an upgraded session, not a
    // request in flight — a serialized DO switch force-closes it
    // (1001) instead of draining behind it.
    guard.mark_upgraded();
    ws_outcome(worker_id, "upgraded");
    metric.finish(Some(StatusCode::SWITCHING_PROTOCOLS), None);
    let tunnel = WsTunnel {
        worker_id: worker_id.to_string(),
        idle_timeout: state.ws_idle_timeout,
        max_duration: state.ws_max_duration,
        upgrade_wait: state.request_timeout,
    };
    tokio::spawn(tunnel.run(client_upgrade, upstream_upgrade, guard, permit));

    let mut out = Response::new(Body::empty());
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *out.headers_mut() = headers;
    Ok(out)
}

/// 101 headers: same scrub as any response, then re-add the two
/// hop-by-hop headers the handshake requires, with canonical values.
fn scrub_upgrade_response_headers(headers: &mut HeaderMap) {
    scrub_response_headers(headers);
    headers.remove(header::CONTENT_LENGTH);
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

/// Wraps the client half of the tunnel: records last-activity time and
/// byte counts for BOTH directions (every byte either way crosses it).
struct ActivityIo<T> {
    inner: T,
    started: Instant,
    last_ms: Arc<AtomicU64>,
    from_client: Arc<AtomicU64>,
    to_client: Arc<AtomicU64>,
}

impl<T> ActivityIo<T> {
    fn touch(&self) {
        self.last_ms
            .store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let n = (buf.filled().len() - before) as u64;
            if n > 0 {
                self.from_client.fetch_add(n, Ordering::Relaxed);
                self.touch();
            }
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.to_client.fetch_add(*n as u64, Ordering::Relaxed);
                self.touch();
            }
        }
        poll
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn wait_idle(started: Instant, last_ms: Arc<AtomicU64>, idle_ms: u64) {
    loop {
        let last = last_ms.load(Ordering::Relaxed);
        let now = started.elapsed().as_millis() as u64;
        let idle_for = now.saturating_sub(last);
        if idle_for >= idle_ms {
            return;
        }
        tokio::time::sleep(Duration::from_millis(idle_ms - idle_for)).await;
    }
}

/// #410: server→client WebSocket close frame for a serialized DO
/// switch: FIN + opcode 8, unmasked (server frames are unmasked),
/// status 1001 ("going away") + reason "going away" — clients
/// reconnect to the new generation on this code.
fn ws_going_away_frame() -> &'static [u8] {
    b"\x88\x0c\x03\xe9going away"
}

/// #410: the force-close arm for [`pump_relay`] — resolves when the
/// slot's latched signal fires (`going_away`); never for tunnels
/// without a slot signal.
async fn wait_upgraded_close(signal: Option<Arc<crate::supervisor::UpgradedCloseSignal>>) {
    match signal {
        Some(s) => s.wait_closed().await,
        None => std::future::pending::<()>().await,
    }
}

/// Write and flush `buf`, racing the write against the tunnel's
/// deadlines. A peer that stops reading fills its socket buffers and the
/// write never completes; without the race the select branches that
/// carry the idle timer, the lifetime ceiling and the going-away signal
/// are abandoned for good, so the tunnel (and the session permit it
/// holds) would be pinned forever. `deadline` resolves to the exit
/// reason; the abandoned write is dropped with the session.
async fn relay_write<W, F>(dst: &mut W, buf: &[u8], deadline: F) -> Result<(), &'static str>
where
    W: tokio::io::AsyncWrite + Unpin,
    F: std::future::Future<Output = &'static str>,
{
    use tokio::io::AsyncWriteExt;
    let write = async {
        dst.write_all(buf).await.map_err(|_| "error")?;
        dst.flush().await.map_err(|_| "error")
    };
    tokio::pin!(write);
    tokio::select! {
        r = &mut write => r,
        reason = deadline => Err(reason),
    }
}

/// The deadline set shared by both directions of a worker session.
async fn relay_deadline(
    started: Instant,
    last_ms: Arc<AtomicU64>,
    idle_ms: u64,
    max_at: tokio::time::Instant,
    upgraded_close: Option<Arc<crate::supervisor::UpgradedCloseSignal>>,
) -> &'static str {
    tokio::select! {
        _ = wait_idle(started, last_ms, idle_ms) => "idle_timeout",
        _ = tokio::time::sleep_until(max_at) => "max_duration",
        _ = wait_upgraded_close(upgraded_close) => "going_away",
    }
}

/// One duplex relay pass over the upstream half of a session. Terminal on
/// a close or error in either direction -- crucially, unlike
/// `copy_bidirectional`, an upstream EOF ends the pump outright instead
/// of only halting the upstream-to-client half (which would keep
/// consuming client bytes into a dead socket), and no shutdown is
/// propagated to either peer: dropping the session halves flush-then-FINs
/// all the same, so close semantics are unchanged.
///
/// The websocket close handshake needs no half-close nuance here: close
/// frames are ordinary bytes that forward like any other, and whoever
/// closes TCP first ends the relay; the kernel flushes already-written
/// bytes either way.
async fn pump_relay<T, U>(
    client: &mut T,
    up: &mut U,
    started: Instant,
    last_ms: Arc<AtomicU64>,
    idle_ms: u64,
    max_at: tokio::time::Instant,
    upgraded_close: Option<Arc<crate::supervisor::UpgradedCloseSignal>>,
) -> &'static str
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut cbuf = [0u8; 8192];
    let mut ubuf = [0u8; 8192];
    loop {
        tokio::select! {
            r = client.read(&mut cbuf) => match r {
                Ok(0) => return "closed",
                Ok(n) => {
                    if let Err(reason) = relay_write(
                        up,
                        &cbuf[..n],
                        relay_deadline(started, last_ms.clone(), idle_ms, max_at, upgraded_close.clone()),
                    )
                    .await
                    {
                        return reason;
                    }
                }
                Err(_) => return "error",
            },
            r = up.read(&mut ubuf) => match r {
                Ok(0) => return "closed",
                Ok(n) => {
                    if let Err(reason) = relay_write(
                        client,
                        &ubuf[..n],
                        relay_deadline(started, last_ms.clone(), idle_ms, max_at, upgraded_close.clone()),
                    )
                    .await
                    {
                        return reason;
                    }
                }
                Err(_) => return "error",
            },
            _ = wait_idle(started, last_ms.clone(), idle_ms) => return "idle_timeout",
            _ = tokio::time::sleep_until(max_at) => return "max_duration",
            // #410: serialized-DO-switch drain force-close — the
            // caller answers with a 1001 going-away frame. The
            // signal is latched in the slot, so a close that fired
            // before this pump started still resolves immediately.
            _ = wait_upgraded_close(upgraded_close.clone()) => return "going_away",
        }
    }
}

/// Bounded byte tunnel between the two upgraded halves.
struct WsTunnel {
    worker_id: String,
    idle_timeout: Duration,
    max_duration: Duration,
    /// Bound on awaiting each side's upgrade (the client side completes
    /// only after our 101 is flushed).
    upgrade_wait: Duration,
}

impl WsTunnel {
    /// Owns `guard` and `permit` for the whole session, so tenant
    /// hibernation / drain observe it and the session cap is exact.
    /// Every exit, including a panic unwind, drops both.
    async fn run(
        self,
        client: hyper::upgrade::OnUpgrade,
        upstream: hyper::upgrade::OnUpgrade,
        guard: InFlightGuard,
        _permit: WsPermit,
    ) {
        use hyper_util::rt::TokioIo;
        let reg = crate::metrics::registry();
        let w = self.worker_id.as_str();
        let client = match tokio::time::timeout(self.upgrade_wait, client).await {
            Ok(Ok(u)) => TokioIo::new(u),
            _ => {
                ws_outcome(w, "client_upgrade_failed");
                return;
            }
        };
        let mut upstream = match tokio::time::timeout(self.upgrade_wait, upstream).await {
            Ok(Ok(u)) => TokioIo::new(u),
            _ => {
                ws_outcome(w, "upstream_upgrade_failed");
                return;
            }
        };
        let started = Instant::now();
        let last_ms = Arc::new(AtomicU64::new(0));
        let from_client = Arc::new(AtomicU64::new(0));
        let to_client = Arc::new(AtomicU64::new(0));
        let mut client = ActivityIo {
            inner: client,
            started,
            last_ms: last_ms.clone(),
            from_client: from_client.clone(),
            to_client: to_client.clone(),
        };

        let idle_ms = self.idle_timeout.as_millis() as u64;
        let max_at = tokio::time::Instant::now() + self.max_duration;
        // #410: only an upgraded guard carries the signal; a plain
        // guard on this path (defensive) never force-closes.
        let upgraded_close = guard.is_upgraded().then(|| guard.upgraded_close_signal());
        let reason = pump_relay(
            &mut client,
            &mut upstream,
            started,
            last_ms.clone(),
            idle_ms,
            max_at,
            upgraded_close,
        )
        .await;
        if reason == "going_away" {
            // Best-effort 1001 before the drop: the frame is tiny,
            // but a client that stopped reading must not pin the
            // tunnel (or its guard) past the upgrade wait bound.
            use tokio::io::AsyncWriteExt;
            let _ = tokio::time::timeout(self.upgrade_wait, async {
                let _ = client.write_all(ws_going_away_frame()).await;
                let _ = client.flush().await;
            })
            .await;
        }
        // Dropping both halves closes the sockets.
        drop(client);
        drop(upstream);
        drop(guard);
        reg.inc(
            "of_host_ws_session_end_total",
            &[("worker_id", w), ("reason", reason)],
            1.0,
        );
        for (dir, n) in [
            ("client_to_worker", from_client.load(Ordering::Relaxed)),
            ("worker_to_client", to_client.load(Ordering::Relaxed)),
        ] {
            if n > 0 {
                reg.inc(
                    "of_host_ws_bytes_total",
                    &[("worker_id", w), ("dir", dir)],
                    n as f64,
                );
            }
        }
    }
}

fn path_and_query(uri: &axum::http::Uri) -> String {
    uri.path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string()
}

/// Which IP the local GeoIP lookup is allowed to describe. The TCP
/// peer is only a valid lookup subject when it IS the client: policy
/// `none`, or a peer outside the trusted CIDR set (its XFF is
/// ignored — it's just another client). A TRUSTED proxy whose XFF
/// resolves to nothing must not have its own datacenter IP looked
/// up: that would re-inject the proxy's geo as edge-verified
/// `cf-ipcountry`/`request.cf` — confidently wrong. No client
/// identity ⇒ `None` ⇒ no local geo.
fn geoip_lookup_ip(
    client_ip_policy: &ClientIpPolicy,
    peer: &std::net::IpAddr,
    inbound: &HeaderMap,
) -> Option<std::net::IpAddr> {
    let peer_is_untrusted_client = client_ip_policy
        .trusted_cidrs()
        .is_none_or(|cidrs| !cidrs.iter().any(|c| c.contains(peer)));
    resolve_client_ip(client_ip_policy, peer, inbound)
        .or_else(|| peer_is_untrusted_client.then(|| canon_ip(*peer)))
}

fn trim_ascii_ows(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = bytes {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// RFC 9110 §7.6.1: header names listed in an inbound `Connection`
/// header are hop-by-hop and must not be forwarded. Parse every token
/// across every `Connection` field, preserving raw bytes so a malformed
/// value cannot hide a valid nominated name.
fn connection_nominated_headers(inbound: &HeaderMap) -> Vec<&[u8]> {
    let mut names = Vec::new();
    for value in inbound.get_all(header::CONNECTION).iter() {
        for token in value.as_bytes().split(|&b| b == b',') {
            let token = trim_ascii_ows(token);
            if !token.is_empty() {
                names.push(token);
            }
        }
    }
    names
}

/// `worker`: the worker identity to inject (`x-of-*`, preview markers,
/// cfBlob). `None` for a standalone-container target — the container is
/// not workerd, so it gets only the rewritten forwarding / client-IP /
/// visitor headers, never platform identity.
#[allow(clippy::too_many_arguments)]
fn scrubbed_headers(
    inbound: &HeaderMap,
    host: &str,
    worker: Option<&crate::route::WorkerRoute>,
    peer: SocketAddr,
    proto_policy: &ForwardedProto,
    client_ip_policy: &ClientIpPolicy,
    geoip: Option<&dyn crate::geoip::GeoLookup>,
    version: axum::http::Version,
    ws_upgrade: bool,
) -> HeaderMap {
    let mut out = HeaderMap::with_capacity(inbound.len() + 8);
    let connection_nominated = connection_nominated_headers(inbound);
    for (name, value) in inbound {
        let lower = name.as_str();
        if STRIP_REQUEST.contains(&lower)
            || STRIP_PREFIXES.iter().any(|p| lower.starts_with(p))
            || connection_nominated
                .iter()
                .any(|nominated| nominated.eq_ignore_ascii_case(lower.as_bytes()))
        {
            continue;
        }
        if name == header::HOST {
            continue; // rewritten below
        }
        out.append(name.clone(), value.clone());
    }
    out.insert(
        header::HOST,
        HeaderValue::from_str(host).unwrap_or(HeaderValue::from_static("localhost")),
    );
    if let Some(target) = worker {
        out.insert(
            "x-of-tenant-id",
            HeaderValue::from_str(&target.tenant_id).unwrap_or(HeaderValue::from_static("invalid")),
        );
        out.insert(
            "x-of-worker-id",
            HeaderValue::from_str(&target.worker_id).unwrap_or(HeaderValue::from_static("invalid")),
        );
    }
    // PREVIEW: tell the code it is running as a preview. Only this host
    // writes these (inbound `x-of-*` was stripped above), so a worker
    // cannot forge preview status on a production route, and a preview
    // can branch its own side effects without parsing its Host header.
    if let Some(binding) = worker.and_then(|w| w.preview.as_ref()) {
        if let Ok(value) = HeaderValue::from_str(&binding.version_id) {
            out.insert(
                axum::http::HeaderName::from_static("x-of-preview-version"),
                value,
            );
        }
        out.insert(
            axum::http::HeaderName::from_static("x-of-preview"),
            HeaderValue::from_static("1"),
        );
    }
    out.insert(
        "x-forwarded-host",
        HeaderValue::from_str(host).unwrap_or(HeaderValue::from_static("invalid")),
    );
    // MIG-7: workerd's `forwardedProtoHeader` reads this — the scheme
    // the worker sees in `request.url`. Only an exact `https` from a
    // trusted peer (or `fixed-https` mode) promotes; everything else —
    // forged values, garbage, missing — fails closed to `http`.
    let https = match proto_policy {
        ForwardedProto::FixedHttp => false,
        ForwardedProto::FixedHttps => true,
        ForwardedProto::TrustedHeader { .. } => {
            proto_policy.peer_is_trusted(&peer.ip())
                && inbound
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.trim().eq_ignore_ascii_case("https"))
                    .unwrap_or(false)
        }
    };
    out.insert(
        "x-forwarded-proto",
        HeaderValue::from_static(if https { "https" } else { "http" }),
    );
    // MIG-7: a trusted front proxy may pass its `x-forwarded-for`
    // chain through (it already saw the real client); every other
    // source is overwritten with the TCP peer — client-supplied
    // chains can never reach the worker.
    let mut forwarded = false;
    if proto_policy.peer_is_trusted(&peer.ip()) {
        for value in inbound.get_all("x-forwarded-for").iter() {
            out.append("x-forwarded-for", value.clone());
            forwarded = true;
        }
    }
    if !forwarded {
        out.insert(
            "x-forwarded-for",
            HeaderValue::from_str(&peer.ip().to_string())
                .unwrap_or(HeaderValue::from_static("127.0.0.1")),
        );
    }
    // MIG-9: Cloudflare-compatible client identity — injected ONLY
    // from the typed trusted-source decision above; the inbound copy
    // was stripped at the top, so a client (or any non-trusted peer)
    // can never reach the worker with a forged `cf-connecting-ip`.
    if let Some(ip) = resolve_client_ip(client_ip_policy, &peer.ip(), inbound) {
        out.insert(
            "cf-connecting-ip",
            HeaderValue::from_str(&ip.to_string()).unwrap_or(HeaderValue::from_static("127.0.0.1")),
        );
    }
    // MIG-10: trusted CF metadata — ONLY behind the verified
    // trusted-proxy → Cloudflare-edge chain, every field validated.
    // Inbound copies were stripped at the top; a client (or any
    // non-trusted peer) can never forge country/colo/ray into the
    // worker. `cf-visitor` is synthesized from our own scheme verdict
    // (the inbound JSON is never echoed — its shape varies by CF
    // product and carries fields we do not model).
    let mut cf = cf_metadata(client_ip_policy, &peer.ip(), inbound);
    // Local GeoIP: fill the fields a verified upstream chain did not
    // provide. The lookup IP is the client identity the typed policy
    // derived — falling back to the TCP peer, which in `none` mode
    // (no trusted proxy) IS the client as far as this edge can
    // verify. A database record can never override verified upstream
    // data and never supplies `cf-connecting-ip`/`colo`/`ray`.
    if let Some(geo) = geoip {
        // The TCP peer is only a valid lookup subject when it IS the
        // client: policy `none`, or a peer outside the trusted CIDR
        // set (its XFF is ignored — it's just another client). A
        // TRUSTED proxy whose XFF resolves to nothing must not have
        // its own datacenter IP looked up: that would re-inject the
        // proxy's geo as edge-verified `cf-ipcountry`/`request.cf` —
        // confidently wrong. No client identity ⇒ no local geo.
        if let Some(rec) =
            geoip_lookup_ip(client_ip_policy, &peer.ip(), inbound).and_then(|ip| geo.lookup(ip))
        {
            cf.merge_geo(&rec);
        }
    }
    if let Some(ray) = &cf.ray {
        if let Ok(v) = HeaderValue::from_str(ray) {
            out.insert("cf-ray", v);
        }
    }
    if let Some(country) = &cf.country {
        if let Ok(v) = HeaderValue::from_str(country) {
            out.insert("cf-ipcountry", v);
        }
    }
    // MIG-31: the remaining visitor-location headers, re-injected from
    // the same validated metadata. `from_bytes` (not `from_str`) so a
    // UTF-8 city/region name survives; every value already passed the
    // control-char and length checks.
    for (name, value) in [
        ("cf-ipcity", &cf.city),
        ("cf-ipcontinent", &cf.continent),
        ("cf-region", &cf.region),
        ("cf-region-code", &cf.region_code),
        ("cf-metro-code", &cf.metro_code),
        ("cf-postal-code", &cf.postal_code),
        ("cf-timezone", &cf.timezone),
        ("cf-iplatitude", &cf.latitude),
        ("cf-iplongitude", &cf.longitude),
    ] {
        if let Some(v) = value {
            if let Ok(hv) = HeaderValue::from_bytes(v.as_bytes()) {
                out.insert(name, hv);
            }
        }
    }
    if upstream_is_cloudflare(client_ip_policy, &peer.ip(), inbound) {
        if let Ok(v) = HeaderValue::from_str(&format!(
            "{{\"scheme\":\"{}\"}}",
            if https { "https" } else { "http" }
        )) {
            out.insert("cf-visitor", v);
        }
    }
    // MIG-10: cfBlob — ALWAYS emitted so `request.cf` is host-defined:
    // a minimal blob on untrusted paths still overrides workerd's
    // unix-socket peer credentials (clientPid/clientUid), which must
    // never reach tenant code.
    if worker.is_some() {
        if let Ok(v) = HeaderValue::from_str(&cf_blob_json(&cf, http_protocol(version))) {
            out.insert(CF_BLOB_HEADER, v);
        }
    }
    // WebSocket: the two hop-by-hop headers were stripped above like any
    // other; for a verified upgrade request (see `is_websocket_upgrade`)
    // we write canonical values; the client's originals never pass.
    if ws_upgrade {
        out.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        out.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    out
}

fn scrub_response_headers(headers: &mut HeaderMap) {
    for name in STRIP_REQUEST {
        headers.remove(*name);
    }
    // Internal prefixes are platform-owned in both directions — a worker
    // must not forge `x-of-error` or identity markers to the client.
    let internal: Vec<axum::http::HeaderName> = headers
        .keys()
        .filter(|n| STRIP_PREFIXES.iter().any(|p| n.as_str().starts_with(p)))
        .cloned()
        .collect();
    for name in internal {
        headers.remove(name);
    }
}

async fn upstream_call(
    io: crate::endpoint::UpstreamIo,
    req: hyper::Request<UpstreamBody>,
) -> Result<hyper::Response<hyper::body::Incoming>, IngressError> {
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, UpstreamBody>(hyper_util::rt::TokioIo::new(io))
            .await
            .map_err(|_| IngressError::UpstreamConnect)?;
    // `with_upgrades` is inert for ordinary exchanges; it lets a 101
    // hand the raw socket over via `hyper::upgrade::on`.
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    sender
        .ready()
        .await
        .map_err(|_| IngressError::UpstreamConnect)?;
    sender
        .send_request(req)
        .await
        .map_err(|_| IngressError::UpstreamError)
}

/// Response body that keeps the generation's in-flight guard until the
/// last frame is consumed — a draining process sees the true end of its
/// final request.
struct GuardedBody {
    inner: crate::metrics::CountedBody<hyper::body::Incoming>,
    _guard: InFlightGuard,
}

impl http_body::Body for GuardedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod invocation_id_tests {
    use super::*;

    #[test]
    fn worker_invocation_ids_are_uuid_shaped_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..128 {
            let id = new_worker_invocation_id();
            let parsed = uuid::Uuid::parse_str(&id).unwrap();
            assert_eq!(parsed.get_version_num(), 4, "{id}");
            assert_eq!(parsed.hyphenated().to_string(), id, "{id}");
            assert!(seen.insert(id), "duplicate invocation id");
        }
    }
}

#[cfg(test)]
mod platform_code_tests {
    use super::*;
    use crate::logs::PlatformCode as C;

    #[test]
    fn platform_log_code_is_the_documented_error_code_not_the_metric_reason() {
        // Metric label stays `timeout`; the log code is `upstream_timeout`.
        assert_eq!(
            IngressError::UpstreamTimeout.metric_reason(),
            Some("timeout")
        );
        let e = IngressError::UpstreamTimeout;
        assert_eq!(e.platform_code(), Some(C::UpstreamTimeout));
        assert_eq!(e.platform_code().unwrap().as_str(), e.to_string());
        assert_eq!(e.status_and_detail().0, StatusCode::GATEWAY_TIMEOUT);
    }

    #[test]
    fn worker_attributable_errors_have_codes_matching_the_wire_code() {
        for e in [
            IngressError::UpstreamConnect,
            IngressError::UpstreamError,
            IngressError::WorkerUnavailable,
            IngressError::CircuitOpen,
            IngressError::Internal,
        ] {
            let c = e.platform_code().expect("has code");
            assert_eq!(c.as_str(), e.to_string());
            assert!(C::ALL.contains(&c));
        }
        assert_eq!(
            IngressError::TenantUnavailable("x").platform_code(),
            Some(C::TenantUnavailable)
        );
        for e in [
            IngressError::BadHost,
            IngressError::UnknownHost,
            IngressError::PayloadTooLarge,
        ] {
            assert_eq!(e.platform_code(), None);
        }
    }
}

#[cfg(test)]
mod relay_deadline_tests {
    //! A peer that stops reading must not pin a relay (and the session
    //! permit/guard it holds) past the idle timer, the lifetime ceiling
    //! or the going-away signal.

    use super::*;
    use tokio::io::AsyncWriteExt;

    /// Client half whose peer never reads: the duplex buffer holds one
    /// byte, so the relay's write blocks after the first byte.
    fn stalled_client() -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
        tokio::io::duplex(1)
    }

    /// Upstream half with 8 bytes already queued. The sending half is
    /// returned so the caller keeps it alive (the relay must not see EOF
    /// before the write stalls).
    async fn upstream_with_data() -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
        let (mut tx, rx) = tokio::io::duplex(64);
        tx.write_all(&[7u8; 8]).await.unwrap();
        (tx, rx)
    }

    #[tokio::test]
    async fn idle_timer_ends_a_stalled_client_write() {
        let (mut client, _client_peer) = stalled_client();
        let (_up_tx, mut up) = upstream_with_data().await;
        let reason = tokio::time::timeout(
            Duration::from_secs(5),
            pump_relay(
                &mut client,
                &mut up,
                Instant::now(),
                Arc::new(AtomicU64::new(0)),
                100,
                tokio::time::Instant::now() + Duration::from_secs(30),
                None,
            ),
        )
        .await
        .expect("a stalled client write must not pin the relay");
        assert_eq!(reason, "idle_timeout");
    }

    #[tokio::test]
    async fn max_duration_ends_a_stalled_client_write() {
        let (mut client, _client_peer) = stalled_client();
        let (_up_tx, mut up) = upstream_with_data().await;
        let reason = tokio::time::timeout(
            Duration::from_secs(5),
            pump_relay(
                &mut client,
                &mut up,
                Instant::now(),
                Arc::new(AtomicU64::new(0)),
                30_000,
                tokio::time::Instant::now() + Duration::from_millis(100),
                None,
            ),
        )
        .await
        .expect("a stalled client write must not outlive the session");
        assert_eq!(reason, "max_duration");
    }

    #[tokio::test]
    async fn going_away_ends_a_stalled_client_write() {
        let (mut client, _client_peer) = stalled_client();
        let (_up_tx, mut up) = upstream_with_data().await;
        let rt = crate::supervisor::TenantRuntime::new("t1");
        rt.test_install(std::collections::BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:9".parse().unwrap()),
        )]));
        let slot = rt.endpoint_slot("w1").unwrap();
        let signal = slot.upgraded_close_signal();
        slot.force_close_upgraded();
        let reason = tokio::time::timeout(
            Duration::from_secs(5),
            pump_relay(
                &mut client,
                &mut up,
                Instant::now(),
                Arc::new(AtomicU64::new(0)),
                30_000,
                tokio::time::Instant::now() + Duration::from_secs(30),
                Some(signal),
            ),
        )
        .await
        .expect("a serialized-DO-switch close must not wait on a stalled client");
        assert_eq!(reason, "going_away");
    }

    #[tokio::test]
    async fn idle_timer_ends_a_stalled_container_client_write() {
        let (mut client, _client_peer) = stalled_client();
        let (_up_tx, mut up) = upstream_with_data().await;
        tokio::time::timeout(
            Duration::from_secs(5),
            container_relay(
                &mut client,
                &mut up,
                Duration::from_millis(100),
                tokio::time::Instant::now() + Duration::from_secs(30),
            ),
        )
        .await
        .expect("a stalled container client write must not pin the relay");
    }
}

#[cfg(test)]
mod cache_fill_tests {
    //! A cache fill buffers the whole body before the client sees any of
    //! it: the transient memory is bounded by a pod budget and the
    //! collect by the request deadline.

    use super::*;
    use crate::wc;

    fn state() -> Arc<IngressState> {
        IngressState::new(
            crate::supervisor::TenantRegistry::new(),
            Duration::from_millis(100),
            Duration::from_millis(50),
            1024,
        )
    }

    fn plan() -> wc::KeyPlan {
        wc::KeyPlan {
            key: format!("t1\u{1f}w1\u{1f}v1\u{1f}default\u{1f}/"),
            head: false,
        }
    }

    fn cacheable(body: Body, len: usize) -> Response {
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_LENGTH, len.to_string())
            .header(header::CACHE_CONTROL, "max-age=60")
            .body(body)
            .unwrap()
    }

    /// Body that never yields a frame: a worker that sent headers and
    /// then stalled.
    struct Stalled;

    impl http_body::Body for Stalled {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn exhausted_fill_budget_bypasses_instead_of_buffering() {
        let state = state();
        let store = state.cache_store();
        // Fill the pod-wide budget from two tenants (the per-tenant
        // share is one worst-case entry).
        let a = store
            .try_reserve_collect("a", wc::MAX_TENANT_COLLECT_BYTES)
            .expect("first tenant share");
        let b = store
            .try_reserve_collect("b", wc::MAX_TENANT_COLLECT_BYTES)
            .expect("second tenant share");
        assert!(store.try_reserve_collect("t1", 1).is_none());

        let resp = cache_store(
            &state,
            &plan(),
            &HeaderMap::new(),
            "/",
            cacheable(Body::from(vec![0u8; 64]), 64),
            false,
            false,
        )
        .await
        .expect("a full budget must not fail the request");
        assert_eq!(
            resp.headers()
                .get("cf-cache-status")
                .and_then(|v| v.to_str().ok()),
            Some("BYPASS"),
            "an unaffordable fill streams the response"
        );
        assert_eq!(store.stats().0, 0, "nothing may be stored");
        drop((a, b));
        assert_eq!(store.collect_in_flight(), 0);
    }

    #[tokio::test]
    async fn stalled_body_is_bounded_by_the_request_deadline() {
        let state = state();
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            cache_store(
                &state,
                &plan(),
                &HeaderMap::new(),
                "/",
                cacheable(Body::new(Stalled), 64),
                false,
                false,
            ),
        )
        .await
        .expect("a stalled body must not pin the fill")
        .expect_err("a stalled body is an upstream timeout");
        assert!(matches!(err, IngressError::UpstreamTimeout), "{err:?}");
        assert_eq!(state.cache_store().stats().0, 0);
        assert_eq!(
            state.cache_store().collect_in_flight(),
            0,
            "the reservation is released on the timeout path"
        );
    }
}

#[cfg(test)]
mod preview_auth_rotation_tests {
    //! Issue #685: the preview-token key file is the rotation mechanism.
    //! A running host must stop trusting tokens minted under the old
    //! key once the file is rewritten, and must fail closed (never keep
    //! the stale key) when the file is deleted or stops validating.

    use super::*;

    fn key(seed: u8) -> preview_token::PreviewTokenKey {
        preview_token::PreviewTokenKey::from_signing_seed(&[seed; 32])
    }

    fn write_key(path: &std::path::Path, key: &preview_token::PreviewTokenKey) {
        of_securefs::atomic_write(path, key.to_hex().as_bytes(), 0o600).unwrap();
    }

    fn token_for(key: &preview_token::PreviewTokenKey) -> String {
        key.mint("of_v", "w_1", 2_000)
    }

    fn verifies(auth: &PreviewAuth, token: &str) -> bool {
        auth.current_key()
            .is_some_and(|k| k.verify("of_v", "w_1", token, 1_000).is_ok())
    }

    #[test]
    fn rotating_the_key_file_revokes_outstanding_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("preview-token.secret");
        let old = key(3);
        write_key(&path, &old);
        let auth = PreviewAuth::default();
        auth.set_file(path.clone(), old.clone());
        let old_token = token_for(&old);
        assert!(verifies(&auth, &old_token), "startup key verifies");

        // Rotation (the `of-local` rewrite after a signing-key change):
        // the old token stops verifying and the new key's tokens work,
        // with no reinstall/restart of the verifier.
        let new = key(9);
        write_key(&path, &new);
        assert!(
            !verifies(&auth, &old_token),
            "a token minted under the rotated-out key must be revoked"
        );
        let new_token = token_for(&new);
        assert!(verifies(&auth, &new_token), "rotated-in key verifies");

        // Deleted file: fail closed, never fall back to the last key.
        std::fs::remove_file(&path).unwrap();
        assert!(auth.current_key().is_none());
        assert!(!verifies(&auth, &new_token));

        // Restoring a valid file re-enables previews on the next request.
        write_key(&path, &new);
        assert!(verifies(&auth, &new_token));

        // Malformed replacement: fail closed as well.
        of_securefs::atomic_write(&path, b"not-a-key", 0o600).unwrap();
        assert!(auth.current_key().is_none());
        assert!(!verifies(&auth, &new_token));

        // World-readable replacement: fail closed; fixing the mode
        // (a fingerprint change) re-enables previews.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write_key(&path, &new);
            assert!(verifies(&auth, &new_token));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(auth.current_key().is_none(), "0644 key must be refused");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(verifies(&auth, &new_token));
        }
    }

    #[test]
    fn a_rotation_before_install_is_not_masked_by_the_startup_key() {
        // The host reads the key at startup, then waits for the initial
        // snapshot before installing it. A rotation inside that window
        // must win: the stale startup key must not be paired with the
        // rotated file's fingerprint.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("preview-token.secret");
        let old = key(4);
        write_key(&path, &old);
        let new = key(5);
        write_key(&path, &new);
        let auth = PreviewAuth::default();
        auth.set_file(path.clone(), old.clone());
        assert!(
            !verifies(&auth, &token_for(&old)),
            "the rotated-out startup key must not verify"
        );
        assert!(
            verifies(&auth, &token_for(&new)),
            "the rotated-in key verifies"
        );
    }

    #[test]
    fn a_static_key_can_be_replaced_and_cleared() {
        // Regression shape of the old OnceLock: a later install must
        // take effect, not be silently ignored.
        let old = key(3);
        let new = key(9);
        let auth = PreviewAuth::default();
        auth.set_static(Some(old.clone()));
        assert!(verifies(&auth, &token_for(&old)));
        auth.set_static(Some(new.clone()));
        assert!(!verifies(&auth, &token_for(&old)));
        assert!(verifies(&auth, &token_for(&new)));
        auth.set_static(None);
        assert!(auth.current_key().is_none());
    }
}

#[cfg(test)]
mod cf_blob_tests {
    //! MIG-10: cfBlob / trusted CF metadata — forgery, trust gating,
    //! field validation, and the clientPid guarantee.
    use super::*;
    use std::str::FromStr;

    fn cidr(t: &str) -> of_config::Cidr {
        of_config::Cidr::parse(t).unwrap()
    }
    fn cf_policy() -> ClientIpPolicy {
        ClientIpPolicy::Cloudflare {
            trusted: vec![of_config::Cidr::parse("10.42.0.0/16").unwrap()],
            cloudflare: vec![of_config::Cidr::parse("104.16.0.0/13").unwrap()],
        }
    }
    fn peer() -> std::net::IpAddr {
        std::net::IpAddr::from_str("10.42.0.1").unwrap()
    }
    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_str(k).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn cloudflare_chain_trust_requires_both_hops() {
        let p = cf_policy();
        let inbound = headers(&[("x-forwarded-for", "203.0.113.7, 104.16.1.2")]);
        assert!(upstream_is_cloudflare(&p, &peer(), &inbound));
        // Adjacent hop NOT a CF edge → untrusted.
        let inbound = headers(&[("x-forwarded-for", "203.0.113.7, 198.51.100.9")]);
        assert!(!upstream_is_cloudflare(&p, &peer(), &inbound));
        // Peer outside the trusted set → untrusted even with a CF hop.
        let inbound = headers(&[("x-forwarded-for", "203.0.113.7, 104.16.1.2")]);
        let untrusted_peer = std::net::IpAddr::from_str("10.99.0.1").unwrap();
        assert!(!upstream_is_cloudflare(&p, &untrusted_peer, &inbound));
        // Non-cloudflare modes never trust cf metadata.
        assert!(!upstream_is_cloudflare(
            &ClientIpPolicy::None,
            &peer(),
            &inbound
        ));
        assert!(!upstream_is_cloudflare(
            &ClientIpPolicy::TrustedXff {
                trusted: vec![of_config::Cidr::parse("10.42.0.0/16").unwrap()]
            },
            &peer(),
            &inbound
        ));
    }

    /// Two trusted proxies in front of the host (TLS terminator → edge
    /// router → host): the router appends the terminator's address, so
    /// the bare last XFF entry is a trusted proxy. The adjacent hop is
    /// the rightmost entry that is not trusted.
    fn two_proxy_policy() -> ClientIpPolicy {
        ClientIpPolicy::Cloudflare {
            trusted: vec![cidr("172.31.42.250/32"), cidr("172.31.42.251/32")],
            cloudflare: vec![cidr("104.16.0.0/13")],
        }
    }
    fn router_peer() -> std::net::IpAddr {
        std::net::IpAddr::from_str("172.31.42.251").unwrap()
    }

    #[test]
    fn cloudflare_chain_trust_walks_past_trusted_proxies() {
        let p = two_proxy_policy();
        // client, CF edge (appended by the terminator), terminator
        // (appended by the router).
        let inbound = headers(&[
            ("x-forwarded-for", "203.0.113.7, 104.16.1.2, 172.31.42.250"),
            ("cf-connecting-ip", "203.0.113.7"),
        ]);
        assert!(upstream_is_cloudflare(&p, &router_peer(), &inbound));
        assert_eq!(
            resolve_client_ip(&p, &router_peer(), &inbound),
            Some(std::net::IpAddr::from_str("203.0.113.7").unwrap())
        );
        // The terminator connecting directly keeps working.
        let direct = headers(&[
            ("x-forwarded-for", "203.0.113.7, 104.16.1.2"),
            ("cf-connecting-ip", "203.0.113.7"),
        ]);
        let terminator = std::net::IpAddr::from_str("172.31.42.250").unwrap();
        assert!(upstream_is_cloudflare(&p, &terminator, &direct));
        assert_eq!(
            resolve_client_ip(&p, &terminator, &direct),
            Some(std::net::IpAddr::from_str("203.0.113.7").unwrap())
        );
    }

    #[test]
    fn cloudflare_chain_trust_rejects_non_edge_behind_trusted_proxies() {
        let p = two_proxy_policy();
        // A direct (non-CF) client through both proxies: its claimed
        // cf-connecting-ip is ignored and the XFF-derived address wins.
        let inbound = headers(&[
            ("x-forwarded-for", "198.51.100.9, 172.31.42.250"),
            ("cf-connecting-ip", "192.0.2.1"),
        ]);
        assert!(!upstream_is_cloudflare(&p, &router_peer(), &inbound));
        assert_eq!(
            resolve_client_ip(&p, &router_peer(), &inbound),
            Some(std::net::IpAddr::from_str("198.51.100.9").unwrap())
        );
        // A CF range written further left than the first untrusted hop
        // is not the adjacent hop.
        let inbound = headers(&[
            ("x-forwarded-for", "104.16.1.2, 198.51.100.9, 172.31.42.250"),
            ("cf-connecting-ip", "192.0.2.1"),
        ]);
        assert!(!upstream_is_cloudflare(&p, &router_peer(), &inbound));
        // A chain made only of trusted proxies has no adjacent hop.
        let inbound = headers(&[("x-forwarded-for", "172.31.42.250")]);
        assert!(!upstream_is_cloudflare(&p, &router_peer(), &inbound));
        // An untrusted peer is never believed.
        let inbound = headers(&[
            ("x-forwarded-for", "203.0.113.7, 104.16.1.2, 172.31.42.250"),
            ("cf-connecting-ip", "203.0.113.7"),
        ]);
        let outsider = std::net::IpAddr::from_str("172.31.42.6").unwrap();
        assert!(!upstream_is_cloudflare(&p, &outsider, &inbound));
        assert_eq!(resolve_client_ip(&p, &outsider, &inbound), None);
    }

    #[test]
    fn cf_metadata_drops_everything_from_untrusted_peers() {
        let inbound = headers(&[
            ("cf-ipcountry", "JP"),
            ("cf-ray", "8f1234abcd-NRT"),
            ("cf-ipcity", "Tokyo"),
            ("cf-ipcontinent", "AS"),
            ("cf-region", "Tokyo"),
            ("cf-region-code", "13"),
            ("cf-metro-code", "0"),
            ("cf-postal-code", "100-0001"),
            ("cf-timezone", "Asia/Tokyo"),
            ("cf-iplatitude", "35.6895"),
            ("cf-iplongitude", "139.6917"),
            ("x-forwarded-for", "203.0.113.7, 104.16.1.2"),
        ]);
        let bad_peer = std::net::IpAddr::from_str("192.0.2.55").unwrap();
        let m = cf_metadata(&cf_policy(), &bad_peer, &inbound);
        assert!(m.country.is_none() && m.colo.is_none() && m.ray.is_none());
        assert!(m.city.is_none() && m.continent.is_none() && m.region.is_none());
        assert!(m.region_code.is_none() && m.metro_code.is_none());
        assert!(m.postal_code.is_none() && m.timezone.is_none());
        assert!(m.latitude.is_none() && m.longitude.is_none());
    }

    fn cf_inbound(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut all = vec![("x-forwarded-for", "203.0.113.7, 104.16.1.2")];
        all.extend_from_slice(pairs);
        headers(&all)
    }

    #[test]
    fn cf_metadata_accepts_visitor_location_fields() {
        let m = cf_metadata(
            &cf_policy(),
            &peer(),
            &cf_inbound(&[
                ("cf-ipcity", "Sao Paulo"),
                ("cf-ipcontinent", "SA"),
                ("cf-region", "Sao Paulo"),
                ("cf-region-code", "SP"),
                ("cf-metro-code", "0"),
                ("cf-postal-code", "01310-100"),
                ("cf-timezone", "America/Sao_Paulo"),
                ("cf-iplatitude", "-23.5505"),
                ("cf-iplongitude", "-46.6333"),
            ]),
        );
        assert_eq!(m.city.as_deref(), Some("Sao Paulo"));
        assert_eq!(m.continent.as_deref(), Some("SA"));
        assert_eq!(m.region.as_deref(), Some("Sao Paulo"));
        assert_eq!(m.region_code.as_deref(), Some("SP"));
        assert_eq!(m.metro_code.as_deref(), Some("0"));
        assert_eq!(m.postal_code.as_deref(), Some("01310-100"));
        assert_eq!(m.timezone.as_deref(), Some("America/Sao_Paulo"));
        assert_eq!(m.latitude.as_deref(), Some("-23.5505"));
        assert_eq!(m.longitude.as_deref(), Some("-46.6333"));
    }

    #[test]
    fn cf_metadata_rejects_malformed_visitor_location_fields() {
        // Every field is independently validated: a bad value is
        // dropped, never echoed, and never affects its neighbours.
        let cases: &[(&str, &str)] = &[
            ("cf-ipcontinent", "EUROPE"),
            ("cf-ipcontinent", "eu"),
            ("cf-region-code", "lowercase"),
            ("cf-region-code", "has space"),
            ("cf-metro-code", "12a"),
            ("cf-postal-code", "100;DROP"),
            ("cf-timezone", "Asia/Tokyo\n"),
            ("cf-timezone", "../etc/passwd"),
            ("cf-iplatitude", "91"),
            ("cf-iplatitude", "nan"),
            ("cf-iplatitude", "inf"),
            ("cf-iplongitude", "-181"),
        ];
        for (name, value) in cases {
            // CR/LF/NUL cannot even be encoded as a header value —
            // those are rejected by the HTTP layer, not by us.
            let Ok(hv) = HeaderValue::from_bytes(value.as_bytes()) else {
                continue;
            };
            let mut h = HeaderMap::new();
            h.insert(axum::http::HeaderName::from_str(name).unwrap(), hv);
            h.insert(
                axum::http::HeaderName::from_static("x-forwarded-for"),
                HeaderValue::from_static("203.0.113.7, 104.16.1.2"),
            );
            let m = cf_metadata(&cf_policy(), &peer(), &h);
            let field = match *name {
                "cf-ipcontinent" => m.continent,
                "cf-region-code" => m.region_code,
                "cf-metro-code" => m.metro_code,
                "cf-postal-code" => m.postal_code,
                "cf-timezone" => m.timezone,
                "cf-iplatitude" => m.latitude,
                "cf-iplongitude" => m.longitude,
                other => panic!("unexpected case {other}"),
            };
            assert!(field.is_none(), "{name} accepted {value:?}");
        }
    }

    #[test]
    fn cf_blob_never_contains_peer_credentials() {
        let m = CfMetadata {
            country: Some("JP".into()),
            colo: Some("NRT".into()),
            ray: Some("8f9-NRT".into()),
            city: Some("Tokyo".into()),
            continent: Some("AS".into()),
            region: Some("Tokyo".into()),
            region_code: Some("13".into()),
            metro_code: Some("0".into()),
            postal_code: Some("100-0001".into()),
            timezone: Some("Asia/Tokyo".into()),
            latitude: Some("35.6895".into()),
            longitude: Some("139.6917".into()),
            asn: Some(2516),
            as_org: Some("KDDI CORPORATION".into()),
        };
        let blob = cf_blob_json(&m, "HTTP/1.1");
        assert!(!blob.contains("Pid") && !blob.contains("Uid"));
        let v: serde_json::Value = serde_json::from_str(&blob).unwrap();
        assert_eq!(v["country"], "JP");
        assert_eq!(v["colo"], "NRT");
        assert_eq!(v["httpProtocol"], "HTTP/1.1");
        assert_eq!(v["city"], "Tokyo");
        assert_eq!(v["continent"], "AS");
        assert_eq!(v["region"], "Tokyo");
        assert_eq!(v["regionCode"], "13");
        assert_eq!(v["metroCode"], "0");
        assert_eq!(v["postalCode"], "100-0001");
        assert_eq!(v["timezone"], "Asia/Tokyo");
        // Strings, not numbers — CF's request.cf types.
        assert_eq!(v["latitude"], "35.6895");
        assert_eq!(v["longitude"], "139.6917");
        // asn is the exception: a JSON number, matching CF.
        assert_eq!(v["asn"], 2516);
        assert!(v["asn"].is_u64());
        assert_eq!(v["asOrganization"], "KDDI CORPORATION");
        // Japan is not an EU member.
        assert!(v["isEUCountry"].is_null());
        // EU member state → "1".
        let de = CfMetadata {
            country: Some("DE".into()),
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&cf_blob_json(&de, "HTTP/2")).unwrap();
        assert_eq!(v["isEUCountry"], "1");
        // Untrusted path still yields a host-defined blob.
        let empty = cf_blob_json(&CfMetadata::default(), "HTTP/1.1");
        let v: serde_json::Value = serde_json::from_str(&empty).unwrap();
        assert!(v["country"].is_null() && v["colo"].is_null());
        assert_eq!(v["httpProtocol"], "HTTP/1.1");
    }

    /// Local GeoIP fills only the fields a verified upstream chain
    /// did not provide — upstream values always win, and the
    /// MMDB-only fields (asn/asOrganization) appear alongside them.
    #[test]
    fn merge_geo_fills_gaps_never_overrides() {
        let geo = crate::geoip::GeoRecord {
            country: Some("US".into()),
            city: Some("Omaha".into()),
            region_code: Some("NE".into()),
            asn: Some(15169),
            as_org: Some("Google LLC".into()),
            ..Default::default()
        };
        // Upstream already described country+city; MMDB disagrees.
        let mut m = CfMetadata {
            country: Some("JP".into()),
            city: Some("Tokyo".into()),
            ..Default::default()
        };
        m.merge_geo(&geo);
        assert_eq!(m.country.as_deref(), Some("JP")); // upstream wins
        assert_eq!(m.city.as_deref(), Some("Tokyo")); // upstream wins
        assert_eq!(m.region_code.as_deref(), Some("NE")); // gap filled
        assert_eq!(m.asn, Some(15169)); // MMDB-only field
        assert_eq!(m.as_org.as_deref(), Some("Google LLC"));
        // And the same record fills everything on an empty metadata
        // (the no-upstream direct-ingress path).
        let mut bare = CfMetadata::default();
        bare.merge_geo(&geo);
        assert_eq!(bare.country.as_deref(), Some("US"));
        assert_eq!(bare.asn, Some(15169));
    }

    #[test]
    fn strip_list_covers_every_cf_header() {
        for name in [
            "cf-ipcountry",
            "cf-ray",
            "cf-ipcity",
            "cf-ipcontinent",
            "cf-region",
            "cf-region-code",
            "cf-metro-code",
            "cf-postal-code",
            "cf-timezone",
            "cf-iplatitude",
            "cf-iplongitude",
        ] {
            assert!(STRIP_REQUEST.contains(&name), "{name} not stripped");
        }
    }

    #[test]
    fn scrubbed_headers_reinject_visitor_location_only_behind_cloudflare() {
        let target = crate::route::WorkerRoute {
            tenant_id: "t".into(),
            worker_id: "w".into(),
            assets_first: false,
            images: false,
            preview: None,
            version_id: "v-test".into(),
            cache: None,
            traffic_collect_paths: false,
        };
        let inbound = cf_inbound(&[
            ("cf-ipcountry", "JP"),
            ("cf-ipcity", "Tokyo"),
            ("cf-ipcontinent", "AS"),
            ("cf-region", "Tokyo"),
            ("cf-region-code", "13"),
            ("cf-timezone", "Asia/Tokyo"),
            ("cf-iplatitude", "35.6895"),
            ("cf-iplongitude", "139.6917"),
        ]);
        let trusted = scrubbed_headers(
            &inbound,
            "app.example.com",
            Some(&target),
            "10.42.0.1:4000".parse().unwrap(),
            &ForwardedProto::FixedHttp,
            &cf_policy(),
            None,
            axum::http::Version::HTTP_11,
            false,
        );
        assert_eq!(trusted.get("cf-ipcity").unwrap(), "Tokyo");
        assert_eq!(trusted.get("cf-ipcontinent").unwrap(), "AS");
        assert_eq!(trusted.get("cf-region").unwrap(), "Tokyo");
        assert_eq!(trusted.get("cf-region-code").unwrap(), "13");
        assert_eq!(trusted.get("cf-timezone").unwrap(), "Asia/Tokyo");
        assert_eq!(trusted.get("cf-iplatitude").unwrap(), "35.6895");
        assert_eq!(trusted.get("cf-iplongitude").unwrap(), "139.6917");

        // Same inbound headers on an untrusted peer are dropped.
        let untrusted = scrubbed_headers(
            &inbound,
            "app.example.com",
            Some(&target),
            "192.0.2.55:4000".parse().unwrap(),
            &ForwardedProto::FixedHttp,
            &cf_policy(),
            None,
            axum::http::Version::HTTP_11,
            false,
        );
        assert!(untrusted.get("cf-ipcity").is_none());
        assert!(untrusted.get("cf-ipcontinent").is_none());
        assert!(untrusted.get("cf-region").is_none());
        assert!(untrusted.get("cf-timezone").is_none());
        assert!(untrusted.get("cf-iplatitude").is_none());
    }

    #[test]
    fn cf_metadata_validates_country_and_colo() {
        let p = cf_policy();
        let good = headers(&[
            ("x-forwarded-for", "203.0.113.7, 104.16.1.2"),
            ("cf-ipcountry", "JP"),
            ("cf-ray", "8f9aa1234-NRT"),
        ]);
        let m = cf_metadata(&p, &peer(), &good);
        assert_eq!(m.country.as_deref(), Some("JP"));
        assert_eq!(m.colo.as_deref(), Some("NRT"));
        assert_eq!(m.ray.as_deref(), Some("8f9aa1234-NRT"));
        // Invalid country shapes dropped.
        for bad in ["jP", "J", "JPN", "1A", "A1", "T2", "XY ", ""] {
            let h = headers(&[
                ("x-forwarded-for", "203.0.113.7, 104.16.1.2"),
                ("cf-ipcountry", bad),
            ]);
            let m = cf_metadata(&p, &peer(), &h);
            assert!(m.country.is_none(), "{bad:?}");
        }
        for ok in ["US", "T1", "XX"] {
            let h = headers(&[
                ("x-forwarded-for", "203.0.113.7, 104.16.1.2"),
                ("cf-ipcountry", ok),
            ]);
            assert_eq!(cf_metadata(&p, &peer(), &h).country.as_deref(), Some(ok));
        }
        // Malformed rays drop colo AND ray wholesale.
        for bad in [
            "NRT",
            "x-NRT",
            "8f9-sg1",
            "8f9aa1234-nrt",
            "-NRT",
            "8f9aa1234-",
            "8f9aa1234-NRTX",
            "not-a-ray-SIN",
            "8F9AA1234-NRT ",
        ] {
            let h = headers(&[
                ("x-forwarded-for", "203.0.113.7, 104.16.1.2"),
                ("cf-ray", bad),
            ]);
            let m = cf_metadata(&p, &peer(), &h);
            assert!(m.colo.is_none() && m.ray.is_none(), "{bad:?}");
        }
    }

    #[test]
    fn header_name_is_internal_and_matches_of_config() {
        assert_eq!(CF_BLOB_HEADER, "x-of-cf-blob");
        assert!(STRIP_PREFIXES.iter().any(|p| CF_BLOB_HEADER.starts_with(p)));
    }
}

#[cfg(test)]
mod ws_tests {
    //! WebSocket upgrade detection + header normalization + typed
    //! capacity error. End-to-end tunnel behaviour lives in
    //! `tests/ingress.rs`.
    use super::*;
    use axum::http::Version;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn up(method: Method, version: Version, pairs: &[(&str, &str)]) -> bool {
        is_websocket_upgrade(&method, version, &hm(pairs))
    }

    #[test]
    fn upgrade_truth_table() {
        let ok = [("upgrade", "websocket"), ("connection", "Upgrade")];
        assert!(up(Method::GET, Version::HTTP_11, &ok));
        // Case-insensitive tokens.
        assert!(up(
            Method::GET,
            Version::HTTP_11,
            &[("upgrade", "WebSocket"), ("connection", "UPGRADE")]
        ));
        // Connection with several tokens, any order / spacing.
        assert!(up(
            Method::GET,
            Version::HTTP_11,
            &[
                ("upgrade", "websocket"),
                ("connection", "keep-alive, Upgrade")
            ]
        ));
        // Connection split across header lines.
        assert!(up(
            Method::GET,
            Version::HTTP_11,
            &[
                ("upgrade", "websocket"),
                ("connection", "keep-alive"),
                ("connection", "upgrade")
            ]
        ));
        // Non-GET, wrong version.
        assert!(!up(Method::POST, Version::HTTP_11, &ok));
        assert!(!up(Method::GET, Version::HTTP_10, &ok));
        assert!(!up(Method::GET, Version::HTTP_2, &ok));
        // Other protocols are never tunnelled.
        assert!(!up(
            Method::GET,
            Version::HTTP_11,
            &[
                ("upgrade", "h2c"),
                ("connection", "Upgrade, HTTP2-Settings")
            ]
        ));
        // A mixed list is not "exactly websocket": fail closed.
        assert!(!up(
            Method::GET,
            Version::HTTP_11,
            &[("upgrade", "websocket, h2c"), ("connection", "upgrade")]
        ));
        // Missing / non-matching Connection.
        assert!(!up(
            Method::GET,
            Version::HTTP_11,
            &[("upgrade", "websocket")]
        ));
        assert!(!up(
            Method::GET,
            Version::HTTP_11,
            &[("upgrade", "websocket"), ("connection", "keep-alive")]
        ));
        // Missing Upgrade.
        assert!(!up(
            Method::GET,
            Version::HTTP_11,
            &[("connection", "upgrade")]
        ));
        // Request-body framing disqualifies.
        assert!(!up(
            Method::GET,
            Version::HTTP_11,
            &[
                ("upgrade", "websocket"),
                ("connection", "upgrade"),
                ("content-length", "5")
            ]
        ));
        assert!(!up(
            Method::GET,
            Version::HTTP_11,
            &[
                ("upgrade", "websocket"),
                ("connection", "upgrade"),
                ("transfer-encoding", "chunked")
            ]
        ));
        // Explicit zero length is fine.
        assert!(up(
            Method::GET,
            Version::HTTP_11,
            &[
                ("upgrade", "websocket"),
                ("connection", "upgrade"),
                ("content-length", "0")
            ]
        ));
    }

    /// #410: the force-close frame is a FIN close (opcode 8),
    /// unmasked server frame, status 1001 + "going away".
    #[test]
    fn going_away_frame_is_close_1001() {
        let f = ws_going_away_frame();
        assert_eq!(f[0], 0x88, "FIN + close opcode: {f:02x?}");
        assert_eq!(f[1] as usize, f.len() - 2, "short-form payload length");
        assert_eq!(f[1] & 0x80, 0, "server frames are unmasked");
        assert_eq!(&f[2..4], &[0x03, 0xe9], "status 1001 going away");
        assert_eq!(&f[4..], b"going away");
    }

    fn scrub(inbound: &HeaderMap, ws: bool) -> HeaderMap {
        let target = crate::route::WorkerRoute {
            tenant_id: "t".into(),
            worker_id: "w".into(),
            assets_first: false,
            images: false,
            preview: None,
            version_id: "v-test".into(),
            cache: None,
            traffic_collect_paths: false,
        };
        scrubbed_headers(
            inbound,
            "app.example.com",
            Some(&target),
            "203.0.113.9:4000".parse().unwrap(),
            &ForwardedProto::FixedHttp,
            &ClientIpPolicy::None,
            None,
            Version::HTTP_11,
            ws,
        )
    }

    #[test]
    fn connection_nominated_headers_are_stripped_and_synthesized_survive() {
        let inbound = hm(&[
            ("connection", "close, x-foo, x-of-tenant-id"),
            (
                "connection",
                "X-Forwarded-For,\tx-two , x-forwarded-proto, host",
            ),
            ("x-foo", "1"),
            ("x-two", "2"),
            ("x-keep", "kept"),
            ("x-of-tenant-id", "evil"),
            ("x-forwarded-for", "6.6.6.6"),
            ("x-forwarded-proto", "https"),
            ("host", "evil.example"),
        ]);
        let out = scrub(&inbound, false);
        assert!(out.get("x-foo").is_none());
        assert!(out.get("x-two").is_none());
        assert_eq!(out.get("x-keep").unwrap(), "kept");
        // Nominated fields this host re-synthesizes after the scrub stay.
        assert_eq!(out.get("x-of-tenant-id").unwrap(), "t");
        assert_eq!(out.get("x-forwarded-for").unwrap(), "203.0.113.9");
        assert_eq!(out.get("x-forwarded-proto").unwrap(), "http");
        assert_eq!(out.get(header::HOST).unwrap(), "app.example.com");
    }

    #[test]
    fn connection_tokens_parse_around_non_utf8_bytes() {
        let mut inbound = hm(&[("x-foo", "1"), ("x-keep", "kept")]);
        inbound.append(
            header::CONNECTION,
            HeaderValue::from_bytes(b"x-foo, \xff").unwrap(),
        );
        let out = scrub(&inbound, false);
        assert!(out.get("x-foo").is_none());
        assert_eq!(out.get("x-keep").unwrap(), "kept");
    }

    fn request_with(uri: &str, host: Option<&str>) -> Request {
        let mut b = Request::builder().uri(uri);
        if let Some(host) = host {
            b = b.header(header::HOST, host);
        }
        b.body(Body::empty()).unwrap()
    }

    #[test]
    fn request_host_prefers_uri_authority_over_host_header() {
        // Absolute-form: the target URI authority wins (RFC 9112 §3.2.2).
        let req = request_with("http://a.example/path", Some("b.example"));
        assert_eq!(raw_request_host(&req).as_deref(), Some("a.example"));
        assert_eq!(request_host(&req).as_deref(), Some("a.example"));

        // Origin-form still uses Host, with normalization.
        let origin = request_with("/path", Some("B.Example:8080"));
        assert_eq!(request_host(&origin).as_deref(), Some("b.example"));

        // h2/h3 authority-shaped request with no Host header.
        let authority_only = request_with("https://c.example/", None);
        assert_eq!(request_host(&authority_only).as_deref(), Some("c.example"));

        // A malformed URI authority never falls back to a valid Host.
        let invalid = request_with("http://a..example/", Some("app.example.com"));
        assert_eq!(request_host(&invalid), None);
    }

    #[test]
    fn scrubbed_headers_normalize_upgrade_only_for_ws() {
        let inbound = hm(&[
            ("upgrade", "WebSocket"),
            ("connection", "keep-alive, upgrade"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
            ("sec-websocket-protocol", "chat"),
            ("sec-websocket-extensions", "permessage-deflate"),
            ("x-of-tenant-id", "evil"),
            ("x-forwarded-for", "6.6.6.6"),
            ("cf-ray", "forged"),
        ]);
        let out = scrub(&inbound, true);
        assert_eq!(out.get(header::UPGRADE).unwrap(), "websocket");
        assert_eq!(out.get(header::CONNECTION).unwrap(), "Upgrade");
        assert_eq!(out.get_all(header::CONNECTION).iter().count(), 1);
        for h in [
            "sec-websocket-key",
            "sec-websocket-version",
            "sec-websocket-protocol",
            "sec-websocket-extensions",
        ] {
            assert!(out.contains_key(h), "{h} must pass through");
        }
        // Trust-boundary rewrites are unchanged.
        assert_eq!(out.get("x-of-tenant-id").unwrap(), "t");
        assert_eq!(out.get("x-forwarded-for").unwrap(), "203.0.113.9");
        assert!(!out.contains_key("cf-ray"));

        // Non-upgrade (e.g. h2c attempt): both stay stripped.
        let h2c = hm(&[("upgrade", "h2c"), ("connection", "upgrade")]);
        let out = scrub(&h2c, false);
        assert!(!out.contains_key(header::UPGRADE));
        assert!(!out.contains_key(header::CONNECTION));
    }

    #[test]
    fn upgrade_response_headers_keep_handshake_headers_only_for_101() {
        let mut h = hm(&[
            ("upgrade", "WebSocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-accept", "abc"),
            ("sec-websocket-protocol", "chat"),
            ("x-of-error", "forged"),
            ("content-length", "0"),
        ]);
        scrub_upgrade_response_headers(&mut h);
        assert_eq!(h.get(header::UPGRADE).unwrap(), "websocket");
        assert_eq!(h.get(header::CONNECTION).unwrap(), "Upgrade");
        assert_eq!(h.get("sec-websocket-accept").unwrap(), "abc");
        assert_eq!(h.get("sec-websocket-protocol").unwrap(), "chat");
        assert!(!h.contains_key("x-of-error"));
        assert!(!h.contains_key(header::CONTENT_LENGTH));
        // Ordinary responses still lose both.
        let mut h = hm(&[("upgrade", "websocket"), ("connection", "Upgrade")]);
        scrub_response_headers(&mut h);
        assert!(h.is_empty());
    }

    #[test]
    fn ws_capacity_is_a_typed_503_with_platform_code() {
        let e = IngressError::WsCapacity;
        assert_eq!(e.status_and_detail().0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e.to_string(), "ws_capacity");
        assert_eq!(e.metric_reason(), Some("ws_capacity"));
        let c = e.platform_code().expect("has code");
        assert_eq!(c.as_str(), e.to_string());
        assert!(crate::logs::PlatformCode::ALL.contains(&c));
    }

    fn spoofed_inbound() -> HeaderMap {
        hm(&[
            ("x-openflare-caller", "plane"),
            ("x-openflare-build-environment", "prod"),
            ("x-forwarded-for", "6.6.6.6"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "evil.example"),
            ("x-forwarded-port", "8443"),
            ("x-of-tenant-id", "other"),
            ("accept", "text/plain"),
        ])
    }

    fn assert_public_ingress_scrubbed(out: &HeaderMap) {
        assert!(out.keys().all(|k| !k.as_str().starts_with("x-openflare-")));
        assert_eq!(out.get("x-forwarded-for").unwrap(), "192.0.2.9");
        assert_eq!(out.get("x-forwarded-proto").unwrap(), "http");
        assert_eq!(out.get("x-forwarded-host").unwrap(), "app.example.com");
        assert!(out.get("x-forwarded-port").is_none());
        assert_eq!(out.get("accept").unwrap(), "text/plain");
    }

    fn scrub_for(worker: Option<&crate::route::WorkerRoute>) -> HeaderMap {
        scrubbed_headers(
            &spoofed_inbound(),
            "app.example.com",
            worker,
            "192.0.2.9:4000".parse().unwrap(),
            &ForwardedProto::FixedHttp,
            &ClientIpPolicy::None,
            None,
            Version::HTTP_11,
            false,
        )
    }

    /// S5: worker targets lose every `x-openflare-*` and spoofed
    /// `x-forwarded-*`, then get host-authored identity.
    #[test]
    fn worker_target_strips_openflare_and_spoofed_forwarding() {
        let target = crate::route::WorkerRoute {
            tenant_id: "t".into(),
            worker_id: "w".into(),
            assets_first: false,
            images: false,
            preview: None,
            version_id: "v".into(),
            cache: None,
            traffic_collect_paths: false,
        };
        let out = scrub_for(Some(&target));
        assert_public_ingress_scrubbed(&out);
        assert_eq!(out.get("x-of-tenant-id").unwrap(), "t");
        assert_eq!(out.get("x-of-worker-id").unwrap(), "w");
        assert!(out.get(CF_BLOB_HEADER).is_some());
    }

    /// S5: container targets get the same scrub + forwarding rewrite, and
    /// no workerd identity / cfBlob at all (a spoofed `x-of-*` is gone).
    #[test]
    fn container_target_strips_openflare_and_gets_no_worker_identity() {
        let out = scrub_for(None);
        assert_public_ingress_scrubbed(&out);
        assert!(out.keys().all(|k| !k.as_str().starts_with("x-of-")));
        assert!(out.get(CF_BLOB_HEADER).is_none());
    }

    #[test]
    fn openflare_prefix_is_stripped_from_responses() {
        let mut h = hm(&[("x-openflare-debug", "1"), ("content-type", "text/plain")]);
        scrub_response_headers(&mut h);
        assert!(h.get("x-openflare-debug").is_none());
        assert!(h.get("content-type").is_some());
    }

    fn container_state(dir: &std::path::Path) -> Arc<IngressState> {
        let st = IngressState::new(
            crate::supervisor::TenantRegistry::new(),
            Duration::from_secs(5),
            Duration::from_secs(1),
            1024,
        );
        st.set_container_runtime_dir(dir.to_path_buf());
        st
    }

    fn ctr_target() -> crate::route::ContainerRoute {
        crate::route::ContainerRoute {
            tenant_id: "team-a".into(),
            container_id: "ctr-1".into(),
            port_name: "http".into(),
        }
    }

    fn ctr_request() -> Request {
        let mut req = Request::new(Body::empty());
        *req.uri_mut() = "/hello?x=1".parse().unwrap();
        req.headers_mut()
            .insert(header::HOST, HeaderValue::from_static("app.example.com"));
        req.headers_mut()
            .insert("x-openflare-caller", HeaderValue::from_static("spoof"));
        req.headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6"));
        req
    }

    #[tokio::test]
    async fn edge_security_protects_http_and_upgrade_before_dispatch() {
        let state = container_state(std::path::Path::new("/unused"));
        let peer = "192.0.2.1:1234".parse().unwrap();
        for target in [
            crate::route::RouteTarget::Container(ctr_target()),
            crate::route::RouteTarget::Worker(crate::route::WorkerRoute {
                tenant_id: "team-a".into(),
                worker_id: "w".into(),
                version_id: "v".into(),
                assets_first: false,
                images: false,
                preview: None,
                cache: None,
                traffic_collect_paths: false,
            }),
        ] {
            let mut table = RouteTable::test_route("app.example.com", target);
            let mut policy:snapshot_protocol::edge::Policy=serde_json::from_value(serde_json::json!({
          "lists":{},"rules":[{"id":"r","action":"block","resource":"","port":"","host":"","rate":1,"period":60,"burst":1,"simulate":false,
          "groups":[[{"field":"ip","name":"","op":"is","value":"192.0.2.1"}]]}]
          })).unwrap();
            let install = |table: &mut RouteTable, p: &snapshot_protocol::edge::Policy| {
                table.security.insert(
                    "team-a".into(),
                    Arc::new(crate::edge_security::Compiled::new(p).unwrap()),
                );
                state.set_routes(table.clone());
            };
            if let Some(worker) = table.lookup_worker("app.example.com") {
                let mut preview = worker.clone();
                preview.preview = Some(PreviewBinding {
                    version_id: "v".into(),
                    worker_id: "w".into(),
                });
                let mut protected = RouteTable::test_route(
                    "app.example.com",
                    crate::route::RouteTarget::Worker(preview),
                );
                install(&mut protected, &policy);
                assert!(matches!(
                    proxy_inner(state.clone(), peer, ctr_request()).await,
                    Err(IngressError::PreviewForbidden(_))
                ));
            }
            install(&mut table, &policy);
            let mut req = ctr_request();
            req.headers_mut()
                .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            req.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
            assert_eq!(
                proxy_inner(state.clone(), peer, req)
                    .await
                    .unwrap()
                    .status(),
                403
            );
            policy.rules[0].action = snapshot_protocol::edge::Action::Limit;
            install(&mut table, &policy);
            // The first request is allowed through to the absent upstream.
            assert!(proxy_inner(state.clone(), peer, ctr_request())
                .await
                .is_err());
            assert_eq!(
                proxy_inner(state.clone(), peer, ctr_request())
                    .await
                    .unwrap()
                    .status(),
                429
            );
        }
        let samples = state.traffic().collect().await.security_events;
        assert_eq!(samples.len(), 4);
        assert!(!serde_json::to_string(&samples).unwrap().contains("x=1"));
    }

    #[test]
    fn container_socket_path_follows_the_runner_contract() {
        let st = IngressState::new(
            crate::supervisor::TenantRegistry::new(),
            Duration::from_secs(1),
            Duration::from_secs(1),
            1024,
        );
        assert_eq!(
            st.container_socket(&ctr_target()),
            Some(std::path::PathBuf::from(
                "/run/openflare/containers/team-a/ctr-1/http.sock"
            ))
        );
    }

    #[test]
    fn container_socket_rejects_path_components() {
        let st = IngressState::new(
            crate::supervisor::TenantRegistry::new(),
            Duration::from_secs(1),
            Duration::from_secs(1),
            1024,
        );
        for bad in [".", ".."] {
            let mut target = ctr_target();
            target.tenant_id = bad.into();
            assert_eq!(st.container_socket(&target), None, "tenant {bad}");

            let mut target = ctr_target();
            target.container_id = bad.into();
            assert_eq!(st.container_socket(&target), None, "container {bad}");
        }
        let mut target = ctr_target();
        target.port_name = "../http".into();
        assert_eq!(st.container_socket(&target), None, "traversal port");
    }

    /// A container whose runner socket is missing is a typed 503 —
    /// never a panic or a hung request.
    #[tokio::test]
    async fn container_route_missing_socket_is_503() {
        let dir = tempfile::tempdir().unwrap();
        let st = container_state(dir.path());
        let err = proxy_container(
            st,
            "192.0.2.9:4000".parse().unwrap(),
            ctr_request(),
            "app.example.com",
            &ctr_target(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, IngressError::ContainerUnavailable));
        assert_eq!(err.status_and_detail().0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.to_string(), "container_unavailable");
    }

    /// A stale socket file with no listener behind it is also a 503.
    #[tokio::test]
    async fn container_route_dead_socket_is_503() {
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join("team-a").join("ctr-1");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let path = sock_dir.join("http.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let st = container_state(dir.path());
        let err = proxy_container(
            st,
            "192.0.2.9:4000".parse().unwrap(),
            ctr_request(),
            "app.example.com",
            &ctr_target(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, IngressError::ContainerUnavailable));
    }

    /// End to end over a real unix socket: the container sees the path,
    /// a rewritten XFF and no `x-openflare-*`; its own internal response
    /// headers never reach the client.
    #[tokio::test]
    async fn container_route_proxies_over_the_runner_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join("team-a").join("ctr-1");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let listener = tokio::net::UnixListener::bind(sock_dir.join("http.sock")).unwrap();
        let app = Router::new().fallback(any(|req: Request| async move {
            let h = req.headers();
            let body = format!(
                "{}|{}|{}|{}",
                req.uri(),
                h.get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or(""),
                h.keys().any(|k| k.as_str().starts_with("x-openflare-")),
                h.get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or(""),
            );
            ([("x-openflare-internal", "leak"), ("x-ok", "1")], body)
        }));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let st = container_state(dir.path());
        let resp = proxy_container(
            st,
            "192.0.2.9:4000".parse().unwrap(),
            ctr_request(),
            "app.example.com",
            &ctr_target(),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("x-openflare-internal").is_none());
        assert_eq!(resp.headers().get("x-ok").unwrap(), "1");
        let body = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "/hello?x=1|192.0.2.9|false|app.example.com"
        );
    }

    #[tokio::test]
    async fn container_route_enforces_body_cap() {
        let dir = tempfile::tempdir().unwrap();
        let st = container_state(dir.path());
        let mut req = ctr_request();
        req.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("4096"));
        let err = proxy_container(
            st,
            "192.0.2.9:4000".parse().unwrap(),
            req,
            "app.example.com",
            &ctr_target(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, IngressError::PayloadTooLarge));
    }

    fn st(max: usize, per_tenant: usize) -> Arc<IngressState> {
        let reg = crate::supervisor::TenantRegistry::new();
        IngressState::new(reg, Duration::from_secs(1), Duration::from_secs(1), 1024).with_ws_limits(
            Duration::from_secs(1),
            Duration::from_secs(1),
            max,
            per_tenant,
        )
    }

    /// The manual relay is terminal on the FIRST close in either
    /// direction: an upstream EOF must end the pump even while the client
    /// stays open. `copy_bidirectional` would keep consuming client bytes
    /// into the dead upstream until the client left or the idle timer
    /// fired; this pins why the pump is not copy_bidirectional.
    #[tokio::test(flavor = "current_thread")]
    async fn pump_relay_upstream_eof_ends_the_session() {
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut up, up_peer) = tokio::io::duplex(64);
        let started = Instant::now();
        let last_ms = Arc::new(AtomicU64::new(0));
        let pump = pump_relay(
            &mut client,
            &mut up,
            started,
            last_ms,
            30_000,
            tokio::time::Instant::now() + Duration::from_secs(30),
            None,
        );
        // The client never writes and never closes; only the upstream EOF
        // may end the pump.
        drop(up_peer);
        let reason = tokio::time::timeout(Duration::from_secs(5), pump)
            .await
            .expect("pump outlived the upstream EOF");
        assert_eq!(reason, "closed");
    }

    #[test]
    fn permit_cap_is_exact_and_released_on_drop() {
        let st = st(2, 2);
        let a = WsPermit::try_acquire(&st, "t", "w-permit").unwrap();
        let b = WsPermit::try_acquire(&st, "t", "w-permit").unwrap();
        assert_eq!(
            WsPermit::try_acquire(&st, "t", "w-permit").err(),
            Some(WsDenied::Global)
        );
        assert_eq!(st.ws_active.load(Ordering::SeqCst), 2);
        drop(a);
        let c = WsPermit::try_acquire(&st, "t", "w-permit").unwrap();
        drop((b, c));
        assert_eq!(st.ws_active.load(Ordering::SeqCst), 0);
        assert!(st.ws_tenant_active.lock().unwrap().is_empty());
    }

    #[test]
    fn tenant_cap_isolates_tenants_and_rolls_back() {
        let st = st(10, 2);
        let a1 = WsPermit::try_acquire(&st, "a", "w").unwrap();
        let a2 = WsPermit::try_acquire(&st, "a", "w").unwrap();
        // N+1 for tenant a is refused by the tenant cap, and the global
        // reservation made for it is rolled back (no leak).
        assert_eq!(
            WsPermit::try_acquire(&st, "a", "w").err(),
            Some(WsDenied::Tenant)
        );
        assert_eq!(st.ws_active.load(Ordering::SeqCst), 2);
        assert_eq!(WsDenied::Tenant.outcome(), "rejected_tenant_capacity");
        assert_eq!(WsDenied::Global.outcome(), "rejected_capacity");
        // Another tenant is unaffected.
        let b1 = WsPermit::try_acquire(&st, "b", "w").unwrap();
        assert_eq!(st.ws_active.load(Ordering::SeqCst), 3);
        // Release makes room again.
        drop(a1);
        let a3 = WsPermit::try_acquire(&st, "a", "w").unwrap();
        // Global cap wins when both would refuse and is reported as such.
        drop((a2, a3, b1));
        assert_eq!(st.ws_active.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn tenant_map_keys_are_removed_at_zero() {
        let st = st(10, 3);
        let p1 = WsPermit::try_acquire(&st, "x", "w").unwrap();
        let p2 = WsPermit::try_acquire(&st, "y", "w").unwrap();
        assert_eq!(st.ws_tenant_active.lock().unwrap().len(), 2);
        drop(p1);
        {
            let m = st.ws_tenant_active.lock().unwrap();
            assert!(!m.contains_key("x"));
            assert_eq!(m.get("y"), Some(&1));
        }
        // A refused attempt must not leave a key behind either.
        let st2 = st_full();
        assert_eq!(
            WsPermit::try_acquire(&st2, "z", "w").err(),
            Some(WsDenied::Global)
        );
        assert!(!st2.ws_tenant_active.lock().unwrap().contains_key("z"));
        drop(p2);
        assert!(st.ws_tenant_active.lock().unwrap().is_empty());
    }

    /// An ingress whose global cap (1) is already consumed.
    fn st_full() -> Arc<IngressState> {
        let s = st(1, 1);
        std::mem::forget(WsPermit::try_acquire(&s, "other", "w").unwrap());
        s
    }

    /// Fixed-table GeoIP for the injection proof — the real reader
    /// needs a 100 MB MMDB fixture, but everything downstream of
    /// `lookup` (IP selection, gap-filling, header/blob emission) is
    /// the production path.
    struct FakeGeo {
        record: crate::geoip::GeoRecord,
        asked: std::sync::Mutex<Vec<std::net::IpAddr>>,
    }

    impl crate::geoip::GeoLookup for FakeGeo {
        fn lookup(&self, ip: std::net::IpAddr) -> Option<crate::geoip::GeoRecord> {
            self.asked.lock().unwrap().push(ip);
            Some(self.record.clone())
        }
    }

    fn scrub_with_geo(
        inbound: &HeaderMap,
        peer: &str,
        geo: Option<&dyn crate::geoip::GeoLookup>,
    ) -> HeaderMap {
        let target = crate::route::WorkerRoute {
            tenant_id: "t".into(),
            worker_id: "w".into(),
            assets_first: false,
            images: false,
            preview: None,
            version_id: "v-test".into(),
            cache: None,
            traffic_collect_paths: false,
        };
        scrubbed_headers(
            inbound,
            "app.example.com",
            Some(&target),
            peer.parse().unwrap(),
            &ForwardedProto::FixedHttp,
            &ClientIpPolicy::None,
            geo,
            Version::HTTP_11,
            false,
        )
    }

    /// End to end: no trusted upstream chain (direct ingress) + a local
    /// record ⇒ the worker receives `cf-ipcountry`/`cf-ipcontinent`/
    /// `request.cf` geo+ASN for the TCP peer, and the lookup subject is
    /// that peer (never a client-supplied header). With NO local record
    /// the same request carries no geo at all — the degrade path.
    #[test]
    fn local_geoip_injects_cf_headers_and_blob() {
        use std::sync::Mutex;
        let geo = FakeGeo {
            record: crate::geoip::GeoRecord {
                country: Some("JP".into()),
                continent: Some("AS".into()),
                city: Some("Tokyo".into()),
                region: Some("Tokyo".into()),
                region_code: Some("13".into()),
                timezone: Some("Asia/Tokyo".into()),
                latitude: Some("35.68950".into()),
                longitude: Some("139.69170".into()),
                asn: Some(2516),
                as_org: Some("KDDI CORPORATION".into()),
                ..Default::default()
            },
            asked: Mutex::new(Vec::new()),
        };
        // A hostile client tries to steer the lookup with XFF; with no
        // trusted proxy the peer is the client (policy `none`).
        let inbound = hm(&[("x-forwarded-for", "198.51.100.7")]);
        let out = scrub_with_geo(&inbound, "203.0.113.9:4000", Some(&geo));
        assert_eq!(
            geo.asked.lock().unwrap().as_slice(),
            &["203.0.113.9".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(out.get("cf-ipcountry").unwrap(), "JP");
        assert_eq!(out.get("cf-ipcontinent").unwrap(), "AS");
        assert_eq!(out.get("cf-ipcity").unwrap(), "Tokyo");
        assert_eq!(out.get("cf-region-code").unwrap(), "13");
        assert_eq!(out.get("cf-timezone").unwrap(), "Asia/Tokyo");
        let blob: serde_json::Value =
            serde_json::from_str(out.get(CF_BLOB_HEADER).unwrap().to_str().unwrap()).unwrap();
        assert_eq!(blob["country"], "JP");
        assert_eq!(blob["city"], "Tokyo");
        assert_eq!(blob["asn"], 2516);
        assert!(blob["asn"].is_u64());
        assert_eq!(blob["asOrganization"], "KDDI CORPORATION");
        // Local geo never fabricates the CF-only identity fields.
        assert!(out.get("cf-connecting-ip").is_none());
        assert!(out.get("cf-ray").is_none());

        // No lookup surface ⇒ exactly the pre-GeoIP behaviour.
        let plain = scrub_with_geo(&inbound, "203.0.113.9:4000", None);
        assert!(plain.get("cf-ipcountry").is_none());
        let blob: serde_json::Value =
            serde_json::from_str(plain.get(CF_BLOB_HEADER).unwrap().to_str().unwrap()).unwrap();
        assert!(blob.get("country").is_none() && blob.get("asn").is_none());
    }

    #[test]
    fn geoip_lookup_ip_never_resolves_a_trusted_proxy() {
        use std::str::FromStr;
        let policy = ClientIpPolicy::Cloudflare {
            trusted: vec![of_config::Cidr::parse("10.42.0.0/16").unwrap()],
            cloudflare: vec![of_config::Cidr::parse("104.16.0.0/13").unwrap()],
        };
        let peer_ip = std::net::IpAddr::from_str("10.42.0.1").unwrap();
        let headers = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(
                axum::http::HeaderName::from_str("x-forwarded-for").unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
            h
        };
        let inbound = HeaderMap::new();
        // Trusted CF-fronting peer + empty XFF chain ⇒ resolve_client_ip
        // finds no client identity. The proxy's own datacenter IP must
        // NOT be looked up (its geo would be re-injected as
        // edge-verified cf-ipcountry/request.cf).
        assert!(geoip_lookup_ip(&policy, &peer_ip, &inbound).is_none());
        // Unparseable XFF: same result.
        assert!(geoip_lookup_ip(&policy, &peer_ip, &headers("unknown,junk")).is_none());
        // Trusted peer + real client in XFF ⇒ the client, not the peer.
        assert_eq!(
            geoip_lookup_ip(&policy, &peer_ip, &headers("203.0.113.9")),
            Some(std::net::IpAddr::from_str("203.0.113.9").unwrap())
        );
        // Peer OUTSIDE the trusted set: its XFF is ignored, so the peer
        // itself is the client as far as this edge can verify.
        let outside = std::net::IpAddr::from_str("192.0.2.55").unwrap();
        assert_eq!(geoip_lookup_ip(&policy, &outside, &inbound), Some(outside));
        // No trusted-proxy policy at all ⇒ the peer is the client.
        assert_eq!(
            geoip_lookup_ip(&ClientIpPolicy::None, &peer_ip, &inbound),
            Some(peer_ip)
        );
    }
}

/// Build a body-less GET copy of a request for a background SWR refresh.
/// The cache only serves GET/HEAD, so dropping the body is lossless.
fn clone_get(req: &Request) -> Request {
    let mut b = Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version());
    for (k, v) in req.headers() {
        b = b.header(k, v);
    }
    b.body(Body::empty()).expect("empty request")
}
