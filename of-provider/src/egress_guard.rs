//! Connect-time egress guard for tenant-supplied upstream endpoints.
//!
//! A tenant-configured host is checked against the platform's
//! non-public address policy ([`of_config::egress::ip_deny_code`], the
//! same tables the egress worker and the NetworkPolicy use) on the
//! addresses that are actually dialed — not only when the endpoint is
//! accepted. The check runs inside the HTTP client's DNS resolver, so a
//! name that resolves to a public address at configuration time and to
//! a loopback, private, link-local (cloud metadata) or otherwise
//! non-public address later is refused before any connection is opened.
//!
//! IP-literal hosts never reach a resolver; [`check_endpoint_host`]
//! covers them (a literal cannot change between check and use).

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Resolution refused by the public-only policy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("egress to non-public address refused ({code})")]
pub struct EgressDenied {
    /// Stable deny code (`ip_loopback`, `ip_private`, ...).
    pub code: &'static str,
}

/// Deny code for `ip`, `None` when the address is public.
pub fn deny_code(ip: IpAddr) -> Option<&'static str> {
    of_config::egress::ip_deny_code(ip)
}

/// Endpoint-level check for a tenant-supplied base URL: IP-literal
/// hosts are classified directly (they bypass DNS), `localhost` names
/// are refused outright. Domain names are otherwise left to the
/// connect-time [`PublicOnlyResolver`].
pub fn check_endpoint_host(endpoint: &str) -> Result<(), EgressDenied> {
    let url = reqwest::Url::parse(endpoint).map_err(|_| EgressDenied { code: "invalid" })?;
    let host = url.host_str().ok_or(EgressDenied { code: "invalid" })?;
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return match deny_code(ip) {
            Some(code) => Err(EgressDenied { code }),
            None => Ok(()),
        };
    }
    let name = bare.trim_end_matches('.').to_ascii_lowercase();
    if name == "localhost" || name.ends_with(".localhost") {
        return Err(EgressDenied {
            code: "ip_loopback",
        });
    }
    Ok(())
}

/// Resolve a tenant-supplied TCP `host:port` under the public-only policy and
/// return the verified [`SocketAddr`]s to dial directly (preventing DNS
/// rebinding between validation and connect).
pub async fn resolve_public_tcp(host: &str, port: u16) -> Result<Vec<SocketAddr>, EgressDenied> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare.is_empty() {
        return Err(EgressDenied { code: "invalid" });
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return match deny_code(ip) {
            Some(code) => Err(EgressDenied { code }),
            None => Ok(vec![SocketAddr::new(ip, port)]),
        };
    }
    let name = bare.trim_end_matches('.').to_ascii_lowercase();
    if name == "localhost" || name.ends_with(".localhost") {
        return Err(EgressDenied {
            code: "ip_loopback",
        });
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare, port))
        .await
        .map_err(|_| EgressDenied { code: "no_address" })?
        .collect();
    if addrs.is_empty() {
        return Err(EgressDenied { code: "no_address" });
    }
    if let Some(code) = addrs.iter().find_map(|a| deny_code(a.ip())) {
        return Err(EgressDenied { code });
    }
    Ok(addrs)
}

/// True when `err` (or anything in its source chain) is an
/// [`EgressDenied`] refusal.
pub fn is_egress_denied(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.downcast_ref::<EgressDenied>().is_some() {
            return true;
        }
        cur = e.source();
    }
    false
}

/// System resolver (`getaddrinfo` via tokio).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// DNS resolver that refuses any name resolving to a non-public
/// address. Every returned address must be public; one non-public
/// record fails the whole resolution (no partial answers that could
/// race a later rebinding).
#[derive(Clone)]
pub struct PublicOnlyResolver {
    inner: Arc<dyn Resolve>,
}

impl std::fmt::Debug for PublicOnlyResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublicOnlyResolver")
    }
}

impl Default for PublicOnlyResolver {
    fn default() -> Self {
        Self::system()
    }
}

impl PublicOnlyResolver {
    /// Guard over the system resolver.
    pub fn system() -> Self {
        Self::with_inner(Arc::new(SystemResolver))
    }

    /// Guard over an arbitrary resolver (tests inject fixed answers).
    pub fn with_inner(inner: Arc<dyn Resolve>) -> Self {
        Self { inner }
    }
}

impl Resolve for PublicOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let lookup = self.inner.resolve(name);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = lookup.await?.collect();
            if addrs.is_empty() {
                return Err(Box::new(EgressDenied { code: "no_address" }) as _);
            }
            if let Some(code) = addrs.iter().find_map(|a| deny_code(a.ip())) {
                return Err(Box::new(EgressDenied { code }) as _);
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    struct Fixed(Vec<IpAddr>);
    impl Resolve for Fixed {
        fn resolve(&self, _name: Name) -> Resolving {
            let addrs: Vec<SocketAddr> = self.0.iter().map(|ip| SocketAddr::new(*ip, 0)).collect();
            Box::pin(async move { Ok(Box::new(addrs.into_iter()) as Addrs) })
        }
    }

    async fn resolve(ips: &[&str]) -> Result<Vec<SocketAddr>, String> {
        let ips = ips.iter().map(|s| s.parse().unwrap()).collect();
        let r = PublicOnlyResolver::with_inner(Arc::new(Fixed(ips)));
        match r.resolve(Name::from_str("bucket.example").unwrap()).await {
            Ok(a) => Ok(a.collect()),
            Err(e) => {
                assert!(is_egress_denied(e.as_ref()), "{e}");
                Err(e.to_string())
            }
        }
    }

    #[tokio::test]
    async fn resolver_refuses_non_public_answers() {
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00:ec2::254",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(resolve(&[ip]).await.is_err(), "{ip}");
        }
        // One bad record poisons the whole answer.
        assert!(resolve(&["8.8.8.8", "10.0.0.1"]).await.is_err());
        assert!(resolve(&[]).await.is_err());
    }

    #[tokio::test]
    async fn system_resolver_guard_refuses_loopback_names() {
        let r = PublicOnlyResolver::system();
        let err = match r.resolve(Name::from_str("localhost").unwrap()).await {
            Ok(_) => panic!("localhost resolved through the guard"),
            Err(e) => e,
        };
        assert!(is_egress_denied(err.as_ref()), "{err}");
    }

    #[tokio::test]
    async fn resolver_passes_public_answers() {
        let got = resolve(&["8.8.8.8", "2606:4700::1111"]).await.unwrap();
        assert_eq!(got.len(), 2);
    }

    #[test]
    fn endpoint_literals_and_localhost_are_checked() {
        for bad in [
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
            "https://169.254.169.254",
            "https://10.1.2.3",
            "https://[::ffff:10.0.0.1]",
            "http://2130706433",
            "http://localhost:9000",
            "http://LOCALHOST.:9000",
            "http://s3.localhost",
            "not a url",
        ] {
            assert!(check_endpoint_host(bad).is_err(), "{bad}");
        }
        for ok in [
            "https://s3.example.com",
            "https://8.8.8.8",
            "https://abc.r2.cloudflarestorage.com",
        ] {
            assert!(check_endpoint_host(ok).is_ok(), "{ok}");
        }
    }
}
