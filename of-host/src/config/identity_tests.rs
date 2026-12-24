use super::*;

#[test]
fn identity_proxies_require_explicit_addresses() {
    assert!(IngressConfig::default().identity_proxies.is_empty());
    let cfg: IngressConfig =
        toml::from_str(r#"identityProxies = ["192.0.2.1","2001:db8::1"]"#).unwrap();
    assert_eq!(cfg.identity_proxies.len(), 2);
    assert!(toml::from_str::<IngressConfig>(r#"identityProxies = ["0.0.0.0/0"]"#).is_err());
}

/// MIG-9: `[ingress.clientIp]` — mode/CIDR cross-validation and the
/// catch-all guards (a degenerate trust list must fail startup,
/// never silently trust everything).
#[test]
fn ingress_client_ip_strategy() {
    // default = none → ok, ClientIpPolicy::None.
    let d = IngressConfig::default();
    d.validate().unwrap();
    assert!(matches!(
        d.client_ip_policy(),
        crate::ingress::ClientIpPolicy::None
    ));

    let proxy = of_config::Cidr::parse("10.42.0.0/16").unwrap();
    let cf = of_config::Cidr::parse("172.64.0.0/13").unwrap();
    let cf6 = of_config::Cidr::parse("2400:cb00::/32").unwrap();

    // mode=none with stray lists → reject (fail closed, not ignored).
    let e = ClientIpConfig {
        mode: ClientIpMode::None,
        trusted_cidrs: vec![proxy],
        ..Default::default()
    }
    .validate()
    .unwrap_err()
    .to_string();
    assert!(e.contains("clientIp"), "{e}");

    // trusted-xff without a trusted set → reject; with a CF list → reject.
    let e = ClientIpConfig {
        mode: ClientIpMode::TrustedXff,
        ..Default::default()
    }
    .validate()
    .unwrap_err()
    .to_string();
    assert!(e.contains("trustedCidrs"), "{e}");
    let e = ClientIpConfig {
        mode: ClientIpMode::TrustedXff,
        trusted_cidrs: vec![proxy],
        cloudflare_cidrs: vec![cf],
        ..Default::default()
    }
    .validate()
    .unwrap_err()
    .to_string();
    assert!(e.contains("cloudflareCidrs"), "{e}");

    // cloudflare needs BOTH lists.
    let e = ClientIpConfig {
        mode: ClientIpMode::Cloudflare,
        trusted_cidrs: vec![proxy],
        ..Default::default()
    }
    .validate()
    .unwrap_err()
    .to_string();
    assert!(e.contains("cloudflareCidrs"), "{e}");

    // Catch-all trusted proxies are always rejected — even when the
    // mode legitimately requires a list.
    for cidr in ["0.0.0.0/0", "::/0"] {
        let e = ClientIpConfig {
            mode: ClientIpMode::TrustedXff,
            trusted_cidrs: vec![of_config::Cidr::parse(cidr).unwrap()],
            ..Default::default()
        }
        .validate()
        .unwrap_err()
        .to_string();
        assert!(e.contains("trustedCidrs"), "{cidr}: {e}");
    }
    // Overly broad or catch-all CF lists rejected (v4 < /8, v6 < /16;
    // real CF ranges reach /13 v4 and /29 v6, both still admitted).
    for cidr in ["0.0.0.0/0", "10.0.0.0/7", "::/0", "2000::/15"] {
        let e = ClientIpConfig {
            mode: ClientIpMode::Cloudflare,
            trusted_cidrs: vec![proxy],
            cloudflare_cidrs: vec![of_config::Cidr::parse(cidr).unwrap()],
        }
        .validate()
        .unwrap_err()
        .to_string();
        assert!(e.contains("cloudflareCidrs"), "{cidr}: {e}");
    }
    // And the same guard on forwardedProtoTrusted.
    let e = IngressConfig {
        forwarded_proto: ForwardedProtoMode::TrustedProxyHeader,
        forwarded_proto_trusted: vec![of_config::Cidr::parse("0.0.0.0/0").unwrap()],
        ..Default::default()
    }
    .validate()
    .unwrap_err()
    .to_string();
    assert!(e.contains("forwardedProtoTrusted"), "{e}");

    // A complete cloudflare config validates and maps to the policy.
    let cfg = ClientIpConfig {
        mode: ClientIpMode::Cloudflare,
        trusted_cidrs: vec![proxy],
        cloudflare_cidrs: vec![cf, cf6],
    };
    cfg.validate().unwrap();
    match cfg.policy() {
        crate::ingress::ClientIpPolicy::Cloudflare {
            trusted,
            cloudflare,
        } => {
            assert_eq!(trusted.len(), 1);
            assert_eq!(cloudflare.len(), 2);
        }
        _ => panic!("expected Cloudflare"),
    }
    // kebab-case TOML contract.
    let parsed: IngressConfig = toml::from_str(
        "[clientIp]\nmode = \"cloudflare\"\ntrustedCidrs = [\"10.42.0.0/16\"]\ncloudflareCidrs = [\"172.64.0.0/13\", \"2400:cb00::/32\"]\n",
    )
    .unwrap();
    parsed.validate().unwrap();
}
