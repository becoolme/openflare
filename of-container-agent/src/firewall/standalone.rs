//! Host firewall for standalone bridges (design §8.4).
//!
//! Forwarded traffic (DOCKER-USER → `OFN-FWD`), per bridge X, in order:
//!
//! 1. X → X: ACCEPT (same network)
//! 2. replies into X: ACCEPT (conntrack established)
//! 3. X → deny ranges (private, link-local, metadata, …): DROP
//! 4. X → any other Docker/runner bridge: DROP
//! 5. X → anywhere else: ACCEPT when egress = internet, DROP when none
//! 6. anything else into X: DROP
//!
//! Traffic to the host namespace (INPUT → `OFN-IN`): replies to
//! host-originated connections (socket proxy, health probes) are accepted,
//! the gateway's DNS (udp/tcp 53) and HTTP (tcp 80) ports are accepted for
//! the future of-container-gateway, everything else from X is dropped.
//!
//! Anti-spoof (nft bridge family): a frame entering bridge X from a port
//! must carry a leased (MAC, IPv4) pair; IPv6 frames are dropped. The
//! bridge's IPv6 sysctl is also disabled where the deployment permits it,
//! but containerized runners normally cannot write `/proc/sys` and rely on
//! the nftables drop as the enforcement layer.
//!
//! The chains are runner-owned and replaced atomically with
//! `iptables-restore --noflush`; Docker's and the agent's own rules are
//! never touched.

use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::standalone::model::Egress;

pub const FORWARD_CHAIN: &str = "OFN-FWD";
pub const INPUT_CHAIN: &str = "OFN-IN";
pub const NFT_TABLE: &str = "openflare_antispoof";
const OTHER_BRIDGES: [&str; 3] = ["docker0", "br+", "ofn+"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallNetwork {
    pub bridge: String,
    pub subnet: String,
    pub gateway: Ipv4Addr,
    pub egress: Egress,
    /// Leased (IPv4, MAC) pairs.
    pub endpoints: Vec<(Ipv4Addr, String)>,
}

fn valid_bridge(name: &str) -> bool {
    name.len() == 15
        && name.starts_with("ofn-")
        && name[4..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn valid_mac(mac: &str) -> bool {
    mac.len() == 17
        && mac.split(':').count() == 6
        && mac
            .split(':')
            .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn validate(networks: &[FirewallNetwork]) -> io::Result<()> {
    for network in networks {
        if !valid_bridge(&network.bridge)
            || network.endpoints.iter().any(|(_, mac)| !valid_mac(mac))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to render firewall rules for a malformed bridge or MAC",
            ));
        }
    }
    Ok(())
}

/// `iptables-restore --noflush` input for the filter table.
pub fn iptables_rules(networks: &[FirewallNetwork]) -> String {
    let mut out = String::from("*filter\n");
    out.push_str(&format!(
        ":{FORWARD_CHAIN} - [0:0]\n:{INPUT_CHAIN} - [0:0]\n"
    ));
    out.push_str(&format!("-F {FORWARD_CHAIN}\n-F {INPUT_CHAIN}\n"));
    for network in networks {
        let x = &network.bridge;
        let fwd = |rule: &str| format!("-A {FORWARD_CHAIN} {rule}\n");
        out.push_str(&fwd(&format!("-i {x} -o {x} -j ACCEPT")));
        out.push_str(&fwd(&format!(
            "-o {x} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
        )));
        for (cidr, _code) in of_config::egress::IPV4_DENY_RANGES {
            out.push_str(&fwd(&format!("-i {x} -d {cidr} -j DROP")));
        }
        for other in OTHER_BRIDGES {
            out.push_str(&fwd(&format!("-i {x} -o {other} -j DROP")));
        }
        let verdict = match network.egress {
            Egress::Internet => "ACCEPT",
            Egress::None => "DROP",
        };
        out.push_str(&fwd(&format!("-i {x} -j {verdict}")));
        out.push_str(&fwd(&format!("-o {x} -j DROP")));

        let input = |rule: &str| format!("-A {INPUT_CHAIN} {rule}\n");
        out.push_str(&input(&format!(
            "-i {x} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
        )));
        let gateway = network.gateway;
        for (proto, port) in [("udp", 53), ("tcp", 53), ("tcp", 80)] {
            out.push_str(&input(&format!(
                "-i {x} -d {gateway}/32 -p {proto} -m {proto} --dport {port} -j ACCEPT"
            )));
        }
        out.push_str(&input(&format!("-i {x} -j DROP")));
    }
    out.push_str(&format!(
        "-A {FORWARD_CHAIN} -j RETURN\n-A {INPUT_CHAIN} -j RETURN\n"
    ));
    out.push_str("COMMIT\n");
    out
}

/// `nft -f -` script replacing the runner's bridge-family anti-spoof table.
pub fn nft_script(networks: &[FirewallNetwork]) -> String {
    let mut out = format!("table bridge {NFT_TABLE}\ndelete table bridge {NFT_TABLE}\n");
    out.push_str(&format!("table bridge {NFT_TABLE} {{\n"));
    for network in networks {
        let set = network.bridge.replace('-', "_");
        out.push_str(&format!(
            "  set {set} {{\n    type ether_addr . ipv4_addr\n"
        ));
        if !network.endpoints.is_empty() {
            let elements = network
                .endpoints
                .iter()
                .map(|(ip, mac)| format!("{mac} . {ip}"))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("    elements = {{ {elements} }}\n"));
        }
        out.push_str("  }\n");
    }
    out.push_str(
        "  chain prerouting {\n    type filter hook prerouting priority -300; policy accept;\n",
    );
    for network in networks {
        let x = &network.bridge;
        let set = x.replace('-', "_");
        out.push_str(&format!("    meta ibrname \"{x}\" ether type ip6 drop\n"));
        out.push_str(&format!(
            "    meta ibrname \"{x}\" ether type ip ether saddr . ip saddr != @{set} drop\n"
        ));
        out.push_str(&format!(
            "    meta ibrname \"{x}\" ether type arp arp saddr ether . arp saddr ip != @{set} drop\n"
        ));
        out.push_str(&format!(
            "    meta ibrname \"{x}\" ether type != {{ ip, arp }} drop\n"
        ));
    }
    out.push_str("  }\n}\n");
    out
}

#[async_trait]
pub trait FirewallApi: Send {
    async fn apply(&mut self, networks: &[FirewallNetwork]) -> io::Result<()>;
}

/// Development only (`--no-firewall`): records nothing, enforces nothing.
pub struct NoFirewall;

#[async_trait]
impl FirewallApi for NoFirewall {
    async fn apply(&mut self, networks: &[FirewallNetwork]) -> io::Result<()> {
        validate(networks)
    }
}

pub struct StandaloneFirewall {
    iptables: PathBuf,
    iptables_restore: PathBuf,
    nft: PathBuf,
    timeout: Duration,
}

impl Default for StandaloneFirewall {
    fn default() -> Self {
        Self {
            iptables: PathBuf::from("/usr/sbin/iptables"),
            iptables_restore: PathBuf::from("/usr/sbin/iptables-restore"),
            nft: PathBuf::from("/usr/sbin/nft"),
            timeout: Duration::from_secs(5),
        }
    }
}

impl StandaloneFirewall {
    async fn run(&self, program: &PathBuf, args: &[&str], stdin: Option<&str>) -> io::Result<()> {
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("spawn {}: {error}", program.display()),
            )
        })?;
        let pipe = child.stdin.take();
        let write_stdin = async move {
            if let (Some(input), Some(mut pipe)) = (stdin, pipe) {
                pipe.write_all(input.as_bytes()).await?;
                drop(pipe);
            }
            Ok::<(), io::Error>(())
        };
        let operation = async move {
            let (_written, output) = tokio::try_join!(write_stdin, child.wait_with_output())?;
            Ok::<std::process::Output, io::Error>(output)
        };
        let output = tokio::time::timeout(self.timeout, operation)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "firewall command timed out"))??;
        if output.status.success() {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "{} {} exited with {}: {}",
            program.display(),
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    async fn ensure_jump(&self, parent: &str, chain: &str) -> io::Result<()> {
        if self
            .run(&self.iptables, &["-w", "-C", parent, "-j", chain], None)
            .await
            .is_ok()
        {
            return Ok(());
        }
        self.run(
            &self.iptables,
            &["-w", "-I", parent, "1", "-j", chain],
            None,
        )
        .await
    }
}

#[async_trait]
impl FirewallApi for StandaloneFirewall {
    async fn apply(&mut self, networks: &[FirewallNetwork]) -> io::Result<()> {
        validate(networks)?;
        // Chains first (restore declares them), then the jumps, so a jump
        // never points at a missing chain.
        self.run(
            &self.iptables_restore,
            &["-w", "--noflush"],
            Some(&iptables_rules(networks)),
        )
        .await?;
        self.ensure_jump("DOCKER-USER", FORWARD_CHAIN).await?;
        self.ensure_jump("INPUT", INPUT_CHAIN).await?;
        self.run(&self.nft, &["-f", "-"], Some(&nft_script(networks)))
            .await?;
        for network in networks {
            let path = format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", network.bridge);
            match std::fs::write(&path, b"1") {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    // Container deployments mount /proc/sys read-only even when
                    // the runner holds NET_ADMIN. IPv6 remains blocked by the
                    // nftables bridge rules above, so this hardening sysctl is
                    // best-effort rather than a reason to reject an otherwise
                    // successfully applied firewall.
                    tracing::info!(
                        %error,
                        %path,
                        "bridge IPv6 sysctl unavailable; relying on nftables IPv6 drop"
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn network(egress: Egress) -> FirewallNetwork {
        FirewallNetwork {
            bridge: "ofn-0123456789a".into(),
            subnet: "10.200.0.0/24".into(),
            gateway: Ipv4Addr::new(10, 200, 0, 1),
            egress,
            endpoints: vec![(Ipv4Addr::new(10, 200, 0, 2), "02:42:0a:c8:00:02".into())],
        }
    }

    fn position(rules: &str, needle: &str) -> usize {
        rules
            .find(needle)
            .unwrap_or_else(|| panic!("missing rule {needle}\n{rules}"))
    }

    #[test]
    fn forward_rules_are_ordered_per_design() {
        let rules = iptables_rules(&[network(Egress::Internet)]);
        let x = "ofn-0123456789a";
        let same = position(&rules, &format!("-i {x} -o {x} -j ACCEPT"));
        let deny = position(&rules, &format!("-i {x} -d 10.0.0.0/8 -j DROP"));
        let metadata = position(&rules, &format!("-i {x} -d 169.254.0.0/16 -j DROP"));
        let bridges = position(&rules, &format!("-i {x} -o ofn+ -j DROP"));
        let egress = position(&rules, &format!("-A OFN-FWD -i {x} -j ACCEPT"));
        let inbound = position(&rules, &format!("-A OFN-FWD -o {x} -j DROP"));
        assert!(same < deny && deny < metadata.max(deny) + 1);
        assert!(deny < bridges && bridges < egress && egress < inbound);
        assert!(rules.contains(&format!(
            "-i {x} -d 10.200.0.1/32 -p udp -m udp --dport 53 -j ACCEPT"
        )));
        assert!(rules.contains(&format!("-A OFN-IN -i {x} -j DROP")));
        assert!(rules.ends_with("-A OFN-FWD -j RETURN\n-A OFN-IN -j RETURN\nCOMMIT\n"));
    }

    #[test]
    fn egress_none_drops_internet() {
        let rules = iptables_rules(&[network(Egress::None)]);
        assert!(rules.contains("-A OFN-FWD -i ofn-0123456789a -j DROP"));
        assert!(!rules.contains("-A OFN-FWD -i ofn-0123456789a -j ACCEPT"));
    }

    #[test]
    fn anti_spoof_binds_mac_and_ip_and_drops_ipv6() {
        let script = nft_script(&[network(Egress::Internet)]);
        assert!(script.contains("elements = { 02:42:0a:c8:00:02 . 10.200.0.2 }"));
        assert!(script.contains("meta ibrname \"ofn-0123456789a\" ether type ip6 drop"));
        assert!(script.contains("ether saddr . ip saddr != @ofn_0123456789a drop"));
        assert!(script.starts_with("table bridge openflare_antispoof\ndelete table"));
    }

    #[test]
    fn malformed_names_are_refused() {
        let mut bad = network(Egress::Internet);
        bad.bridge = "eth0".into();
        assert!(validate(&[bad]).is_err());
        let mut bad = network(Egress::Internet);
        bad.endpoints[0].1 = "x; drop".into();
        assert!(validate(&[bad]).is_err());
    }

    #[tokio::test]
    async fn spawn_errors_name_the_missing_program() {
        let firewall = StandaloneFirewall::default();
        let missing = PathBuf::from("/definitely-not-present/of-nft");
        let error = firewall.run(&missing, &[], None).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            error.to_string().contains(missing.to_str().unwrap()),
            "error names the program: {error}"
        );
    }

    #[tokio::test]
    async fn stdin_write_is_inside_command_timeout() {
        let firewall = StandaloneFirewall {
            timeout: Duration::from_millis(100),
            ..StandaloneFirewall::default()
        };
        let input = "x".repeat(4 * 1024 * 1024);
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            firewall.run(
                &PathBuf::from("/bin/sh"),
                &["-c", "exec sleep 30"],
                Some(&input),
            ),
        )
        .await
        .expect("stdin delivery itself must be bounded");
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
