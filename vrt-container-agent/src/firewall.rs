//! Host iptables reconciliation for tenant bridge isolation.
//!
//! Docker bridge membership alone is not a tenant boundary: cross-bridge
//! traffic may be routed and source-NATed by the host, making it impossible
//! for the destination network namespace to distinguish it from legitimate
//! host-originated workerd traffic. The enforcement point therefore belongs
//! in the host forward path. Docker evaluates DOCKER-USER before its own
//! forwarding rules and explicitly reserves it for local administration.
//!
//! For every agent-owned tenant bridge we drop traffic whose input interface
//! is that tenant bridge and whose output interface is any Docker bridge.
//! Host-originated workerd traffic is not forwarded traffic, and internet
//! egress does not leave through another Docker bridge, so this narrow shape
//! blocks container east-west traffic without breaking either data path.

use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use tokio::process::Command;

pub(crate) mod standalone;

const CHAIN: &str = "DOCKER-USER";
const COMMENT: &str = "vrt-container-agent-tenant-isolation";
const BRIDGE_OUTPUTS: [&str; 2] = ["br+", "docker0"];

#[derive(Clone, Debug)]
pub struct HostFirewall {
    program: PathBuf,
    command_timeout: Duration,
}

impl Default for HostFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl HostFirewall {
    pub fn new() -> Self {
        Self {
            program: PathBuf::from("/usr/sbin/iptables"),
            command_timeout: Duration::from_secs(3),
        }
    }

    /// Ensure every desired tenant bridge has both isolation rules and remove
    /// owned rules for bridges that are no longer desired. Unknown or foreign
    /// rules are never adopted or deleted, even if they carry a similar shape.
    pub async fn reconcile_interfaces(&self, interfaces: &BTreeSet<String>) -> io::Result<()> {
        for interface in interfaces {
            validate_bridge_interface(interface)?;
        }
        let desired = desired_rule_specs(interfaces);
        let existing = self.owned_rules().await?;
        for spec in desired.iter().filter(|spec| !existing.contains(*spec)) {
            self.insert_rule(spec).await?;
        }
        let desired_canonical: BTreeSet<String> =
            desired.iter().map(|spec| canonical(spec)).collect();
        for spec in existing
            .iter()
            .filter(|spec| !desired_canonical.contains(&canonical(spec)))
        {
            self.delete_rule(spec).await?;
        }
        Ok(())
    }

    /// Ensure one newly provisioned tenant bridge is isolated without
    /// deleting rules for other active tenants. Reconcile performs the
    /// authoritative cleanup; this path exists so a tenant agent never starts
    /// in the window between network creation and the next cleanup scan.
    pub async fn ensure_interface(&self, interface: &str) -> io::Result<()> {
        validate_bridge_interface(interface)?;
        let existing = self.owned_rules().await?;
        for output in BRIDGE_OUTPUTS {
            let spec = rule_spec(interface, output);
            if !existing.contains(&spec) {
                self.insert_rule(&spec).await?;
            }
        }
        Ok(())
    }

    async fn owned_rules(&self) -> io::Result<BTreeSet<Vec<String>>> {
        let output = self
            .run(&["-w".to_string(), "-S".to_string(), CHAIN.to_string()])
            .await?;
        if !output.status.success() {
            return Err(command_error("iptables list DOCKER-USER", &output));
        }
        let stdout = String::from_utf8(output.stdout).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "iptables output was not UTF-8")
        })?;
        Ok(stdout
            .lines()
            .filter_map(parse_owned_rule)
            .collect::<BTreeSet<_>>())
    }

    async fn insert_rule(&self, spec: &[String]) -> io::Result<()> {
        let mut args = vec![
            "-w".to_string(),
            "-I".to_string(),
            CHAIN.to_string(),
            "1".to_string(),
        ];
        args.extend_from_slice(spec);
        let output = self.run(&args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_error("iptables insert tenant isolation", &output))
        }
    }

    async fn delete_rule(&self, spec: &[String]) -> io::Result<()> {
        let mut args = vec!["-w".to_string(), "-D".to_string(), CHAIN.to_string()];
        args.extend_from_slice(spec);
        let output = self.run(&args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_error("iptables delete tenant isolation", &output))
        }
    }

    async fn run(&self, args: &[String]) -> io::Result<std::process::Output> {
        tokio::time::timeout(
            self.command_timeout,
            Command::new(&self.program).args(args).output(),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out executing iptables reconciliation",
            )
        })?
    }
}

/// Docker names custom bridges `br-<first twelve lowercase hex of network ID>`.
/// The ID comes from Docker, not tenant input, but is still validated before
/// being embedded in a host firewall rule.
pub fn network_interface_name(network_id: &str) -> io::Result<String> {
    if network_id.len() < 12
        || !network_id[..12]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Docker network id did not have a lowercase hex bridge prefix",
        ));
    }
    Ok(format!("br-{}", &network_id[..12]))
}

fn validate_bridge_interface(interface: &str) -> io::Result<()> {
    if interface.len() == 15
        && interface.starts_with("br-")
        && interface[3..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tenant bridge interface name must be br-<12 lowercase hex>",
        ))
    }
}

fn desired_rule_specs(interfaces: &BTreeSet<String>) -> BTreeSet<Vec<String>> {
    let mut out = BTreeSet::new();
    for interface in interfaces {
        for output in BRIDGE_OUTPUTS {
            out.insert(rule_spec(interface, output));
        }
    }
    out
}

fn rule_spec(interface: &str, output: &str) -> Vec<String> {
    [
        "-i",
        interface,
        "-o",
        output,
        "-m",
        "comment",
        "--comment",
        COMMENT,
        "-j",
        "DROP",
    ]
    .iter()
    .map(|part| part.to_string())
    .collect()
}

fn canonical(spec: &[String]) -> String {
    spec.join(" ")
}

fn parse_owned_rule(line: &str) -> Option<Vec<String>> {
    let rest = line.strip_prefix("-A DOCKER-USER ")?;
    let tokens: Vec<String> = rest.split_whitespace().map(str::to_string).collect();
    if tokens.len() != 10
        || tokens[0] != "-i"
        || tokens[2] != "-o"
        || !BRIDGE_OUTPUTS.contains(&tokens[3].as_str())
        || tokens[4] != "-m"
        || tokens[5] != "comment"
        || tokens[6] != "--comment"
        || tokens[7] != COMMENT
        || tokens[8] != "-j"
        || tokens[9] != "DROP"
        || validate_bridge_interface(&tokens[1]).is_err()
    {
        return None;
    }
    Some(tokens)
}

fn command_error(operation: &str, output: &std::process::Output) -> io::Error {
    let stderr = String::from_utf8_lossy(&output.stderr);
    io::Error::other(format!(
        "{operation} exited with {}: {}",
        output.status,
        stderr.trim()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interfaces() -> BTreeSet<String> {
        BTreeSet::from(["br-0123456789ab".to_string()])
    }

    #[test]
    fn network_interface_name_uses_canonical_docker_prefix() {
        let id = format!("0123456789ab{}", "c".repeat(52));
        assert_eq!(network_interface_name(&id).unwrap(), "br-0123456789ab");
        assert!(network_interface_name("0123456789AB").is_err());
        assert!(network_interface_name("short").is_err());
    }

    #[test]
    fn desired_rules_cover_custom_and_default_docker_bridges() {
        let specs = desired_rule_specs(&interfaces());
        assert!(specs.contains(&rule_spec("br-0123456789ab", "br+")));
        assert!(specs.contains(&rule_spec("br-0123456789ab", "docker0")));
    }

    #[test]
    fn parses_only_exact_owned_rule_shape() {
        let line = "-A DOCKER-USER -i br-0123456789ab -o br+ -m comment --comment vrt-container-agent-tenant-isolation -j DROP";
        assert_eq!(
            parse_owned_rule(line),
            Some(rule_spec("br-0123456789ab", "br+"))
        );
        assert!(parse_owned_rule(
            "-A DOCKER-USER -i br-0123456789ab -o evil -m comment --comment vrt-container-agent-tenant-isolation -j DROP"
        )
        .is_none());
        assert!(parse_owned_rule(
            "-A DOCKER-USER -i br-0123456789ab -o br+ -m comment --comment other -j DROP"
        )
        .is_none());
    }
}
