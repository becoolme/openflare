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
const INPUT_CHAIN: &str = "INPUT";
const IPV6_FORWARD_CHAIN: &str = "FORWARD";
const COMMENT: &str = "of-container-agent-tenant-isolation";
const BRIDGE_OUTPUTS: [&str; 3] = ["br+", "docker0", "ofn+"];

#[derive(Clone, Debug)]
pub struct HostFirewall {
    program: PathBuf,
    ip6_program: PathBuf,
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
            ip6_program: PathBuf::from("/usr/sbin/ip6tables"),
            command_timeout: Duration::from_secs(3),
        }
    }

    /// Ensure every desired tenant bridge has all isolation rules (DOCKER-USER
    /// bridge + deny-range drops, INPUT host-namespace isolation, and IPv6
    /// drops) and remove owned rules for bridges that are no longer desired.
    /// Unknown or foreign rules are never adopted or deleted.
    pub async fn reconcile_interfaces(&self, interfaces: &BTreeSet<String>) -> io::Result<()> {
        for interface in interfaces {
            validate_bridge_interface(interface)?;
        }
        self.reconcile_chain(&self.program, CHAIN, &desired_rule_specs(interfaces))
            .await?;
        self.reconcile_chain_ordered(
            &self.program,
            INPUT_CHAIN,
            &desired_input_rule_specs(interfaces),
        )
        .await?;
        let ipv6_specs = desired_ipv6_rule_specs(interfaces);
        self.reconcile_chain(&self.ip6_program, INPUT_CHAIN, &ipv6_specs)
            .await?;
        self.reconcile_chain(&self.ip6_program, IPV6_FORWARD_CHAIN, &ipv6_specs)
            .await?;
        Ok(())
    }

    /// Ensure one newly provisioned tenant bridge is isolated without
    /// deleting rules for other active tenants. Reconcile performs the
    /// authoritative cleanup; this path exists so a tenant agent never starts
    /// in the window between network creation and the next cleanup scan.
    pub async fn ensure_interface(&self, interface: &str) -> io::Result<()> {
        validate_bridge_interface(interface)?;
        let one = BTreeSet::from([interface.to_string()]);
        self.ensure_chain(&self.program, CHAIN, &desired_rule_specs(&one))
            .await?;
        self.ensure_chain_ordered(&self.program, INPUT_CHAIN, &desired_input_rule_specs(&one))
            .await?;
        let ipv6_specs = desired_ipv6_rule_specs(&one);
        self.ensure_chain(&self.ip6_program, INPUT_CHAIN, &ipv6_specs)
            .await?;
        self.ensure_chain(&self.ip6_program, IPV6_FORWARD_CHAIN, &ipv6_specs)
            .await?;
        Ok(())
    }

    async fn reconcile_chain(
        &self,
        program: &PathBuf,
        chain: &str,
        desired: &BTreeSet<Vec<String>>,
    ) -> io::Result<()> {
        let existing = self.owned_rules(program, chain).await?;
        for spec in desired.iter().filter(|spec| !existing.contains(*spec)) {
            self.insert_rule(program, chain, spec).await?;
        }
        let desired_canonical: BTreeSet<String> =
            desired.iter().map(|spec| canonical(spec)).collect();
        for spec in existing
            .iter()
            .filter(|spec| !desired_canonical.contains(&canonical(spec)))
        {
            self.delete_rule(program, chain, spec).await?;
        }
        Ok(())
    }

    async fn reconcile_chain_ordered(
        &self,
        program: &PathBuf,
        chain: &str,
        desired: &[Vec<String>],
    ) -> io::Result<()> {
        let existing = self.owned_rules(program, chain).await?;
        for spec in desired.iter().filter(|spec| !existing.contains(*spec)) {
            self.insert_rule(program, chain, spec).await?;
        }
        let desired_canonical: BTreeSet<String> =
            desired.iter().map(|spec| canonical(spec)).collect();
        for spec in existing
            .iter()
            .filter(|spec| !desired_canonical.contains(&canonical(spec)))
        {
            self.delete_rule(program, chain, spec).await?;
        }
        Ok(())
    }

    async fn ensure_chain(
        &self,
        program: &PathBuf,
        chain: &str,
        desired: &BTreeSet<Vec<String>>,
    ) -> io::Result<()> {
        let existing = self.owned_rules(program, chain).await?;
        for spec in desired.iter().filter(|spec| !existing.contains(*spec)) {
            self.insert_rule(program, chain, spec).await?;
        }
        Ok(())
    }

    async fn ensure_chain_ordered(
        &self,
        program: &PathBuf,
        chain: &str,
        desired: &[Vec<String>],
    ) -> io::Result<()> {
        let existing = self.owned_rules(program, chain).await?;
        for spec in desired.iter().filter(|spec| !existing.contains(*spec)) {
            self.insert_rule(program, chain, spec).await?;
        }
        Ok(())
    }

    async fn owned_rules(
        &self,
        program: &PathBuf,
        chain: &str,
    ) -> io::Result<BTreeSet<Vec<String>>> {
        let output = self
            .run(
                program,
                &["-w".to_string(), "-S".to_string(), chain.to_string()],
            )
            .await?;
        if !output.status.success() {
            return Err(command_error(&format!("iptables list {chain}"), &output));
        }
        let stdout = String::from_utf8(output.stdout).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "iptables output was not UTF-8")
        })?;
        Ok(stdout
            .lines()
            .filter_map(|line| parse_owned_rule_for_chain(chain, line))
            .collect::<BTreeSet<_>>())
    }

    async fn insert_rule(&self, program: &PathBuf, chain: &str, spec: &[String]) -> io::Result<()> {
        let mut args = vec![
            "-w".to_string(),
            "-I".to_string(),
            chain.to_string(),
            "1".to_string(),
        ];
        args.extend_from_slice(spec);
        let output = self.run(program, &args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_error("iptables insert tenant isolation", &output))
        }
    }

    async fn delete_rule(&self, program: &PathBuf, chain: &str, spec: &[String]) -> io::Result<()> {
        let mut args = vec!["-w".to_string(), "-D".to_string(), chain.to_string()];
        args.extend_from_slice(spec);
        let output = self.run(program, &args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_error("iptables delete tenant isolation", &output))
        }
    }

    async fn run(&self, program: &PathBuf, args: &[String]) -> io::Result<std::process::Output> {
        let mut command = Command::new(program);
        command.args(args).kill_on_drop(true);
        tokio::time::timeout(self.command_timeout, command.output())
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
        for (cidr, _code) in of_config::egress::IPV4_DENY_RANGES {
            out.insert(deny_cidr_rule_spec(interface, cidr));
        }
    }
    out
}

/// Ordered INPUT rules for insertion with `-I INPUT 1`: DROP is inserted first
/// and ACCEPT for RELATED,ESTABLISHED second so ACCEPT evaluates before DROP.
fn desired_input_rule_specs(interfaces: &BTreeSet<String>) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for interface in interfaces {
        out.push(input_drop_rule_spec(interface));
        out.push(input_established_rule_spec(interface));
    }
    out
}

fn desired_ipv6_rule_specs(interfaces: &BTreeSet<String>) -> BTreeSet<Vec<String>> {
    interfaces
        .iter()
        .map(|interface| input_drop_rule_spec(interface))
        .collect()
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

fn deny_cidr_rule_spec(interface: &str, cidr: &str) -> Vec<String> {
    [
        "-i",
        interface,
        "-d",
        cidr,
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

fn input_established_rule_spec(interface: &str) -> Vec<String> {
    [
        "-i",
        interface,
        "-m",
        "conntrack",
        "--ctstate",
        "RELATED,ESTABLISHED",
        "-m",
        "comment",
        "--comment",
        COMMENT,
        "-j",
        "ACCEPT",
    ]
    .iter()
    .map(|part| part.to_string())
    .collect()
}

fn input_drop_rule_spec(interface: &str) -> Vec<String> {
    [
        "-i",
        interface,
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

#[cfg(test)]
fn parse_owned_rule(line: &str) -> Option<Vec<String>> {
    parse_owned_rule_for_chain(CHAIN, line)
}

fn parse_owned_rule_for_chain(chain: &str, line: &str) -> Option<Vec<String>> {
    let prefix = format!("-A {chain} ");
    let rest = line.strip_prefix(&prefix)?;
    let tokens: Vec<String> = rest.split_whitespace().map(str::to_string).collect();
    // Shape 1: -i br-<12hex> -o <bridge> -m comment --comment <COMMENT> -j DROP
    if tokens.len() == 10
        && tokens[0] == "-i"
        && validate_bridge_interface(&tokens[1]).is_ok()
        && tokens[2] == "-o"
        && BRIDGE_OUTPUTS.contains(&tokens[3].as_str())
        && tokens[4] == "-m"
        && tokens[5] == "comment"
        && tokens[6] == "--comment"
        && tokens[7] == COMMENT
        && tokens[8] == "-j"
        && tokens[9] == "DROP"
    {
        return Some(tokens);
    }
    // Shape 2: -i br-<12hex> -d <cidr> -m comment --comment <COMMENT> -j DROP
    if tokens.len() == 10
        && tokens[0] == "-i"
        && validate_bridge_interface(&tokens[1]).is_ok()
        && tokens[2] == "-d"
        && of_config::egress::IPV4_DENY_RANGES
            .iter()
            .any(|(cidr, _)| *cidr == tokens[3])
        && tokens[4] == "-m"
        && tokens[5] == "comment"
        && tokens[6] == "--comment"
        && tokens[7] == COMMENT
        && tokens[8] == "-j"
        && tokens[9] == "DROP"
    {
        return Some(tokens);
    }
    // Shape 3: -i br-<12hex> -m comment --comment <COMMENT> -j DROP
    if tokens.len() == 8
        && tokens[0] == "-i"
        && validate_bridge_interface(&tokens[1]).is_ok()
        && tokens[2] == "-m"
        && tokens[3] == "comment"
        && tokens[4] == "--comment"
        && tokens[5] == COMMENT
        && tokens[6] == "-j"
        && tokens[7] == "DROP"
    {
        return Some(tokens);
    }
    // Shape 4: -i br-<12hex> -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment <COMMENT> -j ACCEPT
    if tokens.len() == 12
        && tokens[0] == "-i"
        && validate_bridge_interface(&tokens[1]).is_ok()
        && tokens[2] == "-m"
        && tokens[3] == "conntrack"
        && tokens[4] == "--ctstate"
        && tokens[5] == "RELATED,ESTABLISHED"
        && tokens[6] == "-m"
        && tokens[7] == "comment"
        && tokens[8] == "--comment"
        && tokens[9] == COMMENT
        && tokens[10] == "-j"
        && tokens[11] == "ACCEPT"
    {
        return Some(tokens);
    }
    None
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
        assert!(specs.contains(&rule_spec("br-0123456789ab", "ofn+")));
        assert!(
            specs
                .iter()
                .any(|spec| spec.iter().any(|s| s == "169.254.0.0/16")),
            "DOCKER-USER rules must block cloud IMDS 169.254.0.0/16"
        );
        assert!(
            specs
                .iter()
                .any(|spec| spec.iter().any(|s| s == "10.0.0.0/8")),
            "DOCKER-USER rules must block RFC1918 10.0.0.0/8"
        );
    }

    #[test]
    fn parses_only_exact_owned_rule_shape() {
        let line = "-A DOCKER-USER -i br-0123456789ab -o br+ -m comment --comment of-container-agent-tenant-isolation -j DROP";
        assert_eq!(
            parse_owned_rule(line),
            Some(rule_spec("br-0123456789ab", "br+"))
        );
        assert!(parse_owned_rule(
            "-A DOCKER-USER -i br-0123456789ab -o evil -m comment --comment of-container-agent-tenant-isolation -j DROP"
        )
        .is_none());
        assert!(parse_owned_rule(
            "-A DOCKER-USER -i br-0123456789ab -o br+ -m comment --comment other -j DROP"
        )
        .is_none());
    }

    #[test]
    fn input_and_ipv6_rules_block_host_namespace_and_ipv6() {
        let input_specs = desired_input_rule_specs(&interfaces());
        assert_eq!(input_specs.len(), 2);
        // DROP is inserted first, ACCEPT RELATED,ESTABLISHED second so ACCEPT lands at index 1.
        assert_eq!(input_specs[0], input_drop_rule_spec("br-0123456789ab"));
        assert_eq!(
            input_specs[1],
            input_established_rule_spec("br-0123456789ab")
        );
        assert_eq!(
            parse_owned_rule_for_chain(
                INPUT_CHAIN,
                "-A INPUT -i br-0123456789ab -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment of-container-agent-tenant-isolation -j ACCEPT"
            ),
            Some(input_established_rule_spec("br-0123456789ab"))
        );
        assert_eq!(
            parse_owned_rule_for_chain(
                INPUT_CHAIN,
                "-A INPUT -i br-0123456789ab -m comment --comment of-container-agent-tenant-isolation -j DROP"
            ),
            Some(input_drop_rule_spec("br-0123456789ab"))
        );
        let ipv6_specs = desired_ipv6_rule_specs(&interfaces());
        assert!(ipv6_specs.contains(&input_drop_rule_spec("br-0123456789ab")));
    }

    #[tokio::test]
    async fn timed_out_command_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let pid_path = dir.path().join("child.pid");
        let script_pid_path = pid_path.to_string_lossy().into_owned();
        let firewall = HostFirewall {
            command_timeout: Duration::from_millis(250),
            ..HostFirewall::new()
        };
        let program = PathBuf::from("/bin/sh");
        let args = vec![
            "-c".to_string(),
            "echo $$ > \"$1\"; exec sleep 30".to_string(),
            "sh".to_string(),
            script_pid_path,
        ];
        let error = firewall.run(&program, &args).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let pid: u32 = std::fs::read_to_string(&pid_path)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        let mut alive = true;
        for _ in 0..40 {
            alive = process_is_live(pid);
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if alive {
            let _ = std::process::Command::new("kill")
                .arg(pid.to_string())
                .status();
        }
        assert!(!alive, "timed-out child process must be killed");
    }

    fn process_is_live(pid: u32) -> bool {
        let output = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .expect("ps should be available");
        if !output.status.success() {
            return false;
        }
        let state = String::from_utf8_lossy(&output.stdout);
        let state = state.trim_start();
        !state.is_empty() && !state.starts_with('Z')
    }
}
