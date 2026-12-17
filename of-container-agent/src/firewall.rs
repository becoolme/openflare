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

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

pub(crate) mod standalone;

const CHAIN: &str = "DOCKER-USER";
const INPUT_CHAIN: &str = "INPUT";
const IPV6_FORWARD_CHAIN: &str = "FORWARD";
const COMMENT: &str = "of-container-agent-tenant-isolation";
const BRIDGE_OUTPUTS: [&str; 3] = ["br+", "docker0", "ofn+"];
/// Owned-rule deletions sent to one `iptables-restore --noflush` transaction.
/// Each batch commits on its own, so a pass that runs out of time on a chain
/// with many leaked duplicates keeps the progress it made and the next pass
/// resumes from there.
const DELETE_BATCH: usize = 2_000;

#[derive(Clone, Copy, Debug)]
enum Family {
    V4,
    V6,
}

#[derive(Clone, Debug)]
pub struct HostFirewall {
    program: PathBuf,
    ip6_program: PathBuf,
    restore_program: PathBuf,
    ip6_restore_program: PathBuf,
    command_timeout: Duration,
    /// Listing a chain and batched deletes scale with the chain length, which
    /// can be large on hosts that leaked duplicate rules, so they get a longer
    /// budget than single-rule inserts.
    bulk_timeout: Duration,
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
            restore_program: PathBuf::from("/usr/sbin/iptables-restore"),
            ip6_restore_program: PathBuf::from("/usr/sbin/ip6tables-restore"),
            command_timeout: Duration::from_secs(3),
            bulk_timeout: Duration::from_secs(60),
        }
    }

    /// Ensure every desired tenant bridge has all isolation rules (DOCKER-USER
    /// bridge + deny-range drops, INPUT host-namespace isolation, and IPv6
    /// drops) and remove owned rules for bridges that are no longer desired,
    /// along with any duplicate copies of desired owned rules.
    /// Unknown or foreign rules are never adopted or deleted.
    pub async fn reconcile_interfaces(&self, interfaces: &BTreeSet<String>) -> io::Result<()> {
        for interface in interfaces {
            validate_bridge_interface(interface)?;
        }
        let ipv6_specs = desired_ipv6_rule_specs(interfaces);
        let chains: [(Family, &str, Vec<Vec<String>>); 4] = [
            (
                Family::V4,
                CHAIN,
                desired_rule_specs(interfaces).into_iter().collect(),
            ),
            (
                Family::V4,
                INPUT_CHAIN,
                desired_input_rule_specs(interfaces),
            ),
            (
                Family::V6,
                INPUT_CHAIN,
                ipv6_specs.iter().cloned().collect(),
            ),
            (
                Family::V6,
                IPV6_FORWARD_CHAIN,
                ipv6_specs.into_iter().collect(),
            ),
        ];
        for (family, chain, desired) in &chains {
            self.sync_chain(*family, chain, desired, true).await?;
        }
        Ok(())
    }

    /// Ensure one newly provisioned tenant bridge is isolated without
    /// deleting rules for other active tenants. Reconcile performs the
    /// authoritative cleanup; this path exists so a tenant agent never starts
    /// in the window between network creation and the next cleanup scan.
    pub async fn ensure_interface(&self, interface: &str) -> io::Result<()> {
        validate_bridge_interface(interface)?;
        let one = BTreeSet::from([interface.to_string()]);
        let ipv6_specs = desired_ipv6_rule_specs(&one);
        let chains: [(Family, &str, Vec<Vec<String>>); 4] = [
            (
                Family::V4,
                CHAIN,
                desired_rule_specs(&one).into_iter().collect(),
            ),
            (Family::V4, INPUT_CHAIN, desired_input_rule_specs(&one)),
            (
                Family::V6,
                INPUT_CHAIN,
                ipv6_specs.iter().cloned().collect(),
            ),
            (
                Family::V6,
                IPV6_FORWARD_CHAIN,
                ipv6_specs.into_iter().collect(),
            ),
        ];
        for (family, chain, desired) in &chains {
            self.sync_chain(*family, chain, desired, false).await?;
        }
        Ok(())
    }

    /// Insert missing desired rules in `desired` order (each with
    /// `-I <chain> 1`, so callers order INPUT rules accordingly) and, when
    /// `prune` is set, delete stale and duplicate owned rules.
    async fn sync_chain(
        &self,
        family: Family,
        chain: &str,
        desired: &[Vec<String>],
        prune: bool,
    ) -> io::Result<()> {
        let existing = self.owned_rules(family, chain).await?;
        let plan = plan_chain(desired, &existing);
        for spec in &plan.insert {
            self.insert_rule(family, chain, spec).await?;
        }
        if prune && !plan.delete.is_empty() {
            if plan.delete.len() > 1 {
                tracing::info!(
                    chain,
                    family = ?family,
                    count = plan.delete.len(),
                    "removing stale or duplicate tenant isolation rules"
                );
            }
            self.delete_rules(family, chain, &plan.delete).await?;
        }
        Ok(())
    }

    fn program(&self, family: Family) -> &PathBuf {
        match family {
            Family::V4 => &self.program,
            Family::V6 => &self.ip6_program,
        }
    }

    fn restore_program(&self, family: Family) -> &PathBuf {
        match family {
            Family::V4 => &self.restore_program,
            Family::V6 => &self.ip6_restore_program,
        }
    }

    /// Every owned rule in `chain`, one entry per occurrence (duplicates are
    /// kept so they can be pruned), normalized to the desired spec order.
    async fn owned_rules(&self, family: Family, chain: &str) -> io::Result<Vec<Vec<String>>> {
        let output = self
            .run(
                self.program(family),
                &["-w".to_string(), "-S".to_string(), chain.to_string()],
                None,
                self.bulk_timeout,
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
            .collect())
    }

    async fn insert_rule(&self, family: Family, chain: &str, spec: &[String]) -> io::Result<()> {
        let mut args = vec![
            "-w".to_string(),
            "-I".to_string(),
            chain.to_string(),
            "1".to_string(),
        ];
        args.extend_from_slice(spec);
        let output = self
            .run(self.program(family), &args, None, self.command_timeout)
            .await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_error("iptables insert tenant isolation", &output))
        }
    }

    /// Delete one rule per entry of `specs` (an `-D` by spec removes a single
    /// matching rule, so a rule present N times is listed N times). Deletes
    /// go through `iptables-restore --noflush` in batches so thousands of
    /// leaked duplicates cost a few commands rather than one per copy.
    async fn delete_rules(
        &self,
        family: Family,
        chain: &str,
        specs: &[Vec<String>],
    ) -> io::Result<()> {
        let args = ["-w".to_string(), "--noflush".to_string()];
        for batch in specs.chunks(DELETE_BATCH) {
            let script = delete_script(chain, batch);
            let output = self
                .run(
                    self.restore_program(family),
                    &args,
                    Some(&script),
                    self.bulk_timeout,
                )
                .await?;
            if !output.status.success() {
                return Err(command_error("iptables delete tenant isolation", &output));
            }
        }
        Ok(())
    }

    async fn run(
        &self,
        program: &PathBuf,
        args: &[String],
        stdin: Option<&str>,
        timeout: Duration,
    ) -> io::Result<std::process::Output> {
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn()?;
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
        tokio::time::timeout(timeout, operation)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out executing iptables reconciliation",
                )
            })?
    }
}

/// What one chain needs: rules to insert and owned rules to delete.
#[derive(Debug, Default, PartialEq, Eq)]
struct ChainPlan {
    insert: Vec<Vec<String>>,
    /// One entry per rule copy to delete.
    delete: Vec<Vec<String>>,
}

/// Compare desired specs with the owned rules found in a chain (one entry per
/// occurrence, already normalized by [`parse_owned_rule_for_chain`]). Missing
/// desired rules are inserted in `desired` order. A desired rule keeps one
/// copy; every extra copy, and every copy of an owned rule that is no longer
/// desired, is deleted.
fn plan_chain(desired: &[Vec<String>], existing: &[Vec<String>]) -> ChainPlan {
    let mut counts: BTreeMap<&[String], usize> = BTreeMap::new();
    for spec in existing {
        *counts.entry(spec.as_slice()).or_default() += 1;
    }
    let wanted: BTreeSet<&[String]> = desired.iter().map(Vec::as_slice).collect();
    let mut plan = ChainPlan::default();
    let mut queued = BTreeSet::new();
    for spec in desired {
        if !counts.contains_key(spec.as_slice()) && queued.insert(spec.as_slice()) {
            plan.insert.push(spec.clone());
        }
    }
    for (spec, count) in counts {
        let keep = usize::from(wanted.contains(spec));
        for _ in keep..count {
            plan.delete.push(spec.to_vec());
        }
    }
    plan
}

/// `iptables-restore --noflush` input deleting each spec once from `chain`.
/// Every token comes from a validated bridge name, a built-in CIDR or a
/// constant, so none contains whitespace or quoting.
fn delete_script(chain: &str, specs: &[Vec<String>]) -> String {
    let mut script = String::from("*filter\n");
    for spec in specs {
        script.push_str("-D ");
        script.push_str(chain);
        for token in spec {
            script.push(' ');
            script.push_str(token);
        }
        script.push('\n');
    }
    script.push_str("COMMIT\n");
    script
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

#[cfg(test)]
fn parse_owned_rule(line: &str) -> Option<Vec<String>> {
    parse_owned_rule_for_chain(CHAIN, line)
}

/// Parse one `iptables -S <chain>` line and return it as a desired-order spec
/// when it is exactly one of the agent's owned rule shapes.
///
/// `iptables -S` does not echo arguments in the order they were given: it
/// prints the destination (`-d`) before the interfaces (`-i`, `-o`). The
/// leading address/interface options are therefore accepted in any order and
/// rewritten to the order the `*_rule_spec` builders use (`-i`, `-o`, `-d`),
/// so the result compares equal to the desired spec.
fn parse_owned_rule_for_chain(chain: &str, line: &str) -> Option<Vec<String>> {
    let prefix = format!("-A {chain} ");
    let rest = line.strip_prefix(&prefix)?;
    let tokens = normalize_leading_options(rest.split_whitespace().map(str::to_string).collect())?;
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

/// Reorder the leading `-i` / `-o` / `-d` options (each at most once) to
/// `-i`, `-o`, `-d` and keep the remaining tokens as they are. Returns `None`
/// when an option repeats or has no value.
fn normalize_leading_options(tokens: Vec<String>) -> Option<Vec<String>> {
    const ORDER: [&str; 3] = ["-i", "-o", "-d"];
    let mut values: [Option<String>; 3] = [None, None, None];
    let mut rest = tokens.into_iter().peekable();
    while let Some(slot) = rest
        .peek()
        .and_then(|flag| ORDER.iter().position(|known| known == flag))
    {
        rest.next();
        let value = rest.next()?;
        if values[slot].replace(value).is_some() {
            return None;
        }
    }
    let mut out = Vec::new();
    for (flag, value) in ORDER.iter().zip(values) {
        if let Some(value) = value {
            out.push((*flag).to_string());
            out.push(value);
        }
    }
    out.extend(rest);
    Some(out)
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

    mod write_executable {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../test-support/write_executable.rs"
        ));
    }
    use write_executable::write_executable_script;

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

    /// `iptables -S` prints `-d` before `-i`, unlike the argument order the
    /// agent inserts with. Before normalization these rules never parsed as
    /// owned, so every pass inserted them again.
    #[test]
    fn parses_deny_cidr_rules_in_iptables_listing_order() {
        let line = "-A DOCKER-USER -d 240.0.0.0/4 -i br-0123456789ab -m comment --comment of-container-agent-tenant-isolation -j DROP";
        let parsed = parse_owned_rule(line).expect("listing-order deny rule is owned");
        assert_eq!(
            parsed,
            deny_cidr_rule_spec("br-0123456789ab", "240.0.0.0/4")
        );
        // Round trip: the parsed rule is the desired spec, token for token.
        assert!(desired_rule_specs(&interfaces()).contains(&parsed));

        for (cidr, _) in of_config::egress::IPV4_DENY_RANGES {
            let line = format!(
                "-A DOCKER-USER -d {cidr} -i br-0123456789ab -m comment --comment {COMMENT} -j DROP"
            );
            assert_eq!(
                parse_owned_rule(&line),
                Some(deny_cidr_rule_spec("br-0123456789ab", cidr)),
                "{line}"
            );
        }
        // The insertion order still parses too.
        let inserted = format!(
            "-A DOCKER-USER -i br-0123456789ab -d 10.0.0.0/8 -m comment --comment {COMMENT} -j DROP"
        );
        assert_eq!(
            parse_owned_rule(&inserted),
            Some(deny_cidr_rule_spec("br-0123456789ab", "10.0.0.0/8"))
        );
    }

    #[test]
    fn listing_order_parse_stays_exact() {
        for line in [
            // Not one of the built-in deny ranges.
            "-A DOCKER-USER -d 8.8.8.0/24 -i br-0123456789ab -m comment --comment of-container-agent-tenant-isolation -j DROP",
            // Foreign comment.
            "-A DOCKER-USER -d 10.0.0.0/8 -i br-0123456789ab -m comment --comment other -j DROP",
            // Interface that is not an agent bridge.
            "-A DOCKER-USER -d 10.0.0.0/8 -i eth0 -m comment --comment of-container-agent-tenant-isolation -j DROP",
            // Repeated option.
            "-A DOCKER-USER -d 10.0.0.0/8 -d 10.0.0.0/8 -i br-0123456789ab -m comment --comment of-container-agent-tenant-isolation -j DROP",
            // Both -o and -d is no owned shape.
            "-A DOCKER-USER -d 10.0.0.0/8 -i br-0123456789ab -o br+ -m comment --comment of-container-agent-tenant-isolation -j DROP",
            // Extra source match.
            "-A DOCKER-USER -s 1.2.3.4/32 -d 10.0.0.0/8 -i br-0123456789ab -m comment --comment of-container-agent-tenant-isolation -j DROP",
            // Option with no value.
            "-A DOCKER-USER -i",
        ] {
            assert_eq!(parse_owned_rule(line), None, "{line}");
        }
    }

    /// Every desired rule, printed the way `iptables -S` prints it, parses
    /// back to exactly that desired spec.
    #[test]
    fn every_desired_rule_round_trips_through_listing_format() {
        let interfaces = interfaces();
        let check = |chain: &str, spec: &Vec<String>| {
            let line = format!("-A {chain} {}", listing_order(spec).join(" "));
            assert_eq!(
                parse_owned_rule_for_chain(chain, &line).as_ref(),
                Some(spec),
                "{line}"
            );
        };
        for spec in desired_rule_specs(&interfaces) {
            check(CHAIN, &spec);
        }
        for spec in desired_input_rule_specs(&interfaces) {
            check(INPUT_CHAIN, &spec);
        }
        for spec in desired_ipv6_rule_specs(&interfaces) {
            check(INPUT_CHAIN, &spec);
            check(IPV6_FORWARD_CHAIN, &spec);
        }
    }

    /// Reorder a desired spec the way `iptables -S` prints it: `-d` first,
    /// then `-i`, then `-o`, then the matches and target.
    fn listing_order(spec: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for flag in ["-d", "-i", "-o"] {
            if let Some(pos) = spec.iter().position(|token| token == flag) {
                out.extend_from_slice(&spec[pos..pos + 2]);
            }
        }
        let tail_start = spec
            .iter()
            .position(|token| token == "-m" || token == "-j")
            .unwrap();
        out.extend_from_slice(&spec[tail_start..]);
        out
    }

    #[test]
    fn plan_keeps_one_copy_and_deletes_duplicates_and_stale_rules() {
        let desired: Vec<Vec<String>> = desired_rule_specs(&interfaces()).into_iter().collect();
        let stale = rule_spec("br-ba9876543210", "br+");
        let mut existing = Vec::new();
        for _ in 0..5 {
            existing.extend(desired.iter().cloned());
        }
        existing.push(stale.clone());
        existing.push(stale.clone());
        let plan = plan_chain(&desired, &existing);
        assert!(plan.insert.is_empty(), "nothing is missing");
        assert_eq!(plan.delete.len(), desired.len() * 4 + 2);
        for spec in &desired {
            assert_eq!(plan.delete.iter().filter(|d| *d == spec).count(), 4);
        }
        assert_eq!(plan.delete.iter().filter(|d| **d == stale).count(), 2);

        // Missing rules are inserted once, in desired order, and a clean
        // chain needs nothing.
        let plan = plan_chain(&desired, &desired[1..]);
        assert_eq!(plan.insert, vec![desired[0].clone()]);
        assert!(plan.delete.is_empty());
        assert_eq!(plan_chain(&desired, &desired), ChainPlan::default());
    }

    #[test]
    fn delete_script_is_one_restore_transaction() {
        let spec = deny_cidr_rule_spec("br-0123456789ab", "10.0.0.0/8");
        let script = delete_script(CHAIN, &[spec.clone(), spec]);
        assert_eq!(
            script,
            "*filter\n\
             -D DOCKER-USER -i br-0123456789ab -d 10.0.0.0/8 -m comment --comment of-container-agent-tenant-isolation -j DROP\n\
             -D DOCKER-USER -i br-0123456789ab -d 10.0.0.0/8 -m comment --comment of-container-agent-tenant-isolation -j DROP\n\
             COMMIT\n"
        );
    }

    /// Reconcile against a fake `iptables` that lists a chain full of leaked
    /// duplicates in real `iptables -S` order: nothing is re-inserted, and
    /// every surplus copy is deleted through `iptables-restore`.
    #[tokio::test]
    async fn reconcile_removes_leaked_duplicates_without_reinserting() {
        let dir = tempfile::tempdir().unwrap();
        let interfaces = interfaces();
        let copies = 3;
        let mut docker_user = String::from("-N DOCKER-USER\n");
        // A foreign rule that must survive untouched.
        docker_user.push_str("-A DOCKER-USER -j RETURN\n");
        for _ in 0..copies {
            for spec in desired_rule_specs(&interfaces) {
                docker_user.push_str(&format!(
                    "-A DOCKER-USER {}\n",
                    listing_order(&spec).join(" ")
                ));
            }
        }
        let mut input = String::from("-P INPUT ACCEPT\n");
        for spec in desired_input_rule_specs(&interfaces).iter().rev() {
            input.push_str(&format!("-A INPUT {}\n", listing_order(spec).join(" ")));
        }
        std::fs::write(dir.path().join("DOCKER-USER.v4"), docker_user).unwrap();
        std::fs::write(dir.path().join("INPUT.v4"), &input).unwrap();
        let drop_v6 = format!(
            "-A X {}\n",
            listing_order(&input_drop_rule_spec("br-0123456789ab")).join(" ")
        );
        std::fs::write(
            dir.path().join("INPUT.v6"),
            drop_v6.replace("-A X", "-A INPUT"),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("FORWARD.v6"),
            drop_v6.replace("-A X", "-A FORWARD"),
        )
        .unwrap();

        let write_script = |name: &str, body: String| {
            let path = dir.path().join(name);
            write_executable_script(&path, &body, 0o755);
            path
        };
        let root = dir.path().display().to_string();
        let lister = |family: &str| {
            format!(
                "#!/bin/sh\nif [ \"$2\" = -S ]; then cat \"{root}/$3.{family}\"; exit 0; fi\necho \"$*\" >> \"{root}/mutations.{family}\"\n"
            )
        };
        let restorer = |family: &str| format!("#!/bin/sh\ncat >> \"{root}/restore.{family}\"\n");
        let firewall = HostFirewall {
            program: write_script("iptables", lister("v4")),
            ip6_program: write_script("ip6tables", lister("v6")),
            restore_program: write_script("iptables-restore", restorer("v4")),
            ip6_restore_program: write_script("ip6tables-restore", restorer("v6")),
            ..HostFirewall::new()
        };

        firewall.reconcile_interfaces(&interfaces).await.unwrap();

        for family in ["v4", "v6"] {
            assert!(
                !dir.path().join(format!("mutations.{family}")).exists(),
                "no rule may be inserted when every desired rule is present ({family})"
            );
        }
        assert!(!dir.path().join("restore.v6").exists());
        let restore = std::fs::read_to_string(dir.path().join("restore.v4")).unwrap();
        let deletes: Vec<&str> = restore
            .lines()
            .filter(|line| line.starts_with("-D "))
            .collect();
        let desired = desired_rule_specs(&interfaces);
        assert_eq!(deletes.len(), desired.len() * (copies - 1));
        for spec in &desired {
            let line = format!("-D DOCKER-USER {}", spec.join(" "));
            assert_eq!(
                deletes.iter().filter(|d| **d == line).count(),
                copies - 1,
                "{line}"
            );
        }
        assert!(
            !restore.contains("RETURN"),
            "foreign rules are never deleted"
        );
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
        let error = firewall
            .run(&program, &args, None, firewall.command_timeout)
            .await
            .unwrap_err();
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
