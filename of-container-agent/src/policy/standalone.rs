//! Strict whitelist assertion for runner-built standalone create bodies
//! (design §8.3, S1).
//!
//! Unlike [`super::enforce_create_policy`] (which polices bodies written by
//! workerd and preserves unknown fields), the standalone runner builds the
//! whole body itself. So the check here is a closed whitelist: every key
//! must be known, every security-relevant value must be exactly the runner
//! default, and anything else is a rejection — never silently dropped.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use serde_json::{Map, Value};

use super::{reject_case_insensitive_duplicates, reject_host_path_binds, PolicyError};

/// Capabilities a standalone container may hold (everything else dropped).
pub const STANDALONE_CAP_ADD: [&str; 7] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "SETUID",
    "SETGID",
    "KILL",
    "NET_BIND_SERVICE",
];

pub const STANDALONE_MAX_PIDS: i64 = 1024;
pub const STANDALONE_MAX_NOFILE: i64 = 65_536;
const MAX_NANO_CPUS: i64 = 64_000_000_000;
const MAX_MEMORY: i64 = 256 * 1024 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct StandaloneCreateExpectation {
    pub image: String,
    pub runtime: String,
    pub multi_tenant: bool,
    pub network: String,
    pub tenant: String,
    pub volume_names: BTreeSet<String>,
    pub ip: Ipv4Addr,
}

pub const BACKUP_HELPER_ROLE: &str = "volume-backup-helper";
pub const BACKUP_HELPER_ENTRYPOINT: &str = "/bin/false";

pub struct BackupHelperCreateExpectation {
    pub image: String,
    pub runtime: String,
    pub multi_tenant: bool,
    pub network_id: String,
    pub tenant: String,
    pub container: String,
    pub volume: String,
    pub op: String,
    pub volume_name: String,
    pub mount_path: String,
}

const TOP_LEVEL: &[&str] = &[
    "Image",
    "Hostname",
    "Env",
    "Labels",
    "HostConfig",
    "NetworkingConfig",
    "Entrypoint",
    "Cmd",
];

const HOST_CONFIG: &[&str] = &[
    "Runtime",
    "Privileged",
    "CapDrop",
    "CapAdd",
    "SecurityOpt",
    "NetworkMode",
    "PortBindings",
    "PublishAllPorts",
    "NanoCpus",
    "Memory",
    "MemorySwap",
    "PidsLimit",
    "Ulimits",
    "ReadonlyRootfs",
    "Mounts",
    "RestartPolicy",
    "LogConfig",
    "Dns",
    "Tmpfs",
    "StorageOpt",
];

const HELPER_HOST_CONFIG: &[&str] = &[
    "Runtime",
    "Privileged",
    "CapDrop",
    "CapAdd",
    "SecurityOpt",
    "NetworkMode",
    "PortBindings",
    "PublishAllPorts",
    "NanoCpus",
    "Memory",
    "MemorySwap",
    "PidsLimit",
    "Ulimits",
    "ReadonlyRootfs",
    "Mounts",
    "RestartPolicy",
    "LogConfig",
];

fn reject(reason: impl Into<String>) -> PolicyError {
    PolicyError::rejected(reason)
}

fn only_keys(object: &Map<String, Value>, allowed: &[&str], what: &str) -> Result<(), PolicyError> {
    reject_case_insensitive_duplicates(object)?;
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(reject(format!("{what} field {key} is not allowed")));
        }
    }
    Ok(())
}

fn object<'a>(value: Option<&'a Value>, what: &str) -> Result<&'a Map<String, Value>, PolicyError> {
    value
        .and_then(Value::as_object)
        .ok_or_else(|| reject(format!("{what} must be an object")))
}

fn string_list(value: &Value, what: &str) -> Result<Vec<String>, PolicyError> {
    value
        .as_array()
        .ok_or_else(|| reject(format!("{what} must be an array")))?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_string)
                .ok_or_else(|| reject(format!("{what} entries must be strings")))
        })
        .collect()
}

fn int(host: &Map<String, Value>, key: &str) -> Result<i64, PolicyError> {
    host.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| reject(format!("HostConfig.{key} must be an integer")))
}

pub(crate) fn assert_standalone_create(
    body: &Value,
    expected: &StandaloneCreateExpectation,
) -> Result<(), PolicyError> {
    let top = body
        .as_object()
        .ok_or_else(|| reject("create body must be an object"))?;
    only_keys(top, TOP_LEVEL, "create")?;

    if top.get("Image").and_then(Value::as_str) != Some(expected.image.as_str())
        || !of_config::valid_digest_image_reference(&expected.image)
    {
        return Err(reject("Image must be the expected digest reference"));
    }
    if let Some(hostname) = top.get("Hostname") {
        hostname
            .as_str()
            .ok_or_else(|| reject("Hostname must be a string"))?;
    }
    for key in ["Env", "Entrypoint", "Cmd"] {
        if let Some(value) = top.get(key) {
            string_list(value, key)?;
        }
    }
    let labels = object(top.get("Labels"), "Labels")?;
    for value in labels.values() {
        value
            .as_str()
            .ok_or_else(|| reject("Labels values must be strings"))?;
    }
    if labels.get("openflare.runner").and_then(Value::as_str) != Some("standalone")
        || labels.get("openflare.tenant").and_then(Value::as_str) != Some(expected.tenant.as_str())
    {
        return Err(reject("ownership labels must match the runner and tenant"));
    }

    let host = object(top.get("HostConfig"), "HostConfig")?;
    only_keys(host, HOST_CONFIG, "HostConfig")?;
    assert_runtime(host, expected)?;
    if host.get("Privileged") != Some(&Value::Bool(false)) {
        return Err(reject("Privileged must be false"));
    }
    if host.get("PublishAllPorts") != Some(&Value::Bool(false)) {
        return Err(reject("PublishAllPorts must be false"));
    }
    if !object(host.get("PortBindings"), "PortBindings")?.is_empty() {
        return Err(reject("host port bindings are forbidden"));
    }
    if string_list(host.get("CapDrop").unwrap_or(&Value::Null), "CapDrop")? != ["ALL"] {
        return Err(reject("CapDrop must be exactly [ALL]"));
    }
    let cap_add = string_list(host.get("CapAdd").unwrap_or(&Value::Null), "CapAdd")?;
    let unique = cap_add.iter().collect::<BTreeSet<_>>();
    if unique.len() != cap_add.len()
        || cap_add
            .iter()
            .any(|cap| !STANDALONE_CAP_ADD.contains(&cap.as_str()))
    {
        return Err(reject("CapAdd contains a capability outside the allowlist"));
    }
    if string_list(
        host.get("SecurityOpt").unwrap_or(&Value::Null),
        "SecurityOpt",
    )? != ["no-new-privileges"]
    {
        return Err(reject("SecurityOpt must be exactly [no-new-privileges]"));
    }
    if host.get("NetworkMode").and_then(Value::as_str) != Some(expected.network.as_str())
        || !expected.network.starts_with("ofn-")
    {
        return Err(reject("NetworkMode must be the runner-owned bridge"));
    }
    assert_resources(host)?;
    if let Some(readonly) = host.get("ReadonlyRootfs") {
        readonly
            .as_bool()
            .ok_or_else(|| reject("ReadonlyRootfs must be a boolean"))?;
    }
    if let Some(tmpfs) = host.get("Tmpfs") {
        let tmpfs = object(Some(tmpfs), "Tmpfs")?;
        for (target, options) in tmpfs {
            let options = options
                .as_str()
                .ok_or_else(|| reject("Tmpfs options must be strings"))?;
            if target != "/tmp" || options.split(',').any(|option| option == "exec") {
                return Err(reject("only a noexec-default /tmp tmpfs is allowed"));
            }
        }
    }
    reject_host_path_binds(host)?;
    assert_mounts(host, expected)?;
    let restart = object(host.get("RestartPolicy"), "RestartPolicy")?;
    if restart.len() != 1 || restart.get("Name").and_then(Value::as_str) != Some("no") {
        return Err(reject("RestartPolicy must be {Name: no}"));
    }
    let log = object(host.get("LogConfig"), "LogConfig")?;
    if log.get("Type").and_then(Value::as_str) != Some("json-file") {
        return Err(reject("LogConfig.Type must be json-file"));
    }
    if let Some(dns) = host.get("Dns") {
        for server in string_list(dns, "Dns")? {
            server
                .parse::<Ipv4Addr>()
                .map_err(|_| reject("Dns entries must be IPv4 addresses"))?;
        }
    }
    if let Some(storage) = host.get("StorageOpt") {
        let storage = object(Some(storage), "StorageOpt")?;
        if storage.keys().any(|key| key != "size") {
            return Err(reject("StorageOpt only allows size"));
        }
    }
    assert_networking(top, expected)
}

fn assert_runtime_value(
    actual: Option<&str>,
    expected: &str,
    multi_tenant: bool,
) -> Result<(), PolicyError> {
    if actual != Some(expected) {
        return Err(reject("Runtime must be the configured runtime"));
    }
    match expected {
        "runsc" => Ok(()),
        "runc" if !multi_tenant => Ok(()),
        "runc" => Err(reject("runc is refused in multi-tenant mode")),
        other => Err(reject(format!("runtime {other} is not allowed"))),
    }
}

fn assert_runtime(
    host: &Map<String, Value>,
    expected: &StandaloneCreateExpectation,
) -> Result<(), PolicyError> {
    assert_runtime_value(
        host.get("Runtime").and_then(Value::as_str),
        &expected.runtime,
        expected.multi_tenant,
    )
}

pub(crate) fn assert_backup_helper_create(
    body: &Value,
    expected: &BackupHelperCreateExpectation,
) -> Result<(), PolicyError> {
    let top = body
        .as_object()
        .ok_or_else(|| reject("create body must be an object"))?;
    only_keys(top, TOP_LEVEL, "create")?;
    if top.contains_key("NetworkingConfig") {
        return Err(reject("backup helper must not join a network"));
    }
    if top.get("Image").and_then(Value::as_str) != Some(expected.image.as_str())
        || !of_config::valid_digest_image_reference(&expected.image)
    {
        return Err(reject("Image must be the expected digest reference"));
    }
    if let Some(hostname) = top.get("Hostname") {
        hostname
            .as_str()
            .ok_or_else(|| reject("Hostname must be a string"))?;
    }
    if !string_list(top.get("Env").unwrap_or(&Value::Null), "Env")?.is_empty()
        || !string_list(top.get("Cmd").unwrap_or(&Value::Null), "Cmd")?.is_empty()
    {
        return Err(reject("backup helper env and command must be empty"));
    }
    if string_list(top.get("Entrypoint").unwrap_or(&Value::Null), "Entrypoint")?
        != [BACKUP_HELPER_ENTRYPOINT.to_string()]
    {
        return Err(reject(
            "backup helper entrypoint must be the fixed non-business argv",
        ));
    }

    let labels = object(top.get("Labels"), "Labels")?;
    for value in labels.values() {
        value
            .as_str()
            .ok_or_else(|| reject("Labels values must be strings"))?;
    }
    let expected_labels = [
        ("openflare.runner", "standalone"),
        ("openflare.tenant", expected.tenant.as_str()),
        ("openflare.env", expected.network_id.as_str()),
        ("openflare.container", expected.container.as_str()),
        ("openflare.role", BACKUP_HELPER_ROLE),
        ("openflare.volume", expected.volume.as_str()),
        ("openflare.backup.op", expected.op.as_str()),
    ];
    if labels.len() != expected_labels.len()
        || expected_labels
            .iter()
            .any(|(key, value)| labels.get(*key).and_then(Value::as_str) != Some(*value))
    {
        return Err(reject(
            "backup helper labels must exactly match its owned purpose",
        ));
    }

    let host = object(top.get("HostConfig"), "HostConfig")?;
    only_keys(host, HELPER_HOST_CONFIG, "HostConfig")?;
    assert_runtime_value(
        host.get("Runtime").and_then(Value::as_str),
        &expected.runtime,
        expected.multi_tenant,
    )?;
    if host.get("Privileged") != Some(&Value::Bool(false)) {
        return Err(reject("Privileged must be false"));
    }
    if host.get("PublishAllPorts") != Some(&Value::Bool(false)) {
        return Err(reject("PublishAllPorts must be false"));
    }
    if !object(host.get("PortBindings"), "PortBindings")?.is_empty() {
        return Err(reject("host port bindings are forbidden"));
    }
    if string_list(host.get("CapDrop").unwrap_or(&Value::Null), "CapDrop")? != ["ALL"] {
        return Err(reject("CapDrop must be exactly [ALL]"));
    }
    if !string_list(host.get("CapAdd").unwrap_or(&Value::Null), "CapAdd")?.is_empty() {
        return Err(reject("backup helper must not add capabilities"));
    }
    if string_list(
        host.get("SecurityOpt").unwrap_or(&Value::Null),
        "SecurityOpt",
    )? != ["no-new-privileges"]
    {
        return Err(reject("SecurityOpt must be exactly [no-new-privileges]"));
    }
    if host.get("NetworkMode").and_then(Value::as_str) != Some("none") {
        return Err(reject("backup helper NetworkMode must be none"));
    }
    assert_resources(host)?;
    if host.get("ReadonlyRootfs") != Some(&Value::Bool(true)) {
        return Err(reject("backup helper root filesystem must be read-only"));
    }
    let mounts = host
        .get("Mounts")
        .and_then(Value::as_array)
        .ok_or_else(|| reject("backup helper needs exactly one volume mount"))?;
    if mounts.len() != 1 {
        return Err(reject("backup helper needs exactly one volume mount"));
    }
    let mount = object(mounts.first(), "Mounts entry")?;
    only_keys(
        mount,
        &["Type", "Source", "Target", "ReadOnly", "VolumeOptions"],
        "Mounts",
    )?;
    if mount.get("Type").and_then(Value::as_str) != Some("volume")
        || mount.get("Source").and_then(Value::as_str) != Some(expected.volume_name.as_str())
        || mount.get("Target").and_then(Value::as_str) != Some(expected.mount_path.as_str())
        || mount.get("ReadOnly") != Some(&Value::Bool(true))
    {
        return Err(reject(
            "backup helper mount must be the owned volume read-only",
        ));
    }
    let options = object(mount.get("VolumeOptions"), "VolumeOptions")?;
    only_keys(options, &["NoCopy"], "VolumeOptions")?;
    if options.get("NoCopy") != Some(&Value::Bool(true)) {
        return Err(reject("backup helper mount must not copy image data"));
    }
    let restart = object(host.get("RestartPolicy"), "RestartPolicy")?;
    if restart.len() != 1 || restart.get("Name").and_then(Value::as_str) != Some("no") {
        return Err(reject("RestartPolicy must be {Name: no}"));
    }
    let log = object(host.get("LogConfig"), "LogConfig")?;
    if log.get("Type").and_then(Value::as_str) != Some("json-file") {
        return Err(reject("LogConfig.Type must be json-file"));
    }
    Ok(())
}

fn assert_resources(host: &Map<String, Value>) -> Result<(), PolicyError> {
    let nano = int(host, "NanoCpus")?;
    if !(1..=MAX_NANO_CPUS).contains(&nano) {
        return Err(reject("NanoCpus out of bounds"));
    }
    let memory = int(host, "Memory")?;
    if !(1..=MAX_MEMORY).contains(&memory) || int(host, "MemorySwap")? != memory {
        return Err(reject("Memory must be bounded and equal MemorySwap"));
    }
    let pids = int(host, "PidsLimit")?;
    if !(1..=STANDALONE_MAX_PIDS).contains(&pids) {
        return Err(reject("PidsLimit out of bounds"));
    }
    let ulimits = host
        .get("Ulimits")
        .and_then(Value::as_array)
        .ok_or_else(|| reject("Ulimits must be an array"))?;
    for ulimit in ulimits {
        let ulimit = object(Some(ulimit), "Ulimits entry")?;
        only_keys(ulimit, &["Name", "Soft", "Hard"], "Ulimits")?;
        let soft = ulimit.get("Soft").and_then(Value::as_i64).unwrap_or(-1);
        let hard = ulimit.get("Hard").and_then(Value::as_i64).unwrap_or(-1);
        if ulimit.get("Name").and_then(Value::as_str) != Some("nofile")
            || !(1..=STANDALONE_MAX_NOFILE).contains(&soft)
            || !(soft..=STANDALONE_MAX_NOFILE).contains(&hard)
        {
            return Err(reject("only a bounded nofile ulimit is allowed"));
        }
    }
    Ok(())
}

fn assert_mounts(
    host: &Map<String, Value>,
    expected: &StandaloneCreateExpectation,
) -> Result<(), PolicyError> {
    let Some(mounts) = host.get("Mounts") else {
        return Ok(());
    };
    let mounts = mounts
        .as_array()
        .ok_or_else(|| reject("Mounts must be an array"))?;
    let mut seen = BTreeSet::new();
    for mount in mounts {
        let mount = object(Some(mount), "Mounts entry")?;
        only_keys(
            mount,
            &["Type", "Source", "Target", "ReadOnly", "VolumeOptions"],
            "Mounts",
        )?;
        if mount.get("Type").and_then(Value::as_str) != Some("volume") {
            return Err(reject("only named volume mounts are allowed"));
        }
        let source = mount.get("Source").and_then(Value::as_str).unwrap_or("");
        if !expected.volume_names.contains(source) || !seen.insert(source.to_string()) {
            return Err(reject(format!(
                "volume {source} is not runner-owned for this instance"
            )));
        }
        let target = mount.get("Target").and_then(Value::as_str).unwrap_or("");
        if !target.starts_with('/') || target == "/" {
            return Err(reject("mount target must be absolute and not /"));
        }
        if let Some(options) = mount.get("VolumeOptions") {
            let options = object(Some(options), "VolumeOptions")?;
            only_keys(options, &["NoCopy"], "VolumeOptions")?;
        }
    }
    Ok(())
}

fn assert_networking(
    top: &Map<String, Value>,
    expected: &StandaloneCreateExpectation,
) -> Result<(), PolicyError> {
    let networking = object(top.get("NetworkingConfig"), "NetworkingConfig")?;
    only_keys(networking, &["EndpointsConfig"], "NetworkingConfig")?;
    let endpoints = object(networking.get("EndpointsConfig"), "EndpointsConfig")?;
    if endpoints.len() != 1 {
        return Err(reject("exactly one network endpoint is allowed"));
    }
    let endpoint = object(endpoints.get(&expected.network), "endpoint")?;
    only_keys(
        endpoint,
        &["IPAMConfig", "MacAddress", "Aliases"],
        "endpoint",
    )?;
    let ipam = object(endpoint.get("IPAMConfig"), "IPAMConfig")?;
    only_keys(ipam, &["IPv4Address"], "IPAMConfig")?;
    if ipam.get("IPv4Address").and_then(Value::as_str) != Some(expected.ip.to_string().as_str()) {
        return Err(reject("endpoint IPv4Address must be the runner IPAM lease"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn expectation() -> StandaloneCreateExpectation {
        StandaloneCreateExpectation {
            image: format!("ghcr.io/a/b@sha256:{}", "a".repeat(64)),
            runtime: "runsc".into(),
            multi_tenant: true,
            network: "ofn-0123456789a".into(),
            tenant: "t1".into(),
            volume_names: ["ofv-t1-vol-1".to_string()].into_iter().collect(),
            ip: Ipv4Addr::new(10, 200, 0, 2),
        }
    }

    fn body() -> Value {
        json!({
            "Image": expectation().image,
            "Labels": { "openflare.runner": "standalone", "openflare.tenant": "t1" },
            "HostConfig": {
                "Runtime": "runsc",
                "Privileged": false,
                "CapDrop": ["ALL"],
                "CapAdd": ["CHOWN", "KILL"],
                "SecurityOpt": ["no-new-privileges"],
                "NetworkMode": "ofn-0123456789a",
                "PortBindings": {},
                "PublishAllPorts": false,
                "NanoCpus": 1_000_000_000i64,
                "Memory": 1_073_741_824i64,
                "MemorySwap": 1_073_741_824i64,
                "PidsLimit": 1024,
                "Ulimits": [{ "Name": "nofile", "Soft": 65536, "Hard": 65536 }],
                "Mounts": [{ "Type": "volume", "Source": "ofv-t1-vol-1", "Target": "/data" }],
                "RestartPolicy": { "Name": "no" },
                "LogConfig": { "Type": "json-file" },
            },
            "NetworkingConfig": { "EndpointsConfig": { "ofn-0123456789a": {
                "IPAMConfig": { "IPv4Address": "10.200.0.2" }
            }}},
        })
    }

    fn assert_rejected(mutate: impl FnOnce(&mut Value)) {
        let mut value = body();
        mutate(&mut value);
        assert!(
            assert_standalone_create(&value, &expectation()).is_err(),
            "accepted {value}"
        );
    }

    #[test]
    fn accepts_runner_shape() {
        assert_standalone_create(&body(), &expectation()).unwrap();
    }

    #[test]
    fn rejects_privilege_and_unknown_fields() {
        assert_rejected(|b| b["HostConfig"]["Privileged"] = json!(true));
        assert_rejected(|b| b["HostConfig"]["CapAdd"] = json!(["NET_ADMIN"]));
        assert_rejected(|b| b["HostConfig"]["CapAdd"] = json!(["CHOWN", "CHOWN"]));
        assert_rejected(|b| b["HostConfig"]["CapDrop"] = json!([]));
        assert_rejected(|b| b["HostConfig"]["Devices"] = json!([]));
        assert_rejected(|b| b["HostConfig"]["PidMode"] = json!("host"));
        assert_rejected(|b| b["HostConfig"]["privileged"] = json!(false));
        assert_rejected(|b| b["HostConfig"]["Binds"] = json!(["/etc:/etc"]));
        assert_rejected(|b| b["HostConfig"]["PortBindings"] = json!({"80/tcp": [{}]}));
        assert_rejected(|b| b["HostConfig"]["SecurityOpt"] = json!(["seccomp=unconfined"]));
        assert_rejected(|b| b["HostConfig"]["MemorySwap"] = json!(-1));
        assert_rejected(|b| b["HostConfig"]["PidsLimit"] = json!(0));
        assert_rejected(|b| b["HostConfig"]["RestartPolicy"] = json!({"Name": "always"}));
        assert_rejected(|b| b["HostConfig"]["Tmpfs"] = json!({"/tmp": "rw,exec"}));
        assert_rejected(|b| b["HostConfig"]["Tmpfs"] = json!({"/var": "rw"}));
        assert_rejected(|b| b["User"] = json!("0"));
        assert_rejected(|b| b["Image"] = json!("ghcr.io/a/b:latest"));
    }

    #[test]
    fn rejects_foreign_mounts_networks_and_runtime() {
        assert_rejected(|b| {
            b["HostConfig"]["Mounts"] = json!([{"Type": "bind", "Source": "/", "Target": "/x"}])
        });
        assert_rejected(|b| {
            b["HostConfig"]["Mounts"] =
                json!([{"Type": "volume", "Source": "other-tenant", "Target": "/x"}])
        });
        assert_rejected(|b| b["HostConfig"]["NetworkMode"] = json!("host"));
        assert_rejected(|b| {
            b["NetworkingConfig"]["EndpointsConfig"]["bridge"] = json!({});
        });
        assert_rejected(|b| b["HostConfig"]["Runtime"] = json!("runc"));
        assert_rejected(|b| b["Labels"]["openflare.tenant"] = json!("t2"));
        let mut single = expectation();
        single.runtime = "runc".into();
        single.multi_tenant = false;
        let mut value = body();
        value["HostConfig"]["Runtime"] = json!("runc");
        assert_standalone_create(&value, &single).unwrap();
        single.multi_tenant = true;
        assert!(assert_standalone_create(&value, &single).is_err());
    }
}
