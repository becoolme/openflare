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
use std::path::Path;

use serde_json::{Map, Value};

use super::{
    mount_paths_overlap, normalize_mount_path, reject_case_insensitive_duplicates,
    reject_host_path_binds, PolicyError,
};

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

pub const EXEC_HELPER_ROLE: &str = "exec-helper";

/// Expected shape of the never-started installer used only to copy the
/// digest-pinned mediated-exec helper into its runner-owned volume. The
/// business image is never executed; the container exists only so Docker's
/// archive API has a mount namespace for the volume write.
pub struct ExecHelperInstallerCreateExpectation {
    pub image: String,
    pub runtime: String,
    pub multi_tenant: bool,
    pub digest: String,
    pub volume_name: String,
}

pub const RESTORE_HELPER_ROLE: &str = "volume-restore-helper";
pub const RESTORE_HELPER_CMD: [&str; 2] = ["sleep", "86400"];
pub const RESTORE_HELPER_CAP_ADD: [&str; 3] = ["CHOWN", "DAC_OVERRIDE", "FOWNER"];
pub const RESTORE_HELPER_LABEL_OP: &str = "openflare.restore.op";

/// Expected shape of the networkless helper that copies restore bytes. Unlike
/// the never-started backup helper this container really executes commands,
/// so its runtime, resources, capabilities, labels and exact volume mounts
/// are all part of the enforcement boundary.
pub struct RestoreHelperCreateExpectation {
    pub image: String,
    pub runtime: String,
    pub multi_tenant: bool,
    pub network_id: String,
    pub tenant: String,
    pub container: String,
    pub volume: String,
    pub op: String,
    /// `(source volume, target path, read-only)` in exact create order.
    pub mounts: Vec<(String, String, bool)>,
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
    assert_mounts(
        host,
        expected,
        labels
            .get(crate::standalone::naming::LABEL_EXEC_HELPER)
            .and_then(Value::as_str),
    )?;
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

pub(crate) fn assert_exec_helper_installer_create(
    body: &Value,
    expected: &ExecHelperInstallerCreateExpectation,
) -> Result<(), PolicyError> {
    let top = body
        .as_object()
        .ok_or_else(|| reject("create body must be an object"))?;
    only_keys(top, TOP_LEVEL, "create")?;
    if top.contains_key("NetworkingConfig") {
        return Err(reject("exec helper installer must not join a network"));
    }
    if top.get("Image").and_then(Value::as_str) != Some(expected.image.as_str())
        || !of_config::valid_digest_image_reference(&expected.image)
    {
        return Err(reject("Image must be the expected digest reference"));
    }
    if top.get("Hostname").and_then(Value::as_str) != Some("openflare-exec-helper-installer") {
        return Err(reject("exec helper installer hostname must be fixed"));
    }
    if !string_list(top.get("Env").unwrap_or(&Value::Null), "Env")?.is_empty()
        || !string_list(top.get("Cmd").unwrap_or(&Value::Null), "Cmd")?.is_empty()
    {
        return Err(reject(
            "exec helper installer env and command must be empty",
        ));
    }
    if string_list(top.get("Entrypoint").unwrap_or(&Value::Null), "Entrypoint")?
        != [BACKUP_HELPER_ENTRYPOINT.to_string()]
    {
        return Err(reject(
            "exec helper installer entrypoint must be the fixed non-business argv",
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
        ("openflare.role", EXEC_HELPER_ROLE),
        ("openflare.exec-helper", expected.digest.as_str()),
    ];
    if labels.len() != expected_labels.len()
        || expected_labels
            .iter()
            .any(|(key, value)| labels.get(*key).and_then(Value::as_str) != Some(*value))
    {
        return Err(reject(
            "exec helper installer labels must exactly match its owned purpose",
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
        return Err(reject("exec helper installer must not add capabilities"));
    }
    if string_list(
        host.get("SecurityOpt").unwrap_or(&Value::Null),
        "SecurityOpt",
    )? != ["no-new-privileges"]
    {
        return Err(reject("SecurityOpt must be exactly [no-new-privileges]"));
    }
    if host.get("NetworkMode").and_then(Value::as_str) != Some("none") {
        return Err(reject("exec helper installer NetworkMode must be none"));
    }
    assert_resources(host)?;
    if host.get("ReadonlyRootfs") != Some(&Value::Bool(true)) {
        return Err(reject(
            "exec helper installer root filesystem must be read-only",
        ));
    }
    let mounts = host
        .get("Mounts")
        .and_then(Value::as_array)
        .ok_or_else(|| reject("exec helper installer needs exactly one volume mount"))?;
    if mounts.len() != 1 {
        return Err(reject(
            "exec helper installer needs exactly one volume mount",
        ));
    }
    let mount = object(mounts.first(), "Mounts entry")?;
    only_keys(
        mount,
        &["Type", "Source", "Target", "ReadOnly", "VolumeOptions"],
        "Mounts",
    )?;
    if mount.get("Type").and_then(Value::as_str) != Some("volume")
        || mount.get("Source").and_then(Value::as_str) != Some(expected.volume_name.as_str())
        || mount.get("Target").and_then(Value::as_str) != Some("/helper")
        || mount.get("ReadOnly") != Some(&Value::Bool(false))
    {
        return Err(reject(
            "exec helper installer mount must be the owned volume read-write",
        ));
    }
    let options = object(mount.get("VolumeOptions"), "VolumeOptions")?;
    only_keys(options, &["NoCopy"], "VolumeOptions")?;
    if options.get("NoCopy") != Some(&Value::Bool(true)) {
        return Err(reject(
            "exec helper installer mount must not copy image data",
        ));
    }
    let restart = object(host.get("RestartPolicy"), "RestartPolicy")?;
    if restart.len() != 1 || restart.get("Name").and_then(Value::as_str) != Some("no") {
        return Err(reject("RestartPolicy must be {Name: no}"));
    }
    let log = object(host.get("LogConfig"), "LogConfig")?;
    only_keys(log, &["Type", "Config"], "LogConfig")?;
    if log.get("Type").and_then(Value::as_str) != Some("json-file") {
        return Err(reject("LogConfig.Type must be json-file"));
    }
    let log_config = object(log.get("Config"), "LogConfig.Config")?;
    if log_config.len() != 2
        || log_config.get("max-size").and_then(Value::as_str) != Some("1m")
        || log_config.get("max-file").and_then(Value::as_str) != Some("1")
    {
        return Err(reject(
            "exec helper installer log rotation must be exactly bounded",
        ));
    }
    Ok(())
}

pub(crate) fn assert_restore_helper_create(
    body: &Value,
    expected: &RestoreHelperCreateExpectation,
) -> Result<(), PolicyError> {
    assert_volume_helper_create(body, expected, RESTORE_HELPER_ROLE, &RESTORE_HELPER_CAP_ADD)
}

pub(super) fn assert_volume_helper_create(
    body: &Value,
    expected: &RestoreHelperCreateExpectation,
    role: &str,
    capabilities: &[&str],
) -> Result<(), PolicyError> {
    let top = body
        .as_object()
        .ok_or_else(|| reject("create body must be an object"))?;
    only_keys(top, TOP_LEVEL, "create")?;
    if top.contains_key("NetworkingConfig") {
        return Err(reject("restore helper must not join a network"));
    }
    if top.get("Image").and_then(Value::as_str) != Some(expected.image.as_str())
        || !of_config::valid_digest_image_reference(&expected.image)
    {
        return Err(reject("Image must be the expected digest reference"));
    }
    if top.get("Hostname").and_then(Value::as_str) != Some("openflare-volume-restore") {
        return Err(reject("restore helper hostname must be fixed"));
    }
    if !string_list(top.get("Env").unwrap_or(&Value::Null), "Env")?.is_empty()
        || !string_list(top.get("Entrypoint").unwrap_or(&Value::Null), "Entrypoint")?.is_empty()
    {
        return Err(reject("restore helper env and entrypoint must be empty"));
    }
    if string_list(top.get("Cmd").unwrap_or(&Value::Null), "Cmd")?
        != RESTORE_HELPER_CMD.map(str::to_string)
    {
        return Err(reject("restore helper command must be the fixed sleep"));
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
        ("openflare.role", role),
        ("openflare.volume", expected.volume.as_str()),
        (RESTORE_HELPER_LABEL_OP, expected.op.as_str()),
    ];
    if labels.len() != expected_labels.len()
        || expected_labels
            .iter()
            .any(|(key, value)| labels.get(*key).and_then(Value::as_str) != Some(*value))
    {
        return Err(reject(
            "restore helper labels must exactly match its owned purpose",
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
    let expected_caps: Vec<String> = capabilities.iter().map(|cap| cap.to_string()).collect();
    if string_list(host.get("CapAdd").unwrap_or(&Value::Null), "CapAdd")? != expected_caps {
        return Err(reject(
            "volume helper capabilities must exactly match their purpose",
        ));
    }
    if string_list(
        host.get("SecurityOpt").unwrap_or(&Value::Null),
        "SecurityOpt",
    )? != ["no-new-privileges"]
    {
        return Err(reject("SecurityOpt must be exactly [no-new-privileges]"));
    }
    if host.get("NetworkMode").and_then(Value::as_str) != Some("none") {
        return Err(reject("restore helper NetworkMode must be none"));
    }
    assert_resources(host)?;
    if host.get("ReadonlyRootfs") != Some(&Value::Bool(true)) {
        return Err(reject("restore helper root filesystem must be read-only"));
    }
    let mounts = host
        .get("Mounts")
        .and_then(Value::as_array)
        .ok_or_else(|| reject("restore helper needs its declared volume mounts"))?;
    if mounts.len() != expected.mounts.len() || expected.mounts.is_empty() {
        return Err(reject("restore helper mounts must be the declared set"));
    }
    let mut sources = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for (mount, (source, target, read_only)) in mounts.iter().zip(&expected.mounts) {
        let mount = object(Some(mount), "Mounts entry")?;
        only_keys(
            mount,
            &["Type", "Source", "Target", "ReadOnly", "VolumeOptions"],
            "Mounts",
        )?;
        if mount.get("Type").and_then(Value::as_str) != Some("volume")
            || mount.get("Source").and_then(Value::as_str) != Some(source.as_str())
            || mount.get("Target").and_then(Value::as_str) != Some(target.as_str())
            || mount.get("ReadOnly") != Some(&Value::Bool(*read_only))
        {
            return Err(reject(
                "restore helper mount does not match its declared purpose",
            ));
        }
        if !sources.insert(source.clone()) || !targets.insert(target.clone()) {
            return Err(reject(
                "restore helper mounts must not repeat a source or target",
            ));
        }
        let options = object(mount.get("VolumeOptions"), "VolumeOptions")?;
        only_keys(options, &["NoCopy"], "VolumeOptions")?;
        if options.get("NoCopy") != Some(&Value::Bool(true)) {
            return Err(reject("restore helper mounts must not copy image data"));
        }
    }
    let restart = object(host.get("RestartPolicy"), "RestartPolicy")?;
    if restart.len() != 1 || restart.get("Name").and_then(Value::as_str) != Some("no") {
        return Err(reject("RestartPolicy must be {Name: no}"));
    }
    let log = object(host.get("LogConfig"), "LogConfig")?;
    only_keys(log, &["Type", "Config"], "LogConfig")?;
    if log.get("Type").and_then(Value::as_str) != Some("json-file") {
        return Err(reject("LogConfig.Type must be json-file"));
    }
    let log_config = object(log.get("Config"), "LogConfig.Config")?;
    if log_config.len() != 2
        || log_config.get("max-size").and_then(Value::as_str) != Some("1m")
        || log_config.get("max-file").and_then(Value::as_str) != Some("1")
    {
        return Err(reject(
            "restore helper log rotation must be exactly bounded",
        ));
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
    exec_helper_digest: Option<&str>,
) -> Result<(), PolicyError> {
    let Some(mounts) = host.get("Mounts") else {
        return Ok(());
    };
    let mounts = mounts
        .as_array()
        .ok_or_else(|| reject("Mounts must be an array"))?;
    let mut seen_sources = BTreeSet::new();
    let mut seen_targets = BTreeSet::new();
    let mut helper_target: Option<String> = None;
    let mut ordinary_targets = Vec::new();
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
        if !expected.volume_names.contains(source) || !seen_sources.insert(source.to_string()) {
            return Err(reject(format!(
                "volume {source} is not runner-owned for this instance"
            )));
        }
        let target = mount.get("Target").and_then(Value::as_str).unwrap_or("");
        let normalized = normalize_mount_path(target)
            .ok_or_else(|| reject("mount target must be an absolute canonical path"))?;
        if normalized.to_str() != Some(target) {
            return Err(reject("mount target must be a canonical path"));
        }
        if normalized.as_path() == Path::new("/") {
            return Err(reject("mount target must be absolute and not /"));
        }
        if !seen_targets.insert(normalized) {
            return Err(reject("mount targets must be unique"));
        }
        let digest_valid = exec_helper_digest.is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
        let expected_source =
            exec_helper_digest.map(crate::standalone::exec_helper::volume_name_for_digest);
        let helper_side = crate::standalone::exec_helper::is_helper_volume(source)
            || target.starts_with(crate::standalone::exec_helper::MOUNT_PATH_PREFIX);
        if helper_side {
            let no_copy = mount
                .get("VolumeOptions")
                .and_then(|options| options.get("NoCopy"))
                == Some(&Value::Bool(true));
            if !crate::standalone::exec_helper::valid_mount_path(target)
                || mount.get("ReadOnly") != Some(&Value::Bool(true))
                || !no_copy
                || !digest_valid
                || expected_source.as_deref() != Some(source)
            {
                return Err(reject(
                    "the mediated exec helper mount must be its read-only digest volume at a valid unpredictable path",
                ));
            }
            helper_target = Some(target.to_string());
        } else {
            ordinary_targets.push(target.to_string());
        }
        if let Some(options) = mount.get("VolumeOptions") {
            let options = object(Some(options), "VolumeOptions")?;
            only_keys(options, &["NoCopy"], "VolumeOptions")?;
        }
    }
    if let Some(helper_target) = helper_target {
        if ordinary_targets
            .iter()
            .any(|target| mount_paths_overlap(target, &helper_target))
        {
            return Err(reject(
                "tenant volume mount overlaps the mediated exec helper mount",
            ));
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

    fn body_with_exec_helper() -> (Value, StandaloneCreateExpectation, String) {
        let digest = "c".repeat(64);
        let volume = crate::standalone::exec_helper::volume_name_for_digest(&digest);
        let mut value = body();
        value["Labels"][crate::standalone::naming::LABEL_EXEC_HELPER] = json!(digest.clone());
        value["HostConfig"]["Mounts"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "Type": "volume",
                "Source": volume.clone(),
                "Target": "/ofx-0123456789abcdef0123456789abcdef",
                "ReadOnly": true,
                "VolumeOptions": { "NoCopy": true },
            }));
        let mut expected = expectation();
        expected.volume_names.insert(volume);
        (value, expected, digest)
    }

    #[test]
    fn exec_helper_mount_must_match_its_digest_label() {
        let (value, expected, _) = body_with_exec_helper();
        assert_standalone_create(&value, &expected).unwrap();

        let (mut value, expected, _) = body_with_exec_helper();
        value["HostConfig"]["Mounts"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|mount| mount["Target"] == "/ofx-0123456789abcdef0123456789abcdef")
            .unwrap()["ReadOnly"] = json!(false);
        assert!(assert_standalone_create(&value, &expected).is_err());

        let (mut value, expected, _) = body_with_exec_helper();
        value["HostConfig"]["Mounts"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|mount| mount["Target"] == "/ofx-0123456789abcdef0123456789abcdef")
            .unwrap()["VolumeOptions"]["NoCopy"] = json!(false);
        assert!(assert_standalone_create(&value, &expected).is_err());

        let (mut value, mut expected, _) = body_with_exec_helper();
        let wrong_volume = format!("ofxh-{}", "b".repeat(16));
        expected.volume_names.insert(wrong_volume.clone());
        value["HostConfig"]["Mounts"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|mount| mount["Target"] == "/ofx-0123456789abcdef0123456789abcdef")
            .unwrap()["Source"] = json!(wrong_volume);
        assert!(assert_standalone_create(&value, &expected).is_err());

        let (mut value, expected, _) = body_with_exec_helper();
        value["Labels"]
            .as_object_mut()
            .unwrap()
            .remove(crate::standalone::naming::LABEL_EXEC_HELPER);
        assert!(assert_standalone_create(&value, &expected).is_err());

        let (mut value, expected, _) = body_with_exec_helper();
        value["Labels"][crate::standalone::naming::LABEL_EXEC_HELPER] = json!("abcd");
        assert!(assert_standalone_create(&value, &expected).is_err());
    }

    #[test]
    fn exec_helper_volume_cannot_use_an_ordinary_or_shadowed_mount() {
        let helper_target = "/ofx-0123456789abcdef0123456789abcdef";

        let (mut value, expected, _) = body_with_exec_helper();
        value["HostConfig"]["Mounts"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|mount| mount["Target"] == helper_target)
            .unwrap()["Target"] = json!("/data2");
        assert!(assert_standalone_create(&value, &expected).is_err());

        let (mut value, expected, _) = body_with_exec_helper();
        value["HostConfig"]["Mounts"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|mount| mount["Source"] == "ofv-t1-vol-1")
            .unwrap()["Target"] = json!(helper_target);
        assert!(assert_standalone_create(&value, &expected).is_err());

        let (mut value, mut expected, _) = body_with_exec_helper();
        expected.volume_names.insert("ofv-t1-vol-2".to_string());
        value["HostConfig"]["Mounts"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "Type": "volume",
                "Source": "ofv-t1-vol-2",
                "Target": "/data",
            }));
        assert!(assert_standalone_create(&value, &expected).is_err());

        for shadow in [
            "/".to_string(),
            format!("{helper_target}/"),
            format!("{helper_target}/sub"),
            format!("/data/../{helper_target}"),
            "/data/".to_string(),
        ] {
            let (mut value, expected, _) = body_with_exec_helper();
            value["HostConfig"]["Mounts"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|mount| mount["Source"] == "ofv-t1-vol-1")
                .unwrap()["Target"] = json!(shadow);
            assert!(
                assert_standalone_create(&value, &expected).is_err(),
                "accepted {shadow}"
            );
        }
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

    const HELPER_VOLUME: &str = "ofv-t1-vol-1";

    fn helper_plan(runtime: &str, multi_tenant: bool) -> (Value, BackupHelperCreateExpectation) {
        let image = format!("ghcr.io/a/b@sha256:{}", "b".repeat(64));
        let plan = crate::standalone::volume_backup::BackupHelperPlan {
            op_id: "op-1",
            tenant: "t1",
            container_id: "ctr-1",
            volume_id: "vol-1",
            mount_path: "/data",
            volume_name: HELPER_VOLUME,
            network_id: "ofn-0123456789a",
            image: &image,
            runtime,
            multi_tenant,
        };
        let body = crate::standalone::volume_backup::helper_create_body(&plan).unwrap();
        let expected = BackupHelperCreateExpectation {
            image: image.clone(),
            runtime: runtime.into(),
            multi_tenant,
            network_id: "ofn-0123456789a".into(),
            tenant: "t1".into(),
            container: "ctr-1".into(),
            volume: "vol-1".into(),
            op: "op-1".into(),
            volume_name: HELPER_VOLUME.into(),
            mount_path: "/data".into(),
        };
        (body, expected)
    }

    fn assert_helper_rejected(case: &str, mutate: impl FnOnce(&mut Value)) {
        let (mut value, expected) = helper_plan("runsc", true);
        mutate(&mut value);
        assert!(
            assert_backup_helper_create(&value, &expected).is_err(),
            "{case}: accepted {value}"
        );
    }

    #[test]
    fn backup_helper_accepts_its_own_shape() {
        let (body, expected) = helper_plan("runsc", true);
        assert_backup_helper_create(&body, &expected).unwrap();
        let (body, expected) = helper_plan("runc", false);
        assert_backup_helper_create(&body, &expected).unwrap();
    }

    #[test]
    fn backup_helper_rejects_privilege_network_and_process_drift() {
        assert_helper_rejected("privileged", |v| {
            v["HostConfig"]["Privileged"] = json!(true)
        });
        assert_helper_rejected("cap add", |v| {
            v["HostConfig"]["CapAdd"] = json!(["SYS_ADMIN"])
        });
        assert_helper_rejected("cap drop", |v| v["HostConfig"]["CapDrop"] = json!([]));
        assert_helper_rejected("security opt", |v| {
            v["HostConfig"]["SecurityOpt"] = json!(["seccomp=unconfined"])
        });
        assert_helper_rejected("bridge network", |v| {
            v["HostConfig"]["NetworkMode"] = json!("ofn-0123456789a")
        });
        assert_helper_rejected("networking config", |v| {
            v["NetworkingConfig"] = json!({ "EndpointsConfig": {} })
        });
        assert_helper_rejected("published ports", |v| {
            v["HostConfig"]["PublishAllPorts"] = json!(true)
        });
        assert_helper_rejected("port bindings", |v| {
            v["HostConfig"]["PortBindings"] = json!({ "80/tcp": [{ "HostPort": "80" }] })
        });
        assert_helper_rejected("writable rootfs", |v| {
            v["HostConfig"]["ReadonlyRootfs"] = json!(false)
        });
        assert_helper_rejected("unknown host field", |v| {
            v["HostConfig"]["Binds"] = json!(["/:/host"])
        });
        assert_helper_rejected("restart policy", |v| {
            v["HostConfig"]["RestartPolicy"] = json!({ "Name": "always" })
        });
        assert_helper_rejected("business entrypoint", |v| {
            v["Entrypoint"] = json!(["/bin/sh"])
        });
        assert_helper_rejected("command", |v| v["Cmd"] = json!(["-c", "id"]));
        assert_helper_rejected("env", |v| v["Env"] = json!(["A=1"]));
    }

    #[test]
    fn backup_helper_rejects_foreign_mounts_images_labels_and_runtime() {
        assert_helper_rejected("writable mount", |v| {
            v["HostConfig"]["Mounts"][0]["ReadOnly"] = json!(false)
        });
        assert_helper_rejected("foreign volume", |v| {
            v["HostConfig"]["Mounts"][0]["Source"] = json!("ofv-t2-vol-1")
        });
        assert_helper_rejected("bind mount", |v| {
            v["HostConfig"]["Mounts"][0]["Type"] = json!("bind")
        });
        assert_helper_rejected("other target", |v| {
            v["HostConfig"]["Mounts"][0]["Target"] = json!("/")
        });
        assert_helper_rejected("image copy", |v| {
            v["HostConfig"]["Mounts"][0]["VolumeOptions"]["NoCopy"] = json!(false)
        });
        assert_helper_rejected("second mount", |v| {
            let extra = v["HostConfig"]["Mounts"][0].clone();
            v["HostConfig"]["Mounts"]
                .as_array_mut()
                .unwrap()
                .push(extra);
        });
        assert_helper_rejected("tag image", |v| v["Image"] = json!("ghcr.io/a/b:latest"));
        assert_helper_rejected("other digest", |v| {
            v["Image"] = json!(format!("ghcr.io/a/b@sha256:{}", "c".repeat(64)))
        });
        assert_helper_rejected("foreign tenant label", |v| {
            v["Labels"]["openflare.tenant"] = json!("t2")
        });
        assert_helper_rejected("other role", |v| {
            v["Labels"]["openflare.role"] = json!("business")
        });
        assert_helper_rejected("extra label", |v| v["Labels"]["x"] = json!("y"));
        assert_helper_rejected("missing op label", |v| {
            v["Labels"]
                .as_object_mut()
                .unwrap()
                .remove("openflare.backup.op");
        });
        assert_helper_rejected("runc in multi-tenant", |v| {
            v["HostConfig"]["Runtime"] = json!("runc")
        });

        // The builder runs the same assertion, so it never emits runc for a
        // multi-tenant cell.
        let image = format!("ghcr.io/a/b@sha256:{}", "b".repeat(64));
        let plan = crate::standalone::volume_backup::BackupHelperPlan {
            op_id: "op-1",
            tenant: "t1",
            container_id: "ctr-1",
            volume_id: "vol-1",
            mount_path: "/data",
            volume_name: HELPER_VOLUME,
            network_id: "ofn-0123456789a",
            image: &image,
            runtime: "runc",
            multi_tenant: true,
        };
        assert!(crate::standalone::volume_backup::helper_create_body(&plan).is_err());
    }

    fn restore_helper_plan(
        runtime: &str,
        multi_tenant: bool,
    ) -> (Value, RestoreHelperCreateExpectation) {
        let mounts = [
            ("ofrestore-stage", "/src", true),
            ("ofv-t1-vol-1", "/dst", false),
            ("ofprerestore-op-1", "/pre", false),
        ];
        let plan = crate::standalone::volume_restore::RestoreHelperPlan {
            op_id: "op-1",
            tenant: "t1",
            container_id: "ctr-1",
            volume_id: "vol-1",
            network_id: "ofn-0123456789a",
            image: crate::standalone::volume_restore::HELPER_IMAGE,
            runtime,
            multi_tenant,
            mounts: &mounts,
        };
        let body = crate::standalone::volume_restore::helper_create_body(&plan).unwrap();
        let expected = RestoreHelperCreateExpectation {
            image: crate::standalone::volume_restore::HELPER_IMAGE.into(),
            runtime: runtime.into(),
            multi_tenant,
            network_id: "ofn-0123456789a".into(),
            tenant: "t1".into(),
            container: "ctr-1".into(),
            volume: "vol-1".into(),
            op: "op-1".into(),
            mounts: mounts
                .iter()
                .map(|(source, target, read_only)| {
                    ((*source).to_string(), (*target).to_string(), *read_only)
                })
                .collect(),
        };
        (body, expected)
    }

    fn assert_restore_helper_rejected(case: &str, mutate: impl FnOnce(&mut Value)) {
        let (mut value, expected) = restore_helper_plan("runsc", true);
        mutate(&mut value);
        assert!(
            assert_restore_helper_create(&value, &expected).is_err(),
            "{case}: accepted {value}"
        );
    }

    #[test]
    fn restore_helper_accepts_its_own_shape() {
        let (body, expected) = restore_helper_plan("runsc", true);
        assert_restore_helper_create(&body, &expected).unwrap();
        let (body, expected) = restore_helper_plan("runc", false);
        assert_restore_helper_create(&body, &expected).unwrap();
    }

    #[test]
    fn restore_helper_rejects_network_process_capability_and_mount_drift() {
        assert_restore_helper_rejected("bridge network", |v| {
            v["HostConfig"]["NetworkMode"] = json!("ofn-0123456789a")
        });
        assert_restore_helper_rejected("networking config", |v| {
            v["NetworkingConfig"] = json!({ "EndpointsConfig": {} })
        });
        assert_restore_helper_rejected("entrypoint", |v| v["Entrypoint"] = json!(["/bin/sh"]));
        assert_restore_helper_rejected("env", |v| v["Env"] = json!(["A=1"]));
        assert_restore_helper_rejected("command", |v| v["Cmd"] = json!(["sh"]));
        assert_restore_helper_rejected("extra capability", |v| {
            v["HostConfig"]["CapAdd"] = json!([
                "CHOWN",
                "DAC_OVERRIDE",
                "FOWNER",
                "SETUID",
                "SETGID",
                "SYS_ADMIN"
            ])
        });
        assert_restore_helper_rejected("missing capability", |v| {
            v["HostConfig"]["CapAdd"] = json!(["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID"])
        });
        assert_restore_helper_rejected("writable stage", |v| {
            v["HostConfig"]["Mounts"][0]["ReadOnly"] = json!(false)
        });
        assert_restore_helper_rejected("mount order", |v| {
            let mounts = v["HostConfig"]["Mounts"].as_array().unwrap().clone();
            v["HostConfig"]["Mounts"] =
                json!([mounts[1].clone(), mounts[0].clone(), mounts[2].clone()]);
        });
        assert_restore_helper_rejected("foreign volume", |v| {
            v["HostConfig"]["Mounts"][0]["Source"] = json!("ofv-t2-vol-1")
        });
        assert_restore_helper_rejected("log rotation", |v| {
            v["HostConfig"]["LogConfig"]["Config"]["max-size"] = json!("1g")
        });
    }
}
