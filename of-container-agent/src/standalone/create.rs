//! Docker create body for one standalone instance (design §8.3).
//!
//! Every security-relevant field is written here by the runner, never copied
//! from the spec. The finished body is then re-checked by
//! [`crate::policy::assert_standalone_create`], a strict whitelist walk: if
//! a future edit to this builder (or a spec field leaking through) produces
//! anything outside the whitelist, the create is refused before it reaches
//! Docker.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde_json::{json, Map, Value};

use super::exec_helper;
use super::inputs::Inputs;
use super::model::StandaloneContainerDesired;
use super::naming;
use crate::policy::{mount_paths_overlap, StandaloneCreateExpectation, STANDALONE_CAP_ADD};

pub const SECRETS_MOUNT: &str = "/run/secrets";
pub const PIDS_LIMIT: i64 = 1024;
pub const NOFILE: i64 = 65_536;
/// `/tmp` tmpfs for read-only rootfs containers.
pub const TMP_TMPFS: &str = "rw,nosuid,nodev,size=67108864";

pub struct InstancePlan<'a> {
    pub tenant_id: &'a str,
    pub spec: &'a StandaloneContainerDesired,
    pub instance_name: &'a str,
    pub replica: u32,
    pub ip: Ipv4Addr,
    pub runtime: &'a str,
    pub multi_tenant: bool,
    pub enforce_disk_quota: bool,
    pub dns: &'a [Ipv4Addr],
    /// Hash of the inputs that require a replacement when they change
    /// (spec + resolved secret values + host settings), recorded as a label.
    pub spec_hash: &'a str,
    /// The same inputs with runtime/quota excluded; used after a restart to
    /// distinguish a host-settings migration from a user deploy.
    pub app_hash: &'a str,
    /// Runtime/quota fingerprint used to create this instance.
    pub host_hash: &'a str,
    /// `(digest, volume, mount path)` of the trusted mediated-exec helper to
    /// mount read-only. Older instances have none and are replaced under the
    /// new target fingerprint. The mount path is unpredictable per instance.
    pub exec_helper: Option<(&'a str, &'a str, &'a str)>,
}

pub struct BuiltCreate {
    pub body: Value,
    pub expectation: StandaloneCreateExpectation,
    /// asFile secrets to write into the per-instance secret volume:
    /// file name → value.
    pub secret_files: BTreeMap<String, String>,
    pub secret_volume: Option<String>,
    /// Persistent volumes to ensure before create: name → labels.
    pub volumes: Vec<(String, BTreeMap<String, String>)>,
}

/// Resolve env/secret values. A missing secret is an error: starting a
/// container with an empty value would silently change its behaviour.
pub fn resolve_env(
    tenant_id: &str,
    spec: &StandaloneContainerDesired,
    inputs: &Inputs,
) -> Result<(Vec<String>, BTreeMap<String, String>), String> {
    let mut env = Vec::new();
    let mut files = BTreeMap::new();
    for entry in &spec.env {
        let value = match (&entry.value, &entry.secret_ref) {
            (Some(value), None) => value.clone(),
            (None, Some(secret_ref)) => inputs
                .secret(tenant_id, secret_ref)
                .ok_or_else(|| format!("secret for env {} unavailable", entry.name))?
                .to_string(),
            _ => return Err(format!("env {} malformed", entry.name)),
        };
        if entry.as_file {
            files.insert(entry.name.clone(), value);
        } else {
            env.push(format!("{}={value}", entry.name));
        }
    }
    Ok((env, files))
}

pub fn build(plan: &InstancePlan<'_>, inputs: &Inputs) -> Result<BuiltCreate, String> {
    let spec = plan.spec;
    let tenant = plan.tenant_id;
    let bridge = naming::bridge_name(&spec.network_id);
    let (env, secret_files) = resolve_env(tenant, spec, inputs)?;

    let mut labels = Map::new();
    for (key, value) in [
        (naming::LABEL_RUNNER, naming::RUNNER_VALUE.to_string()),
        (naming::LABEL_TENANT, tenant.to_string()),
        (naming::LABEL_ENV, spec.network_id.clone()),
        (naming::LABEL_CONTAINER, spec.container_id.clone()),
        (naming::LABEL_DEPLOYMENT, spec.deployment_id.clone()),
        (naming::LABEL_REPLICA, plan.replica.to_string()),
        (naming::LABEL_SPEC, plan.spec_hash.to_string()),
        (naming::LABEL_APP_SPEC, plan.app_hash.to_string()),
        (naming::LABEL_HOST_SPEC, plan.host_hash.to_string()),
        (naming::LABEL_IP, plan.ip.to_string()),
        (naming::LABEL_PORTS, naming::encode_ports(&spec.ports)),
    ] {
        labels.insert(key.to_string(), Value::String(value));
    }

    let mut mounts = Vec::new();
    let mut volume_names = BTreeSet::new();
    let mut volumes = Vec::new();
    for volume in &spec.volumes {
        let name = naming::volume_name(tenant, &volume.volume_id);
        mounts.push(json!({
            "Type": "volume",
            "Source": name,
            "Target": volume.mount_path,
            "ReadOnly": volume.read_only,
            "VolumeOptions": { "NoCopy": false },
        }));
        let mut volume_labels = BTreeMap::new();
        volume_labels.insert(
            naming::LABEL_RUNNER.to_string(),
            naming::RUNNER_VALUE.into(),
        );
        volume_labels.insert(naming::LABEL_TENANT.to_string(), tenant.to_string());
        volume_labels.insert(naming::LABEL_ENV.to_string(), spec.network_id.clone());
        volume_labels.insert(naming::LABEL_VOLUME.to_string(), volume.volume_id.clone());
        volume_labels.insert(naming::LABEL_ROLE.to_string(), "data".into());
        volume_names.insert(name.clone());
        volumes.push((name, volume_labels));
    }
    let secret_volume = if secret_files.is_empty() {
        None
    } else {
        let name = naming::secret_volume_name(plan.instance_name);
        mounts.push(json!({
            "Type": "volume",
            "Source": name,
            "Target": SECRETS_MOUNT,
            "ReadOnly": false,
            "VolumeOptions": { "NoCopy": true },
        }));
        volume_names.insert(name.clone());
        Some(name)
    };

    if let Some((digest, volume, mount_path)) = plan.exec_helper {
        if !exec_helper::valid_mount_path(mount_path) {
            return Err("exec helper mount path is not an unpredictable root directory".into());
        }
        if spec
            .volumes
            .iter()
            .any(|volume| mount_paths_overlap(&volume.mount_path, mount_path))
        {
            return Err("tenant volume collides with the exec helper mount".into());
        }
        labels.insert(
            naming::LABEL_EXEC_HELPER.to_string(),
            Value::String(digest.to_string()),
        );
        mounts.push(json!({
            "Type": "volume",
            "Source": volume,
            "Target": mount_path,
            "ReadOnly": true,
            "VolumeOptions": { "NoCopy": true },
        }));
        volume_names.insert(volume.to_string());
    }

    let memory = i64::from(spec.instance.memory_mib) * 1024 * 1024;
    let mut host_config = json!({
        "Runtime": plan.runtime,
        "Privileged": false,
        "CapDrop": ["ALL"],
        "CapAdd": STANDALONE_CAP_ADD,
        "SecurityOpt": ["no-new-privileges"],
        "NetworkMode": bridge,
        "PortBindings": {},
        "PublishAllPorts": false,
        "NanoCpus": i64::from(spec.instance.vcpu_micros) * 1000,
        "Memory": memory,
        "MemorySwap": memory,
        "PidsLimit": PIDS_LIMIT,
        "Ulimits": [{ "Name": "nofile", "Soft": NOFILE, "Hard": NOFILE }],
        "ReadonlyRootfs": spec.readonly_rootfs,
        "Mounts": mounts,
        // The runner owns restart + backoff; Docker must not restart behind
        // its back (that would bypass the backoff cap and the socket
        // switch).
        "RestartPolicy": { "Name": "no" },
        "LogConfig": { "Type": "json-file", "Config": { "max-size": "10m", "max-file": "3" } },
        "Dns": plan.dns.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
    });
    let host = host_config.as_object_mut().expect("object literal");
    if spec.readonly_rootfs {
        host.insert("Tmpfs".into(), json!({ "/tmp": TMP_TMPFS }));
    }
    if plan.enforce_disk_quota {
        host.insert(
            "StorageOpt".into(),
            json!({ "size": format!("{}M", spec.instance.disk_mb) }),
        );
    }

    let mut body = json!({
        "Image": spec.image,
        "Hostname": spec.name,
        "Env": env,
        "Labels": labels,
        "HostConfig": host_config,
        "NetworkingConfig": {
            "EndpointsConfig": {
                bridge.clone(): {
                    "IPAMConfig": { "IPv4Address": plan.ip.to_string() },
                    "MacAddress": naming::mac_for_ip(plan.ip),
                    "Aliases": [spec.name],
                }
            }
        },
    });
    let object = body.as_object_mut().expect("object literal");
    if let Some(command) = &spec.command {
        object.insert("Entrypoint".into(), json!(command));
    }
    if let Some(args) = &spec.args {
        object.insert("Cmd".into(), json!(args));
    }

    let expectation = StandaloneCreateExpectation {
        image: spec.image.clone(),
        runtime: plan.runtime.to_string(),
        multi_tenant: plan.multi_tenant,
        network: bridge,
        tenant: tenant.to_string(),
        volume_names,
        ip: plan.ip,
    };
    crate::policy::assert_standalone_create(&body, &expectation)
        .map_err(|error| format!("create policy assertion failed: {}", error.reason))?;
    Ok(BuiltCreate {
        body,
        expectation,
        secret_files,
        secret_volume,
        volumes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::standalone::model::tests::container;
    use crate::standalone::model::{EnvDesired, VolumeMountDesired};

    fn plan<'a>(spec: &'a StandaloneContainerDesired, runtime: &'a str) -> InstancePlan<'a> {
        InstancePlan {
            tenant_id: "t1",
            spec,
            instance_name: "ofc-x",
            replica: 0,
            ip: Ipv4Addr::new(10, 200, 0, 2),
            runtime,
            multi_tenant: true,
            enforce_disk_quota: false,
            dns: &[],
            spec_hash: "h",
            app_hash: "a",
            host_hash: "host",
            exec_helper: None,
        }
    }

    #[test]
    fn body_has_hardened_host_config() {
        let mut spec = container("c1", "d1");
        spec.readonly_rootfs = true;
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        spec.env.push(EnvDesired {
            name: "DB".into(),
            value: None,
            secret_ref: Some("ctrsec:c1:DB".into()),
            as_file: true,
        });
        spec.env.push(EnvDesired {
            name: "TOKEN".into(),
            value: None,
            secret_ref: Some("ctrsec:c1:TOKEN".into()),
            as_file: false,
        });
        let inputs = Inputs::default()
            .with_secret("t1", "ctrsec:c1:DB", "file-secret")
            .with_secret("t1", "ctrsec:c1:TOKEN", "env-secret");
        let built = build(&plan(&spec, "runsc"), &inputs).unwrap();
        let host = &built.body["HostConfig"];
        assert_eq!(host["Runtime"], "runsc");
        assert_eq!(host["CapDrop"], json!(["ALL"]));
        assert_eq!(host["SecurityOpt"], json!(["no-new-privileges"]));
        assert_eq!(host["Memory"], host["MemorySwap"]);
        assert_eq!(host["NanoCpus"], 1_000_000_000i64);
        assert_eq!(host["PidsLimit"], 1024);
        assert_eq!(host["Tmpfs"]["/tmp"], TMP_TMPFS);
        assert!(host["CapAdd"]
            .as_array()
            .unwrap()
            .iter()
            .all(|cap| cap != "NET_RAW"));
        // File secret never reaches Env (S7); env secret does.
        let env = built.body["Env"].to_string();
        assert!(!env.contains("file-secret"));
        assert!(env.contains("TOKEN=env-secret"));
        assert_eq!(built.secret_files["DB"], "file-secret");
        assert!(built.secret_volume.is_some());
        assert_eq!(built.volumes.len(), 1);
        assert!(built.body.get("User").is_none());
    }

    #[test]
    fn exec_helper_mount_is_read_only_and_digest_labelled() {
        let spec = container("c1", "d1");
        let digest = "a".repeat(64);
        let volume = exec_helper::volume_name_for_digest(&digest);
        let mount_path = "/ofx-0123456789abcdef0123456789abcdef";
        let mut plan = plan(&spec, "runsc");
        plan.exec_helper = Some((&digest, &volume, mount_path));
        let built = build(&plan, &Inputs::default()).unwrap();
        assert_eq!(
            built.body["Labels"][naming::LABEL_EXEC_HELPER],
            json!(digest)
        );
        let mount = built.body["HostConfig"]["Mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mount| mount["Target"] == mount_path)
            .expect("helper mount missing");
        assert_eq!(mount["Type"], "volume");
        assert_eq!(mount["Source"], json!(volume));
        assert_eq!(mount["ReadOnly"], true);
        assert_eq!(mount["VolumeOptions"]["NoCopy"], true);
    }

    #[test]
    fn tenant_volume_overlapping_exec_helper_mount_is_rejected() {
        let digest = "a".repeat(64);
        let volume = exec_helper::volume_name_for_digest(&digest);
        let mount_path = "/ofx-0123456789abcdef0123456789abcdef";
        for collision in [
            mount_path.to_string(),
            format!("{mount_path}/"),
            "/".to_string(),
            format!("{mount_path}/sub"),
            format!("/data/../{mount_path}"),
            format!("{mount_path}/.."),
        ] {
            let mut spec = container("c1", "d1");
            spec.volumes.push(VolumeMountDesired {
                volume_id: "vol_1".into(),
                mount_path: collision.clone(),
                read_only: false,
            });
            let mut plan = plan(&spec, "runsc");
            plan.exec_helper = Some((&digest, &volume, mount_path));
            let error = build(&plan, &Inputs::default())
                .err()
                .unwrap_or_else(|| panic!("accepted collision at {collision}"));
            assert!(
                error.contains("tenant volume collides with the exec helper mount"),
                "{collision}: {error}"
            );
        }

        let mut spec = container("c1", "d1");
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        let mut plan = plan(&spec, "runsc");
        plan.exec_helper = Some((&digest, &volume, mount_path));
        build(&plan, &Inputs::default()).unwrap();
    }

    #[test]
    fn missing_secret_refuses_start() {
        let mut spec = container("c1", "d1");
        spec.env.push(EnvDesired {
            name: "TOKEN".into(),
            value: None,
            secret_ref: Some("ctrsec:c1:TOKEN".into()),
            as_file: false,
        });
        assert!(build(&plan(&spec, "runsc"), &Inputs::default()).is_err());
    }

    #[test]
    fn runc_refused_in_multi_tenant_mode() {
        let spec = container("c1", "d1");
        assert!(build(&plan(&spec, "runc"), &Inputs::default()).is_err());
        let mut single = plan(&spec, "runc");
        single.multi_tenant = false;
        assert!(build(&single, &Inputs::default()).is_ok());
    }
}
