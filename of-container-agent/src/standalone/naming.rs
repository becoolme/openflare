//! Deterministic Docker object names and labels owned by the runner.
//!
//! Names are hashes, never raw tenant input: Docker names have their own
//! charset rules and a tenant-chosen string must not be able to collide with
//! another tenant's object or with platform objects.

use sha2::{Digest, Sha256};

pub const LABEL_RUNNER: &str = "openflare.runner";
pub const RUNNER_VALUE: &str = "standalone";
pub const LABEL_TENANT: &str = "openflare.tenant";
pub const LABEL_ENV: &str = "openflare.env";
pub const LABEL_CONTAINER: &str = "openflare.container";
pub const LABEL_DEPLOYMENT: &str = "openflare.deployment";
pub const LABEL_REPLICA: &str = "openflare.replica";
pub const LABEL_ROLE: &str = "openflare.role";
/// Control-plane volume id on a runner-owned data volume.
pub const LABEL_VOLUME: &str = "openflare.volume";
pub const LABEL_SPEC: &str = "openflare.spec";
/// Hash of the deployment-specific create inputs, excluding host-level
/// runtime/quota settings. Paired with [`LABEL_HOST_SPEC`] so a restart can
/// tell a host-settings migration from a user deploy.
pub const LABEL_APP_SPEC: &str = "openflare.spec.app";
/// Hash of the host-level runtime/quota settings used to create the instance.
pub const LABEL_HOST_SPEC: &str = "openflare.spec.host";
pub const LABEL_IP: &str = "openflare.ip";
/// `name=port,…` so an instance adopted after a runner restart can still be
/// proxied while its deployment is being replaced.
pub const LABEL_PORTS: &str = "openflare.ports";
/// Backup op owning a short-lived helper container, so a sweep can tell it
/// apart from an instance and match it to the op that created it.
pub const LABEL_BACKUP_OP: &str = "openflare.backup.op";
/// Digest of the read-only mediated-exec helper mounted into this instance.
pub const LABEL_EXEC_HELPER: &str = "openflare.exec-helper";

pub fn encode_ports(ports: &[super::model::PortDesired]) -> String {
    ports
        .iter()
        .map(|port| format!("{}={}", port.name, port.container_port))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn decode_ports(value: &str) -> std::collections::BTreeMap<String, u16> {
    value
        .split(',')
        .filter_map(|pair| {
            let (name, port) = pair.split_once('=')?;
            Some((name.to_string(), port.parse().ok()?))
        })
        .collect()
}

/// Generation suffix of an instance name (`…-g<generation>`).
pub fn instance_generation(name: &str) -> Option<u64> {
    name.rsplit_once("-g")?.1.parse().ok()
}

fn hash_hex(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize())
}

/// `ofn-` + 11 hex = 15 chars, the Linux IFNAMSIZ limit. Used both as the
/// Docker network name and as the bridge interface name.
pub fn bridge_name(network_id: &str) -> String {
    format!("ofn-{}", &hash_hex(&["network", network_id])[..11])
}

pub fn container_key(tenant_id: &str, container_id: &str) -> String {
    hash_hex(&["container", tenant_id, container_id])[..16].to_string()
}

/// `ofc-<container key>-<deployment hash>-r<replica>-<generation>`.
pub fn instance_name(
    tenant_id: &str,
    container_id: &str,
    deployment_id: &str,
    replica: u32,
    generation: u64,
) -> String {
    format!(
        "ofc-{}-{}-r{replica}-g{generation}",
        container_key(tenant_id, container_id),
        &hash_hex(&["deployment", deployment_id])[..8]
    )
}

/// Persistent volume (design §4.6/§8.12). Readable for operators; the
/// identifiers are already restricted to `[A-Za-z0-9_.:-]` and Docker volume
/// names accept `[a-zA-Z0-9][a-zA-Z0-9_.-]`, so `:` is mapped to `_`. A hash
/// suffix keeps the mapping injective.
pub fn volume_name(tenant_id: &str, volume_id: &str) -> String {
    let clean = |value: &str| -> String {
        value
            .chars()
            .map(|c| if c == ':' { '_' } else { c })
            .take(48)
            .collect()
    };
    format!(
        "ofv-{}-{}-{}",
        clean(tenant_id),
        clean(volume_id),
        &hash_hex(&["volume", tenant_id, volume_id])[..8]
    )
}

/// Per-instance secret-file volume (asFile secrets), removed with the
/// instance.
pub fn secret_volume_name(instance_name: &str) -> String {
    format!("ofs-{}", instance_name.trim_start_matches("ofc-"))
}

pub fn volume_backup_helper_name(
    tenant_id: &str,
    container_id: &str,
    volume_id: &str,
    op_id: &str,
) -> String {
    format!(
        "ofbh-{}-{}",
        container_key(tenant_id, container_id),
        &hash_hex(&["volume-backup", volume_id, op_id])[..8]
    )
}

/// Locally administered unicast MAC derived from the instance IP so the
/// anti-spoof table binds MAC and IP together.
pub fn mac_for_ip(ip: std::net::Ipv4Addr) -> String {
    let o = ip.octets();
    format!("02:42:{:02x}:{:02x}:{:02x}:{:02x}", o[0], o[1], o[2], o[3])
}

pub fn spec_hash(value: &serde_json::Value) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_name_fits_ifnamsiz() {
        let name = bridge_name("env_ab12");
        assert_eq!(name.len(), 15);
        assert!(name.starts_with("ofn-"));
        assert_ne!(name, bridge_name("env_ab13"));
    }

    #[test]
    fn volume_name_is_docker_safe_and_injective() {
        let a = volume_name("t1", "vol:1");
        let b = volume_name("t1", "vol_1");
        assert_ne!(a, b);
        assert!(a
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')));
    }

    #[test]
    fn instance_names_are_tenant_scoped() {
        assert_ne!(
            instance_name("t1", "c", "d", 0, 0),
            instance_name("t2", "c", "d", 0, 0)
        );
    }
}
