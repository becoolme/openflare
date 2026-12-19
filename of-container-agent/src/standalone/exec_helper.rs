//! Installation of the trusted mediated-exec filesystem helper.
//!
//! The helper must be platform-controlled inside every tenant container: a
//! binary copied onto a writable container filesystem could be replaced by the
//! workload before exec. The runner therefore stores exactly one digest-named
//! helper build in a runner-owned Docker volume, populates that volume through
//! a never-started installer container, and mounts it read-only into business
//! containers before they start.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;

use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

use super::docker::DockerApi;
use super::naming;
use super::tar::{self, TarFile};

pub const MOUNT_TARGET: &str = "/run/openflare-exec";
pub const HELPER_FILE_NAME: &str = "of-container-exec-helper";
pub const INSTALL_TARGET: &str = "/helper";
const INSTALL_HOSTNAME: &str = "openflare-exec-helper-installer";
const MAX_HELPER_BYTES: u64 = 32 * 1024 * 1024;

/// Fixed in-container executable path. The digest lives in the volume name,
/// not the file name, so the argv is independent of rollout state.
pub fn container_path() -> String {
    format!("{MOUNT_TARGET}/{HELPER_FILE_NAME}")
}

pub fn volume_name_for_digest(digest: &str) -> String {
    format!("ofxh-{}", digest.get(..16).unwrap_or(digest))
}

pub fn is_helper_volume(name: &str) -> bool {
    name.starts_with("ofxh-")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecHelper {
    bytes: Vec<u8>,
    digest: String,
    volume: String,
}

impl ExecHelper {
    fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_HELPER_BYTES {
            return Err("exec helper binary is empty or exceeds the size bound".into());
        }
        let digest = hex::encode(Sha256::digest(&bytes));
        Ok(Self {
            bytes,
            volume: volume_name_for_digest(&digest),
            digest,
        })
    }

    /// Load the helper installed next to the runner. Cargo unit-test binaries
    /// live in `deps/`, so the parent of that directory is probed as well.
    pub fn load() -> Result<Option<Self>, String> {
        let exe = std::env::current_exe()
            .map_err(|error| format!("current executable path unavailable: {error}"))?;
        let mut candidates = Vec::new();
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(HELPER_FILE_NAME));
            if dir.file_name().is_some_and(|name| name == "deps") {
                if let Some(parent) = dir.parent() {
                    candidates.push(parent.join(HELPER_FILE_NAME));
                }
            }
        }
        candidates.push(PathBuf::from("/usr/local/bin").join(HELPER_FILE_NAME));
        for path in candidates {
            match std::fs::read(&path) {
                Ok(bytes) => return Self::from_bytes(bytes).map(Some),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!(
                        "exec helper binary at {} unreadable: {error}",
                        path.display()
                    ))
                }
            }
        }
        Ok(None)
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self::from_bytes(b"test exec helper".to_vec()).unwrap()
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn volume(&self) -> &str {
        &self.volume
    }

    fn volume_labels(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                naming::LABEL_RUNNER.to_string(),
                naming::RUNNER_VALUE.to_string(),
            ),
            (
                naming::LABEL_ROLE.to_string(),
                crate::policy::EXEC_HELPER_ROLE.to_string(),
            ),
            (naming::LABEL_EXEC_HELPER.to_string(), self.digest.clone()),
        ])
    }

    fn installer_name(&self) -> String {
        format!("ofxh-install-{}", &self.digest[..16])
    }

    fn installer_body(
        &self,
        image: &str,
        runtime: &str,
        multi_tenant: bool,
    ) -> Result<Value, String> {
        let memory = 16 * 1024 * 1024i64;
        let body = json!({
            "Image": image,
            "Hostname": INSTALL_HOSTNAME,
            "Env": [],
            "Entrypoint": [crate::policy::BACKUP_HELPER_ENTRYPOINT],
            "Cmd": [],
            "Labels": {
                naming::LABEL_RUNNER: naming::RUNNER_VALUE,
                naming::LABEL_ROLE: crate::policy::EXEC_HELPER_ROLE,
                naming::LABEL_EXEC_HELPER: self.digest,
            },
            "HostConfig": {
                "Runtime": runtime,
                "Privileged": false,
                "CapDrop": ["ALL"],
                "CapAdd": [],
                "SecurityOpt": ["no-new-privileges"],
                "NetworkMode": "none",
                "PortBindings": {},
                "PublishAllPorts": false,
                "NanoCpus": 100_000_000i64,
                "Memory": memory,
                "MemorySwap": memory,
                "PidsLimit": 16,
                "Ulimits": [{ "Name": "nofile", "Soft": 1024, "Hard": 1024 }],
                "ReadonlyRootfs": true,
                "Mounts": [{
                    "Type": "volume",
                    "Source": self.volume,
                    "Target": INSTALL_TARGET,
                    "ReadOnly": false,
                    "VolumeOptions": { "NoCopy": true },
                }],
                "RestartPolicy": { "Name": "no" },
                "LogConfig": { "Type": "json-file", "Config": { "max-size": "1m", "max-file": "1" } },
            },
        });
        crate::policy::assert_exec_helper_installer_create(
            &body,
            &crate::policy::ExecHelperInstallerCreateExpectation {
                image: image.to_string(),
                runtime: runtime.to_string(),
                multi_tenant,
                digest: self.digest.clone(),
                volume_name: self.volume.clone(),
            },
        )
        .map_err(|error| {
            format!(
                "exec helper installer policy assertion failed: {}",
                error.reason
            )
        })?;
        Ok(body)
    }
}

/// Populate the digest-owned helper volume. `image` is already admission
/// checked and locally prepared for the business container. The installer is
/// never started, so no code in that image executes; it is only a filesystem
/// namespace into which Docker can extract the tar archive.
pub async fn ensure<D: DockerApi>(
    docker: &mut D,
    helper: &ExecHelper,
    image: &str,
    runtime: &str,
    multi_tenant: bool,
) -> Result<(), String> {
    docker
        .ensure_volume(&helper.volume, &helper.volume_labels())
        .await
        .map_err(|error| format!("exec helper volume: {error}"))?;
    let installer = helper.installer_name();
    docker
        .remove(&installer)
        .await
        .map_err(|error| format!("stale exec helper installer remove: {error}"))?;
    let body = helper.installer_body(image, runtime, multi_tenant)?;
    let archive = tar::build(&[TarFile {
        name: HELPER_FILE_NAME,
        contents: &helper.bytes,
        mode: 0o755,
        uid: 0,
        gid: 0,
    }])?;
    let installed = async {
        docker
            .create(&installer, &body)
            .await
            .map_err(|error| format!("exec helper installer create: {error}"))?;
        docker
            .put_archive(&installer, INSTALL_TARGET, archive)
            .await
            .map_err(|error| format!("exec helper archive: {error}"))
    }
    .await;
    let removed = docker.remove(&installer).await;
    match (installed, removed) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(format!("exec helper installer remove: {error}")),
        (Err(error), Err(remove_error)) => Err(format!(
            "{error}; exec helper installer remove also failed: {remove_error}"
        )),
    }
}

/// Remove helper volumes no running or retiring instance still references.
/// `active` must always include the current runner helper volume, including
/// while its first replacement is being created.
pub async fn sweep_volumes<D: DockerApi>(
    docker: &mut D,
    active: &BTreeSet<String>,
) -> io::Result<()> {
    let names = docker.list_volumes().await?;
    let mut first_error = None;
    for name in names {
        if !is_helper_volume(&name) || active.contains(&name) {
            continue;
        }
        if let Err(error) = docker.remove_volume(&name).await {
            tracing::warn!(%error, volume = %name, "exec helper volume removal failed");
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::standalone::docker::mock::MockDocker;
    use crate::standalone::model::tests::digest_image;

    #[test]
    fn helper_volume_and_container_path_are_fixed() {
        let helper = ExecHelper::for_tests();
        assert!(helper.volume().starts_with("ofxh-"));
        assert_eq!(helper.digest().len(), 64);
        assert_eq!(
            container_path(),
            "/run/openflare-exec/of-container-exec-helper"
        );
    }

    #[tokio::test]
    async fn installer_populates_the_helper_volume_without_starting_it() {
        let helper = ExecHelper::for_tests();
        let mut docker = MockDocker::default();
        ensure(&mut docker, &helper, &digest_image(), "runsc", true)
            .await
            .unwrap();
        let installer = format!("ofxh-install-{}", &helper.digest()[..16]);
        let state = docker.state();
        assert!(!state.containers.contains_key(&installer));
        let body = &state.create_bodies[&installer];
        assert_eq!(body["HostConfig"]["NetworkMode"], "none");
        assert_eq!(body["HostConfig"]["Mounts"][0]["ReadOnly"], false);
        assert!(body["Entrypoint"].as_array().unwrap()[0]
            .as_str()
            .unwrap()
            .ends_with("false"));
    }
}
