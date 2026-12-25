//! Construction of the standalone-container cell-op executors.
//!
//! Kept out of the binary entrypoint so the runner-backed rollout/warning
//! policy is reviewed as one unit: backups and restores are explicit operator
//! opt-ins, mediated exec is a separate opt-in, and migration preparation is
//! non-destructive but still runner-marker gated.

use cell_controller::container_exec::ContainerExecExecutor;
use cell_controller::migration_prepare::MigrationPrepareExecutor;
use cell_controller::prod::ProdConfig;
use cell_controller::token::SharedTokenProvider;
use cell_controller::volume_backup::{BackupPlane, VolumeBackupExecutor};
use cell_controller::volume_restore::{RestorePlane, VolumeRestoreExecutor};
use std::sync::Arc;
use std::time::Duration;

pub struct StandaloneOps {
    pub volume_backup: Option<Arc<VolumeBackupExecutor>>,
    pub volume_restore: Option<Arc<VolumeRestoreExecutor>>,
    pub container_exec: Option<Arc<ContainerExecExecutor>>,
    pub migration_prepare: Option<Arc<MigrationPrepareExecutor>>,
}

pub fn build(config: &ProdConfig, token_provider: &SharedTokenProvider) -> StandaloneOps {
    // Container volume backups: opt-in per cell (`[standalone]
    // volume_backup = true`) because the runner must ship the backup half.
    // The capability is the executor actually built (fail closed).
    let volume_backup = match config.standalone.as_ref().filter(|s| s.volume_backup) {
        Some(standalone) => {
            let token = token_provider.clone();
            BackupPlane::new(
                &config.control_plane_url,
                &config.cell_id,
                token,
                Duration::from_secs(30),
                Duration::from_secs(30 * 60),
            )
            .and_then(|plane| VolumeBackupExecutor::new(&standalone.dir, Arc::new(plane)))
            .map(Arc::new)
            .map_err(
                |e| tracing::error!(%e, "volume backup executor init failed -- capability off"),
            )
            .ok()
        }
        None => None,
    };
    if let Some(exec) = &volume_backup {
        if !exec.runner_ready() {
            tracing::warn!(
                "volume backups enabled but the runner has not advertised support yet; ops wait for it"
            );
        }
    }

    // Container volume restores: a separate destructive-action opt-in. The
    // controller downloads and digest-checks the object, while the co-located
    // runner owns decryption, staging and apply. Unlike backups the ACK bit
    // additionally waits for the runner marker; the reconcile loop refreshes
    // it because either process can start first.
    let volume_restore = match config.standalone.as_ref().filter(|s| s.volume_restore) {
        Some(standalone) => {
            let token = token_provider.clone();
            RestorePlane::new(
                &config.control_plane_url,
                &config.cell_id,
                token,
                Duration::from_secs(30),
                Duration::from_secs(6 * 3600),
            )
            .and_then(|plane| VolumeRestoreExecutor::new(&standalone.dir, Arc::new(plane)))
            .map(Arc::new)
            .map_err(
                |e| tracing::error!(%e, "volume restore executor init failed -- capability off"),
            )
            .ok()
        }
        None => None,
    };
    if let Some(exec) = &volume_restore {
        if !exec.runner_ready() {
            tracing::warn!(
                "volume restores enabled but the runner has not advertised support yet; capability stays off"
            );
        }
    }

    // Mediated read-only container exec: opt-in per cell because the runner
    // must advertise the fixed-template command support. No plane network
    // channel is needed -- the bounded result rides the normal cell-op ack.
    let container_exec = config
        .standalone
        .as_ref()
        .filter(|s| s.exec)
        .map(|standalone| Arc::new(ContainerExecExecutor::new(&standalone.dir)));
    if let Some(exec) = &container_exec {
        if !exec.runner_ready() {
            tracing::warn!(
                "container exec enabled but the runner has not advertised support yet; ops wait for it"
            );
        }
    }

    // Migration preparation is digest-only pulling plus read-only volume
    // inspection, so it does not need a destructive-action opt-in. The ACK bit
    // still waits for the co-located runner marker.
    let migration_prepare =
        cell_controller::migration_prepare::executor(config.standalone.as_ref());

    StandaloneOps {
        volume_backup,
        volume_restore,
        container_exec,
        migration_prepare,
    }
}
