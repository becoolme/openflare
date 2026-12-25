use super::*;

impl<D: DockerApi + Clone + 'static, F: FirewallApi, P: Prober> Runner<D, F, P> {
    /// Drive target-cell migration preparation requests. These jobs are
    /// deliberately independent of the current assignment: the target shadow
    /// container is normally not desired yet when preparation runs.
    pub async fn tick_migration_prepares(&mut self, now: Instant) {
        let dir = migration_prepare::dir(&self.config.standalone_dir);
        let ids: Vec<String> = self.migration_prepares.keys().cloned().collect();
        for id in ids {
            let (finished, expired) = {
                let job = &self.migration_prepares[&id];
                (job.handle.is_finished(), now >= job.deadline)
            };
            if !finished && !expired {
                continue;
            }
            let Some(job) = self.migration_prepares.remove(&id) else {
                continue;
            };
            let outcome = if finished {
                job.handle.await.unwrap_or_else(|error| {
                    Err((
                        migration_prepare::E_IO.into(),
                        format!("migration prepare task: {error}"),
                    ))
                })
            } else {
                let handle = job.handle;
                handle.abort();
                let _ = handle.await;
                Err((
                    migration_prepare::E_TIMEOUT.into(),
                    "migration prepare exceeded its deadline".into(),
                ))
            };
            let duration_ms = now.saturating_duration_since(job.started).as_millis() as u64;
            let result = match outcome {
                Ok(success) => migration_prepare::done_result(&job.request, &success, duration_ms),
                Err((code, message)) => {
                    migration_prepare::remove_op_identity(
                        &self.config.standalone_dir,
                        &job.request.migration_id,
                        &job.request.op_id,
                    );
                    PrepareResult {
                        duration_ms,
                        ..PrepareResult::failed(&job.request.op_id, &code, message)
                    }
                }
            };
            if let Err(error) = migration_prepare::write_result(&dir, &result) {
                tracing::warn!(%error, op_id = %job.request.op_id, "writing migration prepare result failed");
            }
        }
        let active_ops: BTreeSet<String> = self.migration_prepares.keys().cloned().collect();
        let swept = migration_prepare::sweep_keys(
            &self.config.standalone_dir,
            self.assignment.as_ref(),
            &active_ops,
        );
        if swept > 0 {
            tracing::debug!(swept, "swept migration key material");
        }
        for id in migration_prepare::pending_requests(&dir) {
            if self.migration_prepares.len() >= migration_prepare::MAX_JOBS {
                break;
            }
            if self.migration_prepares.contains_key(&id) {
                continue;
            }
            self.start_migration_prepare(&dir, &id, now).await;
        }
    }

    fn migration_prepare_failed(dir: &std::path::Path, op_id: &str, code: &str, message: String) {
        tracing::warn!(op_id, code, %message, "container migration prepare failed");
        let result = PrepareResult::failed(op_id, code, message);
        if let Err(error) = migration_prepare::write_result(dir, &result) {
            tracing::warn!(%error, op_id, "writing migration prepare result failed");
        }
    }

    async fn start_migration_prepare(&mut self, dir: &std::path::Path, id: &str, now: Instant) {
        let path = dir.join(format!("{id}{}", migration_prepare::REQUEST_SUFFIX));
        let request: PrepareRequest = match std::fs::File::open(&path)
            .map_err(|error| error.to_string())
            .and_then(|file| {
                read_bounded(
                    file,
                    migration_prepare::MAX_REQUEST_BYTES,
                    "migration prepare request",
                )
            })
            .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|error| error.to_string()))
        {
            Ok(request) => request,
            Err(error) => {
                return Self::migration_prepare_failed(
                    dir,
                    id,
                    migration_prepare::E_INVALID,
                    format!("unreadable request: {error}"),
                );
            }
        };
        if request.op_id != id {
            return Self::migration_prepare_failed(
                dir,
                id,
                migration_prepare::E_INVALID,
                "request opId does not match its file".into(),
            );
        }
        if let Err(error) = request.validate() {
            return Self::migration_prepare_failed(dir, id, migration_prepare::E_INVALID, error);
        }
        if request.deadline_unix_ms <= migration_prepare::unix_ms() {
            return Self::migration_prepare_failed(
                dir,
                id,
                migration_prepare::E_TIMEOUT,
                "request deadline passed".into(),
            );
        }
        if self
            .migration_prepares
            .values()
            .any(|job| job.request.migration_id == request.migration_id)
        {
            tracing::debug!(
                op_id = id,
                migration = %request.migration_id,
                "container migration prepare waits for the active op of its migration"
            );
            return;
        }
        tracing::info!(
            op_id = id,
            migration = %request.migration_id,
            tenant = %request.tenant,
            container = %request.container_id,
            volumes = request.volumes.len(),
            "container migration prepare started"
        );
        let mut docker = self.docker.clone();
        let inputs = self.inputs.clone();
        let task_request = request.clone();
        let standalone_dir = self.config.standalone_dir.clone();
        let helper_config = volume_restore::HelperConfig {
            runtime: self.config.runtime.clone(),
            multi_tenant: self.config.mode == Mode::MultiTenant,
        };
        let handle = tokio::spawn(async move {
            migration_prepare::run(
                &mut docker,
                &inputs,
                &task_request,
                &standalone_dir,
                &helper_config,
            )
            .await
        });
        self.restore_helper_sweep_at = Some(now + Duration::from_secs(5));
        self.migration_prepares.insert(
            id.to_string(),
            MigrationPrepareJob {
                deadline: migration_prepare::hold_until(now, &request),
                started: now,
                request,
                handle,
            },
        );
    }
}
