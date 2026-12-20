//! Precompiled config support for prewarmed generation swaps.
//!
//! `workerd --watch` reloads by `execve()`: the replacement image parses
//! the watched config and rebuilds every worker from scratch. Parsing a
//! large text config is therefore part of the serialized storage switch
//! even though the warm generation was launched early. This module moves
//! that parse out of the switch window:
//!
//! - while the old generation still serves, `workerd compile
//!   --config-only` encodes both the twin config the warm process starts
//!   with and the final config it must reload into;
//! - the warm process starts on the encoded twin with `--binary`;
//! - the swap atomically renames the encoded final config over the
//!   watched binary path and then rewrites a tiny env trigger file.
//!
//! The binary config itself is deliberately NOT the trigger: workerd's
//! watcher does not follow encoded configs (verified against the pinned
//! fork), so `--env-file` supplies the file-change edge. The file carries
//! comments only; no variable is overridden across the `execve()`.
//!
//! Compilation evaluates no tenant code — it parses the config and
//! inlines `embed`ed module bytes — but the compiler still handles
//! tenant-controlled input, so it runs with the same identity, rlimits
//! and scrubbed environment shape as the tenant launch. Secrets are not
//! needed for compilation and are never passed to the compiler.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::spec::{TenantIsolation, TenantLaunchSpec};
use of_config::isolation::ProcessRlimits;

/// Text twin input. It remains beside the compiled artifacts as the
/// human/auditable form and as the compiler input; workerd starts from
/// [`LIVE_BINARY_FILE`] instead.
pub const LIVE_TEXT_FILE: &str = "config.live.capnp";
/// Watched encoded config the warm process starts from and reloads.
pub const LIVE_BINARY_FILE: &str = "config.live.bin";
/// Encoded final config, prepared while the old generation still serves.
pub const FINAL_BINARY_FILE: &str = "config.final.bin";
/// Comment-only dotenv file whose rewrite triggers the reload.
pub const RELOAD_TRIGGER_FILE: &str = "prewarm-reload.env";

/// End-to-end bound for admission plus the one or two compile child
/// processes. Production configs compile in well under a second; this
/// leaves ample room for large module graphs without letting a wedged
/// compiler pin a serialized switch.
const COMPILE_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
const COMPILE_CHILD_TIMEOUT: Duration = Duration::from_secs(15);

/// Process-wide bound on concurrent compiler children. Each compile can
/// read a full module graph; unbounded tenant fan-out would otherwise be
/// an unaccounted CPU/memory spike during a mass rollout.
const MAX_CONCURRENT_COMPILES: usize = 4;

fn compile_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    SLOTS.get_or_init(|| tokio::sync::Semaphore::new(MAX_CONCURRENT_COMPILES))
}

/// The file set one prewarm episode uses. All paths live inside the
/// attempt's private generation directory and are regenerable ephemera.
#[derive(Clone, Debug)]
pub struct PrewarmFiles {
    /// Twin text config (`config.live.capnp`).
    pub live_text: PathBuf,
    /// Encoded twin config and workerd's positional config path.
    pub live_binary: PathBuf,
    /// Final text config (`config.capnp`).
    pub final_text: PathBuf,
    /// Encoded final config, renamed over `live_binary` at the swap.
    pub final_binary: PathBuf,
    /// Comment-only dotenv trigger file passed as `--env-file`.
    pub reload_trigger: PathBuf,
}

impl PrewarmFiles {
    /// The standard file layout for one generation directory.
    pub fn new(work_dir: &Path) -> Self {
        Self {
            live_text: work_dir.join(LIVE_TEXT_FILE),
            live_binary: work_dir.join(LIVE_BINARY_FILE),
            final_text: work_dir.join("config.capnp"),
            final_binary: work_dir.join(FINAL_BINARY_FILE),
            reload_trigger: work_dir.join(RELOAD_TRIGGER_FILE),
        }
    }

    /// `--env-file=<path>` launch argument for the warm process.
    pub fn env_file_arg(&self) -> String {
        format!("--env-file={}", self.reload_trigger.display())
    }
}

/// Write the initial trigger. It is not secret-bearing; the 0644 mode is
/// safe inside the private generation directory and keeps the file
/// readable after the atomic replacement changes ownership at the swap.
pub fn write_initial_trigger(files: &PrewarmFiles) -> io::Result<()> {
    of_securefs::atomic_write_ephemeral(
        &files.reload_trigger,
        b"# prewarm reload generation 0\n",
        0o644,
    )
}

/// Install the already compiled final config and trigger exactly one
/// reload. The rename lands first: if trigger publication fails, the
/// swap fails closed and the warm process is terminated, so a partially
/// activated generation never installs. If the trigger lands, workerd's
/// next read of the positional config sees the complete final artifact.
pub fn activate_compiled_config(files: &PrewarmFiles) -> io::Result<()> {
    std::fs::rename(&files.final_binary, &files.live_binary)?;
    of_securefs::atomic_write_ephemeral(
        &files.reload_trigger,
        b"# prewarm reload generation 1\n",
        0o644,
    )
}

/// Scrub everything a compile-only episode added to a generation dir
/// the serialized fallback then reuses: the twin scratch disks, the
/// twin text and every compiled artifact. The assembled configs and
/// preflight artifacts stay — the fallback needs them exactly like a
/// prewarmless attempt. The whole dir must NOT be removed here: it is
/// the fallback's own work dir.
pub fn scrub_compile_only_episode(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir.join("prewarm-disks"));
    let _ = std::fs::remove_file(dir.join(LIVE_TEXT_FILE));
    remove_compile_artifacts(dir);
}

/// Remove compiled artifacts and any compiler temporary files left by an
/// aborted prewarm episode. Missing files are expected and ignored.
fn remove_compile_artifacts(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(LIVE_BINARY_FILE));
    let _ = std::fs::remove_file(dir.join(FINAL_BINARY_FILE));
    let _ = std::fs::remove_file(dir.join(RELOAD_TRIGGER_FILE));
    let prefixes = [
        format!(".{}.compile-", LIVE_BINARY_FILE),
        format!(".{}.compile-", FINAL_BINARY_FILE),
    ];
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if prefixes.iter().any(|prefix| name.starts_with(prefix)) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn recording_compile_workerd(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("workerd");
    let argv = dir.join("serve-argv");
    std::fs::write(
        &bin,
        format!(
            r#"#!/bin/sh
if [ "$1" = compile ]; then
  printf x
  exit 0
fi
printf '%s\n' "$@" > '{}'
exit 1
"#,
            argv.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

#[cfg(test)]
pub(crate) fn compiled_swap_files_for_test(dir: &Path, final_text: &str) -> PrewarmFiles {
    let files = PrewarmFiles::new(dir);
    of_securefs::atomic_write_ephemeral(&files.live_binary, b"TWIN", 0o600).unwrap();
    of_securefs::atomic_write_ephemeral(&files.final_binary, final_text.as_bytes(), 0o600).unwrap();
    std::fs::write(&files.final_text, final_text).unwrap();
    write_initial_trigger(&files).unwrap();
    files
}

/// Compile the artifacts one launch spec needs and record the elapsed
/// admission-plus-compile time. Secrets stay out of the compiler: only
/// the spec's non-secret base environment is passed through.
pub async fn compile_for_launch(
    spec: &TenantLaunchSpec,
    files: &PrewarmFiles,
) -> Result<(), String> {
    let started = Instant::now();
    let compiled = compile_configs(
        &spec.binary,
        files,
        spec.do_storage.is_some(),
        spec.isolation,
        &spec.base_env,
        spec.limits.rlimits,
    )
    .await;
    crate::metrics::registry().observe(
        "of_host_prewarm_compile_seconds",
        &[("tenant", &spec.tenant_id)],
        started.elapsed().as_secs_f64(),
    );
    compiled
}

/// Compile the twin config and, when `final_needed`, the final config.
/// The two children run sequentially under one process-wide admission
/// slot: compile time is off the request-hold path, and bounding peak
/// memory matters more than parallelism here.
pub async fn compile_configs(
    binary: &Path,
    files: &PrewarmFiles,
    final_needed: bool,
    isolation: Option<TenantIsolation>,
    base_env: &BTreeMap<String, String>,
    rlimits: ProcessRlimits,
) -> Result<(), String> {
    tokio::time::timeout(COMPILE_TOTAL_TIMEOUT, async {
        let _slot = compile_slots()
            .acquire()
            .await
            .map_err(|_| "compile admission closed".to_string())?;
        compile_one(
            binary,
            &files.live_text,
            &files.live_binary,
            isolation,
            base_env,
            rlimits,
        )
        .await?;
        if final_needed {
            compile_one(
                binary,
                &files.final_text,
                &files.final_binary,
                isolation,
                base_env,
                rlimits,
            )
            .await?;
        }
        Ok(())
    })
    .await
    .map_err(|_| "compile timeout".to_string())?
}

static TMP_COMPILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Run `workerd compile --config-only <input>` with stdout redirected
/// to a private temporary file, then atomically install the complete
/// artifact. Diagnostics are deliberately not retained: the config was
/// already load-checked, and compiler output can quote tenant-controlled
/// source text. The stable failure reason plus the launch failure
/// surface is enough to attribute the episode.
async fn compile_one(
    binary: &Path,
    input: &Path,
    output: &Path,
    isolation: Option<TenantIsolation>,
    base_env: &BTreeMap<String, String>,
    rlimits: ProcessRlimits,
) -> Result<(), String> {
    of_config::isolation::ensure_can_apply(isolation).map_err(str::to_string)?;
    let dir = output
        .parent()
        .ok_or_else(|| "compile output has no parent".to_string())?;
    let file_name = output
        .file_name()
        .ok_or_else(|| "compile output has no file name".to_string())?;
    let seq = TMP_COMPILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".{}.compile-{}-{seq}",
        file_name.to_string_lossy(),
        std::process::id()
    ));

    let result = compile_to_temp(binary, input, &tmp, isolation, base_env, rlimits).await;
    if let Err(error) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    let empty = std::fs::metadata(&tmp)
        .map(|m| m.len() == 0)
        .unwrap_or(true);
    if empty {
        let _ = std::fs::remove_file(&tmp);
        return Err("compiler produced an empty config".to_string());
    }
    if let Err(e) = std::fs::rename(&tmp, output) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("compile output rename: {e}"));
    }
    crate::assemble::chown_isolated(output, isolation)
        .map_err(|e| format!("compile output chown: {e}"))?;
    Ok(())
}

async fn compile_to_temp(
    binary: &Path,
    input: &Path,
    tmp: &Path,
    isolation: Option<TenantIsolation>,
    base_env: &BTreeMap<String, String>,
    rlimits: ProcessRlimits,
) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::process::Stdio;

    let out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)
        .map_err(|e| format!("compile output create: {e}"))?;

    let mut std_cmd = std::process::Command::new(binary);
    std_cmd.arg("compile").arg("--config-only").arg(input);
    std_cmd.stdin(Stdio::null());
    std_cmd.stdout(Stdio::from(out));
    std_cmd.stderr(Stdio::null());
    of_config::isolation::apply_with_rlimits(
        &mut std_cmd,
        isolation,
        base_env
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
        rlimits,
    );
    let mut cmd = tokio::process::Command::from(std_cmd);
    cmd.process_group(0);
    cmd.kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| format!("compiler spawn: {e}"))?;
    let status = match tokio::time::timeout(COMPILE_CHILD_TIMEOUT, child.wait()).await {
        Ok(status) => status.map_err(|e| format!("compiler wait: {e}"))?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err("compiler timeout".to_string());
        }
    };
    if !status.success() {
        return Err(format!("compiler exited with {status}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("of-prewarm-test-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn activation_renames_final_before_triggering() {
        let dir = tmpdir("activate");
        let files = PrewarmFiles::new(&dir);
        std::fs::write(&files.live_binary, b"twin").unwrap();
        std::fs::write(&files.final_binary, b"final").unwrap();
        write_initial_trigger(&files).unwrap();

        activate_compiled_config(&files).unwrap();

        assert_eq!(std::fs::read(&files.live_binary).unwrap(), b"final");
        assert!(!files.final_binary.exists());
        let trigger = std::fs::read_to_string(&files.reload_trigger).unwrap();
        assert!(trigger.contains("generation 1"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&files.reload_trigger)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn activation_fails_closed_when_final_artifact_is_missing() {
        let dir = tmpdir("missing-final");
        let files = PrewarmFiles::new(&dir);
        std::fs::write(&files.live_binary, b"twin").unwrap();
        write_initial_trigger(&files).unwrap();

        assert!(activate_compiled_config(&files).is_err());
        assert_eq!(std::fs::read(&files.live_binary).unwrap(), b"twin");
        assert!(
            std::fs::read_to_string(&files.reload_trigger)
                .unwrap()
                .contains("generation 0"),
            "a failed rename must not trigger a reload"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn compile_installs_complete_stdout_without_secret_env() {
        let dir = tmpdir("compile");
        let files = PrewarmFiles::new(&dir);
        let input = dir.join("input.capnp");
        std::fs::write(&input, b"ignored").unwrap();
        let compiler = dir.join("compiler");
        std::fs::write(&compiler, "#!/bin/sh\nprintf 'compiled-bytes'\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&compiler, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut base_env = BTreeMap::new();
        base_env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());

        // The compiler contract needs no secret env; only `base_env`
        // reaches the child.
        compile_one(
            &compiler,
            &input,
            &files.live_binary,
            None,
            &base_env,
            ProcessRlimits::INHERITED,
        )
        .await
        .expect("compile succeeds");

        assert_eq!(
            std::fs::read(&files.live_binary).unwrap(),
            b"compiled-bytes"
        );
        assert_eq!(
            std::fs::metadata(&files.live_binary)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let leftovers = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".compile-"))
            .count();
        assert_eq!(leftovers, 0, "compile temp files must not survive");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn compile_failure_leaves_no_partial_output() {
        let dir = tmpdir("compile-fails");
        let files = PrewarmFiles::new(&dir);
        let input = dir.join("input.capnp");
        std::fs::write(&input, b"ignored").unwrap();
        let compiler = dir.join("compiler");
        std::fs::write(&compiler, "#!/bin/sh\nprintf 'partial'\nexit 7\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&compiler, std::fs::Permissions::from_mode(0o755)).unwrap();

        let err = compile_one(
            &compiler,
            &input,
            &files.live_binary,
            None,
            &BTreeMap::new(),
            ProcessRlimits::INHERITED,
        )
        .await
        .expect_err("non-zero compile must fail");

        assert!(err.contains("exited"), "{err}");
        assert!(!files.live_binary.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
