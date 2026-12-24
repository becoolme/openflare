//! `of durable-objects export` control-plane command implementation.
//!
//! The plane owns object identity resolution and the cell operation. This
//! module owns the client-side artifact contract: digest verification before
//! use, strict ZIP parsing, optional SQLite journal folding, and atomic
//! replacement semantics for the requested output file.

use super::args::{arg, num_flag};
use super::output::print_json;
use super::plane::plane_context;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const DEFAULT_EXPORT_TIMEOUT_MS: u64 = 10 * 60 * 1000;
const MAX_EXPORT_TIMEOUT_MS: u64 = 60 * 60 * 1000;
const OP_WAIT_MS: u64 = 30_000;

#[derive(Debug)]
struct ObjectSelector<'a> {
    object_name: Option<&'a str>,
    object_id: Option<&'a str>,
}

#[derive(Debug)]
struct ExportOpResult {
    artifact_op_id: String,
    sha256: String,
    bytes: u64,
    incomplete: bool,
    stop: Option<String>,
    snapshot_epoch: Option<u64>,
    snapshot_seq: Option<u64>,
    replayed_through_lsn: Option<u64>,
}

fn valid_object_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_object_name(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
}

fn selector<'a>(args: &'a [String]) -> Result<ObjectSelector<'a>, String> {
    let object_name = arg(args, "--name");
    let object_id = arg(args, "--id");
    match (object_name, object_id) {
        (Some(_), Some(_)) => {
            Err("durable-objects export accepts exactly one of --name or --id".into())
        }
        (None, None) => {
            Err("durable-objects export requires --name <objectName> or --id <objectId>".into())
        }
        (Some(name), None) => {
            if !valid_object_name(name) {
                return Err("--name must be 1-1024 characters without control characters".into());
            }
            Ok(ObjectSelector {
                object_name: Some(name),
                object_id: None,
            })
        }
        (None, Some(id)) => {
            if !valid_object_id(id) {
                return Err("--id must be a 64-character lowercase hex durable object id".into());
            }
            Ok(ObjectSelector {
                object_name: None,
                object_id: Some(id),
            })
        }
    }
}

fn request_body(selector: &ObjectSelector<'_>) -> serde_json::Value {
    let mut body = json!({});
    if let Some(name) = selector.object_name {
        body["name"] = json!(name);
    }
    if let Some(id) = selector.object_id {
        body["id"] = json!(id);
    }
    body
}

fn u64_field(value: &serde_json::Value, name: &str) -> Result<u64, String> {
    value
        .get(name)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| format!("export op result missing numeric {name}"))
}

fn parse_export_result(result: &serde_json::Value) -> Result<ExportOpResult, String> {
    let artifact_ref = result
        .get("artifactRef")
        .and_then(|v| v.as_object())
        .ok_or("export op result missing artifactRef")?;
    if artifact_ref.get("kind").and_then(|v| v.as_str())
        != Some(snapshot_protocol::do_export::PLANE_TRANSFER_ARTIFACT_KIND)
    {
        return Err("export op result returned an unknown artifact kind".into());
    }
    let artifact_op_id = artifact_ref
        .get("opId")
        .and_then(|v| v.as_str())
        .ok_or("export op result artifactRef missing opId")?
        .to_string();
    let sha256 = result
        .get("sha256")
        .and_then(|v| v.as_str())
        .ok_or("export op result missing sha256")?
        .to_string();
    if !valid_object_id(&sha256) {
        return Err("export op result returned invalid sha256".into());
    }
    let incomplete = result
        .get("incomplete")
        .and_then(|v| v.as_bool())
        .ok_or("export op result missing boolean incomplete")?;
    let stop = result
        .get("stop")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != "none")
        .map(|s| s.chars().take(128).collect());
    let snapshot = result.get("snapshot");
    let snapshot_epoch = snapshot
        .and_then(|v| v.get("epoch"))
        .and_then(|v| v.as_u64());
    let snapshot_seq = snapshot.and_then(|v| v.get("seq")).and_then(|v| v.as_u64());
    let replayed_through_lsn = result.get("replayedThroughLsn").and_then(|v| v.as_u64());
    Ok(ExportOpResult {
        artifact_op_id,
        sha256,
        bytes: u64_field(result, "bytes")?,
        incomplete,
        stop,
        snapshot_epoch,
        snapshot_seq,
        replayed_through_lsn,
    })
}

fn output_is_available(path: &Path, must_not_exist: bool) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("--output must not be empty".into());
    }
    if must_not_exist && std::fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "output file {} already exists; choose another output path or name it explicitly with --output",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err(format!(
                "output directory {} does not exist",
                parent.display()
            ));
        }
    }
    Ok(())
}

fn write_bytes_sync(path: &Path, bytes: &[u8], create_new: bool) -> Result<(), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    if create_new {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync {}: {e}", path.display()))
}

fn sync_output_parent(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| format!("sync output directory {}: {e}", parent.display()))
}

struct TempOutput {
    path: PathBuf,
    final_path: PathBuf,
}

impl TempOutput {
    fn create(final_path: &Path) -> Result<Self, String> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let file_name = final_path
            .file_name()
            .ok_or_else(|| "--output must name a file".to_string())?
            .to_string_lossy();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_name = format!(
            ".{file_name}.of-export-{}-{nanos}-{seq}.tmp",
            std::process::id()
        );
        let path = final_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&path)
            .map_err(|e| format!("create temporary export file {}: {e}", path.display()))?;
        Ok(Self {
            path,
            final_path: final_path.to_path_buf(),
        })
    }

    fn finish(self, must_not_exist: bool) -> Result<(), String> {
        if must_not_exist {
            // A hard-link creation is the portable no-replace commit point
            // available in std: it fails if the destination appeared after
            // the preflight check. Drop then unlinks only the temporary
            // name, leaving the same complete inode at the final path.
            std::fs::hard_link(&self.path, &self.final_path).map_err(|e| {
                format!(
                    "move export into {} without replacing an existing file: {e}",
                    self.final_path.display()
                )
            })?;
            // The hard-link commit has already succeeded. Losing the
            // temporary unlink race must not misreport a committed output as
            // failed; Drop retries the same cleanup.
            let _ = std::fs::remove_file(&self.path);
        } else {
            std::fs::rename(&self.path, &self.final_path)
                .map_err(|e| format!("move export into {}: {e}", self.final_path.display()))?;
        }
        sync_output_parent(&self.final_path)
    }
}

impl Drop for TempOutput {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn entry<'a>(
    entries: &[snapshot_protocol::do_export_zip::ZipEntry<'a>],
    name: &str,
) -> Result<&'a [u8], String> {
    entries
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.data)
        .ok_or_else(|| format!("export artifact missing {name}"))
}

/// Write one digest-verified export artifact as a SQLite database. The
/// temporary file stays in the destination directory so the final rename is
/// atomic on the same filesystem. Every failure removes the temporary file
/// and never leaves a partial database at the requested path.
fn materialize_export(
    artifact: &[u8],
    out: &Path,
    expected_incomplete: bool,
    must_not_exist: bool,
) -> Result<u64, String> {
    let entries = snapshot_protocol::do_export_zip::read_zip(artifact)
        .map_err(|e| format!("export artifact zip: {e}"))?;
    for zip_entry in &entries {
        if !matches!(
            zip_entry.name,
            "main.sqlite" | "main.sqlite-wal" | "INCOMPLETE.txt"
        ) {
            return Err(format!(
                "export artifact has unexpected entry {}",
                zip_entry.name
            ));
        }
    }
    let main = entry(&entries, "main.sqlite")?;
    if main.is_empty() {
        return Err("export artifact main database is empty".into());
    }
    let wal = entries
        .iter()
        .find(|zip_entry| zip_entry.name == "main.sqlite-wal")
        .map(|zip_entry| zip_entry.data);
    let has_marker = entries
        .iter()
        .any(|zip_entry| zip_entry.name == "INCOMPLETE.txt");
    if has_marker != expected_incomplete {
        return Err("export artifact incompleteness marker mismatch".into());
    }
    output_is_available(out, must_not_exist)?;
    let temp = TempOutput::create(out)?;
    let wal_path = PathBuf::from(format!("{}-wal", temp.path.display()));
    let shm_path = PathBuf::from(format!("{}-shm", temp.path.display()));
    let write_result = (|| {
        write_bytes_sync(&temp.path, main, false)?;
        if let Some(wal) = wal {
            write_bytes_sync(&wal_path, wal, true)?;
            let folded = of_sql::wal::fold_journal_into_single_file(&temp.path)
                .map_err(|e| format!("export sqlite journal fold: {e}"))?;
            let _ = std::fs::remove_file(&wal_path);
            let _ = std::fs::remove_file(&shm_path);
            if !folded {
                return Err("export sqlite WAL would not checkpoint".into());
            }
        }
        if std::fs::metadata(&temp.path)
            .map_err(|e| format!("stat temporary export file: {e}"))?
            .len()
            == 0
        {
            return Err("export artifact produced an empty database".into());
        }
        if !of_sql::wal::integrity_ok(&temp.path)
            .map_err(|e| format!("export sqlite integrity check: {e}"))?
        {
            return Err("export sqlite integrity_check failed".into());
        }
        Ok::<_, String>(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&shm_path);
    }
    write_result?;
    let bytes = std::fs::metadata(&temp.path)
        .map_err(|e| format!("stat temporary export file: {e}"))?
        .len();
    temp.finish(must_not_exist)?;
    Ok(bytes)
}

fn start_export_spinner(
    enabled: bool,
) -> Option<(
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
)> {
    if !enabled {
        return None;
    }
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let frames = ["|", "/", "-", "\\"];
        let mut frame = 0usize;
        loop {
            {
                let mut err = std::io::stderr().lock();
                let _ = write!(err, "\rexporting durable object {}", frames[frame]);
                let _ = err.flush();
            }
            frame = (frame + 1) % frames.len();
            if tokio::time::timeout(Duration::from_millis(120), &mut stopped)
                .await
                .is_ok()
            {
                break;
            }
        }
    });
    Some((stop, task))
}

async fn stop_export_spinner(
    spinner: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    )>,
) {
    if let Some((stop, task)) = spinner {
        let _ = stop.send(());
        let _ = task.await;
        let mut err = std::io::stderr().lock();
        let _ = write!(err, "\r                            \r");
        let _ = err.flush();
    }
}

async fn wait_export_op(
    client: &crate::plane::PlaneClient,
    cell: &str,
    op_id: &str,
    timeout_ms: u64,
) -> Result<serde_json::Value, String> {
    let op_seg = crate::plane::id_segment(op_id)?;
    let started = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    loop {
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Err(format!(
                "durable object export op {op_id} did not complete within {timeout_ms}ms; it may still complete later"
            ));
        }
        let wait_ms = OP_WAIT_MS.min((timeout - elapsed).as_millis().max(1) as u64);
        let found = client
            .get(&format!(
                "/api/v1/cells/{cell}/ops/{op_seg}?waitMs={wait_ms}"
            ))
            .await?;
        let op = found
            .get("op")
            .ok_or("plane op response has no op object")?;
        let status = op
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");
        match status {
            "DONE" => return Ok(op.get("result").cloned().unwrap_or(serde_json::Value::Null)),
            "FAILED" | "EXPIRED" => {
                let detail = op
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("no error detail");
                return Err(format!(
                    "durable object export op {op_id} {status}: {}",
                    crate::terminal_text::sanitize_terminal_text(detail)
                ));
            }
            "PENDING" | "RUNNING" => {}
            other => {
                return Err(format!(
                    "durable object export op {op_id} returned unknown status {other}"
                ));
            }
        }
    }
}

async fn class_unique_key(
    client: &crate::plane::PlaneClient,
    classes_path: &str,
    class_name: &str,
) -> Result<String, String> {
    let value = client.get(classes_path).await?;
    let rows = value
        .get("classes")
        .and_then(|v| v.as_array())
        .ok_or("plane durable-object-classes response has no classes list")?;
    for row in rows {
        if row.get("className").and_then(|v| v.as_str()) != Some(class_name) {
            continue;
        }
        if row.get("enableSql").and_then(|v| v.as_bool()) != Some(true) {
            return Err("durable object export supports only SQLite-backed classes".into());
        }
        let key = row
            .get("uniqueKey")
            .and_then(|v| v.as_str())
            .ok_or("plane class row has no uniqueKey")?;
        if !valid_object_id(key) {
            return Err("plane class row returned an invalid uniqueKey".into());
        }
        return Ok(key.to_string());
    }
    Err(format!("durable object class '{class_name}' not found"))
}

fn default_output_name(selector: &ObjectSelector<'_>) -> String {
    let raw = selector
        .object_name
        .or(selector.object_id)
        .expect("selector");
    let stem: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    format!("{stem}.sqlite")
}

pub async fn cmd_durable_objects_export(args: &[String]) -> Result<(), String> {
    let (client, cell, team) = plane_context(args).await?;
    durable_objects_export_with_client(&client, &cell, &team, args).await
}

async fn durable_objects_export_with_client(
    client: &crate::plane::PlaneClient,
    cell: &str,
    team: &str,
    args: &[String],
) -> Result<(), String> {
    let selector = selector(args)?;
    let dry_run = args.iter().any(|arg| arg == "--dry-run");
    let json_mode = super::output::json_mode(args);
    let timeout_ms = num_flag::<u64>(args, "--timeout-ms")?.unwrap_or(DEFAULT_EXPORT_TIMEOUT_MS);
    if timeout_ms == 0 || timeout_ms > MAX_EXPORT_TIMEOUT_MS {
        return Err(format!(
            "--timeout-ms must be in [1,{MAX_EXPORT_TIMEOUT_MS}]"
        ));
    }
    let class_name =
        arg(args, "--class").ok_or("durable-objects export requires --class <class>")?;
    crate::cli::durable_objects::valid_plane_do_class_name(class_name)?;
    let explicit_output = arg(args, "--output");
    let output_text = explicit_output
        .map(str::to_string)
        .unwrap_or_else(|| default_output_name(&selector));
    let out_path = PathBuf::from(&output_text);
    let output_must_not_exist = explicit_output.is_none();
    if !dry_run {
        output_is_available(&out_path, output_must_not_exist)?;
    }
    let worker = arg(args, "--worker").ok_or("durable-objects export requires --worker <name>")?;
    crate::plane::valid_plane_id("worker name", worker)?;
    let worker_segment = crate::plane::id_segment(worker)?;
    let class_segment = crate::plane::id_segment(class_name)?;
    let classes_path = format!(
        "/api/v1/cells/{cell}/teams/{team}/workers/{worker_segment}/durable-object-classes"
    );
    let export_path = format!(
        "/api/v1/cells/{cell}/teams/{team}/workers/{worker_segment}/durable-objects/{class_segment}/exports"
    );
    let body = request_body(&selector);

    if dry_run {
        let unique_key = class_unique_key(client, &classes_path, class_name).await?;
        let stem = if let Some(id) = selector.object_id {
            snapshot_protocol::durable_object_id::validate_durable_object_id(&unique_key, id)
                .map_err(|_| "--id is not valid for this class namespace".to_string())?;
            id.to_string()
        } else {
            snapshot_protocol::durable_object_id::durable_object_id_from_name(
                &unique_key,
                selector.object_name.expect("name selector"),
            )
        };
        print_json(&json!({
            "dryRun": true,
            "request": {
                "method": "POST",
                "path": export_path,
                "body": body,
            },
            "resolved": {
                "cellId": cell,
                "teamId": team,
                "worker": worker,
                "className": class_name,
                "uniqueKey": unique_key,
                "objectName": selector.object_name,
                "objectId": selector.object_id,
                "stem": stem,
                "point": "latest",
            }
        }));
        return Ok(());
    }

    let submitted = client.post(&export_path, body).await?;
    let op_id = submitted
        .get("opId")
        .and_then(|v| v.as_str())
        .ok_or("plane export response has no opId")?;
    let spinner = start_export_spinner(!json_mode && std::io::stderr().is_terminal());
    let result = wait_export_op(client, cell, op_id, timeout_ms).await;
    stop_export_spinner(spinner).await;
    let result = result?;
    let export = parse_export_result(&result)?;
    if export.artifact_op_id != op_id {
        return Err("export op result artifactRef does not match the submitted op".into());
    }
    let artifact_op_segment = crate::plane::id_segment(&export.artifact_op_id)?;
    let download = client
        .post(
            &format!("{export_path}/{artifact_op_segment}/download-url"),
            serde_json::json!({}),
        )
        .await?;
    let download_path = download
        .get("path")
        .or_else(|| download.get("url"))
        .and_then(|v| v.as_str())
        .ok_or("export download-url response missing path")?;
    let artifact = client.get_signed_bytes(download_path).await?;
    if artifact.len() as u64 != export.bytes
        || hex::encode(Sha256::digest(&artifact)) != export.sha256
    {
        return Err("downloaded export artifact digest/byte mismatch".into());
    }
    let output_bytes = materialize_export(
        &artifact,
        &out_path,
        export.incomplete,
        output_must_not_exist,
    )?;
    let summary = json!({
        "file": out_path.display().to_string(),
        "bytes": output_bytes,
        "artifactBytes": export.bytes,
        "artifactSha256": export.sha256,
        "incomplete": export.incomplete,
        "stop": export.stop,
        "snapshot": {
            "epoch": export.snapshot_epoch,
            "seq": export.snapshot_seq,
        },
        "replayedThroughLsn": export.replayed_through_lsn,
    });
    if json_mode {
        print_json(&summary);
    } else {
        println!("exported {} ({} bytes)", out_path.display(), output_bytes);
    }
    if export.incomplete {
        eprintln!(
            "warning: export is incomplete ({})",
            crate::terminal_text::sanitize_terminal_text(
                export.stop.as_deref().unwrap_or("unknown stop")
            )
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| part.to_string()).collect()
    }

    #[test]
    fn selector_requires_exactly_one_identity() {
        for args in [
            argv(&["export", "Counter"]),
            argv(&[
                "export",
                "Counter",
                "--name",
                "lobby",
                "--id",
                &"a".repeat(64),
            ]),
        ] {
            assert!(selector(&args).is_err());
        }
        assert!(selector(&argv(&["export", "Counter", "--name", "lobby"]))
            .unwrap()
            .object_name
            .is_some());
        assert!(
            selector(&argv(&["export", "Counter", "--id", &"a".repeat(64)]))
                .unwrap()
                .object_id
                .is_some()
        );
        assert!(selector(&argv(&["export", "Counter", "--id", &"A".repeat(64)])).is_err());
    }

    #[test]
    fn result_validation_rejects_bad_digest_shape() {
        let err = parse_export_result(&json!({
            "artifactRef": {"kind": snapshot_protocol::do_export::PLANE_TRANSFER_ARTIFACT_KIND, "opId": "op"},
            "sha256": "not-hex",
            "bytes": 1,
            "incomplete": false,
        }))
        .unwrap_err();
        assert!(err.contains("invalid sha256"), "{err}");
    }

    fn user_version_db(path: &Path, version: u32) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.pragma_update(None, "user_version", version).unwrap();
        conn.close().unwrap();
    }

    fn write_test_artifact(dir: &Path, entries: &[(String, PathBuf)]) -> (Vec<u8>, u64) {
        let path = dir.join("artifact.zip");
        let outcome = snapshot_protocol::do_export_zip::write_zip(entries, &path).unwrap();
        (std::fs::read(&path).unwrap(), outcome.bytes)
    }

    #[test]
    fn materialize_export_writes_the_final_database() {
        let dir = Path::new("target/tmp-do-export-cli-materialize");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let final_db = dir.join("final.sqlite");
        user_version_db(&final_db, 22);
        let (artifact, _) =
            write_test_artifact(dir, &[("main.sqlite".to_string(), final_db.clone())]);
        let out = dir.join("out.sqlite");
        let bytes = materialize_export(&artifact, &out, false, true).unwrap();
        assert_eq!(bytes, std::fs::metadata(&final_db).unwrap().len());
        assert_eq!(
            std::fs::read(&out).unwrap(),
            std::fs::read(&final_db).unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn materialize_export_folds_an_optional_sqlite_wal_sidecar() {
        let dir = Path::new("target/tmp-do-export-cli-materialize-wal");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let source = dir.join("source.sqlite");
        let baseline = dir.join("baseline.sqlite");
        let sidecar = dir.join("sidecar-wal");
        {
            let conn = rusqlite::Connection::open(&source).unwrap();
            conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0")
                .unwrap();
            conn.pragma_update(None, "user_version", 11).unwrap();
            std::fs::copy(&source, &baseline).unwrap();
            conn.pragma_update(None, "user_version", 22).unwrap();
            let source_wal = dir.join("source.sqlite-wal");
            assert!(source_wal.exists(), "test setup must produce a WAL");
            std::fs::copy(&source_wal, &sidecar).unwrap();
        }
        let (artifact, _) = write_test_artifact(
            dir,
            &[
                ("main.sqlite".to_string(), baseline),
                ("main.sqlite-wal".to_string(), sidecar),
            ],
        );
        let out = dir.join("out.sqlite");
        materialize_export(&artifact, &out, false, true).unwrap();
        let conn = rusqlite::Connection::open(&out).unwrap();
        let version: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 22);
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "delete");
        drop(conn);
        assert!(!Path::new(&format!("{}-wal", out.display())).exists());
    }

    #[test]
    fn materialize_export_enforces_the_incomplete_marker_contract() {
        let dir = Path::new("target/tmp-do-export-cli-marker");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let main = dir.join("main.sqlite");
        user_version_db(&main, 11);
        let (without_marker, _) =
            write_test_artifact(dir, &[("main.sqlite".to_string(), main.clone())]);
        let out = dir.join("out.sqlite");
        let err = materialize_export(&without_marker, &out, true, true).unwrap_err();
        assert!(err.contains("incompleteness marker"), "{err}");
        assert!(!out.exists());

        let marker_file = dir.join("INCOMPLETE.txt");
        std::fs::write(&marker_file, b"chain corrupt\n").unwrap();
        let (with_marker, _) = write_test_artifact(
            dir,
            &[
                ("main.sqlite".to_string(), main),
                ("INCOMPLETE.txt".to_string(), marker_file),
            ],
        );
        let err = materialize_export(&with_marker, &out, false, true).unwrap_err();
        assert!(err.contains("incompleteness marker"), "{err}");
        assert!(!out.exists());
        materialize_export(&with_marker, &out, true, true).unwrap();
        assert!(out.exists());
    }

    #[test]
    fn materialize_export_never_overwrites_the_requested_output() {
        let dir = Path::new("target/tmp-do-export-cli-no-overwrite");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let main = dir.join("main.sqlite");
        user_version_db(&main, 11);
        let (artifact, _) = write_test_artifact(dir, &[("main.sqlite".to_string(), main.clone())]);
        let out = dir.join("out.sqlite");
        std::fs::write(&out, b"keep me").unwrap();
        let err = materialize_export(&artifact, &out, false, true).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&out).unwrap(), b"keep me");
        materialize_export(&artifact, &out, false, false).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), std::fs::read(&main).unwrap());
    }

    #[test]
    fn materialize_export_rejects_unknown_zip_entries() {
        let dir = Path::new("target/tmp-do-export-cli-unknown-entry");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let main = dir.join("main.sqlite");
        user_version_db(&main, 11);
        let extra = dir.join("extra");
        std::fs::write(&extra, b"x").unwrap();
        let (artifact, _) = write_test_artifact(
            dir,
            &[
                ("main.sqlite".to_string(), main),
                ("extra".to_string(), extra),
            ],
        );
        let out = dir.join("out.sqlite");
        let err = materialize_export(&artifact, &out, false, true).unwrap_err();
        assert!(err.contains("unexpected entry"), "{err}");
        assert!(!out.exists());
    }

    #[derive(Clone)]
    struct MockPlane {
        posts: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        signed_auth: std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>>,
        artifact: std::sync::Arc<Vec<u8>>,
        artifact_sha: String,
    }

    async fn mock_export_submit(
        axum::extract::State(mock): axum::extract::State<MockPlane>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::Json<serde_json::Value> {
        mock.posts.lock().unwrap().push(body);
        axum::Json(json!({"opId":"op-export-1"}))
    }

    async fn mock_op_lookup(
        axum::extract::State(mock): axum::extract::State<MockPlane>,
    ) -> axum::Json<serde_json::Value> {
        axum::Json(json!({
            "op": {
                "status": "DONE",
                "result": {
                    "artifactRef": {"kind": snapshot_protocol::do_export::PLANE_TRANSFER_ARTIFACT_KIND, "opId": "op-export-1"},
                    "sha256": mock.artifact_sha,
                    "bytes": mock.artifact.len() as u64,
                    "incomplete": false,
                    "snapshot": {"epoch": 7, "seq": 42},
                    "replayedThroughLsn": 2
                }
            }
        }))
    }

    async fn mock_download_url() -> axum::Json<serde_json::Value> {
        axum::Json(json!({"path":"/api/signed/export"}))
    }

    async fn mock_signed_download(
        axum::extract::State(mock): axum::extract::State<MockPlane>,
        headers: axum::http::HeaderMap,
    ) -> Vec<u8> {
        let auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        mock.signed_auth.lock().unwrap().push(auth);
        (*mock.artifact).clone()
    }

    #[tokio::test]
    async fn export_command_downloads_verifies_and_materializes_through_the_plane() {
        let dir = Path::new("target/tmp-do-export-cli-plane-flow");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let second = dir.join("second.sqlite");
        user_version_db(&second, 22);
        let (artifact, _) =
            write_test_artifact(dir, &[("main.sqlite".to_string(), second.clone())]);
        let artifact_sha = hex::encode(Sha256::digest(&artifact));
        let mock = MockPlane {
            posts: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            signed_auth: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            artifact: std::sync::Arc::new(artifact),
            artifact_sha,
        };
        let app = axum::Router::new()
            .route(
                "/api/v1/cells/cell/teams/team/workers/worker/durable-objects/Counter/exports",
                axum::routing::post(mock_export_submit),
            )
            .route(
                "/api/v1/cells/cell/ops/op-export-1",
                axum::routing::get(mock_op_lookup),
            )
            .route(
                "/api/v1/cells/cell/teams/team/workers/worker/durable-objects/Counter/exports/op-export-1/download-url",
                axum::routing::post(mock_download_url),
            )
            .route(
                "/api/signed/export",
                axum::routing::get(mock_signed_download),
            )
            .with_state(mock.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = crate::plane::PlaneClient::new(&crate::plane::PlaneProfile {
            url: format!("http://{addr}"),
            token: "0123456789abcdef0123456789abcdef".into(),
            cell_id: Some("cell".into()),
            team_id: Some("team".into()),
        })
        .unwrap();
        let out = dir.join("exported.sqlite");
        let out_text = out.display().to_string();
        let object_id = "a".repeat(64);
        let args = argv(&[
            "export",
            "--worker",
            "worker",
            "--class",
            "Counter",
            "--id",
            &object_id,
            "--output",
            &out_text,
            "--timeout-ms",
            "1000",
        ]);
        durable_objects_export_with_client(&client, "cell", "team", &args)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&out).unwrap(),
            std::fs::read(&second).unwrap()
        );
        let posts = mock.posts.lock().unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0], json!({"id":object_id}));
        drop(posts);
        assert_eq!(mock.signed_auth.lock().unwrap().as_slice(), &[None]);
    }

    #[tokio::test]
    async fn export_command_discards_a_digest_mismatched_download() {
        let dir = Path::new("target/tmp-do-export-cli-digest-mismatch");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let second = dir.join("second.sqlite");
        user_version_db(&second, 22);
        let (artifact, _) =
            write_test_artifact(dir, &[("main.sqlite".to_string(), second.clone())]);
        let mock = MockPlane {
            posts: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            signed_auth: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            artifact: std::sync::Arc::new(artifact),
            // The op result claims a digest the download does not have:
            // the artifact must never reach the output path.
            artifact_sha: "0".repeat(64),
        };
        let app = axum::Router::new()
            .route(
                "/api/v1/cells/cell/teams/team/workers/worker/durable-objects/Counter/exports",
                axum::routing::post(mock_export_submit),
            )
            .route(
                "/api/v1/cells/cell/ops/op-export-1",
                axum::routing::get(mock_op_lookup),
            )
            .route(
                "/api/v1/cells/cell/teams/team/workers/worker/durable-objects/Counter/exports/op-export-1/download-url",
                axum::routing::post(mock_download_url),
            )
            .route(
                "/api/signed/export",
                axum::routing::get(mock_signed_download),
            )
            .with_state(mock.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = crate::plane::PlaneClient::new(&crate::plane::PlaneProfile {
            url: format!("http://{addr}"),
            token: "0123456789abcdef0123456789abcdef".into(),
            cell_id: Some("cell".into()),
            team_id: Some("team".into()),
        })
        .unwrap();
        let out = dir.join("exported.sqlite");
        let out_text = out.display().to_string();
        let args = argv(&[
            "export",
            "--worker",
            "worker",
            "--class",
            "Counter",
            "--id",
            &"a".repeat(64),
            "--output",
            &out_text,
            "--timeout-ms",
            "1000",
        ]);
        let err = durable_objects_export_with_client(&client, "cell", "team", &args)
            .await
            .unwrap_err();
        assert!(err.contains("digest"), "{err}");
        assert!(!out.exists(), "mismatched artifact must not be written");
        assert!(
            std::fs::read_dir(dir).unwrap().all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".of-export-")),
            "no temporary export file may survive the failure"
        );
    }
}
