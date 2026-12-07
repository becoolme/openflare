//! Read-only facts from the serving engine: committed workflow state and open
//! DO SQLite handles. Collection never invokes an actor or resumes a workflow.
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::Path};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkflowStateCounts {
    pub running: u64,
    pub waiting: u64,
    pub completed: u64,
    pub errored: u64,
}
impl WorkflowStateCounts {
    pub fn observe(&mut self, state: u8) {
        match state {
            1 => self.running += 1,
            7 => self.waiting += 1,
            5 => self.completed += 1,
            3 => self.errored += 1,
            _ => {}
        }
    }
}

/// Pinned workerd storage uses V8 ValueSerializer (wire version 15). Only
/// integer engine states 0..7 are admitted; drift/corruption is unknown, not 0.
pub fn decode_engine_state(bytes: &[u8]) -> Result<u8, String> {
    let value = match bytes {
        [0xff, 15, b'I', n] if n & 1 == 0 => (*n / 2) as f64,
        [0xff, 15, b'U', n] => *n as f64,
        [0xff, 15, b'N', tail @ ..] if tail.len() == 8 => {
            f64::from_le_bytes(tail.try_into().unwrap())
        }
        _ => return Err("unsupported workflow state encoding".into()),
    };
    if !value.is_finite() || value.fract() != 0.0 || !(0.0..=7.0).contains(&value) {
        return Err("invalid workflow state".into());
    }
    Ok(value as u8)
}

/// None means a tombstone/unstarted engine file. Metadata and state are read
/// in one SQLite snapshot, including committed WAL data.
pub fn workflow_state(path: &Path) -> Result<Option<u8>, String> {
    let mut conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| e.to_string())?;
    conn.busy_timeout(std::time::Duration::from_millis(100))
        .map_err(|e| e.to_string())?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let table: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='_cf_KV')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    if !table {
        return Ok(None);
    }
    let live: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM _cf_KV WHERE key='INSTANCE_METADATA')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    if !live {
        return Ok(None);
    }
    let raw: Option<Vec<u8>> = tx
        .query_row(
            "SELECT value FROM _cf_KV WHERE key='ENGINE_STATUS'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    raw.map(|v| decode_engine_state(&v))
        .transpose()
        .map(|s| Some(s.unwrap_or(0)))
}

/// Active = distinct instance stores open in the current serving workerd.
/// Other generations/classes and sidecars are excluded. Linux production only;
/// an unsupported or unreadable procfs stays unknown through Option.
pub fn active_instances(pid: u32, dir: &Path) -> Result<Option<u64>, String> {
    if pid == 0 {
        return Ok(Some(0));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        Ok(None)
    }
    #[cfg(target_os = "linux")]
    {
        let root = match std::fs::canonicalize(dir) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Some(0)),
            Err(e) => return Err(e.to_string()),
        };
        let entries = match std::fs::read_dir(format!("/proc/{pid}/fd")) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Some(0)),
            Err(e) => return Err(e.to_string()),
        };
        let mut ids = BTreeSet::new();
        for (i, e) in entries.enumerate() {
            if i >= 50_000 {
                return Err("engine fd scan limit".into());
            }
            let e = e.map_err(|e| e.to_string())?;
            let path = match std::fs::read_link(e.path()) {
                Ok(p) => p,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.to_string()),
            };
            if path.parent() != Some(root.as_path()) {
                continue;
            }
            if let Some(id) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".sqlite"))
            {
                if id.len() == 64
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    ids.insert(id.to_string());
                }
            }
        }
        Ok(Some(ids.len() as u64))
    }
}
