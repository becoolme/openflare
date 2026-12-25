//! Optional source-file fingerprints carried by a snapshot manifest.
//!
//! A pre-deploy snapshot can reuse an older pin only when the class files are
//! byte-for-byte the files that existed when that pin was taken. The snapshot
//! itself stores a consistent backup image, which is physically different
//! from the live files, so these hashes describe the source files separately.
//! They are metadata for an optimization: a missing or mismatched mark only
//! forces a fresh snapshot.

use serde::{Deserialize, Serialize};

/// Size and content hash of one source file (or SQLite journal sidecar).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapSourceFileMark {
    pub size: u64,
    pub sha256: String,
}

/// Physical source state for one manifest file at snapshot time. `wal` and
/// `journal` cover the SQLite sidecars that hold committed or in-flight writes
/// but are not themselves part of the snapshot image. An absent or empty
/// sidecar is `None` in both cases so a clean close does not look like a write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapSourceMark {
    /// Path relative to the class dir, matching [`crate::do_snap::SnapFile::path`].
    pub path: String,
    pub file: SnapSourceFileMark,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal: Option<SnapSourceFileMark>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal: Option<SnapSourceFileMark>,
}
