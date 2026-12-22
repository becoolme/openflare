//! Durable proof that a Durable Object writer closed its class dir cleanly.
//!
//! The proof is a one-shot launch credential: the first launch attempt that
//! sees it consumes it before restore, replay or workerd can mutate the dir.
//! A proof that cannot be consumed fails the launch closed, because leaving
//! it behind would make it indistinguishable from a proof written after a
//! later crash.

use crate::do_placement::PlacementScope;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CleanExitProof {
    pub v: u32,
    pub lease_epoch: u64,
    pub writer_epoch: u64,
}

pub fn sibling_clean_exit_file(scope: &PlacementScope) -> PathBuf {
    scope
        .class_dir
        .parent()
        .unwrap_or(&scope.class_dir)
        .join(format!(
            "{}{}",
            scope.class_key,
            crate::do_placement::CLEAN_EXIT_SUFFIX
        ))
}

/// Persist the clean-exit proof beside `class_dir` (atomic write + fsync).
/// Callers treat a failure as loss of the fast path only: absence of the
/// proof is always safe because the next launch falls back to the full scan.
pub fn mark_clean_exit(
    scope: &PlacementScope,
    lease_epoch: u64,
    writer_epoch: u64,
) -> std::io::Result<()> {
    let path = sibling_clean_exit_file(scope);
    let body = format!("{{\"v\":1,\"lease_epoch\":{lease_epoch},\"writer_epoch\":{writer_epoch}}}");
    of_securefs::atomic_write(&path, body.as_bytes(), 0o600)
}

/// Read and remove the proof. Even an unreadable or corrupt proof is
/// removed: it is valid for at most one launch attempt, and a launch that
/// cannot remove it must fail rather than risk leaving a stale credential
/// beside data that is about to be mutated.
pub fn consume_clean_exit(scope: &PlacementScope) -> std::io::Result<Option<CleanExitProof>> {
    let path = sibling_clean_exit_file(scope);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.is_file() {
        remove_consumed(&path)?;
        return Ok(None);
    }
    let raw = of_securefs::read_private_file_nofollow(&path, 4096).ok();
    remove_consumed(&path)?;
    Ok(raw
        .and_then(|body| serde_json::from_slice::<CleanExitProof>(&body).ok())
        .filter(|proof| proof.v == 1))
}

fn remove_consumed(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            // The removal must reach stable storage before the first write it
            // authorizes. Otherwise a power loss can resurrect the proof while
            // keeping part of the new writer's mutation.
            let parent = path.parent().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
            })?;
            std::fs::File::open(parent)?.sync_all()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Whether a consumed proof binds this local dir to the writer whose lease
/// the fresh acquire replaced (or whose live lease the same holder
/// reacquired). `local_epoch` is the provenance stamp beside the dir;
/// `writer_epoch` is the placement record's last real writer. A proof whose
/// own epochs disagree is rejected: a real writer claims its lease epoch
/// before opening the dir. Same-epoch reacquisition is safe because
/// placement epochs are monotone: no other writer can have intervened while
/// the old lease record still named this holder.
pub fn matches_restart(
    proof: CleanExitProof,
    acquired_epoch: u64,
    writer_epoch: u64,
    local_epoch: Option<u64>,
) -> bool {
    writer_epoch != 0
        && proof.lease_epoch == proof.writer_epoch
        && (proof.lease_epoch == acquired_epoch
            || acquired_epoch.checked_sub(1) == Some(proof.lease_epoch))
        && proof.writer_epoch == writer_epoch
        && local_epoch == Some(writer_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(dir: &std::path::Path) -> PlacementScope {
        PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: "c".repeat(64),
            class_dir: dir.join("w").join("c".repeat(64)),
        }
    }

    #[test]
    fn proof_roundtrips_and_is_consumed_once() {
        let dir = tempfile::tempdir().unwrap();
        let scope = scope(dir.path());
        std::fs::create_dir_all(scope.class_dir.parent().unwrap()).unwrap();
        mark_clean_exit(&scope, 7, 7).unwrap();
        assert_eq!(
            consume_clean_exit(&scope).unwrap(),
            Some(CleanExitProof {
                v: 1,
                lease_epoch: 7,
                writer_epoch: 7,
            })
        );
        assert_eq!(consume_clean_exit(&scope).unwrap(), None);
    }

    #[test]
    fn write_does_not_recreate_a_missing_worker_dir() {
        let dir = tempfile::tempdir().unwrap();
        let scope = scope(dir.path());
        assert!(mark_clean_exit(&scope, 7, 7).is_err());
        assert!(!scope.class_dir.parent().unwrap().exists());
    }

    #[test]
    fn corrupt_or_foreign_marker_is_removed_and_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let scope = scope(dir.path());
        let path = sibling_clean_exit_file(&scope);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(consume_clean_exit(&scope).unwrap(), None);
        assert!(!path.exists());
    }

    #[test]
    fn restart_match_requires_the_whole_lineage() {
        let proof = CleanExitProof {
            v: 1,
            lease_epoch: 7,
            writer_epoch: 7,
        };
        assert!(matches_restart(proof, 8, 7, Some(7)));
        assert!(matches_restart(proof, 7, 7, Some(7)));
        let inconsistent = CleanExitProof {
            v: 1,
            lease_epoch: 8,
            writer_epoch: 7,
        };
        assert!(
            !matches_restart(inconsistent, 8, 7, Some(7)),
            "a proof whose own epochs disagree is not evidence"
        );
        for (acquired, writer, local) in [
            (6, 7, Some(7)),
            (9, 7, Some(7)),
            (8, 6, Some(7)),
            (8, 7, Some(6)),
            (8, 7, None),
            (8, 0, Some(0)),
        ] {
            assert!(
                !matches_restart(proof, acquired, writer, local),
                "acquired={acquired} writer={writer} local={local:?}"
            );
        }
    }
}
