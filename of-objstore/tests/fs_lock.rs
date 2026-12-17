//! FsStore lock acquisition and delete synchronization regression tests.

use of_objstore::{FsStore, ObjectStore, StoreError};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn block<T: Send>(f: impl std::future::Future<Output = T> + Send) -> T {
    of_objstore::block_on_store(async move { Ok::<T, ()>(f.await) }).unwrap()
}

const LOCK_ENV: &str = "OF_OBJSTORE_TEST_FLOCK_LOCK";
const READY_ENV: &str = "OF_OBJSTORE_TEST_FLOCK_READY";
const STOP_ENV: &str = "OF_OBJSTORE_TEST_FLOCK_STOP";

/// Child-process helper: hold an exclusive flock on the path named by the
/// environment until the stop file appears. flock within one process does not
/// exclude on every supported platform, so the contended-lock test needs a
/// real second process.
#[test]
#[ignore]
fn flock_helper_process() {
    let Ok(lock) = std::env::var(LOCK_ENV).map(PathBuf::from) else {
        return;
    };
    let ready = std::env::var(READY_ENV).map(PathBuf::from).unwrap();
    let stop = std::env::var(STOP_ENV).map(PathBuf::from).unwrap();
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .open(&lock)
        .unwrap();
    use std::os::unix::io::AsRawFd;
    // SAFETY: flock(2) only requires a live fd open on the lock file, and
    // `file` outlives the locked section of this helper.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    assert_eq!(rc, 0, "helper flock: {}", std::io::Error::last_os_error());
    std::fs::write(&ready, b"ready").unwrap();
    for _ in 0..300 {
        if stop.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct FlockHolder {
    child: Child,
}

impl FlockHolder {
    fn wait_ready(&mut self, ready: &Path) {
        for _ in 0..250 {
            if ready.exists() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("flock helper exited before locking: {status}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("flock helper did not signal readiness");
    }
}

impl Drop for FlockHolder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_flock_holder(dir: &Path, lock: &Path) -> FlockHolder {
    let ready = dir.join("flock-ready");
    let stop = dir.join("flock-stop");
    let exe = std::env::current_exe().unwrap();
    let child = Command::new(exe)
        .arg("--exact")
        .arg("--ignored")
        .arg("flock_helper_process")
        .env(LOCK_ENV, lock)
        .env(READY_ENV, &ready)
        .env(STOP_ENV, &stop)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut holder = FlockHolder { child };
    holder.wait_ready(&ready);
    holder
}

fn assert_lock_timeout(err: StoreError) {
    match err {
        StoreError::Unavailable { retryable, reason } => {
            assert!(retryable, "lock contention must be retryable: {reason}");
            assert!(reason.contains("flock timeout"), "reason: {reason}");
        }
        other => panic!("expected retryable lock timeout, got {other:?}"),
    }
}

/// A peer process stopped while holding the key lock must not wedge put or
/// delete forever. Delete in particular must contend for the same lock instead
/// of bypassing it and unlinking the object underneath the peer.
#[test]
fn contended_lock_times_out_and_delete_respects_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = FsStore::new(dir.path().to_path_buf()).unwrap();
    block(store.put("victim", b"old")).unwrap();
    let lock = dir.path().join("victim.lock");
    let holder = spawn_flock_holder(dir.path(), &lock);

    let started = Instant::now();
    let err = block(store.put("victim", b"new")).unwrap_err();
    assert_lock_timeout(err);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "put lock acquisition is not bounded: {:?}",
        started.elapsed()
    );

    let started = Instant::now();
    let err = block(store.delete("victim")).unwrap_err();
    assert_lock_timeout(err);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "delete lock acquisition is not bounded: {:?}",
        started.elapsed()
    );
    assert_eq!(
        std::fs::read(dir.path().join("victim")).unwrap(),
        b"old",
        "delete must not bypass the contended lock"
    );

    drop(holder);
    block(store.delete("victim")).unwrap();
    assert!(block(store.get("victim")).unwrap().is_none());
}

/// A missing object remains an idempotent delete success, including when its
/// parent directory does not exist before the lock artifact is created.
#[test]
fn delete_missing_object_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let store = FsStore::new(dir.path().to_path_buf()).unwrap();
    block(store.delete("missing/object")).unwrap();
    assert!(block(store.get("missing/object")).unwrap().is_none());
}
