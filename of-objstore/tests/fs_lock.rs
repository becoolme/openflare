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
const WAITER_ROOT_ENV: &str = "OF_OBJSTORE_TEST_WAITER_ROOT";
const WAITER_READY_ENV: &str = "OF_OBJSTORE_TEST_WAITER_READY";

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

/// Child-process helper: signal readiness, then perform a store put on
/// `victim`. Used to prove a waiter on an unlinked lock inode retries against
/// the replacement lock file instead of entering the critical section.
#[test]
#[ignore]
fn stale_lock_waiter_helper() {
    let Ok(root) = std::env::var(WAITER_ROOT_ENV).map(PathBuf::from) else {
        return;
    };
    let ready = std::env::var(WAITER_READY_ENV).map(PathBuf::from).unwrap();
    let store = FsStore::new(root).unwrap();
    std::fs::write(&ready, b"ready").unwrap();
    block(store.put("victim", b"child")).unwrap();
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

    fn wait_success(&mut self) {
        let status = self.child.wait().unwrap();
        assert!(status.success(), "helper exited with {status}");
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
    assert!(
        lock.exists(),
        "a failed delete must not unlink a lock another process holds"
    );

    drop(holder);
    block(store.delete("victim")).unwrap();
    assert!(block(store.get("victim")).unwrap().is_none());
    assert!(!lock.exists(), "delete must remove the lock artifact");
}

/// A waiter that opened the old lock inode before a concurrent delete
/// unlinked it must verify the path after acquiring flock and retry against
/// the new lock file. Otherwise it would enter the critical section while
/// another process holds the replacement inode for the same key.
#[test]
fn delete_unlink_does_not_split_concurrent_waiter() {
    use std::os::unix::io::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("store");
    let store = FsStore::new(root.clone()).unwrap();
    block(store.put("victim", b"old")).unwrap();
    let lock = root.join("victim.lock");

    let old_lock = std::fs::OpenOptions::new().write(true).open(&lock).unwrap();
    // SAFETY: flock(2) only requires a live fd open on the lock file; old_lock
    // stays alive until the release below.
    let rc = unsafe { libc::flock(old_lock.as_raw_fd(), libc::LOCK_EX) };
    assert_eq!(rc, 0, "flock old: {}", std::io::Error::last_os_error());

    let ready = dir.path().join("waiter-ready");
    let exe = std::env::current_exe().unwrap();
    let child = Command::new(exe)
        .arg("--exact")
        .arg("--ignored")
        .arg("stale_lock_waiter_helper")
        .env(WAITER_ROOT_ENV, &root)
        .env(WAITER_READY_ENV, &ready)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut waiter = FlockHolder { child };
    waiter.wait_ready(&ready);
    // Give the waiter time to open the old lock inode and block in flock.
    std::thread::sleep(Duration::from_millis(500));

    // Simulate delete's unlink while holding the old lock, then a concurrent
    // recreate that locks a fresh lock inode at the same path.
    std::fs::remove_file(&lock).unwrap();
    let new_lock = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock)
        .unwrap();
    // SAFETY: flock(2) only requires a live fd open on the lock file; new_lock
    // stays alive until the release below.
    let rc = unsafe { libc::flock(new_lock.as_raw_fd(), libc::LOCK_EX) };
    assert_eq!(rc, 0, "flock new: {}", std::io::Error::last_os_error());

    // Releasing the old inode must not let the waiter proceed while the new
    // inode is exclusively locked.
    drop(old_lock);
    std::thread::sleep(Duration::from_millis(300));
    let body = block(store.get("victim")).unwrap().unwrap().body;
    assert_eq!(
        body, b"old",
        "waiter entered the critical section on a stale lock inode"
    );

    drop(new_lock);
    waiter.wait_success();
    let body = block(store.get("victim")).unwrap().unwrap().body;
    assert_eq!(body, b"child");
}

/// A missing object remains an idempotent delete success, including when its
/// parent directory does not exist before the lock artifact is created.
#[test]
fn delete_missing_object_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let store = FsStore::new(dir.path().to_path_buf()).unwrap();
    let stale_lock = dir.path().join("missing/object.lock");
    std::fs::create_dir_all(stale_lock.parent().unwrap()).unwrap();
    std::fs::write(&stale_lock, b"").unwrap();
    block(store.delete("missing/object")).unwrap();
    assert!(block(store.get("missing/object")).unwrap().is_none());
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "deleting a missing key must not leave lock files or empty dirs"
    );
    block(store.delete("missing/object")).unwrap();
    assert!(block(store.get("missing/object")).unwrap().is_none());
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "repeated missing-key delete must stay clean"
    );
}
