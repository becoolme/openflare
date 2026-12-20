#![cfg(target_os = "linux")]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn run_helper(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_of-container-exec-helper"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn run_helper_with_timeout(args: &[&str], timeout: Duration) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_of-container-exec-helper"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if started.elapsed() >= timeout {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!("helper did not finish within {timeout:?}: {output:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn read_file_returns_exact_bounded_bytes() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file.txt");
    std::fs::write(&file, b"abc\0def\n").unwrap();
    let output = run_helper(&["readFile", file.to_str().unwrap(), "16"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"abc\0def\n");
}

#[test]
fn fifo_read_file_is_rejected_without_blocking() {
    use std::ffi::CString;

    let root = tempfile::tempdir().unwrap();
    let fifo = root.path().join("fifo");
    let path = CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `path` is a valid NUL-terminated path for the call's duration.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);

    let output = run_helper_with_timeout(
        &["readFile", fifo.to_str().unwrap(), "16"],
        Duration::from_secs(5),
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "FIFO bytes escaped");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not a regular file"), "{stderr}");
}

#[test]
fn stable_allowed_symlink_still_reads() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file.txt");
    let link = root.path().join("link.txt");
    std::fs::write(&file, b"allowed\n").unwrap();
    symlink(&file, &link).unwrap();
    let output = run_helper(&["readFile", link.to_str().unwrap(), "16"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"allowed\n");
}

#[test]
fn symlink_into_proc_is_forbidden_after_opening() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let link = root.path().join("proc-version");
    symlink("/proc/version", &link).unwrap();
    let output = run_helper(&["readFile", link.to_str().unwrap(), "4096"]);
    assert_eq!(output.status.code(), Some(43), "{output:?}");
    assert!(output.stdout.is_empty(), "forbidden bytes escaped");
}

#[test]
fn continuous_symlink_swaps_never_return_the_forbidden_target() {
    use std::os::unix::fs::symlink;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let root = tempfile::tempdir().unwrap();
    let allowed = root.path().join("allowed.txt");
    let victim = root.path().join("racy");
    let staging_allowed = root.path().join("staging-allowed");
    let staging_forbidden = root.path().join("staging-forbidden");
    std::fs::write(&allowed, b"allowed\n").unwrap();
    symlink(&allowed, &victim).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let swapper = {
        let stop = stop.clone();
        let allowed = allowed.clone();
        let victim = victim.clone();
        let staging_allowed = staging_allowed.clone();
        let staging_forbidden = staging_forbidden.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let _ = std::fs::remove_file(&staging_allowed);
                if symlink(&allowed, &staging_allowed).is_ok() {
                    let _ = std::fs::rename(&staging_allowed, &victim);
                }
                let _ = std::fs::remove_file(&staging_forbidden);
                if symlink("/proc/version", &staging_forbidden).is_ok() {
                    let _ = std::fs::rename(&staging_forbidden, &victim);
                }
            }
        })
    };

    let mut successes = 0;
    let mut failures = 0;
    for _ in 0..100 {
        let output = run_helper(&["readFile", victim.to_str().unwrap(), "4096"]);
        assert!(
            !output
                .stdout
                .windows(b"Linux version".len())
                .any(|window| window == b"Linux version"),
            "forbidden /proc bytes escaped: {output:?}"
        );
        if output.status.success() {
            assert_eq!(output.stdout, b"allowed\n", "{output:?}");
            successes += 1;
        } else {
            failures += 1;
        }
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    assert!(successes > 0, "race test never opened the allowed target");
    assert!(failures > 0, "race test never sampled the forbidden target");
}

#[test]
fn continuous_directory_symlink_swaps_never_list_the_forbidden_target() {
    use std::os::unix::fs::symlink;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let root = tempfile::tempdir().unwrap();
    let allowed = root.path().join("allowed-dir");
    let victim = root.path().join("racydir");
    let staging_allowed = root.path().join("staging-allowed-dir");
    let staging_forbidden = root.path().join("staging-forbidden-dir");
    std::fs::create_dir(&allowed).unwrap();
    std::fs::write(allowed.join("public.txt"), b"public\n").unwrap();
    symlink(&allowed, &victim).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let swapper = {
        let stop = stop.clone();
        let allowed = allowed.clone();
        let victim = victim.clone();
        let staging_allowed = staging_allowed.clone();
        let staging_forbidden = staging_forbidden.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let _ = std::fs::remove_file(&staging_allowed);
                if symlink(&allowed, &staging_allowed).is_ok() {
                    let _ = std::fs::rename(&staging_allowed, &victim);
                }
                let _ = std::fs::remove_file(&staging_forbidden);
                if symlink("/proc", &staging_forbidden).is_ok() {
                    let _ = std::fs::rename(&staging_forbidden, &victim);
                }
            }
        })
    };

    let mut successes = 0;
    let mut failures = 0;
    for _ in 0..100 {
        let output = run_helper(&["listDirectory", victim.to_str().unwrap(), "8192"]);
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                !stdout.contains("cpuinfo"),
                "forbidden /proc entries escaped: {output:?}"
            );
            if stdout.contains("public.txt") {
                successes += 1;
            } else {
                // The kernel can read the target of a symlink whose inode is
                // being reclaimed as empty, which resolves to the directory
                // that holds the link. The helper validates and lists the
                // directory it opened, so that listing is allowed too.
                assert!(stdout.contains("racydir"), "{output:?}");
            }
        } else {
            assert_eq!(output.status.code(), Some(43), "{output:?}");
            assert!(output.stdout.is_empty(), "forbidden bytes escaped");
            failures += 1;
        }
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    assert!(successes > 0, "race test never listed the allowed target");
    assert!(failures > 0, "race test never sampled the forbidden target");
}

#[test]
fn list_directory_does_not_need_a_tenant_provided_ls_binary() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("file.txt"), b"x").unwrap();
    let output = run_helper(&["listDirectory", root.path().to_str().unwrap(), "8192"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("file.txt"), "{stdout}");
    assert!(stdout.contains("total "), "{stdout}");
}

#[test]
fn output_is_bounded_by_the_cap_argument() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file.txt");
    std::fs::write(&file, vec![b'x'; 1024]).unwrap();
    let output = run_helper(&["readFile", file.to_str().unwrap(), "17"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout.len(), 17);
}
