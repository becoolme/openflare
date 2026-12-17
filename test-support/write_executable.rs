use std::path::Path;

/// Write `contents` to `path` through a separate `sh` process and mark it
/// executable with `mode`.
///
/// Test processes must not write executables with `std::fs::write`: if this
/// process held the write fd, a sibling test thread forking at that moment
/// would inherit it (CLOEXEC only drops it at exec), and a direct spawn of the
/// script would fail with ETXTBSY ("Text file busy"). A child's write fd cannot
/// leak into sibling forks that way.
pub fn write_executable_script(path: &Path, contents: &str, mode: u32) {
    use std::io::Write;

    let mut child = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("cat > \"$1\" && chmod \"$2\" \"$1\"")
        .arg("sh")
        .arg(path)
        .arg(format!("{mode:o}"))
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("spawn script writer for {}: {error}", path.display()));
    child
        .stdin
        .take()
        .unwrap()
        .write_all(contents.as_bytes())
        .unwrap_or_else(|error| panic!("write script {}: {error}", path.display()));
    assert!(
        child
            .wait()
            .unwrap_or_else(|error| panic!("wait for script writer for {}: {error}", path.display()))
            .success(),
        "writing executable script {} failed",
        path.display()
    );
}
