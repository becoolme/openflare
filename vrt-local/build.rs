use std::io::Write;

fn git_revision() -> String {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "--verify", "HEAD"])
        .output();
    match out {
        Ok(out) if out.status.success() => {
            let rev = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if matches!(rev.len(), 40 | 64) && rev.bytes().all(|b| b.is_ascii_hexdigit()) {
                let dirty = std::process::Command::new("git")
                    .args(["status", "--porcelain"])
                    .output()
                    .ok()
                    .filter(|out| out.status.success())
                    .is_some_and(|out| !out.stdout.is_empty());
                if dirty {
                    format!("{rev}-dirty")
                } else {
                    rev
                }
            } else {
                "unknown".to_string()
            }
        }
        _ => "unknown".to_string(),
    }
}

fn print_git_revision_inputs() {
    let git_path = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("git").args(args).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!path.is_empty()).then_some(path)
    };
    if let Some(head) = git_path(&["rev-parse", "--git-path", "HEAD"]) {
        println!("cargo:rerun-if-changed={head}");
    }
    if let Some(reference) = git_path(&["symbolic-ref", "-q", "HEAD"]) {
        if let Some(path) = git_path(&["rev-parse", "--git-path", &reference]) {
            println!("cargo:rerun-if-changed={path}");
        }
    }
}

/// Stage the `of-bundler` helper for `include_bytes!` in
/// `src/bundle.rs`. Release packaging sets `OF_EMBED_BUNDLER` to a
/// freshly built helper binary; dev builds embed nothing and resolve
/// the helper from the repo target dir instead.
fn main() {
    println!("cargo:rerun-if-env-changed=OF_EMBED_BUNDLER");
    print_git_revision_inputs();
    println!("cargo:rustc-env=OF_GIT_REVISION={}", git_revision());
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let dst = out.join("of-bundler.bin");
    match std::env::var("OF_EMBED_BUNDLER") {
        Ok(src) if !src.is_empty() => {
            let bytes = std::fs::read(&src).unwrap_or_else(|e| {
                panic!("OF_EMBED_BUNDLER {src}: {e}")
            });
            std::fs::write(&dst, bytes).unwrap();
        }
        _ => {
            std::fs::File::create(&dst)
                .unwrap()
                .write_all(&[])
                .unwrap();
        }
    }
}
