//! Workspace task entry points, invoked as `cargo xtask <task>`.
//!
//! Tasks are thin forwards to the repo scripts (the same entry points CI
//! and operators already use); this binary only locates the repo root
//! and preserves the script's exit code.

use std::path::PathBuf;
use std::process::ExitCode;

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is this crate's directory (<root>/xtask) at
    // compile time; the workspace root is its parent.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask manifest dir has a parent")
        .to_path_buf()
}

fn usage() -> ExitCode {
    eprintln!("usage: cargo xtask <task> [args...]");
    eprintln!("tasks:");
    eprintln!(
        "  soak [--quick] [--ops N] [--out DIR]  run the growth soak harness (scripts/soak.sh)"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(task) = args.first() else {
        return usage();
    };
    match task.as_str() {
        "soak" => {
            let root = repo_root();
            let script = root.join("scripts/soak.sh");
            match std::process::Command::new("bash")
                .arg(&script)
                .args(&args[1..])
                .current_dir(&root)
                .status()
            {
                Ok(status) => ExitCode::from(status.code().unwrap_or(1).clamp(0, 255) as u8),
                Err(e) => {
                    eprintln!("cargo xtask soak: failed to run {}: {e}", script.display());
                    ExitCode::from(1)
                }
            }
        }
        _ => usage(),
    }
}
