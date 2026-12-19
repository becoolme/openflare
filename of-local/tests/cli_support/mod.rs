//! Helpers shared by the `of` CLI integration test targets.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub fn of() -> &'static str {
    env!("CARGO_BIN_EXE_of")
}

pub struct Sandbox {
    dir: tempfile::TempDir,
}

impl Sandbox {
    pub fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn config_home(&self) -> PathBuf {
        self.path().join("config")
    }

    pub fn worker(&self, name: &str, main: &str, main_body: &str) -> PathBuf {
        let dir = self.path().join(name);
        std::fs::create_dir_all(&dir).expect("worker dir");
        std::fs::write(
            dir.join("of.toml"),
            format!(
                "name = \"{name}\"\nmainModule = \"{main}\"\ncompatibilityDate = \"2024-09-25\"\n"
            ),
        )
        .expect("of.toml");
        if !main_body.is_empty() {
            std::fs::write(dir.join(main), main_body).expect("main module");
        }
        dir
    }
}

pub fn run(args: &[String], envs: &[(&str, &Path)]) -> Output {
    let mut command = Command::new(of());
    command.args(args).stdin(Stdio::null());
    command.env(
        "OF_CONFIG_HOME",
        envs.first().map(|(_, p)| *p).unwrap_or(Path::new("")),
    );
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("run of")
}

pub fn run_with_config(sandbox: &Sandbox, args: &[String], stdin: &[u8]) -> Output {
    use std::io::Write;
    let mut child = Command::new(of())
        .args(args)
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn of");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(stdin)
        .expect("write stdin");
    child.wait_with_output().expect("wait of")
}

pub fn run_with_isolated_plane_env(sandbox: &Sandbox, args: &[String]) -> Output {
    Command::new(of())
        .args(args)
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .stdin(Stdio::null())
        .output()
        .expect("run of")
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
