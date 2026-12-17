//! Issue #1125: a corrupt persisted revision fence makes of-host refuse to
//! start instead of silently resetting the fence to an empty revision.
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn corrupt_fence_file_refuses_startup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let work = root.join("work");
    let cache = root.join("cache");
    let params = root.join("params.json");
    for d in [&work, &cache] {
        std::fs::create_dir_all(d).expect("dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
                .expect("secure dir mode");
        }
    }
    std::fs::write(&params, b"{}").expect("params");
    let workerd = root.join("workerd");
    std::fs::write(&workerd, b"#!/bin/sh\nexit 0\n").expect("workerd stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&workerd, std::fs::Permissions::from_mode(0o755))
            .expect("workerd mode");
    }
    let fence = root.join("fence.json");
    std::fs::write(&fence, b"{not json").expect("corrupt fence");
    let desired = root.join("envelope.json");
    let cfg = format!(
        r#"cellId = "cell-fence-probe"
workerdBinary = "{workerd}"
workDir = "{work}"
cacheDir = "{cache}"
listenAddr = "127.0.0.1:0"

[desired]
path = "{desired}"
fenceFile = "{fence}"
trustedKeys = [
  {{ keyId = "bf29c9743adb0a97f43ae4bc", publicKey = "MCowBQYDK2VwAyEAO4cbNjsO7FQzisOvZshKKMa67lIim3ikig7RdntOAZM=" }},
]

[render]
mode = "capnp"
paramsFile = "{params}"
"#,
        workerd = workerd.display(),
        work = work.display(),
        cache = cache.display(),
        desired = desired.display(),
        fence = fence.display(),
        params = params.display(),
    );
    let cfg_path = root.join("of-host.toml");
    std::fs::write(&cfg_path, cfg).expect("config");

    let mut child = Command::new(env!("CARGO_BIN_EXE_of-host"))
        .arg("--config")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn of-host");

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("of-host did not refuse a corrupt fence file");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let output = child.wait_with_output().expect("output");
    assert_eq!(status.code(), Some(2), "must exit with startup failure");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("revision fence unreadable") && combined.contains("corrupt"),
        "startup error must clearly name the corrupt fence: {combined}"
    );
}
