//! Terminal and piped-input tests for `of` hidden secret prompts.

use std::ffi::CStr;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static PTY_OPEN_LOCK: Mutex<()> = Mutex::new(());

fn of() -> &'static str {
    env!("CARGO_BIN_EXE_of")
}

fn set_cloexec(fd: RawFd) {
    // SAFETY: `fd` is an open descriptor owned by the test.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(
        flags >= 0,
        "fcntl F_GETFD: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: same open descriptor; `flags` came from F_GETFD above.
    assert!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } >= 0,
        "fcntl F_SETFD: {}",
        std::io::Error::last_os_error()
    );
}

struct Pty {
    master: RawFd,
    slave: RawFd,
}

impl Pty {
    fn new() -> Self {
        // `ptsname` returns a pointer to a static buffer, so this process-wide
        // lock keeps parallel PTY tests from racing over the slave path.
        let _lock = PTY_OPEN_LOCK.lock().unwrap();
        // SAFETY: `posix_openpt` takes plain flags and returns a new fd or -1.
        let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        assert!(
            master >= 0,
            "posix_openpt: {}",
            std::io::Error::last_os_error()
        );
        set_cloexec(master);
        // SAFETY: `master` is a valid pty master descriptor.
        assert_eq!(unsafe { libc::grantpt(master) }, 0, "grantpt failed");
        // SAFETY: `master` is a valid pty master descriptor.
        assert_eq!(unsafe { libc::unlockpt(master) }, 0, "unlockpt failed");
        // SAFETY: `master` is a valid pty master descriptor.
        let name = unsafe { libc::ptsname(master) };
        assert!(!name.is_null(), "ptsname failed");
        // SAFETY: `name` is the NUL-terminated slave path returned by ptsname
        // for `master`; the lock above keeps it valid until copied here.
        let name = unsafe { CStr::from_ptr(name) };
        // SAFETY: `name` is a valid NUL-terminated path and flags are plain.
        let slave = unsafe { libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
        assert!(
            slave >= 0,
            "open pty slave: {}",
            std::io::Error::last_os_error()
        );
        set_cloexec(slave);
        Self { master, slave }
    }

    fn attrs(&self) -> libc::termios {
        // SAFETY: `termios` is a plain C struct; zeroing is a valid base value
        // overwritten by `tcgetattr`.
        let mut attrs: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `slave` is open and `attrs` is a valid out-pointer.
        let rc = unsafe { libc::tcgetattr(self.slave, &mut attrs) };
        assert_eq!(rc, 0, "tcgetattr: {}", std::io::Error::last_os_error());
        attrs
    }

    fn prepare_original_attrs(&self) -> libc::termios {
        let mut original = self.attrs();
        original.c_lflag |= libc::ECHO | libc::ICANON | libc::ISIG;
        original.c_lflag &= !libc::ECHONL;
        // SAFETY: `slave` is open and `original` is initialized.
        let rc = unsafe { libc::tcsetattr(self.slave, libc::TCSANOW, &original) };
        assert_eq!(rc, 0, "tcsetattr: {}", std::io::Error::last_os_error());
        original
    }

    fn stdin_stdio(&self) -> Stdio {
        // SAFETY: `dup` takes an open descriptor and returns a new one or -1.
        let dup = unsafe { libc::dup(self.slave) };
        assert!(
            dup >= 0,
            "dup pty slave: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: clear FD_CLOEXEC on the freshly duplicated descriptor.
        let flags = unsafe { libc::fcntl(dup, libc::F_GETFD) };
        assert!(flags >= 0);
        assert!(unsafe { libc::fcntl(dup, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } >= 0);
        // SAFETY: `dup` is a newly owned descriptor not used elsewhere.
        Stdio::from(unsafe { std::fs::File::from_raw_fd(dup) })
    }

    fn write_input(&self, bytes: &[u8]) {
        let mut offset = 0;
        while offset < bytes.len() {
            // SAFETY: `master` is open and `bytes[offset..]` is a valid buffer.
            let n = unsafe {
                libc::write(
                    self.master,
                    bytes[offset..].as_ptr() as *const libc::c_void,
                    bytes.len() - offset,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                panic!("write pty master: {err}");
            }
            offset += n as usize;
        }
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        // SAFETY: both descriptors were opened by `Pty::new` and are owned
        // only by this struct.
        unsafe {
            libc::close(self.master);
            libc::close(self.slave);
        }
    }
}

struct ChildGuard {
    child: Child,
    exited: bool,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self {
            child,
            exited: false,
        }
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> Option<ExitStatus> {
        let status = self.child.try_wait().expect("try_wait");
        if status.is_some() {
            self.exited = true;
        }
        status
    }

    fn wait_timeout(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.try_wait() {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                self.exited = true;
                panic!("timed out waiting for of");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn stderr_text(&mut self) -> String {
        let mut text = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            stderr.read_to_string(&mut text).expect("read stderr");
        }
        text
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !self.exited {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn spawn_login(pty: &Pty, config_home: &Path, extra_args: &[&str]) -> ChildGuard {
    let mut command = Command::new(of());
    command
        .arg("login")
        .args(["--url", "http://127.0.0.1:1", "--profile", "prompt-test"])
        .args(extra_args)
        .env("OF_CONFIG_HOME", config_home)
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .stdin(pty.stdin_stdio())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    ChildGuard::new(command.spawn().expect("spawn of login"))
}

fn wait_for_hidden_prompt(pty: &Pty, child: &mut ChildGuard) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let flags = pty.attrs().c_lflag;
        if flags & libc::ECHO == 0 {
            assert_ne!(
                flags & libc::ECHONL,
                0,
                "hidden prompt did not enable ECHONL"
            );
            return;
        }
        if let Some(status) = child.try_wait() {
            let stderr = child.stderr_text();
            panic!("of exited before disabling terminal echo ({status:?}): {stderr}");
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for hidden prompt");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn assert_restored(pty: &Pty, original: &libc::termios) {
    let restored = pty.attrs();
    assert_eq!(restored.c_iflag, original.c_iflag);
    assert_eq!(restored.c_oflag, original.c_oflag);
    assert_eq!(restored.c_cflag, original.c_cflag);
    assert_eq!(restored.c_lflag, original.c_lflag);
    assert_ne!(restored.c_lflag & libc::ECHO, 0, "ECHO was not restored");
}

fn temp_config_home() -> tempfile::TempDir {
    tempfile::tempdir().expect("config tempdir")
}

#[test]
fn pty_login_restores_terminal_flags_after_normal_input() {
    let config = temp_config_home();
    let pty = Pty::new();
    let original = pty.prepare_original_attrs();
    let mut child = spawn_login(&pty, config.path(), &[]);
    wait_for_hidden_prompt(&pty, &mut child);
    pty.write_input(b"short\n");
    let status = child.wait_timeout(Duration::from_secs(10));
    assert!(!status.success(), "invalid token should fail");
    assert_eq!(status.signal(), None);
    let stderr = child.stderr_text();
    assert!(stderr.contains("Paste a plane API key"), "{stderr}");
    assert!(
        stderr.contains("plane token must be 32-256 characters"),
        "{stderr}"
    );
    assert_restored(&pty, &original);
}

#[test]
fn pty_login_restores_terminal_flags_after_eof() {
    let config = temp_config_home();
    let pty = Pty::new();
    let original = pty.prepare_original_attrs();
    let mut child = spawn_login(&pty, config.path(), &[]);
    wait_for_hidden_prompt(&pty, &mut child);
    pty.write_input(b"\x04");
    let status = child.wait_timeout(Duration::from_secs(10));
    assert!(!status.success(), "empty token should fail");
    assert_eq!(status.signal(), None);
    let stderr = child.stderr_text();
    assert!(stderr.contains("no token given"), "{stderr}");
    assert_restored(&pty, &original);
}

#[test]
fn pty_login_restores_terminal_flags_after_sigint() {
    let config = temp_config_home();
    let pty = Pty::new();
    let original = pty.prepare_original_attrs();
    let mut child = spawn_login(&pty, config.path(), &[]);
    wait_for_hidden_prompt(&pty, &mut child);
    // SAFETY: `child.id()` is a live child process and SIGINT is a valid signal.
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) };
    assert_eq!(rc, 0, "kill SIGINT: {}", std::io::Error::last_os_error());
    let status = child.wait_timeout(Duration::from_secs(10));
    assert_eq!(status.signal(), Some(libc::SIGINT));
    assert_restored(&pty, &original);
}

#[test]
fn piped_login_input_stays_non_interactive() {
    let config = temp_config_home();
    let mut child = Command::new(of())
        .args([
            "login",
            "--url",
            "http://127.0.0.1:1",
            "--profile",
            "piped-test",
        ])
        .env("OF_CONFIG_HOME", config.path())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn of login");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(b"short\n")
        .expect("write piped stdin");
    let output = child.wait_with_output().expect("wait of login");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("Paste a plane API key"), "{stderr}");
    assert!(
        stderr.contains("plane token must be 32-256 characters"),
        "{stderr}"
    );
}

#[test]
fn token_file_login_stays_non_interactive() {
    let config = temp_config_home();
    let token = config.path().join("token");
    std::fs::write(&token, format!("{} b\n", "a".repeat(32))).expect("write token file");
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))
        .expect("chmod token file");
    let output = Command::new(of())
        .args([
            "login",
            "--url",
            "http://127.0.0.1:1",
            "--profile",
            "file-test",
            "--token-file",
        ])
        .arg(&token)
        .env("OF_CONFIG_HOME", config.path())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run of login");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("Paste a plane API key"), "{stderr}");
    assert!(
        stderr.contains("printable ASCII without whitespace"),
        "{stderr}"
    );
    assert!(!stderr.contains(&"a".repeat(32)), "token leaked: {stderr}");
}
