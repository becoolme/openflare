//! Hidden terminal input for secrets.
//!
//! The prompt disables terminal echo before writing its prompt and restores
//! the saved terminal attributes before returning, failing, or propagating a
//! termination signal. Sensitive input is never included in error messages.

use std::io::{self, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering};

const INTERRUPT_SIGNALS: [libc::c_int; 4] =
    [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

static SIGNAL_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
static SIGNAL_RECEIVED: AtomicI32 = AtomicI32::new(0);

trait TerminalSettings {
    fn get(&mut self, fd: RawFd) -> io::Result<libc::termios>;
    fn set(&mut self, fd: RawFd, attrs: &libc::termios) -> io::Result<()>;
}

struct LibcTerminal;

impl TerminalSettings for LibcTerminal {
    fn get(&mut self, fd: RawFd) -> io::Result<libc::termios> {
        // SAFETY: `termios` is a plain C struct of integer fields and bytes,
        // so the all-zero bit pattern is a valid value; `tcgetattr` overwrites
        // it before any field is read.
        let mut attrs: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is a caller-supplied open descriptor; `attrs` is a
        // valid out-pointer for one `termios`.
        let rc = unsafe { libc::tcgetattr(fd, &mut attrs) };
        if rc == 0 {
            Ok(attrs)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn set(&mut self, fd: RawFd, attrs: &libc::termios) -> io::Result<()> {
        // SAFETY: `fd` is a caller-supplied open descriptor; `attrs` points to
        // a fully initialized `termios` owned by the caller.
        let rc = unsafe { libc::tcsetattr(fd, libc::TCSANOW, attrs) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// Interactive secret prompt on the terminal with echo disabled. The prompt
/// goes to stderr so stdout stays clean. Echo is disabled before the prompt is
/// printed, and setup, read, interruption, and restoration failures are all
/// reported without including the input value.
pub fn prompt_hidden_line(prompt: &str) -> Result<String, String> {
    let stdin = io::stdin();
    let fd = stdin.as_raw_fd();
    let mut out = io::stderr();
    prompt_hidden_line_on(
        prompt,
        fd,
        &mut LibcTerminal,
        &mut out,
        read_line_interruptibly,
    )
}

enum LineRead {
    Ok(String),
    Failed(String),
    Interrupted(libc::c_int),
}

fn prompt_hidden_line_on(
    prompt: &str,
    fd: RawFd,
    terminal: &mut dyn TerminalSettings,
    out: &mut dyn Write,
    read_line: impl FnOnce(RawFd, &InterruptGuard) -> LineRead,
) -> Result<String, String> {
    let saved = terminal.get(fd).map_err(|e| {
        format!(
            "cannot read terminal settings for hidden input: {e}; provide the value on standard input or use a file option instead"
        )
    })?;
    let mut quiet = saved;
    quiet.c_lflag &= !libc::ECHO;
    quiet.c_lflag |= libc::ECHONL;

    let guard = InterruptGuard::install().map_err(|e| {
        format!(
            "cannot handle interruption during hidden input: {e}; provide the value on standard input or use a file option instead"
        )
    })?;
    if let Some(sig) = guard.received_signal() {
        guard.disarm();
        propagate_signal(sig);
        return Err("hidden input was interrupted".into());
    }
    if let Err(e) = terminal.set(fd, &quiet) {
        let restore = terminal.set(fd, &saved);
        let pending = guard.disarm();
        if let Some(sig) = pending {
            warn_restore_failure(out, &restore);
            propagate_signal(sig);
            return Err("hidden input was interrupted".into());
        }
        return Err(match restore {
            Ok(()) => format!(
                "cannot disable terminal echo for hidden input: {e}; provide the value on standard input or use a file option instead"
            ),
            Err(restore) => format!(
                "cannot disable terminal echo for hidden input: {e}; restoring the previous terminal settings also failed: {restore}; run `stty echo` to restore echo"
            ),
        });
    }

    if let Err(e) = out.write_all(prompt.as_bytes()).and_then(|_| out.flush()) {
        let restore = terminal.set(fd, &saved);
        let pending = guard.disarm();
        if let Some(sig) = pending {
            warn_restore_failure(out, &restore);
            propagate_signal(sig);
            return Err("hidden input was interrupted".into());
        }
        return Err(match restore {
            Ok(()) => format!("write hidden input prompt: {e}"),
            Err(restore) => format!(
                "write hidden input prompt: {e}; restoring terminal settings failed: {restore}; run `stty echo` to restore echo"
            ),
        });
    }

    let outcome = read_line(fd, &guard);
    let restore = terminal.set(fd, &saved);
    let pending = guard.disarm();
    let interrupted = match &outcome {
        LineRead::Interrupted(sig) => Some(*sig),
        _ => pending,
    };
    if let Some(sig) = interrupted {
        warn_restore_failure(out, &restore);
        propagate_signal(sig);
        return Err("hidden input was interrupted".into());
    }
    match (outcome, restore) {
        (LineRead::Ok(line), Ok(())) => Ok(line),
        (LineRead::Ok(_line), Err(e)) => Err(format!(
            "hidden input was read, but restoring terminal settings failed: {e}; run `stty echo` to restore echo"
        )),
        (LineRead::Failed(error), Ok(())) => Err(format!("read hidden input: {error}")),
        (LineRead::Failed(error), Err(e)) => Err(format!(
            "read hidden input: {error}; restoring terminal settings failed: {e}; run `stty echo` to restore echo"
        )),
        (LineRead::Interrupted(_), _) => unreachable!("interrupted read handled above"),
    }
}

fn warn_restore_failure(out: &mut dyn Write, restore: &io::Result<()>) {
    if let Err(error) = restore {
        let _ = writeln!(
            out,
            "of: warning: restoring terminal settings failed: {error}; run `stty echo` to restore echo"
        );
    }
}

fn configure_pipe_fd(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is an open pipe descriptor; F_GETFD/F_SETFD are valid.
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same open descriptor; `fd_flags` came from F_GETFD above.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same open descriptor; F_GETFL/F_SETFL are valid.
    let status_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if status_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same open descriptor; `status_flags` came from F_GETFL above.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, status_flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

extern "C" fn handle_hidden_input_signal(sig: libc::c_int) {
    SIGNAL_RECEIVED.store(sig, Ordering::SeqCst);
    let fd = SIGNAL_WRITE_FD.load(Ordering::SeqCst);
    if fd >= 0 {
        let byte = sig as u8;
        // SAFETY: `write` is async-signal-safe, `fd` is the non-blocking write
        // end reserved by `InterruptGuard::install`, and `byte` is valid for
        // one byte. Any write error is intentionally ignored.
        unsafe {
            libc::write(fd, &byte as *const u8 as *const libc::c_void, 1);
        }
    }
}

struct InterruptGuard {
    read_fd: RawFd,
    write_fd: RawFd,
    saved_actions: Vec<(libc::c_int, libc::sigaction)>,
}

impl InterruptGuard {
    fn install() -> io::Result<Self> {
        let mut fds = [-1 as RawFd; 2];
        // SAFETY: `fds` points to storage for two descriptors; `pipe` writes
        // both entries on success.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let read_fd = fds[0];
        let write_fd = fds[1];
        if let Err(e) = configure_pipe_fd(read_fd).and_then(|_| configure_pipe_fd(write_fd)) {
            // SAFETY: both descriptors were created by `pipe` above and have
            // not been closed or handed elsewhere.
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return Err(e);
        }
        if SIGNAL_WRITE_FD
            .compare_exchange(-1, write_fd, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            // SAFETY: both descriptors are open and unused after the failed
            // reservation.
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "another hidden input prompt is already active",
            ));
        }
        SIGNAL_RECEIVED.store(0, Ordering::SeqCst);
        let mut guard = InterruptGuard {
            read_fd,
            write_fd,
            saved_actions: Vec::new(),
        };
        for sig in INTERRUPT_SIGNALS {
            // SAFETY: `sigaction` is a plain C struct; zeroing gives a valid
            // base value before the fields used below are initialized.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = handle_hidden_input_signal as *const () as usize;
            action.sa_flags = 0;
            // SAFETY: `action.sa_mask` is a valid `sigset_t`; `sigemptyset`
            // initializes it to the empty set.
            unsafe { libc::sigemptyset(&mut action.sa_mask) };
            // SAFETY: `sigaction` is a plain C struct; zeroing gives a valid
            // base value which `sigaction` overwrites on success.
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: `sig` is one of the valid signal numbers above, `action`
            // and `old` point to initialized `sigaction` storage.
            let rc = unsafe { libc::sigaction(sig, &action, &mut old) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                guard.disarm();
                return Err(err);
            }
            if old.sa_sigaction == libc::SIG_IGN {
                // SAFETY: `old` is the previous disposition returned by
                // `sigaction` above; restore the ignore setting we replaced.
                let _ = unsafe { libc::sigaction(sig, &old, std::ptr::null_mut()) };
            } else {
                guard.saved_actions.push((sig, old));
            }
        }
        Ok(guard)
    }

    fn signal_fd(&self) -> RawFd {
        self.read_fd
    }

    fn received_signal(&self) -> Option<libc::c_int> {
        let sig = SIGNAL_RECEIVED.load(Ordering::SeqCst);
        (sig != 0).then_some(sig)
    }

    fn restore_handlers(&mut self) {
        for (sig, old) in self.saved_actions.drain(..).rev() {
            // SAFETY: `old` is the previous disposition returned by
            // `sigaction` for `sig`, which is still a valid signal number.
            let _ = unsafe { libc::sigaction(sig, &old, std::ptr::null_mut()) };
        }
    }

    fn close_pipe(&mut self) {
        if self.read_fd >= 0 {
            // SAFETY: `read_fd` was opened by `pipe` and has not been closed.
            unsafe { libc::close(self.read_fd) };
            self.read_fd = -1;
        }
        if self.write_fd >= 0 {
            SIGNAL_WRITE_FD.store(-1, Ordering::SeqCst);
            // SAFETY: `write_fd` was opened by `pipe` and has not been closed;
            // handlers have already been restored before this point.
            unsafe { libc::close(self.write_fd) };
            self.write_fd = -1;
        }
    }

    fn disarm(mut self) -> Option<libc::c_int> {
        self.restore_handlers();
        self.close_pipe();
        let sig = SIGNAL_RECEIVED.swap(0, Ordering::SeqCst);
        (sig != 0).then_some(sig)
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        self.restore_handlers();
        self.close_pipe();
    }
}

fn propagate_signal(sig: libc::c_int) {
    // SAFETY: `sig` is a valid signal number and handlers have been restored
    // to their previous dispositions, so the signal applies its original
    // termination or caller-installed behaviour.
    unsafe { libc::raise(sig) };
}

fn read_line_interruptibly(fd: RawFd, guard: &InterruptGuard) -> LineRead {
    let mut bytes = Vec::new();
    loop {
        // Check the signal flag before blocking again: a termination signal
        // caught after an interrupted poll must not lose its wakeup if the
        // async-signal-safe pipe write could not be delivered.
        if let Some(sig) = guard.received_signal() {
            return LineRead::Interrupted(sig);
        }
        let mut pollfds = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: guard.signal_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `pollfds` points to two valid `pollfd` entries and `poll`
        // does not retain the pointer after returning.
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return LineRead::Failed(format!("poll stdin: {err}"));
        }
        if pollfds[1].revents != 0 {
            return LineRead::Interrupted(guard.received_signal().unwrap_or(libc::SIGINT));
        }
        if let Some(sig) = guard.received_signal() {
            return LineRead::Interrupted(sig);
        }
        if pollfds[0].revents == 0 {
            continue;
        }
        if pollfds[0].revents & libc::POLLNVAL != 0 {
            return LineRead::Failed("stdin is not a valid descriptor".into());
        }
        let mut byte: u8 = 0;
        // SAFETY: `fd` is an open descriptor and `&mut byte` is a valid
        // one-byte buffer. A single byte keeps canonical line boundaries
        // intact, matching `read_line`.
        let n = unsafe { libc::read(fd, &mut byte as *mut u8 as *mut libc::c_void, 1) };
        if n == 1 {
            bytes.push(byte);
            if byte == b'\n' {
                break;
            }
        } else if n == 0 {
            break;
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return LineRead::Failed(err.to_string());
        }
    }
    match String::from_utf8(bytes) {
        Ok(line) => LineRead::Ok(line),
        Err(_) => LineRead::Failed("stream did not contain valid UTF-8".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;

    static PROMPT_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn empty_termios(lflag: libc::tcflag_t) -> libc::termios {
        // SAFETY: `termios` is a plain C struct; zeroing gives a valid value
        // before its `c_lflag` field is set.
        let mut attrs: libc::termios = unsafe { std::mem::zeroed() };
        attrs.c_lflag = lflag;
        attrs
    }

    struct FakeTerminal {
        lflag: libc::tcflag_t,
        get_error: Option<libc::c_int>,
        set_results: VecDeque<Result<(), libc::c_int>>,
        get_calls: usize,
        set_flags: Vec<libc::tcflag_t>,
    }

    impl FakeTerminal {
        fn new(lflag: libc::tcflag_t) -> Self {
            Self {
                lflag,
                get_error: None,
                set_results: VecDeque::new(),
                get_calls: 0,
                set_flags: Vec::new(),
            }
        }

        fn failing_get(error: libc::c_int) -> Self {
            let mut terminal = Self::new(libc::ECHO | libc::ECHONL);
            terminal.get_error = Some(error);
            terminal
        }

        fn with_set_results(
            lflag: libc::tcflag_t,
            results: impl IntoIterator<Item = Result<(), libc::c_int>>,
        ) -> Self {
            let mut terminal = Self::new(lflag);
            terminal.set_results.extend(results);
            terminal
        }
    }

    impl TerminalSettings for FakeTerminal {
        fn get(&mut self, _fd: RawFd) -> io::Result<libc::termios> {
            self.get_calls += 1;
            if let Some(code) = self.get_error {
                Err(io::Error::from_raw_os_error(code))
            } else {
                Ok(empty_termios(self.lflag))
            }
        }

        fn set(&mut self, _fd: RawFd, attrs: &libc::termios) -> io::Result<()> {
            self.set_flags.push(attrs.c_lflag);
            match self.set_results.pop_front().unwrap_or(Ok(())) {
                Ok(()) => Ok(()),
                Err(code) => Err(io::Error::from_raw_os_error(code)),
            }
        }
    }

    fn unread_bytes(stream: &mut UnixStream) -> Vec<u8> {
        stream.set_nonblocking(true).expect("nonblocking");
        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("read leftover input: {e}"),
            }
        }
        out
    }

    #[test]
    fn simulated_attr_read_failure_stops_before_prompt_or_input() {
        let _lock = PROMPT_TEST_LOCK.lock().unwrap();
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(b"secret-token\n").unwrap();
        let mut terminal = FakeTerminal::failing_get(libc::ENOTTY);
        let mut out = Vec::new();
        let err = prompt_hidden_line_on(
            "prompt: ",
            reader.as_raw_fd(),
            &mut terminal,
            &mut out,
            |_, _| -> LineRead { panic!("read started after terminal setup failed") },
        )
        .unwrap_err();
        assert!(err.contains("cannot read terminal settings"), "{err}");
        assert!(err.contains("standard input"), "{err}");
        assert!(
            out.is_empty(),
            "prompt was printed before echo was disabled"
        );
        assert_eq!(terminal.get_calls, 1);
        assert!(terminal.set_flags.is_empty());
        assert_eq!(unread_bytes(&mut reader), b"secret-token\n");
    }

    #[test]
    fn simulated_attr_update_failure_stops_before_prompt_or_input() {
        let _lock = PROMPT_TEST_LOCK.lock().unwrap();
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(b"secret-token\n").unwrap();
        let original_lflag = libc::ECHO | libc::ICANON;
        let mut terminal = FakeTerminal::with_set_results(original_lflag, [Err(libc::EIO)]);
        let mut out = Vec::new();
        let err = prompt_hidden_line_on(
            "prompt: ",
            reader.as_raw_fd(),
            &mut terminal,
            &mut out,
            |_, _| -> LineRead { panic!("read started after echo setup failed") },
        )
        .unwrap_err();
        assert!(err.contains("cannot disable terminal echo"), "{err}");
        assert!(
            out.is_empty(),
            "prompt was printed before echo was disabled"
        );
        assert_eq!(terminal.set_flags.len(), 2, "failed setup attempts restore");
        assert_eq!(terminal.set_flags[0] & libc::ECHO, 0);
        assert_eq!(terminal.set_flags[1], original_lflag);
        assert_eq!(unread_bytes(&mut reader), b"secret-token\n");
    }

    #[test]
    fn simulated_restore_failure_after_read_is_reported_without_input_value() {
        let _lock = PROMPT_TEST_LOCK.lock().unwrap();
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(b"super-secret-value\n").unwrap();
        let original_lflag = libc::ECHO | libc::ICANON;
        let mut terminal = FakeTerminal::with_set_results(original_lflag, [Ok(()), Err(libc::EIO)]);
        let mut out = Vec::new();
        let err = prompt_hidden_line_on(
            "prompt: ",
            reader.as_raw_fd(),
            &mut terminal,
            &mut out,
            read_line_interruptibly,
        )
        .unwrap_err();
        assert!(err.contains("restoring terminal settings failed"), "{err}");
        assert!(err.contains("stty echo"), "{err}");
        assert!(!err.contains("super-secret-value"), "{err}");
        assert!(String::from_utf8(out).unwrap().contains("prompt: "));
        assert_eq!(terminal.set_flags.len(), 2);
        assert_eq!(terminal.set_flags[0] & libc::ECHO, 0);
        assert_eq!(terminal.set_flags[1], original_lflag);
    }

    #[test]
    fn pty_read_failure_restores_original_terminal_flags() {
        let _lock = PROMPT_TEST_LOCK.lock().unwrap();
        let (master, slave) = open_test_pty();
        let mut terminal = LibcTerminal;
        let original = terminal.get(slave).expect("read pty attrs");
        let mut out = Vec::new();
        let err =
            prompt_hidden_line_on("prompt: ", slave, &mut terminal, &mut out, |fd, _guard| {
                let during = LibcTerminal.get(fd).expect("read attrs during prompt");
                assert_eq!(during.c_lflag & libc::ECHO, 0, "echo disabled");
                assert_ne!(during.c_lflag & libc::ECHONL, 0, "newline echoed");
                LineRead::Failed("simulated read failure".into())
            })
            .unwrap_err();
        assert!(
            err.contains("read hidden input: simulated read failure"),
            "{err}"
        );
        let restored = terminal.get(slave).expect("read restored attrs");
        assert_eq!(restored.c_lflag, original.c_lflag);
        assert_ne!(restored.c_lflag & libc::ECHO, 0);
        // SAFETY: both descriptors were opened by `open_test_pty` and are
        // owned by this test.
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
    }

    fn open_test_pty() -> (RawFd, RawFd) {
        // SAFETY: `posix_openpt` takes plain flags and returns a new fd or -1.
        let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        assert!(
            master >= 0,
            "posix_openpt failed: {}",
            io::Error::last_os_error()
        );
        // SAFETY: `master` is a valid pty master descriptor.
        assert_eq!(unsafe { libc::grantpt(master) }, 0, "grantpt failed");
        // SAFETY: `master` is a valid pty master descriptor.
        assert_eq!(unsafe { libc::unlockpt(master) }, 0, "unlockpt failed");
        // SAFETY: `master` is a valid pty master descriptor.
        let name = unsafe { libc::ptsname(master) };
        assert!(!name.is_null(), "ptsname failed");
        // SAFETY: `name` is the NUL-terminated slave path returned by ptsname
        // for `master`, valid until the next ptsname call on this master.
        let slave = unsafe { libc::open(name, libc::O_RDWR | libc::O_NOCTTY) };
        assert!(
            slave >= 0,
            "open pty slave failed: {}",
            io::Error::last_os_error()
        );
        let mut attrs = LibcTerminal.get(slave).expect("read new pty attrs");
        attrs.c_lflag |= libc::ECHO | libc::ICANON | libc::ISIG;
        // SAFETY: `slave` is an open pty slave and `attrs` is initialized.
        assert_eq!(unsafe { libc::tcsetattr(slave, libc::TCSANOW, &attrs) }, 0);
        (master, slave)
    }
}
