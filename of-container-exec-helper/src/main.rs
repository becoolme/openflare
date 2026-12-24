//! Trusted in-container filesystem reader for mediated exec.
//!
//! The runner installs this binary read-only. It opens the requested path,
//! validates the canonical path of the opened descriptor, and only then reads
//! through that descriptor (or through `/proc/self/fd` for directory entries).
//! Renaming the requested path or replacing one of its components after the
//! open cannot substitute another filesystem object.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::process::ExitCode;

use chrono::{DateTime, Utc};

const EXIT_COMMAND: u8 = 1;
// These two values are part of the runner/helper contract. The runner maps
// them to mediation failures instead of treating them as command failures.
const EXIT_FORBIDDEN: u8 = 43;
const EXIT_UNTRUSTED: u8 = 44;
const MAX_OUTPUT_CAP: u64 = 2 * 1024 * 1024;

fn forbidden_path(path: &str) -> bool {
    ["/proc", "/sys", "/dev", "/run/secrets"]
        .iter()
        .any(|forbidden| path == *forbidden || path.starts_with(&format!("{forbidden}/")))
}

/// Same canonical-path grammar as the runner-side request validation.
fn valid_path(path: &str, allow_root: bool) -> bool {
    if !path.starts_with('/') || path.len() > 1024 || path.ends_with('/') && path != "/" {
        return false;
    }
    if path == "/" {
        return allow_root;
    }
    if path.bytes().any(|b| b.is_ascii_control())
        || path
            .chars()
            .any(|c| matches!(c, '\0' | ';' | '&' | '|' | '<' | '>' | '`' | '$'))
    {
        return false;
    }
    for segment in path[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    !forbidden_path(path)
}

fn fail(code: u8, message: &str) -> ExitCode {
    eprintln!("of-container-exec-helper: {message}");
    ExitCode::from(code)
}

fn type_char(metadata: &Metadata) -> char {
    let kind = metadata.file_type();
    if kind.is_dir() {
        'd'
    } else if kind.is_symlink() {
        'l'
    } else if kind.is_fifo() {
        'p'
    } else if kind.is_socket() {
        's'
    } else if kind.is_block_device() {
        'b'
    } else if kind.is_char_device() {
        'c'
    } else {
        '-'
    }
}

fn permission_string(metadata: &Metadata) -> String {
    let mode = metadata.mode();
    let mut out = String::with_capacity(11);
    out.push(type_char(metadata));
    let triple = |bits: u32, special: u32, special_exec: char, special_noexec: char| {
        let mut chars = [
            if bits & 0o4 != 0 { 'r' } else { '-' },
            if bits & 0o2 != 0 { 'w' } else { '-' },
            if bits & 0o1 != 0 { 'x' } else { '-' },
        ];
        if mode & special != 0 {
            chars[2] = if chars[2] == 'x' {
                special_exec
            } else {
                special_noexec
            };
        }
        chars
    };
    for ch in triple((mode & 0o700) >> 6, 0o4000, 's', 'S') {
        out.push(ch);
    }
    for ch in triple((mode & 0o070) >> 3, 0o2000, 's', 'S') {
        out.push(ch);
    }
    for ch in triple(mode & 0o007, 0o1000, 't', 'T') {
        out.push(ch);
    }
    out
}

fn timestamp(seconds: i64) -> String {
    let Some(time) = DateTime::from_timestamp(seconds, 0) else {
        return "-".into();
    };
    let age = Utc::now().signed_duration_since(time).num_seconds().abs();
    if age > 180 * 24 * 60 * 60 {
        time.format("%b %e  %Y").to_string()
    } else {
        time.format("%b %e %H:%M").to_string()
    }
}

fn push_capped(out: &mut Vec<u8>, cap: u64, bytes: &[u8]) {
    let remaining = (cap as usize).saturating_sub(out.len());
    out.extend_from_slice(&bytes[..bytes.len().min(remaining)]);
}

fn push_line(
    out: &mut Vec<u8>,
    cap: u64,
    metadata: &Metadata,
    name: &[u8],
    link_target: Option<Vec<u8>>,
) {
    let line = format!(
        "{} {:>3} {:>5} {:>5} {:>8} {} ",
        permission_string(metadata),
        metadata.nlink(),
        metadata.uid(),
        metadata.gid(),
        metadata.size(),
        timestamp(metadata.mtime()),
    );
    push_capped(out, cap, line.as_bytes());
    push_capped(out, cap, name);
    if let Some(target) = link_target {
        push_capped(out, cap, b" -> ");
        push_capped(out, cap, &target);
    }
    push_capped(out, cap, b"\n");
}

fn metadata_at(path: &Path) -> Result<Metadata, io::Error> {
    fs::symlink_metadata(path)
}

fn write_file(mut file: File, cap: u64) -> Result<(), io::Error> {
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut limited = (&mut file).take(cap);
    let mut stdout = io::stdout().lock();
    io::copy(&mut limited, &mut stdout)?;
    stdout.flush()
}

fn write_listing(file: &File, fd_path: &str, canonical: &str, cap: u64) -> Result<(), io::Error> {
    let metadata = file.metadata()?;
    let mut out = Vec::new();
    if !metadata.is_dir() {
        push_line(&mut out, cap, &metadata, canonical.as_bytes(), None);
        io::stdout().lock().write_all(&out)?;
        return Ok(());
    }

    let directory = Path::new(fd_path);
    let dot = file.metadata()?;
    let dotdot = metadata_at(&directory.join(".."))?;
    let mut entries = Vec::new();
    let mut first_error = None;
    for entry in fs::read_dir(directory)? {
        match entry {
            Ok(entry) => match entry.metadata() {
                Ok(metadata) => {
                    let name = entry.file_name().as_os_str().as_bytes().to_vec();
                    let target = if metadata.file_type().is_symlink() {
                        fs::read_link(entry.path())
                            .ok()
                            .map(|target| target.as_os_str().as_bytes().to_vec())
                    } else {
                        None
                    };
                    entries.push((name, metadata, target));
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            },
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    entries.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));

    let blocks =
        dot.blocks() + dotdot.blocks() + entries.iter().map(|(_, m, _)| m.blocks()).sum::<u64>();
    push_capped(&mut out, cap, format!("total {}\n", blocks / 2).as_bytes());
    push_line(&mut out, cap, &dot, b".", None);
    push_line(&mut out, cap, &dotdot, b"..", None);
    for (name, metadata, target) in entries {
        push_line(&mut out, cap, &metadata, &name, target);
    }
    io::stdout().lock().write_all(&out)?;
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn run() -> Result<ExitCode, ExitCode> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 4 {
        return Err(fail(EXIT_UNTRUSTED, "invalid internal argv"));
    }
    let kind = args[1].to_str().unwrap_or("");
    let allow_root = match kind {
        "readFile" => false,
        "listDirectory" => true,
        _ => return Err(fail(EXIT_UNTRUSTED, "unknown operation")),
    };
    let Some(path) = args[2].to_str() else {
        return Err(fail(EXIT_UNTRUSTED, "path is not UTF-8"));
    };
    if !valid_path(path, allow_root) {
        return Err(fail(EXIT_UNTRUSTED, "invalid path"));
    }
    let cap = args[3]
        .to_str()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| (1..=MAX_OUTPUT_CAP).contains(value));
    let Some(cap) = cap else {
        return Err(fail(EXIT_UNTRUSTED, "invalid output cap"));
    };

    // O_NONBLOCK keeps a FIFO or device open from waiting for a writer or
    // device event before the opened object's type can be checked. O_NOCTTY
    // keeps a terminal device from becoming this process's controlling
    // terminal. Neither flag changes reads from the regular files readFile
    // accepts below.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    {
        Ok(file) => file,
        Err(error) => return Err(fail(EXIT_COMMAND, &format!("open {path}: {error}"))),
    };
    use std::os::unix::io::AsRawFd as _;
    let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let canonical = match fs::read_link(&fd_path) {
        Ok(path) => path,
        Err(error) => {
            return Err(fail(
                EXIT_UNTRUSTED,
                &format!("opened path has no procfs canonical name: {error}"),
            ))
        }
    };
    let Some(canonical) = canonical.to_str() else {
        return Err(fail(EXIT_UNTRUSTED, "canonical path is not UTF-8"));
    };
    if canonical.ends_with(" (deleted)") {
        return Err(fail(EXIT_UNTRUSTED, "opened path was deleted"));
    }
    if forbidden_path(canonical) {
        return Err(fail(EXIT_FORBIDDEN, "resolved path is forbidden"));
    }
    if !valid_path(canonical, allow_root) {
        return Err(fail(EXIT_UNTRUSTED, "canonical path is invalid"));
    }

    let result = match kind {
        "readFile" => write_file(file, cap),
        _ => write_listing(&file, &fd_path, canonical, cap),
    };
    match result {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => Err(fail(EXIT_COMMAND, &format!("{kind} {canonical}: {error}"))),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_path_rules_match_the_mediation_contract() {
        for path in [
            "/proc",
            "/proc/1/environ",
            "/sys/kernel",
            "/dev/null",
            "/run/secrets/db",
        ] {
            assert!(forbidden_path(path), "{path}");
            assert!(!valid_path(path, true), "{path}");
        }
        assert!(valid_path("/", true));
        assert!(!valid_path("/", false));
        assert!(valid_path("/data/file", false));
        for path in ["/data//file", "/data/../etc/passwd", "relative", "/data/"] {
            assert!(!valid_path(path, true), "{path}");
        }
    }

    #[test]
    fn permission_strings_have_ls_shape() {
        let directory = tempfile::tempdir().unwrap();
        let metadata = directory.path().metadata().unwrap();
        assert_eq!(permission_string(&metadata).len(), 10);
        assert_eq!(permission_string(&metadata).as_bytes()[0], b'd');
    }
}
