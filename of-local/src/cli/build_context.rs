//! Docker build-context packing for `of apps deploy`.
//!
//! Walks a local directory, applies `.dockerignore` with Docker's semantics
//! and writes a gzip-compressed tar the control plane accepts as an upload
//! build context. Nothing ignored is read, and the packed size is capped by
//! the limit the plane advertises, so an oversized context fails before any
//! byte leaves the machine.
//!
//! `.dockerignore` semantics follow moby/patternmatcher:
//! - one pattern per line; `#` starts a comment line; blank lines are skipped
//! - surrounding whitespace is trimmed, the pattern is cleaned like
//!   `filepath.Clean`, and a leading `/` is dropped (patterns are always
//!   relative to the context root)
//! - `!` re-includes paths an earlier pattern excluded; the last matching
//!   pattern wins
//! - `*` matches any run of non-`/` characters, `?` one non-`/` character,
//!   `[...]` a character class, `\` escapes, and `**` any number of
//!   directories (including none)
//! - a pattern that matches a directory also matches everything below it
//!
//! As with `docker build`, the Dockerfile and `.dockerignore` are always sent
//! even when the ignore file lists them: the builder needs them.

use std::io::Write;
use std::path::{Path, PathBuf};

/// One parsed `.dockerignore` line.
#[derive(Debug, Clone)]
struct IgnorePattern {
    exclusion: bool,
    segments: Vec<String>,
}

/// Parsed `.dockerignore` rules for one context root.
#[derive(Debug, Clone, Default)]
pub struct DockerIgnore {
    patterns: Vec<IgnorePattern>,
}

/// Clean a slash-separated path the way Go's `filepath.Clean` does for the
/// relative patterns `.dockerignore` holds: drop empty and `.` segments and
/// resolve `..` against earlier segments. A `..` that would climb above the
/// root is kept, so it can never match a path inside the context.
fn clean_segments(path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|last| last != "..") {
                    out.pop();
                } else {
                    out.push("..".into());
                }
            }
            other => out.push(other.to_string()),
        }
    }
    out
}

impl DockerIgnore {
    pub fn parse(text: &str) -> Self {
        let mut patterns = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (exclusion, body) = match line.strip_prefix('!') {
                Some(rest) => (true, rest.trim()),
                None => (false, line),
            };
            let segments = clean_segments(body);
            if segments.is_empty() {
                continue;
            }
            patterns.push(IgnorePattern {
                exclusion,
                segments,
            });
        }
        Self { patterns }
    }

    /// Load `<root>/.dockerignore`; a missing file means no rules.
    pub fn load(root: &Path) -> Result<Self, String> {
        let path = root.join(".dockerignore");
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Self::parse(&text)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(format!("read {}: {err}", path.display())),
        }
    }

    fn has_exclusions(&self) -> bool {
        self.patterns.iter().any(|p| p.exclusion)
    }

    /// Whether the context-relative, slash-separated `path` is ignored. A
    /// pattern applies when it matches the path itself or any of its parent
    /// directories; the last applicable pattern decides.
    pub fn is_ignored(&self, path: &str) -> bool {
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let mut ignored = false;
        for pattern in &self.patterns {
            let applies =
                (1..=segments.len()).any(|len| match_segments(&pattern.segments, &segments[..len]));
            if applies {
                ignored = !pattern.exclusion;
            }
        }
        ignored
    }
}

/// Match pattern segments against path segments; a `**` segment consumes
/// any number of path segments, including none.
fn match_segments(pattern: &[String], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((head, rest)) if head == "**" => {
            (0..=path.len()).any(|skip| match_segments(rest, &path[skip..]))
        }
        Some((head, rest)) => match path.split_first() {
            Some((first, tail)) => match_segment(head, first) && match_segments(rest, tail),
            None => false,
        },
    }
}

/// Go `filepath.Match` for a single path segment. A malformed pattern (an
/// unterminated class) matches nothing, as Docker reports it as an error and
/// refuses the build rather than guessing.
fn match_segment(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = name.chars().collect();
    match_from(&p, 0, &s, 0)
}

fn match_from(p: &[char], mut pi: usize, s: &[char], mut si: usize) -> bool {
    while pi < p.len() {
        match p[pi] {
            '*' => {
                while pi < p.len() && p[pi] == '*' {
                    pi += 1;
                }
                if pi == p.len() {
                    return true;
                }
                return (si..=s.len()).any(|start| match_from(p, pi, s, start));
            }
            '?' => {
                if si >= s.len() {
                    return false;
                }
                pi += 1;
                si += 1;
            }
            '[' => {
                let Some((matched, next)) = match_class(p, pi, s.get(si).copied()) else {
                    return false;
                };
                if !matched {
                    return false;
                }
                pi = next;
                si += 1;
            }
            '\\' => {
                let Some(&lit) = p.get(pi + 1) else {
                    return false;
                };
                if s.get(si) != Some(&lit) {
                    return false;
                }
                pi += 2;
                si += 1;
            }
            lit => {
                if s.get(si) != Some(&lit) {
                    return false;
                }
                pi += 1;
                si += 1;
            }
        }
    }
    si == s.len()
}

/// Evaluate the class starting at `p[start] == '['` against `c`. Returns
/// whether it matched and the index after `]`, or `None` for a malformed
/// class or a missing character.
fn match_class(p: &[char], start: usize, c: Option<char>) -> Option<(bool, usize)> {
    let c = c?;
    let mut i = start + 1;
    let negated = matches!(p.get(i), Some('^') | Some('!'));
    if negated {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    loop {
        let ch = *p.get(i)?;
        if ch == ']' && !first {
            i += 1;
            break;
        }
        first = false;
        let lo = if ch == '\\' {
            i += 1;
            *p.get(i)?
        } else {
            ch
        };
        i += 1;
        let hi = if p.get(i) == Some(&'-') && p.get(i + 1).is_some_and(|n| *n != ']') {
            i += 1;
            let mut h = *p.get(i)?;
            if h == '\\' {
                i += 1;
                h = *p.get(i)?;
            }
            i += 1;
            h
        } else {
            lo
        };
        if lo <= c && c <= hi {
            matched = true;
        }
    }
    Some((matched != negated, i))
}

/// Result of packing a build context.
#[derive(Debug)]
pub struct PackedContext {
    /// gzip-compressed tar bytes.
    pub bytes: Vec<u8>,
    /// Number of regular files written.
    pub files: usize,
    /// Sum of regular file sizes before compression.
    pub uncompressed_bytes: u64,
    /// Context-relative paths that look like secrets. They are in the
    /// upload only when packing ran with `include_secrets`; otherwise they
    /// were left out.
    pub secrets: Vec<String>,
}

/// Whether a file looks like it holds credentials, mirroring the console
/// packer: any `.env*` file, well-known private key names and extensions, or
/// a PEM private key header within the first 16 KiB.
pub fn looks_like_secret(rel_path: &str, head: &[u8]) -> bool {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let lower = name.to_ascii_lowercase();
    if lower.starts_with(".env") {
        return true;
    }
    if matches!(
        lower.as_str(),
        "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519"
    ) {
        return true;
    }
    if [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        return true;
    }
    has_private_key_header(head)
}

/// Matches `-----BEGIN[ WORD]* PRIVATE KEY[ BLOCK]-----`.
fn has_private_key_header(head: &[u8]) -> bool {
    const BEGIN: &[u8] = b"-----BEGIN";
    let mut start = 0;
    while let Some(pos) = find(&head[start..], BEGIN) {
        let rest = &head[start + pos + BEGIN.len()..];
        let Some(end) = find(rest, b"-----") else {
            return false;
        };
        let label = &rest[..end];
        let label = label.strip_suffix(b" BLOCK").unwrap_or(label);
        if let Some(words) = label.strip_suffix(b" PRIVATE KEY") {
            if words
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b' ')
                && (words.is_empty() || words[0] == b' ')
            {
                return true;
            }
        }
        start += pos + BEGIN.len();
    }
    false
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// A `Write` sink that refuses to grow past `limit` bytes.
struct CappedVec {
    buf: Vec<u8>,
    limit: u64,
}

impl Write for CappedVec {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len() as u64 + data.len() as u64 > self.limit {
            return Err(std::io::Error::other(CONTEXT_TOO_LARGE));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

const CONTEXT_TOO_LARGE: &str = "build context exceeds the upload limit";

/// Normalize a user-supplied Dockerfile path into a context-relative,
/// slash-separated path. Absolute paths and paths that leave the context are
/// refused: the plane builds from the uploaded context only.
pub fn context_relative_dockerfile(root: &Path, dockerfile: &str) -> Result<String, String> {
    let candidate = Path::new(dockerfile);
    let rel: PathBuf = if candidate.is_absolute() {
        let root =
            std::fs::canonicalize(root).map_err(|e| format!("resolve {}: {e}", root.display()))?;
        let file =
            std::fs::canonicalize(candidate).map_err(|e| format!("resolve {dockerfile}: {e}"))?;
        file.strip_prefix(&root)
            .map_err(|_| format!("--dockerfile '{dockerfile}' is outside the build context"))?
            .to_path_buf()
    } else {
        candidate.to_path_buf()
    };
    let text = rel.to_string_lossy().replace('\\', "/");
    let segments = clean_segments(&text);
    if segments.is_empty() || segments.iter().any(|s| s == "..") {
        return Err(format!(
            "--dockerfile '{dockerfile}' must name a file inside the build context"
        ));
    }
    Ok(segments.join("/"))
}

/// Pack `root` into a gzip tar of at most `max_bytes` compressed bytes.
///
/// Entries are written in sorted order with the owner reset to 0:0, so the
/// same tree packs to the same bytes and the plane can deduplicate repeated
/// uploads by digest. Symlinks are stored as links (never followed), so a
/// link cannot pull files from outside the context into the upload. Other
/// special files (sockets, FIFOs, devices) are skipped.
pub fn pack(
    root: &Path,
    ignore: &DockerIgnore,
    always_include: &[String],
    include_secrets: bool,
    max_bytes: u64,
) -> Result<PackedContext, String> {
    let meta = std::fs::metadata(root)
        .map_err(|e| format!("read build context {}: {e}", root.display()))?;
    if !meta.is_dir() {
        return Err(format!(
            "build context {} is not a directory",
            root.display()
        ));
    }
    let sink = CappedVec {
        buf: Vec::new(),
        limit: max_bytes,
    };
    let encoder = flate2::write::GzEncoder::new(sink, flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    builder.mode(tar::HeaderMode::Deterministic);
    builder.follow_symlinks(false);
    let mut state = PackState {
        files: 0,
        uncompressed_bytes: 0,
        secrets: Vec::new(),
        include_secrets,
        entries: 0,
    };
    let result = walk(
        root,
        Path::new(""),
        ignore,
        always_include,
        &mut builder,
        &mut state,
    )
    .and_then(|_| {
        builder
            .into_inner()
            .and_then(|enc| enc.finish())
            .map_err(map_pack_error)
    });
    let sink = result?;
    Ok(PackedContext {
        bytes: sink.buf,
        files: state.files,
        uncompressed_bytes: state.uncompressed_bytes,
        secrets: state.secrets,
    })
}

struct PackState {
    files: usize,
    uncompressed_bytes: u64,
    secrets: Vec<String>,
    include_secrets: bool,
    entries: usize,
}

/// The plane's detection preview reads at most this many tar entries; the
/// console packer refuses larger contexts too.
pub const MAX_ENTRIES: usize = 20_000;

fn count_entry(state: &mut PackState) -> Result<(), String> {
    state.entries += 1;
    if state.entries > MAX_ENTRIES {
        return Err(format!(
            "build context has more than {MAX_ENTRIES} files and directories; add large or generated folders to .dockerignore"
        ));
    }
    Ok(())
}

fn map_pack_error(err: std::io::Error) -> String {
    if err.to_string().contains(CONTEXT_TOO_LARGE) {
        CONTEXT_TOO_LARGE.to_string()
    } else {
        format!("pack build context: {err}")
    }
}

fn read_head(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut head = Vec::with_capacity(16 * 1024);
    std::fs::File::open(path)
        .and_then(|f| f.take(16 * 1024).read_to_end(&mut head))
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(head)
}

fn is_forced(rel: &str, always_include: &[String]) -> bool {
    always_include.iter().any(|f| f == rel)
}

/// Whether some forced path lives below the directory `rel`.
fn forced_below(rel: &str, always_include: &[String]) -> bool {
    always_include.iter().any(|f| {
        f.strip_prefix(rel)
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn walk<W: Write>(
    root: &Path,
    rel_dir: &Path,
    ignore: &DockerIgnore,
    always_include: &[String],
    builder: &mut tar::Builder<W>,
    state: &mut PackState,
) -> Result<(), String> {
    let dir = root.join(rel_dir);
    let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(&dir)
        .map_err(|e| format!("read {}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("read {}: {e}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(format!(
                "{} has a file name that is not valid UTF-8; rename it or add it to .dockerignore",
                dir.join(entry.file_name()).display()
            ));
        };
        let rel_path = rel_dir.join(name);
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        let file_type = entry
            .file_type()
            .map_err(|e| format!("stat {}: {e}", entry.path().display()))?;
        let ignored = ignore.is_ignored(&rel) && !is_forced(&rel, always_include);
        if file_type.is_dir() {
            // An ignored directory is still walked when a `!` rule or a
            // forced file could re-include something below it.
            if ignored && !ignore.has_exclusions() && !forced_below(&rel, always_include) {
                continue;
            }
            if !ignored {
                count_entry(state)?;
                builder
                    .append_path_with_name(entry.path(), &rel)
                    .map_err(map_pack_error)?;
            }
            walk(root, &rel_path, ignore, always_include, builder, state)?;
            continue;
        }
        if ignored {
            continue;
        }
        if file_type.is_symlink() {
            count_entry(state)?;
            builder
                .append_path_with_name(entry.path(), &rel)
                .map_err(map_pack_error)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let size = entry
            .metadata()
            .map_err(|e| format!("stat {}: {e}", entry.path().display()))?
            .len();
        let head = read_head(&entry.path())?;
        if !is_forced(&rel, always_include) && looks_like_secret(&rel, &head) {
            state.secrets.push(rel.clone());
            if !state.include_secrets {
                continue;
            }
        }
        count_entry(state)?;
        builder
            .append_path_with_name(entry.path(), &rel)
            .map_err(map_pack_error)?;
        state.files += 1;
        state.uncompressed_bytes += size;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ignored(rules: &str, path: &str) -> bool {
        DockerIgnore::parse(rules).is_ignored(path)
    }

    #[test]
    fn dockerignore_basic_patterns() {
        assert!(ignored("node_modules", "node_modules"));
        assert!(ignored("node_modules", "node_modules/a/b.js"));
        assert!(!ignored("node_modules", "src/node_modules"));
        assert!(ignored("/node_modules", "node_modules/x"));
        assert!(ignored("*.log", "debug.log"));
        assert!(!ignored("*.log", "logs/debug.log"));
        assert!(ignored("**/*.log", "logs/deep/debug.log"));
        assert!(ignored("**/*.log", "debug.log"));
        assert!(ignored("temp?", "temp1"));
        assert!(!ignored("temp?", "temp12"));
        assert!(ignored("*/temp*", "a/temporary"));
        assert!(!ignored("*/temp*", "a/b/temporary"));
        assert!(ignored("doc/**/*.md", "doc/x.md"));
        assert!(ignored("doc/**/*.md", "doc/a/b/x.md"));
        assert!(ignored(".git", ".git/HEAD"));
        assert!(ignored("*", ".env"));
    }

    #[test]
    fn dockerignore_exceptions_and_order() {
        let rules = "*.md\n!README.md\n";
        assert!(ignored(rules, "CHANGES.md"));
        assert!(!ignored(rules, "README.md"));
        let rules = "*.md\n!README*.md\nREADME-secret.md\n";
        assert!(ignored(rules, "README-secret.md"));
        assert!(!ignored(rules, "README-public.md"));
        let rules = "dist\n!dist/keep.txt\n";
        assert!(ignored(rules, "dist/a.js"));
        assert!(!ignored(rules, "dist/keep.txt"));
    }

    #[test]
    fn dockerignore_comments_whitespace_and_cleaning() {
        let rules = "# comment\n\n  build  \n./out/\nfoo/../bar\n";
        assert!(ignored(rules, "build/x"));
        assert!(ignored(rules, "out/y"));
        assert!(ignored(rules, "bar"));
        assert!(!ignored(rules, "foo"));
        assert!(!ignored("../outside", "outside"));
    }

    #[test]
    fn dockerignore_classes_and_escapes() {
        assert!(ignored("file[0-9]", "file3"));
        assert!(!ignored("file[0-9]", "filex"));
        assert!(ignored("file[^0-9]", "filex"));
        assert!(ignored("file[!0-9]", "filex"));
        assert!(ignored("a\\*b", "a*b"));
        assert!(!ignored("a\\*b", "axb"));
        assert!(!ignored("bad[", "bad["));
    }

    #[test]
    fn secret_like_names() {
        for path in [
            ".env",
            "app/.env.production",
            ".env.example",
            "id_rsa",
            "certs/server.key",
            "tls.pem",
        ] {
            assert!(looks_like_secret(path, b""), "{path}");
        }
        for path in ["src/main.rs", "keys.ts", "env.md"] {
            assert!(!looks_like_secret(path, b""), "{path}");
        }
        assert!(looks_like_secret(
            "config.txt",
            b"x\n-----BEGIN RSA PRIVATE KEY-----\n"
        ));
        assert!(looks_like_secret("k", b"-----BEGIN PRIVATE KEY-----"));
        assert!(looks_like_secret(
            "k",
            b"-----BEGIN OPENSSH PRIVATE KEY BLOCK-----"
        ));
        assert!(!looks_like_secret("k", b"-----BEGIN PUBLIC KEY-----"));
        assert!(!looks_like_secret("k", b"-----BEGIN CERTIFICATE-----"));
    }

    fn entries(packed: &PackedContext) -> Vec<String> {
        let decoder = flate2::read::GzDecoder::new(packed.bytes.as_slice());
        let mut archive = tar::Archive::new(decoder);
        archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn pack_honours_dockerignore_and_forces_dockerfile() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        std::fs::write(root.join("src/main.js"), "console.log(1)").unwrap();
        std::fs::write(root.join("node_modules/pkg/index.js"), "x").unwrap();
        std::fs::write(root.join("Dockerfile"), "FROM scratch").unwrap();
        std::fs::write(root.join(".env"), "TOKEN=x").unwrap();
        std::fs::write(root.join(".dockerignore"), "node_modules\nDockerfile\n").unwrap();
        let ignore = DockerIgnore::load(root).unwrap();
        let forced = vec!["Dockerfile".to_string(), ".dockerignore".to_string()];
        let packed = pack(root, &ignore, &forced, false, 1 << 20).unwrap();
        let names = entries(&packed);
        assert!(names.contains(&"Dockerfile".to_string()), "{names:?}");
        assert!(names.contains(&"src/main.js".to_string()), "{names:?}");
        assert!(
            names.iter().all(|n| !n.starts_with("node_modules")),
            "{names:?}"
        );
        assert_eq!(packed.secrets, vec![".env".to_string()]);
        assert!(
            !names.contains(&".env".to_string()),
            "secrets are left out by default"
        );
        assert_eq!(packed.files, 3);

        let again = pack(root, &ignore, &forced, false, 1 << 20).unwrap();
        assert_eq!(packed.bytes, again.bytes, "packing must be deterministic");

        let with_secrets = pack(root, &ignore, &forced, true, 1 << 20).unwrap();
        assert!(entries(&with_secrets).contains(&".env".to_string()));
        assert_eq!(with_secrets.secrets, vec![".env".to_string()]);
    }

    #[test]
    fn pack_refuses_oversized_context() {
        let dir = tempfile::tempdir().unwrap();
        // xorshift output does not compress, so the gzip stream must exceed
        // the cap.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let noise: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        std::fs::write(dir.path().join("blob.bin"), noise).unwrap();
        match pack(dir.path(), &DockerIgnore::default(), &[], false, 10_000) {
            Err(err) => assert_eq!(err, CONTEXT_TOO_LARGE),
            Ok(packed) => panic!("packed {} bytes past the cap", packed.bytes.len()),
        }
    }

    #[test]
    fn dockerfile_path_must_stay_in_context() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            context_relative_dockerfile(dir.path(), "./docker/Dockerfile.prod").unwrap(),
            "docker/Dockerfile.prod"
        );
        assert!(context_relative_dockerfile(dir.path(), "../Dockerfile").is_err());
    }
}
