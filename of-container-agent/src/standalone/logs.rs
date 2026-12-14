//! Standalone container log collection.
//!
//! cell-controller has no Docker socket, so the runner (which does) reads
//! each instance's stdout/stderr through `GET /containers/{id}/logs` and
//! appends redacted, size-bounded records to a per-instance NDJSON spool in
//! `<standalone_dir>/logs/`. cell-controller tails the spool and ships it
//! to the plane log pipeline Workers already use (worker id
//! `ctr:<containerId>`, boot id = instance name plus the Docker container id,
//! `seq` per instance), whose `(cell, worker, boot, seq)` dedupe makes
//! re-shipping safe. The Docker id matters when a name is reused: a stopped
//! deployment can later receive the same deterministic instance name, but it
//! must never reuse the old run's `(boot, seq)` keys.
//!
//! Bounded on every axis: at most [`TAIL`] entries per instance per poll
//! (a dropped-lines marker records the gap), messages cut to
//! [`MAX_MESSAGE_CHARS`], spool rotated at [`ROTATE_BYTES`] with one
//! previous generation kept, and spools of vanished instances deleted after
//! [`ORPHAN_GRACE`].

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use super::docker::DockerApi;
use super::inputs::Inputs;
use super::naming;

pub const LOGS_DIR: &str = "logs";
pub const SPOOL_SUFFIX: &str = ".ndjson";
pub const ROTATED_SUFFIX: &str = ".ndjson.1";
pub const TAIL: usize = 500;
/// Retry size when a [`TAIL`] response does not fit the control-socket
/// response bound (json-file splits entries at 16 KiB).
const FALLBACK_TAIL: usize = 50;
pub const MAX_MESSAGE_CHARS: usize = 4096;
pub const ROTATE_BYTES: u64 = 1024 * 1024;
pub const ORPHAN_GRACE: Duration = Duration::from_secs(600);
const MIN_REDACT_LEN: usize = 4;
const LEVEL_INFER_BYTES: usize = 200;
const INPUTS_REFRESH: Duration = Duration::from_secs(30);
pub const WORKER_PREFIX: &str = "ctr:";
/// The plane truncates boot ids at 128 bytes. Keeping the full 64 hex
/// characters of the Docker id leaves 63 bytes of instance-name context plus
/// the separator, so the identity-bearing suffix is never truncated away.
const BOOT_ID_MAX: usize = 128;
const DOCKER_ID_HEX_LEN: usize = 64;
const BOOT_ID_INSTANCE_PREFIX_MAX: usize = BOOT_ID_MAX - DOCKER_ID_HEX_LEN - 1;

/// One spool line: the plane log record shape plus the nanosecond
/// timestamp the collector resumes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpoolRecord {
    pub seq: u64,
    pub worker_id: String,
    /// Instance name plus the Docker container id. Absent only in spool
    /// files written before per-create boot ids existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    pub ts_ms: i64,
    pub ts_ns: u64,
    pub level: String,
    pub kind: String,
    pub message: String,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Cursor {
    seq: u64,
    /// Timestamp of the newest collected entry.
    ts_ns: u64,
    /// How many entries at exactly `ts_ns` were collected (Docker's `since`
    /// is inclusive).
    at_ts: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub stderr: bool,
    pub ts_ns: u64,
    pub text: String,
}

/// Boot identity for one created Docker container. The instance name keeps
/// the value readable; the full Docker id makes it unique when the same
/// deterministic instance name is created again after a runner restart.
fn container_boot_id(instance_name: &str, docker_id: &str) -> Option<String> {
    if docker_id.len() != DOCKER_ID_HEX_LEN || !docker_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let prefix: String = instance_name
        .chars()
        .take(BOOT_ID_INSTANCE_PREFIX_MAX)
        .collect();
    Some(format!("{prefix}-{docker_id}"))
}

pub struct Collector<D: DockerApi> {
    docker: D,
    dir: PathBuf,
    render_inputs_dir: PathBuf,
    cursors: BTreeMap<String, Cursor>,
    inputs: Inputs,
    inputs_loaded: Option<Instant>,
}

impl<D: DockerApi> Collector<D> {
    pub fn new(docker: D, standalone_dir: &Path, render_inputs_dir: &Path) -> Self {
        Self {
            docker,
            dir: standalone_dir.join(LOGS_DIR),
            render_inputs_dir: render_inputs_dir.to_path_buf(),
            cursors: BTreeMap::new(),
            inputs: Inputs::default(),
            inputs_loaded: None,
        }
    }

    /// One collection pass over every runner-labelled instance.
    pub async fn tick(&mut self, now: Instant) {
        if let Err(error) = of_securefs::ensure_private_dir(&self.dir) {
            tracing::warn!(%error, "standalone logs dir unavailable");
            return;
        }
        let reload = match self.inputs_loaded {
            Some(at) => now.duration_since(at) >= INPUTS_REFRESH,
            None => true,
        };
        if reload {
            match Inputs::load(&self.render_inputs_dir) {
                Ok(inputs) => self.inputs = inputs,
                // Keep the previous secrets: redaction must not lapse
                // because one reload failed.
                Err(error) => tracing::warn!(%error, "log redaction inputs reload failed"),
            }
            self.inputs_loaded = Some(now);
        }
        let listed = match self.docker.list_instances().await {
            Ok(listed) => listed,
            Err(error) => {
                tracing::warn!(%error, "standalone logs: list instances failed");
                return;
            }
        };
        let mut live = BTreeSet::new();
        for instance in listed {
            if !valid_instance_name(&instance.name) {
                continue;
            }
            let (Some(tenant), Some(container)) = (
                instance.labels.get(naming::LABEL_TENANT),
                instance.labels.get(naming::LABEL_CONTAINER),
            ) else {
                continue;
            };
            live.insert(instance.name.clone());
            let Some(boot_id) = container_boot_id(&instance.name, &instance.id) else {
                tracing::warn!(
                    instance = %instance.name,
                    "standalone logs: Docker container id invalid"
                );
                continue;
            };
            let worker_id = format!("{WORKER_PREFIX}{container}");
            let secrets = redaction_list(self.inputs.tenant_secret_values(tenant));
            if let Err(error) = self
                .collect(&instance.name, &instance.id, &boot_id, &worker_id, &secrets)
                .await
            {
                tracing::warn!(instance = %instance.name, %error, "standalone logs: collect failed");
            }
        }
        self.cursors.retain(|name, _| live.contains(name));
        if let Err(error) = remove_orphans(&self.dir, &live, SystemTime::now()) {
            tracing::warn!(%error, "standalone logs: orphan cleanup failed");
        }
    }

    async fn collect(
        &mut self,
        name: &str,
        docker_id: &str,
        boot_id: &str,
        worker_id: &str,
        secrets: &[String],
    ) -> io::Result<()> {
        let spool = self.dir.join(format!("{name}{SPOOL_SUFFIX}"));
        let cursor = match self.cursors.get(name) {
            Some(cursor) => *cursor,
            None => recover_cursor(&self.dir, name)?,
        };
        let mut tail = TAIL;
        // Read by id, not by name: a remove/create race may already have
        // reused the name, and lines from that newer container must never be
        // stamped with the listed container's boot id.
        let body = match self.docker.logs(docker_id, cursor.ts_ns, tail).await {
            Ok(body) => body,
            Err(_) => {
                tail = FALLBACK_TAIL;
                self.docker.logs(docker_id, cursor.ts_ns, tail).await?
            }
        };
        let Some(body) = body else {
            self.cursors.insert(name.to_string(), cursor);
            return Ok(());
        };
        let entries = parse_stream(&body);
        let (records, next) = build_records(cursor, &entries, tail, worker_id, boot_id, secrets);
        if !records.is_empty() {
            append(&spool, &records)?;
        }
        self.cursors.insert(name.to_string(), next);
        Ok(())
    }
}

/// Turn freshly read entries into spool records, skipping entries the
/// cursor already covers and marking a gap when the tail cut some off.
fn build_records(
    cursor: Cursor,
    entries: &[Entry],
    tail: usize,
    worker_id: &str,
    boot_id: &str,
    secrets: &[String],
) -> (Vec<SpoolRecord>, Cursor) {
    let mut next = cursor;
    let mut records = Vec::new();
    // Entries at exactly the cursor timestamp are skipped up to the count
    // already collected; anything older than the cursor is a repeat.
    let mut skip_at_ts = cursor.at_ts;
    let fresh: Vec<&Entry> = entries
        .iter()
        .filter(|entry| {
            if cursor.seq == 0 {
                return true;
            }
            if entry.ts_ns < cursor.ts_ns {
                return false;
            }
            if entry.ts_ns == cursor.ts_ns && skip_at_ts > 0 {
                skip_at_ts -= 1;
                return false;
            }
            true
        })
        .collect();
    let gap = cursor.seq > 0
        && entries.len() >= tail
        && entries
            .first()
            .is_some_and(|first| first.ts_ns > cursor.ts_ns);
    if gap {
        let ts_ns = fresh.first().map_or(cursor.ts_ns, |entry| entry.ts_ns);
        next.seq += 1;
        records.push(SpoolRecord {
            seq: next.seq,
            worker_id: worker_id.to_string(),
            boot_id: Some(boot_id.to_string()),
            ts_ms: (ts_ns / 1_000_000) as i64,
            ts_ns,
            level: "warn".into(),
            kind: "system".into(),
            message: format!(
                "log lines dropped: the container wrote more than {tail} lines between collections"
            ),
            truncated: false,
        });
    }
    for entry in fresh {
        let (message, truncated) = clean_message(&entry.text, secrets);
        next.seq += 1;
        if entry.ts_ns == next.ts_ns {
            next.at_ts += 1;
        } else {
            next.ts_ns = entry.ts_ns;
            next.at_ts = 1;
        }
        records.push(SpoolRecord {
            seq: next.seq,
            worker_id: worker_id.to_string(),
            boot_id: Some(boot_id.to_string()),
            ts_ms: (entry.ts_ns / 1_000_000) as i64,
            ts_ns: entry.ts_ns,
            level: infer_level(&message).into(),
            kind: if entry.stderr { "stderr" } else { "stdout" }.into(),
            message,
            truncated,
        });
    }
    (records, next)
}

/// Instance names are runner-generated (`ofc-…`); anything else is never a
/// spool file name.
pub fn valid_instance_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.starts_with("ofc-")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn redaction_list(mut secrets: Vec<String>) -> Vec<String> {
    secrets.retain(|secret| secret.len() >= MIN_REDACT_LEN);
    // Longest first so a secret containing another is replaced whole.
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets.dedup();
    secrets
}

fn clean_message(text: &str, secrets: &[String]) -> (String, bool) {
    let mut message = text.to_string();
    for secret in secrets {
        if message.contains(secret.as_str()) {
            message = message.replace(secret.as_str(), "[REDACTED]");
        }
    }
    match message.char_indices().nth(MAX_MESSAGE_CHARS) {
        Some((cut, _)) => {
            message.truncate(cut);
            (message, true)
        }
        None => (message, false),
    }
}

fn infer_level(message: &str) -> &'static str {
    let prefix = bounded_prefix(message, LEVEL_INFER_BYTES);
    infer_json_level(prefix, prefix.len() < message.len())
        .or_else(|| infer_logfmt_level(prefix))
        .or_else(|| infer_prefix_level(prefix))
        .unwrap_or("info")
}

fn bounded_prefix(message: &str, max_bytes: usize) -> &str {
    if message.len() <= max_bytes {
        return message;
    }
    let mut end = max_bytes;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    &message[..end]
}

fn json_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                if index + 1 >= bytes.len() {
                    return None;
                }
                index += 2;
            }
            b'"' => return Some(index + 1),
            0x00..=0x1f => return None,
            _ => index += 1,
        }
    }
    None
}

fn json_string_value(bytes: &[u8], start: usize, end: usize) -> Option<String> {
    serde_json::from_slice::<String>(&bytes[start..end]).ok()
}

fn json_skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while bytes.get(pos).is_some_and(|b| b.is_ascii_whitespace()) {
        pos += 1;
    }
    pos
}

fn json_level_value_at(bytes: &[u8], pos: usize) -> Option<&'static str> {
    match *bytes.get(pos)? {
        b'"' => {
            let end = json_string_end(bytes, pos)?;
            let value = json_string_value(bytes, pos, end)?;
            canonical_level(&value)
        }
        b'-' | b'0'..=b'9' => {
            let end = bytes[pos..]
                .iter()
                .position(|b| b.is_ascii_whitespace() || matches!(b, b',' | b'}' | b']'))
                .map_or(bytes.len(), |offset| pos + offset);
            let token = std::str::from_utf8(&bytes[pos..end]).ok()?;
            numeric_level(token)
        }
        _ => None,
    }
}

fn scan_json_level(bytes: &[u8]) -> Option<&'static str> {
    let mut pos = json_skip_ws(bytes, 0);
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    pos += 1;
    let mut depth = 1usize;
    let mut log_depth = None;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => {
                let end = json_string_end(bytes, pos)?;
                let after = json_skip_ws(bytes, end);
                if bytes.get(after) == Some(&b':') {
                    let key = json_string_value(bytes, pos, end)?;
                    let value_pos = json_skip_ws(bytes, after + 1);
                    let recognized = if depth == 1 {
                        is_json_level_key(&key)
                    } else {
                        log_depth == Some(depth) && key.eq_ignore_ascii_case("level")
                    };
                    if recognized {
                        if let Some(level) = json_level_value_at(bytes, value_pos) {
                            return Some(level);
                        }
                    }
                    if depth == 1
                        && key.eq_ignore_ascii_case("log")
                        && bytes.get(value_pos) == Some(&b'{')
                    {
                        log_depth = Some(depth + 1);
                    }
                }
                pos = end;
            }
            b'{' | b'[' => {
                depth += 1;
                pos += 1;
            }
            b'}' | b']' => {
                if bytes[pos] == b'}' && log_depth == Some(depth) {
                    log_depth = None;
                }
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
                pos += 1;
            }
            _ => pos += 1,
        }
    }
    None
}

fn infer_json_level(prefix: &str, truncated: bool) -> Option<&'static str> {
    let prefix = prefix.trim_start();
    if !prefix.starts_with('{') {
        return None;
    }
    let bytes = prefix.as_bytes();
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(_) => {}
        Err(error) if error.is_eof() && truncated => {}
        Err(_) => return None,
    }
    scan_json_level(bytes)
}

fn is_json_level_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("level")
        || key.eq_ignore_ascii_case("severity")
        || key.eq_ignore_ascii_case("lvl")
        || key.eq_ignore_ascii_case("log.level")
}

fn infer_logfmt_level(prefix: &str) -> Option<&'static str> {
    for token in prefix.split_ascii_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        if !key.eq_ignore_ascii_case("level") && !key.eq_ignore_ascii_case("lvl") {
            continue;
        }
        if let Some(level) = canonical_level(value.trim_matches('"')) {
            return Some(level);
        }
    }
    None
}

fn infer_prefix_level(prefix: &str) -> Option<&'static str> {
    let mut tokens = prefix.split_ascii_whitespace().take(8);
    let first = tokens.next()?;
    if let Some(level) = level_token(first) {
        return Some(level);
    }
    if !is_timestamp_start(first) {
        return None;
    }
    for token in tokens {
        if let Some(level) = level_token(token) {
            return Some(level);
        }
        if is_time_token(token) || is_timezone_token(token) || is_pid_token(token) {
            continue;
        }
        return None;
    }
    None
}

fn level_token(token: &str) -> Option<&'static str> {
    let token = token.trim_end_matches(':');
    let token = match token.as_bytes().first() {
        Some(b'[') => token.find(']').map_or(token, |close| &token[1..close]),
        Some(b'(') => token.find(')').map_or(token, |close| &token[1..close]),
        _ => token,
    };
    canonical_level(token.split(':').next().unwrap_or(token))
}

fn canonical_level(value: &str) -> Option<&'static str> {
    match value.to_ascii_lowercase().as_str() {
        "trace" | "debug" => Some("debug"),
        "info" | "notice" | "log" => Some("info"),
        "warn" | "warning" => Some("warn"),
        "error" | "err" | "fatal" | "panic" | "critical" | "crit" | "alert" | "emerg" => {
            Some("error")
        }
        _ => None,
    }
}

fn numeric_level(value: &str) -> Option<&'static str> {
    match value {
        "10" | "20" => Some("debug"),
        "30" => Some("info"),
        "40" => Some("warn"),
        "50" | "60" => Some("error"),
        _ => None,
    }
}

fn is_timestamp_start(token: &str) -> bool {
    let token = token.trim_start_matches('[').trim_end_matches(']');
    is_date_token(token) || parse_rfc3339_ns(token).is_some()
}

fn is_date_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 10
        && bytes[4] == bytes[7]
        && matches!(bytes[4], b'-' | b'/')
        && bytes
            .iter()
            .enumerate()
            .all(|(index, b)| index == 4 || index == 7 || b.is_ascii_digit())
}

fn is_time_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= 8
        && bytes[..2].iter().all(u8::is_ascii_digit)
        && bytes[2] == b':'
        && bytes[3..5].iter().all(u8::is_ascii_digit)
        && bytes[5] == b':'
        && bytes[6..8].iter().all(u8::is_ascii_digit)
        && (bytes.len() == 8
            || (matches!(bytes[8], b'.' | b',') && bytes[9..].iter().all(u8::is_ascii_digit)))
}

fn is_timezone_token(token: &str) -> bool {
    if token.eq_ignore_ascii_case("utc")
        || token.eq_ignore_ascii_case("gmt")
        || token.eq_ignore_ascii_case("z")
    {
        return true;
    }
    let bytes = token.as_bytes();
    if matches!(bytes.first(), Some(b'+') | Some(b'-')) {
        let rest = &bytes[1..];
        return (matches!(rest.len(), 2 | 4) && rest.iter().all(u8::is_ascii_digit))
            || (rest.len() == 5
                && rest[2] == b':'
                && rest
                    .iter()
                    .enumerate()
                    .all(|(index, b)| index == 2 || b.is_ascii_digit()));
    }
    (2..=5).contains(&bytes.len()) && bytes.iter().all(|b| b.is_ascii_uppercase())
}

fn is_pid_token(token: &str) -> bool {
    token
        .strip_prefix('[')
        .and_then(|token| token.strip_suffix(']'))
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
}

/// Split a Docker logs body into entries. Multiplexed (non-TTY) bodies are
/// 8-byte-header frames; a TTY body is a raw line stream (all stdout).
pub fn parse_stream(body: &[u8]) -> Vec<Entry> {
    let mut entries = Vec::new();
    if is_multiplexed(body) {
        let mut rest = body;
        while rest.len() >= 8 {
            let stream = rest[0];
            let size = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
            let Some(payload) = rest.get(8..8 + size) else {
                break;
            };
            rest = &rest[8 + size..];
            push_lines(&mut entries, stream == 2, payload);
        }
    } else {
        push_lines(&mut entries, false, body);
    }
    entries
}

fn is_multiplexed(body: &[u8]) -> bool {
    body.len() >= 8 && body[0] <= 2 && body[1..4] == [0, 0, 0]
}

fn push_lines(entries: &mut Vec<Entry>, stderr: bool, payload: &[u8]) {
    let text = String::from_utf8_lossy(payload);
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let (ts_ns, text) = match line.split_once(' ') {
            Some((stamp, text)) => match parse_rfc3339_ns(stamp) {
                Some(ts) => (ts, text),
                None => continue,
            },
            None => match parse_rfc3339_ns(line) {
                // A timestamped empty line.
                Some(ts) => (ts, ""),
                None => continue,
            },
        };
        entries.push(Entry {
            stderr,
            ts_ns,
            text: text.to_string(),
        });
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)` → unix nanoseconds.
pub fn parse_rfc3339_ns(stamp: &str) -> Option<u64> {
    let bytes = stamp.as_bytes();
    if bytes.len() < 20 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = stamp.get(range)?;
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    if second > 60 {
        return None;
    }
    let mut rest = &stamp[19..];
    let mut nanos: u64 = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        for (index, b) in fraction.bytes().take(digits).enumerate() {
            if index < 9 {
                nanos = nanos * 10 + u64::from(b - b'0');
            }
        }
        for _ in digits..9 {
            nanos *= 10;
        }
        rest = &fraction[digits..];
    }
    let offset_secs: i64 = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            if rest.len() != 6 || rest.as_bytes()[3] != b':' {
                return None;
            }
            let hours: i64 = rest.get(1..3)?.parse().ok()?;
            let minutes: i64 = rest.get(4..6)?.parse().ok()?;
            sign * (hours * 3600 + minutes * 60)
        }
    };
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs;
    if secs < 0 {
        return None;
    }
    (secs as u64).checked_mul(1_000_000_000)?.checked_add(nanos)
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn append(spool: &Path, records: &[SpoolRecord]) -> io::Result<()> {
    let mut buffer = Vec::new();
    for record in records {
        serde_json::to_writer(&mut buffer, record).map_err(io::Error::other)?;
        buffer.push(b'\n');
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(spool)?;
    file.write_all(&buffer)?;
    let size = file.metadata()?.len();
    drop(file);
    if size >= ROTATE_BYTES {
        let rotated = spool.with_extension("ndjson.1");
        std::fs::rename(spool, rotated)?;
    }
    Ok(())
}

/// Resume after a runner restart from the newest spool record, so the
/// next poll neither repeats nor reorders entries.
fn recover_cursor(dir: &Path, name: &str) -> io::Result<Cursor> {
    for suffix in [SPOOL_SUFFIX, ROTATED_SUFFIX] {
        let path = dir.join(format!("{name}{suffix}"));
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let records: Vec<SpoolRecord> = bytes
            .split(|b| *b == b'\n')
            .filter_map(|line| serde_json::from_slice(line).ok())
            .collect();
        let Some(last) = records.last() else {
            continue;
        };
        let at_ts = records
            .iter()
            .rev()
            .take_while(|record| record.ts_ns == last.ts_ns && record.kind != "system")
            .count();
        return Ok(Cursor {
            seq: last.seq,
            ts_ns: last.ts_ns,
            at_ts,
        });
    }
    Ok(Cursor::default())
}

fn remove_orphans(dir: &Path, live: &BTreeSet<String>, now: SystemTime) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Some(instance) = file_name
            .strip_suffix(ROTATED_SUFFIX)
            .or_else(|| file_name.strip_suffix(SPOOL_SUFFIX))
        else {
            continue;
        };
        if live.contains(instance) {
            continue;
        }
        let meta = entry.metadata()?;
        let idle = meta
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .unwrap_or_default();
        if idle >= ORPHAN_GRACE {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn frame(stream: u8, payload: &str) -> Vec<u8> {
        let mut out = vec![stream, 0, 0, 0];
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload.as_bytes());
        out
    }

    const T0: &str = "2026-12-05T10:00:00.000000001Z";
    const T1: &str = "2026-12-05T10:00:01.5Z";

    #[test]
    fn parses_timestamps() {
        assert_eq!(parse_rfc3339_ns("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_ns("1970-01-01T00:00:01.000000002Z"),
            Some(1_000_000_002)
        );
        assert_eq!(
            parse_rfc3339_ns("2000-03-01T00:00:00Z"),
            Some(951_868_800 * 1_000_000_000)
        );
        assert_eq!(
            parse_rfc3339_ns("1970-01-01T01:00:00+01:00"),
            parse_rfc3339_ns("1970-01-01T00:00:00Z")
        );
        assert_eq!(
            parse_rfc3339_ns("1970-01-01T00:00:00.5Z"),
            Some(500_000_000)
        );
        assert_eq!(parse_rfc3339_ns("not a time"), None);
        assert_eq!(parse_rfc3339_ns("2026-13-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_ns("2026-01-01T00:00:00"), None);
    }

    #[test]
    fn demuxes_frames_and_raw_streams() {
        let mut body = frame(1, &format!("{T0} hello\n"));
        body.extend(frame(2, &format!("{T1} oops\r\n")));
        let entries = parse_stream(&body);
        assert_eq!(
            entries,
            vec![
                Entry {
                    stderr: false,
                    ts_ns: parse_rfc3339_ns(T0).unwrap(),
                    text: "hello".into()
                },
                Entry {
                    stderr: true,
                    ts_ns: parse_rfc3339_ns(T1).unwrap(),
                    text: "oops".into()
                },
            ]
        );
        let raw = format!("{T0} a\n{T1} b\n");
        let entries = parse_stream(raw.as_bytes());
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|entry| !entry.stderr));
        // Truncated trailing frame is ignored, not mis-parsed.
        let mut cut = frame(1, &format!("{T0} x\n"));
        cut.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 99, b'y']);
        assert_eq!(parse_stream(&cut).len(), 1);
    }

    #[test]
    fn redacts_and_truncates() {
        let secrets = redaction_list(vec!["abc".into(), "hunter2".into(), "hunter2x".into()]);
        let (message, truncated) = clean_message("pw=hunter2x and hunter2 and abc", &secrets);
        assert_eq!(message, "pw=[REDACTED] and [REDACTED] and abc");
        assert!(!truncated);
        let long = "é".repeat(MAX_MESSAGE_CHARS + 10);
        let (message, truncated) = clean_message(&long, &[]);
        assert_eq!(message.chars().count(), MAX_MESSAGE_CHARS);
        assert!(truncated);
    }

    #[test]
    fn infers_json_levels() {
        let cases = [
            (r#"{"level":"error"}"#, "error"),
            (r#"{"severity":"warning"}"#, "warn"),
            (r#"{"lvl":"debug"}"#, "debug"),
            (r#"{"log.level":"info"}"#, "info"),
            (r#"{"log":{"level":"fatal"}}"#, "error"),
            (r#"{"LEVEL":"WaRn"}"#, "warn"),
        ];
        for (line, want) in cases {
            assert_eq!(infer_level(line), want, "{line}");
        }
        for (number, want) in [
            (10, "debug"),
            (20, "debug"),
            (30, "info"),
            (40, "warn"),
            (50, "error"),
            (60, "error"),
        ] {
            let line = format!(r#"{{"level":{number}}}"#);
            assert_eq!(infer_level(&line), want, "{line}");
        }
        assert_eq!(infer_level(r#"{"lvl":40}"#), "warn");
        assert_eq!(infer_level(r#"{"level":15}"#), "info");
        assert_eq!(infer_level(r#"{"meta":{"level":"error"}}"#), "info");
        assert_eq!(
            infer_level(r#"{"meta":{"level":"error"},"level":"warn"}"#),
            "warn"
        );
    }

    #[test]
    fn infers_logfmt_levels() {
        let cases = [
            ("level=error write failed", "error"),
            ("ts=2026-12-05T10:00:00Z lvl=warn cache stale", "warn"),
            (r#"level="debug" request complete"#, "debug"),
            ("msg=started level=INFO", "info"),
        ];
        for (line, want) in cases {
            assert_eq!(infer_level(line), want, "{line}");
        }
    }

    #[test]
    fn infers_common_prefix_levels() {
        let cases = [
            ("ERROR boot failed", "error"),
            ("ERROR:boot failed", "error"),
            ("ERR boot failed", "error"),
            ("FATAL boot failed", "error"),
            ("PANIC boot failed", "error"),
            ("CRITICAL boot failed", "error"),
            ("WARN boot may fail", "warn"),
            ("WARNING boot may fail", "warn"),
            ("INFO booted", "info"),
            ("DEBUG boot detail", "debug"),
            ("TRACE boot detail", "debug"),
            ("[error] boot failed", "error"),
            ("[ERROR]:boot failed", "error"),
            ("(warning) boot may fail", "warn"),
            ("2026-12-05T10:00:00Z INFO booted", "info"),
            ("2026-12-05T10:00:00.123Z [error] boot failed", "error"),
        ];
        for (line, want) in cases {
            assert_eq!(infer_level(line), want, "{line}");
        }
        assert_eq!(infer_level("40 users connected"), "info");
    }

    #[test]
    fn infers_postgres_and_nginx_levels() {
        let cases = [
            (
                "2026-12-05 10:00:00.000 UTC [123] LOG: database system is ready",
                "info",
            ),
            (
                "2026-12-05 10:00:00 UTC [123] ERROR: duplicate key value",
                "error",
            ),
            (
                "2026-12-05 10:00:00 UTC [123] FATAL: password authentication failed",
                "error",
            ),
            (
                "2026-12-05 10:00:00 UTC [123] PANIC: could not write to file",
                "error",
            ),
            (
                "2026/12/05 10:00:00 [error] 123#123: *1 open() failed",
                "error",
            ),
            (
                "2026/12/05 10:00:00 [notice] 123#123: signal process started",
                "info",
            ),
            (
                "2026/12/05 10:00:00 [emerg] 123#123: bind() failed",
                "error",
            ),
        ];
        for (line, want) in cases {
            assert_eq!(infer_level(line), want, "{line}");
        }
    }

    #[test]
    fn malformed_json_falls_through_without_panicking() {
        for line in [
            "{",
            r#"{"level":"#,
            r#"{"level":"error""#,
            r#"{"level":"error" broken"#,
            r#"{"level":error}"#,
        ] {
            assert_eq!(infer_level(line), "info", "{line}");
        }
        assert_eq!(infer_level(r#"{"broken":true} level=warn"#), "warn");
    }

    #[test]
    fn level_inference_is_bounded() {
        let far_prefix = format!("{} ERROR too late", "x".repeat(LEVEL_INFER_BYTES + 10));
        assert_eq!(infer_level(&far_prefix), "info");
        let json_near = format!(
            r#"{{"level":"error","message":"{}"}}"#,
            "x".repeat(MAX_MESSAGE_CHARS)
        );
        assert_eq!(infer_level(&json_near), "error");
        let json_far = format!(
            r#"{{"message":"{}","level":"error"}}"#,
            "x".repeat(MAX_MESSAGE_CHARS)
        );
        assert_eq!(infer_level(&json_far), "info");
    }

    #[test]
    fn streams_fall_back_to_info_and_keep_their_kind() {
        let mut stderr_info = entry(20, "INFO stderr health check");
        stderr_info.stderr = true;
        let mut stderr_plain = entry(40, "plain stderr line");
        stderr_plain.stderr = true;
        let entries = [
            entry(10, "ERROR stdout failure"),
            stderr_info,
            entry(30, "plain stdout line"),
            stderr_plain,
        ];
        let (records, _) = build_records(Cursor::default(), &entries, TAIL, "ctr:c1", "boot", &[]);
        let observed: Vec<_> = records
            .iter()
            .map(|record| {
                (
                    record.level.as_str(),
                    record.kind.as_str(),
                    record.message.as_str(),
                )
            })
            .collect();
        assert_eq!(
            observed,
            [
                ("error", "stdout", "ERROR stdout failure"),
                ("info", "stderr", "INFO stderr health check"),
                ("info", "stdout", "plain stdout line"),
                ("info", "stderr", "plain stderr line"),
            ]
        );
    }

    #[test]
    fn level_inference_uses_the_redacted_message() {
        let secrets = redaction_list(vec!["ERROR".into()]);
        let mut stderr = entry(10, "ERROR failed");
        stderr.stderr = true;
        let (records, _) = build_records(
            Cursor::default(),
            &[stderr],
            TAIL,
            "ctr:c1",
            "boot",
            &secrets,
        );
        assert_eq!(records[0].message, "[REDACTED] failed");
        assert_eq!(records[0].level, "info");
        assert_eq!(records[0].kind, "stderr");
    }

    fn entry(ts_ns: u64, text: &str) -> Entry {
        Entry {
            stderr: false,
            ts_ns,
            text: text.into(),
        }
    }

    #[test]
    fn skips_entries_the_cursor_already_covers() {
        let first = [entry(10, "a"), entry(20, "b"), entry(20, "c")];
        let (records, cursor) =
            build_records(Cursor::default(), &first, TAIL, "ctr:c1", "boot", &[]);
        assert_eq!(records.len(), 3);
        assert_eq!(
            cursor,
            Cursor {
                seq: 3,
                ts_ns: 20,
                at_ts: 2
            }
        );
        // `since` is inclusive: the next poll repeats both entries at 20.
        let second = [
            entry(20, "b"),
            entry(20, "c"),
            entry(20, "d"),
            entry(30, "e"),
        ];
        let (records, cursor) = build_records(cursor, &second, TAIL, "ctr:c1", "boot", &[]);
        let messages: Vec<_> = records.iter().map(|r| r.message.as_str()).collect();
        assert_eq!(messages, ["d", "e"]);
        assert_eq!(records[0].seq, 4);
        assert_eq!(
            cursor,
            Cursor {
                seq: 5,
                ts_ns: 30,
                at_ts: 1
            }
        );
        let (records, unchanged) =
            build_records(cursor, &[entry(30, "e")], TAIL, "ctr:c1", "boot", &[]);
        assert!(records.is_empty());
        assert_eq!(unchanged, cursor);
    }

    #[test]
    fn marks_a_gap_when_the_tail_cut_entries() {
        let cursor = Cursor {
            seq: 7,
            ts_ns: 5,
            at_ts: 1,
        };
        let entries = [entry(10, "x"), entry(11, "y")];
        let (records, next) = build_records(cursor, &entries, 2, "ctr:c1", "boot", &[]);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].kind, "system");
        assert_eq!(records[0].level, "warn");
        assert_eq!(records[0].seq, 8);
        assert_eq!(records[2].seq, 10);
        assert_eq!(next.seq, 10);
        // A full page that starts at the cursor is not a gap.
        let entries = [entry(5, "old"), entry(11, "y")];
        let (records, _) = build_records(cursor, &entries, 2, "ctr:c1", "boot", &[]);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, "stdout");
    }

    #[test]
    fn spool_appends_rotates_and_recovers_the_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let name = "ofc-abc-def-r0-g1";
        let spool = dir.path().join(format!("{name}{SPOOL_SUFFIX}"));
        let (records, _) = build_records(
            Cursor::default(),
            &[entry(10, "a"), entry(10, "b")],
            TAIL,
            "ctr:c1",
            "boot",
            &[],
        );
        append(&spool, &records).unwrap();
        let mode = std::fs::metadata(&spool).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            recover_cursor(dir.path(), name).unwrap(),
            Cursor {
                seq: 2,
                ts_ns: 10,
                at_ts: 2
            }
        );
        let big = "z".repeat(MAX_MESSAGE_CHARS);
        let mut cursor = Cursor {
            seq: 2,
            ts_ns: 10,
            at_ts: 2,
        };
        while spool.exists() {
            let (records, next) = build_records(
                cursor,
                &[entry(cursor.ts_ns + 1, &big)],
                TAIL,
                "ctr:c1",
                "boot",
                &[],
            );
            append(&spool, &records).unwrap();
            cursor = next;
        }
        assert!(dir.path().join(format!("{name}{ROTATED_SUFFIX}")).exists());
        // With only the rotated generation left, it still recovers.
        assert_eq!(recover_cursor(dir.path(), name).unwrap(), cursor);
        assert_eq!(
            recover_cursor(dir.path(), "ofc-none").unwrap(),
            Cursor::default()
        );
    }

    #[test]
    fn orphan_spools_are_removed_after_the_grace() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ofc-live.ndjson"), "").unwrap();
        std::fs::write(dir.path().join("ofc-gone.ndjson"), "").unwrap();
        std::fs::write(dir.path().join("ofc-gone.ndjson.1"), "").unwrap();
        std::fs::write(dir.path().join("unrelated"), "").unwrap();
        let live: BTreeSet<String> = ["ofc-live".to_string()].into();
        remove_orphans(dir.path(), &live, SystemTime::now()).unwrap();
        assert!(dir.path().join("ofc-gone.ndjson").exists());
        remove_orphans(dir.path(), &live, SystemTime::now() + ORPHAN_GRACE).unwrap();
        assert!(!dir.path().join("ofc-gone.ndjson").exists());
        assert!(!dir.path().join("ofc-gone.ndjson.1").exists());
        assert!(dir.path().join("ofc-live.ndjson").exists());
        assert!(dir.path().join("unrelated").exists());
    }

    #[tokio::test]
    async fn collector_spools_redacted_records_per_instance() {
        use super::super::docker::mock::{MockContainer, MockDocker};
        let standalone = tempfile::tempdir().unwrap();
        let inputs = tempfile::tempdir().unwrap();
        let render = inputs.path().join(super::super::inputs::RENDER_INPUTS_FILE);
        std::fs::write(
            &render,
            r#"{"secrets":{"t1":{"ctrsec:c1:DB":"s3cretvalue"}}}"#,
        )
        .unwrap();
        std::fs::set_permissions(&render, std::fs::Permissions::from_mode(0o600)).unwrap();
        let docker = MockDocker::default();
        let name = "ofc-0123456789abcdef-01234567-r0-g1";
        {
            let mut state = docker.state();
            state.containers.insert(
                name.into(),
                MockContainer {
                    body: serde_json::json!({"Labels": {
                        naming::LABEL_TENANT: "t1",
                        naming::LABEL_CONTAINER: "c1",
                    }}),
                    id: "a".repeat(64),
                    running: true,
                    exit_code: 0,
                    archives: Vec::new(),
                },
            );
            let mut body = frame(1, &format!("{T0} connecting with s3cretvalue\n"));
            body.extend(frame(2, &format!("{T1} failed\n")));
            state.logs.insert(name.into(), body);
        }
        let mut collector = Collector::new(docker.clone(), standalone.path(), inputs.path());
        collector.tick(Instant::now()).await;
        // A second pass re-reads the same body and must not duplicate it.
        collector.tick(Instant::now()).await;
        let spool = standalone
            .path()
            .join(LOGS_DIR)
            .join(format!("{name}{SPOOL_SUFFIX}"));
        let text = std::fs::read_to_string(&spool).unwrap();
        let records: Vec<SpoolRecord> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].worker_id, "ctr:c1");
        assert_eq!(
            records[0].boot_id.as_deref(),
            container_boot_id(name, &"a".repeat(64)).as_deref()
        );
        assert_eq!(records[0].message, "connecting with [REDACTED]");
        assert_eq!(
            (
                records[1].seq,
                records[1].kind.as_str(),
                records[1].level.as_str()
            ),
            (2, "stderr", "info")
        );
        let dir_mode = std::fs::metadata(standalone.path().join(LOGS_DIR))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700);
        // A fresh collector (runner restart) resumes from the spool.
        let mut restarted = Collector::new(docker, standalone.path(), inputs.path());
        restarted.tick(Instant::now()).await;
        assert_eq!(std::fs::read_to_string(&spool).unwrap(), text);
    }

    #[test]
    fn boot_ids_keep_the_full_docker_id_inside_the_plane_bound() {
        let docker_id = "e".repeat(64);
        let instance = format!("ofc-{}", "a".repeat(124));
        let boot = container_boot_id(&instance, &docker_id).unwrap();
        assert_eq!(boot.len(), 128);
        assert!(boot.ends_with(&docker_id));
        assert!(container_boot_id(&instance, "short").is_none());
        assert!(container_boot_id(&instance, &"g".repeat(64)).is_none());
    }

    #[tokio::test]
    async fn a_recreated_instance_gets_a_fresh_log_boot_id() {
        use super::super::docker::mock::MockDocker;
        let standalone = tempfile::tempdir().unwrap();
        let inputs = tempfile::tempdir().unwrap();
        let render = inputs.path().join(super::super::inputs::RENDER_INPUTS_FILE);
        std::fs::write(&render, r#"{"secrets":{}}"#).unwrap();
        std::fs::set_permissions(&render, std::fs::Permissions::from_mode(0o600)).unwrap();
        let docker = MockDocker::default();
        let mut docker_api = docker.clone();
        let name = "ofc-0123456789abcdef-01234567-r0-g0";
        let body = serde_json::json!({"Labels": {
            naming::LABEL_TENANT: "t1",
            naming::LABEL_CONTAINER: "c1",
        }});
        let spool = standalone
            .path()
            .join(LOGS_DIR)
            .join(format!("{name}{SPOOL_SUFFIX}"));
        docker_api.create(name, &body).await.unwrap();
        docker
            .state()
            .logs
            .insert(name.into(), frame(1, &format!("{T0} first\n")));
        let mut collector = Collector::new(docker.clone(), standalone.path(), inputs.path());
        collector.tick(Instant::now()).await;
        let first: SpoolRecord = serde_json::from_str(
            std::fs::read_to_string(&spool)
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(first.seq, 1);

        // The failure mode is a runner restart followed by a create that
        // reuses the deterministic instance name after the old spool aged
        // out. The replacement collector therefore starts with no cursor.
        docker_api.remove(name).await.unwrap();
        std::fs::remove_file(&spool).unwrap();
        drop(collector);
        docker_api.create(name, &body).await.unwrap();
        docker
            .state()
            .logs
            .insert(name.into(), frame(1, &format!("{T1} second\n")));
        let second_id = docker.state().containers[name].id.clone();
        let mut collector = Collector::new(docker.clone(), standalone.path(), inputs.path());
        collector.tick(Instant::now()).await;
        assert_eq!(
            docker.state().log_requests.last().map(String::as_str),
            Some(second_id.as_str()),
            "the replacement must be read by Docker id, not by its reused name"
        );

        let second: SpoolRecord = serde_json::from_str(
            std::fs::read_to_string(&spool)
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let first_boot = first.boot_id.as_deref().unwrap();
        let second_boot = second.boot_id.as_deref().unwrap();
        assert_eq!(second.seq, 1);
        assert_ne!(first_boot, second_boot);
        assert!(first_boot.starts_with(name));
        assert!(second_boot.starts_with(name));

        // Model the plane's persistent conflict key: the restarted sequence
        // is a fresh row, not a duplicate of the previous container's row.
        let mut stored = std::collections::BTreeMap::new();
        stored.insert((first_boot.to_string(), first.seq), "first");
        assert_eq!(
            stored.insert((second_boot.to_string(), second.seq), "second"),
            None
        );
        assert_eq!(stored.len(), 2);
    }

    #[test]
    fn instance_names_are_safe_file_names() {
        assert!(valid_instance_name("ofc-0123abcd-ef-r0-g2"));
        assert!(!valid_instance_name("../ofc"));
        assert!(!valid_instance_name("ofc-a/b"));
        assert!(!valid_instance_name("other"));
    }
}
