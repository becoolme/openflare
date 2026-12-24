//! Read-only worker-log tail client (`of logs`, `of dev` output).
//!
//! The host log hub (`of-host/src/logs.rs`) exposes
//! `POST /v1/logs/tail` on its loopback/pod control listener —
//! non-consuming, per-worker, already redacted and control-sanitized
//! at ingest. Rendering escapes any control characters that still
//! arrive from a peer, as a last line of defense. This client
//! resolves the `controlListen` address from `config/of-host.toml`
//! and polls with a `(bootId, nextSeq)` cursor: a host restart resets
//! the cursor to 0 instead of silently skipping records.

use std::io::{Read, Write};
use std::path::Path;

use serde::Deserialize;

use crate::LocalError;

/// One buffered record as the hub serializes it.
#[derive(Debug, Clone, serde::Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TailRecord {
    pub seq: u64,
    pub worker_id: String,
    pub ts_ms: i64,
    /// debug | info | log | warn | error | platform
    pub level: String,
    /// log | exception | outcome | platform
    pub kind: String,
    pub message: String,
    /// Per-invocation correlation id, when the record carries one.
    /// Kept out of the human line so `of dev` output is unchanged; JSON
    /// output preserves it verbatim for request-id lookups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub truncated: bool,
}

/// Wire body of `POST /v1/logs/tail`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TailResponse {
    pub boot_id: String,
    pub records: Vec<TailRecord>,
    pub next_seq: u64,
}

/// Max records one tail response may carry. The hub clamps every tail
/// request to its `drain_max` (500, `of-host/src/logs.rs`); a peer
/// returning more is not speaking the hub protocol.
pub const MAX_TAIL_RECORDS: usize = 500;

/// Per-message cap the hub applies at ingest
/// (`of_config::logs::MAX_MESSAGE_BYTES`, also the tail worker cap).
pub const MAX_TAIL_MESSAGE_BYTES: usize = of_config::logs::MAX_MESSAGE_BYTES;

/// String caps for the remaining hub-truncated / closed-vocabulary
/// fields. The hub truncates `outcome` to 64 bytes at ingest, mints
/// 16-char hex boot ids, and normalizes `level`/`kind`/`code` to short
/// tokens; these caps leave generous headroom over those forms while
/// bounding a hostile peer's strings.
pub const MAX_TAIL_BOOT_ID_BYTES: usize = 128;
pub const MAX_TAIL_WORKER_ID_BYTES: usize = 256;
pub const MAX_TAIL_LEVEL_BYTES: usize = 64;
pub const MAX_TAIL_KIND_BYTES: usize = 64;
pub const MAX_TAIL_OUTCOME_BYTES: usize = 64;
pub const MAX_TAIL_CODE_BYTES: usize = 128;
/// Hub-truncated invocation ids never exceed 128 bytes.
pub const MAX_TAIL_INVOCATION_ID_BYTES: usize = 128;

/// Max wire bytes (HTTP head + body) read for one tail response. The
/// hub's per-worker ring holds 1 MiB of unescaped record cost; JSON
/// escaping can inflate string bytes up to 6x (`\u00XX`), and the wire
/// also carries `meta`/`fields` attachments this client discards plus
/// per-record syntax for up to [`MAX_TAIL_RECORDS`] records. 8 MiB
/// covers that legitimate worst case while bounding the allocation a
/// malicious or buggy control listener can force.
pub const MAX_TAIL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Reject a decoded tail response that exceeds the hub caps above or
/// the record count this caller requested (the hub clamps the request
/// the same way, so a conforming peer never exceeds either). The error
/// names no peer-controlled text.
fn validate_tail_response(resp: &TailResponse, limit: usize) -> Result<(), LocalError> {
    let over = resp.boot_id.len() > MAX_TAIL_BOOT_ID_BYTES
        || resp.records.len() > limit.clamp(1, MAX_TAIL_RECORDS)
        || resp.records.iter().any(|r| {
            r.worker_id.len() > MAX_TAIL_WORKER_ID_BYTES
                || r.level.len() > MAX_TAIL_LEVEL_BYTES
                || r.kind.len() > MAX_TAIL_KIND_BYTES
                || r.message.len() > MAX_TAIL_MESSAGE_BYTES
                || r.invocation_id
                    .as_deref()
                    .is_some_and(|s| s.len() > MAX_TAIL_INVOCATION_ID_BYTES)
                || r.outcome
                    .as_deref()
                    .is_some_and(|s| s.len() > MAX_TAIL_OUTCOME_BYTES)
                || r.code
                    .as_deref()
                    .is_some_and(|s| s.len() > MAX_TAIL_CODE_BYTES)
        });
    if over {
        return Err(LocalError::Op(
            "logs",
            "tail response exceeds limits".into(),
        ));
    }
    Ok(())
}

/// `controlListen = "addr"` out of `root/config/of-host.toml`
/// (minimal line parse — the same convention
/// `serve::host_control_base` uses internally).
pub fn control_listen_addr(root: &Path) -> Result<String, LocalError> {
    let text = std::fs::read_to_string(root.join("config").join("of-host.toml"))
        .map_err(|_| LocalError::Layout("of-host.toml"))?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("controlListen") {
            let v = rest
                .trim_start_matches([' ', '='])
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"');
            if !v.is_empty() {
                return Ok(v.to_string());
            }
        }
    }
    Err(LocalError::Layout("controlListen"))
}

/// One tail poll. `(boot_id, after)` is the caller's cursor — echo
/// the last response's `bootId` so a host restart resets to 0
/// server-side instead of silently skipping the new buffer. `None`
/// → worker not registered yet (404); callers treat that as "no
/// records", not an error.
pub fn tail_once(
    base: &str,
    worker_id: &str,
    boot_id: Option<&str>,
    after: u64,
    limit: usize,
) -> Result<Option<TailResponse>, LocalError> {
    tail_once_auth(base, None, worker_id, boot_id, after, limit)
}

/// [`tail_once`] with the of-host control bearer token (see
/// [`crate::cli::control_auth`]); `None` sends no `authorization` header.
pub fn tail_once_auth(
    base: &str,
    token: Option<&str>,
    worker_id: &str,
    boot_id: Option<&str>,
    after: u64,
    limit: usize,
) -> Result<Option<TailResponse>, LocalError> {
    let body = serde_json::json!({
        "workerId": worker_id,
        "bootId": boot_id,
        "afterSeq": after,
        "limit": limit,
    })
    .to_string();
    let mut stream = std::net::TcpStream::connect(base)
        .map_err(|_| LocalError::Op("logs", "control listener unreachable".into()))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .map_err(|_| LocalError::Op("logs", "control listener".into()))?;
    let auth = crate::cli::control_auth::header_line(token);
    let req = format!(
        "POST /v1/logs/tail HTTP/1.0\r\nhost: {base}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{auth}\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| {
            // Bounded read: one byte past the cap distinguishes
            // "exactly at the cap" from "over it" without ever
            // buffering an unbounded response from the peer.
            let mut buf = Vec::new();
            stream
                .take(MAX_TAIL_RESPONSE_BYTES as u64 + 1)
                .read_to_end(&mut buf)
                .map(|_| buf)
        })
        .map_err(|_| LocalError::Op("logs", "control listener io".into()))
        .and_then(|buf| {
            if buf.len() > MAX_TAIL_RESPONSE_BYTES {
                return Err(LocalError::Op(
                    "logs",
                    "tail response exceeds limits".into(),
                ));
            }
            let text = String::from_utf8_lossy(&buf).to_string();
            let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
            let status: u16 = head
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if status == 404 {
                return Ok(None);
            }
            if !(200..300).contains(&status) {
                return Err(LocalError::Op("logs", format!("tail status {status}")));
            }
            let resp: TailResponse = serde_json::from_str(body_out)
                .map_err(|_| LocalError::Op("logs", "tail body".into()))?;
            validate_tail_response(&resp, limit)?;
            Ok(Some(resp))
        })
}

/// `--since` duration → milliseconds. Accepts `Ns`, `Nm`, `Nh`,
/// `Nd` (bare number = seconds).
pub fn parse_since(s: &str) -> Result<i64, LocalError> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1_000i64),
        Some('m') => (&s[..s.len() - 1], 60_000),
        Some('h') => (&s[..s.len() - 1], 3_600_000),
        Some('d') => (&s[..s.len() - 1], 86_400_000),
        _ => (s, 1_000),
    };
    let n: i64 = num
        .trim()
        .parse()
        .map_err(|_| LocalError::Worker("since"))?;
    if n < 0 {
        return Err(LocalError::Worker("since"));
    }
    Ok(n.saturating_mul(mult))
}

/// ANSI color per level — `of dev` output and `of logs` share this.
fn level_color(level: &str, color: bool) -> (&'static str, &'static str) {
    if !color {
        return ("", "");
    }
    let c = match level {
        "error" => "\x1b[31m",
        "warn" => "\x1b[33m",
        "debug" => "\x1b[2m",
        "platform" => "\x1b[35m",
        _ => "",
    };
    (c, if c.is_empty() { "" } else { "\x1b[0m" })
}

/// Escape control characters in record text before it reaches the
/// operator's terminal. A Worker controls the bytes it logs (a Worker
/// commonly logs request headers or bodies, so an end user of the
/// deployed app controls them), and the host ingest keeps every control
/// character except NUL. Written raw, those bytes drive the terminal:
/// ESC starts CSI/OSC sequences that can move the cursor, rewrite the
/// title, or set the clipboard (OSC 52), and a bare newline forges a
/// second log line. Escape C0, DEL and the C1 range (which
/// `char::is_control` covers) so one relayed record stays one visible
/// line; the formatter's own color codes are added afterwards and are
/// the only escape sequences in the output.
pub(crate) fn escape_terminal_text(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                // Writing to a String cannot fail.
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Unambiguous local timestamp for a millisecond epoch value:
/// `YYYY-MM-DDTHH:MM:SS.mmm+HH:MM` (local wall clock with its UTC
/// offset, via chrono - the only formatter in-tree; no new dep). A
/// bare time-of-day is not enough: a copied excerpt must still make
/// sense after midnight or in another timezone. Values outside
/// chrono's representable range fall back to the raw millisecond
/// count, which names no date in any timezone.
fn format_timestamp_ms(ts_ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ts_ms)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
                .to_string()
        })
        .unwrap_or_else(|| ts_ms.to_string())
}

/// Human line: `YYYY-MM-DDTHH:MM:SS.mmm+HH:MM LEVEL message` (local
/// time with UTC offset; see [`format_timestamp_ms`]).
pub fn format_record(r: &TailRecord, color: bool) -> String {
    let ts = format_timestamp_ms(r.ts_ms);
    let (c, reset) = level_color(&r.level, color);
    let lvl = format!(
        "{c}{}{reset}",
        escape_terminal_text(&r.level.to_uppercase())
    );
    let mut line = format!("{ts} {lvl} {}", escape_terminal_text(&r.message));
    if let Some(code) = &r.code {
        line.push_str(&format!(" [{}]", escape_terminal_text(code)));
    }
    if let (Some(outcome), Some(status)) = (&r.outcome, r.status) {
        line.push_str(&format!(" ({} {status})", escape_terminal_text(outcome)));
    }
    if r.truncated {
        line.push_str(" [truncated]");
    }
    line
}

/// Integer from a JSON value, accepting both signed and unsigned
/// encodings. Floats and strings are not integers in the plane's
/// record shapes (epoch-ms timestamps, HTTP status).
fn json_integer(value: &serde_json::Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|n| i64::try_from(n).ok()))
}

/// Timestamp segment for one control-plane snapshot record. The
/// plane's full record shape carries `tsMs`; slimmer rows may carry
/// `timestampMs`/`eventTimestamp` (epoch ms by name), a numeric
/// `ts` (the hub ingest accepts epoch-ms `ts` on tail-worker
/// records) or a numeric/ISO-string `timestamp` (the Cloudflare
/// tail-event shape). Anything else yields no segment rather than a
/// fabricated time.
fn plane_record_timestamp(value: &serde_json::Value) -> Option<String> {
    for key in ["tsMs", "timestampMs", "eventTimestamp", "ts"] {
        if let Some(ms) = value.get(key).and_then(json_integer) {
            return Some(format_timestamp_ms(ms));
        }
    }
    match value.get("timestamp") {
        Some(v) => match json_integer(v) {
            Some(ms) => Some(format_timestamp_ms(ms)),
            None => v
                .as_str()
                .filter(|s| !s.is_empty())
                .map(escape_terminal_text),
        },
        None => None,
    }
}

/// One compact human line for a control-plane log snapshot record
/// (`of logs --worker <name>` default output): the same shape
/// [`format_record`] gives `of tail` pretty output, built tolerantly
/// from whatever fields the plane row carries. Missing segments are
/// omitted (never invented): a slim row with only a message and a
/// status renders as `GET /probe (200)`. A row without a usable
/// message falls back to its compact JSON form so no field is
/// silently dropped. All peer-controlled text is terminal-escaped;
/// ANSI colour is left to the local tail paths.
pub fn format_plane_log_record(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => return escape_terminal_text(s),
        serde_json::Value::Object(_) => {}
        other => return escape_terminal_text(&other.to_string()),
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(ts) = plane_record_timestamp(value) {
        parts.push(ts);
    }
    if let Some(level) = value
        .get("level")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        parts.push(escape_terminal_text(&level.to_uppercase()));
    }
    match value.get("message") {
        Some(serde_json::Value::String(m)) if !m.is_empty() => {
            parts.push(escape_terminal_text(m));
        }
        Some(other) => parts.push(escape_terminal_text(&other.to_string())),
        None => parts.push(escape_terminal_text(&value.to_string())),
    }
    if let Some(code) = value
        .get("code")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        parts.push(format!("[{}]", escape_terminal_text(code)));
    }
    let outcome = value
        .get("outcome")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let status = value
        .get("status")
        .and_then(json_integer)
        .and_then(|n| u16::try_from(n).ok());
    match (outcome, status) {
        (Some(outcome), Some(status)) => {
            parts.push(format!("({} {status})", escape_terminal_text(outcome)));
        }
        (Some(outcome), None) => {
            parts.push(format!("({})", escape_terminal_text(outcome)));
        }
        (None, Some(status)) => parts.push(format!("({status})")),
        (None, None) => {}
    }
    if value.get("truncated").and_then(|v| v.as_bool()) == Some(true) {
        parts.push("[truncated]".to_string());
    }
    parts.join(" ")
}

/// The record array inside a control-plane logs snapshot: a bare
/// array, `{logs: [...]}`, `{records: [...]}`, or any of those under
/// a `data` envelope the plane client did not already unwrap.
fn plane_log_items(value: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
    match value {
        serde_json::Value::Array(items) => Some(items),
        serde_json::Value::Object(_) => {
            for key in ["logs", "records"] {
                if let Some(serde_json::Value::Array(items)) = value.get(key) {
                    return Some(items);
                }
            }
            value.get("data").and_then(plane_log_items)
        }
        _ => None,
    }
}

/// Render a whole control-plane logs snapshot as one human line per
/// record (joined with `\n`, no trailing newline). `None` means the
/// response carries no recognizable record array; the caller then
/// keeps today's pretty-JSON output rather than guessing at a shape
/// and dropping fields. An empty array renders as `Some("")`.
pub fn format_plane_logs(response: &serde_json::Value) -> Option<String> {
    let items = plane_log_items(response)?;
    Some(
        items
            .iter()
            .map(format_plane_log_record)
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Client-side `--level` filter.
pub fn level_matches(r: &TailRecord, level: Option<&str>) -> bool {
    match level {
        None => true,
        Some(l) => r.level == l,
    }
}

/// Client-side `--since` filter (wall-clock ms cutoff).
pub fn since_matches(r: &TailRecord, cutoff_ms: i64) -> bool {
    r.ts_ms >= cutoff_ms
}

/// `of logs` / dev-output options.
#[derive(Debug, Clone)]
pub struct LogsOpts {
    /// Keep polling (until killed / `max_polls`).
    pub follow: bool,
    /// Emit one JSON object per record instead of human lines.
    pub json: bool,
    /// `--level` filter (exact match).
    pub level: Option<String>,
    /// `--since` cutoff in wall-clock ms (`i64::MIN` = no filter).
    pub since_ms: i64,
    /// ANSI colors on the human format.
    pub color: bool,
    /// Interval between follow polls.
    pub poll: std::time::Duration,
    /// Cooperative stop for embedded callers (`of dev` sets this on
    /// session shutdown; `of logs` leaves it `None` — Ctrl+C exits).
    pub stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Test knob — bound the follow loop so it terminates.
    pub max_polls: Option<u64>,
    /// of-host control token file, re-read on every poll (the host
    /// may create it after the tail starts). `None` → no header.
    pub token_file: Option<std::path::PathBuf>,
}

impl Default for LogsOpts {
    fn default() -> Self {
        Self {
            follow: false,
            json: false,
            level: None,
            since_ms: i64::MIN,
            color: false,
            poll: std::time::Duration::from_millis(800),
            stop: None,
            max_polls: None,
            token_file: None,
        }
    }
}

/// The shared print+poll loop — `of logs` runs it on the main
/// thread, `of dev` on a std::thread. `max_polls` bounds it in
/// tests; production callers pass `None` and rely on Ctrl+C.
pub fn logs_run(
    out: &mut dyn Write,
    base: &str,
    worker_id: &str,
    opts: &LogsOpts,
) -> Result<(), LocalError> {
    let mut seq = 0u64;
    let mut boot: Option<String> = None;
    let mut polls = 0u64;
    loop {
        let token = opts
            .token_file
            .as_deref()
            .and_then(cell_controller::control_auth::read_token_file);
        if let Some(resp) =
            tail_once_auth(base, token.as_deref(), worker_id, boot.as_deref(), seq, 200)?
        {
            seq = resp.next_seq;
            boot = Some(resp.boot_id);
            for rec in &resp.records {
                if !since_matches(rec, opts.since_ms) || !level_matches(rec, opts.level.as_deref())
                {
                    continue;
                }
                let line = if opts.json {
                    serde_json::to_string(rec).unwrap_or_default()
                } else {
                    format_record(rec, opts.color)
                };
                let _ = writeln!(out, "{line}");
            }
            let _ = out.flush();
        }
        polls += 1;
        let stopped = opts
            .stop
            .as_ref()
            .is_some_and(|s| s.load(std::sync::atomic::Ordering::Relaxed));
        if !opts.follow || stopped || opts.max_polls.is_some_and(|m| polls >= m) {
            return Ok(());
        }
        std::thread::sleep(opts.poll);
    }
}

/// Owns the stdout log-tail thread — dropping the guard (end of
/// `run_loop`, early failure, or session shutdown) sets the flag and
/// joins the thread, so the tail never outlives the session.
pub(crate) struct LogTailGuard {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for LogTailGuard {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Stream the deployed worker's hub records (console.log, exceptions,
/// platform codes) to stdout — read-only `/v1/logs/tail` polling, so
/// the cell-controller drain keeps its own cursor.
pub(crate) fn start_log_tail(
    base: String,
    token_file: std::path::PathBuf,
    worker_id: String,
    color: bool,
    json: bool,
) -> LogTailGuard {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    let handle = std::thread::spawn(move || {
        let opts = LogsOpts {
            follow: true,
            color,
            json,
            poll: std::time::Duration::from_millis(500),
            stop: Some(stop2),
            token_file: Some(token_file),
            ..Default::default()
        };
        let _ = logs_run(&mut std::io::stdout(), &base, &worker_id, &opts);
    });
    LogTailGuard {
        stop,
        handle: Some(handle),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_parses_all_units() {
        assert_eq!(parse_since("30s").unwrap(), 30_000);
        assert_eq!(parse_since("5m").unwrap(), 300_000);
        assert_eq!(parse_since("2h").unwrap(), 7_200_000);
        assert_eq!(parse_since("1d").unwrap(), 86_400_000);
        assert_eq!(parse_since("42").unwrap(), 42_000);
        assert!(parse_since("nope").is_err());
        assert!(parse_since("-5s").is_err());
    }

    #[test]
    fn format_includes_level_message_and_flags() {
        let r = TailRecord {
            seq: 1,
            worker_id: "w".into(),
            ts_ms: 0,
            level: "error".into(),
            kind: "exception".into(),
            message: "boom".into(),
            invocation_id: Some("123e4567-e89b-42d3-a456-426614174000".into()),
            outcome: Some("exception".into()),
            status: Some(500),
            code: Some("x".into()),
            truncated: true,
        };
        let line = format_record(&r, false);
        assert!(line.contains("ERROR"));
        assert!(line.contains("boom"));
        assert!(line.contains("[x]"));
        assert!(line.contains("(exception 500)"));
        assert!(line.contains("[truncated]"));
        assert!(
            !line.contains("123e4567-e89b-42d3-a456-426614174000"),
            "human log output must stay unchanged: {line}"
        );
        assert!(!line.contains('\x1b'));
        let colored = format_record(&r, true);
        assert!(colored.contains("\x1b[31m"));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["invocationId"], "123e4567-e89b-42d3-a456-426614174000");
    }

    #[test]
    fn format_escapes_control_characters_in_remote_fields() {
        // Exactly what a Worker can log: OSC (title/clipboard), CSI,
        // BEL, CR (line spoof), DEL, C1 CSI and raw newline/tab.
        let mut r = record("\u{1b}]0;title\u{7}\u{1b}[2Jx\rPROOF\u{9b}2J\u{7f}y\nz\tw".into());
        r.level = "warn\u{1b}[31m".into();
        r.code = Some("c\u{1b}[0m".into());
        r.outcome = Some("o\u{1b}]52;c;ZXZpbA==\u{7}".into());
        r.status = Some(200);

        let line = format_record(&r, false);
        assert!(
            !line.chars().any(char::is_control),
            "terminal control bytes must be escaped: {line:?}"
        );
        assert_eq!(line.lines().count(), 1, "one record, one line: {line:?}");
        assert!(
            line.contains("\\u{1b}]0;title\\u{7}\\u{1b}[2Jx\\rPROOF\\u{9b}2J\\u{7f}y\\nz\\tw"),
            "message must stay visible as escapes: {line:?}"
        );
        assert!(line.contains("WARN\\u{1b}[31M"), "level: {line:?}");
        assert!(line.contains("[c\\u{1b}[0m]"), "code: {line:?}");
        assert!(
            line.contains("(o\\u{1b}]52;c;ZXZpbA==\\u{7} 200)"),
            "outcome: {line:?}"
        );
    }

    #[test]
    fn format_keeps_only_its_own_color_codes() {
        let mut r = record("boom".into());
        r.level = "warn".into();
        let plain = format_record(&r, false);
        assert!(!plain.contains('\x1b'));
        let colored = format_record(&r, true);
        // Exactly the level's own start + reset sequence.
        assert_eq!(colored.matches('\x1b').count(), 2, "{colored:?}");
        assert!(colored.contains("\x1b[33mWARN\x1b[0m"), "{colored:?}");
    }

    #[test]
    fn format_timestamp_carries_date_and_utc_offset() {
        // The pretty prefix must stay unambiguous when copied out of
        // context: date + time + offset, parseable back to the exact
        // millisecond in any local timezone. A bare `HH:MM:SS.mmm`
        // token fails the RFC3339 parse outright.
        let mut r = record("boom".into());
        r.ts_ms = 1700000000000;
        let line = format_record(&r, false);
        let token = line.split_whitespace().next().unwrap();
        let parsed = chrono::DateTime::parse_from_rfc3339(token)
            .unwrap_or_else(|e| panic!("timestamp {token:?} is not RFC3339 ({e}): {line:?}"));
        assert_eq!(parsed.timestamp_millis(), 1700000000000);
        assert!(token.contains('T'), "{line:?}");
        assert!(line.contains("INFO boom"), "{line:?}");

        // Out-of-range values keep the raw millisecond fallback.
        let mut r = record("boom".into());
        r.ts_ms = i64::MAX;
        let line = format_record(&r, false);
        assert!(line.starts_with(&i64::MAX.to_string()), "{line:?}");
    }

    #[test]
    fn plane_logs_render_full_records_like_tail_pretty() {
        let v = serde_json::json!({"logs": [{
            "seq": 7, "workerId": "team:w", "tsMs": 1700000000000i64,
            "level": "error", "kind": "exception", "message": "boom",
            "outcome": "exception", "status": 500, "code": "x1",
            "truncated": true
        }]});
        let text = format_plane_logs(&v).unwrap();
        let token = text.split_whitespace().next().unwrap();
        let parsed = chrono::DateTime::parse_from_rfc3339(token)
            .unwrap_or_else(|e| panic!("timestamp {token:?} is not RFC3339 ({e}): {text:?}"));
        assert_eq!(parsed.timestamp_millis(), 1700000000000);
        assert!(
            text.contains("ERROR boom [x1] (exception 500) [truncated]"),
            "{text:?}"
        );
        assert_eq!(text.lines().count(), 1, "{text:?}");
    }

    #[test]
    fn plane_logs_render_slim_records_without_inventing_fields() {
        // The shape the control-plane stub (and slim plane rows)
        // carry: no timestamp, no level. Nothing is fabricated; the
        // status is not dropped just because outcome is absent.
        let v = serde_json::json!({"logs": [
            {"workerId": "e2e:e2e", "message": "GET /probe", "status": 200}
        ]});
        assert_eq!(format_plane_logs(&v).unwrap(), "GET /probe (200)");

        let v = serde_json::json!({"logs": [{"message": "m", "outcome": "ok"}]});
        assert_eq!(format_plane_logs(&v).unwrap(), "m (ok)");

        let v =
            serde_json::json!({"logs": [{"timestamp": "2024-01-02T03:04:05Z", "message": "m"}]});
        assert_eq!(format_plane_logs(&v).unwrap(), "2024-01-02T03:04:05Z m");
    }

    #[test]
    fn plane_logs_accept_bare_records_and_data_envelopes() {
        let bare = serde_json::json!([{"message": "a"}, {"message": "b"}]);
        assert_eq!(format_plane_logs(&bare).unwrap(), "a\nb");
        let records = serde_json::json!({"records": [{"message": "a"}]});
        assert_eq!(format_plane_logs(&records).unwrap(), "a");
        let enveloped = serde_json::json!({"data": {"logs": [{"message": "a"}]}});
        assert_eq!(format_plane_logs(&enveloped).unwrap(), "a");
        let enveloped_array = serde_json::json!({"data": [{"message": "a"}]});
        assert_eq!(format_plane_logs(&enveloped_array).unwrap(), "a");
    }

    #[test]
    fn plane_logs_empty_array_is_some_empty_and_unknown_shapes_are_none() {
        let empty = serde_json::json!({"logs": []});
        assert_eq!(format_plane_logs(&empty), Some(String::new()));
        // No recognizable record array: the caller must fall back to
        // the JSON output instead of rendering a guess.
        assert_eq!(format_plane_logs(&serde_json::json!({"total": 3})), None);
        assert_eq!(
            format_plane_logs(&serde_json::json!({"logs": {"a": 1}})),
            None
        );
        assert_eq!(format_plane_logs(&serde_json::json!("text")), None);
        assert_eq!(format_plane_logs(&serde_json::json!(null)), None);
    }

    #[test]
    fn plane_logs_escape_control_text_and_keep_odd_messages_visible() {
        let v = serde_json::json!({"logs": [{
            "level": "warn\u{1b}[31m",
            "message": "before\u{1b}]0;title\u{7}\u{9b}2J\rafter\nnext",
            "outcome": "ok\u{1b}]52;c;ZXZpbA==\u{7}",
            "status": 200
        }]});
        let text = format_plane_logs(&v).unwrap();
        assert!(
            !text.chars().any(char::is_control),
            "terminal control bytes must be escaped: {text:?}"
        );
        assert_eq!(text.lines().count(), 1, "{text:?}");
        assert!(text.contains("WARN\\u{1b}[31M"), "{text:?}");
        assert!(
            text.contains("before\\u{1b}]0;title\\u{7}\\u{9b}2J\\rafter\\nnext"),
            "{text:?}"
        );

        // Non-string and missing messages stay visible as compact JSON.
        let v = serde_json::json!({"logs": [{"message": ["a", 1]}]});
        assert_eq!(format_plane_logs(&v).unwrap(), r#"["a",1]"#);
        let v = serde_json::json!({"logs": [{"workerId": "team:w", "extra": true}]});
        let text = format_plane_logs(&v).unwrap();
        assert!(text.contains(r#""workerId":"team:w""#), "{text:?}");
        assert!(text.contains(r#""extra":true"#), "{text:?}");

        // Bare string / number rows render as themselves, escaped.
        let v = serde_json::json!({"logs": ["plain\u{7}row", 42]});
        assert_eq!(format_plane_logs(&v).unwrap(), "plain\\u{7}row\n42");

        // The no-message compact-JSON fallback is escaped too: a
        // control byte in an unrelated field must not reach the
        // terminal through the fallback path.
        let v = serde_json::json!({"logs": [{"workerId": "w\u{7}hostile"}]});
        let text = format_plane_logs(&v).unwrap();
        assert!(
            !text.chars().any(char::is_control),
            "control bytes reached the terminal: {text:?}"
        );
        assert!(text.contains("w\\u0007hostile"), "{text:?}");
    }

    #[test]
    fn filters_are_exact() {
        let r = TailRecord {
            seq: 1,
            worker_id: "w".into(),
            ts_ms: 100,
            level: "warn".into(),
            kind: "log".into(),
            message: "m".into(),
            invocation_id: None,
            outcome: None,
            status: None,
            code: None,
            truncated: false,
        };
        assert!(level_matches(&r, None));
        assert!(level_matches(&r, Some("warn")));
        assert!(!level_matches(&r, Some("error")));
        assert!(since_matches(&r, 100));
        assert!(!since_matches(&r, 101));
    }

    fn record(message: String) -> TailRecord {
        TailRecord {
            seq: 1,
            worker_id: "w1".into(),
            ts_ms: 0,
            level: "info".into(),
            kind: "log".into(),
            message,
            invocation_id: None,
            outcome: None,
            status: None,
            code: None,
            truncated: false,
        }
    }

    fn response(records: Vec<TailRecord>) -> TailResponse {
        TailResponse {
            boot_id: "b1".into(),
            records,
            next_seq: 1,
        }
    }

    #[test]
    fn validate_accepts_response_at_the_caps() {
        let mut r = record("x".repeat(MAX_TAIL_MESSAGE_BYTES));
        r.invocation_id = Some("i".repeat(MAX_TAIL_INVOCATION_ID_BYTES));
        r.outcome = Some("o".repeat(MAX_TAIL_OUTCOME_BYTES));
        r.code = Some("c".repeat(MAX_TAIL_CODE_BYTES));
        assert!(validate_tail_response(&response(vec![r]), 1).is_ok());
        // A request above the hub clamp still caps at MAX_TAIL_RECORDS.
        let many = (0..MAX_TAIL_RECORDS).map(|_| record("m".into())).collect();
        assert!(validate_tail_response(&response(many), usize::MAX).is_ok());
    }

    #[test]
    fn validate_rejects_over_cap_counts_and_strings() {
        // More records than requested, and more than the hub clamp.
        let two = vec![record("a".into()), record("b".into())];
        assert!(validate_tail_response(&response(two.clone()), 1).is_err());
        let over_clamp = (0..=MAX_TAIL_RECORDS).map(|_| record("m".into())).collect();
        assert!(validate_tail_response(&response(over_clamp), usize::MAX).is_err());
        // Each string field over its cap.
        let mut r = record("x".repeat(MAX_TAIL_MESSAGE_BYTES + 1));
        assert!(validate_tail_response(&response(vec![r.clone()]), 10).is_err());
        r = record("m".into());
        r.worker_id = "w".repeat(MAX_TAIL_WORKER_ID_BYTES + 1);
        assert!(validate_tail_response(&response(vec![r.clone()]), 10).is_err());
        r.worker_id = "w1".into();
        r.level = "l".repeat(MAX_TAIL_LEVEL_BYTES + 1);
        assert!(validate_tail_response(&response(vec![r.clone()]), 10).is_err());
        r.level = "info".into();
        r.kind = "k".repeat(MAX_TAIL_KIND_BYTES + 1);
        assert!(validate_tail_response(&response(vec![r.clone()]), 10).is_err());
        r.kind = "log".into();
        r.invocation_id = Some("i".repeat(MAX_TAIL_INVOCATION_ID_BYTES + 1));
        assert!(validate_tail_response(&response(vec![r.clone()]), 10).is_err());
        r.invocation_id = None;
        r.outcome = Some("o".repeat(MAX_TAIL_OUTCOME_BYTES + 1));
        assert!(validate_tail_response(&response(vec![r.clone()]), 10).is_err());
        r.outcome = None;
        r.code = Some("c".repeat(MAX_TAIL_CODE_BYTES + 1));
        assert!(validate_tail_response(&response(vec![r]), 10).is_err());
        let mut resp = response(two);
        resp.boot_id = "b".repeat(MAX_TAIL_BOOT_ID_BYTES + 1);
        assert!(validate_tail_response(&resp, 10).is_err());
    }
}
