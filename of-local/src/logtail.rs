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
    let req = format!(
        "POST /v1/logs/tail HTTP/1.0\r\nhost: {base}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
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

/// Human line: `HH:MM:SS.mmm LEVEL message` (local time via chrono —
/// the only formatter in-tree; no new dep).
pub fn format_record(r: &TailRecord, color: bool) -> String {
    let ts = chrono::DateTime::from_timestamp_millis(r.ts_ms)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%H:%M:%S%.3f")
                .to_string()
        })
        .unwrap_or_else(|| r.ts_ms.to_string());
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
        if let Some(resp) = tail_once(base, worker_id, boot.as_deref(), seq, 200)? {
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
        assert!(!line.contains('\x1b'));
        let colored = format_record(&r, true);
        assert!(colored.contains("\x1b[31m"));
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
    fn filters_are_exact() {
        let r = TailRecord {
            seq: 1,
            worker_id: "w".into(),
            ts_ms: 100,
            level: "warn".into(),
            kind: "log".into(),
            message: "m".into(),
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
