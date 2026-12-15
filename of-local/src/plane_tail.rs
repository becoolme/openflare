//! Control-plane live tail client (`of tail`).
//!
//! The plane endpoint is Server-Sent Events. This module keeps the SSE
//! framing logic pure and testable; network reconnects use the standard
//! `Last-Event-ID` cursor when the server provides event ids.

use crate::logtail::{escape_terminal_text, format_record, TailRecord};
use crate::plane::PlaneClient;
use std::io::Write;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub id: Option<String>,
    pub data: String,
}

/// Largest single SSE line the parser will buffer. The peer is the
/// least-trusted principal here, so an unfinished line must not be able
/// to grow the client heap without bound.
pub const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;

/// Largest payload the parser will assemble for one event across all of
/// its `data:` lines, excluding the joined newlines.
pub const MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;

/// Why the parser refused the stream. A peer that trips either limit is
/// not following the protocol within a sane frame size, so the caller
/// should close the connection instead of retrying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseLimitError {
    /// An unbounded line arrived without a `\n`; carries the line cap.
    Line { limit: usize },
    /// Repeated `data:` lines exceeded the per-event payload cap; carries
    /// the event cap.
    Event { limit: usize },
}

impl std::fmt::Display for SseLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (kind, limit) = match self {
            Self::Line { limit } => ("line", *limit),
            Self::Event { limit } => ("event", *limit),
        };
        write!(
            f,
            "SSE {kind} exceeds the {limit}-byte cap; closing the stream"
        )
    }
}

impl std::error::Error for SseLimitError {}

/// Incremental SSE frame parser. It implements the small part of the
/// protocol the plane uses: `event`, `data` (possibly repeated), `id`,
/// comments, CRLF/LF, and blank-line dispatch.
///
/// Both the unfinished line (`pending`) and the event payload (`data`)
/// are capped so that a peer that sends one endless line, or endless
/// `data:` lines, is rejected before the buffered bytes are allocated.
/// After a limit error the parser state is no longer meaningful; the
/// caller is expected to drop it.
#[derive(Debug)]
pub struct SseParser {
    pending: Vec<u8>,
    data: Vec<String>,
    data_bytes: usize,
    event: Option<String>,
    id: Option<String>,
    max_line: usize,
    max_event: usize,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::with_limits(MAX_SSE_LINE_BYTES, MAX_SSE_EVENT_BYTES)
    }
}

impl SseParser {
    pub fn with_limits(max_line: usize, max_event: usize) -> Self {
        Self {
            pending: Vec::new(),
            data: Vec::new(),
            data_bytes: 0,
            event: None,
            id: None,
            max_line,
            max_event,
        }
    }

    /// Feed one response chunk. On a limit error the parser has given up
    /// on the stream, so events completed earlier in the same chunk are
    /// dropped along with the error.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<SseEvent>, SseLimitError> {
        let mut out = Vec::new();
        let mut rest = bytes;
        while let Some(pos) = rest.iter().position(|b| *b == b'\n') {
            self.buffer_line(&rest[..pos])?;
            self.take_line(&mut out)?;
            rest = &rest[pos + 1..];
        }
        // A chunk can end in the middle of a line; keep only that tail.
        self.buffer_line(rest)?;
        Ok(out)
    }

    pub fn finish(&mut self) -> Result<Vec<SseEvent>, SseLimitError> {
        let mut out = Vec::new();
        if !self.pending.is_empty() {
            self.take_line(&mut out)?;
        }
        // EOF terminates a pending event even without one final blank line.
        self.dispatch(&mut out);
        Ok(out)
    }

    /// Append the bytes before the next `\n`, refusing the chunk before it
    /// is copied when the line would pass the cap.
    fn buffer_line(&mut self, segment: &[u8]) -> Result<(), SseLimitError> {
        if self.pending.len() + segment.len() > self.max_line {
            return Err(SseLimitError::Line {
                limit: self.max_line,
            });
        }
        self.pending.extend_from_slice(segment);
        Ok(())
    }

    /// Consume `pending` as one complete line and dispatch it, keeping the
    /// buffer's capacity for the next line.
    fn take_line(&mut self, out: &mut Vec<SseEvent>) -> Result<(), SseLimitError> {
        let mut buf = std::mem::take(&mut self.pending);
        let result = {
            let line = String::from_utf8_lossy(buf.strip_suffix(b"\r").unwrap_or(&buf));
            self.line(&line, out)
        };
        buf.clear();
        self.pending = buf;
        result
    }

    fn line(&mut self, line: &str, out: &mut Vec<SseEvent>) -> Result<(), SseLimitError> {
        if line.is_empty() {
            self.dispatch(out);
            return Ok(());
        }
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "data" => {
                let added = value.len() + usize::from(!self.data.is_empty());
                if self.data_bytes + added > self.max_event {
                    return Err(SseLimitError::Event {
                        limit: self.max_event,
                    });
                }
                self.data_bytes += added;
                self.data.push(value.to_string());
            }
            "event" => self.event = Some(value.to_string()),
            "id" if !value.contains('\0') => {
                self.id = Some(value.to_string());
            }
            _ => {}
        }
        Ok(())
    }

    fn dispatch(&mut self, out: &mut Vec<SseEvent>) {
        if self.data.is_empty() {
            self.event = None;
            self.id = None;
            return;
        }
        out.push(SseEvent {
            event: self.event.take(),
            id: self.id.take(),
            data: self.data.join("\n"),
        });
        self.data.clear();
        self.data_bytes = 0;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailFormat {
    Json,
    Pretty,
}

impl TailFormat {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.unwrap_or("pretty") {
            "json" => Ok(Self::Json),
            "pretty" => Ok(Self::Pretty),
            other => Err(format!("--format must be json|pretty, got '{other}'")),
        }
    }
}

pub fn query_encode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Build the tail endpoint path. `workers` is the full runtime worker id
/// (`team:worker`); status and search map to the plane's server-side
/// filters rather than being applied after the fact in the CLI.
pub fn tail_path(
    worker_id: &str,
    level: Option<&str>,
    status: Option<&str>,
    search: Option<&str>,
) -> String {
    let mut parts = vec![format!("workers={}", query_encode(worker_id))];
    if let Some(level) = level.filter(|v| !v.is_empty()) {
        parts.push(format!("level={}", query_encode(level)));
    }
    if let Some(status) = status.filter(|v| !v.is_empty()) {
        parts.push(format!("status={}", query_encode(status)));
    }
    if let Some(search) = search.filter(|v| !v.is_empty()) {
        parts.push(format!("q={}", query_encode(search)));
    }
    format!("/api/v1/observability/tail?{}", parts.join("&"))
}

fn record_value(data: &str) -> Option<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(data).ok()?;
    if v.get("record").is_some() {
        v.get("record").cloned()
    } else {
        Some(v)
    }
}

/// Escape terminal-active control characters in one line of JSON text
/// while leaving an already-safe payload byte-for-byte unchanged.
///
/// The plane relays worker-derived text, so a peer or an end user whose
/// request a Worker logs can put ESC/C0/C1 bytes in a payload. JSON
/// requires C0 controls inside strings to be escaped, but a hostile peer
/// can still send them raw (making the payload invalid), and DEL/C1
/// (U+007F..U+009F) are legal in JSON strings while a terminal still
/// interprets them. Escape such characters as JSON `\uXXXX` inside
/// strings and replace control whitespace between tokens with a space,
/// so the result stays one line with no control bytes. It has to remain
/// valid JSON: a JSON consumer parses the line, and a backslash-escaped
/// control character is rewritten rather than passed through.
fn sanitize_json_line(data: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(data.len());
    let mut in_string = false;
    let mut escaped = false;
    for ch in data.chars() {
        if in_string {
            if escaped {
                escaped = false;
                // The backslash is already in `out`; complete the escape.
                // A control character cannot legally follow a backslash,
                // so replace the pair with a proper JSON escape.
                if ch.is_control() {
                    let _ = write!(out, "u{:04x}", ch as u32);
                } else {
                    out.push(ch);
                }
                continue;
            }
            match ch {
                '\\' => {
                    out.push('\\');
                    escaped = true;
                }
                '"' => {
                    out.push('"');
                    in_string = false;
                }
                c if c.is_control() => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        } else {
            match ch {
                '"' => {
                    out.push('"');
                    in_string = true;
                }
                c if c.is_control() => out.push(' '),
                c => out.push(c),
            }
        }
    }
    out
}

/// Render one event. JSON mode forwards the SSE JSON payload as one line;
/// safe payloads stay byte-exact, and terminal control bytes are escaped
/// (see [`sanitize_json_line`]). Pretty mode uses the shared local-log
/// line shape whenever the payload is a log record, and falls back to
/// compact JSON for control events whose exact schema belongs to the
/// plane.
///
/// Both modes must keep ESC/C0/C1 out of the terminal: the plane relays
/// worker-derived text (see `logtail::escape_terminal_text`).
pub fn render_event(event: &SseEvent, format: TailFormat) -> String {
    if format == TailFormat::Json {
        return sanitize_json_line(&event.data);
    }
    if event.event.as_deref() == Some("dropped") {
        let count = serde_json::from_str::<serde_json::Value>(&event.data)
            .ok()
            .and_then(|v| {
                v.get("count")
                    .or_else(|| v.get("dropped"))
                    .and_then(|n| n.as_u64())
            })
            .map(|n| n.to_string())
            .unwrap_or_else(|| escape_terminal_text(&event.data));
        return format!("[tail] server dropped {count} events (rate limited)");
    }
    if let Some(value) = record_value(&event.data) {
        if let Ok(record) = serde_json::from_value::<TailRecord>(value.clone()) {
            return format_record(&record, false);
        }
        if let Ok(compact) = serde_json::to_string(&value) {
            return sanitize_json_line(&compact);
        }
    }
    escape_terminal_text(&event.data)
}

/// Run the live tail until the stream/process ends. Reconnects are
/// bounded in frequency but not count: live tail is a foreground command
/// whose explicit termination is Ctrl+C.
/// Transport drops, 5xx, 408 and 429 are worth retrying. Any other open
/// failure (bad credentials, unknown worker, invalid filter) is permanent.
fn sse_open_error_is_retryable(e: &str) -> bool {
    if e.starts_with("plane SSE request failed") {
        return true;
    }
    match e
        .split("HTTP ")
        .nth(1)
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse::<u16>().ok())
    {
        Some(status) => status >= 500 || status == 408 || status == 429,
        None => false,
    }
}

pub async fn tail_run(
    out: &mut dyn Write,
    client: &PlaneClient,
    path: &str,
    format: TailFormat,
) -> Result<(), String> {
    let mut last_id: Option<String> = None;
    let mut backoff = Duration::from_millis(500);
    loop {
        let mut res = match client.open_sse(path, last_id.as_deref()).await {
            Ok(res) => res,
            Err(e) => {
                // Credential, authorization and validation failures are not
                // transient transport drops; surface them immediately.
                if !sse_open_error_is_retryable(&e) {
                    return Err(e);
                }
                eprintln!("of tail: {e}; retrying in {}ms", backoff.as_millis());
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
                continue;
            }
        };
        backoff = Duration::from_millis(500);
        let mut parser = SseParser::default();
        let mut stream_error = None;
        loop {
            match res.chunk().await {
                Ok(Some(bytes)) => {
                    // A peer that overflows the frame caps is not a transient
                    // transport drop: stop instead of buffering or retrying.
                    for event in parser.feed(&bytes).map_err(|e| format!("of tail: {e}"))? {
                        if let Some(id) = &event.id {
                            last_id = Some(id.clone());
                        }
                        writeln!(out, "{}", render_event(&event, format))
                            .and_then(|_| out.flush())
                            .map_err(|e| format!("write tail output: {e}"))?;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    stream_error = Some(e.to_string());
                    break;
                }
            }
        }
        for event in parser.finish().map_err(|e| format!("of tail: {e}"))? {
            if let Some(id) = &event.id {
                last_id = Some(id.clone());
            }
            writeln!(out, "{}", render_event(&event, format))
                .and_then(|_| out.flush())
                .map_err(|e| format!("write tail output: {e}"))?;
        }
        if let Some(e) = stream_error {
            eprintln!("of tail: stream interrupted ({e}); reconnecting");
        } else {
            eprintln!("of tail: stream closed; reconnecting");
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_transient_open_errors_are_retried() {
        assert!(sse_open_error_is_retryable(
            "plane SSE request failed: connection refused"
        ));
        for code in [500, 502, 503, 408, 429] {
            assert!(
                sse_open_error_is_retryable(&format!("plane SSE failed: HTTP {code}: x")),
                "{code}"
            );
        }
        for code in [400, 401, 403, 404, 409, 422] {
            assert!(
                !sse_open_error_is_retryable(&format!("plane SSE failed: HTTP {code}: x")),
                "{code}"
            );
        }
        assert!(!sse_open_error_is_retryable(
            "internal error: plane client path must stay under /api/v1/"
        ));
    }

    #[test]
    fn parser_handles_multiline_data_comments_crlf_and_eof() {
        let mut p = SseParser::default();
        assert!(p.feed(b": hi\r\n").unwrap().is_empty());
        let events = p
            .feed(b"id: 7\r\nevent: log\r\ndata: {\"a\":1}\r\ndata: cont\r\n\r\n")
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id.as_deref(), Some("7"));
        assert_eq!(events[0].event.as_deref(), Some("log"));
        assert_eq!(events[0].data, "{\"a\":1}\ncont");
        assert!(p.feed(b"data: tail").unwrap().is_empty());
        let tail = p.finish().unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].data, "tail");
    }

    #[test]
    fn parser_refuses_a_line_over_the_cap_before_buffering_it() {
        // One chunk with no newline: the whole line is refused and
        // `pending` stays empty, even though the peer sent far more than
        // a line may hold.
        let mut p = SseParser::default();
        let hostile = vec![b'x'; MAX_SSE_LINE_BYTES + 1];
        assert!(matches!(
            p.feed(&hostile).unwrap_err(),
            SseLimitError::Line { limit } if limit == MAX_SSE_LINE_BYTES
        ));
        assert!(p.pending.is_empty(), "pending grew: {}", p.pending.len());

        // The same line delivered in chunks is cut at the cap: the parser
        // never stores more than the cap, and the last chunk is refused.
        let mut p = SseParser::default();
        let chunk = vec![b'x'; 64 * 1024];
        let mut fed = 0usize;
        let err = loop {
            match p.feed(&chunk) {
                Ok(_) => {
                    fed += chunk.len();
                    assert!(p.pending.len() <= MAX_SSE_LINE_BYTES);
                }
                Err(e) => break e,
            }
            assert!(fed <= MAX_SSE_LINE_BYTES, "accepted {fed} bytes");
        };
        assert!(matches!(
            err,
            SseLimitError::Line { limit } if limit == MAX_SSE_LINE_BYTES
        ));
        assert_eq!(p.pending.len(), MAX_SSE_LINE_BYTES);
    }

    #[test]
    fn parser_refuses_endless_data_lines_but_accepts_an_event_at_the_cap() {
        // Small limits keep the acceptance boundary exact.
        let mut p = SseParser::with_limits(64, 10);
        let events = p.feed(b"data: 0123456789\n\n").unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data.len(), 10);
        let mut p = SseParser::with_limits(64, 10);
        assert!(matches!(
            p.feed(b"data: 0123456789X\n").unwrap_err(),
            SseLimitError::Event { limit: 10 }
        ));

        // Against the production caps, endless `data:` lines are cut at the
        // per-event cap instead of growing the payload without bound.
        let mut p = SseParser::default();
        let line = format!("data: {}\n", "x".repeat(64 * 1024));
        loop {
            match p.feed(line.as_bytes()) {
                Ok(events) => assert!(events.is_empty(), "no blank line was sent"),
                Err(e) => {
                    assert!(matches!(e, SseLimitError::Event { .. }));
                    break;
                }
            }
            assert!(p.data_bytes <= MAX_SSE_EVENT_BYTES);
        }
        assert!(p.data_bytes <= MAX_SSE_EVENT_BYTES);
    }

    #[test]
    fn parser_limits_are_configurable_for_small_frames() {
        let mut p = SseParser::with_limits(32, 10);
        assert!(p.feed(b"data: 1234\n").unwrap().is_empty());
        assert!(p.feed(b"data: 5678\n").unwrap().is_empty());
        // The second data line pushed the joined payload over 10 bytes.
        assert!(matches!(
            p.feed(b"data: 9\n").unwrap_err(),
            SseLimitError::Event { limit: 10 }
        ));
        let mut p = SseParser::with_limits(8, 64);
        assert!(matches!(
            p.feed(b"data: 123456789").unwrap_err(),
            SseLimitError::Line { limit: 8 }
        ));
    }

    #[test]
    fn path_encodes_filters() {
        assert_eq!(
            tail_path("team:worker", Some("error"), Some("5xx"), Some("hello world")),
            "/api/v1/observability/tail?workers=team%3Aworker&level=error&status=5xx&q=hello%20world"
        );
        assert_eq!(
            tail_path("team:worker", None, None, None),
            "/api/v1/observability/tail?workers=team%3Aworker"
        );
        // Empty filters are omitted rather than sent as empty values.
        assert_eq!(
            tail_path("team:worker", Some(""), Some(""), Some("")),
            "/api/v1/observability/tail?workers=team%3Aworker"
        );
    }

    #[test]
    fn format_parse_defaults_to_pretty_and_rejects_unknown_values() {
        assert_eq!(TailFormat::parse(None).unwrap(), TailFormat::Pretty);
        assert_eq!(
            TailFormat::parse(Some("pretty")).unwrap(),
            TailFormat::Pretty
        );
        assert_eq!(TailFormat::parse(Some("json")).unwrap(), TailFormat::Json);
        let err = TailFormat::parse(Some("yaml")).unwrap_err();
        assert!(err.contains("json|pretty"), "{err}");
    }

    #[test]
    fn render_pretty_record_and_dropped_event() {
        let data = r#"{"seq":1,"workerId":"team:w","tsMs":1700000000000,"level":"info","kind":"log","message":"hello","truncated":false}"#;
        let event = SseEvent {
            event: Some("log".into()),
            id: None,
            data: data.into(),
        };
        let line = render_event(&event, TailFormat::Pretty);
        assert!(line.contains("INFO hello"), "{line}");
        // Pretty timestamps are unambiguous when copied out of
        // context: date + time + numeric UTC offset (RFC3339), not a
        // bare time of day.
        let token = line.split_whitespace().next().unwrap();
        let parsed = chrono::DateTime::parse_from_rfc3339(token)
            .unwrap_or_else(|e| panic!("timestamp {token:?} is not RFC3339 ({e}): {line:?}"));
        assert_eq!(parsed.timestamp_millis(), 1700000000000);
        let dropped = SseEvent {
            event: Some("dropped".into()),
            id: None,
            data: r#"{"count":3}"#.into(),
        };
        assert!(render_event(&dropped, TailFormat::Pretty).contains("dropped 3"));
        assert_eq!(render_event(&event, TailFormat::Json), data);
    }

    #[test]
    fn pretty_fallback_escapes_control_text() {
        let raw = "x\u{1b}]0;title\u{7}y\u{9b}2Jz\nw".to_string();
        let event = SseEvent {
            event: Some("control".into()),
            id: None,
            data: raw,
        };
        assert_eq!(
            render_event(&event, TailFormat::Pretty),
            "x\\u{1b}]0;title\\u{7}y\\u{9b}2Jz\\nw"
        );

        let dropped = SseEvent {
            event: Some("dropped".into()),
            id: None,
            data: "not-a-count\u{1b}[2J".into(),
        };
        let line = render_event(&dropped, TailFormat::Pretty);
        assert!(!line.chars().any(char::is_control), "{line:?}");
    }

    #[test]
    fn json_mode_keeps_safe_payload_byte_exact() {
        let data = r#"{"seq":1,"level":"info","message":"hello"}"#;
        let event = SseEvent {
            event: Some("log".into()),
            id: None,
            data: data.into(),
        };
        assert_eq!(render_event(&event, TailFormat::Json), data);
    }

    #[test]
    fn json_mode_escapes_control_text_without_breaking_json() {
        // ESC/BEL are raw inside a JSON string (invalid JSON), C1 CSI is
        // legal in a string but still terminal-active. The output must be
        // one control-free line that parses back to the same text.
        let raw = "hi\u{1b}]0;owned\u{7}\u{9b}2J\nend".to_string();
        let data = format!(r#"{{"message":"{raw}"}}"#);
        let event = SseEvent {
            event: Some("log".into()),
            id: None,
            data,
        };
        let line = render_event(&event, TailFormat::Json);
        assert!(
            !line.chars().any(char::is_control),
            "control bytes reached the terminal: {line:?}"
        );
        assert_eq!(line.lines().count(), 1);
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["message"], raw);
    }

    #[test]
    fn json_mode_escapes_control_after_backslash() {
        // A raw control immediately after a backslash must not hide
        // behind the escaped state.
        let data = "{\"m\":\"x\\\u{1b}[2J\"}".to_string();
        let event = SseEvent {
            event: Some("log".into()),
            id: None,
            data,
        };
        let line = render_event(&event, TailFormat::Json);
        assert!(!line.chars().any(char::is_control), "{line:?}");
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["m"], "x\u{1b}[2J");
    }

    #[test]
    fn pretty_compact_fallback_escapes_control_text() {
        // An unknown record shape keeps the compact JSON fallback; a C1
        // byte in the peer's string must still be escaped for the terminal.
        let data = "{\"unknown\":\"\u{9b}2J\"}";
        let event = SseEvent {
            event: Some("control".into()),
            id: None,
            data: data.into(),
        };
        let line = render_event(&event, TailFormat::Pretty);
        assert!(!line.chars().any(char::is_control), "{line:?}");
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["unknown"], "\u{9b}2J");
    }
}
