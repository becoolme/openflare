//! Read-only enforcement for Hyperdrive pg-wire sessions (issue #553).
//!
//! A read-only effective grant is enforced in two independent layers:
//!
//! 1. **PostgreSQL itself.** The proxy pins the backend session with
//!    `default_transaction_read_only = on` before the client is
//!    admitted (see `pgproxy`), so every write, DDL statement or
//!    data-modifying CTE fails inside a read-only transaction.
//! 2. **This module.** The session setting can be changed by the
//!    connected role, so the proxy does not let client SQL reach the
//!    backend unless it is *positively* known to be harmless:
//!    - client SQL text (simple `Query` and extended `Parse`) is lexed
//!      following PostgreSQL's lexical rules and every statement must
//!      start with an allowlisted command ([`classify`]); anything the
//!      lexer cannot classify, or reads ambiguously, is rejected;
//!    - a small set of functions that change settings or execute SQL
//!      text dynamically is rejected by whole identifier, wherever it
//!      appears in a statement;
//!    - `FunctionCall` messages are rejected;
//!    - the backend's `ParameterStatus` reports are watched: if
//!      `default_transaction_read_only` is ever reported as anything
//!      but `on` the session ends and the backend is discarded. Client
//!      messages are held while a cycle is outstanding, so a report is
//!      seen before the next cycle starts. This is detection, not a
//!      barrier: it cannot stop later statements of the same cycle,
//!      and `transaction_read_only` is never reported.
//!
//! A rejected statement never reaches PostgreSQL as written: it is
//! replaced by a statement that fails during parse analysis with the
//! typed `PG_READ_ONLY_VIOLATION` code in its message. The backend
//! therefore produces the error itself, with exactly PostgreSQL's
//! transaction and extended-protocol semantics (an open transaction is
//! marked failed, an extended batch is skipped until `Sync`), and the
//! session continues. Only situations where the backend state cannot
//! be known end the session ([`GateKill`]).

use std::collections::{HashMap, VecDeque};

use crate::pgwire::PG_MESSAGE_MAX;

/// Most client bytes a read-only session holds in memory at once.
/// Client messages are classified whole, so this also bounds the
/// largest single client message a read-only session accepts.
pub const READ_ONLY_BUFFER_MAX: usize = 1024 * 1024;

/// Longest backend `ParameterStatus` body that is inspected; longer
/// ones cannot be one of the watched settings and pass through.
const PARAMETER_STATUS_CAPTURE: usize = 512;

/// Typed code carried in the message of a rejected statement.
pub const VIOLATION_CODE: &str = "PG_READ_ONLY_VIOLATION";

/// The statement substituted for a rejected one: it fails during
/// parse analysis (an invalid integer literal), so nothing executes
/// and the client receives an ordinary `ErrorResponse` naming the
/// typed code.
const REJECTION_SQL: &str = "SELECT 'of pgproxy PG_READ_ONLY_VIOLATION: statement is not allowed on a read-only Hyperdrive binding'::int";

/// Functions rejected wherever they appear: they change settings, run
/// SQL text inside the server (beyond the reach of the lexical check),
/// signal or lock against other sessions, or change server state that
/// a read-only transaction does not protect (sequences, transaction
/// ids, statistics, replication slots). The list is not exhaustive;
/// database privileges remain the real boundary.
const DENIED_FUNCTIONS: &[&str] = &[
    "set_config",
    "query_to_xml",
    "query_to_xmlschema",
    "query_to_xml_and_xmlschema",
    "cursor_to_xml",
    "cursor_to_xmlschema",
    "ts_stat",
    "ts_rewrite",
    "crosstab",
    "crosstab2",
    "crosstab3",
    "crosstab4",
    "connectby",
    "xpath_table",
    "lo_export",
    "lo_import",
    "lo_creat",
    "lo_create",
    "lo_from_bytea",
    "lo_put",
    "lo_truncate",
    "lo_truncate64",
    "lo_unlink",
    "lo_open",
    "lowrite",
    "pg_file_write",
    "pg_file_rename",
    "pg_file_unlink",
    "pg_reload_conf",
    "pg_promote",
    "pg_notify",
    "pg_terminate_backend",
    "pg_cancel_backend",
    "pg_replication_slot_advance",
    "nextval",
    "setval",
    "pg_current_xact_id",
    "pg_current_xact_id_if_assigned",
    "txid_current",
    "txid_current_if_assigned",
];

/// Prefix-matched function families (`dblink`, `dblink_exec`, ...;
/// replication slot and origin management).
const DENIED_FUNCTION_PREFIXES: &[&str] = &[
    "dblink",
    "pg_create_",
    "pg_drop_replication",
    "pg_replication_origin",
    "pg_logical_emit",
    "pg_logical_slot_",
    "pg_copy_",
    "pg_background",
    "pg_advisory_",
    "pg_try_advisory_",
    "pg_stat_reset",
];

/// Settings a read-only session may `SET`/`RESET`: client-side
/// formatting, timeouts and name resolution. Everything else —
/// transaction modes, encodings, roles, authorization — is rejected.
const ALLOWED_SETTINGS: &[&str] = &[
    "application_name",
    "search_path",
    "statement_timeout",
    "lock_timeout",
    "idle_in_transaction_session_timeout",
    "idle_session_timeout",
    "datestyle",
    "intervalstyle",
    "timezone",
    "extra_float_digits",
    "bytea_output",
    "client_min_messages",
];

/// Client encodings in which a multibyte character may contain the
/// bytes of a quote or a backslash. The backend must never use one in
/// a read-only session (the lexer here assumes an ASCII-safe
/// encoding).
const UNSAFE_CLIENT_ENCODINGS: &[&str] = &[
    "SJIS",
    "SHIFT_JIS_2004",
    "BIG5",
    "GBK",
    "UHC",
    "GB18030",
    "JOHAB",
];

// ---------------------------------------------------------------- lexer

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    /// Identifier or keyword: ASCII-lowercased when unquoted, exact
    /// when double-quoted.
    Ident { text: String, quoted: bool },
    /// Any string constant (contents are data and never inspected).
    Str,
    /// Numeric constant or positional parameter.
    Num,
    /// A single punctuation/operator byte.
    Punct(u8),
}

/// Why SQL text could not be lexed; always a rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexError {
    Unterminated,
    /// `U&'...'` / `U&"..."`: escapes are not decoded here.
    UnicodeEscape,
    /// A NUL byte or other byte PostgreSQL's scanner does not accept.
    BadByte,
}

fn is_space(b: u8) -> bool {
    // PostgreSQL's scanner: space, tab, LF, CR, FF and (16+) VT.
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | 0x0b)
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn is_ident_cont(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit() || b == b'$'
}

/// Lex SQL text into tokens following PostgreSQL's lexical rules, under
/// the given `standard_conforming_strings` setting. Comments and
/// whitespace are dropped; statement separators are `Punct(b';')`.
fn lex(sql: &[u8], standard_strings: bool) -> Result<Vec<Tok>, LexError> {
    let mut out = Vec::new();
    let n = sql.len();
    let mut i = 0usize;
    while i < n {
        let b = sql[i];
        if is_space(b) {
            i += 1;
            continue;
        }
        if b == 0 {
            return Err(LexError::BadByte);
        }
        // Line comment: ends at LF *or* CR.
        if b == b'-' && sql.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < n && sql[i] != b'\n' && sql[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        // Block comment: nests.
        if b == b'/' && sql.get(i + 1) == Some(&b'*') {
            let mut depth = 1u32;
            i += 2;
            while depth > 0 {
                if i + 1 >= n {
                    return Err(LexError::Unterminated);
                }
                if sql[i] == b'/' && sql[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if sql[i] == b'*' && sql[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if b == b'\'' {
            i = lex_string(sql, i + 1, plain_escapes(standard_strings))?;
            out.push(Tok::Str);
            continue;
        }
        if b == b'"' {
            let (text, next) = lex_quoted_ident(sql, i + 1)?;
            out.push(Tok::Ident { text, quoted: true });
            i = next;
            continue;
        }
        if is_ident_start(b) {
            let next = sql.get(i + 1).copied();
            // String-constant prefixes win over a one-letter identifier
            // (the scanner takes the longest match).
            if next == Some(b'\'') {
                match b {
                    b'e' | b'E' => {
                        i = lex_string(sql, i + 2, Escapes::Backslash)?;
                        out.push(Tok::Str);
                        continue;
                    }
                    b'n' | b'N' => {
                        i = lex_string(sql, i + 2, plain_escapes(standard_strings))?;
                        out.push(Tok::Str);
                        continue;
                    }
                    b'b' | b'B' | b'x' | b'X' => {
                        i = lex_string(sql, i + 2, Escapes::None)?;
                        out.push(Tok::Str);
                        continue;
                    }
                    _ => {}
                }
            }
            if matches!(b, b'u' | b'U')
                && next == Some(b'&')
                && matches!(sql.get(i + 2), Some(b'\'') | Some(b'"'))
            {
                return Err(LexError::UnicodeEscape);
            }
            let start = i;
            while i < n && is_ident_cont(sql[i]) {
                i += 1;
            }
            let text = String::from_utf8_lossy(&sql[start..i]).to_ascii_lowercase();
            out.push(Tok::Ident {
                text,
                quoted: false,
            });
            continue;
        }
        if b == b'$' {
            // Positional parameter `$1`.
            if sql.get(i + 1).is_some_and(u8::is_ascii_digit) {
                i += 1;
                while i < n && sql[i].is_ascii_digit() {
                    i += 1;
                }
                out.push(Tok::Num);
                continue;
            }
            // Dollar quote `$tag$...$tag$` (tag may be empty, never
            // starts with a digit, never contains `$`).
            let mut j = i + 1;
            while j < n && (is_ident_start(sql[j]) || sql[j].is_ascii_digit()) {
                j += 1;
            }
            if j < n && sql[j] == b'$' {
                let delim = &sql[i..=j];
                let body = j + 1;
                match find(&sql[body..], delim) {
                    Some(at) => {
                        i = body + at + delim.len();
                        out.push(Tok::Str);
                        continue;
                    }
                    None => return Err(LexError::Unterminated),
                }
            }
            out.push(Tok::Punct(b'$'));
            i += 1;
            continue;
        }
        if b.is_ascii_digit() || (b == b'.' && sql.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            // Digits and dots only: trailing letters lex as a separate
            // identifier, so a name glued to a number is still seen.
            while i < n && (sql[i].is_ascii_digit() || sql[i] == b'.') {
                i += 1;
            }
            out.push(Tok::Num);
            continue;
        }
        if b < 0x20 || b == 0x7f {
            return Err(LexError::BadByte);
        }
        out.push(Tok::Punct(b));
        i += 1;
    }
    Ok(out)
}

/// Escape rules inside a quoted string constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Escapes {
    /// `''` is a quote (plain strings with
    /// `standard_conforming_strings` on).
    Standard,
    /// `''` and backslash escapes (`E'...'`, or plain strings with
    /// `standard_conforming_strings` off).
    Backslash,
    /// No escapes at all (`B'...'`, `X'...'`).
    None,
}

fn plain_escapes(standard_strings: bool) -> Escapes {
    if standard_strings {
        Escapes::Standard
    } else {
        Escapes::Backslash
    }
}

/// Scan a quoted string body starting after the opening quote;
/// returns the index after the string constant.
///
/// A closing quote followed by whitespace that contains a newline and
/// then another quote continues the *same* constant, with the same
/// escape rules (SQL-standard string continuation): the scan goes on
/// after the second quote.
fn lex_string(sql: &[u8], mut i: usize, escapes: Escapes) -> Result<usize, LexError> {
    let n = sql.len();
    while i < n {
        match sql[i] {
            b'\\' if escapes == Escapes::Backslash => i += 2,
            b'\'' if escapes != Escapes::None && sql.get(i + 1) == Some(&b'\'') => i += 2,
            b'\'' => match string_continuation(sql, i + 1)? {
                Some(next) => i = next,
                None => return Ok(i + 1),
            },
            0 => return Err(LexError::BadByte),
            _ => i += 1,
        }
    }
    Err(LexError::Unterminated)
}

/// After a closing quote at `i - 1`: if the following whitespace and
/// line comments contain a newline and are followed by a quote, the
/// string continues; returns the index after that quote. Block
/// comments end the gap (PostgreSQL does not continue across them). A
/// vertical tab in a continuation gap is rejected: whether it counts
/// as whitespace differs between PostgreSQL versions.
fn string_continuation(sql: &[u8], mut i: usize) -> Result<Option<usize>, LexError> {
    let n = sql.len();
    let mut newline = false;
    let mut vertical_tab = false;
    while i < n {
        match sql[i] {
            b'\n' | b'\r' => {
                newline = true;
                i += 1;
            }
            0x0b => {
                vertical_tab = true;
                i += 1;
            }
            b' ' | b'\t' | 0x0c => i += 1,
            b'-' if sql.get(i + 1) == Some(&b'-') => {
                while i < n && sql[i] != b'\n' && sql[i] != b'\r' {
                    i += 1;
                }
            }
            b'\'' if newline => {
                if vertical_tab {
                    return Err(LexError::BadByte);
                }
                return Ok(Some(i + 1));
            }
            _ => break,
        }
    }
    Ok(None)
}

fn lex_quoted_ident(sql: &[u8], mut i: usize) -> Result<(String, usize), LexError> {
    let mut text = Vec::new();
    let n = sql.len();
    while i < n {
        match sql[i] {
            b'"' if sql.get(i + 1) == Some(&b'"') => {
                text.push(b'"');
                i += 2;
            }
            b'"' => return Ok((String::from_utf8_lossy(&text).into_owned(), i + 1)),
            0 => return Err(LexError::BadByte),
            c => {
                text.push(c);
                i += 1;
            }
        }
    }
    Err(LexError::Unterminated)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

// ----------------------------------------------------------- classifier

/// What a read-only session may do with one SQL text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every statement is allowlisted. `ends_transaction` is set when
    /// the (last) statement is `COMMIT`/`ROLLBACK`/`END`/`ABORT`.
    Allowed { ends_transaction: bool },
    /// Not allowed (or not classifiable): never sent as written.
    Rejected,
}

impl Verdict {
    pub fn allowed(self) -> bool {
        matches!(self, Verdict::Allowed { .. })
    }
}

/// Classify client SQL text for a read-only session. The text is
/// lexed under both `standard_conforming_strings` settings and must
/// be allowed under both, so the verdict does not depend on a setting
/// the client might influence. Multi-statement text is allowed only
/// when every statement is, and a transaction-ending statement only
/// as the last one.
pub fn classify(sql: &[u8]) -> Verdict {
    let on = classify_lexed(sql, true);
    let off = classify_lexed(sql, false);
    match (on, off) {
        (
            Verdict::Allowed {
                ends_transaction: a,
            },
            Verdict::Allowed {
                ends_transaction: b,
            },
        ) => Verdict::Allowed {
            ends_transaction: a || b,
        },
        _ => Verdict::Rejected,
    }
}

fn classify_lexed(sql: &[u8], standard_strings: bool) -> Verdict {
    let Ok(tokens) = lex(sql, standard_strings) else {
        return Verdict::Rejected;
    };
    if tokens.iter().any(denied_identifier) {
        return Verdict::Rejected;
    }
    let statements: Vec<&[Tok]> = tokens
        .split(|t| *t == Tok::Punct(b';'))
        .filter(|s| !s.is_empty())
        .collect();
    let mut ends_transaction = false;
    for (idx, stmt) in statements.iter().enumerate() {
        match classify_statement(stmt) {
            None => return Verdict::Rejected,
            Some(ends) => {
                if ends && idx + 1 != statements.len() {
                    return Verdict::Rejected;
                }
                ends_transaction = ends;
            }
        }
    }
    Verdict::Allowed { ends_transaction }
}

fn denied_identifier(tok: &Tok) -> bool {
    let Tok::Ident { text, .. } = tok else {
        return false;
    };
    // Quoted names are compared exactly; PostgreSQL resolves
    // "set_config" to the same function as set_config.
    DENIED_FUNCTIONS.contains(&text.as_str())
        || DENIED_FUNCTION_PREFIXES.iter().any(|p| text.starts_with(p))
}

/// Unquoted keyword at `i`.
fn kw(stmt: &[Tok], i: usize) -> Option<&str> {
    match stmt.get(i) {
        Some(Tok::Ident {
            text,
            quoted: false,
        }) => Some(text.as_str()),
        _ => None,
    }
}

/// `Some(ends_transaction)` for an allowlisted statement.
fn classify_statement(stmt: &[Tok]) -> Option<bool> {
    // Parenthesised query: `(SELECT ...) UNION (...)`.
    if stmt.first() == Some(&Tok::Punct(b'(')) {
        let first = stmt.iter().position(|t| *t != Tok::Punct(b'('))?;
        return match kw(stmt, first)? {
            "select" | "values" | "with" | "table" => Some(false),
            _ => None,
        };
    }
    match kw(stmt, 0)? {
        "select" | "values" | "with" | "table" | "show" | "fetch" | "move" | "close"
        | "deallocate" | "declare" | "savepoint" | "release" => Some(false),
        "explain" => {
            // `EXPLAIN ANALYZE` executes its statement. The option may
            // also be spelled as a quoted identifier inside the option
            // list, so quoted names count too.
            let analyzes = stmt.iter().any(|t| {
                matches!(t, Tok::Ident { text, .. }
                    if matches!(text.to_ascii_lowercase().as_str(), "analyze" | "analyse"))
            });
            (!analyzes).then_some(false)
        }
        "begin" => {
            let mut i = 1;
            if matches!(kw(stmt, i), Some("work" | "transaction")) {
                i += 1;
            }
            transaction_modes_ok(&stmt[i..]).then_some(false)
        }
        "start" => (kw(stmt, 1) == Some("transaction") && transaction_modes_ok(&stmt[2..]))
            .then_some(false),
        "commit" | "end" | "abort" => transaction_end_ok(&stmt[1..]).then_some(true),
        "rollback" => {
            if kw(stmt, 1) == Some("to")
                || (matches!(kw(stmt, 1), Some("work" | "transaction"))
                    && kw(stmt, 2) == Some("to"))
            {
                // ROLLBACK TO SAVEPOINT: stays in the transaction.
                return Some(false);
            }
            transaction_end_ok(&stmt[1..]).then_some(true)
        }
        "set" => set_ok(&stmt[1..]).then_some(false),
        "reset" => (stmt.len() == 2 && setting_allowed(&stmt[1])).then_some(false),
        _ => None,
    }
}

/// `[WORK|TRANSACTION] [AND NO CHAIN]` and nothing else (this also
/// rejects `COMMIT PREPARED` / `ROLLBACK PREPARED`).
fn transaction_end_ok(rest: &[Tok]) -> bool {
    let mut i = 0;
    if matches!(kw(rest, i), Some("work" | "transaction")) {
        i += 1;
    }
    if kw(rest, i) == Some("and") {
        if kw(rest, i + 1) != Some("no") || kw(rest, i + 2) != Some("chain") {
            return false;
        }
        i += 3;
    }
    i == rest.len()
}

/// Transaction modes allowed in `BEGIN` / `START TRANSACTION` /
/// `SET TRANSACTION`: isolation levels, `READ ONLY` and
/// `[NOT] DEFERRABLE`, optionally comma-separated. `READ WRITE` and
/// anything unrecognised are rejected.
fn transaction_modes_ok(rest: &[Tok]) -> bool {
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == Tok::Punct(b',') {
            i += 1;
            continue;
        }
        match kw(rest, i) {
            Some("isolation") => {
                if kw(rest, i + 1) != Some("level") {
                    return false;
                }
                match (kw(rest, i + 2), kw(rest, i + 3)) {
                    (Some("serializable"), _) => i += 3,
                    (Some("repeatable"), Some("read")) => i += 4,
                    (Some("read"), Some("committed" | "uncommitted")) => i += 4,
                    _ => return false,
                }
            }
            Some("read") if kw(rest, i + 1) == Some("only") => i += 2,
            Some("deferrable") => i += 1,
            Some("not") if kw(rest, i + 1) == Some("deferrable") => i += 2,
            _ => return false,
        }
    }
    true
}

fn setting_allowed(tok: &Tok) -> bool {
    match tok {
        // Setting names are case-insensitive, quoted or not.
        Tok::Ident { text, .. } => ALLOWED_SETTINGS.contains(&text.to_ascii_lowercase().as_str()),
        _ => false,
    }
}

/// `SET TRANSACTION <modes>`, `SET [SESSION|LOCAL] TIME ZONE ...` and
/// `SET [SESSION|LOCAL] <allowed setting> {TO|=} ...`.
fn set_ok(rest: &[Tok]) -> bool {
    if kw(rest, 0) == Some("transaction") {
        return transaction_modes_ok(&rest[1..]);
    }
    let mut i = 0;
    if matches!(kw(rest, 0), Some("session" | "local")) {
        i = 1;
    }
    if kw(rest, i) == Some("time") && kw(rest, i + 1) == Some("zone") {
        return rest.len() > i + 2;
    }
    if !rest.get(i).is_some_and(setting_allowed) {
        return false;
    }
    // A qualified (`a.b`) name is a different setting.
    matches!(kw(rest, i + 1), Some("to")) || rest.get(i + 1) == Some(&Tok::Punct(b'='))
}

// ----------------------------------------------------------------- gate

/// Why a read-only session must end with its backend discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateKill {
    /// The backend reported a setting that breaks the read-only
    /// guarantee (transaction mode turned off, unsafe encoding).
    BackendState,
    /// A client message larger than [`READ_ONLY_BUFFER_MAX`], or an
    /// impossible frame length.
    TooLarge,
    /// A message sequence after which the backend's transaction state
    /// cannot be known (e.g. an `Execute` following a
    /// transaction-ending `Execute` before `Sync`).
    Uncertain,
}

/// Result of feeding client bytes through the gate.
#[derive(Debug, Default)]
pub struct ClientOutput {
    /// Bytes to send to the backend (possibly with substitutions).
    pub forward: Vec<u8>,
    /// The client sent `Terminate`: end the session after forwarding.
    pub terminated: bool,
}

/// A forwarded message that changes the statement/portal tables once
/// the backend confirms it.
#[derive(Debug, Clone)]
enum Effect {
    /// `Parse` → `ParseComplete`.
    Parse { name: Vec<u8>, ends: bool },
    /// A substituted `Parse`: it always fails, so a `ParseComplete`
    /// for it means the backend state is unknown.
    RejectedParse,
    /// `Bind` → `BindComplete`.
    Bind { portal: Vec<u8>, ends: bool },
    /// `Close` → `CloseComplete`.
    Close { kind: u8, name: Vec<u8> },
}

/// Client→backend gate for a read-only session. Client bytes are
/// buffered (bounded by [`READ_ONLY_BUFFER_MAX`]) until whole messages
/// are available; messages are processed only while no cycle
/// (`Query`, `Sync`, `FunctionCall`) is waiting for the backend's
/// `ReadyForQuery`, so every backend `ParameterStatus` report is seen
/// before the next client statement is forwarded.
#[derive(Debug, Default)]
pub struct ReadOnlyGate {
    inbuf: Vec<u8>,
    awaiting_ready: bool,
    /// Extended-protocol messages forwarded since the last `Sync`.
    batch_open: bool,
    /// An `Execute` of a transaction-ending portal ran in this batch.
    ended_in_batch: bool,
    /// A substituted (always failing) `Parse` was forwarded in this
    /// batch: the backend skips every later message until `Sync`, so
    /// they neither change the statement/portal tables nor execute.
    skip_to_sync: bool,
    /// Prepared statement name → ends a transaction, as the backend
    /// will see it if every message forwarded in the open batch
    /// succeeds (a message only runs when all earlier ones in its
    /// batch did, so this view is exact for the message being judged).
    statements: HashMap<Vec<u8>, bool>,
    /// Portal name → ends a transaction (same view).
    portals: HashMap<Vec<u8>, bool>,
    /// The same tables, changed only by the backend's completion
    /// replies. When a batch ends the views above are reset to these,
    /// so a message the backend skipped or failed never counts.
    confirmed_statements: HashMap<Vec<u8>, bool>,
    confirmed_portals: HashMap<Vec<u8>, bool>,
    /// Forwarded table changes still waiting for their completion
    /// reply, in order.
    pending: VecDeque<Effect>,
    /// A `Sync` was forwarded and its `ReadyForQuery` has not arrived.
    sync_outstanding: bool,
    /// Incremental backend frame parser.
    up_header: Vec<u8>,
    up_tag: u8,
    up_left: usize,
    up_in_body: bool,
    /// Body of a backend `ParameterStatus`; `None` once it outgrew
    /// [`PARAMETER_STATUS_CAPTURE`].
    up_capture: Option<Vec<u8>>,
    terminated: bool,
}

impl ReadOnlyGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// True while a cycle waits for the backend's `ReadyForQuery`:
    /// the relay stops reading the client until it arrives.
    pub fn awaiting_ready(&self) -> bool {
        self.awaiting_ready
    }

    /// True once the client sent `Terminate`.
    pub fn terminated(&self) -> bool {
        self.terminated
    }

    /// Buffer client bytes and release every whole message that may be
    /// processed now.
    pub fn feed_client(&mut self, bytes: &[u8]) -> Result<ClientOutput, GateKill> {
        self.inbuf.extend_from_slice(bytes);
        self.drain()
    }

    /// Process buffered client messages until a cycle is outstanding,
    /// the buffer holds no whole message, or the client terminated.
    pub fn drain(&mut self) -> Result<ClientOutput, GateKill> {
        let mut out = ClientOutput::default();
        let mut pos = 0usize;
        while !self.awaiting_ready && !self.terminated {
            let avail = &self.inbuf[pos..];
            if avail.len() < 5 {
                break;
            }
            let tag = avail[0];
            let len = u32::from_be_bytes(avail[1..5].try_into().unwrap());
            if !(4..=PG_MESSAGE_MAX).contains(&len) || len as usize + 1 > READ_ONLY_BUFFER_MAX {
                return Err(GateKill::TooLarge);
            }
            let total = len as usize + 1;
            if avail.len() < total {
                break;
            }
            let frame = avail[..total].to_vec();
            pos += total;
            self.process(tag, &frame, &mut out)?;
        }
        self.inbuf.drain(..pos);
        out.terminated = self.terminated;
        if self.inbuf.len() > READ_ONLY_BUFFER_MAX {
            return Err(GateKill::TooLarge);
        }
        Ok(out)
    }

    fn process(&mut self, tag: u8, frame: &[u8], out: &mut ClientOutput) -> Result<(), GateKill> {
        let body = &frame[5..];
        if !names_fit(tag, body) {
            return Err(GateKill::Uncertain);
        }
        match tag {
            b'X' => {
                self.terminated = true;
            }
            b'Q' => {
                // A Query inside an open extended batch may be skipped by
                // the backend (after an error it ignores everything up to
                // Sync), leaving no ReadyForQuery to wait for.
                if self.batch_open {
                    return Err(GateKill::Uncertain);
                }
                let sql = cstr(body).ok_or(GateKill::Uncertain)?;
                if classify(sql).allowed() {
                    out.forward.extend_from_slice(frame);
                } else {
                    out.forward.extend_from_slice(&query_frame(REJECTION_SQL));
                }
                self.drop_unnamed();
                self.awaiting_ready = true;
            }
            b'F' => {
                // FunctionCall carries no SQL text and can invoke any
                // function by OID: always rejected.
                if self.batch_open {
                    return Err(GateKill::Uncertain);
                }
                out.forward.extend_from_slice(&query_frame(REJECTION_SQL));
                self.drop_unnamed();
                self.awaiting_ready = true;
            }
            b'P' => {
                let (name, rest) = split_cstr(body).ok_or(GateKill::Uncertain)?;
                let sql = cstr(rest).ok_or(GateKill::Uncertain)?;
                if self.skip_to_sync {
                    // Ignored by the backend; still never sent as
                    // written unless allowed.
                    if classify(sql).allowed() {
                        out.forward.extend_from_slice(frame);
                    } else {
                        out.forward
                            .extend_from_slice(&parse_frame(name, REJECTION_SQL));
                    }
                    return Ok(());
                }
                match classify(sql) {
                    Verdict::Allowed { ends_transaction } => {
                        // The unnamed statement is always replaced. A
                        // named one that already exists makes the Parse
                        // fail and the old statement stays, so its class
                        // is merged rather than overwritten.
                        let entry = self.statements.entry(name.to_vec()).or_insert(false);
                        *entry = if name.is_empty() {
                            ends_transaction
                        } else {
                            *entry || ends_transaction
                        };
                        self.pending.push_back(Effect::Parse {
                            name: name.to_vec(),
                            ends: ends_transaction,
                        });
                        out.forward.extend_from_slice(frame);
                    }
                    Verdict::Rejected => {
                        if name.is_empty() {
                            // A failed unnamed Parse drops the previous
                            // unnamed statement.
                            self.statements.remove(name);
                        }
                        out.forward
                            .extend_from_slice(&parse_frame(name, REJECTION_SQL));
                        self.pending.push_back(Effect::RejectedParse);
                        self.skip_to_sync = true;
                    }
                }
                self.batch_open = true;
            }
            b'B' | b'E' | b'C' if self.skip_to_sync => {
                out.forward.extend_from_slice(frame);
            }
            b'B' => {
                let (portal, rest) = split_cstr(body).ok_or(GateKill::Uncertain)?;
                let (stmt, _) = split_cstr(rest).ok_or(GateKill::Uncertain)?;
                // A statement this session did not prepare is treated as
                // possibly ending the transaction.
                let ends = self.statements.get(stmt).copied().unwrap_or(true);
                let entry = self.portals.entry(portal.to_vec()).or_insert(false);
                *entry = if portal.is_empty() {
                    ends
                } else {
                    *entry || ends
                };
                self.pending.push_back(Effect::Bind {
                    portal: portal.to_vec(),
                    ends,
                });
                out.forward.extend_from_slice(frame);
                self.batch_open = true;
            }
            b'E' => {
                if self.ended_in_batch {
                    return Err(GateKill::Uncertain);
                }
                let (portal, _) = split_cstr(body).ok_or(GateKill::Uncertain)?;
                // Unknown portals (e.g. cursors opened by DECLARE) are
                // treated as possibly ending the transaction.
                if self.portals.get(portal).copied().unwrap_or(true) {
                    self.ended_in_batch = true;
                }
                out.forward.extend_from_slice(frame);
                self.batch_open = true;
            }
            b'C' => {
                let (&kind, rest) = body.split_first().ok_or(GateKill::Uncertain)?;
                let name = cstr(rest).ok_or(GateKill::Uncertain)?;
                match kind {
                    b'S' => {
                        self.statements.remove(name);
                    }
                    b'P' => {
                        self.portals.remove(name);
                    }
                    _ => return Err(GateKill::Uncertain),
                }
                self.pending.push_back(Effect::Close {
                    kind,
                    name: name.to_vec(),
                });
                out.forward.extend_from_slice(frame);
                self.batch_open = true;
            }
            b'S' => {
                out.forward.extend_from_slice(frame);
                self.batch_open = false;
                self.ended_in_batch = false;
                self.skip_to_sync = false;
                self.sync_outstanding = true;
                self.awaiting_ready = true;
            }
            // Describe can fail, after which the backend skips every
            // message up to Sync: it opens a batch like the others.
            b'D' => {
                out.forward.extend_from_slice(frame);
                self.batch_open = true;
            }
            // Flush and copy-data messages (COPY itself is never
            // allowed, and the backend ignores stray copy data).
            b'H' | b'd' | b'c' | b'f' => {
                out.forward.extend_from_slice(frame);
            }
            _ => return Err(GateKill::Uncertain),
        }
        Ok(())
    }

    /// A simple Query (or the one substituted for a FunctionCall)
    /// replaces the unnamed statement and portal; until one is
    /// confirmed again, `Bind`/`Execute` of the unnamed name count as
    /// possibly ending a transaction.
    fn drop_unnamed(&mut self) {
        for table in [
            &mut self.statements,
            &mut self.portals,
            &mut self.confirmed_statements,
            &mut self.confirmed_portals,
        ] {
            table.remove(&b""[..]);
        }
    }

    /// Apply the oldest pending table change on its completion reply.
    fn confirm(&mut self, reply: u8) -> Result<(), GateKill> {
        match (reply, self.pending.pop_front()) {
            (b'1', Some(Effect::Parse { name, ends })) => {
                merge(&mut self.confirmed_statements, name, ends);
            }
            (b'2', Some(Effect::Bind { portal, ends })) => {
                merge(&mut self.confirmed_portals, portal, ends);
            }
            (b'3', Some(Effect::Close { kind, name })) => {
                if kind == b'S' {
                    self.confirmed_statements.remove(&name);
                } else {
                    self.confirmed_portals.remove(&name);
                }
            }
            // A completion nothing waits for, of the wrong kind, or for
            // a substituted Parse: the backend is not in the state the
            // gate assumed.
            _ => return Err(GateKill::Uncertain),
        }
        Ok(())
    }

    /// Watch backend→client bytes: track `ReadyForQuery` (which
    /// releases held client messages), confirm statement and portal
    /// changes from `ParseComplete`/`BindComplete`/`CloseComplete`, and
    /// check every `ParameterStatus` report.
    pub fn feed_upstream(&mut self, bytes: &[u8]) -> Result<(), GateKill> {
        let mut i = 0usize;
        while i < bytes.len() {
            if !self.up_in_body {
                let need = 5 - self.up_header.len();
                let take = need.min(bytes.len() - i);
                self.up_header.extend_from_slice(&bytes[i..i + take]);
                i += take;
                if self.up_header.len() < 5 {
                    break;
                }
                self.up_tag = self.up_header[0];
                let len = u32::from_be_bytes(self.up_header[1..5].try_into().unwrap());
                self.up_header.clear();
                if !(4..=PG_MESSAGE_MAX).contains(&len) {
                    return Err(GateKill::BackendState);
                }
                self.up_left = (len - 4) as usize;
                self.up_in_body = true;
                self.up_capture = (self.up_tag == b'S').then(Vec::new);
            }
            let take = self.up_left.min(bytes.len() - i);
            if let Some(cap) = self.up_capture.as_mut() {
                if cap.len() + take <= PARAMETER_STATUS_CAPTURE {
                    cap.extend_from_slice(&bytes[i..i + take]);
                } else {
                    // Too long to be a watched setting.
                    self.up_capture = None;
                }
            }
            self.up_left -= take;
            i += take;
            if self.up_left == 0 {
                self.up_in_body = false;
                self.finish_upstream_frame()?;
            }
        }
        Ok(())
    }

    fn finish_upstream_frame(&mut self) -> Result<(), GateKill> {
        let body = self.up_capture.take();
        match self.up_tag {
            b'1' | b'2' | b'3' => self.confirm(self.up_tag)?,
            b'Z' => {
                if self.sync_outstanding {
                    // Everything the backend did not confirm in this
                    // batch was skipped or failed.
                    self.sync_outstanding = false;
                    self.pending.clear();
                    self.statements = self.confirmed_statements.clone();
                    self.portals = self.confirmed_portals.clone();
                }
                self.awaiting_ready = false;
            }
            b'S' => {
                if let Some((name, rest)) = body.as_deref().and_then(split_cstr) {
                    let value = cstr(rest).unwrap_or(rest);
                    if parameter_breaks_read_only(name, value) {
                        return Err(GateKill::BackendState);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Longest statement or portal name tracked. The backend keys both
/// tables by at most `NAMEDATALEN - 1` bytes (63 by default, smaller
/// if built so), so longer names could collide there while differing
/// here; they end the session instead. Names are converted to the
/// server encoding before that cut, which can lengthen non-ASCII
/// text, so only ASCII names (unchanged in every server encoding) are
/// accepted.
const NAME_MAX: usize = 63;

/// True when every statement/portal name in an extended-protocol
/// message is ASCII and at most [`NAME_MAX`] bytes. Malformed bodies
/// pass here and are refused by the message handlers.
fn names_fit(tag: u8, body: &[u8]) -> bool {
    let ok = |n: &[u8]| n.len() <= NAME_MAX && n.is_ascii();
    let fits = |b: &[u8]| cstr(b).is_none_or(ok);
    match tag {
        b'P' | b'E' => fits(body),
        b'B' => match split_cstr(body) {
            Some((portal, rest)) => ok(portal) && fits(rest),
            None => true,
        },
        b'C' | b'D' => body.split_first().is_none_or(|(_, rest)| fits(rest)),
        _ => true,
    }
}

/// Record `name → ends`: the unnamed statement/portal is replaced, a
/// named one (which the backend never redefines) keeps any earlier
/// "ends a transaction" mark.
fn merge(table: &mut HashMap<Vec<u8>, bool>, name: Vec<u8>, ends: bool) {
    let replace = name.is_empty();
    let entry = table.entry(name).or_insert(false);
    *entry = if replace { ends } else { *entry || ends };
}

/// True when a backend `ParameterStatus` report means the session can
/// no longer be trusted to be read-only.
pub fn parameter_breaks_read_only(name: &[u8], value: &[u8]) -> bool {
    match name {
        b"default_transaction_read_only" => value != b"on",
        b"client_encoding" => UNSAFE_CLIENT_ENCODINGS
            .iter()
            .any(|e| e.as_bytes().eq_ignore_ascii_case(value)),
        _ => false,
    }
}

/// NUL-terminated string at the start of `b` (without the NUL).
fn cstr(b: &[u8]) -> Option<&[u8]> {
    b.iter().position(|&c| c == 0).map(|p| &b[..p])
}

/// Split off a NUL-terminated string: `(string, rest after NUL)`.
fn split_cstr(b: &[u8]) -> Option<(&[u8], &[u8])> {
    b.iter()
        .position(|&c| c == 0)
        .map(|p| (&b[..p], &b[p + 1..]))
}

fn query_frame(sql: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(sql.len() + 6);
    out.push(b'Q');
    out.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    out
}

fn parse_frame(name: &[u8], sql: &str) -> Vec<u8> {
    let len = 4 + name.len() + 1 + sql.len() + 1 + 2;
    let mut out = Vec::with_capacity(len + 1);
    out.push(b'P');
    out.extend_from_slice(&(len as u32).to_be_bytes());
    out.extend_from_slice(name);
    out.push(0);
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(sql: &str) -> bool {
        classify(sql.as_bytes()).allowed()
    }

    #[test]
    fn allowlisted_reads_pass() {
        for sql in [
            "SELECT 1",
            "select * from t where note = 'set_config' -- set_config",
            "SELECT read_write, discard_count, \"reset all\" FROM settings_audit",
            "SELECT $$ BEGIN READ WRITE $$, E'it\\'s', 'a''b'",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "(SELECT 1) UNION (SELECT 2)",
            "VALUES (1), (2)",
            "TABLE t",
            "SHOW transaction_read_only",
            "SHOW default_transaction_read_only",
            "EXPLAIN SELECT 1",
            "BEGIN",
            "BEGIN READ ONLY",
            "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY, DEFERRABLE",
            "START TRANSACTION ISOLATION LEVEL SERIALIZABLE READ ONLY",
            "SET TRANSACTION READ ONLY",
            "COMMIT",
            "ROLLBACK",
            "END WORK",
            "ROLLBACK TO SAVEPOINT s1",
            "SAVEPOINT s1",
            "RELEASE SAVEPOINT s1",
            "DECLARE c CURSOR FOR SELECT 1",
            "FETCH 10 FROM c",
            "CLOSE c",
            "DEALLOCATE ALL",
            "SET search_path TO app, public",
            "SET statement_timeout = 5000",
            "SET SESSION TIME ZONE 'UTC'",
            "SET application_name = 'x'",
            "RESET statement_timeout",
            "BEGIN; SELECT 1; COMMIT",
            "SELECT 1;;",
            "/* outer /* nested */ still comment */ SELECT 1",
        ] {
            assert!(allowed(sql), "{sql} should be allowed");
        }
    }

    #[test]
    fn non_allowlisted_statements_are_rejected() {
        for sql in [
            "SET default_transaction_read_only = off",
            "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
            "SET TRANSACTION READ WRITE",
            "BEGIN READ WRITE",
            "BEGIN TRANSACTION READ WRITE",
            "START TRANSACTION READ WRITE",
            "BEGIN READ ONLY, READ WRITE",
            "RESET ALL",
            "RESET default_transaction_read_only",
            "DISCARD ALL",
            "SET SESSION AUTHORIZATION other",
            "SET ROLE other",
            "SET client_encoding = 'SJIS'",
            "SET standard_conforming_strings = off",
            "DO $$ BEGIN END $$",
            "CALL p()",
            "INSERT INTO t VALUES (1)",
            "COPY t FROM STDIN",
            "COPY t TO STDOUT",
            "PREPARE p AS SELECT 1",
            "EXECUTE p",
            "EXPLAIN ANALYZE SELECT 1",
            "EXPLAIN (ANALYZE) SELECT 1",
            "EXPLAIN (\"analyze\") SELECT 1",
            "COMMIT AND CHAIN",
            "COMMIT PREPARED 'x'",
            "LISTEN x",
            "SELECT set_config('default_transaction_read_only', 'off', false)",
            "SELECT pg_catalog.set_config('a', 'b', false)",
            "SELECT \"set_config\"('a', 'b', false)",
            "SELECT 1set_config('a','b',false)",
            "SELECT query_to_xml('select 1', true, true, '')",
            "SELECT * FROM dblink_exec('x', 'y')",
            "SELECT pg_create_logical_replication_slot('s', 'p')",
            "SELECT lo_from_bytea(0, 'x')",
            "SELECT 1; SET default_transaction_read_only = off",
            "COMMIT; SELECT 1",
            "\"select\" 1",
        ] {
            assert!(!allowed(sql), "{sql} should be rejected");
        }
        // Empty text runs nothing (some drivers use it as a probe).
        for sql in ["", ";", "-- only a comment", "/* c */ ;"] {
            assert!(allowed(sql), "{sql:?} is harmless");
        }
    }

    #[test]
    fn lexer_matches_postgresql_edge_cases() {
        // A CR ends a line comment, so the statement after it is real.
        assert!(!allowed("SELECT 1 --x\r, set_config('a','b',false)"));
        assert!(allowed("SELECT 1 --x\r"));
        assert!(!allowed(
            "SELECT 1 --x\r; SET default_transaction_read_only = off"
        ));
        // VT separates tokens.
        assert!(!allowed("SELECT\x0bset_config('a','b',false)"));
        assert!(allowed("SELECT\x0b1"));
        // Unicode-escape identifiers and strings are never decoded.
        assert!(!allowed("SELECT U&\"\\0073et_config\"('a','b',false)"));
        assert!(!allowed("SELECT U&'x'"));
        // A backslash-quote is one string with standard strings off and
        // two strings with them on: text that hides a statement under
        // either reading is rejected.
        assert!(!allowed(
            "SELECT 'a\\'; SET default_transaction_read_only = off; --'"
        ));
        // An escape-string backslash-quote stays inside the string.
        assert!(allowed("SELECT E'a\\'; SELECT set_config(1,2,3); --'"));
        // Unterminated constructs are unclassifiable.
        assert!(!allowed("SELECT 'abc"));
        assert!(!allowed("SELECT /* abc"));
        assert!(!allowed("SELECT $q$ abc"));
        assert!(!allowed("SELECT \"abc"));
        // NUL bytes are not SQL.
        assert!(!allowed("SELECT 1\0; SET x = 1"));
        // Dollar quotes hide nothing.
        assert!(allowed("SELECT $tag$ ; set_config( $tag$"));
        // `$` inside an identifier does not open a dollar quote.
        assert!(allowed("SELECT a$b$, 1 FROM t"));
    }

    #[test]
    fn lexer_continues_strings_across_newlines_in_the_same_mode() {
        // A quote after whitespace containing a newline continues the
        // previous constant with its escape rules, so a backslash-quote
        // after an escape string stays inside the string.
        assert!(!allowed(
            "SET search_path TO E'a'\n'\\' ' , '\\' ; SET transaction_read_only = off; \
             INSERT INTO t VALUES (1); -- '"
        ));
        assert!(!allowed(
            "SELECT E'a' -- c\n'\\' ' , '\\' ; SET transaction_read_only = off; \
             INSERT INTO t VALUES (1); -- '"
        ));
        assert!(!allowed(
            "SELECT E'a'\r\n  -- c\r\n'\\' ' , '\\' ; SET transaction_read_only = off; -- '"
        ));
        // Ordinary continuations are fine.
        assert!(allowed("SELECT 'a'\n'b', E'c' -- note\n'd'"));
        assert_eq!(
            lex(b"SELECT 'a'\n  'b'", true).unwrap(),
            lex(b"SELECT 'ab'", true).unwrap()
        );
        // Without a newline, or across a block comment, it is a new
        // constant.
        assert_eq!(lex(b"'a' 'b'", true).unwrap(), vec![Tok::Str, Tok::Str]);
        assert_eq!(
            lex(b"'a' /*\n*/ 'b'", true).unwrap(),
            vec![Tok::Str, Tok::Str]
        );
        // A vertical tab in a continuation gap is version-dependent.
        assert!(!allowed("SELECT 'a'\n\x0b'b'"));
        // Bit and hex strings take no escapes: a doubled quote ends them.
        assert_eq!(lex(b"B'1'' x'", true).unwrap(), vec![Tok::Str, Tok::Str]);
        assert_eq!(lex(b"X'1\\'", false).unwrap(), vec![Tok::Str]);
    }

    #[test]
    fn denied_functions_cover_session_and_replication_control() {
        for f in [
            "pg_notify('c', 'x')",
            "pg_terminate_backend(1)",
            "pg_cancel_backend(1)",
            "pg_logical_slot_get_changes('s', NULL, NULL)",
            "pg_logical_slot_peek_binary_changes('s', NULL, NULL)",
            "pg_replication_slot_advance('s', '0/0')",
            "pg_copy_logical_replication_slot('a', 'b')",
            "pg_background_launch('x')",
            "pg_advisory_lock(1)",
            "pg_try_advisory_lock_shared(1)",
            "pg_advisory_xact_lock(1, 2)",
            "nextval('s')",
            "setval('s', 1)",
            "pg_current_xact_id()",
            "txid_current()",
            "pg_stat_reset()",
            "pg_stat_reset_shared('bgwriter')",
        ] {
            assert!(!allowed(&format!("SELECT {f}")), "{f}");
        }
    }

    #[test]
    fn transaction_end_is_reported() {
        assert_eq!(
            classify(b"COMMIT"),
            Verdict::Allowed {
                ends_transaction: true
            }
        );
        assert_eq!(
            classify(b"ROLLBACK TO s"),
            Verdict::Allowed {
                ends_transaction: false
            }
        );
        assert_eq!(
            classify(b"BEGIN; SELECT 1; END"),
            Verdict::Allowed {
                ends_transaction: true
            }
        );
    }

    fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn q(sql: &str) -> Vec<u8> {
        query_frame(sql)
    }

    fn parse(name: &str, sql: &str) -> Vec<u8> {
        let mut body = name.as_bytes().to_vec();
        body.push(0);
        body.extend_from_slice(sql.as_bytes());
        body.push(0);
        body.extend_from_slice(&0u16.to_be_bytes());
        frame(b'P', &body)
    }

    fn bind(portal: &str, stmt: &str) -> Vec<u8> {
        let mut body = portal.as_bytes().to_vec();
        body.push(0);
        body.extend_from_slice(stmt.as_bytes());
        body.push(0);
        body.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        frame(b'B', &body)
    }

    fn execute(portal: &str) -> Vec<u8> {
        let mut body = portal.as_bytes().to_vec();
        body.push(0);
        body.extend_from_slice(&0u32.to_be_bytes());
        frame(b'E', &body)
    }

    fn ready(status: u8) -> Vec<u8> {
        frame(b'Z', &[status])
    }

    fn param(name: &str, value: &str) -> Vec<u8> {
        let mut body = name.as_bytes().to_vec();
        body.push(0);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
        frame(b'S', &body)
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        find(hay, needle).is_some()
    }

    #[test]
    fn gate_substitutes_rejected_queries_and_holds_until_ready() {
        let mut g = ReadOnlyGate::new();
        let mut bytes = q("SET default_transaction_read_only = off");
        bytes.extend(q("SELECT 1"));
        let out = g.feed_client(&bytes).unwrap();
        assert!(contains(&out.forward, VIOLATION_CODE.as_bytes()));
        assert!(!contains(&out.forward, b"default_transaction_read_only"));
        // The second query is held until the first cycle completes.
        assert!(!contains(&out.forward, b"SELECT 1\0"));
        assert!(g.awaiting_ready());
        g.feed_upstream(&ready(b'I')).unwrap();
        let out = g.drain().unwrap();
        assert_eq!(out.forward, q("SELECT 1"));
    }

    #[test]
    fn gate_handles_split_frames_without_forwarding_partials() {
        let mut g = ReadOnlyGate::new();
        let bytes = q("SELECT 1");
        let out = g.feed_client(&bytes[..4]).unwrap();
        assert!(out.forward.is_empty());
        let out = g.feed_client(&bytes[4..]).unwrap();
        assert_eq!(out.forward, bytes);
    }

    #[test]
    fn gate_substitutes_rejected_parse_keeping_the_name() {
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("s1", "SELECT set_config('a','b',false)");
        bytes.extend(bind("", "s1"));
        bytes.extend(execute(""));
        bytes.extend(frame(b'S', &[]));
        let out = g.feed_client(&bytes).unwrap();
        assert!(out.forward.starts_with(&parse_frame(b"s1", REJECTION_SQL)));
        assert!(!contains(&out.forward, b"set_config"));
        assert!(g.awaiting_ready());
    }

    #[test]
    fn gate_rejects_function_calls() {
        let mut g = ReadOnlyGate::new();
        let out = g
            .feed_client(&frame(b'F', &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
            .unwrap();
        assert_eq!(out.forward, query_frame(REJECTION_SQL));
    }

    #[test]
    fn gate_ends_session_on_execute_after_transaction_end_in_one_batch() {
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("c", "COMMIT");
        bytes.extend(bind("pc", "c"));
        bytes.extend(execute("pc"));
        bytes.extend(parse("", "SELECT 1"));
        bytes.extend(bind("", ""));
        bytes.extend(execute(""));
        assert_eq!(g.feed_client(&bytes).unwrap_err(), GateKill::Uncertain);
        // With a Sync in between it is fine.
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("c", "COMMIT");
        bytes.extend(bind("pc", "c"));
        bytes.extend(execute("pc"));
        bytes.extend(frame(b'S', &[]));
        bytes.extend(bind("", "c"));
        bytes.extend(execute(""));
        g.feed_client(&bytes).unwrap();
        g.feed_upstream(&ready(b'I')).unwrap();
        g.drain().unwrap();
    }

    #[test]
    fn gate_ignores_messages_skipped_after_a_rejected_parse() {
        // The substituted Parse fails, so the backend skips everything
        // up to Sync: the Executes that follow are not transaction ends.
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("", "DO $$ $$");
        bytes.extend(bind("", ""));
        bytes.extend(execute(""));
        bytes.extend(parse("", "SELECT 1"));
        bytes.extend(bind("", ""));
        bytes.extend(execute(""));
        bytes.extend(frame(b'S', &[]));
        let out = g.feed_client(&bytes).unwrap();
        assert!(out.forward.starts_with(&parse_frame(b"", REJECTION_SQL)));
        assert!(g.awaiting_ready());
        g.feed_upstream(&ready(b'I')).unwrap();
        // Skipped messages changed nothing; a later batch is tracked
        // normally again.
        let mut bytes = parse("c", "COMMIT");
        bytes.extend(bind("pc", "c"));
        bytes.extend(execute("pc"));
        bytes.extend(bind("", "c"));
        bytes.extend(execute(""));
        assert_eq!(g.feed_client(&bytes).unwrap_err(), GateKill::Uncertain);
    }

    fn error_response() -> Vec<u8> {
        frame(b'E', b"SERROR\0C42601\0Msyntax error\0\0")
    }

    #[test]
    fn gate_counts_only_messages_the_backend_confirmed() {
        // The backend fails a Parse the gate allowed and skips the rest
        // of the batch, so the unnamed statement is still COMMIT.
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("", "COMMIT");
        bytes.extend(parse("bad", "SELECT ("));
        bytes.extend(parse("", "SELECT 1"));
        bytes.extend(frame(b'S', &[]));
        g.feed_client(&bytes).unwrap();
        g.feed_upstream(&[frame(b'1', b""), error_response(), ready(b'I')].concat())
            .unwrap();
        let mut bytes = bind("", "");
        bytes.extend(execute(""));
        bytes.extend(parse("w", "SELECT 2"));
        bytes.extend(bind("pw", "w"));
        bytes.extend(execute("pw"));
        assert_eq!(g.feed_client(&bytes).unwrap_err(), GateKill::Uncertain);

        // A skipped Close does not forget a transaction-ending statement.
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("s", "COMMIT");
        bytes.extend(frame(b'S', &[]));
        g.feed_client(&bytes).unwrap();
        g.feed_upstream(&[frame(b'1', b""), ready(b'I')].concat())
            .unwrap();
        let mut bytes = parse("bad", "SELECT (");
        bytes.extend(frame(b'C', b"Ss\0"));
        bytes.extend(frame(b'S', &[]));
        g.feed_client(&bytes).unwrap();
        g.feed_upstream(&[error_response(), ready(b'I')].concat())
            .unwrap();
        let mut bytes = bind("", "s");
        bytes.extend(execute(""));
        bytes.extend(execute(""));
        assert_eq!(g.feed_client(&bytes).unwrap_err(), GateKill::Uncertain);

        // Confirmed changes do count: once the unnamed statement is
        // confirmed as a read, a pipelined batch runs normally.
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("", "COMMIT");
        bytes.extend(frame(b'S', &[]));
        g.feed_client(&bytes).unwrap();
        g.feed_upstream(&[frame(b'1', b""), ready(b'I')].concat())
            .unwrap();
        let mut bytes = parse("", "SELECT 1");
        bytes.extend(frame(b'S', &[]));
        g.feed_client(&bytes).unwrap();
        g.feed_upstream(&[frame(b'1', b""), ready(b'I')].concat())
            .unwrap();
        let mut bytes = bind("", "");
        bytes.extend(execute(""));
        bytes.extend(bind("", ""));
        bytes.extend(execute(""));
        bytes.extend(frame(b'S', &[]));
        g.feed_client(&bytes).unwrap();
    }

    #[test]
    fn gate_ends_session_on_overlong_names() {
        let a = "a".repeat(63);
        let ax = format!("{a}x");
        let ay = format!("{a}y");
        // Statement names that share their first 63 bytes.
        let mut g = ReadOnlyGate::new();
        let bytes = [
            parse(&ax, "SELECT 1"),
            frame(b'C', format!("S{ay}\0").as_bytes()),
            parse(&ay, "COMMIT"),
            bind("", &ax),
            execute(""),
        ]
        .concat();
        assert_eq!(g.feed_client(&bytes).unwrap_err(), GateKill::Uncertain);
        // Portal names that share their first 63 bytes.
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("s1", "SELECT 1");
        bytes.extend(parse("s2", "COMMIT"));
        bytes.extend(bind(&format!("{a}p"), "s1"));
        assert_eq!(g.feed_client(&bytes).unwrap_err(), GateKill::Uncertain);
        // Every message that carries a name is checked.
        for msg in [
            execute(&ax),
            frame(b'C', format!("P{ax}\0").as_bytes()),
            frame(b'D', format!("S{ax}\0").as_bytes()),
        ] {
            let mut g = ReadOnlyGate::new();
            assert_eq!(g.feed_client(&msg).unwrap_err(), GateKill::Uncertain);
        }
        // 63 bytes is still fine.
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse(&a, "SELECT 1");
        bytes.extend(bind(&a, &a));
        bytes.extend(execute(&a));
        bytes.extend(frame(b'S', &[]));
        g.feed_client(&bytes).unwrap();
    }

    #[test]
    fn gate_ends_session_on_non_ascii_names() {
        // Short on the wire, but the server encoding may lengthen it.
        let wide = "\u{4e04}".repeat(16);
        for msg in [
            parse(&format!("{wide}x"), "SELECT 1"),
            bind("", &format!("{wide}x")),
            bind(&format!("{wide}p"), ""),
            execute(&format!("{wide}p")),
            frame(b'C', format!("S{wide}y\0").as_bytes()),
            frame(b'D', format!("P{wide}p\0").as_bytes()),
            parse("\u{e9}", "SELECT 1"),
        ] {
            let mut g = ReadOnlyGate::new();
            assert_eq!(g.feed_client(&msg).unwrap_err(), GateKill::Uncertain);
        }
    }

    #[test]
    fn gate_accepts_ascii_names_up_to_the_limit() {
        let name = "Az09_.-".repeat(9);
        assert_eq!(name.len(), 63);
        let mut g = ReadOnlyGate::new();
        let bytes = [
            parse(&name, "SELECT 1"),
            bind(&name, &name),
            frame(b'D', format!("P{name}\0").as_bytes()),
            execute(&name),
            frame(b'C', format!("P{name}\0").as_bytes()),
            frame(b'S', &[]),
        ]
        .concat();
        let out = g.feed_client(&bytes).unwrap();
        assert_eq!(out.forward, bytes);
    }

    #[test]
    fn gate_treats_describe_as_part_of_a_batch() {
        // A failed Describe makes the backend skip to Sync, so a Query
        // after it would never be answered.
        let mut g = ReadOnlyGate::new();
        let mut bytes = frame(b'D', b"Smissing\0");
        bytes.extend(q("SELECT 1"));
        assert_eq!(g.feed_client(&bytes).unwrap_err(), GateKill::Uncertain);
        let mut g = ReadOnlyGate::new();
        let mut bytes = frame(b'D', b"Smissing\0");
        bytes.extend(frame(b'S', &[]));
        g.feed_client(&bytes).unwrap();
    }

    #[test]
    fn gate_ends_session_on_unexpected_completions() {
        // A completion for a substituted Parse.
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("", "DO $$ $$");
        bytes.extend(frame(b'S', &[]));
        g.feed_client(&bytes).unwrap();
        assert_eq!(
            g.feed_upstream(&frame(b'1', b"")).unwrap_err(),
            GateKill::Uncertain
        );
        // A completion nothing waits for.
        let mut g = ReadOnlyGate::new();
        assert_eq!(
            g.feed_upstream(&frame(b'2', b"")).unwrap_err(),
            GateKill::Uncertain
        );
    }

    #[test]
    fn gate_keeps_the_class_of_an_existing_named_statement() {
        // Re-parsing an existing name fails in PostgreSQL and keeps the
        // old statement, so it must still count as transaction-ending.
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("s", "COMMIT");
        bytes.extend(frame(b'S', &[]));
        g.feed_client(&bytes).unwrap();
        g.feed_upstream(&[frame(b'1', b""), ready(b'I')].concat())
            .unwrap();
        let mut bytes = parse("s", "SELECT 1");
        bytes.extend(bind("", "s"));
        bytes.extend(execute(""));
        bytes.extend(parse("", "SELECT 2"));
        bytes.extend(bind("", ""));
        bytes.extend(execute(""));
        assert_eq!(g.feed_client(&bytes).unwrap_err(), GateKill::Uncertain);
    }

    #[test]
    fn gate_ends_session_on_query_inside_an_open_batch() {
        let mut g = ReadOnlyGate::new();
        let mut bytes = parse("", "SELECT 1");
        bytes.extend(q("SELECT 2"));
        assert_eq!(g.feed_client(&bytes).unwrap_err(), GateKill::Uncertain);
    }

    #[test]
    fn gate_terminates_without_forwarding_terminate() {
        let mut g = ReadOnlyGate::new();
        let mut bytes = q("SELECT 1");
        let out = g.feed_client(&bytes).unwrap();
        assert_eq!(out.forward, bytes);
        g.feed_upstream(&ready(b'I')).unwrap();
        bytes = frame(b'X', &[]);
        let out = g.feed_client(&bytes).unwrap();
        assert!(out.terminated);
        assert!(out.forward.is_empty());
    }

    #[test]
    fn gate_caps_buffered_client_bytes() {
        let mut g = ReadOnlyGate::new();
        let mut header = vec![b'Q'];
        header.extend_from_slice(&((READ_ONLY_BUFFER_MAX as u32) + 16).to_be_bytes());
        assert_eq!(g.feed_client(&header).unwrap_err(), GateKill::TooLarge);
        // Many small held messages also hit the cap.
        let mut g = ReadOnlyGate::new();
        g.feed_client(&q("SELECT 1")).unwrap();
        let chunk = q(&format!("SELECT '{}'", "x".repeat(60_000)));
        let mut err = None;
        for _ in 0..40 {
            if let Err(e) = g.feed_client(&chunk) {
                err = Some(e);
                break;
            }
        }
        assert_eq!(err, Some(GateKill::TooLarge));
    }

    #[test]
    fn gate_watches_parameter_status() {
        let mut g = ReadOnlyGate::new();
        g.feed_upstream(&param("default_transaction_read_only", "on"))
            .unwrap();
        g.feed_upstream(&param("application_name", "x")).unwrap();
        g.feed_upstream(&param("client_encoding", "UTF8")).unwrap();
        let bad = param("default_transaction_read_only", "off");
        // Split across chunks.
        g.feed_upstream(&bad[..3]).unwrap();
        assert_eq!(
            g.feed_upstream(&bad[3..]).unwrap_err(),
            GateKill::BackendState
        );
        let mut g = ReadOnlyGate::new();
        assert_eq!(
            g.feed_upstream(&param("client_encoding", "SJIS"))
                .unwrap_err(),
            GateKill::BackendState
        );
    }
}
