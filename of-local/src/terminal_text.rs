//! Terminal-safe rendering of server-controlled text.
//!
//! A control plane, an upstream service or a proxy can put arbitrary bytes in
//! an error message, an operation detail or a raw response body. Writing those
//! bytes to the operator's terminal as-is lets the sender emit escape
//! sequences: cursor movement, title changes, OSC clipboard writes and other
//! terminal actions. Every server-derived string therefore passes through
//! [`sanitize_terminal_text`] before it reaches stdout or stderr.
//!
//! The transform is lossless enough for diagnostics: ordinary text is kept
//! byte for byte, `\n` and `\t` survive so multi-line messages still read the
//! same, and every other C0/C1 control character or DEL becomes a visible
//! Rust-style escape.

/// Escape control characters so untrusted text cannot drive the terminal.
///
/// `\n` and `\t` cannot start an escape sequence and are kept as-is so
/// existing multi-line diagnostics keep their shape. Every other control
/// character (`U+0000`-`U+001F` except those two, `U+007F`-`U+009F`) is
/// rendered as `\u{..}`; printable characters, including non-ASCII text, are
/// left untouched.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' | '\t' => out.push(ch),
            c if c.is_control() => {
                use std::fmt::Write as _;
                // Writing to a String cannot fail.
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_c0_c1_and_del_but_keeps_printable_text() {
        let raw = "before\u{1b}]0;owned\u{7}\u{9b}2J \u{7f} after";
        assert_eq!(
            sanitize_terminal_text(raw),
            "before\\u{1b}]0;owned\\u{7}\\u{9b}2J \\u{7f} after"
        );
    }

    #[test]
    fn keeps_newlines_tabs_and_unicode() {
        let raw = "line one\n\tline two -- \u{4e2d}\u{6587}";
        assert_eq!(sanitize_terminal_text(raw), raw);
    }

    #[test]
    fn clean_text_is_returned_unchanged() {
        let raw = "plane API HTTP 500: upstream timed out";
        assert_eq!(sanitize_terminal_text(raw), raw);
    }
}
