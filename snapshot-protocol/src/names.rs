//! Shared identifier and hex-digest validators for signed snapshot fields.

/// Identifier charset identical to the gateway's `valid_identifier`:
/// `[A-Za-z0-9_.:-]`, non-empty, bounded length.
pub(crate) fn valid_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        // `.` and `..` pass the charset check but are path components, not
        // identifiers: joined into a storage path they escape the tenant or
        // worker directory they name.
        && value != "."
        && value != ".."
        && value.len() <= max_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
}

pub(crate) fn is_lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
