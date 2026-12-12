//! Cloudflare `_headers` for static assets (documented subset).
//!
//! The file lives at the assets root, is never served, and its rules are
//! applied to the response of every static-asset request in file order —
//! served bytes, `304` revalidations, and html-handling / `_redirects`
//! `3xx` redirects alike (Cloudflare `attachCustomHeaders` is the single
//! return of the asset handler):
//!
//! - a rule matches a request path (`*` splat, `:name` placeholders,
//!   absolute `https://` URLs are reduced to their path);
//! - every matching rule applies (accumulating), later values for the
//!   same header are joined with `, `;
//! - `! Name` detaches values added by earlier rules;
//! - `:splat` / `:name` are substituted in header values.
//!
//! Not supported: query/country/cookie conditions (Cloudflare does not
//! support them either), more than one splat, and setting headers on
//! Worker-generated responses (only asset responses, like Cloudflare).
//!
//! Limits: 100 rules, 1,000 header operations across the file, 2,000
//! characters per line. Overlong lines are ignored without opening or
//! closing a block, exactly like Cloudflare's `parseHeaders`.

pub const MAX_RULES: usize = 100;
pub const MAX_LINE_BYTES: usize = 2_000;
/// Bound on the total number of parsed `HeaderOp`s per file.
///
/// Every asset response (including `HEAD` and `304`) applies the whole
/// parsed rule set, so an unbounded tenant-controlled `_headers` would
/// let one published file turn every request into tens of thousands of
/// header-map writes. The parser stops adding operations at this bound
/// and deployment validation rejects a file that overruns it.
pub const MAX_OPS: usize = 1_000;
/// Bound on the parsed file read from the store.
pub const MAX_FILE_BYTES: usize = 512 * 1024;
/// Bound on the names a response may advertise as `_headers`-touched —
/// the facade rejects a longer list wholesale (`MAX_CUSTOM_HEADER_NAMES`
/// in `assets.rs`), which would silently drop every configured header.
pub const MAX_FORWARDED_NAMES: usize = 256;
/// Byte bound on the joined name list (same forward contract).
pub const MAX_FORWARDED_NAME_BYTES: usize = 4096;
/// Byte bound on a header value built by joining repeated `_headers`
/// writes to the same name. Without it, many same-name lines (each
/// under [`MAX_LINE_BYTES`]) would copy a growing value on every
/// request: about 1,000 x 500-byte lines copy ~250 MB per response.
/// A write that would push the joined value past this bound is
/// skipped and the value built so far is kept.
pub const MAX_JOINED_VALUE_BYTES: usize = 8 * 1024;

/// Deployment-time validation for `/_headers`.
///
/// At request time `header_rules` fails closed on an unreadable file
/// (503 for every asset request), and the facade drops the whole
/// forwarding list when its bound is exceeded. Both make an accepted
/// deployment unusable, so the packer rejects such a file before it is
/// published: size, UTF-8 and the forwarding bound are enforced here.
pub fn validate_file(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err("_headers exceeds the 512 KiB cap".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "_headers is not valid UTF-8")?;
    let (rules, total_ops) = parse_headers_bounded(text);
    if total_ops > MAX_OPS {
        return Err("_headers exceeds the header-operation cap".into());
    }
    let mut names: Vec<&str> = Vec::new();
    for rule in &rules {
        for op in &rule.ops {
            let name = match op {
                HeaderOp::Set { name, .. } | HeaderOp::Detach { name } => name.as_str(),
            };
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    if names.len() > MAX_FORWARDED_NAMES {
        return Err("_headers touches too many header names to forward".into());
    }
    let joined: usize = names.iter().map(|n| n.len() + 1).sum();
    if joined > MAX_FORWARDED_NAME_BYTES {
        return Err("_headers header names exceed the forwarding bound".into());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderOp {
    Set { name: String, value: String },
    Detach { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderRule {
    /// Path pattern (`/static/*`, `/movies/:title`, ...).
    pub source: String,
    pub ops: Vec<HeaderOp>,
}

/// Parse a `_headers` file. Malformed lines/blocks are ignored (the
/// documented behaviour: the file is parsed leniently). At most
/// [`MAX_OPS`] operations are retained so request-time application is
/// bounded even for a file published before deployment validation
/// rejected over-limit operation counts.
pub fn parse_headers(text: &str) -> Vec<HeaderRule> {
    parse_headers_bounded(text).0
}

/// Parse and also report the total number of operation lines, so
/// [`validate_file`] can reject a file the parser truncated. Counting
/// stops one past [`MAX_OPS`]: that is enough to detect an overrun and
/// keeps parsing/allocation bounded for a hostile file.
fn parse_headers_bounded(text: &str) -> (Vec<HeaderRule>, usize) {
    let mut rules: Vec<HeaderRule> = Vec::new();
    let mut current: Option<HeaderRule> = None;
    let mut total_ops = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        // Blank lines and comments never affect the active block.
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.len() > MAX_LINE_BYTES {
            // Cloudflare `parseHeaders` (`workers-shared/utils/configuration/
            // parseHeaders.ts`) trims the line, skips blank/comment lines and
            // then rejects an overlong line with a plain `continue`: the line
            // is ignored and the active block stays open, so a following
            // header line still belongs to the preceding path. This is not a
            // block boundary: closing the block here would drop headers that
            // Cloudflare applies.
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if !indented {
            if let Some(rule) = current.take() {
                if !rule.ops.is_empty() && rules.len() < MAX_RULES {
                    rules.push(rule);
                }
            }
            if let Some(source) = normalize_source(trimmed) {
                current = Some(HeaderRule {
                    source,
                    ops: Vec::new(),
                });
            }
            continue;
        }
        let Some(rule) = current.as_mut() else {
            continue;
        };
        if total_ops > MAX_OPS {
            // Already over the cap: stop parsing (and allocating) ops.
            continue;
        }
        if let Some(op) = parse_op(trimmed) {
            total_ops += 1;
            if total_ops <= MAX_OPS {
                rule.ops.push(op);
            }
        }
    }
    if let Some(rule) = current.take() {
        if !rule.ops.is_empty() && rules.len() < MAX_RULES {
            rules.push(rule);
        }
    }
    (rules, total_ops)
}

/// Absolute URLs are reduced to their path; matching ignores protocol
/// and port (Cloudflare semantics).
fn normalize_source(raw: &str) -> Option<String> {
    let path = if let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
    {
        match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        }
    } else {
        raw
    };
    if !path.starts_with('/') {
        return None;
    }
    // One splat, anywhere (Cloudflare: at most one).
    if path.matches('*').count() > 1 {
        return None;
    }
    Some(path.to_string())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn forbidden(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("x-open-compute-")
        || name.starts_with("x-of-")
        || matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "host"
        )
}

fn parse_op(line: &str) -> Option<HeaderOp> {
    if let Some(rest) = line.strip_prefix('!') {
        let name = rest.trim();
        if valid_name(name) && !forbidden(name) {
            return Some(HeaderOp::Detach {
                name: name.to_ascii_lowercase(),
            });
        }
        return None;
    }
    let (name, value) = line.split_once(':')?;
    let name = name.trim();
    let value = value.trim();
    if !valid_name(name)
        || forbidden(name)
        || value.is_empty()
        || value.len() > MAX_LINE_BYTES
        || value.chars().any(|c| c.is_control())
    {
        return None;
    }
    Some(HeaderOp::Set {
        name: name.to_ascii_lowercase(),
        value: value.to_string(),
    })
}

/// Apply every matching rule, in file order, to `headers`.
///
/// Returns the header names touched (set or detached). The facade only
/// forwards those names, so arbitrary provider headers can never leak
/// into a tenant response.
///
/// Distinct touched names are capped at [`MAX_FORWARDED_NAMES`]; an
/// operation for a name beyond the forwarding bound is skipped rather
/// than applied without being advertised. Membership is tracked in a
/// set, so repeated names never trigger a linear scan.
pub fn apply_headers<'a>(
    rules: &'a [HeaderRule],
    path: &str,
    headers: &mut axum::http::HeaderMap,
) -> Vec<String> {
    let mut touched: Vec<&'a str> = Vec::new();
    let mut seen: std::collections::HashSet<&'a str> = std::collections::HashSet::new();
    for rule in rules {
        let Some(captures) = match_pattern(&rule.source, path) else {
            continue;
        };
        for op in &rule.ops {
            match op {
                HeaderOp::Detach { name } => {
                    if touch(name, &mut touched, &mut seen).is_none() {
                        continue;
                    }
                    headers.remove(name.as_str());
                }
                HeaderOp::Set { name, value } => {
                    let Ok(header_name) = axum::http::HeaderName::from_bytes(name.as_bytes())
                    else {
                        continue;
                    };
                    let Some(first) = touch(name, &mut touched, &mut seen) else {
                        continue;
                    };
                    let already = !first;
                    let value = crate::assets::substitute_placeholders(value, &captures);
                    // First `_headers` write replaces the default value
                    // ("headers defined in `_headers` override what
                    // Cloudflare ordinarily sends"); later writes join.
                    if name == "set-cookie" {
                        if let Ok(v) = axum::http::HeaderValue::from_str(&value) {
                            headers.append(header_name, v);
                        }
                        continue;
                    }
                    // Join as raw bytes: an accepted non-ASCII value
                    // must survive accumulation (`to_str` rejects it and
                    // would silently replace the earlier value).
                    let joined: Vec<u8> = if already {
                        match headers.get(header_name.clone()) {
                            Some(existing) => {
                                if existing.len() + 2 + value.len() > MAX_JOINED_VALUE_BYTES {
                                    continue;
                                }
                                let mut buf = existing.as_bytes().to_vec();
                                buf.extend_from_slice(b", ");
                                buf.extend_from_slice(value.as_bytes());
                                buf
                            }
                            None => value.into_bytes(),
                        }
                    } else {
                        value.into_bytes()
                    };
                    if let Ok(v) = axum::http::HeaderValue::from_bytes(&joined) {
                        headers.insert(header_name, v);
                    }
                }
            }
        }
    }
    touched.into_iter().map(str::to_string).collect()
}

/// Record a touched header name.
///
/// `Some(true)` on first touch, `Some(false)` when already recorded, and
/// `None` when the forwarding list is full (the caller must skip the
/// operation: the facade would not forward the header anyway).
fn touch<'a>(
    name: &'a str,
    touched: &mut Vec<&'a str>,
    seen: &mut std::collections::HashSet<&'a str>,
) -> Option<bool> {
    if seen.contains(name) {
        return Some(false);
    }
    if touched.len() >= MAX_FORWARDED_NAMES {
        return None;
    }
    seen.insert(name);
    touched.push(name);
    Some(true)
}

/// One pattern match; returns `(:name|splat, captured value)` pairs.
///
/// Mirrors Cloudflare's `generateRuleRegExp` (`rules-engine.ts`): `*`
/// becomes `.*` (one splat, any depth) and `:name` becomes `[^/]+`, so
/// placeholders and a splat can be combined (`/users/:id/*`).
fn match_pattern(source: &str, path: &str) -> Option<Vec<(String, String)>> {
    if let Some(star) = source.find('*') {
        let head = &source[..star];
        let tail = &source[star + 1..];
        let mut captures = Vec::new();
        let consumed;
        if head.ends_with('/') {
            // Segment-aligned head (`/`, `/static/`, `/users/:id/`):
            // match whole segments, capturing placeholders as we go.
            if !path.starts_with('/') {
                return None;
            }
            let segments: Vec<&str> = head[1..].split('/').filter(|s| !s.is_empty()).collect();
            let mut rest = &path[1..];
            for segment in segments {
                let end = rest.find('/')?;
                let value = &rest[..end];
                if value.is_empty() {
                    return None;
                }
                match segment.strip_prefix(':') {
                    Some(name) => captures.push((name.to_string(), value.to_string())),
                    None if segment == value => {}
                    None => return None,
                }
                rest = &rest[end + 1..];
            }
            consumed = path.len() - rest.len();
        } else {
            // Placeholder-free head, e.g. `/foo*bar.jpg`.
            if !path.starts_with(head) {
                return None;
            }
            consumed = head.len();
        }
        if path.len() < consumed + tail.len() || !path[consumed..].ends_with(tail) {
            return None;
        }
        let splat = &path[consumed..path.len() - tail.len()];
        captures.push(("splat".to_string(), splat.to_string()));
        return Some(captures);
    }
    let src: Vec<&str> = source.split('/').collect();
    let req: Vec<&str> = path.split('/').collect();
    if src.len() != req.len() {
        return None;
    }
    let mut captures = Vec::new();
    for (s, r) in src.iter().zip(req.iter()) {
        if let Some(name) = s.strip_prefix(':') {
            if r.is_empty() {
                return None;
            }
            captures.push((name.to_string(), (*r).to_string()));
        } else if s != r {
            return None;
        }
    }
    Some(captures)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    fn headers(text: &str, path: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("content-type", HeaderValue::from_static("text/html"));
        h.insert(
            "cache-control",
            HeaderValue::from_static("public, max-age=0"),
        );
        let _ = apply_headers(&parse_headers(text), path, &mut h);
        h
    }

    #[test]
    fn rules_apply_in_order_and_accumulate() {
        let text = concat!(
            "/*\n",
            "  X-Frame-Options: DENY\n",
            "  X-Robots-Tag: noindex\n",
            "\n",
            "/static/*\n",
            "  Access-Control-Allow-Origin: *\n",
            "  X-Robots-Tag: nosnippet\n",
        );
        let h = headers(text, "/static/app.js");
        assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(h.get("access-control-allow-origin").unwrap(), "*");
        assert_eq!(h.get("x-robots-tag").unwrap(), "noindex, nosnippet");
        // Non-matching narrower rule does not apply.
        let h = headers(text, "/other.txt");
        assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
        assert!(h.get("access-control-allow-origin").is_none());
    }

    #[test]
    fn detach_removes_earlier_values_and_can_be_replaced() {
        let text = concat!(
            "/assets/*\n",
            "  Cache-Control: public, max-age=0, s-maxage=86400\n",
            "\n",
            "/assets/model.bin\n",
            "  ! Cache-Control\n",
            "  Cache-Control: public, max-age=604800\n",
        );
        let h = headers(text, "/assets/model.bin");
        assert_eq!(h.get("cache-control").unwrap(), "public, max-age=604800");
        let h = headers(text, "/assets/other.bin");
        assert_eq!(
            h.get("cache-control").unwrap(),
            "public, max-age=0, s-maxage=86400"
        );
    }

    #[test]
    fn splat_and_placeholder_substitution() {
        let text = concat!(
            "/*.jpg\n",
            "  X-Splat: \":splat\"\n",
            "\n",
            "/movies/:title\n",
            "  X-Movie: 'You are watching :title'\n",
            "\n",
            "https://example.com/abs/*\n",
            "  X-Abs: \":splat\"\n",
        );
        let h = headers(text, "/a/b/pic.jpg");
        assert_eq!(h.get("x-splat").unwrap(), "\"a/b/pic\"");
        let h = headers(text, "/movies/heat");
        assert_eq!(h.get("x-movie").unwrap(), "'You are watching heat'");
        let h = headers(text, "/abs/x/y");
        assert_eq!(h.get("x-abs").unwrap(), "\"x/y\"");
    }

    #[test]
    fn dangerous_and_internal_headers_are_ignored() {
        let text = concat!(
            "/*\n",
            "  X-Open-Compute-Worker-Id: forged\n",
            "  X-Of-Tenant-Id: forged\n",
            "  Connection: close\n",
            "  Content-Length: 9999\n",
            "  X-Ok: yes\n",
        );
        let h = headers(text, "/x");
        assert!(h.get("x-open-compute-worker-id").is_none());
        assert!(h.get("x-of-tenant-id").is_none());
        assert!(h.get("connection").is_none());
        // The provider's own content-length is untouched.
        assert!(h.get("content-length").is_none());
        assert_eq!(h.get("x-ok").unwrap(), "yes");
    }

    #[test]
    fn overlong_lines_are_ignored_and_keep_the_active_block() {
        // Cloudflare `parseHeaders` rejects an overlong line with a plain
        // `continue`: it is neither a block opener nor a block boundary, so
        // the following header line still belongs to the preceding path.
        let long = format!("/{}", "a".repeat(MAX_LINE_BYTES + 10));
        let text = format!(
            "/public/*\n  X-Frame-Options: DENY\n{long}\n  Access-Control-Allow-Origin: *\n"
        );
        let rules = parse_headers(&text);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].source, "/public/*");
        assert_eq!(rules[0].ops.len(), 2);
    }

    #[test]
    fn overlong_comments_do_not_close_the_block() {
        // Comments are skipped before the length cap (Cloudflare order), so
        // an overlong comment can never split a block either.
        let long = format!("#{}", "c".repeat(MAX_LINE_BYTES + 10));
        let text = format!(
            "/public/*\n  X-Frame-Options: DENY\n{long}\n  Content-Security-Policy: default-src 'self'\n"
        );
        let rules = parse_headers(&text);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].ops.len(), 2);
        let h = headers(&text, "/public/x");
        assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            h.get("content-security-policy").unwrap(),
            "default-src 'self'"
        );
    }

    #[test]
    fn placeholders_and_a_splat_combine() {
        let text = concat!(
            "/users/:id/*\n",
            "  X-User: :id\n",
            "  X-Path: :splat\n",
            "\n",
            "/*.jpg\n",
            "  X-Splat: :splat\n",
        );
        let h = headers(text, "/users/42/avatar.png");
        assert_eq!(h.get("x-user").unwrap(), "42");
        assert_eq!(h.get("x-path").unwrap(), "avatar.png");
        // Suffix splats keep their previous semantics.
        let h = headers(text, "/a/b/pic.jpg");
        assert_eq!(h.get("x-splat").unwrap(), "a/b/pic");
        // The placeholder still constrains the segment.
        let h = headers(text, "/users");
        assert!(h.get("x-user").is_none());
    }

    #[test]
    fn placeholder_names_substitute_in_one_pass() {
        let text = "/items/:id/:id2\n  X-Item: :id2\n  X-Pair: :id-:id2\n";
        let h = headers(text, "/items/a/b");
        assert_eq!(h.get("x-item").unwrap(), "b");
        assert_eq!(h.get("x-pair").unwrap(), "a-b");
        // A captured placeholder-like value is not expanded again.
        let text = "/a/:id\n  X-Raw: :id\n";
        let h = headers(text, "/a/:other");
        assert_eq!(h.get("x-raw").unwrap(), ":other");
    }

    #[test]
    fn repeated_non_ascii_values_are_kept() {
        let text = "/*\n  X-Label: café\n\n/x\n  X-Label: second\n";
        let h = headers(text, "/x");
        assert_eq!(
            h.get("x-label").unwrap().as_bytes(),
            "café, second".as_bytes()
        );
    }

    #[test]
    fn deployment_validation_rejects_unusable_files() {
        // Valid files pass.
        assert!(validate_file(b"/*\n  X-Frame-Options: DENY\n").is_ok());
        assert!(validate_file(b"# only comments\n").is_ok());
        // Non-UTF-8 and oversized files would 503 every asset request.
        assert!(validate_file(b"/*\n  X-A: \xff\xfe\n").is_err());
        let mut big = String::new();
        while big.len() <= MAX_FILE_BYTES {
            big.push_str("# padding padding padding padding padding\n");
        }
        assert!(validate_file(big.as_bytes()).is_err());
        // Too many / too long forwarded names would drop every header.
        // A single accepted block can carry them all.
        let mut many = String::from("/*\n");
        for i in 0..=MAX_FORWARDED_NAMES {
            many.push_str(&format!("  X-H{i}: v\n"));
        }
        assert!(validate_file(many.as_bytes()).is_err());
        let mut long = String::new();
        for i in 0..40 {
            long.push_str(&format!("/r{i}\n  X-{}-{i}: v\n", "a".repeat(120)));
        }
        assert!(validate_file(long.as_bytes()).is_err());
    }

    #[test]
    fn invalid_blocks_are_ignored_and_rules_are_capped() {
        assert!(parse_headers("not-a-path\n  X-A: 1\n").is_empty());
        assert!(parse_headers("/x\n  no-colon\n").is_empty());
        let mut text = String::new();
        for i in 0..=MAX_RULES {
            text.push_str(&format!("/r{i}\n  X-N: {i}\n"));
        }
        assert_eq!(parse_headers(&text).len(), MAX_RULES);
    }

    #[test]
    fn parsing_stops_at_the_operation_cap() {
        let mut text = String::from("/*\n");
        for i in 0..(MAX_OPS + 50) {
            text.push_str(&format!("  !H{i}\n"));
        }
        let rules = parse_headers(&text);
        let ops: usize = rules.iter().map(|r| r.ops.len()).sum();
        assert_eq!(ops, MAX_OPS);
        // The retained ops all target distinct names, but applying them
        // must never advertise more than the forwarding bound.
        let names = apply_headers(&rules, "/index.html", &mut HeaderMap::new());
        assert_eq!(names.len(), MAX_FORWARDED_NAMES);
    }

    #[test]
    fn operations_beyond_the_forwarding_cap_are_skipped() {
        let mut text = String::from("/*\n");
        for i in 0..(MAX_FORWARDED_NAMES + 10) {
            text.push_str(&format!("  X-H{i}: v\n"));
        }
        let rules = parse_headers(&text);
        let mut h = HeaderMap::new();
        let names = apply_headers(&rules, "/x", &mut h);
        assert_eq!(names.len(), MAX_FORWARDED_NAMES);
        assert_eq!(h.get("x-h0").unwrap(), "v");
        let over = format!("x-h{MAX_FORWARDED_NAMES}");
        assert!(h.get(over.as_str()).is_none());
    }

    #[test]
    fn joined_values_stop_growing_at_the_byte_cap() {
        // Within the op and line caps, but each write would copy the
        // whole accumulated value again on every request.
        let chunk = "a".repeat(500);
        let mut text = String::from("/*\n");
        for _ in 0..MAX_OPS {
            text.push_str(&format!("  X-Big: {chunk}\n"));
        }
        assert!(validate_file(text.as_bytes()).is_ok());
        let rules = parse_headers(&text);
        let mut h = HeaderMap::new();
        let names = apply_headers(&rules, "/x", &mut h);
        assert_eq!(names, vec!["x-big".to_string()]);
        let v = h.get("x-big").unwrap().as_bytes();
        assert!(v.len() <= MAX_JOINED_VALUE_BYTES, "{}", v.len());
        assert!(v.len() > MAX_JOINED_VALUE_BYTES - 502, "{}", v.len());
        assert!(v.starts_with(chunk.as_bytes()));
    }

    #[test]
    fn deployment_validation_rejects_operation_overrun() {
        let mut ok = String::from("/*\n");
        for i in 0..MAX_OPS {
            ok.push_str(&format!("  X-H{}: v\n", i % 200));
        }
        assert!(validate_file(ok.as_bytes()).is_ok());
        let mut over = ok;
        over.push_str("  X-Over: v\n");
        let err = validate_file(over.as_bytes()).unwrap_err();
        assert!(err.contains("operation cap"), "{err}");
    }
}
