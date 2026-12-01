//! minimatch-compatible glob matching (`dot: false`) for D1 migrations
//! discovery. wrangler matches `migrations_pattern` with `minimatch`, which
//! differs from the `glob-to-regexp` semantics of module `rules` globs
//! (`crate::glob`): `?`, `[...]` and `{a,b}` are real wildcards here, and no
//! wildcard ever matches a path segment starting with `.` (a literal `.` in
//! the pattern still does).
//!
//! Semantics verified against minimatch@9 with `{ dot: false }`:
//! - `*` any run of non-`/` chars; consecutive stars collapse to one
//! - `**` as a whole path segment is a globstar crossing `/`; every consumed
//!   segment must not start with `.`; leading/middle globstars may consume
//!   zero segments, a trailing globstar must consume at least one — except a
//!   lone `**`, which matches every non-dot path including the empty one
//! - `?` exactly one char
//! - `[...]` char class with ranges, `[!...]`/`[^...]` negation, `]` and `-`
//!   literal at the edges, `\` escapes; an unterminated `[` is a literal
//! - `{a,b}` brace expansion (nested; a top-level comma is required — `{a}`,
//!   `{}` and unterminated braces are literals); expansion is bounded
//! - a wildcard (star/question/class) at the start of a pattern segment
//!   never matches a string segment starting with `.` — even when it could
//!   match empty and a literal dot would follow, and even when the class
//!   itself contains `.`

#[derive(Debug, Clone, PartialEq)]
enum SegTok {
    Lit(char),
    Star,
    Question,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

#[derive(Debug, Clone, PartialEq)]
enum SegPattern {
    Globstar,
    Tokens(Vec<SegTok>),
}

/// One compiled migration glob: the union of its brace-expansion
/// alternatives, each pre-split into path segments.
#[derive(Debug, Clone)]
pub(crate) struct Minimatch {
    alternatives: Vec<Vec<SegPattern>>,
}

/// Bound on brace-expansion alternatives. minimatch has no cap, but a
/// pathological pattern (`{a,b}{a,b}…`) expands exponentially; failing
/// closed keeps config resolution bounded. Real migration patterns have at
/// most a handful of alternatives.
const MAX_BRACE_ALTERNATIVES: usize = 4096;

impl Minimatch {
    /// Compile a normalized (forward-slash, no `./` or duplicate-slash)
    /// glob. The error string is a user-facing reason for config validation.
    pub(crate) fn compile(pattern: &str) -> Result<Minimatch, String> {
        let alternatives_text = expand_braces(pattern)?;
        let mut alternatives = Vec::with_capacity(alternatives_text.len());
        for alt in &alternatives_text {
            alternatives.push(
                split_segments(alt)
                    .iter()
                    .map(|segment| {
                        if segment == "**" {
                            SegPattern::Globstar
                        } else {
                            SegPattern::Tokens(tokenize_segment(segment))
                        }
                    })
                    .collect(),
            );
        }
        Ok(Minimatch { alternatives })
    }

    /// Whole-string anchored match of a normalized forward-slash relative
    /// path. Discovery only feeds real file paths: non-empty, no duplicate
    /// or trailing slashes.
    pub(crate) fn is_match(&self, path: &str) -> bool {
        let string_segments: Vec<&str> = path.split('/').collect();
        self.alternatives
            .iter()
            .any(|alt| match_segments(alt, &string_segments))
    }

    /// Deepest directory depth a match can live at, or `None` when some
    /// alternative has a globstar (unbounded). Used only to prune the
    /// discovery walk — it is the maximum over every alternative, so
    /// correctness never depends on it.
    pub(crate) fn max_depth(&self) -> Option<usize> {
        let mut deepest = 0usize;
        for alt in &self.alternatives {
            if alt.iter().any(|seg| *seg == SegPattern::Globstar) {
                return None;
            }
            deepest = deepest.max(alt.len());
        }
        Some(deepest)
    }
}

fn match_segments(pattern: &[SegPattern], string: &[&str]) -> bool {
    // `lone` is a property of the whole original pattern: a pattern that is
    // exactly `**` also matches the empty path, while a trailing globstar
    // after other segments must consume at least one.
    let lone = pattern.len() == 1 && pattern[0] == SegPattern::Globstar;
    match_segments_inner(pattern, string, lone)
}

fn match_segments_inner(pattern: &[SegPattern], string: &[&str], lone: bool) -> bool {
    let Some(first) = pattern.first() else {
        return string.is_empty();
    };
    if *first == SegPattern::Globstar {
        if pattern.len() == 1 {
            // Trailing globstar consumes everything remaining.
            let minimum = if lone { 0 } else { 1 };
            if string.len() < minimum {
                return false;
            }
            return string.iter().all(|segment| !segment.starts_with('.'));
        }
        // Leading/middle globstar: consume 0..=n non-dot segments, then
        // match the rest of the pattern against the rest of the string.
        for consume in 0..=string.len() {
            if consume > 0 && string[consume - 1].starts_with('.') {
                break;
            }
            if match_segments_inner(&pattern[1..], &string[consume..], lone) {
                return true;
            }
        }
        return false;
    }
    let SegPattern::Tokens(tokens) = first else {
        return false;
    };
    if string.is_empty() || !match_tokens(tokens, string[0]) {
        return false;
    }
    match_segments_inner(&pattern[1..], &string[1..], lone)
}

/// Match one segment pattern against one string segment (no `/` inside).
fn match_tokens(tokens: &[SegTok], segment: &str) -> bool {
    let chars: Vec<char> = segment.chars().collect();
    // `dot: false`: when the segment pattern starts with a wildcard, a
    // string segment starting with `.` fails outright — the restriction is
    // positional, not consumption-dependent.
    if matches!(
        tokens.first(),
        Some(SegTok::Star) | Some(SegTok::Question) | Some(SegTok::Class { .. })
    ) && chars.first() == Some(&'.')
    {
        return false;
    }
    let mut memo: std::collections::HashMap<(usize, usize), bool> =
        std::collections::HashMap::new();
    fn m(
        toks: &[SegTok],
        ti: usize,
        s: &[char],
        si: usize,
        memo: &mut std::collections::HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(&v) = memo.get(&(ti, si)) {
            return v;
        }
        let v = match toks.get(ti) {
            None => si == s.len(),
            Some(SegTok::Lit(c)) => s.get(si) == Some(c) && m(toks, ti + 1, s, si + 1, memo),
            Some(SegTok::Question) => si < s.len() && m(toks, ti + 1, s, si + 1, memo),
            Some(SegTok::Class { negated, ranges }) => {
                // A reversed range (`[z-a]`) is never satisfied, matching
                // minimatch — even the endpoints themselves do not match.
                si < s.len()
                    && ranges.iter().any(|(lo, hi)| lo <= &s[si] && &s[si] <= hi) != *negated
                    && m(toks, ti + 1, s, si + 1, memo)
            }
            Some(SegTok::Star) => {
                let mut k = si;
                let mut ok = false;
                loop {
                    if m(toks, ti + 1, s, k, memo) {
                        ok = true;
                        break;
                    }
                    if k < s.len() {
                        k += 1;
                    } else {
                        break;
                    }
                }
                ok
            }
        };
        memo.insert((ti, si), v);
        v
    }
    m(tokens, 0, &chars, 0, &mut memo)
}

/// Split on unescaped `/`. Escaped chars keep their backslash in the segment
/// text; `tokenize_segment` interprets them.
fn split_segments(pattern: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            current.push(c);
            if let Some(next) = chars.next() {
                current.push(next);
            }
        } else if c == '/' {
            segments.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
    }
    segments.push(current);
    segments
}

/// Expand `{a,b}` alternatives (nested; a top-level comma is required).
/// Malformed braces — unterminated, empty, single-element — stay literal,
/// mirroring minimatch. The scan treats `\` as an escape everywhere.
fn expand_braces(pattern: &str) -> Result<Vec<String>, String> {
    let chars: Vec<char> = pattern.chars().collect();
    let Some((open, close, options)) = find_valid_brace(&chars) else {
        return Ok(vec![pattern.to_string()]);
    };
    let pre: String = chars[..open].iter().collect();
    let post: String = chars[close + 1..].iter().collect();
    let mut out = Vec::new();
    for option in &options {
        let combined = format!("{pre}{option}{post}");
        for expanded in expand_braces(&combined)? {
            out.push(expanded);
            if out.len() > MAX_BRACE_ALTERNATIVES {
                return Err(
                    "migrations_pattern brace expansion exceeds the 4096-alternative bound".into(),
                );
            }
        }
    }
    Ok(out)
}

/// Find the first well-formed brace group. Returns the open/close indices
/// and the top-level comma-separated options. A group is well-formed when it
/// terminates with balanced nesting and holds at least one top-level comma.
fn find_valid_brace(chars: &[char]) -> Option<(usize, usize, Vec<String>)> {
    let mut scan = 0usize;
    while scan < chars.len() {
        if chars[scan] == '\\' {
            scan += 2;
            continue;
        }
        if chars[scan] != '{' {
            scan += 1;
            continue;
        }
        if let Some((options, close)) = parse_brace_body(chars, scan) {
            return Some((scan, close, options));
        }
        scan += 1;
    }
    None
}

/// Parse the body of a brace starting at `chars[start] == '{'`. Returns the
/// top-level options and the index of the closing `}` when terminated with
/// at least one top-level comma.
fn parse_brace_body(chars: &[char], start: usize) -> Option<(Vec<String>, usize)> {
    let mut depth = 0usize;
    let mut options: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut saw_comma = false;
    let mut i = start + 1;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                current.push('\\');
                if i + 1 < chars.len() {
                    current.push(chars[i + 1]);
                    i += 1;
                }
            }
            '{' => {
                depth += 1;
                current.push('{');
            }
            '}' => {
                if depth == 0 {
                    if !saw_comma {
                        return None;
                    }
                    options.push(current);
                    return Some((options, i));
                }
                depth -= 1;
                current.push('}');
            }
            ',' if depth == 0 => {
                saw_comma = true;
                options.push(std::mem::take(&mut current));
            }
            c => current.push(c),
        }
        i += 1;
    }
    None
}

fn tokenize_segment(segment: &str) -> Vec<SegTok> {
    let chars: Vec<char> = segment.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                while i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 1;
                }
                toks.push(SegTok::Star);
            }
            '?' => toks.push(SegTok::Question),
            '[' => match parse_class(&chars, i) {
                Some((class, end)) => {
                    toks.push(class);
                    i = end;
                }
                None => toks.push(SegTok::Lit('[')),
            },
            '\\' => {
                i += 1;
                toks.push(SegTok::Lit(chars.get(i).copied().unwrap_or('\\')));
            }
            c => toks.push(SegTok::Lit(c)),
        }
        i += 1;
    }
    toks
}

/// Parse `[...]` starting at `chars[start] == '['`. Returns the class token
/// and the index of the closing `]`, or None when unterminated (the `[` is
/// then a literal and the rest tokenizes normally).
fn parse_class(chars: &[char], start: usize) -> Option<(SegTok, usize)> {
    let mut i = start + 1;
    let mut negated = false;
    if matches!(chars.get(i), Some('!') | Some('^')) {
        negated = true;
        i += 1;
    }
    let mut ranges: Vec<(char, char)> = Vec::new();
    let mut first = true;
    while i < chars.len() {
        let c = if chars[i] == '\\' {
            i += 1;
            *chars.get(i)?
        } else {
            chars[i]
        };
        if c == ']' && !first {
            return Some((SegTok::Class { negated, ranges }, i));
        }
        first = false;
        // `<c>-<end>` is a range unless the `-` is at the class edge.
        if chars.get(i + 1) == Some(&'-') && chars.get(i + 2).is_some() && chars[i + 2] != ']' {
            let end = if chars[i + 2] == '\\' {
                *chars.get(i + 3)?
            } else {
                chars[i + 2]
            };
            ranges.push((c, end));
            i += if chars[i + 2] == '\\' { 4 } else { 3 };
        } else {
            ranges.push((c, c));
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::Minimatch;

    fn yes(pattern: &str, path: &str) {
        assert!(
            Minimatch::compile(pattern).unwrap().is_match(path),
            "{pattern} should match {path}"
        );
    }
    fn no(pattern: &str, path: &str) {
        assert!(
            !Minimatch::compile(pattern).unwrap().is_match(path),
            "{pattern} should not match {path}"
        );
    }

    /// Truth table probed against minimatch@9 `{ dot: false }` — the exact
    /// semantics wrangler uses for `migrations_pattern`.
    #[test]
    fn minimatch_matches_upstream_truth_table() {
        // star basics
        yes("*.sql", "001.sql");
        no("*.sql", "x/.hidden.sql");
        yes("a*.sql", "a.sql");
        yes("x*", "x.y");
        yes("***.sql", "x.sql");
        yes("a**b", "axxb");
        no("a**b", "a/b");
        no("x**", "x/y");
        yes("**x", "yx");
        no("**x", "y/x");

        // dot restriction: wildcards never match segments starting with `.`
        no("*.sql", ".hidden.sql");
        no("*.sql", ".sql");
        no("*x", ".x");
        no("*", ".a");
        no("a/*", "a/.b");
        no("000?_x.sql", ".001_x.sql");
        no("?.sql", ".a.sql");
        no("[.?]x", ".x");
        yes(".hidden.sql", ".hidden.sql");

        // question mark
        yes("000?_x.sql", "0001_x.sql");
        yes("?.sql", "a.sql");
        yes("a?", "a.");

        // classes
        yes("[0-9]*.sql", "1x.sql");
        no("[0-9]*.sql", "ax.sql");
        yes("[!0-9]*.sql", "ax.sql");
        yes("[^0-9]*.sql", "ax.sql");
        yes("[a-]x", "-x");
        yes("[]a]x", "]x");
        yes("[!]a]x", "bx");
        no("[.?]x", "ax");
        yes("[-a]", "-");
        yes("[-a]", "a");
        no("[-a]", "b");
        no("[z-a]", "m");
        no("[z-a]", "z");
        no("[z-a]", "a");
        yes("a[.]x", "a.x");

        // globstar
        yes("**/*.sql", "001.sql");
        yes("**/*.sql", "d/001.sql");
        no("**/*.sql", ".hidden/001.sql");
        no("**/*.sql", "d/.hidden.sql");
        no("**/*.sql", ".h/.x.sql");
        yes("*/migration.sql", "0001_x/migration.sql");
        no("*/migration.sql", ".0001_x/migration.sql");
        no("**", ".hidden");
        no("**", "a/.hidden");
        no("**", ".h/x");
        no("**", "a/.b/c");
        yes("**", "a/b");
        yes("**", "a");
        yes("**", "");
        no("a/**", "a");
        yes("a/**", "a/b");
        yes("a/**", "a/b/c");
        no("a/**", "a/.b");
        yes("a/**/b", "a/b");
        yes("a/**/b", "a/x/b");
        yes("a/**/b", "a/x/y/b");
        no("x/**/y", "x/.a/y");
        yes("x/**/y", "x/a/y");
        yes("**/*.sql", "x.sql");
        yes("**/a", "a");
        yes("**/a", "x/a");
        no("**/a", ".x/a");
        yes("**/.x", ".x");
        yes("**/.x", "a/.x");
        yes("x/**/.y", "x/a/.y");

        // braces
        yes("{a,b}.sql", "a.sql");
        yes("{a,b}.sql", "b.sql");
        no("{a,b}.sql", "c.sql");
        yes("*.{sql,txt}", "x.sql");
        yes("*.{sql,txt}", "x.txt");
        yes("{a,{b,c}}.sql", "b.sql");
        yes("{a,b/**}", "b/c");
        yes("a/{x,y}/b", "a/y/b");
        yes("{a,b", "{a,b");
        yes("{}", "{}");
        no("{a}", "a");
        yes("{a}", "{a}");

        // escapes and unterminated tokens
        yes("\\*.sql", "*.sql");
        yes("x[", "x[");
    }

    #[test]
    fn minimatch_max_depth_tracks_alternatives() {
        assert_eq!(Minimatch::compile("*.sql").unwrap().max_depth(), Some(1));
        assert_eq!(
            Minimatch::compile("*/migration.sql").unwrap().max_depth(),
            Some(2)
        );
        assert_eq!(Minimatch::compile("**/*.sql").unwrap().max_depth(), None);
        assert_eq!(
            Minimatch::compile("{a/b/c,x}.sql").unwrap().max_depth(),
            Some(3)
        );
        assert_eq!(
            Minimatch::compile("{x,y/z/w}").unwrap().max_depth(),
            Some(3)
        );
    }

    #[test]
    fn minimatch_brace_expansion_is_bounded() {
        let pathological = "{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}";
        assert!(Minimatch::compile(pathological).is_err());
    }
}
