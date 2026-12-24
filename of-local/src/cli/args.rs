//! Shared hand-parsed CLI argument primitives.

pub fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    if let Some(value) = args
        .iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
    {
        return Some(value);
    }
    let prefix = format!("{name}=");
    args.iter().find_map(|a| a.strip_prefix(prefix.as_str()))
}

/// Numeric `--flag <n>` / `--flag=<n>` value, typed and parse-checked.
/// A malformed value is a hard error (never "fall back to the policy
/// default", which would prune with unexpected limits).
pub fn num_flag<T>(args: &[String], name: &str) -> Result<Option<T>, String>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    let prefix = format!("{name}=");
    let raw = args
        .iter()
        .find_map(|a| a.strip_prefix(prefix.as_str()))
        .or_else(|| arg(args, name));
    match raw {
        Some(value) => value
            .parse::<T>()
            .map(Some)
            .map_err(|e| format!("{name}: {e}")),
        None => Ok(None),
    }
}

/// Flags that take NO value — `positional` must not consume the arg
/// after one (a `--no-watch dir` bug would silently drop `dir`).
const BARE_FLAGS: &[&str] = &[
    "--browser",
    "--supervise",
    "--no-watch",
    "--no-color",
    "--no-logs",
    "--stub",
    "--test",
    "--allow-unpinned-workerd",
    "--dry-run",
    "--null-empty",
    "--json",
    "--yes",
    "--pipe",
    "--follow",
    "--strict",
    "--preview",
    "--auto",
    "--no-auto",
    "--no-caching",
    "--read-only",
    "--read-write",
    "--auto-domain",
    "--purge-volumes",
];

pub fn is_bare_flag(flag: &str) -> bool {
    BARE_FLAGS.contains(&flag)
}

/// Positional args (everything not consumed as a `--flag value` pair
/// or listed as a bare flag).
pub fn positional(args: &[String]) -> Vec<String> {
    positional_with_bare(args, &[])
}

pub fn positional_with_bare(args: &[String], extra_bare: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--" {
            // POSIX end-of-options: resource keys and values may themselves
            // start with hyphens, and everything after the marker is positional.
            out.extend(args[i + 1..].iter().cloned());
            break;
        }
        if BARE_FLAGS.contains(&args[i].as_str()) || extra_bare.contains(&args[i].as_str()) {
            i += 1;
            continue;
        }
        if args[i].starts_with("--") {
            // `--flag=value` is one token; `--flag value` consumes both.
            i += if args[i].contains('=') { 1 } else { 2 };
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::positional;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| part.to_string()).collect()
    }

    #[test]
    fn positional_honors_end_of_options() {
        let args = argv(&[
            "key",
            "put",
            "--namespace",
            "cache",
            "--",
            "--dash-key",
            "--dash-value",
        ]);
        assert_eq!(
            positional(&args),
            vec!["key", "put", "--dash-key", "--dash-value"]
        );
    }
}

/// Percent-encode one URL path or query component (RFC 3986 unreserved
/// characters pass through).
pub fn url_component(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Whether an option appears before the POSIX end-of-options marker. A token
/// after `--` is an operand, even when it is spelled like a flag.
pub fn has_option(args: &[String], name: &str) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == name)
}

#[cfg(test)]
pub(crate) fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| part.to_string()).collect()
}
