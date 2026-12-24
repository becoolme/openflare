//! Field validators: names, container image references, email, hostname, compatibility date and flags, cron expressions, and Flagship configs.

use super::*;

/// JS identifier for `env.<name>` bindings.
/// Runtime-wire container image invariant: a canonical reference carrying
/// exactly one immutable `sha256:<64 lowercase hex>` digest. The control
/// plane normalizes registry/tag syntax before publication; the cell treats
/// this as a shape/charset check, not a registry parser.
pub(super) fn valid_container_image_reference(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 512
        || value.contains("://")
        || value
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'"' || b == b'\\')
    {
        return false;
    }
    let mut parts = value.split('@');
    let reference = parts.next().unwrap_or_default();
    let digest = parts.next().unwrap_or_default();
    if parts.next().is_some() || reference.is_empty() {
        return false;
    }
    let Some(hex_digest) = digest.strip_prefix("sha256:") else {
        return false;
    };
    is_lower_hex(hex_digest, 64)
}

pub(super) fn valid_workflow_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

pub(super) fn valid_binding_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_BINDING_NAME_LEN
        && (value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$'))
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

/// R2-style bucket name: lowercase DNS label, 3–63 chars.
pub(super) fn valid_bucket_name(value: &str) -> bool {
    (3..=63).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

/// `addr-spec` shape for send-bindings addresses: one `@`, non-empty
/// local/domain, domain has a dot — restrictive enough for allowlist
/// comparison (exact-match), not an RFC5322 oracle.
pub(super) fn valid_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && value.len() <= 254
        && domain.contains('.')
        && domain.len() <= 253
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_' | b'+' | b'%')
        })
}

/// Lowercase FQDN hostname, no wildcards, at least two labels.
pub fn valid_hostname(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_HOSTNAME_LEN {
        return false;
    }
    let mut label_count = 0usize;
    for label in value.split('.') {
        label_count += 1;
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return false;
        }
    }
    label_count >= 2
}

/// Strict `YYYY-MM-DD` (zero-padded, real calendar date).
pub(super) fn valid_compat_date(value: &str) -> bool {
    value.len() == 10
        && value.as_bytes()[4] == b'-'
        && value.as_bytes()[7] == b'-'
        && value
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
        && NaiveDate::parse_from_str(value, "%Y-%m-%d").is_ok()
}

/// Compatibility-flag token.
pub(super) fn valid_compat_flag(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_COMPAT_FLAG_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-'))
}

/// Cloudflare's supported subset of 5-field cron:
/// `minute hour day-of-month month day-of-week`. Supports `*`, lists,
/// ranges, steps, JAN–DEC / SUN–SAT names, DOM `L`/`LW`/`nW`, and DOW
/// `dL`/`d#n` modifiers; numeric weekdays use 1=Sunday through 7=Saturday.
///
/// Public so runtime op executors validate ad hoc expressions against the
/// exact grammar the signed desired accepts (never a second, drifting cron
/// parser). The input is ASCII-only and bounded to [`MAX_CRON_EXPR_LEN`].
pub fn valid_cron_expression(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_CRON_EXPR_LEN || !value.is_ascii() {
        return false;
    }
    let fields: Vec<&str> = value.split_ascii_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    const MONTH_NAMES: [&str; 12] = [
        "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
    ];
    const DAY_NAMES: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
    // (min, max, allowed names) per field.
    let spec: [(u32, u32, &[&str]); 5] = [
        (0, 59, &[]),
        (0, 23, &[]),
        (1, 31, &[]),
        (1, 12, &MONTH_NAMES),
        (1, 7, &DAY_NAMES),
    ];
    fields
        .iter()
        .zip(spec.iter())
        .enumerate()
        .all(|(idx, (field, &(min, max, names)))| match idx {
            2 => valid_cron_dom_field(field),
            4 => valid_cron_dow_field(field, names),
            _ => {
                !field.is_empty()
                    && field
                        .split(',')
                        .all(|part| valid_cron_part(part, min, max, names, false))
            }
        })
}

pub(super) fn valid_cron_dom_field(field: &str) -> bool {
    !field.is_empty()
        && field.split(',').all(|part| {
            if part.eq_ignore_ascii_case("L") || part.eq_ignore_ascii_case("LW") {
                return true;
            }
            if let Some(day) = strip_ascii_modifier(part, 'W') {
                return parse_cron_uint(day).is_some_and(|day| (1..=31).contains(&day));
            }
            valid_cron_part(part, 1, 31, &[], false)
        })
}

pub(super) fn valid_cron_dow_field(field: &str, names: &[&str]) -> bool {
    !field.is_empty()
        && field.split(',').all(|part| {
            if let Some((day, occurrence)) = part.split_once('#') {
                return valid_cron_dow_atom(day, names)
                    && parse_cron_uint(occurrence).is_some_and(|n| (1..=5).contains(&n));
            }
            if let Some(day) = strip_ascii_modifier(part, 'L') {
                return valid_cron_dow_atom(day, names);
            }
            valid_cron_part(part, 1, 7, names, true)
        })
}

pub(super) fn valid_cron_dow_atom(value: &str, names: &[&str]) -> bool {
    names.iter().any(|name| value.eq_ignore_ascii_case(name))
        || parse_cron_uint(value).is_some_and(|n| (1..=7).contains(&n))
}

pub(super) fn strip_ascii_modifier(value: &str, modifier: char) -> Option<&str> {
    value
        .strip_suffix(modifier)
        .or_else(|| value.strip_suffix(modifier.to_ascii_lowercase()))
}

/// RV-R69: strict unsigned decimal (`[0-9]+`). `str::parse::<u32>` also
/// accepts a leading `+`, which the TS validator rejects — keep both
/// sides on the same grammar.
pub(super) fn parse_cron_uint(value: &str) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u32>().ok()
}

pub(super) fn valid_cron_part(part: &str, min: u32, max: u32, names: &[&str], dow: bool) -> bool {
    let base = match part.split_once('/') {
        Some((base, step)) => {
            if step.is_empty() || step.contains('/') {
                return false;
            }
            match parse_cron_uint(step) {
                Some(step) if step >= 1 && step <= max => base,
                _ => return false,
            }
        }
        None => part,
    };
    let atom = |value: &str| -> bool {
        if names.iter().any(|n| value.eq_ignore_ascii_case(n)) {
            return true;
        }
        parse_cron_uint(value).is_some_and(|n| (min..=max).contains(&n))
    };
    match base.split_once('-') {
        Some((lo, hi)) => {
            !lo.is_empty() && !hi.is_empty() && atom(lo) && atom(hi) && {
                // Range endpoints must be ordered. Day-of-week names use
                // Sunday=0 internally; a named `SUN` upper bound means
                // Sunday-at-end-of-week, while numeric values are converted
                // from Cloudflare's 1=Sunday..7=Saturday convention.
                match (
                    cron_atom_value(lo, min, max, names, dow, false),
                    cron_atom_value(hi, min, max, names, dow, true),
                ) {
                    (Some(l), Some(h)) => l <= h,
                    _ => false,
                }
            }
        }
        None => base == "*" || atom(base),
    }
}

/// Resolve a cron atom to its number. `range_hi_dow` marks the upper
/// bound of a day-of-week range, where the name `SUN` resolves to 7.
pub(super) fn cron_atom_value(
    value: &str,
    min: u32,
    max: u32,
    names: &[&str],
    dow: bool,
    range_hi_dow: bool,
) -> Option<u32> {
    if let Some(n) = parse_cron_uint(value) {
        return (min..=max)
            .contains(&n)
            .then_some(if dow { n - 1 } else { n });
    }
    names
        .iter()
        .position(|n| value.eq_ignore_ascii_case(n))
        .map(|i| {
            if dow && range_hi_dow && i == 0 {
                7
            } else if dow {
                i as u32
            } else {
                i as u32 + min
            }
        })
}

// ---- Flagship flag-model bounds (the eval engine's contract) ----
pub(super) const MAX_FLAGSHIP_FLAGS: usize = 128;
pub(super) const MAX_FLAGSHIP_VARIANTS: usize = 16;
pub(super) const MAX_FLAGSHIP_RULES: usize = 32;
pub(super) const MAX_FLAGSHIP_FLAG_KEY_LEN: usize = 64;
pub(super) const MAX_FLAGSHIP_VARIANT_NAME_LEN: usize = 64;
pub(super) const MAX_FLAGSHIP_ATTRIBUTE_LEN: usize = 255;
/// CF: dot-separated paths traverse at most five segments; logical
/// condition groups nest at most five levels.
pub(super) const MAX_FLAGSHIP_SEGMENTS: usize = 5;
pub(super) const MAX_FLAGSHIP_COND_DEPTH: usize = 5;
pub(super) const FLAGSHIP_FLAG_TYPES: [&str; 4] = ["boolean", "string", "number", "json"];
pub(super) const FLAGSHIP_OPERATORS: [&str; 13] = [
    "equals",
    "not_equals",
    "greater_than",
    "less_than",
    "greater_than_or_equals",
    "less_than_or_equals",
    "contains",
    "starts_with",
    "ends_with",
    "in",
    "not_in",
    "has",
    "not_has",
];

pub(super) fn valid_flagship_flag_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_FLAGSHIP_FLAG_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(super) fn valid_flagship_attribute(attribute: &str) -> bool {
    !attribute.is_empty()
        && attribute.len() <= MAX_FLAGSHIP_ATTRIBUTE_LEN
        && attribute.split('.').count() <= MAX_FLAGSHIP_SEGMENTS
        && attribute
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// One condition node — a `{attribute, operator, value?}` leaf or an
/// `{all|any: [nodes]}` group. Unknown keys make the node malformed
/// (fail closed — a silently ignored key could invert intent).
pub(super) fn validate_flagship_condition_node(
    node: &serde_json::Value,
    depth: usize,
) -> Result<(), DesiredError> {
    if depth > MAX_FLAGSHIP_COND_DEPTH {
        return Err(DesiredError::FlagshipConfig("conditions.depth"));
    }
    let obj = node
        .as_object()
        .ok_or(DesiredError::FlagshipConfig("condition"))?;
    if let (Some(all), None) = (obj.get("all"), obj.get("any")) {
        let list = all
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or(DesiredError::FlagshipConfig("conditions.all"))?;
        for n in list {
            validate_flagship_condition_node(n, depth + 1)?;
        }
        if obj.keys().any(|k| k != "all") {
            return Err(DesiredError::FlagshipConfig("conditions.keys"));
        }
        return Ok(());
    }
    if let (None, Some(any)) = (obj.get("all"), obj.get("any")) {
        let list = any
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or(DesiredError::FlagshipConfig("conditions.any"))?;
        for n in list {
            validate_flagship_condition_node(n, depth + 1)?;
        }
        if obj.keys().any(|k| k != "any") {
            return Err(DesiredError::FlagshipConfig("conditions.keys"));
        }
        return Ok(());
    }
    // Leaf condition.
    if let (None, None) = (obj.get("all"), obj.get("any")) {
        let attribute = obj
            .get("attribute")
            .and_then(|a| a.as_str())
            .ok_or(DesiredError::FlagshipConfig("condition.attribute"))?;
        if !valid_flagship_attribute(attribute) {
            return Err(DesiredError::FlagshipConfig("condition.attribute"));
        }
        let operator = obj
            .get("operator")
            .and_then(|o| o.as_str())
            .ok_or(DesiredError::FlagshipConfig("condition.operator"))?;
        if !FLAGSHIP_OPERATORS.contains(&operator) {
            return Err(DesiredError::FlagshipConfig("condition.operator"));
        }
        if obj
            .keys()
            .any(|k| k != "attribute" && k != "operator" && k != "value")
        {
            return Err(DesiredError::FlagshipConfig("conditions.keys"));
        }
        return Ok(());
    }
    Err(DesiredError::FlagshipConfig("conditions.keys"))
}

pub(super) fn validate_flagship_rule(
    rule: &serde_json::Value,
    variants: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), DesiredError> {
    let obj = rule
        .as_object()
        .ok_or(DesiredError::FlagshipConfig("rule"))?;
    let serve = obj
        .get("serve_variation")
        .and_then(|s| s.as_str())
        .ok_or(DesiredError::FlagshipConfig("rule.serveVariation"))?;
    if !variants.contains_key(serve) {
        return Err(DesiredError::FlagshipConfig("rule.serveVariation"));
    }
    if let Some(rollout) = obj.get("rollout") {
        let r = rollout
            .as_object()
            .ok_or(DesiredError::FlagshipConfig("rollout"))?;
        let pct = r
            .get("percentage")
            .and_then(|p| p.as_f64())
            .ok_or(DesiredError::FlagshipConfig("rollout.percentage"))?;
        if !(0.0..=100.0).contains(&pct) {
            return Err(DesiredError::FlagshipConfig("rollout.percentage"));
        }
        if let Some(attr) = r.get("attribute") {
            if !attr.as_str().is_some_and(valid_flagship_attribute) {
                return Err(DesiredError::FlagshipConfig("rollout.attribute"));
            }
        }
        if r.keys().any(|k| k != "percentage" && k != "attribute") {
            return Err(DesiredError::FlagshipConfig("rollout.keys"));
        }
    }
    if let Some(conditions) = obj.get("conditions") {
        match conditions {
            serde_json::Value::Array(list) => {
                if list.is_empty() {
                    return Err(DesiredError::FlagshipConfig("conditions"));
                }
                for node in list {
                    validate_flagship_condition_node(node, 1)?;
                }
            }
            serde_json::Value::Object(_) => {
                validate_flagship_condition_node(conditions, 1)?;
            }
            _ => return Err(DesiredError::FlagshipConfig("conditions")),
        }
    }
    if obj
        .keys()
        .any(|k| k != "serve_variation" && k != "rollout" && k != "conditions")
    {
        return Err(DesiredError::FlagshipConfig("rule.keys"));
    }
    Ok(())
}

pub(super) fn flagship_variant_value_ok(flag_type: &str, value: &serde_json::Value) -> bool {
    match flag_type {
        "boolean" => value.is_boolean(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        // `json` variants accept any JSON value.
        _ => true,
    }
}

/// `flagshipApps[].config` — prove the serialized flag model at the
/// signed-wire boundary. The control plane validates the same model at
/// write time; this pass keeps a malformed config from ever reaching
/// an isolate's eval engine (fail closed).
pub fn validate_flagship_config(config: &str) -> Result<(), DesiredError> {
    if config.len() > MAX_FLAGSHIP_CONFIG_BYTES {
        return Err(DesiredError::FlagshipConfig("configBytes"));
    }
    let value: serde_json::Value =
        serde_json::from_str(config).map_err(|_| DesiredError::FlagshipConfig("configJson"))?;
    let obj = value
        .as_object()
        .ok_or(DesiredError::FlagshipConfig("config"))?;
    if let Some(tag) = obj.get("accountTag") {
        if !tag
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= MAX_IDENTIFIER_LEN)
        {
            return Err(DesiredError::FlagshipConfig("accountTag"));
        }
    }
    let flags = obj
        .get("flags")
        .and_then(|f| f.as_object())
        .ok_or(DesiredError::FlagshipConfig("flags"))?;
    if flags.len() > MAX_FLAGSHIP_FLAGS {
        return Err(DesiredError::FlagshipConfig("flags"));
    }
    for (key, flag) in flags {
        if !valid_flagship_flag_key(key) {
            return Err(DesiredError::FlagshipConfig("flagKey"));
        }
        let f = flag
            .as_object()
            .ok_or(DesiredError::FlagshipConfig("flag"))?;
        let flag_type = f
            .get("type")
            .and_then(|t| t.as_str())
            .ok_or(DesiredError::FlagshipConfig("flag.type"))?;
        if !FLAGSHIP_FLAG_TYPES.contains(&flag_type) {
            return Err(DesiredError::FlagshipConfig("flag.type"));
        }
        if !f.get("enabled").is_some_and(|e| e.is_boolean()) {
            return Err(DesiredError::FlagshipConfig("flag.enabled"));
        }
        let variants = f
            .get("variants")
            .and_then(|v| v.as_object())
            .filter(|v| !v.is_empty() && v.len() <= MAX_FLAGSHIP_VARIANTS)
            .ok_or(DesiredError::FlagshipConfig("flag.variants"))?;
        for (vname, vval) in variants {
            if vname.is_empty() || vname.len() > MAX_FLAGSHIP_VARIANT_NAME_LEN {
                return Err(DesiredError::FlagshipConfig("flag.variantName"));
            }
            if !flagship_variant_value_ok(flag_type, vval) {
                return Err(DesiredError::FlagshipConfig("flag.variantType"));
            }
        }
        let default_variant = f
            .get("defaultVariant")
            .and_then(|d| d.as_str())
            .ok_or(DesiredError::FlagshipConfig("flag.defaultVariant"))?;
        if !variants.contains_key(default_variant) {
            return Err(DesiredError::FlagshipConfig("flag.defaultVariant"));
        }
        if let Some(rules) = f.get("rules") {
            let list = rules
                .as_array()
                .filter(|r| r.len() <= MAX_FLAGSHIP_RULES)
                .ok_or(DesiredError::FlagshipConfig("flag.rules"))?;
            for rule in list {
                validate_flagship_rule(rule, variants)?;
            }
        }
        if f.keys().any(|k| {
            k != "enabled"
                && k != "type"
                && k != "variants"
                && k != "defaultVariant"
                && k != "rules"
        }) {
            return Err(DesiredError::FlagshipConfig("flag.keys"));
        }
    }
    // Top level allows only the documented module config keys —
    // `appId` is implied by the wrapper but tolerated when present
    // (the renderer re-asserts it from the `app_id` field).
    if obj
        .keys()
        .any(|k| k != "flags" && k != "appId" && k != "accountTag")
    {
        return Err(DesiredError::FlagshipConfig("config.keys"));
    }
    Ok(())
}
