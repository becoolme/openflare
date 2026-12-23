//! `of d1`: option validation, SQL and migration input, and the request payloads.

use super::args::{arg, num_flag, positional};
use super::cell_ops::{
    resource_option_args, validate_resource_action_options,
    validate_resource_option_syntax_repeatable, PLANE_JSON_BODY_MAX_BYTES,
};
use super::d1_data::cmd_d1_data;
use super::output::print_json;
use super::plane::{cell_op_wait_ms, plane_context, resource_list, wait_plane_op};
use std::io::Read;
use std::path::{Path, PathBuf};

const D1_VALUE_OPTIONS: &[&str] = &[
    "--profile",
    "--database-id",
    "--sql",
    "--command",
    "--file",
    "--params",
    "--migration",
    "--config",
    "--env",
    "--expected-epoch",
    "--expected-lsn",
    "--generation",
    "--writer-addr",
    "--reason",
    "--at",
    "--timestamp",
    "--bookmark",
    "--wait-ms",
    "--mode",
    "--table",
    "--output",
    "--format",
    "--null-value",
];

const D1_BARE_OPTIONS: &[&str] = &["--json", "--yes", "--dry-run", "--null-empty"];

const D1_REPEATABLE_OPTIONS: &[&str] = &["--migration", "--table"];

pub(crate) fn d1_option_args(args: &[String]) -> &[String] {
    resource_option_args(args)
}

fn validate_d1_option_syntax(args: &[String]) -> Result<(), String> {
    validate_resource_option_syntax_repeatable(
        args,
        D1_VALUE_OPTIONS,
        D1_BARE_OPTIONS,
        "d1",
        D1_REPEATABLE_OPTIONS,
    )
}

pub(crate) fn utf16_units(value: &str) -> usize {
    // Plane zod string lengths use JavaScript UTF-16 code-unit semantics.
    value.encode_utf16().count()
}

fn valid_d1_database_id(value: &str) -> Result<(), String> {
    if value.len() == 26
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        Ok(())
    } else {
        Err("d1 database id must be the server-minted 26-character lowercase id".into())
    }
}

pub(crate) async fn d1_database_id(
    args: &[String],
    pos: &[String],
    pos_index: usize,
    client: &crate::plane::PlaneClient,
    base: &str,
    team: &str,
) -> Result<String, String> {
    let positional_id = pos.get(pos_index);
    let explicit = arg(args, "--database-id");
    match (positional_id, explicit) {
        (Some(_), Some(_)) => {
            Err("use either the positional database or --database-id, not both".into())
        }
        (None, None) => Err("d1 command requires <name|database-id> or --database-id <id>".into()),
        (None, Some(id)) => {
            valid_d1_database_id(id)?;
            Ok(id.to_string())
        }
        (Some(wanted), None) => {
            let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
            crate::plane::resolve_named_resource(&list, "databases", "database_id", "name", wanted)
        }
    }
}

pub(crate) fn validate_d1_plane_body(
    operation: &str,
    body: &serde_json::Value,
) -> Result<(), String> {
    let body_len = serde_json::to_vec(body)
        .map_err(|e| format!("serialize d1 {operation} request: {e}"))?
        .len();
    if body_len > PLANE_JSON_BODY_MAX_BYTES {
        return Err(format!(
            "d1 {operation} request is {body_len} bytes; plane JSON body limit is {PLANE_JSON_BODY_MAX_BYTES} bytes"
        ));
    }
    Ok(())
}

pub(crate) async fn d1_scoped_op(
    client: &crate::plane::PlaneClient,
    cell: &str,
    database_id: &str,
    operation: &str,
    body: serde_json::Value,
    wait_ms: u64,
    kind: &str,
) -> Result<serde_json::Value, String> {
    let db = crate::plane::id_segment(database_id)?;
    validate_d1_plane_body(operation, &body)?;
    let submitted = client
        .post(
            &format!("/api/v1/cells/{cell}/d1/databases/{db}/{operation}"),
            body,
        )
        .await?;
    let op_id = submitted
        .get("opId")
        .or_else(|| submitted.get("id"))
        .and_then(|v| v.as_str())
        .ok_or("plane response has no op id")?;
    wait_plane_op(client, cell, op_id, wait_ms, "d1", kind).await
}

fn read_bounded_utf8(
    mut reader: impl std::io::Read,
    max_bytes: usize,
    label: &str,
) -> Result<String, String> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {label}: {e}"))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "{label} exceeds the {max_bytes}-byte input bound before validation"
        ));
    }
    String::from_utf8(bytes).map_err(|e| format!("{label} must be valid UTF-8: {e}"))
}

pub(crate) fn read_bounded_file_utf8(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<String, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("read {label} '{}': {e}", path.display()))?;
    read_bounded_utf8(file, max_bytes, label)
}

pub(crate) fn read_bounded_stdin_utf8(max_bytes: usize, label: &str) -> Result<String, String> {
    read_bounded_utf8(std::io::stdin().lock(), max_bytes, label)
}

fn d1_sql_input_inner(args: &[String], allow_command_alias: bool) -> Result<String, String> {
    let sql_flag = arg(args, "--sql");
    let command = if allow_command_alias {
        arg(args, "--command")
    } else {
        None
    };
    let file = arg(args, "--file");
    if sql_flag.is_some() && command.is_some() {
        return Err("use either --sql or --command, not both".into());
    }
    let inline = sql_flag.or(command);
    let sql = match (inline, file) {
        (Some(_), Some(_)) if allow_command_alias => {
            return Err("use either --sql/--command or --file, not both".into())
        }
        (Some(_), Some(_)) => return Err("use either --sql or --file, not both".into()),
        (Some(sql), None) => sql.to_string(),
        (None, Some("-")) | (None, None) => {
            read_bounded_stdin_utf8(PLANE_JSON_BODY_MAX_BYTES, "d1 sql from stdin")?
        }
        (None, Some(path)) => {
            read_bounded_file_utf8(Path::new(path), PLANE_JSON_BODY_MAX_BYTES, "d1 sql file")?
        }
    };
    if sql.is_empty() || utf16_units(&sql) > 100 * 1024 {
        return Err("d1 sql must be 1 to 102400 UTF-16 code units".into());
    }
    Ok(sql)
}

pub(crate) fn d1_sql_input(args: &[String]) -> Result<String, String> {
    d1_sql_input_inner(args, true)
}

pub(crate) fn analytics_sql_input(args: &[String]) -> Result<String, String> {
    d1_sql_input_inner(args, false)
}

fn validate_d1_param_value(value: &serde_json::Value, index: usize) -> Result<(), String> {
    match value {
        serde_json::Value::Null | serde_json::Value::Number(_) | serde_json::Value::String(_) => {
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for (byte_index, item) in items.iter().enumerate() {
                let valid = item
                    .as_u64()
                    .is_some_and(|byte| byte <= u8::MAX as u64);
                if !valid {
                    return Err(format!(
                        "--params[{index}][{byte_index}] must be an integer byte 0-255 (D1 array parameters are blobs)"
                    ));
                }
            }
            Ok(())
        }
        _ => Err(format!(
            "--params[{index}] must be null, a number, a string, or a byte array; booleans and objects are not D1 parameters"
        )),
    }
}

pub(crate) fn d1_params_payload(args: &[String]) -> Result<Option<serde_json::Value>, String> {
    let Some(raw) = arg(args, "--params") else {
        return Ok(None);
    };
    let params: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("--params must be a JSON array: {e}"))?;
    let values = params.as_array().ok_or("--params must be a JSON array")?;
    if values.len() > 100 {
        return Err("--params accepts at most 100 values".into());
    }
    for (index, value) in values.iter().enumerate() {
        validate_d1_param_value(value, index)?;
    }
    Ok(Some(params))
}

pub(crate) fn repeated_flag<'a>(args: &'a [String], flag: &str) -> Result<Vec<&'a str>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        if token == flag {
            let value = args
                .get(i + 1)
                .map(String::as_str)
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| format!("{flag} requires a value"))?;
            out.push(value);
            i += 2;
            continue;
        }
        if let Some(value) = token.strip_prefix(&format!("{flag}=")) {
            if value.is_empty() {
                return Err(format!("{flag} requires a value"));
            }
            out.push(value);
        }
        i += 1;
    }
    Ok(out)
}

fn validate_d1_migration(value: &serde_json::Value) -> Result<(String, String), String> {
    let object = value
        .as_object()
        .ok_or("each d1 migration must be an object with name and sql")?;
    if object.keys().any(|k| k != "name" && k != "sql") {
        return Err("each d1 migration may only contain name and sql".into());
    }
    let name = object
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or("d1 migration name must be a string")?;
    let sql = object
        .get("sql")
        .and_then(|v| v.as_str())
        .ok_or("d1 migration sql must be a string")?;
    if name.is_empty() || name.len() > 200 {
        return Err("d1 migration name must be 1-200 bytes".into());
    }
    if sql.is_empty() || utf16_units(sql) > 262_144 {
        return Err("d1 migration sql must be 1 to 262144 UTF-16 code units".into());
    }
    Ok((name.to_string(), sql.to_string()))
}

fn validate_d1_migrations_inner(
    values: Vec<serde_json::Value>,
    allow_empty: bool,
) -> Result<Vec<serde_json::Value>, String> {
    if (!allow_empty && values.is_empty()) || values.len() > 512 {
        return Err("d1 migrations apply accepts 1-512 migrations".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let (name, sql) = validate_d1_migration(&value)?;
        if !seen.insert(name.clone()) {
            return Err(format!("duplicate d1 migration name '{name}'"));
        }
        out.push(serde_json::json!({"name": name, "sql": sql}));
    }
    Ok(out)
}

fn validate_d1_migrations(
    values: Vec<serde_json::Value>,
) -> Result<Vec<serde_json::Value>, String> {
    validate_d1_migrations_inner(values, false)
}

fn validate_discovered_d1_migrations(
    values: Vec<serde_json::Value>,
) -> Result<Vec<serde_json::Value>, String> {
    validate_d1_migrations_inner(values, true)
}

pub(crate) fn explicit_d1_migrations_input(
    args: &[String],
) -> Result<Option<Vec<serde_json::Value>>, String> {
    let file = arg(args, "--file");
    let entries = repeated_flag(args, "--migration")?;
    if file.is_some() && !entries.is_empty() {
        return Err("use either --file or repeated --migration, not both".into());
    }
    if entries.len() > 512 {
        return Err("d1 migrations apply accepts 1-512 migrations".into());
    }
    if !entries.is_empty() {
        let mut values = Vec::with_capacity(entries.len());
        for spec in entries {
            let (name, path) = spec
                .split_once('=')
                .ok_or("--migration must use <name=path>")?;
            if name.is_empty() || path.is_empty() {
                return Err("--migration must use non-empty <name=path>".into());
            }
            let sql = if path == "-" {
                read_bounded_stdin_utf8(PLANE_JSON_BODY_MAX_BYTES, "d1 migration from stdin")?
            } else {
                read_bounded_file_utf8(
                    Path::new(path),
                    PLANE_JSON_BODY_MAX_BYTES,
                    "d1 migration file",
                )?
            };
            values.push(serde_json::json!({"name": name, "sql": sql}));
        }
        return validate_d1_migrations(values).map(Some);
    }
    let Some(path) = file else {
        return Ok(None);
    };
    let raw = if path == "-" {
        read_bounded_stdin_utf8(PLANE_JSON_BODY_MAX_BYTES, "d1 migrations JSON from stdin")?
    } else {
        read_bounded_file_utf8(
            Path::new(path),
            PLANE_JSON_BODY_MAX_BYTES,
            "d1 migrations file",
        )?
    };
    let parsed: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("d1 migrations input must be a JSON array: {e}"))?;
    let values = parsed
        .as_array()
        .ok_or("d1 migrations input must be a JSON array")?
        .clone();
    validate_d1_migrations(values).map(Some)
}

pub(crate) fn d1_migrations_from_project(
    args: &[String],
    database_ref: &str,
) -> Result<(PathBuf, Vec<serde_json::Value>), String> {
    let cwd = std::env::current_dir().map_err(|e| format!("resolve current directory: {e}"))?;
    let (_config, resolved, _shadowed) =
        crate::load_wrangler_project_config(&cwd, arg(args, "--config"), arg(args, "--env"))
            .map_err(|e| {
                format!("{e}; run inside a worker project or pass --file/--migration explicitly")
            })?;
    let layout = crate::resolve_d1_migrations_config(&cwd, &resolved, database_ref)
        .map_err(|e| e.to_string())?;
    let files = crate::discover_d1_migration_files(&layout).map_err(|e| e.to_string())?;
    let dir = layout.migrations_dir.clone();
    let mut migrations = Vec::with_capacity(files.len());
    for file in files {
        let sql =
            read_bounded_file_utf8(&file.path, PLANE_JSON_BODY_MAX_BYTES, "d1 migration file")?;
        if sql.trim().is_empty() {
            continue;
        }
        migrations.push(serde_json::json!({"name": file.name, "sql": sql}));
    }
    let migrations = validate_discovered_d1_migrations(migrations)?;
    Ok((dir, migrations))
}

pub(crate) async fn d1_database_config_ref(
    pos: &[String],
    pos_index: usize,
    client: &crate::plane::PlaneClient,
    base: &str,
    team: &str,
    database_id: &str,
) -> Result<String, String> {
    if let Some(wanted) = pos.get(pos_index) {
        if !(wanted.len() == 26
            && wanted
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
        {
            return Ok(wanted.clone());
        }
    }
    let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
    let name = list
        .get("databases")
        .and_then(|v| v.as_array())
        .and_then(|databases| {
            databases
                .iter()
                .find(|row| row.get("database_id").and_then(|v| v.as_str()) == Some(database_id))
        })
        .and_then(|row| row.get("name"))
        .and_then(|v| v.as_str());
    Ok(name.unwrap_or(database_id).to_string())
}

pub(crate) fn d1_promote_payload(args: &[String]) -> Result<serde_json::Value, String> {
    let epoch = num_flag::<u64>(args, "--expected-epoch")?;
    let lsn = num_flag::<u64>(args, "--expected-lsn")?;
    if epoch.is_some() != lsn.is_some() {
        return Err("--expected-epoch and --expected-lsn must be supplied together".into());
    }
    let mut payload = serde_json::json!({});
    if let (Some(epoch), Some(lsn)) = (epoch, lsn) {
        if epoch == 0 || lsn == 0 {
            return Err("--expected-epoch and --expected-lsn must be at least 1".into());
        }
        if epoch > 9_007_199_254_740_991 || lsn > 9_007_199_254_740_991 {
            return Err("--expected-epoch and --expected-lsn must be JSON safe integers".into());
        }
        payload["expectedEpoch"] = serde_json::json!(epoch);
        payload["expectedLsn"] = serde_json::json!(lsn);
    }
    if let Some(generation) = arg(args, "--generation") {
        let ok = generation.len() == 44
            && generation.starts_with("gen-")
            && generation.ends_with(".sqlite")
            && generation.as_bytes()[20] == b'-'
            && generation[4..20]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && generation[21..37]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
        if !ok {
            return Err(
                "--generation must be gen-<16 lowercase hex>-<16 lowercase hex>.sqlite".into(),
            );
        }
        payload["generation"] = serde_json::json!(generation);
    }
    if let Some(addr) = arg(args, "--writer-addr") {
        let ok = !addr.is_empty()
            && utf16_units(addr) <= 256
            && !addr.ends_with('/')
            && !addr.chars().any(char::is_whitespace)
            && (addr.starts_with("http://") || addr.starts_with("https://"));
        if !ok {
            return Err(
                "--writer-addr must be an http(s) URL without whitespace or trailing slash".into(),
            );
        }
        payload["writerAddr"] = serde_json::json!(addr);
    }
    if let Some(reason) = arg(args, "--reason") {
        if reason.is_empty() || utf16_units(reason) > 200 {
            return Err("--reason must be 1-200 UTF-16 code units".into());
        }
        payload["reason"] = serde_json::json!(reason);
    }
    Ok(payload)
}

fn d1_timestamp_ms(raw: &str) -> Result<u64, String> {
    let ms = if raw.bytes().all(|b| b.is_ascii_digit()) {
        let seconds = raw
            .parse::<u64>()
            .map_err(|e| format!("--timestamp unix seconds: {e}"))?;
        seconds
            .checked_mul(1000)
            .ok_or("--timestamp is outside the unix-milliseconds range")?
    } else {
        chrono::DateTime::parse_from_rfc3339(raw)
            .map_err(|e| format!("--timestamp must be unix seconds or RFC3339: {e}"))?
            .timestamp_millis()
            .try_into()
            .map_err(|_| "--timestamp must not be before the unix epoch".to_string())?
    };
    if ms == 0 || ms > 9_007_199_254_740_991 {
        return Err(
            "--timestamp must resolve to a positive unix-milliseconds JSON safe integer".into(),
        );
    }
    Ok(ms)
}

pub(crate) fn d1_time_travel_payload(args: &[String]) -> Result<serde_json::Value, String> {
    let at = num_flag::<u64>(args, "--at")?;
    let timestamp = arg(args, "--timestamp");
    let bookmark = arg(args, "--bookmark");
    if usize::from(at.is_some())
        + usize::from(timestamp.is_some())
        + usize::from(bookmark.is_some())
        != 1
    {
        return Err(
            "use exactly one of --at <unix-ms>, --timestamp <unix-s|rfc3339>, or --bookmark <bookmark>"
                .into(),
        );
    }
    let mut payload = serde_json::json!({});
    if let Some(ms) = at {
        if ms == 0 || ms > 9_007_199_254_740_991 {
            return Err("--at must be a positive unix-milliseconds JSON safe integer".into());
        }
        payload["atMs"] = serde_json::json!(ms);
    }
    if let Some(raw) = timestamp {
        payload["atMs"] = serde_json::json!(d1_timestamp_ms(raw)?);
    }
    if let Some(bm) = bookmark {
        if bm.is_empty() || utf16_units(bm) > 512 {
            return Err("--bookmark must be 1-512 UTF-16 code units".into());
        }
        payload["bookmark"] = serde_json::json!(bm);
    }
    if args.iter().any(|a| a == "--dry-run") {
        payload["dryRun"] = serde_json::json!(true);
    }
    Ok(payload)
}

pub(crate) fn validate_d1_action_options(
    args: &[String],
    pos: &[String],
    action: &str,
) -> Result<(), String> {
    let usage = "usage: of d1 query|execute|migrations list|status|apply|create|promote|promotions|stats|info|time-travel|export|import <name|database-id> [args]";
    let allowed: &[&str] = match action {
        "query" | "execute" => &[
            "--database-id",
            "--sql",
            "--command",
            "--file",
            "--params",
            "--wait-ms",
        ],
        "migrations" => match pos.get(1).map(String::as_str).unwrap_or("") {
            "apply" => &[
                "--database-id",
                "--file",
                "--migration",
                "--config",
                "--env",
                "--wait-ms",
            ],
            "list" | "ls" | "status" => &["--database-id"],
            "create" => &["--config", "--env"],
            _ => return Err(usage.into()),
        },
        "promote" => &[
            "--database-id",
            "--expected-epoch",
            "--expected-lsn",
            "--generation",
            "--writer-addr",
            "--reason",
            "--wait-ms",
        ],
        "time-travel" => &[
            "--database-id",
            "--at",
            "--timestamp",
            "--bookmark",
            "--dry-run",
            "--wait-ms",
        ],
        "promotions" | "stats" | "info" => &["--database-id"],
        "export" => &[
            "--database-id",
            "--mode",
            "--table",
            "--output",
            "--wait-ms",
        ],
        "import" => &[
            "--database-id",
            "--file",
            "--wait-ms",
            "--format",
            "--table",
            "--null-value",
            "--null-empty",
        ],
        _ => return Err(usage.into()),
    };
    validate_resource_action_options(args, allowed, usage)
}

pub(crate) fn validate_d1_arity(
    args: &[String],
    pos: &[String],
    action: &str,
) -> Result<(), String> {
    let database_position = usize::from(arg(args, "--database-id").is_none());
    let ok = match action {
        "query" | "execute" => pos.len() == 1 + database_position,
        "promote" | "promotions" | "stats" | "info" | "time-travel" | "export" | "import" => {
            pos.len() == 1 + database_position
        }
        "migrations" => {
            if pos.get(1).is_some_and(|v| v == "create") {
                pos.len() == 4 && arg(args, "--database-id").is_none()
            } else {
                pos.len() == 2 + database_position
                    && pos
                        .get(1)
                        .is_some_and(|v| matches!(v.as_str(), "apply" | "list" | "ls" | "status"))
            }
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("usage: of d1 query|execute|migrations list|status|apply|create|promote|promotions|stats|info|time-travel <name|database-id> [args]".into())
    }
}

pub(crate) fn d1_migration_create(args: &[String], pos: &[String]) -> Result<(), String> {
    let database_ref = pos.get(2).expect("arity checked");
    let message = pos.get(3).expect("arity checked");
    if message.is_empty() || message.len() > 160 || message.chars().any(char::is_control) {
        return Err(
            "migration message must be 1-160 bytes and contain no control characters".into(),
        );
    }
    let migration_name = message.replace(' ', "_");
    if migration_name.contains('/') || migration_name.contains('\\') {
        return Err("migration message must not contain a path separator ('/' or '\\')".into());
    }
    let cwd = std::env::current_dir().map_err(|e| format!("resolve current directory: {e}"))?;
    let (_config, resolved, _shadowed) =
        crate::load_wrangler_project_config(&cwd, arg(args, "--config"), arg(args, "--env"))
            .map_err(|e| format!("{e}; run inside a worker project"))?;
    let layout = crate::resolve_d1_migrations_config_for_create(&cwd, &resolved, database_ref)
        .map_err(|e| e.to_string())?;
    let files = crate::discover_d1_migration_files(&layout).map_err(|e| e.to_string())?;
    let number = crate::next_d1_migration_number(&files);
    let file_name = format!("{number:04}_{migration_name}.sql");
    if file_name.len() > 200 {
        return Err("created migration name would exceed the 200-byte migration limit".into());
    }
    if !crate::d1_migration_create_matches(&layout, &file_name) {
        return Err(format!(
            "created top-level migration '{file_name}' does not match migrations_pattern '{}'; use the ORM's generator or change the pattern to top-level *.sql files",
            layout.pattern
        ));
    }
    std::fs::create_dir_all(&layout.migrations_dir).map_err(|e| {
        format!(
            "create migrations directory '{}': {e}",
            layout.migrations_dir.display()
        )
    })?;
    let path = layout.migrations_dir.join(&file_name);
    let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let header = format!("-- Migration number: {number:04} \t {timestamp}\n");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("create migration file '{}': {e}", path.display()))?;
    use std::io::Write;
    file.write_all(header.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write migration file '{}': {e}", path.display()))?;
    print_json(&serde_json::json!({
        "created": true,
        "migration": {
            "name": file_name,
            "number": number,
            "path": path.display().to_string(),
        },
        "migrationsDir": layout.migrations_dir.display().to_string(),
    }));
    Ok(())
}

/// RFC 3986 unreserved-byte query encoding. Table/column names may be
/// unicode; percent-encoding always operates on their UTF-8 bytes.
pub(crate) fn query_escape(value: &str) -> String {
    let mut out = String::new();
    for b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(*b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Validate CSV-specific `of d1 import` flags. The return is
/// `(table, null_marker)`; `Some("")` is the explicit empty-field-as-NULL
/// mode, while `None` means CSV fields are never reinterpreted as NULL.
pub(crate) fn d1_csv_import_options(
    args: &[String],
) -> Result<Option<(String, Option<String>)>, String> {
    let format = arg(args, "--format").unwrap_or("sql");
    let tables = repeated_flag(args, "--table")?;
    if format != "csv" {
        if format != "sql" {
            return Err("--format must be sql or csv".into());
        }
        if !tables.is_empty()
            || arg(args, "--null-value").is_some()
            || args.iter().any(|a| a == "--null-empty")
        {
            return Err("--table, --null-value and --null-empty require --format csv".into());
        }
        return Ok(None);
    }
    if tables.len() > 1 {
        return Err("--table may be supplied at most once for CSV import".into());
    }
    let table = tables
        .first()
        .copied()
        .ok_or("--format csv requires --table <existing-table>")?;
    if table.is_empty() || utf16_units(table) > 256 || table.contains('\0') {
        return Err("--table must be 1-256 UTF-16 code units and contain no NUL".into());
    }
    let marker_value = arg(args, "--null-value");
    let null_empty = args.iter().any(|a| a == "--null-empty");
    if marker_value.is_some() && null_empty {
        return Err("use either --null-value or --null-empty, not both".into());
    }
    let marker = if null_empty {
        Some(String::new())
    } else {
        marker_value.map(str::to_string)
    };
    if let Some(value) = &marker {
        if utf16_units(value) > 128 {
            return Err("--null-value must be at most 128 UTF-16 code units".into());
        }
    }
    Ok(Some((table.to_string(), marker)))
}

/// Verify the plane's attestation of the raw CSV bytes it consumed. Unlike
/// SQL import, the artifact digest itself covers server-generated SQL, so the
/// client cannot recompute it; inputSha256/inputBytes are the fail-closed
/// transport check for the bytes the client did upload.
pub(crate) fn verify_csv_input_attestation(
    uploaded: &serde_json::Value,
    local_sha256: &str,
    local_bytes: u64,
) -> Result<(), String> {
    let attested_sha = uploaded
        .get("inputSha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let attested_bytes = uploaded
        .get("inputBytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if attested_sha != local_sha256 || attested_bytes != local_bytes {
        return Err(
            "CSV conversion input attestation mismatch: the plane consumed different bytes than were sent; refusing to execute"
                .into(),
        );
    }
    Ok(())
}

// Fail closed when the plane's upload attestation disagrees with the
// digest the client computed locally: the bytes were torn in transit and
// the script must never execute. The op body itself carries only the asset
// id -- sha256/bytes are re-read server-side from the artifact row so a
// client can never attest to bytes it did not upload.
pub(crate) fn verify_import_upload_attestation(
    uploaded: &serde_json::Value,
    local_sha256: &str,
    local_bytes: u64,
) -> Result<(), String> {
    let attested_sha = uploaded
        .get("sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let attested_bytes = uploaded.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    if attested_sha != local_sha256 || attested_bytes != local_bytes {
        return Err(
            "import asset upload attestation mismatch — the plane stored different bytes than were sent; refusing to execute"
                .into(),
        );
    }
    Ok(())
}

// The dispatch decision that routes a d1 action into the data-plane path.
// Kept as a pure function so the regression test can prove export/import
// stay reachable -- when they were missing here the commands silently fell
// through to the management usage error even though cmd_d1_data implemented
// them.
fn d1_data_plane_action(action: &str) -> bool {
    matches!(
        action,
        "query"
            | "execute"
            | "migrations"
            | "promote"
            | "promotions"
            | "stats"
            | "info"
            | "time-travel"
            | "export"
            | "import"
    )
}

pub async fn cmd_d1(args: &[String]) -> Result<(), String> {
    validate_d1_option_syntax(args)?;
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    if d1_data_plane_action(action) {
        return cmd_d1_data(args, &pos).await;
    }
    let management_usage =
        "usage: of d1 list|create <name>|delete <name|database-id> [--wait-ms <n>]";
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 1,
        "create" | "delete" | "rm" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err(management_usage.into());
    }
    let management_allowed: &[&str] = match action {
        "list" | "ls" | "create" => &[],
        "delete" | "rm" => &["--wait-ms"],
        _ => return Err(management_usage.into()),
    };
    validate_resource_action_options(args, management_allowed, management_usage)?;
    let options = d1_option_args(args);
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/d1/databases");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            crate::plane::valid_plane_id("d1 database name", name)?;
            print_json(
                &client
                    .post(&base, serde_json::json!({"teamId": team, "name": name}))
                    .await?,
            );
        }
        "delete" | "rm" => {
            let wanted = pos.get(1).expect("arity checked");
            let list = resource_list(&client, &format!("{base}?teamId={team}")).await?;
            let id = crate::plane::resolve_named_resource(
                &list,
                "databases",
                "database_id",
                "name",
                wanted,
            )?;
            let segment = crate::plane::id_segment(&id)?;
            let submitted = client.delete(&format!("{base}/{segment}")).await?;
            if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
                let wait_ms = cell_op_wait_ms(options)?;
                print_json(&wait_plane_op(&client, &cell, op_id, wait_ms, "d1", "DROP").await?);
            } else {
                print_json(&submitted);
            }
        }
        _ => return Err(management_usage.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::argv;

    #[test]
    fn d1_export_import_stay_on_the_data_plane_dispatch() {
        // Regression: cmd_d1 once fell through to the management usage error
        // for export/import because this list omitted them even though
        // cmd_d1_data implemented both -- the commands were unreachable.
        for action in ["export", "import", "query", "time-travel"] {
            assert!(d1_data_plane_action(action), "{action} must be data-plane");
        }
        for action in ["list", "create", "delete", ""] {
            assert!(
                !d1_data_plane_action(action),
                "{action} must not be data-plane"
            );
        }
    }

    #[test]
    fn d1_import_upload_attestation_is_verified_fail_closed() {
        let good = serde_json::json!({"assetId": "a".repeat(26), "sha256": "ab", "bytes": 3});
        assert!(verify_import_upload_attestation(&good, "ab", 3).is_ok());
        // Torn upload: the plane stored different bytes than were sent.
        let torn = serde_json::json!({"assetId": "a".repeat(26), "sha256": "cd", "bytes": 3});
        assert!(verify_import_upload_attestation(&torn, "ab", 3).is_err());
        let short = serde_json::json!({"assetId": "a".repeat(26), "sha256": "ab", "bytes": 2});
        assert!(verify_import_upload_attestation(&short, "ab", 3).is_err());
        // Missing attestation fields are never a pass.
        let bare = serde_json::json!({"assetId": "a".repeat(26)});
        assert!(verify_import_upload_attestation(&bare, "ab", 3).is_err());
    }

    #[test]
    fn d1_csv_import_options_and_input_attestation_are_fail_closed() {
        let csv = argv(&[
            "import",
            "db",
            "--file",
            "in.csv",
            "--format",
            "csv",
            "--table",
            "users",
            "--null-empty",
        ]);
        assert_eq!(
            d1_csv_import_options(&csv).unwrap(),
            Some(("users".to_string(), Some(String::new())))
        );
        let repeated = argv(&[
            "import", "db", "--file", "x", "--format", "csv", "--table", "a", "--table", "b",
        ]);
        assert!(d1_csv_import_options(&repeated)
            .unwrap_err()
            .contains("at most once"));
        let sql = argv(&["import", "db", "--file", "in.sql"]);
        assert_eq!(d1_csv_import_options(&sql).unwrap(), None);
        for (args, needle) in [
            (
                argv(&["import", "db", "--file", "x", "--format", "csv"]),
                "requires --table",
            ),
            (
                argv(&["import", "db", "--file", "x", "--table", "users"]),
                "require --format csv",
            ),
            (
                argv(&[
                    "import",
                    "db",
                    "--file",
                    "x",
                    "--format",
                    "csv",
                    "--table",
                    "users",
                    "--null-value",
                    "NULL",
                    "--null-empty",
                ]),
                "not both",
            ),
        ] {
            let err = d1_csv_import_options(&args).unwrap_err();
            assert!(err.contains(needle), "{err}");
        }

        let good = serde_json::json!({"inputSha256": "ab", "inputBytes": 3});
        assert!(verify_csv_input_attestation(&good, "ab", 3).is_ok());
        let torn = serde_json::json!({"inputSha256": "cd", "inputBytes": 3});
        assert!(verify_csv_input_attestation(&torn, "ab", 3).is_err());
        let missing = serde_json::json!({"sha256": "ab", "bytes": 3});
        assert!(verify_csv_input_attestation(&missing, "ab", 3).is_err());
        assert_eq!(query_escape("a b/\u{2603}"), "a%20b%2F%E2%98%83");
    }

    #[test]
    fn d1_option_syntax_action_matrix_and_end_of_options_are_strict() {
        let repeated = validate_d1_option_syntax(&argv(&[
            "migrations",
            "apply",
            "db",
            "--migration",
            "001=a.sql",
            "--migration",
            "002=b.sql",
        ]));
        assert!(repeated.is_ok(), "{repeated:?}");
        let duplicate = validate_d1_option_syntax(&argv(&[
            "query",
            "db",
            "--sql",
            "select 1",
            "--sql=select 2",
        ]))
        .unwrap_err();
        assert!(duplicate.contains("duplicate --sql"), "{duplicate}");
        let irrelevant = validate_d1_action_options(
            &argv(&["query", "db", "--sql", "select 1", "--dry-run"]),
            &positional(&argv(&["query", "db", "--sql", "select 1", "--dry-run"])),
            "query",
        )
        .unwrap_err();
        assert!(
            irrelevant.contains("--dry-run is not valid"),
            "{irrelevant}"
        );

        // `--` protects option-looking SQL/text from lookup helpers: neither
        // the syntax validator nor `arg` may scan past the marker.
        let dashed = argv(&["query", "--", "--sql", "select 1"]);
        assert!(validate_d1_option_syntax(&dashed).is_ok());
        assert!(arg(d1_option_args(&dashed), "--sql").is_none());
        assert_eq!(positional(&dashed), vec!["query", "--sql", "select 1"]);
    }

    #[test]
    fn d1_params_validate_wire_supported_shapes() {
        let ok = d1_params_payload(&argv(&[
            "query",
            "db",
            "--params",
            r#"[null,1.5,"x",[0,127,255]]"#,
        ]));
        assert!(ok.is_ok(), "{ok:?}");
        for (raw, needle) in [
            ("[true]", "booleans and objects are not D1 parameters"),
            ("[{}]", "booleans and objects are not D1 parameters"),
            ("[[256]]", "integer byte 0-255"),
            ("[[1.5]]", "integer byte 0-255"),
        ] {
            let err = d1_params_payload(&argv(&["query", "db", "--params", raw])).unwrap_err();
            assert!(err.contains(needle), "{err}");
        }
    }

    #[test]
    fn d1_sizes_follow_plane_units_and_enforce_transport_cap() {
        // zod string.max uses UTF-16 units. Astral SQL may therefore be more
        // UTF-8 bytes than 100 KiB while still being exactly 100k units.
        let astral_sql = "\u{1f600}".repeat(50 * 1024);
        let sql = d1_sql_input(&argv(&["query", "db", "--sql", &astral_sql]));
        assert!(sql.is_ok(), "{sql:?}");
        let too_many_units = "x".repeat(100 * 1024 + 1);
        assert!(d1_sql_input(&argv(&["query", "db", "--sql", &too_many_units])).is_err());

        let oversized = serde_json::json!({
            "migrations": [{"name": "001", "sql": "x".repeat(1024 * 1024)}]
        });
        let err = validate_d1_plane_body("migrations", &oversized).unwrap_err();
        assert!(err.contains("plane JSON body limit"), "{err}");
    }

    #[test]
    fn d1_time_travel_timestamp_accepts_wrangler_spellings() {
        let seconds =
            d1_time_travel_payload(&argv(&["time-travel", "db", "--timestamp", "1700000000"]))
                .unwrap();
        assert_eq!(seconds["atMs"], serde_json::json!(1_700_000_000_000_u64));
        let rfc3339 = d1_time_travel_payload(&argv(&[
            "time-travel",
            "db",
            "--timestamp",
            "2023-11-14T22:13:20Z",
        ]))
        .unwrap();
        assert_eq!(rfc3339["atMs"], serde_json::json!(1_700_000_000_000_u64));
        assert!(d1_time_travel_payload(&argv(&[
            "time-travel",
            "db",
            "--at",
            "1700000000000",
            "--timestamp",
            "1700000000",
        ]))
        .is_err());
        assert!(d1_time_travel_payload(&argv(
            &["time-travel", "db", "--timestamp", "not-a-time",]
        ))
        .is_err());
    }
}
