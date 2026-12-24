//! `of d1` data-plane actions (execute, export, import, migrations, time travel).

use super::args::arg;
use super::d1::{
    d1_csv_import_options, d1_database_config_ref, d1_database_id, d1_migration_create,
    d1_migrations_from_project, d1_option_args, d1_params_payload, d1_promote_payload,
    d1_scoped_op, d1_sql_input, d1_time_travel_payload, explicit_d1_migrations_input, query_escape,
    repeated_flag, validate_d1_action_options, validate_d1_arity, validate_d1_plane_body,
    verify_csv_input_attestation, verify_import_upload_attestation,
};
use super::output::print_json;
use super::plane::{cell_op_wait_ms, plane_context, wait_plane_op};
use std::path::Path;

pub(crate) async fn cmd_d1_data(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.first().map(String::as_str).unwrap_or("");
    let options = d1_option_args(args);
    validate_d1_arity(options, pos, action)?;
    validate_d1_action_options(options, pos, action)?;
    if action == "migrations" && pos.get(1).is_some_and(|v| v == "create") {
        return d1_migration_create(options, pos);
    }
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/d1/databases");
    let db_pos = if action == "migrations" { 2 } else { 1 };
    let database_id = d1_database_id(options, pos, db_pos, &client, &base, &team).await?;
    let db_seg = crate::plane::id_segment(&database_id)?;
    match action {
        "query" | "execute" => {
            let sql = d1_sql_input(options)?;
            let mut body = serde_json::json!({"sql": sql});
            if let Some(params) = d1_params_payload(options)? {
                body["params"] = params;
            }
            let wait_ms = cell_op_wait_ms(options)?;
            let result = d1_scoped_op(
                &client,
                &cell,
                &database_id,
                "query",
                body,
                wait_ms,
                "EXECUTE",
            )
            .await?;
            if result.get("success") == Some(&serde_json::json!(false)) {
                let detail = result
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("D1 query failed");
                let code = result.get("code").and_then(|v| v.as_str());
                return Err(match code {
                    Some(code) => format!("d1 EXECUTE failed ({code}): {detail}"),
                    None => format!("d1 EXECUTE failed: {detail}"),
                });
            }
            print_json(&result);
        }
        "migrations" => {
            let subaction = pos.get(1).map(String::as_str).unwrap_or("");
            if matches!(subaction, "list" | "ls") {
                print_json(&client.get(&format!("{base}/{db_seg}/migrations")).await?);
            } else if subaction == "status" {
                print_json(
                    &client
                        .get(&format!("{base}/{db_seg}/migrations/status"))
                        .await?,
                );
            } else {
                let migrations = match explicit_d1_migrations_input(options)? {
                    Some(migrations) => migrations,
                    None => {
                        let database_ref = d1_database_config_ref(
                            pos,
                            db_pos,
                            &client,
                            &base,
                            &team,
                            &database_id,
                        )
                        .await?;
                        let (dir, migrations) = d1_migrations_from_project(options, &database_ref)?;
                        if migrations.is_empty() {
                            print_json(&serde_json::json!({
                                "status": "NOOP",
                                "reason": "no migrations found",
                                "migrationsDir": dir.display().to_string(),
                            }));
                            return Ok(());
                        }
                        migrations
                    }
                };
                let wait_ms = cell_op_wait_ms(options)?;
                let submit_body = serde_json::json!({"migrations": migrations});
                validate_d1_plane_body("migrations", &submit_body)?;
                // The plane deduplicates an identical in-flight migration set
                // on the database row and filters already-ledgered names, so a
                // transport retry cannot apply the same migration twice.
                let submitted = client
                    .post_idempotent(&format!("{base}/{db_seg}/migrations"), submit_body)
                    .await?;
                if submitted.get("status").and_then(|v| v.as_str()) == Some("NOOP") {
                    print_json(&submitted);
                    return Ok(());
                }
                let op_id = submitted
                    .get("opId")
                    .or_else(|| submitted.get("id"))
                    .and_then(|v| v.as_str())
                    .ok_or("plane response has no op id")?;
                let mut result =
                    wait_plane_op(&client, &cell, op_id, wait_ms, "d1", "MIGRATIONS_APPLY").await?;
                if let (Some(object), Some(already)) = (
                    result.as_object_mut(),
                    submitted.get("alreadyApplied").and_then(|v| v.as_array()),
                ) {
                    if !already.is_empty() {
                        object.insert(
                            "alreadyApplied".into(),
                            serde_json::Value::Array(already.clone()),
                        );
                    }
                }
                print_json(&result);
            }
        }
        "promote" => {
            let body = d1_promote_payload(options)?;
            let wait_ms = cell_op_wait_ms(options)?;
            print_json(
                &d1_scoped_op(
                    &client,
                    &cell,
                    &database_id,
                    "promote",
                    body,
                    wait_ms,
                    "PROMOTE",
                )
                .await?,
            );
        }
        "time-travel" => {
            let body = d1_time_travel_payload(options)?;
            let wait_ms = cell_op_wait_ms(options)?;
            print_json(
                &d1_scoped_op(
                    &client,
                    &cell,
                    &database_id,
                    "time-travel",
                    body,
                    wait_ms,
                    "TIME_TRAVEL",
                )
                .await?,
            );
        }
        "promotions" => {
            print_json(&client.get(&format!("{base}/{db_seg}/promotions")).await?);
        }
        "stats" => {
            print_json(&client.get(&format!("{base}/{db_seg}/stats")).await?);
        }
        "info" => {
            let detail = client.get(&format!("{base}/{db_seg}")).await?;
            let stats = client.get(&format!("{base}/{db_seg}/stats")).await?;
            let database = detail.get("database").cloned().unwrap_or(detail);
            print_json(&serde_json::json!({"database": database, "stats": stats}));
        }
        "export" => {
            // M3a: strict flag validation BEFORE the op exists server-side —
            // a typo must never mint an op the user did not mean.
            let mode = match arg(options, "--mode") {
                None => "full",
                Some(m) if matches!(m, "full" | "schema" | "data") => m,
                Some(_) => return Err("--mode must be full, schema, or data".into()),
            };
            let tables: Vec<&str> = repeated_flag(options, "--table")?;
            if tables.len() > 256 {
                return Err("--table may repeat at most 256 times".into());
            }
            for t in &tables {
                if t.is_empty() || t.len() > 256 {
                    return Err("--table names must be 1-256 bytes".into());
                }
            }
            {
                let mut seen = std::collections::HashSet::new();
                if tables.iter().any(|t| !seen.insert(t)) {
                    return Err("duplicate --table values".into());
                }
            }
            let output = arg(options, "--output");
            let mut body = serde_json::json!({"mode": mode});
            if !tables.is_empty() {
                body["tables"] = serde_json::json!(tables);
            }
            let wait_ms = cell_op_wait_ms(options)?;
            let result = d1_scoped_op(
                &client,
                &cell,
                &database_id,
                "export",
                body,
                wait_ms,
                "EXPORT",
            )
            .await?;
            if result.get("success") == Some(&serde_json::json!(false)) {
                let detail = result
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("D1 export failed");
                return Err(format!("d1 EXPORT failed: {detail}"));
            }
            let sha256 = result
                .get("sha256")
                .and_then(|v| v.as_str())
                .ok_or("export result missing sha256")?
                .to_string();
            let bytes_declared = result
                .get("bytes")
                .and_then(|v| v.as_u64())
                .ok_or("export result missing bytes")?;
            let op_id = result
                .get("artifactRef")
                .and_then(|r| r.get("opId"))
                .and_then(|v| v.as_str())
                .ok_or("export result missing artifactRef.opId")?
                .to_string();
            // Mint the short-lived signed download URL, then fetch the
            // artifact and verify the digest BEFORE bytes touch disk/stdout.
            let dl = client
                .post(
                    &format!("{base}/{db_seg}/exports/{op_id}/download-url"),
                    serde_json::json!({}),
                )
                .await?;
            let path = dl
                .get("path")
                .or_else(|| dl.get("url"))
                .and_then(|v| v.as_str())
                .ok_or("download-url response missing path")?;
            let bytes = client.get_signed_bytes(path).await?;
            use sha2::Digest as _;
            let digest = hex::encode(sha2::Sha256::digest(&bytes));
            if digest != sha256 || bytes.len() as u64 != bytes_declared {
                return Err(
                    "export artifact digest mismatch — refusing to write torn bytes".into(),
                );
            }
            match output {
                Some("-") | None => {
                    use std::io::Write as _;
                    let mut out = std::io::stdout().lock();
                    out.write_all(&bytes)
                        .map_err(|e| format!("write export to stdout: {e}"))?;
                }
                Some(path) => {
                    of_securefs::atomic_write(Path::new(path), &bytes, 0o600)
                        .map_err(|e| format!("write export '{path}': {e}"))?;
                    print_json(&serde_json::json!({
                        "status": "DONE",
                        "output": path,
                        "bytes": bytes.len(),
                        "sha256": sha256,
                        "tables": result.get("tables").cloned().unwrap_or(serde_json::json!(0)),
                        "mode": result.get("mode").cloned().unwrap_or(serde_json::json!(mode)),
                    }));
                }
            }
        }
        "import" => {
            let csv_import = d1_csv_import_options(options)?;
            let file = match arg(options, "--file") {
                Some(f) => f,
                None => return Err("of d1 import requires --file <path|->".into()),
            };
            const IMPORT_CAP: usize = 256 * 1024 * 1024;
            let script: Vec<u8> = if file == "-" {
                let mut buf = Vec::new();
                use std::io::Read as _;
                std::io::stdin()
                    .lock()
                    .take((IMPORT_CAP + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("read import sql from stdin: {e}"))?;
                buf
            } else {
                let f = std::fs::File::open(file)
                    .map_err(|e| format!("read import file '{file}': {e}"))?;
                let mut buf = Vec::new();
                use std::io::Read as _;
                f.take((IMPORT_CAP + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("read import file '{file}': {e}"))?;
                buf
            };
            if script.is_empty() {
                return Err(if csv_import.is_some() {
                    "CSV file is empty".into()
                } else {
                    "import script is empty".into()
                });
            }
            if script.len() > IMPORT_CAP {
                return Err(format!(
                    "import input exceeds the {IMPORT_CAP}-byte transfer cap"
                ));
            }
            use sha2::Digest as _;
            let sha256 = hex::encode(sha2::Sha256::digest(&script));
            let (upload_path, content_type) = if let Some((table, null_marker)) = &csv_import {
                let mut path = format!(
                    "{base}/{db_seg}/import-assets/csv?table={}",
                    query_escape(table)
                );
                if let Some(marker) = null_marker {
                    path.push_str("&nullValue=");
                    path.push_str(&query_escape(marker));
                }
                (path, "text/csv; charset=utf-8")
            } else {
                (
                    format!("{base}/{db_seg}/import-assets"),
                    "application/octet-stream",
                )
            };
            // Upload the artifact bytes first: the op payload carries only
            // the digest-checked reference, never the script itself. In CSV
            // mode the plane converts these bytes into the SQL artifact; the
            // execution dispatch below is deliberately the unchanged IMPORT path.
            let uploaded = client
                .post_bytes(&upload_path, &script, content_type)
                .await?;
            let asset_id = uploaded
                .get("assetId")
                .and_then(|v| v.as_str())
                .ok_or("import-assets response missing assetId")?;
            // The op payload carries ONLY the asset id: the plane re-reads
            // sha256/bytes from its own artifact row so a client can never
            // attest to bytes it did not upload. What the client CAN and
            // must do is compare the plane's upload attestation against the
            // digest it computed locally — a mismatch means the bytes were
            // torn in transit and the script must never execute.
            if csv_import.is_some() {
                verify_csv_input_attestation(&uploaded, &sha256, script.len() as u64)?;
            } else {
                verify_import_upload_attestation(&uploaded, &sha256, script.len() as u64)?;
            }
            let body = serde_json::json!({
                "assetId": asset_id,
            });
            let wait_ms = cell_op_wait_ms(options)?;
            let result = d1_scoped_op(
                &client,
                &cell,
                &database_id,
                "import",
                body,
                wait_ms,
                "IMPORT",
            )
            .await?;
            if result.get("success") == Some(&serde_json::json!(false)) {
                let detail = result
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("D1 import failed");
                return Err(format!("d1 IMPORT failed: {detail}"));
            }
            let mut output = result;
            if csv_import.is_some() {
                if let Some(object) = output.as_object_mut() {
                    object.insert(
                        "csvImport".into(),
                        serde_json::json!({
                            "rows": uploaded.get("rows").cloned().unwrap_or(serde_json::json!(0)),
                            "columns": uploaded.get("columns").cloned().unwrap_or(serde_json::json!([])),
                            "inputBytes": uploaded.get("inputBytes").cloned().unwrap_or(serde_json::json!(0)),
                        }),
                    );
                }
            }
            print_json(&output);
        }
        _ => unreachable!("d1 arity validation rejects unknown actions"),
    }
    Ok(())
}
