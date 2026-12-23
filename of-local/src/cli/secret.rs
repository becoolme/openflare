//! `of secret`: worker secrets, locally or on the plane.

use super::args::{arg, positional};
use super::local::{direct, root_of};
use super::output::print_json;
use super::plane::{plane_context, plane_worker_name};
use std::io::Read;

fn plane_secret_key(args: &[String]) -> Result<String, String> {
    let pos = positional(args);
    if pos.len() != 1 {
        return Err("exactly one secret KEY positional argument is required".into());
    }
    let key = &pos[0];
    crate::plane::validate_binding_name(key)?;
    Ok(key.clone())
}

async fn cmd_secret_plane(args: &[String], sub: &str) -> Result<(), String> {
    let worker = plane_worker_name(args)?;
    let (client, cell, team) = plane_context(args).await?;
    let base = format!(
        "/api/v1/cells/{cell}/teams/{team}/workers/{}/secrets",
        crate::plane::id_segment(&worker)?
    );
    match sub {
        "bulk" => return cmd_secret_bulk_plane(args, &client, &base).await,
        "put" => {
            let key = plane_secret_key(args)?;
            // Value on stdin only — never argv (shell history / ps).
            let mut value = String::new();
            std::io::stdin()
                .read_to_string(&mut value)
                .map_err(|e| e.to_string())?;
            let value = value.trim_end_matches(['\n', '\r']).to_string();
            if value.is_empty() {
                return Err("empty secret value on stdin".into());
            }
            let out = client
                .put(
                    &format!("{base}/{}", crate::plane::id_segment(&key)?),
                    serde_json::json!({"value": value}),
                )
                .await?;
            print_json(&out);
        }
        "rm" => {
            let key = plane_secret_key(args)?;
            let out = client
                .delete(&format!("{base}/{}", crate::plane::id_segment(&key)?))
                .await?;
            print_json(&out);
        }
        "ls" => {
            if !positional(args).is_empty() {
                return Err(
                    "of secret ls takes no positional arguments in control-plane mode".into(),
                );
            }
            print_json(&client.get(&base).await?);
        }
        _ => return Err("secret put|rm|ls|bulk".into()),
    }
    Ok(())
}

/// Read bulk input from a positional file path or stdin (`-` or absent),
/// then parse + validate every entry before any write happens. Input is
/// capped at 1 MiB while reading so a huge pipe is rejected rather than
/// truncated mid-secret.
fn parse_secret_bulk_input(
    args: &[String],
) -> Result<Vec<crate::secret_bulk::BulkSecretEntry>, String> {
    let pos = positional(args);
    if pos.len() > 1 {
        return Err("secret bulk takes at most one input file positional".into());
    }
    let file = pos.first().map(String::as_str);
    let text = match file {
        Some(path) if path != "-" => {
            let meta = std::fs::metadata(path).map_err(|e| format!("cannot read '{path}': {e}"))?;
            if meta.len() as usize > crate::secret_bulk::MAX_BULK_INPUT_BYTES {
                return Err("bulk input exceeds 1 MiB".into());
            }
            std::fs::read_to_string(path).map_err(|e| format!("cannot read '{path}': {e}"))?
        }
        _ => {
            let mut bytes: Vec<u8> = Vec::new();
            std::io::Read::by_ref(&mut std::io::stdin().lock())
                .take((crate::secret_bulk::MAX_BULK_INPUT_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            String::from_utf8(bytes).map_err(|_| "bulk input must be valid UTF-8".to_string())?
        }
    };
    crate::secret_bulk::parse_bulk_secrets(&text, arg(args, "--format"), file.filter(|f| *f != "-"))
}

/// `wrangler secret bulk` equivalent for the control plane: read a JSON
/// object (`{"NAME":"value"}`, `null` deletes) or dotenv text (`KEY=VALUE`,
/// no deletion) from a file or stdin, validate every entry BEFORE the first
/// write, then reuse the single-secret endpoints sequentially. The run is
/// not atomic: on the first failure it stops and reports which keys were
/// set, which were deleted, which key failed and which were never attempted;
/// re-running is safe because PUT is an upsert. Secret values are never
/// printed or embedded in error messages.
async fn cmd_secret_bulk_plane(
    args: &[String],
    client: &crate::plane::PlaneClient,
    base: &str,
) -> Result<(), String> {
    let entries = parse_secret_bulk_input(args)?;
    let mut created: Vec<String> = Vec::new();
    let mut deleted: Vec<String> = Vec::new();
    let mut failure: Option<(String, String)> = None;
    for entry in &entries {
        let segment = crate::plane::id_segment(&entry.key)?;
        let result = match &entry.value {
            Some(value) => client
                .put(
                    &format!("{base}/{segment}"),
                    serde_json::json!({"value": value}),
                )
                .await
                .map(|_| ()),
            None => client
                .delete(&format!("{base}/{segment}"))
                .await
                .map(|_| ()),
        };
        match result {
            Ok(()) => {
                if entry.value.is_some() {
                    created.push(entry.key.clone());
                } else {
                    deleted.push(entry.key.clone());
                }
            }
            Err(error) => {
                failure = Some((
                    entry.key.clone(),
                    crate::secret_bulk::scrub_error_text(&error, entry.value.as_deref()),
                ));
                break;
            }
        }
    }
    let attempted = created.len() + deleted.len() + usize::from(failure.is_some());
    let skipped: Vec<String> = entries
        .iter()
        .skip(attempted)
        .map(|entry| entry.key.clone())
        .collect();
    let mut out = serde_json::json!({
        "created": created,
        "deleted": deleted,
        "skipped": skipped,
    });
    if let Some((key, error)) = &failure {
        out["failed"] = serde_json::json!({"key": key, "error": error});
    }
    print_json(&out);
    if failure.is_some() {
        return Err(
            "secret bulk stopped at the first failure; re-running is safe (put is an upsert)"
                .into(),
        );
    }
    Ok(())
}

pub async fn cmd_secret(args: &[String]) -> Result<(), String> {
    let sub = args
        .first()
        .map(String::as_str)
        .ok_or("put|rm|ls required")?;
    let rest = &args[1..];
    if arg(rest, "--root").is_none() {
        return cmd_secret_plane(rest, sub).await;
    }
    let root = root_of(rest)?;
    match sub {
        "put" => {
            let pos = positional(rest);
            let secret_ref = pos.first().ok_or("secret_ref required")?.clone();
            // Value on stdin only — never argv (shell history / ps).
            let mut value = String::new();
            std::io::stdin()
                .read_to_string(&mut value)
                .map_err(|e| e.to_string())?;
            let value = value.trim_end_matches(['\n', '\r']).to_string();
            if value.is_empty() {
                return Err("empty secret value on stdin".into());
            }
            direct(&root, |l| {
                let st = l.status()?;
                l.put_secret(&st.tenant_id, &secret_ref, &value).map(|_| ())
            })?;
            eprintln!("secret stored");
            Ok(())
        }
        "rm" => {
            let pos = positional(rest);
            let secret_ref = pos.first().ok_or("secret_ref required")?.clone();
            direct(&root, |l| {
                let st = l.status()?;
                l.delete_secret(&st.tenant_id, &secret_ref)
            })?;
            println!("removed");
            Ok(())
        }
        "ls" => {
            let v = direct(&root, |l| {
                Ok(serde_json::json!({"secretRefs": l.status()?.secret_refs}))
            })?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            Ok(())
        }
        _ => Err("secret put|rm|ls".into()),
    }
}
