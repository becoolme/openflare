//! `of pg` command implementation.

use std::io::Read;

use super::args::{arg, positional};
use super::output::print_json;
use super::plane::{plane_context, resource_list};

fn valid_pg_endpoint(endpoint: &str) -> Result<(), String> {
    if endpoint.is_empty() || endpoint.len() > 512 || endpoint.bytes().any(|b| b == 0) {
        return Err("PG endpoint must be 1-512 bytes with no NUL".into());
    }
    if endpoint.chars().any(char::is_whitespace) {
        return Err("PG endpoint must not contain whitespace".into());
    }
    let url = reqwest::Url::parse(endpoint).map_err(|e| format!("invalid PG endpoint: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none_or(|h| h.is_empty()) {
        return Err("PG endpoint must be an http(s) URL".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("PG endpoint must not embed credentials; pass the token on stdin".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("PG endpoint must not contain a query or fragment".into());
    }
    Ok(())
}

fn valid_pg_tenant_slug(value: &str) -> Result<(), String> {
    if !value.is_empty()
        && value.len() <= 100
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        Ok(())
    } else {
        Err("PG tenant slug must be 1-100 ASCII alphanumeric/underscore/dash characters".into())
    }
}

fn valid_pg_token(token: &str) -> Result<(), String> {
    if !token.is_empty() && token.encode_utf16().count() <= 4096 {
        Ok(())
    } else {
        Err("PG token must be 1-4096 UTF-16 code units".into())
    }
}

fn read_pg_token() -> Result<String, String> {
    let mut token = String::new();
    std::io::stdin()
        .read_to_string(&mut token)
        .map_err(|e| format!("read PG token from stdin: {e}"))?;
    let token = token.trim_end_matches(['\n', '\r']).to_string();
    valid_pg_token(&token)?;
    Ok(token)
}

async fn pg_resource_id(
    client: &crate::plane::PlaneClient,
    base: &str,
    team: &str,
    wanted: &str,
) -> Result<String, String> {
    let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
    crate::plane::resolve_named_resource(&list, "pgTenants", "pg_id", "name", wanted)
}

pub async fn cmd_pg(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 1,
        "create" | "get" | "update" | "delete" | "rm" | "credential" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of pg list|create <name> --endpoint <http(s)-url> --tenant-slug <slug> [--read-only]|get <name|id>|update <name|id> [--endpoint <url>] [--tenant-slug <slug>] [--read-only|--read-write]|delete <name|id>|credential <name|id> [--profile <name>] (tokens are read from stdin)".into());
    }
    let (client, cell, team) = plane_context(args).await?;
    let base = format!("/api/v1/cells/{cell}/pg");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            crate::plane::valid_plane_id("PG tenant name", name)?;
            let endpoint =
                arg(args, "--endpoint").ok_or("pg create requires --endpoint <http(s)-url>")?;
            valid_pg_endpoint(endpoint)?;
            let tenant_slug =
                arg(args, "--tenant-slug").ok_or("pg create requires --tenant-slug <slug>")?;
            valid_pg_tenant_slug(tenant_slug)?;
            let token = read_pg_token()?;
            print_json(
                &client
                    .post(
                        &base,
                        serde_json::json!({
                            "teamId": team,
                            "name": name,
                            "endpoint": endpoint,
                            "tenantSlug": tenant_slug,
                            "readOnly": args.iter().any(|a| a == "--read-only"),
                            "token": token,
                        }),
                    )
                    .await?,
            );
        }
        "get" => {
            let wanted = pos.get(1).expect("arity checked");
            let id = pg_resource_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(&client.get(&format!("{base}/{segment}")).await?);
        }
        "update" => {
            let wanted = pos.get(1).expect("arity checked");
            let mut body = serde_json::Map::new();
            if let Some(endpoint) = arg(args, "--endpoint") {
                valid_pg_endpoint(endpoint)?;
                body.insert("endpoint".into(), serde_json::json!(endpoint));
            }
            if let Some(tenant_slug) = arg(args, "--tenant-slug") {
                valid_pg_tenant_slug(tenant_slug)?;
                body.insert("tenantSlug".into(), serde_json::json!(tenant_slug));
            }
            let read_only = args.iter().any(|a| a == "--read-only");
            let read_write = args.iter().any(|a| a == "--read-write");
            if read_only && read_write {
                return Err("pg update accepts only one of --read-only or --read-write".into());
            }
            if read_only {
                body.insert("readOnly".into(), serde_json::json!(true));
            }
            if read_write {
                body.insert("readOnly".into(), serde_json::json!(false));
            }
            if body.is_empty() {
                return Err("pg update requires at least one of --endpoint, --tenant-slug, --read-only, or --read-write".into());
            }
            let id = pg_resource_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(
                &client
                    .patch(
                        &format!("{base}/{segment}"),
                        serde_json::Value::Object(body),
                    )
                    .await?,
            );
        }
        "delete" | "rm" => {
            let wanted = pos.get(1).expect("arity checked");
            let id = pg_resource_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(&client.delete(&format!("{base}/{segment}")).await?);
        }
        "credential" => {
            let wanted = pos.get(1).expect("arity checked");
            let token = read_pg_token()?;
            let id = pg_resource_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(
                &client
                    .put(
                        &format!("{base}/{segment}/credential"),
                        serde_json::json!({"token": token}),
                    )
                    .await?,
            );
        }
        _ => unreachable!("pg arity validation rejects unknown actions"),
    }
    Ok(())
}
