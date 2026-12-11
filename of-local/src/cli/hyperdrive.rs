//! `of hyperdrive` command implementation.

use std::io::Read;

use super::args::{arg, positional};
use super::output::print_json;
use super::plane::{plane_context, resource_list};

fn valid_plane_hyperdrive_origin(origin: &str) -> Result<(), String> {
    if origin.is_empty() || origin.len() > 512 || origin.bytes().any(|b| b == 0) {
        return Err("hyperdrive origin must be 1-512 bytes with no NUL".into());
    }
    if origin.chars().any(char::is_whitespace) {
        return Err("hyperdrive origin must not contain whitespace".into());
    }
    let url = reqwest::Url::parse(origin).map_err(|e| format!("invalid hyperdrive origin: {e}"))?;
    if !matches!(url.scheme(), "postgres" | "postgresql")
        || url.host_str().is_none_or(|h| h.is_empty())
        || url.path().len() <= 1
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "hyperdrive origin must be postgres://host[:port]/database without query or fragment"
                .into(),
        );
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("hyperdrive origin must not embed credentials; use --user and stdin".into());
    }
    Ok(())
}

fn valid_hyperdrive_credential_part(
    kind: &str,
    value: &str,
    max_units: usize,
) -> Result<(), String> {
    if !value.is_empty() && value.encode_utf16().count() <= max_units {
        Ok(())
    } else {
        Err(format!(
            "hyperdrive credential {kind} must be 1-{max_units} UTF-16 code units"
        ))
    }
}

fn read_hyperdrive_password() -> Result<String, String> {
    let mut password = String::new();
    std::io::stdin()
        .read_to_string(&mut password)
        .map_err(|e| format!("read hyperdrive credential password from stdin: {e}"))?;
    let password = password.trim_end_matches(['\n', '\r']).to_string();
    valid_hyperdrive_credential_part("password", &password, 1024)?;
    Ok(password)
}

async fn hyperdrive_resource_id(
    client: &crate::plane::PlaneClient,
    base: &str,
    team: &str,
    wanted: &str,
) -> Result<String, String> {
    let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
    crate::plane::resolve_named_resource(&list, "hyperdrives", "hyperdrive_id", "name", wanted)
}

pub async fn cmd_hyperdrive(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 1,
        "create" | "get" | "delete" | "rm" | "credential" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of hyperdrive list|create <name> --origin <postgres://host[:port]/db> --user <user> [--no-caching]|get <name|id>|delete <name|id>|credential <name|id> --user <user> [--profile <name>] (passwords are read from stdin)".into());
    }
    let (client, cell, team) = plane_context(args).await?;
    let base = format!("/api/v1/cells/{cell}/hyperdrive");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            crate::plane::valid_plane_id("hyperdrive name", name)?;
            let origin = arg(args, "--origin")
                .ok_or("hyperdrive create requires --origin <postgres://host[:port]/db>")?;
            valid_plane_hyperdrive_origin(origin)?;
            let user = arg(args, "--user")
                .ok_or("hyperdrive create requires --user <user>; password is read from stdin")?;
            valid_hyperdrive_credential_part("user", user, 128)?;
            let password = read_hyperdrive_password()?;
            print_json(
                &client
                    .post(
                        &base,
                        serde_json::json!({
                            "teamId": team,
                            "name": name,
                            "origin": origin,
                            "caching": !args.iter().any(|a| a == "--no-caching"),
                            "credentials": {"user": user, "password": password},
                        }),
                    )
                    .await?,
            );
        }
        "get" => {
            let wanted = pos.get(1).expect("arity checked");
            let id = hyperdrive_resource_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(&client.get(&format!("{base}/{segment}")).await?);
        }
        "delete" | "rm" => {
            let wanted = pos.get(1).expect("arity checked");
            let id = hyperdrive_resource_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(&client.delete(&format!("{base}/{segment}")).await?);
        }
        "credential" => {
            let wanted = pos.get(1).expect("arity checked");
            let user = arg(args, "--user").ok_or("hyperdrive credential requires --user <user>")?;
            valid_hyperdrive_credential_part("user", user, 128)?;
            let password = read_hyperdrive_password()?;
            let id = hyperdrive_resource_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(
                &client
                    .put(
                        &format!("{base}/{segment}/credential"),
                        serde_json::json!({"user": user, "password": password}),
                    )
                    .await?,
            );
        }
        _ => unreachable!("hyperdrive arity validation rejects unknown actions"),
    }
    Ok(())
}
