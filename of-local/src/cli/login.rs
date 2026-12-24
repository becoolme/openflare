//! `of login`, `of logout`, `of profiles` and `of whoami`.

use super::args::{arg, positional};
use super::browser_login::{browser_login, plane_preflight};
use super::output::{json_mode, print_json};
use super::plane::{
    load_plane_config, plane_config_path, plane_unreachable_message, selected_plane_profile,
    INVALID_CREDENTIAL_HINT,
};
use super::plane_token::{json_ids, read_plane_token};

/// One honest sentence everywhere a credential fails verification: what
/// went wrong plus how an operator mints a replacement key.

/// GET one discovery collection during login. `Ok(None)` means the plane
/// authenticated the credential but refused the listing — a scoped API
/// key without the resource's read scope, or a member credential outside
/// its grants. The caller may still honor an explicit `--cell`/`--team`
/// then, but can neither verify nor enumerate anything.
async fn discovery_ids(
    client: &crate::plane::PlaneClient,
    path: &str,
    list_key: &str,
    id_key: &str,
) -> Result<Option<Vec<String>>, String> {
    let (status, json, raw) = client.get_raw(path).await?;
    match status {
        200 => {
            let data = json.get("data").cloned().unwrap_or(json);
            Ok(Some(json_ids(&data, list_key, id_key)))
        }
        401 => Err(INVALID_CREDENTIAL_HINT.into()),
        403 => Ok(None),
        _ => Err(crate::plane::plane_error_str(status, &json, &raw)),
    }
}

/// Console origin for `of login --browser`: `--console-url`, then
/// `OF_CONSOLE_URL`.
pub(crate) fn login_console_url(args: &[String]) -> Option<String> {
    arg(args, "--console-url")
        .map(str::to_string)
        .or_else(|| std::env::var("OF_CONSOLE_URL").ok())
}

/// Plane API target for `of login`: an explicit `--url`/`--site`, then
/// `OF_PLANE_URL`, then (browser login only) the console origin, then the
/// local all-in-one. Explicit targets always win so a console hosted apart
/// from its plane API still works.
fn resolve_login_plane_url(
    url_flag: Option<&str>,
    env_plane: Option<String>,
    browser_console: Option<&str>,
) -> String {
    url_flag
        .map(str::to_string)
        .or(env_plane)
        .or_else(|| browser_console.map(str::to_string))
        .unwrap_or_else(|| crate::plane::LOCAL_ALL_IN_ONE_PLANE_URL.to_string())
}

pub async fn cmd_login(args: &[String]) -> Result<(), String> {
    if !positional(args).is_empty() {
        return Err("of login takes no positional arguments".into());
    }
    let profile_name = arg(args, "--profile").unwrap_or("default");
    crate::plane::validate_profile_name(profile_name)?;
    // `--site` is the target-site alias for `--url`; both naming the same
    // target is fine, a disagreement is a hard error.
    let url_flag = match (arg(args, "--url"), arg(args, "--site")) {
        (Some(u), Some(s)) if u != s => {
            return Err("--url and --site disagree; pass one target".into());
        }
        (Some(u), _) => Some(u),
        (None, s) => s,
    };
    let browser = args.iter().any(|a| a == "--browser");
    // Browser login: the console and the plane API usually share one
    // origin, so a console URL with no explicit plane target means "sign
    // in to that site", not the local all-in-one.
    let console = if browser {
        login_console_url(args)
            .map(|raw| crate::plane::validate_plane_url(&raw))
            .transpose()?
    } else {
        None
    };
    let url_source = if url_flag.is_some() {
        "--url"
    } else if std::env::var("OF_PLANE_URL").is_ok() {
        "OF_PLANE_URL"
    } else if console.is_some() {
        "console origin"
    } else {
        "default"
    };
    let raw_url = resolve_login_plane_url(
        url_flag,
        std::env::var("OF_PLANE_URL").ok(),
        console.as_deref(),
    );
    let url = crate::plane::validate_plane_url(&raw_url)?;
    let config_path = plane_config_path()?;
    if browser {
        // The browser exchange mints a real API key before the profile is
        // written. Reject an insecure credential store before registration
        // or the browser prompt, so approval is never spent on a login that
        // cannot be saved locally.
        crate::plane::prepare_config_store(&config_path)?;
    }
    let token = if browser {
        eprintln!("Plane API: {url} (from {url_source})");
        // Fail fast on a wrong --url before the user approves anything;
        // approval mints a 90-day key that would otherwise be wasted.
        plane_preflight(&url).await?;
        browser_login(args, &url).await?
    } else {
        read_plane_token(args)?
    };
    let mut profile = crate::plane::PlaneProfile {
        url,
        token,
        cell_id: None,
        team_id: None,
    };
    let client = crate::plane::PlaneClient::new(&profile)?;
    // Verify before writing anything: a rejected credential must never
    // land in the config file. The identity probe is the one surface
    // every credential kind passes authentication on — scoped keys cannot
    // list cells, so discovery alone cannot tell a valid narrow key from
    // a garbage token. A 403 there still proves authentication; only the
    // 401 verdict and planes too old for introspection need discovery to
    // carry the proof.
    let probe = crate::plane::probe_identity(&client)
        .await
        .map_err(|e| plane_unreachable_message(&profile.url, e))?;
    if probe == crate::plane::IdentityOutcome::Invalid {
        return Err(INVALID_CREDENTIAL_HINT.into());
    }
    let cell_ids = discovery_ids(&client, "/api/v1/cells", "cells", "cellId").await?;
    let requested_cell = arg(args, "--cell");
    let cell = if let Some(cell) = requested_cell {
        match &cell_ids {
            Some(ids) if !ids.iter().any(|id| id == cell) => {
                return Err(format!("cell '{cell}' does not exist on the target plane"));
            }
            None => eprintln!(
                "of: warning: the credential may not list cells (missing scope 'cells:read'); trusting unverified --cell '{cell}'"
            ),
            _ => {}
        }
        cell.to_string()
    } else if cell_ids.as_ref().is_some_and(|ids| ids.len() == 1) {
        cell_ids.as_ref().unwrap()[0].clone()
    } else {
        let msg = match &cell_ids {
            Some(ids) => format!("target plane has {} cells; pass --cell <id>", ids.len()),
            None => "the credential may not list cells (missing scope 'cells:read'); \
                      pass --cell <id> explicitly or use a key with broader scope"
                .into(),
        };
        if browser {
            // The browser flow already minted a key. Keep it: save the
            // profile without a cell so the approval is not thrown away.
            let _lock = crate::plane::lock_config(&config_path)?;
            let mut cfg = crate::plane::load_config(&config_path)?;
            crate::plane::upsert_profile(&mut cfg, profile_name, profile.clone())?;
            cfg.current_profile = Some(profile_name.to_string());
            crate::plane::save_config(&config_path, &cfg)?;
            return Err(format!(
                "{msg}. Signed in and saved profile '{profile_name}' without a cell; \
                 create a cell on the plane, then run `of login --browser --cell <id>` again"
            ));
        }
        return Err(msg);
    };
    profile.cell_id = Some(cell.clone());

    let team_ids = discovery_ids(&client, "/api/v1/teams", "teams", "teamId").await?;
    let requested_team = arg(args, "--team");
    let mut created_team = false;
    let team = if let Some(team) = requested_team {
        match &team_ids {
            Some(ids) if !ids.iter().any(|id| id == team) => {
                client
                    .post(
                        "/api/v1/teams",
                        serde_json::json!({"teamId": team, "name": team}),
                    )
                    .await
                    .map_err(|e| format!("create team '{team}': {e}"))?;
                created_team = true;
            }
            None => eprintln!(
                "of: warning: the credential may not list teams (missing scope 'teams:read'); trusting unverified --team '{team}'"
            ),
            _ => {}
        }
        team.to_string()
    } else if team_ids.as_ref().is_some_and(|ids| ids.len() == 1) {
        team_ids.as_ref().unwrap()[0].clone()
    } else if team_ids.as_ref().is_some_and(|ids| ids.is_empty()) {
        client
            .post(
                "/api/v1/teams",
                serde_json::json!({"teamId": "local", "name": "Local"}),
            )
            .await
            .map_err(|e| format!("create team 'local': {e}"))?;
        created_team = true;
        "local".to_string()
    } else if team_ids.is_none() {
        return Err(
            "the credential may not list teams (missing scope 'teams:read'); \
             pass --team <id> explicitly or use a key with broader scope"
                .into(),
        );
    } else {
        return Err(format!(
            "target plane has {} teams; pass --team <id>",
            team_ids.as_ref().map(Vec::len).unwrap_or(0)
        ));
    };
    profile.team_id = Some(team.clone());

    let _lock = crate::plane::lock_config(&config_path)?;
    let mut cfg = crate::plane::load_config(&config_path)?;
    crate::plane::upsert_profile(&mut cfg, profile_name, profile.clone())?;
    cfg.current_profile = Some(profile_name.to_string());
    crate::plane::save_config(&config_path, &cfg)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": profile_name,
            "url": profile.url,
            "cellId": cell,
            "teamId": team,
            "createdTeam": created_team,
            "identity": match &probe {
                crate::plane::IdentityOutcome::Identity(report) => Some(report.login.clone()),
                _ => None,
            },
            "credentialShape": crate::plane::credential_shape(&profile.token).as_str(),
            "config": config_path,
        }))
        .unwrap_or_default()
    );
    Ok(())
}

pub fn cmd_logout(args: &[String]) -> Result<(), String> {
    let cfg_path = plane_config_path()?;
    let _lock = crate::plane::lock_config(&cfg_path)?;
    let mut cfg = load_plane_config()?;
    let (name, _) = crate::plane::resolve_profile(&cfg, arg(args, "--profile"))?;
    if !crate::plane::remove_profile(&mut cfg, &name)? {
        return Err(format!("profile '{name}' does not exist"));
    }
    crate::plane::save_config(&cfg_path, &cfg)?;
    println!("logged out profile '{name}'");
    Ok(())
}

pub fn cmd_profiles(args: &[String]) -> Result<(), String> {
    if !positional(args).is_empty() {
        return Err("of profiles takes no positional arguments".into());
    }
    let cfg = load_plane_config()?;
    if json_mode(args) {
        let profiles: Vec<serde_json::Value> = cfg
            .profiles
            .iter()
            .map(|(name, profile)| {
                serde_json::json!({
                    "name": name,
                    "url": profile.url,
                    "cellId": profile.cell_id,
                    "teamId": profile.team_id,
                    "current": cfg.current_profile.as_deref() == Some(name),
                })
            })
            .collect();
        print_json(&serde_json::json!({
            "currentProfile": cfg.current_profile,
            "profiles": profiles,
        }));
        return Ok(());
    }
    if cfg.profiles.is_empty() {
        println!("no profiles configured; {}", crate::plane::sign_in_hint());
        return Ok(());
    }
    for (name, profile) in &cfg.profiles {
        let cur = if cfg.current_profile.as_deref() == Some(name) {
            "*"
        } else {
            " "
        };
        println!(
            "{cur} {name}\t{}\tcell={}\tteam={}",
            profile.url,
            profile.cell_id.as_deref().unwrap_or("-"),
            profile.team_id.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

/// `of whoami` verifies the profile's credential against the plane and
/// reports what it can prove — never more. Planes with key introspection
/// answer scoped API keys with the key's own label, scopes and expiry;
/// older planes authenticate the key and then refuse introspection (403),
/// which still proves validity but renders no key metadata. Planes
/// without the endpoint fall back to the cells listing as the validity
/// witness. A rejected credential exits non-zero.
pub async fn cmd_whoami(args: &[String]) -> Result<(), String> {
    use crate::plane::{probe_identity, IdentityOutcome};
    let (name, profile) = selected_plane_profile(args)?;
    let client = crate::plane::PlaneClient::new(&profile)?;
    let probe = probe_identity(&client)
        .await
        .map_err(|e| plane_unreachable_message(&profile.url, e))?;
    // Best-effort context: scoped keys and member credentials are
    // authenticated long before authorization decides whether they may
    // enumerate infrastructure, so a refused listing is information,
    // not a failure.
    let (cells_status, cells_json, _) = client
        .get_raw("/api/v1/cells")
        .await
        .map_err(|e| plane_unreachable_message(&profile.url, e))?;
    let valid = match &probe {
        IdentityOutcome::Identity(_) | IdentityOutcome::ScopeDenied => Some(true),
        IdentityOutcome::Invalid => Some(false),
        IdentityOutcome::Unavailable => match cells_status {
            200 => Some(true),
            401 => Some(false),
            _ => None,
        },
    };
    let identity = match &probe {
        IdentityOutcome::Identity(report) => Some(report.login.clone()),
        _ => None,
    };
    // The plane's own credential-kind verdict wins when it is offered;
    // the login-based heuristic is the fallback for planes that predate
    // authType.
    let kind = crate::plane::credential_kind(&probe, &profile.token);
    let introspection = match &probe {
        IdentityOutcome::Identity(_) => Some("full"),
        IdentityOutcome::ScopeDenied => Some("denied"),
        IdentityOutcome::Unavailable => Some("unavailable"),
        IdentityOutcome::Invalid => None,
    };
    // Key metadata is rendered exactly as the plane reported it; the only
    // derived field is the relative expiry rendering, computed — never
    // guessed — from the absolute timestamp the plane sent.
    let key = match &probe {
        IdentityOutcome::Identity(report) => report.key.as_ref().map(|k| {
            serde_json::json!({
                "id": k.id,
                "label": k.label,
                "scopes": k.scopes,
                "createdAt": k.created_at,
                "expiresAt": k.expires_at,
                "expiresIn": k
                    .expires_at
                    .as_deref()
                    .and_then(|e| crate::plane::render_relative_expiry(e, chrono::Utc::now())),
                "lastUsedAt": k.last_used_at,
            })
        }),
        _ => None,
    };
    let cells = if cells_status == 200 {
        let data = cells_json.get("data").cloned().unwrap_or(cells_json);
        Some(json_ids(&data, "cells", "cellId"))
    } else {
        None
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": name,
            "url": profile.url,
            "cellId": profile.cell_id,
            "teamId": profile.team_id,
            "credential": {
                "kind": kind,
                "valid": valid,
                "identity": identity,
                "introspection": introspection,
                "key": key,
            },
            "cells": cells,
        }))
        .unwrap_or_default()
    );
    match valid {
        Some(false) => Err(INVALID_CREDENTIAL_HINT.into()),
        None => Err(
            "could not verify the credential: the plane has no introspection endpoint \
             and the cells listing answered neither 200 nor 401"
                .into(),
        ),
        Some(true) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_plane_url_resolution_order() {
        let console = Some("https://dash.example.com");
        // Browser login with only a console URL: plane = console origin.
        assert_eq!(
            resolve_login_plane_url(None, None, console),
            "https://dash.example.com"
        );
        // An explicit --url always wins over the console origin.
        assert_eq!(
            resolve_login_plane_url(Some("https://api.example.com"), None, console),
            "https://api.example.com"
        );
        // So does OF_PLANE_URL.
        assert_eq!(
            resolve_login_plane_url(None, Some("https://env.example.com".into()), console),
            "https://env.example.com"
        );
        assert_eq!(
            resolve_login_plane_url(
                Some("https://api.example.com"),
                Some("https://env.example.com".into()),
                console
            ),
            "https://api.example.com"
        );
        // No console (non-browser login): the local all-in-one default.
        assert_eq!(
            resolve_login_plane_url(None, None, None),
            "http://127.0.0.1:8787"
        );
    }
}
