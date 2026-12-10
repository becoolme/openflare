//! Shared control-plane profile resolution for CLI command modules.

use std::path::PathBuf;

use super::args::arg;

pub fn plane_config_path() -> Result<PathBuf, String> {
    crate::plane::config_path()
}

pub fn load_plane_config() -> Result<crate::plane::PlaneConfig, String> {
    crate::plane::load_config(&plane_config_path()?)
}

pub fn selected_plane_profile(
    args: &[String],
) -> Result<(String, crate::plane::PlaneProfile), String> {
    let cfg = load_plane_config()?;
    let (name, profile) = crate::plane::resolve_profile(&cfg, arg(args, "--profile"))?;
    Ok((name, profile.clone()))
}

pub async fn plane_context(
    args: &[String],
) -> Result<(crate::plane::PlaneClient, String, String), String> {
    let (_, profile) = selected_plane_profile(args)?;
    let cell = profile
        .cell_id
        .clone()
        .ok_or("selected profile has no cellId; run `of login` again")?;
    let team = profile
        .team_id
        .clone()
        .ok_or("selected profile has no teamId; run `of login` again")?;
    crate::plane::valid_plane_id("cell id", &cell)?;
    crate::plane::valid_plane_id("team id", &team)?;
    let client = crate::plane::PlaneClient::new(&profile)?;
    Ok((client, cell, team))
}

pub async fn resource_list(
    client: &crate::plane::PlaneClient,
    path: &str,
) -> Result<serde_json::Value, String> {
    client.get(path).await
}
