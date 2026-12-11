//! Control-plane worker version lifecycle commands.

use super::args::positional;
use super::output::print_json;
use super::plane::plane_worker_base;

pub async fn cmd_versions_plane(args: &[String]) -> Result<(), String> {
    let (client, base) = plane_worker_base(args).await?;
    print_json(&client.get(&format!("{base}/versions")).await?);
    Ok(())
}

pub async fn cmd_rollback_plane(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    if pos.len() != 1 {
        return Err(
            "control-plane rollback requires exactly one version_id positional argument".into(),
        );
    }
    let version = &pos[0];
    let (client, base) = plane_worker_base(args).await?;
    let out = client
        .post(
            &format!(
                "{base}/versions/{}/activate",
                crate::plane::id_segment(version)?
            ),
            serde_json::json!({}),
        )
        .await?;
    print_json(&out);
    Ok(())
}
