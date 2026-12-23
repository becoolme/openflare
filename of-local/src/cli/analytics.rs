//! `of analytics` (alias `ae`): Analytics Engine SQL queries against the plane.

use super::args::positional;
use super::d1::analytics_sql_input;
use super::output::print_json;
use super::plane::{cell_op_wait_ms, plane_context, wait_plane_op};

pub async fn cmd_analytics(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    if pos.len() != 2 || pos[0] != "query" {
        return Err(
            "usage: of analytics query <dataset> --sql <text> | --file <path|-> [--wait-ms <n>]"
                .into(),
        );
    }
    let dataset = &pos[1];
    if dataset.is_empty()
        || dataset.len() > 256
        || !dataset
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("dataset must match [A-Za-z0-9_]{1,256}".into());
    }
    let sql = analytics_sql_input(args)?;
    let wait_ms = cell_op_wait_ms(args)?;
    let (client, cell, team) = plane_context(args).await?;
    let submitted = client
        .post(
            &format!("/api/v1/cells/{cell}/analytics/query"),
            serde_json::json!({"teamId": team, "dataset": dataset, "sql": sql}),
        )
        .await?;
    let op_id = submitted
        .get("opId")
        .and_then(|v| v.as_str())
        .ok_or("plane response has no op id")?;
    let out = wait_plane_op(&client, &cell, op_id, wait_ms, "analytics", "AE_QUERY").await?;
    // The op result carries rows as a JSON string (`rows_json`) because the
    // cell→plane channel is shape-agnostic; users get the decoded form.
    match out
        .get("rows_json")
        .and_then(|v| v.as_str())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
    {
        Some(rows) => print_json(&serde_json::json!({
            "rows": rows,
            "truncated": out.get("truncated").cloned().unwrap_or(serde_json::Value::Bool(false)),
        })),
        None => print_json(&out),
    }
    Ok(())
}
