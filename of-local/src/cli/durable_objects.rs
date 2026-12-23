//! `of durable-objects` command implementation.

use super::args::{arg, positional};
use super::output::print_json;
use super::plane::plane_context;

pub async fn cmd_durable_objects_plane(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" | "transfer" | "rename" | "delete" | "rm" | "export" => pos.len() == 1,
        "stats" | "instances" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of durable-objects list --worker <worker>|transfer --worker <worker> --from-script <worker> --from <class> --to <class>|rename --worker <worker> --from <class> --to <class>|delete --worker <worker> --class <class>|export --worker <worker> --class <class> (--name <objectName>|--id <objectId>) [--output <file>] [--force]|stats <class>|instances <class> [--profile <name>]".into());
    }
    if action == "export" {
        return crate::cli::do_export::cmd_durable_objects_export(args).await;
    }
    let (client, cell, team) = plane_context(args).await?;
    // `stats`/`instances` are cell-scoped observability reads keyed by the
    // class name (the plane endpoints have no worker path segment); the
    // lifecycle actions above are worker-scoped and require --worker.
    if matches!(action, "stats" | "instances") {
        let class = pos.get(1).expect("arity checked");
        valid_plane_do_class_name(class)?;
        let class_segment = crate::plane::id_segment(class)?;
        print_json(
            &client
                .get(&format!(
                    "/api/v1/cells/{cell}/durable-objects/{class_segment}/{action}"
                ))
                .await?,
        );
        return Ok(());
    }
    let worker = arg(args, "--worker").ok_or("of durable-objects requires --worker <name>")?;
    crate::plane::valid_plane_id("worker name", worker)?;
    let worker_segment = crate::plane::id_segment(worker)?;
    let base = format!(
        "/api/v1/cells/{cell}/teams/{team}/workers/{worker_segment}/durable-object-classes"
    );
    match action {
        "list" | "ls" => print_json(&client.get(&base).await?),
        "rename" => {
            let from =
                arg(args, "--from").ok_or("durable-objects rename requires --from <class>")?;
            valid_plane_do_class_name(from)?;
            let to = arg(args, "--to").ok_or("durable-objects rename requires --to <class>")?;
            valid_plane_do_class_name(to)?;
            print_json(
                &client
                    .post(
                        &format!("{base}/migrations"),
                        serde_json::json!({
                            "renamedClasses": [{ "from": from, "to": to }]
                        }),
                    )
                    .await?,
            );
        }
        "delete" | "rm" => {
            let class =
                arg(args, "--class").ok_or("durable-objects delete requires --class <class>")?;
            valid_plane_do_class_name(class)?;
            let class_segment = crate::plane::id_segment(class)?;
            print_json(&client.delete(&format!("{base}/{class_segment}")).await?);
        }
        "transfer" => {
            let from_script = arg(args, "--from-script")
                .ok_or("durable-objects transfer requires --from-script <worker>")?;
            crate::plane::valid_plane_id("from-script worker", from_script)?;
            if from_script == worker {
                return Err(
                    "durable-objects transfer source and destination workers must differ".into(),
                );
            }
            let from =
                arg(args, "--from").ok_or("durable-objects transfer requires --from <class>")?;
            valid_plane_do_class_name(from)?;
            let to = arg(args, "--to").ok_or("durable-objects transfer requires --to <class>")?;
            valid_plane_do_class_name(to)?;
            print_json(
                &client
                    .post(
                        &format!("{base}/migrations"),
                        serde_json::json!({
                            "transferredClasses": [{
                                "from": from,
                                "fromScript": from_script,
                                "to": to,
                            }]
                        }),
                    )
                    .await?,
            );
        }
        _ => unreachable!("durable-objects arity validation rejects unknown actions"),
    }
    Ok(())
}
pub(crate) fn valid_plane_do_class_name(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    let ok = matches!(bytes.next(), Some(b) if b.is_ascii_uppercase())
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "durable object class '{name}' must match [A-Z][A-Za-z0-9_]{{0,63}}"
        ))
    }
}
