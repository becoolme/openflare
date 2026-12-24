//! `of serve`, `of dev`, `of delete`, `of tail`, plane logs and `of hostnames`.

use super::args::{arg, positional};
use super::init::mgmt_tcp;
use super::local::{direct, root_of};
use super::output::print_json;
use super::plane::{plane_context, plane_worker_base, plane_worker_name};
use crate::LocalError;
use std::io::Write;
use std::path::{Path, PathBuf};

pub async fn cmd_serve(args: &[String]) -> Result<(), String> {
    let root = root_of(args)?;
    let opts = crate::serve::ServeOptions {
        mgmt_tcp: mgmt_tcp(args)?,
        supervise: args.iter().any(|a| a == "--supervise"),
        of_host_bin: arg(args, "--of-host-bin").map(PathBuf::from),
        of_provider_bin: arg(args, "--of-provider-bin").map(PathBuf::from),
        of_sql_bin: arg(args, "--of-sql-bin").map(PathBuf::from),
        extra_args: Vec::new(),
        stop: None,
        child_env: Vec::new(),
    };
    crate::serve::run(&root, &opts)
        .await
        .map_err(|e| e.to_string())
}

/// `of dev` — one-command local development: init `.of/`, supervise
/// host/provider/sql, deploy, watch, redeploy. See `of_local::dev`.
pub async fn cmd_dev(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let worker_dir = pos
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let test_mode = args.iter().any(|a| a == "--test");
    let state_root = arg(args, "--root").map(PathBuf::from);
    if state_root.is_some() && !test_mode {
        return Err(
            "--root requires --test (interactive `of dev` keeps state in <worker_dir>/.of)".into(),
        );
    }
    // `--var K=V` / `--var=K:V` / `--var K:V`, repeatable.
    let mut vars = std::collections::BTreeMap::new();
    {
        let mut i = 0;
        while i < args.len() {
            let value: Option<String> = if args[i] == "--var" {
                args.get(i + 1).cloned()
            } else {
                args[i].strip_prefix("--var=").map(str::to_string)
            };
            if let Some(v) = value {
                let (k, val) = crate::dev::parse_var_flag(&v).map_err(|e| e.to_string())?;
                vars.insert(k, val);
                if args[i] == "--var" {
                    i += 1;
                }
            }
            i += 1;
        }
    }
    let opts = crate::dev::DevOptions {
        worker_dir,
        env_name: arg(args, "--env").map(String::from),
        listen: arg(args, "--listen").map(String::from),
        no_watch: args.iter().any(|a| a == "--no-watch"),
        workerd: arg(args, "--workerd").map(PathBuf::from),
        stub: args.iter().any(|a| a == "--stub"),
        allow_unpinned_workerd: args.iter().any(|a| a == "--allow-unpinned-workerd"),
        of_host_bin: arg(args, "--of-host-bin").map(PathBuf::from),
        of_provider_bin: arg(args, "--of-provider-bin").map(PathBuf::from),
        of_sql_bin: arg(args, "--of-sql-bin").map(PathBuf::from),
        facade_dist: arg(args, "--facade-dist").map(PathBuf::from),
        stop: None,
        // Test mode always streams JSON logs (see dev::start).
        print_logs: test_mode || !args.iter().any(|a| a == "--no-logs"),
        no_color: args.iter().any(|a| a == "--no-color"),
        verbose: args.iter().any(|a| a == "--verbose" || a == "-v"),
        test_mode,
        state_root,
        vars,
    };
    let gitignored = std::fs::read_to_string(opts.worker_dir.join(".gitignore")).is_ok_and(|g| {
        g.lines()
            .any(|l| matches!(l.trim(), ".of" | ".of/" | "/.of" | "/.of/"))
    });
    let session = crate::dev::run(opts).await.map_err(|e| e.to_string())?;
    let s = &session.summary;
    if test_mode {
        // The one machine-readable stdout line; everything after it
        // on stdout is a JSON worker-log record. Human status is on
        // stderr (the dev banner below is skipped entirely).
        println!("{}", crate::dev::ready_line(s));
        let _ = std::io::stdout().flush();
        return session.wait().await.map_err(|e| e.to_string());
    }
    println!("dev server ready in {:.1}s", s.ready_after.as_secs_f64());
    println!("  url:    {}", s.url);
    println!("  worker: {}", s.worker_name);
    if let Some(env) = &s.environment {
        println!("  env:    {env}");
    }
    let verbose = args.iter().any(|a| a == "--verbose" || a == "-v");
    if verbose {
        println!("  runtime: {}", s.runtime);
    }
    if !s.bindings.is_empty() {
        println!("bindings:");
        for line in &s.bindings {
            println!("  {line}");
        }
    }
    if verbose {
        // Internal host control listener (readyz/healthz/log tail).
        println!("control: {}", s.control_base);
    }
    if !gitignored {
        println!("tip: add `.of/` to .gitignore");
    }
    println!("press Ctrl+C to stop");
    session.wait().await.map_err(|e| e.to_string())
}

pub async fn cmd_delete_plane(args: &[String]) -> Result<(), String> {
    if !positional(args).is_empty() {
        return Err("of delete uses --worker <name> and takes no positional arguments".into());
    }
    let (client, base) = plane_worker_base(args).await?;
    print_json(&client.delete(&base).await?);
    Ok(())
}

/// `of tail` - foreground live tail against the control-plane SSE
/// endpoint. Unlike `of logs`, this command is plane-only: local
/// standalone semantics remain on `of logs --root`.
pub async fn cmd_tail(args: &[String]) -> Result<(), String> {
    if arg(args, "--root").is_some() {
        return Err(
            "of tail is a control-plane command; use `of logs --root` for local logs".into(),
        );
    }
    let pos = positional(args);
    if pos.len() != 1 {
        return Err("of tail requires exactly one <worker> positional argument".into());
    }
    let worker = &pos[0];
    crate::plane::valid_plane_id("worker name", worker)?;
    let level = arg(args, "--level").map(String::from);
    if let Some(l) = &level {
        if !matches!(
            l.as_str(),
            "debug" | "info" | "log" | "warn" | "error" | "platform"
        ) {
            return Err("--level must be debug|info|log|warn|error|platform".into());
        }
    }
    let format = crate::plane_tail::TailFormat::parse(arg(args, "--format"))?;
    let status = arg(args, "--status").map(String::from);
    let search = arg(args, "--search").map(String::from);
    let (client, _cell, team) = plane_context(args).await?;
    let worker_id = format!("{team}:{worker}");
    let path = crate::plane_tail::tail_path(
        &worker_id,
        level.as_deref(),
        status.as_deref(),
        search.as_deref(),
    );
    let mut out = std::io::stdout().lock();
    crate::plane_tail::tail_run(&mut out, &client, &path, format).await
}

/// Standalone `of delete --root <dir> --worker <name>`: remove the
/// worker from local state and publish signed tombstones for every
/// DO class key it ever served, so the host sweep purges those
/// storage directories (#438 -- the purge path after a worker
/// rename). Same shape as the plane response (`deleted: true`).
pub fn cmd_delete_local(root: &Path, args: &[String]) -> Result<(), String> {
    if !positional(args).is_empty() {
        return Err("of delete uses --worker <name> and takes no positional arguments".into());
    }
    let worker = arg(args, "--worker").ok_or("--worker required")?;
    let revision = direct(root, |l| l.delete_worker(worker))?;
    print_json(&serde_json::json!({
        "deleted": true,
        "worker": worker,
        "revision": revision,
    }));
    Ok(())
}

pub(crate) async fn cmd_logs_plane(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--follow") {
        return Err("control-plane logs do not support --follow yet; the plane currently exposes bounded snapshots".into());
    }
    if arg(args, "--since").is_some() || arg(args, "--level").is_some() {
        return Err("control-plane logs do not support --since/--level filters yet".into());
    }
    if !positional(args).is_empty() {
        return Err("control-plane logs use --worker <name> and take no positional worker".into());
    }
    let worker = plane_worker_name(args)?;
    let (client, cell, team) = plane_context(args).await?;
    let limit = match arg(args, "--limit") {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|e| format!("--limit: {e}"))?
            .clamp(1, 1000),
        None => 100,
    };
    let out = client
        .get(&format!(
            "/api/v1/cells/{cell}/logs?workerId={team}%3A{worker}&limit={limit}"
        ))
        .await?;
    if args.iter().any(|a| a == "--json") {
        // Explicit machine-readable opt-in: today's pretty-printed
        // snapshot, unchanged. This matches the local-mode `--json`
        // flag semantics (`of logs --root`).
        print_json(&out);
        return Ok(());
    }
    // Default: compact one-line-per-record human rows, mirroring
    // `of tail` pretty output. An unrecognized response shape keeps
    // the JSON document rather than dropping fields into a guess.
    match crate::logtail::format_plane_logs(&out) {
        Some(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
        }
        None => print_json(&out),
    }
    Ok(())
}

async fn cmd_hostnames_plane(args: &[String], sub: &str) -> Result<(), String> {
    let (client, base) = plane_worker_base(args).await?;
    let pos = positional(args);
    match sub {
        "ls" => {
            if !pos.is_empty() {
                return Err("control-plane hostnames ls takes no positional arguments".into());
            }
            let detail = client.get(&base).await?;
            print_json(&serde_json::json!({
                "hostnames": detail.get("hostnames").cloned().unwrap_or_else(|| serde_json::json!([]))
            }));
        }
        "add" | "rm" => {
            if pos.len() != 1 {
                return Err("control-plane hostnames add|rm requires exactly one hostname".into());
            }
            let hostname = &pos[0];
            crate::plane::validate_hostname_input(hostname)?;
            let segment = crate::plane::id_segment(hostname)?;
            let out = if sub == "add" {
                client
                    .post(
                        &format!("{base}/hostnames"),
                        serde_json::json!({"hostname": hostname}),
                    )
                    .await?
            } else {
                client
                    .delete(&format!("{base}/hostnames/{segment}"))
                    .await?
            };
            print_json(&out);
        }
        _ => return Err("hostnames add|rm|ls".into()),
    }
    Ok(())
}

pub async fn cmd_hostnames(args: &[String]) -> Result<(), String> {
    let sub = args
        .first()
        .map(String::as_str)
        .ok_or("add|rm|ls required")?;
    if arg(&args[1..], "--root").is_none() {
        return cmd_hostnames_plane(&args[1..], sub).await;
    }
    let root = root_of(&args[1..])?;
    let pos = positional(&args[1..]);
    let worker = pos.first().ok_or("worker required")?.clone();
    match sub {
        "add" | "rm" => {
            let host = pos.get(1).ok_or("hostname required")?.clone();
            let add = sub == "add";
            let rev = direct(&root, |l| {
                if add {
                    l.set_hostname(&worker, &host)
                } else {
                    l.remove_hostname(&worker, &host)
                }
            })?;
            println!("{rev}");
            Ok(())
        }
        "ls" => {
            let v = direct(&root, |l| {
                let st = l.status()?;
                let w = st
                    .workers
                    .into_iter()
                    .find(|w| w.name == worker || w.worker_id == worker)
                    .ok_or(LocalError::NotFound("worker"))?;
                Ok(serde_json::json!({"hostnames": w.hostnames}))
            })?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            Ok(())
        }
        _ => Err("hostnames add|rm|ls".into()),
    }
}
