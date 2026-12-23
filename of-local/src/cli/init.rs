//! `of init` and `of doctor`: workerd detection and the rendered standalone configs.

use super::args::arg;
use super::local::root_of;
use super::plane::plane_config_path;
use crate::{InitParams, OfLocal};
use std::path::{Path, PathBuf};

// Dev-only opt-out for the of-sql fs-persistence durability guard
// (persistence.allowSameDeviceDurability). Passed by the
// `deploy/standalone` dev/CI compose stack; a production deployment
// must never pass it.
const DEV_ALLOW_SAME_DEVICE_DURABILITY: &str = "--dev-allow-same-device-durability";

pub fn cmd_init(args: &[String]) -> Result<(), String> {
    let root = root_of(args)?;
    if args.iter().any(|a| a == DEV_ALLOW_SAME_DEVICE_DURABILITY) {
        eprintln!(
            "WARNING: {DEV_ALLOW_SAME_DEVICE_DURABILITY}: of-sql will allow fs persistence on the \
             same device as dbRoot — DEV/CI ONLY, durability is NOT guaranteed (no disaster recovery)"
        );
    }
    let reconfigure = args.iter().any(|a| a == "--reconfigure");
    let cell = arg(args, "--cell").unwrap_or("local");
    let tenant = arg(args, "--tenant").unwrap_or("local");
    // D6: facade dist defaults to the image-baked copy; --facade-dist
    // overrides for bare-metal installs.
    let facade_dist = arg(args, "--facade-dist").map(PathBuf::from).or_else(|| {
        let baked = PathBuf::from("/usr/share/of/facade");
        baked.join("manifest.json").is_file().then_some(baked)
    });
    // D5: mode derives from the workerd binary identity — `of-stub-
    // workerd --version` prints its marker; anything else is treated
    // as a real workerd. --mode may pin the choice but must AGREE
    // with detection (mismatch fails closed, never silently stub).
    let workerd = arg(args, "--workerd").map(PathBuf::from);
    let detected = detect_workerd_kind(workerd.as_deref());
    let mode = match arg(args, "--mode") {
        Some(m) => {
            if m != "capnp" && m != "stub" {
                return Err("--mode must be capnp|stub".into());
            }
            match (m, detected) {
                ("stub", WorkerdKind::Real) => {
                    return Err("--mode stub but workerd is not of-stub-workerd".into());
                }
                ("capnp", WorkerdKind::Stub) => {
                    return Err("--mode capnp but workerd IS of-stub-workerd".into());
                }
                _ => m.to_string(),
            }
        }
        None => match detected {
            WorkerdKind::Stub => "stub".to_string(),
            _ => "capnp".to_string(),
        },
    };
    // T24/K2: a missing/unrunnable workerd must fail HERE — writing a
    // config that points at a nonexistent binary turns "no runtime"
    // into a fake-successful init (compose WORKERD_SOURCE=none relied
    // on this surfacing). Explicit --workerd → the file must exist AND
    // exec; the mode's default path → must exist.
    let resolved_workerd = workerd.clone().unwrap_or_else(|| {
        PathBuf::from(if mode == "stub" {
            "/usr/local/bin/of-stub-workerd"
        } else {
            "/usr/local/bin/workerd"
        })
    });
    if workerd.is_some() && matches!(detected, WorkerdKind::Unknown) {
        return Err(format!(
            "workerd at {} is missing or not executable — install a real workerd there or pass a valid --workerd",
            resolved_workerd.display()
        ));
    }
    if workerd.is_none() && !resolved_workerd.is_file() {
        return Err(format!(
            "no workerd found at the {} default {} — pass --workerd <path>",
            mode,
            resolved_workerd.display()
        ));
    }
    // D7: already-initialized root → compare the would-be config.
    // Identical → no-op; different → fail with the changed field
    // names (never values/secrets); --reconfigure rewrites config/ only.
    let initialized =
        root.join("keys/trusted.json").is_file() && root.join("state/state.json").is_file();
    if initialized {
        let l = OfLocal::open(&root).map_err(|e| e.to_string())?;
        let key = l.trusted_key().map_err(|e| e.to_string())?;
        let diff = config_diff(&root, &key, &mode, args)?;
        if diff.is_empty() {
            println!("{} already initialized; config unchanged", root.display());
            return Ok(());
        }
        if !reconfigure {
            return Err(format!(
                "already initialized; config differs on: {} — pass --reconfigure to rewrite config/ (keys/state untouched)",
                diff.join(", ")
            ));
        }
        write_configs(&crate::layout::config_dir(&root), &root, &key, &mode, args)?;
        println!(
            "reconfigured {} (changed: {})",
            root.display(),
            diff.join(", ")
        );
        return Ok(());
    }
    let report = OfLocal::init(
        &root,
        &InitParams {
            cell_id: cell.to_string(),
            tenant_id: tenant.to_string(),
            facade_manifest: facade_dist.as_ref().map(|d| d.join("manifest.json")),
            facade_dist_root: facade_dist.clone(),
            max_versions_per_worker: None,
        },
    )
    .map_err(|e| e.to_string())?;
    write_configs(
        &crate::layout::config_dir(&root),
        &root,
        &report.trusted_key,
        &mode,
        args,
    )?;
    let token_path = crate::keys::mgmt_token_path(&root);
    println!(
        "initialized {}\ntrustedKey = {}",
        root.display(),
        serde_json::to_string(&serde_json::json!({
            "keyId": report.trusted_key.key_id,
            "publicKey": report.trusted_key.public_key,
        }))
        .unwrap_or_default()
    );
    println!(
        "mgmt token: {} (0600, required by `of` ops via serve)",
        token_path.display()
    );
    println!(
        "configs: {}/config/of-host.toml, of-provider.toml, of-sql.toml",
        root.display()
    );
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerdKind {
    Stub,
    Real,
    /// Binary absent/unprobeable — treated as real (capnp); a bad
    /// path still fails later at host launch, init records intent.
    Unknown,
}

/// `workerd --version` → identity. of-stub-workerd prints its marker;
/// a real workerd prints `workerd <ver>`; unreadable → Unknown.
fn detect_workerd_kind(workerd: Option<&Path>) -> WorkerdKind {
    let Some(bin) = workerd else {
        // No explicit path: a baked stub is the only stub we can be
        // sure of by name — keep the old default heuristic.
        return WorkerdKind::Unknown;
    };
    match std::process::Command::new(bin).arg("--version").output() {
        Ok(out) => {
            let text: String = String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr);
            if text.contains("of-stub-workerd") {
                WorkerdKind::Stub
            } else {
                WorkerdKind::Real
            }
        }
        Err(_) => WorkerdKind::Unknown,
    }
}

/// Render prospective configs and diff field NAMES that changed vs
/// `root/config/*.toml` — secrets never appear (configs hold none).
/// The prospective configs are rendered in memory: the previous
/// implementation wrote them to a predictable
/// `$TMPDIR/of-cfg-diff-<pid>` directory and read them back, so a
/// local attacker who pre-created (or symlinked) that directory
/// controlled the diff input and the field names printed to the
/// operator terminal (#862). Rendering in memory removes the shared
/// temp directory entirely: there is nothing to squat, symlink or
/// clean up.
fn config_diff(
    root: &Path,
    key: &snapshot_protocol::TrustedKey,
    mode: &str,
    args: &[String],
) -> Result<Vec<String>, String> {
    let rendered = render_configs(root, key, mode, args)?;
    let mut changed = Vec::new();
    // Include of-sql.toml: a dev-only exemption change
    // (--dev-allow-same-device-durability) is a config change too, so
    // an upgraded root gets a clear --reconfigure hint instead of a
    // silent no-op that leaves of-sql refusing to boot.
    for (name, new) in &rendered {
        let old =
            std::fs::read_to_string(crate::layout::config_dir(root).join(name)).unwrap_or_default();
        if new != &old {
            // Report the differing top-level keys (names only). Only
            // bare TOML-key characters are reported: anything else in
            // an on-disk config (control characters, quotes, spaces)
            // must never reach the terminal unsanitized.
            for line in new.lines().chain(old.lines()) {
                if let Some((k, _)) = line.split_once('=') {
                    let k = k.trim();
                    if !k.is_empty()
                        && k.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
                        })
                        && !changed.iter().any(|c| c == k)
                        && field_changed(new, &old, k)
                    {
                        changed.push(k.to_string());
                    }
                }
            }
            if changed.is_empty() {
                changed.push(format!("{name} (whitespace/comments)"));
            } else {
                changed.push(name.to_string());
            }
        }
    }
    Ok(changed)
}

fn field_changed(new: &str, old: &str, key: &str) -> bool {
    let get = |s: &str| {
        s.lines()
            .find(|l| {
                l.split_once('=')
                    .map(|(k, _)| k.trim() == key)
                    .unwrap_or(false)
            })
            .map(str::to_string)
    };
    get(new) != get(old)
}

/// Render the three service configs from the SAME templates as
/// examples/standalone-*.toml (T16) — `include_str!` makes the
/// examples and generated configs a single source of truth;
/// placeholders `__OF_*__` are substituted here. Returns the
/// rendered documents in file order without writing them anywhere;
/// [`write_configs`] persists them and [`config_diff`] compares
/// them in memory. As before, rendering also performs the socket
/// tree preparation the children rely on (`SockTree::resolve` plus
/// the secure socket directories below).
fn render_configs(
    root: &Path,
    key: &snapshot_protocol::TrustedKey,
    mode: &str,
    args: &[String],
) -> Result<Vec<(&'static str, String)>, String> {
    const HOST_T: &str = include_str!("../../../examples/standalone-of-host.toml");
    const PROVIDER_T: &str = include_str!("../../../examples/standalone-of-provider.toml");
    const SQL_T: &str = include_str!("../../../examples/standalone-of-sql.toml");
    // T34e evolved: unix socket paths under this root must fit the
    // AF_UNIX budget. When they cannot, the socket-bearing trees
    // (host workDir, provider listenerDir, mgmt socket, container
    // agent sockets) relocate to a short per-user runtime base —
    // sockets are IPC ephemera, never state. `resolve` validates the
    // base and fails closed if even relocation cannot carry the
    // tenant id.
    let tenant = arg(args, "--tenant").unwrap_or("local");
    let tree = crate::sockroot::SockTree::resolve(root, tenant).map_err(|e| e.to_string())?;
    if let Some(base) = tree.runtime_base() {
        eprintln!(
            "init: root is too deep for AF_UNIX sockets — runtime sockets relocate to {}",
            base.display()
        );
    }
    // The relocated dirs are not part of the root layout init
    // creates, so render-time creation is the only guarantee they
    // exist before the children need them.
    let mut sock_dirs = vec![
        tree.work_dir(root),
        tree.listeners_dir(root),
        tree.mgmt_sock_dir(root),
    ];
    if args.iter().any(|a| a == "--enable-containers") {
        sock_dirs.push(tree.container_agent_sock_dir(root));
    }
    for dir in sock_dirs {
        of_securefs::ensure_secure_dir(&dir).map_err(|e| e.to_string())?;
    }
    if tree.relocated() {
        // The pinned geoip MMDB cache lives in the root (not the
        // runtime base) so system /tmp cleaners cannot force a
        // re-download — pre-create its parent for the downloader.
        let geoip = root.join("cache/geoip");
        of_securefs::ensure_secure_dir(&geoip).map_err(|e| e.to_string())?;
    }
    let root_s = root
        .canonicalize()
        .unwrap_or_else(|_| root.to_path_buf())
        .display()
        .to_string();
    let workerd = arg(args, "--workerd").unwrap_or(if mode == "stub" {
        "/usr/local/bin/of-stub-workerd"
    } else {
        "/usr/local/bin/workerd"
    });
    let listen = arg(args, "--ingress-listen").unwrap_or("127.0.0.1:8080");
    let control = arg(args, "--control-listen").unwrap_or("127.0.0.1:9091");
    // B12: dedicated /metrics ports — loopback by default; compose
    // passes 0.0.0.0 so the optional monitoring profile can scrape
    // (the ports are never published to the host).
    let metrics = arg(args, "--metrics-listen").unwrap_or("127.0.0.1:9494");
    let provider_metrics = arg(args, "--provider-metrics-listen").unwrap_or("127.0.0.1:9493");
    let containers_enabled = args.iter().any(|a| a == "--enable-containers");
    let container_image = arg(args, "--container-egress-interceptor-image");
    let container_render_config = match (containers_enabled, container_image) {
        (true, Some(image)) => {
            if !of_config::valid_digest_image_reference(image) {
                return Err(
                    "--container-egress-interceptor-image must be digest pinned".to_string()
                );
            }
            format!(
                "containerAgentDir = \"{agent_sock}\"\ncontainerAgentDescriptorDir = \"{root}/container-agent/descriptors\"\ncontainerAgentSecretDir = \"{root}/container-agent/secrets\"\ncontainerRegistryCredentialsFile = \"{root}/render-inputs/container-registry-credentials.json\"\ncontainerAgentRegistryCredentialDir = \"{root}/container-agent/registry-credentials\"\ncontainerEgressInterceptorImage = \"{image}\"\n",
                agent_sock = tree.container_agent_sock_dir(root).display(),
                root = root_s,
                image = image,
            )
        }
        (true, None) => {
            return Err(
                "--enable-containers requires --container-egress-interceptor-image".to_string(),
            );
        }
        (false, Some(_)) => {
            return Err(
                "--container-egress-interceptor-image requires --enable-containers".to_string(),
            );
        }
        (false, None) => "# containers disabled; pass --enable-containers to of init\n".to_string(),
    };
    // Sockets are IPC ephemera — when the root is too deep they
    // relocate as one tree; data paths below keep `root_s` either way.
    let workdir_s = tree.work_dir(root).display().to_string();
    let listener_s = tree.listeners_dir(root).display().to_string();
    // The geoip MMDB is a re-downloadable 100MB cache: when workDir
    // relocates into the runtime base its default would follow it
    // into `/tmp` (re-fetched after every cleanup), so pin it back
    // under the root's cache dir explicitly. Un-relocated renders
    // keep the template default — byte-identical to before.
    let geoip_mmdb = match tree.runtime_base() {
        Some(_) => format!("mmdbPath = \"{root_s}/cache/geoip/Merged-IP.mmdb\""),
        None => "# mmdbPath defaults to <workDir>/geoip/Merged-IP.mmdb".to_string(),
    };
    let mut host = HOST_T
        .replace("__OF_CONTAINER_RENDER_CONFIG__", &container_render_config)
        .replace("__OF_WORKDIR__", &workdir_s)
        .replace("__OF_GEOIP_MMDB__", &geoip_mmdb)
        .replace("__OF_ROOT__", &root_s)
        .replace("__WORKERD__", workerd)
        .replace("__OF_LISTEN__", listen)
        .replace("__OF_CONTROL__", control)
        .replace("__OF_METRICS__", metrics)
        .replace("__OF_KEY_ID__", &key.key_id)
        .replace("__OF_PUBKEY__", &key.public_key)
        .replace("__OF_CELL__", arg(args, "--cell").unwrap_or("local"))
        .replace("__OF_TENANT__", arg(args, "--tenant").unwrap_or("local"))
        // T25/L13: the binding-backend address is the provider's
        // per-tenant listener socket — derived through the SAME
        // `of_securefs::socket_path` helper the provider binds with,
        // so host render and provider bind can never disagree.
        .replace("__OF_BACKEND_SOCK__", &{
            let tenant = arg(args, "--tenant").unwrap_or("local");
            of_securefs::socket_path(&tree.listeners_dir(root), tenant)
                .display()
                .to_string()
        });
    if mode == "stub" {
        // StubJson ignores the capnp-only fields; keep the file valid
        // by flipping just the mode (fields remain, unused).
        host = host.replacen("mode = \"capnp\"", "mode = \"stub\"", 1);
    }
    let provider = PROVIDER_T
        .replace("__OF_LISTENERDIR__", &listener_s)
        .replace("__OF_ROOT__", &root_s)
        .replace("__OF_KEY_ID__", &key.key_id)
        .replace("__OF_PUBKEY__", &key.public_key)
        .replace("__OF_CELL__", arg(args, "--cell").unwrap_or("local"))
        .replace("__OF_TENANT__", arg(args, "--tenant").unwrap_or("local"))
        .replace("__OF_PROVIDER_METRICS__", provider_metrics)
        .replace(
            "__OF_SQL_ADDR__",
            arg(args, "--of-sql-addr").unwrap_or("http://of-sql:8090"),
        );
    let sql = SQL_T
        .replace("__OF_ROOT__", &root_s)
        .replace(
            "__OF_SQL_LISTEN__",
            arg(args, "--of-sql-listen").unwrap_or("0.0.0.0:8090"),
        )
        .replace(
            "__OF_SQL_METRICS__",
            arg(args, "--of-sql-metrics-listen").unwrap_or("127.0.0.1:9492"),
        );
    // Dev-only: the standalone compose quick start (and CI) puts the
    // object store next to the db on one device, which the fail-closed
    // durability guard rejects. The exemption is opt-in per init.
    let sql = if args.iter().any(|a| a == DEV_ALLOW_SAME_DEVICE_DURABILITY) {
        crate::templates::dev_allow_same_device_durability(&sql)
    } else {
        sql
    };
    Ok(vec![
        ("of-host.toml", host),
        ("of-provider.toml", provider),
        ("of-sql.toml", sql),
    ])
}

/// Render the service configs (see [`render_configs`]) and write
/// them into `out_dir`.
fn write_configs(
    out_dir: &Path,
    root: &Path,
    key: &snapshot_protocol::TrustedKey,
    mode: &str,
    args: &[String],
) -> Result<(), String> {
    let rendered = render_configs(root, key, mode, args)?;
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    for (name, doc) in rendered {
        of_securefs::atomic_write(&out_dir.join(name), doc.as_bytes(), 0o600)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// `--mgmt-tcp-listen <addr> --mgmt-tcp-token-file <path>` → the
/// optional TCP management listener (A2). The token file is REQUIRED
/// when the listener is enabled — there is no default credential.
pub(crate) fn mgmt_tcp(args: &[String]) -> Result<Option<crate::serve::MgmtTcpOptions>, String> {
    let Some(listen) = arg(args, "--mgmt-tcp-listen") else {
        return Ok(None);
    };
    let addr: std::net::SocketAddr = listen
        .parse()
        .map_err(|_| "--mgmt-tcp-listen must be host:port".to_string())?;
    let token_file = arg(args, "--mgmt-tcp-token-file")
        .ok_or("--mgmt-tcp-listen requires --mgmt-tcp-token-file <path>")?;
    Ok(Some(crate::serve::MgmtTcpOptions {
        listen: addr,
        token_file: PathBuf::from(token_file),
    }))
}

/// `of doctor` — diagnostics. Human output prints one line per
/// check (`[status] id — detail` + hint); `--json` emits the stable
/// `{root, ok, checks[]}` report. Exit non-zero on any fail, and on
/// any action under --strict.
pub async fn cmd_doctor(args: &[String]) -> Result<(), String> {
    let explicit_root = arg(args, "--root");
    let default_root = std::path::Path::new(".of");
    let standalone = explicit_root.is_some() || default_root.exists();
    let report = if standalone {
        let root = std::path::Path::new(explicit_root.unwrap_or(".of"));
        let project_dir = std::env::current_dir().map_err(|e| e.to_string())?;
        crate::doctor::run_with_env(root, &project_dir, arg(args, "--env"))
    } else {
        let config_path = plane_config_path()?;
        crate::doctor::run_control_plane(&config_path, None).await
    };
    let strict = args.iter().any(|a| a == "--strict");
    let ok = report.passing(strict);
    if args.iter().any(|a| a == "--json") {
        let mut out = serde_json::to_value(&report).unwrap_or_default();
        out["ok"] = serde_json::Value::Bool(ok);
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        for c in &report.checks {
            println!("[{}] {} — {}", c.status, c.id, c.detail);
            if let Some(h) = &c.hint {
                println!("        hint: {h}");
            }
            if let Some(d) = &c.docs {
                println!("        docs: {d}");
            }
        }
    }
    if ok {
        Ok(())
    } else {
        Err("doctor: one or more checks failed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> snapshot_protocol::TrustedKey {
        snapshot_protocol::TrustedKey {
            key_id: "test-key".to_string(),
            public_key: "MCowBQYDK2VwAyEAO4cbNjsO7FQzisOvZshKKMa67lIim3ikig7RdntOAZM=".to_string(),
        }
    }

    #[test]
    fn write_configs_renders_container_wiring_only_when_enabled() {
        let root = of_securefs::ShortRoot::new("of-of-init-cfg").unwrap();
        let out = root.path().join("cfg");
        let image = format!("registry.example/proxy@sha256:{}", "a".repeat(64));
        let args = vec![
            "of".to_string(),
            "--enable-containers".to_string(),
            "--container-egress-interceptor-image".to_string(),
            image.clone(),
        ];
        write_configs(&out, root.path(), &test_key(), "capnp", &args).unwrap();
        let host = std::fs::read_to_string(out.join("of-host.toml")).unwrap();
        let canonical_root = root.path().canonicalize().unwrap();
        assert!(!host.contains("__OF_CONTAINER_RENDER_CONFIG__"));
        // The container-agent SOCKET dir follows the socket tree — on
        // a deep-enough root (and macOS `/private/tmp` makes even
        // short test roots deep) that is the relocated runtime base;
        // the descriptor/secret/credential dirs are data and never
        // move.
        let tree = crate::sockroot::SockTree::paths(root.path());
        assert!(host.contains(&format!(
            "containerAgentDir = \"{}\"",
            tree.container_agent_sock_dir(root.path()).display()
        )));
        assert!(host.contains(&format!(
            "containerAgentDescriptorDir = \"{}/container-agent/descriptors\"",
            canonical_root.display()
        )));
        assert!(host.contains(&format!(
            "containerAgentSecretDir = \"{}/container-agent/secrets\"",
            canonical_root.display()
        )));
        assert!(host.contains(&format!("containerEgressInterceptorImage = \"{image}\"")));
        if let Some(base) = tree.runtime_base() {
            let _ = std::fs::remove_dir_all(base);
        }
    }

    /// #862 regression (attack): another local user pre-creates the
    /// old predictable config-diff directory
    /// (`$TMPDIR/of-cfg-diff-<pid>`) as a symlink to a directory they
    /// control, with forged rendered configs inside. `config_diff`
    /// must not write through that symlink, read the forged files
    /// back, or remove the planted link: prospective configs are
    /// rendered in memory, so an unchanged root reports no diff and
    /// the attacker's directory is left byte-for-byte untouched.
    #[cfg(unix)]
    #[test]
    fn config_diff_ignores_squatted_predictable_tmp_dir() {
        let root = of_securefs::ShortRoot::new("of862diff").unwrap();
        let args = vec!["of".to_string()];
        write_configs(
            &crate::layout::config_dir(root.path()),
            root.path(),
            &test_key(),
            "capnp",
            &args,
        )
        .unwrap();
        let attacker = of_securefs::ShortRoot::new("of862atk").unwrap();
        let forged = "forgedField = \"attacker-controlled\"\n";
        for name in ["of-host.toml", "of-provider.toml", "of-sql.toml"] {
            std::fs::write(attacker.path().join(name), forged).unwrap();
        }
        let predictable = std::env::temp_dir().join(format!("of-cfg-diff-{}", std::process::id()));
        // Clear any leftover from a previous run of this pid, then
        // plant the squat exactly as a local attacker would.
        if let Ok(meta) = std::fs::symlink_metadata(&predictable) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let _ = std::fs::remove_dir_all(&predictable);
            } else {
                let _ = std::fs::remove_file(&predictable);
            }
        }
        std::os::unix::fs::symlink(attacker.path(), &predictable).unwrap();
        // Collect results first, clean up the plant, then assert --
        // a failed assert must not leave the symlink behind.
        let diff = config_diff(root.path(), &test_key(), "capnp", &args).unwrap();
        let still_link = std::fs::symlink_metadata(&predictable)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let attacker_after: Vec<String> = ["of-host.toml", "of-provider.toml", "of-sql.toml"]
            .iter()
            .map(|name| std::fs::read_to_string(attacker.path().join(name)).unwrap_or_default())
            .collect();
        let _ = std::fs::remove_file(&predictable);
        if let Some(base) = crate::sockroot::SockTree::paths(root.path()).runtime_base() {
            let _ = std::fs::remove_dir_all(base);
        }
        assert!(
            diff.is_empty(),
            "unchanged root must report no diff: {diff:?}"
        );
        assert!(still_link, "planted symlink must be left alone");
        assert!(
            attacker_after.iter().all(|c| c == forged),
            "config_diff must not write through the squatted symlink: {attacker_after:?}"
        );
    }

    /// #862 regression (in-memory diff): a changed value on disk is
    /// reported by bare field name, but field-like text carrying
    /// terminal escape characters is never echoed into the diff the
    /// operator sees.
    #[test]
    fn config_diff_reports_changed_fields_without_unsafe_names() {
        let root = of_securefs::ShortRoot::new("of862chg").unwrap();
        let args = vec!["of".to_string()];
        let cfg_dir = crate::layout::config_dir(root.path());
        write_configs(&cfg_dir, root.path(), &test_key(), "capnp", &args).unwrap();
        let host_path = cfg_dir.join("of-host.toml");
        let mut old = std::fs::read_to_string(&host_path).unwrap();
        old = old.replace(
            "listenAddr = \"127.0.0.1:8080\"",
            "listenAddr = \"127.0.0.1:9999\"",
        );
        old.push_str("\u{1b}[31mevil\u{1b}[0m = \"x\"\n");
        std::fs::write(&host_path, &old).unwrap();
        let diff = config_diff(root.path(), &test_key(), "capnp", &args).unwrap();
        if let Some(base) = crate::sockroot::SockTree::paths(root.path()).runtime_base() {
            let _ = std::fs::remove_dir_all(base);
        }
        assert!(diff.iter().any(|c| c == "listenAddr"), "{diff:?}");
        assert!(diff.iter().any(|c| c == "of-host.toml"), "{diff:?}");
        for entry in &diff {
            assert!(!entry.contains('\u{1b}'), "escape in diff entry: {entry:?}");
            assert!(
                !entry.contains("evil"),
                "forged field in diff entry: {entry:?}"
            );
        }
    }

    #[test]
    fn container_wiring_requires_digest_image_and_enable_flag() {
        let root = of_securefs::ShortRoot::new("of-of-init-bad").unwrap();
        let out = root.path().join("cfg");
        let image = format!("registry.example/proxy@sha256:{}", "a".repeat(64));
        let without_enable = vec![
            "of".to_string(),
            "--container-egress-interceptor-image".to_string(),
            image,
        ];
        assert!(write_configs(&out, root.path(), &test_key(), "capnp", &without_enable).is_err());
        let mutable = vec![
            "of".to_string(),
            "--enable-containers".to_string(),
            "--container-egress-interceptor-image".to_string(),
            "registry.example/proxy:latest".to_string(),
        ];
        assert!(write_configs(&out, root.path(), &test_key(), "capnp", &mutable).is_err());
    }
}
