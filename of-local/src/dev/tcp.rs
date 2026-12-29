//! `of dev` inbound TCP: wrangler's local-only `connect` entries.
//!
//! `connect: [{ "protocol": "tcp", "port": 8788 }]` (TOML `[[connect]]`)
//! asks the local session to hand raw TCP connections on that port to the
//! Worker's `connect(socket, env, ctx)` handler, the way `wrangler dev`
//! does. A deployed Worker gets its public ports from the control plane's
//! TCP routes instead, so every other command ignores these entries.
//!
//! The session reuses the production path: the dev of-host runs with a
//! `[tcpIngress]` range covering the configured ports and binds
//! `<dir>/wtcp-<port>.sock` for each route; this module owns the loopback
//! listeners (the part `of-tcp-ingress` plays on a node) and splices each
//! accepted connection to that socket.

use crate::LocalError;
use serde_json::Value;
use snapshot_protocol::compute_desired::{WorkerTcpRouteDesired, MAX_WORKER_TCP_ROUTES};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

/// Allow-list on the dev routes. The dev listeners bind the session's own
/// address (loopback by default); of-host only needs a valid list.
const DEV_ALLOW_CIDRS: [&str; 2] = ["127.0.0.0/8", "::1/128"];
/// Largest span of ports one dev of-host range may cover.
const MAX_DEV_PORT_SPAN: u32 = 8192;

/// Normalize the wrangler `connect` array into sorted, unique ports.
pub(crate) fn normalize_connect(value: &Value) -> Result<Vec<u16>, String> {
    let entries = value.as_array().ok_or("must be an array of tables")?;
    if entries.len() > MAX_WORKER_TCP_ROUTES {
        return Err(format!("at most {MAX_WORKER_TCP_ROUTES} entries"));
    }
    let mut ports = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let obj = entry
            .as_object()
            .ok_or_else(|| format!("[{i}] must be a table"))?;
        if let Some(k) = obj
            .keys()
            .find(|k| !matches!(k.as_str(), "protocol" | "port" | "address"))
        {
            return Err(format!("[{i}].{k} is not supported"));
        }
        // wrangler binds `address` (default 127.0.0.1). The dev listeners
        // bind the session's listen address and admit loopback peers only,
        // so a loopback `address` is accepted as-is and anything else fails.
        if let Some(addr) = obj.get("address") {
            let loopback = addr.as_str().is_some_and(|a| {
                a == "localhost" || a.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            });
            if !loopback {
                return Err(format!("[{i}].address must be a loopback address"));
            }
        }
        match obj.get("protocol").and_then(Value::as_str) {
            Some("tcp") => {}
            Some(other) => {
                return Err(format!(
                    "[{i}].protocol \"{other}\" is not supported (tcp only)"
                ))
            }
            None => return Err(format!("[{i}].protocol must be \"tcp\"")),
        }
        let port = obj
            .get("port")
            .and_then(Value::as_u64)
            .filter(|p| (1024..=65535).contains(p))
            .ok_or_else(|| format!("[{i}].port must be an integer in 1024..=65535"))?;
        let port = port as u16;
        if ports.contains(&port) {
            return Err(format!("[{i}].port {port} is listed twice"));
        }
        ports.push(port);
    }
    ports.sort_unstable();
    Ok(ports)
}

/// The desired-state routes for a dev Worker's ports.
pub(crate) fn routes(ports: &[u16]) -> Vec<WorkerTcpRouteDesired> {
    ports
        .iter()
        .map(|&port| WorkerTcpRouteDesired {
            port,
            allow_cidrs: DEV_ALLOW_CIDRS.iter().map(|c| c.to_string()).collect(),
        })
        .collect()
}

/// Loopback listeners for one session, bound before the children start so
/// a taken port fails the boot instead of a later connection.
pub(crate) struct DevTcp {
    listeners: Vec<(u16, std::net::TcpListener)>,
    dir: PathBuf,
}

/// A redeploy keeps the boot-time ports: the listeners and the of-host
/// range are fixed for the session, so a changed `connect` list waits
/// for the next `of dev` start.
pub(crate) fn pin_ports(dev: &mut Option<crate::worker_pkg::DevToml>, boot: &[u16]) {
    let now = dev
        .as_ref()
        .map(|d| d.tcp_ports.as_slice())
        .unwrap_or_default();
    if now != boot {
        eprintln!("dev: `connect` changed; restart `of dev` to apply it (serving {boot:?})");
        dev.get_or_insert_with(Default::default).tcp_ports = boot.to_vec();
    }
}

impl DevTcp {
    /// Bind the session's `connect` ports on the dev listen address, with
    /// the route sockets under the session's (possibly relocated) work dir.
    pub(crate) fn for_session(
        root: &Path,
        dev: Option<&crate::worker_pkg::DevToml>,
        listen: &str,
    ) -> Result<Option<Self>, LocalError> {
        let ports = dev.map(|d| d.tcp_ports.as_slice()).unwrap_or_default();
        if ports.is_empty() {
            return Ok(None);
        }
        let ip = listen
            .parse::<SocketAddr>()
            .map(|a| a.ip())
            .map_err(|_| LocalError::Op("dev", format!("listen address {listen}")))?;
        let tree = crate::sockroot::SockTree::resolve(root, "local")?;
        Self::bind(ports, ip, tree.work_dir(root).join("tcp"))
    }

    /// `None` when the Worker declares no `connect` entries.
    pub(crate) fn bind(
        ports: &[u16],
        ip: IpAddr,
        dir: PathBuf,
    ) -> Result<Option<Self>, LocalError> {
        let (Some(&lo), Some(&hi)) = (ports.first(), ports.last()) else {
            return Ok(None);
        };
        if u32::from(hi - lo) >= MAX_DEV_PORT_SPAN {
            return Err(LocalError::Op(
                "dev",
                format!("connect ports must lie within {MAX_DEV_PORT_SPAN} of each other"),
            ));
        }
        if dir.join("wtcp-65535.sock").as_os_str().len() > of_securefs::SOCKET_PATH_MAX {
            return Err(LocalError::Layout("connect socket path too long"));
        }
        let mut listeners = Vec::with_capacity(ports.len());
        for &port in ports {
            let addr = SocketAddr::new(ip, port);
            let l = std::net::TcpListener::bind(addr)
                .map_err(|e| LocalError::Op("dev", format!("connect port {addr}: {e}")))?;
            l.set_nonblocking(true)
                .map_err(|e| LocalError::Op("dev", format!("connect port {addr}: {e}")))?;
            listeners.push((port, l));
        }
        Ok(Some(Self { listeners, dir }))
    }

    /// The of-host `[tcpIngress]` table for these ports.
    pub(crate) fn host_section(&self) -> String {
        let lo = self.listeners.first().map_or(0, |l| l.0);
        let hi = self.listeners.last().map_or(0, |l| l.0);
        host_section(lo, hi, &self.dir)
    }

    pub(crate) fn ports(&self) -> Vec<u16> {
        self.listeners.iter().map(|l| l.0).collect()
    }

    /// Serve every listener until `stop` flips.
    pub(crate) fn spawn(self, stop: tokio::sync::watch::Receiver<bool>) {
        for (port, listener) in self.listeners {
            let sock = self.dir.join(format!("wtcp-{port}.sock"));
            let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                eprintln!("dev: connect port {port}: listener setup failed");
                continue;
            };
            tokio::spawn(serve(listener, sock, stop.clone()));
        }
    }
}

fn host_section(lo: u16, hi: u16, dir: &Path) -> String {
    let dir = toml::Value::String(dir.display().to_string());
    format!("\n# of dev: wrangler `connect` entries.\n[tcpIngress]\nports = \"{lo}-{hi}\"\ndir = {dir}\n")
}

async fn serve(
    listener: tokio::net::TcpListener,
    sock: PathBuf,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            _ = stop.changed() => return,
            r = listener.accept() => r,
        };
        let Ok((mut client, _)) = accepted else {
            continue;
        };
        let sock = sock.clone();
        tokio::spawn(async move {
            // of-host binds the socket once the deploy's route lands; a
            // connection before that (or to a removed route) just closes.
            if let Ok(mut worker) = tokio::net::UnixStream::connect(&sock).await {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut worker).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_sorted_unique_tcp_ports() {
        let v = json!([{"protocol": "tcp", "port": 9000}, {"protocol": "tcp", "port": 8788}]);
        assert_eq!(normalize_connect(&v).unwrap(), vec![8788, 9000]);
        for a in ["127.0.0.1", "127.0.0.2", "::1", "localhost"] {
            let v = json!([{"protocol": "tcp", "port": 9000, "address": a}]);
            assert_eq!(normalize_connect(&v).unwrap(), vec![9000], "{a}");
        }
    }

    #[test]
    fn rejects_bad_entries() {
        for (v, want) in [
            (json!({"port": 1}), "array"),
            (json!([{"protocol": "udp", "port": 9000}]), "tcp only"),
            (json!([{"port": 9000}]), "protocol"),
            (json!([{"protocol": "tcp", "port": 80}]), "1024"),
            (
                json!([{"protocol": "tcp", "port": 9000, "tls": true}]),
                ".tls",
            ),
            (
                json!([{"protocol": "tcp", "port": 9000, "address": "0.0.0.0"}]),
                "loopback",
            ),
            (
                json!([{"protocol": "tcp", "port": 9000, "address": 1}]),
                "loopback",
            ),
            (
                json!([{"protocol": "tcp", "port": 9000}, {"protocol": "tcp", "port": 9000}]),
                "twice",
            ),
        ] {
            let e = normalize_connect(&v).unwrap_err();
            assert!(e.contains(want), "{v}: {e}");
        }
        let many: Vec<Value> = (0..17)
            .map(|i| json!({"protocol": "tcp", "port": 9000 + i}))
            .collect();
        assert!(normalize_connect(&Value::Array(many))
            .unwrap_err()
            .contains("at most"));
    }

    fn project(connect: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let cfg = format!(
            "name = \"w\"\nmain = \"m.js\"\ncompatibility_date = \"2025-01-01\"\n{connect}"
        );
        std::fs::write(dir.path().join("wrangler.toml"), cfg).unwrap();
        std::fs::write(dir.path().join("m.js"), "export default {}").unwrap();
        dir
    }

    #[test]
    fn dev_reads_connect_and_deploy_drops_it() {
        let dir = project("[[connect]]\nprotocol = \"tcp\"\nport = 8788\n");
        let dev = crate::project_cfg::load_dev_table_for_env(dir.path(), None)
            .unwrap()
            .unwrap();
        assert_eq!(dev.tcp_ports, vec![8788]);
        let raw =
            json!({"name": "w", "main": "m.js", "connect": [{"protocol": "tcp", "port": 8788}]});
        let norm = crate::project_cfg::normalize_wrangler_config(&raw, "wrangler.toml").unwrap();
        assert!(norm.get("connect").is_none());

        let bad = project("[[connect]]\nprotocol = \"udp\"\nport = 8788\n");
        let e = crate::project_cfg::load_dev_table_for_env(bad.path(), None).unwrap_err();
        assert!(e.to_string().contains("connect"), "{e}");
    }

    #[test]
    fn redeploy_keeps_the_boot_ports() {
        let mut dev = None;
        pin_ports(&mut dev, &[]);
        assert!(dev.is_none());
        pin_ports(&mut dev, &[8788]);
        assert_eq!(dev.unwrap().tcp_ports, vec![8788]);
    }

    #[test]
    fn routes_validate_against_the_protocol() {
        for r in routes(&[8788, 9000]) {
            assert_eq!(r.entry_error(), None, "{r:?}");
        }
    }

    #[test]
    fn host_section_parses_as_toml() {
        let doc = host_section(8788, 9000, Path::new("/tmp/a \"b\""));
        let parsed: toml::Value = toml::from_str(&doc).unwrap();
        let t = &parsed["tcpIngress"];
        assert_eq!(t["ports"].as_str(), Some("8788-9000"));
        assert_eq!(t["dir"].as_str(), Some("/tmp/a \"b\""));
    }

    #[tokio::test]
    async fn splices_tcp_to_the_route_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tmp = tempfile::tempdir().unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        if port < 1024 {
            return;
        }
        let dev = DevTcp::bind(
            &[port],
            "127.0.0.1".parse().unwrap(),
            tmp.path().to_path_buf(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(dev.ports(), vec![port]);
        let echo =
            tokio::net::UnixListener::bind(tmp.path().join(format!("wtcp-{port}.sock"))).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = echo.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        dev.spawn(stop_rx);
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        c.write_all(b"ping").await.unwrap();
        c.shutdown().await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        assert_eq!(
            got, b"ping",
            "half-close reaches the worker and the reply comes back"
        );
        let _ = stop_tx.send(true);
    }
}
