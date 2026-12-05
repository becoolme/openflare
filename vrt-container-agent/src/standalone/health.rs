//! Runner-side health probes (Docker HEALTHCHECK would run inside the
//! sandbox and needs a shell in the image; probing from the host over the
//! bridge works for any image).

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::model::HealthCheckKind;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub kind: HealthCheckKind,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub path: String,
    pub timeout: Duration,
}

#[async_trait]
pub trait Prober: Send + Sync {
    async fn probe(&self, probe: &Probe) -> bool;
}

pub struct NetProber;

#[async_trait]
impl Prober for NetProber {
    async fn probe(&self, probe: &Probe) -> bool {
        tokio::time::timeout(probe.timeout, run(probe))
            .await
            .unwrap_or(false)
    }
}

async fn run(probe: &Probe) -> bool {
    let Ok(mut stream) = TcpStream::connect(SocketAddrV4::new(probe.ip, probe.port)).await else {
        return false;
    };
    match probe.kind {
        HealthCheckKind::Tcp => true,
        HealthCheckKind::Http => {
            let request = format!(
                "GET {} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: vrt-container-runner\r\nConnection: close\r\n\r\n",
                probe.path, probe.ip, probe.port
            );
            if stream.write_all(request.as_bytes()).await.is_err() {
                return false;
            }
            let mut head = [0u8; 16];
            let mut read = 0;
            while read < 12 {
                match stream.read(&mut head[read..]).await {
                    Ok(0) | Err(_) => return false,
                    Ok(n) => read += n,
                }
            }
            http_status_ok(&head[..read])
        }
    }
}

/// 2xx/3xx is healthy (Docker/Kubernetes convention).
pub fn http_status_ok(head: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(head) else {
        return false;
    };
    let mut parts = text.split(' ');
    let version = parts.next().unwrap_or("");
    let status = parts.next().unwrap_or("");
    version.starts_with("HTTP/1.")
        && status.len() == 3
        && matches!(status.as_bytes()[0], b'2' | b'3')
        && status.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_line_classification() {
        assert!(http_status_ok(b"HTTP/1.1 200 OK"));
        assert!(http_status_ok(b"HTTP/1.0 301 Mo"));
        assert!(!http_status_ok(b"HTTP/1.1 500 Er"));
        assert!(!http_status_ok(b"SSH-2.0-OpenSSH"));
    }

    #[tokio::test]
    async fn http_probe_against_local_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let _ = socket.read(&mut buf).await;
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        });
        let ok = NetProber
            .probe(&Probe {
                kind: HealthCheckKind::Http,
                ip: Ipv4Addr::LOCALHOST,
                port,
                path: "/healthz".into(),
                timeout: Duration::from_secs(2),
            })
            .await;
        assert!(ok);
    }
}
