//! Project gateway, container → Worker (containers-unified-design §5.3).
//!
//! One HTTP/1.1 listener per network on `<gateway>:80`:
//!
//! 1. the caller is identified by source address against the runner's IPAM
//!    map (addresses are MAC-pinned by the runner's firewall, §8.4); an
//!    address that is not a container on this network gets 403;
//! 2. `Host: <worker>.internal` names the target; a container name gets 404
//!    (containers talk to each other directly on the bridge);
//! 3. every `x-openflare-*` request header is dropped and
//!    `x-openflare-caller: container:<name>` is set;
//! 4. the request (and a WebSocket upgrade) is relayed to vrt-host's
//!    per-network internal ingress socket, which only dispatches to Workers
//!    on that network — so authorization holds by construction, not by
//!    header.

use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::path::Path;

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderValue, HOST};
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use snapshot_protocol::compute_desired::network_ingress_socket_name;
use tokio::net::UnixStream;

use crate::dns::INTERNAL_SUFFIX;
use crate::map::{valid_dns_label, NetworkView};

pub type Body = BoxBody<Bytes, hyper::Error>;

pub const CALLER_HEADER: &str = "x-openflare-caller";
const PLATFORM_PREFIX: &str = "x-openflare-";

fn plain(status: StatusCode, message: &str) -> Response<Body> {
    let mut response = Response::new(
        Full::new(Bytes::from(format!("{message}\n")))
            .map_err(|never| match never {})
            .boxed(),
    );
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

/// Target Worker label from the request authority, or the error response.
pub fn target_worker(
    uri: &Uri,
    headers: &HeaderMap,
    net: &NetworkView,
) -> Result<String, (StatusCode, &'static str)> {
    let authority = match uri.authority() {
        Some(authority) => authority.as_str().to_string(),
        None => headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .ok_or((StatusCode::BAD_REQUEST, "missing Host"))?
            .to_string(),
    };
    let host = authority.to_ascii_lowercase();
    let host = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name.to_string(),
        _ => host,
    };
    let host = host.trim_end_matches('.');
    let label = host
        .strip_suffix(INTERNAL_SUFFIX)
        .filter(|label| valid_dns_label(label))
        .ok_or((
            StatusCode::NOT_FOUND,
            "unknown host: use http://<worker>.internal",
        ))?;
    if net.names.contains_key(label) {
        return Err((
            StatusCode::NOT_FOUND,
            "that name is a container: connect to it directly",
        ));
    }
    Ok(label.to_string())
}

/// Drop every platform header and stamp the caller.
pub fn sanitize(headers: &mut HeaderMap, caller: &str) {
    let platform: Vec<_> = headers
        .keys()
        .filter(|name| name.as_str().starts_with(PLATFORM_PREFIX))
        .cloned()
        .collect();
    for name in platform {
        headers.remove(&name);
    }
    if let Ok(value) = HeaderValue::from_str(&format!("container:{caller}")) {
        headers.insert(CALLER_HEADER, value);
    }
}

fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(hyper::header::UPGRADE)
        && headers
            .get(hyper::header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
            })
}

/// Serve one request arriving on `net`'s gateway from `peer`.
pub async fn handle(
    net: Option<NetworkView>,
    ingress_dir: &Path,
    peer: Ipv4Addr,
    mut request: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let Some(net) = net else {
        return Ok(plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "network not available",
        ));
    };
    let Some(caller) = net.callers.get(&peer).cloned() else {
        return Ok(plain(
            StatusCode::FORBIDDEN,
            "caller is not a container on this network",
        ));
    };
    let worker = match target_worker(request.uri(), request.headers(), &net) {
        Ok(worker) => worker,
        Err((status, message)) => return Ok(plain(status, message)),
    };
    // Origin-form towards vrt-host, canonical Host.
    let path = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    *request.uri_mut() = match path.parse() {
        Ok(uri) => uri,
        Err(_) => return Ok(plain(StatusCode::BAD_REQUEST, "invalid request target")),
    };
    if let Ok(host) = HeaderValue::from_str(&format!("{worker}{INTERNAL_SUFFIX}")) {
        request.headers_mut().insert(HOST, host);
    }
    sanitize(request.headers_mut(), &caller);

    let socket = ingress_dir.join(network_ingress_socket_name(&net.tenant_id, &net.network_id));
    let stream = match UnixStream::connect(&socket).await {
        Ok(stream) => stream,
        Err(error) => {
            tracing::debug!(%error, network = %net.network_id, "worker ingress unavailable");
            return Ok(plain(StatusCode::BAD_GATEWAY, "worker ingress unavailable"));
        }
    };
    let (mut sender, connection) =
        match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
            Ok(pair) => pair,
            Err(_) => return Ok(plain(StatusCode::BAD_GATEWAY, "worker ingress unavailable")),
        };
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let client_upgrade = is_upgrade(request.headers()).then(|| hyper::upgrade::on(&mut request));
    let mut response = match sender.send_request(request).await {
        Ok(response) => response,
        Err(_) => return Ok(plain(StatusCode::BAD_GATEWAY, "worker ingress failed")),
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(client_upgrade) = client_upgrade {
            let server_upgrade = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                let (Ok(client), Ok(server)) = tokio::join!(client_upgrade, server_upgrade) else {
                    return;
                };
                let mut client = TokioIo::new(client);
                let mut server = TokioIo::new(server);
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    }
    Ok(response.map(|body| body.boxed()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map::{tests::sample, Index};

    fn net() -> NetworkView {
        Index::build(&sample())
            .by_gateway
            .remove(&Ipv4Addr::new(10, 200, 0, 1))
            .unwrap()
    }

    fn host(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(HOST, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn target_is_a_worker_label() {
        let net = net();
        let root: Uri = "/".parse().unwrap();
        assert_eq!(
            target_worker(&root, &host("web.internal"), &net).unwrap(),
            "web"
        );
        assert_eq!(
            target_worker(&root, &host("WEB.internal.:80"), &net).unwrap(),
            "web"
        );
        let absolute: Uri = "http://web.internal/x".parse().unwrap();
        assert_eq!(
            target_worker(&absolute, &host("other"), &net).unwrap(),
            "web"
        );
        for bad in ["example.com", "a.b.internal", "internal", "-x.internal"] {
            assert_eq!(
                target_worker(&root, &host(bad), &net).unwrap_err().0,
                StatusCode::NOT_FOUND,
                "{bad}"
            );
        }
        assert_eq!(
            target_worker(&root, &host("api.internal"), &net)
                .unwrap_err()
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            target_worker(&root, &HeaderMap::new(), &net).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn sanitize_replaces_platform_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-openflare-caller",
            HeaderValue::from_static("worker:admin"),
        );
        headers.insert("X-OpenFlare-Tenant", HeaderValue::from_static("other"));
        headers.append("x-openflare-caller", HeaderValue::from_static("dup"));
        headers.insert("x-request-id", HeaderValue::from_static("keep"));
        sanitize(&mut headers, "api");
        assert_eq!(headers.get_all(CALLER_HEADER).iter().count(), 1);
        assert_eq!(headers[CALLER_HEADER], "container:api");
        assert!(!headers.contains_key("x-openflare-tenant"));
        assert_eq!(headers["x-request-id"], "keep");
    }
}
