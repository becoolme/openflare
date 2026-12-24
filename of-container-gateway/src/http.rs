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
//! 4. the request (and a WebSocket upgrade) is relayed to of-host's
//!    per-network internal ingress socket, which only dispatches to Workers
//!    on that network — so authorization holds by construction, not by
//!    header.

use std::convert::Infallible;
use std::future::Future;
use std::net::Ipv4Addr;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::header::{HeaderMap, HeaderValue, HOST};
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use snapshot_protocol::compute_desired::network_ingress_socket_name;
use tokio::net::UnixStream;

use crate::dns::INTERNAL_SUFFIX;
use crate::map::{valid_dns_label, NetworkView};

pub type BodyError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BodyError>;

pub const CALLER_HEADER: &str = "x-openflare-caller";
const PLATFORM_PREFIX: &str = "x-openflare-";

/// Deadline for opening the ingress socket and completing the HTTP/1.1
/// handshake with of-host.
const INGRESS_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Backstop for the Worker to return a response head once the request has
/// been sent. A wedged dispatch otherwise holds the downstream connection and
/// its connection-budget permit for as long as the container waits.
///
/// of-host already answers 504 at its own `ingress.requestTimeoutMs`, which
/// operators may raise to 300 s and which also covers the container streaming
/// its request body. This deadline sits above that cap so of-host's configured
/// timeout always decides first and the gateway only cuts a dispatch that
/// of-host itself failed to end.
const INGRESS_HEAD_TIMEOUT: Duration = Duration::from_secs(330);
/// Longest silence allowed between response body frames. A Worker that stops
/// producing mid-body would otherwise pin the downstream connection forever.
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long one container -> Worker exchange may spend in each phase.
#[derive(Clone, Copy, Debug)]
struct Timeouts {
    connect: Duration,
    head: Duration,
    body_idle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: INGRESS_CONNECT_TIMEOUT,
            head: INGRESS_HEAD_TIMEOUT,
            body_idle: BODY_IDLE_TIMEOUT,
        }
    }
}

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
///
/// The relay to of-host is bounded: connect plus handshake, the response head,
/// and silence between response body frames each have a deadline, and a
/// timeout answers 504 (or aborts the body). A 101 upgrade is exempt from the
/// body deadline.
pub async fn handle<B>(
    net: Option<NetworkView>,
    ingress_dir: &Path,
    peer: Ipv4Addr,
    request: Request<B>,
) -> Result<Response<Body>, Infallible>
where
    B: HttpBody + Send + 'static,
    B::Data: Send,
    B::Error: Into<BodyError>,
{
    handle_with(net, ingress_dir, peer, request, Timeouts::default()).await
}

async fn handle_with<B>(
    net: Option<NetworkView>,
    ingress_dir: &Path,
    peer: Ipv4Addr,
    mut request: Request<B>,
    timeouts: Timeouts,
) -> Result<Response<Body>, Infallible>
where
    B: HttpBody + Send + 'static,
    B::Data: Send,
    B::Error: Into<BodyError>,
{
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
    // Origin-form towards of-host, canonical Host.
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
    let connect_deadline = tokio::time::Instant::now() + timeouts.connect;
    let stream = match tokio::time::timeout_at(connect_deadline, UnixStream::connect(&socket)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            tracing::debug!(%error, network = %net.network_id, "worker ingress unavailable");
            return Ok(plain(StatusCode::BAD_GATEWAY, "worker ingress unavailable"));
        }
        Err(_) => {
            tracing::warn!(
                network = %net.network_id,
                timeout = ?timeouts.connect,
                "worker ingress connect timed out"
            );
            return Ok(plain(
                StatusCode::GATEWAY_TIMEOUT,
                "worker ingress connect timed out",
            ));
        }
    };
    let (mut sender, connection) = match tokio::time::timeout_at(
        connect_deadline,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(error)) => {
            tracing::debug!(%error, network = %net.network_id, "worker ingress handshake failed");
            return Ok(plain(StatusCode::BAD_GATEWAY, "worker ingress unavailable"));
        }
        Err(_) => {
            tracing::warn!(
                network = %net.network_id,
                timeout = ?timeouts.connect,
                "worker ingress handshake timed out"
            );
            return Ok(plain(
                StatusCode::GATEWAY_TIMEOUT,
                "worker ingress handshake timed out",
            ));
        }
    };
    let connection_task = tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let client_upgrade = is_upgrade(request.headers()).then(|| hyper::upgrade::on(&mut request));
    let mut response = match tokio::time::timeout(timeouts.head, sender.send_request(request)).await
    {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            tracing::debug!(%error, network = %net.network_id, worker = %worker, "worker ingress request failed");
            return Ok(plain(StatusCode::BAD_GATEWAY, "worker ingress failed"));
        }
        Err(_) => {
            // The request is still in flight towards of-host; close the
            // ingress connection so a wedged dispatch cannot keep it.
            connection_task.abort();
            tracing::warn!(
                network = %net.network_id,
                worker = %worker,
                timeout = ?timeouts.head,
                "worker ingress response head timed out"
            );
            return Ok(plain(
                StatusCode::GATEWAY_TIMEOUT,
                "worker ingress timed out",
            ));
        }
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
        // An upgraded connection is a raw byte stream, not an HTTP body: it
        // may be silent for as long as the peers agree, so no idle timeout.
        return Ok(response.map(|body| body.map_err(into_body_error).boxed()));
    }
    Ok(response.map(|body| IdleTimeoutBody::new(body, net.network_id, timeouts.body_idle).boxed()))
}

fn into_body_error(error: hyper::Error) -> BodyError {
    Box::new(error)
}

/// A relayed response body that fails once it stays silent for too long.
struct IdleTimeoutBody {
    inner: Incoming,
    idle: Pin<Box<tokio::time::Sleep>>,
    idle_for: Duration,
    network: String,
}

/// Why a relayed body stopped early.
#[derive(Debug)]
struct BodyIdleTimeout {
    idle_for: Duration,
}

impl std::fmt::Display for BodyIdleTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "worker ingress response body idle for {:?}",
            self.idle_for
        )
    }
}

impl std::error::Error for BodyIdleTimeout {}

impl IdleTimeoutBody {
    fn new(inner: Incoming, network: String, idle_for: Duration) -> Self {
        Self {
            inner,
            idle: Box::pin(tokio::time::sleep(idle_for)),
            idle_for,
            network,
        }
    }
}

impl HttpBody for IdleTimeoutBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        // Poll the upstream first: hyper stops polling the body while the
        // container is slow to read, so the timer may have elapsed without
        // the Worker ever going quiet. Only a Worker with nothing to send
        // when asked counts as idle.
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.idle
                    .as_mut()
                    .reset(tokio::time::Instant::now() + this.idle_for);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(into_body_error(error)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                if this.idle.as_mut().poll(cx).is_ready() {
                    tracing::warn!(
                        network = %this.network,
                        idle = ?this.idle_for,
                        "worker ingress response body stalled; aborting"
                    );
                    return Poll::Ready(Some(Err(Box::new(BodyIdleTimeout {
                        idle_for: this.idle_for,
                    }))));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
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

    use http_body_util::Empty;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn request() -> Request<Empty<Bytes>> {
        Request::builder()
            .uri("/hello")
            .header(HOST, "web.internal")
            .body(Empty::new())
            .unwrap()
    }

    /// Bind the ingress socket `handle` connects to and run `serve` against
    /// the first accepted connection.
    async fn ingress<F, Fut>(dir: &Path, serve: F) -> tokio::task::JoinHandle<()>
    where
        F: FnOnce(tokio::net::UnixStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send,
    {
        let socket = dir.join(network_ingress_socket_name("team_a", "env_1"));
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve(stream).await;
        })
    }

    async fn read_request_head(stream: &mut tokio::net::UnixStream) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            if stream.read(&mut byte).await.unwrap() == 0 {
                return;
            }
            head.push(byte[0]);
        }
    }

    fn short() -> Timeouts {
        Timeouts {
            connect: Duration::from_secs(1),
            head: Duration::from_millis(200),
            body_idle: Duration::from_millis(200),
        }
    }

    #[tokio::test]
    async fn stalled_response_head_returns_gateway_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        // of-host accepted the Unix connection but the Worker dispatch never
        // produces a response head.
        let held = ingress(dir.path(), |mut stream| async move {
            read_request_head(&mut stream).await;
            let mut byte = [0u8; 1];
            // EOF (or reset) means the gateway gave up on the wedged call.
            let closed = stream.read(&mut byte).await.map_or(true, |n| n == 0);
            let _ = closed_tx.send(closed);
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;

        let response = tokio::time::timeout(
            Duration::from_secs(2),
            handle_with(
                Some(net()),
                dir.path(),
                Ipv4Addr::new(10, 200, 0, 2),
                request(),
                short(),
            ),
        )
        .await
        .expect("a wedged dispatch must not wait forever")
        .unwrap();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), closed_rx)
                .await
                .expect("the wedged ingress connection must be closed")
                .unwrap(),
            "the wedged ingress connection must be closed, not left in flight"
        );
        held.abort();
    }

    #[tokio::test]
    async fn wedged_dispatch_answers_a_post_with_gateway_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let held = ingress(dir.path(), |stream| async move {
            let _held = stream;
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;
        // A real downstream connection, so the request body is a hyper
        // `Incoming` that the timeout has to drop.
        let net = net();
        let ingress_dir = dir.path().to_path_buf();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let net = Some(net.clone());
                let ingress_dir = ingress_dir.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |request| {
                        let net = net.clone();
                        let ingress_dir = ingress_dir.clone();
                        async move {
                            handle_with(
                                net,
                                &ingress_dir,
                                Ipv4Addr::new(10, 200, 0, 2),
                                request,
                                short(),
                            )
                            .await
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        let request = Request::builder()
            .method("POST")
            .uri("/upload")
            .header(HOST, "web.internal")
            .body(Full::new(Bytes::from_static(b"payload")))
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(2), sender.send_request(request))
            .await
            .expect("the wedged dispatch must answer")
            .unwrap();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        held.abort();
    }

    #[tokio::test]
    async fn stalled_response_body_trips_the_idle_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let held = ingress(dir.path(), |mut stream| async move {
            read_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
                .await
                .unwrap();
            // No further frame: the body stalls after a complete first chunk.
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;

        let response = tokio::time::timeout(
            Duration::from_secs(2),
            handle_with(
                Some(net()),
                dir.path(),
                Ipv4Addr::new(10, 200, 0, 2),
                request(),
                short(),
            ),
        )
        .await
        .expect("the response head must arrive")
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let error = tokio::time::timeout(Duration::from_secs(2), response.into_body().collect())
            .await
            .expect("the body must not stay silent forever")
            .unwrap_err();
        assert!(
            error.downcast_ref::<BodyIdleTimeout>().is_some(),
            "idle timeout error, got {error}"
        );
        held.abort();
    }

    #[tokio::test]
    async fn slow_reader_does_not_trip_the_idle_timeout() {
        let dir = tempfile::tempdir().unwrap();
        // The Worker sends the whole body at once; the container is the one
        // that pauses between frames.
        let held = ingress(dir.path(), |mut stream| async move {
            read_request_head(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                      5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;

        let response = tokio::time::timeout(
            Duration::from_secs(2),
            handle_with(
                Some(net()),
                dir.path(),
                Ipv4Addr::new(10, 200, 0, 2),
                request(),
                short(),
            ),
        )
        .await
        .expect("the response head must arrive")
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&first[..], b"hello");
        // Stay away longer than the idle window before asking again.
        tokio::time::sleep(short().body_idle * 3).await;
        let rest = tokio::time::timeout(Duration::from_secs(2), body.collect())
            .await
            .expect("buffered frames must still be delivered")
            .expect("a slow reader is not an idle upstream")
            .to_bytes();
        assert_eq!(&rest[..], b"world");
        held.abort();
    }

    #[tokio::test]
    async fn upgraded_connection_has_no_body_idle_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let held = ingress(dir.path(), |mut stream| async move {
            read_request_head(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\n\
                      Upgrade: websocket\r\n\
                      Connection: Upgrade\r\n\r\n",
                )
                .await
                .unwrap();
            // A WebSocket may stay silent indefinitely.
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;

        let request = Request::builder()
            .uri("/ws")
            .header(HOST, "web.internal")
            .header(hyper::header::UPGRADE, "websocket")
            .header(hyper::header::CONNECTION, "upgrade")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            handle_with(
                Some(net()),
                dir.path(),
                Ipv4Addr::new(10, 200, 0, 2),
                request,
                Timeouts {
                    body_idle: Duration::ZERO,
                    ..short()
                },
            ),
        )
        .await
        .expect("the upgrade response head must arrive")
        .unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        tokio::time::timeout(Duration::from_secs(2), response.into_body().collect())
            .await
            .expect("the upgraded body must not hang")
            .expect("the upgraded body must not be idle-timed-out");
        held.abort();
    }
}
