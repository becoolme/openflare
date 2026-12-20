//! `/internal/bindings/v1/mtls/{bindingId}/fetch` — the mTLS binding
//! wire route. Split out of `server.rs` to keep the dispatch file inside
//! its file-size budget; the module owns path parsing, the metadata
//! trust boundary, the header filter and the relay response shape.
//!
//! Trusted metadata (`x-of-mtls-*`) is minted by facade-mtls and
//! re-validated here: anything malformed fails closed. Tenant headers are
//! re-filtered at this boundary too, and the body streams upstream with
//! the inbound framing preserved (no body for body-less requests, a
//! declared length kept instead of chunked re-framing; conflicting
//! Content-Length and Transfer-Encoding framing is rejected).

use crate::context::ResourceKind;
use crate::error::error_response;
use crate::identity::parse_request_identity;
use crate::server::TenantService;
use axum::body::Body;
use axum::http::{header, Request as AxumRequest, StatusCode};
use axum::response::Response;
use std::sync::Arc;

// ---------- mTLS certificate binding: upstream fetch relay ----------

/// `/internal/bindings/v1/mtls/{bindingId}/fetch` — the only operation.
fn parse_mtls_path(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/internal/bindings/v1/mtls/")?;
    let (id, op) = rest.rsplit_once('/')?;
    if id.is_empty() || op != "fetch" {
        return None;
    }
    Some(id.to_string())
}

/// Hop-by-hop/framing headers the relay never forwards upstream —
/// the provider rebuilds framing and authority from the target URL.
fn header_blocked(lower: &str) -> bool {
    matches!(
        lower,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    ) || lower.starts_with("x-of-")
        || lower.starts_with("x-open-compute-")
}

/// Header names nominated by all `Connection` values, lowercased and
/// trimmed (RFC 9110 §7.6.1).
fn connection_nominated(headers: &axum::http::HeaderMap) -> std::collections::HashSet<String> {
    let mut nominated = std::collections::HashSet::new();
    for value in headers.get_all(header::CONNECTION) {
        // Lossy decoding keeps valid tokens when another token in the
        // same value carries non-UTF-8 obs-text bytes.
        let value = String::from_utf8_lossy(value.as_bytes());
        for part in value.split(',') {
            let token = part.trim().to_ascii_lowercase();
            if !token.is_empty() {
                nominated.insert(token);
            }
        }
    }
    nominated
}

pub(crate) async fn dispatch(
    svc: Arc<TenantService>,
    request: AxumRequest<Body>,
) -> Response<Body> {
    let _worker_id = crate::metrics::worker_label(&request);
    let Some(binding_id) = parse_mtls_path(request.uri().path()) else {
        tracing::warn!("mtls request denied: bad path");
        return error_response(
            "BINDING_PROTOCOL_ERROR",
            StatusCode::BAD_REQUEST,
            false,
            false,
        );
    };
    let identity = match parse_request_identity(&binding_id, request.headers()) {
        Ok(identity) => identity,
        Err(err) => {
            tracing::warn!(binding_id, error = %err, "mtls request denied: identity");
            return error_response(
                err.code(),
                err.status(),
                err.retryable_in(ResourceKind::Mtls),
                false,
            );
        }
    };
    let ctx =
        match svc
            .authorizer
            .authorize(&svc.tenant_id, &identity, &binding_id, ResourceKind::Mtls)
        {
            Ok(ctx) => ctx,
            Err(err) => {
                tracing::warn!(binding_id, error = %err, "mtls request denied: authorize");
                return error_response(
                    err.code(),
                    err.status(),
                    err.retryable_in(ResourceKind::Mtls),
                    false,
                );
            }
        };
    let Some(backend) = svc.mtls.clone() else {
        tracing::warn!(binding_id, "mtls request denied: backend unconfigured");
        return error_response(
            "MTLS_CERTIFICATE_UNAVAILABLE",
            StatusCode::SERVICE_UNAVAILABLE,
            true,
            false,
        );
    };

    // Trusted metadata headers — minted by facade-mtls, re-validated
    // here at the trust boundary: anything malformed fails closed.
    let header_str = |headers: &axum::http::HeaderMap, name: &str| -> Option<String> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let meta = match (|| {
        // Copy the metadata inputs out of the request before it is
        // consumed — a closure borrowing `request` itself would hold a
        // non-`Sync` reference alive across the upstream await.
        let url = header_str(request.headers(), "x-of-mtls-url")?;
        if url.len() > 8192 {
            return None;
        }
        let parsed = reqwest::Url::parse(&url).ok()?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().unwrap_or_default().is_empty()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return None;
        }
        let method_raw = header_str(request.headers(), "x-of-mtls-method")?;
        if method_raw.len() > 64
            || !method_raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return None;
        }
        let method = reqwest::Method::from_bytes(method_raw.as_bytes()).ok()?;
        // Same forbidden set as the facade: workerd fetch refuses these
        // outright, and a provider-side pass would be a protocol bypass.
        if matches!(method.as_str(), "CONNECT" | "TRACE" | "TRACK") {
            return None;
        }
        let timeout_ms = header_str(request.headers(), "x-of-mtls-timeout-ms")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(crate::mtls::MTLS_DEFAULT_TIMEOUT.as_millis() as u64);
        let timeout = std::time::Duration::from_millis(
            timeout_ms.clamp(1, crate::mtls::MTLS_MAX_TIMEOUT.as_millis() as u64),
        );
        let allow_non_public =
            header_str(request.headers(), "x-of-mtls-allow-nonpublic").as_deref() == Some("1");
        Some(crate::mtls::MtlsRequestMeta {
            url,
            method,
            timeout,
            allow_non_public,
        })
    })() {
        Some(meta) => meta,
        None => {
            tracing::warn!(binding_id, "mtls request denied: bad metadata");
            return error_response(
                "BINDING_PROTOCOL_ERROR",
                StatusCode::BAD_REQUEST,
                false,
                false,
            );
        }
    };

    // Tenant headers: re-filter at the trust boundary — internal
    // namespaces and hop-by-hop/framing never leave the provider, and
    // the block stays inside the relay byte budget.
    let nominated = connection_nominated(request.headers());
    let mut relay_headers: Vec<(String, String)> = Vec::new();
    let mut header_bytes = 0usize;
    for (name, value) in request.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if header_blocked(&lower) || nominated.contains(&lower) {
            continue;
        }
        let Ok(value) = value.to_str() else {
            return error_response(
                "BINDING_PROTOCOL_ERROR",
                StatusCode::BAD_REQUEST,
                false,
                false,
            );
        };
        header_bytes += name.as_str().len() + value.len();
        relay_headers.push((lower, value.to_string()));
    }
    if relay_headers.len() > crate::mtls::MTLS_MAX_HEADER_COUNT
        || header_bytes > crate::mtls::MTLS_MAX_HEADERS_BYTES
    {
        return error_response(
            "BINDING_LIMIT_EXCEEDED",
            StatusCode::PAYLOAD_TOO_LARGE,
            false,
            false,
        );
    }

    // Body framing is decided from the inbound wire request, not
    // guessed: a body-less GET/HEAD must not grow a chunked body, and a
    // sized body keeps its declared length instead of being re-framed
    // as chunked (some upstreams require content-length).
    //
    // Reject conflicting framing (RFC 9112 section 6.1): a request
    // carrying both Content-Length and Transfer-Encoding is ambiguous
    // and must not be relayed upstream with both framing signals.
    if request.headers().contains_key(header::CONTENT_LENGTH)
        && request.headers().contains_key(header::TRANSFER_ENCODING)
    {
        tracing::warn!(
            binding_id,
            "mtls request denied: conflicting framing headers"
        );
        return error_response(
            "BINDING_PROTOCOL_ERROR",
            StatusCode::BAD_REQUEST,
            false,
            false,
        );
    }
    let chunked = request
        .headers()
        .get(header::TRANSFER_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let declared_len = if chunked {
        None
    } else {
        request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
    };
    let has_body = declared_len.is_some_and(|len| len > 0) || chunked;

    // Stream the request body upstream — never buffered. Data frames
    // only; trailers are dropped (h1 upstreams cannot carry them).
    let body = if has_body {
        use futures_util::StreamExt as _;
        let stream = http_body_util::BodyStream::new(request.into_body()).filter_map(|frame| {
            std::future::ready(match frame {
                Ok(frame) => frame.into_data().ok().map(Ok::<_, std::io::Error>),
                Err(err) => Some(Err(std::io::Error::other(err))),
            })
        });
        Some(reqwest::Body::wrap_stream(stream))
    } else {
        None
    };
    let content_length = if has_body { declared_len } else { None };

    match backend
        .execute(&ctx, &meta, &relay_headers, body, content_length)
        .await
    {
        Ok(upstream) => {
            let response_nominated = connection_nominated(&upstream.headers);
            let mut builder = Response::builder().status(upstream.status);
            for (name, value) in upstream.headers.iter() {
                let lower = name.as_str().to_ascii_lowercase();
                // The upstream must never smuggle internal namespaces or
                // hop-by-hop bytes back at the tenant; content-length is
                // kept — the body passes through untransformed.
                if response_nominated.contains(&lower) {
                    continue;
                }
                if header_blocked(&lower) && lower != "content-length" {
                    continue;
                }
                builder = builder.header(name.as_str(), value.as_bytes());
            }
            builder
                .body(Body::from_stream(upstream.body.bytes_stream()))
                .unwrap_or_else(|_| {
                    error_response(
                        "INTERNAL_ERROR",
                        StatusCode::INTERNAL_SERVER_ERROR,
                        false,
                        false,
                    )
                })
        }
        Err(err) => {
            tracing::warn!(binding_id, error = %err, "mtls upstream failed");
            error_response(
                err.code(),
                err.status(),
                err.retryable_in(ResourceKind::Mtls),
                err.result_unknown(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::connection_nominated;
    use axum::http::{header, HeaderMap, HeaderValue};

    #[test]
    fn connection_nominated_parses_all_values() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::CONNECTION,
            HeaderValue::from_static("x-custom-hop, X-Second-Hop"),
        );
        headers.append(header::CONNECTION, HeaderValue::from_static("x-third-hop"));
        headers.append(
            header::CONNECTION,
            HeaderValue::from_bytes(b"x-fourth-hop, \xff").unwrap(),
        );
        let nominated = connection_nominated(&headers);
        for name in [
            "x-custom-hop",
            "x-second-hop",
            "x-third-hop",
            "x-fourth-hop",
        ] {
            assert!(nominated.contains(name), "{name}");
        }
        assert!(!nominated.contains(""));
    }
}
