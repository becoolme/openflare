//! Workers Cache purge admin — loopback control-listener endpoint used by
//! the control plane to invalidate cached responses by tag, path prefix,
//! worker, or everything. Trust model: the control listener is
//! loopback-only by config, and `OF_CACHE_PURGE_TOKEN` is a second,
//! explicit gate. Without the env token the route is not mounted at all
//! (fail closed), so an old process cannot be purged accidentally.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use bytes::Bytes;
use serde::Deserialize;

#[derive(Clone)]
pub struct AdminState {
    pub store: Arc<crate::wc::Store>,
    pub token: Arc<str>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PurgeRequest {
    tenant_id: String,
    #[serde(default)]
    worker_id: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    path_prefix: Option<String>,
    #[serde(default)]
    all: Option<bool>,
}

pub fn router(state: AdminState) -> Router {
    Router::new()
        .route("/internal/cache/purge", post(purge))
        .route("/internal/cache/entry", post(entry))
        // The entry body is base64 JSON; allow the host's per-entry cap plus
        // header/encoding overhead (axum defaults to 2 MiB).
        .layer(DefaultBodyLimit::max(
            crate::wc::MAX_ENTRY_BYTES / 3 * 4 + (1 << 20),
        ))
        .with_state(state)
}

pub(crate) fn token_ok(want: &str, got: &str) -> bool {
    if want.len() != got.len() {
        return false;
    }
    want.bytes()
        .zip(got.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

async fn purge(
    State(state): State<AdminState>,
    headers: HeaderMap,
    req: Json<PurgeRequest>,
) -> Response {
    let got = headers
        .get("x-of-cache-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !token_ok(&state.token, got) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "forbidden"})),
        )
            .into_response();
    }
    let req = req.0;
    if !valid_id(&req.tenant_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid tenantId"})),
        )
            .into_response();
    }
    let modes = [
        req.worker_id.is_some(),
        req.tags.is_some(),
        req.path_prefix.is_some(),
        req.all.unwrap_or(false),
    ]
    .into_iter()
    .filter(|v| *v)
    .count();
    if modes != 1 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "exactly one of workerId/tags/pathPrefix/all"})),
        )
            .into_response();
    }
    let purged = if let Some(worker) = &req.worker_id {
        if !valid_id(worker) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid workerId"})),
            )
                .into_response();
        }
        state
            .store
            .purge_worker_tiered(&req.tenant_id, worker)
            .await
    } else if let Some(tags) = &req.tags {
        if tags.is_empty() || tags.len() > crate::wc::MAX_TAGS {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid tags"})),
            )
                .into_response();
        }
        state.store.purge_tags_tiered(&req.tenant_id, tags).await
    } else if let Some(prefix) = &req.path_prefix {
        if !prefix.starts_with('/') || prefix.len() > 2048 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "pathPrefix must start with /"})),
            )
                .into_response();
        }
        state
            .store
            .purge_prefix_tiered(&req.tenant_id, prefix)
            .await
    } else {
        state.store.purge_all_tiered(&req.tenant_id).await
    };
    let (entries, stored_bytes, _) = state.store.stats();
    crate::metrics::registry().set("of_host_cache_entries", &[], entries as f64);
    crate::metrics::registry().set("of_host_cache_bytes", &[], stored_bytes as f64);
    match purged {
        Ok(purged) => (
            StatusCode::OK,
            Json(serde_json::json!({ "purged": purged })),
        )
            .into_response(),
        // A shared-tier failure must not be reported as a successful
        // purge of the local count: entries on other pods may still be
        // served until TTL. Report a retryable 5xx (never a 4xx, which
        // callers treat as a malformed request) with a fixed phrase, and
        // keep the backend detail in the server log only. The local purge
        // already ran and purge is idempotent, so the caller may retry.
        Err(error) => {
            tracing::warn!(
                error = %error,
                "workers cache shared tier purge failed; local purge may have applied, retry required"
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "shared cache purge failed"})),
            )
                .into_response()
        }
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum EntryOp {
    Lookup,
    Store,
}

/// A3 host half: lookup/store for one configured `ctx.exports` entrypoint.
/// The per-worker platform shim injects the resolved scope/config (the same
/// trust model as the purge shim); the host applies the normal cache policy
/// and tiering. Unknown/invalid shapes fail closed.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EntryRequest {
    tenant_id: String,
    worker_id: String,
    version_id: String,
    #[serde(default)]
    cross_version: bool,
    #[serde(default)]
    include_query: Vec<String>,
    #[serde(default)]
    exclude_query: Vec<String>,
    entrypoint: String,
    op: EntryOp,
    method: String,
    uri: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    response_headers: Vec<(String, String)>,
    #[serde(default)]
    body: Option<String>,
}

fn bad(msg: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"error": msg})),
    )
        .into_response()
}

fn header_map(pairs: &[(String, String)]) -> Option<HeaderMap> {
    if pairs.len() > 256 {
        return None;
    }
    let mut out = HeaderMap::new();
    for (name, value) in pairs {
        if name.is_empty() || name.len() > 256 || value.len() > 8192 {
            return None;
        }
        let name = HeaderName::from_bytes(name.as_bytes()).ok()?;
        let value = HeaderValue::from_str(value).ok()?;
        out.append(name, value);
    }
    Some(out)
}

fn query_names(names: &[String]) -> bool {
    names.len() <= 64 && names.iter().all(|n| valid_id(n) && n.len() <= 128)
}

fn version_from(s: &str) -> Version {
    match s {
        "HTTP/1.0" => Version::HTTP_10,
        "HTTP/2" | "HTTP/2.0" => Version::HTTP_2,
        _ => Version::HTTP_11,
    }
}

fn version_str(v: Version) -> &'static str {
    match v {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2",
        _ => "HTTP/1.1",
    }
}

async fn entry(
    State(state): State<AdminState>,
    headers: HeaderMap,
    req: Json<EntryRequest>,
) -> Response {
    let got = headers
        .get("x-of-cache-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !token_ok(&state.token, got) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "forbidden"})),
        )
            .into_response();
    }
    let req = req.0;
    if !valid_id(&req.tenant_id)
        || !valid_id(&req.worker_id)
        || !valid_id(&req.version_id)
        || !valid_id(&req.entrypoint)
    {
        return bad("invalid scope");
    }
    if !query_names(&req.include_query) || !query_names(&req.exclude_query) {
        return bad("invalid query filter");
    }
    if req.uri.is_empty() || req.uri.len() > 8192 {
        return bad("invalid uri");
    }
    let Ok(uri) = req.uri.parse::<Uri>() else {
        return bad("invalid uri");
    };
    let Ok(method) = Method::from_bytes(req.method.as_bytes()) else {
        return bad("invalid method");
    };
    if !matches!(method, Method::GET | Method::HEAD) {
        return bad("method not cacheable");
    }
    let Some(req_headers) = header_map(&req.headers) else {
        return bad("invalid headers");
    };
    let scope = crate::wc_entry::Scope {
        tenant_id: &req.tenant_id,
        worker_id: &req.worker_id,
        version_id: &req.version_id,
        cross_version: req.cross_version,
        include_query: &req.include_query,
        exclude_query: &req.exclude_query,
        entrypoint: &req.entrypoint,
    };
    let now = std::time::SystemTime::now();
    match req.op {
        EntryOp::Lookup => {
            let hit = crate::wc_entry::lookup(
                &state.store,
                &scope,
                &crate::wc_entry::LookupInput {
                    method: &method,
                    uri: &uri,
                    headers: &req_headers,
                },
                now,
            );
            match hit {
                Some(entry) => {
                    let body = base64::engine::general_purpose::STANDARD.encode(&entry.body);
                    let out_headers: Vec<(String, String)> = entry
                        .headers
                        .iter()
                        .filter_map(|(n, v)| {
                            v.to_str()
                                .ok()
                                .map(|v| (n.as_str().to_string(), v.to_string()))
                        })
                        .collect();
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "hit": true,
                            "status": entry.status.as_u16(),
                            "version": version_str(entry.version),
                            "headers": out_headers,
                            "body": body,
                        })),
                    )
                        .into_response()
                }
                None => (StatusCode::OK, Json(serde_json::json!({"hit": false}))).into_response(),
            }
        }
        EntryOp::Store => {
            let Some(status) = req.status.and_then(|s| StatusCode::from_u16(s).ok()) else {
                return bad("invalid status");
            };
            let Some(resp_headers) = header_map(&req.response_headers) else {
                return bad("invalid responseHeaders");
            };
            let Some(body) = req.body else {
                return bad("missing body");
            };
            if body.is_empty() || body.len() > crate::wc::MAX_ENTRY_BYTES / 3 * 4 + 4 {
                return bad("body too large");
            }
            let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes())
            else {
                return bad("invalid body");
            };
            if bytes.len() > crate::wc::MAX_ENTRY_BYTES {
                return bad("body too large");
            }
            let version = version_from(req.version.as_deref().unwrap_or("HTTP/1.1"));
            crate::wc_entry::store(
                &state.store,
                &scope,
                crate::wc_entry::StoreInput {
                    method: &method,
                    uri: &uri,
                    request_headers: &req_headers,
                    status,
                    version,
                    response_headers: &resp_headers,
                    body: Bytes::from(bytes),
                },
                now,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use bytes::Bytes;
    use std::time::{Duration, SystemTime};
    use tower::ServiceExt;

    fn state() -> (AdminState, Arc<crate::wc::Store>) {
        let store = Arc::new(crate::wc::Store::new());
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?";
        store.put(
            base,
            crate::wc::Entry {
                status: axum::http::StatusCode::OK,
                version: axum::http::Version::HTTP_11,
                headers: vec![],
                body: Bytes::from_static(b"x"),
                stored_at: SystemTime::now(),
                fresh_for: Duration::from_secs(60),
                stale_for: Duration::ZERO,
                swr_for: Duration::ZERO,
                no_cache: false,
                vary: vec![],
                tags: vec!["page".into()],
                size: 0,
            },
        );
        (
            AdminState {
                store: store.clone(),
                token: Arc::from("secret"),
            },
            store,
        )
    }

    async fn call_path(
        path: &str,
        state: AdminState,
        body: serde_json::Value,
        token: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::post(path).header("content-type", "application/json");
        if let Some(t) = token {
            req = req.header("x-of-cache-token", t);
        }
        let resp = router(state)
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::json!({})),
        )
    }

    async fn call(
        state: AdminState,
        body: serde_json::Value,
        token: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        call_path("/internal/cache/purge", state, body, token).await
    }

    #[tokio::test]
    async fn purge_requires_token_and_one_mode() {
        let (state, store) = state();
        let (s, _) = call(
            state.clone(),
            serde_json::json!({"tenantId":"t","all":true}),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        let (s, _) = call(
            state.clone(),
            serde_json::json!({"tenantId":"t"}),
            Some("secret"),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        let (s, body) = call(
            state.clone(),
            serde_json::json!({"tenantId":"t","workerId":"w"}),
            Some("secret"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body["purged"], 1);
        assert_eq!(store.stats().0, 0);
    }

    #[tokio::test]
    async fn purge_is_tenant_scoped() {
        let (state, store) = state();
        let (s, body) = call(
            state.clone(),
            serde_json::json!({"tenantId":"other","all":true}),
            Some("secret"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body["purged"], 0);
        assert_eq!(store.stats().0, 1);
    }

    #[tokio::test]
    async fn shared_purge_failure_is_not_reported_as_success() {
        use crate::wc_shared::{SharedError, SharedTier};
        struct PurgeDown;
        #[async_trait::async_trait]
        impl SharedTier for PurgeDown {
            async fn get(
                &self,
                _: &str,
                _: &HeaderMap,
                _: SystemTime,
            ) -> Result<Option<crate::wc::Entry>, SharedError> {
                Ok(None)
            }
            async fn put(&self, _: &str, _: &crate::wc::Entry) -> Result<(), SharedError> {
                Ok(())
            }
            async fn purge_worker(&self, _: &str, _: &str) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
            async fn purge_tags(&self, _: &str, _: &[String]) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
            async fn purge_prefix(&self, _: &str, _: &str) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
            async fn purge_all(&self, _: &str) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
        }
        // Dummy tenant "t" with a local entry: the old code reported the
        // local count with 200 even though the shared purge failed, so
        // other pods kept serving the entry until TTL.
        let store = Arc::new(crate::wc::Store::with_shared(Arc::new(PurgeDown)));
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?";
        store.put(
            base,
            crate::wc::Entry {
                status: axum::http::StatusCode::OK,
                version: axum::http::Version::HTTP_11,
                headers: vec![],
                body: Bytes::from_static(b"x"),
                stored_at: SystemTime::now(),
                fresh_for: Duration::from_secs(60),
                stale_for: Duration::ZERO,
                swr_for: Duration::ZERO,
                no_cache: false,
                vary: vec![],
                tags: vec!["page".into()],
                size: 0,
            },
        );
        let state = AdminState {
            store: store.clone(),
            token: Arc::from("secret"),
        };
        for body in [
            serde_json::json!({"tenantId":"t","workerId":"w"}),
            serde_json::json!({"tenantId":"t","tags":["page"]}),
            serde_json::json!({"tenantId":"t","pathPrefix":"/x"}),
            serde_json::json!({"tenantId":"t","all":true}),
        ] {
            let (s, resp_body) = call(state.clone(), body, Some("secret")).await;
            assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(resp_body["error"], "shared cache purge failed");
            assert!(
                resp_body.get("purged").is_none(),
                "failure must not report a purged count: {resp_body}"
            );
        }
    }

    #[tokio::test]
    async fn entry_roundtrip_scope_and_token() {
        let state = AdminState {
            store: Arc::new(crate::wc::Store::new()),
            token: Arc::from("secret"),
        };
        let base = serde_json::json!({
            "tenantId": "t",
            "workerId": "w",
            "versionId": "v1",
            "entrypoint": "api",
            "method": "GET",
            "uri": "/x",
        });
        let mut lookup = base.clone();
        lookup["op"] = "lookup".into();

        let (s, _) = call_path("/internal/cache/entry", state.clone(), lookup.clone(), None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        let (s, body) = call_path(
            "/internal/cache/entry",
            state.clone(),
            lookup.clone(),
            Some("secret"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body["hit"], false);

        let mut stored = base.clone();
        stored["op"] = "store".into();
        stored["status"] = 200.into();
        stored["version"] = "HTTP/1.1".into();
        stored["responseHeaders"] = serde_json::json!([["cache-control", "max-age=60"]]);
        stored["body"] = "aGk=".into();
        let (s, _) = call_path(
            "/internal/cache/entry",
            state.clone(),
            stored,
            Some("secret"),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);

        let (s, body) = call_path(
            "/internal/cache/entry",
            state.clone(),
            lookup.clone(),
            Some("secret"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body["hit"], true);
        assert_eq!(body["body"], "aGk=");

        let mut other = lookup.clone();
        other["entrypoint"] = "other".into();
        let (_, body) = call_path(
            "/internal/cache/entry",
            state.clone(),
            other,
            Some("secret"),
        )
        .await;
        assert_eq!(body["hit"], false);

        let mut post = base;
        post["op"] = "lookup".into();
        post["method"] = "POST".into();
        let (s, _) = call_path("/internal/cache/entry", state, post, Some("secret")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn entry_store_refuses_request_no_store() {
        let state = AdminState {
            store: Arc::new(crate::wc::Store::new()),
            token: Arc::from("secret"),
        };
        let mut lookup = serde_json::json!({
            "tenantId": "t",
            "workerId": "w",
            "versionId": "v1",
            "entrypoint": "api",
            "op": "lookup",
            "method": "GET",
            "uri": "/x",
        });
        let mut stored = lookup.clone();
        stored["op"] = "store".into();
        stored["status"] = 200.into();
        stored["version"] = "HTTP/1.1".into();
        stored["responseHeaders"] = serde_json::json!([["cache-control", "public, max-age=60"]]);
        stored["body"] = "aGk=".into();
        // The client-controlled request directive arrives on the same
        // header list the shim forwards. Split it over two field lines to
        // cover the repeated-field form as well.
        stored["headers"] = serde_json::json!([
            ["cache-control", "max-age=60"],
            ["cache-control", "no-store"],
        ]);

        let (s, _) = call_path(
            "/internal/cache/entry",
            state.clone(),
            stored.clone(),
            Some("secret"),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        assert_eq!(
            state.store.stats().0,
            0,
            "request no-store must be refused before put_tiered"
        );

        lookup["headers"] = serde_json::json!([]);
        let (_, body) = call_path(
            "/internal/cache/entry",
            state.clone(),
            lookup.clone(),
            Some("secret"),
        )
        .await;
        assert_eq!(body["hit"], false, "nothing may be stored: {body}");

        // Without the request directive the response is storable, so the
        // refusal above is caused by no-store and not by the fixture.
        stored["headers"] = serde_json::json!([]);
        let (s, _) = call_path(
            "/internal/cache/entry",
            state.clone(),
            stored.clone(),
            Some("secret"),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        assert_eq!(state.store.stats().0, 1);

        let (_, body) = call_path(
            "/internal/cache/entry",
            state.clone(),
            lookup.clone(),
            Some("secret"),
        )
        .await;
        assert_eq!(body["hit"], true);
        assert_eq!(body["body"], "aGk=");

        // A revalidation-only directive still allows storage; only no-store
        // forbids it. Use a different path so the entry count is unambiguous.
        let mut no_cache = stored;
        no_cache["op"] = "store".into();
        no_cache["headers"] = serde_json::json!([["cache-control", "no-cache"]]);
        no_cache["uri"] = "/y".into();
        let (s, _) = call_path(
            "/internal/cache/entry",
            state.clone(),
            no_cache,
            Some("secret"),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        assert_eq!(state.store.stats().0, 2);
    }
}
