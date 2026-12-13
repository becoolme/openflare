//! A3 host half: the per-entrypoint cache used by the workerd fork's
//! `ctx.exports` decorator.
//!
//! This module is pure policy over the shared [`crate::wc::Store`]: the same
//! key format, TTL/Vary/tag evaluation and (optional) shared upper tier as
//! the public ingress, but scoped to one configured named entrypoint. The
//! fork calls a per-worker control endpoint that wraps these functions; that
//! endpoint and the fork hook land in later changes.
//!
//! Security: the scope (tenant/worker/version/entrypoint) is resolved by the
//! host from the signed snapshot, never from the caller. A stale or
//! `stale-while-revalidate` entry is reported as a miss here so the fork runs
//! the entrypoint; never return an expired body as a hit.

use axum::http::{HeaderMap, Method, StatusCode, Uri, Version};
use bytes::Bytes;
use std::time::SystemTime;

/// Cache-relevant scope for one configured entrypoint of one worker version.
pub struct Scope<'a> {
    pub tenant_id: &'a str,
    pub worker_id: &'a str,
    pub version_id: &'a str,
    pub cross_version: bool,
    pub include_query: &'a [String],
    pub exclude_query: &'a [String],
    pub entrypoint: &'a str,
}

pub struct LookupInput<'a> {
    pub method: &'a Method,
    pub uri: &'a Uri,
    pub headers: &'a HeaderMap,
}

fn plan_for(scope: &Scope<'_>, method: &Method, uri: &Uri) -> Option<crate::wc::KeyPlan> {
    crate::wc::key_plan(
        scope.tenant_id,
        scope.worker_id,
        scope.version_id,
        scope.cross_version,
        scope.entrypoint,
        scope.include_query,
        scope.exclude_query,
        uri,
        method,
    )
}

/// Fresh hit only. `Updating`/`Stale`/`Expired` all mean "run the entrypoint";
/// serving a stale internal entry could bypass the worker's own refresh.
pub fn lookup(
    store: &crate::wc::Store,
    scope: &Scope<'_>,
    input: &LookupInput<'_>,
    now: SystemTime,
) -> Option<crate::wc::Entry> {
    let plan = plan_for(scope, input.method, input.uri)?;
    match store.get(&plan.key, input.headers, now) {
        crate::wc::Lookup::Hit(entry) => Some(entry),
        _ => None,
    }
}

pub struct StoreInput<'a> {
    pub method: &'a Method,
    pub uri: &'a Uri,
    pub request_headers: &'a HeaderMap,
    pub status: StatusCode,
    pub version: Version,
    pub response_headers: &'a HeaderMap,
    pub body: Bytes,
}

/// Store a freshly produced entrypoint response under the ingress policy.
/// Returns false when the request/response is not cacheable (non-GET/HEAD,
/// bypass, oversize, non-storable headers, ...). The caller still returns the
/// live response either way.
pub async fn store(
    store: &crate::wc::Store,
    scope: &Scope<'_>,
    input: StoreInput<'_>,
    now: SystemTime,
) -> bool {
    // Request no-store forbids storing any part of the response
    // (RFC 9111 §5.2.1.5), so refuse before deriving the key or evaluating
    // the response. no-cache/max-age=0 only bypass the lookup.
    if crate::wc::request_no_store(input.request_headers) {
        return false;
    }
    let Some(plan) = plan_for(scope, input.method, input.uri) else {
        return false;
    };
    let policy = crate::wc::evaluate(
        input.request_headers,
        input.status,
        input.response_headers,
        input.uri.path(),
    );
    if policy.bypass || input.body.len() > crate::wc::MAX_ENTRY_BYTES {
        return false;
    }
    let Some(headers) = crate::wc::storable_headers(input.response_headers) else {
        return false;
    };
    let entry = crate::wc::Entry {
        status: input.status,
        version: input.version,
        headers,
        body: input.body,
        stored_at: now,
        fresh_for: policy.ttl.unwrap_or_default(),
        stale_for: policy.stale_for,
        swr_for: policy.swr_for,
        no_cache: policy.no_cache,
        vary: crate::wc::vary_values(&policy.vary, input.request_headers),
        tags: policy.tags,
        size: 0,
    };
    store.put_tiered(&plan.key, entry).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    fn scope<'a>(entrypoint: &'a str) -> Scope<'a> {
        Scope {
            tenant_id: "t",
            worker_id: "w",
            version_id: "v1",
            cross_version: false,
            include_query: &[],
            exclude_query: &[],
            entrypoint,
        }
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (n, v) in pairs {
            h.insert(HeaderName::from_static(n), HeaderValue::from_static(v));
        }
        h
    }

    async fn store_ok(cache: &crate::wc::Store, entrypoint: &str, method: Method) -> bool {
        let uri: Uri = "/x?a=1".parse().unwrap();
        let req = headers(&[("accept", "json")]);
        let resp = headers(&[("cache-control", "max-age=60")]);
        store(
            cache,
            &scope(entrypoint),
            StoreInput {
                method: &method,
                uri: &uri,
                request_headers: &req,
                status: StatusCode::OK,
                version: Version::HTTP_11,
                response_headers: &resp,
                body: Bytes::from_static(b"hi"),
            },
            SystemTime::now(),
        )
        .await
    }

    #[tokio::test]
    async fn hit_is_scoped_to_the_entrypoint_and_version() {
        let cache = crate::wc::Store::new();
        assert!(store_ok(&cache, "api", Method::GET).await);
        let uri: Uri = "/x?a=1".parse().unwrap();
        let req = headers(&[]);
        let hit = lookup(
            &cache,
            &scope("api"),
            &LookupInput {
                method: &Method::GET,
                uri: &uri,
                headers: &req,
            },
            SystemTime::now(),
        );
        assert_eq!(hit.map(|e| e.body), Some(Bytes::from_static(b"hi")));
        assert!(lookup(
            &cache,
            &scope("other"),
            &LookupInput {
                method: &Method::GET,
                uri: &uri,
                headers: &req,
            },
            SystemTime::now(),
        )
        .is_none());
        let mut cross = scope("api");
        cross.cross_version = true;
        assert!(lookup(
            &cache,
            &cross,
            &LookupInput {
                method: &Method::GET,
                uri: &uri,
                headers: &req,
            },
            SystemTime::now(),
        )
        .is_none());
    }

    #[tokio::test]
    async fn non_get_and_set_cookie_are_not_stored() {
        let cache = crate::wc::Store::new();
        assert!(!store_ok(&cache, "api", Method::POST).await);

        let uri: Uri = "/x".parse().unwrap();
        let req = headers(&[]);
        let resp = headers(&[("cache-control", "max-age=60"), ("set-cookie", "a=b")]);
        assert!(
            !store(
                &cache,
                &scope("api"),
                StoreInput {
                    method: &Method::GET,
                    uri: &uri,
                    request_headers: &req,
                    status: StatusCode::OK,
                    version: Version::HTTP_11,
                    response_headers: &resp,
                    body: Bytes::from_static(b"x"),
                },
                SystemTime::now(),
            )
            .await
        );
    }

    #[tokio::test]
    async fn request_no_store_is_not_stored_but_no_cache_is() {
        let cache = crate::wc::Store::new();
        let uri: Uri = "/nc".parse().unwrap();
        let resp = headers(&[("cache-control", "max-age=60")]);

        let no_store = headers(&[("cache-control", "no-store")]);
        assert!(
            !store(
                &cache,
                &scope("api"),
                StoreInput {
                    method: &Method::GET,
                    uri: &uri,
                    request_headers: &no_store,
                    status: StatusCode::OK,
                    version: Version::HTTP_11,
                    response_headers: &resp,
                    body: Bytes::from_static(b"no-store"),
                },
                SystemTime::now(),
            )
            .await
        );
        assert_eq!(cache.stats().0, 0, "request no-store forbids storage");

        // Repeat Cache-Control field lines are equivalent to one
        // comma-separated value (RFC 9110 §5.2), so no-store on a later line
        // must refuse storage too.
        let mut split = HeaderMap::new();
        split.append(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("max-age=60"),
        );
        split.append(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store"),
        );
        assert!(
            !store(
                &cache,
                &scope("api"),
                StoreInput {
                    method: &Method::GET,
                    uri: &uri,
                    request_headers: &split,
                    status: StatusCode::OK,
                    version: Version::HTTP_11,
                    response_headers: &resp,
                    body: Bytes::from_static(b"split"),
                },
                SystemTime::now(),
            )
            .await
        );
        assert_eq!(cache.stats().0, 0, "split no-store forbids storage");

        let no_cache = headers(&[("cache-control", "no-cache")]);
        assert!(
            store(
                &cache,
                &scope("api"),
                StoreInput {
                    method: &Method::GET,
                    uri: &uri,
                    request_headers: &no_cache,
                    status: StatusCode::OK,
                    version: Version::HTTP_11,
                    response_headers: &resp,
                    body: Bytes::from_static(b"no-cache"),
                },
                SystemTime::now(),
            )
            .await,
            "request no-cache bypasses lookup but remains storable"
        );
        assert_eq!(cache.stats().0, 1);
    }

    #[tokio::test]
    async fn vary_mismatch_misses() {
        let cache = crate::wc::Store::new();
        let uri: Uri = "/v".parse().unwrap();
        let req = headers(&[("accept", "json")]);
        let resp = headers(&[("cache-control", "max-age=60"), ("vary", "accept")]);
        assert!(
            store(
                &cache,
                &scope("api"),
                StoreInput {
                    method: &Method::GET,
                    uri: &uri,
                    request_headers: &req,
                    status: StatusCode::OK,
                    version: Version::HTTP_11,
                    response_headers: &resp,
                    body: Bytes::from_static(b"v"),
                },
                SystemTime::now(),
            )
            .await
        );
        let other = headers(&[("accept", "text")]);
        assert!(lookup(
            &cache,
            &scope("api"),
            &LookupInput {
                method: &Method::GET,
                uri: &uri,
                headers: &other,
            },
            SystemTime::now(),
        )
        .is_none());
        assert!(lookup(
            &cache,
            &scope("api"),
            &LookupInput {
                method: &Method::GET,
                uri: &uri,
                headers: &req,
            },
            SystemTime::now(),
        )
        .is_some());
    }

    #[tokio::test]
    async fn worker_purge_clears_the_entrypoint() {
        let cache = crate::wc::Store::new();
        assert!(store_ok(&cache, "api", Method::GET).await);
        cache.purge_worker("t", "w");
        let uri: Uri = "/x?a=1".parse().unwrap();
        let req = headers(&[]);
        assert!(lookup(
            &cache,
            &scope("api"),
            &LookupInput {
                method: &Method::GET,
                uri: &uri,
                headers: &req,
            },
            SystemTime::now(),
        )
        .is_none());
    }
}
