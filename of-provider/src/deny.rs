//! Permit-exhaustion refusals, per binding family.
//!
//! Split out of `server.rs` to keep the dispatch file inside its
//! file-size budget. The refusal must carry the semantics of the binding
//! family being called — the facades parse each family differently (D1
//! reads `success:false` at HTTP 200, the queue reads `{error:...}` with
//! a status, KV/R2/PG/assets read the typed envelope plus
//! `x-open-compute-error-code`). Emitting `KV_BUSY`/`R2_OVERLOADED` on a
//! D1 or queue call made the facade parse the wrong shape.

use crate::error::error_response;
use crate::server::{
    d1_dump_error, d1_wire_error, k2_wire_error, queue_wire_error, vectorize_wire_error,
};
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;

/// RV-R28 #2: the refusal on permit exhaustion must carry the
/// semantics of the binding family being called — the facade parses
/// each family differently (D1 reads `success:false` at HTTP 200, the
/// queue reads `{error:…}` with a status, KV/R2/PG/assets read the
/// typed envelope plus `x-open-compute-error-code`). Emitting
/// `KV_BUSY`/`R2_OVERLOADED` on a D1 or queue call made the facade
/// parse the wrong shape.
pub(crate) fn permit_denied_response(path: &str) -> Response<Body> {
    if path.starts_with("/internal/bindings/v1/kv/") {
        error_response("KV_BUSY", StatusCode::TOO_MANY_REQUESTS, true, false)
    } else if path.starts_with("/internal/bindings/v1/r2/") {
        error_response("R2_OVERLOADED", StatusCode::TOO_MANY_REQUESTS, true, false)
    } else if path.starts_with("/internal/bindings/v1/d1/") {
        if path.ends_with("/dump") {
            d1_dump_error("provider busy; retry")
        } else {
            d1_wire_error("provider busy; retry")
        }
    } else if path.starts_with("/internal/bindings/v1/queue/") {
        queue_wire_error(StatusCode::TOO_MANY_REQUESTS, "provider busy; retry")
    } else if path.starts_with("/internal/bindings/v1/k2/") {
        k2_wire_error(
            StatusCode::TOO_MANY_REQUESTS,
            "OVERLOADED",
            "provider busy; retry",
            true,
        )
    } else if path.starts_with("/internal/bindings/v1/vectorize/") {
        vectorize_wire_error(StatusCode::TOO_MANY_REQUESTS, 3059, "provider busy; retry")
    } else if path.starts_with("/internal/bindings/v1/pg/") {
        error_response(
            "PG_RATE_LIMITED",
            StatusCode::TOO_MANY_REQUESTS,
            true,
            false,
        )
    } else if path.starts_with("/internal/bindings/v1/mtls/") {
        error_response(
            "MTLS_UPSTREAM_ERROR",
            StatusCode::TOO_MANY_REQUESTS,
            true,
            false,
        )
    } else if path.starts_with("/internal/assets/v1/") {
        // `ASSET_STORAGE_UNAVAILABLE` is on the facade's error-code
        // allowlist — a foreign code would still parse as this one.
        error_response(
            "ASSET_STORAGE_UNAVAILABLE",
            StatusCode::SERVICE_UNAVAILABLE,
            true,
            false,
        )
    } else {
        error_response(
            "RESOURCE_UNAVAILABLE",
            StatusCode::TOO_MANY_REQUESTS,
            true,
            false,
        )
    }
}
