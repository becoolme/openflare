//! Opt-in HTTP promotion endpoint for a of-sql follower.
//!
//! Mounted only when `follower.promoteWriterDbRoot` is configured. It exists so
//! a cell-controller (or operator) can request the same CAS/adoption as
//! `of-sql promote` without shelling out. The follower process is the only
//! component that already holds the verified generation and object-store
//! credentials.
//!
//! Auth is the shared of-sql service HMAC (`x-of-sql-auth`) signed over this
//! path with no `x-of-epoch`/`x-of-seq` headers.

use axum::extract::{DefaultBodyLimit, Path as AxumPath, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Json;
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::Semaphore;

use crate::follower::{Follower, FollowerError};
use crate::persist::{PersistError, Persister};
use crate::wire::{read_body, BodyReadError, DEFAULT_BODY_READ_TIMEOUT};

/// Hard bound on a promote request body. Enforced before the body is read
/// (Content-Length precheck, the router's `DefaultBodyLimit` layer and the
/// bounded read in the handler), not after it has been buffered, so an
/// unauthenticated peer can never make the process buffer more than this
/// per request.
pub const MAX_BODY: usize = 4 * 1024;

/// Concurrent promote requests admitted to the pre-authentication body read
/// and service-auth check. Promotion itself is serialized by the `busy`
/// mutex; this separate small pool (like the transfer-ingress pool in
/// `wire.rs`) only bounds how many unauthenticated peers can be buffering a
/// body or spending HMAC work at once: at most `MAX_CONCURRENT * MAX_BODY`
/// bytes are buffered for promote requests.
pub const MAX_CONCURRENT: usize = 4;

#[derive(Clone)]
struct PromoteState {
    follower: Arc<Follower>,
    persister: Arc<Persister>,
    auth: crate::service::ServiceAuth,
    /// One promotion at a time. The manifest CAS is already atomic, but the
    /// local adoption copy must not race another promote on this process.
    busy: Arc<tokio::sync::Mutex<()>>,
    /// Pre-authentication concurrency bound; see [`MAX_CONCURRENT`]. Held
    /// only across the body read and auth check, never across promotion.
    permits: Arc<Semaphore>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PromoteBody {
    #[serde(default)]
    expected_epoch: Option<u64>,
    #[serde(default)]
    expected_lsn: Option<u64>,
    #[serde(default)]
    generation: Option<String>,
}

/// Router to merge into the follower listener.
pub fn router(
    follower: Arc<Follower>,
    persister: Arc<Persister>,
    auth: crate::service::ServiceAuth,
) -> axum::Router {
    axum::Router::new()
        .route("/internal/dbs/{id}/promote", post(promote))
        // Backstop for the handler's own bounded read: no extractor or
        // future body read on this route can buffer more than MAX_BODY.
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(PromoteState {
            follower,
            persister,
            auth,
            busy: Arc::new(tokio::sync::Mutex::new(())),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT)),
        })
}

fn err(status: StatusCode, code: &'static str, msg: &str) -> Response {
    (
        status,
        Json(serde_json::json!({
            "success": false,
            "error": code,
            "message": msg,
        })),
    )
        .into_response()
}

async fn promote(
    State(state): State<PromoteState>,
    AxumPath(id): AxumPath<String>,
    request: Request,
) -> Response {
    // Content-Length precheck, as on the replica query handler: refuse a
    // declared oversize body without reading it, taking a permit, or doing
    // any authentication work.
    if let Some(cl) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > MAX_BODY {
            return err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "OF_PROMOTE_OVERSIZED",
                "promote body exceeds the bound",
            );
        }
    }
    if id != state.follower.database_id() {
        return err(
            StatusCode::NOT_FOUND,
            "OF_PROMOTE_UNKNOWN_DB",
            "database is not replicated by this follower",
        );
    }
    // Bounded pre-authentication concurrency, taken before a single body
    // byte is read. Excess requests are refused rather than buffered and
    // HMAC-checked. The permit is released right after authentication;
    // `busy` below serializes the actual promotion.
    let permit = match state.permits.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "OF_PROMOTE_TOO_MANY_REQUESTS",
                "too many promote requests in progress",
            )
        }
    };
    let headers = request.headers().clone();
    // Bounded read, as on the replica query handler: at most MAX_BODY bytes
    // are buffered (a chunked body without Content-Length is refused as
    // soon as it exceeds the cap), and a peer that stalls or drips the body
    // is cut off at the deadline instead of holding the permit forever.
    let body = match read_body(request.into_body(), MAX_BODY, DEFAULT_BODY_READ_TIMEOUT).await {
        Ok(body) => body,
        Err(BodyReadError::TooLarge) => {
            return err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "OF_PROMOTE_OVERSIZED",
                "promote body exceeds the bound",
            )
        }
        Err(BodyReadError::TimedOut) => {
            return err(
                StatusCode::REQUEST_TIMEOUT,
                "OF_PROMOTE_TIMEOUT",
                "promote body read timed out",
            )
        }
    };
    let path = format!("/internal/dbs/{id}/promote");
    if !state.auth.verify(&headers, &Method::POST, &path, &body) {
        return err(
            StatusCode::UNAUTHORIZED,
            "OF_PROMOTE_UNAUTHORIZED",
            "invalid service auth",
        );
    }
    drop(permit);
    let request: PromoteBody = if body.is_empty() {
        PromoteBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                return err(
                    StatusCode::BAD_REQUEST,
                    "OF_PROMOTE_MALFORMED",
                    "promote body is not valid JSON",
                )
            }
        }
    };

    let _guard = match state.busy.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
            return err(
                StatusCode::CONFLICT,
                "OF_PROMOTE_BUSY",
                "another promotion is in progress on this follower",
            )
        }
    };
    let follower = state.follower.clone();
    let persister = state.persister.clone();
    let db = follower.database_id().to_string();
    let task_db = db.clone();
    let task = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, FollowerError> {
        let plan = follower.promotion_plan()?;
        if let Some(epoch) = request.expected_epoch {
            if request.expected_lsn != Some(plan.expected_lsn) || epoch != plan.expected_epoch {
                return Err(FollowerError::Corrupt(
                    "promote expected epoch/lsn does not match the follower plan".into(),
                ));
            }
        } else if request.expected_lsn.is_some() {
            return Err(FollowerError::Corrupt(
                "promote expected epoch/lsn must be supplied together".into(),
            ));
        }
        if let Some(generation) = &request.generation {
            if generation != &plan.generation {
                return Err(FollowerError::Corrupt(
                    "promote generation does not match the follower generation".into(),
                ));
            }
        }
        let outcome = follower.promote(&persister)?;
        let mut handle = outcome.handle.clone();
        let released = persister
            .release(&task_db, &mut handle, persister.clock().now_ms())
            .is_ok();
        Ok(serde_json::json!({
            "success": true,
            "previousEpoch": outcome.previous_epoch,
            "previousLsn": outcome.previous_lsn,
            "epoch": outcome.epoch,
            "lsn": outcome.lsn,
            "resumed": outcome.resumed,
            "released": released,
        }))
    })
    .await;

    match task {
        Ok(Ok(v)) => {
            tracing::info!(db = %db, result = %v, "follower promotion committed");
            Json(v).into_response()
        }
        Ok(Err(e)) => {
            tracing::warn!(db = %db, error = %e, "follower promotion failed");
            promote_error(e)
        }
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "OF_PROMOTE_FAILED",
            &format!("promote task failed: {e}"),
        ),
    }
}

fn promote_error(e: FollowerError) -> Response {
    match e {
        FollowerError::NotReady => err(
            StatusCode::CONFLICT,
            "OF_PROMOTE_NOT_READY",
            "follower is not caught up or has no generation",
        ),
        FollowerError::Tombstoned => err(
            StatusCode::CONFLICT,
            "OF_PROMOTE_TOMBSTONED",
            "database is tombstoned",
        ),
        FollowerError::Promotion(PersistError::ManifestChanged { .. }) => err(
            StatusCode::CONFLICT,
            "OF_PROMOTE_MANIFEST_CHANGED",
            "manifest moved; re-sync the follower and retry",
        ),
        FollowerError::Promotion(PersistError::Tombstoned) => err(
            StatusCode::CONFLICT,
            "OF_PROMOTE_TOMBSTONED",
            "database is tombstoned",
        ),
        FollowerError::Promotion(PersistError::InvalidGeneration(_))
        | FollowerError::Corrupt(_) => err(
            StatusCode::CONFLICT,
            "OF_PROMOTE_INVALID",
            "follower generation or request is invalid",
        ),
        FollowerError::Promotion(PersistError::Store(_)) | FollowerError::Store(_) => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "OF_PROMOTE_UNAVAILABLE",
            "object store unavailable",
        ),
        other => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "OF_PROMOTE_FAILED",
            &other.to_string(),
        ),
    }
}
