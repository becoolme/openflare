//! Traffic analytics collection admin endpoint. It is mounted only on
//! the loopback control listener and only when an explicit shared token
//! exists; the endpoint is read-and-delete because the cell collector is
//! the sole consumer of minute buckets.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};

#[derive(Clone)]
pub struct TrafficAdminState {
    pub analytics: Arc<crate::traffic::TrafficAnalytics>,
    pub token: Arc<str>,
}

pub fn router(state: TrafficAdminState) -> Router {
    Router::new()
        .route("/internal/traffic/collect", post(collect))
        .with_state(state)
}

async fn collect(State(state): State<TrafficAdminState>, headers: HeaderMap) -> Response {
    let got = headers
        .get("x-of-traffic-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !crate::wc_admin::token_ok(&state.token, got) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "forbidden"})),
        )
            .into_response();
    }
    Json(state.analytics.collect().await).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    #[tokio::test]
    async fn collection_endpoint_is_token_gated() {
        let state = TrafficAdminState {
            analytics: crate::traffic::TrafficAnalytics::new(Default::default()),
            token: Arc::from("secret"),
        };
        let app = router(state);

        let unauthenticated = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/internal/traffic/collect")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthenticated.status(), StatusCode::FORBIDDEN);

        let authenticated = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/internal/traffic/collect")
                    .header("x-of-traffic-token", "secret")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authenticated.status(), StatusCode::OK);
    }
}
