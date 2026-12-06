//! Health and version endpoints (`/livez`, `/startupz`, `/readyz`, `/version`) (`cmd/server/health.go`, `version/version.go`).

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::{Deserialize, Serialize};

use latchkey_datastore::PostgresStore;
use latchkey_engine::Holder;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildInfo {
    pub version: String,
    pub commit: String,
    pub built: String,
}

impl Default for BuildInfo {
    fn default() -> Self {
        Self {
            version: format!("v{VERSION}"),
            commit: option_env!("LATCHKEY_GIT_COMMIT")
                .unwrap_or("dev")
                .to_string(),
            built: option_env!("LATCHKEY_BUILD_TIME")
                .unwrap_or("unknown")
                .to_string(),
        }
    }
}

pub fn build_info() -> BuildInfo {
    BuildInfo::default()
}

pub fn startup_banner() -> String {
    let info = build_info();
    format!(
        "latchkey {} (commit {}, built {})",
        info.version, info.commit, info.built
    )
}

#[derive(Clone)]
pub struct HealthState {
    pub snapshots: Arc<Holder>,
    pub max_snapshot_age: Duration,
    pub pg_store: Option<PostgresStore>,
}

/// Mounts `/livez`, `/startupz`, `/readyz`, and `/version` onto an `axum::Router`.
pub fn health_router(state: HealthState) -> Router {
    Router::new()
        .route("/livez", get(handle_livez))
        .route("/startupz", get(handle_startupz))
        .route("/readyz", get(handle_readyz))
        .route("/version", get(handle_version))
        .with_state(state)
}

async fn handle_livez() -> Response {
    (StatusCode::OK, "ok\n").into_response()
}

async fn handle_startupz(State(state): State<HealthState>) -> Response {
    if state.snapshots.confirmed("").is_none() {
        return (StatusCode::SERVICE_UNAVAILABLE, "starting\n").into_response();
    }
    (StatusCode::OK, "ok\n").into_response()
}

async fn handle_readyz(State(state): State<HealthState>) -> Response {
    let Some(confirmed) = state.snapshots.confirmed("") else {
        return (StatusCode::SERVICE_UNAVAILABLE, "starting\n").into_response();
    };
    if confirmed.elapsed() > state.max_snapshot_age {
        return (StatusCode::SERVICE_UNAVAILABLE, "snapshot stale\n").into_response();
    }
    if let Some(pg) = &state.pg_store
        && pg.ping().await.is_err()
    {
        return (StatusCode::SERVICE_UNAVAILABLE, "datastore unreachable\n").into_response();
    }
    (StatusCode::OK, "ok\n").into_response()
}

async fn handle_version() -> Response {
    let body = serde_json::to_vec(&build_info()).unwrap_or_else(|_| b"{}".to_vec());
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}
