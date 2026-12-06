//! Embedded UI handler and Content-Security-Policy header builder (`ui/ui.go`, `cmd/server/main.go`).

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;

const DEFAULT_INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Latchkey Access Console</title>
  </head>
  <body>
    <div id="root">Latchkey Access Console</div>
  </body>
</html>
"#;

/// OIDC configuration served at `/ui-config.json`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UiConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub audience: String,
}

#[derive(Clone)]
struct UiState {
    config: UiConfig,
    csp: String,
}

/// Builds the `Content-Security-Policy` header value for the embedded SPA UI.
pub fn content_security_policy(issuer_url: &str) -> String {
    let connect_src = origin_of(issuer_url)
        .map(|origin| format!("'self' {origin}"))
        .unwrap_or_else(|| "'self'".to_string());
    format!(
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' https: data:; font-src 'self' data:; connect-src {connect_src}; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
}

fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host_port = rest.split('/').next()?;
    if scheme.is_empty() || host_port.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{host_port}"))
}

/// Returns an `axum::Router` serving `/ui-config.json` and the embedded SPA with CSP headers.
pub fn handler(config: UiConfig) -> Router {
    let csp = content_security_policy(&config.issuer_url);
    let state = UiState { config, csp };
    Router::new()
        .route("/ui-config.json", get(serve_ui_config))
        .fallback(get(serve_spa))
        .with_state(state)
}

async fn serve_ui_config(State(state): State<UiState>) -> Response {
    let body = serde_json::to_vec(&state.config).unwrap_or_else(|_| b"{}".to_vec());
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (
                header::HeaderName::from_static("content-security-policy"),
                state.csp,
            ),
        ],
        body,
    )
        .into_response()
}

async fn serve_spa(State(state): State<UiState>, uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    // Any path with a file extension (other than index.html) that does not exist returns 404
    if !path.is_empty() && path != "index.html" && path.contains('.') {
        return (
            StatusCode::NOT_FOUND,
            [(
                header::HeaderName::from_static("content-security-policy"),
                state.csp,
            )],
            "not found",
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (
                header::HeaderName::from_static("content-security-policy"),
                state.csp,
            ),
        ],
        DEFAULT_INDEX_HTML,
    )
        .into_response()
}
