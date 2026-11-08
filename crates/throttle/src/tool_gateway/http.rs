//! Authenticated loopback Streamable HTTP frontend.

use axum::body::Body;
use axum::extract::{Path as AxumPath, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

use super::protocol::RequestEnvelope;
use super::runtime::GatewayRuntime;

pub fn router(runtime: GatewayRuntime) -> Router {
    Router::new()
        .route("/mcp", post(global))
        .route("/mcp/w/:alias", post(workspace))
        .route("/mcp/compat/:attachment", post(compatibility))
        .route("/metrics", get(metrics))
        .with_state(runtime)
}

async fn metrics(State(runtime): State<GatewayRuntime>, request: Request) -> Response {
    if !authorized(request.headers(), runtime.token()) {
        return http_error(
            StatusCode::UNAUTHORIZED,
            "invalid tool-gateway bearer token",
        );
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
        .body(Body::from(runtime.prometheus_metrics()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn global(State(runtime): State<GatewayRuntime>, request: Request) -> Response {
    handle(runtime, None, None, request).await
}

async fn workspace(
    State(runtime): State<GatewayRuntime>,
    AxumPath(alias): AxumPath<String>,
    request: Request,
) -> Response {
    handle(runtime, Some(alias), None, request).await
}

async fn compatibility(
    State(runtime): State<GatewayRuntime>,
    AxumPath(attachment): AxumPath<String>,
    request: Request,
) -> Response {
    // Compatibility attachment existence is registry information. Refuse an
    // unauthenticated caller before even revealing whether that view exists.
    if !authorized(request.headers(), runtime.token()) {
        return http_error(
            StatusCode::UNAUTHORIZED,
            "invalid tool-gateway bearer token",
        );
    }
    if request.headers().contains_key("x-throttle-team-grant") {
        return http_error(
            StatusCode::BAD_REQUEST,
            "team tool grants cannot use compatibility attachments",
        );
    }
    let workspace = match runtime.compatibility_workspace(&attachment) {
        Ok(workspace) => workspace,
        Err(error) => return http_error(StatusCode::NOT_FOUND, &error.to_string()),
    };
    handle(runtime, workspace, Some(attachment), request).await
}

async fn handle(
    runtime: GatewayRuntime,
    workspace: Option<String>,
    compatibility_attachment: Option<String>,
    request: Request,
) -> Response {
    if !authorized(request.headers(), runtime.token()) {
        return http_error(
            StatusCode::UNAUTHORIZED,
            "invalid tool-gateway bearer token",
        );
    }
    let team_grant = match request.headers().get("x-throttle-team-grant") {
        None => None,
        Some(value) => match value.to_str() {
            Ok(value) if !value.is_empty() && value.len() <= 64 * 1024 => Some(value.to_owned()),
            _ => {
                return http_error(
                    StatusCode::BAD_REQUEST,
                    "invalid x-throttle-team-grant value",
                )
            }
        },
    };
    if team_grant.is_some() && workspace.is_none() {
        return http_error(
            StatusCode::BAD_REQUEST,
            "team tool grants require a workspace route",
        );
    }
    if team_grant.is_some() && compatibility_attachment.is_some() {
        return http_error(
            StatusCode::BAD_REQUEST,
            "team tool grants cannot use compatibility attachments",
        );
    }
    let client_revision = match request.headers().get("Mcp-Protocol-Version") {
        None => "2024-11-05".to_owned(),
        Some(value) => match value.to_str() {
            Ok(value) => value.to_owned(),
            Err(_) => {
                return http_error(
                    StatusCode::BAD_REQUEST,
                    "invalid Mcp-Protocol-Version value",
                )
            }
        },
    };
    let attachment = match compatibility_attachment {
        Some(attachment) => attachment,
        None => match request.headers().get("x-throttle-attachment") {
            None => "managed-http".to_owned(),
            Some(value) => match value.to_str().ok().filter(|value| valid_attachment(value)) {
                Some(value) => value.to_owned(),
                None => {
                    return http_error(
                        StatusCode::BAD_REQUEST,
                        "invalid x-throttle-attachment value",
                    )
                }
            },
        },
    };
    let method_header = match request.headers().get("Mcp-Method") {
        None => None,
        Some(value) => match value.to_str() {
            Ok(value) => Some(value.to_owned()),
            Err(_) => return http_error(StatusCode::BAD_REQUEST, "invalid Mcp-Method value"),
        },
    };
    let tool_header = match request.headers().get("Mcp-Name") {
        None => None,
        Some(value) => match value.to_str() {
            Ok(value) => Some(value.to_owned()),
            Err(_) => return http_error(StatusCode::BAD_REQUEST, "invalid Mcp-Name value"),
        },
    };
    let bytes = match axum::body::to_bytes(request.into_body(), runtime.max_request_bytes()).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return http_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "MCP request exceeds the configured bound",
            )
        }
    };
    let value: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(_) => return http_error(StatusCode::BAD_REQUEST, "MCP request is not valid JSON"),
    };
    let request = match RequestEnvelope::parse(value) {
        Ok(request) => request,
        Err(error) => return http_error(StatusCode::BAD_REQUEST, &error.to_string()),
    };
    if method_header
        .as_deref()
        .is_some_and(|method| method != request.method)
    {
        return http_error(
            StatusCode::BAD_REQUEST,
            "Mcp-Method does not match the JSON-RPC method",
        );
    }
    if request.method == "tools/call"
        && tool_header
            .as_deref()
            .is_some_and(|name| request.params.get("name").and_then(Value::as_str) != Some(name))
    {
        return http_error(
            StatusCode::BAD_REQUEST,
            "Mcp-Name does not match params.name",
        );
    }
    let result = match (team_grant.as_deref(), workspace.as_deref()) {
        (Some(grant), Some(workspace)) => {
            runtime
                .handle_team(request, workspace, &attachment, &client_revision, grant)
                .await
        }
        (None, _) => {
            runtime
                .handle(request, workspace.as_deref(), &attachment, &client_revision)
                .await
        }
        (Some(_), None) => unreachable!("team route was validated above"),
    };
    match result {
        Some(value) => json_response(StatusCode::OK, value),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

fn authorized(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    provided.is_some_and(|provided| {
        let provided = Sha256::digest(provided.as_bytes());
        let expected = Sha256::digest(expected.as_bytes());
        provided == expected
    })
}

fn valid_attachment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn http_error(status: StatusCode, message: &str) -> Response {
    json_response(status, json!({"error":message}))
}

fn json_response(status: StatusCode, value: Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&value).unwrap_or_else(
            |_| b"{\"error\":\"encoding failure\"}".to_vec(),
        )))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn serve(runtime: GatewayRuntime) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, router(runtime)).await.unwrap();
        });
        (format!("http://{address}"), task)
    }

    #[test]
    fn bearer_comparison_requires_the_exact_managed_token() {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer expected".parse().unwrap());
        assert!(authorized(&headers, "expected"));
        assert!(!authorized(&headers, "different"));
        assert!(!authorized(&HeaderMap::new(), "expected"));
    }

    #[test]
    fn attachment_labels_are_bounded_and_non_authoritative() {
        assert!(valid_attachment("claude-code"));
        assert!(!valid_attachment("team/forged"));
        assert!(!valid_attachment(&"x".repeat(129)));
    }

    #[tokio::test]
    async fn compatibility_route_refuses_team_grant_before_attachment_lookup() {
        let root =
            std::env::temp_dir().join(format!("tool-http-compat-team-{}", uuid::Uuid::new_v4()));
        let config_dir = root.join("config");
        std::fs::create_dir_all(&config_dir).unwrap();
        let mut paths = super::super::registry::RegistryPaths::from_config_path(
            &config_dir.join("config.toml"),
        );
        paths.state = root.join("state/tool-registry-state.json");
        paths.overlays = config_dir.join("tool-overlays");
        std::fs::write(
            &paths.operator,
            format!(
                "schema = \"{}\"\nversion = 1\n\n[gateway]\nenabled = true\nlisten = \"127.0.0.1:18083\"\n",
                super::super::registry::REGISTRY_SCHEMA
            ),
        )
        .unwrap();
        let tokens = throttle_base::ManagedLocalClientTokens::establish().unwrap();
        let bearer = tokens.tool_gateway().to_owned();
        let runtime = GatewayRuntime::load(paths, config_dir.join("config.toml"), tokens)
            .unwrap()
            .unwrap();
        let shutdown = runtime.clone();
        let (base, task) = serve(runtime).await;

        let response = reqwest::Client::new()
            .post(format!("{base}/mcp/compat/not-configured"))
            .bearer_auth(bearer)
            .header("x-throttle-team-grant", "signed-but-not-consulted")
            .json(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
        let body = response.text().await.unwrap();
        assert!(body.contains("team tool grants cannot use compatibility attachments"));
        assert!(!body.contains("unknown compatibility attachment"));

        shutdown.shutdown().await;
        task.abort();
        let _ = std::fs::remove_dir_all(root);
    }
}
