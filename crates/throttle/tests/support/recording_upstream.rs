//! The RECORDING UPSTREAM double for the attempt-carrier proofs (card P2.3).
//!
//! An axum router bound on `127.0.0.1:0` BEFORE the daemon or app state under
//! test exists, serving exactly the three Codex model routes a grant can
//! name (`POST /backend-api/codex/responses`, `…/responses/compact`,
//! `GET …/models`) plus a counting catch-all 404. It records every request it
//! receives — method, path, headers with `authorization` and
//! `chatgpt-account-id` replaced by a non-reversible fingerprint, the body's
//! SHA-256, the body's `model` and a receive time — and answers the model
//! routes with a VALID Codex Responses body (JSON when `stream` is false; SSE
//! ending in `response.completed` with `usage` when it is true), so the
//! positive control proves a definitive usage terminal, not just a 200.
//!
//! Why the assertion lives here: "the refusal happened before upstream
//! contact" must be proven from the UPSTREAM'S observation. A proxy counting
//! its own forwards is the party under suspicion; this recorder is not.
//! `src/proxy.rs` carries a `cfg(test)` twin of this file for the PR tier (the
//! same shape, in-process); this module is the heavy-tier double consumed by
//! `tests/execution_carrier_daemon.rs` against a spawned daemon.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::Router;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

/// Header names whose values are stored as fingerprints, never verbatim.
pub const FINGERPRINTED_HEADERS: [&str; 2] = ["authorization", "chatgpt-account-id"];

/// A stable, non-reversible label for a credential-bearing header value:
/// `fp:` + the first 16 hex digits of its SHA-256.
pub fn fingerprint(value: &[u8]) -> String {
    let digest = format!("{:x}", Sha256::digest(value));
    format!("fp:{}", &digest[..16])
}

/// One request the recorder saw.
#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    /// Lowercased name → value (fingerprinted for the credential headers).
    pub headers: Vec<(String, String)>,
    pub body_sha256: String,
    pub body_model: Option<String>,
    /// Unix seconds when the recorder received it.
    pub received_at: u64,
}

impl RecordedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(candidate, _)| candidate == &lower)
            .map(|(_, value)| value.as_str())
    }
}

/// The recorder's shared state.
#[derive(Default)]
pub struct RecorderState {
    /// Requests to the three served model routes.
    pub hits: AtomicUsize,
    /// Requests to any other path (answered 404, still recorded).
    pub unknown_hits: AtomicUsize,
    pub requests: Mutex<Vec<RecordedRequest>>,
}

/// A bound, serving recorder.
pub struct RecordingUpstream {
    url: String,
    state: Arc<RecorderState>,
    task: tokio::task::JoinHandle<()>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

fn is_model_route(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("POST", "/backend-api/codex/responses")
            | ("POST", "/backend-api/codex/responses/compact")
            | ("GET", "/backend-api/codex/models")
    )
}

async fn record(state: Arc<RecorderState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let method = parts.method.as_str().to_owned();
    let path = parts.uri.path().to_owned();
    if is_model_route(&method, &path) {
        state.hits.fetch_add(1, Ordering::SeqCst);
    } else {
        state.unknown_hits.fetch_add(1, Ordering::SeqCst);
    }
    let bytes = axum::body::to_bytes(body, 1 << 20)
        .await
        .unwrap_or_default();
    let parsed: Option<serde_json::Value> = serde_json::from_slice(&bytes).ok();
    let model = parsed
        .as_ref()
        .and_then(|value| value.get("model"))
        .and_then(|value| value.as_str())
        .map(str::to_owned);
    let stream = parsed
        .as_ref()
        .and_then(|value| value.get("stream"))
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    let headers = parts
        .headers
        .iter()
        .map(|(name, value)| {
            let lower = name.as_str().to_ascii_lowercase();
            let rendered = if FINGERPRINTED_HEADERS.contains(&lower.as_str()) {
                fingerprint(value.as_bytes())
            } else {
                String::from_utf8_lossy(value.as_bytes()).into_owned()
            };
            (lower, rendered)
        })
        .collect();
    state.requests.lock().unwrap().push(RecordedRequest {
        method: method.clone(),
        path: path.clone(),
        headers,
        body_sha256: format!("{:x}", Sha256::digest(&bytes)),
        body_model: model.clone(),
        received_at: unix_now(),
    });
    let model = model.unwrap_or_else(|| "gpt-5-codex".to_owned());
    match (method.as_str(), path.as_str()) {
        ("POST", "/backend-api/codex/responses")
        | ("POST", "/backend-api/codex/responses/compact") => {
            if stream {
                let sse = format!(
                    "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_recorder\",\"status\":\"in_progress\"}}}}\n\n\
event: response.output_item.done\ndata: {{\"type\":\"response.output_item.done\",\"item\":{{\"type\":\"message\",\"role\":\"assistant\",\"id\":\"msg_recorder\",\"content\":[{{\"type\":\"output_text\",\"text\":\"ok\"}}]}}}}\n\n\
event: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"resp_recorder\",\"object\":\"response\",\"status\":\"completed\",\"model\":\"{model}\",\"usage\":{{\"input_tokens\":4,\"output_tokens\":1,\"total_tokens\":5}}}}}}\n\n"
                );
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(Body::from(sse))
                    .expect("sse response")
            } else {
                Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "resp_recorder",
                            "object": "response",
                            "status": "completed",
                            "model": model,
                            "output": [{"type":"message","role":"assistant","id":"msg_recorder","content":[{"type":"output_text","text":"ok"}]}],
                            "usage": {"input_tokens": 4, "output_tokens": 1, "total_tokens": 5}
                        })
                        .to_string(),
                    ))
                    .expect("json response")
            }
        }
        ("GET", "/backend-api/codex/models") => Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"models": [{"slug": "gpt-5-codex"}]}).to_string(),
            ))
            .expect("models response"),
        _ => Response::builder()
            .status(404)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"error": {"code": "recorder_unknown_route", "path": path}})
                    .to_string(),
            ))
            .expect("404 response"),
    }
}

impl RecordingUpstream {
    /// Bind and serve. Call this BEFORE spawning the daemon or building the
    /// app state, so "zero hits" can never mean "not listening yet".
    pub async fn bind() -> Self {
        let state = Arc::new(RecorderState::default());
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the recording upstream");
        let url = format!(
            "http://{}",
            listener.local_addr().expect("recording upstream address")
        );
        let routed = Arc::clone(&state);
        let app = Router::new().fallback(move |request: Request| {
            let state = Arc::clone(&routed);
            async move { record(state, request).await }
        });
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { url, state, task }
    }

    /// `http://127.0.0.1:<port>` — hand this to the daemon as its Codex upstream.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Requests to the three served model routes.
    pub fn hits(&self) -> usize {
        self.state.hits.load(Ordering::SeqCst)
    }

    /// Requests to any other path.
    pub fn unknown_hits(&self) -> usize {
        self.state.unknown_hits.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.requests.lock().unwrap().clone()
    }

    /// Requests to the three served model routes only.
    pub fn model_route_requests(&self) -> Vec<RecordedRequest> {
        self.requests()
            .into_iter()
            .filter(|request| is_model_route(&request.method, &request.path))
            .collect()
    }

    pub fn assert_zero_hits(&self) {
        assert_eq!(
            self.hits(),
            0,
            "the recording upstream saw a model-route request: {:?}",
            self.model_route_requests()
        );
    }

    pub fn assert_hits(&self, expected: usize) {
        assert_eq!(
            self.hits(),
            expected,
            "recorded model-route requests: {:?}",
            self.model_route_requests()
        );
    }

    pub fn assert_no_request_carries(&self, header: &str) {
        let lower = header.to_ascii_lowercase();
        for request in self.requests() {
            assert!(
                request.headers.iter().all(|(name, _)| name != &lower),
                "{} {} carried `{header}` upstream: {:?}",
                request.method,
                request.path,
                request.headers
            );
        }
    }

    /// Every model-route request presented exactly this bearer fingerprint.
    pub fn assert_bearer_fingerprint_is(&self, expected: &str) {
        let requests = self.model_route_requests();
        assert!(!requests.is_empty(), "no model-route request to inspect");
        for request in requests {
            assert_eq!(
                request.header("authorization"),
                Some(expected),
                "{} {} carried a different bearer",
                request.method,
                request.path
            );
        }
    }
}

impl Drop for RecordingUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}
