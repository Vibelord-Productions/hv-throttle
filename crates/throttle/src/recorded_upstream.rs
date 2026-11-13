//! Loopback replay server for one daemon-owned Anthropic Messages recording.
//!
//! The production module only serves a validated recording. The test support
//! mock keeps its scripted failure modes in `tests/support/mock_upstream`.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::Response;
use tokio::net::TcpListener;

/// Maximum accepted recording size in bytes (HV-TRR-02 registry row).
pub const MAX_RECORDING_BYTES: usize = 1_048_576;
/// Maximum persisted account-record size in bytes (HV-TRR-02 registry row).
pub const MAX_ACCOUNT_RECORD_BYTES: usize = 4_096;

/// A daemon-owned replay server for one validated Anthropic Messages SSE file.
pub struct RecordedUpstream {
    url: String,
    consumed: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl RecordedUpstream {
    /// Bind a loopback listener and serve the supplied recording once.
    pub async fn start(bytes: Vec<u8>) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let url = format!("http://{addr}");
        let bytes = Arc::new(bytes);
        let consumed = Arc::new(AtomicBool::new(false));
        let consumed_for_task = Arc::clone(&consumed);
        let task = tokio::spawn(async move {
            let app = axum::Router::new().fallback(move |request: Request| {
                let bytes = Arc::clone(&bytes);
                let consumed = Arc::clone(&consumed_for_task);
                async move {
                    if request.uri().path() != "/v1/messages" {
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::from(
                                br#"{"error":{"type":"not_found","message":"recorded route missing"}}"#
                                    .as_slice(),
                            ))
                            .expect("recorded 404");
                    }
                    if consumed.swap(true, Ordering::AcqRel) {
                        return Response::builder()
                            .status(StatusCode::CONFLICT)
                            .header("content-type", "application/json")
                            .header("x-throttle-refusal", "recording_exhausted")
                            .body(Body::from(
                                br#"{"refusal":"recording_exhausted","detail":"the recording has no response left"}"#
                                    .as_slice(),
                            ))
                            .expect("recorded exhausted response");
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(bytes.as_ref().clone()))
                        .expect("recorded response")
                }
            });
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self {
            url,
            consumed,
            task,
        })
    }

    /// The loopback URL to use as an account's `upstream_url`.
    pub fn url(&self) -> String {
        self.url.clone()
    }

    /// Whether the one recorded response has already been served.
    pub fn consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }
}

impl Drop for RecordedUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Extract the model named by the first Anthropic `message_start` event.
pub fn recording_model(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    for block in text.split("\n\n") {
        for line in block.lines() {
            let Some(data) = line.strip_prefix("data: ").map(str::trim) else {
                continue;
            };
            let value: serde_json::Value = serde_json::from_str(data).ok()?;
            if value.get("type").and_then(serde_json::Value::as_str) == Some("message_start") {
                return value
                    .get("message")
                    .and_then(|message| message.get("model"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|model| !model.is_empty())
                    .map(str::to_owned);
            }
        }
    }
    None
}

/// Validate the canonical Anthropic Messages SSE golden shape.
pub fn validate_anthropic_sse(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_RECORDING_BYTES {
        return Err("recording_invalid");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "recording_invalid")?;
    let mut events = Vec::new();
    let mut saw_done = false;
    for block in text.split("\n\n") {
        let block = block.trim();
        if block.is_empty() {
            continue;
        }
        let mut event = None;
        let mut data = None;
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("event: ") {
                event = Some(value.trim());
            } else if let Some(value) = line.strip_prefix("data: ") {
                data = Some(value.trim());
            }
        }
        let Some(data) = data else {
            return Err("recording_invalid");
        };
        if data == "[DONE]" {
            saw_done = true;
            continue;
        }
        let Some(event) = event else {
            return Err("recording_invalid");
        };
        let value: serde_json::Value =
            serde_json::from_str(data).map_err(|_| "recording_invalid")?;
        if value.get("type").and_then(serde_json::Value::as_str) != Some(event) {
            return Err("recording_invalid");
        }
        events.push(event);
    }
    if saw_done
        && events.first() == Some(&"message_start")
        && events.last() == Some(&"message_stop")
        && recording_model(bytes).is_some()
    {
        Ok(())
    } else {
        Err("recording_invalid")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn replay_consumes_one_response_and_marks_exhaustion() {
        let bytes = include_bytes!("../tests/golden/in_anthropic_stream.sse").to_vec();
        let server = RecordedUpstream::start(bytes.clone()).await.unwrap();
        let client = reqwest::Client::new();
        let first = client
            .post(format!("{}/v1/messages", server.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), reqwest::StatusCode::OK);
        assert_eq!(first.bytes().await.unwrap().as_ref(), bytes.as_slice());
        let second = client
            .post(format!("{}/v1/messages", server.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(second.status(), reqwest::StatusCode::CONFLICT);
        assert_eq!(
            second.headers().get("x-throttle-refusal").unwrap(),
            "recording_exhausted"
        );
        assert!(server.consumed());
    }

    #[test]
    fn validation_requires_the_recorded_model() {
        let bytes = include_bytes!("../tests/golden/in_anthropic_stream.sse");
        let without_model = std::str::from_utf8(bytes)
            .unwrap()
            .replace(",\"model\":\"claude-sonnet-4-6\"", "");
        assert_eq!(
            validate_anthropic_sse(without_model.as_bytes()),
            Err("recording_invalid")
        );
    }
}
