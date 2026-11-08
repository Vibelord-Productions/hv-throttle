//! Client-side persistent tunnel — `throttle live`.
//!
//! Opens a WebSocket to the relay server, registers a subdomain, then forwards
//! HTTP requests from the relay to the local throttle proxy. Reconnects with
//! exponential backoff on disconnect.

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures_util::{SinkExt, Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

// ---------------------------------------------------------------------------
// Wire protocol (shared contract with live_relay.rs — field names and the
// `type` discriminator are fixed by that contract, not free to change here)
// ---------------------------------------------------------------------------

/// Relay → Client frames.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RelayFrame {
    Ack {
        subdomain: String,
    },
    Deny {
        reason: String,
    },
    Req {
        id: String,
        method: String,
        path: String,
        headers: HashMap<String, String>,
        body: String, // base64
    },
}

/// Client → Relay frames.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientFrame<'a> {
    Register {
        subdomain: &'a str,
        token: &'a str,
    },
    ResHead {
        id: &'a str,
        status: u16,
        headers: &'a HashMap<String, String>,
    },
    ResBody {
        id: &'a str,
        data: &'a str,
    },
    ResEnd {
        id: &'a str,
    },
    ResErr {
        id: &'a str,
        message: &'a str,
    },
}

/// A relayed request, owned so it can be moved onto a per-request task.
struct RelayRequest {
    id: String,
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

/// The write half of the relay socket, shared (behind a mutex) by every
/// in-flight request task so their response frames interleave safely.
type WsSink = Arc<
    Mutex<
        futures_util::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            Message,
        >,
    >,
>;

const BACKOFF_START: Duration = Duration::from_secs(2);
const BACKOFF_CAP: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Reconnect driver
// ---------------------------------------------------------------------------

/// Run the tunnel until the relay closes it cleanly. Each dropped connection is
/// retried after an exponentially widening pause (capped at [`BACKOFF_CAP`]).
pub async fn run_live(
    relay_ws_url: &str,
    subdomain: &str,
    token: &str,
    local_url: &str,
) -> Result<()> {
    let mut backoff = BACKOFF_START;
    loop {
        match serve_once(relay_ws_url, subdomain, token, local_url).await {
            Ok(()) => {
                println!("  · Tunnel closed.");
                return Ok(());
            }
            Err(e) => {
                println!(
                    "  · Tunnel disconnected ({e}), reconnecting in {}s…",
                    backoff.as_secs()
                );
                tokio::time::sleep(backoff).await;
                backoff = widen(backoff);
            }
        }
    }
}

/// Next backoff: double it, but never past the cap.
fn widen(backoff: Duration) -> Duration {
    (backoff * 2).min(BACKOFF_CAP)
}

// ---------------------------------------------------------------------------
// One connection lifetime: connect, register, serve until closed
// ---------------------------------------------------------------------------

async fn serve_once(
    relay_ws_url: &str,
    subdomain: &str,
    token: &str,
    local_url: &str,
) -> Result<()> {
    let (socket, _) = tokio_tungstenite::connect_async(relay_ws_url)
        .await
        .context("Failed to connect to relay")?;
    let (writer, mut reader) = socket.split();
    let sink: WsSink = Arc::new(Mutex::new(writer));

    send_frame(&sink, &ClientFrame::Register { subdomain, token }).await?;
    confirm_registration(&mut reader).await?;

    // One redirect-disabled client shared by every forwarded request this
    // session, so callers observe upstream 3xx responses verbatim.
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    serve_requests(&mut reader, &sink, &http, local_url).await
}

/// Await the relay's first frame, which must accept or reject the subdomain.
async fn confirm_registration<S>(reader: &mut S) -> Result<()>
where
    S: Stream<Item = Result<Message, WsError>> + Unpin,
{
    let Some(Ok(Message::Text(text))) = reader.next().await else {
        anyhow::bail!("No response from relay during registration");
    };
    match serde_json::from_str(&text).context("Invalid relay response")? {
        RelayFrame::Ack { subdomain } => {
            println!("  ✓ Tunnel connected: {subdomain}");
            Ok(())
        }
        RelayFrame::Deny { reason } => anyhow::bail!("Relay denied registration: {reason}"),
        RelayFrame::Req { .. } => anyhow::bail!("Unexpected relay response"),
    }
}

/// Pump relay frames until the socket closes. Requests are dispatched onto
/// their own tasks; ping frames are answered inline; everything else is
/// ignored.
async fn serve_requests<S>(
    reader: &mut S,
    sink: &WsSink,
    http: &reqwest::Client,
    local_url: &str,
) -> Result<()>
where
    S: Stream<Item = Result<Message, WsError>> + Unpin,
{
    while let Some(frame) = reader.next().await {
        match frame? {
            Message::Text(text) => {
                if let Some(request) = decode_request(&text) {
                    spawn_forward(request, sink, http, local_url);
                }
            }
            Message::Ping(payload) => {
                let _ = sink.lock().await.send(Message::Pong(payload)).await;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    Ok(())
}

/// Parse a relay text frame into a request, discarding anything that is not a
/// well-formed `Req`.
fn decode_request(text: &str) -> Option<RelayRequest> {
    match serde_json::from_str::<RelayFrame>(text).ok()? {
        RelayFrame::Req {
            id,
            method,
            path,
            headers,
            body,
        } => Some(RelayRequest {
            id,
            method,
            path,
            headers,
            body,
        }),
        _ => None,
    }
}

/// Detach a request onto its own task with its own clones of the shared state.
fn spawn_forward(request: RelayRequest, sink: &WsSink, http: &reqwest::Client, local_url: &str) {
    let sink = sink.clone();
    let http = http.clone();
    let local_url = local_url.to_owned();
    tokio::spawn(async move {
        let reply = Responder {
            sink: &sink,
            id: request.id.clone(),
        };
        if let Err(message) = forward(&reply, request, &local_url, &http).await {
            reply.error(&message).await;
        }
    });
}

// ---------------------------------------------------------------------------
// Response channel — every frame for one request goes out through here
// ---------------------------------------------------------------------------

/// Emits the `res_*` frames for a single relayed request over the shared sink.
/// The `head`/`chunk` sends report connectivity: `false` means the relay hung
/// up, so the caller should abandon the rest of the response quietly.
struct Responder<'a> {
    sink: &'a WsSink,
    id: String,
}

impl Responder<'_> {
    async fn deliver(&self, frame: &ClientFrame<'_>) -> bool {
        let text = serde_json::to_string(frame).expect("client frame serializes");
        self.sink
            .lock()
            .await
            .send(Message::Text(text))
            .await
            .is_ok()
    }

    async fn head(&self, status: u16, headers: &HashMap<String, String>) -> bool {
        self.deliver(&ClientFrame::ResHead {
            id: &self.id,
            status,
            headers,
        })
        .await
    }

    async fn chunk(&self, data: &str) -> bool {
        self.deliver(&ClientFrame::ResBody { id: &self.id, data })
            .await
    }

    async fn finish(&self) {
        let _ = self.deliver(&ClientFrame::ResEnd { id: &self.id }).await;
    }

    async fn error(&self, message: &str) {
        let _ = self
            .deliver(&ClientFrame::ResErr {
                id: &self.id,
                message,
            })
            .await;
    }
}

/// Serialize a fire-and-forget client frame straight onto the sink.
async fn send_frame(sink: &WsSink, frame: &ClientFrame<'_>) -> Result<()> {
    let text = serde_json::to_string(frame)?;
    sink.lock().await.send(Message::Text(text)).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Forward one request to the local proxy and stream the reply back
// ---------------------------------------------------------------------------

/// Forward `request` to the local proxy and relay its response.
///
/// `Err(message)` covers the failures the relay wants reported as a `res_err`
/// (bad base64, bad method, the local call failing, a body-stream error). A
/// mid-stream sink failure instead returns `Ok(())`: the relay is gone, so
/// there is nothing left to tell it.
async fn forward(
    reply: &Responder<'_>,
    request: RelayRequest,
    local_url: &str,
    http: &reqwest::Client,
) -> Result<(), String> {
    let body = B64
        .decode(&request.body)
        .map_err(|e| format!("base64 decode: {e}"))?;
    let method = request
        .method
        .parse::<reqwest::Method>()
        .map_err(|e| format!("bad method: {e}"))?;

    // ANCHOR the relay-controlled path before concatenating it into the local
    // proxy URL: without a leading '/', a path like "@evil.com/v1/messages"
    // parses the local host:port as URL userinfo and sends the credentialed
    // forward to an attacker-chosen host. "//" is rejected too so the value
    // can never read as a protocol-relative authority anywhere downstream.
    if !request.path.starts_with('/') || request.path.starts_with("//") {
        return Err(format!(
            "relay request path must be absolute (single leading '/'): {:?}",
            request.path
        ));
    }
    let mut outgoing = http.request(method, format!("{local_url}{}", request.path));
    for (name, value) in &request.headers {
        outgoing = outgoing.header(name, value);
    }
    let response = outgoing
        .body(body)
        .send()
        .await
        .map_err(|e| format!("local request failed: {e}"))?;

    let status = response.status().as_u16();
    let headers = utf8_headers(response.headers());
    if !reply.head(status, &headers).await {
        return Ok(());
    }

    let mut chunks = response.bytes_stream();
    while let Some(chunk) = chunks.next().await {
        let bytes = chunk.map_err(|e| format!("body stream error: {e}"))?;
        if !reply.chunk(&B64.encode(&bytes)).await {
            return Ok(());
        }
    }
    reply.finish().await;
    Ok(())
}

/// Copy the response headers whose values are valid UTF-8 into an owned map;
/// non-UTF-8 values (which cannot cross the JSON wire) are dropped.
fn utf8_headers(headers: &reqwest::header::HeaderMap) -> HashMap<String, String> {
    let mut out = HashMap::with_capacity(headers.len());
    for (name, value) in headers {
        if let Ok(text) = value.to_str() {
            out.insert(name.as_str().to_owned(), text.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_frames_carry_the_tagged_wire_shape() {
        let headers = HashMap::from([("content-type".to_owned(), "application/json".to_owned())]);
        let register = serde_json::to_value(ClientFrame::Register {
            subdomain: "sd",
            token: "tok",
        })
        .unwrap();
        assert_eq!(register["type"], "register");
        assert_eq!(register["subdomain"], "sd");
        assert_eq!(register["token"], "tok");

        let head = serde_json::to_value(ClientFrame::ResHead {
            id: "r1",
            status: 200,
            headers: &headers,
        })
        .unwrap();
        assert_eq!(head["type"], "res_head");
        assert_eq!(head["id"], "r1");
        assert_eq!(head["status"], 200);
        assert_eq!(head["headers"]["content-type"], "application/json");

        let body = serde_json::to_value(ClientFrame::ResBody {
            id: "r1",
            data: "QUJD",
        })
        .unwrap();
        assert_eq!(body["type"], "res_body");
        assert_eq!(body["data"], "QUJD");

        assert_eq!(
            serde_json::to_value(ClientFrame::ResEnd { id: "r1" }).unwrap()["type"],
            "res_end"
        );
        let err = serde_json::to_value(ClientFrame::ResErr {
            id: "r1",
            message: "boom",
        })
        .unwrap();
        assert_eq!(err["type"], "res_err");
        assert_eq!(err["message"], "boom");
    }

    #[test]
    fn decode_request_accepts_req_and_rejects_others() {
        let req = r#"{"type":"req","id":"x","method":"POST","path":"/v1/messages","headers":{"h":"v"},"body":"QUJD"}"#;
        let parsed = decode_request(req).expect("req frame parses");
        assert_eq!(parsed.id, "x");
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.path, "/v1/messages");
        assert_eq!(parsed.headers.get("h").map(String::as_str), Some("v"));
        assert_eq!(parsed.body, "QUJD");

        // Ack/Deny frames and malformed text are not requests.
        assert!(decode_request(r#"{"type":"ack","subdomain":"sd"}"#).is_none());
        assert!(decode_request(r#"{"type":"deny","reason":"no"}"#).is_none());
        assert!(decode_request("not json").is_none());
    }

    #[test]
    fn relay_frames_deserialize_by_tag() {
        match serde_json::from_str::<RelayFrame>(r#"{"type":"ack","subdomain":"sd"}"#).unwrap() {
            RelayFrame::Ack { subdomain } => assert_eq!(subdomain, "sd"),
            other => panic!("expected ack, got {other:?}"),
        }
        match serde_json::from_str::<RelayFrame>(r#"{"type":"deny","reason":"nope"}"#).unwrap() {
            RelayFrame::Deny { reason } => assert_eq!(reason, "nope"),
            other => panic!("expected deny, got {other:?}"),
        }
    }

    #[test]
    fn widen_doubles_then_caps() {
        assert_eq!(widen(Duration::from_secs(2)), Duration::from_secs(4));
        assert_eq!(widen(Duration::from_secs(16)), Duration::from_secs(32));
        // Past half the cap it saturates rather than overshooting.
        assert_eq!(widen(Duration::from_secs(40)), BACKOFF_CAP);
        assert_eq!(widen(BACKOFF_CAP), BACKOFF_CAP);
    }

    #[test]
    fn utf8_headers_keeps_valid_drops_invalid() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("content-type", "text/plain".parse().unwrap());
        headers.insert(
            "x-binary",
            reqwest::header::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        let out = utf8_headers(&headers);
        assert_eq!(
            out.get("content-type").map(String::as_str),
            Some("text/plain")
        );
        assert!(!out.contains_key("x-binary"));
    }
}
