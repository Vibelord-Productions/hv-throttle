//! Cross-protocol request/response translation between the OpenAI Chat
//! Completions API, the Anthropic Messages API, and the chatgpt.com backend.
//!
//! The module is split into:
//! - [`ids`] — the (deliberately non-RFC) id generator,
//! - [`openai_anthropic`] — Lane A/B pure request & response translators,
//! - [`chatgpt`] — Lane C chatgpt.com translators,
//! - [`sse`] — the four streaming SSE re-encoders,
//! - this file — the three async response dispatchers that pick stream vs JSON,
//!   force the outgoing `Content-Type`, and delegate to the pieces above.

mod chatgpt;
mod ids;
mod openai_anthropic;
mod sse;

pub use chatgpt::{
    extract_text_from_anthropic_content, map_model_to_chatgpt, translate_anthropic_req_to_chatgpt,
    translate_chatgpt_resp_to_anthropic,
};
pub use ids::uuid_v4;
pub use openai_anthropic::{
    map_model, translate_anthropic_req_to_openai, translate_from_anthropic,
    translate_openai_resp_to_anthropic, translate_to_anthropic,
};
pub use sse::{
    translate_anthropic_stream, translate_body_anthropic_to_openai,
    translate_chatgpt_stream_to_anthropic, translate_openai_stream_to_anthropic,
};

// WireBridge (defined below) is the single cross-protocol dispatch axis.

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::Response;
use bytes::Bytes;
use serde_json::Value;

use crate::provider::WireProtocol;
use crate::quota;

/// Maximum body we will buffer when translating a non-streaming response.
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Buffer a non-streaming response body (capped at [`MAX_BODY_BYTES`]) and parse
/// it as JSON.
///
/// Returns a typed [`TranslateError`] on either a body-read failure
/// ([`TranslateError::ResponseBodyRead`]) or a decode failure
/// ([`TranslateError::ResponseParse`]) — NEVER the former silent
/// `unwrap_or(json!({}))` that turned a malformed/aborted provider body into a
/// bland empty-object "success" (arch #6 residual). The caller `?`-propagates
/// the error so a failed translation becomes a typed terminal rather than a
/// forwarded fabricated body.
async fn read_json_body(body: Body) -> Result<Value, TranslateError> {
    let bytes = axum::body::to_bytes(body, MAX_BODY_BYTES)
        .await
        .map_err(|_| TranslateError::ResponseBodyRead)?;
    serde_json::from_slice(&bytes).map_err(|_| TranslateError::ResponseParse)
}

/// Serialize a translated response value to JSON bytes.
///
/// Belt-and-suspenders replacement for the former `to_vec(&val).unwrap_or_default()`
/// which could silently forward an empty body. Re-encoding a `serde_json::Value`
/// is effectively infallible, but the typed error keeps the response side total.
fn encode_body(val: &Value) -> Result<Vec<u8>, TranslateError> {
    serde_json::to_vec(val).map_err(|_| TranslateError::ResponseEncode)
}

/// Replace a response's body with `out` and force `application/json`.
fn json_response(mut parts: axum::http::response::Parts, out: Vec<u8>) -> Response {
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Response::from_parts(parts, Body::from(out))
}

/// chatgpt.com response -> Anthropic response (streaming or JSON).
///
/// Returns a typed [`TranslateError`] when the non-streaming JSON body cannot be
/// decoded (arch #6): a failed translation is a typed outcome, never a silently
/// forwarded `{}`. The streaming path is byte-transparent and infallible here.
pub async fn translate_response_chatgpt_to_anthropic(
    resp: Response,
    model: &str,
) -> Result<Response, TranslateError> {
    let msg_id = ids::msg_id();
    let model = model.to_owned();

    if quota::is_streaming_response(&resp) {
        let (mut parts, body) = resp.into_parts();
        parts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        let stream = translate_chatgpt_stream_to_anthropic(body, model, msg_id);
        Ok(Response::from_parts(parts, Body::from_stream(stream)))
    } else {
        let (parts, body) = resp.into_parts();
        let val = translate_chatgpt_resp_to_anthropic(read_json_body(body).await?, &model);
        Ok(json_response(parts, encode_body(&val)?))
    }
}

/// OpenAI response -> Anthropic response (streaming or JSON).
///
/// Returns a typed [`TranslateError`] on a decode failure (arch #6); the
/// streaming path is byte-transparent and infallible here.
pub async fn translate_response_openai_to_anthropic(
    resp: Response,
    model: &str,
) -> Result<Response, TranslateError> {
    let msg_id = ids::msg_id();
    let model = model.to_owned();

    if quota::is_streaming_response(&resp) {
        let (mut parts, body) = resp.into_parts();
        parts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        let stream = translate_openai_stream_to_anthropic(body, model, msg_id);
        Ok(Response::from_parts(parts, Body::from_stream(stream)))
    } else {
        let (parts, body) = resp.into_parts();
        let val = translate_openai_resp_to_anthropic(read_json_body(body).await?, &model);
        Ok(json_response(parts, encode_body(&val)?))
    }
}

/// Anthropic response -> OpenAI response (streaming or JSON).
///
/// Returns a typed [`TranslateError`] on a decode failure (arch #6); the
/// streaming path is byte-transparent and infallible here.
pub async fn translate_response_anthropic_to_openai(
    resp: Response,
) -> Result<Response, TranslateError> {
    let chat_id = ids::chatcmpl_id();

    if quota::is_streaming_response(&resp) {
        let (parts, body) = resp.into_parts();
        let stream = translate_body_anthropic_to_openai(body, chat_id);
        Ok(Response::from_parts(parts, Body::from_stream(stream)))
    } else {
        let (parts, body) = resp.into_parts();
        let val = translate_from_anthropic(read_json_body(body).await?);
        Ok(json_response(parts, encode_body(&val)?))
    }
}

// ---------------------------------------------------------------------------
// WireBridge — the single cross-protocol dispatch axis (arch #2)
// ---------------------------------------------------------------------------
//
// Previously the request- and response-translation matrices were hand-inlined
// as parallel `if/else` ladders buried inside the proxy's serve loop, keyed on
// hand-rolled `(req_is_anthropic, acct_is_anthropic, acct_is_chatgpt)` booleans
// (with `acct_is_chatgpt` a bespoke `Provider::OpenAI` special-case) in two
// places. `WireBridge` collapses that to one dispatch keyed solely on the
// `(inbound, account)` [`WireProtocol`] pair: the proxy resolves the protocol
// pair once via [`WireBridge::select`], then calls
// [`WireBridge::translate_request`] outbound and [`WireBridge::translate_response`]
// inbound. Behavior is byte-identical to the former inline matrices.

/// A cross-protocol request translation failure (arch #6). The former code
/// swallowed these with `unwrap_or(json!({}))` / `unwrap_or_default()`, which
/// forwarded an empty (`{}`) or truncated body **upstream** — silently burning
/// a pooled request on a body the account could never answer. Surfacing it as a
/// typed error lets the caller reject the request at the proxy edge (HTTP 400)
/// instead. This only affects the malformed-input path on a *translating*
/// bridge; passthrough stays byte-transparent (an unparseable body is forwarded
/// verbatim, exactly as before, because passthrough never inspects it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranslateError {
    /// REQUEST-side: the inbound body was not valid JSON, so it cannot be
    /// translated to the account's wire protocol (arch #6).
    RequestParse,
    /// REQUEST-side: the translated request value could not be re-serialized to
    /// JSON.
    RequestEncode,
    /// RESPONSE-side: the upstream response body could not be READ (transport
    /// abort / cap exceeded). Formerly swallowed by `to_bytes(..).unwrap_or_default()`.
    ResponseBodyRead,
    /// RESPONSE-side: the upstream response body was not valid JSON and cannot be
    /// translated. This is the REAL silent-`{}` corruption the former
    /// `from_slice(..).unwrap_or(json!({}))` produced (arch #6).
    ResponseParse,
    /// RESPONSE-side: the translated response value could not be re-serialized
    /// (belt-and-suspenders; effectively infallible for a `serde_json::Value`).
    ResponseEncode,
}

impl std::fmt::Display for TranslateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TranslateError::RequestParse => f.write_str("request body is not valid JSON"),
            TranslateError::RequestEncode => f.write_str("translated request could not be encoded"),
            TranslateError::ResponseBodyRead => f.write_str("response body could not be read"),
            TranslateError::ResponseParse => f.write_str("response body is not valid JSON"),
            TranslateError::ResponseEncode => {
                f.write_str("translated response could not be encoded")
            }
        }
    }
}

impl std::error::Error for TranslateError {}

/// The outbound request after cross-protocol translation.
#[derive(Debug)]
pub struct ForwardRequest {
    /// Upstream path to POST to (rewritten for cross-protocol bridges).
    pub path: String,
    /// Translated (or passthrough) request body.
    pub body: Bytes,
    /// Headers to forward (Anthropic-only headers stripped on Anthropic→* bridges).
    pub headers: HeaderMap,
    /// The model actually sent upstream, for logging. Equals the incoming model
    /// except on the Anthropic→OpenAI bridge, where it is the resolved target.
    pub log_model: String,
}

/// The wire relationships between an inbound client and the selected
/// upstream account. This is the one axis on which request + response
/// translation dispatch; it unifies what the proxy expressed as two parallel
/// boolean ladders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireBridge {
    /// Same wire protocol on both sides — forward bytes unchanged.
    Passthrough,
    /// Anthropic Messages client → chatgpt.com backend-api account.
    AnthropicToChatgpt,
    /// Anthropic Messages client → OpenAI-compat `/v1/chat/completions` account.
    AnthropicToOpenai,
    /// OpenAI Chat Completions client → Anthropic Messages account. Resolved by
    /// [`WireBridge::select`] for any non-Anthropic inbound talking to an
    /// Anthropic account — including the third ingress `openai_compat_handler`'s
    /// SELF-LOOPBACK fold (Phase 5, Task 4), which drives its `/v1/chat/completions`
    /// request through `translate_request`/`translate_response` on this variant
    /// instead of re-POSTing over localhost.
    OpenaiToAnthropic,
    /// OpenAI Chat Completions client → chatgpt.com backend-api account. These
    /// are both OpenAI-family protocols but not the same wire: requests compose
    /// OpenAI→Anthropic→chatgpt and responses compose
    /// chatgpt→Anthropic→OpenAI. Response composition stays inside one bridge
    /// invocation so provider-native evidence is captured exactly once.
    OpenaiCompatToChatgpt,
}

/// Anthropic-specific request headers that must not leak to a non-Anthropic
/// upstream. Stripped on every Anthropic→* bridge (unchanged from the inline
/// matrices).
fn strip_anthropic_headers(h: &mut HeaderMap) {
    for name in &[
        "anthropic-version",
        "anthropic-beta",
        "anthropic-dangerous-direct-browser-access",
    ] {
        h.remove(*name);
    }
}

impl WireBridge {
    /// Resolve the bridge from the `(inbound, account)` wire-protocol pair —
    /// the single dispatch axis (arch #2). `WireProtocol` is the only key; the
    /// former `acct_is_chatgpt` special-case is now just the `OpenAIResponses`
    /// (chatgpt.com backend-api) row. Behavior is identical to the earlier
    /// boolean ladder: same "is-Anthropic" on both sides → passthrough;
    /// otherwise the cross-protocol bridge for the differing side.
    pub fn select(inbound: WireProtocol, account: WireProtocol) -> Self {
        use WireProtocol::{Anthropic, OpenAICompat, OpenAIResponses};
        match (inbound, account) {
            // Anthropic client on both sides — forward bytes unchanged.
            (Anthropic, Anthropic) => WireBridge::Passthrough,
            // Anthropic client → OpenAI-flavoured account.
            (Anthropic, OpenAIResponses) => WireBridge::AnthropicToChatgpt,
            (Anthropic, OpenAICompat) => WireBridge::AnthropicToOpenai,
            // OpenAI Chat Completions client → Anthropic or proprietary
            // chatgpt.com account.
            (OpenAICompat, Anthropic) => WireBridge::OpenaiToAnthropic,
            (OpenAICompat, OpenAIResponses) => WireBridge::OpenaiCompatToChatgpt,
            // OpenAI Chat Completions on both sides is byte-compatible.
            (OpenAICompat, OpenAICompat) => WireBridge::Passthrough,
            // OpenAIResponses is not an ingress protocol for this bridge; keep
            // its historical account-side identity behavior explicit rather
            // than folding it into the supported OpenAICompat relationship.
            (OpenAIResponses, Anthropic) => WireBridge::OpenaiToAnthropic,
            (OpenAIResponses, OpenAICompat | OpenAIResponses) => WireBridge::Passthrough,
        }
    }

    /// Translate the outbound request. `model` is the incoming model name;
    /// `target_model` is the pre-resolved upstream model (used only by the
    /// Anthropic→OpenAI bridge, matching the former inline `resolve_model` call).
    ///
    /// Returns [`TranslateError`] instead of forwarding an empty/garbage body
    /// when a *translating* bridge is handed a body it cannot parse or a value
    /// it cannot re-encode (arch #6). Passthrough is infallible and
    /// byte-transparent.
    pub fn translate_request(
        self,
        path: &str,
        body: &Bytes,
        headers: &HeaderMap,
        model: &str,
        target_model: &str,
    ) -> Result<ForwardRequest, TranslateError> {
        match self {
            WireBridge::Passthrough => Ok(ForwardRequest {
                path: path.to_owned(),
                body: body.clone(),
                headers: headers.clone(),
                log_model: model.to_owned(),
            }),
            WireBridge::AnthropicToChatgpt => {
                let val = serde_json::from_slice::<Value>(body)
                    .map_err(|_| TranslateError::RequestParse)?;
                let translated = translate_anthropic_req_to_chatgpt(&val);
                let mut h = headers.clone();
                strip_anthropic_headers(&mut h);
                Ok(ForwardRequest {
                    path: "/backend-api/conversation".to_owned(),
                    body: Bytes::from(
                        serde_json::to_vec(&translated)
                            .map_err(|_| TranslateError::RequestEncode)?,
                    ),
                    headers: h,
                    log_model: model.to_owned(),
                })
            }
            WireBridge::AnthropicToOpenai => {
                let val = serde_json::from_slice::<Value>(body)
                    .map_err(|_| TranslateError::RequestParse)?;
                let translated = translate_anthropic_req_to_openai(val, target_model);
                let mut h = headers.clone();
                strip_anthropic_headers(&mut h);
                Ok(ForwardRequest {
                    path: "/v1/chat/completions".to_owned(),
                    body: Bytes::from(
                        serde_json::to_vec(&translated)
                            .map_err(|_| TranslateError::RequestEncode)?,
                    ),
                    headers: h,
                    log_model: target_model.to_owned(),
                })
            }
            WireBridge::OpenaiToAnthropic => {
                let val = serde_json::from_slice::<Value>(body)
                    .map_err(|_| TranslateError::RequestParse)?;
                let translated = translate_to_anthropic(val);
                Ok(ForwardRequest {
                    path: "/v1/messages".to_owned(),
                    body: Bytes::from(
                        serde_json::to_vec(&translated)
                            .map_err(|_| TranslateError::RequestEncode)?,
                    ),
                    headers: headers.clone(),
                    log_model: model.to_owned(),
                })
            }
            WireBridge::OpenaiCompatToChatgpt => {
                let val = serde_json::from_slice::<Value>(body)
                    .map_err(|_| TranslateError::RequestParse)?;
                let anthropic = translate_to_anthropic(val);
                let translated = translate_anthropic_req_to_chatgpt(&anthropic);
                let mut h = headers.clone();
                strip_anthropic_headers(&mut h);
                Ok(ForwardRequest {
                    path: "/backend-api/conversation".to_owned(),
                    body: Bytes::from(
                        serde_json::to_vec(&translated)
                            .map_err(|_| TranslateError::RequestEncode)?,
                    ),
                    headers: h,
                    log_model: model.to_owned(),
                })
            }
        }
    }

    /// Translate the upstream response back to the client's native protocol.
    /// `model` is the incoming model name (used to stamp the translated
    /// Anthropic response). Passthrough returns the response untouched.
    ///
    /// Returns a typed [`TranslateError`] when a *translating* bridge is handed a
    /// non-streaming body it cannot decode (arch #6): the caller maps the error
    /// to a typed terminal rather than forwarding a fabricated body. Passthrough
    /// paths preserve streaming bytes on success. A provider body error remains
    /// an error in the translated body instead of being converted into a
    /// synthetic successful terminal. Translating bridges attach provider-native
    /// usage evidence to the returned response; accounting must never infer
    /// provider cost from the client-facing shape.
    pub async fn translate_response(
        self,
        response: Response,
        model: &str,
    ) -> Result<Response, TranslateError> {
        self.translate_response_at(response, model, crate::state::now_ms_pub())
            .await
    }

    /// Serving-path variant that preserves the original request clock for the
    /// provider-native streaming usage capture.
    pub(crate) async fn translate_response_at(
        self,
        response: Response,
        model: &str,
        req_start_ms: u64,
    ) -> Result<Response, TranslateError> {
        if self == WireBridge::Passthrough {
            return Ok(response);
        }

        let (response, provider_usage) = if quota::is_streaming_response(&response) {
            let (parts, body) = response.into_parts();
            let (body, usage) = quota::capture_streaming_usage_for(
                body,
                req_start_ms,
                self == WireBridge::OpenaiToAnthropic,
            );
            (Response::from_parts(parts, body), usage)
        } else {
            // Buffer once at the provider boundary so usage survives any
            // client-protocol rewrite. Rebuilding from `Bytes` is ref-counted;
            // the translator's existing bounded parser consumes the same bytes.
            let (parts, body) = response.into_parts();
            let bytes = axum::body::to_bytes(body, MAX_BODY_BYTES)
                .await
                .map_err(|_| TranslateError::ResponseBodyRead)?;
            let usage =
                quota::ProviderUsageEvidence::Buffered(if self == WireBridge::OpenaiToAnthropic {
                    quota::extract_anthropic_message_usage_evidence_from_json(&bytes)
                } else {
                    quota::extract_usage_evidence_from_json(&bytes)
                });
            (Response::from_parts(parts, Body::from(bytes)), usage)
        };

        let mut translated = match self {
            WireBridge::Passthrough => unreachable!("passthrough returned before usage capture"),
            WireBridge::AnthropicToChatgpt => {
                translate_response_chatgpt_to_anthropic(response, model).await
            }
            WireBridge::AnthropicToOpenai => {
                translate_response_openai_to_anthropic(response, model).await
            }
            WireBridge::OpenaiToAnthropic => translate_response_anthropic_to_openai(response).await,
            WireBridge::OpenaiCompatToChatgpt => {
                let anthropic = translate_response_chatgpt_to_anthropic(response, model).await?;
                translate_response_anthropic_to_openai(anthropic).await
            }
        }?;
        translated.extensions_mut().insert(provider_usage);
        Ok(translated)
    }
}

#[cfg(test)]
mod bridge_tests {
    use super::*;

    #[test]
    fn select_matches_inline_ladder() {
        use WireProtocol::{Anthropic, OpenAICompat, OpenAIResponses};
        // Same "is-Anthropic" on both sides → passthrough.
        assert_eq!(
            WireBridge::select(Anthropic, Anthropic),
            WireBridge::Passthrough
        );
        assert_eq!(
            WireBridge::select(OpenAICompat, OpenAICompat),
            WireBridge::Passthrough
        );
        // Chat Completions and chatgpt.com's conversation API are distinct
        // OpenAI-family wires and require a composed bridge.
        assert_eq!(
            WireBridge::select(OpenAICompat, OpenAIResponses),
            WireBridge::OpenaiCompatToChatgpt
        );
        // Anthropic client → chatgpt.com (OpenAIResponses) account.
        assert_eq!(
            WireBridge::select(Anthropic, OpenAIResponses),
            WireBridge::AnthropicToChatgpt
        );
        // Anthropic client → generic OpenAI-compat account.
        assert_eq!(
            WireBridge::select(Anthropic, OpenAICompat),
            WireBridge::AnthropicToOpenai
        );
        // OpenAI-compat client → Anthropic account.
        assert_eq!(
            WireBridge::select(OpenAICompat, Anthropic),
            WireBridge::OpenaiToAnthropic
        );
    }

    #[test]
    fn passthrough_preserves_bytes_and_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
        let body = Bytes::from_static(b"{\"raw\":true}");
        let fwd = WireBridge::Passthrough
            .translate_request("/v1/messages", &body, &headers, "claude-x", "ignored")
            .expect("passthrough is infallible");
        assert_eq!(fwd.path, "/v1/messages");
        assert_eq!(fwd.body, body);
        assert_eq!(fwd.log_model, "claude-x");
        // Passthrough must not strip anthropic headers.
        assert!(fwd.headers.contains_key("anthropic-version"));
    }

    #[test]
    fn anthropic_to_openai_rewrites_path_strips_headers_and_logs_target() {
        let mut headers = HeaderMap::new();
        headers.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
        headers.insert("anthropic-beta", HeaderValue::from_static("x"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        let body = Bytes::from_static(b"{\"model\":\"claude-x\",\"messages\":[]}");
        let fwd = WireBridge::AnthropicToOpenai
            .translate_request("/v1/messages", &body, &headers, "claude-x", "gpt-4o")
            .expect("valid body translates");
        assert_eq!(fwd.path, "/v1/chat/completions");
        assert_eq!(fwd.log_model, "gpt-4o");
        assert!(!fwd.headers.contains_key("anthropic-version"));
        assert!(!fwd.headers.contains_key("anthropic-beta"));
        assert!(fwd.headers.contains_key("content-type"));
    }

    #[test]
    fn anthropic_to_chatgpt_targets_backend_api() {
        let headers = HeaderMap::new();
        let body = Bytes::from_static(b"{\"model\":\"claude-x\",\"messages\":[]}");
        let fwd = WireBridge::AnthropicToChatgpt
            .translate_request("/v1/messages", &body, &headers, "claude-x", "ignored")
            .expect("valid body translates");
        assert_eq!(fwd.path, "/backend-api/conversation");
        assert_eq!(fwd.log_model, "claude-x");
    }

    #[test]
    fn openai_to_anthropic_targets_messages() {
        let headers = HeaderMap::new();
        let body = Bytes::from_static(b"{\"model\":\"gpt-4o\",\"messages\":[]}");
        let fwd = WireBridge::OpenaiToAnthropic
            .translate_request("/v1/chat/completions", &body, &headers, "gpt-4o", "ignored")
            .expect("valid body translates");
        assert_eq!(fwd.path, "/v1/messages");
        assert_eq!(fwd.log_model, "gpt-4o");
    }

    #[test]
    fn translating_bridge_rejects_malformed_body() {
        // A body that is not valid JSON cannot be translated to the account's
        // wire protocol: every translating bridge must surface RequestParse
        // rather than silently forwarding an empty `{}` upstream (arch #6).
        let headers = HeaderMap::new();
        let bad = Bytes::from_static(b"this is not json");
        for bridge in [
            WireBridge::AnthropicToChatgpt,
            WireBridge::AnthropicToOpenai,
            WireBridge::OpenaiToAnthropic,
            WireBridge::OpenaiCompatToChatgpt,
        ] {
            let err = bridge
                .translate_request("/v1/messages", &bad, &headers, "m", "t")
                .expect_err("malformed body must not translate");
            assert_eq!(err, TranslateError::RequestParse);
        }
    }

    #[test]
    fn passthrough_forwards_malformed_body_verbatim() {
        // Passthrough never inspects the body, so an unparseable body is
        // forwarded byte-for-byte exactly as before — no new rejection.
        let headers = HeaderMap::new();
        let bad = Bytes::from_static(b"this is not json");
        let fwd = WireBridge::Passthrough
            .translate_request("/v1/messages", &bad, &headers, "m", "t")
            .expect("passthrough is infallible");
        assert_eq!(fwd.body, bad);
    }
}

#[cfg(test)]
mod response_decode_tests {
    use super::*;

    #[tokio::test]
    async fn malformed_provider_body_becomes_a_typed_error_not_a_silent_empty_object() {
        // A malformed/aborted provider body must NOT silently become `{}` and forward as success.
        let bad = axum::body::Body::from(&b"{ this is not json"[..]);
        let err = read_json_body(bad)
            .await
            .expect_err("a malformed body must be a typed error");
        assert_eq!(
            err,
            TranslateError::ResponseParse,
            "the failed-translation DECODE path is a typed outcome, never unwrap_or(json!({{}}))"
        );
        // Happy path still yields real bytes (never an empty Vec from unwrap_or_default).
        assert!(!encode_body(&serde_json::json!({"ok": true}))
            .unwrap()
            .is_empty());
    }
}
