//! Golden-snapshot characterization suite for `src/translate.rs`.
//!
//! `translate.rs` shipped with ZERO tests. This suite is the ONLY behavioral
//! safety net for the clean-room rewrite of that module (ip-shed spec §7): it
//! pins the CURRENT observable output of every public function on a broad set
//! of fixtures. The rewrite passes iff every snapshot here stays byte-identical
//! after uuid masking. DO NOT loosen an assertion to make a rewrite pass — a
//! diff here is a behavior regression to investigate.
//!
//! Mechanics: pure `Value -> Value` fns are serialized (deterministic sorted
//! keys — serde_json Map is BTreeMap without `preserve_order`); streaming fns
//! are driven to completion and their raw SSE bytes captured. All non-deterministic
//! ids (`chatcmpl-<8hex>`, `msg_<8hex>`, full uuid_v4 layout) are masked before
//! compare. Snapshots live in tests/golden/*.snap; raw SSE inputs in tests/golden/*.sse.
//! Regenerate intentionally with `UPDATE_GOLDEN=1 cargo test --test translate_golden`.

use bytes::Bytes;
use futures_util::StreamExt;
use serde_json::{json, Value};

use throttle::translate::*;

// ---------------------------------------------------------------------------
// Harness: masking + snapshot compare
// ---------------------------------------------------------------------------

fn mask(s: &str) -> String {
    use regex::Regex;
    // Order matters only in that the full-uuid pattern is checked first; the
    // prefixed 8-hex patterns can never match a 36-char uuid and vice versa.
    let uuid = Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap();
    let chatcmpl = Regex::new(r"chatcmpl-[0-9a-f]{8}").unwrap();
    let msg = Regex::new(r"msg_[0-9a-f]{8}").unwrap();
    let s = uuid.replace_all(s, "UUID");
    let s = chatcmpl.replace_all(&s, "chatcmpl-XXXXXXXX");
    let s = msg.replace_all(&s, "msg_XXXXXXXX");
    s.into_owned()
}

fn snap(name: &str, actual: &str) {
    let masked = mask(actual);
    let path = format!("{}/tests/golden/{}.snap", env!("CARGO_MANIFEST_DIR"), name);
    let exists = std::path::Path::new(&path).exists();
    if std::env::var("UPDATE_GOLDEN").is_ok() || !exists {
        std::fs::write(&path, &masked).unwrap();
    } else {
        let expected = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            masked, expected,
            "\ngolden mismatch for `{name}` (set UPDATE_GOLDEN=1 to intentionally rebaseline)\n"
        );
    }
}

fn snap_val(name: &str, v: &Value) {
    snap(name, &serde_json::to_string_pretty(v).unwrap());
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/golden/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    ))
    .unwrap()
}

fn new_chat_id() -> String {
    format!("chatcmpl-{}", &uuid_v4()[..8])
}
fn new_msg_id() -> String {
    format!("msg_{}", &uuid_v4()[..8])
}

async fn collect_stream<S>(stream: S) -> String
where
    S: futures_util::Stream<Item = Result<Bytes, std::io::Error>>,
{
    futures_util::pin_mut!(stream);
    let mut out: Vec<u8> = Vec::new();
    while let Some(item) = stream.next().await {
        out.extend_from_slice(&item.expect("stream item error"));
    }
    String::from_utf8(out).expect("stream output is valid utf8")
}

fn axum_resp(content_type: &str, body: Vec<u8>) -> axum::response::Response {
    axum::response::Response::builder()
        .header("content-type", content_type)
        .body(axum::body::Body::from(body))
        .unwrap()
}

fn reqwest_resp(body: Vec<u8>) -> reqwest::Response {
    let http_resp = http::Response::builder().status(200).body(body).unwrap();
    reqwest::Response::from(http_resp)
}

// ---------------------------------------------------------------------------
// Chunk-boundary harness.
//
// Every single-chunk golden above feeds the WHOLE fixture as one contiguous
// body frame, so the shared SSE line buffer (`buf` in each re-encoder, which
// carries a partial trailing line across byte-stream chunks) is never
// exercised. In production SSE lines routinely split across TCP frames, so a
// clean-room rewrite that processed each chunk independently (dropping `buf`)
// would pass all the goldens while corrupting every real streamed response.
// These fixtures fragment the input so partial-line carry is exercised, and
// pin that fragmented output equals the single-frame output.
//
// `char_chunks` cuts on UTF-8 char boundaries (a multibyte char lands whole in
// one chunk) but freely mid-`data:`-line; a small `per` guarantees lines
// straddle boundaries. `byte_chunks` cuts on raw byte boundaries, splitting
// multibyte chars — which the current per-chunk `from_utf8_lossy` decode turns
// into replacement chars; that lossy quirk is pinned by its own snapshot.
fn char_chunks(bytes: &[u8], per: usize) -> Vec<Bytes> {
    let s = std::str::from_utf8(bytes).expect("fixture is valid utf8");
    let mut chunks = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        cur.push(ch);
        if cur.len() >= per {
            chunks.push(Bytes::from(std::mem::take(&mut cur)));
        }
    }
    if !cur.is_empty() {
        chunks.push(Bytes::from(cur));
    }
    chunks
}

fn byte_chunks(bytes: &[u8], per: usize) -> Vec<Bytes> {
    bytes.chunks(per).map(Bytes::copy_from_slice).collect()
}

fn axum_stream_body(chunks: Vec<Bytes>) -> axum::body::Body {
    let items: Vec<Result<Bytes, std::io::Error>> = chunks.into_iter().map(Ok).collect();
    axum::body::Body::from_stream(futures_util::stream::iter(items))
}

fn reqwest_stream_resp(chunks: Vec<Bytes>) -> reqwest::Response {
    let items: Vec<Result<Bytes, std::io::Error>> = chunks.into_iter().map(Ok).collect();
    let body = reqwest::Body::wrap_stream(futures_util::stream::iter(items));
    let http_resp = http::Response::builder().status(200).body(body).unwrap();
    reqwest::Response::from(http_resp)
}

async fn resp_parts(resp: axum::response::Response) -> (String, String) {
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024 * 1024)
        .await
        .unwrap();
    (ct, String::from_utf8_lossy(&bytes).into_owned())
}

// ===========================================================================
// Model maps
// ===========================================================================

#[test]
fn model_maps() {
    let mut out = String::from("== map_model ==\n");
    for m in [
        "gpt-4o",
        "gpt-4.5",
        "o1",
        "o1-pro",
        "o3",
        "o3-pro",
        "gpt-5",
        "gpt-5.5",
        "gpt-4o-mini",
        "gpt-4o-mini-2024-07-18",
        "o1-mini",
        "o3-mini",
        "claude-opus-4-8",
        "claude-3-5-sonnet",
        "gpt-4-turbo",
        "totally-unknown",
        "",
    ] {
        out.push_str(&format!("{m:?} => {}\n", map_model(m)));
    }
    out.push_str("\n== map_model_to_chatgpt ==\n");
    for m in [
        "claude-opus-4-8",
        "claude-haiku-4-5-20251001",
        "claude-sonnet-4-6",
        "some-opus-thing",
        "a-haiku-model",
        "random",
    ] {
        out.push_str(&format!("{m:?} => {}\n", map_model_to_chatgpt(m)));
    }
    snap("model_maps", &out);
}

// ===========================================================================
// Lane A request: translate_to_anthropic (OpenAI ChatCompletions -> Anthropic)
// ===========================================================================

#[test]
fn lane_a_req_basic_defaults() {
    // No model -> default "gpt-4o" -> claude-opus-4-8; no max_tokens -> 8096;
    // system string verbatim; temperature/stop/stream passthrough.
    let body = json!({
        "messages": [
            {"role": "system", "content": "You are helpful."},
            {"role": "user", "content": "Hi"}
        ],
        "temperature": 0.7,
        "stop": ["\n\n"],
        "stream": true
    });
    snap_val("lane_a_req_basic_defaults", &translate_to_anthropic(body));
}

#[test]
fn lane_a_req_system_array_stringified() {
    // system as array -> JSON-stringified into a plain string; model alias -> haiku.
    let body = json!({
        "model": "gpt-4o-mini",
        "messages": [
            {"role": "system", "content": [{"type": "text", "text": "sys"}]},
            {"role": "user", "content": "hey"}
        ]
    });
    snap_val("lane_a_req_system_array", &translate_to_anthropic(body));
}

#[test]
fn lane_a_req_tool_role() {
    // OpenAI tool role -> Anthropic user message carrying a tool_result block.
    let body = json!({
        "model": "o1",
        "messages": [
            {"role": "tool", "tool_call_id": "call_1", "content": "result text"}
        ]
    });
    snap_val("lane_a_req_tool_role", &translate_to_anthropic(body));
}

#[test]
fn lane_a_req_assistant_tool_calls() {
    // assistant tool_calls: leading text only when content non-empty; malformed
    // args -> {}; valid args parsed; second msg has empty content (no text block).
    let body = json!({
        "messages": [
            {"role": "assistant", "content": "thinking", "tool_calls": [
                {"id": "c1", "function": {"name": "f", "arguments": "not json"}},
                {"id": "c2", "function": {"name": "g", "arguments": "{\"x\":1}"}}
            ]},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c3", "function": {"name": "h", "arguments": "{}"}}
            ]}
        ]
    });
    snap_val(
        "lane_a_req_assistant_tool_calls",
        &translate_to_anthropic(body),
    );
}

#[test]
fn lane_a_req_tools_missing_name_drop() {
    // tools[].function without a name are dropped; missing parameters -> default schema.
    let body = json!({
        "messages": [{"role": "user", "content": "x"}],
        "tools": [
            {"type": "function", "function": {"description": "d", "parameters": {"type": "object", "properties": {"a": {"type": "string"}}}}},
            {"type": "function", "function": {"name": "valid", "parameters": {"type": "object", "properties": {}}}},
            {"type": "function", "function": {"name": "nodesc"}}
        ]
    });
    snap_val(
        "lane_a_req_tools_missing_name",
        &translate_to_anthropic(body),
    );
}

#[test]
fn lane_a_req_array_content_to_empty() {
    // Non-string (array/image) content collapses to "".
    let body = json!({
        "messages": [
            {"role": "user", "content": [{"type": "image_url", "image_url": {"url": "http://x"}}]},
            {"role": "user", "content": [{"type": "text", "text": "dropped because array"}]}
        ]
    });
    snap_val("lane_a_req_array_content", &translate_to_anthropic(body));
}

// ===========================================================================
// Lane A response: translate_from_anthropic (Anthropic -> OpenAI, non-stream)
// ===========================================================================

#[test]
fn lane_a_resp_text_tools_usage() {
    // text concat (thinking dropped); tool index = content-block index; string
    // input kept verbatim; object input serialized; usage summed.
    let body = json!({
        "model": "claude-opus-4-8",
        "content": [
            {"type": "text", "text": "Hello "},
            {"type": "thinking", "thinking": "secret"},
            {"type": "text", "text": "world"},
            {"type": "tool_use", "id": "t1", "name": "f", "input": {"a": 1}},
            {"type": "text", "text": "!"},
            {"type": "tool_use", "id": "t2", "name": "g", "input": "rawstring"}
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 3, "output_tokens": 7}
    });
    snap_val("lane_a_resp_text_tools", &translate_from_anthropic(body));
}

#[test]
fn lane_a_resp_defaults_missing_usage() {
    // No model -> default sonnet; no stop_reason -> end_turn -> stop; no usage -> 0/0/0.
    let body = json!({"content": [{"type": "text", "text": "hi"}]});
    snap_val("lane_a_resp_defaults", &translate_from_anthropic(body));
}

#[test]
fn lane_a_resp_stop_reason_map() {
    let mut out = String::new();
    for sr in [
        "end_turn",
        "tool_use",
        "max_tokens",
        "stop_sequence",
        "weird",
    ] {
        let v = translate_from_anthropic(json!({
            "content": [{"type": "text", "text": "x"}],
            "stop_reason": sr
        }));
        out.push_str(&format!("{sr} => {}\n", v["choices"][0]["finish_reason"]));
    }
    snap("lane_a_resp_stop_reasons", &out);
}

// ===========================================================================
// Lane B request: translate_anthropic_req_to_openai (Anthropic -> OpenAI)
// ===========================================================================

#[test]
fn lane_b_req_system_toolresult_continue() {
    // system string prepended; tool_result blocks -> tool messages; SIBLING text
    // in the same message is dropped (continue); array tool_result content serialized;
    // target_model passthrough; stop_sequences -> stop; temperature passthrough.
    let body = json!({
        "model": "claude-ignored",
        "system": "be nice",
        "temperature": 0.2,
        "stop_sequences": ["END"],
        "messages": [
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "tu1", "content": "res1"},
                {"type": "text", "text": "THIS SIBLING IS DROPPED"},
                {"type": "tool_result", "tool_use_id": "tu2", "content": [{"type": "text", "text": "structured"}]}
            ]}
        ]
    });
    snap_val(
        "lane_b_req_toolresult_continue",
        &translate_anthropic_req_to_openai(body, "llama-3.3-70b-versatile"),
    );
}

#[test]
fn lane_b_req_system_array_drop_and_streaming() {
    // array system DROPPED; stream -> stream_options.include_usage; assistant
    // tool_use -> tool_calls; string-input tool_use kept verbatim; images dropped.
    let body = json!({
        "system": [{"type": "text", "text": "arr"}],
        "stream": true,
        "messages": [
            {"role": "user", "content": "hello"},
            {"role": "user", "content": [{"type": "image", "source": {}}, {"type": "text", "text": "see"}]},
            {"role": "assistant", "content": [
                {"type": "text", "text": "let me call"},
                {"type": "tool_use", "id": "tu", "name": "fn", "input": {"q": "x"}}
            ]},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "tu2", "name": "g", "input": "raw"}
            ]}
        ]
    });
    snap_val(
        "lane_b_req_system_drop_stream",
        &translate_anthropic_req_to_openai(body, "m"),
    );
}

#[test]
fn lane_b_req_tools() {
    // Anthropic tools -> OpenAI; missing input_schema -> default; missing name -> ""
    // (Lane B does NOT drop, unlike Lane A).
    let body = json!({
        "messages": [{"role": "user", "content": "x"}],
        "tools": [
            {"name": "t1", "description": "d1", "input_schema": {"type": "object", "properties": {"a": {}}}},
            {"name": "t2"},
            {"description": "noname"}
        ]
    });
    snap_val(
        "lane_b_req_tools",
        &translate_anthropic_req_to_openai(body, "m"),
    );
}

#[test]
fn lane_b_req_tool_choice_variants() {
    let mk = |tc: Option<Value>| {
        let mut b = json!({"messages": [{"role": "user", "content": "x"}]});
        if let Some(v) = tc {
            b["tool_choice"] = v;
        }
        translate_anthropic_req_to_openai(b, "m")
    };
    let mut out = String::new();
    let cases: [(&str, Option<Value>); 5] = [
        ("any", Some(json!({"type": "any"}))),
        ("tool", Some(json!({"type": "tool", "name": "pick"}))),
        ("auto", Some(json!({"type": "auto"}))),
        ("none", Some(json!({"type": "none"}))),
        ("absent", None),
    ];
    for (label, tc) in cases {
        let req = mk(tc);
        let tcv = match req.get("tool_choice") {
            Some(v) => serde_json::to_string(v).unwrap(),
            None => "ABSENT".to_owned(),
        };
        out.push_str(&format!("{label} => {tcv}\n"));
    }
    snap("lane_b_req_tool_choice", &out);
}

// ===========================================================================
// Lane B response: translate_openai_resp_to_anthropic (OpenAI -> Anthropic)
// ===========================================================================

#[test]
fn lane_b_resp_text_tools() {
    let body = json!({
        "choices": [{"message": {"content": "answer", "tool_calls": [
            {"id": "c1", "function": {"name": "f", "arguments": "{\"a\":1}"}},
            {"id": "c2", "function": {"name": "g", "arguments": "bad json"}}
        ]}, "finish_reason": "tool_calls"}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 4}
    });
    snap_val(
        "lane_b_resp_text_tools",
        &translate_openai_resp_to_anthropic(body, "claude-x"),
    );
}

#[test]
fn lane_b_resp_empty_and_malformed() {
    // empty content dropped; finish stop -> end_turn; missing usage -> 0/0.
    let empty = json!({"choices": [{"message": {"content": ""}, "finish_reason": "stop"}]});
    snap_val(
        "lane_b_resp_empty",
        &translate_openai_resp_to_anthropic(empty, "claude-x"),
    );
    // fully malformed body -> defaults, never errors.
    snap_val(
        "lane_b_resp_malformed",
        &translate_openai_resp_to_anthropic(json!({}), "m"),
    );
}

// ===========================================================================
// extract_text_from_anthropic_content + Lane C
// ===========================================================================

#[test]
fn extract_text_cases() {
    let mut out = String::new();
    let cases: Vec<(&str, Value)> = vec![
        ("string", json!("plain string")),
        (
            "blocks",
            json!([
                {"type": "text", "text": "a"},
                {"type": "tool_use", "name": "tn", "input": {"k": "v"}},
                {"type": "tool_result", "content": "r"},
                {"type": "text", "text": "b"}
            ]),
        ),
        (
            "tool_result_structured",
            json!([{"type": "tool_result", "content": [{"type": "text", "text": "structured"}]}]),
        ),
        (
            "tool_use_noname",
            json!([{"type": "tool_use", "input": {}}]),
        ),
        ("number", json!(12345)),
        ("object", json!({"obj": true})),
    ];
    for (label, v) in cases {
        out.push_str(&format!(
            "{label} => {:?}\n",
            extract_text_from_anthropic_content(&v)
        ));
    }
    snap("extract_text", &out);
}

#[test]
fn lane_c_req_full() {
    // system string; string + block messages; tool_use rendered [Tool:...];
    // tool_result flattened; envelope consts; opus -> gpt-4o.
    let body = json!({
        "model": "claude-opus-4-8",
        "system": "sys prompt",
        "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": [
                {"type": "text", "text": "ok "},
                {"type": "tool_use", "name": "calc", "input": {"n": 2}}
            ]},
            {"role": "user", "content": [{"type": "tool_result", "content": "42"}]}
        ]
    });
    snap_val(
        "lane_c_req_full",
        &translate_anthropic_req_to_chatgpt(&body),
    );
}

#[test]
fn lane_c_req_system_array_drop_default_role() {
    // array system dropped -> ""; missing role -> "user"; default model -> gpt-4o.
    let body = json!({
        "system": [{"type": "text", "text": "arr"}],
        "messages": [{"content": "noRole"}]
    });
    snap_val(
        "lane_c_req_system_drop",
        &translate_anthropic_req_to_chatgpt(&body),
    );
}

#[test]
fn lane_c_resp() {
    let present = json!({"message": {"content": {"parts": ["the answer"]}}});
    snap_val(
        "lane_c_resp_present",
        &translate_chatgpt_resp_to_anthropic(present, "claude-x"),
    );
    // missing parts -> ""; stop_reason always end_turn; usage always 0/0.
    snap_val(
        "lane_c_resp_missing",
        &translate_chatgpt_resp_to_anthropic(json!({}), "m"),
    );
}

// ===========================================================================
// Streaming: Anthropic -> OpenAI  (#5 == #17, must be byte-identical)
// ===========================================================================

#[tokio::test]
async fn stream_anthropic_to_openai_twins() {
    let input = fixture("in_anthropic_stream.sse");
    let chat_id = new_chat_id();

    // #17 axum Body source.
    let out17 = collect_stream(translate_body_anthropic_to_openai(
        axum::body::Body::from(input.clone()),
        chat_id.clone(),
    ))
    .await;

    // #5 reqwest::Response source, same chat_id.
    let out5 = collect_stream(translate_anthropic_stream(
        reqwest_resp(input.clone()),
        chat_id.clone(),
    ))
    .await;

    // Twin invariant: identical bytes for identical input + id.
    assert_eq!(
        out5, out17,
        "translate_anthropic_stream != translate_body_anthropic_to_openai"
    );
    snap("stream_anthropic_to_openai", &out17);
}

// ===========================================================================
// Streaming: OpenAI -> Anthropic  (#16)
// ===========================================================================

#[tokio::test]
async fn stream_openai_to_anthropic_text_tool_finish() {
    let out = collect_stream(translate_openai_stream_to_anthropic(
        axum::body::Body::from(fixture("in_openai_stream.sse")),
        "claude-x".to_owned(),
        new_msg_id(),
    ))
    .await;
    snap("stream_openai_to_anthropic", &out);
}

#[tokio::test]
async fn stream_openai_to_anthropic_multitool_gap() {
    // Two tools, no finish: pins the my_idx+1 gap (text slot 0 reserved) and
    // sequential tool indexing; no close/message_delta (finish never arrives).
    let out = collect_stream(translate_openai_stream_to_anthropic(
        axum::body::Body::from(fixture("in_openai_stream_multitool.sse")),
        "claude-x".to_owned(),
        new_msg_id(),
    ))
    .await;
    snap("stream_openai_to_anthropic_multitool", &out);
}

#[tokio::test]
async fn stream_openai_to_anthropic_finish_stop() {
    let out = collect_stream(translate_openai_stream_to_anthropic(
        axum::body::Body::from(fixture("in_openai_stream_stop.sse")),
        "claude-x".to_owned(),
        new_msg_id(),
    ))
    .await;
    snap("stream_openai_to_anthropic_stop", &out);
}

#[tokio::test]
async fn stream_openai_to_anthropic_finish_length() {
    let out = collect_stream(translate_openai_stream_to_anthropic(
        axum::body::Body::from(fixture("in_openai_stream_length.sse")),
        "claude-x".to_owned(),
        new_msg_id(),
    ))
    .await;
    snap("stream_openai_to_anthropic_length", &out);
}

// ===========================================================================
// Streaming: chatgpt.com -> Anthropic  (#11)
// ===========================================================================

#[tokio::test]
async fn stream_chatgpt_to_anthropic_endturn_multibyte() {
    // Growing accumulated parts[0], multibyte deltas, terminated by end_turn:true.
    let out = collect_stream(translate_chatgpt_stream_to_anthropic(
        axum::body::Body::from(fixture("in_chatgpt_stream.sse")),
        "claude-x".to_owned(),
        new_msg_id(),
    ))
    .await;
    snap("stream_chatgpt_to_anthropic", &out);
}

#[tokio::test]
async fn stream_chatgpt_to_anthropic_done() {
    let out = collect_stream(translate_chatgpt_stream_to_anthropic(
        axum::body::Body::from(fixture("in_chatgpt_stream_done.sse")),
        "claude-x".to_owned(),
        new_msg_id(),
    ))
    .await;
    snap("stream_chatgpt_to_anthropic_done", &out);
}

#[tokio::test]
async fn stream_chatgpt_to_anthropic_empty() {
    // Empty stream still emits message_start + ping + message_delta + message_stop
    // (no content_block_stop since no text ever opened).
    let out = collect_stream(translate_chatgpt_stream_to_anthropic(
        axum::body::Body::from(fixture("in_chatgpt_stream_empty.sse")),
        "claude-x".to_owned(),
        new_msg_id(),
    ))
    .await;
    snap("stream_chatgpt_to_anthropic_empty", &out);
}

// ===========================================================================
// Dispatchers (#10, #14, #15): Content-Type forcing + delegation + malformed
// ===========================================================================

#[tokio::test]
async fn dispatch_anthropic_to_openai_json() {
    let val = json!({
        "model": "claude-x",
        "content": [{"type": "text", "text": "hi"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 1, "output_tokens": 2}
    });
    let resp = axum_resp("application/json", serde_json::to_vec(&val).unwrap());
    let (ct, body) = resp_parts(
        translate_response_anthropic_to_openai(resp)
            .await
            .expect("well-formed body translates"),
    )
    .await;
    assert_eq!(ct, "application/json");
    // delegation: dispatcher body == pure fn output (masked).
    assert_eq!(
        mask(&body),
        mask(&serde_json::to_string(&translate_from_anthropic(val)).unwrap())
    );
    snap("dispatch_anthropic_to_openai_json", &body);
}

#[tokio::test]
async fn dispatch_anthropic_to_openai_stream() {
    let resp = axum_resp("text/event-stream", fixture("in_anthropic_stream.sse"));
    let (ct, body) = resp_parts(
        translate_response_anthropic_to_openai(resp)
            .await
            .expect("streaming body translates"),
    )
    .await;
    assert_eq!(ct, "text/event-stream");
    snap("dispatch_anthropic_to_openai_stream", &body);
}

#[tokio::test]
async fn dispatch_anthropic_to_openai_malformed() {
    // A malformed non-streaming body is now a TYPED error (arch #6), never a
    // silently forwarded fabricated `{}` success.
    let resp = axum_resp("application/json", b"not json{{".to_vec());
    let err = translate_response_anthropic_to_openai(resp)
        .await
        .expect_err("a malformed body is a typed error, not a silent {}");
    assert_eq!(err, TranslateError::ResponseParse);
}

#[tokio::test]
async fn dispatch_openai_to_anthropic_json() {
    let val = json!({
        "choices": [{"message": {"content": "hey"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1}
    });
    let resp = axum_resp("application/json", serde_json::to_vec(&val).unwrap());
    let (ct, body) = resp_parts(
        translate_response_openai_to_anthropic(resp, "claude-x")
            .await
            .expect("well-formed body translates"),
    )
    .await;
    assert_eq!(ct, "application/json");
    assert_eq!(
        mask(&body),
        mask(&serde_json::to_string(&translate_openai_resp_to_anthropic(val, "claude-x")).unwrap())
    );
    snap("dispatch_openai_to_anthropic_json", &body);
}

#[tokio::test]
async fn dispatch_openai_to_anthropic_stream() {
    let resp = axum_resp("text/event-stream", fixture("in_openai_stream.sse"));
    let (ct, body) = resp_parts(
        translate_response_openai_to_anthropic(resp, "claude-x")
            .await
            .expect("streaming body translates"),
    )
    .await;
    assert_eq!(ct, "text/event-stream");
    snap("dispatch_openai_to_anthropic_stream", &body);
}

#[tokio::test]
async fn dispatch_openai_to_anthropic_malformed() {
    let resp = axum_resp("application/json", b"}{garbage".to_vec());
    let err = translate_response_openai_to_anthropic(resp, "m")
        .await
        .expect_err("a malformed body is a typed error, not a silent {}");
    assert_eq!(err, TranslateError::ResponseParse);
}

#[tokio::test]
async fn dispatch_chatgpt_to_anthropic_json() {
    let val = json!({"message": {"content": {"parts": ["yo"]}}});
    let resp = axum_resp("application/json", serde_json::to_vec(&val).unwrap());
    let (ct, body) = resp_parts(
        translate_response_chatgpt_to_anthropic(resp, "claude-x")
            .await
            .expect("well-formed body translates"),
    )
    .await;
    assert_eq!(ct, "application/json");
    assert_eq!(
        mask(&body),
        mask(
            &serde_json::to_string(&translate_chatgpt_resp_to_anthropic(val, "claude-x")).unwrap()
        )
    );
    snap("dispatch_chatgpt_to_anthropic_json", &body);
}

#[tokio::test]
async fn dispatch_chatgpt_to_anthropic_stream() {
    let resp = axum_resp("text/event-stream", fixture("in_chatgpt_stream_done.sse"));
    let (ct, body) = resp_parts(
        translate_response_chatgpt_to_anthropic(resp, "claude-x")
            .await
            .expect("streaming body translates"),
    )
    .await;
    assert_eq!(ct, "text/event-stream");
    snap("dispatch_chatgpt_to_anthropic_stream", &body);
}

#[tokio::test]
async fn dispatch_chatgpt_to_anthropic_malformed() {
    let resp = axum_resp("application/json", b"@@@".to_vec());
    let err = translate_response_chatgpt_to_anthropic(resp, "m")
        .await
        .expect_err("a malformed body is a typed error, not a silent {}");
    assert_eq!(err, TranslateError::ResponseParse);
}

// ===========================================================================
// Cross-chunk carry: fragmenting a stream into small char-boundary chunks must
// yield byte-identical output to feeding it as one frame. The id is held fixed
// across both runs so no masking is needed — any difference is a buffering bug.
// A rewrite that drops the partial-line buffer fails these; the single-frame
// goldens alone do not.
// ===========================================================================

// translate_body_anthropic_to_openai (axum Body source, #17).
#[tokio::test]
async fn stream_anthropic_to_openai_chunked_body() {
    let input = fixture("in_anthropic_stream.sse");
    let id = "chatcmpl-fixedchunk".to_owned();
    let whole = collect_stream(translate_body_anthropic_to_openai(
        axum::body::Body::from(input.clone()),
        id.clone(),
    ))
    .await;
    let fragmented = collect_stream(translate_body_anthropic_to_openai(
        axum_stream_body(char_chunks(&input, 3)),
        id,
    ))
    .await;
    assert_eq!(
        fragmented, whole,
        "translate_body_anthropic_to_openai corrupts output when SSE lines split across chunks"
    );
}

// translate_anthropic_stream (reqwest::Response source, #5) — separate buffer.
#[tokio::test]
async fn stream_anthropic_to_openai_chunked_reqwest() {
    let input = fixture("in_anthropic_stream.sse");
    let id = "chatcmpl-fixedchunk".to_owned();
    let whole = collect_stream(translate_anthropic_stream(
        reqwest_resp(input.clone()),
        id.clone(),
    ))
    .await;
    let fragmented = collect_stream(translate_anthropic_stream(
        reqwest_stream_resp(char_chunks(&input, 3)),
        id,
    ))
    .await;
    assert_eq!(
        fragmented, whole,
        "translate_anthropic_stream corrupts output when SSE lines split across chunks"
    );
}

// translate_openai_stream_to_anthropic (#16) — includes tool-arg deltas whose
// JSON must survive a mid-line split.
#[tokio::test]
async fn stream_openai_to_anthropic_chunked() {
    let input = fixture("in_openai_stream.sse");
    let msg_id = "msg_fixedchk".to_owned();
    let whole = collect_stream(translate_openai_stream_to_anthropic(
        axum::body::Body::from(input.clone()),
        "claude-x".to_owned(),
        msg_id.clone(),
    ))
    .await;
    let fragmented = collect_stream(translate_openai_stream_to_anthropic(
        axum_stream_body(char_chunks(&input, 3)),
        "claude-x".to_owned(),
        msg_id,
    ))
    .await;
    assert_eq!(
        fragmented, whole,
        "translate_openai_stream_to_anthropic corrupts output when SSE lines split across chunks"
    );
}

// translate_chatgpt_stream_to_anthropic (#11) — the multibyte fixture, split on
// char boundaries so each 世/界 lands whole but its `data:` line is fragmented.
#[tokio::test]
async fn stream_chatgpt_to_anthropic_chunked() {
    let input = fixture("in_chatgpt_stream.sse");
    let msg_id = "msg_fixedchk".to_owned();
    let whole = collect_stream(translate_chatgpt_stream_to_anthropic(
        axum::body::Body::from(input.clone()),
        "claude-x".to_owned(),
        msg_id.clone(),
    ))
    .await;
    let fragmented = collect_stream(translate_chatgpt_stream_to_anthropic(
        axum_stream_body(char_chunks(&input, 3)),
        "claude-x".to_owned(),
        msg_id,
    ))
    .await;
    assert_eq!(
        fragmented, whole,
        "translate_chatgpt_stream_to_anthropic corrupts output when SSE lines split across chunks"
    );
}

// Multibyte char split across RAW BYTE chunks. The current re-encoders decode
// each chunk with `from_utf8_lossy` independently, so a multibyte sequence cut
// mid-char becomes U+FFFD replacement chars — a named quirk (spec Phase 4
// Step 5, "lossy UTF-8"). Snapshot pins that exact behavior so a rewrite that
// buffers bytes and decodes UTF-8 correctly is caught as a behavior change.
#[tokio::test]
async fn stream_chatgpt_to_anthropic_multibyte_byte_split() {
    let out = collect_stream(translate_chatgpt_stream_to_anthropic(
        axum_stream_body(byte_chunks(&fixture("in_chatgpt_stream.sse"), 1)),
        "claude-x".to_owned(),
        new_msg_id(),
    ))
    .await;
    snap("stream_chatgpt_to_anthropic_multibyte_byte_split", &out);
}
