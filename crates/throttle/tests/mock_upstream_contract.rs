//! Contract tests for the loopback scripted upstream double.

#[path = "support/mock_upstream/mod.rs"]
mod mock_upstream;

use mock_upstream::{
    validate_loopback_url, AccountLimit, Admission, AdmissionDecision, MockUpstream, Script,
    ScriptStatus, Tick, Timing, Wire,
};
use reqwest::Client;

fn sorted_keys(value: &serde_json::Value) -> Vec<String> {
    value
        .as_object()
        .expect("fixture object")
        .keys()
        .cloned()
        .collect()
}

#[test]
fn owner_uses_the_supplied_tick_and_sorted_account_keys() {
    let mut owner = Admission::new(
        vec![
            AccountLimit::new("beta", 1, 10, 700),
            AccountLimit::new("alpha", 1, 10, 700),
        ],
        Tick::from_millis(0),
    )
    .expect("unique account labels");
    assert_eq!(owner.account_ids(), ["alpha", "beta"]);
    assert_eq!(
        owner.admit("alpha", Tick::from_millis(1)),
        AdmissionDecision::Allowed { remaining: 0 }
    );
    assert_eq!(
        owner.admit("alpha", Tick::from_millis(2)),
        AdmissionDecision::Limited {
            retry_after_ms: 700
        }
    );
    assert_eq!(
        owner.admit("alpha", Tick::from_millis(11)),
        AdmissionDecision::Allowed { remaining: 0 }
    );
}

#[test]
fn upstream_address_rejects_a_planted_non_loopback_host() {
    assert_eq!(
        validate_loopback_url("http://203.0.113.7:8080"),
        Err(mock_upstream::AddressError::NonLoopback)
    );
    assert!(validate_loopback_url("http://127.0.0.1:8080").is_ok());
}

#[tokio::test]
async fn each_wire_returns_the_exact_fixture_bytes() {
    let cases: &[(Script, &str, &[u8])] = &[
        (
            Script::anthropic_messages(),
            "/v1/messages",
            b"event: message_start\ndata: {\"message\":{\"id\":\"msg_fixture\",\"model\":\"claude-fixture\",\"role\":\"assistant\",\"type\":\"message\",\"usage\":{\"input_tokens\":3,\"output_tokens\":0}},\"type\":\"message_start\"}\n\nevent: content_block_delta\ndata: {\"content_block\":{\"text\":\"ok\",\"type\":\"text\"},\"delta\":{\"text\":\"ok\",\"type\":\"text_delta\"},\"index\":0,\"type\":\"content_block_delta\"}\n\nevent: message_delta\ndata: {\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1}}\n\n",
        ),
        (
            Script::openai_responses(),
            "/v1/responses",
            b"event: response.created\ndata: {\"response\":{\"id\":\"resp_fixture\",\"status\":\"in_progress\"},\"type\":\"response.created\"}\n\nevent: response.output_text.delta\ndata: {\"delta\":\"ok\",\"item_id\":\"item_fixture\",\"output_index\":0,\"type\":\"response.output_text.delta\"}\n\nevent: response.completed\ndata: {\"response\":{\"id\":\"resp_fixture\",\"model\":\"gpt-fixture\",\"output\":[{\"content\":[{\"text\":\"ok\",\"type\":\"output_text\"}],\"id\":\"item_fixture\",\"role\":\"assistant\",\"type\":\"message\"}],\"status\":\"completed\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}},\"type\":\"response.completed\"}\n\n",
        ),
        (
            Script::openai_chat(),
            "/v1/chat/completions",
            b"data: {\"choices\":[{\"delta\":{\"content\":\"ok\",\"role\":\"assistant\"},\"finish_reason\":null,\"index\":0}],\"id\":\"chat_fixture\",\"object\":\"chat.completion.chunk\"}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\",\"index\":0}],\"id\":\"chat_fixture\",\"object\":\"chat.completion.chunk\"}\n\ndata: [DONE]\n\n",
        ),
    ];
    for &(script, path, expected) in cases {
        let server =
            MockUpstream::start(script, vec![AccountLimit::new("fixture", 3, 60_000, 1_000)])
                .await
                .expect("loopback mock");
        assert!(server.addr().ip().is_loopback());
        let response = Client::new()
            .post(format!("{}{}", server.url(), path))
            .header("x-mock-account", "fixture")
            .header("authorization", "Bearer fixture-token-never-read")
            .send()
            .await
            .expect("fixture response");
        assert_eq!(response.status(), 200);
        let body = response.bytes().await.expect("fixture bytes");
        assert_eq!(body.as_ref(), expected);
        assert_eq!(server.account_ids(), ["fixture"]);
    }
}

#[tokio::test]
async fn limits_retry_errors_and_timing_controls_are_scripted() {
    let script = Script::openai_chat()
        .with_status(ScriptStatus::TooManyRequests)
        .with_timing(
            Timing::immediate()
                .with_first_byte_delay_ms(1)
                .with_cut_after_chunks(1),
        );
    let server = MockUpstream::start(script, vec![AccountLimit::new("fixture", 1, 60_000, 1_250)])
        .await
        .expect("loopback mock");
    let response = Client::new()
        .post(format!("{}{}", server.url(), Wire::OpenAiChat.path()))
        .header("x-mock-account", "fixture")
        .send()
        .await
        .expect("rate-limit response");
    assert_eq!(response.status(), 429);
    assert_eq!(response.headers()["retry-after"], "2");
    assert_eq!(response.headers()["x-ratelimit-limit"], "1");
    let body: serde_json::Value = response.json().await.expect("error JSON");
    assert_eq!(sorted_keys(&body), ["error"]);
    assert_eq!(sorted_keys(&body["error"]), ["message", "type"]);
}

#[tokio::test]
async fn overloaded_scripts_return_529_and_retry_time() {
    let script = Script::anthropic_messages()
        .with_status(ScriptStatus::Overloaded)
        .json();
    let server = MockUpstream::start(script, vec![AccountLimit::new("fixture", 2, 60_000, 2_000)])
        .await
        .expect("loopback mock");
    let response = Client::new()
        .post(format!(
            "{}{}",
            server.url(),
            Wire::AnthropicMessages.path()
        ))
        .header("x-mock-account", "fixture")
        .send()
        .await
        .expect("overload response");
    assert_eq!(response.status().as_u16(), 529);
    assert_eq!(response.headers()["retry-after"], "2");
    let body: serde_json::Value = response.json().await.expect("error JSON");
    assert_eq!(sorted_keys(&body), ["error"]);
    assert_eq!(sorted_keys(&body["error"]), ["message", "type"]);
}
