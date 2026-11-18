//! Contract tests for the loopback scripted upstream double.

#[path = "support/mock_upstream/mod.rs"]
mod mock_upstream;

use mock_upstream::{
    validate_loopback_url, AccountLimit, Admission, AdmissionDecision, MockUpstream, Script,
    ScriptStatus, Tick, Timing, Wire,
};
use reqwest::Client;
use std::time::{Duration, Instant};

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
    let cases = [
        (
            Script::anthropic_messages(),
            "/v1/messages",
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/golden/in_anthropic_stream.sse"
            ))
            .expect("donor fixture"),
        ),
        (
            Script::openai_responses(),
            "/v1/responses",
            b"event: response.created\ndata: {\"response\":{\"id\":\"resp_fixture\",\"status\":\"in_progress\"},\"type\":\"response.created\"}\n\nevent: response.output_text.delta\ndata: {\"delta\":\"ok\",\"item_id\":\"item_fixture\",\"output_index\":0,\"type\":\"response.output_text.delta\"}\n\nevent: response.completed\ndata: {\"response\":{\"id\":\"resp_fixture\",\"model\":\"gpt-fixture\",\"output\":[{\"content\":[{\"text\":\"ok\",\"type\":\"output_text\"}],\"id\":\"item_fixture\",\"role\":\"assistant\",\"type\":\"message\"}],\"status\":\"completed\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}},\"type\":\"response.completed\"}\n\n".to_vec(),
        ),
        (
            Script::openai_chat(),
            "/v1/chat/completions",
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/golden/in_openai_stream.sse"
            ))
            .expect("donor fixture"),
        ),
    ];
    for (script, path, expected) in cases {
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
        assert_eq!(body.as_ref(), expected.as_slice());
        assert_eq!(server.account_ids(), ["fixture"]);
    }
}

#[tokio::test]
async fn successful_stream_observes_cut_and_stall() {
    let donor = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/in_anthropic_stream.sse"
    ))
    .expect("donor fixture");
    // Include the double newline, as split_frames does.
    let first_frame_end = donor
        .windows(2)
        .position(|pair| pair == b"\n\n")
        .expect("first donor frame boundary")
        + 2;
    let cases = [
        (
            Timing::immediate().with_cut_after_chunks(1),
            &donor[..first_frame_end],
            Duration::ZERO,
        ),
        (
            Timing::immediate().with_stall_after_chunks(1, 300),
            donor.as_slice(),
            Duration::from_millis(300),
        ),
    ];
    for (timing, expected, minimum_elapsed) in cases {
        let server = MockUpstream::start(
            Script::anthropic_messages().with_timing(timing),
            vec![AccountLimit::new("fixture", 1, 60_000, 1_000)],
        )
        .await
        .expect("loopback mock");
        let request = Client::new()
            .post(format!(
                "{}{}",
                server.url(),
                Wire::AnthropicMessages.path()
            ))
            .header("x-mock-account", "fixture");
        let started = Instant::now();
        let response = request.send().await.expect("successful stream");
        assert_eq!(response.status(), 200);
        let body = response.bytes().await.expect("stream bytes");
        let elapsed = started.elapsed();
        assert_eq!(body.as_ref(), expected);
        assert!(
            elapsed >= minimum_elapsed,
            "body arrived after {elapsed:?}, before {minimum_elapsed:?}"
        );
    }
}

#[tokio::test]
async fn limits_retry_headers_and_sorted_error_keys_are_scripted() {
    let script = Script::openai_chat().with_status(ScriptStatus::TooManyRequests);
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
