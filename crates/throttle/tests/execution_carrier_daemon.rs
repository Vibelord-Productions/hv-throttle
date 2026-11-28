//! Card P2.3 heavy twin: the attempt carrier against a SPAWNED daemon.
//!
//! The binary under test is the deployed `throttle` composition
//! (`EdgeBoot::establish_production`, `ExecutionAuthorityPolicy::None`), so
//! this file proves the process-boundary half of the card that the in-process
//! PR tier (`src/proxy.rs` `proxy::tests::execution_carrier`) cannot:
//!
//! * a request CARRYING `x-throttle-attempt` is refused `503
//!   authority_unavailable` as a complete §8 document, and the recording
//!   upstream — bound before the daemon, pointed at through the debug-only
//!   `THROTTLE_TEST_UPSTREAM_CODEX` seam — saw NOTHING;
//! * a request WITHOUT the carrier is the unchanged Codex path: one upstream
//!   hit, no `x-throttle-attempt` and no `x-throttle-*` header upstream, and
//!   the bearer the upstream saw is the ACCOUNT credential's fingerprint,
//!   never the caller's;
//! * the child's OWN egress audit resolves loopback for every account.
//!
//! The Verifier-policy arms (wrong model 422 / route 403 / stale epoch 409 /
//! valid 200) need an authority only the RC agent composes; they run in the
//! PR tier over loopback TCP against the same recorder shape.
//!
//! `sqlite,heavy`: it spawns a real daemon (see `tests/support/mod.rs` for the
//! isolation contract) and runs under `scripts/verify.sh heavy`.

#![cfg(target_os = "linux")]

mod support;

use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use support::recording_upstream::{fingerprint, RecordingUpstream};
use support::SpawnedDaemon;

const ATTEMPT_CARRIER_HEADER: &str = "x-throttle-attempt";
/// The fixture Codex credential `tests/support/mod.rs` seeds for `codex-a`.
const CODEX_FIXTURE_ACCESS_TOKEN: &str = "codex-access-token";

/// A minimal Anthropic-shaped loopback upstream for the claude pool the
/// two-family fixture also hosts; never exercised here, present so every
/// account resolves loopback.
async fn bind_claude_mock() -> String {
    let app = Router::new().route(
        "/v1/messages",
        post(|| async {
            Json(json!({
                "id": "msg_unused",
                "type": "message",
                "role": "assistant",
                "model": "claude-test",
                "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 1, "output_tokens": 1}
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind claude mock");
    let url = format!(
        "http://{}",
        listener.local_addr().expect("claude mock addr")
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    url
}

fn responses_body(stream: bool) -> Value {
    json!({
        "model": "gpt-5-codex",
        "stream": stream,
        "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}]}]
    })
}

#[tokio::test]
async fn a_carried_request_is_refused_before_upstream_and_a_plain_one_forwards_without_the_carrier()
{
    // Both upstreams exist BEFORE the daemon: zero hits can never be "not
    // listening yet".
    let recorder = RecordingUpstream::bind().await;
    let claude = bind_claude_mock().await;
    let daemon = SpawnedDaemon::spawn_two_family_pools(&claude, recorder.url()).await;
    let client = reqwest::Client::new();
    let codex = format!("{}/backend-api/codex/responses", daemon.codex_pool_url());
    // VIBE-3916: the Codex data port serves only its managed client token, so
    // the caller presents it as a managed client would; it is still the
    // caller's bearer, never the account credential.
    let caller_bearer = format!("Bearer {}", daemon.pool_token("codex"));

    // Arm 1: carrier + the deployed composition's `None` policy → 503, a
    // strict §8 document, no correlation invented, nothing upstream.
    let response = client
        .post(&codex)
        .header("authorization", &caller_bearer)
        .header(ATTEMPT_CARRIER_HEADER, "grant-payload.grant-signature")
        .json(&responses_body(true))
        .send()
        .await
        .expect("daemon answers");
    assert_eq!(response.status().as_u16(), 503, "carrier under None is 503");
    assert_eq!(
        response
            .headers()
            .get("x-throttle-refusal")
            .and_then(|v| v.to_str().ok()),
        Some("authority_unavailable")
    );
    let doc: Value = response.json().await.expect("json refusal");
    assert_eq!(doc["code"], "authority_unavailable");
    assert_eq!(doc["retryable"], true);
    assert!(
        doc["attempt_id"].is_null(),
        "the None edge decodes nothing: {doc}"
    );
    assert!(doc["epoch"].is_null());
    assert!(doc["detail"].is_string());
    recorder.assert_zero_hits();

    // Arm 2: no carrier → the unchanged Codex path. One hit, carrier-free,
    // under the ACCOUNT credential the harness seeded for `codex-a`.
    let response = client
        .post(&codex)
        .header("authorization", &caller_bearer)
        .json(&responses_body(true))
        .send()
        .await
        .expect("daemon answers");
    assert_eq!(response.status().as_u16(), 200);
    let body = response.text().await.expect("body");
    assert!(
        body.contains("\"type\":\"response.completed\""),
        "the recorder's definitive terminal reached the client: {body}"
    );
    recorder.assert_hits(1);
    recorder.assert_no_request_carries(ATTEMPT_CARRIER_HEADER);
    for request in recorder.requests() {
        assert!(
            request
                .headers
                .iter()
                .all(|(name, _)| !name.starts_with("x-throttle-")),
            "an x-throttle-* header reached upstream: {:?}",
            request.headers
        );
    }
    recorder.assert_bearer_fingerprint_is(&fingerprint(
        format!("Bearer {CODEX_FIXTURE_ACCESS_TOKEN}").as_bytes(),
    ));
    let caller_fp = fingerprint(caller_bearer.as_bytes());
    assert!(
        recorder
            .requests()
            .iter()
            .all(|request| request.header("authorization") != Some(caller_fp.as_str())),
        "the caller's bearer must never reach upstream"
    );

    // Arm 3: the child's own egress audit — every account loopback.
    let log = std::fs::read_to_string(daemon.log_path()).expect("daemon log");
    support::egress_audit_verdict(&log).expect("every resolved upstream is loopback");
    assert!(
        log.contains("attempt carrier refused: this edge composes no execution authority"),
        "the refusal is logged with its reason"
    );
}
