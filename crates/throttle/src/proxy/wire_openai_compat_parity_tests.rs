//! Oracle tests for the OpenAI-compatible chat adapter.

use bytes::Bytes;
use hv_contracts::model::RequestClass;
use hv_inference::dispatch::tap::{StreamFacts, StreamMarker, TerminalEvent, UsageFacts};
use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit};
use hv_inference::http::facts::RequestFacts;
use axum::http::HeaderMap;

use crate::provider::WireProtocol;
use crate::translate::WireBridge;

use super::StatusClass;

const AUTH_BODY: &[u8] =
    include_bytes!("../../tests/fixtures/provider/deepseek/auth-401-invalid-key.body.json");
const BALANCE_BODY: &[u8] =
    include_bytes!("../../tests/fixtures/provider/deepseek/quota-insufficient-balance.body.json");
const ENTITLEMENT_BODY: &[u8] =
    include_bytes!("../../tests/fixtures/wire_verdicts/proxy-entitlement-denial.body.json");
const RATE_LIMIT_BODY: &[u8] =
    include_bytes!("../../tests/fixtures/wire_verdicts/proxy-rate-limit-diagnostic.body.json");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LegacyOutcome {
    Success,
    RateLimited,
    Overloaded,
    Unauthorized,
    ModelUnavailable,
    RequestRejected,
    BalanceExhausted,
    RetryableFailure,
    TerminalFailure,
}

// One mapping from the legacy serve-loop outcome to the closed adapter verdict.
const LEGACY_TO_VERDICT: &[(LegacyOutcome, Verdict)] = &[
    (LegacyOutcome::Success, Verdict::Accepted),
    (LegacyOutcome::RateLimited, Verdict::RateLimited),
    (LegacyOutcome::Overloaded, Verdict::Overloaded),
    (
        LegacyOutcome::Unauthorized,
        Verdict::AuthenticationRejected,
    ),
    (
        LegacyOutcome::ModelUnavailable,
        Verdict::ModelUnavailable,
    ),
    (
        LegacyOutcome::RequestRejected,
        Verdict::RequestRejected,
    ),
    (
        LegacyOutcome::BalanceExhausted,
        Verdict::BalanceExhausted,
    ),
    (
        LegacyOutcome::RetryableFailure,
        Verdict::RetryableFailure,
    ),
    (
        LegacyOutcome::TerminalFailure,
        Verdict::TerminalFailure,
    ),
];

struct RecordedResponse {
    name: &'static str,
    status: u16,
    body: &'static [u8],
}

const RECORDED_RESPONSES: &[RecordedResponse] = &[
    RecordedResponse {
        name: "deepseek-authentication",
        status: 401,
        body: AUTH_BODY,
    },
    RecordedResponse {
        name: "deepseek-insufficient-balance",
        status: 429,
        body: BALANCE_BODY,
    },
    RecordedResponse {
        name: "entitlement-model-refusal",
        status: 403,
        body: ENTITLEMENT_BODY,
    },
    RecordedResponse {
        name: "rate-limit-diagnostic",
        status: 429,
        body: RATE_LIMIT_BODY,
    },
];

fn verdict_for_legacy(outcome: LegacyOutcome) -> Verdict {
    LEGACY_TO_VERDICT
        .iter()
        .find_map(|(candidate, verdict)| (*candidate == outcome).then_some(*verdict))
        .expect("legacy outcome has one mapping")
}

fn legacy_outcome(status: u16, body: &[u8]) -> LegacyOutcome {
    // Legacy status oracle: crates/throttle/src/proxy.rs:8578, StatusClass::of.
    match StatusClass::of(status) {
        StatusClass::Success => LegacyOutcome::Success,
        StatusClass::RateLimited => {
            // DeepSeek body oracle: crates/throttle/src/proxy.rs:22726,
            // is_deepseek_quota_exhausted_body.
            if super::is_deepseek_quota_exhausted_body(body) {
                LegacyOutcome::BalanceExhausted
            } else {
                LegacyOutcome::RateLimited
            }
        }
        StatusClass::Overloaded => LegacyOutcome::Overloaded,
        StatusClass::Unauthorized => LegacyOutcome::Unauthorized,
        StatusClass::Forbidden => {
            // Entitlement oracle: crates/throttle/src/proxy.rs:23003,
            // is_codex_entitlement_denial.
            let text = String::from_utf8_lossy(body);
            if super::is_codex_entitlement_denial(status, &text) {
                LegacyOutcome::ModelUnavailable
            } else {
                LegacyOutcome::RequestRejected
            }
        }
        StatusClass::BadRequest => LegacyOutcome::RequestRejected,
        StatusClass::ServerError => LegacyOutcome::RetryableFailure,
        StatusClass::Other => LegacyOutcome::TerminalFailure,
    }
}

#[test]
fn openai_compat_recorded_responses_match_legacy_loop() {
    let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
    let mut cases = 0usize;
    for recorded in RECORDED_RESPONSES {
        let response = ResponseFacts {
            status: recorded.status,
            retry_after_ms: None,
        };
        let legacy = legacy_outcome(recorded.status, recorded.body);
        let expected = verdict_for_legacy(legacy);
        let actual = adapter
            .classify(&response, recorded.body)
            .expect("recorded body is classifiable");
        assert_eq!(
            actual, expected,
            "{}: adapter differs from the legacy outcome",
            recorded.name
        );
        let cross_check = Verdict::from_legacy_response(
            recorded.status,
            response.retry_after_ms,
            recorded.body,
        )
        .expect("recorded body passes the shared legacy cross-check");
        assert_eq!(
            cross_check, expected,
            "{}: shared precedence disagrees with the legacy loop",
            recorded.name
        );
        assert_eq!(
            actual, cross_check,
            "{}: adapter and shared cross-check disagree",
            recorded.name
        );
        cases += 1;
    }
    assert!(cases > 0, "recorded response corpus was empty");
    println!("openai_compat_recorded_response_cases={cases}");
}

// Source request shape copied from crates/throttle/tests/serve_loop_characterization.rs:1247.
const SERVE_LOOP_REQUEST: &[u8] =
    br#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#;

// Source request shape copied from crates/throttle/tests/wire_dispatch_characterization.rs:357.
const WIRE_DISPATCH_REQUEST: &[u8] = br#"{"model":"claude-fable-5","max_tokens":16,"zzz_extra":1,"tools":[{"name":"mcp__throttle__demo__read","description":"read","input_schema":{"type":"object"},"defer_loading":true}],"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"tool_reference","tool_name":"mcp__throttle__demo__read"}]}]}]}"#;

// Source request shape copied from crates/throttle/tests/proxy_anthropic_characterization.rs:245.
const PROXY_ANTHROPIC_REQUEST: &[u8] =
    br#"{"model":"claude-fable-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#;

// Source request shape copied from crates/throttle/tests/characterization_codex.rs:1213.
const CHARACTERIZATION_CODEX_REQUEST: &[u8] =
    br#"{"model":"gpt-5.4","stream":true,"input":[{"role":"user","content":"hi"}],"extra":1}"#;

// Source request shape copied from crates/throttle/tests/compat_ingress_characterization.rs:204.
const COMPAT_INGRESS_REQUEST: &[u8] =
    br#"{"model":"gpt-4o","messages":[{"role":"system","content":"sys"},{"role":"user","content":"hey"}]}"#;

const REQUEST_CORPUS: &[(&str, &[u8])] = &[
    ("serve-loop", SERVE_LOOP_REQUEST),
    ("wire-dispatch", WIRE_DISPATCH_REQUEST),
    ("proxy-anthropic", PROXY_ANTHROPIC_REQUEST),
    ("characterization-codex", CHARACTERIZATION_CODEX_REQUEST),
    ("compat-ingress", COMPAT_INGRESS_REQUEST),
];

#[test]
fn openai_compat_render_matches_legacy_passthrough_bytes() {
    let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
    let mut cases = 0usize;
    for (name, body) in REQUEST_CORPUS {
        let facts = RequestFacts::from_body(body, RequestClass::Main)
            .unwrap_or_else(|_| panic!("{name}: request literal must parse"));
        let mut rendered = Vec::new();
        adapter
            .render(&facts, body, &mut rendered)
            .expect("adapter render succeeds");
        // Legacy request oracle: crates/throttle/src/translate/mod.rs:302,
        // WireBridge::translate_request.
        let legacy = WireBridge::select(WireProtocol::OpenAICompat, WireProtocol::OpenAICompat)
            .translate_request(
                "/v1/chat/completions",
                &Bytes::copy_from_slice(body),
                &HeaderMap::new(),
                "incoming-model",
                "deepseek-chat",
            )
            .expect("legacy passthrough is infallible");
        assert_eq!(
            rendered,
            legacy.body.as_ref(),
            "{name}: rendered bytes differ from the legacy request shape"
        );
        cases += 1;
    }
    assert!(cases > 0, "request corpus was empty");
    println!("openai_compat_render_cases={cases}");
}

#[test]
fn openai_compat_edit_matches_legacy_model_rewrite() {
    let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
    let target = hv_contracts::ident::Name::new("deepseek-chat").expect("bounded model name");
    let mut cases = 0usize;
    for (name, body) in REQUEST_CORPUS {
        let facts = RequestFacts::from_body(body, RequestClass::Main)
            .unwrap_or_else(|_| panic!("{name}: request literal must parse"));
        let mut edited = Vec::new();
        adapter
            .edit(
                &facts,
                body,
                &[WireEdit::Model(target.clone())],
                &mut edited,
            )
            .expect("model edit succeeds");
        // Legacy edit oracle: crates/throttle/src/proxy.rs:24206,
        // rewrite_json_model.
        let legacy = super::rewrite_json_model(&Bytes::copy_from_slice(body), target.as_str())
            .expect("legacy model rewrite succeeds");
        assert_eq!(
            edited,
            legacy.as_ref(),
            "{name}: edited bytes differ from the legacy model rewrite"
        );
        cases += 1;
    }
    assert!(cases > 0, "edit corpus was empty");
    println!("openai_compat_edit_cases={cases}");
}

// Source stream copied from crates/throttle/tests/wire_dispatch_characterization.rs:695.
const OPENAI_SSE: &[u8] = b"data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n\
data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n\
data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"completion_tokens\":2}}\n\n\
data: [DONE]\n\n";

#[test]
fn openai_compat_scan_records_usage_and_done() {
    let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
    let mut facts = StreamFacts::default();
    adapter.scan(OPENAI_SSE, &mut facts).expect("stream scan succeeds");
    assert_eq!(
        facts.usage,
        UsageFacts::Known {
            input_tokens: 0,
            output_tokens: 2,
            cache_read_tokens: None,
            cache_creation_tokens: None,
        }
    );
    assert_eq!(facts.terminal, Some(TerminalEvent::StreamEnd));
    assert_eq!(facts.end_event, Some(StreamMarker::Done));
    assert!(facts.forwarded_bytes > 0);
    let cases = 1usize;
    assert!(cases > 0, "stream corpus was empty");
    println!("openai_compat_scan_cases={cases}");
}

#[test]
fn negative_control_insufficient_balance_is_balance_exhausted() {
    let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
    let actual = adapter
        .classify(
            &ResponseFacts {
                status: 429,
                retry_after_ms: None,
            },
            BALANCE_BODY,
        )
        .expect("balance body is classifiable");
    assert_eq!(actual, Verdict::BalanceExhausted);
}

#[test]
fn openai_compat_imported_file_hygiene() {
    let adapter_source = include_str!("../wire/openai_compat.rs");
    let parity_source = include_str!("wire_openai_compat_parity_tests.rs");
    let forbidden = [
        ['u', 'n', 's', 'a', 'f', 'e'].iter().collect::<String>(),
        ['a', 'l', 'l', 'o', 'w'].iter().collect::<String>(),
        ['s', 't', 'd', ':', ':', 'p', 'r', 'o', 'c', 'e', 's', 's']
            .iter()
            .collect::<String>(),
        ['C', 'o', 'm', 'm', 'a', 'n', 'd', ':', ':', 'n', 'e', 'w']
            .iter()
            .collect::<String>(),
    ];
    for (name, source) in [("adapter", adapter_source), ("parity", parity_source)] {
        for marker in &forbidden {
            assert!(!source.contains(marker), "{name} contains {marker}");
        }
    }
    println!("openai_compat_hygiene_files=2");
}
