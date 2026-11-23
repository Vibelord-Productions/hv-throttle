//! Oracle tests for the Anthropic Messages adapter.

use bytes::Bytes;
use hv_contracts::ident::Name;
use hv_contracts::model::RequestClass;
use hv_inference::dispatch::tap::{StreamFacts, TerminalEvent, UsageFacts};
use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit};
use hv_inference::http::facts::RequestFacts;

use crate::wire::anthropic::AnthropicAdapter;

struct RecordedResponse {
    name: &'static str,
    provider: &'static str,
    status: u16,
    retry_after_ms: Option<u64>,
    body: &'static [u8],
}

const RECORDED_RESPONSES: &[RecordedResponse] = &[
    RecordedResponse {
        name: "provider/anthropic/fable-share-rejection.json",
        provider: "anthropic",
        status: 429,
        retry_after_ms: None,
        body: include_bytes!("../../tests/fixtures/provider/anthropic/fable-share-rejection.json"),
    },
    RecordedResponse {
        name: "provider/anthropic/oauth-usage-200.body.json",
        provider: "anthropic",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("../../tests/fixtures/provider/anthropic/oauth-usage-200.body.json"),
    },
    RecordedResponse {
        name: "provider/anthropic/sse-usage-zero.sse",
        provider: "anthropic",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("../../tests/fixtures/provider/anthropic/sse-usage-zero.sse"),
    },
    RecordedResponse {
        name: "provider/anthropic/unified-200-allowed.json",
        provider: "anthropic",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("../../tests/fixtures/provider/anthropic/unified-200-allowed.json"),
    },
    RecordedResponse {
        name: "provider/anthropic/unified-429-rejected.json",
        provider: "anthropic",
        status: 429,
        retry_after_ms: None,
        body: include_bytes!("../../tests/fixtures/provider/anthropic/unified-429-rejected.json"),
    },
    RecordedResponse {
        name: "provider/impossible/anthropic-unified-remaining.json",
        provider: "anthropic",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!(
            "../../tests/fixtures/provider/impossible/anthropic-unified-remaining.json"
        ),
    },
    RecordedResponse {
        name: "provider/impossible/anthropic-quota-remaining.json",
        provider: "anthropic",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!(
            "../../tests/fixtures/provider/impossible/anthropic-quota-remaining.json"
        ),
    },
    RecordedResponse {
        name: "provider/kimi/usages-2026-07-29.body.json",
        provider: "kimi",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("../../tests/fixtures/provider/kimi/usages-2026-07-29.body.json"),
    },
    RecordedResponse {
        name: "provider/kimi/reconstructed-overfull-nonstandard-limit.body.json",
        provider: "kimi",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!(
            "../../tests/fixtures/provider/kimi/reconstructed-overfull-nonstandard-limit.body.json"
        ),
    },
    RecordedResponse {
        name: "provider/kimi/transport-omission-headers.json",
        provider: "kimi",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("../../tests/fixtures/provider/kimi/transport-omission-headers.json"),
    },
    RecordedResponse {
        name: "provider/zai/429-1113-insufficient-balance-openai.body.json",
        provider: "zai",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!(
            "../../tests/fixtures/provider/zai/429-1113-insufficient-balance-openai.body.json"
        ),
    },
    RecordedResponse {
        name: "provider/zai/429-1302-rate-limit-anthropic.body.json",
        provider: "zai",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!(
            "../../tests/fixtures/provider/zai/429-1302-rate-limit-anthropic.body.json"
        ),
    },
    RecordedResponse {
        name: "provider/zai/429-1308-usage-limit-anthropic.body.json",
        provider: "zai",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!(
            "../../tests/fixtures/provider/zai/429-1308-usage-limit-anthropic.body.json"
        ),
    },
    RecordedResponse {
        name: "provider/zai/429-1310-bracketed-message.body.json",
        provider: "zai",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!(
            "../../tests/fixtures/provider/zai/429-1310-bracketed-message.body.json"
        ),
    },
    RecordedResponse {
        name: "provider/zai/quota-limit-200-error-envelope.body.json",
        provider: "zai",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!(
            "../../tests/fixtures/provider/zai/quota-limit-200-error-envelope.body.json"
        ),
    },
    RecordedResponse {
        name: "provider/zai/quota-limit-success.body.json",
        provider: "zai",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("../../tests/fixtures/provider/zai/quota-limit-success.body.json"),
    },
    RecordedResponse {
        name: "provider/zai/reconstructed-quota-limit-reordered-overfull.body.json",
        provider: "zai",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!(
            "../../tests/fixtures/provider/zai/reconstructed-quota-limit-reordered-overfull.body.json"
        ),
    },
    RecordedResponse {
        name: "provider/deepseek/quota-insufficient-balance.body.json",
        provider: "deepseek",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!(
            "../../tests/fixtures/provider/deepseek/quota-insufficient-balance.body.json"
        ),
    },
    RecordedResponse {
        name: "wire_verdicts/proxy-entitlement-denial.body.json",
        provider: "codex",
        status: 403,
        retry_after_ms: None,
        body: include_bytes!("../../tests/fixtures/wire_verdicts/proxy-entitlement-denial.body.json"),
    },
    RecordedResponse {
        name: "wire_verdicts/proxy-rate-limit-diagnostic.body.json",
        provider: "anthropic",
        status: 429,
        retry_after_ms: Some(5_000),
        body: include_bytes!("../../tests/fixtures/wire_verdicts/proxy-rate-limit-diagnostic.body.json"),
    },
];

const LEGACY_OUTCOME_TO_VERDICT: &[(&str, Verdict)] = &[
    ("StatusClass::Success at proxy.rs:8577", Verdict::Accepted),
    ("StatusClass::RateLimited at proxy.rs:8577", Verdict::RateLimited),
    (
        "provider durable quota body at proxy.rs:22622, 22640, 22700",
        Verdict::BalanceExhausted,
    ),
    (
        "StatusClass::Overloaded at proxy.rs:8577",
        Verdict::Overloaded,
    ),
    (
        "StatusClass::Unauthorized at proxy.rs:8577",
        Verdict::AuthenticationRejected,
    ),
    (
        "StatusClass::BadRequest at proxy.rs:8577",
        Verdict::RequestRejected,
    ),
    (
        "Codex entitlement helper at proxy.rs:23003",
        Verdict::ModelUnavailable,
    ),
    (
        "StatusClass::ServerError at proxy.rs:8577",
        Verdict::RetryableFailure,
    ),
    (
        "unmatched status arm at proxy.rs:15994",
        Verdict::TerminalFailure,
    ),
];

fn mapped_legacy_verdict(outcome: &str) -> Verdict {
    LEGACY_OUTCOME_TO_VERDICT
        .iter()
        .find_map(|(label, verdict)| (*label == outcome).then_some(*verdict))
        .unwrap_or_else(|| panic!("legacy outcome is missing from the mapping table: {outcome}"))
}

fn legacy_verdict(case: &RecordedResponse) -> Verdict {
    // The Anthropic serve loop dispatches its status arm at proxy.rs:15994.
    // The status classifier is StatusClass::of at proxy.rs:8577.
    let status_class = super::StatusClass::of(case.status);
    if case.provider == "zai" && case.status == 429 {
        // The Z.ai 429 arm calls zai_business_code at proxy.rs:22640 and
        // is_zai_quota_exhausted_body at proxy.rs:22700.
        if let Some(code) = super::zai_business_code(case.body) {
            return if super::is_zai_durable_quota_code(code) {
                mapped_legacy_verdict(
                    "provider durable quota body at proxy.rs:22622, 22640, 22700",
                )
            } else {
                mapped_legacy_verdict("StatusClass::RateLimited at proxy.rs:8577")
            };
        }
    }
    if case.provider == "kimi"
        && case.status == 429
        && super::is_kimi_quota_exhausted_body(case.body)
    {
        // The Kimi 429 arm calls is_kimi_quota_exhausted_body at proxy.rs:22570.
        return mapped_legacy_verdict(
            "provider durable quota body at proxy.rs:22622, 22640, 22700",
        );
    }
    if case.provider == "deepseek"
        && case.status == 429
        && super::is_deepseek_quota_exhausted_body(case.body)
    {
        // The DeepSeek 429 arm calls is_deepseek_quota_exhausted_body at proxy.rs:22726.
        return mapped_legacy_verdict(
            "provider durable quota body at proxy.rs:22622, 22640, 22700",
        );
    }
    if case.provider == "codex"
        && super::is_codex_entitlement_denial(
            case.status,
            std::str::from_utf8(case.body).unwrap_or_default(),
        )
    {
        // The Codex loop calls is_codex_entitlement_denial at proxy.rs:23003.
        return mapped_legacy_verdict("Codex entitlement helper at proxy.rs:23003");
    }

    match status_class {
        super::StatusClass::Success => {
            mapped_legacy_verdict("StatusClass::Success at proxy.rs:8577")
        }
        super::StatusClass::RateLimited => {
            mapped_legacy_verdict("StatusClass::RateLimited at proxy.rs:8577")
        }
        super::StatusClass::Overloaded => {
            mapped_legacy_verdict("StatusClass::Overloaded at proxy.rs:8577")
        }
        super::StatusClass::Unauthorized => {
            mapped_legacy_verdict("StatusClass::Unauthorized at proxy.rs:8577")
        }
        super::StatusClass::BadRequest => {
            mapped_legacy_verdict("StatusClass::BadRequest at proxy.rs:8577")
        }
        super::StatusClass::ServerError => {
            mapped_legacy_verdict("StatusClass::ServerError at proxy.rs:8577")
        }
        super::StatusClass::Forbidden | super::StatusClass::Other => {
            mapped_legacy_verdict("unmatched status arm at proxy.rs:15994")
        }
    }
}

fn request_facts(body: &[u8]) -> RequestFacts {
    RequestFacts::from_body(body, RequestClass::Main).expect("request corpus has model facts")
}

#[test]
fn anthropic_recorded_responses_match_the_legacy_loop() {
    assert!(!RECORDED_RESPONSES.is_empty());
    assert_eq!(LEGACY_OUTCOME_TO_VERDICT.len(), 9);
    let adapter = AnthropicAdapter::new();
    let mut count = 0usize;
    for case in RECORDED_RESPONSES {
        let legacy = legacy_verdict(case);
        let actual = adapter
            .classify(
                &ResponseFacts {
                    status: case.status,
                    retry_after_ms: case.retry_after_ms,
                },
                case.body,
            )
            .unwrap_or_else(|error| panic!("{} returned no verdict: {error:?}", case.name));
        let trait_cross_check = Verdict::from_legacy_response(
            case.status,
            case.retry_after_ms,
            case.body,
        )
        .unwrap_or_else(|error| panic!("{} cross-check failed: {error:?}", case.name));
        assert_eq!(actual, trait_cross_check, "{} trait cross-check", case.name);
        assert_eq!(actual, legacy, "{}", case.name);
        count += 1;
    }
    println!("anthropic recorded response cases: {count}");
}

#[test]
fn anthropic_render_matches_legacy_request_shaping() {
    // Request literal copied from tests/proxy_anthropic_characterization.rs:244.
    const DIRECT: &[u8] =
        br#"{"model":"claude-fable-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#;
    // Request literal copied from tests/wire_dispatch_characterization.rs:454.
    const CHATGPT_CASE: &[u8] =
        br#"{"model":"claude-fable-5","max_tokens":16,"system":"be terse","messages":[{"role":"user","content":"hello"}]}"#;
    // Request literal copied from tests/wire_dispatch_characterization.rs:642.
    const COMPAT_CASE: &[u8] =
        br#"{"model":"claude-fable-5","max_tokens":24,"system":"sys","messages":[{"role":"user","content":"hey"}]}"#;
    // Request literal copied from tests/serve_loop_characterization.rs:1246.
    const BETA_CASE: &[u8] =
        br#"{"model":"claude-fable-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#;
    let corpus = [DIRECT, CHATGPT_CASE, COMPAT_CASE, BETA_CASE];
    let adapter = AnthropicAdapter::new();
    let mut count = 0usize;
    for body in corpus {
        let facts = request_facts(body);
        let legacy = crate::translate::WireBridge::Passthrough
            .translate_request(
                "/v1/messages",
                &Bytes::copy_from_slice(body),
                &axum::http::HeaderMap::new(),
                facts.model.as_str(),
                facts.model.as_str(),
            )
            .expect("legacy passthrough request shaping");
        let mut rendered = Vec::new();
        adapter
            .render(&facts, body, &mut rendered)
            .expect("Anthropic render");
        assert_eq!(rendered, legacy.body.as_ref());
        count += 1;
    }

    // The legacy model rewrite is the request edit path used by Kimi, Muse
    // Code, and Z.ai. Its bytes are compared with the registered edit.
    let edit_body = request_facts(DIRECT);
    let target = Name::new("glm-5").expect("registered target model");
    let legacy = super::rewrite_json_model(&Bytes::copy_from_slice(DIRECT), target.as_str())
        .expect("legacy model rewrite");
    let mut edited = Vec::new();
    adapter
        .edit(
            &edit_body,
            DIRECT,
            &[WireEdit::Model(target)],
            &mut edited,
        )
        .expect("registered model edit");
    assert_eq!(edited, legacy.as_ref());
    count += 1;
    assert!(count > 0);
    println!("anthropic request cases: {count}");
}

#[test]
fn anthropic_scan_records_usage_and_terminal_facts() {
    let adapter = AnthropicAdapter::new();
    let mut facts = StreamFacts::default();
    adapter
        .scan(
            include_bytes!("../../tests/fixtures/provider/anthropic/sse-usage-zero.sse"),
            &mut facts,
        )
        .expect("recorded Anthropic SSE is valid");
    assert_eq!(
        facts.usage,
        UsageFacts::Known {
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: None,
            cache_creation_tokens: None,
        }
    );
    assert_eq!(facts.terminal, Some(TerminalEvent::Complete));
    assert!(facts.marked_lines > 0);
}

#[test]
fn negative_control_zai_business_code_wrong_class_fails_the_corpus() {
    let case = RECORDED_RESPONSES
        .iter()
        .find(|case| case.name.ends_with("429-1308-usage-limit-anthropic.body.json"))
        .expect("the 1308 recorded response is present");
    let adapter = AnthropicAdapter::new();
    let actual = adapter
        .classify(
            &ResponseFacts {
                status: case.status,
                retry_after_ms: case.retry_after_ms,
            },
            case.body,
        )
        .expect("1308 has a verdict");
    assert_eq!(actual, Verdict::BalanceExhausted, "Z.ai 1308 must remain durable");
}

#[test]
fn anthropic_errors_never_echo_credential_values() {
    let secret = b"synthetic-credential-value";
    let adapter = AnthropicAdapter::new();
    let error = adapter
        .classify(
            &ResponseFacts {
                status: 429,
                retry_after_ms: None,
            },
            secret,
        )
        .expect("a bounded body still has a status verdict");
    assert_eq!(error, Verdict::RateLimited);
    let debug = format!("{error:?}");
    assert!(!debug.contains(std::str::from_utf8(secret).unwrap()));
}

#[test]
fn anthropic_adapter_source_keeps_rule_12_hygiene() {
    let source = include_str!("../wire/anthropic.rs");
    assert!(!source.contains("unsafe"));
    assert!(!source.contains("allow("));
    assert!(!source.contains("Command::new"));
    assert!(!source.contains("std::process"));
}
