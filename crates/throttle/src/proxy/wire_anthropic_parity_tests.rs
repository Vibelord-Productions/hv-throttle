//! Oracle tests for the Anthropic Messages adapter.
// Wrapped in one `#[cfg(test)] mod` block so the growth rule (BEY-7861)
// counts none of it, as request_facts_parity_tests.rs does (HV-TRR-50).
#[cfg(test)]
mod parity {
    use bytes::Bytes;
    use hv_contracts::ident::Name;
    use hv_contracts::model::RequestClass;
    use hv_inference::dispatch::tap::{StreamFacts, TerminalEvent, UsageFacts};
    use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit};
    use hv_inference::http::facts::RequestFacts;
    use std::sync::{Arc, Mutex};

    use crate::quota::{ResponseFailureCode, SseSemanticTerminal, UsageEvidence};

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
            name: "wire_verdicts/proxy-rate-limit-diagnostic.body.json",
            provider: "anthropic",
            status: 429,
            retry_after_ms: Some(5_000),
            body: include_bytes!("../../tests/fixtures/wire_verdicts/proxy-rate-limit-diagnostic.body.json"),
        },
    ];

    const STATUS_GUARDS: &[RecordedResponse] = &[
        RecordedResponse {
            name: "guard/status-200-rate-limit-word",
            provider: "anthropic",
            status: 200,
            retry_after_ms: None,
            body: br#"{"error":{"type":"rate_limit_error","message":"rate limit"}}"#,
        },
        RecordedResponse {
            name: "guard/status-400-authentication-word",
            provider: "anthropic",
            status: 400,
            retry_after_ms: None,
            body: br#"{"error":{"type":"authentication_error","message":"authentication_error"}}"#,
        },
        RecordedResponse {
            name: "guard/status-401-overloaded-word",
            provider: "anthropic",
            status: 401,
            retry_after_ms: None,
            body: br#"{"error":{"message":"overloaded"}}"#,
        },
        RecordedResponse {
            name: "guard/status-500-model-word",
            provider: "anthropic",
            status: 500,
            retry_after_ms: None,
            body: br#"{"error":{"type":"model_not_found","message":"model_not_found"}}"#,
        },
        RecordedResponse {
            name: "guard/status-529-invalid-request-word",
            provider: "anthropic",
            status: 529,
            retry_after_ms: None,
            body: br#"{"error":{"type":"invalid_request_error","message":"invalid request"}}"#,
        },
        RecordedResponse {
            name: "guard/status-403-anthropic-forbidden",
            provider: "anthropic",
            status: 403,
            retry_after_ms: None,
            body: br#"{"error":{"type":"forbidden_error","message":"organization blocked"}}"#,
        },
        RecordedResponse {
            name: "guard/status-403-non-anthropic-forbidden",
            provider: "kimi",
            status: 403,
            retry_after_ms: None,
            body: br#"{"error":{"type":"forbidden_error","message":"access denied"}}"#,
        },
    ];

    // The status-first helper now agrees with every recorded Anthropic guard.
    const KNOWN_HELPER_DIVERGENCES: &[(&str, Verdict)] = &[];

    const LEGACY_PROVIDER_429_RESPONSES: &[RecordedResponse] = &[
        // Kimi table copied from proxy.rs:25617-25624.
        RecordedResponse {
            name: "legacy-429/kimi/typed-quota",
            provider: "kimi",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"type":"exceeded_current_quota_error","message":"opaque"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/kimi/nested-typed-quota",
            provider: "kimi",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"error":{"code":"exceeded_current_quota_error"}}}"#,
        },
        RecordedResponse {
            name: "legacy-429/kimi/current-quota-wording",
            provider: "kimi",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"You exceeded your current token quota; check your account balance"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/kimi/recharge-wording",
            provider: "kimi",
            status: 429,
            retry_after_ms: None,
            body: br#"{"message":"Your account is suspended due to insufficient balance; please recharge your account"}"#,
        },
        RecordedResponse {
            name: "legacy-429/kimi/arrears-wording",
            provider: "kimi",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"This account is in arrears"}}"#,
        },
        // Kimi transient table copied from proxy.rs:25628-25641.
        RecordedResponse {
            name: "legacy-429/kimi/rpm-quota",
            provider: "kimi",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"type":"rate_limit_error","message":"token quota per minute exceeded"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/kimi/worker-balance",
            provider: "kimi",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"request balance across workers is uneven"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/kimi/temporary-quota",
            provider: "kimi",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"quota temporarily unavailable"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/kimi/not-json",
            provider: "kimi",
            status: 429,
            retry_after_ms: None,
            body: b"not-json",
        },
        // Z.ai table copied from proxy.rs:25676-25767.
        RecordedResponse {
            name: "legacy-429/zai/1113",
            provider: "zai",
            status: 429,
            retry_after_ms: None,
            body: include_bytes!("../../tests/fixtures/provider/zai/429-1113-insufficient-balance-openai.body.json"),
        },
        RecordedResponse {
            name: "legacy-429/zai/1302",
            provider: "zai",
            status: 429,
            retry_after_ms: None,
            body: include_bytes!("../../tests/fixtures/provider/zai/429-1302-rate-limit-anthropic.body.json"),
        },
        RecordedResponse {
            name: "legacy-429/zai/1308",
            provider: "zai",
            status: 429,
            retry_after_ms: None,
            body: include_bytes!("../../tests/fixtures/provider/zai/429-1308-usage-limit-anthropic.body.json"),
        },
        RecordedResponse {
            name: "legacy-429/zai/1310",
            provider: "zai",
            status: 429,
            retry_after_ms: None,
            body: include_bytes!("../../tests/fixtures/provider/zai/429-1310-bracketed-message.body.json"),
        },
        // DeepSeek table copied from proxy.rs:26064-26108.
        RecordedResponse {
            name: "legacy-429/deepseek/fixture-balance",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: include_bytes!("../../tests/fixtures/provider/deepseek/quota-insufficient-balance.body.json"),
        },
        RecordedResponse {
            name: "legacy-429/deepseek/insufficient-balance",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"Insufficient Balance","type":"invalid_request_error","code":"invalid_request_error"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/insufficient-balance-underscore",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"insufficient_balance"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/insufficient-quota",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: br#"{"message":"Insufficient quota for this API key"}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/insufficient-credits",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"error":{"message":"insufficient credits remaining"}}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/rate-limit",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"Rate limit reached, please retry shortly","type":"rate_limit_error","code":"rate_limit_error"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/concurrent",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"too many concurrent requests"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/generic-invalid-request",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"bad parameter","type":"invalid_request_error","code":"invalid_request_error"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/generic-quota",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"quota exceeded"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/out-of-credits",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"message":"out of credits"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/not-json",
            provider: "deepseek",
            status: 429,
            retry_after_ms: None,
            body: b"not-json",
        },
        // The Anthropic and Muse Code arms never inspect a 429 body. These cases
        // carry Kimi wording to prove that the adapter selects the provider arm.
        RecordedResponse {
            name: "legacy-429/anthropic/kimi-wording-is-transient",
            provider: "anthropic",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"type":"exceeded_current_quota_error"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/muse-code/kimi-wording-is-transient",
            provider: "muse-code",
            status: 429,
            retry_after_ms: None,
            body: br#"{"error":{"type":"exceeded_current_quota_error"}}"#,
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
            "StatusClass::ServerError at proxy.rs:8577",
            Verdict::RetryableFailure,
        ),
        (
            "StatusClass::Forbidden at proxy.rs:8577",
            Verdict::AuthenticationRejected,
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
        let status_class = super::super::StatusClass::of(case.status);
        if case.provider == "zai" && case.status == 429 {
            // The Z.ai 429 arm calls zai_business_code at proxy.rs:22640 and
            // is_zai_quota_exhausted_body at proxy.rs:22700.
            if let Some(code) = super::super::zai_business_code(case.body) {
                return if super::super::is_zai_durable_quota_code(code) {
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
            && super::super::is_kimi_quota_exhausted_body(case.body)
        {
            // The Kimi 429 arm calls is_kimi_quota_exhausted_body at proxy.rs:22570.
            return mapped_legacy_verdict(
                "provider durable quota body at proxy.rs:22622, 22640, 22700",
            );
        }
        if case.provider == "deepseek"
            && case.status == 429
            && super::super::is_deepseek_quota_exhausted_body(case.body)
        {
            // The DeepSeek 429 arm calls is_deepseek_quota_exhausted_body at proxy.rs:22726.
            return mapped_legacy_verdict(
                "provider durable quota body at proxy.rs:22622, 22640, 22700",
            );
        }
        match status_class {
            super::super::StatusClass::Success => {
                mapped_legacy_verdict("StatusClass::Success at proxy.rs:8577")
            }
            super::super::StatusClass::RateLimited => {
                mapped_legacy_verdict("StatusClass::RateLimited at proxy.rs:8577")
            }
            super::super::StatusClass::Overloaded => {
                mapped_legacy_verdict("StatusClass::Overloaded at proxy.rs:8577")
            }
            super::super::StatusClass::Unauthorized => {
                mapped_legacy_verdict("StatusClass::Unauthorized at proxy.rs:8577")
            }
            super::super::StatusClass::BadRequest => {
                mapped_legacy_verdict("StatusClass::BadRequest at proxy.rs:8577")
            }
            super::super::StatusClass::ServerError => {
                mapped_legacy_verdict("StatusClass::ServerError at proxy.rs:8577")
            }
            super::super::StatusClass::Forbidden => {
                mapped_legacy_verdict("StatusClass::Forbidden at proxy.rs:8577")
            }
            super::super::StatusClass::Other => {
                mapped_legacy_verdict("unmatched status arm at proxy.rs:15994")
            }
        }
    }

    fn request_facts(body: &[u8]) -> RequestFacts {
        RequestFacts::from_body(body, RequestClass::Main).expect("request corpus has model facts")
    }

    fn adapter_for_provider(provider: &str) -> AnthropicAdapter {
        match provider {
            "kimi" => AnthropicAdapter::for_dialect(
                crate::wire::anthropic::AnthropicDialect::Kimi,
            ),
            "muse-code" => AnthropicAdapter::for_dialect(
                crate::wire::anthropic::AnthropicDialect::MuseCode,
            ),
            "zai" => AnthropicAdapter::for_dialect(crate::wire::anthropic::AnthropicDialect::Zai),
            "deepseek" => AnthropicAdapter::for_dialect(
                crate::wire::anthropic::AnthropicDialect::DeepSeek,
            ),
            _ => AnthropicAdapter::new(),
        }
    }

    fn response_facts(case: &RecordedResponse) -> ResponseFacts {
        ResponseFacts {
            status: case.status,
            retry_after_ms: case.retry_after_ms,
        }
    }

    #[test]
    fn anthropic_recorded_responses_match_the_legacy_loop() {
        assert!(!RECORDED_RESPONSES.is_empty());
        assert_eq!(LEGACY_OUTCOME_TO_VERDICT.len(), 9);
        let mut count = 0usize;
        for case in RECORDED_RESPONSES {
            let legacy = legacy_verdict(case);
            let actual = adapter_for_provider(case.provider)
                .classify(&response_facts(case), case.body)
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
    fn anthropic_status_guards_match_the_legacy_loop_and_name_helper_drift() {
        assert!(!STATUS_GUARDS.is_empty());
        let mut helper_divergences = Vec::new();
        let mut count = 0usize;
        for case in STATUS_GUARDS {
            let legacy = legacy_verdict(case);
            let actual = adapter_for_provider(case.provider)
                .classify(&response_facts(case), case.body)
                .unwrap_or_else(|error| panic!("{} returned no verdict: {error:?}", case.name));
            assert_eq!(actual, legacy, "{}", case.name);

            let helper = Verdict::from_legacy_response(case.status, case.retry_after_ms, case.body)
                .expect("the helper cross-check has a status verdict");
            if helper != legacy {
                helper_divergences.push((case.name, helper));
            }
            count += 1;
        }
        assert_eq!(helper_divergences, KNOWN_HELPER_DIVERGENCES);
        assert!(count > 0);
        println!("anthropic status guard cases: {count}");
    }

    #[test]
    fn a_400_naming_the_long_context_beta_is_long_context_rejected() {
        let adapter = AnthropicAdapter::new();
        for body in [
            br#"{"error":{"message":"long context beta rejected"}}"#.as_slice(),
            br#"{"error":{"message":"not yet available for this subscription"}}"#.as_slice(),
        ] {
            let actual = adapter
                .classify(
                    &ResponseFacts {
                        status: 400,
                        retry_after_ms: None,
                    },
                    body,
                )
                .expect("long-context marker is classifiable");
            assert_eq!(actual, Verdict::LongContextRejected);
        }
    }

    #[test]
    fn a_400_naming_speed_is_speed_rejected() {
        let actual = AnthropicAdapter::new()
            .classify(
                &ResponseFacts {
                    status: 400,
                    retry_after_ms: None,
                },
                br#"{"error":{"message":"unknown parameter speed"}}"#,
            )
            .expect("speed marker is classifiable");
        assert_eq!(actual, Verdict::SpeedRejected);
    }

    #[test]
    fn any_other_400_stays_request_rejected() {
        let actual = AnthropicAdapter::new()
            .classify(
                &ResponseFacts {
                    status: 400,
                    retry_after_ms: None,
                },
                br#"{"error":{"message":"bad max_tokens"}}"#,
            )
            .expect("ordinary bad request is classifiable");
        assert_eq!(actual, Verdict::RequestRejected);
    }

    #[test]
    fn anthropic_provider_429_arms_match_legacy_helpers() {
        assert!(!LEGACY_PROVIDER_429_RESPONSES.is_empty());
        let mut count = 0usize;
        for case in LEGACY_PROVIDER_429_RESPONSES {
            let legacy = legacy_verdict(case);
            let actual = adapter_for_provider(case.provider)
                .classify(&response_facts(case), case.body)
                .unwrap_or_else(|error| panic!("{} returned no verdict: {error:?}", case.name));
            assert_eq!(actual, legacy, "{}", case.name);
            count += 1;
        }
        assert!(count > 0);
        println!("anthropic provider 429 cases: {count}");
    }

    const ERROR_EVENT_GUARDS: &[(&str, &[u8])] = &[
        (
            "error-event/non-object-error-ignores-top-level-code",
            br#"{"type":"error","error":"text","code":"server_is_overloaded"}"#,
        ),
        (
            "error-event/object-without-code-ignores-top-level-code",
            br#"{"type":"error","error":{"type":"overloaded_error"},"code":"server_is_overloaded"}"#,
        ),
        (
            "error-event/top-level-code-without-error-is-typed",
            br#"{"type":"error","code":"server_is_overloaded"}"#,
        ),
    ];

    #[test]
    fn anthropic_error_event_codes_match_the_legacy_reader() {
        assert!(!ERROR_EVENT_GUARDS.is_empty());
        let adapter = adapter_for_provider("anthropic");
        let mut count = 0usize;
        for (name, body) in ERROR_EVENT_GUARDS {
            let value = serde_json::from_slice::<serde_json::Value>(body)
                .unwrap_or_else(|error| panic!("{name} is invalid JSON: {error}"));
            // The legacy reader is quota.rs:817, through error_event_code at :804.
            let legacy_code = crate::quota::error_event_failure_code(&value);
            let expected = RESPONSE_FAILURE_TO_VERDICT
                .iter()
                .find_map(|(code, verdict)| (*code == legacy_code).then_some(*verdict))
                .unwrap_or_else(|| panic!("{name} has no verdict mapping"));
            let actual = adapter
                .classify(
                    &ResponseFacts {
                        status: 200,
                        retry_after_ms: None,
                    },
                    body,
                )
                .unwrap_or_else(|error| panic!("{name} returned no verdict: {error:?}"));
            assert_eq!(actual, expected, "{name}");
            count += 1;
        }
        assert!(count > 0);
        println!("anthropic error-event guard cases: {count}");
    }

    // This table follows quota.rs:275-300. The legacy scanner maps each typed
    // response failure to the closed wire verdict without reading message text.
    const RESPONSE_FAILURE_TO_VERDICT: &[(ResponseFailureCode, Verdict)] = &[
        (
            ResponseFailureCode::ServerIsOverloaded,
            Verdict::Overloaded,
        ),
        (ResponseFailureCode::SlowDown, Verdict::Overloaded),
        (ResponseFailureCode::RateLimitExceeded, Verdict::RateLimited),
        (
            ResponseFailureCode::ServerError,
            Verdict::RetryableFailure,
        ),
        (
            ResponseFailureCode::PolicyCapacityUnavailable,
            Verdict::Overloaded,
        ),
        (
            ResponseFailureCode::ModelNotFound,
            Verdict::ModelUnavailable,
        ),
        (
            ResponseFailureCode::CreditBalanceExhausted,
            Verdict::BalanceExhausted,
        ),
        (
            ResponseFailureCode::FlexUnavailable,
            Verdict::RequestRejected,
        ),
        (ResponseFailureCode::Other, Verdict::TerminalFailure),
    ];

    fn typed_failure_stream(code: ResponseFailureCode) -> Vec<u8> {
        let code = match code {
            ResponseFailureCode::Other => "unknown_failure",
            typed => typed.as_str(),
        };
        format!(
            "event: response.failed\ndata: {{\"type\":\"response.failed\",\"response\":{{\"error\":{{\"code\":\"{code}\"}}}}}}\n\n"
        )
        .into_bytes()
    }

    async fn legacy_stream_evidence(body: Vec<u8>) -> UsageEvidence {
        let evidence = Arc::new(Mutex::new(None));
        let output = Arc::clone(&evidence);
        // This is the Anthropic serve-loop wrapper at proxy.rs:18152.
        let wrapped = crate::quota::wrap_anthropic_streaming_body_with_usage_evidence(
            axum::body::Body::from(body),
            0,
            Arc::new(move |value| {
                *output.lock().expect("stream evidence mutex") = Some(value);
            }),
        );
        axum::body::to_bytes(wrapped, usize::MAX)
            .await
            .expect("drain the legacy Anthropic stream");
        let result = evidence
            .lock()
            .expect("stream evidence mutex")
            .clone()
            .expect("legacy scanner callback must fire");
        result
    }

    #[tokio::test]
    async fn anthropic_200_stream_typed_failure_matches_the_legacy_scanner() {
        assert!(!RESPONSE_FAILURE_TO_VERDICT.is_empty());
        let adapter = adapter_for_provider("anthropic");
        let mut count = 0usize;
        for (code, expected) in RESPONSE_FAILURE_TO_VERDICT {
            let body = typed_failure_stream(*code);
            let evidence = legacy_stream_evidence(body.clone()).await;
            assert_eq!(
                evidence.semantic_terminal,
                SseSemanticTerminal::Failed(*code),
                "legacy semantic terminal for {}",
                code.as_str()
            );
            let actual = adapter
                .classify(
                    &ResponseFacts {
                        status: 200,
                        retry_after_ms: None,
                    },
                    &body,
                )
                .expect("typed stream has a verdict");
            assert_eq!(actual, *expected, "typed code {}", code.as_str());
            count += 1;
        }
        assert!(count > 0);
        println!("anthropic typed stream cases: {count}");
    }

    const STREAM_PRECEDENCE_GUARDS: &[(&str, &[u8])] = &[
        (
            "stream/absent-error-then-typed-failure",
            br#"event: error
data: {"type":"error","error":{"type":"overloaded_error"}}

event: response.failed
data: {"type":"response.failed","response":{"error":{"code":"server_is_overloaded"}}}

"#,
        ),
        (
            "stream/unknown-error-then-typed-failure",
            br#"event: error
data: {"type":"error","error":{"code":"unknown_failure"}}

event: response.failed
data: {"type":"response.failed","response":{"error":{"code":"server_is_overloaded"}}}

"#,
        ),
        (
            "stream/typed-failure-then-absent-error",
            br#"event: response.failed
data: {"type":"response.failed","response":{"error":{"code":"server_is_overloaded"}}}

event: error
data: {"type":"error","error":{"type":"overloaded_error"}}

"#,
        ),
    ];

    #[tokio::test]
    async fn anthropic_200_stream_failure_precedence_matches_the_legacy_scanner() {
        assert!(!STREAM_PRECEDENCE_GUARDS.is_empty());
        let adapter = adapter_for_provider("anthropic");
        let mut count = 0usize;
        for (name, body) in STREAM_PRECEDENCE_GUARDS {
            // The legacy precedence is quota.rs:1897-1913, in
            // SseScanner::record_semantic_terminal.
            let evidence = legacy_stream_evidence(body.to_vec()).await;
            let legacy_code = match evidence.semantic_terminal {
                SseSemanticTerminal::Failed(code) => code,
                terminal => panic!("{name} legacy terminal was {terminal:?}"),
            };
            let expected = RESPONSE_FAILURE_TO_VERDICT
                .iter()
                .find_map(|(code, verdict)| (*code == legacy_code).then_some(*verdict))
                .unwrap_or_else(|| panic!("{name} has no verdict mapping"));
            let actual = adapter
                .classify(
                    &ResponseFacts {
                        status: 200,
                        retry_after_ms: None,
                    },
                    body,
                )
                .unwrap_or_else(|error| panic!("{name} returned no verdict: {error:?}"));
            assert_eq!(actual, expected, "{name}");
            count += 1;
        }
        assert!(count > 0);
        println!("anthropic stream precedence guard cases: {count}");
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
        let legacy = super::super::rewrite_json_model(&Bytes::copy_from_slice(DIRECT), target.as_str())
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
        let adapter = adapter_for_provider(case.provider);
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
    fn anthropic_adapter_source_rejects_logging_and_body_echoes() {
        let source = include_str!("../wire/anthropic.rs");
        for marker in [
            "tracing::",
            "warn!",
            "info!",
            "debug!",
            "error!",
            "trace!",
            "println!",
            "eprintln!",
            "format!(",
        ] {
            assert!(!source.contains(marker), "forbidden source marker: {marker}");
        }
        for variant in [
            "InvalidRequest",
            "InvalidSpan",
            "InvalidResponse",
            "UnsupportedEdit",
        ] {
            assert!(
                !source.contains(&format!("WireError::{variant}(")),
                "WireError::{variant} must remain a unit variant"
            );
        }
        assert!(!source.contains("unsafe"));
        assert!(!source.contains("allow("));
        assert!(!source.contains("Command::new"));
        assert!(!source.contains("std::process"));
    }
}
