//! Oracle tests for the OpenAI-compatible chat adapter.
// Wrapped in one `#[cfg(test)] mod` block so the growth rule (BEY-7861)
// counts none of it, as request_facts_parity_tests.rs does (HV-TRR-50).
#[cfg(test)]
mod parity {
    use bytes::Bytes;
    use hv_contracts::model::RequestClass;
    use hv_inference::dispatch::tap::{StreamFacts, StreamMarker, TerminalEvent, UsageFacts};
    use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit};
    use hv_inference::http::facts::RequestFacts;
    use axum::http::HeaderMap;
    use std::sync::{Arc, Mutex};

    use crate::quota::{ResponseFailureCode, SseSemanticTerminal, UsageEvidence};
    use crate::provider::WireProtocol;
    use crate::translate::WireBridge;

    use super::super::StatusClass;

    const AUTH_BODY: &[u8] =
        include_bytes!("../../tests/fixtures/provider/deepseek/auth-401-invalid-key.body.json");
    const BALANCE_BODY: &[u8] =
        include_bytes!("../../tests/fixtures/provider/deepseek/quota-insufficient-balance.body.json");
    const ENTITLEMENT_BODY: &[u8] =
        include_bytes!("../../tests/fixtures/wire_verdicts/proxy-entitlement-denial.body.json");
    const RATE_LIMIT_BODY: &[u8] =
        include_bytes!("../../tests/fixtures/wire_verdicts/proxy-rate-limit-diagnostic.body.json");

    const STATUS_GUARDS: &[RecordedResponse] = &[
        RecordedResponse {
            name: "guard/status-200-insufficient-balance-word",
            status: 200,
            body: br#"{"error":{"message":"insufficient balance"}}"#,
        },
        RecordedResponse {
            name: "guard/status-400-insufficient-balance-word",
            status: 400,
            body: br#"{"error":{"message":"insufficient balance"}}"#,
        },
        RecordedResponse {
            name: "guard/status-401-rate-limit-word",
            status: 401,
            body: br#"{"error":{"message":"rate limit"}}"#,
        },
        RecordedResponse {
            name: "guard/status-500-rate-limit-word",
            status: 500,
            body: br#"{"error":{"message":"rate limit"}}"#,
        },
        RecordedResponse {
            name: "guard/status-529-insufficient-balance-word",
            status: 529,
            body: br#"{"error":{"message":"insufficient balance"}}"#,
        },
    ];

    // The status-first helper now agrees with every status guard, including the
    // R1 generic 429 case. The remaining entry is provider-specific.
    const KNOWN_HELPER_DIVERGENCES: &[(&str, Verdict)] = &[
        // The DeepSeek 403 arm does not read model evidence. The shared helper
        // reads its model marker before returning ModelUnavailable.
        ("entitlement-model-refusal", Verdict::ModelUnavailable),
    ];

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

    const DEEPSEEK_429_RESPONSES: &[RecordedResponse] = &[
        // Body copied from proxy.rs:26067-26070.
        RecordedResponse {
            name: "legacy-429/deepseek/fixture-balance",
            status: 429,
            body: BALANCE_BODY,
        },
        // Bodies copied from proxy.rs:26071-26080.
        RecordedResponse {
            name: "legacy-429/deepseek/insufficient-balance",
            status: 429,
            body: br#"{"error":{"message":"Insufficient Balance","type":"invalid_request_error","code":"invalid_request_error"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/insufficient-balance-underscore",
            status: 429,
            body: br#"{"error":{"message":"insufficient_balance"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/insufficient-quota",
            status: 429,
            body: br#"{"message":"Insufficient quota for this API key"}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/insufficient-credits",
            status: 429,
            body: br#"{"error":{"error":{"message":"insufficient credits remaining"}}}"#,
        },
        // Bodies copied from proxy.rs:26087-26108.
        RecordedResponse {
            name: "legacy-429/deepseek/rate-limit",
            status: 429,
            body: br#"{"error":{"message":"Rate limit reached, please retry shortly","type":"rate_limit_error","code":"rate_limit_error"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/concurrent",
            status: 429,
            body: br#"{"error":{"message":"too many concurrent requests"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/generic-invalid-request",
            status: 429,
            body: br#"{"error":{"message":"bad parameter","type":"invalid_request_error","code":"invalid_request_error"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/generic-quota",
            status: 429,
            body: br#"{"error":{"message":"quota exceeded"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/out-of-credits",
            status: 429,
            body: br#"{"error":{"message":"out of credits"}}"#,
        },
        RecordedResponse {
            name: "legacy-429/deepseek/not-json",
            status: 429,
            body: b"not-json",
        },
        // Empty body check copied from proxy.rs:26122-26132.
        RecordedResponse {
            name: "legacy-429/deepseek/empty",
            status: 429,
            body: b"",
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
                if super::super::is_deepseek_quota_exhausted_body(body) {
                    LegacyOutcome::BalanceExhausted
                } else {
                    LegacyOutcome::RateLimited
                }
            }
            StatusClass::Overloaded => LegacyOutcome::Overloaded,
            StatusClass::Unauthorized => LegacyOutcome::Unauthorized,
            // Legacy Anthropic Forbidden arm: crates/throttle/src/proxy.rs:16742-16778.
            // DeepSeek rotates the account and reports an authentication rejection.
            StatusClass::Forbidden => LegacyOutcome::Unauthorized,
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
            if let Some((_, known)) = KNOWN_HELPER_DIVERGENCES
                .iter()
                .find(|(name, _)| *name == recorded.name)
            {
                assert_eq!(cross_check, *known, "{}: known helper divergence", recorded.name);
                assert_eq!(actual, expected, "{}: adapter follows legacy", recorded.name);
            } else {
                assert_eq!(
                    cross_check, expected,
                    "{}: shared precedence disagrees with the legacy loop",
                    recorded.name
                );
                assert_eq!(actual, cross_check, "{}: adapter and helper disagree", recorded.name);
            }
            cases += 1;
        }
        assert!(cases > 0, "recorded response corpus was empty");
        println!("openai_compat_recorded_response_cases={cases}");
    }

    #[test]
    fn openai_compat_status_guards_match_legacy_and_known_helper_divergences() {
        let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
        let mut helper_divergences = Vec::new();
        let mut cases = 0usize;
        for recorded in STATUS_GUARDS {
            let response = ResponseFacts {
                status: recorded.status,
                retry_after_ms: None,
            };
            let expected = verdict_for_legacy(legacy_outcome(recorded.status, recorded.body));
            let actual = adapter
                .classify(&response, recorded.body)
                .expect("status guard has a verdict");
            assert_eq!(actual, expected, "{}: status arm changed", recorded.name);
            let helper = Verdict::from_legacy_response(recorded.status, None, recorded.body)
                .expect("status guard has a helper verdict");
            if helper != expected {
                helper_divergences.push((recorded.name, helper));
            }
            cases += 1;
        }

        let entitlement = RECORDED_RESPONSES
            .iter()
            .find(|recorded| recorded.name == "entitlement-model-refusal")
            .expect("the entitlement fixture is recorded");
        let expected = verdict_for_legacy(legacy_outcome(entitlement.status, entitlement.body));
        let helper = Verdict::from_legacy_response(entitlement.status, None, entitlement.body)
            .expect("entitlement fixture has a helper verdict");
        assert_ne!(helper, expected, "the R2 helper divergence must remain visible");
        helper_divergences.push((entitlement.name, helper));
        cases += 1;

        let bad_parameter = DEEPSEEK_429_RESPONSES
            .iter()
            .find(|recorded| recorded.name == "legacy-429/deepseek/generic-invalid-request")
            .expect("the DeepSeek invalid-request body is recorded");
        let expected = verdict_for_legacy(legacy_outcome(bad_parameter.status, bad_parameter.body));
        let helper = Verdict::from_legacy_response(bad_parameter.status, None, bad_parameter.body)
            .expect("the invalid-request body has a helper verdict");
        assert_eq!(
            helper,
            expected,
            "the R1 429 case: the helper reads the status first and agrees with the legacy loop"
        );
        cases += 1;

        assert_eq!(helper_divergences, KNOWN_HELPER_DIVERGENCES);
        assert!(cases > 0, "status guard corpus was empty");
        println!("openai_compat_status_guard_cases={cases}");
    }

    #[test]
    fn openai_compat_never_classifies_request_repairs() {
        let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
        let markers = [
            br#"{"error":{"message":"long context beta"}}"#.as_slice(),
            br#"{"error":{"message":"not yet available for this subscription"}}"#.as_slice(),
            br#"{"error":{"message":"unknown parameter speed"}}"#.as_slice(),
        ];
        let mut cases = 0usize;
        for recorded in RECORDED_RESPONSES.iter().chain(STATUS_GUARDS.iter()) {
            let actual = adapter
                .classify(
                    &ResponseFacts {
                        status: recorded.status,
                        retry_after_ms: None,
                    },
                    recorded.body,
                )
                .expect("recorded body is classifiable");
            assert!(!matches!(
                actual,
                Verdict::LongContextRejected | Verdict::SpeedRejected
            ));
            cases += 1;
        }
        for body in markers {
            let actual = adapter
                .classify(
                    &ResponseFacts {
                        status: 400,
                        retry_after_ms: None,
                    },
                    body,
                )
                .expect("marker body is classifiable");
            assert!(!matches!(
                actual,
                Verdict::LongContextRejected | Verdict::SpeedRejected
            ));
            cases += 1;
        }
        assert!(cases > 0);
    }

    #[test]
    fn openai_compat_deepseek_429_arms_match_legacy_helpers() {
        let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
        let mut cases = 0usize;
        for recorded in DEEPSEEK_429_RESPONSES {
            let response = ResponseFacts {
                status: recorded.status,
                retry_after_ms: None,
            };
            let expected = verdict_for_legacy(legacy_outcome(recorded.status, recorded.body));
            let actual = adapter
                .classify(&response, recorded.body)
                .expect("DeepSeek 429 body has a verdict");
            assert_eq!(actual, expected, "{}: DeepSeek 429 arm changed", recorded.name);
            cases += 1;
        }
        assert!(cases > 0, "DeepSeek 429 corpus was empty");
        println!("openai_compat_deepseek_429_cases={cases}");
    }

    const RESPONSE_FAILURE_TO_VERDICT: &[(ResponseFailureCode, Verdict)] = &[
        (ResponseFailureCode::ServerIsOverloaded, Verdict::Overloaded),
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
        (ResponseFailureCode::ModelNotFound, Verdict::ModelUnavailable),
        (
            ResponseFailureCode::CreditBalanceExhausted,
            Verdict::BalanceExhausted,
        ),
        (ResponseFailureCode::FlexUnavailable, Verdict::RequestRejected),
        (ResponseFailureCode::Other, Verdict::TerminalFailure),
    ];

    fn typed_failure_stream(code: ResponseFailureCode) -> Vec<u8> {
        let code = match code {
            ResponseFailureCode::Other => "unknown_failure",
            typed => typed.as_str(),
        };
        format!(
            "data: {{\"type\":\"response.failed\",\"response\":{{\"error\":{{\"code\":\"{code}\"}}}}}}\n\n"
        )
        .into_bytes()
    }

    async fn legacy_stream_evidence(body: &[u8]) -> UsageEvidence {
        let evidence = Arc::new(Mutex::new(None));
        let output = Arc::clone(&evidence);
        // Legacy scanner wrapper: crates/throttle/src/quota.rs:1168,
        // selected for DeepSeek at crates/throttle/src/proxy.rs:18158.
        let wrapped = crate::quota::wrap_streaming_body_with_usage_evidence(
            axum::body::Body::from(body.to_vec()),
            0,
            Arc::new(move |value| {
                *output.lock().expect("stream evidence mutex") = Some(value);
            }),
        );
        let returned = axum::body::to_bytes(wrapped, usize::MAX)
            .await
            .expect("drain the legacy DeepSeek stream");
        assert_eq!(returned.as_ref(), body);
        let result = evidence
            .lock()
            .expect("stream evidence mutex")
            .clone();
        result.expect("legacy scanner callback must fire")
    }

    #[tokio::test]
    async fn openai_compat_200_typed_failure_matches_legacy_scanner() {
        let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
        let mut cases = 0usize;
        for (code, expected) in RESPONSE_FAILURE_TO_VERDICT {
            let body = typed_failure_stream(*code);
            let evidence = legacy_stream_evidence(&body).await;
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
            cases += 1;
        }
        assert!(cases > 0, "typed stream corpus was empty");
        println!("openai_compat_typed_stream_cases={cases}");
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
    fn openai_compat_error_event_codes_match_the_legacy_reader() {
        assert!(!ERROR_EVENT_GUARDS.is_empty());
        let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
        let mut cases = 0usize;
        for (name, body) in ERROR_EVENT_GUARDS {
            let value = serde_json::from_slice::<serde_json::Value>(body)
                .unwrap_or_else(|error| panic!("{name} is invalid JSON: {error}"));
            // The legacy reader is crates/throttle/src/quota.rs:817 through
            // error_event_code at crates/throttle/src/quota.rs:804.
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
            cases += 1;
        }
        assert!(cases > 0, "error-event guard corpus was empty");
        println!("openai_compat_error_event_guard_cases={cases}");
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
    async fn openai_compat_200_stream_failure_precedence_matches_the_legacy_scanner() {
        assert!(!STREAM_PRECEDENCE_GUARDS.is_empty());
        let adapter = crate::wire::openai_compat::OpenAiCompatAdapter;
        let mut cases = 0usize;
        for (name, body) in STREAM_PRECEDENCE_GUARDS {
            // The legacy precedence is crates/throttle/src/quota.rs:1896-1915,
            // in SseScanner::record_semantic_terminal.
            let evidence = legacy_stream_evidence(body).await;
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
            cases += 1;
        }
        assert!(cases > 0, "stream precedence guard corpus was empty");
        println!("openai_compat_stream_precedence_guard_cases={cases}");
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
            let legacy = super::super::rewrite_json_model(&Bytes::copy_from_slice(body), target.as_str())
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
}
