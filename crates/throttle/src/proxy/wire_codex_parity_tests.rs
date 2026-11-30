//! Parity with the legacy Responses loop at ef4c10f7ad7c.
// Wrapped in one `#[cfg(test)] mod` block so the growth rule (BEY-7861)
// counts none of it, as request_facts_parity_tests.rs does (HV-TRR-50).
#[cfg(test)]
mod parity {
    use std::io::Write;
    use std::sync::Arc;

    use axum::body::{to_bytes, Body, Bytes};
    use axum::extract::{Request, State};
    use axum::http::HeaderMap;
    use hv_contracts::ident::Name;
    use hv_contracts::model::RequestClass;
    use hv_inference::dispatch::tap::{StreamFacts, TerminalEvent, UsageFacts};
    use hv_inference::dispatch::wire::{ResponseFacts, Verdict, WireAdapter, WireEdit};
    use hv_inference::http::facts::RequestFacts;
    use parking_lot::Mutex;
    use serde_json::{json, Value};

    use crate::quota::{ResponseFailureCode, SseSemanticTerminal, UsageEvidence};
    use crate::wire::codex::CodexWireAdapter;

    macro_rules! recording {
        ($file:literal) => {
            include_bytes!(concat!("../../tests/fixtures/provider/codex/", $file)).as_slice()
        };
    }

    fn report_cases(corpus: &str, count: usize) {
        assert!(count > 0, "{corpus} ran no cases");
        writeln!(std::io::stdout().lock(), "{corpus} cases: {count}").unwrap();
    }

    // quota.rs:1407, wrap_streaming_body_with_codex_rates_and_usage_evidence,
    // installs the Responses scanner used at proxy.rs:18121. Drain it and check
    // its bytes before reading UsageEvidence (quota.rs:456) from the callback.
    async fn legacy_evidence(bytes: &[u8]) -> UsageEvidence {
        let captured = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&captured);
        let scanned = crate::quota::wrap_streaming_body_with_codex_rates_and_usage_evidence(
            Body::from(bytes.to_vec()),
            0,
            Arc::new(move |evidence| {
                assert!(slot.lock().replace(evidence).is_none());
            }),
            Arc::new(|_| {}),
        );
        assert_eq!(to_bytes(scanned, bytes.len()).await.unwrap().as_ref(), bytes);
        let evidence = captured.lock().take().expect("legacy scanner must report EOF");
        assert!(evidence.usage.clean_eof);
        evidence
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum LegacyArm {
        Http(super::super::StatusClass),
        Entitlement,
        Failed(ResponseFailureCode),
    }

    // The Q4 table in legacy-arms-codex-loop-20261123.md. HTTP citations refer to
    // proxy.rs. Typed failure citations refer to the enum documentation in quota.rs.
    const LEGACY_ARM_VERDICTS: &[(LegacyArm, Verdict)] = {
        use super::super::StatusClass as Status;
        use LegacyArm::{Entitlement, Failed, Http};
        use ResponseFailureCode as Code;

        &[
            (Http(Status::Success), Verdict::Accepted), // :13420, including Absent and Incomplete
            (Http(Status::Unauthorized), Verdict::AuthenticationRejected), // :13156
            (Http(Status::RateLimited), Verdict::RateLimited), // :13229
            (Http(Status::Overloaded), Verdict::Overloaded), // :13105
            (Http(Status::ServerError), Verdict::RetryableFailure), // :13108, including other 5xx
            (Entitlement, Verdict::ModelUnavailable), // :13474
            (Http(Status::Forbidden), Verdict::AuthenticationRejected), // :13548
            (Http(Status::BadRequest), Verdict::RequestRejected), // :13576
            (Http(Status::Other), Verdict::TerminalFailure), // :13596
            (Failed(Code::ServerIsOverloaded), Verdict::Overloaded), // :275-276
            (Failed(Code::SlowDown), Verdict::Overloaded), // :277
            (Failed(Code::RateLimitExceeded), Verdict::RateLimited), // :283-285
            (Failed(Code::ServerError), Verdict::RetryableFailure), // :278-282
            (Failed(Code::PolicyCapacityUnavailable), Verdict::Overloaded), // :286-289
            (Failed(Code::ModelNotFound), Verdict::ModelUnavailable), // :290-292
            (Failed(Code::CreditBalanceExhausted), Verdict::BalanceExhausted), // :293-295
            (Failed(Code::FlexUnavailable), Verdict::RequestRejected), // :296-298
            (Failed(Code::Other), Verdict::TerminalFailure), // :299
        ]
    };

    // proxy.rs:8578 StatusClass::of, :8595 StatusClass::is_server_error, and
    // :23003 is_codex_entitlement_denial select the arms at :13105 and :13465
    // in CodexDialect::serve. Only its 400/403 arm reads prose.
    async fn legacy_verdict(status: u16, bytes: &[u8], stream: bool) -> Verdict {
        use super::super::StatusClass as Status;

        let arm = match Status::of(status) {
            Status::Success if stream => match legacy_evidence(bytes).await.semantic_terminal {
                SseSemanticTerminal::Failed(code) => LegacyArm::Failed(code),
                SseSemanticTerminal::Absent
                | SseSemanticTerminal::Incomplete
                | SseSemanticTerminal::Completed => LegacyArm::Http(Status::Success),
            },
            Status::BadRequest | Status::Forbidden
                if super::super::is_codex_entitlement_denial(status, &String::from_utf8_lossy(bytes)) =>
            {
                LegacyArm::Entitlement
            }
            Status::Other if Status::is_server_error(status) => LegacyArm::Http(Status::ServerError),
            class => LegacyArm::Http(class),
        };
        LEGACY_ARM_VERDICTS
            .iter()
            .find_map(|(legacy, verdict)| (*legacy == arm).then_some(*verdict))
            .expect("each legacy arm has a ruled verdict")
    }

    #[tokio::test]
    async fn recorded_verdicts_match_legacy_codex_loop() {
        const HEADER_RETRY: Option<u64> = Some(1_000);
        macro_rules! case {
            ($file:literal, $status:literal, $retry:expr) => {
                (
                    $file,
                    $status,
                    $retry,
                    $file.ends_with(".sse"),
                    include_bytes!(concat!("../../tests/fixtures/", $file)).as_slice(),
                )
            };
        }
        // Each line number is the source of the HTTP status in wire_verdicts_corpus.rs.
        let recorded = [
            case!("provider/codex/headers-both-windows.json", 429, HEADER_RETRY), // :55
            case!("provider/codex/headers-far-future-reset.json", 429, HEADER_RETRY), // :62
            case!("provider/codex/headers-limited-unsaturated.json", 429, HEADER_RETRY), // :69
            case!("provider/codex/headers-signal-saturation.json", 429, HEADER_RETRY), // :76
            case!("provider/codex/headers-weekly-primary.json", 429, HEADER_RETRY), // :83
            case!("provider/codex/resource-poll-exhausted.body.json", 200, None), // :90
            case!("provider/codex/sse-rate-limits-current.sse", 200, None), // :97
            case!("provider/codex/sse-rate-limits-legacy.sse", 200, None), // :104
            case!("provider/codex/sse-rate-limits-primary-only.sse", 200, None), // :111
            case!("provider/codex/sse-rate-limits-relative-reset.sse", 200, None), // :118
            case!("provider/codex/sse-response-failed-server-is-overloaded.sse", 200, None), // :125
            case!("provider/codex/sse-response-failed-slow-down.sse", 200, None), // :134
            case!("provider/codex/sse-usage-omitted.sse", 200, None), // :141
            case!("wire_verdicts/proxy-entitlement-denial.body.json", 403, None), // :195
            case!("wire_verdicts/proxy-rate-limit-diagnostic.body.json", 429, Some(5_000)), // :203
        ];
        let mut comparisons = Vec::new();
        for (name, status, retry_after_ms, stream, bytes) in recorded {
            let expected = legacy_verdict(status, bytes, stream).await;
            assert_eq!(
                Verdict::from_legacy_response(status, retry_after_ms, bytes),
                Ok(expected),
                "recorded helper divergence: {name}"
            );
            let head = ResponseFacts { status, retry_after_ms };
            comparisons.push((name, head, bytes, expected));
        }
        let mut count = 0;
        for (name, head, bytes, expected) in comparisons {
            assert_eq!(CodexWireAdapter.classify(&head, bytes), Ok(expected), "{name}");
            count += 1;
        }
        report_cases("recorded Responses verdict", count);
    }

    const KNOWN_HELPER_DIVERGENCES: &[(&str, Verdict, Verdict)] = &[
        // The Codex server-error arm retries every status at or above 500. The
        // shared helper names only statuses 500 through 504.
        ("unlisted server error", Verdict::RetryableFailure, Verdict::TerminalFailure),
    ];

    // Synthetic guards are separate from the recorded corpus. F-41a covers the
    // exact triples above. Both the legacy outcome and the helper value must agree
    // with the recorded divergence, even if either classifier changes independently.
    #[tokio::test]
    async fn guards_match_legacy_arms_and_known_helper_divergences() {
        let diagnostic = br#"{"error":{"message":"rate limit"}}"#.as_slice();
        let neutral = br#"{"detail":"unavailable"}"#.as_slice();
        let mut cases = Vec::new();
        for words in ["rate limit", "overloaded", "server_is_overloaded", "invalid request"] {
            let delta = json!({"type": "response.output_text.delta", "delta": words});
            cases.push((words, 200, true, format!("data: {delta}\n\n").into_bytes()));
        }
        let incomplete = json!({"type":"response.incomplete"});
        cases.push(("incomplete event", 200, true, format!("data: {incomplete}\n\n").into_bytes()));
        for (name, status, bytes) in [
            ("401 diagnostic", 401, diagnostic),
            ("429 diagnostic", 429, diagnostic),
            ("500 diagnostic", 500, diagnostic),
            ("529 diagnostic", 529, diagnostic),
            ("ordinary forbidden", 403, neutral),
            ("ordinary bad request", 400, neutral),
            ("unlisted server error", 507, neutral),
            ("other status", 404, neutral),
        ] {
            cases.push((name, status, false, bytes.to_vec()));
        }
        for (name, code) in [
            ("stream rate code", "rate_limit_exceeded"),
            ("stream server code", "server_error"),
            ("stream policy capacity", "policy_capacity_unavailable"),
            ("stream model", "model_not_found"),
            ("stream credit", "credit_balance_exhausted"),
            ("stream flex", "flex_unavailable"),
            ("stream unknown code", "new_code"),
        ] {
            let event = json!({"type":"error","error":{"code":code}});
            cases.push((name, 200, true, format!("data: {event}\n\n").into_bytes()));
        }
        let mut divergences = Vec::new();
        let mut comparisons = Vec::new();
        for (name, status, stream, bytes) in &cases {
            let expected = legacy_verdict(*status, bytes, *stream).await;
            let helper = Verdict::from_legacy_response(*status, None, bytes).unwrap();
            if helper != expected {
                divergences.push((*name, expected, helper));
            }
            let head = ResponseFacts { status: *status, retry_after_ms: None };
            comparisons.push((*name, CodexWireAdapter.classify(&head, bytes), expected));
        }
        assert_eq!(divergences, KNOWN_HELPER_DIVERGENCES);
        let mut count = 0;
        for (name, actual, expected) in comparisons {
            assert_eq!(actual, Ok(expected), "{name}");
            count += 1;
        }
        report_cases("Responses guard", count);
    }

    #[test]
    fn codex_never_classifies_request_repairs() {
        let recorded = [
            (429, recording!("headers-both-windows.json")),
            (429, recording!("headers-far-future-reset.json")),
            (429, recording!("headers-limited-unsaturated.json")),
            (429, recording!("headers-signal-saturation.json")),
            (429, recording!("headers-weekly-primary.json")),
            (200, recording!("resource-poll-exhausted.body.json")),
            (200, recording!("sse-rate-limits-current.sse")),
            (200, recording!("sse-rate-limits-legacy.sse")),
            (200, recording!("sse-rate-limits-primary-only.sse")),
            (200, recording!("sse-rate-limits-relative-reset.sse")),
            (200, recording!("sse-response-failed-server-is-overloaded.sse")),
            (200, recording!("sse-response-failed-slow-down.sse")),
            (200, recording!("sse-usage-omitted.sse")),
            (
                403,
                include_bytes!("../../tests/fixtures/wire_verdicts/proxy-entitlement-denial.body.json")
                    .as_slice(),
            ),
            (
                429,
                include_bytes!("../../tests/fixtures/wire_verdicts/proxy-rate-limit-diagnostic.body.json")
                    .as_slice(),
            ),
        ];
        let markers = [
            br#"{"error":{"message":"long context beta"}}"#.as_slice(),
            br#"{"error":{"message":"not yet available for this subscription"}}"#.as_slice(),
            br#"{"error":{"message":"unknown parameter speed"}}"#.as_slice(),
        ];
        let mut cases = 0usize;
        for (status, body) in recorded.into_iter().chain(markers.into_iter().map(|body| (400, body))) {
            let actual = CodexWireAdapter
                .classify(
                    &ResponseFacts {
                        status,
                        retry_after_ms: None,
                    },
                    body,
                )
                .expect("recorded body is classifiable");
            assert!(!matches!(
                actual,
                Verdict::LongContextRejected | Verdict::SpeedRejected
            ));
            cases += 1;
        }
        assert!(cases > 0);
    }

    #[tokio::test]
    async fn scan_reports_the_legacy_usage_and_terminal() {
        let mut count = 0;
        for bytes in [
            recording!("sse-usage-omitted.sse"),
            recording!("sse-rate-limits-current.sse"),
            recording!("sse-rate-limits-legacy.sse"),
            recording!("sse-rate-limits-primary-only.sse"),
            recording!("sse-rate-limits-relative-reset.sse"),
            recording!("sse-response-failed-slow-down.sse"),
            recording!("sse-response-failed-server-is-overloaded.sse"),
        ] {
            let evidence = legacy_evidence(bytes).await;
            let expected = evidence.definitive().map_or(UsageFacts::Unknown, |u| UsageFacts::Known {
                input_tokens: u.input,
                output_tokens: u.output,
                cache_read_tokens: u.cache_read_evidence.is_observed().then_some(u.cache_read),
                cache_creation_tokens: u.cache_creation_observed.then_some(u.cache_creation),
            });
            let mut facts = StreamFacts::default();
            assert_eq!(CodexWireAdapter.scan(bytes, &mut facts), Ok(()));
            if bytes == recording!("sse-usage-omitted.sse") {
                // quota.rs:1407 and SseScanner::consume_line at :1732. A bare
                // [DONE] ends the stream without a provider completion.
                assert_eq!(evidence.semantic_terminal, SseSemanticTerminal::Absent);
                assert_eq!(facts.terminal, Some(TerminalEvent::StreamEnd));
            }
            assert_eq!(facts.usage, expected);
            assert_eq!(facts.forwarded_bytes, bytes.len() as u64);
            assert_eq!(
                facts.terminal == Some(TerminalEvent::Complete),
                evidence.semantic_terminal == SseSemanticTerminal::Completed
            );
            if matches!(evidence.semantic_terminal, SseSemanticTerminal::Failed(_)) {
                assert_eq!(facts.terminal, Some(TerminalEvent::UpstreamError));
            }
            count += 1;
        }
        report_cases("recorded Responses stream", count);
    }

    fn native_requests() -> Vec<Vec<u8>> {
        // Non-canonical byte literals from wire_dispatch_characterization.rs:1774
        // and characterization_codex.rs:1214, including their original key order.
        let mut requests = vec![
            br#"{"model":"gpt-5.4","stream":true,"input":[{"role":"user","content":"hi"}],"z":1}"#.to_vec(),
            br#"{"model":"gpt-5.4","stream":true,"input":[{"role":"user","content":"hi"}],"extra":1}"#.to_vec(),
        ];
        // The sources below send these values through reqwest's JSON serializer.
        // Repeated inputs in the saturation and retry tests share one corpus row.
        for value in [
            // serve_loop_characterization.rs:2857, :3474, :3475, :3641
            json!({"model":"gpt-5.4","input":"hi","stream":true}),
            json!({"model":"gpt-6-astra","input":"hi","stream":true}),
            json!({"model":"gpt-5.6-sol","input":"hi","stream":true}),
            json!({"model":"gpt-6-astra","input":"next turn","stream":true}),
            // characterization_codex.rs:340, :363, :1285, :2759-2762
            json!({"model":"gpt-6-astra","stream":true,"input":"hi"}),
            json!({"model":"gpt-6-astra","stream":true,"input":"next turn"}),
            json!({"model":"gpt-5.4","stream":true,"input":"hi"}),
            json!({"model":"gpt-6-sol","stream":true,"input":"hi"}),
            // characterization_codex.rs:221, :402, :1739, :1775, :1796, :1876
            json!({"model":"gpt-5-codex","stream":true,"input":"status"}),
            json!({"model":"gpt-6-astra","input":"hi"}),
            json!({"model":"gpt-5.4","stream":true,"input":"bound"}),
            json!({"model":"gpt-5.4","stream":true,"input":"next"}),
            json!({"model":"gpt-5.4","stream":false,"input":"buffered"}),
            json!({"model":"gpt-5-codex","stream":true,"input":"hi"}),
            // characterization_codex.rs:1494 and its root/side-call inputs.
            json!({"model":"gpt-6-astra","stream":true,"input":"root turn 1"}),
            json!({"model":"gpt-5.6-luna","stream":true,"input":"side call"}),
            json!({"model":"gpt-6-astra","stream":true,"input":"root turn 2"}),
            // characterization_codex.rs:2486, :2933, :2946, :3097
            json!({"model":"gpt-6.1-terra","stream":true,"input":"hi"}),
            json!({"model":"gpt-6.1-terra","stream":true,"input":"next turn"}),
            json!({"model":"gpt-5.5","stream":true,"input":"hi"}),
            json!({"model":"gpt-6.1-terra","stream":true,"input":"next"}),
            // characterization_codex.rs:902-906 and :940
            json!({"model":"gpt-6-astra","stream":true,"input":"hi","tools":[]}),
            json!({"model":"gpt-6-astra","stream":true,"input":"hi","tools":[{"type":"web_search"}]}),
        ] {
            let bytes = serde_json::to_vec(&value).unwrap();
            if !requests.contains(&bytes) {
                requests.push(bytes);
            }
        }
        // characterization_codex.rs:2348-2363 and :2399
        for tools in [
            json!([{"type":"web_search"}]),
            json!([{"type":"namespace","name":"web","tools":[{"type":"web_search"}]}]),
            json!([{"type":"unrecognized_tool_kind"}]),
            json!([{"type":"function","name":"exec"},{"type":"custom","name":"apply_patch"}]),
        ] {
            let request = json!({"model":"gpt-6.1-terra","stream":true,"input":[
                {"type":"additional_tools","role":"developer","tools":tools},
                {"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}
            ]});
            requests.push(serde_json::to_vec(&request).unwrap());
        }
        // characterization_codex.rs:3389-3393. The paid decision refuses these
        // inputs before dispatch. Compare their bytes on the subscription route,
        // where the same inputs have a physical upstream request.
        for tier in [json!("ultrafast"), json!("flex"), json!("scale"), json!(2)] {
            let body = paid_request("gpt-6-sol", Some(tier));
            assert!(matches!(
                super::super::codex_paid_tier_decision(true, &body, "gpt-6-sol"),
                super::super::CodexPaidTierDecision::Refuse { .. }
            ));
            requests.push(body);
        }
        requests
    }

    // characterization_codex.rs:3262-3270, :3290-3301. The legacy test pads
    // the input so all its paid requests have the same serialized length.
    fn paid_request(model: &str, tier: Option<Value>) -> Vec<u8> {
        let mut request = json!({"model":model,"stream":true,"input":""});
        if let Some(tier) = tier {
            request["service_tier"] = tier;
        }
        let size = serde_json::to_vec(&request).unwrap().len();
        request["input"] = json!("x".repeat(128 - size));
        serde_json::to_vec(&request).unwrap()
    }

    fn legacy_state(upstream: &str, paid_cap: Option<u64>) -> super::super::AppState {
        use crate::config::{AccountConfig, ApiOverflowConfig, Config, ServerConfig};
        use crate::credential::{Credential, RECORDED_MARKER};
        use crate::provider::Provider;

        let paid = paid_cap.is_some();
        let account = AccountConfig {
            name: "codex/parity".into(),
            provider: if paid { Provider::OpenAIApi } else { Provider::OpenAI },
            plan_type: if paid { "api-overflow" } else { "plus" }.into(),
            credential: Some(Credential::Apikey { key: RECORDED_MARKER.into() }),
            upstream_url: Some(upstream.to_owned()),
            broker_lease: None,
            model: None,
            team_id: None,
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            fable_credit_budget_usd: None,
            billing_target: Default::default(),
            on_credit_cap: Default::default(),
        };
        // characterization_codex.rs:3207-3229. All traffic terminates on loopback.
        let overflow = ApiOverflowConfig {
            enabled: paid,
            account: paid.then(|| account.name.clone()),
            daily_budget_usd: 100.0,
            budget_explicit: true,
            warmup_requests: 0,
            warmup_ms: 0,
            max_output_tokens: paid_cap.unwrap_or(64),
            reservation_output_tokens: 32,
            ..Default::default()
        };
        let mut config = Config {
            schema_version: 2,
            config_file: "/dev/null".into(),
            server: ServerConfig {
                host: "127.0.0.1".into(),
                request_timeout_secs: 5,
                max_startup_wait_ms: 0,
                upstream_url: upstream.to_owned(),
                ..Default::default()
            },
            accounts: vec![account],
            api_overflow: overflow.clone(),
            pools: Default::default(),
            model_mapping: Default::default(),
            secrets: Default::default(),
            classifier: Default::default(),
            bridge: Default::default(),
            capacity: Default::default(),
            budgets: Default::default(),
            context: Default::default(),
            tier_targets: Default::default(),
        };
        config.pools.codex.overflow = overflow;
        config.pools.codex.traffic_control.queue_wait_ms = 1_200;
        super::super::build_app_state_with_telemetry_and_tokens(
            config,
            crate::state::StateStore::new_empty(),
            None,
            None,
            None,
            &Arc::new(super::super::Runtime::new()),
            &crate::test_support::managed_tokens::shared(),
        )
        .unwrap()
        .0
    }

    // proxy.rs:11566 codex_handler -> :11793 CodexDialect::serve. This executes
    // the model override (:11930), codex_paid_tier_decision (:8386, :12765),
    // the paid POST cap (:12860-12885), and forward_once_attributed (:13023).
    // The loopback endpoint records the physical request body after all four.
    async fn legacy_forward(
        state: &super::super::AppState,
        body: &[u8],
        captured: &Mutex<Option<Bytes>>,
    ) -> Bytes {
        // VIBE-3916: the Codex listener serves only its managed client token,
        // taken from the snapshot `state` was built over.
        let token = state
            .managed_local_tokens
            .for_pool("codex")
            .expect("a managed Codex client token");
        let req = Request::builder()
            .method("POST")
            .uri("/backend-api/codex/responses")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body.to_vec()))
            .unwrap();
        let response = super::super::codex_handler(State(state.clone()), req).await.unwrap();
        assert_eq!(response.status(), 200, "legacy request must reach the peer");
        let _reply = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        captured.lock().take().expect("peer must capture one request")
    }

    #[tokio::test]
    async fn rendered_requests_match_legacy_upstream_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let captured = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&captured);
        let endpoint = axum::routing::post(move |bytes: Bytes| {
            let slot = Arc::clone(&slot);
            async move {
                assert!(slot.lock().replace(bytes).is_none(), "duplicate forward");
                (
                    [("content-type", "text/event-stream")],
                    recording!("sse-rate-limits-legacy.sse"),
                )
            }
        });
        let peer = axum::Router::new()
            .route("/backend-api/codex/responses", endpoint.clone())
            .route("/v1/responses", endpoint);
        let task = tokio::spawn(async move { axum::serve(listener, peer).await.unwrap() });

        let mut output = vec![0xff];
        let mut count = 0;
        for body in native_requests() {
            let native = legacy_state(&url, None);
            let expected = legacy_forward(&native, &body, &captured).await;
            let facts = RequestFacts::from_body(&body, RequestClass::Main).unwrap();
            assert_eq!(CodexWireAdapter.render(&facts, &body, &mut output), Ok(()));
            assert_eq!(output.as_slice(), expected.as_ref(), "native upstream body, case {count}");
            assert_eq!(CodexWireAdapter.edit(&facts, &body, &[], &mut output), Ok(()));
            assert_eq!(output.as_slice(), expected.as_ref(), "empty edit list");
            count += 1;
        }
        for model in ["gpt-6-sol", "gpt-5.4"] {
            for tier in [
                None,
                Some(Value::Null),
                Some(json!("default")),
                Some(json!("auto")),
                Some(json!("priority")),
            ] {
                let body = paid_request(model, tier);
                let facts = RequestFacts::from_body(&body, RequestClass::Main).unwrap();
                let paid = legacy_state(&url, Some(64));
                let expected = legacy_forward(&paid, &body, &captured).await;
                let edits = [WireEdit::MaxOutputTokens(64)];
                assert_eq!(CodexWireAdapter.edit(&facts, &body, &edits, &mut output), Ok(()));
                assert_eq!(output.as_slice(), expected.as_ref(), "paid upstream body, case {count}");
                count += 1;
            }
        }
        // proxy.rs:24471-24472 supplies a request with an explicit output limit.
        let body = serde_json::to_vec(&json!({
            "model": "gpt-5.4", "input": "hello", "max_output_tokens": 16, "service_tier": "auto"
        }))
        .unwrap();
        let facts = RequestFacts::from_body(&body, RequestClass::Main).unwrap();
        for cap in [8, 64] {
            let paid = legacy_state(&url, Some(cap));
            let expected = legacy_forward(&paid, &body, &captured).await;
            assert_eq!(
                CodexWireAdapter.edit(&facts, &body, &[WireEdit::MaxOutputTokens(cap)], &mut output),
                Ok(())
            );
            assert_eq!(output.as_slice(), expected.as_ref(), "explicit paid limit {cap}");
            count += 1;
        }
        // characterization_codex.rs:340 uses reqwest JSON. Exercise the operator
        // model rewrite with those bytes under the same legacy dispatcher.
        let body = serde_json::to_vec(&json!({"model":"gpt-6-astra","stream":true,"input":"hi"})).unwrap();
        let native = legacy_state(&url, None);
        native.state.set_override(None, "model", "gpt-5.4").unwrap();
        let expected = legacy_forward(&native, &body, &captured).await;
        let facts = RequestFacts::from_body(&body, RequestClass::Main).unwrap();
        let model = WireEdit::Model(Name::new("gpt-5.4").unwrap());
        assert_eq!(CodexWireAdapter.edit(&facts, &body, &[model], &mut output), Ok(()));
        assert_eq!(output.as_slice(), expected.as_ref(), "model override");
        count += 1;
        task.abort();
        report_cases("Responses upstream byte", count);
    }

    #[test]
    fn render_preserves_affinity_and_exposes_the_legacy_carrier_and_park_cap() {
        // proxy.rs:6159, :11943: strict turn header and ordered soft keys.
        let mut headers = HeaderMap::new();
        headers.insert("x-codex-turn-state", "turn".parse().unwrap());
        headers.insert("session-id", "session".parse().unwrap());
        headers.insert("thread-id", "thread".parse().unwrap());
        let body = br#"{"model":"gpt-5.4","conversation_id":"a","prompt_cache_key":"b"}"#;
        let expected = super::super::codex_affinity_keys(&headers, body);
        assert!(expected.0.is_some());
        assert_eq!(expected.1.len(), 4);
        let facts = RequestFacts::from_body(body, RequestClass::Main).unwrap();
        let mut output = Vec::new();
        assert_eq!(CodexWireAdapter.render(&facts, body, &mut output), Ok(()));
        assert_eq!(super::super::codex_affinity_keys(&headers, &output), expected);
        // proxy.rs:11763 opts in to authorize_attempt_carrier (:10902).
        assert!(super::super::Dialect::carries_execution_authority(&super::super::CodexDialect));
        assert_eq!(
            CodexWireAdapter::EXECUTION_CARRIER_HEADER,
            crate::execution_grant::ATTEMPT_CARRIER_HEADER
        );
        // proxy.rs:12500 supplies this bound to wait_or_soonest.
        assert_eq!(CodexWireAdapter::STRICT_PARK_CAP_MS, super::super::CODEX_STRICT_PARK_CAP_MS);
    }

    #[test]
    fn imported_files_keep_crate_lints_and_process_custody() {
        // Split the patterns so this check can inspect its own source as well.
        for source in [
            include_str!("../wire/codex.rs"),
            include_str!("wire_codex_parity_tests.rs"),
        ] {
            for forbidden in [
                concat!("#[", "allow"),
                concat!("#![", "allow"),
                concat!("un", "safe"),
                concat!("std::", "process::"),
                concat!("tokio::", "process::"),
                concat!("Command", "::new"),
                concat!("ChildCommand", "::new"),
            ] {
                assert!(!source.contains(forbidden), "found {forbidden}");
            }
        }
    }
}
