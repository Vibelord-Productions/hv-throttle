// Parity tests for the request facts (HV-TRR-50). Wrapped in one
// `#[cfg(test)] mod` block so the growth rule (BEY-7861) counts none of it.
#[cfg(test)]
mod parity {
    use axum::http::HeaderMap;
    use bytes::Bytes;
    use hv_contracts::ident::Name;
    use hv_contracts::model::RequestClass;
    use hv_inference::admission::owner::core::ModelFamily;
    use hv_inference::http::facts::{
        AffinityKey, CacheLifetime, FactEdit, RequestFacts, ServiceTierDecision,
    };
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    use super::super::{codex_paid_tier_decision, request_cache_ttl, rewrite_json_model};

    #[derive(Clone, Copy)]
    struct CorpusCase {
        name: &'static str,
        body: &'static [u8],
    }

    struct ReviewedDifference {
        corpus: &'static str,
        fact: &'static str,
        reason: &'static str,
    }

    // The recorded request corpus has no known differences. Keep this table even
    // when it is empty so a future legacy mismatch must be named and explained.
    const REVIEWED_DIFFERENCES: &[ReviewedDifference] = &[];

    const SYNTHETIC_1M_SUFFIX: &[u8] =
        br#"{"model":"claude-opus-4-8[1m]","messages":[{"role":"user","content":"one"}]}"#;
    const SYNTHETIC_FALLBACK: &[u8] =
        br#"{"model":"claude-opus-4-8","messages":[{"role":"user","content":"fallback"}]}"#;
    const SYNTHETIC_MAX_OUTPUT_TOKENS: &[u8] =
        br#"{"model":"gpt-5.4","max_output_tokens":9000,"input":"hello"}"#;
    const SYNTHETIC_SERVICE_TIER: &[u8] =
        br#"{"model":"gpt-5.4","service_tier":"priority","input":"hello"}"#;
    const SYNTHETIC_SPEED: &[u8] =
        br#"{"model":"claude-opus-5","speed":"fast","messages":[{"role":"user","content":"fast"}]}"#;

    const CORPUS: &[CorpusCase] = &[
        CorpusCase {
            name: "lane_a_req_array_content",
            body: include_bytes!("../../tests/golden/lane_a_req_array_content.snap"),
        },
        CorpusCase {
            name: "lane_a_req_assistant_tool_calls",
            body: include_bytes!("../../tests/golden/lane_a_req_assistant_tool_calls.snap"),
        },
        CorpusCase {
            name: "lane_a_req_basic_defaults",
            body: include_bytes!("../../tests/golden/lane_a_req_basic_defaults.snap"),
        },
        CorpusCase {
            name: "lane_a_req_system_array",
            body: include_bytes!("../../tests/golden/lane_a_req_system_array.snap"),
        },
        CorpusCase {
            name: "lane_a_req_tool_role",
            body: include_bytes!("../../tests/golden/lane_a_req_tool_role.snap"),
        },
        CorpusCase {
            name: "lane_a_req_tools_missing_name",
            body: include_bytes!("../../tests/golden/lane_a_req_tools_missing_name.snap"),
        },
        CorpusCase {
            name: "lane_b_req_system_drop_stream",
            body: include_bytes!("../../tests/golden/lane_b_req_system_drop_stream.snap"),
        },
        CorpusCase {
            name: "lane_b_req_toolresult_continue",
            body: include_bytes!("../../tests/golden/lane_b_req_toolresult_continue.snap"),
        },
        CorpusCase {
            name: "lane_b_req_tools",
            body: include_bytes!("../../tests/golden/lane_b_req_tools.snap"),
        },
        CorpusCase {
            name: "lane_c_req_full",
            body: include_bytes!("../../tests/golden/lane_c_req_full.snap"),
        },
        CorpusCase {
            name: "lane_c_req_system_drop",
            body: include_bytes!("../../tests/golden/lane_c_req_system_drop.snap"),
        },
        CorpusCase {
            name: "synthetic_1m_suffix",
            body: SYNTHETIC_1M_SUFFIX,
        },
        CorpusCase {
            name: "synthetic_fallback",
            body: SYNTHETIC_FALLBACK,
        },
        CorpusCase {
            name: "synthetic_max_output_tokens",
            body: SYNTHETIC_MAX_OUTPUT_TOKENS,
        },
        CorpusCase {
            name: "synthetic_service_tier",
            body: SYNTHETIC_SERVICE_TIER,
        },
        CorpusCase {
            name: "synthetic_speed",
            body: SYNTHETIC_SPEED,
        },
    ];

    const CORPUS_NAMES: &[&str] = &[
        "lane_a_req_array_content",
        "lane_a_req_assistant_tool_calls",
        "lane_a_req_basic_defaults",
        "lane_a_req_system_array",
        "lane_a_req_tool_role",
        "lane_a_req_tools_missing_name",
        "lane_b_req_system_drop_stream",
        "lane_b_req_toolresult_continue",
        "lane_b_req_tools",
        "lane_c_req_full",
        "lane_c_req_system_drop",
        "synthetic_1m_suffix",
        "synthetic_fallback",
        "synthetic_max_output_tokens",
        "synthetic_service_tier",
        "synthetic_speed",
    ];

    const REVIEWED_DIFFERENCE_KEYS: &[(&str, &str)] = &[];

    fn assert_parity<T>(corpus: &str, fact: &str, actual: T, legacy: T)
    where
        T: std::fmt::Debug + PartialEq,
    {
        if actual == legacy {
            return;
        }
        if let Some(reviewed) = REVIEWED_DIFFERENCES
            .iter()
            .find(|difference| difference.corpus == corpus && difference.fact == fact)
        {
            assert!(!reviewed.reason.trim().is_empty());
            return;
        }
        panic!(
            "unreviewed request-facts difference: corpus={corpus} fact={fact} actual={actual:?} legacy={legacy:?}"
        );
    }

    fn affinity_key(value: &str) -> AffinityKey {
        let digest = Sha256::digest(value.as_bytes());
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        AffinityKey(u64::from_be_bytes(bytes))
    }

    fn expected_service_tier(decision: super::super::CodexPaidTierDecision) -> ServiceTierDecision {
        match decision {
            super::super::CodexPaidTierDecision::Standard => ServiceTierDecision::Unspecified,
            super::super::CodexPaidTierDecision::Priority => {
                ServiceTierDecision::Forward(Name::new("priority").expect("priority is a valid name"))
            }
            super::super::CodexPaidTierDecision::Refuse { .. } => ServiceTierDecision::Refused,
        }
    }

    fn expected_cache_lifetime(body: &[u8]) -> CacheLifetime {
        match request_cache_ttl(body) {
            Some(crate::pricing::RequestedCacheTtl::FiveMinute) => CacheLifetime::FiveMinutes,
            Some(crate::pricing::RequestedCacheTtl::OneHour) => CacheLifetime::OneHour,
            None => CacheLifetime::Unspecified,
        }
    }

    fn parsed(body: &[u8]) -> Value {
        serde_json::from_slice(body).expect("corpus body is valid JSON")
    }

    #[test]
    fn inv_15_request_facts_match_legacy_on_the_recorded_corpus() {
        let names = CORPUS.iter().map(|case| case.name).collect::<Vec<_>>();
        assert_eq!(
            names, CORPUS_NAMES,
            "the corpus names must stay sorted and pinned"
        );
        assert!(
            names.windows(2).all(|window| window[0] < window[1]),
            "the corpus names must be strictly sorted and unique"
        );

        let reviewed_keys = REVIEWED_DIFFERENCES
            .iter()
            .map(|difference| (difference.corpus, difference.fact))
            .collect::<Vec<_>>();
        assert_eq!(
            reviewed_keys, REVIEWED_DIFFERENCE_KEYS,
            "reviewed differences must match the pinned key set"
        );
        let mut sorted_reviewed_keys = reviewed_keys.clone();
        sorted_reviewed_keys.sort_unstable();
        assert_eq!(reviewed_keys, sorted_reviewed_keys);
        assert!(
            reviewed_keys
                .windows(2)
                .all(|window| window[0] != window[1]),
            "reviewed differences must be unique"
        );

        for case in CORPUS {
            let value = parsed(case.body);
            let model = value["model"].as_str().expect("corpus model");
            let speed_fast = value["speed"].as_str() == Some("fast");
            let family = super::super::family_at_speed(super::super::model_family(model), speed_fast);
            let facts = RequestFacts::parse(
                case.body,
                ModelFamily(Name::new(family).expect("legacy family is a valid name")),
                RequestClass::Main,
            )
            .unwrap_or_else(|error| panic!("{}: facts parse failed: {error}", case.name));

            assert_parity(case.name, "model", facts.model.as_str(), model);
            assert_parity(case.name, "family", facts.family.0.as_str(), family);
            assert_parity(
                case.name,
                "stream",
                facts.stream,
                value["stream"].as_bool().unwrap_or(false),
            );
            assert_parity(
                case.name,
                "max_tokens",
                facts.max_tokens,
                value.get("max_tokens").and_then(Value::as_u64),
            );
            assert_parity(
                case.name,
                "max_output_tokens",
                facts.max_output_tokens,
                value.get("max_output_tokens").and_then(Value::as_u64),
            );
            assert_parity(
                case.name,
                "speed",
                facts.speed.as_ref().map(Name::as_str),
                value.get("speed").and_then(Value::as_str),
            );
            assert_parity(
                case.name,
                "service_tier",
                facts.service_tier.clone(),
                expected_service_tier(codex_paid_tier_decision(true, case.body, model)),
            );
            assert_parity(
                case.name,
                "fingerprint",
                facts
                    .fingerprint
                    .as_ref()
                    .map(|fingerprint| fingerprint.0.as_str()),
                crate::router::fingerprint(case.body).as_deref(),
            );
            assert_parity(
                case.name,
                "cache_lifetime",
                facts.cache_lifetime,
                expected_cache_lifetime(case.body),
            );

            let headers = HeaderMap::new();
            let (strict, soft) = super::super::codex_affinity_keys(&headers, case.body);
            assert_parity(case.name, "affinity.strict", strict, None);
            let expected_prompt_cache = soft
                .iter()
                .find_map(|key| key.strip_prefix("prompt_cache_key:"))
                .map(affinity_key);
            let expected_turn = soft
                .iter()
                .find_map(|key| key.strip_prefix("conversation_id:"))
                .map(affinity_key);
            let expected_session = soft
                .iter()
                .find_map(|key| key.strip_prefix("session-id:"))
                .map(affinity_key);
            assert_parity(
                case.name,
                "affinity.prompt_cache",
                facts.affinity.prompt_cache,
                expected_prompt_cache,
            );
            assert_parity(
                case.name,
                "affinity.turn",
                facts.affinity.turn,
                expected_turn,
            );
            assert_parity(
                case.name,
                "affinity.session",
                facts.affinity.session,
                expected_session,
            );

            let target = Name::new("parity-target").expect("target is a valid name");
            let expected_model_bytes =
                rewrite_json_model(&Bytes::copy_from_slice(case.body), target.as_str()).unwrap_or_else(
                    |error| panic!("{}: legacy model rewrite failed: {error:?}", case.name),
                );
            let mut actual_model_bytes = Vec::new();
            facts
                .edit(
                    case.body,
                    FactEdit::Model(target.clone()),
                    &mut actual_model_bytes,
                )
                .unwrap_or_else(|error| panic!("{}: facts model edit failed: {error}", case.name));
            assert_parity(
                case.name,
                "edit.model.bytes",
                actual_model_bytes,
                expected_model_bytes.to_vec(),
            );

            if let Some(requested) = value.get("max_tokens").and_then(Value::as_u64) {
                let cap = 256;
                let mut expected = value.clone();
                expected["max_tokens"] = json!(requested.min(cap));
                let mut actual = Vec::new();
                facts
                    .edit(
                        case.body,
                        FactEdit::MaxTokens(requested.min(cap)),
                        &mut actual,
                    )
                    .unwrap_or_else(|error| {
                        panic!("{}: facts max_tokens edit failed: {error}", case.name)
                    });
                assert_parity(
                    case.name,
                    "edit.max_tokens.value",
                    parsed(&actual),
                    expected,
                );
            }

            if let Some(requested) = value.get("max_output_tokens").and_then(Value::as_u64) {
                let cap = 256;
                let mut expected = value.clone();
                expected["max_output_tokens"] = json!(requested.min(cap));
                let mut actual = Vec::new();
                facts
                    .edit(
                        case.body,
                        FactEdit::MaxOutputTokens(requested.min(cap)),
                        &mut actual,
                    )
                    .unwrap_or_else(|error| {
                        panic!(
                            "{}: facts max_output_tokens edit failed: {error}",
                            case.name
                        )
                    });
                assert_parity(
                    case.name,
                    "edit.max_output_tokens.value",
                    parsed(&actual),
                    expected,
                );
            }

            if value.get("speed").is_some() {
                let mut expected = value.clone();
                expected
                    .as_object_mut()
                    .expect("corpus body object")
                    .remove("speed");
                let mut actual = Vec::new();
                facts
                    .edit(case.body, FactEdit::RemoveSpeed, &mut actual)
                    .unwrap_or_else(|error| panic!("{}: facts speed edit failed: {error}", case.name));
                assert_parity(case.name, "edit.speed.value", parsed(&actual), expected);
            }

            if case.name == "synthetic_1m_suffix" {
                let mut expected = value.clone();
                assert!(super::super::normalize_model_suffix(&mut expected));
                let target = Name::new(expected["model"].as_str().expect("stripped model"))
                    .expect("stripped model is a valid name");
                let mut actual = Vec::new();
                facts
                    .edit(case.body, FactEdit::Model(target), &mut actual)
                    .expect("facts suffix edit");
                assert_parity(case.name, "edit.1m_suffix.value", parsed(&actual), expected);
            }

            if case.name == "synthetic_fallback" {
                let fallback = "claude-haiku-4-5-20251001";
                let mut expected = value.clone();
                expected["model"] = json!(fallback);
                assert!(!super::super::normalize_model_suffix(&mut expected));
                let mut actual = Vec::new();
                facts
                    .edit(
                        case.body,
                        FactEdit::Model(Name::new(fallback).expect("fallback is a valid name")),
                        &mut actual,
                    )
                    .expect("facts fallback edit");
                assert_parity(case.name, "edit.fallback.value", parsed(&actual), expected);
            }
        }
    }
}
