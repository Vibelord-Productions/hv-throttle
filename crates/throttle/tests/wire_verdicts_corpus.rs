//! Corpus proof for the one-to-one legacy classification to wire verdict map.
//!
//! Every byte below comes from a repository fixture or from a literal response
//! in a cited proxy test. The table is sorted so adding or removing a recording
//! is visible in review.

use hv_inference::dispatch::wire::Verdict;

struct CorpusResponse {
    name: &'static str,
    status: u16,
    retry_after_ms: Option<u64>,
    body: &'static [u8],
    expected: Verdict,
}

const CORPUS: &[CorpusResponse] = &[
    CorpusResponse {
        name: "provider/anthropic/fable-share-rejection.json",
        status: 429,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/anthropic/fable-share-rejection.json"),
        expected: Verdict::RateLimited,
    },
    CorpusResponse {
        name: "provider/anthropic/oauth-usage-200.body.json",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/anthropic/oauth-usage-200.body.json"),
        expected: Verdict::Accepted,
    },
    CorpusResponse {
        name: "provider/anthropic/sse-usage-zero.sse",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/anthropic/sse-usage-zero.sse"),
        expected: Verdict::Accepted,
    },
    CorpusResponse {
        name: "provider/anthropic/unified-200-allowed.json",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/anthropic/unified-200-allowed.json"),
        expected: Verdict::Accepted,
    },
    CorpusResponse {
        name: "provider/anthropic/unified-429-rejected.json",
        status: 429,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/anthropic/unified-429-rejected.json"),
        expected: Verdict::RateLimited,
    },
    CorpusResponse {
        name: "provider/codex/headers-both-windows.json",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!("fixtures/provider/codex/headers-both-windows.json"),
        expected: Verdict::RateLimited,
    },
    CorpusResponse {
        name: "provider/codex/headers-far-future-reset.json",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!("fixtures/provider/codex/headers-far-future-reset.json"),
        expected: Verdict::RateLimited,
    },
    CorpusResponse {
        name: "provider/codex/headers-limited-unsaturated.json",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!("fixtures/provider/codex/headers-limited-unsaturated.json"),
        expected: Verdict::RateLimited,
    },
    CorpusResponse {
        name: "provider/codex/headers-signal-saturation.json",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!("fixtures/provider/codex/headers-signal-saturation.json"),
        expected: Verdict::RateLimited,
    },
    CorpusResponse {
        name: "provider/codex/headers-weekly-primary.json",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!("fixtures/provider/codex/headers-weekly-primary.json"),
        expected: Verdict::RateLimited,
    },
    CorpusResponse {
        name: "provider/codex/resource-poll-exhausted.body.json",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/codex/resource-poll-exhausted.body.json"),
        expected: Verdict::Accepted,
    },
    CorpusResponse {
        name: "provider/codex/sse-rate-limits-current.sse",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/codex/sse-rate-limits-current.sse"),
        expected: Verdict::Accepted,
    },
    CorpusResponse {
        name: "provider/codex/sse-rate-limits-legacy.sse",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/codex/sse-rate-limits-legacy.sse"),
        expected: Verdict::Accepted,
    },
    CorpusResponse {
        name: "provider/codex/sse-rate-limits-primary-only.sse",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/codex/sse-rate-limits-primary-only.sse"),
        expected: Verdict::Accepted,
    },
    CorpusResponse {
        name: "provider/codex/sse-rate-limits-relative-reset.sse",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/codex/sse-rate-limits-relative-reset.sse"),
        expected: Verdict::Accepted,
    },
    CorpusResponse {
        name: "provider/codex/sse-response-failed-server-is-overloaded.sse",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!(
            "fixtures/provider/codex/sse-response-failed-server-is-overloaded.sse"
        ),
        expected: Verdict::Overloaded,
    },
    CorpusResponse {
        name: "provider/codex/sse-response-failed-slow-down.sse",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/codex/sse-response-failed-slow-down.sse"),
        expected: Verdict::Overloaded,
    },
    CorpusResponse {
        name: "provider/codex/sse-usage-omitted.sse",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/codex/sse-usage-omitted.sse"),
        expected: Verdict::Accepted,
    },
    CorpusResponse {
        // Source recording: `proxy::tests::deepseek_quota_classifier_is_durable_only_on_insufficient_balance_wording`.
        name: "provider/deepseek/quota-insufficient-balance.body.json",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!("fixtures/provider/deepseek/quota-insufficient-balance.body.json"),
        expected: Verdict::BalanceExhausted,
    },
    CorpusResponse {
        name: "provider/kimi/usages-2026-07-29.body.json",
        status: 200,
        retry_after_ms: None,
        body: include_bytes!("fixtures/provider/kimi/usages-2026-07-29.body.json"),
        expected: Verdict::Accepted,
    },
    CorpusResponse {
        // Source recordings: `proxy::tests::zai_quota_classifier_reads_the_business_code_from_every_shaped_wire_form`.
        name: "provider/zai/429-1113-insufficient-balance-openai.body.json",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!(
            "fixtures/provider/zai/429-1113-insufficient-balance-openai.body.json"
        ),
        expected: Verdict::BalanceExhausted,
    },
    CorpusResponse {
        name: "provider/zai/429-1302-rate-limit-anthropic.body.json",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!("fixtures/provider/zai/429-1302-rate-limit-anthropic.body.json"),
        expected: Verdict::RateLimited,
    },
    CorpusResponse {
        name: "provider/zai/429-1308-usage-limit-anthropic.body.json",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!("fixtures/provider/zai/429-1308-usage-limit-anthropic.body.json"),
        expected: Verdict::BalanceExhausted,
    },
    CorpusResponse {
        name: "provider/zai/429-1310-bracketed-message.body.json",
        status: 429,
        retry_after_ms: Some(1_000),
        body: include_bytes!("fixtures/provider/zai/429-1310-bracketed-message.body.json"),
        expected: Verdict::BalanceExhausted,
    },
    CorpusResponse {
        name: "wire_verdicts/request-repair-long-context-400.body.json",
        status: 400,
        retry_after_ms: None,
        body: br#"{"error":{"message":"long context beta"}}"#,
        expected: Verdict::RequestRejected,
    },
    CorpusResponse {
        name: "wire_verdicts/request-repair-speed-400.body.json",
        status: 400,
        retry_after_ms: None,
        body: br#"{"error":{"message":"unknown parameter speed"}}"#,
        expected: Verdict::RequestRejected,
    },
    CorpusResponse {
        // Source recording: `proxy::tests::entitlement_denial_detects_the_real_production_body`.
        name: "wire_verdicts/proxy-entitlement-denial.body.json",
        status: 403,
        retry_after_ms: None,
        body: include_bytes!("fixtures/wire_verdicts/proxy-entitlement-denial.body.json"),
        expected: Verdict::ModelUnavailable,
    },
    CorpusResponse {
        // Source recording: `proxy::tests::local_429_renders_carry_x_should_retry_and_403_does_not`.
        name: "wire_verdicts/proxy-rate-limit-diagnostic.body.json",
        status: 429,
        retry_after_ms: Some(5_000),
        body: include_bytes!("fixtures/wire_verdicts/proxy-rate-limit-diagnostic.body.json"),
        expected: Verdict::RateLimited,
    },
];

const SORTED_CORPUS_NAMES: &[&str] = &[
    "provider/anthropic/fable-share-rejection.json",
    "provider/anthropic/oauth-usage-200.body.json",
    "provider/anthropic/sse-usage-zero.sse",
    "provider/anthropic/unified-200-allowed.json",
    "provider/anthropic/unified-429-rejected.json",
    "provider/codex/headers-both-windows.json",
    "provider/codex/headers-far-future-reset.json",
    "provider/codex/headers-limited-unsaturated.json",
    "provider/codex/headers-signal-saturation.json",
    "provider/codex/headers-weekly-primary.json",
    "provider/codex/resource-poll-exhausted.body.json",
    "provider/codex/sse-rate-limits-current.sse",
    "provider/codex/sse-rate-limits-legacy.sse",
    "provider/codex/sse-rate-limits-primary-only.sse",
    "provider/codex/sse-rate-limits-relative-reset.sse",
    "provider/codex/sse-response-failed-server-is-overloaded.sse",
    "provider/codex/sse-response-failed-slow-down.sse",
    "provider/codex/sse-usage-omitted.sse",
    "provider/deepseek/quota-insufficient-balance.body.json",
    "provider/kimi/usages-2026-07-29.body.json",
    "provider/zai/429-1113-insufficient-balance-openai.body.json",
    "provider/zai/429-1302-rate-limit-anthropic.body.json",
    "provider/zai/429-1308-usage-limit-anthropic.body.json",
    "provider/zai/429-1310-bracketed-message.body.json",
    "wire_verdicts/proxy-entitlement-denial.body.json",
    "wire_verdicts/proxy-rate-limit-diagnostic.body.json",
    "wire_verdicts/request-repair-long-context-400.body.json",
    "wire_verdicts/request-repair-speed-400.body.json",
];

#[test]
fn every_recorded_upstream_response_has_exactly_one_verdict() {
    let mut names = CORPUS.iter().map(|entry| entry.name).collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(names, SORTED_CORPUS_NAMES);

    for entry in CORPUS {
        let verdict = Verdict::from_legacy_response(entry.status, entry.retry_after_ms, entry.body)
            .unwrap_or_else(|error| panic!("{} has no verdict: {error:?}", entry.name));
        assert_eq!(verdict, entry.expected, "{}", entry.name);
    }
}

#[test]
fn corpus_names_are_unique() {
    let mut names = CORPUS.iter().map(|entry| entry.name).collect::<Vec<_>>();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), CORPUS.len());
}
