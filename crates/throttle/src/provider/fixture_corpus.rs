//! The provider fixture-corpus gate (0.3.2-A).
//!
//! `tests/fixtures/provider/**` is the one home for provider response shapes.
//! Every fixture is an envelope carrying a mandatory capture-provenance block
//! (see `tests/fixtures/provider/README.md`), and this module is the compiled
//! gate over that corpus — it runs in the PR unit tier and enforces four
//! things the §3.1.4 header-shape trap taught this repo to demand:
//!
//! 1. **Provenance**: real fidelity carries a `captured_at` receipt;
//!    reconstructed fixtures self-declare their in-repo `derivation` and
//!    `needs_operator_capture` (never silently promoted to real); `shaped`
//!    fixtures (synthesized to a source-pinned contract with no raw capture
//!    at all — the DeepSeek corpus, pending operator ask O-DS) must declare
//!    both, unconditionally.
//! 2. **Drop-controls**: every `parsed`-tagged header must be individually
//!    load-bearing in a REAL production parser — an inert `parsed` name is
//!    exactly the trap class (a header production never reads, satisfied only
//!    by fixtures).
//! 3. **The impossible boundary**: the banned quota/remaining name tokens live
//!    only under `impossible/`, and each impossible fixture is proven INERT in
//!    every production parse it touches.
//! 4. **Producer/consumer registration**: each provider parser in the
//!    enumerated set has a caller in the non-test region of its consuming
//!    source (the "zero `src/` call sites" tell, made a compiled gate), and
//!    every body/SSE fixture is consumed by a named test.
//!
//! Sabotage arms are permanent and IN-MEMORY (a mutated string, never a
//! mutated file on disk), per AGENTS.md §5.4.

use std::path::{Path, PathBuf};

use axum::http::{HeaderMap, HeaderName, HeaderValue};

use super::ratelimit;

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/provider")
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    provenance: Provenance,
    kind: String,
    #[serde(default)]
    impossible: bool,
    #[serde(default)]
    gate: Option<Gate>,
    #[serde(default)]
    headers: Vec<HeaderEntry>,
    #[serde(default)]
    body_file: Option<String>,
    #[serde(default)]
    sse_file: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance {
    provider: String,
    fidelity: String,
    capture: String,
    #[serde(default)]
    captured_at: Option<String>,
    #[serde(default)]
    derivation: Option<String>,
    #[serde(default)]
    needs_operator_capture: Option<bool>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Gate {
    now_ms: u64,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderEntry {
    name: String,
    value: String,
    role: String,
    #[serde(default)]
    note: Option<String>,
}

/// Every envelope in the corpus as `(relative_path, raw_text)`, sorted.
fn corpus_envelopes() -> Vec<(String, String)> {
    let root = corpus_root();
    let mut out = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("corpus directory readable") {
            let path = entry.expect("corpus entry readable").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "json")
                && !path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().ends_with(".body.json"))
            {
                let rel = path
                    .strip_prefix(&root)
                    .expect("corpus path under root")
                    .to_string_lossy()
                    .into_owned();
                let text = std::fs::read_to_string(&path).expect("fixture readable");
                out.push((rel, text));
            }
        }
    }
    out.sort();
    assert!(
        !out.is_empty(),
        "the provider fixture corpus must not be empty"
    );
    out
}

/// Schema + provenance validation, pure over the raw text so the sabotage
/// arms can run it against in-memory mutations.
fn validate_envelope(rel: &str, text: &str) -> Result<Envelope, String> {
    let envelope: Envelope =
        serde_json::from_str(text).map_err(|e| format!("{rel}: envelope does not parse: {e}"))?;
    let p = &envelope.provenance;
    match p.fidelity.as_str() {
        "real-bytes" | "real-values" => {
            if p.captured_at.is_none() {
                return Err(format!("{rel}: real fidelity requires captured_at"));
            }
        }
        "reconstructed" => {
            if p.derivation.is_none() {
                return Err(format!(
                    "{rel}: reconstructed fidelity requires an in-repo derivation"
                ));
            }
            if p.needs_operator_capture != Some(true) && !envelope.impossible {
                return Err(format!(
                    "{rel}: reconstructed fixtures must declare needs_operator_capture \
                     (impossible negative controls are the one exception)"
                ));
            }
        }
        "shaped" => {
            if p.derivation.is_none() {
                return Err(format!(
                    "{rel}: shaped fidelity requires an in-repo derivation naming \
                     the source-pinned contract it was shaped to"
                ));
            }
            if p.needs_operator_capture != Some(true) {
                return Err(format!(
                    "{rel}: shaped fixtures must declare needs_operator_capture: true \
                     — a shaped body is a stand-in until the operator captures real \
                     bytes, never silently promoted"
                ));
            }
        }
        other => return Err(format!("{rel}: unknown fidelity {other:?}")),
    }
    if p.capture.trim().is_empty() {
        return Err(format!("{rel}: empty capture receipt"));
    }
    if !matches!(
        p.provider.as_str(),
        "anthropic" | "codex" | "deepseek" | "kimi" | "zai"
    ) {
        return Err(format!("{rel}: unknown provider {:?}", p.provider));
    }
    match envelope.kind.as_str() {
        "headers" => {
            if envelope.headers.is_empty() {
                return Err(format!("{rel}: headers fixture with no headers"));
            }
            if envelope.body_file.is_some() || envelope.sse_file.is_some() {
                return Err(format!("{rel}: headers fixture must not name a sidecar"));
            }
            for h in &envelope.headers {
                if !matches!(h.role.as_str(), "parsed" | "transport") {
                    return Err(format!(
                        "{rel}: header {:?} has unknown role {:?}",
                        h.name, h.role
                    ));
                }
                // A transport tag on a normally-parsed provider needs a note
                // naming who does read it (or that nothing does). Kimi is
                // exempt: its fixture IS the transport-omission inventory.
                if h.role == "transport" && p.provider != "kimi" && h.note.is_none() {
                    return Err(format!(
                        "{rel}: transport header {:?} needs a note naming its reader",
                        h.name
                    ));
                }
            }
        }
        "body" => {
            if envelope.body_file.is_none() {
                return Err(format!("{rel}: body fixture must name body_file"));
            }
        }
        "sse" => {
            if envelope.sse_file.is_none() {
                return Err(format!("{rel}: sse fixture must name sse_file"));
            }
        }
        other => return Err(format!("{rel}: unknown kind {other:?}")),
    }
    if envelope.impossible && !rel.starts_with("impossible/") {
        return Err(format!("{rel}: impossible flag outside impossible/"));
    }
    if rel.starts_with("impossible/") && !envelope.impossible {
        return Err(format!(
            "{rel}: impossible/ fixture must set impossible: true"
        ));
    }
    Ok(envelope)
}

fn header_map(entries: &[&HeaderEntry]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for h in entries {
        map.insert(
            HeaderName::from_bytes(h.name.as_bytes()).expect("fixture header name"),
            HeaderValue::from_str(&h.value).expect("fixture header value"),
        );
    }
    map
}

/// The complete observable production parse of a header set for one provider,
/// as a comparable string. This is the drop-control's measurement seam: it
/// must route through the REAL parsers only.
fn observable_parse(provider: &str, headers: &HeaderMap, now_ms: u64) -> String {
    match provider {
        "anthropic" => format!(
            "{:?}|{:?}",
            ratelimit::parse_anthropic(headers, now_ms),
            ratelimit::parse_fable_share(headers),
        ),
        "codex" => format!("{:?}", ratelimit::parse_codex(headers, now_ms)),
        // DeepSeek documents NO rate-limit headers (concurrency-limited
        // provider, docs/plans/deepseek-integration.md §2); production routing
        // is the dispatcher's defensive OpenAI-compat parse
        // (`Provider::DeepSeek => ratelimit::parse_openai` in mod.rs), which
        // must find nothing to parse on the shaped inventory.
        "deepseek" => format!("{:?}", ratelimit::parse_openai(headers, now_ms)),
        // Kimi structurally publishes NO rate-limit headers; its parse is the
        // dispatcher's None arm and the fixture documents the transport-only
        // inventory.
        "kimi" => format!(
            "{:?}",
            super::Provider::Kimi.parse_rate_limits_at(headers, now_ms)
        ),
        // Z.ai publishes no rate-limit headers either: its parse is the
        // dispatcher's None arm (windows come from `provider::zai_usage`).
        "zai" => format!(
            "{:?}",
            super::Provider::Zai.parse_rate_limits_at(headers, now_ms)
        ),
        other => panic!("no production parser registered for provider {other:?}"),
    }
}

/// Drop-control over one headers fixture: every `parsed`-tagged header must
/// individually change the observable production parse when dropped.
fn parsed_headers_are_load_bearing(rel: &str, envelope: &Envelope) -> Result<(), String> {
    let now_ms = envelope
        .gate
        .as_ref()
        .map(|g| g.now_ms)
        .ok_or_else(|| format!("{rel}: headers fixture requires gate.now_ms"))?;
    let all: Vec<&HeaderEntry> = envelope.headers.iter().collect();
    let base = observable_parse(&envelope.provenance.provider, &header_map(&all), now_ms);
    for (index, header) in envelope.headers.iter().enumerate() {
        if header.role != "parsed" {
            continue;
        }
        let without: Vec<&HeaderEntry> = envelope
            .headers
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != index)
            .map(|(_, h)| h)
            .collect();
        let dropped =
            observable_parse(&envelope.provenance.provider, &header_map(&without), now_ms);
        if dropped == base {
            return Err(format!(
                "{rel}: parsed-tagged header `{}` is INERT — dropping it does not change \
                 any production parse. Either production stopped reading it (re-derive the \
                 fixture) or the tag is wrong (retag as transport with a note). An unread \
                 name satisfied only by fixtures is the §3.1.4 trap.",
                header.name
            ));
        }
    }
    Ok(())
}

/// The banned token scan: no Anthropic-ratelimit header NAME outside
/// `impossible/` may contain a quota/remaining token.
fn impossible_name_violations(rel: &str, envelope: &Envelope) -> Vec<String> {
    let mut out = Vec::new();
    if rel.starts_with("impossible/") {
        return out;
    }
    for h in &envelope.headers {
        let name = h.name.to_ascii_lowercase();
        if name.contains("anthropic-ratelimit")
            && (name.contains("remaining") || name.contains("quota"))
        {
            out.push(format!(
                "{rel}: header `{}` carries a banned quota/remaining token outside impossible/",
                h.name
            ));
        }
    }
    out
}

/// Non-test region of a production source: everything before its one real
/// `#[cfg(test)] mod tests` boundary.
fn non_test_region(source: &str) -> &str {
    source
        .split_once("#[cfg(test)]\nmod tests {")
        .map(|(production, _)| production)
        .expect("consuming source has a #[cfg(test)] mod tests boundary")
}

/// `symbol(` appears in `region` as a CALL (more occurrences than `fn symbol(`
/// definitions).
fn has_call(region: &str, symbol: &str) -> bool {
    let calls = region.matches(symbol).count();
    let defs = region.matches(&format!("fn {symbol}")).count();
    calls > defs
}

/// The enumerated parser set and, for each, the production sources allowed to
/// prove its caller. `(symbol, any-of consuming sources)`.
fn parser_registration() -> Vec<(&'static str, Vec<&'static str>)> {
    let proxy = include_str!("../proxy.rs");
    let quota = include_str!("../quota.rs");
    let codex_resources = include_str!("../codex_resources.rs");
    let kimi_usage = include_str!("kimi_usage.rs");
    let zai_usage = include_str!("zai_usage.rs");
    let anthropic_usage = include_str!("anthropic_usage.rs");
    let provider_mod = include_str!("mod.rs");
    let ratelimit_src = include_str!("ratelimit.rs");
    let state = include_str!("../state.rs");
    vec![
        // SEC-01 (E1) raw-evidence producers: each parser attaches its raw
        // sample beside the normalized record, and the store's one capture
        // point consumes it (`QuotaObservationSink`, INERT in E1 — no
        // production sink is attached; driver: E2's RC `compose_boot`).
        ("anthropic_raw_samples(", vec![ratelimit_src]),
        ("codex_header_raw(", vec![ratelimit_src]),
        // Review fixes, round 5: the slot an unreadable Codex used-percent
        // names, marked for the capture alone (enforcement never reads it).
        ("codex_unreadable_slots(", vec![ratelimit_src]),
        ("codex_sse_raw(", vec![proxy]),
        ("wham_raw(", vec![codex_resources]),
        ("kimi_raw(", vec![kimi_usage]),
        ("carry_forward_parallel_limit(", vec![kimi_usage]),
        ("emit_quota_observation(", vec![state]),
        (".parse_rate_limits(", vec![proxy]),
        (".parse_rate_limits_at(", vec![provider_mod]),
        ("ratelimit::parse_anthropic(", vec![provider_mod]),
        ("ratelimit::parse_codex(", vec![provider_mod]),
        ("ratelimit::parse_openai(", vec![provider_mod]),
        // DeepSeek quota classification is proxy-owned: the durable/transient
        // split (insufficient-balance QUOTA body vs generic 429, bounded read)
        // per the measured dsh taxonomy (vendors/deepseek-harness
        // packages/llm/llm-deepseek/README.md; docs/plans/deepseek-integration.md
        // DS-2). `tests/fixtures/provider/deepseek/quota-insufficient-balance.*`
        // is its evidence corpus.
        ("is_deepseek_quota_exhausted_body(", vec![proxy]),
        // Z.ai 429 classification is proxy-owned: the business code from the
        // Anthropic `error.type`, OpenAI `error.code`, top-level `code` or a
        // bracketed `[13xx]` message (docs.z.ai/api-reference/api-code; ZCode
        // failure-provider-business-codes.ts), bounded read, durable codes
        // reusing the polled reset. `tests/fixtures/provider/zai/429-*` is
        // its evidence corpus.
        ("is_zai_quota_exhausted_body(", vec![proxy]),
        ("zai_business_code(", vec![proxy]),
        ("read_zai_429_body(", vec![proxy]),
        ("persisted_usage_429_rate_limits(", vec![proxy]),
        // Z.ai quota-limit poller (D12): gate, structural window mapping,
        // request-denominated publication and credential retirement, each
        // proven in the poller's own non-test region.
        // Anthropic `/api/oauth/usage` Fable weekly limit (DEF-2123):
        // display evidence only, published by the per-account poller.
        ("fable_limit_from_usage(", vec![anthropic_usage]),
        ("fresh_quota_data(", vec![zai_usage]),
        ("publish_quota_reading(", vec![zai_usage]),
        ("quota_url(", vec![zai_usage]),
        (".window_entry(", vec![zai_usage]),
        (".update_request_rate_limits(", vec![zai_usage]),
        (".clear_rate_limits(", vec![zai_usage]),
        ("codex_signal(", vec![ratelimit_src]),
        (
            "codex_rate_limit_info(",
            vec![proxy, codex_resources, ratelimit_src],
        ),
        ("parse_fable_share(", vec![proxy]),
        ("fable_share_exhausted_cooldown_ms(", vec![proxy]),
        ("codex_stream_rate_limit_info(", vec![proxy]),
        (
            "wrap_streaming_body_with_codex_rates_and_usage_evidence(",
            vec![proxy],
        ),
        ("maybe_emit_codex_rate(", vec![quota]),
        (".update_rate_limits(", vec![proxy, codex_resources]),
        (".update_request_rate_limits(", vec![kimi_usage]),
        // SEC-01 physical-account reference (PRD §6): one reading of one
        // physical account, stored for every alias and captured once.
        (
            ".update_physical_rate_limits(",
            vec![codex_resources, kimi_usage],
        ),
        ("publish_request_meters(", vec![kimi_usage]),
        (".clear_rate_limits(", vec![proxy, kimi_usage]),
        ("physical_credential_key(", vec![codex_resources]),
        ("rate_limit_info(", vec![codex_resources]),
        ("apply_snapshot(", vec![codex_resources]),
        ("eligible_for_redemption(", vec![codex_resources]),
        (".consume_reset(", vec![codex_resources]),
        ("extract_usage_evidence_from_json(", vec![quota]),
        (
            "extract_anthropic_message_usage_evidence_from_json(",
            vec![proxy],
        ),
    ]
}

fn symbol_has_production_caller(symbol: &str, sources: &[&str]) -> bool {
    sources
        .iter()
        .any(|source| has_call(non_test_region(source), symbol))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_provider_fixture_declares_capture_provenance() {
        let envelopes = corpus_envelopes();
        let root = corpus_root();
        let mut referenced_sidecars = Vec::new();
        for (rel, text) in &envelopes {
            let envelope =
                validate_envelope(rel, text).unwrap_or_else(|e| panic!("provenance gate red: {e}"));
            let dir = Path::new(rel).parent().unwrap_or_else(|| Path::new(""));
            for sidecar in envelope.body_file.iter().chain(envelope.sse_file.iter()) {
                let sidecar_rel = dir.join(sidecar).to_string_lossy().into_owned();
                assert!(
                    root.join(&sidecar_rel).is_file(),
                    "{rel}: sidecar {sidecar_rel} missing"
                );
                assert!(
                    !referenced_sidecars.contains(&sidecar_rel),
                    "{sidecar_rel}: sidecar referenced by more than one envelope"
                );
                referenced_sidecars.push(sidecar_rel);
            }
        }
        // No orphan bytes: every non-envelope file is a referenced sidecar or
        // the README.
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("corpus dir") {
                let path = entry.expect("corpus entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let rel = path
                    .strip_prefix(&root)
                    .expect("under root")
                    .to_string_lossy()
                    .into_owned();
                if rel == "README.md" {
                    continue;
                }
                let is_envelope = rel.ends_with(".json") && !rel.ends_with(".body.json");
                assert!(
                    is_envelope || referenced_sidecars.contains(&rel),
                    "{rel}: orphan corpus file — neither an envelope nor a referenced sidecar"
                );
            }
        }
    }

    #[test]
    fn every_parsed_header_is_actually_read_by_production() {
        for (rel, text) in corpus_envelopes() {
            if rel.starts_with("impossible/") {
                continue;
            }
            let envelope = validate_envelope(&rel, &text).expect("schema-valid corpus");
            if envelope.kind != "headers" {
                continue;
            }
            parsed_headers_are_load_bearing(&rel, &envelope)
                .unwrap_or_else(|e| panic!("drop-control gate red: {e}"));
            if envelope.provenance.provider == "kimi" {
                let all: Vec<&HeaderEntry> = envelope.headers.iter().collect();
                let now_ms = envelope.gate.as_ref().expect("gate.now_ms").now_ms;
                assert!(
                    super::super::Provider::Kimi
                        .parse_rate_limits_at(&header_map(&all), now_ms)
                        .is_none(),
                    "{rel}: a Kimi transport-omission response must parse to None \
                     (never exhausted, never synthesized)"
                );
            }
            if envelope.provenance.provider == "deepseek" {
                let all: Vec<&HeaderEntry> = envelope.headers.iter().collect();
                let now_ms = envelope.gate.as_ref().expect("gate.now_ms").now_ms;
                assert!(
                    ratelimit::parse_openai(&header_map(&all), now_ms).is_none(),
                    "{rel}: DeepSeek documents no rate-limit headers \
                     (docs/plans/deepseek-integration.md §2) — a deepseek headers \
                     fixture must parse to None (never exhausted, never synthesized)"
                );
            }
        }
    }

    #[test]
    fn no_impossible_shape_outside_the_impossible_corpus() {
        let envelopes = corpus_envelopes();
        let mut violations = Vec::new();
        let mut impossible_seen = 0usize;
        // The real Anthropic 200 fixture is the inertness context: adding an
        // impossible header to it must not change any production parse.
        let (real_rel, real_text) = envelopes
            .iter()
            .find(|(rel, _)| rel == "anthropic/unified-200-allowed.json")
            .expect("the real Anthropic capture fixture exists");
        let real = validate_envelope(real_rel, real_text).expect("real fixture valid");
        let real_now = real.gate.as_ref().expect("gate.now_ms").now_ms;
        let real_headers: Vec<&HeaderEntry> = real.headers.iter().collect();
        let real_base = observable_parse("anthropic", &header_map(&real_headers), real_now);
        for (rel, text) in &envelopes {
            let envelope = validate_envelope(rel, text).expect("schema-valid corpus");
            violations.extend(impossible_name_violations(rel, &envelope));
            if !rel.starts_with("impossible/") {
                continue;
            }
            impossible_seen += 1;
            for banned in &envelope.headers {
                let mut with_banned: Vec<&HeaderEntry> = real.headers.iter().collect();
                with_banned.push(banned);
                let augmented = observable_parse("anthropic", &header_map(&with_banned), real_now);
                assert_eq!(
                    augmented, real_base,
                    "{rel}: impossible header `{}` is NOT inert — a production parser \
                     reads it, so the trap literal has come back to life",
                    banned.name
                );
            }
        }
        assert!(violations.is_empty(), "{violations:?}");
        assert!(
            impossible_seen >= 2,
            "the permanent negative controls must stay in the corpus"
        );
    }

    #[test]
    fn every_provider_parser_has_a_production_caller() {
        for (symbol, sources) in parser_registration() {
            assert!(
                symbol_has_production_caller(symbol, &sources),
                "parser `{symbol}` has NO caller in the non-test region of its \
                 registered consuming sources — the §3.1 zero-src-call-sites tell"
            );
        }
    }

    #[test]
    fn every_non_header_fixture_is_consumed_by_a_named_test() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let consumers = [
            "src/quota.rs",
            "src/state.rs",
            "src/codex_resources.rs",
            "src/provider/kimi_usage.rs",
            "src/provider/zai_usage.rs",
            "src/provider/anthropic_usage.rs",
            "src/provider/fixture_corpus.rs",
            "src/proxy.rs",
            "tests/support/provider_fixtures.rs",
            "tests/proxy_anthropic_characterization.rs",
        ];
        let sources: Vec<String> = consumers
            .iter()
            .filter_map(|rel| std::fs::read_to_string(manifest.join(rel)).ok())
            .collect();
        for (rel, text) in corpus_envelopes() {
            let envelope = validate_envelope(&rel, &text).expect("schema-valid corpus");
            if envelope.kind == "headers" {
                continue; // the drop-control gate above is the headers consumer
            }
            let stem = Path::new(&rel)
                .file_name()
                .expect("fixture file name")
                .to_string_lossy()
                .into_owned();
            let sidecar = envelope
                .body_file
                .clone()
                .or(envelope.sse_file.clone())
                .expect("non-header fixture has a sidecar");
            assert!(
                sources
                    .iter()
                    .any(|s| s.contains(&stem) || s.contains(&sidecar)),
                "{rel}: no named test consumes this fixture (searched {consumers:?}) — \
                 an unconsumed capture proves nothing"
            );
        }
    }

    // ------------------------------------------------------------------
    // Named class semantics, driven from the corpus through the REAL parsers
    // ------------------------------------------------------------------

    fn parse_codex_fixture(rel: &str) -> (crate::state::RateLimitInfo, u64) {
        let text = load(rel);
        let envelope = validate_envelope(rel, &text).expect("schema-valid fixture");
        let now_ms = envelope.gate.as_ref().expect("gate.now_ms").now_ms;
        let all: Vec<&HeaderEntry> = envelope.headers.iter().collect();
        let info = ratelimit::parse_codex(&header_map(&all), now_ms).expect("codex fixture parses");
        (info, now_ms / 1_000)
    }

    #[test]
    fn corpus_signal_plus_saturation_benches_exactly_the_saturated_window() {
        let (info, now_secs) = parse_codex_fixture("codex/headers-signal-saturation.json");
        // 480 declared minutes slot LONG (DEF-528); the recognized signal plus
        // the saturated meter is the bench conjunction (DEF-527).
        assert_eq!(info.utilization_7d, Some(1.0));
        assert_eq!(info.status_7d.as_deref(), Some("exhausted"));
        assert_eq!(info.reset_7d, Some(1_755_010_000));
        assert_eq!(info.utilization_5h, None);
        assert_eq!(info.exhaustion_reset_at(now_secs), Some(1_755_010_000));
    }

    #[test]
    fn corpus_limited_but_unsaturated_never_benches() {
        let (info, now_secs) = parse_codex_fixture("codex/headers-limited-unsaturated.json");
        assert_eq!(info.utilization_5h, Some(0.6));
        assert_eq!(
            info.status_5h.as_deref(),
            Some("allowed"),
            "a limit signal without a saturated window must NOT bench — \
             enforcement falls to the real 429 cooldown"
        );
        assert_eq!(
            info.reset_5h,
            Some(1_755_014_400),
            "the reset is clamped to now + the declared 240-minute window"
        );
        assert_eq!(info.exhaustion_reset_at(now_secs), None);
    }

    #[test]
    fn corpus_weekly_primary_slots_long_and_meter_alone_never_benches() {
        let (info, now_secs) = parse_codex_fixture("codex/headers-weekly-primary.json");
        // The ChatGPT Pro shape: a weekly window in the PRIMARY position with
        // no secondary. Declared duration slots it long; the 100% meter alone
        // (no reached-type) is explicit not-limited and never benches.
        assert_eq!(info.utilization_7d, Some(1.0));
        assert_eq!(info.status_7d.as_deref(), Some("allowed"));
        assert_eq!(info.utilization_5h, None);
        assert_eq!(
            info.codex_limit_signal,
            Some(crate::state::CodexLimitSignal::ExplicitNotLimited)
        );
        assert_eq!(info.exhaustion_reset_at(now_secs), None);
    }

    #[test]
    fn corpus_far_future_reset_is_clamped_to_the_window_default() {
        let (info, _) = parse_codex_fixture("codex/headers-far-future-reset.json");
        assert_eq!(
            info.reset_5h,
            Some(1_755_018_000),
            "a now+55h reset with no declared window is clamped to now+5h (DEF-432 class)"
        );
    }

    // ------------------------------------------------------------------
    // DeepSeek body semantics (DS-2 evidence; shaped, pending operator ask
    // O-DS — docs/plans/deepseek-integration.md)
    // ------------------------------------------------------------------

    /// The vendored dsh durable-quota wording, insufficient branch of
    /// `isQuotaExceededError` (vendors/deepseek-harness
    /// packages/llm/llm/src/error.ts):
    /// `insufficient[\s_-]+(?:quota|balance|credits?)`, case-insensitive.
    /// Mirrored here (whitespace/`_`/`-` normalized) without a regex
    /// dependency; the production classifier is the proxy-owned
    /// `is_deepseek_quota_exhausted_body` registered above.
    fn carries_deepseek_durable_quota_wording(text: &str) -> bool {
        let normalized: String = text
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c == '_' || c == '-' || c.is_whitespace() {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        let collapsed = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
        [
            "insufficient quota",
            "insufficient balance",
            "insufficient credit",
        ]
        .iter()
        .any(|token| collapsed.contains(token))
    }

    #[test]
    fn corpus_deepseek_quota_body_carries_the_measured_durable_wording() {
        let body = load("deepseek/quota-insufficient-balance.body.json");
        let parsed: serde_json::Value =
            serde_json::from_str(&body).expect("WireError shape parses");
        let message = parsed["error"]["message"].as_str().expect("error.message");
        assert!(
            carries_deepseek_durable_quota_wording(message),
            "the QUOTA fixture must trip the vendored insufficient-balance branch \
             (isQuotaExceededError) — this body is the durable classifier's evidence; \
             a body that stops tripping it silently demotes QUOTA to transient"
        );
    }

    #[test]
    fn corpus_deepseek_auth_body_is_wire_error_shaped_and_never_quota_wording() {
        let body = load("deepseek/auth-401-invalid-key.body.json");
        let parsed: serde_json::Value =
            serde_json::from_str(&body).expect("WireError shape parses");
        assert_eq!(
            parsed["error"]["type"].as_str(),
            Some("authentication_error"),
            "the AUTH fixture keeps the typed WireError shape"
        );
        assert!(
            !carries_deepseek_durable_quota_wording(&body),
            "an AUTH body must never trip the durable QUOTA classifier — 401/403 \
             classification is status-driven (httpErrorCode), and quota wording \
             here would launder an auth failure into a durable bench"
        );
    }

    // ------------------------------------------------------------------
    // Permanent sabotage arms (in-memory; never a mutated file on disk)
    // ------------------------------------------------------------------

    fn load(rel: &str) -> String {
        std::fs::read_to_string(corpus_root().join(rel)).expect("fixture readable")
    }

    #[test]
    fn sabotage_renaming_a_real_header_to_the_trap_shape_turns_the_gate_red() {
        let sabotaged = load("anthropic/unified-200-allowed.json")
            .replace("-5h-utilization", "-unified-remaining");
        let envelope = validate_envelope("anthropic/unified-200-allowed.json", &sabotaged)
            .expect("the mutation keeps the envelope schema-valid");
        assert!(
            parsed_headers_are_load_bearing("anthropic/unified-200-allowed.json", &envelope)
                .is_err(),
            "an unread trap-shaped name tagged `parsed` must turn the drop-control red"
        );
        assert!(
            !impossible_name_violations("anthropic/unified-200-allowed.json", &envelope).is_empty(),
            "the banned-token scan must also flag the trap name outside impossible/"
        );
    }

    #[test]
    fn sabotage_deleting_the_provenance_block_turns_the_gate_red() {
        let sabotaged = load("kimi/usages-2026-07-29.json").replace("\"provenance\"", "\"zzz\"");
        assert!(
            validate_envelope("kimi/usages-2026-07-29.json", &sabotaged).is_err(),
            "an envelope without a provenance block must be rejected"
        );
    }

    #[test]
    fn sabotage_promoting_a_shaped_fixture_to_real_fidelity_turns_the_gate_red() {
        let rel = "deepseek/quota-insufficient-balance.json";
        let promoted = load(rel).replace("\"shaped\"", "\"real-values\"");
        assert!(
            validate_envelope(rel, &promoted).is_err(),
            "a shaped fixture promoted to real fidelity without a captured_at \
             receipt must be rejected — shaped bodies are never silently promoted"
        );
        let unflagged = load(rel).replace(
            "\"needs_operator_capture\": true",
            "\"needs_operator_capture\": false",
        );
        assert!(
            validate_envelope(rel, &unflagged).is_err(),
            "a shaped fixture that stops asking for an operator capture must be \
             rejected — the O-DS ask is part of the fixture's provenance"
        );
    }

    /// SEC-01 (E1): the reconstructed raw-evidence envelopes are schema-valid
    /// stand-ins that self-declare their derivation and keep asking for an
    /// operator capture; their parsed headers are load-bearing (through the
    /// raw sample as well as the record).
    #[test]
    fn sec01_reconstructed_envelopes_declare_derivation_and_operator_capture() {
        for rel in [
            "codex/reconstructed-fractional-overfull-headers.json",
            "codex/reconstructed-1440-minute-window-headers.json",
            "kimi/reconstructed-overfull-nonstandard-limit.json",
        ] {
            let text = load(rel);
            let envelope = validate_envelope(rel, &text).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(envelope.provenance.fidelity, "reconstructed", "{rel}");
            assert!(
                envelope
                    .provenance
                    .derivation
                    .as_deref()
                    .is_some_and(|derivation| !derivation.trim().is_empty()),
                "{rel}: a reconstruction names its in-repo derivation"
            );
            assert_eq!(
                envelope.provenance.needs_operator_capture,
                Some(true),
                "{rel}"
            );
            assert!(!envelope.impossible, "{rel}");
            if envelope.kind == "headers" {
                parsed_headers_are_load_bearing(rel, &envelope)
                    .unwrap_or_else(|e| panic!("drop-control gate red: {e}"));
            }
            // In-memory sabotage: withdrawing the operator ask is refused.
            let unflagged = text.replace(
                "\"needs_operator_capture\": true",
                "\"needs_operator_capture\": false",
            );
            assert_ne!(unflagged, text, "{rel}: sabotage premise");
            assert!(validate_envelope(rel, &unflagged).is_err(), "{rel}");
        }
    }

    /// Plan D11/D12: every Z.ai fixture is a declared stand-in (shaped or
    /// reconstructed, operator capture outstanding) whose derivation cites
    /// the Z.ai API-code reference or the ZCode source it was shaped to.
    #[test]
    fn zai_envelopes_are_declared_stand_ins_citing_their_contract() {
        let mut seen = 0usize;
        for (rel, text) in corpus_envelopes() {
            if !rel.starts_with("zai/") {
                continue;
            }
            seen += 1;
            let envelope = validate_envelope(&rel, &text).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(envelope.provenance.provider, "zai", "{rel}");
            assert!(
                matches!(
                    envelope.provenance.fidelity.as_str(),
                    "shaped" | "reconstructed"
                ),
                "{rel}: no real Z.ai bytes exist in-repo"
            );
            assert_eq!(
                envelope.provenance.needs_operator_capture,
                Some(true),
                "{rel}"
            );
            let derivation = envelope.provenance.derivation.as_deref().unwrap_or("");
            assert!(
                derivation.contains("docs.z.ai/api-reference/api-code")
                    || derivation.contains("ZCode"),
                "{rel}: the derivation names its source contract"
            );
        }
        assert!(seen >= 7, "the Z.ai corpus is present ({seen})");
    }

    #[test]
    fn sabotage_removing_a_production_caller_turns_the_registration_red() {
        let proxy = include_str!("../proxy.rs");
        let severed =
            non_test_region(proxy).replace(".parse_rate_limits(", ".parse_rate_limits_gone(");
        assert!(
            has_call(non_test_region(proxy), ".parse_rate_limits("),
            "sabotage premise: the caller exists today"
        );
        assert!(
            !has_call(&severed, ".parse_rate_limits("),
            "severing every production call site must make the registration check false"
        );
    }
}
