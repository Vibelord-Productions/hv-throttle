//! VIBE-3861, Throttle's seam of the 1.0 emulator: the answers a pool port
//! serves when Throttle itself refuses a request, recorded from the real code.
//!
//! Every `ProxyError` a pool port can answer with (the token refusal,
//! `Unauthorized`, among them), each Codex local refusal kind and each
//! compatibility error that leaves its module, is rendered through
//! `ProxyError::into_response`, the function the serve path calls. The
//! status, every header and the body form one fixture document, and the
//! index lists them. A fixture that differs from what the code serves fails
//! by name. `HV_BLESS_SERVED_ANSWERS=1` writes the corpus anew; run it only in
//! a managed job and commit its output unchanged.
// Wrapped in one `#[cfg(test)] mod` block so the growth rule (BEY-7861)
// counts none of it, as request_facts_parity_tests.rs does.
#[cfg(test)]
mod corpus {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use axum::response::IntoResponse;
    use serde_json::{json, Value};

    use super::super::ProxyError;
    use crate::anthropic_refusal::Diagnostic;
    use crate::anthropic_wire_profile::ProfileError;
    use crate::refusal_taxonomy::{CodexLocalRefusal, CodexRefusalKind, Local429Reason};

    const ROOT: &str = "tests/fixtures/emulator/served-answers";
    const ROOT_REPO: &str = "crates/throttle/tests/fixtures/emulator/served-answers";
    const INDEX_SCHEMA: &str = "hypervibe.throttle-served-answers/1";
    const DOCUMENT_SCHEMA: &str = "hypervibe.throttle-served-answer/1";
    const BLESS: &str = "HV_BLESS_SERVED_ANSWERS";
    const BODY_LIMIT: usize = 64 * 1024;
    /// A fixed reset time for the usage-limit case, so the corpus is
    /// byte-stable (2026-11-18T11:06:40Z).
    const RESETS_AT: u64 = 1_795_000_000;

    /// One refusal the corpus records: its fixture id, the wire family its
    /// body is written in, and the error the serve path answers with.
    struct Case {
        id: &'static str,
        wire: &'static str,
        error: ProxyError,
    }

    /// The `ProxyError` variant a case renders. The match has no wildcard: a
    /// new variant does not compile until it is named here, and the coverage
    /// test then asks a fixture for it.
    fn variant(error: &ProxyError) -> &'static str {
        match error {
            ProxyError::BodyRead => "body_read",
            ProxyError::Upstream => "upstream",
            ProxyError::UpstreamTimeout => "upstream_timeout",
            ProxyError::UpstreamTransport => "upstream_transport",
            ProxyError::InvalidClock => "invalid_clock",
            ProxyError::AllAccountsUnavailable(_) => "all_accounts_unavailable",
            ProxyError::AllAccountsUnavailableWithProvider(_, _) => {
                "all_accounts_unavailable_with_provider"
            }
            ProxyError::PoolAccessBlocked => "pool_access_blocked",
            ProxyError::CodexUnavailable(_) => "codex_unavailable",
            ProxyError::Unauthorized => "unauthorized",
            ProxyError::RateLimited => "rate_limited",
            ProxyError::Compatibility(_) => "compatibility",
        }
    }

    const VARIANTS: [&str; 12] = [
        "body_read",
        "upstream",
        "upstream_timeout",
        "upstream_transport",
        "invalid_clock",
        "all_accounts_unavailable",
        "all_accounts_unavailable_with_provider",
        "pool_access_blocked",
        "codex_unavailable",
        "unauthorized",
        "rate_limited",
        "compatibility",
    ];

    /// The Codex refusal for each kind, with no wildcard (a new kind does not
    /// compile until it has a case).
    fn codex_case(kind: CodexRefusalKind) -> (&'static str, CodexLocalRefusal) {
        let refusal = |reason, retry_after_secs, resets_at_secs| CodexLocalRefusal {
            kind,
            reason: Some(reason),
            retry_after_secs,
            resets_at_secs,
        };
        match kind {
            CodexRefusalKind::UsageLimitReached => (
                "codex-usage-limit-reached",
                refusal(
                    Local429Reason::ProviderExhausted,
                    Some(3_600),
                    Some(RESETS_AT),
                ),
            ),
            CodexRefusalKind::CapacityWait => (
                "codex-capacity-wait",
                refusal(Local429Reason::AllCooling, Some(30), None),
            ),
            CodexRefusalKind::LocalDeadline => (
                "codex-local-deadline",
                refusal(Local429Reason::AttemptBudget, None, None),
            ),
            CodexRefusalKind::CapacityUnknown => (
                "codex-capacity-unknown",
                refusal(Local429Reason::ProviderExhausted, Some(30), None),
            ),
            CodexRefusalKind::PaidLanePolicy => (
                "codex-paid-lane-policy",
                refusal(Local429Reason::OverflowUnpriced, Some(30), None),
            ),
            CodexRefusalKind::ModelNotFound => (
                "codex-model-not-found",
                CodexLocalRefusal::model_not_found(Local429Reason::ModelEntitlement),
            ),
        }
    }

    const CODEX_KINDS: [CodexRefusalKind; 6] = [
        CodexRefusalKind::UsageLimitReached,
        CodexRefusalKind::CapacityWait,
        CodexRefusalKind::LocalDeadline,
        CodexRefusalKind::CapacityUnknown,
        CodexRefusalKind::PaidLanePolicy,
        CodexRefusalKind::ModelNotFound,
    ];

    /// The compatibility refusal for each error, with no wildcard.
    /// `DuplicateKey` never leaves its module as a refusal, so it has none.
    fn compatibility_case(error: ProfileError) -> Option<&'static str> {
        match error {
            ProfileError::InvalidRequest => Some("compatibility-invalid-request"),
            ProfileError::DuplicateKey => None,
            ProfileError::UnsupportedTools => Some("compatibility-unsupported-tools"),
            ProfileError::Limit => Some("compatibility-limit"),
            ProfileError::InvalidResponse => Some("compatibility-invalid-response"),
            ProfileError::UnofferedTool => Some("compatibility-unoffered-tool"),
            ProfileError::WorkUnavailable => Some("compatibility-work-unavailable"),
        }
    }

    const PROFILE_ERRORS: [ProfileError; 7] = [
        ProfileError::InvalidRequest,
        ProfileError::DuplicateKey,
        ProfileError::UnsupportedTools,
        ProfileError::Limit,
        ProfileError::InvalidResponse,
        ProfileError::UnofferedTool,
        ProfileError::WorkUnavailable,
    ];

    fn cases() -> Vec<Case> {
        let anthropic = |id, error| Case {
            id,
            wire: "anthropic",
            error,
        };
        let mut cases = vec![
            anthropic("unauthorized", ProxyError::Unauthorized),
            anthropic("body-read", ProxyError::BodyRead),
            anthropic("upstream", ProxyError::Upstream),
            anthropic("upstream-timeout", ProxyError::UpstreamTimeout),
            anthropic("upstream-transport", ProxyError::UpstreamTransport),
            anthropic("invalid-clock", ProxyError::InvalidClock),
            anthropic(
                "pool-unavailable-with-retry-after",
                ProxyError::AllAccountsUnavailable(Some(30)),
            ),
            anthropic(
                "pool-unavailable-classifier-fast-fail",
                ProxyError::AllAccountsUnavailable(None),
            ),
            anthropic(
                "pool-unavailable-with-provider-diagnostic",
                ProxyError::AllAccountsUnavailableWithProvider(
                    Some(30),
                    Diagnostic::for_tests(
                        "rate_limit_error",
                        "Number of request tokens has exceeded your per-minute rate limit",
                    ),
                ),
            ),
            anthropic("pool-access-blocked", ProxyError::PoolAccessBlocked),
            anthropic("rate-limited", ProxyError::RateLimited),
        ];
        for error in PROFILE_ERRORS {
            if let Some(id) = compatibility_case(error) {
                cases.push(anthropic(id, ProxyError::Compatibility(error)));
            }
        }
        for kind in CODEX_KINDS {
            let (id, refusal) = codex_case(kind);
            cases.push(Case {
                id,
                wire: "openai",
                error: ProxyError::CodexUnavailable(refusal),
            });
        }
        cases.push(Case {
            id: "codex-capacity-wait-local",
            wire: "openai",
            error: ProxyError::CodexUnavailable(CodexLocalRefusal::local_wait(5)),
        });
        cases
    }

    /// One recorded answer, as the serve path sends it.
    struct Recorded {
        id: &'static str,
        wire: &'static str,
        variant: &'static str,
        status: u16,
        should_retry: Option<bool>,
        document: String,
    }

    async fn record(case: Case) -> Recorded {
        let variant = variant(&case.error);
        let response = case.error.into_response();
        let status = response.status().as_u16();
        let mut headers = BTreeMap::new();
        for (name, value) in response.headers() {
            let value = value
                .to_str()
                .unwrap_or_else(|_| panic!("{}: header {name} is not text", case.id));
            assert!(
                headers
                    .insert(name.as_str().to_owned(), value.to_owned())
                    .is_none(),
                "{}: header {name} is sent twice",
                case.id
            );
        }
        let should_retry = headers
            .get("x-should-retry")
            .map(|value| match value.as_str() {
                "true" => true,
                "false" => false,
                other => panic!("{}: x-should-retry is {other:?}", case.id),
            });
        let bytes = axum::body::to_bytes(response.into_body(), BODY_LIMIT)
            .await
            .unwrap_or_else(|error| panic!("{}: the body did not read: {error}", case.id));
        let body: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|error| panic!("{}: the body is not JSON: {error}", case.id));
        assert_eq!(
            serde_json::to_vec(&body).expect("the body re-encodes"),
            bytes.to_vec(),
            "{}: the recorded body is not the served bytes",
            case.id
        );
        let document = json!({
            "schema": DOCUMENT_SCHEMA,
            "id": case.id,
            "wire": case.wire,
            "refusal": variant,
            "status": status,
            "headers": headers,
            "body": body,
        });
        Recorded {
            id: case.id,
            wire: case.wire,
            variant,
            status,
            should_retry,
            document: pretty(&document),
        }
    }

    fn pretty(value: &Value) -> String {
        let mut text = serde_json::to_string_pretty(value).expect("a fixture encodes");
        text.push('\n');
        text
    }

    fn index(recorded: &[Recorded]) -> String {
        let fixtures: Vec<Value> = recorded
            .iter()
            .map(|answer| {
                json!({
                    "id": answer.id,
                    "path": format!("{}.json", answer.id),
                    "wire": answer.wire,
                    "refusal": answer.variant,
                    "status": answer.status,
                    "should_retry": answer.should_retry,
                })
            })
            .collect();
        pretty(&json!({
            "schema": INDEX_SCHEMA,
            "root": ROOT_REPO,
            "note": "Recorded from crates/throttle/src/proxy.rs ProxyError::into_response by proxy::served_answer_fixtures; HV_BLESS_SERVED_ANSWERS=1 in a managed job writes them anew. Each document is the status, every header and the body a pool port serves when Throttle itself refuses the request; unauthorized is the token refusal. Not in this corpus (named owner gaps for later members): the Lanes ingress, lane and dispatch refusals (render_ingress_refusal, render_lanes_refusal, render_dispatch_refusal), the reserved-capacity and override control answers, and hv-inferenced's Unix-socket native route.",
            "fixtures": fixtures,
        }))
    }

    async fn record_all() -> Vec<Recorded> {
        let mut recorded = Vec::new();
        for case in cases() {
            recorded.push(record(case).await);
        }
        recorded
    }

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(ROOT)
    }

    fn read(path: &Path) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    /// The corpus as the code serves it equals the corpus on disk, file by
    /// file, and no other file sits in its folder.
    #[tokio::test]
    async fn every_served_refusal_is_the_recorded_emulator_fixture() {
        let recorded = record_all().await;
        let root = root();
        if std::env::var_os(BLESS).is_some() {
            std::fs::create_dir_all(&root).expect("the fixture folder");
            for answer in &recorded {
                std::fs::write(root.join(format!("{}.json", answer.id)), &answer.document)
                    .expect("a fixture writes");
            }
            std::fs::write(root.join("index.json"), index(&recorded)).expect("the index writes");
            writeln!(
                std::io::stdout().lock(),
                "BLESSED {} served answers and their index",
                recorded.len()
            )
            .unwrap();
            return;
        }
        let stored_index = read(&root.join("index.json"));
        assert!(
            stored_index.is_some(),
            "OBSERVED no served-answer index at {ROOT_REPO}/index.json; EXPECTED the recorded answers of every refusal a pool port serves"
        );
        assert_eq!(
            stored_index.unwrap_or_default(),
            index(&recorded),
            "OBSERVED the stored index differs from the refusals the code serves; EXPECTED them equal"
        );
        let mut expected = BTreeSet::from(["index.json".to_owned()]);
        for answer in &recorded {
            let name = format!("{}.json", answer.id);
            let stored = read(&root.join(&name));
            assert_eq!(
                stored.as_deref(),
                Some(answer.document.as_str()),
                "OBSERVED {ROOT_REPO}/{name} differs from what the code serves; EXPECTED the served status, headers and body"
            );
            expected.insert(name);
        }
        let present: BTreeSet<String> = std::fs::read_dir(&root)
            .expect("the fixture folder lists")
            .map(|entry| {
                entry
                    .expect("a fixture entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(
            present, expected,
            "OBSERVED files in {ROOT_REPO} that no served refusal writes, or a missing one"
        );
    }

    /// Every `ProxyError` variant has at least one fixture, and the token
    /// refusal answers 401 with `x-should-retry: false`.
    #[tokio::test]
    async fn every_refusal_variant_has_a_fixture_and_the_token_refusal_is_terminal() {
        let recorded = record_all().await;
        let covered: BTreeSet<&str> = recorded.iter().map(|answer| answer.variant).collect();
        let all: BTreeSet<&str> = VARIANTS.into_iter().collect();
        assert_eq!(
            covered, all,
            "OBSERVED a ProxyError variant with no served-answer fixture"
        );
        let ids: BTreeSet<&str> = recorded.iter().map(|answer| answer.id).collect();
        assert_eq!(ids.len(), recorded.len(), "two fixtures share an id");
        let token = recorded
            .iter()
            .find(|answer| answer.id == "unauthorized")
            .expect("the token refusal is recorded");
        assert_eq!(token.status, 401);
        assert_eq!(token.should_retry, Some(false));
    }
}
