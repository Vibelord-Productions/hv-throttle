//! QI-02 — managed run (Lanes 2.0 TI §5 INT-04, §11; plan lane D4,
//! BEY-6988).
//!
//! An omitted or forged carrier, a stale owner epoch / native generation /
//! policy revision, a revoked grant or cancelled run, an expired horizon and
//! wrong child lineage each cause NO upstream dispatch — counted at the
//! recording upstream, which exists before the app. Every refusal arm sits
//! beside a positive control that dispatches through the same fixture, so a
//! zero is never vacuous. The pause arm proves the binding is re-judged
//! immediately before EVERY handoff (a retry after a pause never dispatches)
//! while an already-started stream finishes and leaves its evidence.
//!
//! Every listener authenticates (`server.remote_key`), so the credential a
//! decision keys on is the one the listener ACCEPTED; the Claude pool, the
//! `/v1/chat/completions` self-loopback and the external compatibility
//! endpoint are proven beside the Codex pool.
//!
//! Sabotage legs (run in the managed job, each must turn this file red):
//! * fall back to unbound — managed-credential admission returns `Ok(None)`;
//! * x-api-key-first digest — the credential reference is re-parsed from the
//!   headers (`x-api-key` first) instead of taken from what the listener
//!   accepted;
//! * let a child inherit the full grant — `check_within_parent` is skipped;
//! * check only at the prologue — the serve loops' `lanes_attempt_gate` calls
//!   are removed (the Codex call and each Anthropic call separately).

mod lanes2_d4_support;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use lanes2_d4_support::*;
use throttle::execution_grant::{LanesSpendPosture, ATTEMPT_CARRIER_HEADER, LANES_BINDING_HEADER};

fn included(models: &[&str]) -> throttle::execution_grant::LanesGrantClaims {
    root_claims(LanesSpendPosture::IncludedOnly, models)
}

async fn one_subscription_app(
    recorder: &Recorder,
    authority: &Arc<throttle::execution_grant::LanesBindingAuthority>,
) -> App {
    let mut config = codex_config(
        vec![subscription("codex/one", SUB_ONE, &recorder.url())],
        None,
    );
    manage(&mut config, CLIENT_TOKEN);
    App::serve(config, shared(authority)).await
}

#[tokio::test]
async fn a_valid_binding_dispatches_once_and_its_carrier_never_reaches_upstream() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;
    let token = sign(&included(&[SUB_MODEL]));

    let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await;
    assert_eq!(response.status().as_u16(), 200);
    let body = response.text().await.unwrap();
    assert!(body.contains("response.completed"), "{body}");
    assert_eq!(recorder.hits(), 1);
    let seen = recorder.seen();
    assert!(
        seen[0]
            .header_names
            .iter()
            .all(|name| !name.starts_with("x-throttle-")),
        "an x-throttle-* header reached upstream: {:?}",
        seen[0].header_names
    );
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some(format!("Bearer {SUB_ONE}").as_str()),
        "the account credential, never the client's, reaches upstream"
    );
}

#[tokio::test]
async fn a_rejected_header_cannot_hide_the_authenticated_managed_credential() {
    // Unlike the local-open fixtures, this exercises the real remote-key
    // and install-derived-token authentication decisions (BEY-7003).
    for accepted in [CLIENT_TOKEN, tokens().for_pool("codex").unwrap()] {
        let recorder = Recorder::bind(always_ok()).await;
        let authority = authority();
        let mut config = codex_config(
            vec![subscription("codex/one", SUB_ONE, &recorder.url())],
            None,
        );
        config.server.remote_key = Some(CLIENT_TOKEN.to_owned());
        manage(&mut config, accepted);
        let app = App::serve(config, shared(&authority)).await;
        let request = || {
            reqwest::Client::new()
                .post(format!("{}{CODEX_PATH}", app.url))
                .bearer_auth(accepted)
                .header("x-api-key", "rejected-secondary-header")
                .json(&serde_json::json!({"model": SUB_MODEL, "stream": true, "input": "hi"}))
        };

        let (status, code, doc) = refusal(request().send().await.unwrap()).await;
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("authority_forbidden")),
            "{doc}"
        );
        assert_eq!(
            recorder.hits(),
            0,
            "a rejected header cannot make the accepted credential unbound"
        );

        // The very same headers with a grant for the accepted credential
        // dispatch: secondary headers cannot cause false grant mismatches.
        let mut claims = included(&[SUB_MODEL]);
        claims.credential_ref =
            throttle::execution_grant::lanes_credential_ref(accepted.as_bytes());
        let response = request()
            .header(LANES_BINDING_HEADER, sign(&claims))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let _ = response.bytes().await.unwrap();
        assert_eq!(recorder.hits(), 1);
    }
}

#[tokio::test]
async fn compatibility_hops_authenticate_the_caller_before_substituting_credentials() {
    use axum::response::IntoResponse;

    for self_loopback in [false, true] {
        let script: Script = Arc::new(|_| {
            axum::Json(serde_json::json!({
                "id": "msg-fixture", "type": "message", "role": "assistant",
                "model": "claude-fable-5", "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1}
            }))
            .into_response()
        });
        let recorder = Recorder::bind(script).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Both paths translate to Anthropic Messages. A ChatGPT account
        // would also fetch its sentinel before dispatch and needs ChatGPT
        // SSE, not the Codex Responses fixture (BEY-7003).
        let mut account = subscription("claude/one", SUB_ONE, &recorder.url());
        account.provider = throttle::provider::Provider::Anthropic;
        account.plan_type = "pro".to_owned();
        let mut config = codex_config(vec![account], None);
        config.server.port = addr.port();
        config.server.remote_key = Some(CLIENT_TOKEN.to_owned());
        manage(&mut config, CLIENT_TOKEN);
        let upstream = if self_loopback {
            format!("http://{addr}")
        } else {
            recorder.url()
        };
        let (router, _, _) = throttle::proxy::create_app_with_state_and_tokens(
            config,
            throttle::state::StateStore::new_empty(),
            Some(upstream),
            tokens(),
        )
        .unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let request = |token: &str| {
            reqwest::Client::new()
                .post(format!("http://{addr}/v1/chat/completions"))
                .bearer_auth(token)
                .header("x-api-key", "rejected-secondary-header")
                .json(
                    &serde_json::json!({"model": "claude-fable-5", "stream": false,
                    "messages": [{"role": "user", "content": "hi"}]}),
                )
        };
        assert_eq!(
            request("not-authorized")
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
        let (status, code, doc) = refusal(request(CLIENT_TOKEN).send().await.unwrap()).await;
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("authority_forbidden")),
            "{doc}"
        );
        assert_eq!(recorder.hits(), 0);

        // A different accepted, unbound credential keeps the compatibility
        // path working, including across the inner remote-key substitution.
        let response = request(tokens().for_pool("claude").unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["choices"][0]["message"]["content"], "ok");
        assert_eq!(recorder.hits(), 1, "{:?}", recorder.seen());
        assert_eq!(recorder.seen()[0].path, "/v1/messages");
        task.abort();
    }
}

#[tokio::test]
async fn a_managed_credential_without_its_binding_never_dispatches() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;

    // The managed credential omits its binding: refused before the body is
    // read, never served as unbound traffic.
    let (status, code, doc) = refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), None).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    assert_eq!(doc["code"], "authority_forbidden");
    assert!(
        doc["detail"]
            .as_str()
            .unwrap_or("")
            .contains("managed Lanes runs"),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0, "{:?}", recorder.seen());

    // Positive control: a credential NOT declared managed keeps the existing
    // absent-carrier path exactly as before.
    let response = app.codex(SUB_MODEL, Some(other_token()), None).await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);
}

#[tokio::test]
async fn managed_by_default_refuses_every_credential_not_explicitly_unbound() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let mut config = codex_config(
        vec![subscription("codex/one", SUB_ONE, &recorder.url())],
        None,
    );
    config.server.lanes_binding.default_mode = throttle::config::LanesCredentialMode::Managed;
    config.server.lanes_binding.unbound_credentials.insert(
        throttle::execution_grant::lanes_credential_ref(other_token().as_bytes()),
    );
    config
        .server
        .lanes_binding
        .validate_for_listener(true)
        .unwrap();
    let app = App::serve(config, shared(&authority)).await;

    // The managed credential without its binding: refused by admission.
    let (status, code, doc) = refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), None).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    // No credential, or one the listener does not accept: never
    // authenticated, so never served (and never a credential reference).
    for token in [None, Some("some-unlisted-client")] {
        let (status, _, doc) = refusal(app.codex(SUB_MODEL, token, None).await).await;
        assert_eq!(status, 401, "{token:?} {doc}");
    }
    assert_eq!(recorder.hits(), 0);
    let response = app.codex(SUB_MODEL, Some(other_token()), None).await;
    assert_eq!(
        response.status().as_u16(),
        200,
        "an explicitly unbound credential is served"
    );
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);
}

#[tokio::test]
async fn an_omitted_forged_or_foreign_carrier_never_dispatches() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;
    let claims = included(&[SUB_MODEL]);
    let valid = sign(&claims);

    // Garbage, a token signed by another key, a valid token presented with a
    // different client credential, and a tampered payload.
    let foreign = foreign_signer()
        .sign(&{
            let mut foreign = claims.clone();
            foreign.issuer = foreign_signer().key_id().to_owned();
            foreign
        })
        .unwrap();
    let (payload, signature) = valid.split_once('.').unwrap();
    let mut tampered_payload = payload.to_owned();
    tampered_payload.pop();
    tampered_payload.push(if payload.ends_with('A') { 'B' } else { 'A' });
    let tampered = format!("{tampered_payload}.{signature}");
    for (carrier, presented) in [
        ("not-a-grant", CLIENT_TOKEN),
        ("abc.def", CLIENT_TOKEN),
        (foreign.as_str(), CLIENT_TOKEN),
        (tampered.as_str(), CLIENT_TOKEN),
        (valid.as_str(), other_token()),
    ] {
        let (status, code, doc) =
            refusal(app.codex(SUB_MODEL, Some(presented), Some(carrier)).await).await;
        assert_eq!(status, 403, "{carrier:.24}: {doc}");
        assert_eq!(code.as_deref(), Some("authority_forbidden"), "{doc}");
    }

    // One authority per request: a Lanes binding plus an attempt carrier.
    let response = reqwest::Client::new()
        .post(format!("{}{CODEX_PATH}", app.url))
        .header("authorization", format!("Bearer {CLIENT_TOKEN}"))
        .header(LANES_BINDING_HEADER, valid.as_str())
        .header(ATTEMPT_CARRIER_HEADER, "grant-payload.grant-signature")
        .json(&serde_json::json!({"model": SUB_MODEL, "stream": true, "input": "hi"}))
        .send()
        .await
        .unwrap();
    let (status, code, _) = refusal(response).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden"))
    );
    assert_eq!(recorder.hits(), 0, "{:?}", recorder.seen());

    // Positive control on the same app.
    let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&valid)).await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);
}

#[tokio::test]
async fn a_route_or_model_outside_the_binding_never_dispatches() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;
    let token = sign(&included(&[SUB_MODEL]));

    let (status, code, doc) = refusal(
        app.codex("gpt-other", Some(CLIENT_TOKEN), Some(&token))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    let (status, code, doc) = refusal(
        app.post(
            "/backend-api/codex/responses/compact",
            serde_json::json!({"model": SUB_MODEL, "input": "hi"}),
            Some(CLIENT_TOKEN),
            Some(&token),
        )
        .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0);
}

#[tokio::test]
async fn a_stale_owner_epoch_native_generation_or_policy_revision_never_dispatches() {
    let recorder = Recorder::bind(always_ok()).await;
    let token = sign(&included(&[SUB_MODEL]));
    type Fence = fn(&throttle::execution_grant::LanesBindingAuthority);
    let fences: [(&str, Fence); 3] = [
        ("owner epoch", |authority| {
            authority.fence_owner_epoch(WORKSPACE, OWNER_EPOCH + 1)
        }),
        ("native generation", |authority| {
            authority.fence_native_generation(WORKSPACE, LANE, NATIVE_GENERATION + 1)
        }),
        ("policy revision", |authority| {
            authority.fence_policy_revision(WORKSPACE, PROJECT, RUN, POLICY_REVISION + 1)
        }),
    ];
    for (label, fence) in fences {
        let authority = authority();
        let app = one_subscription_app(&recorder, &authority).await;
        // A fence at or below the grant's own value changes nothing.
        authority.fence_owner_epoch(WORKSPACE, OWNER_EPOCH);
        authority.fence_native_generation(WORKSPACE, LANE, NATIVE_GENERATION);
        authority.fence_policy_revision(WORKSPACE, PROJECT, RUN, POLICY_REVISION);
        let before = recorder.hits();
        let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await;
        assert_eq!(response.status().as_u16(), 200, "{label}: control");
        let _ = response.bytes().await;
        assert_eq!(recorder.hits(), before + 1);

        fence(&authority);
        let (status, code, doc) =
            refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await).await;
        assert_eq!(
            (status, code.as_deref()),
            (409, Some("stale_epoch")),
            "{label}: {doc}"
        );
        assert_eq!(
            recorder.hits(),
            before + 1,
            "{label}: no dispatch after the fence"
        );
    }
}

#[tokio::test]
async fn a_revoked_grant_or_cancelled_run_never_dispatches() {
    let recorder = Recorder::bind(always_ok()).await;
    let token = sign(&included(&[SUB_MODEL]));

    let revoking = authority();
    let app = one_subscription_app(&recorder, &revoking).await;
    revoking.revoke(OTHER_GRANT);
    let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await;
    assert_eq!(
        response.status().as_u16(),
        200,
        "an unrelated revocation changes nothing"
    );
    let _ = response.bytes().await;
    revoking.revoke(ROOT_GRANT);
    let (status, code, doc) =
        refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("grant_revoked")),
        "{doc}"
    );

    let cancelling = authority();
    let app = one_subscription_app(&recorder, &cancelling).await;
    cancelling.cancel_run(WORKSPACE, PROJECT, RUN);
    cancelling.resume_run(WORKSPACE, PROJECT, RUN);
    let (status, code, doc) =
        refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("grant_revoked")),
        "a cancelled run stays cancelled after a resume: {doc}"
    );
    assert_eq!(recorder.hits(), 1);
}

#[tokio::test]
async fn an_expired_grant_or_policy_horizon_never_dispatches() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;
    let now = now();

    let mut horizon = included(&[SUB_MODEL]);
    horizon.policy_horizon = now - 1;
    let mut expired = included(&[SUB_MODEL]);
    expired.issued_at = now - 1_000;
    expired.not_before = now - 1_000;
    expired.expires_at = now - 100;
    expired.policy_horizon = now - 100;
    for (label, claims) in [("horizon", horizon), ("expiry", expired)] {
        let (status, code, doc) = refusal(
            app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&sign(&claims)))
                .await,
        )
        .await;
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("grant_expired")),
            "{label}: {doc}"
        );
    }
    assert_eq!(recorder.hits(), 0);
}

#[tokio::test]
async fn a_child_with_wrong_absent_or_widened_lineage_never_dispatches() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;
    let parent = included(&[SUB_MODEL]);
    let parent_token = sign(&parent);
    let child = child_claims(&parent, &parent_token, CHILD_GRANT);

    // Positive control: a child within its parent dispatches.
    let response = app
        .codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&sign(&child)))
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);

    let mut wrong_chain = child.clone();
    wrong_chain.lineage = vec![OTHER_GRANT.to_owned()];
    let mut widened_spend = child.clone();
    widened_spend.spend = LanesSpendPosture::PaidPermitted;
    let mut widened_models = child.clone();
    widened_models.allowed_models.insert("gpt-other".to_owned());
    let mut widened_routes = child.clone();
    widened_routes
        .allowed_routes
        .insert("/backend-api/codex/memories/trace_summarize".to_owned());
    let mut outlives = child.clone();
    outlives.policy_horizon = parent.policy_horizon + 60;
    let mut other_run = child.clone();
    other_run.run_id = "run-d4-other".to_owned();
    let mut foreign_parent = child.clone();
    foreign_parent.parent = Some(sign(&{
        let mut other = parent.clone();
        other.grant_id = OTHER_GRANT.to_owned();
        other
    }));
    // INT-04/INT-06: a child inherits its parent's spend and concurrency
    // authority exactly — dropping either reference is not a narrowing (the
    // aggregate ceiling and the concurrency owner count the child against
    // them), and naming one the parent does not hold is a widening.
    let mut accountable = parent.clone();
    accountable.grant_id = OTHER_GRANT.to_owned();
    accountable.spend_authority_ref = Some("ceiling-project-d4".to_owned());
    accountable.concurrency_authority_ref = Some("concurrency-project-d4".to_owned());
    let accountable_token = sign(&accountable);
    let inheriting = child_claims(&accountable, &accountable_token, CHILD_GRANT);
    let response = app
        .codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&sign(&inheriting)))
        .await;
    assert_eq!(
        response.status().as_u16(),
        200,
        "control: a child holding exactly its parent's authorities dispatches"
    );
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 2);
    let mut drops_spend = inheriting.clone();
    drops_spend.spend_authority_ref = None;
    let mut drops_concurrency = inheriting.clone();
    drops_concurrency.concurrency_authority_ref = None;
    let mut names_other_spend = inheriting.clone();
    names_other_spend.spend_authority_ref = Some("ceiling-elsewhere".to_owned());
    let mut names_unheld = child.clone();
    names_unheld.spend_authority_ref = Some("ceiling-project-d4".to_owned());
    for (label, claims) in [
        ("wrong chain", wrong_chain),
        ("widened spend", widened_spend),
        ("widened models", widened_models),
        ("widened routes", widened_routes),
        ("outlives parent", outlives),
        ("other run", other_run),
        ("foreign parent", foreign_parent),
        ("drops the spend authority", drops_spend),
        ("drops the concurrency authority", drops_concurrency),
        ("names another spend authority", names_other_spend),
        ("names an authority the parent lacks", names_unheld),
    ] {
        let (status, code, doc) = refusal(
            app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&sign(&claims)))
                .await,
        )
        .await;
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("authority_forbidden")),
            "{label}: {doc}"
        );
    }

    // A parent's revocation fences its children.
    authority.revoke(ROOT_GRANT);
    let (status, code, doc) = refusal(
        app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&sign(&child)))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("grant_revoked")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 2, "{:?}", recorder.seen());
}

#[tokio::test]
async fn a_lineage_claim_without_its_parent_carrier_cannot_be_signed_or_admitted() {
    let parent = included(&[SUB_MODEL]);
    let mut orphan = child_claims(&parent, "unused.unused", CHILD_GRANT);
    orphan.parent = None;
    assert!(
        signer().sign(&orphan).is_err(),
        "a child without its parent carrier is malformed at issuance"
    );
}

#[tokio::test]
async fn no_composed_authority_refuses_a_carrier_503_and_dispatches_nothing() {
    let recorder = Recorder::bind(always_ok()).await;
    let config = codex_config(
        vec![subscription("codex/one", SUB_ONE, &recorder.url())],
        None,
    );
    let app = App::serve(config, None).await;
    let token = sign(&included(&[SUB_MODEL]));
    let (status, code, doc) =
        refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (503, Some("authority_unavailable")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0);
}

/// The binding is re-judged immediately before EVERY upstream handoff: a run
/// paused while its first attempt is in flight never dispatches the retry.
#[tokio::test]
async fn a_pause_fences_the_retry_of_an_admitted_request() {
    for paused in [false, true] {
        let authority = authority();
        let pause_on_first: Script = {
            let authority = Arc::clone(&authority);
            Arc::new(move |seen: &Seen| {
                if seen.authorization.as_deref() == Some(format!("Bearer {SUB_ONE}").as_str()) {
                    if paused {
                        authority.pause_run(WORKSPACE, PROJECT, RUN);
                    }
                    status(503, Some(120))
                } else {
                    sse_ok(seen)
                }
            })
        };
        let recorder = Recorder::bind(pause_on_first).await;
        let mut config = codex_config(
            vec![
                subscription("codex/one", SUB_ONE, &recorder.url()),
                subscription("codex/two", SUB_TWO, &recorder.url()),
            ],
            None,
        );
        manage(&mut config, CLIENT_TOKEN);
        let app = App::serve(config, shared(&authority)).await;
        app.state.set_pinned(Some("codex/one".into()));
        let token = sign(&included(&[SUB_MODEL]));

        let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await;
        if paused {
            let (status, code, doc) = refusal(response).await;
            assert_eq!(
                (status, code.as_deref()),
                (429, Some("capacity_wait")),
                "{doc}"
            );
            assert!(
                doc["detail"].as_str().unwrap_or("").contains("paused"),
                "{doc}"
            );
            assert_eq!(
                recorder.hits(),
                1,
                "the retry was dispatched: {:?}",
                recorder.seen()
            );
        } else {
            // Control: the same fixture DOES retry onto the sibling.
            assert_eq!(response.status().as_u16(), 200);
            let _ = response.bytes().await;
            assert_eq!(recorder.hits(), 2, "{:?}", recorder.seen());
        }
    }
}

/// A started upstream effect is not interrupted by a pause and settles with
/// its evidence; only NEW dispatch is fenced.
#[tokio::test]
async fn a_pause_lets_a_started_stream_finish_with_its_evidence_and_fences_new_dispatch() {
    let release = Arc::new(tokio::sync::Notify::new());
    let held: Script = {
        let release = Arc::clone(&release);
        Arc::new(move |seen: &Seen| {
            let release = Arc::clone(&release);
            let full = codex_sse(seen.model.as_deref().unwrap_or(SUB_MODEL));
            let split = full
                .find("event: response.completed")
                .expect("terminal event");
            let (head, tail) = (full[..split].to_owned(), full[split..].to_owned());
            let stream = async_stream::stream! {
                yield Ok::<_, std::io::Error>(bytes::Bytes::from(head));
                release.notified().await;
                yield Ok(bytes::Bytes::from(tail));
            };
            Response::builder()
                .status(200)
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(stream))
                .expect("held sse")
        })
    };
    let recorder = Recorder::bind(held).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;
    let token = sign(&included(&[SUB_MODEL]));

    let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await;
    assert_eq!(
        response.status().as_u16(),
        200,
        "headers committed before the pause"
    );
    authority.pause_run(WORKSPACE, PROJECT, RUN);
    release.notify_one();
    let body = tokio::time::timeout(Duration::from_secs(10), response.text())
        .await
        .expect("the started stream finishes")
        .unwrap();
    assert!(body.contains("response.completed"), "{body}");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let evidence = loop {
        if let Some(log) = app.state.recent_requests_snapshot().first().cloned() {
            break log;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no completion evidence"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!((evidence.input_tokens, evidence.output_tokens), (4, 1));

    let (status, code, doc) =
        refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (429, Some("capacity_wait")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 1, "{:?}", recorder.seen());

    authority.resume_run(WORKSPACE, PROJECT, RUN);
    release.notify_one();
    let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await;
    assert_eq!(response.status().as_u16(), 200, "resume lifts the fence");
    release.notify_one();
    let _ = tokio::time::timeout(Duration::from_secs(10), response.bytes()).await;
    assert_eq!(recorder.hits(), 2);
}

// ---------------------------------------------------------------------------
// Review fixes: the accepted credential, local_open, the Claude pool, the
// compatibility routes, project pause, readiness, empty model, D06.
// ---------------------------------------------------------------------------

/// The blocker: a decoy header beside the managed credential cannot select
/// another credential's mode. The reference is the credential the listener
/// ACCEPTED (here the Bearer), never the `x-api-key` a client adds.
#[tokio::test]
async fn a_decoy_header_beside_a_managed_credential_never_yields_unbound_traffic() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;
    let bearer = format!("Bearer {CLIENT_TOKEN}");
    let body = || serde_json::json!({"model": SUB_MODEL, "stream": true, "input": "hi"});
    for decoy in ["x", other_token()] {
        let (status, code, doc) = refusal(
            app.post_headers(
                CODEX_PATH,
                body(),
                &[("authorization", &bearer), ("x-api-key", decoy)],
            )
            .await,
        )
        .await;
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("authority_forbidden")),
            "decoy {decoy:.8}: {doc}"
        );
    }
    assert_eq!(recorder.hits(), 0, "{:?}", recorder.seen());

    // Positive controls on the same app: the managed credential WITH its
    // binding (decoy present) dispatches, and so does the unbound credential.
    let grant = sign(&included(&[SUB_MODEL]));
    let response = app
        .post_headers(
            CODEX_PATH,
            body(),
            &[
                ("authorization", &bearer),
                ("x-api-key", "x"),
                (LANES_BINDING_HEADER, &grant),
            ],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    let response = app.codex(SUB_MODEL, Some(other_token()), None).await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 2);
}

/// A listener with no remote key (formerly `local_open`, which verified no
/// credential) now serves only its managed local token (VIBE-3916): any other
/// presentation is refused 401 before the binding is read. For the managed
/// token only `default_mode` decides, a listed credential could never bind
/// (config load refuses such a table; a table built in code fails closed),
/// and a grant is admitted only for that managed token.
#[tokio::test]
async fn a_local_open_listener_binds_every_request_or_none_never_a_listed_credential() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let mut config = codex_config(
        vec![subscription("codex/one", SUB_ONE, &recorder.url())],
        None,
    );
    config.server.remote_key = None;
    config.server.lanes_binding.default_mode = throttle::config::LanesCredentialMode::Managed;
    config
        .server
        .lanes_binding
        .validate_for_listener(false)
        .unwrap();
    let app = App::serve(config, shared(&authority)).await;
    for token in [None, Some(CLIENT_TOKEN), Some("anything")] {
        let (status, code, doc) = refusal(app.codex(SUB_MODEL, token, None).await).await;
        assert_eq!((status, code.as_deref()), (401, None), "{token:?}: {doc}");
    }
    let (status, code, doc) = refusal(app.codex(SUB_MODEL, Some(other_token()), None).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "the managed token without a grant: {doc}"
    );
    // A grant bound to a credential this edge cannot verify is refused: the
    // credential itself is refused first.
    let unverifiable = sign(&included(&[SUB_MODEL]));
    let (status, _, doc) = refusal(
        app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&unverifiable))
            .await,
    )
    .await;
    assert_eq!(status, 401, "{doc}");
    assert_eq!(recorder.hits(), 0);
    // A grant bound to the install's managed Codex token, presented with it.
    let local = sign(&bound_to(included(&[SUB_MODEL]), other_token()));
    let response = app
        .codex(SUB_MODEL, Some(other_token()), Some(&local))
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);

    // A managed LIST on a local_open listener (built in code; config load
    // refuses it) fails closed: an unlisted credential is managed too.
    let mut config = codex_config(
        vec![subscription("codex/one", SUB_ONE, &recorder.url())],
        None,
    );
    config.server.remote_key = None;
    config.server.lanes_binding.managed_credentials.insert(
        throttle::execution_grant::lanes_credential_ref(CLIENT_TOKEN.as_bytes()),
    );
    assert!(config
        .server
        .lanes_binding
        .validate_for_listener(false)
        .is_err());
    let app = App::serve(config, shared(&authority)).await;
    // An unknown credential is refused before the list is read; the
    // install's managed token, accepted but not listed, is managed too.
    let (status, code, doc) = refusal(app.codex(SUB_MODEL, Some("unlisted"), None).await).await;
    assert_eq!((status, code.as_deref()), (401, None), "{doc}");
    let (status, code, doc) = refusal(app.codex(SUB_MODEL, Some(other_token()), None).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 1);
}

async fn claude_app(
    recorder: &Recorder,
    authority: &Arc<throttle::execution_grant::LanesBindingAuthority>,
    subs: usize,
) -> App {
    let mut accounts = vec![claude_subscription(
        "claude/one",
        CLAUDE_SUB_ONE,
        &recorder.url(),
    )];
    if subs > 1 {
        accounts.push(claude_subscription(
            "claude/two",
            CLAUDE_SUB_TWO,
            &recorder.url(),
        ));
    }
    let mut config = claude_config(&recorder.url(), accounts, None);
    manage(&mut config, CLIENT_TOKEN);
    App::serve(config, shared(authority)).await
}

/// QI-02 on the Claude pool: an omitted, forged or revoked binding and a
/// stale epoch never dispatch; a valid binding does, with the account's own
/// credential.
#[tokio::test]
async fn the_claude_pool_never_dispatches_an_omitted_forged_stale_or_revoked_binding() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = claude_app(&recorder, &authority, 1).await;
    let grant = sign(&included(&[CLAUDE_MODEL]));

    let response = app
        .claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&grant))
        .await;
    assert_eq!(response.status().as_u16(), 200, "control");
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);
    assert_eq!(
        recorder.seen()[0].authorization.as_deref(),
        Some(format!("Bearer {CLAUDE_SUB_ONE}").as_str())
    );

    let (status, code, doc) =
        refusal(app.claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), None).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    let (status, code, doc) = refusal(
        app.claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some("forged.carrier"))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    authority.fence_owner_epoch(WORKSPACE, OWNER_EPOCH + 1);
    let (status, code, doc) = refusal(
        app.claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&grant))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (409, Some("stale_epoch")),
        "{doc}"
    );
    authority.revoke(ROOT_GRANT);
    let (status, code, doc) = refusal(
        app.claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&grant))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("grant_revoked")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 1, "{:?}", recorder.seen());
}

/// The Claude serve loop re-judges the binding before EVERY handoff: a run
/// paused while the first attempt is in flight never dispatches the retry.
#[tokio::test]
async fn a_pause_fences_the_retry_on_the_claude_pool() {
    for paused in [false, true] {
        let authority = authority();
        let pause_on_first: Script = {
            let authority = Arc::clone(&authority);
            Arc::new(move |seen: &Seen| {
                if seen.authorization.as_deref()
                    == Some(format!("Bearer {CLAUDE_SUB_ONE}").as_str())
                {
                    if paused {
                        authority.pause_run(WORKSPACE, PROJECT, RUN);
                    }
                    status(529, None)
                } else {
                    anthropic_ok(seen)
                }
            })
        };
        let recorder = Recorder::bind(pause_on_first).await;
        let app = claude_app(&recorder, &authority, 2).await;
        app.state.set_pinned(Some("claude/one".into()));
        let grant = sign(&included(&[CLAUDE_MODEL]));
        let response = app
            .claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&grant))
            .await;
        if paused {
            let (status, code, doc) = refusal(response).await;
            assert_eq!(
                (status, code.as_deref()),
                (429, Some("capacity_wait")),
                "{doc}"
            );
            assert!(
                doc["detail"].as_str().unwrap_or("").contains("paused"),
                "{doc}"
            );
            assert_eq!(
                recorder.hits(),
                1,
                "the retry was dispatched: {:?}",
                recorder.seen()
            );
        } else {
            assert_eq!(response.status().as_u16(), 200);
            let _ = response.bytes().await;
            assert_eq!(recorder.hits(), 2, "{:?}", recorder.seen());
        }
    }
}

/// The `/v1/chat/completions` self-loopback authenticates its caller and
/// judges the caller's binding inside the one in-process pass, on ONE
/// ingress stream.
#[tokio::test]
async fn the_compat_self_loopback_judges_the_callers_binding_on_one_stream() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let mut config = claude_config(
        &recorder.url(),
        vec![claude_subscription(
            "claude/one",
            CLAUDE_SUB_ONE,
            &recorder.url(),
        )],
        None,
    );
    manage(&mut config, CLIENT_TOKEN);
    let app = App::serve_with(
        config,
        shared(&authority),
        ServeOptions {
            self_loopback: true,
            ..ServeOptions::default()
        },
    )
    .await;
    let grant = sign(&included(&[CLAUDE_MODEL]));
    let bearer = format!("Bearer {CLIENT_TOKEN}");

    let response = app
        .post_headers(
            COMPAT_PATH,
            chat_body(CLAUDE_MODEL),
            &[("authorization", &bearer), (LANES_BINDING_HEADER, &grant)],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200, "control");
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);
    let settled = app
        .ingress_until(Duration::from_secs(5), |s| s.streams == 0)
        .await;
    assert_eq!(
        settled.peak_streams, 1,
        "one client request holds one ingress stream: {settled:?}"
    );

    // The managed caller without its binding, with a revoked one, or with a
    // decoy key beside it; and a caller presenting no accepted credential.
    let (status, code, doc) = refusal(
        app.post_headers(
            COMPAT_PATH,
            chat_body(CLAUDE_MODEL),
            &[("authorization", &bearer), ("x-api-key", "x")],
        )
        .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    let (status, _, doc) = refusal(
        app.post_headers(COMPAT_PATH, chat_body(CLAUDE_MODEL), &[])
            .await,
    )
    .await;
    assert_eq!(status, 401, "{doc}");
    authority.revoke(ROOT_GRANT);
    let (status, code, doc) = refusal(
        app.post_headers(
            COMPAT_PATH,
            chat_body(CLAUDE_MODEL),
            &[("authorization", &bearer), (LANES_BINDING_HEADER, &grant)],
        )
        .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("grant_revoked")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 1, "{:?}", recorder.seen());
}

/// The external bring-your-own compatibility endpoint is not a dispatch
/// owner: a bound request, or the managed credential, is refused there.
#[tokio::test]
async fn the_external_compat_endpoint_refuses_a_bound_request() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let mut config = claude_config(
        &recorder.url(),
        vec![claude_subscription(
            "claude/one",
            CLAUDE_SUB_ONE,
            &recorder.url(),
        )],
        None,
    );
    manage(&mut config, CLIENT_TOKEN);
    let app = App::serve_with(
        config,
        shared(&authority),
        ServeOptions {
            external_compat: Some(recorder.url()),
            ..ServeOptions::default()
        },
    )
    .await;
    let grant = sign(&included(&[CLAUDE_MODEL]));
    let bearer = format!("Bearer {CLIENT_TOKEN}");
    for headers in [
        vec![
            ("authorization", bearer.as_str()),
            (LANES_BINDING_HEADER, grant.as_str()),
        ],
        vec![("authorization", bearer.as_str())],
    ] {
        let (status, code, doc) = refusal(
            app.post_headers(COMPAT_PATH, chat_body(CLAUDE_MODEL), &headers)
                .await,
        )
        .await;
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("authority_forbidden")),
            "{doc}"
        );
    }
    assert_eq!(recorder.hits(), 0);
    // Positive control: the unbound credential is passed through.
    let other = format!("Bearer {}", claude_other_token());
    let response = app
        .post_headers(
            COMPAT_PATH,
            chat_body(CLAUDE_MODEL),
            &[("authorization", &other)],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);
}

/// INT-05: pausing a PROJECT fences every run's new dispatch until resumed;
/// a project cancel is terminal.
#[tokio::test]
async fn a_project_pause_fences_dispatch_until_resume_and_a_cancel_is_terminal() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;
    let grant = sign(&included(&[SUB_MODEL]));
    authority.pause_project(WORKSPACE, PROJECT);
    let (status, code, doc) =
        refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&grant)).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (429, Some("capacity_wait")),
        "{doc}"
    );
    assert!(
        doc["detail"].as_str().unwrap_or("").contains("project"),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0);
    authority.resume_project(WORKSPACE, PROJECT);
    let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&grant)).await;
    assert_eq!(response.status().as_u16(), 200, "resume lifts the fence");
    let _ = response.bytes().await;
    authority.cancel_project(WORKSPACE, PROJECT);
    authority.resume_project(WORKSPACE, PROJECT);
    let (status, code, doc) =
        refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&grant)).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("grant_revoked")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 1);
}

/// A new (or restarted) authority holds no revocations, so it refuses every
/// binding until its fence feed completes a replay.
#[tokio::test]
async fn a_new_authority_refuses_until_its_fence_replay_completes() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = Arc::new(throttle::execution_grant::LanesBindingAuthority::new(
        throttle::execution_grant::LanesGrantVerifier::new(signer().verifying_key_bytes()).unwrap(),
    ));
    let app = one_subscription_app(&recorder, &authority).await;
    let grant = sign(&included(&[SUB_MODEL]));
    let (status, code, doc) =
        refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&grant)).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (503, Some("authority_unavailable")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0);
    assert!(authority.complete_fence_replay());
    let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&grant)).await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);
}

/// A bound generation request that names no model could let a default model
/// outside the binding run: it never dispatches. A body-less model listing
/// legitimately names none.
#[tokio::test]
async fn a_bound_request_naming_no_model_never_dispatches() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;
    let grant = sign(&included(&[SUB_MODEL]));
    let (status, code, doc) = refusal(
        app.post(
            CODEX_PATH,
            serde_json::json!({"stream": true, "input": "hi"}),
            Some(CLIENT_TOKEN),
            Some(&grant),
        )
        .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0);
    let response = reqwest::Client::new()
        .get(format!("{}{MODELS_PATH}", app.url))
        .header("authorization", format!("Bearer {CLIENT_TOKEN}"))
        .header(LANES_BINDING_HEADER, grant.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);
}

/// D06: identity is bound before every effect — a refused binding never
/// marks its lane trace observed in the lane registry.
#[tokio::test]
async fn a_refused_binding_never_registers_its_lane_trace() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let mut config = codex_config(
        vec![subscription("codex/one", SUB_ONE, &recorder.url())],
        None,
    );
    manage(&mut config, other_token());
    let app = App::serve(config, shared(&authority)).await;
    let trace = format!("lanes/wsd4reg/lane-{}", next_ordinal());
    let parsed = throttle::lane_bus::LaneTrace::parse(&trace).expect("lane trace");
    let registry = throttle::lane_bus::registry::LaneRegistry::global();
    let bearer = format!("Bearer {}", other_token());
    let body = || serde_json::json!({"model": SUB_MODEL, "stream": true, "input": "hi"});
    let (status, _, doc) = refusal(
        app.post_headers(
            CODEX_PATH,
            body(),
            &[
                ("authorization", &bearer),
                ("x-throttle-trace", &trace),
                (LANES_BINDING_HEADER, "forged.carrier"),
            ],
        )
        .await,
    )
    .await;
    assert_eq!(status, 403, "{doc}");
    assert!(
        registry.get(&parsed).is_none(),
        "a refused binding registered its trace"
    );
    let grant = sign(&bound_to(included(&[SUB_MODEL]), other_token()));
    let response = app
        .post_headers(
            CODEX_PATH,
            body(),
            &[
                ("authorization", &bearer),
                ("x-throttle-trace", &trace),
                (LANES_BINDING_HEADER, &grant),
            ],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert!(
        registry.get(&parsed).is_some(),
        "control: an admitted binding registers"
    );
    assert_eq!(recorder.hits(), 1);
}

/// INT-04: a Lanes-bound body the edge cannot parse into a JSON object (a
/// lone surrogate escape, nesting past the parser's depth limit, a non-object
/// document) or whose `model` is not a string is refused — even on the model
/// listing route (a GET that carries a body), where an empty judged model is
/// otherwise admitted — rather than forwarded verbatim with no model judged.
/// An upstream parser that accepts such bytes would otherwise read the
/// disallowed model they name.
#[tokio::test]
async fn a_bound_body_the_edge_cannot_judge_never_dispatches() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = one_subscription_app(&recorder, &authority).await;
    let grant = sign(&included(&[SUB_MODEL]));
    // The model listing route is GET-only, so its arms send a GET with a body.
    let send = |path: &'static str, body: Vec<u8>| {
        let grant = grant.clone();
        let url = format!("{}{path}", app.url);
        let method = if path == MODELS_PATH {
            reqwest::Method::GET
        } else {
            reqwest::Method::POST
        };
        async move {
            reqwest::Client::new()
                .request(method, url)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {CLIENT_TOKEN}"))
                .header(LANES_BINDING_HEADER, grant)
                .body(body)
                .send()
                .await
                .expect("app answers")
        }
    };
    let forbidden = "gpt-not-in-the-binding";
    let surrogate =
        format!(r#"{{"model":"{forbidden}","stream":true,"input":"\ud800"}}"#).into_bytes();
    let deep = format!(
        r#"{{"model":"{forbidden}","stream":true,"input":{}0{}}}"#,
        "[".repeat(129),
        "]".repeat(129)
    )
    .into_bytes();
    assert!(
        serde_json::from_slice::<serde_json::Value>(&surrogate).is_err()
            && serde_json::from_slice::<serde_json::Value>(&deep).is_err(),
        "the fixtures are bodies serde_json refuses"
    );
    let numeric_model = br#"{"model":7,"stream":true,"input":"hi"}"#.to_vec();
    let not_an_object = br#"["gpt-not-in-the-binding"]"#.to_vec();
    for (label, path, body) in [
        (
            "lone surrogate on the model listing",
            MODELS_PATH,
            surrogate.clone(),
        ),
        ("129-deep on the model listing", MODELS_PATH, deep.clone()),
        (
            "numeric model on the model listing",
            MODELS_PATH,
            numeric_model.clone(),
        ),
        (
            "array document on the model listing",
            MODELS_PATH,
            not_an_object,
        ),
        ("lone surrogate on responses", CODEX_PATH, surrogate),
        ("129-deep on responses", CODEX_PATH, deep),
        ("numeric model on responses", CODEX_PATH, numeric_model),
    ] {
        let (status, code, doc) = refusal(send(path, body).await).await;
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("authority_forbidden")),
            "{label}: {doc}"
        );
    }
    assert_eq!(recorder.hits(), 0, "{:?}", recorder.seen());
    // Control: the same binding dispatches a parseable body naming its model.
    let response = send(
        CODEX_PATH,
        serde_json::to_vec(&serde_json::json!({"model": SUB_MODEL, "stream": true, "input": "hi"}))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);
}

/// INT-04/INT-05: an account whose provider alias rewrite sends a native
/// model outside the binding is left for THAT attempt — another account
/// serves the admitted client model — before it takes its slot, so the left
/// account spends no burst-RPM count (and no slot RPM token, which would
/// otherwise park the Kimi-only arm into a generic 429). With no other
/// account, the binding's own model refusal answers, never a dispatch.
#[tokio::test]
async fn an_attempt_rewritten_outside_the_binding_is_skipped_not_fatal() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let mut kimi = claude_subscription("claude/kimi", "kimi-access-token", &recorder.url());
    kimi.provider = throttle::provider::Provider::Kimi;
    kimi.model = Some("kimi-for-coding".into());
    if let Some(throttle::credential::Credential::Oauth(oauth)) = kimi.credential.as_mut() {
        oauth.kimi_device_id = Some("synthetic-lanes-d4-kimi-device".into());
    }
    let accounts = vec![
        kimi,
        claude_subscription("claude/one", CLAUDE_SUB_ONE, &recorder.url()),
    ];
    let mut config = claude_config(&recorder.url(), accounts, None);
    manage(&mut config, CLIENT_TOKEN);
    let app = App::serve(config, shared(&authority)).await;
    let kimi_bursts = || {
        app.state
            .routing_snapshot()
            .accounts
            .get("claude/kimi")
            .map_or(0, |account| account.burst_request_count)
    };

    // Control: unbound traffic does reach the Kimi account, rewritten.
    for _ in 0..2 {
        let response = app
            .claude(CLAUDE_MODEL, Some(claude_other_token()), None)
            .await;
        assert_eq!(response.status().as_u16(), 200);
        let _ = response.bytes().await;
    }
    assert!(
        recorder
            .seen()
            .iter()
            .any(|seen| seen.model.as_deref() == Some("kimi-for-coding")),
        "control: the Kimi account is a candidate and its rewrite runs: {:?}",
        recorder.seen()
    );
    let hits_before = recorder.hits();
    let bursts_before = kimi_bursts();
    assert!(bursts_before >= 1, "control: a dispatch counts its burst");

    // Bound to the client model only: every request is served by the
    // Anthropic account; the carousel offers the Kimi account first at least
    // once in these rounds and it is left, not fatal.
    let grant = sign(&root_claims(
        LanesSpendPosture::PaidPermitted,
        &[CLAUDE_MODEL],
    ));
    for round in 0..3 {
        let response = app
            .claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&grant))
            .await;
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        assert_eq!(status, 200, "round {round}: {body}");
    }
    let bound: Vec<_> = recorder.seen().into_iter().skip(hits_before).collect();
    assert_eq!(bound.len(), 3, "{bound:?}");
    assert!(
        bound.iter().all(|seen| {
            seen.authorization.as_deref() == Some(format!("Bearer {CLAUDE_SUB_ONE}").as_str())
                && seen.model.as_deref() == Some(CLAUDE_MODEL)
        }),
        "a rewritten model outside the binding never dispatched: {bound:?}"
    );
    assert_eq!(
        kimi_bursts(),
        bursts_before,
        "a skipped attempt spends no burst-RPM count"
    );

    // Only the Kimi account left: the binding's model refusal, 0 hits.
    app.state.set_cooldown("claude/one", 600_000);
    let (status, code, doc) = refusal(
        app.claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&grant))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    assert!(
        doc["detail"]
            .as_str()
            .unwrap_or("")
            .contains("allowed models"),
        "{doc}"
    );
    assert_eq!(recorder.hits(), hits_before + 3);
    assert_eq!(kimi_bursts(), bursts_before);
}
