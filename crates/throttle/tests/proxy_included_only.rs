//! QI-03 — included-only (Lanes 2.0 TI §5 INT-05, §11; plan lane D4,
//! BEY-6988).
//!
//! Included-only is a per-request invariant: under overflow pressure a bound
//! parent, its child, a retry and an operator model override never reach a
//! paid upstream — they wait or are refused with a truthful reason. Every
//! zero is paired with a control on the SAME fixture that does pay (an
//! unbound request, a `paid_permitted` binding), so the fixture is proven
//! able to reach the paid upstream.
//!
//! The Claude pool is proven beside the Codex pool: with the paid overflow
//! account configured and enabled, an included-only binding is served by an
//! idle subscription (the overflow stays out of rotation, and a paid
//! candidate is skipped, never a reason to refuse), and a subscription whose
//! resident evidence says it would bill past its plan (overage allowed near
//! an exhausted window, or no fresh evidence at all) is never used.
//!
//! Sabotage legs (run in the managed job, each must turn this file red):
//! * included-only ignored at the attempt gate (`paid` forced false);
//! * let a child inherit the full grant (`check_within_parent` skipped);
//! * the merged Claude-loop shape: an included-only binding drops the
//!   overflow account's exclusion AND the gate refuses instead of skipping;
//! * provider-only paid predicate (subscription billing evidence ignored).

mod lanes2_d4_support;

use lanes2_d4_support::*;
use throttle::execution_grant::LanesSpendPosture;

/// A Codex pool whose only route is the paid overflow lane: every dispatch
/// the router can make is paid (maximal overflow pressure).
async fn paid_only_app(
    recorder: &Recorder,
    authority: &std::sync::Arc<throttle::execution_grant::LanesBindingAuthority>,
) -> App {
    let config = codex_config(vec![paid("codex/api", &recorder.url())], Some("codex/api"));
    App::serve(config, shared(authority)).await
}

#[tokio::test]
async fn included_only_parent_and_child_never_reach_the_paid_upstream() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = paid_only_app(&recorder, &authority).await;

    // Control 1: ordinary unbound traffic on this fixture pays.
    let response = app.codex(PAID_MODEL, Some(other_token()), None).await;
    assert_eq!(
        response.status().as_u16(),
        200,
        "the fixture reaches its paid lane"
    );
    let _ = response.bytes().await;
    assert_eq!(recorder.paid_hits(), 1, "{:?}", recorder.seen());

    // The included-only parent and its included-only child: refused with the
    // truthful wait reason, never dispatched.
    let parent = root_claims(LanesSpendPosture::IncludedOnly, &[PAID_MODEL]);
    let parent_token = sign(&parent);
    let child_token = sign(&child_claims(&parent, &parent_token, CHILD_GRANT));
    for (label, token) in [("parent", &parent_token), ("child", &child_token)] {
        let response = app.codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(token)).await;
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let (status, code, doc) = refusal(response).await;
        assert_eq!(
            (status, code.as_deref()),
            (429, Some("capacity_wait")),
            "{label}: {doc}"
        );
        assert!(
            doc["detail"]
                .as_str()
                .unwrap_or("")
                .contains("included-only"),
            "{label}: {doc}"
        );
        assert_eq!(retry_after.as_deref(), Some("60"), "{label}");
        assert_eq!(
            recorder.paid_hits(),
            1,
            "{label} paid: {:?}",
            recorder.seen()
        );
    }

    // A child that claims paid authority under an included-only parent is
    // refused at admission (it cannot widen its parent).
    let mut widened = child_claims(&parent, &parent_token, CHILD_GRANT);
    widened.spend = LanesSpendPosture::PaidPermitted;
    let (status, code, doc) = refusal(
        app.codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(&sign(&widened)))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    assert_eq!(recorder.paid_hits(), 1);

    // Control 2: a paid-permitted binding on the same app does pay, so the
    // refusals above are the posture, not a blanket gate.
    let paid_token = sign(&root_claims(
        LanesSpendPosture::PaidPermitted,
        &[PAID_MODEL],
    ));
    let response = app
        .codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(&paid_token))
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.paid_hits(), 2, "{:?}", recorder.seen());
}

#[tokio::test]
async fn an_operator_model_override_cannot_carry_an_included_only_request_to_paid() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = paid_only_app(&recorder, &authority).await;
    // The operator override rewrites the dispatched model (both namespaces
    // the Codex app state may read).
    app.state
        .set_override(None, "model", PAID_MODEL)
        .expect("override");
    app.state
        .set_override(Some("codex"), "model", PAID_MODEL)
        .expect("override");

    let token = sign(&root_claims(
        LanesSpendPosture::IncludedOnly,
        &[SUB_MODEL, PAID_MODEL],
    ));
    let (status, code, doc) =
        refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), Some(&token)).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (429, Some("capacity_wait")),
        "{doc}"
    );
    assert_eq!(recorder.paid_hits(), 0, "{:?}", recorder.seen());

    // Control: the same override on unbound traffic pays.
    let response = app.codex(SUB_MODEL, Some(other_token()), None).await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.paid_hits(), 1);
}

/// The subscription refuses (overflow pressure) and the request's retry can
/// only go to the paid lane: an included-only request never takes it.
#[tokio::test]
async fn a_retry_under_overflow_pressure_never_spills_to_paid() {
    let refuse_subscription: Script = std::sync::Arc::new(|seen: &Seen| {
        if seen.is_paid() {
            sse_ok(seen)
        } else {
            status(503, Some(120))
        }
    });
    let recorder = Recorder::bind(refuse_subscription).await;
    let authority = authority();
    let config = codex_config(
        vec![
            subscription("codex/one", SUB_ONE, &recorder.url()),
            paid("codex/api", &recorder.url()),
        ],
        Some("codex/api"),
    );
    let app = App::serve(config, shared(&authority)).await;
    app.state.set_pinned(Some("codex/one".into()));

    let token = sign(&root_claims(LanesSpendPosture::IncludedOnly, &[PAID_MODEL]));
    let response = app
        .codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(&token))
        .await;
    let bound_status = response.status().as_u16();
    let _ = response.bytes().await;
    assert_ne!(
        bound_status, 200,
        "an included-only request found no included route"
    );
    assert_eq!(recorder.paid_hits(), 0, "{:?}", recorder.seen());
    assert!(
        recorder.hits() >= 1,
        "the included subscription was attempted first: {:?}",
        recorder.seen()
    );

    // Control: with the subscription now cooling, ordinary unbound traffic
    // on the same fixture spills to the paid lane — the lane the bound
    // request was kept off.
    let response = app.codex(PAID_MODEL, Some(other_token()), None).await;
    assert_eq!(response.status().as_u16(), 200, "{:?}", recorder.seen());
    let _ = response.bytes().await;
    assert_eq!(recorder.paid_hits(), 1, "{:?}", recorder.seen());
}

/// Paid upstreams are judged by the attempt, not by a label: an API-key
/// provider in ordinary rotation (not the designated overflow lane) is paid.
#[tokio::test]
async fn a_usage_billed_account_in_rotation_is_paid_for_included_only() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    // The paid account is NOT the configured overflow lane.
    let config = codex_config(vec![paid("codex/api", &recorder.url())], None);
    let app = App::serve(config, shared(&authority)).await;
    let token = sign(&root_claims(LanesSpendPosture::IncludedOnly, &[PAID_MODEL]));
    let response = app
        .codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(&token))
        .await;
    let bound_status = response.status().as_u16();
    let _ = response.bytes().await;
    assert_ne!(bound_status, 200);
    assert_eq!(recorder.paid_hits(), 0, "{:?}", recorder.seen());
}

// ---------------------------------------------------------------------------
// The Claude pool (review fixes: overflow exclusion, skip-not-refuse, the
// per-attempt billing evidence).
// ---------------------------------------------------------------------------

fn claude_with_overflow(recorder: &Recorder) -> throttle::config::Config {
    // The overflow account first: a router that let it into rotation would
    // meet it before the subscription.
    claude_config(
        &recorder.url(),
        vec![
            claude_paid("claude/api", &recorder.url()),
            claude_subscription("claude/one", CLAUDE_SUB_ONE, &recorder.url()),
        ],
        Some("claude/api"),
    )
}

/// An included-only binding on a Claude pool with an enabled overflow
/// account is served by the idle subscription — never the overflow, never
/// a refusal while included capacity sits idle.
#[tokio::test]
async fn claude_included_only_is_served_by_the_idle_subscription_never_the_overflow() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = App::serve(claude_with_overflow(&recorder), shared(&authority)).await;
    let token = sign(&root_claims(
        LanesSpendPosture::IncludedOnly,
        &[CLAUDE_MODEL],
    ));
    for round in 0..3 {
        let response = app
            .claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&token))
            .await;
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        assert_eq!(status, 200, "round {round}: {body}");
    }
    assert_eq!(recorder.paid_hits(), 0, "{:?}", recorder.seen());
    assert_eq!(recorder.hits(), 3);
    assert!(recorder
        .seen()
        .iter()
        .all(|seen| seen.authorization.as_deref()
            == Some(format!("Bearer {CLAUDE_SUB_ONE}").as_str())));

    // Control on the same fixture: a paid_permitted binding may take the
    // overflow lane once the subscription is cooling.
    app.state.set_cooldown("claude/one", 60_000);
    let paid = sign(&root_claims(
        LanesSpendPosture::PaidPermitted,
        &[CLAUDE_MODEL],
    ));
    let response = app
        .claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&paid))
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.paid_hits(), 1, "the fixture reaches its paid lane");
}

/// A subscription whose resident evidence says THIS attempt could bill past
/// the plan (a window at the headroom with overage allowed) is never used by
/// an included-only binding, even while it is the pool's only routable
/// subscription; the same window with overage rejected is included.
#[tokio::test]
async fn a_subscription_that_could_bill_past_its_plan_is_never_used_by_included_only() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = App::serve(claude_with_overflow(&recorder), shared(&authority)).await;
    let mut hot = fresh_rate_limits();
    hot.utilization_5h = Some(0.97);
    hot.overage_status = Some("allowed".to_owned());
    app.state.update_rate_limits("claude/one", hot.clone());
    let token = sign(&root_claims(
        LanesSpendPosture::IncludedOnly,
        &[CLAUDE_MODEL],
    ));
    let (status, code, doc) = refusal(
        app.claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&token))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (429, Some("capacity_wait")),
        "{doc}"
    );
    assert!(
        doc["detail"]
            .as_str()
            .unwrap_or("")
            .contains("included-only"),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0, "{:?}", recorder.seen());

    // The same utilization with overage REJECTED cannot bill: included.
    hot.overage_status = Some("rejected".to_owned());
    app.state.update_rate_limits("claude/one", hot);
    let response = app
        .claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&token))
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!((recorder.hits(), recorder.paid_hits()), (1, 0));
}

/// No fresh billing evidence for the subscription: an included-only binding
/// fails closed (never dispatched); fresh low-utilization evidence admits it.
#[tokio::test]
async fn an_included_only_binding_without_billing_evidence_never_dispatches() {
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let app = App::serve_with(
        claude_with_overflow(&recorder),
        shared(&authority),
        ServeOptions {
            seed_rate_limits: false,
            ..ServeOptions::default()
        },
    )
    .await;
    let token = sign(&root_claims(
        LanesSpendPosture::IncludedOnly,
        &[CLAUDE_MODEL],
    ));
    let (status, code, doc) = refusal(
        app.claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&token))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (429, Some("capacity_wait")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0, "{:?}", recorder.seen());
    app.state
        .update_rate_limits("claude/one", fresh_rate_limits());
    let response = app
        .claude(CLAUDE_MODEL, Some(CLIENT_TOKEN), Some(&token))
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!((recorder.hits(), recorder.paid_hits()), (1, 0));
}
