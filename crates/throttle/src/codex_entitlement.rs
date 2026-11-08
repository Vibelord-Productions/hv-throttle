//! Codex entitlement evidence — the OpenAI half of the access/billing/quota
//! separation that hardening package 0.3.2-A mandates for *all*
//! Codex/Anthropic/Kimi parsing.
//!
//! # Why this module exists
//!
//! A Codex 400/403 entitlement refusal (`is_codex_entitlement_denial`, the
//! DEF-134 repair) is genuinely ambiguous. The one byte-exact production body
//! we hold —
//! `{"detail":"The 'gpt-5.6-sol' model is not supported when using Codex with a ChatGPT account."}`
//! — is emitted BOTH when:
//!
//! * the ChatGPT subscription lapsed to `plan_type = "free"` (an ACCOUNT
//!   defect: no Codex model will work), and
//! * a fully paid account asked for a model outside its tier (a MODEL defect:
//!   every other model still works).
//!
//! Treating the second as the first repeats DEF-527, where healthy ChatGPT Pro
//! accounts were benched from a meter the provider does not enforce.
//! `docs/v1/architecture/routing-capacity.md` names that failure directly:
//! under-granting idles paid capacity and can stop an agent — the cardinal sin.
//! `docs/v1/architecture/data-and-state.md` adds the rule that makes the
//! design decision for us: an inferred value *cannot support a bench*.
//!
//! So escalation here is **witness-bound**. A bare denial is only ever
//! [`CodexEntitlementSignal::ModelRefused`]. It becomes
//! [`CodexEntitlementSignal::AccountRefused`] only on measured evidence, and
//! the witness that justified it travels with the verdict.
//!
//! # Purity
//!
//! Pure and clockless, exactly like [`crate::account_identity`]: every input is
//! caller-supplied and every verdict is a function of its arguments, so the
//! contract is pinnable offline and a wall-clock fault can never change a
//! classification.

use std::collections::BTreeSet;

/// Measured evidence justifying an account-scoped entitlement verdict.
///
/// Never constructed from a single unqualified denial — see the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountRefusalWitness {
    /// The provider refused a model this account **served successfully** inside
    /// the witness window. The strongest available evidence of a lapse: the
    /// entitlement demonstrably existed and demonstrably stopped.
    PreviouslyServed { model: String },
    /// The provider refused **two or more distinct models** inside the witness
    /// window. Breadth, not history — an out-of-tier model is one model; a
    /// lapsed plan refuses everything.
    MultiModel { models: Vec<String> },
}

impl AccountRefusalWitness {
    /// Stable machine-readable tag for logs, status, and receipts. Never prose:
    /// typed reasons are the only input monitors are allowed to parse.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PreviouslyServed { .. } => "previously_served",
            Self::MultiModel { .. } => "multi_model",
        }
    }
}

/// What a Codex entitlement refusal proves about the ACCOUNT.
///
/// Deliberately shaped like `CodexLimitSignal` (the DEF-527 repair): an
/// explicit "no evidence" variant that can never be mistaken for health, a
/// bounded-scope variant, and an account-scope variant that carries its
/// justification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CodexEntitlementSignal {
    /// No entitlement evidence has been observed for this account.
    ///
    /// This is **not** "healthy" — it is the absence of an observation, and
    /// every surface must render it as omitted/unknown rather than as an
    /// entitled account (`docs/v1` truth contract: unknown never renders
    /// healthy, missing never renders zero).
    #[default]
    Unobserved,
    /// The provider refused one named model while the account itself remains
    /// entitled. Cools the model; the account keeps serving every other model.
    ModelRefused { model: String },
    /// Account-scoped entitlement loss. The only variant that may bench.
    AccountRefused { witness: AccountRefusalWitness },
}

impl CodexEntitlementSignal {
    /// Stable machine-readable tag.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unobserved => "unobserved",
            Self::ModelRefused { .. } => "model_refused",
            Self::AccountRefused { .. } => "account_refused",
        }
    }

    /// Whether this signal is account-scoped authority — i.e. whether it may
    /// write billing state and remove the account from rotation.
    ///
    /// The single predicate every caller must route through. `Unobserved` and
    /// `ModelRefused` are false by construction, so no caller can bench an
    /// account on absence of evidence.
    pub fn benches_account(&self) -> bool {
        matches!(self, Self::AccountRefused { .. })
    }

    /// The witness, when the verdict is account-scoped.
    pub fn witness(&self) -> Option<&AccountRefusalWitness> {
        match self {
            Self::AccountRefused { witness } => Some(witness),
            _ => None,
        }
    }
}

/// What a fresh provider resource poll says about the account's plan.
///
/// Only an authenticated poll inside the freshness window counts, and only a
/// plan name the pinned client recognizes ([`plan_entitlement`]). An unknown
/// future name is diagnostic data, never evidence in either direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlanWitness {
    /// No fresh authenticated poll, or a plan name whose meaning is unknown.
    #[default]
    Unmeasured,
    /// A fresh poll measured a recognized Codex-entitled (paid or
    /// workspace) plan: positive evidence the subscription is active.
    FreshEntitled,
    /// A fresh poll measured the recognized `free` plan: positive evidence
    /// the subscription lapsed.
    FreshUnentitled,
}

impl PlanWitness {
    /// Stable machine-readable tag for logs and receipts.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unmeasured => "unmeasured",
            Self::FreshEntitled => "fresh_entitled",
            Self::FreshUnentitled => "fresh_unentitled",
        }
    }
}

/// Whether a provider `plan_type` names a Codex-entitled plan, per the pinned
/// Codex 0.166.0 `KnownPlan` vocabulary (`codex-rs/protocol/src/auth.rs`).
///
/// `Some(true)`: a recognized paid or workspace plan, including the 0.166.0
/// additions (`prolite`, `promax`, the self-serve business and enterprise CBP
/// variants, `edu_plus`, `edu_pro`, `sci`, `sci_plus`) and the client's
/// aliases (`hc`, `education`). `Some(false)`: `free`. `None`: anything else,
/// including `go`, whose Codex entitlement the pinned client does not state.
/// Omitting `promax` benched five of thirteen physical accounts on 2026-11-03
/// (BEY-7204): a never-served model refusal on a paid account was read as an
/// account-wide loss of billing. Keep this table equal to `KnownPlan`.
pub fn plan_entitlement(plan_type: &str) -> Option<bool> {
    match plan_type.trim().to_ascii_lowercase().as_str() {
        "plus"
        | "pro"
        | "prolite"
        | "promax"
        | "team"
        | "self_serve_business_prolite"
        | "self_serve_business_usage_based"
        | "business"
        | "ent26"
        | "enterprise_cbp_automation"
        | "enterprise_cbp_usage_based"
        | "enterprise"
        | "hc"
        | "edu"
        | "education"
        | "edu_plus"
        | "edu_pro"
        | "sci"
        | "sci_plus" => Some(true),
        "free" => Some(false),
        _ => None,
    }
}

/// Whether a Codex 400/403 body is an entitlement refusal: the typed
/// `model_not_found` machine code (BEY-7181; the pinned client treats it as
/// terminal on 400/403/404), or the predecessor untyped ChatGPT-account body
/// that carries no code. Message text is consulted only for that untyped
/// legacy body; a body with any other machine code is never an entitlement
/// refusal.
pub fn is_entitlement_refusal(status: u16, body: &str) -> bool {
    if status != 400 && status != 403 {
        return false;
    }
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(code) = value.pointer("/error/code").filter(|code| !code.is_null()) {
            return code.as_str() == Some("model_not_found");
        }
    }
    let lower = body.to_ascii_lowercase();
    let names_model = lower.contains("model is not supported") || lower.contains("not supported");
    let names_account = lower.contains("chatgpt account")
        || lower.contains("your plan")
        || lower.contains("upgrade");
    names_model && names_account
}

/// Caller-supplied measured evidence for one classification.
///
/// All fields are observations the actuator already holds; nothing here
/// is derived, reconstructed, or inferred.
#[derive(Debug, Clone, Copy)]
pub struct EntitlementEvidence<'a> {
    /// The model named by the refusal being classified.
    pub denied_model: &'a str,
    /// Models this account served successfully inside the witness window.
    pub served_models: &'a BTreeSet<String>,
    /// Distinct models refused for this account inside the witness window,
    /// **including** the refusal being classified.
    pub denied_models: &'a BTreeSet<String>,
    /// Models that ANY account of the pool served successfully inside the
    /// witness window (the BEY-7007 novelty guard). A refused model no account
    /// has served is rollout evidence about the model, not about this
    /// account's billing.
    pub pool_served_models: &'a BTreeSet<String>,
    /// The fresh provider plan witness for the credential that made this
    /// attempt.
    pub plan: PlanWitness,
}

/// Classify one Codex entitlement refusal.
///
/// Precedence, strongest evidence first:
///
/// 1. fresh recognized entitled-plan inventory → model-scoped;
/// 2. the refused model is one this account **served** in-window →
///    [`AccountRefusalWitness::PreviouslyServed`];
/// 3. **two or more distinct models** refused in-window →
///    [`AccountRefusalWitness::MultiModel`], but only with BOTH witnesses
///    (BEY-7007): a fresh poll measured the recognized `free` plan, and at
///    least one refused model was served by some account of the pool;
/// 4. otherwise → [`CodexEntitlementSignal::ModelRefused`].
///
/// Rule 4 is the load-bearing one: with no witness the verdict is
/// model-scoped, so an account with no success history is never benched on a
/// single refusal. That is deliberately conservative in the direction the
/// prepaid-capacity doctrine demands — a healthy account wrongly benched idles
/// paid capacity and stops an agent, whereas a lapsed account wrongly left in
/// rotation costs one refused request per model cooldown and is corrected the
/// moment a served model is refused or a fresh poll measures `free`.
///
/// Breadth alone is not lapse evidence: during a staggered rollout (GPT-6.1
/// Terra, 2026-10-26) a paid account refuses every not-yet-enabled model with
/// the same body, and two such refusals used to bench nine healthy accounts
/// pool-wide (BEY-7007).
pub fn classify(evidence: EntitlementEvidence<'_>) -> CodexEntitlementSignal {
    // Resource inventory is fresher and broader than a single model refusal.
    // Keep the account routable and bench only the refused model while the
    // provider's entitled-plan witness is fresh (DEF-688).
    if evidence.plan == PlanWitness::FreshEntitled {
        return CodexEntitlementSignal::ModelRefused {
            model: evidence.denied_model.to_owned(),
        };
    }
    if evidence.served_models.contains(evidence.denied_model) {
        return CodexEntitlementSignal::AccountRefused {
            witness: AccountRefusalWitness::PreviouslyServed {
                model: evidence.denied_model.to_owned(),
            },
        };
    }

    let pool_served_refusal = evidence
        .denied_models
        .iter()
        .any(|model| evidence.pool_served_models.contains(model));
    if evidence.denied_models.len() >= 2
        && evidence.plan == PlanWitness::FreshUnentitled
        && pool_served_refusal
    {
        return CodexEntitlementSignal::AccountRefused {
            witness: AccountRefusalWitness::MultiModel {
                models: evidence.denied_models.iter().cloned().collect(),
            },
        };
    }

    CodexEntitlementSignal::ModelRefused {
        model: evidence.denied_model.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_single_refusal_with_no_witness_is_model_scoped() {
        // The tier-mismatch case: a paid account asked for an out-of-tier
        // model. Benching here is the DEF-527 failure.
        let served = set(&[]);
        let denied = set(&["gpt-5.6-sol"]);
        let signal = classify(EntitlementEvidence {
            denied_model: "gpt-5.6-sol",
            served_models: &served,
            denied_models: &denied,
            pool_served_models: &served,
            plan: PlanWitness::Unmeasured,
        });
        assert_eq!(
            signal,
            CodexEntitlementSignal::ModelRefused {
                model: "gpt-5.6-sol".to_owned()
            }
        );
        assert!(!signal.benches_account(), "a bare refusal must never bench");
    }

    #[test]
    fn refusing_a_model_the_account_served_is_account_scoped() {
        // The DEF-134 production case: the entitlement existed and stopped.
        let served = set(&["gpt-5.6-sol"]);
        let denied = set(&["gpt-5.6-sol"]);
        let signal = classify(EntitlementEvidence {
            denied_model: "gpt-5.6-sol",
            served_models: &served,
            denied_models: &denied,
            pool_served_models: &served,
            plan: PlanWitness::Unmeasured,
        });
        assert!(signal.benches_account());
        assert_eq!(
            signal.witness().map(AccountRefusalWitness::as_str),
            Some("previously_served")
        );
    }

    /// `MultiModel` still benches when BOTH BEY-7007 witnesses hold: a fresh
    /// poll measured `free`, and a refused model is one the pool serves.
    #[test]
    fn two_distinct_refused_models_with_both_witnesses_are_account_scoped() {
        let served = set(&[]);
        let pool_served = set(&["gpt-5.6-codex"]);
        let denied = set(&["gpt-5.6-sol", "gpt-5.6-codex"]);
        let signal = classify(EntitlementEvidence {
            denied_model: "gpt-5.6-codex",
            served_models: &served,
            denied_models: &denied,
            pool_served_models: &pool_served,
            plan: PlanWitness::FreshUnentitled,
        });
        assert!(signal.benches_account());
        assert_eq!(
            signal.witness().map(AccountRefusalWitness::as_str),
            Some("multi_model")
        );
    }

    /// BEY-7007 regression: two refusals for two never-served models (a
    /// staggered rollout) are rollout evidence. Without both the fresh-plan
    /// witness and the served-model witness, breadth alone never takes
    /// account authority — the predecessor classifier benched here.
    #[test]
    fn two_never_served_refusals_without_both_witnesses_stay_model_scoped() {
        let none = set(&[]);
        let denied = set(&["gpt-6.1-terra", "gpt-6-sol"]);
        let pool_serves_terra = set(&["gpt-6.1-terra"]);
        for (pool_served, plan) in [
            // Fresh paid plan, nothing served anywhere: the 2026-10-29 shape.
            (&none, PlanWitness::FreshEntitled),
            // No fresh plan poll at all.
            (&none, PlanWitness::Unmeasured),
            // Served somewhere in the pool, but no fresh lapse measurement.
            (&pool_serves_terra, PlanWitness::Unmeasured),
            // Fresh `free`, but both models are novel to the whole pool.
            (&none, PlanWitness::FreshUnentitled),
            // A fresh paid plan outranks every breadth witness.
            (&pool_serves_terra, PlanWitness::FreshEntitled),
        ] {
            let signal = classify(EntitlementEvidence {
                denied_model: "gpt-6-sol",
                served_models: &none,
                denied_models: &denied,
                pool_served_models: pool_served,
                plan,
            });
            assert_eq!(
                signal,
                CodexEntitlementSignal::ModelRefused {
                    model: "gpt-6-sol".to_owned()
                },
                "{pool_served:?} {plan:?}"
            );
            assert!(!signal.benches_account());
        }
    }

    #[test]
    fn plan_entitlement_follows_the_pinned_client_vocabulary() {
        for plan in [
            "plus",
            "pro",
            "prolite",
            "promax",
            "team",
            "self_serve_business_prolite",
            "self_serve_business_usage_based",
            "business",
            "ent26",
            "enterprise_cbp_automation",
            "enterprise_cbp_usage_based",
            "enterprise",
            "hc",
            "edu",
            "education",
            "edu_plus",
            "edu_pro",
            "sci",
            "sci_plus",
            " ProMax ",
        ] {
            assert_eq!(plan_entitlement(plan), Some(true), "{plan}");
        }
        assert_eq!(plan_entitlement("free"), Some(false));
        for plan in ["go", "unknown", "", "pro-plus"] {
            assert_eq!(plan_entitlement(plan), None, "{plan}");
        }
        assert_eq!(PlanWitness::default(), PlanWitness::Unmeasured);
        assert_eq!(PlanWitness::FreshEntitled.as_str(), "fresh_entitled");
    }

    /// BEY-7181: the typed `model_not_found` code is an entitlement refusal
    /// on 400 and 403; any other typed code is not, whatever its message says;
    /// the predecessor untyped ChatGPT-account body still is.
    #[test]
    fn typed_model_not_found_replaces_the_prose_needle() {
        let typed = r#"{"error":{"code":"model_not_found","message":"The model gpt-6.1-terra does not exist or you do not have access to it."}}"#;
        let legacy = r#"{"detail":"The 'gpt-5.6-sol' model is not supported when using Codex with a ChatGPT account."}"#;
        let other_code = r#"{"error":{"code":"invalid_request","message":"model is not supported with your ChatGPT account; upgrade"}}"#;
        for status in [400, 403] {
            assert!(is_entitlement_refusal(status, typed), "{status}");
            assert!(is_entitlement_refusal(status, legacy), "{status}");
            assert!(!is_entitlement_refusal(status, other_code), "{status}");
            assert!(!is_entitlement_refusal(
                status,
                r#"{"error":{"code":"flex_unavailable"}}"#
            ));
            assert!(!is_entitlement_refusal(status, "not json at all"));
        }
        for status in [401, 404, 429, 500] {
            assert!(!is_entitlement_refusal(status, typed), "{status}");
            assert!(!is_entitlement_refusal(status, legacy), "{status}");
        }
    }

    #[test]
    fn serving_a_different_model_does_not_bench_on_one_refusal() {
        // Prove the detector can fail: an account healthily serving one model
        // and refused a DIFFERENT one is a tier mismatch, not a lapse.
        let served = set(&["gpt-5.6-codex"]);
        let denied = set(&["gpt-5.6-sol"]);
        let signal = classify(EntitlementEvidence {
            denied_model: "gpt-5.6-sol",
            served_models: &served,
            denied_models: &denied,
            pool_served_models: &served,
            plan: PlanWitness::Unmeasured,
        });
        assert!(
            !signal.benches_account(),
            "an out-of-tier refusal must not bench an account that is serving"
        );
    }

    #[test]
    fn unobserved_is_the_default_and_never_benches() {
        let signal = CodexEntitlementSignal::default();
        assert_eq!(signal, CodexEntitlementSignal::Unobserved);
        assert!(!signal.benches_account());
        assert_eq!(signal.as_str(), "unobserved");
    }

    #[test]
    fn previously_served_outranks_multi_model() {
        // Both witnesses available: the stronger one is reported.
        let served = set(&["gpt-5.6-sol"]);
        let denied = set(&["gpt-5.6-sol", "gpt-5.6-codex"]);
        let signal = classify(EntitlementEvidence {
            denied_model: "gpt-5.6-sol",
            served_models: &served,
            denied_models: &denied,
            pool_served_models: &served,
            plan: PlanWitness::Unmeasured,
        });
        assert_eq!(
            signal.witness().map(AccountRefusalWitness::as_str),
            Some("previously_served")
        );
    }

    #[test]
    fn fresh_paid_plan_keeps_refusal_model_scoped_even_with_lapse_witness() {
        for served in [set(&["gpt-6-astra"]), BTreeSet::new()] {
            let denied = set(&["gpt-6-astra", "gpt-5.6-sol"]);
            let signal = classify(EntitlementEvidence {
                denied_model: "gpt-6-astra",
                served_models: &served,
                denied_models: &denied,
                pool_served_models: &served,
                plan: PlanWitness::FreshEntitled,
            });
            assert_eq!(
                signal,
                CodexEntitlementSignal::ModelRefused {
                    model: "gpt-6-astra".to_owned()
                }
            );
            assert!(!signal.benches_account());
        }
    }
}
