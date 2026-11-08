//! Observed Claude subscription plan evidence (BEY-6913).
//!
//! # Why
//!
//! A Claude account's config `plan_type` is either declared once when setup
//! imports Claude Code's credential, or the loader's historical `"pro"`
//! default. Neither is the subscription the provider reports, so a Max 20x
//! account could render as `pro` indefinitely. This module holds the
//! provider-reported evidence that status shows in preference to the config
//! value: Claude Code's `claudeAiOauth.subscriptionType` / `rateLimitTier`,
//! recorded when setup imports that same credential, and the Anthropic OAuth
//! profile's `organization.organization_type` / `organization.rate_limit_tier`,
//! recorded whenever the daemon's startup or access-recovery lifecycle fetches
//! the profile, and (BEY-7182) the `oauth_account.organization_type` /
//! `oauth_account.organization_rate_limit_tier` of Claude Code's
//! `GET /api/claude_cli/bootstrap`, which the usage poller reads at a long
//! interval and records under its own `bootstrap` source.
//!
//! # Provider shape (MEASURED)
//!
//! Claude Code 2.1.311's own profile consumer (installed client bundle) maps
//! `organization_type` through `claude_max`→`max`, `claude_pro`→`pro`,
//! `claude_enterprise`→`enterprise`, `claude_team`→`team`, reads
//! `organization.rate_limit_tier` (for example `default_claude_max_20x`), and
//! writes both into the credential fields setup imports. Normalisation here
//! uses the same table, so both sources agree.
//!
//! # Authority
//!
//! Display evidence only, stored on the account's durable `AccountState`
//! (DM-STATE v4, additive). It never changes routing, admission, cooldowns,
//! billing state or money, and it never rewrites the config `plan_type`: a
//! disagreement is shown to the operator, who corrects the config.

use serde::{Deserialize, Serialize};

pub use crate::oauth::{bounded_plan_token, PLAN_TOKEN_MAX_BYTES};

/// Where an observation came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlanObservationSource {
    /// Claude Code's credential file, read when setup imported that credential.
    CredentialFile,
    /// The Anthropic OAuth profile fetched by the daemon lifecycle.
    OauthProfile,
    /// BEY-7182: Claude Code's `/api/claude_cli/bootstrap` `oauth_account`
    /// object, read by the usage poller. A distinct source: its tier is never
    /// relabelled as profile evidence.
    Bootstrap,
    /// A source written by a newer daemon, or a damaged record; older readers
    /// keep the reading.
    #[default]
    #[serde(other)]
    Unknown,
}

/// The newest observed Claude subscription plan for one account.
///
/// Both plan fields are always serialized (as `null` when unknown) so the
/// `/status` object has a fixed shape. Every field decodes with a default, so
/// a damaged record degrades to unknown evidence instead of failing the whole
/// durable state document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudePlanObservation {
    /// Normalised subscription type: `max`, `pro`, `team`, `enterprise`, or
    /// the provider's own token.
    #[serde(default)]
    pub subscription_type: Option<String>,
    /// The rate-limit tier, for example `default_claude_max_20x`.
    #[serde(default)]
    pub rate_limit_tier: Option<String>,
    /// Epoch milliseconds of the observation (0 when a damaged record lost it).
    #[serde(default)]
    pub observed_at_ms: u64,
    #[serde(default)]
    pub source: PlanObservationSource,
}

impl ClaudePlanObservation {
    /// Evidence from Claude Code's credential file. `None` when the file
    /// reports neither field in a well-formed shape.
    pub fn from_credential_file(
        subscription_type: Option<&str>,
        rate_limit_tier: Option<&str>,
        observed_at_ms: u64,
    ) -> Option<Self> {
        let subscription_type = subscription_type.and_then(normalize_subscription_type);
        let rate_limit_tier = rate_limit_tier.and_then(bounded_plan_token);
        if subscription_type.is_none() && rate_limit_tier.is_none() {
            return None;
        }
        Some(Self {
            subscription_type,
            rate_limit_tier,
            observed_at_ms,
            source: PlanObservationSource::CredentialFile,
        })
    }

    /// The record one Anthropic OAuth profile read produces, or `None` when
    /// that read changes nothing.
    ///
    /// The profile's own `rate_limit_tier` is authoritative, so an upgrade or
    /// downgrade between Max tiers replaces a stored tier immediately. When the
    /// profile omits the tier but reports the same subscription as a `prior`
    /// record that has one, the prior record is kept untouched (`None`): its
    /// tier keeps its original source and observation time instead of being
    /// restamped as fresh profile evidence. A changed subscription without a
    /// tier records no tier, so a stale tier never survives a plan change. A
    /// malformed plan token is also `None`.
    pub fn from_oauth_profile(
        plan: &str,
        rate_limit_tier: Option<&str>,
        prior: Option<&Self>,
        observed_at_ms: u64,
    ) -> Option<Self> {
        Self::from_provider_read(
            PlanObservationSource::OauthProfile,
            plan,
            rate_limit_tier,
            prior,
            observed_at_ms,
        )
    }

    /// BEY-7182: the record one `/api/claude_cli/bootstrap` read produces
    /// (`oauth_account.organization_type` and
    /// `oauth_account.organization_rate_limit_tier`), under the distinct
    /// [`PlanObservationSource::Bootstrap`] source. The carry and malformed
    /// rules are those of [`Self::from_oauth_profile`]: a tierless read for
    /// the same subscription leaves a tiered prior record untouched, so a
    /// profile tier is never restamped as bootstrap evidence either.
    pub fn from_bootstrap(
        organization_type: &str,
        organization_rate_limit_tier: Option<&str>,
        prior: Option<&Self>,
        observed_at_ms: u64,
    ) -> Option<Self> {
        Self::from_provider_read(
            PlanObservationSource::Bootstrap,
            organization_type,
            organization_rate_limit_tier,
            prior,
            observed_at_ms,
        )
    }

    fn from_provider_read(
        source: PlanObservationSource,
        plan: &str,
        rate_limit_tier: Option<&str>,
        prior: Option<&Self>,
        observed_at_ms: u64,
    ) -> Option<Self> {
        let subscription_type = normalize_subscription_type(plan)?;
        let rate_limit_tier = rate_limit_tier.and_then(bounded_plan_token);
        let carries_prior_tier = rate_limit_tier.is_none()
            && prior.is_some_and(|prior| {
                prior.rate_limit_tier.is_some()
                    && prior.subscription_type.as_deref() == Some(subscription_type.as_str())
            });
        if carries_prior_tier {
            return None;
        }
        Some(Self {
            subscription_type: Some(subscription_type),
            rate_limit_tier,
            observed_at_ms,
            source,
        })
    }
}

/// Normalise a subscription token with Claude Code's own table
/// (case-insensitive): `claude_max`/`max` → `max`, `claude_pro`/`pro` → `pro`,
/// `claude_team`/`team` → `team`, `claude_enterprise`/`enterprise` →
/// `enterprise`; anything else is kept as the provider's own bounded token.
pub fn normalize_subscription_type(raw: &str) -> Option<String> {
    let token = bounded_plan_token(raw)?;
    let known = match token.to_ascii_lowercase().as_str() {
        "max" | "claude_max" => Some("max"),
        "pro" | "claude_pro" => Some("pro"),
        "team" | "claude_team" => Some("team"),
        "enterprise" | "claude_enterprise" => Some("enterprise"),
        _ => None,
    };
    Some(known.map_or(token, str::to_owned))
}

/// The Claude Max multiplier a rate-limit tier names (`_20x` / `_5x` suffix).
pub fn max_multiplier(rate_limit_tier: &str) -> Option<&'static str> {
    if rate_limit_tier.ends_with("_20x") {
        Some("20x")
    } else if rate_limit_tier.ends_with("_5x") {
        Some("5x")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BEY-6913: normalisation uses Claude Code's measured table for every
    /// known plan and keeps any other well-formed provider token unchanged.
    #[test]
    fn plan_observed_normalises_subscription_types() {
        for (raw, normalised) in [
            ("claude_max", "max"),
            ("MAX", "max"),
            ("claude_pro", "pro"),
            (" pro ", "pro"),
            ("claude_team", "team"),
            ("Team", "team"),
            ("claude_enterprise", "enterprise"),
            ("enterprise", "enterprise"),
            ("claude_free_trial", "claude_free_trial"),
        ] {
            assert_eq!(
                normalize_subscription_type(raw).as_deref(),
                Some(normalised),
                "{raw}"
            );
        }
        assert_eq!(normalize_subscription_type(""), None);
    }

    /// BEY-6913: provider bytes that could steer a terminal or break TOML
    /// quoting, or that are implausibly long, are not plan tokens.
    #[test]
    fn plan_observed_refuses_malformed_tokens() {
        assert_eq!(
            bounded_plan_token("default_claude_max_20x").as_deref(),
            Some("default_claude_max_20x")
        );
        assert_eq!(bounded_plan_token("max\u{1b}[31m"), None);
        assert_eq!(bounded_plan_token("max\"\nplan_type = \"pro"), None);
        assert_eq!(
            bounded_plan_token(&"m".repeat(PLAN_TOKEN_MAX_BYTES)).map(|t| t.len()),
            Some(64)
        );
        assert_eq!(
            bounded_plan_token(&"m".repeat(PLAN_TOKEN_MAX_BYTES + 1)),
            None
        );
        assert_eq!(max_multiplier("default_claude_max_20x"), Some("20x"));
        assert_eq!(max_multiplier("default_claude_max_5x"), Some("5x"));
        assert_eq!(max_multiplier("default_claude_ai"), None);
    }

    /// BEY-6913: credential-file evidence keeps whichever field is present
    /// and is absent only when neither is.
    #[test]
    fn plan_observed_from_credential_file_keeps_each_present_field() {
        let both = ClaudePlanObservation::from_credential_file(
            Some("max"),
            Some("default_claude_max_20x"),
            7,
        )
        .expect("both fields observed");
        assert_eq!(both.subscription_type.as_deref(), Some("max"));
        assert_eq!(
            both.rate_limit_tier.as_deref(),
            Some("default_claude_max_20x")
        );
        assert_eq!(both.observed_at_ms, 7);
        assert_eq!(both.source, PlanObservationSource::CredentialFile);

        let tier_only =
            ClaudePlanObservation::from_credential_file(None, Some("default_claude_max_5x"), 7)
                .expect("the tier alone is evidence");
        assert_eq!(tier_only.subscription_type, None);

        assert_eq!(
            ClaudePlanObservation::from_credential_file(None, None, 7),
            None
        );
        assert_eq!(
            ClaudePlanObservation::from_credential_file(Some(" "), Some("\u{7}"), 7),
            None
        );
    }

    /// BEY-6913: the profile's own tier replaces an imported tier in both
    /// directions (5x upgraded to 20x, 20x downgraded to 5x), stamped as
    /// fresh profile evidence.
    #[test]
    fn plan_observed_from_oauth_profile_takes_the_profiles_own_tier() {
        let imported_5x = ClaudePlanObservation::from_credential_file(
            Some("max"),
            Some("default_claude_max_5x"),
            1,
        )
        .unwrap();
        let upgraded = ClaudePlanObservation::from_oauth_profile(
            "claude_max",
            Some("default_claude_max_20x"),
            Some(&imported_5x),
            2,
        )
        .expect("a tier change is new evidence");
        assert_eq!(upgraded.subscription_type.as_deref(), Some("max"));
        assert_eq!(
            upgraded.rate_limit_tier.as_deref(),
            Some("default_claude_max_20x")
        );
        assert_eq!(upgraded.observed_at_ms, 2);
        assert_eq!(upgraded.source, PlanObservationSource::OauthProfile);

        let downgraded = ClaudePlanObservation::from_oauth_profile(
            "claude_max",
            Some("default_claude_max_5x"),
            Some(&upgraded),
            3,
        )
        .expect("a tier change is new evidence");
        assert_eq!(
            downgraded.rate_limit_tier.as_deref(),
            Some("default_claude_max_5x")
        );
        assert_eq!(downgraded.observed_at_ms, 3);
    }

    /// BEY-6913: a profile that omits the tier never restamps a prior tier
    /// as fresh profile evidence. For the same subscription the prior record
    /// stays untouched; for a changed subscription no tier is carried.
    #[test]
    fn plan_observed_from_oauth_profile_never_restamps_a_carried_tier() {
        let imported = ClaudePlanObservation::from_credential_file(
            Some("max"),
            Some("default_claude_max_20x"),
            1,
        )
        .unwrap();
        assert_eq!(
            ClaudePlanObservation::from_oauth_profile("claude_max", None, Some(&imported), 2),
            None,
            "the imported record keeps its own source and observation time"
        );

        let changed =
            ClaudePlanObservation::from_oauth_profile("claude_pro", None, Some(&imported), 3)
                .expect("a plan change is new evidence");
        assert_eq!(changed.subscription_type.as_deref(), Some("pro"));
        assert_eq!(changed.rate_limit_tier, None);
        assert_eq!(changed.source, PlanObservationSource::OauthProfile);

        let first = ClaudePlanObservation::from_oauth_profile("claude_team", None, None, 4)
            .expect("a first observation is evidence");
        assert_eq!(first.subscription_type.as_deref(), Some("team"));
        assert_eq!(first.rate_limit_tier, None);

        assert_eq!(
            ClaudePlanObservation::from_oauth_profile("", None, Some(&imported), 5),
            None
        );
        let malformed_tier =
            ClaudePlanObservation::from_oauth_profile("claude_pro", Some("tier\u{1b}[2J"), None, 6)
                .unwrap();
        assert_eq!(malformed_tier.rate_limit_tier, None);
    }

    /// BEY-6913: the persisted and `/status` shape — four keys, kebab-case
    /// source, explicit nulls — forward compatibility for a newer source, and
    /// a damaged record that degrades instead of failing to decode.
    #[test]
    fn plan_observed_wire_shape_is_fixed() {
        let observed = ClaudePlanObservation::from_oauth_profile(
            "claude_max",
            Some("default_claude_max_20x"),
            None,
            1_761_000_000_000,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(observed).unwrap(),
            serde_json::json!({
                "subscription_type": "max",
                "rate_limit_tier": "default_claude_max_20x",
                "observed_at_ms": 1_761_000_000_000_u64,
                "source": "oauth-profile",
            })
        );
        let file = ClaudePlanObservation::from_credential_file(Some("pro"), None, 5).unwrap();
        assert_eq!(
            serde_json::to_value(file).unwrap(),
            serde_json::json!({
                "subscription_type": "pro",
                "rate_limit_tier": null,
                "observed_at_ms": 5,
                "source": "credential-file",
            })
        );

        let future: ClaudePlanObservation = serde_json::from_value(serde_json::json!({
            "subscription_type": "max",
            "observed_at_ms": 9,
            "source": "some-later-source",
        }))
        .expect("a newer source decodes");
        assert_eq!(future.source, PlanObservationSource::Unknown);
        assert_eq!(future.rate_limit_tier, None);

        let damaged: ClaudePlanObservation =
            serde_json::from_value(serde_json::json!({"subscription_type": "max"}))
                .expect("a record missing its stamp and source still decodes");
        assert_eq!(damaged.observed_at_ms, 0);
        assert_eq!(damaged.source, PlanObservationSource::Unknown);
    }

    /// BEY-7182: bootstrap evidence carries its own `bootstrap` source on the
    /// wire, is never labelled `oauth-profile`, and follows the profile's
    /// carry rule, so neither source restamps the other's tier.
    #[test]
    fn plan_observed_bootstrap_is_a_distinct_source() {
        let bootstrap = ClaudePlanObservation::from_bootstrap(
            "claude_max",
            Some("default_claude_max_20x"),
            None,
            11,
        )
        .expect("a first bootstrap read is evidence");
        assert_eq!(bootstrap.source, PlanObservationSource::Bootstrap);
        assert_eq!(bootstrap.subscription_type.as_deref(), Some("max"));
        assert_eq!(
            serde_json::to_value(&bootstrap).unwrap()["source"],
            serde_json::json!("bootstrap")
        );
        let decoded: ClaudePlanObservation =
            serde_json::from_value(serde_json::to_value(&bootstrap).unwrap()).unwrap();
        assert_eq!(decoded, bootstrap);

        let profile = ClaudePlanObservation::from_oauth_profile(
            "claude_max",
            Some("default_claude_max_5x"),
            None,
            12,
        )
        .unwrap();
        assert_eq!(
            ClaudePlanObservation::from_bootstrap("claude_max", None, Some(&profile), 13),
            None,
            "a tierless bootstrap read never restamps the profile tier"
        );
        assert_eq!(
            ClaudePlanObservation::from_oauth_profile("claude_max", None, Some(&bootstrap), 14),
            None,
            "a tierless profile read never restamps the bootstrap tier"
        );
        let changed = ClaudePlanObservation::from_bootstrap(
            "claude_team",
            Some("tier\u{7}"),
            Some(&profile),
            15,
        )
        .expect("a plan change is new evidence");
        assert_eq!(changed.source, PlanObservationSource::Bootstrap);
        assert_eq!(changed.rate_limit_tier, None, "a malformed tier is unknown");
        assert_eq!(
            ClaudePlanObservation::from_bootstrap("", None, None, 16),
            None
        );
    }
}
