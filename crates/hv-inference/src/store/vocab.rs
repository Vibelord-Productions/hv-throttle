//! The store's closed vocabularies, as Rust twins of the migration CHECKs.
//!
//! Each label list here is read back out of both dialects' migration files by
//! the tests below, so a label added to one side only fails the build's
//! tests. The three tokenomics vocabularies of 0002 are typed
//! ([`RequestClass`], [`CapacityClass`], [`ServiceTier`]) with the wire
//! spellings the runtime lane pinned on 2026-11-08 (Linear BEY-7574,
//! BEY-7575); `client_class` is a grammar ([`is_client_class`]), because the
//! runtime's client profile registry owns its list.

/// Historical `provider` CHECK (0001, removed in 0008): the donor's `capacity.provider` labels in enum order. The first
/// four (0002, 0033) are the e39a0c18 baseline's; the last six are donor
/// 0071..0076 (bw-tools #921), pinned at bw-tools b27fb42366, a declared
/// deviation from that baseline (postgres/0001's header). This is not the
/// current provider admission list; the runtime catalogue owns that decision.
pub const PROVIDERS: &[&str] = &[
    "anthropic",
    "openai",
    "kimi",
    "deepseek",
    "google",
    "xai",
    "alibaba",
    "minimax",
    "mistral",
    "meta",
];

/// `kind`: the donor's `usage.fact_kind`.
pub const FACT_KINDS: &[&str] = &["request", "refusal", "tool_call", "terminal"];

/// `lane` (donor 0033).
pub const USAGE_LANES: &[&str] = &["subscription", "paid", "classifier"];

/// `attribution_grain` (donor 0033 as 0053 widened it).
pub const ATTRIBUTION_GRAINS: &[&str] = &["install-login", "lease-team", "caller", "lease-member"];

/// The five token value states (donor 0054).
pub const TOKEN_VALUE_STATES: &[&str] = &[
    "observed_positive",
    "observed_zero",
    "not_applicable",
    "unknown",
];

/// `model_provenance` (donor 0054).
pub const MODEL_PROVENANCES: &[&str] = &["served", "sent_fallback"];

/// `token_vector` (donor 0054).
pub const TOKEN_VECTORS: &[&str] = &["disjoint", "unsupported"];

macro_rules! closed_vocabulary {
    (
        $(#[$meta:meta])*
        $name:ident { $($variant:ident => $label:literal),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            /// Every label, in the CHECK's order.
            pub const LABELS: &'static [&'static str] = &[$($label),+];

            /// The stored and wire spelling.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $label),+
                }
            }

            /// The value a label names, exactly as stored (case-sensitive).
            pub fn from_label(label: &str) -> Option<Self> {
                match label {
                    $($label => Some($name::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

closed_vocabulary! {
    /// `request_class` (0002, BEY-7574): the edge's 14-value RequestClass.
    /// `None` on a fact means it predates the field; `Unknown` means it was
    /// classified as unknown.
    RequestClass {
        Main => "main",
        Subagent => "subagent",
        Workflow => "workflow",
        Compaction => "compaction",
        Auxiliary => "auxiliary",
        SideReply => "side_reply",
        Title => "title",
        Recap => "recap",
        Review => "review",
        Memory => "memory",
        Prewarm => "prewarm",
        Guardian => "guardian",
        Other => "other",
        Unknown => "unknown",
    }
}

closed_vocabulary! {
    /// `capacity_class` (0002, BEY-7575): the money-authority axis that
    /// `lane` does not carry.
    CapacityClass {
        Subscription => "subscription",
        ApiKey => "api_key",
        Overflow => "overflow",
        Reserved => "reserved",
    }
}

closed_vocabulary! {
    /// `service_tier` (0002, BEY-7575): the forwarded body's tier. Not the
    /// tariff tier vocabulary.
    ServiceTier {
        Standard => "standard",
        Priority => "priority",
        Flex => "flex",
        Batch => "batch",
    }
}

/// The longest `client_class`.
pub const CLIENT_CLASS_MAX_LEN: usize = 64;

/// Whether `value` is a client profile id: 1..=64 characters matching
/// `^[a-z][a-z0-9-]*$` (`facts_client_class_check`).
pub fn is_client_class(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= CLIENT_CLASS_MAX_LEN
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Every closed-vocabulary CHECK of the store with the labels it admits.
pub const VOCABULARY_CHECKS: &[(&str, &[&str])] = &[
    ("facts_provider_check", PROVIDERS),
    ("facts_kind_check", FACT_KINDS),
    ("facts_lane_check", USAGE_LANES),
    ("facts_attribution_grain_check", ATTRIBUTION_GRAINS),
    ("facts_model_provenance_check", MODEL_PROVENANCES),
    ("facts_input_state_check", TOKEN_VALUE_STATES),
    ("facts_cache_write_state_check", TOKEN_VALUE_STATES),
    ("facts_cache_read_state_check", TOKEN_VALUE_STATES),
    ("facts_output_state_check", TOKEN_VALUE_STATES),
    ("facts_reasoning_state_check", TOKEN_VALUE_STATES),
    ("facts_token_vector_check", TOKEN_VECTORS),
    ("facts_request_class_check", RequestClass::LABELS),
    ("facts_capacity_class_check", CapacityClass::LABELS),
    ("facts_service_tier_check", ServiceTier::LABELS),
    (
        "request_class_daily_capacity_class_check",
        CapacityClass::LABELS,
    ),
    (
        "request_class_daily_request_class_check",
        RequestClass::LABELS,
    ),
    (
        "request_class_daily_service_tier_check",
        ServiceTier::LABELS,
    ),
];

/// The quoted labels of the first `IN (...)` after `CONSTRAINT <name>` in
/// `sql`, or `None` when the constraint is not declared there.
pub fn in_list_after(sql: &str, constraint: &str) -> Option<Vec<String>> {
    let needle = format!("CONSTRAINT {constraint}");
    // The token after the name must be CHECK, so a longer name sharing the
    // prefix is never taken for this one.
    let after_name = sql.match_indices(&needle).find_map(|(at, _)| {
        let rest = sql[at + needle.len()..].trim_start();
        rest.starts_with("CHECK").then_some(rest)
    })?;
    let open = after_name.find("IN (")? + "IN (".len();
    let body = &after_name[open..];
    let close = body.find(')')?;
    Some(
        body[..close]
            .split(',')
            .map(|label| label.trim().trim_matches('\'').to_owned())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::migrations::{Dialect, MIGRATIONS};

    /// Each closed vocabulary is the IN list of its CHECK in both dialects'
    /// files, in the same order. Sabotage: add a label to one file's CHECK
    /// (or remove one from a Rust list) and this fails naming the CHECK.
    #[test]
    fn the_vocabulary_twins_are_read_out_of_both_dialects_migrations() {
        for dialect in Dialect::ALL {
            let chain: String = MIGRATIONS.iter().map(|m| m.sql(dialect)).collect();
            for (constraint, labels) in VOCABULARY_CHECKS {
                let found = in_list_after(&chain, constraint)
                    .unwrap_or_else(|| panic!("{dialect:?}: {constraint} is not declared"));
                assert_eq!(&found, labels, "{dialect:?}: {constraint}");
            }
        }
    }

    #[test]
    fn the_typed_vocabularies_round_trip_and_are_case_sensitive() {
        assert_eq!(RequestClass::LABELS.len(), 14);
        for label in RequestClass::LABELS {
            assert_eq!(
                RequestClass::from_label(label).map(RequestClass::as_str),
                Some(*label)
            );
        }
        for label in CapacityClass::LABELS {
            assert_eq!(
                CapacityClass::from_label(label).map(CapacityClass::as_str),
                Some(*label)
            );
        }
        for label in ServiceTier::LABELS {
            assert_eq!(
                ServiceTier::from_label(label).map(ServiceTier::as_str),
                Some(*label)
            );
        }
        assert_eq!(RequestClass::from_label("Main"), None);
        assert_eq!(RequestClass::from_label("classifier"), None);
        assert_eq!(CapacityClass::from_label("paid"), None);
        assert_eq!(ServiceTier::from_label("fast"), None);
    }

    #[test]
    fn client_class_is_a_bounded_name() {
        for good in ["claude-code", "a", "codex-cli-2", &"x".repeat(64)] {
            assert!(is_client_class(good), "{good:?}");
        }
        for bad in [
            "",
            "Claude",
            "claude code",
            "1abc",
            "-abc",
            "a_b",
            "aé",
            &"x".repeat(65),
        ] {
            assert!(!is_client_class(bad), "{bad:?}");
        }
    }

    #[test]
    fn in_list_after_takes_only_the_named_check() {
        let sql = "CONSTRAINT a_check_wide CHECK (x IN ('p', 'q'))\nCONSTRAINT a_check\n CHECK (x IN ('r'))";
        assert_eq!(in_list_after(sql, "a_check"), Some(vec!["r".to_owned()]));
        assert_eq!(in_list_after(sql, "missing_check"), None);
    }
}
