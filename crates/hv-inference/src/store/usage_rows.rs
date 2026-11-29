//! The team usage read's rows (team wave PR 8, migrations 0009 and 0010):
//! what both adapters bind and read for `GET /hv.inference/1/usage/team`.
//!
//! - [`QuotaObservationRow`]: one `hv_inference.quota_observations` row
//!   (DM-HVI-QUOTA-OBSERVATION), written by the quota poller.
//! - [`UsageReadRow`]: one `hv_inference.usage_reads` audit row
//!   (DM-HVI-USAGE-READ), written in the read's own transaction.
//! - [`SnapshotRequest`]: what one read asks the store for.
//!
//! The snapshot joins a usage fact to its request record by the fact's
//! `request_id` (PR 6's 0006). The member is the request record's stamped
//! principal (PR 5's DM-HVI-REQUEST), never the fact's `user_id` and never a
//! body member. The commission and turn key of a request are read from its
//! recorded `Attribution` (`commission`, once the port carries it, and
//! `turn_key`), and from the fact's own `commission` and `turn_key` columns:
//! display and filter only, never keys.

// The row helpers serve the adapters, which are behind their features.
#![cfg_attr(not(any(test, feature = "sqlite", feature = "pg")), allow(dead_code))]

use hv_contracts::ident::Id;
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::RequestClass;
use hv_contracts::ports::inference::Usage;

use super::{require_uuid, StoreError};
use crate::usage::allocation::ClassTokens;
use crate::usage::document::{FactBasis, RequestRoute};

/// The most requests one read takes from a window: one more marks the window
/// too wide for one document, refused rather than served in part.
pub const REQUESTS_PIN: usize = 100_000;

/// The most facts one read takes from a window, at the same bound.
pub const FACTS_PIN: usize = 400_000;

/// The most subscription uses and meter readings one read takes from a fee
/// period: one more leaves every allocated share unknown.
pub const PERIOD_PIN: usize = 400_000;

/// The most pool and meter pairs a quota-movement read reports.
pub const QUOTA_PAIRS_PIN: usize = 64;

/// The meters a quota observation names (the port's `QuotaWindow`).
pub const QUOTA_KINDS: [&str; 2] = ["five_hour", "seven_day"];

/// One quota reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaObservationRow {
    /// The organization (a canonical uuid).
    pub organization_id: String,
    /// The pool.
    pub pool: String,
    /// One of [`QUOTA_KINDS`].
    pub kind: String,
    /// When it was observed, microseconds since the epoch.
    pub observed_at_us: i64,
    /// The utilisation in parts per million; `None` when the observation
    /// carried none.
    pub utilisation_ppm: Option<u32>,
    /// Which transport observed it.
    pub source: String,
}

/// One served read, for the audit table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageReadRow {
    /// The read's id (a canonical uuid).
    pub read_id: String,
    /// When it was served, microseconds since the epoch.
    pub read_at_us: i64,
    /// The introspected person who read.
    pub reader_principal_id: String,
    /// The organization read.
    pub organization_id: String,
    /// The session's role: `member`, `admin` or `owner`.
    pub role: String,
    /// The window's start, microseconds since the epoch.
    pub window_from_us: i64,
    /// The window's end, exclusive.
    pub window_to_us: i64,
    /// The commission filter, when one was given.
    pub commission: Option<String>,
    /// The watermark served.
    pub facts_through: u64,
}

impl UsageReadRow {
    /// Refuse a row the store would refuse, before any statement.
    pub fn validate(&self) -> Result<(), StoreError> {
        require_uuid("read", &self.read_id)?;
        require_uuid("organization", &self.organization_id)
    }
}

/// What one read asks the store for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRequest {
    /// The organization (a canonical uuid).
    pub organization_id: String,
    /// The window `[from_us, to_us)`.
    pub from_us: i64,
    /// The window's exclusive end.
    pub to_us: i64,
    /// The UTC day whose burn row the document echoes, `YYYY-MM-DD`.
    pub budget_day: String,
    /// The fee period `[from, to)` the allocation reads, when one is entered.
    pub period: Option<(i64, i64)>,
    /// The allocation meter, `inference.usage.allocation_meter`.
    pub allocation_meter: String,
}

impl SnapshotRequest {
    /// Refuse a request the store would not bind.
    pub fn validate(&self) -> Result<(), StoreError> {
        require_uuid("organization", &self.organization_id)?;
        if self.to_us <= self.from_us {
            return Err(StoreError::InvalidInput("the window is empty".to_owned()));
        }
        if !QUOTA_KINDS.contains(&self.allocation_meter.as_str()) {
            return Err(StoreError::InvalidInput(format!(
                "allocation meter {:?} is not one of {QUOTA_KINDS:?}",
                self.allocation_meter
            )));
        }
        Ok(())
    }
}

impl QuotaObservationRow {
    /// Refuse a row the store would refuse, before any statement.
    pub fn validate(&self) -> Result<(), StoreError> {
        require_uuid("organization", &self.organization_id)
    }
}

/// A non-negative count, or unknown.
pub(crate) fn count(value: Option<i64>) -> Option<u64> {
    value.and_then(|value| u64::try_from(value).ok())
}

/// The request record's stamped principal, when it names one this contract
/// can carry: a person, or a machine (a benchmark campaign's trial is
/// stamped with its campaign's machine, migration 0017).
pub(crate) fn principal(
    kind: Option<&str>,
    id: Option<&str>,
    organization_id: &str,
) -> Option<PrincipalRef> {
    let kind = match kind? {
        "person" => PrincipalKind::Person,
        "machine" => PrincipalKind::Machine,
        _ => return None,
    };
    Some(PrincipalRef {
        kind,
        id: Id::new(id?).ok()?,
        org: Id::new(organization_id).ok()?,
    })
}

/// `served` or `refused`; anything else is not a request this read counts.
pub(crate) fn route(text: &str) -> Option<RequestRoute> {
    match text {
        "served" => Some(RequestRoute::Served),
        "refused" => Some(RequestRoute::Refused),
        _ => None,
    }
}

/// A fact's recorded basis.
pub(crate) fn basis(text: Option<&str>) -> Option<FactBasis> {
    match text? {
        "overflow_list_price" => Some(FactBasis::OverflowListPrice),
        "subscription" => Some(FactBasis::Subscription),
        _ => None,
    }
}

/// A fact's request class, in the port's vocabulary; a store label the port
/// does not name reads as unknown.
pub(crate) fn request_class(text: Option<&str>) -> Option<RequestClass> {
    serde_json::from_value(serde_json::Value::String(text?.to_owned())).ok()
}

/// The commission and turn key a recorded `Attribution` names: display and
/// filter members, never keys.
pub(crate) fn attribution_members(attribution: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(value) =
        attribution.and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
    else {
        return (None, None);
    };
    let member = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty() && text.len() <= hv_contracts::ident::ID_MAX_BYTES)
            .map(str::to_owned)
    };
    (member("commission"), member("turn_key"))
}

/// The tokens of a fact row, by the four counts and reasoning.
pub(crate) fn usage(
    input: Option<i64>,
    output: Option<i64>,
    cache_read: Option<i64>,
    cache_write: Option<i64>,
    reasoning: Option<i64>,
) -> Usage {
    Usage {
        input_tokens: count(input),
        output_tokens: count(output),
        cache_read_tokens: count(cache_read),
        cache_write_tokens: count(cache_write),
        reasoning_tokens: count(reasoning),
    }
}

/// The estimator's four classes of a fact row.
pub(crate) fn class_tokens(
    input: Option<i64>,
    cache_read: Option<i64>,
    cache_write: Option<i64>,
    output: Option<i64>,
) -> ClassTokens {
    ClassTokens {
        input: count(input),
        cache_read: count(cache_read),
        cache_write: count(cache_write),
        output: count(output),
    }
}

/// A stored utilisation, in parts per million, when it is one.
pub(crate) fn ppm(value: Option<i64>) -> Option<u32> {
    value
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value <= 1_000_000)
}

/// The owner's settlement vocabulary as the usage document states it.
pub(crate) fn settlement(value: Option<&str>) -> Option<crate::usage::document::Settlement> {
    use crate::usage::document::Settlement;
    match value {
        Some("known") => Some(Settlement::Settled),
        Some("pending") => Some(Settlement::Pending),
        Some("unknown") => Some(Settlement::Unknown),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORG: &str = "00000000-0000-4000-8000-0000000000a1";

    /// VIBE-3730: a campaign trial's request record is stamped with its
    /// campaign's machine principal (migration 0017); the usage read carries
    /// it, so the campaign has a row of its own. A kind this contract does
    /// not know still names no one.
    #[test]
    fn a_machine_stamp_names_its_machine_principal() {
        assert_eq!(
            principal(Some("machine"), Some("campaign-atlas"), ORG),
            Some(PrincipalRef {
                kind: PrincipalKind::Machine,
                id: Id::new("campaign-atlas").unwrap(),
                org: Id::new(ORG).unwrap(),
            })
        );
        assert_eq!(principal(Some("service"), Some("x"), ORG), None);
        assert_eq!(principal(None, Some("oidc-ana"), ORG), None);
        assert_eq!(principal(Some("machine"), None, ORG), None);
    }

    #[test]
    fn the_stamp_and_the_attribution_members_are_read_without_inventing_any() {
        assert_eq!(
            principal(Some("person"), Some("oidc-ana"), ORG).map(|p| p.id.as_str().to_owned()),
            Some("oidc-ana".to_owned())
        );
        assert_eq!(principal(None, Some("oidc-ana"), ORG), None);
        assert_eq!(principal(Some("device"), Some("m"), ORG), None);
        assert_eq!(
            attribution_members(Some(
                r#"{"commission":"run-1","turn_key":"t-1","agent":null}"#
            )),
            (Some("run-1".to_owned()), Some("t-1".to_owned()))
        );
        assert_eq!(attribution_members(Some("not json")), (None, None));
        assert_eq!(attribution_members(None), (None, None));
        assert_eq!(basis(Some("subscription")), Some(FactBasis::Subscription));
        assert_eq!(basis(Some("paid")), None);
        assert_eq!(request_class(Some("main")), Some(RequestClass::Main));
        assert_eq!(request_class(Some("side_reply")), None);
        assert_eq!(count(Some(-1)), None);
        assert_eq!(ppm(Some(1_000_001)), None);
        assert_eq!(route("served"), Some(RequestRoute::Served));
    }
}
