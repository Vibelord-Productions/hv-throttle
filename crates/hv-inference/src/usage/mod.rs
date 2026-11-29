//! Team usage: the read behind `GET /hv.inference/1/usage/team` (team wave
//! spec section 4, PR 8; Linear BEY-7686; owner @hypervibe.throttle-runtime).
//!
//! The route is read-only. It is authorised by the introspected session's
//! organization and role ([`scope`]), bounded by the registered window
//! ([`query`]), and answers the usage document ([`document`]) that
//! [`assemble`](fn@assemble) builds from one snapshot of hv-inference's store and the
//! economics ledger's fee period ([`allocation`]). The two cost bases are two
//! members that nothing adds together, and an unknown figure is absent or
//! `null`, never zero.
//!
//! The pieces here are pure: the composition root reads the snapshot (the
//! store adapters' `team_usage_snapshot`), the economics read and the
//! introspection answer, and maps a [`UsageRefusal`] to its registered row.
//!
//! - `400 usage_window_too_wide` ([`document::WindowTooWide`]): the window
//!   is wider than `inference.usage.team_window_max`, or would carry more
//!   request lines than one document holds. The route clamps nothing.
//! - `400 native_request_invalid`: a malformed query (`NotAdmitted`, the
//!   native route's request-error body).
//! - `404 not_found`: not a session of the team's organization,
//!   one Not found body for an unknown team and another organization's
//!   (HV-31), decided before any store or ledger read.
//! - `503`: the store cannot be read, or its watermark is below one already
//!   served (`Unreachable`; a store inconsistency, never averaged away), or
//!   a fact that states a cost or a pool lacks its capacity or its holder.
//!   A call whose cost is unknown is never a `503`: the document carries it
//!   as an unknown line and its sums are a lower bound (VIBE-3752).

pub mod allocation;
pub mod assemble;
pub mod document;
pub mod query;
pub mod scope;

pub use assemble::{
    advance_watermark, assemble, usage_read, BudgetRecord, EconomicsRead, FactRecord,
    LinesExceeded, QuotaEnds, RequestRecord, UsageSnapshot, WatermarkBackwards, LINES_MAX,
};
pub use document::{TeamUsageDocument, WindowTooWide, TEAM_USAGE_PATH, USAGE_WINDOW_TOO_WIDE};
pub use query::{parse_query, QueryError, UsageQuery};
pub use scope::{reader_scope, scope_for, ReaderScope, NOT_A_MEMBER_DETAIL};

use hv_contracts::identity::introspection::LiveSession;
use hv_contracts::identity::{MembershipRole, PrincipalRef};

/// `inference.usage.allocation_meter`'s default: the seven-day meter.
pub const ALLOCATION_METER_DEFAULT: &str = "seven_day";

/// `inference.usage.allocation_meter`'s values.
pub const ALLOCATION_METERS: [&str; 2] = ["five_hour", "seven_day"];

/// The route's registered settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageLimits {
    /// `inference.usage.team_window_max`, seconds.
    pub window_max_seconds: u64,
    /// `inference.usage.allocation_meter`.
    pub allocation_meter: String,
}

impl Default for UsageLimits {
    fn default() -> Self {
        Self {
            window_max_seconds: query::WINDOW_MAX_DEFAULT_SECS,
            allocation_meter: ALLOCATION_METER_DEFAULT.to_owned(),
        }
    }
}

/// Why the route did not answer a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsageRefusal {
    /// `400 native_request_invalid`, with the detail.
    Invalid(String),
    /// `400 usage_window_too_wide`, with the bound.
    TooWide(WindowTooWide),
    /// `404`: not a session of that organization.
    NotAMember,
    /// `503`: the store's watermark is below one already served.
    WatermarkBackwards(WatermarkBackwards),
    /// `503`: the store or the ledger could not be read.
    Unavailable(String),
}

impl UsageRefusal {
    /// The HTTP status.
    pub fn status(&self) -> u16 {
        match self {
            UsageRefusal::Invalid(_) | UsageRefusal::TooWide(_) => 400,
            UsageRefusal::NotAMember => 404,
            UsageRefusal::WatermarkBackwards(_) | UsageRefusal::Unavailable(_) => 503,
        }
    }

    /// The registered code of the emitting site.
    pub fn code(&self) -> &'static str {
        match self {
            UsageRefusal::Invalid(_) => "native_request_invalid",
            UsageRefusal::TooWide(_) => USAGE_WINDOW_TOO_WIDE,
            UsageRefusal::NotAMember => "not_found",
            UsageRefusal::WatermarkBackwards(_) | UsageRefusal::Unavailable(_) => "unreachable",
        }
    }

    /// The body: the window bound's typed body, or the port's
    /// `InferenceError` for operational errors, and the same Not found bytes
    /// for every team the session cannot read.
    pub fn body(&self) -> Vec<u8> {
        use hv_contracts::ports::inference::InferenceError;
        let error = match self {
            UsageRefusal::TooWide(body) => return serde_json::to_vec(body).unwrap_or_default(),
            UsageRefusal::Invalid(detail) => InferenceError::NotAdmitted {
                reason: format!("native_request_invalid: {detail}"),
            },
            UsageRefusal::NotAMember => {
                return br#"{"error":"not_found","message":"Not found"}"#.to_vec()
            }
            UsageRefusal::WatermarkBackwards(_) | UsageRefusal::Unavailable(_) => {
                InferenceError::Unreachable
            }
        };
        serde_json::to_vec(&error).unwrap_or_default()
    }

    /// The window bound refusal for a query error.
    pub fn from_query(error: QueryError) -> Self {
        match error {
            QueryError::Invalid(detail) => UsageRefusal::Invalid(detail),
            QueryError::TooWide {
                max_window_seconds,
                window_seconds,
            } => UsageRefusal::TooWide(WindowTooWide {
                refusal: USAGE_WINDOW_TOO_WIDE.to_owned(),
                max_window_seconds,
                max_lines: LINES_MAX as u64,
                window_seconds,
                lines: None,
            }),
        }
    }
}

/// Decide the query and the reader before any store read: a malformed or
/// too-wide query is refused first, then a session outside the team.
pub fn admit(
    raw_query: Option<&str>,
    session: &LiveSession,
    limits: &UsageLimits,
) -> Result<(UsageQuery, ReaderScope), UsageRefusal> {
    admit_reader(raw_query, session.principal(), session.role(), limits)
}

/// [`admit`] for the person and role the remote admission stamped from the
/// live introspection answer.
pub fn admit_reader(
    raw_query: Option<&str>,
    principal: &PrincipalRef,
    role: MembershipRole,
    limits: &UsageLimits,
) -> Result<(UsageQuery, ReaderScope), UsageRefusal> {
    let query =
        parse_query(raw_query, limits.window_max_seconds).map_err(UsageRefusal::from_query)?;
    let scope = scope_for(principal, role, query.team.as_str()).ok_or(UsageRefusal::NotAMember)?;
    Ok((query, scope))
}

/// Answer one admitted read from its snapshot: refuse a watermark below one
/// already served, refuse more lines than one document holds, else the
/// document.
pub fn answer(
    query: &UsageQuery,
    scope: &ReaderScope,
    snapshot: &UsageSnapshot,
    economics: &EconomicsRead,
    limits: &UsageLimits,
) -> Result<TeamUsageDocument, UsageRefusal> {
    advance_watermark(snapshot.last_served, snapshot.facts_through)
        .map_err(UsageRefusal::WatermarkBackwards)?;
    // A valuation basis cannot reconstruct capacity authority. Incomplete
    // historical provenance is unavailable rather than attributed to the
    // reader or silently relabelled as overflow. A fact that states nothing
    // of its cost or of where it was served is not that: it is a call whose
    // cost could not be known, and it reads as an unknown line (VIBE-3752).
    if snapshot.facts.iter().any(|fact| {
        (fact.capacity_basis.is_none() && !states_nothing(fact))
            || ((fact.pool.is_some()
                || fact.capacity_basis
                    == Some(hv_contracts::ports::inference::CapacityClass::Subscription))
                && fact.holder.is_none())
    }) {
        return Err(UsageRefusal::Unavailable(
            "a usage fact lacks its capacity basis or pool holder".to_owned(),
        ));
    }
    assemble(query, scope, snapshot, economics, &limits.allocation_meter).map_err(|exceeded| {
        UsageRefusal::TooWide(WindowTooWide {
            refusal: USAGE_WINDOW_TOO_WIDE.to_owned(),
            max_window_seconds: limits.window_max_seconds,
            max_lines: LINES_MAX as u64,
            window_seconds: query.window_seconds(),
            lines: Some(exceeded.lines),
        })
    })
}

/// Whether `fact` states nothing of its cost and nothing of where it was
/// served: no basis, no amount, no pool, and a settlement recorded as
/// unknown. It is what a settlement writes for a call whose cost it could
/// not know and whose capacity nothing recorded (the caller went away after
/// the call was sent). Such a fact may lack its capacity: its line reads
/// unknown, and the sums it is in are a lower bound
/// ([`document::OverflowListPrice`]: no complete figure, the known subtotal,
/// one more unknown request). A fact that states any of these still needs
/// its capacity.
fn states_nothing(fact: &FactRecord) -> bool {
    fact.basis.is_none()
        && fact.pool.is_none()
        && fact.list_micros.is_none()
        && fact.settled_micros.is_none()
        && fact.settlement == Some(document::Settlement::Unknown)
}

#[cfg(test)]
mod tests;
