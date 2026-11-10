//! The contracts §8 refusal taxonomy (HVT-WORKER-02, HVT-EDGE-03): the
//! refusal codes with their HTTP status and retryability, and the refusal
//! document.
//!
//! Moved behaviour-preserving from the attempt executor's
//! `hv-node-runtime::attempt::refusal` (the crate root of the imported
//! `throttle-worker` crate), which re-exports [`RefusalCode`] and
//! [`RefusalDoc`] at their old paths; the executor's typed `WorkerRefusal`
//! stays there and maps onto these codes. Two other copies remain
//! (port-architecture worker.md §5, C27). The edge's dispatch-time subset,
//! `throttle::execution_grant::DispatchRefusal`, differs in its variant set,
//! order and methods, so it is not unified yet; its tests pin the delta. The
//! platform's `ExecutionRefusalCode` adds control-plane codes and a signed
//! epoch.

use serde::{Deserialize, Serialize};

pub use crate::ident::OwnerCode;

/// Shared refusal spellings for transports outside the contracts §8 worker table.
pub mod codes {
    /// A bearer or proof was presented to a socket admitted by OS credentials.
    pub const LOCAL_SOCKET_CREDENTIAL_PRESENTED: &str = "local_socket_credential_presented";
}

/// A team usage window exceeds its registered bound (HTTP 400, BEY-7686).
pub const USAGE_WINDOW_TOO_WIDE: &str = "usage_window_too_wide";

/// The refusal codes of contracts §8, with their HTTP status and retryability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCode {
    Unauthenticated,
    AuthorityForbidden,
    ProfileUnqualified,
    RevisionConflict,
    StaleEpoch,
    GrantExpired,
    GrantRevoked,
    CapacityWait,
    BudgetExhausted,
    AuthorityUnavailable,
    OutcomeUnknown,
    ReceiptConflict,
}

impl RefusalCode {
    /// The HTTP status contracts §8 assigns to the code.
    #[must_use]
    pub fn http_status(self) -> u16 {
        match self {
            Self::Unauthenticated => 401,
            Self::AuthorityForbidden | Self::GrantExpired | Self::GrantRevoked => 403,
            Self::ProfileUnqualified => 422,
            Self::RevisionConflict
            | Self::StaleEpoch
            | Self::OutcomeUnknown
            | Self::ReceiptConflict => 409,
            Self::CapacityWait | Self::BudgetExhausted => 429,
            Self::AuthorityUnavailable => 503,
        }
    }

    /// Whether a caller may retry without new authority (contracts §8).
    #[must_use]
    pub fn retryable(self) -> bool {
        matches!(
            self,
            Self::CapacityWait | Self::BudgetExhausted | Self::AuthorityUnavailable
        )
    }

    /// The wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::AuthorityForbidden => "authority_forbidden",
            Self::ProfileUnqualified => "profile_unqualified",
            Self::RevisionConflict => "revision_conflict",
            Self::StaleEpoch => "stale_epoch",
            Self::GrantExpired => "grant_expired",
            Self::GrantRevoked => "grant_revoked",
            Self::CapacityWait => "capacity_wait",
            Self::BudgetExhausted => "budget_exhausted",
            Self::AuthorityUnavailable => "authority_unavailable",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::ReceiptConflict => "receipt_conflict",
        }
    }
}

/// The refusal document every worker-side refusal renders (contracts §8):
/// `code`, optional `owner_code`, `retryable`, `attempt_id`, `epoch`,
/// `receipt_id`, optional `retry_after`, and safe detail. Never forbidden graph
/// or source details. Surfaces branch on `owner_code`, falling back to `code`,
/// and never on `detail`.
///
/// `RefusalDoc` is `#[serde(deny_unknown_fields)]`, so a reader built BEFORE
/// this field REFUSES a document that carries it.
/// It is still added without a version change, because no release has shipped
/// and every reader is in this workspace and updates with it.
/// After the first public release, an added member follows the versioning
/// policy instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalDoc {
    pub code: RefusalCode,
    /// The refusing owner's word beside the §8 class. This document checks
    /// only the bounded wire shape; a strict consumer checks the registry
    /// (0.14) for the owner's word and class.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub owner_code: Option<OwnerCode>,
    pub retryable: bool,
    pub attempt_id: Option<String>,
    pub epoch: Option<u64>,
    pub receipt_id: Option<String>,
    pub retry_after: Option<u64>,
    pub detail: String,
}

impl RefusalDoc {
    /// Build a document for `code` about `attempt_id`/`epoch`.
    #[must_use]
    pub fn new(code: RefusalCode, attempt_id: &str, epoch: u64, detail: impl Into<String>) -> Self {
        Self {
            code,
            owner_code: None,
            retryable: code.retryable(),
            attempt_id: Some(attempt_id.to_string()),
            epoch: Some(epoch),
            receipt_id: None,
            retry_after: None,
            detail: detail.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The contracts §8 table as literals: wire spelling, HTTP status and
    /// retryability, in declaration order.
    const TABLE: [(RefusalCode, &str, u16, bool); 12] = [
        (RefusalCode::Unauthenticated, "unauthenticated", 401, false),
        (
            RefusalCode::AuthorityForbidden,
            "authority_forbidden",
            403,
            false,
        ),
        (
            RefusalCode::ProfileUnqualified,
            "profile_unqualified",
            422,
            false,
        ),
        (
            RefusalCode::RevisionConflict,
            "revision_conflict",
            409,
            false,
        ),
        (RefusalCode::StaleEpoch, "stale_epoch", 409, false),
        (RefusalCode::GrantExpired, "grant_expired", 403, false),
        (RefusalCode::GrantRevoked, "grant_revoked", 403, false),
        (RefusalCode::CapacityWait, "capacity_wait", 429, true),
        (RefusalCode::BudgetExhausted, "budget_exhausted", 429, true),
        (
            RefusalCode::AuthorityUnavailable,
            "authority_unavailable",
            503,
            true,
        ),
        (RefusalCode::OutcomeUnknown, "outcome_unknown", 409, false),
        (RefusalCode::ReceiptConflict, "receipt_conflict", 409, false),
    ];

    /// The row of `code` in [`TABLE`]. The match is exhaustive, so a code
    /// added to the enum does not compile until the table names it.
    fn row(code: RefusalCode) -> usize {
        match code {
            RefusalCode::Unauthenticated => 0,
            RefusalCode::AuthorityForbidden => 1,
            RefusalCode::ProfileUnqualified => 2,
            RefusalCode::RevisionConflict => 3,
            RefusalCode::StaleEpoch => 4,
            RefusalCode::GrantExpired => 5,
            RefusalCode::GrantRevoked => 6,
            RefusalCode::CapacityWait => 7,
            RefusalCode::BudgetExhausted => 8,
            RefusalCode::AuthorityUnavailable => 9,
            RefusalCode::OutcomeUnknown => 10,
            RefusalCode::ReceiptConflict => 11,
        }
    }

    /// Every code round-trips through serde_json under its snake_case wire
    /// spelling, and its status and retryability are the table's: a renamed
    /// variant, a changed spelling or a changed status is red.
    #[test]
    fn every_code_round_trips_with_its_wire_spelling_status_and_retryability() {
        for (index, (code, wire, status, retryable)) in TABLE.into_iter().enumerate() {
            assert_eq!(row(code), index, "{code:?} is out of table order");
            let json = serde_json::to_string(&code).expect("a refusal code serializes");
            assert_eq!(json, format!("\"{wire}\""), "{code:?}");
            assert_eq!(
                serde_json::from_str::<RefusalCode>(&json).expect("the wire spelling decodes"),
                code
            );
            assert_eq!(code.as_str(), wire, "{code:?}");
            assert_eq!(code.http_status(), status, "{code:?}");
            assert_eq!(code.retryable(), retryable, "{code:?}");
        }
        // Only the snake_case spelling decodes.
        for spelling in ["\"AuthorityForbidden\"", "\"authority-forbidden\"", "\"\""] {
            assert!(
                serde_json::from_str::<RefusalCode>(spelling).is_err(),
                "{spelling} decoded"
            );
        }
    }

    /// The document renders all seven members, decodes back to itself, and
    /// refuses a member it does not know (`deny_unknown_fields`).
    #[test]
    fn a_refusal_document_with_an_unknown_field_is_refused() {
        let doc = RefusalDoc::new(
            RefusalCode::CapacityWait,
            "rr-attempt/a1",
            7,
            "durable requeue",
        );
        assert!(doc.retryable, "the document takes the code's retryability");
        let mut value = serde_json::to_value(&doc).expect("a document serializes");
        assert_eq!(
            value,
            serde_json::json!({
                "code": "capacity_wait",
                "retryable": true,
                "attempt_id": "rr-attempt/a1",
                "epoch": 7,
                "receipt_id": null,
                "retry_after": null,
                "detail": "durable requeue"
            })
        );
        assert_eq!(
            serde_json::from_value::<RefusalDoc>(value.clone()).expect("the document decodes"),
            doc
        );
        value
            .as_object_mut()
            .expect("the document is an object")
            .insert("message".to_owned(), serde_json::json!("smuggled"));
        assert!(
            serde_json::from_value::<RefusalDoc>(value).is_err(),
            "an unknown member was accepted"
        );
    }
}
