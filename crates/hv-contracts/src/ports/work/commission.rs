//! Sealed commission values shared by Work and its readers.
//!
//! These are the existing record types moved from hv-control. Their member
//! types and wire spellings stay unchanged, including the existing String
//! and Vec fields. Validation, digesting, sealing, and state derivation
//! remain in hv-control; this module adds no record writer.

use serde::{Deserialize, Serialize};

use crate::identity::PrincipalRef;

use super::admission::AdmissionPlan;

/// One admission of a sealed TaskSpec revision: the pinned intent that
/// attempts run under (native-work's run of pinned intent).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CommissionId(pub String);

/// What decides whether a candidate is accepted (native-work's
/// AcceptanceContract). It is part of the TaskSpec, so it is versioned with
/// it and sealed with it at admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceContract {
    /// The acceptance criteria, each a stable id or a sentence. At least one.
    pub criteria: Vec<String>,
    /// The independent verifier. It may not be the candidate's producer.
    pub verifier: PrincipalRef,
    /// The authorized receiver, the only principal who records a
    /// disposition. It may not be the candidate's producer.
    pub receiver: PrincipalRef,
    /// How long after a candidate is proposed the receiver may stay silent
    /// before the candidate reads inconclusive; `None` waits indefinitely.
    /// The timeout records no disposition.
    pub decision_timeout_ms: Option<u64>,
}

/// The required outcome and its acceptance contract (native-work's
/// TaskSpec, the fields this cut carries).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSpec {
    /// The required outcome. Not empty.
    pub outcome: String,
    /// The description.
    pub description: String,
    /// The effects attempts under this spec may have, as tool or action
    /// words. Recorded and sealed; enforcement belongs to policy and the
    /// executor.
    pub allowed_effects: Vec<String>,
    /// The acceptance contract.
    pub acceptance: AcceptanceContract,
    /// The admission plan: the producer and verifier envelopes with their
    /// demand per owner, sealed with the spec at admission (L24 A07 as
    /// amended; `docs/contracts/hypervibe-service/work-admission-plan.md`).
    /// Absent on a spec written before plans existed, which then reads
    /// `plan: none`, and absent is its one spelling: a present `null` is
    /// refused. A present plan is checked with the spec
    /// by hv-control; the admission order that reserves it is
    /// Work's and lands with it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub plan: Option<AdmissionPlan>,
}

/// The commission's Work state, derived from the existing record.
/// Acceptance evidence stays separate; only receiver acceptance closes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommissionState {
    /// Admission sealed the spec and work remains open.
    Admitted,
    /// Work waits for a recorded blocker to clear.
    Blocked,
    /// The receiver accepted the latest candidate.
    Closed,
}

/// The sealed intent, acceptance contract, and current Work state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionView {
    /// The TaskSpec sealed at admission, including its optional plan.
    pub spec: TaskSpec,
    /// The acceptance contract from the sealed spec.
    pub acceptance: AcceptanceContract,
    /// The state derived from the commission record.
    pub state: CommissionState,
}
