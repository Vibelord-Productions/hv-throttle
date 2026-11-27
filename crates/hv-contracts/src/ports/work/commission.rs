//! Sealed commission values shared by Work and its readers.
//!
//! These are the existing record types moved from hv-control. Their member
//! types and wire spellings stay unchanged. Validation, digesting, sealing,
//! and state derivation remain in hv-control; this module adds no record
//! writer. The commission is named by the port's bounded
//! [`super::CommissionId`].
//!
//! **Transitional exception (AR-3):** the moved `String` and `Vec<String>`
//! members (`outcome`, `description`, `allowed_effects`, the acceptance
//! `criteria`), like hv-control's record `CommissionId(String)`, are not
//! bounded yet. Bounding them changes stored and wire values, so it waits
//! for a follow-up that first measures the values stored today.

use std::num::NonZeroU32;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

use crate::ident::{Digest, Name, ShortText};
use crate::model::wire_enum;

use crate::identity::PrincipalRef;
use crate::money::MicroDollars;

use super::admission::AdmissionPlan;

/// What decides whether a candidate is accepted (native-work's
/// AcceptanceContract). It is part of the TaskSpec, so it is versioned with
/// it and sealed with it at admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceContract {
    /// The resolved check sealed at task creation. Absence means not sealed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub check: Option<crate::eval::CheckSpec>,
    /// The acceptance criteria, each a stable id or a sentence. At least one.
    pub criteria: Vec<String>,
    /// The independent verifier. It may not be the candidate's producer.
    pub verifier: PrincipalRef,
    /// The authorized receiver, the only principal who records a
    /// disposition. It may not be the candidate's producer.
    pub receiver: PrincipalRef,
    /// How long after a candidate is proposed the receiver may stay silent
    /// before the candidate reads no decision; `None` waits indefinitely.
    /// The timeout records no disposition.
    pub decision_timeout_ms: Option<u64>,
}

/// The required outcome and its acceptance contract (native-work's
/// TaskSpec, the fields this cut carries).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSpec {
    /// The inventory repository sealed at task creation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub repository: Option<crate::ident::Id>,
    /// The base commit sealed at task creation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub base: Option<crate::ports::checkout::GitObjectId>,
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
    /// The commission's inference budget, a sealed term of the commission
    /// beside its acceptance contract (HV-02; registry 0.16's commission
    /// document `budget {inference_micro_usd}`). Absent on a spec without
    /// one, and absent is its one spelling: a present `null` is refused.
    /// Work seals and shows it; spending against it is the inference
    /// owner's admission, not this record's.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub budget: Option<CommissionBudget>,
    /// The commission's deadline, a sealed term (HV-02; the commission
    /// document's `deadline {minutes}`). It bounds the run, from admission;
    /// it is not [`AcceptanceContract::decision_timeout_ms`], which bounds
    /// the receiver's silence after a candidate. Absent is its one
    /// spelling, as for `budget`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub deadline: Option<CommissionDeadline>,
    /// The recipe's pin (EXP-FR-40, S15 r8): the digest of the acceptance
    /// check's profile and command, and the settings profile revision the
    /// recipe was read at, sealed with the commission so its card reads the
    /// recipe as pinned, never as a value that may have moved since. Absent
    /// on a spec sealed without terms, and absent is its one spelling.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub recipe_pin: Option<RecipePin>,
    /// The deadline's instant, Unix milliseconds, fixed at commit (EXP-FR-40,
    /// S15 r8): the commit time plus `deadline.minutes`. Absent on a spec
    /// sealed without a deadline, and absent is its one spelling.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub deadline_at_unix_ms: Option<u64>,
    /// The Work Project this task names as its one accounting Project
    /// (Master section 4.1, A41), or none. It is part of the specification,
    /// so a commission keeps the Project of the revision it sealed; the task
    /// keeps its own scope. Absent on a spec that names none, and absent is
    /// its one spelling: a present `null` is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub project: Option<super::ProjectId>,
}

/// The pin of a commission's recipe (EXP-FR-40): the sealed digest of the
/// recipe's profile and command, and the registered settings revision the
/// recipe was read at, `null` for a recipe that came from a commission file
/// rather than the installation's `commission.recipe` row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipePin {
    /// `sha256:` and the hex SHA-256 of the recipe's canonical bytes
    /// ([`RecipePin::of`]).
    pub digest: Digest,
    /// The settings profile revision the recipe resolved at; `null` when the
    /// recipe was not read from settings.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub settings_revision: Option<u64>,
}

impl RecipePin {
    /// The pin of the recipe `profile` + `argv` read at `settings_revision`.
    /// The digest covers the compact JSON `{"argv":[…],"profile":"…"}` (keys
    /// in sorted order, no whitespace), so the same recipe always digests
    /// the same, whichever path composed it.
    pub fn of(profile: &Name, argv: &[ShortText], settings_revision: Option<u64>) -> RecipePin {
        /// The digested document: its members in sorted order, compact.
        #[derive(Serialize)]
        struct Canonical<'a> {
            argv: &'a [ShortText],
            profile: &'a Name,
        }
        let bytes = serde_json::to_vec(&Canonical { argv, profile }).expect("a recipe serializes");
        let digest = Digest::new(&crate::installation::sha256_digest(&bytes))
            .expect("a sha256 digest is a digest");
        RecipePin {
            digest,
            settings_revision,
        }
    }
}

/// The most a commission's run may spend on inference (HV-02). Positive by
/// construction: [`CommissionBudget::new`] refuses zero, as the decoder
/// does, so no budget this type holds is one its own decoder would refuse
/// (AR-3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionBudget {
    /// Exact micro-dollars, never a float, and positive.
    #[serde(deserialize_with = "positive_micro_usd")]
    inference_micro_usd: MicroDollars,
}

impl CommissionBudget {
    /// A budget of `micros`, or `None` for zero: a commission with nothing
    /// to spend states no budget instead.
    pub fn new(micros: MicroDollars) -> Option<Self> {
        (micros.0 > 0).then_some(Self {
            inference_micro_usd: micros,
        })
    }

    /// The budget, in exact micro-dollars; never zero.
    pub fn inference_micro_usd(self) -> MicroDollars {
        self.inference_micro_usd
    }
}

/// How long a commission's run may take, from its admission (HV-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionDeadline {
    /// Whole minutes, positive.
    pub minutes: NonZeroU32,
}

impl CommissionDeadline {
    /// A deadline of `minutes`.
    pub fn minutes(minutes: NonZeroU32) -> CommissionDeadline {
        CommissionDeadline { minutes }
    }

    /// The deadline's instant when it is fixed at `now_unix_ms`: `now` plus
    /// the minutes (saturating at the end of time). Sealed at commit as
    /// `TaskSpec::deadline_at_unix_ms` and the card's `deadline_at_unix_ms`
    /// (EXP-FR-40).
    pub fn instant_at(self, now_unix_ms: u64) -> u64 {
        let span = u64::from(self.minutes.get()).saturating_mul(60_000);
        now_unix_ms.saturating_add(span)
    }
}

/// A budget's amount, refusing zero: a commission with nothing to spend
/// states no budget instead.
fn positive_micro_usd<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<MicroDollars, D::Error> {
    let micros = MicroDollars::deserialize(deserializer)?;
    if micros.0 == 0 {
        return Err(D::Error::custom(
            "budget.inference_micro_usd must be positive",
        ));
    }
    Ok(micros)
}

wire_enum! {
    /// The commission's Work state, derived from the existing record.
    /// Acceptance evidence stays separate; only receiver acceptance closes it.
    pub enum CommissionState {
        /// Admission sealed the spec and work remains open.
        Admitted = "admitted",
        /// Work waits for a recorded blocker to clear.
        Blocked = "blocked",
        /// The receiver accepted the latest candidate.
        Closed = "closed",
    }
}

/// The sealed intent and the current Work state. The acceptance contract is
/// the spec's own (`view.spec.acceptance`): one copy, so it can never
/// disagree with what was admitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionView {
    /// The TaskSpec sealed at admission, including its acceptance contract
    /// and its optional plan.
    pub spec: TaskSpec,
    /// The state derived from the commission record.
    pub state: CommissionState,
    /// The commission this one revises, from the record. A revision names it
    /// before its first candidate, which [`super::CandidateVerdict`] cannot
    /// carry. Absent means new work; null is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub revision_of: Option<super::CommissionId>,
}

/// Admit a new sealed commission, optionally revising an open commission.
/// A revision always receives a new id and preserves the prior record.
/// Retrying the same operation and payload returns the same id; another
/// payload under that operation is refused as `WorkError::Conflicting`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionAdmission {
    /// The identity preserved across retries of this admission.
    pub operation_id: crate::ident::OperationId,
    /// The TaskSpec to seal into the new commission.
    pub spec: TaskSpec,
    /// The open commission to revise. Absent means new work; null is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub revision_of: Option<super::CommissionId>,
}
