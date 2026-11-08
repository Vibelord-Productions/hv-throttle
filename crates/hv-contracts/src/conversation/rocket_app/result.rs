//! The Result card: the decision on a Work result (J8 of the Hypervibe v1
//! end-to-end plan; the card and its answer were agreed with Lanes and the
//! Hypervibe coordinator on 8 November).
//!
//! When Work has a verdict on a candidate, the engine asks the person to
//! accept or reject the result. The ask is the server request `work/result`
//! (a [`ResultRequest`], decision kind `result`), and its item form is a
//! `result` item whose body, [`ResultCard`], carries the same card. The card
//! holds the Work operation, the candidate (its ref, the commit the ref
//! names and the base), the verdict, the evidence, the limitations, the cost
//! and an optional diff reference. Copy and option labels say "result"; the
//! design-system component is DeliveryCard.
//!
//! The decision offers exactly two options, `accept` (role approve) and
//! `reject` (role reject), in that order. Cancel is never an option, and no
//! fallback accepts: waiting never accepts a result. A pass alone is not an
//! acceptance, so a client shows an undecided pass as "awaiting
//! acceptance". A reject carries no text in v1. The engine records the
//! person's disposition through Work under the decision's operation; Lanes
//! never writes one.

use serde::{Deserialize, Serialize};

use super::ids::RequestId;
use super::item::{BodyKind, ContentRef};
use super::request::{DecisionError, DecisionOption, OptionRole};
use crate::ident::{
    BoundedVec, Digest, Generation, LIST_MAX, Label, Name, OperationId, Revision, ShortText,
};
use crate::model::{WireEnum, wire_enum};
use crate::ports::checkout::GitObjectId;

wire_enum! {
    /// The state of a verdict (Hypervibe v1 end-to-end plan, "the verdict
    /// vocabulary: pass, fail, inconclusive, error, with 'not checked'
    /// meaning no verdict exists"). Missing evidence is never a pass.
    pub enum VerdictState {
        /// The verifier passed the candidate.
        Pass = "pass",
        /// The verifier failed it.
        Fail = "fail",
        /// The verifier could not decide, for example after a timeout.
        Inconclusive = "inconclusive",
        /// The verifier itself failed.
        Error = "error",
        /// No verdict exists. The reason says what blocked it.
        NotChecked = "not_checked",
    }
}

/// The verdict on a candidate. A `not_checked` verdict always says what
/// blocked it: one without a reason is refused when it is built and when it
/// is decoded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "VerdictSummaryWire")]
pub struct VerdictSummary {
    /// The verdict.
    pub state: VerdictState,
    /// Why, in one line. Required for `not_checked`.
    pub reason: Option<ShortText>,
    /// The digest of the verdict record, once Work holds one.
    pub verdict_ref: Option<Digest>,
}

impl VerdictSummary {
    /// The verdict `state`, with its reason and record. Refuses a
    /// `not_checked` verdict without a reason.
    pub fn new(
        state: VerdictState,
        reason: Option<ShortText>,
        verdict_ref: Option<Digest>,
    ) -> Result<VerdictSummary, ResultError> {
        let summary = VerdictSummary {
            state,
            reason,
            verdict_ref,
        };
        summary.check()?;
        Ok(summary)
    }

    /// Check the reason rule.
    pub fn check(&self) -> Result<(), ResultError> {
        if self.state == VerdictState::NotChecked && self.reason.is_none() {
            return Err(ResultError::NotCheckedWithoutReason);
        }
        Ok(())
    }
}

/// The wire form of a [`VerdictSummary`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerdictSummaryWire {
    state: VerdictState,
    #[serde(deserialize_with = "crate::ident::nullable")]
    reason: Option<ShortText>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    verdict_ref: Option<Digest>,
}

impl TryFrom<VerdictSummaryWire> for VerdictSummary {
    type Error = ResultError;

    fn try_from(wire: VerdictSummaryWire) -> Result<VerdictSummary, ResultError> {
        VerdictSummary::new(wire.state, wire.reason, wire.verdict_ref)
    }
}

/// The candidate a result is about: the ref it is committed to through the
/// checkout port, the commit that ref names (the revision Reactor ran, its
/// `source_revision`) and the commit it is based on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /// The ref.
    pub reference: Label,
    /// The commit the ref names.
    pub digest: GitObjectId,
    /// The base commit.
    pub base: GitObjectId,
}

/// One line of evidence: what was checked, and the digest of its record
/// when Work holds one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceLine {
    /// What the evidence is, in one line.
    pub label: Label,
    /// The digest of its record.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub digest: Option<Digest>,
}

/// What a result cost, adjacently tagged (`kind`, `body`): one line of
/// read-only decision evidence for this result, which Work composes from the
/// receipts of its attempts. `rocket.app/1` defines no money type and a
/// client never computes with the line; it shows it. An unmeasured cost is
/// `unknown` and a client says so: it is never written or shown as zero
/// (design system `vocabulary.md`, "Unknown").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ResultCost {
    /// Measured: what every attempt cost together, in one line.
    Known {
        /// The line, as Work states it.
        line: Label,
    },
    /// Not measured.
    Unknown {},
}

/// The server request `work/result`: accept or reject the result of a Work
/// operation. Its options are [`ResultRequest::options`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ResultRequestWire")]
pub struct ResultRequest {
    /// The Work operation whose result this is.
    pub work_operation_id: OperationId,
    /// The candidate.
    pub candidate: Candidate,
    /// The verdict.
    pub verdict: VerdictSummary,
    /// The evidence, one line each.
    pub evidence: BoundedVec<EvidenceLine, LIST_MAX>,
    /// What the verdict does not cover, one line each.
    pub limitations: BoundedVec<Label, LIST_MAX>,
    /// The cost.
    pub cost: ResultCost,
    /// The candidate's diff against its base, read in pages; a `diff_ref`.
    pub diff: Option<ContentRef>,
}

impl ResultRequest {
    /// The options of a result decision, in order: `accept` (role approve),
    /// then `reject` (role reject).
    pub fn options() -> Vec<DecisionOption> {
        ResultDecision::ALL
            .iter()
            .map(|decision| DecisionOption {
                id: decision.option_id(),
                role: Some(decision.role()),
            })
            .collect()
    }

    /// Check an option set offered for a result decision, such as the
    /// options a host shows for one: exactly [`ResultRequest::options`].
    /// Cancel is never an option, and a set without `accept` or `reject`, or
    /// with another option or another role, is refused.
    pub fn check_options(options: &[DecisionOption]) -> Result<(), DecisionError> {
        if options.iter().any(|option| option.id.as_str() == CANCEL) {
            return Err(DecisionError::CancelOption);
        }
        if options != ResultRequest::options().as_slice() {
            return Err(DecisionError::ResultOptions);
        }
        Ok(())
    }

    /// Check the verdict's reason rule and that the diff is a `diff_ref`.
    pub fn check(&self) -> Result<(), ResultError> {
        self.verdict.check()?;
        if let Some(diff) = &self.diff
            && diff.kind != BodyKind::DiffRef
        {
            return Err(ResultError::DiffKind(diff.kind));
        }
        Ok(())
    }
}

/// The id a client's local dismiss would take. It is never an option.
const CANCEL: &str = "cancel";

/// The wire form of a [`ResultRequest`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultRequestWire {
    work_operation_id: OperationId,
    candidate: Candidate,
    verdict: VerdictSummary,
    evidence: BoundedVec<EvidenceLine, LIST_MAX>,
    limitations: BoundedVec<Label, LIST_MAX>,
    cost: ResultCost,
    #[serde(deserialize_with = "crate::ident::nullable")]
    diff: Option<ContentRef>,
}

impl TryFrom<ResultRequestWire> for ResultRequest {
    type Error = ResultError;

    fn try_from(wire: ResultRequestWire) -> Result<ResultRequest, ResultError> {
        let request = ResultRequest {
            work_operation_id: wire.work_operation_id,
            candidate: wire.candidate,
            verdict: wire.verdict,
            evidence: wire.evidence,
            limitations: wire.limitations,
            cost: wire.cost,
            diff: wire.diff,
        };
        request.check()?;
        Ok(request)
    }
}

wire_enum! {
    /// An answer to a result, the [`super::item::ApprovalDecision`]
    /// pattern: each is an option of the decision, and its wire spelling is
    /// the option's id. Cancel (Esc) is a local dismiss that leaves the
    /// request open, never an option. A reject carries no text in v1.
    pub enum ResultDecision {
        /// Accept the result.
        Accept = "accept",
        /// Reject it.
        Reject = "reject",
    }
}

impl ResultDecision {
    /// The option's role on the decision: `accept` approves, `reject`
    /// rejects.
    pub fn role(self) -> OptionRole {
        match self {
            ResultDecision::Accept => OptionRole::Approve,
            ResultDecision::Reject => OptionRole::Reject,
        }
    }

    /// The option's id: the wire spelling. A key binds to an option by this
    /// id, never by its role.
    pub fn option_id(self) -> Name {
        super::request::option_id(self.wire())
    }
}

/// A Result card, as an item: the item form of a `work/result` request.
/// With the item's `thread`, `turn` and `id`, the request's `operation_id`,
/// `revision` and `generation` form the decision identity Lanes shows for
/// the same decision
/// ([`super::request::DecisionIdentity::of_result_item`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultCard {
    /// The server request.
    pub request: RequestId,
    /// The operation the request decides (the request's `operation_id`).
    pub operation_id: OperationId,
    /// The request's revision.
    pub revision: Revision,
    /// The engine incarnation that opened the request.
    pub generation: Generation,
    /// The card: the request's payload, boxed as it is there.
    pub result: Box<ResultRequest>,
    /// The committed answer, once there is one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub decision: Option<ResultDecision>,
}

/// Why a result's card is refused. Decoding reports it as
/// `DecodeError::Invalid` at the value's pointer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResultError {
    /// A `not_checked` verdict without the reason that blocked it.
    #[error("a `not_checked` verdict needs the reason that blocked it")]
    NotCheckedWithoutReason,
    /// The diff is not a `diff_ref` reference.
    #[error("the diff of a result is a `diff_ref` reference, not `{0}`")]
    DiffKind(BodyKind),
}
