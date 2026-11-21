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
//! The verdict is Reactor's [`Outcome`] (`pass`, `fail`, `inconclusive`,
//! `error`), or none: then the card carries the unverified reason, why no
//! verdict exists. "Not checked" is presentation only, never a wire state
//! (one-bus design, F8): a client shows a card with no verdict as "not
//! checked · blocked: \<unverified reason\>".
//!
//! The decision offers exactly two options, `accept` (role approve) and
//! `reject` (role reject), in that order. Cancel is never an option, and no
//! fallback accepts: waiting never accepts a result. A pass alone is not an
//! acceptance, so a client shows an undecided pass as "awaiting
//! acceptance". The answer is [`ResultAnswer`]: accept, or reject with a
//! [`RejectReason`] (a closed category and optional bounded text; the C-10
//! disposition words). The engine records the person's disposition through
//! Work under the decision's operation; Lanes never writes one.
//!
//! The card names two principals, both as [`PrincipalRef`] (RK2, the
//! coordinator's team-record ruling): the producer, the
//! agent's principal that produced the candidate, and the receiver who
//! decides, the one the commission names. The receiver may be unknown: then
//! the member is `null` and a client reads "receiver unknown", since nothing
//! invents one. The card's visibility follows its commission's, and only
//! the receiver acts on it ([`ResultRequest::answerable_by`]): an answer
//! from anyone else is refused before it reaches Work.

use serde::{Deserialize, Serialize};

use super::ids::RequestId;
use super::item::{BodyKind, ContentRef};
use super::request::{DecisionError, DecisionOption, OptionRole};
use crate::eval::{Outcome, RejectReason};
use crate::ident::{
    BoundedVec, Digest, Generation, LIST_MAX, Label, Name, OperationId, Revision, ShortText,
};
use crate::identity::PrincipalRef;
use crate::model::{WireEnum, wire_enum};
use crate::ports::checkout::GitObjectId;

/// The verdict on a candidate: Reactor's [`Outcome`], or none. With none,
/// the unverified reason says why no verdict exists; with an outcome there
/// is no unverified reason. Both rules are checked when it is built and
/// when it is decoded. Missing evidence is never a pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "VerdictSummaryWire")]
pub struct VerdictSummary {
    /// The verdict; `None` when no verdict exists.
    pub outcome: Option<Outcome>,
    /// Why no verdict exists, in one line. Required exactly when `outcome`
    /// is `None`.
    pub unverified_reason: Option<ShortText>,
    /// The digest of the verdict record, once Work holds one.
    pub verdict_ref: Option<Digest>,
}

impl VerdictSummary {
    /// The verdict `outcome` with its record.
    pub fn verified(outcome: Outcome, verdict_ref: Option<Digest>) -> VerdictSummary {
        VerdictSummary {
            outcome: Some(outcome),
            unverified_reason: None,
            verdict_ref,
        }
    }

    /// No verdict, for `reason`.
    pub fn unverified(reason: ShortText) -> VerdictSummary {
        VerdictSummary {
            outcome: None,
            unverified_reason: Some(reason),
            verdict_ref: None,
        }
    }

    /// Check the reason rule: an unverified reason exactly when there is no
    /// outcome.
    pub fn check(&self) -> Result<(), ResultError> {
        match (self.outcome, &self.unverified_reason) {
            (None, None) => Err(ResultError::UnverifiedWithoutReason),
            (Some(outcome), Some(_)) => Err(ResultError::ReasonWithOutcome(outcome)),
            _ => Ok(()),
        }
    }
}

/// The wire form of a [`VerdictSummary`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerdictSummaryWire {
    #[serde(deserialize_with = "crate::ident::nullable")]
    outcome: Option<Outcome>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    unverified_reason: Option<ShortText>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    verdict_ref: Option<Digest>,
}

impl TryFrom<VerdictSummaryWire> for VerdictSummary {
    type Error = ResultError;

    fn try_from(wire: VerdictSummaryWire) -> Result<VerdictSummary, ResultError> {
        let summary = VerdictSummary {
            outcome: wire.outcome,
            unverified_reason: wire.unverified_reason,
            verdict_ref: wire.verdict_ref,
        };
        summary.check()?;
        Ok(summary)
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
/// client never computes with the line; it shows it. While the usage is not
/// settled yet the cost is `pending` (Throttle's team spec, #205 section
/// 4.9), and a client shows "cost pending", never zero and never unknown. An
/// unmeasured cost is `unknown` and a client says so: it is never written or
/// shown as zero (design system `vocabulary.md`, "Unknown").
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
    /// Measured, but the usage is not settled yet.
    Pending {},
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
    /// Who produced the candidate: the agent's principal, the one the
    /// session runs as (RK2).
    pub producer: PrincipalRef,
    /// Who decides: the receiver the commission names. `None` is unknown,
    /// and a client reads "receiver unknown"; nothing invents one. Only the
    /// receiver acts on the card ([`ResultRequest::answerable_by`]).
    pub receiver: Option<PrincipalRef>,
}

impl ResultRequest {
    /// Whether `principal` may answer this card: only its receiver acts on
    /// it (RK2). `principal` is the caller's principal as the host asserted
    /// it, a bare id, compared byte for byte with the receiver's id: the
    /// comparison Work makes of
    /// [`WorkScope::principal`](crate::ports::work::WorkScope::principal)
    /// before it records a disposition
    /// ([`admit_disposition`](crate::ports::work::admit_disposition)). While
    /// the receiver is unknown nobody may answer, so an answer never reaches
    /// Work on a guess.
    pub fn answerable_by(&self, principal: &str) -> bool {
        self.receiver
            .as_ref()
            .is_some_and(|receiver| receiver.id.as_str() == principal)
    }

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

    /// Check a card a writer is about to write (row 5a-7, R8). A STUB of the
    /// readers member's cases commit: it refuses nothing yet.
    pub fn check_written(&self) -> Result<(), ResultError> {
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
    producer: PrincipalRef,
    #[serde(deserialize_with = "crate::ident::nullable")]
    receiver: Option<PrincipalRef>,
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
            producer: wire.producer,
            receiver: wire.receiver,
        };
        request.check()?;
        Ok(request)
    }
}

wire_enum! {
    /// The options of a result, the [`super::item::ApprovalDecision`]
    /// pattern: each wire spelling is the option's id. Cancel (Esc) is a
    /// local dismiss that leaves the request open, never an option. The
    /// answer itself is a [`ResultAnswer`].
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

/// An answer to a result (C-10 disposition words), adjacently tagged
/// (`kind`, `body`): accept, or reject with its reason. Accept maps to the
/// disposition `accepted` and reject to `rejected`; the engine records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ResultAnswer {
    /// Accept the result.
    Accept {},
    /// Reject it, with the reason.
    Reject {
        /// The closed category and the optional text.
        reason: RejectReason,
    },
}

impl ResultAnswer {
    /// The option this answer picks: `accept` or `reject`.
    pub fn decision(&self) -> ResultDecision {
        match self {
            ResultAnswer::Accept {} => ResultDecision::Accept,
            ResultAnswer::Reject { .. } => ResultDecision::Reject,
        }
    }

    /// The reason, for a reject.
    pub fn reason(&self) -> Option<&RejectReason> {
        match self {
            ResultAnswer::Accept {} => None,
            ResultAnswer::Reject { reason } => Some(reason),
        }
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
    pub decision: Option<ResultAnswer>,
}

/// Why a result's card is refused. Decoding reports it as
/// `DecodeError::Invalid` at the value's pointer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResultError {
    /// No verdict and no unverified reason.
    #[error("a card without a verdict needs the unverified reason")]
    UnverifiedWithoutReason,
    /// An unverified reason beside a verdict.
    #[error("a card with the verdict `{0}` has no unverified reason")]
    ReasonWithOutcome(Outcome),
    /// The diff is not a `diff_ref` reference.
    #[error("the diff of a result is a `diff_ref` reference, not `{0}`")]
    DiffKind(BodyKind),
}
