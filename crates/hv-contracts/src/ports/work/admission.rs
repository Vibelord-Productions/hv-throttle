//! The Work admission plan and its receipts: the types of
//! `docs/contracts/hypervibe-service/work-admission-plan.md` (L24 A07 as
//! amended by the coordinator; HVS-FR-66, HVS-AC-11).
//!
//! A commission's [`AdmissionPlan`] is a field of the TaskSpec, sealed with
//! it: two [`Envelope`]s, the producer's and the verifier's, each with one
//! part per owner. The [`InferencePart`] is Throttle's; the
//! [`ExecutionPart`] is the execution reservation authority's (the BuildCTL
//! coordinator during Reactor's M1, then Work applying `hv-work`'s rules).
//! A part is `held` with its demand, `not_required` with a reason, or, for
//! required execution until BEY-7573's writer cutover, `unreserved` with the
//! reason `authority_cannot_reserve` (contract section 2.6). Inference is
//! never `unreserved`: the execution amendment does not make a missing
//! inference reservation valid, so [`InferencePart`] has no such variant.
//!
//! Work does not interpret an owner's units. An inference demand is a
//! ceiling and a floor as an [`InferenceAmount`], micro-dollars and/or
//! tokens, where the capacity class says which member binds
//! ([`binding_unit`]). An execution demand is a job kind, a job count and
//! the resources in the owner's registered capacity units
//! ([`CapacityAmount`]: a unit name and an amount), which Work carries to the
//! owner and records back without reading them. This module defines no
//! resource vocabulary of its own: the unit names are Reactor's registered
//! resources (AR-3).
//!
//! The receipts are Work records (contract section 7). A
//! [`ReservationReceipt`] records one owner answer with `asked` beside
//! `granted`; a [`ReleaseReceipt`] closes one; a [`RefusalReceipt`] carries
//! Work's word ([`WorkRefusalWord`]), the shared contracts §8 class
//! ([`RefusalCode`]) and the refusing authority's own word verbatim
//! ([`OwnerCode`]). An owner's reservation reference is the owner's type
//! (Throttle's `ReservationRef`, Reactor's reservation identity; AR-3). Until
//! each lands in this crate the receipt carries it as [`ReservationToken`],
//! an opaque bounded token Work never reads inside, which the owner's type
//! then replaces member for member.
//!
//! Two kinds of check apply. Decoding refuses what the wire shape forbids:
//! an omitted or unknown part state, a zero count, an empty amount, a
//! present `null`, an out-of-bound string or list. [`AdmissionPlan::check`]
//! refuses what only the whole plan shows (no producer demand, a floor above
//! its ceiling, a ceiling without the member its class binds, a repeated
//! unit), naming the field, so Work answers the existing `task_spec_invalid`
//! with it. Nothing here calls an owner: the admission order is Work's
//! (`hv-control::work`).

use std::fmt;
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundedVec, Id, LIST_MAX, Name, Opaque, OperationId, OwnerCode, ShortText};
use crate::model::{RequestClass, WireEnum, wire_enum};
use crate::money::MicroDollars;
use crate::ports::inference::CapacityClass;
use crate::refusal::RefusalCode;

/// What Work admits a job for, the one job-purpose vocabulary (the run
/// receipt's), reused here as the execution demand's job kind.
pub use crate::run_receipt::JobPurpose;

wire_enum! {
    /// The role an envelope serves: what the producing run may use, or what
    /// verifying its candidates needs. The producer never draws on the
    /// verifier envelope (contract rule 4).
    pub enum EnvelopeRole {
        /// The producing run's envelope.
        Producer = "producer",
        /// The verification envelope.
        Verifier = "verifier",
    }
}

wire_enum! {
    /// The owner a receipt answers for (contract section 7.2).
    pub enum ReservationOwner {
        /// Throttle (throttle-runtime): inference capacity and money.
        Throttle = "throttle",
        /// The execution reservation authority: the BuildCTL coordinator
        /// during Reactor's M1, then Work applying `hv-work`'s rules after
        /// the A21 writer transfer (RCT-FR-02). The word is the contract's.
        Reactor = "reactor",
    }
}

wire_enum! {
    /// Why a required part is sealed without a reservation (contract
    /// section 2.6). The one decided reason: the execution reservation
    /// authority cannot hold capacity without a job until BEY-7573's writer
    /// cutover.
    pub enum UnreservedReason {
        /// The authority cannot reserve ahead of a job.
        AuthorityCannotReserve = "authority_cannot_reserve",
    }
}

wire_enum! {
    /// Which member of an [`InferenceAmount`] binds for a capacity class
    /// (contract section 2.2).
    pub enum InferenceUnit {
        /// Micro-dollars against the budget authority.
        Micros = "micros",
        /// Tokens per request class against the account windows' quota or a
        /// booking.
        Tokens = "tokens",
    }
}

/// The member of an [`InferenceAmount`] that binds for `class`: money for
/// the paid classes (`Overflow`, `ApiKey`), tokens for `Subscription`, and
/// tokens for `Reserved`, whose booking never holds money twice (contract
/// section 2.4). The owner's grant is read on that member.
pub fn binding_unit(class: CapacityClass) -> InferenceUnit {
    match class {
        CapacityClass::Overflow | CapacityClass::ApiKey => InferenceUnit::Micros,
        CapacityClass::Subscription | CapacityClass::Reserved => InferenceUnit::Tokens,
    }
}

/// An inference ceiling, floor or grant in Throttle's units: micro-dollars
/// and/or tokens (contract section 2.2). At least one member is present; a
/// present `null` is refused; the capacity class says which binds
/// ([`binding_unit`]). An unknown price reserves at the conservative
/// estimate, never zero, but that estimate is the owner's: this type only
/// carries what was asked and what was granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "InferenceAmountWire", into = "InferenceAmountWire")]
pub struct InferenceAmount {
    /// Micro-dollars, when stated.
    pub micros: Option<MicroDollars>,
    /// Tokens, when stated.
    pub tokens: Option<u64>,
}

impl InferenceAmount {
    /// An amount of `micros` and/or `tokens`, refusing one with neither.
    pub fn new(micros: Option<MicroDollars>, tokens: Option<u64>) -> Result<Self, AmountInvalid> {
        if micros.is_none() && tokens.is_none() {
            return Err(AmountInvalid::Empty);
        }
        Ok(Self { micros, tokens })
    }

    /// Micro-dollars only.
    pub fn micros(micros: MicroDollars) -> Self {
        Self {
            micros: Some(micros),
            tokens: None,
        }
    }

    /// Tokens only.
    pub fn tokens(tokens: u64) -> Self {
        Self {
            micros: None,
            tokens: Some(tokens),
        }
    }

    /// Whether the amount states `unit`.
    pub fn states(&self, unit: InferenceUnit) -> bool {
        match unit {
            InferenceUnit::Micros => self.micros.is_some(),
            InferenceUnit::Tokens => self.tokens.is_some(),
        }
    }

    /// Whether every member both amounts state is at most `ceiling`'s.
    pub fn within(&self, ceiling: &InferenceAmount) -> bool {
        let micros_within = match (self.micros, ceiling.micros) {
            (Some(floor), Some(ceiling)) => floor.0 <= ceiling.0,
            _ => true,
        };
        let tokens_within = match (self.tokens, ceiling.tokens) {
            (Some(floor), Some(ceiling)) => floor <= ceiling,
            _ => true,
        };
        micros_within && tokens_within
    }
}

/// Why a value is not an [`InferenceAmount`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AmountInvalid {
    /// Neither micro-dollars nor tokens.
    #[error("an inference amount states micros, tokens or both")]
    Empty,
}

/// The wire form of an [`InferenceAmount`]: each member absent or a value.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InferenceAmountWire {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    micros: Option<MicroDollars>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    tokens: Option<u64>,
}

impl TryFrom<InferenceAmountWire> for InferenceAmount {
    type Error = AmountInvalid;

    fn try_from(wire: InferenceAmountWire) -> Result<Self, AmountInvalid> {
        Self::new(wire.micros, wire.tokens)
    }
}

impl From<InferenceAmount> for InferenceAmountWire {
    fn from(amount: InferenceAmount) -> Self {
        Self {
            micros: amount.micros,
            tokens: amount.tokens,
        }
    }
}

/// What Work states to Throttle for one envelope (contract section 2.2):
/// the capacity class, the request class, and a ceiling and a floor in the
/// class's units. The principal and team the commission acts for
/// (HVS-FR-64) are the commission's scope, supplied at the reserve call,
/// not repeated here. Work admits only if the grant meets the floor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceDemand {
    /// The capacity class the hold is taken in.
    pub capacity_class: CapacityClass,
    /// The request class the tokens are per.
    pub request_class: RequestClass,
    /// The most Work asks the owner to hold.
    pub ceiling: InferenceAmount,
    /// The least grant Work admits on. At most the ceiling on every member
    /// both state.
    pub floor: InferenceAmount,
}

impl InferenceDemand {
    /// The ceiling and the floor both state the member the class binds,
    /// and the floor is within the ceiling.
    fn check(&self, role: EnvelopeRole) -> Result<(), PlanInvalid> {
        let unit = binding_unit(self.capacity_class);
        if !self.ceiling.states(unit) {
            return Err(PlanInvalid::new(role, PlanMember::InferenceCeiling));
        }
        if !self.floor.states(unit) || !self.floor.within(&self.ceiling) {
            return Err(PlanInvalid::new(role, PlanMember::InferenceFloor));
        }
        Ok(())
    }
}

/// One resource of an execution demand or grant: the owner's registered
/// capacity unit by name and the amount in it. Work carries it and never
/// reads it (`docs/architecture/registered-resources.md`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityAmount {
    /// The registered unit, as the owner names it.
    pub unit: Name,
    /// The amount in that unit.
    pub amount: u64,
}

/// Resources by registered unit, at most [`LIST_MAX`] of them.
pub type CapacityAmounts = BoundedVec<CapacityAmount, LIST_MAX>;

/// Whether no unit repeats in `amounts`.
fn units_distinct(amounts: &CapacityAmounts) -> bool {
    let amounts = amounts.as_slice();
    amounts.iter().enumerate().all(|(index, amount)| {
        amounts[..index]
            .iter()
            .all(|earlier| earlier.unit != amount.unit)
    })
}

/// What Work states to the execution reservation authority for one envelope
/// (contract section 2.2): the resource demand in registered capacity
/// units, the job kind and the job count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionDemand {
    /// Build or verification.
    pub kind: JobPurpose,
    /// How many jobs the envelope covers, from 1.
    pub jobs: NonZeroU32,
    /// The demand per registered unit. At least one, no unit twice.
    pub resources: CapacityAmounts,
}

impl ExecutionDemand {
    fn check(&self, role: EnvelopeRole) -> Result<(), PlanInvalid> {
        if self.resources.is_empty() || !units_distinct(&self.resources) {
            return Err(PlanInvalid::new(role, PlanMember::ExecutionResources));
        }
        Ok(())
    }
}

/// The inference part of an envelope: held with its demand, or not
/// required with the reason. Never `unreserved` (contract section 2.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum InferencePart {
    /// Admission holds this demand at Throttle before production starts.
    /// The commission record carries the receipt beside it.
    Held {
        /// The demand.
        demand: InferenceDemand,
    },
    /// The role needs no inference; the plan records why.
    NotRequired {
        /// Why.
        reason: ShortText,
    },
}

impl InferencePart {
    /// The demand, when the part states one.
    pub fn demand(&self) -> Option<&InferenceDemand> {
        match self {
            InferencePart::Held { demand } => Some(demand),
            InferencePart::NotRequired { .. } => None,
        }
    }

    /// Whether admission asks the owner for this part.
    pub fn is_reservable(&self) -> bool {
        matches!(self, InferencePart::Held { .. })
    }
}

/// The execution part of an envelope: held with its demand, not required
/// with the reason, or required and unreserved with the decided reason
/// until BEY-7573's writer cutover (contract section 2.6). Required
/// execution never reads `not_required`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionPart {
    /// Admission holds this demand at the execution reservation authority.
    /// The commission record carries the receipt beside it.
    Held {
        /// The demand.
        demand: ExecutionDemand,
    },
    /// The role needs no execution (a producer running only tool attempts,
    /// a person verifying); the plan records why.
    NotRequired {
        /// Why.
        reason: ShortText,
    },
    /// Required execution that the authority cannot reserve ahead of a job.
    /// Admission makes no call for it and it permits admission; every
    /// receipt, the commission view and the run receipt declare it. No
    /// reservation reference or held amount is invented for it.
    Unreserved {
        /// The demand the authority would be asked for after the cutover.
        demand: ExecutionDemand,
        /// Why there is no reservation.
        reason: UnreservedReason,
    },
}

impl ExecutionPart {
    /// The demand, when the part states one.
    pub fn demand(&self) -> Option<&ExecutionDemand> {
        match self {
            ExecutionPart::Held { demand } | ExecutionPart::Unreserved { demand, .. } => {
                Some(demand)
            }
            ExecutionPart::NotRequired { .. } => None,
        }
    }

    /// Whether admission asks the owner for this part. An `unreserved` part
    /// is required and still skipped.
    pub fn is_reservable(&self) -> bool {
        matches!(self, ExecutionPart::Held { .. })
    }
}

/// The capacity one role may use under one commission, as demand for each
/// owner (contract section 2.2). Both parts are required: an omitted part
/// state is invalid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// Throttle's part.
    pub inference: InferencePart,
    /// The execution reservation authority's part.
    pub execution: ExecutionPart,
}

impl Envelope {
    /// Whether either part states a demand.
    pub fn has_demand(&self) -> bool {
        self.inference.demand().is_some() || self.execution.demand().is_some()
    }

    fn check(&self, role: EnvelopeRole) -> Result<(), PlanInvalid> {
        if let Some(demand) = self.inference.demand() {
            demand.check(role)?;
        }
        if let Some(demand) = self.execution.demand() {
            demand.check(role)?;
        }
        Ok(())
    }
}

/// The admission plan (contract section 2.1): the two envelopes, how many
/// verification draws the verifier envelope covers and the plan's revision
/// within the commission. It is a field of the TaskSpec, so `spec_digest`
/// covers it and no later TaskSpec edit changes it; only a plan revision
/// (section 4.4) raises `plan_revision`, and nothing takes demand away.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionPlan {
    /// The producer envelope.
    pub producer: Envelope,
    /// The verifier envelope.
    pub verifier: Envelope,
    /// How many admitted verification draws the verifier envelope covers,
    /// from 1. Each draw is tied to its candidate.
    pub verifications: NonZeroU32,
    /// The plan's revision within the commission, from 1.
    pub plan_revision: NonZeroU32,
}

impl AdmissionPlan {
    /// The envelope of `role`.
    pub fn envelope(&self, role: EnvelopeRole) -> &Envelope {
        match role {
            EnvelopeRole::Producer => &self.producer,
            EnvelopeRole::Verifier => &self.verifier,
        }
    }

    /// What the wire shape cannot refuse (contract section 2.2): the
    /// producer states some demand; each inference demand's ceiling and
    /// floor state the member its class binds, with the floor within the
    /// ceiling; each execution demand names at least one unit and no unit
    /// twice. A verifier with both parts `not_required` is valid: a person
    /// reviews the candidate. The first failing field is named, as
    /// `task_spec_invalid` names it.
    pub fn check(&self) -> Result<(), PlanInvalid> {
        if !self.producer.has_demand() {
            return Err(PlanInvalid::new(
                EnvelopeRole::Producer,
                PlanMember::Envelope,
            ));
        }
        self.producer.check(EnvelopeRole::Producer)?;
        self.verifier.check(EnvelopeRole::Verifier)
    }
}

/// The member of an envelope a [`PlanInvalid`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlanMember {
    /// The envelope as a whole.
    Envelope,
    /// `inference.demand.ceiling`.
    InferenceCeiling,
    /// `inference.demand.floor`.
    InferenceFloor,
    /// `execution.demand.resources`.
    ExecutionResources,
}

/// Why [`AdmissionPlan::check`] refused a plan: the first failing field,
/// spelled as a path under `plan` ([`PlanInvalid::field`]). Its `Display`
/// is the `task_spec_invalid` refusal's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlanInvalid {
    /// The envelope.
    pub role: EnvelopeRole,
    /// The member.
    pub member: PlanMember,
}

impl PlanInvalid {
    fn new(role: EnvelopeRole, member: PlanMember) -> Self {
        Self { role, member }
    }

    /// The field, as the `task_spec_invalid` refusal names it: `plan.<role>`
    /// or `plan.<role>.<part>.demand.<member>`.
    pub fn field(&self) -> &'static str {
        match (self.role, self.member) {
            (EnvelopeRole::Producer, PlanMember::Envelope) => "plan.producer",
            (EnvelopeRole::Producer, PlanMember::InferenceCeiling) => {
                "plan.producer.inference.demand.ceiling"
            }
            (EnvelopeRole::Producer, PlanMember::InferenceFloor) => {
                "plan.producer.inference.demand.floor"
            }
            (EnvelopeRole::Producer, PlanMember::ExecutionResources) => {
                "plan.producer.execution.demand.resources"
            }
            (EnvelopeRole::Verifier, PlanMember::Envelope) => "plan.verifier",
            (EnvelopeRole::Verifier, PlanMember::InferenceCeiling) => {
                "plan.verifier.inference.demand.ceiling"
            }
            (EnvelopeRole::Verifier, PlanMember::InferenceFloor) => {
                "plan.verifier.inference.demand.floor"
            }
            (EnvelopeRole::Verifier, PlanMember::ExecutionResources) => {
                "plan.verifier.execution.demand.resources"
            }
        }
    }
}

/// An owner's opaque reference to its hold, as the receipt carries it. Work
/// never reads inside it. Throttle's `ReservationRef` and the execution
/// reservation authority's reservation identity are their own types
/// (AR-3); until each lands in this crate the receipt carries the reference
/// as this bounded token, and the owner's type then replaces it in
/// [`ReservationReceipt::reservation`] and [`ReleaseReceipt`] without a
/// second spelling. It is an [`Opaque`] token: nothing new is minted here.
pub type ReservationToken = Opaque;

wire_enum! {
    /// Where a reservation is in its life (contract section 7.2), separate
    /// from the part states of the plan.
    pub enum ReservationState {
        /// The owner holds it.
        Held = "held",
        /// Work released it and the owner gave it back.
        Released = "released",
        /// Work asked for release and the owner keeps a part whose draw's
        /// outcome is unknown, until it observes or fences it.
        RetainedUnknown = "retained_unknown",
        /// The owner reported its expiry on a draw or a lookup. Only
        /// undrawn capacity expires.
        Expired = "expired",
    }
}

/// What was asked of an owner or what it granted, in the owner's units: an
/// [`InferenceAmount`] for Throttle, [`CapacityAmounts`] for the execution
/// reservation authority. Externally tagged, so the kind is read without
/// the receipt's `owner`; [`ReservationReceipt::check`] requires them to
/// agree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnerAmount {
    /// Throttle's units.
    Inference(InferenceAmount),
    /// The execution reservation authority's registered units.
    Execution(CapacityAmounts),
}

impl OwnerAmount {
    /// The owner whose units these are.
    pub fn owner(&self) -> ReservationOwner {
        match self {
            OwnerAmount::Inference(_) => ReservationOwner::Throttle,
            OwnerAmount::Execution(_) => ReservationOwner::Reactor,
        }
    }
}

/// Work's record of one owner's reservation answer (contract section
/// 7.2). It binds the commission, the role and the plan revision, and
/// carries the owner's reference, generation, grant and expiry as the owner
/// gave them. Nothing in it is invented: an `unreserved` execution part has
/// no receipt, and the plan on the commission declares it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationReceipt {
    /// The commission, as Work names it.
    pub commission: Id,
    /// The plan revision the reservation belongs to.
    pub plan_revision: NonZeroU32,
    /// The envelope.
    pub role: EnvelopeRole,
    /// The owner.
    pub owner: ReservationOwner,
    /// The derived reservation operation id, from the admitting operation id
    /// and the (role, owner) pair. The owner answers a repeat of it with the
    /// reservation it already made.
    pub operation_id: OperationId,
    /// The owner's opaque reference to its hold.
    pub reservation: ReservationToken,
    /// The owner's writer generation or epoch when it made the hold. For
    /// execution after the transfer, Work's own `owner_epoch`.
    pub owner_generation: u64,
    /// What Work asked the owner to reserve.
    pub asked: OwnerAmount,
    /// What the owner granted. Throttle may grant less when the floor is
    /// met and never rounds up; execution may grant more to meet a profile
    /// floor.
    pub granted: OwnerAmount,
    /// The owner's expiry, milliseconds since the Unix epoch. It applies
    /// only to undrawn capacity.
    pub expires_at_unix_ms: u64,
    /// Where the reservation is.
    pub state: ReservationState,
}

impl ReservationReceipt {
    /// `asked` and `granted` are in the owner's units.
    pub fn check(&self) -> Result<(), ReceiptInvalid> {
        if self.asked.owner() != self.owner {
            return Err(ReceiptInvalid { field: "asked" });
        }
        if self.granted.owner() != self.owner {
            return Err(ReceiptInvalid { field: "granted" });
        }
        Ok(())
    }
}

wire_enum! {
    /// The event of contract section 5 that released a reservation.
    pub enum ReleaseEvent {
        /// Acceptance closed the commission.
        AcceptanceClosed = "acceptance_closed",
        /// A revision of the commission was admitted.
        RevisionAdmitted = "revision_admitted",
        /// Production was cancelled or failed with no candidate proposed.
        ProductionEndedWithoutCandidate = "production_ended_without_candidate",
        /// Production was cancelled or failed after a candidate was
        /// proposed; the verifier envelope waits for the verdict.
        ProductionEndedWithCandidate = "production_ended_with_candidate",
        /// The verdict on the last candidate was recorded, so the verifier
        /// envelope held past production is released.
        VerdictRecorded = "verdict_recorded",
        /// Admission was refused, so whatever was already held is released.
        AdmissionRefused = "admission_refused",
        /// The task was cancelled while the commission was reserving.
        TaskCancelled = "task_cancelled",
    }
}

/// The owner's answer to a release (contract section 7.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReleaseAnswer {
    /// The owner gave the reservation back.
    Released,
    /// The owner keeps a part held because a draw's outcome is unknown. A
    /// later receipt follows when the owner settles it.
    RetainedUnknown {
        /// The owner's reason.
        reason: ShortText,
        /// What the owner still holds for: the operation ids of Throttle
        /// requests whose outcome is unknown, or the jobs whose capacity
        /// stays `UnknownHeld`, as the owner names them.
        unknown: BoundedVec<Id, LIST_MAX>,
    },
}

/// Work's record of one release (contract section 7.3): the reservation
/// receipt it closes, the release operation id, the event that caused it
/// and the owner's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseReceipt {
    /// The reservation operation id of the receipt this closes.
    pub reservation: OperationId,
    /// The derived release operation id.
    pub operation_id: OperationId,
    /// What caused the release.
    pub event: ReleaseEvent,
    /// What the owner answered.
    pub answer: ReleaseAnswer,
}

wire_enum! {
    /// Work's refusal words that may head a refusal receipt (contract
    /// section 7.4): the existing words Work reuses and the four Integration
    /// registered in registry 0.14. The spelling here is the one spelling;
    /// Work's `Refusal` answers with it.
    pub enum WorkRefusalWord {
        /// The plan is malformed (contract section 2.2).
        TaskSpecInvalid = "task_spec_invalid",
        /// The task already has an open or reserving commission.
        CommissionOpen = "commission_open",
        /// The operation id was used with another request.
        OperationConflict = "operation_conflict",
        /// The request was based on another revision.
        RevisionConflict = "revision_conflict",
        /// The inference part of the verifier envelope could not be
        /// reserved, including a grant below its floor.
        VerificationUnreserved = "verification_unreserved",
        /// The producer envelope could not be reserved, or its grant is
        /// below its floor, after the verifier envelope was held.
        ProductionUnreserved = "production_unreserved",
        /// A run-attempt call on a commission that is `reserving` or
        /// `refused`: admission of the commission, not of the caller.
        CommissionNotAdmitted = "commission_not_admitted",
        /// A draw named the other role's reservation.
        EnvelopeRoleMismatch = "envelope_role_mismatch",
    }
}

/// Work's record of a refused admission or plan revision (contract section
/// 7.4): what was being admitted, Work's word, which part an owner refused
/// when one did, the shared §8 class, the refusing authority's own word
/// verbatim, its hint and detail, and the release of every reservation Work
/// held and gave back. The §8 class tells a client whether a retry can help
/// ([`RefusalCode::retryable`]) without reading the authority's word; the
/// owner's reason stays in `owner_code` and `detail`, untranslated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalReceipt {
    /// The task, as Work names it.
    pub task: Id,
    /// The TaskSpec revision being admitted.
    pub spec_revision: u64,
    /// The admitting operation id, or the plan revision's.
    pub operation_id: OperationId,
    /// Work's refusal word.
    pub code: WorkRefusalWord,
    /// The envelope an owner refused, when an owner refused. Present
    /// exactly when `owner` is.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub role: Option<EnvelopeRole>,
    /// The owner that refused, when an owner refused. Absent when Work
    /// itself refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub owner: Option<ReservationOwner>,
    /// The shared contracts §8 refusal class.
    pub class: RefusalCode,
    /// The refusing authority's own word, verbatim: Throttle's or the
    /// execution reservation authority's registered word, or Work's own
    /// word (`code`) when Work refused.
    pub owner_code: OwnerCode,
    /// The authority's detail, when it gave one: the current epoch for
    /// `fenced` (class `stale_epoch`), the exhausted scope, the field for
    /// `task_spec_invalid`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub detail: Option<ShortText>,
    /// The owner's retry hint in milliseconds, when it gave one. A hint,
    /// never a promise.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub retry_after_ms: Option<u64>,
    /// The release receipt of every reservation Work held and gave back, in
    /// release order (the reverse of reservation order). Empty when nothing
    /// was held.
    pub released: BoundedVec<ReleaseReceipt, LIST_MAX>,
}

impl RefusalReceipt {
    /// `role` and `owner` come together, and a refusal with no owner carries
    /// Work's own word as `owner_code`.
    pub fn check(&self) -> Result<(), ReceiptInvalid> {
        match (self.role, self.owner) {
            (Some(_), Some(_)) => Ok(()),
            (None, None) => {
                if self.owner_code.as_str() == self.code.wire() {
                    Ok(())
                } else {
                    Err(ReceiptInvalid {
                        field: "owner_code",
                    })
                }
            }
            (Some(_), None) => Err(ReceiptInvalid { field: "owner" }),
            (None, Some(_)) => Err(ReceiptInvalid { field: "role" }),
        }
    }
}

impl fmt::Display for PlanInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "task_spec_invalid: {}", self.field())
    }
}

impl std::error::Error for PlanInvalid {}

/// Why a receipt's members do not agree: the first failing field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReceiptInvalid {
    /// The field.
    pub field: &'static str,
}

impl fmt::Display for ReceiptInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "receipt_invalid: {}", self.field)
    }
}

impl std::error::Error for ReceiptInvalid {}

impl fmt::Display for InferenceAmount {
    /// `<n> micros`, `<n> tokens`, or both joined by ` and `. Not a wire
    /// spelling.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.micros, self.tokens) {
            (Some(micros), Some(tokens)) => {
                write!(f, "{} micros and {tokens} tokens", micros.0)
            }
            (Some(micros), None) => write!(f, "{} micros", micros.0),
            (None, Some(tokens)) => write!(f, "{tokens} tokens"),
            (None, None) => f.write_str("no amount"),
        }
    }
}
