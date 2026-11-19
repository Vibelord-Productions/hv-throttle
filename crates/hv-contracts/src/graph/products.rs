//! The v1 read products of the built-in `hypervibe.graph` package: their
//! product ids, ActionIds, typed parameters and row types (SPEC-GL GL-08,
//! "Bounded read products"; L23 Q9 and Q10).
//!
//! | Product id | Parameters | Rows |
//! | --- | --- | --- |
//! | `graph.work.explain` | [`ExplainWorkParams`]: a commission and, optionally, its revision | [`ExplainWorkRow`]: the commission, its run attempts, tool attempts, jobs, candidates, verdicts and dispositions at the cut |
//! | `graph.cost.explain` | [`ExplainCostParams`]: a commission, run attempt or operation | [`ExplainCostRow`]: one line per physical attempt with cash, allocation and pending liability kept apart, one outcome per member of the acceptance cohort, then the totals |
//! | `graph.context.discover` | [`ContextRefsParams`]: a commission, a session, or a session and one of its turns | [`ContextRefRow`]: ranked references to snapshots, injections, reasoning blocks, candidates, verdicts and artifacts |
//!
//! Every row carries an [`EvidencePointer`] (the subject, its revision or
//! occurrence and the fact id) and metadata, never content: a caller fetches
//! exact evidence from its owner. "No path found" is unknown unless the
//! coverage proves the relevant population complete.
//!
//! Each product has one spelling, its product id: [`ProductParameters`] is
//! tagged by it in `product`, for example
//! `{"product": "graph.work.explain", "commission": …, "revision": null}`.
//! The product's ActionId in the command registry is its product id after
//! [`ACTION_ID_PREFIX`], for example `command.graph.work.explain`
//! ([`ProductId::action_id`]).
//!
//! ExplainCost keeps cash, allocation and pending liability as three
//! separate costs on every line and three separate totals. The money types
//! have one home, the run receipt's: a line cost is a
//! [`crate::run_receipt::LineCost`] and a total is a
//! [`crate::run_receipt::CostTotals`]. The mapping from Throttle's words:
//!
//! | Throttle's cost | `LineCost` |
//! | --- | --- |
//! | known, observed | `settled { micros }` |
//! | known, conservative | `estimated { micros, basis: conservative }` |
//! | Throttle's **Held** outcome, which books the reserved micros | a `HoldSettlement` with `settled = estimated { micros: <reserved>, basis: conservative }` and `finality: provisional`; a later actual corrects it as a new revision of `money.hold.settled` |
//! | held: a live hold's reservation (`money.hold.placed`) | `estimated { micros, basis: held }`: never a settlement and never a receipt line |
//! | pending | `unknown { reason: pending_settlement }` (no amount) |
//! | **Unresolved** | `unknown { reason: pending_settlement }` with no amount, until a later `money.hold.settled` or `money.hold.released { reason: swept }` closes it |
//! | unknown | `unknown { reason }` (no amount) |
//!
//! A total keeps the settled sum and the estimated sum apart and counts the
//! unknown lines; a sum is `null`, never zero, when no line adds to it, and
//! a total is complete only when no line is unknown. A conservative or held
//! amount is never added to the settled sum. A line carries no token
//! counts, so a total's `tokens` is `null` whenever a line adds to it.
//!
//! **The acceptance cohort.** ExplainCost also states the denominator of a
//! cost per accepted result beside its numerator (SPEC-GL GL-11): one
//! [`CohortMemberRow`] per run attempt in scope, whatever its state, and
//! the [`AcceptanceCohort`] in the totals. The population is every member,
//! so a failed, rejected, reworked or pending attempt is never dropped from
//! the denominator. Where the outcomes come from is a
//! [`ReceiverCoverage`]: a pending outcome needs the authoritative receiver
//! source covered at the read basis; with that source behind, or with no
//! receiver source in the lake (the missing receiver bridge), an outcome is
//! unknown, and the accepted count is `null`, never a guessed number.

use serde::{Deserialize, Serialize};

use crate::eval::DispositionWord;
use crate::eval::Outcome;
use crate::graph::fact::{Sequence, Subject};
use crate::graph::read::DerivedReadResult;
use crate::ident::{Digest, Id, OperationId, Revision};
use crate::model::wire_enum;
use crate::ports::checkout::GitObjectId;
use crate::ports::identity::NativeSessionId;
use crate::ports::inference::{ReplayDispositionWord, Usage};
use crate::ports::work::RunAttemptId;
use crate::run_receipt::{AttemptState, CostTotals, JobPurpose, JobState, LineCost, ReceiptError};

/// The revision of every v1 product.
pub const PRODUCT_REVISION: u32 = 1;

wire_enum! {
    /// The v1 products, spelled as their product ids.
    pub enum ProductId {
        /// Explain one piece of work.
        ExplainWork = "graph.work.explain",
        /// Explain the cost of one piece of work.
        ExplainCost = "graph.cost.explain",
        /// List context references for a commission or a session.
        ContextRefs = "graph.context.discover",
    }
}

/// What comes before a product id in its command-registry ActionId.
pub const ACTION_ID_PREFIX: &str = "command.";

impl ProductId {
    /// The product's ActionId in the command registry: its product id after
    /// [`ACTION_ID_PREFIX`]. The ActionId follows the registry's ActionId
    /// grammar, which `build/check-docs.mjs` checks.
    pub const fn action_id(self) -> &'static str {
        match self {
            ProductId::ExplainWork => "command.graph.work.explain",
            ProductId::ExplainCost => "command.graph.cost.explain",
            ProductId::ContextRefs => "command.graph.context.discover",
        }
    }
}

/// `graph.work.explain`'s parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainWorkParams {
    /// The commission, as Work names it.
    pub commission: Id,
    /// The commission revision to explain; `null` for the newest the cut
    /// covers.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub revision: Option<Revision>,
}

/// What `graph.cost.explain` explains. The wire form is
/// `{"by": "commission", "commission": …}`, `{"by": "run_attempt",
/// "run_attempt": …}` or `{"by": "operation", "operation_id": …}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub enum CostScope {
    /// Every attempt of a commission.
    Commission {
        /// The commission.
        commission: Id,
    },
    /// One run attempt.
    RunAttempt {
        /// The run attempt.
        run_attempt: RunAttemptId,
    },
    /// One logical operation.
    Operation {
        /// The operation.
        operation_id: OperationId,
    },
}

/// `graph.cost.explain`'s parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainCostParams {
    /// What to explain.
    pub scope: CostScope,
}

/// What `graph.context.discover` anchors on. The wire form is
/// `{"by": "commission", "commission": …}`, `{"by": "session", "session": …}`,
/// `{"by": "commission_and_session", "commission": …, "session": …}` or
/// `{"by": "session_and_turn", "session": …, "turn": …}`. A session can serve
/// several commissions and a commission can span sessions, so the
/// commission-and-session anchor narrows either one; a turn never travels
/// without its session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContextAnchor {
    /// The references of a commission.
    Commission {
        /// The commission.
        commission: Id,
    },
    /// The references of a session.
    Session {
        /// The session.
        session: NativeSessionId,
    },
    /// The references of one session within one commission.
    CommissionAndSession {
        /// The commission.
        commission: Id,
        /// The session.
        session: NativeSessionId,
    },
    /// The references of one turn of a session.
    SessionAndTurn {
        /// The session.
        session: NativeSessionId,
        /// The turn, as the engine's bounded id.
        turn: Id,
    },
}

/// `graph.context.discover`'s parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextRefsParams {
    /// The anchor.
    pub anchor: ContextAnchor,
}

/// A product's typed parameters, tagged by the product's id in `product`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "product")]
pub enum ProductParameters {
    /// `graph.work.explain`.
    #[serde(rename = "graph.work.explain")]
    ExplainWork(ExplainWorkParams),
    /// `graph.cost.explain`.
    #[serde(rename = "graph.cost.explain")]
    ExplainCost(ExplainCostParams),
    /// `graph.context.discover`.
    #[serde(rename = "graph.context.discover")]
    ContextRefs(ContextRefsParams),
}

impl ProductParameters {
    /// The product these parameters are for.
    pub fn product(&self) -> ProductId {
        match self {
            ProductParameters::ExplainWork(_) => ProductId::ExplainWork,
            ProductParameters::ExplainCost(_) => ProductId::ExplainCost,
            ProductParameters::ContextRefs(_) => ProductId::ContextRefs,
        }
    }
}

impl From<ExplainWorkParams> for ProductParameters {
    fn from(params: ExplainWorkParams) -> Self {
        ProductParameters::ExplainWork(params)
    }
}

impl From<ExplainCostParams> for ProductParameters {
    fn from(params: ExplainCostParams) -> Self {
        ProductParameters::ExplainCost(params)
    }
}

impl From<ContextRefsParams> for ProductParameters {
    fn from(params: ContextRefsParams) -> Self {
        ProductParameters::ContextRefs(params)
    }
}

/// Where a row's evidence is: the subject, its revision or occurrence, and
/// the fact id. A pointer, never the content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidencePointer {
    /// The subject.
    pub subject: Subject,
    /// Its revision or occurrence.
    pub sequence: Sequence,
    /// The fact the row was derived from.
    pub fact_id: Digest,
}

/// One row of `graph.work.explain`, tagged by `row`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "row", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExplainWorkRow {
    /// The commission.
    Commission {
        /// The evidence.
        pointer: EvidencePointer,
        /// The commission it revises, when it is a revision.
        #[serde(deserialize_with = "crate::ident::nullable")]
        revises: Option<Subject>,
    },
    /// A run attempt.
    RunAttempt {
        /// The evidence.
        pointer: EvidencePointer,
        /// Its number within the run.
        number: u32,
        /// Where it is.
        state: AttemptState,
    },
    /// A tool attempt (`tool_attempt`).
    ToolAttempt {
        /// The evidence.
        pointer: EvidencePointer,
        /// Its operation.
        operation_id: OperationId,
        /// Where it is.
        state: AttemptState,
    },
    /// A job admitted for a run attempt.
    Job {
        /// The evidence.
        pointer: EvidencePointer,
        /// What it was admitted for, when known.
        #[serde(deserialize_with = "crate::ident::nullable")]
        purpose: Option<JobPurpose>,
        /// Its state, when Reactor's fact is covered.
        #[serde(deserialize_with = "crate::ident::nullable")]
        state: Option<JobState>,
    },
    /// A candidate.
    Candidate {
        /// The evidence.
        pointer: EvidencePointer,
        /// The candidate digest.
        candidate: GitObjectId,
    },
    /// A verdict.
    Verdict {
        /// The evidence.
        pointer: EvidencePointer,
        /// The technical result.
        outcome: Outcome,
        /// The candidate it binds.
        candidate: GitObjectId,
    },
    /// A disposition.
    Disposition {
        /// The evidence.
        pointer: EvidencePointer,
        /// Accepted or rejected.
        decision: DispositionWord,
        /// The candidate decided on.
        candidate: GitObjectId,
    },
}

/// One cost line of `graph.cost.explain`: one physical attempt, usage fact
/// or hold, with its three bases kept apart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CostLineRow {
    /// The evidence.
    pub pointer: EvidencePointer,
    /// The operation, when known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub operation_id: Option<OperationId>,
    /// Throttle's request id, when known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub request: Option<Id>,
    /// The run attempt, when known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub run_attempt: Option<RunAttemptId>,
    /// Cash: the paid amount, settled or estimated.
    pub cash: LineCost,
    /// Allocation: the subscription allocation attributed to the line.
    pub allocation: LineCost,
    /// Pending liability: what an open hold still reserves, as an estimate
    /// with the `held` basis.
    pub pending_liability: LineCost,
}

wire_enum! {
    /// Where one member of the acceptance cohort stands at the read basis.
    pub enum CohortOutcome {
        /// The receiver accepted the member's candidate.
        Accepted = "accepted",
        /// The receiver rejected its candidate, and no later run attempt of
        /// the same run followed.
        Rejected = "rejected",
        /// The receiver rejected its candidate, and a later run attempt of
        /// the same run reworked it.
        Reworked = "reworked",
        /// The run attempt ended without a candidate.
        NoCandidate = "no_candidate",
        /// The authoritative source is covered and states that the outcome
        /// has not arrived: the run attempt is still live, or its candidate
        /// has no disposition yet. Pending maturity, never a failure.
        Pending = "pending",
        /// Not known: the receiver source is behind the read basis or not in
        /// the lake ([`ReceiverCoverage`]).
        Unknown = "unknown",
    }
}

wire_enum! {
    /// How far the receiver's dispositions are known at the read basis.
    pub enum ReceiverCoverage {
        /// The receiver source (Work's dispositions) is covered: a
        /// disposition it does not hold has not arrived, so the outcome is
        /// pending.
        Covered = "covered",
        /// The receiver source is in the lake and behind the read basis: an
        /// absent disposition is unknown.
        NotCovered = "not_covered",
        /// The lake has no receiver source: the receiver bridge is missing,
        /// and every outcome is unknown (throttle-platform's
        /// `UnavailableOutcomes`).
        Unavailable = "unavailable",
    }
}

/// One member of `graph.cost.explain`'s acceptance cohort: one run attempt
/// in scope and its outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CohortMemberRow {
    /// The run attempt's evidence.
    pub pointer: EvidencePointer,
    /// The run attempt.
    pub run_attempt: RunAttemptId,
    /// The candidate the outcome is about, when the attempt proposed one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub candidate: Option<GitObjectId>,
    /// The disposition that decided it, when one is known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub disposition: Option<EvidencePointer>,
    /// Where the member stands.
    pub outcome: CohortOutcome,
}

/// The acceptance cohort of `graph.cost.explain`: the denominator of a cost
/// per accepted result, stated with its coverage (SPEC-GL GL-11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceCohort {
    /// How far the receiver's dispositions are known.
    pub receiver: ReceiverCoverage,
    /// Every member, whatever its outcome: the only denominator.
    pub population: u32,
    /// The accepted members; `null` when any member is unknown, so a floor
    /// is never shown as the success count. Only this count is withheld,
    /// because it is the numerator a success rate is built on.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub accepted: Option<u32>,
    /// The rejected members that no later run attempt reworked.
    pub rejected: u32,
    /// The rejected members a later run attempt reworked.
    pub reworked: u32,
    /// The members that ended without a candidate.
    pub no_candidate: u32,
    /// The members whose outcome has not arrived: pending maturity, kept
    /// in the population and reported apart.
    pub pending: u32,
    /// The members whose outcome is unknown.
    pub unknown: u32,
    /// Whether every member's outcome has arrived and is known: no member
    /// is pending or unknown. Only a complete cohort gives a success rate,
    /// accepted over population.
    pub complete: bool,
}

impl AcceptanceCohort {
    /// The cohort of `members`, whose outcomes were read with `receiver`.
    /// A count past `u32` is refused, never saturated.
    pub fn of(
        receiver: ReceiverCoverage,
        members: &[CohortMemberRow],
    ) -> Result<AcceptanceCohort, ReceiptError> {
        let mut counts = [0u32; 6];
        for member in members {
            let slot = match member.outcome {
                CohortOutcome::Accepted => 0,
                CohortOutcome::Rejected => 1,
                CohortOutcome::Reworked => 2,
                CohortOutcome::NoCandidate => 3,
                CohortOutcome::Pending => 4,
                CohortOutcome::Unknown => 5,
            };
            counts[slot] = counts[slot].checked_add(1).ok_or(ReceiptError::Overflow)?;
        }
        let [accepted, rejected, reworked, no_candidate, pending, unknown] = counts;
        Ok(AcceptanceCohort {
            receiver,
            population: u32::try_from(members.len()).map_err(|_| ReceiptError::Overflow)?,
            accepted: (unknown == 0).then_some(accepted),
            rejected,
            reworked,
            no_candidate,
            pending,
            unknown,
            complete: pending == 0 && unknown == 0,
        })
    }
}

/// Whether the sources the three cost columns are read from are covered at
/// the read's seal. Cash and allocation are read from Throttle's usage and
/// delivery attempts, pending liability from Throttle's money holds, so one
/// word stands for the three columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CostSources {
    /// Every source the cost columns need is covered.
    Covered,
    /// A source the cost columns need is not covered: no column is
    /// complete, whatever its lines.
    NotCovered,
}

/// The totals of `graph.cost.explain`: one run-receipt [`CostTotals`] per
/// column, the three columns apart, and the acceptance cohort beside them,
/// so the numerator's cost coverage and the denominator's outcome coverage
/// are published together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainCostTotals {
    /// Cash.
    pub cash: CostTotals,
    /// Allocation.
    pub allocation: CostTotals,
    /// Pending liability.
    pub pending_liability: CostTotals,
    /// The acceptance cohort.
    pub acceptance: AcceptanceCohort,
}

impl ExplainCostTotals {
    /// The totals of `lines`, column by column, by the run receipt's rule
    /// ([`CostTotals::of_costs`]), with the cohort of `members`
    /// ([`AcceptanceCohort::of`]); an overflow is refused, never saturated.
    ///
    /// A column is `complete` only when no line of it is unknown (the run
    /// receipt's rule, unchanged) and its source is covered at the read's
    /// seal (`costs`). So zero lines with `complete: true` means "no model
    /// call", never "not looked". The sums and the line counts are the
    /// receipt's, whatever `costs` says.
    pub fn of(
        lines: &[CostLineRow],
        costs: CostSources,
        receiver: ReceiverCoverage,
        members: &[CohortMemberRow],
    ) -> Result<ExplainCostTotals, ReceiptError> {
        let unknown = Usage::default();
        let column = |totals: CostTotals| CostTotals {
            complete: totals.complete && costs == CostSources::Covered,
            ..totals
        };
        Ok(ExplainCostTotals {
            cash: column(CostTotals::of_costs(
                lines.iter().map(|line| (&line.cash, Some(&unknown))),
            )?),
            allocation: column(CostTotals::of_costs(
                lines.iter().map(|line| (&line.allocation, Some(&unknown))),
            )?),
            pending_liability: column(CostTotals::of_costs(
                lines
                    .iter()
                    .map(|line| (&line.pending_liability, Some(&unknown))),
            )?),
            acceptance: AcceptanceCohort::of(receiver, members)?,
        })
    }
}

/// One row of `graph.cost.explain`, tagged by `row`: the lines, then the
/// cohort's outcomes, then the totals. The totals row comes once, on the
/// last page, and covers every line and outcome of every page at the same
/// read token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "row", rename_all = "snake_case")]
pub enum ExplainCostRow {
    /// One cost line.
    Line(CostLineRow),
    /// One member of the acceptance cohort.
    Outcome(CohortMemberRow),
    /// The totals.
    Totals(ExplainCostTotals),
}

wire_enum! {
    /// What a context reference points at.
    pub enum ContextRefKind {
        /// A sealed context snapshot manifest.
        Snapshot = "snapshot",
        /// A context injection receipt.
        Injection = "injection",
        /// An opaque reasoning reference.
        Reasoning = "reasoning",
        /// A candidate.
        Candidate = "candidate",
        /// A verdict.
        Verdict = "verdict",
        /// A build artifact.
        Artifact = "artifact",
    }
}

wire_enum! {
    /// Why a reference was offered.
    pub enum ContextReason {
        /// It belongs to the same commission.
        SameCommission = "same_commission",
        /// It belongs to the same session.
        SameSession = "same_session",
        /// It belongs to the same turn.
        SameTurn = "same_turn",
        /// It verifies a candidate of the commission.
        VerifiesCandidate = "verifies_candidate",
        /// A run attempt of the commission produced it.
        ProducedByAttempt = "produced_by_attempt",
    }
}

/// One row of `graph.context.discover`: a ranked reference, never the content.
///
/// A row has a disposition exactly when it is a reasoning reference
/// ([`ContextRefRow::check`]): `rocket.reasoning.referenced` always carries
/// its ReplayDisposition word (G0). Decoding goes through the same check,
/// so a row that breaks the rule is refused on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContextRefRow {
    /// The evidence.
    pub pointer: EvidencePointer,
    /// What the reference points at.
    pub kind: ContextRefKind,
    /// Its rank, from 1.
    pub rank: u32,
    /// Why it was offered.
    pub reason: ContextReason,
    /// The digest of this row's own record, for a snapshot or an injection:
    /// a snapshot row holds the sealed snapshot's digest and an injection
    /// row the digest of what its one call was given. The two are never
    /// compared with each other; an injection is joined to its snapshot by
    /// the edges its fact carries.
    pub manifest: Option<Digest>,
    /// The tokens the reference would use, when measured.
    pub tokens: Option<u64>,
    /// For a reasoning reference, the replay disposition its
    /// `rocket.reasoning.referenced` fact carries: whether Throttle sent the
    /// block or dropped it. Required on a reasoning row, `null` on every
    /// other kind. A word, never the block or its custody handle.
    pub disposition: Option<ReplayDispositionWord>,
}

/// Why a [`ContextRefRow`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ContextRefError {
    /// A reasoning reference without its replay disposition.
    #[error("a reasoning reference without its replay disposition")]
    MissingDisposition,
    /// A reference of another kind with a replay disposition.
    #[error("a {0} reference with a replay disposition")]
    UnexpectedDisposition(ContextRefKind),
}

impl ContextRefRow {
    /// Refuse a row whose disposition does not follow its kind: a reasoning
    /// row must carry one, and no other row may.
    pub fn check(&self) -> Result<(), ContextRefError> {
        match (self.kind, self.disposition) {
            (ContextRefKind::Reasoning, None) => Err(ContextRefError::MissingDisposition),
            (ContextRefKind::Reasoning, Some(_)) | (_, None) => Ok(()),
            (kind, Some(_)) => Err(ContextRefError::UnexpectedDisposition(kind)),
        }
    }
}

impl<'de> Deserialize<'de> for ContextRefRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The wire form: every member present, nothing else.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            pointer: EvidencePointer,
            kind: ContextRefKind,
            rank: u32,
            reason: ContextReason,
            #[serde(deserialize_with = "crate::ident::nullable")]
            manifest: Option<Digest>,
            #[serde(deserialize_with = "crate::ident::nullable")]
            tokens: Option<u64>,
            #[serde(deserialize_with = "crate::ident::nullable")]
            disposition: Option<ReplayDispositionWord>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let row = ContextRefRow {
            pointer: wire.pointer,
            kind: wire.kind,
            rank: wire.rank,
            reason: wire.reason,
            manifest: wire.manifest,
            tokens: wire.tokens,
            disposition: wire.disposition,
        };
        row.check().map_err(serde::de::Error::custom)?;
        Ok(row)
    }
}

/// `graph.work.explain`'s result.
pub type ExplainWorkResult = DerivedReadResult<ExplainWorkRow>;
/// `graph.cost.explain`'s result.
pub type ExplainCostResult = DerivedReadResult<ExplainCostRow>;
/// `graph.context.discover`'s result.
pub type ContextRefsResult = DerivedReadResult<ContextRefRow>;
