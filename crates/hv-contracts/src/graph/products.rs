//! The v1 read products of the built-in `hypervibe.graph` package: their
//! product ids, ActionIds, typed parameters and row types (SPEC-GL GL-08,
//! "Bounded read products"; L23 Q9 and Q10).
//!
//! | Product id | Parameters | Rows |
//! | --- | --- | --- |
//! | `graph.work.explain` | [`ExplainWorkParams`]: a commission and, optionally, its revision | [`ExplainWorkRow`]: the commission, its run attempts, tool attempts, jobs, candidates, verdicts and dispositions at the cut |
//! | `graph.cost.explain` | [`ExplainCostParams`]: a commission, run attempt or operation | [`ExplainCostRow`]: one line per physical attempt with cash, allocation and pending liability kept apart, then the totals |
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

use serde::{Deserialize, Serialize};

use crate::eval::DispositionWord;
use crate::eval::Outcome;
use crate::graph::fact::{Sequence, Subject};
use crate::graph::read::DerivedReadResult;
use crate::ident::{Digest, Id, OperationId, Revision};
use crate::model::wire_enum;
use crate::ports::checkout::GitObjectId;
use crate::ports::identity::NativeSessionId;
use crate::ports::inference::Usage;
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

/// The totals of `graph.cost.explain`: one run-receipt
/// [`CostTotals`] per column, the three columns apart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainCostTotals {
    /// Cash.
    pub cash: CostTotals,
    /// Allocation.
    pub allocation: CostTotals,
    /// Pending liability.
    pub pending_liability: CostTotals,
}

impl ExplainCostTotals {
    /// The totals of `lines`, column by column, by the run receipt's rule
    /// ([`CostTotals::of_costs`]); an overflow is refused, never saturated.
    /// A line carries no token counts, so each line's counts are unknown and
    /// a column with a line totals `tokens: null`, never `0`.
    pub fn of(lines: &[CostLineRow]) -> Result<ExplainCostTotals, ReceiptError> {
        let unknown = Usage::default();
        Ok(ExplainCostTotals {
            cash: CostTotals::of_costs(lines.iter().map(|line| (&line.cash, Some(&unknown))))?,
            allocation: CostTotals::of_costs(
                lines.iter().map(|line| (&line.allocation, Some(&unknown))),
            )?,
            pending_liability: CostTotals::of_costs(
                lines
                    .iter()
                    .map(|line| (&line.pending_liability, Some(&unknown))),
            )?,
        })
    }
}

/// One row of `graph.cost.explain`, tagged by `row`. The totals row comes
/// once, on the last page, and covers every line of every page at the same
/// read token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "row", rename_all = "snake_case")]
pub enum ExplainCostRow {
    /// One cost line.
    Line(CostLineRow),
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextRefRow {
    /// The evidence.
    pub pointer: EvidencePointer,
    /// What the reference points at.
    pub kind: ContextRefKind,
    /// Its rank, from 1.
    pub rank: u32,
    /// Why it was offered.
    pub reason: ContextReason,
    /// The manifest digest, for a snapshot or an injection.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub manifest: Option<Digest>,
    /// The tokens the reference would use, when measured.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub tokens: Option<u64>,
}

/// `graph.work.explain`'s result.
pub type ExplainWorkResult = DerivedReadResult<ExplainWorkRow>;
/// `graph.cost.explain`'s result.
pub type ExplainCostResult = DerivedReadResult<ExplainCostRow>;
/// `graph.context.discover`'s result.
pub type ContextRefsResult = DerivedReadResult<ContextRefRow>;
