//! The v1 read products of the built-in `hypervibe.graph` package: their
//! ActionIds, typed parameters and row types (SPEC-GL GL-08, "Bounded read
//! products"; L23 Q9 and Q10).
//!
//! | ActionId | Parameters | Rows |
//! | --- | --- | --- |
//! | `graph.explain_work` | [`ExplainWorkParams`]: a commission and, optionally, its revision | [`ExplainWorkRow`]: the commission, its run attempts, tool attempts, jobs, candidates, verdicts and dispositions at the cut |
//! | `graph.explain_cost` | [`ExplainCostParams`]: a commission, run attempt or operation | [`ExplainCostRow`]: one line per physical attempt with cash, allocation and pending liability kept apart, then the totals |
//! | `graph.context_refs` | [`ContextRefsParams`]: a commission, a session, or both | [`ContextRefRow`]: ranked references to snapshots, injections, reasoning blocks, candidates, verdicts and artefacts |
//!
//! Every row carries an [`EvidencePointer`] (the subject, its revision or
//! occurrence and the fact id) and metadata, never content: a caller fetches
//! exact evidence from its owner. "No path found" is unknown unless the
//! coverage proves the relevant population complete.
//!
//! ExplainCost keeps cash, allocation and pending liability as three
//! separate [`CostBasis`] values on every line and three separate
//! [`CostTotal`]s. A total sums the known lines only and counts the pending
//! and unknown ones; it is `null`, never zero, when no line is known, and it
//! is complete only when no line is pending or unknown.

use serde::{Deserialize, Serialize};

use crate::eval::Outcome;
use crate::graph::fact::{CostBasis, DispositionDecision, Sequence, Subject};
use crate::graph::read::{DerivedReadResult, ReadError};
use crate::ident::{Digest, Id, OperationId, Revision};
use crate::model::wire_enum;
use crate::money::MicroDollars;
use crate::ports::checkout::GitObjectId;
use crate::ports::identity::NativeSessionId;
use crate::run_receipt::{AttemptState, JobPurpose, JobState};

/// The revision of every v1 product.
pub const PRODUCT_REVISION: u32 = 1;

wire_enum! {
    /// The v1 products, spelled as their ActionIds.
    pub enum ProductId {
        /// Explain one piece of work.
        ExplainWork = "graph.explain_work",
        /// Explain the cost of one piece of work.
        ExplainCost = "graph.explain_cost",
        /// List context references for a commission or a session.
        ContextRefs = "graph.context_refs",
    }
}

/// `graph.explain_work`'s parameters.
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

/// What `graph.explain_cost` explains. The wire form is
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
        run_attempt: Id,
    },
    /// One logical operation.
    Operation {
        /// The operation.
        operation_id: OperationId,
    },
}

/// `graph.explain_cost`'s parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainCostParams {
    /// What to explain.
    pub scope: CostScope,
}

/// `graph.context_refs`'s parameters: at least one anchor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextRefsParams {
    /// The commission the references are for.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub commission: Option<Id>,
    /// The session the references are for.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub session: Option<NativeSessionId>,
    /// The turn of that session, when the caller asks for one turn.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub turn: Option<Id>,
}

/// A product's typed parameters. The wire form names the product's short
/// name: `{"explain_work": {…}}`, `{"explain_cost": {…}}` or
/// `{"context_refs": {…}}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ProductParameters {
    /// `graph.explain_work`.
    ExplainWork(ExplainWorkParams),
    /// `graph.explain_cost`.
    ExplainCost(ExplainCostParams),
    /// `graph.context_refs`.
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

    /// Refuse parameters a product cannot answer: context references with
    /// no anchor, or a turn without its session.
    pub fn check(&self) -> Result<(), ReadError> {
        if let ProductParameters::ContextRefs(params) = self {
            if params.commission.is_none() && params.session.is_none() {
                return Err(ReadError::Parameters {
                    reason: "context_refs needs a commission or a session",
                });
            }
            if params.turn.is_some() && params.session.is_none() {
                return Err(ReadError::Parameters {
                    reason: "context_refs names a turn without its session",
                });
            }
        }
        Ok(())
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

/// One row of `graph.explain_work`, tagged by `row`.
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
    /// A tool attempt.
    Attempt {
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
        decision: DispositionDecision,
        /// The candidate decided on.
        candidate: GitObjectId,
    },
}

/// One cost line of `graph.explain_cost`: one physical attempt, usage fact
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
    pub run_attempt: Option<Id>,
    /// Cash: the settled paid amount.
    pub cash: CostBasis,
    /// Allocation: the subscription allocation attributed to the line.
    pub allocation: CostBasis,
    /// Pending liability: what an open hold still reserves.
    pub pending_liability: CostBasis,
}

/// One basis's total over a set of lines. `known` sums the known lines and
/// is `null` when no line is known; it never stands in for a pending or an
/// unknown line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CostTotal {
    /// The sum of the known lines; `null` when there is none.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub known: Option<MicroDollars>,
    /// How many lines are known.
    pub known_lines: u32,
    /// How many lines are pending.
    pub pending_lines: u32,
    /// How many lines are unknown.
    pub unknown_lines: u32,
}

impl CostTotal {
    /// The total of `bases`, or `None` when the sum or a count overflows.
    pub fn of<'a>(bases: impl IntoIterator<Item = &'a CostBasis>) -> Option<CostTotal> {
        let mut total = CostTotal {
            known: None,
            known_lines: 0,
            pending_lines: 0,
            unknown_lines: 0,
        };
        for basis in bases {
            match basis {
                CostBasis::Known { amount } => {
                    let sum = total.known.map_or(0, |known| known.0);
                    total.known = Some(MicroDollars(sum.checked_add(amount.0)?));
                    total.known_lines = total.known_lines.checked_add(1)?;
                }
                CostBasis::Pending => total.pending_lines = total.pending_lines.checked_add(1)?,
                CostBasis::Unknown => total.unknown_lines = total.unknown_lines.checked_add(1)?,
            }
        }
        Some(total)
    }

    /// Whether the total is complete: no line is pending or unknown.
    pub fn is_complete(&self) -> bool {
        self.pending_lines == 0 && self.unknown_lines == 0
    }

    /// Whether `known` agrees with `known_lines`.
    pub fn is_consistent(&self) -> bool {
        self.known.is_some() == (self.known_lines > 0)
    }
}

/// The totals of `graph.explain_cost`, the three bases apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CostTotals {
    /// Cash.
    pub cash: CostTotal,
    /// Allocation.
    pub allocation: CostTotal,
    /// Pending liability.
    pub pending_liability: CostTotal,
}

impl CostTotals {
    /// The totals of `lines`, or `None` on overflow.
    pub fn of(lines: &[CostLineRow]) -> Option<CostTotals> {
        Some(CostTotals {
            cash: CostTotal::of(lines.iter().map(|line| &line.cash))?,
            allocation: CostTotal::of(lines.iter().map(|line| &line.allocation))?,
            pending_liability: CostTotal::of(lines.iter().map(|line| &line.pending_liability))?,
        })
    }
}

/// One row of `graph.explain_cost`, tagged by `row`. The totals row comes
/// once, on the last page, and covers every line of every page at the same
/// read token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "row", rename_all = "snake_case")]
pub enum ExplainCostRow {
    /// One cost line.
    Line(CostLineRow),
    /// The totals.
    Totals(CostTotals),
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
        /// A build artefact.
        Artefact = "artefact",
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

/// One row of `graph.context_refs`: a ranked reference, never the content.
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

/// `graph.explain_work`'s result.
pub type ExplainWorkResult = DerivedReadResult<ExplainWorkRow>;
/// `graph.explain_cost`'s result.
pub type ExplainCostResult = DerivedReadResult<ExplainCostRow>;
/// `graph.context_refs`'s result.
pub type ContextRefsResult = DerivedReadResult<ContextRefRow>;
