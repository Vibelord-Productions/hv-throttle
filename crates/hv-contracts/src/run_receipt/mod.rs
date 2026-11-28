//! The run receipt, `hypervibe.run-receipt/1`: the full cost of one
//! commissioned run in one document (v1 acceptance scenario step 8, HV-06;
//! BEY-7611; integration join J9).
//!
//! The receipt is a read model. It joins records that three owners keep and
//! writes to none of them:
//!
//! - the service store (`hv-control::work`): the run's identity, its base and
//!   candidate revisions, the verdict, the receiver's disposition, and every
//!   attempt with the operation ids of its model calls and the build and
//!   verification jobs Work admitted for it;
//! - hv-inference's usage store (A34): the usage facts, each with its
//!   `operation_id`, `request_id` and `fact_seq`, read up to a stated
//!   watermark that the receipt records once as `facts_through`;
//! - hv-inferenced's client journal on the commissioning machine: the
//!   requests it sent, so a sent request with no fact yet is `pending_fact`;
//! - Reactor's job receipts: the job's state, `exit_code`, `oom_killed`,
//!   `memory.events`, and the error class and cause of BEY-7534.
//!
//! [`assemble`] builds a receipt from typed records ([`join`]); the adapters
//! that read those records belong to the store owners
//! (`docs/architecture/run-receipt.md`). [`schema`] exports the document's
//! JSON Schema.
//!
//! Rules the types carry:
//!
//! - **Unknown is never zero.** Every cost line has exactly one [`LineCost`]:
//!   settled, estimated with an [`EstimateBasis`], or unknown with an
//!   [`UnknownReason`]. An unknown line has no amount. [`CostTotals`] keeps
//!   the settled sum, the estimated sum and the unknown line count apart; a
//!   sum with no line behind it is `null`, never `0`, and a total is complete
//!   only when no line is unknown. Its token total is `null` unless every
//!   line that carries token counts has them all.
//! - **Every call shows its cost.** A call Work lists that no fact and no
//!   sent request covers, and an attempt that lists no call and that no fact
//!   names, get an inference line of unknown cost
//!   ([`UnknownReason::NoUsageFact`]). A sent request with no fact at or
//!   below the watermark is unknown for [`UnknownReason::PendingFact`]. A
//!   job that Work admitted and that has no job receipt gets a job line of
//!   unknown cost ([`UnknownReason::NoJobReceipt`]).
//! - **Nothing is dropped.** A usage fact, a sent request or a job receipt
//!   that matches no attempt of the run is kept as an orphan line and counts
//!   in the totals.
//! - **The watermark only moves forward.** A receipt at a higher
//!   `facts_through` supersedes one at a lower watermark, and a lower one is
//!   refused ([`RunReceipt::supersedes`]).
//! - **Not checked is not a pass.** A `null` verdict means no verdict
//!   exists, and [`UnverifiedReason`] says why. Only [`Outcome::Pass`] is a
//!   pass, and a verdict needs the candidate it was given on.
//! - **Deterministic.** Attempts are ordered by number and lines by kind and
//!   identity, so the same records in any order give the same bytes.
//! - **Bounded.** Every string is an [`ident`](crate::ident) type; a receipt
//!   holds at most [`RUN_RECEIPT_ATTEMPTS_MAX`] attempts and
//!   [`RUN_RECEIPT_LINES_MAX`] cost lines; [`decode`] refuses more than
//!   [`RUN_RECEIPT_MAX_BYTES`] before parsing.
//! - **Checked on decode.** [`RunReceipt::check`] recomputes every total and
//!   checks every line rule, so a decoded receipt cannot claim a complete or
//!   a smaller total than its lines give.
//!
//! The verdict is Reactor's [`Outcome`] (BEY-7593), the one verdict
//! contract type; "not checked" is not a value but how a surface shows its
//! absence ([`verdict_shown`]). The disposition is [`Disposition`], the one
//! definition of the receiver's decision (integration ruling C-10; AR-3, one
//! definition per authority type), and an attempt is keyed by Work's
//! [`RunAttemptId`]. The run and task identities are receipt-side until Work
//! publishes its own (BEY-7596). The error class is the five-value v1
//! vocabulary of buildctl receipts; the error cause mirrors
//! `receipt-error-cause-v1` (BEY-7534 ruling 1), and a cause word this reader
//! does not know is kept raw beside the class (BEY-7738).

use std::collections::BTreeSet;

use serde::de::Deserializer;
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use crate::eval::{Disposition, Outcome};
use crate::ident::{
    BoundError, BoundedVec, Generation, Id, Name, OperationId, PAGE_MAX_ITEMS, Revision,
};
use crate::model::{RequestClass, WireEnum, wire_enum};
use crate::money::MicroDollars;
use crate::ports::inference::Usage;
use crate::ports::work::{AttemptStatus, RunAttemptId};

pub mod join;
pub mod record;
pub mod schema;

/// The receipt's encoding of [`RunReceipt::disposition`]: the one
/// [`Disposition`] with its `answered_via` member always present, `null`
/// when not recorded. The receipt's export keeps the lanes2 subset, where a
/// member that may be empty is present as `null` (FC-T1). The Work store and
/// the Work port encode the disposition itself, where the member is absent
/// when not recorded, so a stored disposition re-encodes byte for byte.
mod disposition_member {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::conversation::index::AnsweredVia;
    use crate::eval::{Disposition, RejectReason};
    use crate::identity::PrincipalRef;
    use crate::ports::checkout::GitObjectId;

    /// [`Disposition`] as the receipt writes it. Each conversion matches
    /// every variant, so a new disposition does not compile until the
    /// receipt encodes it.
    #[derive(Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    enum ReceiptDisposition {
        Accepted {
            receiver: PrincipalRef,
            candidate: GitObjectId,
            #[serde(deserialize_with = "crate::ident::nullable")]
            answered_via: Option<AnsweredVia>,
        },
        Rejected {
            receiver: PrincipalRef,
            candidate: GitObjectId,
            reason: RejectReason,
            #[serde(deserialize_with = "crate::ident::nullable")]
            answered_via: Option<AnsweredVia>,
        },
    }

    impl From<Disposition> for ReceiptDisposition {
        fn from(disposition: Disposition) -> Self {
            match disposition {
                Disposition::Accepted {
                    receiver,
                    candidate,
                    answered_via,
                } => Self::Accepted {
                    receiver,
                    candidate,
                    answered_via,
                },
                Disposition::Rejected {
                    receiver,
                    candidate,
                    reason,
                    answered_via,
                } => Self::Rejected {
                    receiver,
                    candidate,
                    reason,
                    answered_via,
                },
            }
        }
    }

    impl From<ReceiptDisposition> for Disposition {
        fn from(shown: ReceiptDisposition) -> Self {
            match shown {
                ReceiptDisposition::Accepted {
                    receiver,
                    candidate,
                    answered_via,
                } => Self::Accepted {
                    receiver,
                    candidate,
                    answered_via,
                },
                ReceiptDisposition::Rejected {
                    receiver,
                    candidate,
                    reason,
                    answered_via,
                } => Self::Rejected {
                    receiver,
                    candidate,
                    reason,
                    answered_via,
                },
            }
        }
    }

    pub(super) fn serialize<S: Serializer>(
        disposition: &Option<Disposition>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        disposition
            .clone()
            .map(ReceiptDisposition::from)
            .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Disposition>, D::Error> {
        Ok(Option::<ReceiptDisposition>::deserialize(deserializer)?.map(Disposition::from))
    }
}

pub use crate::build::JobState;

pub use join::{
    AttemptRecord, JobRecord, JobRef, JournalRecord, RunRecord, UsageRead, UsageRecord, assemble,
    derive_error,
};

/// The scoped watermark returned by the owner socket's usage read. The
/// receipt carries both members as [`FactsThrough`] (revision 2); the join's
/// [`UsageRead`] takes the scope word beside its numeric sequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageReadDocument {
    /// The usage store generation.
    pub usage_generation: Generation,
    /// The numeric sequence reached by this read.
    pub facts_through: u64,
    /// The organization UUID or the reserved `local` store scope.
    pub facts_scope: Name,
    /// Facts in sequence order.
    pub facts: BoundedVec<UsageRecord, RUN_RECEIPT_LINES_MAX>,
}

/// The sibling journal route's response document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageJournalRead {
    /// The sent records for the requested operation ids.
    pub records: BoundedVec<JournalRecord, RUN_RECEIPT_LINES_MAX>,
}

/// The consistent Work-store cut used to compose a receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkCut {
    /// The store generation. A restored store starts a new generation.
    pub generation: Generation,
    /// The commit observed at that generation.
    pub commit: Revision,
}

wire_enum! {
    /// The owner-side attribution state for usage evidence.
    pub enum AttributionCoverage {
        /// Every visible operation was attributed.
        Complete = "complete",
        /// Some operations were hidden by the reader's scope.
        Partial = "partial",
    }
}

/// Usage visibility and paging coverage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageCoverage {
    /// Whether attribution is complete for this reader.
    pub attribution: AttributionCoverage,
    /// Number of operations hidden by the reader's scope.
    pub hidden_operations: u64,
}

wire_enum! {
    /// The state of the journal owner read.
    pub enum JournalState {
        /// Rows were read.
        Present = "present",
        /// The owner has no journal rows for this run.
        Absent = "absent",
        /// The owner could not read the journal without losing truth.
        Unavailable = "unavailable",
    }
}

/// Evidence returned by the usage owner for one bounded page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageEvidence {
    /// The usage store generation. A restore starts a new generation, so a
    /// lower watermark is only comparable within this generation.
    pub usage_generation: Generation,
    /// The watermark shared by every page of this read.
    pub facts_through: u64,
    /// Facts at or below the watermark.
    pub facts: Vec<UsageRecord>,
    /// Journal evidence for the same owner read.
    pub journal: JournalEvidence,
    /// Scope coverage for the page.
    pub coverage: UsageCoverage,
    /// Opaque continuation cursor. Its first page pins `facts_through`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next: Option<crate::ident::Opaque>,
}

/// A continuation token paired with the first page's usage cut. The owner
/// still receives only the opaque token; the reader checks every returned page
/// against this pin before composing any receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageEvidenceCursor {
    /// The owner's opaque continuation token.
    pub token: crate::ident::Opaque,
    /// The generation pinned by the first page.
    pub usage_generation: Generation,
    /// The watermark pinned by the first page.
    pub facts_through: u64,
}

impl UsageEvidenceCursor {
    /// Capture the first page's cut when it offers a continuation.
    pub fn from_page(page: &UsageEvidence) -> Option<Self> {
        page.next.clone().map(|token| Self {
            token,
            usage_generation: page.usage_generation,
            facts_through: page.facts_through,
        })
    }

    /// Refuse a later page from another cut or a fact beyond the pinned cut.
    pub fn check_page(&self, page: &UsageEvidence) -> Result<(), ReceiptError> {
        if page.usage_generation != self.usage_generation
            || page.facts_through != self.facts_through
        {
            return Err(invalid("usage evidence page changed the pinned cut"));
        }
        if let Some(fact) = page
            .facts
            .iter()
            .find(|fact| fact.fact_seq > self.facts_through)
        {
            return Err(ReceiptError::FactAboveWatermark {
                fact_seq: fact.fact_seq,
                facts_through: self.facts_through,
            });
        }
        Ok(())
    }
}

/// Journal evidence carried with a usage page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEvidence {
    /// Whether the journal was present and readable.
    pub state: JournalState,
    /// Rows returned by the owner, empty when absent or unavailable.
    pub rows: Vec<JournalRecord>,
}

/// Receipt-level coverage. The usage owner supplies attribution and hidden
/// operation counts; the journal state remains explicit so unavailable is not
/// mistaken for an empty read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptCoverage {
    /// Usage ATTRIBUTION coverage: whether every fact the owner returned could be attributed to the
    /// run (`complete`) or some could not (`partial`). It says nothing about whether those facts carry
    /// token counts or prices; `totals.complete` says that (run-receipt/1 r3, VIBE-3097: renamed from
    /// `usage`, which read as "the usage is complete").
    pub attribution: AttributionCoverage,
    /// Operations hidden by owner scope.
    pub hidden_operations: u64,
    /// Journal owner state.
    pub journal: JournalState,
}

/// Why an owner could not serve the scoped run receipt read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptReadError {
    /// The commission or run is not visible in this scope.
    #[error("commission_not_found")]
    NotFound,
    /// Work is currently unavailable.
    #[error("work_unavailable")]
    WorkUnavailable,
    /// An evidence owner is unavailable.
    #[error("owner_unavailable: {owner}")]
    OwnerUnavailable { owner: EvidenceOwner },
    /// Evidence did not form a consistent receipt.
    #[error("receipt_inconsistent: {0}")]
    Inconsistent(ReceiptError),
    /// The receipt exceeded its bounded response size.
    #[error("receipt_too_large")]
    TooLarge,
}

wire_enum! {
    /// The owner whose evidence could not be read.
    pub enum EvidenceOwner {
        Usage = "usage",
        Journal = "journal",
        Jobs = "jobs",
    }
}

/// The schema every run receipt names.
pub const RUN_RECEIPT_SCHEMA: &str = "hypervibe.run-receipt/1";
/// The most attempts one receipt holds: one page of items.
pub const RUN_RECEIPT_ATTEMPTS_MAX: usize = PAGE_MAX_ITEMS;
/// The most cost lines one receipt holds, attempts and orphans together.
/// A run with more lines is refused, never truncated.
pub const RUN_RECEIPT_LINES_MAX: usize = 4096;
/// The most bytes an encoded receipt may take. `tests/run_receipt.rs`
/// builds a receipt at its bounds and measures it.
pub const RUN_RECEIPT_MAX_BYTES: usize = 4 * 1024 * 1024;
/// The most bytes of `memory.events` text [`MemoryEvents::parse`] reads.
pub const MEMORY_EVENTS_MAX_BYTES: usize = 1024;

/// The owner's scoped watermark the receipt was assembled from
/// (`hypervibe.run-receipt/1` revision 2): `scope` is exactly the usage
/// owner's `facts_scope` word, `local` on a personal store and otherwise the
/// organization id, the counting scope `fact_seq` is monotonic within; `seq`
/// is exactly the owner's `facts_through`, the `fact_seq` the read reached.
/// Only the object form decodes: a bare integer, the pre-r2 form, is refused
/// by name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    expecting = "facts_through as the object {scope, seq}: the owner's scope word and the fact_seq read through (run-receipt/1 revision 2)"
)]
pub struct FactsThrough {
    /// The owner's counting scope: `local`, or the organization id.
    pub scope: Name,
    /// The `fact_seq` the read reached; every fact is at or below it.
    pub seq: u64,
}

/// One run's full cost: its identity, revisions, verdict and disposition,
/// every attempt with its cost lines, the orphan lines and the totals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunReceipt {
    /// [`RUN_RECEIPT_SCHEMA`].
    pub schema: String,
    /// Which run this is.
    pub run: RunIdentity,
    /// The source revision the run started from, when it has one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub base_revision: Option<Name>,
    /// The revision of the candidate the run produced, when it produced one:
    /// the text of the candidate's [`GitObjectId`](crate::ports::checkout::GitObjectId).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub candidate_revision: Option<Name>,
    /// The independent verifier's verdict on the candidate. `null` means no
    /// verdict exists ("not checked"), which is never a pass.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub verdict: Option<Outcome>,
    /// Why there is no verdict; `null` exactly when there is one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub unverified_reason: Option<UnverifiedReason>,
    /// The named receiver's decision on the candidate, the one
    /// [`Disposition`] (tag `kind`). `null` means not decided yet, which
    /// reads "awaiting acceptance". The receipt always writes the
    /// disposition's `answered_via` member, `null` when Work recorded none
    /// (FC-T1); the disposition's own encoding omits it then.
    #[serde(with = "disposition_member")]
    pub disposition: Option<Disposition>,
    /// The consistent Work-store cut used for this composition.
    pub work_cut: WorkCut,
    /// The usage owner's store generation, independent of the Work store.
    pub usage_generation: Generation,
    /// The scoped watermark of the usage read the receipt was assembled
    /// from: the owner's scope word and the `fact_seq` the reader states it
    /// read up to ([`FactsThrough`], revision 2). Within one scope a receipt
    /// at a higher watermark supersedes one at a lower watermark
    /// ([`RunReceipt::supersedes`]); across scopes neither supersedes.
    pub facts_through: FactsThrough,
    /// Visibility and journal coverage for the read.
    pub coverage: ReceiptCoverage,
    /// Every attempt of the run, by ascending number.
    pub attempts: BoundedVec<AttemptCost, RUN_RECEIPT_ATTEMPTS_MAX>,
    /// Usage facts and job receipts that match no attempt of the run.
    pub orphans: BoundedVec<CostLine, RUN_RECEIPT_LINES_MAX>,
    /// The totals over every line, attempts and orphans together.
    pub totals: CostTotals,
}

/// Which run a receipt describes: Work's task and run, and the commission's
/// operation id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunIdentity {
    /// The Work task, as Work names it.
    pub task: Id,
    /// The run of the task, as Work names it.
    pub run: Id,
    /// The commission's operation id: the operation that admitted the
    /// commission.
    pub operation_id: OperationId,
}

wire_enum! {
    /// Why a receipt has no verdict. Derived from the run: a "not checked"
    /// receipt says whether there was anything to check.
    pub enum UnverifiedReason {
        /// The run produced no candidate, so there is nothing to verify.
        NoCandidate = "no_candidate",
        /// A candidate exists and no verifier has recorded a verdict on it.
        /// The verification job lines show whether one is pending.
        NotVerified = "not_verified",
    }
}

impl UnverifiedReason {
    /// The reason a run with this candidate and no verdict has.
    pub fn for_candidate(candidate_revision: Option<&Name>) -> Self {
        match candidate_revision {
            Some(_) => Self::NotVerified,
            None => Self::NoCandidate,
        }
    }
}

/// One attempt of the run and its cost lines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptCost {
    /// The run attempt: the text form `<run>#<number>` of its
    /// [`RunAttemptId`], whose run is the receipt's run and whose number is
    /// `number`.
    pub attempt: Id,
    /// The operation that started this run attempt: the commission's
    /// admission for attempt 1, `begin_run_attempt` for each later one.
    pub operation_id: OperationId,
    /// The attempt's number within the run, from 1. Unique in a receipt.
    pub number: u32,
    /// Where the attempt is, as Work reports it.
    pub state: AttemptState,
    /// The operation ids of the model calls Work lists for the attempt,
    /// ascending: the keys its inference lines join on.
    pub operations: BoundedVec<OperationId, RUN_RECEIPT_LINES_MAX>,
    /// The attempt's cost lines: at least one inference line, then its jobs.
    pub lines: BoundedVec<CostLine, RUN_RECEIPT_LINES_MAX>,
    /// The totals over this attempt's lines.
    pub totals: CostTotals,
}

wire_enum! {
    /// Where an attempt is: the variants of [`AttemptStatus`] without their
    /// payloads. An attempt waiting for an answer
    /// ([`AttemptStatus::AwaitingInput`]) is `running`: it is live and not
    /// settled, and it holds its effects.
    pub enum AttemptState {
        /// Waiting for placement.
        Queued = "queued",
        /// Executing.
        Running = "running",
        /// Finished with a known result.
        Completed = "completed",
        /// Failed before producing a result.
        Failed = "failed",
        /// Stopped by a cancel.
        Cancelled = "cancelled",
        /// The executor cannot say what happened.
        Unknown = "unknown",
        /// The run's deadline passed: a run attempt's recorded ending
        /// (VIBE-3084).
        TimedOut = "timed_out",
        /// The run stopped without ending, as the next resume found it: a
        /// run attempt's recorded ending (VIBE-3084).
        Lost = "lost",
    }
}

impl From<crate::ports::work::RunAttemptEnding> for AttemptState {
    fn from(ending: crate::ports::work::RunAttemptEnding) -> Self {
        use crate::ports::work::RunAttemptEnding;
        match ending {
            RunAttemptEnding::Completed => Self::Completed,
            RunAttemptEnding::Failed => Self::Failed,
            RunAttemptEnding::Cancelled => Self::Cancelled,
            RunAttemptEnding::TimedOut => Self::TimedOut,
            RunAttemptEnding::Lost => Self::Lost,
        }
    }
}

impl From<&AttemptStatus> for AttemptState {
    fn from(status: &AttemptStatus) -> Self {
        match status {
            AttemptStatus::Queued => Self::Queued,
            AttemptStatus::Running | AttemptStatus::AwaitingInput(_) => Self::Running,
            AttemptStatus::Completed { .. } => Self::Completed,
            AttemptStatus::Failed { .. } => Self::Failed,
            AttemptStatus::Cancelled => Self::Cancelled,
            AttemptStatus::Unknown => Self::Unknown,
        }
    }
}

/// One cost line: a model call's usage fact, or a build or verification job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CostLine {
    /// Inference: one usage fact, or the unknown line of an attempt that no
    /// usage fact names.
    Inference {
        /// The call's operation id (`InferenceRequest.operation_id`, stable
        /// across retries), the join key; `null` only on the stand-in line
        /// of an attempt that lists no call and that no usage fact names.
        #[serde(deserialize_with = "crate::ident::nullable")]
        operation_id: Option<OperationId>,
        /// Throttle's request id (`InferenceOutcome.request_id`), once it is
        /// known: from the fact, or from the client journal once echoed.
        #[serde(deserialize_with = "crate::ident::nullable")]
        request_id: Option<Id>,
        /// The usage fact's `fact_seq`, at or below the receipt's
        /// `facts_through`; `null` when no usage fact was read for the line.
        #[serde(deserialize_with = "crate::ident::nullable")]
        fact_seq: Option<u64>,
        /// The client journal's outcome of a sent request that has no fact
        /// yet; `null` on every other line.
        #[serde(deserialize_with = "crate::ident::nullable")]
        sent: Option<SentOutcome>,
        /// The journal row's send time; `null` on a usage fact line.
        #[serde(deserialize_with = "crate::ident::nullable")]
        sent_at_us: Option<i64>,
        /// Why the call was made, when the usage store records it.
        #[serde(deserialize_with = "crate::ident::nullable")]
        request_class: Option<RequestClass>,
        /// The model that served the call, when known.
        #[serde(deserialize_with = "crate::ident::nullable")]
        model: Option<Name>,
        /// The economic valuation basis supplied by the owner.
        #[serde(deserialize_with = "crate::ident::nullable")]
        valuation: Option<Valuation>,
        /// The settlement state supplied by the owner.
        #[serde(deserialize_with = "crate::ident::nullable")]
        settlement: Option<Settlement>,
        /// The price catalog revision, or `pre-catalog`.
        #[serde(deserialize_with = "crate::ident::nullable")]
        catalog_revision: Option<Name>,
        /// The capacity basis supplied by the owner.
        #[serde(deserialize_with = "crate::ident::nullable")]
        capacity_basis: Option<CapacityBasis>,
        /// The holder of the capacity pool.
        #[serde(deserialize_with = "crate::ident::nullable")]
        holder: Option<Id>,
        /// The tokens the call used; `null` counts are unknown, never zero.
        tokens: Usage,
        /// The line's cost.
        cost: LineCost,
    },
    /// A build or verification job.
    Job {
        /// The job, as Reactor names it.
        job: Id,
        /// What Work admitted the job for; `null` on an orphan, which no
        /// attempt names.
        #[serde(deserialize_with = "crate::ident::nullable")]
        purpose: Option<JobPurpose>,
        /// What the job receipt says; `null` when there is no job receipt.
        #[serde(deserialize_with = "crate::ident::nullable")]
        outcome: Option<JobOutcome>,
        /// The line's cost.
        cost: LineCost,
    },
}

wire_enum! {
    /// The economic valuation basis of an inference fact.
    pub enum Valuation {
        ListPrice = "list_price",
        AllocatedFee = "allocated_fee",
        Unknown = "unknown",
    }
}

wire_enum! {
    /// Settlement coverage of an inference fact.
    pub enum Settlement {
        Known = "known",
        Pending = "pending",
        Unknown = "unknown",
    }
}

wire_enum! {
    /// Capacity provenance carried by an inference fact.
    pub enum CapacityBasis {
        Subscription = "subscription",
        ApiKey = "api_key",
        Overflow = "overflow",
        Reserved = "reserved",
    }
}

/// [`CostLine::order_key`]'s key: kind (inference before job), whether the usage fact is missing, the fact's
/// sequence, whether the send time is missing, the send time, then the operation and request ids (or a job's
/// purpose and id). Rule 6 of run-receipt/1 revision 2; the tuple's order is the sort order.
type OrderKey<'a> = (
    u8,
    bool,
    Option<u64>,
    bool,
    Option<i64>,
    Option<&'a str>,
    Option<&'a str>,
);

impl CostLine {
    /// The line's cost.
    pub fn cost(&self) -> &LineCost {
        match self {
            CostLine::Inference { cost, .. } | CostLine::Job { cost, .. } => cost,
        }
    }

    /// The token counts the line carries: an inference line's [`Usage`],
    /// every count `null` on a line without a usage fact; `None` for a job
    /// line, which never carries tokens.
    pub fn tokens(&self) -> Option<&Usage> {
        match self {
            CostLine::Inference { tokens, .. } => Some(tokens),
            CostLine::Job { .. } => None,
        }
    }

    /// The key lines are ordered by. Rule 6, run-receipt/1 revision 2 (the coordinator's call-order ruling, 14 Nov 2026): inference lines
    /// in call order. A line with a usage fact sorts by its `fact_seq`. The lines without one (a sent request
    /// whose fact has not arrived) follow by the journal row's send time: a fact line carries no send time
    /// (`sent_at_us` is null there), so there is no common clock to interleave them. The operation and
    /// request ids break ties. Jobs follow by purpose, then job id. Plain and JSON print lines in this order.
    fn order_key(&self) -> OrderKey<'_> {
        match self {
            CostLine::Inference {
                operation_id,
                request_id,
                fact_seq,
                sent_at_us,
                ..
            } => (
                0,
                fact_seq.is_none(),
                *fact_seq,
                sent_at_us.is_none(),
                *sent_at_us,
                operation_id.as_ref().map(OperationId::as_str),
                request_id.as_ref().map(Id::as_str),
            ),
            CostLine::Job { job, purpose, .. } => {
                let rank = match purpose {
                    Some(JobPurpose::Build) => 1,
                    Some(JobPurpose::Verification) => 2,
                    None => 3,
                };
                (rank, false, None, false, None, Some(job.as_str()), None)
            }
        }
    }
}

wire_enum! {
    /// What hv-inferenced's client journal on the commissioning machine says
    /// about a request it sent.
    pub enum SentOutcome {
        /// Sent, and not ended yet.
        InFlight = "in_flight",
        /// The call completed.
        Completed = "completed",
        /// The call failed after it started.
        Failed = "failed",
        /// The stream was cut before the call finished.
        Interrupted = "interrupted",
        /// Throttle refused the call.
        Refused = "refused",
    /// The owner returned a row whose raw outcome was malformed. The raw
    /// word stays at the owner edge; the receipt preserves only this state.
    Unknown = "unknown",
    }
}

wire_enum! {
    /// What Work admitted a job for.
    pub enum JobPurpose {
        /// Producing the candidate.
        Build = "build",
        /// Independent verification of the candidate.
        Verification = "verification",
    }
}

/// What a job receipt says about how the job ended.
///
/// On the wire `error_cause` is one member that holds any bounded word. A
/// word this reader knows decodes to [`JobOutcome::error_cause`]; any other
/// word decodes to [`JobOutcome::error_cause_raw`], and the reader falls
/// back to the class (BEY-7738). Every other member is as strict as the rest
/// of the receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "JobOutcomeWire", into = "JobOutcomeWire")]
pub struct JobOutcome {
    /// The job's state.
    pub state: JobState,
    /// The command's exit code, when it exited.
    pub exit_code: Option<i64>,
    /// Whether the kernel's OOM killer stopped the job, when recorded.
    pub oom_killed: Option<bool>,
    /// The job cgroup's `memory.events` counters, when recorded.
    pub memory_events: Option<MemoryEvents>,
    /// The error class; `null` when the job has no error or the evidence does
    /// not classify one.
    pub error_class: Option<ErrorClass>,
    /// The cause that refines the class, when the receipt names one this
    /// reader knows; `None` when it names none. A reader that does not know
    /// a cause falls back to the class: the word is then in
    /// [`JobOutcome::error_cause_raw`] and this is `None`.
    /// Lenient decode is accepted for this field only because it is a
    /// diagnostic observation from an external producer that grants nothing.
    /// Nothing may admit or refuse on `error_cause` or `error_cause_raw`.
    pub error_cause: Option<ErrorCause>,
    /// A cause word this reader does not know, kept verbatim; `None` when
    /// the receipt names no cause or one this reader knows. It is written to
    /// the same `error_cause` member, so a reader that knows the word reads
    /// it as its cause.
    /// Lenient decode is accepted for this field only because it is a
    /// diagnostic observation from an external producer that grants nothing.
    /// Nothing may admit or refuse on `error_cause` or `error_cause_raw`.
    pub error_cause_raw: Option<Name>,
}

/// The wire form of a [`JobOutcome`]: the members as the schema lists them,
/// with `error_cause` as one [`CauseWord`].
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobOutcomeWire {
    state: JobState,
    #[serde(deserialize_with = "crate::ident::nullable")]
    exit_code: Option<i64>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    oom_killed: Option<bool>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    memory_events: Option<MemoryEvents>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    error_class: Option<ErrorClass>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    error_cause: Option<CauseWord>,
}

/// The `error_cause` member: a bounded word ([`Name`]), read as the cause
/// when this reader knows it and kept verbatim when it does not. A value
/// that is not a bounded word is refused.
#[derive(Debug)]
enum CauseWord {
    /// A word this reader knows.
    Known(ErrorCause),
    /// A word this reader does not know.
    Raw(Name),
}

impl Serialize for CauseWord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            CauseWord::Known(cause) => serializer.serialize_str(cause.wire()),
            CauseWord::Raw(word) => word.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for CauseWord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = Name::deserialize(deserializer)?;
        Ok(match ErrorCause::read(word) {
            Ok(cause) => CauseWord::Known(cause),
            Err(word) => CauseWord::Raw(word),
        })
    }
}

impl From<JobOutcomeWire> for JobOutcome {
    fn from(wire: JobOutcomeWire) -> JobOutcome {
        let (error_cause, error_cause_raw) = match wire.error_cause {
            None => (None, None),
            Some(CauseWord::Known(cause)) => (Some(cause), None),
            Some(CauseWord::Raw(word)) => (None, Some(word)),
        };
        JobOutcome {
            state: wire.state,
            exit_code: wire.exit_code,
            oom_killed: wire.oom_killed,
            memory_events: wire.memory_events,
            error_class: wire.error_class,
            error_cause,
            error_cause_raw,
        }
    }
}

impl From<JobOutcome> for JobOutcomeWire {
    /// A known cause is written as its word; otherwise the raw word, if any.
    /// [`JobOutcome::check`] refuses an outcome that holds both.
    fn from(outcome: JobOutcome) -> JobOutcomeWire {
        let error_cause = match (outcome.error_cause, outcome.error_cause_raw) {
            (Some(cause), _) => Some(CauseWord::Known(cause)),
            (None, Some(word)) => Some(CauseWord::Raw(word)),
            (None, None) => None,
        };
        JobOutcomeWire {
            state: outcome.state,
            exit_code: outcome.exit_code,
            oom_killed: outcome.oom_killed,
            memory_events: outcome.memory_events,
            error_class: outcome.error_class,
            error_cause,
        }
    }
}

impl JobOutcome {
    /// A cause needs a class, and must refine that class. A cause word this
    /// reader does not know needs a class too; which class it refines cannot
    /// be checked here, so the class stands alone. A raw word is never one
    /// this reader knows, and never stands beside a known cause.
    pub fn check(&self) -> Result<(), ReceiptError> {
        if let Some(word) = &self.error_cause_raw {
            if self.error_cause.is_some() || ErrorCause::from_wire(word.as_str()).is_some() {
                return Err(ReceiptError::RawCauseMisplaced {
                    cause: word.to_string(),
                });
            }
            if self.error_class.is_none() {
                return Err(ReceiptError::UnknownCauseWithoutClass {
                    cause: word.to_string(),
                });
            }
        }
        match (self.error_class, self.error_cause) {
            (None, Some(cause)) => Err(ReceiptError::CauseWithoutClass { cause }),
            (Some(class), Some(cause)) if cause.class() != class => {
                Err(ReceiptError::CauseContradictsClass { class, cause })
            }
            _ => Ok(()),
        }
    }
}

wire_enum! {
    /// The error class of a job receipt: the five v1 values of buildctl's
    /// `error_class` (BEY-7534 ruling 1 keeps them unchanged).
    pub enum ErrorClass {
        /// The job never started executing.
        DeadStart = "dead_start",
        /// The job hit a deadline.
        Timeout = "timeout",
        /// The command exited with a failure.
        Exit = "exit",
        /// The worker lost the job.
        Lost = "lost",
        /// The build infrastructure failed.
        Infra = "infra",
    }
}

wire_enum! {
    /// The error cause of a job receipt, `receipt-error-cause-v1`: a closed
    /// vocabulary in which every cause refines exactly one
    /// [`ErrorClass`] ([`ErrorCause::class`]). Mirrored word for word, in
    /// its order, from BEY-7534's R1: `CAUSES` in bw-tools
    /// `tools/buildctl/agent_build/error_class.py` at `41f65476ab` (bw-tools
    /// PR 984). Each class name doubles as its class's generic cause when
    /// nothing finer is known; `build_failure` comes from the BEP exit name
    /// (R3), and `infra_download` is reserved for fetch evidence (BEY-7533)
    /// so that the vocabulary does not change when that lands.
    ///
    /// The enum is closed. A receipt can still carry a word from a later
    /// vocabulary: [`JobOutcome`] keeps it in
    /// [`JobOutcome::error_cause_raw`], and the reader falls back to the
    /// class (BEY-7738).
    pub enum ErrorCause {
        /// The job never started executing, and nothing finer is known.
        DeadStart = "dead_start",
        /// The required GPU was not available.
        GpuUnavailable = "gpu_unavailable",
        /// The execution image could not be obtained.
        ImageUnavailable = "image_unavailable",
        /// The source snapshot could not be restored.
        SourceRestoreFailed = "source_restore_failed",
        /// The container could not be created.
        ContainerCreateFailed = "container_create_failed",
        /// The job hit a deadline, and the phase is not known.
        Timeout = "timeout",
        /// Preparation passed its deadline.
        PrepareTimeout = "prepare_timeout",
        /// Execution passed its deadline.
        ExecTimeout = "exec_timeout",
        /// The command exited with a failure, and nothing finer is known.
        Exit = "exit",
        /// The kernel's OOM killer stopped the job.
        Oom = "oom",
        /// Tests failed.
        TestFailure = "test_failure",
        /// The build failed and no test failed.
        BuildFailure = "build_failure",
        /// A download from outside the build failed.
        InfraDownload = "infra_download",
        /// A credential helper failed.
        CredentialHelperFailed = "credential_helper_failed",
        /// The worker lost the job.
        Lost = "lost",
        /// The build infrastructure failed, and nothing finer is known.
        Infra = "infra",
        /// No worker acknowledged the placement.
        PlacementUnacknowledged = "placement_unacknowledged",
        /// The worker failed internally.
        WorkerInternal = "worker_internal",
    }
}

impl ErrorCause {
    /// The one class this cause refines.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::DeadStart
            | Self::GpuUnavailable
            | Self::ImageUnavailable
            | Self::SourceRestoreFailed
            | Self::ContainerCreateFailed => ErrorClass::DeadStart,
            Self::Timeout | Self::PrepareTimeout | Self::ExecTimeout => ErrorClass::Timeout,
            Self::Exit
            | Self::Oom
            | Self::TestFailure
            | Self::BuildFailure
            | Self::InfraDownload
            | Self::CredentialHelperFailed => ErrorClass::Exit,
            Self::Lost => ErrorClass::Lost,
            Self::Infra | Self::PlacementUnacknowledged | Self::WorkerInternal => ErrorClass::Infra,
        }
    }

    /// Read a cause word as a receipt carries it: the cause when this reader
    /// knows the word, else the word itself, for
    /// [`JobOutcome::error_cause_raw`].
    pub fn read(word: Name) -> Result<ErrorCause, Name> {
        ErrorCause::from_wire(word.as_str()).ok_or(word)
    }
}

/// A bounded summary of a cgroup v2 `memory.events` file: the six counters
/// a job receipt records. A counter the file does not hold is `null`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryEvents {
    /// Times usage went below the `memory.low` boundary under pressure.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub low: Option<u64>,
    /// Times usage went over the `memory.high` boundary.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub high: Option<u64>,
    /// Times usage was about to go over the `memory.max` boundary.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub max: Option<u64>,
    /// Times the cgroup reached its limit and reclaim failed.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub oom: Option<u64>,
    /// Processes the OOM killer killed.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub oom_kill: Option<u64>,
    /// Times the OOM killer killed the whole group.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub oom_group_kill: Option<u64>,
}

/// Why [`MemoryEvents::parse`] refused a `memory.events` text.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MemoryEventsError {
    /// The text is longer than [`MEMORY_EVENTS_MAX_BYTES`].
    #[error("memory.events: {len} bytes exceed the {max}-byte bound", max = MEMORY_EVENTS_MAX_BYTES)]
    TooLong {
        /// The refused length.
        len: usize,
    },
    /// A line is not `<key> <count>`.
    #[error("memory.events: line {line} is not a key and a count")]
    Malformed {
        /// The line, from 1.
        line: usize,
    },
    /// A counter appears twice.
    #[error("memory.events: line {line} repeats a counter")]
    Duplicate {
        /// The line, from 1.
        line: usize,
    },
}

impl MemoryEvents {
    /// Read the text of a `memory.events` file, as a job receipt carries it.
    /// Keys other than the six counters are ignored, so a newer kernel's
    /// counters do not break the reader; a malformed line or a repeated
    /// counter is refused, never guessed.
    pub fn parse(text: &str) -> Result<Self, MemoryEventsError> {
        if text.len() > MEMORY_EVENTS_MAX_BYTES {
            return Err(MemoryEventsError::TooLong { len: text.len() });
        }
        let mut events = MemoryEvents::default();
        for (index, line) in text.lines().enumerate() {
            let number = index + 1;
            let mut parts = line.split_ascii_whitespace();
            let (key, count) = match (parts.next(), parts.next(), parts.next()) {
                (None, _, _) => continue,
                (Some(key), Some(count), None) => (key, count),
                _ => return Err(MemoryEventsError::Malformed { line: number }),
            };
            if !count.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(MemoryEventsError::Malformed { line: number });
            }
            let count: u64 = count
                .parse()
                .map_err(|_| MemoryEventsError::Malformed { line: number })?;
            let slot = match key {
                "low" => &mut events.low,
                "high" => &mut events.high,
                "max" => &mut events.max,
                "oom" => &mut events.oom,
                "oom_kill" => &mut events.oom_kill,
                "oom_group_kill" => &mut events.oom_group_kill,
                _ => continue,
            };
            if slot.replace(count).is_some() {
                return Err(MemoryEventsError::Duplicate { line: number });
            }
        }
        Ok(events)
    }

    /// Whether the counters record an OOM kill.
    pub fn shows_oom_kill(&self) -> bool {
        self.oom_kill.is_some_and(|count| count > 0)
            || self.oom_group_kill.is_some_and(|count| count > 0)
    }
}

/// The cost of one line: exactly one of settled, estimated, unknown or not
/// sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum LineCost {
    /// What the owner of the money settled.
    Settled {
        /// The settled amount.
        micros: MicroDollars,
    },
    /// An estimate, with what it is based on. Never shown as settled.
    Estimated {
        /// The estimated amount.
        micros: MicroDollars,
        /// What the estimate is based on.
        basis: EstimateBasis,
    },
    /// Not known. It carries no amount, so it can never read as zero.
    Unknown {
        /// Why it is not known.
        reason: UnknownReason,
    },
    /// The call was refused before any byte of it reached the provider, so
    /// it cost nothing: a known zero with the refusal's cause, never an
    /// unknown cost and never a bare zero. Inference lines only. It is a
    /// before-send refusal at the head (a closed cause, today
    /// `commission_budget`, which the model service answers at admission),
    /// with no upstream attempt, no usage fact and no reservation taken. Its
    /// ONE source is the engine's own stored record of that operation's
    /// refusal (row 5b-9's follow-up, the coordinator's form of 21 November
    /// 2026; the boundary at the provider, rocket-review's corrected
    /// condition); it is never inferred from absent fields (no request id,
    /// no usage fact, no tokens). A call whose request reached upstream, or
    /// whose stream began, is [`LineCost::Unknown`] (`call_not_completed`)
    /// or priced, never not sent.
    NotSent {
        /// Why the call was refused before it reached the provider.
        cause: NotSentCause,
    },
}

impl LineCost {
    /// The amount of a settled or estimated line, zero for a line not sent;
    /// `None` for an unknown one.
    pub fn amount(&self) -> Option<MicroDollars> {
        match self {
            LineCost::Settled { micros } | LineCost::Estimated { micros, .. } => Some(*micros),
            LineCost::Unknown { .. } => None,
            LineCost::NotSent { .. } => Some(MicroDollars(0)),
        }
    }

    /// Whether the cost is unknown.
    pub fn is_unknown(&self) -> bool {
        matches!(self, LineCost::Unknown { .. })
    }
}

wire_enum! {
    /// What an estimated cost is based on.
    pub enum EstimateBasis {
        /// The list-price equivalent of the observed tokens at the served
        /// model, from the usage fact (`list_cost_micros`). Inference lines.
        ListPrice = "list_price",
        /// The job's measured resource use at the economics owner's machine
        /// rate. Job lines.
        ResourceRate = "resource_rate",
        /// Throttle's conservative upper estimate, made before the observed
        /// figure is known. Inference lines. Never shown or summed as
        /// settled.
        Conservative = "conservative",
        /// The amount a live money hold reserves: a pending liability, not
        /// a cost. It is only for the graph's reservation lines (a
        /// `money.hold.placed` fact's reservation, ExplainCost's pending
        /// liability). A run receipt refuses it on every line, with
        /// [`ReceiptError::ReservationCost`].
        Held = "held",
    }
}

wire_enum! {
    /// Why a cost is unknown.
    pub enum UnknownReason {
        /// No usage fact and no sent request is known for the call, or for
        /// an attempt that lists no call. Inference lines.
        NoUsageFact = "no_usage_fact",
        /// The client journal says the request was sent, and no usage fact
        /// for it is at or below the receipt's `facts_through`. A read at a
        /// higher watermark completes it. Inference lines.
        PendingFact = "pending_fact",
        /// The usage fact has no settlement and no list price. Inference
        /// lines.
        NotPriced = "not_priced",
        /// Work admitted the job, and no job receipt was found. Job lines.
        NoJobReceipt = "no_job_receipt",
        /// The job ended, and it has no settlement and no rated estimate. Job
        /// lines.
        NotRated = "not_rated",
        /// The job has not ended, and nothing priced it yet. Job lines.
        Pending = "pending",
        /// The owner states that the amount has not settled yet: a delivery
        /// attempt or a usage fact before its settlement. It carries no
        /// amount. Inference lines.
        PendingSettlement = "pending_settlement",
        /// The call ended before the provider reported its use (row 5b-4).
        /// Inference lines.
        CallNotCompleted = "call_not_completed",
        /// The provider did not report how much the call used (row 5b-4).
        /// Inference lines.
        UsageNotReported = "usage_not_reported",
        /// The served model, or the speed asked for, has no listed price
        /// (row 5b-4). Inference lines.
        RateNotListed = "rate_not_listed",
        /// The computed amount does not fit the stored integer (row 5b-4).
        /// Inference lines.
        AmountOutOfRange = "amount_out_of_range",
    }
}

wire_enum! {
    /// Why a call was refused before any byte of it reached the provider:
    /// the cause of a [`LineCost::NotSent`] line, a closed word of a
    /// before-send refusal at the head, with no upstream attempt, no usage
    /// fact and no reservation taken.
    pub enum NotSentCause {
        /// The commission's sealed budget does not cover the call (row 5b-9).
        CommissionBudget = "commission_budget",
        /// A daily budget, the person's own or the team's, does not cover
        /// the call (record word 6's readers; the receipt is assembled at
        /// read time, so the value is no record row).
        Budget = "budget",
    }
}

/// How a surface shows a verdict or a disposition: the word, the glyph and
/// its ASCII fallback of `tokens/glyphs.json`'s `verdict` and `disposition`
/// entries, which `tests/run_receipt.rs` pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    /// The word.
    pub word: &'static str,
    /// The glyph.
    pub glyph: &'static str,
    /// The glyph's ASCII fallback.
    pub ascii: &'static str,
}

/// A verdict as a surface shows it. No verdict shows "not checked", never a
/// pass; a pass alone reads "awaiting acceptance" ([`Outcome::reading`])
/// until the receiver decides.
pub fn verdict_shown(verdict: Option<Outcome>) -> Shown {
    let (word, glyph, ascii) = match verdict {
        Some(Outcome::Pass) => ("pass", "\u{2713}", "+"),
        Some(Outcome::Fail) => ("fail", "\u{d7}", "x"),
        Some(Outcome::Inconclusive) => ("inconclusive", "?", "?"),
        Some(Outcome::Error) => ("error", "\u{26a0}", "^"),
        None => ("not checked", "\u{b7}", "."),
    };
    Shown { word, glyph, ascii }
}

/// A disposition as a surface shows it beside its verdict: the word is
/// [`Disposition::reading_after`]. With no disposition recorded, a pass
/// shows "awaiting acceptance"; any other verdict, and no verdict, shows "no
/// decision yet" (the design system's `disposition.none`). A run that
/// produced no result has no disposition line, which is not this reading.
pub fn disposition_shown(disposition: Option<&Disposition>, verdict: Option<Outcome>) -> Shown {
    let (glyph, ascii) = match (disposition, verdict) {
        (Some(Disposition::Accepted { .. }), _) => ("\u{2713}", "+"),
        (Some(Disposition::Rejected { .. }), _) => ("\u{d7}", "x"),
        (None, Some(Outcome::Pass)) => ("\u{2026}", "~"),
        (None, _) => ("\u{b7}", "."),
    };
    Shown {
        word: Disposition::reading_after(disposition, verdict),
        glyph,
        ascii,
    }
}

/// Totals over a set of lines. The three states are never added together:
/// the settled sum, the estimated sum and the unknown line count stand side
/// by side. The known token total stands beside them, so that a client
/// shows it and never adds counts up itself (CMP-FR-40).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CostTotals {
    /// The sum of the settled lines; `null` when no line is settled.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub settled_micros: Option<MicroDollars>,
    /// How many lines are settled.
    pub settled_lines: u32,
    /// The sum of the estimated lines; `null` when no line is estimated.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub estimated_micros: Option<MicroDollars>,
    /// How many lines are estimated.
    pub estimated_lines: u32,
    /// How many lines are unknown.
    pub unknown_lines: u32,
    /// Whether no line is unknown. Only a complete total is a full cost.
    pub complete: bool,
    /// The known token total: over every line that carries token counts,
    /// the sum of `input_tokens + output_tokens + cache_read_tokens +
    /// cache_write_tokens`, the same sum as
    /// [`TokenSpend::total_tokens`](crate::money::TokenSpend::total_tokens).
    /// `reasoning_tokens` is excluded because the output count already
    /// includes it. A line's count is known when those four are all known.
    /// `null` when any line that carries token counts has one of the four
    /// `null`, which every inference line without a usage fact has
    /// (`pending_fact` and `no_usage_fact`). A job line adds nothing, so
    /// lines without a model call total `0`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub tokens: Option<u64>,
}

impl CostTotals {
    /// The totals of `lines`. An unknown line adds to the unknown count and
    /// to no sum, and each line adds the token counts it carries
    /// ([`CostLine::tokens`]). A money sum that leaves the microdollar range
    /// or a token total that leaves `u64` is [`ReceiptError::Overflow`],
    /// never saturated.
    pub fn of<'a>(lines: impl IntoIterator<Item = &'a CostLine>) -> Result<Self, ReceiptError> {
        Self::of_costs(lines.into_iter().map(|line| (line.cost(), line.tokens())))
    }

    /// The totals of line costs, each with the token counts its line carries
    /// (`None` for a line that never carries tokens), by the same rule as
    /// [`CostTotals::of`]: an unknown cost adds to the unknown count and to
    /// no sum, an estimate never adds to the settled sum, and a line whose
    /// four counts are not all known makes the token total `null`. Every
    /// known count is added with checked arithmetic whatever the other lines
    /// hold, so an overflow is refused in any line order.
    pub fn of_costs<'a>(
        lines: impl IntoIterator<Item = (&'a LineCost, Option<&'a Usage>)>,
    ) -> Result<Self, ReceiptError> {
        let mut totals = CostTotals {
            settled_micros: None,
            settled_lines: 0,
            estimated_micros: None,
            estimated_lines: 0,
            unknown_lines: 0,
            complete: true,
            tokens: None,
        };
        let mut tokens: u64 = 0;
        let mut tokens_known = true;
        for (cost, usage) in lines {
            if let Some(usage) = usage {
                match line_tokens(usage)? {
                    Some(count) => {
                        tokens = tokens.checked_add(count).ok_or(ReceiptError::Overflow)?;
                    }
                    None => tokens_known = false,
                }
            }
            match *cost {
                LineCost::Settled { micros } => {
                    totals.settled_micros = Some(add(totals.settled_micros, micros)?);
                    totals.settled_lines = count(totals.settled_lines)?;
                }
                LineCost::Estimated { micros, .. } => {
                    totals.estimated_micros = Some(add(totals.estimated_micros, micros)?);
                    totals.estimated_lines = count(totals.estimated_lines)?;
                }
                LineCost::Unknown { .. } => {
                    totals.unknown_lines = count(totals.unknown_lines)?;
                    totals.complete = false;
                }
                // A known zero: it adds nothing to a sum and keeps the total
                // complete. The totals carry no count of their own for it (the
                // export's subset requires every member), and a reader counts
                // such lines by their state.
                LineCost::NotSent { .. } => {}
            }
        }
        totals.tokens = tokens_known.then_some(tokens);
        Ok(totals)
    }
}

/// One line's token count for [`CostTotals::tokens`]: input, output, cache
/// read and cache write, `None` unless all four are known. Reasoning is
/// already inside output.
fn line_tokens(usage: &Usage) -> Result<Option<u64>, ReceiptError> {
    let (Some(input), Some(output), Some(cache_read), Some(cache_write)) = (
        usage.input_tokens,
        usage.output_tokens,
        usage.cache_read_tokens,
        usage.cache_write_tokens,
    ) else {
        return Ok(None);
    };
    [output, cache_read, cache_write]
        .into_iter()
        .try_fold(input, u64::checked_add)
        .map(Some)
        .ok_or(ReceiptError::Overflow)
}

fn add(sum: Option<MicroDollars>, micros: MicroDollars) -> Result<MicroDollars, ReceiptError> {
    match sum {
        None => Ok(micros),
        Some(MicroDollars(sum)) => sum
            .checked_add(micros.0)
            .map(MicroDollars)
            .ok_or(ReceiptError::Overflow),
    }
}

fn count(lines: u32) -> Result<u32, ReceiptError> {
    lines.checked_add(1).ok_or(ReceiptError::Overflow)
}

/// Why a run receipt could not be assembled, encoded or decoded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptError {
    /// The document names another schema.
    #[error("run receipt: schema is {found:?}, expected {expected}", expected = RUN_RECEIPT_SCHEMA)]
    Schema {
        /// The schema it names.
        found: String,
    },
    /// A value is outside its bound.
    #[error("run receipt: {field}: {error}")]
    Bound {
        /// The field.
        field: &'static str,
        /// The bound it broke.
        error: BoundError,
    },
    /// More cost lines than [`RUN_RECEIPT_LINES_MAX`]: refused, never cut.
    #[error("run receipt: {lines} cost lines exceed the bound of {max}", max = RUN_RECEIPT_LINES_MAX)]
    TooManyLines {
        /// The refused count.
        lines: usize,
    },
    /// Two attempts carry one number. An attempt's id is derived from the
    /// run and the number ([`RunAttemptId`]), so two attempts with one id
    /// are this error too.
    #[error("run receipt: attempt number {number} appears twice")]
    DuplicateAttemptNumber {
        /// The number.
        number: u32,
    },
    /// One usage fact appears twice, which would count it twice.
    #[error("run receipt: usage fact {fact_seq} appears twice")]
    DuplicateFact {
        /// The fact's `fact_seq`.
        fact_seq: u64,
    },
    /// One model call is listed twice: by two attempts, or twice by one.
    #[error("run receipt: operation {operation} is listed twice")]
    DuplicateOperation {
        /// The operation id.
        operation: String,
    },
    /// The client journal holds one sent request twice.
    #[error("run receipt: the journal holds operation {operation} twice")]
    DuplicateJournalEntry {
        /// The operation id.
        operation: String,
    },
    /// A usage fact above the watermark the read states: the read is
    /// inconsistent.
    #[error("run receipt: usage fact {fact_seq} is above the watermark {facts_through}")]
    FactAboveWatermark {
        /// The fact's `fact_seq`.
        fact_seq: u64,
        /// The read's watermark.
        facts_through: u64,
    },
    /// A journal row and a usage fact share a request id and name different
    /// operations.
    #[error("run receipt: request {request_id} names two operations")]
    JournalFactMismatch {
        /// The request id.
        request_id: String,
    },
    /// A receipt whose watermark is below the previous one's: a store
    /// inconsistency, refused rather than averaged away.
    #[error("run receipt: the watermark moved back from {previous} to {next}")]
    WatermarkBehind {
        /// The previous receipt's `facts_through`.
        previous: u64,
        /// This receipt's `facts_through`.
        next: u64,
    },
    /// The two receipts' watermarks count in different scopes: neither
    /// supersedes the other, and the pair is refused rather than compared.
    #[error("run receipt: the watermark scope changed from {previous} to {next}")]
    WatermarkScopeChanged {
        /// The previous receipt's `facts_through.scope`.
        previous: String,
        /// This receipt's `facts_through.scope`.
        next: String,
    },
    /// The Work cut moved backwards within a generation.
    #[error("run receipt: the Work cut moved backwards")]
    WorkCutBehind {
        /// The previous cut.
        previous: WorkCut,
        /// The next cut.
        next: WorkCut,
    },
    /// Two receipts of different runs.
    #[error("run receipt: the receipts describe different runs")]
    NotTheSameRun,
    /// One job appears twice: named by two attempts, or with two receipts.
    #[error("run receipt: job {job} appears twice")]
    DuplicateJob {
        /// The job id.
        job: String,
    },
    /// A job outcome names a cause without a class.
    #[error("run receipt: error cause {cause} has no error class")]
    CauseWithoutClass {
        /// The cause.
        cause: ErrorCause,
    },
    /// A job outcome names a cause that refines another class.
    #[error("run receipt: error cause {cause} does not refine error class {class}")]
    CauseContradictsClass {
        /// The class.
        class: ErrorClass,
        /// The cause.
        cause: ErrorCause,
    },
    /// A job outcome names a cause word this reader does not know, without
    /// a class to fall back to.
    #[error("run receipt: unknown error cause {cause} has no error class")]
    UnknownCauseWithoutClass {
        /// The word, verbatim.
        cause: String,
    },
    /// A job outcome keeps a cause word raw although this reader knows the
    /// word, or keeps one beside a known cause.
    #[error("run receipt: raw error cause {cause} is a known word or beside a known cause")]
    RawCauseMisplaced {
        /// The raw word.
        cause: String,
    },
    /// The disposition decides on a candidate other than the receipt's.
    #[error("run receipt: the disposition names another candidate than the receipt")]
    DispositionCandidateMismatch,
    /// A verdict on a candidate the receipt does not name.
    #[error("run receipt: a verdict without a candidate revision")]
    VerdictWithoutCandidate,
    /// A total leaves its range: a money sum the microdollar range, a line
    /// count `u32`, or the token total `u64`.
    #[error("run receipt: a total exceeds its range")]
    Overflow,
    /// A line's cost is a hold's reservation ([`EstimateBasis::Held`]),
    /// which no receipt line carries.
    #[error(
        "run receipt: a line's cost is estimated on the {basis} basis, a hold's reservation, which no receipt line carries"
    )]
    ReservationCost {
        /// The basis refused.
        basis: EstimateBasis,
    },
    /// A decoded document breaks a rule of the receipt.
    #[error("run receipt: {detail}")]
    Invalid {
        /// The rule it breaks.
        detail: String,
    },
    /// An encoded document is larger than [`RUN_RECEIPT_MAX_BYTES`].
    #[error("run receipt: {len} bytes exceed the {max}-byte bound", max = RUN_RECEIPT_MAX_BYTES)]
    TooLarge {
        /// The refused length.
        len: usize,
    },
    /// The bytes are not a run receipt.
    #[error("run receipt: does not decode: {detail}")]
    Decode {
        /// The decoder's message.
        detail: String,
    },
}

fn invalid(detail: impl Into<String>) -> ReceiptError {
    ReceiptError::Invalid {
        detail: detail.into(),
    }
}

impl RunReceipt {
    /// Whether the verifier passed the candidate. A receipt with no verdict
    /// was not checked, and is not a pass.
    pub fn passed(&self) -> bool {
        self.verdict == Some(Outcome::Pass)
    }

    /// Every line of the receipt: each attempt's lines in order, then the
    /// orphans.
    pub fn lines(&self) -> impl Iterator<Item = &CostLine> {
        self.attempts
            .iter()
            .flat_map(|attempt| attempt.lines.iter())
            .chain(self.orphans.iter())
    }

    /// Check every rule of the receipt: the schema, the attempt order and
    /// ids (each attempt's id is its [`RunAttemptId`] under the receipt's
    /// run), the line rules of [`CostLine`], the job outcomes and every
    /// total.
    pub fn check(&self) -> Result<(), ReceiptError> {
        if self.schema != RUN_RECEIPT_SCHEMA {
            return Err(ReceiptError::Schema {
                found: self.schema.clone(),
            });
        }
        if let Some(disposition) = &self.disposition
            && self.candidate_revision.as_ref().map(Name::as_str)
                != Some(disposition.candidate().as_str())
        {
            return Err(ReceiptError::DispositionCandidateMismatch);
        }
        if self.verdict.is_some() && self.candidate_revision.is_none() {
            return Err(ReceiptError::VerdictWithoutCandidate);
        }
        let reason = match self.verdict {
            Some(_) => None,
            None => Some(UnverifiedReason::for_candidate(
                self.candidate_revision.as_ref(),
            )),
        };
        if self.unverified_reason != reason {
            return Err(invalid(
                "the unverified reason does not match the verdict and the candidate",
            ));
        }
        let lines = self.lines().count();
        if lines > RUN_RECEIPT_LINES_MAX {
            return Err(ReceiptError::TooManyLines { lines });
        }
        let mut seen = Seen::default();
        let mut previous: Option<u32> = None;
        for attempt in &self.attempts {
            match previous {
                Some(number) if number == attempt.number => {
                    return Err(ReceiptError::DuplicateAttemptNumber { number });
                }
                Some(number) if number > attempt.number => {
                    return Err(invalid("attempts are not in ascending number order"));
                }
                _ => {}
            }
            previous = Some(attempt.number);
            if !names_attempt(&self.run.run, attempt.number, attempt.attempt.as_str()) {
                return Err(invalid(format!(
                    "attempt {}: not run attempt {} of run {}",
                    attempt.attempt, attempt.number, self.run.run
                )));
            }
            if attempt.operations.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(invalid(format!(
                    "attempt {}: its operations are not ascending and unique",
                    attempt.attempt
                )));
            }
            for operation in attempt.operations.iter() {
                if !seen.operations.insert(operation.as_str()) {
                    return Err(ReceiptError::DuplicateOperation {
                        operation: operation.to_string(),
                    });
                }
            }
        }
        for attempt in &self.attempts {
            check_lines(
                &attempt.lines,
                Some(attempt),
                self.facts_through.seq,
                &mut seen,
            )?;
            if attempt.totals != CostTotals::of(attempt.lines.iter())? {
                return Err(invalid(format!(
                    "attempt {}: the totals do not match its lines",
                    attempt.attempt
                )));
            }
        }
        check_lines(&self.orphans, None, self.facts_through.seq, &mut seen)?;
        let mut expected_totals = CostTotals::of(self.lines())?;
        if !matches!(self.coverage.attribution, AttributionCoverage::Complete)
            || matches!(self.coverage.journal, JournalState::Unavailable)
        {
            expected_totals.complete = false;
        }
        if self.totals != expected_totals {
            return Err(invalid("the totals do not match the lines"));
        }
        Ok(())
    }

    /// Whether this receipt supersedes `previous`, a receipt of the same run
    /// assembled earlier: any changed evidence refreshes it, even at the same
    /// cuts. A watermark lower than the previous one is a store
    /// inconsistency and is refused ([`ReceiptError::WatermarkBehind`]), as
    /// is a receipt of another run.
    pub fn supersedes(&self, previous: &RunReceipt) -> Result<bool, ReceiptError> {
        if self.run != previous.run {
            return Err(ReceiptError::NotTheSameRun);
        }
        if self.usage_generation < previous.usage_generation {
            return Err(invalid("usage generation is behind the previous receipt"));
        }
        if self.facts_through.scope != previous.facts_through.scope {
            return Err(ReceiptError::WatermarkScopeChanged {
                previous: previous.facts_through.scope.to_string(),
                next: self.facts_through.scope.to_string(),
            });
        }
        if self.usage_generation == previous.usage_generation
            && self.facts_through.seq < previous.facts_through.seq
        {
            return Err(ReceiptError::WatermarkBehind {
                previous: previous.facts_through.seq,
                next: self.facts_through.seq,
            });
        }
        if self.work_cut.generation < previous.work_cut.generation
            || (self.work_cut.generation == previous.work_cut.generation
                && self.work_cut.commit < previous.work_cut.commit)
        {
            return Err(ReceiptError::WorkCutBehind {
                previous: previous.work_cut,
                next: self.work_cut,
            });
        }
        Ok(self != previous)
    }
}

/// Whether `text` is the text form of run attempt `number` of `run`. One
/// run attempt has one text, so a duplicate attempt id is a duplicate
/// number.
fn names_attempt(run: &Id, number: u32, text: &str) -> bool {
    RunAttemptId::parse(text).is_ok_and(|id| id.run() == run && id.number().get() == number)
}

/// The identities a check has seen, across attempts and orphans.
#[derive(Default)]
struct Seen<'a> {
    operations: BTreeSet<&'a str>,
    facts: BTreeSet<u64>,
    jobs: BTreeSet<&'a str>,
}

/// The line rules:
///
/// - lines are in order;
/// - a fact line names its operation and request, is at or below the
///   watermark, carries no journal outcome, and is never marked missing or
///   pending;
/// - a line without a fact carries no tokens and is either `pending_fact`
///   (it names the operation and the journal's outcome) or `no_usage_fact`
///   (no request and no outcome);
/// - under an attempt, every inference line names one of the attempt's
///   operations, every operation has a line, and an attempt that lists no
///   operation and has no fact has exactly one stand-in line with no
///   operation;
/// - an orphan names an operation that no attempt lists;
/// - a job line without an outcome is unknown for `no_job_receipt`, and no
///   other line uses that reason; an orphan job has no purpose;
/// - every basis and reason belongs to its line's kind;
/// - `fact_seq` and job ids are unique.
fn check_lines<'a>(
    lines: &'a [CostLine],
    parent: Option<&'a AttemptCost>,
    facts_through: u64,
    seen: &mut Seen<'a>,
) -> Result<(), ReceiptError> {
    if lines
        .windows(2)
        .any(|pair| pair[0].order_key() >= pair[1].order_key())
    {
        return Err(invalid("cost lines are not in order"));
    }
    let mut inference = 0usize;
    let mut stand_in = false;
    let mut covered: BTreeSet<&str> = BTreeSet::new();
    for line in lines {
        match line {
            CostLine::Inference {
                operation_id,
                request_id,
                fact_seq,
                sent,
                sent_at_us,
                valuation,
                settlement,
                catalog_revision,
                capacity_basis,
                holder,
                tokens,
                cost,
                ..
            } => {
                inference += 1;
                if let Some(operation) = operation_id {
                    let listed = seen.operations.contains(operation.as_str());
                    match parent {
                        Some(attempt) if attempt.operations.binary_search(operation).is_err() => {
                            return Err(invalid(format!(
                                "attempt {}: a line names operation {operation}, which it does not list",
                                attempt.attempt
                            )));
                        }
                        None if listed && request_id.is_some() => {
                            return Err(invalid(format!(
                                "an orphan names operation {operation}, which an attempt lists"
                            )));
                        }
                        _ => {}
                    }
                    covered.insert(operation.as_str());
                }
                match (fact_seq, cost) {
                    (Some(fact_seq), cost) => {
                        if !seen.facts.insert(*fact_seq) {
                            return Err(ReceiptError::DuplicateFact {
                                fact_seq: *fact_seq,
                            });
                        }
                        if *fact_seq > facts_through {
                            return Err(ReceiptError::FactAboveWatermark {
                                fact_seq: *fact_seq,
                                facts_through,
                            });
                        }
                        if ((operation_id.is_none() || request_id.is_none()) && parent.is_some())
                            || sent.is_some()
                            || sent_at_us.is_some()
                        {
                            return Err(invalid(format!(
                                "usage fact {fact_seq}: nullable identities require an orphan; journal data is forbidden"
                            )));
                        }
                        if matches!(
                            cost,
                            LineCost::Unknown {
                                reason: UnknownReason::NoUsageFact | UnknownReason::PendingFact
                            }
                        ) {
                            return Err(invalid(format!(
                                "usage fact {fact_seq} is marked as missing"
                            )));
                        }
                        // A call refused before any byte reached the provider
                        // has no usage fact (R14-03, VIBE-3669).
                        if matches!(cost, LineCost::NotSent { .. }) {
                            return Err(invalid(format!(
                                "usage fact {fact_seq}: a call that was not sent has no usage fact"
                            )));
                        }
                    }
                    (None, cost) => {
                        if *tokens != Usage::default() {
                            return Err(invalid("a line without a usage fact carries tokens"));
                        }
                        if valuation.is_some()
                            || settlement.is_some()
                            || catalog_revision.is_some()
                            || capacity_basis.is_some()
                            || holder.is_some()
                        {
                            return Err(invalid("a line without a usage fact carries provenance"));
                        }
                        match cost {
                            LineCost::Unknown {
                                reason: UnknownReason::PendingFact,
                            } => {
                                if operation_id.is_none() || sent.is_none() {
                                    return Err(invalid(
                                        "a pending line must name its operation and the journal's outcome",
                                    ));
                                }
                            }
                            LineCost::Unknown {
                                reason: UnknownReason::NoUsageFact,
                            } => {
                                if request_id.is_some() || sent.is_some() {
                                    return Err(invalid(
                                        "a line for a call never seen names no request and no outcome",
                                    ));
                                }
                                if operation_id.is_none() {
                                    if parent.is_none() {
                                        return Err(invalid(
                                            "an orphan line must name its operation",
                                        ));
                                    }
                                    stand_in = true;
                                }
                            }
                            // Refused at the head before it reached the
                            // provider: it names its operation (its one source
                            // is that operation's stored refusal), no request,
                            // and no outcome but a refusal (R14-03).
                            LineCost::NotSent { .. } => {
                                if operation_id.is_none()
                                    || request_id.is_some()
                                    || matches!(sent, Some(outcome) if *outcome != SentOutcome::Refused)
                                {
                                    return Err(invalid(
                                        "a line not sent names its operation, no request, and no outcome but refused",
                                    ));
                                }
                            }
                            _ => {
                                return Err(invalid(
                                    "a line without a usage fact must be pending_fact, no_usage_fact or not_sent",
                                ));
                            }
                        }
                    }
                }
                check_kind(cost, true)?;
            }
            CostLine::Job {
                job,
                purpose,
                outcome,
                cost,
            } => {
                if !seen.jobs.insert(job.as_str()) {
                    return Err(ReceiptError::DuplicateJob {
                        job: job.to_string(),
                    });
                }
                if parent.is_some() != purpose.is_some() {
                    return Err(invalid(format!(
                        "job {job}: a purpose comes from the attempt that admitted it"
                    )));
                }
                let no_receipt = *cost
                    == LineCost::Unknown {
                        reason: UnknownReason::NoJobReceipt,
                    };
                match outcome {
                    Some(outcome) => {
                        outcome.check()?;
                        if no_receipt {
                            return Err(invalid(format!(
                                "job {job} has a receipt and is marked as missing one"
                            )));
                        }
                    }
                    None => {
                        if parent.is_none() || !no_receipt {
                            return Err(invalid(format!(
                                "job {job} has no receipt and is not unknown for no_job_receipt"
                            )));
                        }
                    }
                }
                check_kind(cost, false)?;
            }
        }
    }
    if let Some(attempt) = parent {
        if inference == 0 {
            return Err(invalid(format!(
                "attempt {} has no inference line",
                attempt.attempt
            )));
        }
        if stand_in && (inference > 1 || !attempt.operations.is_empty()) {
            return Err(invalid(format!(
                "attempt {}: a stand-in line stands beside its calls",
                attempt.attempt
            )));
        }
        if let Some(operation) = attempt
            .operations
            .iter()
            .find(|operation| !covered.contains(operation.as_str()))
        {
            return Err(invalid(format!(
                "attempt {}: operation {operation} has no line",
                attempt.attempt
            )));
        }
    }
    Ok(())
}

/// Whether a line's basis or reason belongs to its kind.
fn check_kind(cost: &LineCost, inference: bool) -> Result<(), ReceiptError> {
    if let LineCost::Estimated {
        basis: basis @ EstimateBasis::Held,
        ..
    } = cost
    {
        return Err(ReceiptError::ReservationCost { basis: *basis });
    }
    let fits = match cost {
        LineCost::Settled { .. } => true,
        LineCost::Estimated { basis, .. } => match basis {
            EstimateBasis::ListPrice | EstimateBasis::Conservative => inference,
            EstimateBasis::ResourceRate => !inference,
            // Refused above, with its typed error.
            EstimateBasis::Held => false,
        },
        LineCost::Unknown { reason } => {
            inference
                == matches!(
                    reason,
                    UnknownReason::NoUsageFact
                        | UnknownReason::PendingFact
                        | UnknownReason::NotPriced
                        | UnknownReason::PendingSettlement
                        | UnknownReason::CallNotCompleted
                        | UnknownReason::UsageNotReported
                        | UnknownReason::RateNotListed
                        | UnknownReason::AmountOutOfRange
                )
        }
        LineCost::NotSent { .. } => inference,
    };
    if fits {
        Ok(())
    } else {
        Err(invalid(
            "a cost names a basis or a reason of the other line kind",
        ))
    }
}

/// Decode a run receipt: refuse more than [`RUN_RECEIPT_MAX_BYTES`] before
/// parsing, refuse unknown fields and missing members, then
/// [`RunReceipt::check`].
pub fn decode(bytes: &[u8]) -> Result<RunReceipt, ReceiptError> {
    if bytes.len() > RUN_RECEIPT_MAX_BYTES {
        return Err(ReceiptError::TooLarge { len: bytes.len() });
    }
    let receipt: RunReceipt =
        serde_json::from_slice(bytes).map_err(|error| ReceiptError::Decode {
            detail: error.to_string(),
        })?;
    receipt.check()?;
    Ok(receipt)
}

/// Encode a checked run receipt as compact JSON within
/// [`RUN_RECEIPT_MAX_BYTES`].
pub fn encode(receipt: &RunReceipt) -> Result<Vec<u8>, ReceiptError> {
    receipt.check()?;
    let bytes = serde_json::to_vec(receipt).map_err(|error| ReceiptError::Decode {
        detail: error.to_string(),
    })?;
    if bytes.len() > RUN_RECEIPT_MAX_BYTES {
        return Err(ReceiptError::TooLarge { len: bytes.len() });
    }
    Ok(bytes)
}
