//! Evaluation contracts for one candidate: [`EvalCase`], [`EvalRun`] and
//! [`Verdict`] (BEY-7593, milestone V1-M4; AR-06, BEY-7541), and the
//! receiver's [`Disposition`] (integration ruling C-10).
//!
//! A producer, such as the Rocket! agent, commits a candidate on a candidate
//! ref. An [`EvalCase`] pins what is verified before the check runs: the
//! repository, the base revision, the candidate ref and its commit (the
//! candidate digest), the producer and the [`CheckSpec`]. Reactor runs the
//! check as one job and records an [`EvalRun`]: the job, its attempt and the
//! `source_revision` the job captured. A verifier that is not the producer
//! then issues a [`Verdict`] bound to the candidate digest and the base.
//!
//! These are the build-verification subset of the one evaluation contract in
//! `docs/architecture/graph-and-economics.md`. Case populations, rubrics,
//! baselines and coverage (Rocket! port plan, section 6.1) are not part of
//! v1; adding them changes these documents, and every struct refuses unknown
//! members, so an older reader refuses a newer document instead of dropping
//! its fields.
//!
//! The rules the pure checks hold to:
//!
//! - An [`Outcome`] is `pass`, `fail`, `inconclusive` or `error`. "Not
//!   checked" is not an outcome: it means no verdict exists.
//! - A run whose `source_revision` differs from the candidate digest yields
//!   no verdict ([`VerdictRefusal::SourceRevisionMismatch`]).
//! - A verifier that is the producer yields no verdict
//!   ([`VerdictRefusal::SelfVerification`]). Principals are compared by kind
//!   and id; the organization is ignored, so one principal acting in two
//!   organizations still cannot verify itself.
//! - A candidate ref that no longer names the candidate digest means the
//!   producer rewrote the candidate, and yields no verdict
//!   ([`VerdictRefusal::CandidateRewritten`]).
//! - Missing evidence is never a pass ([`VerdictRefusal::PassWithoutEvidence`]).
//! - A pass reads "awaiting acceptance" ([`Outcome::reading`]). Acceptance is
//!   the receiver's separate [`Disposition`], which no verdict records or
//!   implies.
//!
//! [`Disposition`] is the one definition of the receiver's decision on a
//! candidate: accepted, or rejected with a [`RejectReason`]. A task holds
//! it as `Option<Disposition>`, and `None` reads "awaiting acceptance"
//! ([`Disposition::reading_of`]). Reactor defines the type and records none;
//! the service's Work owner records it.
//!
//! The types are pure: no clock reads, no I/O and no lookup. Every wire
//! struct refuses unknown members, and every string is a bounded
//! [`crate::ident`] value or a parsed git object id.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::conversation::index::AnsweredVia;
use crate::ident::{BoundedVec, Digest, Id, LABEL_MAX_BYTES, LIST_MAX, Name, ShortText};
use crate::identity::PrincipalRef;
use crate::model::wire_enum;
use crate::ports::checkout::GitObjectId;

/// Why a string is not a candidate ref.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RefError {
    /// The ref does not start with `refs/`. A short name could resolve to a
    /// branch, a tag or an option, so only a full ref name is accepted.
    #[error("a candidate ref is a full ref name starting with refs/")]
    NotFull,
    /// The ref is longer than [`LABEL_MAX_BYTES`].
    #[error("a candidate ref has at most {} bytes", LABEL_MAX_BYTES)]
    TooLong,
    /// The ref holds a byte git refuses in a ref name, or one outside the
    /// token alphabet: a space, a control character, `"`, `\`, `~`, `^`,
    /// `:`, `?`, `*` or `[`.
    #[error("a candidate ref holds a character git refuses in a ref name")]
    Character,
    /// The ref has a form git refuses: `..`, `@{`, an empty segment, a
    /// segment starting with `.`, or a name ending in `/`, `.` or `.lock`.
    #[error("a candidate ref has a form git refuses in a ref name")]
    Form,
}

/// The full name of the ref a producer committed its candidate to, such as
/// `refs/heads/candidate/7`. Checked against the git ref-name rules that
/// matter for an unambiguous lookup; git itself still resolves it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CandidateRef(String);

impl CandidateRef {
    /// Parse a ref name.
    pub fn parse(text: &str) -> Result<Self, RefError> {
        let Some(rest) = text.strip_prefix("refs/") else {
            return Err(RefError::NotFull);
        };
        if text.len() > LABEL_MAX_BYTES {
            return Err(RefError::TooLong);
        }
        let refused = |b: u8| {
            !b.is_ascii_graphic()
                || matches!(b, b'"' | b'\\' | b'~' | b'^' | b':' | b'?' | b'*' | b'[')
        };
        if text.bytes().any(refused) {
            return Err(RefError::Character);
        }
        let bad_segment = rest
            .split('/')
            .any(|segment| segment.is_empty() || segment.starts_with('.'));
        if text.contains("..")
            || text.contains("@{")
            || bad_segment
            || text.ends_with('.')
            || text.ends_with(".lock")
        {
            return Err(RefError::Form);
        }
        Ok(Self(text.to_owned()))
    }

    /// The ref name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for CandidateRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for CandidateRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The check a case runs: one complete command under one executor profile.
///
/// The case pins the resolved command, never a recipe name. A recipe name is
/// resolved from the repository's own recipe file, which is part of the
/// candidate the producer wrote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSpec {
    /// The executor profile (image, toolchains and resources), for example
    /// `rust-node`.
    pub profile: Name,
    /// The complete command, one argument per item. Submission refuses an
    /// empty command.
    pub command: BoundedVec<ShortText, LIST_MAX>,
    /// The job's time budget in seconds. `None` takes the profile's budget.
    /// A job that exhausts it reads `inconclusive`.
    pub timeout_seconds: Option<u64>,
}

/// What one evaluation verifies, pinned before the check runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalCase {
    /// The case id, issued by the Work owner.
    pub id: Id,
    /// The repository, as the workspace inventory names it.
    pub repository: Id,
    /// The base revision the candidate was produced on.
    pub base: GitObjectId,
    /// The ref the producer committed the candidate to.
    pub candidate_ref: CandidateRef,
    /// The candidate digest: the commit `candidate_ref` named when the case
    /// was pinned.
    pub candidate: GitObjectId,
    /// Who produced the candidate. The verifier must be someone else.
    pub producer: PrincipalRef,
    /// The check to run.
    pub check: CheckSpec,
}

impl EvalCase {
    /// Refuse a candidate ref that no longer names the candidate digest:
    /// the producer rewrote the candidate. `observed` is the commit the ref
    /// names now, as the caller read it.
    pub fn check_candidate(&self, observed: &GitObjectId) -> Result<(), VerdictRefusal> {
        if observed == &self.candidate {
            Ok(())
        } else {
            Err(VerdictRefusal::CandidateRewritten {
                candidate: self.candidate.to_string(),
                observed: observed.to_string(),
            })
        }
    }
}

/// One execution of a case: the job that ran its check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalRun {
    /// The case this run executes.
    pub case: Id,
    /// The executor's job id.
    pub job: Id,
    /// The attempt that holds the job. `None` until a worker leases it.
    pub attempt: Option<Id>,
    /// The commit the job captured, as the executor reports it.
    pub source_revision: GitObjectId,
}

impl EvalRun {
    /// Refuse a run of another case, or one that captured another commit
    /// than the candidate digest.
    pub fn check(&self, case: &EvalCase) -> Result<(), VerdictRefusal> {
        if self.case != case.id {
            return Err(VerdictRefusal::Mismatch {
                field: "case",
                expected: case.id.to_string(),
                found: self.case.to_string(),
            });
        }
        if self.source_revision != case.candidate {
            return Err(VerdictRefusal::SourceRevisionMismatch {
                candidate: case.candidate.to_string(),
                source_revision: self.source_revision.to_string(),
            });
        }
        Ok(())
    }
}

/// How a candidate with no disposition yet reads after a pass: the one
/// wording [`Outcome::reading`], [`Disposition::reading_of`] and
/// [`Disposition::reading_after`] share.
pub const AWAITING_ACCEPTANCE: &str = "awaiting acceptance";

/// How a candidate with no disposition reads when its verdict is not a pass
/// or it has no verdict: nothing waits for the receiver yet. The design
/// system's `disposition.none` word (tokens/glyphs.json).
pub const NO_DECISION_YET: &str = "no decision yet";

/// The technical result of one check. The wire spelling is snake case:
/// `pass`, `fail`, `inconclusive`, `error`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The check ran on the candidate and passed.
    Pass,
    /// The check ran on the candidate and failed.
    Fail,
    /// The check did not reach a result: its time budget ran out, or it was
    /// cancelled.
    Inconclusive,
    /// The executor failed around the check: the command never started, the
    /// execution was lost, the job was rejected or quarantined, or the
    /// evidence a pass needs is missing.
    Error,
}

impl Outcome {
    /// Every outcome, in wire order.
    pub const ALL: [Outcome; 4] = [
        Outcome::Pass,
        Outcome::Fail,
        Outcome::Inconclusive,
        Outcome::Error,
    ];

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Pass => "pass",
            Outcome::Fail => "fail",
            Outcome::Inconclusive => "inconclusive",
            Outcome::Error => "error",
        }
    }

    /// How a task with this verdict reads. A pass reads "awaiting
    /// acceptance": the receiver's disposition is separate, and no outcome
    /// reads accepted.
    pub fn reading(self) -> &'static str {
        match self {
            Outcome::Pass => AWAITING_ACCEPTANCE,
            Outcome::Fail => "failed",
            Outcome::Inconclusive => "inconclusive",
            Outcome::Error => "error",
        }
    }

    /// Whether the candidate now waits for the receiver's disposition. True
    /// for a pass only.
    pub fn awaits_acceptance(self) -> bool {
        self == Outcome::Pass
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The receiver's disposition of one candidate: the one definition
/// (integration ruling C-10, with the coordinator's reason categories, 8
/// November 2026). The service's Work owner and Rocket!'s result card use
/// this type; no crate defines a second one (BEY-7629).
///
/// A task holds it as `Option<Disposition>`:
///
/// - `None` is pending. It reads "awaiting acceptance"
///   ([`Disposition::reading_of`]). A decision timeout leaves it `None`:
///   nothing decides in the receiver's place, so there is no decider field.
/// - "Needs revision" is a rejection whose reason asks for a revision
///   ([`RejectCategory::NeedsRevision`]). The revision is made as a new
///   commission revision with a new id, never as a third disposition.
/// - "Blocked" is a Work state, not a disposition.
/// - "Inconclusive" and "not run" are verdict states: a task's verdict is
///   `Option<Outcome>`, where `None` is not run and
///   [`Outcome::Inconclusive`] is inconclusive.
///
/// A disposition binds the exact candidate by the candidate digest, the same
/// [`GitObjectId`] a [`Verdict`] binds. The base stays on the verdict the
/// receiver judged. A disposition is not a verdict: a pass alone accepts
/// nothing, and a receiver may reject a candidate that passed.
///
/// Where the receiver answered is the optional `answered_via` member
/// ([`AnsweredVia`]; HV-12, CMP-FR-41): `phone` when the answer came from the
/// phone, for example. An absent member means not recorded; a present `null`
/// is refused, so the member has one encoding and a disposition stored
/// before the member existed re-encodes byte for byte. It is part of the
/// recorded disposition, not a disposition word ([`DispositionWord`]).
///
/// Reactor defines this type and records none. The service records it, for
/// the named receiver only. The wire form is internally tagged, snake case,
/// and refuses unknown members:
/// `{"kind": "accepted", "receiver": {...}, "candidate": "<commit>"}` or
/// `{"kind": "rejected", "receiver": {...}, "candidate": "<commit>",
/// "reason": {"category": "needs_revision", "text": null}}`, each with an
/// optional `"answered_via": "phone"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Disposition {
    /// The receiver accepted the candidate.
    Accepted {
        /// The named receiver who decided.
        receiver: PrincipalRef,
        /// The candidate digest decided on.
        candidate: GitObjectId,
        /// Where the receiver answered; absent when not recorded.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ident::present"
        )]
        answered_via: Option<AnsweredVia>,
    },
    /// The receiver rejected the candidate, for a reason.
    Rejected {
        /// The named receiver who decided.
        receiver: PrincipalRef,
        /// The candidate digest decided on.
        candidate: GitObjectId,
        /// Why, and whether a revision is asked for.
        reason: RejectReason,
        /// Where the receiver answered; absent when not recorded.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ident::present"
        )]
        answered_via: Option<AnsweredVia>,
    },
}

wire_enum! {
    /// The word of a [`Disposition`] without its receiver, candidate or
    /// reason: one unit variant per disposition, spelled as the
    /// disposition's own `kind` tag. A record that carries the decision but
    /// not the full disposition (the graph's `work.disposition.recorded`
    /// fact) carries this word. Its `From<&Disposition>` matches every
    /// disposition, so a new disposition does not compile until it has a
    /// word here.
    pub enum DispositionWord {
        /// [`Disposition::Accepted`].
        Accepted = "accepted",
        /// [`Disposition::Rejected`].
        Rejected = "rejected",
    }
}

impl From<&Disposition> for DispositionWord {
    fn from(disposition: &Disposition) -> Self {
        match disposition {
            Disposition::Accepted { .. } => Self::Accepted,
            Disposition::Rejected { .. } => Self::Rejected,
        }
    }
}

impl Disposition {
    /// The receiver who decided.
    pub fn receiver(&self) -> &PrincipalRef {
        match self {
            Disposition::Accepted { receiver, .. } | Disposition::Rejected { receiver, .. } => {
                receiver
            }
        }
    }

    /// The candidate digest decided on.
    pub fn candidate(&self) -> &GitObjectId {
        match self {
            Disposition::Accepted { candidate, .. } | Disposition::Rejected { candidate, .. } => {
                candidate
            }
        }
    }

    /// Where the receiver answered, when recorded (HV-12, CMP-FR-41).
    pub fn answered_via(&self) -> Option<AnsweredVia> {
        match self {
            Disposition::Accepted { answered_via, .. }
            | Disposition::Rejected { answered_via, .. } => *answered_via,
        }
    }

    /// Whether the receiver accepted the candidate.
    pub fn is_accepted(&self) -> bool {
        matches!(self, Disposition::Accepted { .. })
    }

    /// The rejection reason, when the receiver rejected the candidate.
    pub fn rejection(&self) -> Option<&RejectReason> {
        match self {
            Disposition::Accepted { .. } => None,
            Disposition::Rejected { reason, .. } => Some(reason),
        }
    }

    /// Whether the receiver asks for a revision: a rejection in category
    /// [`RejectCategory::NeedsRevision`]. The revision is a new commission
    /// revision with a new id.
    pub fn asks_for_revision(&self) -> bool {
        self.rejection()
            .is_some_and(|reason| reason.category == RejectCategory::NeedsRevision)
    }

    /// How the disposition reads: "accepted" or "rejected".
    pub fn reading(&self) -> &'static str {
        match self {
            Disposition::Accepted { .. } => "accepted",
            Disposition::Rejected { .. } => "rejected",
        }
    }

    /// How a task's disposition reads, `None` included: `None` is pending
    /// and reads [`AWAITING_ACCEPTANCE`], the wording a pass reads.
    pub fn reading_of(disposition: Option<&Disposition>) -> &'static str {
        disposition.map_or(AWAITING_ACCEPTANCE, Disposition::reading)
    }

    /// How a task's disposition reads beside its verdict. A recorded
    /// disposition reads as itself. With none recorded, only a pass reads
    /// [`AWAITING_ACCEPTANCE`]; any other verdict, and no verdict, reads
    /// [`NO_DECISION_YET`]. A surface that has the verdict uses this
    /// reading; [`Disposition::reading_of`] is the reading after a pass.
    pub fn reading_after(
        disposition: Option<&Disposition>,
        verdict: Option<Outcome>,
    ) -> &'static str {
        match (disposition, verdict) {
            (Some(disposition), _) => disposition.reading(),
            (None, Some(Outcome::Pass)) => AWAITING_ACCEPTANCE,
            (None, _) => NO_DECISION_YET,
        }
    }
}

/// The executor evidence a verdict rests on: one job receipt.
///
/// `state`, `error_class` and `error_cause` are the executor's own words,
/// recorded verbatim (BuildCTL `receipt-error-class-v1` and
/// `receipt-error-cause-v1`). The executor may add words, so they are tokens
/// here; the verifier interprets them when it chooses the outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    /// The executor's job id.
    pub job: Id,
    /// The attempt the receipt belongs to, when a worker leased the job.
    pub attempt: Option<Id>,
    /// The worker that ran it, when one did.
    pub worker: Option<Id>,
    /// The executor's terminal state word, for example `passed`.
    pub state: Name,
    /// The executor's error class, when it reported one.
    pub error_class: Option<Name>,
    /// The executor's error cause, when it reported one.
    pub error_cause: Option<Name>,
    /// The command's exit status, when it ran.
    pub exit_code: Option<i64>,
    /// The commit the job built, as its receipt states it.
    pub source_revision: Option<GitObjectId>,
    /// The digest of the job's artifact archive, when the worker recorded
    /// one.
    pub artifact: Option<Digest>,
}

/// An independent verifier's technical verdict on one candidate.
///
/// A verdict grants nothing: no acceptance, no promotion and no budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    /// The case this verdict answers.
    pub case: Id,
    /// The technical result.
    pub outcome: Outcome,
    /// The candidate digest the verdict binds.
    pub candidate: GitObjectId,
    /// The base revision the verdict binds. A later base needs a new verdict.
    pub base: GitObjectId,
    /// Who issued the verdict.
    pub verifier: PrincipalRef,
    /// The executor evidence.
    pub evidence: EvidenceRef,
}

impl Verdict {
    /// Check the verdict against its case and run.
    ///
    /// Refuses a verdict for another case, candidate, base or job; one whose
    /// evidence names another attempt or another commit than the candidate;
    /// one issued by the producer; and a pass without the evidence a pass
    /// needs (the attempt, the commit, exit status 0 and the artifact).
    pub fn check(&self, case: &EvalCase, run: &EvalRun) -> Result<(), VerdictRefusal> {
        run.check(case)?;
        let pairs = [
            ("case", case.id.as_str(), self.case.as_str()),
            (
                "candidate",
                case.candidate.as_str(),
                self.candidate.as_str(),
            ),
            ("base", case.base.as_str(), self.base.as_str()),
            ("job", run.job.as_str(), self.evidence.job.as_str()),
        ];
        for (field, expected, found) in pairs {
            if expected != found {
                return Err(VerdictRefusal::Mismatch {
                    field,
                    expected: expected.to_owned(),
                    found: found.to_owned(),
                });
            }
        }
        if let (Some(expected), Some(found)) = (&run.attempt, &self.evidence.attempt)
            && expected != found
        {
            return Err(VerdictRefusal::Mismatch {
                field: "attempt",
                expected: expected.to_string(),
                found: found.to_string(),
            });
        }
        if let Some(built) = &self.evidence.source_revision
            && built != &case.candidate
        {
            return Err(VerdictRefusal::SourceRevisionMismatch {
                candidate: case.candidate.to_string(),
                source_revision: built.to_string(),
            });
        }
        if same_principal(&self.verifier, &case.producer) {
            return Err(VerdictRefusal::SelfVerification {
                principal: self.verifier.to_string(),
            });
        }
        if self.outcome == Outcome::Pass {
            let evidence = &self.evidence;
            let missing = if evidence.attempt.is_none() {
                Some("attempt")
            } else if evidence.source_revision.is_none() {
                Some("source_revision")
            } else if evidence.exit_code != Some(0) {
                Some("exit_code 0")
            } else if evidence.artifact.is_none() {
                Some("artifact")
            } else if evidence.error_class.is_some() || evidence.error_cause.is_some() {
                Some("an error-free receipt")
            } else {
                None
            };
            if let Some(missing) = missing {
                return Err(VerdictRefusal::PassWithoutEvidence { missing });
            }
        }
        Ok(())
    }
}

/// Whether two references name the same principal: the same kind and id,
/// in any organization.
pub fn same_principal(a: &PrincipalRef, b: &PrincipalRef) -> bool {
    a.kind == b.kind && a.id == b.id
}

/// Why no verdict can be issued or recorded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerdictRefusal {
    /// The run has not finished, so there is no technical result yet. A
    /// verifier that stops waiting detaches; it does not issue a verdict.
    #[error("the run has not finished (state {state}); no verdict exists yet")]
    NotFinished {
        /// The executor's state word.
        state: String,
    },
    /// The job captured another commit than the candidate digest.
    #[error("the job built {source_revision}, not the candidate {candidate}")]
    SourceRevisionMismatch {
        /// The candidate digest.
        candidate: String,
        /// The commit the job reports.
        source_revision: String,
    },
    /// The executor reported no commit for the job, so it cannot be bound.
    #[error("the job reports no source revision, so it cannot be bound to the candidate")]
    SourceRevisionMissing,
    /// The candidate ref names another commit than the candidate digest: the
    /// producer rewrote the candidate.
    #[error(
        "the candidate ref now names {observed}, not {candidate}: the producer rewrote the candidate"
    )]
    CandidateRewritten {
        /// The candidate digest the case pinned.
        candidate: String,
        /// The commit the ref names now.
        observed: String,
    },
    /// The verifier is the producer.
    #[error("{principal} produced the candidate and cannot verify it")]
    SelfVerification {
        /// The principal, in its display form.
        principal: String,
    },
    /// The verdict, run or evidence names another case, candidate, base,
    /// job or attempt.
    #[error("{field} mismatch: expected {expected}, found {found}")]
    Mismatch {
        /// The field that differs.
        field: &'static str,
        /// The value the case or run pinned.
        expected: String,
        /// The value found.
        found: String,
    },
    /// A pass without the evidence a pass needs.
    #[error("a pass needs {missing} in its evidence")]
    PassWithoutEvidence {
        /// What is missing.
        missing: &'static str,
    },
    /// The executor's evidence holds a value the contract cannot carry.
    #[error("the executor's {field} is not usable evidence: {detail}")]
    InvalidEvidence {
        /// The field.
        field: &'static str,
        /// Why.
        detail: String,
    },
}

/// Why a receiver rejected a candidate: the closed category of the C-10
/// disposition words (ruled 8 November 2026). The wire spelling is snake
/// case. "Needs revision" is a rejection that asks for a new commission
/// revision; the others say why the result is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectCategory {
    /// The result needs a revision: a new commission revision, with a new
    /// id, follows.
    NeedsRevision,
    /// The result is wrong or does not work.
    Incorrect,
    /// The result answers another target than the one asked for.
    WrongTarget,
    /// The evidence does not support taking the result.
    InsufficientEvidence,
    /// The result is no longer needed.
    NotNeeded,
    /// Another reason; a surface that cannot pick a category sends this.
    Other,
}

impl RejectCategory {
    /// Every category, in wire order.
    pub const ALL: [RejectCategory; 6] = [
        RejectCategory::NeedsRevision,
        RejectCategory::Incorrect,
        RejectCategory::WrongTarget,
        RejectCategory::InsufficientEvidence,
        RejectCategory::NotNeeded,
        RejectCategory::Other,
    ];

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            RejectCategory::NeedsRevision => "needs_revision",
            RejectCategory::Incorrect => "incorrect",
            RejectCategory::WrongTarget => "wrong_target",
            RejectCategory::InsufficientEvidence => "insufficient_evidence",
            RejectCategory::NotNeeded => "not_needed",
            RejectCategory::Other => "other",
        }
    }

    /// The category as copy reads it: the wire spelling with spaces.
    pub fn word(self) -> &'static str {
        match self {
            RejectCategory::NeedsRevision => "needs revision",
            RejectCategory::Incorrect => "incorrect",
            RejectCategory::WrongTarget => "wrong target",
            RejectCategory::InsufficientEvidence => "insufficient evidence",
            RejectCategory::NotNeeded => "not needed",
            RejectCategory::Other => "other",
        }
    }
}

impl fmt::Display for RejectCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The bounded reason a rejection carries: a closed category and optional
/// bounded text (C-10). The receiver's disposition and a Result card's
/// reject answer carry the same reason. `text` is present as `null` when
/// absent, as every member of `rocket.app/1` is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectReason {
    /// The category.
    pub category: RejectCategory,
    /// More words, when the receiver gave them.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub text: Option<ShortText>,
}

/// The external case a trial ran: an outside runner's task, pinned by the
/// dataset package's digest (VIBE-2084, VIBE-3730). The runner's own names
/// are kept verbatim; they identify the case and grant nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalCase {
    /// The runner, for example `harbor`.
    pub runner: Name,
    /// The runner's version, as its lock pins it.
    pub runner_version: ShortText,
    /// The dataset, as the runner names it.
    pub dataset: Name,
    /// The dataset's version.
    pub dataset_version: ShortText,
    /// The digest of the dataset package the case was resolved from.
    pub package: Digest,
    /// The task, as the dataset names it.
    pub task: Name,
}

/// Work's ids of the attempt a trial executes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkAttemptRef {
    /// The Work task.
    pub task: Id,
    /// The run (the commission) under the task.
    pub run: Id,
    /// The attempt.
    pub attempt: Id,
}

/// The outside runner's ids of one trial.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerTrialRef {
    /// The runner's job.
    pub job: Id,
    /// The runner's trial inside the job.
    pub trial: Id,
}

wire_enum! {
    /// Why a trial stopped, from the runner's and the agent's own records.
    /// A timeout is not an error: a timed-out trial is graded on what it
    /// left behind.
    pub enum TrialStop {
        /// The agent ended its run.
        Completed = "completed",
        /// The trial's deadline passed.
        Timeout = "timeout",
        /// The agent failed: it is scored, as a failure.
        AgentError = "agent_error",
        /// The runner's or the host's failure, under the runner's rule: the
        /// trial is replaced, not scored.
        Infrastructure = "infrastructure",
        /// The trial could not start before any model request: a missing
        /// release, helper or sandbox feature.
        Unavailable = "unavailable",
        /// The trial was cancelled.
        Cancelled = "cancelled",
    }
}

/// The trial's trajectory file and what its validator said.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Trajectory {
    /// The pinned validator passed the file.
    Valid {
        /// The file's digest.
        digest: Digest,
        /// The format and version the validator checked it against.
        format: ShortText,
    },
    /// The validator refused the file: the trial is not auditable.
    Invalid {
        /// The file's digest.
        digest: Digest,
        /// The format and version the validator checked it against.
        format: ShortText,
    },
    /// No file was written.
    Missing,
}

impl Trajectory {
    /// Whether the trial's events can be audited from its trajectory.
    pub fn auditable(&self) -> bool {
        matches!(self, Trajectory::Valid { .. })
    }
}

wire_enum! {
    /// An optional member of a [`TrialEnvelope`] that evidence fills. An
    /// absent one is named in the envelope's `missing` list, so no such
    /// member is absent without a word. `replaces` is not one of them: its
    /// absence means a first execution.
    pub enum EnvelopeField {
        /// `started_at_unix_ms`.
        StartedAt = "started_at",
        /// `verified_at_unix_ms`.
        VerifiedAt = "verified_at",
        /// `exit_code`.
        ExitCode = "exit_code",
        /// `external_reward`.
        ExternalReward = "external_reward",
        /// `workspace_output`.
        WorkspaceOutput = "workspace_output",
    }
}

/// The typed evidence envelope of one trial an outside runner executed
/// (VIBE-2084's Harbor adapter, the VIBE-3730 campaign): which case, which
/// agent release, which Work attempt, when, how it stopped and what it left.
///
/// The runner's reward is diagnostic only: it is kept verbatim and decides
/// nothing. The independent native [`Verdict`] and the receiver's
/// [`Disposition`] govern acceptance; the cost is the run's receipt.
///
/// The three times are the service's clock, in milliseconds since the Unix
/// epoch (integration's word, 23 November 2026): `queued_at_unix_ms` when
/// Work admitted the attempt; `started_at_unix_ms`, absent if the trial never
/// started; `verified_at_unix_ms`, absent until the independent verifier's
/// verdict exists. Every optional member has one spelling of "none":
/// absence. A present `null` is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialEnvelope {
    /// This execution: one physical run of the trial.
    pub execution: Id,
    /// The execution this one replaces after an infrastructure failure.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub replaces: Option<Id>,
    /// Work's attempt.
    pub work: WorkAttemptRef,
    /// The outside runner's ids.
    pub runner: RunnerTrialRef,
    /// The external case.
    pub case: ExternalCase,
    /// The configuration arm the trial ran under.
    pub arm: Name,
    /// The repetition block (task x repetition), from 1.
    pub block: u32,
    /// The digest of the agent's release bundle the trial installed.
    pub agent_release: Digest,
    /// The digest of the adapter that launched it.
    pub adapter: Digest,
    /// When Work admitted the attempt.
    pub queued_at_unix_ms: u64,
    /// When the trial started.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub started_at_unix_ms: Option<u64>,
    /// When the independent verifier's verdict came to exist.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub verified_at_unix_ms: Option<u64>,
    /// Why the trial stopped.
    pub stop: TrialStop,
    /// The agent process's exit status.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub exit_code: Option<i64>,
    /// The runner's reward, verbatim. Diagnostic only.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub external_reward: Option<ShortText>,
    /// The trajectory file.
    pub trajectory: Trajectory,
    /// The digest of what the trial left in its workspace.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub workspace_output: Option<Digest>,
    /// Every absent member that evidence fills, each named once
    /// (`replaces` is never named: its absence means a first execution).
    pub missing: BoundedVec<EnvelopeField, LIST_MAX>,
}

/// Why a [`TrialEnvelope`] is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeRefusal {
    /// The execution names itself as the one it replaces.
    #[error("an execution cannot replace itself")]
    ReplacesItself,
    /// The repetition block is 0; blocks count from 1.
    #[error("the repetition block counts from 1")]
    BlockZero,
    /// A later time is earlier than the one before it.
    #[error("{later} is earlier than {earlier}")]
    TimeOrder {
        /// The member that should be earlier.
        earlier: &'static str,
        /// The member that is earlier than it.
        later: &'static str,
    },
    /// A verdict time on a trial that never started.
    #[error("a trial that never started has no verdict time")]
    VerifiedNeverStarted,
    /// An optional member is absent and `missing` does not name it.
    #[error("{0} is absent and not named missing")]
    AbsentUnnamed(EnvelopeField),
    /// `missing` names a member that is present.
    #[error("{0} is named missing but is present")]
    PresentNamedMissing(EnvelopeField),
    /// `missing` names a member twice.
    #[error("{0} is named missing twice")]
    NamedTwice(EnvelopeField),
}

impl TrialEnvelope {
    /// Whether an optional member is present.
    pub fn has(&self, field: EnvelopeField) -> bool {
        match field {
            EnvelopeField::StartedAt => self.started_at_unix_ms.is_some(),
            EnvelopeField::VerifiedAt => self.verified_at_unix_ms.is_some(),
            EnvelopeField::ExitCode => self.exit_code.is_some(),
            EnvelopeField::ExternalReward => self.external_reward.is_some(),
            EnvelopeField::WorkspaceOutput => self.workspace_output.is_some(),
        }
    }

    /// The envelope's own rules: an execution never replaces itself, blocks
    /// count from 1, the times keep their order, a trial that never started
    /// has no verdict time, and every member that evidence fills (each
    /// [`EnvelopeField`]) is either present or named in `missing`, never
    /// both and never twice.
    pub fn check(&self) -> Result<(), EnvelopeRefusal> {
        if self.replaces.as_ref() == Some(&self.execution) {
            return Err(EnvelopeRefusal::ReplacesItself);
        }
        if self.block == 0 {
            return Err(EnvelopeRefusal::BlockZero);
        }
        if let Some(started) = self.started_at_unix_ms
            && started < self.queued_at_unix_ms
        {
            return Err(EnvelopeRefusal::TimeOrder {
                earlier: "queued_at_unix_ms",
                later: "started_at_unix_ms",
            });
        }
        match (self.started_at_unix_ms, self.verified_at_unix_ms) {
            (None, Some(_)) => return Err(EnvelopeRefusal::VerifiedNeverStarted),
            (Some(started), Some(verified)) if verified < started => {
                return Err(EnvelopeRefusal::TimeOrder {
                    earlier: "started_at_unix_ms",
                    later: "verified_at_unix_ms",
                });
            }
            _ => {}
        }
        for (index, field) in self.missing.iter().enumerate() {
            if self.missing[..index].contains(field) {
                return Err(EnvelopeRefusal::NamedTwice(*field));
            }
        }
        for field in <EnvelopeField as crate::model::WireEnum>::ALL {
            let named = self.missing.contains(field);
            match (self.has(*field), named) {
                (true, true) => return Err(EnvelopeRefusal::PresentNamedMissing(*field)),
                (false, false) => return Err(EnvelopeRefusal::AbsentUnnamed(*field)),
                _ => {}
            }
        }
        Ok(())
    }
}
