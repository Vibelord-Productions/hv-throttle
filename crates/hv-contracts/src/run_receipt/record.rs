//! The run record on a wire: `hypervibe.run-record/1`.
//!
//! [`RunRecord`] is the run as the service store records it, the Work half
//! of a run receipt and the first input of [`assemble`](super::assemble). It
//! had no wire form while the program that composes the receipt read the
//! store itself. [`RunRecordDocument`] is that record as one strict, bounded
//! document, so the store's owner can answer it at one cut and the composer
//! can run elsewhere.
//!
//! The document carries nothing the record does not: the task, the run, the
//! commission's operation, the two revisions, the verdict, the disposition
//! (in the receipt's own member form), the Work cut and the attempts. An
//! attempt is written by its number: every attempt of a record is an attempt
//! of the record's run, and [`RunRecordDocument::from_record`] refuses one
//! that is not. The document judges the record no further: a repeated
//! attempt number is carried as recorded, and [`assemble`](super::assemble)
//! refuses it with its own typed error, as it does without a wire.
//!
//! Bounds: at most [`RUN_RECEIPT_ATTEMPTS_MAX`] attempts; over all attempts
//! at most [`RUN_RECEIPT_LINES_MAX`] model-call operations and as many jobs
//! (a receipt holds no more lines than that); [`decode`] refuses more than
//! [`RUN_RECORD_MAX_BYTES`] before parsing, then unknown and missing
//! members, then what [`RunRecordDocument::check`] refuses. The two sums
//! and the run of an attempt are the decoder's rules alone: a schema cannot
//! say them.

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use super::join::{AttemptRecord, JobRef, RunRecord};
use super::{
    AttemptState, JobPurpose, RUN_RECEIPT_ATTEMPTS_MAX, RUN_RECEIPT_LINES_MAX,
    RUN_RECEIPT_MAX_BYTES, WorkCut,
};
use crate::eval::{Disposition, Outcome};
use crate::ident::{BoundError, BoundedVec, Id, Name, OperationId};
use crate::ports::work::RunAttemptId;

/// The schema every run record document names.
pub const RUN_RECORD_SCHEMA: &str = "hypervibe.run-record/1";
/// The most bytes one encoded run record holds: a receipt's own bound.
pub const RUN_RECORD_MAX_BYTES: usize = RUN_RECEIPT_MAX_BYTES;

/// Why bytes are not a run record document, or a record has no document.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RunRecordError {
    /// The document names another schema.
    #[error("run record: schema is {found:?}, expected {expected}", expected = RUN_RECORD_SCHEMA)]
    Schema {
        /// The schema the document names.
        found: String,
    },
    /// More bytes than one document holds; nothing was parsed.
    #[error("run record: {len} bytes exceed the bound of {max}", max = RUN_RECORD_MAX_BYTES)]
    TooLarge {
        /// The bytes offered.
        len: usize,
    },
    /// The bytes are not the document: a missing or unknown member, a
    /// value of another type, or a list over its bound.
    #[error("run record: {detail}")]
    Decode {
        /// The decoder's own words.
        detail: String,
    },
    /// A list of the record is over the document's bound.
    #[error("run record: {field}: {error}")]
    Bound {
        /// The member.
        field: &'static str,
        /// The bound's own error.
        error: BoundError,
    },
    /// The attempts list more model-call operations than a receipt holds
    /// lines.
    #[error("run record: {operations} model-call operations exceed the bound of {max}", max = RUN_RECEIPT_LINES_MAX)]
    TooManyOperations {
        /// The operations counted when the bound was passed.
        operations: usize,
    },
    /// The attempts list more jobs than a receipt holds lines.
    #[error("run record: {jobs} jobs exceed the bound of {max}", max = RUN_RECEIPT_LINES_MAX)]
    TooManyJobs {
        /// The jobs counted when the bound was passed.
        jobs: usize,
    },
    /// An attempt of the record names another run than the record's.
    #[error("run record: attempt {number} is an attempt of run {found}, not of this record's run")]
    AttemptOfAnotherRun {
        /// The attempt's number.
        number: u32,
        /// The run the attempt names.
        found: Id,
    },
    /// The record's run cannot carry an attempt id.
    #[error("run record: the run is not the run of an attempt id: {detail}")]
    Run {
        /// The attempt id's own words.
        detail: String,
    },
}

/// One job a run attempt linked, as the document writes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRefDocument {
    /// The build job's id.
    pub job: Id,
    /// What the job was linked for.
    pub purpose: JobPurpose,
}

/// One run attempt as the document writes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRecordDocument {
    /// The attempt's number within the document's run, from 1.
    pub number: NonZeroU32,
    /// The operation that began the attempt.
    pub operation_id: OperationId,
    /// The attempt's state in the receipt's words.
    pub state: AttemptState,
    /// The model-call operations the attempt lists.
    pub operations: BoundedVec<OperationId, RUN_RECEIPT_LINES_MAX>,
    /// The jobs the attempt linked.
    pub jobs: BoundedVec<JobRefDocument, RUN_RECEIPT_LINES_MAX>,
}

/// The run record as one strict, bounded document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRecordDocument {
    /// [`RUN_RECORD_SCHEMA`].
    pub schema: String,
    /// The Work task.
    pub task: Id,
    /// The run of the task.
    pub run: Id,
    /// The operation that admitted the commission.
    pub operation_id: OperationId,
    /// The source revision the run started from, when Work records one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub base_revision: Option<Name>,
    /// The candidate's revision, when the run produced one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub candidate_revision: Option<Name>,
    /// The verifier's verdict, when a verifier checked the candidate.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub verdict: Option<Outcome>,
    /// The receiver's decision, in the receipt's member form.
    #[serde(with = "super::disposition_member")]
    pub disposition: Option<Disposition>,
    /// The consistent Work-store cut the record was read at.
    pub work_cut: WorkCut,
    /// Every attempt of the run.
    pub attempts: BoundedVec<AttemptRecordDocument, RUN_RECEIPT_ATTEMPTS_MAX>,
}

impl RunRecordDocument {
    /// What a strict decode cannot see: the schema's name, a run that
    /// cannot name its attempts, and the two sums over all attempts. Each
    /// sum is a running one: the first attempt that passes the bound is
    /// refused with the sum so far.
    ///
    /// An id may hold the attempt id's separator and the run of an attempt
    /// id may not, so a document whose run holds it beside an attempt is
    /// refused here with the attempt id's own words: a document that passes
    /// this check always has a record.
    pub fn check(&self) -> Result<(), RunRecordError> {
        if self.schema != RUN_RECORD_SCHEMA {
            return Err(RunRecordError::Schema {
                found: self.schema.clone(),
            });
        }
        if let Some(first) = self.attempts.as_slice().first() {
            RunAttemptId::new(self.run.clone(), first.number).map_err(|error| {
                RunRecordError::Run {
                    detail: error.to_string(),
                }
            })?;
        }
        let mut operations = 0_usize;
        let mut jobs = 0_usize;
        for attempt in self.attempts.as_slice() {
            operations = operations.saturating_add(attempt.operations.as_slice().len());
            if operations > RUN_RECEIPT_LINES_MAX {
                return Err(RunRecordError::TooManyOperations { operations });
            }
            jobs = jobs.saturating_add(attempt.jobs.as_slice().len());
            if jobs > RUN_RECEIPT_LINES_MAX {
                return Err(RunRecordError::TooManyJobs { jobs });
            }
        }
        Ok(())
    }

    /// `record` as its document. Refuses a list over its bound and an
    /// attempt of another run, then what [`check`](Self::check) refuses.
    pub fn from_record(record: &RunRecord) -> Result<Self, RunRecordError> {
        let mut attempts = Vec::with_capacity(record.attempts.len());
        for attempt in &record.attempts {
            if attempt.attempt.run() != &record.run {
                return Err(RunRecordError::AttemptOfAnotherRun {
                    number: attempt.attempt.number().get(),
                    found: attempt.attempt.run().clone(),
                });
            }
            let jobs: Vec<JobRefDocument> = attempt
                .jobs
                .iter()
                .map(|job| JobRefDocument {
                    job: job.job.clone(),
                    purpose: job.purpose,
                })
                .collect();
            attempts.push(AttemptRecordDocument {
                number: attempt.attempt.number(),
                operation_id: attempt.operation_id.clone(),
                state: attempt.state,
                operations: BoundedVec::new(attempt.operations.clone()).map_err(|error| {
                    RunRecordError::Bound {
                        field: "operations",
                        error,
                    }
                })?,
                jobs: BoundedVec::new(jobs).map_err(|error| RunRecordError::Bound {
                    field: "jobs",
                    error,
                })?,
            });
        }
        let document = Self {
            schema: RUN_RECORD_SCHEMA.to_owned(),
            task: record.task.clone(),
            run: record.run.clone(),
            operation_id: record.operation_id.clone(),
            base_revision: record.base_revision.clone(),
            candidate_revision: record.candidate_revision.clone(),
            verdict: record.verdict,
            disposition: record.disposition.clone(),
            work_cut: record.work_cut,
            attempts: BoundedVec::new(attempts).map_err(|error| RunRecordError::Bound {
                field: "attempts",
                error,
            })?,
        };
        document.check()?;
        Ok(document)
    }

    /// The record the document writes, after [`check`](Self::check): a
    /// document built by hand is checked like a decoded one.
    pub fn into_record(self) -> Result<RunRecord, RunRecordError> {
        self.check()?;
        let mut attempts = Vec::with_capacity(self.attempts.as_slice().len());
        for attempt in self.attempts.into_inner() {
            let id = RunAttemptId::new(self.run.clone(), attempt.number).map_err(|error| {
                RunRecordError::Run {
                    detail: error.to_string(),
                }
            })?;
            attempts.push(AttemptRecord {
                attempt: id,
                operation_id: attempt.operation_id,
                state: attempt.state,
                operations: attempt.operations.into_inner(),
                jobs: attempt
                    .jobs
                    .into_inner()
                    .into_iter()
                    .map(|job| JobRef {
                        job: job.job,
                        purpose: job.purpose,
                    })
                    .collect(),
            });
        }
        Ok(RunRecord {
            task: self.task,
            run: self.run,
            operation_id: self.operation_id,
            base_revision: self.base_revision,
            candidate_revision: self.candidate_revision,
            verdict: self.verdict,
            disposition: self.disposition,
            work_cut: self.work_cut,
            attempts,
        })
    }
}

/// Decode a run record document: refuse more than [`RUN_RECORD_MAX_BYTES`]
/// before parsing, refuse unknown and missing members and lists over their
/// bounds, then [`RunRecordDocument::check`].
pub fn decode(bytes: &[u8]) -> Result<RunRecordDocument, RunRecordError> {
    if bytes.len() > RUN_RECORD_MAX_BYTES {
        return Err(RunRecordError::TooLarge { len: bytes.len() });
    }
    let document: RunRecordDocument =
        serde_json::from_slice(bytes).map_err(|error| RunRecordError::Decode {
            detail: error.to_string(),
        })?;
    document.check()?;
    Ok(document)
}

/// Encode a checked run record document as compact JSON within
/// [`RUN_RECORD_MAX_BYTES`].
pub fn encode(document: &RunRecordDocument) -> Result<Vec<u8>, RunRecordError> {
    document.check()?;
    let bytes = serde_json::to_vec(document).map_err(|error| RunRecordError::Decode {
        detail: error.to_string(),
    })?;
    if bytes.len() > RUN_RECORD_MAX_BYTES {
        return Err(RunRecordError::TooLarge { len: bytes.len() });
    }
    Ok(bytes)
}
