//! Build contracts (HV-REACTOR-03, BEY-7489): the typed values of a finite
//! build job as the BuildCTL owner writes them at the imported source pin
//! (bw-tools `e39a0c18`, `tools/buildctl/agent_build/`).
//!
//! They replace the coarse N10 port (`BuildProvider`): every job state is its
//! own variant, and no state collapses into a generic finished flag.
//!
//! * [`job`] holds the validated identifiers, the full job state union, the
//!   custody identity and the worker's execution receipt, which keeps
//!   unknown additive keys in an explicit `extra` map;
//! * [`cursor`] holds the store token (store id and owner epoch), the event
//!   sequence cursor and the `buildctl.events/1` event page with its
//!   subscribe-time observation;
//! * [`receipt`] holds the cancel receipt, the priority receipt and the
//!   worker's pre-execution admission refusal with its saved fence;
//! * [`recipe`] holds the recipe contract the affected-target decision reads.
//!
//! Every wire struct here refuses unknown fields, except the worker receipt,
//! whose additive keys are preserved. The types are pure data: the module
//! does no I/O, and `hv-contracts` stays free of tokio and sockets. The pure
//! rules over these values (fit, backfill, priority order and the admission
//! fence) live in `hv-work::build`; the job store, its events and its
//! transitions belong to `hv-control::work`.

pub mod cursor;
pub mod job;
pub mod receipt;
pub mod recipe;

pub use cursor::{
    EventCursor, EventKind, EventPage, JobEvent, PriorityChange, ReconcileObservation, StoreToken,
};
pub use job::{
    AttemptId, BuildProtocol, BuildValueError, Field, JobId, JobIdentity, JobReceipt, JobState,
    LeaseGeneration, ProfileName, QueueLane, SnapshotId, WorkerName,
};
pub use receipt::{
    AdmissionRefusal, AdmissionRefusalReason, CancelOutcome, CancelReceipt, PolicyText, Priority,
    PriorityOutcome, PriorityReceipt, SavedFence, SpecFingerprint, StopWitness,
};
