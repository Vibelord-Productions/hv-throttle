//! Small transport-neutral ports the Rocket! engine drives (Rocket! plan
//! section 4; `docs/architecture/cargo-and-reuse.md`: contracts hold "small
//! transport-neutral ports").
//!
//! A port is a trait plus the plain values that cross it. The engine
//! (`hv-engine`) borrows an implementation per call and never owns the
//! authority behind it, so it builds no queue, policy store or inference
//! stack of its own (negative gate N15):
//!
//! * [`work`] submits, controls and reads one attempt, whose payload is the
//!   call's typed arguments, and looks an operation up by its scoped id;
//!   submission is idempotent by that id and the canonical payload (decision
//!   A21: one Work port joins Reactor and node execution, registered in
//!   `hv-contracts`; hypervibe #135);
//! * [`execution`] is the one executor port under Work (the one-bus design):
//!   Work dispatches, controls and observes an attempt; the executor records
//!   it durably before any effect and is idempotent by attempt id, per
//!   executor ledger, which an [`execution::ExecutorId`] names. Its types
//!   are re-exported from [`work`];
//! * [`inference`] starts one model call through Throttle and reads its
//!   events, and reads the qualified model catalog through its one catalogue
//!   read port (PRD RKT-TH-0: inference goes through Throttle only), with the
//!   message parts, request controls, controls receipt and typed refusals of
//!   Rocket!'s inference contract;
//! * [`policy`] admits one tool request over a supplied policy snapshot and
//!   names the source of each decision (PRD RKT-SF-1; decision A11: the
//!   effect owner rechecks before dispatch);
//! * [`capability`] carries the versioned tool descriptors, the pack
//!   generations and states, and runs bounded pure reads that may ask for
//!   input (PRD RKT-TL-1, RKT-TL-2); every call with an effect still goes to
//!   Work, and a pure read may go to Work too;
//! * [`hooks`] runs one hook command node-side and reads its outcome (PRD
//!   RKT-SF-1, RKT-PL-7);
//! * [`messaging`] is the generic inbox of harness model HC-4 item 2, which
//!   the engine implements and the host side calls (PRD RKT-LN-3);
//! * [`identity`] registers a session with the one registry that mints
//!   aliases and reports metadata-only observations (PRD section 5B.19),
//!   and asks a team server who a platform session is
//!   ([`identity::SessionIntrospectionPort`], over the documents of
//!   [`crate::identity::introspection`]);
//! * [`context`] appends the engine's durable records to the context store
//!   and reads them back for recovery (PRD section 5B.6, RKT-RT-7);
//! * [`settings`] reads resolved setting values over the descriptor model of
//!   decision R10 through a read port with no write method, and writes one
//!   stored layer through the one settings write port (ruling Q6 of the
//!   architecture lock), which never carries a device-local layer;
//! * [`instructions`] reads instruction documents and forwards a
//!   compare-and-set save to the one base-revision-checked writer;
//! * [`check_job`] asks how a check's job stands at the build service,
//!   within a bound, for a holder about to give the check once more (M35):
//!   one call, one of four words, and only "waiting or running" spares a
//!   try;
//! * [`checkout`] reads and changes one repository file through the
//!   node-side checkout owner, with a compare-and-set on the head and the
//!   file's blob (contract section 5.1; the document writer in
//!   `hv-control::workspace::documents` drives it, `hv-node-runtime`
//!   implements it);
//! * [`store`] is the control store the Hypervibe service's modules persist
//!   through (HVT-CONTROL-04, HVQ-26): units of work that commit all or
//!   nothing over streams, documents and operation records, with
//!   compare-and-set, operation replay, and a persistence witness that says
//!   `Durable` only when the commit is on stable storage (BEY-7552 J6).
//!   `hv-control::store` holds its adapters and its conformance suite;
//! * [`secrets`] is the envelope vault Throttle keeps every credential value
//!   in (A33 as amended; the custody ruling on BEY-7627): seal a typed value for
//!   one row's identity, open it only for a scope that admits its kind,
//!   rotate its KEK without opening it and wipe it, with no I/O or clock in
//!   the contract. `throttle-platform`'s `custody` module implements it.
//! * [`lease`] is Throttle's metadata-only credential lease owner port: it
//!   mints, renews, revokes and lists records whose material is a redacted
//!   marker.
//!
//! The ports are feature-free and synchronous: a node or control build can
//! name them without the `conv-rocket-app` body protocol, and they need no
//! async runtime. They reuse the feature-free [`crate::ident`],
//! [`crate::model`] and [`crate::tools`] values. Their own strings are plain
//! `String`s; the engine bounds and validates whatever it puts on the
//! `rocket.app/1` wire.
//! The exceptions are identities with a registered grammar (a lane address
//! and the session identities), which are newtypes that refuse a wrong
//! spelling when they are parsed or decoded, and the inference port's
//! message parts, request controls, controls receipt and catalogue document,
//! which are bounded wire values.
//!
//! No port here carries provider windows, paid overflow, Fleet capacity or
//! any other subscription economics: those stay in Lanes (hypervibe PR #50).
//! Run usage is owner telemetry the engine records from
//! [`inference::InferenceOutcome`].

pub mod capability;
pub mod check_job;
pub mod checkout;
pub mod context;
pub mod device_grant;
pub mod engine_token;
pub mod execution;
pub mod hooks;
pub mod identity;
pub mod inference;
pub mod instructions;
pub mod lease;
pub mod messaging;
pub mod policy;
pub mod secrets;
pub mod settings;
pub mod store;
pub mod work;

/// A value that does not follow its registered grammar (a lane address, a
/// session identity, a custom session name).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a valid {grammar}")]
pub struct GrammarError {
    /// The grammar that refused the value.
    pub grammar: &'static str,
}
