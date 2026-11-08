//! Small transport-neutral ports the Rocket! engine drives (Rocket! plan
//! section 4; `docs/architecture/cargo-and-reuse.md`: contracts hold "small
//! transport-neutral ports").
//!
//! A port is a trait plus the plain values that cross it. The engine
//! (`hv-engine`) borrows an implementation per call and never owns the
//! authority behind it, so it builds no queue, policy store or inference
//! stack of its own (negative gate N15):
//!
//! * [`work`] submits, controls and reads one attempt (decision A21: one Work
//!   port joins Reactor and node execution, registered in `hv-contracts`);
//! * [`inference`] starts one model call through Throttle and reads its
//!   events (PRD RKT-TH-0: inference goes through Throttle only);
//! * [`policy`] admits one tool request over a supplied policy snapshot
//!   (PRD RKT-SF-1; decision A11: the effect owner rechecks before dispatch).
//! * [`checkout`] reads and changes one repository file through the
//!   node-side checkout owner, with a compare-and-set on the head and the
//!   file's blob (contract section 5.1; the document writer in
//!   `hv-control::workspace::documents` drives it, `hv-node-runtime`
//!   implements it).
//!
//! The ports are feature-free and synchronous: a node or control build can
//! name them without the `conv-rocket-app` body protocol, and they need no
//! async runtime. They reuse the feature-free [`crate::ident`] and
//! [`crate::model`] values. Their own strings are plain `String`s; the
//! engine bounds and validates whatever it puts on the `rocket.app/1` wire.

pub mod checkout;
pub mod inference;
pub mod policy;
pub mod work;
