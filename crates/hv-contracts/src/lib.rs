//! Hypervibe shared contracts (`hv-contracts`).
//!
//! The planned crate holds the shared wire, schema and descriptor types that
//! every other Hypervibe crate may depend on; it depends on no other Hypervibe
//! crate (`docs/architecture/cargo/dependency-map.json`). It holds these
//! modules:
//!
//! * [`settings`], the one settings descriptor model of decision R10, whose
//!   only writer will be `hv-control::profile` (HVT-DUP-02);
//! * [`command`], the typed command descriptors generated from the registry
//!   and the handler port that connects an ActionId to its owner (A03);
//! * [`contribution`], what an extension package may contribute to the
//!   Rocket! engine by tier, as types only (PRD section 5B.13);
//! * [`money`], the money types and arithmetic over supplied integer rates
//!   (HVT-EDGE-03), whose rate source is the inference domain's price table;
//! * [`usage`], the `QuotaObservation` v1 usage observation types: the raw
//!   provider-meter evidence record, its closed labels and its schema version
//!   (HVT-EDGE-03), whose capture point and sink stay in the inference domain;
//! * [`account_identity`], the physical-account keys and their rank that a
//!   usage observation names (HVT-EDGE-03), whose evidence classifiers stay
//!   with the credential owner;
//! * [`refusal`], the contracts §8 refusal codes and document (HVT-WORKER-02):
//!   one taxonomy for the worker, with the edge's `DispatchRefusal` delta pinned
//!   beside it in `throttle` until it unifies;
//! * [`attempt`], the admitted-attempt carrier header the relay injects and the
//!   edge reads (contracts §4), where the attempt descriptor arrives later;
//! * [`ident`], bounded wire strings, lists and the identities every contract
//!   shares (the lanes2 bounds and alphabets);
//! * [`model`], model references, engine kinds, request classes and the other
//!   contract enums the ports and protocols name;
//! * [`ports`], the small transport-neutral ports the Rocket! engine drives,
//!   each a trait plus the plain values that cross it (A21, Rocket! plan
//!   section 4): work, inference and the model catalog, policy,
//!   capabilities, hooks, the generic inbox, session identity, the context
//!   store, settings reads and instruction documents;
//! * [`tools`], the native tool set's typed arguments, hand-written
//!   schemas, native descriptors, request footprint, resolved effect and
//!   typed results (PRD RKT-TL-1), feature-free so the node executor and
//!   `hv-policy` read them without the body protocol;
//! * [`conversation`], whose Rocket!-owned `rocket.app/1` body protocol is
//!   compiled only with the cargo feature `conv-rocket-app` (PRD section
//!   5B.22 rule 1, O-HC5 option (c)).
//!
//! The crate does no I/O and starts no process. Its root denies
//! `clippy::disallowed_methods`, as every production crate root does.
#![deny(clippy::disallowed_methods)]
#![forbid(unsafe_code)]

pub mod account_identity;
pub mod attempt;
pub mod command;
pub mod contribution;
pub mod conversation;
pub mod ident;
pub mod model;
pub mod money;
pub mod ports;
pub mod refusal;
pub mod settings;
pub mod tools;
pub mod usage;
