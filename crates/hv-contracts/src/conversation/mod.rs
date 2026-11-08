//! Conversation contracts.
//!
//! Under O-HC5 option (c) (PRD section 5B.22 rule 1; harness model HC-3
//! items 2 and 3) Lanes owns the conversation envelope and each engine owns
//! its body protocol. The envelope (`conversation::envelope`: `lanes.bridge/1`
//! and the five HC-3 item 2 documents) belongs to the Lanes slice and is not
//! in this crate yet.
//!
//! The Rocket!-owned body protocol `rocket.app/1` is the [`rocket_app`]
//! module, compiled only with the cargo feature `conv-rocket-app`. Bodies
//! cross the host as bounded bytes that only this registered decoder reads.
//! Node, control, service, inference and capabilities crates never enable
//! the feature; `tests/dependency_gate.rs` enforces that.

#[cfg(feature = "conv-rocket-app")]
pub mod rocket_app;
