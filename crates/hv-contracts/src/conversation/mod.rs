//! Conversation contracts.
//!
//! Under O-HC5 option (c) (PRD section 5B.22 rule 1; harness model HC-3
//! items 2 and 3) Lanes owns the conversation envelope and each engine owns
//! its body protocol.
//!
//! The envelope slot is [`envelope`]. Today the envelope itself
//! (`lanes.bridge/1` and the five HC-3 item 2 documents) and the decision
//! item still live in the imported `lanes-protocol` crate, whose
//! `envelope` module is frozen (LNS-FR-58). New envelope and decision-item
//! members grow here instead: the routing block and its `lanes.routing/1`
//! sibling document, keyed by the prompt's id and revision, and the
//! re-audience payload of `command.inbox.reassign` ([`envelope`]). After
//! the witness the envelope moves into `hv-contracts::conversation` and the
//! sibling folds in.
//!
//! [`index`] holds the decisions-index row and its publisher contract,
//! shared by hv-agent (engine authority) and the Lanes host (host
//! authority). [`schema`] exports the JSON Schema of the three
//! Lanes-owned documents.
//!
//! The Rocket!-owned body protocol `rocket.app/1` is the `rocket_app`
//! module, compiled only with the cargo feature `conv-rocket-app`. Bodies
//! cross the host as bounded bytes that only this registered decoder reads.
//! Node, control, service, inference and capabilities crates never enable
//! the feature; `tests/dependency_gate.rs` enforces that. The envelope,
//! index and schema modules are feature-free.

pub mod envelope;
pub mod index;
pub mod schema;

#[cfg(feature = "conv-rocket-app")]
pub mod rocket_app;
#[cfg(feature = "conv-rocket-app")]
pub mod session_read;
