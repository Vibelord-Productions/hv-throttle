//! The catalogue producer's home (BEY-7522 plan of record, decision 3): what
//! each served model accepts, owned by the inference domain so the daemon and
//! the catalogue it publishes read one table.
//!
//! [`anthropic_caps`] is the Claude capability table, moved from the root
//! crate's `model_caps.rs` (provenance: `migration/moves/throttle-edge.json`).
//! The root crate re-exports it at its old path, `throttle::model_caps`, so
//! every reader there is unchanged. The `ModelControls` builder and the
//! `controls` field on `/v1/models` arrive with the second half of this step,
//! after the hv-contracts inference port extension lands.

pub mod anthropic_caps;
