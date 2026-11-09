//! The catalogue producer's home (BEY-7522 plan of record, decision 3): what
//! each served model accepts, owned by the inference domain so the daemon and
//! the catalogue it publishes read one table.
//!
//! [`anthropic_caps`] is the Claude capability table, moved from the root
//! crate's `model_caps.rs` (provenance: `migration/moves/throttle-edge.json`).
//! The root crate re-exports it at its old path, `throttle::model_caps`, so
//! every reader there is unchanged.
//!
//! [`controls`] builds each row's catalogue entry, the hv-contracts inference
//! port's [`ModelControls`](hv_contracts::ports::inference::ModelControls):
//! the controls the row takes, its reasoning forms, its effort ladder with the
//! family maximum `hyperthink` asks for, the cited ranges, its family options
//! and the source (the table's `MODEL_CAPS_VERSION`, the provider corpus read,
//! and the limits' metadata pin). A cell neither the table nor the corpus
//! states is absent, never guessed, and listed for BEY-7378
//! ([`controls::uncited_controls`]). The daemon's catalogue snapshot carries
//! one entry per Claude row under its revision (`throttle::model_catalog`),
//! and its catalogue document is what the engine validates a request's
//! controls against.

pub mod anthropic_caps;
pub mod controls;
