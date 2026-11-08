//! Per-user context session registry (authority: plan
//! `docs/plans/workspace-session-registry-native-resume.md` §5, data model
//! `docs/master-datamodel.md` §8.2 DM-CONTEXT-INDEX v1).
//!
//! METADATA-ONLY boundary: this tree records identity coordinates — sessions,
//! generated aliases, harness bindings, native/tmux observations, and the
//! reserved workspace tables — never provider payloads or conversation
//! content. Nothing under `src/context` may import from `src/control`,
//! `src/proxy`, or provider modules, and no context state feeds admission,
//! routing, or billing.

pub mod adapters;
pub mod alias;
pub mod client;
pub mod custody;
pub mod inbox;
pub mod ingest;
pub mod launch;
pub mod manifest;
pub mod migrate;
pub mod observation;
pub mod observe_cli;
pub mod resolve;
pub mod store;
pub mod types;
pub mod ulid;
pub mod workspace_import;
