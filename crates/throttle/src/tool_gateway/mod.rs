//! Managed MCP tool registry and gateway.
//!
//! This subsystem is deliberately independent from the model-capacity control
//! plane. It owns tool configuration, workspace trust, names, transport and
//! capture; it never reads plans, leases, offers, quotas or budgets.

pub mod capacity;
pub mod capture;
pub mod catalog;
pub mod credential;
pub mod credentials;
pub mod google;
// Existing libc::flock calls serialize governance updates.
#[allow(unsafe_code)]
pub mod governance;
mod governance_migration;
pub mod http;
pub mod import;
pub mod integration;
pub mod protocol;
// Existing libc::flock calls serialize registry updates.
#[allow(unsafe_code)]
pub mod registry;
pub mod runtime;
pub mod sakio;
pub mod search;
pub mod shim;
pub mod skills;
pub mod team;
pub mod transport;

pub use registry::{
    stable_team_key, EffectClass, EffectiveRegistry, GatewayConfig, OperatorRegistry,
    RegistryPaths, RegistrySnapshot, RegistryStateStore, ResolvedServer, ServerDefinition,
    ServerScope, ToolPolicy, Transport, WorkspaceBinding, WorkspaceRequest,
};
pub use runtime::{GatewayRuntime, GatewayStatus};
