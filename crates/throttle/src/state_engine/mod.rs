//! Durable-actuator state engine (0.3.4-B2 / SM1a): the selective port of the
//! compact-event substrate proven on the frozen branch
//! `feat/reconciler-phase2-build @ 8783b61f` into the durable subscription
//! actuator. The named branch is mechanism provenance, not a runtime
//! dependency: the reconciler source has been retired.
//!
//! This module is actuator infrastructure, not v2 plane code. The mechanisms
//! here are re-expressed over the actuator's own event vocabulary (normalized
//! provider observations, bench/clear edges, window rolls, cooldown expiry,
//! account add/remove, team permits) per
//! the durable-state migration record
//! Wave SM1a and `docs/design/durable-legacy-actuator.md` §6. The frozen
//! branch's plan/scheduler second-actuator authority (permit-plan
//! materialization, manifest/shard publication, legacy assembly) is REJECTED
//! by name and is not represented here: the proxy is the actuator; this engine
//! is its state substrate, never its master.
//!
//! Hosting status: HOSTED since 0.3.4-B2e (SM1e). B2a landed the contract
//! package (event types, codec, the durable write-once store); B2b the keyed
//! reducers ([`reducers`]) and the durable dirty-work consumer ([`dirty`]);
//! B2c the durable semantic timers and in-module retention ([`timers`]). B2e
//! closed the deferral: [`host`]
//! owns the one production [`store::StateEngineStore`] handle —
//! `edge_runtime::serve` attaches it at the composition root BEFORE any pool
//! `scoped()` clone in every product composition, the
//! `StateStore` write path feeds observations/bench-edges/removals through
//! it synchronously, the dedicated `engine-host` maintenance thread drives
//! [`dirty::run_one`], [`timers::fire_one`], [`timers::run_retention`], and the
//! actuator's decision reads
//! (`routing_snapshot_with`'s window-fact source) serve from the engine's
//! committed projection with the legacy `src/state.rs` fold retained as the
//! comparable differential twin until SM3 (operator-gated). The store is
//! deliberately actuator state, not a retired reconciler artifact. Its
//! preservation anchor is `scripts/reconciler-retirement-gate.sh`; the store
//! remains hosted and maintained after the reconciler source is removed.
//!
//! Clock rule (A11): nothing in this module reads a clock. Every wall or
//! monotonic stamp is an input carried on the event
//! ([`events::EventTimes`]); replay determinism is the point.

#[cfg(feature = "sqlite")]
pub mod dirty;
pub mod events;
#[cfg(feature = "sqlite")]
pub mod host;
pub mod reducers;
#[cfg(feature = "sqlite")]
pub mod store;
#[cfg(feature = "sqlite")]
pub mod timers;

use std::path::{Path, PathBuf};

/// Durable state-engine store file, beside `state.json`/`state.sqlite` under
/// the daemon state dir. SQLite sidecars (`-wal`/`-shm`/`-journal`) share the
/// stem. Every name in this family is on the B1 census
/// `DURABLE_STATE_ALLOWLIST`; renaming it is an allowlist edit in the same
/// commit.
pub const STATE_ENGINE_DB_FILE: &str = "state-engine.sqlite";

/// Canonical location of the state-engine store under a daemon state dir.
pub fn state_engine_db_path(state_dir: &Path) -> PathBuf {
    state_dir.join(STATE_ENGINE_DB_FILE)
}
