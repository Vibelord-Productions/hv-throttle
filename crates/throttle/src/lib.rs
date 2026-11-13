//! Adapter stubs: admission_owner (HV-TRR-37), admission_selector (HV-TRR-34), attempt_driver (HV-TRR-45), stream_tap (HV-TRR-74), usage_writer (HV-TRR-65), wire::{anthropic, codex, openai_compat} (HV-TRR-42, HV-TRR-43, HV-TRR-44), metrics_sections (HV-TRR-06), credential_map (HV-TRR-21), and pool_kind (HV-TRR-85).

#![deny(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

pub mod account_identity;
pub mod account_refusals;
mod admission_owner;
#[cfg(feature = "test-support")]
pub mod admission_selector;
#[cfg(not(feature = "test-support"))]
mod admission_selector;
mod anthropic_refusal;
mod anthropic_replay;
mod anthropic_wire_profile;
/// The bridge's one automatic-apply gate for mutations to a real checkout.
#[cfg(feature = "swarm")]
pub mod apply_gate;
mod attempt_driver;
// Existing libc::kill calls probe and stop the previous daemon.
#[allow(unsafe_code)]
pub mod autoupdate;
pub mod billing_report;
#[cfg(feature = "swarm")]
// Existing libc::flock calls serialize bridge updates.
#[allow(unsafe_code)]
pub mod bridge;
/// The build script's commit-resolution rule, compiled here only so its unit
/// tests run in the root library's test build (`build.rs` includes the same
/// file; there is no other caller).
#[cfg(test)]
#[path = "../build_support/build_commit.rs"]
mod build_commit;
/// Subscription-economics calibration runner (E5, SEC-04 / BEY-5884). Feature
/// `calibration` is default-off and outside `gateway`; the module ships INERT
/// (fixture admission only; the real daemon refuses
/// `Unsupported(live_admission_pending_thr05)` until THR-05 / BEY-5728).
#[cfg(feature = "calibration")]
pub mod calibration;
/// Claude Code launch attachment for the native Anthropic-wire subscription
/// pools (`sessions start --claude --pool muse-code|zai`, plan D13).
pub mod claude_pool_launch;
// Existing pre_exec, libc::setsid/isatty/kill, and std::env::{set_var, remove_var}
// calls prepare client launches; tests also call geteuid/chown/mkfifo/flock/umask.
#[allow(unsafe_code)]
pub mod cli;
pub mod cli_contract;
/// Receipt-grade managed client-config write engine (bounded no-follow
/// preimage reads, byte-verified backups, one durable operation receipt per
/// reconciliation run, later-edit-refusing restore). Deliberately ungated —
/// managed client configuration exists in every build.
pub mod client_config;
/// Typed Codex entitlement evidence — the OpenAI half of the
/// access/billing/quota separation (hardening package 0.3.2-A). Pure and
/// clockless; escalation to an account-scoped bench is witness-bound so a
/// tier-mismatch refusal can never idle a paid account (DEF-527's lesson).
pub mod codex_entitlement;
/// Caller-scoped cache for the Codex `GET /backend-api/codex/models` catalog
/// route (BEY-7181): keyed by authorization, account roster, originator and
/// client version, replaying the upstream `ETag` and `X-Models-Etag`.
mod codex_models_cache;
pub mod codex_resources;
mod codex_retry;
// Existing libc::geteuid/flock/linkat calls protect configuration; tests use mkfifo.
#[allow(unsafe_code)]
pub mod config;
/// Per-user encrypted session-registry context store (plan
/// `docs/plans/workspace-session-registry-native-resume.md` §5). Rides the
/// SQLCipher substrate, so the whole tree is `sqlite`-gated; the headless
/// `gateway` build never compiles it.
#[cfg(feature = "sqlite")]
pub mod context;
mod credential_map;
#[doc(hidden)]
pub mod decision_envelopes;
#[cfg(feature = "sqlite")]
// Existing libc::flock/kill calls retain child ownership and stop its process group.
#[allow(unsafe_code)]
pub mod harness_supervisor;
pub mod model_usage;
/// Leaf primitives (app identity, path helpers, client-token derivation,
/// [`RoutingStrategy`], Website3 route constants) shared with no dependency
/// cycle. Also re-exported through `config`/`website` so existing call sites
/// keep their import paths.
pub use throttle_base;
pub use throttle_providers::credential;
/// The daemon's one typed composition root (Phase 0.5). Public because the
/// Phase 0.6 release-candidate binary is its second caller.
pub mod edge_runtime;
/// ExecutionGrant/1 wire module (Reality Refinery v1 contracts §4, §8): the
/// signed attempt authority a worker presents in the `x-throttle-attempt`
/// carrier, its signer/verifier, the dispatch refusal codes and the
/// `ExecutionAuthority` port the edge consults before supply admission.
/// Platform-free by construction, like `usage_fact`.
pub mod execution_grant;
/// Explicit executor policies (Lanes 2.0 D6, TI INT-10): the ONE shared edge
/// policy classic and RC build their serving runtime from, the separately
/// bounded Lanes work-class policy, and the process-wide work-class ledger.
pub mod executor_policy;
pub mod factory;
/// Claude `fallback_credit_token` provenance: salted, bounded, process-local
/// issuer bindings (Throttle 0.6.58 WP-2 step 5, BEY-7180).
mod fallback_credit;
pub mod forwarder;
/// Lanes 2.0 INT-09 ingress manifest (plan lane D4): the `[server.ingress]`
/// bounds on accepted connections, request streams, per-principal shares,
/// in-flight bodies, aggregate retained bytes, parse workers/queue, timeouts
/// and the essential-control reserve, charged as request bytes arrive and
/// released only when the buffers and the work holding them are gone.
pub mod ingress_manifest;
/// Lane messaging bus (Lanes W15 T1-T4): the resident lane-address registry
/// keyed by the exact `x-throttle-trace: lanes/<ws>/<id>` form, the durable
/// per-trace inbox and the default-off turn delivery. Routes live only on the
/// control listener; the data planes refuse `/v1/lanes*`.
pub mod lane_bus;
pub use hv_inference::admission::limiter;
pub mod live_relay;
// Existing std::mem::zeroed and libc::fstat calls inspect the stderr descriptor.
#[allow(unsafe_code)]
pub mod logging;
mod metrics_sections;
/// Model-capability table (July 2026 Opus 5 line + fast mode): the single
/// source of truth the override injector, the final body sanitizer, the
/// classifier side-call builder, and the beta-header gating consult so the
/// proxy never emits an illegal `(model, thinking, effort, speed)` combination.
/// Moved to `hv_inference::catalog::anthropic_caps` (BEY-7522); re-exported
/// here so every `crate::model_caps::` reader keeps its path.
pub use hv_inference::catalog::anthropic_caps as model_caps;
/// Explicit, credential-backed local model discovery; pricing is a read-only
/// membership input, never routing or money authority; independent of
/// upstream entitlements, account health, and the request actuator.
pub mod model_catalog;
#[cfg(feature = "monitor")]
pub mod monitor;
/// `hv.inference/1`, Throttle's native inference route on the local socket
/// (BEY-7522 wave 1 PR 3): validator, render, SSE tap, socket admission seam.
pub mod native_inference;
pub mod notify;
#[cfg(feature = "recorded-upstream")]
pub mod recorded_upstream;
pub use throttle_providers::oauth;
pub mod inference_outcome;
/// Lanes 2.0 INT-06 aggregate project paid ceiling (plan lane D5): one
/// authority over the overflow and Reserved owners' non-overlapping envelopes.
// Existing libc::flock calls serialize the paid-ceiling ledger.
#[allow(unsafe_code)]
pub mod paid_ceiling;
/// The single per-account health verdict (`PlanHealth`) and the widened 403
/// classifier behind it. A PURE LEAF: no I/O, no clock, and no dependency on
/// `state`, `proxy` or the control plane — callers hand it plain-data
/// `AccountFacts` / `WindowFacts`. That is what lets the whole verdict be
/// table-tested with no daemon, and what keeps it callable from a serve file
/// without crossing a serving-authority boundary.
pub mod plan_health;
/// One-release compatibility parser for the retired `--reconciler` option.
/// Only `none` is accepted as a deprecated no-op; former active spellings fail
/// before daemon mutation.
pub mod plane_mode;
mod pool_kind;
pub mod pressure;
pub mod pricing;
pub mod provenance;
pub mod provider;
pub mod proxy;
pub mod quota;
/// SEC-01 raw provider-meter evidence contract (`QuotaObservation` v1, the
/// platform-free `QuotaObservationSink`). Deliberately ungated; INERT in E1 —
/// no production sink is attached (driver: E2's RC `compose_boot`).
pub mod quota_observation;
/// Reasoning custody for the native route: opaque blocks by reference, the
/// full match rule, retention (BEY-7522 wave 1 PR 3).
pub mod reasoning_custody;
pub mod recorded_binding;
pub(crate) mod refusal_taxonomy;
pub mod request_lifecycle;
pub mod request_timing;
/// Dedicated local reserved-API booking and accounting authority. This is
/// intentionally separate from the legacy paid-budget store.
pub mod reserved_capacity;
pub mod router;
pub mod state;
/// Durable-actuator state engine (0.3.4-B2 / SM1a-SM1e): compact idempotent
/// event spine, keyed reducers, durable timers, and monitor continuity ported
/// from `feat/reconciler-phase2-build @ 8783b61f`, re-expressed over the
/// actuator vocabulary. Event types/codec are feature-free; the durable store
/// is sqlite-gated. Hosted at the serve composition root since B2e
/// (`state_engine::host`): decision reads serve from its committed projection
/// with the legacy fold retained as the comparable differential twin.
pub mod state_engine;
mod stream_tap;
/// No strip without a receipt: the serve loop's strip sites, their counters
/// and the native route's per-request ledger (BEY-7522 wave 1 PR 3).
pub mod strip_ledger;
/// Socket-owning supervisor for listener-retaining upgrades (Phase Z2a): binds
/// the listen sockets and hands them to stop-first replacement daemon children
/// via systemd socket activation (LISTEN_FDS/LISTEN_FDNAMES); SIGUSR1 triggers
/// a readiness-gated handoff. Full request-continuous drain remains a later
/// phase. Also carries the daemon side (adopting inherited fds).
// Existing zeroed, libc::sigemptyset/sigaction/fcntl/pipe2/pipe/close/write,
// TcpListener::from_raw_fd, pre_exec, and libc::setsid/kill/geteuid/poll/read calls
// manage inherited descriptors and signals.
#[allow(unsafe_code)]
pub mod supervisor;
pub mod sync;
pub mod telemetry;
// Existing libc::isatty calls select terminal output.
#[allow(unsafe_code)]
pub mod term;
/// Support shared by the unit-test modules (one test install identity).
#[cfg(feature = "test-support")]
pub mod test_support;
#[cfg(all(not(feature = "test-support"), test))]
pub(crate) mod test_support;
pub mod throughput;
/// Shared read-mostly tmux topology surface (plan §7.3): monitor pane
/// enumeration, bounded self-observation, best-effort pane-option
/// projection. Deliberately ungated — the monitor consumes it without
/// `sqlite`, the observation ingress without `monitor`.
pub mod tmux_topology;
pub mod tool_gateway;
pub mod translate;
pub mod tunnel;
/// The EDGE half of the edge→Platform usage-fact producer seam. Platform-free
/// by construction; the concrete Platform-delivering sink lives in
/// `apps/throttle-rc`.
pub mod usage_fact;
mod usage_writer;
// Existing libc::flock calls serialize leases; tests also call libc::mkfifo.
#[allow(unsafe_code)]
pub mod website;
mod wire;
/// Managed ZCode provider rule for the native Z.ai pool (plan D14).
pub mod zcode_attachment;
