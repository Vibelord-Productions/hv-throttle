//! Core of the frozen `sessions observe` machine leaf — the hook/plugin
//! confirmation channel of plan
//! `docs/plans/workspace-session-registry-native-resume.md` §7 (SR4, Wave 6).
//!
//! Each managed client integration pipes its vendor session event to
//! `throttle sessions observe --harness <h>` on stdin; [`run_observe`]
//! translates that payload into one DM-SESSION-OBSERVATION v1 wire record and
//! submits it endpoint-first with the durable-inbox fallback
//! ([`crate::context::launch::submit_observation`]).
//!
//! Discard-boundary doctrine: the observer is where vendor content dies. Only
//! the harness, the native session id, the lifecycle kind, the cwd, the
//! integrator-probed client version, and the inherited tmux hint survive into
//! the wire; every other vendor field — `transcript_path` (content-bearing),
//! `prompt*`, `model`, `permission_mode`, `session_title`, `profile`,
//! `client_type`, SessionEnd `reason` — is dropped here and never serialized.
//!
//! Fail-open doctrine: this function NEVER writes stdout and payload problems
//! are outcomes, not errors — the integrator maps EVERY
//! [`ObserveOutcome`] to exit 0 so a broken observation can never disturb the
//! client's hook pipeline; exit 2 stays reserved for usage errors (a missing
//! `--harness`) that the clap layer detects before this module runs. The
//! integrator's stdin reader enforces the 64 KiB cap; the cap is re-checked
//! here so the parse bound never depends on the caller.
//!
//! Clock/randomness rule: `now_ms` and the ULID randomness are injected
//! ([`ObserveEnv::now_ms`], [`ObserveDeps::rng`]); no `--version` probe runs
//! inside a hook (latency budget) — the client version arrives pre-probed via
//! [`ObserveEnv::client_version`].
//!
//! Vendor payload shapes are the SR0 MEASURED facts
//! (`docs/plans/workspace-session-registry-sr0-fixtures-2026-08-14.md`), and
//! the unit tests parse the frozen real fixture bytes under
//! `tests/fixtures/context/`.

use std::cell::RefCell;
use std::path::Path;

use crate::context::inbox::InboxBounds;
use crate::context::launch::{build_observation, submit_observation, ObserveHttp, SubmitOutcome};
use crate::context::observation::{parse_wire, TmuxHint, MAX_WIRE_BYTES};
use crate::context::types::{validate_native_id, EventKind, Harness, ObservationOrigin};
use crate::context::ulid::new_ulid;

/// Wire parity with `observation.rs` `MAX_CWD` (private there): a cwd the
/// daemon would refuse is omitted here instead of poisoning the record.
const MAX_CWD_BYTES: usize = 4096;

/// Wire parity with `observation.rs` `MAX_CLIENT_VERSION` (private there).
const MAX_CLIENT_VERSION_BYTES: usize = 128;

/// Wire parity with `observation.rs` tmux bounds (private there).
const MAX_TMUX_ENVIRONMENT_BYTES: usize = 256;
const MAX_TMUX_PANE_ID_BYTES: usize = 16;

/// Injected ULID randomness. `RefCell` because [`ObserveDeps`] is passed by
/// shared reference while the generator is stateful.
pub type ObserveRng<'a> = RefCell<dyn FnMut(&mut [u8]) + 'a>;

/// Ambient facts the integrator collects before calling [`run_observe`]:
/// the inherited tmux identity (`$TMUX` / `$TMUX_PANE`), the pre-probed
/// client version (NEVER probed inside the hook), and the injected clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserveEnv {
    /// Raw `$TMUX` value, when present.
    pub tmux_environment: Option<String>,
    /// Raw `$TMUX_PANE` value (`%N`), when present.
    pub tmux_pane_id: Option<String>,
    /// Client version from an integrator-supplied probe result, when known.
    pub client_version: Option<String>,
    /// Injected wall-clock milliseconds (clock rule): stamps `observedMs`
    /// and the minted event ULID.
    pub now_ms: u64,
}

/// Injected submission dependencies so tests never touch the network, the
/// real inbox, or ambient randomness.
pub struct ObserveDeps<'a> {
    /// Daemon control-plane base URL; `None` goes straight to the inbox.
    pub control_url: Option<&'a str>,
    /// Bearer for the observer endpoint; `None`/empty sends no header.
    pub bearer: Option<&'a str>,
    /// Durable observation inbox directory (plan §7.2 outage path).
    pub inbox_dir: &'a Path,
    pub bounds: &'a InboxBounds,
    /// HTTP transport for [`submit_observation`]; production passes
    /// [`crate::context::launch::blocking_observe_http`].
    pub http: &'a ObserveHttp<'a>,
    /// ULID randomness (production: `getrandom` at the CLI edge).
    pub rng: &'a ObserveRng<'a>,
}

/// Why a payload was discarded. Kind only, by construction: no variant
/// carries payload text, so vendor content cannot leak through diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardKind {
    /// Payload exceeds the 64 KiB wire bound.
    Oversize,
    /// Not parseable as JSON.
    MalformedJson,
    /// Not a recognized session event for this harness (unknown
    /// `hook_event_name`, unknown envelope `type`, or a non-object payload).
    UnknownEvent,
    /// `SessionStart` with a `source` outside the harness's measured set.
    UnknownSource,
    /// The native session id is missing or fails the pinned per-harness
    /// shape ([`validate_native_id`]).
    InvalidIdentity,
    /// Defensive: the wire this module built failed its own
    /// [`parse_wire`] re-validation, so it was never submitted.
    WireSelfCheck,
}

impl DiscardKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DiscardKind::Oversize => "oversize",
            DiscardKind::MalformedJson => "malformed-json",
            DiscardKind::UnknownEvent => "unknown-event",
            DiscardKind::UnknownSource => "unknown-source",
            DiscardKind::InvalidIdentity => "invalid-identity",
            DiscardKind::WireSelfCheck => "wire-self-check",
        }
    }
}

impl std::fmt::Display for DiscardKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What one observation attempt did. The integrator maps every variant to
/// exit 0 (fail open); the variants exist for logging and for tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObserveOutcome {
    /// The daemon committed the observation; `alias` is the session's human
    /// ref (minted or re-served).
    Committed { alias: String },
    /// Durably queued in the observation inbox for a later drain tick.
    Deposited,
    /// The payload never became a wire record. Kind only — no content.
    Discarded { kind: DiscardKind },
    /// Neither endpoint nor inbox accepted the record (typically inbox
    /// saturation). Visible, never blocking.
    Dropped { reason: String },
}

/// The identity surviving vendor-payload extraction — everything else from
/// the payload is already gone by the time this struct exists.
struct VendorIdentity {
    native_id: String,
    kind: EventKind,
    cwd: Option<String>,
}

/// Translate one vendor payload into a DM-SESSION-OBSERVATION submission.
/// Never writes stdout; never panics on payload content; every payload or
/// submission problem is an outcome. See the module doc for the contract.
pub fn run_observe(
    harness: Harness,
    stdin_bytes: &[u8],
    env: &ObserveEnv,
    deps: &ObserveDeps<'_>,
) -> ObserveOutcome {
    if stdin_bytes.len() > MAX_WIRE_BYTES {
        return ObserveOutcome::Discarded {
            kind: DiscardKind::Oversize,
        };
    }
    let payload: serde_json::Value = match serde_json::from_slice(stdin_bytes) {
        Ok(value) => value,
        Err(_) => {
            return ObserveOutcome::Discarded {
                kind: DiscardKind::MalformedJson,
            }
        }
    };
    let identity = match extract_identity(harness, &payload) {
        Ok(identity) => identity,
        Err(kind) => return ObserveOutcome::Discarded { kind },
    };

    let event_ulid = {
        let mut rng = deps.rng.borrow_mut();
        new_ulid(env.now_ms, &mut *rng)
    };
    let tmux = env_tmux_hint(env);
    let client_version = env
        .client_version
        .as_deref()
        .filter(|v| !v.is_empty() && v.len() <= MAX_CLIENT_VERSION_BYTES);
    let wire = build_observation(
        harness,
        &identity.native_id,
        identity.kind,
        identity.cwd.as_deref(),
        client_version,
        tmux.as_ref(),
        &event_ulid,
        env.now_ms,
    );
    let wire = stamp_origin(wire, origin_for(harness));
    // Defensive self-check: a record the daemon's own parser would refuse is
    // discarded here instead of shipped as a poison inbox entry.
    if parse_wire(&wire).is_err() {
        return ObserveOutcome::Discarded {
            kind: DiscardKind::WireSelfCheck,
        };
    }

    match submit_observation(
        deps.control_url,
        deps.bearer,
        deps.inbox_dir,
        deps.bounds,
        &event_ulid,
        &wire,
        deps.http,
    ) {
        SubmitOutcome::Committed { alias, .. } => ObserveOutcome::Committed { alias },
        SubmitOutcome::Deposited => ObserveOutcome::Deposited,
        SubmitOutcome::Dropped { reason } => ObserveOutcome::Dropped { reason },
    }
}

/// Hook submissions for the four hook-shaped harnesses; the OpenCode
/// drop-in is a plugin (plan §7.0: one ingest path, distinguished by origin).
/// DeepSeek is hook-shaped: the `@deepseek-ai/dsh-hooks-claude-code` bridge
/// runs command hooks in the Claude Code dialect (pinned-cli-facts `hooks`).
fn origin_for(harness: Harness) -> ObservationOrigin {
    match harness {
        Harness::Claude | Harness::Codex | Harness::Kimi | Harness::Deepseek => {
            ObservationOrigin::Hook
        }
        Harness::Opencode => ObservationOrigin::Plugin,
    }
}

/// `build_observation` stamps `origin: launcher` (its caller IS the
/// launcher); the observer shares that builder and rewrites only the origin
/// field, keeping one wire-construction authority.
fn stamp_origin(wire: Vec<u8>, origin: ObservationOrigin) -> Vec<u8> {
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&wire) else {
        return wire; // Unreachable: build_observation output is our JSON.
    };
    let Some(obj) = value.as_object_mut() else {
        return wire;
    };
    obj.insert("origin".to_string(), serde_json::json!(origin.as_str()));
    value.to_string().into_bytes()
}

/// Pull the surviving identity out of one vendor payload. This is the
/// discard boundary: fields not read here do not exist downstream.
fn extract_identity(
    harness: Harness,
    payload: &serde_json::Value,
) -> Result<VendorIdentity, DiscardKind> {
    match harness {
        Harness::Claude | Harness::Codex | Harness::Kimi | Harness::Deepseek => {
            extract_hook_identity(harness, payload)
        }
        Harness::Opencode => extract_plugin_identity(payload),
    }
}

/// Claude/Codex/Kimi hook stdin (measured snake_case shape):
/// `SessionStart {session_id, source, cwd, ...}` and
/// `SessionEnd {session_id, reason, ...}` — the reason stays OUT of the wire
/// (any reason maps to `end`; SR0 finding 1: Claude's `SessionEnd(clear)` is
/// an identity boundary, not a process exit, and the daemon's ingest owns
/// that interpretation, not this leaf).
fn extract_hook_identity(
    harness: Harness,
    payload: &serde_json::Value,
) -> Result<VendorIdentity, DiscardKind> {
    let obj = payload.as_object().ok_or(DiscardKind::UnknownEvent)?;
    let event_name = obj
        .get("hook_event_name")
        .and_then(serde_json::Value::as_str)
        .ok_or(DiscardKind::UnknownEvent)?;
    let kind = match event_name {
        "SessionStart" => {
            let source = obj
                .get("source")
                .and_then(serde_json::Value::as_str)
                .ok_or(DiscardKind::UnknownSource)?;
            map_source(harness, source)?
        }
        // The dsh bridge's measured event set has NO SessionEnd
        // (pinned-cli-facts `hooks.events`: SessionStart, UserPromptSubmit,
        // PreToolUse, PostToolUse, Stop, SubagentStart, SubagentStop) — an
        // unmeasured event name discards rather than widening by guess.
        "SessionEnd" if harness != Harness::Deepseek => EventKind::End,
        _ => return Err(DiscardKind::UnknownEvent),
    };
    let native_id = obj
        .get("session_id")
        .and_then(serde_json::Value::as_str)
        .ok_or(DiscardKind::InvalidIdentity)?;
    validate_native_id(harness, native_id).map_err(|_| DiscardKind::InvalidIdentity)?;
    Ok(VendorIdentity {
        native_id: native_id.to_string(),
        kind,
        cwd: bounded_cwd(obj.get("cwd")),
    })
}

/// The minimal envelope OUR OpenCode drop-in plugin writes
/// (`context::adapters` template):
/// `{"opencodeEvent": {"type": "session.*", "sessionId": "...",
/// "directory": "..."}}`. Only `session.created`/`updated`/`deleted` map;
/// other `session.*` bus events discard as unknown.
fn extract_plugin_identity(payload: &serde_json::Value) -> Result<VendorIdentity, DiscardKind> {
    let envelope = payload
        .get("opencodeEvent")
        .and_then(serde_json::Value::as_object)
        .ok_or(DiscardKind::UnknownEvent)?;
    let kind = match envelope
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or(DiscardKind::UnknownEvent)?
    {
        "session.created" => EventKind::Startup,
        "session.updated" => EventKind::Update,
        "session.deleted" => EventKind::End,
        _ => return Err(DiscardKind::UnknownEvent),
    };
    let native_id = envelope
        .get("sessionId")
        .and_then(serde_json::Value::as_str)
        .ok_or(DiscardKind::InvalidIdentity)?;
    validate_native_id(Harness::Opencode, native_id).map_err(|_| DiscardKind::InvalidIdentity)?;
    Ok(VendorIdentity {
        native_id: native_id.to_string(),
        kind,
        cwd: bounded_cwd(envelope.get("directory")),
    })
}

/// The measured per-harness `SessionStart` source vocabulary. Anything
/// outside the pinned set discards; sets widen only with new frozen
/// fixtures, never by guessing.
fn map_source(harness: Harness, source: &str) -> Result<EventKind, DiscardKind> {
    let kind = match source {
        "startup" => EventKind::Startup,
        "resume" => EventKind::Resume,
        "clear" => EventKind::Clear,
        "compact" => EventKind::Compact,
        "fork" => EventKind::Fork,
        _ => return Err(DiscardKind::UnknownSource),
    };
    let allowed = match harness {
        // SR0 finding 1: the literal "fork" is real and Claude-only.
        Harness::Claude => true,
        Harness::Codex => !matches!(kind, EventKind::Fork),
        Harness::Kimi => matches!(kind, EventKind::Startup | EventKind::Resume),
        Harness::Opencode => false, // plugin envelope only, never hook sources
        // Startup is the ONLY measured DeepSeek lifecycle kind: SessionStart
        // maps from agent/session-start (pinned-cli-facts
        // `hooks.event_mapping`) and rc.8 has no CLI resume surface
        // (`session.resume = "none-cli"`), so a resume/clear/compact/fork
        // source has nothing measured behind it and discards.
        Harness::Deepseek => matches!(kind, EventKind::Startup),
    };
    if allowed {
        Ok(kind)
    } else {
        Err(DiscardKind::UnknownSource)
    }
}

/// A cwd the daemon's wire parser would refuse is omitted rather than
/// poisoning the whole record — identity is the load-bearing part.
fn bounded_cwd(value: Option<&serde_json::Value>) -> Option<String> {
    value
        .and_then(serde_json::Value::as_str)
        .filter(|c| !c.is_empty() && c.len() <= MAX_CWD_BYTES)
        .map(str::to_string)
}

/// Build the tmux hint from inherited environment values, applying the same
/// bounds as the wire's `validate_tmux` so a degenerate value is omitted
/// instead of refusing the observation at the daemon.
fn env_tmux_hint(env: &ObserveEnv) -> Option<TmuxHint> {
    let environment = env
        .tmux_environment
        .as_deref()
        .filter(|e| {
            !e.is_empty()
                && e.len() <= MAX_TMUX_ENVIRONMENT_BYTES
                && !e.chars().any(char::is_control)
        })
        .map(str::to_string);
    let pane_id = env
        .tmux_pane_id
        .as_deref()
        .filter(|p| {
            p.len() <= MAX_TMUX_PANE_ID_BYTES
                && p.strip_prefix('%')
                    .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(str::to_string);
    if environment.is_none() && pane_id.is_none() {
        return None;
    }
    Some(TmuxHint {
        environment,
        pane_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const NOW_MS: u64 = 1_755_200_000_000;
    const SESSION_ULID: &str = "01arz3ndektsv4rrffq69g5fc0";
    const TMUX_ENV: &str = "/tmp/tmux-1000/default,12345,0";
    const OC_ID: &str = "ses_ffeaa737cffeefu7i1zyvlhy2p";

    /// Vendor-content markers that must NEVER appear anywhere in a wire:
    /// field names and value fragments from the frozen fixtures.
    const FORBIDDEN_WIRE_MARKERS: &[&str] = &[
        "transcript_path",
        "transcript",
        ".jsonl",
        "prompt",
        "model",
        "permission_mode",
        "session_title",
        "reason",
        "profile",
        "client_type",
        "spike-alias-test",
    ];

    fn counter_rng(seed: u8) -> impl FnMut(&mut [u8]) {
        let mut state = seed;
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                state = state.wrapping_mul(167).wrapping_add(13);
                *b = state;
            }
        }
    }

    fn test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir()
            .join(format!(
                "throttle_context_observe_{tag}_{}_{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ))
            .join("observation-inbox")
    }

    fn cleanup(dir: &Path) {
        if let Some(parent) = dir.parent() {
            std::fs::remove_dir_all(parent).ok();
        }
    }

    fn base_env() -> ObserveEnv {
        ObserveEnv {
            tmux_environment: Some(TMUX_ENV.to_string()),
            tmux_pane_id: Some("%7".to_string()),
            client_version: Some("9.9.9".to_string()),
            now_ms: NOW_MS,
        }
    }

    fn ok_reply() -> Vec<u8> {
        serde_json::json!({
            "schema": "throttle.session-observation-reply",
            "version": 1,
            "sessionUlid": SESSION_ULID,
            "alias": "brave-lake-otter",
            "minted": true
        })
        .to_string()
        .into_bytes()
    }

    /// Run one observation against a recording endpoint that always commits;
    /// returns the outcome and the wire bytes the endpoint received.
    fn observe_committing(
        harness: Harness,
        stdin: &[u8],
        env: &ObserveEnv,
        inbox: &Path,
    ) -> (ObserveOutcome, Vec<Vec<u8>>) {
        let seen: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::new());
        let http = |_: &str, _: &str, body: &[u8]| {
            seen.borrow_mut().push(body.to_vec());
            Ok((200u16, ok_reply()))
        };
        let bounds = InboxBounds::default();
        let rng = RefCell::new(counter_rng(7));
        let deps = ObserveDeps {
            control_url: Some("http://127.0.0.1:19081"),
            bearer: Some("token-1"),
            inbox_dir: inbox,
            bounds: &bounds,
            http: &http,
            rng: &rng,
        };
        let outcome = run_observe(harness, stdin, env, &deps);
        (outcome, seen.into_inner())
    }

    fn fixture_value(rel: &str) -> serde_json::Value {
        let path = format!(
            "{}/tests/fixtures/context/{rel}",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {path}: {e}"))
    }

    /// Every frozen `session-*.json` payload under the four hook-shaped
    /// harness directories, with its harness and file stem.
    fn hook_fixture_events() -> Vec<(Harness, String, serde_json::Value)> {
        let mut out = Vec::new();
        for (harness, dir) in [
            (Harness::Claude, "claude"),
            (Harness::Codex, "codex"),
            (Harness::Kimi, "kimi"),
            (Harness::Deepseek, "deepseek"),
        ] {
            let dir_path = format!(
                "{}/tests/fixtures/context/{dir}",
                env!("CARGO_MANIFEST_DIR")
            );
            let mut names: Vec<String> = std::fs::read_dir(&dir_path)
                .unwrap_or_else(|e| panic!("read {dir_path}: {e}"))
                .map(|e| {
                    e.expect("dir entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .filter(|n| n.starts_with("session-") && n.ends_with(".json"))
                .collect();
            names.sort();
            for name in names {
                let fx = fixture_value(&format!("{dir}/{name}"));
                let event = fx
                    .get("event")
                    .unwrap_or_else(|| panic!("{dir}/{name}: fixture lost its event"))
                    .clone();
                let stem = name.trim_end_matches(".json").to_string();
                out.push((harness, stem, event));
            }
        }
        out
    }

    /// Expected observer verdict for one frozen fixture — from its harness
    /// and file stem alone, independent of the parser under test.
    enum FixtureVerdict {
        Commits(EventKind),
        Discards(DiscardKind),
    }

    /// DeepSeek's `session-end` fixture is a frozen NEGATIVE: the measured
    /// dsh bridge event set has NO SessionEnd (pinned-cli-facts
    /// `hooks.events`, mirrored in the fixture's `_meta.expected`), so it
    /// must discard — everything else commits with its filename's kind.
    fn expected_verdict(harness: Harness, stem: &str) -> FixtureVerdict {
        match (harness, stem) {
            (Harness::Deepseek, "session-end") => {
                FixtureVerdict::Discards(DiscardKind::UnknownEvent)
            }
            (_, "session-end") => FixtureVerdict::Commits(EventKind::End),
            (_, "session-start.startup") => FixtureVerdict::Commits(EventKind::Startup),
            (_, "session-start.resume") => FixtureVerdict::Commits(EventKind::Resume),
            (_, "session-start.fork") => FixtureVerdict::Commits(EventKind::Fork),
            (_, "session-start.clear") => FixtureVerdict::Commits(EventKind::Clear),
            (harness, other) => {
                panic!("unmapped fixture {harness}/{other:?}: extend expected_verdict")
            }
        }
    }

    #[test]
    fn every_frozen_hook_fixture_translates_to_the_exact_wire_identity() {
        let fixtures = hook_fixture_events();
        // 5 claude + 2 codex + 3 kimi + 2 deepseek: the glob must not
        // silently shrink.
        assert!(
            fixtures.len() >= 12,
            "expected at least 12 session-* fixtures, found {}",
            fixtures.len()
        );
        for (harness, stem, event) in fixtures {
            let label = format!("{harness}/{stem}");
            let stdin = serde_json::to_vec(&event).expect("fixture event bytes");
            let dir = test_dir("fixture");
            let (outcome, wires) = observe_committing(harness, &stdin, &base_env(), &dir);
            let kind = match expected_verdict(harness, &stem) {
                FixtureVerdict::Discards(kind) => {
                    // A frozen negative fixture must die at the discard
                    // boundary: no submission, no inbox touch.
                    assert_eq!(outcome, ObserveOutcome::Discarded { kind }, "{label}");
                    assert!(wires.is_empty(), "{label}: a discard must not submit");
                    assert!(!dir.exists(), "{label}: a discard must not touch the inbox");
                    cleanup(&dir);
                    continue;
                }
                FixtureVerdict::Commits(kind) => kind,
            };
            assert_eq!(
                outcome,
                ObserveOutcome::Committed {
                    alias: "brave-lake-otter".to_string()
                },
                "{label}"
            );
            assert_eq!(wires.len(), 1, "{label}");
            let wire = &wires[0];

            // The wire re-validates through the daemon's own parser.
            let parsed = parse_wire(wire).unwrap_or_else(|e| panic!("{label}: {e}"));
            let obs = &parsed.observation;
            assert_eq!(obs.harness, harness, "{label}");
            assert_eq!(
                obs.native_id,
                event["session_id"].as_str().expect("fixture session_id"),
                "{label}"
            );
            assert_eq!(obs.event_kind, kind, "{label}");
            assert_eq!(obs.origin, ObservationOrigin::Hook, "{label}");
            assert_eq!(
                obs.cwd.as_deref(),
                event["cwd"].as_str(),
                "{label}: cwd forwards verbatim"
            );
            assert_eq!(obs.client_version.as_deref(), Some("9.9.9"), "{label}");
            assert_eq!(obs.observed_ms, NOW_MS, "{label}");
            let hint = parsed
                .tmux
                .as_ref()
                .unwrap_or_else(|| panic!("{label}: tmux hint missing"));
            assert_eq!(hint.environment.as_deref(), Some(TMUX_ENV), "{label}");
            assert_eq!(hint.pane_id.as_deref(), Some("%7"), "{label}");

            // The discard boundary: nothing content-shaped survives into the
            // wire bytes — neither field names nor fixture values.
            let wire_text = String::from_utf8(wire.clone()).expect("wire utf8");
            for marker in FORBIDDEN_WIRE_MARKERS {
                assert!(
                    !wire_text.contains(marker),
                    "{label}: wire leaked {marker:?}: {wire_text}"
                );
            }
            assert!(
                !dir.exists(),
                "{label}: a committed observation must not touch the inbox"
            );
            cleanup(&dir);
        }
    }

    /// DeepSeek hook arm, on the frozen fixture bytes
    /// (tests/fixtures/context/deepseek/, DS-1a): `SessionStart(startup)`
    /// with the measured `session-<uuid>` mint commits with `origin: hook`;
    /// the frozen negative `session-end` fixture (dsh's measured bridge
    /// event set has NO SessionEnd — pinned-cli-facts `hooks.events`), an
    /// unmeasured start source, and a non-DeepSeek id shape all discard.
    /// The fixtures are SHAPED in the bridge's declared Claude-hooks stdin
    /// dialect — no credentialed dsh has fired a live hook yet; each
    /// fixture's `_meta` names its sources and fidelity.
    #[test]
    fn deepseek_hook_arm_commits_startup_and_discards_the_unmeasured() {
        let startup = fixture_value("deepseek/session-start.startup.json");
        let event = startup
            .get("event")
            .expect("fixture lost its event")
            .clone();
        let native_id = event["session_id"]
            .as_str()
            .expect("fixture session_id")
            .to_owned();
        let stdin = serde_json::to_vec(&event).expect("payload bytes");
        let dir = test_dir("deepseek-hook");
        let (outcome, wires) = observe_committing(Harness::Deepseek, &stdin, &base_env(), &dir);
        assert_eq!(
            outcome,
            ObserveOutcome::Committed {
                alias: "brave-lake-otter".to_string()
            }
        );
        let parsed = parse_wire(&wires[0]).expect("wire parses");
        assert_eq!(parsed.observation.harness, Harness::Deepseek);
        assert_eq!(parsed.observation.native_id, native_id);
        assert_eq!(parsed.observation.event_kind, EventKind::Startup);
        assert_eq!(parsed.observation.origin, ObservationOrigin::Hook);
        assert_eq!(
            parsed.observation.cwd.as_deref(),
            event["cwd"].as_str(),
            "cwd forwards verbatim"
        );
        cleanup(&dir);

        let discard = |payload: serde_json::Value, want: DiscardKind| {
            let stdin = serde_json::to_vec(&payload).expect("payload bytes");
            let dir = test_dir("deepseek-discard");
            let (outcome, wires) = observe_committing(Harness::Deepseek, &stdin, &base_env(), &dir);
            assert_eq!(
                outcome,
                ObserveOutcome::Discarded { kind: want },
                "{payload}"
            );
            assert!(wires.is_empty(), "{payload}");
            cleanup(&dir);
        };
        // SessionEnd is OUTSIDE the measured dsh bridge event set — the
        // frozen negative fixture pins the discard.
        let end = fixture_value("deepseek/session-end.json");
        discard(
            end.get("event").expect("fixture lost its event").clone(),
            DiscardKind::UnknownEvent,
        );
        // No measured resume source exists at rc.8 (session.resume
        // none-cli), which is also why NO session-start.resume.json fixture
        // exists to load — this shaped probe pins the discard instead.
        discard(
            serde_json::json!({
                "hook_event_name": "SessionStart",
                "source": "resume",
                "session_id": native_id,
            }),
            DiscardKind::UnknownSource,
        );
        // A bare uuid is another harness's shape, not the dsh headless mint.
        discard(
            serde_json::json!({
                "hook_event_name": "SessionStart",
                "source": "startup",
                "session_id": "0d6c5e2a-1111-4222-8333-444455556666",
            }),
            DiscardKind::InvalidIdentity,
        );
    }

    #[test]
    fn oversize_and_malformed_payloads_discard_without_any_submission() {
        let dir = test_dir("discard");
        let bounds = InboxBounds::default();
        let panic_http = |_: &str, _: &str, _: &[u8]| -> Result<(u16, Vec<u8>), String> {
            panic!("a discarded payload must never reach the endpoint")
        };
        let rng = RefCell::new(counter_rng(7));
        let deps = ObserveDeps {
            control_url: Some("http://x"),
            bearer: None,
            inbox_dir: &dir,
            bounds: &bounds,
            http: &panic_http,
            rng: &rng,
        };
        let env = base_env();

        let oversize = vec![b'x'; MAX_WIRE_BYTES + 1];
        assert_eq!(
            run_observe(Harness::Claude, &oversize, &env, &deps),
            ObserveOutcome::Discarded {
                kind: DiscardKind::Oversize
            }
        );
        assert_eq!(
            run_observe(Harness::Claude, b"not json", &env, &deps),
            ObserveOutcome::Discarded {
                kind: DiscardKind::MalformedJson
            }
        );
        // A JSON payload that is not an object discards as unknown, not a
        // panic.
        assert_eq!(
            run_observe(Harness::Claude, b"[1,2,3]", &env, &deps),
            ObserveOutcome::Discarded {
                kind: DiscardKind::UnknownEvent
            }
        );
        assert!(!dir.exists(), "discards never touch the inbox");
        cleanup(&dir);
    }

    #[test]
    fn unknown_events_sources_and_foreign_ids_discard_by_kind() {
        let dir = test_dir("unknown");
        let env = base_env();
        let claude_id = "208e8ce9-0ba5-4064-b52a-1eafd3c316c6";
        let kimi_id = "session_81986afc-9d98-4e78-9d6b-70425ebf1615";

        let cases: Vec<(Harness, serde_json::Value, DiscardKind)> = vec![
            // Unknown hook event name.
            (
                Harness::Claude,
                serde_json::json!({"hook_event_name": "PreToolUse", "session_id": claude_id}),
                DiscardKind::UnknownEvent,
            ),
            // Missing hook event name.
            (
                Harness::Claude,
                serde_json::json!({"session_id": claude_id, "source": "startup"}),
                DiscardKind::UnknownEvent,
            ),
            // Source outside every measured set.
            (
                Harness::Claude,
                serde_json::json!({"hook_event_name": "SessionStart", "session_id": claude_id, "source": "wormhole"}),
                DiscardKind::UnknownSource,
            ),
            // fork is Claude-only (SR0 finding 1); Codex's set excludes it.
            (
                Harness::Codex,
                serde_json::json!({"hook_event_name": "SessionStart", "session_id": claude_id, "source": "fork"}),
                DiscardKind::UnknownSource,
            ),
            // Kimi accepts startup|resume only.
            (
                Harness::Kimi,
                serde_json::json!({"hook_event_name": "SessionStart", "session_id": kimi_id, "source": "clear"}),
                DiscardKind::UnknownSource,
            ),
            // Missing source on SessionStart.
            (
                Harness::Claude,
                serde_json::json!({"hook_event_name": "SessionStart", "session_id": claude_id}),
                DiscardKind::UnknownSource,
            ),
            // Cross-harness id shape refuses.
            (
                Harness::Claude,
                serde_json::json!({"hook_event_name": "SessionStart", "session_id": kimi_id, "source": "startup"}),
                DiscardKind::InvalidIdentity,
            ),
            // Missing id refuses, end events included.
            (
                Harness::Kimi,
                serde_json::json!({"hook_event_name": "SessionEnd", "reason": "exit"}),
                DiscardKind::InvalidIdentity,
            ),
        ];
        for (harness, payload, want) in cases {
            let stdin = payload.to_string().into_bytes();
            let (outcome, wires) = observe_committing(harness, &stdin, &env, &dir);
            assert_eq!(
                outcome,
                ObserveOutcome::Discarded { kind: want },
                "{harness}: {payload}"
            );
            assert!(wires.is_empty(), "{harness}: {payload} must not submit");
        }
        cleanup(&dir);
    }

    #[test]
    fn opencode_envelope_round_trips_created_updated_deleted() {
        let env = base_env();
        for (ty, want_kind) in [
            ("session.created", EventKind::Startup),
            ("session.updated", EventKind::Update),
            ("session.deleted", EventKind::End),
        ] {
            let dir = test_dir("opencode");
            let envelope = serde_json::json!({
                "opencodeEvent": {
                    "type": ty,
                    "sessionId": OC_ID,
                    "directory": "/tmp/throttle-sr0-spike/opencode/work"
                }
            });
            let stdin = envelope.to_string().into_bytes();
            let (outcome, wires) = observe_committing(Harness::Opencode, &stdin, &env, &dir);
            assert_eq!(
                outcome,
                ObserveOutcome::Committed {
                    alias: "brave-lake-otter".to_string()
                },
                "{ty}"
            );
            let parsed = parse_wire(&wires[0]).unwrap_or_else(|e| panic!("{ty}: {e}"));
            assert_eq!(parsed.observation.harness, Harness::Opencode, "{ty}");
            assert_eq!(parsed.observation.native_id, OC_ID, "{ty}");
            assert_eq!(parsed.observation.event_kind, want_kind, "{ty}");
            assert_eq!(parsed.observation.origin, ObservationOrigin::Plugin, "{ty}");
            assert_eq!(
                parsed.observation.cwd.as_deref(),
                Some("/tmp/throttle-sr0-spike/opencode/work"),
                "{ty}"
            );
            cleanup(&dir);
        }

        // A null directory (the plugin sends null when absent) omits cwd.
        let dir = test_dir("opencode_null");
        let envelope = serde_json::json!({
            "opencodeEvent": { "type": "session.created", "sessionId": OC_ID, "directory": null }
        });
        let (outcome, wires) = observe_committing(
            Harness::Opencode,
            envelope.to_string().as_bytes(),
            &env,
            &dir,
        );
        assert!(matches!(outcome, ObserveOutcome::Committed { .. }));
        let parsed = parse_wire(&wires[0]).expect("parse");
        assert!(parsed.observation.cwd.is_none());
        cleanup(&dir);

        // Unknown session.* types and a missing envelope discard.
        let dir = test_dir("opencode_unknown");
        for payload in [
            serde_json::json!({"opencodeEvent": {"type": "session.idle", "sessionId": OC_ID}}),
            serde_json::json!({"type": "session.created", "sessionId": OC_ID}),
        ] {
            let (outcome, wires) = observe_committing(
                Harness::Opencode,
                payload.to_string().as_bytes(),
                &env,
                &dir,
            );
            assert_eq!(
                outcome,
                ObserveOutcome::Discarded {
                    kind: DiscardKind::UnknownEvent
                },
                "{payload}"
            );
            assert!(wires.is_empty(), "{payload}");
        }
        cleanup(&dir);
    }

    #[test]
    fn endpoint_outage_deposits_the_wire_and_saturation_drops_visibly() {
        let dir = test_dir("outage");
        let bounds = InboxBounds::default();
        let down = |_: &str, _: &str, _: &[u8]| Err("connection refused".to_string());
        let rng = RefCell::new(counter_rng(7));
        let deps = ObserveDeps {
            control_url: Some("http://x"),
            bearer: None,
            inbox_dir: &dir,
            bounds: &bounds,
            http: &down,
            rng: &rng,
        };
        let env = base_env();
        let fx = fixture_value("claude/session-start.startup.json");
        let stdin = serde_json::to_vec(&fx["event"]).expect("event bytes");
        assert_eq!(
            run_observe(Harness::Claude, &stdin, &env, &deps),
            ObserveOutcome::Deposited
        );
        // The rng is deterministic, so the deposited filename is the ULID a
        // fresh same-seed generator mints.
        let mut expect_rng = counter_rng(7);
        let expected_ulid = new_ulid(NOW_MS, &mut expect_rng);
        let queued = std::fs::read(dir.join(format!("{expected_ulid}.json")))
            .expect("deposited wire record");
        let parsed = parse_wire(&queued).expect("queued wire parses");
        assert_eq!(parsed.observation.event_id, expected_ulid);
        assert_eq!(parsed.observation.origin, ObservationOrigin::Hook);
        cleanup(&dir);

        // Saturation: zero-capacity bounds make the deposit refuse visibly.
        let dir = test_dir("saturated");
        let tight = InboxBounds {
            max_items: 0,
            ..InboxBounds::default()
        };
        let rng = RefCell::new(counter_rng(9));
        let deps = ObserveDeps {
            control_url: None,
            bearer: None,
            inbox_dir: &dir,
            bounds: &tight,
            http: &down,
            rng: &rng,
        };
        match run_observe(Harness::Claude, &stdin, &env, &deps) {
            ObserveOutcome::Dropped { reason } => {
                assert!(reason.contains("capacity"), "reason: {reason}")
            }
            other => panic!("expected a visible drop at saturation, got {other:?}"),
        }
        cleanup(&dir);
    }

    #[test]
    fn degenerate_env_hints_are_omitted_never_poisonous() {
        let dir = test_dir("hints");
        let fx = fixture_value("kimi/session-start.startup.json");
        let stdin = serde_json::to_vec(&fx["event"]).expect("event bytes");
        let env = ObserveEnv {
            // Oversize TMUX value and a non-%N pane: both must vanish.
            tmux_environment: Some("e".repeat(257)),
            tmux_pane_id: Some("7".to_string()),
            // Oversize probe result: dropped, not forwarded.
            client_version: Some("v".repeat(129)),
            now_ms: NOW_MS,
        };
        let (outcome, wires) = observe_committing(Harness::Kimi, &stdin, &env, &dir);
        assert!(matches!(outcome, ObserveOutcome::Committed { .. }));
        let parsed = parse_wire(&wires[0]).expect("wire parses despite bad hints");
        assert!(parsed.tmux.is_none(), "degenerate tmux hints are omitted");
        assert!(parsed.observation.client_version.is_none());
        assert!(parsed.observation.cwd.is_some(), "identity still flows");
        cleanup(&dir);

        // A valid pane without an environment still ships as a hint.
        let dir = test_dir("hints_pane");
        let env = ObserveEnv {
            tmux_environment: None,
            tmux_pane_id: Some("%12".to_string()),
            client_version: None,
            now_ms: NOW_MS,
        };
        let (_, wires) = observe_committing(Harness::Kimi, &stdin, &env, &dir);
        let parsed = parse_wire(&wires[0]).expect("parse");
        let hint = parsed.tmux.expect("pane-only hint survives");
        assert_eq!(hint.pane_id.as_deref(), Some("%12"));
        assert!(hint.environment.is_none());
        cleanup(&dir);
    }

    #[test]
    fn discard_kind_labels_are_stable_and_content_free() {
        for (kind, label) in [
            (DiscardKind::Oversize, "oversize"),
            (DiscardKind::MalformedJson, "malformed-json"),
            (DiscardKind::UnknownEvent, "unknown-event"),
            (DiscardKind::UnknownSource, "unknown-source"),
            (DiscardKind::InvalidIdentity, "invalid-identity"),
            (DiscardKind::WireSelfCheck, "wire-self-check"),
        ] {
            assert_eq!(kind.as_str(), label);
            assert_eq!(kind.to_string(), label);
        }
    }
}
