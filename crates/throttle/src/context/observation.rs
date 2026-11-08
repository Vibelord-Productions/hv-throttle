//! DM-SESSION-OBSERVATION v1 wire contract (`docs/master-datamodel.md`
//! §8.2.2; plan `docs/plans/workspace-session-registry-native-resume.md`
//! §7.0). One bounded, closed-vocabulary identity event shared by launcher,
//! hook, and plugin submissions.
//!
//! `deny_unknown_fields` is the content firewall: a vendor payload field the
//! contract does not name (prompt, transcript path, tool data, environment
//! snapshot) refuses the whole observation instead of being silently carried.
//! Error text never copies payload content — field NAMES only.

use serde::Deserialize;

use crate::context::types::{
    validate_event_id, validate_native_id, EventKind, Harness, NativeObservation, ObservationOrigin,
};

/// The observer accepts at most 64 KiB on the wire (plan §7.0). Checked
/// before any parsing so oversize hostile input never reaches serde.
pub const MAX_WIRE_BYTES: usize = 64 * 1024;

/// Exact schema discriminator every v1 observation must carry.
pub const WIRE_SCHEMA: &str = "throttle.session-observation";

/// The one wire version this build accepts; higher versions refuse rather
/// than guess at forward compatibility.
pub const WIRE_VERSION: u32 = 1;

/// Store parity with `store.rs` `MAX_CWD`: a cwd the store would refuse must
/// already refuse at the wire.
const MAX_CWD_BYTES: usize = 4096;

/// Store parity with `store.rs` `MAX_CLIENT_VERSION`.
const MAX_CLIENT_VERSION_BYTES: usize = 128;

/// Raw `$TMUX` values are `<socket_path>,<pid>,<session_idx>`; 256 bytes
/// bounds every real socket path with wide margin.
const MAX_TMUX_ENVIRONMENT_BYTES: usize = 256;

/// tmux pane ids are `%N`; 16 bytes bounds any real pane counter.
const MAX_TMUX_PANE_ID_BYTES: usize = 16;

/// Longest field name ever copied into a [`WireError::Field`]: unknown-field
/// names are attacker-chosen, so the copy is truncated to stay label-sized.
const MAX_FIELD_NAME_CHARS: usize = 64;

/// The raw v1 wire shape, exactly as submitted. `deny_unknown_fields` refuses
/// any vendor field the contract does not name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WireObservation {
    /// Must equal [`WIRE_SCHEMA`].
    pub schema: String,
    /// Must equal [`WIRE_VERSION`]; higher refuses.
    pub version: u32,
    pub event_id: String,
    pub harness: String,
    pub native_session_id: String,
    pub event_kind: String,
    pub origin: String,
    pub cwd: Option<String>,
    pub client_version: Option<String>,
    pub tmux: Option<WireTmux>,
    pub observed_ms: u64,
}

/// Bounded inherited tmux identity (plan §7.0 `tmux` object).
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WireTmux {
    /// The raw `$TMUX` value, bounded to [`MAX_TMUX_ENVIRONMENT_BYTES`].
    pub environment: Option<String>,
    /// `%N`, bounded to [`MAX_TMUX_PANE_ID_BYTES`].
    pub pane_id: Option<String>,
}

/// The tmux coordinates a validated observation carries for the tmux
/// context reducer; both fields have passed the wire bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmuxHint {
    pub environment: Option<String>,
    pub pane_id: Option<String>,
}

/// A fully validated observation: the store-ready record plus the tmux hint.
/// `observation.metadata_json` is built here — the schema-versioned
/// `{"v":1,"tmux":{...}}` object carrying only the hint fields present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedObservation {
    pub observation: NativeObservation,
    pub tmux: Option<TmuxHint>,
}

/// Typed wire refusal. Display text carries field NAMES at most — payload
/// content, id values, and vendor strings never appear in error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Payload exceeds [`MAX_WIRE_BYTES`].
    TooLarge,
    /// Not parseable as the v1 shape, or the schema discriminator mismatches.
    Schema,
    /// Parsed as v1-shaped but declared a version this build does not accept.
    Version { got: u32 },
    /// A named field failed validation (or was unknown/missing/duplicated).
    Field(String),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => write!(f, "observation exceeds {MAX_WIRE_BYTES} bytes"),
            Self::Schema => write!(f, "observation does not match the {WIRE_SCHEMA} v1 shape"),
            Self::Version { got } => write!(
                f,
                "observation version {got} unsupported (this build accepts {WIRE_VERSION})"
            ),
            Self::Field(name) => write!(f, "observation field refused: {name}"),
        }
    }
}

impl std::error::Error for WireError {}

fn field(name: &str) -> WireError {
    WireError::Field(name.to_string())
}

/// Map a serde refusal without leaking content: unknown/missing/duplicate
/// field messages contribute the field NAME only (bounded — unknown names are
/// attacker-chosen); every other parse failure collapses to [`WireError::Schema`].
fn classify_serde(e: &serde_json::Error) -> WireError {
    let msg = e.to_string();
    for prefix in ["unknown field `", "missing field `", "duplicate field `"] {
        if let Some(rest) = msg.strip_prefix(prefix) {
            if let Some(name) = rest.split('`').next() {
                return WireError::Field(name.chars().take(MAX_FIELD_NAME_CHARS).collect());
            }
        }
    }
    WireError::Schema
}

/// Validate the tmux object. An empty object (both fields absent) normalizes
/// to no hint; a present field must satisfy its bound exactly or the whole
/// observation refuses — degenerate coordinates are never repaired.
fn validate_tmux(tmux: WireTmux) -> Result<Option<TmuxHint>, WireError> {
    if let Some(env) = tmux.environment.as_deref() {
        if env.is_empty()
            || env.len() > MAX_TMUX_ENVIRONMENT_BYTES
            || env.chars().any(char::is_control)
        {
            return Err(field("tmux.environment"));
        }
    }
    if let Some(pane) = tmux.pane_id.as_deref() {
        let digits = pane.strip_prefix('%').ok_or_else(|| field("tmux.paneId"))?;
        if pane.len() > MAX_TMUX_PANE_ID_BYTES
            || digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(field("tmux.paneId"));
        }
    }
    if tmux.environment.is_none() && tmux.pane_id.is_none() {
        return Ok(None);
    }
    Ok(Some(TmuxHint {
        environment: tmux.environment,
        pane_id: tmux.pane_id,
    }))
}

/// Build the store row's `metadata_json` from a validated hint: the
/// schema-versioned `{"v":1,"tmux":{...}}` object carrying only the fields
/// present. Both inputs are already bounded, so the result is label-sized —
/// far inside the store's own 64 KiB metadata re-check.
fn hint_metadata_json(hint: &TmuxHint) -> Option<String> {
    let mut tmux = serde_json::Map::new();
    if let Some(env) = &hint.environment {
        tmux.insert("environment".to_string(), serde_json::json!(env));
    }
    if let Some(pane) = &hint.pane_id {
        tmux.insert("paneId".to_string(), serde_json::json!(pane));
    }
    if tmux.is_empty() {
        return None;
    }
    Some(serde_json::json!({ "v": 1, "tmux": tmux }).to_string())
}

/// Parse and validate one wire observation. Order is load-bearing: the byte
/// bound first (hostile input never reaches serde), then the serde shape with
/// its unknown-field firewall, then the closed-vocabulary and shape
/// validators from [`crate::context::types`]. Validator messages are dropped,
/// not forwarded — they may quote input; the returned error names the wire
/// field only.
pub fn parse_wire(bytes: &[u8]) -> Result<ParsedObservation, WireError> {
    if bytes.len() > MAX_WIRE_BYTES {
        return Err(WireError::TooLarge);
    }
    let wire: WireObservation = serde_json::from_slice(bytes).map_err(|e| classify_serde(&e))?;
    if wire.schema != WIRE_SCHEMA {
        return Err(WireError::Schema);
    }
    if wire.version != WIRE_VERSION {
        return Err(WireError::Version { got: wire.version });
    }
    let harness = wire
        .harness
        .parse::<Harness>()
        .map_err(|_| field("harness"))?;
    let event_kind = wire
        .event_kind
        .parse::<EventKind>()
        .map_err(|_| field("eventKind"))?;
    let origin = wire
        .origin
        .parse::<ObservationOrigin>()
        .map_err(|_| field("origin"))?;
    validate_event_id(&wire.event_id).map_err(|_| field("eventId"))?;
    validate_native_id(harness, &wire.native_session_id).map_err(|_| field("nativeSessionId"))?;
    if wire.cwd.as_deref().is_some_and(|c| c.len() > MAX_CWD_BYTES) {
        return Err(field("cwd"));
    }
    if wire
        .client_version
        .as_deref()
        .is_some_and(|v| v.len() > MAX_CLIENT_VERSION_BYTES)
    {
        return Err(field("clientVersion"));
    }
    // Store parity with `migrate.rs` `durable_ms`: a stamp outside the i64
    // domain would refuse at the store, so it refuses at the wire.
    if i64::try_from(wire.observed_ms).is_err() {
        return Err(field("observedMs"));
    }
    let tmux = match wire.tmux {
        Some(t) => validate_tmux(t)?,
        None => None,
    };
    let metadata_json = tmux.as_ref().and_then(hint_metadata_json);
    Ok(ParsedObservation {
        observation: NativeObservation {
            event_id: wire.event_id,
            harness,
            native_id: wire.native_session_id,
            event_kind,
            origin,
            cwd: wire.cwd,
            client_version: wire.client_version,
            observed_ms: wire.observed_ms,
            metadata_json,
        },
        tmux,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid 26-char Crockford ULID for wire event ids.
    const EVT: &str = "01arz3ndektsv4rrffq69g5fav";
    const TMUX_ENV: &str = "/tmp/tmux-1000/default,12345,0";

    fn fixture(rel: &str) -> serde_json::Value {
        let path = format!(
            "{}/tests/fixtures/context/{rel}",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {path}: {e}"))
    }

    fn pointer_str<'v>(v: &'v serde_json::Value, pointer: &str) -> Option<&'v str> {
        v.pointer(pointer).and_then(|s| s.as_str())
    }

    /// Every SR0 fixture carrying an `event` payload, with the pointer to its
    /// native id and the DM-SESSION-OBSERVATION event kind the adapter would
    /// assign (SessionStart `source`, SessionEnd, `thread.started`, and
    /// `session.created` respectively).
    const EVENT_FIXTURES: &[(&str, &str, &str, &str)] = &[
        (
            "claude/session-start.startup.json",
            "claude",
            "/event/session_id",
            "startup",
        ),
        (
            "claude/session-start.resume.json",
            "claude",
            "/event/session_id",
            "resume",
        ),
        (
            "claude/session-start.fork.json",
            "claude",
            "/event/session_id",
            "fork",
        ),
        (
            "claude/session-start.clear.json",
            "claude",
            "/event/session_id",
            "clear",
        ),
        (
            "claude/session-end.json",
            "claude",
            "/event/session_id",
            "end",
        ),
        (
            "codex/session-start.startup.json",
            "codex",
            "/event/session_id",
            "startup",
        ),
        (
            "codex/session-start.resume.json",
            "codex",
            "/event/session_id",
            "resume",
        ),
        (
            "codex/thread-started.exec.json",
            "codex",
            "/event/thread_id",
            "startup",
        ),
        (
            "kimi/session-start.startup.json",
            "kimi",
            "/event/session_id",
            "startup",
        ),
        (
            "kimi/session-start.resume.json",
            "kimi",
            "/event/session_id",
            "resume",
        ),
        ("kimi/session-end.json", "kimi", "/event/session_id", "end"),
        (
            "opencode/session-created.plugin.json",
            "opencode",
            "/event/properties/info/id",
            "startup",
        ),
        (
            "opencode/session-created.sse.json",
            "opencode",
            "/event/properties/info/id",
            "startup",
        ),
    ];

    /// Baseline valid wire payload; tests mutate one aspect at a time.
    fn base_wire() -> serde_json::Value {
        serde_json::json!({
            "schema": WIRE_SCHEMA,
            "version": 1,
            "eventId": EVT,
            "harness": "claude",
            "nativeSessionId": "208e8ce9-0ba5-4064-b52a-1eafd3c316c6",
            "eventKind": "startup",
            "origin": "hook",
            "cwd": "/tmp/throttle-sr0-spike/claude/project",
            "clientVersion": "2.1.232",
            "tmux": { "environment": TMUX_ENV, "paneId": "%7" },
            "observedMs": 1_755_200_000_000u64
        })
    }

    fn parse_value(v: &serde_json::Value) -> Result<ParsedObservation, WireError> {
        parse_wire(v.to_string().as_bytes())
    }

    #[test]
    fn every_event_fixture_converts_to_a_valid_wire_observation() {
        for (rel, harness, id_ptr, kind) in EVENT_FIXTURES {
            let fx = fixture(rel);
            assert!(fx.get("event").is_some(), "{rel}: fixture lost its event");
            let native_id = pointer_str(&fx, id_ptr)
                .unwrap_or_else(|| panic!("{rel}: missing {id_ptr}"))
                .to_string();
            let cwd = pointer_str(&fx, "/event/cwd").map(str::to_string);
            let client_version = pointer_str(&fx, "/_meta/clientVersion").map(str::to_string);
            // hookEnv in every event fixture proves TMUX presence, so the
            // wire carries the tmux object the adapter would attach.
            let wire = serde_json::json!({
                "schema": WIRE_SCHEMA,
                "version": 1,
                "eventId": EVT,
                "harness": harness,
                "nativeSessionId": native_id,
                "eventKind": kind,
                "origin": "hook",
                "cwd": cwd,
                "clientVersion": client_version,
                "tmux": { "environment": TMUX_ENV, "paneId": "%7" },
                "observedMs": 1_755_200_000_000u64
            });
            let parsed = parse_value(&wire).unwrap_or_else(|e| panic!("{rel}: {e}"));
            let obs = &parsed.observation;
            assert_eq!(obs.harness.as_str(), *harness, "{rel}");
            assert_eq!(obs.native_id, native_id, "{rel}");
            assert_eq!(obs.event_kind.as_str(), *kind, "{rel}");
            assert_eq!(obs.origin.as_str(), "hook", "{rel}");
            assert_eq!(obs.event_id, EVT, "{rel}");
            assert_eq!(obs.cwd, cwd, "{rel}");
            assert_eq!(obs.client_version, client_version, "{rel}");
            assert_eq!(obs.observed_ms, 1_755_200_000_000, "{rel}");
            let hint = parsed
                .tmux
                .as_ref()
                .unwrap_or_else(|| panic!("{rel}: no tmux hint"));
            assert_eq!(hint.environment.as_deref(), Some(TMUX_ENV), "{rel}");
            assert_eq!(hint.pane_id.as_deref(), Some("%7"), "{rel}");
        }
    }

    #[test]
    fn metadata_json_is_the_versioned_tmux_object() {
        let parsed = parse_value(&base_wire()).expect("parse");
        let meta = parsed.observation.metadata_json.expect("metadata");
        let v: serde_json::Value = serde_json::from_str(&meta).expect("metadata is JSON");
        assert_eq!(v["v"], 1);
        assert_eq!(v["tmux"]["environment"], TMUX_ENV);
        assert_eq!(v["tmux"]["paneId"], "%7");
        assert_eq!(
            v.as_object().map(|o| o.len()),
            Some(2),
            "metadata carries only the versioned tmux hint"
        );

        // Only present fields appear.
        let mut wire = base_wire();
        wire["tmux"] = serde_json::json!({ "paneId": "%12" });
        let meta = parse_value(&wire)
            .expect("parse")
            .observation
            .metadata_json
            .expect("metadata");
        let v: serde_json::Value = serde_json::from_str(&meta).expect("json");
        assert!(v["tmux"].get("environment").is_none());
        assert_eq!(v["tmux"]["paneId"], "%12");
    }

    #[test]
    fn absent_or_empty_tmux_yields_no_hint_and_no_metadata() {
        let mut wire = base_wire();
        wire.as_object_mut().expect("object").remove("tmux");
        let parsed = parse_value(&wire).expect("parse");
        assert!(parsed.tmux.is_none());
        assert!(parsed.observation.metadata_json.is_none());

        let mut wire = base_wire();
        wire["tmux"] = serde_json::json!({});
        let parsed = parse_value(&wire).expect("parse");
        assert!(parsed.tmux.is_none());
        assert!(parsed.observation.metadata_json.is_none());
    }

    #[test]
    fn oversize_refuses_before_parsing() {
        // Not JSON at all: the byte bound must fire first.
        let garbage = vec![b'x'; MAX_WIRE_BYTES + 1];
        assert_eq!(parse_wire(&garbage), Err(WireError::TooLarge));
        // An oversize but otherwise valid payload also refuses as TooLarge.
        let mut wire = base_wire().to_string().into_bytes();
        wire.resize(MAX_WIRE_BYTES + 1, b' ');
        assert_eq!(parse_wire(&wire), Err(WireError::TooLarge));
    }

    #[test]
    fn unknown_field_refuses_and_names_only_the_field() {
        let mut wire = base_wire();
        wire["prompt"] = serde_json::json!("SECRET-PAYLOAD-CONTENT");
        let err = parse_value(&wire).expect_err("must refuse");
        match &err {
            WireError::Field(name) => assert_eq!(name, "prompt"),
            other => panic!("expected Field(\"prompt\"), got {other:?}"),
        }
        // The content firewall: the planted value never reaches error text.
        assert!(!err.to_string().contains("SECRET"));

        // Snake_case spellings of real fields are unknown too (the wire is
        // camelCase by contract).
        let mut wire = base_wire();
        let obj = wire.as_object_mut().expect("object");
        let id = obj.remove("nativeSessionId").expect("present");
        obj.insert("native_session_id".to_string(), id);
        match parse_value(&wire) {
            Err(WireError::Field(name)) => assert_eq!(name, "native_session_id"),
            other => panic!("expected unknown-field refusal, got {other:?}"),
        }
    }

    #[test]
    fn missing_field_refuses_with_the_field_name() {
        let mut wire = base_wire();
        wire.as_object_mut().expect("object").remove("eventId");
        match parse_value(&wire) {
            Err(WireError::Field(name)) => assert_eq!(name, "eventId"),
            other => panic!("expected missing-field refusal, got {other:?}"),
        }
    }

    #[test]
    fn version_2_refuses_with_the_declared_version() {
        let mut wire = base_wire();
        wire["version"] = serde_json::json!(2);
        assert_eq!(parse_value(&wire), Err(WireError::Version { got: 2 }));
    }

    #[test]
    fn schema_mismatch_and_malformed_json_refuse_as_schema() {
        let mut wire = base_wire();
        wire["schema"] = serde_json::json!("throttle.other");
        assert_eq!(parse_value(&wire), Err(WireError::Schema));
        assert_eq!(parse_wire(b"not json"), Err(WireError::Schema));
        assert_eq!(parse_wire(b"[]"), Err(WireError::Schema));
        // Wrong type on a known field is a shape failure, not a field name
        // worth echoing.
        let mut wire = base_wire();
        wire["version"] = serde_json::json!("1");
        assert_eq!(parse_value(&wire), Err(WireError::Schema));
    }

    #[test]
    fn field_validation_refusals_name_the_wire_field() {
        let kimi_id = "session_81986afc-9d98-4e78-9d6b-70425ebf1615";
        let cases: &[(&str, serde_json::Value)] = &[
            ("harness", serde_json::json!("gemini")),
            ("eventKind", serde_json::json!("terminate")),
            ("origin", serde_json::json!("daemon")),
            ("eventId", serde_json::json!("evt-1")),
            // Cross-harness shape: a kimi-prefixed id under harness claude.
            ("nativeSessionId", serde_json::json!(kimi_id)),
            ("cwd", serde_json::json!("/".repeat(4097))),
            ("clientVersion", serde_json::json!("v".repeat(129))),
        ];
        for (name, value) in cases {
            let mut wire = base_wire();
            wire[*name] = value.clone();
            match parse_value(&wire) {
                Err(WireError::Field(got)) => assert_eq!(got, *name),
                other => panic!("{name}: expected Field refusal, got {other:?}"),
            }
        }

        let mut wire = base_wire();
        wire["observedMs"] = serde_json::json!(u64::MAX);
        match parse_value(&wire) {
            Err(WireError::Field(got)) => assert_eq!(got, "observedMs"),
            other => panic!("observedMs: expected Field refusal, got {other:?}"),
        }
    }

    #[test]
    fn tmux_bounds_are_enforced() {
        for (name, tmux) in [
            (
                "tmux.environment",
                serde_json::json!({ "environment": "e".repeat(257) }),
            ),
            ("tmux.environment", serde_json::json!({ "environment": "" })),
            (
                "tmux.environment",
                serde_json::json!({ "environment": "a\u{7}b" }),
            ),
            ("tmux.paneId", serde_json::json!({ "paneId": "7" })),
            ("tmux.paneId", serde_json::json!({ "paneId": "%" })),
            ("tmux.paneId", serde_json::json!({ "paneId": "%7x" })),
            (
                "tmux.paneId",
                serde_json::json!({ "paneId": format!("%{}", "9".repeat(16)) }),
            ),
        ] {
            let mut wire = base_wire();
            wire["tmux"] = tmux.clone();
            match parse_value(&wire) {
                Err(WireError::Field(got)) => assert_eq!(got, name, "case {tmux}"),
                other => panic!("{tmux}: expected Field refusal, got {other:?}"),
            }
        }
        // An unknown field inside the tmux object refuses too.
        let mut wire = base_wire();
        wire["tmux"] = serde_json::json!({ "paneId": "%7", "windowId": "@3" });
        match parse_value(&wire) {
            Err(WireError::Field(name)) => assert_eq!(name, "windowId"),
            other => panic!("expected unknown tmux field refusal, got {other:?}"),
        }
    }

    #[test]
    fn parsed_record_passes_the_store_validators() {
        // The wire contract must be at least as strict as the store: a
        // parse_wire success re-validates cleanly.
        let parsed = parse_value(&base_wire()).expect("parse");
        let obs = &parsed.observation;
        validate_event_id(&obs.event_id).expect("event id store-valid");
        validate_native_id(obs.harness, &obs.native_id).expect("native id store-valid");
        assert!(obs.metadata_json.as_deref().is_some_and(|m| m.len() < 1024));
    }
}
