//! Closed identity vocabulary for the context session registry.
//!
//! Harness, event-kind, and origin enums mirror DM-SESSION-OBSERVATION v1
//! (`docs/master-datamodel.md` §8.2.2); native-id shapes are pinned to the
//! SR0 real-client fixtures under `tests/fixtures/context/` and refuse
//! anything the installed client generations were not observed to emit.

use std::fmt;
use std::str::FromStr;

/// Hard ceiling on any externally supplied identifier. Nothing in the SR0
/// fixtures approaches this; longer input is hostile or corrupt.
pub const MAX_ID_LEN: usize = 128;

/// The closed harness enum. Identity rule 1 (plan §5.3): every observation
/// normalizes to exactly these five; unknown harnesses are refused, never
/// stored free-form.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Harness {
    Claude,
    Codex,
    Kimi,
    Opencode,
    Deepseek,
}

impl Harness {
    pub fn as_str(self) -> &'static str {
        match self {
            Harness::Claude => "claude",
            Harness::Codex => "codex",
            Harness::Kimi => "kimi",
            Harness::Opencode => "opencode",
            Harness::Deepseek => "deepseek",
        }
    }
}

impl FromStr for Harness {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "claude" => Ok(Harness::Claude),
            "codex" => Ok(Harness::Codex),
            "kimi" => Ok(Harness::Kimi),
            "opencode" => Ok(Harness::Opencode),
            "deepseek" => Ok(Harness::Deepseek),
            other => Err(format!("unknown harness: {other:?}")),
        }
    }
}

impl fmt::Display for Harness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Session lifecycle transitions accepted by DM-SESSION-OBSERVATION v1.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum EventKind {
    Startup,
    Resume,
    Fork,
    Compact,
    Clear,
    Update,
    End,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Startup => "startup",
            EventKind::Resume => "resume",
            EventKind::Fork => "fork",
            EventKind::Compact => "compact",
            EventKind::Clear => "clear",
            EventKind::Update => "update",
            EventKind::End => "end",
        }
    }
}

impl FromStr for EventKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "startup" => Ok(EventKind::Startup),
            "resume" => Ok(EventKind::Resume),
            "fork" => Ok(EventKind::Fork),
            "compact" => Ok(EventKind::Compact),
            "clear" => Ok(EventKind::Clear),
            "update" => Ok(EventKind::Update),
            "end" => Ok(EventKind::End),
            other => Err(format!("unknown event kind: {other:?}")),
        }
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which channel submitted an observation. Launcher, hook, and plugin share
/// one ingest path and are distinguished only by this field (plan §7.0).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ObservationOrigin {
    Launcher,
    Hook,
    Plugin,
}

impl ObservationOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            ObservationOrigin::Launcher => "launcher",
            ObservationOrigin::Hook => "hook",
            ObservationOrigin::Plugin => "plugin",
        }
    }
}

impl FromStr for ObservationOrigin {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "launcher" => Ok(ObservationOrigin::Launcher),
            "hook" => Ok(ObservationOrigin::Hook),
            "plugin" => Ok(ObservationOrigin::Plugin),
            other => Err(format!("unknown observation origin: {other:?}")),
        }
    }
}

impl fmt::Display for ObservationOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One normalized identity event (DM-SESSION-OBSERVATION v1). Content-bearing
/// provider fields are discarded before this record exists; `metadata_json`
/// is bounded tmux/process coordinates only, never provider payloads.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NativeObservation {
    pub event_id: String,
    pub harness: Harness,
    pub native_id: String,
    pub event_kind: EventKind,
    pub origin: ObservationOrigin,
    pub cwd: Option<String>,
    pub client_version: Option<String>,
    pub observed_ms: u64,
    pub metadata_json: Option<String>,
}

fn reject_len_and_control(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("empty id".to_string());
    }
    if id.len() > MAX_ID_LEN {
        return Err(format!("id longer than {MAX_ID_LEN} bytes"));
    }
    if id.chars().any(|c| c.is_control()) {
        return Err("id contains control characters".to_string());
    }
    Ok(())
}

/// True iff `s` is a 36-char lowercase hyphenated UUID (8-4-4-4-12), the
/// shape Claude and Codex emit in every SR0 `session_id`/`thread_id` fixture.
fn is_lower_uuid(s: &str) -> bool {
    if s.len() != 36 || !s.is_ascii() {
        return false;
    }
    s.bytes().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
    })
}

/// Validate a native session id against the pinned per-harness shape measured
/// from the SR0 fixtures (DeepSeek: the dsh pinned-CLI facts). Anything
/// unobserved is refused: shapes widen only with new pinned fixtures, never
/// by guessing.
///
/// DeepSeek shape (`tests/fixtures/rc/deepseek/pinned-cli-facts.json`
/// `session`): the headless bundle mints `session-<uuid>` — hyphen, not
/// Kimi's underscore — and every character sits inside the `encodeSegment`
/// literal alphabet `[A-Za-z0-9._-]`, so the raw id and its on-disk encoded
/// segment coincide byte-for-byte (uuid_id_is_verbatim). The other minted
/// shapes (`<agent-id>-session-<uuid>`, `session-<n>`, bare `<uuid>` for
/// subagents/ACP) and `~XXXX` escape sequences are deliberately NOT admitted
/// yet: none has a frozen observation fixture, and admitting bare UUIDs
/// would collapse the mutual rejection against the Claude/Codex shape.
pub fn validate_native_id(harness: Harness, id: &str) -> Result<(), String> {
    reject_len_and_control(id)?;
    let ok = match harness {
        Harness::Claude | Harness::Codex => is_lower_uuid(id),
        Harness::Kimi => id.strip_prefix("session_").is_some_and(is_lower_uuid),
        Harness::Opencode => id.strip_prefix("ses_").is_some_and(|rest| {
            rest.len() == 26 && rest.bytes().all(|b| b.is_ascii_alphanumeric())
        }),
        Harness::Deepseek => id.strip_prefix("session-").is_some_and(is_lower_uuid),
    };
    if ok {
        Ok(())
    } else {
        Err(format!("native id does not match the {harness} shape"))
    }
}

/// The lowercase Crockford base32 alphabet ULIDs are stored in (no i/l/o/u).
pub const ULID_ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// True iff `b` is a Crockford base32 digit in either case.
pub(crate) fn is_crockford(b: u8) -> bool {
    ULID_ALPHABET.contains(&b.to_ascii_lowercase())
}

/// Validate the 26-char Crockford-base32 ULID shape used for event ids.
/// Case-insensitive (Crockford is), and the leading char is capped at `7`
/// because a 26-char ULID carries only 128 bits (spec maximum
/// `7ZZZZZZZZZZZZZZZZZZZZZZZZZ`).
pub fn validate_event_id(id: &str) -> Result<(), String> {
    reject_len_and_control(id)?;
    if id.len() != 26 {
        return Err("event id must be exactly 26 chars".to_string());
    }
    if !id.bytes().all(is_crockford) {
        return Err("event id contains non-Crockford-base32 characters".to_string());
    }
    let first = id.as_bytes()[0].to_ascii_lowercase();
    if first > b'7' {
        return Err("event id exceeds the 128-bit ULID range".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(rel: &str) -> serde_json::Value {
        let path = format!(
            "{}/tests/fixtures/context/{rel}",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {path}: {e}"))
    }

    fn event_str<'v>(v: &'v serde_json::Value, pointer: &str) -> &'v str {
        v.pointer(pointer)
            .and_then(|s| s.as_str())
            .unwrap_or_else(|| panic!("missing {pointer}"))
    }

    #[test]
    fn enum_round_trips() {
        for h in [
            Harness::Claude,
            Harness::Codex,
            Harness::Kimi,
            Harness::Opencode,
            Harness::Deepseek,
        ] {
            assert_eq!(h.as_str().parse::<Harness>().unwrap(), h);
            assert_eq!(h.to_string(), h.as_str());
        }
        for k in [
            EventKind::Startup,
            EventKind::Resume,
            EventKind::Fork,
            EventKind::Compact,
            EventKind::Clear,
            EventKind::Update,
            EventKind::End,
        ] {
            assert_eq!(k.as_str().parse::<EventKind>().unwrap(), k);
            assert_eq!(k.to_string(), k.as_str());
        }
        for o in [
            ObservationOrigin::Launcher,
            ObservationOrigin::Hook,
            ObservationOrigin::Plugin,
        ] {
            assert_eq!(o.as_str().parse::<ObservationOrigin>().unwrap(), o);
            assert_eq!(o.to_string(), o.as_str());
        }
    }

    #[test]
    fn enum_from_str_rejects_non_lowercase_and_unknown() {
        assert!("Claude".parse::<Harness>().is_err());
        assert!("CODEX".parse::<Harness>().is_err());
        assert!("DeepSeek".parse::<Harness>().is_err());
        assert!("DEEPSEEK".parse::<Harness>().is_err());
        assert!("gemini".parse::<Harness>().is_err());
        assert!("".parse::<Harness>().is_err());
        assert!("Startup".parse::<EventKind>().is_err());
        assert!("terminate".parse::<EventKind>().is_err());
        assert!("Launcher".parse::<ObservationOrigin>().is_err());
        assert!("daemon".parse::<ObservationOrigin>().is_err());
    }

    #[test]
    fn claude_fixture_ids_validate() {
        for rel in [
            "claude/session-start.startup.json",
            "claude/session-start.resume.json",
            "claude/session-start.fork.json",
            "claude/session-start.clear.json",
            "claude/session-end.json",
        ] {
            let v = fixture(rel);
            let id = event_str(&v, "/event/session_id");
            validate_native_id(Harness::Claude, id).unwrap_or_else(|e| panic!("{rel}: {e}"));
        }
    }

    #[test]
    fn codex_fixture_ids_validate() {
        for (rel, ptr) in [
            ("codex/session-start.startup.json", "/event/session_id"),
            ("codex/session-start.resume.json", "/event/session_id"),
            ("codex/thread-started.exec.json", "/event/thread_id"),
        ] {
            let v = fixture(rel);
            let id = event_str(&v, ptr);
            validate_native_id(Harness::Codex, id).unwrap_or_else(|e| panic!("{rel}: {e}"));
        }
    }

    #[test]
    fn kimi_fixture_ids_validate() {
        for rel in [
            "kimi/session-start.startup.json",
            "kimi/session-start.resume.json",
            "kimi/session-end.json",
        ] {
            let v = fixture(rel);
            let id = event_str(&v, "/event/session_id");
            validate_native_id(Harness::Kimi, id).unwrap_or_else(|e| panic!("{rel}: {e}"));
        }
    }

    #[test]
    fn opencode_fixture_ids_validate() {
        for rel in [
            "opencode/session-created.plugin.json",
            "opencode/session-created.sse.json",
        ] {
            let v = fixture(rel);
            let id = event_str(&v, "/event/properties/info/id");
            validate_native_id(Harness::Opencode, id).unwrap_or_else(|e| panic!("{rel}: {e}"));
        }
    }

    #[test]
    fn fixture_ids_refuse_cross_harness_shapes() {
        let claude = fixture("claude/session-start.startup.json");
        let claude_id = event_str(&claude, "/event/session_id");
        let kimi = fixture("kimi/session-start.startup.json");
        let kimi_id = event_str(&kimi, "/event/session_id");
        let oc = fixture("opencode/session-created.plugin.json");
        let oc_id = event_str(&oc, "/event/properties/info/id");

        // The measured dsh headless mint: `session-<uuid>` (pinned-cli-facts
        // `session.minted_shapes.headless_bundle`), reusing the fixture uuid.
        let deepseek_id = format!("session-{claude_id}");

        // A bare UUID satisfies both claude and codex (shared shape) but
        // nothing else; prefixed ids satisfy only their own harness.
        assert!(validate_native_id(Harness::Codex, claude_id).is_ok());
        assert!(validate_native_id(Harness::Kimi, claude_id).is_err());
        assert!(validate_native_id(Harness::Opencode, claude_id).is_err());
        assert!(validate_native_id(Harness::Deepseek, claude_id).is_err());
        assert!(validate_native_id(Harness::Claude, kimi_id).is_err());
        assert!(validate_native_id(Harness::Opencode, kimi_id).is_err());
        assert!(validate_native_id(Harness::Deepseek, kimi_id).is_err());
        assert!(validate_native_id(Harness::Claude, oc_id).is_err());
        assert!(validate_native_id(Harness::Kimi, oc_id).is_err());
        assert!(validate_native_id(Harness::Deepseek, oc_id).is_err());
        // ... and the DeepSeek mint is rejected by all four others.
        assert!(validate_native_id(Harness::Deepseek, &deepseek_id).is_ok());
        assert!(validate_native_id(Harness::Claude, &deepseek_id).is_err());
        assert!(validate_native_id(Harness::Codex, &deepseek_id).is_err());
        assert!(validate_native_id(Harness::Kimi, &deepseek_id).is_err());
        assert!(validate_native_id(Harness::Opencode, &deepseek_id).is_err());
    }

    #[test]
    fn native_id_shape_rejections() {
        let claude = fixture("claude/session-start.startup.json");
        let good = event_str(&claude, "/event/session_id").to_string();

        // Uppercase hex refused: the fixtures are uniformly lowercase.
        assert!(validate_native_id(Harness::Claude, &good.to_uppercase()).is_err());
        // Truncated and extended forms refused.
        assert!(validate_native_id(Harness::Claude, &good[..35]).is_err());
        assert!(validate_native_id(Harness::Claude, &format!("{good}0")).is_err());
        // Wrong dash positions refused.
        let shifted = good.replace('-', "").to_string();
        assert!(validate_native_id(Harness::Claude, &shifted).is_err());
        // Non-hex letter refused.
        let bad = format!("z{}", &good[1..]);
        assert!(validate_native_id(Harness::Claude, &bad).is_err());
        // Empty, oversize, control chars refused for every harness.
        for h in [
            Harness::Claude,
            Harness::Codex,
            Harness::Kimi,
            Harness::Opencode,
            Harness::Deepseek,
        ] {
            assert!(validate_native_id(h, "").is_err());
            assert!(validate_native_id(h, &"a".repeat(MAX_ID_LEN + 1)).is_err());
            assert!(validate_native_id(h, "abc\u{7}def").is_err());
        }
        // Kimi requires the exact prefix, not any prefix.
        assert!(validate_native_id(Harness::Kimi, &format!("sess_{good}")).is_err());
        assert!(validate_native_id(Harness::Kimi, &format!("session_{good} ")).is_err());
        // DeepSeek requires the exact hyphenated prefix with a verbatim
        // lowercase uuid payload — Kimi's underscore spelling, uppercase hex,
        // a truncated uuid, and trailing bytes all refuse.
        assert!(validate_native_id(Harness::Deepseek, &format!("session-{good}")).is_ok());
        assert!(validate_native_id(Harness::Deepseek, &format!("session_{good}")).is_err());
        assert!(validate_native_id(
            Harness::Deepseek,
            &format!("session-{}", good.to_uppercase())
        )
        .is_err());
        assert!(
            validate_native_id(Harness::Deepseek, &format!("session-{}", &good[..35])).is_err()
        );
        assert!(validate_native_id(Harness::Deepseek, &format!("session-{good}0")).is_err());
        assert!(validate_native_id(Harness::Deepseek, &format!("session-{good} ")).is_err());
        // The ~XXXX escape alphabet is real encodeSegment output but has no
        // frozen observation fixture yet: refused until one exists.
        assert!(validate_native_id(Harness::Deepseek, "session-~002E").is_err());
        // Opencode payload must be exactly 26 alphanumeric chars.
        assert!(validate_native_id(Harness::Opencode, "ses_short").is_err());
        assert!(validate_native_id(Harness::Opencode, "ses_ffeaa737cffeEfu7I1zYvLhy2P9").is_err());
        assert!(validate_native_id(Harness::Opencode, "ses_ffeaa737cffeEfu7I1zYvLhy2-").is_err());
    }

    #[test]
    fn event_id_shape() {
        assert!(validate_event_id("00000000000000000000000000").is_ok());
        assert!(validate_event_id("7zzzzzzzzzzzzzzzzzzzzzzzzz").is_ok());
        assert!(validate_event_id("7ZZZZZZZZZZZZZZZZZZZZZZZZZ").is_ok());
        assert!(validate_event_id("01arz3ndektsv4rrffq69g5fav").is_ok());
        // Out of 128-bit range.
        assert!(validate_event_id("8zzzzzzzzzzzzzzzzzzzzzzzzz").is_err());
        // Wrong length.
        assert!(validate_event_id("01arz3ndektsv4rrffq69g5fa").is_err());
        assert!(validate_event_id("01arz3ndektsv4rrffq69g5fav0").is_err());
        // Excluded Crockford letters.
        for c in ["i", "l", "o", "u"] {
            assert!(validate_event_id(&format!("0{c}000000000000000000000000")).is_err());
        }
        assert!(validate_event_id("").is_err());
    }
}
