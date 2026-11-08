//! Typed launch plans, launcher identity acquisition, and fail-open exec for
//! the session launcher (plan
//! `docs/plans/workspace-session-registry-native-resume.md` §7.0 launcher
//! doctrine and §8; design `docs/design/context-restore-and-resume.md` §5.1
//! early native-only slice).
//!
//! Argv vectors are the SR0 MEASURED shapes
//! (`docs/plans/workspace-session-registry-sr0-fixtures-2026-08-14.md`):
//! Claude pre-assigns via `--session-id` and mirrors the alias with `-n`
//! (surfaces as `session_title`); Codex resumes with `codex resume <uuid>`
//! (full uuid, no prefix matching); Kimi and OpenCode resume with
//! `--session <id>`; Codex, Kimi, and OpenCode expose NO pre-assign surface
//! at the pinned generations, so their new sessions start identity-pending
//! until a hook/plugin observation confirms the native id.
//!
//! Identity acquisition is fail-open: the observation goes endpoint-first to
//! `POST /context/observe`, falls back to the durable inbox
//! ([`crate::context::inbox::deposit`]) when the daemon is away or busy, and
//! a saturated inbox surfaces a visible drop — nothing here ever blocks or
//! aborts the client launch (plan §7.2). The CLI process never writes the
//! context store.

use std::path::Path;

use crate::context::client::ClientSpec;
use crate::context::inbox::{deposit, InboxBounds};
use crate::context::observation::{TmuxHint, WIRE_SCHEMA, WIRE_VERSION};
use crate::context::types::{EventKind, Harness};

/// The daemon's observer route on the control API (`src/proxy.rs`
/// `context_observe_handler`) — the launcher's ONLY daemon contact.
pub const OBSERVE_ROUTE: &str = "/context/observe";

/// Reply contract of the observer endpoint, mirrored from the handler in
/// `src/proxy.rs` (`throttle.session-observation-reply` v1).
const REPLY_SCHEMA: &str = "throttle.session-observation-reply";
const REPLY_VERSION: u32 = 1;

/// Endpoint replies are label-sized; parity with the 64 KiB wire bound caps
/// what a broken daemon can make the launcher parse.
const MAX_REPLY_BYTES: usize = 64 * 1024;

/// Client startup must stay fast: the endpoint gets one bounded try and the
/// durable inbox absorbs everything slower (plan §7.2; the handler's own
/// reply budget is the same 500 ms).
pub const OBSERVE_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// Injected HTTP transport for [`submit_observation`]:
/// `(url, bearer, body) -> (status, reply_bytes)`. Production is
/// [`blocking_observe_http`]; tests inject endpoint outcomes.
pub type ObserveHttp<'a> = dyn Fn(&str, &str, &[u8]) -> Result<(u16, Vec<u8>), String> + 'a;

/// What one launch is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchKind {
    Start,
    Resume { native_id: String },
}

/// Typed "this harness has no CLI resume surface" refusal. DeepSeek is the
/// measured instance: dsh 0.1.0-rc.8 parses NO resume flag in-tree
/// (`tests/fixtures/rc/deepseek/pinned-cli-facts.json`
/// `session.resume = "none-cli"`; `--resume` appears only as a passthrough
/// example for out-of-tree profile apps). Rendering an invented argv instead
/// would exec a client that silently starts a FRESH session — the refusal is
/// the honest surface until a pinned generation measures a real one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeUnsupported {
    pub harness: Harness,
    /// The measured fact the refusal stands on (static, label-sized).
    pub reason: &'static str,
}

impl std::fmt::Display for ResumeUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} cannot resume natively: {}",
            self.harness, self.reason
        )
    }
}

impl std::error::Error for ResumeUnsupported {}

/// One typed client launch: the exact argv (`argv[0]` is the executable) and
/// the native id the launcher pre-assigned, when the harness has a pre-assign
/// surface (Claude only, measured). `execve` runs this vector directly — no
/// shell ever interprets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    pub argv: Vec<String>,
    /// `Some` only for a Start plan whose harness accepts pre-assignment;
    /// resume plans carry their id in [`LaunchKind::Resume`] instead.
    pub preassigned_native_id: Option<String>,
    pub kind: LaunchKind,
}

/// Outcome of one identity-acquisition submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// The daemon committed the observation and minted (or re-served) the
    /// session identity.
    Committed {
        session_ulid: String,
        alias: String,
        minted: bool,
    },
    /// The endpoint was absent/busy/broken; the observation is durably queued
    /// in the inbox and the daemon will commit it on a later drain tick. The
    /// session stays visibly identity-pending meanwhile.
    Deposited,
    /// Neither path accepted the observation (typically inbox saturation).
    /// Visible, never blocking: the launch proceeds and the gap is the
    /// daemon's durable gap counter's to account.
    Dropped { reason: String },
}

/// Mint one lowercase hyphenated UUIDv4 from injected randomness (clock/rng
/// rule: the CLI edge feeds `getrandom`). The result satisfies the pinned
/// Claude/Codex native-id shape (`types::validate_native_id`).
pub fn mint_uuid_v4(rng: &mut dyn FnMut(&mut [u8])) -> String {
    use std::fmt::Write;
    let mut bytes = [0u8; 16];
    rng(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut out = String::with_capacity(36);
    for (i, b) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Render the argv for a NEW session. Claude pre-assigns the caller-minted
/// lowercase UUIDv4 via `--session-id` and mirrors the alias via `-n`
/// (measured: surfaces as `session_title`); Codex, Kimi, and OpenCode have no
/// pre-assign surface at the pinned generations (OpenCode's REST server is
/// not running at launch time), so they launch bare and stay identity-pending
/// until their Wave-6 hook/plugin confirms the native id.
pub fn render_start(
    spec: &ClientSpec,
    alias_hint: Option<&str>,
    minted_uuid: Option<&str>,
) -> LaunchPlan {
    render_start_ext(spec, alias_hint, minted_uuid, &[])
}

/// [`render_start`] with additional harness arguments inserted at ROOT
/// position — immediately after `argv[0]`, before any subcommand.
///
/// Root position is MEASURED, not assumed: against the real pinned Codex CLI
/// (0.147.0), `codex --profile <name> resume --help` parses and prints the
/// `resume` help, and the CLI's own applicability error enumerates `codex`
/// and `codex resume` among the commands `--profile` applies to. The
/// measurement, the exact error text, and the runs that produced them are
/// recorded in `tests/fixtures/rc/codex/pinned-cli-facts.json`.
///
/// The zero-argument spellings above are one-line wrappers over this, so no
/// existing call site or inline test changes shape: a launcher that has no
/// extra arguments renders exactly the argv it always rendered.
pub fn render_start_ext(
    spec: &ClientSpec,
    alias_hint: Option<&str>,
    minted_uuid: Option<&str>,
    harness_args: &[String],
) -> LaunchPlan {
    let bin = spec.bin.to_string_lossy().into_owned();
    let root = |argv: &mut Vec<String>| argv.extend(harness_args.iter().cloned());
    match spec.harness {
        Harness::Claude => {
            let preassigned = minted_uuid.map(str::to_string);
            let mut argv = vec![bin];
            root(&mut argv);
            if let Some(id) = &preassigned {
                argv.push("--session-id".to_string());
                argv.push(id.clone());
            }
            if let Some(alias) = alias_hint {
                argv.push("-n".to_string());
                argv.push(alias.to_string());
            }
            LaunchPlan {
                argv,
                preassigned_native_id: preassigned,
                kind: LaunchKind::Start,
            }
        }
        Harness::Codex | Harness::Kimi | Harness::Opencode => {
            let mut argv = vec![bin];
            root(&mut argv);
            LaunchPlan {
                argv,
                preassigned_native_id: None,
                kind: LaunchKind::Start,
            }
        }
        Harness::Deepseek => {
            // MEASURED (pinned-cli-facts `launcher`/`headless`): dsh refuses
            // to boot without `--profile <name>`, and the one-shot in-tree
            // profile is `headless` (`dsh --profile headless <task...>`).
            // Session pre-assign exists only at the store/RPC layer — there
            // is no CLI flag — so the id stays unassigned and the session is
            // identity-pending until a hook observation confirms it. Harness
            // args go AFTER the profile pair, not at root: dsh treats the
            // first unrecognized token as the start of the inner (task)
            // arguments, so a leading task word at root position would
            // swallow `--profile` and exit 1.
            let mut argv = vec![bin, "--profile".to_string(), "headless".to_string()];
            argv.extend(harness_args.iter().cloned());
            LaunchPlan {
                argv,
                preassigned_native_id: None,
                kind: LaunchKind::Start,
            }
        }
    }
}

/// Render the argv for a native same-harness resume against the exact
/// recorded native id (design §5.1: the early slice does nothing else).
/// Measured shapes: `claude --resume <id>`, `codex resume <uuid>` (full uuid,
/// no prefix matching), `kimi --session <id>`, `opencode --session <id>`.
/// DeepSeek returns the typed [`ResumeUnsupported`] refusal — dsh
/// 0.1.0-rc.8 has no CLI resume surface, and a fake argv would silently
/// start a fresh session instead.
pub fn render_resume(spec: &ClientSpec, native_id: &str) -> Result<LaunchPlan, ResumeUnsupported> {
    render_resume_ext(spec, native_id, &[])
}

/// [`render_resume`] with additional harness arguments at ROOT position. See
/// [`render_start_ext`] for why root position, and for the measurement.
pub fn render_resume_ext(
    spec: &ClientSpec,
    native_id: &str,
    harness_args: &[String],
) -> Result<LaunchPlan, ResumeUnsupported> {
    let bin = spec.bin.to_string_lossy().into_owned();
    let mut argv = vec![bin];
    argv.extend(harness_args.iter().cloned());
    match spec.harness {
        Harness::Claude => {
            argv.push("--resume".to_string());
            argv.push(native_id.to_string());
        }
        Harness::Codex => {
            argv.push("resume".to_string());
            argv.push(native_id.to_string());
        }
        Harness::Kimi | Harness::Opencode => {
            argv.push("--session".to_string());
            argv.push(native_id.to_string());
        }
        Harness::Deepseek => {
            return Err(ResumeUnsupported {
                harness: Harness::Deepseek,
                reason: "dsh 0.1.0-rc.8 parses no CLI resume flag \
                         (pinned-cli-facts session.resume = \"none-cli\"; the only resume \
                         surfaces are cordis config and the web/SDK RPC)",
            });
        }
    }
    Ok(LaunchPlan {
        argv,
        preassigned_native_id: None,
        kind: LaunchKind::Resume {
            native_id: native_id.to_string(),
        },
    })
}

/// Build one DM-SESSION-OBSERVATION v1 wire record with `origin: launcher`
/// (plan §7.0: launcher, hook, and plugin share one ingest path and differ
/// only in this field). The output round-trips through the real
/// [`crate::context::observation::parse_wire`]; absent optionals are omitted,
/// not serialized as null.
#[allow(clippy::too_many_arguments)]
pub fn build_observation(
    harness: Harness,
    native_id: &str,
    kind: EventKind,
    cwd: Option<&str>,
    client_version: Option<&str>,
    tmux: Option<&TmuxHint>,
    event_ulid: &str,
    observed_ms: u64,
) -> Vec<u8> {
    let mut wire = serde_json::Map::new();
    wire.insert("schema".to_string(), serde_json::json!(WIRE_SCHEMA));
    wire.insert("version".to_string(), serde_json::json!(WIRE_VERSION));
    wire.insert("eventId".to_string(), serde_json::json!(event_ulid));
    wire.insert("harness".to_string(), serde_json::json!(harness.as_str()));
    wire.insert("nativeSessionId".to_string(), serde_json::json!(native_id));
    wire.insert("eventKind".to_string(), serde_json::json!(kind.as_str()));
    wire.insert("origin".to_string(), serde_json::json!("launcher"));
    if let Some(cwd) = cwd {
        wire.insert("cwd".to_string(), serde_json::json!(cwd));
    }
    if let Some(version) = client_version {
        wire.insert("clientVersion".to_string(), serde_json::json!(version));
    }
    if let Some(hint) = tmux {
        let mut tmux_obj = serde_json::Map::new();
        if let Some(env) = &hint.environment {
            tmux_obj.insert("environment".to_string(), serde_json::json!(env));
        }
        if let Some(pane) = &hint.pane_id {
            tmux_obj.insert("paneId".to_string(), serde_json::json!(pane));
        }
        wire.insert("tmux".to_string(), serde_json::Value::Object(tmux_obj));
    }
    wire.insert("observedMs".to_string(), serde_json::json!(observed_ms));
    serde_json::Value::Object(wire).to_string().into_bytes()
}

/// Submit one observation, endpoint-first with the durable-inbox fallback
/// (plan §7.2 fast path / outage path). The HTTP transport is injected as
/// `(url, bearer, body) -> (status, reply_bytes)`; production passes
/// [`blocking_observe_http`]. Any transport error, non-200 status, or
/// malformed reply falls back to [`deposit`] — including a 400 wire refusal,
/// whose record the daemon's drain then classifies as a durable, counted
/// gap instead of a silent loss. This function never blocks the launch and
/// never writes the context store.
pub fn submit_observation(
    control_url: Option<&str>,
    bearer: Option<&str>,
    inbox_dir: &Path,
    bounds: &InboxBounds,
    event_id: &str,
    wire: &[u8],
    http: &ObserveHttp<'_>,
) -> SubmitOutcome {
    if let Some(base) = control_url {
        let url = format!("{}{OBSERVE_ROUTE}", base.trim_end_matches('/'));
        if let Ok((200, body)) = http(&url, bearer.unwrap_or(""), wire) {
            if let Some((session_ulid, alias, minted)) = parse_reply(&body) {
                return SubmitOutcome::Committed {
                    session_ulid,
                    alias,
                    minted,
                };
            }
        }
    }
    match deposit(inbox_dir, bounds, event_id, wire) {
        Ok(()) => SubmitOutcome::Deposited,
        Err(e) => SubmitOutcome::Dropped {
            reason: e.to_string(),
        },
    }
}

/// Production HTTP transport for [`submit_observation`]: one bounded
/// synchronous POST with the [`OBSERVE_HTTP_TIMEOUT`] total budget. Sync CLI
/// context only — `reqwest::blocking` refuses to run inside an async
/// runtime. An empty bearer sends no Authorization header.
pub fn blocking_observe_http(
    url: &str,
    bearer: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(OBSERVE_HTTP_TIMEOUT)
        .build()
        .map_err(|e| format!("observe http client build failed: {e}"))?;
    let mut request = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_vec());
    if !bearer.is_empty() {
        request = request.bearer_auth(bearer);
    }
    let response = request
        .send()
        .map_err(|e| format!("observe request failed: {e}"))?;
    let status = response.status().as_u16();
    let bytes = response
        .bytes()
        .map_err(|e| format!("observe reply read failed: {e}"))?;
    Ok((status, bytes.to_vec()))
}

/// Lenient-forward reply parse: schema and version must match exactly, extra
/// fields from a newer daemon are tolerated, and the identity fields are
/// shape-checked so a broken daemon cannot push junk into launcher output.
/// `None` means "treat as endpoint failure" and the caller deposits.
fn parse_reply(body: &[u8]) -> Option<(String, String, bool)> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ReplyWire {
        schema: String,
        version: u32,
        session_ulid: String,
        alias: String,
        minted: bool,
    }
    if body.len() > MAX_REPLY_BYTES {
        return None;
    }
    let reply: ReplyWire = serde_json::from_slice(body).ok()?;
    if reply.schema != REPLY_SCHEMA || reply.version != REPLY_VERSION {
        return None;
    }
    // Session ulids share the 26-char Crockford ULID shape event ids pin.
    crate::context::types::validate_event_id(&reply.session_ulid).ok()?;
    if reply.alias.is_empty()
        || reply.alias.len() > crate::context::types::MAX_ID_LEN
        || reply.alias.chars().any(char::is_control)
    {
        return None;
    }
    Some((reply.session_ulid, reply.alias, reply.minted))
}

/// Replace this process with the client (fail-open exec: identity
/// registration already happened or already degraded visibly; nothing may
/// block the launch now). The child inherits the full environment — the
/// client needs `TMUX`, `TMUX_PANE`, and its own attachment variables —
/// minus only the reserved-provider custody scrub every ordinary child
/// undergoes (RC11, `throttle_base::ordinary_child_command`). Returns only
/// on failure.
#[cfg(unix)]
pub fn exec_plan(plan: &LaunchPlan) -> std::io::Error {
    let Some((bin, args)) = plan.argv.split_first() else {
        return std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "launch plan has an empty argv",
        );
    };
    let err = throttle_base::ordinary_child_command(bin).args(args).exec();
    // A failed `exec` leaves the process with SIGPIPE reset to SIG_DFL
    // (libstd restores child signal defaults before `execvp` and cannot undo
    // that when the call fails). Rust programs rely on the SIG_IGN default to
    // see broken pipes as EPIPE errors instead of being killed, so restore it
    // before returning — otherwise any later pipe write in this process
    // (including an unrelated test in the same harness binary) dies on
    // signal 13.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    err
}

/// Non-unix builds cannot `execve`; the launcher surface reports Unsupported
/// instead of pretending to launch.
#[cfg(not(unix))]
pub fn exec_plan(plan: &LaunchPlan) -> std::io::Error {
    let _ = plan;
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "native client exec requires unix",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::observation::parse_wire;
    use crate::context::types::{validate_native_id, ObservationOrigin};
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const EVT: &str = "01arz3ndektsv4rrffq69g5fav";
    const EVT_2: &str = "01arz3ndektsv4rrffq69g5fb0";
    const EVT_3: &str = "01arz3ndektsv4rrffq69g5fb1";
    const EVT_4: &str = "01arz3ndektsv4rrffq69g5fb2";
    const SESSION_ULID: &str = "01arz3ndektsv4rrffq69g5fc0";
    const CLAUDE_ID: &str = "208e8ce9-0ba5-4064-b52a-1eafd3c316c6";
    const CODEX_ID: &str = "5b906905-a34b-42d5-b2f6-56b0a3eb7b53";
    const KIMI_ID: &str = "session_81986afc-9d98-4e78-9d6b-70425ebf1615";
    const OC_ID: &str = "ses_ffeaa737cffeefu7i1zyvlhy2p";

    fn spec(harness: Harness, bin: &str) -> ClientSpec {
        ClientSpec {
            harness,
            bin: PathBuf::from(bin),
            version: None,
        }
    }

    fn test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir()
            .join(format!(
                "throttle_context_launch_{tag}_{}_{}",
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

    fn counter_rng(seed: u8) -> impl FnMut(&mut [u8]) {
        let mut state = seed;
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                state = state.wrapping_mul(167).wrapping_add(13);
                *b = state;
            }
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

    #[test]
    fn start_argv_is_the_exact_measured_vector_per_harness() {
        let plan = render_start(
            &spec(Harness::Claude, "claude"),
            Some("brave-lake-otter"),
            Some(CLAUDE_ID),
        );
        assert_eq!(
            plan.argv,
            vec![
                "claude",
                "--session-id",
                CLAUDE_ID,
                "-n",
                "brave-lake-otter"
            ]
        );
        assert_eq!(plan.preassigned_native_id.as_deref(), Some(CLAUDE_ID));
        assert_eq!(plan.kind, LaunchKind::Start);

        // No minted id and no alias: bare launch, identity-pending.
        let plan = render_start(&spec(Harness::Claude, "claude"), None, None);
        assert_eq!(plan.argv, vec!["claude"]);
        assert!(plan.preassigned_native_id.is_none());

        // Alias without a minted id mirrors the name only.
        let plan = render_start(&spec(Harness::Claude, "claude"), Some("otter"), None);
        assert_eq!(plan.argv, vec!["claude", "-n", "otter"]);
        assert!(plan.preassigned_native_id.is_none());

        // Measured: no pre-assign surface — hint and uuid must NOT leak into
        // argv for the other three harnesses.
        for (harness, bin) in [
            (Harness::Codex, "codex"),
            (Harness::Kimi, "/home/u/.kimi-code/bin/kimi"),
            (Harness::Opencode, "opencode"),
        ] {
            let plan = render_start(&spec(harness, bin), Some("otter"), Some(CLAUDE_ID));
            assert_eq!(plan.argv, vec![bin.to_string()], "{harness}");
            assert!(plan.preassigned_native_id.is_none(), "{harness}");
            assert_eq!(plan.kind, LaunchKind::Start, "{harness}");
        }

        // dsh (measured, pinned-cli-facts): `--profile <name>` is required
        // and headless is the in-tree one-shot profile; pre-assign exists
        // only at the store/RPC layer, so hint and uuid must not leak here
        // either, and the plan carries no pre-assigned id.
        let plan = render_start(
            &spec(Harness::Deepseek, "dsh"),
            Some("otter"),
            Some(CLAUDE_ID),
        );
        assert_eq!(plan.argv, vec!["dsh", "--profile", "headless"]);
        assert!(plan.preassigned_native_id.is_none());
        assert_eq!(plan.kind, LaunchKind::Start);

        // Harness args land AFTER the profile pair: dsh starts its inner
        // (task) arguments at the first unrecognized token, so a root-first
        // task word would swallow `--profile` (measured launcher.passthrough
        // / no_profile_error).
        let plan = render_start_ext(
            &spec(Harness::Deepseek, "dsh"),
            None,
            None,
            &["run the tests".to_string()],
        );
        assert_eq!(
            plan.argv,
            vec!["dsh", "--profile", "headless", "run the tests"]
        );
    }

    #[test]
    fn resume_argv_is_the_exact_measured_vector_per_harness() {
        let cases: [(Harness, &str, &str, Vec<&str>); 4] = [
            (
                Harness::Claude,
                "claude",
                CLAUDE_ID,
                vec!["claude", "--resume", CLAUDE_ID],
            ),
            (
                Harness::Codex,
                "codex",
                CODEX_ID,
                vec!["codex", "resume", CODEX_ID],
            ),
            (
                Harness::Kimi,
                "/home/u/.kimi-code/bin/kimi",
                KIMI_ID,
                vec!["/home/u/.kimi-code/bin/kimi", "--session", KIMI_ID],
            ),
            (
                Harness::Opencode,
                "opencode",
                OC_ID,
                vec!["opencode", "--session", OC_ID],
            ),
        ];
        for (harness, bin, native_id, want) in cases {
            let plan = render_resume(&spec(harness, bin), native_id)
                .unwrap_or_else(|e| panic!("{harness}: {e}"));
            assert_eq!(plan.argv, want, "{harness}");
            assert!(plan.preassigned_native_id.is_none(), "{harness}");
            assert_eq!(
                plan.kind,
                LaunchKind::Resume {
                    native_id: native_id.to_string()
                },
                "{harness}"
            );
        }
    }

    /// MEASURED (pinned-cli-facts `session.resume = "none-cli"`): dsh
    /// 0.1.0-rc.8 has no CLI resume flag, so resume is a TYPED refusal —
    /// never an invented argv that would silently start a fresh session.
    #[test]
    fn deepseek_resume_is_a_typed_refusal_never_a_fake_argv() {
        let spec = spec(Harness::Deepseek, "dsh");
        let err = render_resume(&spec, "session-0d6c5e2a-1111-4222-8333-444455556666")
            .expect_err("dsh resume must refuse");
        assert_eq!(err.harness, Harness::Deepseek);
        assert!(err.reason.contains("none-cli"), "{}", err.reason);
        assert!(err.to_string().contains("cannot resume natively"));
        // The ext form refuses identically, args or not.
        let err2 = render_resume_ext(
            &spec,
            "session-0d6c5e2a-1111-4222-8333-444455556666",
            &["--patch".to_string(), "x.yml".to_string()],
        )
        .expect_err("dsh resume must refuse with args too");
        assert_eq!(err, err2);
    }

    #[test]
    fn minted_uuid_is_a_valid_lowercase_v4_in_the_pinned_claude_shape() {
        let mut rng = counter_rng(42);
        for _ in 0..64 {
            let id = mint_uuid_v4(&mut rng);
            validate_native_id(Harness::Claude, &id).expect("minted uuid must satisfy the shape");
            let bytes = id.as_bytes();
            assert_eq!(bytes[14], b'4', "version nibble: {id}");
            assert!(
                matches!(bytes[19], b'8' | b'9' | b'a' | b'b'),
                "variant nibble: {id}"
            );
        }
        // Deterministic under an injected rng, divergent across seeds.
        let mut a = counter_rng(7);
        let mut b = counter_rng(7);
        assert_eq!(mint_uuid_v4(&mut a), mint_uuid_v4(&mut b));
        let mut c = counter_rng(8);
        assert_ne!(mint_uuid_v4(&mut a), mint_uuid_v4(&mut c));
    }

    #[test]
    fn build_observation_round_trips_through_the_real_parse_wire() {
        let hint = TmuxHint {
            environment: Some("/tmp/tmux-1000/default,12345,0".to_string()),
            pane_id: Some("%7".to_string()),
        };
        for (harness, native_id, version) in [
            (Harness::Claude, CLAUDE_ID, "2.1.232"),
            (Harness::Codex, CODEX_ID, "0.147.0"),
            (Harness::Kimi, KIMI_ID, "0.36.0"),
            (Harness::Opencode, OC_ID, "1.2.27"),
        ] {
            let wire = build_observation(
                harness,
                native_id,
                EventKind::Startup,
                Some("/tmp/project"),
                Some(version),
                Some(&hint),
                EVT,
                1_755_200_000_000,
            );
            let parsed = parse_wire(&wire).unwrap_or_else(|e| panic!("{harness}: {e}"));
            let obs = &parsed.observation;
            assert_eq!(obs.harness, harness);
            assert_eq!(obs.native_id, native_id);
            assert_eq!(obs.event_kind, EventKind::Startup);
            assert_eq!(obs.origin, ObservationOrigin::Launcher);
            assert_eq!(obs.event_id, EVT);
            assert_eq!(obs.cwd.as_deref(), Some("/tmp/project"));
            assert_eq!(obs.client_version.as_deref(), Some(version));
            assert_eq!(obs.observed_ms, 1_755_200_000_000);
            assert_eq!(parsed.tmux.as_ref(), Some(&hint));
        }
    }

    #[test]
    fn build_observation_omits_absent_optionals_and_carries_every_kind() {
        for kind in [EventKind::Startup, EventKind::Resume, EventKind::End] {
            let wire = build_observation(Harness::Codex, CODEX_ID, kind, None, None, None, EVT, 5);
            let value: serde_json::Value = serde_json::from_slice(&wire).expect("wire json");
            for absent in ["cwd", "clientVersion", "tmux"] {
                assert!(value.get(absent).is_none(), "{absent} must be omitted");
            }
            let parsed = parse_wire(&wire).expect("parse");
            assert!(parsed.observation.cwd.is_none());
            assert!(parsed.observation.client_version.is_none());
            assert!(parsed.tmux.is_none());
            assert_eq!(parsed.observation.event_kind, kind);
        }
    }

    #[test]
    fn submit_commits_via_the_endpoint_and_leaves_the_inbox_untouched() {
        let dir = test_dir("commit");
        let bounds = InboxBounds::default();
        let wire = build_observation(
            Harness::Claude,
            CLAUDE_ID,
            EventKind::Startup,
            None,
            None,
            None,
            EVT,
            1,
        );
        let seen: RefCell<Vec<(String, String, Vec<u8>)>> = RefCell::new(Vec::new());
        let http = |url: &str, bearer: &str, body: &[u8]| {
            seen.borrow_mut()
                .push((url.to_string(), bearer.to_string(), body.to_vec()));
            Ok((200u16, ok_reply()))
        };
        let outcome = submit_observation(
            Some("http://127.0.0.1:19081/"),
            Some("token-1"),
            &dir,
            &bounds,
            EVT,
            &wire,
            &http,
        );
        assert_eq!(
            outcome,
            SubmitOutcome::Committed {
                session_ulid: SESSION_ULID.to_string(),
                alias: "brave-lake-otter".to_string(),
                minted: true
            }
        );
        let calls = seen.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "http://127.0.0.1:19081/context/observe");
        assert_eq!(calls[0].1, "token-1");
        assert_eq!(
            calls[0].2, wire,
            "the endpoint gets the wire bytes verbatim"
        );
        assert!(
            !dir.exists(),
            "a committed observation never touches the inbox"
        );
        cleanup(&dir);
    }

    #[test]
    fn submit_deposits_on_transport_error_bad_status_or_malformed_reply() {
        let dir = test_dir("fallback");
        let bounds = InboxBounds::default();
        let wire = build_observation(
            Harness::Codex,
            CODEX_ID,
            EventKind::Startup,
            None,
            None,
            None,
            EVT,
            1,
        );

        let down = |_: &str, _: &str, _: &[u8]| Err("connection refused".to_string());
        assert_eq!(
            submit_observation(Some("http://x"), None, &dir, &bounds, EVT, &wire, &down),
            SubmitOutcome::Deposited
        );
        let busy = |_: &str, _: &str, _: &[u8]| Ok((503u16, b"{}".to_vec()));
        assert_eq!(
            submit_observation(Some("http://x"), None, &dir, &bounds, EVT_2, &wire, &busy),
            SubmitOutcome::Deposited
        );
        let garbled = |_: &str, _: &str, _: &[u8]| Ok((200u16, b"not json".to_vec()));
        assert_eq!(
            submit_observation(
                Some("http://x"),
                None,
                &dir,
                &bounds,
                EVT_3,
                &wire,
                &garbled
            ),
            SubmitOutcome::Deposited
        );
        // A 200 whose reply declares the wrong schema is a broken daemon, not
        // a commit.
        let wrong_schema = |_: &str, _: &str, _: &[u8]| {
            Ok((
                200u16,
                serde_json::json!({
                    "schema": "throttle.other",
                    "version": 1,
                    "sessionUlid": SESSION_ULID,
                    "alias": "a",
                    "minted": true
                })
                .to_string()
                .into_bytes(),
            ))
        };
        assert_eq!(
            submit_observation(
                Some("http://x"),
                None,
                &dir,
                &bounds,
                EVT_4,
                &wire,
                &wrong_schema
            ),
            SubmitOutcome::Deposited
        );

        // Each fallback durably queued the exact wire bytes under its event id.
        for evt in [EVT, EVT_2, EVT_3, EVT_4] {
            let queued = std::fs::read(dir.join(format!("{evt}.json")))
                .unwrap_or_else(|e| panic!("{evt}: {e}"));
            assert_eq!(queued, wire, "{evt}");
        }
        cleanup(&dir);
    }

    #[test]
    fn submit_without_an_endpoint_deposits_and_saturation_drops_visibly() {
        let dir = test_dir("saturate");
        let bounds = InboxBounds {
            max_items: 1,
            ..InboxBounds::default()
        };
        let wire = build_observation(
            Harness::Kimi,
            KIMI_ID,
            EventKind::Startup,
            None,
            None,
            None,
            EVT,
            1,
        );
        let no_http =
            |_: &str, _: &str, _: &[u8]| panic!("http must not be called without a control url");
        assert_eq!(
            submit_observation(None, None, &dir, &bounds, EVT, &wire, &no_http),
            SubmitOutcome::Deposited
        );
        match submit_observation(None, None, &dir, &bounds, EVT_2, &wire, &no_http) {
            SubmitOutcome::Dropped { reason } => {
                assert!(reason.contains("capacity"), "reason: {reason}")
            }
            other => panic!("expected a visible drop at saturation, got {other:?}"),
        }
        // The first record is still durably queued; the drop lost only the
        // saturated newcomer.
        assert!(dir.join(format!("{EVT}.json")).exists());
        cleanup(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn exec_plan_refuses_empty_argv_and_reports_spawn_failure() {
        let err = exec_plan(&LaunchPlan {
            argv: vec![],
            preassigned_native_id: None,
            kind: LaunchKind::Start,
        });
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        // exec on a missing binary returns instead of replacing the process.
        let err = exec_plan(&LaunchPlan {
            argv: vec!["/nonexistent/throttle-launcher-test-bin".to_string()],
            preassigned_native_id: None,
            kind: LaunchKind::Start,
        });
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);

        // The failed exec must leave SIGPIPE ignored: libstd resets child
        // signal defaults before `execvp`, and without the restore in
        // exec_plan the whole process — including an unrelated pipe-writing
        // test later in this same harness binary — dies on signal 13. This
        // killed the CI unit tier once (PR #127 first run); keep the probe.
        unsafe {
            let mut current: libc::sigaction = std::mem::zeroed();
            assert_eq!(
                libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut current),
                0
            );
            assert_eq!(
                current.sa_sigaction,
                libc::SIG_IGN,
                "SIGPIPE must be ignored after a failed exec"
            );
        }
    }
}
