//! Import/export against the on-disk credential files of the real Claude Code
//! and Codex CLIs (`~/.claude/.credentials.json`, `~/.codex/auth.json`), the
//! read-only Muse Code CLI key store (`~/.config/muse/auth.json`), plus the
//! macOS keychain read. The JSON schemas here are an interop contract with
//! those CLIs and must not drift.

use std::ffi::OsString;
use std::io::Read;
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
use std::process::{Child, ChildStdout, Stdio};
#[cfg(any(target_os = "macos", all(test, unix)))]
use std::time::{Duration, Instant};
#[cfg(any(target_os = "macos", all(test, unix)))]
use throttle_base::OrdinaryChildCommand;

use serde::Deserialize;

use super::{checked_credential_expiry_ms, now_ms, OAuthCredential};
use crate::oauth::pkce::{jwt_exp_ms_at, parse_chatgpt_claims};

/// Provider CLI credentials are small JSON documents. This bound owns both
/// named-file and keychain imports so neither local authority can allocate an
/// attacker-sized credential in startup or a refresh actor.
const MAX_PROVIDER_CREDENTIAL_BYTES: usize = 1024 * 1024;
const MAX_PROVIDER_CREDENTIAL_BYTES_U64: u64 = 1024 * 1024;

#[cfg(any(target_os = "linux", target_os = "android"))]
const PROVIDER_O_NOFOLLOW: i32 = 0x0002_0000;
#[cfg(any(target_os = "linux", target_os = "android"))]
const PROVIDER_O_NONBLOCK: i32 = 0x0000_0800;

#[cfg(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const PROVIDER_O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const PROVIDER_O_NONBLOCK: i32 = 0x0004;

fn credential_path(home: Option<PathBuf>, directory: &str, file: &str) -> Option<PathBuf> {
    let home = home?;
    if !home.is_absolute() {
        return None;
    }
    Some(home.join(directory).join(file))
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
fn open_provider_credential(path: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(PROVIDER_O_NOFOLLOW | PROVIDER_O_NONBLOCK);
    options.open(path).ok()
}

/// Unknown Unix targets fail closed until their no-follow/nonblocking flag
/// values are explicitly owned. Guessing a platform flag would be worse than
/// declining an optional provider-CLI import.
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))
))]
fn open_provider_credential(_path: &Path) -> Option<std::fs::File> {
    None
}

#[cfg(windows)]
fn open_provider_credential(path: &Path) -> Option<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;

    // FILE_FLAG_OPEN_REPARSE_POINT opens the named object rather than following
    // a symlink/reparse target; the descriptor metadata check below then refuses
    // the reparse point because it is not a regular file.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    options.open(path).ok()
}

#[cfg(not(any(unix, windows)))]
fn open_provider_credential(_path: &Path) -> Option<std::fs::File> {
    None
}

#[cfg(unix)]
fn same_file_identity(before: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    before.dev() == opened.dev() && before.ino() == opened.ino()
}

#[cfg(not(unix))]
fn same_file_identity(_before: &std::fs::Metadata, _opened: &std::fs::Metadata) -> bool {
    true
}

fn bounded_read_limit(maximum_bytes: usize) -> Option<usize> {
    maximum_bytes.checked_add(1)
}

fn read_bounded_utf8(reader: &mut impl Read, maximum_bytes: usize) -> Option<String> {
    let read_limit = bounded_read_limit(maximum_bytes)?;
    let read_limit = u64::try_from(read_limit).ok()?;
    let mut bytes = Vec::with_capacity(maximum_bytes.min(16 * 1024));
    reader.take(read_limit).read_to_end(&mut bytes).ok()?;
    if bytes.len() > maximum_bytes {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Read a nonblocking subprocess pipe without relying on every writer to die.
/// An escaped descendant may retain a duplicate descriptor outside the owned
/// process group, so `WouldBlock` is retried only until the same command
/// deadline used by the process supervisor.
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
fn read_bounded_utf8_until_deadline(
    reader: &mut impl Read,
    maximum_bytes: usize,
    deadline: Instant,
) -> Option<String> {
    let read_limit = bounded_read_limit(maximum_bytes)?;
    let mut bytes = Vec::with_capacity(maximum_bytes.min(16 * 1024));
    let mut chunk = [0_u8; 8 * 1024];

    loop {
        if Instant::now() >= deadline {
            return None;
        }
        let remaining_capacity = read_limit.saturating_sub(bytes.len());
        if remaining_capacity == 0 {
            break;
        }
        let chunk_len = remaining_capacity.min(chunk.len());
        match reader.read(&mut chunk[..chunk_len]) {
            Ok(0) => break,
            Ok(read) => {
                bytes.extend_from_slice(&chunk[..read]);
                if bytes.len() > maximum_bytes {
                    return None;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(_) => return None,
        }
    }

    String::from_utf8(bytes).ok()
}

#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
fn set_command_stdout_nonblocking(stdout: &ChildStdout) -> bool {
    const POSIX_F_GETFL: i32 = 3;
    const POSIX_F_SETFL: i32 = 4;

    unsafe extern "C" {
        fn fcntl(fd: i32, command: i32, ...) -> i32;
    }

    let descriptor = stdout.as_raw_fd();
    // SAFETY: `descriptor` is borrowed from a live ChildStdout. F_GETFL takes
    // no variadic argument and does not mutate Rust-owned memory.
    let flags = unsafe { fcntl(descriptor, POSIX_F_GETFL) };
    if flags < 0 {
        return false;
    }
    // SAFETY: the same live descriptor accepts F_SETFL with one integer flag
    // argument; O_NONBLOCK is the target-specific value already used above.
    unsafe { fcntl(descriptor, POSIX_F_SETFL, flags | PROVIDER_O_NONBLOCK) >= 0 }
}

fn read_bounded_regular_utf8(path: &Path) -> Option<String> {
    read_bounded_regular_utf8_with(path, || {})
}

/// The hook is a deterministic race detector seam: production passes a no-op,
/// while tests replace the already-inspected name immediately before open.
fn read_bounded_regular_utf8_with(path: &Path, before_open: impl FnOnce()) -> Option<String> {
    let before = std::fs::symlink_metadata(path).ok()?;
    if !before.file_type().is_file() || before.len() > MAX_PROVIDER_CREDENTIAL_BYTES_U64 {
        return None;
    }

    before_open();
    let mut file = open_provider_credential(path)?;
    let opened = file.metadata().ok()?;
    if !opened.file_type().is_file()
        || opened.len() > MAX_PROVIDER_CREDENTIAL_BYTES_U64
        || !same_file_identity(&before, &opened)
    {
        return None;
    }
    read_bounded_utf8(&mut file, MAX_PROVIDER_CREDENTIAL_BYTES)
}

#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
fn kill_and_reap_exact_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// A zero-valued `CommandExt` process-group assignment makes the child PID its
/// process-group ID. Signalling the negative ID therefore closes stdout held by
/// descendants as well as terminating the exact child. POSIX reserves signal 9
/// for SIGKILL.
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
fn kill_process_group_and_reap(child: &mut Child, process_group: i32) {
    const POSIX_SIGKILL: i32 = 9;

    unsafe extern "C" {
        #[link_name = "kill"]
        fn send_posix_signal(pid: i32, signal: i32) -> i32;
    }

    // `process_group` is a checked, positive child PID. A negative PID asks
    // POSIX kill(2) to signal every process in that group.
    let _ = unsafe { send_posix_signal(-process_group, POSIX_SIGKILL) };
    kill_and_reap_exact_child(child);
}

/// Run a small stdout-only helper under one total deadline. The child remains
/// in a private process group until the exact child and bounded reader finish.
/// If either is still live at the deadline, the whole group is killed before
/// the exact child is reaped and the reader is joined. This ordering matters:
/// a successfully exited child can leave stdout open in a descendant, so child
/// exit alone is not permission to perform an unbounded `join`.
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
fn bounded_command_stdout(
    command: &mut OrdinaryChildCommand,
    timeout: Duration,
    maximum_bytes: usize,
) -> Option<String> {
    let deadline = Instant::now().checked_add(timeout)?;
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let mut child = command.spawn().ok()?;
    let process_group = match i32::try_from(child.id()) {
        Ok(pid) if pid > 0 => pid,
        _ => {
            kill_and_reap_exact_child(&mut child);
            return None;
        }
    };
    let Some(mut stdout) = child.stdout.take() else {
        kill_process_group_and_reap(&mut child, process_group);
        return None;
    };
    if !set_command_stdout_nonblocking(&stdout) {
        kill_process_group_and_reap(&mut child, process_group);
        return None;
    }
    let reader = match std::thread::Builder::new()
        .name("provider-keychain-stdout".to_owned())
        .spawn(move || read_bounded_utf8_until_deadline(&mut stdout, maximum_bytes, deadline))
    {
        Ok(reader) => reader,
        Err(_) => {
            kill_process_group_and_reap(&mut child, process_group);
            return None;
        }
    };

    let mut terminate_group = false;
    let status = loop {
        if Instant::now() >= deadline {
            terminate_group = true;
            break None;
        }
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => {
                terminate_group = true;
                break Some(status);
            }
            Ok(Some(status)) if reader.is_finished() => {
                break Some(status);
            }
            Ok(Some(_)) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Ok(None) if Instant::now() < deadline => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Ok(None) | Err(_) => {
                terminate_group = true;
                break None;
            }
        }
    };

    if terminate_group {
        // Group termination closes every inherited writer before `join`.
        kill_process_group_and_reap(&mut child, process_group);
    }
    let output = match reader.join().ok().flatten() {
        Some(output) => output,
        None => {
            // A limit/read/panic failure can finish before a still-running
            // descendant. Retain group ownership even on the error path.
            if !terminate_group {
                kill_process_group_and_reap(&mut child, process_group);
            }
            return None;
        }
    };
    let status = status?;
    if !status.success() {
        return None;
    }
    let _ = child.wait();
    Some(output.trim().to_owned())
}

// ---------------------------------------------------------------------------
// ~/.codex/auth.json (Codex CLI)
// ---------------------------------------------------------------------------

/// On-disk shape of `~/.codex/auth.json`: tokens are nested under `tokens`, and
/// there is no top-level expiry — it is recovered from the access token's JWT.
#[derive(Deserialize)]
struct CodexAuth {
    tokens: CodexTokens,
}

#[derive(Deserialize)]
struct CodexTokens {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
}

/// Absolute path to the Codex CLI credential file. Missing or relative home
/// authority returns `None`; the current directory is never a credential root.
pub fn codex_credentials_path() -> Option<PathBuf> {
    credential_path(dirs::home_dir(), ".codex", "auth.json")
}

/// Import a credential from the Codex CLI's stored auth file.
///
/// Expiry comes from the access-token JWT (`now + 1h` if it can't be read);
/// identity is taken from the id_token claims, with the tokens-level
/// `account_id` taking precedence over any claim-derived value.
pub fn read_codex_credentials() -> Option<OAuthCredential> {
    let path = codex_credentials_path()?;
    let text = read_bounded_regular_utf8(&path)?;
    parse_codex_credentials_json_at(&text, now_ms())
}

/// Parse Codex's stored credential with an explicit wall-clock sample. A JWT
/// expiry remains preferred, while the one-hour opaque-token fallback refuses
/// invalid wall time or any Unix-millisecond overflow.
fn parse_codex_credentials_json_at(text: &str, now_ms: u64) -> Option<OAuthCredential> {
    let CodexAuth { tokens } = serde_json::from_str(text).ok()?;

    let checked_now_ms = checked_credential_expiry_ms(now_ms, 0)?;
    let expires_at = match jwt_exp_ms_at(&tokens.access_token, checked_now_ms) {
        Some(value) => value,
        None => checked_credential_expiry_ms(checked_now_ms, 3_600)?,
    };
    let claims = tokens.id_token.as_deref().and_then(parse_chatgpt_claims);

    Some(OAuthCredential {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token.unwrap_or_default(),
        expires_at,
        email: claims.as_ref().and_then(|c| c.email.clone()),
        chatgpt_account_id: tokens
            .account_id
            .or_else(|| claims.as_ref().and_then(|c| c.account_id.clone())),
        chatgpt_account_is_fedramp: claims.as_ref().map(|c| c.fedramp).unwrap_or(false),
        id_token: tokens.id_token,
        kimi_device_id: None,
    })
}

/// Opt-in export back into `~/.codex/auth.json` (atomic tmp+rename).
///
/// No production path in the daemon calls this — schema-v2 treats auth.json as
/// import-only. It is a no-op when there is no id_token to write, since the
/// Codex CLI's file is meaningless without one.
pub fn write_codex_auth_file(cred: &OAuthCredential) {
    let Some(id_token) = cred.id_token.as_deref() else {
        return;
    };
    let Some(path) = codex_credentials_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let doc = serde_json::json!({
        "tokens": {
            "access_token": cred.access_token,
            "refresh_token": cred.refresh_token,
            "id_token": id_token,
            "account_id": cred.chatgpt_account_id,
        }
    });
    if let Ok(text) = serde_json::to_string_pretty(&doc) {
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

// ---------------------------------------------------------------------------
// ~/.claude/.credentials.json (Claude Code)
// ---------------------------------------------------------------------------

/// On-disk shape of `~/.claude/.credentials.json` (camelCase keys).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeCredentials {
    claude_ai_oauth: Option<ClaudeOAuthRaw>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeOAuthRaw {
    access_token: String,
    refresh_token: String,
    expires_at: u64,
}

/// Absolute path to the Claude Code credential file. Missing or relative home
/// authority returns `None`; the current directory is never a credential root.
pub fn claude_credentials_path() -> Option<PathBuf> {
    credential_path(dirs::home_dir(), ".claude", ".credentials.json")
}

/// Import a credential from Claude Code's own storage.
///
/// On macOS the keychain (`Claude Code-credentials`) is consulted first, then
/// the JSON file. OAuth-only fields carried by the OpenAI stack are always
/// cleared on a Claude import.
pub fn read_claude_credentials() -> Option<OAuthCredential> {
    #[cfg(target_os = "macos")]
    if let Some(text) = read_keychain_credentials() {
        if let Some(credential) = parse_claude_credentials_json(&text) {
            return Some(credential);
        }
    }
    let path = claude_credentials_path()?;
    let text = read_bounded_regular_utf8(&path)?;
    parse_claude_credentials_json(&text)
}

/// Parse the Claude Code credential JSON into an [`OAuthCredential`].
pub(crate) fn parse_claude_credentials_json(text: &str) -> Option<OAuthCredential> {
    let raw: ClaudeCredentials = serde_json::from_str(text).ok()?;
    let inner = raw.claude_ai_oauth?;
    Some(OAuthCredential {
        access_token: inner.access_token,
        refresh_token: inner.refresh_token,
        expires_at: inner.expires_at,
        email: None,
        id_token: None,
        chatgpt_account_id: None,
        chatgpt_account_is_fedramp: false,
        kimi_device_id: None,
    })
}

/// Subscription evidence read from Claude Code's stored credentials.
///
/// BEY-6913: both fields are reported exactly as Claude Code wrote them and are
/// `None` when the credential carries no (or an empty) value. An absent field
/// is unknown, never an invented `"pro"`; callers that need a display string
/// choose their own placeholder. The tier was formerly stored in a misnamed
/// `email_or_id` field and discarded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionInfo {
    /// `claudeAiOauth.subscriptionType`, for example `"max"` or `"pro"`.
    pub subscription_type: Option<String>,
    /// `claudeAiOauth.rateLimitTier`, for example `"default_claude_max_20x"`.
    pub rate_limit_tier: Option<String>,
}

/// Read the subscription type and rate-limit tier from Claude Code's storage.
///
/// `None` when no Claude Code credential is stored or it has no
/// `claudeAiOauth` object; see [`parse_claude_session_info_json`] for the
/// per-field contract.
pub fn read_claude_session_info() -> Option<SessionInfo> {
    let text = read_raw_credentials_json()?;
    parse_claude_session_info_json(&text)
}

/// Parse Claude Code's credential JSON into its subscription evidence.
///
/// Only the two plan fields are read; tokens are never inspected or returned.
/// A missing, `null`, non-string or blank field is `None` without discarding
/// the other one.
pub fn parse_claude_session_info_json(text: &str) -> Option<SessionInfo> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let oauth = value
        .get("claudeAiOauth")
        .filter(|oauth| oauth.is_object())?;
    let field = |key: &str| {
        oauth
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    Some(SessionInfo {
        subscription_type: field("subscriptionType"),
        rate_limit_tier: field("rateLimitTier"),
    })
}

/// Return the raw credential JSON string, from the macOS keychain if it answers
/// promptly, else from the on-disk file.
fn read_raw_credentials_json() -> Option<String> {
    #[cfg(target_os = "macos")]
    if let Some(text) = read_keychain_credentials() {
        return Some(text);
    }
    let path = claude_credentials_path()?;
    let text = read_bounded_regular_utf8(&path)?;
    Some(text)
}

/// Run the macOS `security` CLI under a five-second total deadline.
///
/// Over SSH (no GUI keychain context) `security` can block forever, so the
/// trusted absolute binary, its private process group, and its nonblocking
/// bounded stdout reader share one deadline before fallback to the file.
#[cfg(target_os = "macos")]
fn read_keychain_credentials() -> Option<String> {
    let mut command = throttle_base::ordinary_child_command("/usr/bin/security");
    command.args([
        "find-generic-password",
        "-s",
        "Claude Code-credentials",
        "-w",
    ]);
    bounded_command_stdout(
        &mut command,
        Duration::from_secs(5),
        MAX_PROVIDER_CREDENTIAL_BYTES,
    )
}

// ---------------------------------------------------------------------------
// ~/.config/muse/auth.json (Muse Code CLI, read-only)
// ---------------------------------------------------------------------------

/// The fields of the Muse CLI store that Throttle reads. The real document
/// also carries `schema_version` and, after an OAuth device login,
/// `access_token`, `mechanism`, `user_email` and similar fields. Serde ignores
/// every field that is not named here, so none of them reaches process memory
/// beyond the parser.
#[derive(Deserialize)]
struct MuseAuth {
    providers: MuseProviders,
}

#[derive(Deserialize)]
struct MuseProviders {
    meta: MuseMetaProvider,
}

#[derive(Deserialize)]
struct MuseMetaProvider {
    #[serde(default)]
    api_key: Option<String>,
}

/// Resolve the Muse CLI credential file with the CLI's own precedence:
/// `$MUSE_AUTH_PATH`, then `$XDG_CONFIG_HOME/muse/auth.json`, then
/// `$HOME/.config/muse/auth.json`.
///
/// The current directory is never a credential root:
/// - A non-empty relative `MUSE_AUTH_PATH` refuses the import (`None`). It
///   does not fall through, because the operator named one exact file.
/// - A relative `XDG_CONFIG_HOME` is ignored, as the XDG Base Directory
///   specification requires, and resolution continues with `$HOME`.
/// - A missing or relative home returns `None`.
pub fn muse_credentials_path() -> Option<PathBuf> {
    muse_credentials_path_from(
        std::env::var_os("MUSE_AUTH_PATH"),
        std::env::var_os("XDG_CONFIG_HOME"),
        dirs::home_dir(),
    )
}

fn muse_credentials_path_from(
    muse_auth_path: Option<OsString>,
    xdg_config_home: Option<OsString>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(explicit) = muse_auth_path.filter(|value| !value.is_empty()) {
        let explicit = PathBuf::from(explicit);
        return explicit.is_absolute().then_some(explicit);
    }
    if let Some(xdg) = xdg_config_home
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return Some(xdg.join("muse").join("auth.json"));
    }
    credential_path(home, ".config", "muse").map(|directory| directory.join("auth.json"))
}

/// Read the Muse Code API key (`providers.meta.api_key`) from the Muse CLI
/// store with the same bounded, no-follow, regular-file reader as the Claude
/// and Codex imports.
///
/// Returns `None` when the file is absent, is not a regular file, is larger
/// than the provider-credential bound, is not the expected JSON shape, or has
/// an empty key. The key is a plain bearer key, so the caller stores no copy:
/// each call reads the store again, and a `muse login` rotation is seen on the
/// next read. Never log the returned value.
pub fn read_muse_api_key() -> Option<String> {
    let path = muse_credentials_path()?;
    let text = read_bounded_regular_utf8(&path)?;
    parse_muse_api_key_json(&text)
}

fn parse_muse_api_key_json(text: &str) -> Option<String> {
    let auth: MuseAuth = serde_json::from_str(text).ok()?;
    let key = auth.providers.meta.api_key?;
    let key = key.trim();
    (!key.is_empty()).then(|| key.to_owned())
}

#[cfg(test)]
mod expiry_tests {
    use super::*;

    fn opaque_codex_json() -> String {
        serde_json::json!({
            "tokens": {
                "access_token": "opaque-access-token",
                "refresh_token": "refresh-token"
            }
        })
        .to_string()
    }

    #[test]
    fn codex_import_fallback_refuses_near_max_and_invalid_clock() {
        let text = opaque_codex_json();
        assert!(parse_codex_credentials_json_at(&text, u64::MAX).is_none());
        assert!(
            parse_codex_credentials_json_at(&text, u64::MAX - 3_599_999).is_none(),
            "fallback addition overflow must refuse the credential"
        );
        assert!(
            parse_codex_credentials_json_at(&text, u64::MAX - 3_600_000).is_none(),
            "the reserved invalid-clock sentinel must not become an expiry"
        );

        let now_ms = u64::MAX - 3_600_001;
        assert_eq!(
            parse_codex_credentials_json_at(&text, now_ms)
                .unwrap()
                .expires_at,
            u64::MAX - 1
        );
    }

    #[test]
    fn codex_import_jwt_expiry_uses_the_one_injected_wall_sample() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "exp": 2,
            }))
            .unwrap(),
        );
        let text = serde_json::json!({
            "tokens": {
                "access_token": format!("e30.{payload}.unsigned"),
                "refresh_token": "refresh-token"
            }
        })
        .to_string();
        assert_eq!(
            parse_codex_credentials_json_at(&text, 1_000)
                .unwrap()
                .expires_at,
            2_000,
            "JWT sanity and opaque fallback must share the import's wall sample"
        );
    }

    fn expiry_source_contract(source: &str) -> bool {
        let production = source
            .split_once("\n#[cfg(test)]\nmod expiry_tests")
            .map_or(source, |(production, _)| production);
        production.contains("parse_codex_credentials_json_at(&text, now_ms())")
            && production.contains("checked_credential_expiry_ms(now_ms, 0)?")
            && production.contains("checked_credential_expiry_ms(checked_now_ms, 3_600)?")
            && production.contains("jwt_exp_ms_at(&tokens.access_token, checked_now_ms)")
            && !production.contains("jwt_exp_ms(&tokens.access_token)")
            && !production.contains("now_ms() + 3600 * 1000")
    }

    #[test]
    fn codex_import_expiry_source_contract_turns_red_for_unchecked_sabotage() {
        let source = include_str!("credfiles.rs");
        assert!(expiry_source_contract(source));

        for (needle, sabotage) in [
            (
                "parse_codex_credentials_json_at(&text, now_ms())",
                "parse_codex_credentials_json_at(&text, 0)",
            ),
            ("checked_credential_expiry_ms(now_ms, 0)?", "now_ms"),
            (
                "jwt_exp_ms_at(&tokens.access_token, checked_now_ms)",
                "jwt_exp_ms(&tokens.access_token)",
            ),
            (
                "checked_credential_expiry_ms(checked_now_ms, 3_600)?",
                "checked_now_ms.wrapping_add(3_600_000)",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, source,
                "Codex sabotage premise missing: {needle}"
            );
            assert!(
                !expiry_source_contract(&sabotaged),
                "Codex unchecked sabotage must turn the detector red: {needle}"
            );
        }
    }
}

#[cfg(test)]
mod authority_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "throttle-provider-credential-{label}-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn provider_credential_reader_retains_exact_bound_and_refuses_oversize() {
        let directory = temp_dir("bound");
        let path = directory.join("credential.json");
        let exact = vec![b'x'; MAX_PROVIDER_CREDENTIAL_BYTES];
        std::fs::write(&path, &exact).unwrap();
        assert_eq!(
            read_bounded_regular_utf8(&path).unwrap().len(),
            MAX_PROVIDER_CREDENTIAL_BYTES
        );

        let oversized = vec![b'x'; MAX_PROVIDER_CREDENTIAL_BYTES + 1];
        std::fs::write(&path, &oversized).unwrap();
        assert!(
            read_bounded_regular_utf8(&path).is_none(),
            "limit+1 must not enter JSON parsing or process memory"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[cfg(unix)]
    #[test]
    fn provider_credential_reader_refuses_symlink_and_raced_fifo_without_blocking() {
        use std::os::unix::fs::symlink;

        let directory = temp_dir("odd-inodes");
        let target = directory.join("target.json");
        let path = directory.join("credential.json");
        std::fs::write(&target, b"{\"secret\":true}").unwrap();
        symlink(&target, &path).unwrap();
        assert!(
            read_bounded_regular_utf8(&path).is_none(),
            "a pre-planted symlink must never import its target"
        );
        std::fs::remove_file(&path).unwrap();

        std::fs::write(&path, b"{}").unwrap();
        let raced_path = path.clone();
        let raced_target = target.clone();
        assert!(
            read_bounded_regular_utf8_with(&path, move || {
                std::fs::remove_file(&raced_path).unwrap();
                symlink(&raced_target, &raced_path).unwrap();
            })
            .is_none(),
            "O_NOFOLLOW must close the post-metadata symlink race"
        );
        std::fs::remove_file(&path).unwrap();

        std::fs::write(&path, b"{}").unwrap();
        let fifo_path = path.clone();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let result = read_bounded_regular_utf8_with(&fifo_path, || {
                std::fs::remove_file(&fifo_path).unwrap();
                let status = std::process::Command::new("mkfifo")
                    .arg(&fifo_path)
                    .status()
                    .unwrap();
                assert!(status.success(), "mkfifo detector setup failed");
            });
            let _ = result_tx.send(result);
        });
        let result = result_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("O_NONBLOCK must refuse a FIFO substituted after metadata");
        assert!(result.is_none());
        reader.join().unwrap();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn missing_or_relative_home_never_becomes_current_directory_authority() {
        assert!(credential_path(None, ".codex", "auth.json").is_none());
        assert!(
            credential_path(Some(PathBuf::from("relative-home")), ".codex", "auth.json").is_none()
        );
        let absolute = std::env::temp_dir();
        assert_eq!(
            credential_path(Some(absolute.clone()), ".codex", "auth.json").unwrap(),
            absolute.join(".codex").join("auth.json")
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn keychain_command_timeout_kills_and_reaps_a_stalled_child() {
        let mut command = throttle_base::ordinary_child_command("/bin/sleep");
        command.arg("30");
        let started = Instant::now();
        assert!(bounded_command_stdout(&mut command, Duration::from_millis(75), 1024).is_none());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the keychain-style child must not outlive its total deadline"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn keychain_command_stdout_retains_exact_limit_and_refuses_limit_plus_one() {
        fn printf_command(payload: &str) -> OrdinaryChildCommand {
            let mut command = throttle_base::ordinary_child_command("/bin/sh");
            command
                .arg("-c")
                .arg("printf %s \"$1\"")
                .arg("provider-keychain-test")
                .arg(payload);
            command
        }

        let mut exact = printf_command("abcd");
        assert_eq!(
            bounded_command_stdout(&mut exact, Duration::from_secs(2), 4).as_deref(),
            Some("abcd"),
            "the exact stdout ceiling remains admissible"
        );

        let mut oversized = printf_command("abcde");
        assert!(
            bounded_command_stdout(&mut oversized, Duration::from_secs(2), 4).is_none(),
            "limit+1 stdout must fail closed"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn keychain_command_deadline_kills_descendant_holding_inherited_stdout() {
        let directory = temp_dir("keychain-descendant");
        let executed_marker = directory.join("parent-executed");
        let leaked_marker = directory.join("descendant-outlived-owner");
        let mut command = throttle_base::ordinary_child_command("/bin/sh");
        command
            .arg("-c")
            .arg("printf started > \"$1\"; (sleep 1; printf leaked > \"$2\") &")
            .arg("provider-keychain-test")
            .arg(&executed_marker)
            .arg(&leaked_marker);

        let started = Instant::now();
        assert!(
            bounded_command_stdout(&mut command, Duration::from_millis(75), 1024).is_none(),
            "a successful parent exit is incomplete while its descendant owns stdout"
        );
        assert!(
            started.elapsed() < Duration::from_millis(750),
            "reader join must share the advertised total deadline"
        );

        let parent_executed = executed_marker.exists();
        std::thread::sleep(Duration::from_millis(1_100));
        let descendant_leaked = leaked_marker.exists();
        let _ = std::fs::remove_dir_all(directory);
        assert!(
            parent_executed,
            "the detector must not accept a helper that failed before executing"
        );
        assert!(
            !descendant_leaked,
            "the private process group must not leave the stdout-owning descendant alive"
        );
    }

    fn authority_source_contract(source: &str) -> bool {
        let production = source
            .split_once("\n#[cfg(test)]\nmod expiry_tests")
            .map_or(source, |(production, _)| production);
        production.contains("let home = home?;")
            && !production.contains("PathBuf::from(\".\")")
            && !production.contains("std::fs::read_to_string")
            && production
                .matches("read_bounded_regular_utf8(&path)?")
                .count()
                == 4
            && production.contains(".custom_flags(PROVIDER_O_NOFOLLOW | PROVIDER_O_NONBLOCK)")
            && production.contains("before.file_type().is_file()")
            && production.contains("opened.file_type().is_file()")
            && production.contains("same_file_identity(&before, &opened)")
            && production.matches("maximum_bytes.checked_add(1)").count() == 1
            && production.contains("set_command_stdout_nonblocking(&stdout)")
            && production.contains("fcntl(descriptor, POSIX_F_GETFL)")
            && production.contains("fcntl(descriptor, POSIX_F_SETFL, flags | PROVIDER_O_NONBLOCK)")
            && production.contains("std::io::ErrorKind::WouldBlock")
            && production
                .contains("read_bounded_utf8_until_deadline(&mut stdout, maximum_bytes, deadline)")
            && production.contains(".process_group(0)")
            && production.contains("i32::try_from(child.id())")
            && production.contains("send_posix_signal(-process_group, POSIX_SIGKILL)")
            && production.contains("child.try_wait()")
            && production.contains("child.kill()")
            && production.matches("child.wait()").count() >= 2
            && production.contains("std::thread::Builder::new()")
            && production.contains("reader.is_finished()")
            && production.matches("Instant::now() >= deadline").count() == 2
            && production.contains("reader.join()")
            && production.contains("throttle_base::ordinary_child_command(\"/usr/bin/security\")")
    }

    #[test]
    fn provider_credential_authority_source_contract_turns_red_for_unsafe_sabotage() {
        let source = include_str!("credfiles.rs");
        assert!(authority_source_contract(source));

        for (needle, sabotage) in [
            (
                "let home = home?;",
                "let home = home.unwrap_or_else(|| PathBuf::from(\".\"));",
            ),
            (
                "read_bounded_regular_utf8(&path)?",
                "std::fs::read_to_string(&path).ok()?",
            ),
            (
                ".custom_flags(PROVIDER_O_NOFOLLOW | PROVIDER_O_NONBLOCK)",
                ".custom_flags(0)",
            ),
            ("same_file_identity(&before, &opened)", "true"),
            ("maximum_bytes.checked_add(1)", "Some(maximum_bytes)"),
            ("set_command_stdout_nonblocking(&stdout)", "true"),
            ("fcntl(descriptor, POSIX_F_GETFL)", "-1"),
            (
                "fcntl(descriptor, POSIX_F_SETFL, flags | PROVIDER_O_NONBLOCK)",
                "0",
            ),
            (
                "std::io::ErrorKind::WouldBlock",
                "std::io::ErrorKind::Other",
            ),
            (
                "read_bounded_utf8_until_deadline(&mut stdout, maximum_bytes, deadline)",
                "read_bounded_utf8(&mut stdout, maximum_bytes)",
            ),
            (".process_group(0)", ".process_group(1)"),
            ("i32::try_from(child.id())", "Ok(child.id() as i32)"),
            (
                "send_posix_signal(-process_group, POSIX_SIGKILL)",
                "send_posix_signal(process_group, POSIX_SIGKILL)",
            ),
            ("child.kill()", "Ok(())"),
            ("let _ = child.wait();", "let _ = child.try_wait();"),
            (
                "std::thread::Builder::new()",
                "std::thread::Builder::new_DISABLED()",
            ),
            ("reader.is_finished()", "true"),
            ("Instant::now() >= deadline", "false"),
            ("reader.join()", "Ok(Some(String::new()))"),
            (
                "throttle_base::ordinary_child_command(\"/usr/bin/security\")",
                "throttle_base::ordinary_child_command(\"security\")",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, source,
                "credential authority sabotage premise missing: {needle}"
            );
            assert!(
                !authority_source_contract(&sabotaged),
                "unsafe credential authority sabotage must turn the detector red: {needle}"
            );
        }
    }
}

#[cfg(test)]
mod muse_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "throttle-muse-credential-{label}-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn read_at(path: &Path) -> Option<String> {
        read_bounded_regular_utf8(path).and_then(|text| parse_muse_api_key_json(&text))
    }

    #[test]
    fn muse_path_precedence_is_explicit_then_xdg_then_home() {
        let explicit = std::env::temp_dir().join("muse-explicit.json");
        let xdg = std::env::temp_dir().join("xdg-config");
        let home = std::env::temp_dir().join("muse-home");
        assert_eq!(
            muse_credentials_path_from(
                Some(explicit.clone().into()),
                Some(xdg.clone().into()),
                Some(home.clone())
            ),
            Some(explicit),
            "MUSE_AUTH_PATH wins over XDG and HOME"
        );
        assert_eq!(
            muse_credentials_path_from(None, Some(xdg.clone().into()), Some(home.clone())),
            Some(xdg.join("muse").join("auth.json")),
            "XDG_CONFIG_HOME wins over HOME"
        );
        assert_eq!(
            muse_credentials_path_from(
                Some(OsString::new()),
                Some(OsString::new()),
                Some(home.clone())
            ),
            Some(home.join(".config").join("muse").join("auth.json")),
            "empty variables are unset"
        );
    }

    #[test]
    fn muse_path_refuses_relative_authorities() {
        let home = std::env::temp_dir().join("muse-home");
        assert_eq!(
            muse_credentials_path_from(Some("relative/auth.json".into()), None, Some(home.clone())),
            None,
            "a relative MUSE_AUTH_PATH refuses instead of falling through"
        );
        assert_eq!(
            muse_credentials_path_from(None, Some("relative-xdg".into()), Some(home.clone())),
            Some(home.join(".config").join("muse").join("auth.json")),
            "a relative XDG_CONFIG_HOME is ignored per the XDG specification"
        );
        assert_eq!(
            muse_credentials_path_from(None, None, Some(PathBuf::from("relative-home"))),
            None
        );
        assert_eq!(muse_credentials_path_from(None, None, None), None);
    }

    #[test]
    fn muse_key_parse_requires_a_non_empty_meta_api_key_and_ignores_other_fields() {
        let full = serde_json::json!({
            "schema_version": 1,
            "providers": {
                "meta": {
                    "api_key": "LLM|fake-id|fake-secret",
                    "access_token": "fake-oauth-access",
                    "api_base_url": "https://api.meta.ai",
                    "mechanism": "oauth",
                    "subs_active": true,
                    "user_email": "person@example.com",
                    "expires_at": 1
                },
                "other": {"api_key": "ignored"}
            },
            "unknown_top_level": [1, 2, 3]
        })
        .to_string();
        assert_eq!(
            parse_muse_api_key_json(&full).as_deref(),
            Some("LLM|fake-id|fake-secret")
        );

        for (label, text) in [
            (
                "missing key",
                r#"{"schema_version":1,"providers":{"meta":{}}}"#,
            ),
            (
                "empty key",
                r#"{"schema_version":1,"providers":{"meta":{"api_key":""}}}"#,
            ),
            (
                "blank key",
                r#"{"schema_version":1,"providers":{"meta":{"api_key":"  "}}}"#,
            ),
            (
                "null key",
                r#"{"schema_version":1,"providers":{"meta":{"api_key":null}}}"#,
            ),
            (
                "non-string key",
                r#"{"schema_version":1,"providers":{"meta":{"api_key":42}}}"#,
            ),
            (
                "oauth only",
                r#"{"schema_version":1,"providers":{"meta":{"access_token":"fake"}}}"#,
            ),
            ("no meta", r#"{"schema_version":1,"providers":{}}"#),
            ("no providers", r#"{"schema_version":1}"#),
            ("not json", "api_key = fake"),
        ] {
            assert_eq!(parse_muse_api_key_json(text), None, "{label}");
        }
    }

    #[test]
    fn muse_key_file_read_uses_the_bounded_no_follow_reader() {
        let directory = temp_dir("read");
        let path = directory.join("auth.json");
        std::fs::write(
            &path,
            r#"{"schema_version":1,"providers":{"meta":{"api_key":"fake-key-a"}}}"#,
        )
        .unwrap();
        assert_eq!(read_at(&path).as_deref(), Some("fake-key-a"));

        // Oversize: a valid document padded past the bound is refused unread.
        let mut oversized =
            String::from(r#"{"schema_version":1,"providers":{"meta":{"api_key":"fake"}},"pad":""#);
        oversized.push_str(&"x".repeat(MAX_PROVIDER_CREDENTIAL_BYTES));
        oversized.push_str("\"}");
        std::fs::write(&path, &oversized).unwrap();
        assert_eq!(read_at(&path), None, "an oversize store must be refused");

        assert_eq!(read_at(&directory.join("absent.json")), None);
        let _ = std::fs::remove_dir_all(directory);
    }

    #[cfg(unix)]
    #[test]
    fn muse_key_file_read_refuses_a_symlinked_store() {
        use std::os::unix::fs::symlink;

        let directory = temp_dir("symlink");
        let target = directory.join("target.json");
        let path = directory.join("auth.json");
        std::fs::write(
            &target,
            r#"{"schema_version":1,"providers":{"meta":{"api_key":"fake-key-a"}}}"#,
        )
        .unwrap();
        symlink(&target, &path).unwrap();
        assert_eq!(read_at(&target).as_deref(), Some("fake-key-a"));
        assert_eq!(
            read_at(&path),
            None,
            "a symlinked store must never be followed"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn muse_reader_source_uses_the_shared_bounded_reader() {
        let source = include_str!("credfiles.rs");
        let production = source
            .split_once("\n#[cfg(test)]\nmod muse_tests")
            .map_or(source, |(production, _)| production);
        let reader = production
            .split_once("pub fn read_muse_api_key()")
            .and_then(|(_, tail)| tail.split_once("\n}\n"))
            .map(|(body, _)| body)
            .expect("read_muse_api_key body");
        assert!(reader.contains("muse_credentials_path()?"));
        assert!(reader.contains("read_bounded_regular_utf8(&path)?"));
        assert!(!reader.contains("std::fs::"));
    }
}
