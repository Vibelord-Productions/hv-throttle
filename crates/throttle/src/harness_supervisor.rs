//! Independent owner of one unattended native client. No daemon dependency,
//! transcript storage, shell interpretation, or automatic replay of uncertain
//! effects. Native JSONL is forwarded; only bounded lifecycle metadata survives.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

use crate::context::client::ClientSpec;
use crate::context::types::{validate_native_id, Harness};
use crate::inference_outcome::FailureKind;

const MAX_EVENT_BYTES: usize = 64 * 1024;
const HEARTBEAT: Duration = Duration::from_secs(5);
const CONTINUATION: &str = "Continue the interrupted task from this saved session. Preserve completed work and do not repeat completed tool actions.";

pub struct SupervisedLaunch {
    pub client: ClientSpec,
    pub root_args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: PathBuf,
    /// Product-scoped metadata directory. Never a provider's transcript root.
    pub state_dir: PathBuf,
    pub run_id: String,
    pub native_id: Option<String>,
    pub resume_existing: bool,
    pub prompt: String,
    /// Existing metadata-only observer ingress. No prompt, output or tool data.
    pub on_identity: Option<Arc<dyn Fn(String) + Send + Sync>>,
    /// Revalidate launch authority (e.g. the RC workspace lease) on every
    /// restart. Failure waits for repair; it never falls back to another pool.
    pub before_spawn: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Starting,
    Running,
    Backoff,
    AwaitingEvidence,
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema: String,
    pub version: u8,
    pub run_id: String,
    pub harness: String,
    pub native_id: Option<String>,
    pub executable: PathBuf,
    pub client_version: Option<String>,
    pub supervisor_pid: u32,
    pub child_pid: Option<u32>,
    pub generation: u64,
    pub heartbeat_ms: u64,
    pub phase: Phase,
    pub failure: Option<FailureKind>,
    pub output_or_effects_observed: bool,
    pub observation_gap: bool,
}

#[derive(Debug, Clone, Default)]
struct Progress {
    native_id: Option<String>,
    turn_started: bool,
    output_or_effects: bool,
    gap: bool,
    completed: bool,
    failed: bool,
    failure: Option<FailureKind>,
}

impl Progress {
    fn identity(&mut self, harness: Harness, id: Option<&str>) {
        let Some(id) = id else {
            self.gap = true;
            return;
        };
        if validate_native_id(harness, id).is_err()
            || self.native_id.as_deref().is_some_and(|old| old != id)
        {
            self.gap = true;
            return;
        }
        self.native_id = Some(id.to_owned());
    }

    fn observe(&mut self, harness: Harness, line: &[u8]) {
        let Ok(event) = serde_json::from_slice::<Value>(line) else {
            self.gap = true;
            return;
        };
        let kind = event.get("type").and_then(Value::as_str).unwrap_or("");
        match harness {
            Harness::Codex => match kind {
                "thread.started" => {
                    self.identity(harness, event.get("thread_id").and_then(Value::as_str))
                }
                "turn.started" => {
                    self.gap |= self.turn_started;
                    self.turn_started = true;
                }
                // Even completed tools remain an effect fence: JSONL item
                // completion is not a durable exactly-once tool receipt.
                "item.started" | "item.updated" | "item.completed" => self.output_or_effects = true,
                "turn.completed" => self.completed = true,
                "turn.failed" => {
                    self.failed = true;
                    self.failure = Some(codex_failure(
                        event
                            .pointer("/error/message")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    ));
                }
                "error" => {
                    // Intermediate error notices do not prove a terminal.
                    self.failure = Some(codex_failure(
                        event.get("message").and_then(Value::as_str).unwrap_or(""),
                    ));
                }
                _ => self.gap = true,
            },
            Harness::Claude => {
                // Child-agent output cannot rebind the root native session.
                if !event.get("parent_tool_use_id").is_none_or(Value::is_null) {
                    self.output_or_effects = true;
                    return;
                }
                match kind {
                    "system" if event.get("subtype").and_then(Value::as_str) == Some("init") => {
                        self.identity(harness, event.get("session_id").and_then(Value::as_str));
                        self.turn_started = true;
                    }
                    "system" => {
                        if !matches!(
                            event.get("subtype").and_then(Value::as_str),
                            Some("api_retry" | "compact_boundary" | "status")
                        ) {
                            self.gap = true;
                        }
                    }
                    "assistant" => {
                        if let Some(error) = event.get("error").and_then(Value::as_str) {
                            // An error-labelled message containing a tool or
                            // thinking block is not a pre-output rejection.
                            self.output_or_effects |= event
                                .pointer("/message/content")
                                .and_then(Value::as_array)
                                .is_none_or(|blocks| {
                                    blocks.iter().any(|block| {
                                        block.get("type").and_then(Value::as_str) != Some("text")
                                    })
                                });
                            self.failure = Some(match error {
                                "rate_limit" | "overloaded_error" => FailureKind::Capacity,
                                "authentication_failed" => FailureKind::Authentication,
                                "billing_error" => FailureKind::Quota,
                                _ => FailureKind::SemanticFailure,
                            });
                        } else {
                            self.output_or_effects = true;
                        }
                    }
                    "stream_event" => {
                        // A content block, including thinking and hosted tools,
                        // crosses the replay fence. Start/stop/usage do not.
                        match event.pointer("/event/type").and_then(Value::as_str) {
                            Some(
                                "content_block_start"
                                | "content_block_delta"
                                | "content_block_stop",
                            ) => self.output_or_effects = true,
                            Some("message_start" | "message_delta" | "message_stop" | "ping") => {}
                            _ => self.gap = true,
                        }
                    }
                    "result" => {
                        self.identity(harness, event.get("session_id").and_then(Value::as_str));
                        self.completed = event.get("is_error").and_then(Value::as_bool)
                            == Some(false)
                            && event.get("subtype").and_then(Value::as_str) == Some("success");
                        self.failed = event.get("is_error").and_then(Value::as_bool) == Some(true);
                        if self.failed
                            && event.get("subtype").and_then(Value::as_str)
                                != Some("error_during_execution")
                        {
                            self.failure = Some(FailureKind::AmbiguousEffects);
                        }
                    }
                    "user" => self.output_or_effects = true,
                    _ => self.gap = true,
                }
            }
            _ => self.gap = true,
        }
    }

    fn can_continue(&self) -> bool {
        self.native_id.is_some()
            && self.turn_started
            && self.failed
            && !self.completed
            && !self.output_or_effects
            && !self.gap
            && matches!(
                self.failure,
                Some(FailureKind::Capacity | FailureKind::Authentication | FailureKind::Quota)
            )
    }
}

/// The pinned exec wire has `error.message`, not `error.code`. Match only
/// native terminal diagnostic prefixes, never model output or arbitrary prose.
fn codex_failure(message: &str) -> FailureKind {
    if message.starts_with("Server is temporarily limiting requests (not your usage limit)")
        || message.starts_with("unexpected status 429 Too Many Requests")
    {
        FailureKind::Capacity
    } else {
        FailureKind::AmbiguousEffects
    }
}

/// Capped exponential backoff with stable per-run jitter and no retry ceiling.
pub fn backoff(generation: u64, jitter: u16) -> Duration {
    Duration::from_millis(
        (1_000u64 << generation.saturating_sub(1).min(6)).min(60_000) + u64::from(jitter % 501),
    )
}

pub fn render_argv(launch: &SupervisedLaunch, resume: Option<&str>) -> Result<Vec<String>> {
    let mut argv = vec![launch.client.bin.to_string_lossy().into_owned()];
    argv.extend(launch.root_args.clone());
    match launch.client.harness {
        Harness::Codex => {
            argv.push("exec".into());
            if let Some(id) = resume {
                validate_native_id(Harness::Codex, id).map_err(anyhow::Error::msg)?;
                argv.extend(["resume".into(), "--json".into(), id.into()]);
            } else {
                argv.push("--json".into());
            }
        }
        Harness::Claude => {
            argv.extend([
                "--print".into(),
                "--verbose".into(),
                "--output-format".into(),
                "stream-json".into(),
                "--include-partial-messages".into(),
            ]);
            if let Some(id) = resume.or(launch.native_id.as_deref()) {
                validate_native_id(Harness::Claude, id).map_err(anyhow::Error::msg)?;
                argv.extend([
                    if resume.is_some() {
                        "--resume"
                    } else {
                        "--session-id"
                    }
                    .into(),
                    id.into(),
                ]);
            }
        }
        _ => bail!("supervision supports Codex and Claude only"),
    }
    argv.push("--".into());
    argv.push(
        if resume.is_some() && (!launch.resume_existing || launch.prompt.is_empty()) {
            CONTINUATION.into()
        } else {
            launch.prompt.clone()
        },
    );
    Ok(argv)
}

/// Kernel lock names are never deleted: unlinking a held lock creates a
/// second ownership domain. The child inherits the same open file description,
/// so parent death cannot permit a duplicate while the old child still lives.
#[cfg(unix)]
struct OwnerLock(std::fs::File);

#[cfg(unix)]
impl OwnerLock {
    fn acquire(path: &Path) -> Result<Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            bail!("harness lock is not a regular file");
        }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("harness already has an owner");
        }
        Ok(Self(file))
    }

    fn alias(&self, source: &Path, alias: &Path) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        std::fs::hard_link(source, alias)?;
        let named = std::fs::symlink_metadata(alias)?;
        let held = self.0.metadata()?;
        if (named.dev(), named.ino()) != (held.dev(), held.ino()) {
            bail!("harness owner lock changed");
        }
        std::fs::File::open(alias.parent().context("lock parent")?)?.sync_all()?;
        Ok(Self(self.0.try_clone()?))
    }
}

fn persist(path: &Path, receipt: &Receipt) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("pending");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(&tmp)?;
    if !file.metadata()?.is_file() {
        bail!("harness receipt is not a regular file");
    }
    file.write_all(&serde_json::to_vec(receipt)?)?;
    file.sync_all()?;
    std::fs::rename(tmp, path)?;
    #[cfg(unix)]
    std::fs::File::open(path.parent().context("harness receipt parent")?)?.sync_all()?;
    Ok(())
}

async fn read_events(
    mut stdout: tokio::process::ChildStdout,
    progress: Arc<Mutex<Progress>>,
    harness: Harness,
) {
    // A pipe with a connected but stalled consumer can block indefinitely.
    // Keep that work on one dedicated thread, outside Tokio's DNS/blocking
    // pool, with at most 64 queued 8-KiB chunks. Overflow removes recovery
    // authority while the reader continues draining the healthy client.
    let (delivery, chunks) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
    let (finished, delivered) = tokio::sync::oneshot::channel();
    let delivery_progress = progress.clone();
    std::thread::spawn(move || {
        use std::io::Write;
        let stdout = std::io::stdout();
        for chunk in chunks {
            // Never hold the global stdout lock while waiting for the next
            // child chunk: another supervised child may need to finish.
            let mut output = stdout.lock();
            if output
                .write_all(&chunk)
                .and_then(|_| output.flush())
                .is_err()
            {
                delivery_progress.lock().gap = true;
                break;
            }
        }
        let _ = finished.send(());
    });
    let mut chunk = [0u8; 8192];
    let mut line = Vec::new();
    let mut discard = false;
    loop {
        let size = match stdout.read(&mut chunk).await {
            Ok(0) => break,
            Ok(size) => size,
            Err(_) => {
                progress.lock().gap = true;
                break;
            }
        };
        for &byte in &chunk[..size] {
            if byte == b'\n' {
                if !discard && !line.is_empty() {
                    progress.lock().observe(harness, &line);
                }
                line.clear();
                discard = false;
            } else if !discard {
                if line.len() == MAX_EVENT_BYTES {
                    progress.lock().gap = true;
                    line.clear();
                    discard = true;
                } else {
                    line.push(byte);
                }
            }
        }
        if delivery.try_send(chunk[..size].to_vec()).is_err() {
            // Lost downstream delivery is evidence loss, never replay authority.
            // Keep draining the child so a disconnected monitor cannot kill it.
            progress.lock().gap = true;
        }
    }
    if !line.is_empty() || discard {
        progress.lock().gap = true;
    }
    drop(delivery);
    if tokio::time::timeout(Duration::from_secs(1), delivered)
        .await
        .is_err()
    {
        progress.lock().gap = true;
    }
}

#[cfg(unix)]
async fn recovery_wait(
    receipt: &mut Receipt,
    path: &Path,
    cancelled: &CancellationToken,
    delay: Option<Duration>,
) {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("signal handler already available");
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .expect("signal handler already available");
    let deadline = delay.map(|delay| tokio::time::Instant::now() + delay);
    loop {
        receipt.heartbeat_ms = crate::state::now_ms_pub();
        if persist(path, receipt).is_err() {
            receipt.observation_gap = true;
        }
        let wait = deadline
            .map(|deadline| {
                deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .min(HEARTBEAT)
            })
            .unwrap_or(HEARTBEAT);
        if wait.is_zero() || cancelled.is_cancelled() {
            return;
        }
        tokio::select! {
            _ = cancelled.cancelled() => return,
            _ = terminate.recv() => { cancelled.cancel(); return; },
            _ = interrupt.recv() => { cancelled.cancel(); return; },
            _ = tokio::time::sleep(wait) => {},
        }
    }
}

#[cfg(unix)]
async fn stop_child(child: &mut tokio::process::Child) -> Result<()> {
    let Some(pid) = child.id() else {
        return Ok(());
    };
    // This is our unreaped child and its private process group. Never discover
    // or signal a process by a daemon port, a name pattern or a stale pidfile.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGTERM);
    }
    if tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .is_err()
    {
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
        child.wait().await?;
    }
    Ok(())
}

#[cfg(unix)]
pub async fn run(launch: SupervisedLaunch, cancelled: CancellationToken) -> Result<i32> {
    use std::os::unix::fs::PermissionsExt;
    if !matches!(launch.client.harness, Harness::Codex | Harness::Claude) {
        bail!("supervision supports Codex and Claude only");
    }
    if launch.resume_existing && launch.native_id.is_none() {
        bail!("supervised resume requires an exact native session id");
    }
    validate_native_id(Harness::Codex, &launch.run_id).map_err(anyhow::Error::msg)?;
    std::fs::create_dir_all(&launch.state_dir)?;
    std::fs::set_permissions(&launch.state_dir, std::fs::Permissions::from_mode(0o700))?;
    let owner = OwnerLock::acquire(&launch.state_dir.join(format!("{}.lock", launch.run_id)))?;
    let receipt_path = launch.state_dir.join(format!("{}.json", launch.run_id));
    // Existing receipts are not restart authorization. Losing the supervisor
    // during a turn leaves an unknown effect prefix even when the child died.
    if receipt_path.exists() {
        bail!("run identity already exists; resume the exact native session explicitly");
    }
    let executable = resolve_executable(&launch.client.bin)?;
    let stamp = executable.metadata()?;
    let mut receipt = Receipt {
        schema: "throttle.harness-supervisor".into(),
        version: 1,
        run_id: launch.run_id.clone(),
        harness: launch.client.harness.as_str().into(),
        native_id: launch.native_id.clone(),
        executable: executable.clone(),
        client_version: launch.client.version.clone(),
        supervisor_pid: std::process::id(),
        child_pid: None,
        generation: 0,
        heartbeat_ms: 0,
        phase: Phase::Starting,
        failure: None,
        output_or_effects_observed: false,
        observation_gap: false,
    };
    let mut session_lock = match &launch.native_id {
        Some(id) => {
            validate_native_id(launch.client.harness, id).map_err(anyhow::Error::msg)?;
            Some(OwnerLock::acquire(&launch.state_dir.join(format!(
                "{}-{id}.lock",
                launch.client.harness.as_str()
            )))?)
        }
        None => None,
    };
    let mut resume = if launch.resume_existing {
        launch.native_id.clone()
    } else {
        None
    };
    let mut observed_identity = None;
    let jitter = launch.run_id.bytes().fold(0u16, |sum, b| {
        sum.wrapping_mul(31).wrapping_add(u16::from(b))
    });
    loop {
        if cancelled.is_cancelled() {
            receipt.phase = Phase::Cancelled;
            persist(&receipt_path, &receipt)?;
            return Ok(130);
        }
        if receipt.observation_gap && receipt.generation > 0 {
            receipt.phase = Phase::AwaitingEvidence;
            receipt.failure = Some(FailureKind::ObservationGap);
            recovery_wait(&mut receipt, &receipt_path, &cancelled, None).await;
            continue;
        }
        let current = match executable.metadata() {
            Ok(current) => current,
            Err(_) => {
                receipt.failure = Some(FailureKind::Configuration);
                receipt.phase = Phase::Backoff;
                recovery_wait(
                    &mut receipt,
                    &receipt_path,
                    &cancelled,
                    Some(Duration::from_secs(60)),
                )
                .await;
                continue;
            }
        };
        use std::os::unix::fs::MetadataExt;
        if (
            stamp.dev(),
            stamp.ino(),
            stamp.len(),
            stamp.mtime(),
            stamp.mtime_nsec(),
        ) != (
            current.dev(),
            current.ino(),
            current.len(),
            current.mtime(),
            current.mtime_nsec(),
        ) {
            receipt.failure = Some(FailureKind::Configuration);
            receipt.phase = Phase::AwaitingEvidence;
            recovery_wait(&mut receipt, &receipt_path, &cancelled, None).await;
            continue;
        }
        if launch
            .before_spawn
            .as_ref()
            .is_some_and(|gate| gate().is_err())
        {
            receipt.failure = Some(FailureKind::AccessDenied);
            receipt.phase = Phase::Backoff;
            recovery_wait(
                &mut receipt,
                &receipt_path,
                &cancelled,
                Some(Duration::from_secs(60)),
            )
            .await;
            continue;
        }
        let mut argv = render_argv(&launch, resume.as_deref())?;
        if receipt.generation > 0 && resume.is_some() {
            *argv.last_mut().expect("rendered prompt") = CONTINUATION.into();
        }
        let mut command = throttle_base::ordinary_tokio_child_command(&executable);
        command
            .args(&argv[1..])
            .envs(launch.env.iter().cloned())
            .current_dir(&launch.cwd)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit());
        command.process_group(0).inherit_liveness_lock(&owner.0)?;
        if let Some(lock) = &session_lock {
            command.inherit_liveness_lock(&lock.0)?;
        }
        receipt.generation = receipt.generation.saturating_add(1);
        receipt.phase = Phase::Starting;
        receipt.heartbeat_ms = crate::state::now_ms_pub();
        persist(&receipt_path, &receipt)?;
        command.kill_on_drop(true);
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(_) => {
                receipt.failure = Some(FailureKind::HarnessExit);
                receipt.phase = Phase::Backoff;
                let delay = backoff(receipt.generation, jitter);
                recovery_wait(&mut receipt, &receipt_path, &cancelled, Some(delay)).await;
                continue;
            }
        };
        receipt.child_pid = child.id();
        receipt.phase = Phase::Running;
        let progress = Arc::new(Mutex::new(Progress {
            native_id: receipt.native_id.clone(),
            ..Default::default()
        }));
        let mut reader = tokio::spawn(read_events(
            child.stdout.take().context("child stdout")?,
            progress.clone(),
            launch.client.harness,
        ));
        let mut heartbeat = tokio::time::interval(HEARTBEAT);
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        let status = loop {
            tokio::select! {
                status = child.wait() => break status?,
                _ = cancelled.cancelled() => { stop_child(&mut child).await?; reader.abort(); receipt.phase = Phase::Cancelled; receipt.child_pid = None; persist(&receipt_path, &receipt)?; return Ok(130); },
                _ = terminate.recv() => cancelled.cancel(),
                _ = interrupt.recv() => cancelled.cancel(),
                _ = heartbeat.tick() => {
                    let p = progress.lock().clone();
                    receipt.native_id = p.native_id.clone();
                    receipt.output_or_effects_observed = p.output_or_effects;
                    receipt.observation_gap = p.gap;
                    receipt.heartbeat_ms = crate::state::now_ms_pub();
                    if receipt.native_id != observed_identity {
                        if let Some(id) = &receipt.native_id {
                            if session_lock.is_none() {
                                match owner.alias(&launch.state_dir.join(format!("{}.lock", launch.run_id)), &launch.state_dir.join(format!("{}-{id}.lock", launch.client.harness.as_str()))) {
                                    Ok(lock) => session_lock = Some(lock),
                                    Err(_) => { progress.lock().gap = true; receipt.observation_gap = true; }
                                }
                            }
                            if session_lock.is_some() {
                                if let Some(observer) = &launch.on_identity { observer(id.clone()); }
                            }
                        }
                        observed_identity = receipt.native_id.clone();
                    }
                    // A failed evidence write is visible but cannot interrupt a
                    // healthy child; it permanently removes automatic replay.
                    if persist(&receipt_path, &receipt).is_err() { progress.lock().gap = true; }
                }
            }
        };
        // Grandchildren can inherit stdout. Bound draining after the direct
        // child exits; a missing EOF is an uncertainty fence, not a retry.
        if !matches!(
            tokio::time::timeout(Duration::from_secs(2), &mut reader).await,
            Ok(Ok(()))
        ) {
            reader.abort();
            progress.lock().gap = true;
        }
        let p = progress.lock().clone();
        receipt.native_id = p.native_id.clone();
        receipt.output_or_effects_observed = p.output_or_effects;
        receipt.observation_gap = p.gap;
        receipt.child_pid = None;
        receipt.failure = p.failure;
        let complete = p.completed && !p.failed && !p.gap;
        if receipt.native_id != observed_identity {
            if let Some(id) = &receipt.native_id {
                if session_lock.is_none() {
                    match owner.alias(
                        &launch.state_dir.join(format!("{}.lock", launch.run_id)),
                        &launch
                            .state_dir
                            .join(format!("{}-{id}.lock", launch.client.harness.as_str())),
                    ) {
                        Ok(lock) => session_lock = Some(lock),
                        Err(_) => receipt.observation_gap = true,
                    }
                }
                if session_lock.is_some() {
                    if let Some(observer) = &launch.on_identity {
                        observer(id.clone());
                    }
                }
            }
            observed_identity = receipt.native_id.clone();
        }
        if status.success() && complete && session_lock.is_some() && !receipt.observation_gap {
            receipt.phase = Phase::Completed;
            persist(&receipt_path, &receipt)?;
            return Ok(0);
        }
        // Exit zero is not proof of task completion. Conversely a typed
        // failed terminal may be emitted by a client that exits zero.
        use std::os::unix::process::ExitStatusExt;
        if matches!(status.code(), Some(130 | 143))
            || matches!(status.signal(), Some(libc::SIGINT | libc::SIGTERM))
        {
            receipt.phase = Phase::Cancelled;
            persist(&receipt_path, &receipt)?;
            return Ok(status.code().unwrap_or(130));
        }
        if !p.can_continue() || session_lock.is_none() || receipt.observation_gap {
            receipt.phase = Phase::AwaitingEvidence;
            receipt.failure.get_or_insert(FailureKind::AmbiguousEffects);
            eprintln!(
                "harness recovery is awaiting effect evidence; native session retained ({})",
                receipt.run_id
            );
            recovery_wait(&mut receipt, &receipt_path, &cancelled, None).await;
            continue;
        }
        resume = receipt.native_id.clone();
        receipt.phase = Phase::Backoff;
        let delay = backoff(receipt.generation, jitter);
        recovery_wait(&mut receipt, &receipt_path, &cancelled, Some(delay)).await;
    }
}

fn resolve_executable(bin: &Path) -> Result<PathBuf> {
    if bin.components().count() > 1 {
        return Ok(bin.canonicalize()?);
    }
    for directory in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        let candidate = directory.join(bin);
        if candidate.is_file() {
            return Ok(candidate.canonicalize()?);
        }
    }
    bail!("managed harness executable is unavailable")
}

#[cfg(not(unix))]
pub async fn run(_launch: SupervisedLaunch, _cancelled: CancellationToken) -> Result<i32> {
    bail!("harness supervision requires Unix process ownership")
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "0199a213-81c0-7800-8aa1-bbab2a035a53";

    fn codex_refusal() -> Progress {
        let mut p = Progress::default();
        p.observe(
            Harness::Codex,
            format!(r#"{{"type":"thread.started","thread_id":"{ID}"}}"#).as_bytes(),
        );
        p.observe(Harness::Codex, br#"{"type":"turn.started"}"#);
        p.observe(Harness::Codex, br#"{"type":"turn.failed","error":{"message":"Server is temporarily limiting requests (not your usage limit). Please try again."}}"#);
        p
    }

    #[test]
    fn native_failure_matrix_fences_replay() {
        assert!(codex_refusal().can_continue());
        for event in [
            br#"{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"secret"}}"#.as_slice(),
            br#"{"type":"item.started","item":{"id":"item_2","type":"command_execution","command":"secret","status":"in_progress"}}"#,
            br#"{"type":"item.completed","item":{"id":"item_2","type":"file_change","changes":[],"status":"completed"}}"#,
            br#"{"type":"item.started","item":{"id":"item_3","type":"web_search"}}"#,
            br#"{"type":"future_event"}"#,
            b"truncated JSON",
            br#"{"type":"thread.started","thread_id":"not-a-native-id"}"#,
        ] {
            let mut p = codex_refusal();
            p.observe(Harness::Codex, event);
            assert!(!p.can_continue(), "event must remove replay authority");
        }
        let mut p = codex_refusal();
        p.observe(Harness::Codex, br#"{"type":"turn.failed","error":{"message":"stream disconnected before completion"}}"#);
        assert!(
            !p.can_continue(),
            "transport uncertainty cannot be retried by exit code"
        );
        let mut p = codex_refusal();
        p.failed = false;
        assert!(
            !p.can_continue(),
            "a crashed process without a native terminal has no retry proof"
        );
    }

    #[test]
    fn claude_native_error_requires_result_and_no_output() {
        let mut p = Progress::default();
        p.observe(
            Harness::Claude,
            format!(r#"{{"type":"system","subtype":"init","session_id":"{ID}"}}"#).as_bytes(),
        );
        p.observe(Harness::Claude, br#"{"type":"assistant","error":"rate_limit","message":{"content":[{"type":"text","text":"error diagnostic"}]}}"#);
        assert!(!p.can_continue());
        p.observe(Harness::Claude, format!(r#"{{"type":"result","subtype":"error_during_execution","is_error":true,"session_id":"{ID}"}}"#).as_bytes());
        assert!(p.can_continue());
        p.observe(Harness::Claude, br#"{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"tool_use"}}}"#);
        assert!(!p.can_continue());
    }

    #[test]
    fn backoff_is_capped_and_has_no_retry_count_terminal() {
        assert_eq!(backoff(1, 0), Duration::from_secs(1));
        assert_eq!(backoff(2, 0), Duration::from_secs(2));
        assert_eq!(backoff(u64::MAX, 500), Duration::from_millis(60_500));
        assert_ne!(backoff(3, 0), backoff(3, 17));
    }

    #[test]
    fn exact_native_resume_never_uses_last_or_shell() {
        for harness in [Harness::Codex, Harness::Claude] {
            let launch = SupervisedLaunch {
                client: ClientSpec {
                    harness,
                    bin: "/client".into(),
                    version: None,
                },
                root_args: vec![],
                env: vec![],
                cwd: "/workspace".into(),
                state_dir: "/metadata".into(),
                run_id: ID.into(),
                native_id: Some(ID.into()),
                resume_existing: false,
                prompt: "literal $(do-not-run) `do-not-run`".into(),
                on_identity: None,
                before_spawn: None,
            };
            let start = render_argv(&launch, None).unwrap();
            assert_eq!(start.last(), Some(&launch.prompt));
            let resumed = render_argv(&launch, Some(ID)).unwrap();
            assert!(resumed.iter().any(|arg| arg == ID));
            assert_eq!(resumed.last().map(String::as_str), Some(CONTINUATION));
            assert!(!resumed.iter().any(|arg| arg == "--last" || arg == "sh"));
            assert!(render_argv(&launch, Some("0199a213")).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn native_alias_and_run_share_one_kernel_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run.lock");
        let native = dir.path().join("native.lock");
        let owner = OwnerLock::acquire(&path).unwrap();
        let alias = owner.alias(&path, &native).unwrap();
        assert!(OwnerLock::acquire(&path).is_err());
        assert!(OwnerLock::acquire(&native).is_err());
        drop(owner);
        assert!(OwnerLock::acquire(&native).is_err());
        drop(alias);
        assert!(OwnerLock::acquire(&native).is_ok());
    }
}
