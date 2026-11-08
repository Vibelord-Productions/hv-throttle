//! Write-ahead tool-call evidence and bounded read capture.
//!
//! This is the gateway's terminal outbox seam. It stores only payload digests,
//! not arguments or results, so it can be replaced by the context-plane event
//! writer without changing dispatch ordering or exposing downstream secrets.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::protocol::canonical_digest;
use super::registry::EffectClass;

pub const CAPTURE_SCHEMA: &str = "throttle.tool-event";
pub const CAPTURE_VERSION: u32 = 1;
pub const DEFAULT_CAPTURE_QUEUE: usize = 1_024;
pub const MAX_CAPTURE_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ToolEventKind {
    ToolCall,
    ToolResult,
    CaptureGap,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WorkspaceStamp {
    pub alias: String,
    pub key_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ActorStamp {
    pub kind: String,
    pub id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ToolEvent {
    pub schema: String,
    pub version: u32,
    pub event_id: String,
    pub kind: ToolEventKind,
    pub sequence: u64,
    pub wall_ms: u64,
    pub canonical: String,
    pub wire_name: String,
    pub effect: EffectClass,
    pub authority: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorStamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub attachment: String,
    pub client_revision: String,
    pub server_revision: String,
    pub disclosure: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_request_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceStamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct EventContext {
    pub canonical: String,
    pub wire_name: String,
    pub effect: EffectClass,
    pub authority: String,
    pub actor: Option<ActorStamp>,
    pub session_id: Option<String>,
    pub grant_id: Option<String>,
    pub attachment: String,
    pub client_revision: String,
    pub server_revision: String,
    pub disclosure: String,
    pub definition_sha256: Option<String>,
    pub schema_sha256: Option<String>,
    pub workspace_request_sha256: Option<String>,
    pub workspace: Option<WorkspaceStamp>,
}

#[derive(Clone)]
pub struct CaptureLog {
    inner: Arc<CaptureInner>,
}

struct CaptureInner {
    path: PathBuf,
    file: Mutex<File>,
    reads: mpsc::Sender<ToolEvent>,
    dropped_reads: AtomicU64,
    sequence: AtomicU64,
    closed: AtomicBool,
    shutdown: CancellationToken,
    writer: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl CaptureLog {
    pub fn open(path: PathBuf, queue_capacity: usize) -> Result<Self> {
        if queue_capacity == 0 || queue_capacity > 65_536 {
            bail!("tool capture queue capacity is outside the bounded range");
        }
        let mut file = open_private_append(&path)?;
        let next_sequence = recover_mutation_terminals(&mut file)?;
        let (reads, mut receiver) = mpsc::channel::<ToolEvent>(queue_capacity);
        let shutdown = CancellationToken::new();
        let inner = Arc::new(CaptureInner {
            path,
            file: Mutex::new(file),
            reads,
            dropped_reads: AtomicU64::new(0),
            sequence: AtomicU64::new(next_sequence),
            closed: AtomicBool::new(false),
            shutdown: shutdown.clone(),
            writer: Mutex::new(None),
        });
        let writer_inner = Arc::clone(&inner);
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {
                        while let Ok(event) = receiver.try_recv() {
                            let inner = Arc::clone(&writer_inner);
                            let _ = tokio::task::spawn_blocking(move || inner.append(&event, false)).await;
                        }
                        break;
                    }
                    event = receiver.recv() => {
                        let Some(event) = event else { break; };
                        let inner = Arc::clone(&writer_inner);
                        let _ = tokio::task::spawn_blocking(move || inner.append(&event, false)).await;
                    }
                }
            }
        });
        *inner
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle);
        Ok(Self { inner })
    }

    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    pub fn next_sequence(&self) -> u64 {
        self.inner.sequence.fetch_add(1, Ordering::Relaxed)
    }

    pub async fn record_call(&self, context: &EventContext, arguments: &Value) -> Result<String> {
        let event_id = uuid::Uuid::new_v4().to_string();
        let event = self.event(
            event_id.clone(),
            ToolEventKind::ToolCall,
            context,
            Some(canonical_digest(arguments)?),
            None,
            None,
        );
        self.record(event, context.effect != EffectClass::Read)
            .await?;
        Ok(event_id)
    }

    pub async fn record_result(
        &self,
        event_id: String,
        context: &EventContext,
        result: Option<&Value>,
        outcome: &str,
    ) -> Result<()> {
        let event = self.event(
            event_id,
            ToolEventKind::ToolResult,
            context,
            result.map(canonical_digest).transpose()?,
            Some(outcome.to_owned()),
            None,
        );
        self.record(event, context.effect != EffectClass::Read)
            .await
    }

    pub async fn shutdown(&self) {
        if self.inner.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.inner.shutdown.cancel();
        let handle = self
            .inner
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
        let inner = Arc::clone(&self.inner);
        let _ = tokio::task::spawn_blocking(move || {
            inner
                .file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .sync_data()
        })
        .await;
    }

    async fn record(&self, mut event: ToolEvent, durable: bool) -> Result<()> {
        if self.inner.closed.load(Ordering::Acquire) {
            bail!("tool capture is closed");
        }
        if durable {
            let inner = Arc::clone(&self.inner);
            tokio::task::spawn_blocking(move || inner.append(&event, true))
                .await
                .context("tool capture writer panicked")??;
            return Ok(());
        }

        let dropped = self.inner.dropped_reads.swap(0, Ordering::AcqRel);
        if dropped > 0 {
            let mut gap = event.clone();
            gap.event_id = uuid::Uuid::new_v4().to_string();
            gap.kind = ToolEventKind::CaptureGap;
            gap.canonical = "throttle/capture_gap".to_owned();
            gap.wire_name = "capture_gap".to_owned();
            gap.attachment = "mixed".to_owned();
            gap.client_revision = "mixed".to_owned();
            gap.server_revision = "mixed".to_owned();
            gap.disclosure = "capture".to_owned();
            gap.workspace = None;
            gap.payload_sha256 = None;
            gap.outcome = None;
            gap.dropped = Some(dropped);
            // The event allocated the next sequence before we learned a gap
            // was pending. Give that position to the gap and advance the live
            // event so two appended records never claim the same sequence.
            event.sequence = self.next_sequence();
            if self.inner.reads.try_send(gap).is_err() {
                self.inner
                    .dropped_reads
                    .fetch_add(dropped, Ordering::AcqRel);
            }
        }
        if self.inner.reads.try_send(event).is_err() {
            self.inner.dropped_reads.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }

    fn event(
        &self,
        event_id: String,
        kind: ToolEventKind,
        context: &EventContext,
        payload_sha256: Option<String>,
        outcome: Option<String>,
        dropped: Option<u64>,
    ) -> ToolEvent {
        ToolEvent {
            schema: CAPTURE_SCHEMA.to_owned(),
            version: CAPTURE_VERSION,
            event_id,
            kind,
            sequence: self.next_sequence(),
            wall_ms: crate::state::now_ms_pub(),
            canonical: context.canonical.clone(),
            wire_name: context.wire_name.clone(),
            effect: context.effect,
            authority: context.authority.clone(),
            actor: context.actor.clone(),
            session_id: context.session_id.clone(),
            grant_id: context.grant_id.clone(),
            attachment: context.attachment.clone(),
            client_revision: context.client_revision.clone(),
            server_revision: context.server_revision.clone(),
            disclosure: context.disclosure.clone(),
            definition_sha256: context.definition_sha256.clone(),
            schema_sha256: context.schema_sha256.clone(),
            workspace_request_sha256: context.workspace_request_sha256.clone(),
            workspace: context.workspace.clone(),
            payload_sha256,
            outcome,
            dropped,
        }
    }
}

/// Repair one bounded crash tail and terminalize every durable mutation intent
/// that has no durable result. A write/exec call is fsync-appended before
/// downstream contact, so an unmatched intent on startup is exact evidence of
/// an unresolved terminal: it must become `unknown_outcome`, never be retried
/// or silently forgotten.
fn recover_mutation_terminals(file: &mut File) -> Result<u64> {
    let length = file.metadata()?.len();
    if length > MAX_CAPTURE_FILE_BYTES {
        bail!("tool capture outbox exceeds its bounded size ceiling");
    }
    file.rewind()?;
    let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
    file.take(MAX_CAPTURE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read tool capture outbox for recovery")?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CAPTURE_FILE_BYTES {
        bail!("tool capture outbox exceeds its bounded size ceiling");
    }

    // A crash may interrupt one append. A partial final record never crossed
    // the durable-return boundary, so truncate only that suffix. Interior
    // corruption is refused below rather than skipped.
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        let complete = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |position| position + 1);
        file.set_len(u64::try_from(complete).unwrap_or(0))?;
        file.sync_data()?;
        bytes.truncate(complete);
    }

    let mut maximum_sequence = 0_u64;
    let mut pending = BTreeMap::<String, ToolEvent>::new();
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let event: ToolEvent = serde_json::from_slice(line)
            .with_context(|| format!("tool capture outbox record {} is malformed", index + 1))?;
        if event.schema != CAPTURE_SCHEMA || event.version != CAPTURE_VERSION {
            bail!(
                "tool capture outbox record {} has unsupported schema/version",
                index + 1
            );
        }
        maximum_sequence = maximum_sequence.max(event.sequence);
        match event.kind {
            ToolEventKind::ToolCall if event.effect != EffectClass::Read => {
                pending.insert(event.event_id.clone(), event);
            }
            ToolEventKind::ToolResult => {
                pending.remove(&event.event_id);
            }
            ToolEventKind::ToolCall | ToolEventKind::CaptureGap => {}
        }
    }

    file.seek(std::io::SeekFrom::End(0))?;
    for (_, call) in pending {
        maximum_sequence = maximum_sequence
            .checked_add(1)
            .context("tool capture sequence exhausted during recovery")?;
        let terminal = ToolEvent {
            kind: ToolEventKind::ToolResult,
            sequence: maximum_sequence,
            wall_ms: crate::state::now_ms_pub(),
            payload_sha256: None,
            outcome: Some("unknown_outcome".to_owned()),
            dropped: None,
            ..call
        };
        let encoded = serde_json::to_vec(&terminal).context("encode recovered tool terminal")?;
        let addition = u64::try_from(encoded.len() + 1).unwrap_or(u64::MAX);
        if file.metadata()?.len().saturating_add(addition) > MAX_CAPTURE_FILE_BYTES {
            bail!("tool capture outbox has no room for recovered mutation terminal");
        }
        file.write_all(&encoded)?;
        file.write_all(b"\n")?;
        file.sync_data()?;
    }
    maximum_sequence
        .checked_add(1)
        .context("tool capture sequence exhausted")
}

impl CaptureInner {
    fn append(&self, event: &ToolEvent, durable: bool) -> Result<()> {
        let bytes = serde_json::to_vec(event).context("encode tool capture event")?;
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let length = file.metadata()?.len();
        let addition = u64::try_from(bytes.len() + 1).unwrap_or(u64::MAX);
        if length.saturating_add(addition) > MAX_CAPTURE_FILE_BYTES {
            bail!("tool capture outbox reached its bounded size ceiling");
        }
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        if durable {
            file.sync_data()?;
        }
        Ok(())
    }
}

fn open_private_append(path: &Path) -> Result<File> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create tool capture directory {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let file = std::fs::OpenOptions::new()
            .append(true)
            .read(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("open tool capture outbox {}", path.display()))?;
        if !file.metadata()?.is_file() {
            bail!("tool capture outbox is not a regular file");
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let file = std::fs::OpenOptions::new()
            .append(true)
            .read(true)
            .create(true)
            .open(path)
            .with_context(|| format!("open tool capture outbox {}", path.display()))?;
        if !file.metadata()?.is_file() {
            bail!("tool capture outbox is not a regular file");
        }
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(effect: EffectClass) -> EventContext {
        EventContext {
            canonical: "demo/tool".to_owned(),
            wire_name: "demo__tool".to_owned(),
            effect,
            authority: "default".to_owned(),
            actor: None,
            session_id: None,
            grant_id: None,
            attachment: "test".to_owned(),
            client_revision: "2024-11-05".to_owned(),
            server_revision: "2024-11-05".to_owned(),
            disclosure: "full".to_owned(),
            definition_sha256: Some("b".repeat(64)),
            schema_sha256: Some("c".repeat(64)),
            workspace_request_sha256: Some("d".repeat(64)),
            workspace: Some(WorkspaceStamp {
                alias: "calm-river-owl".to_owned(),
                key_sha256: "a".repeat(64),
            }),
        }
    }

    #[tokio::test]
    async fn mutation_call_is_durable_before_the_future_returns() {
        let root = std::env::temp_dir().join(format!("tool-capture-{}", uuid::Uuid::new_v4()));
        let path = root.join("outbox.jsonl");
        let log = CaptureLog::open(path.clone(), 4).unwrap();
        let id = log
            .record_call(&context(EffectClass::Write), &serde_json::json!({"x":1}))
            .await
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(&id));
        assert!(text.contains("tool_call"));
        assert!(
            !text.contains("\"x\":1"),
            "payload bytes must not enter the outbox"
        );
        log.shutdown().await;
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn secret_canary_never_enters_call_result_or_team_capture_bytes() {
        const SECRET: &str = "tool-secret-canary-do-not-persist";
        let root =
            std::env::temp_dir().join(format!("tool-capture-secret-{}", uuid::Uuid::new_v4()));
        let path = root.join("outbox.jsonl");
        let log = CaptureLog::open(path.clone(), 4).unwrap();
        let mut team = context(EffectClass::Write);
        team.authority = "550e8400-e29b-41d4-a716-446655440000".to_owned();
        team.actor = Some(ActorStamp {
            kind: "machine".to_owned(),
            id: "11111111-2222-4333-8444-555555555555".to_owned(),
        });
        team.session_id = Some("machine-session".to_owned());
        team.grant_id = Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned());
        let event_id = log
            .record_call(&team, &serde_json::json!({"token":SECRET}))
            .await
            .unwrap();
        log.record_result(
            event_id,
            &team,
            Some(&serde_json::json!({"error":SECRET})),
            "failed",
        )
        .await
        .unwrap();
        log.shutdown().await;

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(SECRET));
        let events = text
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| {
            event["authority"] == "550e8400-e29b-41d4-a716-446655440000"
                && event["actor"]["kind"] == "machine"
                && event["actor"]["id"] == "11111111-2222-4333-8444-555555555555"
                && event["session_id"] == "machine-session"
                && event["grant_id"] == "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        }));
        assert!(events.iter().all(|event| event["payload_sha256"]
            .as_str()
            .is_some_and(|value| value.len() == 64)));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn bounded_read_queue_emits_an_honest_gap() {
        let root = std::env::temp_dir().join(format!("tool-gap-{}", uuid::Uuid::new_v4()));
        let path = root.join("outbox.jsonl");
        let log = CaptureLog::open(path.clone(), 1).unwrap();
        for value in 0..100 {
            log.record_call(
                &context(EffectClass::Read),
                &serde_json::json!({"value":value}),
            )
            .await
            .unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        log.record_call(
            &context(EffectClass::Read),
            &serde_json::json!({"last":true}),
        )
        .await
        .unwrap();
        log.shutdown().await;
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("capture_gap"));
        let events = text
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let sequences = events
            .iter()
            .filter_map(|event| event.get("sequence").and_then(serde_json::Value::as_u64))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            sequences.len(),
            events.len(),
            "gap and live events must not reuse one sequence"
        );
        for gap in events.iter().filter(|event| event["kind"] == "capture_gap") {
            assert_eq!(gap["canonical"], "throttle/capture_gap");
            assert!(gap.get("workspace").is_none());
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn startup_recovers_unresolved_mutation_without_redispatch() {
        let root =
            std::env::temp_dir().join(format!("tool-terminal-recovery-{}", uuid::Uuid::new_v4()));
        let path = root.join("outbox.jsonl");
        let log = CaptureLog::open(path.clone(), 4).unwrap();
        let id = log
            .record_call(&context(EffectClass::Write), &serde_json::json!({"x":1}))
            .await
            .unwrap();
        log.shutdown().await;

        let reopened = CaptureLog::open(path.clone(), 4).unwrap();
        reopened.shutdown().await;
        let events = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<ToolEvent>(line).unwrap())
            .collect::<Vec<_>>();
        let matching = events
            .iter()
            .filter(|event| event.event_id == id)
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 2);
        assert_eq!(matching[0].kind, ToolEventKind::ToolCall);
        assert_eq!(matching[1].kind, ToolEventKind::ToolResult);
        assert_eq!(matching[1].outcome.as_deref(), Some("unknown_outcome"));
        assert!(matching[1].sequence > matching[0].sequence);

        // A second restart sees the recovered terminal and appends nothing.
        let before = std::fs::read(&path).unwrap();
        let reopened = CaptureLog::open(path.clone(), 4).unwrap();
        reopened.shutdown().await;
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(root);
    }
}
