//! The owner migration contract (`hypervibe.migration/1`, installer gate 3).
//!
//! The activation owner installs and updates every product, but never writes
//! another owner's storage. Each owner of durable state answers it through
//! its composition root, run as the owner's role user:
//!
//! ```text
//! <root> migration <compat|plan|backup|restore|cutover|apply|status|probe> --json
//!   stdin:  one MigrationRequest (at most 64 KiB)
//!   stdout: one result document (at most 1 MiB); nothing on exit 2
//!   exit:   0 done, 2 usage, 3 refused with nothing changed,
//!           4 outcome unknown, 5 needs a decision
//! ```
//!
//! These are the pure types of that internal protocol (no ActionIds): no
//! I/O, no clock. argv carries no secret and no path to a secret, and the
//! activation owner never holds an owner's keys or vault values. Backups stay
//! under the owner's custody, and restore checks run inside the owner.
//!
//! Rules the types carry:
//!
//! - **Bounded by construction.** Every field is an [`ident`](crate::ident)
//!   type, so a request fits [`MIGRATION_REQUEST_MAX_BYTES`] and a result
//!   fits [`MIGRATION_RESULT_MAX_BYTES`]; `tests/migration.rs` builds every
//!   document at its bounds and measures it. [`decode_request`] and
//!   [`decode_result`] refuse anything larger before parsing.
//! - **Unknown fields are refused** on every struct and every variant. Every
//!   variant is a struct variant (`Probe {}`), so the refusal binds.
//! - **`compat` is frozen.** Its request and [`CompatAnswer`] never gain or
//!   lose a field in any version, and an owner decodes a `compat` request of
//!   any `hypervibe.migration/<n>`. A version mismatch is then a clean exit 3
//!   with `contract_mismatch`, never exit 2. Every other op requires exactly
//!   [`MIGRATION_SCHEMA`].
//! - **`compat`, `status` and `probe` have no side effects.** They never
//!   migrate, stamp, create or take the writer lock. An owner that cannot yet
//!   look at its store that way answers `writer_schema: None` with
//!   [`Readability::Unknown`].
//! - **A serving open does not migrate behind the activation owner.** Until
//!   a root's serving open stops migrating, it declares every step
//!   `before_switch`.
//! - **Evidence is content-free.** Every `evidence`, `detail`, `observed` and
//!   `expected` value holds identifiers, counts, amounts and schema numbers
//!   only, never row content, user content or key material.
//! - **The exit code comes from the document.** Every result document has a
//!   pure [`MigrationResult::exit_code`]; [`reconcile_exit`] treats a process
//!   exit that disagrees as 4. Exit 5 has one producer: a
//!   [`StepOutcome::NeedsDecision`] at `apply`.
//! - **Step ids are derivable.** [`step_id`] gives `<store>@<to_schema>`, so
//!   an owner reconciles an unknown outcome from its own journal without the
//!   plan document.
//! - **Schema 0 is an absent store.** Creating it is a reversible `expand`
//!   step from 0 to 1, shown in the plan; nothing is created lazily. A store
//!   with no version marker on disk reads the missing marker as 1.
//! - **Confirming head is an explicit apply.** At a control chain's head,
//!   `plan` returns a zero-step plan. Setup then sends `apply` with that plan
//!   digest and `step_id(store, head)` under the same operation. The owner
//!   re-derives the zero-step plan, performs no migration or backup, and
//!   answers `already-applied` with the store identity. Other owners keep
//!   zero-step semantics; setup sends this confirm call only to the
//!   control-sqlite and control-postgres chains.
//!
//! ## Revisions
//!
//! - /1: published shape (A38, hypervibe PR 123), with `owner_epoch` additive.
//! - BEY-8166: `restore` (`MigrationOp::Restore`, `OpKind::Restore`), `StepResult::check_restore`, and `StoreStatus.content_digest`, additive; integration AR-3 12 Nov 2026.
//! - B3: `cutover` (`MigrationOp::Cutover`, `OpKind::Cutover`), [`cutover_step_id`] and `StepResult::check_cutover`, additive to /1 as `restore` was, with no contract version bump; Reactor and integration, 15 Nov 2026.
//! - H1 v2: `StoreStatus.owner_epoch` is `OwnerEpoch::NEVER_HELD` (0) for a store that exists but that no writer has taken; absent still means the owner could not read its record; integration ruling 12 Nov 2026.
//! - H1 v2, amended: a store absent at its path also reports `OwnerEpoch::NEVER_HELD`, beside `writer_schema` 0; a present store below the migration that brings its record never reports an epoch (its owner answers none or refuses the read); no member or constant moves; integration ruling 18 Nov 2026 (R307).
//!
//! Sources: the gate-3 contract proposal and the owners' declarations
//! (hv-service, Throttle, Lanes, Rocket!), pinned by integration's decision.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{ContractError, DoctorRow, DoctorState, Document, SetupOutcome, invalid, unique};
use crate::ident::{
    BoundError, BoundedVec, Digest, Id, LIST_MAX, Label, Name, Opaque, OperationId,
    PROMPT_OPTIONS_MAX, ShortText,
};
use crate::ports::store::{StoreCreation, StoreId};

macro_rules! migration_contract_version {
    () => {
        1
    };
}

/// Raised on a breaking change to these types. `compat` compares it first.
pub const MIGRATION_CONTRACT_VERSION: u32 = migration_contract_version!();
/// The schema every migration document names, from the same version.
pub const MIGRATION_SCHEMA: &str = concat!("hypervibe.migration/", migration_contract_version!());
const MIGRATION_SCHEMA_PREFIX: &str = "hypervibe.migration/";

/// The most stdin may carry.
pub const MIGRATION_REQUEST_MAX_BYTES: usize = 64 * 1024;
/// The most stdout may carry.
pub const MIGRATION_RESULT_MAX_BYTES: usize = 1024 * 1024;
/// The number of [`Composition`] values; a row's list never repeats one.
pub const COMPOSITION_COUNT: usize = 12;
/// Evidence references on one probe row.
pub const PROBE_EVIDENCE_MAX: usize = 4;

/// The opening word of the detail of a cutover refusal past the fence: a
/// state for a person to decide, where an earlier run may have placed the
/// target. It is a reader's handle until [`RefusalReason`] carries the
/// reason. Read a detail with [`cutover_refusal_is_ambiguous_store`].
pub const CUTOVER_AMBIGUOUS_STORE: &str = "ambiguous_store";

/// Whether a cutover refusal's detail opens with
/// [`CUTOVER_AMBIGUOUS_STORE`] before its first colon.
pub fn cutover_refusal_is_ambiguous_store(detail: &str) -> bool {
    detail
        .split_once(':')
        .is_some_and(|(word, _)| word == CUTOVER_AMBIGUOUS_STORE)
}

/// The opening word of the detail of a cutover refusal made by the owner's
/// probe before anything moves: this host's kernel names no peer program, or
/// a program the target set records is not the installed file (A5-1 of the
/// cutover switch; integration's ruling of 19 November 2026). It travels
/// under [`RefusalReason::PreconditionFailed`] and is a reader's handle until
/// [`RefusalReason`] carries the reason. Read a detail with
/// [`cutover_refusal_is_peer_admission_unavailable`].
pub const CUTOVER_PEER_ADMISSION_UNAVAILABLE: &str = "peer_admission_unavailable";

/// Whether a cutover refusal's detail opens with
/// [`CUTOVER_PEER_ADMISSION_UNAVAILABLE`] before its first colon.
pub fn cutover_refusal_is_peer_admission_unavailable(detail: &str) -> bool {
    detail
        .split_once(':')
        .is_some_and(|(word, _)| word == CUTOVER_PEER_ADMISSION_UNAVAILABLE)
}

/// The version a migration schema string names, if it is one.
pub fn schema_version(schema: &str) -> Option<u32> {
    let digits = schema.strip_prefix(MIGRATION_SCHEMA_PREFIX)?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The step id of the step that moves `store` to `to_schema`:
/// `<store>@<to_schema>`. Re-planning gives the same id.
pub fn step_id(store: &Id, to_schema: u64) -> Result<Id, BoundError> {
    Id::new(&format!("{}@{to_schema}", store.as_str()))
}

/// The cutover's step id, `<store>@cutover`, built like restore's: a
/// location change has no target schema.
pub fn cutover_step_id(store: &Id) -> Result<Id, BoundError> {
    Id::new(&format!("{}@cutover", store.as_str()))
}

/// The path of an owner's backup copy of one store, under `home`:
/// `state/<state_dir>/backup/<operation_id>/<store>.sqlite` (row 5a-17 C2,
/// rocket-review's final word). The ONE rule: the owner that writes the copy
/// and the activation that checks it both call it, so there is no second
/// spelling and no path on the wire. `state_dir` is the owner's declared
/// state directory and `store` its store id, each 1 to 64 bytes of `a`-`z`,
/// `0`-`9` and `-`, so neither can name `..`, a separator, a dot or a control
/// character; the operation id is a canonical UUIDv7 by its own type.
pub fn owner_backup_copy(
    home: &std::path::Path,
    state_dir: &str,
    operation_id: &OperationId,
    store: &Id,
) -> Result<std::path::PathBuf, BackupPathError> {
    if !is_path_segment(state_dir) {
        return Err(BackupPathError::StateDir);
    }
    if !is_path_segment(store.as_str()) {
        return Err(BackupPathError::Store);
    }
    Ok(home
        .join("state")
        .join(state_dir)
        .join("backup")
        .join(operation_id.as_str())
        .join(format!("{}.sqlite", store.as_str())))
}

/// One segment of an owner's backup path: 1 to 64 bytes of `a`-`z`, `0`-`9`
/// and `-`.
fn is_path_segment(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Why [`owner_backup_copy`] refused to name a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupPathError {
    /// The state directory is not 1 to 64 bytes of `a`-`z`, `0`-`9` and `-`.
    StateDir,
    /// The store is not 1 to 64 bytes of `a`-`z`, `0`-`9` and `-`.
    Store,
}

/// What the one byte rule read from an owner's plaintext backup copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqliteCopy {
    /// Bytes per page, 512 to 65536.
    pub page_size: u32,
    /// The pages the header counts; with the page size, the file's length.
    pub pages: u32,
}

/// Why [`sqlite_copy_form`] refused a copy, by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyFormRefusal {
    /// Shorter than the 100-byte header, or without SQLite's magic.
    NotSqlite,
    /// The page size is not a power of two from 512 to 65536.
    PageSize,
    /// The header's journal-mode bytes name a WAL, so commits may stand
    /// outside the file.
    JournalMode,
    /// The page count times the page size is not the file's length.
    Length,
    /// The page count is not valid for the header's change counter.
    PageCountStale,
}

/// The ONE byte rule for an owner's plaintext backup copy (VIBE-4031, option
/// (b)): the copy is the one file [`owner_backup_copy`] names, and it stands
/// alone. The owner that writes it judges it before it gives its evidence,
/// and the activation that proves it judges the same bytes, so neither keeps
/// a second reading. It reads only the 100-byte header and the length:
///
/// * SQLite's magic, `SQLite format 3` and a zero byte;
/// * a page size that is a power of two from 512 to 65536 (1 is 65536);
/// * both journal-mode bytes (18 and 19) are 1, the rollback form. A copy
///   whose header names a WAL may have had commits in a `-wal` file that
///   was not copied; no `-wal`, `-shm` or `-journal` file beside the copy is
///   part of it, and its digest is over this file's bytes alone;
/// * the page count is valid for the header's change counter, and the page
///   count times the page size is the file's length.
///
/// `VACUUM INTO` writes this form. A file copy after a TRUNCATE checkpoint,
/// or the online backup API, keeps the WAL bytes of its source, so the owner
/// sets the copy's journal mode to DELETE before it digests the copy. An
/// encrypted store's copy is ciphertext from its first byte, so this rule
/// does not read it; its owner's restore check, run with the key, does.
pub fn sqlite_copy_form(bytes: &[u8]) -> Result<SqliteCopy, CopyFormRefusal> {
    const MAGIC: &[u8; 16] = b"SQLite format 3\0";
    let header = bytes.get(..100).ok_or(CopyFormRefusal::NotSqlite)?;
    if &header[..16] != MAGIC {
        return Err(CopyFormRefusal::NotSqlite);
    }
    let page_size = match u16::from_be_bytes([header[16], header[17]]) {
        1 => 65536,
        size if size >= 512 && size.is_power_of_two() => u32::from(size),
        _ => return Err(CopyFormRefusal::PageSize),
    };
    if header[18] != 1 || header[19] != 1 {
        return Err(CopyFormRefusal::JournalMode);
    }
    let word = |at: usize| {
        u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    if word(92) != word(24) {
        return Err(CopyFormRefusal::PageCountStale);
    }
    let pages = word(28);
    if u64::from(pages) * u64::from(page_size) != bytes.len() as u64 {
        return Err(CopyFormRefusal::Length);
    }
    Ok(SqliteCopy { page_size, pages })
}

/// A migration file's digest, as an owner's journal records it and a release
/// manifest names it: the SHA-256 of the file's text with every `\r\n` read
/// as `\n`, in bare lowercase hex (64 characters, no `sha256:` prefix). A
/// checkout that converts line endings digests the same file to the same
/// value, so it never reads a store as drifted; a lone `\r` is text. This is
/// hv_control's one spelling in both dialects, its SQLite
/// `migrations.sha256` and its PostgreSQL `hv_control.schema_migrations.sha256`.
/// A journal whose owner records the exact bytes (the donor's) does not use it.
pub fn migration_sha256(text: impl AsRef<[u8]>) -> String {
    let text = text.as_ref();
    let mut hasher = Sha256::new();
    let mut start = 0;
    for (index, pair) in text.windows(2).enumerate() {
        if pair == b"\r\n" {
            hasher.update(&text[start..index]);
            start = index + 1;
        }
    }
    hasher.update(&text[start..]);
    hex::encode(hasher.finalize())
}

fn check_schema(
    document: &'static str,
    found: &str,
    any_version: bool,
) -> Result<(), ContractError> {
    let accepted = if any_version {
        schema_version(found).is_some()
    } else {
        found == MIGRATION_SCHEMA
    };
    if accepted {
        Ok(())
    } else {
        Err(ContractError::Schema {
            document,
            expected: MIGRATION_SCHEMA,
            found: found.to_owned(),
        })
    }
}

// ------------------------------------------------------------------ request

/// stdin of every `<root> migration <op> --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationRequest {
    /// [`MIGRATION_SCHEMA`]; for `compat`, any `hypervibe.migration/<n>`.
    pub schema: String,
    /// The activation operation, kept across resumes.
    pub operation_id: OperationId,
    /// `StateOwner.store`, for example `control-sqlite`.
    pub store: Id,
    pub op: MigrationOp,
}

/// The operation a request asks for. Optional fields may be omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum MigrationOp {
    /// Frozen across versions: the contract handshake, plus whether a reader
    /// with `reader_range` can read the store as it stands (rollback
    /// eligibility).
    Compat {
        contract_version: u32,
        reader_range: Option<ReaderRange>,
    },
    /// A dry run to `to_schema`.
    Plan { to_schema: u64 },
    /// Back up before the irreversible boundary, bound to the plan it serves.
    Backup { plan_digest: Digest },
    /// Restore the store from a reference the owner's own `backup` produced,
    /// never a caller path, with the writer role stopped. The answer is a
    /// [`StepResult`] with step id `<store>@restore`: exit 0 means applied or
    /// already applied, exit 3 refused, and exit 4 unknown. Restore never
    /// returns `NeedsDecision`; exit 5 keeps its one producer, `apply`.
    Restore { plan_digest: Digest, backup: Opaque },
    /// Move the local control store under its new owner (B3): the new
    /// generation's owner takes the file from the old owner's folder, with
    /// backup evidence first, and leaves the old owner its moved marker. The
    /// owner derives both paths from its layout; the request names none. The
    /// answer is a [`StepResult`] with step id `<store>@cutover`
    /// ([`cutover_step_id`]): exit 0 means applied or already applied (an
    /// identical repeat under the same operation), exit 3 refused with
    /// nothing moved, and exit 4 unknown. Cutover never returns
    /// `NeedsDecision`; exit 5 keeps its one producer, `apply`. An owner from
    /// before this op refuses it as unknown (exit 2); activation sends it only
    /// to the release that serves it.
    Cutover {},
    /// One step, idempotent by `step_id`. `answer` replies to a
    /// [`StepOutcome::NeedsDecision`] under the same operation and step.
    Apply {
        plan_digest: Digest,
        step_id: Id,
        answer: Option<DecisionAnswer>,
    },
    /// Read only. `store_copy` is a reference the owner's own `backup`
    /// produced (a restore check), never a path the caller supplies.
    Status { store_copy: Option<Opaque> },
    /// Read only: the owner's `doctor/1` rows.
    Probe {},
}

impl MigrationOp {
    pub fn kind(&self) -> OpKind {
        match self {
            Self::Compat { .. } => OpKind::Compat,
            Self::Plan { .. } => OpKind::Plan,
            Self::Backup { .. } => OpKind::Backup,
            Self::Restore { .. } => OpKind::Restore,
            Self::Cutover {} => OpKind::Cutover,
            Self::Apply { .. } => OpKind::Apply,
            Self::Status { .. } => OpKind::Status,
            Self::Probe {} => OpKind::Probe,
        }
    }
}

/// The operation names of the grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpKind {
    Compat,
    Plan,
    Backup,
    Restore,
    Cutover,
    Apply,
    Status,
    Probe,
}

/// The writer schemas a reader can read: an inclusive range, and whether it
/// also reads a store that is ahead of `max` by `expand` steps only (Lanes'
/// expand-ahead tolerance). The owner, which knows its steps above `max`,
/// answers with [`ReaderRange::admits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReaderRange {
    pub min: u64,
    pub max: u64,
    pub tolerates_expand_ahead: bool,
}

impl ReaderRange {
    /// Whether this reader reads a store at `writer_schema`.
    /// `expand_only_above_max` is the owner's fact: every step from `max` to
    /// `writer_schema` is an `expand` step that is not the boundary.
    pub fn admits(self, writer_schema: u64, expand_only_above_max: bool) -> bool {
        if writer_schema < self.min {
            return false;
        }
        writer_schema <= self.max || (self.tolerates_expand_ahead && expand_only_above_max)
    }
}

/// The person's answer to a decision: one of the offered option ids. Who
/// answered stays in the activation receipt and never reaches the owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionAnswer {
    pub option_id: Id,
}

impl Document for MigrationRequest {
    const NAME: &'static str = "migration request";
    const SCHEMA: &'static str = MIGRATION_SCHEMA;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn check(&self) -> Result<(), ContractError> {
        check_schema(Self::NAME, &self.schema, self.op.kind() == OpKind::Compat)?;
        self.check_structure()
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        if let MigrationOp::Compat {
            reader_range: Some(range),
            ..
        } = &self.op
            && range.min > range.max
        {
            return Err(invalid(
                Self::NAME,
                format!("reader range {}..={} is empty", range.min, range.max),
            ));
        }
        Ok(())
    }
}

/// Decode and check one request from stdin, refusing more than
/// [`MIGRATION_REQUEST_MAX_BYTES`] before parsing.
pub fn decode_request(bytes: &[u8]) -> Result<MigrationRequest, ContractError> {
    let request: MigrationRequest =
        decode_bounded(MigrationRequest::NAME, bytes, MIGRATION_REQUEST_MAX_BYTES)?;
    request.check()?;
    Ok(request)
}

/// Decode and check one result document from stdout, refusing more than
/// [`MIGRATION_RESULT_MAX_BYTES`] before parsing.
pub fn decode_result<T: MigrationResult>(bytes: &[u8]) -> Result<T, ContractError> {
    let document: T = decode_bounded(T::NAME, bytes, MIGRATION_RESULT_MAX_BYTES)?;
    document.check()?;
    Ok(document)
}

fn decode_bounded<T: DeserializeOwned>(
    document: &'static str,
    bytes: &[u8],
    max: usize,
) -> Result<T, ContractError> {
    if bytes.len() > max {
        return Err(invalid(
            document,
            format!("{} bytes; at most {max} are read", bytes.len()),
        ));
    }
    serde_json::from_slice(bytes).map_err(|e| invalid(document, e.to_string()))
}

// ------------------------------------------------------------------ results

/// A result document on stdout.
pub trait MigrationResult: Document + DeserializeOwned {
    fn operation_id(&self) -> &OperationId;
    /// The store it answers for; `None` only for a root-wide probe.
    fn store(&self) -> Option<&Id>;
    /// The operation it answers.
    fn answers_op(&self) -> OpKind;
    /// The exit code this document requires.
    fn exit_code(&self) -> u8;

    /// Rules beyond operation, store and op (a step result names the
    /// requested step).
    fn answers_detail(&self, _request: &MigrationRequest) -> Result<(), ContractError> {
        Ok(())
    }

    /// Whether it answers `request`: the same operation, store and op.
    fn answers(&self, request: &MigrationRequest) -> Result<(), ContractError> {
        if self.operation_id() != &request.operation_id {
            return Err(invalid(
                Self::NAME,
                format!(
                    "answers operation {}, not {}",
                    self.operation_id(),
                    request.operation_id
                ),
            ));
        }
        if let Some(store) = self.store()
            && store != &request.store
        {
            return Err(invalid(
                Self::NAME,
                format!("answers store {store}, not {}", request.store),
            ));
        }
        if self.answers_op() != request.op.kind() {
            return Err(invalid(
                Self::NAME,
                format!(
                    "answers {:?}, but the request is {:?}",
                    self.answers_op(),
                    request.op.kind()
                ),
            ));
        }
        self.answers_detail(request)
    }
}

/// The exit the activation owner records for a call: the document's code
/// when the process agrees with it, 2 for a usage exit with no document, and
/// otherwise 4 (unknown). The process exit alone is never trusted.
pub fn reconcile_exit(process_exit: i32, document_exit: Option<u8>) -> u8 {
    match document_exit {
        None if process_exit == i32::from(SetupOutcome::EXIT_USAGE) => SetupOutcome::EXIT_USAGE,
        Some(code) if code != SetupOutcome::EXIT_USAGE && i32::from(code) == process_exit => code,
        _ => SetupOutcome::EXIT_UNKNOWN,
    }
}

macro_rules! migration_document {
    ($type:ty, $name:literal, any_version: $any:expr) => {
        impl Document for $type {
            const NAME: &'static str = $name;
            const SCHEMA: &'static str = MIGRATION_SCHEMA;

            fn schema(&self) -> &str {
                &self.schema
            }

            fn check(&self) -> Result<(), ContractError> {
                check_schema(Self::NAME, &self.schema, $any)?;
                self.check_structure()
            }

            fn check_structure(&self) -> Result<(), ContractError> {
                self.check_document()
            }
        }
    };
}

/// The answer to `compat`. Frozen across versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatAnswer {
    pub schema: String,
    pub operation_id: OperationId,
    pub store: Id,
    /// The owner's contract version.
    pub contract_version: u32,
    /// False refuses before any plan (exit 3).
    pub contract_ok: bool,
    /// The store as it stands. `Some(0)` is an absent store; `None` means the
    /// owner cannot read its schema (a key unavailable, no side-effect-free
    /// look yet), which is never green or rollback-eligible.
    pub writer_schema: Option<u64>,
    /// The answer to `reader_range`, when it was asked.
    pub readability: Option<Readability>,
}

/// Whether a reader can read the store as it stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Readability {
    Readable {},
    /// The reader opens the store but misreads part of it (for example, a
    /// reader older than typed receipts). Never rollback-eligible.
    ReadableWithLoss {
        lost: BoundedVec<Id, LIST_MAX>,
    },
    Unreadable {
        writer_schema: u64,
    },
    /// Never rollback-eligible.
    Unknown {
        detail: ShortText,
    },
}

impl Readability {
    /// Only `readable` permits a rollback without a restore.
    pub fn rollback_eligible(&self) -> bool {
        matches!(self, Self::Readable {})
    }
}

impl CompatAnswer {
    /// Whether this store permits rolling back to the asked reader.
    pub fn rollback_eligible(&self) -> bool {
        self.contract_ok
            && self.writer_schema.is_some()
            && self
                .readability
                .as_ref()
                .is_some_and(Readability::rollback_eligible)
    }

    fn check_document(&self) -> Result<(), ContractError> {
        if self.writer_schema.is_none()
            && let Some(readability) = &self.readability
            && !matches!(readability, Readability::Unknown { .. })
        {
            return Err(invalid(
                Self::NAME,
                "a store whose schema cannot be read answers readability unknown",
            ));
        }
        if let Some(Readability::ReadableWithLoss { lost }) = &self.readability {
            if lost.is_empty() {
                return Err(invalid(Self::NAME, "readable-with-loss names what is lost"));
            }
            unique(Self::NAME, "lost item", lost.iter().map(Id::as_str))?;
        }
        Ok(())
    }
}

migration_document!(CompatAnswer, "compat answer", any_version: true);

impl MigrationResult for CompatAnswer {
    fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }
    fn store(&self) -> Option<&Id> {
        Some(&self.store)
    }
    fn answers_op(&self) -> OpKind {
        OpKind::Compat
    }
    fn exit_code(&self) -> u8 {
        if self.contract_ok {
            SetupOutcome::EXIT_READY
        } else {
            SetupOutcome::EXIT_REFUSED_UNCHANGED
        }
    }
}

/// The answer to `plan`: the ordered steps from the store's schema to the
/// target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationPlan {
    pub schema: String,
    pub operation_id: OperationId,
    pub store: Id,
    pub from_schema: u64,
    pub to_schema: u64,
    /// Contiguous from `from_schema` to `to_schema`. One plan moves a store
    /// at most [`LIST_MAX`] versions; a longer path ships a squashed step.
    pub steps: BoundedVec<MigrationStep, LIST_MAX>,
    pub preconditions: BoundedVec<Precondition, LIST_MAX>,
    /// [`MigrationPlan::path_digest`]: `backup` and `apply` bind to it.
    pub plan_digest: Digest,
}

/// One migration step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationStep {
    /// Always [`step_id`]`(store, to_schema)`.
    pub step_id: Id,
    pub from_schema: u64,
    pub to_schema: u64,
    pub kind: StepKind,
    pub reversible: bool,
    /// The first step a release older than this one cannot read past. A
    /// plan has at most one; a store with none is allowed.
    pub irreversible_boundary: bool,
    /// True at and after the boundary, and on any non-reversible step.
    pub backup_required: bool,
    pub bound: StepBound,
    /// Must run before the generation switch, even after the boundary.
    pub before_switch: bool,
    pub serving: Serving,
}

/// What a step does to old readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepKind {
    /// Adds without breaking old readers. It may still be the boundary when
    /// old readers refuse a newer version number.
    Expand,
    /// Rewrites values.
    Data,
    /// Removes what old readers need.
    Contract,
    /// Changes no shape but raises the version stamp, so older readers
    /// refuse the store after it. Never reversible.
    Stamp,
}

/// Whether the role's serving process must be stopped for a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Serving {
    /// The activation owner drains the role first; `apply` refuses with
    /// `open-writer` while a writer is open.
    MustStop,
    /// The step runs beside serving (for example, under a PostgreSQL
    /// migration advisory lock).
    MayRun,
}

/// An upper bound the activation owner uses to decide whether a step runs
/// now or waits for an idle window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepBound {
    pub seconds: Option<u64>,
    pub bytes: Option<u64>,
    /// Files touched, for stores made of many small files.
    pub files: Option<u64>,
}

/// What must hold before the first step, with content-free evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Precondition {
    pub id: Id,
    pub holds: bool,
    pub evidence: ShortText,
}

#[derive(Serialize)]
struct PlanPath<'a> {
    store: &'a Id,
    from_schema: u64,
    to_schema: u64,
    steps: &'a BoundedVec<MigrationStep, LIST_MAX>,
}

impl MigrationPlan {
    /// The SHA-256 of the canonical JSON of the store, the schemas and the
    /// steps: what `backup` and `apply` rely on. Preconditions are evidence
    /// at planning time and are not part of it, so re-planning the same path
    /// keeps the digest.
    pub fn path_digest(&self) -> Digest {
        let canonical = serde_json::to_vec(&PlanPath {
            store: &self.store,
            from_schema: self.from_schema,
            to_schema: self.to_schema,
            steps: &self.steps,
        })
        .expect("a plan path always serializes");
        Digest::new(&format!(
            "sha256:{}",
            hex::encode(Sha256::digest(canonical))
        ))
        .expect("a SHA-256 digest is a payload digest")
    }

    /// The step `step_id` names.
    pub fn step(&self, step_id: &Id) -> Option<&MigrationStep> {
        self.steps.iter().find(|s| &s.step_id == step_id)
    }

    /// The index of the boundary step, if any.
    pub fn boundary(&self) -> Option<usize> {
        self.steps.iter().position(|s| s.irreversible_boundary)
    }

    /// How many leading steps run before the generation switch: every step
    /// when there is no boundary, otherwise the steps before it plus the
    /// `before_switch` steps that follow without a gap.
    pub fn pre_switch_steps(&self) -> usize {
        match self.boundary() {
            None => self.steps.len(),
            Some(boundary) => {
                boundary
                    + self.steps[boundary..]
                        .iter()
                        .take_while(|s| s.before_switch)
                        .count()
            }
        }
    }

    fn check_document(&self) -> Result<(), ContractError> {
        let name = Self::NAME;
        if self.from_schema > self.to_schema {
            return Err(invalid(
                name,
                format!(
                    "plans from {} down to {}; a store only moves forward",
                    self.from_schema, self.to_schema
                ),
            ));
        }
        if self.steps.is_empty() != (self.from_schema == self.to_schema) {
            return Err(invalid(
                name,
                "a plan has steps exactly when it moves the store",
            ));
        }
        let mut at = self.from_schema;
        for step in &self.steps {
            if step.from_schema != at || step.to_schema <= step.from_schema {
                return Err(invalid(
                    name,
                    format!(
                        "step {} moves {} to {}; the next step must move {at} forward",
                        step.step_id, step.from_schema, step.to_schema
                    ),
                ));
            }
            let expected = step_id(&self.store, step.to_schema)
                .map_err(|e| invalid(name, format!("step id: {e}")))?;
            if step.step_id != expected {
                return Err(invalid(
                    name,
                    format!("step {} must be named {expected}", step.step_id),
                ));
            }
            if step.kind == StepKind::Stamp && step.reversible {
                return Err(invalid(
                    name,
                    format!("stamp step {} is never reversible", step.step_id),
                ));
            }
            at = step.to_schema;
        }
        if at != self.to_schema {
            return Err(invalid(
                name,
                format!("the steps end at {at}, not {}", self.to_schema),
            ));
        }
        if self
            .steps
            .iter()
            .filter(|s| s.irreversible_boundary)
            .count()
            > 1
        {
            return Err(invalid(
                name,
                "a plan has at most one irreversible boundary",
            ));
        }
        let boundary = self.boundary().unwrap_or(self.steps.len());
        for (index, step) in self.steps.iter().enumerate() {
            if index >= boundary && !step.backup_required {
                return Err(invalid(
                    name,
                    format!(
                        "step {} is at or after the boundary and needs a backup",
                        step.step_id
                    ),
                ));
            }
            if index < boundary {
                if matches!(step.kind, StepKind::Contract | StepKind::Stamp) {
                    return Err(invalid(
                        name,
                        format!(
                            "{:?} step {} comes before the boundary; it is the boundary",
                            step.kind, step.step_id
                        ),
                    ));
                }
                if !step.reversible && !step.backup_required {
                    return Err(invalid(
                        name,
                        format!("non-reversible step {} needs a backup", step.step_id),
                    ));
                }
            }
        }
        let pre_switch = self.pre_switch_steps();
        if let Some(late) = self.steps[pre_switch..].iter().find(|s| s.before_switch) {
            return Err(invalid(
                name,
                format!(
                    "before-switch step {} follows a step that runs after the switch",
                    late.step_id
                ),
            ));
        }
        unique(
            name,
            "precondition",
            self.preconditions.iter().map(|p| p.id.as_str()),
        )?;
        let digest = self.path_digest();
        if self.plan_digest != digest {
            return Err(invalid(
                name,
                format!(
                    "plan digest is {}, the path digests to {digest}",
                    self.plan_digest
                ),
            ));
        }
        Ok(())
    }
}

migration_document!(MigrationPlan, "migration plan", any_version: false);

impl MigrationResult for MigrationPlan {
    fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }
    fn store(&self) -> Option<&Id> {
        Some(&self.store)
    }
    fn answers_op(&self) -> OpKind {
        OpKind::Plan
    }
    fn exit_code(&self) -> u8 {
        SetupOutcome::EXIT_READY
    }
}

/// The answer to `backup`. The owner wrote the copy under its own custody
/// and checked it; the activation owner records the reference, never values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupEvidence {
    pub schema: String,
    pub operation_id: OperationId,
    pub store: Id,
    pub plan_digest: Digest,
    /// Resolves only inside the owner, e.g. `backup:control-sqlite/<op>`.
    pub reference: Opaque,
    pub method: BackupMethod,
    /// Over the stored bytes of the ONE copy file [`owner_backup_copy`] names
    /// (ciphertext for an encrypted store), so the copy can be re-verified
    /// without a key. A plaintext copy passes [`sqlite_copy_form`]; nothing
    /// beside the file, a `-wal`, a `-shm` or key material, is part of it.
    /// Absent only for a provider snapshot (VIBE-4031, option (b)).
    pub digest: Option<Digest>,
    /// Absent only for a provider snapshot.
    pub bytes: Option<u64>,
    /// Run by the owner, which holds any key.
    pub restore_check: RestoreCheck,
    /// Classes of the store declared never backed up (for example
    /// `scrollback`), by class id. The restore check does not depend on them.
    pub excluded: BoundedVec<Id, LIST_MAX>,
}

/// How the copy was taken, so its digest names a consistent snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BackupMethod {
    /// A file copy after a TRUNCATE checkpoint; `wal_pages` is 0.
    FileCopyAfterTruncate {
        wal_pages: u64,
    },
    SqliteBackupApi {},
    PgDump {},
    ProviderSnapshot {},
}

/// The owner's check of a restored copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreCheck {
    /// False when any invariant fails.
    pub ok: bool,
    pub observed_writer_schema: u64,
    /// Typed invariants computed on the copy (for money stores, for example
    /// `settled_micros_conserved`). `status` with `store_copy` reruns them.
    pub invariants: BoundedVec<Invariant, LIST_MAX>,
    /// Identifiers and counts only.
    pub evidence: ShortText,
}

/// One invariant, with content-free observed and expected values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invariant {
    pub id: Id,
    pub holds: bool,
    pub observed: Option<Label>,
    pub expected: Option<Label>,
}

impl RestoreCheck {
    fn check(&self, document: &'static str) -> Result<(), ContractError> {
        if self.ok
            && let Some(failed) = self.invariants.iter().find(|i| !i.holds)
        {
            return Err(invalid(
                document,
                format!("the restore check is ok, but invariant {} fails", failed.id),
            ));
        }
        unique(
            document,
            "invariant",
            self.invariants.iter().map(|i| i.id.as_str()),
        )
    }
}

impl BackupEvidence {
    /// Whether this backup lets `apply` run `plan`'s first backed-up step:
    /// the same operation, store and plan, and a restore check that observed
    /// the schema that step starts from. The activation owner's rule.
    pub fn covers(&self, plan: &MigrationPlan) -> Result<(), ContractError> {
        let name = Self::NAME;
        if self.operation_id != plan.operation_id
            || self.store != plan.store
            || self.plan_digest != plan.plan_digest
        {
            return Err(invalid(
                name,
                "it backs up another operation, store or plan",
            ));
        }
        if let Some(first) = plan.steps.iter().find(|s| s.backup_required)
            && self.restore_check.observed_writer_schema != first.from_schema
        {
            return Err(invalid(
                name,
                format!(
                    "the restored copy is at schema {}, but step {} starts at {}",
                    self.restore_check.observed_writer_schema, first.step_id, first.from_schema
                ),
            ));
        }
        Ok(())
    }

    fn check_document(&self) -> Result<(), ContractError> {
        let name = Self::NAME;
        if !self.restore_check.ok {
            return Err(invalid(
                name,
                "a backup whose restore check fails is refused as backup-unverified",
            ));
        }
        self.restore_check.check(name)?;
        let snapshot = matches!(self.method, BackupMethod::ProviderSnapshot {});
        if !snapshot && (self.digest.is_none() || self.bytes.is_none()) {
            return Err(invalid(
                name,
                "only a provider snapshot may omit its digest and size",
            ));
        }
        if let BackupMethod::FileCopyAfterTruncate { wal_pages } = self.method
            && wal_pages != 0
        {
            return Err(invalid(
                name,
                format!("{wal_pages} WAL pages remained; the copy is not consistent"),
            ));
        }
        unique(name, "excluded class", self.excluded.iter().map(Id::as_str))
    }
}

migration_document!(BackupEvidence, "backup evidence", any_version: false);

impl MigrationResult for BackupEvidence {
    fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }
    fn store(&self) -> Option<&Id> {
        Some(&self.store)
    }
    fn answers_op(&self) -> OpKind {
        OpKind::Backup
    }
    fn exit_code(&self) -> u8 {
        SetupOutcome::EXIT_READY
    }
}

/// The answer to `apply`. `store` names the migration chain, such as
/// `control-postgres`; `store_identity.store_id` names the configured instance.
/// `store_identity` is always present, as an object or `null` (FC-T1).
/// `outcome` reports only whether this call applied the migration step or the
/// journal already had it. An object reports the identity at the control
/// chain's head, including when this call repairs a missing identity or reuses
/// an existing one. Other owners and steps report `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepResult {
    pub schema: String,
    pub operation_id: OperationId,
    pub store: Id,
    pub step_id: Id,
    pub outcome: StepOutcome,
    /// The identity at head, or `null` when this step does not report one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub store_identity: Option<StoreIdentityResult>,
}

/// The store identity established or reused by a successful apply at head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreIdentityResult {
    /// The configured store instance id; `StepResult.store` names its chain.
    pub store_id: StoreId,
    /// The 128-bit identity, encoded as 32 lowercase hexadecimal characters.
    pub creation: StoreCreation,
    /// True only when this call inserted the identity row.
    pub created: bool,
}

/// What one step did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StepOutcome {
    /// Exit 0; `writer_schema` is the step's `to_schema`.
    Applied { writer_schema: u64 },
    /// Exit 0; `writer_schema` is at or above the step's `to_schema`.
    AlreadyApplied { writer_schema: u64 },
    /// Exit 3; nothing changed.
    Refused {
        reason: RefusalReason,
        detail: ShortText,
    },
    /// Exit 4; held, and reconciled by `status` under the same step id. Never
    /// retried as a new step.
    Unknown { detail: ShortText },
    /// Exit 5; nothing changed yet. The answer comes back as `apply` with
    /// `answer`.
    NeedsDecision { decision: DecisionNeeded },
}

impl StepOutcome {
    /// The word the activation receipt records.
    pub fn result_kind(&self) -> MigrationResultKind {
        match self {
            Self::Applied { .. } => MigrationResultKind::Applied,
            Self::AlreadyApplied { .. } => MigrationResultKind::AlreadyApplied,
            Self::Refused { .. } => MigrationResultKind::Refused,
            Self::Unknown { .. } => MigrationResultKind::Unknown,
            Self::NeedsDecision { .. } => MigrationResultKind::NeedsDecision,
        }
    }
}

/// A question only the person can answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionNeeded {
    pub question: ShortText,
    pub options: BoundedVec<DecisionOption, PROMPT_OPTIONS_MAX>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionOption {
    pub id: Id,
    pub label: Label,
    pub consequence: ShortText,
}

/// Why an owner refused, with nothing changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefusalReason {
    PreconditionFailed,
    LeaseHeld,
    /// A writer still holds the store (an engine, a serving process).
    OpenWriter,
    ContractMismatch,
    BackupUnverified,
    PlanMismatch,
    StoreUnreadable,
    /// The answer names an option the owner did not offer.
    AnswerInvalid,
    OwnerError,
}

impl StepResult {
    /// The outcome against the plan it applies: the step exists, and an
    /// applied schema matches the step's target.
    pub fn check_against(&self, plan: &MigrationPlan) -> Result<(), ContractError> {
        let name = Self::NAME;
        let Some(step) = plan.step(&self.step_id) else {
            return Err(invalid(
                name,
                format!("step {} is not in the plan", self.step_id),
            ));
        };
        match self.outcome {
            StepOutcome::Applied { writer_schema } if writer_schema != step.to_schema => {
                Err(invalid(
                    name,
                    format!(
                        "applied to schema {writer_schema}, but step {} targets {}",
                        step.step_id, step.to_schema
                    ),
                ))
            }
            StepOutcome::AlreadyApplied { writer_schema } if writer_schema < step.to_schema => {
                Err(invalid(
                    name,
                    format!(
                        "already applied at schema {writer_schema}, below step {}'s {}",
                        step.step_id, step.to_schema
                    ),
                ))
            }
            _ => Ok(()),
        }
    }

    /// Check a restore result against the backup it restores. Refused and
    /// unknown outcomes remain with the caller, while applied outcomes must
    /// prove the restored writer schema.
    pub fn check_restore(&self, backup: &BackupEvidence) -> Result<(), ContractError> {
        let name = Self::NAME;
        if self.operation_id != backup.operation_id || self.store != backup.store {
            return Err(invalid(
                name,
                "the restore result belongs to another operation or store",
            ));
        }
        let expected_step = format!("{}@restore", backup.store.as_str());
        if self.step_id.as_str() != expected_step {
            return Err(invalid(
                name,
                format!("restore step id must be {expected_step}"),
            ));
        }
        match &self.outcome {
            StepOutcome::Applied { writer_schema }
            | StepOutcome::AlreadyApplied { writer_schema }
                if *writer_schema != backup.restore_check.observed_writer_schema =>
            {
                Err(invalid(
                    name,
                    format!(
                        "restored schema is {writer_schema}, but the backup observed {}",
                        backup.restore_check.observed_writer_schema
                    ),
                ))
            }
            StepOutcome::NeedsDecision { .. } => {
                Err(invalid(name, "restore never answers with needs-decision"))
            }
            _ => Ok(()),
        }
    }

    /// Check a cutover result against its request: the same operation and
    /// store, a cutover request, the step id `<store>@cutover`, and never a
    /// needs-decision outcome. An applied cutover keeps the store's writer
    /// schema; the caller compares it with the schema it observed.
    pub fn check_cutover(&self, request: &MigrationRequest) -> Result<(), ContractError> {
        let name = Self::NAME;
        if !matches!(request.op, MigrationOp::Cutover {}) {
            return Err(invalid(name, "a cutover result answers a cutover request"));
        }
        if self.operation_id != request.operation_id || self.store != request.store {
            return Err(invalid(
                name,
                "the cutover result belongs to another operation or store",
            ));
        }
        let expected_step = format!("{}@cutover", request.store.as_str());
        if self.step_id.as_str() != expected_step {
            return Err(invalid(
                name,
                format!("cutover step id must be {expected_step}"),
            ));
        }
        if let StepOutcome::NeedsDecision { .. } = self.outcome {
            return Err(invalid(name, "cutover never answers with needs-decision"));
        }
        Ok(())
    }

    fn check_document(&self) -> Result<(), ContractError> {
        if self.store_identity.is_some()
            && !matches!(
                self.outcome,
                StepOutcome::Applied { .. } | StepOutcome::AlreadyApplied { .. }
            )
        {
            return Err(invalid(
                Self::NAME,
                "only a successful apply may report a store identity",
            ));
        }
        if let StepOutcome::NeedsDecision { decision } = &self.outcome {
            if decision.options.len() < 2 {
                return Err(invalid(
                    Self::NAME,
                    "a decision offers at least two options",
                ));
            }
            unique(
                Self::NAME,
                "decision option",
                decision.options.iter().map(|o| o.id.as_str()),
            )?;
        }
        Ok(())
    }
}

migration_document!(StepResult, "step result", any_version: false);

impl MigrationResult for StepResult {
    fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }
    fn store(&self) -> Option<&Id> {
        Some(&self.store)
    }
    fn answers_op(&self) -> OpKind {
        OpKind::Apply
    }
    fn exit_code(&self) -> u8 {
        match self.outcome {
            StepOutcome::Applied { .. } | StepOutcome::AlreadyApplied { .. } => {
                SetupOutcome::EXIT_READY
            }
            StepOutcome::Refused { .. } => SetupOutcome::EXIT_REFUSED_UNCHANGED,
            StepOutcome::Unknown { .. } => SetupOutcome::EXIT_UNKNOWN,
            StepOutcome::NeedsDecision { .. } => SetupOutcome::EXIT_NEEDS_DECISION,
        }
    }

    fn answers_detail(&self, request: &MigrationRequest) -> Result<(), ContractError> {
        match &request.op {
            MigrationOp::Apply { step_id, .. } if step_id == &self.step_id => Ok(()),
            _ => Err(invalid(
                Self::NAME,
                format!("answers step {}, not the requested one", self.step_id),
            )),
        }
    }
}

/// A refusal at `plan`, `backup`, `status` or `probe` (exit 3). Those ops are
/// read-only or idempotent per operation, so they have no unknown outcome. A
/// refusal at `apply` or `cutover` is a [`StepResult`]; at `compat`, a
/// [`CompatAnswer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationRefused {
    pub schema: String,
    pub operation_id: OperationId,
    pub store: Id,
    pub op: OpKind,
    pub reason: RefusalReason,
    pub detail: ShortText,
}

impl MigrationRefused {
    fn check_document(&self) -> Result<(), ContractError> {
        if matches!(self.op, OpKind::Compat | OpKind::Apply | OpKind::Cutover) {
            return Err(invalid(
                Self::NAME,
                format!(
                    "{:?} answers with its own document, never a bare refusal",
                    self.op
                ),
            ));
        }
        Ok(())
    }
}

migration_document!(MigrationRefused, "migration refusal", any_version: false);

impl MigrationResult for MigrationRefused {
    fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }
    fn store(&self) -> Option<&Id> {
        Some(&self.store)
    }
    fn answers_op(&self) -> OpKind {
        self.op
    }
    fn exit_code(&self) -> u8 {
        SetupOutcome::EXIT_REFUSED_UNCHANGED
    }
}

/// The answer to `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreStatus {
    pub schema: String,
    pub operation_id: OperationId,
    pub store: Id,
    /// As in [`CompatAnswer::writer_schema`].
    pub writer_schema: Option<u64>,
    /// The store's fencing epoch, read by its owner. Additive to /1.
    /// Absence means no epoch was reported. A present null is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub owner_epoch: Option<crate::ports::store::OwnerEpoch>,
    /// Computed by the owner like [`BackupEvidence::digest`], over the same
    /// canonical bytes and only while the store is quiescent. Absence means
    /// unmeasured; a caller must not report a restore as content-verified
    /// without it. A present null is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub content_digest: Option<Digest>,
    pub last_step: Option<StepResult>,
    /// Step ids planned and not applied.
    pub pending: BoundedVec<Id, LIST_MAX>,
    /// Present when `store_copy` was given.
    pub restore_check: Option<RestoreCheck>,
}

impl StoreStatus {
    fn check_document(&self) -> Result<(), ContractError> {
        let name = Self::NAME;
        if let Some(last) = &self.last_step {
            if last.operation_id != self.operation_id || last.store != self.store {
                return Err(invalid(
                    name,
                    "the last step belongs to another operation or store",
                ));
            }
            last.check_document()?;
        }
        if let Some(check) = &self.restore_check {
            check.check(name)?;
        }
        unique(name, "pending step", self.pending.iter().map(Id::as_str))
    }
}

migration_document!(StoreStatus, "store status", any_version: false);

impl MigrationResult for StoreStatus {
    fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }
    fn store(&self) -> Option<&Id> {
        Some(&self.store)
    }
    fn answers_op(&self) -> OpKind {
        OpKind::Status
    }
    fn exit_code(&self) -> u8 {
        SetupOutcome::EXIT_READY
    }
}

/// The answer to `probe`: the rows that prove the owner's capabilities
/// usable after activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeReport {
    pub schema: String,
    pub operation_id: OperationId,
    /// `None` for a root-wide probe.
    pub store: Option<Id>,
    pub rows: BoundedVec<ProbeRow, LIST_MAX>,
}

/// One `doctor/1` row with its readiness scope. The doctor fields mirror
/// [`DoctorRow`] (without `next`, which the activation owner composes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRow {
    pub id: Id,
    pub section: Name,
    /// `unknown` is never green.
    pub state: DoctorState,
    pub desired: Option<Label>,
    pub installed: Option<Label>,
    pub observed: Option<Label>,
    pub usable: Option<Label>,
    pub evidence: BoundedVec<Opaque, PROBE_EVIDENCE_MAX>,
    /// False: reported with its true state, but it never holds activation
    /// and never counts green toward readiness.
    pub required_for_readiness: bool,
    /// The compositions it applies to; empty is all.
    pub compositions: BoundedVec<Composition, COMPOSITION_COUNT>,
}

impl ProbeRow {
    pub fn applies_to(&self, composition: Composition) -> bool {
        self.compositions.is_empty() || self.compositions.contains(&composition)
    }
}

impl From<ProbeRow> for DoctorRow {
    fn from(row: ProbeRow) -> Self {
        DoctorRow {
            id: row.id.into_string(),
            section: row.section.into_string(),
            state: row.state,
            desired: row.desired.map(Label::into_string),
            installed: row.installed.map(Label::into_string),
            observed: row.observed.map(Label::into_string),
            usable: row.usable.map(Label::into_string),
            evidence: row.evidence.into_iter().map(Opaque::into_string).collect(),
            next: None,
        }
    }
}

impl ProbeReport {
    /// The required rows for `composition` that are not green. The owner is
    /// ready for that composition when this is empty.
    pub fn not_ready(&self, composition: Composition) -> Vec<&Id> {
        self.rows
            .iter()
            .filter(|r| r.required_for_readiness && r.applies_to(composition))
            .filter(|r| !r.state.is_green())
            .map(|r| &r.id)
            .collect()
    }

    fn check_document(&self) -> Result<(), ContractError> {
        let name = Self::NAME;
        unique(name, "probe row", self.rows.iter().map(|r| r.id.as_str()))?;
        for row in &self.rows {
            let mut seen = Vec::with_capacity(row.compositions.len());
            for composition in &row.compositions {
                if seen.contains(composition) {
                    return Err(invalid(
                        name,
                        format!("row {} names {composition:?} twice", row.id),
                    ));
                }
                seen.push(*composition);
            }
        }
        Ok(())
    }
}

migration_document!(ProbeReport, "probe report", any_version: false);

impl MigrationResult for ProbeReport {
    fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }
    fn store(&self) -> Option<&Id> {
        self.store.as_ref()
    }
    fn answers_op(&self) -> OpKind {
        OpKind::Probe
    }
    fn exit_code(&self) -> u8 {
        SetupOutcome::EXIT_READY
    }
}

/// The deployment compositions a probe row can be scoped to: the ten
/// deployment-matrix ids, and the two server deployments of hv-service and
/// hv-inferenced on PostgreSQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Composition {
    RemoteClient,
    ManagedNode,
    StandaloneThrottle,
    StandaloneLanes,
    StandaloneReactor,
    StandaloneRocket,
    ManagedRocket,
    RocketRemoteInference,
    IntegratedLocal,
    FleetClient,
    /// A team's own server.
    TeamServer,
    /// The Hypervibe-operated server.
    HostedServer,
}

impl Composition {
    /// Every composition, in declaration order.
    pub const ALL: [Composition; COMPOSITION_COUNT] = [
        Self::RemoteClient,
        Self::ManagedNode,
        Self::StandaloneThrottle,
        Self::StandaloneLanes,
        Self::StandaloneReactor,
        Self::StandaloneRocket,
        Self::ManagedRocket,
        Self::RocketRemoteInference,
        Self::IntegratedLocal,
        Self::FleetClient,
        Self::TeamServer,
        Self::HostedServer,
    ];
}

// ------------------------------------------------------------------ receipts

/// What `ActivationReceipt.role_steps[].migration_result` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MigrationResultKind {
    /// The role has no migration in this activation.
    #[serde(rename = "none")]
    NoMigration,
    Applied,
    AlreadyApplied,
    Refused,
    Unknown,
    NeedsDecision,
}
