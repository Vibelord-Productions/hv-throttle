//! Single-writer SQLite authority for reserved API capacity.

mod audit;
mod schema;
mod snapshot;
mod transactions;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hv_sys::crypto_init::crypto_init;
use parking_lot::Mutex;
use rusqlite::{params, Connection, InterruptHandle, OpenFlags, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};

use super::config::{ProjectionLimits, ReservedPoolPolicy};
use super::wire::{
    BookingResource, BookingState, CapabilityStatus, ConservationReport, DispatchResource,
    DispatchState, ErrorCode, RequestDigest, ReservedError, ReservedProvider,
};
use super::MaintenanceCancellation;

const DATABASE_FILE: &str = "reserved-capacity.sqlite";
const SQLITE_SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];
#[cfg(unix)]
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
#[cfg(unix)]
const PRIVATE_FILE_MODE: u32 = 0o600;
const BUSY_TIMEOUT_MS: u64 = 5_000;
const MAINTENANCE_LOCK_POLL_MS: u64 = 10;
const MAINTENANCE_PROGRESS_OPS: i32 = 1_000;
const BOOKING_DAY_TOTALS_LOOKUP_SQL: &str =
    "SELECT remaining_micros,active_dispatch_holds_micros,released_micros
     FROM capacity_booking_day_totals WHERE pool_id=?1 AND day_key=?2";

// Transaction helpers in this parent module share the typed switch and
// rollback detector owned by `transactions`. The production expansion is
// empty, so checkpoints add no branch to the authority path outside unit-test
// builds.
#[cfg(test)]
macro_rules! transaction_failpoint {
    ($point:ident) => {
        transactions::hit_transaction_failpoint(transactions::TransactionFailpoint::$point)?
    };
}

#[cfg(not(test))]
macro_rules! transaction_failpoint {
    ($point:ident) => {};
}

#[derive(Clone)]
pub(super) struct Store {
    writer: Arc<Writer>,
    db_path: Arc<Path>,
    limits: ProjectionLimits,
}

struct Writer {
    conn: Mutex<Connection>,
    ready: AtomicBool,
    interrupt: Arc<InterruptHandle>,
    active_maintenance_reader: Mutex<Option<Arc<InterruptHandle>>>,
}

struct ActiveMaintenanceReader {
    writer: Arc<Writer>,
    interrupt: Arc<InterruptHandle>,
}

impl Drop for ActiveMaintenanceReader {
    fn drop(&mut self) {
        let mut active = self.writer.active_maintenance_reader.lock();
        if active
            .as_ref()
            .is_some_and(|handle| Arc::ptr_eq(handle, &self.interrupt))
        {
            *active = None;
        }
    }
}

pub(super) struct Reader {
    conn: Connection,
    limits: ProjectionLimits,
}

#[derive(Clone, Debug)]
pub(super) struct CreateInput {
    pub authority_id: String,
    pub idempotency_key: String,
    pub digest: RequestDigest,
    pub provider: ReservedProvider,
    pub model: String,
    pub epoch_start_ms: u64,
    pub end_ms: u64,
    pub day_key: String,
    pub hold_micros: u64,
    pub concurrency_slots: u64,
    pub starts: u64,
    pub now_ms: u64,
    pub request_id: String,
}

#[derive(Clone, Debug)]
pub(super) struct ReleaseInput {
    pub authority_id: String,
    pub booking_id: String,
    pub idempotency_key: String,
    pub digest: RequestDigest,
    pub now_ms: u64,
    pub request_id: String,
}

#[derive(Clone, Debug)]
pub(super) struct AcquireInput {
    pub authority_id: String,
    pub booking_id: String,
    pub idempotency_key: String,
    pub digest: RequestDigest,
    pub provider: ReservedProvider,
    pub model: String,
    pub held_micros: u64,
    pub pricing_version: String,
    pub now_ms: u64,
}

#[derive(Clone, Debug)]
pub(super) struct DefinitiveInput {
    pub dispatch_id: String,
    pub actual_micros: u64,
    pub token_spend_json: Option<String>,
    pub now_ms: u64,
}

#[derive(Clone, Debug)]
pub(super) struct ProvisionalInput {
    pub dispatch_id: String,
    pub terminal_kind: String,
    pub usage_completeness: String,
    pub now_ms: u64,
}

#[derive(Clone, Debug)]
pub(super) struct CorrectionInput {
    pub dispatch_id: String,
    pub actual_micros: u64,
    pub token_spend_json: Option<String>,
    pub now_ms: u64,
}

#[derive(Clone, Debug)]
pub(super) struct DispatchAcquireResult {
    pub dispatch: DispatchResource,
    pub replay: bool,
}

#[derive(Clone, Debug)]
pub(super) struct MarkSubmittingResult {
    pub dispatch: DispatchResource,
    pub send_once: bool,
}

#[derive(Clone, Debug)]
pub(super) struct TerminalResult {
    pub dispatch: DispatchResource,
    pub integrity_error: Option<ErrorCode>,
}

#[derive(Clone, Debug)]
pub(super) struct RecoveryReport {
    pub recovered_acquired: u64,
    pub recovered_submitting: u64,
    pub expired: u64,
    pub epoch_closed: u64,
}

#[derive(Clone, Debug)]
struct BookingRow {
    booking_id: String,
    authority_id: String,
    pool_id: String,
    pool_generation: u64,
    provider: ReservedProvider,
    model: String,
    day_key: String,
    epoch_start_ms: u64,
    end_ms: u64,
    original_hold_micros: u64,
    remaining_micros: u64,
    active_dispatch_holds_micros: u64,
    committed_final_micros: u64,
    provisional_consumed_micros: u64,
    released_micros: u64,
    concurrency_slots: u64,
    starts_reserved: u64,
    starts_held: u64,
    starts_consumed: u64,
    active_dispatches: u64,
    state: BookingState,
    resource_version: u64,
    epoch_closed: bool,
    created_ms: u64,
    updated_ms: u64,
    terminal_ms: Option<u64>,
}

impl BookingRow {
    fn to_resource(&self, now_ms: u64, request_id: String) -> BookingResource {
        let mut conditions = Vec::new();
        if self.epoch_closed {
            conditions.push("epoch_closed".to_owned());
        }
        if self.provisional_consumed_micros > 0 {
            conditions.push("accounting_provisional".to_owned());
        }
        BookingResource {
            schema: super::wire::BOOKING_SCHEMA_V1.to_owned(),
            version: 1,
            server_utc: super::wire::unix_ms_to_rfc3339(now_ms),
            request_id,
            commitment_kind: super::wire::COMMITMENT_KIND_V1.to_owned(),
            booking_id: self.booking_id.clone(),
            authority_id: self.authority_id.clone(),
            pool_id: self.pool_id.clone(),
            pool_generation: self.pool_generation,
            provider: self.provider,
            model: self.model.clone(),
            day_key: self.day_key.clone(),
            epoch_start: super::wire::unix_ms_to_rfc3339(self.epoch_start_ms),
            end_at: super::wire::unix_ms_to_rfc3339(self.end_ms),
            original_hold_micros: self.original_hold_micros,
            remaining_micros: self.remaining_micros,
            active_dispatch_holds_micros: self.active_dispatch_holds_micros,
            committed_final_micros: self.committed_final_micros,
            provisional_consumed_micros: self.provisional_consumed_micros,
            released_micros: self.released_micros,
            concurrency_slots: self.concurrency_slots,
            starts_reserved: self.starts_reserved,
            starts_held: self.starts_held,
            starts_consumed: self.starts_consumed,
            active_dispatches: self.active_dispatches,
            state: self.state,
            resource_version: self.resource_version,
            epoch_closed: self.epoch_closed,
            conditions,
            created_at: super::wire::unix_ms_to_rfc3339(self.created_ms),
            updated_at: super::wire::unix_ms_to_rfc3339(self.updated_ms),
            terminal_at: self.terminal_ms.map(super::wire::unix_ms_to_rfc3339),
        }
    }
}

#[derive(Clone, Debug)]
struct DispatchRow {
    dispatch_id: String,
    booking_id: String,
    state: DispatchState,
    held_micros: u64,
    final_micros: u64,
    provisional_micros: u64,
    start_held: bool,
    start_consumed: bool,
    acquired_ms: u64,
    transport_handoff_ms: Option<u64>,
    terminal_ms: Option<u64>,
    terminal_kind: Option<String>,
    usage_completeness: Option<String>,
}

impl DispatchRow {
    fn to_resource(&self) -> DispatchResource {
        DispatchResource {
            schema: super::wire::BOOKING_SCHEMA_V1.to_owned(),
            version: 1,
            dispatch_id: self.dispatch_id.clone(),
            booking_id: self.booking_id.clone(),
            state: self.state,
            held_micros: self.held_micros,
            final_micros: self.final_micros,
            provisional_micros: self.provisional_micros,
            start_held: self.start_held,
            start_consumed: self.start_consumed,
            acquired_at: super::wire::unix_ms_to_rfc3339(self.acquired_ms),
            transport_handoff_at: self
                .transport_handoff_ms
                .map(super::wire::unix_ms_to_rfc3339),
            terminal_at: self.terminal_ms.map(super::wire::unix_ms_to_rfc3339),
            terminal_kind: self.terminal_kind.clone(),
            usage_completeness: self.usage_completeness.clone(),
        }
    }
}

#[derive(Clone, Debug)]
struct StoredPoolPolicy {
    generation: u64,
    credential_fingerprint: Option<String>,
    enabled: bool,
    degraded_reason: Option<String>,
    allowed_models: BTreeSet<String>,
    daily_authorized_micros: u64,
    concurrency_ceiling: u64,
    starts_per_epoch: u64,
    booking_epoch_secs: u64,
    max_output_tokens: u64,
}

/// Filesystem custody established before SQLite can create or migrate money
/// authority. The canonical directory removes benign ancestor symlinks (most
/// notably macOS temporary-directory aliases) while the final directory and
/// every SQLite artifact are opened without following their own symlink.
struct StoreCustody {
    db_path: PathBuf,
    #[cfg(unix)]
    owner_uid: u32,
}

#[derive(Clone, Copy)]
enum FileDisposition {
    Create,
    ExistingOnly,
}

impl StoreCustody {
    fn prepare(directory: &Path) -> Result<Self, ReservedError> {
        #[cfg(unix)]
        let (directory, owner_uid) = secure_unix_directory(directory)?;
        #[cfg(not(unix))]
        let directory = secure_portable_directory(directory)?;

        let custody = Self {
            db_path: directory.join(DATABASE_FILE),
            #[cfg(unix)]
            owner_uid,
        };

        // Reject stale hostile sidecars before creating a previously absent
        // main database. A failed startup must not leave a plausible empty
        // authority behind when the real refusal was a sidecar custody error.
        custody.secure_existing_sidecars()?;
        custody.secure_artifact(&custody.db_path, FileDisposition::Create)?;
        Ok(custody)
    }

    /// Post-attach custody recheck of the database and its WAL sidecars.
    ///
    /// This runs while the writer connection is ATTACHED, so it must never
    /// open (and therefore close) a file descriptor on the database, `-wal`,
    /// or `-shm` inodes: closing ANY descriptor of an inode releases every
    /// POSIX record lock this process holds on it (fcntl semantics). The
    /// previous fd-based recheck silently dropped SQLite's WAL dead-man-switch
    /// shared lock on `-shm`; the next external attacher (a read-only observer
    /// is enough) then found the DMS byte unlocked, ran SQLite's first-attach
    /// `ftruncate(-shm, 3)` re-initialization underneath this process's live
    /// wal-index mapping, and the daemon died of SIGBUS inside
    /// `walIndexReadHdr`/`walIndexRecover`. Metadata-only (lstat) verification
    /// detects the same custody mismatches without touching any descriptor;
    /// a mismatch still fails closed. The fd-based tighten-in-place pass
    /// still runs in `StoreCustody::prepare`, BEFORE SQLite attaches, where
    /// closing descriptors cannot drop connection locks.
    fn verify_materialized_artifacts(&self) -> Result<(), ReservedError> {
        #[cfg(unix)]
        {
            verify_attached_unix_file_metadata(&self.db_path, self.owner_uid)?;
            for suffix in SQLITE_SIDECAR_SUFFIXES {
                verify_attached_unix_file_metadata(
                    &sqlite_sidecar_path(&self.db_path, suffix),
                    self.owner_uid,
                )?;
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            // The portable checks are already metadata-only for existing
            // files; they open nothing unless creating, which ExistingOnly
            // never does.
            self.secure_artifact(&self.db_path, FileDisposition::ExistingOnly)?;
            self.secure_existing_sidecars()
        }
    }

    fn secure_existing_sidecars(&self) -> Result<(), ReservedError> {
        for suffix in SQLITE_SIDECAR_SUFFIXES {
            self.secure_artifact(
                &sqlite_sidecar_path(&self.db_path, suffix),
                FileDisposition::ExistingOnly,
            )?;
        }
        Ok(())
    }

    fn secure_artifact(
        &self,
        path: &Path,
        disposition: FileDisposition,
    ) -> Result<(), ReservedError> {
        #[cfg(unix)]
        {
            secure_unix_file(path, disposition, self.owner_uid)
        }
        #[cfg(not(unix))]
        {
            secure_portable_file(path, disposition)
        }
    }
}

fn sqlite_sidecar_path(database: &Path, suffix: &str) -> PathBuf {
    let mut path = database.as_os_str().to_os_string();
    path.push(suffix);
    PathBuf::from(path)
}

#[cfg(unix)]
fn secure_unix_directory(directory: &Path) -> Result<(PathBuf, u32), ReservedError> {
    let owner_uid = unsafe { libc::geteuid() };
    let canonical = secure_unix_directory_for_owner(directory, owner_uid)?;
    Ok((canonical, owner_uid))
}

#[cfg(unix)]
fn secure_unix_directory_for_owner(
    directory: &Path,
    owner_uid: u32,
) -> Result<PathBuf, ReservedError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};

    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(PRIVATE_DIRECTORY_MODE);
    builder.create(directory).map_err(|_| store_unavailable())?;

    let handle = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory)
        .map_err(|_| store_unavailable())?;
    let metadata = handle.metadata().map_err(|_| store_unavailable())?;
    if !metadata.is_dir() || metadata.uid() != owner_uid {
        return Err(store_unavailable());
    }

    normalize_unix_mode(&handle, PRIVATE_DIRECTORY_MODE, owner_uid, true)?;
    let canonical = std::fs::canonicalize(directory).map_err(|_| store_unavailable())?;
    let canonical_metadata = std::fs::metadata(&canonical).map_err(|_| store_unavailable())?;
    let opened_metadata = handle.metadata().map_err(|_| store_unavailable())?;
    if !canonical_metadata.is_dir()
        || canonical_metadata.uid() != owner_uid
        || canonical_metadata.dev() != opened_metadata.dev()
        || canonical_metadata.ino() != opened_metadata.ino()
    {
        return Err(store_unavailable());
    }
    validate_unix_ancestor_custody(&canonical, owner_uid)?;
    Ok(canonical)
}

#[cfg(unix)]
fn validate_unix_ancestor_custody(directory: &Path, owner_uid: u32) -> Result<(), ReservedError> {
    use std::os::unix::fs::MetadataExt as _;

    for ancestor in directory.ancestors().skip(1) {
        let metadata = std::fs::symlink_metadata(ancestor).map_err(|_| store_unavailable())?;
        let mode = metadata.mode();
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || !unix_ancestor_owner_and_mode_are_trusted(metadata.uid(), mode, owner_uid)
        {
            return Err(store_unavailable());
        }
    }
    // An untrusted owner can rename descendants even when the ancestor is
    // mode 0755, and ownership of a sticky directory permits the same swap.
    // Requiring every canonical ancestor to be owned by this effective UID or
    // root, with sticky semantics for any group/other-writable ancestor,
    // closes that cross-UID pathname race. Noncooperating code running as this
    // same effective UID remains inside the local trust boundary; pathname
    // checks are not an OS sandbox against it.
    Ok(())
}

#[cfg(unix)]
fn unix_ancestor_owner_and_mode_are_trusted(ancestor_uid: u32, mode: u32, owner_uid: u32) -> bool {
    let trusted_owner = ancestor_uid == owner_uid || ancestor_uid == 0;
    let shared_writable = mode & 0o022 != 0;
    let sticky = mode & 0o1000 != 0;
    trusted_owner && (!shared_writable || sticky)
}

/// Descriptor-free custody verification for an artifact of a LIVE SQLite
/// attachment (see `verify_materialized_artifacts` for why no fd may be
/// opened here). A missing artifact is acceptable — the sidecars materialize
/// lazily — but an existing one must be a regular non-symlink file owned by
/// this effective UID at exactly the private mode. Detection-only: the
/// pre-attach pass owns tightening, so a mismatch here means something
/// interfered mid-open and the store refuses.
#[cfg(unix)]
fn verify_attached_unix_file_metadata(path: &Path, owner_uid: u32) -> Result<(), ReservedError> {
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt as _;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(store_unavailable()),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o7777 != PRIVATE_FILE_MODE
    {
        return Err(store_unavailable());
    }
    Ok(())
}

#[cfg(unix)]
fn secure_unix_file(
    path: &Path,
    disposition: FileDisposition,
    owner_uid: u32,
) -> Result<(), ReservedError> {
    use std::io::ErrorKind;

    let handle = match open_existing_unix_file(path) {
        Ok(handle) => handle,
        Err(error)
            if matches!(disposition, FileDisposition::ExistingOnly)
                && error.kind() == ErrorKind::NotFound =>
        {
            return Ok(())
        }
        Err(error)
            if matches!(disposition, FileDisposition::Create)
                && error.kind() == ErrorKind::NotFound =>
        {
            match create_unix_file(path) {
                Ok(handle) => handle,
                // A cooperative creator may have won between the no-follow
                // lookup and O_EXCL creation. Re-open its completed inode
                // through the same custody boundary; every unsafe winner
                // still refuses below.
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    open_existing_unix_file(path).map_err(|_| store_unavailable())?
                }
                Err(_) => return Err(store_unavailable()),
            }
        }
        Err(_) => return Err(store_unavailable()),
    };
    normalize_unix_mode(&handle, PRIVATE_FILE_MODE, owner_uid, false)
}

#[cfg(unix)]
fn open_existing_unix_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::io::ErrorKind;
    use std::os::unix::fs::OpenOptionsExt as _;

    let flags = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
    {
        Ok(handle) => Ok(handle),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(flags)
            .open(path),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn create_unix_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

#[cfg(unix)]
fn normalize_unix_mode(
    handle: &std::fs::File,
    required_mode: u32,
    owner_uid: u32,
    require_directory: bool,
) -> Result<(), ReservedError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let metadata = handle.metadata().map_err(|_| store_unavailable())?;
    if metadata.uid() != owner_uid || !unix_metadata_matches_kind(&metadata, require_directory) {
        return Err(store_unavailable());
    }

    // Owner-controlled legacy installs are upgraded in place. This is a safe
    // tightening, not a blanket chmod: ownership and regular-file/directory
    // type are proven from the already-open no-follow descriptor first.
    handle
        .set_permissions(std::fs::Permissions::from_mode(required_mode))
        .map_err(|_| store_unavailable())?;
    let normalized = handle.metadata().map_err(|_| store_unavailable())?;
    if normalized.uid() != owner_uid
        || normalized.mode() & 0o7777 != required_mode
        || !unix_metadata_matches_kind(&normalized, require_directory)
    {
        return Err(store_unavailable());
    }
    Ok(())
}

#[cfg(unix)]
fn unix_metadata_matches_kind(metadata: &std::fs::Metadata, require_directory: bool) -> bool {
    if require_directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    }
}

#[cfg(not(unix))]
fn secure_portable_directory(directory: &Path) -> Result<PathBuf, ReservedError> {
    std::fs::create_dir_all(directory).map_err(|_| store_unavailable())?;
    let metadata = std::fs::symlink_metadata(directory).map_err(|_| store_unavailable())?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(store_unavailable());
    }
    std::fs::canonicalize(directory).map_err(|_| store_unavailable())
}

#[cfg(not(unix))]
fn secure_portable_file(path: &Path, disposition: FileDisposition) -> Result<(), ReservedError> {
    use std::io::ErrorKind;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => Some(metadata),
        Err(error)
            if matches!(disposition, FileDisposition::ExistingOnly)
                && error.kind() == ErrorKind::NotFound =>
        {
            None
        }
        Err(error)
            if matches!(disposition, FileDisposition::Create)
                && error.kind() == ErrorKind::NotFound =>
        {
            None
        }
        Err(_) => return Err(store_unavailable()),
    };
    if metadata
        .as_ref()
        .is_some_and(|metadata| !metadata.is_file() || metadata.file_type().is_symlink())
    {
        return Err(store_unavailable());
    }
    if metadata.is_none() && matches!(disposition, FileDisposition::Create) {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|_| store_unavailable())?;
    }
    Ok(())
}

impl Store {
    pub(super) fn open(
        directory: &Path,
        limits: ProjectionLimits,
        now_ms: u64,
    ) -> Result<Self, ReservedError> {
        let custody = StoreCustody::prepare(directory)?;
        let db_path = custody.db_path.clone();
        crypto_init(&directory.join("openssl-modules")).map_err(|error| {
            ReservedError::new(ErrorCode::StoreUnavailable, format!("crypto_init: {error}"))
        })?;
        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| store_unavailable())?;
        configure(&conn)?;
        migrate(&mut conn, now_ms)?;
        // SQLite's bundled Unix VFS opens the main database, WAL, SHM, and
        // rollback journal with O_NOFOLLOW and derives new sidecar modes from
        // the main database. Rechecking the materialized artifacts here also
        // closes any platform/filesystem mismatch before the authority is
        // declared ready.
        custody.verify_materialized_artifacts()?;
        let report = audit::audit_connection(&conn)?;
        if !report.ok {
            return Err(ReservedError::new(
                ErrorCode::IntegrityViolation,
                "reserved-capacity conservation audit failed",
            ));
        }
        let interrupt = Arc::new(conn.get_interrupt_handle());
        Ok(Self {
            writer: Arc::new(Writer {
                conn: Mutex::new(conn),
                ready: AtomicBool::new(true),
                interrupt,
                active_maintenance_reader: Mutex::new(None),
            }),
            db_path: Arc::from(db_path.as_path()),
            limits,
        })
    }

    pub(super) fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub(super) fn ready(&self) -> bool {
        self.writer.ready.load(Ordering::Acquire)
    }

    pub(super) fn fail_closed(&self) {
        self.writer.ready.store(false, Ordering::Release);
    }

    /// Interrupt whichever maintenance statement is active. The permanent
    /// writer handle is close-safe through rusqlite's internal handle lock;
    /// the transient reader registration closes the race between opening the
    /// audit connection and starting its first exact query.
    pub(super) fn interrupt_maintenance(&self) {
        self.writer.interrupt.interrupt();
        let reader = self.writer.active_maintenance_reader.lock().clone();
        if let Some(reader) = reader {
            reader.interrupt();
        }
    }

    pub(super) fn open_reader(&self) -> Result<Reader, ReservedError> {
        if !self.ready() {
            return Err(store_unavailable());
        }
        crypto_init(
            self.db_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("openssl-modules")
                .as_path(),
        )
        .map_err(|error| {
            self.writer.ready.store(false, Ordering::Release);
            ReservedError::new(ErrorCode::StoreUnavailable, format!("crypto_init: {error}"))
        })?;
        let conn = Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| self.latch_store_unavailable())?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|_| self.latch_store_unavailable())?;
        conn.execute_batch("PRAGMA query_only=ON;")
            .map_err(|_| self.latch_store_unavailable())?;
        Ok(Reader {
            conn,
            limits: self.limits.clone(),
        })
    }

    pub(super) fn audit(&self) -> Result<ConservationReport, ReservedError> {
        let reader = self.open_reader()?;
        self.finish_audit(audit::audit_connection(&reader.conn))
    }

    pub(super) fn audit_maintenance(
        &self,
        cancellation: &MaintenanceCancellation,
    ) -> Result<ConservationReport, ReservedError> {
        let (reader, registration) = self.open_maintenance_reader(cancellation)?;
        let result = audit::audit_connection(&reader.conn);
        drop(registration);
        if cancellation.is_cancelled() {
            self.writer.ready.store(false, Ordering::Release);
            return Err(store_unavailable());
        }
        self.finish_audit(result)
    }

    fn open_maintenance_reader(
        &self,
        cancellation: &MaintenanceCancellation,
    ) -> Result<(Reader, ActiveMaintenanceReader), ReservedError> {
        if cancellation.is_cancelled() {
            return Err(self.latch_store_unavailable());
        }
        let reader = self.open_reader()?;
        let progress_cancellation = cancellation.clone();
        reader
            .conn
            .progress_handler(
                MAINTENANCE_PROGRESS_OPS,
                Some(move || progress_cancellation.is_cancelled()),
            )
            .map_err(|_| self.latch_store_unavailable())?;
        let interrupt = Arc::new(reader.conn.get_interrupt_handle());
        let registration = ActiveMaintenanceReader {
            writer: self.writer.clone(),
            interrupt: interrupt.clone(),
        };
        {
            let mut active = self.writer.active_maintenance_reader.lock();
            *active = Some(interrupt.clone());
        }
        // A stop may have raced the registration. Reissuing the interrupt
        // after publication makes that edge deterministic, while the progress
        // handler closes the final no-statement-running race.
        if cancellation.is_cancelled() {
            interrupt.interrupt();
        }
        Ok((reader, registration))
    }

    fn finish_audit(
        &self,
        result: Result<ConservationReport, ReservedError>,
    ) -> Result<ConservationReport, ReservedError> {
        match result {
            Ok(report) => {
                if !report.ok {
                    self.writer.ready.store(false, Ordering::Release);
                }
                Ok(report)
            }
            Err(error) => {
                self.latch_authority_error(&error);
                Err(error)
            }
        }
    }

    pub(super) fn checkpoint_maintenance(
        &self,
        cancellation: &MaintenanceCancellation,
    ) -> Result<(), ReservedError> {
        if !self.ready() || cancellation.is_cancelled() {
            return Err(self.latch_store_unavailable());
        }
        let conn = loop {
            if cancellation.is_cancelled() {
                return Err(self.latch_store_unavailable());
            }
            if let Some(conn) = self
                .writer
                .conn
                .try_lock_for(Duration::from_millis(MAINTENANCE_LOCK_POLL_MS))
            {
                break conn;
            }
        };
        if !self.ready() || cancellation.is_cancelled() {
            return Err(self.latch_store_unavailable());
        }
        conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .map_err(|_| self.latch_store_unavailable())?;
        if cancellation.is_cancelled() {
            return Err(self.latch_store_unavailable());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn interruptible_maintenance_probe(
        &self,
        cancellation: &MaintenanceCancellation,
        started: tokio::sync::oneshot::Sender<()>,
        interrupted: &AtomicBool,
    ) -> Result<(), ReservedError> {
        let (reader, registration) = self.open_maintenance_reader(cancellation)?;
        let progress_cancellation = cancellation.clone();
        let mut started = Some(started);
        // Signal from SQLite's VM callback rather than immediately before
        // `query_row`: the detector must know a statement is executing before
        // shutdown issues `sqlite3_interrupt`.
        reader
            .conn
            .progress_handler(
                MAINTENANCE_PROGRESS_OPS,
                Some(move || {
                    if let Some(started) = started.take() {
                        let _ = started.send(());
                    }
                    progress_cancellation.is_cancelled()
                }),
            )
            .map_err(|_| self.latch_store_unavailable())?;
        let result = reader.conn.query_row(
            "WITH RECURSIVE count(value) AS (
                 VALUES(0) UNION ALL SELECT value+1 FROM count
                 WHERE value < 9223372036854775806
             ) SELECT count(*) FROM count",
            [],
            |row| row.get::<_, i64>(0),
        );
        drop(registration);
        match result {
            Err(error)
                if error.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) =>
            {
                interrupted.store(true, Ordering::Release);
                Err(self.latch_store_unavailable())
            }
            Err(_) => Err(self.latch_store_unavailable()),
            Ok(_) => {
                self.writer.ready.store(false, Ordering::Release);
                Err(ReservedError::new(
                    ErrorCode::IntegrityViolation,
                    "interrupt sabotage query completed without interruption",
                ))
            }
        }
    }

    #[cfg(test)]
    pub(super) fn uninterruptible_maintenance_writer_probe(
        &self,
        started: std::sync::mpsc::SyncSender<()>,
    ) -> ! {
        let _writer = self.writer.conn.lock();
        let _ = started.send(());
        loop {
            std::thread::park();
        }
    }

    pub(super) fn adopt_pool(
        &self,
        policy: &ReservedPoolPolicy,
        booking_epoch_secs: u64,
        credential_fingerprint: Option<&str>,
        now_ms: u64,
    ) -> Result<CapabilityStatus, ReservedError> {
        let day_key = super::wire::unix_ms_to_day_key(now_ms);
        self.with_write_tx(|tx| {
            let stored = read_pool_policy(tx, policy.pool_id())?;
            let models_json =
                serde_json::to_string(&policy.allowed_models.iter().cloned().collect::<Vec<_>>())
                    .map_err(|_| store_unavailable())?;
            let status = match stored {
                None => {
                    tx.execute(
                        "INSERT INTO reserved_pools(
                            pool_id, provider, generation, source_kind,
                            credential_fingerprint, enabled, degraded_reason,
                            allowed_models_json, daily_authorized_micros,
                            concurrency_ceiling, starts_per_epoch,
                            booking_epoch_secs, max_output_tokens, updated_ms
                         ) VALUES (?1,?2,?3,'process_env',?4,?5,NULL,?6,?7,?8,?9,?10,?11,?12)",
                        params![
                            policy.pool_id(),
                            policy.provider.as_str(),
                            to_i64(policy.generation)?,
                            credential_fingerprint,
                            i64::from(policy.enabled),
                            models_json,
                            to_i64(policy.daily_authorized_micros)?,
                            to_i64(policy.concurrency_slots)?,
                            to_i64(policy.starts_per_epoch)?,
                            to_i64(booking_epoch_secs)?,
                            to_i64(policy.max_output_tokens)?,
                            to_i64(now_ms)?,
                        ],
                    )
                    .map_err(|_| store_unavailable())?;
                    transaction_failpoint!(AdoptAfterPoolInsert);
                    if credential_fingerprint.is_some() {
                        CapabilityStatus::Ready
                    } else {
                        CapabilityStatus::CredentialMissing
                    }
                }
                Some(stored) if policy.generation < stored.generation => {
                    if stored
                        .degraded_reason
                        .as_deref()
                        .is_some_and(is_persistent_degradation)
                    {
                        // A stale configuration must not replace a durable
                        // accounting/integrity latch.  With one stored reason,
                        // preserving the stronger refusal is the only safe
                        // representation.
                        CapabilityStatus::Degraded
                    } else {
                        set_pool_degraded(
                            tx,
                            policy.pool_id(),
                            "credential_generation_mismatch",
                            now_ms,
                        )?;
                        CapabilityStatus::CredentialGenerationMismatch
                    }
                }
                Some(stored) if policy.generation == stored.generation => {
                    let fingerprint_mismatch = credential_fingerprint
                        .zip(stored.credential_fingerprint.as_deref())
                        .is_some_and(|(incoming, existing)| incoming != existing);
                    let policy_mismatch = !stored.matches(policy, booking_epoch_secs);
                    if stored
                        .degraded_reason
                        .as_deref()
                        .is_some_and(is_persistent_degradation)
                    {
                        // Transient fingerprint/policy errors may come and go
                        // across restarts.  They cannot overwrite a persistent
                        // authority failure and thereby make the next healthy
                        // restart clear it.
                        CapabilityStatus::Degraded
                    } else if fingerprint_mismatch {
                        set_pool_degraded(
                            tx,
                            policy.pool_id(),
                            "credential_generation_mismatch",
                            now_ms,
                        )?;
                        CapabilityStatus::CredentialGenerationMismatch
                    } else if policy_mismatch {
                        set_pool_degraded(tx, policy.pool_id(), "policy_mismatch", now_ms)?;
                        CapabilityStatus::PolicyMismatch
                    } else if credential_fingerprint.is_none() {
                        CapabilityStatus::CredentialMissing
                    } else {
                        if stored.credential_fingerprint.is_none() {
                            tx.execute(
                                "UPDATE reserved_pools
                                 SET credential_fingerprint=?2, updated_ms=?3
                                 WHERE pool_id=?1 AND credential_fingerprint IS NULL",
                                params![policy.pool_id(), credential_fingerprint, to_i64(now_ms)?],
                            )
                            .map_err(|_| store_unavailable())?;
                            transaction_failpoint!(AdoptAfterCredentialFingerprint);
                        }
                        if stored
                            .degraded_reason
                            .as_deref()
                            .is_some_and(is_transient_adoption_degradation)
                        {
                            tx.execute(
                                "UPDATE reserved_pools SET degraded_reason=NULL, updated_ms=?2
                                 WHERE pool_id=?1",
                                params![policy.pool_id(), to_i64(now_ms)?],
                            )
                            .map_err(|_| store_unavailable())?;
                            transaction_failpoint!(AdoptAfterTransientDegradeClear);
                        }
                        CapabilityStatus::Ready
                    }
                }
                Some(stored) => {
                    if stored.booking_epoch_secs != booking_epoch_secs
                        && has_nonended_epoch_allocations(
                            tx,
                            policy.pool_id(),
                            stored.booking_epoch_secs,
                            now_ms,
                        )?
                    {
                        set_pool_degraded(tx, policy.pool_id(), "policy_mismatch", now_ms)?;
                        CapabilityStatus::PolicyMismatch
                    } else {
                        let mut degraded = None;
                        for (seeded_day_key, authorized, available) in
                            read_current_and_future_pool_days(tx, policy.pool_id(), &day_key)?
                        {
                            let committed = checked_sub(authorized, available)?;
                            if policy.daily_authorized_micros < committed {
                                degraded.get_or_insert("daily_ceiling_below_committed");
                            } else {
                                // A higher generation may resize authority that
                                // has not begun yet. The current UTC day remains
                                // seed-once: an increase there would refill money
                                // already spent before this restart. Future days
                                // have not become spendable yet, so they adopt the
                                // new generation in either direction while keeping
                                // every existing booking commitment intact.
                                let authorized_target = if seeded_day_key == day_key {
                                    authorized.min(policy.daily_authorized_micros)
                                } else {
                                    policy.daily_authorized_micros
                                };
                                if authorized_target == authorized {
                                    continue;
                                }
                                tx.execute(
                                    "UPDATE reserved_pool_days
                                     SET authorized_micros=?3, unbooked_available_micros=?4,
                                         updated_ms=?5
                                     WHERE pool_id=?1 AND day_key=?2",
                                    params![
                                        policy.pool_id(),
                                        &seeded_day_key,
                                        to_i64(authorized_target)?,
                                        to_i64(checked_sub(authorized_target, committed)?)?,
                                        to_i64(now_ms)?,
                                    ],
                                )
                                .map_err(|_| store_unavailable())?;
                                transaction_failpoint!(AdoptAfterPoolDayResize);
                                // Seeded rows already have materialized
                                // burn samples from their booking writes. Keep
                                // that bounded projection in the same transaction
                                // as the authority resize so it cannot later
                                // display the old availability.
                                materialize_pool(
                                    tx,
                                    policy.pool_id(),
                                    &seeded_day_key,
                                    now_ms,
                                    &self.limits,
                                )?;
                            }
                        }
                        let nonended_epochs = read_nonended_epochs(
                            tx,
                            policy.pool_id(),
                            stored.booking_epoch_secs,
                            now_ms,
                        )?;
                        for (
                            epoch_start,
                            slot_ceiling,
                            start_ceiling,
                            booked_slots,
                            booked_starts,
                        ) in nonended_epochs
                        {
                            if policy.concurrency_slots < booked_slots
                                || policy.starts_per_epoch < booked_starts
                            {
                                degraded.get_or_insert("epoch_ceiling_below_committed");
                                continue;
                            }
                            // Current-epoch authority is seed-once for the same
                            // reason as today's money. A future epoch has not
                            // begun dispatching, so a new generation may resize
                            // its ceilings while preserving booked commitments.
                            let slot_target = if epoch_start <= now_ms {
                                policy.concurrency_slots.min(slot_ceiling)
                            } else {
                                policy.concurrency_slots
                            };
                            let start_target = if epoch_start <= now_ms {
                                policy.starts_per_epoch.min(start_ceiling)
                            } else {
                                policy.starts_per_epoch
                            };
                            tx.execute(
                                "UPDATE reserved_pool_epochs
                             SET slot_ceiling=?3, start_ceiling=?4, updated_ms=?5
                             WHERE pool_id=?1 AND epoch_start_ms=?2",
                                params![
                                    policy.pool_id(),
                                    to_i64(epoch_start)?,
                                    to_i64(slot_target)?,
                                    to_i64(start_target)?,
                                    to_i64(now_ms)?,
                                ],
                            )
                            .map_err(|_| store_unavailable())?;
                            transaction_failpoint!(AdoptAfterEpochResize);
                        }
                        tx.execute(
                            "UPDATE reserved_pools SET
                            generation=?2, credential_fingerprint=?3, enabled=?4,
                            degraded_reason=?5, allowed_models_json=?6,
                            daily_authorized_micros=?7, concurrency_ceiling=?8,
                            starts_per_epoch=?9, booking_epoch_secs=?10,
                            max_output_tokens=?11, updated_ms=?12
                         WHERE pool_id=?1",
                            params![
                                policy.pool_id(),
                                to_i64(policy.generation)?,
                                credential_fingerprint,
                                i64::from(policy.enabled),
                                degraded,
                                models_json,
                                to_i64(policy.daily_authorized_micros)?,
                                to_i64(policy.concurrency_slots)?,
                                to_i64(policy.starts_per_epoch)?,
                                to_i64(booking_epoch_secs)?,
                                to_i64(policy.max_output_tokens)?,
                                to_i64(now_ms)?,
                            ],
                        )
                        .map_err(|_| store_unavailable())?;
                        transaction_failpoint!(AdoptAfterPoolPolicyUpdate);
                        if degraded.is_some() {
                            CapabilityStatus::Degraded
                        } else if credential_fingerprint.is_none() {
                            CapabilityStatus::CredentialMissing
                        } else {
                            CapabilityStatus::Ready
                        }
                    }
                }
            };
            append_event(
                tx,
                None,
                Some(policy.pool_id()),
                "pool_policy_observed",
                None,
                serde_json::json!({
                    "generation": policy.generation,
                    "status": status,
                    "source_kind": "process_env"
                }),
                now_ms,
            )?;
            transaction_failpoint!(AdoptAfterEvent);
            // Every generation upgrade that changes a pool-day authority row
            // materializes that exact day inline above. All other adoption
            // branches change policy/credential status only, which is absent
            // from the burn-bucket schema. A final materialization here was
            // therefore either missing-row or byte-identical work.
            Ok(status)
        })
    }

    pub(super) fn pool_status(
        &self,
        pool_id: &str,
        credential_present: bool,
    ) -> Result<CapabilityStatus, ReservedError> {
        if !self.ready() {
            return Ok(CapabilityStatus::StoreUnavailable);
        }
        let conn = self.writer.conn.lock();
        if !self.ready() {
            return Ok(CapabilityStatus::StoreUnavailable);
        }
        let row = conn
            .query_row(
                "SELECT enabled, degraded_reason FROM reserved_pools WHERE pool_id=?1",
                params![pool_id],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .map_err(|_| self.latch_store_unavailable())?;
        let Some((enabled, degraded)) = row else {
            self.writer.ready.store(false, Ordering::Release);
            return Ok(CapabilityStatus::StoreUnavailable);
        };
        if enabled == 0 {
            return Ok(CapabilityStatus::Disabled);
        }
        if !credential_present {
            return Ok(CapabilityStatus::CredentialMissing);
        }
        Ok(match degraded.as_deref() {
            Some("credential_generation_mismatch") => {
                CapabilityStatus::CredentialGenerationMismatch
            }
            Some("policy_mismatch") => CapabilityStatus::PolicyMismatch,
            Some(_) => CapabilityStatus::Degraded,
            None => CapabilityStatus::Ready,
        })
    }

    fn with_write_tx<T>(
        &self,
        operation: impl FnOnce(&Transaction<'_>) -> Result<T, ReservedError>,
    ) -> Result<T, ReservedError> {
        if !self.ready() {
            return Err(store_unavailable());
        }
        let mut conn = self.writer.conn.lock();
        if !self.ready() {
            return Err(store_unavailable());
        }
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| {
                self.writer.ready.store(false, Ordering::Release);
                store_unavailable()
            })?;
        let value = match operation(&tx) {
            Ok(value) => value,
            Err(error) => {
                if matches!(
                    error.code,
                    ErrorCode::StoreUnavailable | ErrorCode::IntegrityViolation
                ) {
                    self.writer.ready.store(false, Ordering::Release);
                }
                return Err(error);
            }
        };
        tx.commit().map_err(|_| {
            self.writer.ready.store(false, Ordering::Release);
            store_unavailable()
        })?;
        Ok(value)
    }

    fn with_maintenance_write_tx<T>(
        &self,
        cancellation: &MaintenanceCancellation,
        operation: impl FnOnce(&Transaction<'_>) -> Result<T, ReservedError>,
    ) -> Result<T, ReservedError> {
        if !self.ready() || cancellation.is_cancelled() {
            return Err(self.latch_store_unavailable());
        }
        let mut conn = loop {
            if cancellation.is_cancelled() {
                return Err(self.latch_store_unavailable());
            }
            if let Some(conn) = self
                .writer
                .conn
                .try_lock_for(Duration::from_millis(MAINTENANCE_LOCK_POLL_MS))
            {
                break conn;
            }
        };
        if !self.ready() || cancellation.is_cancelled() {
            return Err(self.latch_store_unavailable());
        }
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| self.latch_store_unavailable())?;
        let value = match operation(&tx) {
            Ok(value) => value,
            Err(error) => {
                self.latch_authority_error(&error);
                return Err(error);
            }
        };
        // An interrupt between SQL statements can be a documented no-op.
        // This post-operation fence therefore prevents a cancelled command
        // from committing even when no individual statement observed it.
        if cancellation.is_cancelled() {
            return Err(self.latch_store_unavailable());
        }
        tx.commit().map_err(|_| self.latch_store_unavailable())?;
        Ok(value)
    }

    fn latch_store_unavailable(&self) -> ReservedError {
        self.writer.ready.store(false, Ordering::Release);
        store_unavailable()
    }

    fn latch_authority_error(&self, error: &ReservedError) {
        if matches!(
            error.code,
            ErrorCode::StoreUnavailable | ErrorCode::IntegrityViolation
        ) {
            self.writer.ready.store(false, Ordering::Release);
        }
    }
}

impl StoredPoolPolicy {
    fn matches(&self, incoming: &ReservedPoolPolicy, booking_epoch_secs: u64) -> bool {
        self.enabled == incoming.enabled
            && self.allowed_models == incoming.allowed_models
            && self.daily_authorized_micros == incoming.daily_authorized_micros
            && self.concurrency_ceiling == incoming.concurrency_slots
            && self.starts_per_epoch == incoming.starts_per_epoch
            && self.booking_epoch_secs == booking_epoch_secs
            && self.max_output_tokens == incoming.max_output_tokens
    }
}

fn configure(conn: &Connection) -> Result<(), ReservedError> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA busy_timeout=5000;
         PRAGMA foreign_keys=ON;",
    )
    .map_err(|_| store_unavailable())?;
    Ok(())
}

fn migrate(conn: &mut Connection, now_ms: u64) -> Result<(), ReservedError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS reserved_schema_migrations(
            version INTEGER PRIMARY KEY,
            applied_ms INTEGER NOT NULL,
            checksum TEXT NOT NULL
        );",
    )
    .map_err(|_| store_unavailable())?;
    let applied = {
        let mut stmt = conn
            .prepare("SELECT version, checksum FROM reserved_schema_migrations")
            .map_err(|_| store_unavailable())?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| store_unavailable())?;
        let mut applied = std::collections::BTreeMap::new();
        for row in rows {
            let (version, checksum) = row.map_err(|_| store_unavailable())?;
            let version = u32::try_from(version).map_err(|_| {
                integrity("reserved-capacity migration history has an invalid version")
            })?;
            if !schema::MIGRATIONS
                .iter()
                .any(|(expected, _)| *expected == version)
            {
                return Err(integrity(
                    "reserved-capacity migration history has an unknown version",
                ));
            }
            applied.insert(version, checksum);
        }
        applied
    };
    if let Some(last_applied) = applied.keys().next_back().copied() {
        let contiguous = schema::MIGRATIONS
            .iter()
            .take_while(|(version, _)| *version <= last_applied)
            .all(|(version, _)| applied.contains_key(version));
        if !contiguous {
            return Err(integrity(
                "reserved-capacity migration history is non-contiguous",
            ));
        }
    }
    for (version, ddl) in schema::MIGRATIONS {
        let checksum = hex::encode(Sha256::digest(ddl.as_bytes()));
        if let Some(existing) = applied.get(version) {
            if existing != &checksum {
                return Err(ReservedError::new(
                    ErrorCode::IntegrityViolation,
                    "reserved-capacity migration checksum mismatch",
                ));
            }
            continue;
        }
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| store_unavailable())?;
        tx.execute_batch(ddl).map_err(|_| store_unavailable())?;
        tx.execute(
            "INSERT INTO reserved_schema_migrations(version, applied_ms, checksum)
             VALUES (?1,?2,?3)",
            params![i64::from(*version), to_i64(now_ms)?, checksum],
        )
        .map_err(|_| store_unavailable())?;
        tx.commit().map_err(|_| store_unavailable())?;
    }
    Ok(())
}

fn read_pool_policy(
    tx: &Transaction<'_>,
    pool_id: &str,
) -> Result<Option<StoredPoolPolicy>, ReservedError> {
    let raw = tx
        .query_row(
            "SELECT generation, credential_fingerprint, enabled, degraded_reason,
                    allowed_models_json, daily_authorized_micros,
                    concurrency_ceiling, starts_per_epoch, booking_epoch_secs,
                    max_output_tokens
             FROM reserved_pools WHERE pool_id=?1",
            params![pool_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, i64>(9)?,
                ))
            },
        )
        .optional()
        .map_err(|_| store_unavailable())?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let models = serde_json::from_str::<Vec<String>>(&raw.4)
        .map_err(|_| integrity("reserved-capacity allowed-model policy is malformed"))?
        .into_iter()
        .collect();
    Ok(Some(StoredPoolPolicy {
        generation: from_i64(raw.0)?,
        credential_fingerprint: raw.1,
        enabled: raw.2 != 0,
        degraded_reason: raw.3,
        allowed_models: models,
        daily_authorized_micros: from_i64(raw.5)?,
        concurrency_ceiling: from_i64(raw.6)?,
        starts_per_epoch: from_i64(raw.7)?,
        booking_epoch_secs: from_i64(raw.8)?,
        max_output_tokens: from_i64(raw.9)?,
    }))
}

type EpochAllocation = (u64, u64, u64, u64, u64);

type PoolDayAllocation = (String, u64, u64);

fn read_current_and_future_pool_days(
    tx: &Transaction<'_>,
    pool_id: &str,
    current_day_key: &str,
) -> Result<Vec<PoolDayAllocation>, ReservedError> {
    let mut statement = tx
        .prepare(
            "SELECT day_key,authorized_micros,unbooked_available_micros
             FROM reserved_pool_days
             WHERE pool_id=?1 AND day_key>=?2
             ORDER BY day_key",
        )
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map(params![pool_id, current_day_key], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .map_err(|_| store_unavailable())?;
    let mut days = Vec::new();
    for row in rows {
        let (day_key, authorized, available) = row.map_err(|_| store_unavailable())?;
        days.push((day_key, from_i64(authorized)?, from_i64(available)?));
    }
    Ok(days)
}

fn read_nonended_epochs(
    tx: &Transaction<'_>,
    pool_id: &str,
    booking_epoch_secs: u64,
    now_ms: u64,
) -> Result<Vec<EpochAllocation>, ReservedError> {
    let epoch_ms = checked_mul(booking_epoch_secs, 1_000)?;
    let mut statement = tx
        .prepare(
            "SELECT epoch_start_ms,slot_ceiling,start_ceiling,booked_slots,booked_starts
             FROM reserved_pool_epochs
             WHERE pool_id=?1 AND (?2 < ?3 OR epoch_start_ms > ?2 - ?3)
             ORDER BY epoch_start_ms",
        )
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map(
            params![pool_id, to_i64(now_ms)?, to_i64(epoch_ms)?],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .map_err(|_| store_unavailable())?;
    let mut epochs = Vec::new();
    for row in rows {
        let row = row.map_err(|_| store_unavailable())?;
        epochs.push((
            from_i64(row.0)?,
            from_i64(row.1)?,
            from_i64(row.2)?,
            from_i64(row.3)?,
            from_i64(row.4)?,
        ));
    }
    Ok(epochs)
}

fn has_nonended_epoch_allocations(
    tx: &Transaction<'_>,
    pool_id: &str,
    booking_epoch_secs: u64,
    now_ms: u64,
) -> Result<bool, ReservedError> {
    Ok(
        read_nonended_epochs(tx, pool_id, booking_epoch_secs, now_ms)?
            .into_iter()
            .any(|(_, _, _, booked_slots, booked_starts)| booked_slots > 0 || booked_starts > 0),
    )
}

fn set_pool_degraded(
    tx: &Transaction<'_>,
    pool_id: &str,
    reason: &str,
    now_ms: u64,
) -> Result<(), ReservedError> {
    tx.execute(
        "UPDATE reserved_pools SET degraded_reason=?2, updated_ms=?3 WHERE pool_id=?1",
        params![pool_id, reason, to_i64(now_ms)?],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(PoolDegradedAfterUpdate);
    Ok(())
}

fn is_transient_adoption_degradation(reason: &str) -> bool {
    matches!(reason, "credential_generation_mismatch" | "policy_mismatch")
}

fn is_persistent_degradation(reason: &str) -> bool {
    !is_transient_adoption_degradation(reason)
}

fn append_event(
    tx: &Transaction<'_>,
    booking_id: Option<&str>,
    pool_id: Option<&str>,
    kind: &str,
    resource_version: Option<u64>,
    payload: serde_json::Value,
    now_ms: u64,
) -> Result<u64, ReservedError> {
    let payload = serde_json::to_string(&payload).map_err(|_| store_unavailable())?;
    if payload.len() > 16 * 1024 {
        return Err(integrity(
            "reserved-capacity event payload exceeded its bound",
        ));
    }
    tx.execute(
        "INSERT INTO capacity_events(
            booking_id,pool_id,kind,resource_version,payload_json,created_ms
         ) VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            booking_id,
            pool_id,
            kind,
            resource_version.map(to_i64).transpose()?,
            payload,
            to_i64(now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(AppendEventAfterInsert);
    let seq = from_i64(tx.last_insert_rowid())?;
    tx.execute(
        "UPDATE capacity_projection_meta
         SET generation=generation+1, latest_event_seq=?1, updated_ms=?2
         WHERE slot=0",
        params![to_i64(seq)?, to_i64(now_ms)?],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(AppendEventAfterProjectionMeta);
    Ok(seq)
}

fn materialize_pool(
    tx: &Transaction<'_>,
    pool_id: &str,
    day_key: &str,
    now_ms: u64,
    limits: &ProjectionLimits,
) -> Result<(), ReservedError> {
    let Some((available, committed, provisional)) = tx
        .query_row(
            "SELECT unbooked_available_micros, committed_final_micros,
                    provisional_consumed_micros
             FROM reserved_pool_days WHERE pool_id=?1 AND day_key=?2",
            params![pool_id, day_key],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|_| store_unavailable())?
    else {
        return Ok(());
    };
    let (remaining, active, released) = tx
        .query_row(
            BOOKING_DAY_TOTALS_LOOKUP_SQL,
            params![pool_id, day_key],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|_| store_unavailable())?
        .ok_or_else(|| integrity("reserved-capacity booking-day aggregate is missing"))?;
    let bucket_ms = checked_mul(limits.burn_bucket_secs, 1_000)?;
    let bucket_start = now_ms / bucket_ms * bucket_ms;
    tx.execute(
        "INSERT INTO capacity_burn_buckets(
            pool_id,day_key,bucket_start_ms,unbooked_available_micros,
            booking_remaining_micros,active_holds_micros,
            committed_final_micros,provisional_micros,released_history_micros
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(pool_id,day_key,bucket_start_ms) DO UPDATE SET
            unbooked_available_micros=excluded.unbooked_available_micros,
            booking_remaining_micros=excluded.booking_remaining_micros,
            active_holds_micros=excluded.active_holds_micros,
            committed_final_micros=excluded.committed_final_micros,
            provisional_micros=excluded.provisional_micros,
            released_history_micros=excluded.released_history_micros",
        params![
            pool_id,
            day_key,
            to_i64(bucket_start)?,
            available,
            remaining,
            active,
            committed,
            provisional,
            released,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(MaterializeAfterBucketUpsert);
    // Retention is per pool, so two booking days can be observed in the same
    // wall-clock bucket. The nonzero limit must preserve the row this write
    // just materialized; remaining capacity is filled from the newest history.
    tx.execute(
        "DELETE FROM capacity_burn_buckets
         WHERE pool_id=?1 AND rowid NOT IN (
             SELECT rowid FROM capacity_burn_buckets
             WHERE pool_id=?1
             ORDER BY (day_key=?2 AND bucket_start_ms=?3) DESC,
                      bucket_start_ms DESC,rowid DESC
             LIMIT ?4
         )",
        params![
            pool_id,
            day_key,
            to_i64(bucket_start)?,
            to_i64(limits.burn_bucket_limit as u64)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(MaterializeAfterRetentionDelete);
    Ok(())
}

fn read_booking(conn: &Connection, booking_id: &str) -> Result<BookingRow, ReservedError> {
    conn.query_row(
        "SELECT booking_id,authority_id,pool_id,pool_generation,provider,model,day_key,
                epoch_start_ms,end_ms,original_hold_micros,remaining_micros,
                active_dispatch_holds_micros,committed_final_micros,
                provisional_consumed_micros,released_micros,concurrency_slots,
                starts_reserved,starts_held,starts_consumed,active_dispatches,state,
                resource_version,epoch_closed,created_ms,updated_ms,terminal_ms
         FROM capacity_bookings WHERE booking_id=?1",
        params![booking_id],
        booking_from_row,
    )
    .optional()
    .map_err(|_| store_unavailable())?
    .ok_or_else(|| {
        ReservedError::new(ErrorCode::BookingNotFound, "capacity booking was not found")
            .for_resource(booking_id)
    })
}

fn booking_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BookingRow> {
    let provider = parse_provider(&row.get::<_, String>(4)?)?;
    let state = parse_booking_state(&row.get::<_, String>(20)?)?;
    Ok(BookingRow {
        booking_id: row.get(0)?,
        authority_id: row.get(1)?,
        pool_id: row.get(2)?,
        pool_generation: row.get::<_, i64>(3)? as u64,
        provider,
        model: row.get(5)?,
        day_key: row.get(6)?,
        epoch_start_ms: row.get::<_, i64>(7)? as u64,
        end_ms: row.get::<_, i64>(8)? as u64,
        original_hold_micros: row.get::<_, i64>(9)? as u64,
        remaining_micros: row.get::<_, i64>(10)? as u64,
        active_dispatch_holds_micros: row.get::<_, i64>(11)? as u64,
        committed_final_micros: row.get::<_, i64>(12)? as u64,
        provisional_consumed_micros: row.get::<_, i64>(13)? as u64,
        released_micros: row.get::<_, i64>(14)? as u64,
        concurrency_slots: row.get::<_, i64>(15)? as u64,
        starts_reserved: row.get::<_, i64>(16)? as u64,
        starts_held: row.get::<_, i64>(17)? as u64,
        starts_consumed: row.get::<_, i64>(18)? as u64,
        active_dispatches: row.get::<_, i64>(19)? as u64,
        state,
        resource_version: row.get::<_, i64>(21)? as u64,
        epoch_closed: row.get::<_, i64>(22)? != 0,
        created_ms: row.get::<_, i64>(23)? as u64,
        updated_ms: row.get::<_, i64>(24)? as u64,
        terminal_ms: row.get::<_, Option<i64>>(25)?.map(|value| value as u64),
    })
}

fn read_dispatch(conn: &Connection, dispatch_id: &str) -> Result<DispatchRow, ReservedError> {
    conn.query_row(
        "SELECT dispatch_id,booking_id,state,held_micros,final_micros,
                provisional_micros,start_held,start_consumed,acquired_ms,
                transport_handoff_ms,terminal_ms,terminal_kind,usage_completeness
         FROM capacity_dispatches WHERE dispatch_id=?1",
        params![dispatch_id],
        dispatch_from_row,
    )
    .optional()
    .map_err(|_| store_unavailable())?
    .ok_or_else(|| {
        ReservedError::new(ErrorCode::InvalidRequest, "capacity dispatch was not found")
            .for_resource(dispatch_id)
    })
}

fn dispatch_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DispatchRow> {
    Ok(DispatchRow {
        dispatch_id: row.get(0)?,
        booking_id: row.get(1)?,
        state: parse_dispatch_state(&row.get::<_, String>(2)?)?,
        held_micros: row.get::<_, i64>(3)? as u64,
        final_micros: row.get::<_, i64>(4)? as u64,
        provisional_micros: row.get::<_, i64>(5)? as u64,
        start_held: row.get::<_, i64>(6)? != 0,
        start_consumed: row.get::<_, i64>(7)? != 0,
        acquired_ms: row.get::<_, i64>(8)? as u64,
        transport_handoff_ms: row.get::<_, Option<i64>>(9)?.map(|value| value as u64),
        terminal_ms: row.get::<_, Option<i64>>(10)?.map(|value| value as u64),
        terminal_kind: row.get(11)?,
        usage_completeness: row.get(12)?,
    })
}

fn parse_provider(value: &str) -> rusqlite::Result<ReservedProvider> {
    match value {
        "anthropic" => Ok(ReservedProvider::Anthropic),
        "openai" => Ok(ReservedProvider::OpenAi),
        _ => Err(invalid_column("invalid reserved provider")),
    }
}

fn parse_booking_state(value: &str) -> rusqlite::Result<BookingState> {
    BookingState::from_db(value).ok_or_else(|| invalid_column("invalid booking state"))
}

fn parse_dispatch_state(value: &str) -> rusqlite::Result<DispatchState> {
    DispatchState::from_db(value).ok_or_else(|| invalid_column("invalid dispatch state"))
}

fn invalid_column(message: &'static str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            message,
        )),
    )
}

fn to_i64(value: u64) -> Result<i64, ReservedError> {
    i64::try_from(value).map_err(|_| {
        ReservedError::new(
            ErrorCode::InvalidRequest,
            "reserved-capacity integer exceeds SQLite range",
        )
    })
}

fn from_i64(value: i64) -> Result<u64, ReservedError> {
    u64::try_from(value).map_err(|_| integrity("reserved-capacity stored a negative counter"))
}

fn checked_add(left: u64, right: u64) -> Result<u64, ReservedError> {
    left.checked_add(right)
        .filter(|value| *value <= i64::MAX as u64)
        .ok_or_else(|| {
            ReservedError::new(
                ErrorCode::InvalidRequest,
                "reserved-capacity integer addition overflowed",
            )
        })
}

fn checked_sub(left: u64, right: u64) -> Result<u64, ReservedError> {
    left.checked_sub(right)
        .ok_or_else(|| integrity("reserved-capacity integer subtraction underflowed"))
}

fn checked_mul(left: u64, right: u64) -> Result<u64, ReservedError> {
    left.checked_mul(right)
        .filter(|value| *value <= i64::MAX as u64)
        .ok_or_else(|| {
            ReservedError::new(
                ErrorCode::InvalidRequest,
                "reserved-capacity integer multiplication overflowed",
            )
        })
}

fn store_unavailable() -> ReservedError {
    ReservedError::new(
        ErrorCode::StoreUnavailable,
        "reserved-capacity store is unavailable",
    )
}

fn integrity(message: &'static str) -> ReservedError {
    ReservedError::new(ErrorCode::IntegrityViolation, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_migrations_through(conn: &Connection, through: u32) {
        conn.execute_batch(
            "PRAGMA foreign_keys=ON;
             CREATE TABLE reserved_schema_migrations(
                version INTEGER PRIMARY KEY,
                applied_ms INTEGER NOT NULL,
                checksum TEXT NOT NULL
             );",
        )
        .unwrap();
        for (version, ddl) in schema::MIGRATIONS
            .iter()
            .filter(|(version, _)| *version <= through)
        {
            conn.execute_batch(ddl).unwrap();
            let checksum = hex::encode(Sha256::digest(ddl.as_bytes()));
            conn.execute(
                "INSERT INTO reserved_schema_migrations(version,applied_ms,checksum)
                 VALUES (?1,0,?2)",
                params![i64::from(*version), checksum],
            )
            .unwrap();
        }
    }

    fn test_limits() -> ProjectionLimits {
        ProjectionLimits {
            booking_table_limit: 20,
            event_limit: 20,
            burn_bucket_secs: 300,
            burn_bucket_limit: 20,
        }
    }

    fn test_anthropic_policy() -> ReservedPoolPolicy {
        ReservedPoolPolicy {
            provider: ReservedProvider::Anthropic,
            enabled: true,
            generation: 1,
            daily_authorized_micros: 10_000,
            concurrency_slots: 2,
            starts_per_epoch: 4,
            max_output_tokens: 1_024,
            allowed_models: BTreeSet::from(["claude-sonnet-5".to_owned()]),
        }
    }

    #[cfg(unix)]
    fn custody_test_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "throttle-reserved-custody-{label}-{}",
            uuid::Uuid::new_v4()
        ))
    }

    #[cfg(unix)]
    fn unix_mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    #[cfg(unix)]
    fn unix_uid(path: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt as _;

        std::fs::symlink_metadata(path).unwrap().uid()
    }

    #[cfg(unix)]
    #[test]
    fn reserved_store_custody_creates_private_directory_database_and_sidecars() {
        let root = custody_test_root("fresh");
        let nested = root.join("nested");
        let directory = nested.join("state");
        let store = Store::open(&directory, test_limits(), 0).unwrap();
        let database = directory.join(DATABASE_FILE);
        let owner_uid = unsafe { libc::geteuid() };

        for path in [&root, &nested, &directory] {
            assert_eq!(unix_mode(path), PRIVATE_DIRECTORY_MODE);
            assert_eq!(unix_uid(path), owner_uid);
        }
        assert_eq!(unix_mode(&database), PRIVATE_FILE_MODE);
        assert_eq!(unix_uid(&database), owner_uid);
        for suffix in ["-wal", "-shm"] {
            let sidecar = sqlite_sidecar_path(&database, suffix);
            assert!(
                sidecar.is_file(),
                "WAL authority did not materialize the {suffix} sidecar"
            );
            assert_eq!(unix_mode(&sidecar), PRIVATE_FILE_MODE);
            assert_eq!(unix_uid(&sidecar), owner_uid);
        }

        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reserved_store_custody_tightens_owner_controlled_legacy_modes() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = custody_test_root("tighten");
        let directory = root.join("state");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777)).unwrap();
        let database = directory.join(DATABASE_FILE);
        for path in [
            database.clone(),
            sqlite_sidecar_path(&database, "-wal"),
            sqlite_sidecar_path(&database, "-shm"),
        ] {
            std::fs::write(&path, []).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        }

        let store = Store::open(&directory, test_limits(), 0).unwrap();
        assert_eq!(unix_mode(&directory), PRIVATE_DIRECTORY_MODE);
        assert_eq!(unix_mode(&database), PRIVATE_FILE_MODE);
        for suffix in ["-wal", "-shm"] {
            let sidecar = sqlite_sidecar_path(&database, suffix);
            assert!(sidecar.is_file(), "pre-existing {suffix} sidecar vanished");
            assert_eq!(unix_mode(&sidecar), PRIVATE_FILE_MODE);
        }

        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reserved_store_custody_refuses_nonsticky_shared_writable_ancestor() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = custody_test_root("unsafe-ancestor");
        let directory = root.join("state");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();

        let error = Store::open(&directory, test_limits(), 0)
            .err()
            .expect("non-sticky shared-writable ancestor must be refused");
        assert_eq!(error.code, ErrorCode::StoreUnavailable);
        assert!(
            !directory.join(DATABASE_FILE).exists(),
            "unsafe ancestor refusal left a plausible empty authority"
        );

        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reserved_store_custody_refuses_foreign_owned_ancestors_regardless_of_sticky_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        const EXPECTED_UID: u32 = 42_001;
        const FOREIGN_UID: u32 = 42_002;
        for mode in [0o755, 0o1777] {
            assert!(
                !unix_ancestor_owner_and_mode_are_trusted(FOREIGN_UID, mode, EXPECTED_UID),
                "foreign-owned ancestor mode {mode:o} was trusted"
            );
        }

        // Drive the real path walker with an injected expected owner so its
        // ownership check cannot be replaced by a disconnected predicate.
        // A process running as root cannot manufacture a foreign-owned inode
        // without chown; the predicate sabotage above remains unconditional.
        let actual_uid = unsafe { libc::geteuid() };
        if actual_uid == 0 {
            return;
        }
        let injected_owner_uid = if actual_uid == 1 { 2 } else { 1 };
        for (label, mode) in [("foreign-0755", 0o755), ("foreign-1777", 0o1777)] {
            let root = custody_test_root(label);
            let directory = root.join("state");
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();

            let error = validate_unix_ancestor_custody(&directory, injected_owner_uid)
                .expect_err("foreign-owned ancestor must be refused");
            assert_eq!(error.code, ErrorCode::StoreUnavailable);

            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn reserved_store_custody_refuses_directory_database_and_sidecar_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let directory_root = custody_test_root("directory-symlink");
        std::fs::create_dir_all(&directory_root).unwrap();
        let target_directory = directory_root.join("target");
        std::fs::create_dir(&target_directory).unwrap();
        let linked_directory = directory_root.join("linked-state");
        symlink(&target_directory, &linked_directory).unwrap();
        let error = Store::open(&linked_directory, test_limits(), 0)
            .err()
            .expect("directory symlink must be refused");
        assert_eq!(error.code, ErrorCode::StoreUnavailable);
        assert!(
            !target_directory.join(DATABASE_FILE).exists(),
            "directory symlink refusal wrote into its target"
        );
        std::fs::remove_dir_all(directory_root).unwrap();

        for artifact_suffix in [None, Some("-wal"), Some("-shm"), Some("-journal")] {
            let label = artifact_suffix
                .unwrap_or("database")
                .trim_start_matches('-');
            let root = custody_test_root(label);
            let directory = root.join("state");
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::set_permissions(
                &directory,
                std::fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE),
            )
            .unwrap();
            let database = directory.join(DATABASE_FILE);
            let artifact = artifact_suffix
                .map(|suffix| sqlite_sidecar_path(&database, suffix))
                .unwrap_or_else(|| database.clone());
            let target = root.join("outside-target");
            let marker = format!("outside-target-{label}");
            std::fs::write(&target, marker.as_bytes()).unwrap();
            symlink(&target, &artifact).unwrap();

            let error = Store::open(&directory, test_limits(), 0)
                .err()
                .expect("SQLite artifact symlink must be refused");
            assert_eq!(error.code, ErrorCode::StoreUnavailable);
            assert_eq!(
                std::fs::read(&target).unwrap(),
                marker.as_bytes(),
                "{label} symlink refusal changed its target"
            );
            if artifact_suffix.is_some() {
                assert!(
                    !database.exists(),
                    "{label} sidecar refusal left a plausible empty authority"
                );
            }
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn reserved_store_custody_rejects_wrong_owner_before_mode_tightening() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let root = custody_test_root("wrong-owner");
        let directory = root.join("state");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        let actual_uid = std::fs::metadata(&directory).unwrap().uid();
        let wrong_uid = actual_uid.checked_add(1).unwrap_or(actual_uid - 1);
        assert_ne!(actual_uid, wrong_uid);

        let directory_error = secure_unix_directory_for_owner(&directory, wrong_uid).unwrap_err();
        assert_eq!(directory_error.code, ErrorCode::StoreUnavailable);
        assert_eq!(
            unix_mode(&directory),
            0o755,
            "wrong-owner directory refusal chmoded an unowned inode"
        );

        let database = directory.join(DATABASE_FILE);
        for (path, disposition) in std::iter::once((database.clone(), FileDisposition::Create))
            .chain(SQLITE_SIDECAR_SUFFIXES.map(|suffix| {
                (
                    sqlite_sidecar_path(&database, suffix),
                    FileDisposition::ExistingOnly,
                )
            }))
        {
            std::fs::write(&path, []).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let error = secure_unix_file(&path, disposition, wrong_uid).unwrap_err();
            assert_eq!(error.code, ErrorCode::StoreUnavailable);
            assert_eq!(
                unix_mode(&path),
                0o644,
                "wrong-owner refusal chmoded {}",
                path.display()
            );
        }

        std::fs::remove_dir_all(root).unwrap();
    }

    fn create_store_booking(
        store: &Store,
        epoch_start_ms: u64,
        idempotency_key: &str,
    ) -> BookingResource {
        store
            .create_booking(CreateInput {
                authority_id: "local-install:test".to_owned(),
                idempotency_key: idempotency_key.to_owned(),
                digest: RequestDigest::from_exact_body(idempotency_key.as_bytes()),
                provider: ReservedProvider::Anthropic,
                model: "claude-sonnet-5".to_owned(),
                epoch_start_ms,
                end_ms: epoch_start_ms + 3_600_000,
                day_key: super::super::wire::unix_ms_to_day_key(epoch_start_ms),
                hold_micros: 1_000,
                concurrency_slots: 1,
                starts: 2,
                now_ms: 0,
                request_id: format!("request-{idempotency_key}"),
            })
            .unwrap()
    }

    fn claim_store_dispatch(
        store: &Store,
        booking_id: &str,
        idempotency_key: &str,
        now_ms: u64,
    ) -> Result<DispatchAcquireResult, ReservedError> {
        store.claim_dispatch(AcquireInput {
            authority_id: "local-install:test".to_owned(),
            booking_id: booking_id.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
            digest: RequestDigest::from_exact_body(idempotency_key.as_bytes()),
            provider: ReservedProvider::Anthropic,
            model: "claude-sonnet-5".to_owned(),
            held_micros: 100,
            pricing_version: "pricing-v1".to_owned(),
            now_ms,
        })
    }

    fn migration_history_with(version: i64) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE reserved_schema_migrations(
                version INTEGER PRIMARY KEY,
                applied_ms INTEGER NOT NULL,
                checksum TEXT NOT NULL
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO reserved_schema_migrations(version,applied_ms,checksum)
             VALUES (?1,0,'sabotage')",
            params![version],
        )
        .unwrap();
        conn
    }

    #[test]
    fn migration_history_rejects_negative_and_future_versions() {
        for version in [-1, i64::from(schema::MIGRATIONS.last().unwrap().0) + 1] {
            let mut conn = migration_history_with(version);
            let error = migrate(&mut conn, 0).unwrap_err();
            assert_eq!(error.code, ErrorCode::IntegrityViolation);
        }
    }

    #[test]
    fn migration_history_rejects_a_known_but_noncontiguous_version() {
        let mut conn = migration_history_with(2);
        let error = migrate(&mut conn, 0).unwrap_err();
        assert_eq!(error.code, ErrorCode::IntegrityViolation);
    }

    #[test]
    fn migration_backfills_booking_day_totals_and_installs_fail_closed_updates() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply_migrations_through(&conn, 4);
        conn.execute_batch(
            "INSERT INTO reserved_pools(
                pool_id,provider,generation,source_kind,credential_fingerprint,
                enabled,degraded_reason,allowed_models_json,daily_authorized_micros,
                concurrency_ceiling,starts_per_epoch,booking_epoch_secs,
                max_output_tokens,updated_ms
             ) VALUES (
                'reserved-anthropic-api','anthropic',1,'process_env','fingerprint',
                1,NULL,'[\"claude-sonnet-5\"]',20,2,4,3600,1024,0
             );
             INSERT INTO reserved_pool_days(
                pool_id,day_key,authorized_micros,unbooked_available_micros,
                committed_final_micros,provisional_consumed_micros,updated_ms
             ) VALUES ('reserved-anthropic-api','2026-08-10',20,6,3,1,0);
             INSERT INTO capacity_bookings(
                booking_id,authority_id,pool_id,pool_generation,provider,model,day_key,
                epoch_start_ms,end_ms,original_hold_micros,remaining_micros,
                active_dispatch_holds_micros,committed_final_micros,
                provisional_consumed_micros,released_micros,concurrency_slots,
                starts_reserved,starts_held,starts_consumed,active_dispatches,state,
                resource_version,epoch_closed,created_ms,updated_ms,terminal_ms
             ) VALUES
                ('booking-a','local','reserved-anthropic-api',1,'anthropic',
                 'claude-sonnet-5','2026-08-10',0,3600000,10,4,2,1,1,2,
                 1,2,0,1,1,'ACTIVE',1,0,0,0,NULL),
                ('booking-b','local','reserved-anthropic-api',1,'anthropic',
                 'claude-sonnet-5','2026-08-10',0,3600000,7,3,1,2,0,1,
                 1,2,0,1,1,'ACTIVE',1,0,0,0,NULL);",
        )
        .unwrap();

        migrate(&mut conn, 1).unwrap();
        let read_totals = |conn: &Connection| {
            conn.query_row(
                "SELECT remaining_micros,active_dispatch_holds_micros,
                        committed_final_micros,provisional_consumed_micros,released_micros
                 FROM capacity_booking_day_totals
                 WHERE pool_id='reserved-anthropic-api' AND day_key='2026-08-10'",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .unwrap()
        };
        assert_eq!(read_totals(&conn), (7, 3, 3, 1, 3));
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM reserved_schema_migrations WHERE version=5",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1,
            "backfill and its migration receipt must commit together"
        );

        conn.execute(
            "UPDATE capacity_bookings
             SET remaining_micros=3,active_dispatch_holds_micros=3
             WHERE booking_id='booking-a'",
            [],
        )
        .unwrap();
        assert_eq!(read_totals(&conn), (6, 4, 3, 1, 3));
        conn.execute(
            "UPDATE capacity_bookings SET
                remaining_micros=1,active_dispatch_holds_micros=1,
                committed_final_micros=3,provisional_consumed_micros=2,
                released_micros=3
             WHERE booking_id='booking-a'",
            [],
        )
        .unwrap();
        assert_eq!(
            read_totals(&conn),
            (4, 2, 5, 2, 4),
            "every materialized booking counter must move by its exact delta"
        );

        let integer_error = conn
            .execute(
                "UPDATE capacity_booking_day_totals SET remaining_micros=1.5
                 WHERE pool_id='reserved-anthropic-api' AND day_key='2026-08-10'",
                [],
            )
            .unwrap_err();
        assert!(
            integer_error
                .to_string()
                .contains("CHECK constraint failed"),
            "aggregate accepted non-integer arithmetic: {integer_error}"
        );
        assert_eq!(read_totals(&conn), (4, 2, 5, 2, 4));

        conn.execute(
            "DELETE FROM capacity_booking_day_totals
             WHERE pool_id='reserved-anthropic-api' AND day_key='2026-08-10'",
            [],
        )
        .unwrap();
        let error = conn
            .execute(
                "UPDATE capacity_bookings SET remaining_micros=0,
                    active_dispatch_holds_micros=2 WHERE booking_id='booking-a'",
                [],
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("capacity booking day aggregate is missing or corrupt"),
            "aggregate sabotage did not trip the write fence: {error}"
        );
        assert_eq!(
            conn.query_row(
                "SELECT remaining_micros FROM capacity_bookings WHERE booking_id='booking-a'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1,
            "a rejected aggregate update must roll back the booking mutation"
        );
    }

    #[test]
    fn failed_aggregate_migration_rolls_back_table_backfill_and_receipt() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply_migrations_through(&conn, 4);
        conn.execute_batch(
            "CREATE TRIGGER capacity_booking_day_totals_after_pool_day_insert
             AFTER INSERT ON reserved_pool_days BEGIN SELECT 1; END;",
        )
        .unwrap();

        let error = migrate(&mut conn, 1).unwrap_err();
        assert_eq!(error.code, ErrorCode::StoreUnavailable);
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type='table' AND name='capacity_booking_day_totals'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0,
            "a failed trigger install left the aggregate table/backfill committed"
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM reserved_schema_migrations WHERE version=5",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0,
            "a failed aggregate migration left a false version receipt"
        );
    }

    #[test]
    fn materialization_uses_one_composite_key_lookup() {
        let conn = Connection::open_in_memory().unwrap();
        for (_, ddl) in schema::MIGRATIONS {
            conn.execute_batch(ddl).unwrap();
        }
        let sql = format!("EXPLAIN QUERY PLAN {BOOKING_DAY_TOTALS_LOOKUP_SQL}");
        let mut statement = conn.prepare(&sql).unwrap();
        let details = statement
            .query_map(params!["reserved-anthropic-api", "2026-08-10"], |row| {
                row.get::<_, String>(3)
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details.iter().any(|detail| {
                detail.contains("SEARCH capacity_booking_day_totals")
                    && detail.contains("pool_id=?")
                    && detail.contains("day_key=?")
            }),
            "materialization lost its composite-key lookup: {details:?}"
        );
        assert!(
            details
                .iter()
                .all(|detail| !detail.contains("capacity_bookings")),
            "materialization reached booking history: {details:?}"
        );
    }

    #[test]
    fn concurrent_last_unit_is_granted_once_and_aggregate_sabotage_is_detected() {
        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-daily-aggregate-{}",
            uuid::Uuid::new_v4()
        ));
        let store = Store::open(&directory, test_limits(), 0).unwrap();
        let policy = ReservedPoolPolicy {
            provider: ReservedProvider::Anthropic,
            enabled: true,
            generation: 1,
            daily_authorized_micros: 1,
            concurrency_slots: 2,
            starts_per_epoch: 2,
            max_output_tokens: 1,
            allowed_models: BTreeSet::from(["claude-sonnet-5".to_owned()]),
        };
        assert_eq!(
            store
                .adopt_pool(&policy, 3_600, Some("fingerprint"), 0)
                .unwrap(),
            CapabilityStatus::Ready
        );

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles = (0..2)
            .map(|index| {
                let contender = store.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let key = format!("last-unit-booking-{index:02}");
                    contender.create_booking(CreateInput {
                        authority_id: "local-install:test".to_owned(),
                        idempotency_key: key.clone(),
                        digest: RequestDigest::from_exact_body(key.as_bytes()),
                        provider: ReservedProvider::Anthropic,
                        model: "claude-sonnet-5".to_owned(),
                        epoch_start_ms: 0,
                        end_ms: 3_600_000,
                        day_key: "1970-01-01".to_owned(),
                        hold_micros: 1,
                        concurrency_slots: 1,
                        starts: 1,
                        now_ms: index + 1,
                        request_id: format!("request-{index}"),
                    })
                })
            })
            .collect::<Vec<_>>();
        let outcomes = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
        let errors = outcomes
            .iter()
            .filter_map(|result| result.as_ref().err())
            .collect::<Vec<_>>();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code, ErrorCode::MoneyUnavailable);

        {
            let conn = store.writer.conn.lock();
            assert_eq!(
                conn.query_row(
                    "SELECT authorized_micros,unbooked_available_micros
                     FROM reserved_pool_days
                     WHERE pool_id='reserved-anthropic-api' AND day_key='1970-01-01'",
                    [],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
                )
                .unwrap(),
                (1, 0)
            );
            assert_eq!(
                conn.query_row(
                    "SELECT remaining_micros,active_dispatch_holds_micros,
                            committed_final_micros,provisional_consumed_micros,released_micros
                     FROM capacity_booking_day_totals
                     WHERE pool_id='reserved-anthropic-api' AND day_key='1970-01-01'",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, i64>(4)?,
                        ))
                    },
                )
                .unwrap(),
                (1, 0, 0, 0, 0)
            );
            assert_eq!(
                conn.query_row(
                    "SELECT unbooked_available_micros,booking_remaining_micros
                     FROM capacity_burn_buckets
                     WHERE pool_id='reserved-anthropic-api' AND day_key='1970-01-01'",
                    [],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
                )
                .unwrap(),
                (0, 1),
                "the bounded projection must observe the transaction's aggregate"
            );
        }
        assert!(store.audit().unwrap().ok);

        drop(store);
        let store = Store::open(&directory, test_limits(), 3).unwrap();
        {
            let conn = store.writer.conn.lock();
            assert_eq!(
                conn.query_row(
                    "SELECT remaining_micros FROM capacity_booking_day_totals
                     WHERE pool_id='reserved-anthropic-api' AND day_key='1970-01-01'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
                1,
                "restart must retain the exact durable aggregate"
            );
        }

        {
            let conn = store.writer.conn.lock();
            conn.execute(
                "UPDATE capacity_booking_day_totals SET remaining_micros=2
                 WHERE pool_id='reserved-anthropic-api' AND day_key='1970-01-01'",
                [],
            )
            .unwrap();
        }
        let report = store.audit().unwrap();
        assert!(!report.ok);
        assert!(
            report
                .violations
                .iter()
                .any(|violation| violation.scope == "booking_day_aggregate"),
            "full-history sabotage did not trip the aggregate detector: {report:?}"
        );

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reserved_store_audit_future_epoch_never_authorizes_an_early_handoff() {
        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-future-epoch-{}",
            uuid::Uuid::new_v4()
        ));
        let store = Store::open(&directory, test_limits(), 0).unwrap();
        let policy = test_anthropic_policy();
        assert_eq!(
            store
                .adopt_pool(&policy, 3_600, Some("fingerprint"), 0)
                .unwrap(),
            CapabilityStatus::Ready
        );
        let epoch_start_ms = 3_600_000;
        let booking = create_store_booking(&store, epoch_start_ms, "future-epoch-booking");

        let early = claim_store_dispatch(
            &store,
            &booking.booking_id,
            "future-epoch-dispatch-early",
            epoch_start_ms - 1,
        )
        .unwrap_err();
        assert_eq!(early.code, ErrorCode::WindowUnaligned);
        let untouched = read_booking(&store.writer.conn.lock(), &booking.booking_id).unwrap();
        assert_eq!(untouched.remaining_micros, 1_000);
        assert_eq!(untouched.starts_held, 0);
        assert_eq!(untouched.active_dispatches, 0);

        let acquired = claim_store_dispatch(
            &store,
            &booking.booking_id,
            "future-epoch-dispatch-rewind",
            epoch_start_ms,
        )
        .unwrap()
        .dispatch;
        let rewound = store
            .mark_submitting(&acquired.dispatch_id, epoch_start_ms - 1)
            .unwrap();
        assert!(
            !rewound.send_once,
            "a clock rewind crossed transport handoff"
        );
        assert_eq!(rewound.dispatch.state, DispatchState::RecoveredAcquired);

        let acquired = claim_store_dispatch(
            &store,
            &booking.booking_id,
            "future-epoch-dispatch-current",
            epoch_start_ms,
        )
        .unwrap()
        .dispatch;
        let current = store
            .mark_submitting(&acquired.dispatch_id, epoch_start_ms)
            .unwrap();
        assert!(current.send_once);
        assert_eq!(current.dispatch.state, DispatchState::Submitting);
        assert!(store.audit().unwrap().ok);

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reserved_store_audit_persistent_degradation_survives_transient_reopen_errors() {
        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-persistent-degradation-{}",
            uuid::Uuid::new_v4()
        ));
        let store = Store::open(&directory, test_limits(), 0).unwrap();
        let policy = test_anthropic_policy();
        store
            .adopt_pool(&policy, 3_600, Some("fingerprint"), 0)
            .unwrap();
        let booking = create_store_booking(&store, 0, "persistent-degradation-booking");
        let dispatch = claim_store_dispatch(
            &store,
            &booking.booking_id,
            "persistent-degradation-dispatch",
            1,
        )
        .unwrap()
        .dispatch;
        assert!(
            store
                .mark_submitting(&dispatch.dispatch_id, 2)
                .unwrap()
                .send_once
        );
        let terminal = store
            .complete_definitive(DefinitiveInput {
                dispatch_id: dispatch.dispatch_id,
                actual_micros: 101,
                token_spend_json: None,
                now_ms: 3,
            })
            .unwrap();
        assert_eq!(
            terminal.integrity_error,
            Some(ErrorCode::ActualExceededHold)
        );
        assert_eq!(
            store
                .pool_status(policy.pool_id(), true)
                .expect("read persistent degradation"),
            CapabilityStatus::Degraded
        );

        assert_eq!(
            store
                .adopt_pool(&policy, 3_600, Some("different-fingerprint"), 4)
                .unwrap(),
            CapabilityStatus::Degraded,
            "a transient fingerprint mismatch replaced the accounting latch"
        );
        assert_eq!(
            store
                .adopt_pool(&policy, 3_600, Some("fingerprint"), 5)
                .unwrap(),
            CapabilityStatus::Degraded,
            "a healthy same-generation reopen cleared the accounting latch"
        );
        let reason = store
            .writer
            .conn
            .lock()
            .query_row(
                "SELECT degraded_reason FROM reserved_pools WHERE pool_id=?1",
                params![policy.pool_id()],
                |row| row.get::<_, Option<String>>(0),
            )
            .unwrap();
        assert_eq!(reason.as_deref(), Some("actual_exceeded_hold"));

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reserved_store_audit_missing_epoch_authority_is_not_vacuously_green() {
        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-missing-epoch-{}",
            uuid::Uuid::new_v4()
        ));
        let store = Store::open(&directory, test_limits(), 0).unwrap();
        let policy = test_anthropic_policy();
        store
            .adopt_pool(&policy, 3_600, Some("fingerprint"), 0)
            .unwrap();
        let booking = create_store_booking(&store, 0, "missing-epoch-booking");
        {
            let conn = store.writer.conn.lock();
            assert_eq!(
                conn.execute(
                    "DELETE FROM reserved_pool_epochs WHERE pool_id=?1 AND epoch_start_ms=0",
                    params![policy.pool_id()],
                )
                .unwrap(),
                1,
                "sabotage did not remove the booking's epoch authority"
            );
            let report = audit::audit_connection(&conn).unwrap();
            assert!(!report.ok);
            assert!(
                report.violations.iter().any(|violation| {
                    violation.scope == "pool_epoch"
                        && violation.resource_id == format!("{}:0", policy.pool_id())
                }),
                "missing epoch authority passed the exact audit: {report:?}"
            );
        }

        let error = claim_store_dispatch(&store, &booking.booking_id, "missing-epoch-dispatch", 1)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::IntegrityViolation);
        assert!(
            !store.ready(),
            "integrity refusal did not latch the store closed"
        );

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reserved_store_audit_acquired_with_handoff_evidence_is_never_refunded() {
        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-contradictory-acquired-{}",
            uuid::Uuid::new_v4()
        ));
        let store = Store::open(&directory, test_limits(), 0).unwrap();
        let policy = test_anthropic_policy();
        store
            .adopt_pool(&policy, 3_600, Some("fingerprint"), 0)
            .unwrap();
        let booking = create_store_booking(&store, 0, "contradictory-acquired-booking");
        let dispatch = claim_store_dispatch(
            &store,
            &booking.booking_id,
            "contradictory-acquired-dispatch",
            1,
        )
        .unwrap()
        .dispatch;
        {
            let conn = store.writer.conn.lock();
            assert_eq!(
                conn.execute(
                    "UPDATE capacity_dispatches SET transport_handoff_ms=2
                     WHERE dispatch_id=?1 AND state='ACQUIRED'",
                    params![dispatch.dispatch_id],
                )
                .unwrap(),
                1,
                "sabotage did not create the contradictory durable marker"
            );
            let report = audit::audit_connection(&conn).unwrap();
            assert!(!report.ok);
            assert!(
                report
                    .violations
                    .iter()
                    .any(|violation| violation.scope == "dispatch_state"),
                "contradictory ACQUIRED marker passed the exact audit: {report:?}"
            );
        }

        let error = store
            .recover_acquired_dispatch(&dispatch.dispatch_id, 3)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::IntegrityViolation);
        let counters = store
            .writer
            .conn
            .lock()
            .query_row(
                "SELECT remaining_micros,active_dispatch_holds_micros,
                        starts_held,active_dispatches
                 FROM capacity_bookings WHERE booking_id=?1",
                params![booking.booking_id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            counters,
            (900, 100, 1, 1),
            "contradictory handoff evidence caused an optimistic refund"
        );
        assert!(
            !store.ready(),
            "integrity refusal did not latch the store closed"
        );

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reserved_store_audit_replay_probes_outlive_mutable_readiness() {
        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-replay-probes-{}",
            uuid::Uuid::new_v4()
        ));
        let store = Store::open(&directory, test_limits(), 0).unwrap();
        let policy = test_anthropic_policy();
        store
            .adopt_pool(&policy, 3_600, Some("fingerprint"), 0)
            .unwrap();
        let booking_key = "durable-create-replay";
        let booking_digest = RequestDigest::from_exact_body(booking_key.as_bytes());
        let booking = create_store_booking(&store, 0, booking_key);
        let dispatch_key = "durable-dispatch-replay";
        let dispatch_digest = RequestDigest::from_exact_body(dispatch_key.as_bytes());
        let dispatch = claim_store_dispatch(&store, &booking.booking_id, dispatch_key, 1)
            .unwrap()
            .dispatch;

        store
            .with_write_tx(|tx| set_pool_degraded(tx, policy.pool_id(), "policy_mismatch", 2))
            .unwrap();
        assert_eq!(
            store
                .probe_create_booking_replay("local-install:test", booking_key, &booking_digest,)
                .unwrap(),
            Some(booking.clone()),
            "mutable pool readiness hid a durable create receipt"
        );
        assert_eq!(
            store
                .probe_dispatch_replay(
                    "local-install:test",
                    &booking.booking_id,
                    dispatch_key,
                    &dispatch_digest,
                    ReservedProvider::Anthropic,
                    "claude-sonnet-5",
                )
                .unwrap(),
            Some(dispatch.clone()),
            "mutable pool readiness hid a durable dispatch receipt"
        );
        let transactional = claim_store_dispatch(&store, &booking.booking_id, dispatch_key, 3)
            .expect("transactional replay must still recheck the durable receipt");
        assert!(transactional.replay);
        assert_eq!(transactional.dispatch, dispatch);

        let conflicting = RequestDigest::from_exact_body(b"different-body");
        assert_eq!(
            store
                .probe_create_booking_replay("local-install:test", booking_key, &conflicting,)
                .unwrap_err()
                .code,
            ErrorCode::IdempotencyConflict
        );
        assert_eq!(
            store
                .probe_dispatch_replay(
                    "local-install:test",
                    &booking.booking_id,
                    dispatch_key,
                    &conflicting,
                    ReservedProvider::Anthropic,
                    "claude-sonnet-5",
                )
                .unwrap_err()
                .code,
            ErrorCode::IdempotencyConflict
        );
        assert_eq!(
            store
                .probe_dispatch_replay(
                    "another-local-authority",
                    &booking.booking_id,
                    dispatch_key,
                    &dispatch_digest,
                    ReservedProvider::Anthropic,
                    "claude-sonnet-5",
                )
                .unwrap_err()
                .code,
            ErrorCode::Forbidden
        );
        assert_eq!(
            store
                .probe_dispatch_replay(
                    "local-install:test",
                    &booking.booking_id,
                    dispatch_key,
                    &dispatch_digest,
                    ReservedProvider::OpenAi,
                    "claude-sonnet-5",
                )
                .unwrap_err()
                .code,
            ErrorCode::UnsupportedRoute
        );
        assert_eq!(
            store
                .probe_dispatch_replay(
                    "local-install:test",
                    &booking.booking_id,
                    dispatch_key,
                    &dispatch_digest,
                    ReservedProvider::Anthropic,
                    "claude-opus-5",
                )
                .unwrap_err()
                .code,
            ErrorCode::UnsupportedModel
        );

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
