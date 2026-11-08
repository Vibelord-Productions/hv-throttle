//! Website3 device authentication and credential-broker client.
//!
//! Website3 authenticates the person; Fabric authorizes inventory and leases.
//! Throttle never receives Doppler credentials or provider refresh tokens.

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::{
    predecessor_schema, refuse_future_schema, BrokerLeaseAttribution, ResolvedBrokerCredential,
};
use crate::credential::Credential;
use hv_inference::admission::identity::{LeaseActorIdentity, LeaseActorKind};

// `DEFAULT_WEBSITE_URL` and `API_PREFIX` are pure route constants that both
// `config` and `website` need; they moved to `throttle-base` to break the
// former `config <-> website` cycle and are re-exported here so existing
// `crate::website::{DEFAULT_WEBSITE_URL, API_PREFIX}` call sites are unchanged.
pub use throttle_base::{API_PREFIX, DEFAULT_WEBSITE_URL};

pub const MAX_GRACE_CACHE_SECS: u64 = 60 * 60;
const MAX_WEBSITE_SESSION_BYTES: usize = 64 * 1024;
const MAX_MACHINE_IDENTITY_BYTES: usize = 16 * 1024;
pub(crate) const MAX_WEBSITE_USER_ID_BYTES: usize = 160;

/// Broker calls are short JSON round-trips; a bounded total timeout keeps a
/// wedged connection from hanging login or credential resolution. Matches the
/// 30 s default the blocking lease client always had.
const BROKER_TIMEOUT: Duration = Duration::from_secs(30);
/// One aggregate wire-body ceiling for every Website broker success and error
/// response. The broker's JSON documents are metadata; a response larger than
/// 1 MiB is a protocol failure, never authority to allocate without bound.
const MAX_BROKER_RESPONSE_BYTES: usize = 1024 * 1024;
/// The encrypted grace cache is local authority for an otherwise unavailable
/// broker, so every representation has an independent ownership ceiling.
/// The ciphertext ceiling is the exact standard-base64 expansion of
/// `nonce || plaintext || AES-GCM tag`; the post-decrypt check remains
/// mandatory because base64's three-byte buckets can encode an adjacent size.
const MAX_GRACE_CACHE_PLAINTEXT_BYTES: usize = 1024 * 1024;
const MAX_GRACE_CACHE_ENTRIES: usize = 256;
const MAX_GRACE_CACHE_OWNED_BYTES: usize = 2 * 1024 * 1024;
const GRACE_CACHE_NONCE_BYTES: usize = 12;
const GRACE_CACHE_TAG_BYTES: usize = 16;
const MAX_GRACE_CACHE_CIPHERTEXT_BYTES: usize = 4
    * (MAX_GRACE_CACHE_PLAINTEXT_BYTES + GRACE_CACHE_NONCE_BYTES + GRACE_CACHE_TAG_BYTES)
        .div_ceil(3);
/// Conservatively owns the map bucket/control allocation and fixed-size Rust
/// values in addition to the separately charged string capacities. Three slots
/// per entry covers `HashMap`'s load-factor slack without depending on its
/// private bucket layout; the extra cache line covers control/allocator data.
const GRACE_CACHE_ENTRY_FIXED_OWNED_BYTES: usize =
    3 * std::mem::size_of::<(String, CachedLease)>() + 64;
const MACHINE_AUTH_TTL_SECS: u64 = 5 * 60;

/// Current schema pins for the durable website-local formats (R-021 /
/// DEF-382). Predecessor files carry no `schema` field and read as version 1;
/// writers stamp the current pin; readers refuse a newer stamp with the typed
/// [`crate::config::FutureSchemaRefusal`]. Evolution stays additive within a
/// version — old binaries ignore the unknown field — while removal,
/// reinterpretation, or a type change requires a bump plus an explicit
/// migration decision.
const WEBSITE_SESSION_SCHEMA: u32 = 1;
const MACHINE_IDENTITY_SCHEMA: u32 = 1;
/// The grace-cache plaintext stays a bare JSON map keyed by credential
/// identity, so its pin rides on every entry instead of a top-level envelope:
/// an envelope (or a reserved top-level key) would be a non-additive shape
/// change that rollback binaries could not read, while the per-entry field is
/// ignored by old binaries and still gives current readers a fail-closed
/// future-version boundary for the whole file.
const GRACE_CACHE_ENTRY_SCHEMA: u32 = 1;
/// The machine revoke intent is born pinned (never had a predecessor), so an
/// absent `schema` is malformed rather than version 1.
const MACHINE_REVOKE_INTENT_SCHEMA: u32 = 1;
const MAX_MACHINE_REVOKE_INTENT_BYTES: usize = 4 * 1024;

/// Accept only the single textual UUID representation used as durable broker
/// identity: lowercase ASCII hex in the hyphenated 8-4-4-4-12 form. The UUID
/// parser intentionally accepts uppercase, simple, braced, and URN spellings;
/// letting those raw strings through would split one broker identity across
/// distinct authority keys, cache paths, or signed machine scopes.
pub(crate) fn validate_canonical_uuid(value: &str, field: &str) -> Result<()> {
    let parsed = uuid::Uuid::parse_str(value)
        .map_err(|_| anyhow::anyhow!("{field} must be a canonical lowercase hyphenated UUID"))?;
    if parsed.hyphenated().to_string() != value {
        bail!("{field} must be a canonical lowercase hyphenated UUID");
    }
    Ok(())
}

/// Shared blocking client for the credential-lease path. Kept separate from
/// the shared async client (`crate::oauth::http_client`) because reqwest's
/// blocking client owns its own internal runtime; making it a static means
/// that runtime is created once on a plain OS thread and never dropped.
fn blocking_client() -> &'static reqwest::blocking::Client {
    static CLIENT: OnceLock<reqwest::blocking::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .pool_max_idle_per_host(4)
            .tcp_keepalive(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(10))
            .timeout(BROKER_TIMEOUT)
            .build()
            .expect("broker blocking reqwest client")
    })
}

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub base_url: String,
    pub cache_max_secs: u64,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            base_url: std::env::var(
                throttle_base::product::PRODUCTION_IDENTITY.env_var("WEBSITE_URL"),
            )
            .unwrap_or_else(|_| DEFAULT_WEBSITE_URL.into()),
            cache_max_secs: MAX_GRACE_CACHE_SECS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebsiteSession {
    /// Durable format version (R-021): absent predecessors read as 1, saves
    /// stamp [`WEBSITE_SESSION_SCHEMA`], a newer stamp is a typed refusal.
    #[serde(default = "predecessor_schema")]
    pub schema: u32,
    pub access_token: String,
    pub expires_at: u64,
    pub website_user_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoryAccount {
    pub id: String,
    pub provider: String,
    pub label: String,
    pub plan_type: Option<String>,
    pub available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeaseResponse {
    credential: Credential,
    expires_at: u64,
    /// The team the broker anchored this lease to (T1/F3). Present only when
    /// the lease request carried a `team_id`; validated against the request
    /// hint before the lease is accepted — a mismatch fails closed, so
    /// attribution is broker-anchored rather than config-asserted.
    #[serde(default)]
    team_id: Option<String>,
    #[serde(default)]
    actor_kind: Option<LeaseActorKind>,
    #[serde(default)]
    website_user_id: Option<String>,
    #[serde(default)]
    machine_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedLease {
    /// Durable per-entry format version (R-021): absent predecessor entries
    /// read as 1, writers stamp [`GRACE_CACHE_ENTRY_SCHEMA`] on every cache
    /// write, and a newer stamp refuses the whole cache read.
    #[serde(default = "predecessor_schema")]
    schema: u32,
    credential: Credential,
    expires_at: u64,
    grace_until: u64,
    /// The validated team of the lease when it was cached (absent in caches
    /// written before T1). A team-scoped request never rides a cache entry
    /// anchored to a different (or unknown) team — fail closed, re-fetch.
    #[serde(default)]
    team_id: Option<String>,
    /// Actor admitted with the cached team lease. Old cache entries omit it
    /// and therefore cannot satisfy a team-scoped request.
    #[serde(default)]
    actor: Option<LeaseActorIdentity>,
}

fn wall_secs_at(now: SystemTime) -> Option<u64> {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .map(|value| value.as_secs())
}

fn checked_now_secs() -> Result<u64> {
    wall_secs_at(SystemTime::now()).context("system clock is before the Unix epoch")
}

fn checked_machine_auth_expiry(now: u64) -> Result<u64> {
    now.checked_add(MACHINE_AUTH_TTL_SECS)
        .filter(|&expiry| expiry != u64::MAX)
        .context("machine authorization expiry exceeds Unix-second authority")
}

fn checked_grace_deadline(now: u64, cache_max_secs: u64) -> Result<u64> {
    now.checked_add(cache_max_secs.min(MAX_GRACE_CACHE_SECS))
        .filter(|&deadline| deadline != u64::MAX)
        .context("credential grace deadline exceeds Unix-second authority")
}

pub fn session_path() -> PathBuf {
    throttle_base::product::production_paths()
        .config_dir()
        .join("website-session.json")
}

fn cache_path() -> PathBuf {
    throttle_base::product::production_paths()
        .data_dir()
        .join("website-cache.enc")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineIdentity {
    /// Durable format version (R-021): absent predecessors read as 1,
    /// registration stamps [`MACHINE_IDENTITY_SCHEMA`], a newer stamp is a
    /// typed refusal.
    #[serde(default = "predecessor_schema")]
    pub(crate) schema: u32,
    pub machine_id: String,
    pub team_id: String,
    /// Base64url-encoded Ed25519 signing-key bytes. This file is created 0600
    /// and never sent to the broker; registration sends only the public JWK.
    private_key: String,
}

pub fn machine_identity_path(team_id: &str) -> Result<PathBuf> {
    validate_canonical_uuid(team_id, "machine identity team_id")?;
    Ok(throttle_base::product::production_paths()
        .config_dir()
        .join("machines")
        .join(format!("{team_id}.json")))
}

fn load_machine_identity(team_id: &str) -> Result<Option<MachineIdentity>> {
    let path = machine_identity_path(team_id)?;
    load_machine_identity_from_path(&path, team_id)
}

fn load_machine_identity_from_path(path: &Path, team_id: &str) -> Result<Option<MachineIdentity>> {
    let Some(bytes) =
        read_bounded_private_file(path, MAX_MACHINE_IDENTITY_BYTES, "machine identity")?
    else {
        return Ok(None);
    };
    let identity: MachineIdentity = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid machine identity at {}", path.display()))?;
    refuse_future_schema("machine identity", identity.schema, MACHINE_IDENTITY_SCHEMA)
        .with_context(|| format!("refusing machine identity at {}", path.display()))?;
    if identity.team_id != team_id {
        bail!(
            "machine identity at {} belongs to team {}, not {team_id}",
            path.display(),
            identity.team_id
        );
    }
    validate_canonical_uuid(&identity.team_id, "stored machine identity team_id")?;
    validate_canonical_uuid(&identity.machine_id, "stored machine identity machine_id")?;
    decode_machine_signing_key(&identity.private_key)?;
    Ok(Some(identity))
}

fn decode_machine_signing_key(value: &str) -> Result<SigningKey> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .context("machine identity private key is invalid base64url")?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("machine identity private key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn machine_authorization(
    identity: &MachineIdentity,
    credential_id: &str,
    now: u64,
) -> Result<String> {
    validate_canonical_uuid(&identity.team_id, "machine authorization team_id")?;
    validate_canonical_uuid(&identity.machine_id, "machine authorization machine_id")?;
    let signing_key = decode_machine_signing_key(&identity.private_key)?;
    let expires_at = checked_machine_auth_expiry(now)?;
    let payload = serde_json::json!({
        "machine_id": identity.machine_id,
        "team_id": identity.team_id,
        "credential_id": credential_id,
        "exp": expires_at,
    });
    let payload =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(signing_key.sign(payload.as_bytes()).to_bytes());
    Ok(format!(
        "Machine {}.{payload}.{signature}",
        identity.machine_id
    ))
}

/// Domain-separated machine authorization for `GET /entitlements`. The
/// broker deliberately uses a resource literal instead of `credential_id`,
/// so a credential-lease signature cannot be replayed as a budget read (or
/// vice versa).
fn machine_entitlement_authorization(identity: &MachineIdentity, now: u64) -> Result<String> {
    validate_canonical_uuid(&identity.team_id, "machine authorization team_id")?;
    validate_canonical_uuid(&identity.machine_id, "machine authorization machine_id")?;
    let signing_key = decode_machine_signing_key(&identity.private_key)?;
    let expires_at = checked_machine_auth_expiry(now)?;
    let payload = serde_json::json!({
        "machine_id": identity.machine_id,
        "team_id": identity.team_id,
        "resource": "team_entitlements",
        "exp": expires_at,
    });
    let payload =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(signing_key.sign(payload.as_bytes()).to_bytes());
    Ok(format!(
        "Machine {}.{payload}.{signature}",
        identity.machine_id
    ))
}

fn private_temp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("website-private"));
    // Every production caller owns the adjacent state lock. One stable pending
    // name is therefore race-free and recoverable after abrupt process exit;
    // fresh random names would retain an unbounded corpus of old secrets.
    name.push(".pending");
    path.with_file_name(name)
}

fn legacy_private_temp_path(path: &Path) -> PathBuf {
    // Released predecessors used `with_extension("tmp")` for all three
    // secret-bearing files (`website-session`, machine key, encrypted cache).
    path.with_extension("tmp")
}

fn private_lock_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("website-private"));
    name.push(".lock");
    path.with_file_name(name)
}

static SESSION_PROCESS_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
static MACHINE_IDENTITY_PROCESS_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();

/// Shared mechanics for the session, machine-key, and grace-cache state locks.
/// Each state keeps a distinct process mutex, while the adjacent stable inode
/// supplies crash-released cross-process serialization on shipped Unix hosts.
struct PrivateStateMutationGuard<'a> {
    _process: std::sync::MutexGuard<'a, ()>,
    #[cfg(unix)]
    _file: std::fs::File,
}

#[cfg(unix)]
impl Drop for PrivateStateMutationGuard<'_> {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;

        let _ = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl<'a> PrivateStateMutationGuard<'a> {
    fn acquire(
        path: &Path,
        process_lock: &'a OnceLock<std::sync::Mutex<()>>,
        context: &str,
    ) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {context} directory {}", parent.display()))?;
        }
        let process = process_lock
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

            let lock_path = private_lock_path(path);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&lock_path)
                .with_context(|| format!("open {context} lock {}", lock_path.display()))?;
            if !file
                .metadata()
                .with_context(|| format!("inspect {context} lock {}", lock_path.display()))?
                .is_file()
            {
                bail!(
                    "{context} lock {} is not a regular file",
                    lock_path.display()
                );
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("secure {context} lock {}", lock_path.display()))?;
            #[cfg(test)]
            let detector_nonblocking =
                std::env::var_os("THROTTLE_DEF379_NONBLOCKING_MACHINE_LOCK_PATH")
                    .is_some_and(|expected| Path::new(&expected) == path);
            #[cfg(not(test))]
            let detector_nonblocking = false;
            let operation = libc::LOCK_EX
                | if detector_nonblocking {
                    libc::LOCK_NB
                } else {
                    0
                };
            loop {
                if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if detector_nonblocking && error.kind() == std::io::ErrorKind::WouldBlock {
                    bail!(
                        "test-only nonblocking {context} lock is contended at {}",
                        lock_path.display()
                    );
                }
                return Err(error)
                    .with_context(|| format!("acquire {context} lock {}", lock_path.display()));
            }
            Ok(Self {
                _process: process,
                _file: file,
            })
        }

        #[cfg(not(unix))]
        {
            let _ = (path, context);
            Ok(Self { _process: process })
        }
    }
}

fn acquire_session_guard(path: &Path) -> Result<PrivateStateMutationGuard<'static>> {
    PrivateStateMutationGuard::acquire(path, &SESSION_PROCESS_LOCK, "Website3 session")
}

fn acquire_machine_identity_guard(path: &Path) -> Result<PrivateStateMutationGuard<'static>> {
    PrivateStateMutationGuard::acquire(path, &MACHINE_IDENTITY_PROCESS_LOCK, "machine identity")
}

fn open_private_regular(path: &Path, context: &str) -> Result<Option<std::fs::File>> {
    #[cfg(unix)]
    let opened = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    };
    #[cfg(not(unix))]
    let opened = std::fs::OpenOptions::new().read(true).open(path);

    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("open {context} {}", path.display()));
        }
    };
    if !file
        .metadata()
        .with_context(|| format!("inspect {context} {}", path.display()))?
        .is_file()
    {
        bail!("{context} {} is not a regular file", path.display());
    }
    Ok(Some(file))
}

fn read_bounded_private_file(path: &Path, limit: usize, context: &str) -> Result<Option<Vec<u8>>> {
    use std::io::Read as _;

    let Some(file) = open_private_regular(path, context)? else {
        return Ok(None);
    };
    let mut bytes = Vec::with_capacity(limit.min(4 * 1024));
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {context} {}", path.display()))?;
    if bytes.len() > limit {
        bail!(
            "{context} {} exceeds the {limit}-byte limit",
            path.display()
        );
    }
    Ok(Some(bytes))
}

fn sync_private_parent(path: &Path, context: &str) -> Result<()> {
    #[cfg(unix)]
    {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::File::open(parent)
            .with_context(|| format!("open {context} directory {}", parent.display()))?
            .sync_all()
            .with_context(|| format!("sync {context} directory {}", parent.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, context);
    Ok(())
}

/// Delete a private leaf durably. Missing is idempotent; an unlink failure is
/// returned unchanged and never obscured by a directory-sync attempt.
fn remove_private_file_durable(path: &Path, context: &str) -> Result<bool> {
    remove_private_file_durable_with(path, context, sync_private_parent)
}

fn remove_private_file_durable_with<S>(path: &Path, context: &str, sync_parent: S) -> Result<bool>
where
    S: FnOnce(&Path, &str) -> Result<()>,
{
    match std::fs::remove_file(path) {
        Ok(()) => {
            sync_parent(path, context)?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("remove {context} {}", path.display())),
    }
}

/// Reclaim only the current stable pending leaf and the exact released legacy
/// temp spelling. The caller holds this state's mutation guard; no directory
/// enumeration or input-derived cleanup set is permitted.
fn reclaim_private_temp_residues(path: &Path, context: &str) -> Result<()> {
    for residue in [legacy_private_temp_path(path), private_temp_path(path)] {
        match std::fs::remove_file(&residue) {
            Ok(()) => sync_private_parent(&residue, context)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("reclaim {context} temp residue {}", residue.display())
                });
            }
        }
    }
    Ok(())
}

fn write_private_locked(path: &Path, bytes: &[u8], context: &str) -> Result<()> {
    reclaim_private_temp_residues(path, context)?;
    // Atomic rename does not follow a destination symlink, but silently
    // replacing an odd predecessor would still accept hostile local state and
    // violate the strict state-file contract. Refuse unless the current leaf
    // is absent or a regular no-follow/nonblocking inode.
    drop(open_private_regular(path, context)?);
    write_private_with_temp(path, &private_temp_path(path), bytes)
}

/// Failure from a create-if-absent private publication. A recoverable local
/// destination or receipt must never be paired with a compensating remote
/// revoke: a later retry could otherwise publish credentials for an identity
/// this process already revoked.
struct PrivatePublicationFailure {
    /// A destination or a not-durably-removed synced receipt can recover this
    /// identity. The remote must remain registered or a later recovery could
    /// publish a key for an identity the client already revoked.
    remote_must_remain: bool,
    error: anyhow::Error,
}

/// Publish a brand-new private state file without replacing any leaf that
/// appears after the caller's strict missing-state preflight. A same-directory
/// hard link is the atomic create-if-absent operation; unlike `rename`, it
/// cannot clobber a cooperating or non-cooperating winner.
fn write_private_new_locked_with_sync<F, S>(
    path: &Path,
    bytes: &[u8],
    context: &str,
    before_publish: F,
    mut sync_parent: S,
) -> std::result::Result<(), PrivatePublicationFailure>
where
    F: FnOnce() -> Result<()>,
    S: FnMut(&Path, &str) -> Result<()>,
{
    let unpublished = |error| PrivatePublicationFailure {
        remote_must_remain: false,
        error,
    };
    reclaim_private_temp_residues(path, context).map_err(unpublished)?;
    if open_private_regular(path, context)
        .map_err(unpublished)?
        .is_some()
    {
        return Err(unpublished(anyhow::anyhow!(
            "{context} already exists at {}",
            path.display()
        )));
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create {context} directory {}", parent.display()))
            .map_err(unpublished)?;
    }
    let temp_path = private_temp_path(path);
    let prepublication = (|| -> Result<()> {
        use std::io::Write as _;

        let mut file = create_private_temp(&temp_path)?;
        file.write_all(bytes)
            .with_context(|| format!("write {context} pending file {}", temp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("sync {context} pending file {}", temp_path.display()))?;
        drop(file);
        // The inode sync does not make a newly-created directory entry durable.
        // Publish the receipt name before the detector/crash boundary so a
        // remote-success/local-publication crash cannot erase its only handle.
        sync_parent(&temp_path, context)?;
        #[cfg(test)]
        if std::env::var_os("THROTTLE_DEF381_EXIT_AFTER_PRIVATE_TEMP_SYNC")
            .is_some_and(|expected| Path::new(&expected) == path)
        {
            std::process::exit(87);
        }
        before_publish()?;
        std::fs::hard_link(&temp_path, path).with_context(|| {
            format!(
                "publish {context} {} from {} without replacement",
                path.display(),
                temp_path.display()
            )
        })?;
        Ok(())
    })();
    if let Err(mut error) = prepublication {
        let remote_must_remain = match std::fs::remove_file(&temp_path) {
            Ok(()) => match sync_parent(&temp_path, context) {
                Ok(()) => false,
                Err(cleanup_error) => {
                    error = anyhow::anyhow!(
                        "{error:#}; durable cleanup of {} also failed: {cleanup_error:#}",
                        temp_path.display()
                    );
                    true
                }
            },
            Err(cleanup_error) if cleanup_error.kind() == std::io::ErrorKind::NotFound => false,
            Err(cleanup_error) => {
                error = anyhow::anyhow!(
                    "{error:#}; cleanup of {} also failed: {cleanup_error}",
                    temp_path.display()
                );
                true
            }
        };
        return Err(PrivatePublicationFailure {
            remote_must_remain,
            error,
        });
    }

    // The destination now exists and must remain paired with its remote
    // identity. Sync that namespace addition before removing the temporary
    // link, then sync the cleanup as a second directory mutation.
    if let Err(error) = sync_parent(path, context) {
        // Neither same-directory name is known durable before this barrier.
        // Preserve the synced receipt so a successor can recover even if the
        // destination addition disappears across a crash.
        return Err(PrivatePublicationFailure {
            remote_must_remain: true,
            error,
        });
    }
    if let Err(error) = std::fs::remove_file(&temp_path)
        .with_context(|| format!("remove published {context} link {}", temp_path.display()))
    {
        return Err(PrivatePublicationFailure {
            remote_must_remain: true,
            error,
        });
    }
    sync_parent(&temp_path, context).map_err(|error| PrivatePublicationFailure {
        remote_must_remain: true,
        error,
    })?;
    Ok(())
}

/// Recover a machine-registration receipt left after the broker returned a
/// valid identity and the client wrote that identity, but before it completed
/// create-if-absent publication. Production registration is the only
/// machine-key writer: the current `.pending` path and the released `.tmp`
/// spelling are post-broker receipts when they decode as one exact bounded
/// identity. Malformed, odd, ambiguous, or conflicting residue is preserved
/// and fails closed instead of authorizing a second POST.
///
/// This receipt cannot cover a broker commit whose response is lost or cannot
/// be decoded to a canonical machine id. That interval still requires broker
/// idempotency; local recovery begins only after one valid response is known.
fn recover_machine_registration_receipt(
    path: &Path,
    team_id: &str,
) -> Result<Option<MachineIdentity>> {
    recover_machine_registration_receipt_with_sync(path, team_id, sync_private_parent)
}

fn recover_machine_registration_receipt_with_sync<S>(
    path: &Path,
    team_id: &str,
    mut sync_parent: S,
) -> Result<Option<MachineIdentity>>
where
    S: FnMut(&Path, &str) -> Result<()>,
{
    let mut receipts = Vec::new();
    for receipt_path in [legacy_private_temp_path(path), private_temp_path(path)] {
        if open_private_regular(&receipt_path, "machine registration receipt")?.is_some() {
            receipts.push(receipt_path);
        }
    }
    if receipts.len() > 1 {
        bail!(
            "multiple machine registration receipts exist beside {}; refusing ambiguous recovery",
            path.display()
        );
    }
    let Some(receipt_path) = receipts.pop() else {
        return Ok(None);
    };
    let receipt = load_machine_identity_from_path(&receipt_path, team_id)?.with_context(|| {
        format!(
            "machine registration receipt {} disappeared during recovery",
            receipt_path.display()
        )
    })?;

    if let Some(current) = load_machine_identity_from_path(path, team_id)? {
        if current != receipt {
            bail!(
                "machine registration receipt {} conflicts with current identity {}; preserving both for explicit revoke",
                receipt_path.display(),
                path.display()
            );
        }
        // This pair can be the crash prefix immediately after `hard_link`,
        // before its first parent-directory sync. Establish the destination
        // namespace before unlinking the only independently named receipt.
        sync_parent(path, "recovered machine identity")?;
        remove_private_file_durable_with(
            &receipt_path,
            "recovered machine registration receipt",
            |path, context| sync_parent(path, context),
        )?;
        return Ok(Some(current));
    }

    std::fs::hard_link(&receipt_path, path).with_context(|| {
        format!(
            "recover machine identity {} from receipt {} without replacement",
            path.display(),
            receipt_path.display()
        )
    })?;
    // Make the destination durable before deleting its only recovery link.
    // If either sync fails, both or one of the identical links remain and the
    // next call re-enters this same recovery path without another broker POST.
    sync_parent(path, "recovered machine identity")?;
    remove_private_file_durable_with(
        &receipt_path,
        "recovered machine registration receipt",
        |path, context| sync_parent(path, context),
    )?;
    Ok(Some(receipt))
}

/// Replace one private file through a deterministic, creation-time-0600 inode.
/// The caller's state lock is what makes this fixed pending path exclusive. The
/// predecessor remains byte-for-byte intact on every failure before rename;
/// successful Unix writes sync both the inode and its parent directory.
fn write_private_with_temp(path: &Path, temp_path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create private-file directory {}", parent.display()))?;
    }
    let write_result = (|| -> Result<()> {
        let mut file = create_private_temp(temp_path)?;
        use std::io::Write as _;
        file.write_all(bytes)
            .with_context(|| format!("write private temp file {}", temp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("sync private temp file {}", temp_path.display()))?;
        #[cfg(test)]
        if std::env::var_os("THROTTLE_DEF381_EXIT_AFTER_PRIVATE_TEMP_SYNC")
            .is_some_and(|expected| Path::new(&expected) == path)
        {
            // Detector-only abrupt exit at the exact synced-temp/pre-rename
            // prefix. Successor cleanup must not depend on Rust destructors.
            std::process::exit(87);
        }
        drop(file);
        std::fs::rename(temp_path, path).with_context(|| {
            format!(
                "atomically replace private file {} from {}",
                path.display(),
                temp_path.display()
            )
        })?;
        Ok(())
    })();
    if write_result.is_err() {
        // Preserve the original failure. A planted directory at `temp_path`
        // deliberately makes this cleanup fail in the predecessor detector.
        let _ = std::fs::remove_file(temp_path);
    }
    write_result?;

    #[cfg(unix)]
    {
        sync_private_parent(path, "private-file after rename")?;
    }
    Ok(())
}

/// Create the temp file with 0600 AT CREATION. `OpenOptions::mode` applies
/// only when the file is created, so there is no pre-chmod window where a
/// session token or encrypted grace lease sits on disk at umask permissions.
/// `create_new` refuses a pre-existing inode. The lock-owning caller first
/// reclaims only this deterministic pending leaf and the exact legacy leaf.
#[cfg(unix)]
fn create_private_temp(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("create private temp file {}", path.display()))
}

#[cfg(not(unix))]
fn create_private_temp(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create private temp file {}", path.display()))
}

fn decode_website_session(bytes: &[u8], now: u64) -> Result<WebsiteSession> {
    if bytes.len() > MAX_WEBSITE_SESSION_BYTES {
        bail!(
            "Website3 session exceeds the {MAX_WEBSITE_SESSION_BYTES}-byte local-file limit; run `throttle website login` again"
        );
    }
    let session: WebsiteSession = serde_json::from_slice(bytes)
        .context("Website3 session is invalid; run `throttle website login` again")?;
    refuse_future_schema("Website3 session", session.schema, WEBSITE_SESSION_SCHEMA)?;
    if session.access_token.is_empty() {
        bail!("Website3 session has an empty access token; run `throttle website login` again");
    }
    if !website_user_id_is_valid(&session.website_user_id) {
        bail!(
            "Website3 session user id must contain 1..={MAX_WEBSITE_USER_ID_BYTES} bytes; run `throttle website login` again"
        );
    }
    if session.expires_at <= now {
        bail!("Website3 session expired; run `throttle website login`");
    }
    Ok(session)
}

pub(crate) fn website_user_id_is_valid(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_WEBSITE_USER_ID_BYTES
}

fn load_session_from_path(path: &Path, now: u64) -> Result<WebsiteSession> {
    let Some(bytes) =
        read_bounded_private_file(path, MAX_WEBSITE_SESSION_BYTES, "Website3 session")?
    else {
        bail!("Website3 login not found; run `throttle website login`");
    };
    decode_website_session(&bytes, now)
}

fn load_session_at(now: u64) -> Result<WebsiteSession> {
    load_session_from_path(&session_path(), now)
}

pub fn load_session() -> Result<WebsiteSession> {
    load_session_at(checked_now_secs()?)
}

fn save_session_to_path(path: &Path, session: &WebsiteSession, now: u64) -> Result<()> {
    // Writers stamp the current pin (R-021): the serialized bytes are the
    // complete current struct shape regardless of the stamp the session was
    // read or received with.
    let mut stamped = session.clone();
    stamped.schema = WEBSITE_SESSION_SCHEMA;
    let bytes = serde_json::to_vec_pretty(&stamped)?;
    decode_website_session(&bytes, now)?;
    let _guard = acquire_session_guard(path)?;
    write_private_locked(path, &bytes, "Website3 session")
}

pub fn save_session(session: &WebsiteSession) -> Result<()> {
    save_session_to_path(&session_path(), session, checked_now_secs()?)
}

pub fn logout() -> Result<()> {
    logout_paths(&session_path(), &cache_path())
}

/// Delete both Website3 local authorities while owning their mutation locks.
/// The fixed session-then-cache lock order prevents a future combined caller
/// from introducing an AB/BA deadlock. No network await occurs in this scope.
fn logout_paths(session: &Path, cache: &Path) -> Result<()> {
    let _session_guard = acquire_session_guard(session)?;
    let _cache_guard = acquire_grace_cache_guard(cache)?;
    reclaim_private_temp_residues(session, "Website3 session")?;
    reclaim_private_temp_residues(cache, "Website3 grace cache")?;
    remove_private_file_durable(session, "Website3 session")?;
    remove_private_file_durable(cache, "Website3 grace cache")?;
    Ok(())
}

pub async fn begin_device_login(config: &BrokerConfig) -> Result<DeviceAuthorization> {
    let response = crate::oauth::http_client()
        .post(format!(
            "{}{API_PREFIX}/device/start",
            config.base_url.trim_end_matches('/')
        ))
        .timeout(BROKER_TIMEOUT)
        .json(&serde_json::json!({ "client": "throttle", "version": env!("CARGO_PKG_VERSION") }))
        .send()
        .await
        .context("Failed to reach Website3")?;
    let response = read_broker_response(response, "device login").await?;
    if !response.status.is_success() {
        return Err(broker_error(
            "device login",
            response.status,
            &response.body,
        ));
    }
    response.json("device login")
}

pub async fn poll_device_login(
    config: &BrokerConfig,
    device_code: &str,
) -> Result<Option<WebsiteSession>> {
    let response = crate::oauth::http_client()
        .post(format!(
            "{}{API_PREFIX}/device/token",
            config.base_url.trim_end_matches('/')
        ))
        .timeout(BROKER_TIMEOUT)
        .json(&serde_json::json!({ "device_code": device_code }))
        .send()
        .await
        .context("Failed to reach Website3")?;
    let response = read_broker_response(response, "device token").await?;
    if response.status == reqwest::StatusCode::PRECONDITION_REQUIRED
        || response.status == reqwest::StatusCode::BAD_REQUEST
    {
        return Ok(None);
    }
    if !response.status.is_success() {
        return Err(broker_error(
            "device token",
            response.status,
            &response.body,
        ));
    }
    Ok(Some(decode_website_session(
        &response.body,
        checked_now_secs()?,
    )?))
}

pub async fn inventory(config: &BrokerConfig) -> Result<Vec<InventoryAccount>> {
    let session = load_session()?;
    let response = crate::oauth::http_client()
        .get(format!(
            "{}{API_PREFIX}/inventory",
            config.base_url.trim_end_matches('/')
        ))
        .timeout(BROKER_TIMEOUT)
        .bearer_auth(&session.access_token)
        .send()
        .await
        .context("Failed to reach Website3")?;
    let response = read_broker_response(response, "inventory").await?;
    if !response.status.is_success() {
        return Err(broker_error("inventory", response.status, &response.body));
    }
    #[derive(Deserialize)]
    struct Response {
        accounts: Vec<InventoryAccount>,
    }
    Ok(response.json::<Response>("inventory")?.accounts)
}

pub async fn add_api_key(
    config: &BrokerConfig,
    provider: &str,
    label: &str,
    key: &str,
    space_id: Option<&str>,
) -> Result<InventoryAccount> {
    if ["NPMJS", "NPM_TOKEN", "NODE_AUTH_TOKEN"]
        .iter()
        .any(|blocked| label.to_ascii_uppercase().contains(blocked))
    {
        bail!("Package publishing credentials cannot be added to Throttle");
    }
    let session = load_session()?;
    let response = crate::oauth::http_client()
        .post(format!(
            "{}{API_PREFIX}/accounts/add-key",
            config.base_url.trim_end_matches('/')
        ))
        .timeout(BROKER_TIMEOUT)
        .bearer_auth(&session.access_token)
        .json(&serde_json::json!({
            "provider": provider,
            "label": label,
            "key": key,
            "space_id": space_id,
        }))
        .send()
        .await
        .context("Failed to reach Website3")?;
    let response = read_broker_response(response, "add-key").await?;
    if !response.status.is_success() {
        return Err(broker_error("add-key", response.status, &response.body));
    }
    response.json("account")
}

// -------------------------------------------------------------------
// Teams (strategy doc §3.4): thin clients over the §3.1 broker API.
//
// The daemon holds no membership/role state of its own; every command is a
// broker round-trip authorized server-side. Every function here fails
// closed: 401/403/5xx, a transport error, or a malformed body is a clean
// error, and no error path mutates local state. The wire shapes are the
// broker's own (route handlers in the website3 `teams/manage`,
// `teams`, `inventory` and `entitlements` routes) — strict zod schemas
// server-side mean optional fields are OMITTED when absent, never sent as
// null.
// -------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamSummary {
    pub team_id: String,
    pub slug: String,
    pub name: String,
    pub kind: String,
    /// `admin` | `member` | `platform_owner` (a platform owner administers
    /// every team without a fabricated membership).
    pub role: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamAccount {
    pub team_account_id: String,
    pub credential_id: String,
    pub provider: String,
    #[serde(default)]
    pub plan_type: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    pub enabled: bool,
    pub contributed_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamBudget {
    /// Canonical pool (`claude` | `codex`). Known provider aliases are accepted
    /// on broker responses only and normalized before this value is returned.
    /// Management requests must already use the canonical spelling. Budgets are
    /// scoped by `(team_id, pool, kind)` at the broker and by
    /// `(authority, pool)` in the shadow ledger.
    pub pool: String,
    pub kind: String,
    /// Integer micro-dollars, exactly as the broker stores them.
    pub amount_micros: u64,
    pub updated_at: String,
}

/// The broker `GET /entitlements?team_id=...` response. The echoed UUID is
/// validated against the request before any row can become a shadow money
/// domain, so one team's response can never be attributed to another team.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamEntitlements {
    pub team_id: String,
    #[serde(default)]
    pub budgets: Vec<TeamBudget>,
}

/// Resolve the only two broker-authorized Teams budget pools. Provider spellings
/// remain accepted as compatibility INPUT, but no caller may persist or emit
/// them: every returned [`TeamBudget`] uses `claude` or `codex`.
pub fn canonical_team_budget_pool(pool: &str) -> Option<&'static str> {
    match pool {
        "claude" | "anthropic" | "anthropic-api" | "anthropic_api" => Some("claude"),
        "codex" | "openai" | "openai-api" | "openai_api" => Some("codex"),
        _ => None,
    }
}

/// Normalize and deduplicate a broker entitlement document before it can reach
/// a money-domain writer. Alias twins with the same amount collapse
/// deterministically; conflicting amounts and unknown pools reject the WHOLE
/// document so network completion order can never choose a budget.
pub fn normalize_team_entitlements(mut entitlements: TeamEntitlements) -> Result<TeamEntitlements> {
    let mut normalized = std::collections::BTreeMap::<(String, String), TeamBudget>::new();
    for mut budget in entitlements.budgets {
        let canonical = canonical_team_budget_pool(&budget.pool).ok_or_else(|| {
            anyhow::anyhow!(
                "Website3 returned unknown team budget pool {:?}; expected claude or codex",
                budget.pool
            )
        })?;
        budget.pool = canonical.to_owned();
        let key = (budget.pool.clone(), budget.kind.clone());
        match normalized.entry(key) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(budget);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                if entry.get().amount_micros != budget.amount_micros {
                    bail!(
                        "Website3 returned conflicting team budget amounts for ({}, {}): {} and {}",
                        budget.pool,
                        budget.kind,
                        entry.get().amount_micros,
                        budget.amount_micros
                    );
                }
                if budget.updated_at > entry.get().updated_at {
                    entry.get_mut().updated_at = budget.updated_at;
                }
            }
        }
    }
    entitlements.budgets = normalized.into_values().collect();
    Ok(entitlements)
}

struct BrokerBodyAccumulator {
    bytes: Vec<u8>,
}

impl BrokerBodyAccumulator {
    fn new(declared_length: Option<u64>, context: &str) -> Result<Self> {
        if declared_length.is_some_and(|length| length > MAX_BROKER_RESPONSE_BYTES as u64) {
            bail!("Website3 {context} response exceeds the {MAX_BROKER_RESPONSE_BYTES}-byte limit");
        }
        Ok(Self {
            bytes: Vec::with_capacity(
                declared_length
                    .and_then(|length| usize::try_from(length).ok())
                    .unwrap_or_default(),
            ),
        })
    }

    fn extend(&mut self, chunk: &[u8], context: &str) -> Result<()> {
        let next_len = self
            .bytes
            .len()
            .checked_add(chunk.len())
            .filter(|length| *length <= MAX_BROKER_RESPONSE_BYTES)
            .with_context(|| {
                format!(
                    "Website3 {context} response exceeds the {MAX_BROKER_RESPONSE_BYTES}-byte limit"
                )
            })?;
        self.bytes.reserve(next_len - self.bytes.len());
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }
}

struct BoundedBrokerResponse {
    status: reqwest::StatusCode,
    body: Vec<u8>,
}

impl BoundedBrokerResponse {
    fn json<T: serde::de::DeserializeOwned>(&self, context: &str) -> Result<T> {
        serde_json::from_slice(&self.body)
            .with_context(|| format!("Website3 returned an invalid {context} response"))
    }
}

async fn read_broker_response(
    mut response: reqwest::Response,
    context: &str,
) -> Result<BoundedBrokerResponse> {
    let status = response.status();
    let mut body = BrokerBodyAccumulator::new(response.content_length(), context)?;
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("Website3 {context} response body could not be read"))?
    {
        body.extend(&chunk, context)?;
    }
    Ok(BoundedBrokerResponse {
        status,
        body: body.bytes,
    })
}

fn read_blocking_broker_response(
    mut response: reqwest::blocking::Response,
    context: &str,
) -> Result<BoundedBrokerResponse> {
    use std::io::Read as _;

    let status = response.status();
    let mut body = BrokerBodyAccumulator::new(response.content_length(), context)?;
    let mut chunk = [0_u8; 8 * 1024];
    loop {
        let read = response
            .read(&mut chunk)
            .with_context(|| format!("Website3 {context} response body could not be read"))?;
        if read == 0 {
            break;
        }
        body.extend(&chunk[..read], context)?;
    }
    Ok(BoundedBrokerResponse {
        status,
        body: body.bytes,
    })
}

/// Build the clean fail-closed error for a non-success broker response,
/// surfacing the broker's structured `{error: "<code>"}` when present.
fn broker_error(context: &str, status: reqwest::StatusCode, body: &[u8]) -> anyhow::Error {
    #[derive(Deserialize)]
    struct ErrorBody {
        error: String,
    }
    match serde_json::from_slice::<ErrorBody>(body) {
        Ok(parsed) => anyhow::anyhow!("{context} failed ({status}): {}", parsed.error),
        Err(_) => anyhow::anyhow!("{context} failed ({status})"),
    }
}

/// GET an authenticated broker JSON endpoint and decode it, failing closed
/// on any non-success status or malformed body.
async fn get_broker_json<T: serde::de::DeserializeOwned>(
    config: &BrokerConfig,
    access_token: &str,
    path_and_query: &str,
    context: &str,
) -> Result<T> {
    let response = crate::oauth::http_client()
        .get(format!(
            "{}{API_PREFIX}{path_and_query}",
            config.base_url.trim_end_matches('/')
        ))
        .timeout(BROKER_TIMEOUT)
        .bearer_auth(access_token)
        .send()
        .await
        .context("Failed to reach Website3")?;
    let response = read_broker_response(response, context).await?;
    if !response.status.is_success() {
        return Err(broker_error(context, response.status, &response.body));
    }
    response.json(context)
}

/// List the teams the session user belongs to (with their role in each).
pub async fn list_teams(config: &BrokerConfig) -> Result<Vec<TeamSummary>> {
    let session = load_session()?;
    list_teams_as(config, &session.access_token).await
}

/// `list_teams` with an explicit token, so step-up flows and tests drive the
/// same wire path without touching the stored session.
pub async fn list_teams_as(config: &BrokerConfig, access_token: &str) -> Result<Vec<TeamSummary>> {
    #[derive(Deserialize)]
    struct Response {
        teams: Vec<TeamSummary>,
    }
    let teams = get_broker_json::<Response>(config, access_token, "/teams", "team list")
        .await?
        .teams;
    for team in &teams {
        validate_canonical_uuid(&team.team_id, "Website3 team discovery team_id")?;
    }
    Ok(teams)
}

/// Team-scoped inventory: the team's attached accounts (membership-checked
/// server-side). The response never carries credential material.
pub async fn team_inventory(config: &BrokerConfig, team_id: &str) -> Result<Vec<TeamAccount>> {
    let session = load_session()?;
    team_inventory_as(config, &session.access_token, team_id).await
}

/// `team_inventory` with an explicit token (see `list_teams_as`).
pub async fn team_inventory_as(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
) -> Result<Vec<TeamAccount>> {
    validate_canonical_uuid(team_id, "team inventory team_id")?;
    #[derive(Deserialize)]
    struct Response {
        team_id: String,
        accounts: Vec<TeamAccount>,
    }
    let response = get_broker_json::<Response>(
        config,
        access_token,
        &format!("/inventory?team_id={team_id}"),
        "team inventory",
    )
    .await?;
    validate_canonical_uuid(&response.team_id, "Website3 inventory response team_id")?;
    if response.team_id != team_id {
        bail!(
            "Website3 inventory team mismatch: requested '{team_id}', broker answered '{}'",
            response.team_id
        );
    }
    Ok(response.accounts)
}

/// The team's budget rows for a human/session caller. The broker
/// `team_budgets` table is the ONLY source of per-team amounts; a team with no
/// rows is unseeded.
pub async fn team_entitlements(config: &BrokerConfig, team_id: &str) -> Result<TeamEntitlements> {
    let session = load_session()?;
    team_entitlements_as(config, &session.access_token, team_id).await
}

/// `team_entitlements` with an explicit token (see `list_teams_as`).
pub async fn team_entitlements_as(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
) -> Result<TeamEntitlements> {
    team_entitlements_authorized(
        config,
        LeaseAuthorization::Bearer(access_token.to_owned()),
        team_id,
    )
    .await
}

/// Daemon entitlement fetch. A configured machine identity is authoritative
/// and never falls back to a human bearer session; otherwise the daemon uses
/// its Website3 SSO session. Both paths validate the broker's echoed team UUID.
pub async fn team_entitlements_for_daemon(
    config: &BrokerConfig,
    team_id: &str,
) -> Result<TeamEntitlements> {
    let now = checked_now_secs()?;
    let authorization = match load_machine_identity(team_id)? {
        Some(identity) => {
            LeaseAuthorization::Machine(machine_entitlement_authorization(&identity, now)?)
        }
        None => LeaseAuthorization::Bearer(load_session_at(now)?.access_token),
    };
    team_entitlements_authorized(config, authorization, team_id).await
}

async fn team_entitlements_authorized(
    config: &BrokerConfig,
    authorization: LeaseAuthorization,
    team_id: &str,
) -> Result<TeamEntitlements> {
    validate_canonical_uuid(team_id, "team entitlements team_id")?;
    let mut request = crate::oauth::http_client()
        .get(format!(
            "{}{API_PREFIX}/entitlements?team_id={team_id}",
            config.base_url.trim_end_matches('/')
        ))
        .timeout(BROKER_TIMEOUT);
    request = match authorization {
        LeaseAuthorization::Bearer(token) => request.bearer_auth(token),
        LeaseAuthorization::Machine(header) => request.header("authorization", header),
    };
    let response = request.send().await.context("Failed to reach Website3")?;
    let response = read_broker_response(response, "team entitlements").await?;
    if !response.status.is_success() {
        return Err(broker_error(
            "team entitlements",
            response.status,
            &response.body,
        ));
    }
    let entitlements: TeamEntitlements = response.json("team entitlements")?;
    validate_canonical_uuid(
        &entitlements.team_id,
        "Website3 entitlements response team_id",
    )?;
    if entitlements.team_id != team_id {
        bail!(
            "Website3 entitlements team mismatch: requested '{team_id}', broker answered '{}'",
            entitlements.team_id
        );
    }
    normalize_team_entitlements(entitlements)
}

/// Fetch several team entitlement documents concurrently while keeping the
/// number of in-flight broker requests bounded.
pub async fn team_entitlements_many_as(
    requests: Vec<(BrokerConfig, String)>,
    access_token: &str,
    max_in_flight: usize,
) -> Vec<(String, Result<TeamEntitlements>)> {
    use futures_util::stream::{self, StreamExt as _};

    let access_token = access_token.to_owned();
    stream::iter(requests)
        .map(|(config, team_id)| {
            let access_token = access_token.clone();
            async move {
                let result = team_entitlements_as(&config, &access_token, &team_id).await;
                (team_id, result)
            }
        })
        .buffer_unordered(max_in_flight.max(1))
        .collect()
        .await
}

/// Daemon-authenticated bounded fetch. Each team independently chooses its
/// registered machine identity or the human session path, allowing one daemon
/// to host both team kinds without making one failed identity block the rest.
pub async fn team_entitlements_many_for_daemon(
    requests: Vec<(BrokerConfig, String)>,
    max_in_flight: usize,
) -> Vec<(String, Result<TeamEntitlements>)> {
    use futures_util::stream::{self, StreamExt as _};

    stream::iter(requests)
        .map(|(config, team_id)| async move {
            let result = team_entitlements_for_daemon(&config, &team_id).await;
            (team_id, result)
        })
        .buffer_unordered(max_in_flight.max(1))
        .collect()
        .await
}

/// One action of the broker's action-dispatched `POST /teams/manage`
/// endpoint. Serialized with `action` as the externally-tagged discriminator
/// matching the broker's strict zod union exactly; optional fields are
/// omitted (never null) because the strict schema rejects them.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TeamManageAction {
    CreateTeam {
        slug: String,
        name: String,
        kind: String,
    },
    DeleteTeam {
        team_id: String,
    },
    MemberAdd {
        team_id: String,
        email: String,
        role: String,
    },
    MemberRemove {
        team_id: String,
        email: String,
    },
    MemberRole {
        team_id: String,
        email: String,
        role: String,
    },
    AccountAdd {
        team_id: String,
        credential_id: String,
        provider: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        plan_type: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        doppler_secret_ref: String,
    },
    AccountRemove {
        team_id: String,
        credential_id: String,
    },
    AccountMove {
        credential_id: String,
        from_team_id: String,
        to_team_id: String,
        // No caller-attested debit field exists. The broker owns move timing
        // and schedules the re-key for the next UTC boundary, so a client
        // cannot accelerate a move into another team's fresh daily budget.
    },
    AccountEnable {
        team_id: String,
        credential_id: String,
    },
    AccountDisable {
        team_id: String,
        credential_id: String,
    },
    BudgetSet {
        team_id: String,
        pool: String,
        kind: String,
        amount_micros: u64,
    },
}

fn validate_team_manage_action_ids(action: &TeamManageAction) -> Result<()> {
    match action {
        TeamManageAction::CreateTeam { .. } => Ok(()),
        TeamManageAction::AccountMove {
            from_team_id,
            to_team_id,
            ..
        } => {
            validate_canonical_uuid(from_team_id, "team manage from_team_id")?;
            validate_canonical_uuid(to_team_id, "team manage to_team_id")
        }
        TeamManageAction::DeleteTeam { team_id }
        | TeamManageAction::MemberAdd { team_id, .. }
        | TeamManageAction::MemberRemove { team_id, .. }
        | TeamManageAction::MemberRole { team_id, .. }
        | TeamManageAction::AccountAdd { team_id, .. }
        | TeamManageAction::AccountRemove { team_id, .. }
        | TeamManageAction::AccountEnable { team_id, .. }
        | TeamManageAction::AccountDisable { team_id, .. } => {
            validate_canonical_uuid(team_id, "team manage team_id")
        }
        TeamManageAction::BudgetSet {
            team_id,
            pool,
            kind,
            ..
        } => {
            validate_canonical_uuid(team_id, "team manage team_id")?;
            if canonical_team_budget_pool(pool) != Some(pool.as_str()) {
                bail!("team budget pool must be canonical: expected claude or codex");
            }
            if kind != "overflow_daily" {
                bail!("unknown team budget kind {kind:?}; expected overflow_daily");
            }
            Ok(())
        }
    }
}

/// POST one management action, returning the broker's success body verbatim
/// (e.g. `{"teamId": …}`, `{"websiteUserId": …}`, `{"teamAccountId": …}` or
/// `{"ok": true}` — note the manage endpoint's camelCase, unlike the GET
/// routes' snake_case). The explicit token lets destructive actions carry a
/// fresh step-up session instead of the cached one.
pub async fn team_manage_as(
    config: &BrokerConfig,
    access_token: &str,
    action: &TeamManageAction,
) -> Result<serde_json::Value> {
    validate_team_manage_action_ids(action)?;
    let response = crate::oauth::http_client()
        .post(format!(
            "{}{API_PREFIX}/teams/manage",
            config.base_url.trim_end_matches('/')
        ))
        .timeout(BROKER_TIMEOUT)
        .bearer_auth(access_token)
        .json(action)
        .send()
        .await
        .context("Failed to reach Website3")?;
    let response = read_broker_response(response, "team manage").await?;
    if !response.status.is_success() {
        return Err(broker_error("team manage", response.status, &response.body));
    }
    let value: serde_json::Value = response.json("team manage")?;
    if let Some(team_id) = value.get("teamId") {
        let team_id = team_id
            .as_str()
            .context("Website3 team manage response teamId must be a string")?;
        validate_canonical_uuid(team_id, "Website3 team manage response teamId")?;
    }
    Ok(value)
}

/// `team_manage_as` with the stored session (non-destructive actions;
/// destructive ones go through step-up and call `team_manage_as` with the
/// fresh token).
pub async fn team_manage(
    config: &BrokerConfig,
    action: &TeamManageAction,
) -> Result<serde_json::Value> {
    let session = load_session()?;
    team_manage_as(config, &session.access_token, action).await
}

/// Register this host as one independently revocable worker of a machine
/// team. The private key is generated locally and written only after the
/// broker has durably accepted the public JWK.
pub async fn register_machine_identity(
    config: &BrokerConfig,
    team_id: &str,
    label: &str,
) -> Result<MachineIdentity> {
    let session = load_session()?;
    register_machine_identity_as(config, &session.access_token, team_id, label).await
}

pub async fn register_machine_identity_as(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    label: &str,
) -> Result<MachineIdentity> {
    register_machine_identity_as_at_path(
        config,
        access_token,
        team_id,
        label,
        &machine_identity_path(team_id)?,
    )
    .await
}

async fn register_machine_identity_as_at_path(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    label: &str,
    path: &Path,
) -> Result<MachineIdentity> {
    validate_canonical_uuid(team_id, "machine registration team_id")?;
    if label.trim().is_empty() || label.len() > 160 {
        bail!("machine label must be 1-160 characters");
    }

    // The synchronous mutation guard must span the local precondition, remote
    // side effect, and local publication. Run that bounded blocking state
    // machine off the async executor so a second caller waits without
    // deadlocking a current-thread runtime or consuming an executor worker.
    let config = config.clone();
    let access_token = access_token.to_owned();
    let team_id = team_id.to_owned();
    let label = label.trim().to_owned();
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        register_machine_identity_as_at_path_blocking(
            &config,
            &access_token,
            &team_id,
            &label,
            &path,
        )
    })
    .await
    .context("machine registration worker failed")?
}

fn register_machine_identity_as_at_path_blocking(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    label: &str,
    path: &Path,
) -> Result<MachineIdentity> {
    register_machine_identity_as_at_path_blocking_with(
        config,
        access_token,
        team_id,
        label,
        path,
        || Ok(()),
    )
}

fn register_machine_identity_as_at_path_blocking_with<F>(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    label: &str,
    path: &Path,
    before_publish: F,
) -> Result<MachineIdentity>
where
    F: FnOnce() -> Result<()>,
{
    register_machine_identity_as_at_path_blocking_with_sync(
        config,
        access_token,
        team_id,
        label,
        path,
        before_publish,
        sync_private_parent,
    )
}

/// Deterministic Idempotency-Key for the machine-registration POST, derived
/// from the exact request identity `(team_id, verifying key)` (R-020 /
/// DEF-379 client leg). A broker that honors it can collapse duplicate
/// submissions of one identity into one committed machine; a broker that
/// ignores it sees unchanged behavior. Domain-separated so no other request
/// family can collide into the same key space.
fn machine_registration_idempotency_key(team_id: &str, public_jwk_x: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"throttle:teams:machine-register:v1\0");
    hasher.update(team_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(public_jwk_x.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn register_machine_identity_as_at_path_blocking_with_sync<F, S>(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    label: &str,
    path: &Path,
    before_publish: F,
    sync_parent: S,
) -> Result<MachineIdentity>
where
    F: FnOnce() -> Result<()>,
    S: FnMut(&Path, &str) -> Result<()>,
{
    let _guard = acquire_machine_identity_guard(path)?;
    if let Some(intent) = load_machine_revoke_intent_locked(path, team_id)? {
        // A surviving identity or registration receipt beside a durable
        // revoke intent is revoke-in-progress, never a live registration:
        // finish that revoke before considering recovery or a fresh POST.
        resume_machine_revoke_locked(config, access_token, &intent, path)
            .context("resume interrupted machine revoke before registration")?;
    }
    if let Some(recovered) = recover_machine_registration_receipt(path, team_id)? {
        return Ok(recovered);
    }
    if load_machine_identity_from_path(path, team_id)?.is_some() {
        bail!(
            "machine identity already exists at {}; revoke it before registering another",
            path.display()
        );
    }

    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).context("generate machine identity key")?;
    let signing_key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    let public_x = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(signing_key.verifying_key().to_bytes());
    let response = blocking_client()
        .post(format!(
            "{}{API_PREFIX}/teams/machines",
            config.base_url.trim_end_matches('/')
        ))
        .timeout(BROKER_TIMEOUT)
        .bearer_auth(access_token)
        .header(
            "Idempotency-Key",
            machine_registration_idempotency_key(team_id, &public_x),
        )
        .json(&serde_json::json!({
            "team_id": team_id,
            "label": label.trim(),
            "public_key_jwk": {"kty":"OKP", "crv":"Ed25519", "x": public_x},
        }))
        .send()
        .context("Failed to reach Website3")?;
    let response = read_blocking_broker_response(response, "machine register")?;
    if !response.status.is_success() {
        return Err(broker_error(
            "machine register",
            response.status,
            &response.body,
        ));
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Registered {
        machine_id: String,
    }
    let registered: Registered = response.json("machine registration")?;
    validate_canonical_uuid(
        &registered.machine_id,
        "Website3 machine registration machine_id",
    )?;
    let identity = MachineIdentity {
        schema: MACHINE_IDENTITY_SCHEMA,
        machine_id: registered.machine_id,
        team_id: team_id.to_owned(),
        private_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing_key.to_bytes()),
    };
    let identity_bytes = serde_json::to_vec_pretty(&identity)?;
    match write_private_new_locked_with_sync(
        path,
        &identity_bytes,
        "machine identity",
        before_publish,
        sync_parent,
    ) {
        Ok(()) => Ok(identity),
        Err(failure) if failure.remote_must_remain => Err(failure.error.context(format!(
            "machine {} remains registered because a local identity or recovery receipt may remain; retry will recover it or refuse replacement",
            identity.machine_id
        ))),
        Err(failure) => {
            let local_error = failure.error;
            match revoke_machine_identity_remote_blocking(
                config,
                access_token,
                team_id,
                &identity.machine_id,
                "machine registration compensation",
            ) {
                Ok(()) => Err(local_error.context(format!(
                    "local machine publication failed; compensating revoke removed remote machine {}",
                    identity.machine_id
                ))),
                Err(compensation_error) => Err(anyhow::anyhow!(
                    "local machine publication failed after remote machine {} was created: {local_error:#}; compensating revoke also failed: {compensation_error:#}",
                    identity.machine_id
                )),
            }
        }
    }
}

fn revoke_machine_identity_remote_blocking(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    machine_id: &str,
    context: &str,
) -> Result<()> {
    revoke_machine_identity_remote_blocking_with_tolerance(
        config,
        access_token,
        team_id,
        machine_id,
        context,
        false,
    )
}

/// Broker machine DELETE. Only resume paths set `tolerate_missing`: with a
/// durable revoke intent recorded before the first DELETE, a NOT_FOUND reply
/// proves the earlier revoke already committed remotely, whereas a fresh
/// revoke keeps 404 as an explicit error (an unknown machine id must not
/// look like a successful revocation).
fn revoke_machine_identity_remote_blocking_with_tolerance(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    machine_id: &str,
    context: &str,
    tolerate_missing: bool,
) -> Result<()> {
    let response = blocking_client()
        .delete(format!(
            "{}{API_PREFIX}/teams/machines",
            config.base_url.trim_end_matches('/')
        ))
        .timeout(BROKER_TIMEOUT)
        .bearer_auth(access_token)
        .json(&serde_json::json!({"team_id": team_id, "machine_id": machine_id}))
        .send()
        .context("Failed to reach Website3")?;
    let response = read_blocking_broker_response(response, context)?;
    if tolerate_missing && response.status == reqwest::StatusCode::NOT_FOUND {
        return Ok(());
    }
    if !response.status.is_success() {
        return Err(broker_error(context, response.status, &response.body));
    }
    Ok(())
}

/// Revoke one broker machine identity. A matching local private key is
/// removed only after the broker confirms revocation, so transport failure
/// never leaves a still-live identity without its local audit handle.
pub async fn revoke_machine_identity(
    config: &BrokerConfig,
    team_id: &str,
    machine_id: &str,
) -> Result<bool> {
    let session = load_session()?;
    revoke_machine_identity_as(config, &session.access_token, team_id, machine_id).await
}

pub async fn revoke_machine_identity_as(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    machine_id: &str,
) -> Result<bool> {
    validate_canonical_uuid(team_id, "machine revocation team_id")?;
    validate_canonical_uuid(machine_id, "machine revocation machine_id")?;
    revoke_machine_identity_as_at_path(
        config,
        access_token,
        team_id,
        machine_id,
        &machine_identity_path(team_id)?,
    )
    .await
}

async fn revoke_machine_identity_as_at_path(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    machine_id: &str,
    path: &Path,
) -> Result<bool> {
    let config = config.clone();
    let access_token = access_token.to_owned();
    let path = path.to_owned();
    let team_id = team_id.to_owned();
    let machine_id = machine_id.to_owned();
    tokio::task::spawn_blocking(move || {
        revoke_machine_identity_at_path_blocking(
            &config,
            &access_token,
            &team_id,
            &machine_id,
            &path,
        )
    })
    .await
    .context("machine-key deletion worker failed")?
}

fn revoke_machine_identity_at_path_blocking(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    machine_id: &str,
    path: &Path,
) -> Result<bool> {
    revoke_machine_identity_at_path_blocking_with(
        config,
        access_token,
        team_id,
        machine_id,
        path,
        || Ok(()),
    )
}

/// Blocking revoke state machine (R-020 / DEF-379 client leg). The durable
/// revoke intent is written and fsynced under the state lock BEFORE the broker
/// DELETE begins and consumed only after durable local cleanup, so a death at
/// any point between broker acceptance and cleanup leaves an intent that the
/// next registration or revoke resumes instead of mistaking a surviving
/// identity or receipt for a live registration. The fresh DELETE itself runs
/// without the blocking mutex/flock (existing revoke discipline); the durable
/// intent is what survives an interruption in between. `after_broker` is a
/// detector-only crash seam between broker confirmation and local cleanup.
fn revoke_machine_identity_at_path_blocking_with<F>(
    config: &BrokerConfig,
    access_token: &str,
    team_id: &str,
    machine_id: &str,
    path: &Path,
    after_broker: F,
) -> Result<bool>
where
    F: FnOnce() -> Result<()>,
{
    {
        let _guard = acquire_machine_identity_guard(path)?;
        if let Some(intent) = load_machine_revoke_intent_locked(path, team_id)? {
            let resumed = resume_machine_revoke_locked(config, access_token, &intent, path)?;
            if intent.machine_id == machine_id {
                return Ok(resumed);
            }
        }
        write_machine_revoke_intent_locked(
            path,
            &MachineRevokeIntent {
                schema: MACHINE_REVOKE_INTENT_SCHEMA,
                team_id: team_id.to_owned(),
                machine_id: machine_id.to_owned(),
            },
        )?;
    }
    revoke_machine_identity_remote_blocking(
        config,
        access_token,
        team_id,
        machine_id,
        "machine revoke",
    )?;
    after_broker()?;
    let _guard = acquire_machine_identity_guard(path)?;
    let removed = remove_machine_identity_if_matches_locked(path, team_id, machine_id)?;
    consume_machine_revoke_intent_locked(path, team_id, machine_id)?;
    Ok(removed)
}

/// Durable machine-revoke intent (R-020 / DEF-379 client leg), stored beside
/// the identity as `machines/<team UUID>.json.revoking`. While it exists, a
/// surviving identity or registration receipt is revoke-in-progress — never a
/// live registration — and both mutation entry points resume the revoke
/// before doing anything else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MachineRevokeIntent {
    /// Born pinned (R-021 doctrine applied from birth): the format never had
    /// a schema-absent predecessor, so `schema` is required and a newer stamp
    /// is a typed refusal.
    schema: u32,
    team_id: String,
    machine_id: String,
}

fn machine_revoke_intent_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("machine-identity"));
    name.push(".revoking");
    path.with_file_name(name)
}

fn load_machine_revoke_intent_locked(
    path: &Path,
    team_id: &str,
) -> Result<Option<MachineRevokeIntent>> {
    let intent_path = machine_revoke_intent_path(path);
    let Some(bytes) = read_bounded_private_file(
        &intent_path,
        MAX_MACHINE_REVOKE_INTENT_BYTES,
        "machine revoke intent",
    )?
    else {
        return Ok(None);
    };
    let intent: MachineRevokeIntent = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid machine revoke intent at {}", intent_path.display()))?;
    refuse_future_schema(
        "machine revoke intent",
        intent.schema,
        MACHINE_REVOKE_INTENT_SCHEMA,
    )
    .with_context(|| {
        format!(
            "refusing machine revoke intent at {}",
            intent_path.display()
        )
    })?;
    if intent.schema == 0 {
        bail!(
            "machine revoke intent at {} carries schema 0; the format is born at schema 1",
            intent_path.display()
        );
    }
    if intent.team_id != team_id {
        bail!(
            "machine revoke intent at {} belongs to team {}, not {team_id}",
            intent_path.display(),
            intent.team_id
        );
    }
    validate_canonical_uuid(&intent.team_id, "machine revoke intent team_id")?;
    validate_canonical_uuid(&intent.machine_id, "machine revoke intent machine_id")?;
    Ok(Some(intent))
}

/// Write and fsync the revoke intent under the caller-held state lock. The
/// intent deliberately has no legacy temp spelling and no shared reclaim
/// helper: `with_extension("tmp")` on the intent path would alias the
/// identity's own released receipt namespace, so only the intent's exact
/// stable `.revoking.pending` residue is reclaimed here.
fn write_machine_revoke_intent_locked(path: &Path, intent: &MachineRevokeIntent) -> Result<()> {
    let intent_path = machine_revoke_intent_path(path);
    // Refuse an odd predecessor leaf instead of silently replacing it.
    drop(open_private_regular(&intent_path, "machine revoke intent")?);
    let pending = private_temp_path(&intent_path);
    match std::fs::remove_file(&pending) {
        Ok(()) => sync_private_parent(&pending, "machine revoke intent")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "reclaim machine revoke intent residue {}",
                    pending.display()
                )
            });
        }
    }
    write_private_with_temp(&intent_path, &pending, &serde_json::to_vec_pretty(intent)?)
}

/// Consume only this caller's executed intent. A concurrent revoke of a
/// DIFFERENT machine may have replaced the leaf while this caller's guard was
/// released for its network call; deleting that foreign intent before its
/// owner finishes local cleanup would reopen the exact crash gap the intent
/// closes. A malformed leaf fails closed and is preserved.
fn consume_machine_revoke_intent_locked(
    path: &Path,
    team_id: &str,
    machine_id: &str,
) -> Result<()> {
    let Some(intent) = load_machine_revoke_intent_locked(path, team_id)? else {
        return Ok(());
    };
    if intent.machine_id != machine_id {
        return Ok(());
    }
    remove_private_file_durable(&machine_revoke_intent_path(path), "machine revoke intent")?;
    Ok(())
}

/// Resume an interrupted broker-confirmed revoke. The caller holds the
/// machine-identity guard; this recovery path performs its DELETE under that
/// guard (registration already holds the guard across its POST), tolerating
/// an already-absent machine because the durable intent proves the earlier
/// revoke was requested. Local cleanup precedes intent consumption, so every
/// interruption prefix re-enters this same path.
fn resume_machine_revoke_locked(
    config: &BrokerConfig,
    access_token: &str,
    intent: &MachineRevokeIntent,
    path: &Path,
) -> Result<bool> {
    revoke_machine_identity_remote_blocking_with_tolerance(
        config,
        access_token,
        &intent.team_id,
        &intent.machine_id,
        "machine revoke resume",
        true,
    )?;
    let removed =
        remove_machine_identity_if_matches_locked(path, &intent.team_id, &intent.machine_id)?;
    consume_machine_revoke_intent_locked(path, &intent.team_id, &intent.machine_id)?;
    Ok(removed)
}

/// Guard-owning single-call shape kept for the strict-delete detectors.
/// Production paths (fresh revoke, resume) own the machine-identity guard
/// across BOTH local cleanup and intent consumption, so they call the
/// `_locked` form directly; taking the guard here again would deadlock them.
#[cfg(test)]
fn remove_machine_identity_if_matches(
    path: &Path,
    team_id: &str,
    machine_id: &str,
) -> Result<bool> {
    let _guard = acquire_machine_identity_guard(path)?;
    remove_machine_identity_if_matches_locked(path, team_id, machine_id)
}

/// Strictly preflight and durably delete every matching local machine-key name
/// under the caller-held state lock. The destination and both bounded
/// crash-recovery names are independent audit handles until cleanup is
/// durable; a revoke of one identity must preserve every valid nonmatching
/// handle.
fn remove_machine_identity_if_matches_locked(
    path: &Path,
    team_id: &str,
    machine_id: &str,
) -> Result<bool> {
    let candidates = [
        path.to_owned(),
        legacy_private_temp_path(path),
        private_temp_path(path),
    ];
    let mut matching = Vec::new();
    // Complete the strict read pass before the first unlink. A malformed or
    // odd sibling must not leave a half-cleaned local authority set.
    for candidate in &candidates {
        if load_machine_identity_from_path(candidate, team_id)?
            .is_some_and(|identity| identity.machine_id == machine_id)
        {
            matching.push(candidate);
        }
    }
    let removed = !matching.is_empty();
    for candidate in matching {
        remove_private_file_durable(candidate, "revoked machine key")?;
    }
    Ok(removed)
}

fn cache_key() -> Result<String> {
    throttle_base::local_client_token("website-grace-cache")
}

type GraceCache = HashMap<String, CachedLease>;

#[derive(Clone, Copy)]
struct GraceCacheDecodeLimits {
    plaintext_bytes: usize,
    entries: usize,
    owned_bytes: usize,
}

const GRACE_CACHE_DECODE_LIMITS: GraceCacheDecodeLimits = GraceCacheDecodeLimits {
    plaintext_bytes: MAX_GRACE_CACHE_PLAINTEXT_BYTES,
    entries: MAX_GRACE_CACHE_ENTRIES,
    owned_bytes: MAX_GRACE_CACHE_OWNED_BYTES,
};

/// Website cache and `credentials.json` are independent state machines. Keep
/// this process mutex and adjacent lock file in the Website cache domain so a
/// slow broker lease cannot block an unrelated credential-store mutation.
static GRACE_CACHE_PROCESS_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();

fn acquire_grace_cache_guard(path: &Path) -> Result<PrivateStateMutationGuard<'static>> {
    PrivateStateMutationGuard::acquire(path, &GRACE_CACHE_PROCESS_LOCK, "Website3 grace cache")
}

fn string_capacity(value: &Option<String>) -> usize {
    value.as_ref().map_or(0, String::capacity)
}

/// Logical heap ownership of one decoded map entry. String capacities are
/// charged rather than lengths, because allocator slack remains resident; the
/// fixed charge conservatively owns map buckets and Rust value layout.
fn grace_cache_entry_owned_bytes(key_capacity: usize, lease: &CachedLease) -> Option<usize> {
    let mut owned = GRACE_CACHE_ENTRY_FIXED_OWNED_BYTES.checked_add(key_capacity)?;
    let mut charge = |bytes: usize| -> Option<()> {
        owned = owned.checked_add(bytes)?;
        Some(())
    };
    match &lease.credential {
        Credential::Oauth(oauth) => {
            charge(oauth.access_token.capacity())?;
            charge(oauth.refresh_token.capacity())?;
            charge(string_capacity(&oauth.email))?;
            charge(string_capacity(&oauth.id_token))?;
            charge(string_capacity(&oauth.chatgpt_account_id))?;
        }
        Credential::Apikey { key } => charge(key.capacity())?,
        Credential::KimiApiKey { key, device_id } => {
            charge(key.capacity())?;
            charge(device_id.capacity())?;
        }
    }
    charge(string_capacity(&lease.team_id))?;
    if let Some(actor) = &lease.actor {
        charge(string_capacity(&actor.website_user_id))?;
        charge(string_capacity(&actor.machine_id))?;
    }
    Some(owned)
}

fn validate_grace_cache_ownership(
    cache: &GraceCache,
    limits: GraceCacheDecodeLimits,
) -> Result<usize> {
    if cache.len() > limits.entries {
        bail!(
            "Website3 grace cache has {} entries; maximum is {}",
            cache.len(),
            limits.entries
        );
    }
    let mut owned = 0usize;
    for (key, lease) in cache {
        let entry = grace_cache_entry_owned_bytes(key.capacity(), lease)
            .context("Website3 grace-cache ownership counter overflowed")?;
        owned = owned
            .checked_add(entry)
            .context("Website3 grace-cache ownership counter overflowed")?;
        if owned > limits.owned_bytes {
            bail!(
                "Website3 grace cache owns more than the {}-byte decoded limit",
                limits.owned_bytes
            );
        }
    }
    Ok(owned)
}

struct GraceCacheSeed {
    limits: GraceCacheDecodeLimits,
}

impl<'de> serde::de::DeserializeSeed<'de> for GraceCacheSeed {
    type Value = GraceCache;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(GraceCacheVisitor {
            limits: self.limits,
        })
    }
}

struct GraceCacheVisitor {
    limits: GraceCacheDecodeLimits,
}

impl<'de> serde::de::Visitor<'de> for GraceCacheVisitor {
    type Value = GraceCache;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a bounded Website3 grace-cache object")
    }

    fn visit_map<A>(self, mut access: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        use serde::de::Error as _;

        // Do not trust an input-derived size hint to allocate the map. At 256
        // entries ordinary growth is cheap and remains inside the same bound.
        let mut cache = GraceCache::new();
        let mut entries = 0usize;
        let mut owned = 0usize;
        while let Some(key) = access.next_key::<String>()? {
            entries = entries
                .checked_add(1)
                .ok_or_else(|| A::Error::custom("grace-cache entry counter overflowed"))?;
            if entries > self.limits.entries {
                return Err(A::Error::custom(format_args!(
                    "Website3 grace cache exceeds the {}-entry limit",
                    self.limits.entries
                )));
            }
            // Refuse before decoding a duplicate's value. Besides preserving a
            // single canonical owner, this prevents duplicates from evading
            // the entry count while repeatedly allocating discarded secrets.
            if cache.contains_key(&key) {
                return Err(A::Error::custom(format_args!(
                    "Website3 grace cache contains duplicate key {key:?}"
                )));
            }
            let lease = access.next_value::<CachedLease>()?;
            let entry_owned = grace_cache_entry_owned_bytes(key.capacity(), &lease)
                .ok_or_else(|| A::Error::custom("grace-cache ownership counter overflowed"))?;
            owned = owned
                .checked_add(entry_owned)
                .ok_or_else(|| A::Error::custom("grace-cache ownership counter overflowed"))?;
            if owned > self.limits.owned_bytes {
                return Err(A::Error::custom(format_args!(
                    "Website3 grace cache exceeds the {}-byte decoded ownership limit",
                    self.limits.owned_bytes
                )));
            }
            cache.insert(key, lease);
        }
        Ok(cache)
    }
}

fn decode_grace_cache(plaintext: &[u8], limits: GraceCacheDecodeLimits) -> Result<GraceCache> {
    if plaintext.len() > limits.plaintext_bytes {
        bail!(
            "Website3 grace-cache plaintext exceeds the {}-byte limit",
            limits.plaintext_bytes
        );
    }
    let mut deserializer = serde_json::Deserializer::from_slice(plaintext);
    let cache =
        serde::de::DeserializeSeed::deserialize(GraceCacheSeed { limits }, &mut deserializer)
            .context("Website3 grace cache is malformed or exceeds decoded limits")?;
    deserializer
        .end()
        .context("Website3 grace cache has trailing non-whitespace data")?;
    // R-021: a single future-stamped entry proves a newer writer owned this
    // file; refuse the whole read rather than serving a mixed-version view.
    for lease in cache.values() {
        refuse_future_schema(
            "Website3 grace-cache entry",
            lease.schema,
            GRACE_CACHE_ENTRY_SCHEMA,
        )?;
    }
    Ok(cache)
}

struct BoundedCacheWriter {
    bytes: Vec<u8>,
    limit: usize,
}

impl BoundedCacheWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(limit.min(8 * 1024)),
            limit,
        }
    }
}

impl std::io::Write for BoundedCacheWriter {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.bytes.len());
        if input.len() > remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Website3 grace-cache serialization exceeds plaintext limit",
            ));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encode_grace_cache(cache: &GraceCache) -> Result<Vec<u8>> {
    validate_grace_cache_ownership(cache, GRACE_CACHE_DECODE_LIMITS)?;
    let mut writer = BoundedCacheWriter::new(MAX_GRACE_CACHE_PLAINTEXT_BYTES);
    serde_json::to_writer(&mut writer, cache).context(
        "Website3 grace cache cannot be serialized inside the bounded plaintext contract",
    )?;
    Ok(writer.bytes)
}

fn open_grace_cache(path: &Path) -> Result<Option<std::fs::File>> {
    open_private_regular(path, "Website3 grace cache")
}

fn read_cache_and_key_from_path<K>(path: &Path, key: K) -> Result<(GraceCache, Option<String>)>
where
    K: FnOnce() -> Result<String>,
{
    use std::io::Read as _;

    let Some(file) = open_grace_cache(path)? else {
        // Missing is the only empty-cache case. In particular it does not
        // require creating/reading the install-id-derived encryption key.
        return Ok((GraceCache::new(), None));
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect Website3 grace cache {}", path.display()))?;
    if !metadata.is_file() {
        bail!(
            "Website3 grace cache {} is not a regular file",
            path.display()
        );
    }

    // Read one sentinel byte beyond the ciphertext contract. `Take` bounds
    // the work even if a non-cooperating same-UID process grows the inode after
    // the metadata check.
    let mut ciphertext = Vec::with_capacity(8 * 1024);
    file.take((MAX_GRACE_CACHE_CIPHERTEXT_BYTES + 1) as u64)
        .read_to_end(&mut ciphertext)
        .with_context(|| format!("read Website3 grace cache {}", path.display()))?;
    if ciphertext.len() > MAX_GRACE_CACHE_CIPHERTEXT_BYTES {
        bail!(
            "Website3 grace-cache ciphertext exceeds the {MAX_GRACE_CACHE_CIPHERTEXT_BYTES}-byte limit"
        );
    }
    let ciphertext = std::str::from_utf8(&ciphertext)
        .context("Website3 grace-cache ciphertext is not UTF-8 base64")?;
    let key = key()?;
    let plaintext = crate::sync::decrypt_bytes(ciphertext, &key)
        .context("Website3 grace-cache decryption failed")?;
    // Base64 rounds in three-byte buckets; never infer this bound solely from
    // the encoded-length ceiling.
    if plaintext.len() > MAX_GRACE_CACHE_PLAINTEXT_BYTES {
        bail!(
            "Website3 grace-cache plaintext exceeds the {MAX_GRACE_CACHE_PLAINTEXT_BYTES}-byte limit"
        );
    }
    Ok((
        decode_grace_cache(&plaintext, GRACE_CACHE_DECODE_LIMITS)?,
        Some(key),
    ))
}

fn read_cache_from_path<K>(path: &Path, key: K) -> Result<GraceCache>
where
    K: FnOnce() -> Result<String>,
{
    read_cache_and_key_from_path(path, key).map(|(cache, _key)| cache)
}

fn write_cache_to_path(path: &Path, key: &str, cache: &GraceCache) -> Result<()> {
    let plaintext = encode_grace_cache(cache)?;
    let ciphertext = crate::sync::encrypt_bytes(&plaintext, key)?;
    if ciphertext.len() > MAX_GRACE_CACHE_CIPHERTEXT_BYTES {
        bail!(
            "Website3 grace-cache encryption exceeded the {MAX_GRACE_CACHE_CIPHERTEXT_BYTES}-byte ciphertext contract"
        );
    }
    write_private_locked(path, ciphertext.as_bytes(), "Website3 grace cache")
}

/// Refuse malformed predecessor authority before starting a broker request.
/// The actual read-modify-write transaction reloads under a second lock after
/// the request, so the lock never spans an ordinary network round trip.
fn after_strict_cache_preflight<T, K, F>(path: &Path, key: K, operation: F) -> Result<T>
where
    K: FnOnce() -> Result<String>,
    F: FnOnce() -> Result<T>,
{
    {
        let _guard = acquire_grace_cache_guard(path)?;
        drop(read_cache_from_path(path, key)?);
    }
    operation()
}

/// Serialize one grace-cache read-modify-write transaction. Reload occurs only
/// after both lock domains are held; unrelated credential ids therefore
/// survive concurrent daemon/CLI resolutions. A dirty result is persisted even
/// when its returned lease result is an error, preserving the prior contract.
fn mutate_cache_at<T, K, F>(path: &Path, key: K, mutation: F) -> Result<T>
where
    K: Fn() -> Result<String>,
    F: FnOnce(&mut GraceCache) -> (Result<T>, bool),
{
    let _guard = acquire_grace_cache_guard(path)?;
    let (mut cache, read_key) = read_cache_and_key_from_path(path, &key)?;
    let (result, dirty) = mutation(&mut cache);
    if dirty {
        // Writers stamp the current pin on every entry (R-021): the encoder
        // serializes the complete current entry shape, so re-published
        // predecessor entries carry the stamp of the binary that wrote them.
        for lease in cache.values_mut() {
            lease.schema = GRACE_CACHE_ENTRY_SCHEMA;
        }
        // Existing state must be re-encrypted with the exact key that
        // authenticated it. A key provider backed by mutable install state is
        // deliberately invoked at most once per transaction.
        let key = match read_key {
            Some(key) => key,
            None => key()?,
        };
        write_cache_to_path(path, &key, &cache)?;
    }
    result
}

fn validate_broker_credential(credential: &Credential) -> Result<()> {
    // T1 policy, failed closed in code (lifecycle MINOR-1): leases are
    // OAuth-only. A metered API-key lease has no expiry at all, so it would
    // sit permanently outside the revocation clock — a removed member would
    // keep a working metered key indefinitely. Metered keys stay excluded
    // from team pools until T3; a broker that hands one out is refused on
    // BOTH the live-fetch and the cache-read path (both call this).
    let Some(oauth) = credential.as_oauth() else {
        bail!(
            "Website3 broker returned a non-OAuth lease; metered keys are excluded from team pools"
        );
    };
    if !oauth.refresh_token.is_empty() {
        bail!("Website3 broker returned a provider refresh token; refusing unsafe lease");
    }
    Ok(())
}

/// Validate the broker-admitted actor shape shared by fresh lease responses
/// and encrypted grace-cache entries. Team attribution is valid only when the
/// declared kind selects exactly one non-empty identifier; machine ids also
/// retain the canonical-UUID requirement enforced at the wire boundary.
fn validate_lease_actor(
    actor_kind: Option<LeaseActorKind>,
    website_user_id: Option<&str>,
    machine_id: Option<&str>,
    source: &str,
) -> Result<LeaseActorIdentity> {
    match (actor_kind, website_user_id, machine_id) {
        (Some(LeaseActorKind::Human), Some(website_user_id), None)
            if website_user_id_is_valid(website_user_id) =>
        {
            Ok(LeaseActorIdentity::human(website_user_id.to_owned()))
        }
        (Some(LeaseActorKind::Machine), None, Some(machine_id))
            if validate_canonical_uuid(machine_id, "machine_id").is_ok() =>
        {
            Ok(LeaseActorIdentity::machine(machine_id.to_owned()))
        }
        _ => bail!(
            "{source} has invalid team lease actor attribution; expected exactly one admitted human or machine id"
        ),
    }
}

/// Thread the lease TTL into the runtime credential (lifecycle MAJOR-1,
/// T1/F9). The proxy's revocation clock (`renew_due_broker_leases`) schedules
/// renewal on the EARLIER of the provider token's JWT `exp` and this
/// `expires_at`; without the clamp a long-lived provider token (e.g. an
/// 8-hour Codex JWT on a 1-hour lease) would outrun the lease TTL and a
/// removed member would keep serving for the token's lifetime. The clamped
/// credential is what `live_creds` carries, so every successful fetch,
/// renewal, and grace-cache serve re-anchors the deadline. `lease_expires_at`
/// is the lease response's seconds-since-epoch; credential expiries are
/// milliseconds.
fn clamp_credential_to_lease(credential: &mut Credential, lease_expires_at: u64) -> Result<()> {
    let lease_expires_at_ms = lease_expires_at
        .checked_mul(1_000)
        .filter(|&expiry| expiry != u64::MAX)
        .context("broker lease expiry exceeds Unix-millisecond credential authority")?;
    if let Some(oauth) = credential.as_oauth_mut() {
        oauth.expires_at = oauth.expires_at.min(lease_expires_at_ms);
    }
    Ok(())
}

/// Validate the flat production lease-response attribution shape. Team
/// leases require exactly one broker-admitted actor; personal leases retain
/// their pre-Teams shape and carry no runtime attribution.
fn lease_attribution(
    lease: &LeaseResponse,
    requested_team_id: Option<&str>,
) -> Result<Option<BrokerLeaseAttribution>> {
    let Some(requested_team_id) = requested_team_id else {
        return Ok(None);
    };
    validate_canonical_uuid(requested_team_id, "Website3 lease request team_id")?;
    let response_team_id = lease
        .team_id
        .as_deref()
        .context("Website3 team lease response omitted team_id")?;
    validate_canonical_uuid(response_team_id, "Website3 lease response team_id")?;
    if lease.team_id.as_deref() != Some(requested_team_id) {
        bail!(
            "Website3 lease team mismatch: requested '{requested_team_id}', broker answered '{}'",
            lease.team_id.as_deref().unwrap_or("<none>")
        );
    }
    let actor = validate_lease_actor(
        lease.actor_kind,
        lease.website_user_id.as_deref(),
        lease.machine_id.as_deref(),
        "Website3 team lease response",
    )?;
    Ok(Some(BrokerLeaseAttribution {
        team_id: requested_team_id.to_owned(),
        actor,
    }))
}

/// Wire-level outcome of one lease POST, before any cache policy is applied.
#[derive(Debug)]
enum LeaseAttempt {
    Lease(Box<LeaseResponse>),
    /// Broker answered 401/403: authorization denied. Never falls back to
    /// the grace cache — a denial is a statement about authorization, not
    /// about reachability (fail closed: revocation must take effect).
    Denied(u16),
    /// Transport or parse failure: the broker said nothing. This is the ONLY
    /// arm allowed to consult the encrypted grace cache.
    Failed(String),
}

/// Typed runtime classification for broker lease failures. An authoritative
/// denial means the broker positively rejected the attachment and callers may
/// retire its published entitlement target. Transient covers transport,
/// discovery, cache, and protocol failures where removing the last-known
/// target would turn uncertainty into revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerLeaseFailure {
    AuthoritativeDenial(String),
    Transient(String),
}

impl BrokerLeaseFailure {
    pub fn is_authoritative_denial(&self) -> bool {
        matches!(self, Self::AuthoritativeDenial(_))
    }

    fn classify(error: anyhow::Error) -> Self {
        let message = error.to_string();
        if error.downcast_ref::<AuthoritativeLeaseDenial>().is_some() {
            Self::AuthoritativeDenial(message)
        } else {
            Self::Transient(message)
        }
    }
}

impl std::fmt::Display for BrokerLeaseFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthoritativeDenial(message) | Self::Transient(message) => {
                formatter.write_str(message)
            }
        }
    }
}

impl std::error::Error for BrokerLeaseFailure {}

#[derive(Debug)]
struct AuthoritativeLeaseDenial(String);

impl std::fmt::Display for AuthoritativeLeaseDenial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for AuthoritativeLeaseDenial {}

fn authoritative_lease_denial(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(AuthoritativeLeaseDenial(message.into()))
}

#[derive(Debug, Clone)]
enum LeaseAuthorization {
    Bearer(String),
    Machine(String),
}

fn lease_authorization_at(
    team_id: Option<&str>,
    credential_id: &str,
    now: u64,
) -> Result<LeaseAuthorization> {
    match team_id {
        Some(team_id) => match load_machine_identity(team_id)? {
            Some(identity) => Ok(LeaseAuthorization::Machine(machine_authorization(
                &identity,
                credential_id,
                now,
            )?)),
            None => Ok(LeaseAuthorization::Bearer(
                load_session_at(now)?.access_token,
            )),
        },
        None => Ok(LeaseAuthorization::Bearer(
            load_session_at(now)?.access_token,
        )),
    }
}

fn team_lease_authorization_with_bearer(
    team_id: &str,
    credential_id: &str,
    bearer: &str,
) -> Result<LeaseAuthorization> {
    let now = checked_now_secs()?;
    match load_machine_identity(team_id)? {
        Some(identity) => Ok(LeaseAuthorization::Machine(machine_authorization(
            &identity,
            credential_id,
            now,
        )?)),
        None => Ok(LeaseAuthorization::Bearer(bearer.to_owned())),
    }
}

/// After the broker has denied the old authority, locate the credential in
/// the caller's currently authorized team inventories. `credential_id` is
/// globally unique at the broker, so exactly one match proves the candidate
/// attachment; the subsequent lease POST is still the authority anchor.
fn discover_moved_credential_team(
    config: &BrokerConfig,
    access_token: &str,
    credential_id: &str,
) -> Result<Option<String>> {
    #[derive(Deserialize)]
    struct TeamsResponse {
        teams: Vec<TeamRef>,
    }
    #[derive(Deserialize)]
    struct TeamRef {
        team_id: String,
    }
    #[derive(Deserialize)]
    struct InventoryResponse {
        team_id: String,
        accounts: Vec<AccountRef>,
    }
    #[derive(Deserialize)]
    struct AccountRef {
        credential_id: String,
    }

    let base = config.base_url.trim_end_matches('/').to_owned();
    let token = access_token.to_owned();
    let credential_id = credential_id.to_owned();
    std::thread::spawn(move || -> Result<Option<String>> {
        let teams = blocking_client()
            .get(format!("{base}{API_PREFIX}/teams"))
            .bearer_auth(&token)
            .send()
            .context("Website3 team discovery failed")?;
        let teams = read_blocking_broker_response(teams, "team discovery")?;
        if !teams.status.is_success() {
            return Err(broker_error("team discovery", teams.status, &teams.body));
        }
        let teams: TeamsResponse = teams.json("team discovery")?;
        let mut matched = None;
        for team in teams.teams {
            validate_canonical_uuid(&team.team_id, "Website3 team discovery team_id")?;
            let inventory = blocking_client()
                .get(format!("{base}{API_PREFIX}/inventory"))
                .query(&[("team_id", team.team_id.as_str())])
                .bearer_auth(&token)
                .send()
                .context("Website3 inventory discovery failed")?;
            let inventory = read_blocking_broker_response(inventory, "inventory discovery")?;
            if !inventory.status.is_success() {
                continue;
            }
            let inventory: InventoryResponse = inventory.json("inventory discovery")?;
            validate_canonical_uuid(&inventory.team_id, "Website3 inventory discovery team_id")?;
            if inventory.team_id != team.team_id {
                bail!(
                    "Website3 inventory team mismatch: requested '{}', broker answered '{}'",
                    team.team_id,
                    inventory.team_id
                );
            }
            if inventory
                .accounts
                .iter()
                .any(|account| account.credential_id == credential_id)
                && matched.replace(team.team_id).is_some()
            {
                bail!("Website3 returned duplicate team attachments for credential");
            }
        }
        Ok(matched)
    })
    .join()
    .unwrap_or_else(|_| Err(anyhow::anyhow!("Website3 move discovery worker panicked")))
}

fn reconcile_denied_team_lease(
    config: &BrokerConfig,
    access_token: &str,
    credential_id: &str,
    old_team_id: &str,
    cache: &mut HashMap<String, CachedLease>,
    now: u64,
) -> (Result<ResolvedBrokerCredential>, bool) {
    let candidate = match discover_moved_credential_team(config, access_token, credential_id) {
        Ok(Some(candidate)) if candidate != old_team_id => candidate,
        Ok(_) => {
            return (
                Err(authoritative_lease_denial(
                    "Website3 denied credential lease (403)",
                )),
                false,
            )
        }
        Err(error) => {
            return (
                Err(error.context("Website3 move reconciliation failed")),
                false,
            )
        }
    };
    let authorization =
        match team_lease_authorization_with_bearer(&candidate, credential_id, access_token) {
            Ok(authorization) => authorization,
            Err(error) => return (Err(error), false),
        };
    let attempt = fetch_lease_authorized(config, authorization, credential_id, Some(&candidate));
    // Reconciliation is a proof step, not an ordinary renewal. A transport or
    // protocol failure here must not serve a grace-cached candidate: only a
    // fresh broker response can prove that the credential actually moved.
    match attempt {
        LeaseAttempt::Lease(lease) => decide_lease_outcome(
            config,
            credential_id,
            Some(&candidate),
            LeaseAttempt::Lease(lease),
            cache,
            now,
        ),
        LeaseAttempt::Denied(status) => (
            Err(authoritative_lease_denial(format!(
                "Website3 denied credential lease ({status})"
            ))),
            false,
        ),
        LeaseAttempt::Failed(error) => (Err(anyhow::anyhow!(error)), false),
    }
}

/// Preserve the old team's authoritative denial unless reconciliation
/// produced a fresh, validated lease for a different attachment. `None`
/// means no human session was available to perform cross-team discovery.
fn accept_only_proven_move(
    authoritative_denial: Result<ResolvedBrokerCredential>,
    reconciliation: Option<(Result<ResolvedBrokerCredential>, bool)>,
) -> (Result<ResolvedBrokerCredential>, bool) {
    match reconciliation {
        Some((Ok(moved), cache_dirty)) => (Ok(moved), cache_dirty),
        Some((Err(_), _)) | None => (authoritative_denial, false),
    }
}

/// One blocking lease round-trip against the broker.
///
/// Runs on a plain OS thread: config loading also runs inside Tokio commands,
/// and reqwest's blocking client owns an internal runtime that must never be
/// created/dropped in an async context. The shared static client means it is
/// created at most once and never dropped at all.
///
/// `team_id` (T1/F3) is the account's config team hint: the lease request
/// carries it when present, and the broker echoes the team it actually
/// anchored the lease to. The request/response pair is validated by the
/// caller (`decide_lease_outcome`) — a mismatch fails closed.
#[cfg(test)]
fn fetch_lease(
    config: &BrokerConfig,
    access_token: &str,
    credential_id: &str,
    team_id: Option<&str>,
) -> LeaseAttempt {
    fetch_lease_authorized(
        config,
        LeaseAuthorization::Bearer(access_token.to_owned()),
        credential_id,
        team_id,
    )
}

fn fetch_lease_authorized(
    config: &BrokerConfig,
    authorization: LeaseAuthorization,
    credential_id: &str,
    team_id: Option<&str>,
) -> LeaseAttempt {
    if let Some(team_id) = team_id {
        if let Err(error) = validate_canonical_uuid(team_id, "Website3 lease request team_id") {
            return LeaseAttempt::Failed(error.to_string());
        }
    }
    let endpoint = format!(
        "{}{API_PREFIX}/credentials/lease",
        config.base_url.trim_end_matches('/')
    );
    let requested_id = credential_id.to_owned();
    let team_id = team_id.map(str::to_owned);
    std::thread::spawn(move || {
        let mut body = serde_json::json!({ "credential_id": requested_id });
        if let Some(team) = team_id {
            body["team_id"] = serde_json::Value::String(team);
        }
        let request = blocking_client().post(endpoint).json(&body);
        let request = match authorization {
            LeaseAuthorization::Bearer(token) => request.bearer_auth(token),
            LeaseAuthorization::Machine(header) => request.header("authorization", header),
        };
        match request.send() {
            Ok(response) => {
                // An authoritative denial is carried by the status line. Drop
                // its body unread: forcing a denial through body validation
                // could reclassify an oversized/malformed 401 as transient and
                // incorrectly reopen the grace-cache fallback.
                if response.status() == reqwest::StatusCode::UNAUTHORIZED
                    || response.status() == reqwest::StatusCode::FORBIDDEN
                {
                    return LeaseAttempt::Denied(response.status().as_u16());
                }
                let response = match read_blocking_broker_response(response, "credential lease") {
                    Ok(response) => response,
                    Err(error) => return LeaseAttempt::Failed(error.to_string()),
                };
                if response.status.is_success() {
                    response
                        .json::<LeaseResponse>("credential lease")
                        .map(Box::new)
                        .map(LeaseAttempt::Lease)
                        .unwrap_or_else(|error| LeaseAttempt::Failed(error.to_string()))
                } else {
                    LeaseAttempt::Failed(format!("Website3 lease failed ({})", response.status))
                }
            }
            Err(error) => LeaseAttempt::Failed(format!("Website3 unavailable: {error}")),
        }
    })
    .join()
    .unwrap_or_else(|_| LeaseAttempt::Failed("Website3 lease worker panicked".to_owned()))
}

/// Apply the lease policy to one attempt against the grace cache. Pure: the
/// caller owns reading and persisting the cache map, so tests drive the exact
/// production decision table — success caches with a clamped grace window,
/// denial never touches the cache, transport failure may serve a still-valid
/// cached lease — without a filesystem or a broker.
///
/// `requested_team_id` is the account's config team hint (T1/F3). A lease
/// whose broker-anchored `team_id` differs from the hint is REFUSED — like a
/// denial, it never falls back to the grace cache: the broker answered, and
/// its answer contradicts the requested attribution. A hint-less request is
/// the pre-teams behavior and ignores the response's `team_id` entirely.
///
/// Returns whether the cache was mutated (a fresh lease replaced the entry).
fn decide_lease_outcome(
    config: &BrokerConfig,
    credential_id: &str,
    requested_team_id: Option<&str>,
    attempt: LeaseAttempt,
    cache: &mut HashMap<String, CachedLease>,
    now: u64,
) -> (Result<ResolvedBrokerCredential>, bool) {
    match attempt {
        LeaseAttempt::Lease(lease) => {
            let attribution = match lease_attribution(&lease, requested_team_id) {
                Ok(attribution) => attribution,
                Err(error) => return (Err(error), false),
            };
            let result = validate_broker_credential(&lease.credential);
            if let Err(error) = result {
                return (Err(error), false);
            }
            let mut credential = lease.credential;
            if let Err(error) = clamp_credential_to_lease(&mut credential, lease.expires_at) {
                return (Err(error), false);
            }
            let grace_cap = match checked_grace_deadline(now, config.cache_max_secs) {
                Ok(grace_cap) => grace_cap,
                Err(error) => return (Err(error), false),
            };
            let grace_until = lease.expires_at.min(grace_cap);
            cache.insert(
                credential_id.to_owned(),
                CachedLease {
                    schema: GRACE_CACHE_ENTRY_SCHEMA,
                    credential: credential.clone(),
                    expires_at: lease.expires_at,
                    grace_until,
                    team_id: lease.team_id.clone(),
                    actor: attribution
                        .as_ref()
                        .map(|attribution| attribution.actor.clone()),
                },
            );
            (
                Ok(ResolvedBrokerCredential {
                    credential,
                    attribution,
                }),
                true,
            )
        }
        LeaseAttempt::Denied(status) => (
            Err(authoritative_lease_denial(format!(
                "Website3 denied credential lease ({status})"
            ))),
            false,
        ),
        LeaseAttempt::Failed(error) => (
            cached_or_error(cache, credential_id, requested_team_id, error, now),
            false,
        ),
    }
}

/// Remove entries that cannot satisfy the grace predicate at `now`. Production
/// calls this inside the cache mutation lock. Without it, the new hard entry
/// bound could turn 256 historical credential ids into a permanent refusal
/// even though none retained authority and the broker supplied a healthy new
/// lease. Cleanup alone is not forced to disk: only a successful fresh lease
/// already requiring a write persists it, so an unrelated cleanup write error
/// cannot suppress an otherwise valid grace fallback.
fn prune_expired_grace_cache(cache: &mut GraceCache, now: u64) -> bool {
    let before = cache.len();
    cache.retain(|_, lease| now <= lease.grace_until && now <= lease.expires_at);
    cache.len() != before
}

/// Resolve a short-lived broker lease. A previously fetched lease may be used
/// only until the earlier of its provider expiry and the configured one-hour
/// grace ceiling. Authorization failures never fall back to cache.
///
/// `team_id` (T1/F3) is sent with the lease request and the broker's answer
/// is validated against it (mismatch fails closed); `None` is the pre-teams
/// behavior.
///
/// This is also the RUNTIME renewal path: the proxy's lease lifecycle loop
/// and 401 re-lease arms call it for `website-broker` accounts, so renewal
/// inherits identical fail-closed denial semantics and the same grace ceiling.
fn resolve_credential_unclassified(
    config: &BrokerConfig,
    credential_id: &str,
    team_id: Option<&str>,
) -> Result<ResolvedBrokerCredential> {
    // Sample once before filesystem, network, or cache mutation. Every branch
    // of one resolution therefore uses one coherent authority time.
    let now = checked_now_secs()?;
    let path = cache_path();
    let (attempt, denied) = after_strict_cache_preflight(&path, cache_key, || {
        let authorization = lease_authorization_at(team_id, credential_id, now)?;
        let attempt = fetch_lease_authorized(config, authorization, credential_id, team_id);
        let denied = matches!(&attempt, LeaseAttempt::Denied(_));
        Ok((attempt, denied))
    })?;

    // A due broker-scheduled move needs additional team discovery and a
    // candidate lease round trip. Prepare that proof before the cache
    // transaction: holding the cross-process lock across broker I/O would let
    // one slow denial stall every unrelated cache credential. The prepared
    // entry is merged only after a strict reload under lock below.
    let prepared_reconciliation = if denied {
        team_id.and_then(|old_team_id| {
            load_session_at(now).ok().map(|session| {
                let mut prepared_cache = GraceCache::new();
                let outcome = reconcile_denied_team_lease(
                    config,
                    &session.access_token,
                    credential_id,
                    old_team_id,
                    &mut prepared_cache,
                    now,
                );
                (outcome, prepared_cache.remove(credential_id))
            })
        })
    } else {
        None
    };

    mutate_cache_at(&path, cache_key, |cache| {
        prune_expired_grace_cache(cache, now);
        let (mut result, mut cache_dirty) =
            decide_lease_outcome(config, credential_id, team_id, attempt, cache, now);
        // A due broker-scheduled move first manifests as an authoritative denial
        // from the old team: applyDueAccountMoves runs before the lease lookup.
        // Only then discover the unique current attachment, and accept it only if
        // a second lease response echoes that candidate with a valid admitted
        // actor. Revocation or ordinary denial finds no candidate and stays dead.
        // Machine authorization is deliberately scoped to one configured team;
        // the broker does not yet expose cross-team inventory discovery for a
        // headless identity. Without a human session, the old authority therefore
        // remains denied until the daemon is explicitly reconfigured/re-attached.
        if result.is_err() && denied && team_id.is_some() {
            let reconciliation = prepared_reconciliation.map(
                |((prepared_result, prepared_dirty), prepared_entry)| match (
                    prepared_result,
                    prepared_dirty,
                    prepared_entry,
                ) {
                    (Ok(moved), true, Some(entry)) => {
                        cache.insert(credential_id.to_owned(), entry);
                        (Ok(moved), true)
                    }
                    (Ok(_), true, None) => (
                        Err(anyhow::anyhow!(
                            "Website3 move proof did not produce its cache entry"
                        )),
                        false,
                    ),
                    (Err(error), true, _) => (Err(error), false),
                    (result, false, _) => (result, false),
                },
            );
            let (accepted, candidate_dirty) = accept_only_proven_move(result, reconciliation);
            result = accepted;
            cache_dirty |= candidate_dirty;
        }
        (result, cache_dirty)
    })
}

/// Resolve a credential while preserving the distinction runtime lifecycle
/// owners need between a confirmed broker denial and an inconclusive failure.
pub fn resolve_credential_classified(
    config: &BrokerConfig,
    credential_id: &str,
    team_id: Option<&str>,
) -> std::result::Result<ResolvedBrokerCredential, BrokerLeaseFailure> {
    resolve_credential_unclassified(config, credential_id, team_id)
        .map_err(BrokerLeaseFailure::classify)
}

/// Compatibility wrapper for config-loading and CLI callers that need the
/// original `anyhow::Result` surface. The typed failure remains the top-level
/// error, so runtime callers can still downcast it after adding no context.
pub fn resolve_credential(
    config: &BrokerConfig,
    credential_id: &str,
    team_id: Option<&str>,
) -> Result<ResolvedBrokerCredential> {
    resolve_credential_classified(config, credential_id, team_id).map_err(anyhow::Error::new)
}

/// Load config with `website-broker` credentials resolved.
///
/// `config::load_config` deliberately defers broker resolution so `config`
/// carries no `website` dependency (breaking the former cycle). This wrapper —
/// the direction that is allowed, `website -> config` — injects the real
/// Website3 broker, so every production entry point that previously resolved
/// broker credentials inline gets byte-identical behaviour by calling this
/// instead of `config::load_config`.
pub fn load_config_resolved(path: Option<&std::path::Path>) -> Result<crate::config::Config> {
    crate::config::load_config_with_broker(
        path,
        Some(&|base_url: &str,
               cache_max_secs: Option<u64>,
               credential_id: &str,
               team_id: Option<&str>| {
            let broker = BrokerConfig {
                base_url: base_url.to_owned(),
                cache_max_secs: cache_max_secs
                    .unwrap_or(MAX_GRACE_CACHE_SECS)
                    .min(MAX_GRACE_CACHE_SECS),
            };
            resolve_credential(&broker, credential_id, team_id)
        }),
    )
}

fn cached_or_error(
    cache: &HashMap<String, CachedLease>,
    credential_id: &str,
    requested_team_id: Option<&str>,
    error: String,
    now: u64,
) -> Result<ResolvedBrokerCredential> {
    if let Some(team_id) = requested_team_id {
        validate_canonical_uuid(team_id, "cached lease request team_id")?;
    }
    if let Some(lease) = cache.get(credential_id) {
        if now <= lease.grace_until && now <= lease.expires_at {
            // F3: a team-scoped request may ride only a cache entry anchored
            // to the SAME team. A pre-T1 cache entry (team_id absent) or a
            // different team's lease fails closed and re-fetches — otherwise a
            // config edit during a broker outage could re-label spend.
            if requested_team_id.is_some() && lease.team_id.as_deref() != requested_team_id {
                bail!("{error}; no valid encrypted grace lease is available for this team");
            }
            if let Some(team_id) = lease.team_id.as_deref() {
                validate_canonical_uuid(team_id, "cached lease team_id")?;
            }
            let attribution = match requested_team_id {
                Some(team_id) => {
                    let actor = lease.actor.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "{error}; cached team lease has no broker-admitted actor attribution"
                        )
                    })?;
                    let actor = validate_lease_actor(
                        Some(actor.kind),
                        actor.website_user_id.as_deref(),
                        actor.machine_id.as_deref(),
                        "cached team lease",
                    )
                    .map_err(|actor_error| anyhow::anyhow!("{error}; {actor_error}"))?;
                    Some(BrokerLeaseAttribution {
                        team_id: team_id.to_owned(),
                        actor,
                    })
                }
                None => None,
            };
            validate_broker_credential(&lease.credential)?;
            // Clamp on read as well: cache entries written before the
            // lease-TTL clamp landed may hold an unclamped credential.
            let mut credential = lease.credential.clone();
            clamp_credential_to_lease(&mut credential, lease.expires_at)?;
            return Ok(ResolvedBrokerCredential {
                credential,
                attribution,
            });
        }
    }
    bail!("{error}; no valid encrypted grace lease is available")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::OAuthCredential;

    #[test]
    fn authority_clock_rejects_pre_epoch_and_defaulting_sabotage() {
        let before_epoch = UNIX_EPOCH.checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(wall_secs_at(before_epoch), None);
        assert!(checked_machine_auth_expiry(u64::MAX).is_err());
        assert!(checked_machine_auth_expiry(u64::MAX - MACHINE_AUTH_TTL_SECS).is_err());
        assert_eq!(
            checked_machine_auth_expiry(u64::MAX - MACHINE_AUTH_TTL_SECS - 1).unwrap(),
            u64::MAX - 1
        );
        assert!(checked_grace_deadline(u64::MAX, 0).is_err());
        assert!(checked_grace_deadline(u64::MAX - 1, 1).is_err());
        assert_eq!(
            checked_grace_deadline(u64::MAX - 2, 1).unwrap(),
            u64::MAX - 1
        );

        let mut credential = leased_oauth("unchanged", 123);
        assert!(clamp_credential_to_lease(&mut credential, u64::MAX).is_err());
        assert_eq!(
            credential.as_oauth().unwrap().expires_at,
            123,
            "overflow must not mutate credential authority"
        );

        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            production.contains("fn checked_now_secs() -> Result<u64>")
                && production.contains("wall_secs_at(SystemTime::now()).context(")
                && production.contains("now.checked_add(MACHINE_AUTH_TTL_SECS)")
                && production.contains("now.checked_add(cache_max_secs.min(MAX_GRACE_CACHE_SECS))")
                && production.contains("lease_expires_at\n        .checked_mul(1_000)")
                && production.contains("load_session_at(checked_now_secs()?)")
                && production
                    .contains("save_session_to_path(&session_path(), session, checked_now_secs()?)")
                && production.contains("let now = checked_now_secs()?;")
                && production.contains("lease_authorization_at(team_id, credential_id, now)?")
                && production.contains("load_session_at(now)?.access_token")
                && !production.contains("fn now_secs() -> u64")
                && !production.contains("unwrap_or_default()\n        .as_secs()")
                && !production.contains("now.saturating_add(MACHINE_AUTH_TTL_SECS)")
                && !production.contains("lease_expires_at.saturating_mul(1_000)")
                && !production.contains("now.saturating_add(config.cache_max_secs")
        }

        let source = include_str!("website.rs");
        assert!(contract(source));
        for (needle, sabotage) in [
            ("wall_secs_at(SystemTime::now()).context(", "Some(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()).context("),
            ("lease_authorization_at(team_id, credential_id, now)?", "lease_authorization(team_id, credential_id)?"),
            ("now.checked_add(MACHINE_AUTH_TTL_SECS)", "Some(now.saturating_add(MACHINE_AUTH_TTL_SECS))"),
            ("lease_expires_at\n        .checked_mul(1_000)", "Some(lease_expires_at.saturating_mul(1_000))"),
            ("now.checked_add(cache_max_secs.min(MAX_GRACE_CACHE_SECS))", "Some(now.saturating_add(cache_max_secs.min(MAX_GRACE_CACHE_SECS)))"),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(sabotaged, source, "sabotage premise missing: {needle}");
            assert!(!contract(&sabotaged), "sabotage must turn the detector red: {needle}");
        }
    }

    #[test]
    fn broker_rejects_refresh_tokens() {
        let credential = Credential::Oauth(OAuthCredential {
            access_token: "access".into(),
            refresh_token: "refresh".into(),
            expires_at: u64::MAX,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        });
        assert!(validate_broker_credential(&credential).is_err());
    }

    #[test]
    fn grace_ceiling_is_one_hour() {
        assert_eq!(MAX_GRACE_CACHE_SECS, 3600);
        assert!(
            BrokerConfig {
                base_url: "x".into(),
                cache_max_secs: 7200
            }
            .cache_max_secs
                > MAX_GRACE_CACHE_SECS
        );
    }

    #[test]
    fn website_session_bounded_io_and_identity_validation_have_sabotage() {
        let valid_session = WebsiteSession {
            schema: WEBSITE_SESSION_SCHEMA,
            access_token: "access-token".into(),
            expires_at: 101,
            website_user_id: "website-user-1".into(),
        };
        let valid = serde_json::to_vec(&valid_session).unwrap();
        assert_eq!(
            decode_website_session(&valid, 100)
                .expect("bounded live session")
                .website_user_id,
            "website-user-1"
        );

        assert!(
            decode_website_session(&vec![b' '; MAX_WEBSITE_SESSION_BYTES + 1], 100).is_err(),
            "the sentinel byte must make an oversized local file fail before JSON decoding"
        );
        let oversized_id = serde_json::to_vec(&WebsiteSession {
            schema: WEBSITE_SESSION_SCHEMA,
            access_token: "access-token".into(),
            expires_at: 101,
            website_user_id: "u".repeat(MAX_WEBSITE_USER_ID_BYTES + 1),
        })
        .unwrap();
        assert!(decode_website_session(&oversized_id, 100).is_err());
        let empty_token = serde_json::to_vec(&WebsiteSession {
            schema: WEBSITE_SESSION_SCHEMA,
            access_token: String::new(),
            expires_at: 101,
            website_user_id: "website-user-1".into(),
        })
        .unwrap();
        assert!(decode_website_session(&empty_token, 100).is_err());
        let empty_id = serde_json::to_vec(&WebsiteSession {
            schema: WEBSITE_SESSION_SCHEMA,
            access_token: "access-token".into(),
            expires_at: 101,
            website_user_id: String::new(),
        })
        .unwrap();
        assert!(decode_website_session(&empty_id, 100).is_err());
        let whitespace_id = serde_json::to_vec(&WebsiteSession {
            schema: WEBSITE_SESSION_SCHEMA,
            access_token: "access-token".into(),
            expires_at: 101,
            website_user_id: " \t".into(),
        })
        .unwrap();
        assert!(decode_website_session(&whitespace_id, 100).is_err());
        assert!(
            decode_website_session(&valid, 101).is_err(),
            "expiry remains strict at the exact boundary"
        );

        let max_identity = "u".repeat(MAX_WEBSITE_USER_ID_BYTES);
        assert!(validate_lease_actor(
            Some(LeaseActorKind::Human),
            Some(&max_identity),
            None,
            "fresh broker lease",
        )
        .is_ok());
        for invalid_identity in [" ".to_owned(), "u".repeat(MAX_WEBSITE_USER_ID_BYTES + 1)] {
            assert!(
                validate_lease_actor(
                    Some(LeaseActorKind::Human),
                    Some(&invalid_identity),
                    None,
                    "fresh broker lease",
                )
                .is_err(),
                "fresh broker attribution must share the telemetry identity bound"
            );
        }

        let dir = std::env::temp_dir().join(format!(
            "throttle-website-session-bound-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("website-session.json");

        save_session_to_path(&path, &valid_session, 100)
            .expect("the production save contract accepts a valid session");
        assert_eq!(
            load_session_from_path(&path, 100)
                .expect("the production bounded-read path reloads its own output")
                .website_user_id,
            valid_session.website_user_id
        );

        let empty_token_session = WebsiteSession {
            schema: WEBSITE_SESSION_SCHEMA,
            access_token: String::new(),
            ..valid_session.clone()
        };
        assert!(
            save_session_to_path(&path, &empty_token_session, 100).is_err(),
            "save must share load's session-shape validator"
        );

        // Build valid compact JSON whose final byte is exactly the file-size
        // boundary. ASCII token bytes serialize one-for-one, so the delta is
        // deterministic and does not borrow a test-only input shape.
        let mut boundary_session = valid_session.clone();
        boundary_session.access_token.clear();
        let empty_len = serde_json::to_vec(&boundary_session).unwrap().len();
        boundary_session.access_token = "t".repeat(MAX_WEBSITE_SESSION_BYTES - empty_len);
        let boundary_bytes = serde_json::to_vec(&boundary_session).unwrap();
        assert_eq!(boundary_bytes.len(), MAX_WEBSITE_SESSION_BYTES);
        std::fs::write(&path, &boundary_bytes).unwrap();
        assert_eq!(
            load_session_from_path(&path, 100)
                .expect("an exact-limit file must remain valid")
                .access_token
                .len(),
            boundary_session.access_token.len()
        );

        let mut oversized_bytes = boundary_bytes;
        oversized_bytes.push(b' ');
        std::fs::write(&path, oversized_bytes).unwrap();
        let error = load_session_from_path(&path, 100)
            .expect_err("the sentinel read must reject a file one byte over the limit")
            .to_string();
        assert!(
            error.contains("exceeds the 65536-byte limit"),
            "overflow must be detected by the bounded production read, not JSON shape: {error}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn shared_blocking_client_initializes_off_the_async_runtime() {
        // Mirrors resolve_credential: the blocking client must be constructible
        // and reusable from a plain OS thread, without network access.
        let ok = std::thread::spawn(|| {
            let first = blocking_client();
            let second = blocking_client();
            std::ptr::eq(first, second) && first.get("http://127.0.0.1:0/").build().is_ok()
        })
        .join()
        .expect("blocking client thread panicked");
        assert!(ok, "blocking client must be a shared static and usable");
    }

    #[test]
    fn outbound_api_prefix_is_throttle() {
        // Backend must serve /api/throttle/... — the legacy pre-rename alias was dropped.
        assert_eq!(API_PREFIX, "/api/throttle");
    }

    // ------------------------------------------------------------------
    // write_private: 0600 from creation
    // ------------------------------------------------------------------

    fn leased_oauth(access_token: &str, expires_at: u64) -> Credential {
        Credential::Oauth(OAuthCredential {
            access_token: access_token.into(),
            refresh_token: String::new(),
            expires_at,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })
    }

    #[cfg(unix)]
    #[test]
    fn write_private_creates_files_0600_from_birth() {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(dir) = std::env::var("THROTTLE_TEST_WRITEPRIVATE_UMASK0") {
            // CHILD — the parent execs this same test through a shell with
            // `umask 0`. Without a creation-time mode the tmp file would be
            // born 0666 and NO later chmod exists to hide it: OpenOptions
            // .mode(0o600) is the only thing that makes this 0600.
            let path = std::path::PathBuf::from(dir).join("session.json");
            let _guard = acquire_session_guard(&path).expect("child session lock");
            write_private_locked(&path, b"secret", "test session").expect("child private write");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("throttle-website-private-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = std::env::current_exe().unwrap();
        let status = throttle_base::ordinary_child_command("sh")
            .arg("-c")
            .arg("umask 0 && exec \"$1\" \"$2\" --exact --nocapture")
            .arg("sh")
            .arg(&exe)
            .arg("website::tests::write_private_creates_files_0600_from_birth")
            .env("THROTTLE_TEST_WRITEPRIVATE_UMASK0", &dir)
            .status()
            .expect("spawn umask-0 child");
        assert!(status.success(), "child write_private failed");
        let path = dir.join("session.json");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "secret-bearing file must be 0600 from creation, not via a post-write chmod"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        assert!(
            !dir.join("session.tmp").exists(),
            "tmp file must be renamed away"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn private_write_reclaims_exact_legacy_and_pending_temps_without_scanning() {
        // Released fixed-name and current deterministic residues can contain
        // secrets after a crash. Reclaim exactly those two names under the
        // state lock, while preserving unrelated lookalikes byte-for-byte.
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("throttle-website-stale-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("website-cache.enc");
        let tmp = dir.join("website-cache.tmp");
        let pending = private_temp_path(&path);
        let unrelated = dir.join("website-cache.enc.pending.unrelated");
        std::fs::write(&tmp, b"stale").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&pending, b"pending-secret").unwrap();
        std::fs::write(&unrelated, b"unrelated-lookalike").unwrap();
        let _guard = acquire_grace_cache_guard(&path).expect("grace-cache state lock");
        write_private_locked(&path, b"fresh", "test grace cache").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "stale 0644 tmp must not leak into the new file"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"fresh");
        assert!(!tmp.exists(), "released legacy temp was not reclaimed");
        assert!(
            !pending.exists(),
            "deterministic pending temp survived commit"
        );
        assert_eq!(
            std::fs::read(&unrelated).unwrap(),
            b"unrelated-lookalike",
            "cleanup must not enumerate or infer lookalike names"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    // ------------------------------------------------------------------
    // DEF-368: bounded, serialized Website grace-cache ownership
    // ------------------------------------------------------------------

    fn grace_cache_test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "throttle-website-cache-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn grace_cache_entry(token: &str) -> CachedLease {
        cached(leased_oauth(token, u64::MAX), u64::MAX, u64::MAX)
    }

    fn write_cache_for_test(path: &Path, key: &str, cache: &GraceCache) -> Result<()> {
        let _guard = acquire_grace_cache_guard(path)?;
        write_cache_to_path(path, key, cache)
    }

    #[test]
    fn grace_cache_exact_plaintext_and_ciphertext_boundaries_round_trip() {
        let dir = grace_cache_test_dir("exact-boundary");
        let path = dir.join("website-cache.enc");
        let key = "def-368-exact-boundary";
        let mut cache =
            GraceCache::from([("credential-boundary".to_owned(), grace_cache_entry(""))]);

        // Compact JSON serializes this ASCII token one-for-one. Grow it so the
        // production bounded writer, AES-GCM envelope, and base64 file all land
        // on their inclusive limits rather than a test-only synthetic reader.
        let empty_len = serde_json::to_vec(&cache).unwrap().len();
        let token_len = MAX_GRACE_CACHE_PLAINTEXT_BYTES
            .checked_sub(empty_len)
            .expect("base cache fits the plaintext contract");
        cache
            .get_mut("credential-boundary")
            .and_then(|lease| lease.credential.as_oauth_mut())
            .expect("OAuth cache entry")
            .access_token = "t".repeat(token_len);

        let plaintext = encode_grace_cache(&cache).expect("exact-limit serialization");
        assert_eq!(plaintext.len(), MAX_GRACE_CACHE_PLAINTEXT_BYTES);
        write_cache_for_test(&path, key, &cache).expect("exact-limit cache write");
        assert_eq!(
            std::fs::metadata(&path).unwrap().len() as usize,
            MAX_GRACE_CACHE_CIPHERTEXT_BYTES,
            "the ciphertext formula must stay exact for the shipped AES-GCM envelope"
        );
        let decoded =
            read_cache_from_path(&path, || Ok(key.to_owned())).expect("exact-limit cache read");
        assert_eq!(
            decoded["credential-boundary"]
                .credential
                .access_token()
                .len(),
            token_len
        );

        let predecessor = std::fs::read(&path).unwrap();
        cache
            .get_mut("credential-boundary")
            .and_then(|lease| lease.credential.as_oauth_mut())
            .unwrap()
            .access_token = "t".repeat(token_len + 1);
        assert!(
            write_cache_for_test(&path, key, &cache).is_err(),
            "one newly leased byte beyond the plaintext contract must refuse"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            predecessor,
            "bounded serialization must fail before atomic replacement"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn grace_cache_missing_is_empty_but_existing_bad_state_is_explicit() {
        let dir = grace_cache_test_dir("strict-read");
        let path = dir.join("website-cache.enc");
        let key = "def-368-strict-read";
        let key_called = std::cell::Cell::new(false);
        let missing = read_cache_from_path(&path, || {
            key_called.set(true);
            Ok(key.to_owned())
        })
        .expect("missing cache remains an empty cache");
        assert!(missing.is_empty());
        assert!(
            !key_called.get(),
            "a missing cache must not require or create encryption-key state"
        );

        std::fs::write(&path, vec![b'A'; MAX_GRACE_CACHE_CIPHERTEXT_BYTES + 1]).unwrap();
        let error = read_cache_from_path(&path, || Ok(key.to_owned()))
            .expect_err("the limit+1 sentinel must reject ciphertext overflow");
        assert!(
            format!("{error:#}").contains("ciphertext exceeds"),
            "unexpected overflow error: {error:#}"
        );

        // Base64 rounds three input bytes into four output bytes, so one
        // plaintext byte beyond this particular boundary has the SAME encoded
        // length. This sabotage proves the independent post-decrypt check.
        let oversized_plaintext = vec![b' '; MAX_GRACE_CACHE_PLAINTEXT_BYTES + 1];
        let encoded_oversized = crate::sync::encrypt_bytes(&oversized_plaintext, key).unwrap();
        assert_eq!(encoded_oversized.len(), MAX_GRACE_CACHE_CIPHERTEXT_BYTES);
        std::fs::write(&path, encoded_oversized).unwrap();
        let error = read_cache_from_path(&path, || Ok(key.to_owned()))
            .expect_err("same-size ciphertext must not bypass the plaintext bound");
        assert!(
            format!("{error:#}").contains("plaintext exceeds"),
            "unexpected post-decrypt overflow error: {error:#}"
        );

        for (label, predecessor) in [
            (
                "wrong-key ciphertext",
                crate::sync::encrypt_bytes(b"{}", "different-key")
                    .unwrap()
                    .into_bytes(),
            ),
            (
                "malformed decrypted JSON",
                crate::sync::encrypt_bytes(b"{", key).unwrap().into_bytes(),
            ),
            ("malformed base64", b"not-base64%%%".to_vec()),
        ] {
            std::fs::write(&path, predecessor).unwrap();
            assert!(
                read_cache_from_path(&path, || Ok(key.to_owned())).is_err(),
                "existing {label} must fail explicitly"
            );
        }

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(
            read_cache_from_path(&path, || Ok(key.to_owned())).is_err(),
            "an existing non-regular cache path must not become empty state"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn grace_cache_entry_duplicate_and_owned_bounds_have_sabotage() {
        let lease = grace_cache_entry("small-token");
        let exact_entries: GraceCache = (0..MAX_GRACE_CACHE_ENTRIES)
            .map(|index| (format!("credential-{index}"), lease.clone()))
            .collect();
        let exact_json = serde_json::to_vec(&exact_entries).unwrap();
        assert_eq!(
            decode_grace_cache(&exact_json, GRACE_CACHE_DECODE_LIMITS)
                .expect("the exact entry limit is inclusive")
                .len(),
            MAX_GRACE_CACHE_ENTRIES
        );

        let overflow_entries: GraceCache = (0..=MAX_GRACE_CACHE_ENTRIES)
            .map(|index| (format!("credential-{index}"), lease.clone()))
            .collect();
        let error = decode_grace_cache(
            &serde_json::to_vec(&overflow_entries).unwrap(),
            GRACE_CACHE_DECODE_LIMITS,
        )
        .expect_err("entry 257 must be refused before its value is decoded");
        assert!(
            format!("{error:#}").contains("256-entry limit"),
            "unexpected entry-limit error: {error:#}"
        );

        let lease_json = serde_json::to_string(&lease).unwrap();
        let duplicate = format!(r#"{{"same":{lease_json},"same":{lease_json}}}"#);
        let error = decode_grace_cache(duplicate.as_bytes(), GRACE_CACHE_DECODE_LIMITS)
            .expect_err("duplicate cache owners must be rejected");
        assert!(
            format!("{error:#}").contains("duplicate key"),
            "unexpected duplicate-key error: {error:#}"
        );

        let one_json = format!(r#"{{"one":{lease_json}}}"#);
        let decoded = decode_grace_cache(one_json.as_bytes(), GRACE_CACHE_DECODE_LIMITS)
            .expect("one bounded cache entry");
        let exact_owned = validate_grace_cache_ownership(
            &decoded,
            GraceCacheDecodeLimits {
                owned_bytes: usize::MAX,
                ..GRACE_CACHE_DECODE_LIMITS
            },
        )
        .unwrap();
        validate_grace_cache_ownership(
            &decoded,
            GraceCacheDecodeLimits {
                owned_bytes: exact_owned,
                ..GRACE_CACHE_DECODE_LIMITS
            },
        )
        .expect("the exact decoded-ownership limit is inclusive");
        let owned_error = decode_grace_cache(
            one_json.as_bytes(),
            GraceCacheDecodeLimits {
                owned_bytes: exact_owned - 1,
                ..GRACE_CACHE_DECODE_LIMITS
            },
        )
        .expect_err("one byte beyond decoded ownership must fail");
        assert!(
            format!("{owned_error:#}").contains("decoded ownership limit"),
            "unexpected ownership-limit error: {owned_error:#}"
        );
    }

    #[test]
    fn grace_cache_expired_entries_cannot_strand_a_new_lease_at_the_entry_cap() {
        let mut cache: GraceCache = (0..MAX_GRACE_CACHE_ENTRIES)
            .map(|index| {
                (
                    format!("expired-{index}"),
                    cached(leased_oauth("expired", 99), 99, 99),
                )
            })
            .collect();
        assert!(prune_expired_grace_cache(&mut cache, 100));
        assert!(cache.is_empty());

        let (result, dirty) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "new-credential",
            None,
            LeaseAttempt::Lease(Box::new(LeaseResponse {
                credential: leased_oauth("new-token", 10_000),
                expires_at: 10_000,
                team_id: None,
                actor_kind: None,
                website_user_id: None,
                machine_id: None,
            })),
            &mut cache,
            100,
        );
        assert!(dirty);
        assert_eq!(result.unwrap().access_token(), "new-token");
        assert_eq!(cache.len(), 1);
        encode_grace_cache(&cache).expect("pruned cache remains writable");
    }

    #[test]
    fn grace_cache_strict_refusal_never_fetches_mutates_or_overwrites_predecessor() {
        let dir = grace_cache_test_dir("preserve-predecessor");
        let path = dir.join("website-cache.enc");
        let key = "def-368-preserve-predecessor";
        let predecessors = [
            crate::sync::encrypt_bytes(b"{ definitely-not-json", key)
                .unwrap()
                .into_bytes(),
            vec![b'A'; MAX_GRACE_CACHE_CIPHERTEXT_BYTES + 1],
        ];

        for predecessor in predecessors {
            std::fs::write(&path, &predecessor).unwrap();
            let fetch_ran = std::cell::Cell::new(false);
            let preflight = after_strict_cache_preflight(
                &path,
                || Ok(key.to_owned()),
                || {
                    fetch_ran.set(true);
                    Ok(())
                },
            );
            assert!(
                preflight.is_err(),
                "hostile predecessor must fail preflight"
            );
            assert!(
                !fetch_ran.get(),
                "broker work must not start before strict predecessor validation"
            );
            assert_eq!(std::fs::read(&path).unwrap(), predecessor);

            let mutation_ran = std::cell::Cell::new(false);
            let mutation = mutate_cache_at(
                &path,
                || Ok(key.to_owned()),
                |cache| {
                    mutation_ran.set(true);
                    cache.insert("new".to_owned(), grace_cache_entry("new"));
                    (Ok(()), true)
                },
            );
            assert!(mutation.is_err(), "hostile state must refuse mutation");
            assert!(
                !mutation_ran.get(),
                "mutation closure must not see invented empty state"
            );
            assert_eq!(
                std::fs::read(&path).unwrap(),
                predecessor,
                "strict refusal must preserve the predecessor byte-for-byte"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn grace_cache_mutation_reuses_one_authenticated_key() {
        let dir = grace_cache_test_dir("single-key");
        let path = dir.join("website-cache.enc");
        let key = "def-368-stable-key";
        let initial = GraceCache::from([("first".to_owned(), grace_cache_entry("first"))]);
        write_cache_for_test(&path, key, &initial).unwrap();

        let calls = std::cell::Cell::new(0usize);
        mutate_cache_at(
            &path,
            || {
                let call = calls.get() + 1;
                calls.set(call);
                Ok(if call == 1 {
                    key.to_owned()
                } else {
                    "rotated-between-read-and-write".to_owned()
                })
            },
            |cache| {
                cache.insert("second".to_owned(), grace_cache_entry("second"));
                (Ok(()), true)
            },
        )
        .expect("existing-cache mutation");
        assert_eq!(
            calls.get(),
            1,
            "one transaction must derive exactly one authentication key"
        );
        let decoded = read_cache_from_path(&path, || Ok(key.to_owned()))
            .expect("the original authenticated key still opens the replacement");
        assert!(decoded.contains_key("first") && decoded.contains_key("second"));

        let missing_clean = dir.join("missing-clean.enc");
        let clean_calls = std::cell::Cell::new(0usize);
        mutate_cache_at(
            &missing_clean,
            || {
                clean_calls.set(clean_calls.get() + 1);
                Ok(key.to_owned())
            },
            |_cache| (Ok(()), false),
        )
        .expect("clean missing-cache transaction");
        assert_eq!(clean_calls.get(), 0, "missing+clean needs no key");
        assert!(!missing_clean.exists());

        let missing_dirty = dir.join("missing-dirty.enc");
        let dirty_calls = std::cell::Cell::new(0usize);
        mutate_cache_at(
            &missing_dirty,
            || {
                dirty_calls.set(dirty_calls.get() + 1);
                Ok(key.to_owned())
            },
            |cache| {
                cache.insert("first".to_owned(), grace_cache_entry("first"));
                (Ok(()), true)
            },
        )
        .expect("dirty missing-cache transaction");
        assert_eq!(dirty_calls.get(), 1, "missing+dirty derives one key");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn grace_cache_atomic_private_temp_failure_preserves_predecessor() {
        let dir = grace_cache_test_dir("atomic-write-failure");
        let path = dir.join("website-cache.enc");
        let guard = acquire_grace_cache_guard(&path).expect("cache state lock");
        write_private_locked(&path, b"predecessor", "test grace cache")
            .expect("initial private file");
        let predecessor = std::fs::read(&path).unwrap();
        let blocked_temp = dir.join("blocked-temp");
        std::fs::create_dir(&blocked_temp).unwrap();
        assert!(
            write_private_with_temp(&path, &blocked_temp, b"replacement").is_err(),
            "a temp creation failure must remain explicit"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            predecessor,
            "a failure before rename must not disturb the predecessor"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        drop(guard);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    fn wait_for_grace_cache_marker(path: &Path, timeout: Duration) {
        let deadline = std::time::Instant::now() + timeout;
        while !path.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    fn wait_for_grace_cache_child(
        child: &mut std::process::Child,
        timeout: Duration,
    ) -> std::process::ExitStatus {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait().expect("poll grace-cache helper") {
                return status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("grace-cache helper did not finish before timeout");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    fn wait_for_contended_private_lock(path: &Path, timeout: Duration) {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let deadline = std::time::Instant::now() + timeout;
        loop {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .expect("open private lock contention probe");
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
            } else {
                let error = std::io::Error::last_os_error();
                if matches!(error.raw_os_error(), Some(libc::EAGAIN)) {
                    return;
                }
                panic!("unexpected private lock contention error: {error}");
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for contention on {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    fn make_private_state_fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt as _;

        let path =
            std::ffi::CString::new(path.as_os_str().as_bytes()).expect("FIFO path has no NUL");
        let status = unsafe { libc::mkfifo(path.as_ptr(), 0o600) };
        assert_eq!(
            status,
            0,
            "create FIFO: {}",
            std::io::Error::last_os_error()
        );
    }

    const TEST_MACHINE_ID_A: &str = "5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a";
    const TEST_MACHINE_ID_B: &str = "6b2e5c40-1e6d-4e1c-af30-4d9c708e0f1b";

    fn test_machine_identity(machine_id: &str) -> MachineIdentity {
        MachineIdentity {
            schema: MACHINE_IDENTITY_SCHEMA,
            machine_id: machine_id.to_owned(),
            team_id: TEAM_ID.to_owned(),
            private_key: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7_u8; 32]),
        }
    }

    fn write_machine_identity_for_test(path: &Path, identity: &MachineIdentity) -> Result<()> {
        let _guard = acquire_machine_identity_guard(path)?;
        write_private_locked(
            path,
            &serde_json::to_vec_pretty(identity)?,
            "test machine identity",
        )
    }

    fn write_machine_candidate_for_test(path: &Path, identity: &MachineIdentity) {
        std::fs::write(path, serde_json::to_vec_pretty(identity).unwrap())
            .expect("write machine identity candidate");
    }

    #[cfg(unix)]
    fn spawn_private_state_helper(
        action: &str,
        path: &Path,
        auxiliary_path: Option<&Path>,
        started: &Path,
        entered: &Path,
    ) -> std::process::Child {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .arg("--exact")
            .arg("website::tests::private_state_subprocess_helper")
            .arg("--nocapture")
            .env("THROTTLE_PRIVATE_STATE_HELPER_ACTION", action)
            .env("THROTTLE_PRIVATE_STATE_HELPER_PATH", path)
            .env("THROTTLE_PRIVATE_STATE_HELPER_STARTED", started)
            .env("THROTTLE_PRIVATE_STATE_HELPER_ENTERED", entered)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit());
        if let Some(auxiliary_path) = auxiliary_path {
            command.env("THROTTLE_PRIVATE_STATE_HELPER_AUX", auxiliary_path);
        }
        if matches!(action, "crash-session" | "crash-machine") {
            command.env("THROTTLE_DEF381_EXIT_AFTER_PRIVATE_TEMP_SYNC", path);
        }
        command.spawn().expect("spawn private-state helper")
    }

    #[cfg(unix)]
    fn spawn_machine_registration_helper(
        action: &str,
        path: &Path,
        started: &Path,
        entered: &Path,
        broker_url: &str,
    ) -> std::process::Child {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .arg("--exact")
            .arg("website::tests::private_state_subprocess_helper")
            .arg("--nocapture")
            .arg("--test-threads=1")
            .env("THROTTLE_PRIVATE_STATE_HELPER_ACTION", action)
            .env("THROTTLE_PRIVATE_STATE_HELPER_PATH", path)
            .env("THROTTLE_PRIVATE_STATE_HELPER_STARTED", started)
            .env("THROTTLE_PRIVATE_STATE_HELPER_ENTERED", entered)
            .env("THROTTLE_PRIVATE_STATE_HELPER_BROKER_URL", broker_url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit());
        if action == "register-machine-crash" {
            command.env("THROTTLE_DEF381_EXIT_AFTER_PRIVATE_TEMP_SYNC", path);
        }
        if action == "probe-register-machine-lock" {
            command.env("THROTTLE_DEF379_NONBLOCKING_MACHINE_LOCK_PATH", path);
        }
        command.spawn().expect("spawn machine-registration helper")
    }

    /// Subprocess entry point for FIFO no-hang, lock serialization, and the
    /// durable-temp/pre-rename crash prefix. A normal test run is inert.
    #[cfg(unix)]
    #[test]
    fn private_state_subprocess_helper() {
        let Ok(action) = std::env::var("THROTTLE_PRIVATE_STATE_HELPER_ACTION") else {
            return;
        };
        let path = PathBuf::from(
            std::env::var_os("THROTTLE_PRIVATE_STATE_HELPER_PATH").expect("helper path"),
        );
        let started = PathBuf::from(
            std::env::var_os("THROTTLE_PRIVATE_STATE_HELPER_STARTED")
                .expect("helper started marker"),
        );
        let entered = PathBuf::from(
            std::env::var_os("THROTTLE_PRIVATE_STATE_HELPER_ENTERED")
                .expect("helper entered marker"),
        );
        std::fs::write(&started, b"started").expect("write private helper started marker");
        std::fs::write(&entered, b"entered").expect("write private helper entered marker");

        match action.as_str() {
            "load-session" => {
                load_session_from_path(&path, 100).expect("helper session load");
            }
            "load-machine" => {
                load_machine_identity_from_path(&path, TEAM_ID).expect("helper machine load");
            }
            "save-session" | "crash-session" => {
                save_session_to_path(
                    &path,
                    &WebsiteSession {
                        schema: WEBSITE_SESSION_SCHEMA,
                        access_token: "crash-prefix-session".into(),
                        expires_at: 1_000,
                        website_user_id: "website-user-crash".into(),
                    },
                    100,
                )
                .expect("helper session write");
            }
            "crash-machine" => {
                write_machine_identity_for_test(&path, &test_machine_identity(TEST_MACHINE_ID_B))
                    .expect("helper machine write");
            }
            "register-machine" | "register-machine-crash" | "probe-register-machine-lock" => {
                let base_url = std::env::var("THROTTLE_PRIVATE_STATE_HELPER_BROKER_URL")
                    .expect("helper broker URL");
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("helper Tokio runtime")
                    .block_on(register_machine_identity_as_at_path(
                        &broker_at(base_url),
                        "session-token",
                        TEAM_ID,
                        "subprocess-worker",
                        &path,
                    ));
                if action == "probe-register-machine-lock" {
                    let error =
                        result.expect_err("nonblocking machine lock probe unexpectedly registered");
                    assert!(
                        format!("{error:#}")
                            .contains("test-only nonblocking machine identity lock is contended"),
                        "unexpected nonblocking machine lock result: {error:#}"
                    );
                } else {
                    result.expect("helper machine registration");
                }
            }
            "logout" => {
                let cache = PathBuf::from(
                    std::env::var_os("THROTTLE_PRIVATE_STATE_HELPER_AUX")
                        .expect("helper cache path"),
                );
                logout_paths(&path, &cache).expect("helper logout");
            }
            other => panic!("unknown private-state helper action {other}"),
        }
    }

    /// Subprocess entry point for the real-kernel-lock detector. A normal unit
    /// run has no helper environment and returns without touching state.
    #[cfg(unix)]
    #[test]
    fn grace_cache_mutation_subprocess_helper() {
        let Ok(path) = std::env::var("THROTTLE_DEF368_HELPER_PATH") else {
            return;
        };
        let key = std::env::var("THROTTLE_DEF368_HELPER_KEY").expect("helper key");
        let entry = std::env::var("THROTTLE_DEF368_HELPER_ENTRY").expect("helper entry");
        let started = PathBuf::from(
            std::env::var("THROTTLE_DEF368_HELPER_STARTED").expect("helper started marker"),
        );
        let entered = PathBuf::from(
            std::env::var("THROTTLE_DEF368_HELPER_ENTERED").expect("helper entered marker"),
        );
        std::fs::write(&started, b"started").expect("write helper started marker");
        mutate_cache_at(
            Path::new(&path),
            || Ok(key.clone()),
            |cache| {
                std::fs::write(&entered, b"entered").expect("write helper entered marker");
                cache.insert(entry.clone(), grace_cache_entry(&entry));
                (Ok(()), true)
            },
        )
        .expect("helper grace-cache mutation");
    }

    #[cfg(unix)]
    #[test]
    fn grace_cache_cross_process_updates_reload_after_lock_and_preserve_distinct_entries() {
        let dir = grace_cache_test_dir("cross-process");
        let path = dir.join("website-cache.enc");
        let started = dir.join("child-started");
        let entered = dir.join("child-entered-mutation");
        let key = "def-368-cross-process";

        // Hold the real kernel lock while the child begins. A correct child
        // cannot read or enter its mutation until the first update commits.
        let guard = acquire_grace_cache_guard(&path).expect("parent cache lock");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("website::tests::grace_cache_mutation_subprocess_helper")
            .arg("--nocapture")
            .env("THROTTLE_DEF368_HELPER_PATH", &path)
            .env("THROTTLE_DEF368_HELPER_KEY", key)
            .env("THROTTLE_DEF368_HELPER_ENTRY", "second")
            .env("THROTTLE_DEF368_HELPER_STARTED", &started)
            .env("THROTTLE_DEF368_HELPER_ENTERED", &entered)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawn grace-cache helper");
        wait_for_grace_cache_marker(&started, Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(250));
        let entered_while_locked = entered.exists();

        let first = GraceCache::from([("first".to_owned(), grace_cache_entry("first"))]);
        write_cache_to_path(&path, key, &first).expect("commit first cache update under lock");
        drop(guard);

        let status = wait_for_grace_cache_child(&mut child, Duration::from_secs(5));
        let cache = read_cache_from_path(&path, || Ok(key.to_owned()))
            .expect("reload serialized cache updates");
        let leftover_temps: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
            .map(|entry| entry.path())
            .collect();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(status.success(), "second cache mutation must succeed");
        assert!(
            !entered_while_locked,
            "the child entered mutation while the parent owned flock"
        );
        assert_eq!(cache["first"].credential.access_token(), "first");
        assert_eq!(cache["second"].credential.access_token(), "second");
        assert!(
            leftover_temps.is_empty(),
            "successful deterministic-temp replacements must leave no temp inode: {leftover_temps:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn session_and_machine_reads_refuse_symlinks_and_fifos_without_hanging() {
        use std::os::unix::fs::symlink;

        let dir = grace_cache_test_dir("private-read-inodes");
        let session_path = dir.join("website-session.json");
        let session_target = dir.join("session-target.json");
        let session_bytes = serde_json::to_vec(&WebsiteSession {
            schema: WEBSITE_SESSION_SCHEMA,
            access_token: "target-session".into(),
            expires_at: 1_000,
            website_user_id: "website-user-target".into(),
        })
        .unwrap();
        std::fs::write(&session_target, &session_bytes).unwrap();
        symlink(&session_target, &session_path).unwrap();
        assert!(
            load_session_from_path(&session_path, 100).is_err(),
            "session symlink must fail closed"
        );
        assert!(
            save_session_to_path(
                &session_path,
                &WebsiteSession {
                    schema: WEBSITE_SESSION_SCHEMA,
                    access_token: "replacement-session".into(),
                    expires_at: 1_000,
                    website_user_id: "website-user-replacement".into(),
                },
                100,
            )
            .is_err(),
            "session writer must refuse rather than replace an odd predecessor"
        );
        assert_eq!(
            std::fs::read(&session_target).unwrap(),
            session_bytes,
            "session no-follow refusal modified the target"
        );

        let machine_path = dir.join("machine.json");
        let machine_target = dir.join("machine-target.json");
        let machine_bytes = serde_json::to_vec(&test_machine_identity(TEST_MACHINE_ID_A)).unwrap();
        std::fs::write(&machine_target, &machine_bytes).unwrap();
        symlink(&machine_target, &machine_path).unwrap();
        assert!(
            load_machine_identity_from_path(&machine_path, TEAM_ID).is_err(),
            "machine-key symlink must fail closed"
        );
        assert!(
            write_machine_identity_for_test(
                &machine_path,
                &test_machine_identity(TEST_MACHINE_ID_B),
            )
            .is_err(),
            "machine writer must refuse rather than replace an odd predecessor"
        );
        assert_eq!(
            std::fs::read(&machine_target).unwrap(),
            machine_bytes,
            "machine-key no-follow refusal modified the target"
        );

        std::fs::remove_file(&session_path).unwrap();
        make_private_state_fifo(&session_path);
        let session_started = dir.join("session-fifo-started");
        let session_entered = dir.join("session-fifo-entered");
        let mut session_child = spawn_private_state_helper(
            "load-session",
            &session_path,
            None,
            &session_started,
            &session_entered,
        );
        let session_status = wait_for_grace_cache_child(&mut session_child, Duration::from_secs(5));
        assert!(
            !session_status.success(),
            "session FIFO must refuse promptly"
        );
        let session_save_started = dir.join("session-fifo-save-started");
        let session_save_entered = dir.join("session-fifo-save-entered");
        let mut session_save_child = spawn_private_state_helper(
            "save-session",
            &session_path,
            None,
            &session_save_started,
            &session_save_entered,
        );
        let session_save_status =
            wait_for_grace_cache_child(&mut session_save_child, Duration::from_secs(5));
        assert!(
            !session_save_status.success(),
            "session writer must refuse a FIFO promptly"
        );
        use std::os::unix::fs::FileTypeExt as _;
        assert!(
            std::fs::symlink_metadata(&session_path)
                .unwrap()
                .file_type()
                .is_fifo(),
            "session writer replaced the hostile FIFO predecessor"
        );

        std::fs::remove_file(&machine_path).unwrap();
        make_private_state_fifo(&machine_path);
        let machine_started = dir.join("machine-fifo-started");
        let machine_entered = dir.join("machine-fifo-entered");
        let mut machine_child = spawn_private_state_helper(
            "load-machine",
            &machine_path,
            None,
            &machine_started,
            &machine_entered,
        );
        let machine_status = wait_for_grace_cache_child(&mut machine_child, Duration::from_secs(5));
        assert!(
            !machine_status.success(),
            "machine FIFO must refuse promptly"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_identity_file_bound_is_inclusive_and_enforced_by_the_real_loader() {
        let dir = grace_cache_test_dir("machine-file-boundary");
        let path = dir.join("machine.json");
        let identity = test_machine_identity(TEST_MACHINE_ID_A);
        let mut value = serde_json::to_value(&identity).unwrap();
        value["padding"] = serde_json::Value::String(String::new());
        let empty = serde_json::to_vec(&value).unwrap();
        value["padding"] = serde_json::Value::String(
            "p".repeat(
                MAX_MACHINE_IDENTITY_BYTES
                    .checked_sub(empty.len())
                    .expect("machine identity base fits its bound"),
            ),
        );
        let exact = serde_json::to_vec(&value).unwrap();
        assert_eq!(exact.len(), MAX_MACHINE_IDENTITY_BYTES);
        std::fs::write(&path, &exact).unwrap();
        assert_eq!(
            load_machine_identity_from_path(&path, TEAM_ID)
                .expect("exact-boundary machine identity")
                .expect("present identity")
                .machine_id,
            TEST_MACHINE_ID_A
        );

        let mut oversized = exact;
        oversized.push(b' ');
        std::fs::write(&path, oversized).unwrap();
        let error = load_machine_identity_from_path(&path, TEAM_ID)
            .expect_err("limit+1 machine identity must refuse")
            .to_string();
        assert!(
            error.contains("exceeds the 16384-byte limit"),
            "unexpected machine bound error: {error}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn grace_cache_lock_fifo_refuses_before_mutation_without_hanging() {
        let dir = grace_cache_test_dir("lock-fifo");
        let path = dir.join("website-cache.enc");
        make_private_state_fifo(&private_lock_path(&path));
        let started = dir.join("lock-fifo-started");
        let entered = dir.join("lock-fifo-entered");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("website::tests::grace_cache_mutation_subprocess_helper")
            .arg("--nocapture")
            .env("THROTTLE_DEF368_HELPER_PATH", &path)
            .env("THROTTLE_DEF368_HELPER_KEY", "def-376-lock-fifo")
            .env("THROTTLE_DEF368_HELPER_ENTRY", "must-not-enter")
            .env("THROTTLE_DEF368_HELPER_STARTED", &started)
            .env("THROTTLE_DEF368_HELPER_ENTERED", &entered)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawn grace lock FIFO helper");
        let status = wait_for_grace_cache_child(&mut child, Duration::from_secs(5));
        assert!(!status.success(), "grace-cache lock FIFO must refuse");
        assert!(
            !entered.exists(),
            "grace-cache mutation ran after accepting an odd lock inode"
        );
        assert!(!path.exists(), "refused lock published grace-cache state");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn logout_waits_for_grace_mutation_then_durably_deletes_both_states() {
        let dir = grace_cache_test_dir("logout-serialized-delete");
        let session = dir.join("website-session.json");
        let cache = dir.join("website-cache.enc");
        save_session_to_path(
            &session,
            &WebsiteSession {
                schema: WEBSITE_SESSION_SCHEMA,
                access_token: "logout-session".into(),
                expires_at: 1_000,
                website_user_id: "website-user-logout".into(),
            },
            100,
        )
        .unwrap();
        write_cache_for_test(
            &cache,
            "logout-cache-key",
            &GraceCache::from([("lease".into(), grace_cache_entry("logout-cache"))]),
        )
        .unwrap();
        for residue in [
            legacy_private_temp_path(&session),
            private_temp_path(&session),
            legacy_private_temp_path(&cache),
            private_temp_path(&cache),
        ] {
            std::fs::write(residue, b"crash residue").unwrap();
        }
        let unrelated = dir.join("website-cache.enc.pending.unrelated");
        std::fs::write(&unrelated, b"unrelated").unwrap();

        let grace_guard = acquire_grace_cache_guard(&cache).expect("hold grace mutation lock");
        let started = dir.join("logout-started");
        let entered = dir.join("logout-entered");
        let mut child =
            spawn_private_state_helper("logout", &session, Some(&cache), &started, &entered);
        wait_for_grace_cache_marker(&entered, Duration::from_secs(5));
        // The child acquires session before grace. Contention on the session
        // lock proves it reached the stable wait behind our grace lock; this
        // does not rely on sampling a transient process state.
        wait_for_contended_private_lock(&private_lock_path(&session), Duration::from_secs(5));
        assert!(
            session.exists() && cache.exists(),
            "logout deleted state while the grace mutation authority was held"
        );
        drop(grace_guard);

        let status = wait_for_grace_cache_child(&mut child, Duration::from_secs(5));
        assert!(status.success(), "serialized logout failed");
        assert!(!session.exists() && !cache.exists());
        assert!(!legacy_private_temp_path(&session).exists());
        assert!(!private_temp_path(&session).exists());
        assert!(!legacy_private_temp_path(&cache).exists());
        assert!(!private_temp_path(&cache).exists());
        assert_eq!(std::fs::read(&unrelated).unwrap(), b"unrelated");
        logout_paths(&session, &cache).expect("missing logout is idempotent");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_key_delete_is_strict_durable_and_idempotent() {
        let dir = grace_cache_test_dir("machine-delete");
        let path = dir.join("machine.json");
        write_machine_identity_for_test(&path, &test_machine_identity(TEST_MACHINE_ID_A)).unwrap();
        assert!(
            !remove_machine_identity_if_matches(&path, TEAM_ID, TEST_MACHINE_ID_B).unwrap(),
            "a different machine id must preserve the local key"
        );
        assert!(path.exists());
        assert!(remove_machine_identity_if_matches(&path, TEAM_ID, TEST_MACHINE_ID_A).unwrap());
        assert!(!path.exists());
        assert!(
            !remove_machine_identity_if_matches(&path, TEAM_ID, TEST_MACHINE_ID_A).unwrap(),
            "missing local key deletion must be idempotent"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_revoke_deletes_matching_pending_and_preserves_different_final() {
        let dir = grace_cache_test_dir("machine-revoke-pending-only");
        let path = dir.join("machine.json");
        let pending = private_temp_path(&path);
        write_machine_identity_for_test(&path, &test_machine_identity(TEST_MACHINE_ID_B)).unwrap();
        write_machine_candidate_for_test(&pending, &test_machine_identity(TEST_MACHINE_ID_A));

        assert!(remove_machine_identity_if_matches(&path, TEAM_ID, TEST_MACHINE_ID_A).unwrap());
        assert!(
            !pending.exists(),
            "matching pending receipt survived revoke"
        );
        assert_eq!(
            load_machine_identity_from_path(&path, TEAM_ID)
                .unwrap()
                .unwrap()
                .machine_id,
            TEST_MACHINE_ID_B,
            "revoke of the pending identity removed the different final key"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_revoke_deletes_matching_final_and_preserves_recoverable_pending() {
        let dir = grace_cache_test_dir("machine-revoke-final-only");
        let path = dir.join("machine.json");
        let pending = private_temp_path(&path);
        write_machine_identity_for_test(&path, &test_machine_identity(TEST_MACHINE_ID_B)).unwrap();
        write_machine_candidate_for_test(&pending, &test_machine_identity(TEST_MACHINE_ID_A));

        assert!(remove_machine_identity_if_matches(&path, TEAM_ID, TEST_MACHINE_ID_B).unwrap());
        assert!(!path.exists(), "matching final identity survived revoke");
        assert!(pending.exists(), "different pending receipt was erased");
        let recovered = recover_machine_registration_receipt(&path, TEAM_ID)
            .unwrap()
            .expect("preserved pending identity must remain recoverable");
        assert_eq!(recovered.machine_id, TEST_MACHINE_ID_A);
        assert!(path.exists());
        assert!(!pending.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_revoke_deletes_matching_final_and_both_receipt_names() {
        let dir = grace_cache_test_dir("machine-revoke-all-candidates");
        let path = dir.join("machine.json");
        let legacy = legacy_private_temp_path(&path);
        let pending = private_temp_path(&path);
        let identity = test_machine_identity(TEST_MACHINE_ID_A);
        write_machine_identity_for_test(&path, &identity).unwrap();
        write_machine_candidate_for_test(&legacy, &identity);
        write_machine_candidate_for_test(&pending, &identity);

        assert!(remove_machine_identity_if_matches(&path, TEAM_ID, TEST_MACHINE_ID_A).unwrap());
        assert!(!path.exists());
        assert!(!legacy.exists());
        assert!(!pending.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_revoke_preflights_malformed_or_odd_receipt_before_any_delete() {
        let dir = grace_cache_test_dir("machine-revoke-strict-preflight");
        let path = dir.join("machine.json");
        let pending = private_temp_path(&path);
        write_machine_identity_for_test(&path, &test_machine_identity(TEST_MACHINE_ID_A)).unwrap();

        std::fs::write(&pending, b"not a machine identity").unwrap();
        let error = remove_machine_identity_if_matches(&path, TEAM_ID, TEST_MACHINE_ID_A)
            .expect_err("malformed pending receipt must fail closed");
        assert!(format!("{error:#}").contains("invalid machine identity"));
        assert!(
            path.exists(),
            "preflight failure partially deleted final key"
        );
        assert_eq!(std::fs::read(&pending).unwrap(), b"not a machine identity");

        std::fs::remove_file(&pending).unwrap();
        std::fs::create_dir(&pending).unwrap();
        let error = remove_machine_identity_if_matches(&path, TEAM_ID, TEST_MACHINE_ID_A)
            .expect_err("odd pending receipt must fail closed");
        assert!(format!("{error:#}").contains("is not a regular file"));
        assert!(path.exists(), "odd-receipt preflight deleted final key");
        assert!(pending.is_dir(), "odd receipt was not preserved");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_recovery_syncs_existing_destination_before_receipt_unlink() {
        let dir = grace_cache_test_dir("machine-recovery-pre-unlink-sync");
        let path = dir.join("machine.json");
        let pending = private_temp_path(&path);
        write_machine_candidate_for_test(&pending, &test_machine_identity(TEST_MACHINE_ID_A));
        std::fs::hard_link(&pending, &path).unwrap();
        let sync_calls = std::cell::Cell::new(0usize);

        let error =
            recover_machine_registration_receipt_with_sync(&path, TEAM_ID, |_path, _context| {
                sync_calls.set(sync_calls.get() + 1);
                bail!("injected recovery pre-unlink sync failure")
            })
            .expect_err("failed destination sync must precede receipt unlink");
        assert!(error
            .to_string()
            .contains("injected recovery pre-unlink sync failure"));
        assert_eq!(sync_calls.get(), 1);
        assert!(path.exists(), "recovery lost the destination link");
        assert!(
            pending.exists(),
            "recovery unlinked receipt before destination sync"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn durable_private_delete_syncs_only_after_unlink_and_propagates_sync_failure() {
        let dir = grace_cache_test_dir("durable-delete-sync");
        let path = dir.join("private-state");
        std::fs::write(&path, b"state").unwrap();
        let sync_calls = std::cell::Cell::new(0usize);
        let error = remove_private_file_durable_with(&path, "test state", |_path, _context| {
            sync_calls.set(sync_calls.get() + 1);
            bail!("injected parent-sync failure")
        })
        .expect_err("a post-unlink sync failure must remain explicit");
        assert_eq!(sync_calls.get(), 1, "successful unlink skipped parent sync");
        assert!(
            !path.exists(),
            "sync must occur only after successful unlink"
        );
        assert!(error.to_string().contains("injected parent-sync failure"));

        let missing_sync_calls = std::cell::Cell::new(0usize);
        assert!(
            !remove_private_file_durable_with(&path, "missing state", |_path, _context| {
                missing_sync_calls.set(missing_sync_calls.get() + 1);
                Ok(())
            })
            .expect("missing delete is idempotent")
        );
        assert_eq!(
            missing_sync_calls.get(),
            0,
            "missing idempotence must not claim a directory mutation"
        );

        std::fs::create_dir(&path).unwrap();
        let unlink_error_sync_calls = std::cell::Cell::new(0usize);
        let error =
            remove_private_file_durable_with(&path, "directory sabotage", |_path, _context| {
                unlink_error_sync_calls.set(unlink_error_sync_calls.get() + 1);
                Ok(())
            })
            .expect_err("unlink failure must be preserved");
        assert_eq!(
            unlink_error_sync_calls.get(),
            0,
            "parent sync must not obscure a failed unlink"
        );
        assert!(
            format!("{error:#}").contains("remove directory sabotage"),
            "unexpected unlink error: {error:#}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn machine_revoke_success_routes_through_strict_durable_local_delete() {
        let dir = grace_cache_test_dir("machine-revoke-route");
        let path = dir.join("machine.json");
        write_machine_identity_for_test(&path, &test_machine_identity(TEST_MACHINE_ID_A)).unwrap();
        let stub = stub_broker(200, r#"{"ok":true}"#);
        assert!(revoke_machine_identity_as_at_path(
            &broker_at(stub.base_url.clone()),
            "session-token",
            TEAM_ID,
            TEST_MACHINE_ID_A,
            &path,
        )
        .await
        .expect("broker-confirmed machine revoke"));
        assert!(
            !path.exists(),
            "broker success did not delete the matching key"
        );
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].starts_with(&format!("DELETE {API_PREFIX}/teams/machines ")),
            "unexpected revoke request: {}",
            requests[0].lines().next().unwrap_or("")
        );
        drop(requests);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn machine_revoke_broker_failure_preserves_final_and_receipt() {
        let dir = grace_cache_test_dir("machine-revoke-broker-failure");
        let path = dir.join("machine.json");
        let pending = private_temp_path(&path);
        let identity = test_machine_identity(TEST_MACHINE_ID_A);
        write_machine_identity_for_test(&path, &identity).unwrap();
        write_machine_candidate_for_test(&pending, &identity);
        let stub = stub_broker(500, r#"{"error":"refused"}"#);

        revoke_machine_identity_as_at_path(
            &broker_at(stub.base_url.clone()),
            "session-token",
            TEAM_ID,
            TEST_MACHINE_ID_A,
            &path,
        )
        .await
        .expect_err("broker failure must prevent local machine-key deletion");
        assert!(path.exists(), "broker failure deleted final key");
        assert!(pending.exists(), "broker failure deleted recovery receipt");
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with(&format!("DELETE {API_PREFIX}/teams/machines ")));
        drop(requests);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn concurrent_first_machine_registration_creates_exactly_one_remote_identity() {
        let dir = grace_cache_test_dir("machine-register-serialized");
        let path = dir.join("machine.json");
        let stub = stub_broker(201, &format!(r#"{{"machineId":"{TEST_MACHINE_ID_A}"}}"#));
        let broker = broker_at(stub.base_url.clone());

        let first = register_machine_identity_as_at_path(
            &broker,
            "session-token",
            TEAM_ID,
            "first-worker",
            &path,
        );
        let second = register_machine_identity_as_at_path(
            &broker,
            "session-token",
            TEAM_ID,
            "second-worker",
            &path,
        );
        let (first, second) = tokio::join!(first, second);
        let successes = [&first, &second]
            .into_iter()
            .filter(|result| result.is_ok())
            .count();
        assert_eq!(successes, 1, "exactly one first registration must win");
        let loser = if first.is_err() { first } else { second };
        assert!(
            format!("{:#}", loser.expect_err("one caller must lose"))
                .contains("machine identity already exists"),
            "the serialized loser must fail before a second broker call"
        );
        assert_eq!(
            load_machine_identity_from_path(&path, TEAM_ID)
                .unwrap()
                .unwrap()
                .machine_id,
            TEST_MACHINE_ID_A
        );
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "concurrent callers emitted two POSTs");
        assert!(requests[0].starts_with(&format!("POST {API_PREFIX}/teams/machines ")));
        drop(requests);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_registration_first_parent_sync_failure_recovers_without_second_post() {
        let dir = grace_cache_test_dir("machine-register-first-sync-failure");
        let path = dir.join("machine.json");
        let pending = private_temp_path(&path);
        let stub = stub_broker(201, &format!(r#"{{"machineId":"{TEST_MACHINE_ID_A}"}}"#));
        let sync_calls = std::cell::Cell::new(0usize);
        let error = register_machine_identity_as_at_path_blocking_with_sync(
            &broker_at(stub.base_url.clone()),
            "session-token",
            TEAM_ID,
            "sync-failure-worker",
            &path,
            || Ok(()),
            |path, context| {
                let call = sync_calls.get();
                sync_calls.set(call + 1);
                if call == 1 {
                    bail!("injected first publication parent-sync failure");
                }
                sync_private_parent(path, context)
            },
        )
        .expect_err("first publication parent sync must remain explicit");
        assert!(
            format!("{error:#}").contains("remains registered because"),
            "unexpected publication-sync failure: {error:#}"
        );
        assert_eq!(
            sync_calls.get(),
            2,
            "receipt publication and first destination sync were not distinct barriers"
        );
        assert!(
            path.exists(),
            "hard-link destination disappeared before retry"
        );
        assert!(
            pending.exists(),
            "first-sync failure discarded recovery receipt"
        );
        assert_eq!(stub.requests.lock().unwrap().len(), 1);

        let recovered = register_machine_identity_as_at_path_blocking(
            &broker_at(stub.base_url.clone()),
            "session-token",
            TEAM_ID,
            "retry-worker",
            &path,
        )
        .expect("retry must recover the accepted identity");
        assert_eq!(recovered.machine_id, TEST_MACHINE_ID_A);
        assert!(!pending.exists());
        assert_eq!(
            stub.requests.lock().unwrap().len(),
            1,
            "retry emitted a POST"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn machine_registration_crash_after_synced_receipt_recovers_with_one_post() {
        let dir = grace_cache_test_dir("machine-register-crash-recovery");
        let path = dir.join("machine.json");
        let pending = private_temp_path(&path);
        let stub = stub_broker(201, &format!(r#"{{"machineId":"{TEST_MACHINE_ID_A}"}}"#));
        let started = dir.join("register-crash-started");
        let entered = dir.join("register-crash-entered");
        let mut child = spawn_machine_registration_helper(
            "register-machine-crash",
            &path,
            &started,
            &entered,
            &stub.base_url,
        );
        let status = wait_for_grace_cache_child(&mut child, Duration::from_secs(5));
        assert_eq!(status.code(), Some(87));
        assert!(!path.exists(), "crash hook ran after final publication");
        assert!(pending.exists(), "crash did not retain the synced receipt");
        assert_eq!(stub.requests.lock().unwrap().len(), 1);

        let recovered = register_machine_identity_as_at_path_blocking(
            &broker_at(stub.base_url.clone()),
            "session-token",
            TEAM_ID,
            "crash-retry-worker",
            &path,
        )
        .expect("successor must recover the crash receipt");
        assert_eq!(recovered.machine_id, TEST_MACHINE_ID_A);
        assert!(path.exists());
        assert!(!pending.exists());
        assert_eq!(
            stub.requests.lock().unwrap().len(),
            1,
            "crash recovery emitted a replacement POST"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn machine_registration_cross_process_lock_precedes_broker_io() {
        let dir = grace_cache_test_dir("machine-register-cross-process");
        let path = dir.join("machine.json");
        let stub = stub_broker(201, &format!(r#"{{"machineId":"{TEST_MACHINE_ID_A}"}}"#));
        let guard = acquire_machine_identity_guard(&path).expect("hold machine mutation lock");
        let probe_started = dir.join("register-probe-started");
        let probe_entered = dir.join("register-probe-entered");
        let mut probe = spawn_machine_registration_helper(
            "probe-register-machine-lock",
            &path,
            &probe_started,
            &probe_entered,
            &stub.base_url,
        );
        let status = wait_for_grace_cache_child(&mut probe, Duration::from_secs(5));
        assert!(
            status.success(),
            "same-acquire nonblocking contention probe failed"
        );
        assert!(
            stub.requests.lock().unwrap().is_empty(),
            "broker side effect began before the cross-process lock was acquired"
        );

        drop(guard);
        let register_started = dir.join("register-success-started");
        let register_entered = dir.join("register-success-entered");
        let mut child = spawn_machine_registration_helper(
            "register-machine",
            &path,
            &register_started,
            &register_entered,
            &stub.base_url,
        );
        let status = wait_for_grace_cache_child(&mut child, Duration::from_secs(5));
        assert!(status.success(), "serialized child registration failed");
        assert_eq!(stub.requests.lock().unwrap().len(), 1);
        assert_eq!(
            load_machine_identity_from_path(&path, TEAM_ID)
                .unwrap()
                .unwrap()
                .machine_id,
            TEST_MACHINE_ID_A
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_registration_hard_link_race_preserves_winner_and_compensates_remote() {
        let dir = grace_cache_test_dir("machine-register-compensation");
        let path = dir.join("machine.json");
        let predecessor = serde_json::to_vec_pretty(&test_machine_identity(TEST_MACHINE_ID_B))
            .expect("serialize planted winner");
        let stub = stub_broker(201, &format!(r#"{{"machineId":"{TEST_MACHINE_ID_A}"}}"#));
        let planted_path = path.clone();
        let error = register_machine_identity_as_at_path_blocking_with(
            &broker_at(stub.base_url.clone()),
            "session-token",
            TEAM_ID,
            "racing-worker",
            &path,
            move || {
                // This hook runs after the second strict preflight and after
                // the pending inode is synced, immediately before `hard_link`.
                // A clobbering rename would make this detector fail.
                std::fs::write(&planted_path, &predecessor).context("plant local winner")
            },
        )
        .expect_err("non-replacement publication race must be explicit");
        assert!(
            format!("{error:#}").contains("compensating revoke removed remote machine"),
            "unexpected compensation result: {error:#}"
        );
        assert_eq!(
            load_machine_identity_from_path(&path, TEAM_ID)
                .unwrap()
                .unwrap()
                .machine_id,
            TEST_MACHINE_ID_B,
            "create-if-absent publication replaced the local winner"
        );
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with(&format!("POST {API_PREFIX}/teams/machines ")));
        assert!(requests[1].starts_with(&format!("DELETE {API_PREFIX}/teams/machines ")));
        assert!(requests[1].contains(TEST_MACHINE_ID_A));
        drop(requests);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_registration_uncertain_receipt_cleanup_never_revokes_remote() {
        let dir = grace_cache_test_dir("machine-register-uncertain-cleanup");
        let path = dir.join("machine.json");
        let predecessor = serde_json::to_vec_pretty(&test_machine_identity(TEST_MACHINE_ID_B))
            .expect("serialize planted winner");
        let stub = stub_broker(201, &format!(r#"{{"machineId":"{TEST_MACHINE_ID_A}"}}"#));
        let planted_path = path.clone();
        let sync_calls = std::cell::Cell::new(0usize);
        let error = register_machine_identity_as_at_path_blocking_with_sync(
            &broker_at(stub.base_url.clone()),
            "session-token",
            TEAM_ID,
            "uncertain-cleanup-worker",
            &path,
            move || std::fs::write(&planted_path, &predecessor).context("plant local winner"),
            |path, context| {
                let call = sync_calls.get();
                sync_calls.set(call + 1);
                if call == 1 {
                    bail!("injected receipt-cleanup parent-sync failure");
                }
                sync_private_parent(path, context)
            },
        )
        .expect_err("uncertain receipt cleanup must remain explicit");
        assert!(
            format!("{error:#}").contains("remains registered because"),
            "uncertain cleanup incorrectly compensated the remote: {error:#}"
        );
        assert_eq!(
            load_machine_identity_from_path(&path, TEAM_ID)
                .unwrap()
                .unwrap()
                .machine_id,
            TEST_MACHINE_ID_B
        );
        assert_eq!(sync_calls.get(), 2);
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "uncertain cleanup emitted a DELETE");
        assert!(requests[0].starts_with(&format!("POST {API_PREFIX}/teams/machines ")));
        drop(requests);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ------------------------------------------------------------------
    // R-021 (DEF-382): schema pins on the three durable website formats
    // ------------------------------------------------------------------

    fn assert_future_schema_refusal(error: &anyhow::Error, format: &str) {
        let refusal = error
            .downcast_ref::<crate::config::FutureSchemaRefusal>()
            .unwrap_or_else(|| panic!("refusal must be typed, got: {error:#}"));
        assert_eq!(refusal.format, format);
        assert_eq!(refusal.found, 99);
        assert_eq!(refusal.supported, 1);
    }

    /// Re-serialize JSON bytes with the named top-level (or, for the grace
    /// cache, per-entry) `schema` field removed: the rollback shape an old
    /// binary would still have written.
    fn strip_schema_field(bytes: &[u8], per_entry: bool) -> Vec<u8> {
        let mut value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        if per_entry {
            for entry in value.as_object_mut().unwrap().values_mut() {
                entry.as_object_mut().unwrap().remove("schema");
            }
        } else {
            value.as_object_mut().unwrap().remove("schema");
        }
        serde_json::to_vec(&value).unwrap()
    }

    #[test]
    fn website_session_refuses_an_unknown_future_schema() {
        let bytes =
            include_bytes!("../tests/fixtures/schema-pins/website-session-future-schema.json");
        let error = decode_website_session(bytes, 100).expect_err(
            "a session stamped with a future schema must refuse instead of guessing its shape",
        );
        assert_future_schema_refusal(&error, "Website3 session");
    }

    #[test]
    fn website_session_reads_schema_absent_predecessors_and_stamps_saves() {
        // Physical schema-absent predecessor bytes (synthetic values), read
        // through the real decoder: absent means version 1, values preserved.
        let predecessor =
            include_bytes!("../tests/fixtures/schema-pins/website-session-schema-absent.json");
        let session = decode_website_session(predecessor, 100).expect("predecessor session");
        assert_eq!(session.schema, 1);
        assert_eq!(session.access_token, "synthetic-fixture-session-token");

        // The save path stamps the current pin regardless of the stamp the
        // session was read or received with.
        let dir = grace_cache_test_dir("session-schema-stamp");
        let path = dir.join("website-session.json");
        let mut unstamped = session.clone();
        unstamped.schema = 0;
        save_session_to_path(&path, &unstamped, 100).expect("save session");
        let written = std::fs::read(&path).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(
            value["schema"],
            serde_json::json!(WEBSITE_SESSION_SCHEMA),
            "save must stamp the current session schema"
        );

        // Rollback tolerance: the stamped bytes minus the additive field are
        // exactly what an old binary reads and writes, and they still parse.
        let stripped = strip_schema_field(&written, false);
        let reread = decode_website_session(&stripped, 100).expect("rollback session shape");
        assert_eq!(reread.schema, 1);
        assert_eq!(reread.access_token, session.access_token);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_identity_refuses_an_unknown_future_schema() {
        let dir = grace_cache_test_dir("machine-identity-future-schema");
        let path = dir.join("machine.json");
        std::fs::write(
            &path,
            include_str!("../tests/fixtures/schema-pins/machine-identity-future-schema.json"),
        )
        .unwrap();
        let error = load_machine_identity_from_path(&path, TEAM_ID).expect_err(
            "a machine identity stamped with a future schema must refuse instead of guessing",
        );
        assert_future_schema_refusal(&error, "machine identity");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn machine_identity_reads_schema_absent_predecessors_and_stamps_registration() {
        let dir = grace_cache_test_dir("machine-identity-schema-pin");
        let path = dir.join("machine.json");
        std::fs::write(
            &path,
            include_str!("../tests/fixtures/schema-pins/machine-identity-schema-absent.json"),
        )
        .unwrap();
        let identity = load_machine_identity_from_path(&path, TEAM_ID)
            .expect("predecessor identity")
            .expect("identity present");
        assert_eq!(identity.schema, 1);
        assert_eq!(identity.machine_id, TEST_MACHINE_ID_A);

        // Registration is the one production writer; it stamps the pin.
        let registered_path = dir.join("registered.json");
        let stub = stub_broker(201, &format!(r#"{{"machineId":"{TEST_MACHINE_ID_B}"}}"#));
        register_machine_identity_as_at_path_blocking(
            &broker_at(stub.base_url.clone()),
            "session-token",
            TEAM_ID,
            "schema-pin-worker",
            &registered_path,
        )
        .expect("stub registration");
        let written = std::fs::read(&registered_path).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(
            value["schema"],
            serde_json::json!(MACHINE_IDENTITY_SCHEMA),
            "registration must stamp the current machine-identity schema"
        );

        // Rollback tolerance: the stamped bytes minus the field still load.
        std::fs::write(&registered_path, strip_schema_field(&written, false)).unwrap();
        let reread = load_machine_identity_from_path(&registered_path, TEAM_ID)
            .expect("rollback identity shape")
            .expect("identity present");
        assert_eq!(reread.schema, 1);
        assert_eq!(reread.machine_id, TEST_MACHINE_ID_B);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn grace_cache_entry_refuses_an_unknown_future_schema() {
        let plaintext = include_bytes!(
            "../tests/fixtures/schema-pins/grace-cache-plaintext-future-schema.json"
        );
        let error = decode_grace_cache(plaintext, GRACE_CACHE_DECODE_LIMITS).expect_err(
            "a grace-cache entry stamped with a future schema must refuse instead of guessing",
        );
        assert_future_schema_refusal(&error, "Website3 grace-cache entry");
    }

    #[test]
    fn grace_cache_reads_schema_absent_predecessor_plaintext_and_stamps_writes() {
        // Physical predecessor: the schema-absent plaintext encrypted with the
        // real cache cipher and read through the real path-based reader.
        let dir = grace_cache_test_dir("grace-cache-schema-pin");
        let path = dir.join("website-cache.enc");
        let key = "grace-cache-schema-pin-key";
        let predecessor = include_bytes!(
            "../tests/fixtures/schema-pins/grace-cache-plaintext-schema-absent.json"
        );
        std::fs::write(
            &path,
            crate::sync::encrypt_bytes(predecessor, key).expect("encrypt predecessor"),
        )
        .unwrap();
        let cache = read_cache_from_path(&path, || Ok(key.to_owned())).expect("predecessor cache");
        let entry = cache
            .get("synthetic-credential-id")
            .expect("fixture entry present");
        assert_eq!(entry.schema, 1);

        // A dirty mutation re-publishes the cache; the writer stamps every
        // entry with the current pin.
        mutate_cache_at(
            &path,
            || Ok(key.to_owned()),
            |_cache| (Ok::<(), anyhow::Error>(()), true),
        )
        .expect("dirty cache republication");
        let ciphertext = std::fs::read_to_string(&path).unwrap();
        let plaintext = crate::sync::decrypt_bytes(&ciphertext, key).expect("decrypt cache");
        let value: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(
            value["synthetic-credential-id"]["schema"],
            serde_json::json!(GRACE_CACHE_ENTRY_SCHEMA),
            "cache writes must stamp every entry with the current schema"
        );

        // Rollback tolerance: the stamped plaintext minus the per-entry field
        // is exactly the shape an old binary reads and writes.
        let stripped = strip_schema_field(&plaintext, true);
        let reread =
            decode_grace_cache(&stripped, GRACE_CACHE_DECODE_LIMITS).expect("rollback cache shape");
        assert_eq!(reread.get("synthetic-credential-id").unwrap().schema, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ------------------------------------------------------------------
    // R-020 (DEF-379, client legs): registration idempotency key and the
    // durable revoke intent
    // ------------------------------------------------------------------

    #[test]
    fn registration_post_carries_a_stable_idempotency_key() {
        let dir = grace_cache_test_dir("machine-register-idempotency-key");
        let path = dir.join("machine.json");
        let stub = stub_broker(201, &format!(r#"{{"machineId":"{TEST_MACHINE_ID_A}"}}"#));
        register_machine_identity_as_at_path_blocking(
            &broker_at(stub.base_url.clone()),
            "session-token",
            TEAM_ID,
            "idempotency-worker",
            &path,
        )
        .expect("stub registration");
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let sent_key = requests[0]
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("idempotency-key: ")
                    .map(|_| line.split_once(": ").unwrap().1.trim().to_owned())
            })
            .expect("registration POST must carry a stable Idempotency-Key header");
        // The key is derived from the exact request identity: recompute it
        // from the (team_id, verifying key) the POST itself carried.
        let body_start = requests[0].find("\r\n\r\n").expect("request body") + 4;
        let body: serde_json::Value = serde_json::from_str(&requests[0][body_start..]).unwrap();
        let public_x = body["public_key_jwk"]["x"].as_str().expect("posted JWK x");
        assert_eq!(
            sent_key,
            machine_registration_idempotency_key(TEAM_ID, public_x),
            "the Idempotency-Key must be the (team_id, verifying key) derivation"
        );
        assert_ne!(
            machine_registration_idempotency_key(TEAM_ID, public_x),
            machine_registration_idempotency_key(TEST_MACHINE_ID_A, public_x),
            "a different team identity must derive a different key"
        );
        drop(requests);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn revoke_intent_is_durable_before_the_broker_delete_and_survives_refusal() {
        let dir = grace_cache_test_dir("machine-revoke-intent-ordering");
        let path = dir.join("machine.json");
        write_machine_identity_for_test(&path, &test_machine_identity(TEST_MACHINE_ID_A)).unwrap();

        // A refused DELETE proves the write-before-network ordering: the
        // durable intent already exists even though the broker said no.
        let refusing = stub_broker(500, r#"{"error":"refused"}"#);
        revoke_machine_identity_at_path_blocking(
            &broker_at(refusing.base_url.clone()),
            "session-token",
            TEAM_ID,
            TEST_MACHINE_ID_A,
            &path,
        )
        .expect_err("refused broker revoke must surface");
        assert_eq!(refusing.requests.lock().unwrap().len(), 1);
        assert!(path.exists(), "refused revoke must preserve the local key");
        let intent = load_machine_revoke_intent_locked(&path, TEAM_ID)
            .expect("intent readable")
            .expect("the revoke intent must be durable before the broker DELETE");
        assert_eq!(intent.machine_id, TEST_MACHINE_ID_A);
        assert_eq!(intent.schema, MACHINE_REVOKE_INTENT_SCHEMA);

        // A retry resumes the recorded intent (one tolerant DELETE, no second
        // intent write) and consumes it only after durable local cleanup.
        let accepting = stub_broker(200, r#"{"ok":true}"#);
        let removed = revoke_machine_identity_at_path_blocking(
            &broker_at(accepting.base_url.clone()),
            "session-token",
            TEAM_ID,
            TEST_MACHINE_ID_A,
            &path,
        )
        .expect("resumed revoke");
        assert!(removed, "resume must remove the matching local key");
        assert_eq!(accepting.requests.lock().unwrap().len(), 1);
        assert!(!path.exists(), "resume must complete local cleanup");
        assert!(
            load_machine_revoke_intent_locked(&path, TEAM_ID)
                .expect("intent readable")
                .is_none(),
            "the executed intent must be consumed after local cleanup"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn broker_confirmed_revoke_crash_before_local_cleanup_leaves_a_durable_revoke_intent() {
        let dir = grace_cache_test_dir("machine-revoke-crash-intent");
        let path = dir.join("machine.json");
        let identity = test_machine_identity(TEST_MACHINE_ID_A);
        write_machine_identity_for_test(&path, &identity).unwrap();
        // A surviving registration receipt must also read as revoke-in-progress.
        write_machine_candidate_for_test(&private_temp_path(&path), &identity);

        let stub = stub_broker(200, r#"{"ok":true}"#);
        revoke_machine_identity_at_path_blocking_with(
            &broker_at(stub.base_url.clone()),
            "session-token",
            TEAM_ID,
            TEST_MACHINE_ID_A,
            &path,
            || bail!("injected death between broker confirmation and local cleanup"),
        )
        .expect_err("injected post-broker death must surface");
        assert_eq!(stub.requests.lock().unwrap().len(), 1);
        assert!(path.exists(), "crash prefix retains the local key");
        assert!(
            private_temp_path(&path).exists(),
            "crash prefix retains the registration receipt"
        );
        assert!(
            load_machine_revoke_intent_locked(&path, TEAM_ID)
                .expect("intent readable")
                .is_some(),
            "broker-confirmed revoke death before cleanup must leave the durable intent"
        );

        // Recovery: registration treats receipt+intent as revoke-in-progress,
        // resumes the DELETE, and never recovers the revoked receipt as live.
        let recovery = stub_broker_sequence(vec![
            (200, r#"{"ok":true}"#),
            (
                201,
                r#"{"machineId":"6b2e5c40-1e6d-4e1c-af30-4d9c708e0f1b"}"#,
            ),
        ]);
        let registered = register_machine_identity_as_at_path_blocking(
            &broker_at(recovery.base_url.clone()),
            "session-token",
            TEAM_ID,
            "post-revoke-worker",
            &path,
        )
        .expect("registration must resume the revoke then register fresh");
        assert_eq!(
            registered.machine_id, TEST_MACHINE_ID_B,
            "a receipt under a durable revoke intent must never be recovered as live"
        );
        let requests = recovery.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(
            requests[0].starts_with(&format!("DELETE {API_PREFIX}/teams/machines ")),
            "recovery must resume the broker DELETE first"
        );
        assert!(requests[1].starts_with(&format!("POST {API_PREFIX}/teams/machines ")));
        drop(requests);
        assert!(
            load_machine_revoke_intent_locked(&path, TEAM_ID)
                .expect("intent readable")
                .is_none(),
            "the resumed intent must be consumed"
        );
        assert_eq!(
            load_machine_identity_from_path(&path, TEAM_ID)
                .unwrap()
                .unwrap()
                .machine_id,
            TEST_MACHINE_ID_B
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn session_and_machine_crash_prefixes_reclaim_only_exact_temp_names() {
        let dir = grace_cache_test_dir("private-temp-crash-prefix");

        let session = dir.join("website-session.json");
        let predecessor_session = WebsiteSession {
            schema: WEBSITE_SESSION_SCHEMA,
            access_token: "session-predecessor".into(),
            expires_at: 1_000,
            website_user_id: "website-user-predecessor".into(),
        };
        save_session_to_path(&session, &predecessor_session, 100).unwrap();
        let session_bytes = std::fs::read(&session).unwrap();
        let session_unrelated = dir.join("website-session.json.pending.unrelated");
        std::fs::write(legacy_private_temp_path(&session), b"legacy-session").unwrap();
        std::fs::write(private_temp_path(&session), b"pending-session").unwrap();
        std::fs::write(&session_unrelated, b"unrelated-session").unwrap();
        let session_started = dir.join("session-crash-started");
        let session_entered = dir.join("session-crash-entered");
        let mut session_child = spawn_private_state_helper(
            "crash-session",
            &session,
            None,
            &session_started,
            &session_entered,
        );
        let session_status = wait_for_grace_cache_child(&mut session_child, Duration::from_secs(5));
        assert_eq!(session_status.code(), Some(87));
        assert_eq!(std::fs::read(&session).unwrap(), session_bytes);
        assert!(!legacy_private_temp_path(&session).exists());
        assert!(private_temp_path(&session).exists());
        assert_eq!(
            std::fs::read(&session_unrelated).unwrap(),
            b"unrelated-session"
        );
        save_session_to_path(
            &session,
            &WebsiteSession {
                schema: WEBSITE_SESSION_SCHEMA,
                access_token: "session-successor".into(),
                expires_at: 1_000,
                website_user_id: "website-user-successor".into(),
            },
            100,
        )
        .unwrap();
        assert!(!private_temp_path(&session).exists());
        assert_eq!(
            load_session_from_path(&session, 100).unwrap().access_token,
            "session-successor"
        );
        assert!(session_unrelated.exists());

        let machine = dir.join("machine.json");
        write_machine_identity_for_test(&machine, &test_machine_identity(TEST_MACHINE_ID_A))
            .unwrap();
        let machine_bytes = std::fs::read(&machine).unwrap();
        let machine_unrelated = dir.join("machine.json.pending.unrelated");
        std::fs::write(legacy_private_temp_path(&machine), b"legacy-machine").unwrap();
        std::fs::write(private_temp_path(&machine), b"pending-machine").unwrap();
        std::fs::write(&machine_unrelated, b"unrelated-machine").unwrap();
        let machine_started = dir.join("machine-crash-started");
        let machine_entered = dir.join("machine-crash-entered");
        let mut machine_child = spawn_private_state_helper(
            "crash-machine",
            &machine,
            None,
            &machine_started,
            &machine_entered,
        );
        let machine_status = wait_for_grace_cache_child(&mut machine_child, Duration::from_secs(5));
        assert_eq!(machine_status.code(), Some(87));
        assert_eq!(std::fs::read(&machine).unwrap(), machine_bytes);
        assert!(!legacy_private_temp_path(&machine).exists());
        assert!(private_temp_path(&machine).exists());
        assert_eq!(
            std::fs::read(&machine_unrelated).unwrap(),
            b"unrelated-machine"
        );
        write_machine_identity_for_test(&machine, &test_machine_identity(TEST_MACHINE_ID_B))
            .unwrap();
        assert!(!private_temp_path(&machine).exists());
        assert_eq!(
            load_machine_identity_from_path(&machine, TEAM_ID)
                .unwrap()
                .unwrap()
                .machine_id,
            TEST_MACHINE_ID_B
        );
        assert!(machine_unrelated.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    // ------------------------------------------------------------------
    // fetch_lease: the wire path against a stub broker
    // ------------------------------------------------------------------

    struct StubBroker {
        base_url: String,
        requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    /// A minimal loopback broker: serves up to 8 lease responses with the
    /// given status/body and records each request head for assertions.
    fn stub_broker(status: u16, body: &str) -> StubBroker {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stub broker");
        let addr = listener.local_addr().unwrap();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requests.clone();
        let body = body.to_owned();
        std::thread::spawn(move || {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    use std::io::BufRead as _;
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let trimmed = line.trim_end();
                    let lower = trimmed.to_ascii_lowercase();
                    if let Some(value) = lower.strip_prefix("content-length:") {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                    head.push_str(&line);
                    if trimmed.is_empty() {
                        break;
                    }
                }
                use std::io::Read as _;
                let mut request_body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut request_body);
                seen.lock()
                    .unwrap()
                    .push(format!("{head}{}", String::from_utf8_lossy(&request_body)));
                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    _ => "Error",
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                use std::io::Write as _;
                if stream.write_all(response.as_bytes()).is_err() {
                    break;
                }
            }
        });
        StubBroker {
            base_url: format!("http://{addr}"),
            requests,
        }
    }

    fn chunked_stub_broker(status: u16, body_bytes: usize) -> StubBroker {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind chunked stub broker");
        let addr = listener.local_addr().unwrap();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&requests);
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("chunked broker request");
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut head = String::new();
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                use std::io::BufRead as _;
                if reader.read_line(&mut line).unwrap_or_default() == 0 {
                    break;
                }
                let trimmed = line.trim_end();
                let lower = trimmed.to_ascii_lowercase();
                if let Some(value) = lower.strip_prefix("content-length:") {
                    content_length = value.trim().parse().unwrap_or_default();
                }
                head.push_str(&line);
                if trimmed.is_empty() {
                    break;
                }
            }
            use std::io::Read as _;
            let mut request_body = vec![0_u8; content_length];
            let _ = reader.read_exact(&mut request_body);
            seen.lock()
                .unwrap()
                .push(format!("{head}{}", String::from_utf8_lossy(&request_body)));

            let reason = if status == 200 { "OK" } else { "Error" };
            use std::io::Write as _;
            if write!(
                stream,
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
            )
            .is_err()
            {
                return;
            }
            let chunk = vec![b'x'; 8 * 1024];
            let mut remaining = body_bytes;
            while remaining > 0 {
                let count = remaining.min(chunk.len());
                if write!(stream, "{count:X}\r\n").is_err()
                    || stream.write_all(&chunk[..count]).is_err()
                    || stream.write_all(b"\r\n").is_err()
                {
                    return;
                }
                remaining -= count;
            }
            let _ = stream.write_all(b"0\r\n\r\n");
        });
        StubBroker {
            base_url: format!("http://{addr}"),
            requests,
        }
    }

    /// Scripted loopback broker for multi-route contracts (team discovery →
    /// inventories → lease). Each production request consumes one response.
    fn stub_broker_sequence(responses: Vec<(u16, &'static str)>) -> StubBroker {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stub broker");
        let addr = listener.local_addr().unwrap();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().expect("scripted broker request");
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    use std::io::BufRead as _;
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let trimmed = line.trim_end();
                    if let Some(value) =
                        trimmed.to_ascii_lowercase().strip_prefix("content-length:")
                    {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                    head.push_str(&line);
                    if trimmed.is_empty() {
                        break;
                    }
                }
                use std::io::Read as _;
                let mut request_body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut request_body);
                seen.lock()
                    .unwrap()
                    .push(format!("{head}{}", String::from_utf8_lossy(&request_body)));
                let reason = if status == 200 { "OK" } else { "Error" };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                use std::io::Write as _;
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        StubBroker {
            base_url: format!("http://{addr}"),
            requests,
        }
    }

    fn broker_at(base_url: String) -> BrokerConfig {
        BrokerConfig {
            base_url,
            cache_max_secs: MAX_GRACE_CACHE_SECS,
        }
    }

    #[tokio::test]
    async fn broker_response_cap_rejects_declared_and_streamed_async_bodies() {
        let oversized = "x".repeat(MAX_BROKER_RESPONSE_BYTES + 1);
        for status in [200, 500] {
            let stub = stub_broker(status, &oversized);
            let error = begin_device_login(&broker_at(stub.base_url))
                .await
                .expect_err("declared oversized broker response must fail closed")
                .to_string();
            assert!(
                error.contains("exceeds the 1048576-byte limit"),
                "unexpected declared-length refusal: {error}"
            );
        }

        let stub = chunked_stub_broker(200, MAX_BROKER_RESPONSE_BYTES + 1);
        let error = begin_device_login(&broker_at(stub.base_url))
            .await
            .expect_err("chunked oversized broker response must fail closed")
            .to_string();
        assert!(
            error.contains("exceeds the 1048576-byte limit"),
            "unexpected streamed-body refusal: {error}"
        );

        let remote_session = serde_json::to_string(&WebsiteSession {
            schema: WEBSITE_SESSION_SCHEMA,
            access_token: "t".repeat(MAX_WEBSITE_SESSION_BYTES),
            expires_at: u64::MAX,
            website_user_id: "website-user-1".into(),
        })
        .unwrap();
        assert!(remote_session.len() > MAX_WEBSITE_SESSION_BYTES);
        let stub = stub_broker(200, &remote_session);
        let error = poll_device_login(&broker_at(stub.base_url), "device-code")
            .await
            .expect_err("remote session must meet the local persistence bound before return")
            .to_string();
        assert!(
            error.contains("exceeds the 65536-byte local-file limit"),
            "device-token response bypassed the shared session decoder: {error}"
        );
    }

    #[test]
    fn broker_response_cap_rejects_blocking_success_and_error_bodies() {
        let oversized = "x".repeat(MAX_BROKER_RESPONSE_BYTES + 1);
        for status in [200, 500] {
            let stub = stub_broker(status, &oversized);
            let attempt = fetch_lease(&broker_at(stub.base_url), "session-token", "cred-1", None);
            let LeaseAttempt::Failed(error) = attempt else {
                panic!("oversized blocking response acquired authority: {attempt:?}");
            };
            assert!(
                error.contains("exceeds the 1048576-byte limit"),
                "unexpected blocking refusal: {error}"
            );
        }

        let stub = stub_broker(401, &oversized);
        assert!(
            matches!(
                fetch_lease(
                    &broker_at(stub.base_url),
                    "session-token",
                    "cred-1",
                    None,
                ),
                LeaseAttempt::Denied(401)
            ),
            "an authoritative denial must not become grace-eligible because its ignored body is oversized"
        );

        let mut exact = BrokerBodyAccumulator::new(None, "boundary").unwrap();
        exact
            .extend(&vec![b'x'; MAX_BROKER_RESPONSE_BYTES], "boundary")
            .expect("the exact response limit is inclusive");
        assert!(exact.extend(b"x", "boundary").is_err());
    }

    #[test]
    fn fetch_lease_success_posts_credential_id_with_bearer() {
        let stub = stub_broker(
            200,
            r#"{"credential":{"type":"oauth","access_token":"leased-token","refresh_token":"","expires_at":9999999999999,"email":null,"id_token":null,"chatgpt_account_id":null,"chatgpt_account_is_fedramp":false},"expires_at":9999999999}"#,
        );
        let attempt = fetch_lease(
            &broker_at(stub.base_url.clone()),
            "session-token",
            "cred-1",
            None,
        );
        let LeaseAttempt::Lease(lease) = attempt else {
            panic!("expected a lease, got {attempt:?}");
        };
        assert_eq!(lease.credential.access_token(), "leased-token");
        assert_eq!(lease.expires_at, 9999999999);
        assert_eq!(
            lease.team_id, None,
            "a hint-less lease response carries no team (pre-teams shape)"
        );
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].starts_with(&format!("POST {API_PREFIX}/credentials/lease ")),
            "unexpected request line: {}",
            requests[0].lines().next().unwrap_or("")
        );
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer session-token"),
            "lease request must carry the session bearer token"
        );
        assert!(
            !requests[0].contains("team_id"),
            "a hint-less lease request must not mention team_id: {}",
            requests[0]
        );
    }

    #[test]
    fn machine_lease_signs_the_exact_team_and_credential_scope() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let identity = MachineIdentity {
            schema: MACHINE_IDENTITY_SCHEMA,
            machine_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            team_id: TEAM_ID.into(),
            private_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(signing_key.to_bytes()),
        };
        let authorization =
            machine_authorization(&identity, "cred-9", 1_000).expect("machine authorization signs");
        let stub = stub_broker(
            200,
            r#"{"credential":{"type":"oauth","access_token":"leased-token","refresh_token":"","expires_at":9999999999999,"email":null,"id_token":null,"chatgpt_account_id":null,"chatgpt_account_is_fedramp":false},"expires_at":9999999999,"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","actor_kind":"machine","machine_id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"}"#,
        );
        let attempt = fetch_lease_authorized(
            &broker_at(stub.base_url.clone()),
            LeaseAuthorization::Machine(authorization.clone()),
            "cred-9",
            Some(TEAM_ID),
        );
        assert!(matches!(attempt, LeaseAttempt::Lease(_)));

        let token = authorization
            .strip_prefix("Machine ")
            .expect("machine scheme");
        let parts = token.split('.').collect::<Vec<_>>();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], identity.machine_id);
        let payload: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(payload["machine_id"], identity.machine_id);
        assert_eq!(payload["team_id"], TEAM_ID);
        assert_eq!(payload["credential_id"], "cred-9");
        assert_eq!(payload["exp"], 1_000 + MACHINE_AUTH_TTL_SECS);
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[2])
            .unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
        signing_key
            .verifying_key()
            .verify_strict(parts[1].as_bytes(), &signature)
            .expect("signature verifies over the payload bytes");

        let requests = stub.requests.lock().unwrap();
        let lower = requests[0].to_ascii_lowercase();
        assert!(lower.contains(&format!("authorization: {}", authorization).to_ascii_lowercase()));
        assert!(!lower.contains("authorization: bearer"));
        assert!(requests[0].contains(&format!("\"team_id\":\"{TEAM_ID}\"")));
        assert!(requests[0].contains("\"credential_id\":\"cred-9\""));
    }

    #[tokio::test]
    async fn machine_entitlements_use_the_domain_separated_resource_scope() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let identity = MachineIdentity {
            schema: MACHINE_IDENTITY_SCHEMA,
            machine_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            team_id: TEAM_ID.into(),
            private_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(signing_key.to_bytes()),
        };
        let authorization = machine_entitlement_authorization(&identity, 2_000)
            .expect("machine entitlement authorization signs");
        let stub = stub_broker(
            200,
            r#"{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","budgets":[]}"#,
        );
        let entitlements = team_entitlements_authorized(
            &broker_at(stub.base_url.clone()),
            LeaseAuthorization::Machine(authorization.clone()),
            TEAM_ID,
        )
        .await
        .expect("machine entitlement fetch parses");
        assert_eq!(entitlements.team_id, TEAM_ID);

        let token = authorization.strip_prefix("Machine ").unwrap();
        let parts = token.split('.').collect::<Vec<_>>();
        assert_eq!(parts.len(), 3);
        let payload: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            payload,
            serde_json::json!({
                "machine_id": identity.machine_id,
                "team_id": TEAM_ID,
                "resource": "team_entitlements",
                "exp": 2_000 + MACHINE_AUTH_TTL_SECS,
            })
        );
        assert!(payload.get("credential_id").is_none());
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[2])
            .unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
        signing_key
            .verifying_key()
            .verify_strict(parts[1].as_bytes(), &signature)
            .expect("signature verifies over exact payload bytes");

        let requests = stub.requests.lock().unwrap();
        assert!(requests[0].contains(&format!("team_id={TEAM_ID}")));
        assert!(requests[0]
            .to_ascii_lowercase()
            .contains(&format!("authorization: {authorization}").to_ascii_lowercase()));
    }

    #[test]
    fn fetch_lease_sends_team_hint_and_accepts_matching_anchor() {
        let stub = stub_broker(
            200,
            r#"{"credential":{"type":"oauth","access_token":"leased-token","refresh_token":"","expires_at":9999999999999,"email":null,"id_token":null,"chatgpt_account_id":null,"chatgpt_account_is_fedramp":false},"expires_at":9999999999,"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","actor_kind":"human","website_user_id":"website-user-1"}"#,
        );
        let attempt = fetch_lease(
            &broker_at(stub.base_url.clone()),
            "session-token",
            "cred-1",
            Some(TEAM_ID),
        );
        let LeaseAttempt::Lease(lease) = attempt else {
            panic!("expected a lease, got {attempt:?}");
        };
        assert_eq!(lease.team_id.as_deref(), Some(TEAM_ID));
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].contains(&format!("\"team_id\":\"{TEAM_ID}\"")),
            "the lease request must carry the team hint: {}",
            requests[0]
        );
        // And the matching answer passes the decision table, caching the
        // validated team anchor with the lease.
        let mut cache = HashMap::new();
        let (result, dirty) = decide_lease_outcome(
            &broker_at(stub.base_url.clone()),
            "cred-1",
            Some(TEAM_ID),
            LeaseAttempt::Lease(lease),
            &mut cache,
            1000,
        );
        assert!(result.is_ok(), "matching team anchor must be accepted");
        assert!(dirty);
        assert_eq!(cache["cred-1"].team_id.as_deref(), Some(TEAM_ID));
        assert_eq!(
            result
                .unwrap()
                .attribution
                .unwrap()
                .actor
                .website_user_id
                .as_deref(),
            Some("website-user-1")
        );
    }

    #[test]
    fn lease_team_mismatch_fails_closed_even_with_a_valid_cache() {
        // F3: the broker answers a DIFFERENT team than the config hint. This
        // must behave like a denial — error, no cache write, and NO grace-cache
        // fallback — never silently accepted, or a local config edit could
        // re-label spend into another team.
        let stub = stub_broker(
            200,
            r#"{"credential":{"type":"oauth","access_token":"leased-token","refresh_token":"","expires_at":9999999999999,"email":null,"id_token":null,"chatgpt_account_id":null,"chatgpt_account_is_fedramp":false},"expires_at":9999999999,"team_id":"5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a","actor_kind":"human","website_user_id":"website-user-1"}"#,
        );
        let attempt = fetch_lease(
            &broker_at(stub.base_url),
            "session-token",
            "cred-1",
            Some(TEAM_ID),
        );
        let LeaseAttempt::Lease(lease) = attempt else {
            panic!("expected a lease, got {attempt:?}");
        };
        let mut cache = HashMap::new();
        cache.insert(
            "cred-1".to_owned(),
            cached(leased_oauth("cached", 5000), 5000, 5000),
        );
        let (result, dirty) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            Some(TEAM_ID),
            LeaseAttempt::Lease(lease),
            &mut cache,
            1000,
        );
        let error = result.expect_err("a team mismatch must fail closed");
        assert!(
            error.to_string().contains("team mismatch"),
            "unexpected error: {error:#}"
        );
        assert!(!dirty, "a mismatched lease must never enter the cache");
        // A broker answer MISSING the team is equally a mismatch.
        let mut cache = HashMap::new();
        let lease = LeaseResponse {
            credential: leased_oauth("fresh", 1_000_000),
            expires_at: 1_000_000,
            team_id: None,
            actor_kind: None,
            website_user_id: None,
            machine_id: None,
        };
        let (result, dirty) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            Some(TEAM_ID),
            LeaseAttempt::Lease(Box::new(lease)),
            &mut cache,
            1000,
        );
        assert!(
            result.is_err(),
            "a team-less answer to a team request must fail closed"
        );
        assert!(!dirty);
    }

    #[test]
    fn grace_cache_never_bridges_a_team_mismatch() {
        // F3 during a broker outage: a team-scoped request may ride only a
        // cache entry anchored to the SAME team. A pre-T1 (team-less) entry
        // fails closed and re-fetches rather than mis-attributing spend.
        let mut cache = HashMap::new();
        cache.insert(
            "cred-1".to_owned(),
            cached(leased_oauth("cached", 5000), 5000, 5000),
        );
        let (result, _) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            Some(TEAM_ID),
            LeaseAttempt::Failed("Website3 unavailable".into()),
            &mut cache,
            1000,
        );
        assert!(
            result.is_err(),
            "a team-less cache entry must not serve a team-scoped request"
        );
        // Same-team entry: served.
        let mut entry = cached(leased_oauth("cached", 5000), 5000, 5000);
        entry.team_id = Some(TEAM_ID.into());
        entry.actor = Some(LeaseActorIdentity::human("website-user-1".into()));
        let mut cache = HashMap::new();
        cache.insert("cred-1".to_owned(), entry);
        let (result, _) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            Some(TEAM_ID),
            LeaseAttempt::Failed("Website3 unavailable".into()),
            &mut cache,
            1000,
        );
        assert_eq!(
            result
                .expect("same-team cache entry must serve")
                .access_token(),
            "cached"
        );
    }

    #[test]
    fn fetch_lease_maps_401_and_403_to_denied() {
        for status in [401u16, 403] {
            let stub = stub_broker(status, r#"{"error":"revoked"}"#);
            let attempt = fetch_lease(&broker_at(stub.base_url), "session-token", "cred-1", None);
            assert!(
                matches!(attempt, LeaseAttempt::Denied(s) if s == status),
                "broker {status} must map to Denied, got {attempt:?}"
            );
        }
    }

    #[test]
    fn denied_old_authority_reconciles_only_after_inventory_and_new_lease_proof() {
        const NEW_TEAM: &str = "5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a";
        let stub = stub_broker_sequence(vec![
            (
                200,
                r#"{"teams":[{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f"},{"team_id":"5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a"}]}"#,
            ),
            (
                200,
                r#"{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","accounts":[]}"#,
            ),
            (
                200,
                r#"{"team_id":"5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a","accounts":[{"credential_id":"cred-1"}]}"#,
            ),
            (
                200,
                r#"{"credential":{"type":"oauth","access_token":"moved-token","refresh_token":"","expires_at":9999999999999,"email":null,"id_token":null,"chatgpt_account_id":null,"chatgpt_account_is_fedramp":false},"expires_at":9999999999,"team_id":"5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a","actor_kind":"human","website_user_id":"website-user-1"}"#,
            ),
        ]);
        let mut cache = HashMap::new();
        let (result, dirty) = reconcile_denied_team_lease(
            &broker_at(stub.base_url),
            "session-token",
            "cred-1",
            TEAM_ID,
            &mut cache,
            1_000,
        );
        let resolved = result.expect("new authority is broker-proven");
        assert!(dirty);
        assert_eq!(resolved.access_token(), "moved-token");
        let attribution = resolved.attribution.expect("team attribution");
        assert_eq!(attribution.team_id, NEW_TEAM);
        assert_eq!(
            attribution.actor.website_user_id.as_deref(),
            Some("website-user-1")
        );
        assert_eq!(cache["cred-1"].team_id.as_deref(), Some(NEW_TEAM));

        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 4);
        assert!(requests[0].starts_with(&format!("GET {API_PREFIX}/teams ")));
        assert!(requests[1].starts_with(&format!("GET {API_PREFIX}/inventory?team_id={TEAM_ID} ")));
        assert!(requests[2].starts_with(&format!("GET {API_PREFIX}/inventory?team_id={NEW_TEAM} ")));
        assert!(requests[3].starts_with(&format!("POST {API_PREFIX}/credentials/lease ")));
        assert!(requests[3].contains(&format!("\"team_id\":\"{NEW_TEAM}\"")));
    }

    #[test]
    fn denied_authority_without_inventory_proof_never_mutates_the_cache() {
        let stub = stub_broker_sequence(vec![
            (
                200,
                r#"{"teams":[{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f"}]}"#,
            ),
            (
                200,
                r#"{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","accounts":[]}"#,
            ),
        ]);
        let mut cache = HashMap::new();
        let (result, dirty) = reconcile_denied_team_lease(
            &broker_at(stub.base_url),
            "session-token",
            "cred-1",
            TEAM_ID,
            &mut cache,
            1_000,
        );
        assert!(result.is_err());
        assert!(!dirty);
        assert!(cache.is_empty());
        assert_eq!(stub.requests.lock().unwrap().len(), 2);
    }

    #[test]
    fn move_discovery_failure_preserves_the_old_authoritative_denial() {
        let stub = stub_broker(503, r#"{"error":"inventory unavailable"}"#);
        let mut cache = HashMap::new();
        let (denial, denial_dirty) = decide_lease_outcome(
            &broker_at(stub.base_url.clone()),
            "cred-1",
            Some(TEAM_ID),
            LeaseAttempt::Denied(403),
            &mut cache,
            1_000,
        );
        assert!(!denial_dirty);

        let reconciliation = reconcile_denied_team_lease(
            &broker_at(stub.base_url),
            "session-token",
            "cred-1",
            TEAM_ID,
            &mut cache,
            1_000,
        );
        let (result, dirty) = accept_only_proven_move(denial, Some(reconciliation));

        assert!(!dirty);
        assert!(cache.is_empty());
        assert_eq!(stub.requests.lock().unwrap().len(), 1);
        assert_eq!(
            BrokerLeaseFailure::classify(
                result.expect_err("denial must survive discovery failure")
            ),
            BrokerLeaseFailure::AuthoritativeDenial(
                "Website3 denied credential lease (403)".into()
            )
        );
    }

    #[test]
    fn failed_candidate_lease_cannot_turn_grace_cache_into_move_proof() {
        const NEW_TEAM: &str = "5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a";
        let stub = stub_broker_sequence(vec![
            (
                200,
                r#"{"teams":[{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f"},{"team_id":"5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a"}]}"#,
            ),
            (
                200,
                r#"{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","accounts":[]}"#,
            ),
            (
                200,
                r#"{"team_id":"5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a","accounts":[{"credential_id":"cred-1"}]}"#,
            ),
            (503, r#"{"error":"lease unavailable"}"#),
        ]);
        let mut entry = cached(leased_oauth("cached-new-team", 5_000), 5_000, 5_000);
        entry.team_id = Some(NEW_TEAM.into());
        entry.actor = Some(LeaseActorIdentity::human("website-user-1".into()));
        let mut cache = HashMap::from([("cred-1".to_owned(), entry)]);

        let (result, dirty) = reconcile_denied_team_lease(
            &broker_at(stub.base_url),
            "session-token",
            "cred-1",
            TEAM_ID,
            &mut cache,
            1_000,
        );

        assert!(
            result.is_err(),
            "a cached credential is not fresh move proof"
        );
        assert!(!dirty);
        assert_eq!(cache["cred-1"].credential.access_token(), "cached-new-team");
        assert_eq!(stub.requests.lock().unwrap().len(), 4);
    }

    #[test]
    fn headless_machine_denial_fails_closed_without_a_human_session() {
        let mut cache = HashMap::new();
        // The initial request may be machine-authorized, but `None` here is
        // the production state when no human session exists for cross-team
        // inventory discovery.
        let (machine_denial, denial_dirty) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            Some(TEAM_ID),
            LeaseAttempt::Denied(403),
            &mut cache,
            1_000,
        );
        assert!(!denial_dirty);

        let (result, dirty) = accept_only_proven_move(machine_denial, None);
        assert!(!dirty);
        assert!(cache.is_empty());
        assert!(matches!(
            BrokerLeaseFailure::classify(result.expect_err("old authority must stay denied")),
            BrokerLeaseFailure::AuthoritativeDenial(_)
        ));
    }

    #[test]
    fn fetch_lease_unreachable_broker_is_transport_failure() {
        // Port 1 is never listening: a connect-refused must classify as
        // Failed (transport), never Denied — the grace cache may only serve
        // transport failures.
        let attempt = fetch_lease(
            &broker_at("http://127.0.0.1:1".into()),
            "session-token",
            "cred-1",
            None,
        );
        assert!(
            matches!(attempt, LeaseAttempt::Failed(_)),
            "unreachable broker must be Failed, got {attempt:?}"
        );
    }

    // ------------------------------------------------------------------
    // fetch_entitlements (Teams T2): the team-budget wire client
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn fetch_entitlements_gets_team_budgets_with_bearer_and_query() {
        let stub = stub_broker(
            200,
            r#"{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","budgets":[{"pool":"anthropic-api","kind":"overflow_daily","amount_micros":25000000,"updated_at":"2026-08-04T00:00:00.000Z"},{"pool":"openai-api","kind":"overflow_daily","amount_micros":10500000,"updated_at":"2026-08-04T00:00:00.000Z"}]}"#,
        );
        let ent = team_entitlements_as(&broker_at(stub.base_url.clone()), "session-token", TEAM_ID)
            .await
            .expect("a 200 entitlements answer parses");
        assert_eq!(ent.team_id, TEAM_ID);
        assert_eq!(ent.budgets.len(), 2);
        assert_eq!(ent.budgets[0].pool, "claude");
        assert_eq!(ent.budgets[0].kind, "overflow_daily");
        assert_eq!(ent.budgets[0].amount_micros, 25_000_000);
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].starts_with(&format!("GET {API_PREFIX}/entitlements?team_id={TEAM_ID} ")),
            "unexpected request line: {}",
            requests[0].lines().next().unwrap_or("")
        );
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer session-token"),
            "the entitlements request must carry the session bearer token"
        );
    }

    #[tokio::test]
    async fn fetch_entitlements_empty_budget_list_means_unseeded() {
        // The real broker represents a team with NO budget row as 200 + an
        // empty list. The caller leaves its paid domains unseeded.
        let stub = stub_broker(200, &format!(r#"{{"team_id":"{TEAM_ID}","budgets":[]}}"#));
        let ent = team_entitlements_as(&broker_at(stub.base_url), "session-token", TEAM_ID)
            .await
            .expect("an empty successful answer parses");
        assert!(ent.budgets.is_empty());
    }

    #[tokio::test]
    async fn fetch_entitlements_deduplicates_compatible_alias_twins() {
        let stub = stub_broker(
            200,
            &format!(
                r#"{{"team_id":"{TEAM_ID}","budgets":[{{"pool":"claude","kind":"overflow_daily","amount_micros":25000000,"updated_at":"2026-08-03T00:00:00.000Z"}},{{"pool":"anthropic-api","kind":"overflow_daily","amount_micros":25000000,"updated_at":"2026-08-04T00:00:00.000Z"}}]}}"#
            ),
        );
        let ent = team_entitlements_as(&broker_at(stub.base_url), "session-token", TEAM_ID)
            .await
            .expect("equivalent alias twins normalize");
        assert_eq!(ent.budgets.len(), 1);
        assert_eq!(ent.budgets[0].pool, "claude");
        assert_eq!(ent.budgets[0].amount_micros, 25_000_000);
        assert_eq!(ent.budgets[0].updated_at, "2026-08-04T00:00:00.000Z");
    }

    #[tokio::test]
    async fn fetch_entitlements_rejects_unknown_or_conflicting_pool_rows() {
        for budgets in [
            r#"[{"pool":"mystery","kind":"overflow_daily","amount_micros":1,"updated_at":"2026-08-04T00:00:00.000Z"}]"#,
            r#"[{"pool":"claude","kind":"overflow_daily","amount_micros":1,"updated_at":"2026-08-04T00:00:00.000Z"},{"pool":"anthropic-api","kind":"overflow_daily","amount_micros":2,"updated_at":"2026-08-04T00:00:00.000Z"}]"#,
        ] {
            let stub = stub_broker(
                200,
                &format!(r#"{{"team_id":"{TEAM_ID}","budgets":{budgets}}}"#),
            );
            team_entitlements_as(&broker_at(stub.base_url), "session-token", TEAM_ID)
                .await
                .expect_err("invalid broker money document must fail closed");
        }
    }

    #[tokio::test]
    async fn fetch_entitlements_team_mismatch_fails_closed() {
        // The broker answers a DIFFERENT team than requested: fail closed
        // (the F3 doctrine on the budget path — one team's budget must never
        // seed under another team's authority).
        let stub = stub_broker(
            200,
            r#"{"team_id":"5a1d4b3f-0d5c-4d0b-9e2f-3c8b6f7d9e0a","budgets":[{"pool":"anthropic-api","kind":"overflow_daily","amount_micros":25000000,"updated_at":"2026-08-04T00:00:00.000Z"}]}"#,
        );
        let error = team_entitlements_as(&broker_at(stub.base_url), "session-token", TEAM_ID)
            .await
            .expect_err("a team mismatch must fail closed");
        assert!(
            error.to_string().contains("team mismatch"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn fetch_entitlements_denial_is_an_error_never_unseeded_silence() {
        // 401/403/404: an authorization/existence statement, not "no budget" — surfaced as
        // an error so the skip is LOGGED, never silently treated like a 404.
        for status in [401u16, 403, 404] {
            let stub = stub_broker(status, r#"{"error":"revoked"}"#);
            let error = team_entitlements_as(&broker_at(stub.base_url), "session-token", TEAM_ID)
                .await
                .expect_err("a denial must be an error");
            assert!(
                error.to_string().contains(&status.to_string()),
                "broker {status} must surface its status: {error:#}"
            );
        }
    }

    #[tokio::test]
    async fn entitlement_fanout_is_concurrent_but_respects_its_bound() {
        use std::io::{BufRead as _, Write as _};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let active = std::sync::Arc::new(AtomicUsize::new(0));
        let peak = std::sync::Arc::new(AtomicUsize::new(0));
        let server_active = active.clone();
        let server_peak = peak.clone();
        std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let active = server_active.clone();
                let peak = server_peak.clone();
                std::thread::spawn(move || {
                    let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                    let mut first_line = String::new();
                    reader.read_line(&mut first_line).unwrap();
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line == "\r\n" || line.is_empty() {
                            break;
                        }
                    }
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(75));
                    let team_id = first_line
                        .split("team_id=")
                        .nth(1)
                        .and_then(|rest| rest.split_whitespace().next())
                        .unwrap();
                    let body = format!(r#"{{"team_id":"{team_id}","budgets":[]}}"#);
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .unwrap();
                    stream.flush().unwrap();
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        let teams = [
            "11111111-2222-4333-8444-555555555555",
            "22222222-3333-4444-8555-666666666666",
            "33333333-4444-4555-8666-777777777777",
            "44444444-5555-4666-8777-888888888888",
        ];
        let requests = teams
            .into_iter()
            .map(|team| (broker_at(base_url.clone()), team.to_string()))
            .collect();
        let results = team_entitlements_many_as(requests, "session-token", 2).await;
        assert_eq!(results.len(), 4);
        assert!(results.iter().all(|(_, result)| result.is_ok()));
        assert_eq!(
            peak.load(Ordering::SeqCst),
            2,
            "sequential fanout reports 1; an unbounded fanout reports 4"
        );
    }

    // ------------------------------------------------------------------
    // decide_lease_outcome: the exact production cache policy table
    // ------------------------------------------------------------------

    fn cached(credential: Credential, expires_at: u64, grace_until: u64) -> CachedLease {
        CachedLease {
            schema: GRACE_CACHE_ENTRY_SCHEMA,
            credential,
            expires_at,
            grace_until,
            team_id: None,
            actor: None,
        }
    }

    #[test]
    fn denial_never_falls_back_to_grace_cache() {
        // A VALID cached lease sits in the map; a broker denial must still
        // fail closed. This is the revocation path: a removed member's daemon
        // must stop serving, not ride the cache.
        let mut cache = HashMap::new();
        cache.insert(
            "cred-1".to_owned(),
            cached(leased_oauth("cached", 5000), 5000, 5000),
        );
        let (result, dirty) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            None,
            LeaseAttempt::Denied(403),
            &mut cache,
            1000,
        );
        let error = result.expect_err("denial must fail closed even with a valid cache entry");
        assert!(
            error.to_string().contains("denied"),
            "unexpected error: {error:#}"
        );
        assert!(!dirty, "denial must not mutate the cache");
        assert!(
            cache.contains_key("cred-1"),
            "denial must leave the cache entry for what it is — unreachable, not deleted"
        );
        assert!(
            BrokerLeaseFailure::classify(error).is_authoritative_denial(),
            "a positive 401/403 broker answer must remain distinguishable from transport failure"
        );
    }

    #[test]
    fn transport_failure_is_not_classified_as_authoritative_denial() {
        let mut cache = HashMap::new();
        let (result, dirty) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            None,
            LeaseAttempt::Failed("Website3 unavailable: connection refused".into()),
            &mut cache,
            1000,
        );
        let error = result.expect_err("transport failure without cache must fail");
        assert!(!dirty);
        assert_eq!(
            BrokerLeaseFailure::classify(error),
            BrokerLeaseFailure::Transient(
                "Website3 unavailable: connection refused; no valid encrypted grace lease is available"
                    .into()
            )
        );
    }

    #[test]
    fn cached_team_actor_requires_exactly_one_kind_matching_id() {
        let canonical_machine = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let invalid = [
            LeaseActorIdentity {
                kind: LeaseActorKind::Human,
                website_user_id: None,
                machine_id: None,
            },
            LeaseActorIdentity {
                kind: LeaseActorKind::Human,
                website_user_id: Some("website-user-1".into()),
                machine_id: Some(canonical_machine.into()),
            },
            LeaseActorIdentity {
                kind: LeaseActorKind::Machine,
                website_user_id: Some("website-user-1".into()),
                machine_id: Some(canonical_machine.into()),
            },
            LeaseActorIdentity {
                kind: LeaseActorKind::Machine,
                website_user_id: None,
                machine_id: Some("not-a-canonical-uuid".into()),
            },
            LeaseActorIdentity {
                kind: LeaseActorKind::Human,
                website_user_id: Some(" ".into()),
                machine_id: None,
            },
            LeaseActorIdentity {
                kind: LeaseActorKind::Human,
                website_user_id: Some("u".repeat(MAX_WEBSITE_USER_ID_BYTES + 1)),
                machine_id: None,
            },
        ];

        for actor in invalid {
            let mut entry = cached(leased_oauth("cached", 5000), 5000, 5000);
            entry.team_id = Some(TEAM_ID.into());
            entry.actor = Some(actor);
            let mut cache = HashMap::from([("cred-1".to_owned(), entry)]);
            let (result, dirty) = decide_lease_outcome(
                &broker_at("http://127.0.0.1:1".into()),
                "cred-1",
                Some(TEAM_ID),
                LeaseAttempt::Failed("Website3 unavailable".into()),
                &mut cache,
                1000,
            );
            let error = result.expect_err("malformed cached actor must fail closed");
            assert!(
                error
                    .to_string()
                    .contains("invalid team lease actor attribution"),
                "unexpected error: {error:#}"
            );
            assert!(!dirty);
        }
    }

    #[test]
    fn transport_failure_serves_cache_within_grace() {
        let mut cache = HashMap::new();
        cache.insert(
            "cred-1".to_owned(),
            cached(leased_oauth("cached", 5000), 5000, 2000),
        );
        let (result, dirty) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            None,
            LeaseAttempt::Failed("Website3 unavailable: connection refused".into()),
            &mut cache,
            1000,
        );
        let credential = result.expect("transport failure within grace must serve the cache");
        assert_eq!(credential.access_token(), "cached");
        assert!(!dirty);
    }

    #[test]
    fn transport_failure_past_grace_or_expiry_fails() {
        // Past the grace ceiling: fail even though the provider token would
        // still be valid — the ceiling caps how long a broker outage is
        // bridged.
        let mut cache = HashMap::new();
        cache.insert(
            "past-grace".to_owned(),
            cached(leased_oauth("a", 9000), 9000, 2000),
        );
        // Past the provider expiry: fail even inside the grace window.
        cache.insert(
            "expired".to_owned(),
            cached(leased_oauth("b", 1500), 1500, 8000),
        );
        for id in ["past-grace", "expired"] {
            let (result, _) = decide_lease_outcome(
                &broker_at("http://127.0.0.1:1".into()),
                id,
                None,
                LeaseAttempt::Failed("Website3 unavailable".into()),
                &mut cache,
                3000,
            );
            assert!(
                result.is_err(),
                "{id}: cached lease past its bound must not be served"
            );
        }
    }

    #[test]
    fn fresh_lease_clamps_grace_to_the_one_hour_ceiling() {
        let mut cache = HashMap::new();
        let config = BrokerConfig {
            base_url: "http://127.0.0.1:1".into(),
            // An operator-set value far above the ceiling must be clamped.
            cache_max_secs: 30 * 24 * 3600,
        };
        let lease = LeaseResponse {
            credential: leased_oauth("fresh", 1_000_000),
            expires_at: 1_000_000,
            team_id: None,
            actor_kind: None,
            website_user_id: None,
            machine_id: None,
        };
        let (result, dirty) = decide_lease_outcome(
            &config,
            "cred-1",
            None,
            LeaseAttempt::Lease(Box::new(lease)),
            &mut cache,
            10_000,
        );
        assert!(result.is_ok());
        assert!(dirty);
        let entry = &cache["cred-1"];
        assert_eq!(
            entry.grace_until,
            10_000 + MAX_GRACE_CACHE_SECS,
            "grace window must clamp to the one-hour ceiling"
        );
        // A lease shorter than the ceiling clamps to the lease expiry instead.
        let mut cache = HashMap::new();
        let short = LeaseResponse {
            credential: leased_oauth("short", 10_100),
            expires_at: 10_100,
            team_id: None,
            actor_kind: None,
            website_user_id: None,
            machine_id: None,
        };
        let (_, _) = decide_lease_outcome(
            &config,
            "cred-2",
            None,
            LeaseAttempt::Lease(Box::new(short)),
            &mut cache,
            10_000,
        );
        assert_eq!(cache["cred-2"].grace_until, 10_100);
    }

    #[test]
    fn fresh_lease_carrying_a_refresh_token_is_refused_without_caching() {
        let mut cache = HashMap::new();
        let mut credential = leased_oauth("unsafe", 1_000_000);
        if let Credential::Oauth(oauth) = &mut credential {
            oauth.refresh_token = "provider-refresh-token".into();
        }
        let lease = LeaseResponse {
            credential,
            expires_at: 1_000_000,
            team_id: None,
            actor_kind: None,
            website_user_id: None,
            machine_id: None,
        };
        let (result, dirty) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            None,
            LeaseAttempt::Lease(Box::new(lease)),
            &mut cache,
            10_000,
        );
        assert!(
            result.is_err(),
            "refresh-token-bearing lease must be refused"
        );
        assert!(!dirty, "a refused lease must never enter the grace cache");
        assert!(cache.is_empty());
    }

    #[test]
    fn broker_rejects_api_key_leases_on_both_fetch_and_cache_paths() {
        // Lifecycle MINOR-1 / T1 policy: metered API keys are excluded from
        // team pools until T3 — a key lease has no expiry, so it would sit
        // permanently outside the revocation clock. Fail closed in code.
        let apikey = Credential::Apikey {
            key: "sk-metered-lease".into(),
        };
        let error = validate_broker_credential(&apikey).expect_err("API-key lease refused");
        assert!(
            error.to_string().contains("non-OAuth"),
            "the refusal names the policy: {error:#}"
        );

        // Live-fetch path: refused, never cached.
        let lease = LeaseResponse {
            credential: Credential::Apikey {
                key: "sk-metered-lease".into(),
            },
            expires_at: 1_000_000,
            team_id: None,
            actor_kind: None,
            website_user_id: None,
            machine_id: None,
        };
        let mut cache = HashMap::new();
        let (result, dirty) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            None,
            LeaseAttempt::Lease(Box::new(lease)),
            &mut cache,
            10_000,
        );
        assert!(result.is_err(), "live-fetch of an API-key lease must fail");
        assert!(!dirty, "a refused lease must never enter the grace cache");
        assert!(cache.is_empty());

        // Cache-read path: a pre-existing API-key cache entry (written before
        // the policy landed) is refused too, not served.
        let mut cache = HashMap::new();
        cache.insert(
            "cred-1".to_owned(),
            cached(
                Credential::Apikey {
                    key: "sk-metered-lease".into(),
                },
                5000,
                5000,
            ),
        );
        let (result, _) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            None,
            LeaseAttempt::Failed("Website3 unavailable".into()),
            &mut cache,
            1000,
        );
        assert!(
            result.is_err(),
            "an API-key grace-cache entry must not be served"
        );
    }

    #[test]
    fn lease_ttl_clamps_credential_expiry_on_fetch_and_cache_read() {
        // Lifecycle MAJOR-1: the lease TTL is threaded into the runtime
        // credential so the revocation clock renews on the EARLIER of the
        // provider token's lifetime and the lease TTL. Lease expiries are
        // seconds; credential expiries are milliseconds.
        let token_exp_ms = 1_000_000_000_000 + 8 * 3_600 * 1_000; // ~8 h out
        let lease_exp_s = 1_000_000_000 + 3_600; // 1 h out (same clock origin)

        // Live-fetch: an 8 h token on a 1 h lease comes back clamped, and the
        // CLAMPED value is what the grace cache persists.
        let lease = LeaseResponse {
            credential: leased_oauth("fresh", token_exp_ms),
            expires_at: lease_exp_s,
            team_id: None,
            actor_kind: None,
            website_user_id: None,
            machine_id: None,
        };
        let mut cache = HashMap::new();
        let (result, dirty) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-1",
            None,
            LeaseAttempt::Lease(Box::new(lease)),
            &mut cache,
            1_000_000_000,
        );
        let credential = result.expect("a valid lease is accepted");
        assert!(dirty);
        let clamped_ms = lease_exp_s * 1_000;
        assert_eq!(
            credential.as_oauth().unwrap().expires_at,
            clamped_ms,
            "the served credential expires at the lease TTL, not the token lifetime"
        );
        assert_eq!(
            cache["cred-1"].credential.as_oauth().unwrap().expires_at,
            clamped_ms,
            "the cached credential carries the same clamp"
        );

        // A token SHORTER than the lease keeps its own expiry.
        let lease = LeaseResponse {
            credential: leased_oauth("short", 1_000_000_000_100),
            expires_at: lease_exp_s,
            team_id: None,
            actor_kind: None,
            website_user_id: None,
            machine_id: None,
        };
        let mut cache = HashMap::new();
        let (result, _) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-2",
            None,
            LeaseAttempt::Lease(Box::new(lease)),
            &mut cache,
            1_000_000_000,
        );
        assert_eq!(
            result.unwrap().as_oauth().unwrap().expires_at,
            1_000_000_000_100,
            "a shorter-lived token is never EXTENDED to the lease TTL"
        );

        // Cache-read: an UNCLAMPED entry (written before the clamp landed) is
        // clamped as it is served.
        let mut cache = HashMap::new();
        cache.insert(
            "cred-3".to_owned(),
            cached(
                leased_oauth("cached", token_exp_ms),
                lease_exp_s,
                lease_exp_s,
            ),
        );
        let (result, _) = decide_lease_outcome(
            &broker_at("http://127.0.0.1:1".into()),
            "cred-3",
            None,
            LeaseAttempt::Failed("Website3 unavailable".into()),
            &mut cache,
            1_000_000_000,
        );
        assert_eq!(
            result.unwrap().as_oauth().unwrap().expires_at,
            clamped_ms,
            "a legacy unclamped cache entry is clamped as it is served"
        );
    }

    // ------------------------------------------------------------------
    // Teams (§3.4): wire shapes against a stub broker, fixtures recorded
    // from the broker repo's own route test shapes (website3
    // teams/route.ts, teams/manage/route.ts, inventory/route.ts,
    // entitlements/route.ts).
    // ------------------------------------------------------------------

    const TEAM_ID: &str = "4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f";

    fn noncanonical_team_ids() -> [String; 3] {
        [
            TEAM_ID.to_ascii_uppercase(),
            TEAM_ID.replace('-', ""),
            format!("{{{TEAM_ID}}}"),
        ]
    }

    #[test]
    fn machine_identity_path_accepts_only_canonical_uuid_text() {
        let path = machine_identity_path(TEAM_ID).expect("canonical team UUID is accepted");
        assert!(path.ends_with(format!("{TEAM_ID}.json")));
        for alternate in noncanonical_team_ids() {
            let error = machine_identity_path(&alternate)
                .expect_err("alternate UUID spelling must not become a cache path");
            assert!(
                error.to_string().contains("canonical lowercase hyphenated"),
                "unexpected error for {alternate}: {error:#}"
            );
        }
    }

    #[tokio::test]
    async fn team_discovery_rejects_uppercase_simple_and_braced_uuid_values() {
        for alternate in noncanonical_team_ids() {
            let body = format!(
                r#"{{"teams":[{{"team_id":"{alternate}","slug":"autodev","name":"Autodev","kind":"human","role":"admin","created_at":"2026-08-01T00:00:00.000Z"}}]}}"#
            );
            let stub = stub_broker(200, &body);
            let error = list_teams_as(&broker_at(stub.base_url), "session-token")
                .await
                .expect_err("non-canonical broker team_id must fail closed");
            assert!(
                error.to_string().contains("canonical lowercase hyphenated"),
                "unexpected error for {alternate}: {error:#}"
            );
        }
    }

    #[test]
    fn lease_parser_rejects_noncanonical_machine_actor_ids() {
        for alternate in noncanonical_team_ids() {
            let lease = LeaseResponse {
                credential: leased_oauth("human-token", 1_000_000),
                expires_at: 1_000,
                team_id: Some(alternate.clone()),
                actor_kind: Some(LeaseActorKind::Human),
                website_user_id: Some("website-user-1".into()),
                machine_id: None,
            };
            let error = lease_attribution(&lease, Some(TEAM_ID))
                .expect_err("non-canonical broker team_id must fail closed");
            assert!(
                error.to_string().contains("canonical lowercase hyphenated"),
                "unexpected error: {error:#}"
            );

            let lease = LeaseResponse {
                credential: leased_oauth("machine-token", 1_000_000),
                expires_at: 1_000,
                team_id: Some(TEAM_ID.into()),
                actor_kind: Some(LeaseActorKind::Machine),
                website_user_id: None,
                machine_id: Some(alternate),
            };
            let error = lease_attribution(&lease, Some(TEAM_ID))
                .expect_err("non-canonical broker machine_id must fail closed");
            assert!(
                error
                    .to_string()
                    .contains("invalid team lease actor attribution"),
                "unexpected error: {error:#}"
            );
        }
    }

    #[tokio::test]
    async fn entitlement_and_machine_inputs_reject_alternate_uuid_spellings() {
        for alternate in noncanonical_team_ids() {
            let error = team_entitlements_as(
                &broker_at("http://127.0.0.1:1".into()),
                "session-token",
                &alternate,
            )
            .await
            .expect_err("non-canonical entitlement team_id must fail before I/O");
            assert!(error.to_string().contains("canonical lowercase hyphenated"));

            let error = register_machine_identity_as(
                &broker_at("http://127.0.0.1:1".into()),
                "session-token",
                &alternate,
                "worker",
            )
            .await
            .expect_err("non-canonical registration team_id must fail before key generation");
            assert!(error.to_string().contains("canonical lowercase hyphenated"));

            let error = revoke_machine_identity_as(
                &broker_at("http://127.0.0.1:1".into()),
                "session-token",
                TEAM_ID,
                &alternate,
            )
            .await
            .expect_err("non-canonical machine_id must fail before revoke I/O");
            assert!(error.to_string().contains("canonical lowercase hyphenated"));

            let body = format!(r#"{{"team_id":"{alternate}","budgets":[]}}"#);
            let stub = stub_broker(200, &body);
            let error = team_entitlements_as(&broker_at(stub.base_url), "session-token", TEAM_ID)
                .await
                .expect_err("non-canonical entitlement response team_id must fail closed");
            assert!(error.to_string().contains("canonical lowercase hyphenated"));
        }
    }

    #[tokio::test]
    async fn list_teams_as_parses_the_recorded_broker_shape() {
        let stub = stub_broker(
            200,
            r#"{"teams":[{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","slug":"autodev","name":"Autodev","kind":"human","role":"admin","created_at":"2026-08-01T00:00:00.000Z"},{"team_id":"5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a","slug":"autoswarm","name":"Autoswarm","kind":"machine","role":"platform_owner","created_at":"2026-08-02T00:00:00.000Z"}]}"#,
        );
        let teams = list_teams_as(&broker_at(stub.base_url.clone()), "session-token")
            .await
            .expect("team list parses");
        assert_eq!(teams.len(), 2);
        assert_eq!(teams[0].team_id, TEAM_ID);
        assert_eq!(teams[0].slug, "autodev");
        assert_eq!(teams[0].role, "admin");
        assert_eq!(teams[1].kind, "machine");
        assert_eq!(teams[1].role, "platform_owner");
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].starts_with(&format!("GET {API_PREFIX}/teams ")),
            "unexpected request line: {}",
            requests[0].lines().next().unwrap_or("")
        );
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer session-token"),
            "team list must carry the session bearer token"
        );
    }

    #[tokio::test]
    async fn broker_slug_resolution_persists_only_the_canonical_uuid() {
        let stub = stub_broker(
            200,
            r#"{"teams":[{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","slug":"autodev","name":"Autodev","kind":"human","role":"admin","created_at":"2026-08-01T00:00:00.000Z"}]}"#,
        );
        let teams = list_teams_as(&broker_at(stub.base_url), "session-token")
            .await
            .expect("real /teams wire shape parses");
        let resolved = crate::cli::pick_team(&teams, "autodev")
            .expect("the display slug resolves through the broker route");
        let block = crate::cli::team_account_config_block(
            "pools.claude.accounts",
            "shared",
            "anthropic",
            "claude/shared",
            &resolved.team_id,
        );
        assert!(block.contains(&format!("team_id = {:?}", TEAM_ID)));
        assert!(
            !block.contains("team_id = \"autodev\""),
            "a display slug must never be persisted as the broker identity"
        );
    }

    #[tokio::test]
    async fn team_inventory_as_queries_team_id_and_omits_absent_optionals() {
        let stub = stub_broker(
            200,
            r#"{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","accounts":[{"team_account_id":"ta-1","credential_id":"cred-9","provider":"anthropic","enabled":true,"contributed_by":"admin-user","created_at":"2026-08-03T00:00:00.000Z"}]}"#,
        );
        let accounts =
            team_inventory_as(&broker_at(stub.base_url.clone()), "session-token", TEAM_ID)
                .await
                .expect("team inventory parses");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].credential_id, "cred-9");
        assert!(accounts[0].enabled);
        assert_eq!(
            accounts[0].plan_type, None,
            "the broker omits plan_type entirely (undefined) when absent"
        );
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].starts_with(&format!("GET {API_PREFIX}/inventory?team_id={TEAM_ID} ")),
            "unexpected request line: {}",
            requests[0].lines().next().unwrap_or("")
        );
    }

    #[tokio::test]
    async fn team_entitlements_as_parses_budget_rows() {
        let stub = stub_broker(
            200,
            r#"{"team_id":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f","budgets":[{"pool":"anthropic-api","kind":"overflow_daily","amount_micros":25000000,"updated_at":"2026-08-03T12:00:00.000Z"}]}"#,
        );
        let entitlements =
            team_entitlements_as(&broker_at(stub.base_url.clone()), "session-token", TEAM_ID)
                .await
                .expect("entitlements parse");
        let budgets = entitlements.budgets;
        assert_eq!(budgets.len(), 1);
        assert_eq!(budgets[0].pool, "claude");
        assert_eq!(budgets[0].kind, "overflow_daily");
        assert_eq!(budgets[0].amount_micros, 25_000_000);
        let requests = stub.requests.lock().unwrap();
        assert!(
            requests[0].starts_with(&format!("GET {API_PREFIX}/entitlements?team_id={TEAM_ID} ")),
            "unexpected request line: {}",
            requests[0].lines().next().unwrap_or("")
        );
    }

    #[test]
    fn manage_action_serializations_match_the_strict_broker_schema() {
        // The broker's zod schemas are `.strict()`: a wrong key, a null where
        // an optional field belongs, or a stray field is a 400. These exact
        // serializations ARE the contract — pin them.
        let cases: Vec<(TeamManageAction, serde_json::Value)> = vec![
            (
                TeamManageAction::CreateTeam {
                    slug: "autodev".into(),
                    name: "Autodev".into(),
                    kind: "human".into(),
                },
                serde_json::json!({"action":"create_team","slug":"autodev","name":"Autodev","kind":"human"}),
            ),
            (
                TeamManageAction::DeleteTeam {
                    team_id: TEAM_ID.into(),
                },
                serde_json::json!({"action":"delete_team","team_id":TEAM_ID}),
            ),
            (
                TeamManageAction::MemberAdd {
                    team_id: TEAM_ID.into(),
                    email: "dev@example.com".into(),
                    role: "member".into(),
                },
                serde_json::json!({"action":"member_add","team_id":TEAM_ID,"email":"dev@example.com","role":"member"}),
            ),
            (
                TeamManageAction::MemberRemove {
                    team_id: TEAM_ID.into(),
                    email: "dev@example.com".into(),
                },
                serde_json::json!({"action":"member_remove","team_id":TEAM_ID,"email":"dev@example.com"}),
            ),
            (
                TeamManageAction::MemberRole {
                    team_id: TEAM_ID.into(),
                    email: "dev@example.com".into(),
                    role: "admin".into(),
                },
                serde_json::json!({"action":"member_role","team_id":TEAM_ID,"email":"dev@example.com","role":"admin"}),
            ),
            (
                TeamManageAction::AccountAdd {
                    team_id: TEAM_ID.into(),
                    credential_id: "cred-9".into(),
                    provider: "anthropic".into(),
                    plan_type: None,
                    label: None,
                    doppler_secret_ref: "doppler://team-autodev/prd/ANTHROPIC_OAUTH".into(),
                },
                // Optional display fields are OMITTED, never null; the vault
                // reference is required by the broker.
                serde_json::json!({"action":"account_add","team_id":TEAM_ID,"credential_id":"cred-9","provider":"anthropic","doppler_secret_ref":"doppler://team-autodev/prd/ANTHROPIC_OAUTH"}),
            ),
            (
                TeamManageAction::AccountRemove {
                    team_id: TEAM_ID.into(),
                    credential_id: "cred-9".into(),
                },
                serde_json::json!({"action":"account_remove","team_id":TEAM_ID,"credential_id":"cred-9"}),
            ),
            (
                TeamManageAction::AccountMove {
                    credential_id: "cred-9".into(),
                    from_team_id: TEAM_ID.into(),
                    to_team_id: "5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a".into(),
                },
                // Caller-attested debit state is deliberately absent. The
                // broker owns the next-UTC-day schedule.
                serde_json::json!({"action":"account_move","credential_id":"cred-9","from_team_id":TEAM_ID,"to_team_id":"5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a"}),
            ),
            (
                TeamManageAction::AccountEnable {
                    team_id: TEAM_ID.into(),
                    credential_id: "cred-9".into(),
                },
                serde_json::json!({"action":"account_enable","team_id":TEAM_ID,"credential_id":"cred-9"}),
            ),
            (
                TeamManageAction::AccountDisable {
                    team_id: TEAM_ID.into(),
                    credential_id: "cred-9".into(),
                },
                serde_json::json!({"action":"account_disable","team_id":TEAM_ID,"credential_id":"cred-9"}),
            ),
            (
                TeamManageAction::BudgetSet {
                    team_id: TEAM_ID.into(),
                    pool: "claude".into(),
                    kind: "overflow_daily".into(),
                    amount_micros: 25_000_000,
                },
                serde_json::json!({"action":"budget_set","team_id":TEAM_ID,"pool":"claude","kind":"overflow_daily","amount_micros":25000000}),
            ),
        ];
        for (action, expected) in cases {
            assert_eq!(
                serde_json::to_value(&action).expect("serialize"),
                expected,
                "wire shape drifted from the broker's strict schema"
            );
        }
        // And with all optionals present, account_add carries them.
        assert_eq!(
            serde_json::to_value(TeamManageAction::AccountAdd {
                team_id: TEAM_ID.into(),
                credential_id: "cred-9".into(),
                provider: "anthropic".into(),
                plan_type: Some("pro".into()),
                label: Some("main".into()),
                doppler_secret_ref: "doppler://team-autodev/prd/ANTHROPIC_OAUTH".into(),
            })
            .unwrap(),
            serde_json::json!({"action":"account_add","team_id":TEAM_ID,"credential_id":"cred-9","provider":"anthropic","plan_type":"pro","label":"main","doppler_secret_ref":"doppler://team-autodev/prd/ANTHROPIC_OAUTH"}),
        );
    }

    #[test]
    fn budget_management_rejects_noncanonical_outgoing_pool_aliases() {
        for pool in ["anthropic-api", "openai-api", "mystery"] {
            let action = TeamManageAction::BudgetSet {
                team_id: TEAM_ID.into(),
                pool: pool.into(),
                kind: "overflow_daily".into(),
                amount_micros: 25_000_000,
            };
            validate_team_manage_action_ids(&action)
                .expect_err("outgoing broker money identity must be canonical");
        }
    }

    #[tokio::test]
    async fn team_manage_as_posts_the_action_and_parses_camel_case_response() {
        let stub = stub_broker(201, r#"{"teamId":"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f"}"#);
        let response = team_manage_as(
            &broker_at(stub.base_url.clone()),
            "fresh-step-up-token",
            &TeamManageAction::CreateTeam {
                slug: "autodev".into(),
                name: "Autodev".into(),
                kind: "human".into(),
            },
        )
        .await
        .expect("create_team parses");
        // The manage endpoint answers camelCase (unlike the snake_case GETs).
        assert_eq!(response["teamId"], TEAM_ID);
        let requests = stub.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].starts_with(&format!("POST {API_PREFIX}/teams/manage ")),
            "unexpected request line: {}",
            requests[0].lines().next().unwrap_or("")
        );
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer fresh-step-up-token"),
            "a step-up call must carry the FRESH token, not the cached session"
        );
        assert!(
            requests[0].contains(
                r#"{"action":"create_team","slug":"autodev","name":"Autodev","kind":"human"}"#
            ),
            "unexpected request body: {}",
            requests[0]
        );
    }

    #[tokio::test]
    async fn team_manage_as_fails_closed_with_the_brokers_error_code() {
        // Every privileged-path failure is a clean error carrying the
        // broker's structured code — 401 (unauthenticated), 403
        // (not_authorized), 409 (state refusals).
        for (status, body, needle) in [
            (401u16, r#"{"error":"unauthorized"}"#, "unauthorized"),
            (403, r#"{"error":"not_authorized"}"#, "not_authorized"),
            (409, r#"{"error":"team_has_accounts"}"#, "team_has_accounts"),
            (
                409,
                r#"{"error":"move_already_pending"}"#,
                "move_already_pending",
            ),
            (428, r#"{"error":"step_up_required"}"#, "step_up_required"),
            (404, r#"{"error":"team_not_found"}"#, "team_not_found"),
            (400, r#"{"error":"invalid_request"}"#, "invalid_request"),
        ] {
            let stub = stub_broker(status, body);
            let error = team_manage_as(
                &broker_at(stub.base_url),
                "session-token",
                &TeamManageAction::DeleteTeam {
                    team_id: TEAM_ID.into(),
                },
            )
            .await
            .expect_err("a non-success broker response must fail closed");
            let text = format!("{error:#}");
            assert!(
                text.contains(&status.to_string()) && text.contains(needle),
                "error must carry status and broker code, got: {text}"
            );
        }
        // A malformed error body still fails closed with the status.
        let stub = stub_broker(500, "not json");
        let error = team_manage_as(
            &broker_at(stub.base_url),
            "session-token",
            &TeamManageAction::DeleteTeam {
                team_id: TEAM_ID.into(),
            },
        )
        .await
        .expect_err("a malformed 500 must fail closed");
        assert!(format!("{error:#}").contains("500"));
        // Transport failure: clean error, no retry, no local state.
        let error = team_manage_as(
            &broker_at("http://127.0.0.1:1".into()),
            "session-token",
            &TeamManageAction::DeleteTeam {
                team_id: TEAM_ID.into(),
            },
        )
        .await
        .expect_err("an unreachable broker must fail closed");
        assert!(
            format!("{error:#}").contains("Failed to reach Website3"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn team_getters_fail_closed_on_denial_and_transport() {
        let stub = stub_broker(403, r#"{"error":"not_authorized"}"#);
        let error = list_teams_as(&broker_at(stub.base_url.clone()), "session-token")
            .await
            .expect_err("403 must fail closed");
        assert!(format!("{error:#}").contains("not_authorized"));
        let error = team_inventory_as(&broker_at(stub.base_url), "session-token", TEAM_ID)
            .await
            .expect_err("403 must fail closed");
        assert!(format!("{error:#}").contains("not_authorized"));
        let error = team_entitlements_as(
            &broker_at("http://127.0.0.1:1".into()),
            "session-token",
            TEAM_ID,
        )
        .await
        .expect_err("an unreachable broker must fail closed");
        assert!(format!("{error:#}").contains("Failed to reach Website3"));
    }
}
