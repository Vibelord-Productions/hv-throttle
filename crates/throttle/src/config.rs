use anyhow::{bail, Context, Result};

/// Validate that an upstream URL uses http/https and does not point to
/// loopback or link-local addresses (SSRF guard).
/// Pass `allow_loopback = true` for Local-provider accounts (e.g. Ollama).
fn validate_upstream_url(url: &str, allow_loopback: bool) -> Result<()> {
    let parsed = url::Url::parse(url).with_context(|| format!("Invalid upstream URL: {url}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        s => bail!("Upstream URL must use http or https, got scheme '{s}': {url}"),
    }
    if !allow_loopback {
        if let Some(host) = parsed.host_str() {
            // The ULA check (fc00::/7, which contains fd00::/8) applies only to
            // IPv6 address LITERALS — a `starts_with("fd")` on the raw host
            // string wrongly rejected public DNS names like `fd.io`.
            let ula_literal = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::Ipv6Addr>()
                .map(|ip| (ip.segments()[0] & 0xfe00) == 0xfc00)
                .unwrap_or(false);
            let blocked = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
                || host.starts_with("169.254.")
                || ula_literal;
            if blocked {
                bail!("Upstream URL must not point to loopback or link-local addresses: {url}");
            }
        }
    }
    Ok(())
}
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use crate::credential::{deserialize_credential_map, Credential};
use crate::provider::Provider;
use hv_inference::admission::identity::LeaseActorIdentity;

// `APP_NAME`, the path helpers, and `local_client_token` are leaf primitives:
// they now live in `throttle-base` (no dependency cycle) and are re-exported
// here so every existing `crate::config::*` / `throttle::config::*` call site
// keeps compiling unchanged. Values are byte-identical to their former defs.
pub use throttle_base::{
    config_path, credentials_path, install_id_path, local_client_token, log_path, notify_log_path,
    pid_path, state_path, APP_NAME,
};

/// The active product's provider-credential store, published by the composing
/// binary at process entry.
///
/// `None` means the deployed production identity — the shipped `throttle`
/// binary and every CLI invocation of it — so `throttle_base::credentials_path`
/// stays the production wrapper and no production caller changes. A co-tenant
/// composition (today only `throttle-rc`, which runs the ONE hardened actuator
/// under the candidate identity) publishes ITS OWN identity's `credentials.json`
/// here once, before any config load or credential read, so both the read and
/// the live-creds refresh-WRITE resolve inside that product's config root
/// rather than the deployed product's (DEF-622). Tokens (`establish_for`),
/// durable state (`paths.state_file()`), and pidfiles are already
/// identity-scoped; this closes the last ambient path.
static ACTIVE_CREDENTIALS_PATH: std::sync::RwLock<Option<PathBuf>> = std::sync::RwLock::new(None);

/// Publish the active product's provider-credential store for THIS process,
/// derived from the [`RuntimePaths`](throttle_base::product::RuntimePaths) the
/// composing binary already carries. Called once at binary entry; the
/// production binary need not call it (the [`None`] default already resolves to
/// its store), and a second composition on the same host runs in a separate
/// process with its own override.
pub fn set_active_credentials_path(paths: &throttle_base::product::RuntimePaths) {
    *ACTIVE_CREDENTIALS_PATH
        .write()
        .expect("active-credentials-path lock poisoned") = Some(paths.credentials_file());
}

/// The active product's provider-credential store path. Every runtime read
/// ([`CredentialsStore::load`], [`CredentialsStore::load_strict_async`]) and
/// every refresh-WRITE ([`CredentialsStore::mutate`] and its cross-process
/// refresh lock) resolves the store through this accessor, so an RC-identity
/// actuator never touches the deployed product's credentials. Defaults to
/// [`credentials_path`] (the production identity) when unpublished.
#[must_use]
pub fn active_credentials_path() -> PathBuf {
    ACTIVE_CREDENTIALS_PATH
        .read()
        .expect("active-credentials-path lock poisoned")
        .clone()
        .unwrap_or_else(credentials_path)
}

/// The `<user>` path component of the per-user context tree (session-registry
/// plan §5.1). Derived from the effective uid — deterministic and
/// environment-independent, so the daemon, `doctor`, and observation adapters
/// always resolve the same directory whether or not `$USER` is set.
pub fn context_user_component() -> String {
    #[cfg(unix)]
    {
        format!("uid-{}", unsafe { libc::geteuid() })
    }
    #[cfg(not(unix))]
    {
        "default".to_owned()
    }
}

/// Per-user context-store directory (session-registry plan §5.1):
/// `<state-dir>/context/<user>`, where `<state-dir>` is `state_path()`'s
/// parent (`$XDG_DATA_HOME/throttle`). `None` when no state directory
/// resolves at all.
pub fn user_context_dir() -> Option<PathBuf> {
    Some(
        state_path()
            .parent()?
            .join("context")
            .join(context_user_component()),
    )
}

// ---------------------------------------------------------------------------
// Credentials store  (separate file from config — never commit this)
// ---------------------------------------------------------------------------

/// Current schema pin for the durable `credentials.json` store (R-021 /
/// DEF-382). Predecessor files carry no `schema` field and read as version 1.
/// Writers stamp the current pin on every mutation; readers refuse any newer
/// stamp with a typed [`FutureSchemaRefusal`] instead of guessing at a future
/// shape. Evolution stays additive within a version — old binaries ignore the
/// unknown field — while removal, reinterpretation, or a type change requires
/// a version bump plus an explicit migration decision.
pub(crate) const CREDENTIALS_STORE_SCHEMA: u32 = 1;

/// Serde default for durable local formats written before their schema pin
/// existed: an absent `schema` field always means version 1.
pub(crate) fn predecessor_schema() -> u32 {
    1
}

/// Typed refusal for a durable local file stamped with a schema newer than
/// this binary supports (R-021 / DEF-382). The refusal is fail-closed: an
/// older reader must never reinterpret — and a mutating path must never
/// rewrite — state owned by a future writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FutureSchemaRefusal {
    pub format: &'static str,
    pub found: u32,
    pub supported: u32,
}

impl std::fmt::Display for FutureSchemaRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} carries schema {}, newer than this binary's supported schema {}; upgrade throttle instead of letting an older reader guess at a newer durable format",
            self.format, self.found, self.supported
        )
    }
}

impl std::error::Error for FutureSchemaRefusal {}

/// Shared reader-side gate for every pinned durable local format.
pub(crate) fn refuse_future_schema(format: &'static str, found: u32, supported: u32) -> Result<()> {
    if found > supported {
        return Err(FutureSchemaRefusal {
            format,
            found,
            supported,
        }
        .into());
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CredentialsStore {
    /// Durable format version (R-021 / DEF-382): absent on predecessor files
    /// and defaulted to 1; stamped with [`CREDENTIALS_STORE_SCHEMA`] on every
    /// lock-owned mutation; a newer stamp is a typed read refusal.
    #[serde(default = "predecessor_schema")]
    pub schema: u32,
    #[serde(deserialize_with = "deserialize_credential_map", default)]
    pub accounts: HashMap<String, Credential>,
    /// Config-schema-v2 (`[pools]`) credentials are scoped by native pool so
    /// equal display names cannot collapse two independent subscription
    /// identities. (That version tag names the TOML config schema, not this
    /// store's own `schema` pin.)
    #[serde(default)]
    pub pools: HashMap<String, HashMap<String, Credential>>,
}

impl Default for CredentialsStore {
    fn default() -> Self {
        Self {
            schema: CREDENTIALS_STORE_SCHEMA,
            accounts: HashMap::new(),
            pools: HashMap::new(),
        }
    }
}

/// A credential-store mutation is small, but it contains attacker-shaped JSON
/// and secrets. Refuse an unexpectedly large predecessor before allocating or
/// parsing it, and never replace one that we could not inspect completely.
const CREDENTIALS_STORE_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Configuration mutation has the same bounded private-file contract as the
/// credential store. A normal config is tiny; this ceiling prevents a planted
/// predecessor from turning an automatic repair into an unbounded allocation.
const PRIVATE_CONFIG_MAX_BYTES: u64 = 8 * 1024 * 1024;

#[cfg(test)]
pub(crate) const PRIVATE_CONFIG_TEST_MAX_BYTES: u64 = PRIVATE_CONFIG_MAX_BYTES;

static PRIVATE_FILE_PROCESS_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> =
    std::sync::OnceLock::new();

#[cfg(all(test, unix))]
std::thread_local! {
    static PRIVATE_CONFIG_PARENT_SYNC_PROBE: std::cell::RefCell<Option<Vec<PathBuf>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
fn record_private_config_parent_sync(path: &Path) {
    PRIVATE_CONFIG_PARENT_SYNC_PROBE.with(|probe| {
        if let Some(paths) = probe.borrow_mut().as_mut() {
            paths.push(path.to_owned());
        }
    });
}

#[cfg(not(all(test, unix)))]
#[inline]
fn record_private_config_parent_sync(_path: &Path) {}

/// Create every missing ancestor of `directory` owner-only (0700). A directory
/// that already exists keeps its mode: the installer owns the modes of what it
/// made (I7); this creates only what the store itself adds, so a store that
/// appears after every boot leaves no group- or world-listable directory
/// behind it (S12 C48.1).
#[cfg(unix)]
fn create_private_directory_chain(directory: &Path, purpose: &str) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut missing: Vec<&Path> = Vec::new();
    let mut cursor = Some(directory);
    while let Some(candidate) = cursor {
        if candidate.exists() {
            break;
        }
        missing.push(candidate);
        cursor = candidate
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
    }
    for candidate in missing.into_iter().rev() {
        match std::fs::DirBuilder::new().mode(0o700).create(candidate) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to create {purpose} directory {}",
                        candidate.display()
                    )
                });
            }
        }
    }
    Ok(())
}

/// Create the private state's parent and make every ancestor entry durable
/// before a lock or canonical file inside it may be reported as committed.
///
/// Syncing only the leaf directory makes `config.toml` durable *inside* that
/// directory, but does not make a newly-created `throttle/` entry durable in
/// its own parent. Repeat the complete deepest-to-root repair on every mutation
/// attempt. Config/credential mutations are operator-rate operations, and this
/// also closes the visible-directory prefix left by a predecessor that died
/// after `mkdir` but before syncing its parent.
fn create_private_file_parent_durably(path: &Path, purpose: &str) -> Result<()> {
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };

    #[cfg(unix)]
    {
        let absolute_parent = if parent.is_absolute() {
            parent.to_owned()
        } else {
            std::env::current_dir()
                .with_context(|| format!("failed to resolve {purpose} parent directory"))?
                .join(parent)
        };
        create_private_directory_chain(&absolute_parent, purpose)?;
        #[cfg(test)]
        if std::env::var_os("THROTTLE_DEF388_EXIT_AFTER_CONFIG_PARENT_CREATE").is_some() {
            // Detector-only abrupt exit at the real visible-mkdir / pre-fsync
            // prefix. A successor must sync this already-present chain before
            // it may create the mutation lock or publish private state.
            std::process::exit(89);
        }

        let mut cursor = Some(absolute_parent.as_path());
        while let Some(directory) = cursor {
            let metadata = std::fs::metadata(directory).with_context(|| {
                format!(
                    "failed to inspect {purpose} directory chain member {}",
                    directory.display()
                )
            })?;
            if !metadata.file_type().is_dir() {
                bail!(
                    "{purpose} path ancestor {} is not a directory",
                    directory.display()
                );
            }
            private_config_operation("parent-chain-directory-sync")?;
            std::fs::File::open(directory)
                .with_context(|| {
                    format!(
                        "failed to open {purpose} directory chain member {}",
                        directory.display()
                    )
                })?
                .sync_all()
                .with_context(|| {
                    format!(
                        "failed to sync {purpose} directory chain member {}",
                        directory.display()
                    )
                })?;
            record_private_config_parent_sync(directory);
            cursor = directory.parent();
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {purpose} directory {}", parent.display()))
    }
}

/// Owns the in-process and (on shipped Unix platforms) cross-process mutation
/// locks. The kernel releases `flock` when a process exits, including abnormal
/// exit, so a crashed private-file writer cannot strand its successor.
struct PrivateFileMutationGuard<'a> {
    _process: std::sync::MutexGuard<'a, ()>,
    #[cfg(unix)]
    _file: std::fs::File,
}

#[cfg(unix)]
impl Drop for PrivateFileMutationGuard<'_> {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;

        // Release the kernel lock before the process mutex field is dropped.
        // Close would also release it, but field-drop order would briefly let
        // another local thread contend while this descriptor remained locked.
        let _ = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl<'a> PrivateFileMutationGuard<'a> {
    fn acquire(path: &Path) -> Result<Self> {
        Self::acquire_for(path, "credential-store")
    }

    fn acquire_for(path: &Path, purpose: &str) -> Result<Self> {
        create_private_file_parent_durably(path, purpose)?;
        let process = PRIVATE_FILE_PROCESS_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

            let lock_path = private_file_lock_path(path);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&lock_path)
                .with_context(|| {
                    format!(
                        "failed to open {purpose} mutation lock {}",
                        lock_path.display()
                    )
                })?;
            if !file
                .metadata()
                .with_context(|| {
                    format!(
                        "failed to inspect {purpose} mutation lock {}",
                        lock_path.display()
                    )
                })?
                .is_file()
            {
                bail!(
                    "{purpose} mutation lock {} is not a regular file",
                    lock_path.display()
                );
            }
            // `mode` applies only to a newly-created file. Tighten any regular
            // lock file left by an older release before relying on it.
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "failed to secure {purpose} mutation lock {}",
                        lock_path.display()
                    )
                })?;
            #[cfg(test)]
            if std::env::var_os("THROTTLE_DEF388_CONFIG_LOCK_ATTEMPT_PATH")
                .is_some_and(|expected| Path::new(&expected) == path)
            {
                if let Some(marker) = std::env::var_os("THROTTLE_DEF388_CONFIG_LOCK_ATTEMPT_MARKER")
                {
                    std::fs::write(&marker, b"attempting").with_context(|| {
                        format!(
                            "failed to write private-file lock-attempt marker {}",
                            Path::new(&marker).display()
                        )
                    })?;
                }
            }
            loop {
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error).with_context(|| {
                    format!(
                        "failed to acquire {purpose} mutation lock {}",
                        lock_path.display()
                    )
                });
            }
            Ok(Self {
                _process: process,
                _file: file,
            })
        }

        #[cfg(not(unix))]
        {
            // Non-Unix builds retain process-local serialization. Linux and
            // macOS, the shipped platforms, additionally use crash-released
            // kernel locking above.
            Ok(Self { _process: process })
        }
    }
}

fn private_file_lock_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("private-state"));
    name.push(".lock");
    path.with_file_name(name)
}

#[cfg(test)]
fn credential_lock_path(path: &Path) -> PathBuf {
    private_file_lock_path(path)
}

fn credential_temp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("credentials.json"));
    // The mutation lock makes one stable pending name safe. Unlike a fresh
    // name on every attempt, it can be reclaimed exactly after an abrupt exit
    // without scanning an attacker-sized directory or retaining old secrets.
    name.push(".pending");
    path.with_file_name(name)
}

fn legacy_credential_temp_path(path: &Path) -> PathBuf {
    // Released predecessors used `credentials.json`.with_extension("tmp"),
    // i.e. `credentials.tmp`. It can contain a complete plaintext store after
    // a crash and is therefore part of the bounded successor cleanup set.
    path.with_extension("tmp")
}

fn sync_parent_directory(path: &Path, context: &str) -> Result<()> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::File::open(parent)
            .with_context(|| format!("failed to open {context} directory {}", parent.display()))?
            .sync_all()
            .with_context(|| format!("failed to sync {context} directory {}", parent.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, context);
    Ok(())
}

/// Remove one exact lock-owned pending name without ever following it. A
/// symlink or FIFO at this path is unlinked as a directory entry; a directory
/// (or any inode `remove_file` cannot safely reclaim) fails closed.
fn reclaim_private_temp_residue(residue: &Path, purpose: &str) -> Result<()> {
    match std::fs::remove_file(residue) {
        Ok(()) => sync_parent_directory(residue, &format!("{purpose} temp cleanup")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "failed to reclaim {purpose} temp residue {}",
                residue.display()
            )
        }),
    }
}

/// Reclaim only the two deterministic plaintext-secret residues owned by this
/// state machine. The caller holds [`PrivateFileMutationGuard`], so no current
/// writer can own either path. Never enumerate the parent directory.
fn reclaim_credential_temp_residues(path: &Path) -> Result<()> {
    for residue in [
        legacy_credential_temp_path(path),
        credential_temp_path(path),
    ] {
        reclaim_private_temp_residue(&residue, "credential-store")?;
    }
    Ok(())
}

fn open_private_regular(
    path: &Path,
    purpose: &str,
) -> Result<Option<(std::fs::File, std::fs::Metadata)>> {
    #[cfg(unix)]
    let opened = {
        use std::os::unix::fs::OpenOptionsExt;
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
            return Err(error)
                .with_context(|| format!("failed to open {purpose} {}", path.display()));
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to inspect {purpose} {}", path.display()))?;
    if !metadata.is_file() {
        bail!("{purpose} {} is not a regular file", path.display());
    }
    Ok(Some((file, metadata)))
}

fn read_private_file_bounded_with_metadata_check(
    path: &Path,
    purpose: &str,
    maximum_bytes: u64,
    metadata_check: impl FnOnce(&std::fs::Metadata) -> Result<()>,
) -> Result<Option<Vec<u8>>> {
    use std::io::Read;

    let Some((file, metadata)) = open_private_regular(path, purpose)? else {
        return Ok(None);
    };
    // Security checks consume metadata from the exact no-follow descriptor
    // that will be read. A path lookup here would reopen a substitution race.
    metadata_check(&metadata)?;
    if metadata.len() > maximum_bytes {
        bail!(
            "{purpose} {} is {} bytes; maximum is {} bytes",
            path.display(),
            metadata.len(),
            maximum_bytes
        );
    }

    // Metadata can race a non-cooperating writer. The `take + 1` bound keeps
    // the allocation bounded and detects growth after the metadata check.
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(maximum_bytes + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {purpose} {}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum_bytes {
        bail!(
            "{purpose} {} grew beyond the {}-byte maximum while reading",
            path.display(),
            maximum_bytes
        );
    }
    Ok(Some(bytes))
}

fn read_private_file_bounded(
    path: &Path,
    purpose: &str,
    maximum_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    read_private_file_bounded_with_metadata_check(path, purpose, maximum_bytes, |_| Ok(()))
}

/// Bounded, no-follow private TOML read for editor scratch validation and
/// read-only command previews.  Authoritative mutations still use
/// [`mutate_private_config_file`], which performs this read only after locking.
pub(crate) fn read_private_config_text_bounded(
    path: &Path,
    purpose: &str,
) -> Result<Option<String>> {
    read_private_file_bounded(path, purpose, PRIVATE_CONFIG_MAX_BYTES)?
        .map(|bytes| {
            String::from_utf8(bytes)
                .with_context(|| format!("{purpose} {} is not UTF-8", path.display()))
        })
        .transpose()
}

/// Shared strict decode for the durable credential store: JSON parse plus the
/// R-021 typed future-schema refusal, so no strict reader can interpret (or
/// let a mutation rewrite) a file owned by a newer writer.
fn decode_credentials_store(bytes: &[u8], path: &Path) -> Result<CredentialsStore> {
    let store: CredentialsStore = serde_json::from_slice(bytes)
        .with_context(|| format!("credential store {} is malformed JSON", path.display()))?;
    refuse_future_schema("credential store", store.schema, CREDENTIALS_STORE_SCHEMA)
        .with_context(|| format!("refusing credential store {}", path.display()))?;
    Ok(store)
}

fn load_credentials_strict(path: &Path) -> Result<CredentialsStore> {
    let Some(bytes) =
        read_private_file_bounded(path, "credential store", CREDENTIALS_STORE_MAX_BYTES)?
    else {
        return Ok(CredentialsStore::default());
    };
    decode_credentials_store(&bytes, path)
}

#[cfg(unix)]
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
fn validate_reserved_credential_store_metadata(
    path: &Path,
    metadata: &std::fs::Metadata,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let effective_uid = unsafe { libc::geteuid() };
    if metadata.uid() != effective_uid {
        bail!(
            "reserved-capacity credential store {} is owned by uid {}; expected effective uid {}",
            path.display(),
            metadata.uid(),
            effective_uid
        );
    }

    let mode = metadata.mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "reserved-capacity credential store {} has mode {mode:03o}; group and other permissions must be absent (use chmod 600 or a stricter owner-only mode)",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
fn validate_reserved_credential_store_metadata(
    _path: &Path,
    _metadata: &std::fs::Metadata,
) -> Result<()> {
    // Linux and macOS are the shipped platforms and enforce descriptor-bound
    // UID/mode custody. Other targets retain the existing no-follow/type/size
    // contract rather than claiming a Unix ownership model they cannot prove.
    Ok(())
}

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
fn load_credentials_strict_for_reserved_startup(path: &Path) -> Result<CredentialsStore> {
    let Some(bytes) = read_private_file_bounded_with_metadata_check(
        path,
        "credential store",
        CREDENTIALS_STORE_MAX_BYTES,
        |metadata| validate_reserved_credential_store_metadata(path, metadata),
    )?
    else {
        return Ok(CredentialsStore::default());
    };
    decode_credentials_store(&bytes, path)
}

fn write_private_file_atomic_with_options(
    path: &Path,
    temp_path: &Path,
    bytes: &[u8],
    maximum_bytes: u64,
    purpose: &str,
    crash_after_temp_sync: Option<(&'static str, i32)>,
) -> Result<()> {
    use std::io::Write;

    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum_bytes {
        bail!(
            "refusing to write {purpose} {} larger than {} bytes",
            path.display(),
            maximum_bytes
        );
    }

    let write_result = (|| -> Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(temp_path)
                .with_context(|| {
                    format!(
                        "failed to create {purpose} temp file {}",
                        temp_path.display()
                    )
                })?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(temp_path)
            .with_context(|| {
                format!(
                    "failed to create {purpose} temp file {}",
                    temp_path.display()
                )
            })?;

        #[cfg(test)]
        if let Some(created_marker) = std::env::var_os("THROTTLE_DEF388_CONFIG_TEMP_CREATED_MARKER")
        {
            let release_marker = std::env::var_os("THROTTLE_DEF388_CONFIG_TEMP_RELEASE_MARKER")
                .context("missing config-temp release marker for creation-time privacy detector")?;
            std::fs::write(&created_marker, b"created").with_context(|| {
                format!(
                    "failed to write config-temp creation marker {}",
                    Path::new(&created_marker).display()
                )
            })?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !Path::new(&release_marker).exists() {
                if std::time::Instant::now() >= deadline {
                    bail!(
                        "timed out waiting for config-temp release marker {}",
                        Path::new(&release_marker).display()
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }

        file.write_all(bytes).with_context(|| {
            format!(
                "failed to write {purpose} temp file {}",
                temp_path.display()
            )
        })?;
        file.sync_all().with_context(|| {
            format!("failed to sync {purpose} temp file {}", temp_path.display())
        })?;
        #[cfg(test)]
        if let Some((environment, exit_code)) = crash_after_temp_sync {
            if std::env::var_os(environment).is_some() {
                // Detector-only abrupt exit: skip every destructor and cleanup
                // after the durable-temp / pre-rename production prefix.
                std::process::exit(exit_code);
            }
        }
        #[cfg(not(test))]
        let _ = crash_after_temp_sync;

        drop(file);
        std::fs::rename(temp_path, path).with_context(|| {
            format!(
                "failed to atomically replace {purpose} {} from {}",
                path.display(),
                temp_path.display()
            )
        })?;
        Ok(())
    })();

    if write_result.is_err() {
        // Never disturb the predecessor. Cleanup is best-effort because the
        // original write error is the actionable result and a temp path could
        // deliberately be a directory in a sabotage test.
        if std::fs::remove_file(temp_path).is_ok() {
            let _ = sync_parent_directory(temp_path, &format!("{purpose} failed-write cleanup"));
        }
    }
    write_result?;

    // The rename is atomic for observers; syncing its parent makes the
    // directory entry durable across power loss as well. A sync failure is
    // returned even though the rename is already visible: callers must not
    // mistake an unconfirmed durable commit for success.
    sync_parent_directory(path, &format!("{purpose} after rename"))
}

/// Write one owner-only private file with an atomic replacement.
///
/// Callers must hold their own mutation lock when multiple writers can
/// update the same path. The parent directory must already be private.
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let temp_path = path.with_file_name(format!(
        ".{}.pending",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("private-state")
    ));
    write_private_file_atomic_with_options(
        path,
        &temp_path,
        bytes,
        PRIVATE_CONFIG_MAX_BYTES,
        "private file",
        None,
    )
}

fn write_credentials_atomic(path: &Path, store: &CredentialsStore) -> Result<()> {
    write_credentials_atomic_with_temp(path, &credential_temp_path(path), store)
}

fn write_credentials_atomic_with_temp(
    path: &Path,
    temp_path: &Path,
    store: &CredentialsStore,
) -> Result<()> {
    let json = serde_json::to_vec_pretty(store)?;
    write_private_file_atomic_with_options(
        path,
        temp_path,
        &json,
        CREDENTIALS_STORE_MAX_BYTES,
        "credential store",
        Some(("THROTTLE_DEF381_EXIT_AFTER_CREDENTIAL_TEMP_SYNC", 87)),
    )?;

    // On Windows, restrict the file to the current user via icacls (best-effort).
    #[cfg(windows)]
    {
        if let Some(path_str) = path.to_str() {
            let username = std::env::var("USERNAME").unwrap_or_default();
            if !username.is_empty() {
                let _ = throttle_base::ordinary_child_command("icacls")
                    .arg(path_str)
                    .arg("/inheritance:r")
                    .arg("/grant:r")
                    .arg(format!("{username}:F"))
                    .status();
            }
        }
    }
    Ok(())
}

/// Stable staging name for lock-owned config mutations. A successor reclaims
/// exactly this name after an abrupt publication exit; no directory scan is
/// needed and unrelated files are never candidates for deletion.
pub(crate) fn private_config_pending_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("config.toml"));
    name.push(".pending");
    path.with_file_name(name)
}

/// A second bounded name keeps publication separate from staging. The staged
/// file handle remains open while this hard-link anchor is created and checked,
/// so shipped-Unix publication can prove that the source still names the exact
/// private inode whose bytes were written and synced.
pub(crate) fn private_config_publish_anchor_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("config.toml"));
    name.push(".publish-anchor");
    path.with_file_name(name)
}

/// One released Codex reconciliation path used this deterministic name without
/// a lock or exclusive creation. It is one member of the bounded adopted-name
/// set below, not the sole residue understood by the current owner.
pub(crate) fn legacy_codex_config_temp_path(path: &Path) -> PathBuf {
    path.with_extension("codex-reconcile.tmp")
}

fn private_config_named_scratch_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("config.toml"));
    name.push(suffix);
    path.with_file_name(name)
}

pub(crate) fn private_config_edit_scratch_path(path: &Path) -> PathBuf {
    private_config_named_scratch_path(path, ".edit-scratch")
}

pub(crate) fn private_config_validation_scratch_path(path: &Path) -> PathBuf {
    private_config_named_scratch_path(path, ".validation-scratch")
}

/// Create one noncanonical editor/validator scratch inode privately from
/// birth.  The caller owns the private-config lock, and the stable name lets a
/// successor reclaim an abrupt-exit residue without scanning the directory.
pub(crate) fn write_private_config_scratch(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;

    if u64::try_from(text.len()).unwrap_or(u64::MAX) > PRIVATE_CONFIG_MAX_BYTES {
        bail!(
            "refusing private configuration scratch {} larger than {} bytes",
            path.display(),
            PRIVATE_CONFIG_MAX_BYTES
        );
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| {
                format!(
                    "failed to create private configuration scratch {}",
                    path.display()
                )
            })?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| {
            format!(
                "failed to create private configuration scratch {}",
                path.display()
            )
        })?;
    file.write_all(text.as_bytes()).with_context(|| {
        format!(
            "failed to write private configuration scratch {}",
            path.display()
        )
    })?;
    file.sync_all().with_context(|| {
        format!(
            "failed to sync private configuration scratch {}",
            path.display()
        )
    })
}

pub(crate) fn remove_private_config_scratch(path: &Path) -> Result<()> {
    reclaim_private_temp_residue(path, "private configuration scratch")
}

// Backup suffix and the two recovery labels used by the private config writer.
// Every migration backup must participate in both lineage replay and cleanup.
const CONFIG_MIGRATION_BACKUPS: [(&str, &str, &str); 4] = [
    (
        "toml.bak-inline-secrets",
        "inline-backup-pending",
        "inline-backup-publish-anchor",
    ),
    (
        "toml.bak-pre-v6",
        "pre-v6-backup-pending",
        "pre-v6-backup-publish-anchor",
    ),
    (
        "toml.bak-pre-v5",
        "pre-v5-backup-pending",
        "pre-v5-backup-publish-anchor",
    ),
    (
        "toml.bak-pre-v4",
        "pre-v4-backup-pending",
        "pre-v4-backup-publish-anchor",
    ),
];

/// Every additional deterministic whole-config or scratch name adopted by the
/// private-config owner. The set includes released-writer residues and current
/// backup/scratch recovery names. Active config staging and publish-anchor names
/// are handled separately; recovery never scans a directory or uses a glob.
fn legacy_private_config_temp_paths(path: &Path) -> Vec<(&'static str, PathBuf)> {
    let mut paths = vec![
        ("codex-reconcile", legacy_codex_config_temp_path(path)),
        (
            "shannon-gateway",
            path.with_extension("shannon-gateway.tmp"),
        ),
        ("generic-atomic", path.with_extension("tmp")),
        ("migration", path.with_extension("toml.tmp")),
        ("edit-scratch", private_config_edit_scratch_path(path)),
        (
            "validation-scratch",
            private_config_validation_scratch_path(path),
        ),
    ];
    for (suffix, pending_label, anchor_label) in CONFIG_MIGRATION_BACKUPS {
        let backup = path.with_extension(suffix);
        paths.push((pending_label, private_config_pending_path(&backup)));
        paths.push((anchor_label, private_config_publish_anchor_path(&backup)));
    }
    paths
}

#[cfg(test)]
pub(crate) fn private_config_lock_path(path: &Path) -> PathBuf {
    private_file_lock_path(path)
}

#[cfg(test)]
std::thread_local! {
    static PRIVATE_CONFIG_FAULT_OPERATIONS: std::cell::RefCell<Vec<String>> = const {
        std::cell::RefCell::new(Vec::new())
    };
    static PRIVATE_CONFIG_OPERATION_LOG: std::cell::RefCell<Vec<String>> = const {
        std::cell::RefCell::new(Vec::new())
    };
    static PRIVATE_CONFIG_SOURCE_SUBSTITUTION: std::cell::RefCell<Option<PrivateConfigSourceSubstitution>> = const {
        std::cell::RefCell::new(None)
    };
}

#[cfg(test)]
struct PrivateConfigSourceSubstitution {
    operation: String,
    bytes: Vec<u8>,
    mode: u32,
}

#[cfg(test)]
pub(crate) fn set_private_config_fault_operation(operation: Option<&str>) {
    let operations = operation.into_iter().map(ToOwned::to_owned).collect();
    PRIVATE_CONFIG_FAULT_OPERATIONS.with(|faults| *faults.borrow_mut() = operations);
}

#[cfg(test)]
pub(crate) fn set_private_config_fault_operations(operations: &[&str]) {
    PRIVATE_CONFIG_FAULT_OPERATIONS.with(|faults| {
        *faults.borrow_mut() = operations
            .iter()
            .map(|operation| (*operation).to_owned())
            .collect();
    });
}

#[cfg(test)]
pub(crate) fn take_private_config_operation_log() -> Vec<String> {
    PRIVATE_CONFIG_OPERATION_LOG.with(|log| std::mem::take(&mut *log.borrow_mut()))
}

#[cfg(test)]
fn set_private_config_source_substitution(operation: Option<&str>, bytes: Vec<u8>, mode: u32) {
    PRIVATE_CONFIG_SOURCE_SUBSTITUTION.with(|substitution| {
        *substitution.borrow_mut() = operation.map(|operation| PrivateConfigSourceSubstitution {
            operation: operation.to_owned(),
            bytes,
            mode,
        });
    });
}

/// A test fault checkpoint around one real private-config filesystem
/// operation.  Production builds compile this to a no-op; tests can fail one
/// named prefix while retaining the production read/write/rename/link code.
fn private_config_operation(operation: &str) -> Result<()> {
    #[cfg(test)]
    {
        PRIVATE_CONFIG_OPERATION_LOG.with(|log| log.borrow_mut().push(operation.to_owned()));
        let should_fail = PRIVATE_CONFIG_FAULT_OPERATIONS.with(|faults| {
            let mut faults = faults.borrow_mut();
            faults
                .iter()
                .position(|fault| fault == operation)
                .map(|index| faults.remove(index))
                .is_some()
        });
        if should_fail {
            bail!("injected private-config fault at operation `{operation}`");
        }
    }
    #[cfg(not(test))]
    let _ = operation;
    Ok(())
}

/// Detector-only source substitution at the last production boundary before
/// publication. The hook replaces the actual publish anchor, rather than a
/// synthetic fixture path, so removing either the inode check or the hook call
/// makes the detector publish attacker-shaped bytes and turn red.
fn private_config_source_substitution_hook(operation: &str, source: &Path) -> Result<()> {
    private_config_operation(operation)?;
    #[cfg(test)]
    {
        use std::io::Write as _;

        let substitution = PRIVATE_CONFIG_SOURCE_SUBSTITUTION.with(|configured| {
            let mut configured = configured.borrow_mut();
            if configured
                .as_ref()
                .is_some_and(|candidate| candidate.operation == operation)
            {
                configured.take()
            } else {
                None
            }
        });
        if let Some(substitution) = substitution {
            std::fs::remove_file(source).with_context(|| {
                format!(
                    "failed to remove private-config publication source {} for substitution detector",
                    source.display()
                )
            })?;
            #[cfg(unix)]
            let mut replacement = {
                use std::os::unix::fs::OpenOptionsExt as _;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open(source)?
            };
            #[cfg(not(unix))]
            let mut replacement = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(source)?;
            replacement.write_all(&substitution.bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                replacement.set_permissions(std::fs::Permissions::from_mode(substitution.mode))?;
            }
            #[cfg(not(unix))]
            let _ = substitution.mode;
            replacement.sync_all()?;
        }
    }
    #[cfg(not(test))]
    let _ = source;
    Ok(())
}

/// Prove that a lock-owned pathname still names the exact staged inode. Linux
/// and macOS both expose stable device/inode identity and creation mode through
/// `MetadataExt`; these are the shipped-Unix guarantees. Non-Unix builds retain
/// the prior process-local regular-file check without claiming cross-process
/// source identity or creation-time 0600.
fn verify_private_config_publication_inode(
    source: &Path,
    staged: &std::fs::File,
    role: &str,
) -> Result<()> {
    let expected = staged.metadata().with_context(|| {
        format!(
            "failed to inspect staged private configuration for {role} {}",
            source.display()
        )
    })?;
    let actual = std::fs::symlink_metadata(source).with_context(|| {
        format!(
            "failed to inspect private configuration {role} {}",
            source.display()
        )
    })?;
    if !expected.is_file() || !actual.is_file() {
        bail!(
            "private configuration {role} {} is not a regular file",
            source.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let expected_mode = expected.mode() & 0o777;
        let actual_mode = actual.mode() & 0o777;
        if expected.dev() != actual.dev() || expected.ino() != actual.ino() {
            bail!(
                "private configuration {role} {} was source-substituted: staged device/inode {}/{} mode {:03o}, pathname device/inode {}/{} mode {:03o}",
                source.display(),
                expected.dev(),
                expected.ino(),
                expected_mode,
                actual.dev(),
                actual.ino(),
                actual_mode
            );
        }
        if expected_mode != 0o600 || actual_mode != 0o600 {
            bail!(
                "private configuration {role} {} is not private on shipped Unix: staged mode {:03o}, pathname mode {:03o}",
                source.display(),
                expected_mode,
                actual_mode
            );
        }
    }
    Ok(())
}

/// Create one hard link to the staged inode. Linux resolves the procfs magic
/// link with `linkat(AT_SYMLINK_FOLLOW)`, rooting the operation in the live file
/// descriptor rather than either mutable staging pathname. macOS has no
/// link/rename-from-fd primitive; its branch links the immediately-created
/// staging name and the caller verifies the resulting anchor against the still-
/// open descriptor before proceeding. Both shipped platforms verify again at
/// the canonical name before success.
#[cfg(target_os = "linux")]
fn link_staged_private_config_inode(
    staged: &std::fs::File,
    _checked_source: &Path,
    destination: &Path,
    role: &str,
) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let descriptor_path = std::ffi::CString::new(format!("/proc/self/fd/{}", staged.as_raw_fd()))?;
    let destination_path = std::ffi::CString::new(destination.as_os_str().as_bytes())?;
    let status = unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            descriptor_path.as_ptr(),
            libc::AT_FDCWD,
            destination_path.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to link staged private configuration descriptor as {role} {}",
                destination.display()
            )
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn link_staged_private_config_inode(
    _staged: &std::fs::File,
    checked_source: &Path,
    destination: &Path,
    role: &str,
) -> Result<()> {
    std::fs::hard_link(checked_source, destination).with_context(|| {
        format!(
            "failed to link staged private configuration {} as {role} {}",
            checked_source.display(),
            destination.display()
        )
    })
}

fn sync_private_config_parent(path: &Path, operation: &str, context: &str) -> Result<()> {
    private_config_operation(operation)?;
    sync_parent_directory(path, context)
}

fn reclaim_private_config_residue(
    residue: &Path,
    label: &str,
    unlink_operation: &str,
    sync_operation: &str,
) -> Result<()> {
    private_config_operation(unlink_operation)?;
    match std::fs::remove_file(residue) {
        Ok(()) => sync_private_config_parent(
            residue,
            sync_operation,
            &format!("private configuration {label} cleanup"),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "failed to reclaim private configuration {label} residue {}",
                residue.display()
            )
        }),
    }
}

fn compose_private_config_cleanup_error(
    primary: anyhow::Error,
    cleanup: Result<()>,
) -> anyhow::Error {
    match cleanup {
        Ok(()) => primary,
        Err(cleanup) => primary.context(format!(
            "private-config failed-write cleanup also failed: {cleanup:#}"
        )),
    }
}

fn cleanup_failed_private_config_write(temp_path: &Path, anchor_path: &Path) -> Result<()> {
    let anchor_cleanup = reclaim_private_config_residue(
        anchor_path,
        "failed-write publish anchor",
        "failed-write-anchor-unlink",
        "failed-write-anchor-parent-sync",
    );
    let pending_cleanup = reclaim_private_config_residue(
        temp_path,
        "failed-write pending",
        "failed-write-unlink",
        "failed-write-parent-sync",
    );
    match (anchor_cleanup, pending_cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(anchor), Ok(())) => Err(anchor),
        (Ok(()), Err(pending)) => Err(pending),
        (Err(anchor), Err(pending)) => Err(anchor.context(format!(
            "private-config pending cleanup also failed: {pending:#}"
        ))),
    }
}

/// Publish one complete private configuration. On shipped Unix, the staged
/// inode is 0600 from creation, remains open through publication, and is checked
/// by device/inode identity at its pending name, same-directory publish anchor,
/// and canonical name. Existing state is replaced by renaming the checked
/// anchor; exact-missing creation hard-links the staged inode without clobbering
/// a racing winner (descriptor-rooted on Linux, checked-anchor-rooted on
/// macOS). Both bounded owned names are reclaimed by this attempt or its
/// successor. On shipped Unix every visible directory transition is synced
/// before success; non-Unix makes no host-crash durability claim.
fn write_private_config_atomic(
    path: &Path,
    temp_path: &Path,
    bytes: &[u8],
    create_only: bool,
) -> Result<()> {
    use std::io::Write;

    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > PRIVATE_CONFIG_MAX_BYTES {
        bail!(
            "refusing to write private configuration {} larger than {} bytes",
            path.display(),
            PRIVATE_CONFIG_MAX_BYTES
        );
    }

    let anchor_path = private_config_publish_anchor_path(path);
    let published = (|| -> Result<std::fs::File> {
        private_config_operation("temp-create")?;
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(temp_path)
                .with_context(|| {
                    format!(
                        "failed to create private configuration temp file {}",
                        temp_path.display()
                    )
                })?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(temp_path)
            .with_context(|| {
                format!(
                    "failed to create private configuration temp file {}",
                    temp_path.display()
                )
            })?;

        // Bind the source identity before writing or yielding to any detector
        // pause. If a non-cooperating writer later replaces `.pending`, this
        // same-directory hard link still names the exact open inode.
        private_config_operation("anchor-link")?;
        link_staged_private_config_inode(&file, temp_path, &anchor_path, "publish anchor")?;
        verify_private_config_publication_inode(&anchor_path, &file, "newborn publish anchor")?;
        sync_private_config_parent(
            &anchor_path,
            "anchor-parent-sync",
            "private configuration publish-anchor creation",
        )?;

        #[cfg(test)]
        if let Some(created_marker) = std::env::var_os("THROTTLE_DEF388_CONFIG_TEMP_CREATED_MARKER")
        {
            let release_marker = std::env::var_os("THROTTLE_DEF388_CONFIG_TEMP_RELEASE_MARKER")
                .context("missing config-temp release marker for creation-time privacy detector")?;
            std::fs::write(&created_marker, b"created").with_context(|| {
                format!(
                    "failed to write config-temp creation marker {}",
                    Path::new(&created_marker).display()
                )
            })?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !Path::new(&release_marker).exists() {
                if std::time::Instant::now() >= deadline {
                    bail!(
                        "timed out waiting for config-temp release marker {}",
                        Path::new(&release_marker).display()
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }

        private_config_operation("temp-write")?;
        file.write_all(bytes).with_context(|| {
            format!(
                "failed to write private configuration temp file {}",
                temp_path.display()
            )
        })?;
        private_config_operation("temp-file-sync")?;
        file.sync_all().with_context(|| {
            format!(
                "failed to sync private configuration temp file {}",
                temp_path.display()
            )
        })?;
        #[cfg(test)]
        if std::env::var_os("THROTTLE_DEF388_EXIT_AFTER_CONFIG_TEMP_SYNC").is_some() {
            std::process::exit(88);
        }
        verify_private_config_publication_inode(temp_path, &file, "pending source")?;
        verify_private_config_publication_inode(&anchor_path, &file, "publish anchor")?;

        if create_only {
            #[cfg(test)]
            if let Some(marker) =
                std::env::var_os("THROTTLE_DEF388_CONFIG_BEFORE_CREATE_LINK_MARKER")
            {
                let release =
                    std::env::var_os("THROTTLE_DEF388_CONFIG_BEFORE_CREATE_LINK_RELEASE_MARKER")
                        .context("missing create-link release marker")?;
                std::fs::write(&marker, b"ready")?;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !Path::new(&release).exists() {
                    if std::time::Instant::now() >= deadline {
                        bail!("timed out waiting for create-link release marker");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            private_config_source_substitution_hook(
                "before-create-source-publication",
                &anchor_path,
            )?;
            verify_private_config_publication_inode(&anchor_path, &file, "create publish anchor")?;
            #[cfg(test)]
            private_config_source_substitution_hook(
                "after-create-source-verification",
                &anchor_path,
            )?;
            private_config_operation("create-link")?;
            link_staged_private_config_inode(
                &file,
                &anchor_path,
                path,
                "create-only canonical configuration",
            )?;
        } else {
            private_config_source_substitution_hook(
                "before-replace-source-publication",
                &anchor_path,
            )?;
            verify_private_config_publication_inode(
                &anchor_path,
                &file,
                "replacement publish anchor",
            )?;
            // Linux and macOS expose no rename-over-existing primitive rooted
            // in a regular-file descriptor. The anchor is descriptor-linked
            // on Linux and immediately descriptor-verified on both shipped
            // platforms; released writers know `.pending`, not this name. A
            // targeted same-UID process with parent-directory write authority
            // can still exchange the anchor in this final check-to-rename
            // interval, just as it can replace the canonical entry after this
            // function returns. That actor is outside the supported threat
            // claim. The post-rename descriptor check below remains mandatory:
            // a substituted or non-private inode can never be reported as a
            // successful publication by this transaction.
            private_config_operation("replace-rename")?;
            std::fs::rename(&anchor_path, path).with_context(|| {
                format!(
                    "failed to atomically replace private configuration {} from {}",
                    path.display(),
                    anchor_path.display()
                )
            })?;
        }
        verify_private_config_publication_inode(path, &file, "published canonical")?;
        Ok(file)
    })();

    let staged = match published {
        Ok(staged) => staged,
        Err(primary) => {
            return Err(compose_private_config_cleanup_error(
                primary,
                cleanup_failed_private_config_write(temp_path, &anchor_path),
            ));
        }
    };

    sync_private_config_parent(
        path,
        "publish-parent-sync",
        "private configuration after publication",
    )?;
    if create_only {
        reclaim_private_config_residue(
            &anchor_path,
            "create publish anchor",
            "create-anchor-unlink",
            "create-anchor-parent-sync",
        )?;
    }
    let (pending_unlink, pending_sync) = if create_only {
        ("create-pending-unlink", "create-pending-parent-sync")
    } else {
        ("replace-pending-unlink", "replace-pending-parent-sync")
    };
    reclaim_private_config_residue(temp_path, "published pending", pending_unlink, pending_sync)?;
    // This is the last fallible source-authority check before returning success.
    // A non-cooperating same-UID writer can replace any user-owned file after
    // return, but it cannot make this transaction report a substituted or
    // non-private canonical inode as its own successful publication.
    verify_private_config_publication_inode(path, &staged, "committed canonical")?;
    Ok(())
}

/// Run a complete private-config read/modify/write transaction. The current
/// bytes are opened no-follow and reloaded only after the process and Unix
/// kernel locks are owned. `None` means the mutation is already satisfied and
/// avoids replacing the inode. On shipped Unix, a replacement is born 0600,
/// file-synced, exact-inode checked through its bounded anchor, atomically
/// published, and parent-directory-synced before success is returned. Non-Unix
/// builds retain process-local serialization without claiming those host-crash
/// or creation-time-mode guarantees.
pub(crate) fn mutate_private_config_file<T>(
    path: &Path,
    mutation: impl FnOnce(Option<&str>) -> Result<(T, Option<String>)>,
) -> Result<T> {
    let _guard = PrivateFileMutationGuard::acquire_for(path, "private configuration")?;
    // Recovery is intentionally unconditional.  A prior rename/link or unlink
    // may have become visible before its directory fsync failed; this fence
    // repairs that state before an already-satisfied retry can report success.
    sync_private_config_parent(
        path,
        "recovery-parent-sync",
        "private configuration recovery",
    )?;
    let pending = private_config_pending_path(path);
    let inode_anchor = private_config_publish_anchor_path(path);
    for (label, residue) in legacy_private_config_temp_paths(path) {
        reclaim_private_config_residue(
            &residue,
            label,
            &format!("legacy-{label}-unlink"),
            &format!("legacy-{label}-parent-sync"),
        )?;
    }
    reclaim_private_config_residue(
        &inode_anchor,
        "publish anchor",
        "anchor-unlink",
        "anchor-parent-sync",
    )?;
    reclaim_private_config_residue(&pending, "pending", "pending-unlink", "pending-parent-sync")?;

    let bytes = read_private_file_bounded(path, "private configuration", PRIVATE_CONFIG_MAX_BYTES)?;
    let text = bytes
        .as_deref()
        .map(|bytes| {
            std::str::from_utf8(bytes)
                .with_context(|| format!("private configuration {} is not UTF-8", path.display()))
        })
        .transpose()?;
    let (output, replacement) = mutation(text)?;
    if let Some(replacement) = replacement {
        if text == Some(replacement.as_str()) {
            return Ok(output);
        }
        // Validate the exact owned successor rather than reopening `path`.
        // Keeping this check in the sole publication owner makes it impossible
        // for an individual production writer to publish bytes that only its
        // narrower TOML/inventory parser accepted.  In particular, migration
        // and account attachment still perform their operation-specific
        // checks, while this final gate applies the complete normal-loader
        // contract before any rename or credential side effect can occur.
        load_config_text(path, &replacement).with_context(|| {
            format!(
                "private configuration successor {} failed normal-loader validation",
                path.display()
            )
        })?;
        // DEF-388 PRIVATE_CONFIG_LOW_LEVEL_PUBLICATION: canonical-owner
        write_private_config_atomic(path, &pending, replacement.as_bytes(), bytes.is_none())?;
    }
    Ok(output)
}

/// Async private-config owner.  Lock waits, bounded reads/parsing, file sync,
/// and publication all run on a blocking worker rather than a Tokio executor
/// worker.
pub(crate) async fn mutate_private_config_file_async<T, F>(path: PathBuf, mutation: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(Option<&str>) -> Result<(T, Option<String>)> + Send + 'static,
{
    // DEF-388 PRIVATE_CONFIG_OWNER_ENTRY: async-delegation
    tokio::task::spawn_blocking(move || mutate_private_config_file(&path, mutation))
        .await
        .context("private-configuration mutation worker failed")?
}

impl CredentialsStore {
    pub fn load() -> Self {
        // Keep the historical best-effort semantics for read-only startup and
        // status paths, while still bounding attacker-shaped input. Mutation
        // paths use the strict variant below and never overwrite unreadable
        // state with an empty store.
        load_credentials_strict(&active_credentials_path()).unwrap_or_default()
    }

    /// Strict bounded read used only by reserved-capacity startup before it
    /// proves that the two fixed upstream keys are absent from generic local
    /// custody. A genuinely absent file is an empty store; every open, inode,
    /// size, read, or JSON failure is an explicit startup refusal. On shipped
    /// Unix platforms the opened descriptor must also be owned by the daemon's
    /// effective UID and have no group/other permission bits. Owner-only 0400
    /// and similarly stricter modes remain valid; this read-only proof never
    /// chmods or otherwise repairs predecessor state.
    ///
    /// The explicit path keeps the production composition root and isolated
    /// detector on the same reader without changing legacy best-effort call
    /// sites or mutating the store.
    #[cfg(feature = "sqlite")]
    pub(crate) fn load_strict_for_reserved_startup_at(path: &Path) -> Result<Self> {
        load_credentials_strict_for_reserved_startup(path)
    }

    /// Serialize one complete read-modify-write transaction. The store is
    /// reloaded only after both mutation locks are held; the caller therefore
    /// edits the latest committed state and unrelated account keys survive.
    pub fn mutate<T>(mutation: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        Self::mutate_path(&active_credentials_path(), mutation)
    }

    /// Async owner for runtime mutation paths. File reads, JSON work, kernel
    /// lock waits, fsync, and rename all stay off Tokio's executor workers.
    pub async fn mutate_async<T, F>(mutation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Self) -> Result<T> + Send + 'static,
    {
        tokio::task::spawn_blocking(move || Self::mutate(mutation))
            .await
            .context("credential-store mutation worker failed")?
    }

    /// Strict asynchronous read used by credential-rotation authorities.
    ///
    /// Startup/status callers intentionally retain [`Self::load`]'s historical
    /// best-effort behavior. A refresh owner cannot: treating malformed or
    /// unreadable durable state as an empty store would let it overwrite a
    /// newer credential after acquiring the cross-process refresh lock.
    /// One strict read of the active credential store on the caller's
    /// thread, for a caller that already does its own blocking file work
    /// under a custody lock. Async callers use [`Self::load_strict_async`].
    pub fn load_strict() -> Result<Self> {
        load_credentials_strict(&active_credentials_path())
    }

    pub async fn load_strict_async() -> Result<Self> {
        tokio::task::spawn_blocking(|| load_credentials_strict(&active_credentials_path()))
            .await
            .context("credential-store read worker failed")?
    }

    pub fn mutate_path<T>(path: &Path, mutation: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let _guard = PrivateFileMutationGuard::acquire(path)?;
        reclaim_credential_temp_residues(path)?;
        let mut store = load_credentials_strict(path)?;
        let output = mutation(&mut store)?;
        // Writers stamp the current pin (R-021): the serialized bytes are the
        // complete current struct shape, so the stamp is correct even when a
        // predecessor stamp was older.
        store.schema = CREDENTIALS_STORE_SCHEMA;
        write_credentials_atomic(path, &store)?;
        Ok(output)
    }

    /// Every credential currently held by the generic local store, regardless
    /// of whether this config references it. Reserved-capacity startup uses
    /// this read-only view to prove that one of its fixed upstream keys has not
    /// already escaped into generic routing custody. Names are deliberately
    /// omitted: the comparison is over redacted keyed identities only.
    #[cfg(feature = "sqlite")]
    pub(crate) fn credentials(&self) -> impl Iterator<Item = &Credential> {
        self.accounts
            .values()
            .chain(self.pools.values().flat_map(|pool| pool.values()))
    }

    pub fn get(&self, pool: PoolKind, name: &str) -> Option<Credential> {
        if pool == PoolKind::Legacy {
            self.accounts.get(name).cloned()
        } else {
            self.pools
                .get(pool.as_str())
                .and_then(|m| m.get(name))
                .cloned()
        }
    }

    /// Resolve a `pool/name` (or bare) key without mutating it. Uses the same
    /// pre-native-pool fallback as [`Self::get_mut_resolved`].
    pub fn get_resolved(&self, resolved_name: &str) -> Option<&Credential> {
        if let Some((pool, name)) = resolved_name.split_once('/') {
            if matches!(
                pool,
                "claude" | "codex" | "kimi" | "deepseek" | "muse-code" | "zai"
            ) {
                if let Some(found) = self.pools.get(pool).and_then(|m| m.get(name)) {
                    return Some(found);
                }
            }
        }
        self.accounts.get(resolved_name)
    }

    pub fn insert(&mut self, pool: PoolKind, name: String, credential: Credential) {
        if pool == PoolKind::Legacy {
            self.accounts.insert(name, credential);
        } else {
            self.pools
                .entry(pool.as_str().to_owned())
                .or_default()
                .insert(name, credential);
        }
    }

    pub fn insert_resolved(&mut self, resolved_name: String, credential: Credential) {
        if let Some((prefix, name)) = resolved_name.split_once('/') {
            let pool = match prefix {
                "claude" => Some(PoolKind::Claude),
                "codex" => Some(PoolKind::Codex),
                "kimi" => Some(PoolKind::Kimi),
                "deepseek" => Some(PoolKind::DeepSeek),
                "muse-code" => Some(PoolKind::MuseCode),
                "zai" => Some(PoolKind::Zai),
                _ => None,
            };
            if let Some(pool) = pool {
                self.insert(pool, name.to_owned(), credential);
                return;
            }
        }
        self.insert(PoolKind::Legacy, resolved_name, credential);
    }

    /// Resolve a `pool/name` (or bare) key to a mutable credential.
    ///
    /// Falls back to the flat legacy map when the pool-qualified lookup misses,
    /// rather than returning `None`. That fallback is load-bearing for MIGRATION,
    /// not tidiness: a credential written before its pool existed sits in the flat
    /// map under the whole `pool/name` string, and a miss here does not fail
    /// loudly — the caller mints a replacement. For Kimi that means a fresh
    /// `X-Msh-Device-Id`, and therefore a burned vendor device slot, on every
    /// restart. `test_device_id_write_and_read_paths_agree_for_every_kimi_spelling`
    /// pins both spellings for exactly this reason.
    pub fn get_mut_resolved(&mut self, resolved_name: &str) -> Option<&mut Credential> {
        if let Some((pool, name)) = resolved_name.split_once('/') {
            if matches!(
                pool,
                "claude" | "codex" | "kimi" | "deepseek" | "muse-code" | "zai"
            ) {
                if let Some(found) = self.pools.get_mut(pool).and_then(|m| m.get_mut(name)) {
                    return Some(found);
                }
            }
        }
        self.accounts.get_mut(resolved_name)
    }

    pub fn resolved_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.accounts.keys().cloned().collect();
        for (pool, accounts) in &self.pools {
            names.extend(accounts.keys().map(|name| format!("{pool}/{name}")));
        }
        names.sort();
        names
    }

    /// Remove a `pool/name` (or bare) key. Same migration fallback as
    /// [`CredentialsStore::get_mut_resolved`]: without it, `throttle
    /// remove-account` would silently leave a pre-pool credential on disk.
    pub fn remove_resolved(&mut self, resolved_name: &str) -> bool {
        if let Some((pool, name)) = resolved_name.split_once('/') {
            if matches!(
                pool,
                "claude" | "codex" | "kimi" | "deepseek" | "muse-code" | "zai"
            ) && self
                .pools
                .get_mut(pool)
                .and_then(|accounts| accounts.remove(name))
                .is_some()
            {
                return true;
            }
        }
        self.accounts.remove(resolved_name).is_some()
    }
}

/// Cross-process half of one account's OAuth refresh authority.
///
/// The daemon's [`crate::proxy::Runtime`] supplies the in-process async mutex;
/// this guard supplies a crash-released kernel lock so two Throttle processes
/// sharing one credential store cannot rotate the same refresh token at once.
/// Its filename is a SHA-256 digest of the resolved account key: account names
/// cannot escape the private directory and equal keys deterministically meet
/// on the same inode while distinct accounts remain independent.
pub(crate) struct CredentialRefreshGuard {
    #[cfg(unix)]
    file: std::fs::File,
}

#[cfg(unix)]
impl Drop for CredentialRefreshGuard {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;

        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl CredentialRefreshGuard {
    pub(crate) async fn acquire(resolved_name: String) -> Result<Self> {
        tokio::task::spawn_blocking(move || Self::acquire_blocking(&resolved_name))
            .await
            .context("credential-refresh lock worker failed")?
    }

    #[cfg(unix)]
    fn acquire_blocking(resolved_name: &str) -> Result<Self> {
        use sha2::{Digest, Sha256};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        // The refresh WRITE side (DEF-622): the cross-process refresh lock and
        // its parent directory are created NEXT TO the store, so they must
        // resolve the active product's store too — an RC actuator's refresh
        // must not plant a `.credentials.refresh-*.lock` in the deployed
        // product's config dir.
        let credential_path = active_credentials_path();
        create_private_file_parent_durably(&credential_path, "credential refresh")?;
        let digest = hex::encode(Sha256::digest(resolved_name.as_bytes()));
        let lock_path =
            credential_path.with_file_name(format!(".credentials.refresh-{}.lock", &digest[..32]));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&lock_path)
            .with_context(|| {
                format!(
                    "failed to open credential-refresh lock {}",
                    lock_path.display()
                )
            })?;
        if !file.metadata()?.is_file() {
            bail!(
                "credential-refresh lock {} is not a regular file",
                lock_path.display()
            );
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to acquire credential-refresh lock {}",
                    lock_path.display()
                )
            });
        }
        Ok(Self { file })
    }

    #[cfg(not(unix))]
    fn acquire_blocking(_resolved_name: &str) -> Result<Self> {
        Ok(Self {})
    }
}

// ---------------------------------------------------------------------------
// Raw TOML config types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct RawConfig {
    #[serde(default)]
    schema_version: Option<u32>,
    #[serde(default)]
    server: RawServer,
    #[serde(default)]
    accounts: Vec<RawAccount>,
    /// Global model-name mapping: `"claude-sonnet-4-6" = "llama-3.3-70b-versatile"`
    /// Applied when routing Anthropic-format requests to non-Anthropic providers.
    #[serde(default)]
    model_mapping: HashMap<String, String>,
    #[serde(default)]
    api_overflow: Option<RawApiOverflow>,
    #[serde(default)]
    secrets: RawSecrets,
    #[serde(default)]
    pools: RawPools,
    #[serde(default)]
    classifier: RawClassifier,
    #[serde(default)]
    bridge: RawBridge,
    #[serde(default)]
    website: RawWebsite,
    #[serde(default)]
    capacity: RawCapacity,
    #[serde(default)]
    budgets: RawBudgets,
    #[serde(default)]
    context: RawContext,
    /// Schema-v5 local paid-API booking authority. The root remains lax for
    /// fleet compatibility, but this entire money-bearing subtree is strict.
    #[serde(default)]
    reserved_capacity: Option<RawReservedCapacity>,
    /// Explicit public discovery only; no model entitlements are inferred.
    #[serde(default)]
    model_catalog: crate::model_catalog::ModelCatalogConfig,
    /// Explicit provider wire compatibility only; absence preserves caller bytes.
    #[serde(default)]
    profiles: ProviderProfilesConfig,
    /// `[tier_targets]` — legacy Phase-8 decision-register spelling. The
    /// three workload rows are compatibility aliases for one shared latency
    /// objective and must resolve identically.
    #[serde(default)]
    tier_targets: RawTierTargets,
    /// `[router]` (SEC-10, D9): the advisory-estimate switch. Strict, like
    /// the other subtrees the root does not keep lax.
    #[serde(default)]
    router: Option<RawRouter>,
    /// `[inference]` (BEY-7522 wave 1 PR 3): the native route
    /// `hv.inference/1` and its reasoning custody. Strict.
    #[serde(default)]
    inference: Option<RawInference>,
    /// Compatibility tombstone for the removed reconciler goal surface.
    /// Presence is rejected after deserialization with migration guidance.
    #[serde(default)]
    goals: HashMap<String, toml::Value>,
}

/// Raw root `[router]` table (SEC-10, subscription-economics wave E8,
/// decision D9). Every key is refused unless named here, so a misspelt
/// switch can never silently leave the advisory reader in an unintended
/// state.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)] // [router] is strict (D9)
struct RawRouter {
    #[serde(default)]
    advisory_estimates: Option<bool>,
}

/// Resolve `[router]`: absence, an empty table, or an absent key all mean
/// `advisory_estimates = false`.
fn resolve_router(raw: Option<&RawRouter>) -> RouterConfig {
    RouterConfig {
        advisory_estimates: raw
            .and_then(|router| router.advisory_estimates)
            .unwrap_or(false),
    }
}

/// Raw root `[inference]` table (BEY-7522 wave 1 PR 3). Every key is refused
/// unless named here.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInference {
    #[serde(default)]
    account: Option<RawInferenceAccount>,
    #[serde(default)]
    native_route: Option<bool>,
    #[serde(default)]
    socket_path: Option<PathBuf>,
    #[serde(default)]
    allowed_peer_uids: Option<Vec<u32>>,
    #[serde(default)]
    reasoning_block_retention: Option<u64>,
    #[serde(default)]
    reasoning_block_max_bytes: Option<u64>,
    #[serde(default)]
    reasoning_blocks_max_count: Option<u64>,
    /// `[inference.operations]`: bounded resolved operation metadata.
    #[serde(default)]
    operations: Option<RawInferenceOperations>,
    /// `[inference.stream]`: aggregate native stream retention bounds.
    #[serde(default)]
    stream: Option<RawInferenceStream>,
    /// `[inference.remote]` (team wave PR 5): the team server's remote
    /// listener. Strict.
    #[serde(default)]
    remote: Option<RawInferenceRemote>,
    /// `[inference.identity]` (team wave PR 7).
    #[serde(default)]
    identity: Option<RawInferenceIdentity>,
    /// `[inference.client]` (team wave PR 7).
    #[serde(default)]
    client: Option<RawInferenceClient>,
    #[serde(default)]
    usage: Option<RawInferenceUsage>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInferenceAccount {
    connect: Option<RawInferenceAccountConnect>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInferenceAccountConnect {
    confirmation_ttl_s: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInferenceOperations {
    settled_max: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInferenceStream {
    retained_bytes_max: Option<usize>,
    events_max: Option<usize>,
    liveness_ms: Option<u64>,
}

/// Raw team usage read bounds; unknown settings are refused.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInferenceUsage {
    team_window_max: Option<u64>,
    allocation_meter: Option<String>,
}

/// Raw `[inference.remote]` table (team wave PR 5). Every key is refused
/// unless named here; each is `inference.remote.<key>` in the descriptor
/// document.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInferenceRemote {
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    socket_path: Option<PathBuf>,
    #[serde(default)]
    forward_peer_uid: Option<u32>,
    #[serde(default)]
    public_base_url: Option<String>,
    #[serde(default)]
    introspection_socket: Option<PathBuf>,
    #[serde(default)]
    introspection_timeout: Option<u64>,
    #[serde(default)]
    service_socket: Option<PathBuf>,
    #[serde(default)]
    settings_poll_interval: Option<u64>,
    #[serde(default)]
    settings_timeout: Option<u64>,
    #[serde(default)]
    replay_keys_max: Option<u64>,
    #[serde(default)]
    replay_jtis_per_key_max: Option<u64>,
    #[serde(default)]
    campaign_cap_micro_usd: Option<u64>,
}

/// Raw `[inference.identity]`: the signer's session lease. Strict.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInferenceIdentity {
    #[serde(default)]
    session_lease: Option<u64>,
}

/// Raw `[inference.client]`: the client journal's retention. Strict.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInferenceClient {
    #[serde(default)]
    journal_retention: Option<u64>,
}

/// Whether `url` is a public origin the remote listener can bind its DPoP
/// target to: `https://` and a host (an optional port), with no path,
/// query, fragment or userinfo. The proof's `htu` is this origin plus the
/// request path; it is never derived from a forwarded header.
pub fn is_public_origin(url: &str) -> bool {
    let Some(authority) = url.strip_prefix("https://") else {
        return false;
    };
    !authority.is_empty()
        && authority.len() <= 255
        && authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        && !authority.starts_with(':')
}

/// Resolve `[inference.remote]` against the descriptor document's ranges:
/// absence means every default (the listener off); a value outside its
/// range is refused, never clamped; an enabled listener names its public
/// origin and the forwarder's uid.
fn resolve_inference_remote(raw: Option<&RawInferenceRemote>) -> Result<RemoteInferenceConfig> {
    let defaults = RemoteInferenceConfig::default();
    let Some(raw) = raw else {
        return Ok(defaults);
    };
    let ranged = |key: &str, value: Option<u64>, default: u64, (min, max): (u64, u64)| {
        let value = value.unwrap_or(default);
        if value < min || value > max {
            bail!("inference.remote.{key} = {value} is outside [{min}, {max}]");
        }
        Ok(value)
    };
    for (key, path) in [
        ("socket_path", raw.socket_path.as_ref()),
        ("introspection_socket", raw.introspection_socket.as_ref()),
        ("service_socket", raw.service_socket.as_ref()),
    ] {
        if let Some(path) = path {
            if !path.is_absolute() {
                bail!(
                    "inference.remote.{key} = {} must be an absolute path",
                    path.display()
                );
            }
        }
    }
    if let Some(url) = raw.public_base_url.as_deref() {
        if !is_public_origin(url) {
            bail!(
                "inference.remote.public_base_url = {url:?} must be an https origin with no \
                 path, query or fragment"
            );
        }
    }
    let enabled = raw.enabled.unwrap_or(defaults.enabled);
    if enabled && raw.public_base_url.is_none() {
        bail!("inference.remote.enabled = true needs inference.remote.public_base_url");
    }
    if enabled && raw.forward_peer_uid.is_none() {
        bail!("inference.remote.enabled = true needs inference.remote.forward_peer_uid");
    }
    // No default: an unset cap stays unset, and every campaign trial call is
    // refused. A value outside the range is refused here, never clamped.
    let campaign_cap_micro_usd = match raw.campaign_cap_micro_usd {
        Some(cap) => Some(ranged(
            "campaign_cap_micro_usd",
            Some(cap),
            cap,
            RemoteInferenceConfig::CAMPAIGN_CAP_MICRO_USD_RANGE,
        )?),
        None => None,
    };
    Ok(RemoteInferenceConfig {
        enabled,
        socket_path: raw.socket_path.clone(),
        forward_peer_uid: raw.forward_peer_uid,
        public_base_url: raw.public_base_url.clone(),
        introspection_socket: raw.introspection_socket.clone(),
        introspection_timeout_ms: ranged(
            "introspection_timeout",
            raw.introspection_timeout,
            defaults.introspection_timeout_ms,
            RemoteInferenceConfig::INTROSPECTION_TIMEOUT_MS_RANGE,
        )?,
        service_socket: raw.service_socket.clone(),
        settings_poll_interval_secs: ranged(
            "settings_poll_interval",
            raw.settings_poll_interval,
            defaults.settings_poll_interval_secs,
            RemoteInferenceConfig::SETTINGS_POLL_INTERVAL_SECS_RANGE,
        )?,
        settings_timeout_ms: ranged(
            "settings_timeout",
            raw.settings_timeout,
            defaults.settings_timeout_ms,
            RemoteInferenceConfig::SETTINGS_TIMEOUT_MS_RANGE,
        )?,
        replay_keys_max: ranged(
            "replay_keys_max",
            raw.replay_keys_max,
            defaults.replay_keys_max,
            RemoteInferenceConfig::REPLAY_KEYS_MAX_RANGE,
        )?,
        replay_jtis_per_key_max: ranged(
            "replay_jtis_per_key_max",
            raw.replay_jtis_per_key_max,
            defaults.replay_jtis_per_key_max,
            RemoteInferenceConfig::REPLAY_JTIS_PER_KEY_MAX_RANGE,
        )?,
        campaign_cap_micro_usd,
    })
}

fn resolve_inference_usage(
    raw: Option<&RawInferenceUsage>,
) -> Result<hv_inference::usage::UsageLimits> {
    let mut limits = hv_inference::usage::UsageLimits::default();
    if let Some(raw) = raw {
        if let Some(value) = raw.team_window_max {
            if !(3600..=31622400).contains(&value) {
                bail!("inference.usage.team_window_max = {value} is outside [3600, 31622400]");
            }
            limits.window_max_seconds = value;
        }
        if let Some(meter) = &raw.allocation_meter {
            if !hv_inference::usage::ALLOCATION_METERS.contains(&meter.as_str()) {
                bail!("inference.usage.allocation_meter must be five_hour or seven_day");
            }
            limits.allocation_meter = meter.clone();
        }
    }
    Ok(limits)
}

/// Resolve `[inference]` against the descriptor document's ranges
/// (`docs/contracts/throttle/settings-registry.json`): absence means every
/// default; a value outside its range is refused, never clamped.
fn resolve_inference(raw: Option<&RawInference>) -> Result<InferenceConfig> {
    let defaults = InferenceConfig::default();
    let Some(raw) = raw else {
        return Ok(defaults);
    };
    let ranged = |key: &str, value: Option<u64>, default: u64, (min, max): (u64, u64)| {
        let value = value.unwrap_or(default);
        if value < min || value > max {
            bail!("inference.{key} = {value} is outside [{min}, {max}]");
        }
        Ok(value)
    };
    let allowed_peer_uids = raw.allowed_peer_uids.clone().unwrap_or_default();
    if allowed_peer_uids.len() > InferenceConfig::ALLOWED_PEER_UIDS_MAX {
        bail!(
            "inference.allowed_peer_uids names {} uids; at most {} are allowed",
            allowed_peer_uids.len(),
            InferenceConfig::ALLOWED_PEER_UIDS_MAX
        );
    }
    if let Some(path) = raw.socket_path.as_ref() {
        if !path.is_absolute() {
            bail!(
                "inference.socket_path = {} must be an absolute path",
                path.display()
            );
        }
    }
    let remote_server = raw.remote.as_ref().and_then(|remote| remote.server.clone());
    if let Some(server) = remote_server.as_deref() {
        if server.is_empty() || server.chars().count() > InferenceConfig::REMOTE_SERVER_MAX_CHARS {
            bail!(
                "inference.remote.server must hold 1 to {} characters",
                InferenceConfig::REMOTE_SERVER_MAX_CHARS
            );
        }
    }
    Ok(InferenceConfig {
        account_connect_confirmation_ttl_s: ranged(
            "account.connect.confirmation_ttl_s",
            raw.account
                .as_ref()
                .and_then(|a| a.connect.as_ref())
                .and_then(|c| c.confirmation_ttl_s),
            defaults.account_connect_confirmation_ttl_s,
            account_connect_confirmation_limits().1,
        )?,
        native_route: raw.native_route.unwrap_or(defaults.native_route),
        socket_path: raw.socket_path.clone(),
        allowed_peer_uids,
        reasoning_block_retention_secs: ranged(
            "reasoning_block_retention",
            raw.reasoning_block_retention,
            defaults.reasoning_block_retention_secs,
            InferenceConfig::RETENTION_SECS_RANGE,
        )?,
        reasoning_block_max_bytes: ranged(
            "reasoning_block_max_bytes",
            raw.reasoning_block_max_bytes,
            defaults.reasoning_block_max_bytes,
            InferenceConfig::MAX_BYTES_RANGE,
        )?,
        reasoning_blocks_max_count: ranged(
            "reasoning_blocks_max_count",
            raw.reasoning_blocks_max_count,
            defaults.reasoning_blocks_max_count,
            InferenceConfig::MAX_COUNT_RANGE,
        )?,
        operations: {
            let settled_max = raw
                .operations
                .as_ref()
                .and_then(|operations| operations.settled_max)
                .unwrap_or(defaults.operations.settled_max);
            let (min, max) = InferenceOperationsConfig::SETTLED_MAX_RANGE;
            if !(min..=max).contains(&settled_max) {
                bail!("inference.operations.settled_max = {settled_max} is outside [{min}, {max}]");
            }
            InferenceOperationsConfig { settled_max }
        },
        stream: {
            let stream = raw.stream.as_ref();
            let retained_bytes_max = stream
                .and_then(|stream| stream.retained_bytes_max)
                .unwrap_or(defaults.stream.retained_bytes_max);
            let (min, max) = InferenceStreamConfig::RETAINED_BYTES_MAX_RANGE;
            if !(min..=max).contains(&retained_bytes_max) {
                bail!(
                    "inference.stream.retained_bytes_max = {retained_bytes_max} is outside [{min}, {max}]"
                );
            }
            let events_max = stream
                .and_then(|stream| stream.events_max)
                .unwrap_or(defaults.stream.events_max);
            let (min, max) = InferenceStreamConfig::EVENTS_MAX_RANGE;
            if !(min..=max).contains(&events_max) {
                bail!("inference.stream.events_max = {events_max} is outside [{min}, {max}]");
            }
            let liveness_ms = stream
                .and_then(|stream| stream.liveness_ms)
                .unwrap_or(defaults.stream.liveness_ms);
            let (min, max) = InferenceStreamConfig::LIVENESS_MS_RANGE;
            if !(min..=max).contains(&liveness_ms) {
                bail!("inference.stream.liveness_ms = {liveness_ms} is outside [{min}, {max}]");
            }
            InferenceStreamConfig {
                retained_bytes_max,
                events_max,
                liveness_ms,
            }
        },
        remote_server,
        session_lease_secs: ranged(
            "identity.session_lease",
            raw.identity
                .as_ref()
                .and_then(|identity| identity.session_lease),
            defaults.session_lease_secs,
            InferenceConfig::SESSION_LEASE_SECS_RANGE,
        )?,
        client_journal_retention_secs: ranged(
            "client.journal_retention",
            raw.client
                .as_ref()
                .and_then(|client| client.journal_retention),
            defaults.client_journal_retention_secs,
            InferenceConfig::JOURNAL_RETENTION_SECS_RANGE,
        )?,
        remote: resolve_inference_remote(raw.remote.as_ref())?,
        usage: resolve_inference_usage(raw.usage.as_ref())?,
    })
}

/// Reject every retired reconciler-owned key while it can still be named
/// precisely. The root schema is intentionally permissive for fleet
/// compatibility, so relying on serde's unknown-field behavior would silently
/// accept these keys. `Option`-shaped tombstones also catch explicit zero,
/// false, and empty-list values.
fn validate_retired_reconciler_config(raw: &RawConfig) -> Result<()> {
    if !raw.goals.is_empty() {
        bail!("[goals.*] was retired with the non-actuating reconciler; remove the goals tables");
    }
    if raw.server.fleet_emergency_ceiling_usd.is_some() {
        bail!(
            "[server].fleet_emergency_ceiling_usd was retired with the non-actuating reconciler; remove this key (per-pool emergency_ceiling_usd remains live legacy money authority)"
        );
    }

    let overflow_tables = [
        ("api_overflow", raw.api_overflow.as_ref()),
        (
            "pools.claude.overflow",
            raw.pools
                .claude
                .as_ref()
                .and_then(|pool| pool.overflow.as_ref()),
        ),
        (
            "pools.codex.overflow",
            raw.pools
                .codex
                .as_ref()
                .and_then(|pool| pool.overflow.as_ref()),
        ),
        (
            "pools.kimi.overflow",
            raw.pools
                .kimi
                .as_ref()
                .and_then(|pool| pool.overflow.as_ref()),
        ),
        (
            "pools.deepseek.overflow",
            raw.pools
                .deepseek
                .as_ref()
                .and_then(|pool| pool.overflow.as_ref()),
        ),
        (
            "pools.muse-code.overflow",
            raw.pools
                .muse_code
                .as_ref()
                .and_then(|pool| pool.overflow.as_ref()),
        ),
        (
            "pools.zai.overflow",
            raw.pools
                .zai
                .as_ref()
                .and_then(|pool| pool.overflow.as_ref()),
        ),
    ];
    for (table, overflow) in overflow_tables {
        let Some(overflow) = overflow else {
            continue;
        };
        if overflow.priority_surge_enabled.is_some() {
            bail!(
                "{table}.priority_surge_enabled was retired with the non-actuating reconciler; remove this key"
            );
        }
        if overflow.surge_grantors.is_some() {
            bail!(
                "{table}.surge_grantors was retired with the non-actuating reconciler; remove this key"
            );
        }
    }

    let mode = match raw.server.reconciler.as_deref() {
        Some(value) => crate::plane_mode::ReconcilerMode::parse(value)
            .map_err(|error| anyhow::anyhow!("[server] reconciler: {error}"))?,
        None => crate::plane_mode::ReconcilerMode::None,
    };
    crate::plane_mode::ensure_startable(mode)
        .map_err(|error| anyhow::anyhow!("[server] reconciler: {error}"))?;
    Ok(())
}

/// `[reserved_capacity]` has no authorization defaults. Absence disables the
/// feature; once the table exists every field is required, even when its
/// master switch is false, so a later enable cannot silently mint money or
/// capacity from compiled values.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReservedCapacity {
    enabled: bool,
    booking_epoch_secs: u64,
    max_future_epochs: u64,
    booking_table_limit: u64,
    event_limit: u64,
    burn_bucket_secs: u64,
    burn_bucket_limit: u64,
    anthropic: RawReservedCapacityPool,
    openai: RawReservedCapacityPool,
}

/// One of the two fixed schema-v5 reserved API pools. Provider, route,
/// upstream URL, pool id, and process environment key are intentionally not
/// configurable fields.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReservedCapacityPool {
    enabled: bool,
    generation: u64,
    daily_authorized_micros: u64,
    concurrency_slots: u64,
    starts_per_epoch: u64,
    max_output_tokens: u64,
    allowed_models: Vec<String>,
}

/// Smallest supported local booking epoch.
pub const RESERVED_MIN_BOOKING_EPOCH_SECS: u64 = 1;
/// A v1 booking may not span more than one UTC day.
pub const RESERVED_MAX_BOOKING_EPOCH_SECS: u64 = 86_400;
/// Hard bound on the configured future epoch count (31 days of hourly epochs).
pub const RESERVED_MAX_FUTURE_EPOCHS: u64 = 31 * 24;
/// Hard O(bound) ceiling for each snapshot query collection.
pub const RESERVED_MAX_SNAPSHOT_ROWS: u64 = 10_000;
/// Bound config memory and capability payloads while retaining ample room for
/// exact versioned model names.
pub const RESERVED_MAX_ALLOWED_MODELS: usize = 256;
/// Provider model identifiers are opaque exact strings, but remain bounded.
pub const RESERVED_MAX_MODEL_NAME_BYTES: usize = 256;

/// Resolved policy for one fixed reserved API pool.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReservedCapacityPoolConfig {
    pub enabled: bool,
    pub generation: u64,
    pub daily_authorized_micros: u64,
    pub concurrency_slots: u64,
    pub starts_per_epoch: u64,
    pub max_output_tokens: u64,
    pub allowed_models: BTreeSet<String>,
}

/// Strict schema-v5 local reserved-capacity configuration.
///
/// The feature is disabled only by absence of `[reserved_capacity]` or by its
/// explicit master switch. A present table never inherits monetary, slot,
/// start, model, epoch, generation, or enable values from compiled defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReservedCapacityConfig {
    pub enabled: bool,
    pub booking_epoch_secs: u64,
    pub max_future_epochs: u64,
    pub booking_table_limit: u64,
    pub event_limit: u64,
    pub burn_bucket_secs: u64,
    pub burn_bucket_limit: u64,
    pub anthropic: ReservedCapacityPoolConfig,
    pub openai: ReservedCapacityPoolConfig,
}

fn positive_sqlite_integer(path: &str, value: u64) -> Result<u64> {
    if value == 0 || value > i64::MAX as u64 {
        bail!("{path} must be a positive integer no larger than SQLite INTEGER");
    }
    Ok(value)
}

fn resolve_reserved_capacity_pool(
    path: &str,
    raw: RawReservedCapacityPool,
) -> Result<ReservedCapacityPoolConfig> {
    let generation = positive_sqlite_integer(&format!("{path}.generation"), raw.generation)?;
    let daily_authorized_micros = positive_sqlite_integer(
        &format!("{path}.daily_authorized_micros"),
        raw.daily_authorized_micros,
    )?;
    let concurrency_slots =
        positive_sqlite_integer(&format!("{path}.concurrency_slots"), raw.concurrency_slots)?;
    let starts_per_epoch =
        positive_sqlite_integer(&format!("{path}.starts_per_epoch"), raw.starts_per_epoch)?;
    let max_output_tokens =
        positive_sqlite_integer(&format!("{path}.max_output_tokens"), raw.max_output_tokens)?;

    if raw.allowed_models.is_empty() || raw.allowed_models.len() > RESERVED_MAX_ALLOWED_MODELS {
        bail!(
            "{path}.allowed_models must contain between 1 and {RESERVED_MAX_ALLOWED_MODELS} exact model names"
        );
    }
    let mut allowed_models = BTreeSet::new();
    for model in raw.allowed_models {
        if model.is_empty()
            || model.len() > RESERVED_MAX_MODEL_NAME_BYTES
            || !model.is_ascii()
            || model.trim() != model
            || model.chars().any(char::is_whitespace)
            || model.chars().any(|ch| matches!(ch, '*' | '?' | '[' | ']'))
        {
            bail!(
                "{path}.allowed_models entries must be non-empty bounded exact model names without whitespace or wildcards"
            );
        }
        if !allowed_models.insert(model.clone()) {
            bail!("{path}.allowed_models contains duplicate exact model '{model}'");
        }
    }

    Ok(ReservedCapacityPoolConfig {
        enabled: raw.enabled,
        generation,
        daily_authorized_micros,
        concurrency_slots,
        starts_per_epoch,
        max_output_tokens,
        allowed_models,
    })
}

fn resolve_reserved_capacity(
    schema_version: u32,
    raw: Option<RawReservedCapacity>,
) -> Result<ReservedCapacityConfig> {
    let Some(raw) = raw else {
        return Ok(ReservedCapacityConfig::default());
    };
    if schema_version < RESERVED_CAPACITY_SCHEMA_VERSION {
        bail!("[reserved_capacity] requires schema_version >= {RESERVED_CAPACITY_SCHEMA_VERSION}");
    }

    let booking_epoch_secs = positive_sqlite_integer(
        "reserved_capacity.booking_epoch_secs",
        raw.booking_epoch_secs,
    )?;
    if !(RESERVED_MIN_BOOKING_EPOCH_SECS..=RESERVED_MAX_BOOKING_EPOCH_SECS)
        .contains(&booking_epoch_secs)
    {
        bail!(
            "reserved_capacity.booking_epoch_secs must be between {RESERVED_MIN_BOOKING_EPOCH_SECS} and {RESERVED_MAX_BOOKING_EPOCH_SECS}"
        );
    }
    let max_future_epochs =
        positive_sqlite_integer("reserved_capacity.max_future_epochs", raw.max_future_epochs)?;
    if max_future_epochs > RESERVED_MAX_FUTURE_EPOCHS {
        bail!("reserved_capacity.max_future_epochs must not exceed {RESERVED_MAX_FUTURE_EPOCHS}");
    }

    let booking_table_limit = positive_sqlite_integer(
        "reserved_capacity.booking_table_limit",
        raw.booking_table_limit,
    )?;
    let event_limit = positive_sqlite_integer("reserved_capacity.event_limit", raw.event_limit)?;
    let burn_bucket_limit =
        positive_sqlite_integer("reserved_capacity.burn_bucket_limit", raw.burn_bucket_limit)?;
    for (path, value) in [
        ("reserved_capacity.booking_table_limit", booking_table_limit),
        ("reserved_capacity.event_limit", event_limit),
        ("reserved_capacity.burn_bucket_limit", burn_bucket_limit),
    ] {
        if value > RESERVED_MAX_SNAPSHOT_ROWS {
            bail!("{path} must not exceed {RESERVED_MAX_SNAPSHOT_ROWS}");
        }
    }

    let burn_bucket_secs =
        positive_sqlite_integer("reserved_capacity.burn_bucket_secs", raw.burn_bucket_secs)?;
    if burn_bucket_secs > RESERVED_MAX_BOOKING_EPOCH_SECS {
        bail!(
            "reserved_capacity.burn_bucket_secs must not exceed {RESERVED_MAX_BOOKING_EPOCH_SECS}"
        );
    }
    Ok(ReservedCapacityConfig {
        enabled: raw.enabled,
        booking_epoch_secs,
        max_future_epochs,
        booking_table_limit,
        event_limit,
        burn_bucket_secs,
        burn_bucket_limit,
        anthropic: resolve_reserved_capacity_pool("reserved_capacity.anthropic", raw.anthropic)?,
        openai: resolve_reserved_capacity_pool("reserved_capacity.openai", raw.openai)?,
    })
}

/// Keep the two fixed reserved upstream credentials out of every generic
/// credential importer and paid-overflow lane before any secret file or
/// ambient provider variable is read.
///
/// Reserved credentials live only in the schema-pinned custody file written
/// by `throttle setup` (`throttle_base::reserved_credentials_path()`); the
/// environment never carries reserved authority into the daemon. The reserved
/// variable NAMES nevertheless stay refused spellings for accounts, imports,
/// and overflow while the matching reserved pool is enabled: once a pool is
/// enabled, accepting a `[secrets].env_file` would make the custody boundary
/// unverifiable, while allowing a generic account/overflow attachment to name
/// the same variable would let one key escape the booking authority and its
/// conservation ledger.
fn validate_reserved_credential_boundary(
    raw: &RawConfig,
    reserved: &ReservedCapacityConfig,
) -> Result<()> {
    if !reserved.enabled {
        return Ok(());
    }

    let active_sources = [
        (
            reserved.anthropic.enabled,
            crate::reserved_capacity::ReservedProvider::Anthropic,
        ),
        (
            reserved.openai.enabled,
            crate::reserved_capacity::ReservedProvider::OpenAi,
        ),
    ];
    if !active_sources.iter().any(|(enabled, _)| *enabled) {
        return Ok(());
    }

    if raw.secrets.env_file.is_some() {
        bail!(
            "secrets.env_file cannot be configured while reserved_capacity is enabled; \
             reserved credentials live only in the schema-pinned reserved custody file \
             written by `throttle setup`"
        );
    }

    let validate_accounts =
        |path: &str, accounts: &[RawAccount], default_provider: Provider| -> Result<()> {
            for account in accounts {
                for (enabled, reserved_provider) in active_sources {
                    if !enabled {
                        continue;
                    }
                    let reserved_env = reserved_provider.credential_env();
                    if account.api_key_env.as_deref() == Some(reserved_env) {
                        bail!(
                            "{path} account '{}' cannot use reserved credential variable \
                             {reserved_env}; that source is exclusive to reserved_capacity.{}",
                            account.name,
                            reserved_provider.as_str()
                        );
                    }

                    let imports_provider_environment = matches!(
                        account.credential_source.as_deref(),
                        Some(
                            "provider-cli"
                                | "codex_auth_file"
                                | "claude_credentials_file"
                                | "local_cli"
                        )
                    );
                    let provider = account
                        .provider
                        .as_deref()
                        .map(Provider::from_str)
                        .unwrap_or_else(|| default_provider.clone());
                    if imports_provider_environment
                        && provider.api_key_env_var() == Some(reserved_env)
                    {
                        bail!(
                            "{path} account '{}' cannot import provider environment variable \
                             {reserved_env} while reserved_capacity.{} is enabled",
                            account.name,
                            reserved_provider.as_str()
                        );
                    }
                }
            }
            Ok(())
        };

    validate_accounts("accounts", &raw.accounts, Provider::Anthropic)?;
    if let Some(pool) = raw.pools.claude.as_ref() {
        validate_accounts("pools.claude.accounts", &pool.accounts, Provider::Anthropic)?;
    }
    if let Some(pool) = raw.pools.codex.as_ref() {
        validate_accounts("pools.codex.accounts", &pool.accounts, Provider::OpenAI)?;
    }
    if let Some(pool) = raw.pools.kimi.as_ref() {
        validate_accounts("pools.kimi.accounts", &pool.accounts, Provider::Kimi)?;
    }
    if let Some(pool) = raw.pools.deepseek.as_ref() {
        validate_accounts(
            "pools.deepseek.accounts",
            &pool.accounts,
            Provider::DeepSeek,
        )?;
    }
    if let Some(pool) = raw.pools.muse_code.as_ref() {
        validate_accounts(
            "pools.muse-code.accounts",
            &pool.accounts,
            Provider::MuseCode,
        )?;
    }
    if let Some(pool) = raw.pools.zai.as_ref() {
        validate_accounts("pools.zai.accounts", &pool.accounts, Provider::Zai)?;
    }

    for (path, overflow, default_env) in [
        (
            "pools.claude.overflow",
            raw.pools
                .claude
                .as_ref()
                .and_then(|pool| pool.overflow.as_ref()),
            "ANTHROPIC_API_KEY",
        ),
        (
            "pools.codex.overflow",
            raw.pools
                .codex
                .as_ref()
                .and_then(|pool| pool.overflow.as_ref()),
            "OPENAI_API_KEY",
        ),
    ] {
        let Some(overflow) = overflow else {
            continue;
        };
        if !overflow.enabled.unwrap_or(false) {
            continue;
        }
        let effective_env = overflow.key_env.as_deref().unwrap_or(default_env);
        for (enabled, reserved_provider) in active_sources {
            if enabled && effective_env == reserved_provider.credential_env() {
                bail!(
                    "{path} cannot use reserved credential variable {effective_env} while \
                     reserved_capacity.{} is enabled",
                    reserved_provider.as_str()
                );
            }
        }
    }

    Ok(())
}

/// `[capacity]` config section: cold-start defaults for the per-account
/// window-cap estimate (tokens per window). Calibrated estimates (see
/// `StateStore::calibrate_caps`) take over once an account has data.
#[derive(Debug, Clone, Deserialize, Default)]
struct RawCapacity {
    #[serde(default)]
    default_cap_5h: Option<f64>,
    #[serde(default)]
    default_cap_7d: Option<f64>,
}

/// `[context]` config section: the encrypted per-user session-registry
/// context store (DM-CONTEXT-INDEX) and the launcher's managed client
/// executables (plan §8: executable discovery is managed integration state).
#[derive(Debug, Clone, Deserialize, Default)]
struct RawContext {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    claude_bin: Option<String>,
    #[serde(default)]
    codex_bin: Option<String>,
    #[serde(default)]
    kimi_bin: Option<String>,
    #[serde(default)]
    opencode_bin: Option<String>,
    #[serde(default)]
    deepseek_bin: Option<String>,
}

/// `[budgets]` config section: SLO-style error budgets rendered by the monitor.
#[derive(Debug, Clone, Deserialize, Default)]
struct RawBudgets {
    #[serde(default)]
    client_errors_per_hour: Option<f64>,
    #[serde(default)]
    upstream_429_rate: Option<f64>,
    #[serde(default)]
    queue_timeouts_per_hour: Option<f64>,
}

/// Cold-start defaults for per-account window-cap estimates.
#[derive(Debug, Clone)]
pub struct CapacityConfig {
    /// Tokens per 5h window per subscription account.
    pub default_cap_5h: f64,
    /// Tokens per 7d window per subscription account.
    pub default_cap_7d: f64,
    /// R-017 (DEF-159): resolved per-account BestEffort entitlements,
    /// aggregated from the optional `[[accounts]]` keys
    /// `best_effort_headroom` / `best_effort_source_caps` with account names
    /// already pool-scoped. EMPTY means "not configured, therefore not
    /// seeded"; an explicit `0` entry is an explicit block. Consumed only by
    /// `cli::startup_entitlements` into the non-actuating shadow host.
    pub best_effort: BestEffortCapacityConfig,
}

/// The resolved BestEffort entitlement tuples (see [`CapacityConfig`]).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BestEffortCapacityConfig {
    /// `(resolved account name, headroom slots)` — only where configured.
    pub headroom: Vec<(String, u64)>,
    /// `(resolved account name, source, cap)` — only where configured.
    pub source_caps: Vec<(String, String, u64)>,
}

impl Default for CapacityConfig {
    fn default() -> Self {
        Self {
            default_cap_5h: 3_000_000.0,
            default_cap_7d: 24_000_000.0,
            best_effort: BestEffortCapacityConfig::default(),
        }
    }
}

/// Resolved `[context]` section: whether the per-user session-registry
/// context store is enabled (default-off; the daemon's observation ingress
/// reads it), plus the launcher's optional managed client executable paths.
/// A `None` bin defers to `context::client::resolve_bin`'s measured defaults
/// (`claude`/`codex`/`opencode` on `PATH`, Kimi at `~/.kimi-code/bin/kimi`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextConfig {
    pub enabled: bool,
    pub claude_bin: Option<String>,
    pub codex_bin: Option<String>,
    pub kimi_bin: Option<String>,
    pub opencode_bin: Option<String>,
    pub deepseek_bin: Option<String>,
}

/// SLO-style error-budget targets (rolling 1h except the daily paid budget,
/// which lives on the overflow lane config).
#[derive(Debug, Clone)]
pub struct BudgetsConfig {
    pub client_errors_per_hour: f64,
    pub upstream_429_rate: f64,
    pub queue_timeouts_per_hour: f64,
}

impl Default for BudgetsConfig {
    fn default() -> Self {
        Self {
            client_errors_per_hour: 0.0,
            upstream_429_rate: 0.05,
            queue_timeouts_per_hour: 10.0,
        }
    }
}

/// Phase-8 A10/D3: the hard cap an honest queue ever holds a POST open (the
/// daemon's `queue_wait_ms` default). Every legacy row's shared queue target
/// must sit STRICTLY inside it.
pub const QUEUE_HOLD_MAX_MS: u64 = 90_000;
/// Phase-8 A10/D6: the enforced reset-utilization band. The chosen target is
/// 0.95; anything outside `[0.90, 0.98]` refuses startup (fail-closed, never
/// silently clamped).
pub const MIN_TARGET_UTILIZATION_AT_RESET: f64 = 0.90;
/// See [`MIN_TARGET_UTILIZATION_AT_RESET`].
pub const MAX_TARGET_UTILIZATION_AT_RESET: f64 = 0.98;

/// `[tier_targets]` raw section (Phase-8 A10/D3+D6). The historical row names
/// remain parseable for schema compatibility, but they are aliases for one
/// provider-pool latency target: unequal resolved rows fail startup rather
/// than reintroducing workload ranks.
#[derive(Debug, Clone, Deserialize, Default)]
struct RawTierTargets {
    #[serde(default)]
    max_attempts: Option<u32>,
    #[serde(default)]
    request_deadline_ms: Option<u64>,
    #[serde(default)]
    drain_deadline_ms: Option<u64>,
    #[serde(default)]
    target_utilization_at_reset: Option<f64>,
    #[serde(default)]
    autoswarm: Option<RawTierTargetRow>,
    #[serde(default)]
    priority_sessions: Option<RawTierTargetRow>,
    #[serde(default)]
    best_effort: Option<RawTierTargetRow>,
}

/// One raw historical workload row (`[tier_targets.<tier>]`).
#[derive(Debug, Clone, Deserialize, Default)]
struct RawTierTargetRow {
    #[serde(default)]
    queue_target_ms: Option<u64>,
    #[serde(default)]
    first_token_target_ms: Option<u64>,
}

/// A resolved legacy workload row. The three rows must be identical and are
/// never scheduling or paid-surge authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierTargetRow {
    pub queue_target_ms: u64,
    pub first_token_target_ms: u64,
}

/// Resolved `[tier_targets]` (Phase-8 A10, decision register D3 + D6).
/// Historical row names survive only so old configurations and receipts can
/// load. They must carry identical targets; live scheduling uses one fair
/// capacity market rather than workload-specific targets.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TierTargetsConfig {
    /// Contract value (`max_attempts = 3`). The legacy
    /// `max_upstream_attempts` is absorbed into this: a value below 3 is
    /// honoured as a clamp, a value above is ignored (A10/D3).
    pub max_attempts: u32,
    /// Contract value: 90 000 ms.
    pub request_deadline_ms: u64,
    /// The ONE drain deadline. Machine-checked invariant (CLAMP 3):
    /// `drain_deadline_ms <= request_deadline_ms` — enforced at load by
    /// [`validate_tier_targets`] and against the measured envelope by the
    /// `clamp_gate` decision-register tests.
    pub drain_deadline_ms: u64,
    /// D6 historical target utilization at the quota-reset boundary, inside
    /// the enforced `[0.90, 0.98]` band. Retained for configuration/receipt
    /// compatibility; it is not a future actuator-cutover input.
    pub target_utilization_at_reset: f64,
    pub autoswarm: TierTargetRow,
    pub priority_sessions: TierTargetRow,
    pub best_effort: TierTargetRow,
}

impl Default for TierTargetsConfig {
    /// The class-neutral decision-register values: one 2 s queue objective
    /// and one 28 s first-token objective repeated across the three legacy
    /// row names, plus utilization 0.95 inside the enforced band.
    fn default() -> Self {
        Self {
            max_attempts: 3,
            request_deadline_ms: 90_000,
            drain_deadline_ms: 45_000,
            target_utilization_at_reset: 0.95,
            autoswarm: TierTargetRow {
                queue_target_ms: 2_000,
                first_token_target_ms: 28_000,
            },
            priority_sessions: TierTargetRow {
                queue_target_ms: 2_000,
                first_token_target_ms: 28_000,
            },
            best_effort: TierTargetRow {
                queue_target_ms: 2_000,
                first_token_target_ms: 28_000,
            },
        }
    }
}

impl TierTargetsConfig {
    /// All three historical rows as `(name, row)` for compatibility checks.
    pub fn rows(&self) -> [(&'static str, &TierTargetRow); 3] {
        [
            ("autoswarm", &self.autoswarm),
            ("priority_sessions", &self.priority_sessions),
            ("best_effort", &self.best_effort),
        ]
    }
}

fn resolve_tier_targets(raw: RawTierTargets) -> TierTargetsConfig {
    let defaults = TierTargetsConfig::default();
    let row = |raw: Option<RawTierTargetRow>, default: TierTargetRow| {
        let raw = raw.unwrap_or_default();
        TierTargetRow {
            queue_target_ms: raw.queue_target_ms.unwrap_or(default.queue_target_ms),
            first_token_target_ms: raw
                .first_token_target_ms
                .unwrap_or(default.first_token_target_ms),
        }
    };
    TierTargetsConfig {
        max_attempts: raw.max_attempts.unwrap_or(defaults.max_attempts),
        request_deadline_ms: raw
            .request_deadline_ms
            .unwrap_or(defaults.request_deadline_ms),
        drain_deadline_ms: raw.drain_deadline_ms.unwrap_or(defaults.drain_deadline_ms),
        target_utilization_at_reset: raw
            .target_utilization_at_reset
            .unwrap_or(defaults.target_utilization_at_reset),
        autoswarm: row(raw.autoswarm, defaults.autoswarm),
        priority_sessions: row(raw.priority_sessions, defaults.priority_sessions),
        best_effort: row(raw.best_effort, defaults.best_effort),
    }
}

/// Phase-8 A10 step 1: a value outside its band FAILS STARTUP with an
/// explicit message — fail-closed, never silently clamped.
fn validate_tier_targets(config: &TierTargetsConfig) -> Result<()> {
    for (name, row) in config.rows() {
        if row.queue_target_ms == 0 || row.queue_target_ms >= QUEUE_HOLD_MAX_MS {
            bail!(
                "tier_targets.{name}.queue_target_ms must sit strictly inside \
                 the honest-queue hold envelope (0, {QUEUE_HOLD_MAX_MS}) — got {}",
                row.queue_target_ms
            );
        }
        if row.first_token_target_ms < row.queue_target_ms {
            bail!(
                "tier_targets.{name}.first_token_target_ms ({}) must not sit below \
                 queue_target_ms ({}) — queue wait is a component of first-token",
                row.first_token_target_ms,
                row.queue_target_ms
            );
        }
    }
    if config.max_attempts == 0 {
        bail!("tier_targets.max_attempts must be >= 1");
    }
    if config.request_deadline_ms == 0 {
        bail!("tier_targets.request_deadline_ms must be > 0");
    }
    if config.drain_deadline_ms > config.request_deadline_ms {
        bail!(
            "tier_targets.drain_deadline_ms ({}) must not exceed \
             tier_targets.request_deadline_ms ({}) — A10 CLAMP 3: a drain \
             that outlives the request boundary multiplies duplicate intents",
            config.drain_deadline_ms,
            config.request_deadline_ms
        );
    }
    if config.autoswarm != config.priority_sessions || config.autoswarm != config.best_effort {
        bail!(
            "tier_targets historical workload rows must be identical: workload \
             labels are compatibility metadata and cannot create scheduling \
             ranks (autoswarm={:?}, priority_sessions={:?}, best_effort={:?})",
            config.autoswarm,
            config.priority_sessions,
            config.best_effort
        );
    }
    let u = config.target_utilization_at_reset;
    if !u.is_finite()
        || !(MIN_TARGET_UTILIZATION_AT_RESET..=MAX_TARGET_UTILIZATION_AT_RESET).contains(&u)
    {
        bail!(
            "tier_targets.target_utilization_at_reset must be finite and inside the \
             enforced D6 band [{MIN_TARGET_UTILIZATION_AT_RESET}, \
             {MAX_TARGET_UTILIZATION_AT_RESET}] — got {u}"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawWebsite {
    base_url: Option<String>,
    cache_max_secs: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawServer {
    #[serde(default = "default_host")]
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default = "default_control_port")]
    control_port: u16,
    #[serde(default = "default_log_level")]
    log_level: String,
    upstream_url: Option<String>,
    remote_key: Option<String>,
    /// Optional authenticated listener for Docker-hosted Shannon workers.
    /// The ordinary Claude, Codex, and control listeners remain on `host`.
    shannon_gateway_host: Option<String>,
    shannon_gateway_port: Option<u16>,
    relay_url: Option<String>,
    pub custom_domain: Option<String>,
    /// Conversation stickiness TTL in minutes (default: 10)
    sticky_ttl_minutes: Option<u64>,
    /// "use-it-or-lose-it" expiry window in minutes (default: 30)
    expiry_soon_minutes: Option<u64>,
    /// Account selection plan. Canonical values are `optimal`, `maximus`
    /// (default), `stagger`, `reaper`, `cushion`, and `carousel`.
    routing_strategy: Option<String>,
    /// Request timeout in seconds (default: 600). Bounds each Anthropic-wire
    /// attempt's wait for response headers and a non-streaming body
    /// (BEY-7179). It never caps an event stream's total duration: stream
    /// silence is bounded by `stream_idle_timeout_secs` instead.
    request_timeout_secs: Option<u64>,
    /// Upstream TCP+TLS connect timeout in seconds (default: 15).
    connect_timeout_secs: Option<u64>,
    /// Max idle gap between reads on a streamed upstream response, in seconds
    /// (default: 120). Idle-based, not total: it cuts a genuinely stalled
    /// upstream without capping the length of a healthy long stream.
    stream_idle_timeout_secs: Option<u64>,
    /// Per-IP rate limit in requests per minute (0 = disabled, default disabled).
    rate_limit_rpm: Option<u32>,
    /// Trust X-Real-IP / X-Forwarded-For headers for per-IP rate limiting.
    /// Set to true only when throttle sits behind a trusted reverse proxy (e.g. cloudflared).
    /// When false (default), all requests share one rate-limit bucket.
    trust_proxy_headers: Option<bool>,
    /// Enable periodic health-check probes for all accounts (default: true).
    health_check_enabled: Option<bool>,
    /// Seconds between health-check probe rounds (default: 300 = 5 min).
    health_check_interval_secs: Option<u64>,
    /// Per-account probe timeout in seconds (default: 10).
    health_check_timeout_secs: Option<u64>,
    /// URL of a throttle relay-server instance for multi-machine history aggregation.
    /// e.g. "http://relay.internal:3001"
    telemetry_url: Option<String>,
    /// Bearer token sent to the relay-server. Must match RELAY_TOKEN on the server.
    telemetry_token: Option<String>,
    /// Human-readable name for this throttle instance (shown in the relay dashboard).
    /// Defaults to the system hostname.
    instance_name: Option<String>,
    /// Per-account burst rate limit in requests per minute (0 = disabled, default disabled).
    /// When set, accounts approaching this limit are deprioritized in routing.
    burst_rpm_limit: Option<u32>,
    /// Fallback model to use when all accounts are on cooldown.
    /// If set, requests are retried with this model before waiting.
    fallback_model: Option<String>,
    /// Send anonymous usage telemetry to Supabase (default: true).
    /// Also disabled by THROTTLE_NO_TELEMETRY=1 env var.
    telemetry: Option<bool>,
    /// Name of the `anthropic-api` account used for out-of-band advisory calls.
    /// It is excluded from normal subscription rotation.
    classifier_account: Option<String>,
    /// Path to an advisory custom-classifier rubric. It is loaded once and sent
    /// only to the out-of-band positive-only endpoint; it never replaces the
    /// native Claude Code review prompt.
    classifier_system_prompt_path: Option<String>,
    /// Deprecated compatibility input. Advisory failures always degrade to an
    /// allow response and never delegate to another account.
    classifier_fallback_account: Option<String>,
    /// Max time (ms) a request may spend waiting in the all-cooling loop before
    /// throttle spills to the API overflow lane or returns 429+Retry-After. Bounds
    /// the "long startup then error" stall. Default 8000.
    max_startup_wait_ms: Option<u64>,
    /// Lane messaging bus T3 turn delivery (`[server].lane_messaging`).
    /// Default OFF until M8 is measured per provider with an operator
    /// real-spend approval.
    lane_messaging: Option<bool>,
    /// M8 measurement switch: exact lane traces (`lanes/<ws>/<id>`) that
    /// receive turn delivery while `lane_messaging` is false. At most
    /// `lane_bus::delivery::MEASURE_TRACES_MAX` (64) entries, each an exact
    /// lane trace; anything else refuses to load.
    lane_messaging_measure_traces: Option<Vec<String>>,
    /// One-release compatibility input. Only `"none"` is accepted; former
    /// active values receive an invariant refusal with removal guidance.
    reconciler: Option<String>,
    /// Compatibility tombstone for the removed fleet-wide reconciler money
    /// domain. Per-pool `emergency_ceiling_usd` remains live legacy authority.
    #[serde(default)]
    fleet_emergency_ceiling_usd: Option<f64>,
    /// Lane bus (Lanes W15 L2b): the fleet admin's exact lane TRACE, not its
    /// address — the lane `@<board>.<slug>` stamps
    /// `lanes/<board>/<board>--<slug>`. With it set, a message to it is
    /// accepted only through a board coordinator (`403
    /// lane_use_coordinator` otherwise).
    lane_fleet_admin: Option<String>,
    /// Lane bus (Lanes W15 L2b): `[server.lane_coordinators]`, board →
    /// that board's designated coordinator trace (any lane, as Lanes'
    /// `boards.<board>.coordinator`).
    lane_coordinators: Option<BTreeMap<String, String>>,
    /// Lane bus (lanes2 D3, INT-03): `[server.lane_roles]`, the trust anchor
    /// of the revisioned, origin-verified role projection that replaces the
    /// two keys above once a verified projection is present.
    #[serde(default)]
    lane_roles: Option<RawLaneRoles>,
    /// Lane bus (lanes2 D2, INT-07/INT-11): idempotent message custody on
    /// the classic state engine (`PUT`/`GET /v1/lanes/message-operations`).
    /// Default OFF: the custody commit fsyncs the engine WAL under the store
    /// mutex that synchronous provider-observation ingest also takes, so it
    /// stays off until that cost is qualified against a store-lock budget.
    lane_message_custody: Option<bool>,
    /// WP-2 step 0 (BEY-7180): opt into Claude Code's gateway provider mode
    /// for the managed-local Claude attachment. Default OFF: the attachment
    /// stays in API-key mode (`ANTHROPIC_API_KEY`).
    claude_gateway_attachment: Option<bool>,
    /// Lanes 2.0 INT-09 (`[server.ingress]`): the ingress manifest. Omitted
    /// keys take the dev-profile values; unknown keys refuse to load.
    ingress: Option<crate::ingress_manifest::IngressManifest>,
    /// Lanes 2.0 INT-04 (`[server.lanes_binding]`): which presented client
    /// credentials are bound to managed Lanes runs.
    lanes_binding: Option<LanesBindingConfig>,
}

/// `[server.lane_roles]` (lanes2 D3): strict, so a typo refuses the config.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLaneRoles {
    origin: Option<String>,
    public_key: Option<String>,
    projection_path: Option<String>,
}

/// The validated `[server.lane_roles]` trust anchor (lanes2 D3, INT-03):
/// the projection's expected `origin`, the Ed25519 `public_key` (64 hex
/// characters or unpadded base64url) its signature must verify against, and
/// the REQUIRED `projection_path` read at boot and durably rewritten BEFORE
/// each applied `PUT /v1/lanes/roles` is installed (so a restart resumes
/// from the newest applied revision, never from the `[server]` keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneRolesConfig {
    pub origin: String,
    pub public_key: String,
    pub projection_path: String,
}

/// Validate `[server.lane_roles]`: the anchor keys AND the projection path,
/// or none of the table, and a key that parses
/// (`lane_bus::roles::RolesTrust::new`).
fn lane_roles_config(raw: Option<RawLaneRoles>) -> Result<Option<LaneRolesConfig>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let (Some(origin), Some(public_key)) = (raw.origin, raw.public_key) else {
        bail!(
            "[server.lane_roles] needs both `origin` and `public_key` (the role projection's \
             trust anchor)"
        );
    };
    let Some(projection_path) = raw.projection_path.filter(|path| !path.trim().is_empty()) else {
        bail!(
            "[server.lane_roles] needs `projection_path`: the applied role projection is \
             persisted there before it is installed, so a restart never falls back to the \
             [server] lane role keys"
        );
    };
    // The file is the revision high-water mark: a relative or `~` path
    // would resolve against the daemon's working directory (`/` under a
    // service manager), so a restart from another directory would read a
    // different — absent or older — file. Refused, as `secrets.env_file` is.
    if !std::path::Path::new(&projection_path).is_absolute() {
        bail!(
            "[server.lane_roles] projection_path must be an absolute path (got {projection_path:?}; \
             `~` is not expanded): the persisted projection is the revision high-water mark and \
             must not depend on the daemon's working directory"
        );
    }
    crate::lane_bus::roles::RolesTrust::new(&origin, &public_key)
        .map_err(|error| anyhow::anyhow!("[server.lane_roles] {error}"))?;
    Ok(Some(LaneRolesConfig {
        origin,
        public_key,
        projection_path,
    }))
}

impl Default for RawServer {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            control_port: default_control_port(),
            log_level: default_log_level(),
            upstream_url: None,
            remote_key: None,
            shannon_gateway_host: None,
            shannon_gateway_port: None,
            relay_url: None,
            custom_domain: None,
            sticky_ttl_minutes: None,
            expiry_soon_minutes: None,
            routing_strategy: None,
            request_timeout_secs: None,
            connect_timeout_secs: None,
            stream_idle_timeout_secs: None,
            rate_limit_rpm: None,
            trust_proxy_headers: None,
            health_check_enabled: None,
            health_check_interval_secs: None,
            health_check_timeout_secs: None,
            telemetry_url: None,
            telemetry_token: None,
            instance_name: None,
            burst_rpm_limit: None,
            fallback_model: None,
            telemetry: None,
            classifier_account: None,
            classifier_system_prompt_path: None,
            classifier_fallback_account: None,
            max_startup_wait_ms: None,
            lane_messaging: None,
            lane_messaging_measure_traces: None,
            reconciler: None,
            fleet_emergency_ceiling_usd: None,
            lane_fleet_admin: None,
            lane_coordinators: None,
            lane_roles: None,
            lane_message_custody: None,
            claude_gateway_attachment: None,
            ingress: None,
            lanes_binding: None,
        }
    }
}

/// `[api_overflow]` config section: a budget-capped pay-per-token Anthropic API
/// lane used for warm-start (fast first prompts) and overflow (when the
/// subscription pool is saturated), never as the steady-state default.
#[derive(Debug, Clone, Deserialize, Default)]
// VIBE-3641 R2: a key this table does not know is refused by name; it
// decides money, so a misspelt limit never falls back to its default.
#[serde(deny_unknown_fields)]
struct RawApiOverflow {
    /// Master enable. Default false (opt-in).
    #[serde(default)]
    enabled: Option<bool>,
    /// Name of the anthropic-api account acting as the overflow lane.
    #[serde(default)]
    account: Option<String>,
    /// Daily USD budget cap for the lane. Default 500.
    #[serde(default)]
    daily_budget_usd: Option<f64>,
    /// Warm-start: serve a session's first N requests on the API lane. Default 3.
    #[serde(default)]
    warmup_requests: Option<u64>,
    /// Warm-start also applies while a session is younger than this (ms). Default 20000.
    #[serde(default)]
    warmup_ms: Option<u64>,
    /// Environment variable containing the API key. The value is never persisted.
    #[serde(default)]
    key_env: Option<String>,
    /// Hard output-token cap applied to the forwarded request (governs actual
    /// generation and thus real capacity). Default 32768.
    #[serde(default)]
    max_output_tokens: Option<u64>,
    /// Output-token count used only to *size* the pre-dispatch budget hold.
    /// Set well below `max_output_tokens`: real outputs are far smaller than the
    /// hard cap, so reserving worst-case would let a burst of small requests
    /// self-block the lane against its own daily budget. Actual spend is
    /// reconciled from the response, so real budget is never exceeded. Default 8192.
    #[serde(default)]
    reservation_output_tokens: Option<u64>,
    /// N9/A2: fixed seconds offset shifting the daily budget window off raw UTC to
    /// the operator's authorization day (e.g. -25200 for UTC-7). Default 0 = UTC.
    #[serde(default)]
    budget_reset_offset_secs: Option<i64>,
    /// Advisory soft paid target (USD per pool per budget day) surfaced by
    /// status and Fleet. It does not authorize or refuse spend.
    #[serde(default)]
    normal_target_usd: Option<f64>,
    /// Phase-8 A10/D2: the emergency paid ceiling (USD per pool per budget
    /// day). ABSENT = no explicit decision = the ceiling is NEVER seeded
    /// (fail-closed: no surge band exists and the daily target keeps
    /// binding). `Some(0.0)` is the explicit INTENTIONAL-zero decision (paid
    /// dispatch disabled) — the register requires that choice to be recorded
    /// deliberately, and a config that says nothing is not a choice.
    #[serde(default)]
    emergency_ceiling_usd: Option<f64>,
    /// Compatibility tombstone for the removed reconciler surge policy.
    /// Presence is rejected, including an explicit `false`.
    #[serde(default)]
    priority_surge_enabled: Option<bool>,
    /// Compatibility tombstone for the removed reconciler grantor list.
    /// `Option` distinguishes absence from an explicit empty list.
    #[serde(default)]
    surge_grantors: Option<Vec<String>>,
    /// Model families that may never spill to the metered lane. Empty default
    /// preserves the A15 never-bottom-out waterfall.
    #[serde(default)]
    excluded_model_families: Vec<String>,
    /// Operator-declared Anthropic Console API credit grant. This is separate
    /// from the daily budget because provider subscriber credits have their own
    /// expiry and do not roll over with the local budget day.
    #[serde(default)]
    credit_envelope: Option<RawApiCreditEnvelope>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApiCreditEnvelope {
    grant_id: String,
    grant_usd: f64,
    /// UTC RFC3339 (`YYYY-MM-DDTHH:MM:SSZ`) or a decimal Unix-second value.
    expires_at: String,
    source: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawSecrets {
    env_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawPools {
    claude: Option<RawPool>,
    codex: Option<RawPool>,
    kimi: Option<RawPool>,
    deepseek: Option<RawPool>,
    /// `[pools.muse-code]` — the TOML table name is hyphenated (it is the
    /// pool name everywhere else), the Rust field cannot be.
    #[serde(rename = "muse-code")]
    muse_code: Option<RawPool>,
    zai: Option<RawPool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawPool {
    port: Option<u16>,
    stream_idle_timeout_secs: Option<u64>,
    routing_strategy: Option<String>,
    /// Whole-pool daily USD budget. Only the DeepSeek pool consumes it (D2
    /// budget fence: DeepSeek is a prepaid usage-billed paid lane); declaring
    /// it on a subscription pool refuses the load rather than sitting inert.
    #[serde(default)]
    daily_budget_usd: Option<f64>,
    #[serde(default)]
    traffic_control: Option<RawTrafficControl>,
    #[serde(default)]
    accounts: Vec<RawAccount>,
    #[serde(default)]
    overflow: Option<RawApiOverflow>,
    #[serde(default)]
    fallback_models: Vec<String>,
    /// Retired compatibility input. Parsed and normalized for stable config
    /// output, but ignored: every eligible account participates in the pool.
    #[serde(default)]
    priority_accounts: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawTrafficControl {
    /// Named sizing profile supplying static ceilings. Explicit per-key
    /// overrides below still win. Absent = today's `interactive` defaults.
    profile: Option<String>,
    queue_capacity: Option<usize>,
    queue_wait_ms: Option<u64>,
    subscription_wait_ms: Option<u64>,
    max_upstream_attempts: Option<usize>,
    max_in_flight: Option<usize>,
    max_in_flight_per_trace: Option<usize>,
    max_overflow_in_flight: Option<usize>,
    initial_account_concurrency: Option<u32>,
    max_account_concurrency: Option<u32>,
    initial_rpm_per_account: Option<u32>,
    max_rpm_per_account: Option<u32>,
    affinity_yield_ms: Option<u64>,
    fable_governor_enabled: Option<bool>,
    fable_governor_burst: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Default)]
// VIBE-3641 R2: a key this table does not know is refused by name; it
// decides money, so a misspelt limit never falls back to its default.
#[serde(deny_unknown_fields)]
struct RawClassifier {
    #[serde(default)]
    enabled: Option<bool>,
    upstream_url: Option<String>,
    model: Option<String>,
    account: Option<String>,
    fallback_account: Option<String>,
    system_prompt_path: Option<PathBuf>,
    #[serde(default)]
    decision_mode: Option<ClassifierDecisionMode>,
    #[serde(default)]
    on_abstain: Option<ClassifierAbstainPolicy>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    daily_budget_usd: Option<f64>,
    max_concurrency: Option<usize>,
    max_rpm: Option<u32>,
    cache_ttl_secs: Option<u64>,
    max_payload_bytes: Option<usize>,
    /// Deprecated compatibility input. Classifiers are advisory-only; this
    /// value is ignored after emitting a warning.
    #[serde(default)]
    fail_closed: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawBridge {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    concurrency_per_provider: Option<usize>,
    #[serde(default)]
    queue_capacity: Option<usize>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    max_depth: Option<u8>,
    #[serde(default)]
    retention_hours: Option<u64>,
    #[serde(default)]
    network_ceiling: Option<String>,
    #[serde(default)]
    codex_fallback_models: Vec<String>,
    #[serde(default)]
    claude_fallback_models: Vec<String>,
    #[serde(default)]
    required_checks: Vec<String>,
    /// BEY-7181: opt the generated bridge-child Codex provider block into
    /// `capabilities.remote_compaction = "v2"`. Absent means `false`.
    #[serde(default)]
    codex_remote_compaction_v2: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct ApiOverflowConfig {
    pub enabled: bool,
    pub account: Option<String>,
    pub daily_budget_usd: f64,
    /// True only when `daily_budget_usd` was explicitly operator-set (config key
    /// present or env override applied). The `daily_budget_usd` fallback is a
    /// convenience default for math, never authorization: enabling the paid lane
    /// on the silent default is refused (N9/A2). Not serialized/deserialized —
    /// derived at resolve time.
    pub budget_explicit: bool,
    pub warmup_requests: u64,
    pub warmup_ms: u64,
    pub key_env: Option<String>,
    pub max_output_tokens: u64,
    pub reservation_output_tokens: u64,
    /// N9/A2: fixed seconds offset shifting the daily budget window off raw UTC to
    /// the operator's authorization day. Default 0 = UTC. Operator-wide.
    pub budget_reset_offset_secs: i64,
    /// Soft paid target (USD per pool per budget day). Default 100.0. ADVISORY
    /// on the legacy actuator: it
    /// raises an alert when settled spend crosses it but never refuses a
    /// dispatch. `daily_budget_usd` and `emergency_ceiling_usd` are the two
    /// keys that actually gate admission today.
    pub normal_target_usd: f64,
    /// Hard paid ceiling (USD per pool per budget day), checked against settled
    /// strict liability plus all in-flight strict holds. The daily budget uses
    /// realistic holds and stays soft. `None` (the default) adds no hard bound;
    /// a project ceiling can still apply. `Some(0.0)` disables paid dispatch.
    /// Settlement alerts use the lower configured daily budget or ceiling.
    pub emergency_ceiling_usd: Option<f64>,
    /// Model families that may NEVER spill to the metered lane, matched as a
    /// case-insensitive substring of the routed model (e.g. `fable`).
    ///
    /// EMPTY BY DEFAULT, which preserves the A15 "never bottom out" waterfall.
    /// Enabling it is a deliberate trade: the excluded family will return an
    /// honest 429 once its subscription share is exhausted rather than billing
    /// the premium metered rate.
    pub excluded_model_families: Vec<String>,
    /// An explicit, operator-managed Anthropic Console grant. Absence means
    /// that no provider credit is assumed or authorized.
    pub credit_envelope: Option<ApiCreditEnvelope>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ApiCreditEnvelope {
    pub grant_id: String,
    pub grant_usd: f64,
    /// Canonical integer amount used by the durable provider-credit ledger.
    #[serde(skip)]
    pub grant_micros: u64,
    pub expires_at: String,
    #[serde(skip)]
    pub expires_at_epoch_secs: u64,
    pub source: String,
}

impl ApiOverflowConfig {
    /// The daily USD cap the legacy actuator actually enforces.
    ///
    /// `emergency_ceiling_usd` can only lower it (DEF-136), so an operator who
    /// tightens the ceiling never has to also remember to lower
    /// `daily_budget_usd`, and `Some(0.0)` disables paid dispatch.
    pub fn effective_daily_budget_usd(&self) -> f64 {
        match self.emergency_ceiling_usd {
            Some(ceiling) if ceiling.is_finite() && ceiling >= 0.0 => {
                ceiling.min(self.daily_budget_usd)
            }
            _ => self.daily_budget_usd,
        }
    }

    /// Whether `model` belongs to a family the operator has kept off the
    /// metered lane. Empty config = nothing excluded (the A15 default).
    pub fn family_excluded_from_spill(&self, model: &str) -> bool {
        if self.excluded_model_families.is_empty() {
            return false;
        }
        let model = model.to_ascii_lowercase();
        self.excluded_model_families
            .iter()
            .any(|family| !family.is_empty() && model.contains(&family.to_ascii_lowercase()))
    }
}

impl Default for ApiOverflowConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            account: None,
            daily_budget_usd: 500.0,
            budget_explicit: false,
            warmup_requests: 3,
            warmup_ms: 20_000,
            key_env: None,
            max_output_tokens: 32_768,
            reservation_output_tokens: 8_192,
            budget_reset_offset_secs: 0,
            normal_target_usd: 100.0,
            emergency_ceiling_usd: None,
            excluded_model_families: Vec::new(),
            credit_envelope: None,
        }
    }
}

fn parse_credit_expiry(value: &str) -> Result<u64> {
    if let Ok(epoch) = value.parse::<u64>() {
        return Ok(epoch);
    }
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        bail!(
            "credit_envelope.expires_at must be Unix seconds or UTC RFC3339 (YYYY-MM-DDTHH:MM:SSZ)"
        );
    }
    let number = |range: std::ops::Range<usize>| -> Result<u64> {
        std::str::from_utf8(&bytes[range])
            .ok()
            .and_then(|text| text.parse().ok())
            .context("credit_envelope.expires_at contains a non-numeric component")
    };
    let year = number(0..4)? as i64;
    let month = number(5..7)? as i64;
    let day = number(8..10)? as i64;
    let hour = number(11..13)?;
    let minute = number(14..16)?;
    let second = number(17..19)?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        bail!("credit_envelope.expires_at is outside the UTC calendar range");
    }
    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 if leap_year => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=days_in_month).contains(&day) {
        bail!("credit_envelope.expires_at is outside the UTC calendar range");
    }
    // Proleptic Gregorian conversion anchored at Unix day 0.
    let adjusted_year = year - i64::from(month <= 2);
    let era = (if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    }) / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_index = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146097 + day_of_era - 719468;
    if days < 0 {
        bail!("credit_envelope.expires_at must not be before the Unix epoch");
    }
    Ok((days as u64) * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn resolve_credit_envelope(raw: Option<RawApiCreditEnvelope>) -> Result<Option<ApiCreditEnvelope>> {
    let Some(raw) = raw else { return Ok(None) };
    let grant_id = raw.grant_id.trim();
    if grant_id.is_empty() || grant_id.len() > 128 {
        bail!("credit_envelope.grant_id must contain 1..=128 non-whitespace bytes");
    }
    let source = raw.source.trim();
    if source.is_empty() || source.len() > 128 {
        bail!("credit_envelope.source must contain 1..=128 non-whitespace bytes");
    }
    if !raw.grant_usd.is_finite() || raw.grant_usd < 0.0 {
        bail!("credit_envelope.grant_usd must be finite and non-negative");
    }
    let grant_micros = crate::pricing::usd_to_micros(raw.grant_usd)
        .map_err(|_| anyhow::anyhow!("credit_envelope.grant_usd exceeds the signed ledger range"))?
        .0;
    let expires_at_epoch_secs = parse_credit_expiry(raw.expires_at.trim())?;
    Ok(Some(ApiCreditEnvelope {
        grant_id: grant_id.to_owned(),
        grant_usd: raw.grant_usd,
        grant_micros,
        expires_at: raw.expires_at.trim().to_owned(),
        expires_at_epoch_secs,
        source: source.to_owned(),
    }))
}

/// N9/A2: enabling the paid overflow lane requires an explicit daily budget. The
/// inherited `$500/day` (~$15k/mo) default is not authorization. Returns the
/// refusal message when the lane is enabled without an operator-set
/// `daily_budget_usd`; `None` otherwise. Consulted at config load (startup) and
/// surfaced by `throttle doctor`.
pub fn overflow_budget_authorization_error(
    pool: &str,
    overflow: &ApiOverflowConfig,
) -> Option<String> {
    if overflow.enabled && !overflow.budget_explicit {
        Some(format!(
            "pools.{pool}.overflow.enabled = true requires an explicit daily_budget_usd \
             (the silent $500/day default is not authorization); set \
             pools.{pool}.overflow.daily_budget_usd"
        ))
    } else {
        None
    }
}

/// Convert a positive config-owned USD counter at the exact durable boundary.
/// Resolved configs and programmatically constructed configs both pass through
/// this helper before authority can be seeded. A typed `MicroDollars` value is
/// still not persistable when it exceeds SQLite's signed INTEGER range.
pub(crate) fn positive_durable_usd_micros(
    field: &str,
    usd: f64,
) -> Result<crate::pricing::MicroDollars> {
    if !usd.is_finite() || usd <= 0.0 {
        bail!("{field} must be finite and greater than zero");
    }
    crate::pricing::usd_to_micros(usd)
        .map_err(|_| anyhow::anyhow!("{field} exceeds the signed ledger range"))
}

/// Phase-8 A10/D2: sanity-check the resolved overflow money decisions.
/// Fail-closed at startup: a non-finite or negative value, or a ceiling
/// BELOW the soft target (a contradiction — the emergency backstop can never
/// sit under the routine steering target), refuses the load with an explicit
/// message. Returns the refusal message; `None` when valid.
pub fn overflow_decision_register_validation_error(
    pool: &str,
    overflow: &ApiOverflowConfig,
) -> Option<String> {
    if !overflow.normal_target_usd.is_finite() || overflow.normal_target_usd <= 0.0 {
        return Some(format!(
            "pools.{pool}.overflow.normal_target_usd must be finite and > 0 \
             (got {})",
            overflow.normal_target_usd
        ));
    }
    if let Some(ceiling) = overflow.emergency_ceiling_usd {
        if !ceiling.is_finite() || ceiling < 0.0 {
            return Some(format!(
                "pools.{pool}.overflow.emergency_ceiling_usd must be finite and >= 0 \
                 (got {ceiling}); Some(0.0) is the explicit intentional-zero decision"
            ));
        }
        if ceiling > 0.0 && ceiling < overflow.normal_target_usd {
            return Some(format!(
                "pools.{pool}.overflow.emergency_ceiling_usd ({ceiling}) must not sit \
                 BELOW normal_target_usd ({}) — the emergency backstop can never be \
                 tighter than the routine steering target",
                overflow.normal_target_usd
            ));
        }
    }
    None
}

/// Which PAID Fable billing rungs are enabled past the free subscription
/// share (Phase 6 Task 16, A15). The config-file spelling of the pure
/// kernel's billing target — kept config-local so serve-side config never
/// reaches the control-plane module path (shadow-purity A2); the composition
/// root / tests map it 1:1 onto the kernel enum. `both` (the default) walks
/// same-account credits THEN the bounded metered overflow — the
/// never-bottoms-out-by-default posture.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FableBillingTarget {
    /// Only same-account credits (the overflow rung is disabled).
    Credits,
    /// Only metered pool overflow (the credit rung is disabled).
    Overflow,
    /// Credits first, then the bounded metered overflow (the default).
    #[default]
    Both,
}

/// What happens when a SET `fable_credit_budget_usd` cap is reached AND the
/// bounded overflow rung is also unavailable (aggregate-paid-exhaustion —
/// A15's ONE true edge). The only supported posture is `graceful`: queue +
/// honest-429 + `Retry-After` + alert — never a silent stop (Phase 6 Task 16).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnCreditCap {
    /// Degrade gracefully at aggregate-paid-exhaustion (the never-stop rule).
    #[default]
    Graceful,
}

/// The A15 free Fable subscription share (the 50% billing boundary — never an
/// admission boundary). The per-account `fable_subscription_share` default.
pub const DEFAULT_FABLE_SUBSCRIPTION_SHARE: f64 = 0.50;

/// Validate the operator-owned Fable subscription fraction before any cold
/// calibration or durable quota projection can reinterpret it. NaN compares
/// false to both bounds, so finiteness is an explicit part of the contract.
pub(crate) fn validate_fable_subscription_share(account: &str, share: f64) -> Result<()> {
    if !share.is_finite() || !(0.0..=1.0).contains(&share) {
        bail!("Account '{account}' fable_subscription_share must be a finite fraction in [0, 1]");
    }
    Ok(())
}

/// Convert an explicit Fable credit cap without letting invalid money acquire
/// the absent/null unlimited meaning. SQLite quota values are signed integers,
/// so a numerically valid `u64` conversion must still fit `i64` exactly.
pub(crate) fn fable_credit_budget_micros(
    account: &str,
    usd: Option<f64>,
) -> Result<Option<crate::pricing::MicroDollars>> {
    let Some(usd) = usd else {
        return Ok(None);
    };
    if !usd.is_finite() || usd < 0.0 {
        bail!("Account '{account}' fable_credit_budget_usd must be finite and non-negative");
    }
    let micros = crate::pricing::usd_to_micros(usd).map_err(|_| {
        anyhow::anyhow!(
            "Account '{account}' fable_credit_budget_usd exceeds the signed ledger range"
        )
    })?;
    Ok(Some(micros))
}

// `Eq` dropped (not derived) since Phase 6 Task 16: `fable_subscription_share`
// / `fable_credit_budget_usd` are f64 config values; the duplicate-attachment
// collapse only needs `PartialEq`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
// VIBE-3641 R2: a key an account does not know is refused by name; an
// account's budget and provider decide money.
#[serde(deny_unknown_fields)]
struct RawAccount {
    name: String,
    /// The effective plan label plus whether this block declared it (DEF-625).
    #[serde(default)]
    plan_type: RawPlanType,
    /// "anthropic" (default) | "openai" / "codex" | "groq" | "mistral" | "local" | …
    #[serde(default)]
    provider: Option<String>,
    /// Inline API key (use api_key_env for better security).
    #[serde(default)]
    api_key: Option<String>,
    /// Name of an environment variable that holds the API key.
    #[serde(default)]
    api_key_env: Option<String>,
    /// Per-account upstream URL override (required for Local provider).
    #[serde(default)]
    upstream_url: Option<String>,
    /// Pin this account to a specific model, overriding global model_mapping
    /// and the provider's default_model(). Useful for mixing model tiers.
    #[serde(default)]
    model: Option<String>,
    /// Optional descriptive ownership/source metadata retained for migration.
    #[serde(default)]
    #[serde(rename = "owner")]
    _owner: Option<String>,
    #[serde(default)]
    credential_source: Option<String>,
    /// Opaque identifier in the selected credential source. This is metadata,
    /// never the credential value itself.
    #[serde(default)]
    credential_id: Option<String>,
    /// A15 (Phase 6 Task 16, schema-additive): the free Fable subscription
    /// share for this account — the 50% BILLING boundary, never an admission
    /// boundary. Default `0.50`.
    #[serde(default)]
    fable_subscription_share: Option<f64>,
    /// A15: which paid billing rungs are enabled past the free share.
    /// Default `both` (credits then bounded overflow — never bottoms out).
    #[serde(default)]
    billing_target: Option<FableBillingTarget>,
    /// A15: the operator credit budget in USD. `null`/absent ⇒
    /// unlimited-but-visible (the never-hard-stop default).
    #[serde(default)]
    fable_credit_budget_usd: Option<f64>,
    /// A15: the posture when a SET credit cap is reached at
    /// aggregate-paid-exhaustion. Default (and only) `graceful`.
    #[serde(default)]
    on_credit_cap: Option<OnCreditCap>,
    /// Team attachment hint (schema-v4 additive optional field — teams/shared
    /// pool, docs/plans/teams-shared-pool-strategy.md §3.2 T1). A team account
    /// is `website-broker` + the broker's canonical UUID `team_id`; CLI slugs
    /// are resolved before persistence. The lease response is the attribution
    /// anchor — this value is only a request hint (F3).
    #[serde(default)]
    team_id: Option<String>,
    /// R-017 (DEF-159, schema-additive optional): BestEffort headroom slots
    /// for this account — the operator-authoritative producer for the
    /// retained `be-headroom:{account}` compatibility domain. Explicit `0`
    /// is an explicit block (A3/D2 doctrine); ABSENT means "not configured,
    /// therefore not seeded". Consumed only by `cli::startup_entitlements`
    /// into the non-actuating shadow host. Authority:
    /// docs/design/decisions/emergency-ceiling-and-best-effort-seeding.md.
    #[serde(default)]
    best_effort_headroom: Option<u64>,
    /// R-017 (DEF-159, schema-additive optional): per-source BestEffort caps
    /// (`source -> concurrent slots`) — the operator-authoritative producer
    /// for `be-source:{account}:{source}` (D12). Explicit `0` is an explicit
    /// block; an ABSENT map seeds nothing. Same consumer and authority as
    /// `best_effort_headroom` above.
    #[serde(default)]
    best_effort_source_caps: Option<std::collections::BTreeMap<String, u64>>,
}

fn default_host() -> String {
    "127.0.0.1".into()
}

pub fn default_instance_name() -> String {
    hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "throttle".into())
}
fn default_port() -> u16 {
    throttle_base::product::PRODUCTION_IDENTITY
        .default_ports
        .claude
}
fn default_control_port() -> u16 {
    throttle_base::product::PRODUCTION_IDENTITY
        .default_ports
        .control
}
fn default_log_level() -> String {
    "info".into()
}
fn default_plan_type() -> String {
    "pro".into()
}

/// One account block's `plan_type` and whether the block actually declared it
/// (DEF-625). An absent key keeps the historical [`default_plan_type`] value,
/// so existing configs load and route exactly as before, but the provenance
/// survives resolution: status must never present the loader's placeholder as
/// the account's real plan.
#[derive(Debug, Clone)]
struct RawPlanType {
    value: String,
    declared: bool,
}

impl Default for RawPlanType {
    fn default() -> Self {
        Self {
            value: default_plan_type(),
            declared: false,
        }
    }
}

impl<'de> Deserialize<'de> for RawPlanType {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(|value| Self {
            value,
            declared: true,
        })
    }
}

/// Identical-duplicate collapse compares the effective value only, exactly as
/// it did while this field was a defaulted `String`: provenance must never
/// turn a previously accepted duplicate attachment into a load-time conflict.
impl PartialEq for RawPlanType {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

/// Where a resolved account's `plan_type` came from (DEF-625).
///
/// Provider observation is deliberately not a variant: the Codex plan the
/// provider reports lives in the resident resource snapshot
/// (`codex_resources.plan_type` on `/status`), never in this config value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanTypeSource {
    /// The account block declared `plan_type`, or the account was built
    /// programmatically with an explicit value.
    Declared,
    /// The block declared no `plan_type`; the loader supplied the historical
    /// `"pro"` default. A local placeholder, never provider truth.
    Default,
}

impl PlanTypeSource {
    /// The stable wire spelling used by the status surfaces.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Default => "default",
        }
    }
}

// ---------------------------------------------------------------------------
// Resolved config types
// ---------------------------------------------------------------------------

// `RoutingStrategy` is a leaf primitive shared by `state`/`router`; it now
// lives in `throttle-base` and is re-exported here so `crate::config::
// RoutingStrategy` keeps resolving. Definition is byte-identical.
pub use throttle_base::RoutingStrategy;

/// D7 legacy-listener disposition marker (Phase 6 Task 17).
///
/// The legacy provider listeners (the Claude/Codex/Kimi data planes on their
/// configured pool ports) are **pass-through OUTSIDE the v2
/// scheduler**: they forward to the durable legacy serve loops (the sole
/// subscription actuator) and are neither scheduler-gated nor bearer-auth'd —
/// their authentication is the upstream provider credential itself. The two
/// auth-gated exceptions are the control plane (`ControlAuth`, required even
/// in share mode — N1) and the Shannon gateway
/// (`shannon_gateway_host:shannon_gateway_port`, default `0.0.0.0:18082`,
/// A10 — Throttle chose an authenticated Docker-reachable listener over a
/// loopback-only one). This marker documents that disposition explicitly so
/// the guard suite (`tests/v2_control_auth_share_mode.rs`) pins it.
pub const LEGACY_LISTENER_DISPOSITION: &str = "passthrough";

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    /// Port for the control plane (/status, /use, /health) — sees all accounts.
    pub control_port: u16,
    pub log_level: String,
    pub upstream_url: String,
    /// When set, remote requests must supply this value as `x-api-key`.
    pub remote_key: Option<String>,
    /// Dedicated Docker-reachable listener for Shannon. Authentication is
    /// always required with the install-scoped Shannon token; this never
    /// changes the bind address of the ordinary proxy or control plane.
    pub shannon_gateway_host: Option<String>,
    pub shannon_gateway_port: Option<u16>,
    /// Relay URL for `throttle share` / `throttle connect`. No baked default —
    /// the operator deploys `relay/` on a domain they own and sets this in
    /// config.toml or via THROTTLE_RELAY_URL. Resolved on use by
    /// [`resolve_relay_url`].
    pub relay_url: Option<String>,
    /// Custom domain for permanent online sharing (e.g. https://throttle.mysite.com).
    pub custom_domain: Option<String>,
    /// Conversation stickiness TTL in milliseconds.
    pub sticky_ttl_ms: u64,
    /// Accounts whose 5h window resets within this many seconds are preferred ("use-it-or-lose-it").
    pub expiry_soon_secs: u64,
    /// Which routing algorithm to use for account selection.
    pub routing_strategy: RoutingStrategy,
    /// Request timeout in seconds. The Anthropic serve loop (Claude, Kimi,
    /// DeepSeek, Muse Code and Z.ai listeners) bounds each attempt's wait for
    /// response headers, and a non-streaming body from the same dispatch
    /// instant, by it (BEY-7179 WP-1). It is never a whole-stream cap: an
    /// event stream is bounded by `stream_idle_timeout_secs` only, so a long
    /// healthy SSE turn is never aborted. Codex keeps its inactivity-bounded
    /// header wait.
    pub request_timeout_secs: u64,
    /// Upstream TCP+TLS connect timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Max idle gap between reads on a streamed upstream response, in
    /// seconds. Idle-based (resets on every read), never a total-duration
    /// cap: a stalled upstream is cut, a long healthy stream is not.
    pub stream_idle_timeout_secs: Option<u64>,
    /// Per-IP rate limit in requests per minute (0 = disabled, default disabled).
    pub rate_limit_rpm: u32,
    /// Trust X-Real-IP for per-IP rate limiting (only when behind a trusted proxy).
    pub trust_proxy_headers: bool,
    /// Enable periodic health-check probes for all accounts.
    pub health_check_enabled: bool,
    /// Seconds between health-check probe rounds.
    pub health_check_interval_secs: u64,
    /// Per-account probe timeout in seconds.
    pub health_check_timeout_secs: u64,
    /// Optional relay-server URL for cross-instance history aggregation.
    pub telemetry_url: Option<String>,
    /// Bearer token for the relay-server.
    pub telemetry_token: Option<String>,
    /// Identifier for this throttle instance sent in telemetry payloads.
    pub instance_name: String,
    /// Per-account burst rate limit in requests per minute (0 = disabled).
    pub burst_rpm_limit: u32,
    /// Fallback model when all accounts are on cooldown.
    pub fallback_model: Option<String>,
    /// Send anonymous usage telemetry to Supabase (default: true).
    pub telemetry: bool,
    /// Account reserved for auto-mode safety-classifier side-calls (see RawServer).
    pub classifier_account: Option<String>,
    /// Path to an advisory custom-classifier rubric (see RawServer).
    pub classifier_system_prompt_path: Option<String>,
    /// Account to try once if the primary classifier lane errors (see RawServer).
    pub classifier_fallback_account: Option<String>,
    /// Max ms a request waits in the all-cooling loop before spill/backpressure.
    pub max_startup_wait_ms: u64,
    /// Lane bus role authority (plan L2b): the fleet admin's exact lane
    /// trace. Validated at load (`lane_bus::registry::LaneRoles::parse`).
    pub lane_fleet_admin: Option<String>,
    /// Lane bus role authority: board → that board's coordinator trace.
    /// Validated at load.
    pub lane_coordinators: BTreeMap<String, String>,
    /// `[server.lane_roles]` (lanes2 D3): the role projection's trust
    /// anchor; `None` keeps the two keys above as the only role authority,
    /// `Some` makes the verified projection the ONLY one (the keys ignored).
    pub lane_roles: Option<LaneRolesConfig>,
    /// `[server].lane_message_custody` (default false): lanes2 D2 idempotent
    /// message custody on the classic state engine. Off until the INT-11
    /// store-lock budget is qualified (the custody commit's WAL fsync runs
    /// under the engine store mutex); off, the custody routes answer `503
    /// lane_operation_owner_unavailable`. The RC agent ignores it (its owner
    /// is the platform).
    pub lane_message_custody: bool,
    /// `[server].claude_gateway_attachment` (default false, WP-2 step 0,
    /// BEY-7180): the managed-local Claude attachment writes Claude Code's
    /// gateway provider mode (`CLAUDE_CODE_USE_GATEWAY=1`, the local bearer as
    /// `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_GATEWAY_HINT_HEADERS=1`, a blank
    /// `ANTHROPIC_API_KEY`) instead of API-key mode. Opt-in until real-client
    /// qualification (WP-7); it grants no budget, routing or quota authority.
    pub claude_gateway_attachment: bool,
    /// `[server].lane_messaging` (default false): lane-bus T3 turn delivery
    /// (content appended to billed requests; off until M8 is measured).
    pub lane_messaging: bool,
    /// `[server].lane_messaging_measure_traces` (default empty): the M8
    /// switch — exact lane traces that receive delivery while the flag is off.
    pub lane_messaging_measure_traces: Vec<String>,
    /// `[server.ingress]` (Lanes 2.0 INT-09): request ingress bounds charged
    /// before provider admission. Default: the dev profile.
    pub ingress: crate::ingress_manifest::IngressManifest,
    /// `[server.lanes_binding]` (Lanes 2.0 INT-04): managed-credential
    /// admission. Default: every credential unbound (today's behavior).
    pub lanes_binding: LanesBindingConfig,
}

/// Whether a presented client credential carries ordinary unbound traffic or
/// is bound to managed Lanes runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LanesCredentialMode {
    /// Ordinary traffic: a request without a Lanes binding is served as
    /// before; a request that presents one is still verified.
    #[default]
    Unbound,
    /// Bound to managed runs: a request without its Lanes binding is refused
    /// `403 authority_forbidden` before its body is read — never served as
    /// unbound fallback.
    Managed,
}

/// Upper bound on each `[server.lanes_binding]` credential list.
pub const LANES_BINDING_MAX_CREDENTIALS: usize = 256;

/// `[server.lanes_binding]` (Lanes 2.0 TI §5 INT-04, plan lane D4). Lists
/// hold `sha256:<hex>` references of presented client credentials
/// (`execution_grant::lanes_credential_ref`), never the credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct LanesBindingConfig {
    /// The mode of a credential named in neither list (and of a request that
    /// presents no credential). `unbound` keeps today's behavior.
    pub default_mode: LanesCredentialMode,
    /// Credentials bound to managed runs.
    pub managed_credentials: std::collections::BTreeSet<String>,
    /// Credentials explicitly configured for ordinary unbound traffic; the
    /// only way to keep one unbound under `default_mode = "managed"`.
    pub unbound_credentials: std::collections::BTreeSet<String>,
}

impl LanesBindingConfig {
    /// The mode for a presented credential reference (O(log n), no I/O).
    pub fn mode_for(&self, credential_ref: Option<&str>) -> LanesCredentialMode {
        match credential_ref {
            Some(reference) if self.managed_credentials.contains(reference) => {
                LanesCredentialMode::Managed
            }
            Some(reference) if self.unbound_credentials.contains(reference) => {
                LanesCredentialMode::Unbound
            }
            _ => self.default_mode,
        }
    }

    /// The admission mode for a request whose listener authentication
    /// accepted `credential_ref` (INT-04). On a listener that verifies no
    /// credential (`authenticated == false`, no `server.remote_key`) a
    /// presented credential is self-asserted, so naming it in a list could
    /// never bind it: there, any configured managed credential makes EVERY
    /// request managed (fail closed). Config load refuses such a table; this
    /// guard covers a configuration built in code.
    pub fn admission_mode(
        &self,
        credential_ref: Option<&str>,
        authenticated: bool,
    ) -> LanesCredentialMode {
        if !authenticated && !self.managed_credentials.is_empty() {
            return LanesCredentialMode::Managed;
        }
        self.mode_for(credential_ref)
    }

    /// Whether any credential can be managed (the serve path skips the
    /// credential digest when neither this nor a carrier asks for it).
    pub fn is_active(&self) -> bool {
        self.default_mode == LanesCredentialMode::Managed || !self.managed_credentials.is_empty()
    }

    /// [`Self::validate`] plus the listener rule: credential lists name
    /// credentials the listener must VERIFY, so they require
    /// `server.remote_key` (a `local_open` data plane verifies nothing, and a
    /// managed credential's holder could simply omit or replace it). Without
    /// a remote key only `default_mode` may be set: `managed` binds every
    /// request, `unbound` none.
    pub fn validate_for_listener(&self, authenticated: bool) -> Result<()> {
        self.validate()?;
        if !authenticated
            && (!self.managed_credentials.is_empty() || !self.unbound_credentials.is_empty())
        {
            bail!(
                "server.lanes_binding credential lists require server.remote_key: a local_open data plane verifies no credential, so a listed credential could be omitted or replaced (set only default_mode there)"
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        for (name, list) in [
            ("managed_credentials", &self.managed_credentials),
            ("unbound_credentials", &self.unbound_credentials),
        ] {
            if list.len() > LANES_BINDING_MAX_CREDENTIALS {
                bail!(
                    "server.lanes_binding.{name} holds more than {LANES_BINDING_MAX_CREDENTIALS} entries"
                );
            }
            for reference in list {
                let hex = reference.strip_prefix("sha256:").unwrap_or("");
                if hex.len() != 64
                    || !hex
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    bail!("server.lanes_binding.{name} entries must be sha256:<64 lowercase hex>");
                }
            }
        }
        if let Some(both) = self
            .managed_credentials
            .intersection(&self.unbound_credentials)
            .next()
        {
            bail!("server.lanes_binding names {both} as both managed and unbound");
        }
        Ok(())
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: throttle_base::product::PRODUCTION_IDENTITY
                .default_ports
                .claude,
            control_port: throttle_base::product::PRODUCTION_IDENTITY
                .default_ports
                .control,
            log_level: "info".into(),
            upstream_url: "https://api.anthropic.com".into(),
            remote_key: None,
            shannon_gateway_host: None,
            shannon_gateway_port: None,
            relay_url: None,
            custom_domain: None,
            sticky_ttl_ms: 10 * 60 * 1000,
            expiry_soon_secs: 30 * 60,
            routing_strategy: RoutingStrategy::Maximus,
            request_timeout_secs: 600,
            connect_timeout_secs: 15,
            stream_idle_timeout_secs: None,
            rate_limit_rpm: 0,
            trust_proxy_headers: false,
            health_check_enabled: true,
            health_check_interval_secs: 300,
            health_check_timeout_secs: 10,
            telemetry_url: None,
            telemetry_token: None,
            instance_name: default_instance_name(),
            burst_rpm_limit: 10,
            fallback_model: None,
            telemetry: true,
            classifier_account: None,
            classifier_system_prompt_path: None,
            classifier_fallback_account: None,
            max_startup_wait_ms: 8_000,
            lane_fleet_admin: None,
            lane_coordinators: BTreeMap::new(),
            lane_roles: None,
            lane_message_custody: false,
            claude_gateway_attachment: false,
            lane_messaging: false,
            lane_messaging_measure_traces: Vec::new(),
            ingress: crate::ingress_manifest::IngressManifest::default(),
            lanes_binding: LanesBindingConfig::default(),
        }
    }
}

/// Validated timing authority for the periodic health-check actor.
///
/// Both values eventually become monotonic deadlines, while the interval also
/// enters the persisted epoch-millisecond backoff domain. Keep those domains
/// explicit: a hostile but syntactically valid `u64` must be refused during
/// config loading rather than panic inside Tokio or wrap into a rapid scan.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HealthCheckTiming {
    pub(crate) interval: std::time::Duration,
    pub(crate) timeout: std::time::Duration,
    pub(crate) interval_ms: u64,
}

pub(crate) fn checked_health_check_timing_at(
    now: std::time::Instant,
    interval_secs: u64,
    timeout_secs: u64,
) -> Result<HealthCheckTiming> {
    if interval_secs == 0 {
        bail!(
            "server.health_check_interval_secs must be greater than zero when health checks are enabled"
        );
    }
    if timeout_secs == 0 {
        bail!(
            "server.health_check_timeout_secs must be greater than zero when health checks are enabled"
        );
    }

    let interval_ms = interval_secs
        .checked_mul(1_000)
        .context("server.health_check_interval_secs exceeds the millisecond duration range")?;
    let interval = std::time::Duration::from_secs(interval_secs);
    let timeout = std::time::Duration::from_secs(timeout_secs);
    now.checked_add(interval)
        .context("server.health_check_interval_secs exceeds the monotonic deadline range")?;
    now.checked_add(timeout)
        .context("server.health_check_timeout_secs exceeds the monotonic deadline range")?;

    Ok(HealthCheckTiming {
        interval,
        timeout,
        interval_ms,
    })
}

pub(crate) fn checked_health_check_timing(
    interval_secs: u64,
    timeout_secs: u64,
) -> Result<HealthCheckTiming> {
    checked_health_check_timing_at(std::time::Instant::now(), interval_secs, timeout_secs)
}

/// Returned when a command needs a relay URL but none is configured. The fork
/// ships no default relay domain — the operator deploys `relay/` (or
/// `throttle relay serve`) on infrastructure they own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoRelayConfigured {
    // Owned, not `&'static str`: the variable NAME is now derived from the
    // product identity at call time (Phase 0.4) rather than being a literal.
    env_hint: String,
}

impl std::fmt::Display for NoRelayConfigured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "no relay configured: deploy relay/ to your own domain and set relay_url in config.toml or {}",
            self.env_hint
        )
    }
}

impl std::error::Error for NoRelayConfigured {}

/// Resolve the HTTP(S) relay URL: explicit config value → THROTTLE_RELAY_URL
/// → typed error.
pub fn resolve_relay_url(configured: Option<&str>) -> Result<String, NoRelayConfigured> {
    let name = throttle_base::product::PRODUCTION_IDENTITY.env_var("RELAY_URL");
    resolve_relay(configured, &name)
}

/// Resolve the WebSocket relay URL for `throttle live`: explicit value
/// (`--relay`) → THROTTLE_RELAY_WS_URL → typed error.
pub fn resolve_relay_ws_url(configured: Option<&str>) -> Result<String, NoRelayConfigured> {
    let name = throttle_base::product::PRODUCTION_IDENTITY.env_var("RELAY_WS_URL");
    resolve_relay(configured, &name)
}

fn resolve_relay(configured: Option<&str>, env_key: &str) -> Result<String, NoRelayConfigured> {
    if let Some(v) = configured {
        if !v.trim().is_empty() {
            return Ok(v.to_owned());
        }
    }
    match std::env::var(env_key) {
        Ok(v) if !v.trim().is_empty() => Ok(v),
        _ => Err(NoRelayConfigured {
            env_hint: env_key.to_owned(),
        }),
    }
}

#[derive(Debug, Clone)]
pub struct AccountConfig {
    pub name: String,
    pub plan_type: String,
    pub provider: Provider,
    /// `None` when the account has no credential.
    /// OAuth accounts: None means reauth required (shown as auth_failed).
    /// ApiKey accounts: None means key not yet configured.
    /// Local accounts: None is normal (no auth required).
    pub credential: Option<Credential>,
    /// Broker re-lease metadata, present only for `website-broker` accounts.
    /// Broker leases carry no refresh token, so the runtime lease lifecycle
    /// (renewal loop + 401 re-lease in `proxy`) re-resolves through the
    /// broker instead of the refresh-token path; it needs the broker base
    /// URL and credential_id, which otherwise never leave the loader.
    /// `None` for every other credential source.
    pub broker_lease: Option<BrokerLease>,
    /// Override the upstream base URL for this account.
    /// `None` means use `config.server.upstream_url` (primary provider) or
    /// `provider.default_upstream_url()` (non-primary provider).
    pub upstream_url: Option<String>,
    /// Pin this account to a specific model name.
    /// Overrides both `model_mapping` and `provider.default_model()`.
    pub model: Option<String>,
    /// A15 (Phase 6 Task 16): the free Fable subscription share — the 50%
    /// BILLING boundary (never an admission boundary). Schema-additive;
    /// defaults to [`DEFAULT_FABLE_SUBSCRIPTION_SHARE`].
    pub fable_subscription_share: f64,
    /// A15: which paid Fable billing rungs are enabled past the free share
    /// (default [`FableBillingTarget::Both`] — never bottoms out by default).
    pub billing_target: FableBillingTarget,
    /// A15: the operator Fable credit budget in USD. `None` ⇒
    /// unlimited-but-visible (the never-hard-stop default); a set value is
    /// converted at the composition seam by the ONE canonical
    /// `usd_to_micros` rule, never stored as money at rest.
    pub fable_credit_budget_usd: Option<f64>,
    /// A15: the posture at aggregate-paid-exhaustion when a SET credit cap
    /// is reached (default — and only — [`OnCreditCap::Graceful`]).
    pub on_credit_cap: OnCreditCap,
    /// Team attachment hint (teams/shared pool, §3.2 T1 of the strategy doc).
    /// `Some` only on `website-broker` accounts — config load fails closed on
    /// any local credential source combined with a team. The lease response,
    /// never this value, anchors attribution (F3).
    pub team_id: Option<String>,
}

/// Everything the runtime lease lifecycle needs to re-resolve a
/// `website-broker` account's credential without reloading config. The broker
/// client (`website::resolve_credential`) owns the fail-closed denial
/// semantics and the grace-ceiling clamp; this struct is just the addressing.
#[derive(Debug, Clone)]
pub struct BrokerLease {
    /// Resolved Website3 base URL (from `[website].url` / env / default).
    pub base_url: String,
    /// Raw `[website].cache_max_secs`; `None` means the compiled default.
    /// Clamped to `MAX_GRACE_CACHE_SECS` by the broker client.
    pub cache_max_secs: Option<u64>,
    /// The broker-side credential id this account leases.
    pub credential_id: String,
    /// Team attachment (T1/F3): populated from the account's config `team_id`
    /// hint at load and carried into every runtime re-lease, so the lease
    /// request asks for the same team and the broker's response is validated
    /// against it (mismatch fails closed in `website::fetch_lease`). The
    /// observation/telemetry stamp reads THIS — never the bare config hint —
    /// so attribution exists only where a validated lease does.
    pub team_id: Option<String>,
    /// Broker-admitted actor paired with `team_id`. This is populated only
    /// from a validated lease response, never from local config.
    pub actor: Option<LeaseActorIdentity>,
}

impl AccountConfig {
    /// T1/F3: the lease-anchored team id, present only on a broker-leased
    /// account whose lease carries a validated `team_id`. Deliberately NOT
    /// the bare `team_id` config hint: attribution is broker-anchored, so a
    /// config edit alone can never re-label spend into another team.
    pub fn lease_team_id(&self) -> Option<&str> {
        self.broker_lease
            .as_ref()
            .and_then(|lease| lease.team_id.as_deref())
    }

    pub fn lease_actor(&self) -> Option<&LeaseActorIdentity> {
        self.broker_lease
            .as_ref()
            .and_then(|lease| lease.actor.as_ref())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AttachmentInfo {
    pub name: String,
    pub provider: String,
    pub credential_source: String,
    pub credential_id: String,
}

/// Read attachment metadata without resolving any secret material. This also
/// works when every account has been detached, unlike the runtime loader.
pub fn attachment_inventory(path: &Path) -> Result<Vec<AttachmentInfo>> {
    let text = read_private_config_text_bounded(path, "configuration attachment inventory")?
        .with_context(|| format!("configuration {} does not exist", path.display()))?;
    attachment_inventory_from_text(path, &text)
}

/// Parse attachment metadata from the exact bytes already owned by the
/// private-config mutation lock.  Authoritative account writers use this
/// variant so their semantic precondition and replacement are derived from
/// one snapshot instead of an unlocked path read followed by a later write.
pub(crate) fn attachment_inventory_from_text(
    path: &Path,
    text: &str,
) -> Result<Vec<AttachmentInfo>> {
    let raw: RawConfig = toml::from_str(text)
        .with_context(|| format!("Failed to parse config: {}", path.display()))?;
    let schema = raw.schema_version.unwrap_or(1);
    let mut specs: Vec<(PoolKind, RawAccount)> = Vec::new();
    if schema >= NATIVE_POOLS_SCHEMA_VERSION {
        if let Some(pool) = raw.pools.claude {
            specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::Claude, a)));
        }
        if let Some(pool) = raw.pools.codex {
            specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::Codex, a)));
        }
        if let Some(pool) = raw.pools.kimi {
            specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::Kimi, a)));
        }
        if let Some(pool) = raw.pools.deepseek {
            specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::DeepSeek, a)));
        }
        if let Some(pool) = raw.pools.muse_code {
            specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::MuseCode, a)));
        }
        if let Some(pool) = raw.pools.zai {
            specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::Zai, a)));
        }
    }
    specs.extend(raw.accounts.into_iter().map(|a| (PoolKind::Legacy, a)));
    specs
        .into_iter()
        .map(|(pool, account)| {
            let source = CredentialSourceKind::parse(account.credential_source.as_deref())?;
            let name = scoped_account_name(pool, &account.name, schema);
            Ok(AttachmentInfo {
                credential_id: account.credential_id.unwrap_or_else(|| name.clone()),
                provider: account.provider.unwrap_or_else(|| match pool {
                    PoolKind::Codex => "openai".into(),
                    PoolKind::Kimi => "kimi".into(),
                    PoolKind::DeepSeek => "deepseek".into(),
                    PoolKind::MuseCode => "muse-code".into(),
                    PoolKind::Zai => "zai".into(),
                    PoolKind::Claude | PoolKind::Legacy => "anthropic".into(),
                }),
                credential_source: source.as_str().into(),
                name,
            })
        })
        .collect()
}

/// Schema v2 introduced native Claude and Codex pools. Keep this boundary
/// separate from the latest schema so v2 configs continue to load safely.
pub const NATIVE_POOLS_SCHEMA_VERSION: u32 = 2;
/// Schema v4 adds mandatory attachment references. Keep this boundary separate
/// from the latest schema so v4 configurations retain their validation after
/// later additive schema bumps.
pub const ATTACHMENT_REFERENCES_SCHEMA_VERSION: u32 = 4;
/// Schema v5 adds the strict local reserved-capacity money authority. An older
/// binary must reject a v5 config rather than silently ignore active bookings.
pub const RESERVED_CAPACITY_SCHEMA_VERSION: u32 = 5;
/// Schema v6 adds the Claude API grant. Admission reserves credit before
/// dispatch. Settlement records the measured cost, including any overage.
pub const API_CREDIT_ENVELOPE_SCHEMA_VERSION: u32 = 6;
pub const CONFIG_SCHEMA_VERSION: u32 = API_CREDIT_ENVELOPE_SCHEMA_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialSourceKind {
    LocalStore,
    ProviderCli,
    EnvFile,
    WebsiteBroker,
    None,
    Recorded,
}

impl CredentialSourceKind {
    pub fn parse(value: Option<&str>) -> Result<Self> {
        match value.unwrap_or("local-store") {
            "local-store" | "throttle_store" => Ok(Self::LocalStore),
            "provider-cli" | "codex_auth_file" | "claude_credentials_file" | "local_cli" => {
                Ok(Self::ProviderCli)
            }
            "env-file" => Ok(Self::EnvFile),
            "website-broker" => Ok(Self::WebsiteBroker),
            "none" => Ok(Self::None),
            "recorded" => Ok(Self::Recorded),
            other => bail!("Unsupported credential_source '{other}'"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalStore => "local-store",
            Self::ProviderCli => "provider-cli",
            Self::EnvFile => "env-file",
            Self::WebsiteBroker => "website-broker",
            Self::None => "none",
            Self::Recorded => "recorded",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PoolKind {
    Claude,
    Codex,
    Kimi,
    DeepSeek,
    /// `rename_all = "lowercase"` would spell this `musecode`; the pool name
    /// is hyphenated everywhere (TOML table, credential prefix, listener).
    #[serde(rename = "muse-code")]
    MuseCode,
    Zai,
    Legacy,
}

impl PoolKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Kimi => "kimi",
            Self::DeepSeek => "deepseek",
            Self::MuseCode => "muse-code",
            Self::Zai => "zai",
            Self::Legacy => "legacy",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub port: u16,
    /// Explicit pool override; absence inherits the server or provider default.
    pub stream_idle_timeout_secs: Option<u64>,
    pub routing_strategy: RoutingStrategy,
    pub traffic_control: TrafficControlConfig,
    pub overflow: ApiOverflowConfig,
    /// Whole-pool daily USD budget (D2). `Some` only for the DeepSeek pool,
    /// where an explicit positive value is REQUIRED before any account may
    /// load (the pool itself is the paid lane); every subscription pool
    /// refuses the key at resolve time, so it stays `None` there.
    pub daily_budget_usd: Option<f64>,
    pub fallback_models: Vec<String>,
    /// Retired compatibility value. It is normalized and may be reported back
    /// to operators, but routing ignores it and uses every eligible account.
    pub priority_accounts: Vec<String>,
}

impl PoolConfig {
    fn claude_default() -> Self {
        Self {
            port: throttle_base::product::PRODUCTION_IDENTITY
                .default_ports
                .claude,
            stream_idle_timeout_secs: None,
            routing_strategy: RoutingStrategy::Maximus,
            traffic_control: TrafficControlConfig::default(),
            overflow: ApiOverflowConfig::default(),
            daily_budget_usd: None,
            fallback_models: Vec::new(),
            priority_accounts: Vec::new(),
        }
    }

    /// Port 8095 matches this pool's provider-matrix row; 8082-8094 are taken
    /// (see `src/provider/data.rs`).
    fn kimi_default() -> Self {
        Self {
            port: throttle_base::product::PRODUCTION_IDENTITY
                .default_ports
                .kimi,
            stream_idle_timeout_secs: None,
            routing_strategy: RoutingStrategy::Maximus,
            // The measured Kimi subscription entitlement is 30 parallel
            // sessions. Keep the operator's configurable safety ceiling, but
            // do not clamp the provider-declared default to the generic 16.
            traffic_control: TrafficControlConfig {
                max_account_concurrency: 32,
                ..TrafficControlConfig::default()
            },
            overflow: ApiOverflowConfig::default(),
            daily_budget_usd: None,
            fallback_models: Vec::new(),
            priority_accounts: Vec::new(),
        }
    }

    /// Port 8090 matches this pool's provider-matrix row AND
    /// `PRODUCTION_IDENTITY.default_ports.deepseek` (plan D4 — never the
    /// `Provider::default_port()` fallback). Concurrency stays the generic 16:
    /// DeepSeek's provider-declared limit is account-level concurrency
    /// (2,500 flash / 500 pro), so the pool ceiling is Throttle's own knob,
    /// not a measured entitlement like Kimi's 30-session default.
    fn deepseek_default() -> Self {
        Self {
            port: throttle_base::product::PRODUCTION_IDENTITY
                .default_ports
                .deepseek,
            stream_idle_timeout_secs: None,
            routing_strategy: RoutingStrategy::Maximus,
            traffic_control: TrafficControlConfig::default(),
            overflow: ApiOverflowConfig::default(),
            daily_budget_usd: None,
            fallback_models: Vec::new(),
            priority_accounts: Vec::new(),
        }
    }

    /// Port 8097 matches this pool's provider-matrix row AND
    /// `PRODUCTION_IDENTITY.default_ports.muse_code`. Concurrency stays the
    /// generic 16: Muse publishes no measured parallel-session entitlement.
    fn muse_code_default() -> Self {
        Self {
            port: throttle_base::product::PRODUCTION_IDENTITY
                .default_ports
                .muse_code,
            stream_idle_timeout_secs: None,
            routing_strategy: RoutingStrategy::Maximus,
            traffic_control: TrafficControlConfig::default(),
            overflow: ApiOverflowConfig::default(),
            daily_budget_usd: None,
            fallback_models: Vec::new(),
            priority_accounts: Vec::new(),
        }
    }

    /// Port 8098 matches this pool's provider-matrix row AND
    /// `PRODUCTION_IDENTITY.default_ports.zai`. Concurrency stays the generic
    /// 16: the GLM Coding Plan publishes no measured parallel-session figure.
    fn zai_default() -> Self {
        Self {
            port: throttle_base::product::PRODUCTION_IDENTITY
                .default_ports
                .zai,
            stream_idle_timeout_secs: None,
            routing_strategy: RoutingStrategy::Maximus,
            traffic_control: TrafficControlConfig::default(),
            overflow: ApiOverflowConfig::default(),
            daily_budget_usd: None,
            fallback_models: Vec::new(),
            priority_accounts: Vec::new(),
        }
    }

    fn codex_default() -> Self {
        Self {
            port: throttle_base::product::PRODUCTION_IDENTITY
                .default_ports
                .codex,
            stream_idle_timeout_secs: None,
            routing_strategy: RoutingStrategy::Maximus,
            traffic_control: TrafficControlConfig::default(),
            overflow: ApiOverflowConfig::default(),
            daily_budget_usd: None,
            fallback_models: Vec::new(),
            priority_accounts: Vec::new(),
        }
    }
}

/// Named traffic-control sizing profile selected per pool. A profile only moves
/// the *static ceilings* the adaptive controller operates under — AIMD admission
/// (`limiter.rs`) and the pressure circuits (`pressure.rs`) remain the safety
/// net. A pool with no `profile` key keeps the compiled `interactive` defaults
/// exactly, so nothing is ever lowered by introducing profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficProfile {
    /// Today's laptop-sized compiled defaults. Unchanged, byte-for-byte.
    #[default]
    Interactive,
    /// Higher ceilings for sustained gateway traffic. This is generic pool
    /// sizing, not machine-team or consumer-specific authority.
    Gateway,
}

impl TrafficProfile {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "interactive" => Ok(Self::Interactive),
            // Decode-only configuration compatibility. The predecessor value
            // no longer selects a distinct product path; it canonicalizes to
            // generic sustained gateway sizing.
            "swarm" => Ok(Self::Gateway),
            "gateway" => Ok(Self::Gateway),
            other => {
                bail!("unknown traffic-control profile '{other}'; expected interactive or gateway")
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Interactive => "interactive",
            Self::Gateway => "gateway",
        }
    }

    /// Static ceilings this profile supplies. Explicit per-key overrides in a
    /// pool's `traffic_control` table still win over these. Interactive returns
    /// exactly the compiled defaults; gateway raises (never lowers) them,
    /// staying within doctor's sanity caps (queue<=1024, in_flight<=256,
    /// account<=64, rpm<=600) so a profiled pool still reads as healthy.
    fn ceilings(self) -> TrafficControlConfig {
        match self {
            Self::Interactive => TrafficControlConfig::default(),
            Self::Gateway => TrafficControlConfig {
                profile: self,
                queue_capacity: 1024,
                queue_wait_ms: 90_000,
                subscription_wait_ms: 250,
                max_upstream_attempts: 16,
                max_in_flight: 256,
                max_in_flight_per_trace: 32,
                max_overflow_in_flight: 16,
                // Above the interactive floor (4 since DEF-565 D5): the
                // gateway/fleet profile seeds prepaid capacity harder still.
                initial_account_concurrency: 8,
                max_account_concurrency: 32,
                initial_rpm_per_account: 20,
                max_rpm_per_account: 600,
                affinity_yield_ms: 3_000,
                fable_governor_enabled: false,
                fable_governor_burst: 20,
            },
        }
    }

    /// Generic gateway sizing has no consumer-specific account-count policy.
    pub fn account_count_advisory(self, _pool: &str, _accounts: usize) -> Option<String> {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficControlConfig {
    /// Sizing profile that supplied the ceilings below (before any explicit
    /// per-key overrides). `Interactive` for pools with no `profile` key.
    pub profile: TrafficProfile,
    pub queue_capacity: usize,
    pub queue_wait_ms: u64,
    pub subscription_wait_ms: u64,
    pub max_upstream_attempts: usize,
    pub max_in_flight: usize,
    pub max_in_flight_per_trace: usize,
    /// Concurrent paid-lane (API overflow) streams per pool. Absent from the
    /// config it is [`derived_overflow_streams`] of the resolved
    /// `max_in_flight` (`/ 4`, clamped 4..=16), exactly what the controller
    /// compiled in before 0.6.58 and could not be raised: with every
    /// subscription account exhausted the fleet funnelled through 16 streams
    /// (relay latency analysis, 2026-11-03: 50-57 outstanding, 16 running,
    /// 24 s mean capacity wait). An explicit `max_overflow_in_flight` in
    /// `[pools.<pool>.traffic_control]` sets it, 1..=`max_in_flight` (or the
    /// floor of 4 when `max_in_flight` is smaller); doctor also bounds it at
    /// 64. Spend stays bounded by the overflow budget reservations, never by
    /// this stream count.
    pub max_overflow_in_flight: usize,
    pub initial_account_concurrency: u32,
    pub max_account_concurrency: u32,
    pub initial_rpm_per_account: u32,
    pub max_rpm_per_account: u32,
    /// Bounded patience for a soft session-affinity binding whose account is
    /// admission-saturated: after this many milliseconds the request yields to
    /// another eligible account and the session rebinds there (one prompt-
    /// cache re-warm instead of a locally-minted 429). Strict Codex turn
    /// bindings are a provider contract and never yield (DEF-529).
    pub affinity_yield_ms: u64,
    /// Pace this pool's Fable-family forwards through a pool-wide token bucket
    /// sized to the summed per-account Fable RPM, so a fleet flood of Fable-5
    /// requests is shaped onto subscriptions instead of 429-storming upstream
    /// and spilling to the metered overflow lane. Off by default.
    pub fable_governor_enabled: bool,
    /// Token-bucket burst depth (requests) for the Fable governor — how many
    /// Fable forwards may start together before pacing kicks in.
    pub fable_governor_burst: u32,
}

impl Default for TrafficControlConfig {
    fn default() -> Self {
        // Safety ceilings for the adaptive admission design: the effective
        // operating point is learned per account (slow start + AIMD with
        // time-based recovery), and pool admission parks requests in a fair
        // queue for up to `queue_wait_ms` instead of fail-fast bouncing.
        Self {
            profile: TrafficProfile::Interactive,
            queue_capacity: 256,
            queue_wait_ms: 90_000,
            subscription_wait_ms: 250,
            max_upstream_attempts: 8,
            max_in_flight: 64,
            max_in_flight_per_trace: 16,
            max_overflow_in_flight: 16,
            // DEF-565 D5 (prepaid doctrine): subscription capacity is paid
            // for whether or not it is used — a timid floor wastes it and
            // starves fleets after restarts. Warm-start restores learned
            // capacity, so these floors bind only genuinely new lanes; AIMD
            // multiplicative decrease on a real provider 429 remains the
            // safety authority.
            initial_account_concurrency: 4,
            max_account_concurrency: 16,
            initial_rpm_per_account: 20,
            max_rpm_per_account: 60,
            affinity_yield_ms: 3_000,
            fable_governor_enabled: false,
            fable_governor_burst: 20,
        }
    }
}

/// Opt-in wire compatibility for an actually selected Anthropic OAuth account.
/// This selects no provider, account, credential source, or model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AnthropicOauthProfileMode {
    #[default]
    None,
    Reference,
}

/// Strict root `[profiles]` intent, limited to the four native pool names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProviderProfilesConfig {
    #[serde(default)]
    pub pools: BTreeMap<String, ProviderPoolProfileConfig>,
}

/// One `[profiles.pools.<native-pool>]` entry. No authentication facts belong here.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProviderPoolProfileConfig {
    #[serde(default)]
    pub anthropic_oauth: AnthropicOauthProfileMode,
}

impl ProviderProfilesConfig {
    /// Validate before any environment-file or credential resolution. Errors do
    /// not echo arbitrary pool keys from configuration.
    pub fn validate(&self) -> Result<()> {
        if self.pools.len() > 4 {
            bail!("profiles.pools must contain at most 4 native pools");
        }
        for (pool, profile) in &self.pools {
            match pool.as_str() {
                "claude" => {}
                "codex" | "kimi" | "deepseek" => {
                    if profile.anthropic_oauth != AnthropicOauthProfileMode::None {
                        bail!(
                            "profiles.pools.{pool}.anthropic_oauth must be none; reference is supported only for claude"
                        );
                    }
                }
                _ => bail!(
                    "profiles.pools contains an unsupported pool; only claude, codex, kimi, and deepseek are allowed"
                ),
            }
        }
        Ok(())
    }

    /// Only explicit Claude intent can enable this profile, even for an
    /// unvalidated programmatic configuration. Credential eligibility remains
    /// the selected-attempt boundary's responsibility.
    pub fn for_pool(&self, pool: &str) -> AnthropicOauthProfileMode {
        if pool != "claude" {
            return AnthropicOauthProfileMode::None;
        }
        self.pools
            .get("claude")
            .map(|profile| profile.anthropic_oauth)
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct PoolsConfig {
    pub claude: PoolConfig,
    pub codex: PoolConfig,
    pub kimi: PoolConfig,
    pub deepseek: PoolConfig,
    /// `[pools.muse-code]` — Meta Muse Code subscription pool (8097).
    pub muse_code: PoolConfig,
    /// `[pools.zai]` — Z.ai GLM Coding Plan subscription pool (8098).
    pub zai: PoolConfig,
    /// Schema-v5 fixed paid-API pools. Kept in this already-defaulted nested
    /// config object so adding local v1 does not break public `Config` struct
    /// literals used by compatibility and characterization tests.
    pub reserved_capacity: ReservedCapacityConfig,
    /// Strict root `[model_catalog]` (automatic by default), stored here to
    /// preserve `Config` literals. Explicit declarations override discovery.
    pub model_catalog: crate::model_catalog::ModelCatalogConfig,
    /// Strict root `[profiles]`, stored here to preserve public `Config` and
    /// `AccountConfig` literals. Empty/default intent enables no wire profile.
    pub profiles: ProviderProfilesConfig,
    /// DEF-625: per resolved account name, whether its `plan_type` was
    /// declared or loader-defaulted. Stored here to preserve public `Config`
    /// and `AccountConfig` literals; an account absent from the map was built
    /// programmatically with an explicit value and reads as declared.
    pub plan_type_sources: BTreeMap<String, PlanTypeSource>,
    /// Accounts explicitly configured with no credential source. An account
    /// whose configured credential could not be resolved is still recoverable.
    pub accounts_without_credential_source: BTreeSet<String>,
    /// Strict root `[router]` (SEC-10, D9), stored here to preserve public
    /// `Config` literals; read through [`Config::router`].
    pub router: RouterConfig,
    /// Strict root `[inference]` (BEY-7522 wave 1 PR 3), stored here to
    /// preserve public `Config` literals; read through [`Config::inference`].
    pub inference: InferenceConfig,
}

/// Resolved root `[inference]` table (BEY-7522 wave 1 PR 3): the native
/// route `hv.inference/1` and its reasoning custody. The defaults and ranges
/// are the descriptor document's (`docs/contracts/throttle/settings-registry.json`,
/// pinned by `native_inference` tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceConfig {
    /// Confirmation lifetime from the account connect settings descriptor.
    pub account_connect_confirmation_ttl_s: u64,
    /// `inference.native_route = true`: a composition that mounts the native
    /// socket (`hv-inferenced`) serves `hv.inference/1` on it. `false` binds
    /// no socket and the route answers `native_route_disabled`. The classic
    /// daemon mounts no socket either way.
    pub native_route: bool,
    /// `inference.socket_path` (unset): the socket's absolute path; unset,
    /// the composition root's default `$HYPER_HOME/run/hv-inferenced.sock`.
    pub socket_path: Option<PathBuf>,
    /// `inference.allowed_peer_uids = []`: user ids admitted on the socket
    /// besides the daemon's own, each as the local person `local:<uid>`.
    pub allowed_peer_uids: Vec<u32>,
    /// `inference.reasoning_block_retention = 604800` (seconds, 168 h): how
    /// long custody keeps an opaque reasoning block.
    pub reasoning_block_retention_secs: u64,
    /// `inference.reasoning_block_max_bytes = 268435456` (256 MiB): the most
    /// bytes custody keeps across every block.
    pub reasoning_block_max_bytes: u64,
    /// `inference.reasoning_blocks_max_count = 100000`: the most blocks
    /// custody keeps.
    pub reasoning_blocks_max_count: u64,
    /// `[inference.operations]`: the operation index's machine settings.
    pub operations: InferenceOperationsConfig,
    /// `[inference.stream]`: aggregate native stream retention settings.
    pub stream: InferenceStreamConfig,
    /// `inference.remote.server` (no default; team wave PR 7): the team
    /// origin `https://<host>` a `remote-client` hv-inferenced forwards
    /// `hv.inference/1` to and signs for. `hyper setup --join` writes it from
    /// the invite; unset means the machine is not a team member. The
    /// composition root refuses a value that is not an `https` origin or
    /// names a loopback host, at start.
    pub remote_server: Option<String>,
    /// `inference.identity.session_lease = 300` (seconds, 30 to 3600): how
    /// long a session lease the signer hands out may be presented, bounded
    /// again by the session's own expiry.
    pub session_lease_secs: u64,
    /// `inference.client.journal_retention = 604800` (seconds, 168 h; 24 h to
    /// 720 h): how long a `remote-client` machine keeps its signer audit
    /// (DM-HVI-SIGN) and client journal (DM-HVI-CLIENT-JOURNAL) rows.
    pub client_journal_retention_secs: u64,
    /// `[inference.remote]` (team wave PR 5): the team server's remote
    /// listener, off by default.
    pub remote: RemoteInferenceConfig,
    /// `[inference.usage]`: the window bound and allocation meter (PR 8).
    pub usage: hv_inference::usage::UsageLimits,
}

/// Resolved machine settings for the native operation index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceOperationsConfig {
    /// `inference.operations.settled_max = 4096` operations.
    pub settled_max: usize,
}

impl InferenceOperationsConfig {
    /// The descriptor's qualified range, in operations.
    pub const SETTLED_MAX_RANGE: (usize, usize) = (256, 65_536);
}

impl Default for InferenceOperationsConfig {
    fn default() -> Self {
        Self {
            settled_max: crate::native_inference::operations::SETTLED_MAX,
        }
    }
}

/// Resolved machine settings for native stream retention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceStreamConfig {
    /// `inference.stream.retained_bytes_max = 67108864` bytes.
    pub retained_bytes_max: usize,
    /// `inference.stream.events_max = 65536` events.
    pub events_max: usize,
    /// `inference.stream.liveness_ms = 10000` milliseconds (VIBE-3629 M2):
    /// the longest the native route stays silent to a reader that takes
    /// liveness lines, while the provider's stream is open and nothing else
    /// is sent. It stays below the shipped reader's idle bound of 30 s.
    pub liveness_ms: u64,
}

impl InferenceStreamConfig {
    /// The descriptor's qualified range, in bytes.
    pub const RETAINED_BYTES_MAX_RANGE: (usize, usize) = (1_048_576, 1_073_741_824);
    /// The descriptor's qualified range, in events.
    pub const EVENTS_MAX_RANGE: (usize, usize) = (256, 1_048_576);
    /// The descriptor's qualified range, in milliseconds: at most 25 s, so a
    /// reader whose idle bound is 30 s always hears a liveness line first.
    pub const LIVENESS_MS_RANGE: (u64, u64) = (10, 25_000);
}

impl Default for InferenceStreamConfig {
    fn default() -> Self {
        Self {
            retained_bytes_max: 64 * 1024 * 1024,
            events_max: 65_536,
            liveness_ms: 10_000,
        }
    }
}

/// Resolved `[inference.remote]` table (team wave PR 5): the remote listener
/// a team server's `hv-inferenced` serves behind Caddy, its admission's
/// sockets and its bounds. The defaults and ranges are the descriptor
/// document's (`docs/contracts/throttle/settings-registry.json`, pinned by
/// `native_inference` tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteInferenceConfig {
    /// `inference.remote.enabled = false`: serve `hv.inference/1` on the
    /// remote listener. Only a `team-server` build of `hv-inferenced` can.
    pub enabled: bool,
    /// `inference.remote.socket_path` (unset): the listener's absolute path;
    /// unset, `$HYPER_HOME/run/hv-inferenced/remote.sock` (until Fleet
    /// answers FLE-193).
    pub socket_path: Option<PathBuf>,
    /// `inference.remote.forward_peer_uid` (unset): the one uid the listener
    /// admits, Caddy's; required when enabled.
    pub forward_peer_uid: Option<u32>,
    /// `inference.remote.public_base_url` (unset): the team origin the DPoP
    /// target binds to; required when enabled.
    pub public_base_url: Option<String>,
    /// `inference.remote.introspection_socket` (unset): hv-service's
    /// session-introspection socket; unset,
    /// `$HYPER_HOME/run/hypervibe-service/session.sock`.
    pub introspection_socket: Option<PathBuf>,
    /// `inference.remote.introspection_timeout = 10000` (milliseconds): how
    /// long one introspection may take before it is no answer.
    pub introspection_timeout_ms: u64,
    /// `inference.remote.service_socket` (unset): hv-service's local socket
    /// for the team settings read; unset, `$HYPER_HOME/run/hv-service.sock`.
    pub service_socket: Option<PathBuf>,
    /// `inference.remote.settings_poll_interval = 30` (seconds): how often
    /// the team settings revision is polled with `if_revision_after`.
    pub settings_poll_interval_secs: u64,
    /// `inference.remote.settings_timeout = 5000` (milliseconds): how long
    /// one settings read may take.
    pub settings_timeout_ms: u64,
    /// `inference.remote.replay_keys_max = 65536`: the most proving keys the
    /// `jti` replay cache tracks.
    pub replay_keys_max: u64,
    /// `inference.remote.replay_jtis_per_key_max = 4096`: the most unexpired
    /// `jti`s one proving key may hold in the cache.
    pub replay_jtis_per_key_max: u64,
    /// `inference.remote.campaign_cap_micro_usd` (unset): the most, in
    /// micro-dollars, the trials of one benchmark campaign may spend on this
    /// team server in all (VIBE-3730). It never resets. It is this machine's
    /// setting only: no team document and no request carries it. Unset
    /// refuses every campaign trial call; no default ships.
    pub campaign_cap_micro_usd: Option<u64>,
}

impl RemoteInferenceConfig {
    /// `inference.remote.introspection_timeout`'s range, milliseconds.
    pub const INTROSPECTION_TIMEOUT_MS_RANGE: (u64, u64) = (1_000, 60_000);
    /// `inference.remote.settings_poll_interval`'s range, seconds.
    pub const SETTINGS_POLL_INTERVAL_SECS_RANGE: (u64, u64) = (1, 3_600);
    /// `inference.remote.settings_timeout`'s range, milliseconds.
    pub const SETTINGS_TIMEOUT_MS_RANGE: (u64, u64) = (500, 60_000);
    /// `inference.remote.replay_keys_max`'s range.
    pub const REPLAY_KEYS_MAX_RANGE: (u64, u64) = (16, 1_048_576);
    /// `inference.remote.replay_jtis_per_key_max`'s range.
    pub const REPLAY_JTIS_PER_KEY_MAX_RANGE: (u64, u64) = (16, 65_536);
    /// `inference.remote.campaign_cap_micro_usd`'s range: one micro-dollar
    /// to one million dollars.
    pub const CAMPAIGN_CAP_MICRO_USD_RANGE: (u64, u64) = (1, 1_000_000_000_000);
}

impl Default for RemoteInferenceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socket_path: None,
            forward_peer_uid: None,
            public_base_url: None,
            introspection_socket: None,
            introspection_timeout_ms: 10_000,
            service_socket: None,
            settings_poll_interval_secs: 30,
            settings_timeout_ms: 5_000,
            replay_keys_max: 65_536,
            replay_jtis_per_key_max: 4_096,
            campaign_cap_micro_usd: None,
        }
    }
}

impl InferenceConfig {
    /// `inference.reasoning_block_retention`'s range, seconds (1 h to 30 days).
    pub const RETENTION_SECS_RANGE: (u64, u64) = (3_600, 2_592_000);
    /// `inference.reasoning_block_max_bytes`'s range (1 MiB to 8 GiB).
    pub const MAX_BYTES_RANGE: (u64, u64) = (1_048_576, 8_589_934_592);
    /// `inference.reasoning_blocks_max_count`'s range.
    pub const MAX_COUNT_RANGE: (u64, u64) = (1, 10_000_000);
    /// The most uids `inference.allowed_peer_uids` may name.
    pub const ALLOWED_PEER_UIDS_MAX: usize = 64;
    /// `inference.identity.session_lease`'s range, seconds (30 s to 1 h).
    pub const SESSION_LEASE_SECS_RANGE: (u64, u64) = (30, 3_600);
    /// `inference.client.journal_retention`'s range, seconds (24 h to 720 h).
    pub const JOURNAL_RETENTION_SECS_RANGE: (u64, u64) = (86_400, 2_592_000);
    /// The most characters `inference.remote.server` may hold.
    pub const REMOTE_SERVER_MAX_CHARS: usize = 2_048;

    /// The custody bounds these settings give.
    pub fn custody_limits(&self) -> crate::reasoning_custody::CustodyLimits {
        crate::reasoning_custody::CustodyLimits {
            retention_ms: self.reasoning_block_retention_secs.saturating_mul(1000),
            max_bytes: self.reasoning_block_max_bytes,
            max_count: self.reasoning_blocks_max_count,
        }
    }
}

/// Static account confirmation limits, pinned to the JSON registry by the
/// native inference descriptor test, like the other inference settings.
pub const fn account_connect_confirmation_limits() -> (u64, (u64, u64)) {
    (120, (10, 600))
}

impl Default for InferenceConfig {
    fn default() -> Self {
        Self {
            account_connect_confirmation_ttl_s: account_connect_confirmation_limits().0,
            native_route: true,
            socket_path: None,
            allowed_peer_uids: Vec::new(),
            reasoning_block_retention_secs: 604_800,
            reasoning_block_max_bytes: 268_435_456,
            reasoning_blocks_max_count: 100_000,
            operations: InferenceOperationsConfig::default(),
            stream: InferenceStreamConfig::default(),
            remote_server: None,
            session_lease_secs: 300,
            client_journal_retention_secs: 604_800,
            remote: RemoteInferenceConfig::default(),
            usage: hv_inference::usage::UsageLimits::default(),
        }
    }
}

/// Resolved root `[router]` table (SEC-10, subscription-economics wave E8,
/// decision D9). Absent table ⇒ every field at its default.
///
/// INERT in E8: parsed and defaulted on every host, it changes no routing
/// decision without an attached advisory source
/// (`StateStore::attach_advisory_estimates`), and nothing attaches one.
/// Driver: the operator's G5 flip, after a separately approved actuator
/// policy (PRD §13 step 6) — never an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RouterConfig {
    /// `[router].advisory_estimates` (default `false`): whether the `optimal`
    /// plan may consume a fresh `calibrated` or `bounded` advisory window cap
    /// in place of the account's EWMA cap estimate. Off, or with any stale,
    /// unsupported or conflicting estimate, the existing policy decides.
    pub advisory_estimates: bool,
}

impl Default for PoolsConfig {
    fn default() -> Self {
        Self {
            claude: PoolConfig::claude_default(),
            codex: PoolConfig::codex_default(),
            kimi: PoolConfig::kimi_default(),
            deepseek: PoolConfig::deepseek_default(),
            muse_code: PoolConfig::muse_code_default(),
            zai: PoolConfig::zai_default(),
            reserved_capacity: ReservedCapacityConfig::default(),
            model_catalog: crate::model_catalog::ModelCatalogConfig::default(),
            profiles: ProviderProfilesConfig::default(),
            plan_type_sources: BTreeMap::new(),
            accounts_without_credential_source: BTreeSet::new(),
            router: RouterConfig::default(),
            inference: InferenceConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SecretsConfig {
    pub env_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ClassifierDecisionMode {
    #[default]
    PositiveOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ClassifierAbstainPolicy {
    #[default]
    Delegate,
    AllowVerifiedSandbox,
    Error,
}

#[derive(Debug, Clone)]
pub struct ClassifierConfig {
    pub enabled: bool,
    pub upstream_url: Option<String>,
    pub model: Option<String>,
    pub decision_mode: ClassifierDecisionMode,
    pub on_abstain: ClassifierAbstainPolicy,
    pub timeout_ms: u64,
    pub daily_budget_usd: f64,
    pub max_concurrency: usize,
    pub max_rpm: u32,
    pub cache_ttl_secs: u64,
    pub max_payload_bytes: usize,
    /// Cached at config load so classifier requests never perform synchronous
    /// filesystem I/O on their latency-sensitive path.
    pub system_prompt: Option<String>,
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            upstream_url: None,
            model: None,
            decision_mode: ClassifierDecisionMode::PositiveOnly,
            on_abstain: ClassifierAbstainPolicy::Delegate,
            timeout_ms: 3_000,
            daily_budget_usd: 100.0,
            max_concurrency: 2,
            max_rpm: 30,
            cache_ttl_secs: 600,
            max_payload_bytes: 8 * 1024,
            system_prompt: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkPolicy {
    None,
    Allowlisted,
    Unrestricted,
}

impl NetworkPolicy {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "allowlisted" | "allow-list" => Some(Self::Allowlisted),
            "unrestricted" => Some(Self::Unrestricted),
            _ => None,
        }
    }

    pub fn permits(self, requested: Self) -> bool {
        let rank = |v| match v {
            Self::None => 0,
            Self::Allowlisted => 1,
            Self::Unrestricted => 2,
        };
        rank(requested) <= rank(self)
    }
}

#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub enabled: bool,
    pub concurrency_per_provider: usize,
    pub queue_capacity: usize,
    pub timeout_secs: u64,
    pub max_depth: u8,
    pub retention_hours: u64,
    pub network_ceiling: NetworkPolicy,
    pub codex_fallback_models: Vec<String>,
    pub claude_fallback_models: Vec<String>,
    pub required_checks: Vec<String>,
    /// `[bridge].codex_remote_compaction_v2` (default `false`, BEY-7181).
    /// When true, the generated bridge-child Codex config declares
    /// `[model_providers.throttle-codex.capabilities] remote_compaction =
    /// "v2"`. The pinned Codex client treats a custom provider as
    /// `RemoteCompactionSupport::Unsupported` unless that override is present,
    /// so off keeps local compaction. UNQUALIFIED: no native compaction
    /// witness through the generated attachment exists yet (0.6.58 WP-3
    /// step 6); leave it off.
    pub codex_remote_compaction_v2: bool,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            concurrency_per_provider: 2,
            queue_capacity: 32,
            timeout_secs: 1_800,
            max_depth: 1,
            retention_hours: 24,
            network_ceiling: NetworkPolicy::Allowlisted,
            codex_fallback_models: Vec::new(),
            claude_fallback_models: Vec::new(),
            required_checks: Vec::new(),
            codex_remote_compaction_v2: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub schema_version: u32,
    pub server: ServerConfig,
    pub accounts: Vec<AccountConfig>,
    pub config_file: PathBuf,
    /// Global model-name overrides: claude model → provider model.
    /// e.g. `"claude-sonnet-4-6" → "llama-3.3-70b-versatile"`
    pub model_mapping: HashMap<String, String>,
    /// Budget-capped API overflow lane config.
    pub api_overflow: ApiOverflowConfig,
    /// Native client pools. Legacy flat configs are projected into these defaults.
    pub pools: PoolsConfig,
    pub secrets: SecretsConfig,
    pub classifier: ClassifierConfig,
    pub bridge: BridgeConfig,
    /// Cold-start defaults for per-account window-cap estimates.
    pub capacity: CapacityConfig,
    /// Error-budget targets for the monitor's SLO rows.
    pub budgets: BudgetsConfig,
    /// Per-user session-registry context store switch (default off).
    pub context: ContextConfig,
    /// Phase-8 A10 compatibility rows for one shared queue / first-token
    /// target, plus D6 reset utilization. Unequal rows fail closed.
    pub tier_targets: TierTargetsConfig,
}

impl Config {
    /// Idle gaps, never total turn duration. Keep absence distinct from an
    /// explicit 120s override so Codex can use its native 300s default.
    pub fn stream_idle_timeout_secs(&self, pool: &str) -> u64 {
        let pool_override = match pool {
            "codex" => self.pools.codex.stream_idle_timeout_secs,
            "claude" => self.pools.claude.stream_idle_timeout_secs,
            "kimi" => self.pools.kimi.stream_idle_timeout_secs,
            "deepseek" => self.pools.deepseek.stream_idle_timeout_secs,
            "muse-code" => self.pools.muse_code.stream_idle_timeout_secs,
            "zai" => self.pools.zai.stream_idle_timeout_secs,
            _ => None,
        };
        pool_override
            .or(self.server.stream_idle_timeout_secs)
            .unwrap_or(if pool == "codex" { 300 } else { 120 })
    }

    /// DEF-625: whether `account`'s `plan_type` was declared or is the
    /// loader's local default. Accounts the loader never resolved (programmatic
    /// construction, which always sets an explicit value) read as declared.
    pub fn plan_type_source(&self, account: &str) -> PlanTypeSource {
        self.pools
            .plan_type_sources
            .get(account)
            .copied()
            .unwrap_or(PlanTypeSource::Declared)
    }

    /// Resolved fixed-pool local reserved-capacity policy. Absence of the
    /// schema-v5 table yields a disabled value with no monetary authority.
    pub fn reserved_capacity(&self) -> &ReservedCapacityConfig {
        &self.pools.reserved_capacity
    }

    /// Resolved root `[router]` table (SEC-10, D9). Absence yields
    /// `advisory_estimates = false`: the `optimal` plan never consumes an
    /// advisory estimate.
    pub fn router(&self) -> &RouterConfig {
        &self.pools.router
    }

    /// The resolved root `[inference]` table (BEY-7522 wave 1 PR 3).
    pub fn inference(&self) -> &InferenceConfig {
        &self.pools.inference
    }

    /// Whether the daemon's production composition root will bind the Claude
    /// listener. This is the single topology predicate shared by foreground
    /// serving, supervised socket activation, and startup address reporting.
    /// A reserved-only v5 config deliberately has no legacy account, but still
    /// needs the listener whenever both reserved-capacity switches are on.
    pub fn has_claude_listener(&self) -> bool {
        self.accounts.iter().any(|account| {
            matches!(
                account.provider,
                Provider::Anthropic | Provider::AnthropicApi
            )
        }) || (self.reserved_capacity().enabled && self.reserved_capacity().anthropic.enabled)
    }

    /// Whether the daemon's production composition root will bind the Codex
    /// listener. See [`Self::has_claude_listener`] for why this predicate must
    /// not be reconstructed independently at each startup surface.
    pub fn has_codex_listener(&self) -> bool {
        self.accounts
            .iter()
            .any(|account| matches!(account.provider, Provider::OpenAI | Provider::OpenAIApi))
            || (self.reserved_capacity().enabled && self.reserved_capacity().openai.enabled)
    }

    /// Whether the daemon's production composition root will bind the
    /// DeepSeek listener (the OpenAI-compat chat-completions data plane on
    /// `pools.deepseek.port`). Same single-topology-predicate doctrine as
    /// [`Self::has_claude_listener`]; reserved capacity has no DeepSeek
    /// source, so account presence is the whole condition.
    // deepseek: extended by the proxy/listener lane (deepseek-integration W3)
    pub fn has_deepseek_listener(&self) -> bool {
        self.accounts
            .iter()
            .any(|account| account.provider == Provider::DeepSeek)
    }

    /// N9/A2: the operator's authorization-day offset for the shared budget
    /// window, in seconds (0 = raw UTC).
    ///
    /// Operator-WIDE, not per-pool: a single non-zero value from either pool's
    /// overflow config governs every budget accessor, because `StateStore` holds
    /// one boundary shared across `scoped()` clones. One owner for that
    /// resolution so `StateStore::set_budget_day_offset_secs` has one source of
    /// truth. (`api_overflow` needs no separate check: the loader keeps it and
    /// `pools.claude.overflow` identical.)
    pub fn budget_reset_offset_secs(&self) -> i64 {
        if self.pools.claude.overflow.budget_reset_offset_secs != 0 {
            self.pools.claude.overflow.budget_reset_offset_secs
        } else {
            self.pools.codex.overflow.budget_reset_offset_secs
        }
    }
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

fn load_env_file(path: &Path) -> Result<HashMap<String, String>> {
    if !path.is_absolute() {
        bail!(
            "secrets.env_file must be an absolute path: {}",
            path.display()
        );
    }
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("Failed to stat secrets.env_file: {}", path.display()))?;
    if !metadata.is_file() {
        bail!("secrets.env_file is not a regular file: {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!(
                "secrets.env_file must not be accessible by group/others (chmod 600): {}",
                path.display()
            );
        }
    }

    let text = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read secrets.env_file: {}", path.display()))?;
    let mut values = HashMap::new();
    for (line_no, raw_line) in text.lines().enumerate() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start();
        }
        let Some((key, raw_value)) = line.split_once('=') else {
            bail!(
                "Invalid env assignment at {}:{}",
                path.display(),
                line_no + 1
            );
        };
        let key = key.trim();
        if key.is_empty()
            || !key
                .bytes()
                .enumerate()
                .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
        {
            bail!(
                "Invalid environment variable name at {}:{}",
                path.display(),
                line_no + 1
            );
        }
        let raw_value = raw_value.trim();
        let value = if raw_value.len() >= 2
            && ((raw_value.starts_with('"') && raw_value.ends_with('"'))
                || (raw_value.starts_with('\'') && raw_value.ends_with('\'')))
        {
            raw_value[1..raw_value.len() - 1].to_owned()
        } else {
            raw_value.to_owned()
        };
        values.insert(key.to_owned(), value);
    }
    Ok(values)
}

fn selected_secret(values: &HashMap<String, String>, key: &str) -> Option<String> {
    selected_secret_with_env(values, key, |k| std::env::var(k).ok())
}

/// The resolution rule, with the ambient lookup passed IN so it is testable
/// without the process environment.
///
/// The exported variable deliberately wins over the env-file map — that is the
/// production contract. It also made the old test non-hermetic: it asserted the
/// map value for `ANTHROPIC_API_KEY`, which only holds on a machine that does
/// not export one. Every workstation attached to Throttle exports exactly that
/// variable, so the test failed locally while passing in CI, and its panic
/// message printed the real client token into the log.
fn selected_secret_with_env(
    values: &HashMap<String, String>,
    key: &str,
    env: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    // Publishing credentials are never valid Throttle runtime credentials. This
    // guard prevents an overly broad env file from accidentally attaching one.
    // It binds BEFORE the ambient lookup: an exported NPM token must not become
    // a runtime credential either.
    if matches!(key, "NPMJS" | "NPM_TOKEN" | "NODE_AUTH_TOKEN") {
        return None;
    }
    env(key).or_else(|| values.get(key).cloned())
}

fn require_credit_envelope_schema(schema_version: i64) -> Result<()> {
    if schema_version < i64::from(API_CREDIT_ENVELOPE_SCHEMA_VERSION) {
        bail!("credit_envelope requires schema_version >= {API_CREDIT_ENVELOPE_SCHEMA_VERSION}");
    }
    Ok(())
}

fn resolve_overflow(
    raw: Option<RawApiOverflow>,
    default_key_env: &str,
    schema_version: u32,
    pool: PoolKind,
) -> Result<ApiOverflowConfig> {
    let raw = raw.unwrap_or_default();
    if raw.credit_envelope.is_some() {
        require_credit_envelope_schema(i64::from(schema_version))?;
        if pool != PoolKind::Claude {
            bail!("credit_envelope is supported only on the Claude pool");
        }
    }
    Ok(ApiOverflowConfig {
        enabled: raw.enabled.unwrap_or(false),
        account: raw.account,
        daily_budget_usd: raw.daily_budget_usd.unwrap_or(500.0),
        // Authorization is explicit only when the operator set the key.
        budget_explicit: raw.daily_budget_usd.is_some(),
        warmup_requests: raw.warmup_requests.unwrap_or(3),
        warmup_ms: raw.warmup_ms.unwrap_or(20_000),
        key_env: raw.key_env.or_else(|| Some(default_key_env.to_owned())),
        max_output_tokens: raw.max_output_tokens.unwrap_or(32_768),
        reservation_output_tokens: raw.reservation_output_tokens.unwrap_or(8_192),
        budget_reset_offset_secs: raw.budget_reset_offset_secs.unwrap_or(0),
        normal_target_usd: raw.normal_target_usd.unwrap_or(100.0),
        emergency_ceiling_usd: raw.emergency_ceiling_usd,
        excluded_model_families: raw.excluded_model_families,
        credit_envelope: resolve_credit_envelope(raw.credit_envelope)?,
    })
}

/// Suffix of the legacy overflow-budget override. The product prefix is
/// supplied by the identity ([`legacy_overflow_budget_env`]) so a candidate
/// install cannot be authorized by the production operator's environment.
const LEGACY_OVERFLOW_BUDGET_ENV_SUFFIX: &str = "API_OVERFLOW_DAILY_BUDGET_USD";

fn legacy_overflow_budget_env() -> String {
    throttle_base::product::PRODUCTION_IDENTITY.env_var(LEGACY_OVERFLOW_BUDGET_ENV_SUFFIX)
}

/// Resolve the legacy environment override with the ambient lookup injected so
/// malformed-present and absent are independently testable. Presence is an
/// operator authorization act: it must never be silently discarded into the
/// non-explicit fallback when parsing or signed-ledger validation fails.
fn legacy_overflow_budget_from_env(
    lookup: impl FnOnce(&str) -> std::result::Result<String, std::env::VarError>,
) -> Result<Option<f64>> {
    let raw = match lookup(&legacy_overflow_budget_env()) {
        Ok(raw) => raw,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!(
                "{} must be valid Unicode decimal USD",
                legacy_overflow_budget_env()
            )
        }
    };
    let budget = raw.parse::<f64>().with_context(|| {
        format!(
            "{} must be a valid decimal USD amount",
            legacy_overflow_budget_env()
        )
    })?;
    positive_durable_usd_micros(&legacy_overflow_budget_env(), budget)?;
    Ok(Some(budget))
}

fn resolve_traffic_control(
    raw: Option<RawTrafficControl>,
    defaults: &TrafficControlConfig,
) -> Result<TrafficControlConfig> {
    let raw = raw.unwrap_or_default();
    // The profile supplies the base ceilings; absent = Interactive = today's
    // compiled defaults. Explicit per-key overrides below always win, so a
    // profile can only raise defaults it isn't overridden on — it never lowers
    // a value the operator set by hand.
    let (profile, base) = match raw.profile.as_deref() {
        Some(name) => {
            let profile = TrafficProfile::parse(name)?;
            (profile, profile.ceilings())
        }
        None => (defaults.profile, defaults.clone()),
    };
    let max_in_flight = raw.max_in_flight.unwrap_or(base.max_in_flight);
    Ok(TrafficControlConfig {
        profile,
        queue_capacity: raw.queue_capacity.unwrap_or(base.queue_capacity),
        queue_wait_ms: raw.queue_wait_ms.unwrap_or(base.queue_wait_ms),
        subscription_wait_ms: raw
            .subscription_wait_ms
            .unwrap_or(base.subscription_wait_ms),
        max_upstream_attempts: raw
            .max_upstream_attempts
            .unwrap_or(base.max_upstream_attempts),
        max_in_flight,
        max_in_flight_per_trace: raw
            .max_in_flight_per_trace
            .unwrap_or(base.max_in_flight_per_trace),
        // Absent: the pre-0.6.58 derivation of the RESOLVED ceiling, so an
        // unchanged `max_in_flight = 32` still means 8 paid streams and a
        // small ceiling keeps its floor of 4 (review of #768, BEY-7204).
        max_overflow_in_flight: raw
            .max_overflow_in_flight
            .unwrap_or_else(|| derived_overflow_streams(max_in_flight)),
        initial_account_concurrency: raw
            .initial_account_concurrency
            .unwrap_or(base.initial_account_concurrency),
        max_account_concurrency: raw
            .max_account_concurrency
            .unwrap_or(base.max_account_concurrency),
        initial_rpm_per_account: raw
            .initial_rpm_per_account
            .unwrap_or(base.initial_rpm_per_account),
        max_rpm_per_account: raw.max_rpm_per_account.unwrap_or(base.max_rpm_per_account),
        affinity_yield_ms: raw.affinity_yield_ms.unwrap_or(base.affinity_yield_ms),
        fable_governor_enabled: raw
            .fable_governor_enabled
            .unwrap_or(base.fable_governor_enabled),
        fable_governor_burst: raw
            .fable_governor_burst
            .unwrap_or(base.fable_governor_burst),
    })
}

/// The paid-lane stream count the controller derived before the key existed:
/// a quarter of the pool ceiling, floor 4, cap 16.
pub const OVERFLOW_STREAMS_FLOOR: usize = 4;
pub fn derived_overflow_streams(max_in_flight: usize) -> usize {
    max_in_flight.div_ceil(4).clamp(OVERFLOW_STREAMS_FLOOR, 16)
}

fn validate_traffic_control(pool: &str, config: &TrafficControlConfig) -> Result<()> {
    let overflow_ceiling = config.max_in_flight.max(OVERFLOW_STREAMS_FLOOR);
    if config.max_overflow_in_flight == 0 || config.max_overflow_in_flight > overflow_ceiling {
        bail!(
            "pools.{pool}.traffic_control.max_overflow_in_flight = {} must be 1..={overflow_ceiling} \
             (max_in_flight, floor {OVERFLOW_STREAMS_FLOOR})",
            config.max_overflow_in_flight
        );
    }
    // Consistency checks only — no tight upper clamps. Limits are safety
    // ceilings; the adaptive limiter finds the real operating point.
    if config.queue_capacity == 0
        || config.queue_wait_ms == 0
        || config.subscription_wait_ms > config.queue_wait_ms
        || config.max_upstream_attempts == 0
        || config.max_in_flight == 0
        || config.max_in_flight_per_trace == 0
        || config.max_in_flight_per_trace > config.max_in_flight
        || config.initial_account_concurrency == 0
        || config.initial_account_concurrency > config.max_account_concurrency
        || config.initial_rpm_per_account == 0
        || config.initial_rpm_per_account > config.max_rpm_per_account
        || config.affinity_yield_ms > config.queue_wait_ms
    {
        bail!("pools.{pool}.traffic_control has unsafe or inconsistent limits");
    }
    Ok(())
}

/// `server.request_timeout_secs` bounds live header and non-streaming waits
/// (BEY-7179), so zero (every attempt times out at once) and an instant past
/// the monotonic deadline range are refused at load, never at dispatch.
fn validate_request_timeout(seconds: u64) -> Result<()> {
    if seconds == 0 {
        bail!("server.request_timeout_secs must be greater than zero");
    }
    std::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(seconds))
        .context("server.request_timeout_secs exceeds the monotonic deadline range")?;
    Ok(())
}

fn validate_stream_idle_timeout(seconds: u64, scope: &str) -> Result<()> {
    if seconds == 0 {
        bail!("{scope}.stream_idle_timeout_secs must be greater than zero");
    }
    std::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(seconds))
        .with_context(|| {
            format!("{scope}.stream_idle_timeout_secs exceeds the monotonic deadline range")
        })?;
    Ok(())
}

fn resolve_pool(raw: Option<RawPool>, kind: PoolKind, schema_version: u32) -> Result<PoolConfig> {
    let defaults = match kind {
        PoolKind::Claude => PoolConfig::claude_default(),
        PoolKind::Codex => PoolConfig::codex_default(),
        PoolKind::Kimi => PoolConfig::kimi_default(),
        PoolKind::DeepSeek => PoolConfig::deepseek_default(),
        PoolKind::MuseCode => PoolConfig::muse_code_default(),
        PoolKind::Zai => PoolConfig::zai_default(),
        PoolKind::Legacy => PoolConfig::claude_default(),
    };
    let Some(raw) = raw else { return Ok(defaults) };
    if let Some(seconds) = raw.stream_idle_timeout_secs {
        validate_stream_idle_timeout(seconds, &format!("pools.{}", kind.as_str()))?;
    }
    let key_env = match kind {
        PoolKind::Claude => "ANTHROPIC_API_KEY",
        // The vendor's own name for it, per the model registry embedded in the
        // Kimi CLI binary: `"env":["KIMI_API_KEY"]`.
        PoolKind::Kimi => "KIMI_API_KEY",
        // The dsh route's own default credential reference
        // (`packages/llm/llm-deepseek`: DEFAULT_API_KEY_ENV), and the provider
        // matrix row's declared env.
        PoolKind::DeepSeek => "DEEPSEEK_API_KEY",
        // The matrix rows' declared envs. Never consumed: overflow is refused
        // on both subscription pools just below.
        PoolKind::MuseCode => "META_API_KEY",
        PoolKind::Zai => "ZAI_API_KEY",
        _ => "OPENAI_API_KEY",
    };
    let overflow = resolve_overflow(raw.overflow, key_env, schema_version, kind)?;
    if kind == PoolKind::Kimi && overflow.enabled {
        bail!(
            "pools.kimi.overflow is unsupported: Kimi is an isolated subscription pool and has no paid-overflow money authority"
        );
    }
    if kind == PoolKind::MuseCode && overflow.enabled {
        bail!(
            "pools.muse-code.overflow is unsupported: Muse Code is an isolated subscription pool and has no paid-overflow money authority"
        );
    }
    if kind == PoolKind::Zai && overflow.enabled {
        bail!(
            "pools.zai.overflow is unsupported: Z.ai is an isolated subscription pool and has no paid-overflow money authority"
        );
    }
    let daily_budget_usd = match kind {
        PoolKind::DeepSeek => {
            // D2 budget fence (plan docs/plans/deepseek-integration.md §3):
            // DeepSeek spends real prepaid balance per request — the POOL is
            // the paid lane, so there is no overflow lane to fence and no
            // silent-default budget. Fail toward no-extra-spend: accounts
            // refuse to arm until the operator states a positive daily budget.
            if overflow.enabled {
                bail!(
                    "pools.deepseek.overflow is unsupported: the DeepSeek pool is itself the paid lane"
                );
            }
            let explicit_positive = raw
                .daily_budget_usd
                .is_some_and(|usd| usd.is_finite() && usd > 0.0);
            if !raw.accounts.is_empty() && !explicit_positive {
                bail!(
                    "pools.deepseek requires an explicit daily_budget_usd: DeepSeek is a prepaid usage-billed lane (docs/plans/deepseek-integration.md D2)"
                );
            }
            if let Some(usd) = raw.daily_budget_usd {
                positive_durable_usd_micros("pools.deepseek.daily_budget_usd", usd)?;
            }
            raw.daily_budget_usd
        }
        _ => {
            // Fail-closed rather than inert: on a subscription pool the key
            // has no paid lane to govern, and silently carrying it would be
            // the classic stale-relaxation defect.
            if raw.daily_budget_usd.is_some() {
                bail!(
                    "pools.{}.daily_budget_usd is unsupported: only the DeepSeek paid lane carries a whole-pool daily budget (subscription pools budget their overflow lane via pools.<pool>.overflow.daily_budget_usd)",
                    kind.as_str()
                );
            }
            None
        }
    };
    Ok(PoolConfig {
        port: raw.port.unwrap_or(defaults.port),
        stream_idle_timeout_secs: raw.stream_idle_timeout_secs,
        routing_strategy: routing_strategy_word(
            &format!("pools.{}.routing_strategy", kind.as_str()),
            raw.routing_strategy.as_deref(),
        )?
        .unwrap_or(defaults.routing_strategy),
        traffic_control: resolve_traffic_control(raw.traffic_control, &defaults.traffic_control)?,
        overflow,
        daily_budget_usd,
        fallback_models: raw.fallback_models,
        priority_accounts: raw.priority_accounts,
    })
}

fn scoped_account_name(kind: PoolKind, name: &str, schema_version: u32) -> String {
    if schema_version >= NATIVE_POOLS_SCHEMA_VERSION && kind != PoolKind::Legacy {
        format!("{}/{}", kind.as_str(), name)
    } else {
        name.to_owned()
    }
}

/// VIBE-3641 R3: an account's provider word, refused by name when this
/// service does not know it. Case folding and aliases are accepted as
/// [`Provider::from_known_name`] reads them; an unknown word never becomes
/// the default provider, because the provider decides what a call costs.
/// Absent is `None`: the pool's own default then applies.
fn known_provider_word(account: &RawAccount) -> Result<Option<Provider>> {
    let Some(word) = account.provider.as_deref() else {
        return Ok(None);
    };
    match Provider::from_known_name(word) {
        Some(provider) => Ok(Some(provider)),
        None => {
            let known: Vec<String> = Provider::all().map(|p| p.to_string()).collect();
            bail!(
                "Account '{}' names unknown provider '{}'; this service knows {}",
                account.name,
                word,
                known.join(", ")
            )
        }
    }
}

/// VIBE-3641 follow-on (3): the one account block a writer is about to
/// append, read by this loader's own account parse and provider resolution,
/// so the product never writes an account block whose shape or provider word
/// its loader refuses: an unknown key, an unknown provider word, or a native
/// provider outside its pool at schema 2 and later. The rest of the loader
/// (plans, pools, routing, credentials) is not run here: a full load reads
/// the env file, the credential store and provider CLI credentials, which a
/// writer's check does not touch (rocket-review's read, F1). `block` is the exact text appended; `schema_version` is the
/// file's. Only the parse and the provider are read here; the loader's later
/// checks of an account's credential and plan are not run.
pub(crate) fn check_written_account_block(block: &str, schema_version: u32) -> Result<()> {
    let table: toml::Table =
        toml::from_str(block).context("the account block to be written does not parse")?;
    let (kind, accounts) = match (table.get("accounts"), table.get("pools")) {
        (Some(accounts), None) => (PoolKind::Legacy, accounts),
        (None, Some(toml::Value::Table(pools))) if pools.len() == 1 => {
            let (pool, value) = pools.iter().next().context("one pool")?;
            let kind: PoolKind = toml::Value::String(pool.clone())
                .try_into()
                .with_context(|| format!("the account block names pool '{pool}'"))?;
            let accounts = value
                .get("accounts")
                .context("the account block names a pool and no accounts")?;
            (kind, accounts)
        }
        _ => bail!("the account block to be written holds no single account table"),
    };
    let [account] = accounts.as_array().map(Vec::as_slice).unwrap_or_default() else {
        bail!("the account block to be written holds no single account");
    };
    let account: RawAccount = account
        .clone()
        .try_into()
        .context("the account to be written is refused by this service's loader")?;
    resolved_account_provider(kind, &account, schema_version).map(|_| ())
}

/// The schema version a configuration text declares, as the loader reads it:
/// absent is 1.
pub(crate) fn config_text_schema_version(text: &str) -> Result<u32> {
    let table: toml::Table = toml::from_str(text).context("the configuration does not parse")?;
    match table.get("schema_version") {
        None => Ok(1),
        Some(value) => value
            .as_integer()
            .and_then(|version| u32::try_from(version).ok())
            .context("schema_version is not a version number"),
    }
}

/// VIBE-3641 R4: a routing word, refused naming its key when this service
/// does not know it, so a misspelt word never becomes the default strategy.
/// Absent is `None`: the caller's default then applies.
fn routing_strategy_word(key: &str, word: Option<&str>) -> Result<Option<RoutingStrategy>> {
    let Some(word) = word else {
        return Ok(None);
    };
    match RoutingStrategy::from_str(word) {
        Some(strategy) => Ok(Some(strategy)),
        None => bail!(
            "{key} names unknown routing strategy '{word}'; this service knows reaper, carousel, cushion, optimal, maximus and stagger"
        ),
    }
}

/// VIBE-3641 follow-on (2): from schema 2 `server.routing_strategy` decides
/// nothing, because each pool's own `routing_strategy` decides (a pool with
/// none takes the constant default, never this key). A word this service
/// does not know is still refused, saying the key has no effect and can be
/// removed, so a person is not told a money setting is wrong when it decides
/// nothing. The sentence is rocket-ux-mockup's (r1, 23 Nov).
fn unused_server_routing_word(word: Option<&str>, schema_version: u32) -> Result<()> {
    match word {
        Some(word) if RoutingStrategy::from_str(word).is_none() => bail!(
            "server.routing_strategy names unknown routing strategy '{word}'. The model service's configuration is at schema version {schema_version}, where this key has no effect: each pool's routing_strategy decides. Remove it, or write one of reaper, carousel, cushion, optimal, maximus or stagger."
        ),
        _ => Ok(()),
    }
}

/// Resolve one account's provider with the exact defaults, aliases, case
/// folding, and pool-membership validation used by normal configuration
/// loading.  Lock-owned automatic edits call this same function rather than
/// maintaining a second string-literal interpretation of provider identity.
fn resolved_account_provider(
    kind: PoolKind,
    account: &RawAccount,
    schema_version: u32,
) -> Result<Provider> {
    let provider = known_provider_word(account)?.unwrap_or(match kind {
        PoolKind::Codex => Provider::OpenAI,
        PoolKind::Kimi => Provider::Kimi,
        PoolKind::DeepSeek => Provider::DeepSeek,
        PoolKind::MuseCode => Provider::MuseCode,
        PoolKind::Zai => Provider::Zai,
        _ => Provider::Anthropic,
    });
    match kind {
        PoolKind::Claude if !matches!(provider, Provider::Anthropic | Provider::AnthropicApi) => {
            bail!(
                "Claude pool account '{}' must use provider anthropic or anthropic-api",
                account.name
            );
        }
        PoolKind::Codex if !matches!(provider, Provider::OpenAI | Provider::OpenAIApi) => {
            bail!(
                "Codex pool account '{}' must use provider openai/codex or openai-api",
                account.name
            );
        }
        PoolKind::Kimi if provider != Provider::Kimi => {
            bail!(
                "Kimi pool account '{}' must use provider kimi (aliases: kimi-code, moonshot)",
                account.name
            );
        }
        PoolKind::DeepSeek if provider != Provider::DeepSeek => {
            bail!(
                "DeepSeek pool account '{}' must use provider deepseek (alias: deep-seek)",
                account.name
            );
        }
        PoolKind::MuseCode if provider != Provider::MuseCode => {
            bail!(
                "Muse Code pool account '{}' must use provider muse-code (aliases: muse, musecode, meta-muse)",
                account.name
            );
        }
        PoolKind::Zai if provider != Provider::Zai => {
            bail!(
                "Z.ai pool account '{}' must use provider zai (aliases: z.ai, z-ai, zcode, zhipu)",
                account.name
            );
        }
        PoolKind::Legacy
            if schema_version >= NATIVE_POOLS_SCHEMA_VERSION
                && matches!(
                    provider,
                    Provider::Anthropic
                        | Provider::AnthropicApi
                        | Provider::OpenAI
                        | Provider::OpenAIApi
                        | Provider::Kimi
                        | Provider::DeepSeek
                        | Provider::MuseCode
                        | Provider::Zai
                ) =>
        {
            bail!(
                "Native provider account '{}' must be declared under [pools.claude], [pools.codex], [pools.kimi], [pools.deepseek], [pools.muse-code] or [pools.zai]",
                account.name
            );
        }
        _ => {}
    }
    Ok(provider)
}

/// Collapse byte-for-byte-equivalent account attachments before resolution.
///
/// Account attachment is declarative, so repeating the exact same declaration
/// is harmless and must not make every CLI command unusable. A repeated name
/// with different metadata remains an error because choosing either definition
/// silently could route traffic with the wrong provider or credential.
fn deduplicate_account_specs(
    specs: Vec<(PoolKind, RawAccount)>,
    schema_version: u32,
    config_path: &Path,
) -> Result<Vec<(PoolKind, RawAccount)>> {
    let mut unique: Vec<(PoolKind, RawAccount)> = Vec::with_capacity(specs.len());
    let mut positions = HashMap::<String, usize>::new();

    for (kind, account) in specs {
        let resolved_name = scoped_account_name(kind, &account.name, schema_version);
        if let Some(&position) = positions.get(&resolved_name) {
            let (existing_kind, existing) = &unique[position];
            if *existing_kind == kind && existing == &account {
                tracing::warn!(
                    account = %resolved_name,
                    config = %config_path.display(),
                    "Ignoring an identical duplicate account attachment"
                );
                continue;
            }
            bail!(
                "Conflicting duplicate account '{resolved_name}' in {}. Keep one account block, \
                 or give the accounts distinct names; Throttle will not guess which credential \
                 should receive traffic.",
                config_path.display()
            );
        }
        positions.insert(resolved_name, unique.len());
        unique.push((kind, account));
    }

    Ok(unique)
}

/// Semantic Codex attachment state derived from the exact lock-owned snapshot.
///
/// Provider presence and credential ownership are deliberately distinct. An
/// OpenAI API-key account suppresses automatic attachment just like an OAuth
/// account, but it never grants the automatic OAuth reconciler authority to
/// replace `codex/main` in the credential store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ResolvedCodexAttachmentState {
    pub(crate) has_provider: bool,
    pub(crate) owns_managed_oauth_main: bool,
}

/// Resolve the supplied lock-owned TOML through the same provider defaults,
/// aliases, case folding, duplicate rules, and pool-membership validation as
/// normal loading. Invalid pool/provider combinations refuse.
pub(crate) fn resolved_codex_attachment_state(
    path: &Path,
    text: &str,
) -> Result<ResolvedCodexAttachmentState> {
    let raw: RawConfig = toml::from_str(text)
        .with_context(|| format!("Failed to parse config: {}", path.display()))?;
    let schema_version = raw.schema_version.unwrap_or(1);
    if schema_version > CONFIG_SCHEMA_VERSION {
        bail!(
            "Config schema_version {schema_version} is newer than this throttle supports ({CONFIG_SCHEMA_VERSION})"
        );
    }

    let mut specs = Vec::new();
    if schema_version >= NATIVE_POOLS_SCHEMA_VERSION {
        if let Some(pool) = raw.pools.claude {
            specs.extend(
                pool.accounts
                    .into_iter()
                    .map(|account| (PoolKind::Claude, account)),
            );
        }
        if let Some(pool) = raw.pools.codex {
            specs.extend(
                pool.accounts
                    .into_iter()
                    .map(|account| (PoolKind::Codex, account)),
            );
        }
        if let Some(pool) = raw.pools.kimi {
            specs.extend(
                pool.accounts
                    .into_iter()
                    .map(|account| (PoolKind::Kimi, account)),
            );
        }
        if let Some(pool) = raw.pools.muse_code {
            specs.extend(
                pool.accounts
                    .into_iter()
                    .map(|account| (PoolKind::MuseCode, account)),
            );
        }
        if let Some(pool) = raw.pools.zai {
            specs.extend(
                pool.accounts
                    .into_iter()
                    .map(|account| (PoolKind::Zai, account)),
            );
        }
        specs.extend(
            raw.accounts
                .into_iter()
                .map(|account| (PoolKind::Legacy, account)),
        );
    } else {
        specs.extend(
            raw.accounts
                .into_iter()
                .map(|account| (PoolKind::Legacy, account)),
        );
    }
    let specs = deduplicate_account_specs(specs, schema_version, path)?;
    specs.into_iter().try_fold(
        ResolvedCodexAttachmentState::default(),
        |mut state, (kind, account)| {
            let provider = resolved_account_provider(kind, &account, schema_version)?;
            if matches!(provider, Provider::OpenAI | Provider::OpenAIApi) {
                state.has_provider = true;
            }
            if kind == PoolKind::Codex
                && provider == Provider::OpenAI
                && account.name == "main"
                && account.credential_source.as_deref() == Some("local-store")
                && account.credential_id.as_deref() == Some("codex/main")
            {
                state.owns_managed_oauth_main = true;
            }
            Ok(state)
        },
    )
}

/// Resolves a `website-broker` account's credential from Website3.
///
/// Injected so `config` never owns the Website3 client or performs broker I/O
/// (breaking the former runtime resolution cycle). The arguments — resolved
/// website base URL, the raw `[website].cache_max_secs` from the config file, and the account's
/// `credential_id` — are exactly what the broker client needs; the `website`
/// module supplies the real resolver via its `load_config_resolved` entry.
/// The fourth argument is the account's `team_id` hint (T1/F3): the lease
/// request carries it and the broker's answer is validated against it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerLeaseAttribution {
    /// Canonical UUID authority proven by the broker response.
    pub team_id: String,
    /// Human SSO identity or machine identity admitted for this lease.
    pub actor: LeaseActorIdentity,
}

/// A broker resolution is one atomic unit: credential material and the
/// authority/actor that was admitted to use it. Runtime renewal replaces this
/// whole unit; it must never update the token while retaining stale authority.
#[derive(Debug, Clone)]
pub struct ResolvedBrokerCredential {
    pub credential: Credential,
    pub attribution: Option<BrokerLeaseAttribution>,
}

impl std::ops::Deref for ResolvedBrokerCredential {
    type Target = Credential;

    fn deref(&self) -> &Self::Target {
        &self.credential
    }
}

pub type BrokerCredentialResolver<'a> =
    &'a dyn Fn(&str, Option<u64>, &str, Option<&str>) -> Result<ResolvedBrokerCredential>;

/// THE debug-only upstream test seam — one definition, consulted by EVERY arm
/// that resolves an account's upstream.
///
/// The daemon-spawn harness (`tests/support/mod.rs`) points a real spawned
/// binary at an in-process LOOPBACK mock through `THROTTLE_TEST_UPSTREAM`;
/// `THROTTLE_TEST_UPSTREAM_CODEX` is the sibling seam for the two-family
/// harness, so a scripted anthropic incident can never touch the codex control
/// group's upstream. Compiled out of release binaries entirely (not a runtime
/// `if`) — a release build resolves only real, operator-configured endpoints.
///
/// WHY A SHARED FUNCTION (Phase-7 C2): this used to be an inline block inside
/// the DECLARED-account loop only. The `[pools.<p>.overflow]` SYNTHESIZED
/// account is pushed after that loop and was pinned to
/// `provider.default_upstream_url()` — `https://api.anthropic.com` — so an
/// overflow-enabled fixture that forgot to declare the account sent the whole
/// battery at the real provider. Every upstream-resolving arm now calls THIS,
/// so a future synthesis arm cannot silently re-open that hole.
#[cfg(debug_assertions)]
pub(crate) fn test_upstream_override(provider: &Provider) -> Option<String> {
    let mut u = std::env::var("THROTTLE_TEST_UPSTREAM").ok();
    if matches!(provider, Provider::OpenAI | Provider::OpenAIApi) {
        if let Ok(codex) = std::env::var("THROTTLE_TEST_UPSTREAM_CODEX") {
            u = Some(codex);
        }
    }
    u
}

/// Prefix of the debug-only EGRESS AUDIT line (see [`emit_test_egress_audit`]).
/// `tests/support/mod.rs` matches on this to enumerate, from the child's OWN
/// resolution, every upstream a spawned daemon could contact.
#[cfg(debug_assertions)]
pub const TEST_EGRESS_AUDIT_PREFIX: &str = "throttle-test-egress-audit ";

/// Debug-only egress audit for the daemon-spawn test harness (Phase-7 C2/L21).
///
/// When `THROTTLE_TEST_EGRESS_AUDIT` is set, print every RESOLVED egress target
/// — one line, `PREFIX` + JSON — to **stderr** (never stdout: `doctor --json`
/// parses stdout). The harness reads it out of the child's log and refuses to
/// proceed unless every host is loopback, so the isolation contract is checked
/// against the child's own resolution instead of a prose comment.
///
/// Compiled out of release binaries entirely. That is deliberate and is itself
/// the L21 detector: under `cargo test --release` the upstream seam is gone AND
/// so is this audit, so the harness sees NO audit block and fails loudly rather
/// than driving production-length load shapes at a real provider.
#[cfg(debug_assertions)]
fn emit_test_egress_audit(
    accounts: &[AccountConfig],
    server_upstream: &str,
    classifier_upstream: Option<&str>,
) {
    if std::env::var_os("THROTTLE_TEST_EGRESS_AUDIT").is_none() {
        return;
    }
    let mut targets: Vec<serde_json::Value> = Vec::with_capacity(accounts.len() + 2);
    targets.push(serde_json::json!({
        "account": "<server.upstream_url>",
        "upstream": server_upstream,
    }));
    if let Some(c) = classifier_upstream {
        targets.push(serde_json::json!({
            "account": "<classifier.upstream_url>",
            "upstream": c,
        }));
    }
    for a in accounts {
        targets.push(serde_json::json!({
            "account": a.name,
            // `None` falls back to the server upstream at forward time
            // (src/proxy.rs), so audit the EFFECTIVE target, never a hole.
            "upstream": a.upstream_url.as_deref().unwrap_or(server_upstream),
        }));
    }
    // ONE `write_all` of the whole newline-terminated line, not `eprintln!`:
    // `Stderr` is unbuffered, so `eprintln!` issues several small writes and a
    // harness reading the log concurrently can observe a TORN line. The child's
    // stderr is an O_APPEND file handle, so a single write appends atomically.
    use std::io::Write as _;
    let line = format!(
        "{TEST_EGRESS_AUDIT_PREFIX}{}\n",
        serde_json::Value::Array(targets)
    );
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(line.as_bytes());
    let _ = err.flush();
}

/// The `inference.socket_path` the configuration file at `path` sets, read
/// by the same bounded, no-follow private read as [`load_config`], and
/// nothing else of the file (VIBE-3664): no secrets file, no credential
/// store and no provider import is touched, so a caller that is not the
/// daemon (hv-inferenced's migration owner) can ask where the daemon's
/// socket, and so its lock, is. An absent file sets none (the built-in
/// default sets none either); a file that is not TOML is an error.
pub fn inference_socket_path_at(path: &Path) -> Result<Option<PathBuf>> {
    #[derive(Deserialize)]
    struct SocketOnly {
        #[serde(default)]
        inference: Option<InferenceSocketOnly>,
    }
    #[derive(Deserialize)]
    struct InferenceSocketOnly {
        #[serde(default)]
        socket_path: Option<PathBuf>,
    }
    let Some(text) = read_private_config_text_bounded(path, "configuration")? else {
        return Ok(None);
    };
    let only: SocketOnly = toml::from_str(&text)
        .with_context(|| format!("Failed to parse config: {}", path.display()))?;
    Ok(only.inference.and_then(|inference| inference.socket_path))
}

/// `[inference.remote] campaign_cap_micro_usd` of the configuration at
/// `path`, read as [`inference_socket_path_at`] reads its key: that one key,
/// by the same bounded private read, and nothing else of the file
/// (VIBE-3730). A caller that is not the daemon (hv-inferenced's `trial`
/// verbs) reads the cap back with it. An absent file or key sets none; a
/// value outside [`RemoteInferenceConfig::CAMPAIGN_CAP_MICRO_USD_RANGE`] is
/// an error, as it is when the daemon loads the file.
pub fn campaign_cap_micro_usd_at(path: &Path) -> Result<Option<u64>> {
    #[derive(Deserialize)]
    struct CapOnly {
        #[serde(default)]
        inference: Option<InferenceOnly>,
    }
    #[derive(Deserialize)]
    struct InferenceOnly {
        #[serde(default)]
        remote: Option<RemoteOnly>,
    }
    #[derive(Deserialize)]
    struct RemoteOnly {
        #[serde(default)]
        campaign_cap_micro_usd: Option<u64>,
    }
    let Some(text) = read_private_config_text_bounded(path, "configuration")? else {
        return Ok(None);
    };
    let only: CapOnly = toml::from_str(&text)
        .with_context(|| format!("Failed to parse config: {}", path.display()))?;
    let cap = only
        .inference
        .and_then(|inference| inference.remote)
        .and_then(|remote| remote.campaign_cap_micro_usd);
    let (min, max) = RemoteInferenceConfig::CAMPAIGN_CAP_MICRO_USD_RANGE;
    if let Some(cap) = cap.filter(|cap| *cap < min || *cap > max) {
        bail!("inference.remote.campaign_cap_micro_usd = {cap} is outside [{min}, {max}]");
    }
    Ok(cap)
}

/// Load and resolve config, resolving `website-broker` credentials inline.
///
/// This is the credential-complete loader every production entry point uses;
/// `config`'s own tests and non-serving call paths use [`load_config`], which
/// defers broker resolution (leaving `website-broker` accounts with no
/// credential) so plain config loading performs no Website3 I/O.
/// VIBE-3641 follow-on (1): a configuration the loader refused, said as one
/// record a reader beside the model service (the installation's readiness)
/// can carry to the setup or update outcome: the file, the file's line when
/// the refusal is about one line (a parse refusal, such as a key the loader
/// does not know), and the loader's own reason on one line, within the
/// contract's ShortText bytes (`TEXT_MAX_BYTES`), ending with `…` where it
/// was cut. The reason repeats no value of the file (the coordinator's row
/// on the residual class C): a refusal read after the parse names the line
/// where its value sits when the value sits in one place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigRefusal {
    pub path: PathBuf,
    pub line: Option<usize>,
    pub reason: String,
}

impl ConfigRefusal {
    /// The refusal of loading the file at `path`. The line is counted in the
    /// file's own text, read again by the bounded private reader the load
    /// uses; when that text cannot be read, no line is claimed.
    pub fn of_file(path: &Path, error: &anyhow::Error) -> Self {
        let bytes = read_private_file_bounded(path, "configuration", PRIVATE_CONFIG_MAX_BYTES)
            .ok()
            .flatten();
        let text = bytes
            .as_deref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok());
        Self::of_text(path, text, error)
    }

    /// The refusal of loading `text` as the file at `path`.
    ///
    /// The reason leaves the process (the model service's last log line and
    /// status Details), so it names the key and what is wrong, never a value
    /// of the file (the coordinator's row on the residual class C, 23 Nov; a
    /// key pasted into a wrong field must not come back). A parse refusal is
    /// said in TOML's kind words; a sentence of the loader's that repeats a
    /// value is reworded whole without it, in rocket-ux-mockup's words
    /// (vibe3641 record r5, r6); any other sentence that would repeat one is
    /// replaced by the fallback, which names the key and the line where the
    /// value sits. The throttle CLI's own message is not changed.
    pub fn of_text(path: &Path, text: Option<&str>, error: &anyhow::Error) -> Self {
        let leaves = text.map(refusal_file_leaves).unwrap_or_default();
        let parse = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<toml::de::Error>());
        let span = parse.and_then(toml::de::Error::span);
        let line_at = |offset: usize| {
            text.and_then(|text| text.get(..offset))
                .map(|before| before.matches('\n').count() + 1)
        };
        let mut line = span.as_ref().and_then(|span| line_at(span.start));
        // VIBE-3851: a reserved value is said in the FINAL words, on the line
        // of the account's key; the key itself is never in the reason.
        if let Some(reserved) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<ReservedValueRefusal>())
        {
            let at = match reserved {
                ReservedValueRefusal::RecordedPlan { account } => {
                    leaves.place_in_account(account, "plan_type")
                }
                ReservedValueRefusal::RecordingKey { account } => {
                    leaves.place_in_account(account, "api_key")
                }
            };
            return Self {
                path: path.to_owned(),
                line: at.and_then(line_at),
                reason: reserved.reason(),
            };
        }
        let reworded = match (parse, span.as_ref()) {
            (Some(parse), span) => {
                let key = span.and_then(|span| {
                    leaves
                        .leaves
                        .iter()
                        .find(|leaf| {
                            leaf.span.start <= span.start
                                && span.start < leaf.span.end.max(leaf.span.start + 1)
                        })
                        .map(|leaf| leaf.key.as_str())
                });
                key.and_then(|key| reworded_parse_refusal(parse.message(), key))
            }
            (None, _) => error.chain().find_map(|cause| {
                let (reason, place) = reworded_load_refusal(&cause.to_string())?;
                let at = match &place {
                    RefusalPlace::Value { key, value } => leaves.place_of(key, value),
                    RefusalPlace::AccountProvider(account) => {
                        leaves.place_in_account(account, "provider")
                    }
                };
                if let Some(at) = at {
                    line = line_at(at);
                }
                Some(reason)
            }),
        };
        let reason = match reworded {
            Some(reason) => reason,
            None => {
                let said = match parse {
                    Some(parse) => parse.message().to_owned(),
                    None => format!("{error:#}"),
                };
                match leaves.repeated_in(&said) {
                    None => said,
                    Some(value) => {
                        let places: Vec<&RefusalFileLeaf> = leaves
                            .leaves
                            .iter()
                            .filter(|leaf| leaf.text.as_deref() == Some(value))
                            .collect();
                        match places.as_slice() {
                            [one] => {
                                line = line_at(one.span.start);
                                format!("`{}` holds a value the model service can't use.", one.key)
                            }
                            _ => {
                                line = None;
                                "A value in this file can't be used by the model service."
                                    .to_owned()
                            }
                        }
                    }
                }
            }
        };
        Self {
            path: path.to_owned(),
            line,
            reason: drawn_on_one_line(&reason),
        }
    }

    /// The record as the one definition both ends hold it
    /// (`hv_contracts::installation::config_refusal`, VIBE-3798): the path
    /// by its own bytes, the line, the loader's reason. The model service
    /// prints it and the installation's supervisor reads it through the
    /// same type.
    pub fn shared(&self) -> hv_contracts::installation::config_refusal::ConfigRefusal {
        use hv_contracts::installation::config_refusal::ConfigRefusal as Shared;
        let line = self
            .line
            .map(|line| u64::try_from(line).unwrap_or(u64::MAX));
        let reason = refusal_text(&self.reason);
        // The path by its own bytes, the bytes the system names the file
        // by. The shared record writes a path that is text as that text,
        // and one holding a byte that is no text as its lossy text with
        // the bytes beside it, so the reader gets the file's own path.
        let own = self.path.as_os_str().as_encoded_bytes();
        if let Ok(exact) = Shared::for_path(own, line, reason.clone()) {
            return exact;
        }
        // The shared record refuses a path with a NUL or one over its
        // bound. No system call names such a file; it is said as its
        // text, without the NUL and cut at the bound.
        let text = refusal_text(&self.path.to_string_lossy());
        Shared::for_path(text.as_str().as_bytes(), line, reason)
            .expect("a text with no NUL within the bound")
    }

    /// The whole line the model service prints, without its newline: the
    /// shared definition's prefix and record.
    pub fn to_line(&self) -> String {
        self.shared().to_line()
    }

    /// The record: `{"line", "path", "reason"}`, `line` null when the
    /// refusal is not about one line. Serialized, it is one line: the bytes
    /// after the prefix on [`Self::to_line`].
    pub fn record(&self) -> serde_json::Value {
        serde_json::to_value(self.shared()).expect("a refusal record always serializes")
    }
}

/// `value` as a text of the shared refusal record. That text refuses a NUL
/// and more than its bound of bytes. A path cannot hold a NUL and a reason is
/// drawn on one line within a smaller bound, so a record this loader makes
/// has neither; were one to occur, the line is printed all the same: the NUL
/// is taken out and the text is cut at a character boundary within the bound.
fn refusal_text(value: &str) -> hv_contracts::installation::config_refusal::RefusalText {
    use hv_contracts::installation::config_refusal::{RefusalText, REFUSAL_TEXT_MAX_BYTES};
    if let Ok(text) = RefusalText::new(value) {
        return text;
    }
    let mut kept: String = value.chars().filter(|c| *c != '\0').collect();
    let mut end = kept.len().min(REFUSAL_TEXT_MAX_BYTES);
    while !kept.is_char_boundary(end) {
        end -= 1;
    }
    kept.truncate(end);
    RefusalText::new(&kept).expect("a text with no NUL within the bound")
}

impl std::fmt::Display for ConfigRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => write!(
                f,
                "configuration {} refused at line {line}: {}",
                self.path.display(),
                self.reason
            ),
            None => write!(
                f,
                "configuration {} refused: {}",
                self.path.display(),
                self.reason
            ),
        }
    }
}

impl std::error::Error for ConfigRefusal {}

/// Outside text a reader carries (rocket-review, Q3; its bidi nit): one line,
/// every character the shared rule draws
/// (`hv_contracts::ident::is_drawable_char`), whitespace said as one space,
/// cut at a character boundary to the contract's ShortText bytes. A cut ends
/// with the registry's truncation mark, counted inside the bound and never
/// after a space, so it never reads as whole (rocket-ux-mockup).
fn drawn_on_one_line(reason: &str) -> String {
    const MARK: char = '\u{2026}';
    let drawn = reason
        .split_whitespace()
        .map(|word| {
            word.chars()
                .filter(|c| hv_contracts::ident::is_drawable_char(*c))
                .collect::<String>()
        })
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if drawn.len() <= hv_contracts::ident::TEXT_MAX_BYTES {
        return drawn;
    }
    let mut end = hv_contracts::ident::TEXT_MAX_BYTES - MARK.len_utf8();
    while !drawn.is_char_boundary(end) {
        end -= 1;
    }
    let mut cut = drawn[..end].trim_end().to_owned();
    cut.push(MARK);
    cut
}

/// One value of a configuration file, with its place: the key that holds it,
/// its byte span, its text when it is a string, and the table it stands in.
#[derive(Debug)]
struct RefusalFileLeaf {
    key: String,
    span: std::ops::Range<usize>,
    text: Option<String>,
    table: usize,
}

/// Every value of a configuration file and every key and table name in it.
#[derive(Debug, Default)]
struct RefusalFileLeaves {
    leaves: Vec<RefusalFileLeaf>,
    keys: BTreeSet<String>,
}

impl RefusalFileLeaves {
    /// The byte offset of the first `key` whose string is `value`.
    fn place_of(&self, key: &str, value: &str) -> Option<usize> {
        self.leaves
            .iter()
            .find(|leaf| leaf.key == key && leaf.text.as_deref() == Some(value))
            .map(|leaf| leaf.span.start)
    }

    /// The offset of `key` in the table where `name = account` stands: the
    /// account's own line for its provider.
    fn place_in_account(&self, account: &str, key: &str) -> Option<usize> {
        let table = self
            .leaves
            .iter()
            .find(|leaf| leaf.key == "name" && leaf.text.as_deref() == Some(account))?
            .table;
        self.leaves
            .iter()
            .find(|leaf| leaf.table == table && leaf.key == key)
            .or_else(|| {
                self.leaves
                    .iter()
                    .find(|leaf| leaf.table == table && leaf.key == "name")
            })
            .map(|leaf| leaf.span.start)
    }

    /// The first string value of the file `said` repeats: quoted, or at
    /// word boundaries when it is 8 bytes or longer. A value that is also a
    /// key or table name of the file is a name the person reads, not a
    /// value, and is not withheld (rocket-ux-mockup, r5).
    fn repeated_in(&self, said: &str) -> Option<&str> {
        self.leaves.iter().find_map(|leaf| {
            let value = leaf.text.as_deref()?;
            if value.is_empty() || self.keys.contains(value) {
                return None;
            }
            let quoted = [
                format!("'{value}'"),
                format!("`{value}`"),
                format!("\"{value}\""),
            ];
            let repeated = quoted.iter().any(|q| said.contains(q.as_str()))
                || (value.len() >= 8 && repeats_as_a_word(said, value));
            repeated.then_some(value)
        })
    }
}

fn repeats_as_a_word(said: &str, value: &str) -> bool {
    let joins = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-');
    said.match_indices(value).any(|(at, _)| {
        !joins(said[..at].chars().next_back()) && !joins(said[at + value.len()..].chars().next())
    })
}

/// The values of `text` with their places, read with the spans the parser
/// keeps; a text that does not parse has none.
fn refusal_file_leaves(text: &str) -> RefusalFileLeaves {
    let mut out = RefusalFileLeaves::default();
    if let Ok(document) = toml_edit::ImDocument::parse(text) {
        let mut next = 0;
        refusal_file_leaves_table(&document, 0, &mut next, &mut out);
    }
    out
}

fn refusal_file_leaves_value(
    key: &str,
    value: &toml_edit::Value,
    table: usize,
    next: &mut usize,
    out: &mut RefusalFileLeaves,
) {
    match value {
        toml_edit::Value::Array(array) => {
            for item in array.iter() {
                refusal_file_leaves_value(key, item, table, next, out);
            }
        }
        toml_edit::Value::InlineTable(inline) => {
            *next += 1;
            let id = *next;
            for (inner_key, item) in inline.iter() {
                out.keys.insert(inner_key.to_owned());
                refusal_file_leaves_value(inner_key, item, id, next, out);
            }
        }
        other => {
            if let Some(span) = other.span() {
                out.leaves.push(RefusalFileLeaf {
                    key: key.to_owned(),
                    span,
                    text: other.as_str().map(str::to_owned),
                    table,
                });
            }
        }
    }
}

fn refusal_file_leaves_table(
    table: &toml_edit::Table,
    id: usize,
    next: &mut usize,
    out: &mut RefusalFileLeaves,
) {
    for (key, item) in table.iter() {
        out.keys.insert(key.to_owned());
        match item {
            toml_edit::Item::Value(value) => refusal_file_leaves_value(key, value, id, next, out),
            toml_edit::Item::Table(inner) => {
                *next += 1;
                let inner_id = *next;
                refusal_file_leaves_table(inner, inner_id, next, out);
            }
            toml_edit::Item::ArrayOfTables(array) => {
                for inner in array.iter() {
                    *next += 1;
                    let inner_id = *next;
                    refusal_file_leaves_table(inner, inner_id, next, out);
                }
            }
            toml_edit::Item::None => {}
        }
    }
}

/// A parse refusal in TOML's kind words (rocket-ux-mockup, r5 and r7): the
/// key, what it expects and what the file has, never the file's value and
/// never serde's own words. An expectation the table does not map, and any
/// other form of parse refusal about a key, takes the fallback for that key.
/// `None` only for the refusals that name a key and no value (an unknown,
/// missing or duplicate field), which read as the parser said them.
fn reworded_parse_refusal(message: &str, key: &str) -> Option<String> {
    let fallback = || format!("`{key}` holds a value the model service can't use.");
    if let Some(rest) = message.strip_prefix("invalid type: ") {
        let Some((found, expected)) = rest.rsplit_once(", expected ") else {
            return Some(fallback());
        };
        let Some(expected) = toml_kind_expected(expected.trim()) else {
            return Some(fallback());
        };
        return Some(match toml_kind_found(found) {
            Some(found) => format!("`{key}`: expected {expected}, found {found}"),
            None => format!("`{key}`: expected {expected}"),
        });
    }
    if let Some(rest) = message.strip_prefix("invalid value: ") {
        return Some(
            rest.rsplit_once(", expected ")
                .and_then(|(_, expected)| toml_kind_expected(expected.trim()))
                .map(|expected| format!("`{key}`: expected {expected}"))
                .unwrap_or_else(fallback),
        );
    }
    if let Some(rest) = message.strip_prefix("unknown variant ") {
        let words: Vec<&str> = rest
            .rsplit_once(", expected ")
            .map(|(_, expected)| {
                expected
                    .trim()
                    .trim_start_matches("one of ")
                    .split([',', ' '])
                    .filter(|word| word.starts_with('`') && word.ends_with('`') && word.len() > 1)
                    .map(|word| &word[1..word.len() - 1])
                    .collect()
            })
            .unwrap_or_default();
        if words.is_empty() {
            return Some(fallback());
        }
        return Some(format!("`{key}`: expected one of {}", words.join(", ")));
    }
    if ["unknown field ", "missing field ", "duplicate field "]
        .iter()
        .any(|form| message.starts_with(form))
    {
        return None;
    }
    Some(fallback())
}

/// What serde expected, in TOML's words (rocket-ux-mockup r7): an integer
/// narrower than TOML's own states its range, a signed one is "an integer",
/// an unsigned 64-bit one is "an integer of 0 or more". `None` for an
/// expectation the table does not map, which is never repeated.
fn toml_kind_expected(expected: &str) -> Option<&'static str> {
    Some(match expected {
        "u8" => "an integer from 0 to 255",
        "u16" => "an integer from 0 to 65535",
        "u32" => "an integer from 0 to 4294967295",
        "u64" | "usize" => "an integer of 0 or more",
        "i8" => "an integer from -128 to 127",
        "i16" => "an integer from -32768 to 32767",
        "i32" => "an integer from -2147483648 to 2147483647",
        "i64" | "isize" => "an integer",
        "f32" | "f64" => "a float",
        "a boolean" => "a boolean",
        "a string" | "a borrowed string" | "path string" | "a character" => "a string",
        "a sequence" => "an array",
        "a map" => "a table",
        other if other.starts_with("struct ") => "a table",
        _ => return None,
    })
}

/// What the file holds, in TOML's words, from serde's `Unexpected` (whose
/// value is never repeated).
fn toml_kind_found(found: &str) -> Option<&'static str> {
    [
        ("boolean", "a boolean"),
        ("integer", "an integer"),
        ("floating point", "a float"),
        ("string", "a string"),
        ("character", "a string"),
        ("sequence", "an array"),
        ("map", "a table"),
    ]
    .into_iter()
    .find(|(serde, _)| found.starts_with(serde))
    .map(|(_, toml)| toml)
}

/// The loader's sentences that repeat a value, reworded whole without it
/// (rocket-ux-mockup, r6), with the key and value whose place is the line.
/// Where a reworded refusal's value sits, for the record's line.
#[derive(Debug)]
enum RefusalPlace {
    /// The first `key` whose string is the value.
    Value { key: &'static str, value: String },
    /// The provider of the account of this name.
    AccountProvider(String),
}

fn reworded_load_refusal(said: &str) -> Option<(String, RefusalPlace)> {
    const ROUTING: &str = "reaper, carousel, cushion, optimal, maximus, stagger";
    const SOURCES: &str = "local-store, provider-cli, env-file, website-broker, none, recorded";
    let between = |text: &str, open: &str, close: &str| -> Option<String> {
        let rest = &text[text.find(open)? + open.len()..];
        Some(rest[..rest.find(close)?].to_owned())
    };
    if said.contains(" names unknown provider '") {
        let word = between(said, " names unknown provider '", "'; this service knows ")?;
        let known = &said[said.find("; this service knows ")? + "; this service knows ".len()..];
        return Some((
            format!("`provider`: expected one of {known}"),
            RefusalPlace::Value {
                key: "provider",
                value: word,
            },
        ));
    }
    if said.starts_with("server.routing_strategy names unknown routing strategy '") {
        let word = between(said, "unknown routing strategy '", "'")?;
        let version = between(said, "is at schema version ", ",")?;
        return Some((
            format!(
                "`server.routing_strategy` names an unknown routing strategy. The model service's configuration is at schema version {version}, where this key has no effect: each pool's routing_strategy decides. Remove it, or write one of reaper, carousel, cushion, optimal, maximus or stagger."
            ),
            RefusalPlace::Value { key: "routing_strategy", value: word },
        ));
    }
    if said.contains(" names unknown routing strategy '") {
        let word = between(said, " names unknown routing strategy '", "'")?;
        return Some((
            format!("`routing_strategy`: expected one of {ROUTING}"),
            RefusalPlace::Value {
                key: "routing_strategy",
                value: word,
            },
        ));
    }
    if let Some(rest) = said.strip_prefix("Unsupported credential_source '") {
        let word = rest.strip_suffix('\'').unwrap_or(rest).to_owned();
        return Some((
            format!("`credential_source`: expected one of {SOURCES}"),
            RefusalPlace::Value {
                key: "credential_source",
                value: word,
            },
        ));
    }
    if said.starts_with("Upstream URL must use http or https")
        || said.starts_with("Invalid upstream URL: ")
    {
        let url = match said.strip_prefix("Invalid upstream URL: ") {
            Some(url) => url.to_owned(),
            None => said[said.find("': ")? + 3..].to_owned(),
        };
        return Some((
            "`upstream_url`: expected an http or https URL".to_owned(),
            RefusalPlace::Value {
                key: "upstream_url",
                value: url,
            },
        ));
    }
    if let Some(url) =
        said.strip_prefix("Upstream URL must not point to loopback or link-local addresses: ")
    {
        return Some((
            "`upstream_url`: must not point to a loopback or link-local address".to_owned(),
            RefusalPlace::Value {
                key: "upstream_url",
                value: url.to_owned(),
            },
        ));
    }
    if let Some(at) = said.find(" pool account '") {
        let pool = &said[..at];
        let rest = &said[at + " pool account '".len()..];
        let (account, wanted) = rest.split_once("' must use provider ")?;
        return Some((
            format!("`provider`: expected {wanted} for an account in a {pool} pool"),
            RefusalPlace::AccountProvider(account.to_owned()),
        ));
    }
    None
}

/// A configuration value only the built-in recorded test account may use
/// (VIBE-3851), refused at load before any credential is read. The words are
/// the design master's FINAL: ds-board/hypervibe/hypervibe/words/
/// vibe3851-recorded-reserved-words-20261129.md (29 Nov 2026, 02:49Z,
/// sha256 5cf80a58ac3571c4). The key itself is never carried, only the
/// reserved prefix the check matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReservedValueRefusal {
    /// The account declares `plan_type = "recorded"`.
    RecordedPlan { account: String },
    /// The account writes an `api_key` that starts with the replay prefix.
    RecordingKey { account: String },
}

impl ReservedValueRefusal {
    /// The FINAL line between "‹file›: " and " ‹service› did not start.".
    pub fn reason(&self) -> String {
        match self {
            Self::RecordedPlan { account } => format!(
                "account {account} sets plan_type = \"{RECORDED_PLAN_TYPE}\", which only the built-in recorded test account may use. Remove that line, or set the account's real plan."
            ),
            Self::RecordingKey { account } => format!(
                "account {account} has an API key that starts with \"{}\", a prefix only the built-in recorded test account may use. Replace it with the account's real key.",
                crate::credential::REPLAY_KEY_PREFIX
            ),
        }
    }

    /// The whole FINAL line for the file and the service that refused
    /// ("Throttle" or "The model service").
    pub fn line(&self, file: &Path, service: &str) -> String {
        format!(
            "{}: {} {service} did not start.",
            file.display(),
            self.reason()
        )
    }
}

impl std::fmt::Display for ReservedValueRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason())
    }
}

impl std::error::Error for ReservedValueRefusal {}

/// The plan of the recorded test account (VIBE-3851). Only code sets it
/// (hv-inferenced's recorded account); the loader refuses a configuration
/// file that names it, and the native route never reads an account of this
/// plan as billed per call.
pub const RECORDED_PLAN_TYPE: &str = "recorded";

pub fn load_config(path: Option<&Path>) -> Result<Config> {
    load_config_with_broker(path, None)
}

pub fn load_config_with_broker(
    path: Option<&Path>,
    resolve_broker: Option<BrokerCredentialResolver>,
) -> Result<Config> {
    let p = path.map(PathBuf::from).unwrap_or_else(config_path);

    let raw_bytes = read_private_file_bounded(&p, "configuration", PRIVATE_CONFIG_MAX_BYTES)?
        .with_context(|| {
            format!(
                "Config not found: {}\nRun `throttle setup` to get started.",
                p.display()
            )
        })?;
    let raw_text = std::str::from_utf8(&raw_bytes)
        .with_context(|| format!("Configuration is not UTF-8: {}", p.display()))?;

    load_config_text_with_broker(p, raw_text, resolve_broker)
}

/// Resolve one exact, already-captured configuration candidate.
///
/// Lock-owned mutation paths use this entry point so validation cannot reopen
/// a deterministic scratch or canonical pathname and accidentally approve
/// bytes other than the bytes the owner will publish.  [`load_config`] and
/// [`load_config_with_broker`] remain the pathname-reading wrappers used by
/// ordinary read-only callers.
/// Load a configuration from `raw_text` as if it had been read from `path`
/// (relative paths resolve against `path`'s directory). A composition root
/// with built-in defaults held in memory (hv-inferenced, BEY-8436 S3) loads
/// them through this entry so the same validation runs as for a file.
pub fn load_config_text(path: &Path, raw_text: &str) -> Result<Config> {
    load_config_text_with_broker(path.to_owned(), raw_text, None)
}

fn load_config_text_with_broker(
    p: PathBuf,
    raw_text: &str,
    resolve_broker: Option<BrokerCredentialResolver>,
) -> Result<Config> {
    if u64::try_from(raw_text.len()).unwrap_or(u64::MAX) > PRIVATE_CONFIG_MAX_BYTES {
        bail!(
            "configuration {} is {} bytes; maximum is {} bytes",
            p.display(),
            raw_text.len(),
            PRIVATE_CONFIG_MAX_BYTES
        );
    }

    let raw: RawConfig = toml::from_str(raw_text)
        .with_context(|| format!("Failed to parse config: {}", p.display()))?;

    validate_retired_reconciler_config(&raw)?;

    let schema_version = raw.schema_version.unwrap_or(1);
    if schema_version > CONFIG_SCHEMA_VERSION {
        bail!("Config schema_version {schema_version} is newer than this throttle supports ({CONFIG_SCHEMA_VERSION})");
    }
    let reserved_capacity =
        resolve_reserved_capacity(schema_version, raw.reserved_capacity.clone())?;
    // Bind the local-v1 credential boundary before `load_env_file`, ambient
    // provider imports, `CredentialsStore`, or overflow synthesis can observe
    // a reserved source through a generic path.
    validate_reserved_credential_boundary(&raw, &reserved_capacity)?;
    raw.model_catalog.validate()?;
    raw.profiles.validate()?;
    let has_native_pools = raw.pools.claude.is_some()
        || raw.pools.codex.is_some()
        || raw.pools.kimi.is_some()
        || raw.pools.deepseek.is_some()
        || raw.pools.muse_code.is_some()
        || raw.pools.zai.is_some();
    if has_native_pools && schema_version < NATIVE_POOLS_SCHEMA_VERSION {
        bail!("[pools.*] requires schema_version >= {NATIVE_POOLS_SCHEMA_VERSION}");
    }

    let env_values = match raw.secrets.env_file.as_deref() {
        Some(env_file) => load_env_file(env_file)?,
        None => HashMap::new(),
    };
    // Website3 settings are resolved to plain values here; the broker client
    // itself lives in `website` and is reached only through `resolve_broker`;
    // the shared canonical-UUID predicate below is local validation only.
    let website_base_url = raw
        .website
        .base_url
        .clone()
        .or_else(|| {
            std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("WEBSITE_URL")).ok()
        })
        .unwrap_or_else(|| throttle_base::DEFAULT_WEBSITE_URL.into());
    let website_cache_max_secs = raw.website.cache_max_secs;

    let claude_raw_pool = raw.pools.claude.clone();
    let codex_raw_pool = raw.pools.codex.clone();
    let kimi_raw_pool = raw.pools.kimi.clone();
    let deepseek_raw_pool = raw.pools.deepseek.clone();
    let muse_code_raw_pool = raw.pools.muse_code.clone();
    let zai_raw_pool = raw.pools.zai.clone();
    let mut pools = PoolsConfig {
        claude: resolve_pool(claude_raw_pool.clone(), PoolKind::Claude, schema_version)?,
        codex: resolve_pool(codex_raw_pool.clone(), PoolKind::Codex, schema_version)?,
        kimi: resolve_pool(kimi_raw_pool.clone(), PoolKind::Kimi, schema_version)?,
        deepseek: resolve_pool(
            deepseek_raw_pool.clone(),
            PoolKind::DeepSeek,
            schema_version,
        )?,
        muse_code: resolve_pool(
            muse_code_raw_pool.clone(),
            PoolKind::MuseCode,
            schema_version,
        )?,
        zai: resolve_pool(zai_raw_pool.clone(), PoolKind::Zai, schema_version)?,
        reserved_capacity,
        model_catalog: raw.model_catalog.clone(),
        profiles: raw.profiles.clone(),
        plan_type_sources: BTreeMap::new(),
        accounts_without_credential_source: BTreeSet::new(),
        router: resolve_router(raw.router.as_ref()),
        inference: resolve_inference(raw.inference.as_ref())?,
    };
    validate_traffic_control("claude", &pools.claude.traffic_control)?;
    validate_traffic_control("codex", &pools.codex.traffic_control)?;
    validate_traffic_control("kimi", &pools.kimi.traffic_control)?;
    validate_traffic_control("deepseek", &pools.deepseek.traffic_control)?;
    validate_traffic_control("muse-code", &pools.muse_code.traffic_control)?;
    validate_traffic_control("zai", &pools.zai.traffic_control)?;

    // Phase-8 A10 (D3/D6): resolve + fail-closed-validate the decision
    // register's tier targets — a value outside its band refuses startup.
    let tier_targets = resolve_tier_targets(raw.tier_targets.clone());
    validate_tier_targets(&tier_targets)?;

    let mut account_specs: Vec<(PoolKind, RawAccount)> = Vec::new();
    if schema_version >= NATIVE_POOLS_SCHEMA_VERSION {
        if let Some(pool) = claude_raw_pool {
            account_specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::Claude, a)));
        }
        if let Some(pool) = codex_raw_pool {
            account_specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::Codex, a)));
        }
        if let Some(pool) = kimi_raw_pool {
            account_specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::Kimi, a)));
        }
        if let Some(pool) = deepseek_raw_pool {
            account_specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::DeepSeek, a)));
        }
        if let Some(pool) = muse_code_raw_pool {
            account_specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::MuseCode, a)));
        }
        if let Some(pool) = zai_raw_pool {
            account_specs.extend(pool.accounts.into_iter().map(|a| (PoolKind::Zai, a)));
        }
        account_specs.extend(raw.accounts.iter().cloned().map(|a| (PoolKind::Legacy, a)));
    } else {
        account_specs.extend(raw.accounts.iter().cloned().map(|a| (PoolKind::Legacy, a)));
    }
    // Validate durable team identity before deduplication, provider
    // classification, or credential resolution. `Uuid::parse_str` alone is
    // deliberately insufficient: it accepts uppercase, simple, braced, and
    // URN spellings that would split one broker identity across authority
    // keys and cache paths.
    for (_, account) in &account_specs {
        // VIBE-3851: the recorded plan is set only by code, and the native
        // route never reads it as billed per call, so a file may not name it.
        if account.plan_type.declared && account.plan_type.value == RECORDED_PLAN_TYPE {
            return Err(anyhow::Error::new(ReservedValueRefusal::RecordedPlan {
                account: account.name.clone(),
            }));
        }
        // VIBE-3851 (the coordinator's ruling on rocket-review's P1): a key
        // that starts with a recording's replay prefix is exempt from per-call
        // billing, and only the daemon mints one, so a file may not write one.
        if account
            .api_key
            .as_deref()
            .is_some_and(|key| key.starts_with(crate::credential::REPLAY_KEY_PREFIX))
        {
            return Err(anyhow::Error::new(ReservedValueRefusal::RecordingKey {
                account: account.name.clone(),
            }));
        }
        if let Some(team_id) = account.team_id.as_deref() {
            crate::website::validate_canonical_uuid(team_id, "config team_id").with_context(
                || {
                    format!(
                        "Account '{}' has invalid team_id '{team_id}'; resolve the team slug through `throttle add-account --team` and persist the broker UUID",
                        account.name
                    )
                },
            )?;
        }
    }
    let account_specs = deduplicate_account_specs(account_specs, schema_version, &p)?;

    // Derive the legacy server URL from the first account. Native pool accounts
    // always carry their provider-specific upstream and do not share this value.
    let primary_provider_derived = account_specs
        .first()
        .map(|(kind, a)| {
            a.provider
                .as_deref()
                .map(Provider::from_str)
                .unwrap_or_else(|| match kind {
                    PoolKind::Codex => Provider::OpenAI,
                    PoolKind::Kimi => Provider::Kimi,
                    PoolKind::DeepSeek => Provider::DeepSeek,
                    PoolKind::MuseCode => Provider::MuseCode,
                    PoolKind::Zai => Provider::Zai,
                    PoolKind::Claude | PoolKind::Legacy => Provider::Anthropic,
                })
        })
        .unwrap_or_default();
    let default_upstream = primary_provider_derived.default_upstream_url().to_owned();

    #[allow(unused_mut)]
    let mut upstream_url = raw
        .server
        .upstream_url
        .clone()
        .or_else(|| {
            std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("UPSTREAM_URL")).ok()
        })
        .unwrap_or(default_upstream);

    let relay_url = raw.server.relay_url.clone().or_else(|| {
        std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("RELAY_URL")).ok()
    });

    let telemetry_url = raw.server.telemetry_url.clone().or_else(|| {
        std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("TELEMETRY_URL")).ok()
    });
    let telemetry_token = raw.server.telemetry_token.clone().or_else(|| {
        std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("TELEMETRY_TOKEN")).ok()
    });
    let instance_name = raw
        .server
        .instance_name
        .clone()
        .or_else(|| {
            std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("INSTANCE_NAME")).ok()
        })
        .unwrap_or_else(default_instance_name);

    // #6 SSRF: validate the server-level upstream URL.
    // Allow loopback only when the URL was derived from a Local provider's default
    // (e.g. an all-Ollama config); explicit upstream_url entries are never allowed to
    // use loopback unless explicitly set via THROTTLE_UPSTREAM_URL (trust the operator).
    let server_url_is_local_derived = raw.server.upstream_url.is_none()
        && std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("UPSTREAM_URL"))
            .is_err()
        && matches!(primary_provider_derived, Provider::Local);
    validate_upstream_url(&upstream_url, server_url_is_local_derived)
        .with_context(|| "server.upstream_url failed validation")?;

    // Debug-only test seam: the daemon-spawn harness points a real spawned
    // binary at an in-process loopback mock upstream. Applied AFTER
    // validate_upstream_url so the SSRF guard is exercised on the real config
    // value; compiled out of release binaries entirely (not a runtime `if`).
    #[cfg(debug_assertions)]
    {
        if let Ok(u) = std::env::var("THROTTLE_TEST_UPSTREAM") {
            upstream_url = u;
        }
    }

    let classifier_account = raw
        .classifier
        .account
        .clone()
        .or(raw.server.classifier_account.clone())
        .or_else(|| {
            std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("CLASSIFIER_ACCOUNT"))
                .ok()
        })
        .map(|n| scoped_account_name(PoolKind::Claude, &n, schema_version));
    let classifier_fallback_account = raw
        .classifier
        .fallback_account
        .clone()
        .or(raw.server.classifier_fallback_account.clone())
        .or_else(|| {
            std::env::var(
                throttle_base::product::PRODUCTION_IDENTITY.env_var("CLASSIFIER_FALLBACK_ACCOUNT"),
            )
            .ok()
        })
        .map(|n| scoped_account_name(PoolKind::Claude, &n, schema_version));
    let classifier_system_prompt_path = raw
        .classifier
        .system_prompt_path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .or(raw.server.classifier_system_prompt_path.clone())
        .or_else(|| {
            std::env::var(
                throttle_base::product::PRODUCTION_IDENTITY
                    .env_var("CLASSIFIER_SYSTEM_PROMPT_PATH"),
            )
            .ok()
        });

    let health_check_enabled = raw.server.health_check_enabled.unwrap_or(true);
    let health_check_interval_secs = raw.server.health_check_interval_secs.unwrap_or(300);
    let health_check_timeout_secs = raw.server.health_check_timeout_secs.unwrap_or(10);
    let connect_timeout_secs = raw.server.connect_timeout_secs.unwrap_or(15);
    let stream_idle_timeout_secs = raw.server.stream_idle_timeout_secs;
    let request_timeout_secs = raw.server.request_timeout_secs.unwrap_or(600);
    if connect_timeout_secs == 0 {
        bail!("server.connect_timeout_secs must be greater than zero");
    }
    validate_request_timeout(request_timeout_secs)?;
    if let Some(seconds) = stream_idle_timeout_secs {
        validate_stream_idle_timeout(seconds, "server")?;
    }
    if health_check_enabled {
        checked_health_check_timing(health_check_interval_secs, health_check_timeout_secs)?;
    }
    let sticky_ttl_ms = raw
        .server
        .sticky_ttl_minutes
        .unwrap_or(10)
        .checked_mul(60_000)
        .context("server.sticky_ttl_minutes exceeds the millisecond duration range")?;
    let expiry_soon_secs = raw
        .server
        .expiry_soon_minutes
        .unwrap_or(30)
        .checked_mul(60)
        .context("server.expiry_soon_minutes exceeds the second duration range")?;
    // Lane bus M8 switch: bounded and exact at load (typed refusal), so the
    // serve path's per-request scan of the list is bounded.
    let lane_messaging_measure_traces = raw
        .server
        .lane_messaging_measure_traces
        .clone()
        .unwrap_or_default();
    crate::lane_bus::delivery::validate_measure_traces(&lane_messaging_measure_traces)?;
    // Lane bus role projection trust anchor (lanes2 D3): refused loudly when
    // half-configured or when the key does not parse.
    let lane_roles = lane_roles_config(raw.server.lane_roles.clone())?;
    // Lanes 2.0 INT-09 / INT-04: both tables are validated at load so the
    // serve path never meets an unbounded or contradictory value.
    let ingress = raw.server.ingress.clone().unwrap_or_default();
    ingress.validate().map_err(|error| anyhow::anyhow!(error))?;
    let lanes_binding = raw.server.lanes_binding.clone().unwrap_or_default();
    lanes_binding.validate_for_listener(raw.server.remote_key.is_some())?;

    // VIBE-3641 R4: the word is read at every schema version, so a word this
    // service does not know is refused rather than becoming the default. From
    // schema 2 the key decides nothing (each pool's own word does), and the
    // refusal says so (follow-on 2).
    let server_routing_strategy = if schema_version >= NATIVE_POOLS_SCHEMA_VERSION {
        unused_server_routing_word(raw.server.routing_strategy.as_deref(), schema_version)?;
        None
    } else {
        routing_strategy_word(
            "server.routing_strategy",
            raw.server.routing_strategy.as_deref(),
        )?
    };
    let server = ServerConfig {
        host: raw.server.host,
        port: if schema_version >= NATIVE_POOLS_SCHEMA_VERSION {
            pools.claude.port
        } else {
            raw.server.port
        },
        control_port: raw.server.control_port,
        log_level: raw.server.log_level,
        upstream_url,
        remote_key: raw.server.remote_key,
        shannon_gateway_host: raw.server.shannon_gateway_host,
        shannon_gateway_port: raw.server.shannon_gateway_port,
        relay_url,
        custom_domain: raw.server.custom_domain,
        sticky_ttl_ms,
        expiry_soon_secs,
        routing_strategy: if schema_version >= NATIVE_POOLS_SCHEMA_VERSION {
            pools.claude.routing_strategy
        } else {
            server_routing_strategy.unwrap_or_default()
        },
        request_timeout_secs,
        connect_timeout_secs,
        stream_idle_timeout_secs,
        rate_limit_rpm: raw.server.rate_limit_rpm.unwrap_or(0),
        trust_proxy_headers: raw.server.trust_proxy_headers.unwrap_or(false),
        health_check_enabled,
        health_check_interval_secs,
        health_check_timeout_secs,
        telemetry_url,
        telemetry_token,
        instance_name,
        burst_rpm_limit: raw.server.burst_rpm_limit.unwrap_or(10),
        fallback_model: if schema_version >= NATIVE_POOLS_SCHEMA_VERSION {
            pools
                .claude
                .fallback_models
                .first()
                .cloned()
                .or(raw.server.fallback_model)
        } else {
            raw.server.fallback_model
        },
        telemetry: raw.server.telemetry.unwrap_or(true)
            && !std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("NO_TELEMETRY"))
                .map(|v| v == "1")
                .unwrap_or(false),
        classifier_account,
        classifier_system_prompt_path: classifier_system_prompt_path.clone(),
        classifier_fallback_account,
        max_startup_wait_ms: raw.server.max_startup_wait_ms.unwrap_or(8_000),
        lane_fleet_admin: raw.server.lane_fleet_admin,
        lane_coordinators: raw.server.lane_coordinators.unwrap_or_default(),
        lane_roles,
        lane_message_custody: raw.server.lane_message_custody.unwrap_or(false),
        claude_gateway_attachment: raw.server.claude_gateway_attachment.unwrap_or(false),
        lane_messaging: raw.server.lane_messaging.unwrap_or(false),
        lane_messaging_measure_traces,
        ingress,
        lanes_binding,
    };
    // Lane bus role authority (plan L2b): a typo must refuse loudly, never
    // silently disable the coordinator → fleet-admin ingress rule.
    crate::lane_bus::registry::LaneRoles::parse(
        server.lane_fleet_admin.as_deref(),
        &server.lane_coordinators,
    )
    .map_err(|error| anyhow::anyhow!("[server] {error}"))?;

    match (
        server.shannon_gateway_host.as_deref(),
        server.shannon_gateway_port,
    ) {
        (None, None) => {}
        (Some(host), Some(port)) => {
            let address: std::net::IpAddr = host.parse().with_context(|| {
                "server.shannon_gateway_host must be an IP bind address such as 0.0.0.0"
            })?;
            if address.is_loopback() {
                bail!(
                    "server.shannon_gateway_host must be Docker-reachable, not loopback: {host}"
                );
            }
            if port == 0
                || port == server.port
                || port == server.control_port
                || port == pools.codex.port
            {
                bail!(
                    "server.shannon_gateway_port must be non-zero and distinct from Claude, Codex, and control ports"
                );
            }
        }
        _ => bail!(
            "server.shannon_gateway_host and server.shannon_gateway_port must be configured together"
        ),
    }

    let mut api_overflow = resolve_overflow(
        raw.api_overflow.clone(),
        "ANTHROPIC_API_KEY",
        schema_version,
        PoolKind::Claude,
    )?;
    if schema_version < NATIVE_POOLS_SCHEMA_VERSION {
        api_overflow.account = api_overflow.account.or_else(|| {
            std::env::var(
                throttle_base::product::PRODUCTION_IDENTITY.env_var("API_OVERFLOW_ACCOUNT"),
            )
            .ok()
        });
        if let Some(env_budget) = legacy_overflow_budget_from_env(|name| std::env::var(name))? {
            // An explicit env override is operator authorization for the budget.
            api_overflow.daily_budget_usd = env_budget;
            api_overflow.budget_explicit = true;
        }
        pools.claude.overflow = api_overflow.clone();
    } else if let Some(alias) = api_overflow.credit_envelope.take() {
        if let Some(pool_grant) = &pools.claude.overflow.credit_envelope {
            if pool_grant.grant_id != alias.grant_id
                || pool_grant.grant_micros != alias.grant_micros
                || pool_grant.expires_at_epoch_secs != alias.expires_at_epoch_secs
                || pool_grant.source != alias.source
            {
                bail!("conflicting Claude credit grants in api_overflow and pools.claude.overflow");
            }
        } else {
            pools.claude.overflow.credit_envelope = Some(alias);
        }
    }

    // A reserved-only daemon is a valid v5 serving shape: the composition root
    // binds the corresponding provider listener even when there is no legacy
    // account to route. Keep the historical fail-closed refusal for a config
    // that has neither an account, an overflow lane, nor an effectively enabled
    // reserved pool. Checking both switches matters: a disabled master or two
    // disabled children must not make an otherwise inert daemon appear viable.
    let has_reserved_listener = pools.reserved_capacity.enabled
        && (pools.reserved_capacity.anthropic.enabled || pools.reserved_capacity.openai.enabled);
    if account_specs.is_empty()
        && !pools.claude.overflow.enabled
        && !pools.codex.overflow.enabled
        && !has_reserved_listener
    {
        bail!("Config has no accounts. Run `throttle setup` to add one.");
    }

    // N9/A2: refuse the paid overflow lane on the silent $500/day default. Enabling
    // the lane must be paired with an explicit daily_budget_usd (startup + doctor).
    // Live per-pool money decisions are validated at the same point as startup
    // and doctor.
    for (pool_name, overflow) in [
        ("claude", &pools.claude.overflow),
        ("codex", &pools.codex.overflow),
    ] {
        if let Some(msg) = overflow_budget_authorization_error(pool_name, overflow) {
            bail!("{msg}");
        }
        positive_durable_usd_micros(
            &format!("pools.{pool_name}.overflow.daily_budget_usd"),
            overflow.daily_budget_usd,
        )?;
        if let Some(msg) = overflow_decision_register_validation_error(pool_name, overflow) {
            bail!("{msg}");
        }
    }

    let store = CredentialsStore::load();

    let primary_provider = primary_provider_derived;

    let mut accounts = Vec::new();
    // R-017 (DEF-159): aggregate the optional per-account BestEffort keys into
    // the resolved capacity view as they are encountered, so the startup
    // projection consumes pool-scoped names. Absent keys contribute nothing.
    let mut best_effort = BestEffortCapacityConfig::default();
    // Pool membership snapshot for the priority-accounts reserve checks below:
    // (pool kind, raw config name, resolved scoped name, provider).
    let mut pool_members: Vec<(PoolKind, String, String, Provider)> = Vec::new();
    for (kind, a) in &account_specs {
        let provider = resolved_account_provider(*kind, a, schema_version)?;
        let resolved_name = scoped_account_name(*kind, &a.name, schema_version);
        if let Some(slots) = a.best_effort_headroom {
            best_effort.headroom.push((resolved_name.clone(), slots));
        }
        if let Some(caps) = &a.best_effort_source_caps {
            for (source, cap) in caps {
                best_effort
                    .source_caps
                    .push((resolved_name.clone(), source.clone(), *cap));
            }
        }
        let fable_subscription_share = a
            .fable_subscription_share
            .unwrap_or(DEFAULT_FABLE_SUBSCRIPTION_SHARE);
        validate_fable_subscription_share(&a.name, fable_subscription_share)?;
        let fable_credit_budget_usd = a.fable_credit_budget_usd;
        // Validate here, before credential resolution can perform broker I/O.
        // The composition seam calls the same converter again to obtain the
        // typed value; only literal absence is allowed to mean unlimited.
        fable_credit_budget_micros(&a.name, fable_credit_budget_usd)?;

        // Resolve credential.
        //
        // OAuth providers (Anthropic, OpenAI): credentials.json first, then
        // auto-import from the provider's local CLI tool.
        //
        // API-key providers: credentials.json first, then inline api_key field,
        // then api_key_env field, then the provider's well-known env var.
        let source = CredentialSourceKind::parse(a.credential_source.as_deref())?;
        // Teams (strategy doc §3.2 T1): a team account is broker-leased by
        // definition — team credentials live in the team's Doppler project and
        // are only ever leased short-lived by the broker. Every local
        // credential source on a team-carrying account is rejected here,
        // fail-closed, so a hand-edited config cannot turn a local key into a
        // "team" account (and thereby launder attribution).
        if a.team_id.is_some() && provider.auth_kind() != crate::provider::AuthKind::OAuth {
            bail!(
                "Account '{}' sets team_id with provider '{}'; team accounts are OAuth-only \
                 until T3 because API-key and auth-less credentials cannot satisfy the lease \
                 revocation contract",
                a.name,
                provider
            );
        }
        if a.team_id.is_some() && source != CredentialSourceKind::WebsiteBroker {
            bail!(
                "Account '{}' sets team_id but declares credential_source '{}'; \
                 team accounts must use credential_source = \"website-broker\" \
                 (team credentials are broker-leased, never stored locally)",
                a.name,
                source.as_str()
            );
        }
        if schema_version >= ATTACHMENT_REFERENCES_SCHEMA_VERSION
            && a.credential_id.as_deref().unwrap_or("").is_empty()
            && source != CredentialSourceKind::None
        {
            bail!(
                "Account '{}' must declare credential_id in schema v{ATTACHMENT_REFERENCES_SCHEMA_VERSION}",
                a.name
            );
        }
        // Preserve attachment SOURCE identity without credential values or an
        // extra filesystem read. A local-store/env/broker reference replacement
        // must invalidate inventory even when its account display name survives.
        pools.model_catalog.remember_source(
            &resolved_name,
            &serde_json::json!({
                "source": source.as_str(),
                "credential_id": a.credential_id.as_deref().unwrap_or(&resolved_name),
                "env_name": a.api_key_env,
                "env_file": if source == CredentialSourceKind::EnvFile { raw.secrets.env_file.as_ref() } else { None },
            }),
        )?;
        let allow_cli_import = source == CredentialSourceKind::ProviderCli;
        let legacy_or_local = || {
            store.get(*kind, &a.name)
            .or_else(|| {
                // Inline api_key from TOML (less secure, but convenient for testing).
                a.api_key.as_deref().map(|k| {
                    tracing::warn!(account = %a.name, "Inline api_key in config.toml is insecure — use api_key_env instead");
                    Credential::Apikey { key: k.to_owned() }
                })
            })
            .or_else(|| {
                // api_key_env: name of env var holding the key.
                a.api_key_env.as_deref()
                    .and_then(|var| selected_secret(&env_values, var))
                    .map(|k| Credential::Apikey { key: k })
            })
            .or_else(|| {
                // Auto-import from provider's CLI tool (OAuth providers) or
                // well-known env var (API-key providers).
                if allow_cli_import { provider.read_local_credentials() } else { None }
            })
        };
        let mut broker_attribution: Option<BrokerLeaseAttribution> = None;
        let cred: Option<Credential> = match source {
            CredentialSourceKind::WebsiteBroker => {
                let credential_id = a
                    .credential_id
                    .as_deref()
                    .context("website-broker account missing credential_id")?;
                match resolve_broker {
                    // Production loaders inject the Website3 broker; resolve now.
                    Some(resolve) => {
                        let resolved = resolve(
                            &website_base_url,
                            website_cache_max_secs,
                            credential_id,
                            a.team_id.as_deref(),
                        )
                        .with_context(|| {
                            format!(
                                "Failed to lease Website3 credential for account '{}'",
                                a.name
                            )
                        })?;
                        broker_attribution = resolved.attribution;
                        Some(resolved.credential)
                    }
                    // No broker injected (config-only load path): defer — the
                    // credential is resolved when the daemon loads through the
                    // website module's load_config_resolved entry point.
                    None => None,
                }
            }
            CredentialSourceKind::EnvFile => a
                .api_key_env
                .as_deref()
                .and_then(|var| selected_secret(&env_values, var))
                .map(|key| Credential::Apikey { key }),
            CredentialSourceKind::None => {
                pools
                    .accounts_without_credential_source
                    .insert(resolved_name.clone());
                None
            }
            CredentialSourceKind::Recorded => Some(Credential::Apikey {
                key: crate::credential::RECORDED_MARKER.to_owned(),
            }),
            CredentialSourceKind::LocalStore | CredentialSourceKind::ProviderCli => {
                legacy_or_local()
            }
        };

        // Upstream URL: per-account override from TOML takes priority, then
        // non-primary-provider accounts get the provider's default URL so
        // the forwarder knows where to send requests.
        let is_local = matches!(provider, Provider::Local);
        if let Some(ref url) = a.upstream_url {
            // #6 SSRF: allow loopback only for Local provider (e.g. Ollama at localhost).
            validate_upstream_url(url, is_local)
                .with_context(|| format!("account '{}' upstream_url failed validation", a.name))?;
        }
        #[allow(unused_mut)]
        let mut acct_upstream = a.upstream_url.clone().or_else(|| {
            if schema_version >= NATIVE_POOLS_SCHEMA_VERSION || provider != primary_provider {
                Some(provider.default_upstream_url().to_owned())
            } else {
                None
            }
        });

        // Debug-only test seam (see server-site block above and
        // `test_upstream_override`). Placed after the per-account
        // validate_upstream_url (which runs on a.upstream_url, not
        // acct_upstream) so the override cannot bypass validation of a
        // user-supplied value; compiled out of release binaries entirely.
        #[cfg(debug_assertions)]
        {
            if let Some(u) = test_upstream_override(&provider) {
                acct_upstream = Some(u);
            }
        }

        pool_members.push((
            *kind,
            a.name.clone(),
            resolved_name.clone(),
            provider.clone(),
        ));
        // Broker-leased accounts carry their re-lease addressing into runtime
        // so the proxy's lease lifecycle (renewal loop + 401 re-lease) can
        // renew without reloading config. The credential arm above already
        // hard-fails a broker account missing credential_id; mirror the check
        // rather than unwrap, so a future reorder cannot turn that load-time
        // error into a panic.
        let active_team_id = broker_attribution
            .as_ref()
            .map(|attribution| attribution.team_id.clone())
            .or_else(|| a.team_id.clone());
        let broker_lease = match source {
            CredentialSourceKind::WebsiteBroker => Some(BrokerLease {
                base_url: website_base_url.clone(),
                cache_max_secs: website_cache_max_secs,
                credential_id: a
                    .credential_id
                    .clone()
                    .context("website-broker account missing credential_id")?,
                team_id: active_team_id.clone(),
                actor: broker_attribution
                    .as_ref()
                    .map(|attribution| attribution.actor.clone()),
            }),
            _ => None,
        };
        pools.plan_type_sources.insert(
            resolved_name.clone(),
            if a.plan_type.declared {
                PlanTypeSource::Declared
            } else {
                PlanTypeSource::Default
            },
        );
        accounts.push(AccountConfig {
            name: resolved_name,
            plan_type: a.plan_type.value.clone(),
            provider,
            credential: cred,
            broker_lease,
            upstream_url: acct_upstream,
            model: a.model.clone(),
            fable_subscription_share,
            billing_target: a.billing_target.unwrap_or_default(),
            fable_credit_budget_usd,
            on_credit_cap: a.on_credit_cap.unwrap_or_default(),
            team_id: active_team_id,
        });
    }

    // `priority_accounts` is retained only so old configuration files keep
    // loading. Whole-pool routing ignores it for both providers: every eligible
    // subscription account participates in the same capacity market. Normalize
    // recognized names to their resolved form (the status document no longer
    // carries them), then emit one explicit warning instead of silently
    // preserving the former reserve behavior.
    for (kind, reserve) in [
        (PoolKind::Claude, &mut pools.claude.priority_accounts),
        (PoolKind::Codex, &mut pools.codex.priority_accounts),
        (PoolKind::Kimi, &mut pools.kimi.priority_accounts),
        (PoolKind::DeepSeek, &mut pools.deepseek.priority_accounts),
        (PoolKind::MuseCode, &mut pools.muse_code.priority_accounts),
        (PoolKind::Zai, &mut pools.zai.priority_accounts),
    ] {
        for entry in reserve.iter_mut() {
            if let Some((_, _, resolved, _)) = pool_members
                .iter()
                .find(|(k, raw, resolved, _)| *k == kind && (entry == raw || entry == resolved))
            {
                entry.clone_from(resolved);
            }
        }
    }
    for (pool, reserve) in [
        ("claude", &pools.claude.priority_accounts),
        ("codex", &pools.codex.priority_accounts),
        ("kimi", &pools.kimi.priority_accounts),
        ("deepseek", &pools.deepseek.priority_accounts),
        ("muse-code", &pools.muse_code.priority_accounts),
        ("zai", &pools.zai.priority_accounts),
    ] {
        if reserve.is_empty() {
            continue;
        }
        tracing::warn!(
            pool,
            configured_entries = reserve.len(),
            "priority_accounts is retired and ignored; all eligible subscription accounts share one pool"
        );
    }

    // Native overflow accounts are synthesized from environment references.
    // This keeps API keys out of both config.toml and credentials.json.
    let mut synthesized_model_sources = Vec::new();
    for (kind, pool, provider) in [
        (PoolKind::Claude, &mut pools.claude, Provider::AnthropicApi),
        (PoolKind::Codex, &mut pools.codex, Provider::OpenAIApi),
    ] {
        if !pool.overflow.enabled {
            continue;
        }
        let configured = pool
            .overflow
            .account
            .clone()
            .unwrap_or_else(|| "api-overflow".to_owned());
        let resolved_name = scoped_account_name(kind, &configured, schema_version);
        pool.overflow.account = Some(resolved_name.clone());
        if accounts.iter().any(|a| a.name == resolved_name) {
            continue;
        }
        let key = pool
            .overflow
            .key_env
            .as_deref()
            .and_then(|key_env| selected_secret(&env_values, key_env));
        // SAME debug-only seam as the DECLARED-account arm above (one shared
        // `test_upstream_override`, never a second copy of the env reads).
        // Without this, an overflow-enabled fixture that omits an explicit
        // account synthesizes one pinned to `provider.default_upstream_url()`
        // — i.e. the REAL provider — and the whole test battery silently
        // egresses there. Compiled out of release binaries entirely, exactly
        // like the declared-account seam: no new release-mode surface.
        #[allow(unused_mut)]
        let mut synthesized_upstream = provider.default_upstream_url().to_owned();
        #[cfg(debug_assertions)]
        {
            if let Some(u) = test_upstream_override(&provider) {
                synthesized_upstream = u;
            }
        }
        synthesized_model_sources.push((
            resolved_name.clone(),
            serde_json::json!({
                "source": "synthesized-overflow",
                "env_name": pool.overflow.key_env,
                "env_file": raw.secrets.env_file,
            }),
        ));
        accounts.push(AccountConfig {
            name: resolved_name,
            plan_type: "api-overflow".into(),
            provider: provider.clone(),
            credential: key.map(|key| Credential::Apikey { key }),
            broker_lease: None,
            upstream_url: Some(synthesized_upstream),
            model: None,
            fable_subscription_share: DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: FableBillingTarget::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: OnCreditCap::default(),
            // Synthesized overflow accounts are daemon-local metered keys —
            // excluded from team pools until T3 (strategy doc §3.2).
            team_id: None,
        });
    }

    for (name, reference) in synthesized_model_sources {
        pools.model_catalog.remember_source(&name, &reference)?;
    }

    api_overflow = pools.claude.overflow.clone();

    if raw.classifier.fail_closed.is_some() {
        tracing::warn!(
            "classifier.fail_closed is deprecated and ignored; classifiers are advisory-only and always return an allow-compatible response"
        );
    }
    if raw.classifier.on_abstain.is_some() {
        tracing::warn!(
            "classifier.on_abstain is deprecated and ignored; failures return allow with no advice and are never delegated"
        );
    }
    if raw.classifier.fallback_account.is_some() || raw.server.classifier_fallback_account.is_some()
    {
        tracing::warn!(
            "classifier.fallback_account is deprecated and ignored; advisory calls never fall into another account pool"
        );
    }
    let classifier_timeout_ms = raw.classifier.timeout_ms.unwrap_or(3_000);
    if !(100..=10_000).contains(&classifier_timeout_ms) {
        bail!("classifier.timeout_ms must be between 100 and 10000");
    }
    let classifier_daily_budget_usd = raw.classifier.daily_budget_usd.unwrap_or(100.0);
    let classifier_max_concurrency = raw.classifier.max_concurrency.unwrap_or(2);
    let classifier_max_rpm = raw.classifier.max_rpm.unwrap_or(30);
    let classifier_cache_ttl_secs = raw.classifier.cache_ttl_secs.unwrap_or(600);
    let classifier_max_payload_bytes = raw.classifier.max_payload_bytes.unwrap_or(8 * 1024);
    positive_durable_usd_micros("classifier.daily_budget_usd", classifier_daily_budget_usd)?;
    if !(1..=8).contains(&classifier_max_concurrency)
        || !(1..=120).contains(&classifier_max_rpm)
        || !(1..=3_600).contains(&classifier_cache_ttl_secs)
        || !(1_024..=32 * 1024).contains(&classifier_max_payload_bytes)
    {
        bail!("classifier budget, concurrency, rate, cache, or payload limit is invalid");
    }
    let classifier_system_prompt = classifier_system_prompt_path
        .as_deref()
        .and_then(|path| match std::fs::read_to_string(path) {
            Ok(prompt) if !prompt.trim().is_empty() => Some(prompt),
            Ok(_) => {
                tracing::warn!(path, "classifier system prompt is empty; using the built-in advisory-only prompt");
                None
            }
            Err(error) => {
                tracing::warn!(path, %error, "cannot read classifier system prompt; using the built-in advisory-only prompt");
                None
            }
        });
    // `mut` for the debug-only classifier upstream seam below (unused in
    // release, where the seam is compiled out).
    #[allow(unused_mut)]
    let mut classifier = ClassifierConfig {
        enabled: raw.classifier.enabled.unwrap_or(true),
        upstream_url: raw.classifier.upstream_url.clone(),
        model: raw.classifier.model.clone(),
        decision_mode: raw.classifier.decision_mode.unwrap_or_default(),
        on_abstain: raw.classifier.on_abstain.unwrap_or_default(),
        timeout_ms: classifier_timeout_ms,
        daily_budget_usd: classifier_daily_budget_usd,
        max_concurrency: classifier_max_concurrency,
        max_rpm: classifier_max_rpm,
        cache_ttl_secs: classifier_cache_ttl_secs,
        max_payload_bytes: classifier_max_payload_bytes,
        system_prompt: classifier_system_prompt,
    };
    if classifier.upstream_url.is_some() != classifier.model.is_some() {
        bail!("classifier.upstream_url and classifier.model must be configured together");
    }
    if classifier.system_prompt.is_some() && classifier.upstream_url.is_none() {
        tracing::warn!(
            "classifier.system_prompt_path has no advisory endpoint; classifier calls will allow with no advice"
        );
    }
    if let Some(url) = classifier.upstream_url.as_deref() {
        validate_upstream_url(url, true)
            .with_context(|| "classifier.upstream_url failed validation")?;
    }
    // SAME debug-only seam as the account arms. The advisory classifier is a
    // REAL egress lane — `custom_classifier_content` (src/proxy.rs) POSTs
    // `/v1/messages` at `classifier.upstream_url` — and
    // `normalize_positive_only_classifier` FORCES that URL to
    // `https://api.anthropic.com` for any value that is not remote-https, so a
    // test config cannot pin it to loopback by writing it down. Only ever
    // REDIRECTS an already-configured target (never creates one from `None`,
    // which would break the upstream/model paired-config invariant above).
    // Applied after validate_upstream_url, and compiled out of release
    // binaries entirely.
    #[cfg(debug_assertions)]
    if classifier.upstream_url.is_some() {
        if let Some(u) = test_upstream_override(&Provider::AnthropicApi) {
            classifier.upstream_url = Some(u);
        }
    }
    let bridge = BridgeConfig {
        enabled: raw.bridge.enabled.unwrap_or(true),
        concurrency_per_provider: raw.bridge.concurrency_per_provider.unwrap_or(2).max(1),
        queue_capacity: raw.bridge.queue_capacity.unwrap_or(32).max(1),
        timeout_secs: raw.bridge.timeout_secs.unwrap_or(1_800).max(1),
        max_depth: raw.bridge.max_depth.unwrap_or(1),
        retention_hours: raw.bridge.retention_hours.unwrap_or(24).max(1),
        network_ceiling: raw
            .bridge
            .network_ceiling
            .as_deref()
            .and_then(NetworkPolicy::parse)
            .unwrap_or(NetworkPolicy::Allowlisted),
        codex_fallback_models: raw.bridge.codex_fallback_models.clone(),
        claude_fallback_models: raw.bridge.claude_fallback_models.clone(),
        required_checks: raw.bridge.required_checks.clone(),
        codex_remote_compaction_v2: raw.bridge.codex_remote_compaction_v2.unwrap_or(false),
    };
    let capacity_defaults = CapacityConfig::default();
    let capacity = CapacityConfig {
        default_cap_5h: raw
            .capacity
            .default_cap_5h
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(capacity_defaults.default_cap_5h),
        default_cap_7d: raw
            .capacity
            .default_cap_7d
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(capacity_defaults.default_cap_7d),
        best_effort,
    };
    let budget_defaults = BudgetsConfig::default();
    let budgets = BudgetsConfig {
        client_errors_per_hour: raw
            .budgets
            .client_errors_per_hour
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(budget_defaults.client_errors_per_hour),
        upstream_429_rate: raw
            .budgets
            .upstream_429_rate
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(budget_defaults.upstream_429_rate),
        queue_timeouts_per_hour: raw
            .budgets
            .queue_timeouts_per_hour
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(budget_defaults.queue_timeouts_per_hour),
    };
    let context = ContextConfig {
        enabled: raw.context.enabled.unwrap_or(false),
        claude_bin: raw.context.claude_bin.clone(),
        codex_bin: raw.context.codex_bin.clone(),
        kimi_bin: raw.context.kimi_bin.clone(),
        opencode_bin: raw.context.opencode_bin.clone(),
        deepseek_bin: raw.context.deepseek_bin.clone(),
    };

    // Debug-only: hand the daemon-spawn harness the child's OWN resolved egress
    // set (see `emit_test_egress_audit`). Last thing before the Config is
    // returned, so it reflects post-synthesis truth — synthesized overflow
    // accounts included. Compiled out of release binaries entirely.
    #[cfg(debug_assertions)]
    emit_test_egress_audit(
        &accounts,
        &server.upstream_url,
        classifier.upstream_url.as_deref(),
    );

    let config = Config {
        schema_version,
        server,
        accounts,
        config_file: p,
        model_mapping: raw.model_mapping,
        api_overflow,
        pools,
        secrets: SecretsConfig {
            env_file: raw.secrets.env_file,
        },
        classifier,
        bridge,
        capacity,
        budgets,
        context,
        tier_targets,
    };
    crate::model_catalog::validate_for_config(&config)?;
    Ok(config)
}

fn upgrade_account_reference(account: &mut toml::Value, pool: PoolKind) {
    let Some(table) = account.as_table_mut() else {
        return;
    };
    let Some(name) = table
        .get("name")
        .and_then(toml::Value::as_str)
        .map(ToOwned::to_owned)
    else {
        return;
    };
    let provider = table
        .get("provider")
        .and_then(toml::Value::as_str)
        .unwrap_or(match pool {
            PoolKind::Codex => "openai",
            _ => "anthropic",
        });
    let old_source = table.get("credential_source").and_then(toml::Value::as_str);
    let source = if table.contains_key("api_key_env") {
        "env-file"
    } else if matches!(provider, "local") {
        "none"
    } else {
        match old_source {
            Some("codex_auth_file" | "claude_credentials_file" | "local_cli" | "provider-cli") => {
                "provider-cli"
            }
            Some("env-file") => "env-file",
            Some("website-broker") => "website-broker",
            Some("none") => "none",
            _ => "local-store",
        }
    };
    let id = match source {
        "env-file" => table
            .get("api_key_env")
            .and_then(toml::Value::as_str)
            .map(|key| format!("env:{key}")),
        "none" => Some(format!("none:{name}")),
        _ => Some(if pool == PoolKind::Legacy {
            name.clone()
        } else {
            format!("{}/{name}", pool.as_str())
        }),
    };
    table.insert(
        "credential_source".into(),
        toml::Value::String(source.into()),
    );
    if !table.contains_key("credential_id") {
        if let Some(id) = id {
            table.insert("credential_id".into(), toml::Value::String(id));
        }
    }
}

fn upgrade_v3_references(root: &mut toml::Table) {
    if let Some(accounts) = root.get_mut("accounts").and_then(toml::Value::as_array_mut) {
        for account in accounts {
            upgrade_account_reference(account, PoolKind::Legacy);
        }
    }
    if let Some(pools) = root.get_mut("pools").and_then(toml::Value::as_table_mut) {
        for (name, kind) in [
            ("claude", PoolKind::Claude),
            ("codex", PoolKind::Codex),
            ("kimi", PoolKind::Kimi),
            ("deepseek", PoolKind::DeepSeek),
            ("muse-code", PoolKind::MuseCode),
            ("zai", PoolKind::Zai),
        ] {
            if let Some(accounts) = pools
                .get_mut(name)
                .and_then(toml::Value::as_table_mut)
                .and_then(|pool| pool.get_mut("accounts"))
                .and_then(toml::Value::as_array_mut)
            {
                for account in accounts {
                    upgrade_account_reference(account, kind);
                }
            }
        }
    }
}

#[derive(Debug)]
struct InlineCredential {
    pool: PoolKind,
    name: String,
    key: String,
}

fn extract_inline_credentials(root: &mut toml::Table) -> Vec<InlineCredential> {
    fn extract_accounts(
        accounts: Option<&mut Vec<toml::Value>>,
        pool: PoolKind,
        extracted: &mut Vec<InlineCredential>,
    ) {
        let Some(accounts) = accounts else {
            return;
        };
        for account in accounts {
            let Some(table) = account.as_table_mut() else {
                continue;
            };
            let key = table
                .remove("api_key")
                .and_then(|value| value.as_str().map(ToOwned::to_owned));
            let name = table
                .get("name")
                .and_then(toml::Value::as_str)
                .map(ToOwned::to_owned);
            if let (Some(key), Some(name)) = (key, name) {
                if !key.is_empty() {
                    extracted.push(InlineCredential { pool, name, key });
                }
            }
        }
    }

    let mut extracted = Vec::new();
    extract_accounts(
        root.get_mut("accounts").and_then(toml::Value::as_array_mut),
        PoolKind::Legacy,
        &mut extracted,
    );
    if let Some(pools) = root.get_mut("pools").and_then(toml::Value::as_table_mut) {
        for (name, pool) in [
            ("claude", PoolKind::Claude),
            ("codex", PoolKind::Codex),
            ("kimi", PoolKind::Kimi),
            ("deepseek", PoolKind::DeepSeek),
            ("muse-code", PoolKind::MuseCode),
            ("zai", PoolKind::Zai),
        ] {
            extract_accounts(
                pools
                    .get_mut(name)
                    .and_then(toml::Value::as_table_mut)
                    .and_then(|pool| pool.get_mut("accounts"))
                    .and_then(toml::Value::as_array_mut),
                pool,
                &mut extracted,
            );
        }
    }
    extracted
}

fn persist_inline_credentials(credentials: Vec<InlineCredential>) -> Result<()> {
    if credentials.is_empty() {
        return Ok(());
    }
    CredentialsStore::mutate(move |store| {
        for credential in credentials {
            // The runtime already prefers the separate store over an inline
            // key; never replace a newer stored credential with a stale config
            // value. The lock-owned reload makes that comparison current.
            if store.get(credential.pool, &credential.name).is_none() {
                store.insert(
                    credential.pool,
                    credential.name,
                    Credential::Apikey {
                        key: credential.key,
                    },
                );
            }
        }
        Ok(())
    })
}

pub fn config_contains_inline_credentials(path: &Path) -> Result<bool> {
    let text = read_private_config_text_bounded(path, "inline-credential configuration")?
        .with_context(|| format!("configuration {} does not exist", path.display()))?;
    let mut root: toml::Table = toml::from_str(&text)?;
    Ok(!extract_inline_credentials(&mut root).is_empty())
}

fn normalize_positive_only_classifier(root: &mut toml::Table) -> Result<()> {
    fn bounded_integer(table: &mut toml::Table, key: &str, default: i64, max: i64) {
        let value = table
            .get(key)
            .and_then(toml::Value::as_integer)
            .filter(|value| *value > 0)
            .map(|value| value.min(max))
            .unwrap_or(default);
        table.insert(key.into(), toml::Value::Integer(value));
    }

    let classifier = root
        .entry("classifier")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .context("classifier must be a TOML table")?;
    classifier.remove("fail_closed");
    classifier
        .entry("enabled")
        .or_insert_with(|| toml::Value::Boolean(true));
    classifier.insert(
        "decision_mode".into(),
        toml::Value::String("positive-only".into()),
    );
    classifier.remove("on_abstain");
    let model_is_sonnet_5 = classifier
        .get("model")
        .and_then(toml::Value::as_str)
        .is_some_and(|model| model.contains("sonnet-5"));
    if !model_is_sonnet_5 {
        classifier.insert(
            "model".into(),
            toml::Value::String("claude-sonnet-5".into()),
        );
    }
    let upstream_is_remote_https = classifier
        .get("upstream_url")
        .and_then(toml::Value::as_str)
        .and_then(|upstream| url::Url::parse(upstream).ok())
        .is_some_and(|upstream| {
            upstream.scheme() == "https"
                && upstream.host_str().is_some_and(|host| {
                    !matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
                        && !host.starts_with("169.254.")
                })
        });
    if !upstream_is_remote_https {
        classifier.insert(
            "upstream_url".into(),
            toml::Value::String("https://api.anthropic.com".into()),
        );
    }
    classifier
        .entry("account")
        .or_insert_with(|| toml::Value::String("api-overflow".into()));
    bounded_integer(classifier, "timeout_ms", 3_000, 3_000);
    let budget = classifier
        .get("daily_budget_usd")
        .and_then(|value| {
            value
                .as_float()
                .or_else(|| value.as_integer().map(|v| v as f64))
        })
        .filter(|value| *value > 0.0)
        .map(|value| value.min(100.0))
        .unwrap_or(100.0);
    classifier.insert("daily_budget_usd".into(), toml::Value::Float(budget));
    bounded_integer(classifier, "max_concurrency", 2, 2);
    bounded_integer(classifier, "max_rpm", 30, 30);
    classifier
        .entry("cache_ttl_secs")
        .or_insert_with(|| toml::Value::Integer(600));
    bounded_integer(classifier, "max_payload_bytes", 8 * 1024, 8 * 1024);
    Ok(())
}

fn upgrade_v4_traffic_control(root: &mut toml::Table) -> Result<()> {
    // Traffic-control limits are SAFETY CEILINGS in the adaptive design, not
    // operating points: real pacing is learned per account (AIMD + slow start)
    // and pool admission parks requests in a fair queue instead of bouncing
    // them. Migration only fills in missing keys and clamps into broad sanity
    // ranges — it never tightens a user's explicit configuration.
    fn bounded(table: &toml::Table, key: &str, default: i64, min: i64, max: i64) -> i64 {
        table
            .get(key)
            .and_then(toml::Value::as_integer)
            .map(|value| value.clamp(min, max))
            .unwrap_or(default)
    }

    let legacy_rpm = root
        .get_mut("server")
        .and_then(toml::Value::as_table_mut)
        // READ, never remove: the router still consumes `server.burst_rpm_limit`
        // directly (`load_config` defaults it to 10 when absent), so removing
        // the key here silently re-enabled 10-rpm burst pacing for operators
        // who had set 0 (disabled) or a custom value — a behavior change on a
        // routine `throttle setup` run. The value additionally seeds the
        // per-pool `max_rpm_per_account` default below.
        .and_then(|server| server.get("burst_rpm_limit"))
        .and_then(|value| value.as_integer());
    let max_rpm_default = legacy_rpm.filter(|value| *value > 0).unwrap_or(60);
    let pools = root
        .entry("pools")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .context("pools must be a TOML table")?;
    // Kimi is an additive schema-v4 pool, not a new schema migration. Existing
    // current configs that never declared it must remain byte-identical: the
    // compiled `PoolConfig::kimi_default` supplies its absent-pool defaults.
    // Once an operator declares `[pools.kimi]`, normalize its partial traffic
    // table under the same contract as the other native pools.
    let kimi_declared = pools.contains_key("kimi");
    // DeepSeek follows the same additive contract: an undeclared pool leaves
    // the config byte-identical (`PoolConfig::deepseek_default` supplies the
    // compiled defaults); a declared partial pool is normalized with the
    // generic 16-slot account ceiling (D2: nothing about the paid lane is a
    // measured subscription entitlement).
    let deepseek_declared = pools.contains_key("deepseek");
    // Muse Code and Z.ai are additive subscription pools under the same
    // contract: undeclared leaves the config byte-identical, declared partial
    // pools normalize with the generic 16-slot account ceiling (neither vendor
    // publishes a measured parallel-session entitlement).
    let muse_code_declared = pools.contains_key("muse-code");
    let zai_declared = pools.contains_key("zai");
    for name in ["claude", "codex"]
        .into_iter()
        .chain(kimi_declared.then_some("kimi"))
        .chain(deepseek_declared.then_some("deepseek"))
        .chain(muse_code_declared.then_some("muse-code"))
        .chain(zai_declared.then_some("zai"))
    {
        let pool = pools
            .entry(name)
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .with_context(|| format!("pools.{name} must be a TOML table"))?;
        let traffic = pool
            .entry("traffic_control")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .with_context(|| format!("pools.{name}.traffic_control must be a TOML table"))?;
        let queue_wait = bounded(traffic, "queue_wait_ms", 90_000, 1_000, 600_000);
        let in_flight = bounded(traffic, "max_in_flight", 64, 1, 256);
        let max_account_default = if name == "kimi" { 32 } else { 16 };
        let max_account = bounded(
            traffic,
            "max_account_concurrency",
            max_account_default,
            1,
            64,
        );
        let max_rpm = bounded(traffic, "max_rpm_per_account", max_rpm_default, 1, 600);
        for (key, value) in [
            (
                "queue_capacity",
                bounded(traffic, "queue_capacity", 256, 1, 1024),
            ),
            ("queue_wait_ms", queue_wait),
            (
                "subscription_wait_ms",
                bounded(traffic, "subscription_wait_ms", 250, 0, queue_wait),
            ),
            (
                "max_upstream_attempts",
                bounded(traffic, "max_upstream_attempts", 8, 1, 64),
            ),
            ("max_in_flight", in_flight),
            (
                "max_in_flight_per_trace",
                bounded(
                    traffic,
                    "max_in_flight_per_trace",
                    16.min(in_flight),
                    1,
                    in_flight,
                ),
            ),
            (
                "initial_account_concurrency",
                bounded(
                    traffic,
                    "initial_account_concurrency",
                    2.min(max_account),
                    1,
                    max_account,
                ),
            ),
            ("max_account_concurrency", max_account),
            (
                "initial_rpm_per_account",
                bounded(
                    traffic,
                    "initial_rpm_per_account",
                    10.min(max_rpm),
                    1,
                    max_rpm,
                ),
            ),
            ("max_rpm_per_account", max_rpm),
        ] {
            traffic.insert(key.into(), toml::Value::Integer(value));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct ConfigMigration {
    migrated: String,
    backup_suffix: Option<&'static str>,
    inline_credentials: Vec<InlineCredential>,
    claude_names: std::collections::HashSet<String>,
    codex_names: std::collections::HashSet<String>,
    migrate_legacy_scope: bool,
}

/// Durable, non-secret link from a migrated canonical config to the exact
/// predecessor snapshot retained beside it. This is migration lineage, not a
/// version discriminator for the backup's still-open implicit file format
/// (DEF-382 remains open).
const CONFIG_MIGRATION_SOURCE_SHA256_KEY: &str = "throttle_migration_source_sha256";

fn config_migration_source_sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;

    hex::encode(sha2::Sha256::digest(bytes))
}

fn bind_config_migration_lineage(root: &mut toml::Table, original: &str) {
    root.insert(
        CONFIG_MIGRATION_SOURCE_SHA256_KEY.into(),
        toml::Value::String(config_migration_source_sha256(original.as_bytes())),
    );
}

fn configured_migration_source_sha256(text: &str) -> Result<Option<String>> {
    let root: toml::Table = toml::from_str(text).context("parse canonical migration lineage")?;
    let Some(value) = root.get(CONFIG_MIGRATION_SOURCE_SHA256_KEY) else {
        return Ok(None);
    };
    let digest = value
        .as_str()
        .context("throttle_migration_source_sha256 must be a string")?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("throttle_migration_source_sha256 must be 64 lowercase hexadecimal characters");
    }
    Ok(Some(digest.to_owned()))
}

fn native_account_names(
    root: &toml::Table,
) -> (
    std::collections::HashSet<String>,
    std::collections::HashSet<String>,
) {
    let names = |pool: &str| {
        root.get("pools")
            .and_then(toml::Value::as_table)
            .and_then(|pools| pools.get(pool))
            .and_then(toml::Value::as_table)
            .and_then(|pool| pool.get("accounts"))
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|account| {
                account
                    .as_table()?
                    .get("name")?
                    .as_str()
                    .map(ToOwned::to_owned)
            })
            .collect()
    };
    (names("claude"), names("codex"))
}

/// Create the migration backup from the exact lock-owned predecessor bytes.
/// Create-only publication prevents a planted or racing pathname from being
/// overwritten; an existing backup is accepted only when it is a bounded,
/// no-follow regular file containing those exact bytes.
fn ensure_private_config_backup(path: &Path, suffix: &str, original: &[u8]) -> Result<()> {
    let backup = path.with_extension(suffix);
    if let Some(existing) = read_private_file_bounded(
        &backup,
        "private configuration backup",
        PRIVATE_CONFIG_MAX_BYTES,
    )? {
        if existing == original {
            return Ok(());
        }
        bail!(
            "private configuration backup {} exists with different bytes",
            backup.display()
        );
    }
    let pending = private_config_pending_path(&backup);
    // DEF-388 PRIVATE_CONFIG_LOW_LEVEL_PUBLICATION: immutable-migration-backup
    write_private_config_atomic(&backup, &pending, original, true)
        .with_context(|| format!("failed to create migration backup {}", backup.display()))
}

/// Recover post-publication migration effects only from a predecessor whose
/// exact digest is carried by the current canonical config and whose migration
/// reproduces those exact canonical bytes. A deterministic backup pathname by
/// itself is not provenance: stale or planted valid TOML must not donate a key
/// or authorize legacy credential-scope moves.
fn recover_config_migration_from_lineage(
    path: &Path,
    canonical: &str,
    requested_env_file: Option<&Path>,
) -> Result<Option<ConfigMigration>> {
    let Some(expected_digest) = configured_migration_source_sha256(canonical)? else {
        return Ok(None);
    };
    let canonical_root: toml::Table = toml::from_str(canonical)
        .with_context(|| format!("canonical configuration {} is malformed", path.display()))?;
    let canonical_env_file = canonical_root
        .get("secrets")
        .and_then(toml::Value::as_table)
        .and_then(|secrets| secrets.get("env_file"))
        .and_then(toml::Value::as_str)
        .map(PathBuf::from);
    let mut env_candidates = Vec::<Option<PathBuf>>::new();
    for candidate in [
        requested_env_file.map(Path::to_owned),
        canonical_env_file,
        None,
    ] {
        if !env_candidates.contains(&candidate) {
            env_candidates.push(candidate);
        }
    }

    for (suffix, _, _) in CONFIG_MIGRATION_BACKUPS {
        let backup = path.with_extension(suffix);
        let Some(bytes) = read_private_file_bounded(
            &backup,
            "private configuration backup",
            PRIVATE_CONFIG_MAX_BYTES,
        )?
        else {
            continue;
        };
        if config_migration_source_sha256(&bytes) != expected_digest {
            continue;
        }
        let text = std::str::from_utf8(&bytes).with_context(|| {
            format!(
                "private configuration backup {} is not UTF-8",
                backup.display()
            )
        })?;
        for candidate_env_file in &env_candidates {
            let migration = compute_config_migration(path, text, candidate_env_file.as_deref())?;
            if migration.migrated == canonical {
                return Ok(Some(migration));
            }
        }
    }
    Ok(None)
}

/// Compute a complete migration from one immutable predecessor snapshot.
/// Publication and every post-acceptance side effect are deliberately owned by
/// [`migrate_config_file`] below.
fn compute_config_migration(
    path: &Path,
    original: &str,
    env_file: Option<&Path>,
) -> Result<ConfigMigration> {
    let mut root: toml::Table = toml::from_str(original)
        .with_context(|| format!("Failed to parse config: {}", path.display()))?;
    let old_schema = root
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        .unwrap_or(1);
    if old_schema > CONFIG_SCHEMA_VERSION as i64 {
        bail!("Config schema_version {old_schema} is newer than this throttle supports ({CONFIG_SCHEMA_VERSION})");
    }
    if old_schema == CONFIG_SCHEMA_VERSION as i64 {
        let original_root = root.clone();
        normalize_positive_only_classifier(&mut root)?;
        upgrade_v4_traffic_control(&mut root)?;
        let inline_credentials = extract_inline_credentials(&mut root);
        if inline_credentials.is_empty() && root == original_root {
            let (claude_names, codex_names) = native_account_names(&root);
            return Ok(ConfigMigration {
                migrated: original.to_owned(),
                backup_suffix: None,
                inline_credentials,
                claude_names,
                codex_names,
                migrate_legacy_scope: false,
            });
        }
        bind_config_migration_lineage(&mut root, original);
        let migrated = toml::to_string_pretty(&root)?;
        let (claude_names, codex_names) = native_account_names(&root);
        return Ok(ConfigMigration {
            migrated,
            backup_suffix: Some("toml.bak-inline-secrets"),
            inline_credentials,
            claude_names,
            codex_names,
            migrate_legacy_scope: false,
        });
    }

    // Check the declared schema before migration can promote a grant to v6.
    let pool_overflows = root
        .get("pools")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|pools| pools.values())
        .filter_map(|pool| pool.get("overflow"));
    if root
        .get("api_overflow")
        .into_iter()
        .chain(pool_overflows)
        .any(|overflow| overflow.get("credit_envelope").is_some())
    {
        require_credit_envelope_schema(old_schema)?;
    }

    // Native-pool v2 already has the correct topology. Its v3 migration only
    // adds attachment references; rebuilding pools here would lose accounts.
    if old_schema >= NATIVE_POOLS_SCHEMA_VERSION as i64 {
        upgrade_v3_references(&mut root);
        upgrade_v4_traffic_control(&mut root)?;
        normalize_positive_only_classifier(&mut root)?;
        root.insert(
            "schema_version".into(),
            toml::Value::Integer(CONFIG_SCHEMA_VERSION as i64),
        );
        if let Some(env_file) = env_file {
            if !env_file.is_absolute() {
                bail!("--env-file must be an absolute path");
            }
            let secrets = root
                .entry("secrets")
                .or_insert_with(|| toml::Value::Table(toml::Table::new()))
                .as_table_mut()
                .context("secrets must be a TOML table")?;
            secrets.insert(
                "env_file".into(),
                toml::Value::String(env_file.to_string_lossy().into_owned()),
            );
        }
        let inline_credentials = extract_inline_credentials(&mut root);
        bind_config_migration_lineage(&mut root, original);
        let migrated = toml::to_string_pretty(&root)?;
        let (claude_names, codex_names) = native_account_names(&root);
        // Preserve the rollback image for each schema boundary the relay crossed.
        let backup_suffix = if old_schema >= i64::from(RESERVED_CAPACITY_SCHEMA_VERSION) {
            "toml.bak-pre-v6"
        } else if old_schema >= i64::from(ATTACHMENT_REFERENCES_SCHEMA_VERSION) {
            "toml.bak-pre-v5"
        } else {
            "toml.bak-pre-v4"
        };
        return Ok(ConfigMigration {
            migrated,
            backup_suffix: Some(backup_suffix),
            inline_credentials,
            claude_names,
            codex_names,
            migrate_legacy_scope: false,
        });
    }

    let accounts = root
        .remove("accounts")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let legacy_overflow = root.remove("api_overflow");
    let classifier_account = root
        .get("server")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("classifier_account"))
        .and_then(toml::Value::as_str)
        .map(ToOwned::to_owned);
    let local_classifier = classifier_account.as_deref().and_then(|name| {
        accounts.iter().find_map(|account| {
            let table = account.as_table()?;
            if table.get("name").and_then(toml::Value::as_str) != Some(name) {
                return None;
            }
            if table.get("provider").and_then(toml::Value::as_str) != Some("local") {
                return None;
            }
            Some((
                table.get("upstream_url")?.as_str()?.to_owned(),
                table.get("model")?.as_str()?.to_owned(),
            ))
        })
    });
    let old_port = root
        .get("server")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("port"))
        .and_then(toml::Value::as_integer)
        .unwrap_or(8082);
    if let Some(server) = root.get_mut("server").and_then(toml::Value::as_table_mut) {
        server.remove("port");
        if local_classifier.is_some() {
            server.remove("classifier_account");
        }
    }

    let mut claude_accounts = Vec::new();
    let mut codex_accounts = Vec::new();
    let mut legacy_accounts = Vec::new();
    for mut account in accounts {
        let provider = account
            .as_table()
            .and_then(|t| t.get("provider"))
            .and_then(toml::Value::as_str)
            .unwrap_or("anthropic")
            .to_ascii_lowercase();
        let account_name = account
            .as_table()
            .and_then(|t| t.get("name"))
            .and_then(toml::Value::as_str);
        if local_classifier.is_some()
            && provider == "local"
            && account_name == classifier_account.as_deref()
        {
            continue;
        }
        if let Some(table) = account.as_table_mut() {
            let source = match provider.as_str() {
                "openai" | "codex" => Some("codex_auth_file"),
                "anthropic" => Some("claude_credentials_file"),
                _ => None,
            };
            if let Some(source) = source {
                table
                    .entry("credential_source")
                    .or_insert(toml::Value::String(source.into()));
            }
        }
        match provider.as_str() {
            "anthropic" | "anthropic-api" | "anthropic_api" => claude_accounts.push(account),
            "openai" | "codex" | "openai-api" | "openai_api" => codex_accounts.push(account),
            _ => legacy_accounts.push(account),
        }
    }

    let mut claude = toml::Table::new();
    claude.insert("port".into(), toml::Value::Integer(old_port));
    claude.insert(
        "routing_strategy".into(),
        toml::Value::String("maximus".into()),
    );
    claude.insert(
        "accounts".into(),
        toml::Value::Array(claude_accounts.clone()),
    );
    if let Some(overflow) = legacy_overflow {
        claude.insert("overflow".into(), overflow);
    }
    let mut codex = toml::Table::new();
    codex.insert("port".into(), toml::Value::Integer(8083));
    codex.insert(
        "routing_strategy".into(),
        toml::Value::String("maximus".into()),
    );
    codex.insert(
        "accounts".into(),
        toml::Value::Array(codex_accounts.clone()),
    );
    let mut pools = toml::Table::new();
    pools.insert("claude".into(), toml::Value::Table(claude));
    pools.insert("codex".into(), toml::Value::Table(codex));
    root.insert(
        "schema_version".into(),
        toml::Value::Integer(CONFIG_SCHEMA_VERSION as i64),
    );
    root.insert("pools".into(), toml::Value::Table(pools));
    if !legacy_accounts.is_empty() {
        root.insert("accounts".into(), toml::Value::Array(legacy_accounts));
    }
    if let Some(env_file) = env_file {
        if !env_file.is_absolute() {
            bail!("--env-file must be an absolute path");
        }
        let mut secrets = toml::Table::new();
        secrets.insert(
            "env_file".into(),
            toml::Value::String(env_file.to_string_lossy().into_owned()),
        );
        root.insert("secrets".into(), toml::Value::Table(secrets));
    }
    root.entry("classifier").or_insert_with(|| {
        let mut classifier = toml::Table::from_iter([
            ("enabled".into(), toml::Value::Boolean(true)),
            (
                "decision_mode".into(),
                toml::Value::String("positive-only".into()),
            ),
            ("timeout_ms".into(), toml::Value::Integer(3_000)),
        ]);
        if let Some((upstream, model)) = &local_classifier {
            classifier.insert("upstream_url".into(), toml::Value::String(upstream.clone()));
            classifier.insert("model".into(), toml::Value::String(model.clone()));
        }
        toml::Value::Table(classifier)
    });
    normalize_positive_only_classifier(&mut root)?;
    upgrade_v4_traffic_control(&mut root)?;
    root.entry("bridge").or_insert_with(|| {
        toml::Value::Table(toml::Table::from_iter([
            ("enabled".into(), toml::Value::Boolean(true)),
            ("retention_hours".into(), toml::Value::Integer(24)),
            (
                "network_ceiling".into(),
                toml::Value::String("allowlisted".into()),
            ),
        ]))
    });
    upgrade_v3_references(&mut root);
    let inline_credentials = extract_inline_credentials(&mut root);
    bind_config_migration_lineage(&mut root, original);
    let migrated = toml::to_string_pretty(&root)?;
    let (claude_names, codex_names) = native_account_names(&root);
    Ok(ConfigMigration {
        migrated,
        backup_suffix: Some("toml.bak-pre-v4"),
        inline_credentials,
        claude_names,
        codex_names,
        migrate_legacy_scope: true,
    })
}

fn apply_config_migration_side_effects(mut migration: ConfigMigration) -> Result<String> {
    let migrated = migration.migrated.clone();
    persist_inline_credentials(std::mem::take(&mut migration.inline_credentials))?;

    if !migration.migrate_legacy_scope {
        return Ok(migrated);
    }

    // These compatibility backups and key moves are idempotent. They happen
    // only after the config owner has confirmed publication; a failed leg is
    // retried from the current schema-v4 account names on the next invocation.
    // DEF-622: the compatibility backup travels with the store it backs up.
    // Resolving the active product's path keeps the copy and the mutate below
    // on the SAME store for every identity (production is unchanged by the
    // default).
    let credential_store = active_credentials_path();
    let credential_backup = credential_store.with_extension("json.bak-v1");
    if credential_store.exists() && !credential_backup.exists() {
        std::fs::copy(&credential_store, &credential_backup)?;
    }
    let claude_names = migration.claude_names.clone();
    let codex_names = migration.codex_names.clone();
    CredentialsStore::mutate(|store| {
        let mut move_credential = |pool: PoolKind, name: &str| {
            if let Some(credential) = store.accounts.remove(name) {
                store.insert(pool, name.to_owned(), credential);
            }
        };
        for name in &claude_names {
            move_credential(PoolKind::Claude, name);
        }
        for name in &codex_names {
            move_credential(PoolKind::Codex, name);
        }
        Ok(())
    })?;

    let state_backup = state_path().with_extension("json.bak-v1");
    if state_path().exists() {
        if !state_backup.exists() {
            std::fs::copy(state_path(), &state_backup)?;
        }
        migrate_state_account_names(
            &state_path(),
            &migration.claude_names,
            &migration.codex_names,
        )?;
    }
    Ok(migrated)
}

/// Upgrade config metadata to the latest schema. Dry-run returns the complete
/// proposed TOML without touching disk. Apply reloads under the private-config
/// owner, creates an exact private backup first, publishes once, and only then
/// performs credential/state compatibility effects.
pub fn migrate_config_file(path: &Path, apply: bool, env_file: Option<&Path>) -> Result<String> {
    if !apply {
        let original = read_private_config_text_bounded(path, "configuration")?
            .with_context(|| format!("configuration {} does not exist", path.display()))?;
        return Ok(compute_config_migration(path, &original, env_file)?.migrated);
    }

    // DEF-388 PRIVATE_CONFIG_OWNER_ENTRY: migration
    let migration = mutate_private_config_file(path, |text| {
        let original =
            text.with_context(|| format!("configuration {} does not exist", path.display()))?;
        let mut migration = compute_config_migration(path, original, env_file)?;
        if let Some(suffix) = migration.backup_suffix {
            ensure_private_config_backup(path, suffix, original.as_bytes())?;
        }
        if migration.inline_credentials.is_empty() && !migration.migrate_legacy_scope {
            if let Some(recovered) =
                recover_config_migration_from_lineage(path, original, env_file)?
            {
                migration.inline_credentials = recovered.inline_credentials;
                migration.claude_names = recovered.claude_names;
                migration.codex_names = recovered.codex_names;
                migration.migrate_legacy_scope = recovered.migrate_legacy_scope;
            }
        }
        let replacement = (migration.migrated != original).then(|| migration.migrated.clone());
        Ok((migration, replacement))
    })?;
    #[cfg(test)]
    if std::env::var_os("THROTTLE_DEF388_EXIT_AFTER_CONFIG_MIGRATION_PUBLICATION").is_some() {
        // Detector-only abrupt exit at the real boundary: canonical config and
        // its exact backup are durable, while credential/state side effects
        // have not started. The successor must recover only through lineage.
        std::process::exit(86);
    }
    apply_config_migration_side_effects(migration)
}

pub(crate) async fn migrate_config_file_async(
    path: PathBuf,
    apply: bool,
    env_file: Option<PathBuf>,
) -> Result<String> {
    tokio::task::spawn_blocking(move || migrate_config_file(&path, apply, env_file.as_deref()))
        .await
        .context("configuration migration worker failed")?
}

fn migrate_state_account_names(
    path: &Path,
    claude_names: &std::collections::HashSet<String>,
    codex_names: &std::collections::HashSet<String>,
) -> Result<()> {
    let mut value: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let scoped = |name: &str| {
        if claude_names.contains(name) {
            format!("claude/{name}")
        } else if codex_names.contains(name) {
            format!("codex/{name}")
        } else {
            name.to_owned()
        }
    };
    for field in ["accounts", "quota", "rate_limits", "per_account_daily"] {
        if let Some(map) = value
            .get_mut(field)
            .and_then(serde_json::Value::as_object_mut)
        {
            let old = std::mem::take(map);
            for (name, entry) in old {
                map.insert(scoped(&name), entry);
            }
        }
    }
    if let Some(sticky) = value
        .get_mut("sticky")
        .and_then(serde_json::Value::as_object_mut)
    {
        for entry in sticky.values_mut() {
            if let Some(name) = entry.get("account_name").and_then(|v| v.as_str()) {
                entry["account_name"] = serde_json::Value::String(scoped(name));
            }
        }
    }
    for (field, pool_field) in [
        ("pinned_account", "pinned_by_pool"),
        ("last_used_account", "last_used_by_pool"),
    ] {
        if let Some(name) = value
            .get(field)
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned)
        {
            let scoped_name = scoped(&name);
            if codex_names.contains(&name) {
                let root = value
                    .as_object_mut()
                    .context("state root must be a JSON object")?;
                let pools = root
                    .entry(pool_field)
                    .or_insert_with(|| serde_json::json!({}));
                pools
                    .as_object_mut()
                    .context("pool state must be a JSON object")?
                    .insert("codex".into(), serde_json::Value::String(scoped_name));
                root.insert(field.into(), serde_json::Value::Null);
            } else {
                value[field] = serde_json::Value::String(scoped_name);
            }
        }
    }
    if let Some(requests) = value
        .get_mut("recent_requests")
        .and_then(serde_json::Value::as_array_mut)
    {
        for request in requests {
            if let Some(name) = request.get("account").and_then(|v| v.as_str()) {
                request["account"] = serde_json::Value::String(scoped(name));
            }
        }
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&value)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(tmp, path)?;
    Ok(())
}

pub fn config_needs_migration(path: &Path) -> Result<bool> {
    let bytes = read_private_file_bounded(path, "configuration", PRIVATE_CONFIG_MAX_BYTES)?
        .with_context(|| format!("configuration {} does not exist", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("configuration {} is not UTF-8", path.display()))?;
    config_text_needs_migration(text)
}

pub(crate) fn config_text_needs_migration(text: &str) -> Result<bool> {
    let mut value: toml::Table = toml::from_str(text)?;
    let schema_is_current = value
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        == Some(CONFIG_SCHEMA_VERSION as i64);
    if !schema_is_current {
        return Ok(true);
    }
    let original = value.clone();
    normalize_positive_only_classifier(&mut value)?;
    upgrade_v4_traffic_control(&mut value)?;
    let has_inline_credentials = !extract_inline_credentials(&mut value).is_empty();
    Ok(has_inline_credentials || value != original)
}

/// Validate the exact setup predecessor through the same semantic loader that
/// owns normal startup, without publishing bytes or performing migration side
/// effects. Older schemas are first projected through the real pure migration
/// transform: rejecting their raw pre-v4 shape would make a valid migration
/// impossible, while validating only TOML syntax would let an invalid migrated
/// successor reach credential/client work.
pub(crate) fn validate_setup_config_text(path: &Path, text: &str) -> Result<bool> {
    let needs_migration = config_text_needs_migration(text)?;
    let candidate = compute_config_migration(path, text, None)?;
    load_config_text(path, &candidate.migrated).with_context(|| {
        format!(
            "configuration {} failed setup normal-loader validation",
            path.display()
        )
    })?;
    Ok(needs_migration)
}

// ---------------------------------------------------------------------------
// Config file template
// ---------------------------------------------------------------------------

pub fn config_template(accounts: &[(&str, &str)]) -> String {
    let accounts = accounts
        .iter()
        .map(|&(name, plan_type)| (name, Some(plan_type)))
        .collect::<Vec<_>>();
    config_template_with_plans(&accounts)
}

/// [`config_template`] for accounts whose plan may be unknown. BEY-6913: an
/// account with no plan gets no `plan_type` line, so the loader's historical
/// default applies and status reports it as `default`, never as a declared
/// plan. `Some` produces exactly the [`config_template`] bytes.
pub fn config_template_with_plans(accounts: &[(&str, Option<&str>)]) -> String {
    let mut out = String::from(
        "schema_version = 6\n\n[server]\nhost = \"127.0.0.1\"\ncontrol_port = 19081\nlog_level = \"info\"\n\n[pools.claude]\nport = 8082\nrouting_strategy = \"maximus\"\n\n[pools.claude.traffic_control]\nqueue_capacity = 256\nqueue_wait_ms = 90000\nsubscription_wait_ms = 250\nmax_upstream_attempts = 8\nmax_in_flight = 64\nmax_in_flight_per_trace = 16\ninitial_account_concurrency = 2\nmax_account_concurrency = 16\ninitial_rpm_per_account = 10\nmax_rpm_per_account = 60\n\n[pools.claude.overflow]\nenabled = false\nkey_env = \"ANTHROPIC_API_KEY\"\ndaily_budget_usd = 500.0\nwarmup_requests = 3\nwarmup_ms = 20000\nmax_output_tokens = 32768\n\n[pools.codex]\nport = 8083\nrouting_strategy = \"maximus\"\n\n[pools.codex.traffic_control]\nqueue_capacity = 256\nqueue_wait_ms = 90000\nsubscription_wait_ms = 250\nmax_upstream_attempts = 8\nmax_in_flight = 64\nmax_in_flight_per_trace = 16\ninitial_account_concurrency = 2\nmax_account_concurrency = 16\ninitial_rpm_per_account = 10\nmax_rpm_per_account = 60\n\n[pools.codex.overflow]\nenabled = false\nkey_env = \"OPENAI_API_KEY\"\ndaily_budget_usd = 500.0\nwarmup_requests = 3\nwarmup_ms = 20000\nmax_output_tokens = 32768\n# Paid overflow controls:\n# normal_target_usd = 100.0            # advisory status/Fleet threshold\n# emergency_ceiling_usd = 1500.0       # live legacy cap; can only lower daily_budget_usd\n\n[classifier]\n# Advisory-only side-calls, off by default. Enabling this requires `account`\n# to name an anthropic-api attachment that has a credential — the default\n# `api-overflow` account only exists once [pools.claude.overflow] is enabled.\n# Without one, every advisory call degrades to allow-without-advice.\nenabled = false\nupstream_url = \"https://api.anthropic.com\"\nmodel = \"claude-sonnet-5\"\naccount = \"api-overflow\"\ndecision_mode = \"positive-only\"\ntimeout_ms = 3000\ndaily_budget_usd = 100.0\nmax_concurrency = 2\nmax_rpm = 30\ncache_ttl_secs = 600\nmax_payload_bytes = 8192\n\n# Phase-8 A10/D3+D6 compatibility spelling. The historical workload rows are\n# aliases for one provider-pool latency objective and must remain identical.\n# [tier_targets]\n# max_attempts = 3\n# request_deadline_ms = 90000\n# drain_deadline_ms = 45000\n# target_utilization_at_reset = 0.95   # enforced band [0.90, 0.98]\n# [tier_targets.autoswarm]\n# queue_target_ms = 2000\n# first_token_target_ms = 28000\n# [tier_targets.priority_sessions]\n# queue_target_ms = 2000\n# first_token_target_ms = 28000\n# [tier_targets.best_effort]\n# queue_target_ms = 2000\n# first_token_target_ms = 28000\n\n[bridge]\nenabled = true\nconcurrency_per_provider = 2\nqueue_capacity = 32\ntimeout_secs = 1800\nmax_depth = 1\nretention_hours = 24\nnetwork_ceiling = \"allowlisted\"\n",
    );
    for (name, plan_type) in accounts {
        let plan_line = plan_type
            .map(|plan_type| format!("plan_type = \"{plan_type}\"\n"))
            .unwrap_or_default();
        out.push_str(&format!(
            "\n[[pools.claude.accounts]]\nname = \"{name}\"\n{plan_line}provider = \"anthropic\"\ncredential_source = \"local-store\"\ncredential_id = \"claude/{name}\"\n"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("throttle-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn fake_credential(label: &str) -> Credential {
        Credential::Apikey {
            key: format!("def-365-test-{label}"),
        }
    }

    fn wait_for_file(path: &Path, timeout: std::time::Duration) {
        let deadline = std::time::Instant::now() + timeout;
        while !path.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {}",
                path.display()
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    fn inode(path: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;

        std::fs::metadata(path).unwrap().ino()
    }

    #[test]
    #[cfg(unix)]
    fn config_create_publication_refuses_substituted_nonprivate_valid_source() {
        let root = temp_dir("def388-create-source-substitution");
        let path = root.join("config.toml");
        let intended = config_template(&[("intended", "pro")]);
        let substituted = config_template(&[("substituted", "max")]);
        load_config_text(&path, &substituted)
            .expect("substituted bytes must be independently valid");

        set_private_config_source_substitution(
            Some("before-create-source-publication"),
            substituted.into_bytes(),
            0o644,
        );
        let error = mutate_private_config_file(&path, |_| Ok(((), Some(intended))))
            .expect_err("create-only publication must reject a substituted source inode");
        set_private_config_source_substitution(None, Vec::new(), 0);
        let message = format!("{error:#}");
        assert!(message.contains("source-substituted"), "{message}");
        assert!(message.contains("mode 644"), "{message}");
        assert!(
            !path.exists(),
            "substituted valid bytes must not be reported or retained as a successful creation"
        );
        assert!(!private_config_pending_path(&path).exists());
        assert!(!private_config_publish_anchor_path(&path).exists());
        let _ = std::fs::remove_dir_all(root);
    }

    // ------------------------------------------------------------------
    // R-021 (DEF-382): schema pin on the durable credential store
    // ------------------------------------------------------------------

    #[test]
    fn credentials_store_refuses_an_unknown_future_schema() {
        let root = temp_dir("credentials-store-future-schema");
        let path = root.join("credentials.json");
        std::fs::write(
            &path,
            include_str!("../tests/fixtures/schema-pins/credentials-store-future-schema.json"),
        )
        .unwrap();
        let error = load_credentials_strict(&path).expect_err(
            "a credential store stamped with a future schema must refuse instead of guessing",
        );
        let refusal = error
            .downcast_ref::<FutureSchemaRefusal>()
            .unwrap_or_else(|| panic!("refusal must be typed, got: {error:#}"));
        assert_eq!(
            *refusal,
            FutureSchemaRefusal {
                format: "credential store",
                found: 99,
                supported: CREDENTIALS_STORE_SCHEMA,
            }
        );
        // The mutating path shares the strict loader, so it can never rewrite
        // (and thereby down-version) a store owned by a future writer.
        let before = std::fs::read(&path).unwrap();
        CredentialsStore::mutate_path(&path, |_| Ok(()))
            .expect_err("a mutation must refuse a future-schema store");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "a refused mutation must preserve the future-schema bytes"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(unix)]
    fn credentials_store_reads_schema_absent_predecessors_and_stamps_writes() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = temp_dir("credentials-store-schema-pin");
        let path = root.join("credentials.json");
        std::fs::write(
            &path,
            include_str!("../tests/fixtures/schema-pins/credentials-store-schema-absent.json"),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Physical schema-absent predecessor (synthetic values) through the
        // real strict loader: absent means version 1, values preserved.
        let store = load_credentials_strict(&path).expect("predecessor store");
        assert_eq!(store.schema, 1);
        assert!(store.accounts.contains_key("synthetic-account"));
        assert!(store.pools["claude"].contains_key("synthetic-pool-account"));

        // The DEF-504 reserved-startup custody reader shares the same struct
        // and must tolerate (and read) the additive field on both spellings.
        let reserved_view =
            load_credentials_strict_for_reserved_startup(&path).expect("reserved-startup read");
        assert_eq!(reserved_view.schema, 1);

        // Every lock-owned mutation stamps the current pin.
        CredentialsStore::mutate_path(&path, |_| Ok(())).expect("no-op mutation");
        let written = std::fs::read(&path).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(
            value["schema"],
            serde_json::json!(CREDENTIALS_STORE_SCHEMA),
            "mutation must stamp the current credential-store schema"
        );
        let stamped =
            load_credentials_strict_for_reserved_startup(&path).expect("reserved-startup reread");
        assert_eq!(stamped.schema, CREDENTIALS_STORE_SCHEMA);
        assert!(stamped.accounts.contains_key("synthetic-account"));

        // Rollback tolerance: the stamped bytes minus the additive field are
        // exactly what an old binary reads and writes, and they still parse.
        let mut rollback: serde_json::Value = serde_json::from_slice(&written).unwrap();
        rollback.as_object_mut().unwrap().remove("schema");
        std::fs::write(&path, serde_json::to_vec(&rollback).unwrap()).unwrap();
        let reread = load_credentials_strict(&path).expect("rollback store shape");
        assert_eq!(reread.schema, 1);
        assert!(reread.accounts.contains_key("synthetic-account"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(unix)]
    fn config_replacement_publication_refuses_substituted_nonprivate_valid_source() {
        let root = temp_dir("def388-replace-source-substitution");
        let path = root.join("config.toml");
        let predecessor = config_template(&[("predecessor", "pro")]);
        let intended = config_template(&[("intended", "max")]);
        let substituted = config_template(&[("substituted", "pro")]);
        std::fs::write(&path, &predecessor).unwrap();
        let predecessor_inode = inode(&path);
        load_config_text(&path, &substituted)
            .expect("substituted bytes must be independently valid");

        set_private_config_source_substitution(
            Some("before-replace-source-publication"),
            substituted.into_bytes(),
            0o644,
        );
        let error = mutate_private_config_file(&path, |_| Ok(((), Some(intended))))
            .expect_err("replacement publication must reject a substituted source inode");
        set_private_config_source_substitution(None, Vec::new(), 0);
        let message = format!("{error:#}");
        assert!(message.contains("source-substituted"), "{message}");
        assert!(message.contains("mode 644"), "{message}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), predecessor);
        assert_eq!(inode(&path), predecessor_inode);
        assert!(!private_config_pending_path(&path).exists());
        assert!(!private_config_publish_anchor_path(&path).exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn config_create_publication_is_descriptor_rooted_after_last_path_check() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = temp_dir("def388-create-descriptor-publication");
        let path = root.join("config.toml");
        let intended = config_template(&[("intended", "pro")]);
        let substituted = config_template(&[("substituted", "max")]);
        load_config_text(&path, &substituted)
            .expect("substituted bytes must be independently valid");

        set_private_config_source_substitution(
            Some("after-create-source-verification"),
            substituted.into_bytes(),
            0o644,
        );
        mutate_private_config_file(&path, |_| Ok(((), Some(intended.clone()))))
            .expect("Linux create-only publication must remain rooted in the staged descriptor");
        assert!(
            PRIVATE_CONFIG_SOURCE_SUBSTITUTION.with(|substitution| substitution.borrow().is_none()),
            "the final-interval substitution hook did not exercise the production link boundary"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), intended);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!private_config_pending_path(&path).exists());
        assert!(!private_config_publish_anchor_path(&path).exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(unix)]
    fn config_post_rename_sync_failure_retry_repairs_without_inode_rewrite() {
        let root = temp_dir("def388-post-rename-sync");
        let path = root.join("config.toml");
        let predecessor = config_template(&[("predecessor", "pro")]);
        let successor = config_template(&[("successor", "max")]);
        std::fs::write(&path, &predecessor).unwrap();

        set_private_config_fault_operation(Some("publish-parent-sync"));
        let error =
            mutate_private_config_file(&path, |_| Ok(((), Some(successor.clone())))).unwrap_err();
        assert!(format!("{error:#}").contains("publish-parent-sync"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), successor);
        let published_inode = inode(&path);

        set_private_config_fault_operation(None);
        take_private_config_operation_log();
        mutate_private_config_file(&path, |current| {
            assert_eq!(current, Some(successor.as_str()));
            Ok(((), Some(successor.clone())))
        })
        .unwrap();
        let operations = take_private_config_operation_log();
        assert_eq!(inode(&path), published_inode);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), successor);
        assert!(operations.iter().any(|op| op == "recovery-parent-sync"));
        assert!(!operations.iter().any(|op| op == "temp-create"));
        assert!(!operations.iter().any(|op| op == "replace-rename"));
    }

    #[test]
    #[cfg(unix)]
    fn config_residue_sync_failure_retry_repairs_without_inode_rewrite() {
        let root = temp_dir("def388-residue-sync");
        let path = root.join("config.toml");
        let predecessor = config_template(&[("predecessor", "pro")]);
        std::fs::write(&path, &predecessor).unwrap();
        let predecessor_inode = inode(&path);
        let residue = legacy_codex_config_temp_path(&path);
        std::fs::write(&residue, b"released residue").unwrap();

        set_private_config_fault_operation(Some("legacy-codex-reconcile-parent-sync"));
        let error = mutate_private_config_file(&path, |_| Ok(((), None))).unwrap_err();
        assert!(format!("{error:#}").contains("legacy-codex-reconcile-parent-sync"));
        assert!(
            !residue.exists(),
            "unlink is visible before its sync failure"
        );
        assert_eq!(inode(&path), predecessor_inode);

        set_private_config_fault_operation(None);
        take_private_config_operation_log();
        mutate_private_config_file(&path, |current| {
            assert_eq!(current, Some(predecessor.as_str()));
            Ok(((), None))
        })
        .unwrap();
        let operations = take_private_config_operation_log();
        assert_eq!(inode(&path), predecessor_inode);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), predecessor);
        assert!(operations.iter().any(|op| op == "recovery-parent-sync"));
        assert!(!operations.iter().any(|op| op == "temp-create"));
    }

    #[test]
    #[cfg(unix)]
    fn config_failed_write_cleanup_failure_is_explicit_and_exactly_recoverable() {
        let root = temp_dir("def388-failed-write-cleanup");
        let path = root.join("config.toml");
        let predecessor = config_template(&[("predecessor", "pro")]);
        let successor = config_template(&[("successor", "max")]);
        std::fs::write(&path, &predecessor).unwrap();
        let predecessor_inode = inode(&path);
        let pending = private_config_pending_path(&path);
        let lookalike = root.join("config.toml.pending-unrelated");
        std::fs::write(&lookalike, b"unrelated").unwrap();

        set_private_config_fault_operations(&["temp-write", "failed-write-unlink"]);
        let error =
            mutate_private_config_file(&path, |_| Ok(((), Some(successor.clone())))).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("temp-write"), "{message}");
        assert!(
            message.contains("failed-write cleanup also failed"),
            "{message}"
        );
        assert!(message.contains("failed-write-unlink"), "{message}");
        assert_eq!(inode(&path), predecessor_inode);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), predecessor);
        assert!(
            pending.exists(),
            "failed cleanup must leave exact recoverable residue"
        );

        set_private_config_fault_operation(None);
        mutate_private_config_file(&path, |_| Ok(((), Some(successor.clone())))).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), successor);
        assert!(!pending.exists());
        assert!(!private_config_publish_anchor_path(&path).exists());
        assert_eq!(std::fs::read(&lookalike).unwrap(), b"unrelated");
    }

    #[test]
    #[cfg(unix)]
    fn config_failed_write_anchor_cleanup_faults_are_explicit_and_recoverable() {
        for (operation, anchor_remains) in [
            ("failed-write-anchor-unlink", true),
            ("failed-write-anchor-parent-sync", false),
        ] {
            let root = temp_dir(&format!("def388-{operation}"));
            let path = root.join("config.toml");
            let predecessor = config_template(&[("predecessor", "pro")]);
            let successor = config_template(&[("successor", "max")]);
            std::fs::write(&path, &predecessor).unwrap();
            let predecessor_inode = inode(&path);

            set_private_config_fault_operations(&["temp-write", operation]);
            let error = mutate_private_config_file(&path, |_| Ok(((), Some(successor.clone()))))
                .unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("temp-write"), "{message}");
            assert!(
                message.contains("failed-write cleanup also failed"),
                "{message}"
            );
            assert!(message.contains(operation), "{message}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), predecessor);
            assert_eq!(inode(&path), predecessor_inode);
            assert_eq!(
                private_config_publish_anchor_path(&path).exists(),
                anchor_remains,
                "{operation} exposed the wrong anchor-cleanup prefix"
            );
            assert!(
                !private_config_pending_path(&path).exists(),
                "pending cleanup must still run after {operation}"
            );

            set_private_config_fault_operation(None);
            mutate_private_config_file(&path, |_| Ok(((), Some(successor.clone())))).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), successor);
            assert!(!private_config_pending_path(&path).exists());
            assert!(!private_config_publish_anchor_path(&path).exists());
            let _ = std::fs::remove_dir_all(root);
        }
    }

    #[test]
    #[cfg(unix)]
    fn config_operation_fault_matrix_preserves_predecessor_or_visible_publication() {
        for operation in [
            "temp-create",
            "anchor-link",
            "anchor-parent-sync",
            "temp-write",
            "temp-file-sync",
            "replace-rename",
        ] {
            let root = temp_dir(&format!("def388-replace-fault-{operation}"));
            let path = root.join("config.toml");
            let predecessor = config_template(&[("predecessor", "pro")]);
            let successor = config_template(&[("successor", "max")]);
            std::fs::write(&path, &predecessor).unwrap();
            let predecessor_inode = inode(&path);

            set_private_config_fault_operation(Some(operation));
            let error = mutate_private_config_file(&path, |_| Ok(((), Some(successor.clone()))))
                .unwrap_err();
            assert!(format!("{error:#}").contains(operation));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), predecessor);
            assert_eq!(
                inode(&path),
                predecessor_inode,
                "{operation} changed predecessor identity before publication"
            );
            assert!(
                !private_config_pending_path(&path).exists(),
                "{operation} left residue despite successful failure cleanup"
            );
            assert!(!private_config_publish_anchor_path(&path).exists());
            let _ = std::fs::remove_dir_all(root);
        }

        let create_root = temp_dir("def388-create-link-fault");
        let create_path = create_root.join("config.toml");
        let candidate = config_template(&[("candidate", "pro")]);
        set_private_config_fault_operation(Some("create-link"));
        let error = mutate_private_config_file(&create_path, |_| Ok(((), Some(candidate.clone()))))
            .unwrap_err();
        assert!(format!("{error:#}").contains("create-link"));
        assert!(!create_path.exists());
        assert!(!private_config_pending_path(&create_path).exists());
        assert!(!private_config_publish_anchor_path(&create_path).exists());
        let _ = std::fs::remove_dir_all(create_root);
    }

    #[test]
    #[cfg(unix)]
    fn config_residue_fault_matrix_names_every_exact_cleanup_prefix() {
        let lookalike_bytes = b"unrelated-lookalike";
        for (label, _) in legacy_private_config_temp_paths(Path::new("config.toml")) {
            for parent_sync in [false, true] {
                let root = temp_dir(&format!("def388-legacy-{label}-{parent_sync}"));
                let path = root.join("config.toml");
                let predecessor = config_template(&[("predecessor", "pro")]);
                std::fs::write(&path, &predecessor).unwrap();
                let predecessor_inode = inode(&path);
                let residue = legacy_private_config_temp_paths(&path)
                    .into_iter()
                    .find_map(|(candidate_label, residue)| {
                        (candidate_label == label).then_some(residue)
                    })
                    .unwrap();
                std::fs::write(&residue, b"owned residue").unwrap();
                let lookalike = root.join(format!("config.toml.{label}.lookalike"));
                std::fs::write(&lookalike, lookalike_bytes).unwrap();
                let operation = if parent_sync {
                    format!("legacy-{label}-parent-sync")
                } else {
                    format!("legacy-{label}-unlink")
                };

                set_private_config_fault_operation(Some(&operation));
                let error = mutate_private_config_file(&path, |_| Ok(((), None))).unwrap_err();
                assert!(format!("{error:#}").contains(&operation));
                assert_eq!(std::fs::read_to_string(&path).unwrap(), predecessor);
                assert_eq!(inode(&path), predecessor_inode);
                assert_eq!(std::fs::read(&lookalike).unwrap(), lookalike_bytes);
                if parent_sync {
                    assert!(!residue.exists(), "{operation} did not expose its unlink");
                } else {
                    assert!(residue.exists(), "{operation} unlinked before its fault");
                }
                let _ = std::fs::remove_dir_all(root);
            }
        }

        for residue_kind in ["anchor", "pending"] {
            for parent_sync in [false, true] {
                let root = temp_dir(&format!("def388-active-{residue_kind}-{parent_sync}"));
                let path = root.join("config.toml");
                let predecessor = config_template(&[("predecessor", "pro")]);
                std::fs::write(&path, &predecessor).unwrap();
                let residue = if residue_kind == "anchor" {
                    private_config_publish_anchor_path(&path)
                } else {
                    private_config_pending_path(&path)
                };
                std::fs::write(&residue, b"owned active residue").unwrap();
                let operation = match (residue_kind, parent_sync) {
                    ("anchor", false) => "anchor-unlink",
                    ("anchor", true) => "anchor-parent-sync",
                    ("pending", false) => "pending-unlink",
                    ("pending", true) => "pending-parent-sync",
                    _ => unreachable!(),
                };
                set_private_config_fault_operation(Some(operation));
                let error = mutate_private_config_file(&path, |_| Ok(((), None))).unwrap_err();
                assert!(format!("{error:#}").contains(operation));
                if parent_sync {
                    assert!(!residue.exists(), "{operation} did not expose its unlink");
                } else {
                    assert!(residue.exists(), "{operation} unlinked before its fault");
                }
                assert_eq!(std::fs::read_to_string(&path).unwrap(), predecessor);
                let _ = std::fs::remove_dir_all(root);
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn config_create_cleanup_and_failed_write_sync_faults_are_explicit_and_retryable() {
        for operation in [
            "create-anchor-unlink",
            "create-anchor-parent-sync",
            "create-pending-unlink",
            "create-pending-parent-sync",
        ] {
            let root = temp_dir(&format!("def388-{operation}"));
            let path = root.join("config.toml");
            let candidate = config_template(&[("candidate", "pro")]);
            set_private_config_fault_operation(Some(operation));
            let error = mutate_private_config_file(&path, |_| Ok(((), Some(candidate.clone()))))
                .unwrap_err();
            assert!(format!("{error:#}").contains(operation));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), candidate);
            let published_inode = inode(&path);
            assert_eq!(
                private_config_publish_anchor_path(&path).exists(),
                operation == "create-anchor-unlink"
            );
            assert_eq!(
                private_config_pending_path(&path).exists(),
                operation != "create-pending-parent-sync"
            );

            set_private_config_fault_operation(None);
            mutate_private_config_file(&path, |current| {
                assert_eq!(current, Some(candidate.as_str()));
                Ok(((), Some(candidate.clone())))
            })
            .unwrap();
            assert_eq!(inode(&path), published_inode);
            assert!(!private_config_pending_path(&path).exists());
            assert!(!private_config_publish_anchor_path(&path).exists());
            let _ = std::fs::remove_dir_all(root);
        }

        for operation in ["replace-pending-unlink", "replace-pending-parent-sync"] {
            let root = temp_dir(&format!("def388-{operation}"));
            let path = root.join("config.toml");
            let predecessor = config_template(&[("predecessor", "pro")]);
            let successor = config_template(&[("successor", "max")]);
            std::fs::write(&path, predecessor).unwrap();
            set_private_config_fault_operation(Some(operation));
            let error = mutate_private_config_file(&path, |_| Ok(((), Some(successor.clone()))))
                .unwrap_err();
            assert!(format!("{error:#}").contains(operation));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), successor);
            let published_inode = inode(&path);
            assert_eq!(
                private_config_pending_path(&path).exists(),
                operation == "replace-pending-unlink"
            );
            assert!(!private_config_publish_anchor_path(&path).exists());

            set_private_config_fault_operation(None);
            mutate_private_config_file(&path, |current| {
                assert_eq!(current, Some(successor.as_str()));
                Ok(((), Some(successor.clone())))
            })
            .unwrap();
            assert_eq!(inode(&path), published_inode);
            assert!(!private_config_pending_path(&path).exists());
            let _ = std::fs::remove_dir_all(root);
        }

        let root = temp_dir("def388-failed-write-parent-sync");
        let path = root.join("config.toml");
        let predecessor = config_template(&[("predecessor", "pro")]);
        let successor = config_template(&[("successor", "max")]);
        std::fs::write(&path, &predecessor).unwrap();
        let predecessor_inode = inode(&path);
        set_private_config_fault_operations(&["temp-write", "failed-write-parent-sync"]);
        let error =
            mutate_private_config_file(&path, |_| Ok(((), Some(successor.clone())))).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("temp-write"), "{message}");
        assert!(
            message.contains("failed-write cleanup also failed"),
            "{message}"
        );
        assert!(message.contains("failed-write-parent-sync"), "{message}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), predecessor);
        assert_eq!(inode(&path), predecessor_inode);
        assert!(!private_config_pending_path(&path).exists());
        assert!(!private_config_publish_anchor_path(&path).exists());

        set_private_config_fault_operation(None);
        mutate_private_config_file(&path, |_| Ok(((), Some(successor.clone())))).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), successor);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(unix)]
    fn config_first_creation_syncs_new_parent_chain_deepest_to_root_and_retries_failure() {
        let root = temp_dir("def388-config-parent-chain");
        let first_parent = root.join("new-parent");
        let deepest_parent = first_parent.join("nested");
        let path = deepest_parent.join("config.toml");
        let candidate = config_template(&[("candidate", "pro")]);

        PRIVATE_CONFIG_PARENT_SYNC_PROBE.with(|probe| {
            *probe.borrow_mut() = Some(Vec::new());
        });
        mutate_private_config_file(&path, |_| Ok(((), Some(candidate.clone()))))
            .expect("first creation must durably publish through its new parent chain");
        let synced = PRIVATE_CONFIG_PARENT_SYNC_PROBE.with(|probe| {
            probe
                .borrow_mut()
                .take()
                .expect("parent-chain probe was armed")
        });
        let deepest_index = synced
            .iter()
            .position(|directory| directory == &deepest_parent)
            .expect("deepest newly-created config directory was synced");
        let first_index = synced
            .iter()
            .position(|directory| directory == &first_parent)
            .expect("new config directory entry owner was synced");
        let root_index = synced
            .iter()
            .position(|directory| directory == &root)
            .expect("pre-existing ancestor was synced to commit its new child entry");
        assert!(
            deepest_index < first_index && first_index < root_index,
            "parent durability order was not deepest-to-root: {synced:?}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), candidate);

        let retry_path = root
            .join("failed-parent")
            .join("nested")
            .join("config.toml");
        let retry_candidate = config_template(&[("retry", "max")]);
        set_private_config_fault_operation(Some("parent-chain-directory-sync"));
        let error =
            mutate_private_config_file(&retry_path, |_| Ok(((), Some(retry_candidate.clone()))))
                .expect_err("a parent-chain sync failure must not be laundered into setup success");
        assert!(
            format!("{error:#}").contains("parent-chain-directory-sync"),
            "unexpected parent durability refusal: {error:#}"
        );
        assert!(
            !retry_path.exists(),
            "parent durability refusal reached canonical publication"
        );
        assert!(!private_config_pending_path(&retry_path).exists());
        assert!(!private_config_publish_anchor_path(&retry_path).exists());

        set_private_config_fault_operation(None);
        mutate_private_config_file(&retry_path, |_| Ok(((), Some(retry_candidate.clone()))))
            .expect("successor must repair the visible mkdir prefix and publish");
        assert_eq!(
            std::fs::read_to_string(&retry_path).unwrap(),
            retry_candidate
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// Subprocess entry for the parent-chain durability detector. A normal unit
    /// run is inert; the parent test supplies an exact path and activates the
    /// production checkpoint immediately after the directory chain is visible.
    #[test]
    #[cfg(unix)]
    fn config_parent_creation_subprocess_helper() {
        let Some(path) = std::env::var_os("THROTTLE_DEF388_CONFIG_PARENT_HELPER_PATH") else {
            return;
        };
        let candidate = config_template(&[("crash-candidate", "pro")]);
        mutate_private_config_file(Path::new(&path), |_| Ok(((), Some(candidate))))
            .expect("parent-creation helper must publish unless its detector exits");
    }

    #[test]
    #[cfg(unix)]
    fn config_parent_chain_abrupt_exit_is_repaired_before_first_publication() {
        let root = temp_dir("def388-config-parent-chain-crash");
        let parent = root.join("crash-parent").join("nested");
        let path = parent.join("config.toml");
        let status =
            std::process::Command::new(std::env::current_exe().expect("current test executable"))
                .arg("--exact")
                .arg("config::tests::config_parent_creation_subprocess_helper")
                .arg("--nocapture")
                .env("THROTTLE_DEF388_CONFIG_PARENT_HELPER_PATH", &path)
                .env("THROTTLE_DEF388_EXIT_AFTER_CONFIG_PARENT_CREATE", "1")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::inherit())
                .status()
                .expect("run parent-creation crash helper");
        assert_eq!(
            status.code(),
            Some(89),
            "detector must exit at the real visible-mkdir / pre-fsync prefix"
        );
        assert!(
            parent.is_dir(),
            "abrupt predecessor did not leave the production mkdir prefix visible"
        );
        assert!(!path.exists());
        assert!(!private_config_lock_path(&path).exists());
        assert!(!private_config_pending_path(&path).exists());
        assert!(!private_config_publish_anchor_path(&path).exists());

        let candidate = config_template(&[("successor", "max")]);
        PRIVATE_CONFIG_PARENT_SYNC_PROBE.with(|probe| {
            *probe.borrow_mut() = Some(Vec::new());
        });
        mutate_private_config_file(&path, |_| Ok(((), Some(candidate.clone()))))
            .expect("successor must durably repair the crash-visible parent chain");
        let synced = PRIVATE_CONFIG_PARENT_SYNC_PROBE.with(|probe| {
            probe
                .borrow_mut()
                .take()
                .expect("successor parent-chain probe was armed")
        });
        assert_eq!(
            synced.first(),
            Some(&parent),
            "successor did not begin by syncing the deepest crash-visible parent: {synced:?}"
        );
        let root_sync = synced
            .iter()
            .position(|directory| directory == &root)
            .expect("successor did not sync the ancestor owning the crash-visible prefix");
        assert!(
            root_sync > 0,
            "successor parent-chain sync was not ordered deepest-to-root: {synced:?}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), candidate);
        assert!(private_config_lock_path(&path).is_file());
        assert!(!private_config_pending_path(&path).exists());
        assert!(!private_config_publish_anchor_path(&path).exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    fn spawn_credential_mutation_helper(
        path: &Path,
        action: &str,
        name: &str,
        started: &Path,
        entered: &Path,
    ) -> std::process::Child {
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("current test executable"));
        command
            .arg("--exact")
            .arg("config::tests::credential_mutation_subprocess_helper")
            .arg("--nocapture")
            .env("THROTTLE_DEF365_HELPER_PATH", path)
            .env("THROTTLE_DEF365_HELPER_ACTION", action)
            .env("THROTTLE_DEF365_HELPER_NAME", name)
            .env("THROTTLE_DEF365_HELPER_STARTED", started)
            .env("THROTTLE_DEF365_HELPER_ENTERED", entered)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit());
        if action == "crash-after-temp-sync" {
            command.env("THROTTLE_DEF381_EXIT_AFTER_CREDENTIAL_TEMP_SYNC", "1");
        }
        command.spawn().expect("spawn credential mutation helper")
    }

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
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

    #[cfg(unix)]
    fn wait_for_child(
        child: &mut std::process::Child,
        timeout: std::time::Duration,
    ) -> std::process::ExitStatus {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait().expect("poll credential helper") {
                return status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("credential mutation helper did not finish before timeout");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// A subprocess entry point for the real-kernel-lock detectors below.
    /// With no helper environment it is an inert test, so a normal unit run is
    /// safe; parent tests invoke this exact body in a fresh process.
    #[test]
    #[cfg(unix)]
    fn credential_mutation_subprocess_helper() {
        let Ok(path) = std::env::var("THROTTLE_DEF365_HELPER_PATH") else {
            return;
        };
        let action = std::env::var("THROTTLE_DEF365_HELPER_ACTION").expect("helper action");
        let name = std::env::var("THROTTLE_DEF365_HELPER_NAME").expect("helper account name");
        let started = PathBuf::from(
            std::env::var("THROTTLE_DEF365_HELPER_STARTED").expect("helper started marker"),
        );
        let entered = PathBuf::from(
            std::env::var("THROTTLE_DEF365_HELPER_ENTERED").expect("helper entered marker"),
        );
        std::fs::write(&started, b"started").expect("write helper started marker");

        if action == "exit-while-locked" {
            let _guard = PrivateFileMutationGuard::acquire(Path::new(&path))
                .expect("helper acquires credential lock");
            std::fs::write(&entered, b"entered").expect("write helper entered marker");
            // `exit` skips Rust destructors. The OS closing the descriptor is
            // what releases flock, matching abrupt process termination.
            std::process::exit(86);
        }

        CredentialsStore::mutate_path(Path::new(&path), move |store| {
            std::fs::write(&entered, b"entered").expect("write helper entered marker");
            store.insert_resolved(name.clone(), fake_credential(&name));
            Ok(())
        })
        .expect("helper credential mutation");
    }

    #[test]
    #[cfg(unix)]
    fn credential_mutations_lock_before_reload_and_preserve_distinct_accounts() {
        let dir = temp_dir("credential-mutation-serialization");
        let path = dir.join("credentials.json");
        let started = dir.join("child-started");
        let entered = dir.join("child-entered-mutation");

        // Hold the real kernel lock while the child starts its mutation. A
        // correct child cannot read or enter its closure yet.
        let guard = PrivateFileMutationGuard::acquire(&path).expect("parent lock");
        let mut child =
            spawn_credential_mutation_helper(&path, "insert", "claude/second", &started, &entered);
        wait_for_file(&started, std::time::Duration::from_secs(5));
        std::thread::sleep(std::time::Duration::from_millis(250));
        let entered_while_locked = entered.exists();

        // Commit the first account while the child is blocked. Reloading
        // before lock acquisition would leave the child with an empty stale
        // snapshot and deterministically erase this account after release.
        let mut first = CredentialsStore::default();
        first.insert_resolved("claude/first".into(), fake_credential("first"));
        write_credentials_atomic(&path, &first).expect("write first credential under lock");
        drop(guard);

        let status = wait_for_child(&mut child, std::time::Duration::from_secs(5));
        let mut stored = load_credentials_strict(&path).expect("load serialized mutations");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(status.success(), "second mutation process must succeed");
        assert!(
            !entered_while_locked,
            "the second process entered its mutation while the first held flock"
        );
        assert!(stored.get_mut_resolved("claude/first").is_some());
        assert!(stored.get_mut_resolved("claude/second").is_some());
    }

    #[test]
    #[cfg(unix)]
    fn credential_mutation_lock_is_released_when_owner_process_exits() {
        let dir = temp_dir("credential-mutation-crash-release");
        let path = dir.join("credentials.json");
        let first_started = dir.join("first-started");
        let first_entered = dir.join("first-entered");
        let mut exiting = spawn_credential_mutation_helper(
            &path,
            "exit-while-locked",
            "unused",
            &first_started,
            &first_entered,
        );
        wait_for_file(&first_entered, std::time::Duration::from_secs(5));
        let exited = wait_for_child(&mut exiting, std::time::Duration::from_secs(5));
        assert_eq!(
            exited.code(),
            Some(86),
            "helper must exit while owning flock"
        );

        let second_started = dir.join("second-started");
        let second_entered = dir.join("second-entered");
        let mut successor = spawn_credential_mutation_helper(
            &path,
            "insert",
            "codex/successor",
            &second_started,
            &second_entered,
        );
        let succeeded = wait_for_child(&mut successor, std::time::Duration::from_secs(5));
        let mut stored = load_credentials_strict(&path).expect("load post-exit mutation");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(succeeded.success(), "successor must acquire released flock");
        assert!(stored.get_mut_resolved("codex/successor").is_some());
    }

    #[test]
    #[cfg(unix)]
    fn credential_data_and_lock_odd_inodes_refuse_without_hanging_or_mutating() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("credential-odd-inodes");
        let path = dir.join("credentials.json");
        let target = dir.join("symlink-target.json");
        let target_bytes = br#"{"accounts":{},"pools":{}}"#;
        std::fs::write(&target, target_bytes).expect("write symlink target");
        symlink(&target, &path).expect("plant credential symlink");

        let symlink_started = dir.join("symlink-started");
        let symlink_entered = dir.join("symlink-entered");
        let mut symlink_child = spawn_credential_mutation_helper(
            &path,
            "insert",
            "claude/symlink",
            &symlink_started,
            &symlink_entered,
        );
        let symlink_status = wait_for_child(&mut symlink_child, std::time::Duration::from_secs(5));
        assert!(!symlink_status.success(), "credential symlink must refuse");
        assert!(
            !symlink_entered.exists(),
            "mutation closure ran after a symlink predecessor"
        );
        assert_eq!(
            std::fs::read(&target).expect("read preserved symlink target"),
            target_bytes,
            "no-follow refusal must preserve the symlink target byte-for-byte"
        );

        std::fs::remove_file(&path).expect("remove symlink");
        make_fifo(&path);
        let fifo_started = dir.join("fifo-started");
        let fifo_entered = dir.join("fifo-entered");
        let mut fifo_child = spawn_credential_mutation_helper(
            &path,
            "insert",
            "codex/fifo",
            &fifo_started,
            &fifo_entered,
        );
        let fifo_status = wait_for_child(&mut fifo_child, std::time::Duration::from_secs(5));
        assert!(
            !fifo_status.success(),
            "credential FIFO must refuse promptly"
        );
        assert!(
            !fifo_entered.exists(),
            "mutation closure ran after a FIFO predecessor"
        );

        std::fs::remove_file(&path).expect("remove credential FIFO");
        let lock_path = credential_lock_path(&path);
        std::fs::remove_file(&lock_path).expect("remove regular lock before FIFO sabotage");
        make_fifo(&lock_path);
        let lock_started = dir.join("lock-started");
        let lock_entered = dir.join("lock-entered");
        let mut lock_child = spawn_credential_mutation_helper(
            &path,
            "insert",
            "claude/lock-fifo",
            &lock_started,
            &lock_entered,
        );
        let lock_status = wait_for_child(&mut lock_child, std::time::Duration::from_secs(5));
        assert!(
            !lock_status.success(),
            "credential lock FIFO must refuse promptly"
        );
        assert!(
            !lock_entered.exists(),
            "mutation closure ran after an odd lock inode"
        );
        assert!(!path.exists(), "refused lock must not publish a store");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    #[cfg(unix)]
    fn credential_crash_prefix_reclaims_only_exact_temp_residues() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = temp_dir("credential-temp-crash-prefix");
        let path = dir.join("credentials.json");
        CredentialsStore::mutate_path(&path, |store| {
            store.insert_resolved("claude/predecessor".into(), fake_credential("predecessor"));
            Ok(())
        })
        .expect("write committed predecessor");
        let predecessor = std::fs::read(&path).expect("read predecessor");

        let legacy = legacy_credential_temp_path(&path);
        let pending = credential_temp_path(&path);
        let unrelated = dir.join("credentials.json.pending.unrelated");
        std::fs::write(&legacy, b"released-legacy-secret").expect("plant legacy residue");
        std::fs::write(&pending, b"prior-pending-secret").expect("plant pending residue");
        std::fs::write(&unrelated, b"unrelated-lookalike").expect("plant unrelated lookalike");

        let started = dir.join("crash-started");
        let entered = dir.join("crash-entered");
        let mut crashing = spawn_credential_mutation_helper(
            &path,
            "crash-after-temp-sync",
            "codex/crashed",
            &started,
            &entered,
        );
        let crashed = wait_for_child(&mut crashing, std::time::Duration::from_secs(5));
        assert_eq!(crashed.code(), Some(87), "helper must exit before rename");
        assert!(entered.exists(), "crash helper never entered the mutation");
        assert_eq!(
            std::fs::read(&path).expect("read predecessor after crash"),
            predecessor,
            "the synced-temp crash prefix must preserve the committed predecessor"
        );
        assert!(
            !legacy.exists(),
            "exact released legacy residue was not reclaimed"
        );
        assert!(
            pending.exists(),
            "crash prefix did not leave the deterministic pending inode"
        );
        assert_eq!(
            std::fs::metadata(&pending)
                .expect("pending metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "the crash residue must have been private from birth"
        );
        assert_eq!(
            std::fs::read(&unrelated).expect("read unrelated lookalike"),
            b"unrelated-lookalike",
            "bounded cleanup must not scan or remove lookalike names"
        );

        let successor_started = dir.join("successor-started");
        let successor_entered = dir.join("successor-entered");
        let mut successor = spawn_credential_mutation_helper(
            &path,
            "insert",
            "codex/successor",
            &successor_started,
            &successor_entered,
        );
        let succeeded = wait_for_child(&mut successor, std::time::Duration::from_secs(5));
        assert!(succeeded.success(), "successor did not reclaim and commit");
        assert!(
            !pending.exists(),
            "successor left the deterministic pending inode"
        );
        assert!(
            unrelated.exists(),
            "successor scanned beyond the exact cleanup set"
        );
        let mut stored = load_credentials_strict(&path).expect("load successor store");
        assert!(stored.get_mut_resolved("claude/predecessor").is_some());
        assert!(stored.get_mut_resolved("codex/successor").is_some());
        assert!(stored.get_mut_resolved("codex/crashed").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn credential_mutation_refuses_malformed_and_oversized_predecessors() {
        let dir = temp_dir("credential-mutation-bounded-read");
        let path = dir.join("credentials.json");

        for predecessor in [
            b"{ definitely-not-json".to_vec(),
            vec![b'x'; usize::try_from(CREDENTIALS_STORE_MAX_BYTES).unwrap() + 1],
        ] {
            std::fs::write(&path, &predecessor).expect("write hostile predecessor");
            let closure_ran = std::cell::Cell::new(false);
            let result = CredentialsStore::mutate_path(&path, |store| {
                closure_ran.set(true);
                store.insert_resolved("claude/new".into(), fake_credential("new"));
                Ok(())
            });
            assert!(result.is_err(), "hostile predecessor must fail explicitly");
            assert!(
                !closure_ran.get(),
                "mutation must not run on unreadable state"
            );
            assert_eq!(
                std::fs::read(&path).expect("read preserved predecessor"),
                predecessor,
                "failed strict reads must preserve the exact predecessor"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn credential_atomic_temp_failure_preserves_old_file_and_success_is_private() {
        let dir = temp_dir("credential-mutation-write-failure");
        let path = dir.join("credentials.json");
        CredentialsStore::mutate_path(&path, |store| {
            store.insert_resolved("claude/old".into(), fake_credential("old"));
            Ok(())
        })
        .expect("write initial credential store");
        let predecessor = std::fs::read(&path).expect("read initial credential store");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path)
                    .expect("credential metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "credential temp inode must be private before rename"
            );
        }

        let blocked_temp = dir.join("blocked-temp");
        std::fs::create_dir(&blocked_temp).expect("plant temp-path directory sabotage");
        let mut replacement = CredentialsStore::default();
        replacement.insert_resolved("codex/new".into(), fake_credential("new"));
        let result = write_credentials_atomic_with_temp(&path, &blocked_temp, &replacement);
        assert!(
            result.is_err(),
            "temp creation failure must remain explicit"
        );
        assert_eq!(
            std::fs::read(&path).expect("read predecessor after failed write"),
            predecessor,
            "a pre-rename write failure must not disturb the old file"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    fn try_load_exact_config_from_str(contents: &str) -> Result<Config> {
        let dir = temp_dir("config-exact");
        let path = dir.join("config.toml");
        std::fs::write(&path, contents).unwrap();
        let result = load_config(Some(&path));
        let _ = std::fs::remove_dir_all(dir);
        result
    }

    // Successful whole-config loading unconditionally reads CredentialsStore.
    // Positive profile cases therefore use the production TOML types directly;
    // only fail-fast canaries below enter the loader, before any secret access.
    #[test]
    fn provider_profiles_omitted_and_empty_default_to_none() {
        assert_eq!(
            AnthropicOauthProfileMode::default(),
            AnthropicOauthProfileMode::None
        );
        assert_eq!(
            ProviderPoolProfileConfig::default().anthropic_oauth,
            AnthropicOauthProfileMode::None
        );
        assert!(PoolsConfig::default().profiles.pools.is_empty());
        for schema_version in [1, 5] {
            for declaration in [
                "",
                "[profiles]\n",
                "[profiles.pools]\n",
                "[profiles.pools.claude]\n",
            ] {
                let raw: RawConfig =
                    toml::from_str(&format!("schema_version = {schema_version}\n{declaration}"))
                        .unwrap();
                raw.profiles.validate().unwrap();
                for pool in ["claude", "codex", "kimi", "deepseek", "unbound"] {
                    assert_eq!(
                        raw.profiles.for_pool(pool),
                        AnthropicOauthProfileMode::None,
                        "omitted profile must remain disabled for {pool}"
                    );
                }
            }
        }
    }

    #[test]
    fn provider_profiles_explicit_none_accepts_all_four_native_pools() {
        let mut text = String::from("schema_version = 5\n");
        for pool in ["claude", "codex", "kimi", "deepseek"] {
            text.push_str(&format!(
                "[profiles.pools.{pool}]\nanthropic_oauth = 'none'\n"
            ));
        }
        let raw: RawConfig = toml::from_str(&text).unwrap();
        raw.profiles.validate().unwrap();
        assert_eq!(raw.profiles.pools.len(), 4);
        for pool in ["claude", "codex", "kimi", "deepseek"] {
            assert_eq!(
                raw.profiles.pools[pool].anthropic_oauth,
                AnthropicOauthProfileMode::None
            );
            assert_eq!(raw.profiles.for_pool(pool), AnthropicOauthProfileMode::None);
        }
        assert_eq!(
            serde_json::to_value(AnthropicOauthProfileMode::None).unwrap(),
            serde_json::json!("none")
        );
    }

    #[test]
    fn provider_profiles_reference_requires_explicit_claude_intent() {
        for schema_version in [1, 5] {
            let raw: RawConfig = toml::from_str(&format!(
                "schema_version = {schema_version}\n[profiles.pools.claude]\nanthropic_oauth = 'reference'\n"
            ))
            .unwrap();
            raw.profiles.validate().unwrap();
            assert_eq!(
                raw.profiles.pools["claude"].anthropic_oauth,
                AnthropicOauthProfileMode::Reference
            );
            assert_eq!(
                raw.profiles.for_pool("claude"),
                AnthropicOauthProfileMode::Reference
            );
            for pool in [
                "codex",
                "kimi",
                "deepseek",
                "reserved-anthropic-api",
                "reserved-openai-api",
                "anthropic",
                "Claude",
                "claude-sonnet-4-6",
                "unbound",
            ] {
                assert_eq!(
                    raw.profiles.for_pool(pool),
                    AnthropicOauthProfileMode::None,
                    "profile lookup must not infer Claude from {pool}"
                );
            }
        }
        assert_eq!(
            serde_json::to_value(AnthropicOauthProfileMode::Reference).unwrap(),
            serde_json::json!("reference")
        );
    }

    #[test]
    fn provider_profiles_reject_invalid_modes_and_types() {
        for mode in [
            "'ref'",
            "'Reference'",
            "'None'",
            "'reference '",
            "'enabled'",
            "true",
            "false",
            "0",
            "1.0",
            "[]",
            "{}",
        ] {
            let text = format!("[profiles.pools.claude]\nanthropic_oauth = {mode}\n");
            let error = toml::from_str::<RawConfig>(&text)
                .expect_err("only the exact none/reference strings are valid");
            assert!(
                error.to_string().contains("anthropic_oauth"),
                "invalid profile mode must fail at its own field: {error}"
            );
        }
        for text in [
            "profiles = true\n",
            "[profiles]\npools = false\n",
            "[profiles.pools]\nclaude = 'reference'\n",
        ] {
            toml::from_str::<RawConfig>(text)
                .expect_err("profile containers must be tables, not scalar shortcuts");
        }
    }

    #[test]
    fn provider_profiles_reject_unknown_fields_at_every_record_level() {
        for declaration in [
            "[profiles]\nunknown = true\n",
            "[profiles]\nanthropic_oauth = 'reference'\n",
            "[profiles]\nprovider = 'anthropic'\n",
            "[profiles.pools.claude]\nunknown = true\n",
            "[profiles.pools.claude]\nprovider = 'anthropic'\n",
            "[profiles.pools.claude]\nmodel = 'claude-sonnet-4-6'\n",
            "[profiles.pools.claude]\nenabled = true\n",
            "[profiles.pools.claude.auth]\nkind = 'oauth'\n",
        ] {
            let error = toml::from_str::<RawConfig>(declaration)
                .expect_err("the permissive root must not weaken strict profile records");
            assert!(
                error.to_string().contains("unknown field"),
                "expected a strict profile-field refusal: {error}"
            );
        }
        toml::from_str::<RawConfig>("unrelated_root_key = true\n")
            .expect("the existing root compatibility contract remains permissive");
    }

    #[test]
    fn native_inference_account_confirmation_uses_registered_bounds() {
        let (default, (min, max)) = account_connect_confirmation_limits();
        assert_eq!((default, min, max), (120, 10, 600));
        for value in [min, max] {
            let text = format!("[account.connect]\nconfirmation_ttl_s = {value}\n");
            let raw: RawInference = toml::from_str(&text).unwrap();
            let resolved = resolve_inference(Some(&raw)).unwrap();
            assert_eq!(resolved.account_connect_confirmation_ttl_s, value);
        }
        for value in [min - 1, max + 1] {
            let text = format!("[account.connect]\nconfirmation_ttl_s = {value}\n");
            let raw: RawInference = toml::from_str(&text).unwrap();
            let error = resolve_inference(Some(&raw)).unwrap_err();
            assert!(error.to_string().contains("confirmation_ttl_s"));
        }
        let raw: RawInference = toml::from_str("[account.connect]\n").unwrap();
        let resolved = resolve_inference(Some(&raw)).unwrap();
        assert_eq!(resolved.account_connect_confirmation_ttl_s, default);
    }

    #[test]
    fn team_usage_bounds_parse_and_refuse_unknown_settings_without_clamping() {
        let raw: RawInferenceUsage =
            toml::from_str("team_window_max = 3600\nallocation_meter = 'five_hour'\n").unwrap();
        let limits = resolve_inference_usage(Some(&raw)).unwrap();
        assert_eq!(limits.window_max_seconds, 3600);
        assert_eq!(limits.allocation_meter, "five_hour");
        for declaration in [
            "team_window_max = 3599",
            "team_window_max = 31622401",
            "allocation_meter = 'tokens'",
        ] {
            let raw: RawInferenceUsage = toml::from_str(declaration).unwrap();
            assert!(
                resolve_inference_usage(Some(&raw)).is_err(),
                "{declaration}"
            );
        }
        assert!(toml::from_str::<RawInferenceUsage>("team_windows_max = 3600").is_err());
    }

    /// BEY-7522 wave 1 PR 3: the root `[inference]` table. Absent means every
    /// descriptor default; each key parses; a value outside its range and an
    /// unknown key are refused naming the key, never clamped.
    #[test]
    fn the_inference_table_defaults_parses_and_refuses_out_of_range() {
        let dir = temp_dir("config-inference-table");
        let path = dir.join("config.toml");
        let base = "schema_version = 4\n[pools.claude]\nport = 8082\n\
                    [[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                    credential_source = \"throttle_store\"\ncredential_id = \"main\"\n";
        let absent = load_config_text(&path, base).expect("no [inference] table resolves");
        assert_eq!(absent.inference(), &InferenceConfig::default());
        assert!(absent.inference().native_route);
        assert_eq!(absent.inference().reasoning_block_retention_secs, 604_800);

        let table = "[inference]\nnative_route = false\nsocket_path = \"/run/h/s.sock\"\n\
                     allowed_peer_uids = [1001]\nreasoning_block_retention = 3600\n\
                     reasoning_block_max_bytes = 1048576\nreasoning_blocks_max_count = 7\n";
        let set = load_config_text(&path, &format!("{base}{table}")).expect("the table resolves");
        let inference = set.inference();
        assert!(!inference.native_route);
        assert_eq!(
            inference.socket_path.as_deref(),
            Some(Path::new("/run/h/s.sock"))
        );
        assert_eq!(inference.allowed_peer_uids, vec![1001]);
        let limits = inference.custody_limits();
        assert_eq!(limits.retention_ms, 3_600_000);
        assert_eq!(limits.max_bytes, 1_048_576);
        assert_eq!(limits.max_count, 7);
        // Team wave PR 7: unset means not a team member, and the signer's
        // lease and the client journal take their descriptor defaults.
        assert_eq!(inference.remote_server, None);
        assert_eq!(inference.session_lease_secs, 300);
        assert_eq!(inference.client_journal_retention_secs, 604_800);
        let member = "[inference.remote]\nserver = \"https://team.example.test\"\n\
                      [inference.identity]\nsession_lease = 30\n\
                      [inference.client]\njournal_retention = 86400\n";
        let joined =
            load_config_text(&path, &format!("{base}{member}")).expect("the subtables resolve");
        assert_eq!(
            joined.inference().remote_server.as_deref(),
            Some("https://team.example.test")
        );
        assert_eq!(joined.inference().session_lease_secs, 30);
        assert_eq!(joined.inference().client_journal_retention_secs, 86_400);
        // Team wave PR 5: `[inference.remote]` is off by default and parses.
        assert_eq!(inference.remote, RemoteInferenceConfig::default());
        assert!(!inference.remote.enabled);
        let remote = "[inference.remote]\nenabled = true\nforward_peer_uid = 33\n\
                      public_base_url = \"https://team.example\"\n\
                      socket_path = \"/var/lib/hyper/run/hv-inferenced/remote.sock\"\n\
                      introspection_timeout = 2000\nsettings_poll_interval = 5\n\
                      settings_timeout = 1000\nreplay_keys_max = 16\n\
                      replay_jtis_per_key_max = 16\ncampaign_cap_micro_usd = 250000000\n";
        let set = load_config_text(&path, &format!("{base}{remote}")).expect("the table resolves");
        let remote = &set.inference().remote;
        assert!(remote.enabled);
        assert_eq!(remote.forward_peer_uid, Some(33));
        assert_eq!(
            remote.public_base_url.as_deref(),
            Some("https://team.example")
        );
        assert_eq!(remote.introspection_timeout_ms, 2_000);
        assert_eq!(remote.settings_poll_interval_secs, 5);
        assert_eq!(remote.settings_timeout_ms, 1_000);
        assert_eq!(remote.replay_keys_max, 16);
        assert_eq!(remote.replay_jtis_per_key_max, 16);
        // VIBE-3730: the campaign cap has no default; it is set or absent.
        assert_eq!(remote.campaign_cap_micro_usd, Some(250_000_000));
        assert_eq!(inference.remote.campaign_cap_micro_usd, None);
        assert!(is_public_origin("https://team.example:8443"));
        assert!(!is_public_origin("https://user@team.example"));
        assert!(!is_public_origin("https://team.example?x=1"));
        assert!(!is_public_origin("https://"));

        for (table, key) in [
            (
                "[inference]\nreasoning_block_retention = 59\n",
                "reasoning_block_retention",
            ),
            (
                "[inference]\nreasoning_block_max_bytes = 1\n",
                "reasoning_block_max_bytes",
            ),
            (
                "[inference]\nreasoning_blocks_max_count = 0\n",
                "reasoning_blocks_max_count",
            ),
            (
                "[inference]\nsocket_path = \"relative.sock\"\n",
                "socket_path",
            ),
            ("[inference]\nnative_routes = true\n", "native_routes"),
            (
                "[inference.identity]\nsession_lease = 29\n",
                "identity.session_lease",
            ),
            (
                "[inference.identity]\nsession_lease = 3601\n",
                "identity.session_lease",
            ),
            (
                "[inference.client]\njournal_retention = 86399\n",
                "client.journal_retention",
            ),
            ("[inference.remote]\nserver = \"\"\n", "remote.server"),
            ("[inference.remote]\nhost = \"x\"\n", "host"),
            (
                "[inference.remote]\nintrospection_timeout = 999\n",
                "introspection_timeout",
            ),
            (
                "[inference.remote]\nreplay_jtis_per_key_max = 70000\n",
                "replay_jtis_per_key_max",
            ),
            (
                "[inference.remote]\ncampaign_cap_micro_usd = 0\n",
                "campaign_cap_micro_usd",
            ),
            (
                "[inference.remote]\ncampaign_cap_micro_usd = 1000000000001\n",
                "campaign_cap_micro_usd",
            ),
            (
                "[inference.remote]\npublic_base_url = \"http://team.example\"\n",
                "public_base_url",
            ),
            (
                "[inference.remote]\npublic_base_url = \"https://team.example/hv\"\n",
                "public_base_url",
            ),
            (
                "[inference.remote]\nenabled = true\nforward_peer_uid = 33\n",
                "public_base_url",
            ),
            (
                "[inference.remote]\nenabled = true\npublic_base_url = \"https://team.example\"\n",
                "forward_peer_uid",
            ),
            (
                "[inference.remote]\nsocket_path = \"remote.sock\"\n",
                "socket_path",
            ),
            ("[inference.remote]\nenable = true\n", "enable"),
        ] {
            let error = load_config_text(&path, &format!("{base}{table}"))
                .expect_err("the loader refuses the value");
            assert!(
                format!("{error:#}").contains(key),
                "the refusal names {key}: {error:#}"
            );
        }
    }

    /// SEC-10 (D9): the root `[router]` table. Absent ⇒ `advisory_estimates`
    /// is `false`; `advisory_estimates = true` resolves to `true`; the table is
    /// strict, so an unknown key under `[router]` is refused naming the key,
    /// while the root stays permissive. SABOTAGE: drop `deny_unknown_fields`
    /// on `RawRouter` → the refusal arms turn red.
    #[test]
    fn the_router_table_is_absent_by_default_and_parses_advisory_estimates() {
        let dir = temp_dir("config-router-table");
        let path = dir.join("config.toml");
        let base = "schema_version = 4\n[pools.claude]\nport = 8082\n\
                    [[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                    credential_source = \"throttle_store\"\ncredential_id = \"main\"\n";

        assert!(!RouterConfig::default().advisory_estimates);
        let absent = load_config_text(&path, base).expect("no [router] table resolves");
        assert_eq!(
            absent.router(),
            &RouterConfig {
                advisory_estimates: false
            },
            "an absent [router] table never consumes an advisory estimate"
        );
        for (table, expected) in [
            ("[router]\n", false),
            ("[router]\nadvisory_estimates = false\n", false),
            ("[router]\nadvisory_estimates = true\n", true),
        ] {
            let resolved = load_config_text(&path, &format!("{base}{table}"))
                .unwrap_or_else(|error| panic!("{table:?} resolves: {error:#}"));
            assert_eq!(resolved.router().advisory_estimates, expected, "{table:?}");
        }

        for (table, key) in [
            ("[router]\nadvisory_estimate = true\n", "advisory_estimate"),
            (
                "[router]\nrouting_strategy = 'optimal'\n",
                "routing_strategy",
            ),
            ("[router]\nadvisory_weight = 0.5\n", "advisory_weight"),
        ] {
            let error =
                toml::from_str::<RawConfig>(table).expect_err("an unknown [router] key is refused");
            let message = error.to_string();
            assert!(
                message.contains("unknown field") && message.contains(key),
                "the refusal names the unknown key {key}: {message}"
            );
            let resolved = load_config_text(&path, &format!("{base}{table}"))
                .expect_err("the loader refuses the unknown [router] key too");
            assert!(
                format!("{resolved:#}").contains(key),
                "the loader's refusal names {key}: {resolved:#}"
            );
        }
        for table in [
            "router = true\n",
            "[router]\nadvisory_estimates = 'yes'\n",
            "[router]\nadvisory_estimates = 1\n",
        ] {
            toml::from_str::<RawConfig>(table)
                .expect_err("[router] is a table and advisory_estimates a boolean");
        }
        toml::from_str::<RawConfig>("unrelated_root_key = true\n[router]\n")
            .expect("the root stays permissive beside a strict [router]");

        let _ = std::fs::remove_dir_all(dir);
    }

    /// VIBE-3641 R2: a key in a table that decides money is refused by name
    /// when this service does not know it. Before, a misspelt overflow budget,
    /// classifier limit or account budget was dropped without a word and its
    /// default applied. Each arm also loads the correctly spelt key, so the
    /// refusal is the key's and nothing else's. SABOTAGE: drop
    /// `deny_unknown_fields` on `RawApiOverflow`, `RawClassifier` or
    /// `RawAccount` and that arm turns red.
    #[test]
    fn a_mistyped_key_in_a_table_that_decides_money_is_refused_by_name() {
        let dir = temp_dir("config-money-table-keys");
        let path = dir.join("config.toml");
        let base = "schema_version = 4\n[pools.claude]\nport = 8082\n\
                    [[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                    credential_source = \"throttle_store\"\ncredential_id = \"main\"\n";
        for (spelt, mistyped, key) in [
            (
                "[pools.claude.overflow]\ndaily_budget_usd = 5.0\n",
                "[pools.claude.overflow]\ndaily_budget_us = 5.0\n",
                "daily_budget_us",
            ),
            (
                "[classifier]\nmax_rpm = 30\n",
                "[classifier]\nmax_rmp = 30\n",
                "max_rmp",
            ),
            (
                "fable_credit_budget_usd = 5.0\n",
                "fable_credit_budget_us = 5.0\n",
                "fable_credit_budget_us",
            ),
        ] {
            load_config_text(&path, &format!("{base}{spelt}"))
                .unwrap_or_else(|error| panic!("the spelt key loads: {spelt:?}: {error:#}"));
            let error = load_config_text(&path, &format!("{base}{mistyped}"))
                .expect_err("a mistyped key in a money table is refused, not dropped");
            let message = format!("{error:#}");
            assert!(
                message.contains("unknown field") && message.contains(key),
                "the refusal names the unknown key {key}: {message}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// VIBE-3641 R3: an account's provider word this service does not know is
    /// refused naming the account and the word. Before, an unknown word became
    /// the default provider (Anthropic) without a word, so under
    /// `[pools.claude]` a misspelt provider served as the default. The
    /// accepted spellings (case folding and aliases) still load. SABOTAGE:
    /// return the alias-aware parse's default for an unknown word and the
    /// refusal arms turn red.
    #[test]
    fn an_unknown_provider_word_is_refused_naming_the_account_and_the_word() {
        let dir = temp_dir("config-provider-word");
        let path = dir.join("config.toml");
        let account = |pool: &str, provider: &str| {
            let port = if pool == "codex" { 8083 } else { 8082 };
            format!(
                "schema_version = 4\n[pools.{pool}]\nport = {port}\n\
                 [[pools.{pool}.accounts]]\nname = \"main\"\nprovider = \"{provider}\"\n\
                 credential_source = \"throttle_store\"\ncredential_id = \"main\"\n"
            )
        };
        for (pool, provider) in [("claude", "ANTHROPIC"), ("codex", "codex")] {
            load_config_text(&path, &account(pool, provider)).unwrap_or_else(|error| {
                panic!("an accepted spelling loads: {pool} {provider}: {error:#}")
            });
        }
        for (pool, provider) in [("claude", "antropic"), ("codex", "opneai")] {
            let error = load_config_text(&path, &account(pool, provider))
                .expect_err("an unknown provider word is refused, not defaulted");
            let message = format!("{error:#}");
            assert!(
                message.contains("'main'") && message.contains(&format!("'{provider}'")),
                "the refusal names the account and the word {provider}: {message}"
            );
            assert!(
                message.contains("unknown provider"),
                "the refusal says the word is unknown, not only that the pool refuses it: {message}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// VIBE-3641 R4: a routing word this service does not know is refused
    /// naming the key and the word. Before, an unknown word under
    /// `[pools.<pool>]` or `[server]` became the default (maximus) without a
    /// word. The accepted words still load. SABOTAGE: map an unknown word to
    /// the default again and the refusal arms turn red.
    #[test]
    fn an_unknown_routing_word_is_refused_naming_the_key_and_the_word() {
        let dir = temp_dir("config-routing-word");
        let path = dir.join("config.toml");
        let config = |server: &str, pool: &str| {
            format!(
                "schema_version = 4\n[server]\nhost = \"127.0.0.1\"\n{server}\
                 [pools.claude]\nport = 8082\n{pool}\
                 [[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                 credential_source = \"throttle_store\"\ncredential_id = \"main\"\n"
            )
        };
        let resolved = load_config_text(&path, &config("", "routing_strategy = \"round-robin\"\n"))
            .unwrap_or_else(|error| panic!("an accepted routing word loads: {error:#}"));
        assert_eq!(resolved.server.routing_strategy, RoutingStrategy::Carousel);
        load_config_text(&path, &config("routing_strategy = \"stagger\"\n", ""))
            .unwrap_or_else(|error| panic!("an accepted [server] routing word loads: {error:#}"));
        for (server, pool, key) in [
            (
                "",
                "routing_strategy = \"maximun\"\n",
                "pools.claude.routing_strategy",
            ),
            (
                "routing_strategy = \"maximun\"\n",
                "",
                "server.routing_strategy",
            ),
        ] {
            let error = load_config_text(&path, &config(server, pool))
                .expect_err("an unknown routing word is refused, not defaulted");
            let message = format!("{error:#}");
            assert!(
                message.contains(key) && message.contains("'maximun'"),
                "the refusal names {key} and the word: {message}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// VIBE-3641 follow-on (1), rocket-review's read (Q3): the refusal record's
    /// reason is outside text a reader beside the service carries, so it is
    /// one line and bounded to the contract's ShortText bytes, cut at a
    /// character boundary, however long the loader's message is. A cut reason
    /// ends with the truncation mark `…`, counted inside the bound, so it never
    /// reads as whole (rocket-ux-mockup); a whole one carries no mark.
    #[test]
    fn a_refused_configurations_reason_is_one_bounded_line() {
        let long = format!("{}\n{}", "\u{e9}".repeat(3000), "tail");
        let error = anyhow::anyhow!("{long}");
        let refusal = ConfigRefusal::of_text(Path::new("/c/config.toml"), None, &error);
        assert!(
            refusal.reason.len() <= hv_contracts::ident::TEXT_MAX_BYTES
                && !refusal.reason.contains('\n')
                && refusal.reason.starts_with('\u{e9}')
                && refusal.reason.ends_with('\u{2026}'),
            "OBSERVED a reason of {} bytes (newline {}, ending {:?}); EXPECTED one line within {} bytes, ending with the truncation mark",
            refusal.reason.len(),
            refusal.reason.contains('\n'),
            refusal.reason.chars().last(),
            hv_contracts::ident::TEXT_MAX_BYTES
        );
        assert_eq!(refusal.line, None);
        // A reason within the bound is whole and carries no mark.
        let short = ConfigRefusal::of_text(
            Path::new("/c/config.toml"),
            None,
            &anyhow::anyhow!("unknown field `x`"),
        );
        assert_eq!(short.reason, "unknown field `x`");
    }

    /// The configuration refusal's values (coordinator's row, 23 Nov; the
    /// residual class C of VIBE-3641 follow-on (1)): a full configuration the
    /// loader takes, the leaves of its file walked in order.
    const REFUSAL_FIXTURE: &str = "schema_version = 4\n\
        \n\
        [server]\n\
        host = \"127.0.0.1\"\n\
        control_port = 19581\n\
        telemetry = false\n\
        health_check_enabled = false\n\
        \n\
        [classifier]\n\
        enabled = false\n\
        \n\
        [inference]\n\
        socket_path = \"/run/hv-refusal-census/inference.sock\"\n\
        \n\
        [pools.claude]\n\
        port = 18582\n\
        routing_strategy = \"reaper\"\n\
        \n\
        [[pools.claude.accounts]]\n\
        name = \"main\"\n\
        provider = \"anthropic\"\n\
        credential_source = \"throttle_store\"\n\
        credential_id = \"main\"\n\
        upstream_url = \"https://api.anthropic.com\"\n\
        model = \"claude-sonnet-4-6\"\n";

    /// A value a person might paste into the wrong field: it must never come
    /// back in the refusal record.
    const PLANTED_VALUE: &str = "sk-ant-api03-PLANTEDvalue0123456789abcdefABCDEF";

    /// One step of a path to a leaf of a TOML document.
    #[derive(Clone, Debug)]
    enum LeafStep {
        Key(String),
        Index(usize),
    }

    fn refusal_leaves(
        item: &toml_edit::Item,
        at: &mut Vec<LeafStep>,
        out: &mut Vec<Vec<LeafStep>>,
    ) {
        match item {
            toml_edit::Item::Table(table) => {
                for (key, item) in table.iter() {
                    at.push(LeafStep::Key(key.to_owned()));
                    refusal_leaves(item, at, out);
                    at.pop();
                }
            }
            toml_edit::Item::ArrayOfTables(array) => {
                for (index, table) in array.iter().enumerate() {
                    at.push(LeafStep::Index(index));
                    for (key, item) in table.iter() {
                        at.push(LeafStep::Key(key.to_owned()));
                        refusal_leaves(item, at, out);
                        at.pop();
                    }
                    at.pop();
                }
            }
            toml_edit::Item::Value(_) => out.push(at.clone()),
            toml_edit::Item::None => {}
        }
    }

    fn plant_refusal_leaf(item: &mut toml_edit::Item, at: &[LeafStep], planted: &str) {
        match at {
            [] => *item = toml_edit::value(planted),
            [LeafStep::Key(key), rest @ ..] => {
                plant_refusal_leaf(&mut item[key.as_str()], rest, planted)
            }
            [LeafStep::Index(index), LeafStep::Key(key), rest @ ..] => {
                let table = item
                    .as_array_of_tables_mut()
                    .and_then(|array| array.get_mut(*index))
                    .expect("the leaf's table is in the fixture");
                plant_refusal_leaf(&mut table[key.as_str()], rest, planted)
            }
            [LeafStep::Index(_), ..] => panic!("an index is followed by a key"),
        }
    }

    fn leaf_name(at: &[LeafStep]) -> String {
        at.iter()
            .map(|step| match step {
                LeafStep::Key(key) => key.clone(),
                LeafStep::Index(index) => format!("[{index}]"),
            })
            .collect::<Vec<_>>()
            .join(".")
    }

    /// The refusal of `text` as the loader and the record say it.
    fn refusal_of(path: &Path, text: &str) -> Option<ConfigRefusal> {
        load_config_text(path, text)
            .err()
            .map(|error| ConfigRefusal::of_text(path, Some(text), &error))
    }

    /// The line of `text` that holds `needle` first.
    fn line_holding(text: &str, needle: &str) -> usize {
        text.lines()
            .position(|line| line.contains(needle))
            .map(|index| index + 1)
            .unwrap_or_else(|| panic!("the fixture holds {needle:?}"))
    }

    /// The census (coordinator's row, rocket-review's residual class C): the
    /// refusal record leaves the process (the model service's last log line
    /// and status Details), so it repeats no value of the file. Every leaf of
    /// a full configuration is planted in turn with a pasted secret, as a
    /// string and inside a URL's user part; whenever the loader refuses, the
    /// record holds neither. Leaves the loader takes as they are count as
    /// loads; the census fails if nothing refused, so it never passes empty.
    /// Every leaf whose reason is the fallback sentence is printed, so the
    /// table of reworded sentences can grow by name.
    #[test]
    fn a_refused_configurations_record_repeats_no_value_of_the_file() {
        let dir = temp_dir("config-refusal-census");
        let path = dir.join("config.toml");
        load_config_text(&path, REFUSAL_FIXTURE)
            .unwrap_or_else(|error| panic!("the census fixture loads: {error:#}"));
        let document: toml_edit::DocumentMut = REFUSAL_FIXTURE.parse().unwrap();
        let mut leaves = Vec::new();
        refusal_leaves(document.as_item(), &mut Vec::new(), &mut leaves);
        let in_url = format!("https://user:{PLANTED_VALUE}@example.com/v1");
        let (mut refused, mut loaded) = (0, 0);
        let mut leaked = Vec::new();
        let mut fallback = Vec::new();
        let mut wordless = Vec::new();
        let mut unread = Vec::new();
        for leaf in &leaves {
            for planted in [PLANTED_VALUE, in_url.as_str()] {
                let mut document = document.clone();
                plant_refusal_leaf(document.as_item_mut(), leaf, planted);
                let text = document.to_string();
                let Some(refusal) = refusal_of(&path, &text) else {
                    loaded += 1;
                    continue;
                };
                refused += 1;
                let record = refusal.record().to_string();
                if record.contains(PLANTED_VALUE) || record.contains("PLANTED") {
                    leaked.push(format!("{} = {planted:?}: {record}", leaf_name(leaf)));
                }
                // Every refusal says something a person can read (the
                // coordinator's ruling on VIBE-3798): its reason is not
                // empty and begins with a character that is drawn.
                if !refusal
                    .reason
                    .chars()
                    .next()
                    .is_some_and(hv_contracts::ident::is_drawable_char)
                {
                    wordless.push(format!("{}: {:?}", leaf_name(leaf), refusal.reason));
                }
                // The line the service prints is the shared definition's,
                // and the shared reader takes it back whole.
                let line = refusal.to_line();
                let read =
                    hv_contracts::installation::config_refusal::ConfigRefusal::from_line(&line);
                if read.as_ref() != Some(&refusal.shared()) || line != former_line(&refusal) {
                    unread.push(format!("{}: {line}", leaf_name(leaf)));
                }
                if refusal
                    .reason
                    .ends_with("holds a value the model service can't use.")
                    || refusal.reason == "A value in this file can't be used by the model service."
                {
                    fallback.push(format!("{}: {}", leaf_name(leaf), refusal.reason));
                }
            }
        }
        println!(
            "observed census: {} leaves, {refused} refusals, {loaded} loads, {} on the fallback sentence",
            leaves.len(),
            fallback.len()
        );
        for line in &fallback {
            println!("observed fallback: {line}");
        }
        assert!(
            refused > 0,
            "OBSERVED no refusal in the census; EXPECTED some leaf refused"
        );
        // The fallback is a detector of its own (a sentence no table row
        // rewords): the census must reach it, or it proves only the table.
        assert!(
            !fallback.is_empty(),
            "OBSERVED no leaf on the fallback sentence; EXPECTED the inference socket path's refusal there"
        );
        assert!(
            leaked.is_empty(),
            "OBSERVED {} refusal records repeating the planted value:\n{}",
            leaked.len(),
            leaked.join("\n")
        );
        assert!(
            wordless.is_empty(),
            "OBSERVED {} refusals whose reason is empty or begins with a character that is not \
             drawn:\n{}",
            wordless.len(),
            wordless.join("\n")
        );
        assert!(
            unread.is_empty(),
            "OBSERVED {} refusal lines the shared reader does not take back whole, or that differ \
             from the bytes printed before the shared definition:\n{}",
            unread.len(),
            unread.join("\n")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The line as the model service printed it before the shared
    /// definition (VIBE-3641 follow-on (1)): its own prefix and the record
    /// built member by member. The census holds the shared line to these
    /// bytes for every refusal it meets.
    fn former_line(refusal: &ConfigRefusal) -> String {
        format!(
            "hv-inferenced configuration refused {}",
            serde_json::json!({
                "path": refusal.path.to_string_lossy(),
                "line": refusal.line,
                "reason": refusal.reason,
            })
        )
    }

    /// VIBE-3798, the path carried exactly: the loader's record names the
    /// refused file by its own bytes. A path with a byte that is no text is
    /// given back exactly by the shared reader, beside its lossy text; a
    /// path that is text prints as every build before printed it, with no
    /// second member (the control).
    #[cfg(unix)]
    #[test]
    fn the_refusal_record_carries_a_path_that_is_no_text_by_its_own_bytes() {
        use hv_contracts::installation::config_refusal::ConfigRefusal as SharedRefusal;
        use std::os::unix::ffi::OsStrExt as _;
        let stray: &[u8] = b"/srv/h\xffx/config/throttle/config.toml";
        let refusal = ConfigRefusal {
            path: PathBuf::from(std::ffi::OsStr::from_bytes(stray)),
            line: Some(6),
            reason: "the key `a` is not known".to_owned(),
        };
        let line = refusal.to_line();
        let read = SharedRefusal::from_line(&line).expect("the line reads");
        assert_eq!(
            read.exact_path().as_deref(),
            Some(stray),
            "OBSERVED the path the reader gives back for {line}; EXPECTED the file's own bytes"
        );
        assert_eq!(read.path_bytes(), stray);
        assert_eq!(
            read.path_text(),
            "/srv/h\u{fffd}x/config/throttle/config.toml",
            "the text beside it is the lossy one a person reads in the log"
        );

        let text = ConfigRefusal {
            path: PathBuf::from("/srv/h\\x/config/throttle/config.toml"),
            line: Some(6),
            reason: "the key `a` is not known".to_owned(),
        };
        let read = SharedRefusal::from_line(&text.to_line()).expect("the line reads");
        assert_eq!(read.exact_path(), None, "a text path has no second member");
        assert_eq!(text.to_line(), former_line(&text));
        assert!(!text.to_line().contains("path_hex"));
    }

    /// The shared record's text refuses a NUL and more than its bound of
    /// bytes. No record of this loader has either (a path cannot hold a NUL;
    /// a reason is drawn on one line within a smaller bound). Were one to
    /// occur, the line is still printed and the shared reader takes it: the
    /// NUL is taken out, and a longer text is cut at a character boundary.
    #[test]
    fn a_refusal_with_a_nul_or_an_overlong_text_still_prints_a_line_the_shared_reader_takes() {
        use hv_contracts::installation::config_refusal::{
            ConfigRefusal as SharedRefusal, REFUSAL_TEXT_MAX_BYTES,
        };
        let with_nul = ConfigRefusal {
            path: PathBuf::from("/etc/hv/config.toml"),
            line: Some(7),
            reason: "the key `a\0b` is not known".to_owned(),
        };
        let read = SharedRefusal::from_line(&with_nul.to_line()).expect("the line reads");
        assert_eq!(read.reason.as_str(), "the key `ab` is not known");
        assert_eq!(read.line, Some(7));
        assert_eq!(read.path_text(), "/etc/hv/config.toml");

        // Two-byte characters, one byte past the bound: the cut falls on a
        // character boundary, so the text is one byte short of the bound.
        let overlong = ConfigRefusal {
            path: PathBuf::from("/etc/hv/config.toml"),
            line: None,
            reason: format!("x{}", "\u{e9}".repeat(REFUSAL_TEXT_MAX_BYTES / 2)),
        };
        assert_eq!(overlong.reason.len(), REFUSAL_TEXT_MAX_BYTES + 1);
        let read = SharedRefusal::from_line(&overlong.to_line()).expect("the line reads");
        assert_eq!(read.reason.as_str().len(), REFUSAL_TEXT_MAX_BYTES - 1);
        assert!(overlong.reason.starts_with(read.reason.as_str()));
        assert_eq!(read.line, None);

        // The control: a text with neither is carried whole.
        let plain = ConfigRefusal {
            path: PathBuf::from("/etc/hv/config.toml"),
            line: Some(1),
            reason: "the key `a` is not known".to_owned(),
        };
        assert_eq!(plain.shared().reason.as_str(), plain.reason);
        assert_eq!(plain.to_line(), former_line(&plain));
    }

    /// A path the shared record refuses, one with a NUL or one over its
    /// bound, is still said: as its text, without the NUL and cut at the
    /// bound, as every build before said it. Beside them the control: a
    /// path at the bound is carried whole.
    #[test]
    fn a_path_the_shared_record_refuses_is_still_said_as_its_cut_text() {
        use hv_contracts::installation::config_refusal::{
            ConfigRefusal as SharedRefusal, REFUSAL_TEXT_MAX_BYTES,
        };
        let with_nul = ConfigRefusal {
            path: PathBuf::from("/etc/hv/con\0fig.toml"),
            line: Some(7),
            reason: "the key `a` is not known".to_owned(),
        };
        let read = SharedRefusal::from_line(&with_nul.to_line()).expect("the line reads");
        assert_eq!(read.path_text(), "/etc/hv/config.toml");
        assert_eq!(read.exact_path(), None);
        assert_eq!(read.reason.as_str(), "the key `a` is not known");
        assert_eq!(read.line, Some(7));

        let at_bound = format!("/{}", "a".repeat(REFUSAL_TEXT_MAX_BYTES - 1));
        let overlong = ConfigRefusal {
            path: PathBuf::from(format!("{at_bound}b")),
            line: None,
            reason: "the key `a` is not known".to_owned(),
        };
        let read = SharedRefusal::from_line(&overlong.to_line()).expect("the line reads");
        assert_eq!(read.path_text(), at_bound);
        assert_eq!(read.reason.as_str(), "the key `a` is not known");

        // The control: a path at the bound is carried whole.
        let whole = ConfigRefusal {
            path: PathBuf::from(&at_bound),
            line: None,
            reason: "the key `a` is not known".to_owned(),
        };
        let read = SharedRefusal::from_line(&whole.to_line()).expect("the line reads");
        assert_eq!(read.path_text(), at_bound);
        assert_eq!(whole.to_line(), former_line(&whole));
    }

    /// VIBE-3816: the largest record this loader can make is within the
    /// shared definition's bound on a line and is read back whole. A path is
    /// at most 4,095 bytes here, and the two paths that cost the most bytes
    /// in the record are one of control characters (text, so six bytes a
    /// character in the record and nothing beside) and one of bytes that are
    /// no text (three bytes a byte as text and two more as its own bytes).
    /// The reason is the loader's own at its bound, of characters the record
    /// writes as two bytes each. Both lines are larger than 16 KiB, the size
    /// a reader of this line once stopped at.
    #[cfg(unix)]
    #[test]
    fn the_largest_refusal_record_the_loader_can_make_is_within_the_line_bound_and_read_back_whole()
    {
        use hv_contracts::installation::config_refusal::{
            ConfigRefusal as SharedRefusal, LINE_MAX_BYTES, REFUSAL_TEXT_MAX_BYTES,
        };
        use std::os::unix::ffi::OsStrExt as _;
        // The system's bound on a path, without its closing NUL.
        const PATH_BYTES: usize = 4095;
        let reason = drawn_on_one_line(&"\"".repeat(2 * REFUSAL_TEXT_MAX_BYTES));
        assert_eq!(
            reason.len(),
            REFUSAL_TEXT_MAX_BYTES,
            "the loader cuts a reason at the shared text bound, its mark inside it"
        );
        for (case, byte, record_bytes_a_path_byte) in [
            ("control characters", 0x01_u8, 6_usize),
            ("bytes that are no text", 0xff_u8, 5_usize),
        ] {
            let mut path = vec![b'/'];
            path.resize(PATH_BYTES, byte);
            let refusal = ConfigRefusal {
                path: PathBuf::from(std::ffi::OsStr::from_bytes(&path)),
                line: Some(usize::MAX),
                reason: reason.clone(),
            };
            let line = refusal.to_line();
            let least = record_bytes_a_path_byte * (PATH_BYTES - 1) + 2 * (reason.len() - 3);
            assert!(
                least > 16 * 1024 && line.len() >= least && line.len() <= LINE_MAX_BYTES,
                "OBSERVED a line of {} bytes for a path of {case}; EXPECTED at least {least} \
                 (the case is the large one it claims) and at most {LINE_MAX_BYTES}",
                line.len()
            );
            let read = SharedRefusal::from_line(&line).unwrap_or_else(|| {
                panic!("OBSERVED the shared reader refusing the loader's largest line ({case})")
            });
            assert_eq!(
                (
                    read.path_bytes(),
                    read.reason.as_str(),
                    read.line.map(|line| line.to_string())
                ),
                (path, reason.as_str(), Some(usize::MAX.to_string())),
                "OBSERVED (path, reason, line) read back ({case}); EXPECTED each whole"
            );
        }
    }

    /// The ruled words (rocket-ux-mockup, vibe3641 record r5 and r6): a parse
    /// refusal names the key and the kinds in TOML's words; a word outside a
    /// closed list says the list; each sentence that repeated a value is
    /// reworded whole without it; the record's line is where the value sits.
    #[test]
    fn a_refusal_names_the_key_and_the_kind_in_the_ruled_words_and_never_the_value() {
        let dir = temp_dir("config-refusal-words");
        let path = dir.join("config.toml");
        let known: Vec<String> = Provider::all().map(|p| p.to_string()).collect();
        let routing = "reaper, carousel, cushion, optimal, maximus, stagger";
        let cases: Vec<(&str, String, String, String)> = vec![
            (
                "a string in a port",
                REFUSAL_FIXTURE.replace("port = 18582", &format!("port = \"{PLANTED_VALUE}\"")),
                "`port`: expected an integer from 0 to 65535, found a string".to_owned(),
                "port = \"sk-".to_owned(),
            ),
            (
                "a boolean in a port",
                REFUSAL_FIXTURE.replace("control_port = 19581", "control_port = true"),
                "`control_port`: expected an integer from 0 to 65535, found a boolean".to_owned(),
                "control_port = ".to_owned(),
            ),
            (
                "an unknown provider",
                REFUSAL_FIXTURE.replace("provider = \"anthropic\"", &format!("provider = \"{PLANTED_VALUE}\"")),
                format!("`provider`: expected one of {}", known.join(", ")),
                "provider = ".to_owned(),
            ),
            (
                "an unknown pool routing word",
                REFUSAL_FIXTURE.replace("routing_strategy = \"reaper\"", &format!("routing_strategy = \"{PLANTED_VALUE}\"")),
                format!("`routing_strategy`: expected one of {routing}"),
                "routing_strategy = ".to_owned(),
            ),
            (
                "an unknown credential source",
                REFUSAL_FIXTURE.replace("credential_source = \"throttle_store\"", &format!("credential_source = \"{PLANTED_VALUE}\"")),
                "`credential_source`: expected one of local-store, provider-cli, env-file, website-broker, none, recorded".to_owned(),
                "credential_source = ".to_owned(),
            ),
            (
                "a URL that is not http or https",
                REFUSAL_FIXTURE.replace("https://api.anthropic.com", &format!("ftp://user:{PLANTED_VALUE}@example.com")),
                "`upstream_url`: expected an http or https URL".to_owned(),
                "upstream_url = ".to_owned(),
            ),
            (
                "a URL at the loopback",
                REFUSAL_FIXTURE.replace("https://api.anthropic.com", &format!("https://127.0.0.1/{PLANTED_VALUE}")),
                "`upstream_url`: must not point to a loopback or link-local address".to_owned(),
                "upstream_url = ".to_owned(),
            ),
            (
                "an account in a Claude pool naming another provider",
                REFUSAL_FIXTURE.replace("provider = \"anthropic\"", "provider = \"openai\""),
                "`provider`: expected anthropic or anthropic-api for an account in a Claude pool".to_owned(),
                "provider = ".to_owned(),
            ),
            (
                "a string in an unsigned 64-bit key",
                REFUSAL_FIXTURE.replace(
                    "socket_path = \"/run/hv-refusal-census/inference.sock\"\n",
                    &format!("socket_path = \"/run/hv-refusal-census/inference.sock\"\nreasoning_block_retention = \"{PLANTED_VALUE}\"\n"),
                ),
                "`reasoning_block_retention`: expected an integer of 0 or more, found a string".to_owned(),
                "reasoning_block_retention = ".to_owned(),
            ),
            (
                "a server routing word at schema 4",
                REFUSAL_FIXTURE.replace("health_check_enabled = false\n", &format!("health_check_enabled = false\nrouting_strategy = \"{PLANTED_VALUE}\"\n")),
                "`server.routing_strategy` names an unknown routing strategy. The model service's configuration is at schema version 4, where this key has no effect: each pool's routing_strategy decides. Remove it, or write one of reaper, carousel, cushion, optimal, maximus or stagger.".to_owned(),
                "routing_strategy = \"sk-".to_owned(),
            ),
        ];
        for (case, text, reason, at) in cases {
            let refusal = refusal_of(&path, &text)
                .unwrap_or_else(|| panic!("OBSERVED the {case} loaded; EXPECTED a refusal"));
            assert_eq!(refusal.reason, reason, "OBSERVED the reason for {case}");
            assert_eq!(
                refusal.line,
                Some(line_holding(&text, &at)),
                "OBSERVED line {:?} for {case}; EXPECTED the line where the value sits",
                refusal.line
            );
            let record = refusal.record().to_string();
            assert!(
                !record.contains("PLANTED") && !record.contains("'main'"),
                "OBSERVED a value of the file in the record for {case}: {record}"
            );
        }
        // The fallback: a value no reworded sentence covers. In one place it
        // names its key and its line; in several, neither.
        let relative = "relative/PLANTED.env";
        let once = format!("{REFUSAL_FIXTURE}\n[secrets]\nenv_file = \"{relative}\"\n");
        let refusal = refusal_of(&path, &once).expect("a relative secrets file is refused");
        assert_eq!(
            refusal.reason,
            "`env_file` holds a value the model service can't use."
        );
        assert_eq!(refusal.line, Some(line_holding(&once, "env_file = ")));
        let twice = once.replace(
            "model = \"claude-sonnet-4-6\"",
            &format!("model = \"{relative}\""),
        );
        let refusal = refusal_of(&path, &twice).expect("a relative secrets file is refused");
        assert_eq!(
            refusal.reason,
            "A value in this file can't be used by the model service."
        );
        assert_eq!(refusal.line, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// rocket-ux-mockup r7: serde's own expectation is never repeated. An
    /// expectation the kind table does not map, a malformed form and any
    /// other parse refusal about a key take that key's fallback; a signed
    /// 64-bit integer is "an integer"; the refusals that name only a key read
    /// as the parser said them.
    #[test]
    fn an_expectation_the_kind_table_does_not_map_takes_the_keys_fallback() {
        let fallback = "`budget` holds a value the model service can't use.";
        for message in [
            "invalid type: string \"x\", expected a decimal USD string",
            "invalid value: integer `5`, expected a decimal USD string",
            "invalid type: string \"x\"",
            "unknown variant `x`, there are no variants",
            "invalid length 2, expected a pair",
        ] {
            assert_eq!(
                reworded_parse_refusal(message, "budget").as_deref(),
                Some(fallback),
                "OBSERVED the rewording of {message:?}"
            );
        }
        assert_eq!(
            reworded_parse_refusal("invalid type: string \"x\", expected i64", "budget").as_deref(),
            Some("`budget`: expected an integer, found a string")
        );
        assert_eq!(
            reworded_parse_refusal("unknown field `x`, expected `y`", "budget"),
            None
        );
    }

    /// rocket-review's nit on VIBE-3641 follow-on (1) and rocket-ux-mockup's:
    /// the reason is drawn on one line, so a control character and a
    /// bidirectional formatting character are dropped by the shared rule
    /// (`hv_contracts::ident::is_drawable_char`), and a cut reason never ends
    /// with a space before its mark.
    #[test]
    fn a_refusal_reason_drops_undrawable_characters_and_cuts_without_a_space_before_the_mark() {
        let dir = temp_dir("config-refusal-drawable");
        let path = dir.join("config.toml");
        let text = REFUSAL_FIXTURE.replace(
            "routing_strategy = \"reaper\"\n",
            "routing_strategy = \"reaper\"\n\n[pools.claude.overflow]\nenabled = false\n\"a\\u001b\\u202eb\" = false\n",
        );
        let refusal = refusal_of(&path, &text).expect("an unknown key is refused");
        assert!(
            refusal
                .reason
                .chars()
                .all(hv_contracts::ident::is_drawable_char)
                && refusal.reason.contains("`ab`"),
            "OBSERVED {:?}; EXPECTED the key without its ESC and U+202E",
            refusal.reason
        );
        let words = "word ".repeat(2000);
        let cut = ConfigRefusal::of_text(
            Path::new("/c/config.toml"),
            None,
            &anyhow::anyhow!("{words}"),
        );
        assert!(
            cut.reason.ends_with('\u{2026}') && !cut.reason.ends_with(" \u{2026}"),
            "OBSERVED a cut ending {:?}; EXPECTED the mark straight after a word",
            cut.reason.chars().rev().take(3).collect::<String>()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// VIBE-3641 follow-on (2): at schema 2 and later `server.routing_strategy`
    /// decides nothing (each pool's own word does), so a misspelt word there
    /// is refused saying the key has no effect and can be removed, in
    /// rocket-ux-mockup's words (r1, 23 Nov). At version 1 the key decides,
    /// and today's sentence stands.
    #[test]
    fn a_misspelt_server_routing_word_says_the_key_has_no_effect_from_schema_2() {
        let dir = temp_dir("config-server-routing-no-effect");
        let path = dir.join("config.toml");
        let pooled = |version: u32, server: &str| {
            format!(
                "schema_version = {version}\n[server]\nhost = \"127.0.0.1\"\n{server}\
                 [pools.claude]\nport = 8082\n\
                 [[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                 credential_source = \"throttle_store\"\ncredential_id = \"main\"\n"
            )
        };
        for version in [2, 4] {
            let error =
                load_config_text(&path, &pooled(version, "routing_strategy = \"maximun\"\n"))
                    .expect_err("a misspelt server routing word is refused");
            let message = format!("{error:#}");
            let expected = format!(
                "server.routing_strategy names unknown routing strategy 'maximun'. The model service's configuration is at schema version {version}, where this key has no effect: each pool's routing_strategy decides. Remove it, or write one of reaper, carousel, cushion, optimal, maximus or stagger."
            );
            assert!(
                message.contains(&expected),
                "OBSERVED {message:?}; EXPECTED the no-effect sentence {expected:?}"
            );
        }
        let version_one = |server: &str| {
            format!(
                "[server]\nhost = \"127.0.0.1\"\nport = 8082\n{server}\
                 [[accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                 credential_source = \"throttle_store\"\ncredential_id = \"main\"\n"
            )
        };
        let resolved = load_config_text(&path, &version_one("routing_strategy = \"stagger\"\n"))
            .unwrap_or_else(|error| panic!("a version 1 server routing word loads: {error:#}"));
        assert_eq!(resolved.server.routing_strategy, RoutingStrategy::Stagger);
        let error = load_config_text(&path, &version_one("routing_strategy = \"maximun\"\n"))
            .expect_err("a misspelt version 1 server routing word is refused");
        let message = format!("{error:#}");
        assert!(
            message.contains("server.routing_strategy names unknown routing strategy 'maximun'; this service knows reaper, carousel, cushion, optimal, maximus and stagger")
                && !message.contains("no effect"),
            "OBSERVED {message:?}; EXPECTED today's sentence at version 1, where the key decides"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// BEY-7181: `[bridge].codex_remote_compaction_v2` is an additive,
    /// default-off boolean. Absent (or an absent `[bridge]` table) resolves to
    /// `false`; an explicit boolean is honored; a non-boolean value refuses
    /// the load instead of silently arming an unqualified capability.
    #[test]
    fn bridge_codex_remote_compaction_v2_defaults_off_and_requires_a_boolean() {
        let dir = temp_dir("config-bridge-remote-compaction");
        let path = dir.join("config.toml");
        let base = "schema_version = 4\n[pools.claude]\nport = 8082\n\
                    [[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                    credential_source = \"throttle_store\"\ncredential_id = \"main\"\n";
        assert!(!BridgeConfig::default().codex_remote_compaction_v2);
        let absent = load_config_text(&path, base).expect("no [bridge] table resolves");
        assert!(!absent.bridge.codex_remote_compaction_v2);
        for (table, expected) in [
            ("[bridge]\n", false),
            ("[bridge]\ncodex_remote_compaction_v2 = false\n", false),
            ("[bridge]\ncodex_remote_compaction_v2 = true\n", true),
        ] {
            let resolved = load_config_text(&path, &format!("{base}{table}"))
                .unwrap_or_else(|error| panic!("{table:?} resolves: {error:#}"));
            assert_eq!(
                resolved.bridge.codex_remote_compaction_v2, expected,
                "{table:?}"
            );
        }
        for table in [
            "[bridge]\ncodex_remote_compaction_v2 = 'v2'\n",
            "[bridge]\ncodex_remote_compaction_v2 = 1\n",
        ] {
            load_config_text(&path, &format!("{base}{table}"))
                .expect_err("codex_remote_compaction_v2 is a boolean");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn provider_profiles_reject_unknown_and_reserved_pools_even_when_none() {
        for pool in [
            "reserved",
            "reserved-anthropic-api",
            "reserved-openai-api",
            "legacy",
            "anthropic",
            "Claude",
            "claude-sonnet-4-6",
            "unbound-profile-pool-echo-canary",
        ] {
            for mode in ["none", "reference"] {
                let raw: RawConfig = toml::from_str(&format!(
                    "[profiles.pools.\"{pool}\"]\nanthropic_oauth = '{mode}'\n"
                ))
                .unwrap();
                let error = raw.profiles.validate().unwrap_err().to_string();
                assert_eq!(
                    error,
                    "profiles.pools contains an unsupported pool; only claude, codex, kimi, and deepseek are allowed"
                );
                assert!(
                    !error.contains(pool),
                    "unknown pool keys must not be echoed"
                );
                assert_eq!(raw.profiles.for_pool(pool), AnthropicOauthProfileMode::None);
            }
        }
    }

    #[test]
    fn provider_profiles_reject_reference_on_other_native_pools_and_lookup_stays_none() {
        for pool in ["codex", "kimi", "deepseek"] {
            let raw: RawConfig = toml::from_str(&format!(
                "[profiles.pools.{pool}]\nanthropic_oauth = 'reference'\n"
            ))
            .unwrap();
            assert_eq!(
                raw.profiles.validate().unwrap_err().to_string(),
                format!(
                    "profiles.pools.{pool}.anthropic_oauth must be none; reference is supported only for claude"
                )
            );
            assert_eq!(
                raw.profiles.for_pool(pool),
                AnthropicOauthProfileMode::None,
                "even unvalidated programmatic intent must not enable another pool"
            );
        }
    }

    #[test]
    fn provider_profiles_reject_more_than_four_pool_entries() {
        let mut text = String::new();
        for pool in ["claude", "codex", "kimi", "deepseek"] {
            text.push_str(&format!("[profiles.pools.{pool}]\n"));
        }
        let raw: RawConfig = toml::from_str(&text).unwrap();
        raw.profiles.validate().unwrap();
        assert_eq!(raw.profiles.pools.len(), 4);

        text.push_str("[profiles.pools.unbound]\n");
        let raw: RawConfig = toml::from_str(&text).unwrap();
        assert_eq!(
            raw.profiles.validate().unwrap_err().to_string(),
            "profiles.pools must contain at most 4 native pools"
        );
    }

    #[test]
    fn provider_profiles_validate_before_env_file_and_credential_resolution() {
        let root = temp_dir("provider-profiles-before-credentials");
        let path = root.join("config.toml");
        let missing_env_file = toml::Value::String(
            root.join("must-not-be-read.env")
                .to_string_lossy()
                .into_owned(),
        );
        // Never look up or change the process environment. This unique name is
        // only a reference; the missing-file canary aborts before its lookup.
        let missing_env_key = format!(
            "THROTTLE_PROFILE_TEST_MISSING_{}",
            uuid::Uuid::new_v4().simple()
        );
        for schema_version in [1, 5] {
            let account_table = if schema_version == 1 {
                "accounts"
            } else {
                "pools.claude.accounts"
            };
            let base = format!(
                r#"schema_version = {schema_version}
[secrets]
env_file = {missing_env_file}
[[{account_table}]]
name = "profile-validation-only"
provider = "anthropic"
credential_source = "env-file"
credential_id = "claude/profile-validation-only"
api_key_env = "{missing_env_key}"
"#
            );
            let control = load_config_text_with_broker(path.clone(), &base, None)
                .expect_err("the control must reach the missing env-file boundary")
                .to_string();
            assert!(control.contains("Failed to stat secrets.env_file"));

            for (pool, mode, expected) in [
                (
                    "codex",
                    "reference",
                    "profiles.pools.codex.anthropic_oauth must be none; reference is supported only for claude",
                ),
                (
                    "unbound-profile-pool-echo-canary",
                    "none",
                    "profiles.pools contains an unsupported pool; only claude, codex, kimi, and deepseek are allowed",
                ),
            ] {
                let text = format!(
                    "{base}\n[profiles.pools.{pool}]\nanthropic_oauth = '{mode}'\n"
                );
                let error = load_config_text_with_broker(path.clone(), &text, None)
                    .expect_err("invalid profile intent must fail before any secret resolution")
                    .to_string();
                assert_eq!(error, expected);
                assert!(!error.contains("secrets.env_file"));
                assert!(!error.contains(&missing_env_key));
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    fn model_catalog_declaration() -> &'static str {
        r#"
[[model_catalog.models]]
provider_id = "future.vendor_1-x"
id = "selectable/future-model"
name = "Future model"
pool = "claude"
request_model = "wire/future-model"
[model_catalog.models.limits]
context = 200000
output = 32000
input = 180000
[model_catalog.models.capabilities]
tools = true
input = ["text", "image", "audio", "video", "pdf"]
output = ["text"]
"#
    }

    fn model_catalog_uncredentialed_account() -> &'static str {
        r#"
schema_version = 5
[server]
telemetry = false
[[pools.claude.accounts]]
name = "catalog-no-credential"
provider = "anthropic"
credential_source = "none"
"#
    }

    #[test]
    fn model_catalog_loads_strict_root_declarations_without_inferred_credentials() {
        let config = try_load_exact_config_from_str(&format!(
            "{}{}",
            model_catalog_uncredentialed_account(),
            model_catalog_declaration()
        ))
        .expect("load the exact declaration without helper-injected accounts");
        assert_eq!(config.accounts.len(), 1);
        assert!(config.accounts[0].credential.is_none());
        let declaration = &config.pools.model_catalog.models[0];
        assert_eq!(declaration.provider_id, "future.vendor_1-x");
        assert_eq!(declaration.id, "selectable/future-model");
        assert!(declaration.enabled, "operator enablement defaults true");
        let snapshot = crate::model_catalog::snapshot(&config).unwrap();
        assert_eq!(snapshot.models.len(), 1);
        assert!(
            !snapshot.models[0].enabled,
            "missing credentials do not advertise a usable model"
        );
        assert_eq!(snapshot.models[0].request_model, "wire/future-model");
        assert_eq!(snapshot.models[0].capabilities.input.len(), 5);
    }

    #[test]
    fn model_catalog_config_loads_native_four_and_actual_legacy_listener_bindings() {
        let mut text = String::from(
            r#"
schema_version = 5
[server]
telemetry = false
[pools.claude]
port = 48111
[[pools.claude.accounts]]
name = "claude-catalog"
provider = "anthropic"
credential_source = "none"
[pools.codex]
port = 48112
[[pools.codex.accounts]]
name = "codex-catalog"
provider = "openai"
credential_source = "none"
[pools.kimi]
port = 48113
[[pools.kimi.accounts]]
name = "kimi-catalog"
provider = "kimi"
credential_source = "none"
[pools.deepseek]
port = 48114
daily_budget_usd = 1.0
[[pools.deepseek.accounts]]
name = "deepseek-catalog"
provider = "deepseek"
credential_source = "none"
[[accounts]]
name = "groq-catalog"
provider = "groq"
credential_source = "none"
"#,
        );
        for pool in ["claude", "codex", "kimi", "deepseek", "groq"] {
            let request_model = if pool == "kimi" {
                Provider::Kimi.default_model().to_owned()
            } else {
                format!("wire/{pool}-future")
            };
            text.push_str(
                &model_catalog_declaration()
                    .replace("pool = \"claude\"", &format!("pool = \"{pool}\""))
                    .replace(
                        "selectable/future-model",
                        &format!("selectable/{pool}-future"),
                    )
                    .replace("wire/future-model", &request_model),
            );
        }
        let config = try_load_exact_config_from_str(&text).unwrap();
        assert_eq!(config.accounts.len(), 5);
        let snapshot = crate::model_catalog::snapshot(&config).unwrap();
        assert_eq!(snapshot.models.len(), 5);
        for (pool, port) in [
            ("claude", 48111),
            ("codex", 48112),
            ("kimi", 48113),
            ("deepseek", 48114),
            ("groq", Provider::Groq.default_port()),
        ] {
            let model = snapshot
                .models
                .iter()
                .find(|model| model.pool == pool)
                .unwrap();
            assert_eq!(model.port, port);
            assert!(!model.enabled, "fixture has no credentials for {pool}");
        }
    }

    #[test]
    fn model_catalog_absence_is_empty_for_normal_and_exact_reserved_only_config() {
        for text in [
            model_catalog_uncredentialed_account(),
            reserved_capacity_v5(),
        ] {
            let config = try_load_exact_config_from_str(text).unwrap();
            assert!(
                config.pools.model_catalog.automatic,
                "absence means automatic, not opt-in"
            );
            assert_eq!(config.pools.model_catalog.refresh_interval_secs, 300);
            assert!(config.pools.model_catalog.models.is_empty());
            assert!(crate::model_catalog::snapshot(&config)
                .unwrap()
                .models
                .is_empty());
        }
        let config = try_load_exact_config_from_str(&format!(
            "{}{}",
            reserved_capacity_v5(),
            model_catalog_declaration()
        ))
        .expect("reserved listener does not become normal catalog backing");
        assert!(
            config.accounts.is_empty(),
            "no synthetic Claude account in this fixture"
        );
        assert!(!crate::model_catalog::snapshot(&config).unwrap().models[0].enabled);
        assert!(
            try_load_exact_config_from_str("schema_version = 5\n[pools.claude]\n[pools.codex]\n")
                .is_err(),
            "empty default pools remain non-serving"
        );
    }

    #[test]
    fn model_catalog_zero_model_toml_defaults_to_automatic_with_strict_policy_controls() {
        let mut config =
            try_load_exact_config_from_str(model_catalog_uncredentialed_account()).unwrap();
        config.accounts[0].credential = Some(Credential::Apikey {
            key: "fixture-only-key".into(),
        });
        let projected = crate::model_catalog::snapshot(&config).unwrap();
        assert!(
            !projected.models.is_empty(),
            "a configured credential must be useful without model TOML"
        );
        assert_eq!(projected.pools.len(), 1);
        assert!(projected
            .models
            .iter()
            .all(|model| model.enabled
                && model.origin == crate::model_catalog::ModelOrigin::Automatic));
        let explicit = try_load_exact_config_from_str(&format!(
            "{}\n[model_catalog]\nautomatic = false\nrefresh_interval_secs = 1\n",
            model_catalog_uncredentialed_account()
        ))
        .unwrap();
        assert!(!explicit.pools.model_catalog.automatic);
        assert!(crate::model_catalog::snapshot(&explicit)
            .unwrap()
            .models
            .is_empty());
        assert!(
            !config.pools.model_catalog.codex_native_inventory,
            "the Codex client-identity probe is opt-in"
        );
        let opted_in = try_load_exact_config_from_str(&format!(
            "{}\n[model_catalog]\ncodex_native_inventory = true\n",
            model_catalog_uncredentialed_account()
        ))
        .unwrap();
        assert!(opted_in.pools.model_catalog.codex_native_inventory);
        assert!(opted_in.pools.model_catalog.automatic);
        for setting in [
            "refresh_interval_secs = 0",
            "refresh_interval_secs = 3601",
            "refresh_interval_secs = -1",
            "automatic = 1",
            "codex_native_inventory = 1",
            "unknown = true",
            "source_identities = { injected = 'not-a-config-option' }",
        ] {
            assert!(
                try_load_exact_config_from_str(&format!(
                    "{}\n[model_catalog]\n{setting}\n",
                    model_catalog_uncredentialed_account()
                ))
                .is_err(),
                "accepted invalid policy: {setting}"
            );
        }
        for selector in [
            "pool = 'claude'\nrequest_model = 'model'\nunknown = true",
            "pool = 'claude'",
            "pool = 'not/a/pool'\nrequest_model = 'model'",
            "pool = 'claude'\nrequest_model = 'bad#model'",
        ] {
            assert!(try_load_exact_config_from_str(&format!(
                "{}\n[[model_catalog.exclude]]\n{selector}\n",
                model_catalog_uncredentialed_account()
            ))
            .is_err());
        }
        let config = try_load_exact_config_from_str(&format!("{}\n[model_catalog]\nrefresh_interval_secs = 3600\n[[model_catalog.exclude]]\npool = 'claude'\nrequest_model = 'exact/model'\n", model_catalog_uncredentialed_account())).unwrap();
        assert!(config.pools.model_catalog.automatic);
        assert_eq!(
            config.pools.model_catalog.exclude[0].request_model,
            "exact/model"
        );
    }

    #[test]
    fn model_catalog_config_retains_nonsecret_attachment_reference_identity_not_secret_rotation() {
        let base = model_catalog_uncredentialed_account();
        let before = format!("{base}\ncredential_id = 'reference-before'\n");
        let after = format!("{base}\ncredential_id = 'reference-after'\n");
        let mut before = try_load_exact_config_from_str(&before).unwrap();
        let mut after = try_load_exact_config_from_str(&after).unwrap();
        for config in [&mut before, &mut after] {
            config.accounts[0].credential = Some(Credential::Apikey {
                key: "fixture-secret".into(),
            });
        }
        let original = crate::model_catalog::snapshot(&before).unwrap();
        assert_ne!(
            original.pools[0].scope,
            crate::model_catalog::snapshot(&after).unwrap().pools[0].scope
        );
        before.accounts[0].credential = Some(Credential::Apikey {
            key: "rotated-fixture-secret".into(),
        });
        assert_eq!(original, crate::model_catalog::snapshot(&before).unwrap());
        let public = serde_json::to_string(&original).unwrap();
        for private in ["reference-before", "fixture-secret", "source_identities"] {
            assert!(!public.contains(private));
        }
    }

    #[test]
    fn model_catalog_synthesized_overflow_reference_changes_invalidate_scope_without_hashing_keys()
    {
        fn configured(reference: &str) -> Config {
            let text = format!(
                r#"
schema_version = 5
[server]
telemetry = false
[classifier]
enabled = false
[pools.codex]
port = 48112
[pools.codex.overflow]
enabled = true
account = "catalog-overflow"
key_env = "{reference}"
daily_budget_usd = 1.0
"#
            );
            let mut config = try_load_exact_config_from_str(&text).unwrap();
            let account = config
                .accounts
                .iter_mut()
                .find(|account| account.name.ends_with("catalog-overflow"))
                .unwrap();
            account.credential = Some(Credential::Apikey {
                key: "fixture-not-the-reference".into(),
            });
            config
        }
        let before = configured("MODEL_CATALOG_UNUSED_OVERFLOW_A");
        let mut after = configured("MODEL_CATALOG_UNUSED_OVERFLOW_B");
        let a = crate::model_catalog::snapshot(&before).unwrap();
        let b = crate::model_catalog::snapshot(&after).unwrap();
        assert_eq!(a.pools.len(), 1);
        assert_eq!(b.pools.len(), 1);
        assert_ne!(
            a.pools[0].scope, b.pools[0].scope,
            "changing a synthesized source reference is not token rotation"
        );
        after
            .accounts
            .iter_mut()
            .find(|account| account.name.ends_with("catalog-overflow"))
            .unwrap()
            .credential = Some(Credential::Apikey {
            key: "rotated-fixture-value".into(),
        });
        assert_eq!(
            b,
            crate::model_catalog::snapshot(&after).unwrap(),
            "a key value must not enter source identity"
        );
        let public = serde_json::to_string(&b).unwrap();
        assert!(
            !public.contains("MODEL_CATALOG_UNUSED_OVERFLOW_B")
                && !public.contains("fixture-not-the-reference")
        );
    }

    #[test]
    fn model_catalog_config_refuses_unknown_fields_and_missing_explicit_metadata() {
        let base = format!(
            "{}{}",
            model_catalog_uncredentialed_account(),
            model_catalog_declaration()
        );
        for field in [
            "package = \"arbitrary-package\"",
            "headers = { Authorization = \"not-allowed\" }",
            "base_url = \"https://not-allowed.example.test\"",
            "endpoint = \"https://not-allowed.example.test\"",
            "api_key = \"not-allowed\"",
            "token = \"not-allowed\"",
            "protocol = \"chat\"",
            "port = 48120",
            "auth_pool = \"codex\"",
            "cost = 0",
        ] {
            let text = base.replacen(
                "[[model_catalog.models]]",
                &format!("[[model_catalog.models]]\n{field}"),
                1,
            );
            let error = try_load_exact_config_from_str(&text).unwrap_err();
            assert!(
                format!("{error:#}").contains("unknown field"),
                "{field}: {error:#}"
            );
        }
        for (from, to) in [
            (
                "[model_catalog.models.limits]",
                "[model_catalog.models.limits]\nunknown = 1",
            ),
            (
                "[model_catalog.models.capabilities]",
                "[model_catalog.models.capabilities]\nreasoning = true",
            ),
            ("tools = true", ""),
            ("context = 200000", ""),
            ("output = 32000", ""),
            (
                "input = [\"text\", \"image\", \"audio\", \"video\", \"pdf\"]",
                "",
            ),
            ("output = [\"text\"]", ""),
            ("output = [\"text\"]", "output = [\"unknown-modality\"]"),
        ] {
            assert!(
                try_load_exact_config_from_str(&base.replacen(from, to, 1)).is_err(),
                "accepted invalid metadata: {from}"
            );
        }
        let root = format!(
            "{}\n[model_catalog]\nendpoint = \"https://not-allowed.example.test\"\n",
            model_catalog_uncredentialed_account()
        );
        assert!(
            format!("{:#}", try_load_exact_config_from_str(&root).unwrap_err())
                .contains("unknown field")
        );
    }

    #[test]
    fn model_catalog_config_validates_kimi_resolution_before_advertising_a_model() {
        let account = model_catalog_uncredentialed_account()
            .replace("pools.claude.accounts", "pools.kimi.accounts")
            .replace("provider = \"anthropic\"", "provider = \"kimi\"");
        let model = model_catalog_declaration().replace("pool = \"claude\"", "pool = \"kimi\"");
        let config = format!("{account}{model}");
        let error = try_load_exact_config_from_str(&config)
            .unwrap_err()
            .to_string();
        assert!(error.contains("identity model_mapping"), "{error}");
        let mapped =
            format!("{config}\n[model_mapping]\n\"wire/future-model\" = \"wire/future-model\"\n");
        assert!(try_load_exact_config_from_str(&mapped).is_ok());
        let pinned = config.replacen(
            "provider = \"kimi\"",
            "provider = \"kimi\"\nmodel = \"wire/future-model\"",
            1,
        );
        assert!(try_load_exact_config_from_str(&pinned).is_ok());
        let inconsistent = format!("{mapped}\n[[pools.kimi.accounts]]\nname = \"inconsistent-pin\"\nprovider = \"kimi\"\ncredential_source = \"none\"\nmodel = \"different-model\"\n");
        assert!(try_load_exact_config_from_str(&inconsistent).is_err());
        let disabled = config.replacen(
            "name = \"Future model\"",
            "name = \"Future model\"\nenabled = false",
            1,
        );
        assert!(try_load_exact_config_from_str(&disabled).is_ok());
    }

    /// VIBE-3851: the recorded test account's plan is set only by code (the
    /// daemon's recorded account), and it is the one plan the native route
    /// never reads as billed per call. A configuration file that names it
    /// is refused before any credential is read, so no hand-written account
    /// holding a real key can carry it.
    #[test]
    fn a_configuration_file_may_not_name_the_recorded_plan() {
        let text = "schema_version = 5\n[pools.claude]\nport = 8082\n[[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\ncredential_source = \"throttle_store\"\ncredential_id = \"main\"\nplan_type = \"recorded\"\n";
        let said = match try_load_exact_config_from_str(text) {
            Ok(_) => panic!(
                "OBSERVED a configuration naming plan_type = \"recorded\" loaded; EXPECTED it \
                 refused, naming the key"
            ),
            Err(error) => format!("{error:#}"),
        };
        assert!(
            said.contains("account main sets plan_type = \"recorded\", which only the built-in recorded test account may use. Remove that line, or set the account's real plan."),
            "OBSERVED the refusal {said:?}; EXPECTED the FINAL words naming the account"
        );
    }

    /// VIBE-3851 (the coordinator's ruling on rocket-review's P1): a key that
    /// starts with a recording's replay prefix is exempt from per-call
    /// billing, and only the daemon mints one for its recorded account. A
    /// configuration file that writes such a key is refused before any
    /// credential is read, so a real key carrying the prefix cannot slip
    /// past billing.
    #[test]
    fn a_configuration_file_may_not_write_a_recording_key() {
        let text = "schema_version = 5\n[pools.claude]\nport = 8082\n[[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\ncredential_source = \"throttle_store\"\ncredential_id = \"main\"\napi_key = \"recorded-planted0false0never0real0000\"\n";
        let said = match try_load_exact_config_from_str(text) {
            Ok(_) => panic!(
                "OBSERVED a configuration writing a \"recorded-\" key loaded; EXPECTED it \
                 refused, naming the account"
            ),
            Err(error) => format!("{error:#}"),
        };
        assert!(
            said.contains("account main has an API key that starts with \"recorded-\", a prefix only the built-in recorded test account may use. Replace it with the account's real key.")
                && !said.contains("planted0false"),
            "OBSERVED the refusal {said:?}; EXPECTED it to name the account and the reserved \
             prefix, never the key"
        );
    }

    /// VIBE-3851: the two reserved-value refusals in the design master's FINAL
    /// words (vibe3851-recorded-reserved-words-20261129.md, 02:49Z,
    /// 5cf80a58ac3571c4), as Throttle's start ends with them and as the model
    /// service's record carries them: the reason, the file, and the line of
    /// the account's key; never the key.
    #[test]
    fn the_reserved_value_refusals_are_the_final_words() {
        let file = Path::new("/home/person/.config/throttle/config.toml");
        let plan = ReservedValueRefusal::RecordedPlan {
            account: "main".to_owned(),
        };
        let key = ReservedValueRefusal::RecordingKey {
            account: "main".to_owned(),
        };
        assert_eq!(
            plan.line(file, "Throttle"),
            "/home/person/.config/throttle/config.toml: account main sets plan_type = \"recorded\", which only the built-in recorded test account may use. Remove that line, or set the account's real plan. Throttle did not start."
        );
        assert_eq!(
            key.line(file, "The model service"),
            "/home/person/.config/throttle/config.toml: account main has an API key that starts with \"recorded-\", a prefix only the built-in recorded test account may use. Replace it with the account's real key. The model service did not start."
        );
        let text = "schema_version = 5\n[pools.claude]\nport = 8082\n[[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\napi_key = \"recorded-planted0false0never0real0000\"\n";
        let refusal = ConfigRefusal::of_text(file, Some(text), &anyhow::Error::new(key.clone()));
        assert_eq!(
            (refusal.reason.as_str(), refusal.line),
            (key.reason().as_str(), Some(7)),
            "OBSERVED the model service's record {refusal:?}; EXPECTED the FINAL reason on the api_key line"
        );
        assert!(
            !refusal.to_line().contains("planted0false"),
            "OBSERVED the key in the record line {}; EXPECTED only the reserved prefix",
            refusal.to_line()
        );
    }

    fn try_load_config_from_str(contents: &str) -> Result<Config> {
        // Append a minimal valid account so `load_config` (which requires at least
        // one serving authority) exercises the caller's intended resolution path
        // rather than short-circuiting at the no-account gate. Tests of the exact
        // production input, including reserved-only configs, use the sibling helper.
        let full = format!(
            "{contents}\n[pools.claude]\nport = 8082\n[[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\ncredential_source = \"throttle_store\"\ncredential_id = \"main\"\n",
        );
        try_load_exact_config_from_str(&full)
    }

    fn load_config_from_str(contents: &str) -> Config {
        try_load_config_from_str(contents).expect("config load should succeed")
    }

    fn reserved_capacity_v5() -> &'static str {
        r#"
schema_version = 5

[reserved_capacity]
enabled = true
booking_epoch_secs = 3600
max_future_epochs = 24
booking_table_limit = 200
event_limit = 200
burn_bucket_secs = 300
burn_bucket_limit = 288

[reserved_capacity.anthropic]
enabled = true
generation = 1
daily_authorized_micros = 25000000
concurrency_slots = 4
starts_per_epoch = 60
max_output_tokens = 8192
allowed_models = ["claude-sonnet-5"]

[reserved_capacity.openai]
enabled = true
generation = 2
daily_authorized_micros = 35000000
concurrency_slots = 5
starts_per_epoch = 70
max_output_tokens = 16384
allowed_models = ["gpt-5.4"]
"#
    }

    #[test]
    fn reserved_capacity_is_absent_and_disabled_by_default() {
        let cfg = load_config_from_str("schema_version = 5\n");
        assert_eq!(cfg.reserved_capacity(), &ReservedCapacityConfig::default());

        // Old supported schemas remain loadable when they do not assert the
        // v5-only money authority.
        let old = load_config_from_str("schema_version = 4\n");
        assert!(!old.reserved_capacity().enabled);
    }

    #[test]
    fn reserved_capacity_v5_resolves_the_two_fixed_pools_exactly() {
        let cfg = load_config_from_str(reserved_capacity_v5());
        let reserved = cfg.reserved_capacity();
        assert!(reserved.enabled);
        assert_eq!(reserved.booking_epoch_secs, 3_600);
        assert_eq!(reserved.max_future_epochs, 24);
        assert_eq!(reserved.booking_table_limit, 200);
        assert_eq!(reserved.event_limit, 200);
        assert_eq!(reserved.burn_bucket_secs, 300);
        assert_eq!(reserved.burn_bucket_limit, 288);
        assert_eq!(reserved.anthropic.generation, 1);
        assert_eq!(reserved.anthropic.daily_authorized_micros, 25_000_000);
        assert_eq!(reserved.anthropic.concurrency_slots, 4);
        assert_eq!(reserved.anthropic.starts_per_epoch, 60);
        assert_eq!(reserved.anthropic.max_output_tokens, 8_192);
        assert_eq!(
            reserved.anthropic.allowed_models,
            BTreeSet::from(["claude-sonnet-5".to_owned()])
        );
        assert_eq!(reserved.openai.generation, 2);
        assert_eq!(
            reserved.openai.allowed_models,
            BTreeSet::from(["gpt-5.4".to_owned()])
        );
    }

    #[test]
    fn reserved_only_v5_config_survives_the_real_no_account_gate() {
        let anthropic_only = reserved_capacity_v5().replacen(
            "[reserved_capacity.openai]\nenabled = true",
            "[reserved_capacity.openai]\nenabled = false",
            1,
        );
        let cfg = try_load_exact_config_from_str(&anthropic_only)
            .expect("an enabled reserved pool is a complete serving authority without accounts");

        assert!(cfg.accounts.is_empty());
        assert!(cfg.reserved_capacity().enabled);
        assert!(cfg.reserved_capacity().anthropic.enabled);
        assert!(!cfg.reserved_capacity().openai.enabled);
        assert!(cfg.has_claude_listener());
        assert!(!cfg.has_codex_listener());

        let openai_only = reserved_capacity_v5().replacen(
            "[reserved_capacity.anthropic]\nenabled = true",
            "[reserved_capacity.anthropic]\nenabled = false",
            1,
        );
        let cfg = try_load_exact_config_from_str(&openai_only)
            .expect("an OpenAI reserved pool is a complete serving authority without accounts");
        assert!(cfg.accounts.is_empty());
        assert!(!cfg.has_claude_listener());
        assert!(cfg.has_codex_listener());

        let cfg = try_load_exact_config_from_str(reserved_capacity_v5())
            .expect("both reserved pools form two serving authorities without accounts");
        assert!(cfg.accounts.is_empty());
        assert!(cfg.has_claude_listener());
        assert!(cfg.has_codex_listener());
    }

    #[test]
    fn no_account_gate_still_refuses_an_inert_reserved_configuration() {
        let master_disabled = reserved_capacity_v5().replacen(
            "[reserved_capacity]\nenabled = true",
            "[reserved_capacity]\nenabled = false",
            1,
        );
        let both_children_disabled = reserved_capacity_v5()
            .replacen(
                "[reserved_capacity.anthropic]\nenabled = true",
                "[reserved_capacity.anthropic]\nenabled = false",
                1,
            )
            .replacen(
                "[reserved_capacity.openai]\nenabled = true",
                "[reserved_capacity.openai]\nenabled = false",
                1,
            );

        for config in [
            "schema_version = 5\n".to_owned(),
            master_disabled,
            both_children_disabled,
        ] {
            let error = try_load_exact_config_from_str(&config)
                .expect_err("an inert config with no accounts must remain fail closed")
                .to_string();
            assert!(
                error.contains("Config has no accounts"),
                "unexpected no-account refusal: {error}"
            );
        }
    }

    #[test]
    fn reserved_capacity_requires_schema_v5_and_refuses_newer_schema() {
        let old = reserved_capacity_v5().replacen("schema_version = 5", "schema_version = 4", 1);
        let error = try_load_config_from_str(&old).unwrap_err().to_string();
        assert!(error.contains("[reserved_capacity] requires schema_version >= 5"));

        let newer = reserved_capacity_v5().replacen("schema_version = 5", "schema_version = 7", 1);
        let error = try_load_config_from_str(&newer).unwrap_err().to_string();
        assert!(error.contains("newer than this throttle supports (6)"));
    }

    #[test]
    fn reserved_capacity_strict_subtree_rejects_unknown_authority_inputs() {
        for extra in [
            "upstream_url = \"https://example.invalid\"\n",
            "key_env = \"SOME_OTHER_KEY\"\n",
            "daily_authorized_usd = 25.0\n",
        ] {
            let config = reserved_capacity_v5().replacen(
                "[reserved_capacity.anthropic]\n",
                &format!("[reserved_capacity.anthropic]\n{extra}"),
                1,
            );
            assert!(
                try_load_config_from_str(&config).is_err(),
                "strict reserved subtree accepted {extra:?}"
            );
        }
    }

    #[test]
    fn reserved_capacity_has_no_implicit_authorization_fields() {
        for required_line in [
            "enabled = true\n",
            "booking_epoch_secs = 3600\n",
            "max_future_epochs = 24\n",
            "booking_table_limit = 200\n",
            "event_limit = 200\n",
            "burn_bucket_secs = 300\n",
            "burn_bucket_limit = 288\n",
            "generation = 1\n",
            "daily_authorized_micros = 25000000\n",
            "concurrency_slots = 4\n",
            "starts_per_epoch = 60\n",
            "max_output_tokens = 8192\n",
            "allowed_models = [\"claude-sonnet-5\"]\n",
        ] {
            let config = reserved_capacity_v5().replacen(required_line, "", 1);
            assert!(
                try_load_config_from_str(&config).is_err(),
                "reserved config accepted missing required field {required_line:?}"
            );
        }
    }

    #[test]
    fn reserved_capacity_rejects_zero_float_unbounded_and_ambiguous_values() {
        for (from, to) in [
            ("booking_epoch_secs = 3600", "booking_epoch_secs = 0"),
            ("max_future_epochs = 24", "max_future_epochs = 1000000"),
            ("booking_table_limit = 200", "booking_table_limit = 10001"),
            ("burn_bucket_secs = 300", "burn_bucket_secs = 86401"),
            (
                "daily_authorized_micros = 25000000",
                "daily_authorized_micros = 9223372036854775808",
            ),
            ("concurrency_slots = 4", "concurrency_slots = 0"),
            ("starts_per_epoch = 60", "starts_per_epoch = 0"),
            ("max_output_tokens = 8192", "max_output_tokens = 0"),
            (
                "daily_authorized_micros = 25000000",
                "daily_authorized_micros = 25.0",
            ),
        ] {
            let config = reserved_capacity_v5().replacen(from, to, 1);
            assert!(
                try_load_config_from_str(&config).is_err(),
                "reserved config accepted {to:?}"
            );
        }

        for models in [
            "[]",
            "[\"\"]",
            "[\"claude-*\"]",
            "[\"claude-sonnet-5\", \"claude-sonnet-5\"]",
            "[\" claude-sonnet-5\"]",
        ] {
            let config = reserved_capacity_v5().replacen("[\"claude-sonnet-5\"]", models, 1);
            assert!(
                try_load_config_from_str(&config).is_err(),
                "reserved config accepted ambiguous models {models}"
            );
        }
    }

    #[test]
    fn reserved_capacity_refuses_secret_env_file_before_reading_it() {
        let config = format!(
            "{}\n[secrets]\nenv_file = \"/reserved-capacity-test/must-not-be-read/.env.local\"\n",
            reserved_capacity_v5()
        );
        let error = try_load_exact_config_from_str(&config)
            .expect_err("reserved local v1 must not let Throttle read a secret env file")
            .to_string();
        assert!(
            error.contains(
                "secrets.env_file cannot be configured while reserved_capacity is enabled"
            ),
            "unexpected credential-boundary refusal: {error}"
        );
        assert!(
            !error.contains("Failed to stat") && !error.contains("Failed to read"),
            "the reserved boundary ran only after touching the canary path: {error}"
        );
    }

    #[test]
    fn reserved_capacity_variables_cannot_attach_to_generic_accounts() {
        let cases = [
            (
                r#"
[[accounts]]
name = "legacy-key-alias"
provider = "groq"
credential_source = "env-file"
credential_id = "legacy-key-alias"
api_key_env = "ANTHROPIC_API_KEY2"
"#,
                "accounts account 'legacy-key-alias'",
                "ANTHROPIC_API_KEY2",
            ),
            (
                r#"
[pools.codex]
[[pools.codex.accounts]]
name = "openai-key-alias"
provider = "openai-api"
credential_source = "env-file"
credential_id = "codex/openai-key-alias"
api_key_env = "OPENAI_API_KEY"
"#,
                "pools.codex.accounts account 'openai-key-alias'",
                "OPENAI_API_KEY",
            ),
            (
                r#"
[pools.codex]
[[pools.codex.accounts]]
name = "implicit-openai-import"
provider = "openai-api"
credential_source = "provider-cli"
credential_id = "codex/implicit-openai-import"
"#,
                "pools.codex.accounts account 'implicit-openai-import'",
                "OPENAI_API_KEY",
            ),
            (
                r#"
[pools.kimi]
[[pools.kimi.accounts]]
name = "kimi-anthropic-key-alias"
provider = "kimi"
credential_source = "env-file"
credential_id = "kimi/kimi-anthropic-key-alias"
api_key_env = "ANTHROPIC_API_KEY2"
"#,
                "pools.kimi.accounts account 'kimi-anthropic-key-alias'",
                "ANTHROPIC_API_KEY2",
            ),
            (
                r#"
[pools.kimi]
[[pools.kimi.accounts]]
name = "kimi-openai-key-alias"
provider = "kimi"
credential_source = "env-file"
credential_id = "kimi/kimi-openai-key-alias"
api_key_env = "OPENAI_API_KEY"
"#,
                "pools.kimi.accounts account 'kimi-openai-key-alias'",
                "OPENAI_API_KEY",
            ),
        ];

        for (attachment, expected_path, expected_env) in cases {
            let config = format!("{}\n{attachment}", reserved_capacity_v5());
            let error = try_load_exact_config_from_str(&config)
                .expect_err("a generic attachment must not consume a reserved variable")
                .to_string();
            assert!(
                error.contains(expected_path) && error.contains(expected_env),
                "unexpected generic-attachment refusal: {error}"
            );
        }
    }

    #[test]
    fn reserved_capacity_variables_cannot_fund_generic_overflow() {
        let cases = [
            (
                r#"
[pools.codex]
[pools.codex.overflow]
enabled = true
daily_budget_usd = 500.0
"#,
                "pools.codex.overflow",
                "OPENAI_API_KEY",
            ),
            (
                r#"
[pools.claude]
[pools.claude.overflow]
enabled = true
key_env = "OPENAI_API_KEY"
daily_budget_usd = 500.0
"#,
                "pools.claude.overflow",
                "OPENAI_API_KEY",
            ),
            (
                r#"
[pools.codex]
[pools.codex.overflow]
enabled = true
key_env = "ANTHROPIC_API_KEY2"
daily_budget_usd = 500.0
"#,
                "pools.codex.overflow",
                "ANTHROPIC_API_KEY2",
            ),
        ];

        for (overflow, expected_path, expected_env) in cases {
            let config = format!("{}\n{overflow}", reserved_capacity_v5());
            let error = try_load_exact_config_from_str(&config)
                .expect_err("generic overflow must not consume a reserved variable")
                .to_string();
            assert!(
                error.contains(expected_path) && error.contains(expected_env),
                "unexpected overflow refusal: {error}"
            );
        }
    }

    #[test]
    fn exact_config_candidate_validation_never_reopens_substituted_path() {
        let dir = temp_dir("config-exact-candidate");
        let path = dir.join("config.toml");
        let valid = "schema_version = 4\n[pools.claude]\nport = 8082\n\
                     [[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                     credential_source = \"throttle_store\"\ncredential_id = \"main\"\n";

        std::fs::write(&path, valid).expect("write valid pathname substitute");
        assert!(
            load_config_text(&path, "schema_version = [").is_err(),
            "an invalid captured candidate must not be laundered by reopening a valid pathname"
        );

        std::fs::write(&path, "schema_version = [").expect("write invalid pathname substitute");
        let resolved = load_config_text(&path, valid)
            .expect("the exact valid candidate must resolve without reopening the invalid path");
        assert_eq!(resolved.schema_version, 4);
        assert_eq!(resolved.config_file, path);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn private_config_owner_refuses_invalid_exact_successor_before_publication() {
        let dir = temp_dir("config-owner-successor-validation");
        let path = dir.join("config.toml");
        let predecessor = config_template(&[("main", "max")]);
        std::fs::write(&path, &predecessor).expect("write valid predecessor");
        let pending = private_config_pending_path(&path);

        take_private_config_operation_log();
        let error = mutate_private_config_file(&path, |_| {
            Ok(("callback-finished", Some("schema_version = [".to_owned())))
        })
        .expect_err("the owner must reject an invalid exact successor");
        let message = format!("{error:#}");
        assert!(
            message.contains("failed normal-loader validation"),
            "unexpected refusal: {message}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read predecessor after refusal"),
            predecessor,
            "successor validation must precede canonical publication"
        );
        assert!(
            !pending.exists(),
            "successor validation must precede pending-file creation"
        );
        let operations = take_private_config_operation_log();
        assert!(
            !operations
                .iter()
                .any(|operation| operation == "temp-create"),
            "invalid successor reached the low-level publisher: {operations:?}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn private_config_production_owner_inventory_is_complete_and_mutation_sensitive() {
        const OWNER_MARKER: &str = "// DEF-388 PRIVATE_CONFIG_OWNER_ENTRY: ";
        const LOW_LEVEL_MARKER: &str = "// DEF-388 PRIVATE_CONFIG_LOW_LEVEL_PUBLICATION: ";
        const EXPECTED_OWNER_ENTRIES: &[&str] = &[
            "account-attachment",
            "account-detach",
            "account-field-update",
            "async-delegation",
            "codex-attachment-sync-harness",
            "codex-auto-attachment",
            "config-edit",
            "config-set",
            "env-file",
            "initial-setup",
            "migration",
            "setup-preflight",
            "shannon",
            "share-custom-domain",
            "share-host",
            "share-stop",
            "website-account-attachment",
        ];
        const EXPECTED_LOW_LEVEL_PUBLICATIONS: &[&str] =
            &["canonical-owner", "immutable-migration-backup"];

        fn production_prefix(source: &str) -> &str {
            source
                .split_once("#[cfg(test)]\nmod tests")
                .map_or(source, |(production, _)| production)
        }

        fn marked_entries(source: &str, marker: &str) -> Vec<String> {
            source
                .lines()
                .filter_map(|line| line.trim().strip_prefix(marker))
                .map(ToOwned::to_owned)
                .collect()
        }

        fn identifier_is_used(expression: &str, identifier: &str) -> bool {
            expression.match_indices(identifier).any(|(start, _)| {
                let before = expression[..start].chars().next_back();
                let after = expression[start + identifier.len()..].chars().next();
                let is_identifier =
                    |character: char| character.is_alphanumeric() || character == '_';
                before.is_none_or(|character| !is_identifier(character))
                    && after.is_none_or(|character| !is_identifier(character))
            })
        }

        fn imports_canonical_config_path(compact_source: &str) -> bool {
            if compact_source.contains("usecrate::config::config_path;") {
                return true;
            }
            let mut remainder = compact_source;
            const GROUP_IMPORT: &str = "usecrate::config::{";
            while let Some(start) = remainder.find(GROUP_IMPORT) {
                let group = &remainder[start + GROUP_IMPORT.len()..];
                let Some(end) = group.find("};") else {
                    return false;
                };
                if group[..end]
                    .split(',')
                    .any(|import| import == "config_path")
                {
                    return true;
                }
                remainder = &group[end + 2..];
            }
            false
        }

        fn canonical_config_path_expression(expression: &str, imported: bool) -> bool {
            expression.contains("crate::config::config_path()")
                || expression.contains("throttle_base::config_path()")
                || (imported
                    && (expression.starts_with("config_path()")
                        || expression.starts_with("&config_path()")
                        || expression.contains("unwrap_or_else(config_path)")))
        }

        fn assigned_identifier(statement: &str) -> Option<(&str, &str)> {
            let (start, _) = statement.rmatch_indices("let").find(|(start, _)| {
                let before_is_boundary = statement[..*start]
                    .chars()
                    .next_back()
                    .is_none_or(|character| !character.is_alphanumeric() && character != '_');
                let after_is_boundary = statement[*start + "let".len()..]
                    .chars()
                    .next()
                    .is_some_and(char::is_whitespace);
                before_is_boundary && after_is_boundary
            })?;
            let assignment = statement[start + "let".len()..].trim_start();
            let assignment = assignment
                .strip_prefix("mut")
                .filter(|rest| rest.chars().next().is_some_and(char::is_whitespace))
                .map_or(assignment, str::trim_start);
            let (binding, value) = assignment.split_once('=')?;
            let identifier = binding
                .split_once(':')
                .map_or(binding, |(name, _)| name)
                .trim();
            (!identifier.is_empty()
                && identifier
                    .chars()
                    .all(|character| character.is_alphanumeric() || character == '_'))
            .then_some((identifier, value))
        }

        fn call_argument<'a>(statement: &'a str, call: &str, wanted: usize) -> Option<&'a str> {
            let arguments = &statement[statement.find(call)? + call.len()..];
            let mut nesting = 0usize;
            let mut current = 0usize;
            let mut start = 0usize;
            for (offset, character) in arguments.char_indices() {
                match character {
                    '(' | '[' | '{' => nesting += 1,
                    ')' if nesting == 0 => {
                        return (current == wanted).then_some(&arguments[start..offset]);
                    }
                    ')' | ']' | '}' => nesting = nesting.saturating_sub(1),
                    ',' if nesting == 0 => {
                        if current == wanted {
                            return Some(&arguments[start..offset]);
                        }
                        current += 1;
                        start = offset + character.len_utf8();
                    }
                    _ => {}
                }
            }
            None
        }

        fn production_function_chunks(source: &str) -> Vec<String> {
            let mut chunks = Vec::new();
            let mut current = String::new();
            for line in source.lines() {
                let trimmed = line.trim_start();
                let starts_function = [
                    "fn ",
                    "async fn ",
                    "unsafe fn ",
                    "pub fn ",
                    "pub async fn ",
                    "pub unsafe fn ",
                    "pub(crate) fn ",
                    "pub(crate) async fn ",
                    "pub(super) fn ",
                    "pub(super) async fn ",
                ]
                .iter()
                .any(|prefix| trimmed.starts_with(prefix));
                if starts_function && !current.is_empty() {
                    chunks.push(std::mem::take(&mut current));
                }
                current.push_str(line);
                current.push('\n');
            }
            if !current.is_empty() {
                chunks.push(current);
            }
            chunks
        }

        fn expression_is_config_path(
            expression: &str,
            imported: bool,
            aliases: &std::collections::BTreeSet<String>,
        ) -> bool {
            canonical_config_path_expression(expression, imported)
                || aliases
                    .iter()
                    .any(|alias| identifier_is_used(expression, alias))
        }

        /// Bounded lexical sink inventory, not a complete Rust dataflow proof.
        /// It follows direct canonical-path expressions and simple `let` aliases
        /// within one function chunk, including imported short fs spellings. It
        /// deliberately does not claim to resolve macros, returned path values,
        /// struct fields, closure capture, or aliases crossing a function call;
        /// the exact owner markers and call-count inventory cover those admitted
        /// production entry points separately.
        fn contains_unowned_whole_config_writer(source: &str) -> bool {
            let compact_source = source
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect::<String>();
            let imported = imports_canonical_config_path(&compact_source);

            production_function_chunks(source)
                .into_iter()
                .any(|function| {
                    let mut aliases = std::collections::BTreeSet::<String>::new();
                    for raw_statement in function.split(';') {
                        let statement = raw_statement
                            .chars()
                            .filter(|character| !character.is_whitespace())
                            .collect::<String>();
                        for call in [
                            "std::fs::write(",
                            "fs::write(",
                            "tokio::fs::write(",
                            "write(",
                            "std::fs::File::create(",
                            "fs::File::create(",
                            "File::create(",
                            "tokio::fs::File::create(",
                            "std::fs::remove_file(",
                            "fs::remove_file(",
                            "tokio::fs::remove_file(",
                            "remove_file(",
                            "std::fs::remove_dir(",
                            "fs::remove_dir(",
                            "tokio::fs::remove_dir(",
                            "remove_dir(",
                            "std::fs::remove_dir_all(",
                            "fs::remove_dir_all(",
                            "tokio::fs::remove_dir_all(",
                            "remove_dir_all(",
                        ] {
                            if call_argument(&statement, call, 0).is_some_and(|argument| {
                                expression_is_config_path(argument, imported, &aliases)
                            }) {
                                return true;
                            }
                        }
                        for call in [
                            "std::fs::rename(",
                            "fs::rename(",
                            "tokio::fs::rename(",
                            "rename(",
                        ] {
                            if [0, 1].into_iter().any(|wanted| {
                                call_argument(&statement, call, wanted).is_some_and(|argument| {
                                    expression_is_config_path(argument, imported, &aliases)
                                })
                            }) {
                                return true;
                            }
                        }
                        for call in [
                            "std::fs::copy(",
                            "fs::copy(",
                            "tokio::fs::copy(",
                            "copy(",
                            "std::fs::hard_link(",
                            "fs::hard_link(",
                            "tokio::fs::hard_link(",
                            "hard_link(",
                            "std::os::unix::fs::symlink(",
                            "tokio::fs::symlink(",
                            "symlink(",
                            "std::os::windows::fs::symlink_file(",
                            "symlink_file(",
                            "std::os::windows::fs::symlink_dir(",
                            "symlink_dir(",
                        ] {
                            if call_argument(&statement, call, 1).is_some_and(|argument| {
                                expression_is_config_path(argument, imported, &aliases)
                            }) {
                                return true;
                            }
                        }
                        let mutating_open = [
                            ".write(",
                            ".append(",
                            ".truncate(",
                            ".create(",
                            ".create_new(",
                        ]
                        .iter()
                        .any(|option| statement.contains(option));
                        if (statement.contains("OpenOptions::new(")
                            || statement.contains("File::options("))
                            && mutating_open
                            && call_argument(&statement, ".open(", 0).is_some_and(|argument| {
                                expression_is_config_path(argument, imported, &aliases)
                            })
                        {
                            return true;
                        }

                        if let Some((identifier, value)) = assigned_identifier(raw_statement) {
                            let value = value
                                .chars()
                                .filter(|character| !character.is_whitespace())
                                .collect::<String>();
                            if expression_is_config_path(&value, imported, &aliases) {
                                aliases.insert(identifier.to_owned());
                            } else {
                                aliases.remove(identifier);
                            }
                        }
                    }
                    false
                })
        }

        fn collect_rust_sources(directory: &Path, sources: &mut Vec<(PathBuf, String)>) {
            let mut entries = std::fs::read_dir(directory)
                .unwrap_or_else(|error| {
                    panic!("read source directory {}: {error}", directory.display())
                })
                .map(|entry| entry.expect("read source-directory entry"))
                .collect::<Vec<_>>();
            entries.sort_by_key(std::fs::DirEntry::path);
            for entry in entries {
                let path = entry.path();
                if path.is_dir() {
                    collect_rust_sources(&path, sources);
                } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
                    let source = std::fs::read_to_string(&path).unwrap_or_else(|error| {
                        panic!("read Rust source {}: {error}", path.display())
                    });
                    sources.push((path, production_prefix(&source).to_owned()));
                }
            }
        }

        fn inventory_accepts(sources: &[(PathBuf, String)]) -> bool {
            let Some((_, config_source)) = sources
                .iter()
                .find(|(path, _)| path.ends_with("src/config.rs"))
            else {
                return false;
            };
            let mut owner_entries = sources
                .iter()
                .flat_map(|(_, source)| marked_entries(source, OWNER_MARKER))
                .collect::<Vec<_>>();
            owner_entries.sort_unstable();
            let mut expected_owner_entries = EXPECTED_OWNER_ENTRIES
                .iter()
                .map(|entry| (*entry).to_owned())
                .collect::<Vec<_>>();
            expected_owner_entries.sort_unstable();
            if owner_entries != expected_owner_entries {
                return false;
            }
            if sources
                .iter()
                .any(|(_, source)| contains_unowned_whole_config_writer(source))
            {
                return false;
            }

            // Function definitions carry a generic `<...>` after the name and
            // therefore do not match these exact call tokens. Every production
            // entry into the shared owner must have one durable inventory row.
            let owner_call_count = sources
                .iter()
                .map(|(_, source)| {
                    source.matches("mutate_private_config_file(").count()
                        + source.matches("mutate_private_config_file_async(").count()
                })
                .sum::<usize>();
            if owner_call_count != owner_entries.len() {
                return false;
            }

            let mut low_level = sources
                .iter()
                .flat_map(|(_, source)| marked_entries(source, LOW_LEVEL_MARKER))
                .collect::<Vec<_>>();
            low_level.sort_unstable();
            let mut expected_low_level = EXPECTED_LOW_LEVEL_PUBLICATIONS
                .iter()
                .map(|entry| (*entry).to_owned())
                .collect::<Vec<_>>();
            expected_low_level.sort_unstable();
            if low_level != expected_low_level {
                return false;
            }
            // One definition plus the inventoried calls, across every production
            // Rust source rather than only the two files that currently own them.
            // Any new lexically visible direct/one-function-alias sink in a
            // sibling module therefore turns this bounded inventory red even if
            // it avoids config.rs and cli.rs.
            let low_level_call_count = sources
                .iter()
                .map(|(_, source)| source.matches("write_private_config_atomic(").count())
                .sum::<usize>();
            if low_level_call_count != low_level.len() + 1
                || sources.iter().any(|(path, source)| {
                    !path.ends_with("src/config.rs")
                        && source.contains("write_private_config_atomic(")
                })
            {
                return false;
            }

            let Some((_, owner_tail)) =
                config_source.split_once("pub(crate) fn mutate_private_config_file<T>")
            else {
                return false;
            };
            let Some((owner, _)) =
                owner_tail.split_once("pub(crate) async fn mutate_private_config_file_async")
            else {
                return false;
            };
            let Some(validation) = owner.find("load_config_text(path, &replacement)") else {
                return false;
            };
            let Some(publication) = owner.find(LOW_LEVEL_MARKER) else {
                return false;
            };
            validation < publication
        }

        fn npm_generic_rollback_excludes_dm_config(source: &str) -> bool {
            let compact = source
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect::<String>();
            !compact.contains("join(configHome,\"throttle\",\"config.toml\")")
                && !compact.contains(".bak-pre-v4")
                && !compact.contains(".bak-inline-secrets")
        }

        let source_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut sources = Vec::new();
        collect_rust_sources(&source_root, &mut sources);
        let npm_installer_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/donor/npm/throttle/bin/throttle.mjs");
        let npm_installer = std::fs::read_to_string(&npm_installer_path).unwrap_or_else(|error| {
            panic!(
                "read npm installer source {}: {error}",
                npm_installer_path.display()
            )
        });
        assert!(
            sources.len() > 20
                && sources
                    .iter()
                    .any(|(path, _)| path.ends_with("src/bridge.rs"))
                && sources
                    .iter()
                    .any(|(path, _)| path.ends_with("src/state_engine/store.rs")),
            "writer inventory did not enumerate the complete recursive src tree"
        );
        assert!(
            inventory_accepts(&sources),
            "private-config owner markers, bounded direct/alias sink inventory, or exact-successor validation drifted"
        );
        assert!(
            npm_generic_rollback_excludes_dm_config(&npm_installer),
            "the generic npm rollback inventory must not enroll canonical DM-CONFIG or its migration backups"
        );
        let npm_rollback_bypass = npm_installer.replacen(
            "return [...new Set([",
            "return [...new Set([\n    join(configHome, \"throttle\", \"config.toml\"),",
            1,
        );
        assert_ne!(
            npm_rollback_bypass, npm_installer,
            "npm rollback sabotage did not reach the real state inventory"
        );
        assert!(
            !npm_generic_rollback_excludes_dm_config(&npm_rollback_bypass),
            "the inventory must turn red if generic npm rollback retakes canonical DM-CONFIG authority"
        );
        let (_, bridge_source) = sources
            .iter()
            .find(|(path, _)| path.ends_with("src/bridge.rs"))
            .expect("bridge source in recursive inventory");
        assert!(bridge_source.contains("codex_home.join(\"config.toml\")"));
        assert!(
            !contains_unowned_whole_config_writer(bridge_source),
            "Codex client scratch configuration is not the canonical Throttle config"
        );
        let (_, autoupdate_source) = sources
            .iter()
            .find(|(path, _)| path.ends_with("src/autoupdate.rs"))
            .expect("autoupdate source in recursive inventory");
        assert!(autoupdate_source.contains("pub fn config_path()"));
        assert!(
            !contains_unowned_whole_config_writer(autoupdate_source),
            "autoupdate.toml has a local config_path function but is not DM-CONFIG"
        );
        assert!(
            !contains_unowned_whole_config_writer(
                "fn read_only() { let canonical = crate::config::config_path(); \
                 let _file = std::fs::OpenOptions::new().read(true).open(canonical).unwrap(); }"
            ),
            "a no-write OpenOptions read is not a whole-config writer"
        );

        let mut bypassed = sources.clone();
        let (_, cli_source) = bypassed
            .iter_mut()
            .find(|(path, _)| path.ends_with("src/cli.rs"))
            .expect("cli source in recursive inventory");
        *cli_source = cli_source.replacen(
            "crate::config::mutate_private_config_file(path, |text| {",
            "bypass_private_config_owner(path, |text| {",
            1,
        );
        assert!(
            !inventory_accepts(&bypassed),
            "the inventory must turn red when an inventoried writer bypasses the shared owner"
        );
        let mut reopened = sources.clone();
        let (_, config_source) = reopened
            .iter_mut()
            .find(|(path, _)| path.ends_with("src/config.rs"))
            .expect("config source in recursive inventory");
        *config_source = config_source.replacen(
            "load_config_text(path, &replacement)",
            "load_config(Some(path))",
            1,
        );
        assert!(
            !inventory_accepts(&reopened),
            "the inventory must turn red when the owner stops validating the exact successor"
        );

        let mut sibling_bypass = sources.clone();
        let (_, bridge_source) = sibling_bypass
            .iter_mut()
            .find(|(path, _)| path.ends_with("src/bridge.rs"))
            .expect("bridge source in recursive inventory");
        bridge_source
            .push_str("\nfn planted_writer() { mutate_private_config_file(path, edit); }\n");
        assert!(
            !inventory_accepts(&sibling_bypass),
            "the inventory must turn red for an unmarked writer planted outside config.rs/cli.rs"
        );

        for planted in [
            "fn planted_write() { std::fs::write(crate::config::config_path(), b\"bypass\").unwrap(); }",
            "fn planted_imported_write() { use std::fs::write; write(crate::config::config_path(), b\"bypass\").unwrap(); }",
            "fn planted_create() { std::fs::File::create(crate::config::config_path()).unwrap(); }",
            "fn planted_rename() { std::fs::rename(temp, crate::config::config_path()).unwrap(); }",
            "fn planted_imported_rename() { use std::fs::rename; rename(temp, crate::config::config_path()).unwrap(); }",
            "fn planted_rename_away() { std::fs::rename(crate::config::config_path(), retired).unwrap(); }",
            "fn planted_remove_file() { std::fs::remove_file(crate::config::config_path()).unwrap(); }",
            "fn planted_imported_remove_dir_all() { use std::fs::remove_dir_all; remove_dir_all(crate::config::config_path()).unwrap(); }",
            "fn planted_hard_link() { std::fs::hard_link(source, crate::config::config_path()).unwrap(); }",
            "fn planted_imported_symlink() { use std::os::unix::fs::symlink; symlink(source, crate::config::config_path()).unwrap(); }",
            "fn planted_alias_write() { let canonical = crate::config::config_path(); fs::write(&canonical, b\"bypass\").unwrap(); }",
            "fn planted_alias_create() { let canonical = crate::config::config_path(); File::create(canonical.clone()).unwrap(); }",
            "fn planted_alias_rename() { let canonical = crate::config::config_path(); tokio::fs::rename(temp, &canonical).await.unwrap(); }",
            "fn planted_alias_copy() { let canonical = crate::config::config_path(); std::fs::copy(source, canonical).unwrap(); }",
            "fn planted_alias_open_options() { let canonical = crate::config::config_path(); let _file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&canonical).unwrap(); }",
            "fn planted_alias_tokio_open_options() { let canonical = crate::config::config_path(); let _file = tokio::fs::OpenOptions::new().append(true).open(&canonical).await.unwrap(); }",
            "fn planted_alias_file_options() { let canonical = crate::config::config_path(); let _file = std::fs::File::options().write(dynamic_write).open(&canonical).unwrap(); }",
        ] {
            let mut writer_bypass = sources.clone();
            let (_, bridge_source) = writer_bypass
                .iter_mut()
                .find(|(path, _)| path.ends_with("src/bridge.rs"))
                .expect("bridge source in recursive inventory");
            bridge_source.push_str(planted);
            assert!(
                !inventory_accepts(&writer_bypass),
                "the inventory accepted an unowned canonical-config writer: {planted}"
            );
        }

        let mut imported_alias_bypass = sources.clone();
        let (_, cli_source) = imported_alias_bypass
            .iter_mut()
            .find(|(path, _)| path.ends_with("src/cli.rs"))
            .expect("cli source in recursive inventory");
        cli_source.push_str(
            "\nfn planted_imported_alias() { let canonical = config_path(); \
             let second_alias = canonical.clone(); \
             std::fs::write(&second_alias, b\"bypass\").unwrap(); }\n",
        );
        assert!(
            !inventory_accepts(&imported_alias_bypass),
            "the inventory accepted an imported, two-statement canonical-path alias"
        );
    }

    fn try_load_fable_account(fields: &str) -> Result<Config> {
        let dir = temp_dir("config-fable-bounds");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            format!(
                "schema_version = 4\n[pools.claude]\nport = 8082\n\
                 [[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                 credential_source = \"throttle_store\"\ncredential_id = \"main\"\n{fields}\n"
            ),
        )
        .unwrap();
        let result = load_config(Some(&path));
        let _ = std::fs::remove_dir_all(dir);
        result
    }

    fn try_load_enabled_overflow_budget(value: &str) -> Result<Config> {
        let dir = temp_dir("config-overflow-budget-bounds");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            format!(
                "schema_version = 4\n[pools.claude]\nport = 8082\n\
                 [[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                 credential_source = \"throttle_store\"\ncredential_id = \"main\"\n\
                 [pools.claude.overflow]\nenabled = true\ndaily_budget_usd = {value}\n"
            ),
        )
        .unwrap();
        let result = load_config(Some(&path));
        let _ = std::fs::remove_dir_all(dir);
        result
    }

    #[test]
    fn fable_share_and_explicit_credit_are_validated_before_resolution() {
        let defaults = try_load_fable_account("").expect("absence retains defaults");
        assert_eq!(
            defaults.accounts[0].fable_subscription_share,
            DEFAULT_FABLE_SUBSCRIPTION_SHARE
        );
        assert_eq!(defaults.accounts[0].fable_credit_budget_usd, None);

        for fields in [
            "fable_subscription_share = 0.0\nfable_credit_budget_usd = 0.0",
            "fable_subscription_share = 1.0\nfable_credit_budget_usd = 9223372036854.0",
        ] {
            try_load_fable_account(fields)
                .unwrap_or_else(|error| panic!("valid Fable boundary rejected: {error:#}"));
        }

        for fields in [
            "fable_subscription_share = -0.1",
            "fable_subscription_share = 1.1",
            "fable_subscription_share = nan",
            "fable_subscription_share = inf",
            "fable_credit_budget_usd = -1.0",
            "fable_credit_budget_usd = nan",
            "fable_credit_budget_usd = inf",
            "fable_credit_budget_usd = 9223372036855.0",
        ] {
            assert!(
                try_load_fable_account(fields).is_err(),
                "invalid explicit Fable value reached resolved config: {fields}"
            );
        }
    }

    #[test]
    fn durable_config_budgets_enforce_positive_signed_ledger_range() {
        for valid in ["0.0000001", "9223372036854.0"] {
            try_load_enabled_overflow_budget(valid).unwrap_or_else(|error| {
                panic!("valid signed-range overflow budget {valid} rejected: {error:#}")
            });
            try_load_config_from_str(&format!(
                "schema_version = 4\n[classifier]\ndaily_budget_usd = {valid}\n"
            ))
            .unwrap_or_else(|error| {
                panic!("valid signed-range classifier budget {valid} rejected: {error:#}")
            });
        }

        for invalid in ["0.0", "-1.0", "nan", "inf", "9223372036855.0"] {
            let overflow_error = try_load_enabled_overflow_budget(invalid)
                .expect_err("invalid overflow budget must fail config loading")
                .to_string();
            assert!(
                overflow_error.contains("pools.claude.overflow.daily_budget_usd"),
                "overflow refusal must name its authority field: {overflow_error}"
            );

            let classifier_error = try_load_config_from_str(&format!(
                "schema_version = 4\n[classifier]\ndaily_budget_usd = {invalid}\n"
            ))
            .expect_err("invalid classifier budget must fail config loading")
            .to_string();
            assert!(
                classifier_error.contains("classifier.daily_budget_usd"),
                "classifier refusal must name its authority field: {classifier_error}"
            );
        }
    }

    #[test]
    fn legacy_overflow_env_override_is_absent_or_valid_never_silently_ignored() {
        assert_eq!(
            legacy_overflow_budget_from_env(|_| Err(std::env::VarError::NotPresent)).unwrap(),
            None
        );
        assert_eq!(
            legacy_overflow_budget_from_env(|_| Ok("42.5".into())).unwrap(),
            Some(42.5)
        );

        for invalid in ["", "garbage", "0", "-1", "nan", "inf", "9223372036855"] {
            let error = legacy_overflow_budget_from_env(|_| Ok(invalid.to_owned()))
                .expect_err("a present invalid override must not degrade to absence")
                .to_string();
            assert!(
                error.contains(&legacy_overflow_budget_env()),
                "override refusal must name the exact environment authority: {error}"
            );
        }
    }

    #[test]
    fn identical_duplicate_account_attachments_are_collapsed() {
        let dir = temp_dir("config-identical-duplicate-account");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.codex]
[[pools.codex.accounts]]
name = "duplicate@example.com"
provider = "openai"
credential_source = "local-store"
credential_id = "codex/duplicate@example.com"
[[pools.codex.accounts]]
name = "duplicate@example.com"
provider = "openai"
credential_source = "local-store"
credential_id = "codex/duplicate@example.com"
"#,
        )
        .unwrap();

        let config = load_config(Some(&path))
            .expect("an identical repeated attachment must not take down the CLI");
        assert_eq!(
            config
                .accounts
                .iter()
                .filter(|account| account.name == "codex/duplicate@example.com")
                .count(),
            1
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn conflicting_duplicate_account_attachments_have_actionable_error() {
        let dir = temp_dir("config-conflicting-duplicate-account");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.codex]
[[pools.codex.accounts]]
name = "duplicate@example.com"
provider = "openai"
credential_source = "local-store"
credential_id = "codex/first"
[[pools.codex.accounts]]
name = "duplicate@example.com"
provider = "openai"
credential_source = "local-store"
credential_id = "codex/second"
"#,
        )
        .unwrap();

        let error = load_config(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("Conflicting duplicate account 'codex/duplicate@example.com'"));
        assert!(error.contains(&path.display().to_string()));
        assert!(error.contains("Keep one account block"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// lanes2 D2 / INT-11: idempotent custody on the classic engine is OFF
    /// unless the operator activates it, and the key is a plain boolean.
    #[test]
    fn lane_message_custody_is_off_by_default_and_activates_only_explicitly() {
        assert!(
            !load_config_from_str("schema_version = 4\n")
                .server
                .lane_message_custody
        );
        assert!(!ServerConfig::default().lane_message_custody);
        assert!(
            load_config_from_str("schema_version = 4\n[server]\nlane_message_custody = true\n")
                .server
                .lane_message_custody
        );
        assert!(try_load_config_from_str(
            "schema_version = 4\n[server]\nlane_message_custody = \"yes\"\n"
        )
        .is_err());
    }

    /// WP-2 step 0 (BEY-7180): gateway attachment mode is opt-in. Absent, the
    /// managed Claude attachment stays in API-key mode; only an explicit
    /// boolean `true` selects gateway mode.
    #[test]
    fn claude_gateway_attachment_is_off_by_default_and_activates_only_explicitly() {
        assert!(
            !load_config_from_str("schema_version = 4\n")
                .server
                .claude_gateway_attachment
        );
        assert!(!ServerConfig::default().claude_gateway_attachment);
        assert!(
            load_config_from_str(
                "schema_version = 4\n[server]\nclaude_gateway_attachment = true\n"
            )
            .server
            .claude_gateway_attachment
        );
        assert!(try_load_config_from_str(
            "schema_version = 4\n[server]\nclaude_gateway_attachment = \"1\"\n"
        )
        .is_err());
    }

    #[test]
    fn lane_roles_trust_anchor_parses_and_refuses_half_or_bad_anchors() {
        let cfg = load_config_from_str("schema_version = 4\n");
        assert_eq!(cfg.server.lane_roles, None);
        let key = "11".repeat(32);
        let valid = ed25519_dalek::SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .to_bytes();
        let valid = hex::encode(valid);
        let cfg = load_config_from_str(&format!(
            "schema_version = 4\n[server.lane_roles]\norigin = \"platform:org\"\n\
             public_key = \"{valid}\"\nprojection_path = \"/tmp/roles.projection\"\n"
        ));
        let roles = cfg.server.lane_roles.expect("anchor loads");
        assert_eq!(roles.origin, "platform:org");
        assert_eq!(roles.projection_path, "/tmp/roles.projection");
        for (config, needle) in [
            (
                "schema_version = 4\n[server.lane_roles]\norigin = \"platform:org\"\n".to_owned(),
                "needs both",
            ),
            // An anchor without a projection path would boot back onto the
            // [server] keys after a restart: refused.
            (
                format!(
                    "schema_version = 4\n[server.lane_roles]\norigin = \"o\"\n\
                     public_key = \"{valid}\"\n"
                ),
                "projection_path",
            ),
            (
                format!(
                    "schema_version = 4\n[server.lane_roles]\norigin = \"o\"\n\
                     public_key = \"{valid}\"\nprojection_path = \" \"\n"
                ),
                "projection_path",
            ),
            (
                format!(
                    "schema_version = 4\n[server.lane_roles]\norigin = \"has space\"\n\
                     public_key = \"{key}\"\nprojection_path = \"/tmp/r\"\n"
                ),
                "origin",
            ),
            (
                "schema_version = 4\n[server.lane_roles]\norigin = \"o\"\npublic_key = \"xyz\"\n\
                 projection_path = \"/tmp/r\"\n"
                    .to_owned(),
                "public_key",
            ),
            (
                format!(
                    "schema_version = 4\n[server.lane_roles]\norigin = \"o\"\n\
                     public_key = \"{valid}\"\ntypo = 1\n"
                ),
                "typo",
            ),
            // The persisted projection is the revision high-water mark: a
            // path resolved against the daemon's working directory (relative,
            // or `~`, which is never expanded) is refused.
            (
                format!(
                    "schema_version = 4\n[server.lane_roles]\norigin = \"o\"\n\
                     public_key = \"{valid}\"\nprojection_path = \"lane-roles.projection\"\n"
                ),
                "must be an absolute path",
            ),
            (
                format!(
                    "schema_version = 4\n[server.lane_roles]\norigin = \"o\"\n\
                     public_key = \"{valid}\"\nprojection_path = \"~/x\"\n"
                ),
                "must be an absolute path",
            ),
        ] {
            let error = try_load_config_from_str(&config)
                .expect_err("a bad lane role anchor must refuse the config");
            let error = format!("{error:#}");
            assert!(error.contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn lane_bus_role_keys_parse_validate_and_default_empty() {
        let cfg = load_config_from_str("schema_version = 4\n");
        assert_eq!(cfg.server.lane_fleet_admin, None);
        assert!(cfg.server.lane_coordinators.is_empty());
        // The shapes Lanes stamps: the lane `@<board>.<slug>` carries the
        // trace `lanes/<board>/<board>--<slug>` (lane ids keep their board
        // prefix). The coordinator table is keyed by board, and a board may
        // name a lane of another board (here the fleet admin coordinates
        // `ops`).
        let admin_trace = "lanes/fleet-management/fleet-management--fleet-management";
        let cfg = load_config_from_str(&format!(
            "schema_version = 4\n[server]\nlane_fleet_admin = \"{admin_trace}\"\n\
             [server.lane_coordinators]\ngranite = \"lanes/granite/granite--granite\"\n\
             code = \"lanes/code/code--coordinator\"\nops = \"{admin_trace}\"\n"
        ));
        let roles = crate::lane_bus::registry::LaneRoles::from_server(&cfg.server);
        let admin = crate::lane_bus::LaneTrace::parse(admin_trace).unwrap();
        assert_eq!(roles.fleet_admin(), Some(&admin));
        assert_eq!(
            roles.coordinator_of("granite").map(|trace| trace.as_str()),
            Some("lanes/granite/granite--granite")
        );
        assert_eq!(roles.coordinator_of("ops"), Some(&admin));
        assert!(
            roles.shape_warnings().is_empty(),
            "the shapes Lanes stamps raise no warning: {:?}",
            roles.shape_warnings()
        );
        // A grammatical value without the board prefix loads (Lanes may not
        // have started the lane yet) but is reported, never silent.
        let cfg = load_config_from_str(
            "schema_version = 4\n[server]\nlane_fleet_admin = \"lanes/fleet-management/fleet-management\"\n",
        );
        let warnings =
            crate::lane_bus::registry::LaneRoles::from_server(&cfg.server).shape_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("lanes/fleet-management/fleet-management--fleet-management"),
            "the warning names the trace Lanes stamps: {}",
            warnings[0]
        );
        for (config, needle) in [
            (
                "schema_version = 4\n[server]\nlane_fleet_admin = \"@fleet-management.fleet-management\"\n",
                "lane_fleet_admin",
            ),
            (
                "schema_version = 4\n[server.lane_coordinators]\ngranite = \"lanes/granite\"\n",
                "lane_coordinators.granite",
            ),
            (
                "schema_version = 4\n[server.lane_coordinators]\n\"../x\" = \"lanes/x/x--a\"\n",
                "lane_coordinators key",
            ),
        ] {
            let error = try_load_config_from_str(config)
                .expect_err("an invalid lane role must refuse the config")
                .to_string();
            assert!(error.contains(needle), "{needle}: {error}");
        }
        // The former list spelling is not a role authority: it refuses.
        assert!(try_load_config_from_str(
            "schema_version = 4\n[server]\nlane_coordinators = [\"lanes/granite/granite--granite\"]\n",
        )
        .is_err());
    }

    /// Lanes 2.0 plan lane D4: `[server.ingress]` and `[server.lanes_binding]`
    /// default to the dev profile and to "every credential unbound", accept
    /// partial tables, and refuse a zero bound, an unknown key, a raw
    /// credential and an overlapping credential at load.
    #[test]
    fn lanes2_ingress_and_binding_tables_parse_default_and_refuse_bad_values() {
        use crate::ingress_manifest::IngressManifest;
        let cfg = load_config_from_str("schema_version = 4\n");
        assert_eq!(cfg.server.ingress, IngressManifest::dev_profile());
        assert_eq!(cfg.server.lanes_binding, LanesBindingConfig::default());
        assert!(!cfg.server.lanes_binding.is_active());

        let digest = format!("sha256:{}", "a".repeat(64));
        let cfg = load_config_from_str(&format!(
            "schema_version = 4\n[server]\nremote_key = \"lanes-d4-remote\"\n\
             [server.ingress]\nmax_body_bytes = 1048576\nmax_inflight_bodies = 8\n\
             [server.lanes_binding]\ndefault_mode = \"managed\"\nunbound_credentials = [\"{digest}\"]\n"
        ));
        assert_eq!(cfg.server.ingress.max_body_bytes, 1_048_576);
        assert_eq!(cfg.server.ingress.max_inflight_bodies, 8);
        assert_eq!(
            cfg.server.ingress.max_request_streams,
            IngressManifest::dev_profile().max_request_streams
        );
        assert!(cfg.server.lanes_binding.is_active());
        assert_eq!(
            cfg.server.lanes_binding.mode_for(Some(&digest)),
            LanesCredentialMode::Unbound
        );
        assert_eq!(
            cfg.server.lanes_binding.mode_for(None),
            LanesCredentialMode::Managed
        );

        let overlap = format!(
            "schema_version = 4\n[server.lanes_binding]\nmanaged_credentials = [\"{digest}\"]\n\
             unbound_credentials = [\"{digest}\"]\n"
        );
        for (config, needle) in [
            (
                "schema_version = 4\n[server.ingress]\nmax_body_bytes = 0\n".to_owned(),
                "max_body_bytes",
            ),
            (
                "schema_version = 4\n[server.ingress]\nunknown_bound = 1\n".to_owned(),
                "unknown_bound",
            ),
            (
                "schema_version = 4\n[server.lanes_binding]\nmanaged_credentials = [\"plain-token\"]\n"
                    .to_owned(),
                "sha256",
            ),
            (overlap, "both managed and unbound"),
            // A local_open data plane verifies no credential: a list naming
            // one could be bypassed by omitting it, so it refuses to load.
            (
                format!(
                    "schema_version = 4\n[server.lanes_binding]\nmanaged_credentials = [\"{digest}\"]\n"
                ),
                "require server.remote_key",
            ),
            (
                format!(
                    "schema_version = 4\n[server.lanes_binding]\ndefault_mode = \"managed\"\nunbound_credentials = [\"{digest}\"]\n"
                ),
                "require server.remote_key",
            ),
        ] {
            let error = try_load_config_from_str(&config)
                .expect_err("an invalid Lanes 2.0 table must refuse the config");
            let rendered = format!("{error:#}");
            assert!(rendered.contains(needle), "{needle}: {rendered}");
        }

        // `default_mode` alone is valid on a local_open data plane.
        let cfg = load_config_from_str(
            "schema_version = 4\n[server.lanes_binding]\ndefault_mode = \"managed\"\n",
        );
        assert_eq!(
            cfg.server.lanes_binding.admission_mode(None, false),
            LanesCredentialMode::Managed
        );
        // A table built in code with a managed list on an unauthenticated
        // listener fails closed: every request is managed.
        let mut in_code = LanesBindingConfig::default();
        in_code.managed_credentials.insert(digest.clone());
        let other = format!("sha256:{}", "b".repeat(64));
        assert_eq!(
            in_code.admission_mode(Some(&other), false),
            LanesCredentialMode::Managed
        );
        assert_eq!(
            in_code.admission_mode(Some(&other), true),
            LanesCredentialMode::Unbound
        );
    }

    #[test]
    fn config_without_goals_stays_schema_v4() {
        let cfg = load_config_from_str("schema_version = 4\n");
        assert_eq!(cfg.schema_version, 4);
    }

    #[test]
    fn goals_tables_are_retired_with_actionable_guidance() {
        let error = try_load_config_from_str(
            "schema_version = 4\n[goals.stay_green]\nobjective = \"keep claude green\"\npriority = 7\ntier = \"interactive\"\npool = \"claude\"\n",
        )
        .expect_err("a former goal must not be silently ignored")
        .to_string();
        assert!(error.contains("[goals.*] was retired"), "{error}");
        assert!(error.contains("remove the goals tables"), "{error}");
    }

    #[test]
    fn reconciler_money_and_surge_keys_are_tombstoned_even_at_zero_or_empty() {
        let cases = [
            (
                "schema_version = 4\n[server]\nfleet_emergency_ceiling_usd = 0.0\n",
                "[server].fleet_emergency_ceiling_usd",
            ),
            (
                "schema_version = 4\n[api_overflow]\npriority_surge_enabled = false\n",
                "api_overflow.priority_surge_enabled",
            ),
            (
                "schema_version = 4\n[api_overflow]\nsurge_grantors = []\n",
                "api_overflow.surge_grantors",
            ),
            (
                "schema_version = 4\n[pools.claude]\nport = 8082\n[pools.claude.overflow]\nsurge_grantors = []\n",
                "pools.claude.overflow.surge_grantors",
            ),
        ];

        for (config, key) in cases {
            // The last case already declares `[pools.claude]`; appending the
            // generic helper's second table header makes TOML reject the
            // fixture before the tombstone validator can observe the key.
            // Add only the serving account for that shape so this detector
            // continues to exercise production validation rather than parser
            // failure (the fixture-capability trap).
            let result = if config.contains("[pools.claude]") {
                try_load_exact_config_from_str(&format!(
                    "{config}\n[[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\ncredential_source = \"throttle_store\"\ncredential_id = \"main\"\n"
                ))
            } else {
                try_load_config_from_str(config)
            };
            let error = result
                .expect_err("a retired key must not be silently ignored")
                .to_string();
            assert!(error.contains(key), "{key}: {error}");
            assert!(error.contains("remove this key"), "{key}: {error}");
        }
    }

    #[test]
    fn legacy_request_timeout_still_parses_and_stream_timeouts_default() {
        // Back-compat: configs that set the request timeout keep parsing; it
        // bounds header and non-streaming waits (BEY-7179) and never caps
        // stream length. The connect/idle timeouts resolve to their defaults
        // when absent.
        let dir = temp_dir("config-legacy-timeout");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[server]
request_timeout_secs = 300
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(config.server.request_timeout_secs, 300);
        assert_eq!(config.server.connect_timeout_secs, 15);
        assert_eq!(config.server.stream_idle_timeout_secs, None);
        assert_eq!(config.stream_idle_timeout_secs("claude"), 120);
        assert_eq!(config.stream_idle_timeout_secs("codex"), 300);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn explicit_stream_timeouts_are_resolved_from_config() {
        let dir = temp_dir("config-stream-timeouts");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[server]
connect_timeout_secs = 7
stream_idle_timeout_secs = 45
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(config.server.connect_timeout_secs, 7);
        assert_eq!(config.server.stream_idle_timeout_secs, Some(45));
        assert_eq!(config.stream_idle_timeout_secs("codex"), 45);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn request_timeout_defaults_to_600_and_refuses_zero_or_unrepresentable() {
        let config = try_load_config_from_str("schema_version = 4\n[server]\n").unwrap();
        assert_eq!(config.server.request_timeout_secs, 600);
        let error =
            try_load_config_from_str("schema_version = 4\n[server]\nrequest_timeout_secs = 0\n")
                .expect_err("a zero request timeout would time out every attempt at dispatch")
                .to_string();
        assert!(
            error.contains("server.request_timeout_secs must be greater than zero"),
            "{error}"
        );
        // TOML integers are i64: its maximum is the largest spellable value.
        let error = try_load_config_from_str(&format!(
            "schema_version = 4\n[server]\nrequest_timeout_secs = {}\n",
            i64::MAX
        ))
        .expect_err("an unrepresentable request deadline must fail config loading")
        .to_string();
        assert!(
            error.contains("server.request_timeout_secs exceeds the monotonic deadline range"),
            "{error}"
        );
        assert!(validate_request_timeout(u64::MAX).is_err());
        assert!(validate_request_timeout(600).is_ok());
    }

    #[test]
    fn server_transport_timeouts_and_duration_conversions_fail_closed() {
        for field in ["connect_timeout_secs", "stream_idle_timeout_secs"] {
            let error =
                try_load_config_from_str(&format!("schema_version = 4\n[server]\n{field} = 0\n"))
                    .expect_err("zero transport timeouts must not reach the forwarder")
                    .to_string();
            assert!(
                error.contains(&format!("server.{field} must be greater than zero")),
                "unexpected validation error for {field}: {error}"
            );
        }

        for (field, multiplier, expected) in [
            (
                "sticky_ttl_minutes",
                60_000_u64,
                "server.sticky_ttl_minutes exceeds the millisecond duration range",
            ),
            (
                "expiry_soon_minutes",
                60_u64,
                "server.expiry_soon_minutes exceeds the second duration range",
            ),
        ] {
            let overflowing = u64::MAX / multiplier + 1;
            let error = try_load_config_from_str(&format!(
                "schema_version = 4\n[server]\n{field} = {overflowing}\n"
            ))
            .expect_err("overflowing duration conversions must fail config loading")
            .to_string();
            assert!(
                error.contains(expected),
                "unexpected validation error for {field}: {error}"
            );
        }
    }

    #[test]
    fn provider_idle_timeout_precedence_and_validation() {
        for (server, pool, expected) in [
            (None, None, 300),
            (Some(120), None, 120),
            (Some(17), Some(42), 42),
            (None, Some(90), 90),
        ] {
            let mut source = String::from("schema_version = 4\n[server]\n");
            if let Some(value) = server {
                source.push_str(&format!("stream_idle_timeout_secs = {value}\n"));
            }
            source.push_str("[pools.codex]\n");
            if let Some(value) = pool {
                source.push_str(&format!("stream_idle_timeout_secs = {value}\n"));
            }
            let config = try_load_config_from_str(&source).unwrap();
            assert_eq!(config.stream_idle_timeout_secs("codex"), expected);
            assert_eq!(
                config.stream_idle_timeout_secs("claude"),
                server.unwrap_or(120)
            );
        }
        for pool in ["claude", "codex"] {
            // The convenience helper appends a Claude table; use the exact
            // source so the Claude arm cannot fail on a duplicate table first.
            let error = try_load_exact_config_from_str(&format!(
                "schema_version = 4\n[server]\n[pools.{pool}]\nstream_idle_timeout_secs = 0\n"
            ))
            .unwrap_err();
            assert!(error
                .to_string()
                .contains(&format!("pools.{pool}.stream_idle_timeout_secs")));
        }
        assert!(validate_stream_idle_timeout(u64::MAX, "server").is_err());
        assert!(validate_stream_idle_timeout(u64::MAX, "pools.codex").is_err());
    }

    #[test]
    fn enabled_health_checks_reject_zero_interval_and_timeout() {
        for (field, expected) in [
            (
                "health_check_interval_secs",
                "server.health_check_interval_secs must be greater than zero",
            ),
            (
                "health_check_timeout_secs",
                "server.health_check_timeout_secs must be greater than zero",
            ),
        ] {
            let config =
                format!("schema_version = 4\n[server]\nhealth_check_enabled = true\n{field} = 0\n");
            let error = try_load_config_from_str(&config)
                .expect_err("enabled health checks must reject zero timing")
                .to_string();
            assert!(
                error.contains(expected),
                "unexpected validation error for {field}: {error}"
            );
        }
    }

    #[test]
    fn disabled_health_checks_may_retain_legacy_zero_timing() {
        let config = load_config_from_str(
            "schema_version = 4\n[server]\nhealth_check_enabled = false\nhealth_check_interval_secs = 0\nhealth_check_timeout_secs = 0\n",
        );
        assert!(!config.server.health_check_enabled);
        assert_eq!(config.server.health_check_interval_secs, 0);
        assert_eq!(config.server.health_check_timeout_secs, 0);
    }

    #[test]
    fn enabled_health_checks_reject_unrepresentable_interval_and_timeout() {
        for (field, expected) in [
            (
                "health_check_interval_secs",
                "server.health_check_interval_secs exceeds",
            ),
            (
                "health_check_timeout_secs",
                "server.health_check_timeout_secs exceeds the monotonic deadline range",
            ),
        ] {
            let config = format!(
                "schema_version = 4\n[server]\nhealth_check_enabled = true\n{field} = {}\n",
                i64::MAX
            );
            let error = try_load_config_from_str(&config)
                .expect_err("enabled health checks must reject hostile timing authority")
                .to_string();
            assert!(
                error.contains(expected),
                "unexpected hostile-timing validation error for {field}: {error}"
            );
        }
    }

    #[test]
    fn configured_health_check_timing_keeps_exact_platform_boundaries() {
        fn largest_representable_seconds(
            now: std::time::Instant,
            mut accepted: u64,
            mut refused: u64,
        ) -> u64 {
            while accepted < refused {
                let midpoint =
                    u64::try_from((u128::from(accepted) + u128::from(refused)).div_ceil(2))
                        .unwrap();
                if now
                    .checked_add(std::time::Duration::from_secs(midpoint))
                    .is_some()
                {
                    accepted = midpoint;
                } else {
                    refused = midpoint - 1;
                }
            }
            accepted
        }

        let now = std::time::Instant::now();
        let interval_upper = u64::MAX / 1_000;
        let exact_interval = largest_representable_seconds(now, 1, interval_upper);
        let interval = checked_health_check_timing_at(now, exact_interval, 1).unwrap();
        assert_eq!(interval.interval.as_secs(), exact_interval);
        assert_eq!(interval.interval_ms, exact_interval * 1_000);
        assert!(
            checked_health_check_timing_at(now, exact_interval + 1, 1).is_err(),
            "the first interval outside the checked platform/millisecond domain must refuse"
        );

        let exact_timeout = largest_representable_seconds(now, 1, u64::MAX);
        assert!(
            exact_timeout < u64::MAX,
            "u64::MAX seconds must exceed every supported monotonic Instant domain"
        );
        let timeout = checked_health_check_timing_at(now, 1, exact_timeout).unwrap();
        assert_eq!(timeout.timeout.as_secs(), exact_timeout);
        assert!(
            checked_health_check_timing_at(now, 1, exact_timeout + 1).is_err(),
            "the first unrepresentable timeout must refuse"
        );
    }

    #[test]
    fn production_health_check_config_rejects_unchecked_timing_sabotage() {
        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            production.contains("fn checked_health_check_timing_at(")
                && production.contains(".checked_mul(1_000)")
                && production.contains("now.checked_add(interval)")
                && production.contains("now.checked_add(timeout)")
                && production.contains(
                    "checked_health_check_timing(health_check_interval_secs, health_check_timeout_secs)?;",
                )
        }

        let source = include_str!("config.rs");
        assert!(contract(source));
        for (needle, sabotage) in [
            (".checked_mul(1_000)", ".saturating_mul(1_000)"),
            ("now.checked_add(interval)", "Some(now + interval)"),
            ("now.checked_add(timeout)", "Some(now + timeout)"),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, source,
                "timing sabotage premise missing: {needle}"
            );
            assert!(
                !contract(&sabotaged),
                "restoring unchecked health-check timing must turn red: {needle}"
            );
        }
    }

    #[test]
    fn priority_accounts_parse_and_default_empty() {
        let dir = temp_dir("config-priority-accounts");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[pools.claude]
port = 8082
priority_accounts = ["fresh-1", "fresh-2"]
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(
            config.pools.claude.priority_accounts,
            vec!["fresh-1".to_owned(), "fresh-2".to_owned()]
        );
        // Absent key resolves to an empty reserve (guard disabled).
        assert!(config.pools.codex.priority_accounts.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn deprecated_priority_accounts_cannot_partition_the_pool() {
        let dir = temp_dir("config-priority-all-reserved");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[pools.claude]
port = 8082
priority_accounts = ["a", "b"]
[[pools.claude.accounts]]
name = "a"
provider = "anthropic"
credential_source = "throttle_store"
[[pools.claude.accounts]]
name = "b"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(
            config.pools.claude.priority_accounts,
            vec!["claude/a".to_owned(), "claude/b".to_owned()]
        );
        assert_eq!(
            config.accounts.len(),
            2,
            "deprecated reserve metadata must not remove either account"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn priority_accounts_proper_subset_loads() {
        let dir = temp_dir("config-priority-subset");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[pools.claude]
port = 8082
priority_accounts = ["a"]
[[pools.claude.accounts]]
name = "a"
provider = "anthropic"
credential_source = "throttle_store"
[[pools.claude.accounts]]
name = "b"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        // Normalized only for stable compatibility/status output.
        assert_eq!(
            config.pools.claude.priority_accounts,
            vec!["claude/a".to_owned()]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn priority_accounts_unknown_name_warns_but_loads() {
        // A legacy value is ignored and never a hard failure.
        let dir = temp_dir("config-priority-unknown");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[pools.claude]
port = 8082
priority_accounts = ["ghost"]
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(
            config.pools.claude.priority_accounts,
            vec!["ghost".to_owned()]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn codex_priority_accounts_warns_but_loads() {
        // The retired key parses and loads with a warning instead of failing.
        let dir = temp_dir("config-priority-codex");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[pools.codex]
priority_accounts = ["cx"]
[[pools.codex.accounts]]
name = "cx"
provider = "openai"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        // Normalized to the pool-scoped runtime name at load.
        assert_eq!(
            config.pools.codex.priority_accounts,
            vec!["codex/cx".to_owned()]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn priority_accounts_normalize_to_pool_scoped_names() {
        // Schema-v2 pool accounts are renamed to "claude/<name>" at load.
        // Retired entries are normalized only to keep status output stable.
        let dir = temp_dir("config-priority-normalize");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[pools.claude]
port = 8082
priority_accounts = ["a", "claude/b", "typo-name"]
[[pools.claude.accounts]]
name = "a"
provider = "anthropic"
credential_source = "throttle_store"
[[pools.claude.accounts]]
name = "b"
provider = "anthropic"
credential_source = "throttle_store"
[[pools.claude.accounts]]
name = "c"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(
            config.pools.claude.priority_accounts,
            vec![
                "claude/a".to_owned(),
                "claude/b".to_owned(),
                "typo-name".to_owned()
            ]
        );
        // The normalized names must be the ones routing sees on accounts.
        assert!(config.accounts.iter().any(|a| a.name == "claude/a"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn shannon_gateway_requires_a_docker_reachable_distinct_pair() {
        let dir = temp_dir("config-shannon-gateway");
        let path = dir.join("config.toml");
        let base = config_template(&[("main", "max")]);
        let enabled = base.replace(
            "log_level = \"info\"",
            "log_level = \"info\"\nshannon_gateway_host = \"0.0.0.0\"\nshannon_gateway_port = 18082",
        );
        std::fs::write(&path, &enabled).unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(
            config.server.shannon_gateway_host.as_deref(),
            Some("0.0.0.0")
        );
        assert_eq!(config.server.shannon_gateway_port, Some(18_082));

        std::fs::write(
            &path,
            enabled.replace("shannon_gateway_host = \"0.0.0.0\"\n", ""),
        )
        .unwrap();
        assert!(load_config(Some(&path))
            .unwrap_err()
            .to_string()
            .contains("configured together"));

        std::fs::write(&path, enabled.replace("0.0.0.0", "127.0.0.1")).unwrap();
        assert!(load_config(Some(&path))
            .unwrap_err()
            .to_string()
            .contains("not loopback"));

        std::fs::write(&path, enabled.replace("18082", "8082")).unwrap();
        assert!(load_config(Some(&path))
            .unwrap_err()
            .to_string()
            .contains("distinct"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn config_without_relay_url_parses_and_leaves_it_unset() {
        let dir = temp_dir("config-no-relay");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        // No baked default relay domain — unset stays unset until resolved on use.
        assert_eq!(config.server.relay_url, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn explicit_relay_url_in_config_is_kept_unchanged() {
        let dir = temp_dir("config-relay");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[server]
relay_url = "https://relay.operator.example"
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(
            config.server.relay_url.as_deref(),
            Some("https://relay.operator.example")
        );
        assert_eq!(
            resolve_relay_url(config.server.relay_url.as_deref()).unwrap(),
            "https://relay.operator.example"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resolve_relay_prefers_config_then_env_then_typed_error() {
        // Config value wins outright (env never consulted).
        assert_eq!(
            resolve_relay(
                Some("https://relay.mine.example"),
                "THROTTLE_RELAY_TEST_UNUSED"
            )
            .unwrap(),
            "https://relay.mine.example"
        );

        // Env fallback — unique var name so parallel tests can't race on it.
        std::env::set_var("THROTTLE_RELAY_TEST_ENV_FALLBACK", "wss://ws.mine.example");
        assert_eq!(
            resolve_relay(None, "THROTTLE_RELAY_TEST_ENV_FALLBACK").unwrap(),
            "wss://ws.mine.example"
        );
        std::env::remove_var("THROTTLE_RELAY_TEST_ENV_FALLBACK");

        // Nothing configured → typed error with the actionable message.
        let err = resolve_relay(None, "THROTTLE_RELAY_TEST_UNSET").unwrap_err();
        assert_eq!(
            err,
            NoRelayConfigured {
                env_hint: "THROTTLE_RELAY_TEST_UNSET".to_owned()
            }
        );
        assert_eq!(
            resolve_relay(Some("   "), "THROTTLE_RELAY_TEST_UNSET").unwrap_err(),
            err
        );
        let msg = NoRelayConfigured {
            env_hint: "THROTTLE_RELAY_URL".to_owned(),
        }
        .to_string();
        assert_eq!(
            msg,
            "no relay configured: deploy relay/ to your own domain and set relay_url in config.toml or THROTTLE_RELAY_URL"
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    fn throttle_test_upstream_overrides_server_and_account_upstreams() {
        // The daemon-spawn harness points a real spawned binary at a loopback
        // mock via THROTTLE_TEST_UPSTREAM. Prove the debug-only seam replaces
        // BOTH the server-level upstream and the resolved account upstream.
        let dir = temp_dir("config-test-upstream");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();

        // Unique loopback value the string SSRF blocklist would otherwise reject
        // at validate time — proving the override lands AFTER validation.
        std::env::set_var("THROTTLE_TEST_UPSTREAM", "http://127.0.0.1:65535");
        let config = load_config(Some(&path)).unwrap();
        std::env::remove_var("THROTTLE_TEST_UPSTREAM");

        assert_eq!(config.server.upstream_url, "http://127.0.0.1:65535");
        let acct = config
            .accounts
            .iter()
            .find(|a| a.name.ends_with("main"))
            .expect("claude/main account present");
        assert_eq!(acct.upstream_url.as_deref(), Some("http://127.0.0.1:65535"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn capacity_and_budgets_sections_parse_with_defaults() {
        let dir = temp_dir("config-capacity");
        let path = dir.join("config.toml");
        // No [capacity]/[budgets] sections → documented defaults.
        std::fs::write(
            &path,
            r#"
schema_version = 2
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert!((config.capacity.default_cap_5h - 3_000_000.0).abs() < 1e-6);
        assert!((config.capacity.default_cap_7d - 24_000_000.0).abs() < 1e-6);
        assert!((config.budgets.client_errors_per_hour - 0.0).abs() < 1e-9);
        assert!((config.budgets.upstream_429_rate - 0.05).abs() < 1e-9);
        assert!((config.budgets.queue_timeouts_per_hour - 10.0).abs() < 1e-9);

        // Explicit sections override the defaults.
        std::fs::write(
            &path,
            r#"
schema_version = 2
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
[capacity]
default_cap_5h = 1000000
default_cap_7d = 8000000
[budgets]
client_errors_per_hour = 2.0
upstream_429_rate = 0.1
queue_timeouts_per_hour = 5.0
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert!((config.capacity.default_cap_5h - 1_000_000.0).abs() < 1e-6);
        assert!((config.capacity.default_cap_7d - 8_000_000.0).abs() < 1e-6);
        assert!((config.budgets.client_errors_per_hour - 2.0).abs() < 1e-9);
        assert!((config.budgets.upstream_429_rate - 0.1).abs() < 1e-9);
        assert!((config.budgets.queue_timeouts_per_hour - 5.0).abs() < 1e-9);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The compatibility key accepts only the no-op `none`; former active
    /// values and typos fail during loading rather than reaching mutation.
    #[test]
    fn server_reconciler_mode_resolves_and_rejects_unknown_values() {
        let dir = temp_dir("config-reconciler-mode");
        let path = dir.join("config.toml");
        let write = |extra: &str| {
            std::fs::write(
                &path,
                format!(
                    r#"
schema_version = 2
[server]
host = "127.0.0.1"
{extra}
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
"#
                ),
            )
            .unwrap();
        };

        write("");
        load_config(Some(&path))
            .expect("an absent [server] reconciler must not become a runtime dependency");

        write("reconciler = \"none\"\n");
        load_config(Some(&path)).expect("the one-release no-op alias remains accepted");

        for retired in ["shadow", "live"] {
            write(&format!("reconciler = \"{retired}\"\n"));
            let error = load_config(Some(&path))
                .expect_err("a retired reconciler mode must fail config loading")
                .to_string();
            assert!(error.contains(retired), "{error}");
            assert!(error.contains("one durable actuator"), "{error}");
            assert!(error.contains("remove the option"), "{error}");
        }

        write("reconciler = \"shdow\"\n");
        let err = load_config(Some(&path))
            .expect_err("a typo'd reconciler mode must fail the load, not default")
            .to_string();
        assert!(
            err.contains("reconciler") && err.contains("shdow"),
            "the error must name the key and the bad value: {err}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn v2_config_scopes_native_accounts_and_overflow() {
        let dir = temp_dir("config-v2");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[server]
host = "127.0.0.1"
control_port = 19081
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
[pools.codex]
port = 8083
[[pools.codex.accounts]]
name = "main"
provider = "openai"
credential_source = "throttle_store"
[pools.codex.overflow]
enabled = true
key_env = "THROTTLE_TEST_MISSING_OPENAI_KEY"
daily_budget_usd = 500
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(config.schema_version, 2);
        assert_eq!(config.pools.codex.port, 8083);
        assert!(config.accounts.iter().any(|a| a.name == "claude/main"));
        assert!(config.accounts.iter().any(|a| a.name == "codex/main"));
        assert_eq!(
            config.pools.codex.overflow.account.as_deref(),
            Some("codex/api-overflow")
        );
        assert!(config
            .accounts
            .iter()
            .any(|a| a.name == "codex/api-overflow" && a.provider == Provider::OpenAIApi));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn emergency_ceiling_can_only_lower_the_enforced_daily_cap() {
        // DEF-136: before this the key was validated at load and read by nothing,
        // so an operator who recorded a ceiling still paid the full daily budget.
        let base = ApiOverflowConfig {
            daily_budget_usd: 300.0,
            ..ApiOverflowConfig::default()
        };

        // Absent = no extra bound.
        assert_eq!(base.effective_daily_budget_usd(), 300.0);

        // A lower ceiling binds.
        let tightened = ApiOverflowConfig {
            emergency_ceiling_usd: Some(50.0),
            ..base.clone()
        };
        assert_eq!(tightened.effective_daily_budget_usd(), 50.0);

        // A HIGHER ceiling must never raise authorized spend.
        let raised = ApiOverflowConfig {
            emergency_ceiling_usd: Some(10_000.0),
            ..base.clone()
        };
        assert_eq!(raised.effective_daily_budget_usd(), 300.0);

        // Explicit zero is the D2 safety net: paid dispatch disabled.
        let disabled = ApiOverflowConfig {
            emergency_ceiling_usd: Some(0.0),
            ..base.clone()
        };
        assert_eq!(disabled.effective_daily_budget_usd(), 0.0);

        // A non-finite ceiling is ignored rather than poisoning the cap.
        let bogus = ApiOverflowConfig {
            emergency_ceiling_usd: Some(f64::NAN),
            ..base
        };
        assert_eq!(bogus.effective_daily_budget_usd(), 300.0);
    }

    #[test]
    fn excluded_model_families_default_to_the_never_bottom_out_waterfall() {
        // CAP-007: empty MUST mean "spill everything", or enabling the fix would
        // silently start hard-429ing agents (A15).
        let permissive = ApiOverflowConfig::default();
        assert!(!permissive.family_excluded_from_spill("claude-fable-5"));

        let guarded = ApiOverflowConfig {
            excluded_model_families: vec!["Fable".to_owned()],
            ..ApiOverflowConfig::default()
        };
        // Case-insensitive substring against the routed model or its family.
        assert!(guarded.family_excluded_from_spill("claude-fable-5"));
        assert!(guarded.family_excluded_from_spill("fable"));
        // Other families stay spillable.
        assert!(!guarded.family_excluded_from_spill("claude-opus-5"));
        assert!(!guarded.family_excluded_from_spill("claude-sonnet-5"));

        // An empty string entry must not match everything.
        let sloppy = ApiOverflowConfig {
            excluded_model_families: vec![String::new()],
            ..ApiOverflowConfig::default()
        };
        assert!(!sloppy.family_excluded_from_spill("claude-opus-5"));
    }

    #[test]
    fn credit_envelope_alias_reaches_the_claude_pool_and_detects_conflicts() {
        let grant = |table, id, expiry| {
            format!(
            "[{table}.credit_envelope]\ngrant_id = '{id}'\ngrant_usd = 5.0\nexpires_at = '{expiry}'\nsource = 'console'\n"
        )
        };
        let legacy = grant("api_overflow", "monthly", "4102444800");
        let canonical = grant("pools.claude.overflow", "monthly", "2100-01-01T00:00:00Z");
        let base = "schema_version = 6\n[pools.claude.overflow]\ndaily_budget_usd = 37.0\n";
        for declarations in [
            legacy.clone(),
            canonical.clone(),
            format!("{legacy}{canonical}"),
        ] {
            let config = try_load_config_from_str(&format!("{base}{declarations}")).unwrap();
            let pool = &config.pools.claude.overflow;
            assert_eq!(pool.credit_envelope.as_ref().unwrap().grant_id, "monthly");
            assert_eq!(config.api_overflow.credit_envelope, pool.credit_envelope);
            assert_eq!(pool.daily_budget_usd, 37.0);
            assert!(!pool.enabled);
            assert!(config.pools.codex.overflow.credit_envelope.is_none());
        }
        let other = grant("pools.claude.overflow", "other-grant", "4102444800");
        let error = try_load_config_from_str(&format!("{base}{legacy}{other}")).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("conflicting Claude credit grants"),
            "{error}"
        );
    }

    #[test]
    fn credit_envelope_requires_schema_six_and_the_claude_pool() {
        fn grant(schema: u32, table: &str) -> String {
            format!(
                "schema_version = {schema}\n[{table}.credit_envelope]\ngrant_id = 'monthly'\ngrant_usd = 1.0\nexpires_at = '4102444800'\nsource = 'console'\n"
            )
        }
        for table in ["api_overflow", "pools.claude.overflow"] {
            let error = try_load_config_from_str(&grant(5, table))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("credit_envelope requires schema_version >= 6"),
                "{table}: {error}"
            );
        }
        for pool in ["codex", "kimi", "deepseek", "muse-code", "zai"] {
            let error = try_load_config_from_str(&grant(6, &format!("pools.{pool}.overflow")))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("credit_envelope is supported only on the Claude pool"),
                "{pool}: {error}"
            );
        }
        let config = try_load_config_from_str(&grant(6, "pools.claude.overflow")).unwrap();
        assert_eq!(
            config
                .pools
                .claude
                .overflow
                .credit_envelope
                .unwrap()
                .grant_id,
            "monthly"
        );
    }

    #[test]
    fn credit_envelope_keeps_identity_expiry_and_rejects_bad_values() {
        let resolved = resolve_credit_envelope(Some(RawApiCreditEnvelope {
            grant_id: "anthropic-console-grant-2026-11".into(),
            grant_usd: 100.0,
            expires_at: "2026-12-01T00:00:00Z".into(),
            source: "anthropic-subscriber".into(),
        }))
        .unwrap()
        .unwrap();
        assert_eq!(resolved.grant_id, "anthropic-console-grant-2026-11");
        assert_eq!(resolved.grant_usd, 100.0);
        assert_eq!(resolved.grant_micros, 100_000_000);
        assert_eq!(resolved.expires_at, "2026-12-01T00:00:00Z");
        assert!(resolved.expires_at_epoch_secs > 1_700_000_000);

        let expired = resolve_credit_envelope(Some(RawApiCreditEnvelope {
            grant_id: "g".into(),
            grant_usd: 1.0,
            expires_at: "0".into(),
            source: "operator".into(),
        }));
        assert!(expired.is_ok(), "expiry is enforced at admission, not load");

        for (grant_usd, expires_at) in [
            (-1.0, "1"),
            (f64::NAN, "1"),
            (1.0, "bad"),
            (1.0, "2026-02-31T00:00:00Z"),
        ] {
            assert!(resolve_credit_envelope(Some(RawApiCreditEnvelope {
                grant_id: "g".into(),
                grant_usd,
                expires_at: expires_at.into(),
                source: "operator".into(),
            }))
            .is_err());
        }
    }

    #[test]
    fn overflow_enabled_without_explicit_budget_is_refused() {
        // N9/A2: enabling the paid overflow lane inherits the $500/day (~$15k/mo)
        // default silently. That default is not authorization — the operator must
        // set daily_budget_usd explicitly, or the config load (and thus
        // startup/doctor) is refused.
        let dir = temp_dir("overflow-authz");
        let path = dir.join("config.toml");
        let base = r#"
schema_version = 2
[server]
host = "127.0.0.1"
control_port = 19081
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
[pools.codex]
port = 8083
[[pools.codex.accounts]]
name = "main"
provider = "openai"
credential_source = "throttle_store"
[pools.codex.overflow]
enabled = true
key_env = "THROTTLE_TEST_MISSING_OPENAI_KEY"
"#;
        // (a) enabled without an explicit budget -> refused.
        std::fs::write(&path, base).unwrap();
        let err = load_config(Some(&path))
            .expect_err("overflow enabled without an explicit budget must be refused")
            .to_string();
        assert!(
            err.contains("daily_budget_usd") && err.contains("overflow"),
            "refusal must name the missing explicit overflow budget, got: {err}"
        );
        // (b) same config with an explicit budget -> accepted.
        std::fs::write(&path, format!("{base}daily_budget_usd = 42.0\n")).unwrap();
        load_config(Some(&path)).expect("an explicit overflow budget must be accepted");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn migration_partitions_native_and_legacy_accounts() {
        let dir = temp_dir("migration");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
[server]
port = 8123
classifier_account = "classifier"
[[accounts]]
name = "claude"
[[accounts]]
name = "codex"
provider = "openai"
[[accounts]]
name = "groq"
provider = "groq"
[[accounts]]
name = "classifier"
provider = "local"
upstream_url = "http://127.0.0.1:11434"
model = "qwen-test"
"#,
        )
        .unwrap();
        let preview = migrate_config_file(&path, false, None).unwrap();
        assert!(preview.contains("schema_version = 6"));
        assert!(preview.contains("[pools.claude]"));
        assert!(preview.contains("[pools.codex]"));
        assert!(preview.contains("[[pools.claude.accounts]]"));
        assert!(preview.contains("[[pools.codex.accounts]]"));
        assert!(preview.contains("[[accounts]]"));
        assert!(preview.contains("port = 8123"));
        assert!(preview.contains("upstream_url = \"https://api.anthropic.com\""));
        assert!(preview.contains("model = \"claude-sonnet-5\""));
        assert!(!preview.contains("qwen-test"));
        let migrated: toml::Value = toml::from_str(&preview).unwrap();
        let legacy = migrated
            .get("accounts")
            .and_then(toml::Value::as_array)
            .unwrap();
        assert_eq!(legacy.len(), 1);
        assert_eq!(
            legacy[0].get("name").and_then(toml::Value::as_str),
            Some("groq")
        );
        assert!(migrated
            .get("server")
            .and_then(|v| v.get("classifier_account"))
            .is_none());
        assert_eq!(
            migrated
                .get("classifier")
                .and_then(|v| v.get("model"))
                .and_then(toml::Value::as_str),
            Some("claude-sonnet-5")
        );
        assert_eq!(
            migrated["classifier"]["decision_mode"].as_str(),
            Some("positive-only")
        );
        assert!(migrated["classifier"].get("on_abstain").is_none());
        assert!(migrated["classifier"].get("fail_closed").is_none());
        assert!(!std::fs::read_to_string(&path)
            .unwrap()
            .contains("schema_version"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    #[cfg(unix)]
    fn config_migration_lineage_subprocess_helper() {
        let Some(path) = std::env::var_os("THROTTLE_DEF388_MIGRATION_HELPER_PATH") else {
            return;
        };
        migrate_config_file(Path::new(&path), true, None)
            .expect("production migration helper must complete");
    }

    #[cfg(unix)]
    fn run_config_migration_helper(
        path: &Path,
        xdg_config_home: &Path,
        crash_after_publication: bool,
    ) -> std::process::ExitStatus {
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("current test executable"));
        command
            .arg("--exact")
            .arg("config::tests::config_migration_lineage_subprocess_helper")
            .arg("--nocapture")
            .env("THROTTLE_DEF388_MIGRATION_HELPER_PATH", path)
            .env("XDG_CONFIG_HOME", xdg_config_home)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit());
        if crash_after_publication {
            command.env(
                "THROTTLE_DEF388_EXIT_AFTER_CONFIG_MIGRATION_PUBLICATION",
                "1",
            );
        }
        command.status().expect("run config migration helper")
    }

    #[test]
    #[cfg(unix)]
    fn config_migration_retry_uses_only_digest_bound_canonical_lineage() {
        let xdg = temp_dir("def388-migration-lineage-retry");
        let managed = xdg.join(APP_NAME);
        std::fs::create_dir_all(&managed).unwrap();
        let path = managed.join("config.toml");
        let mut predecessor = config_template(&[]);
        predecessor.push_str(
            r#"
[[pools.claude.accounts]]
name = "intended"
provider = "anthropic-api"
credential_source = "local-store"
credential_id = "claude/intended"
api_key = "intended-lineage-key"
"#,
        );
        std::fs::write(&path, predecessor).unwrap();

        let crashed = run_config_migration_helper(&path, &xdg, true);
        assert_eq!(
            crashed.code(),
            Some(86),
            "detector must stop at the real post-publication/pre-side-effect prefix"
        );
        let canonical = std::fs::read_to_string(&path).unwrap();
        assert!(canonical.contains(CONFIG_MIGRATION_SOURCE_SHA256_KEY));
        assert!(!canonical.contains("intended-lineage-key"));
        assert!(
            !managed.join("credentials.json").exists(),
            "crash prefix unexpectedly crossed the credential side-effect boundary"
        );

        let mut planted = config_template(&[]);
        planted.push_str(
            r#"
[[pools.claude.accounts]]
name = "planted"
provider = "anthropic-api"
credential_source = "local-store"
credential_id = "claude/planted"
api_key = "planted-stale-key"
"#,
        );
        std::fs::write(path.with_extension("toml.bak-pre-v4"), planted).unwrap();

        let retried = run_config_migration_helper(&path, &xdg, false);
        assert!(
            retried.success(),
            "lineage-bound migration retry failed: {retried}"
        );
        let credentials = std::fs::read_to_string(managed.join("credentials.json"))
            .expect("retry persists the intended inline credential");
        assert!(credentials.contains("intended-lineage-key"));
        assert!(!credentials.contains("planted-stale-key"));
        assert!(!credentials.contains("planted"));
        let _ = std::fs::remove_dir_all(xdg);
    }

    #[test]
    #[cfg(unix)]
    fn current_config_without_lineage_ignores_planted_valid_backups_and_scope_claims() {
        let xdg = temp_dir("def388-unbound-migration-backups");
        let managed = xdg.join(APP_NAME);
        std::fs::create_dir_all(&managed).unwrap();
        let path = managed.join("config.toml");
        std::fs::write(&path, config_template(&[("main", "max")])).unwrap();
        std::fs::write(
            managed.join("credentials.json"),
            r#"{"accounts":{"main":{"type":"apikey","key":"existing-legacy-key"}},"pools":{}}"#,
        )
        .unwrap();

        let mut planted_inline = config_template(&[]);
        planted_inline.push_str(
            r#"
[[pools.claude.accounts]]
name = "planted"
provider = "anthropic-api"
credential_source = "local-store"
credential_id = "claude/planted"
api_key = "planted-unbound-key"
"#,
        );
        std::fs::write(
            path.with_extension("toml.bak-inline-secrets"),
            planted_inline,
        )
        .unwrap();
        std::fs::write(
            path.with_extension("toml.bak-pre-v4"),
            "[server]\nport = 8082\n",
        )
        .unwrap();

        let status = run_config_migration_helper(&path, &xdg, false);
        assert!(
            status.success(),
            "current-config reconciliation failed: {status}"
        );
        let credentials: serde_json::Value =
            serde_json::from_slice(&std::fs::read(managed.join("credentials.json")).unwrap())
                .unwrap();
        assert_eq!(
            credentials["accounts"]["main"]["key"].as_str(),
            Some("existing-legacy-key"),
            "an unbound pre-v4 backup triggered a legacy credential-scope move"
        );
        assert!(credentials["pools"].as_object().unwrap().is_empty());
        let serialized = credentials.to_string();
        assert!(!serialized.contains("planted-unbound-key"));
        assert!(!serialized.contains("planted"));
        let _ = std::fs::remove_dir_all(xdg);
    }

    // BEY-8713 regression coverage
    #[test]
    #[cfg(unix)]
    fn schema_six_migration_recovers_from_v5_with_an_existing_pre_v5_backup() {
        let xdg = tempfile::tempdir().unwrap();
        let managed = xdg.path().join(APP_NAME);
        std::fs::create_dir(&managed).unwrap();
        let path = managed.join("config.toml");
        let predecessor = r#"schema_version = 5
[pools.claude]
[[pools.claude.accounts]]
name = "intended"
provider = "anthropic-api"
credential_source = "local-store"
credential_id = "claude/intended"
api_key = "fixture-migration-key"
"#;
        let historical = predecessor.replacen("schema_version = 5", "schema_version = 4", 1);
        let pre_v5 = path.with_extension("toml.bak-pre-v5");
        std::fs::write(&pre_v5, &historical).unwrap();
        std::fs::write(&path, predecessor).unwrap();

        let preview = migrate_config_file(&path, false, None).unwrap();
        let crashed = run_config_migration_helper(&path, xdg.path(), true);
        assert_eq!(crashed.code(), Some(86), "migration must reach publication");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), preview);
        assert_eq!(
            std::fs::read(path.with_extension("toml.bak-pre-v6")).unwrap(),
            predecessor.as_bytes()
        );
        assert!(!managed.join("credentials.json").exists());

        assert!(run_config_migration_helper(&path, xdg.path(), false).success());
        let credentials = std::fs::read_to_string(managed.join("credentials.json")).unwrap();
        assert!(credentials.contains("fixture-migration-key"));
        assert_eq!(std::fs::read_to_string(pre_v5).unwrap(), historical);
        assert_eq!(std::fs::read_to_string(path).unwrap(), preview);
    }

    fn assert_schema_six_grant_refused_before_upgrade(table: &str) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let base = config_template(&[("main", "max")]).replacen(
            "schema_version = 6",
            "schema_version = 5",
            1,
        );
        let predecessor = format!(
            "{base}\n[{table}.credit_envelope]\ngrant_id = 'fixture'\ngrant_usd = 1.0\nexpires_at = '4102444800'\nsource = 'operator'\n"
        );
        std::fs::write(&path, &predecessor).unwrap();

        let preflight = validate_setup_config_text(&path, &predecessor).map(|_| ());
        let preview = migrate_config_file(&path, false, None).map(|_| ());
        let apply = migrate_config_file(&path, true, None).map(|_| ());
        for (entry, result) in [("setup", preflight), ("preview", preview), ("apply", apply)] {
            let error = result.expect_err(entry);
            assert!(
                format!("{error:#}").contains("credit_envelope requires schema_version >= 6"),
                "{entry}: {error:#}"
            );
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), predecessor);
        assert!(!path.with_extension("toml.bak-pre-v5").exists());
        assert!(!path.with_extension("toml.bak-pre-v6").exists());
    }

    // BEY-8713 regression coverage
    #[test]
    fn schema_six_migration_refuses_a_v5_legacy_grant() {
        assert_schema_six_grant_refused_before_upgrade("api_overflow");
    }

    // BEY-8713 regression coverage
    #[test]
    fn schema_six_migration_refuses_a_v5_pool_grant() {
        assert_schema_six_grant_refused_before_upgrade("pools.claude.overflow");
    }

    #[test]
    fn schema_v4_to_v5_apply_keeps_an_exact_pre_v5_rollback_image() {
        let dir = temp_dir("migration-v4-v5-backup");
        let path = dir.join("config.toml");
        // Drive the publication owner with a predecessor normal startup could
        // actually serve. A syntax-only, accountless v4 fixture is rejected by
        // the same normal-loader validation production correctly applies to
        // the migrated successor, so it cannot prove rollback-image custody.
        let original = b"schema_version = 4\n\
[custom]\n\
preserve = \"operator-edit\"\n\
[pools.claude]\n\
port = 8082\n\
[[pools.claude.accounts]]\n\
name = \"main\"\n\
provider = \"anthropic\"\n\
credential_source = \"throttle_store\"\n\
credential_id = \"main\"\n";
        std::fs::write(&path, original).unwrap();
        let historic = path.with_extension("toml.bak-pre-v4");
        std::fs::write(&historic, b"historic-pre-v4").unwrap();

        let migrated = migrate_config_file(&path, true, None).unwrap();
        assert!(migrated.contains("schema_version = 6"));
        assert_eq!(
            std::fs::read(path.with_extension("toml.bak-pre-v5")).unwrap(),
            original,
            "the schema-v5 boundary must retain the immediate v4 pre-image"
        );
        assert_eq!(
            std::fs::read(historic).unwrap(),
            b"historic-pre-v4",
            "the older topology-migration receipt remains historical evidence"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn current_schema_migration_moves_inline_keys_out_of_the_preview() {
        let dir = temp_dir("inline-secret-migration");
        let path = dir.join("config.toml");
        let mut text = config_template(&[])
            .replace(
                "model = \"claude-sonnet-5\"",
                "model = \"legacy-classifier\"",
            )
            .replace("timeout_ms = 3000", "timeout_ms = 10000")
            .replace("max_concurrency = 2", "max_concurrency = 9")
            .replace("max_rpm = 30", "max_rpm = 300")
            .replace("max_payload_bytes = 8192", "max_payload_bytes = 65536");
        text.push_str(
            r#"
[[pools.claude.accounts]]
name = "api"
provider = "anthropic-api"
credential_source = "local-store"
credential_id = "claude/api"
api_key = "test-inline-secret"
"#,
        );
        std::fs::write(&path, &text).unwrap();

        assert!(config_needs_migration(&path).unwrap());
        assert!(config_contains_inline_credentials(&path).unwrap());
        let preview = migrate_config_file(&path, false, None).unwrap();
        assert!(!preview.contains("api_key"));
        assert!(!preview.contains("test-inline-secret"));
        let migrated: toml::Value = toml::from_str(&preview).unwrap();
        assert_eq!(
            migrated["classifier"]["model"].as_str(),
            Some("claude-sonnet-5")
        );
        assert_eq!(
            migrated["classifier"]["timeout_ms"].as_integer(),
            Some(3_000)
        );
        assert_eq!(
            migrated["classifier"]["max_concurrency"].as_integer(),
            Some(2)
        );
        assert_eq!(migrated["classifier"]["max_rpm"].as_integer(), Some(30));
        assert_eq!(
            migrated["classifier"]["max_payload_bytes"].as_integer(),
            Some(8 * 1024)
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert!(config_contains_inline_credentials(&path).unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn secret_env_file_must_be_absolute() {
        let err = load_env_file(Path::new(".env.local"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("absolute"));
    }

    #[test]
    fn v2_migration_preserves_native_accounts_and_adds_references() {
        let dir = temp_dir("migration-v2-v3");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[server]
host = "127.0.0.1"
[pools.claude]
port = 8082
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
[pools.codex]
port = 8083
[[pools.codex.accounts]]
name = "work"
provider = "openai"
credential_source = "codex_auth_file"
"#,
        )
        .unwrap();
        let preview = migrate_config_file(&path, false, None).unwrap();
        let migrated: toml::Value = toml::from_str(&preview).unwrap();
        assert_eq!(migrated["schema_version"].as_integer(), Some(6));
        let claude = migrated["pools"]["claude"]["accounts"].as_array().unwrap();
        let codex = migrated["pools"]["codex"]["accounts"].as_array().unwrap();
        assert_eq!(claude.len(), 1);
        assert_eq!(codex.len(), 1);
        assert_eq!(claude[0]["credential_source"].as_str(), Some("local-store"));
        assert_eq!(claude[0]["credential_id"].as_str(), Some("claude/main"));
        assert_eq!(codex[0]["credential_source"].as_str(), Some("provider-cli"));
        assert_eq!(codex[0]["credential_id"].as_str(), Some("codex/work"));
        assert_eq!(
            migrated["classifier"]["decision_mode"].as_str(),
            Some("positive-only")
        );
        assert_eq!(
            migrated["classifier"]["timeout_ms"].as_integer(),
            Some(3_000)
        );
        assert_eq!(
            migrated["pools"]["claude"]["traffic_control"]["initial_rpm_per_account"].as_integer(),
            Some(10)
        );
        assert_eq!(
            migrated["pools"]["claude"]["traffic_control"]["max_rpm_per_account"].as_integer(),
            Some(60)
        );
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("schema_version = 2"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Kimi is additive within schema v4. An operator who never declared the
    /// pool must not have a current config rewritten merely because a newer
    /// binary knows about it; an explicitly declared partial pool must still
    /// inherit Kimi's provider-specific concurrency default rather than the
    /// generic Claude/Codex ceiling.
    #[test]
    fn current_schema_migration_preserves_absent_kimi_and_normalizes_declared_kimi() {
        let path = std::path::Path::new("config.toml");
        let without_kimi = config_template(&[("main", "pro")]);
        assert!(!config_text_needs_migration(&without_kimi).unwrap());
        let unchanged = compute_config_migration(path, &without_kimi, None).unwrap();
        assert_eq!(unchanged.migrated, without_kimi);
        assert!(unchanged.backup_suffix.is_none());

        let mut with_kimi = without_kimi;
        with_kimi.push_str("\n[pools.kimi]\nport = 8095\n");
        let normalized = compute_config_migration(path, &with_kimi, None).unwrap();
        let value: toml::Value = toml::from_str(&normalized.migrated).unwrap();
        assert_eq!(
            value["pools"]["kimi"]["traffic_control"]["max_account_concurrency"].as_integer(),
            Some(32)
        );
    }

    /// Plan §7: the pool must carry N subscriptions, not one. Without
    /// `RawPools.kimi` serde silently DROPS `[pools.kimi]` (unknown keys are
    /// ignored), and without the `account_specs` arm the accounts parse and are
    /// then discarded — both failures look identical to "no Kimi configured".
    #[test]
    fn kimi_pool_loads_n_accounts_with_its_own_port() {
        let dir = temp_dir("kimi-pool-multi");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.kimi]
port = 8095
[[pools.kimi.accounts]]
name = "first"
provider = "kimi"
credential_source = "throttle_store"
credential_id = "kimi/first"
[[pools.kimi.accounts]]
name = "second"
provider = "kimi-code"
credential_source = "throttle_store"
credential_id = "kimi/second"
[[pools.kimi.accounts]]
name = "third"
provider = "moonshot"
credential_source = "throttle_store"
credential_id = "kimi/third"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(config.pools.kimi.port, 8095);
        assert_eq!(
            config.server.upstream_url,
            Provider::Kimi.default_upstream_url(),
            "a Kimi-first native config must not retain Anthropic's server fallback"
        );
        assert_eq!(
            config.pools.kimi.traffic_control.max_account_concurrency, 32,
            "an otherwise-default Kimi pool must admit the measured 30-session entitlement"
        );
        for name in ["kimi/first", "kimi/second", "kimi/third"] {
            assert!(
                config.accounts.iter().any(|a| a.name == name),
                "{name} must load — a dropped account is indistinguishable from none"
            );
        }
        assert_eq!(
            config
                .accounts
                .iter()
                .filter(|a| a.provider == crate::provider::Provider::Kimi)
                .count(),
            3,
            "all three aliases must resolve to Provider::Kimi"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A pool/provider mismatch must be a loud error, not a silently mis-pooled
    /// account that would then be handed another pool's traffic control.
    #[test]
    fn a_non_kimi_account_under_the_kimi_pool_is_rejected() {
        let dir = temp_dir("kimi-pool-mismatch");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.kimi]
port = 8095
[[pools.kimi.accounts]]
name = "wrong"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let error = load_config(Some(&path)).unwrap_err().to_string();
        assert!(
            error.contains("Kimi pool account") && error.contains("must use provider kimi"),
            "expected a Kimi pool/provider error, got: {error}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn kimi_pool_refuses_paid_overflow_authority() {
        let dir = temp_dir("kimi-pool-overflow");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.kimi]
[pools.kimi.overflow]
enabled = true
daily_budget_usd = 1.0
"#,
        )
        .unwrap();
        let error = load_config(Some(&path)).unwrap_err().to_string();
        assert!(
            error.contains("pools.kimi.overflow is unsupported")
                && error.contains("no paid-overflow money authority"),
            "expected an explicit Kimi money-authority refusal, got: {error}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Plan deepseek-integration §7 (mirrors the Kimi coverage): without
    /// `RawPools.deepseek` serde silently DROPS `[pools.deepseek]` (unknown
    /// keys are ignored), and without the `account_specs` arm the accounts
    /// parse and are then discarded — both failures look identical to "no
    /// DeepSeek configured".
    #[test]
    fn deepseek_pool_loads_n_accounts_with_its_own_port() {
        let dir = temp_dir("deepseek-pool-multi");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.deepseek]
port = 8090
daily_budget_usd = 25.0
[[pools.deepseek.accounts]]
name = "first"
provider = "deepseek"
credential_source = "throttle_store"
credential_id = "deepseek/first"
[[pools.deepseek.accounts]]
name = "second"
provider = "deep-seek"
credential_source = "throttle_store"
credential_id = "deepseek/second"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(config.pools.deepseek.port, 8090);
        assert_eq!(
            config.server.upstream_url,
            Provider::DeepSeek.default_upstream_url(),
            "a DeepSeek-first native config must not retain Anthropic's server fallback"
        );
        assert_eq!(
            config
                .pools
                .deepseek
                .traffic_control
                .max_account_concurrency,
            16,
            "the DeepSeek pool ceiling is Throttle's generic knob, not a provider entitlement"
        );
        assert_eq!(
            config.pools.deepseek.daily_budget_usd,
            Some(25.0),
            "the resolved pool must carry the operator's explicit D2 budget"
        );
        assert!(
            config.has_deepseek_listener(),
            "a config with DeepSeek accounts must plan the DeepSeek listener"
        );
        for name in ["deepseek/first", "deepseek/second"] {
            assert!(
                config.accounts.iter().any(|a| a.name == name),
                "{name} must load — a dropped account is indistinguishable from none"
            );
        }
        assert_eq!(
            config
                .accounts
                .iter()
                .filter(|a| a.provider == crate::provider::Provider::DeepSeek)
                .count(),
            2,
            "both aliases must resolve to Provider::DeepSeek"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// D2 budget fence: a DeepSeek pool with accounts spends real prepaid
    /// balance, so it must refuse to arm without an explicit positive
    /// `daily_budget_usd` — absence and a non-positive value both bite.
    #[test]
    fn deepseek_pool_requires_explicit_daily_budget() {
        let dir = temp_dir("deepseek-pool-budget-fence");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.deepseek]
[[pools.deepseek.accounts]]
name = "main"
provider = "deepseek"
credential_source = "throttle_store"
credential_id = "deepseek/main"
"#,
        )
        .unwrap();
        let error = load_config(Some(&path)).unwrap_err().to_string();
        assert!(
            error.contains(
                "pools.deepseek requires an explicit daily_budget_usd: DeepSeek is a prepaid \
                 usage-billed lane (docs/plans/deepseek-integration.md D2)"
            ),
            "expected the D2 budget-fence refusal, got: {error}"
        );

        // An explicit zero is not authorization either.
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.deepseek]
daily_budget_usd = 0.0
[[pools.deepseek.accounts]]
name = "main"
provider = "deepseek"
credential_source = "throttle_store"
credential_id = "deepseek/main"
"#,
        )
        .unwrap();
        let error = load_config(Some(&path)).unwrap_err().to_string();
        assert!(
            error.contains("pools.deepseek requires an explicit daily_budget_usd"),
            "an explicit zero budget must still refuse to arm accounts, got: {error}"
        );

        // A budgetless DEEPSEEK pool with no accounts of its own still loads
        // (the fence guards arming spend, not mentioning the table); the
        // claude account exists only to satisfy the global no-accounts
        // refusal.
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.claude]
[[pools.claude.accounts]]
name = "main"
provider = "anthropic"
credential_source = "throttle_store"
credential_id = "claude/main"
[pools.deepseek]
port = 8090
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(config.pools.deepseek.daily_budget_usd, None);
        assert!(!config.has_deepseek_listener());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The DeepSeek pool is itself the paid lane; a paid-overflow lane under
    /// it would be a second money authority for the same spend.
    #[test]
    fn deepseek_pool_refuses_overflow() {
        let dir = temp_dir("deepseek-pool-overflow");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.deepseek]
daily_budget_usd = 25.0
[pools.deepseek.overflow]
enabled = true
daily_budget_usd = 1.0
"#,
        )
        .unwrap();
        let error = load_config(Some(&path)).unwrap_err().to_string();
        assert!(
            error.contains(
                "pools.deepseek.overflow is unsupported: the DeepSeek pool is itself the paid lane"
            ),
            "expected the explicit DeepSeek overflow refusal, got: {error}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A pool/provider mismatch must be a loud error, not a silently
    /// mis-pooled account handed another pool's traffic control (and, for
    /// DeepSeek, another pool's money posture).
    #[test]
    fn a_non_deepseek_account_under_the_deepseek_pool_is_rejected() {
        let dir = temp_dir("deepseek-pool-mismatch");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.deepseek]
daily_budget_usd = 25.0
[[pools.deepseek.accounts]]
name = "wrong"
provider = "anthropic"
credential_source = "throttle_store"
"#,
        )
        .unwrap();
        let error = load_config(Some(&path)).unwrap_err().to_string();
        assert!(
            error.contains("DeepSeek pool account") && error.contains("must use provider deepseek"),
            "expected a DeepSeek pool/provider error, got: {error}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// DeepSeek is additive within schema v4, exactly like Kimi: an operator
    /// who never declared the pool must not have a current config rewritten
    /// merely because a newer binary knows about it; an explicitly declared
    /// partial pool inherits the generic 16-slot account ceiling.
    #[test]
    fn current_schema_migration_preserves_absent_deepseek_and_normalizes_declared_deepseek() {
        let path = std::path::Path::new("config.toml");
        let without_deepseek = config_template(&[("main", "pro")]);
        assert!(!config_text_needs_migration(&without_deepseek).unwrap());
        let unchanged = compute_config_migration(path, &without_deepseek, None).unwrap();
        assert_eq!(unchanged.migrated, without_deepseek);
        assert!(unchanged.backup_suffix.is_none());

        let mut with_deepseek = without_deepseek;
        with_deepseek.push_str("\n[pools.deepseek]\nport = 8090\n");
        let normalized = compute_config_migration(path, &with_deepseek, None).unwrap();
        let value: toml::Value = toml::from_str(&normalized.migrated).unwrap();
        assert_eq!(
            value["pools"]["deepseek"]["traffic_control"]["max_account_concurrency"].as_integer(),
            Some(16)
        );
    }

    /// The two native Anthropic-wire subscription pools added after Kimi:
    /// `(pool name, canonical provider, every declared alias, display name)`.
    const MUSE_CODE_AND_ZAI: [(&str, Provider, &[&str], &str); 2] = [
        (
            "muse-code",
            Provider::MuseCode,
            &["muse-code", "muse", "musecode", "meta-muse"],
            "Muse Code",
        ),
        (
            "zai",
            Provider::Zai,
            &["zai", "z.ai", "z-ai", "zcode", "zhipu"],
            "Z.ai",
        ),
    ];

    /// Mirrors `kimi_pool_loads_n_accounts_with_its_own_port`: without
    /// `RawPools.{muse_code,zai}` serde silently DROPS the table (unknown keys
    /// are ignored; `[pools.muse-code]` additionally needs the explicit serde
    /// rename), and without the `account_specs` arm the accounts parse and are
    /// then discarded — both look identical to "pool not configured".
    #[test]
    fn muse_code_and_zai_pools_load_n_accounts_with_their_own_ports() {
        for (pool, provider, aliases, _) in MUSE_CODE_AND_ZAI {
            let dir = temp_dir(&format!("{pool}-pool-multi"));
            let path = dir.join("config.toml");
            let port = provider.default_port();
            let mut text = format!("schema_version = 4\n[pools.{pool}]\nport = {port}\n");
            for (index, alias) in aliases.iter().enumerate() {
                text.push_str(&format!(
                    "[[pools.{pool}.accounts]]\nname = \"a{index}\"\nprovider = \"{alias}\"\n\
                     credential_source = \"throttle_store\"\ncredential_id = \"{pool}/a{index}\"\n"
                ));
            }
            // A provider-less account inherits the pool's provider.
            text.push_str(&format!(
                "[[pools.{pool}.accounts]]\nname = \"implicit\"\n\
                 credential_source = \"throttle_store\"\ncredential_id = \"{pool}/implicit\"\n"
            ));
            std::fs::write(&path, &text).unwrap();
            let config = load_config(Some(&path)).unwrap();
            let pool_config = match provider {
                Provider::MuseCode => &config.pools.muse_code,
                _ => &config.pools.zai,
            };
            assert_eq!(pool_config.port, port, "{pool}");
            assert_eq!(
                config.server.upstream_url,
                provider.default_upstream_url(),
                "a {pool}-first native config must not retain Anthropic's server fallback"
            );
            assert_eq!(
                pool_config.traffic_control.max_account_concurrency, 16,
                "{pool} has no measured entitlement: the generic ceiling applies"
            );
            assert_eq!(pool_config.daily_budget_usd, None, "{pool}");
            assert!(!pool_config.overflow.enabled, "{pool}");
            let loaded: Vec<_> = config
                .accounts
                .iter()
                .filter(|a| a.provider == provider)
                .map(|a| a.name.clone())
                .collect();
            assert_eq!(
                loaded.len(),
                aliases.len() + 1,
                "every alias (and the implicit default) must resolve to {provider:?}: {loaded:?}"
            );
            assert!(loaded
                .iter()
                .all(|name| name.starts_with(&format!("{pool}/"))));
            for account in config.accounts.iter().filter(|a| a.provider == provider) {
                assert_eq!(
                    account.upstream_url.as_deref(),
                    Some(provider.default_upstream_url()),
                    "{pool} accounts carry their own provider upstream"
                );
            }

            // The secret-free inventory names the same provider for the
            // provider-less account (the pool default), not Anthropic.
            let inventory = attachment_inventory_from_text(&path, &text).unwrap();
            let implicit = inventory
                .iter()
                .find(|info| info.name == format!("{pool}/implicit"))
                .expect("inventory lists the provider-less pool account");
            assert_eq!(implicit.provider, pool);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn a_foreign_account_under_the_muse_code_or_zai_pool_is_rejected() {
        for (pool, _, _, display) in MUSE_CODE_AND_ZAI {
            for foreign in ["anthropic", "kimi", "deepseek"] {
                let dir = temp_dir(&format!("{pool}-pool-mismatch"));
                let path = dir.join("config.toml");
                std::fs::write(
                    &path,
                    format!(
                        "schema_version = 4\n[pools.{pool}]\n[[pools.{pool}.accounts]]\n\
                         name = \"wrong\"\nprovider = \"{foreign}\"\n\
                         credential_source = \"throttle_store\"\n"
                    ),
                )
                .unwrap();
                let error = load_config(Some(&path)).unwrap_err().to_string();
                assert!(
                    error.contains(&format!("{display} pool account 'wrong'"))
                        && error.contains(&format!("must use provider {pool}")),
                    "expected a {pool} pool/provider error for {foreign}, got: {error}"
                );
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    #[test]
    fn muse_code_and_zai_pools_refuse_paid_overflow_authority() {
        for (pool, _, _, _) in MUSE_CODE_AND_ZAI {
            let dir = temp_dir(&format!("{pool}-pool-overflow"));
            let path = dir.join("config.toml");
            std::fs::write(
                &path,
                format!(
                    "schema_version = 4\n[pools.{pool}]\n[pools.{pool}.overflow]\n\
                     enabled = true\ndaily_budget_usd = 1.0\n"
                ),
            )
            .unwrap();
            let error = load_config(Some(&path)).unwrap_err().to_string();
            assert!(
                error.contains(&format!("pools.{pool}.overflow is unsupported"))
                    && error.contains("no paid-overflow money authority"),
                "expected an explicit {pool} money-authority refusal, got: {error}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn muse_code_and_zai_pools_refuse_a_whole_pool_daily_budget() {
        for (pool, _, _, _) in MUSE_CODE_AND_ZAI {
            let dir = temp_dir(&format!("{pool}-pool-budget"));
            let path = dir.join("config.toml");
            std::fs::write(
                &path,
                format!("schema_version = 4\n[pools.{pool}]\ndaily_budget_usd = 5.0\n"),
            )
            .unwrap();
            let error = load_config(Some(&path)).unwrap_err().to_string();
            assert!(
                error.contains(&format!("pools.{pool}.daily_budget_usd is unsupported")),
                "a subscription pool must refuse a whole-pool budget, got: {error}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A schema-v2+ `[[accounts]]` entry naming a native pool provider would
    /// load as a legacy account on the Claude listener and forward a Muse or
    /// Z.ai key through the wrong pool. The Legacy guard must refuse it.
    #[test]
    fn muse_code_and_zai_accounts_are_refused_in_the_legacy_accounts_table() {
        for (pool, _, aliases, _) in MUSE_CODE_AND_ZAI {
            for alias in aliases.iter() {
                let dir = temp_dir(&format!("{pool}-legacy-refusal"));
                let path = dir.join("config.toml");
                std::fs::write(
                    &path,
                    format!(
                        "schema_version = 4\n[[accounts]]\nname = \"stray\"\n\
                         provider = \"{alias}\"\ncredential_source = \"throttle_store\"\n\
                         credential_id = \"stray\"\n"
                    ),
                )
                .unwrap();
                let error = load_config(Some(&path)).unwrap_err().to_string();
                assert!(
                    error.contains("must be declared under")
                        && error.contains(&format!("[pools.{pool}]")),
                    "a legacy {alias} account must be refused, got: {error}"
                );
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    #[test]
    fn current_schema_migration_preserves_absent_and_normalizes_declared_muse_code_and_zai() {
        let path = std::path::Path::new("config.toml");
        let without = config_template(&[("main", "pro")]);
        assert!(!config_text_needs_migration(&without).unwrap());
        let unchanged = compute_config_migration(path, &without, None).unwrap();
        assert_eq!(unchanged.migrated, without);
        assert!(unchanged.backup_suffix.is_none());

        for (pool, provider, _, _) in MUSE_CODE_AND_ZAI {
            let mut with_pool = without.clone();
            with_pool.push_str(&format!(
                "\n[pools.{pool}]\nport = {}\n",
                provider.default_port()
            ));
            let normalized = compute_config_migration(path, &with_pool, None).unwrap();
            let value: toml::Value = toml::from_str(&normalized.migrated).unwrap();
            assert_eq!(
                value["pools"][pool]["traffic_control"]["max_account_concurrency"].as_integer(),
                Some(16),
                "{pool}"
            );
        }
    }

    #[test]
    fn muse_code_and_zai_pool_kinds_spell_their_pool_names_everywhere() {
        assert_eq!(PoolKind::MuseCode.as_str(), "muse-code");
        assert_eq!(PoolKind::Zai.as_str(), "zai");
        assert_eq!(
            serde_json::to_string(&PoolKind::MuseCode).unwrap(),
            "\"muse-code\""
        );
        assert_eq!(serde_json::to_string(&PoolKind::Zai).unwrap(), "\"zai\"");
        assert_eq!(
            serde_json::from_str::<PoolKind>("\"muse-code\"").unwrap(),
            PoolKind::MuseCode
        );

        // Pool-qualified credential keys resolve into the pool map, so a
        // credential written as `muse-code/main` is found again on read.
        let mut store = CredentialsStore::default();
        for pool in ["muse-code", "zai"] {
            let key = format!("{pool}/main");
            store.insert_resolved(key.clone(), fake_credential(pool));
            assert!(store
                .pools
                .get(pool)
                .is_some_and(|m| m.contains_key("main")));
            assert!(store.get_resolved(&key).is_some(), "{key}");
            assert!(store.get_mut_resolved(&key).is_some(), "{key}");
            assert!(store.remove_resolved(&key), "{key}");
            assert!(store.get_resolved(&key).is_none(), "{key}");
        }
        assert!(
            store.accounts.is_empty(),
            "nothing fell into the legacy map"
        );
    }

    /// D10(b): a `provider-cli` Muse Code account resolves its key from the
    /// Muse CLI store (here a temp `MUSE_AUTH_PATH` with a fake key), while a
    /// `local-store` Muse Code account never reads that store.
    #[test]
    fn muse_code_provider_cli_account_resolves_through_the_muse_cli_store() {
        let _env = crate::provider::muse_cli::MUSE_AUTH_ENV_LOCK.blocking_lock();
        let dir = temp_dir("muse-provider-cli");
        let auth = dir.join("auth.json");
        std::fs::write(
            &auth,
            r#"{"schema_version":1,"providers":{"meta":{"api_key":"fake-muse-key-a","access_token":"fake-oauth"}}}"#,
        )
        .unwrap();
        let path = dir.join("config.toml");
        let write_config = |source: &str| {
            std::fs::write(
                &path,
                format!(
                    "schema_version = 4\n[pools.muse-code]\nport = 8097\n\
                     [[pools.muse-code.accounts]]\nname = \"t6-muse-cli-import\"\n\
                     provider = \"muse-code\"\ncredential_source = \"{source}\"\n\
                     credential_id = \"muse-code/t6-muse-cli-import\"\n"
                ),
            )
            .unwrap();
        };
        let account_credential = |config: &Config| {
            config
                .accounts
                .iter()
                .find(|account| account.name == "muse-code/t6-muse-cli-import")
                .expect("muse-code account loads")
                .credential
                .clone()
        };

        std::env::set_var("MUSE_AUTH_PATH", &auth);
        write_config("provider-cli");
        let provider_cli = load_config(Some(&path));
        write_config("local-store");
        let local_store = load_config(Some(&path));
        std::env::remove_var("MUSE_AUTH_PATH");
        let _ = std::fs::remove_dir_all(&dir);

        let resolved = account_credential(&provider_cli.unwrap())
            .expect("provider-cli must resolve a key from the Muse CLI store");
        assert!(
            matches!(resolved, Credential::Apikey { .. }),
            "a Muse key is a plain API key, got {resolved:?}"
        );
        assert_eq!(resolved.bearer_token(), "fake-muse-key-a");
        assert!(
            account_credential(&local_store.unwrap()).is_none(),
            "a local-store Muse Code account must never read the Muse CLI store"
        );
    }

    #[test]
    fn stream_idle_timeout_reads_the_muse_code_and_zai_pool_overrides() {
        let dir = temp_dir("muse-zai-stream-idle");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 4
[pools.muse-code]
stream_idle_timeout_secs = 77
[pools.zai]
stream_idle_timeout_secs = 88
[[pools.zai.accounts]]
name = "main"
provider = "zai"
credential_source = "throttle_store"
credential_id = "zai/main"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(config.stream_idle_timeout_secs("muse-code"), 77);
        assert_eq!(config.stream_idle_timeout_secs("zai"), 88);
        assert_eq!(config.stream_idle_timeout_secs("kimi"), 120);
    }

    #[test]
    fn v4_migration_keeps_legacy_low_rpm_limits_consistent() {
        let dir = temp_dir("migration-low-rpm");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 3
[server]
burst_rpm_limit = 4
[pools.claude]
port = 8082
[pools.codex]
port = 8083
"#,
        )
        .unwrap();
        let preview = migrate_config_file(&path, false, None).unwrap();
        let migrated: toml::Value = toml::from_str(&preview).unwrap();
        for pool in ["claude", "codex"] {
            let traffic = &migrated["pools"][pool]["traffic_control"];
            assert_eq!(traffic["initial_rpm_per_account"].as_integer(), Some(4));
            assert_eq!(traffic["max_rpm_per_account"].as_integer(), Some(4));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_fail_closed_is_ignored_in_favor_of_advisory_only() {
        let dir = temp_dir("classifier-legacy");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 3
[server]
host = "127.0.0.1"
[classifier]
enabled = true
fail_closed = true
[[accounts]]
name = "fixture"
provider = "local"
upstream_url = "http://127.0.0.1:11434"
model = "fixture"
credential_source = "none"
credential_id = "none:fixture"
"#,
        )
        .unwrap();
        let config = load_config(Some(&path)).unwrap();
        assert_eq!(
            config.classifier.decision_mode,
            ClassifierDecisionMode::PositiveOnly
        );
        assert_eq!(config.classifier.timeout_ms, 3_000);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn classifier_timeout_is_strictly_bounded() {
        let dir = temp_dir("classifier-timeout");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 3
[server]
host = "127.0.0.1"
[classifier]
timeout_ms = 10001
[[accounts]]
name = "fixture"
provider = "local"
upstream_url = "http://127.0.0.1:11434"
model = "fixture"
credential_source = "none"
credential_id = "none:fixture"
"#,
        )
        .unwrap();
        let error = load_config(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("classifier.timeout_ms"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A stock `throttle setup` must not ship a classifier that can only fail.
    ///
    /// The template pairs `[classifier] account = "api-overflow"` with
    /// `[pools.claude.overflow] enabled = false`, but the overflow account is
    /// only synthesized when that lane is enabled — and nothing outside a hand
    /// edit ever enables it. So `classifier_account` resolves to a name absent
    /// from `accounts`, every side-call fails the lookup in
    /// `custom_classifier_content`, and the transport circuit breaker misreads
    /// a config error as Anthropic being unavailable.
    ///
    /// Any of three end states is acceptable: the classifier is off, it names
    /// no account (unauthenticated OpenAI-compatible branch), or the account it
    /// names actually exists.
    #[test]
    fn shipped_template_never_names_an_unresolvable_classifier_account() {
        let dir = temp_dir("template-classifier-account");
        let path = dir.join("config.toml");
        std::fs::write(&path, config_template(&[("main", "max")])).unwrap();

        let config = load_config(Some(&path)).unwrap();
        let named = config.server.classifier_account.clone();
        let resolves = named
            .as_deref()
            .is_none_or(|name| config.accounts.iter().any(|account| account.name == name));
        let _ = std::fs::remove_dir_all(dir);

        assert!(
            !config.classifier.enabled || resolves,
            "template enables the classifier against account {named:?}, which is absent from {:?}",
            config
                .accounts
                .iter()
                .map(|account| account.name.as_str())
                .collect::<Vec<_>>()
        );
    }

    /// HERMETIC: the ambient lookup is injected, never read from the process.
    /// The previous version called `selected_secret`, so on any workstation
    /// exporting `ANTHROPIC_API_KEY` — i.e. every machine attached to Throttle —
    /// it failed, and printed the real client token in its panic message. It
    /// passed in CI only because runners export nothing.
    ///
    /// Injecting the lookup also lets this assert things the ambient version
    /// could not: that the publishing-token guard binds even when the
    /// environment WOULD supply one, and that the env-over-map precedence holds.
    #[test]
    fn publishing_tokens_are_not_selectable_runtime_secrets() {
        let values = HashMap::from([
            ("NPMJS".to_owned(), "publish-secret".to_owned()),
            ("ANTHROPIC_API_KEY".to_owned(), "runtime-secret".to_owned()),
        ]);
        let no_env = |_: &str| None;

        // The guard binds regardless of where the value would have come from.
        for publishing in ["NPMJS", "NPM_TOKEN", "NODE_AUTH_TOKEN"] {
            assert_eq!(
                selected_secret_with_env(&values, publishing, no_env),
                None,
                "`{publishing}` must never resolve from the env file"
            );
            assert_eq!(
                selected_secret_with_env(&values, publishing, |_| Some(
                    "exported-publish-token".to_owned()
                )),
                None,
                "`{publishing}` must never resolve from the AMBIENT environment either"
            );
        }

        // A runtime credential resolves from the map when nothing is exported…
        assert_eq!(
            selected_secret_with_env(&values, "ANTHROPIC_API_KEY", no_env).as_deref(),
            Some("runtime-secret")
        );
        // …and the exported value wins when there is one (the production rule).
        assert_eq!(
            selected_secret_with_env(&values, "ANTHROPIC_API_KEY", |_| Some(
                "exported-wins".to_owned()
            ))
            .as_deref(),
            Some("exported-wins")
        );
        // Absent from both: no credential is invented.
        assert_eq!(
            selected_secret_with_env(&values, "SOME_OTHER_KEY", no_env),
            None
        );
    }

    #[test]
    fn schema_v2_rejects_native_accounts_outside_their_pool() {
        let dir = temp_dir("unscoped-native");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 2
[[accounts]]
name = "misplaced"
provider = "openai"
"#,
        )
        .unwrap();
        let error = load_config(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("must be declared under"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn state_migration_places_codex_runtime_values_in_the_codex_namespace() {
        let dir = temp_dir("state-migration");
        let path = dir.join("state.json");
        std::fs::write(
            &path,
            r#"{
            "pinned_account":"codex-main",
            "last_used_account":"codex-main",
            "recent_requests":[{"account":"claude-main"}]
        }"#,
        )
        .unwrap();
        let claude = std::collections::HashSet::from(["claude-main".to_owned()]);
        let codex = std::collections::HashSet::from(["codex-main".to_owned()]);
        migrate_state_account_names(&path, &claude, &codex).unwrap();
        let state: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(state["pinned_account"].is_null());
        assert_eq!(state["pinned_by_pool"]["codex"], "codex/codex-main");
        assert!(state["last_used_account"].is_null());
        assert_eq!(state["last_used_by_pool"]["codex"], "codex/codex-main");
        assert_eq!(state["recent_requests"][0]["account"], "claude/claude-main");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn website_broker_account_carries_lease_metadata_into_runtime() {
        // The runtime lease lifecycle (renewal loop + 401 re-lease) sees only
        // resolved AccountConfigs, so the broker addressing must ride along:
        // base_url + cache_max_secs + credential_id for broker accounts, and
        // None for every other credential source.
        let dir = temp_dir("broker-lease-metadata");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 3
[server]
[website]
base_url = "https://broker.example.test"
cache_max_secs = 900
[pools.claude]
[[pools.claude.accounts]]
name = "team"
provider = "anthropic"
credential_source = "website-broker"
credential_id = "team-claude-1"
[[pools.claude.accounts]]
name = "local"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/local"
"#,
        )
        .unwrap();
        // No broker resolver injected: the credential itself defers, but the
        // lease metadata must still be present.
        let config = load_config(Some(&path)).unwrap();
        let team = config
            .accounts
            .iter()
            .find(|a| a.name == "claude/team")
            .expect("team account");
        let lease = team
            .broker_lease
            .as_ref()
            .expect("website-broker account must carry its lease metadata");
        assert_eq!(lease.base_url, "https://broker.example.test");
        assert_eq!(lease.cache_max_secs, Some(900));
        assert_eq!(lease.credential_id, "team-claude-1");
        let local = config
            .accounts
            .iter()
            .find(|a| a.name == "claude/local")
            .expect("local account");
        assert!(
            local.broker_lease.is_none(),
            "non-broker accounts must not carry lease metadata"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn no_profile_key_keeps_todays_defaults_byte_for_byte() {
        // A pool with no profile and no explicit keys must resolve to EXACTLY
        // the compiled interactive defaults — nothing lowered, nothing raised.
        let defaults = TrafficControlConfig::default();
        let resolved = resolve_traffic_control(None, &defaults).unwrap();
        assert_eq!(resolved, TrafficControlConfig::default());
        assert_eq!(resolved.profile, TrafficProfile::Interactive);

        // Same when an empty traffic_control table is present.
        let empty = resolve_traffic_control(Some(RawTrafficControl::default()), &defaults).unwrap();
        assert_eq!(empty, TrafficControlConfig::default());
    }

    #[test]
    fn explicit_interactive_profile_matches_default() {
        let raw = RawTrafficControl {
            profile: Some("interactive".to_owned()),
            ..RawTrafficControl::default()
        };
        assert_eq!(
            resolve_traffic_control(Some(raw), &TrafficControlConfig::default()).unwrap(),
            TrafficControlConfig::default()
        );
    }

    #[test]
    fn legacy_swarm_profile_canonicalizes_to_generic_gateway_sizing() {
        let default = TrafficControlConfig::default();
        let raw = RawTrafficControl {
            profile: Some("swarm".to_owned()),
            ..RawTrafficControl::default()
        };
        let gateway = resolve_traffic_control(Some(raw), &TrafficControlConfig::default()).unwrap();
        assert_eq!(gateway.profile, TrafficProfile::Gateway);
        // Every capacity ceiling is >= interactive; the load-bearing ones rise.
        assert!(gateway.queue_capacity > default.queue_capacity);
        assert!(gateway.max_in_flight > default.max_in_flight);
        assert!(gateway.max_in_flight_per_trace > default.max_in_flight_per_trace);
        assert!(gateway.initial_account_concurrency > default.initial_account_concurrency);
        assert!(gateway.max_account_concurrency > default.max_account_concurrency);
        assert!(gateway.max_rpm_per_account > default.max_rpm_per_account);
        assert!(gateway.initial_rpm_per_account >= default.initial_rpm_per_account);
        assert!(gateway.queue_capacity <= 1024);
        assert!(gateway.max_in_flight <= 256);
        assert!(gateway.max_account_concurrency <= 64);
        assert!(gateway.max_rpm_per_account <= 600);
        validate_traffic_control("claude", &gateway).unwrap();
    }

    #[test]
    fn gateway_profile_never_starts_narrower_than_interactive() {
        let default = TrafficControlConfig::default();
        let raw = RawTrafficControl {
            profile: Some("gateway".to_owned()),
            ..RawTrafficControl::default()
        };
        let gateway = resolve_traffic_control(Some(raw), &TrafficControlConfig::default()).unwrap();
        assert_eq!(gateway.profile, TrafficProfile::Gateway);
        assert!(gateway.queue_capacity >= default.queue_capacity);
        assert!(gateway.max_in_flight >= default.max_in_flight);
        assert!(gateway.max_account_concurrency >= default.max_account_concurrency);
        validate_traffic_control("codex", &gateway).unwrap();
    }

    #[test]
    fn explicit_override_beats_profile() {
        // An explicit per-key value wins over the profile's ceiling, in both
        // directions — the operator's hand-set number is authoritative.
        let raw = RawTrafficControl {
            profile: Some("swarm".to_owned()),
            queue_capacity: Some(777),
            max_in_flight: Some(9),
            ..RawTrafficControl::default()
        };
        let resolved =
            resolve_traffic_control(Some(raw), &TrafficControlConfig::default()).unwrap();
        assert_eq!(resolved.queue_capacity, 777);
        assert_eq!(resolved.max_in_flight, 9);
        // Non-overridden keys still come from generic gateway sizing.
        assert_eq!(resolved.max_account_concurrency, 32);
    }

    #[test]
    fn unknown_profile_is_rejected() {
        let raw = RawTrafficControl {
            profile: Some("laptop".to_owned()),
            ..RawTrafficControl::default()
        };
        assert!(resolve_traffic_control(Some(raw), &TrafficControlConfig::default()).is_err());
    }

    #[test]
    fn traffic_profiles_have_no_consumer_specific_account_advisory() {
        assert!(TrafficProfile::Interactive
            .account_count_advisory("claude", 0)
            .is_none());
        assert!(TrafficProfile::Gateway
            .account_count_advisory("claude", 1)
            .is_none());
    }

    /// Load a real config whose claude `traffic_control` carries the given
    /// ceilings and an optional `max_overflow_in_flight` line.
    fn load_overflow_case(
        max_in_flight: usize,
        per_trace: usize,
        overflow: Option<usize>,
    ) -> Result<Config> {
        let template = config_template(&[("main", "max")]);
        let old = "max_in_flight = 64\nmax_in_flight_per_trace = 16\n";
        assert!(template.contains(old), "template traffic block moved");
        let overflow_line = overflow
            .map(|n| format!("max_overflow_in_flight = {n}\n"))
            .unwrap_or_default();
        let text = template.replacen(
            old,
            &format!(
                "max_in_flight = {max_in_flight}\nmax_in_flight_per_trace = {per_trace}\n{overflow_line}"
            ),
            1,
        );
        try_load_exact_config_from_str(&text)
    }

    #[test]
    fn absent_max_overflow_in_flight_derives_from_the_resolved_ceiling_like_before() {
        // Review of #768 (BEY-7204): an unchanged config must keep the paid
        // stream count the controller compiled in, including the floor-4
        // cases, through real config loading into the controller.
        assert_eq!(TrafficControlConfig::default().max_overflow_in_flight, 16);
        assert_eq!(
            TrafficProfile::Gateway.ceilings().max_overflow_in_flight,
            16
        );
        for (max_in_flight, per_trace, expected) in
            [(1, 1, 4), (8, 8, 4), (16, 16, 4), (32, 16, 8), (64, 16, 16)]
        {
            let config = load_overflow_case(max_in_flight, per_trace, None)
                .unwrap_or_else(|err| panic!("max_in_flight {max_in_flight}: {err:#}"));
            let traffic = &config.pools.claude.traffic_control;
            assert_eq!(
                traffic.max_overflow_in_flight, expected,
                "max_in_flight {max_in_flight}"
            );
            assert_eq!(derived_overflow_streams(max_in_flight), expected);
            let controller = crate::pressure::PoolController::new(traffic.clone());
            assert_eq!(controller.snapshot().overflow_max_in_flight, expected);
        }
    }

    #[test]
    fn explicit_max_overflow_in_flight_is_honoured_and_bounded() {
        let config = load_overflow_case(64, 16, Some(32)).unwrap();
        let traffic = &config.pools.claude.traffic_control;
        assert_eq!(traffic.max_overflow_in_flight, 32);
        assert_eq!(
            crate::pressure::PoolController::new(traffic.clone())
                .snapshot()
                .overflow_max_in_flight,
            32
        );
        // The floor is reachable below a tiny ceiling, as the derivation was.
        let floor = load_overflow_case(1, 1, Some(4)).unwrap();
        assert_eq!(floor.pools.claude.traffic_control.max_overflow_in_flight, 4);
        for (max_in_flight, per_trace, bad) in [(64, 16, 0), (8, 8, 16), (64, 16, 65)] {
            let err = load_overflow_case(max_in_flight, per_trace, Some(bad))
                .err()
                .unwrap_or_else(|| panic!("{bad} with max_in_flight {max_in_flight} must refuse"));
            let text = format!("{err:#}");
            assert!(
                text.contains("max_overflow_in_flight"),
                "refusal names the key: {text}"
            );
        }
    }

    #[test]
    fn traffic_profile_round_trips_through_str() {
        for profile in [TrafficProfile::Interactive, TrafficProfile::Gateway] {
            assert_eq!(TrafficProfile::parse(profile.as_str()).unwrap(), profile);
        }
    }

    // -- team accounts (strategy doc §3.2 T1) ---------------------------------

    fn team_account_toml_with_id(source: &str, team_id: &str) -> String {
        format!(
            "schema_version = 4\n[pools.claude]\nport = 8082\n[[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\ncredential_source = \"{source}\"\ncredential_id = \"claude/main\"\nteam_id = \"{team_id}\"\n"
        )
    }

    fn team_account_toml(source: &str) -> String {
        team_account_toml_with_id(source, "4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f")
    }

    fn try_load_team_config(contents: &str) -> Result<Config> {
        let dir = temp_dir("config-team");
        let path = dir.join("config.toml");
        std::fs::write(&path, contents).unwrap();
        let result = load_config(Some(&path));
        let _ = std::fs::remove_dir_all(dir);
        result
    }

    #[test]
    fn team_account_rejects_every_local_credential_source() {
        // F3-adjacent: a hand-edited config must never turn a locally stored
        // credential into a "team" account. Every local source fails closed
        // with an error that names website-broker as the only valid source.
        for source in ["local-store", "env-file", "provider-cli", "none"] {
            let err = try_load_team_config(&team_account_toml(source)).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("website-broker") && msg.contains("team_id"),
                "source {source}: error must point at the website-broker requirement, got: {msg}"
            );
        }
    }

    #[test]
    fn team_account_with_website_broker_loads_and_carries_team_id() {
        let config = try_load_team_config(&team_account_toml("website-broker"))
            .expect("website-broker + team_id is the one valid team account shape");
        let account = config
            .accounts
            .iter()
            .find(|a| a.name == "claude/main")
            .expect("team account must be present");
        assert_eq!(
            account.team_id.as_deref(),
            Some("4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f")
        );
        // No broker is injected on the plain load path, so the credential is
        // deferred (None) — never silently sourced from anywhere local.
        assert!(account.credential.is_none());
    }

    #[test]
    fn team_account_rejects_api_key_provider_even_with_website_broker_source() {
        let contents = team_account_toml("website-broker")
            .replace("provider = \"anthropic\"", "provider = \"anthropic-api\"");
        let error = try_load_team_config(&contents)
            .expect_err("a hand-written team classifier/API-key account must fail closed");
        let message = format!("{error:#}");
        assert!(
            message.contains("OAuth-only") && message.contains("team_id"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn team_account_rejects_display_slug_as_identity() {
        let contents = team_account_toml("website-broker")
            .replace("4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f", "autodev");
        let error = try_load_team_config(&contents)
            .expect_err("the broker's UUID identity cannot be replaced by a display slug");
        assert!(
            format!("{error:#}").contains("canonical lowercase hyphenated UUID"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn team_account_rejects_every_noncanonical_uuid_spelling() {
        let canonical = "4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f";
        let alternatives = [
            canonical.to_ascii_uppercase(),
            canonical.replace('-', ""),
            format!("{{{canonical}}}"),
        ];
        for alternate in alternatives {
            let contents = team_account_toml_with_id("website-broker", &alternate);
            let error = try_load_team_config(&contents)
                .expect_err("alternate UUID text must fail at config load");
            assert!(
                format!("{error:#}").contains("canonical lowercase hyphenated UUID"),
                "unexpected error for {alternate}: {error:#}"
            );
        }

        let config = try_load_team_config(&team_account_toml_with_id("website-broker", canonical))
            .expect("canonical UUID text remains valid");
        assert_eq!(config.accounts[0].team_id.as_deref(), Some(canonical));
    }

    #[test]
    fn account_without_team_id_loads_unchanged() {
        // Schema-v4 compatibility: the additive optional field must not
        // change the behaviour of existing team-less configs.
        let contents = team_account_toml("local-store")
            .replace("team_id = \"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f\"\n", "");
        let config = try_load_team_config(&contents).expect("team-less account loads");
        let account = config
            .accounts
            .iter()
            .find(|a| a.name == "claude/main")
            .expect("account must be present");
        assert_eq!(account.team_id, None);
    }

    fn plan_type_provenance_config(port: u16, second_plan: &str) -> String {
        format!(
            r#"
schema_version = 5
[server]
telemetry = false
[pools.codex]
port = {port}
[[pools.codex.accounts]]
name = "twin"
provider = "openai"
credential_source = "none"
[[pools.codex.accounts]]
name = "twin"
provider = "openai"
{second_plan}credential_source = "none"
"#
        )
    }

    /// DEF-625: an account block without `plan_type` keeps the historical
    /// `"pro"` value, so routing and existing configs are unchanged, but its
    /// provenance is `Default` and status can stop presenting it as the
    /// account's plan. A declared value, even one equal to the default, is
    /// `Declared`.
    #[test]
    fn plan_type_absent_key_is_a_default_and_a_present_key_is_declared() {
        let config = try_load_exact_config_from_str(
            r#"
schema_version = 5
[server]
telemetry = false
[pools.codex]
port = 48131
[[pools.codex.accounts]]
name = "undeclared"
provider = "openai"
credential_source = "none"
[[pools.codex.accounts]]
name = "declared-plus"
provider = "openai"
plan_type = "plus"
credential_source = "none"
[[pools.codex.accounts]]
name = "declared-pro"
provider = "openai"
plan_type = "pro"
credential_source = "none"
"#,
        )
        .expect("plan provenance config loads");
        let plan = |name: &str| {
            let account = config
                .accounts
                .iter()
                .find(|account| account.name == name)
                .unwrap_or_else(|| panic!("{name} must resolve"));
            (account.plan_type.clone(), config.plan_type_source(name))
        };
        assert_eq!(
            plan("codex/undeclared"),
            ("pro".to_owned(), PlanTypeSource::Default)
        );
        assert_eq!(
            plan("codex/declared-plus"),
            ("plus".to_owned(), PlanTypeSource::Declared)
        );
        assert_eq!(
            plan("codex/declared-pro"),
            ("pro".to_owned(), PlanTypeSource::Declared)
        );
        assert_eq!(config.pools.plan_type_sources.len(), 3);
        assert_eq!(PlanTypeSource::Default.as_str(), "default");
        assert_eq!(PlanTypeSource::Declared.as_str(), "declared");
        // An account the loader never resolved was built with an explicit value.
        assert_eq!(
            config.plan_type_source("codex/not-loaded"),
            PlanTypeSource::Declared
        );
    }

    /// BEY-6913: setup declares a plan only when Claude Code's credential
    /// reported one. With none, the account block carries no `plan_type`, still
    /// loads with the historical value (routing unchanged), and its provenance
    /// is `Default`; a reported plan produces exactly the legacy template bytes.
    #[test]
    fn plan_type_setup_template_declares_only_a_reported_plan() {
        assert_eq!(
            config_template_with_plans(&[("main", Some("max"))]),
            config_template(&[("main", "max")]),
            "a reported plan keeps the legacy template bytes"
        );

        let unreported = config_template_with_plans(&[("main", None)]);
        assert!(!unreported.contains("plan_type ="));
        let config =
            try_load_exact_config_from_str(&unreported).expect("an undeclared setup account loads");
        let account = config
            .accounts
            .iter()
            .find(|account| account.name == "claude/main")
            .expect("the setup account resolves");
        assert_eq!(account.plan_type, "pro");
        assert_eq!(
            config.plan_type_source("claude/main"),
            PlanTypeSource::Default
        );

        let reported =
            try_load_exact_config_from_str(&config_template_with_plans(&[("main", Some("max"))]))
                .expect("a declared setup account loads");
        assert_eq!(
            reported.plan_type_source("claude/main"),
            PlanTypeSource::Declared
        );
    }

    /// DEF-625 compatibility: provenance is not identity. A duplicate block
    /// that declares the default value while its twin omits the key collapsed
    /// before this change and still does; a different value still conflicts.
    #[test]
    fn plan_type_provenance_does_not_split_an_identical_duplicate_attachment() {
        let config = try_load_exact_config_from_str(&plan_type_provenance_config(
            48132,
            "plan_type = \"pro\"\n",
        ))
        .expect("an identical duplicate still collapses instead of conflicting");
        assert_eq!(config.accounts.len(), 1);
        assert_eq!(config.accounts[0].plan_type, "pro");

        let error = try_load_exact_config_from_str(&plan_type_provenance_config(
            48133,
            "plan_type = \"plus\"\n",
        ))
        .expect_err("a different declared value is a real conflict");
        assert!(format!("{error:#}").contains("Conflicting duplicate account 'codex/twin'"));
    }

    #[test]
    #[cfg(unix)]
    fn public_private_file_writer_replaces_content_and_keeps_mode_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("public-private-file-writer");
        let path = dir.join("private.json");
        write_private_file_atomic(&path, b"first").expect("first private write");
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        write_private_file_atomic(&path, b"second").expect("atomic replacement");
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
