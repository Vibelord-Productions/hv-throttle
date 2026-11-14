#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

//! `throttle-base` — the workspace's leaf crate.
//!
//! It holds dependency-light primitives and boundary policies shared by the
//! other crates: the application identity (`APP_NAME`), the
//! config/state/log/pid/credentials/install-id path helpers, the managed
//! local-client token derivation, the account-selection [`RoutingStrategy`]
//! enum, the injectable [`clock`] time source, and the pure Website3 route
//! constants (`API_PREFIX`, `DEFAULT_WEBSITE_URL`), and the process-boundary
//! policy that strips local reserved-provider authority from ordinary child
//! processes. One test fixture lives here too, because every crate's tests
//! already reach this crate: [`fake_executable`], the fake binaries a test
//! spawns, written by a reaped child so no sibling test's fork can hold them
//! open for writing (BEY-7354, BEY-7362).
//!
//! These previously lived in `config` and `website`, which formed a dependency
//! cycle. Moving the shared leaves here — with no intra-workspace dependencies —
//! lets `config` and `website` stop reaching into each other. Existing values
//! remain byte-identical to their former definitions; the only active policies
//! are injectable time (the [`clock`] module) and removing two fixed names from
//! a child-command environment.
//!
//! The OS mechanisms under those policies live in the `hv-sys` leaf, this
//! crate's only workspace dependency: the child pre-exec primitives, the
//! process-group kill, process-state hardening and the system clock readings.
//! This crate keeps the policies (the reserved-name scrub, the RC11 child
//! constructors and the [`clock::Clock`] trait) and re-exports
//! [`kill_process_group`] and [`deny_same_uid_process_state_inspection`] at
//! their historic paths.

use anyhow::{bail, Context, Result};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};

pub mod clock;
pub mod fake_executable;
pub mod product;

use product::{ProductIdentity, RuntimePaths, PRODUCTION_IDENTITY};

/// Application identity of the PRODUCTION product.
///
/// Retained as the historic spelling — dozens of call sites join it directly
/// — but it is no longer an independent literal: it is single-sourced from
/// [`product::PRODUCTION_IDENTITY`], so the identity table in `product.rs` is
/// the one place this tree says what the product is called. New code should
/// prefer [`product::RuntimePaths`], which cannot be pointed at the wrong
/// product by accident.
pub const APP_NAME: &str = PRODUCTION_IDENTITY.app_name;

/// Website3 default base URL used when neither config nor `THROTTLE_WEBSITE_URL`
/// supplies one. Pure constant — the broker client lives in `website`.
pub const DEFAULT_WEBSITE_URL: &str = "https://beyondwork.ai";

/// Website3 broker route prefix in active use.
// Backend must serve /api/throttle/... — the legacy pre-rename alias was dropped in the hard cut.
pub const API_PREFIX: &str = "/api/throttle";

/// Environment names that historically carried local-v1 reserved upstream
/// authority. Reserved credentials are file-custody now: the daemon reads them
/// only from the schema-pinned [`reserved_credentials_path`] document, and the
/// environment never carries reserved authority into or out of the daemon.
///
/// The names remain load-bearing in three narrow ways: ordinary children are
/// still scrubbed so a still-exporting operator shell cannot leak the values
/// onward, [`reserved_provider_env_import`] lets `throttle setup` migrate an
/// exported value into custody once, and [`reserved_provider_env_residue`]
/// lets doctor flag presence-only residue. The repository isolation gate owns
/// the exact accessor allowlist.
pub const RESERVED_PROVIDER_ENV_NAMES: [&str; 2] = ["ANTHROPIC_API_KEY2", "OPENAI_API_KEY"];

/// The one sanctioned reserved env-name read for `throttle setup` migration:
/// presence-and-value import from the setup CLI's own environment into the
/// custody file. Never called by the daemon composition root or serve paths;
/// the RC12 gate pins this exact body and the setup-only call site.
pub fn reserved_provider_env_import() -> [(&'static str, Option<std::ffi::OsString>); 2] {
    RESERVED_PROVIDER_ENV_NAMES.map(|name| (name, std::env::var_os(name)))
}

/// The one sanctioned presence-only reserved env-name probe for doctor: a
/// still-exporting shell profile is surfaced as residue without touching the
/// values. Never called by the daemon composition root or serve paths.
pub fn reserved_provider_env_residue() -> [(&'static str, bool); 2] {
    RESERVED_PROVIDER_ENV_NAMES.map(|name| (name, std::env::var_os(name).is_some()))
}

// The `prctl`/`ptrace` process-state hardening and the in-process
// `killpg(2)` are OS primitives; they moved to `hv-sys` with their tests and
// stay exported here at their historic paths.
pub use hv_sys::process::{deny_same_uid_process_state_inspection, kill_process_group};

/// Remove local reserved-provider authority from a child before it is spawned.
///
/// This accepts `std::process::Command` so both synchronous children and
/// `tokio::process::Command::as_std_mut()` share one exact policy.
pub fn scrub_reserved_provider_environment(command: &mut Command) {
    for key in RESERVED_PROVIDER_ENV_NAMES {
        command.env_remove(key);
    }
}

/// Opaque synchronous ordinary-child builder.
///
/// The wrapped [`Command`] is deliberately not exposed through `Deref`,
/// `AsMut`, `into_inner`, or an arbitrary `pre_exec` callback. Every terminal
/// operation removes reserved-provider authority again immediately before the
/// standard library launches the child. Caller environment edits therefore
/// cannot undo custody, even through `envs(std::env::vars_os())`. This type also
/// deliberately has no `Debug` implementation: `Command` debug output includes
/// configured environment values, which may still be present before launch.
pub struct OrdinaryChildCommand {
    command: Command,
}

impl OrdinaryChildCommand {
    // RC11: the opaque wrapper owns one of three compiler-linted raw boundary
    // constructors; the isolation gate pins this allow and the full body.
    #[allow(clippy::disallowed_methods)]
    fn new(program: impl AsRef<OsStr>) -> Self {
        let mut command = Command::new(program);
        scrub_reserved_provider_environment(&mut command);
        Self { command }
    }

    fn scrub_before_launch(&mut self) {
        scrub_reserved_provider_environment(&mut self.command);
    }

    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.command.arg(arg);
        self
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command.args(args);
        self
    }

    pub fn env<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.command.env(key, value);
        self
    }

    pub fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.command.envs(vars);
        self
    }

    pub fn env_remove(&mut self, key: impl AsRef<OsStr>) -> &mut Self {
        self.command.env_remove(key);
        self
    }

    pub fn env_clear(&mut self) -> &mut Self {
        self.command.env_clear();
        self
    }

    pub fn current_dir(&mut self, directory: impl AsRef<Path>) -> &mut Self {
        self.command.current_dir(directory);
        self
    }

    pub fn stdin(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stdin(configuration);
        self
    }

    pub fn stdout(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stdout(configuration);
        self
    }

    pub fn stderr(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stderr(configuration);
        self
    }

    #[cfg(unix)]
    pub fn process_group(&mut self, process_group: i32) -> &mut Self {
        use std::os::unix::process::CommandExt as _;
        self.command.process_group(process_group);
        self
    }

    /// Install the one reviewed pre-exec policy needed by detached ordinary
    /// workers. Arbitrary caller callbacks are intentionally not exposed. The
    /// `setsid` primitive is
    /// [`hv_sys::process::ChildCommandExt::create_new_session`].
    #[cfg(unix)]
    pub fn create_new_session(&mut self) -> &mut Self {
        hv_sys::process::ChildCommandExt::create_new_session(&mut self.command);
        self
    }

    /// Install the reviewed parent-death policy of an owned helper (Lanes
    /// FC-C3; AR 12.3 O-8): the child asks the kernel for `SIGKILL` when the
    /// thread that spawned it ends, so a helper never outlives a host that
    /// was killed outright. Linux only; elsewhere this installs nothing.
    ///
    /// The signal follows the spawning *thread*, not the process: callers
    /// spawn helpers from a thread that outlives them (a Lanes job worker
    /// reaps every helper it owns before it ends). PDEATHSIG protects the
    /// direct child only, subject to signal delivery; it proves nothing about
    /// descendants the child forked, which the caller contains (process
    /// group) and proves gone separately. The primitive, including its check
    /// for a parent that died between fork and `prctl`, is
    /// [`hv_sys::process::ChildCommandExt::die_with_parent`].
    #[cfg(unix)]
    pub fn die_with_parent(&mut self) -> &mut Self {
        hv_sys::process::ChildCommandExt::die_with_parent(&mut self.command);
        self
    }

    pub fn spawn(&mut self) -> std::io::Result<Child> {
        self.scrub_before_launch();
        self.command.spawn()
    }

    pub fn status(&mut self) -> std::io::Result<ExitStatus> {
        self.scrub_before_launch();
        self.command.status()
    }

    pub fn output(&mut self) -> std::io::Result<Output> {
        self.scrub_before_launch();
        self.command.output()
    }

    #[cfg(unix)]
    pub fn exec(&mut self) -> std::io::Error {
        use std::os::unix::process::CommandExt as _;
        self.scrub_before_launch();
        self.command.exec()
    }
}

/// Opaque Tokio ordinary-child builder with the same terminal scrub and
/// no-`Debug` contract as [`OrdinaryChildCommand`].
pub struct OrdinaryTokioChildCommand {
    command: tokio::process::Command,
}

impl OrdinaryTokioChildCommand {
    /// Carry an already-held owner lock into an unattended child. The fixed
    /// pre-exec operation only clears CLOEXEC on a private duplicate; it cannot
    /// edit environment custody or run a caller-provided callback. Tokio's
    /// `pre_exec` installs its callback on the inner standard-library command,
    /// so the primitive
    /// [`hv_sys::process::ChildCommandExt::inherit_liveness_lock`] applies
    /// through `as_std_mut` unchanged.
    #[cfg(unix)]
    pub fn inherit_liveness_lock(&mut self, file: &std::fs::File) -> std::io::Result<&mut Self> {
        hv_sys::process::ChildCommandExt::inherit_liveness_lock(self.command.as_std_mut(), file)?;
        Ok(self)
    }

    // RC11: Tokio shares the same opaque terminal-scrub boundary.
    #[allow(clippy::disallowed_methods)]
    fn new(program: impl AsRef<OsStr>) -> Self {
        let mut command = tokio::process::Command::new(program);
        scrub_reserved_provider_environment(command.as_std_mut());
        Self { command }
    }

    fn scrub_before_launch(&mut self) {
        scrub_reserved_provider_environment(self.command.as_std_mut());
    }

    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.command.arg(arg);
        self
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command.args(args);
        self
    }

    pub fn env<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.command.env(key, value);
        self
    }

    pub fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.command.envs(vars);
        self
    }

    pub fn env_remove(&mut self, key: impl AsRef<OsStr>) -> &mut Self {
        self.command.env_remove(key);
        self
    }

    pub fn env_clear(&mut self) -> &mut Self {
        self.command.env_clear();
        self
    }

    pub fn current_dir(&mut self, directory: impl AsRef<Path>) -> &mut Self {
        self.command.current_dir(directory);
        self
    }

    /// Place the child in its own process group (unix), so a timed-out
    /// child's whole tree can be signalled together; mirrors the synchronous
    /// constructor's `process_group`.
    #[cfg(unix)]
    pub fn process_group(&mut self, process_group: i32) -> &mut Self {
        self.command.process_group(process_group);
        self
    }

    pub fn stdin(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stdin(configuration);
        self
    }

    pub fn stdout(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stdout(configuration);
        self
    }

    pub fn stderr(&mut self, configuration: Stdio) -> &mut Self {
        self.command.stderr(configuration);
        self
    }

    pub fn kill_on_drop(&mut self, kill_on_drop: bool) -> &mut Self {
        self.command.kill_on_drop(kill_on_drop);
        self
    }

    pub fn spawn(&mut self) -> std::io::Result<tokio::process::Child> {
        self.scrub_before_launch();
        self.command.spawn()
    }

    pub async fn status(&mut self) -> std::io::Result<ExitStatus> {
        self.scrub_before_launch();
        self.command.status().await
    }

    pub async fn output(&mut self) -> std::io::Result<Output> {
        self.scrub_before_launch();
        self.command.output().await
    }
}

/// Construct an ordinary synchronous child whose opaque terminal methods
/// enforce reserved-environment custody immediately before launch.
pub fn ordinary_child_command(program: impl AsRef<OsStr>) -> OrdinaryChildCommand {
    OrdinaryChildCommand::new(program)
}

/// Construct an ordinary Tokio child whose opaque terminal methods enforce
/// reserved-environment custody immediately before launch.
pub fn ordinary_tokio_child_command(program: impl AsRef<OsStr>) -> OrdinaryTokioChildCommand {
    OrdinaryTokioChildCommand::new(program)
}

/// Construct the child side of an in-process daemon/supervisor handoff.
///
/// Unlike [`ordinary_child_command`], this deliberately preserves the parent
/// environment for operator service variables and generic overflow env
/// sources; reserved credentials are file-custody and never travel via the
/// environment, so this constructor carries no reserved authority. It also
/// deliberately does not scrub the reserved names: `OPENAI_API_KEY` is a
/// legitimate generic codex-overflow source while reserved openai is
/// disabled, and config refuses that spelling whenever the matching reserved
/// pool is enabled. This is not a general subprocess constructor:
/// `scripts/reserved-capacity-isolation.sh` fails every call site outside its
/// exact replacement-handoff allowlist.
#[allow(clippy::disallowed_methods)]
pub fn replacement_daemon_command(program: impl AsRef<OsStr>) -> Command {
    Command::new(program)
}

// Every no-arg path helper below is a one-line wrapper over
// [`product::production_paths`], which is what keeps Phase 0.4
// byte-compatible: the derivation moved into [`product::RuntimePaths`], the
// RESULT did not move at all. Pinned against golden literals in
// `tests/product_identity_isolation.rs`.
use product::production_paths;

pub fn config_path() -> PathBuf {
    production_paths().config_file()
}

pub fn credentials_path() -> PathBuf {
    production_paths().credentials_file()
}

/// Schema-pinned reserved upstream credential custody file written only by
/// `throttle setup`. Deliberately not the generic `credentials.json`: the
/// composition-root value-collision guard refuses startup when a reserved key
/// value also appears in generic custody, by design.
pub fn reserved_credentials_path() -> PathBuf {
    production_paths().reserved_credentials_file()
}

pub fn state_path() -> PathBuf {
    production_paths().state_file()
}

pub fn log_path() -> PathBuf {
    production_paths().log_file()
}

pub fn notify_log_path() -> PathBuf {
    production_paths().notify_log_file()
}

pub fn install_id_path() -> PathBuf {
    production_paths().install_id_file()
}

const INSTALL_ID_BYTES: usize = 36;
const INSTALL_ID_LOCK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// The process-local install-identity locks, ONE PER IDENTITY PATH.
///
/// The lock serializes initializers of the same identity file inside one
/// process; the adjacent `flock` does the same across processes. Keying it by
/// path keeps that property for every cooperating daemon/CLI on one root and
/// lets distinct roots proceed independently: a process-wide lock made every
/// test establishing its own scratch identity queue on one mutex with a 2 s
/// deadline held across fsync'd directory creation, so on a loaded host the
/// last waiters answered "install-identity lock busy" for a root nobody else
/// touched (BEY-7364). Production composes one data root per process, so the
/// map holds one entry there; each entry is leaked once per distinct path.
static INSTALL_ID_PROCESS_LOCKS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, &'static std::sync::Mutex<()>>>,
> = std::sync::OnceLock::new();

/// The key under which one identity path's process-local lock lives: the
/// absolute path, so a relative spelling and its absolute form share a lock.
fn install_id_process_lock_key(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.join(path),
        Err(_) => path.to_path_buf(),
    }
}

/// The process-local lock for one identity path (see
/// [`INSTALL_ID_PROCESS_LOCKS`]).
fn install_id_process_lock(path: &Path) -> &'static std::sync::Mutex<()> {
    let locks = INSTALL_ID_PROCESS_LOCKS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut locks = locks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    locks
        .entry(install_id_process_lock_key(path))
        .or_insert_with(|| Box::leak(Box::new(std::sync::Mutex::new(()))))
}

#[cfg(unix)]
static INSTALL_ID_DURABLE_PARENT_CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, (u64, u64)>>,
> = std::sync::OnceLock::new();

/// Exact canonical file inodes this process has successfully file-synced.
/// Directory-entry durability is owned separately by
/// [`INSTALL_ID_DURABLE_PARENT_CACHE`]. Keeping the two receipts distinct is
/// load-bearing: an inherited valid canonical file may live beneath a durable
/// parent while its own data/metadata has never crossed an fsync boundary.
///
/// Receipts are keyed by canonical path rather than accumulated by historical
/// inode. Replacing one path therefore drops its prior descriptor immediately.
/// The small fixed ceiling only matters to test-only alternate paths; production
/// owns one install-ID path. Evicting a receipt is conservative because a later
/// read must sync that exact inode again.
#[cfg(unix)]
static INSTALL_ID_DURABLE_CANONICAL_INODES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, InstallIdDurableCanonicalReceipt>>,
> = std::sync::OnceLock::new();

#[cfg(unix)]
const INSTALL_ID_DURABLE_CANONICAL_RECEIPT_CAPACITY: usize = 64;

#[cfg(unix)]
struct InstallIdDurableCanonicalReceipt {
    device: u64,
    inode: u64,
    _file: std::fs::File,
}

#[cfg(unix)]
fn insert_install_id_durable_canonical_receipt(
    receipts: &mut std::collections::HashMap<PathBuf, InstallIdDurableCanonicalReceipt>,
    path: PathBuf,
    receipt: InstallIdDurableCanonicalReceipt,
) -> (
    Option<InstallIdDurableCanonicalReceipt>,
    Option<InstallIdDurableCanonicalReceipt>,
) {
    let replaced = receipts.insert(path.clone(), receipt);
    let evicted = if receipts.len() > INSTALL_ID_DURABLE_CANONICAL_RECEIPT_CAPACITY {
        let evicted_path = receipts
            .keys()
            .find(|candidate| **candidate != path)
            .cloned()
            .expect("an over-capacity canonical receipt cache has an older path");
        receipts.remove(&evicted_path)
    } else {
        None
    };
    debug_assert!(receipts.len() <= INSTALL_ID_DURABLE_CANONICAL_RECEIPT_CAPACITY);
    (replaced, evicted)
}

#[cfg(all(test, unix))]
#[derive(Clone, Debug, Eq, PartialEq)]
struct InstallIdSyncEvent {
    operation: String,
    path: PathBuf,
    device: u64,
    inode: u64,
}

#[cfg(all(test, unix))]
std::thread_local! {
    static INSTALL_ID_SYNC_PROBE: std::cell::RefCell<Option<Vec<InstallIdSyncEvent>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
fn record_install_id_sync(file: &std::fs::File, path: &Path, operation: &str) {
    use std::os::unix::fs::MetadataExt as _;

    INSTALL_ID_SYNC_PROBE.with(|probe| {
        let mut probe = probe.borrow_mut();
        let Some(events) = probe.as_mut() else {
            return;
        };
        // The receipt must describe the descriptor that crossed `fsync`, not a
        // pathname a same-UID racer can replace immediately afterward. Reading
        // path metadata here would let the detector attribute one inode's sync
        // to another inode and report false exact-custody evidence.
        let metadata = file
            .metadata()
            .expect("inspect install-id sync probe descriptor");
        events.push(InstallIdSyncEvent {
            operation: operation.to_owned(),
            path: path.to_path_buf(),
            device: metadata.dev(),
            inode: metadata.ino(),
        });
    });
}

#[cfg(not(all(test, unix)))]
#[inline]
fn record_install_id_sync(_file: &std::fs::File, _path: &Path, _operation: &str) {}

/// The single install-identity fsync primitive. Keeping every call behind one
/// function lets the detector prove both halves of the contract: an observed
/// event follows a successful real fsync, and no unobserved request-time fsync
/// can hide outside the probe.
fn sync_install_id_inode(
    file: &std::fs::File,
    path: &Path,
    operation: &str,
    context: impl FnOnce() -> String,
) -> Result<()> {
    file.sync_all().with_context(context)?;
    record_install_id_sync(file, path, operation);
    Ok(())
}

/// Owns the process-local and, on shipped Unix platforms, crash-released
/// cross-process install-identity locks. The stable adjacent lock inode is not
/// replaced with the identity file, so every cooperating daemon/CLI on one
/// root contends on one serialization authority; both locks are per identity
/// path, so distinct roots never wait on each other
/// ([`INSTALL_ID_PROCESS_LOCKS`]).
struct InstallIdMutationGuard<'a> {
    _process: std::sync::MutexGuard<'a, ()>,
    #[cfg(unix)]
    _file: std::fs::File,
}

#[cfg(unix)]
impl Drop for InstallIdMutationGuard<'_> {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;

        let _ = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl<'a> InstallIdMutationGuard<'a> {
    #[cfg(test)]
    fn acquire(path: &Path) -> Result<Self> {
        Self::acquire_until(path, std::time::Instant::now() + INSTALL_ID_LOCK_DEADLINE)
    }

    // A local token helper has a 5s client deadline. Never wait without a
    // bound on another initializer; leave publication/recovery untouched.
    fn acquire_until(path: &Path, deadline: std::time::Instant) -> Result<Self> {
        let mutex = install_id_process_lock(path);
        let process = loop {
            match mutex.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(error)) => break error.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => wait_for_install_id_lock(deadline)?,
            }
        };
        create_install_id_parent_durably(path)?;

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

            let lock_path = install_id_lock_path(path);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&lock_path)
                .with_context(|| format!("open install-identity lock {}", lock_path.display()))?;
            let metadata = file.metadata().with_context(|| {
                format!("inspect install-identity lock {}", lock_path.display())
            })?;
            if !metadata.is_file() {
                bail!(
                    "install-identity lock {} is not a regular file",
                    lock_path.display()
                );
            }
            if metadata.permissions().mode() & 0o7777 != 0o600 {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .with_context(|| {
                        format!("secure install-identity lock {}", lock_path.display())
                    })?;
                sync_install_id_inode(&file, &lock_path, "secured-lock-file", || {
                    format!("sync secured install-identity lock {}", lock_path.display())
                })?;
            }
            loop {
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    wait_for_install_id_lock(deadline)?;
                    continue;
                }
                if error.kind() == std::io::ErrorKind::WouldBlock {
                    wait_for_install_id_lock(deadline)?;
                    continue;
                }
                return Err(error).with_context(|| {
                    format!("acquire install-identity lock {}", lock_path.display())
                });
            }
            Ok(Self {
                _process: process,
                _file: file,
            })
        }

        #[cfg(not(unix))]
        {
            // Linux and macOS additionally own the kernel lock above. Other
            // targets retain explicit process-local serialization.
            Ok(Self { _process: process })
        }
    }
}

fn wait_for_install_id_lock(deadline: std::time::Instant) -> Result<()> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        bail!("install-identity lock busy; retry shortly");
    }
    std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
    Ok(())
}

#[cfg(unix)]
fn absolute_install_id_parent(parent: &Path) -> Result<PathBuf> {
    if parent.is_absolute() {
        Ok(parent.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("resolve current directory for install-identity state")?
            .join(parent))
    }
}

#[cfg(unix)]
fn invalidate_install_id_parent_cache(path: &Path) {
    let Some(parent) = path.parent() else {
        return;
    };
    let Ok(parent) = absolute_install_id_parent(parent) else {
        return;
    };
    if let Some(cache) = INSTALL_ID_DURABLE_PARENT_CACHE.get() {
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&parent);
    }
}

fn create_install_id_parent_durably(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let absolute_parent = absolute_install_id_parent(parent)?;
        std::fs::create_dir_all(&absolute_parent).with_context(|| {
            format!(
                "create install-identity directory {}",
                absolute_parent.display()
            )
        })?;
        let mut ancestor_identities = Vec::new();
        let mut cursor = Some(absolute_parent.as_path());
        while let Some(directory) = cursor {
            let metadata = std::fs::metadata(directory).with_context(|| {
                format!("inspect install-identity directory {}", directory.display())
            })?;
            if !metadata.is_dir() {
                bail!(
                    "install-identity path ancestor {} is not a directory",
                    directory.display()
                );
            }
            ancestor_identities.push((directory.to_path_buf(), (metadata.dev(), metadata.ino())));
            cursor = directory.parent();
        }
        let mut cache = INSTALL_ID_DURABLE_PARENT_CACHE
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ancestor_identities
            .iter()
            .all(|(directory, identity)| cache.get(directory) == Some(identity))
        {
            return Ok(());
        }

        // Repeat the whole chain on every call, not only for directories this
        // process observed as missing, until this process has repaired this
        // exact path-to-inode chain. A predecessor can die after mkdir but
        // before syncing the entry in its parent; such a directory is visible
        // yet may still disappear on the next host crash. Deepest-to-root fsync
        // makes each child entry durable in its owner before any identity can
        // be returned. Caching every ancestor identity keeps this off
        // request-time managed-token validation without mistaking an unchanged
        // leaf parent beneath a replacement ancestor for the durable chain.
        for (directory, _) in &ancestor_identities {
            let directory_file = std::fs::File::open(directory).with_context(|| {
                format!(
                    "open install-identity directory chain member {}",
                    directory.display()
                )
            })?;
            sync_install_id_inode(&directory_file, directory, "parent-chain-directory", || {
                format!(
                    "sync install-identity directory chain member {}",
                    directory.display()
                )
            })?;
        }
        for (directory, identity) in ancestor_identities {
            cache.insert(directory, identity);
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create install-identity directory {}", parent.display()))
    }
}

fn install_id_lock_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("install_id"));
    name.push(".lock");
    path.with_file_name(name)
}

fn install_id_pending_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("install_id"));
    name.push(".pending");
    path.with_file_name(name)
}

fn install_id_anchor_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("install_id"));
    name.push(".anchor");
    path.with_file_name(name)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InstallIdPublicationStage {
    TempCreated,
    TempWritten,
    TempSynced,
    RecoveryNameSynced,
    AnchorLinked,
    AnchorSynced,
    CanonicalLinked,
    CanonicalSynced,
    RecoveryNameRemoved,
    AnchorRemoved,
    CleanupSynced,
}

enum InstallIdRecoveryState {
    Missing,
    ProvenInvalid(anyhow::Error),
    Ready(InstallIdCandidate),
}

struct InstallIdCandidate {
    id: String,
    file: std::fs::File,
}

impl InstallIdPublicationStage {
    #[cfg(test)]
    fn as_str(self) -> &'static str {
        match self {
            Self::TempCreated => "temp-created",
            Self::TempWritten => "temp-written",
            Self::TempSynced => "temp-synced",
            Self::RecoveryNameSynced => "recovery-name-synced",
            Self::AnchorLinked => "anchor-linked",
            Self::AnchorSynced => "anchor-synced",
            Self::CanonicalLinked => "canonical-linked",
            Self::CanonicalSynced => "canonical-synced",
            Self::RecoveryNameRemoved => "recovery-name-removed",
            Self::AnchorRemoved => "anchor-removed",
            Self::CleanupSynced => "cleanup-synced",
        }
    }
}

#[cfg(test)]
fn install_id_publication_probe(stage: InstallIdPublicationStage) {
    if std::env::var("THROTTLE_DEF389_CRASH_STAGE").ok().as_deref() == Some(stage.as_str()) {
        // The detector deliberately skips Rust destructors. Kernel descriptor
        // teardown and the next real caller must recover this exact prefix.
        std::process::exit(89);
    }
}

#[cfg(not(test))]
#[inline]
fn install_id_publication_probe(_stage: InstallIdPublicationStage) {}

#[cfg(test)]
type InstallIdPathHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
std::thread_local! {
    static INSTALL_ID_BEFORE_CANONICAL_LINK_HOOK:
        std::cell::RefCell<Option<InstallIdPathHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn set_install_id_before_canonical_link_hook(hook: impl FnOnce(&Path) + 'static) {
    INSTALL_ID_BEFORE_CANONICAL_LINK_HOOK.with(|slot| {
        let previous = slot.borrow_mut().replace(Box::new(hook));
        assert!(
            previous.is_none(),
            "install-ID canonical-link hook was already armed"
        );
    });
}

#[cfg(test)]
fn install_id_before_canonical_link(path: &Path) {
    INSTALL_ID_BEFORE_CANONICAL_LINK_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook(path);
        }
    });
}

#[cfg(not(test))]
#[inline]
fn install_id_before_canonical_link(_path: &Path) {}

#[cfg(test)]
std::thread_local! {
    static INSTALL_ID_AFTER_CANONICAL_OPEN_HOOK:
        std::cell::RefCell<Option<InstallIdPathHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn set_install_id_after_canonical_open_hook(hook: impl FnOnce(&Path) + 'static) {
    INSTALL_ID_AFTER_CANONICAL_OPEN_HOOK.with(|slot| {
        let previous = slot.borrow_mut().replace(Box::new(hook));
        assert!(
            previous.is_none(),
            "install-ID canonical-open hook was already armed"
        );
    });
}

#[cfg(test)]
fn install_id_after_canonical_open(path: &Path) {
    INSTALL_ID_AFTER_CANONICAL_OPEN_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook(path);
        }
    });
}

#[cfg(not(test))]
#[inline]
fn install_id_after_canonical_open(_path: &Path) {}

#[cfg(unix)]
fn sync_install_id_directory(path: &Path, operation: &str) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let result = (|| -> Result<()> {
        let directory = std::fs::File::open(parent)
            .with_context(|| format!("open install-identity directory {}", parent.display()))?;
        #[cfg(test)]
        if std::env::var("THROTTLE_DEF389_FAIL_DIRECTORY_SYNC")
            .ok()
            .as_deref()
            == Some(operation)
        {
            bail!(
                "injected install-identity directory sync failure {} {operation}",
                parent.display()
            );
        }
        sync_install_id_inode(&directory, parent, operation, || {
            format!(
                "sync install-identity directory {} {operation}",
                parent.display()
            )
        })?;
        Ok(())
    })();
    if result.is_err() {
        // A failed publication/cleanup sync invalidates the one-time parent
        // receipt. The next lookup repairs the full ancestor chain before it
        // may return canonical authority.
        invalidate_install_id_parent_cache(path);
    }
    result
}

#[cfg(not(unix))]
fn sync_install_id_directory(_path: &Path, _operation: &str) -> Result<()> {
    // Shipped Linux/macOS builds own directory durability. Other targets keep
    // the deterministic bounded recovery name and process-local serialization.
    Ok(())
}

fn remove_install_id_residue(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error)
            .with_context(|| format!("remove install-identity recovery name {}", path.display())),
    }
}

fn remove_install_id_residue_durably(path: &Path, emit_publication_stages: bool) -> Result<bool> {
    let removed = remove_install_id_residue(path)?;
    if removed {
        if emit_publication_stages {
            install_id_publication_probe(InstallIdPublicationStage::RecoveryNameRemoved);
        }
        sync_install_id_directory(path, "after recovery-name removal")?;
        if emit_publication_stages {
            install_id_publication_probe(InstallIdPublicationStage::CleanupSynced);
        }
    }
    Ok(removed)
}

fn remove_install_id_candidate_residues_durably(
    canonical_path: &Path,
    recovery_path: &Path,
    emit_publication_stages: bool,
) -> Result<(bool, bool)> {
    let anchor_path = install_id_anchor_path(canonical_path);
    let recovery_removed = remove_install_id_residue(recovery_path)?;
    if emit_publication_stages {
        install_id_publication_probe(InstallIdPublicationStage::RecoveryNameRemoved);
    }
    let anchor_removed = if anchor_path.as_path() == recovery_path {
        false
    } else {
        remove_install_id_residue(&anchor_path)?
    };
    if emit_publication_stages {
        install_id_publication_probe(InstallIdPublicationStage::AnchorRemoved);
    }
    if recovery_removed || anchor_removed {
        sync_install_id_directory(canonical_path, "after recovery-name removal")?;
    }
    if emit_publication_stages {
        install_id_publication_probe(InstallIdPublicationStage::CleanupSynced);
    }
    Ok((recovery_removed, anchor_removed))
}

fn decode_install_id(bytes: &[u8]) -> Result<String> {
    if bytes.len() > INSTALL_ID_BYTES {
        bail!("install identity exceeds the {INSTALL_ID_BYTES}-byte canonical UUID limit");
    }
    if bytes.len() != INSTALL_ID_BYTES {
        bail!("install identity must be exactly {INSTALL_ID_BYTES} bytes of canonical UUID text");
    }
    let text = std::str::from_utf8(bytes).context("install identity is not UTF-8")?;
    let parsed = uuid::Uuid::parse_str(text).context("install identity is not a UUID")?;
    if parsed.hyphenated().to_string() != text {
        bail!("install identity is not canonical lowercase hyphenated UUID text");
    }
    Ok(text.to_owned())
}

#[cfg(test)]
fn wait_for_install_id_preopen_release(
    marker_env: &str,
    release_env: &str,
    subject: &str,
) -> Result<()> {
    let Some(marker) = std::env::var_os(marker_env) else {
        return Ok(());
    };
    let release = std::env::var_os(release_env)
        .with_context(|| format!("missing {subject} pre-open release marker"))?;
    let marker = PathBuf::from(marker);
    let release = PathBuf::from(release);
    std::fs::write(&marker, b"preopen")
        .with_context(|| format!("write {subject} pre-open marker {}", marker.display()))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !release.exists() {
        if std::time::Instant::now() >= deadline {
            bail!(
                "timed out waiting for {subject} pre-open release {}",
                release.display()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Ok(())
}

fn open_install_id(path: &Path) -> Result<Option<std::fs::File>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            bail!("install identity {} is not a regular file", path.display());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspect install identity {}", path.display()));
        }
    }

    #[cfg(test)]
    wait_for_install_id_preopen_release(
        "THROTTLE_DEF389_CANONICAL_PREOPEN_MARKER",
        "THROTTLE_DEF389_CANONICAL_PREOPEN_RELEASE",
        "canonical install identity",
    )?;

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

    match opened {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("open install identity {}", path.display()))
        }
    }
}

fn open_install_id_recovery(path: &Path) -> Result<Option<std::fs::File>> {
    #[cfg(unix)]
    let opened = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    };
    #[cfg(not(unix))]
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path);

    match opened {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error)
            .with_context(|| format!("open install-identity recovery name {}", path.display())),
    }
}

/// Establish file durability for the exact canonical inode once per process.
///
/// Fresh publication already syncs the pending inode before linking it into
/// place, but an inherited canonical file has no in-process receipt proving
/// that boundary. Reopen it writable, bind that descriptor back to the exact
/// read descriptor, and sync it before caching its `(device, inode)` identity.
/// A later steady read of the same inode performs no fsync; replacing the path
/// with a different inode requires a new receipt.
#[cfg(unix)]
fn sync_canonical_install_id_once(
    path: &Path,
    opened: &std::fs::File,
    opened_metadata: &std::fs::Metadata,
    permissions_repaired: bool,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let identity = (opened_metadata.dev(), opened_metadata.ino());
    let already_durable = INSTALL_ID_DURABLE_CANONICAL_INODES
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(path)
        .is_some_and(|receipt| (receipt.device, receipt.inode) == identity);
    if already_durable && !permissions_repaired {
        return Ok(());
    }

    verify_install_id_name_matches_file(path, opened, "canonical install identity")?;
    let secured = open_install_id_recovery(path)?.with_context(|| {
        format!(
            "install identity {} disappeared before its file-durability repair",
            path.display()
        )
    })?;
    let secured_metadata = secured
        .metadata()
        .with_context(|| format!("reinspect install identity {}", path.display()))?;
    if (secured_metadata.dev(), secured_metadata.ino()) != identity {
        bail!(
            "install identity {} changed before its file-durability repair",
            path.display()
        );
    }
    sync_install_id_inode(&secured, path, "canonical-file-first-seen", || {
        format!("sync canonical install identity {}", path.display())
    })?;
    verify_install_id_name_matches_file(path, opened, "canonical install identity")?;
    let (replaced_receipt, evicted_receipt) = insert_install_id_durable_canonical_receipt(
        &mut INSTALL_ID_DURABLE_CANONICAL_INODES
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        path.to_path_buf(),
        InstallIdDurableCanonicalReceipt {
            device: identity.0,
            inode: identity.1,
            // Retain one descriptor so an unlinked receipted inode cannot be
            // recycled while this exact path receipt remains authoritative.
            _file: secured,
        },
    );
    drop(replaced_receipt);
    drop(evicted_receipt);
    Ok(())
}

/// Missing is the sole absence case. Existing unreadable, non-regular,
/// oversized, non-UTF-8, or non-canonical state remains an explicit error and
/// is never reinterpreted as permission to mint a replacement identity.  Keep
/// the validated descriptor with the decoded value so platform-specific
/// recovery can compare namespace candidates without reopening them by path.
fn read_install_id_candidate_strict(path: &Path) -> Result<Option<InstallIdCandidate>> {
    use std::io::Read as _;

    let Some(mut file) = open_install_id(path)? else {
        return Ok(None);
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect install identity {}", path.display()))?;
    if !metadata.is_file() {
        bail!("install identity {} is not a regular file", path.display());
    }
    // Test-only interleaving at the exact boundary a final path/descriptor
    // re-attestation must catch. Production is a no-op.
    install_id_after_canonical_open(path);
    let mut bytes = Vec::with_capacity(INSTALL_ID_BYTES);
    (&mut file)
        .take((INSTALL_ID_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read install identity {}", path.display()))?;
    let id = decode_install_id(&bytes)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let permissions_repaired = metadata.permissions().mode() & 0o7777 != 0o600;
        if permissions_repaired {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("secure install identity {}", path.display()))?;
        }
        // The strict reader is intentionally read-only so a 0400 predecessor
        // can still be repaired. The shared helper reopens only after fchmod,
        // proves the same exact inode, and performs either the required first-
        // seen sync or the permission-repair sync through a writable descriptor.
        sync_canonical_install_id_once(path, &file, &metadata, permissions_repaired)?;
    }
    // This is the last fallible authority check before the decoded identity is
    // returned. On shipped Unix it proves the canonical pathname still names
    // the exact descriptor whose bytes were validated; other targets retain
    // their explicitly process-local regular-file check.
    verify_install_id_name_matches_file(path, &file, "canonical install identity")?;
    Ok(Some(InstallIdCandidate { id, file }))
}

fn read_install_id_strict(path: &Path) -> Result<Option<String>> {
    Ok(read_install_id_candidate_strict(path)?.map(|candidate| candidate.id))
}

/// A complete recovery name may come from the prefix after `write_all` but
/// before the creator's file sync. Open it without following, immediately bind
/// the held inode to the bounded anchor, then revalidate and sync that descriptor
/// before linking the anchor into canonical authority. Shipped Unix additionally
/// makes both bounded namespace entries durable.
fn read_and_sync_install_id_recovery(
    path: &Path,
    bind_anchor_for: Option<&Path>,
) -> Result<InstallIdRecoveryState> {
    use std::io::Read as _;

    let path_metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(InstallIdRecoveryState::Missing);
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!("inspect install-identity recovery name {}", path.display())
            });
        }
    };
    if !path_metadata.file_type().is_file() {
        return Ok(InstallIdRecoveryState::ProvenInvalid(anyhow::anyhow!(
            "install-identity recovery name {} is not a regular file",
            path.display()
        )));
    }
    #[cfg(test)]
    wait_for_install_id_preopen_release(
        "THROTTLE_DEF389_RECOVERY_PREOPEN_MARKER",
        "THROTTLE_DEF389_RECOVERY_PREOPEN_RELEASE",
        "install-identity recovery name",
    )?;
    let Some(mut file) = open_install_id_recovery(path)? else {
        return Ok(InstallIdRecoveryState::Missing);
    };
    if let Some(canonical_path) = bind_anchor_for {
        // Take a second namespace reference immediately after the no-follow
        // open. On shipped Unix, validation and sync below operate on this same
        // device/inode pair, so later replacement of `path` cannot make the
        // original candidate unrecoverable or redirect canonical publication.
        bind_install_id_anchor(canonical_path, path, &file, false)?;
    }
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect install-identity recovery name {}", path.display()))?;
    if !metadata.is_file() {
        return Ok(InstallIdRecoveryState::ProvenInvalid(anyhow::anyhow!(
            "install-identity recovery name {} is not a regular file",
            path.display()
        )));
    }
    let mut bytes = Vec::with_capacity(INSTALL_ID_BYTES);
    (&mut file)
        .take((INSTALL_ID_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read install-identity recovery name {}", path.display()))?;
    let id = match decode_install_id(&bytes) {
        Ok(id) => id,
        Err(error) => return Ok(InstallIdRecoveryState::ProvenInvalid(error)),
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("secure install-identity recovery name {}", path.display()))?;
    }
    #[cfg(test)]
    if std::env::var_os("THROTTLE_DEF389_FAIL_RECOVERY_SYNC").is_some() {
        bail!(
            "injected install-identity recovery sync failure for {}",
            path.display()
        );
    }
    sync_install_id_inode(&file, path, "recovery-file", || {
        format!("sync install-identity recovery name {}", path.display())
    })?;
    Ok(InstallIdRecoveryState::Ready(InstallIdCandidate {
        id,
        file,
    }))
}

/// macOS has no shipped link-from-descriptor primitive corresponding to
/// Linux's `/proc/self/fd` + `linkat(AT_SYMLINK_FOLLOW)` path. A same-UID actor
/// can therefore replace the checked anchor in the final pathname gap, causing
/// the immediate publisher to refuse only after a different inode has acquired
/// the canonical name. A successor must not bless that inode and erase the
/// still-valid pending candidate. While every bounded name is present, compare
/// both decoded authority and exact inode identity and preserve all names on a
/// conflict so an operator can remove the hostile names and recover `.pending`.
#[cfg(target_os = "macos")]
fn refuse_conflicting_macos_install_id_candidates(
    canonical_path: &Path,
    canonical: &InstallIdCandidate,
    pending_path: &Path,
    anchor_path: &Path,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let canonical_metadata = canonical.file.metadata().with_context(|| {
        format!(
            "inspect held canonical install identity {} during macOS recovery",
            canonical_path.display()
        )
    })?;
    for (label, candidate_path) in [("pending", pending_path), ("anchor", anchor_path)] {
        let InstallIdRecoveryState::Ready(candidate) =
            read_and_sync_install_id_recovery(candidate_path, None)?
        else {
            continue;
        };
        let candidate_metadata = candidate.file.metadata().with_context(|| {
            format!(
                "inspect held {label} install-identity candidate {} during macOS recovery",
                candidate_path.display()
            )
        })?;
        let same_candidate = canonical.id == candidate.id
            && (canonical_metadata.dev(), canonical_metadata.ino())
                == (candidate_metadata.dev(), candidate_metadata.ino());
        if !same_candidate {
            bail!(
                "conflicting valid install-identity publication state on macOS: canonical {} and {label} {} differ by UUID or inode; preserving bounded recovery names",
                canonical_path.display(),
                candidate_path.display()
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
fn verify_install_id_name_matches_file(
    path: &Path,
    file: &std::fs::File,
    subject: &str,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let named = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect {subject} {}", path.display()))?;
    if !named.file_type().is_file() {
        bail!("{subject} {} is not a regular file", path.display());
    }
    let held = file
        .metadata()
        .with_context(|| format!("inspect held {subject} {}", path.display()))?;
    if !held.is_file() {
        bail!("held {subject} {} is not a regular file", path.display());
    }
    if (named.dev(), named.ino()) != (held.dev(), held.ino()) {
        bail!(
            "{subject} {} no longer names the validated install-identity inode",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_install_id_name_matches_file(
    path: &Path,
    _file: &std::fs::File,
    subject: &str,
) -> Result<()> {
    // Linux and macOS bind every publication name to the held candidate's
    // device/inode pair. Other targets retain bounded names and no-clobber
    // publication, but portable std metadata cannot attest exact inode identity.
    let named = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect {subject} {}", path.display()))?;
    if !named.file_type().is_file() {
        bail!("{subject} {} is not a regular file", path.display());
    }
    Ok(())
}

/// Create one hard link to the held install-identity inode. Linux resolves the
/// procfs descriptor link with `AT_SYMLINK_FOLLOW`, so neither the pending nor
/// anchor pathname is the publication source after its last identity check.
/// macOS has no link-from-fd primitive; that shipped branch links the checked
/// same-directory name and relies on the caller's before/after inode checks.
#[cfg(target_os = "linux")]
fn link_install_id_candidate_inode(
    candidate: &std::fs::File,
    _checked_source: &Path,
    destination: &Path,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let descriptor_path =
        std::ffi::CString::new(format!("/proc/self/fd/{}", candidate.as_raw_fd()))
            .expect("decimal file descriptor paths contain no NUL byte");
    let destination_path =
        std::ffi::CString::new(destination.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "install-identity destination contains a NUL byte",
            )
        })?;
    let status = unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            descriptor_path.as_ptr(),
            libc::AT_FDCWD,
            destination_path.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn link_install_id_candidate_inode(
    _candidate: &std::fs::File,
    checked_source: &Path,
    destination: &Path,
) -> std::io::Result<()> {
    std::fs::hard_link(checked_source, destination)
}

fn bind_install_id_anchor(
    canonical_path: &Path,
    source_path: &Path,
    candidate: &std::fs::File,
    emit_publication_stages: bool,
) -> Result<PathBuf> {
    let anchor_path = install_id_anchor_path(canonical_path);
    verify_install_id_name_matches_file(source_path, candidate, "install-identity recovery name")?;
    let created = match link_install_id_candidate_inode(candidate, source_path, &anchor_path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "bind install-identity publication anchor {} from {}",
                    anchor_path.display(),
                    source_path.display()
                )
            });
        }
    };
    verify_install_id_name_matches_file(
        &anchor_path,
        candidate,
        "install-identity publication anchor",
    )?;
    if created && emit_publication_stages {
        install_id_publication_probe(InstallIdPublicationStage::AnchorLinked);
    }
    // On shipped Unix, this fsync makes the inode-verified hard-link anchor
    // durable. Linux rooted the link in the held descriptor; macOS links the
    // checked fresh/recovery name and verifies the resulting anchor here.
    sync_install_id_directory(&anchor_path, "after publication-anchor creation")?;
    verify_install_id_name_matches_file(
        &anchor_path,
        candidate,
        "install-identity publication anchor",
    )?;
    if created && emit_publication_stages {
        install_id_publication_probe(InstallIdPublicationStage::AnchorSynced);
    }
    Ok(anchor_path)
}

fn publish_install_id_from_anchor(
    canonical_path: &Path,
    anchor_path: &Path,
    candidate: &std::fs::File,
    directory_sync_operation: &str,
    emit_publication_stages: bool,
) -> Result<InstallIdPublication> {
    verify_install_id_name_matches_file(
        anchor_path,
        candidate,
        "install-identity publication anchor",
    )?;
    // Re-attest immediately before the detector hook. On Linux the following
    // hard link is rooted in `candidate`, so even an anchor substitution in the
    // last pathname gap cannot redirect publication. On macOS the checked
    // anchor remains the source; the post-publication canonical check detects
    // substitution, but ordinary pathname APIs cannot provide continuous
    // custody against a non-cooperating same-UID actor.
    verify_install_id_name_matches_file(
        anchor_path,
        candidate,
        "install-identity publication anchor",
    )?;
    install_id_before_canonical_link(canonical_path);
    match link_install_id_candidate_inode(candidate, anchor_path, canonical_path) {
        Ok(()) => {
            verify_install_id_name_matches_file(
                canonical_path,
                candidate,
                "published install identity",
            )?;
            if emit_publication_stages {
                install_id_publication_probe(InstallIdPublicationStage::CanonicalLinked);
            }
            sync_install_id_directory(canonical_path, directory_sync_operation)?;
            if emit_publication_stages {
                install_id_publication_probe(InstallIdPublicationStage::CanonicalSynced);
            }
            Ok(InstallIdPublication::Published)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(InstallIdPublication::DestinationExists)
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "atomically publish install identity {} from publication anchor {} without replacement",
                canonical_path.display(),
                anchor_path.display()
            )
        }),
    }
}

#[cfg(unix)]
fn create_install_id_temp(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("create install-identity temp file {}", path.display()))
}

#[cfg(not(unix))]
fn create_install_id_temp(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create install-identity temp file {}", path.display()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InstallIdPublication {
    Published,
    DestinationExists,
}

fn write_install_id_atomic(path: &Path, id: &str) -> Result<InstallIdPublication> {
    write_install_id_atomic_with_temp(path, &install_id_pending_path(path), id)
}

fn write_install_id_atomic_with_temp(
    path: &Path,
    temp_path: &Path,
    id: &str,
) -> Result<InstallIdPublication> {
    use std::io::Write as _;

    decode_install_id(id.as_bytes())?;
    let mut file = create_install_id_temp(temp_path)?;
    install_id_publication_probe(InstallIdPublicationStage::TempCreated);
    // Bind the fresh inode immediately after create_new, before bytes are
    // written or any caller-controlled pause can expose the mutable pending
    // name as the only namespace reference. Both hard links receive writes to
    // the still-open file; shipped Unix additionally attests their dev+ino.
    let anchor_path = match bind_install_id_anchor(path, temp_path, &file, true) {
        Ok(anchor_path) => anchor_path,
        Err(error) => {
            // Binding may have created the anchor before its parent-directory
            // sync failed. Do not guess which namespace mutation reached
            // durable storage, or delete the only surviving name for this
            // inode. Both names are deterministic and bounded; the next lock
            // owner enters `recover_install_id_publication` before it may mint
            // another UUID and resolves this exact prefix there.
            drop(file);
            return Err(error.context(format!(
                "install-identity anchor binding left bounded recovery state at {} and {}",
                temp_path.display(),
                install_id_anchor_path(path).display()
            )));
        }
    };
    let prepared = (|| -> Result<()> {
        file.write_all(id.as_bytes())
            .with_context(|| format!("write install-identity temp file {}", temp_path.display()))?;
        install_id_publication_probe(InstallIdPublicationStage::TempWritten);
        sync_install_id_inode(&file, temp_path, "pending-file", || {
            format!("sync install-identity temp file {}", temp_path.display())
        })?;
        Ok(())
    })();
    if let Err(error) = prepared {
        drop(file);
        return match remove_install_id_candidate_residues_durably(path, temp_path, false) {
            Ok(_) => Err(error),
            Err(cleanup_error) => Err(error.context(format!(
                "also failed to durably clean install-identity temp {}: {cleanup_error:#}",
                temp_path.display()
            ))),
        };
    }
    install_id_publication_probe(InstallIdPublicationStage::TempSynced);

    // On shipped Unix, the deterministic recovery name becomes durable before
    // publication. If the process or host dies before the canonical link is
    // durable, the next lock owner can publish these exact already-synced bytes
    // rather than mint a different identity or accumulate random residue.
    sync_install_id_directory(temp_path, "after recovery-name creation")?;
    install_id_publication_probe(InstallIdPublicationStage::RecoveryNameSynced);

    let publication = publish_install_id_from_anchor(
        path,
        &anchor_path,
        &file,
        "after canonical publication",
        true,
    )?;
    // Publication has crossed the shipped-Unix canonical parent sync. Close
    // before unlinking aliases so non-Unix targets do not require delete-share
    // semantics for an open file descriptor.
    drop(file);

    if publication == InstallIdPublication::Published {
        remove_install_id_candidate_residues_durably(path, temp_path, true)?;
    }
    Ok(publication)
}

/// Resolve every bounded publication prefix while holding the mutation lock.
/// A valid canonical file normally wins and its stale recovery/anchor names are
/// removed. macOS first refuses any valid bounded candidate that disagrees by
/// UUID or inode, because its pathname-only hard-link primitive cannot prove
/// continuous final-gap custody. On shipped Unix, a remaining inode-bound anchor
/// is authoritative for the unfinished attempt; otherwise a valid recovery name
/// is rebound to an exact anchor while its descriptor remains open. Cleanup
/// happens only after the canonical link is directory-durable there. Other
/// targets retain the bounded two-name/no-clobber state machine without claiming
/// dev+ino or directory-fsync guarantees.
fn recover_install_id_publication(path: &Path) -> Result<Option<String>> {
    let pending_path = install_id_pending_path(path);
    let anchor_path = install_id_anchor_path(path);
    if let Some(canonical) = read_install_id_candidate_strict(path)? {
        #[cfg(target_os = "macos")]
        refuse_conflicting_macos_install_id_candidates(
            path,
            &canonical,
            &pending_path,
            &anchor_path,
        )?;
        let id = canonical.id.clone();
        drop(canonical.file);
        let removed = remove_install_id_candidate_residues_durably(path, &pending_path, false)?;
        if !removed.0 && !removed.1 {
            // The guard's inode-keyed parent-chain repair has already closed
            // any predecessor mkdir/cleanup durability prefix. Ordinary
            // managed-token validation must not fsync on every request.
            return Ok(Some(id));
        }
        let reloaded = read_install_id_strict(path)?.with_context(|| {
            format!(
                "install identity {} disappeared during recovery cleanup",
                path.display()
            )
        })?;
        if reloaded != id {
            bail!(
                "install identity changed during recovery cleanup of {}",
                path.display()
            );
        }
        return Ok(Some(reloaded));
    }

    let anchored = match read_and_sync_install_id_recovery(&anchor_path, None)? {
        InstallIdRecoveryState::Ready(candidate) => Some(candidate),
        InstallIdRecoveryState::Missing => None,
        InstallIdRecoveryState::ProvenInvalid(read_error) => {
            remove_install_id_residue_durably(&anchor_path, false).map_err(|cleanup_error| {
                read_error.context(format!(
                    "also failed to durably reclaim invalid install-identity anchor {}: {cleanup_error:#}",
                    anchor_path.display()
                ))
            })?;
            None
        }
    };

    let candidate = if let Some(candidate) = anchored {
        // An anchor visible after abrupt exit may predate its own directory
        // sync. Re-establish it, then keep its descriptor live through the
        // canonical link and exact-inode verification.
        sync_install_id_directory(&anchor_path, "before anchored recovery publication")?;
        verify_install_id_name_matches_file(
            &anchor_path,
            &candidate.file,
            "install-identity publication anchor",
        )?;
        candidate
    } else {
        match read_and_sync_install_id_recovery(&pending_path, Some(path))? {
            InstallIdRecoveryState::Ready(candidate) => {
                // A recovery name visible after abrupt exit may predate its own
                // directory sync. The reader has already bound the anchor
                // immediately after open; this post-validation sync establishes
                // both same-inode names before canonical publication.
                sync_install_id_directory(&pending_path, "before recovery publication")?;
                candidate
            }
            InstallIdRecoveryState::Missing => return Ok(None),
            InstallIdRecoveryState::ProvenInvalid(read_error) => {
                // Death before a complete synced UUID can leave a partial exact
                // scratch name. It never became canonical authority, so reclaim
                // only bounded internal leaves (never the canonical path) and
                // let this lock owner start a fresh creation attempt.
                return match remove_install_id_candidate_residues_durably(
                    path,
                    &pending_path,
                    false,
                ) {
                    Ok(_) => Ok(None),
                    Err(cleanup_error) => Err(read_error.context(format!(
                        "also failed to durably reclaim invalid install-identity recovery state at {}: {cleanup_error:#}",
                        pending_path.display()
                    ))),
                };
            }
        }
    };
    let recovered_id = candidate.id.clone();
    let publication = publish_install_id_from_anchor(
        path,
        &anchor_path,
        &candidate.file,
        "after recovered canonical publication",
        false,
    )?;
    // Keep the validated descriptor through canonical publication and its
    // shipped-Unix parent sync, then close it before bounded-name cleanup.
    drop(candidate.file);
    match publication {
        InstallIdPublication::Published => {
            remove_install_id_candidate_residues_durably(path, &pending_path, false)?;
            let published = read_install_id_strict(path)?.with_context(|| {
                format!(
                    "install identity {} disappeared after recovered publication",
                    path.display()
                )
            })?;
            if published != recovered_id {
                bail!(
                    "recovered install identity changed during publication of {}",
                    path.display()
                );
            }
            Ok(Some(published))
        }
        InstallIdPublication::DestinationExists => {
            // Keep the exact synced recovery candidate until the racing
            // destination has passed strict canonical validation.  In
            // particular, EEXIST says nothing about the destination's shape:
            // it may be a FIFO, symlink, directory, or malformed regular file.
            // Deleting both internal names first would rotate this candidate
            // once the hostile entry was removed, despite the anchor already
            // having crossed its shipped-Unix durability boundary.
            let winner = read_install_id_strict(path)?.with_context(|| {
                format!(
                    "install identity {} disappeared after recovery lost publication race",
                    path.display()
                )
            })?;
            remove_install_id_candidate_residues_durably(path, &pending_path, false)?;
            let reloaded = read_install_id_strict(path)?.with_context(|| {
                format!(
                    "install identity {} disappeared during racing-winner cleanup",
                    path.display()
                )
            })?;
            if reloaded != winner {
                bail!(
                    "install identity changed during racing-winner cleanup of {}",
                    path.display()
                );
            }
            Ok(Some(reloaded))
        }
    }
}

fn get_or_create_install_id_at(path: &Path) -> Result<String> {
    get_or_create_install_id_at_until(path, std::time::Instant::now() + INSTALL_ID_LOCK_DEADLINE)
}

#[cfg(test)]
fn get_or_create_install_id_at_with_deadline(
    path: &Path,
    timeout: std::time::Duration,
) -> Result<String> {
    get_or_create_install_id_at_until(path, std::time::Instant::now() + timeout)
}

fn get_or_create_install_id_at_until(path: &Path, deadline: std::time::Instant) -> Result<String> {
    let _guard = InstallIdMutationGuard::acquire_until(path, deadline)?;
    if let Some(id) = recover_install_id_publication(path)? {
        return Ok(id);
    }
    let id = uuid::Uuid::new_v4().to_string();
    match write_install_id_atomic(path, &id)? {
        InstallIdPublication::Published => {
            let published = recover_install_id_publication(path)?.with_context(|| {
                format!(
                    "install identity {} disappeared after publication",
                    path.display()
                )
            })?;
            if published != id {
                bail!(
                    "install identity changed during publication of {}",
                    path.display()
                );
            }
            Ok(published)
        }
        InstallIdPublication::DestinationExists => {
            // A non-cooperating but non-destructive writer won the
            // create-if-absent race. Its exact bytes, shape, and permissions
            // still pass the same strict predecessor contract before use.
            recover_install_id_publication(path)?.with_context(|| {
                format!(
                    "install identity {} disappeared after winning publication",
                    path.display()
                )
            })
        }
    }
}

/// Return the one canonical per-install identity. Missing state is created
/// atomically; every existing invalid state fails explicitly and is preserved.
pub fn get_or_create_install_id() -> Result<String> {
    get_or_create_install_id_at(&install_id_path())
}

/// Derive a managed local client token for an EXPLICIT product identity.
///
/// The hashed preimage is `<domain>:<pool>:<install id>`, and the domain is
/// identity-bearing — so two products sharing a host, and even sharing an
/// install id, mint disjoint tokens and neither can authenticate against the
/// other. The visible `throttle_` prefix is deliberately shared: the serve
/// path parses managed bearers by that prefix (`src/proxy.rs`), and the
/// unforgeability already comes from the differing digest preimage, not from
/// the prefix. Golden digests for both identities are pinned in
/// `tests/product_identity_isolation.rs`.
#[must_use]
pub fn local_client_token_from_install_id_for(
    identity: &'static ProductIdentity,
    id: &str,
    pool: &str,
) -> String {
    use sha2::Digest as _;

    let digest = sha2::Sha256::digest(identity.client_token_input(pool, id).as_bytes());
    format!("throttle_{}", hex::encode(digest))
}

fn local_client_token_from_install_id(id: &str, pool: &str) -> String {
    local_client_token_from_install_id_for(&PRODUCTION_IDENTITY, id, pool)
}

fn local_client_token_at(path: &Path, pool: &str) -> Result<String> {
    let id = get_or_create_install_id_at(path)?;
    Ok(local_client_token_from_install_id(&id, pool))
}

#[cfg(test)]
fn local_client_token_at_with_deadline(
    path: &Path,
    pool: &str,
    timeout: std::time::Duration,
) -> Result<String> {
    local_client_token_at_with_deadline_for(&PRODUCTION_IDENTITY, path, pool, timeout)
}

#[cfg(test)]
fn local_client_token_at_with_deadline_for(
    identity: &'static ProductIdentity,
    path: &Path,
    pool: &str,
    timeout: std::time::Duration,
) -> Result<String> {
    let id = get_or_create_install_id_at_with_deadline(path, timeout)?;
    Ok(local_client_token_from_install_id_for(identity, &id, pool))
}

/// Read the canonical install identity at `path` WITHOUT any mutation: no
/// install-id mutex or `flock`, no lock file, no parent directory, no
/// pending-name recovery, no permission repair and no file sync. `Ok(None)`
/// when no identity exists; an existing but invalid one (not a regular file,
/// not exactly the canonical UUID text) is an error, exactly as the strict
/// reader treats it.
///
/// For a process that may READ another product's install identity but must
/// never write under its data root. The owning product's own paths keep
/// [`get_or_create_install_id`].
fn read_existing_install_id_at(path: &Path) -> Result<Option<String>> {
    use std::io::Read as _;

    let Some(file) = open_install_id(path)? else {
        return Ok(None);
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect install identity {}", path.display()))?;
    if !metadata.is_file() {
        bail!("install identity {} is not a regular file", path.display());
    }
    let mut bytes = Vec::with_capacity(INSTALL_ID_BYTES);
    file.take((INSTALL_ID_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read install identity {}", path.display()))?;
    decode_install_id(&bytes).map(Some)
}

/// The managed local client token for `pool` under `paths`' identity, derived
/// READ-ONLY from an install identity that already exists on those paths
/// ([`read_existing_install_id_at`]): nothing is created, locked, repaired or
/// synced under the data root. `Ok(None)` when the install has no identity
/// yet — the caller refuses rather than minting one, because a fresh identity
/// would be a DIFFERENT install whose tokens no running daemon admits.
///
/// The digest is the one [`local_client_token_from_install_id_for`] mints, so
/// for an existing production identity it equals [`local_client_token`].
///
/// # Errors
///
/// An existing install identity that cannot be read or is not canonical.
pub fn local_client_token_existing(paths: &RuntimePaths, pool: &str) -> Result<Option<String>> {
    Ok(read_existing_install_id_at(&paths.install_id_file())?
        .map(|id| local_client_token_from_install_id_for(paths.identity(), &id, pool)))
}

const RESERVED_CAPACITY_FINGERPRINT_KEY_DOMAIN: &str =
    "reserved-capacity-credential-fingerprint-v1";
const RESERVED_CAPACITY_AUTHORITY_KEY_DOMAIN: &str = "reserved-capacity-local-authority-v1";

/// The two installation-derived values reserved-capacity startup needs.
///
/// Construction is deliberately tied to the same captured install identity as
/// [`ManagedLocalClientTokens`]. The fingerprint key remains process-memory
/// only, this type exposes no arbitrary domain derivation, and the local
/// authority identifier is already reduced to its durable non-secret form.
#[derive(Clone, Eq, PartialEq)]
pub struct ReservedCapacityInstallAuthority {
    credential_fingerprint_key: Vec<u8>,
    local_authority_id: String,
}

impl ReservedCapacityInstallAuthority {
    fn from_install_id(install_id: &str) -> Self {
        use sha2::Digest as _;

        let credential_fingerprint_key = local_client_token_from_install_id(
            install_id,
            RESERVED_CAPACITY_FINGERPRINT_KEY_DOMAIN,
        )
        .into_bytes();
        let mut authority_key =
            local_client_token_from_install_id(install_id, RESERVED_CAPACITY_AUTHORITY_KEY_DOMAIN)
                .into_bytes();
        let digest = sha2::Sha256::digest(&authority_key);
        authority_key.fill(0);
        Self {
            credential_fingerprint_key,
            local_authority_id: format!("local-install:{}", hex::encode(&digest[..16])),
        }
    }

    /// HMAC key for provider-scoped durable reserved-credential fingerprints.
    pub fn credential_fingerprint_key(&self) -> &[u8] {
        &self.credential_fingerprint_key
    }

    /// Stable local authority identifier persisted on reserved bookings.
    pub fn local_authority_id(&self) -> &str {
        &self.local_authority_id
    }
}

impl Drop for ReservedCapacityInstallAuthority {
    fn drop(&mut self) {
        self.credential_fingerprint_key.fill(0);
    }
}

fn reserved_capacity_install_authority_at(path: &Path) -> Result<ReservedCapacityInstallAuthority> {
    let install_id = get_or_create_install_id_at(path)?;
    Ok(ReservedCapacityInstallAuthority::from_install_id(
        &install_id,
    ))
}

/// Compatibility loader for standalone reserved-capacity construction.
/// Daemon composition must instead borrow the authority already held by its
/// [`ManagedLocalClientTokens`] snapshot so startup cannot reread a replaced
/// install-identity sidecar.
pub fn load_reserved_capacity_install_authority() -> Result<ReservedCapacityInstallAuthority> {
    reserved_capacity_install_authority_at(&install_id_path())
}

/// The complete managed-token authority needed by the daemon's request paths.
/// Establishing it performs the one strict install-ID mutation/read; later
/// token comparisons are pure in-memory reads and cannot acquire the install-ID
/// mutex/flock or touch the filesystem.
#[derive(Clone, Eq, PartialEq)]
pub struct ManagedLocalClientTokens {
    install_id: String,
    claude: String,
    codex: String,
    kimi: String,
    deepseek: String,
    muse_code: String,
    zai: String,
    bridge: String,
    tool_gateway: String,
    reserved_capacity: ReservedCapacityInstallAuthority,
    shannon: String,
}

impl ManagedLocalClientTokens {
    fn establish_at(path: &Path) -> Result<Self> {
        let install_id = get_or_create_install_id_at(path)?;
        Ok(Self {
            claude: local_client_token_from_install_id(&install_id, "claude"),
            codex: local_client_token_from_install_id(&install_id, "codex"),
            kimi: local_client_token_from_install_id(&install_id, "kimi"),
            deepseek: local_client_token_from_install_id(&install_id, "deepseek"),
            muse_code: local_client_token_from_install_id(&install_id, "muse-code"),
            zai: local_client_token_from_install_id(&install_id, "zai"),
            bridge: local_client_token_from_install_id(&install_id, "bridge"),
            tool_gateway: local_client_token_from_install_id(&install_id, "tool-gateway"),
            reserved_capacity: ReservedCapacityInstallAuthority::from_install_id(&install_id),
            shannon: local_client_token_from_install_id(&install_id, "shannon"),
            install_id,
        })
    }

    /// Establish all request-serving tokens from one strict install identity.
    /// Invalid or inaccessible identity state is returned to the construction
    /// owner; callers must not silently start with partial token authority.
    pub fn establish() -> Result<Self> {
        Self::establish_at(&install_id_path())
    }

    /// Identity-explicit twin of [`ManagedLocalClientTokens::establish`], and
    /// the closure of DEF-612's blocking half.
    ///
    /// Both halves of the defect are addressed at once, because either alone
    /// is still wrong:
    ///
    /// 1. The install identity is read (and, when absent, created) at
    ///    `paths.install_id_file()` — the CALLER's product state root. The
    ///    zero-argument constructor resolves production's root
    ///    unconditionally, so a candidate calling it would read and create a
    ///    file inside the deployed product's directory.
    /// 2. Every pool token is minted through
    ///    [`local_client_token_from_install_id_for`] with the SUPPLIED
    ///    identity, so the hashed domain is the caller's own. Two products
    ///    that share a host — and even two that somehow share an install id —
    ///    therefore mint mutually invalid bearers.
    ///
    /// `identity` is passed separately from `paths` rather than read out of
    /// them so the mismatch is representable and can be REFUSED: a boot that
    /// declares one identity while holding another's paths is exactly the
    /// confusion this whole surface exists to prevent, and silently
    /// preferring one of the two would hide it.
    ///
    /// The comparison is BY VALUE (`ProductIdentity: PartialEq`), never by
    /// address. `RC_IDENTITY` and `PRODUCTION_IDENTITY` are `const` items: a
    /// `const` has no address of its own, so every `&RC_IDENTITY` is a
    /// promotion and two promotions taken in different crates (or codegen
    /// units) may land at different addresses while holding one value. The
    /// release-built `throttle-rc agent` handed this function exactly such a
    /// pair (`throttle_rc::identity()` and the reference captured by
    /// `throttle_rc::rc_paths()`) and a `std::ptr::eq` check refused it with
    /// a message naming `throttle-rc` on BOTH sides (card P2.F1). A product
    /// IS its fields — `app_name`, `client_token_domain`, the ports — so
    /// equal fields are the same product, and only a genuine cross-product
    /// mismatch is refused.
    pub fn establish_for(identity: &'static ProductIdentity, paths: &RuntimePaths) -> Result<Self> {
        if paths.identity() != identity {
            bail!(
                "refusing to establish `{}` tokens from `{}` paths: the identity and its state \
                 root disagree, so the tokens would carry one product's domain over another \
                 product's install identity",
                identity.app_name,
                paths.identity().app_name
            );
        }
        let path = paths.install_id_file();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("creating install-identity directory {}", parent.display())
            })?;
        }
        let install_id = get_or_create_install_id_at(&path)?;
        let mint = |pool: &str| local_client_token_from_install_id_for(identity, &install_id, pool);
        Ok(Self {
            claude: mint("claude"),
            codex: mint("codex"),
            kimi: mint("kimi"),
            deepseek: mint("deepseek"),
            muse_code: mint("muse-code"),
            zai: mint("zai"),
            bridge: mint("bridge"),
            tool_gateway: mint("tool-gateway"),
            reserved_capacity: ReservedCapacityInstallAuthority::from_install_id(&install_id),
            shannon: mint("shannon"),
            install_id,
        })
    }

    /// Exact non-secret install identity captured by the startup transaction.
    /// Optional daemon consumers such as configured telemetry reuse this value
    /// instead of entering the install-ID mutex, flock, or filesystem again.
    pub fn install_id(&self) -> &str {
        &self.install_id
    }

    /// Exact legacy managed token for a native request pool.
    pub fn for_pool(&self, pool: &str) -> Option<&str> {
        match pool {
            "claude" => Some(&self.claude),
            "codex" => Some(&self.codex),
            "kimi" => Some(&self.kimi),
            "deepseek" => Some(&self.deepseek),
            "muse-code" => Some(&self.muse_code),
            "zai" => Some(&self.zai),
            _ => None,
        }
    }

    /// Which native request pool `token` is the managed local client token
    /// of. Every pool is compared in constant time (no early exit on the
    /// first match), so the lane-bus control auth leaks no prefix timing.
    /// The bridge, tool-gateway, Shannon and reserved-capacity material are
    /// deliberately NOT pool tokens and never match.
    pub fn pool_for(&self, token: &str) -> Option<&str> {
        let mut found: Option<&'static str> = None;
        for (pool, expected) in [
            ("claude", &self.claude),
            ("codex", &self.codex),
            ("kimi", &self.kimi),
            ("deepseek", &self.deepseek),
            ("muse-code", &self.muse_code),
            ("zai", &self.zai),
        ] {
            if constant_time_token_eq(expected.as_bytes(), token.as_bytes()) && found.is_none() {
                found = Some(pool);
            }
        }
        found
    }

    /// Exact per-install bridge bearer.
    pub fn bridge(&self) -> &str {
        &self.bridge
    }

    /// Exact per-install bearer for the loopback MCP tool gateway. It is
    /// deliberately distinct from the bridge and model-pool tokens so one
    /// attachment cannot be replayed against another local authority.
    pub fn tool_gateway(&self) -> &str {
        &self.tool_gateway
    }

    /// Exact reserved-capacity authority derived during the daemon's one
    /// strict install-identity transaction.
    pub fn reserved_capacity_install_authority(&self) -> &ReservedCapacityInstallAuthority {
        &self.reserved_capacity
    }

    /// Exact per-install bearer for the optional Shannon container gateway.
    /// The daemon captures it with the other serving credentials so listener
    /// construction cannot re-enter install-ID filesystem ownership.
    pub fn shannon(&self) -> &str {
        &self.shannon
    }
}

/// Length-checked, data-independent byte comparison for bearer tokens. Public
/// so every lane-bus credential check (the control auth's `server.remote_key`
/// arm and the serve-path observation identity) compares in constant time.
pub fn constant_time_token_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (left, right)| acc | (left ^ right))
        == 0
}

/// Stable bearer token used by managed local clients. It is derived from the
/// per-install identifier so the underlying subscription credential is never
/// written into client configuration.
pub fn local_client_token(pool: &str) -> Result<String> {
    local_client_token_at(&install_id_path(), pool)
}

pub fn pid_path() -> PathBuf {
    production_paths().pid_file()
}

/// Write this process's pid to the pidfile and HOLD an `fcntl` write lock on
/// it for the rest of the process lifetime (the fd is deliberately leaked;
/// the kernel releases the lock atomically at process exit). The lock is the
/// authoritative ownership anchor for the DEF-560 scoped stop: `F_GETLK`
/// from `stop` identifies the live owner without trusting the file's content
/// (which can go stale or be overwritten) or a process-table scan. Callers
/// that lose the write race keep their content write best-effort exactly as
/// before; the lock simply stays with whichever daemon acquired it first.
pub fn write_pid_locked() {
    write_pid_locked_at(&production_paths());
}

/// Identity-explicit form of [`write_pid_locked`]. The pidfile NAME is part
/// of the product identity, so a second product on the same host cannot
/// collide with this one even if a misconfiguration ever aimed both at one
/// directory.
pub fn write_pid_locked_at(paths: &RuntimePaths) {
    let p = paths.pid_file();
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&p)
    else {
        return;
    };
    use std::io::Write as _;
    let _ = file.set_len(0);
    let _ = write!(file, "{}", std::process::id());
    let _ = file.flush();
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd as _;
        let lock = libc::flock {
            l_type: libc::F_WRLCK as libc::c_short,
            l_whence: libc::SEEK_SET as libc::c_short,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };
        // Non-blocking: if another live daemon already holds the lock we do
        // not wait (the bind race already decided ownership); the fd is
        // still leaked so a later takeover is impossible either way.
        unsafe {
            let _ = libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &lock);
        }
    }
    std::mem::forget(file);
}

/// The pid currently holding the pidfile write lock, when one exists. This is
/// kernel truth about a LIVE process (locks die with their owner), so it
/// outranks the file's content for stop-time discovery. `None` means no lock
/// is held — an unlocked pre-upgrade daemon, no daemon, or a non-unix build —
/// and callers fall back to content/environment scoping.
#[cfg(unix)]
pub fn pidfile_lock_owner() -> Option<u32> {
    pidfile_lock_owner_at(&production_paths())
}

/// Identity-explicit form of [`pidfile_lock_owner`].
#[cfg(unix)]
pub fn pidfile_lock_owner_at(paths: &RuntimePaths) -> Option<u32> {
    use std::os::unix::io::AsRawFd as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(paths.pid_file())
        .ok()?;
    let mut probe = libc::flock {
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
        l_start: 0,
        l_len: 0,
        l_pid: 0,
    };
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut probe) };
    if rc != 0 || probe.l_type == libc::F_UNLCK as libc::c_short {
        return None;
    }
    u32::try_from(probe.l_pid).ok().filter(|pid| *pid != 0)
}

#[cfg(not(unix))]
pub fn pidfile_lock_owner() -> Option<u32> {
    None
}

/// Identity-explicit form of [`pidfile_lock_owner`].
#[cfg(not(unix))]
pub fn pidfile_lock_owner_at(_paths: &RuntimePaths) -> Option<u32> {
    None
}

/// Account-selection algorithm used when no sticky or pinned account applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RoutingStrategy {
    /// Harvest every token before the window expires — use-it-or-lose-it.
    /// Drains accounts whose quota windows expire soonest first, then prefers
    /// the account with the most remaining quota. Maximises total token usage over time.
    /// Config: `"reaper"`
    Reaper,
    /// Spins through accounts in a fixed round-robin cycle, ignoring quota state.
    /// Config: `"carousel"`
    Carousel,
    /// Always routes to the account with the softest landing — the most remaining
    /// capacity across both 5h and 7d windows (binding window primary, secondary as tiebreak).
    /// Config: `"cushion"`
    Cushion,
    /// Online economic allocator. Chooses the account with the greatest
    /// binding-window sustainable-capacity index: remaining quota divided by
    /// remaining time, weighted by that account's calibrated capacity where
    /// available. This spends quota that is otherwise likely to expire while
    /// preserving a weekly-constrained account and discounting burst pressure.
    ///
    /// This is a myopic online policy, not a claim of clairvoyant global
    /// optimality. Config: `"optimal"`
    Optimal,
    /// Time-weighted dual-window optimizer. Scores each account as:
    ///   health_5h = 1 - (time_fraction_5h × util_5h)
    ///   health_7d = 1 - (time_fraction_7d × util_7d)
    ///   score     = health_5h × health_7d
    /// where time_fraction = secs_to_reset / window_duration (0 = resetting now, 1 = just started).
    /// Accounts for how much quota remains AND how soon each window refreshes.
    /// Config: `"maximus"`
    #[default]
    Maximus,
    /// Waterfall for 5h-window staggering: concentrate load on the most-
    /// 5h-utilized viable account (calm lanes first, weekly-freshest tiebreak)
    /// so accounts exhaust/reset sequentially instead of in lockstep, and
    /// freshly-reset accounts rest until the fleet needs them.
    /// Config: `"stagger"`
    Stagger,
}

impl RoutingStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reaper => "reaper",
            Self::Carousel => "carousel",
            Self::Cushion => "cushion",
            Self::Optimal => "optimal",
            Self::Maximus => "maximus",
            Self::Stagger => "stagger",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "reaper" | "earliest-expiry" | "earliest_expiry" | "economy" | "efficient" => {
                Some(Self::Reaper)
            }
            "carousel" | "round-robin" | "round_robin" | "fair" => Some(Self::Carousel),
            "cushion" | "most-available" | "most_available" | "balanced" => Some(Self::Cushion),
            "optimal" | "adaptive" => Some(Self::Optimal),
            "maximus" | "maximum" | "maximum-capacity" | "maximum_capacity" => Some(Self::Maximus),
            "stagger" | "staggered" | "waterfall" | "resilient" => Some(Self::Stagger),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FC-C3: a helper spawned with `die_with_parent` gets SIGKILL from the
    /// kernel when the thread that spawned it ends. Without the policy the
    /// sleeper runs for five minutes and the 30 s hang guard fails the test.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_that_dies_with_its_parent_is_killed_when_the_spawning_thread_ends() {
        use std::os::unix::process::ExitStatusExt as _;
        let spawner = std::thread::spawn(|| {
            let mut command = ordinary_child_command("sleep");
            command.arg("300").die_with_parent();
            command.spawn().expect("sleep spawns")
        });
        let mut child = spawner.join().expect("the spawning thread ends");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().expect("wait") {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child outlived its spawning thread: no parent-death signal");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    }

    /// The ordinary constructor's `create_new_session` reaches the `hv-sys`
    /// primitive: the child leads its own session, which a child that never
    /// called `setsid` cannot do (the `hv-sys` test also runs that control).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_ordinary_child_with_a_new_session_leads_it() {
        let mut command = ordinary_child_command("sleep");
        let mut child = command
            .arg("300")
            .create_new_session()
            .spawn()
            .expect("sleep spawns");
        let pid = libc::pid_t::try_from(child.id()).expect("a child pid fits pid_t");
        // SAFETY: getsid takes one integer and touches no memory.
        let session = unsafe { libc::getsid(pid) };
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(session, pid, "the ordinary child must lead its own session");
    }

    /// The Tokio constructor's `inherit_liveness_lock` reaches the `hv-sys`
    /// primitive through `as_std_mut`: the lock descriptor survives `exec`
    /// into the child, while a plain Tokio child (the control) cannot see the
    /// close-on-exec original. The shell skips the vanished directory handle
    /// its own glob opened.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_ordinary_tokio_child_inherits_the_liveness_lock() {
        let path = std::env::temp_dir().join(format!(
            "throttle-base-liveness-lock-{}",
            uuid::Uuid::new_v4()
        ));
        let lock = std::fs::File::create(&path).expect("create the lock file");
        let target = std::fs::canonicalize(&path)
            .expect("canonical lock path")
            .into_os_string()
            .into_string()
            .expect("UTF-8 temp path");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread Tokio runtime");
        let descriptor_targets = |inherit: bool| -> Vec<String> {
            runtime.block_on(async {
                let mut command = ordinary_tokio_child_command("sh");
                command.args([
                    "-c",
                    "for fd in /proc/$$/fd/*; do readlink \"$fd\" || :; done",
                ]);
                if inherit {
                    command
                        .inherit_liveness_lock(&lock)
                        .expect("duplicate the lock descriptor");
                }
                let output = command.output().await.expect("sh lists its descriptors");
                assert!(output.status.success(), "{output:?}");
                String::from_utf8(output.stdout)
                    .expect("descriptor listing is UTF-8")
                    .lines()
                    .map(str::to_owned)
                    .collect()
            })
        };
        let inherited = descriptor_targets(true);
        let plain = descriptor_targets(false);
        drop(lock);
        let _ = std::fs::remove_file(&path);
        assert!(
            inherited.contains(&target),
            "the liveness lock did not reach the Tokio child: {inherited:?}"
        );
        assert!(
            !plain.contains(&target),
            "control: a close-on-exec descriptor leaked into the Tokio child: {plain:?}"
        );
    }

    const CANONICAL_INSTALL_ID: &str = "123e4567-e89b-12d3-a456-426614174000";
    const SECOND_INSTALL_ID: &str = "9f8c7b6a-5432-4fed-8cba-0123456789ab";

    fn install_id_test_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "throttle-install-id-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).expect("create install-id test directory");
        path
    }

    fn install_id_temp_residue(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .expect("read install-id test directory")
            .filter_map(std::result::Result::ok)
            .filter(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name == "install_id.pending"
                    || name == "install_id.anchor"
                    || name.contains("install_id.tmp.")
            })
            .map(|entry| entry.path())
            .collect()
    }

    #[cfg(unix)]
    fn begin_install_id_sync_probe() {
        INSTALL_ID_SYNC_PROBE.with(|probe| *probe.borrow_mut() = Some(Vec::new()));
    }

    #[cfg(unix)]
    fn take_install_id_sync_events() -> Vec<InstallIdSyncEvent> {
        INSTALL_ID_SYNC_PROBE.with(|probe| {
            let mut probe = probe.borrow_mut();
            std::mem::take(probe.as_mut().expect("install-id sync probe is active"))
        })
    }

    #[cfg(unix)]
    fn end_install_id_sync_probe() {
        INSTALL_ID_SYNC_PROBE.with(|probe| *probe.borrow_mut() = None);
    }

    fn wait_for_install_id_marker(path: &Path, timeout: std::time::Duration) {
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
    fn spawn_install_id_helper(
        path: &Path,
        action: &str,
        started: &Path,
        entered: &Path,
    ) -> std::process::Child {
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("current test executable"));
        command
            .arg("--exact")
            .arg("tests::install_id_subprocess_helper")
            .arg("--nocapture")
            .env("THROTTLE_DEF372_HELPER_PATH", path)
            .env("THROTTLE_DEF372_HELPER_ACTION", action)
            .env("THROTTLE_DEF372_HELPER_STARTED", started)
            .env("THROTTLE_DEF372_HELPER_ENTERED", entered)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit());
        if let Some(stage) = action.strip_prefix("crash-publication-") {
            command.env("THROTTLE_DEF389_CRASH_STAGE", stage);
        }
        if action == "fail-recovery-sync" {
            command.env("THROTTLE_DEF389_FAIL_RECOVERY_SYNC", "1");
        }
        if action == "fail-canonical-directory-sync" {
            command.env(
                "THROTTLE_DEF389_FAIL_DIRECTORY_SYNC",
                "after canonical publication",
            );
        }
        if action == "fail-cleanup-directory-sync" {
            command.env(
                "THROTTLE_DEF389_FAIL_DIRECTORY_SYNC",
                "after recovery-name removal",
            );
        }
        if matches!(
            action,
            "get-expect-raced-fifo-refusal" | "get-expect-raced-canonical-symlink-refusal"
        ) {
            command
                .env(
                    "THROTTLE_DEF389_CANONICAL_PREOPEN_MARKER",
                    entered.with_extension("preopen"),
                )
                .env(
                    "THROTTLE_DEF389_CANONICAL_PREOPEN_RELEASE",
                    entered.with_extension("release"),
                );
        }
        if action == "get-expect-raced-recovery-symlink-refusal" {
            command
                .env(
                    "THROTTLE_DEF389_RECOVERY_PREOPEN_MARKER",
                    entered.with_extension("preopen"),
                )
                .env(
                    "THROTTLE_DEF389_RECOVERY_PREOPEN_RELEASE",
                    entered.with_extension("release"),
                );
        }
        command.spawn().expect("spawn install-id helper")
    }

    #[cfg(unix)]
    fn wait_for_install_id_child(
        child: &mut std::process::Child,
        timeout: std::time::Duration,
    ) -> std::process::ExitStatus {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait().expect("poll install-id helper") {
                return status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("install-id helper did not finish before timeout");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Fresh-process entry point for the real flock, abrupt-exit, and umask
    /// detectors. A normal test run has no helper environment and is inert.
    #[cfg(unix)]
    #[test]
    fn install_id_subprocess_helper() {
        use std::os::unix::fs::PermissionsExt as _;

        let Ok(path) = std::env::var("THROTTLE_DEF372_HELPER_PATH") else {
            return;
        };
        let action = std::env::var("THROTTLE_DEF372_HELPER_ACTION").expect("helper action");
        let started = PathBuf::from(
            std::env::var("THROTTLE_DEF372_HELPER_STARTED").expect("helper started marker"),
        );
        let entered = PathBuf::from(
            std::env::var("THROTTLE_DEF372_HELPER_ENTERED").expect("helper entered marker"),
        );
        let path = PathBuf::from(path);
        std::fs::write(&started, b"started").expect("write helper started marker");

        if action == "exit-while-locked" {
            let _guard =
                InstallIdMutationGuard::acquire(&path).expect("helper acquires install-id lock");
            std::fs::write(&entered, b"entered").expect("write helper entered marker");
            // Skip Rust destructors. Kernel descriptor teardown must release
            // flock for the successor process.
            std::process::exit(86);
        }

        if action == "publish-after-release" {
            let guard =
                InstallIdMutationGuard::acquire(&path).expect("helper acquires install-id lock");
            std::fs::write(&entered, b"locked").expect("publish held-lock marker");
            wait_for_install_id_marker(
                &entered.with_extension("release"),
                std::time::Duration::from_secs(5),
            );
            assert_eq!(
                write_install_id_atomic(&path, CANONICAL_INSTALL_ID).unwrap(),
                InstallIdPublication::Published
            );
            drop(guard);
            return;
        }

        if action == "probe-lock-held" {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::OpenOptionsExt as _;

            let lock_path = install_id_lock_path(&path);
            let lock = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&lock_path)
                .expect("open the held production install-id lock");
            let status = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            assert_eq!(status, -1, "the production guard did not own flock");
            assert_eq!(
                std::io::Error::last_os_error().kind(),
                std::io::ErrorKind::WouldBlock,
                "nonblocking flock probe failed for an unexpected reason"
            );
            std::fs::write(&entered, b"blocked").expect("publish flock probe result");
            return;
        }

        if action == "umask-zero-create" {
            let previous_umask = unsafe { libc::umask(0) };
            let probe = path.with_file_name("install_id.prepublication-mode-probe");
            let probe_file = create_install_id_temp(&probe)
                .expect("create private temp while process umask is zero");
            assert_eq!(
                probe_file
                    .metadata()
                    .expect("inspect open prepublication temp")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "the inode must be private at creation, before any chmod"
            );
            drop(probe_file);
            std::fs::remove_file(&probe).expect("remove mode probe");

            let id = get_or_create_install_id_at(&path).expect("create install identity");
            assert_eq!(
                std::fs::metadata(&path)
                    .expect("install-id metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(install_id_lock_path(&path))
                    .expect("install-id lock metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert!(
                install_id_temp_residue(path.parent().expect("install-id parent")).is_empty(),
                "successful publication must remove its unique temp"
            );
            unsafe { libc::umask(previous_umask) };
            std::fs::write(&entered, id).expect("publish helper result");
            return;
        }

        if action.starts_with("crash-publication-") {
            let _guard =
                InstallIdMutationGuard::acquire(&path).expect("helper acquires install-id lock");
            let publication = write_install_id_atomic(&path, CANONICAL_INSTALL_ID);
            panic!("publication crash probe did not exit at {action}: {publication:?}");
        }

        if action == "fail-recovery-sync" {
            let error = get_or_create_install_id_at(&path)
                .expect_err("injected recovery sync failure must refuse publication");
            assert!(
                format!("{error:#}").contains("injected install-identity recovery sync failure"),
                "unexpected recovery-sync refusal: {error:#}"
            );
            assert!(
                !path.exists(),
                "recovery sync refusal must not publish canonical state"
            );
            assert_eq!(
                std::fs::read(install_id_pending_path(&path))
                    .expect("valid pending identity survives sync refusal"),
                CANONICAL_INSTALL_ID.as_bytes()
            );
            std::fs::write(&entered, b"preserved").expect("publish helper result");
            return;
        }

        if matches!(
            action.as_str(),
            "fail-canonical-directory-sync" | "fail-cleanup-directory-sync"
        ) {
            let _guard =
                InstallIdMutationGuard::acquire(&path).expect("helper acquires install-id lock");
            let error = write_install_id_atomic(&path, CANONICAL_INSTALL_ID)
                .expect_err("injected directory sync failure must refuse publication success");
            assert!(
                format!("{error:#}").contains("injected install-identity directory sync failure"),
                "unexpected directory-sync refusal: {error:#}"
            );
            assert_eq!(
                std::fs::read(&path).expect("canonical link survives injected sync failure"),
                CANONICAL_INSTALL_ID.as_bytes()
            );
            let pending = install_id_pending_path(&path);
            let anchor = install_id_anchor_path(&path);
            if action == "fail-canonical-directory-sync" {
                assert_eq!(
                    std::fs::read(&pending)
                        .expect("recovery name must remain before canonical directory sync"),
                    CANONICAL_INSTALL_ID.as_bytes()
                );
                assert_eq!(
                    std::fs::read(&anchor)
                        .expect("publication anchor must remain before canonical directory sync"),
                    CANONICAL_INSTALL_ID.as_bytes()
                );
            } else {
                assert!(
                    !pending.exists(),
                    "cleanup sync failure occurs only after the recovery name is removed"
                );
                assert!(
                    !anchor.exists(),
                    "cleanup sync failure occurs only after the publication anchor is removed"
                );
            }
            std::fs::write(&entered, b"preserved").expect("publish helper result");
            return;
        }

        if matches!(
            action.as_str(),
            "get-expect-refusal"
                | "get-expect-raced-fifo-refusal"
                | "get-expect-raced-canonical-symlink-refusal"
                | "get-expect-raced-recovery-symlink-refusal"
        ) {
            let error = get_or_create_install_id_at(&path)
                .expect_err("hostile install-identity shape must be refused");
            std::fs::write(&entered, format!("{error:#}"))
                .expect("publish strict install-id refusal");
            return;
        }

        assert_eq!(action, "get", "unknown install-id helper action");
        let id = get_or_create_install_id_at(&path).expect("helper gets install identity");
        std::fs::write(&entered, id).expect("publish helper result");
    }

    #[test]
    fn install_id_exact_canonical_boundary_is_inclusive() {
        assert_eq!(CANONICAL_INSTALL_ID.len(), INSTALL_ID_BYTES);
        assert_eq!(
            decode_install_id(CANONICAL_INSTALL_ID.as_bytes()).unwrap(),
            CANONICAL_INSTALL_ID
        );
        assert!(decode_install_id(&CANONICAL_INSTALL_ID.as_bytes()[..35]).is_err());
        let mut too_long = CANONICAL_INSTALL_ID.as_bytes().to_vec();
        too_long.push(b'x');
        assert!(decode_install_id(&too_long).is_err());
    }

    #[test]
    fn install_id_strict_refusal_preserves_every_regular_predecessor_byte() {
        let dir = install_id_test_dir("strict-predecessors");
        let path = dir.join("install_id");
        let mut non_utf8 = vec![b'a'; INSTALL_ID_BYTES];
        non_utf8[0] = 0xff;
        let predecessors = [
            b"not-a-canonical-install-identity".to_vec(),
            CANONICAL_INSTALL_ID.to_ascii_uppercase().into_bytes(),
            format!("{CANONICAL_INSTALL_ID}\n").into_bytes(),
            vec![b'x'; INSTALL_ID_BYTES + 1],
            non_utf8,
        ];

        for predecessor in predecessors {
            std::fs::write(&path, &predecessor).expect("plant hostile install identity");
            let error = get_or_create_install_id_at(&path)
                .expect_err("existing invalid identity must fail explicitly");
            assert!(
                !error.to_string().is_empty(),
                "strict refusal must carry context"
            );
            assert_eq!(
                std::fs::read(&path).expect("read preserved identity"),
                predecessor,
                "strict refusal must not invent a replacement"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The read-only derivation a process that must not write under another
    /// product's data root uses (an RC Studio Host's daemon snapshot relay
    /// reads the PRODUCTION install identity): absent is `None` with NOTHING
    /// created under the root (no identity, no lock, no directory); present
    /// is the very token the minting path derives, with the directory's
    /// entries and the file's mode untouched; invalid is an error with the
    /// file preserved. SABOTAGE ARM: route it through
    /// `get_or_create_install_id_at` and the absent arm mints an identity and
    /// its lock file under the data root.
    #[test]
    fn local_client_token_existing_never_writes_under_the_data_root() {
        let root = install_id_test_dir("existing-read-only");
        let paths =
            RuntimePaths::from_roots(&PRODUCTION_IDENTITY, root.join("config"), root.join("data"));
        let entries = |dir: &Path| -> Vec<PathBuf> {
            let mut found: Vec<PathBuf> = match std::fs::read_dir(dir) {
                Ok(read) => read
                    .filter_map(std::result::Result::ok)
                    .map(|e| e.path())
                    .collect(),
                Err(_) => Vec::new(),
            };
            found.sort();
            found
        };

        assert_eq!(
            local_client_token_existing(&paths, "claude").expect("absent is not an error"),
            None,
            "no install identity, no token"
        );
        assert!(
            entries(&root).is_empty(),
            "nothing created: {:?}",
            entries(&root)
        );

        let path = paths.install_id_file();
        let parent = path.parent().expect("identity parent").to_path_buf();
        std::fs::create_dir_all(&parent).expect("plant the data root");
        std::fs::write(&path, CANONICAL_INSTALL_ID).expect("plant the identity");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // A mode the minting path would REPAIR to 0600: the read-only
            // path must leave it alone.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let before = entries(&parent);
        assert_eq!(
            local_client_token_existing(&paths, "claude").expect("a readable identity"),
            Some(local_client_token_from_install_id_for(
                &PRODUCTION_IDENTITY,
                CANONICAL_INSTALL_ID,
                "claude"
            )),
            "the token the minting path derives from the same identity"
        );
        assert_eq!(
            entries(&parent),
            before,
            "no lock or recovery name appeared"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
                0o644,
                "no permission repair"
            );
        }

        std::fs::write(&path, "not-a-uuid").expect("plant an invalid identity");
        assert!(local_client_token_existing(&paths, "claude").is_err());
        assert_eq!(
            std::fs::read(&path).expect("read preserved identity"),
            b"not-a-uuid",
            "an invalid identity is refused and preserved"
        );
        assert_eq!(entries(&parent), before, "and still nothing created");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn install_id_nonregular_state_is_never_reinterpreted_as_missing() {
        let dir = install_id_test_dir("nonregular");
        let path = dir.join("install_id");
        std::fs::create_dir(&path).expect("plant identity directory");
        assert!(get_or_create_install_id_at(&path).is_err());
        assert!(path.is_dir(), "non-regular predecessor must remain intact");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            std::fs::remove_dir(&path).unwrap();
            let target = dir.join("target");
            std::fs::write(&target, CANONICAL_INSTALL_ID).unwrap();
            symlink(&target, &path).expect("plant install-id symlink");
            assert!(
                get_or_create_install_id_at(&path).is_err(),
                "O_NOFOLLOW must reject an identity symlink"
            );
            assert_eq!(
                std::fs::read(&target).unwrap(),
                CANONICAL_INSTALL_ID.as_bytes()
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Distinct install-identity roots never wait on each other's
    /// process-local lock, while one root still serializes its initializers
    /// to the bounded "lock busy" refusal (BEY-7364).
    ///
    /// SABOTAGE ARM: key the process-local lock process-wide again (one
    /// `Mutex<()>` for every path) ⇒ B's acquire on its own root waits the
    /// whole 2 s deadline behind A's held guard and answers "install-identity
    /// lock busy" ⇒ the first expectation reds.
    #[test]
    fn install_id_locks_are_per_root_so_distinct_roots_never_contend() {
        let path_a = install_id_test_dir("per-root-lock-a").join("install_id");
        let path_b = install_id_test_dir("per-root-lock-b").join("install_id");

        let held = InstallIdMutationGuard::acquire(&path_a).expect("A acquires its root");
        let started = std::time::Instant::now();
        let other = InstallIdMutationGuard::acquire(&path_b)
            .expect("B acquires a distinct root while A's lock is held");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "a distinct root must not wait on A's lock (took {:?})",
            started.elapsed()
        );
        drop(other);

        // The same root is still one serialization authority: a second
        // initializer waits out the bound and is refused, never admitted.
        let refused = InstallIdMutationGuard::acquire(&path_a)
            .err()
            .expect("the same root is serialized while A's lock is held");
        assert!(
            format!("{refused:#}").contains("install-identity lock busy"),
            "{refused:#}"
        );
        drop(held);
        InstallIdMutationGuard::acquire(&path_a).expect("A's root acquires once released");
    }

    #[cfg(unix)]
    #[test]
    fn install_id_lock_refuses_an_odd_inode_before_flock() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = install_id_test_dir("nonregular-lock");
        let path = dir.join("install_id");
        let lock_path = install_id_lock_path(&path);
        let c_path = CString::new(lock_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let error = get_or_create_install_id_at(&path)
            .expect_err("a FIFO must never become the shared lock authority");
        assert!(
            format!("{error:#}").contains("not a regular file"),
            "unexpected odd-lock refusal: {error:#}"
        );
        assert!(!path.exists(), "lock-shape failure must not mint identity");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_canonical_fifo_refuses_promptly_without_following_or_hanging() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::{symlink, FileTypeExt as _, PermissionsExt as _};

        let dir = install_id_test_dir("canonical-fifo");
        let path = dir.join("install_id");
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let started = dir.join("child-started");
        let entered = dir.join("child-entered");
        let mut child = spawn_install_id_helper(&path, "get-expect-refusal", &started, &entered);
        let status = wait_for_install_id_child(&mut child, std::time::Duration::from_secs(5));
        assert!(
            status.success(),
            "the no-follow/nonblocking canonical reader must refuse inside the timeout: {status}"
        );
        let refusal = std::fs::read_to_string(&entered).expect("read helper refusal");
        assert!(
            refusal.contains("not a regular file"),
            "unexpected canonical FIFO refusal: {refusal}"
        );
        assert!(
            std::fs::symlink_metadata(&path)
                .expect("canonical FIFO remains")
                .file_type()
                .is_fifo(),
            "strict refusal must preserve the hostile FIFO inode"
        );
        assert!(
            !install_id_pending_path(&path).exists(),
            "canonical-shape refusal must not begin publication"
        );

        // Exercise the lstat/open race as well as the stable odd-inode case:
        // the child first observes a regular canonical inode, then the parent
        // substitutes a FIFO before the real open. O_NONBLOCK is what makes
        // this production open return for validation instead of hanging with
        // no writer.
        let raced_path = dir.join("raced_install_id");
        std::fs::write(&raced_path, CANONICAL_INSTALL_ID).expect("plant regular pre-open inode");
        let raced_started = dir.join("raced-child-started");
        let raced_entered = dir.join("raced-child-entered");
        let preopen = raced_entered.with_extension("preopen");
        let release = raced_entered.with_extension("release");
        let mut raced_child = spawn_install_id_helper(
            &raced_path,
            "get-expect-raced-fifo-refusal",
            &raced_started,
            &raced_entered,
        );
        wait_for_install_id_marker(&preopen, std::time::Duration::from_secs(5));
        std::fs::remove_file(&raced_path).expect("replace regular inode at pre-open boundary");
        let raced_c_path = CString::new(raced_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(raced_c_path.as_ptr(), 0o600) }, 0);
        std::fs::write(&release, b"release").expect("release raced canonical open");
        let raced_status =
            wait_for_install_id_child(&mut raced_child, std::time::Duration::from_secs(5));
        assert!(
            raced_status.success(),
            "the O_NONBLOCK raced-FIFO open must refuse inside the timeout: {raced_status}"
        );
        let raced_refusal =
            std::fs::read_to_string(&raced_entered).expect("read raced FIFO refusal");
        assert!(
            raced_refusal.contains("not a regular file"),
            "unexpected raced canonical FIFO refusal: {raced_refusal}"
        );
        assert!(
            std::fs::symlink_metadata(&raced_path)
                .expect("raced canonical FIFO remains")
                .file_type()
                .is_fifo(),
            "raced refusal must preserve the substituted FIFO"
        );

        // The same pre-open boundary must make O_NOFOLLOW load-bearing. A
        // pre-planted symlink is rejected by symlink_metadata before open, so
        // only this regular-to-symlink substitution distinguishes the flag.
        let symlink_path = dir.join("raced_symlink_install_id");
        std::fs::write(&symlink_path, CANONICAL_INSTALL_ID)
            .expect("plant regular canonical inode before symlink race");
        let canonical_target = dir.join("canonical-symlink-target");
        std::fs::write(&canonical_target, SECOND_INSTALL_ID)
            .expect("plant valid external canonical target");
        std::fs::set_permissions(&canonical_target, std::fs::Permissions::from_mode(0o600))
            .expect("set canonical target mode");
        let symlink_started = dir.join("symlink-child-started");
        let symlink_entered = dir.join("symlink-child-entered");
        let symlink_preopen = symlink_entered.with_extension("preopen");
        let symlink_release = symlink_entered.with_extension("release");
        let mut symlink_child = spawn_install_id_helper(
            &symlink_path,
            "get-expect-raced-canonical-symlink-refusal",
            &symlink_started,
            &symlink_entered,
        );
        wait_for_install_id_marker(&symlink_preopen, std::time::Duration::from_secs(5));
        std::fs::remove_file(&symlink_path)
            .expect("replace regular canonical inode at pre-open boundary");
        symlink(&canonical_target, &symlink_path)
            .expect("substitute canonical symlink at pre-open boundary");
        std::fs::write(&symlink_release, b"release").expect("release raced canonical symlink open");
        let symlink_status =
            wait_for_install_id_child(&mut symlink_child, std::time::Duration::from_secs(5));
        assert!(
            symlink_status.success(),
            "the O_NOFOLLOW raced-symlink open must refuse inside the timeout: {symlink_status}"
        );
        let symlink_refusal =
            std::fs::read_to_string(&symlink_entered).expect("read raced symlink refusal");
        assert!(
            symlink_refusal.contains("open install identity"),
            "unexpected raced canonical symlink refusal: {symlink_refusal}"
        );
        assert!(
            std::fs::symlink_metadata(&symlink_path)
                .expect("raced canonical symlink remains")
                .file_type()
                .is_symlink(),
            "canonical refusal must preserve the substituted symlink"
        );
        assert_eq!(
            std::fs::read(&canonical_target).expect("read untouched canonical target"),
            SECOND_INSTALL_ID.as_bytes(),
            "canonical refusal must never read through or modify the target"
        );
        assert_eq!(
            std::fs::metadata(&canonical_target)
                .expect("inspect untouched canonical target")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Pending recovery has its own lstat/open boundary and writable
        // descriptor. Prove its O_NOFOLLOW independently: following this
        // substituted target would chmod and sync an external valid UUID file
        // before later canonical validation could notice the race.
        let recovery_path = dir.join("raced_recovery_install_id");
        let recovery_pending = install_id_pending_path(&recovery_path);
        std::fs::write(&recovery_pending, CANONICAL_INSTALL_ID)
            .expect("plant regular recovery inode before symlink race");
        let recovery_target = dir.join("recovery-symlink-target");
        std::fs::write(&recovery_target, SECOND_INSTALL_ID)
            .expect("plant valid external recovery target");
        std::fs::set_permissions(&recovery_target, std::fs::Permissions::from_mode(0o640))
            .expect("set recovery target sentinel mode");
        let recovery_started = dir.join("recovery-child-started");
        let recovery_entered = dir.join("recovery-child-entered");
        let recovery_preopen = recovery_entered.with_extension("preopen");
        let recovery_release = recovery_entered.with_extension("release");
        let mut recovery_child = spawn_install_id_helper(
            &recovery_path,
            "get-expect-raced-recovery-symlink-refusal",
            &recovery_started,
            &recovery_entered,
        );
        wait_for_install_id_marker(&recovery_preopen, std::time::Duration::from_secs(5));
        std::fs::remove_file(&recovery_pending)
            .expect("replace regular recovery inode at pre-open boundary");
        symlink(&recovery_target, &recovery_pending)
            .expect("substitute recovery symlink at pre-open boundary");
        std::fs::write(&recovery_release, b"release").expect("release raced recovery symlink open");
        let recovery_status =
            wait_for_install_id_child(&mut recovery_child, std::time::Duration::from_secs(5));
        assert!(
            recovery_status.success(),
            "the recovery O_NOFOLLOW open must refuse inside the timeout: {recovery_status}"
        );
        let recovery_refusal =
            std::fs::read_to_string(&recovery_entered).expect("read recovery symlink refusal");
        assert!(
            recovery_refusal.contains("open install-identity recovery name"),
            "unexpected raced recovery symlink refusal: {recovery_refusal}"
        );
        assert!(
            !recovery_path.exists(),
            "recovery no-follow refusal must not publish canonical state"
        );
        assert!(
            std::fs::symlink_metadata(&recovery_pending)
                .expect("raced recovery symlink remains")
                .file_type()
                .is_symlink(),
            "recovery refusal must preserve the hostile substituted leaf"
        );
        assert_eq!(
            std::fs::read(&recovery_target).expect("read untouched recovery target"),
            SECOND_INSTALL_ID.as_bytes(),
            "recovery refusal must never read through or modify the target"
        );
        assert_eq!(
            std::fs::metadata(&recovery_target)
                .expect("inspect untouched recovery target")
                .permissions()
                .mode()
                & 0o777,
            0o640,
            "recovery refusal must not chmod the symlink target"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_parent_chain_syncs_each_created_inode_once_and_steady_reads_do_not_fsync() {
        use std::os::unix::fs::MetadataExt as _;

        #[derive(Clone, Copy)]
        enum SourceState {
            Code,
            LineComment,
            BlockComment(usize),
            QuotedString,
            RawString(usize),
        }

        fn raw_string_start(bytes: &[u8], offset: usize) -> Option<(usize, usize)> {
            let mut cursor = offset;
            if bytes.get(cursor) == Some(&b'b') {
                cursor += 1;
            }
            if bytes.get(cursor) != Some(&b'r') {
                return None;
            }
            cursor += 1;
            let mut hashes = 0;
            while bytes.get(cursor) == Some(&b'#') {
                hashes += 1;
                cursor += 1;
            }
            (bytes.get(cursor) == Some(&b'"')).then_some((cursor + 1 - offset, hashes))
        }

        fn mask_rust_comments_and_strings(source: &str) -> String {
            fn push_masked(output: &mut Vec<u8>, byte: u8) {
                output.push(if byte == b'\n' { b'\n' } else { b' ' });
            }

            let bytes = source.as_bytes();
            let mut output = Vec::with_capacity(bytes.len());
            let mut offset = 0;
            let mut state = SourceState::Code;
            while offset < bytes.len() {
                match state {
                    SourceState::Code => {
                        if bytes[offset] == b'/' && bytes.get(offset + 1) == Some(&b'/') {
                            output.extend_from_slice(b"  ");
                            offset += 2;
                            state = SourceState::LineComment;
                        } else if bytes[offset] == b'/' && bytes.get(offset + 1) == Some(&b'*') {
                            output.extend_from_slice(b"  ");
                            offset += 2;
                            state = SourceState::BlockComment(1);
                        } else if let Some((width, hashes)) = raw_string_start(bytes, offset) {
                            output.resize(output.len() + width, b' ');
                            offset += width;
                            state = SourceState::RawString(hashes);
                        } else if bytes[offset] == b'"' {
                            output.push(b' ');
                            offset += 1;
                            state = SourceState::QuotedString;
                        } else {
                            output.push(bytes[offset]);
                            offset += 1;
                        }
                    }
                    SourceState::LineComment => {
                        let byte = bytes[offset];
                        push_masked(&mut output, byte);
                        offset += 1;
                        if byte == b'\n' {
                            state = SourceState::Code;
                        }
                    }
                    SourceState::BlockComment(depth) => {
                        if bytes[offset] == b'/' && bytes.get(offset + 1) == Some(&b'*') {
                            output.extend_from_slice(b"  ");
                            offset += 2;
                            state = SourceState::BlockComment(depth + 1);
                        } else if bytes[offset] == b'*' && bytes.get(offset + 1) == Some(&b'/') {
                            output.extend_from_slice(b"  ");
                            offset += 2;
                            state = if depth == 1 {
                                SourceState::Code
                            } else {
                                SourceState::BlockComment(depth - 1)
                            };
                        } else {
                            push_masked(&mut output, bytes[offset]);
                            offset += 1;
                        }
                    }
                    SourceState::QuotedString => {
                        let byte = bytes[offset];
                        push_masked(&mut output, byte);
                        offset += 1;
                        if byte == b'\\' && offset < bytes.len() {
                            push_masked(&mut output, bytes[offset]);
                            offset += 1;
                        } else if byte == b'"' {
                            state = SourceState::Code;
                        }
                    }
                    SourceState::RawString(hashes) => {
                        let closes = bytes[offset] == b'"'
                            && (0..hashes)
                                .all(|index| bytes.get(offset + 1 + index) == Some(&b'#'));
                        if closes {
                            let close_width = hashes + 1;
                            output.resize(output.len() + close_width, b' ');
                            offset += close_width;
                            state = SourceState::Code;
                        } else {
                            push_masked(&mut output, bytes[offset]);
                            offset += 1;
                        }
                    }
                }
            }
            String::from_utf8(output).expect("source masking preserves UTF-8 code bytes")
        }

        let source = include_str!("lib.rs");
        let sync_all = ["sync_", "all"].concat();
        let forbidden_syncs = [
            ["sync_", "data"].concat(),
            ["f", "sync"].concat(),
            ["fdata", "sync"].concat(),
            ["sync", "fs"].concat(),
            ["SYS_", "fsync"].concat(),
            ["SYS_", "fdatasync"].concat(),
            ["F_FULL", "FSYNC"].concat(),
        ];
        let test_module_marker = ["\n#[cfg(", "test)]\nmod tests {"].concat();
        let fsync_binding_is_exact = |candidate: &str| {
            let Some((production, _tests)) = candidate.split_once(test_module_marker.as_str())
            else {
                return false;
            };
            let executable = mask_rust_comments_and_strings(production);
            let identifiers: Vec<_> = executable
                .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
                .filter(|identifier| !identifier.is_empty())
                .collect();
            let Some(start) = executable.find("fn sync_install_id_inode(") else {
                return false;
            };
            let tail = &executable[start..];
            let Some(end) = tail.find("\n}\n") else {
                return false;
            };
            let wrapper = &tail[..end + 2];
            let wrapper_identifiers: Vec<_> = wrapper
                .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
                .filter(|identifier| !identifier.is_empty())
                .collect();
            let wrapper_compact = wrapper
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect::<String>();
            let Some(record_start) = executable.find(
                "fn record_install_id_sync(file: &std::fs::File, path: &Path, operation: &str)",
            ) else {
                return false;
            };
            let record_tail = &executable[record_start..];
            let Some(record_end) = record_tail.find("\n}\n") else {
                return false;
            };
            let record_compact = record_tail[..record_end + 2]
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect::<String>();
            identifiers
                .iter()
                .filter(|identifier| **identifier == sync_all.as_str())
                .count()
                == 1
                && wrapper_identifiers.contains(&sync_all.as_str())
                && wrapper_identifiers.contains(&"record_install_id_sync")
                && wrapper_compact
                    .matches("record_install_id_sync(file,path,operation);")
                    .count()
                    == 1
                && record_compact.contains("letmetadata=file.metadata()")
                && forbidden_syncs
                    .iter()
                    .all(|forbidden| !identifiers.contains(&forbidden.as_str()))
        };
        assert!(
            fsync_binding_is_exact(source),
            "every install-ID sync must pass through the one probe-bound primitive"
        );
        let sync_call = [".sync_", "all()"].concat();
        let without_fsync = source.replacen(sync_call.as_str(), ".metadata()", 1);
        assert!(
            !fsync_binding_is_exact(&without_fsync),
            "removing the real fsync while retaining the probe must turn the detector red"
        );
        let reopened_probe = source.replacen(
            "record_install_id_sync(file, path, operation);",
            "record_install_id_sync(&std::fs::File::open(path).unwrap(), path, operation);",
            1,
        );
        assert_ne!(reopened_probe, source, "descriptor-reopen sabotage premise");
        assert!(
            !fsync_binding_is_exact(&reopened_probe),
            "attributing fsync to a pathname-reopened descriptor must turn the detector red"
        );
        let pathname_attribution = source.replacen(
            "let metadata = file\n            .metadata()\n            .expect(\"inspect install-id sync probe descriptor\");",
            "let metadata = std::fs::metadata(path)\n            .expect(\"inspect install-id sync probe pathname\");",
            1,
        );
        assert_ne!(
            pathname_attribution, source,
            "pathname-attribution sabotage premise"
        );
        assert!(
            !fsync_binding_is_exact(&pathname_attribution),
            "recording pathname metadata instead of the fsynced descriptor must turn red"
        );
        let alternate_sync_bodies = [
            format!("let _ = file.{}();", ["sync_", "data"].concat()),
            format!("let _ = unsafe {{ libc::{}(0) }};", ["f", "sync"].concat()),
            format!(
                "let _ = unsafe {{ libc::{}(0) }};",
                ["fdata", "sync"].concat()
            ),
        ];
        for body in alternate_sync_bodies {
            let injected = source.replacen(
                test_module_marker.as_str(),
                &format!(
                    "\nfn def389_unprobed_sync(file: &std::fs::File) {{ {body} }}{}",
                    test_module_marker
                ),
                1,
            );
            assert!(
                !fsync_binding_is_exact(&injected),
                "alternate durable-sync primitive escaped the source gate: {body}"
            );
            let comment_only = source.replacen(
                test_module_marker.as_str(),
                &format!(
                    "\n// detector comment sentinel: {body}{}",
                    test_module_marker
                ),
                1,
            );
            assert!(
                fsync_binding_is_exact(&comment_only),
                "comment text must not masquerade as executable sync code: {body}"
            );
            let block_comment_only = source.replacen(
                test_module_marker.as_str(),
                &format!(
                    "\n/* detector comment sentinel: {body} */{}",
                    test_module_marker
                ),
                1,
            );
            assert!(
                fsync_binding_is_exact(&block_comment_only),
                "block-comment text must not masquerade as executable sync code: {body}"
            );
        }

        let dir = install_id_test_dir("parent-chain-sync")
            .canonicalize()
            .expect("canonical test root");
        let fresh = dir.join("fresh");
        let parent = fresh.join(PRODUCTION_IDENTITY.app_name);
        let path = parent.join("install_id");
        assert!(!fresh.exists());
        let full_chain_from = |start: &Path| {
            let mut chain = Vec::new();
            let mut cursor = Some(start);
            while let Some(directory) = cursor {
                chain.push(directory.to_path_buf());
                cursor = directory.parent();
            }
            chain
        };
        let expected_chain = full_chain_from(&parent);

        begin_install_id_sync_probe();
        create_install_id_parent_durably(&path).expect("create and repair parent chain");
        let first = take_install_id_sync_events();
        let chain: Vec<_> = first
            .iter()
            .filter(|event| event.operation == "parent-chain-directory")
            .collect();
        assert_eq!(
            chain
                .iter()
                .map(|event| event.path.clone())
                .collect::<Vec<_>>(),
            expected_chain,
            "the complete chain is synced exactly once in deepest-to-filesystem-root order"
        );
        let distinct_inodes: std::collections::HashSet<_> = chain
            .iter()
            .map(|event| (event.device, event.inode))
            .collect();
        assert_eq!(
            distinct_inodes.len(),
            chain.len(),
            "each exact directory inode receives one parent-chain repair"
        );

        create_install_id_parent_durably(&path).expect("repeat parent repair is cached");
        assert!(
            take_install_id_sync_events().is_empty(),
            "the same durable parent inode must not be fsynced again"
        );

        let old_parent = std::fs::metadata(&parent).expect("old parent metadata");
        let retired_parent = fresh.join("retired-throttle-inode");
        std::fs::rename(&parent, &retired_parent).expect("retain old parent inode at a new path");
        std::fs::create_dir(&parent).expect("create replacement parent at the canonical path");
        let new_parent = std::fs::metadata(&parent).expect("new parent metadata");
        assert_ne!(
            (old_parent.dev(), old_parent.ino()),
            (new_parent.dev(), new_parent.ino()),
            "the replacement must be a distinct exact inode"
        );
        create_install_id_parent_durably(&path)
            .expect("a new inode at the cached path requires a fresh chain repair");
        let replacement_events = take_install_id_sync_events();
        let replacement_chain: Vec<_> = replacement_events
            .iter()
            .filter(|event| event.operation == "parent-chain-directory")
            .collect();
        assert_eq!(
            replacement_chain
                .iter()
                .map(|event| event.path.clone())
                .collect::<Vec<_>>(),
            full_chain_from(&parent),
            "a path-only cache would incorrectly suppress the replacement-inode repair"
        );
        assert_eq!(
            (replacement_chain[0].device, replacement_chain[0].inode),
            (new_parent.dev(), new_parent.ino()),
            "the fresh receipt belongs to the replacement parent inode"
        );

        let leaf_parent_before = std::fs::metadata(&parent).expect("leaf parent before move");
        let ancestor_before = std::fs::metadata(&fresh).expect("ancestor before replacement");
        let preserved_parent = dir.join("preserved-throttle-inode");
        std::fs::rename(&parent, &preserved_parent)
            .expect("move leaf parent out without changing its inode");
        let retired_ancestor = dir.join("retired-fresh-ancestor");
        std::fs::rename(&fresh, &retired_ancestor).expect("retire cached ancestor inode");
        std::fs::create_dir(&fresh).expect("create replacement ancestor at canonical path");
        std::fs::rename(&preserved_parent, &parent)
            .expect("restore exact leaf parent beneath replacement ancestor");
        let leaf_parent_after = std::fs::metadata(&parent).expect("restored leaf parent metadata");
        let ancestor_after = std::fs::metadata(&fresh).expect("replacement ancestor metadata");
        assert_eq!(
            (leaf_parent_before.dev(), leaf_parent_before.ino()),
            (leaf_parent_after.dev(), leaf_parent_after.ino()),
            "detector must preserve the leaf-parent inode cached by the former implementation"
        );
        assert_ne!(
            (ancestor_before.dev(), ancestor_before.ino()),
            (ancestor_after.dev(), ancestor_after.ino()),
            "detector must replace an ancestor while the leaf parent remains exact"
        );

        create_install_id_parent_durably(&path)
            .expect("a replacement ancestor beneath an exact leaf parent requires repair");
        let ancestor_replacement_events = take_install_id_sync_events();
        let ancestor_replacement_chain: Vec<_> = ancestor_replacement_events
            .iter()
            .filter(|event| event.operation == "parent-chain-directory")
            .collect();
        assert_eq!(
            ancestor_replacement_chain
                .iter()
                .map(|event| event.path.clone())
                .collect::<Vec<_>>(),
            full_chain_from(&parent),
            "a leaf-only inode cache would suppress repair after an ancestor replacement"
        );
        assert_eq!(
            (
                ancestor_replacement_chain[0].device,
                ancestor_replacement_chain[0].inode
            ),
            (leaf_parent_after.dev(), leaf_parent_after.ino()),
            "the deepest repair still owns the preserved exact leaf-parent inode"
        );
        let repaired_ancestor = ancestor_replacement_chain
            .iter()
            .find(|event| event.path == fresh)
            .expect("replacement ancestor must appear in the deepest-to-root repair");
        assert_eq!(
            (repaired_ancestor.device, repaired_ancestor.inode),
            (ancestor_after.dev(), ancestor_after.ino()),
            "the durable receipt must belong to the replacement ancestor inode"
        );

        let token = local_client_token_at(&path, "claude").expect("publish initial identity");
        assert!(
            !take_install_id_sync_events().is_empty(),
            "the first publication must exercise real file/directory durability"
        );
        for _ in 0..3 {
            assert_eq!(
                local_client_token_at(&path, "claude").expect("steady token read"),
                token
            );
        }
        assert!(
            take_install_id_sync_events().is_empty(),
            "successful steady identity/token reads perform no request-time fsync"
        );
        end_install_id_sync_probe();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn inherited_canonical_install_id_syncs_once_per_exact_inode_then_steady_reads_do_not_fsync() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = install_id_test_dir("inherited-canonical-sync");
        let path = dir.join("install_id");
        std::fs::write(&path, CANONICAL_INSTALL_ID).expect("plant inherited canonical identity");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("make inherited identity already private");
        let inherited = std::fs::metadata(&path).expect("inspect inherited identity inode");

        begin_install_id_sync_probe();
        assert_eq!(
            get_or_create_install_id_at(&path).expect("accept inherited canonical identity"),
            CANONICAL_INSTALL_ID
        );
        let first_events = take_install_id_sync_events();
        let inherited_syncs = first_events
            .iter()
            .filter(|event| event.operation == "canonical-file-first-seen")
            .collect::<Vec<_>>();
        assert_eq!(
            inherited_syncs.len(),
            1,
            "a valid inherited 0600 inode needs one real file-sync receipt before first return: {first_events:?}"
        );
        assert_eq!(
            (inherited_syncs[0].device, inherited_syncs[0].inode),
            (inherited.dev(), inherited.ino()),
            "the receipt must belong to the exact inherited canonical inode"
        );

        for _ in 0..3 {
            assert_eq!(
                get_or_create_install_id_at(&path).expect("steady inherited identity read"),
                CANONICAL_INSTALL_ID
            );
        }
        assert!(
            take_install_id_sync_events().is_empty(),
            "steady reads of the already-receipted exact inode must perform zero fsync"
        );

        let retired = dir.join("retired-install-id");
        std::fs::rename(&path, &retired).expect("retire first canonical inode");
        std::fs::write(&path, SECOND_INSTALL_ID).expect("plant replacement canonical identity");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("make replacement identity already private");
        let replacement = std::fs::metadata(&path).expect("inspect replacement identity inode");
        assert_ne!(
            (replacement.dev(), replacement.ino()),
            (inherited.dev(), inherited.ino()),
            "replacement leg must exercise a distinct exact inode"
        );

        assert_eq!(
            get_or_create_install_id_at(&path).expect("accept replacement exact inode"),
            SECOND_INSTALL_ID
        );
        let replacement_events = take_install_id_sync_events();
        let replacement_syncs = replacement_events
            .iter()
            .filter(|event| event.operation == "canonical-file-first-seen")
            .collect::<Vec<_>>();
        assert_eq!(
            replacement_syncs.len(),
            1,
            "a path-only cache must not suppress the replacement inode's first sync: {replacement_events:?}"
        );
        assert_eq!(
            (replacement_syncs[0].device, replacement_syncs[0].inode),
            (replacement.dev(), replacement.ino())
        );
        assert_eq!(
            get_or_create_install_id_at(&path).expect("steady replacement identity read"),
            SECOND_INSTALL_ID
        );
        assert!(
            take_install_id_sync_events().is_empty(),
            "the replacement inode also becomes a zero-fsync steady read"
        );

        end_install_id_sync_probe();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_durable_receipts_replace_one_path_without_retaining_inode_history() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = install_id_test_dir("bounded-canonical-receipts");
        let path = dir.join("install_id");
        let replacements = INSTALL_ID_DURABLE_CANONICAL_RECEIPT_CAPACITY + 8;
        let mut receipts = std::collections::HashMap::new();

        for generation in 0..replacements {
            if path.exists() {
                std::fs::rename(&path, dir.join(format!("retired-{generation}")))
                    .expect("retain the old inode so the filesystem cannot recycle its identity");
            }
            let expected = if generation % 2 == 0 {
                CANONICAL_INSTALL_ID
            } else {
                SECOND_INSTALL_ID
            };
            std::fs::write(&path, expected).expect("plant replacement canonical identity");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("make replacement canonical identity private");
            let file = std::fs::File::open(&path).expect("open replacement canonical inode");
            let current = file
                .metadata()
                .expect("inspect replacement canonical inode");
            let (replaced, evicted) = insert_install_id_durable_canonical_receipt(
                &mut receipts,
                path.clone(),
                InstallIdDurableCanonicalReceipt {
                    device: current.dev(),
                    inode: current.ino(),
                    _file: file,
                },
            );
            assert_eq!(
                replaced.is_some(),
                generation > 0,
                "every generation after the first must return the one historical same-path receipt"
            );
            assert!(
                evicted.is_none(),
                "same-path replacement must not evict an unrelated receipt"
            );
            assert_eq!(
                receipts.len(),
                1,
                "same-path replacement must remain one map entry regardless of generation count"
            );
            let receipt = receipts
                .get(&path)
                .expect("the current path retains exactly its latest durable inode receipt");
            assert_eq!(
                (receipt.device, receipt.inode),
                (current.dev(), current.ino()),
                "same-path replacement must evict the historical descriptor and retain only the current inode"
            );
        }

        assert_eq!(
            receipts
                .keys()
                .filter(|candidate| *candidate == &path)
                .count(),
            1,
            "one canonical path must own one receipt regardless of replacement count"
        );
        drop(receipts);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_durable_receipts_evict_one_alternate_path_at_capacity() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = install_id_test_dir("alternate-canonical-receipt-capacity");
        let mut receipts = std::collections::HashMap::new();
        for index in 0..INSTALL_ID_DURABLE_CANONICAL_RECEIPT_CAPACITY {
            let path = dir.join(format!("install_id-{index}"));
            std::fs::write(&path, CANONICAL_INSTALL_ID)
                .expect("plant alternate canonical identity");
            let file = std::fs::File::open(&path).expect("open alternate canonical identity");
            let metadata = file.metadata().expect("inspect alternate canonical inode");
            let (replaced, evicted) = insert_install_id_durable_canonical_receipt(
                &mut receipts,
                path,
                InstallIdDurableCanonicalReceipt {
                    device: metadata.dev(),
                    inode: metadata.ino(),
                    _file: file,
                },
            );
            assert!(replaced.is_none());
            assert!(
                evicted.is_none(),
                "filling through the exact capacity must not evict early"
            );
        }
        assert_eq!(
            receipts.len(),
            INSTALL_ID_DURABLE_CANONICAL_RECEIPT_CAPACITY
        );
        let before_overflow = receipts
            .keys()
            .cloned()
            .collect::<std::collections::HashSet<_>>();

        let overflow_path = dir.join("install_id-overflow");
        std::fs::write(&overflow_path, SECOND_INSTALL_ID)
            .expect("plant capacity-plus-one canonical identity");
        let overflow_file =
            std::fs::File::open(&overflow_path).expect("open capacity-plus-one identity");
        let overflow_metadata = overflow_file
            .metadata()
            .expect("inspect capacity-plus-one inode");
        let (replaced, evicted) = insert_install_id_durable_canonical_receipt(
            &mut receipts,
            overflow_path.clone(),
            InstallIdDurableCanonicalReceipt {
                device: overflow_metadata.dev(),
                inode: overflow_metadata.ino(),
                _file: overflow_file,
            },
        );
        assert!(replaced.is_none());
        assert!(
            evicted.is_some(),
            "capacity plus one must return one conservatively evicted descriptor"
        );
        assert_eq!(
            receipts.len(),
            INSTALL_ID_DURABLE_CANONICAL_RECEIPT_CAPACITY,
            "alternate-path receipt ownership must stay at the fixed ceiling"
        );
        assert!(
            receipts.contains_key(&overflow_path),
            "the just-synced current path may not evict itself"
        );
        let after_overflow = receipts
            .keys()
            .cloned()
            .collect::<std::collections::HashSet<_>>();
        let evicted_paths = before_overflow
            .difference(&after_overflow)
            .collect::<Vec<_>>();
        assert_eq!(
            evicted_paths.len(),
            1,
            "capacity overflow must remove exactly one older alternate path"
        );

        // Replacing the just-inserted path at capacity must replace only its own
        // receipt. This local map exercises the production helper without a gap
        // in which another parallel install-ID test can mutate the global cache.
        let retired_overflow = dir.join("install_id-overflow-retired");
        std::fs::rename(&overflow_path, &retired_overflow)
            .expect("retain the first overflow inode");
        std::fs::write(&overflow_path, CANONICAL_INSTALL_ID)
            .expect("plant replacement overflow inode");
        let replacement_file =
            std::fs::File::open(&overflow_path).expect("open replacement overflow inode");
        let replacement_metadata = replacement_file
            .metadata()
            .expect("inspect replacement overflow inode");
        assert_ne!(
            (replacement_metadata.dev(), replacement_metadata.ino()),
            (overflow_metadata.dev(), overflow_metadata.ino()),
            "the replacement leg must use a distinct exact inode"
        );
        let (replaced, evicted) = insert_install_id_durable_canonical_receipt(
            &mut receipts,
            overflow_path.clone(),
            InstallIdDurableCanonicalReceipt {
                device: replacement_metadata.dev(),
                inode: replacement_metadata.ino(),
                _file: replacement_file,
            },
        );
        assert!(replaced.is_some());
        assert!(
            evicted.is_none(),
            "same-path replacement at capacity must not evict a second path"
        );
        assert_eq!(
            receipts.len(),
            INSTALL_ID_DURABLE_CANONICAL_RECEIPT_CAPACITY
        );
        let current = receipts
            .get(&overflow_path)
            .expect("replacement path retains its current receipt");
        assert_eq!(
            (current.device, current.inode),
            (replacement_metadata.dev(), replacement_metadata.ino())
        );

        drop(receipts);
        drop(evicted);
        drop(replaced);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn post_open_canonical_path_replacement_refuses_before_returning_stale_identity() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = install_id_test_dir("post-open-canonical-replacement");
        let path = dir.join("install_id");
        let retired = dir.join("opened-install-id");
        std::fs::write(&path, CANONICAL_INSTALL_ID).expect("plant original canonical identity");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("make original identity private");
        assert_eq!(
            get_or_create_install_id_at(&path).expect("prime exact-inode durability cache"),
            CANONICAL_INSTALL_ID
        );

        let retired_for_hook = retired.clone();
        set_install_id_after_canonical_open_hook(move |canonical| {
            std::fs::rename(canonical, &retired_for_hook)
                .expect("move the already-open canonical inode aside");
            std::fs::write(canonical, SECOND_INSTALL_ID)
                .expect("replace canonical pathname with different valid identity");
            std::fs::set_permissions(canonical, std::fs::Permissions::from_mode(0o600))
                .expect("make substituted identity private");
        });

        begin_install_id_sync_probe();
        let error = get_or_create_install_id_at(&path)
            .expect_err("a post-open canonical substitution must fail before return");
        assert!(
            format!("{error:#}").contains("no longer names the validated install-identity inode"),
            "the refusal must come from the final pathname/descriptor re-attestation: {error:#}"
        );
        assert!(
            take_install_id_sync_events().is_empty(),
            "the cached original inode isolates this detector from the first-seen sync path"
        );
        assert_eq!(
            std::fs::read_to_string(&retired).expect("read still-open original inode"),
            CANONICAL_INSTALL_ID
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read replacement canonical path"),
            SECOND_INSTALL_ID,
            "refusal must preserve the non-cooperating replacement rather than overwrite it"
        );

        assert_eq!(
            get_or_create_install_id_at(&path).expect("successor accepts replacement authority"),
            SECOND_INSTALL_ID
        );
        let recovery_events = take_install_id_sync_events();
        assert_eq!(
            recovery_events
                .iter()
                .filter(|event| event.operation == "canonical-file-first-seen")
                .count(),
            1,
            "the successor must sync the replacement inode before returning it: {recovery_events:?}"
        );
        end_install_id_sync_probe();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn install_id_existing_identity_produces_a_stable_pool_token() {
        use sha2::Digest as _;

        let dir = install_id_test_dir("stable-token");
        let path = dir.join("install_id");
        std::fs::write(&path, CANONICAL_INSTALL_ID).unwrap();
        let expected = format!(
            "throttle_{}",
            hex::encode(sha2::Sha256::digest(
                PRODUCTION_IDENTITY
                    .client_token_input("claude", CANONICAL_INSTALL_ID)
                    .as_bytes()
            ))
        );
        assert_eq!(local_client_token_at(&path, "claude").unwrap(), expected);
        assert_eq!(local_client_token_at(&path, "claude").unwrap(), expected);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            CANONICAL_INSTALL_ID.as_bytes()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn managed_local_client_tokens_match_each_legacy_derivation_and_remain_in_memory() {
        let dir = install_id_test_dir("managed-token-snapshot");
        let path = dir.join("install_id");
        std::fs::write(&path, CANONICAL_INSTALL_ID).unwrap();

        let managed = ManagedLocalClientTokens::establish_at(&path).unwrap();
        let claude = local_client_token_at(&path, "claude").unwrap();
        let codex = local_client_token_at(&path, "codex").unwrap();
        let kimi = local_client_token_at(&path, "kimi").unwrap();
        let deepseek = local_client_token_at(&path, "deepseek").unwrap();
        let muse_code = local_client_token_at(&path, "muse-code").unwrap();
        let zai = local_client_token_at(&path, "zai").unwrap();
        let bridge = local_client_token_at(&path, "bridge").unwrap();
        let tool_gateway = local_client_token_at(&path, "tool-gateway").unwrap();
        let shannon = local_client_token_at(&path, "shannon").unwrap();
        assert_eq!(managed.install_id(), CANONICAL_INSTALL_ID);
        assert!(
            managed.for_pool("claude") == Some(claude.as_str()),
            "the captured Claude token must match legacy derivation"
        );
        assert!(
            managed.for_pool("codex") == Some(codex.as_str()),
            "the captured Codex token must match legacy derivation"
        );
        assert!(
            managed.for_pool("kimi") == Some(kimi.as_str()),
            "the captured Kimi token must match the pool-specific derivation"
        );
        assert!(
            managed.for_pool("deepseek") == Some(deepseek.as_str()),
            "the captured DeepSeek token must match the pool-specific derivation"
        );
        assert!(
            managed.for_pool("muse-code") == Some(muse_code.as_str()),
            "the captured Muse Code token must match the pool-specific derivation"
        );
        assert!(
            managed.for_pool("zai") == Some(zai.as_str()),
            "the captured Z.ai token must match the pool-specific derivation"
        );
        let distinct: std::collections::BTreeSet<&str> =
            ["claude", "codex", "kimi", "deepseek", "muse-code", "zai"]
                .into_iter()
                .filter_map(|pool| managed.for_pool(pool))
                .collect();
        assert_eq!(distinct.len(), 6, "every pool mints its own token");
        assert_eq!(managed.for_pool("unknown"), None);
        assert_eq!(managed.for_pool("musecode"), None);
        assert!(
            managed.bridge() == bridge,
            "the captured bridge token must match legacy derivation"
        );
        assert!(
            managed.tool_gateway() == tool_gateway,
            "the captured tool-gateway token must match its isolated derivation"
        );
        assert!(
            managed.shannon() == shannon,
            "the captured Shannon token must match legacy derivation"
        );

        // Once construction owns the exact bytes, access is a pure snapshot:
        // request workers cannot re-enter install-ID recovery or locking.
        std::fs::write(&path, b"invalid-after-startup").unwrap();
        assert_eq!(managed.install_id(), CANONICAL_INSTALL_ID);
        assert!(managed.for_pool("claude") == Some(claude.as_str()));
        assert!(managed.for_pool("codex") == Some(codex.as_str()));
        assert!(managed.for_pool("kimi") == Some(kimi.as_str()));
        assert!(managed.for_pool("deepseek") == Some(deepseek.as_str()));
        assert!(managed.for_pool("muse-code") == Some(muse_code.as_str()));
        assert!(managed.for_pool("zai") == Some(zai.as_str()));
        assert!(managed.bridge() == bridge);
        assert!(managed.tool_gateway() == tool_gateway);
        assert!(managed.shannon() == shannon);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn managed_reserved_capacity_derivations_survive_a_replaced_sidecar() {
        use std::io::Read as _;

        let dir = install_id_test_dir("managed-reserved-snapshot-replacement");
        let path = dir.join("install_id");
        let retired = dir.join("retired-install-id");
        std::fs::write(&path, CANONICAL_INSTALL_ID).expect("plant initial install identity");
        let mut held = std::fs::File::open(&path).expect("hold the initial sidecar inode");

        let managed = ManagedLocalClientTokens::establish_at(&path)
            .expect("capture all authority from the initial identity");
        let captured = managed.reserved_capacity_install_authority();
        let expected_initial =
            ReservedCapacityInstallAuthority::from_install_id(CANONICAL_INSTALL_ID);
        assert!(
            captured.credential_fingerprint_key() == expected_initial.credential_fingerprint_key(),
            "the captured fingerprint derivation must use the initial snapshot"
        );
        assert!(
            captured.local_authority_id() == expected_initial.local_authority_id(),
            "the captured booking authority must use the initial snapshot"
        );

        std::fs::rename(&path, &retired).expect("retain the initial sidecar inode");
        std::fs::write(&path, SECOND_INSTALL_ID).expect("plant replacement install identity");
        let compatibility_reload = reserved_capacity_install_authority_at(&path)
            .expect("compatibility loader accepts the replacement identity");
        let expected_replacement =
            ReservedCapacityInstallAuthority::from_install_id(SECOND_INSTALL_ID);

        let mut held_identity = String::new();
        held.read_to_string(&mut held_identity)
            .expect("read the retained initial inode");
        assert_eq!(held_identity, CANONICAL_INSTALL_ID);
        assert_eq!(
            std::fs::read_to_string(&path).expect("read replacement canonical sidecar"),
            SECOND_INSTALL_ID
        );
        assert!(
            captured.credential_fingerprint_key()
                != compatibility_reload.credential_fingerprint_key(),
            "a compatibility reload must demonstrate fingerprint-key divergence after replacement"
        );
        assert!(
            captured.local_authority_id() != compatibility_reload.local_authority_id(),
            "a compatibility reload must demonstrate booking-authority divergence after replacement"
        );
        assert!(
            compatibility_reload.credential_fingerprint_key()
                == expected_replacement.credential_fingerprint_key(),
            "the compatibility reload's fingerprint key must follow the replacement sidecar"
        );
        assert!(
            compatibility_reload.local_authority_id() == expected_replacement.local_authority_id(),
            "the compatibility reload's booking authority must follow the replacement sidecar"
        );
        assert!(
            managed
                .reserved_capacity_install_authority()
                .credential_fingerprint_key()
                == expected_initial.credential_fingerprint_key(),
            "the managed snapshot must not follow the replacement path"
        );
        assert!(
            managed
                .reserved_capacity_install_authority()
                .local_authority_id()
                == expected_initial.local_authority_id(),
            "both reserved derivations must remain on one captured generation"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn managed_local_client_token_construction_fails_closed_on_invalid_identity() {
        let dir = install_id_test_dir("managed-token-invalid-predecessor");
        let path = dir.join("install_id");
        let predecessor = b"not-a-canonical-install-identity";
        std::fs::write(&path, predecessor).unwrap();

        let error = match ManagedLocalClientTokens::establish_at(&path) {
            Err(error) => error,
            Ok(_) => panic!("startup token capture must reject invalid install identity"),
        };
        assert!(
            format!("{error:#}").contains("install identity"),
            "strict refusal must identify the failed authority"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            predecessor,
            "failed construction must preserve the exact predecessor"
        );
        assert!(install_id_temp_residue(&dir).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn install_id_concurrent_first_creation_converges_without_temp_residue() {
        let dir = install_id_test_dir("concurrent-first-create");
        let path = std::sync::Arc::new(dir.join("install_id"));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(17));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let path = std::sync::Arc::clone(&path);
            let barrier = std::sync::Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                let started = std::time::Instant::now();
                let result = local_client_token_at_with_deadline(
                    &path,
                    "claude",
                    std::time::Duration::from_secs(10),
                )
                .map_err(|error| format!("{error:#}"));
                (result, started.elapsed())
            }));
        }
        barrier.wait();
        let outcomes: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().expect("install-id creator thread"))
            .collect();
        let waits = outcomes
            .iter()
            .enumerate()
            .map(|(index, (_, elapsed))| format!("waiter {index}: {} ms", elapsed.as_millis()))
            .collect::<Vec<_>>()
            .join(", ");
        println!("install_id concurrent first creation waiter waits: {waits}");
        let failures = outcomes
            .iter()
            .enumerate()
            .filter_map(|(index, (result, _))| {
                result
                    .as_ref()
                    .err()
                    .map(|error| format!("waiter {index}: {error}"))
            })
            .collect::<Vec<_>>();
        assert!(
            failures.is_empty(),
            "install identity convergence assertion failed: {failures:?}; waiter waits: {waits}"
        );
        let tokens: Vec<_> = outcomes
            .into_iter()
            .map(|(result, _)| result.expect("convergence assertion checked above"))
            .collect();
        assert!(
            tokens.iter().all(|token| token == &tokens[0]),
            "install identity convergence assertion failed: tokens diverged; waiter waits: {waits}"
        );
        let persisted = std::fs::read(&*path).expect("persisted install identity");
        decode_install_id(&persisted).expect("one canonical persisted identity");
        assert!(install_id_temp_residue(&dir).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn install_id_lock_refuses_after_production_deadline() {
        let dir = install_id_test_dir("production-deadline");
        let path = dir.join("install_id");
        let held = InstallIdMutationGuard::acquire(&path).expect("holder acquires lock");
        let started = std::time::Instant::now();
        let error = match InstallIdMutationGuard::acquire(&path) {
            Ok(_) => panic!("second waiter must hit the production deadline"),
            Err(error) => error,
        };
        let elapsed = started.elapsed();
        println!(
            "install_id production lock refusal elapsed: {} ms",
            elapsed.as_millis()
        );
        assert!(
            elapsed >= INSTALL_ID_LOCK_DEADLINE,
            "production refusal returned before the two-second deadline: {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "production refusal exceeded the three-second test bound: {elapsed:?}"
        );
        assert_eq!(
            format!("{error:#}"),
            "install-identity lock busy; retry shortly"
        );
        drop(held);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn install_id_publication_never_clobbers_a_racing_winner() {
        let dir = install_id_test_dir("no-clobber");
        let path = dir.join("install_id");
        let temp = install_id_pending_path(&path);
        std::fs::write(&path, CANONICAL_INSTALL_ID).expect("plant race winner");
        assert_eq!(
            write_install_id_atomic_with_temp(&path, &temp, SECOND_INSTALL_ID).unwrap(),
            InstallIdPublication::DestinationExists
        );
        assert_eq!(
            std::fs::read(&temp).expect("valid candidate remains until winner validation"),
            SECOND_INSTALL_ID.as_bytes(),
            "EEXIST alone must not discard the synced recovery candidate"
        );
        let anchor = install_id_anchor_path(&path);
        assert_eq!(
            std::fs::read(&anchor).expect("inode-bound anchor survives the lost race"),
            SECOND_INSTALL_ID.as_bytes(),
            "the candidate must retain an independent bounded name until winner validation"
        );
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            recover_install_id_publication(&path).unwrap().as_deref(),
            Some(CANONICAL_INSTALL_ID),
            "the winner must be strictly reloaded rather than replaced"
        );
        #[cfg(target_os = "macos")]
        {
            let error = recover_install_id_publication(&path)
                .expect_err("macOS must preserve conflicting valid candidates for repair");
            assert!(
                format!("{error:#}")
                    .contains("conflicting valid install-identity publication state on macOS"),
                "unexpected conflict refusal: {error:#}"
            );
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            CANONICAL_INSTALL_ID.as_bytes()
        );
        #[cfg(not(target_os = "macos"))]
        {
            assert!(!temp.exists(), "lost-race temp must be cleaned up");
            assert!(!anchor.exists(), "lost-race anchor must be cleaned up");
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                std::fs::read(&temp).expect("conflicting pending candidate is preserved"),
                SECOND_INSTALL_ID.as_bytes()
            );
            assert_eq!(
                std::fs::read(&anchor).expect("conflicting anchor candidate is preserved"),
                SECOND_INSTALL_ID.as_bytes()
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    fn assert_install_id_pending_swap_cannot_substitute(recovered_pending: bool) {
        use std::os::unix::fs::MetadataExt as _;

        // Detector sabotage is one line: point canonical hard_link back at
        // `.pending` instead of `.anchor`. The hook then publishes `substitute`
        // and the returned/persisted exact-candidate assertions turn red.
        let label = if recovered_pending {
            "recovered-pending-swap"
        } else {
            "fresh-pending-swap"
        };
        let dir = install_id_test_dir(label);
        let path = dir.join("install_id");
        let pending = install_id_pending_path(&path);
        let anchor = install_id_anchor_path(&path);
        if recovered_pending {
            std::fs::write(&pending, CANONICAL_INSTALL_ID)
                .expect("plant complete recovery candidate");
        }

        let observed = std::sync::Arc::new(std::sync::Mutex::new(None));
        let hook_observed = std::sync::Arc::clone(&observed);
        set_install_id_before_canonical_link_hook(move |canonical| {
            let pending = install_id_pending_path(canonical);
            let anchor = install_id_anchor_path(canonical);
            let candidate = std::fs::read_to_string(&anchor)
                .expect("read inode-bound candidate before source-path substitution");
            decode_install_id(candidate.as_bytes()).expect("anchor holds canonical UUID text");
            let substitute = if candidate == SECOND_INSTALL_ID {
                CANONICAL_INSTALL_ID
            } else {
                SECOND_INSTALL_ID
            };

            std::fs::remove_file(&pending).expect("unlink validated pending name");
            std::fs::write(&pending, substitute)
                .expect("replace pending name with a different valid UUID");
            let anchor_metadata = std::fs::symlink_metadata(&anchor).expect("inspect anchor inode");
            let pending_metadata =
                std::fs::symlink_metadata(&pending).expect("inspect substitute inode");
            assert_ne!(
                (anchor_metadata.dev(), anchor_metadata.ino()),
                (pending_metadata.dev(), pending_metadata.ino()),
                "the detector must replace the pending inode, not rewrite the anchored inode"
            );
            *hook_observed.lock().unwrap() = Some((candidate, substitute.to_owned()));
        });

        let returned = get_or_create_install_id_at(&path)
            .expect("the inode-bound owner publishes despite pending-path substitution");
        let (candidate, substitute) = observed
            .lock()
            .unwrap()
            .take()
            .expect("the production pre-link hook must observe the real attempt");
        if recovered_pending {
            assert_eq!(candidate, CANONICAL_INSTALL_ID);
        }
        assert_eq!(
            returned, candidate,
            "publication must retain the UUID from the validated open inode"
        );
        assert_ne!(
            returned, substitute,
            "a valid replacement at the mutable pending path must never become authority"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), candidate);
        assert!(
            !pending.exists(),
            "the substituted pending name is reclaimed"
        );
        assert!(!anchor.exists(), "the bounded anchor is reclaimed");
        assert!(
            install_id_temp_residue(&dir).is_empty(),
            "successful exact-inode publication leaves no owned residue"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_fresh_publication_cannot_be_redirected_by_valid_pending_path_swap() {
        assert_install_id_pending_swap_cannot_substitute(false);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_recovered_publication_cannot_be_redirected_by_valid_pending_path_swap() {
        assert_install_id_pending_swap_cannot_substitute(true);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn install_id_descriptor_rooted_publication_cannot_follow_anchor_path_substitution() {
        for recovered_pending in [false, true] {
            let label = if recovered_pending {
                "descriptor-recovered-anchor-swap"
            } else {
                "descriptor-fresh-anchor-swap"
            };
            let dir = install_id_test_dir(label);
            let path = dir.join("install_id");
            let pending = install_id_pending_path(&path);
            if recovered_pending {
                std::fs::write(&pending, CANONICAL_INSTALL_ID)
                    .expect("plant complete recovery candidate");
            }

            let observed = std::sync::Arc::new(std::sync::Mutex::new(None));
            let hook_observed = std::sync::Arc::clone(&observed);
            set_install_id_before_canonical_link_hook(move |canonical| {
                let anchor = install_id_anchor_path(canonical);
                let candidate =
                    std::fs::read_to_string(&anchor).expect("read checked publication anchor");
                decode_install_id(candidate.as_bytes()).expect("anchor holds canonical UUID text");
                let substitute = if candidate == SECOND_INSTALL_ID {
                    CANONICAL_INSTALL_ID
                } else {
                    SECOND_INSTALL_ID
                };
                std::fs::remove_file(&anchor).expect("unlink checked publication anchor");
                std::fs::write(&anchor, substitute)
                    .expect("replace anchor path after its final identity check");
                *hook_observed.lock().unwrap() = Some((candidate, substitute.to_owned()));
            });

            let returned = get_or_create_install_id_at(&path)
                .expect("Linux publication remains rooted in the held candidate descriptor");
            let (candidate, substitute) = observed
                .lock()
                .unwrap()
                .take()
                .expect("the production pre-link hook must observe the real attempt");
            assert_eq!(returned, candidate);
            assert_ne!(returned, substitute);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), candidate);
            assert!(
                install_id_temp_residue(&dir).is_empty(),
                "descriptor-rooted publication cleans both bounded aliases"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn install_id_macos_anchor_substitution_fails_closed_until_pending_recovery_is_unambiguous() {
        let dir = install_id_test_dir("macos-anchor-conflict-recovery");
        let path = dir.join("install_id");
        let pending = install_id_pending_path(&path);
        let anchor = install_id_anchor_path(&path);
        let observed = std::sync::Arc::new(std::sync::Mutex::new(None));
        let hook_observed = std::sync::Arc::clone(&observed);
        set_install_id_before_canonical_link_hook(move |canonical| {
            let anchor = install_id_anchor_path(canonical);
            let candidate = std::fs::read_to_string(&anchor)
                .expect("read the checked macOS publication anchor");
            decode_install_id(candidate.as_bytes()).expect("anchor holds canonical UUID text");
            let substitute = if candidate == CANONICAL_INSTALL_ID {
                SECOND_INSTALL_ID
            } else {
                CANONICAL_INSTALL_ID
            };
            std::fs::remove_file(&anchor).expect("unlink the checked macOS anchor");
            std::fs::write(&anchor, substitute)
                .expect("replace the anchor during the final pathname gap");
            *hook_observed.lock().unwrap() = Some((candidate, substitute.to_owned()));
        });

        let immediate = get_or_create_install_id_at(&path)
            .expect_err("post-publication inode verification must reject the substituted anchor");
        assert!(
            format!("{immediate:#}")
                .contains("no longer names the validated install-identity inode"),
            "unexpected immediate substitution refusal: {immediate:#}"
        );
        let (candidate, substitute) = observed
            .lock()
            .unwrap()
            .take()
            .expect("the production pre-link hook must observe the real attempt");
        assert_eq!(std::fs::read_to_string(&pending).unwrap(), candidate);
        assert_eq!(std::fs::read_to_string(&anchor).unwrap(), substitute);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), substitute);

        let successor = get_or_create_install_id_at(&path)
            .expect_err("a successor must not bless the substituted canonical inode");
        assert!(
            format!("{successor:#}")
                .contains("conflicting valid install-identity publication state on macOS"),
            "unexpected successor conflict refusal: {successor:#}"
        );
        assert_eq!(
            std::fs::read_to_string(&pending).unwrap(),
            candidate,
            "the successor refusal must preserve the original recoverable candidate"
        );

        std::fs::remove_file(&path).expect("remove hostile canonical name");
        std::fs::remove_file(&anchor).expect("remove hostile anchor name");
        let recovered = get_or_create_install_id_at(&path)
            .expect("an unambiguous successor publishes the preserved pending candidate");
        assert_eq!(recovered, candidate);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), candidate);
        assert!(
            install_id_temp_residue(&dir).is_empty(),
            "successful pending recovery reclaims both bounded aliases"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_invalid_publication_racer_retains_exact_candidate_until_strict_validation() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        #[derive(Clone, Copy, Debug)]
        enum HostileWinner {
            Fifo,
            Symlink,
            Directory,
            Malformed,
        }

        impl HostileWinner {
            fn label(self) -> &'static str {
                match self {
                    Self::Fifo => "fifo",
                    Self::Symlink => "symlink",
                    Self::Directory => "directory",
                    Self::Malformed => "malformed",
                }
            }
        }

        fn plant_hostile_winner(root: &Path, path: &Path, shape: HostileWinner) {
            match shape {
                HostileWinner::Fifo => {
                    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
                    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
                }
                HostileWinner::Symlink => {
                    let target = root.join("hostile-winner-target");
                    std::fs::write(&target, SECOND_INSTALL_ID).unwrap();
                    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640))
                        .unwrap();
                    symlink(target, path).unwrap();
                }
                HostileWinner::Directory => std::fs::create_dir(path).unwrap(),
                HostileWinner::Malformed => std::fs::write(path, b"not-a-canonical-uuid").unwrap(),
            }
        }

        fn remove_hostile_winner(path: &Path, shape: HostileWinner) {
            if matches!(shape, HostileWinner::Directory) {
                std::fs::remove_dir(path).unwrap();
            } else {
                std::fs::remove_file(path).unwrap();
            }
        }

        for recovered_pending in [false, true] {
            for shape in [
                HostileWinner::Fifo,
                HostileWinner::Symlink,
                HostileWinner::Directory,
                HostileWinner::Malformed,
            ] {
                let prefix = if recovered_pending {
                    "recovered"
                } else {
                    "fresh"
                };
                let dir = install_id_test_dir(&format!(
                    "invalid-publication-racer-{prefix}-{}",
                    shape.label()
                ));
                let path = dir.join("install_id");
                let pending = install_id_pending_path(&path);
                if recovered_pending {
                    std::fs::write(&pending, CANONICAL_INSTALL_ID)
                        .expect("plant complete recovery candidate");
                }

                let hook_root = dir.clone();
                set_install_id_before_canonical_link_hook(move |canonical| {
                    plant_hostile_winner(&hook_root, canonical, shape);
                });
                let refusal = get_or_create_install_id_at(&path)
                    .expect_err("an invalid racing destination must fail strict validation");
                let candidate = std::fs::read_to_string(&pending)
                    .expect("invalid EEXIST destination must retain the exact recovery candidate");
                decode_install_id(candidate.as_bytes())
                    .expect("the retained recovery candidate remains canonical");
                assert_eq!(
                    std::fs::read_to_string(install_id_anchor_path(&path))
                        .expect("invalid winner must retain the inode-bound anchor"),
                    candidate,
                    "both bounded names must preserve one exact candidate until validation"
                );
                if recovered_pending {
                    assert_eq!(candidate, CANONICAL_INSTALL_ID);
                }
                assert!(
                    format!("{refusal:#}").contains("install identit"),
                    "unexpected invalid-winner refusal: {refusal:#}"
                );

                if matches!(shape, HostileWinner::Symlink) {
                    let target = dir.join("hostile-winner-target");
                    assert_eq!(
                        std::fs::read(&target).unwrap(),
                        SECOND_INSTALL_ID.as_bytes()
                    );
                    assert_eq!(
                        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                        0o640,
                        "strict winner validation must not chmod the symlink target"
                    );
                }

                remove_hostile_winner(&path, shape);
                assert_eq!(
                    get_or_create_install_id_at(&path)
                        .expect("successor publishes the retained exact candidate"),
                    candidate,
                    "removing an invalid winner must not rotate the durable recovery candidate"
                );
                assert_eq!(std::fs::read_to_string(&path).unwrap(), candidate);
                assert!(
                    install_id_temp_residue(&dir).is_empty(),
                    "successful successor must leave no owned recovery residue"
                );
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    #[test]
    fn install_id_temp_creation_failure_preserves_the_predecessor() {
        let dir = install_id_test_dir("temp-failure");
        let path = dir.join("install_id");
        std::fs::write(&path, CANONICAL_INSTALL_ID).expect("write predecessor");
        let predecessor = std::fs::read(&path).unwrap();
        let blocked_temp = dir.join("blocked-temp");
        std::fs::create_dir(&blocked_temp).expect("plant temp directory sabotage");
        assert!(
            write_install_id_atomic_with_temp(&path, &blocked_temp, SECOND_INSTALL_ID).is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), predecessor);
        assert!(
            blocked_temp.is_dir(),
            "cleanup must not remove hostile state"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_recovery_name_reclaims_invalid_state_and_cleanup_never_follows_symlink() {
        use std::os::unix::fs::symlink;

        let dir = install_id_test_dir("recovery-name-sabotage");
        let path = dir.join("install_id");
        let pending = install_id_pending_path(&path);
        let invalid = b"attacker-controlled-invalid-recovery";
        std::fs::write(&pending, invalid).expect("plant invalid recovery name");
        let replacement =
            get_or_create_install_id_at(&path).expect("reclaim invalid unpublished recovery state");
        decode_install_id(replacement.as_bytes()).expect("mint canonical replacement identity");
        assert!(
            !pending.exists(),
            "invalid unpublished recovery residue must be bounded and reclaimable"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), replacement);

        std::fs::remove_file(&path).expect("remove first canonical fixture");
        let recovery_target = dir.join("valid-recovery-symlink-target");
        std::fs::write(&recovery_target, CANONICAL_INSTALL_ID)
            .expect("plant valid recovery-symlink target");
        symlink(&recovery_target, &pending).expect("plant canonical-absent recovery symlink");
        let fresh = get_or_create_install_id_at(&path)
            .expect("reclaim recovery symlink without following target");
        decode_install_id(fresh.as_bytes()).expect("mint identity after symlink reclamation");
        assert_ne!(
            fresh, CANONICAL_INSTALL_ID,
            "a pending symlink must never donate its target identity"
        );
        assert!(!pending.exists());
        assert_eq!(
            std::fs::read_to_string(&recovery_target).unwrap(),
            CANONICAL_INSTALL_ID
        );

        std::fs::write(&path, CANONICAL_INSTALL_ID).expect("replace canonical test identity");
        let unrelated = dir.join("unrelated-secret");
        let unrelated_bytes = b"must-not-be-followed-or-modified";
        std::fs::write(&unrelated, unrelated_bytes).expect("plant unrelated target");
        symlink(&unrelated, &pending).expect("plant recovery-name symlink");
        assert_eq!(
            get_or_create_install_id_at(&path).expect("clean exact recovery symlink"),
            CANONICAL_INSTALL_ID
        );
        assert!(
            !pending.exists(),
            "only the recovery symlink must be unlinked"
        );
        assert_eq!(
            std::fs::read(&unrelated).expect("read unrelated target"),
            unrelated_bytes
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_valid_loose_permissions_are_tightened() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = install_id_test_dir("tighten-permissions");
        let path = dir.join("install_id");
        std::fs::write(&path, CANONICAL_INSTALL_ID).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            get_or_create_install_id_at(&path).unwrap(),
            CANONICAL_INSTALL_ID
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_cross_process_get_blocks_until_the_real_flock_releases() {
        let dir = install_id_test_dir("cross-process-lock");
        let path = dir.join("install_id");
        let started = dir.join("child-started");
        let entered = dir.join("child-entered");

        // BEY-7155: hold the deliberately long-lived guard in a separate
        // process. Holding its process-wide mutex here also stalls unrelated
        // unit-test identities while helper startup waits for the scheduler.
        let owner_started = dir.join("owner-started");
        let owner_entered = dir.join("owner-entered");
        let mut owner = spawn_install_id_helper(
            &path,
            "publish-after-release",
            &owner_started,
            &owner_entered,
        );
        wait_for_install_id_marker(&owner_entered, std::time::Duration::from_secs(5));
        let independent = dir.join("independent-install-id");
        let independent_id = get_or_create_install_id_at(&independent)
            .expect("the held-lock fixture must not block independent parent identities");
        assert_eq!(
            std::fs::read(&independent).unwrap(),
            independent_id.as_bytes()
        );
        assert!(owner.try_wait().expect("inspect lock owner").is_none());
        let probe_started = dir.join("probe-started");
        let probe_entered = dir.join("probe-entered");
        let mut probe =
            spawn_install_id_helper(&path, "probe-lock-held", &probe_started, &probe_entered);
        let probe_status = wait_for_install_id_child(&mut probe, std::time::Duration::from_secs(5));
        assert!(
            probe_status.success(),
            "nonblocking kernel-lock detector failed: {probe_status}"
        );
        assert_eq!(std::fs::read(&probe_entered).unwrap(), b"blocked");

        let mut child = spawn_install_id_helper(&path, "get", &started, &entered);
        wait_for_install_id_marker(&started, std::time::Duration::from_secs(5));
        std::fs::write(owner_entered.with_extension("release"), b"release")
            .expect("release the isolated owner");
        let owner_status = wait_for_install_id_child(&mut owner, std::time::Duration::from_secs(5));
        assert!(
            owner_status.success(),
            "isolated owner must publish under its real guard and release it"
        );

        let status = wait_for_install_id_child(&mut child, std::time::Duration::from_secs(5));
        assert!(status.success(), "blocked child must reload and succeed");
        assert_eq!(
            std::fs::read_to_string(&entered).unwrap(),
            CANONICAL_INSTALL_ID
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            CANONICAL_INSTALL_ID
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_flock_is_released_when_the_owner_process_exits() {
        let dir = install_id_test_dir("crash-release");
        let path = dir.join("install_id");
        let first_started = dir.join("first-started");
        let first_entered = dir.join("first-entered");
        let mut exiting =
            spawn_install_id_helper(&path, "exit-while-locked", &first_started, &first_entered);
        wait_for_install_id_marker(&first_entered, std::time::Duration::from_secs(5));
        let exited = wait_for_install_id_child(&mut exiting, std::time::Duration::from_secs(5));
        assert_eq!(exited.code(), Some(86));

        let second_started = dir.join("second-started");
        let second_entered = dir.join("second-entered");
        let mut successor = spawn_install_id_helper(&path, "get", &second_started, &second_entered);
        let succeeded =
            wait_for_install_id_child(&mut successor, std::time::Duration::from_secs(5));
        assert!(succeeded.success(), "successor must acquire released flock");
        decode_install_id(&std::fs::read(&path).unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_every_publication_crash_prefix_recovers_exactly_without_residue() {
        let stages = [
            "temp-created",
            "anchor-linked",
            "anchor-synced",
            "temp-written",
            "temp-synced",
            "recovery-name-synced",
            "canonical-linked",
            "canonical-synced",
            "recovery-name-removed",
            "anchor-removed",
            "cleanup-synced",
        ];

        for stage in stages {
            let incomplete_candidate =
                matches!(stage, "temp-created" | "anchor-linked" | "anchor-synced");
            let dir = install_id_test_dir(stage);
            let path = dir
                .join("fresh")
                .join(PRODUCTION_IDENTITY.app_name)
                .join("install_id");
            let pending = install_id_pending_path(&path);
            let anchor = install_id_anchor_path(&path);
            let started = dir.join("child-started");
            let entered = dir.join("child-entered");
            let action = format!("crash-publication-{stage}");
            let mut child = spawn_install_id_helper(&path, &action, &started, &entered);
            let status = wait_for_install_id_child(&mut child, std::time::Duration::from_secs(5));
            assert_eq!(
                status.code(),
                Some(89),
                "the real publication path must reach crash prefix {stage}"
            );

            if pending.exists() {
                let pending_bytes = std::fs::read(&pending).expect("read surviving recovery name");
                if incomplete_candidate {
                    assert!(
                        pending_bytes.is_empty(),
                        "an early fresh-create prefix must remain incomplete at {stage}"
                    );
                } else {
                    assert_eq!(
                        pending_bytes,
                        CANONICAL_INSTALL_ID.as_bytes(),
                        "a surviving recovery name must retain the exact synced identity at {stage}"
                    );
                }
            }
            if anchor.exists() {
                let anchor_bytes =
                    std::fs::read(&anchor).expect("read surviving publication anchor");
                if incomplete_candidate {
                    assert!(
                        anchor_bytes.is_empty(),
                        "the early anchor must name the same incomplete inode at {stage}"
                    );
                } else {
                    assert_eq!(
                        anchor_bytes,
                        CANONICAL_INSTALL_ID.as_bytes(),
                        "a surviving anchor must retain the exact synced identity at {stage}"
                    );
                }
            }
            if path.exists() {
                assert_eq!(
                    std::fs::read(&path).expect("read surviving canonical identity"),
                    CANONICAL_INSTALL_ID.as_bytes(),
                    "a surviving canonical link must retain the exact identity at {stage}"
                );
            }

            let recovered =
                get_or_create_install_id_at(&path).expect("successor recovers publication prefix");
            if incomplete_candidate {
                decode_install_id(recovered.as_bytes())
                    .expect("incomplete unpublished scratch permits one fresh identity");
            } else {
                assert_eq!(
                    recovered, CANONICAL_INSTALL_ID,
                    "successor must never rotate a complete publication prefix at {stage}"
                );
            }
            assert_eq!(
                std::fs::read_to_string(&path).expect("read recovered canonical identity"),
                recovered
            );
            assert!(
                install_id_temp_residue(path.parent().expect("install-id parent")).is_empty(),
                "successor must durably reclaim both bounded recovery names at {stage}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn install_id_recovery_sync_failure_preserves_exact_candidate_for_successor() {
        let dir = install_id_test_dir("recovery-sync-refusal");
        let path = dir.join("install_id");
        let pending = install_id_pending_path(&path);
        std::fs::write(&pending, CANONICAL_INSTALL_ID).expect("plant complete recovery candidate");
        let started = dir.join("child-started");
        let entered = dir.join("child-entered");
        let mut child = spawn_install_id_helper(&path, "fail-recovery-sync", &started, &entered);
        let status = wait_for_install_id_child(&mut child, std::time::Duration::from_secs(5));
        assert!(
            status.success(),
            "recovery-sync refusal helper must prove preservation"
        );
        assert_eq!(std::fs::read(&entered).unwrap(), b"preserved");
        assert!(!path.exists());
        assert_eq!(
            std::fs::read(&pending).expect("read preserved recovery candidate"),
            CANONICAL_INSTALL_ID.as_bytes()
        );

        assert_eq!(
            get_or_create_install_id_at(&path).expect("successor retries exact candidate"),
            CANONICAL_INSTALL_ID
        );
        assert!(!pending.exists());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            CANONICAL_INSTALL_ID.as_bytes()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_id_directory_sync_order_retains_recovery_until_canonical_is_durable() {
        for action in [
            "fail-canonical-directory-sync",
            "fail-cleanup-directory-sync",
        ] {
            let dir = install_id_test_dir(action);
            let path = dir
                .join("fresh")
                .join(PRODUCTION_IDENTITY.app_name)
                .join("install_id");
            let pending = install_id_pending_path(&path);
            let started = dir.join("child-started");
            let entered = dir.join("child-entered");
            let mut child = spawn_install_id_helper(&path, action, &started, &entered);
            let status = wait_for_install_id_child(&mut child, std::time::Duration::from_secs(5));
            assert!(
                status.success(),
                "directory-sync sabotage failed at {action}"
            );
            assert_eq!(std::fs::read(&entered).unwrap(), b"preserved");
            assert_eq!(
                std::fs::read(&path).expect("canonical prefix remains visible"),
                CANONICAL_INSTALL_ID.as_bytes()
            );
            if action == "fail-canonical-directory-sync" {
                assert_eq!(
                    std::fs::read(&pending).expect("pre-durability failure retains recovery name"),
                    CANONICAL_INSTALL_ID.as_bytes()
                );
            }

            assert_eq!(
                get_or_create_install_id_at(&path)
                    .expect("successor completes directory-sync prefix"),
                CANONICAL_INSTALL_ID
            );
            assert!(
                !pending.exists(),
                "successor must leave no recovery residue at {action}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn install_id_umask_zero_creation_is_private_before_and_after_publication() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = install_id_test_dir("umask-zero");
        let path = dir.join("install_id");
        let started = dir.join("child-started");
        let entered = dir.join("child-entered");
        let mut child = spawn_install_id_helper(&path, "umask-zero-create", &started, &entered);
        let status = wait_for_install_id_child(&mut child, std::time::Duration::from_secs(5));
        assert!(status.success(), "umask-zero helper assertions must pass");
        decode_install_id(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(install_id_lock_path(&path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(install_id_temp_residue(&dir).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ordinary_child_terminal_scrub_probe_helper() {
        let Some(expectation) = std::env::var_os("THROTTLE_ORDINARY_CHILD_PROBE") else {
            return;
        };
        let reserved_present = RESERVED_PROVIDER_ENV_NAMES
            .iter()
            .all(|name| std::env::var_os(name).is_some());
        match expectation.to_str() {
            Some("present") => assert!(reserved_present),
            Some("absent") => assert!(RESERVED_PROVIDER_ENV_NAMES
                .iter()
                .all(|name| std::env::var_os(name).is_none())),
            _ => panic!("invalid ordinary-child probe expectation"),
        }
        assert_eq!(
            std::env::var_os("THROTTLE_NON_SECRET_SENTINEL").as_deref(),
            Some(OsStr::new("present")),
            "terminal scrubbing must preserve unrelated explicit environment"
        );
    }

    #[test]
    fn ordinary_child_terminal_scrub_defeats_post_constructor_envs_reintroduction() {
        let executable = std::env::current_exe().expect("resolve current test executable");
        let planted = RESERVED_PROVIDER_ENV_NAMES.map(|name| (name, "reserved-child-canary"));

        // Positive control: the compiler-valid mutation really does put both
        // names in a raw child. Values are presence-only and never rendered.
        let mut raw = Command::new(&executable);
        let raw_status = raw
            .args([
                "--exact",
                "tests::ordinary_child_terminal_scrub_probe_helper",
                "--nocapture",
            ])
            .env("THROTTLE_ORDINARY_CHILD_PROBE", "present")
            .env("THROTTLE_NON_SECRET_SENTINEL", "present")
            .envs(planted)
            .status()
            .expect("spawn raw positive-control child");
        assert!(raw_status.success(), "raw presence control did not execute");

        // The opaque ordinary builder deliberately permits caller env edits,
        // then re-applies custody at the terminal operation. UFCS cannot reach
        // its private inner Command, and no `pre_exec` escape is exposed.
        let mut protected = ordinary_child_command(&executable);
        let protected_status = protected
            .args([
                "--exact",
                "tests::ordinary_child_terminal_scrub_probe_helper",
                "--nocapture",
            ])
            .env("THROTTLE_ORDINARY_CHILD_PROBE", "absent")
            .env("THROTTLE_NON_SECRET_SENTINEL", "present")
            .envs(planted)
            .status()
            .expect("spawn protected ordinary child");
        assert!(
            protected_status.success(),
            "terminal scrub did not remove reintroduced reserved names"
        );
    }

    #[test]
    fn ordinary_tokio_child_terminal_scrub_defeats_envs_reintroduction() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread Tokio runtime");
        runtime.block_on(async {
            let executable = std::env::current_exe().expect("resolve current test executable");
            let planted =
                RESERVED_PROVIDER_ENV_NAMES.map(|name| (name, "reserved-tokio-child-canary"));
            let mut protected = ordinary_tokio_child_command(executable);
            let status = protected
                .args([
                    "--exact",
                    "tests::ordinary_child_terminal_scrub_probe_helper",
                    "--nocapture",
                ])
                .env("THROTTLE_ORDINARY_CHILD_PROBE", "absent")
                .env("THROTTLE_NON_SECRET_SENTINEL", "present")
                .envs(planted)
                .status()
                .await
                .expect("spawn protected Tokio ordinary child");
            assert!(
                status.success(),
                "Tokio terminal scrub did not remove reintroduced reserved names"
            );
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn same_uid_proc_environment_child_probe_helper() {
        let Some(expectation) = std::env::var_os("THROTTLE_SAME_UID_PROC_CHILD_EXPECTATION") else {
            return;
        };
        assert!(
            RESERVED_PROVIDER_ENV_NAMES
                .iter()
                .all(|name| std::env::var_os(name).is_none()),
            "ordinary child unexpectedly inherited a reserved name"
        );
        let parent = unsafe { libc::getppid() };
        let environ_path = format!("/proc/{parent}/environ");
        match expectation.to_str() {
            Some("reachable") => {
                // Positive control: the probe mechanism really finds both
                // planted names, so the later denial cannot be vacuous.
                let environment = std::fs::read(&environ_path)
                    .expect("positive control: same-UID child must reach the parent environment");
                for name in RESERVED_PROVIDER_ENV_NAMES {
                    let mut prefix = name.as_bytes().to_vec();
                    prefix.push(b'=');
                    assert!(
                        environment
                            .split(|byte| *byte == 0)
                            .any(|entry| entry.starts_with(&prefix)),
                        "positive control did not find the planted reserved name"
                    );
                }
            }
            Some("denied") => {
                let error = std::fs::read(&environ_path).expect_err(
                    "denied: a same-UID child read the non-dumpable parent environment",
                );
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "process-state denial must surface as EACCES/EPERM"
                );
            }
            _ => panic!("invalid same-UID /proc child expectation"),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn same_uid_proc_environment_parent_probe_helper() {
        if std::env::var_os("THROTTLE_SAME_UID_PROC_PARENT_PROBE").is_none() {
            return;
        }
        let executable = std::env::current_exe().expect("resolve current test executable");
        let spawn_probe = |expectation: &str| {
            let mut child = ordinary_child_command(&executable);
            let status = child
                .args([
                    "--exact",
                    "tests::same_uid_proc_environment_child_probe_helper",
                    "--nocapture",
                ])
                .env("THROTTLE_SAME_UID_PROC_CHILD_EXPECTATION", expectation)
                .status()
                .expect("spawn same-UID /proc child probe");
            assert!(
                status.success(),
                "same-UID /proc child probe ({expectation}) failed"
            );
        };
        // The denial runs in THIS subprocess, never in the shared test
        // process: flipping the whole test binary non-dumpable would break
        // sibling tests that read /proc.
        spawn_probe("reachable");
        deny_same_uid_process_state_inspection().expect("deny same-UID process-state inspection");
        spawn_probe("denied");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn same_uid_process_state_inspection_denial_closes_parent_environ() {
        let executable = std::env::current_exe().expect("resolve current test executable");
        let mut parent = Command::new(executable);
        let status = parent
            .args([
                "--exact",
                "tests::same_uid_proc_environment_parent_probe_helper",
                "--nocapture",
            ])
            .env("THROTTLE_SAME_UID_PROC_PARENT_PROBE", "1")
            .envs(RESERVED_PROVIDER_ENV_NAMES.map(|name| (name, "reserved-proc-canary")))
            .status()
            .expect("spawn same-UID /proc parent probe");
        assert!(
            status.success(),
            "Linux same-UID process-state denial evidence did not execute"
        );
    }

    #[test]
    fn routing_strategy_string_round_trip() {
        for s in [
            RoutingStrategy::Reaper,
            RoutingStrategy::Carousel,
            RoutingStrategy::Cushion,
            RoutingStrategy::Optimal,
            RoutingStrategy::Maximus,
            RoutingStrategy::Stagger,
        ] {
            assert_eq!(RoutingStrategy::from_str(s.as_str()), Some(s));
        }
        assert_eq!(
            RoutingStrategy::from_str("waterfall"),
            Some(RoutingStrategy::Stagger),
            "waterfall alias"
        );
        assert_eq!(
            RoutingStrategy::from_str("adaptive"),
            Some(RoutingStrategy::Optimal),
            "adaptive alias"
        );
        assert_eq!(
            RoutingStrategy::from_str("maximum"),
            Some(RoutingStrategy::Maximus),
            "maximum-capacity plan alias"
        );
        assert_eq!(
            RoutingStrategy::from_str("economy"),
            Some(RoutingStrategy::Reaper),
            "economy plan alias"
        );
    }

    /// Card P2.F1 — `establish_for` compares the declared identity with the
    /// paths' identity BY VALUE, never by address.
    ///
    /// `RC_IDENTITY` and `PRODUCTION_IDENTITY` are `const` items: a `const`
    /// has no address of its own, so every `&RC_IDENTITY` is a promotion and
    /// two promotions in different crates (or codegen units) may live at
    /// different addresses while holding one value. The release-built
    /// `throttle-rc agent` handed `establish_for` exactly such a pair
    /// (`throttle_rc::identity()` and the identity captured by
    /// `throttle_rc::rc_paths()`) and was refused with a message naming
    /// `throttle-rc` on BOTH sides. The refusal exists to catch a genuine
    /// product mismatch (the negative arm below), not an allocation detail.
    ///
    /// The "equal by value, distinct by address" pair is built from the
    /// paths' own promoted `&RC_IDENTITY` and a LEAKED HEAP clone of the same
    /// value. A heap allocation can never share an address with a rodata
    /// constant, so the precondition holds in every profile. A `static` twin
    /// does NOT give that: in the release profile LLVM's constant merging
    /// folds the `unnamed_addr` promotion into a value-identical named
    /// `static`, the two references become one address, and the test stops
    /// exercising the shape it exists for (found in review; the first form of
    /// this test failed its own precondition under `--release`).
    #[test]
    fn establish_for_compares_identities_by_value_not_by_address() {
        let dir = install_id_test_dir("establish-for-by-value");
        let paths = product::RuntimePaths::from_roots(
            &product::RC_IDENTITY,
            dir.join("config"),
            dir.join("data"),
        );
        let twin: &'static product::ProductIdentity = Box::leak(Box::new(product::RC_IDENTITY));

        // Precondition of the test, not of the fix: the twin really is a
        // distinct allocation holding an equal value. If this ever fails the
        // test has stopped exercising the address-divergence shape.
        assert!(
            !std::ptr::eq(paths.identity(), twin),
            "the twin must live at its own address for this test to mean anything"
        );
        assert_eq!(
            paths.identity(),
            twin,
            "the twin must be value-equal to the paths' identity"
        );

        let tokens = ManagedLocalClientTokens::establish_for(twin, &paths).expect(
            "an equal identity at a different address is the SAME product and must be accepted",
        );
        assert!(
            paths.install_id_file().is_file(),
            "the install identity is created under the RC data root the paths named"
        );
        // The minted tokens carry the RC domain — the value, not the address,
        // is what the tokens bind.
        assert_eq!(
            tokens.for_pool("codex"),
            Some(
                local_client_token_from_install_id_for(
                    &product::RC_IDENTITY,
                    tokens.install_id(),
                    "codex"
                )
                .as_str()
            )
        );

        // Negative arm: a GENUINE mismatch (RC identity over production
        // paths) is still refused, with the two product names in the
        // message. This is the refusal the check exists for.
        let production_paths = product::RuntimePaths::from_roots(
            &product::PRODUCTION_IDENTITY,
            dir.join("config"),
            dir.join("prod-data"),
        );
        let refused = ManagedLocalClientTokens::establish_for(twin, &production_paths)
            .err()
            .expect("declaring the RC identity over production paths must refuse");
        let message = refused.to_string();
        assert!(
            message.contains("refusing to establish `throttle-rc` tokens from `throttle` paths"),
            "the refusal names both products: {message}"
        );
        assert!(
            !production_paths.install_id_file().exists(),
            "a refused establish creates nothing under the other product's state root"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
