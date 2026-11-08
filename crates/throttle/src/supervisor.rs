//! Socket-owning supervisor for connection-retaining upgrades (Phase Z2a —
//! `docs/architecture/throttle-scaling-and-restarts.md` §4).
//!
//! A tiny, rarely-changing parent process owns every listen socket the daemon
//! would bind and spawns the daemon (`throttle start --daemon`) as a child that
//! INHERITS those sockets via the systemd socket-activation protocol
//! (`LISTEN_FDS` / `LISTEN_FDNAMES`, fds numbered from 3). Because the handoff
//! mechanism is the existing standard, the same daemon binary is also directly
//! compatible with real systemd socket units.
//!
//! Upgrade handoff (`SIGUSR1` to the supervisor):
//!   1. SIGTERM the OLD child and wait until it has drained and been fully
//!      reaped, so the durable state and ledger never have two process writers;
//!   2. spawn a NEW child with the supervisor-retained listen fds;
//!   3. require a readiness pass — one byte on an inherited pipe (proof THIS
//!      child reached the serve loop) plus a `/health` 200 on the control port.
//!
//! The supervisor keeps the listen sockets bound throughout, so TCP connects
//! can queue while no child is accepting. This is intentionally NOT a claim of
//! request-continuous or zero-downtime handoff: requests may wait while the old
//! child drains and the replacement starts. Z1's bounded in-flight drain remains
//! a separate task; `drain_timeout` below bounds the interim stop-first path.
//!
//! Failure safety:
//!   - replacement spawn/readiness failure happens AFTER the old child is gone;
//!     the replacement is reaped and the supervisor exits with an honest error;
//!   - supervisor dies → children keep serving (they are `setsid`'d into their
//!     own session, so no process-group signal cascades);
//!   - child dies unexpectedly → supervisor respawns with bounded backoff.
//!
//! The supervisor is deliberately synchronous std-only code: no tokio runtime,
//! no new dependencies (`libc` is already a workspace dep).

use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context as _, Result};

/// systemd socket-activation environment: fd count, colon-separated names, and
/// (optionally) the pid the fds are intended for. fds are numbered from 3.
pub const LISTEN_FDS_ENV: &str = "LISTEN_FDS";
pub const LISTEN_FDNAMES_ENV: &str = "LISTEN_FDNAMES";
pub const LISTEN_PID_ENV: &str = "LISTEN_PID";
/// fd (counting from 3 like the listen fds) of the readiness pipe's write end.
pub const READY_FD_ENV: &str = "THROTTLE_READY_FD";
/// Internal marker for a detached process that keeps the socket-owning
/// supervisor alive when no user service manager is available. The guardian
/// never owns listeners or the pidfile; it only re-execs the hidden
/// `supervisor` command and waits for its exit.
pub const SUPERVISOR_GUARD_ENV: &str = "THROTTLE_SUPERVISOR_GUARD";

/// Readiness-gate bound for a handoff child (and the initial child is exempt —
/// there is no old child to keep, so a broken boot is surfaced by the
/// crash-respawn loop instead).
const READY_TIMEOUT_ENV: &str = "THROTTLE_SUPERVISOR_READY_TIMEOUT_MS";
const READY_TIMEOUT_DEFAULT_MS: u64 = 60_000;
/// How long the old child may take to exit after SIGTERM before the supervisor
/// SIGKILLs it. THE Z1 SEAM: today the child's graceful shutdown waits on
/// in-flight connections with no bound, so a long SSE stream hits this kill;
/// Z1's bounded drain turns that into a clean exit inside the bound.
const DRAIN_TIMEOUT_ENV: &str = "THROTTLE_SUPERVISOR_DRAIN_TIMEOUT_MS";
const DRAIN_TIMEOUT_DEFAULT_MS: u64 = 30_000;
/// Backoff for an unexpected socket-owner loss. There is deliberately no
/// retry-count ceiling: an unattended harness should recover after a
/// transient binary/configuration or process failure without human action.
const GUARD_BACKOFF_CAP: Duration = Duration::from_secs(30);
const GUARD_STEADY_AFTER: Duration = Duration::from_secs(60);

/// First fd number handed to the child (systemd convention).
const LISTEN_FD_BASE: RawFd = 3;
/// The child's pre_exec dup2 targets live at 3..; every SOURCE is first dup'd
/// into this high range so a source can never collide with a target (a pipe or
/// socket that landed at fd 4 would otherwise be clobbered mid-sequence).
const DUP_BASE: RawFd = 64;
/// The target layout reserves one descriptor after the listeners for the
/// readiness pipe and requires every target to remain strictly below
/// `DUP_BASE`. At the exact bound listeners occupy 3..=62 and readiness is 63.
///
/// This is also the accepted systemd activation bound. Throttle has far fewer
/// named listeners in practice; refusing a larger external set keeps parsing,
/// allocation, and descriptor arithmetic inside the one layout we implement.
const MAX_ACTIVATION_LISTENERS: usize = 60;

static HANDOFF_REQUESTED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_usr1(_sig: libc::c_int) {
    // Async-signal-safe: a single atomic store, polled by the main loop.
    HANDOFF_REQUESTED.store(true, Ordering::SeqCst);
}

extern "C" fn handle_term(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    // SAFETY: handlers are `extern "C"` fn pointers performing only an atomic
    // store; the sigaction struct is zeroed then fully initialized.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_sigaction = handle_usr1 as extern "C" fn(libc::c_int) as usize;
        libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
        sa.sa_sigaction = handle_term as extern "C" fn(libc::c_int) as usize;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

/// Lifecycle lines the tests grep for and the operator sees in the daemon log.
/// Plain stderr (not tracing) on purpose: the supervisor runs before/independent
/// of any tracing setup, and both the detached-daemon redirect and the test
/// harness capture stderr.
///
/// Each line is formatted first and written with ONE `eprint!` of a single
/// argument, so it reaches the file in one write(2). The daemon child inherits
/// this stderr (an O_APPEND log) and logs as soon as it is ready; `eprintln!`
/// with nested arguments issues a write per piece, and the child's output could
/// land between the pieces and split a lifecycle marker a reader matches
/// (`replacement child pid N ready; handoff complete`).
macro_rules! slog {
    ($($arg:tt)*) => {{
        let line = format!("throttle-supervisor: {}\n", format_args!($($arg)*));
        eprint!("{line}");
    }};
}

fn env_duration_ms(key: &str, default_ms: u64) -> Duration {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(Duration::from_millis(default_ms))
}

fn timeout_elapsed(started: Instant, timeout: Duration) -> bool {
    started.elapsed() >= timeout
}

// ---------------------------------------------------------------------------
// Daemon side: accepting inherited listen fds
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ActivationDescriptorLayout {
    listener_count: usize,
    ready_target: RawFd,
    ready_duplicate_min: RawFd,
}

impl ActivationDescriptorLayout {
    fn listener_slot(self, index: usize) -> Result<(RawFd, RawFd)> {
        ensure!(
            index < self.listener_count,
            "activation listener index {index} is outside count {}",
            self.listener_count
        );
        let offset = RawFd::try_from(index)
            .with_context(|| format!("activation listener index {index} exceeds RawFd"))?;
        let target = LISTEN_FD_BASE
            .checked_add(offset)
            .context("activation listener target descriptor overflow")?;
        let duplicate_min = DUP_BASE
            .checked_add(offset)
            .context("activation listener duplicate descriptor overflow")?;
        Ok((target, duplicate_min))
    }
}

/// Validate the complete descriptor layout before a caller binds, allocates,
/// adopts, or duplicates any descriptor. The maximum is a protocol bound, not
/// a platform-dependent truncation of an untrusted `usize`.
fn activation_descriptor_layout(listener_count: usize) -> Result<ActivationDescriptorLayout> {
    ensure!(
        listener_count > 0,
        "activation listener count must be positive"
    );
    ensure!(
        listener_count <= MAX_ACTIVATION_LISTENERS,
        "activation listener count {listener_count} exceeds the supported maximum {MAX_ACTIVATION_LISTENERS}"
    );
    let count_fd = RawFd::try_from(listener_count)
        .with_context(|| format!("activation listener count {listener_count} exceeds RawFd"))?;
    let ready_target = LISTEN_FD_BASE
        .checked_add(count_fd)
        .context("activation readiness target descriptor overflow")?;
    ensure!(
        ready_target < DUP_BASE,
        "activation readiness target {ready_target} overlaps duplicate sources at {DUP_BASE}"
    );
    let ready_duplicate_min = DUP_BASE
        .checked_add(count_fd)
        .context("activation readiness duplicate descriptor overflow")?;
    Ok(ActivationDescriptorLayout {
        listener_count,
        ready_target,
        ready_duplicate_min,
    })
}

fn parse_activation_layout(raw_count: &str) -> Result<Option<ActivationDescriptorLayout>> {
    let listener_count = raw_count
        .parse::<usize>()
        .with_context(|| format!("invalid {LISTEN_FDS_ENV} listener count"))?;
    if listener_count == 0 {
        return Ok(None);
    }
    activation_descriptor_layout(listener_count).map(Some)
}

fn activation_pid_matches(raw_pid: &str) -> Result<bool> {
    let parsed = raw_pid
        .trim()
        .parse::<u32>()
        .with_context(|| format!("invalid {LISTEN_PID_ENV} process id"))?;
    let intended = process_id_i32(parsed)
        .with_context(|| format!("{LISTEN_PID_ENV} process id is outside positive pid_t"))?;
    let current = process_id_i32(std::process::id())
        .context("current process id is outside positive pid_t")?;
    Ok(intended == current)
}

/// The inherited listen socket set, parsed from the systemd socket-activation
/// environment. `None` when the daemon was started plain (self-bind mode).
///
/// `LISTEN_PID` is honoured when present (real systemd sets it): fds addressed
/// to a different pid are ignored. Our own supervisor deliberately does NOT set
/// it — it cannot know the child's pid before spawn.
fn inherited_fds() -> Result<Option<Vec<(String, RawFd)>>> {
    let raw_count = match std::env::var(LISTEN_FDS_ENV) {
        Ok(raw_count) => raw_count,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("{LISTEN_FDS_ENV} listener count is not Unicode")
        }
    };
    let Some(layout) = parse_activation_layout(&raw_count)? else {
        return Ok(None);
    };
    match std::env::var(LISTEN_PID_ENV) {
        Ok(pid) if !activation_pid_matches(&pid)? => return Ok(None),
        Ok(_) | Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("{LISTEN_PID_ENV} process id is not Unicode")
        }
    }
    let raw_names = match std::env::var(LISTEN_FDNAMES_ENV) {
        Ok(raw_names) => raw_names,
        Err(std::env::VarError::NotPresent) => String::new(),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("{LISTEN_FDNAMES_ENV} descriptor names are not Unicode")
        }
    };
    let names: Vec<String> = raw_names.split(':').map(str::to_owned).collect();
    let inherited = (0..layout.listener_count)
        .map(|index| {
            let (fd, _) = layout.listener_slot(index)?;
            Ok((
                names
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| format!("fd{fd}")),
                fd,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(inherited))
}

/// True when this process was spawned with inherited listen fds — i.e. it is a
/// supervisor's handoff child rather than a self-binding daemon.
pub fn is_supervised_child() -> Result<bool> {
    inherited_fds().map(|fds| fds.is_some())
}

/// Mark one adopted activation descriptor close-on-exec. The daemon itself
/// keeps using the descriptor, but tools it later spawns must never inherit a
/// production listen socket (or keep the port alive after daemon replacement).
fn set_close_on_exec(fd: RawFd) -> Result<()> {
    // SAFETY: fcntl only reads/updates flags on the caller-supplied descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("cannot read descriptor flags for inherited fd {fd}"));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("cannot set close-on-exec on inherited fd {fd}"));
    }
    Ok(())
}

/// Create a readiness pipe whose two descriptors cannot leak across exec.
///
/// Linux exposes `pipe2(O_CLOEXEC)`; macOS does not. The supervisor is a
/// synchronous parent, so on other Unix targets it is safe to create the pipe
/// and harden both ends immediately with `fcntl` before any child is spawned.
fn create_close_on_exec_pipe() -> Result<(RawFd, RawFd)> {
    let mut fds: [RawFd; 2] = [0, 0];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let pipe_result = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let pipe_result = unsafe { libc::pipe(fds.as_mut_ptr()) };

    if pipe_result != 0 {
        return Err(std::io::Error::last_os_error()).context("readiness notify pipe");
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    for fd in fds {
        if let Err(error) = set_close_on_exec(fd) {
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err(error).context("mark readiness notify pipe close-on-exec");
        }
    }

    Ok((fds[0], fds[1]))
}

/// The listen socket named `name` (one of the names `planned_listeners`
/// emits), either adopted from the inherited set or bound fresh on `addr`.
/// When fds were inherited but carry no socket for `name`, that is a
/// supervisor/daemon contract violation and fails loudly — silently
/// double-binding would split the accept queue across two sockets.
pub async fn listener_for(name: &str, addr: &str) -> Result<tokio::net::TcpListener> {
    if let Some(fds) = inherited_fds()? {
        let Some((_, fd)) = fds.into_iter().find(|(n, _)| n == name) else {
            bail!("inherited listen set has no socket named '{name}' (LISTEN_FDNAMES mismatch)");
        };
        // SAFETY: the activator handed us ownership of this fd. Validate it is
        // a live descriptor before adopting so a protocol botch errors here
        // instead of corrupting an unrelated fd.
        set_close_on_exec(fd)
            .with_context(|| format!("inherited listen fd {fd} for '{name}' is invalid"))?;
        // SAFETY: validated open above, uniquely owned by this process, and
        // each name is consumed exactly once (the set has no duplicate names
        // by construction in `planned_listeners`).
        let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
        std_listener.set_nonblocking(true).with_context(|| {
            format!("cannot set inherited listen fd {fd} for '{name}' nonblocking")
        })?;
        return tokio::net::TcpListener::from_std(std_listener)
            .with_context(|| format!("cannot adopt inherited listen fd {fd} for '{name}'"));
    }
    tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot bind {addr} for {name}"))
}

/// Supervised-handoff readiness signal: one byte on the inherited pipe,
/// written once the process has spawned every server. No-op when the daemon
/// was not spawned by a supervisor.
///
/// The byte — not the HTTP probe — is the child-specific proof that this process
/// reached the serve loop. In the stop-first handoff only the replacement child
/// is alive when readiness runs; the HTTP probe then proves its control socket
/// answers after the process-specific byte.
pub fn notify_ready() -> bool {
    let Ok(raw_fd) = std::env::var(READY_FD_ENV) else {
        return true;
    };
    let Ok(raw_count) = std::env::var(LISTEN_FDS_ENV) else {
        return false;
    };
    let Ok(Some(layout)) = parse_activation_layout(&raw_count) else {
        return false;
    };
    let Ok(fd) = raw_fd.parse::<RawFd>() else {
        return false;
    };
    if fd != layout.ready_target {
        return false;
    }
    // All inherited listeners have been adopted before this point. Clear the
    // activation environment now so any child tool the daemon later spawns
    // cannot mistake itself for a socket-activated throttle process.
    std::env::remove_var(READY_FD_ENV);
    std::env::remove_var(LISTEN_FDS_ENV);
    std::env::remove_var(LISTEN_FDNAMES_ENV);
    std::env::remove_var(LISTEN_PID_ENV);
    #[cfg(debug_assertions)]
    {
        // TEST SABOTAGE SEAM (debug builds only — the spawn harness refuses
        // release builds): `<data-dir>/supervisor-ready.off` suppresses the
        // ready byte so the handoff test can prove a child that never becomes
        // ready makes the stop-first handoff fail honestly. Same convention as
        // the recorder's `recorder.off` switch.
        if crate::config::state_path()
            .parent()
            .is_some_and(|dir| dir.join("supervisor-ready.off").exists())
        {
            // SAFETY: this process owns the inherited readiness-pipe end.
            unsafe { libc::close(fd) };
            return false;
        }
    }
    // SAFETY: fd is the inherited pipe write end; the write is one byte, then
    // this process closes its copy so it cannot leak into later execs.
    unsafe {
        let written = libc::write(fd, b"R".as_ptr() as *const libc::c_void, 1);
        libc::close(fd);
        written == 1
    }
}

// ---------------------------------------------------------------------------
// Supervisor side: the planned socket set
// ---------------------------------------------------------------------------

/// The exact (name, host, port) set `edge_runtime::serve` will bind for
/// `config` serving on `host`, in a deterministic order. The supervisor binds
/// precisely this set and hands it down by name — a socket the daemon never
/// adopts would accept connections nothing serves (the names are the
/// LISTEN_FDNAMES tokens: pool names, `shannon-gateway`, `control`).
pub fn planned_listeners(config: &crate::config::Config, host: &str) -> Vec<(String, String, u16)> {
    use crate::provider::Provider;
    let mut out: Vec<(String, String, u16)> = Vec::new();
    let mut legacy: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut has_kimi = false;
    let mut has_muse_code = false;
    let mut has_zai = false;
    for account in &config.accounts {
        match account.provider {
            Provider::Anthropic
            | Provider::AnthropicApi
            | Provider::OpenAI
            | Provider::OpenAIApi => {}
            Provider::Kimi => has_kimi = true,
            // DeepSeek is a NATIVE pool listener (deepseek-integration D3/D4)
            // gated below on the shared `has_deepseek_listener()` predicate.
            // It must not fall into the legacy set, which would BOTH bind it
            // at `Provider::default_port()` instead of `[pools.deepseek]`
            // AND duplicate the native listener pushed below.
            Provider::DeepSeek => {}
            // Muse Code and Z.ai are NATIVE pool listeners on their own
            // `[pools.*]` ports; the legacy set would bind the matrix port
            // and ignore an operator's pool port.
            Provider::MuseCode => has_muse_code = true,
            Provider::Zai => has_zai = true,
            ref other => {
                legacy.insert(other.to_string());
            }
        }
    }
    if config.has_claude_listener() {
        out.push((
            "claude".to_owned(),
            host.to_owned(),
            config.pools.claude.port,
        ));
        // The Shannon gateway binds only alongside the Anthropic pool and only
        // when both halves of its bind address are configured (mirrors the
        // serve loop exactly).
        if let (Some(gateway_host), Some(gateway_port)) = (
            config.server.shannon_gateway_host.clone(),
            config.server.shannon_gateway_port,
        ) {
            out.push(("shannon-gateway".to_owned(), gateway_host, gateway_port));
        }
    }
    if config.has_codex_listener() {
        out.push(("codex".to_owned(), host.to_owned(), config.pools.codex.port));
    }
    if has_kimi {
        out.push(("kimi".to_owned(), host.to_owned(), config.pools.kimi.port));
    }
    if config.has_deepseek_listener() {
        out.push((
            "deepseek".to_owned(),
            host.to_owned(),
            config.pools.deepseek.port,
        ));
    }
    if has_muse_code {
        out.push((
            "muse-code".to_owned(),
            host.to_owned(),
            config.pools.muse_code.port,
        ));
    }
    if has_zai {
        out.push(("zai".to_owned(), host.to_owned(), config.pools.zai.port));
    }
    for provider in legacy {
        let port = Provider::from_str(&provider).default_port();
        out.push((provider, host.to_owned(), port));
    }
    out.push((
        "control".to_owned(),
        host.to_owned(),
        config.server.control_port,
    ));
    out
}

// ---------------------------------------------------------------------------
// Supervisor side: the run loop
// ---------------------------------------------------------------------------

/// Own the listen sockets and supervise daemon children until SIGTERM/SIGINT.
///
/// `exe` + `child_args` are how one daemon child is spawned
/// (`<exe> start --daemon …`); `config`/`host` decide the socket set.
/// Blocks forever; returns only on a clean shutdown.
pub fn run(
    exe: PathBuf,
    child_args: Vec<String>,
    config: &crate::config::Config,
    host: &str,
) -> Result<()> {
    install_signal_handlers();

    // DEF-504: a reserved-enabled deployment denies same-UID process-state
    // inspection of the supervisor too. Environ reads are a PTRACE_MODE_READ
    // check that Yama ptrace_scope does not govern at any level 0-3, so
    // dumpable=0 is the operative, Yama-independent denial; the daemon child
    // re-applies it for itself after exec (dumpable resets on execve).
    if config.reserved_capacity().enabled {
        throttle_base::deny_same_uid_process_state_inspection()
            .context("deny same-UID process-state inspection for reserved-capacity custody")?;
    }

    let planned = planned_listeners(config, host);
    if planned.is_empty() {
        bail!("no listeners planned — nothing to supervise");
    }
    // Validate before binding any port. A configuration outside the inherited
    // descriptor protocol must fail without acquiring partial socket state.
    let descriptor_layout = activation_descriptor_layout(planned.len())?;
    let mut listeners: Vec<(String, std::net::TcpListener)> = Vec::new();
    for (name, bind_host, port) in &planned {
        // A previous instance's orphan child may still be draining on these
        // ports (the `start` replace path SIGTERMs port holders moments
        // before). Retry briefly rather than fail the whole start on that race.
        let listener = bind_with_retry(bind_host, *port)
            .with_context(|| format!("supervisor cannot bind {bind_host}:{port} for '{name}'"))?;
        slog!("bound {bind_host}:{port} ({name})");
        listeners.push((name.clone(), listener));
    }

    // The pidfile names the SUPERVISOR under supervised mode: `stop`/`restart`/
    // the pre-flight kill must reach the process that can forward the signal to
    // the serving child (a handoff child's own pid is ephemeral and must never
    // land here — the daemon skips write_pid when LISTEN_FDS is present).
    let pid_path = crate::config::pid_path();
    crate::throttle_base::write_pid_locked();

    let control_port = config.server.control_port;
    let ready_timeout = env_duration_ms(READY_TIMEOUT_ENV, READY_TIMEOUT_DEFAULT_MS);
    let drain_timeout = env_duration_ms(DRAIN_TIMEOUT_ENV, DRAIN_TIMEOUT_DEFAULT_MS);

    let supervisor = Supervisor {
        exe,
        child_args,
        listeners,
        control_host: host.to_owned(),
        control_port,
        ready_timeout,
        drain_timeout,
        descriptor_layout,
    };

    let (mut child, mut ready_read) = supervisor.spawn_child()?;
    slog!("spawned daemon child pid {}", child.id());
    let mut spawned_at = Instant::now();
    // Crash-respawn backoff: resets once a child has lived a minute, doubles
    // per quick death, capped. The 100 ms slices keep SIGTERM responsive.
    let mut backoff = Duration::from_secs(1);
    const BACKOFF_CAP: Duration = Duration::from_secs(30);
    const STEADY_AFTER: Duration = Duration::from_secs(60);
    let mut handoff_error = None;

    loop {
        if let Some(status) = child.try_wait().context("try_wait on daemon child")? {
            // The readiness pipe of the dead child is useless now.
            unsafe { libc::close(ready_read) };
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                slog!("daemon child exited ({status}); supervisor shutting down");
                break;
            }
            let lived = spawned_at.elapsed();
            if lived >= STEADY_AFTER {
                backoff = Duration::from_secs(1);
            }
            slog!(
                "daemon child exited unexpectedly ({status}) after {lived:?}; respawning in {backoff:?}"
            );
            interruptible_sleep(backoff);
            backoff = (backoff * 2).min(BACKOFF_CAP);
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                break;
            }
            match supervisor.spawn_child() {
                Ok((new_child, new_ready)) => {
                    child = new_child;
                    ready_read = new_ready;
                    spawned_at = Instant::now();
                    slog!("respawned daemon child pid {}", child.id());
                }
                Err(e) => {
                    slog!("respawn failed: {e:#}; retrying with backoff");
                    // Keep the (reaped) child handle; the loop's try_wait on an
                    // exited child re-enters this arm after another backoff.
                    interruptible_sleep(backoff);
                }
            }
            continue;
        }

        if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            slog!(
                "shutdown requested — forwarding SIGTERM to daemon child pid {}",
                child.id()
            );
            signal_child(&child, libc::SIGTERM);
            if !wait_child_exit(&mut child, drain_timeout) {
                slog!("daemon child did not exit within {drain_timeout:?}; SIGKILL");
                let _ = child.kill();
                let _ = child.wait();
            }
            break;
        }

        if HANDOFF_REQUESTED.swap(false, Ordering::SeqCst) {
            slog!("handoff requested (SIGUSR1)");
            match supervisor.handoff(child, ready_read) {
                Ok((new_child, new_ready)) => {
                    child = new_child;
                    ready_read = new_ready;
                    spawned_at = Instant::now();
                }
                Err(error) => {
                    slog!("handoff failed after old child stopped: {error:#}");
                    handoff_error = Some(error);
                    break;
                }
            }
        }

        std::thread::sleep(Duration::from_millis(50));
    }

    // Only remove the pidfile if it still names US — never clobber a
    // successor's record.
    if std::fs::read_to_string(&pid_path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        == Some(std::process::id())
    {
        let _ = std::fs::remove_file(&pid_path);
    }
    match handoff_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Internal background launch marker; service-manager foreground launches do
/// not set it. The inner supervisor removes it before exec to avoid recursion.
pub fn guard_requested() -> bool {
    std::env::var(SUPERVISOR_GUARD_ENV).ok().as_deref() == Some("1")
}

/// Stable inode beside the classic pidfile. Its contents are not authority:
/// the crash-released POSIX write lock supplies the guardian's live PID.
/// Never unlink it: concurrent start/stop must keep using the same inode.
fn guardian_lock_path() -> PathBuf {
    crate::config::pid_path().with_extension("guardian.lock")
}

fn open_guardian_lock_at(path: &std::path::Path, create: bool) -> Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if create {
        std::fs::create_dir_all(path.parent().context("guardian lock has no parent")?)?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "guardian lock must be a private, owned regular file with one link"
    );
    Ok(file)
}

fn guardian_lock_request() -> libc::flock {
    libc::flock {
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
        l_start: 0,
        l_len: 0,
        l_pid: 0,
    }
}

/// Discover only this installation's guardian, including while it has no
/// child/pidfile during backoff. Callers still verify the product process shape
/// before signalling. An unreadable/unsafe lock is an error, not no owner.
pub fn guardian_pid() -> Result<Option<u32>> {
    guardian_pid_at(&guardian_lock_path())
}

fn guardian_pid_at(path: &std::path::Path) -> Result<Option<u32>> {
    let file = match open_guardian_lock_at(path, false) {
        Ok(file) => file,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error),
    };
    let mut probe = guardian_lock_request();
    // SAFETY: the descriptor and flock are live; F_GETLK only queries ownership.
    ensure!(
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut probe) } == 0,
        "cannot inspect guardian lock: {}",
        std::io::Error::last_os_error()
    );
    Ok((probe.l_type != libc::F_UNLCK as libc::c_short)
        .then(|| u32::try_from(probe.l_pid).ok().filter(|pid| *pid > 0))
        .flatten())
}

/// Leave time for the socket owner to reap its daemon at its configured drain
/// deadline before a CLI/guardian escalates. Plain foreground daemons retain
/// the existing three-second CLI grace.
pub fn daemon_drain_timeout() -> Duration {
    env_duration_ms(DRAIN_TIMEOUT_ENV, DRAIN_TIMEOUT_DEFAULT_MS)
}

pub fn shutdown_grace() -> Duration {
    daemon_drain_timeout().saturating_add(Duration::from_secs(2))
}

/// Portable outer recovery owner for background starts. The one locked
/// guardian inode prevents duplicate retry loops. Only its direct, unreaped
/// supervisor child is signalled. Listener/pidfile authority stays with that
/// child; a surviving daemon is never killed to make a replacement bind.
pub fn run_guarded(
    exe: PathBuf,
    supervisor_args: Vec<String>,
    config: &crate::config::Config,
    host: &str,
) -> Result<()> {
    install_signal_handlers();
    if config.reserved_capacity().enabled {
        throttle_base::deny_same_uid_process_state_inspection()
            .context("deny same-UID process-state inspection for guardian custody")?;
    }
    run_guarded_at(
        exe,
        supervisor_args,
        guardian_lock_path(),
        Some(GuardianHealth {
            host: host.to_owned(),
            port: config.server.control_port,
        }),
        &SHUTDOWN_REQUESTED,
        &HANDOFF_REQUESTED,
    )
}

#[derive(Clone, Debug)]
struct GuardianHealth {
    host: String,
    port: u16,
}

/// Run the guardian with explicit custody and health inputs. Production always
/// uses [`run_guarded`] so the stable product-root lock and configured control
/// endpoint are selected. Tests pass a temporary sibling lock and no health
/// target, which keeps the live operator state completely out of unit tests.
fn run_guarded_at(
    exe: PathBuf,
    supervisor_args: Vec<String>,
    lock_path: PathBuf,
    health: Option<GuardianHealth>,
    shutdown: &AtomicBool,
    handoff: &AtomicBool,
) -> Result<()> {
    let owner = open_guardian_lock_at(&lock_path, true)?;
    let lock = guardian_lock_request();
    // SAFETY: nonblocking process-associated lock; the File lives for the loop
    // and is close-on-exec, so no child can retain this guardian's ownership.
    if unsafe { libc::fcntl(owner.as_raw_fd(), libc::F_SETLK, &lock) } != 0 {
        let error = std::io::Error::last_os_error();
        if error
            .raw_os_error()
            .is_some_and(|code| code == libc::EACCES || code == libc::EAGAIN)
        {
            slog!("guardian already owns this installation; duplicate launch exits");
            return Ok(());
        }
        return Err(error).context("acquire guardian lock");
    }
    let mut backoff = Duration::from_secs(1);
    let mut first = true;
    loop {
        if !first {
            slog!("guardian retry in {backoff:?}");
            sleep_until_shutdown(backoff, shutdown);
            backoff = (backoff * 2).min(GUARD_BACKOFF_CAP);
        }
        first = false;
        if shutdown.load(Ordering::SeqCst) {
            return Ok(());
        }
        if !wait_for_orphan_health(health.as_ref(), shutdown) {
            return Ok(());
        }
        let mut child = match spawn_guarded_supervisor(&exe, &supervisor_args) {
            Ok(child) => child,
            Err(error) => {
                slog!("guardian spawn failed: {error:#}");
                continue;
            }
        };
        slog!(
            "guardian spawned socket-owning supervisor pid {}",
            child.id()
        );
        let spawned_at = Instant::now();
        loop {
            // Shutdown wins over observing a child crash. Explicit CLI stop
            // signals this lock owner BEFORE signalling or killing its child.
            if shutdown.load(Ordering::SeqCst) {
                stop_guarded_child(&mut child);
                slog!("guardian shutdown complete");
                return Ok(());
            }
            if let Some(status) = child.try_wait().context("wait on guarded supervisor")? {
                if supervisor_exit_is_intentional(status) {
                    slog!("socket-owning supervisor exited intentionally ({status})");
                    return Ok(());
                }
                slog!("socket-owning supervisor exited unexpectedly ({status})");
                if spawned_at.elapsed() >= GUARD_STEADY_AFTER {
                    backoff = Duration::from_secs(1);
                }
                break;
            }
            if handoff.swap(false, Ordering::SeqCst) {
                signal_child(&child, libc::SIGUSR1);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Wait for a detached daemon child that outlived its socket-owning supervisor.
/// A healthy response from this build means the orphan still owns the serving
/// sockets, so rebinding is deferred until the response disappears. A healthy
/// response from another build (or an unverifiable response) defers recovery
/// too: fail closed without spawning or signalling the occupant, but keep
/// polling so temporary uncertainty never discards the recovery owner.
/// `None` is used only by the isolated guardian unit test.
fn wait_for_orphan_health(health: Option<&GuardianHealth>, shutdown: &AtomicBool) -> bool {
    let Some(health) = health else {
        return !shutdown.load(Ordering::SeqCst);
    };
    let mut previous = None;
    while !shutdown.load(Ordering::SeqCst) {
        let verdict =
            control_health_verdict(&health.host, health.port, crate::provenance::BUILD_COMMIT);
        if verdict == HealthVerdict::Unreachable {
            return !shutdown.load(Ordering::SeqCst);
        }
        if previous != Some(verdict) {
            match verdict {
                HealthVerdict::Ours => {
                    slog!("detached daemon remains healthy; waiting before rebinding")
                }
                HealthVerdict::Foreign => slog!(
                    "control endpoint is foreign or unverifiable; leaving it untouched and waiting"
                ),
                HealthVerdict::Unreachable => unreachable!(),
            }
            previous = Some(verdict);
        }
        // A read timeout also yields Foreign. Keep the recovery owner alive:
        // health uncertainty permits neither takeover nor permanent abandonment.
        sleep_until_shutdown(Duration::from_secs(1), shutdown);
    }
    false
}

fn spawn_guarded_supervisor(exe: &std::path::Path, supervisor_args: &[String]) -> Result<Child> {
    use std::os::unix::process::CommandExt;
    // Share the CLI replacement constructor with the service fallback; the
    // hidden socket owner keeps the operator environment/custody contract.
    let mut command = crate::cli::guardian_replacement_command(exe);
    command
        .args(supervisor_args)
        .env_remove(SUPERVISOR_GUARD_ENV)
        .env_remove(LISTEN_FDS_ENV)
        .env_remove(LISTEN_FDNAMES_ENV)
        .env_remove(LISTEN_PID_ENV)
        .env_remove(READY_FD_ENV)
        .stdin(Stdio::null());
    // SAFETY: setsid is async-signal-safe; no allocation or locks after fork.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    command
        .spawn()
        .context("spawn guarded socket-owning supervisor")
}

fn supervisor_exit_is_intentional(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt;
    status
        .signal()
        .is_some_and(|signal| signal == libc::SIGTERM || signal == libc::SIGINT)
        || status.success()
}

fn stop_guarded_child(child: &mut Child) {
    if child.try_wait().ok().flatten().is_some() {
        return;
    }
    signal_child(child, libc::SIGTERM);
    if !wait_child_exit(child, shutdown_grace()) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn bind_with_retry(host: &str, port: u16) -> Result<std::net::TcpListener> {
    let mut last_err = None;
    for attempt in 0..5 {
        match std::net::TcpListener::bind((host, port)) {
            Ok(listener) => return Ok(listener),
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    std::thread::sleep(Duration::from_millis(400));
                }
            }
        }
    }
    Err(last_err
        .expect("bind_with_retry records its last error")
        .into())
}

fn interruptible_sleep(duration: Duration) {
    sleep_until_shutdown(duration, &SHUTDOWN_REQUESTED);
}

fn sleep_until_shutdown(duration: Duration, shutdown: &AtomicBool) {
    let started = Instant::now();
    while !timeout_elapsed(started, duration) {
        if shutdown.load(Ordering::SeqCst) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn signal_child(child: &Child, sig: libc::c_int) {
    // SAFETY: kill(2) on a live-or-zombie child pid; errors (already gone)
    // are irrelevant to the caller.
    if let Some(pid) = process_id_i32(child.id()) {
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

fn process_id_i32(pid: u32) -> Option<libc::pid_t> {
    if pid == 0 {
        None
    } else {
        libc::pid_t::try_from(pid).ok()
    }
}

/// Poll `try_wait` until the child exits or `timeout` elapses.
fn wait_child_exit(child: &mut Child, timeout: Duration) -> bool {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                if timeout_elapsed(started, timeout) {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => return false,
        }
    }
}

/// Connect address corresponding to a configured bind host. Wildcard binds are
/// not connectable destinations, so map only those to their loopback family;
/// every exact address/hostname remains exact.
pub fn health_probe_host(bind_host: &str) -> &str {
    match bind_host {
        "0.0.0.0" => "127.0.0.1",
        "::" | "[::]" => "::1",
        other => other,
    }
}

/// Result of probing a listener that is expected to be owned by this build.
///
/// A successful HTTP response from another release is deliberately distinct
/// from an unreachable socket: both are unsafe to take over, but the former
/// tells the caller that a live foreign daemon is serving the configured port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthVerdict {
    /// The listener answered `/health` with the expected build commit.
    Ours,
    /// A process answered, but it was not the expected Throttle build.
    Foreign,
    /// No trustworthy HTTP health response was obtained.
    Unreachable,
}

/// Probe `/health` and verify the serving build identity.
///
/// This is intentionally synchronous: it runs before the async runtime during
/// start preflight and is also used by the socket-owning supervisor. A 200
/// response alone is not ownership evidence; the exact build commit must
/// match. The response body is bounded so a foreign listener cannot make
/// preflight retain an unbounded allocation.
pub fn control_health_verdict(
    control_host: &str,
    control_port: u16,
    expected_commit: &str,
) -> HealthVerdict {
    use std::io::{Read as _, Write as _};
    use std::net::ToSocketAddrs as _;
    const MAX_HEALTH_BYTES: usize = 64 * 1024;

    let probe_host = health_probe_host(control_host);
    let Ok(addrs) = (probe_host, control_port).to_socket_addrs() else {
        return HealthVerdict::Unreachable;
    };
    let Some(mut stream) = addrs.into_iter().find_map(|addr| {
        std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()
    }) else {
        return HealthVerdict::Unreachable;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    if stream
        .write_all(b"GET /health HTTP/1.0\r\nHost: throttle.local\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return HealthVerdict::Foreign;
    }
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > MAX_HEALTH_BYTES {
                    return HealthVerdict::Foreign;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(_) => return HealthVerdict::Foreign,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return HealthVerdict::Foreign;
    };
    if !head
        .lines()
        .next()
        .is_some_and(|line| line.contains(" 200 "))
    {
        return HealthVerdict::Foreign;
    }
    let Ok(payload) = serde_json::from_str::<serde_json::Value>(body) else {
        return HealthVerdict::Foreign;
    };
    if payload.get("status").and_then(serde_json::Value::as_str) != Some("ok") {
        return HealthVerdict::Foreign;
    }
    if payload.get("commit").and_then(serde_json::Value::as_str) == Some(expected_commit) {
        HealthVerdict::Ours
    } else {
        HealthVerdict::Foreign
    }
}

/// One blocking `/health` probe against the configured control listener over
/// std sockets. Shared with `main.rs::daemon_healthy` so start idempotency and
/// supervisor handoff cannot disagree about which daemon is healthy.
pub fn control_health_ok(control_host: &str, control_port: u16) -> bool {
    matches!(
        control_health_verdict(control_host, control_port, crate::provenance::BUILD_COMMIT),
        HealthVerdict::Ours
    )
}

struct Supervisor {
    exe: PathBuf,
    child_args: Vec<String>,
    /// Owned listen sockets, in LISTEN_FDNAMES order.
    listeners: Vec<(String, std::net::TcpListener)>,
    control_host: String,
    control_port: u16,
    ready_timeout: Duration,
    drain_timeout: Duration,
    descriptor_layout: ActivationDescriptorLayout,
}

impl Supervisor {
    /// Spawn one daemon child with the listen fds at 3..3+N and the readiness
    /// pipe's write end at 3+N. Returns the child and the pipe's read end.
    fn spawn_child(&self) -> Result<(Child, RawFd)> {
        ensure!(
            self.listeners.len() == self.descriptor_layout.listener_count,
            "supervisor listener set changed after descriptor-layout validation"
        );
        let listener_slots = (0..self.listeners.len())
            .map(|index| self.descriptor_layout.listener_slot(index))
            .collect::<Result<Vec<_>>>()?;
        let (ready_read, ready_write) = create_close_on_exec_pipe()?;

        // Dup every hand-down fd into the high range first (see DUP_BASE).
        let mut dups: Vec<(RawFd, RawFd)> = Vec::new(); // (high source, child target)
        for ((_, listener), (target, duplicate_min)) in self.listeners.iter().zip(listener_slots) {
            // SAFETY: F_DUPFD_CLOEXEC on a live listener fd.
            let high =
                unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_DUPFD_CLOEXEC, duplicate_min) };
            if high < 0 {
                unsafe { libc::close(ready_read) };
                unsafe { libc::close(ready_write) };
                for (dup, _) in &dups {
                    unsafe { libc::close(*dup) };
                }
                return Err(std::io::Error::last_os_error())
                    .context("fcntl(F_DUPFD_CLOEXEC) on listen socket");
            }
            dups.push((high, target));
        }
        let ready_target = self.descriptor_layout.ready_target;
        // SAFETY: F_DUPFD_CLOEXEC on the live pipe write end.
        let ready_high = unsafe {
            libc::fcntl(
                ready_write,
                libc::F_DUPFD_CLOEXEC,
                self.descriptor_layout.ready_duplicate_min,
            )
        };
        unsafe { libc::close(ready_write) };
        if ready_high < 0 {
            unsafe { libc::close(ready_read) };
            for (dup, _) in &dups {
                unsafe { libc::close(*dup) };
            }
            return Err(std::io::Error::last_os_error())
                .context("fcntl(F_DUPFD_CLOEXEC) on readiness pipe");
        }
        dups.push((ready_high, ready_target));

        let names = self
            .listeners
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(":");
        // Replacement-daemon handoff: the supervisor's direct daemon spawn.
        // It preserves the operator environment for service variables and
        // generic overflow env sources; reserved credentials are file-custody
        // and never travel via the environment. RC11 allows this one named
        // constructor call and no ordinary child.
        let mut cmd = throttle_base::replacement_daemon_command(&self.exe);
        cmd.args(&self.child_args)
            .env(LISTEN_FDS_ENV, self.listeners.len().to_string())
            .env(LISTEN_FDNAMES_ENV, names)
            // A supervisor launched by a real systemd unit may itself carry a
            // LISTEN_PID addressed to the parent. Never leak that stale pid to
            // our child: our activation contract deliberately omits LISTEN_PID
            // because Command cannot know the child pid before spawn.
            .env_remove(LISTEN_PID_ENV)
            .env(READY_FD_ENV, ready_target.to_string())
            .stdin(Stdio::null());
        // stdout/stderr inherit the supervisor's — the detached-daemon
        // redirect (or the test harness) already points them at the log.
        {
            use std::os::unix::process::CommandExt;
            let moves = dups.clone();
            // SAFETY: pre_exec performs only async-signal-safe syscalls
            // (setsid, dup2) on captured integers. No allocation, no locking.
            // Sources are all >= DUP_BASE and targets all < DUP_BASE, so no
            // dup2 can clobber a later source.
            unsafe {
                cmd.pre_exec(move || {
                    // Own session: a dying supervisor must never take its
                    // children down via process-group signals, and a group
                    // signal aimed at a child must not reach the supervisor.
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    for (from, to) in &moves {
                        if libc::dup2(*from, *to) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
        }
        let spawn_result = cmd.spawn();
        // The parent's high dups have done their job either way.
        for (dup, _) in &dups {
            unsafe { libc::close(*dup) };
        }
        match spawn_result {
            Ok(child) => Ok((child, ready_read)),
            Err(e) => {
                unsafe { libc::close(ready_read) };
                Err(e).context("spawn daemon child")
            }
        }
    }

    /// The readiness gate: (1) the child's own ready byte — proof THIS process
    /// reached the serve loop — then (2) a `/health` 200 on the control port.
    /// Any exit, pipe EOF without a byte, or timeout is a failure.
    fn wait_ready(&self, child: &mut Child, ready_read: RawFd) -> bool {
        let started = Instant::now();
        // Phase 1: the ready byte.
        let got_byte = loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    slog!("new child exited during readiness ({status})");
                    break false;
                }
                Ok(None) => {}
                Err(_) => break false,
            }
            if timeout_elapsed(started, self.ready_timeout) {
                slog!(
                    "new child sent no ready byte within {:?}",
                    self.ready_timeout
                );
                break false;
            }
            let mut pfd = libc::pollfd {
                fd: ready_read,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll on a live fd with a valid pollfd.
            let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break false;
            }
            if rc == 0 {
                continue;
            }
            if pfd.revents & libc::POLLIN != 0 {
                let mut buf = [0u8; 1];
                // SAFETY: read of at most one byte into a live buffer.
                let n = unsafe { libc::read(ready_read, buf.as_mut_ptr() as *mut libc::c_void, 1) };
                if n == 1 {
                    break true;
                }
                // EOF or error without a byte: this child can never signal.
                break false;
            }
            if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                break false;
            }
        };
        if !got_byte {
            return false;
        }
        // Phase 2: the control plane actually answers.
        loop {
            if control_health_ok(&self.control_host, self.control_port) {
                return true;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    slog!("new child exited after ready byte, before /health ({status})");
                    return false;
                }
                Ok(None) => {}
                Err(_) => return false,
            }
            if timeout_elapsed(started, self.ready_timeout) {
                slog!("new child ready byte seen but /health never answered within budget");
                return false;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    /// Replace `old` without ever overlapping daemon processes or their durable
    /// writers. The supervisor-owned listeners stay bound while `old` drains,
    /// but the replacement is not spawned until `old` has been fully reaped.
    ///
    /// A spawn/readiness failure is necessarily an outage: there is no old child
    /// left to fall back to. The error is returned so [`run`] removes its pidfile
    /// and exits non-zero instead of logging a false "old keeps serving" claim.
    fn handoff(&self, mut old: Child, old_ready: RawFd) -> Result<(Child, RawFd)> {
        let old_pid = old.id();
        slog!(
            "stopping old child pid {} before spawning replacement (writers must not overlap)",
            old_pid
        );
        signal_child(&old, libc::SIGTERM);
        if !wait_child_exit(&mut old, self.drain_timeout) {
            // THE Z1 SEAM: today's graceful shutdown waits on in-flight
            // connections unboundedly; Z1's bounded drain makes this kill
            // unreachable for well-behaved drains.
            slog!(
                "old child did not drain within {:?}; SIGKILL (Z1 bounded drain will make this a clean exit)",
                self.drain_timeout
            );
            let _ = old.kill();
            let _ = old.wait();
        }
        unsafe { libc::close(old_ready) };
        slog!(
            "old child pid {} fully stopped and reaped; spawning replacement",
            old_pid
        );

        let (mut new_child, new_ready) = self
            .spawn_child()
            .context("could not spawn replacement after old child stopped")?;
        slog!("spawned replacement child pid {}", new_child.id());
        if !self.wait_ready(&mut new_child, new_ready) {
            unsafe { libc::close(new_ready) };
            let replacement_pid = new_child.id();
            let _ = new_child.kill();
            let _ = new_child.wait();
            bail!(
                "replacement child pid {} failed readiness after old child pid {} was stopped",
                replacement_pid,
                old_pid
            );
        }
        slog!(
            "replacement child pid {} ready; handoff complete",
            new_child.id()
        );
        Ok((new_child, new_ready))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_signals_refuse_pid_outside_signed_kernel_authority() {
        assert_eq!(process_id_i32(0), None);
        assert_eq!(process_id_i32(i32::MAX as u32), Some(i32::MAX));
        assert_eq!(process_id_i32(i32::MAX as u32 + 1), None);

        assert!(activation_pid_matches("0").is_err());
        assert!(activation_pid_matches(&(i32::MAX as u32 + 1).to_string()).is_err());
        assert!(activation_pid_matches("not-a-pid").is_err());

        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            production.contains("let intended = process_id_i32(parsed)")
                && production.contains("let current = process_id_i32(std::process::id())")
                && production.contains("if let Some(pid) = process_id_i32(child.id()) {")
                && production.contains("libc::kill(pid, sig)")
                && !production.contains("child.id() as i32")
                && !production.contains("parsed as i32")
        }

        let source = include_str!("supervisor.rs");
        assert!(contract(source));
        for (needle, sabotage) in [
            (
                "let intended = process_id_i32(parsed)",
                "let intended = Some(parsed as i32)",
            ),
            (
                "if let Some(pid) = process_id_i32(child.id()) {",
                "if let Some(pid) = Some(child.id() as i32) {",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, source,
                "supervisor pid sabotage missing: {needle}"
            );
            assert!(
                !contract(&sabotaged),
                "bypassing a real supervisor pid boundary must turn the detector red: {needle}"
            );
        }
    }

    #[test]
    fn configured_timeout_does_not_require_an_unrepresentable_deadline() {
        assert!(!timeout_elapsed(
            Instant::now(),
            Duration::from_millis(u64::MAX),
        ));

        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            production.contains("while !timeout_elapsed(started, duration)")
                && production.contains("if timeout_elapsed(started, timeout)")
                && production
                    .matches("timeout_elapsed(started, self.ready_timeout)")
                    .count()
                    == 2
                && !production.contains("Instant::now() +")
        }

        let source = include_str!("supervisor.rs");
        assert!(contract(source));
        let sabotaged = source.replacen(
            "if timeout_elapsed(started, timeout)",
            "if Instant::now() >= started + timeout",
            1,
        );
        assert_ne!(sabotaged, source, "deadline sabotage premise is present");
        assert!(
            !contract(&sabotaged),
            "unchecked configured timeout addition must turn the detector red"
        );
    }

    #[test]
    fn guardian_exit_policy_distinguishes_crash_from_requested_stop() {
        use std::os::unix::process::ExitStatusExt;
        for raw in [0, libc::SIGTERM, libc::SIGINT] {
            assert!(supervisor_exit_is_intentional(
                std::process::ExitStatus::from_raw(raw)
            ));
        }
        for raw in [1 << 8, 42 << 8, libc::SIGKILL, libc::SIGSEGV] {
            assert!(!supervisor_exit_is_intentional(
                std::process::ExitStatus::from_raw(raw)
            ));
        }
    }

    #[test]
    fn guardian_retries_failed_child_and_stops_after_clean_recovery() {
        let root = tempfile::tempdir().unwrap();
        let marker = root.path().join("attempts");
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let stop = shutdown.clone();
        let lock_path = root.path().join("throttle.guardian.lock");
        let args = vec![
            "-c".into(),
            "if [ ! -e \"$1\" ]; then echo failed > \"$1\"; exit 42; fi; echo recovered >> \"$1\""
                .into(),
            "guardian-test".into(),
            marker.display().to_string(),
        ];
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            tx.send(run_guarded_at(
                PathBuf::from("/bin/sh"),
                args,
                lock_path,
                None,
                &stop,
                &AtomicBool::new(false),
            ))
            .unwrap();
        });
        let result = rx.recv_timeout(Duration::from_secs(10));
        shutdown.store(true, Ordering::SeqCst);
        worker.join().unwrap();
        result
            .expect("guardian must finish on the clean second exit")
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(marker).unwrap(),
            "failed\nrecovered\n"
        );
        assert!(
            root.path().join("throttle.guardian.lock").is_file(),
            "lock inode stays persistent"
        );
    }

    #[test]
    fn guardian_lock_excludes_duplicates_and_is_released_on_exit() {
        const TEST_PATH: &str = "THROTTLE_GUARDIAN_TEST_LOCK";
        const TEST_PID: &str = "THROTTLE_GUARDIAN_TEST_OWNER";
        if let Some(path) = std::env::var_os(TEST_PATH) {
            let path = PathBuf::from(path);
            let expected = std::env::var(TEST_PID).unwrap().parse::<u32>().unwrap();
            assert_eq!(
                guardian_pid_at(&path).unwrap(),
                (expected != 0).then_some(expected)
            );
            if expected != 0 {
                // Bypassing the production lock acquisition would spawn this
                // child and create the independent forbidden-effect witness.
                let marker = path.with_extension("duplicate-started");
                let shutdown = AtomicBool::new(false);
                let file = open_guardian_lock_at(&path, true).unwrap();
                let lock = guardian_lock_request();
                assert_ne!(
                    unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &lock) },
                    0
                );
                run_guarded_at(
                    PathBuf::from("/bin/sh"),
                    vec![
                        "-c".into(),
                        "echo duplicate > \"$1\"".into(),
                        "guardian-test".into(),
                        marker.display().to_string(),
                    ],
                    path,
                    None,
                    &shutdown,
                    &AtomicBool::new(false),
                )
                .unwrap();
                assert!(!marker.exists(), "a duplicate guardian must never spawn");
            }
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("throttle.guardian.lock");
        let owner = open_guardian_lock_at(&path, true).unwrap();
        let lock = guardian_lock_request();
        assert_eq!(
            unsafe { libc::fcntl(owner.as_raw_fd(), libc::F_SETLK, &lock) },
            0
        );
        let probe = |expected: u32| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "supervisor::tests::guardian_lock_excludes_duplicates_and_is_released_on_exit",
                ])
                .env(TEST_PATH, &path)
                .env(TEST_PID, expected.to_string())
                .output()
                .unwrap()
        };
        let held = probe(std::process::id());
        assert!(
            held.status.success(),
            "{}",
            String::from_utf8_lossy(&held.stderr)
        );
        drop(owner);
        let released = probe(0);
        assert!(
            released.status.success(),
            "{}",
            String::from_utf8_lossy(&released.stderr)
        );
        assert!(path.exists());
    }

    #[test]
    fn guardian_preserves_live_health_and_recovers_after_listener_disappears() {
        assert_guardian_waits_for_listener(crate::provenance::BUILD_COMMIT);
    }

    #[test]
    fn guardian_refuses_foreign_listener_until_it_disappears() {
        assert_guardian_waits_for_listener("foreign-build");
    }

    fn assert_guardian_waits_for_listener(commit: &str) {
        use std::io::{BufRead as _, Write as _};
        let root = tempfile::tempdir().unwrap();
        let marker = root.path().join("replacement-started");
        let lock_path = root.path().join("throttle.guardian.lock");
        let args = vec![
            "-c".into(),
            "echo recovered > \"$1\"".into(),
            "guardian-test".into(),
            marker.display().to_string(),
        ];
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let health = GuardianHealth {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let stop = shutdown.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            tx.send(run_guarded_at(
                PathBuf::from("/bin/sh"),
                args,
                lock_path,
                Some(health),
                &stop,
                &AtomicBool::new(false),
            ))
            .unwrap();
        });
        // Observe two actual probes. Returning on the first healthy/foreign
        // response would close rx and fail before a second probe can arrive.
        let started = Instant::now();
        let mut probes = 0;
        while probes < 2 && started.elapsed() < Duration::from_secs(10) {
            assert!(matches!(
                rx.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            ));
            assert!(
                !marker.exists(),
                "an occupied endpoint cannot authorize a spawn"
            );
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut request = String::new();
                    let mut reader = std::io::BufReader::new(&mut stream);
                    while !request.ends_with("\r\n\r\n") {
                        assert!(reader.read_line(&mut request).unwrap() > 0);
                        assert!(
                            request.len() <= 1024,
                            "health request exceeds fixture bound"
                        );
                    }
                    assert!(request.starts_with("GET /health HTTP/1.0\r\n"));
                    let body = serde_json::json!({"status": "ok", "commit": commit}).to_string();
                    write!(
                        stream,
                        "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap();
                    probes += 1;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(error) => panic!("{error}"),
            }
        }
        drop(listener);
        let result = rx.recv_timeout(Duration::from_secs(5));
        shutdown.store(true, Ordering::SeqCst);
        worker.join().unwrap();
        assert_eq!(probes, 2);
        result
            .expect("guardian must recover after the listener disappears")
            .unwrap();
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "recovered\n");
    }

    #[test]
    fn inherited_fds_absent_without_env() {
        // The test process itself has no LISTEN_FDS — plain self-bind mode.
        assert!(inherited_fds().unwrap().is_none());
        assert!(!is_supervised_child().unwrap());
    }

    #[test]
    fn activation_descriptor_count_accepts_exact_bound_and_refuses_limit_plus_one() {
        assert_eq!(parse_activation_layout("0").unwrap(), None);
        assert!(parse_activation_layout("not-a-count").is_err());

        let layout = activation_descriptor_layout(MAX_ACTIVATION_LISTENERS)
            .expect("the documented exact descriptor bound is accepted");
        assert_eq!(layout.listener_count, 60);
        assert_eq!(layout.listener_slot(0).unwrap(), (3, 64));
        assert_eq!(layout.listener_slot(59).unwrap(), (62, 123));
        assert_eq!(layout.ready_target, 63);
        assert_eq!(layout.ready_duplicate_min, 124);
        assert!(layout.listener_slot(60).is_err());

        assert!(activation_descriptor_layout(MAX_ACTIVATION_LISTENERS + 1).is_err());
        assert!(activation_descriptor_layout(usize::MAX).is_err());
        assert!(parse_activation_layout(&(MAX_ACTIVATION_LISTENERS + 1).to_string()).is_err());
    }

    #[test]
    fn activation_descriptor_sources_cannot_restore_raw_casts_or_fail_open_parsing() {
        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            production.contains("fn inherited_fds() -> Result<Option<Vec<(String, RawFd)>>>")
                && production.contains("let Some(layout) = parse_activation_layout(&raw_count)?")
                && production.contains(
                    "let descriptor_layout = activation_descriptor_layout(planned.len())?;",
                )
                && production.contains("self.descriptor_layout.listener_slot(index)")
                && production.contains("if fd != layout.ready_target")
                && !production.contains("i as RawFd")
                && !production.contains("index as RawFd")
                && !production.contains("self.listeners.len() as RawFd")
        }

        let source = include_str!("supervisor.rs");
        assert!(contract(source));

        let cast_sabotage = source.replacen(
            "let (fd, _) = layout.listener_slot(index)?;",
            "let fd = LISTEN_FD_BASE + index as RawFd;",
            1,
        );
        assert_ne!(cast_sabotage, source, "raw-cast sabotage premise exists");
        assert!(
            !contract(&cast_sabotage),
            "restoring the inherited-fd cast must turn the detector red"
        );

        let fail_open_sabotage = source.replacen(
            "fn inherited_fds() -> Result<Option<Vec<(String, RawFd)>>>",
            "fn inherited_fds() -> Option<Vec<(String, RawFd)>>",
            1,
        );
        assert_ne!(
            fail_open_sabotage, source,
            "fail-open parser sabotage premise exists"
        );
        assert!(
            !contract(&fail_open_sabotage),
            "collapsing invalid activation into absence must turn the detector red"
        );
    }

    #[test]
    fn adopted_descriptors_are_marked_close_on_exec() {
        let mut fds = [0; 2];
        // Start without CLOEXEC so the test proves the helper changes the bit.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let fd = fds[0];
        let before = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(before >= 0);
        assert_eq!(before & libc::FD_CLOEXEC, 0);

        set_close_on_exec(fd).expect("activation descriptor is hardened");
        let after = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_ne!(after & libc::FD_CLOEXEC, 0);

        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn readiness_pipe_marks_both_ends_close_on_exec() {
        let (read_fd, write_fd) = create_close_on_exec_pipe().expect("create readiness pipe");
        for fd in [read_fd, write_fd] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0, "read descriptor flags for fd {fd}");
            assert_ne!(
                flags & libc::FD_CLOEXEC,
                0,
                "readiness descriptor {fd} must be close-on-exec"
            );
        }
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
    }

    #[test]
    fn health_probe_uses_the_configured_exact_host_and_maps_only_wildcards() {
        use std::io::{Read as _, Write as _};

        assert_eq!(health_probe_host("0.0.0.0"), "127.0.0.1");
        assert_eq!(health_probe_host("::"), "::1");
        assert_eq!(health_probe_host("127.0.0.2"), "127.0.0.2");

        let listener = std::net::TcpListener::bind(("127.0.0.2", 0))
            .expect("bind an exact non-default loopback address");
        let port = listener.local_addr().unwrap().port();
        assert!(
            !control_health_ok("127.0.0.1", port),
            "sabotage: the old hard-coded host must not reach this listener"
        );

        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut request = [0u8; 256];
                        let _ = stream.read(&mut request);
                        stream
                            .write_all(
                                format!(
                                    "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"status\":\"ok\",\"commit\":\"{}\"}}",
                                    crate::provenance::BUILD_COMMIT
                                )
                                .as_bytes(),
                            )
                            .unwrap();
                        return;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "configured-host probe never connected"
                        );
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("health fixture accept failed: {error}"),
                }
            }
        });
        assert!(
            control_health_ok("127.0.0.2", port),
            "the configured exact bind host is the health destination"
        );
        server.join().unwrap();
    }

    #[test]
    fn health_verdict_rejects_a_foreign_build_even_when_it_is_healthy() {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 256];
            let _ = stream.read(&mut request);
            stream
                .write_all(
                    b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\",\"commit\":\"remote-build\"}",
                )
                .unwrap();
        });
        assert_eq!(
            control_health_verdict("127.0.0.1", port, "local-build"),
            HealthVerdict::Foreign
        );
        server.join().unwrap();
    }

    #[test]
    fn planned_listeners_matches_serve_binds() {
        // One claude + one codex account: pools on their configured ports plus
        // control; no shannon gateway unless BOTH halves are configured.
        let toml = r#"
schema_version = 4
[server]
host = "127.0.0.1"
control_port = 19191
[pools.claude]
port = 18282
[[pools.claude.accounts]]
name = "a"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/a"
[pools.codex]
port = 18383
[[pools.codex.accounts]]
name = "c"
provider = "openai"
credential_source = "local-store"
credential_id = "codex/c"
"#;
        let dir = std::env::temp_dir().join(format!(
            "throttle-supervisor-planned-{}-1",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, toml).unwrap();
        let config = crate::website::load_config_resolved(Some(&path)).unwrap();
        let planned = planned_listeners(&config, "127.0.0.1");
        assert_eq!(
            planned,
            vec![
                ("claude".to_owned(), "127.0.0.1".to_owned(), 18282),
                ("codex".to_owned(), "127.0.0.1".to_owned(), 18383),
                ("control".to_owned(), "127.0.0.1".to_owned(), 19191),
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn reserved_only_config_for_listener_test() -> crate::config::Config {
        let toml = r#"
schema_version = 5
[server]
host = "127.0.0.1"
control_port = 19193
[pools.claude]
port = 18284
[pools.codex]
port = 18384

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
generation = 1
daily_authorized_micros = 25000000
concurrency_slots = 4
starts_per_epoch = 60
max_output_tokens = 8192
allowed_models = ["gpt-5.4"]
"#;
        let dir = std::env::temp_dir().join(format!(
            "throttle-supervisor-reserved-planned-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, toml).unwrap();
        let config = crate::website::load_config_resolved(Some(&path)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        config
    }

    fn kimi_only_config_for_listener_test() -> crate::config::Config {
        let toml = r#"
schema_version = 5
[server]
host = "127.0.0.1"
control_port = 19194
[pools.kimi]
port = 18995
[[pools.kimi.accounts]]
name = "only"
provider = "kimi"
credential_source = "none"
credential_id = "kimi/only"
"#;
        let dir = std::env::temp_dir().join(format!(
            "throttle-supervisor-kimi-planned-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, toml).unwrap();
        let config = crate::website::load_config_resolved(Some(&path)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        config
    }

    #[test]
    fn planned_listeners_follow_the_effective_reserved_switch_matrix_without_accounts() {
        let both = reserved_only_config_for_listener_test();
        assert!(
            both.accounts.is_empty(),
            "fixture must match reserved-only production"
        );

        let names = |config: &crate::config::Config| {
            planned_listeners(config, "127.0.0.1")
                .into_iter()
                .map(|(name, _, _)| name)
                .collect::<Vec<_>>()
        };

        assert_eq!(
            names(&both),
            vec![
                "claude".to_owned(),
                "codex".to_owned(),
                "control".to_owned()
            ]
        );

        let mut anthropic_only = both.clone();
        anthropic_only.pools.reserved_capacity.openai.enabled = false;
        assert_eq!(
            names(&anthropic_only),
            vec!["claude".to_owned(), "control".to_owned()]
        );

        let mut openai_only = both.clone();
        openai_only.pools.reserved_capacity.anthropic.enabled = false;
        assert_eq!(
            names(&openai_only),
            vec!["codex".to_owned(), "control".to_owned()]
        );

        let mut both_children_disabled = both.clone();
        both_children_disabled
            .pools
            .reserved_capacity
            .anthropic
            .enabled = false;
        both_children_disabled
            .pools
            .reserved_capacity
            .openai
            .enabled = false;
        assert_eq!(names(&both_children_disabled), vec!["control".to_owned()]);

        let mut master_disabled = both;
        master_disabled.pools.reserved_capacity.enabled = false;
        assert_eq!(names(&master_disabled), vec!["control".to_owned()]);
    }

    fn deepseek_only_config_for_listener_test() -> crate::config::Config {
        let toml = r#"
schema_version = 5
[server]
host = "127.0.0.1"
control_port = 19196
[pools.deepseek]
port = 18996
daily_budget_usd = 5.0
[[pools.deepseek.accounts]]
name = "only"
provider = "deepseek"
credential_source = "none"
credential_id = "deepseek/only"
"#;
        let dir = std::env::temp_dir().join(format!(
            "throttle-supervisor-deepseek-planned-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, toml).unwrap();
        let config = crate::website::load_config_resolved(Some(&path)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        config
    }

    #[test]
    fn planned_listeners_use_native_deepseek_port_for_deepseek_only_and_reserved_combined_shapes() {
        let deepseek_only = deepseek_only_config_for_listener_test();
        assert!(!deepseek_only.has_claude_listener());
        assert!(!deepseek_only.has_codex_listener());
        assert!(deepseek_only.has_deepseek_listener());
        assert_eq!(
            planned_listeners(&deepseek_only, "127.0.0.9"),
            vec![
                ("deepseek".to_owned(), "127.0.0.9".to_owned(), 18_996),
                ("control".to_owned(), "127.0.0.9".to_owned(), 19_196),
            ],
            "DeepSeek is a native listener and must not fall back to Provider::default_port"
        );

        let reserved_only = reserved_only_config_for_listener_test();
        let mut combined = deepseek_only;
        combined.pools.claude.port = reserved_only.pools.claude.port;
        combined.pools.codex.port = reserved_only.pools.codex.port;
        combined.pools.reserved_capacity = reserved_only.pools.reserved_capacity;
        assert_eq!(
            planned_listeners(&combined, "127.0.0.9"),
            vec![
                ("claude".to_owned(), "127.0.0.9".to_owned(), 18_284),
                ("codex".to_owned(), "127.0.0.9".to_owned(), 18_384),
                ("deepseek".to_owned(), "127.0.0.9".to_owned(), 18_996),
                ("control".to_owned(), "127.0.0.9".to_owned(), 19_196),
            ],
            "reserved provider listeners and the native DeepSeek pool must compose without changing ports"
        );
    }

    #[test]
    fn planned_listeners_use_native_kimi_port_for_kimi_only_and_reserved_combined_shapes() {
        let kimi_only = kimi_only_config_for_listener_test();
        assert!(!kimi_only.has_claude_listener());
        assert!(!kimi_only.has_codex_listener());
        assert_eq!(
            planned_listeners(&kimi_only, "127.0.0.9"),
            vec![
                ("kimi".to_owned(), "127.0.0.9".to_owned(), 18_995),
                ("control".to_owned(), "127.0.0.9".to_owned(), 19_194),
            ],
            "Kimi is a native listener and must not fall back to Provider::default_port"
        );

        let reserved_only = reserved_only_config_for_listener_test();
        let mut combined = kimi_only;
        combined.pools.claude.port = reserved_only.pools.claude.port;
        combined.pools.codex.port = reserved_only.pools.codex.port;
        combined.pools.reserved_capacity = reserved_only.pools.reserved_capacity;
        assert_eq!(
            planned_listeners(&combined, "127.0.0.9"),
            vec![
                ("claude".to_owned(), "127.0.0.9".to_owned(), 18_284),
                ("codex".to_owned(), "127.0.0.9".to_owned(), 18_384),
                ("kimi".to_owned(), "127.0.0.9".to_owned(), 18_995),
                ("control".to_owned(), "127.0.0.9".to_owned(), 19_194),
            ],
            "reserved provider listeners and native Kimi must compose without changing ports"
        );
    }

    /// Muse Code and Z.ai are native pool listeners: each binds its own
    /// `[pools.*]` port exactly once, never `Provider::default_port()` from the
    /// legacy set (which would both ignore the pool port and duplicate it).
    #[test]
    fn planned_listeners_use_native_muse_code_and_zai_ports_once() {
        let toml = r#"
schema_version = 5
[server]
host = "127.0.0.1"
control_port = 19197
[pools.muse-code]
port = 18997
[[pools.muse-code.accounts]]
name = "only"
provider = "muse-code"
credential_source = "none"
credential_id = "muse-code/only"
[pools.zai]
port = 18998
[[pools.zai.accounts]]
name = "only"
provider = "zai"
credential_source = "none"
credential_id = "zai/only"
"#;
        let dir = std::env::temp_dir().join(format!(
            "throttle-supervisor-muse-zai-planned-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, toml).unwrap();
        let config = crate::website::load_config_resolved(Some(&path)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!config.has_claude_listener());
        assert!(!config.has_codex_listener());
        assert_eq!(
            planned_listeners(&config, "127.0.0.9"),
            vec![
                ("muse-code".to_owned(), "127.0.0.9".to_owned(), 18_997),
                ("zai".to_owned(), "127.0.0.9".to_owned(), 18_998),
                ("control".to_owned(), "127.0.0.9".to_owned(), 19_197),
            ],
            "Muse Code and Z.ai are native listeners and must not fall back to Provider::default_port"
        );
    }

    #[test]
    fn planned_listeners_includes_shannon_gateway_only_with_claude_pool() {
        let toml = r#"
schema_version = 4
[server]
host = "127.0.0.1"
control_port = 19192
shannon_gateway_host = "0.0.0.0"
shannon_gateway_port = 18088
[pools.claude]
port = 18283
[[pools.claude.accounts]]
name = "a"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/a"
"#;
        let dir = std::env::temp_dir().join(format!(
            "throttle-supervisor-planned-{}-2",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, toml).unwrap();
        let config = crate::website::load_config_resolved(Some(&path)).unwrap();
        let planned = planned_listeners(&config, "127.0.0.1");
        assert!(planned
            .iter()
            .any(|(n, h, p)| n == "shannon-gateway" && h == "0.0.0.0" && *p == 18088));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
