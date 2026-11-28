#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

//! `hv-sys`: the Hypervibe OS-primitive leaf.
//!
//! It holds operating-system mechanisms that several owners need and none
//! should reimplement: the pre-exec primitives of a child command (a new
//! session, the parent-death signal and liveness-descriptor inheritance), the
//! in-process process-group signals (`SIGKILL` and `SIGTERM`) and same-UID
//! process-state hardening ([`process`]), the monotonic and wall-clock
//! readings behind a system clock ([`clock`]), on unix, a `poll(2)` wait for
//! one input descriptor or a wake descriptor another thread makes readable (an
//! eventfd on Linux and Android, a pipe pair elsewhere) with the input's reads
//! ([`poll_wake`]); on unix, the bind and peer-credential read of a local
//! stream socket ([`local_socket`]), which decides no admission; on unix,
//! the opened executable of such a socket's peer ([`peer_process`]), which
//! decides none either; and the
//! terminal line-discipline calls a view's claim needs: the modes, a raw copy,
//! the window size and a wake the `SIGWINCH` handler makes readable ([`tty`]).
//! On Unix, [`nofile`] reads the descriptor limits and sets a child's soft
//! limit before exec. The caller chooses the target.
//! On Linux, [`beneath`] resolves paths under an open directory and reports
//! descriptor facts and directory entry names, and its write half makes,
//! creates, renames and removes one name at a time in a held directory
//! (VIBE-3915 member 3). Callers decide which files to admit.
//! On Linux, [`cgroup`] reads cgroup v2 limits from a process's ancestry.
//! [`platform`] reads the running glibc's version (VIBE-3082 1.4); the
//! caller compares it with a release's requirement.
//! The caller re-reads that ancestry after a limit change (INC-14).
//! The poll and wake primitives are what the pausable terminal reader's input
//! is built on (HVQ-145); hv-terminal's `PausableInput` and `InputWake` traits
//! are implemented over them in hv-terminal's `input::sys`, behind its `sys`
//! feature (hv-terminal's optional dependency on this crate), never here:
//! this crate depends on no workspace crate.
//!
//! A25 addendum (Lanes, 8 November 2026): besides the pre-exec primitives,
//! process-group kill, process-hardening wrappers and clock readings that
//! A25 lists, this crate holds the poll and wake primitives of
//! [`poll_wake`]; the A25 row in `docs/architecture/decisions.md` and
//! `docs/architecture/cargo-and-reuse.md` does not name them yet. The same
//! holds for [`local_socket`] (Throttle, BEY-7522 wave 1 PR 3; the one-bus
//! local-socket convention), whose A25 amendment Integration carries.
//! [`process::terminate_group`], the `SIGTERM` counterpart of the
//! process-group kill, sits under A25 by integration's approval of 8
//! November 2026.
//! [`process::continue_group`], the `SIGCONT` counterpart for a group a stop
//! signal stopped (the coordinator's rule of 17 November 2026: a stop asked
//! of a stopped process is followed by a continue), is one more caller of
//! the same `killpg` and adds no unsafe block; the A25 row does not name it
//! yet.
//! [`peer_process`] (Throttle, team wave PR 7, BEY-7685: decision A48's
//! binary identification) needs the same amendment to name it.
//! On Linux, `sandbox` holds self-sandbox mechanism only.
//! On unix, [`boundary`] holds, and on Linux runs, the whole of the program `hv-shell-boundary`
//! (VIBE-3915): the user, mount and pid namespaces a turn's shell command
//! runs in, and the spawner's half of its status pipe. It decides no paths;
//! the shell port names what is hidden and what is read-only.
//! With the optional `crypto-init` feature, `crypto_init` provides the
//! OS-level libcrypto initialization primitive. `ensure()` applies one fixed
//! process-global provider search path and never creates or verifies state.
//!
//! Under A25 as amended, [`command`] holds the one raw process constructor.
//! It always removes reserved-provider environment names from a fixed table
//! (XC-08). It makes no domain decision. Callers choose stdin, working
//! directory, environment allowlists, and other process settings. The default
//! constructor uses only std; the async variant requires the optional `tokio`
//! feature, which `hyper` never enables. This crate depends on no workspace
//! crate and never decides what an invalid clock reading means to a caller.
//!
//! The crate root denies `clippy::disallowed_methods`. Only the raw constructors
//! carry local allows. `hv-node-runtime::process::child_command` wraps the std
//! constructor. `throttle-base` re-exports the synchronous ordinary builder
//! under its own names (A25 step 2, VIBE-2330). Its Tokio builder and its
//! replacement-daemon constructor remain there: no manifest in `hyper`'s
//! declared closure may request this crate's `tokio` feature.
//! The `Clock` trait and `SystemClock` remain in `throttle-base`.
//! On Linux, `memfd` and `fd_pass` carry sealed bundles to a host.

#[cfg(target_os = "linux")]
pub mod beneath;
#[cfg(unix)]
pub mod boundary;
#[cfg(target_os = "linux")]
pub mod cgroup;
pub mod clock;
pub mod command;
#[cfg(feature = "crypto-init")]
pub mod crypto_init;
#[cfg(feature = "crypto-init")]
pub use crypto_init::{ensure, initialised, CryptoInitRefusal, PROVIDER_SEARCH_PATH};
#[cfg(unix)]
pub mod fd_flags;
#[cfg(target_os = "linux")]
pub mod fd_pass;
#[cfg(unix)]
pub mod fs;
#[cfg(target_os = "linux")]
pub mod judged_walk;
#[cfg(unix)]
pub mod local_socket;
#[cfg(target_os = "linux")]
pub mod memfd;
#[cfg(unix)]
pub mod nofile;
#[cfg(unix)]
pub mod peer_process;
pub mod platform;
#[cfg(unix)]
pub mod poll_wake;
#[cfg(unix)]
pub mod private_open;
pub mod process;
#[cfg(target_os = "linux")]
pub mod process_handle;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(unix)]
pub mod tty;
