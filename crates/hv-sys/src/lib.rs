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
//! [`peer_process`] (Throttle, team wave PR 7, BEY-7685: decision A48's
//! binary identification) needs the same amendment to name it.
//!
//! OS primitives only. The crate depends on no workspace crate, chooses no
//! async runtime and carries no policy: it never constructs a child command,
//! never names an environment variable to remove and never decides what an
//! invalid clock reading means to a caller. Those stay with their owners. At
//! this cut the RC11 child constructors, their reserved-environment scrub and
//! the `Clock` trait remain in `throttle-base`, which implements them over this
//! crate (`docs/implementation/port-architecture/throttle-base.md`, section
//! 4.1).
//!
//! The crate root denies `clippy::disallowed_methods` and carries no local
//! allow. No raw `Command::new` lives here, so the three structurally pinned
//! RC11 boundary constructors in `throttle-base` remain the only ones.

pub mod clock;
#[cfg(unix)]
pub mod local_socket;
#[cfg(unix)]
pub mod peer_process;
#[cfg(unix)]
pub mod poll_wake;
pub mod process;
#[cfg(target_os = "linux")]
pub mod process_handle;
#[cfg(unix)]
pub mod tty;
