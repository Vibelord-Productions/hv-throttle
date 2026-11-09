#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

//! `hv-sys`: the Hypervibe OS-primitive leaf.
//!
//! It holds operating-system mechanisms that several owners need and none
//! should reimplement: the pre-exec primitives of a child command (a new
//! session, the parent-death signal and liveness-descriptor inheritance), the
//! in-process process-group kill and same-UID process-state hardening
//! ([`process`]), the monotonic and wall-clock readings behind a system
//! clock ([`clock`]), and, on unix, the bind and peer-credential read of a
//! local stream socket (`local_socket`), which decides no admission.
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
pub mod process;
