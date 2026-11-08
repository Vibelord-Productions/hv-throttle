//! Pure pool/admission primitives: no IO, no globals.
//!
//! `limiter` and `identity` are the donor's `throttle-core` modules, moved
//! byte for byte (provenance: `migration/moves/throttle-edge.json`).

pub mod identity;
pub mod limiter;
