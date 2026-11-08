//! Hypervibe inference domain (`hv-inference`).
//!
//! First extraction step of the throttle-edge port (port-architecture
//! throttle-edge.md §4.1): the donor's `throttle-core` admission primitives
//! move here intact as [`admission`]. The root `throttle` crate re-exports
//! them at their old public paths (`throttle::limiter`), so no caller
//! changes behaviour. Router, pressure, dispatch and the provider modules
//! follow in later small PRs as their dependencies on the root crate's
//! config and state types are cut.

pub mod admission;
