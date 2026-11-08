//! Hypervibe shared contracts (`hv-contracts`).
//!
//! The planned crate holds the shared wire, schema and descriptor types that
//! every other Hypervibe crate may depend on; it depends on no other Hypervibe
//! crate (`docs/architecture/cargo/dependency-map.json`). It now holds one
//! module, [`settings`]: the one settings descriptor model of decision R10.
//! `hv-control::profile` will be its only writer (HVT-DUP-02).
//!
//! The crate does no I/O and starts no process. Its root denies
//! `clippy::disallowed_methods`, as every production crate root does.
#![deny(clippy::disallowed_methods)]
#![forbid(unsafe_code)]

pub mod settings;
