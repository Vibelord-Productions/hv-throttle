//! Hypervibe shared contracts (`hv-contracts`).
//!
//! The planned crate holds the shared wire, schema and descriptor types that
//! every other Hypervibe crate may depend on; it depends on no other Hypervibe
//! crate (`docs/architecture/cargo/dependency-map.json`). It holds three modules:
//! [`settings`], the one settings descriptor model of decision R10, whose only
//! writer will be `hv-control::profile` (HVT-DUP-02); [`command`], the typed
//! command descriptors generated from the registry and the handler port that
//! connects an ActionId to its owner (A03); and [`money`], the money types and
//! arithmetic over supplied integer rates (HVT-EDGE-03), whose rate source is the
//! inference domain's price table.
//!
//! The crate does no I/O and starts no process. Its root denies
//! `clippy::disallowed_methods`, as every production crate root does.
#![deny(clippy::disallowed_methods)]
#![forbid(unsafe_code)]

pub mod command;
pub mod money;
pub mod settings;
