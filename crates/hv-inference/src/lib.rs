#![deny(clippy::disallowed_methods)]
#![forbid(unsafe_code)]
//! Hypervibe inference domain (`hv-inference`).
//!
//! First extraction step of the throttle-edge port (port-architecture
//! throttle-edge.md §4.1): the donor's `throttle-core` admission primitives
//! move here intact as [`admission`]. The root `throttle` crate re-exports
//! them at their old public paths (`throttle::limiter`), so no caller
//! changes behaviour. Router, pressure, dispatch and the provider modules
//! follow in later small PRs as their dependencies on the root crate's
//! config and state types are cut.
//!
//! [`catalog`] is the catalogue producer's home (BEY-7522 plan of record,
//! decision 3). It opens with the Claude capability table, moved from the
//! root crate's `model_caps.rs`, which `throttle::model_caps` re-exports, and
//! the `ModelControls` builder over it ([`catalog::controls`]).
//!
//! [`store`] is hv-inference's own store (A34): usage facts and the
//! request-class rollup, as paired SQLite/PostgreSQL migrations with their own
//! journal, an adapter per dialect and one parity test. Its adapters are
//! behind the `sqlite` and `pg` features, so the root `throttle` crate's
//! default build links neither database client.
//!
//! [`usage`] is the team usage read behind `GET /hv.inference/1/usage/team`
//! (team wave PR 8): the document, the window bound, the reader's scope and
//! the allocated-fee basis, pure over one store snapshot.
//!
//! [`team_budget`] is the team daily budget's vocabulary and decisions (team
//! wave PR 6): the overflow pool's cap per organization and UTC day, applied
//! from the team settings revision, refused as the port's `Capacity` with
//! cause `budget` and scope `team`. Its rows are the store's 0006.
//!
//! Modules here read `hv-contracts`: [`catalog::controls`],
//! [`store::registration`] (the owner migration contract's ids, step ids and
//! compositions), [`team_budget`] (the `Capacity` refusal it answers) and
//! [`usage`] (identity, inference usage and run receipt contracts).

//! The runtime refactor seams are declarations only: [`admission::owner`],
//! [`dispatch`], [`http::facts`], and [`accounts`]. No serving path calls them.
//! Bodies stay in the I/O shell; these types carry routing and usage facts only.

#![forbid(unsafe_code)]
#![deny(clippy::disallowed_methods)]

pub mod accounts;
pub mod admission;
pub mod catalog;
pub mod dispatch;
pub mod http;
pub mod store;
pub mod team_budget;
pub mod usage;
