//! Hypervibe shared contracts (A06): validated values and small
//! transport-neutral ports. This crate performs no I/O, reads no clock or
//! environment and starts nothing.
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]
#![deny(unsafe_code)]

pub mod command;
