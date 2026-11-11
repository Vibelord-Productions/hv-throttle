//! Pure admission seams. The caller supplies time; the adapter owns effects.

pub mod burst;
pub mod core;
pub mod governor;
pub mod lane;
pub mod paid;
pub mod person;
pub mod queue;
pub mod select;
pub mod spill;
pub mod team;
pub mod timers;
