//! Support shared by this crate's unit-test modules and feature-gated consumers.

#[cfg(test)]
pub(crate) mod managed_tokens;

#[cfg(feature = "test-support")]
pub mod daemon;
