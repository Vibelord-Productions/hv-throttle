//! Content-free wait evidence shared by grants and refusals.

use crate::admission::owner::core::WaitCause;

/// Actual duration for one limiting cause; overlapping causes may overlap in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitDuration {
    /// The limit that prevented a feasible grant.
    pub cause: WaitCause,
    /// Monotonic elapsed milliseconds, never a wall-clock timestamp.
    pub duration_ms: u64,
}

/// Wait evidence only; no account secret, request body, or response body is retained.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaitTrace {
    /// Observed causes; an empty list means no observed wait.
    pub causes: Vec<WaitDuration>,
}
