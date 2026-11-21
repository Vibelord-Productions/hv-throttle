//! Bounded projection request helpers.
//!
//! The database materializes money/burn aggregates on every authority write.
//! These limits are consequently row bounds, not invitations to scan history.

use super::config::ProjectionLimits;
use super::wire::{ErrorCode, ReservedError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotQuery {
    pub events_after: u64,
    pub event_limit: usize,
}

impl SnapshotQuery {
    pub fn bounded(
        events_after: u64,
        requested_limit: Option<usize>,
        limits: &ProjectionLimits,
    ) -> Result<Self, ReservedError> {
        let event_limit = requested_limit.unwrap_or(limits.event_limit);
        if event_limit == 0 {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "reserved-capacity event limit must be positive",
            ));
        }
        Ok(Self {
            events_after,
            event_limit: event_limit.min(limits.event_limit),
        })
    }
}

#[cfg(feature = "sqlite")]
pub(crate) fn checked_limit(limit: usize) -> Result<i64, ReservedError> {
    i64::try_from(limit).map_err(|_| {
        ReservedError::new(
            ErrorCode::InvalidRequest,
            "reserved-capacity projection limit is not representable",
        )
    })
}
