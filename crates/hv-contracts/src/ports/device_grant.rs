//! The synchronous read port for device grant decisions (BEY-8017).
//!
//! The personal composition's `hv-control` adapter implements this port.
//! Document producers and admission consumers call it. The team composition's
//! `throttle-platform` uses an async repository function with the same record,
//! error, and decoder; it does not implement this synchronous trait.

pub use crate::identity::device_grant::DeviceGrantReadError;
use crate::identity::device_grant::{DeviceConnectionRef, DeviceGrantRecord};

/// Read both decision lists from one revision, preserving their stored order.
/// The adapter checks its authenticated deployment and organization scope.
/// An embedded connection or revision mismatch answers `InvalidRecord`.
/// A foreign or invisible connection answers `NotRecorded`, without disclosure.
///
/// Any error leaves BEY-8019's document members absent, which means unknown.
/// Consumers refuse with `reason=authority_unavailable` (503, retryable), with
/// `code` naming the grant that could not be checked. A known withheld or
/// undecided grant refuses with `reason=device_grant_missing` (403), with
/// `code` naming that grant. No error becomes empty lists or a cached success.
///
/// This contract adds no writer or command. Until a writer is composed, every
/// read answers `NotRecorded`. The writer primitive follows in phase 2b;
/// a command waits for pairing (HVS-FR-06) or team policy (XC-16).
pub trait DeviceGrantReadPort {
    /// Read one snapshot for the exact authenticated connection.
    fn read(
        &mut self,
        connection: &DeviceConnectionRef,
    ) -> Result<DeviceGrantRecord, DeviceGrantReadError>;
}
