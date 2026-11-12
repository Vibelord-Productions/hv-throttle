//! Local reserved paid-API capacity.
//!
//! This module deliberately owns a database and lifecycle that are independent
//! of the legacy budget store and every other durable authority. The public
//! boundary is available in every build so callers can publish an honest
//! `not_compiled` capability when SQLite is absent; only the authority itself
//! is compiled behind the existing `sqlite` feature.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

mod config;
// Existing libc::geteuid calls identify the credential owner.
#[allow(unsafe_code)]
mod credentials;
pub(crate) mod lifecycle;
mod projection;
mod service;
mod wire;

#[cfg(feature = "sqlite")]
// Existing libc::geteuid calls identify the store owner.
#[allow(unsafe_code)]
mod store;

/// Cooperative stop token shared by one lifecycle command and the SQLite
/// operations it owns. Cancellation is monotonic: once a command loses its
/// caller or the worker starts stopping, no later statement in that command is
/// allowed to begin or commit.
#[derive(Clone, Default)]
pub(crate) struct MaintenanceCancellation {
    cancelled: Arc<AtomicBool>,
}

impl MaintenanceCancellation {
    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn same_command(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cancelled, &other.cancelled)
    }
}

pub use config::{
    ProjectionLimits, ReservedCapacityPolicy, ReservedPoolPolicy, RESERVED_ANTHROPIC_POOL_ID,
    RESERVED_OPENAI_POOL_ID,
};
pub use credentials::ReservedCredentials;
pub use service::{
    AcquireDispatch, CorrectProvisional, CreateBooking, DefinitiveSettlement,
    DispatchAcquireOutcome, MarkSubmittingOutcome, PoolMetadata, ProvisionalReason,
    RecoverySummary, ReleaseBooking, ReservedCapacityService, ServiceOpenError, SettlementOutcome,
    TerminalSettlement,
};
pub use wire::*;
