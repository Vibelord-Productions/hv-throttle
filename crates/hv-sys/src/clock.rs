//! System clock readings.
//!
//! [`MonotonicOrigin`] reads elapsed monotonic time for every timer, and
//! [`unix_epoch_millis_at`] converts a wall-clock sample to checked Unix-epoch
//! milliseconds. Neither decides what an invalid reading means to a caller:
//! the `Clock` trait owner (`throttle-base` at this cut) implements its system
//! clock over these readings and maps an absent wall reading to its own scalar
//! boundary.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A process-local monotonic origin. The time elapsed since it was read never
/// decreases and is unaffected by wall-clock adjustment.
#[derive(Clone, Copy, Debug)]
pub struct MonotonicOrigin {
    start: Instant,
}

impl MonotonicOrigin {
    /// Read the monotonic clock now.
    pub fn now() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    /// Monotonic time elapsed since this origin was read.
    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }
}

/// Checked Unix-epoch milliseconds for a wall-clock sample. Pre-epoch time
/// and a `Duration::as_millis()` value outside the `u64` clock domain are
/// invalid evidence; neither may become a plausible recent timestamp.
pub fn unix_epoch_millis_at(now: SystemTime) -> Option<u64> {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_epoch_millis_are_exact_and_refuse_pre_epoch_and_out_of_domain_samples() {
        let exact = UNIX_EPOCH
            .checked_add(Duration::from_millis(12_345))
            .expect("ordinary epoch milliseconds are representable");
        assert_eq!(unix_epoch_millis_at(exact), Some(12_345));

        let before_epoch = UNIX_EPOCH
            .checked_sub(Duration::from_millis(1))
            .expect("one millisecond before the epoch is representable");
        assert_eq!(
            unix_epoch_millis_at(before_epoch),
            None,
            "pre-epoch time must not become epoch zero"
        );

        // A unix `SystemTime` has signed 64-bit seconds, so it represents the
        // whole `u64` millisecond domain and one millisecond beyond it.
        #[cfg(unix)]
        {
            let boundary = UNIX_EPOCH
                .checked_add(Duration::from_millis(u64::MAX))
                .expect("the u64 millisecond boundary is representable");
            assert_eq!(unix_epoch_millis_at(boundary), Some(u64::MAX));
            let beyond = boundary
                .checked_add(Duration::from_millis(1))
                .expect("one millisecond beyond the boundary is representable");
            assert_eq!(
                unix_epoch_millis_at(beyond),
                None,
                "an out-of-domain sample must be refused, not truncated"
            );
        }
    }

    #[test]
    fn monotonic_origin_elapsed_covers_a_sleep_and_never_decreases() {
        let origin = MonotonicOrigin::now();
        let first = origin.elapsed();
        std::thread::sleep(Duration::from_millis(5));
        let second = origin.elapsed();
        assert!(
            second >= first + Duration::from_millis(5),
            "{first:?} then {second:?}"
        );
    }
}
