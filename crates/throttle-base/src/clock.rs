//! Injectable time source (contract addendum A11): monotonic for all internal
//! timers; wall-clock only for provider resets, guarded against skew.
//!
//! [`SystemClock`] implements [`Clock`] over the `hv-sys` clock readings
//! ([`hv_sys::clock::MonotonicOrigin`] and
//! [`hv_sys::clock::unix_epoch_millis_at`]). The trait, its scalar wall-time
//! boundary and the reset guards stay here.
use hv_sys::clock::MonotonicOrigin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

pub trait Clock: Send + Sync {
    /// Monotonic elapsed time since an arbitrary epoch. Use for every timer.
    fn mono(&self) -> Duration;
    /// Wall-clock epoch milliseconds. Use when a timestamp must remain
    /// comparable across process generations (provider resets and durable
    /// controller/plan expiry authority); process-local timers stay monotonic.
    fn wall_ms(&self) -> u64;
}

/// Convert the injected monotonic clock to the millisecond domain used by the
/// scheduler and durable ledger without truncating `Duration`'s `u128`
/// millisecond value.  `Clock` implementations are pluggable (including test
/// and replay clocks), so callers must not assume the value fits merely because
/// `SystemClock` cannot reach this boundary in practice.
pub fn checked_mono_ms(clock: &dyn Clock) -> Option<u64> {
    u64::try_from(clock.mono().as_millis()).ok()
}

pub struct SystemClock {
    start: MonotonicOrigin,
}
impl SystemClock {
    pub fn new() -> Self {
        Self {
            start: MonotonicOrigin::now(),
        }
    }
}
impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

/// Checked Unix-epoch milliseconds for the process wall clock. Pre-epoch time
/// and a `Duration::as_millis()` value outside the public `u64` clock domain
/// are invalid evidence; neither may become a plausible recent timestamp. The
/// conversion is the `hv-sys` primitive, called unchanged.
fn wall_millis_at(now: SystemTime) -> Option<u64> {
    hv_sys::clock::unix_epoch_millis_at(now)
}

/// [`Clock`] retains its historical scalar wall-time contract. When the host
/// clock cannot supply valid Unix milliseconds, use the unmistakable upper
/// boundary: durable signed-time writers reject it and scalar expiry/cooldown
/// consumers cannot mistake it for epoch zero and shorten authority.
fn wall_millis_or_conservative_boundary_at(now: SystemTime) -> u64 {
    wall_millis_at(now).unwrap_or(u64::MAX)
}

impl Clock for SystemClock {
    fn mono(&self) -> Duration {
        self.start.elapsed()
    }
    fn wall_ms(&self) -> u64 {
        wall_millis_or_conservative_boundary_at(SystemTime::now())
    }
}

pub struct TestClock {
    start_wall_ms: u64,
    advanced_ms: AtomicU64,
}
impl TestClock {
    pub fn new(start_wall_ms: u64) -> Self {
        Self {
            start_wall_ms,
            advanced_ms: AtomicU64::new(0),
        }
    }
    pub fn advance(&self, d: Duration) {
        let delta = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        // Keep saturation atomic on both the managed Rust toolchain and newer
        // stable releases, where fetch_update has been renamed to try_update.
        let mut current = self.advanced_ms.load(Ordering::SeqCst);
        loop {
            match self.advanced_ms.compare_exchange_weak(
                current,
                current.saturating_add(delta),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }
}
impl Clock for TestClock {
    fn mono(&self) -> Duration {
        Duration::from_millis(self.advanced_ms.load(Ordering::SeqCst))
    }
    fn wall_ms(&self) -> u64 {
        self.start_wall_ms
            .saturating_add(self.advanced_ms.load(Ordering::SeqCst))
    }
}

/// A reset more than one window-length in the future is treated as suspect.
pub fn guard_reset_ms(clock: &dyn Clock, reset_ms: u64, window_ms: u64) -> Option<u64> {
    guard_reset_ms_at(clock.wall_ms(), reset_ms, window_ms)
}

fn guard_reset_ms_at(wall_now_ms: u64, reset_ms: u64, window_ms: u64) -> Option<u64> {
    // Scalar clock implementations reserve the upper boundary for invalid or
    // unrepresentable wall authority.  A reset parser must not reinterpret
    // that sentinel as a genuine far-future sample: doing so makes every
    // finite provider reset look elapsed and can authorize an immediate probe.
    if wall_now_ms == u64::MAX || reset_ms > wall_now_ms.saturating_add(window_ms) {
        None
    } else {
        Some(reset_ms)
    }
}

/// Widest legitimate provider reset horizon (the 7-day lane >= the 5-hour lane),
/// used as the upper-bound skew window.
pub const RESET_SKEW_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Fallibly convert a provider's Unix-epoch-SECONDS reset into a MONOTONIC-ms
/// deadline through the injected clock, so a consumer compares it against its
/// own monotonic `now_ms` without ever reading a wall clock itself.
///
/// Skew-guarded on BOTH bounds: a reset already in the past yields the current
/// monotonic instant (the delta saturates to 0), and a reset more than one
/// window in the future — a year-2100 header that would otherwise pin a lane
/// blocked forever — is rejected by [`guard_reset_ms`] and likewise collapses
/// to the current instant. An injected monotonic duration outside the public
/// `u64` millisecond domain returns `None`; authoritative persistence callers
/// must propagate that refusal rather than manufacture a timestamp.
pub fn checked_reset_epoch_secs_to_mono_deadline_ms(
    clock: &dyn Clock,
    reset_secs: u64,
) -> Option<u64> {
    let mono_now_ms = checked_mono_ms(clock)?;
    // One coherent wall sample owns both skew validation and delta conversion.
    // Sampling it again after the guard would let a backwards-adjusting or
    // adversarial injected clock validate against one instant, then subtract a
    // much older instant and manufacture an epoch-sized monotonic deadline.
    let wall_now_ms = clock.wall_ms();
    // Scalar Clock implementations reserve this boundary for invalid or
    // unrepresentable wall authority. Treating it as an ordinary far-future
    // sample would make every real provider reset look elapsed and could turn
    // clock failure into an immediate probe.
    if wall_now_ms == u64::MAX {
        return None;
    }
    let reset_ms = reset_secs.checked_mul(1_000)?;
    match guard_reset_ms_at(wall_now_ms, reset_ms, RESET_SKEW_WINDOW_MS) {
        Some(reset_ms) => mono_now_ms.checked_add(reset_ms.saturating_sub(wall_now_ms)),
        None => Some(mono_now_ms),
    }
}

/// Compatibility scalar for provider-reset fields that cannot represent
/// absence. Oversized injected monotonic time saturates to the unmistakable
/// upper boundary and never wraps into plausible recent time. Durable shadow
/// evidence uses [`checked_reset_epoch_secs_to_mono_deadline_ms`] instead.
pub fn reset_epoch_secs_to_mono_deadline_ms(clock: &dyn Clock, reset_secs: u64) -> u64 {
    checked_reset_epoch_secs_to_mono_deadline_ms(clock, reset_secs).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn test_clock_advances_deterministically() {
        let c = TestClock::new(1_000_000);
        assert_eq!(c.wall_ms(), 1_000_000);
        let m0 = c.mono();
        c.advance(Duration::from_millis(2500));
        assert_eq!(c.wall_ms(), 1_002_500);
        assert_eq!(c.mono() - m0, Duration::from_millis(2500));
    }

    #[test]
    fn test_clock_concurrent_advances_accumulate_and_saturate() {
        for (initial, mono, wall) in [(0, 4_000, 5_000), (u64::MAX - 2_000, u64::MAX, u64::MAX)] {
            let clock = TestClock::new(1_000);
            clock.advance(Duration::from_millis(initial));
            let start = std::sync::Barrier::new(4);
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        start.wait();
                        for _ in 0..1_000 {
                            clock.advance(Duration::from_millis(1));
                        }
                    });
                }
            });
            assert_eq!(clock.mono(), Duration::from_millis(mono));
            assert_eq!(clock.wall_ms(), wall);
        }
    }

    #[test]
    fn skew_guard_rejects_resets_beyond_one_window() {
        let c = TestClock::new(1_000_000);
        let window = 5 * 60 * 60 * 1000u64; // 5h
        assert_eq!(
            guard_reset_ms(&c, 1_000_000 + window, window),
            Some(1_000_000 + window)
        );
        assert_eq!(guard_reset_ms(&c, 1_000_000 + window + 1, window), None);
        assert_eq!(guard_reset_ms(&c, 500_000, window), Some(500_000)); // past resets pass through
    }

    #[test]
    fn checked_mono_ms_keeps_the_exact_u64_boundary_and_refuses_truncation() {
        struct DurationClock(Duration);
        impl Clock for DurationClock {
            fn mono(&self) -> Duration {
                self.0
            }

            fn wall_ms(&self) -> u64 {
                0
            }
        }

        let boundary = DurationClock(Duration::from_millis(u64::MAX));
        assert_eq!(checked_mono_ms(&boundary), Some(u64::MAX));

        let overflow =
            DurationClock(Duration::from_millis(u64::MAX).saturating_add(Duration::from_millis(1)));
        assert_eq!(checked_mono_ms(&overflow), None);
        assert_ne!(
            overflow.mono().as_millis() as u64,
            u64::MAX,
            "the old cast demonstrably truncates the hostile clock"
        );
        assert_eq!(
            reset_epoch_secs_to_mono_deadline_ms(&overflow, 0),
            u64::MAX,
            "reset conversion saturates at the declared scalar boundary instead of returning the wrapped cast"
        );
        assert_eq!(
            checked_reset_epoch_secs_to_mono_deadline_ms(&overflow, 0),
            None,
            "durable reset callers must be able to refuse the oversized clock"
        );

        let test_clock = TestClock::new(u64::MAX - 1);
        test_clock.advance(Duration::new(u64::MAX, 999_000_000));
        assert_eq!(test_clock.mono(), Duration::from_millis(u64::MAX));
        assert_eq!(
            test_clock.wall_ms(),
            u64::MAX,
            "the deterministic clock saturates both axes instead of wrapping"
        );
    }

    #[test]
    fn system_wall_clock_rejects_pre_epoch_and_defaulting_sabotage() {
        let exact = UNIX_EPOCH
            .checked_add(Duration::from_millis(12_345))
            .expect("ordinary epoch milliseconds are representable");
        assert_eq!(wall_millis_at(exact), Some(12_345));
        assert_eq!(wall_millis_or_conservative_boundary_at(exact), 12_345);

        let before_epoch = UNIX_EPOCH
            .checked_sub(Duration::from_millis(1))
            .expect("one millisecond before the epoch is representable");
        assert_eq!(wall_millis_at(before_epoch), None);
        assert_eq!(
            wall_millis_or_conservative_boundary_at(before_epoch),
            u64::MAX,
            "an invalid host clock must not become epoch zero and shorten authority"
        );
        struct InvalidWallClock(u64);
        impl Clock for InvalidWallClock {
            fn mono(&self) -> Duration {
                Duration::ZERO
            }

            fn wall_ms(&self) -> u64 {
                self.0
            }
        }
        let invalid_wall = InvalidWallClock(wall_millis_or_conservative_boundary_at(before_epoch));
        assert_eq!(
            guard_reset_ms(&invalid_wall, 12_345, RESET_SKEW_WINDOW_MS),
            None,
            "normalized provider resets must reject the invalid wall sentinel"
        );
        assert_eq!(
            checked_reset_epoch_secs_to_mono_deadline_ms(&invalid_wall, 12_345),
            None,
            "provider-reset authority must reject the invalid scalar boundary"
        );
        assert_eq!(
            reset_epoch_secs_to_mono_deadline_ms(&invalid_wall, 12_345),
            u64::MAX,
            "the compatibility scalar remains conservatively blocked"
        );

        // The checked conversion moved to `hv-sys`; this file keeps the exact
        // delegation, the one wall sample and the scalar boundary. The binding
        // pins both halves, and each half's sabotage turns it red.
        fn production(source: &str) -> &str {
            source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production)
        }
        fn production_contract(base: &str, sys: &str) -> bool {
            let (base, sys) = (production(base), production(sys));
            sys.contains("pub fn unix_epoch_millis_at(now: SystemTime) -> Option<u64>")
                && sys.contains(
                    "now.duration_since(UNIX_EPOCH)\n        .ok()\n        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())",
                )
                && !sys.contains("unwrap_or_default()")
                && base.contains(
                    "fn wall_millis_at(now: SystemTime) -> Option<u64> {\n    hv_sys::clock::unix_epoch_millis_at(now)\n}",
                )
                && base.contains(
                    "wall_millis_or_conservative_boundary_at(SystemTime::now())",
                )
                && base.contains("if wall_now_ms == u64::MAX")
                && !base.contains("duration_since(UNIX_EPOCH)")
        }

        let source = include_str!("clock.rs");
        let sys_source = include_str!("../../hv-sys/src/clock.rs");
        assert!(production_contract(source, sys_source));
        let sabotage = sys_source.replacen(
            "now.duration_since(UNIX_EPOCH)\n        .ok()",
            "Some(now.duration_since(UNIX_EPOCH)\n        .unwrap_or_default())",
            1,
        );
        assert_ne!(sabotage, sys_source, "hv-sys sabotage premise");
        assert!(
            !production_contract(source, &sabotage),
            "restoring a pre-epoch default must turn the source binding red"
        );
        let bypass = source.replacen(
            "    hv_sys::clock::unix_epoch_millis_at(now)\n",
            "    Some(now.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64)\n",
            1,
        );
        assert_ne!(bypass, source, "local-conversion sabotage premise");
        assert!(
            !production_contract(&bypass, sys_source),
            "a local defaulting conversion that bypasses hv-sys must turn the source binding red"
        );
    }

    #[test]
    fn reset_conversion_uses_one_coherent_wall_sample() {
        struct RegressingWallClock {
            calls: AtomicU64,
        }

        impl Clock for RegressingWallClock {
            fn mono(&self) -> Duration {
                Duration::ZERO
            }

            fn wall_ms(&self) -> u64 {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    1_000_000
                } else {
                    0
                }
            }
        }

        let clock = RegressingWallClock {
            calls: AtomicU64::new(0),
        };
        assert_eq!(
            reset_epoch_secs_to_mono_deadline_ms(&clock, 1_010),
            10_000,
            "a second regressed wall read must not turn a validated ten-second reset into an epoch-sized monotonic deadline"
        );
        assert_eq!(
            clock.calls.load(Ordering::SeqCst),
            1,
            "the conversion consumed exactly one wall sample"
        );
    }

    #[test]
    fn checked_reset_conversion_refuses_scale_and_deadline_overflow() {
        struct FixedClock {
            mono: Duration,
            wall_ms: u64,
        }

        impl Clock for FixedClock {
            fn mono(&self) -> Duration {
                self.mono
            }

            fn wall_ms(&self) -> u64 {
                self.wall_ms
            }
        }

        let exact = FixedClock {
            mono: Duration::from_millis(u64::MAX - 1_000),
            wall_ms: 1_000,
        };
        assert_eq!(
            checked_reset_epoch_secs_to_mono_deadline_ms(&exact, 2),
            Some(u64::MAX),
            "the exact monotonic deadline boundary retains its identity"
        );

        let deadline_overflow = FixedClock {
            mono: Duration::from_millis(u64::MAX - 999),
            wall_ms: 1_000,
        };
        assert_eq!(
            checked_reset_epoch_secs_to_mono_deadline_ms(&deadline_overflow, 2),
            None,
            "a valid reset delta may not saturate an overflowing durable deadline"
        );
        assert_eq!(
            reset_epoch_secs_to_mono_deadline_ms(&deadline_overflow, 2),
            u64::MAX,
            "only the explicitly scalar compatibility wrapper owns saturation"
        );

        let scale_overflow = FixedClock {
            mono: Duration::ZERO,
            wall_ms: 0,
        };
        assert_eq!(
            checked_reset_epoch_secs_to_mono_deadline_ms(&scale_overflow, u64::MAX),
            None,
            "seconds-to-milliseconds overflow is invalid evidence, not a far-future reset"
        );
    }
}
