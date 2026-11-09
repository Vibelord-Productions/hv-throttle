//! One install identity for every unit test in this crate that needs managed
//! local client tokens.
//!
//! `ManagedLocalClientTokens::establish()` reads, and on first use creates,
//! the install-identity file at the production path. The install-identity
//! mutation lock is keyed by that path (BEY-7364) and refuses a waiter after a
//! 2 s deadline, so every test calling the zero-argument constructor queues on
//! the one production path's lock alongside the daemon constructors that
//! establish internally. On a loaded host the last waiters answer
//! "install-identity lock busy; retry shortly": managed job
//! 7078950f3b8c4ccc92c7f2f9c68f0b9b (the lane-bus router tests) and train l's
//! gate, managed job f650fe95 (three bridge tests at the old
//! `bridge::tests::managed_local_tokens` helper).
//!
//! [`shared`] establishes the identity once per test process, through
//! `establish_for` on a scratch [`RuntimePaths`] root, and hands every caller
//! a clone. A test whose subject establishes its own tokens from the
//! production path, and so needs the very same identity, uses [`production`]
//! instead. Both retry only the one transient refusal, a bounded number of
//! times; any other error panics as before.

use std::sync::OnceLock;
use std::time::Duration;

use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};
use throttle_base::ManagedLocalClientTokens;

/// The one refusal that is retried: the install-identity lock's deadline
/// (`throttle_base`'s `wait_for_install_id_lock`, whose text is pinned by
/// `throttle_base::tests::install_id_locks_are_per_root_so_distinct_roots_never_contend`).
const LOCK_BUSY: &str = "install-identity lock busy";

/// Attempts after the first one before the refusal is returned.
const RETRIES: u32 = 20;

/// The pause between attempts.
const PAUSE: Duration = Duration::from_millis(100);

/// The process's shared test install identity. The scratch root lives as long
/// as the process (a static is never dropped). The identity is the production
/// product's, so the tokens carry the production token domain exactly as the
/// zero-argument constructor's do.
pub(crate) fn shared() -> ManagedLocalClientTokens {
    static SHARED: OnceLock<(tempfile::TempDir, ManagedLocalClientTokens)> = OnceLock::new();
    SHARED
        .get_or_init(|| {
            let scratch = tempfile::tempdir().unwrap();
            let paths = RuntimePaths::from_roots(
                &PRODUCTION_IDENTITY,
                scratch.path().join("config"),
                scratch.path().join("data"),
            );
            let tokens = establish_with_retry(RETRIES, PAUSE, || {
                ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths)
            })
            .unwrap_or_else(|error| panic!("establish the test install identity: {error:#}"));
            (scratch, tokens)
        })
        .1
        .clone()
}

/// `ManagedLocalClientTokens::establish()` at the production path, with the
/// same bounded retry. For a test whose subject derives its own tokens from
/// that path, so a scratch identity would not match it.
pub(crate) fn production() -> ManagedLocalClientTokens {
    establish_with_retry(RETRIES, PAUSE, ManagedLocalClientTokens::establish)
        .unwrap_or_else(|error| panic!("establish the production install identity: {error:#}"))
}

/// Whether `error` is the install-identity lock's transient refusal. The
/// alternate form renders the whole context chain.
fn is_lock_busy(error: &anyhow::Error) -> bool {
    format!("{error:#}").contains(LOCK_BUSY)
}

/// Run `establish`, retrying it up to `retries` more times, `pause` apart,
/// only while it answers [`LOCK_BUSY`]. Returns the first success, the first
/// other error, or the last refusal once the bound is spent.
fn establish_with_retry<T>(
    retries: u32,
    pause: Duration,
    mut establish: impl FnMut() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let mut attempts = 0;
    loop {
        match establish() {
            Err(error) if attempts < retries && is_lock_busy(&error) => {
                attempts += 1;
                std::thread::sleep(pause);
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use anyhow::anyhow;

    use super::{establish_with_retry, is_lock_busy, shared, RETRIES};

    /// The refusal as `throttle_base` raises it, under a context layer.
    fn busy() -> anyhow::Error {
        anyhow!("install-identity lock busy; retry shortly").context("acquire install identity")
    }

    /// The refusal holds for every attempt the bound allows and clears on the
    /// next one, so an unbounded loop returns a success after `RETRIES + 2`
    /// calls instead of hanging.
    ///
    /// SABOTAGE ARM: drop the `attempts < retries` guard ⇒ the call count
    /// reads `RETRIES + 2` and the result is `Ok` ⇒ red.
    #[test]
    fn a_refusal_that_outlasts_the_bound_is_returned_after_it() {
        let calls = Cell::new(0_u32);
        let result = establish_with_retry(RETRIES, Duration::ZERO, || {
            calls.set(calls.get() + 1);
            if calls.get() > RETRIES + 1 {
                Ok(())
            } else {
                Err(busy())
            }
        });
        assert_eq!(calls.get(), RETRIES + 1);
        let error = result.expect_err("the spent bound returns the refusal");
        assert!(is_lock_busy(&error), "{error:#}");
    }

    /// SABOTAGE ARM: drop the `is_lock_busy` guard ⇒ each error below is
    /// retried and the call count reads `RETRIES + 1`, not 1 ⇒ red.
    #[test]
    fn an_error_that_is_not_the_lock_refusal_is_returned_without_a_retry() {
        for message in [
            "refusing to establish `throttle` tokens from `throttle-rc` paths",
            "state lock busy",
        ] {
            let calls = Cell::new(0_u32);
            let result = establish_with_retry(RETRIES, Duration::ZERO, || -> anyhow::Result<()> {
                calls.set(calls.get() + 1);
                Err(anyhow!("{message}"))
            });
            assert_eq!(calls.get(), 1, "{message}");
            assert_eq!(result.expect_err(message).to_string(), message);
        }
    }

    #[test]
    fn a_refusal_that_clears_returns_the_success() {
        let calls = Cell::new(0_u32);
        let result = establish_with_retry(RETRIES, Duration::ZERO, || {
            calls.set(calls.get() + 1);
            if calls.get() < 3 {
                Err(busy())
            } else {
                Ok(calls.get())
            }
        });
        assert_eq!(result.unwrap(), 3);
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn the_refusal_is_matched_through_its_context_chain() {
        assert!(is_lock_busy(&busy()));
        assert!(!is_lock_busy(&anyhow!("lock busy")));
    }

    /// The identity is established once per process: two calls carry one
    /// install id.
    ///
    /// SABOTAGE ARM: establish a fresh scratch root per call instead of once
    /// ⇒ two install ids ⇒ red.
    #[test]
    fn the_shared_identity_is_one_identity() {
        assert_eq!(shared().install_id(), shared().install_id());
    }
}
