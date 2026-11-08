//! Characterization tests for the `StateStore` durability contract
//! (`src/state.rs`).
//!
//! These pin the CURRENT persistence behavior so the planned durable
//! state-store tier (docs/redesign-plan-v2.md §7 / phase 6 — replace the
//! whole-file JSON backend with an embedded KV) can be swapped in behind the
//! same `StateStore` API without silently changing what survives a restart.
//! Each test drives a real store backed by a real file, flushes synchronously,
//! reloads a fresh store from the same path, and asserts what round-trips.
//!
//! If a backend refactor changes one of these assertions, that is a durability
//! regression to investigate — not a test to loosen. The load-bearing invariant
//! is the split between DURABLE fields (cooldown, disable, quota, savings,
//! learned capacity) and EPHEMERAL fields (health-check failure counts, budget
//! reservations, in-memory overrides) that must NOT be resurrected on restart.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use throttle::state::StateStore;

/// Unique on-disk path per test; cleaned up by `Cleanup` on drop.
fn temp_state_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut p = std::env::temp_dir();
    p.push(format!(
        "throttle_state_char_{tag}_{}_{nanos}.json",
        std::process::id()
    ));
    p
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(self.0.with_extension("tmp"));
    }
}

// ---------------------------------------------------------------------------
// Durable: cooldown survives persist -> reload
// ---------------------------------------------------------------------------

#[test]
fn cooldown_set_persists_and_survives_reload() {
    let path = temp_state_path("cooldown");
    let _c = Cleanup(path.clone());

    let deadline_ms;
    {
        let store = StateStore::load(&path);
        store.set_cooldown("acct-a", 60_000); // 60s in the future
        deadline_ms = store.account_states()["acct-a"].cooldown_until_ms;
        assert!(deadline_ms > 0, "cooldown deadline should be set");
        assert!(
            !store.is_available("acct-a"),
            "account is unavailable while cooling"
        );
        store.flush_sync();
    }

    let reloaded = StateStore::load(&path);
    let states = reloaded.account_states();
    assert_eq!(
        states["acct-a"].cooldown_until_ms, deadline_ms,
        "cooldown deadline must survive a restart verbatim"
    );
    assert!(
        !reloaded.is_available("acct-a"),
        "a still-future cooldown must keep the account unavailable after reload"
    );
}

// ---------------------------------------------------------------------------
// Durable: disable + auth-failed + quarantine survive reload
// ---------------------------------------------------------------------------

#[test]
fn disable_and_auth_failure_persist_across_reload() {
    let path = temp_state_path("disable");
    let _c = Cleanup(path.clone());

    {
        let store = StateStore::load(&path);
        store.disable_account("disabled-acct");
        store.set_auth_failed("auth-failed-acct");
        store.set_quarantine_until("auth-failed-acct", 1_900_000_000_000);
        store.flush_sync();
    }

    let reloaded = StateStore::load(&path);
    let states = reloaded.account_states();

    assert!(
        states["disabled-acct"].disabled,
        "disable flag must survive restart"
    );
    assert!(
        !reloaded.is_available("disabled-acct"),
        "disabled account stays unavailable after reload"
    );

    let af = &states["auth-failed-acct"];
    assert!(af.auth_failed, "auth_failed flag must survive restart");
    assert!(
        af.disabled,
        "set_auth_failed also disables; both survive restart"
    );
    assert_eq!(
        af.quarantine_until_ms, 1_900_000_000_000,
        "quarantine deadline must round-trip"
    );
    assert_eq!(
        reloaded.auth_failed_accounts(&["auth-failed-acct", "disabled-acct"]),
        vec!["auth-failed-acct"],
        "auth_failed_accounts reflects the restored flag"
    );
}

// ---------------------------------------------------------------------------
// Durable: quota windows round-trip
// ---------------------------------------------------------------------------

#[test]
fn quota_window_round_trips_across_reload() {
    let path = temp_state_path("quota");
    let _c = Cleanup(path.clone());

    let (start_ms, input, output);
    {
        let store = StateStore::load(&path);
        store.record_usage("acct-q", 1200, 340);
        store.record_usage("acct-q", 800, 60);
        let q = &store.quota_snapshot()["acct-q"];
        start_ms = q.window_start_ms;
        input = q.input_tokens;
        output = q.output_tokens;
        assert_eq!(input, 2000);
        assert_eq!(output, 400);
        assert!(start_ms > 0, "window anchor should be set");
        store.flush_sync();
    }

    let reloaded = StateStore::load(&path);
    let q = &reloaded.quota_snapshot()["acct-q"];
    assert_eq!(
        q.window_start_ms, start_ms,
        "quota window anchor must survive restart"
    );
    assert_eq!(q.input_tokens, input, "quota input tokens must round-trip");
    assert_eq!(
        q.output_tokens, output,
        "quota output tokens must round-trip"
    );
    assert_eq!(q.total_tokens(), input + output);
}

// ---------------------------------------------------------------------------
// Durable: savings (daily + all-time) round-trip
// ---------------------------------------------------------------------------

#[test]
fn savings_round_trip_across_reload() {
    let path = temp_state_path("savings");
    let _c = Cleanup(path.clone());

    let (today_in, today_out, today_cost, all_in, all_out, all_cost);
    {
        let store = StateStore::load(&path);
        store.record_global(
            "claude-opus-4-8",
            false,
            throttle::pricing::TokenSpend::uncached(5000, 900),
        );
        store.record_global(
            "claude-opus-4-8",
            false,
            throttle::pricing::TokenSpend::uncached(1000, 100),
        );
        let s = store.savings_snapshot();
        today_in = s.today_input;
        today_out = s.today_output;
        today_cost = s.today_cost_usd;
        all_in = s.all_time_input;
        all_out = s.all_time_output;
        all_cost = s.all_time_cost_usd;
        assert_eq!(today_in, 6000);
        assert_eq!(today_out, 1000);
        assert!(
            today_cost > 0.0,
            "recorded usage should have a nonzero cost"
        );
        store.flush_sync();
    }

    let reloaded = StateStore::load(&path);
    let s = reloaded.savings_snapshot();
    assert_eq!(s.today_input, today_in, "today input must survive restart");
    assert_eq!(
        s.today_output, today_out,
        "today output must survive restart"
    );
    assert_eq!(
        s.today_cost_usd, today_cost,
        "today cost must round-trip exactly"
    );
    assert_eq!(
        s.all_time_input, all_in,
        "all-time input must survive restart"
    );
    assert_eq!(
        s.all_time_output, all_out,
        "all-time output must survive restart"
    );
    assert_eq!(
        s.all_time_cost_usd, all_cost,
        "all-time cost must round-trip exactly"
    );
}

// ---------------------------------------------------------------------------
// Durable: learned admission CAPACITY warm-starts across reload, per namespace
// ---------------------------------------------------------------------------

#[test]
fn learned_admission_capacity_restores_across_reload() {
    let path = temp_state_path("learned");
    let _c = Cleanup(path.clone());

    let mut claude_cap: HashMap<String, (f64, f64)> = HashMap::new();
    claude_cap.insert("acct-1".to_string(), (12.0, 300.0));
    claude_cap.insert("acct-2".to_string(), (8.0, 180.0));
    let mut codex_cap: HashMap<String, (f64, f64)> = HashMap::new();
    codex_cap.insert("acct-1".to_string(), (4.0, 90.0));

    {
        let store = StateStore::load(&path);
        // Default namespace is "claude"; codex capacity is stored under a scope.
        store.set_learned_admission(&claude_cap);
        store.scoped("codex").set_learned_admission(&codex_cap);
        store.flush_sync();
    }

    let reloaded = StateStore::load(&path);
    assert_eq!(
        reloaded.learned_admission(),
        claude_cap,
        "learned capacity for the default (claude) pool must warm-start after restart"
    );
    assert_eq!(
        reloaded.scoped("codex").learned_admission(),
        codex_cap,
        "learned capacity is namespaced per pool and each namespace round-trips"
    );
}

// ---------------------------------------------------------------------------
// Ephemeral: accumulated failure state is NOT resurrected on restart
// ---------------------------------------------------------------------------

#[test]
fn no_accumulated_failure_state_resurrected_on_restart() {
    let path = temp_state_path("ephemeral");
    let _c = Cleanup(path.clone());

    {
        let store = StateStore::load(&path);
        // Drive consecutive health-check failures past the threshold so the
        // DURABLE `health_check_failed` verdict is set (and persisted), while
        // the EPHEMERAL running count accumulates in memory.
        store.record_health_check_failure("sick-acct", 2);
        let count = store.record_health_check_failure("sick-acct", 2);
        assert_eq!(count, 2, "second failure reaches the threshold");
        store.update_last_health_check("sick-acct");

        let (last_ms, failures) = store.health_check_info("sick-acct");
        assert!(last_ms > 0, "last-probe timestamp is set in memory");
        assert_eq!(failures, 2, "failure count accumulates in memory");
        assert!(
            store.is_health_check_failed("sick-acct"),
            "the durable verdict is set once the threshold is crossed"
        );
        store.flush_sync();
    }

    let reloaded = StateStore::load(&path);
    // The durable verdict survives...
    assert!(
        reloaded.is_health_check_failed("sick-acct"),
        "health_check_failed verdict is durable and survives restart"
    );
    // ...but the accumulated failure count and last-probe timestamp are ephemeral
    // (serde-skipped) and MUST come back zeroed — a restart never resurrects
    // accumulated failure state that would corrupt backoff on recovery.
    let (last_ms, failures) = reloaded.health_check_info("sick-acct");
    assert_eq!(
        failures, 0,
        "accumulated health-check failure count must NOT be resurrected on restart"
    );
    assert_eq!(
        last_ms, 0,
        "last-probe timestamp is ephemeral and must NOT be resurrected on restart"
    );
}
