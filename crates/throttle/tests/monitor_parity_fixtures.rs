//! Parity fixtures for `apps/throttle-ios/Sources/MonitorKit/MonitorFolds.swift`.
//!
//! The Swift folds are line-for-line ports of `compute_capacity_cockpit` and
//! `compute_capacity_returns`. This test runs the REAL Rust folds over frozen
//! snapshots and pins the output as JSON pairs the Swift tests decode. With
//! `THROTTLE_WRITE_PARITY_FIXTURES=1` it writes the files; otherwise it fails
//! when a checked-in pair no longer matches the folds.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use throttle::monitor::client::{Fetched, FleetMonitorSnapshot};
use throttle::monitor::model::{
    compute_capacity_cockpit, compute_capacity_returns, AccountGlyph, App, BindingWindow,
    CapacityCockpitView, CapacityReturnsView, EventLevel, PlanInterruption, PoolCapacityRow,
    SessionState,
};

const NOW_MS: u64 = 1_790_000_000_000;
const NOW_SECS: u64 = NOW_MS / 1_000;
const WRITE_ENV: &str = "THROTTLE_WRITE_PARITY_FIXTURES";

fn fixture_dir() -> PathBuf {
    std::env::var_os("THROTTLE_PARITY_OUTPUT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/donor/apps/throttle-ios/Tests/Fixtures/monitor/parity")
        })
}

// ---------------------------------------------------------------------------
// Snapshot builders (JSON, because FleetMonitorSnapshot is Deserialize-only)
// ---------------------------------------------------------------------------

fn account(name: &str, provider: &str, extra: Value) -> Value {
    let mut base =
        json!({ "name": name, "provider": provider, "status": "available", "available": true });
    if let (Some(b), Some(e)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    base
}

fn rate_limit(
    u5: Option<f64>,
    r5: Option<u64>,
    u7: Option<f64>,
    r7: Option<u64>,
    updated_ms: u64,
) -> Value {
    json!({ "utilization_5h": u5, "reset_5h": r5, "utilization_7d": u7, "reset_7d": r7, "updated_ms": updated_ms })
}

fn pool(
    name: &str,
    effective_free: usize,
    accounts: Vec<Value>,
    overflow: Option<Value>,
    totals: Value,
) -> Value {
    let mut status = json!({
        "version": "0.6.48", "started_ms": NOW_MS - 100_000_000, "pool": name,
        "apparent_free": effective_free, "effective_free": effective_free, "accounts": accounts,
        "pressure": { "phase": "steady", "pressure": 0.2, "spill_fraction": 0.0, "queue_depth": 0,
                      "in_flight": 1, "max_in_flight": 8, "overflow_in_flight": 0, "overflow_max_in_flight": 2 },
        "savings": { "today_cost_usd": 100.0, "today_paid_usd": 10.0, "week_paid_usd": 50.0 },
        "recent_requests": []
    });
    if let Some(o) = overflow {
        status["overflow"] = o;
    }
    json!({
        "pool": name,
        "status": status,
        "sessions": { "pool": name, "now_ms": NOW_MS, "sessions": [] },
        "throughput_1h": { "pool": name, "bucket_secs": 60, "window_secs": 3600, "now_ms": NOW_MS, "buckets": [], "totals": totals }
    })
}

fn totals(reqs: u64, paid_reqs: u64, attempts: u64) -> Value {
    json!({ "ts": 0, "reqs": reqs, "paid_reqs": paid_reqs, "attempts": attempts })
}

fn snapshot(id: &str, pools: Vec<(&str, Value)>) -> Value {
    let mut map = serde_json::Map::new();
    for (name, pool) in pools {
        map.insert(name.to_owned(), pool);
    }
    json!({
        "schema": "throttle.fleet.v1", "version": 1, "snapshot_id": id, "generated_ms": NOW_MS,
        "history_window": "1h", "event_cursor": "e:1", "events": [], "pools": Value::Object(map)
    })
}

/// The kimi/deepseek wire's fake disabled Overflow default (capacity_paid_lane must yield None).
fn fake_disabled_overflow() -> Value {
    json!({ "enabled": false, "account": null, "daily_budget_usd": 0.0, "spend_today_usd": 0.0,
            "reserved_today_usd": 0.0, "budget_alert_level_pct": 0 })
}

// ---------------------------------------------------------------------------
// The four cases
// ---------------------------------------------------------------------------

fn basic_mixed() -> Value {
    snapshot(
        "parity-basic-mixed",
        vec![
            (
                "claude",
                pool(
                    "claude",
                    1,
                    vec![
                        account(
                            "claude-a",
                            "anthropic",
                            json!({
                "utilization_5h": 0.0, "utilization_7d": 0.0,
                "rate_limit": rate_limit(Some(0.42), Some(NOW_SECS + 3_600), Some(0.61), Some(NOW_SECS + 400_000), NOW_MS - 100_000) }),
                        ),
                        account(
                            "claude-b",
                            "anthropic",
                            json!({
                "status": "exhausted", "available": false, "quota_exhausted": true, "exhaustion_reset": NOW_SECS + 7_200,
                "model_cooldowns": { "fable": NOW_MS + 1_000_000 },
                "rate_limit": rate_limit(Some(1.0), Some(NOW_SECS + 7_200), Some(0.7), Some(NOW_SECS + 400_000), NOW_MS - 50_000) }),
                        ),
                    ],
                    Some(
                        json!({ "enabled": true, "account": "claude-api", "daily_budget_usd": 1500.0, "spend_today_usd": 120.5,
                        "reserved_today_usd": 4.5, "budget_alert_level_pct": 0, "effective_daily_budget_usd": 1500.0 }),
                    ),
                    totals(120, 20, 130),
                ),
            ),
            (
                "codex",
                pool(
                    "codex",
                    1,
                    vec![account(
                        "codex-a",
                        "openai",
                        json!({
                "codex_resources": { "paid_credits": { "has_credits": true, "unlimited": false, "balance": "42.00", "unit": "USD" } },
                "rate_limit": rate_limit(Some(0.1), Some(NOW_SECS + 3_000), None, None, NOW_MS - 1_000) }),
                    )],
                    None,
                    totals(30, 0, 30),
                ),
            ),
            (
                "kimi",
                pool(
                    "kimi",
                    1,
                    vec![
                        account(
                            "kimi-a",
                            "kimi",
                            json!({
                "rate_limit": { "utilization_5h": 0.3, "reset_5h": NOW_SECS + 1_000, "utilization_7d": 0.2, "reset_7d": NOW_SECS + 500_000,
                                "parallel_limit": 5, "parallel_in_flight": 2,
                                "booster_wallet": { "balance_cents": 1200, "total_cents": 5000, "currency": "CNY" }, "updated_ms": NOW_MS } }),
                        ),
                        account(
                            "kimi-b",
                            "kimi",
                            json!({
                "plan_health": { "state": "edge_blocked", "until_ms": NOW_MS + 60_000 },
                "rate_limit": rate_limit(Some(0.95), Some(NOW_SECS + 900), None, None, NOW_MS) }),
                        ),
                    ],
                    Some(fake_disabled_overflow()),
                    totals(10, 0, 10),
                ),
            ),
            (
                "deepseek",
                pool(
                    "deepseek",
                    1,
                    vec![account("ds-key", "deepseek", json!({}))],
                    Some(fake_disabled_overflow()),
                    totals(5, 5, 5),
                ),
            ),
        ],
    )
}

/// Review Focus 3: flat utilization residue with `rate_limit: null` is NOT evidence.
fn residue_only() -> Value {
    snapshot(
        "parity-residue-only",
        vec![
            (
                "claude",
                pool(
                    "claude",
                    1,
                    vec![account(
                        "claude-a",
                        "anthropic",
                        json!({
                "utilization_5h": 0.95, "reset_5h": NOW_SECS + 3_600, "utilization_7d": 0.99, "reset_7d": NOW_SECS + 400_000, "rate_limit": null }),
                    )],
                    None,
                    totals(0, 0, 0),
                ),
            ),
            (
                "codex",
                pool(
                    "codex",
                    0,
                    vec![account(
                        "codex-a",
                        "openai",
                        json!({ "utilization_5h": 0.5, "utilization_7d": 0.5, "rate_limit": null }),
                    )],
                    None,
                    totals(0, 0, 0),
                ),
            ),
        ],
    )
}

fn stale_and_low() -> Value {
    snapshot(
        "parity-stale-and-low",
        vec![
            (
                "claude",
                pool(
                    "claude",
                    1,
                    vec![account(
                        "claude-a",
                        "anthropic",
                        json!({
                "rate_limit": rate_limit(Some(0.5), Some(NOW_SECS + 3_600), None, None, NOW_MS - 900_000) }),
                    )],
                    None,
                    totals(50, 0, 50),
                ),
            ),
            (
                "codex",
                pool(
                    "codex",
                    0,
                    vec![
                        account(
                            "codex-a",
                            "openai",
                            json!({
                "status": "billing_inactive", "available": false,
                "plan_health": { "state": "billing_suspended", "since_ms": NOW_MS - 10_000, "hits": 4 },
                "rate_limit": rate_limit(Some(0.2), Some(NOW_SECS + 100), None, None, NOW_MS) }),
                        ),
                        account(
                            "codex-b",
                            "openai",
                            json!({
                "status": "reauth_required", "available": false, "auth_failed": true,
                "plan_health": { "state": "reauth_required" } }),
                        ),
                    ],
                    None,
                    totals(0, 0, 0),
                ),
            ),
        ],
    )
}

fn returns_curve() -> Value {
    snapshot(
        "parity-returns-curve",
        vec![
            (
                "claude",
                pool(
                    "claude",
                    1,
                    vec![
                        account("claude-ok", "anthropic", json!({})),
                        account(
                            "claude-b",
                            "anthropic",
                            json!({ "status": "exhausted", "available": false, "quota_exhausted": true, "exhaustion_reset": NOW_SECS + 3_600 }),
                        ),
                        account(
                            "claude-noreset",
                            "anthropic",
                            json!({ "status": "exhausted", "available": false, "quota_exhausted": true }),
                        ),
                        account(
                            "claude-dead",
                            "anthropic",
                            json!({ "status": "reauth_required", "available": false, "auth_failed": true }),
                        ),
                        account(
                            "claude-api",
                            "anthropic",
                            json!({ "status": "available", "available": true }),
                        ),
                    ],
                    Some(
                        json!({ "enabled": true, "account": "claude-api", "daily_budget_usd": 1500.0, "spend_today_usd": 0.0,
                        "reserved_today_usd": 0.0, "budget_alert_level_pct": 0 }),
                    ),
                    totals(0, 0, 0),
                ),
            ),
            (
                "codex",
                pool(
                    "codex",
                    1,
                    vec![
                        account("codex-ok", "openai", json!({})),
                        account(
                            "codex_past",
                            "openai",
                            json!({ "status": "exhausted", "available": false, "quota_exhausted": true, "exhaustion_reset": NOW_SECS - 10 }),
                        ),
                        account(
                            "codex-x",
                            "openai",
                            json!({ "status": "reauth_required", "available": false }),
                        ),
                    ],
                    None,
                    totals(0, 0, 0),
                ),
            ),
            (
                "kimi",
                pool(
                    "kimi",
                    0,
                    vec![account(
                        "kimi/soon",
                        "kimi",
                        json!({ "status": "exhausted", "available": false, "quota_exhausted": true, "exhaustion_reset": NOW_SECS + 600 }),
                    )],
                    None,
                    totals(0, 0, 0),
                ),
            ),
            (
                "deepseek",
                pool(
                    "deepseek",
                    1,
                    vec![account(
                        "ds",
                        "deepseek",
                        json!({ "available": false, "quota_exhausted": true, "exhaustion_reset": NOW_SECS + 5 }),
                    )],
                    None,
                    totals(0, 0, 0),
                ),
            ),
        ],
    )
}

/// W7 (08b): the sessions, accounts, traffic and events that the real
/// monitor derives from one Fleet snapshot through `App::apply`.
fn tabs_mixed() -> Value {
    let mut snap = snapshot(
        "parity-tabs-mixed",
        vec![
            (
                "claude",
                pool(
                    "claude",
                    2,
                    vec![
                        account(
                            "claude-a",
                            "anthropic",
                            json!({
                                "admission": { "in_flight": 2, "limit": 4.0, "recent_429": 0.0, "rpm": 6.0 },
                                "rate_limit": rate_limit(Some(0.42), Some(NOW_SECS + 3_600), Some(0.61), Some(NOW_SECS + 400_000), NOW_MS - 100_000)
                            }),
                        ),
                        account(
                            "claude-cool",
                            "anthropic",
                            json!({
                                "status": "exhausted", "available": false, "quota_exhausted": true,
                                "exhaustion_reset": NOW_SECS + 35 * 3_600, "cooldown_until_ms": NOW_MS + 3_000
                            }),
                        ),
                        account(
                            "claude-burst",
                            "anthropic",
                            json!({ "status": "cooling", "available": false, "cooldown_until_ms": NOW_MS + 3_000 }),
                        ),
                        account(
                            "claude-quarantined",
                            "anthropic",
                            json!({
                                "status": "reauth_required", "available": false, "auth_failed": true,
                                "quarantine_until_ms": NOW_MS + 600_000
                            }),
                        ),
                        account(
                            "claude-api",
                            "anthropic-api",
                            json!({ "admission": { "in_flight": 4, "limit": 4.0, "recent_429": 0.0, "rpm": 9.0 } }),
                        ),
                    ],
                    Some(json!({
                        "enabled": true, "account": "claude-api", "daily_budget_usd": 500.0,
                        "spend_today_usd": 3.10, "reserved_today_usd": 0.85, "budget_alert_level_pct": 50
                    })),
                    json!({
                        "ts": 0, "sub_in": 3_000, "sub_cache_in": 4_500, "sub_out": 1_500,
                        "paid_in": 400, "paid_cache_in": 500, "paid_out": 100, "attempts": 10,
                        "n429": 1, "paid_usd": 0.25
                    }),
                ),
            ),
            (
                "codex",
                pool(
                    "codex",
                    1,
                    vec![account("codex-a", "openai", json!({}))],
                    None,
                    totals(30, 0, 30),
                ),
            ),
        ],
    );

    snap["pools"]["claude"]["sessions"]["sessions"] = json!([
        {
            "key": "k-slow", "trace": "host/wt/s2/main", "session_id": "s2", "agent_id": "",
            "account": "claude-a", "model": "claude-fable-5", "req_count": 3, "tok_per_min": 50.0,
            "usd_per_hour": 0.0, "paid_count": 0, "classifier_count": 3, "downgraded_5m": 0, "last_ts_ms": NOW_MS
        },
        {
            "key": "k-fast", "trace": "host/wt/s1/main", "session_id": "s1", "agent_id": "explore-a3f",
            "account": "claude-a", "model": "claude-fable-5", "req_count": 12, "tok_per_min": 9_000.0,
            "usd_per_hour": 0.0, "paid_count": 0, "classifier_count": 0, "downgraded_5m": 0, "last_ts_ms": NOW_MS
        },
        {
            "key": "k-down", "trace": "", "session_id": "0123456789abcdef", "agent_id": "", "account": "claude-api",
            "model": "claude-opus-4-8-20250915", "req_count": 4, "tok_per_min": 500.0, "usd_per_hour": 1.5,
            "paid_count": 4, "classifier_count": 0, "downgraded_5m": 1, "last_ts_ms": NOW_MS
        }
    ]);
    snap["pools"]["codex"]["sessions"]["sessions"] = json!([
        {
            "key": "k-codex", "trace": "", "session_id": "", "agent_id": "", "account": "codex-a",
            "model": "gpt-5-codex", "req_count": 2, "tok_per_min": 700.0, "usd_per_hour": 0.0,
            "paid_count": 0, "classifier_count": 0, "downgraded_5m": 0, "last_ts_ms": NOW_MS
        }
    ]);

    let m0 = NOW_SECS / 60 * 60 - 120;
    snap["pools"]["claude"]["throughput_1h"]["buckets"] = json!([
        { "ts": m0, "sub_in": 1_000, "sub_cache_in": 1_500, "sub_out": 500, "attempts": 10, "n429": 1 },
        { "ts": m0 + 60, "sub_in": 2_000, "sub_cache_in": 3_000, "sub_out": 1_000,
          "paid_in": 400, "paid_cache_in": 500, "paid_out": 100 }
    ]);
    snap["event_cursor"] = json!("e:14");
    snap["events"] = json!([
        { "cursor": 13, "pool": "claude", "lane": "subscription", "level": "warn", "kind": "cooldown",
          "message": "claude-cool cooling", "at_ms": NOW_MS - 10_000 },
        { "cursor": 14, "pool": "", "lane": "paid", "level": "error", "kind": "budget",
          "message": "50% committed", "at_ms": NOW_MS - 5_000 },
        { "cursor": 12, "pool": "codex", "lane": "subscription", "level": "notice", "kind": "phase",
          "message": "steady", "at_ms": NOW_MS - 20_000 }
    ]);
    snap
}

fn cases() -> Vec<(&'static str, Value)> {
    vec![
        ("basic_mixed", basic_mixed()),
        ("residue_only", residue_only()),
        ("stale_and_low", stale_and_low()),
        ("returns_curve", returns_curve()),
        ("tabs_mixed", tabs_mixed()),
    ]
}

// ---------------------------------------------------------------------------
// View → JSON (camelCase; the shape ParitySupport.swift decodes)
// ---------------------------------------------------------------------------

fn window(w: Option<BindingWindow>) -> Value {
    w.map(|w| Value::String(w.label().to_owned()))
        .unwrap_or(Value::Null)
}

fn row_json(row: &PoolCapacityRow) -> Value {
    json!({
        "pool": row.pool,
        "subscription": row.subscription,
        "effectiveFree": row.effective_free,
        "accounts": row.accounts,
        "reported": row.reported,
        "unreported": row.unreported,
        "worstUtil": row.worst_util,
        "worstWindow": window(row.worst_window),
        "recovery": row.recovery.map(|r| json!({ "window": r.window.label(), "remainingMs": r.remaining_ms })),
        "low": row.low,
        "modelCooldownAccounts": row.model_cooldown_accounts,
        "codexCredits": row.codex_credits.as_ref().map(|c| json!({ "unlimited": c.unlimited, "balance": c.balance, "unit": c.unit })),
        "kimiParallel": row.kimi_parallel.map(|(i, l)| json!({ "inFlight": i, "limit": l })),
        "booster": row.booster.as_ref().map(|b| json!({ "balanceCents": b.balance_cents, "totalCents": b.total_cents, "currency": b.currency })),
        "interruption": match row.interruption {
            None => Value::Null,
            Some(PlanInterruption::BillingSuspended) => json!({ "kind": "billing_suspended" }),
            Some(PlanInterruption::ReauthRequired { count }) => json!({ "kind": "reauth_required", "count": count }),
            Some(PlanInterruption::EdgeBlocked { until_ms }) => json!({ "kind": "edge_blocked", "untilMs": until_ms }),
        },
        "staleAgeMs": row.stale_age_ms,
        "paid": row.paid.as_ref().map(|p| json!({ "enabled": p.enabled, "account": p.account, "committedUsd": p.committed_usd,
                                                  "budgetUsd": p.budget_usd, "alertLevelPct": p.alert_level_pct })),
    })
}

fn cockpit_json(view: &CapacityCockpitView) -> Value {
    json!({
        "pools": view.pools.iter().map(row_json).collect::<Vec<_>>(),
        "fleet": {
            "effectiveFree": view.fleet.effective_free,
            "accounts": view.fleet.accounts,
            "segments": view.fleet.segments.iter().map(|s| json!({ "pool": s.pool, "accounts": s.accounts, "worstUtil": s.worst_util })).collect::<Vec<_>>(),
            "apiCommittedUsd": view.fleet.api_committed_usd,
            "apiBudgetUsd": view.fleet.api_budget_usd,
            "apiLanes": view.fleet.api_lanes,
            "todayPaidReqs": view.fleet.today_paid_reqs,
            "todayAttempts": view.fleet.today_attempts,
        },
        "low": view.low.as_ref().map(|l| json!({ "pool": l.pool, "window": window(l.window), "worstUtil": l.worst_util })),
    })
}

fn returns_json(view: &CapacityReturnsView) -> Value {
    json!({
        "generatedMs": view.generated_ms,
        "availableNow": view.available_now,
        "returns": view.returns.iter().map(|r| json!({ "resetSecs": r.reset_secs, "pool": r.pool, "label": r.label })).collect::<Vec<_>>(),
        "blockedUnknown": view.blocked_unknown,
        "excluded": view.excluded,
        "total": view.total,
    })
}

fn tabs_json(snapshot_json: &Value) -> Value {
    let snapshot: FleetMonitorSnapshot = serde_json::from_value(snapshot_json.clone())
        .expect("tabs snapshot deserializes as FleetMonitorSnapshot");
    // A remote base disables the filesystem/tmux enrichment worker in the
    // monitor, keeping this oracle deterministic and content-free.
    let mut app = App::new("http://10.99.99.99:8484");
    app.apply(Fetched::FleetSnapshot(Box::new(snapshot)), NOW_MS);
    let sessions = app
        .session_rows()
        .iter()
        .map(|r| {
            json!({
                "key": r.key, "display": r.display, "agent": r.agent, "pool": r.pool, "model": r.model,
                "reqCount": r.req_count, "tokPerMin": r.tok_per_min, "usdPerHour": r.usd_per_hour,
                "state": match r.state {
                    SessionState::Ok => "Ok", SessionState::Down => "Down", SessionState::Paid => "Paid",
                    SessionState::Clf => "Clf", SessionState::Cooling => "Cooling"
                }
            })
        })
        .collect::<Vec<_>>();
    let accounts = app
        .account_rows()
        .iter()
        .map(|r| {
            json!({
                "glyph": match r.glyph {
                    AccountGlyph::Ok => "Ok", AccountGlyph::Cooling => "Cooling",
                    AccountGlyph::Failed => "Failed", AccountGlyph::Paid => "Paid"
                },
                "name": r.name, "paidLane": r.paid_lane, "subscription": r.subscription,
                "coolNote": r.cool_note, "quarantineNote": r.quarantine_note,
                "spendDisplay": r.spend_display, "inFlight": r.in_flight, "rpm": r.rpm
            })
        })
        .collect::<Vec<_>>();
    let traffic = app.traffic().map(|t| {
        json!({
            "window": t.window.label(),
            "buckets": t.buckets.iter().map(|b| json!({
                "ts": b.ts, "subTok": b.sub_tok, "paidTok": b.paid_tok, "r429Rate": b.r429_rate
            })).collect::<Vec<_>>(),
            "peakTokMin": t.peak_tok_min, "peakAtMs": t.peak_at_ms,
            "totals": {
                "tok": t.totals.tok, "subTok": t.totals.sub_tok, "paidTok": t.totals.paid_tok,
                "paidUsd": t.totals.paid_usd, "r429Rate": t.totals.r429_rate
            }
        })
    });
    let events = app
        .events()
        .iter()
        .map(|e| {
            json!({
                "tsMs": e.ts_ms,
                "level": match e.level { EventLevel::Info => "info", EventLevel::Warn => "warn", EventLevel::Error => "error" },
                "scope": e.scope, "msg": e.msg
            })
        })
        .collect::<Vec<_>>();
    json!({ "snapshot": snapshot_json, "sessions": sessions, "accounts": accounts, "traffic_1h": traffic, "events": events })
}

fn pair_for(snapshot_json: &Value) -> Value {
    let snapshot: FleetMonitorSnapshot = serde_json::from_value(snapshot_json.clone())
        .expect("parity snapshot deserializes as FleetMonitorSnapshot");
    let cockpit = compute_capacity_cockpit(&snapshot);
    let returns = compute_capacity_returns(&snapshot);
    json!({ "snapshot": snapshot_json, "cockpit": cockpit_json(&cockpit), "returns": returns_json(&returns) })
}

// ---------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------

#[test]
fn parity_fixtures_match_the_real_folds() {
    let write = std::env::var_os(WRITE_ENV).is_some_and(|v| v == "1");
    let dir = fixture_dir();
    if write {
        fs::create_dir_all(&dir).expect("create parity fixture dir");
    }
    let mut mismatches = Vec::new();
    for (name, snapshot_json) in cases() {
        let pair = if name == "tabs_mixed" {
            tabs_json(&snapshot_json)
        } else {
            pair_for(&snapshot_json)
        };
        let path = dir.join(format!("{name}.json"));
        let rendered = serde_json::to_string_pretty(&pair).expect("render pair") + "\n";
        if write {
            fs::write(&path, rendered).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
            continue;
        }
        let on_disk = fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "{} missing ({e}); run with {WRITE_ENV}=1 through buildctl to generate",
                path.display()
            )
        });
        let on_disk: Value = serde_json::from_str(&on_disk).expect("parity fixture is JSON");
        if on_disk != pair {
            mismatches.push(name);
        }
    }
    assert!(
        mismatches.is_empty(),
        "parity fixtures drifted from model.rs folds: {mismatches:?}; regenerate with {WRITE_ENV}=1 and commit the new pairs"
    );
}

/// The cases themselves must hit the evidence-discipline branches the Swift port is judged on.
#[test]
fn parity_cases_cover_the_evidence_branches() {
    let residue: FleetMonitorSnapshot = serde_json::from_value(residue_only()).unwrap();
    let cockpit = compute_capacity_cockpit(&residue);
    let claude = cockpit.pools.iter().find(|r| r.pool == "claude").unwrap();
    assert_eq!(
        claude.reported, 0,
        "flat utilization residue must not count as evidence"
    );
    assert_eq!(claude.worst_util, None);
    assert!(!claude.low, "effective_free 1 and no evidence is not LOW");
    let codex = cockpit.pools.iter().find(|r| r.pool == "codex").unwrap();
    assert!(codex.low, "effective_free 0 is LOW even without evidence");
    assert_eq!(cockpit.low.as_ref().map(|l| l.pool.as_str()), Some("codex"));

    let stale: FleetMonitorSnapshot = serde_json::from_value(stale_and_low()).unwrap();
    let cockpit = compute_capacity_cockpit(&stale);
    let claude = cockpit.pools.iter().find(|r| r.pool == "claude").unwrap();
    assert_eq!(claude.stale_age_ms, Some(900_000));
    let codex = cockpit.pools.iter().find(|r| r.pool == "codex").unwrap();
    assert_eq!(codex.interruption, Some(PlanInterruption::BillingSuspended));

    let curve: FleetMonitorSnapshot = serde_json::from_value(returns_curve()).unwrap();
    let returns = compute_capacity_returns(&curve);
    // claude: 5 accounts minus the overflow account `claude-api` = 4; codex 3; kimi 1; deepseek never enters.
    assert_eq!(
        returns.total, 8,
        "claude 4 (overflow account skipped) + codex 3 + kimi 1 (deepseek never enters)"
    );
    assert_eq!(returns.available_now, 2, "claude-ok, codex-ok");
    assert_eq!(
        returns
            .returns
            .iter()
            .map(|r| r.label.as_str())
            .collect::<Vec<_>>(),
        vec!["soon", "b"]
    );
    assert_eq!(
        returns.blocked_unknown, 2,
        "claude-noreset (no reset), codex_past (reset in the past)"
    );
    assert_eq!(
        returns.excluded, 2,
        "claude-dead (auth_failed), codex-x (status reauth_required)"
    );
    assert_eq!(returns.plateau(), 4);
    assert_eq!(
        returns.available_now
            + returns.returns.len() as u32
            + returns.blocked_unknown
            + returns.excluded,
        returns.total
    );
}

#[test]
fn tabs_case_covers_the_tab_fold_branches() {
    let pair = tabs_json(&tabs_mixed());
    let states: Vec<&str> = pair["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["state"].as_str().unwrap())
        .collect();
    let keys: Vec<&str> = pair["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, vec!["k-fast", "k-codex", "k-down", "k-slow"]);
    assert_eq!(states, vec!["Ok", "Ok", "Down", "Clf"]);
    assert_eq!(pair["sessions"][2]["display"], "01234567");
    assert_eq!(pair["sessions"][2]["model"], "opus-4-8");
    assert_eq!(pair["sessions"][1]["display"], "(untraced)");
    let glyphs: Vec<&str> = pair["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["glyph"].as_str().unwrap())
        .collect();
    assert_eq!(glyphs, vec!["Ok", "Cooling", "Cooling", "Failed", "Paid"]);
    assert_eq!(pair["accounts"][1]["coolNote"], "quota reset 1d11h");
    assert_eq!(pair["accounts"][2]["coolNote"], "burst→ 3s");
    assert_eq!(
        pair["accounts"][3]["quarantineNote"],
        "invalid_grant · quarantined 10m"
    );
    assert_eq!(
        pair["accounts"][4]["spendDisplay"],
        "$3.10 today · $496 left"
    );
    assert_eq!(pair["traffic_1h"]["totals"]["tok"], 10_000);
    assert!((pair["traffic_1h"]["peakTokMin"].as_f64().unwrap() - 7_000.0).abs() < 1e-9);
    let levels: Vec<&str> = pair["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["level"].as_str().unwrap())
        .collect();
    assert_eq!(levels, vec!["warn", "error", "info"]);
    assert_eq!(pair["events"][1]["scope"], "fleet");
    assert_eq!(
        pair["events"][0]["msg"],
        "cooldown · subscription · claude-cool cooling"
    );
}
