//! Fleet account inventory grouped by independently-routable provider pool.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::monitor::client::{AccountStatus, FleetPoolSnapshot};
use crate::monitor::model::App;
use crate::monitor::util;

use super::{bold, fg, truncate, AMBER, DIM, GREEN, RED, WHITE};

pub(super) fn draw(f: &mut Frame, area: Rect, app: &App) {
    let Some(snapshot) = app.fleet_snapshot() else {
        f.render_widget(Paragraph::new("waiting for Fleet account inventory…"), area);
        return;
    };
    let visible = crate::monitor::model::MONITOR_POOLS
        .into_iter()
        .filter(|pool| crate::monitor::model::pool_column_visible(app.scope, pool, snapshot))
        .collect::<Vec<_>>();
    let constraints = account_column_constraints(visible.len());
    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(constraints)
        .split(area);
    let now_secs = util::now_ms_pub() / 1_000;
    let scroll = app.accounts_scroll.min(scroll_limit(app));
    for (index, pool_name) in visible.into_iter().enumerate() {
        draw_pool(
            f,
            columns[index],
            snapshot.pools.get(pool_name),
            pool_name,
            scroll,
            now_secs,
        );
    }
}

fn account_column_constraints(visible_count: usize) -> Vec<Constraint> {
    match visible_count {
        0 => Vec::new(),
        1 => vec![Constraint::Percentage(100)],
        count => vec![Constraint::Ratio(1, count as u32); count],
    }
}

/// The last content line in the tallest visible account column. Use the
/// renderer's actual rows so optional model evidence remains reachable.
pub(crate) fn scroll_limit(app: &App) -> usize {
    let Some(snapshot) = app.fleet_snapshot() else {
        return 0;
    };
    let now_secs = util::now_ms_pub() / 1_000;
    crate::monitor::model::MONITOR_POOLS
        .into_iter()
        .filter(|pool| crate::monitor::model::pool_column_visible(app.scope, pool, snapshot))
        .filter_map(|pool| snapshot.pools.get(pool))
        .map(|pool| {
            pool.status
                .accounts
                .iter()
                .map(|account| account_lines(account, now_secs).len())
                .sum()
        })
        .max()
        .unwrap_or(0)
}

fn draw_pool(
    f: &mut Frame,
    area: Rect,
    pool: Option<&FleetPoolSnapshot>,
    pool_name: &str,
    scroll: usize,
    now_secs: u64,
) {
    let label = match pool_name {
        "claude" => "Claude",
        "codex" => "Codex",
        "kimi" => "Kimi",
        "deepseek" => "DeepSeek",
        "muse-code" => "Muse Code",
        "zai" => "Z.ai",
        _ => "Unknown",
    };
    let Some(pool) = pool else {
        f.render_widget(
            Paragraph::new("Unknown — pool inventory absent").block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" {label} ")),
            ),
            area,
        );
        return;
    };
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("{:<24}", "ACCOUNT"), fg(DIM)),
        Span::styled(format!("{:<20}", "PLAN HEALTH"), fg(DIM)),
        Span::styled("ADMISSION / WINDOW EVIDENCE (UTC)", fg(DIM)),
    ])];
    let mut accounts = pool.status.accounts.iter().collect::<Vec<_>>();
    accounts.sort_by(
        |left, right| match (&left.plan_health, &right.plan_health) {
            (Some(left), Some(right)) => left.cmp(right),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => left.name.cmp(&right.name),
        },
    );
    for account in accounts {
        lines.extend(account_lines(account, now_secs));
    }
    if pool.status.accounts.is_empty() {
        lines.push(Line::from(Span::styled(
            "No accounts configured for this pool",
            fg(DIM),
        )));
    }
    f.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(fg(DIM))
                    .title(format!(
                        " {label} · {} account(s) ",
                        pool.status.accounts.len()
                    )),
            )
            .scroll((scroll as u16, 0)),
        area,
    );
}

fn account_lines(account: &AccountStatus, now_secs: u64) -> Vec<Line<'static>> {
    let (health_label, glyph, color) = match account.plan_health.as_ref() {
        Some(health @ crate::plan_health::PlanHealth::BillingSuspended { .. })
        | Some(health @ crate::plan_health::PlanHealth::ReauthRequired)
        | Some(health @ crate::plan_health::PlanHealth::EdgeBlocked { .. }) => {
            (health.label(), "×", RED)
        }
        Some(health @ crate::plan_health::PlanHealth::CapacityFlagged { .. }) => {
            (health.label(), "⚑", AMBER)
        }
        Some(health @ crate::plan_health::PlanHealth::WeeklyExhausted { .. })
        | Some(health @ crate::plan_health::PlanHealth::FiveHourExhausted { .. })
        | Some(health @ crate::plan_health::PlanHealth::Warming { .. }) => {
            (health.label(), "◐", AMBER)
        }
        Some(health @ crate::plan_health::PlanHealth::Live) => (health.label(), "●", GREEN),
        Some(health @ crate::plan_health::PlanHealth::Unknown) => (health.label(), "·", DIM),
        None => match account.status.as_str() {
            "available" => ("LIVE", "●", GREEN),
            "cooling" => ("WARMING", "◐", AMBER),
            _ => ("UNKNOWN", "·", DIM),
        },
    };
    let admission = account
        .admission
        .as_ref()
        .map(|a| format!("{} currently in-flight", a.in_flight))
        .unwrap_or_else(|| "Unknown".to_owned());
    let (five_hour, seven_day) = window_evidence(account, now_secs);
    let access = access_evidence(account, now_secs.saturating_mul(1_000));
    let failure = failure_evidence(account, now_secs.saturating_mul(1_000));
    let families = if account.model_cooldowns.is_empty() {
        "families: dynamic / no active breaker".to_owned()
    } else {
        format!(
            "families cooling: {}",
            account
                .model_cooldowns
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let mut lines = vec![
        Line::from(vec![
            Span::styled(format!("{glyph} "), bold(color)),
            Span::styled(format!("{:<22}", truncate(&account.name, 21)), fg(WHITE)),
            Span::styled(format!("{:<20}", truncate(health_label, 19)), bold(color)),
            Span::styled(admission, fg(WHITE)),
        ]),
        Line::from(vec![
            Span::styled("  ", fg(DIM)),
            Span::styled(five_hour, fg(DIM)),
        ]),
        Line::from(vec![
            Span::styled("  ", fg(DIM)),
            Span::styled(format!("{:<45}", seven_day), fg(DIM)),
            Span::styled(families, fg(DIM)),
        ]),
        Line::from(vec![
            Span::styled("  ", fg(DIM)),
            Span::styled(format!("{access} · {failure}"), fg(DIM)),
        ]),
    ];
    if let Some(resources) = account.codex_resources.as_ref() {
        let paid = match resources.paid_credits.as_ref() {
            Some(credits) if credits.unlimited => "paid credits: unlimited".to_owned(),
            Some(credits) => format!(
                "paid credits: {} {}",
                credits.balance.as_deref().unwrap_or("unknown"),
                credits.unit
            ),
            None => "paid credits: unknown".to_owned(),
        };
        let resets = resources
            .earned_reset_credits_available
            .map(|count| count.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        lines.push(Line::from(vec![
            Span::styled("  ", fg(DIM)),
            Span::styled(
                format!(
                    "{paid} · earned resets: {resets} · consumed: {} · {} / {}",
                    resources.resets_consumed_total, resources.lifecycle, resources.freshness
                ),
                fg(DIM),
            ),
        ]));
    }
    if let Some(evidence) = kimi_resource_evidence(account) {
        lines.push(Line::from(vec![
            Span::styled("  ", fg(DIM)),
            Span::styled(evidence, fg(DIM)),
        ]));
    }
    if let Some(evidence) = deepseek_lane_evidence(account) {
        lines.push(Line::from(vec![
            Span::styled("  ", fg(DIM)),
            Span::styled(evidence, fg(DIM)),
        ]));
    }
    for evidence in fable_evidence(account, now_secs) {
        lines.push(Line::from(Span::styled(format!("  {evidence}"), fg(DIM))));
    }
    lines
}

/// The provider's Fable weekly limit with the time it was observed.
fn fable_limit_line(limit: &crate::provider::anthropic_usage::FableLimit, now_secs: u64) -> String {
    let observed = util::fmt_utc_date_minute(limit.observed_ms / 1_000);
    match limit.reset_secs {
        Some(reset) if reset <= now_secs => format!(
            "Fable limit: window reset {}; last reading {:.0}% used as of {observed}",
            util::fmt_utc_date_minute(reset),
            limit.used_percent
        ),
        reset => format!(
            "Fable limit: {:.0}% left{} · as of {observed}",
            100.0 - limit.used_percent,
            reset
                .map(|reset| format!(" · reset {}", util::fmt_utc_date_minute(reset)))
                .unwrap_or_default()
        ),
    }
}

fn fable_evidence(account: &AccountStatus, now_secs: u64) -> Vec<String> {
    if !matches!(account.provider.as_str(), "anthropic" | "anthropic-api") {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let cooldown = account
        .model_cooldowns
        .get("fable")
        .filter(|until| **until > now_secs.saturating_mul(1_000))
        .map(|until| {
            format!(
                "Fable (incl. 5.1): routing cooldown until {}",
                util::fmt_utc_date_minute(*until / 1_000)
            )
        });
    if let Some(cooldown) = cooldown {
        lines.push(cooldown);
    }
    if let Some(limit) = &account.fable_limit {
        lines.push(fable_limit_line(limit, now_secs));
    } else if account.provider == "anthropic" {
        // Without a provider Fable-limit reading, a cooldown is not a
        // percentage. A paid API-key lane has no subscription allowance.
        lines.push("Fable 5.1 allowance: not separately reported".to_owned());
    }
    if let Some(rate) = account
        .rate_limit
        .as_ref()
        .filter(|_| account.fable_limit.is_none())
        .filter(|rate| rate.utilization_7d_oi.is_some() || rate.status_7d_oi.is_some())
    {
        let meter = window_utilization(
            "7d included overage (shared, latest response)",
            rate.utilization_7d_oi,
        );
        let status = rate.status_7d_oi.as_deref().unwrap_or("unknown");
        let reset = rate
            .reset_7d_oi
            .map(|reset| format!(" · reset {}", util::fmt_utc_date_minute(reset)))
            .unwrap_or_default();
        lines.push(format!("{meter} · {status}{reset}"));
    }
    let mut has_fable_51 = false;
    for usage in &account.model_usage {
        if !usage.model.starts_with("claude-fable-") {
            continue;
        }
        has_fable_51 |=
            usage.model == "claude-fable-5-1" || usage.model.starts_with("claude-fable-5-1-");
        lines.push(format!(
            "{}: {} recorded requests since {}",
            usage.model,
            usage.requests,
            util::fmt_utc_date_minute(usage.first_observed_ms / 1_000),
        ));
        lines.push(format!(
            "  reported tokens: in {} · out {} · cache read {} · write {}",
            util::fmt_tokens(usage.input_tokens),
            util::fmt_tokens(usage.output_tokens),
            util::fmt_tokens(usage.cache_read_tokens),
            util::fmt_tokens(usage.cache_creation_tokens),
        ));
    }
    if !has_fable_51 {
        lines.push("Fable 5.1: no retained model observations".to_owned());
    }
    lines
}

/// DeepSeek is an api-key prepaid usage lane: there is no subscription plan
/// and no 5h/7d usage meter for the daemon to read, so `PlanHealth` stays
/// `Unknown` by design. Say that posture explicitly so the generic "Unknown"
/// rows read as "this lane has no meter" rather than missing data. Budget or
/// paid-lane posture is rendered only from fields the wire model actually
/// carries — the account wire model carries none today, so none is invented.
fn deepseek_lane_evidence(account: &AccountStatus) -> Option<String> {
    if account.provider != "deepseek" {
        return None;
    }
    Some("api-key paid lane (usage-billed) · no plan/usage meter".to_owned())
}

fn kimi_resource_evidence(account: &AccountStatus) -> Option<String> {
    if account.provider != "kimi" {
        return None;
    }
    let limits = account.rate_limit.as_ref()?;
    let parallel = match (limits.parallel_in_flight, limits.parallel_limit) {
        (Some(in_flight), Some(limit)) => format!("provider parallel: {in_flight}/{limit}"),
        (None, Some(limit)) => format!("provider parallel entitlement: {limit}"),
        _ => "provider parallel: Unknown".to_owned(),
    };
    let booster = limits.booster_wallet.as_ref().map_or_else(
        || "Booster: not configured".to_owned(),
        |wallet| {
            let currency = wallet.currency.as_deref().unwrap_or("USD");
            let balance = wallet
                .balance_cents
                .map(|value| value.to_string())
                .unwrap_or_else(|| "Unknown".to_owned());
            format!("Booster: {balance}/{} cents {currency}", wallet.total_cents)
        },
    );
    Some(format!("{parallel} · {booster}"))
}

fn failure_evidence(account: &AccountStatus, now_ms: u64) -> String {
    let Some(track) = account.failure_evidence.as_ref() else {
        return match account.plan_health.as_ref() {
            Some(crate::plan_health::PlanHealth::Unknown) => {
                "provider reports no windows".to_owned()
            }
            _ => "no definitive terminal failure".to_owned(),
        };
    };
    let age = util::fmt_dur_short(now_ms.saturating_sub(track.first_seen_ms));
    format!(
        "{} ×{} · {age}",
        track.class.replace('_', " "),
        track.consecutive
    )
}

fn access_evidence(account: &AccountStatus, now_ms: u64) -> String {
    let billing = match account.billing_status.as_str() {
        "" => "unknown",
        value => value,
    };
    let inference = match account.inference_access.as_str() {
        "" => "unknown",
        value => value,
    };
    let retry = (account.access_recheck_at_ms > now_ms).then(|| {
        format!(
            " · recheck in {}",
            util::fmt_dur_short(account.access_recheck_at_ms - now_ms)
        )
    });
    format!(
        "billing: {billing} · inference: {inference}{}",
        retry.unwrap_or_default()
    )
}

fn window_evidence(account: &AccountStatus, now_secs: u64) -> (String, String) {
    let Some(rate_limit) = account.rate_limit.as_ref() else {
        return ("5h Unknown".to_owned(), "7d Unknown".to_owned());
    };
    let five_hour = window_utilization("5h", rate_limit.utilization_5h);
    let seven_day = window_utilization("7d", rate_limit.utilization_7d);
    (
        binding_reset_label(
            five_hour,
            rate_limit.status_5h.as_deref(),
            rate_limit.utilization_5h,
            rate_limit.reset_5h,
            now_secs,
            false,
        ),
        binding_reset_label(
            seven_day,
            rate_limit.status_7d.as_deref(),
            rate_limit.utilization_7d,
            rate_limit.reset_7d,
            now_secs,
            true,
        ),
    )
}

fn binding_reset_label(
    utilization_label: String,
    status: Option<&str>,
    utilization: Option<f64>,
    reset: Option<u64>,
    now_secs: u64,
    absolute: bool,
) -> String {
    let exhausted =
        crate::state::RateLimitInfo::window_is_exhausted(status, utilization, reset, now_secs);
    if !exhausted {
        return utilization_label;
    }
    let reset_label = match reset {
        Some(reset) if reset > now_secs && absolute => {
            format!("resets {}", util::fmt_utc_date_minute(reset))
        }
        Some(reset) if reset > now_secs => format!(
            "resets in {}",
            util::fmt_dur_short(reset.saturating_sub(now_secs).saturating_mul(1_000))
        ),
        _ => return utilization_label,
    };
    format!("{utilization_label} · {reset_label}")
}

fn window_utilization(label: &str, utilization: Option<f64>) -> String {
    utilization
        .filter(|value| value.is_finite())
        .map(|value| format!("{label} {:.0}%", value * 100.0))
        .unwrap_or_else(|| format!("{label} Unknown"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::client::{BoosterWalletStatus, RateLimit};

    #[test]
    fn fable_cooldown_is_not_a_usage_percentage_or_a_promised_provider_reset() {
        let account: AccountStatus = serde_json::from_value(serde_json::json!({
            "provider": "anthropic",
            "model_cooldowns": {"fable": 86_400_000},
            "rate_limit": {"utilization_7d": 0.2}
        }))
        .unwrap();
        let lines = fable_evidence(&account, 0).join("\n");
        assert!(lines.contains("routing cooldown until 1970-01-02 00:00Z"));
        assert!(lines.contains("allowance: not separately reported"));
        assert!(lines.contains("no retained model observations"));
        assert!(!lines.contains("100%"));
        assert!(!lines.contains("reset"));
        assert!(!fable_evidence(&account, 86_400)
            .join("\n")
            .contains("cooldown"));
        let api_lane: AccountStatus =
            serde_json::from_value(serde_json::json!({"provider": "anthropic-api"})).unwrap();
        assert!(!fable_evidence(&api_lane, 0)
            .join("\n")
            .contains("allowance"));
    }

    #[test]
    fn fable_limit_reading_replaces_the_unknown_allowance_and_keeps_its_age() {
        let account: AccountStatus = serde_json::from_value(serde_json::json!({
            "provider": "anthropic",
            "fable_limit": {
                "used_percent": 31.0,
                "reset_secs": 172_800,
                "observed_ms": 86_400_000,
                "source": "usage_endpoint"
            },
            "rate_limit": {"utilization_7d_oi": 0.9}
        }))
        .unwrap();
        let lines = fable_evidence(&account, 90_000).join("\n");
        assert!(lines
            .contains("Fable limit: 69% left · reset 1970-01-03 00:00Z · as of 1970-01-02 00:00Z"));
        assert!(!lines.contains("not separately reported"));
        assert!(!lines.contains("included overage"));
        let after_reset = fable_evidence(&account, 172_800).join("\n");
        assert!(after_reset.contains(
            "Fable limit: window reset 1970-01-03 00:00Z; last reading 31% used as of 1970-01-02 00:00Z"
        ));
    }

    #[test]
    fn fable_usage_distinguishes_exact_models_and_the_shared_provider_meter() {
        let account: AccountStatus = serde_json::from_value(serde_json::json!({
            "provider": "anthropic",
            "rate_limit": {
                "utilization_7d_oi": 0.75, "status_7d_oi": "allowed",
                "reset_7d_oi": 86_400, "updated_ms": 1_000
            },
            "model_usage": [{
                "account": "claude/a", "model": "claude-fable-5-1",
                "requests": 12, "first_observed_ms": 1_000, "last_observed_ms": 2_000,
                "input_tokens": 10, "output_tokens": 20,
                "cache_read_tokens": 30, "cache_creation_tokens": 40
            }, {
                "account": "claude/a", "model": "claude-fable-5",
                "requests": 3, "first_observed_ms": 1_000, "last_observed_ms": 2_000,
                "input_tokens": 1, "output_tokens": 2,
                "cache_read_tokens": 3, "cache_creation_tokens": 4
            }]
        }))
        .unwrap();
        let lines = fable_evidence(&account, 2).join("\n");
        assert!(lines.contains("claude-fable-5-1: 12 recorded requests since"));
        assert!(lines.contains("claude-fable-5: 3 recorded requests since"));
        assert!(lines.contains("in 10 · out 20 · cache read 30 · write 40"));
        assert!(lines.contains("7d included overage (shared, latest response) 75% · allowed"));
        assert!(!lines.contains("no retained"));
        assert!(fable_evidence(&AccountStatus::default(), 0).is_empty());
    }

    #[test]
    fn fable_51_missing_evidence_accepts_dated_versions_without_matching_other_versions() {
        for (model, missing) in [
            ("claude-fable-5-1", false),
            ("claude-fable-5-1-20261020", false),
            ("claude-fable-5", true),
            ("claude-fable-5-10", true),
        ] {
            let account = AccountStatus {
                provider: "anthropic".into(),
                model_usage: vec![crate::model_usage::ModelUsage {
                    model: model.into(),
                    requests: 1,
                    ..Default::default()
                }],
                ..Default::default()
            };
            assert_eq!(
                fable_evidence(&account, 0)
                    .join("\n")
                    .contains("no retained model observations"),
                missing,
                "{model}"
            );
        }
    }

    #[test]
    fn fleet_account_layout_allocates_one_column_per_native_pool() {
        assert_eq!(account_column_constraints(3).len(), 3);
        assert_eq!(account_column_constraints(1).len(), 1);
        assert!(account_column_constraints(0).is_empty());
    }

    #[test]
    fn kimi_account_renders_exact_plan_failure_parallel_and_wallet_evidence() {
        let account = AccountStatus {
            name: "kimi/main".to_owned(),
            provider: "kimi".to_owned(),
            plan_health: Some(crate::plan_health::PlanHealth::BillingSuspended {
                since_ms: 1_000,
                hits: 3,
            }),
            failure_evidence: Some(crate::plan_health::AccountFailureTrack {
                class: "billing_suspended".to_owned(),
                first_seen_ms: 1_000,
                last_seen_ms: 3_000,
                consecutive: 3,
            }),
            rate_limit: Some(RateLimit {
                utilization_5h: Some(0.25),
                utilization_7d: Some(0.5),
                parallel_limit: Some(30),
                parallel_in_flight: Some(2),
                booster_wallet: Some(BoosterWalletStatus {
                    balance_cents: Some(125),
                    total_cents: 500,
                    currency: Some("USD".to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        assert_eq!(
            window_evidence(&account, 0),
            ("5h 25%".into(), "7d 50%".into())
        );
        assert_eq!(
            failure_evidence(&account, 4_000),
            "billing suspended ×3 · 3s"
        );
        assert_eq!(
            kimi_resource_evidence(&account).as_deref(),
            Some("provider parallel: 2/30 · Booster: 125/500 cents USD")
        );
        let lines = account_lines(&account, 4);
        let rendered = lines
            .iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(rendered.contains("BILLING SUSPENDED"));
        assert!(rendered.contains("billing suspended ×3"));
        assert!(rendered.contains("provider parallel: 2/30"));
    }

    #[test]
    fn deepseek_account_renders_paid_lane_posture_and_honest_absent_meters() {
        let account = AccountStatus {
            name: "deepseek/main".to_owned(),
            provider: "deepseek".to_owned(),
            plan_health: Some(crate::plan_health::PlanHealth::Unknown),
            ..Default::default()
        };

        assert_eq!(
            deepseek_lane_evidence(&account).as_deref(),
            Some("api-key paid lane (usage-billed) · no plan/usage meter")
        );
        assert_eq!(
            window_evidence(&account, 0),
            ("5h Unknown".into(), "7d Unknown".into()),
            "absent meters render as the honest absence, never a fabricated value"
        );
        assert_eq!(failure_evidence(&account, 0), "provider reports no windows");
        let lines = account_lines(&account, 4);
        let rendered = lines
            .iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(rendered.contains("UNKNOWN"), "{rendered}");
        assert!(
            rendered.contains("api-key paid lane (usage-billed) · no plan/usage meter"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("paid credits"),
            "no codex resource row may be fabricated for deepseek: {rendered}"
        );
        assert!(
            deepseek_lane_evidence(&AccountStatus {
                provider: "anthropic".to_owned(),
                ..Default::default()
            })
            .is_none(),
            "the deepseek posture row never leaks onto other providers"
        );
    }

    #[test]
    fn claude_and_codex_binding_windows_show_5h_duration_and_7d_utc_date() {
        for provider in ["anthropic", "openai"] {
            let account = AccountStatus {
                provider: provider.to_owned(),
                rate_limit: Some(RateLimit {
                    utilization_5h: Some(1.0),
                    reset_5h: Some(2 * 3_600 + 15 * 60),
                    status_5h: Some("exhausted".to_owned()),
                    utilization_7d: Some(1.0),
                    reset_7d: Some(86_400),
                    status_7d: Some("rejected".to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let (five_hour, seven_day) = window_evidence(&account, 0);
            assert_eq!(five_hour, "5h 100% · resets in 2h15m", "{provider}");
            assert_eq!(
                seven_day, "7d 100% · resets 1970-01-02 00:00Z",
                "{provider}"
            );
        }
    }

    #[test]
    fn account_window_evidence_is_explicit_when_provider_data_is_absent() {
        let (five_hour, seven_day) = window_evidence(&AccountStatus::default(), 0);
        assert_eq!(five_hour, "5h Unknown");
        assert_eq!(seven_day, "7d Unknown");
    }

    #[test]
    fn only_the_binding_window_gets_a_reset_clock() {
        let account = AccountStatus {
            status: "exhausted".to_owned(),
            quota_exhausted: true,
            rate_limit: Some(RateLimit {
                utilization_5h: Some(0.42),
                reset_5h: Some(60),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(1.0),
                reset_7d: Some(86_400),
                status_7d: Some("rejected".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (five_hour, seven_day) = window_evidence(&account, 0);
        assert_eq!(five_hour, "5h 42%");
        assert_eq!(seven_day, "7d 100% · resets 1970-01-02 00:00Z");
    }

    #[test]
    fn available_account_reset_boundaries_are_not_presented_as_recovery_clocks() {
        let account = AccountStatus {
            status: "available".to_owned(),
            available: true,
            rate_limit: Some(RateLimit {
                utilization_5h: Some(0.42),
                reset_5h: Some(60),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(0.65),
                reset_7d: Some(86_400),
                status_7d: Some("allowed".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (five_hour, seven_day) = window_evidence(&account, 0);
        assert_eq!(five_hour, "5h 42%");
        assert_eq!(seven_day, "7d 65%");
    }

    #[test]
    fn exhausted_window_without_a_future_reset_has_no_recovery_clock() {
        let account = AccountStatus {
            rate_limit: Some(RateLimit {
                utilization_5h: Some(1.0),
                status_5h: Some("rejected".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (five_hour, _) = window_evidence(&account, 0);
        assert_eq!(five_hour, "5h 100%");
    }

    #[test]
    fn past_due_is_presented_as_billing_not_cooling_or_quota() {
        let account = AccountStatus {
            status: "billing_past_due".to_owned(),
            billing_status: "past_due".to_owned(),
            inference_access: "unknown".to_owned(),
            access_blocked: true,
            cooldown_until_ms: 99_000,
            ..Default::default()
        };
        assert_eq!(
            access_evidence(&account, 0),
            "billing: past_due · inference: unknown"
        );
        assert!(!account_exhausted_for_test(&account));
        assert_ne!(account.status, "cooling");
    }

    fn account_exhausted_for_test(account: &AccountStatus) -> bool {
        account.quota_exhausted
            || account.status_5h.as_deref() == Some("exhausted")
            || account.status_7d.as_deref() == Some("exhausted")
    }
}
