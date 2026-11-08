//! Rate-limit header parsing.
//!
//! Three provider families expose usage differently:
//! - Anthropic publishes explicit unified-window utilization/reset/status
//!   headers that we surface 1:1 with no arithmetic.
//! - Stock Codex (chatgpt.com) publishes integer *used-percent* + reset-at
//!   headers; utilization is percent/100 clamped to [0,1] and status is derived.
//! - OpenAI-compatible APIs publish token limit/remaining/reset headers;
//!   utilization is `1 - remaining/limit` and reset is a relative duration.
//!
//! Every `reset_*` value we emit is an absolute Unix epoch **seconds** value —
//! downstream cooldown math multiplies it by 1000, so emitting milliseconds
//! here would produce hour-long or negative cooldowns.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;

use crate::quota_observation::{
    CodexRawWindow, CodexTransport, DecimalTextKind, RawMeterSamples, UnreadableUtilization,
};
use crate::state::{CodexLimitKind, CodexLimitSignal, RateLimitInfo};

/// The CLOSED allowlist of Anthropic unified rate-limit headers captured
/// verbatim as SEC-01 raw evidence (D1, DEF-1611), in capture order.
///
/// Closed on purpose, never a prefix capture: the §3.1.4 trap shapes
/// (`anthropic-ratelimit-unified-remaining`, `anthropic-ratelimit-quota-*`)
/// must stay inert in every production parse, and
/// `fixture_corpus::no_impossible_shape_outside_the_impossible_corpus`
/// compares the parse's `Debug` text byte for byte — `#[serde(skip)]` does not
/// hide `RateLimitInfo::raw` from `Debug`. No name here may contain
/// `remaining` or `quota` (pinned by a permanent test below).
pub(crate) const ANTHROPIC_RAW_HEADERS: [&str; 15] = [
    "anthropic-ratelimit-unified-5h-utilization",
    "anthropic-ratelimit-unified-7d-utilization",
    "anthropic-ratelimit-unified-5h-reset",
    "anthropic-ratelimit-unified-7d-reset",
    "anthropic-ratelimit-unified-5h-status",
    "anthropic-ratelimit-unified-7d-status",
    "anthropic-ratelimit-unified-status",
    "anthropic-ratelimit-unified-overage-status",
    "anthropic-ratelimit-unified-overage-disabled-reason",
    "anthropic-ratelimit-unified-7d_oi-reset",
    "anthropic-ratelimit-unified-7d_oi-utilization",
    "anthropic-ratelimit-unified-7d_oi-status",
    "anthropic-ratelimit-unified-7d_oi-surpassed-threshold",
    "anthropic-ratelimit-unified-fallback-percentage",
    "anthropic-ratelimit-unified-representative-claim",
];

/// The allowlisted unified headers present on one response, `(name, exact
/// text)` in allowlist order — the SEC-01 raw Anthropic sample. Exact text
/// keeps a `1.07` utilization as `1.07` (the parsed `f64` is the normalized
/// view); family (`7d_oi`) and windowless fields ride along when present.
fn anthropic_raw_samples(headers: &HeaderMap) -> RawMeterSamples {
    RawMeterSamples::Anthropic {
        headers: ANTHROPIC_RAW_HEADERS
            .iter()
            .filter_map(|name| header_str(headers, name).map(|text| ((*name).to_owned(), text)))
            .collect(),
    }
}

/// The SEC-01 raw Codex header sample: each window's used-percent as the
/// EXACT header text (unclamped — `123.4` stays `123.4`), its declared
/// `window-minutes` before slot bucketing, its raw `reset-at` before the
/// `now + window` clamp, and the reached-type text. Built beside — never
/// instead of — the shared [`codex_rate_limit_info`] normalization.
fn codex_header_raw(headers: &HeaderMap) -> RawMeterSamples {
    let window = |prefix: &str| {
        header_str(headers, &format!("{prefix}-used-percent")).map(|text| CodexRawWindow {
            used_percent_text: text,
            text_kind: DecimalTextKind::ExactText,
            window_minutes: header_parse::<u64>(headers, &format!("{prefix}-window-minutes")),
            window_secs: None,
            reset_at: header_parse(headers, &format!("{prefix}-reset-at")),
            reset_after_secs: None,
        })
    };
    RawMeterSamples::Codex {
        source: CodexTransport::Header,
        primary: window("x-codex-primary"),
        secondary: window("x-codex-secondary"),
        reached_type: header_str(headers, "x-codex-rate-limit-reached-type"),
    }
}

/// SEC-01 (D1, review fixes round 5): which slots a Codex header response
/// SENT a used-percent for that the parser cannot read as a number (`12%`).
///
/// [`parse_codex`] keys each enforcement window on `header_parse::<f64>`, so
/// such a window places nothing in the record (enforcement unchanged: the
/// store still sees that slot absent and carries it forward), while
/// [`codex_header_raw`] keys on the text and keeps it. This names the slot
/// that text belongs to, so the capture reads it as a reading with no
/// number and never as an omission beside a raw window that carries it.
///
/// The slot is the window's own: its declared `window-minutes` (zero or an
/// overflowing value is no duration, exactly as `codex_rate_limit_info`'s
/// `sane` rule), else its positional default. An unreadable window never
/// displaces a readable one, because it takes part in no placement.
fn codex_unreadable_slots(headers: &HeaderMap) -> UnreadableUtilization {
    let mut slots = UnreadableUtilization::default();
    for (prefix, positional_long) in [("x-codex-primary", false), ("x-codex-secondary", true)] {
        let Some(text) = header_str(headers, &format!("{prefix}-used-percent")) else {
            continue;
        };
        if text.parse::<f64>().is_ok() {
            continue;
        }
        let minutes = header_parse::<u64>(headers, &format!("{prefix}-window-minutes"))
            .and_then(|minutes| minutes.checked_mul(60))
            .filter(|secs| *secs > 0)
            .map(|secs| secs / 60);
        if codex_slot_is_long(minutes, positional_long) {
            slots.seven_day = true;
        } else {
            slots.five_hour = true;
        }
    }
    slots
}

/// Read a header as a UTF-8 string.
fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    Some(headers.get(name)?.to_str().ok()?.to_owned())
}

/// Read a header and parse it into `T` (via `FromStr`).
fn header_parse<T: std::str::FromStr>(headers: &HeaderMap, name: &str) -> Option<T> {
    headers.get(name)?.to_str().ok()?.parse().ok()
}

/// Derive a coarse status string from a utilization fraction.
///
/// Only meaningful where utilization IS the enforcement quantity — the
/// OpenAI-compatible token headers, where `remaining == 0` genuinely means the
/// next request is refused. It must NOT be used for Codex: see
/// [`codex_status`].
fn status_for(util: f64) -> String {
    if util >= 1.0 {
        "exhausted".to_owned()
    } else {
        "allowed".to_owned()
    }
}

/// The Codex limit-reached signal (DEF-527).
///
/// `x-codex-primary-used-percent` is a METER, not an enforcement signal.
/// Upstream `openai/codex` blocks only on the presence of
/// `x-codex-rate-limit-reached-type` (`codex-rs/memories/write/src/guard.rs:52`
/// `snapshot_allows_startup`, and `tui/src/chatwidget/rate_limits.rs`'s
/// `workspace_limit_reached`); `used_percent` participates only in configurable
/// thresholds. A ChatGPT Pro account sits at 100% of its weekly meter with
/// `provider_limit_reached: false` and keeps serving HTTP 200 indefinitely.
///
/// Deriving exhaustion from the meter therefore benched the account that had
/// just successfully served a request, until the WEEKLY reset — measured
/// 2026-08-12 as six accounts each serving exactly one 200 in rotation and the
/// pool then returning 429 to every client.
///
/// Provenance: upstream reads this header inside its 429 branch
/// (`codex-rs/codex-api/src/api_bridge.rs:101`, under
/// `status == TOO_MANY_REQUESTS`), so the signal rides on a REFUSAL, not on a
/// successful stream. Two consequences matter here. Throttle parses response
/// headers at `proxy.rs`'s `parse_rate_limits` call BEFORE it inspects the
/// status, so a 429's signal is genuinely seen and does bench. And because a 429
/// carries no SSE body, the streamed ingestion cannot clear a bench that the
/// headers of the same response just established.
///
/// Only the values upstream itself accepts (`RateLimitReachedType::from_str`)
/// count. Absence on this signal-capable response is explicit not-limited;
/// an unrecognized value is `Unknown`, not a licence either to bench or to
/// erase a still-binding recognized signal from another observation.
fn codex_signal(headers: &HeaderMap) -> CodexLimitSignal {
    let Some(reached) = header_str(headers, "x-codex-rate-limit-reached-type") else {
        return CodexLimitSignal::ExplicitNotLimited;
    };
    let kind = match reached.trim() {
        "rate_limit_reached" => CodexLimitKind::RateLimitReached,
        "workspace_owner_credits_depleted" => CodexLimitKind::WorkspaceOwnerCreditsDepleted,
        "workspace_member_credits_depleted" => CodexLimitKind::WorkspaceMemberCreditsDepleted,
        "workspace_owner_usage_limit_reached" => CodexLimitKind::WorkspaceOwnerUsageLimitReached,
        "workspace_member_usage_limit_reached" => CodexLimitKind::WorkspaceMemberUsageLimitReached,
        _ => return CodexLimitSignal::Unknown,
    };
    CodexLimitSignal::Limited(kind)
}

/// Which stored slot a Codex window belongs in, from its DECLARED duration
/// (DEF-528).
///
/// `primary`/`secondary` is ordering, not semantics: upstream labels a window
/// by `window_minutes` (`tui/src/chatwidget/rate_limits.rs:83
/// get_limits_duration` buckets 5h/daily/weekly/monthly/yearly), and ChatGPT
/// Pro reports a WEEKLY primary with `secondary: null`. Mapping by position put
/// a 7-day window in the 5-hour slot with a 7-day reset, producing the
/// self-refuting operator display "5h exhausted, resets in 5d 18h" beside
/// "7d 100% left".
///
/// Throttle stores two slots, so the bucket is coarse: anything at or under
/// six hours is the short (5h) slot, anything longer is the long (7d) slot.
/// A window that does not declare its duration keeps its positional default.
fn codex_slot_is_long(window_minutes: Option<u64>, positional_long: bool) -> bool {
    match window_minutes {
        Some(minutes) => minutes > 6 * 60,
        None => positional_long,
    }
}

fn wall_secs_at(now: SystemTime) -> Option<u64> {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .map(|value| value.as_secs())
}

/// Round an already validated, non-negative duration component up without
/// narrowing an out-of-range finite magnitude into a plausible short reset.
fn ceil_seconds_saturating(value: f64) -> u64 {
    if !value.is_finite() || value >= u64::MAX as f64 {
        u64::MAX
    } else {
        value.ceil() as u64
    }
}

/// Anthropic unified rate-limit headers → `RateLimitInfo`, surfaced verbatim.
///
/// No clamping, no status derivation: the status strings are whatever Anthropic
/// sent. Returns `None` only when neither window carries a utilization the
/// parser reads as a number — so a response carrying only family (`7d_oi`) or
/// windowless meters, or one whose only ordinary-window utilization is text
/// that is no number (`12%`), yields no record and therefore no SEC-01
/// observation in E1 (a stated limit: the proxy's pre-store enforcement reads
/// consume this `None`, see `quota_observation`'s "Known limits in E1"). A
/// `Some` record carries the allowlisted raw headers
/// ([`ANTHROPIC_RAW_HEADERS`]) and marks a slot whose utilization was sent as
/// unreadable text (`RateLimitInfo::unreadable_utilization`), which only the
/// capture reads.
pub(super) fn parse_anthropic(headers: &HeaderMap, now_ms: u64) -> Option<RateLimitInfo> {
    const PREFIX: &str = "anthropic-ratelimit-unified";
    let util_5h: Option<f64> = header_parse(headers, &format!("{PREFIX}-5h-utilization"));
    let util_7d: Option<f64> = header_parse(headers, &format!("{PREFIX}-7d-utilization"));

    if util_5h.is_none() && util_7d.is_none() {
        return None;
    }
    // SEC-01 (review fixes, round 5): a utilization header SENT as text the
    // parse above could not read. `anthropic_raw_samples` keeps that text
    // (it reads `header_str`), so the capture must read the slot as a
    // reading, never as an omission; enforcement never reads the mark.
    let unreadable = |parsed: Option<f64>, suffix: &str| {
        parsed.is_none() && header_str(headers, &format!("{PREFIX}-{suffix}")).is_some()
    };

    Some(RateLimitInfo {
        utilization_5h: util_5h,
        reset_5h: header_parse(headers, &format!("{PREFIX}-5h-reset")),
        status_5h: header_str(headers, &format!("{PREFIX}-5h-status")),
        utilization_7d: util_7d,
        reset_7d: header_parse(headers, &format!("{PREFIX}-7d-reset")),
        status_7d: header_str(headers, &format!("{PREFIX}-7d-status")),
        overage_status: header_str(headers, &format!("{PREFIX}-overage-status")),
        overage_disabled_reason: header_str(headers, &format!("{PREFIX}-overage-disabled-reason")),
        reset_7d_oi: header_parse(headers, &format!("{PREFIX}-7d_oi-reset")),
        utilization_7d_oi: header_parse::<f64>(headers, &format!("{PREFIX}-7d_oi-utilization"))
            .filter(|value| value.is_finite() && *value >= 0.0),
        status_7d_oi: header_str(headers, &format!("{PREFIX}-7d_oi-status")),
        representative_claim: header_str(headers, &format!("{PREFIX}-representative-claim")),
        updated_ms: now_ms,
        unreadable_utilization: UnreadableUtilization {
            five_hour: unreadable(util_5h, "5h-utilization"),
            seven_day: unreadable(util_7d, "7d-utilization"),
        },
        raw: Some(anthropic_raw_samples(headers)),
        ..Default::default()
    })
}

/// Codex (chatgpt.com) used-percent headers → `RateLimitInfo`.
///
/// Each declared window is routed to the 5h or 7d slot by its own
/// `window-minutes` ([`codex_slot_is_long`], DEF-528), not by its
/// primary/secondary position; a window with no declared duration keeps its
/// positional default. Utilization is `used-percent / 100` clamped to `[0,1]`.
/// Status comes from the provider's `x-codex-rate-limit-reached-type` signal
/// ([`codex_status`], DEF-527) and NEVER from the meter. Each reset is clamped
/// to `now + its own window` so a far-future `reset-at` cannot bench an account
/// past its real window (the header path DEF-432's clamp never covered).
/// Overage/representative fields are never populated by Codex. Returns `None`
/// when neither percent is present as a number the parser reads (a stated
/// SEC-01 limit, as for [`parse_anthropic`]); a window whose percent was sent
/// as unreadable text places nothing and is marked for the capture alone
/// ([`codex_unreadable_slots`]).
///
/// When both windows bucket to the same slot the longer one takes the long
/// slot, so a same-slot collision degrades to the old positional behaviour
/// rather than dropping evidence.
pub(super) fn parse_codex(headers: &HeaderMap, now_ms: u64) -> Option<RateLimitInfo> {
    let window = |prefix: &str| -> Option<CodexWindow> {
        header_parse::<f64>(headers, &format!("{prefix}-used-percent")).map(|pct| CodexWindow {
            util: (pct / 100.0).clamp(0.0, 1.0),
            window_secs: header_parse::<u64>(headers, &format!("{prefix}-window-minutes"))
                .and_then(|m| m.checked_mul(60)),
            reset_at: header_parse(headers, &format!("{prefix}-reset-at")),
        })
    };
    let primary = window("x-codex-primary");
    let secondary = window("x-codex-secondary");
    if primary.is_none() && secondary.is_none() {
        return None;
    }
    let mut info = codex_rate_limit_info(
        Some(now_ms),
        now_ms,
        primary,
        secondary,
        codex_signal(headers),
    );
    info.unreadable_utilization = codex_unreadable_slots(headers);
    info.raw = Some(codex_header_raw(headers));
    Some(info)
}

/// One Codex provider window as either transport reports it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CodexWindow {
    /// Utilization already normalized to `[0,1]`.
    pub util: f64,
    /// The window's own declared duration, when the payload states it.
    pub window_secs: Option<u64>,
    /// The provider's raw absolute reset, before clamping.
    pub reset_at: Option<u64>,
}

/// THE single definition of Codex rate-limit state (DEF-527/DEF-528).
///
/// Both Codex transports funnel through here so they cannot disagree:
/// - response headers (`parse_codex`), which can carry the enforcement signal;
/// - the streamed `codex.rate_limits` SSE event, which structurally CANNOT and
///   therefore reports [`CodexLimitSignal::Unknown`];
/// - the resource poll, whose provider boolean maps to an explicit signal.
///
/// The old boolean parameter collapsed `Unknown` into explicit not-limited.
/// Because `StateStore::update_rate_limits` replaces whole records, a
/// signal-less transport could then erase known provider authority written by
/// another source. The typed provenance lets the store merge that ordering
/// safely without manufacturing exhaustion from the meter.
///
/// Rules:
/// - a window goes to the slot its DECLARED duration names, not its position;
/// - each slot records that window's declared duration and the backend's own
///   label for it (`primary` / `secondary`), so the monitor can name a daily
///   or weekly window from the source; an undeclared duration stays `None`;
/// - on a same-slot collision the genuinely LONGER window keeps the long slot;
/// - each reset is clamped to `now + that window's own duration`;
/// - a recognized provider signal is the ONLY thing that benches, and only a
///   saturated window is benched; when no window is saturated the actual 429
///   cooldown remains the refusal authority.
///
/// `now_ms` is OPTIONAL: `None` means this transport has no usable wall sample.
/// In that case the provider's raw reset evidence is retained verbatim rather
/// than clamped against a fabricated origin (clamping from `0` would collapse
/// every reset to the window length), and no bench horizon can be synthesized.
pub(crate) fn codex_rate_limit_info(
    now_ms: Option<u64>,
    updated_ms: u64,
    primary: Option<CodexWindow>,
    secondary: Option<CodexWindow>,
    signal: CodexLimitSignal,
) -> RateLimitInfo {
    const SHORT_SECS: u64 = 5 * 60 * 60;
    const LONG_SECS: u64 = 7 * 24 * 60 * 60;
    let now_secs = now_ms.map(|ms| ms / 1_000);

    // A declared duration of ZERO is not a duration. Normalizing it here, in the
    // one shared definition, protects every caller: left as `Some(0)` it makes
    // `effective` zero, which collapses both the clamp cap and any synthesized
    // horizon onto `now` — and `window_is_exhausted` requires `reset > now`, so a
    // genuine limit signal would be silently discarded.
    let sane = |w: CodexWindow| CodexWindow {
        window_secs: w.window_secs.filter(|secs| *secs > 0),
        ..w
    };
    let placed = |w: Option<CodexWindow>, positional_long: bool, label: &'static str| {
        w.map(sane).map(|w| {
            let is_long = codex_slot_is_long(w.window_secs.map(|s| s / 60), positional_long);
            let effective = w
                .window_secs
                .unwrap_or(if is_long { LONG_SECS } else { SHORT_SECS });
            (w, is_long, effective, label)
        })
    };
    let mut entries: Vec<(CodexWindow, bool, u64, &'static str)> = [
        placed(primary, false, "primary"),
        placed(secondary, true, "secondary"),
    ]
    .into_iter()
    .flatten()
    .collect();

    // Same-slot collision: the LONGER window keeps the long slot. Comparing
    // durations is load-bearing — first-writer-wins would demote a weekly
    // window under a daily one purely because of payload order.
    if entries.len() == 2 && entries[0].1 == entries[1].1 {
        let (long_idx, short_idx) = if entries[0].2 >= entries[1].2 {
            (0, 1)
        } else {
            (1, 0)
        };
        entries[long_idx].1 = true;
        entries[short_idx].1 = false;
    }

    let mut info = RateLimitInfo {
        overage_status: None,
        overage_disabled_reason: None,
        representative_claim: None,
        codex_limit_signal: Some(signal.clone()),
        updated_ms,
        ..Default::default()
    };
    for (window, is_long, effective, label) in entries {
        // THE rule, and it is a CONJUNCTION evaluated per window: a window is
        // exhausted iff the provider signalled a limit AND that window is itself
        // saturated. This is `codex_resources.rs`'s long-standing predicate,
        // adopted here rather than replaced.
        //
        // An earlier attempt instead ATTRIBUTED a window-less signal to "the
        // saturated window, else the shortest". That forced a choice, and every
        // choice is wrong in some shape: ChatGPT Pro reports a weekly primary
        // with `secondary: null`, so the fallback selected a SOLE weekly window
        // and froze a 60%-used account for seven days on a
        // `workspace_owner_credits_depleted` signal — worse than the meter-based
        // bench it replaced, and unrecoverable because `authoritatively_exhausted`
        // is false below 100% so reset-credit redemption never fires.
        //
        // The conjunction needs no attribution: an unsaturated window is never
        // benched. When the provider signals a limit and nothing is saturated,
        // enforcement falls to the real 429 the serve loop already cools, which
        // is the safe direction — the client honours `Retry-After` and retries.
        let exhausted = matches!(signal, CodexLimitSignal::Limited(_)) && window.util >= 1.0;
        let reset = match now_secs {
            Some(now_secs) => {
                let clamped = crate::quota::clamp_window_reset(
                    now_secs,
                    window.reset_at,
                    window.window_secs,
                    effective,
                );
                // A bench needs a horizon that is STRICTLY IN THE FUTURE.
                // `exhaustion_reset_at` drops an exhausted window whose reset is
                // `None`, and `window_is_exhausted` requires `reset > now`, so an
                // absent, already-elapsed, or zero reset all make a real signal
                // inert. Only the absent case was handled before.
                match clamped {
                    Some(reset) if !exhausted || reset > now_secs => Some(reset),
                    _ if exhausted => Some(now_secs.saturating_add(effective)),
                    other => other,
                }
            }
            // No usable clock: keep the provider's evidence untouched. Nothing
            // here can be compared against `now`, so this projection is
            // inventory only and must not manufacture a horizon.
            None => window.reset_at,
        };
        let status = Some(if exhausted { "exhausted" } else { "allowed" }.to_owned());
        // The declared duration (never the `effective` default) and the
        // backend label ride with the slot, for display only.
        if is_long {
            info.utilization_7d = Some(window.util);
            info.reset_7d = reset;
            info.status_7d = status;
            info.window_secs_7d = window.window_secs;
            info.window_label_7d = Some(label.to_owned());
        } else {
            info.utilization_5h = Some(window.util);
            info.reset_5h = reset;
            info.status_5h = status;
            info.window_secs_5h = window.window_secs;
            info.window_label_5h = Some(label.to_owned());
        }
    }
    info
}

/// Anthropic's dedicated Fable subscription-share rejection, typed (A15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FableShareRejection {
    /// The dedicated `7d_oi` window's reset (epoch seconds), when present.
    pub reset_7d_oi_secs: Option<u64>,
}

/// THE one Anthropic unified-family parser for the Fable share fields (D3):
/// detect the dedicated subscription-share rejection envelope.
///
/// This is intentionally narrower than a generic `unified-status: rejected`
/// check. Production Fable share exhaustion leaves the ordinary 5h/7d windows
/// `allowed` or `allowed_warning`; the rejected `seven_day_overage_included`
/// claim, its 50% fallback threshold, and org-level overage refusal are the
/// discriminating signal. The conjunction below is the classifier that used to
/// live inside `proxy.rs::fable_share_exhausted_cooldown_ms`, moved verbatim;
/// the proxy keeps only the cooldown POLICY (bounds, retry-after preference,
/// per-family bucket) over this typed result. Corpus:
/// `tests/fixtures/provider/anthropic/fable-share-rejection.json`.
pub(crate) fn parse_fable_share(headers: &HeaderMap) -> Option<FableShareRejection> {
    const PREFIX: &str = "anthropic-ratelimit-unified";
    let text = |suffix: &str| {
        headers
            .get(format!("{PREFIX}-{suffix}"))
            .and_then(|value| value.to_str().ok())
    };
    let number = |suffix: &str| text(suffix).and_then(|value| value.parse::<f64>().ok());

    let fallback = number("fallback-percentage")?;
    let utilization_7d = number("7d-utilization")?;
    let utilization_7d_oi = number("7d_oi-utilization")?;
    let surpassed_7d_oi = number("7d_oi-surpassed-threshold")?;
    let disabled_reason = text("overage-disabled-reason")?;
    let exact_share_rejection = text("status") == Some("rejected")
        && text("7d_oi-status") == Some("rejected")
        && text("representative-claim") == Some("seven_day_overage_included")
        && text("overage-status") == Some("rejected")
        && disabled_reason.starts_with("org_level_disabled")
        && (fallback - 0.5).abs() <= f64::EPSILON
        && utilization_7d >= fallback
        && utilization_7d_oi >= 1.0
        && surpassed_7d_oi >= 1.0;
    if !exact_share_rejection {
        return None;
    }
    Some(FableShareRejection {
        reset_7d_oi_secs: text("7d_oi-reset").and_then(|value| value.parse::<u64>().ok()),
    })
}

/// OpenAI-compatible token rate-limit headers → `RateLimitInfo`.
///
/// Utilization is `1 - remaining/limit`, computed only when both token headers
/// are present and `limit > 0` (and left unclamped). Reset is parsed from the
/// relative duration header into absolute epoch seconds, independently of the
/// utilization. There is no 7-day window. Returns `None` when neither a
/// utilization nor a reset could be derived.
pub(super) fn parse_openai(headers: &HeaderMap, now_ms: u64) -> Option<RateLimitInfo> {
    let limit: Option<u64> = header_parse(headers, "x-ratelimit-limit-tokens");
    let remaining: Option<u64> = header_parse(headers, "x-ratelimit-remaining-tokens");

    let utilization = match (limit, remaining) {
        (Some(limit), Some(remaining)) if limit > 0 => {
            Some(1.0_f64 - (remaining as f64 / limit as f64))
        }
        _ => None,
    };

    let reset = header_str(headers, "x-ratelimit-reset-tokens")
        .as_deref()
        .and_then(parse_reset_duration);

    if utilization.is_none() && reset.is_none() {
        return None;
    }

    Some(RateLimitInfo {
        utilization_5h: utilization,
        reset_5h: reset,
        status_5h: utilization.map(status_for),
        utilization_7d: None,
        reset_7d: None,
        status_7d: None,
        overage_status: None,
        overage_disabled_reason: None,
        representative_claim: None,
        updated_ms: now_ms,
        ..Default::default()
    })
}

/// Parse an OpenAI relative reset duration (`"1m30s"`, `"45s"`, `"2m"`, `"0s"`,
/// `"820ms"`, `"7.66s"`) into an absolute Unix epoch-**seconds** timestamp
/// `now + duration`.
///
/// Grammar: either a bare milliseconds component ending in `"ms"` (checked
/// FIRST — a naive `find('m')` would read the `'m'` of `"ms"` as minutes and
/// turn a sub-second reset into hours of cooldown), or an optional minutes
/// component ending in `'m'` followed by an optional seconds component ending
/// in `'s'`. Fractional values round UP (a reset of `"7.66s"` is not over
/// until second 8). At least one component must parse. A trailing remainder
/// that does not end in `'s'` (e.g. `"1m30"`) is rejected; a bare `"s"`
/// contributes zero seconds but counts as parsed.
pub(super) fn parse_reset_duration(s: &str) -> Option<u64> {
    wall_secs_at(SystemTime::now()).and_then(|now| parse_reset_duration_at(s, now))
}

fn parse_reset_duration_at(s: &str, now: u64) -> Option<u64> {
    if s.is_empty() {
        return None;
    }

    // Milliseconds form: "820ms", "16ms", "0.5ms". Must be a PURE ms value
    // (no earlier 'm'/'s'), so "1m30s"/"2m" fall through to the m/s grammar.
    if let Some(ms) = s.strip_suffix("ms") {
        if !ms.is_empty() && !ms.contains(['m', 's']) {
            let v = ms.parse::<f64>().ok()?;
            if !v.is_finite() || v < 0.0 {
                return None;
            }
            return Some(now.saturating_add(ceil_seconds_saturating(v / 1000.0)));
        }
    }

    let mut seconds: u64 = 0;
    let mut parsed = false;
    let mut rest = s;

    if let Some(idx) = rest.find('m') {
        let mins = rest[..idx].parse::<f64>().ok()?;
        if !mins.is_finite() || mins < 0.0 {
            return None;
        }
        seconds = seconds.saturating_add(ceil_seconds_saturating(mins * 60.0));
        rest = &rest[idx + 1..];
        parsed = true;
    }

    match rest.strip_suffix('s') {
        Some(secs) => {
            if !secs.is_empty() {
                let v = secs.parse::<f64>().ok()?;
                if !v.is_finite() || v < 0.0 {
                    return None;
                }
                seconds = seconds.saturating_add(ceil_seconds_saturating(v));
            }
            parsed = true;
        }
        None if !rest.is_empty() => return None, // stray non-'s' trailing chars
        None => {}
    }

    if !parsed {
        return None;
    }

    Some(now.saturating_add(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // SEC-01 (E1): raw meter evidence beside the normalized record
    // ------------------------------------------------------------------

    fn header_map_of(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).expect("header name"),
                axum::http::HeaderValue::from_str(value).expect("header value"),
            );
        }
        headers
    }

    #[test]
    fn included_overage_display_meter_keeps_unknown_distinct_from_zero() {
        for value in ["NaN", "inf", "-1", "unknown"] {
            let headers = header_map_of(&[
                ("anthropic-ratelimit-unified-7d-utilization", "0.2"),
                ("anthropic-ratelimit-unified-7d_oi-utilization", value),
            ]);
            let info = parse_anthropic(&headers, 1).unwrap();
            assert_eq!(info.utilization_7d_oi, None);
        }
        let headers = header_map_of(&[
            ("anthropic-ratelimit-unified-7d-utilization", "0.2"),
            ("anthropic-ratelimit-unified-7d_oi-utilization", "0"),
        ]);
        assert_eq!(
            parse_anthropic(&headers, 1).unwrap().utilization_7d_oi,
            Some(0.0)
        );
    }

    /// A provider-corpus headers envelope as `(headers, gate.now_ms)`.
    fn corpus_headers(rel: &str) -> (HeaderMap, u64) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/provider")
            .join(rel);
        let text = std::fs::read_to_string(&path).expect("corpus fixture readable");
        let envelope: serde_json::Value = serde_json::from_str(&text).expect("envelope parses");
        let mut headers = HeaderMap::new();
        for entry in envelope["headers"].as_array().expect("a headers envelope") {
            headers.insert(
                axum::http::HeaderName::from_bytes(
                    entry["name"].as_str().expect("name").as_bytes(),
                )
                .expect("header name"),
                axum::http::HeaderValue::from_str(entry["value"].as_str().expect("value"))
                    .expect("header value"),
            );
        }
        let now_ms = envelope["gate"]["now_ms"].as_u64().expect("gate.now_ms");
        (headers, now_ms)
    }

    fn anthropic_raw_headers(info: &RateLimitInfo) -> Vec<(String, String)> {
        match info.raw.as_ref() {
            Some(RawMeterSamples::Anthropic { headers }) => headers.clone(),
            other => panic!("expected an Anthropic raw sample, got {other:?}"),
        }
    }

    /// Q01 (Anthropic): the exact unified header text survives beside the
    /// normalized record — `1.07` stays `1.07` — family (`7d_oi`) and
    /// fallback fields are captured, and the trap shapes never are.
    #[test]
    fn q01_anthropic_raw_keeps_the_allowlisted_unified_headers_and_never_remaining_or_quota() {
        let headers = header_map_of(&[
            ("anthropic-ratelimit-unified-5h-utilization", "1.07"),
            ("anthropic-ratelimit-unified-5h-status", "rejected"),
            ("anthropic-ratelimit-unified-5h-reset", "1786003600"),
            ("anthropic-ratelimit-unified-7d-utilization", "0.71"),
            ("anthropic-ratelimit-unified-status", "rejected"),
            ("anthropic-ratelimit-unified-7d_oi-utilization", "1.0"),
            ("anthropic-ratelimit-unified-7d_oi-status", "rejected"),
            ("anthropic-ratelimit-unified-7d_oi-reset", "1786007200"),
            (
                "anthropic-ratelimit-unified-7d_oi-surpassed-threshold",
                "1.0",
            ),
            ("anthropic-ratelimit-unified-fallback-percentage", "0.5"),
            // Trap shapes and an unrelated header: never captured.
            ("anthropic-ratelimit-unified-remaining", "10"),
            ("anthropic-ratelimit-unified-5h-remaining", "3"),
            ("anthropic-ratelimit-quota-remaining", "7"),
            ("anthropic-ratelimit-unified-quota-units", "9"),
            ("retry-after", "7200"),
        ]);
        let info = parse_anthropic(&headers, 1_786_000_000_000).expect("ordinary window present");
        // The normalized view is unchanged: Anthropic surfaces verbatim.
        assert_eq!(info.utilization_5h, Some(1.07));
        assert_eq!(info.reset_7d_oi, Some(1_786_007_200));
        assert_eq!(info.utilization_7d_oi, Some(1.0));
        assert_eq!(info.status_7d_oi.as_deref(), Some("rejected"));

        let raw = anthropic_raw_headers(&info);
        let text = |name: &str| {
            raw.iter()
                .find(|(captured, _)| captured == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(
            text("anthropic-ratelimit-unified-5h-utilization"),
            Some("1.07"),
            "the exact provider text survives"
        );
        assert_eq!(text("anthropic-ratelimit-unified-status"), Some("rejected"));
        assert_eq!(
            text("anthropic-ratelimit-unified-7d_oi-utilization"),
            Some("1.0")
        );
        assert_eq!(
            text("anthropic-ratelimit-unified-7d_oi-status"),
            Some("rejected")
        );
        assert_eq!(
            text("anthropic-ratelimit-unified-7d_oi-surpassed-threshold"),
            Some("1.0")
        );
        assert_eq!(
            text("anthropic-ratelimit-unified-fallback-percentage"),
            Some("0.5")
        );
        for (name, _) in &raw {
            assert!(
                !name.contains("remaining") && !name.contains("quota"),
                "trap shape `{name}` must never be captured"
            );
            assert!(name != "retry-after");
        }
        // Allowlist order, present names only.
        let order: Vec<&str> = raw.iter().map(|(name, _)| name.as_str()).collect();
        let expected: Vec<&str> = ANTHROPIC_RAW_HEADERS
            .iter()
            .copied()
            .filter(|name| headers.contains_key(*name))
            .collect();
        assert_eq!(order, expected);

        // The `None` contract is kept: family-only meters yield no record.
        let family_only = header_map_of(&[
            ("anthropic-ratelimit-unified-7d_oi-utilization", "1.0"),
            ("anthropic-ratelimit-unified-status", "rejected"),
        ]);
        assert!(parse_anthropic(&family_only, 1).is_none());
    }

    /// A permanent pin on the allowlist itself: no captured name may carry a
    /// `remaining` or `quota` token, every name is a unified-family name, and
    /// no name repeats.
    #[test]
    fn anthropic_raw_allowlist_never_admits_a_remaining_or_quota_name() {
        let banned = |name: &str| {
            let lower = name.to_ascii_lowercase();
            lower.contains("remaining") || lower.contains("quota")
        };
        // Prove the detector first: both permanent trap literals trip it.
        for trap in [
            "anthropic-ratelimit-unified-remaining",
            "anthropic-ratelimit-quota-remaining",
            "Anthropic-RateLimit-Unified-5h-Quota",
        ] {
            assert!(banned(trap), "the detector must flag {trap}");
        }
        let mut seen = std::collections::HashSet::new();
        for name in ANTHROPIC_RAW_HEADERS {
            assert!(!banned(name), "{name} carries a banned token");
            assert!(name.starts_with("anthropic-ratelimit-unified-"), "{name}");
            assert_eq!(name, name.to_ascii_lowercase(), "{name}");
            assert!(seen.insert(name), "{name} repeats");
        }
    }

    fn codex_raw(info: &RateLimitInfo) -> (Option<CodexRawWindow>, Option<CodexRawWindow>) {
        match info.raw.as_ref() {
            Some(RawMeterSamples::Codex {
                source: CodexTransport::Header,
                primary,
                secondary,
                ..
            }) => (primary.clone(), secondary.clone()),
            other => panic!("expected a Codex header raw sample, got {other:?}"),
        }
    }

    /// Q01 (Codex headers): the exact used-percent text survives unclamped
    /// (`123.4`), the declared duration survives unbucketed (1440 minutes),
    /// and the provider's raw reset survives unclamped — while the normalized
    /// record keeps its clamp and its two-slot bucketing exactly as before.
    #[test]
    fn q01_codex_header_raw_keeps_fractional_overfull_percent_and_declared_minutes() {
        let (headers, now_ms) =
            corpus_headers("codex/reconstructed-fractional-overfull-headers.json");
        let info = parse_codex(&headers, now_ms).expect("codex fixture parses");
        let (primary, secondary) = codex_raw(&info);
        let primary = primary.expect("primary window captured");
        assert_eq!(primary.used_percent_text, "123.4");
        assert_eq!(primary.text_kind, DecimalTextKind::ExactText);
        assert_eq!(primary.window_minutes, Some(300));
        assert_eq!(primary.reset_at, Some(1_755_010_000));
        let secondary = secondary.expect("secondary window captured");
        assert_eq!(secondary.used_percent_text, "42.5");
        assert_eq!(secondary.window_minutes, Some(10_080));
        // Normalization unchanged: clamped to [0,1], two slots.
        assert_eq!(info.utilization_5h, Some(1.0));
        assert_eq!(info.utilization_7d, Some(0.425));
        assert_eq!(info.status_5h.as_deref(), Some("allowed"));
        assert_eq!(info.reset_5h, Some(1_755_010_000));

        let (headers, now_ms) =
            corpus_headers("codex/reconstructed-1440-minute-window-headers.json");
        let info = parse_codex(&headers, now_ms).expect("codex fixture parses");
        let (primary, secondary) = codex_raw(&info);
        let primary = primary.expect("primary window captured");
        assert_eq!(primary.used_percent_text, "37.5");
        assert_eq!(
            primary.window_minutes,
            Some(1_440),
            "the declared daily window survives; the record only knows `long`"
        );
        assert_eq!(
            primary.reset_at,
            Some(1_755_500_000),
            "the raw reset is the provider's, before the clamp"
        );
        assert!(secondary.is_none());
        // The record buckets 1440 minutes into the long slot and clamps the
        // reset to now + 1440 minutes, exactly as before.
        assert_eq!(info.utilization_5h, None);
        assert_eq!(info.utilization_7d, Some(0.375));
        assert_eq!(info.reset_7d, Some(now_ms / 1_000 + 1_440 * 60));
    }

    /// The enforcement view of a record: every field the store or the
    /// proxy's pre-store reads consult (everything but the SEC-01 extras).
    fn enforcement_view(info: &RateLimitInfo) -> String {
        let mut view = info.clone();
        view.raw = None;
        view.unreadable_utilization = UnreadableUtilization::default();
        format!("{view:?}")
    }

    /// Review fixes, round 5 (Anthropic): a utilization SENT as text the
    /// parser cannot read (`12%`) is kept as text in `raw` AND marked for
    /// the capture, while the record's enforcement view is exactly what it
    /// was before SEC-01 (the slot reads absent and the store carries it
    /// forward). The response whose ONLY utilization is unreadable keeps the
    /// `None` contract (a stated E1 limit; the proxy's pre-store enforcement
    /// reads consume that `None`).
    ///
    /// SABOTAGE ARM: test the sent header through `header_parse::<f64>`
    /// instead of `header_str` in the mark (so a text that is no number
    /// never counts as sent) and the `five_hour` mark leg reds.
    #[test]
    fn an_unreadable_anthropic_utilization_is_marked_and_kept_while_enforcement_is_unchanged() {
        let sent = header_map_of(&[
            ("anthropic-ratelimit-unified-5h-utilization", "12%"),
            ("anthropic-ratelimit-unified-7d-utilization", "0.25"),
            ("anthropic-ratelimit-unified-7d-status", "allowed"),
        ]);
        let info = parse_anthropic(&sent, 1_786_000_000_000).expect("the 7d window parses");
        assert_eq!(info.utilization_5h, None, "enforcement reads no number");
        assert_eq!(info.utilization_7d, Some(0.25));
        assert_eq!(
            info.unreadable_utilization,
            UnreadableUtilization {
                five_hour: true,
                seven_day: false,
            }
        );
        assert!(
            anthropic_raw_headers(&info).contains(&(
                "anthropic-ratelimit-unified-5h-utilization".to_owned(),
                "12%".to_owned()
            )),
            "the sent text survives byte for byte"
        );
        // Enforcement unchanged: identical to the response without the
        // unreadable header.
        let without = header_map_of(&[
            ("anthropic-ratelimit-unified-7d-utilization", "0.25"),
            ("anthropic-ratelimit-unified-7d-status", "allowed"),
        ]);
        let baseline = parse_anthropic(&without, 1_786_000_000_000).expect("parses");
        assert_eq!(
            baseline.unreadable_utilization,
            UnreadableUtilization::default()
        );
        assert_eq!(enforcement_view(&info), enforcement_view(&baseline));
        // A parsed value is never marked, `nan` included (the store's DEF-604
        // scrub owns that one).
        let nan = header_map_of(&[("anthropic-ratelimit-unified-5h-utilization", "nan")]);
        let nan = parse_anthropic(&nan, 1).expect("nan parses as a number");
        assert_eq!(nan.unreadable_utilization, UnreadableUtilization::default());

        // The stated limit: the only utilization unreadable — no record.
        let only = header_map_of(&[
            ("anthropic-ratelimit-unified-5h-utilization", "12%"),
            ("anthropic-ratelimit-unified-5h-status", "allowed"),
        ]);
        assert!(parse_anthropic(&only, 1).is_none());
    }

    /// Review fixes, round 5 (Codex headers): a used-percent SENT as text the
    /// parser cannot read marks the slot its own declared duration names,
    /// takes part in no placement (a readable window lands exactly where it
    /// did without it), and keeps its text in `raw`.
    ///
    /// SABOTAGE ARM: return `UnreadableUtilization::default()` from
    /// `codex_unreadable_slots` and the weekly-unreadable leg reds.
    #[test]
    fn an_unreadable_codex_percent_marks_its_own_slot_and_moves_no_readable_window() {
        let now_ms = 1_755_000_000_000;
        let sent = header_map_of(&[
            ("x-codex-primary-used-percent", "40"),
            ("x-codex-primary-window-minutes", "300"),
            ("x-codex-secondary-used-percent", "n/a"),
            ("x-codex-secondary-window-minutes", "10080"),
        ]);
        let info = parse_codex(&sent, now_ms).expect("the primary window parses");
        assert_eq!(info.utilization_5h, Some(0.4));
        assert_eq!(info.utilization_7d, None, "enforcement places nothing");
        assert_eq!(
            info.unreadable_utilization,
            UnreadableUtilization {
                five_hour: false,
                seven_day: true,
            }
        );
        let (_, secondary) = codex_raw(&info);
        let secondary = secondary.expect("the sent window rides raw");
        assert_eq!(secondary.used_percent_text, "n/a");
        assert_eq!(secondary.window_minutes, Some(10_080));
        let without = header_map_of(&[
            ("x-codex-primary-used-percent", "40"),
            ("x-codex-primary-window-minutes", "300"),
        ]);
        let baseline = parse_codex(&without, now_ms).expect("parses");
        assert_eq!(enforcement_view(&info), enforcement_view(&baseline));

        // An unreadable weekly primary never displaces the readable weekly
        // secondary: a placement that included it would have run the
        // same-slot collision rule (equal durations: the primary keeps the
        // long slot) and moved the secondary's reading to the short slot.
        let collide = header_map_of(&[
            ("x-codex-primary-used-percent", "12%"),
            ("x-codex-primary-window-minutes", "10080"),
            ("x-codex-secondary-used-percent", "40"),
            ("x-codex-secondary-window-minutes", "10080"),
        ]);
        let info = parse_codex(&collide, now_ms).expect("the secondary parses");
        assert_eq!(
            info.utilization_7d,
            Some(0.4),
            "the readable window stays long"
        );
        assert_eq!(info.utilization_5h, None);
        assert_eq!(
            info.unreadable_utilization,
            UnreadableUtilization {
                five_hour: false,
                seven_day: true,
            },
            "the unreadable window marks its own (occupied) slot only"
        );
        let alone = header_map_of(&[
            ("x-codex-secondary-used-percent", "40"),
            ("x-codex-secondary-window-minutes", "10080"),
        ]);
        let alone = parse_codex(&alone, now_ms).expect("parses");
        assert_eq!(enforcement_view(&info), enforcement_view(&alone));

        // A zero declared duration is no duration: the positional default.
        let zero = header_map_of(&[
            ("x-codex-primary-used-percent", "40"),
            ("x-codex-primary-window-minutes", "10080"),
            ("x-codex-secondary-used-percent", "?"),
            ("x-codex-secondary-window-minutes", "0"),
        ]);
        let info = parse_codex(&zero, now_ms).expect("parses");
        assert!(info.unreadable_utilization.seven_day, "positional long");

        // The stated limit: no readable percent at all — no record.
        let only = header_map_of(&[("x-codex-primary-used-percent", "12%")]);
        assert!(parse_codex(&only, now_ms).is_none());
    }

    #[test]
    fn reset_deadlines_preserve_exact_values_and_saturate_hostile_magnitudes() {
        assert_eq!(parse_reset_duration_at("820ms", 100), Some(101));
        assert_eq!(parse_reset_duration_at("1m30s", 100), Some(190));
        assert_eq!(parse_reset_duration_at("7.66s", 100), Some(108));
        assert_eq!(parse_reset_duration_at("0s", u64::MAX), Some(u64::MAX));
        assert_eq!(parse_reset_duration_at("1s", u64::MAX), Some(u64::MAX));
        assert_eq!(parse_reset_duration_at("1e308m", 100), Some(u64::MAX));
        assert_eq!(
            parse_reset_duration_at("307445734561825860m18446744073709551615s", 100),
            Some(u64::MAX)
        );
    }

    #[test]
    fn reset_clock_and_arithmetic_detector_rejects_defaulting_or_wrapping_sabotage() {
        let before_epoch = UNIX_EPOCH
            .checked_sub(std::time::Duration::from_nanos(1))
            .unwrap();
        assert_eq!(wall_secs_at(before_epoch), None);

        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            let compacted: String = production
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect();
            compacted.contains(
                "wall_secs_at(SystemTime::now()).and_then(|now|parse_reset_duration_at(s,now))",
            ) && compacted.contains("now.duration_since(UNIX_EPOCH).ok()")
                && compacted
                    .matches("seconds.saturating_add(ceil_seconds_saturating")
                    .count()
                    == 2
                && compacted.contains("now.saturating_add(seconds)")
                && !compacted.contains("unwrap_or_default()")
                && !compacted.contains("now_secs()+")
                && !compacted.contains("seconds+=")
        }

        let source = include_str!("ratelimit.rs");
        assert!(contract(source));
        for (needle, sabotage) in [
            (
                "now.duration_since(UNIX_EPOCH)\n        .ok()\n        .map(|value| value.as_secs())",
                "now.duration_since(UNIX_EPOCH)\n        .unwrap_or_default()\n        .as_secs()\n        .into()",
            ),
            ("now.saturating_add(seconds)", "now + seconds"),
            (
                "seconds.saturating_add(ceil_seconds_saturating",
                "seconds.wrapping_add(ceil_seconds_saturating",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(sabotaged, source, "sabotage premise missing: {needle}");
            assert!(
                !contract(&sabotaged),
                "sabotage must turn the detector red: {needle}"
            );
        }
    }
}
