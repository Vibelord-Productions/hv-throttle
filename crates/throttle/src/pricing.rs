//! Public-API price table and cost math.
//!
//! Rates are integer microdollars per million tokens, taken from the published
//! list prices as of September 2026. Integer rates are the one pricing authority;
//! the legacy USD helpers below derive display values from them.
//!
//! The rate-free money types and arithmetic live in `hv_contracts::money`
//! (HVT-EDGE-03) and are re-exported here at their old paths. Everything that
//! names a model or a rate stays here, the only live per-token price source.

pub use hv_contracts::money::{
    cache_write_classes, fmt_cost, reservation_prompt_tokens, usd_to_micros, ApiPriceRates,
    CacheWriteSplit, MicroDollars, PriceError, PricingError, RequestedCacheTtl, TokenSpend,
    CACHE_READ_RATE_MULTIPLIER, CACHE_WRITE_1H_RATE_MULTIPLIER, CACHE_WRITE_RATE_MULTIPLIER,
    RESERVATION_BYTES_PER_TOKEN,
};

#[cfg(test)]
use hv_contracts::money::MICROS_PER_USD;
use hv_contracts::money::{checked_cost_micros, cost_usd, one_hour_rate_for};

/// Stable identity persisted with reserved dispatch holds settled against the
/// current integer price table. `2026-11.v1` added the one-hour cache-write
/// price column (BEY-7208); `2026-11.v2` prices every OpenAI row's `fast`
/// (`service_tier: "priority"`) cells at exactly 2x Standard, which changes
/// the flat GPT/o-series tier's `fast` cells from $5/$15 to $10/$30, and adds
/// the `gpt-6-sol` and `gpt-6-luna` rows (BEY-7223), and the GPT-6.2 Astra
/// and Sol rows from OpenAI's 2026-11 launch. Prior receipts keep the identity
/// they were computed under. `2026-11.v4`, in THIS tree's numbering (the
/// donor tree's numbers differ from ours since v3), brings three rows of the
/// donor's table at its v6: `claude-sonnet-5-5`'s published $0.10 cache read
/// in place of the 2x-conservative $0.20, and the Fable 5.2 and Mythos 5.2
/// standard and fast five-class rates; and two amendments of this tree:
/// `claude-sonnet-5` at its published $2/$10 in place of the $3/$15 it never
/// rose to, and a row for `claude-mythos-5-1`. Five cells of an existing row
/// change (Sonnet 5) and one of another (Sonnet 5.5's cache read).
pub const API_PRICING_VERSION: &str = "throttle.api-pricing.2026-11.v4";

/// Five-class integer rate for a `(model, speed)` pair, or `None` when the
/// exact provider model identifier is not on our price list.
///
/// Speed-aware (July 2026): fast mode doubles the Opus 5 sticker to $10/$50
/// and the Opus 5.5 sticker to $8/$40 — the only PUBLISHED fast rates. Opus
/// 4.8 is the other fast-capable model but carries no published fast sticker; fast mode is a premium-priced research
/// preview, so its fast rate is assumed at the Opus 5 ratio (2x base) — the
/// budget guard must over-reserve, never under-reserve (A15). `fast` on any
/// non-fast-capable Anthropic model prices at the base rate; the proxy strips
/// `speed` from every such model before dispatch anyway. On an OpenAI row
/// `fast` is the Codex paid lane's `service_tier: "priority"` (BEY-7223),
/// which OpenAI bills at 2x every class. No OpenAI row carries a fast arm:
/// every OpenAI row is a Standard row in `openai_standard_rates`, and
/// `openai_priority_rates` derives its priority row in one place, so the
/// hold and the settlement (both priced here) cannot drift apart.
pub fn strict_api_price_rates_at(model: &str, fast: bool) -> Option<ApiPriceRates> {
    if let Some(standard) = openai_standard_rates(model) {
        return Some(if fast {
            openai_priority_rates(standard)
        } else {
            standard
        });
    }
    // The next two rows are the donor tree's own (bw-tools `src/pricing.rs` at
    // its main 9d543118fca3, table v6), taken as written there and compared
    // again with the pricing page on 2026-11-25.
    //
    // https://platform.claude.com/docs/en/about-claude/pricing (retrieved
    // 2026-11-13): Fable 5.2 $8 input, $10 five-minute and $16 one-hour cache
    // write, $0.20 cache read, $40 output per MTok; fast mode $16 / $80 with
    // the cache multipliers stacking on top, so every class doubles. Only the
    // published exact ID is priced.
    if model == "claude-fable-5-2" {
        let multiplier = if fast { 2 } else { 1 };
        return Some(ApiPriceRates {
            input: 8_000_000 * multiplier,
            cache_read: 200_000 * multiplier,
            cache_creation: 10_000_000 * multiplier,
            cache_creation_1h: Some(16_000_000 * multiplier),
            output: 40_000_000 * multiplier,
        });
    }
    // Mythos 5.2 (BEY-7887): $8 input, $40 output, $0.20 cache read,
    // $10 five-minute and $16 one-hour cache write, per the pricing page above
    // (retrieved 2026-11-13). Its fast rates are published too, $16 / $80 in
    // the same fast table as Fable 5.2 (the 2026-11-10 read saw Fable only),
    // so the 2x classes are MEASURED and caps enable Mythos fast.
    if model == "claude-mythos-5-2" {
        let multiplier = if fast { 2 } else { 1 };
        return Some(ApiPriceRates {
            input: 8_000_000 * multiplier,
            cache_read: 200_000 * multiplier,
            cache_creation: 10_000_000 * multiplier,
            cache_creation_1h: Some(16_000_000 * multiplier),
            output: 40_000_000 * multiplier,
        });
    }
    // Fable 5.1 (2026-09-01): its published cache-read price is $0.25/MTok,
    // not the legacy 10%-of-input rate encoded by `from_base`. The default
    // five-minute write is $12.50 and the one-hour write $20 (2x input,
    // BEY-7208), each settled from the provider's own TTL split.
    if model == "claude-fable-5-1" {
        return Some(ApiPriceRates {
            input: 10_000_000,
            cache_read: 250_000,
            cache_creation: 12_500_000,
            cache_creation_1h: Some(20_000_000),
            output: 50_000_000,
        });
    }
    // AN AMENDMENT OF THIS TREE (the donor has no such row; its BEY-8844):
    // Mythos 5.1 at Fable 5.1's five figures, $10 input, $0.25 cache read,
    // $12.50 five-minute and $20 one-hour cache write, $50 output per MTok
    // (https://platform.claude.com/docs/en/about-claude/pricing, read on
    // 2026-11-25). The page lists no fast rate for it.
    if model == "claude-mythos-5-1" {
        return Some(ApiPriceRates {
            input: 10_000_000,
            cache_read: 250_000,
            cache_creation: 12_500_000,
            cache_creation_1h: Some(20_000_000),
            output: 50_000_000,
        });
    }
    // Premium long-form tier.
    if matches!(
        model,
        "claude-fable-5" | "claude-fable-5-20260115" | "claude-mythos-5"
    ) {
        return Some(ApiPriceRates::from_base(10_000_000, 50_000_000));
    }
    // Opus 5.5 (September 2026): $4/$20 base with a PUBLISHED $0.20/MTok
    // cache read — 5% of input, not the 10% `from_base` materializes — so the
    // row is explicit five-class like Fable 5.1; the cache write stays at the
    // default 5-minute 1.25x ($5) and the one-hour write 2x ($8, BEY-7208).
    // Fast mode is published at 2x ($8/$40) and the cache classes scale with
    // it so the money guard never under-reserves (A15). Only the bare id is
    // published; the Claude Code harness sends it as-is (DEF-1380 — this
    // exact id was refused as unpriced on 2026-09-30).
    if model == "claude-opus-5-5" {
        return Some(if fast {
            ApiPriceRates {
                input: 8_000_000,
                cache_read: 400_000,
                cache_creation: 10_000_000,
                cache_creation_1h: Some(16_000_000),
                output: 40_000_000,
            }
        } else {
            ApiPriceRates {
                input: 4_000_000,
                cache_read: 200_000,
                cache_creation: 5_000_000,
                cache_creation_1h: Some(8_000_000),
                output: 20_000_000,
            }
        });
    }
    // Opus 5 (July 2026): $5/$25 base, $10/$50 at speed=fast.
    if matches!(model, "claude-opus-5" | "claude-opus-5-20260724") {
        return Some(if fast {
            ApiPriceRates::from_base(10_000_000, 50_000_000)
        } else {
            ApiPriceRates::from_base(5_000_000, 25_000_000)
        });
    }
    // Opus 4.8: $5/$25 base; fast-capable with NO published fast sticker —
    // reserve at the assumed 2x premium so the money guard holds (A15).
    if matches!(
        model,
        "claude-opus-4-8" | "claude-opus-4-8-20250915" | "claude-opus-4-8-20260501"
    ) {
        return Some(if fast {
            ApiPriceRates::from_base(10_000_000, 50_000_000)
        } else {
            ApiPriceRates::from_base(5_000_000, 25_000_000)
        });
    }
    // Remaining recent Opus generations (4.5 through 4.7; not fast-capable).
    if matches!(
        model,
        "claude-opus-4-5" | "claude-opus-4-6" | "claude-opus-4-6-20260514" | "claude-opus-4-7"
    ) {
        return Some(ApiPriceRates::from_base(5_000_000, 25_000_000));
    }
    if matches!(
        model,
        "claude-opus" | "claude-opus-4" | "claude-opus-4-1" | "claude-3-opus-20240229"
    ) {
        return Some(ApiPriceRates::from_base(15_000_000, 75_000_000));
    }
    // Haiku 5.5: its own exact row (BEY-6298), never the older Haiku tier
    // below. These are the prompts-up-to-100K rates; `long_context_rates`
    // applies the published higher row to a whole request above
    // `CLAUDE_HAIKU_5_5_LONG_PROMPT_INPUT_TOKENS`. Not fast-capable.
    if model == "claude-haiku-5-5" {
        return Some(CLAUDE_HAIKU_5_5_RATES);
    }
    if matches!(
        model,
        "claude-haiku"
            | "claude-haiku-3"
            | "claude-haiku-4-5"
            | "claude-haiku-4-5-20251001"
            | "claude-3-haiku"
            | "claude-3-5-haiku"
            | "claude-3-5-haiku-20241022"
    ) {
        return Some(ApiPriceRates::from_base(1_000_000, 5_000_000));
    }
    // The donor tree's own row (bw-tools `src/pricing.rs` at its main
    // 9d543118fca3), taken as written there and compared again with the
    // pricing page on 2026-11-25.
    //
    // Sonnet 5.5 (September 2026): $2/$10 sticker, $2.50 five-minute cache
    // write, $4 one-hour write (2x input). Its PUBLISHED cache read is
    // $0.10/MTok (0.05x input, verified on the pricing page 2026-11-07), not
    // the $0.20 `from_base` would materialize, so this row is explicit five-
    // class with a cache_read override — matching the exact live price rather
    // than the former 2x-conservative approximation. Not fast-capable. Priced
    // on its own row so it does not inherit the older Sonnet tier below
    // (DEF-1380).
    if model == "claude-sonnet-5-5" {
        return Some(ApiPriceRates {
            input: 2_000_000,
            cache_read: 100_000,
            cache_creation: 2_500_000,
            cache_creation_1h: Some(4_000_000),
            output: 10_000_000,
        });
    }
    // AN AMENDMENT OF THIS TREE (the donor still prices it on the older
    // Sonnet row below; its BEY-8844): Sonnet 5 (July 2026) at $2 input and
    // $10 output per MTok, with the usual multiples of $2 for its cache
    // classes: a $0.20 read, a $2.50 five-minute write, a $4 one-hour write.
    // Its introductory price is the standard one: the increase to $3/$15
    // once scheduled for 2026-09-01 did not occur
    // (https://platform.claude.com/docs/en/about-claude/pricing, its note 3,
    // read on 2026-11-25).
    if model == "claude-sonnet-5" {
        return Some(ApiPriceRates::from_base(2_000_000, 10_000_000));
    }
    // Sonnet is the default Anthropic tier; an empty model string resolves here
    // too, matching the untagged-request default.
    if matches!(
        model,
        "" | "claude-sonnet"
            | "claude-sonnet-4"
            | "claude-sonnet-4-5"
            | "claude-sonnet-4-5-20250929"
            | "claude-sonnet-4-6"
            | "claude-3-5-sonnet"
    ) {
        return Some(ApiPriceRates::from_base(3_000_000, 15_000_000));
    }
    None
}

/// OpenAI reasoning / GPT families priced at one flat $5/$15 Standard row in
/// `openai_standard_rates`.
const OPENAI_FLAT_TIER_MODELS: [&str; 17] = [
    "gpt-4",
    "gpt-4-turbo",
    "gpt-4.5",
    "gpt-4o",
    "gpt-4o-mini",
    "gpt-4o-mini-2024-07-18",
    "gpt-5",
    "gpt-5-codex",
    "gpt-5.4",
    "gpt-5.5",
    "gpt-5.6-sol",
    "o1",
    "o1-mini",
    "o1-pro",
    "o3",
    "o3-mini",
    "o3-pro",
];

/// The Standard row (`service_tier` absent, `null`, `"default"` or `"auto"`)
/// of an OpenAI model, or `None` when `model` has no OpenAI row. Every OpenAI
/// row lives here and only here, as a Standard row; `strict_api_price_rates_at`
/// derives its `service_tier: "priority"` row through `openai_priority_rates`
/// (BEY-7223). OpenAI publishes no one-hour cache write, so no OpenAI row has
/// one.
fn openai_standard_rates(model: &str) -> Option<ApiPriceRates> {
    let rates = match model {
        // GPT-6 Astra (2026-09-03): $10/$50 base; the published $1 cache read
        // and $12.50 cache write are exactly `from_base`'s 10% / 1.25x. Above
        // `GPT6_LONG_CONTEXT_INPUT_TOKENS` the provider bills the WHOLE
        // request at 2x input/cache and 1.5x output; `long_context_rates`
        // applies that tier from the token count at both the hold and the
        // settlement (DEF-685).
        "gpt-6-astra" => ApiPriceRates::from_base(10_000_000, 50_000_000),
        // OpenAI's GPT-6.2 model cards, checked 2026-11-18, price cached
        // input at 5% of input on both Astra and Sol.
        "gpt-6.2-astra" => ApiPriceRates {
            input: 8_000_000,
            cache_read: 400_000,
            cache_creation: 10_000_000,
            cache_creation_1h: None,
            output: 40_000_000,
        },
        // GPT-6.1 Terra (BEY-7181): OpenAI's model page, fetched 2026-11-03,
        // publishes $1 input, $0.05 cached input (5% of input, not the 10%
        // `from_base` materializes), $1.25 cache write (30-minute retention)
        // and $5 output per MTok, so the row is explicit four-class. Above
        // `GPT6_LONG_CONTEXT_INPUT_TOKENS` the WHOLE request bills at 2x
        // input/cache and 1.5x output (`long_context_rates`).
        "gpt-6.1-terra" => ApiPriceRates {
            input: 1_000_000,
            cache_read: 50_000,
            cache_creation: 1_250_000,
            cache_creation_1h: None,
            output: 5_000_000,
        },
        // GPT-6 Sol and GPT-6 Luna (BEY-7223): OpenAI's model pages, fetched
        // 2026-11-03, publish Standard $2 input, $0.20 cached input, $2.50
        // cache write and $10 output, and $0.10 / $0.01 / $0.125 / $0.50, per
        // MTok: exactly `from_base`'s 10% read and 1.25x write. The pinned
        // Codex client defaults both to `service_tier: "priority"`. Above
        // `GPT6_LONG_CONTEXT_INPUT_TOKENS` the WHOLE request bills at 2x
        // input/cache and 1.5x output (`long_context_rates`).
        "gpt-6-sol" => ApiPriceRates::from_base(2_000_000, 10_000_000),
        // GPT-6.2 Sol keeps GPT-6.1 Sol's $2/$0.10/$2.50/$10 Standard row.
        // Keep the cache-read price explicit so the published 5% discount is
        // preserved when the priority row doubles every class.
        "gpt-6.2-sol" => ApiPriceRates {
            input: 2_000_000,
            cache_read: 100_000,
            cache_creation: 2_500_000,
            cache_creation_1h: None,
            output: 10_000_000,
        },
        "gpt-6-luna" => ApiPriceRates::from_base(100_000, 500_000),
        _ if OPENAI_FLAT_TIER_MODELS.contains(&model) => {
            ApiPriceRates::from_base(5_000_000, 15_000_000)
        }
        _ => return None,
    };
    Some(rates.without_one_hour_cache_write())
}

/// The `service_tier: "priority"` (Codex Fast) row of an OpenAI model
/// (BEY-7223): exactly 2x its Standard row in every class ("Fast mode is
/// priced at 2x the applicable rates", OpenAI's model pages fetched
/// 2026-11-03). This is the one place an OpenAI priority rate is computed.
/// The pre-dispatch hold (`overflow_reservation_usd_*`) and the settlement
/// (`strict_api_cost_*`) both reach it through `strict_api_price_rates_at`;
/// the long-context tier composes on top. Saturating, so an impossible
/// overflow over-prices rather than wraps.
fn openai_priority_rates(standard: ApiPriceRates) -> ApiPriceRates {
    ApiPriceRates {
        input: standard.input.saturating_mul(2),
        cache_read: standard.cache_read.saturating_mul(2),
        cache_creation: standard.cache_creation.saturating_mul(2),
        cache_creation_1h: standard
            .cache_creation_1h
            .map(|rate| rate.saturating_mul(2)),
        output: standard.output.saturating_mul(2),
    }
}

/// Whether `model` is priced by an OpenAI row, whose `fast` row is OpenAI's
/// `service_tier: "priority"` at exactly 2x Standard. The Codex paid lane
/// refuses `"priority"` on any other priced row (BEY-7223): an empty model,
/// which prices at the Sonnet row, or a `claude-*` id has no priority price.
pub fn is_openai_price_row(model: &str) -> bool {
    openai_standard_rates(model).is_some()
}

/// Whether `(model, speed)` carries a published one-hour cache-write price.
/// The paid lanes refuse a request that selects `ttl: "1h"` when this is
/// false, before any budget hold or provider effect (BEY-7208).
pub fn one_hour_cache_write_priced(model: &str, fast: bool) -> bool {
    strict_api_price_rates_at(model, fast).is_some_and(|rates| rates.cache_creation_1h.is_some())
}

/// (input, output) rate with the lenient default: unknown models are billed at
/// the Sonnet tier so the savings display never blanks out.
#[cfg(test)]
fn model_prices_at(model: &str, fast: bool) -> (f64, f64) {
    let rates = strict_api_price_rates_at(model, fast)
        .unwrap_or_else(|| ApiPriceRates::from_base(3_000_000, 15_000_000));
    (
        rates.input as f64 / MICROS_PER_USD,
        rates.output as f64 / MICROS_PER_USD,
    )
}

/// The provider-usage conversion of [`TokenSpend`]. It stays in this crate
/// because it reads [`crate::quota::StreamUsage`]; the type itself is
/// `hv_contracts::money::TokenSpend`. Callers keep the
/// `TokenSpend::from_usage(usage, requested)` spelling with this trait in
/// scope.
pub trait TokenSpendFromUsage {
    /// Provider usage priced through its cache-write TTL split. Every caller
    /// names the TTL its request selected: there is deliberately no `From`
    /// conversion that could assume the cheaper five-minute class.
    fn from_usage(usage: &crate::quota::StreamUsage, requested: RequestedCacheTtl) -> Self;
}

impl TokenSpendFromUsage for TokenSpend {
    fn from_usage(usage: &crate::quota::StreamUsage, requested: RequestedCacheTtl) -> Self {
        let (cache_creation, cache_creation_1h) =
            cache_write_classes(usage.cache_creation, usage.cache_write_split, requested);
        Self {
            input: usage.input,
            cache_read: usage.cache_read,
            cache_creation,
            cache_creation_1h,
            output: usage.output,
        }
    }
}

/// Cost in USD had the given token spend been sent through the public API.
/// Unknown models fall back to the Sonnet tier.
pub fn api_cost_usd(model: &str, spend: TokenSpend) -> f64 {
    api_cost_usd_at(model, false, spend)
}

/// Speed-aware [`api_cost_usd`]: fast requests (Opus 5) bill at the fast rate.
///
/// Takes a whole [`TokenSpend`] rather than `(input, output)` deliberately: the
/// two-argument shape this replaced silently dropped both cache classes at every
/// money call site (DEF-135). A caller that genuinely has no cache counts must
/// say so with [`TokenSpend::uncached`], which is greppable.
pub fn api_cost_usd_at(model: &str, fast: bool, spend: TokenSpend) -> f64 {
    let rates = strict_api_price_rates_at(model, fast)
        .unwrap_or_else(|| ApiPriceRates::from_base(3_000_000, 15_000_000));
    let rates = long_context_rates(model, rates, &spend);
    // Display only: a one-hour write on a row with no published one-hour
    // price shows at Anthropic's 2x multiplier. The strict functions below
    // refuse that spend instead.
    let doubled_input = rates.input.saturating_mul(2);
    let one_hour_rate = rates.cache_creation_1h.unwrap_or(doubled_input);
    cost_usd(rates, one_hour_rate, spend)
}

/// Strict variant for the hard overflow gate: an unpriced model yields `None`
/// rather than an optimistic default, so unknown traffic is rejected instead of
/// under-charged.
pub fn strict_api_cost_usd(model: &str, spend: TokenSpend) -> Option<f64> {
    strict_api_cost_usd_at(model, false, spend)
}

/// Speed-aware [`strict_api_cost_usd`]. One-hour cache writes on a row with
/// no published one-hour price are unpriced (`None`), like an unknown model.
pub fn strict_api_cost_usd_at(model: &str, fast: bool, spend: TokenSpend) -> Option<f64> {
    let rates = long_context_rates(model, strict_api_price_rates_at(model, fast)?, &spend);
    let one_hour_rate = one_hour_rate_for(rates, &spend)?;
    Some(cost_usd(rates, one_hour_rate, spend))
}

/// The listed OpenAI models charge 2x input and cache and 1.5x output for
/// the whole request once total input exceeds this threshold.
pub const GPT6_LONG_CONTEXT_INPUT_TOKENS: u64 = 272_000;

/// The exact priced ids whose published card carries the
/// [`GPT6_LONG_CONTEXT_INPUT_TOKENS`] whole-request tier. A priced id with a
/// published tier that is missing here under-settles every long prompt.
const GPT6_LONG_CONTEXT_MODELS: [&str; 6] = [
    "gpt-6-astra",
    "gpt-6.2-astra",
    "gpt-6.1-terra",
    "gpt-6-sol",
    "gpt-6.2-sol",
    "gpt-6-luna",
];

/// Claude Haiku 5.5 bills the WHOLE request at its higher row once the prompt
/// exceeds this many tokens. Anthropic counts every input token toward the
/// threshold, cache reads and cache writes included, and prices each request
/// on its own (BEY-6298).
pub const CLAUDE_HAIKU_5_5_LONG_PROMPT_INPUT_TOKENS: u64 = 100_000;

// Claude Haiku 5.5 published rows, read on 2026-10-25 from
// https://platform.claude.com/docs/en/about-claude/pricing (the target of the
// docs.anthropic.com pricing URL) and cross-checked against
// https://claude.com/pricing (the target of www.anthropic.com/pricing).
// Prompts up to 100,000 tokens: $0.10 input, $0.125 five-minute cache write,
// $0.01 cache hit, $0.50 output per MTok. Prompts over 100,000 tokens: $0.50,
// $0.625, $0.05 and $2.50. The one-hour cache write is $0.20 / $1 (2x input),
// priced through the fifth `TokenSpend` class (BEY-7208).
const CLAUDE_HAIKU_5_5_RATES: ApiPriceRates = ApiPriceRates {
    input: 100_000,
    cache_read: 10_000,
    cache_creation: 125_000,
    cache_creation_1h: Some(200_000),
    output: 500_000,
};
const CLAUDE_HAIKU_5_5_LONG_PROMPT_RATES: ApiPriceRates = ApiPriceRates {
    input: 500_000,
    cache_read: 50_000,
    cache_creation: 625_000,
    cache_creation_1h: Some(1_000_000),
    output: 2_500_000,
};

/// Apply a model's long-context tier from the request's total input tokens.
/// The pre-dispatch hold passes the 4-bytes-per-token prompt estimate, so a
/// large body over-reserves at the tier (A15); settlement passes the
/// provider's own input classes, so the tier binds exactly. Models without a
/// published tier return their base rates unchanged.
fn long_context_rates(model: &str, rates: ApiPriceRates, spend: &TokenSpend) -> ApiPriceRates {
    if GPT6_LONG_CONTEXT_MODELS.contains(&model)
        && spend.total_input() > GPT6_LONG_CONTEXT_INPUT_TOKENS
    {
        ApiPriceRates {
            input: rates.input.saturating_mul(2),
            cache_read: rates.cache_read.saturating_mul(2),
            cache_creation: rates.cache_creation.saturating_mul(2),
            cache_creation_1h: rates.cache_creation_1h.map(|rate| rate.saturating_mul(2)),
            output: rates.output.saturating_mul(3) / 2,
        }
    } else if model == "claude-haiku-5-5"
        && spend.total_input() > CLAUDE_HAIKU_5_5_LONG_PROMPT_INPUT_TOKENS
    {
        CLAUDE_HAIKU_5_5_LONG_PROMPT_RATES
    } else {
        rates
    }
}

/// Checked integer cost for a normal-speed request.
///
/// Unknown models are `Ok(None)` so callers can distinguish an unsupported
/// price from arithmetic overflow without inventing a fallback authorization.
pub fn strict_api_cost_micros(
    model: &str,
    spend: TokenSpend,
) -> Result<Option<MicroDollars>, PricingError> {
    strict_api_cost_micros_at(model, false, spend)
}

/// Checked integer cost for all five token classes of one attempt.
///
/// Each non-empty component rounds upward independently to one microdollar;
/// this is conservative at the booking boundary and prevents several
/// sub-micro components from disappearing when summed. Unknown models, and
/// one-hour cache writes on a row without a one-hour price, refuse as
/// `Ok(None)`; a value outside the durable `u64` unit returns a typed
/// [`PricingError::Overflow`].
pub fn strict_api_cost_micros_at(
    model: &str,
    fast: bool,
    spend: TokenSpend,
) -> Result<Option<MicroDollars>, PricingError> {
    let Some(rates) = strict_api_price_rates_at(model, fast) else {
        return Ok(None);
    };
    let rates = long_context_rates(model, rates, &spend);
    let Some(one_hour_rate) = one_hour_rate_for(rates, &spend) else {
        return Ok(None);
    };
    checked_cost_micros(rates, one_hour_rate, spend).map(Some)
}

/// USD to *hold* for one overflow request before dispatch.
///
/// The output side is sized from `reservation_output_tokens` (a realistic
/// estimate), clamped to `max_output_tokens`, rather than the hard cap itself —
/// otherwise a burst of small-output requests would each reserve the worst case
/// and self-block the lane well before the daily budget is truly spent. The
/// forwarded request still permits up to `max_output_tokens`, and real usage is
/// reconciled from the response. The daily budget is soft and can overshoot;
/// a separate strict hold bounds liability against the emergency ceiling.
///
/// The prompt side prices `prompt_tokens` entirely as the exact model row's
/// default/five-minute cache CREATION class because the cache split is
/// unknowable before dispatch and A15 requires the guard to over-reserve,
/// never under-reserve. A request that selects `ttl: "1h"` must use
/// [`overflow_reservation_usd_for_ttl`] so its hold prices at the one-hour
/// rate instead. Unpriced models return `None` so the hard gate still rejects
/// them.
pub fn overflow_reservation_usd(
    model: &str,
    prompt_tokens: u64,
    reservation_output_tokens: u64,
    max_output_tokens: u64,
) -> Option<f64> {
    overflow_reservation_usd_at(
        model,
        false,
        prompt_tokens,
        reservation_output_tokens,
        max_output_tokens,
    )
}

/// Speed-aware [`overflow_reservation_usd`]: a fast (Opus 5) request must hold
/// budget at the fast rate or the daily money guard under-reserves by 2x.
pub fn overflow_reservation_usd_at(
    model: &str,
    fast: bool,
    prompt_tokens: u64,
    reservation_output_tokens: u64,
    max_output_tokens: u64,
) -> Option<f64> {
    overflow_reservation_usd_for_ttl(
        model,
        fast,
        RequestedCacheTtl::FiveMinute,
        prompt_tokens,
        reservation_output_tokens,
        max_output_tokens,
    )
}

/// TTL-aware [`overflow_reservation_usd_at`] (BEY-7208). A request that
/// selected `ttl: "1h"` holds its whole prompt at the one-hour write rate, the
/// most expensive prompt class, so the hold covers a settlement in which
/// every prompt token is a one-hour write. A row without a one-hour price
/// returns `None` for such a request, like an unpriced model.
pub fn overflow_reservation_usd_for_ttl(
    model: &str,
    fast: bool,
    requested: RequestedCacheTtl,
    prompt_tokens: u64,
    reservation_output_tokens: u64,
    max_output_tokens: u64,
) -> Option<f64> {
    let output = reservation_output_tokens.min(max_output_tokens);
    let (cache_creation, cache_creation_1h) = match requested {
        RequestedCacheTtl::FiveMinute => (prompt_tokens, 0),
        RequestedCacheTtl::OneHour => (0, prompt_tokens),
    };
    strict_api_cost_usd_at(
        model,
        fast,
        TokenSpend {
            cache_creation,
            cache_creation_1h,
            output,
            ..TokenSpend::default()
        },
    )
}

/// Hard integer hold for one reserved-capacity provider request.
///
/// This is intentionally stricter than [`overflow_reservation_usd_at`]. A
/// reserved booking prices at most one prompt token per exact request-body
/// byte, assigns every such token to the most expensive applicable prompt
/// class (five-minute cache creation: Reserved refuses `ttl: "1h"` before
/// acquisition), and prices the full configured output cap. The
/// reserved dispatch path must enforce that same output cap on the final body
/// before it acquires this hold.
pub fn reserved_request_hold_micros(
    model: &str,
    fast: bool,
    body_bytes: u64,
    max_output_tokens: u64,
) -> Result<Option<MicroDollars>, PricingError> {
    strict_api_cost_micros_at(
        model,
        fast,
        TokenSpend {
            cache_creation: body_bytes,
            output: max_output_tokens,
            ..TokenSpend::default()
        },
    )
}

/// Read the output maximum from the same bundled catalogue used by discovery.
/// This remains available before a listener has a fixed port or live inventory.
pub(crate) fn bundled_overflow_output_maximum(model: &str) -> Option<u64> {
    use std::collections::BTreeMap;
    use std::sync::OnceLock;
    static LIMITS: OnceLock<Option<BTreeMap<String, u64>>> = OnceLock::new();
    LIMITS
        .get_or_init(|| {
            let registry: serde_json::Value =
                serde_json::from_str(include_str!("model_catalog/metadata.json")).ok()?;
            if registry.get("schema")?.as_str()? != "throttle.model-metadata.v1" {
                return None;
            }
            let mut limits = BTreeMap::<String, u64>::new();
            for row in registry.get("models")?.as_array()? {
                if !matches!(
                    row.get("surface")?.as_str()?,
                    "claude" | "codex" | "openai-api"
                ) {
                    continue;
                }
                let model = row.get("id")?.as_str()?;
                let output = row.get("limits")?.get("output")?.as_u64()?;
                if output == 0 {
                    return None;
                }
                let maximum = limits.entry(model.to_owned()).or_default();
                *maximum = (*maximum).max(output);
            }
            Some(limits)
        })
        .as_ref()?
        .get(model)
        .copied()
}

/// Strict overflow hold, including the most expensive supported cache-write TTL.
/// Integer arithmetic rounds each priced class upward (A15).
pub fn strict_overflow_request_hold_micros(
    model: &str,
    fast: bool,
    body_bytes: u64,
    max_output_tokens: u64,
) -> Result<Option<MicroDollars>, PricingError> {
    let Some(rates) = strict_api_price_rates_at(model, fast) else {
        return Ok(None);
    };
    let spend = TokenSpend {
        cache_creation: body_bytes,
        output: max_output_tokens,
        ..TokenSpend::default()
    };
    let mut rates = long_context_rates(model, rates, &spend);
    // Even a provider's unexpected prompt split cannot cost more than this.
    rates.cache_creation = rates
        .input
        .max(rates.cache_read)
        .max(rates.cache_creation)
        .max(rates.cache_creation_1h.unwrap_or(0));
    checked_cost_micros(rates, rates.cache_creation, spend).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_without_an_output_limit_uses_the_catalogue_maximum() {
        assert_eq!(bundled_overflow_output_maximum("gpt-5.4"), Some(128_000));
        assert_eq!(
            bundled_overflow_output_maximum("claude-sonnet-5"),
            Some(128_000)
        );
        assert_eq!(
            bundled_overflow_output_maximum("not-in-the-catalogue"),
            None
        );
        let maximum = bundled_overflow_output_maximum("gpt-5.4").unwrap();
        let strict = strict_overflow_request_hold_micros("gpt-5.4", false, 0, maximum)
            .unwrap()
            .unwrap();
        assert_eq!(strict.0, 1_920_000);
    }

    #[test]
    fn overflow_strict_hold_never_under_reserves_any_prompt_class_or_output_tariff() {
        assert_eq!(
            // Four prompt tokens at Sonnet 5's dearest prompt class, the
            // one-hour write at 4 micros a token, and two output tokens at 10.
            strict_overflow_request_hold_micros("claude-sonnet-5", false, 4, 2),
            Ok(Some(MicroDollars(36)))
        );
        assert_eq!(
            strict_overflow_request_hold_micros("claude-opus-5", true, 1, 1),
            Ok(Some(MicroDollars(70)))
        );
        for model in [
            "claude-sonnet-5",
            "claude-opus-5",
            "claude-haiku-5-5",
            "gpt-6-astra",
            "gpt-6.2-astra",
            "gpt-6.2-sol",
        ] {
            for fast in [false, true] {
                for prompt in [1, 4, 1_000, 400_000] {
                    let hold = strict_overflow_request_hold_micros(model, fast, prompt, 32_768)
                        .unwrap()
                        .unwrap()
                        .0;
                    for class in 0..4 {
                        let mut spend = TokenSpend {
                            output: 32_768,
                            ..TokenSpend::default()
                        };
                        match class {
                            0 => spend.input = prompt,
                            1 => spend.cache_read = prompt,
                            2 => spend.cache_creation = prompt,
                            _ => spend.cache_creation_1h = prompt,
                        }
                        if let Some(actual) = strict_api_cost_micros_at(model, fast, spend).unwrap()
                        {
                            assert!(
                                hold >= actual.0,
                                "{model}, fast={fast}, prompt={prompt}, class={class}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn model_prices_current_lineup() {
        // Pinned to public list prices as of September 2026 (Fable 5.1).
        let base = |m: &str| model_prices_at(m, false);
        assert_eq!(base("claude-fable-5-1"), (10.0, 50.0));
        assert_eq!(base("claude-fable-5"), (10.0, 50.0));
        assert_eq!(base("claude-mythos-5"), (10.0, 50.0));
        assert_eq!(base("claude-opus-5-5"), (4.0, 20.0));
        assert_eq!(base("claude-opus-5"), (5.0, 25.0));
        assert_eq!(base("claude-opus-5-20260724"), (5.0, 25.0));
        assert_eq!(base("claude-opus-4-8"), (5.0, 25.0));
        assert_eq!(base("claude-opus-4-7"), (5.0, 25.0));
        assert_eq!(base("claude-opus-4-6"), (5.0, 25.0));
        assert_eq!(base("claude-opus-4-1"), (15.0, 75.0));
        assert_eq!(base("claude-sonnet-4-6"), (3.0, 15.0));
        assert_eq!(base("claude-sonnet-5"), (2.0, 10.0));
        assert_eq!(base("claude-sonnet-5-5"), (2.0, 10.0));
        assert_eq!(base("claude-fable-5-2"), (8.0, 40.0));
        assert_eq!(base("claude-mythos-5-2"), (8.0, 40.0));
        assert_eq!(base("claude-mythos-5-1"), (10.0, 50.0));
        assert_eq!(base("claude-haiku-4-5-20251001"), (1.0, 5.0));
        assert_eq!(base("claude-haiku-5-5"), (0.1, 0.5));
        // OpenAI rows (DEF-685): Astra at its published sticker, Sol at the
        // flat GPT tier, so the OpenAI half of the registry is value-pinned.
        assert_eq!(base("gpt-6-astra"), (10.0, 50.0));
        assert_eq!(model_prices_at("gpt-6-astra", true), (20.0, 100.0));
        assert_eq!(base("gpt-6.2-astra"), (8.0, 40.0));
        assert_eq!(model_prices_at("gpt-6.2-astra", true), (16.0, 80.0));
        assert_eq!(base("gpt-6.2-sol"), (2.0, 10.0));
        assert_eq!(model_prices_at("gpt-6.2-sol", true), (4.0, 20.0));
        assert_eq!(base("gpt-5.6-sol"), (5.0, 15.0));
    }

    /// BEY-6298: Haiku 5.5 carries its exact published four-class rows, and
    /// the higher row binds on the WHOLE request once its total input —
    /// cache reads and writes included — exceeds 100,000 tokens, for the
    /// hold and the settlement alike. Values are the 2026-10-25 Anthropic
    /// pricing page figures recorded beside `CLAUDE_HAIKU_5_5_RATES`.
    #[test]
    fn claude_haiku_5_5_prices_its_published_rows_and_tiers_above_100k_prompt_tokens() {
        assert_eq!(
            strict_api_price_rates_at("claude-haiku-5-5", false),
            Some(ApiPriceRates {
                input: 100_000,
                cache_read: 10_000,
                cache_creation: 125_000,
                cache_creation_1h: Some(200_000),
                output: 500_000,
            })
        );
        assert_eq!(
            strict_api_price_rates_at("claude-haiku-5-5", true),
            strict_api_price_rates_at("claude-haiku-5-5", false),
            "Haiku 5.5 has no fast row"
        );
        let at = |input: u64, cache_read: u64, cache_creation: u64| {
            strict_api_cost_micros(
                "claude-haiku-5-5",
                TokenSpend {
                    input,
                    cache_read,
                    cache_creation,
                    cache_creation_1h: 0,
                    output: 1_000_000,
                },
            )
            .unwrap()
            .unwrap()
            .0
        };
        // 100_000 input x $0.10/M + 1M output x $0.50/M: the short row.
        assert_eq!(at(100_000, 0, 0), 10_000 + 500_000);
        // One more input token prices the WHOLE request at the higher row:
        // 100_001 x $0.50/M (ceil) + 1M x $2.50/M.
        assert_eq!(at(100_001, 0, 0), 50_001 + 2_500_000);
        // Cache classes count toward the threshold and take the higher row:
        // 1 x $0.50/M + 50_000 x $0.05/M + 50_000 x $0.625/M + 1M x $2.50/M.
        assert_eq!(at(1, 50_000, 50_000), 1 + 2_500 + 31_250 + 2_500_000);
        // ...and below it the short row's own cache rates apply.
        assert_eq!(at(0, 50_000, 50_000), 500 + 6_250 + 500_000);
        // The tier is model-specific: Haiku 4.5 at the same size stays flat.
        assert_eq!(
            strict_api_cost_micros(
                "claude-haiku-4-5",
                TokenSpend {
                    input: 100_001,
                    output: 1_000_000,
                    ..TokenSpend::default()
                },
            ),
            Ok(Some(MicroDollars(100_001 + 5_000_000)))
        );
        // The overflow hold reaches the same tier from its prompt estimate
        // (priced as cache writes) and stays on the short row below it.
        let hold = |prompt: u64| {
            overflow_reservation_usd_at("claude-haiku-5-5", false, prompt, 1_000, 8_192).unwrap()
        };
        assert!((hold(100_000) - (100_000.0 * 0.125 + 1_000.0 * 0.5) / 1e6).abs() < 1e-12);
        assert!((hold(100_001) - (100_001.0 * 0.625 + 1_000.0 * 2.5) / 1e6).abs() < 1e-12);
    }

    /// BEY-7181: GPT-6.1 Terra's published row (OpenAI model page fetched
    /// 2026-11-03) is explicit four-class, because its $0.05 cached input is
    /// 5% of input, not the 10% `from_base` would materialize. Fast mode is
    /// exactly 2x on every class, and the whole-request long-context tier
    /// binds above 272K total input tokens for the settlement and the hold.
    /// SABOTAGE: dropping Terra from `GPT6_LONG_CONTEXT_MODELS` turns the
    /// 272_001-token assertions red; a `from_base(1_000_000, 5_000_000)` row
    /// turns the cache-read assertion red.
    #[test]
    fn gpt_6_1_terra_row_is_exact_four_class_with_fast_and_long_context_tiers() {
        let standard = ApiPriceRates {
            input: 1_000_000,
            cache_read: 50_000,
            cache_creation: 1_250_000,
            cache_creation_1h: None,
            output: 5_000_000,
        };
        assert_eq!(
            strict_api_price_rates_at("gpt-6.1-terra", false),
            Some(standard)
        );
        assert_ne!(
            Some(ApiPriceRates::from_base(1_000_000, 5_000_000)),
            strict_api_price_rates_at("gpt-6.1-terra", false),
            "the published cache read is 5% of input, not from_base's 10%"
        );
        assert_eq!(
            strict_api_price_rates_at("gpt-6.1-terra", true),
            Some(ApiPriceRates {
                input: 2_000_000,
                cache_read: 100_000,
                cache_creation: 2_500_000,
                cache_creation_1h: None,
                output: 10_000_000,
            }),
            "Fast mode is published at 2x on every class"
        );
        // $1.00 + $0.05 + $1.25 + $5.00 for one million tokens of each class.
        assert_eq!(
            strict_api_cost_micros(
                "gpt-6.1-terra",
                TokenSpend {
                    input: 1_000,
                    cache_read: 1_000,
                    cache_creation: 1_000,
                    cache_creation_1h: 0,
                    output: 1_000,
                },
            ),
            Ok(Some(MicroDollars(1_000 + 50 + 1_250 + 5_000)))
        );
        let settle = |fast: bool, spend: TokenSpend| {
            strict_api_cost_micros_at("gpt-6.1-terra", fast, spend)
                .unwrap()
                .unwrap()
                .0
        };
        let flat = |input: u64| TokenSpend {
            input,
            output: 1_000,
            ..TokenSpend::default()
        };
        // 272_000 x $1/M + 1_000 x $5/M: the standard row.
        assert_eq!(settle(false, flat(272_000)), 272_000 + 5_000);
        // 272_001 x $2/M + 1_000 x $7.50/M: the whole request moves tier.
        assert_eq!(settle(false, flat(272_001)), 544_002 + 7_500);
        // Fast composes with the tier: 2x of the long-context rates.
        assert_eq!(settle(true, flat(272_001)), 1_088_004 + 15_000);
        // Cache reads count toward the threshold and take the tier's 2x rate:
        // 200_000 x $2/M + 100_000 x $0.10/M + 1_000 x $7.50/M.
        assert_eq!(
            settle(
                false,
                TokenSpend {
                    input: 200_000,
                    cache_read: 100_000,
                    output: 1_000,
                    ..TokenSpend::default()
                },
            ),
            400_000 + 10_000 + 7_500
        );
        // The hold prices the prompt estimate as cache writes and reaches the
        // same tier: $1.25/M below it, $2.50/M (and $7.50/M output) above.
        let hold = |prompt: u64| {
            overflow_reservation_usd_at("gpt-6.1-terra", false, prompt, 1_000, 8_192).unwrap()
        };
        assert!((hold(272_000) - (272_000.0 * 1.25 + 1_000.0 * 5.0) / 1e6).abs() < 1e-12);
        assert!((hold(272_001) - (272_001.0 * 2.5 + 1_000.0 * 7.5) / 1e6).abs() < 1e-12);
    }

    /// BEY-7223: GPT-6 Sol and GPT-6 Luna carry the Standard rows OpenAI's
    /// model pages publish (fetched 2026-11-03), their `fast`
    /// (`service_tier: "priority"`) rows at 2x every class, and the GPT-6
    /// whole-request long-context tier above 272K input for the hold and the
    /// settlement alike. SABOTAGE: dropping either id from
    /// `GPT6_LONG_CONTEXT_MODELS` turns the 272_001-token assertions red; a
    /// `fast` row equal to the Standard row turns the fast assertions red.
    #[test]
    fn gpt_6_sol_and_luna_rows_are_exact_with_priority_and_long_context_tiers() {
        let openai = |input, cache_read, cache_creation, output| ApiPriceRates {
            input,
            cache_read,
            cache_creation,
            cache_creation_1h: None,
            output,
        };
        for (model, standard, priority) in [
            (
                "gpt-6-sol",
                openai(2_000_000, 200_000, 2_500_000, 10_000_000),
                openai(4_000_000, 400_000, 5_000_000, 20_000_000),
            ),
            (
                "gpt-6-luna",
                openai(100_000, 10_000, 125_000, 500_000),
                openai(200_000, 20_000, 250_000, 1_000_000),
            ),
        ] {
            assert_eq!(
                strict_api_price_rates_at(model, false),
                Some(standard),
                "{model}"
            );
            assert_eq!(
                strict_api_price_rates_at(model, true),
                Some(priority),
                "{model}"
            );
            assert!(!one_hour_cache_write_priced(model, false), "{model}");
            assert!(!one_hour_cache_write_priced(model, true), "{model}");
        }
        let settle = |model: &str, fast: bool, input: u64| {
            strict_api_cost_micros_at(
                model,
                fast,
                TokenSpend {
                    input,
                    output: 1_000,
                    ..TokenSpend::default()
                },
            )
            .unwrap()
            .unwrap()
            .0
        };
        // Sol: 272_000 x $2/M + 1_000 x $10/M, then the whole request at
        // $4/M input and $15/M output, then the priority row doubles both.
        assert_eq!(settle("gpt-6-sol", false, 272_000), 544_000 + 10_000);
        assert_eq!(settle("gpt-6-sol", false, 272_001), 1_088_004 + 15_000);
        assert_eq!(settle("gpt-6-sol", true, 272_000), 1_088_000 + 20_000);
        assert_eq!(settle("gpt-6-sol", true, 272_001), 2_176_008 + 30_000);
        // Luna: $0.10 / $0.50, the tier at $0.20 / $0.75 (ceil per class).
        assert_eq!(settle("gpt-6-luna", false, 272_000), 27_200 + 500);
        assert_eq!(settle("gpt-6-luna", false, 272_001), 54_401 + 750);
        assert_eq!(settle("gpt-6-luna", true, 272_001), 108_801 + 1_500);
        // The hold prices the prompt estimate at the cache-write class
        // ($2.50/M Standard, $5/M at the tier) and sees the same tier.
        let hold = |fast: bool, prompt: u64| {
            overflow_reservation_usd_at("gpt-6-sol", fast, prompt, 1_000, 8_192).unwrap()
        };
        assert!((hold(false, 272_000) - (272_000.0 * 2.5 + 1_000.0 * 10.0) / 1e6).abs() < 1e-12);
        assert!((hold(false, 272_001) - (272_001.0 * 5.0 + 1_000.0 * 15.0) / 1e6).abs() < 1e-12);
        assert!((hold(true, 272_001) - 2.0 * hold(false, 272_001)).abs() < 1e-12);
    }

    /// BEY-7223: the OpenAI priority row is derived, never hand-written.
    /// Every flat-tier id and every named OpenAI row is an OpenAI row whose
    /// `fast` row is exactly 2x its Standard row in every class (no one-hour
    /// write), and the hold doubles with it. No Anthropic row, and not the
    /// empty model (priced at the Sonnet row), is an OpenAI row, so the Codex
    /// paid lane refuses priority on it. The bundle-wide detector over every
    /// priced `codex` and `openai-api` id in `metadata.json` is
    /// `model_catalog::metadata::tests::every_priced_openai_metadata_id_prices_priority_at_exactly_twice_standard`.
    /// SABOTAGE: returning the Standard row for `fast` (the pre-BEY-7223
    /// flat tier) turns every flat-tier id red.
    #[test]
    fn openai_priority_row_is_derived_as_exactly_twice_standard() {
        let named = [
            "gpt-6-astra",
            "gpt-6.2-astra",
            "gpt-6.1-terra",
            "gpt-6-sol",
            "gpt-6.2-sol",
            "gpt-6-luna",
        ];
        for &model in OPENAI_FLAT_TIER_MODELS.iter().chain(named.iter()) {
            assert!(is_openai_price_row(model), "{model}: an OpenAI row");
            let standard = strict_api_price_rates_at(model, false).unwrap();
            let priority = strict_api_price_rates_at(model, true).unwrap();
            assert_eq!(
                priority,
                ApiPriceRates {
                    input: standard.input * 2,
                    cache_read: standard.cache_read * 2,
                    cache_creation: standard.cache_creation * 2,
                    cache_creation_1h: None,
                    output: standard.output * 2,
                },
                "{model}: priority is 2x every class"
            );
            let hold =
                |fast: bool| overflow_reservation_usd_at(model, fast, 1_000, 1_000, 8_192).unwrap();
            assert!(
                (hold(true) - 2.0 * hold(false)).abs() < 1e-12,
                "{model}: the hold doubles with the row"
            );
        }
        for model in [
            "",
            "claude-sonnet-4-6",
            "claude-sonnet-5-5",
            "claude-opus-5-5",
            "claude-fable-5-1",
            "gpt-9.9-unbundled-fixture",
        ] {
            assert!(
                !is_openai_price_row(model),
                "{model:?} is not an OpenAI row"
            );
        }
    }

    #[test]
    fn gpt_6_2_settlement_and_hold_cross_the_long_context_boundary() {
        for (model, prompt, standard_micros, standard_hold) in [
            ("gpt-6.2-astra", 272_000, 2_216_000, 2.76),
            ("gpt-6.2-astra", 272_001, 4_412_016, 5.500_020),
            ("gpt-6.2-sol", 272_000, 554_000, 0.69),
            ("gpt-6.2-sol", 272_001, 1_103_004, 1.375_005),
        ] {
            for (priority, multiplier) in [(false, 1u64), (true, 2)] {
                let spend = TokenSpend {
                    input: prompt,
                    output: 1_000,
                    ..TokenSpend::default()
                };
                let settled = strict_api_cost_micros_at(model, priority, spend)
                    .unwrap()
                    .unwrap();
                let hold =
                    overflow_reservation_usd_at(model, priority, prompt, 1_000, 8_192).unwrap();
                assert_eq!(
                    settled.0,
                    standard_micros * multiplier,
                    "{model} {prompt} priority={priority}"
                );
                assert!(
                    (hold - standard_hold * multiplier as f64).abs() < 1e-9,
                    "{model} {prompt} priority={priority}: hold {hold}"
                );
            }
        }
    }

    /// DEF-685: the long-context tier binds on the request's total input
    /// tokens, for the hold and the settlement alike, and only for the GPT-6
    /// rows whose card publishes it (Astra here; Terra above).
    #[test]
    fn gpt_6_astra_long_context_tier_binds_above_272k_input() {
        let at = |input: u64| {
            strict_api_cost_micros_at(
                "gpt-6-astra",
                false,
                TokenSpend {
                    input,
                    output: 1_000,
                    ..TokenSpend::default()
                },
            )
            .unwrap()
            .unwrap()
            .0
        };
        // 272_000 x $10/M + 1_000 x $50/M = $2.72 + $0.05
        assert_eq!(at(272_000), 2_770_000);
        // 272_001 x $20/M + 1_000 x $75/M = $5.44002 + $0.075 (ceil per class)
        assert_eq!(at(272_001), 5_440_020 + 75_000);
        // The tier is Astra-specific: Sol at the same size stays flat.
        let sol = strict_api_cost_micros_at(
            "gpt-5.6-sol",
            false,
            TokenSpend {
                input: 272_001,
                output: 1_000,
                ..TokenSpend::default()
            },
        )
        .unwrap()
        .unwrap()
        .0;
        assert_eq!(sol, 1_360_005 + 15_000);
        // The hold path sees the same tier through its cache-creation estimate.
        let hold =
            overflow_reservation_usd_at("gpt-6-astra", false, 272_001, 1_000, 8_192).unwrap();
        assert!((hold - (272_001.0 * 25.0 / 1e6 + 1_000.0 * 75.0 / 1e6)).abs() < 1e-9);
    }

    #[test]
    fn integer_rates_are_the_single_four_class_price_source() {
        assert_eq!(
            strict_api_price_rates_at("claude-fable-5-1", false),
            Some(ApiPriceRates {
                input: 10_000_000,
                cache_read: 250_000,
                cache_creation: 12_500_000,
                cache_creation_1h: Some(20_000_000),
                output: 50_000_000,
            })
        );
        assert_eq!(
            strict_api_price_rates_at("claude-sonnet-5", false),
            Some(ApiPriceRates {
                input: 2_000_000,
                cache_read: 200_000,
                cache_creation: 2_500_000,
                cache_creation_1h: Some(4_000_000),
                output: 10_000_000,
            })
        );
        // Opus 5.5 publishes a $0.20 cache read (5% of input), so it cannot
        // be a `from_base` row; Sonnet 5.5 publishes $0.10, 5% of its $2.
        assert_eq!(
            strict_api_price_rates_at("claude-opus-5-5", false),
            Some(ApiPriceRates {
                input: 4_000_000,
                cache_read: 200_000,
                cache_creation: 5_000_000,
                cache_creation_1h: Some(8_000_000),
                output: 20_000_000,
            })
        );
        assert_eq!(
            strict_api_price_rates_at("claude-sonnet-5-5", false),
            Some(ApiPriceRates {
                input: 2_000_000,
                cache_read: 100_000,
                cache_creation: 2_500_000,
                cache_creation_1h: Some(4_000_000),
                output: 10_000_000,
            })
        );
        assert_eq!(
            strict_api_cost_micros(
                "claude-sonnet-5",
                TokenSpend {
                    input: 1_000_000,
                    cache_read: 1_000_000,
                    cache_creation: 1_000_000,
                    cache_creation_1h: 0,
                    output: 1_000_000,
                },
            ),
            // A million tokens of each: 2 + 0.20 + 2.50 + 10 dollars.
            Ok(Some(MicroDollars(14_700_000)))
        );
        let usd = strict_api_cost_usd(
            "claude-sonnet-5",
            TokenSpend {
                input: 1_000_000,
                cache_read: 1_000_000,
                cache_creation: 1_000_000,
                cache_creation_1h: 0,
                output: 1_000_000,
            },
        )
        .unwrap();
        assert!(
            (usd - 14.70).abs() < 1e-9,
            "the compatibility USD API derives from the integer rate table: {usd}"
        );
    }

    #[test]
    fn integer_cost_rounds_each_billable_component_upward() {
        // Sonnet 5 rates per token are 2, 0.2, 2.5, and 10 micros. The two
        // fractional cache components round independently, not after summing:
        // 2 + 1 (0.2 upward) + 3 (2.5 upward) + 10.
        assert_eq!(
            strict_api_cost_micros(
                "claude-sonnet-5",
                TokenSpend {
                    input: 1,
                    cache_read: 1,
                    cache_creation: 1,
                    cache_creation_1h: 0,
                    output: 1,
                },
            ),
            Ok(Some(MicroDollars(16)))
        );
        assert_eq!(
            strict_api_cost_micros(
                "claude-sonnet-5",
                TokenSpend {
                    cache_read: 10,
                    cache_creation: 4,
                    ..TokenSpend::default()
                },
            ),
            // Ten reads are 2 micros and four writes are 10.
            Ok(Some(MicroDollars(12)))
        );
    }

    #[test]
    fn integer_cost_refuses_unknown_models_and_reports_overflow() {
        for model in [
            "some-unknown-model",
            "gpt-5.4-premium-unknown",
            "claude-sonnet-future-premium",
            "claude-opus-5-not-a-published-alias",
            "claude-opus-5-5-latest",
            "claude-sonnet-5-5-latest",
            "claude-haiku-5-5-latest",
            "claude-haiku-5.5",
            "claude-fable-5-1-latest",
            "claude-fable-5.1",
        ] {
            assert_eq!(
                strict_api_cost_micros(model, TokenSpend::uncached(1, 1)),
                Ok(None),
                "lookalike model {model:?} must not inherit a family price"
            );
        }
        assert_eq!(
            strict_api_cost_micros(
                "claude-opus-4-1",
                TokenSpend {
                    output: u64::MAX,
                    ..TokenSpend::default()
                },
            ),
            Err(PricingError::Overflow)
        );
    }

    #[test]
    fn reserved_hold_prices_one_prompt_token_per_byte_and_full_output_cap() {
        // Four Sonnet 5 body bytes cost 4 * 2.5 = 10 micros as cache writes;
        // two possible output tokens cost 20 micros. This deliberately differs
        // from the legacy 4-bytes-per-token realistic overflow estimate.
        assert_eq!(
            reserved_request_hold_micros("claude-sonnet-5", false, 4, 2),
            Ok(Some(MicroDollars(30)))
        );
        assert_eq!(
            reserved_request_hold_micros("claude-opus-5", true, 1, 1),
            Ok(Some(MicroDollars(63)))
        );
        assert_eq!(
            reserved_request_hold_micros("some-unknown-model", false, 1, 1),
            Ok(None)
        );
    }

    #[test]
    fn fast_mode_prices_on_model_and_speed() {
        // Opus 5 and Opus 5.5 are the published fast stickers: $10/$50 vs
        // $5/$25 base, and $8/$40 vs $4/$20 base.
        assert_eq!(model_prices_at("claude-opus-5", true), (10.0, 50.0));
        assert_eq!(model_prices_at("claude-opus-5-5", true), (8.0, 40.0));
        assert_eq!(model_prices_at("claude-opus-5-5", false), (4.0, 20.0));
        // The fast cache classes scale with the sticker (over-reserve, A15).
        assert_eq!(
            strict_api_price_rates_at("claude-opus-5-5", true),
            Some(ApiPriceRates {
                input: 8_000_000,
                cache_read: 400_000,
                cache_creation: 10_000_000,
                cache_creation_1h: Some(16_000_000),
                output: 40_000_000,
            })
        );
        assert_eq!(
            model_prices_at("claude-opus-5-20260724", true),
            (10.0, 50.0)
        );
        assert_eq!(model_prices_at("claude-opus-5", false), (5.0, 25.0));
        // Opus 4.8 is fast-capable with NO published fast sticker: the guard
        // reserves at the assumed 2x premium rather than under-reserving
        // (A15) — the one (model, speed) cell priced by assumption.
        assert_eq!(model_prices_at("claude-opus-4-8", true), (10.0, 50.0));
        assert_eq!(model_prices_at("claude-opus-4-8", false), (5.0, 25.0));
        // Non-fast-capable models never price on speed — the proxy strips
        // `speed` from them before dispatch anyway.
        for model in [
            "claude-opus-4-7",
            "claude-sonnet-5",
            "claude-sonnet-5-5",
            "claude-fable-5-1",
            "claude-fable-5",
            "claude-haiku-4-5-20251001",
            "claude-haiku-5-5",
        ] {
            assert_eq!(
                model_prices_at(model, true),
                model_prices_at(model, false),
                "{model} has no fast mode"
            );
        }
        // The cost fns thread the speed through.
        assert!(
            (api_cost_usd_at(
                "claude-opus-5",
                true,
                TokenSpend::uncached(1_000_000, 1_000_000)
            ) - 60.0)
                .abs()
                < 1e-9
        );
        assert!(
            (api_cost_usd_at(
                "claude-opus-5",
                false,
                TokenSpend::uncached(1_000_000, 1_000_000)
            ) - 30.0)
                .abs()
                < 1e-9
        );
        assert_eq!(
            strict_api_cost_usd_at("claude-opus-5", true, TokenSpend::uncached(1_000_000, 0)),
            Some(10.0)
        );
        // The overflow hold reserves at the fast rate too (money-guard 2x).
        let base =
            overflow_reservation_usd_at("claude-opus-5", false, 1_000, 8_192, 200_000).unwrap();
        let fast =
            overflow_reservation_usd_at("claude-opus-5", true, 1_000, 8_192, 200_000).unwrap();
        assert!((fast - 2.0 * base).abs() < 1e-9, "fast {fast} base {base}");
    }

    #[test]
    fn api_cost_matches_rate() {
        // 1M in + 1M out on opus-4-8 = $5 + $25.
        assert!(
            (api_cost_usd(
                "claude-opus-4-8",
                TokenSpend::uncached(1_000_000, 1_000_000)
            ) - 30.0)
                .abs()
                < 1e-9
        );
    }

    #[test]
    fn overflow_reservation_uses_realistic_output_cap() {
        // A high hard cap would reserve worst-case output; the realistic cap
        // must produce a far smaller hold so bursts don't self-block the lane.
        let realistic = overflow_reservation_usd("claude-opus-4-8", 1_000, 8_192, 200_000).unwrap();
        let worst_case = strict_api_cost_usd(
            "claude-opus-4-8",
            TokenSpend {
                cache_creation: 1_000,
                output: 200_000,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            realistic < worst_case,
            "realistic {realistic} must be below worst-case {worst_case}"
        );
        // Output cost is sized from 8_192 tokens, not 200_000.
        let expected = strict_api_cost_usd(
            "claude-opus-4-8",
            TokenSpend {
                cache_creation: 1_000,
                output: 8_192,
                ..Default::default()
            },
        )
        .unwrap();
        assert!((realistic - expected).abs() < 1e-9);
    }

    #[test]
    fn overflow_reservation_never_exceeds_hard_cap() {
        // A reservation cap above the hard cap is clamped to the hard cap so the
        // hold is never larger than the request could actually generate.
        let clamped = overflow_reservation_usd("claude-sonnet-5", 500, 100_000, 4_096).unwrap();
        let at_cap = strict_api_cost_usd(
            "claude-sonnet-5",
            TokenSpend {
                cache_creation: 500,
                output: 4_096,
                ..Default::default()
            },
        )
        .unwrap();
        assert!((clamped - at_cap).abs() < 1e-9);
    }

    /// DEF-1380 (2026-09-30): every model id the Claude Code harness sends
    /// today must hold a price, or the strict overflow path refuses the request
    /// (`rejecting Claude API overflow for unpriced model`, HTTP 429) and every
    /// subagent on that model stalls once the subscription accounts are spent.
    /// `claude-opus-5-5` shipped without a row and did exactly that. Add each
    /// new harness default here the day it lands; a missing row must fail this
    /// test, never silently disable overflow.
    #[test]
    fn every_model_id_the_claude_code_harness_sends_today_is_priced() {
        const HARNESS_MODELS: [&str; 4] = [
            "claude-fable-5-1",
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "claude-haiku-4-5-20251001",
        ];
        for model in HARNESS_MODELS {
            let rates = strict_api_price_rates_at(model, false);
            assert!(rates.is_some(), "{model} has no list price row");
            assert!(
                strict_api_price_rates_at(model, true).is_some(),
                "{model} has no fast-speed price (fast must price, even at base)"
            );
            assert!(
                matches!(
                    strict_api_cost_micros(model, TokenSpend::uncached(1_000, 1_000)),
                    Ok(Some(_))
                ),
                "{model} settlement is unpriced"
            );
            assert!(
                overflow_reservation_usd(model, 1_000, 8_192, 32_768).is_some(),
                "{model} overflow hold is unpriced — the proxy would refuse it"
            );
            // A fast-capable harness model must carry a premium fast row, or
            // the guard under-reserves the published 2x by half (A15).
            if crate::model_caps::model_caps(model).supports_fast {
                let fast = strict_api_price_rates_at(model, true).unwrap();
                let base = rates.unwrap();
                assert!(
                    fast.input > base.input && fast.output > base.output,
                    "{model} is fast-capable but prices fast at the base rate"
                );
            }
        }
    }

    #[test]
    fn overflow_reservation_rejects_unpriced_model() {
        assert!(overflow_reservation_usd("some-unknown-model", 1_000, 8_192, 32_768).is_none());
    }

    #[test]
    fn burst_of_small_reservations_fits_where_worst_case_would_not() {
        // 50 concurrent small-output overflow requests on opus at a 200k hard
        // cap. Worst-case holds would blow a $500 budget; realistic holds fit.
        let budget = 500.0;
        let per_worst = strict_api_cost_usd(
            "claude-opus-4-1",
            TokenSpend {
                cache_creation: 2_000,
                output: 200_000,
                ..Default::default()
            },
        )
        .unwrap();
        let per_realistic =
            overflow_reservation_usd("claude-opus-4-1", 2_000, 8_192, 200_000).unwrap();
        assert!(
            50.0 * per_worst > budget,
            "worst-case holds should exhaust the budget"
        );
        assert!(
            50.0 * per_realistic < budget,
            "realistic holds must fit the burst under budget"
        );
    }

    /// The exact shape that produced the August-2026 overspend: a Claude Code
    /// turn whose prompt is almost entirely cache. Pricing only `(input, output)`
    /// reported ~2% of the real bill, so a $300/day cap authorized ~$2,700/day.
    #[test]
    fn cache_tokens_are_priced_and_dominate_a_claude_code_turn() {
        // Verbatim proportions from a retained production `request complete`
        // row on claude-fable-5 (input_tokens: 2, output_tokens: 653).
        let real = TokenSpend {
            input: 2,
            cache_read: 150_000,
            cache_creation: 20_000,
            cache_creation_1h: 0,
            output: 653,
        };
        let priced = api_cost_usd("claude-fable-5", real);
        let cache_blind = api_cost_usd("claude-fable-5", TokenSpend::uncached(2, 653));

        // Fable input $10/Mtok: read 150_000 * $1 + write 20_000 * $12.50
        // + uncached 2 * $10 + output 653 * $50, all per Mtok.
        let expected = 0.15 + 0.25 + 0.000_02 + 0.032_65;
        assert!(
            (priced - expected).abs() < 1e-9,
            "priced {priced} expected {expected}"
        );
        assert!(
            priced > cache_blind * 10.0,
            "cache-blind pricing {cache_blind} must not approximate the real {priced}"
        );
    }

    #[test]
    fn cache_multipliers_track_the_model_input_rate() {
        // 1M cache-read on fable ($10/Mtok input) is $1; 1M cache-write is $12.50.
        let read = api_cost_usd(
            "claude-fable-5",
            TokenSpend {
                cache_read: 1_000_000,
                ..Default::default()
            },
        );
        let write = api_cost_usd(
            "claude-fable-5",
            TokenSpend {
                cache_creation: 1_000_000,
                ..Default::default()
            },
        );
        assert!((read - 1.0).abs() < 1e-9, "cache read {read}");
        assert!((write - 12.5).abs() < 1e-9, "cache write {write}");
        // Fast mode doubles the base input rate, so both cache legs double too.
        let fast_read = api_cost_usd_at(
            "claude-opus-5",
            true,
            TokenSpend {
                cache_read: 1_000_000,
                ..Default::default()
            },
        );
        let base_read = api_cost_usd_at(
            "claude-opus-5",
            false,
            TokenSpend {
                cache_read: 1_000_000,
                ..Default::default()
            },
        );
        assert!((fast_read - 2.0 * base_read).abs() < 1e-9);
    }

    /// A15: the pre-dispatch hold must never come in UNDER what settlement then
    /// charges, or the daily cap can be walked past one request at a time.
    #[test]
    fn reservation_never_under_reserves_the_settled_cost() {
        let body_len = 400_000u64; // ~100k prompt tokens
        let hold = overflow_reservation_usd(
            "claude-fable-5",
            reservation_prompt_tokens(body_len),
            8_192,
            32_768,
        )
        .unwrap();
        // Worst realistic settlement: every prompt token billed as a cache
        // WRITE (the priciest class) and output at the reservation estimate.
        let settled = api_cost_usd(
            "claude-fable-5",
            TokenSpend {
                cache_creation: reservation_prompt_tokens(body_len),
                output: 8_192,
                ..Default::default()
            },
        );
        assert!(
            hold >= settled - 1e-9,
            "hold {hold} must cover settled {settled}"
        );
        // And the ordinary cache-READ settlement is comfortably inside it, so the
        // lane does not self-block the way bytes-as-tokens did.
        let typical = api_cost_usd(
            "claude-fable-5",
            TokenSpend {
                cache_read: reservation_prompt_tokens(body_len),
                output: 800,
                ..Default::default()
            },
        );
        assert!(hold > typical, "hold {hold} typical {typical}");
    }

    /// BEY-7208: every priced Anthropic row carries a one-hour cache-write
    /// price at 2x input (the published multiplier), and no OpenAI row does,
    /// so the paid lanes can tell a priceable `ttl: "1h"` from an unpriced one.
    #[test]
    fn one_hour_cache_write_is_twice_input_on_every_anthropic_row_and_absent_on_openai() {
        for model in [
            "claude-fable-5-1",
            "claude-fable-5",
            "claude-opus-5-5",
            "claude-opus-5",
            "claude-opus-4-8",
            "claude-opus-4-1",
            "claude-sonnet-5-5",
            "claude-sonnet-5",
            "claude-haiku-5-5",
            "claude-haiku-4-5-20251001",
        ] {
            for fast in [false, true] {
                let rates = strict_api_price_rates_at(model, fast).unwrap();
                assert_eq!(
                    rates.cache_creation_1h,
                    Some(rates.input * 2),
                    "{model} fast={fast}: the one-hour write is 2x input"
                );
                assert!(one_hour_cache_write_priced(model, fast));
            }
        }
        assert_eq!(
            strict_api_price_rates_at("claude-fable-5-1", false).and_then(|r| r.cache_creation_1h),
            Some(20_000_000),
            "Fable 5.1's published one-hour write is $20/MTok"
        );
        assert_eq!(
            strict_api_price_rates_at("claude-opus-5-5", false).and_then(|r| r.cache_creation_1h),
            Some(8_000_000),
            "Opus 5.5's one-hour write is $8/MTok"
        );
        for model in ["gpt-6-astra", "gpt-5.6-sol", "gpt-5.4", "o3"] {
            assert_eq!(
                strict_api_price_rates_at(model, false).and_then(|r| r.cache_creation_1h),
                None,
                "{model} has no one-hour write class"
            );
            assert!(!one_hour_cache_write_priced(model, false));
        }
        assert!(!one_hour_cache_write_priced("some-unknown-model", false));
    }

    /// BEY-7208 falsifier: a one-hour write on a non-Fable model settles at
    /// 2x input. A fixture that priced it at the five-minute 1.25x (the
    /// pre-repair behaviour, which held and settled every write through the
    /// single `cache_creation` class) under-settles by 0.75x input per token.
    #[test]
    fn one_hour_cache_writes_settle_at_the_one_hour_rate_not_the_five_minute_rate() {
        let one_hour = strict_api_cost_micros(
            "claude-opus-5-5",
            TokenSpend {
                cache_creation_1h: 1_000_000,
                ..TokenSpend::default()
            },
        )
        .unwrap()
        .unwrap();
        let five_minute = strict_api_cost_micros(
            "claude-opus-5-5",
            TokenSpend {
                cache_creation: 1_000_000,
                ..TokenSpend::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(one_hour, MicroDollars(8_000_000), "1M one-hour writes = $8");
        assert_eq!(
            five_minute,
            MicroDollars(5_000_000),
            "1M five-minute writes = $5"
        );
        assert_ne!(one_hour, five_minute);
        // The display helper and the USD strict helper agree with the integer
        // authority.
        let usd = strict_api_cost_usd(
            "claude-opus-5-5",
            TokenSpend {
                cache_creation_1h: 1_000_000,
                ..TokenSpend::default()
            },
        )
        .unwrap();
        assert!((usd - 8.0).abs() < 1e-9, "strict usd {usd}");
        let display = api_cost_usd(
            "claude-opus-5-5",
            TokenSpend {
                cache_creation_1h: 1_000_000,
                ..TokenSpend::default()
            },
        );
        assert!((display - 8.0).abs() < 1e-9, "display usd {display}");
        // A mixed provider split settles each class at its own rate:
        // 600 x $5/M + 400 x $8/M = 3_000 + 3_200 micros.
        let (five, hour) = cache_write_classes(
            1_000,
            CacheWriteSplit::Reported {
                five_minute: 600,
                one_hour: 400,
            },
            RequestedCacheTtl::OneHour,
        );
        assert_eq!((five, hour), (600, 400));
        assert_eq!(
            strict_api_cost_micros(
                "claude-opus-5-5",
                TokenSpend {
                    cache_creation: five,
                    cache_creation_1h: hour,
                    ..TokenSpend::default()
                },
            ),
            Ok(Some(MicroDollars(6_200)))
        );
        // `total_input` and `cache_creation_total` count both TTL classes.
        let spend = TokenSpend {
            input: 1,
            cache_read: 2,
            cache_creation: 3,
            cache_creation_1h: 4,
            output: 5,
        };
        assert_eq!(spend.cache_creation_total(), 7);
        assert_eq!(spend.total_input(), 10);
        assert_eq!(spend.total_tokens(), 15);
    }

    /// A one-hour write on a row without a one-hour price is unpriced, never
    /// silently charged at zero or at a family default.
    #[test]
    fn one_hour_writes_on_a_row_without_a_one_hour_price_are_unpriced() {
        let with_hour = TokenSpend {
            input: 10,
            cache_creation_1h: 1,
            output: 10,
            ..TokenSpend::default()
        };
        assert_eq!(strict_api_cost_micros("gpt-5.4", with_hour), Ok(None));
        assert_eq!(strict_api_cost_usd("gpt-5.4", with_hour), None);
        // Zero one-hour tokens need no one-hour price.
        assert!(matches!(
            strict_api_cost_micros("gpt-5.4", TokenSpend::uncached(10, 10)),
            Ok(Some(_))
        ));
        assert_eq!(
            overflow_reservation_usd_for_ttl(
                "gpt-5.4",
                false,
                RequestedCacheTtl::OneHour,
                1_000,
                8_192,
                32_768,
            ),
            None
        );
    }

    /// A15 for one-hour requests: the hold prices every prompt token at the
    /// one-hour rate, so it covers a settlement in which every prompt token
    /// was a one-hour write. The five-minute hold the pre-repair code booked
    /// for the same request falls below that settlement.
    #[test]
    fn one_hour_hold_never_falls_below_a_one_hour_settlement() {
        let prompt = reservation_prompt_tokens(400_000);
        for model in ["claude-opus-5-5", "claude-fable-5-1", "claude-haiku-5-5"] {
            let hold = overflow_reservation_usd_for_ttl(
                model,
                false,
                RequestedCacheTtl::OneHour,
                prompt,
                8_192,
                32_768,
            )
            .unwrap();
            let settled = api_cost_usd(
                model,
                TokenSpend {
                    cache_creation_1h: prompt,
                    output: 8_192,
                    ..TokenSpend::default()
                },
            );
            assert!(
                hold >= settled - 1e-9,
                "{model}: hold {hold} covers settled {settled}"
            );
            let five_minute_hold =
                overflow_reservation_usd_at(model, false, prompt, 8_192, 32_768).unwrap();
            assert!(
                five_minute_hold < settled,
                "{model}: a five-minute hold {five_minute_hold} under-reserves {settled}"
            );
            assert_eq!(
                overflow_reservation_usd_for_ttl(
                    model,
                    false,
                    RequestedCacheTtl::FiveMinute,
                    prompt,
                    8_192,
                    32_768,
                ),
                Some(five_minute_hold),
                "{model}: the default TTL keeps the established hold"
            );
        }
    }

    /// THR-FR-17, m2 (the cache marks' record condition): a cache write, a
    /// cache read and plain input are each priced at their own rate of the
    /// model's row, and a write is never priced as plain input. Sonnet 4.6:
    /// 3 dollars a million plain input tokens, 3.75 a million written, 0.30
    /// a million read (the provider's pricing page as read on 2026-11-25).
    // req: THR-FR-17
    #[test]
    fn a_cache_write_a_cache_read_and_plain_input_are_each_priced_at_their_own_rate() {
        const MODEL: &str = "claude-sonnet-4-6";
        let cost = |spend: TokenSpend| {
            strict_api_cost_micros(MODEL, spend)
                .expect("no overflow")
                .expect("the model has a price row")
        };
        let split = cost(TokenSpend {
            input: 120,
            cache_read: 30_000,
            cache_creation: 2_000,
            cache_creation_1h: 0,
            output: 0,
        });
        assert_eq!(
            split,
            MicroDollars(360 + 9_000 + 7_500),
            "OBSERVED {split:?} for 120 plain, 30,000 read and 2,000 written tokens; EXPECTED \
             360 + 9,000 + 7,500 micro-dollars, each class at its own rate"
        );
        let folded = cost(TokenSpend {
            input: 120 + 30_000 + 2_000,
            cache_read: 0,
            cache_creation: 0,
            cache_creation_1h: 0,
            output: 0,
        });
        assert_eq!(folded, MicroDollars(96_360));
        assert_ne!(
            split, folded,
            "the three classes cost what the same tokens cost as plain input: a class was folded"
        );
        let written = cost(TokenSpend {
            input: 0,
            cache_read: 0,
            cache_creation: 2_000,
            cache_creation_1h: 0,
            output: 0,
        });
        let as_input = cost(TokenSpend {
            input: 2_000,
            cache_read: 0,
            cache_creation: 0,
            cache_creation_1h: 0,
            output: 0,
        });
        assert!(
            written.0 > as_input.0,
            "OBSERVED a write of 2,000 tokens at {written:?} and the same tokens as plain input \
             at {as_input:?}; EXPECTED the write to cost more"
        );
    }

    /// THR-PRICE-ROWS: the five rows this member corrects or adds, against
    /// the provider's pricing page
    /// (<https://platform.claude.com/docs/en/about-claude/pricing>, read on
    /// 2026-11-25): for each model the row itself, and one call of each
    /// class, a million tokens of plain input, of cache read, of five-minute
    /// cache write, of one-hour cache write and of output, priced at the
    /// page's figure.
    #[test]
    fn the_price_rows_of_sonnet_5_sonnet_5_5_fable_5_2_and_the_two_mythos_models_are_the_providers()
    {
        // The model, then micro-dollars a million tokens: input, cache read,
        // five-minute write, one-hour write, output.
        const PAGE: [(&str, u64, u64, u64, u64, u64); 5] = [
            (
                "claude-sonnet-5",
                2_000_000,
                200_000,
                2_500_000,
                4_000_000,
                10_000_000,
            ),
            (
                "claude-sonnet-5-5",
                2_000_000,
                100_000,
                2_500_000,
                4_000_000,
                10_000_000,
            ),
            (
                "claude-fable-5-2",
                8_000_000,
                200_000,
                10_000_000,
                16_000_000,
                40_000_000,
            ),
            (
                "claude-mythos-5-1",
                10_000_000,
                250_000,
                12_500_000,
                20_000_000,
                50_000_000,
            ),
            (
                "claude-mythos-5-2",
                8_000_000,
                200_000,
                10_000_000,
                16_000_000,
                40_000_000,
            ),
        ];
        const MILLION: u64 = 1_000_000;
        let none = TokenSpend {
            input: 0,
            cache_read: 0,
            cache_creation: 0,
            cache_creation_1h: 0,
            output: 0,
        };
        let mut problems = Vec::new();
        for (model, input, cache_read, write, write_1h, output) in PAGE {
            let expected = ApiPriceRates {
                input,
                cache_read,
                cache_creation: write,
                cache_creation_1h: Some(write_1h),
                output,
            };
            let row = strict_api_price_rates_at(model, false);
            if row != Some(expected) {
                problems.push(format!(
                    "{model}: OBSERVED the row {row:?}; EXPECTED {expected:?}"
                ));
            }
            let calls = [
                (
                    "plain input",
                    TokenSpend {
                        input: MILLION,
                        ..none
                    },
                    input,
                ),
                (
                    "cache read",
                    TokenSpend {
                        cache_read: MILLION,
                        ..none
                    },
                    cache_read,
                ),
                (
                    "five-minute cache write",
                    TokenSpend {
                        cache_creation: MILLION,
                        ..none
                    },
                    write,
                ),
                (
                    "one-hour cache write",
                    TokenSpend {
                        cache_creation_1h: MILLION,
                        ..none
                    },
                    write_1h,
                ),
                (
                    "output",
                    TokenSpend {
                        output: MILLION,
                        ..none
                    },
                    output,
                ),
            ];
            for (class, spend, micros) in calls {
                let cost = strict_api_cost_micros(model, spend).ok().flatten();
                if cost != Some(MicroDollars(micros)) {
                    problems.push(format!(
                        "{model}, a million tokens of {class}: OBSERVED {cost:?}; EXPECTED \
                         {micros} micro-dollars"
                    ));
                }
            }
        }
        // The same page's fast mode table: Fable 5.2 and Mythos 5.2 at 16 and
        // 80 dollars, "Prompt caching multipliers apply on top of fast mode
        // pricing", so every class is twice the standard one.
        for model in ["claude-fable-5-2", "claude-mythos-5-2"] {
            let expected = ApiPriceRates {
                input: 16_000_000,
                cache_read: 400_000,
                cache_creation: 20_000_000,
                cache_creation_1h: Some(32_000_000),
                output: 80_000_000,
            };
            let row = strict_api_price_rates_at(model, true);
            if row != Some(expected) {
                problems.push(format!(
                    "{model} at speed fast: OBSERVED the row {row:?}; EXPECTED {expected:?}"
                ));
            }
        }
        assert!(
            problems.is_empty(),
            "{} price(s) are not the provider's:\n{}",
            problems.len(),
            problems.join("\n")
        );
    }
}
