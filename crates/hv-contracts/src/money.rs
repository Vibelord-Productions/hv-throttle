//! Money types and arithmetic (HVT-EDGE-03).
//!
//! The rate-free half of the donor's `pricing.rs` (port-architecture
//! throttle-edge.md §4.1), moved behaviour-preserving: the integer
//! [`MicroDollars`] unit and the canonical f64 conversion [`usd_to_micros`],
//! the five-class [`ApiPriceRates`] and [`TokenSpend`], the cache-write TTL
//! classes, the reservation token estimate and the checked cost arithmetic
//! over rates the caller supplies. It names no model and holds no rate. The
//! price table and its `API_PRICING_VERSION` identity stay in the inference
//! domain (`throttle::pricing` today, `hv-inference::pricing` after
//! convergence), the only live per-token price source; `throttle::pricing`
//! re-exports every public item of this module at its old path.

/// Integer micro-dollar amount used by every durable local pricing boundary.
///
/// This is a pricing/accounting unit, not a reconciler capacity magnitude.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MicroDollars(pub u64);

/// Why [`usd_to_micros`] refused a conversion: a degenerate price is an
/// explicit error, never a silent `0` (lost money) or a saturated/wrapped
/// integer (which would corrupt a shared ceiling).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PriceError {
    /// `NaN` / `±inf` / negative (or signed-ledger-out-of-range) USD input.
    NonFinite,
}

/// The one canonical f64-USD → integer-micro-dollar conversion:
/// round-half-up. It is deliberately located in the shared money contracts so
/// both serve-side price capture and the shadow scheduler use one
/// implementation.
/// The result is not saturating: invalid and out-of-range inputs are rejected.
/// Although [`MicroDollars`] is typed over `u64`, every durable money column is
/// a signed SQLite INTEGER. Keeping this boundary within `i64` prevents a valid
/// conversion from wrapping negative when any caller persists it.
pub fn usd_to_micros(usd: f64) -> Result<MicroDollars, PriceError> {
    if !usd.is_finite() || usd < 0.0 {
        return Err(PriceError::NonFinite);
    }
    let micros = (usd * 1_000_000.0 + 0.5).floor();
    // `i64::MAX as f64` rounds upward to exactly 2^63. No f64 integer in the
    // half-open range below that boundary can exceed the real `i64::MAX`.
    const SIGNED_LEDGER_LIMIT_EXCLUSIVE: f64 = 9_223_372_036_854_775_808.0;
    if !micros.is_finite() || !(0.0..SIGNED_LEDGER_LIMIT_EXCLUSIVE).contains(&micros) {
        return Err(PriceError::NonFinite);
    }
    Ok(MicroDollars(micros as u64))
}

/// Tokens per rate unit: every [`ApiPriceRates`] field is priced per million
/// tokens.
pub const TOKENS_PER_MILLION: u128 = 1_000_000;
/// Microdollars per US dollar, for the display-precision `f64` helpers.
pub const MICROS_PER_USD: f64 = 1_000_000.0;

/// A checked integer-price computation could not fit the durable microdollar
/// unit used by the booking/accounting authorities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PricingError {
    Overflow,
}

impl std::fmt::Display for PricingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Overflow => f.write_str("API price exceeds the microdollar range"),
        }
    }
}

impl std::error::Error for PricingError {}

/// Exact billable rates in microdollars per million tokens.
///
/// Common cache rates are materialized from the base input rate; models with
/// distinct published cache stickers use an explicit five-class value. Every
/// money API consumes this one table. There is deliberately no parallel float
/// table for the compatibility/display helpers.
///
/// It is also the wire shape of a catalogue row's tariff
/// (`ports::inference::CatalogModel::tariff`, L11 wave 1): integers only,
/// every member present, `cache_creation_1h` `null` where the provider
/// publishes no one-hour write, and an unknown member refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiPriceRates {
    /// Uncached-input microdollars per million tokens.
    pub input: u64,
    /// Cache-read microdollars per million tokens.
    pub cache_read: u64,
    /// Default/five-minute cache-creation microdollars per million tokens.
    pub cache_creation: u64,
    /// One-hour cache-creation microdollars per million tokens (BEY-7208).
    /// `None` when the provider publishes no one-hour write for this row
    /// (every OpenAI row): a one-hour write on it is unpriced, so the strict
    /// money functions refuse it rather than charging a guessed rate.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cache_creation_1h: Option<u64>,
    /// Output microdollars per million tokens.
    pub output: u64,
}

impl ApiPriceRates {
    /// Anthropic's published multipliers on a base input rate: cache read
    /// 0.1x, five-minute write 1.25x, one-hour write 2x.
    pub const fn from_base(input: u64, output: u64) -> Self {
        Self {
            input,
            cache_read: input / 10,
            cache_creation: input / 4 * 5,
            cache_creation_1h: Some(input * 2),
            output,
        }
    }

    /// A row whose provider has no one-hour cache-write class (OpenAI).
    pub const fn without_one_hour_cache_write(self) -> Self {
        Self {
            cache_creation_1h: None,
            ..self
        }
    }
}

/// Default Anthropic prompt-cache multipliers against a model's BASE INPUT
/// rate. Exact model rows may override either cache class when the provider
/// publishes a different sticker (Fable 5.1 does for cache reads).
///
/// A cache READ bills at 10% of input; a cache WRITE (5-minute TTL, the default
/// Claude Code uses) bills at 125%. These are the two rates that made the
/// August-2026 overspend invisible: `message_start` reports the uncached
/// `input_tokens` — routinely 2 on a Claude Code turn — while the entire real
/// prompt arrives as `cache_read_input_tokens` / `cache_creation_input_tokens`.
/// Pricing only the uncached field under-counted settled spend ~12x, so the
/// operator's daily overflow cap never bound. See DEF-135.
pub const CACHE_READ_RATE_MULTIPLIER: f64 = 0.10;
/// See [`CACHE_READ_RATE_MULTIPLIER`]. The 5-minute-TTL write premium.
pub const CACHE_WRITE_RATE_MULTIPLIER: f64 = 1.25;
/// See [`CACHE_READ_RATE_MULTIPLIER`]. The one-hour-TTL write premium
/// (BEY-7208): Anthropic bills a `ttl: "1h"` cache write at 2x input.
pub const CACHE_WRITE_1H_RATE_MULTIPLIER: f64 = 2.0;

/// The five billable token classes of one attempt.
///
/// A struct, not a tuple, because the whole defect class here is a cost
/// function silently receiving fewer token classes than the provider billed.
/// Adding a class must break every call site rather than default to zero; the
/// fifth (one-hour cache writes, BEY-7208) did exactly that.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenSpend {
    /// Uncached prompt tokens (`input_tokens` / `prompt_tokens`).
    pub input: u64,
    /// Cache-READ prompt tokens, normally billed at
    /// [`CACHE_READ_RATE_MULTIPLIER`]; exact model rows may override the rate.
    pub cache_read: u64,
    /// Default/five-minute cache-WRITE prompt tokens, normally billed at
    /// [`CACHE_WRITE_RATE_MULTIPLIER`].
    pub cache_creation: u64,
    /// One-hour cache-WRITE prompt tokens, billed at
    /// [`CACHE_WRITE_1H_RATE_MULTIPLIER`] through the row's own
    /// `cache_creation_1h` column. Disjoint from `cache_creation`: the
    /// provider's aggregate `cache_creation_input_tokens` is the sum of both.
    pub cache_creation_1h: u64,
    /// Completion tokens.
    pub output: u64,
}

/// The cache-write TTL a request selected, read from its body before a paid
/// hold. It prices the hold and decides how an UNREPORTED provider TTL split
/// settles; a reported, consistent split always wins (BEY-7208).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RequestedCacheTtl {
    /// No `cache_control.ttl`, or only explicit `"5m"`: Anthropic's default
    /// five-minute write.
    #[default]
    FiveMinute,
    /// At least one `cache_control.ttl: "1h"` anywhere in the body.
    OneHour,
}

/// Anthropic's per-TTL split of the aggregate cache-write count:
/// `usage.cache_creation.ephemeral_5m_input_tokens` and
/// `usage.cache_creation.ephemeral_1h_input_tokens`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CacheWriteSplit {
    /// The provider sent no `cache_creation` object (older API versions,
    /// every OpenAI response).
    #[default]
    Unreported,
    /// Both TTL counts were present as non-negative integers.
    Reported { five_minute: u64, one_hour: u64 },
    /// The object was present but was not two non-negative integers.
    Invalid,
}

/// Split an aggregate cache-write count into its `(five_minute, one_hour)`
/// price classes. A reported split that sums exactly to the aggregate is
/// exact. An inconsistent or invalid split prices the whole aggregate at the
/// one-hour rate, the more expensive class (A15). An unreported split prices
/// at the TTL the request selected: a `1h` request settles every write at the
/// one-hour rate, never at the cheaper default.
pub fn cache_write_classes(
    total: u64,
    split: CacheWriteSplit,
    requested: RequestedCacheTtl,
) -> (u64, u64) {
    match split {
        CacheWriteSplit::Reported {
            five_minute,
            one_hour,
        } if five_minute.checked_add(one_hour) == Some(total) => (five_minute, one_hour),
        CacheWriteSplit::Reported { .. } | CacheWriteSplit::Invalid => (0, total),
        CacheWriteSplit::Unreported => match requested {
            RequestedCacheTtl::FiveMinute => (total, 0),
            RequestedCacheTtl::OneHour => (0, total),
        },
    }
}

impl TokenSpend {
    /// Uncached-only spend, for the few sites that genuinely have no cache
    /// counts (historical rows written before the cache fields existed).
    pub fn uncached(input: u64, output: u64) -> Self {
        Self {
            input,
            output,
            ..Self::default()
        }
    }

    /// Every cache-WRITE token, both TTL classes: the provider's aggregate
    /// `cache_creation_input_tokens`.
    pub fn cache_creation_total(&self) -> u64 {
        self.cache_creation.saturating_add(self.cache_creation_1h)
    }

    /// Every prompt-side token, regardless of cache class.
    pub fn total_input(&self) -> u64 {
        self.input
            .saturating_add(self.cache_read)
            .saturating_add(self.cache_creation_total())
    }

    /// Every token the provider processed for this attempt, prompt and
    /// completion, cached and uncached. The honest throughput numerator.
    pub fn total_tokens(&self) -> u64 {
        self.total_input().saturating_add(self.output)
    }
}

fn component_cost_micros(tokens: u64, rate: u64) -> Result<u128, PricingError> {
    let numerator = u128::from(tokens)
        .checked_mul(u128::from(rate))
        .ok_or(PricingError::Overflow)?;
    Ok(numerator.div_ceil(TOKENS_PER_MILLION))
}

/// The one-hour write rate this spend needs, `None` when it carries one-hour
/// writes on a row with no published one-hour price. Zero one-hour tokens
/// need no rate, so an OpenAI row still prices its ordinary classes.
pub fn one_hour_rate_for(rates: ApiPriceRates, spend: &TokenSpend) -> Option<u64> {
    if spend.cache_creation_1h == 0 {
        Some(0)
    } else {
        rates.cache_creation_1h
    }
}

fn cost_micros_u128(
    rates: ApiPriceRates,
    one_hour_rate: u64,
    spend: TokenSpend,
) -> Result<u128, PricingError> {
    [
        (spend.input, rates.input),
        (spend.cache_read, rates.cache_read),
        (spend.cache_creation, rates.cache_creation),
        (spend.cache_creation_1h, one_hour_rate),
        (spend.output, rates.output),
    ]
    .into_iter()
    .try_fold(0u128, |total, (tokens, rate)| {
        total
            .checked_add(component_cost_micros(tokens, rate)?)
            .ok_or(PricingError::Overflow)
    })
}

/// Checked integer cost of `spend` at `rates`, with `one_hour_rate` for the
/// one-hour cache-write class. Each non-empty component rounds upward to one
/// microdollar; a total outside the durable `u64` unit is
/// [`PricingError::Overflow`].
pub fn checked_cost_micros(
    rates: ApiPriceRates,
    one_hour_rate: u64,
    spend: TokenSpend,
) -> Result<MicroDollars, PricingError> {
    let micros = cost_micros_u128(rates, one_hour_rate, spend)?;
    let micros = u64::try_from(micros).map_err(|_| PricingError::Overflow)?;
    Ok(MicroDollars(micros))
}

/// Display-precision USD cost of `spend` at `rates`, with `one_hour_rate` for
/// the one-hour cache-write class.
pub fn cost_usd(rates: ApiPriceRates, one_hour_rate: u64, spend: TokenSpend) -> f64 {
    // Preserve the legacy display precision (including sub-microdollar
    // fractions) while deriving every value from the integer rate authority.
    // Only the new durable money APIs round each component upward.
    let component = |tokens: u64, rate: u64| {
        (tokens as f64 / TOKENS_PER_MILLION as f64) * (rate as f64 / MICROS_PER_USD)
    };
    component(spend.input, rates.input)
        + component(spend.cache_read, rates.cache_read)
        + component(spend.cache_creation, rates.cache_creation)
        + component(spend.cache_creation_1h, one_hour_rate)
        + component(spend.output, rates.output)
}

/// Request-body bytes per prompt token, used ONLY to size the pre-dispatch hold.
///
/// Serve sites know the body length, not the tokenization. Four bytes per token
/// is the conventional English/JSON approximation and errs high on the
/// structured JSON these bodies actually carry. Before DEF-135 the call sites
/// passed raw BYTES as if they were tokens, over-reserving roughly fourfold on
/// top of pricing every cached prompt token at the uncached rate — which is what
/// produced 30,679 spurious reservation refusals in August 2026 while settled
/// spend stayed near zero.
pub const RESERVATION_BYTES_PER_TOKEN: u64 = 4;

/// Upper-bound prompt-token estimate for a request body of `body_len` bytes.
pub fn reservation_prompt_tokens(body_len: u64) -> u64 {
    body_len.div_ceil(RESERVATION_BYTES_PER_TOKEN)
}

/// Compact dollar rendering: `$0.04`, `$1.23`, `$840`, `$4.2k`.
pub fn fmt_cost(usd: f64) -> String {
    match usd {
        u if u >= 10_000.0 => format!("${:.0}k", u / 1_000.0),
        u if u >= 1_000.0 => format!("${:.1}k", u / 1_000.0),
        u if u >= 0.01 => format!("${:.2}", u),
        u if u > 0.0 => "<$0.01".to_owned(),
        _ => "$0".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canonical conversion rounds half up to the micro and refuses,
    /// never saturates, a degenerate amount: `NaN`, `±inf`, a negative
    /// amount, or one whose micros would reach 2^63 and wrap negative in a
    /// signed SQLite INTEGER column. The same vectors pin the platform's
    /// semantic twin (`throttle-platform` tests, `pg_economics_composed.rs`).
    #[test]
    fn usd_to_micros_rounds_half_up_and_refuses_degenerate_amounts() {
        assert_eq!(usd_to_micros(0.0), Ok(MicroDollars(0)));
        assert_eq!(usd_to_micros(25.0), Ok(MicroDollars(25_000_000)));
        assert_eq!(usd_to_micros(0.00347), Ok(MicroDollars(3_470)));
        assert_eq!(
            usd_to_micros(0.0000005),
            Ok(MicroDollars(1)),
            "half a micro rounds up"
        );
        assert_eq!(usd_to_micros(0.0000004), Ok(MicroDollars(0)));
        assert_eq!(usd_to_micros(1.0000005), Ok(MicroDollars(1_000_001)));
        assert_eq!(
            usd_to_micros(9_200_000_000_000.0),
            Ok(MicroDollars(9_200_000_000_000_000_000))
        );
        for usd in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01] {
            assert_eq!(usd_to_micros(usd), Err(PriceError::NonFinite), "{usd}");
        }
        // Rounds to exactly 2^63 micros: one past `i64::MAX`, refused.
        assert_eq!(
            usd_to_micros(9_223_372_036_854.775),
            Err(PriceError::NonFinite)
        );
        assert_eq!(usd_to_micros(1e13), Err(PriceError::NonFinite));
    }

    #[test]
    fn reservation_prompt_tokens_estimates_upward_from_bytes() {
        assert_eq!(reservation_prompt_tokens(0), 0);
        // Rounds UP so a short body never reserves zero prompt cost.
        assert_eq!(reservation_prompt_tokens(1), 1);
        assert_eq!(reservation_prompt_tokens(4), 1);
        assert_eq!(reservation_prompt_tokens(5), 2);
        assert_eq!(reservation_prompt_tokens(400_000), 100_000);
    }

    /// Missing, inconsistent or malformed provider TTL evidence can never
    /// settle a write at the cheaper five-minute rate when the request asked
    /// for one hour, and inconsistent evidence always takes the dearer class.
    #[test]
    fn cache_write_classes_fail_toward_the_one_hour_rate() {
        use super::CacheWriteSplit::{Invalid, Reported, Unreported};
        use super::RequestedCacheTtl::{FiveMinute, OneHour};
        let exact = Reported {
            five_minute: 30,
            one_hour: 70,
        };
        assert_eq!(cache_write_classes(100, exact, FiveMinute), (30, 70));
        assert_eq!(cache_write_classes(100, exact, OneHour), (30, 70));
        // A split that does not sum to the aggregate is not exact evidence.
        assert_eq!(cache_write_classes(101, exact, FiveMinute), (0, 101));
        assert_eq!(
            cache_write_classes(
                10,
                Reported {
                    five_minute: u64::MAX,
                    one_hour: 1,
                },
                FiveMinute,
            ),
            (0, 10),
            "an overflowing split is inconsistent, not exact"
        );
        assert_eq!(cache_write_classes(100, Invalid, FiveMinute), (0, 100));
        // Absent evidence settles at the TTL the request selected.
        assert_eq!(cache_write_classes(100, Unreported, OneHour), (0, 100));
        assert_eq!(cache_write_classes(100, Unreported, FiveMinute), (100, 0));
        assert_eq!(cache_write_classes(0, Unreported, OneHour), (0, 0));
    }
}
