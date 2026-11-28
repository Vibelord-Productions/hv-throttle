//! Model-capability table: the single source of truth for what each Claude
//! model accepts (September 2026 releases — Fable 5.1, Opus 5, fast mode).
//!
//! Motivation (docs/plans/opus5-fast-mode-support.md): the proxy's override
//! injector and pass-through mutation were model-blind, so it could emit
//! illegal `(model, thinking, effort)` triples — e.g. `thinking:{disabled}` at
//! effort `xhigh` on `claude-opus-5` (400), any explicit non-`adaptive`
//! `thinking` on `claude-fable-5-1`/`claude-fable-5`/`claude-mythos-5` (400),
//! `speed:"fast"` on `claude-opus-4-7` (hard error since the July 2026
//! release).
//!
//! Matching is LONGEST-PREFIX over the table below, so dated variants
//! (`claude-opus-5-20260724`) resolve to their family row while a more
//! specific row (`claude-opus-4-8`) beats its generic prefix
//! (`claude-opus-4`). A model matching NO row gets [`ModelCaps::PERMISSIVE`]
//! defaults — pass through untouched — so the proxy never becomes the
//! bottleneck for a model newer than its table: every sanitizer action below
//! is gated on a RESTRICTIVE capability, and the permissive default asserts
//! none.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use tracing::warn;

/// The fast-mode capability beta (Opus 5 / Opus 4.8 only). Injected into
/// `anthropic-beta` when the speed override applies; stripped alongside a
/// body-level `speed` field whenever the resolved model does not support fast.
pub const FAST_MODE_BETA: &str = "fast-mode-2026-02-01";

/// The effort ladder, ordered: `Low < Medium < High < Xhigh < Max`. Ordering
/// is load-bearing for the Opus 5 rule "`thinking:{disabled}` is only valid at
/// effort ≤ high".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effort {
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

impl Effort {
    /// Parse the wire string (the same domain `state.rs` validates for the
    /// effort override). Unknown strings return `None` — an unrecognized
    /// effort must never trigger a conflict resolution.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Effort::Low),
            "medium" => Some(Effort::Medium),
            "high" => Some(Effort::High),
            "xhigh" => Some(Effort::Xhigh),
            "max" => Some(Effort::Max),
            _ => None,
        }
    }
}

/// What one model accepts. Field semantics are RESTRICTIVE flags: the
/// sanitizer acts only when a capability is absent, so the permissive default
/// (every support flag true, every always-on flag false) means "act on
/// nothing".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelCaps {
    /// Thinking is always on and cannot be configured: ANY explicit `thinking`
    /// other than `{"type":"adaptive"}` is a 400 (Fable 5.1 / 5 / Mythos 5).
    pub thinking_always_on: bool,
    /// Thinking defaults to ON when the request carries no `thinking` field
    /// (Opus 5). Informational for callers building side-call bodies.
    pub thinking_on_by_default: bool,
    /// `thinking:{"type":"disabled"}` is only valid at effort ≤ this bound
    /// (Opus 5 ⇒ `Some(High)`). `None` = no such constraint.
    pub disabled_thinking_max_effort: Option<Effort>,
    /// `Some(bound)`: the model rejects `thinking:{"type":"disabled"}` in any
    /// form and takes `thinking:{"type":"between_tools"}` in its place, valid
    /// at effort ≤ `bound` (Sonnet 5.5 ⇒ `Some(High)`). `None`: the table
    /// states no such rule; `between_tools` is forwarded as sent.
    pub between_tools_instead_of_disabled: Option<Effort>,
    /// Accepts legacy `thinking:{"type":"enabled","budget_tokens":N}` (4.6 and
    /// older only; removed on every 4.7+ model).
    pub supports_enabled_thinking: bool,
    /// Accepts the top-level `thinking` parameter AT ALL (everything except
    /// Haiku, which rejects it in any form — the same fact
    /// `strip_unsupported_params_for_simple_model` encodes on the main path).
    pub supports_thinking_param: bool,
    /// Accepts `output_config.effort` (everything except Haiku).
    pub supports_effort: bool,
    /// Accepts effort `xhigh` (arrived with Opus 4.7; the ≤4.6 ladder is
    /// `low/medium/high/max` — NOT contiguous, so this is a boolean rather
    /// than a max bound).
    pub supports_xhigh_effort: bool,
    /// Accepts top-level `speed:"fast"` + the fast-mode beta (Opus 5 and
    /// Opus 4.8 ONLY — removed on Opus 4.7, where it is now a hard error).
    pub supports_fast: bool,
    /// Accepts `temperature`/`top_p`/`top_k` (pre-4.7 models only).
    pub sampling_params_allowed: bool,
    /// Accepts a `system` role INSIDE the `messages[]` array — Anthropic's
    /// mid-conversation system messages, introduced with Opus 4.8. Pre-4.8
    /// models reject them with `400 role 'system' is not supported on this
    /// model`; every cheaper fallback target (`claude-sonnet-4-6`,
    /// `claude-haiku-4-5`) is such a model. When this is false,
    /// [`sanitize_body_for_model`] folds those entries into the top-level
    /// `system` parameter so a cheaper-model fallback (or a fleet override to an
    /// older model) never manufactures a 400 out of a legal Opus request. The
    /// mid-conversation POSITION is not preserved; the instruction CONTENT is.
    pub supports_system_role_messages: bool,
}

impl ModelCaps {
    /// Defaults for models the table does not recognize: pass through
    /// untouched. Every restrictive action is off, every support flag on.
    pub const PERMISSIVE: ModelCaps = ModelCaps {
        thinking_always_on: false,
        thinking_on_by_default: false,
        disabled_thinking_max_effort: None,
        between_tools_instead_of_disabled: None,
        supports_enabled_thinking: true,
        supports_thinking_param: true,
        supports_effort: true,
        supports_xhigh_effort: true,
        supports_fast: true,
        sampling_params_allowed: true,
        // Never bottleneck a model newer than the table: assume a system role in
        // messages[] is accepted and fold nothing.
        supports_system_role_messages: true,
    };
}

/// Caps for the current 4.7+ generation that is neither fast-capable nor
/// always-on (Opus 4.7): adaptive/disabled thinking only, no
/// `budget_tokens` form, no sampling params.
const GEN_4_7: ModelCaps = ModelCaps {
    thinking_always_on: false,
    thinking_on_by_default: false,
    disabled_thinking_max_effort: None,
    between_tools_instead_of_disabled: None,
    supports_enabled_thinking: false,
    supports_thinking_param: true,
    supports_effort: true,
    supports_xhigh_effort: true,
    supports_fast: false,
    sampling_params_allowed: false,
    // Mid-conversation system messages arrived with Opus 4.8; the 4.7
    // generation rejects a system role in messages[]. OPUS_4_8 overrides this.
    supports_system_role_messages: false,
};

/// Sonnet 5: the 4.7-generation request surface, but thinking runs ADAPTIVE
/// when the `thinking` field is omitted (per the July 2026 release notes —
/// unlike Opus 4.7/4.8, which run thinking-off on omission). Informational
/// today; the cell must still be true so the table stays the single source
/// of truth.
const SONNET_5: ModelCaps = ModelCaps {
    thinking_on_by_default: true,
    // A 5-generation model: accepts mid-conversation system messages (override
    // GEN_4_7's false).
    supports_system_role_messages: true,
    ..GEN_4_7
};

/// Caps for ≤ 4.6 models: legacy `enabled` thinking and sampling params are
/// still accepted; fast mode is not, and neither is effort `xhigh` (the ≤4.6
/// ladder is `low/medium/high/max` — `xhigh` arrived with Opus 4.7).
const LEGACY_4_6: ModelCaps = ModelCaps {
    thinking_always_on: false,
    thinking_on_by_default: false,
    disabled_thinking_max_effort: None,
    between_tools_instead_of_disabled: None,
    supports_enabled_thinking: true,
    supports_thinking_param: true,
    supports_effort: true,
    supports_xhigh_effort: false,
    supports_fast: false,
    sampling_params_allowed: true,
    // Pre-4.8 (this covers the opus→sonnet fallback target `claude-sonnet-4-6`):
    // a system role in messages[] is rejected, so the sanitizer folds it.
    supports_system_role_messages: false,
};

/// Haiku: no extended thinking (the `thinking` parameter is rejected in ANY
/// form), no effort, no fast (see `is_simple_model`).
const HAIKU: ModelCaps = ModelCaps {
    thinking_always_on: false,
    thinking_on_by_default: false,
    disabled_thinking_max_effort: None,
    between_tools_instead_of_disabled: None,
    supports_enabled_thinking: false,
    supports_thinking_param: false,
    supports_effort: false,
    supports_xhigh_effort: false,
    supports_fast: false,
    sampling_params_allowed: true,
    // The sonnet→haiku fallback target: a simple pre-4.8 model that rejects a
    // system role in messages[]; the sanitizer folds it.
    supports_system_role_messages: false,
};

/// Haiku 5.5 (`claude-haiku-5-5`; VIBE-3155): a 5-generation request surface,
/// not Haiku 4.5's. CITED from Anthropic's Claude API reference (the models
/// table and the error-code notes for Claude Haiku 5.5, read 2026-11-15), not
/// measured against the endpoint: adaptive thinking only, on by default;
/// `{type: "disabled"}` is accepted at effort `high` or below; the
/// `budget_tokens` form returns 400; a non-default `temperature`, `top_p` or
/// `top_k` returns 400; `effort` runs from `low` through `max` with `medium`
/// the provider default; mid-conversation system messages are accepted. No
/// fast mode is stated for it. The recorded upstream cannot show any of this;
/// the first paid call is the measurement.
const HAIKU_5: ModelCaps = ModelCaps {
    thinking_always_on: false,
    thinking_on_by_default: true,
    disabled_thinking_max_effort: Some(Effort::High),
    between_tools_instead_of_disabled: None,
    supports_enabled_thinking: false,
    supports_thinking_param: true,
    supports_effort: true,
    supports_xhigh_effort: true,
    supports_fast: false,
    sampling_params_allowed: false,
    // 5-generation models: accept mid-conversation system messages.
    supports_system_role_messages: true,
};

/// Fable 5 / 5.1 / Mythos 5: thinking always on (only `adaptive` is even legal
/// to spell), sampling params removed, no fast mode. Fable 5.1 defaults to high
/// effort; omission already preserves that provider default.
const ALWAYS_ON_5: ModelCaps = ModelCaps {
    thinking_always_on: true,
    thinking_on_by_default: true,
    disabled_thinking_max_effort: None,
    between_tools_instead_of_disabled: None,
    supports_enabled_thinking: false,
    supports_thinking_param: true,
    supports_effort: true,
    supports_xhigh_effort: true,
    supports_fast: false,
    sampling_params_allowed: false,
    // 5-generation models: accept mid-conversation system messages.
    supports_system_role_messages: true,
};

/// Fable 5.2 retains always-on adaptive thinking and adds fast mode.
/// https://platform.claude.com/docs/en/models/fable-5-2/overview
const FABLE_5_2: ModelCaps = ModelCaps {
    supports_fast: true,
    ..ALWAYS_ON_5
};

/// Mythos 5.2 shares Fable 5.2's surface: always-on thinking and fast mode,
/// published at $16 / $80 in the fast table of
/// https://platform.claude.com/docs/en/about-claude/pricing (retrieved
/// 2026-11-13; the 2026-11-10 read listed Fable only, BEY-7887).
const MYTHOS_5_2: ModelCaps = ModelCaps {
    supports_fast: true,
    ..ALWAYS_ON_5
};

/// Opus 5.5 (`claude-opus-5-5`). CITED from the provider's pages read on
/// 2026-11-25, not measured against the endpoint.
/// https://platform.claude.com/docs/en/build-with-claude/thinking: the
/// per-model table reads "400 error" for `"enabled"`, `"between_tools"` and
/// `"disabled"`, and "Claude Fable 5.2, Claude Mythos 5.2, Claude Fable 5.1,
/// Claude Mythos 5.1, Claude Fable 5, Claude Mythos 5, Claude Opus 5.5, and
/// Claude Mythos Preview reject `thinking: {type: "disabled"}`. Thinking
/// can't be turned off on these models."
/// https://platform.claude.com/docs/en/build-with-claude/effort: "Claude Opus
/// 5.5 supports all five effort levels, and `medium` is the default."
/// Fast mode: the pricing page lists its fast rate ($8 / $40). So the row is
/// the always-on row with fast mode. Until this row the id took the Opus 5
/// row by longest prefix (thinking off forwarded at effort ≤ high, `xhigh`
/// lowered to `high`).
const OPUS_5_5: ModelCaps = ModelCaps {
    supports_fast: true,
    ..ALWAYS_ON_5
};

/// Sonnet 5.5 (`claude-sonnet-5-5`). CITED from the same two pages read on
/// 2026-11-25, not measured against the endpoint: "Claude Sonnet 5.5 also
/// has thinking on by default, and it rejects `thinking: {type: "disabled"}`
/// with a 400 error. To turn off up-front thinking, send `thinking: {type:
/// "between_tools"}` instead. It's the lowest thinking setting on Claude
/// Sonnet 5.5, and it's accepted at effort `high` or below."; the table
/// reads "400 error" for `"enabled"`; "Claude Sonnet 5.5 supports all five
/// effort levels, and `high` is the default on the Claude API"; a non-default
/// sampling parameter is a 400. No fast rate is published for it. Until this
/// row the id took the Sonnet 5 row by longest prefix (thinking off
/// forwarded).
const SONNET_5_5: ModelCaps = ModelCaps {
    between_tools_instead_of_disabled: Some(Effort::High),
    ..SONNET_5
};

/// Opus 5 (launched 2026-07-24): thinking ON by default, `disabled` only at
/// effort ≤ high, fast mode supported, no sampling params, no legacy
/// `enabled` thinking. Its effort ladder is `low/medium/high/max` — `xhigh`
/// is REJECTED upstream ("This model does not support effort level 'xhigh'.
/// Supported levels: high, low, max, medium", observed fleet-wide
/// 2026-07-26..28), which broke every request on xhigh-configured sessions
/// INCLUDING Claude Code's autocompact summarization calls, wedging sessions
/// at the context ceiling. The original `true` cell was never validated
/// against the real endpoint (the mock accepts everything) — the recurring
/// fixtures-more-capable-than-reality class.
const OPUS_5: ModelCaps = ModelCaps {
    thinking_always_on: false,
    thinking_on_by_default: true,
    disabled_thinking_max_effort: Some(Effort::High),
    between_tools_instead_of_disabled: None,
    supports_enabled_thinking: false,
    supports_thinking_param: true,
    supports_effort: true,
    supports_xhigh_effort: false,
    supports_fast: true,
    sampling_params_allowed: false,
    // Opus 5 accepts
    // mid-conversation system messages — so a request served directly on Opus 5
    // keeps them; only a fallback to a pre-4.8 target folds.
    supports_system_role_messages: true,
};

/// Opus 4.8: like Opus 4.7 but fast-capable and mid-conversation-system-capable.
const OPUS_4_8: ModelCaps = ModelCaps {
    supports_fast: true,
    // Opus 4.8 introduced mid-conversation system messages (override GEN_4_7).
    supports_system_role_messages: true,
    ..GEN_4_7
};

/// Provenance identity of the capability table and its data cells
/// ([`effort_ladder`], [`forced_tool_choice_allowed`]): the date of the last
/// change to any row or cell, a dated constant in the tradition of the root
/// crate's `pricing::API_PRICING_VERSION`. `2026-11-08`: the table moved from
/// the root crate's `model_caps.rs` into `hv-inference::catalog` with every
/// cell unchanged, was keyed by [`CapsRow`], and gained the effort-ladder and
/// forced-tool-choice cells (BEY-7522). `2026-11-25`: rows of their own for
/// `claude-fable-5-2` and `claude-mythos-5-2`, as the donor table holds them
/// (always-on thinking and fast mode); before it both resolved by longest
/// prefix to the older family rows, without fast mode; and, the same day,
/// rows of their own for `claude-opus-5-5` and `claude-sonnet-5-5` with the
/// cell [`ModelCaps::between_tools_instead_of_disabled`], and the cited
/// five-level ladders of those two and of the two 5.2 rows (the provider's
/// thinking and effort pages read on 2026-11-25). Bump it with any row
/// or cell change; a catalogue published under an older value keeps that
/// value.
pub const MODEL_CAPS_VERSION: &str = "2026-11-25";

/// Generates [`CapsRow`] and `TABLE` from one row list
/// (`Variant => "prefix", CAPS;`), so a variant cannot exist without its table
/// row, nor a row without its variant: the exhaustiveness guard holds at the
/// source, not only in a test (BEY-7522 plan, graft 8).
macro_rules! caps_rows {
    ($($(#[$attr:meta])* $row:ident => $prefix:literal, $caps:ident;)+) => {
        /// One variant per row of the prefix table, generated with the table from
        /// one list. A new row is a new variant, so every exhaustive `match` over
        /// `CapsRow` ([`effort_ladder`], [`forced_tool_choice_allowed`], and the
        /// catalogue's `ModelControls` builder,
        /// [`super::controls::row_cells`]) fails to compile until it covers
        /// that row.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum CapsRow {
            $(
                #[doc = concat!("`", $prefix, "`.")]
                $(#[$attr])*
                $row,
            )+
        }

        /// The prefix table, keyed by [`CapsRow`]. Longest matching prefix wins,
        /// so keep more specific rows alongside their generic family prefix
        /// (`claude-opus-4-8` vs `claude-opus-4`) — ORDER in the list does not
        /// matter.
        const TABLE: &[(CapsRow, &str, ModelCaps)] = &[$((CapsRow::$row, $prefix, $caps)),+];

        /// The cells of `row`: the [`ModelCaps`] its table row carries,
        /// generated from the same list, so it cannot disagree with `TABLE`.
        /// The catalogue's `ModelControls` builder reads a row's cells
        /// through it.
        pub const fn row_caps(row: CapsRow) -> ModelCaps {
            match row {
                $(CapsRow::$row => $caps,)+
            }
        }
    };
}

caps_rows! {
    Opus5_5 => "claude-opus-5-5", OPUS_5_5;
    /// Opus 5 and its dated variants.
    Opus5 => "claude-opus-5", OPUS_5;
    Opus4_8 => "claude-opus-4-8", OPUS_4_8;
    Opus4_7 => "claude-opus-4-7", GEN_4_7;
    /// 4.0 through 4.6 (4-1, 4-5, 4-6, dated variants) — legacy semantics.
    Opus4 => "claude-opus-4", LEGACY_4_6;
    Sonnet5_5 => "claude-sonnet-5-5", SONNET_5_5;
    Sonnet5 => "claude-sonnet-5", SONNET_5;
    /// The 4.x Sonnet line, legacy semantics.
    Sonnet4 => "claude-sonnet-4", LEGACY_4_6;
    Fable5_2 => "claude-fable-5-2", FABLE_5_2;
    Mythos5_2 => "claude-mythos-5-2", MYTHOS_5_2;
    Fable5_1 => "claude-fable-5-1", ALWAYS_ON_5;
    Fable5 => "claude-fable-5", ALWAYS_ON_5;
    /// Mythos 5 and, by longest prefix, `claude-mythos-5-1`.
    Mythos5 => "claude-mythos-5", ALWAYS_ON_5;
    /// Haiku 5.5 and, by longest prefix, every `claude-haiku-5*` id.
    Haiku5 => "claude-haiku-5", HAIKU_5;
    Haiku => "claude-haiku", HAIKU;
    Claude3_5Haiku => "claude-3-5-haiku", HAIKU;
    Claude3Haiku => "claude-3-haiku", HAIKU;
    /// Remaining claude-3-* (opus/sonnet legacy line).
    Claude3 => "claude-3", LEGACY_4_6;
}

/// The table row `model` resolves to: the longest matching prefix, or `None`.
fn resolve(model: &str) -> Option<&'static (CapsRow, &'static str, ModelCaps)> {
    TABLE
        .iter()
        .filter(|(_, prefix, _)| model.starts_with(prefix))
        .max_by_key(|(_, prefix, _)| prefix.len())
}

/// Resolve the capability row for `model` by longest-prefix match; models the
/// table does not positively recognize get [`ModelCaps::PERMISSIVE`].
pub fn model_caps(model: &str) -> ModelCaps {
    resolve(model)
        .map(|(_, _, caps)| *caps)
        .unwrap_or(ModelCaps::PERMISSIVE)
}

/// The [`CapsRow`] `model` resolves to, by the same longest-prefix match as
/// [`model_caps`]. `None` exactly where `model_caps` answers
/// [`ModelCaps::PERMISSIVE`]: the permissive default is no row, so it is never
/// a catalogue source.
pub fn caps_row(model: &str) -> Option<CapsRow> {
    resolve(model).map(|(row, _, _)| *row)
}

/// The ≤4.6 ladder and Opus 5's: `xhigh` is absent (see [`effort_ladder`]).
const LADDER_WITHOUT_XHIGH: &[Effort] = &[Effort::Low, Effort::Medium, Effort::High, Effort::Max];

/// The complete ladder, `low` through `max` with `xhigh`.
const LADDER_FULL: &[Effort] = &[
    Effort::Low,
    Effort::Medium,
    Effort::High,
    Effort::Xhigh,
    Effort::Max,
];

/// No effort level: the parameter is rejected in any form.
const NO_EFFORT: &[Effort] = &[];

/// The effort levels a row accepts, in ladder order, as this table can cite
/// them. `None` where it cannot cite the complete ladder: never guessed, and
/// read by the catalogue only, never by the sanitizer, so Claude Code traffic
/// is unchanged. Provenance per cell:
///
/// - `Opus5`: `low/medium/high/max`. MEASURED upstream on `claude-opus-5`
///   ("This model does not support effort level 'xhigh'. Supported levels:
///   high, low, max, medium", observed fleet-wide 2026-07-26..28; the
///   `OPUS_5` note above). Dated variants inherit it by longest prefix and
///   were not measured separately.
/// - `Opus5_5`, `Sonnet5_5`, `Fable5_2`, `Mythos5_2`:
///   `low/medium/high/xhigh/max`. CITED, not measured: the provider's effort
///   page read on 2026-11-25 says "Claude Opus 5.5 supports all five effort
///   levels", "Claude Sonnet 5.5 supports all five effort levels", "Claude
///   Fable 5.2 supports all five effort levels" and "The same recommendations
///   apply to Claude Mythos 5.2", and its level table names all four models
///   for `xhigh` and for `max`.
/// - `Opus4`, `Sonnet4`, `Claude3`: `low/medium/high/max`, the ≤4.6 ladder
///   the `LEGACY_4_6` note and `supports_xhigh_effort` state (`xhigh` arrived
///   with Opus 4.7). The statement covers the generation; the earlier 4.x
///   models and the claude-3 line inherit it through the table mapping and
///   were not measured one by one.
/// - `Haiku`, `Claude3_5Haiku`, `Claude3Haiku`: empty. Effort is rejected
///   (`supports_effort`, the `HAIKU` note; the sanitizer strips it).
/// - `Opus4_8`, `Opus4_7`, `Sonnet5`, `Fable5_1`, `Fable5`, `Mythos5`:
///   `None`. The table cites `xhigh` on these rows (`supports_xhigh_effort`),
///   not their complete ladder: `max` is not stated for them. The
///   model-intelligence lane (BEY-7378) fills these cells with a citation.
/// - `Haiku5`: `low/medium/high/xhigh/max`. CITED, not measured: Anthropic's
///   Claude API reference states `effort` from `low` through `max` for Claude
///   Haiku 5.5, and that `thinking: {type: "disabled"}` returns 400 at `xhigh`
///   or `max` (the `HAIKU_5` note; read 2026-11-15).
pub const fn effort_ladder(row: CapsRow) -> Option<&'static [Effort]> {
    match row {
        CapsRow::Opus5 => Some(LADDER_WITHOUT_XHIGH),
        CapsRow::Opus4 | CapsRow::Sonnet4 | CapsRow::Claude3 => Some(LADDER_WITHOUT_XHIGH),
        CapsRow::Haiku | CapsRow::Claude3_5Haiku | CapsRow::Claude3Haiku => Some(NO_EFFORT),
        CapsRow::Haiku5
        | CapsRow::Opus5_5
        | CapsRow::Sonnet5_5
        | CapsRow::Fable5_2
        | CapsRow::Mythos5_2 => Some(LADDER_FULL),
        CapsRow::Opus4_8
        | CapsRow::Opus4_7
        | CapsRow::Sonnet5
        | CapsRow::Fable5_1
        | CapsRow::Fable5
        | CapsRow::Mythos5 => None,
    }
}

/// Whether a row accepts a forced tool choice (`tool_choice` of type `any` or
/// a named `tool`), as this table can cite it. `None` where it cannot: never
/// guessed.
///
/// No cell is cited. Neither this table nor the evidence it cites (the July
/// 2026 release notes and the fleet observations in the notes above) records
/// how `tool_choice` interacts with a row's thinking mode, so every cell is
/// absent. The model-intelligence lane (BEY-7378) fills a cell with its
/// citation; the match stays exhaustive, so a new row must decide too.
pub const fn forced_tool_choice_allowed(row: CapsRow) -> Option<bool> {
    match row {
        CapsRow::Opus5_5
        | CapsRow::Opus5
        | CapsRow::Opus4_8
        | CapsRow::Opus4_7
        | CapsRow::Opus4
        | CapsRow::Sonnet5_5
        | CapsRow::Sonnet5
        | CapsRow::Sonnet4
        | CapsRow::Fable5_2
        | CapsRow::Mythos5_2
        | CapsRow::Fable5_1
        | CapsRow::Fable5
        | CapsRow::Mythos5
        | CapsRow::Haiku5
        | CapsRow::Haiku
        | CapsRow::Claude3_5Haiku
        | CapsRow::Claude3Haiku
        | CapsRow::Claude3 => None,
    }
}

/// Warn once per `(model, resolution)` that a request was adapted to the
/// capability table (mirrors the classifier warn-once pattern — per-request
/// logging would be unbounded on hot paths).
fn warn_once(model: &str, resolution: &str) {
    static WARNED: OnceLock<Mutex<HashSet<(String, String)>>> = OnceLock::new();
    let warned = WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    let fresh = warned
        .lock()
        .map(|mut set| set.insert((model.to_owned(), resolution.to_owned())))
        .unwrap_or(false);
    if fresh {
        warn!(
            model,
            resolution, "model-capability adaptation applied (logged once per model+resolution)"
        );
    }
}

/// The effective effort a body would run at, read from `output_config.effort`
/// (the injected/native form) or the legacy top-level `effort`. `None` when
/// the body names no effort — only EXPLICIT body evidence triggers conflict
/// resolution; server-side defaults are not guessed at.
pub fn effective_effort(val: &serde_json::Value) -> Option<Effort> {
    val.pointer("/output_config/effort")
        .or_else(|| val.get("effort"))
        .and_then(serde_json::Value::as_str)
        .and_then(Effort::parse)
}

/// D1: decide what the THINKING OVERRIDE may inject for `model` at
/// `effective_effort`. Returns the thinking type to inject, or `None` to skip
/// injection (pass the body through unchanged). Precedence on conflict: keep
/// the effort, drop/downgrade the thinking — effort is the primary control on
/// the models where the pair can conflict.
pub fn plan_thinking_injection(
    model: &str,
    mode: &str,
    effective_effort: Option<Effort>,
) -> Option<String> {
    let caps = model_caps(model);
    if !caps.supports_thinking_param {
        // Haiku rejects the `thinking` parameter in any form — injecting it
        // would only be stripped again by the simple-model path.
        warn_once(model, "thinking-override-skipped-unsupported");
        return None;
    }
    if caps.thinking_always_on {
        // Any explicit non-adaptive `thinking` is a 400; injecting `adaptive`
        // is a no-op. Skip entirely.
        warn_once(model, "thinking-override-skipped-always-on");
        return None;
    }
    if mode == "enabled" && !caps.supports_enabled_thinking {
        // Defensive: `enabled` is outside the validated override domain today,
        // but must never reach a 4.7+ model if that ever changes (it requires
        // `budget_tokens` and the form itself was removed).
        warn_once(model, "thinking-override-enabled-downgraded-adaptive");
        return Some("adaptive".to_owned());
    }
    if mode == "disabled" && caps.between_tools_instead_of_disabled.is_some() {
        // Thinking off is a 400 in any form on this model; the override does
        // not choose `between_tools` for the operator.
        warn_once(model, "thinking-override-disabled-unsupported");
        return None;
    }
    if mode == "disabled" {
        if let Some(max) = caps.disabled_thinking_max_effort {
            if effective_effort.is_some_and(|e| e > max) {
                warn_once(model, "thinking-override-disabled-conflicts-effort");
                return None;
            }
        }
    }
    Some(mode.to_owned())
}

/// D1: whether the EFFORT OVERRIDE may inject `output_config.effort` for
/// `model` (false for Haiku, where the upstream rejects the parameter).
pub fn effort_injection_allowed(model: &str) -> bool {
    if model_caps(model).supports_effort {
        true
    } else {
        warn_once(model, "effort-override-skipped-unsupported");
        false
    }
}

/// D3: whether the SPEED OVERRIDE may inject `speed:"fast"` (+ the fast-mode
/// beta) for `model` — Fable 5.2, Mythos 5.2, Opus 5 and Opus 4.8;
/// unknown/future models are permissive so an operator toggle keeps working
/// on a model newer than the table.
pub fn speed_injection_allowed(model: &str) -> bool {
    if model_caps(model).supports_fast {
        true
    } else {
        warn_once(model, "speed-override-skipped-unsupported");
        false
    }
}

/// D2: the FINAL body sanitizer, run after ALL mutations (model/effort/
/// thinking/speed overrides, fallback rewrites) so a client-sent illegal
/// combination is fixed the same way an injected one is prevented — the proxy
/// must never manufacture a 400 out of a legal client request plus a fleet
/// override. Enforces the capability table:
///
/// - strips `thinking` entirely where the parameter is rejected in any form
///   (Haiku — mirrors the simple-model strip so the final word stands alone);
/// - strips non-`adaptive` `thinking` on always-on models (Fable 5.1/5/Mythos 5) —
///   including a nominally-`adaptive` config that smuggles `budget_tokens`,
///   which is just as much a 400 as an `enabled` type;
/// - downgrades legacy `enabled`/`budget_tokens` thinking to `adaptive` on
///   models that removed the form (4.7+);
/// - resolves `disabled` thinking vs effort > bound (Opus 5) in favor of the
///   effort (drops the thinking field — the model then thinks by default);
/// - strips `output_config.effort`/`effort`/`reasoning_effort` where effort is
///   unsupported (Haiku);
/// - downgrades effort `xhigh` to `high` on models whose ladder predates it
///   (≤4.6 — otherwise a fallback rewrite or fleet override manufactures a
///   400 out of Claude Code's default effort);
/// - strips `temperature`/`top_p`/`top_k` on 4.7+ models;
/// - strips `speed` where fast mode is unsupported;
/// - folds every `messages[].role == "system"` entry into the top-level
///   `system` parameter on models that do not accept a system role in the
///   messages array (pre-4.8 — every cheaper fallback target), so the
///   opus→sonnet-4-6 / sonnet→haiku fallback never manufactures a
///   `400 role 'system' is not supported on this model` out of Claude Code's
///   mid-conversation system messages.
///
/// Models the table does not recognize are passed through untouched (the
/// permissive default asserts no restriction). Returns true if the body
/// changed.
pub fn sanitize_body_for_model(model: &str, val: &mut serde_json::Value) -> bool {
    let caps = model_caps(model);
    // Effort is read before taking the &mut borrow of the top-level map.
    let effort = effective_effort(val);
    let Some(obj) = val.as_object_mut() else {
        return false;
    };
    let mut changed = false;

    let thinking_type = obj
        .get("thinking")
        .and_then(|t| t.get("type"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let has_budget_tokens = obj
        .get("thinking")
        .is_some_and(|t| t.get("budget_tokens").is_some());
    if obj.contains_key("thinking") {
        if !caps.supports_thinking_param {
            obj.remove("thinking");
            changed = true;
            warn_once(model, "thinking-stripped-unsupported");
        } else if caps.thinking_always_on {
            // Only the exact `{"type":"adaptive"}` shape (plus cosmetic keys
            // like `display`) is legal; a `budget_tokens` rider is a 400 even
            // when the type says adaptive — the same shape the 4.7+ branch
            // below repairs.
            if thinking_type.as_deref() != Some("adaptive") || has_budget_tokens {
                obj.remove("thinking");
                changed = true;
                warn_once(model, "thinking-stripped-always-on");
            }
        } else if !caps.supports_enabled_thinking
            && (thinking_type.as_deref() == Some("enabled") || has_budget_tokens)
        {
            obj.insert(
                "thinking".to_owned(),
                serde_json::json!({ "type": "adaptive" }),
            );
            changed = true;
            warn_once(model, "thinking-enabled-downgraded-adaptive");
        } else if let Some(max) = caps.between_tools_instead_of_disabled {
            // `disabled` is a 400 in any form here, and `between_tools` is one
            // above the bound. Keep the effort, drop the thinking config: the
            // request proceeds with the model's own adaptive thinking.
            if thinking_type.as_deref() == Some("disabled") {
                obj.remove("thinking");
                changed = true;
                warn_once(model, "thinking-disabled-unsupported");
            } else if thinking_type.as_deref() == Some("between_tools")
                && effort.is_some_and(|e| e > max)
            {
                obj.remove("thinking");
                changed = true;
                warn_once(model, "thinking-between-tools-conflicts-effort");
            }
        } else if thinking_type.as_deref() == Some("disabled") {
            if let Some(max) = caps.disabled_thinking_max_effort {
                if effort.is_some_and(|e| e > max) {
                    // Keep the effort, drop the thinking config: the request
                    // proceeds at the asked-for effort with default thinking.
                    obj.remove("thinking");
                    changed = true;
                    warn_once(model, "thinking-disabled-conflicts-effort");
                }
            }
        }
    }

    if !caps.supports_effort {
        for key in ["effort", "reasoning_effort"] {
            if obj.remove(key).is_some() {
                changed = true;
                warn_once(model, "effort-stripped-unsupported");
            }
        }
        if let Some(serde_json::Value::Object(oc)) = obj.get_mut("output_config") {
            if oc.remove("effort").is_some() {
                changed = true;
                warn_once(model, "effort-stripped-unsupported");
            }
            if oc.is_empty() {
                obj.remove("output_config");
            }
        }
    } else if !caps.supports_xhigh_effort && effort == Some(Effort::Xhigh) {
        // Two ladders reject `xhigh`: the ≤4.6 generation (low/medium/high/max
        // — `xhigh` arrived with Opus 4.7) and Opus 5, which dropped it again
        // (its ladder is also low/medium/high/max; upstream 400s with "does
        // not support effort level 'xhigh'"). Downgrade to `high` (the nearest
        // legal level below) in whichever spelling carried it, so a fallback
        // rewrite, a fleet `xhigh` override, or an xhigh-configured session's
        // autocompact call can never manufacture a 400.
        if let Some(serde_json::Value::Object(oc)) = obj.get_mut("output_config") {
            if oc.get("effort").and_then(serde_json::Value::as_str) == Some("xhigh") {
                oc.insert("effort".to_owned(), serde_json::json!("high"));
                changed = true;
                warn_once(model, "effort-xhigh-downgraded-high");
            }
        }
        if obj.get("effort").and_then(serde_json::Value::as_str) == Some("xhigh") {
            obj.insert("effort".to_owned(), serde_json::json!("high"));
            changed = true;
            warn_once(model, "effort-xhigh-downgraded-high");
        }
    }

    if !caps.sampling_params_allowed {
        for key in ["temperature", "top_p", "top_k"] {
            if obj.remove(key).is_some() {
                changed = true;
                warn_once(model, "sampling-params-stripped");
            }
        }
    }

    if !caps.supports_fast && obj.remove("speed").is_some() {
        changed = true;
        warn_once(model, "speed-stripped-unsupported");
    }

    if !caps.supports_system_role_messages && fold_system_role_messages(obj) {
        changed = true;
        warn_once(model, "system-role-messages-folded");
    }

    changed
}

/// Fold every `messages[].role == "system"` entry into the top-level `system`
/// parameter, in array order, and remove them from `messages`. Anthropic's
/// Messages API permits only `user`/`assistant` roles inside `messages[]`;
/// mid-conversation system messages (introduced with Opus 4.8) are a newer
/// shape that pre-4.8 models — including every cheaper fallback target
/// (`claude-sonnet-4-6`, `claude-haiku-4-5`) — reject with
/// `400 role 'system' is not supported on this model`. This is what makes the
/// "all accounts cooling → fall back to a cheaper model" path
/// (`proxy.rs`) safe for a request Claude Code composed for Opus: the fallback
/// re-runs [`sanitize_body_for_model`] for the cheaper target, and this fold
/// turns the illegal shape into a legal one. The mid-conversation POSITION is
/// not preserved — the instruction is appended after any existing system prompt
/// — an acceptable degradation on a fallback the pool only reaches when the
/// requested model is unavailable. Returns true if any system message was
/// removed.
fn fold_system_role_messages(obj: &mut serde_json::Map<String, serde_json::Value>) -> bool {
    let Some(serde_json::Value::Array(messages)) = obj.get_mut("messages") else {
        return false;
    };
    let mut folded: Vec<String> = Vec::new();
    let mut removed = false;
    messages.retain_mut(|m| {
        if m.get("role").and_then(serde_json::Value::as_str) != Some("system") {
            return true;
        }
        removed = true;
        if let Some(content) = m.get("content") {
            let text = extract_content_text(content);
            if !text.is_empty() {
                folded.push(text);
            }
        }
        false
    });
    if !removed {
        return false;
    }
    // Append the folded instructions to the top-level `system`. Content is
    // preserved even for a system message that carried no extractable text
    // (the offending role is still removed, which is what clears the 400).
    if !folded.is_empty() {
        let addition = folded.join("\n\n");
        let system = obj
            .entry("system")
            .or_insert_with(|| serde_json::Value::String(String::new()));
        match system {
            serde_json::Value::String(s) => {
                if !s.is_empty() {
                    s.push_str("\n\n");
                }
                s.push_str(&addition);
            }
            // Keep any existing (possibly cache_control-bearing) blocks in place
            // and append the folded instruction as a new trailing text block, so
            // the cached prefix breakpoint is preserved.
            serde_json::Value::Array(blocks) => {
                blocks.push(serde_json::json!({ "type": "text", "text": addition }));
            }
            // An unexpected `system` shape (number/bool/null): replace with the
            // legal string form rather than forward something the API rejects.
            other => {
                *other = serde_json::Value::String(addition);
            }
        }
    }
    true
}

/// Best-effort text extraction from a message/system `content` value: a plain
/// string, or the concatenation of the `text` fields of text content blocks.
/// Non-text blocks (images, tool results) carry no system instruction and are
/// dropped — a folded system message is guidance text, not tool payload.
fn extract_content_text(content: &serde_json::Value) -> String {
    match content {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(blocks) => blocks
            .iter()
            .filter_map(|b| match b {
                serde_json::Value::String(s) => Some(s.clone()),
                _ => b
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// D7: whether a throttle-built side-call body (the advisory classifier) may
/// carry `thinking:{"type":"disabled"}` for `model`. Always-on models reject
/// ANY explicit thinking config, Haiku rejects the `thinking` parameter in
/// any form, and Sonnet 5.5 rejects `disabled` itself, so the field must be
/// omitted for all three. Bodies built through
/// this helper carry no effort, so the Opus 5 `disabled ≤ high` bound cannot
/// be violated.
pub fn side_call_thinking_disabled_allowed(model: &str) -> bool {
    let caps = model_caps(model);
    caps.supports_thinking_param
        && !caps.thinking_always_on
        && caps.between_tools_instead_of_disabled.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn longest_prefix_beats_generic_family_row() {
        // claude-opus-4-8 must resolve to the fast-capable row, not the
        // legacy claude-opus-4 row it also prefixes.
        assert!(model_caps("claude-opus-4-8").supports_fast);
        assert!(!model_caps("claude-opus-4-8").sampling_params_allowed);
        assert!(model_caps("claude-opus-4-6").sampling_params_allowed);
        // Dated variants resolve through the same prefix.
        assert!(model_caps("claude-opus-5-20260724").supports_fast);
        assert_eq!(
            model_caps("claude-opus-5-20260724").disabled_thinking_max_effort,
            Some(Effort::High)
        );
    }

    #[test]
    fn unknown_models_get_permissive_defaults() {
        for model in ["claude-opus-6", "claude-nova-1", "gpt-9", ""] {
            assert_eq!(
                model_caps(model),
                ModelCaps::PERMISSIVE,
                "{model} must be permissive"
            );
            // The sanitizer must not touch a body for an unrecognized model.
            let mut body = json!({
                "model": model,
                "thinking": {"type": "enabled", "budget_tokens": 1024},
                "temperature": 0.7,
                "speed": "fast",
            });
            let before = body.clone();
            assert!(!sanitize_body_for_model(model, &mut body));
            assert_eq!(body, before, "{model} body must pass through untouched");
        }
    }

    #[test]
    fn capability_cells_match_the_release_notes() {
        // (model, always_on, enabled_thinking, effort, fast, sampling)
        let cells = [
            ("claude-opus-5", false, false, true, true, false),
            ("claude-opus-4-8", false, false, true, true, false),
            ("claude-opus-4-7", false, false, true, false, false),
            ("claude-opus-4-6", false, true, true, false, true),
            ("claude-opus-4-5", false, true, true, false, true),
            ("claude-opus-4-1", false, true, true, false, true),
            ("claude-sonnet-5", false, false, true, false, false),
            ("claude-sonnet-4-6", false, true, true, false, true),
            ("claude-fable-5-2", true, false, true, true, false),
            ("claude-mythos-5-2", true, false, true, true, false),
            ("claude-fable-5-1", true, false, true, false, false),
            ("claude-fable-5", true, false, true, false, false),
            ("claude-mythos-5", true, false, true, false, false),
            (
                "claude-haiku-4-5-20251001",
                false,
                false,
                false,
                false,
                true,
            ),
            (
                "claude-3-5-haiku-20241022",
                false,
                false,
                false,
                false,
                true,
            ),
        ];
        for (model, always_on, enabled, effort, fast, sampling) in cells {
            let caps = model_caps(model);
            assert_eq!(caps.thinking_always_on, always_on, "{model} always_on");
            assert_eq!(
                caps.supports_enabled_thinking, enabled,
                "{model} enabled_thinking"
            );
            assert_eq!(caps.supports_effort, effort, "{model} effort");
            assert_eq!(caps.supports_fast, fast, "{model} fast");
            assert_eq!(caps.sampling_params_allowed, sampling, "{model} sampling");
        }
        // Only Opus 5 constrains disabled thinking by effort.
        assert_eq!(
            model_caps("claude-opus-5").disabled_thinking_max_effort,
            Some(Effort::High)
        );
        assert_eq!(
            model_caps("claude-opus-4-8").disabled_thinking_max_effort,
            None
        );
        // Thinking-on-by-default: Opus 5, Sonnet 5 (adaptive on omission per
        // the July 2026 release notes) and the always-on pair — NOT Opus
        // 4.7/4.8, which run thinking-off when the field is omitted.
        assert!(model_caps("claude-opus-5").thinking_on_by_default);
        assert!(model_caps("claude-fable-5-1").thinking_on_by_default);
        assert!(model_caps("claude-fable-5").thinking_on_by_default);
        assert!(model_caps("claude-sonnet-5").thinking_on_by_default);
        assert!(!model_caps("claude-opus-4-7").thinking_on_by_default);
        assert!(!model_caps("claude-opus-4-8").thinking_on_by_default);
        // The `thinking` parameter itself: rejected in any form on Haiku only.
        assert!(!model_caps("claude-haiku-4-5-20251001").supports_thinking_param);
        assert!(!model_caps("claude-3-5-haiku-20241022").supports_thinking_param);
        assert!(model_caps("claude-sonnet-4-6").supports_thinking_param);
        assert!(model_caps("claude-fable-5").supports_thinking_param);
        // Effort `xhigh` arrived with Opus 4.7; the ≤4.6 ladder tops out at
        // low/medium/high/max — and Opus 5 dropped `xhigh` again (upstream
        // 400s it; observed fleet-wide 2026-07-26..28).
        for model in [
            "claude-opus-4-6",
            "claude-sonnet-4-6",
            "claude-opus-4-1",
            "claude-opus-5",
            "claude-opus-5-20260724",
        ] {
            assert!(!model_caps(model).supports_xhigh_effort, "{model}");
        }
        for model in [
            "claude-opus-4-8",
            "claude-opus-4-7",
            "claude-sonnet-5",
            "claude-fable-5-1",
            "claude-fable-5",
        ] {
            assert!(model_caps(model).supports_xhigh_effort, "{model}");
        }
    }

    #[test]
    fn effort_ladder_orders_correctly() {
        assert!(Effort::parse("xhigh").unwrap() > Effort::High);
        assert!(Effort::parse("max").unwrap() > Effort::Xhigh);
        assert!(Effort::parse("high").unwrap() <= Effort::High);
        assert!(Effort::parse("bogus").is_none());
    }

    #[test]
    fn thinking_injection_plan_covers_every_override_model_cell() {
        // (model, mode, effective effort, expected injection)
        let cells: &[(&str, &str, Option<&str>, Option<&str>)] = &[
            // Opus 5: disabled at effort ≤ high injects; above high skips.
            ("claude-opus-5", "disabled", None, Some("disabled")),
            ("claude-opus-5", "disabled", Some("high"), Some("disabled")),
            ("claude-opus-5", "disabled", Some("xhigh"), None),
            ("claude-opus-5", "disabled", Some("max"), None),
            ("claude-opus-5", "adaptive", Some("max"), Some("adaptive")),
            // Opus 5.5 and Sonnet 5.5 (rows of their own from the provider's
            // page): thinking off is never injected; on Sonnet 5.5 adaptive is.
            ("claude-opus-5-5", "disabled", None, None),
            ("claude-opus-5-5", "adaptive", None, None),
            ("claude-sonnet-5-5", "disabled", None, None),
            ("claude-sonnet-5-5", "disabled", Some("low"), None),
            (
                "claude-sonnet-5-5",
                "adaptive",
                Some("max"),
                Some("adaptive"),
            ),
            // Fable/Mythos: never inject.
            ("claude-fable-5-1", "adaptive", None, None),
            ("claude-fable-5-1", "disabled", Some("xhigh"), None),
            ("claude-fable-5", "adaptive", None, None),
            ("claude-fable-5", "disabled", Some("xhigh"), None),
            ("claude-mythos-5", "disabled", None, None),
            // Haiku: the thinking parameter is rejected in any form — never
            // inject (the simple-model strip would only undo it).
            ("claude-haiku-4-5-20251001", "disabled", None, None),
            ("claude-haiku-4-5-20251001", "adaptive", None, None),
            // 4.7/4.8/sonnet-5: no disabled/effort constraint.
            (
                "claude-opus-4-8",
                "disabled",
                Some("xhigh"),
                Some("disabled"),
            ),
            ("claude-opus-4-7", "adaptive", None, Some("adaptive")),
            ("claude-sonnet-5", "disabled", Some("max"), Some("disabled")),
            // ≤4.6: everything passes.
            (
                "claude-opus-4-6",
                "disabled",
                Some("xhigh"),
                Some("disabled"),
            ),
            // Defensive: enabled downgrades to adaptive on 4.7+.
            ("claude-opus-5", "enabled", None, Some("adaptive")),
            ("claude-opus-4-6", "enabled", None, Some("enabled")),
            // Unknown model: permissive — inject whatever the operator set.
            ("claude-opus-6", "disabled", Some("max"), Some("disabled")),
        ];
        for (model, mode, effort, expected) in cells {
            let effort = effort.and_then(Effort::parse);
            let got = plan_thinking_injection(model, mode, effort);
            assert_eq!(
                got.as_deref(),
                *expected,
                "plan({model}, {mode}, {effort:?})"
            );
        }
    }

    #[test]
    fn effort_and_speed_injection_gates() {
        assert!(effort_injection_allowed("claude-opus-5"));
        assert!(effort_injection_allowed("claude-sonnet-4-6"));
        assert!(!effort_injection_allowed("claude-haiku-4-5-20251001"));
        assert!(speed_injection_allowed("claude-fable-5-2"));
        assert!(speed_injection_allowed("claude-mythos-5-2"));
        assert!(speed_injection_allowed("claude-opus-5"));
        assert!(speed_injection_allowed("claude-opus-4-8"));
        assert!(!speed_injection_allowed("claude-opus-4-7"));
        assert!(!speed_injection_allowed("claude-sonnet-5"));
        assert!(!speed_injection_allowed("claude-fable-5"));
        assert!(!speed_injection_allowed("claude-haiku-4-5-20251001"));
        // Unknown/future models stay permissive.
        assert!(speed_injection_allowed("claude-opus-6"));
    }

    #[test]
    fn sanitizer_resolves_opus5_disabled_thinking_against_high_effort() {
        // The D2 headline case: a client-sent thinking:{disabled} while the
        // body carries effort xhigh — drop the thinking (conflict resolves
        // first, against the asked-for effort), then the xhigh downgrade
        // lands too since Opus 5's ladder has no xhigh.
        let mut body = json!({
            "model": "claude-opus-5",
            "thinking": {"type": "disabled"},
            "output_config": {"effort": "xhigh"},
        });
        assert!(sanitize_body_for_model("claude-opus-5", &mut body));
        assert!(body.get("thinking").is_none(), "thinking must be dropped");
        assert_eq!(
            body["output_config"]["effort"], "high",
            "xhigh downgraded to high (Opus 5 rejects xhigh)"
        );

        // At effort ≤ high the pair is legal and passes through untouched.
        let mut ok = json!({
            "model": "claude-opus-5",
            "thinking": {"type": "disabled"},
            "output_config": {"effort": "high"},
        });
        assert!(!sanitize_body_for_model("claude-opus-5", &mut ok));
        assert_eq!(ok["thinking"]["type"], "disabled");

        // No explicit effort in the body: nothing proves a conflict, so the
        // disabled config is passed through (server default effort ≤ high).
        let mut bare = json!({
            "model": "claude-opus-5",
            "thinking": {"type": "disabled"},
        });
        assert!(!sanitize_body_for_model("claude-opus-5", &mut bare));
        assert_eq!(bare["thinking"]["type"], "disabled");
    }

    #[test]
    fn sanitizer_downgrades_xhigh_on_opus_5_both_spellings() {
        // The production 400 behind the fleet's broken autocompact
        // (2026-07-26..28): "This model does not support effort level
        // 'xhigh'. Supported levels: high, low, max, medium" on claude-opus-5.
        // Both effort spellings must downgrade so an xhigh-configured
        // session's every call — including its compaction side-call — stays
        // legal.
        let mut body = json!({
            "model": "claude-opus-5",
            "effort": "xhigh",
            "output_config": {"effort": "xhigh"},
        });
        assert!(sanitize_body_for_model("claude-opus-5", &mut body));
        assert_eq!(body["effort"], "high");
        assert_eq!(body["output_config"]["effort"], "high");

        // `max` stays: Opus 5's ladder is low/medium/high/max.
        let mut max = json!({"model": "claude-opus-5", "effort": "max"});
        assert!(!sanitize_body_for_model("claude-opus-5", &mut max));
        assert_eq!(max["effort"], "max");
    }

    #[test]
    fn sanitizer_downgrades_budget_tokens_thinking_on_4_7_plus() {
        for model in ["claude-opus-5", "claude-opus-4-7", "claude-sonnet-5"] {
            let mut body = json!({
                "model": model,
                "thinking": {"type": "enabled", "budget_tokens": 2048},
            });
            assert!(sanitize_body_for_model(model, &mut body), "{model}");
            assert_eq!(body["thinking"], json!({"type": "adaptive"}), "{model}");
        }
        // ≤4.6 keeps the legacy form.
        let mut legacy = json!({
            "model": "claude-opus-4-6",
            "thinking": {"type": "enabled", "budget_tokens": 2048},
        });
        assert!(!sanitize_body_for_model("claude-opus-4-6", &mut legacy));
        assert_eq!(legacy["thinking"]["budget_tokens"], 2048);
    }

    #[test]
    fn sanitizer_strips_non_adaptive_thinking_on_always_on_models() {
        for model in [
            "claude-fable-5-2",
            "claude-fable-5-1",
            "claude-fable-5",
            "claude-mythos-5-2",
            "claude-mythos-5",
        ] {
            for bad in [
                json!({"type": "disabled"}),
                json!({"type": "enabled", "budget_tokens": 512}),
                // A nominally-adaptive config smuggling budget_tokens is just
                // as illegal on always-on models — the type alone must not
                // grant it passage (the 4.7+ branch repairs the same shape).
                json!({"type": "adaptive", "budget_tokens": 1024}),
            ] {
                let mut body = json!({"model": model, "thinking": bad});
                assert!(sanitize_body_for_model(model, &mut body), "{model}");
                assert!(body.get("thinking").is_none(), "{model}");
            }
            // Adaptive is the one legal spelling — left alone.
            let mut ok = json!({"model": model, "thinking": {"type": "adaptive"}});
            assert!(!sanitize_body_for_model(model, &mut ok), "{model}");
            assert_eq!(ok["thinking"]["type"], "adaptive");
        }
    }

    /// VIBE-3155: Haiku 5.5 is its own row, not Haiku 4.5's, carrying the
    /// facts Anthropic's Claude API reference cites for it.
    #[test]
    fn haiku_5_5_has_its_own_row_with_adaptive_thinking_and_no_sampling() {
        assert_eq!(caps_row("claude-haiku-5-5"), Some(CapsRow::Haiku5));
        assert_eq!(caps_row("claude-haiku-5-5-20261001"), Some(CapsRow::Haiku5));
        assert_eq!(caps_row("claude-haiku-4-5-20251001"), Some(CapsRow::Haiku));
        let caps = model_caps("claude-haiku-5-5");
        assert!(caps.thinking_on_by_default && !caps.thinking_always_on);
        assert_eq!(
            caps.disabled_thinking_max_effort,
            Some(Effort::High),
            "thinking off is accepted at effort high or below"
        );
        assert!(caps.supports_thinking_param);
        assert!(
            !caps.supports_enabled_thinking,
            "the budget_tokens form returns 400"
        );
        assert!(
            !caps.sampling_params_allowed,
            "temperature/top_p/top_k return 400"
        );
        assert!(caps.supports_effort && caps.supports_xhigh_effort);
        assert!(!caps.supports_fast);
        assert!(caps.supports_system_role_messages);
        assert_eq!(
            effort_ladder(CapsRow::Haiku5),
            Some(
                &[
                    Effort::Low,
                    Effort::Medium,
                    Effort::High,
                    Effort::Xhigh,
                    Effort::Max
                ][..]
            ),
            "effort runs from low through max"
        );
    }

    /// All five levels, as the provider's effort page lists them.
    const FIVE_LEVELS: &[Effort] = &[
        Effort::Low,
        Effort::Medium,
        Effort::High,
        Effort::Xhigh,
        Effort::Max,
    ];

    /// MODEL-CAPS-FROM-PAGE. Claude Opus 5.5, as the provider's pages say on
    /// 2026-11-25: the thinking page's table reads "400 error" for
    /// `"disabled"`, for `"between_tools"` and for `"enabled"`, and "Claude
    /// Fable 5.2, ..., Claude Opus 5.5, and Claude Mythos Preview reject
    /// `thinking: {type: "disabled"}`"; the effort page reads "Claude Opus
    /// 5.5 supports all five effort levels". Before this row the id took the
    /// Opus 5 row by longest prefix: thinking off forwarded at effort high or
    /// below, and `xhigh` lowered to `high`.
    #[test]
    fn opus_5_5_keeps_its_thinking_on_and_takes_all_five_effort_levels() {
        const MODEL: &str = "claude-opus-5-5";
        let caps = model_caps(MODEL);
        assert!(caps.thinking_always_on, "thinking cannot be turned off");
        assert_eq!(caps.disabled_thinking_max_effort, None);
        assert!(caps.supports_effort && caps.supports_xhigh_effort);
        assert!(caps.supports_fast, "the pricing page lists its fast rate");
        assert!(!caps.sampling_params_allowed && !caps.supports_enabled_thinking);
        assert!(caps.supports_system_role_messages);
        assert_eq!(caps_row(MODEL).and_then(effort_ladder), Some(FIVE_LEVELS));
        assert!(!side_call_thinking_disabled_allowed(MODEL));

        // Thinking off is a 400 at every effort level: the sanitizer removes
        // it and the call goes on with the model's own adaptive thinking.
        for effort in ["low", "high", "max"] {
            let mut body = json!({
                "model": MODEL,
                "thinking": {"type": "disabled"},
                "output_config": {"effort": effort},
            });
            assert!(sanitize_body_for_model(MODEL, &mut body), "{effort}");
            assert!(body.get("thinking").is_none(), "{effort}");
            assert_eq!(body["output_config"]["effort"], effort);
        }
        // `xhigh` is a level of this model: it is not lowered.
        let mut xhigh = json!({"model": MODEL, "output_config": {"effort": "xhigh"}});
        assert!(!sanitize_body_for_model(MODEL, &mut xhigh));
        assert_eq!(xhigh["output_config"]["effort"], "xhigh");

        // The control: Claude Opus 5 itself keeps its own row.
        assert_eq!(caps_row("claude-opus-5"), Some(CapsRow::Opus5));
        assert!(!model_caps("claude-opus-5").thinking_always_on);
        assert!(!model_caps("claude-opus-5").supports_xhigh_effort);
    }

    /// MODEL-CAPS-FROM-PAGE. Claude Sonnet 5.5, as the provider's pages say
    /// on 2026-11-25: "Claude Sonnet 5.5 also has thinking on by default, and
    /// it rejects `thinking: {type: "disabled"}` with a 400 error. To turn
    /// off up-front thinking, send `thinking: {type: "between_tools"}`
    /// instead. It's the lowest thinking setting on Claude Sonnet 5.5, and
    /// it's accepted at effort `high` or below."; "At `xhigh` or `max` it
    /// returns a 400 error"; "Claude Sonnet 5.5 supports all five effort
    /// levels". Before this row the id took the Sonnet 5 row by longest
    /// prefix: thinking off forwarded.
    #[test]
    fn sonnet_5_5_rejects_thinking_off_and_takes_between_tools_at_high_or_below() {
        const MODEL: &str = "claude-sonnet-5-5";
        let caps = model_caps(MODEL);
        assert!(caps.thinking_on_by_default);
        assert!(
            !caps.thinking_always_on,
            "`between_tools` is a legal thinking setting beside adaptive"
        );
        assert!(caps.supports_effort && caps.supports_xhigh_effort);
        assert!(!caps.supports_fast && !caps.sampling_params_allowed);
        assert_eq!(caps_row(MODEL).and_then(effort_ladder), Some(FIVE_LEVELS));
        assert!(!side_call_thinking_disabled_allowed(MODEL));

        // Thinking off is a 400: removed, with or without an effort.
        for effort in [None, Some("low"), Some("max")] {
            let mut body = json!({"model": MODEL, "thinking": {"type": "disabled"}});
            if let Some(effort) = effort {
                body["output_config"] = json!({"effort": effort});
            }
            assert!(sanitize_body_for_model(MODEL, &mut body), "{effort:?}");
            assert!(body.get("thinking").is_none(), "{effort:?}");
        }
        // `between_tools` is forwarded as sent at effort high or below, and
        // with no effort in the body (the model's default is high).
        for effort in [None, Some("low"), Some("high")] {
            let mut body = json!({"model": MODEL, "thinking": {"type": "between_tools"}});
            if let Some(effort) = effort {
                body["output_config"] = json!({"effort": effort});
            }
            assert!(!sanitize_body_for_model(MODEL, &mut body), "{effort:?}");
            assert_eq!(body["thinking"]["type"], "between_tools", "{effort:?}");
        }
        // Above high it is a 400: the thinking setting is removed and the
        // effort the caller asked for stays.
        for effort in ["xhigh", "max"] {
            let mut body = json!({
                "model": MODEL,
                "thinking": {"type": "between_tools"},
                "output_config": {"effort": effort},
            });
            assert!(sanitize_body_for_model(MODEL, &mut body), "{effort}");
            assert!(body.get("thinking").is_none(), "{effort}");
            assert_eq!(body["output_config"]["effort"], effort);
        }

        // The control: Claude Sonnet 5 itself still forwards thinking off.
        let mut sonnet5 = json!({"model": "claude-sonnet-5", "thinking": {"type": "disabled"}});
        assert!(!sanitize_body_for_model("claude-sonnet-5", &mut sonnet5));
        assert_eq!(sonnet5["thinking"]["type"], "disabled");
        assert!(side_call_thinking_disabled_allowed("claude-sonnet-5"));
    }

    /// MODEL-CAPS-FROM-PAGE. The effort page on 2026-11-25: "Claude Fable 5.2
    /// supports all five effort levels.", "The same recommendations apply to
    /// Claude Mythos 5.2.", and its level table names both models for `xhigh`
    /// and for `max`. The control: the older rows of the family stay uncited.
    #[test]
    fn fable_5_2_and_mythos_5_2_cite_all_five_effort_levels() {
        for model in ["claude-fable-5-2", "claude-mythos-5-2"] {
            assert_eq!(
                caps_row(model).and_then(effort_ladder),
                Some(FIVE_LEVELS),
                "{model}"
            );
        }
        for model in ["claude-fable-5-1", "claude-fable-5", "claude-mythos-5"] {
            assert_eq!(caps_row(model).and_then(effort_ladder), None, "{model}");
        }
    }

    #[test]
    fn sanitizer_strips_thinking_entirely_for_haiku() {
        // Haiku rejects the thinking parameter in ANY form — the final-word
        // sanitizer must not depend on the simple-model strip running first.
        for bad in [
            json!({"type": "adaptive"}),
            json!({"type": "disabled"}),
            json!({"type": "enabled", "budget_tokens": 512}),
        ] {
            let mut body = json!({"model": "claude-haiku-4-5-20251001", "thinking": bad});
            assert!(sanitize_body_for_model(
                "claude-haiku-4-5-20251001",
                &mut body
            ));
            assert!(body.get("thinking").is_none());
        }
    }

    #[test]
    fn sanitizer_downgrades_xhigh_effort_where_the_ladder_predates_it() {
        // ≤4.6 models 400 on xhigh (arrived with Opus 4.7): the fallback
        // rewrite onto sonnet-4-6 must not carry Claude Code's default effort.
        for model in ["claude-sonnet-4-6", "claude-opus-4-6"] {
            let mut body = json!({
                "model": model,
                "output_config": {"effort": "xhigh"},
            });
            assert!(sanitize_body_for_model(model, &mut body), "{model}");
            assert_eq!(body["output_config"]["effort"], "high", "{model}");

            // The legacy top-level spelling downgrades too.
            let mut legacy = json!({"model": model, "effort": "xhigh"});
            assert!(sanitize_body_for_model(model, &mut legacy), "{model}");
            assert_eq!(legacy["effort"], "high", "{model}");

            // max IS on the ≤4.6 ladder — never touched.
            let mut max = json!({"model": model, "output_config": {"effort": "max"}});
            assert!(!sanitize_body_for_model(model, &mut max), "{model}");
            assert_eq!(max["output_config"]["effort"], "max", "{model}");
        }
        // xhigh-capable models pass through untouched (Opus 5 is NOT one:
        // its ladder dropped xhigh — see sanitizer_downgrades_xhigh_on_opus_5).
        for model in ["claude-opus-4-7", "claude-opus-4-8", "claude-sonnet-5"] {
            let mut body = json!({"model": model, "output_config": {"effort": "xhigh"}});
            assert!(!sanitize_body_for_model(model, &mut body), "{model}");
            assert_eq!(body["output_config"]["effort"], "xhigh", "{model}");
        }
    }

    #[test]
    fn sanitizer_strips_sampling_params_on_4_7_plus_only() {
        for model in [
            "claude-opus-5",
            "claude-opus-4-8",
            "claude-opus-4-7",
            "claude-sonnet-5",
            "claude-fable-5-1",
            "claude-fable-5",
        ] {
            let mut body = json!({
                "model": model,
                "temperature": 0.5,
                "top_p": 0.9,
                "top_k": 40,
            });
            assert!(sanitize_body_for_model(model, &mut body), "{model}");
            for key in ["temperature", "top_p", "top_k"] {
                assert!(body.get(key).is_none(), "{model} {key}");
            }
        }
        let mut legacy = json!({"model": "claude-sonnet-4-6", "temperature": 0.5});
        assert!(!sanitize_body_for_model("claude-sonnet-4-6", &mut legacy));
        assert_eq!(legacy["temperature"], 0.5);
    }

    #[test]
    fn sanitizer_strips_speed_where_fast_is_unsupported() {
        for model in [
            "claude-opus-4-7",
            "claude-sonnet-5",
            "claude-sonnet-4-6",
            "claude-fable-5-1",
            "claude-fable-5",
            "claude-haiku-4-5-20251001",
        ] {
            let mut body = json!({"model": model, "speed": "fast"});
            assert!(sanitize_body_for_model(model, &mut body), "{model}");
            assert!(body.get("speed").is_none(), "{model}");
        }
        // Mythos 5.2 keeps `speed`: its fast mode is published (pricing page
        // retrieved 2026-11-13), so the sanitizer forwards it like Fable 5.2.
        for model in [
            "claude-fable-5-2",
            "claude-mythos-5-2",
            "claude-opus-5",
            "claude-opus-4-8",
            "claude-opus-6",
        ] {
            let mut body = json!({"model": model, "speed": "fast"});
            assert!(!sanitize_body_for_model(model, &mut body), "{model}");
            assert_eq!(body["speed"], "fast", "{model}");
        }
    }

    #[test]
    fn sanitizer_strips_effort_for_haiku() {
        let mut body = json!({
            "model": "claude-haiku-4-5-20251001",
            "output_config": {"effort": "high"},
            "effort": "high",
        });
        assert!(sanitize_body_for_model(
            "claude-haiku-4-5-20251001",
            &mut body
        ));
        assert!(body.get("effort").is_none());
        assert!(body.get("output_config").is_none(), "empty oc removed");
    }

    #[test]
    fn side_call_thinking_gate_omits_always_on_and_no_thinking_models() {
        assert!(side_call_thinking_disabled_allowed("claude-sonnet-5"));
        assert!(side_call_thinking_disabled_allowed("claude-opus-5"));
        assert!(!side_call_thinking_disabled_allowed("claude-fable-5-1"));
        assert!(!side_call_thinking_disabled_allowed("claude-fable-5"));
        assert!(!side_call_thinking_disabled_allowed("claude-mythos-5"));
        // Haiku rejects the thinking parameter in ANY form (D7: an operator
        // pointing classifier.model at Haiku must not 400 every advisory
        // call and trip the classifier circuit).
        assert!(!side_call_thinking_disabled_allowed(
            "claude-haiku-4-5-20251001"
        ));
        assert!(!side_call_thinking_disabled_allowed(
            "claude-3-5-haiku-20241022"
        ));
    }

    // Helper: the exact shape Claude Code sends to an Opus model — a top-level
    // `system` plus a mid-conversation `role:"system"` message — that the
    // opus→sonnet-4-6 fallback must not 400 on.
    fn body_with_mid_conversation_system() -> serde_json::Value {
        json!({
            "system": "You are a subagent.",
            "messages": [
                {"role": "user", "content": "hi"},
                {"role": "system", "content": "Reminder: stay on task."},
                {"role": "assistant", "content": "ok"}
            ]
        })
    }

    fn roles(body: &serde_json::Value) -> Vec<String> {
        body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["role"].as_str().map(str::to_owned))
            .collect()
    }

    #[test]
    fn fallback_target_folds_mid_conversation_system_into_top_level() {
        // Drives the SAME sanitizer the fallback path calls
        // (proxy.rs:11311 `sanitize_body_for_model(fb, ...)`). Both cheaper
        // fallback targets must fold the system role away.
        for model in ["claude-sonnet-4-6", "claude-haiku-4-5-20251001"] {
            let mut body = body_with_mid_conversation_system();
            assert!(
                sanitize_body_for_model(model, &mut body),
                "{model}: folding a system-role message must report a change"
            );
            assert_eq!(
                roles(&body),
                ["user", "assistant"],
                "{model}: no system role may survive in messages[]"
            );
            let system = body["system"].as_str().unwrap();
            assert!(system.contains("You are a subagent."), "{model}: base kept");
            assert!(
                system.contains("Reminder: stay on task."),
                "{model}: folded instruction preserved"
            );
        }
    }

    #[test]
    fn supporting_models_keep_mid_conversation_system_untouched() {
        // Sabotage / negative control: the SAME body served on a model that
        // supports mid-conversation system messages must pass through UNFOLDED.
        // If the fold were unconditional, this goes red — proving the fold is
        // gated on the capability, not applied to every request.
        for model in ["claude-opus-5-5", "claude-opus-5", "claude-opus-4-8"] {
            let mut body = body_with_mid_conversation_system();
            sanitize_body_for_model(model, &mut body);
            assert_eq!(
                roles(&body),
                ["user", "system", "assistant"],
                "{model} supports mid-conversation system; it must not be folded"
            );
            assert_eq!(
                body["system"].as_str().unwrap(),
                "You are a subagent.",
                "{model}: the top-level system must be unchanged"
            );
        }
    }

    #[test]
    fn fold_creates_top_level_system_when_absent_and_reads_block_content() {
        // No top-level system, and the mid-conversation system carries content
        // blocks (the cached shape). The fold synthesizes a legal top-level
        // system for the fallback target.
        let mut body = json!({
            "messages": [
                {"role": "system", "content": [{"type": "text", "text": "Be terse."}]},
                {"role": "user", "content": "hi"}
            ]
        });
        assert!(sanitize_body_for_model("claude-sonnet-4-6", &mut body));
        assert!(roles(&body).iter().all(|r| r != "system"));
        assert_eq!(body["system"].as_str().unwrap(), "Be terse.");
    }

    #[test]
    fn fold_appends_to_array_system_and_preserves_cache_breakpoint() {
        // Existing top-level system is an array of blocks (Claude Code's cached
        // form). The folded instruction appends as a new text block, leaving the
        // earlier cached block and its cache_control in place.
        let mut body = json!({
            "system": [
                {"type": "text", "text": "Base prompt.", "cache_control": {"type": "ephemeral"}}
            ],
            "messages": [
                {"role": "system", "content": "Extra rule."},
                {"role": "user", "content": "hi"}
            ]
        });
        assert!(sanitize_body_for_model("claude-sonnet-4-6", &mut body));
        let blocks = body["system"].as_array().unwrap();
        assert_eq!(
            blocks.len(),
            2,
            "existing block kept, folded block appended"
        );
        assert_eq!(blocks[0]["text"], "Base prompt.");
        assert!(
            blocks[0]["cache_control"].is_object(),
            "cached prefix breakpoint preserved"
        );
        assert_eq!(blocks[1]["text"], "Extra rule.");
    }

    #[test]
    fn fold_does_not_fire_without_a_system_role_message() {
        // A normal request to a fallback target (no system-role messages) is not
        // mutated by the fold — the one change that would flip this is the fold
        // firing on a body it must ignore.
        let mut body = json!({
            "system": "s",
            "messages": [{"role": "user", "content": "hi"}]
        });
        let before = body.clone();
        sanitize_body_for_model("claude-sonnet-4-6", &mut body);
        assert_eq!(body["messages"], before["messages"]);
        assert_eq!(body["system"], before["system"]);
    }

    #[test]
    fn mid_conversation_system_capability_matches_generation() {
        // The new capability column, pinned both ways so it cannot silently drift.
        for model in [
            "claude-opus-4-8",
            "claude-opus-5",
            "claude-opus-5-5",
            "claude-opus-5-20260724",
            "claude-sonnet-5",
            "claude-fable-5-1",
            "claude-mythos-5",
            "claude-opus-6", // unknown → permissive → assume supported
        ] {
            assert!(
                model_caps(model).supports_system_role_messages,
                "{model} must be treated as supporting mid-conversation system"
            );
        }
        for model in [
            "claude-opus-4-7",
            "claude-opus-4-6",
            "claude-sonnet-4-6",
            "claude-haiku-4-5-20251001",
            "claude-3-5-haiku-20241022",
        ] {
            assert!(
                !model_caps(model).supports_system_role_messages,
                "{model} predates Opus 4.8 and must fold a system role in messages[]"
            );
        }
    }

    #[test]
    fn every_table_row_is_named_by_caps_row() {
        // Exhaustive, no wildcard: a row added to `caps_rows!` adds its variant,
        // which fails to compile here (and in every other match over CapsRow)
        // until it names its prefix. A variant cannot be declared without its
        // TABLE row: both come from the one list.
        fn named(row: CapsRow) -> &'static str {
            match row {
                CapsRow::Opus5_5 => "claude-opus-5-5",
                CapsRow::Opus5 => "claude-opus-5",
                CapsRow::Opus4_8 => "claude-opus-4-8",
                CapsRow::Opus4_7 => "claude-opus-4-7",
                CapsRow::Opus4 => "claude-opus-4",
                CapsRow::Sonnet5_5 => "claude-sonnet-5-5",
                CapsRow::Sonnet5 => "claude-sonnet-5",
                CapsRow::Sonnet4 => "claude-sonnet-4",
                CapsRow::Fable5_2 => "claude-fable-5-2",
                CapsRow::Mythos5_2 => "claude-mythos-5-2",
                CapsRow::Fable5_1 => "claude-fable-5-1",
                CapsRow::Fable5 => "claude-fable-5",
                CapsRow::Mythos5 => "claude-mythos-5",
                CapsRow::Haiku5 => "claude-haiku-5",
                CapsRow::Haiku => "claude-haiku",
                CapsRow::Claude3_5Haiku => "claude-3-5-haiku",
                CapsRow::Claude3Haiku => "claude-3-haiku",
                CapsRow::Claude3 => "claude-3",
            }
        }
        let mut keys = std::collections::HashSet::new();
        let mut prefixes = std::collections::HashSet::new();
        for (row, prefix, caps) in TABLE {
            assert!(keys.insert(*row), "{row:?} keys exactly one TABLE row");
            assert!(prefixes.insert(*prefix), "{prefix} is one row's prefix");
            assert_eq!(*prefix, named(*row), "{row:?} names its own prefix");
            // A row's own prefix resolves to that row and its cells.
            assert_eq!(caps_row(prefix), Some(*row), "{prefix}");
            assert_eq!(model_caps(prefix), *caps, "{prefix}");
        }
        // Longest prefix: specific rows beat their family row.
        assert_eq!(caps_row("claude-opus-4-8-20260101"), Some(CapsRow::Opus4_8));
        assert_eq!(caps_row("claude-opus-4-6"), Some(CapsRow::Opus4));
        assert_eq!(caps_row("claude-opus-5-5"), Some(CapsRow::Opus5_5));
        assert_eq!(caps_row("claude-opus-5-20260724"), Some(CapsRow::Opus5));
        assert_eq!(caps_row("claude-sonnet-5-5"), Some(CapsRow::Sonnet5_5));
        assert_eq!(caps_row("claude-sonnet-5-20260701"), Some(CapsRow::Sonnet5));
        assert_eq!(caps_row("claude-mythos-5-1"), Some(CapsRow::Mythos5));
        assert_eq!(caps_row("claude-mythos-5-2"), Some(CapsRow::Mythos5_2));
        assert_eq!(caps_row("claude-fable-5-2"), Some(CapsRow::Fable5_2));
        assert_eq!(
            caps_row("claude-3-5-haiku-20241022"),
            Some(CapsRow::Claude3_5Haiku)
        );
        assert_eq!(caps_row("claude-3-opus-20240229"), Some(CapsRow::Claude3));
        // The permissive default is no row.
        for model in ["claude-opus-6", "claude-nova-1", "gpt-9", ""] {
            assert_eq!(caps_row(model), None, "{model}");
        }
    }

    #[test]
    fn row_caps_agree_with_the_table() {
        for (row, prefix, caps) in TABLE {
            assert_eq!(row_caps(*row), *caps, "{prefix}");
        }
    }

    #[test]
    fn model_caps_version_is_dated() {
        // Not empty, and a calendar date: YYYY-MM-DD.
        let parts: Vec<&str> = MODEL_CAPS_VERSION.split('-').collect();
        assert_eq!(parts.len(), 3, "{MODEL_CAPS_VERSION} is YYYY-MM-DD");
        for (part, width) in parts.iter().zip([4, 2, 2]) {
            assert!(
                part.len() == width && part.bytes().all(|b| b.is_ascii_digit()),
                "{MODEL_CAPS_VERSION} is YYYY-MM-DD"
            );
        }
        let [year, month, day] = [0, 1, 2].map(|i| parts[i].parse::<u32>().unwrap());
        // Not earlier than the move that introduced the constant.
        assert!(year >= 2026, "{MODEL_CAPS_VERSION}");
        assert!((1..=12).contains(&month), "{MODEL_CAPS_VERSION}");
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        assert!((1..=days).contains(&day), "{MODEL_CAPS_VERSION}");
    }

    #[test]
    fn effort_ladder_cells_agree_with_the_capability_cells() {
        for (row, prefix, caps) in TABLE {
            match effort_ladder(*row) {
                Some(ladder) => {
                    assert_eq!(ladder.is_empty(), !caps.supports_effort, "{prefix}");
                    assert_eq!(
                        ladder.contains(&Effort::Xhigh),
                        caps.supports_xhigh_effort,
                        "{prefix}"
                    );
                    assert!(ladder.windows(2).all(|w| w[0] < w[1]), "{prefix} in order");
                }
                // Uncited only where the table states xhigh but not the
                // complete ladder.
                None => assert!(
                    caps.supports_effort && caps.supports_xhigh_effort,
                    "{prefix}"
                ),
            }
            // No forced-tool-choice cell is cited yet (BEY-7378).
            assert_eq!(forced_tool_choice_allowed(*row), None, "{prefix}");
        }
        // The measured Opus 5 ladder: xhigh rejected upstream, max kept.
        assert_eq!(
            effort_ladder(CapsRow::Opus5),
            Some(&[Effort::Low, Effort::Medium, Effort::High, Effort::Max][..])
        );
    }
}
