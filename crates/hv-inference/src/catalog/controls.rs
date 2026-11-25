//! The `ModelControls` builder (BEY-7522 wave 1 PR 2b, BEY-7585): what each
//! row of the Claude capability table takes, as the hv-contracts inference
//! port's catalogue entry declares it ([`ModelControls`]).
//!
//! Every cell is cited or absent. A control is in
//! [`ModelControls::supported`] only when [`control_cell`] names the row's
//! cell in [`anthropic_caps`](super::anthropic_caps) or a line of the provider
//! corpus, the Anthropic Messages API reference
//! ([`MESSAGES_API_REFERENCE`], read on [`MESSAGES_API_REFERENCE_READ`]). A
//! cell neither source states is [`Cell::Uncited`]: absent from the entry,
//! so the engine strips the control as `catalogue_unknown`, and never
//! guessed. The model-intelligence lane (BEY-7378) fills it with a citation;
//! [`uncited_controls`] lists them per row.
//!
//! | Control | Cell |
//! |---|---|
//! | `effort` | taken where [`effort_ladder`] cites the row's ladder; refused where `supports_effort` is false; uncited where the ladder is `None` |
//! | `thinking_budget` | taken where `supports_enabled_thinking` holds (range: the API reference's "Must be ≥1024 and less than `max_tokens`"); refused where the row rejects thinking, keeps it always on, or removed the `budget_tokens` form |
//! | `temperature_milli`, `top_p_milli`, `top_k` | taken where `sampling_params_allowed` holds, refused where it does not; no range is cited (the API reference read on 2026-11-08 lists none of the three) |
//! | `max_output_tokens` | taken on every row: the API reference's `max_tokens`, "minimum: 0"; the maximum is the catalogue's output limit |
//! | `stop` | taken on every row: the API reference's `stop_sequences`, with no model restriction |
//! | `parallel_tool_calls` | taken on every row: the API reference's `tool_choice` `auto` member `disable_parallel_tool_use` ("If set to `true`, the model will output at most one tool use") |
//! | `tool_choice` | taken only where [`forced_tool_choice_allowed`] is `Some(true)`: the port's choice carries the forced modes; uncited on every row today |
//! | `family_options` | taken where `supports_fast` holds: one option, `speed`, choice `fast`; the daemon adds the fast-mode beta ([`FAST_MODE_BETA`](super::anthropic_caps::FAST_MODE_BETA)) itself |
//! | `reasoning_summary`, `verbosity`, `response_format`, `service_tier`, `betas` | uncited on every row |
//!
//! Reasoning forms: `opaque` wherever the row takes the `thinking`
//! parameter (a thinking block with its signature is opaque on the port);
//! `readable` and `summary` are uncited. Effort levels: the row's cited
//! ladder, lowest first, with the highest marked `family_max`, the level the
//! port's `hyperthink` asks for.
//!
//! [`model_controls`] builds an entry and then holds it to the table with
//! [`check_controls`], so an entry that contradicts its row (Haiku claiming
//! thinking, a guessed ladder, a sampling range nobody cites) is refused,
//! never served. A row's cells come from [`row_caps`], which the table's
//! one row list generates with the table itself, and [`row_cells`] matches
//! exhaustively over [`CapsRow`], so a new row fails to compile here until
//! its provenance is named.

use std::fmt;

use hv_contracts::ident::{BoundedVec, Id, Name};
use hv_contracts::model::{ReasoningForm, WireEnum};
use hv_contracts::ports::inference::{
    CatalogSource, CatalogSourceKind, Control, ControlRange, ControlRanges, Effort as PortEffort,
    EffortLevel, FamilyOptionSpec, ModelControls, OptionKind,
};

use super::anthropic_caps::{
    effort_ladder, forced_tool_choice_allowed, row_caps, CapsRow, Effort, ModelCaps,
    MODEL_CAPS_VERSION,
};

/// The provider corpus the builder cites: the Anthropic Messages API
/// reference, `POST /v1/messages` request body.
pub const MESSAGES_API_REFERENCE: &str = "https://platform.claude.com/docs/en/api/messages";

/// When [`MESSAGES_API_REFERENCE`] was read for the cells that cite it.
pub const MESSAGES_API_REFERENCE_READ: &str = "2026-11-08";

/// The smallest `thinking.budget_tokens`: the API reference's "Must be ≥1024
/// and less than `max_tokens`" (`ThinkingConfigEnabled.budget_tokens`,
/// "minimum: 1024").
pub const THINKING_BUDGET_MIN_TOKENS: u64 = 1024;

/// The smallest `max_tokens`: the API reference's "minimum: 0" (`0`
/// populates the prompt cache without generating a response).
pub const MAX_TOKENS_MIN: u64 = 0;

/// The one family option the table cites: top-level `speed`.
pub const SPEED_OPTION: &str = "speed";

/// The one `speed` value the table cites.
pub const SPEED_FAST: &str = "fast";

/// The catalogue's limits for one model, and where they come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogLimits<'a> {
    /// The output limit, in tokens: the catalogue's `limits.output`, the
    /// largest `max_tokens` the model takes.
    pub output_tokens: u64,
    /// Where the limit was read.
    pub source: LimitsSource<'a>,
}

/// Where a model's limits were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitsSource<'a> {
    /// The daemon's inventory: the bundled models.dev metadata at its pin,
    /// narrowed by whatever a discovery arm read.
    Inventory {
        /// The metadata pin's revision: 64 lowercase hex digits.
        metadata_revision: &'a str,
        /// When the metadata was read: `YYYY-MM-DD`.
        retrieved_at: &'a str,
    },
    /// A discovery arm alone: the bundled metadata has no row for the id.
    Discovery,
    /// An operator's `[[model_catalog.models]]` declaration.
    Declaration,
}

/// What the builder can say about one control on one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cell {
    /// The row takes it; the citation.
    Taken(&'static str),
    /// The row rejects it, or the daemon removes it; the citation.
    Refused(&'static str),
    /// Neither source states it: absent from the entry, never guessed
    /// (BEY-7378).
    Uncited,
}

const EFFORT_LADDER: &str = "anthropic_caps::effort_ladder: the row's cited ladder";
const EFFORT_REJECTED: &str = "anthropic_caps supports_effort = false: the upstream rejects output_config.effort (the HAIKU note); sanitize_body_for_model strips it";
const EFFORT_EMPTY_LADDER: &str = "anthropic_caps::effort_ladder: an empty ladder";
const THINKING_REJECTED: &str = "anthropic_caps supports_thinking_param = false: the thinking parameter is rejected in any form";
const THINKING_ALWAYS_ON: &str =
    "anthropic_caps thinking_always_on: only adaptive is legal, and a budget_tokens rider is a 400";
const BUDGET_FORM_REMOVED: &str = "anthropic_caps supports_enabled_thinking = false: the enabled/budget_tokens form was removed on every 4.7+ model";
const BUDGET_TAKEN: &str = "anthropic_caps supports_enabled_thinking; Messages API reference ThinkingConfigEnabled.budget_tokens: \"Must be ≥1024 and less than max_tokens\"";
const SAMPLING_TAKEN: &str =
    "anthropic_caps sampling_params_allowed: accepts temperature/top_p/top_k (pre-4.7 models)";
const SAMPLING_REFUSED: &str = "anthropic_caps sampling_params_allowed = false: sanitize_body_for_model strips temperature/top_p/top_k";
const MAX_TOKENS_TAKEN: &str = "Messages API reference max_tokens: \"The maximum number of tokens to generate before stopping\", \"minimum: 0\"; the maximum is the catalogue's limits.output";
const STOP_TAKEN: &str = "Messages API reference stop_sequences: \"Custom text sequences that will cause the model to stop generating\"";
const PARALLEL_TAKEN: &str = "Messages API reference tool_choice auto, disable_parallel_tool_use: \"If set to true, the model will output at most one tool use\"";
const FORCED_TOOL_CHOICE_TAKEN: &str = "anthropic_caps::forced_tool_choice_allowed = Some(true)";
const FORCED_TOOL_CHOICE_REFUSED: &str = "anthropic_caps::forced_tool_choice_allowed = Some(false): the port's tool_choice carries the forced modes the row rejects";
const SPEED_TAKEN: &str = "anthropic_caps supports_fast: top-level speed \"fast\" with FAST_MODE_BETA (Opus 5.5, Opus 5, Opus 4.8, Fable 5.2 and Mythos 5.2)";

/// The cell of `control` on a row whose capability cells are `caps`. Reads
/// the row's data cells ([`effort_ladder`], [`forced_tool_choice_allowed`])
/// by `row`.
fn cell(row: CapsRow, caps: ModelCaps, control: Control) -> Cell {
    match control {
        Control::Effort => match (caps.supports_effort, effort_ladder(row)) {
            (false, _) => Cell::Refused(EFFORT_REJECTED),
            (true, Some([])) => Cell::Refused(EFFORT_EMPTY_LADDER),
            (true, Some(_)) => Cell::Taken(EFFORT_LADDER),
            (true, None) => Cell::Uncited,
        },
        Control::ThinkingBudget => {
            if !caps.supports_thinking_param {
                Cell::Refused(THINKING_REJECTED)
            } else if caps.thinking_always_on {
                Cell::Refused(THINKING_ALWAYS_ON)
            } else if !caps.supports_enabled_thinking {
                Cell::Refused(BUDGET_FORM_REMOVED)
            } else {
                Cell::Taken(BUDGET_TAKEN)
            }
        }
        Control::TemperatureMilli | Control::TopPMilli | Control::TopK => {
            if caps.sampling_params_allowed {
                Cell::Taken(SAMPLING_TAKEN)
            } else {
                Cell::Refused(SAMPLING_REFUSED)
            }
        }
        Control::MaxOutputTokens => Cell::Taken(MAX_TOKENS_TAKEN),
        Control::Stop => Cell::Taken(STOP_TAKEN),
        Control::ParallelToolCalls => Cell::Taken(PARALLEL_TAKEN),
        Control::ToolChoice => match forced_tool_choice_allowed(row) {
            Some(true) => Cell::Taken(FORCED_TOOL_CHOICE_TAKEN),
            Some(false) => Cell::Refused(FORCED_TOOL_CHOICE_REFUSED),
            None => Cell::Uncited,
        },
        Control::FamilyOptions => {
            if caps.supports_fast {
                Cell::Taken(SPEED_TAKEN)
            } else {
                Cell::Uncited
            }
        }
        Control::ReasoningSummary
        | Control::Verbosity
        | Control::ResponseFormat
        | Control::ServiceTier
        | Control::Betas => Cell::Uncited,
    }
}

/// The cell of `control` on `row`, from the table's cells for that row.
pub fn control_cell(row: CapsRow, control: Control) -> Cell {
    cell(row, row_caps(row), control)
}

/// The controls `row` neither takes nor refuses with a citation: absent from
/// its entry, listed for the model-intelligence lane (BEY-7378). In
/// [`Control`] order.
pub fn uncited_controls(row: CapsRow) -> Vec<Control> {
    Control::ALL
        .iter()
        .copied()
        .filter(|control| control_cell(row, *control) == Cell::Uncited)
        .collect()
}

/// The capability-table const each row's cells come from, the note in
/// `anthropic_caps.rs` its citations point at. An exhaustive `match`: a new
/// [`CapsRow`] fails to compile here until its provenance is named.
pub const fn row_cells(row: CapsRow) -> &'static str {
    match row {
        CapsRow::Opus5_5 => "OPUS_5_5",
        CapsRow::Opus5 => "OPUS_5",
        CapsRow::Opus4_8 => "OPUS_4_8",
        CapsRow::Opus4_7 => "GEN_4_7",
        CapsRow::Opus4 | CapsRow::Sonnet4 | CapsRow::Claude3 => "LEGACY_4_6",
        CapsRow::Sonnet5_5 => "SONNET_5_5",
        CapsRow::Sonnet5 => "SONNET_5",
        CapsRow::Fable5_2 => "FABLE_5_2",
        CapsRow::Mythos5_2 => "MYTHOS_5_2",
        CapsRow::Fable5_1 | CapsRow::Fable5 | CapsRow::Mythos5 => "ALWAYS_ON_5",
        CapsRow::Haiku | CapsRow::Claude3_5Haiku | CapsRow::Claude3Haiku => "HAIKU",
        CapsRow::Haiku5 => "HAIKU_5",
    }
}

/// The port's spelling of a ladder level.
const fn port_effort(level: Effort) -> PortEffort {
    match level {
        Effort::Low => PortEffort::Low,
        Effort::Medium => PortEffort::Medium,
        Effort::High => PortEffort::High,
        Effort::Xhigh => PortEffort::Xhigh,
        Effort::Max => PortEffort::Max,
    }
}

/// The row's cited ladder as the port's levels, lowest first, the highest
/// marked `family_max`. Empty where the ladder is empty or uncited.
fn cited_levels(row: CapsRow) -> Vec<EffortLevel> {
    let ladder = effort_ladder(row).unwrap_or(&[]);
    ladder
        .iter()
        .enumerate()
        .map(|(index, level)| EffortLevel {
            level: port_effort(*level),
            family_max: index + 1 == ladder.len(),
        })
        .collect()
}

/// The reasoning forms a row produces, as cited: `opaque` where it takes the
/// `thinking` parameter (a thinking block with its signature is opaque on
/// the port, which keeps it in Throttle's custody), nothing elsewhere.
fn cited_forms(caps: ModelCaps) -> Vec<ReasoningForm> {
    if caps.supports_thinking_param {
        vec![ReasoningForm::Opaque]
    } else {
        Vec::new()
    }
}

/// Why the builder refused an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlsError {
    /// The catalogue's output limit is zero.
    NoOutputLimit,
    /// The row takes a thinking budget but no budget of at least
    /// [`THINKING_BUDGET_MIN_TOKENS`] fits below the output limit.
    ThinkingBudgetDoesNotFit {
        /// The output limit, in tokens.
        output_tokens: u64,
    },
    /// A source date is not a `YYYY-MM-DD` calendar date from 1970.
    Date(String),
    /// A value does not fit its port bound.
    Bound(&'static str),
    /// The entry contradicts the capability table.
    Inconsistent(Inconsistency),
}

impl fmt::Display for ControlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoOutputLimit => f.write_str("the catalogue's output limit is zero"),
            Self::ThinkingBudgetDoesNotFit { output_tokens } => write!(
                f,
                "no thinking budget of at least {THINKING_BUDGET_MIN_TOKENS} tokens fits below an output limit of {output_tokens}"
            ),
            Self::Date(date) => write!(f, "{date:?} is not a YYYY-MM-DD date from 1970"),
            Self::Bound(what) => write!(f, "{what} does not fit its port bound"),
            Self::Inconsistent(inconsistency) => {
                write!(f, "the entry contradicts the capability table: {inconsistency}")
            }
        }
    }
}

impl std::error::Error for ControlsError {}

/// How an entry contradicts its row of the capability table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inconsistency {
    /// A control is listed twice.
    Duplicate(Control),
    /// A listed control's cell is refused or uncited.
    NotTaken(Control),
    /// A reasoning form is listed on a row that rejects the `thinking`
    /// parameter, or a form nobody cites is listed.
    ReasoningForm(ReasoningForm),
    /// The effort levels are not the row's cited ladder, or `effort` and its
    /// levels disagree.
    EffortLadder,
    /// Not exactly one level is `family_max`, or it is not the highest.
    FamilyMax,
    /// A range is declared for a control the entry does not list.
    RangeWithoutControl(Control),
    /// A range nobody cites is declared.
    UncitedRange(Control),
    /// A range is empty or outside what its citation admits.
    Range(Control),
    /// `family_options` and the declared options disagree, or an option
    /// nobody cites is declared.
    FamilyOption,
}

impl fmt::Display for Inconsistency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate(control) => write!(f, "{control} is listed twice"),
            Self::NotTaken(control) => write!(f, "{control} is listed but its cell is not taken"),
            Self::ReasoningForm(form) => write!(f, "reasoning form {form} is not cited"),
            Self::EffortLadder => f.write_str("the effort levels are not the cited ladder"),
            Self::FamilyMax => f.write_str("the family maximum is not the single highest level"),
            Self::RangeWithoutControl(control) => {
                write!(f, "a range is declared for unlisted {control}")
            }
            Self::UncitedRange(control) => write!(f, "the range of {control} is not cited"),
            Self::Range(control) => write!(f, "the range of {control} is outside its citation"),
            Self::FamilyOption => f.write_str("a family option is not cited"),
        }
    }
}

impl From<Inconsistency> for ControlsError {
    fn from(inconsistency: Inconsistency) -> Self {
        Self::Inconsistent(inconsistency)
    }
}

/// The `speed` option the table cites: a name option whose one choice is
/// `fast`.
fn speed_option() -> Result<FamilyOptionSpec, ControlsError> {
    let name = Name::new(SPEED_OPTION).map_err(|_| ControlsError::Bound("the speed option"))?;
    let fast = Name::new(SPEED_FAST).map_err(|_| ControlsError::Bound("the speed choice"))?;
    Ok(FamilyOptionSpec {
        name,
        kind: OptionKind::Name,
        min: None,
        max: None,
        choices: BoundedVec::new(vec![fast])
            .map_err(|_| ControlsError::Bound("the speed choices"))?,
    })
}

/// Milliseconds since the Unix epoch at midnight UTC of a `YYYY-MM-DD` date
/// from 1970.
pub fn date_unix_ms(date: &str) -> Result<u64, ControlsError> {
    let invalid = || ControlsError::Date(date.to_owned());
    let bytes = date.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return Err(invalid());
    }
    let number = |range: std::ops::Range<usize>| -> Result<u64, ControlsError> {
        date.get(range)
            .and_then(|digits| digits.parse().ok())
            .ok_or_else(invalid)
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(invalid()),
    };
    if year < 1970 || !(1..=days_in_month).contains(&day) {
        return Err(invalid());
    }
    // Days from 1970-01-01 to `year-month-day` (the civil-from-days inverse,
    // with March as the first month so the leap day ends the year).
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted / 400;
    let year_of_era = shifted - era * 400;
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = (era * 146_097 + day_of_era)
        .checked_sub(719_468)
        .ok_or_else(invalid)?;
    Ok(days * 86_400_000)
}

/// Where an entry's facts come from: the table at [`MODEL_CAPS_VERSION`], the
/// API reference read on [`MESSAGES_API_REFERENCE_READ`], and the limits'
/// source. `as_of_unix_ms` is the oldest of the reads, the date the entry is
/// no fresher than.
fn source(limits: &LimitsSource<'_>) -> Result<CatalogSource, ControlsError> {
    let mut as_of =
        date_unix_ms(MODEL_CAPS_VERSION)?.min(date_unix_ms(MESSAGES_API_REFERENCE_READ)?);
    let limits = match limits {
        LimitsSource::Inventory {
            metadata_revision,
            retrieved_at,
        } => {
            as_of = as_of.min(date_unix_ms(retrieved_at)?);
            format!("models.dev@{metadata_revision}")
        }
        LimitsSource::Discovery => "discovery".to_owned(),
        LimitsSource::Declaration => "declaration".to_owned(),
    };
    let reference =
        format!("caps@{MODEL_CAPS_VERSION};messages-api@{MESSAGES_API_REFERENCE_READ};{limits}");
    Ok(CatalogSource {
        kind: CatalogSourceKind::ProviderCorpus,
        reference: Id::new(&reference).map_err(|_| ControlsError::Bound("the source reference"))?,
        as_of_unix_ms: as_of,
    })
}

/// The catalogue entry of `row` with `limits`: the controls it takes, its
/// reasoning forms, its effort levels, the cited ranges, its family options
/// and the source. Refused, never served, when it contradicts the row
/// ([`check_controls`]).
pub fn model_controls(
    row: CapsRow,
    limits: &CatalogLimits<'_>,
) -> Result<ModelControls, ControlsError> {
    build(row, row_caps(row), limits)
}

/// The builder over explicit cells, so a twin can feed it cells that
/// contradict the table and watch it refuse.
fn build(
    row: CapsRow,
    caps: ModelCaps,
    limits: &CatalogLimits<'_>,
) -> Result<ModelControls, ControlsError> {
    if limits.output_tokens == 0 {
        return Err(ControlsError::NoOutputLimit);
    }
    let supported: Vec<Control> = Control::ALL
        .iter()
        .copied()
        .filter(|control| matches!(cell(row, caps, *control), Cell::Taken(_)))
        .collect();
    let takes = |control: Control| supported.contains(&control);
    let thinking_budget = if takes(Control::ThinkingBudget) {
        if limits.output_tokens <= THINKING_BUDGET_MIN_TOKENS {
            return Err(ControlsError::ThinkingBudgetDoesNotFit {
                output_tokens: limits.output_tokens,
            });
        }
        Some(ControlRange {
            min: THINKING_BUDGET_MIN_TOKENS,
            max: limits.output_tokens - 1,
        })
    } else {
        None
    };
    let max_output_tokens = takes(Control::MaxOutputTokens).then_some(ControlRange {
        min: MAX_TOKENS_MIN,
        max: limits.output_tokens,
    });
    let levels = if takes(Control::Effort) {
        cited_levels(row)
    } else {
        Vec::new()
    };
    let family_options = if takes(Control::FamilyOptions) {
        vec![speed_option()?]
    } else {
        Vec::new()
    };
    let controls = ModelControls {
        supported: BoundedVec::new(supported)
            .map_err(|_| ControlsError::Bound("the supported controls"))?,
        reasoning_forms: BoundedVec::new(cited_forms(caps))
            .map_err(|_| ControlsError::Bound("the reasoning forms"))?,
        effort_levels: BoundedVec::new(levels)
            .map_err(|_| ControlsError::Bound("the effort levels"))?,
        ranges: ControlRanges {
            thinking_budget,
            // No range is cited for the sampling controls (BEY-7378).
            temperature_milli: None,
            top_p_milli: None,
            top_k: None,
            max_output_tokens,
        },
        family_options: BoundedVec::new(family_options)
            .map_err(|_| ControlsError::Bound("the family options"))?,
        source: source(&limits.source)?,
    };
    check_controls(row, &controls)?;
    Ok(controls)
}

/// Hold `controls` to `row`'s cells in the capability table: every listed
/// control is taken, every reasoning form, effort level, range and family
/// option is cited, and nothing contradicts the row (Haiku claiming
/// thinking, `xhigh` on Opus 5, a sampling range on a 4.7+ row). The
/// builder runs it on every entry; it is public so a reader can hold an
/// entry from elsewhere to the same table.
pub fn check_controls(row: CapsRow, controls: &ModelControls) -> Result<(), Inconsistency> {
    let caps = row_caps(row);
    let supported = controls.supported.as_slice();
    for (index, control) in supported.iter().enumerate() {
        if supported[..index].contains(control) {
            return Err(Inconsistency::Duplicate(*control));
        }
        if !matches!(cell(row, caps, *control), Cell::Taken(_)) {
            return Err(Inconsistency::NotTaken(*control));
        }
    }
    let takes = |control: Control| supported.contains(&control);

    for form in controls.reasoning_forms.as_slice() {
        if *form != ReasoningForm::Opaque || !caps.supports_thinking_param {
            return Err(Inconsistency::ReasoningForm(*form));
        }
    }

    let levels = controls.effort_levels.as_slice();
    if takes(Control::Effort) {
        let ladder = effort_ladder(row).unwrap_or(&[]);
        if levels.len() != ladder.len()
            || levels
                .iter()
                .zip(ladder)
                .any(|(level, cited)| level.level != port_effort(*cited))
        {
            return Err(Inconsistency::EffortLadder);
        }
        if levels.iter().filter(|level| level.family_max).count() != 1
            || levels.last().is_none_or(|level| !level.family_max)
        {
            return Err(Inconsistency::FamilyMax);
        }
    } else if !levels.is_empty() {
        return Err(Inconsistency::EffortLadder);
    }

    let ranges = &controls.ranges;
    for (control, declared) in [
        (
            Control::TemperatureMilli,
            ranges.temperature_milli.is_some(),
        ),
        (Control::TopPMilli, ranges.top_p_milli.is_some()),
        (Control::TopK, ranges.top_k.is_some()),
    ] {
        if declared {
            return Err(Inconsistency::UncitedRange(control));
        }
    }
    match (takes(Control::ThinkingBudget), ranges.thinking_budget) {
        (false, Some(_)) => {
            return Err(Inconsistency::RangeWithoutControl(Control::ThinkingBudget))
        }
        (true, None) => return Err(Inconsistency::Range(Control::ThinkingBudget)),
        (true, Some(range)) => {
            let below_max_tokens = ranges
                .max_output_tokens
                .is_some_and(|output| range.max < output.max);
            if range.min != THINKING_BUDGET_MIN_TOKENS || range.max < range.min || !below_max_tokens
            {
                return Err(Inconsistency::Range(Control::ThinkingBudget));
            }
        }
        (false, None) => {}
    }
    match (takes(Control::MaxOutputTokens), ranges.max_output_tokens) {
        (false, Some(_)) => {
            return Err(Inconsistency::RangeWithoutControl(Control::MaxOutputTokens))
        }
        (true, None) => return Err(Inconsistency::Range(Control::MaxOutputTokens)),
        (true, Some(range)) => {
            if range.min != MAX_TOKENS_MIN || range.max == 0 {
                return Err(Inconsistency::Range(Control::MaxOutputTokens));
            }
        }
        (false, None) => {}
    }

    let options = controls.family_options.as_slice();
    if takes(Control::FamilyOptions) == options.is_empty() {
        return Err(Inconsistency::FamilyOption);
    }
    for option in options {
        let speed = option.name.as_str() == SPEED_OPTION
            && option.kind == OptionKind::Name
            && option.min.is_none()
            && option.max.is_none()
            && option
                .choices
                .as_slice()
                .iter()
                .map(Name::as_str)
                .eq([SPEED_FAST]);
        if !speed || !caps.supports_fast {
            return Err(Inconsistency::FamilyOption);
        }
    }
    if options.len() > 1 {
        return Err(Inconsistency::FamilyOption);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROWS: [CapsRow; 18] = [
        CapsRow::Opus5_5,
        CapsRow::Opus5,
        CapsRow::Opus4_8,
        CapsRow::Opus4_7,
        CapsRow::Opus4,
        CapsRow::Sonnet5_5,
        CapsRow::Sonnet5,
        CapsRow::Sonnet4,
        CapsRow::Fable5_2,
        CapsRow::Mythos5_2,
        CapsRow::Fable5_1,
        CapsRow::Fable5,
        CapsRow::Mythos5,
        CapsRow::Haiku5,
        CapsRow::Haiku,
        CapsRow::Claude3_5Haiku,
        CapsRow::Claude3Haiku,
        CapsRow::Claude3,
    ];

    const METADATA_REVISION: &str =
        "51bcb50c9758a0544e0c20177844e59ce7b4e145e267b83d9ba85226a9ee9a4a";

    fn limits(output_tokens: u64) -> CatalogLimits<'static> {
        CatalogLimits {
            output_tokens,
            source: LimitsSource::Inventory {
                metadata_revision: METADATA_REVISION,
                retrieved_at: "2026-10-16",
            },
        }
    }

    fn built(row: CapsRow) -> ModelControls {
        model_controls(row, &limits(128_000)).unwrap()
    }

    fn levels(controls: &ModelControls) -> Vec<(PortEffort, bool)> {
        controls
            .effort_levels
            .as_slice()
            .iter()
            .map(|level| (level.level, level.family_max))
            .collect()
    }

    fn supported(controls: &ModelControls) -> &[Control] {
        controls.supported.as_slice()
    }

    /// Controls every row takes, cited to the API reference.
    const EVERY_ROW: [Control; 3] = [
        Control::MaxOutputTokens,
        Control::Stop,
        Control::ParallelToolCalls,
    ];

    #[test]
    fn opus_5_takes_its_measured_ladder_with_max_as_the_family_maximum_and_no_xhigh() {
        let controls = built(CapsRow::Opus5);
        assert_eq!(
            levels(&controls),
            [
                (PortEffort::Low, false),
                (PortEffort::Medium, false),
                (PortEffort::High, false),
                (PortEffort::Max, true),
            ],
            "hyperthink asks for max on Opus 5"
        );
        assert!(!levels(&controls)
            .iter()
            .any(|(level, _)| *level == PortEffort::Xhigh));
        assert!(!levels(&controls)
            .iter()
            .any(|(level, _)| *level == PortEffort::Hyperthink));
        assert_eq!(
            supported(&controls),
            [
                Control::Effort,
                Control::MaxOutputTokens,
                Control::Stop,
                Control::ParallelToolCalls,
                Control::FamilyOptions,
            ]
        );
        assert_eq!(controls.reasoning_forms.as_slice(), [ReasoningForm::Opaque]);
        let speed = &controls.family_options.as_slice()[0];
        assert_eq!(speed.name.as_str(), "speed");
        assert_eq!(speed.kind, OptionKind::Name);
        assert_eq!(
            speed
                .choices
                .as_slice()
                .iter()
                .map(Name::as_str)
                .collect::<Vec<_>>(),
            ["fast"]
        );
        // Sampling is stripped on Opus 5, and no thinking budget form exists.
        assert_eq!(controls.ranges.thinking_budget, None);
        assert_eq!(controls.ranges.temperature_milli, None);
        assert_eq!(
            controls.ranges.max_output_tokens,
            Some(ControlRange {
                min: 0,
                max: 128_000
            })
        );
    }

    #[test]
    fn opus_4_8_and_4_7_take_the_cited_core_and_leave_their_uncited_ladder_absent() {
        for row in [CapsRow::Opus4_8, CapsRow::Opus4_7] {
            let controls = built(row);
            assert!(!supported(&controls).contains(&Control::Effort), "{row:?}");
            assert!(controls.effort_levels.as_slice().is_empty(), "{row:?}");
            assert_eq!(control_cell(row, Control::Effort), Cell::Uncited, "{row:?}");
            assert_eq!(controls.reasoning_forms.as_slice(), [ReasoningForm::Opaque]);
            for control in [Control::TemperatureMilli, Control::ThinkingBudget] {
                assert!(
                    matches!(control_cell(row, control), Cell::Refused(_)),
                    "{row:?}"
                );
            }
        }
        // Fast mode: Opus 4.8 yes, Opus 4.7 no (a hard error there).
        assert!(supported(&built(CapsRow::Opus4_8)).contains(&Control::FamilyOptions));
        assert!(!supported(&built(CapsRow::Opus4_7)).contains(&Control::FamilyOptions));
        assert!(built(CapsRow::Opus4_7).family_options.as_slice().is_empty());
    }

    #[test]
    fn sonnet_rows_follow_their_generation() {
        // Sonnet 5: the 4.7 surface, ladder uncited, no sampling, no budget.
        let sonnet5 = built(CapsRow::Sonnet5);
        assert_eq!(supported(&sonnet5), EVERY_ROW);
        assert_eq!(sonnet5.reasoning_forms.as_slice(), [ReasoningForm::Opaque]);
        assert!(sonnet5.effort_levels.as_slice().is_empty());
        // Sonnet 4.x: the <=4.6 ladder, legacy budget thinking and sampling.
        let sonnet4 = built(CapsRow::Sonnet4);
        assert_eq!(
            supported(&sonnet4),
            [
                Control::Effort,
                Control::ThinkingBudget,
                Control::TemperatureMilli,
                Control::TopPMilli,
                Control::TopK,
                Control::MaxOutputTokens,
                Control::Stop,
                Control::ParallelToolCalls,
            ]
        );
        assert_eq!(
            levels(&sonnet4),
            [
                (PortEffort::Low, false),
                (PortEffort::Medium, false),
                (PortEffort::High, false),
                (PortEffort::Max, true),
            ]
        );
        assert_eq!(
            sonnet4.ranges.thinking_budget,
            Some(ControlRange {
                min: 1024,
                max: 127_999
            }),
            "at least 1,024 and less than max_tokens"
        );
        // Sampling is taken but no range is cited.
        assert_eq!(sonnet4.ranges.temperature_milli, None);
        assert_eq!(sonnet4.ranges.top_p_milli, None);
        assert_eq!(sonnet4.ranges.top_k, None);
        assert_eq!(built(CapsRow::Opus4), sonnet4, "one LEGACY_4_6 surface");
        assert_eq!(built(CapsRow::Claude3), sonnet4, "one LEGACY_4_6 surface");
    }

    #[test]
    fn haiku_rows_take_no_thinking_and_no_effort() {
        for row in [
            CapsRow::Haiku,
            CapsRow::Claude3_5Haiku,
            CapsRow::Claude3Haiku,
        ] {
            let controls = built(row);
            assert_eq!(
                supported(&controls),
                [
                    Control::TemperatureMilli,
                    Control::TopPMilli,
                    Control::TopK,
                    Control::MaxOutputTokens,
                    Control::Stop,
                    Control::ParallelToolCalls,
                ],
                "{row:?}"
            );
            assert!(controls.reasoning_forms.as_slice().is_empty(), "{row:?}");
            assert!(controls.effort_levels.as_slice().is_empty(), "{row:?}");
            assert_eq!(controls.ranges.thinking_budget, None, "{row:?}");
            assert!(controls.family_options.as_slice().is_empty(), "{row:?}");
            for control in [Control::Effort, Control::ThinkingBudget] {
                assert!(
                    matches!(control_cell(row, control), Cell::Refused(_)),
                    "{row:?}"
                );
            }
        }
    }

    #[test]
    fn fable_and_mythos_rows_keep_thinking_on_and_take_no_budget_or_sampling() {
        for row in [CapsRow::Fable5_1, CapsRow::Fable5, CapsRow::Mythos5] {
            let controls = built(row);
            assert_eq!(supported(&controls), EVERY_ROW, "{row:?}");
            assert_eq!(controls.reasoning_forms.as_slice(), [ReasoningForm::Opaque]);
            // The ladder is uncited (BEY-7378), so effort stays absent.
            assert!(controls.effort_levels.as_slice().is_empty(), "{row:?}");
            assert_eq!(control_cell(row, Control::Effort), Cell::Uncited);
            assert_eq!(
                control_cell(row, Control::ThinkingBudget),
                Cell::Refused(THINKING_ALWAYS_ON),
                "{row:?}"
            );
            assert_eq!(
                control_cell(row, Control::TemperatureMilli),
                Cell::Refused(SAMPLING_REFUSED)
            );
            assert!(controls.family_options.as_slice().is_empty(), "{row:?}");
        }
    }

    /// The rows of Fable 5.2 and Mythos 5.2 are the always-on rows above
    /// with one cell more: the speed option, the one family option. Beside
    /// it stands the older row of the same family, which takes none.
    // req: THR-FR-22
    #[test]
    fn the_fable_5_2_and_mythos_5_2_rows_keep_thinking_on_and_take_the_speed_option() {
        let older = built(CapsRow::Fable5_1);
        assert!(older.family_options.as_slice().is_empty());
        for row in [CapsRow::Fable5_2, CapsRow::Mythos5_2] {
            let controls = built(row);
            assert_eq!(
                control_cell(row, Control::ThinkingBudget),
                Cell::Refused(THINKING_ALWAYS_ON),
                "{row:?}"
            );
            assert_eq!(
                control_cell(row, Control::FamilyOptions),
                Cell::Taken(SPEED_TAKEN),
                "{row:?}"
            );
            assert_eq!(
                controls.family_options,
                built(CapsRow::Opus5).family_options,
                "{row:?} takes the speed option the Opus 5 row takes"
            );
            assert_eq!(controls.family_options.as_slice().len(), 1, "{row:?}");
            // The row cites its five effort levels (MODEL-CAPS-FROM-PAGE);
            // the older row cites none.
            assert_eq!(
                control_cell(row, Control::Effort),
                Cell::Taken(EFFORT_LADDER)
            );
            assert_eq!(controls.effort_levels.as_slice().len(), 5, "{row:?}");
            assert!(older.effort_levels.as_slice().is_empty());
            // Every other cell is the older row's.
            assert_eq!(controls.reasoning_forms, older.reasoning_forms, "{row:?}");
            assert_eq!(controls.ranges, older.ranges, "{row:?}");
        }
    }

    // req: THR-FR-22
    #[test]
    fn every_row_builds_cited_cells_only() {
        for row in ROWS {
            let controls = built(row);
            check_controls(row, &controls).unwrap();
            for control in EVERY_ROW {
                assert!(supported(&controls).contains(&control), "{row:?} {control}");
            }
            for control in Control::ALL {
                match control_cell(row, *control) {
                    Cell::Taken(citation) => {
                        assert!(!citation.is_empty());
                        assert!(supported(&controls).contains(control), "{row:?} {control}");
                    }
                    Cell::Refused(citation) => {
                        assert!(!citation.is_empty());
                        assert!(!supported(&controls).contains(control), "{row:?} {control}");
                    }
                    Cell::Uncited => {
                        assert!(!supported(&controls).contains(control), "{row:?} {control}");
                        assert!(uncited_controls(row).contains(control));
                    }
                }
            }
            // Five controls are uncited on every row, whatever else is.
            for control in [
                Control::ReasoningSummary,
                Control::Verbosity,
                Control::ResponseFormat,
                Control::ServiceTier,
                Control::Betas,
                Control::ToolChoice,
            ] {
                assert!(
                    uncited_controls(row).contains(&control),
                    "{row:?} {control}"
                );
            }
            assert!(!row_cells(row).is_empty());
            assert_eq!(controls.source.kind, CatalogSourceKind::ProviderCorpus);
        }
    }

    // req: THR-FR-22
    #[test]
    fn the_source_names_the_caps_version_the_api_read_and_the_metadata_pin() {
        let controls = built(CapsRow::Opus5);
        assert_eq!(
            controls.source.reference.as_str(),
            format!(
                "caps@{MODEL_CAPS_VERSION};messages-api@2026-11-08;models.dev@{METADATA_REVISION}"
            )
        );
        // The oldest read: the metadata, 2026-10-16.
        assert_eq!(controls.source.as_of_unix_ms, 1_792_108_800_000);
        let declared = model_controls(
            CapsRow::Opus5,
            &CatalogLimits {
                output_tokens: 32_000,
                source: LimitsSource::Declaration,
            },
        )
        .unwrap();
        assert_eq!(
            declared.source.reference.as_str(),
            format!("caps@{MODEL_CAPS_VERSION};messages-api@2026-11-08;declaration")
        );
        // The oldest read of a declared row: the Messages API reference,
        // 2026-11-08; the capability table is newer since 2026-11-15.
        assert_eq!(declared.source.as_of_unix_ms, 1_794_096_000_000);
        assert!(date_unix_ms(MODEL_CAPS_VERSION).unwrap() >= 1_794_096_000_000);
        assert_eq!(
            declared.ranges.max_output_tokens,
            Some(ControlRange {
                min: 0,
                max: 32_000
            })
        );
        let discovered = model_controls(
            CapsRow::Opus5,
            &CatalogLimits {
                output_tokens: 64_000,
                source: LimitsSource::Discovery,
            },
        )
        .unwrap();
        assert_eq!(
            discovered.source.reference.as_str(),
            format!("caps@{MODEL_CAPS_VERSION};messages-api@2026-11-08;discovery")
        );
        // Every reference fits the port's id bound with a full pin.
        assert!(controls_reference_len_fits());
    }

    fn controls_reference_len_fits() -> bool {
        let longest = format!(
            "caps@{MODEL_CAPS_VERSION};messages-api@{MESSAGES_API_REFERENCE_READ};models.dev@{METADATA_REVISION}"
        );
        longest.len() <= hv_contracts::ident::ID_MAX_BYTES
    }

    #[test]
    fn dates_are_calendar_dates_from_1970() {
        assert_eq!(date_unix_ms("1970-01-01"), Ok(0));
        assert_eq!(date_unix_ms("2026-11-08"), Ok(1_794_096_000_000));
        assert_eq!(date_unix_ms("2024-02-29"), Ok(1_709_164_800_000));
        for bad in [
            "2026-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-11-31",
            "1969-12-31",
            "2026-1-08",
            "2026/11/08",
            "",
        ] {
            assert!(date_unix_ms(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_builder_refuses_limits_it_cannot_cite() {
        assert_eq!(
            model_controls(CapsRow::Opus5, &limits(0)),
            Err(ControlsError::NoOutputLimit)
        );
        // A legacy row takes a budget, and none fits below 1,024 tokens.
        assert_eq!(
            model_controls(CapsRow::Sonnet4, &limits(1024)),
            Err(ControlsError::ThinkingBudgetDoesNotFit {
                output_tokens: 1024
            })
        );
        // A row without the budget form is unaffected.
        assert!(model_controls(CapsRow::Opus5, &limits(1024)).is_ok());
        let bad_date = CatalogLimits {
            output_tokens: 1000,
            source: LimitsSource::Inventory {
                metadata_revision: METADATA_REVISION,
                retrieved_at: "2026-10-32",
            },
        };
        assert!(matches!(
            model_controls(CapsRow::Haiku, &bad_date),
            Err(ControlsError::Date(_))
        ));
    }

    // Sabotage twins: an entry that contradicts its row is refused.

    // req: THR-FR-22
    #[test]
    fn sabotage_the_builder_refuses_haiku_cells_that_claim_thinking() {
        // Feed the builder Haiku cells that take thinking and the legacy
        // budget form: the entry it derives claims thinking, and the table's
        // Haiku row refuses it.
        let lying = ModelCaps {
            supports_thinking_param: true,
            supports_enabled_thinking: true,
            ..row_caps(CapsRow::Haiku)
        };
        let refused = build(CapsRow::Haiku, lying, &limits(64_000));
        assert_eq!(
            refused,
            Err(ControlsError::Inconsistent(Inconsistency::NotTaken(
                Control::ThinkingBudget
            )))
        );
        // The honest cells build.
        assert!(build(CapsRow::Haiku, row_caps(CapsRow::Haiku), &limits(64_000)).is_ok());
        // Fast mode claimed on Opus 4.7, sampling claimed on Fable 5.1.
        let fast_4_7 = ModelCaps {
            supports_fast: true,
            ..row_caps(CapsRow::Opus4_7)
        };
        assert_eq!(
            build(CapsRow::Opus4_7, fast_4_7, &limits(128_000)),
            Err(ControlsError::Inconsistent(Inconsistency::NotTaken(
                Control::FamilyOptions
            )))
        );
        let sampling_fable = ModelCaps {
            sampling_params_allowed: true,
            ..row_caps(CapsRow::Fable5_1)
        };
        assert_eq!(
            build(CapsRow::Fable5_1, sampling_fable, &limits(128_000)),
            Err(ControlsError::Inconsistent(Inconsistency::NotTaken(
                Control::TemperatureMilli
            )))
        );
    }

    // req: THR-FR-22
    #[test]
    fn sabotage_contradicting_entries_fail_the_consistency_check() {
        // Haiku claiming an opaque reasoning form.
        let mut haiku = built(CapsRow::Haiku);
        haiku.reasoning_forms = BoundedVec::new(vec![ReasoningForm::Opaque]).unwrap();
        assert_eq!(
            check_controls(CapsRow::Haiku, &haiku),
            Err(Inconsistency::ReasoningForm(ReasoningForm::Opaque))
        );
        // Haiku listing effort.
        let mut haiku = built(CapsRow::Haiku);
        let mut listed = supported(&haiku).to_vec();
        listed.insert(0, Control::Effort);
        haiku.supported = BoundedVec::new(listed).unwrap();
        assert_eq!(
            check_controls(CapsRow::Haiku, &haiku),
            Err(Inconsistency::NotTaken(Control::Effort))
        );
        // A summary form nobody cites, on a thinking row.
        let mut opus = built(CapsRow::Opus5);
        opus.reasoning_forms =
            BoundedVec::new(vec![ReasoningForm::Summary, ReasoningForm::Opaque]).unwrap();
        assert_eq!(
            check_controls(CapsRow::Opus5, &opus),
            Err(Inconsistency::ReasoningForm(ReasoningForm::Summary))
        );
        // xhigh on Opus 5, whose upstream rejects it.
        let mut opus = built(CapsRow::Opus5);
        let mut with_xhigh = opus.effort_levels.as_slice().to_vec();
        with_xhigh.insert(
            3,
            EffortLevel {
                level: PortEffort::Xhigh,
                family_max: false,
            },
        );
        opus.effort_levels = BoundedVec::new(with_xhigh).unwrap();
        assert_eq!(
            check_controls(CapsRow::Opus5, &opus),
            Err(Inconsistency::EffortLadder)
        );
        // The family maximum moved off the highest level.
        let mut opus = built(CapsRow::Opus5);
        let moved: Vec<_> = opus
            .effort_levels
            .as_slice()
            .iter()
            .map(|level| EffortLevel {
                level: level.level,
                family_max: level.level == PortEffort::High,
            })
            .collect();
        opus.effort_levels = BoundedVec::new(moved).unwrap();
        assert_eq!(
            check_controls(CapsRow::Opus5, &opus),
            Err(Inconsistency::FamilyMax)
        );
        // A guessed ladder on Fable 5.1, whose ladder is uncited.
        let mut fable = built(CapsRow::Fable5_1);
        let mut listed = supported(&fable).to_vec();
        listed.insert(0, Control::Effort);
        fable.supported = BoundedVec::new(listed).unwrap();
        fable.effort_levels = built(CapsRow::Opus5).effort_levels;
        assert_eq!(
            check_controls(CapsRow::Fable5_1, &fable),
            Err(Inconsistency::NotTaken(Control::Effort))
        );
        // A temperature range nobody cites, on a row that takes temperature.
        let mut sonnet = built(CapsRow::Sonnet4);
        sonnet.ranges.temperature_milli = Some(ControlRange { min: 0, max: 1000 });
        assert_eq!(
            check_controls(CapsRow::Sonnet4, &sonnet),
            Err(Inconsistency::UncitedRange(Control::TemperatureMilli))
        );
        // A thinking-budget range on a row without the budget form.
        let mut opus = built(CapsRow::Opus5);
        opus.ranges.thinking_budget = Some(ControlRange {
            min: 1024,
            max: 2048,
        });
        assert_eq!(
            check_controls(CapsRow::Opus5, &opus),
            Err(Inconsistency::RangeWithoutControl(Control::ThinkingBudget))
        );
        // A budget that reaches max_tokens.
        let mut sonnet = built(CapsRow::Sonnet4);
        sonnet.ranges.thinking_budget = Some(ControlRange {
            min: 1024,
            max: 128_000,
        });
        assert_eq!(
            check_controls(CapsRow::Sonnet4, &sonnet),
            Err(Inconsistency::Range(Control::ThinkingBudget))
        );
        // The speed option on Opus 4.7, where fast mode is a hard error.
        let mut opus47 = built(CapsRow::Opus4_7);
        opus47.family_options = built(CapsRow::Opus5).family_options;
        assert_eq!(
            check_controls(CapsRow::Opus4_7, &opus47),
            Err(Inconsistency::FamilyOption)
        );
        // A listed control twice.
        let mut haiku = built(CapsRow::Haiku);
        let mut twice = supported(&haiku).to_vec();
        twice.push(Control::Stop);
        haiku.supported = BoundedVec::new(twice).unwrap();
        assert_eq!(
            check_controls(CapsRow::Haiku, &haiku),
            Err(Inconsistency::Duplicate(Control::Stop))
        );
    }
}
