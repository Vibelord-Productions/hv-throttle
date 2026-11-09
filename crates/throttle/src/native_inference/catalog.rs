//! The catalogue the native route validates a request's controls against.
//!
//! **Interim** (BEY-7522 wave 1 PR 3): PR 2b moves the `ModelControls`
//! builder into `hv-inference::catalog`, which then serves the catalogue
//! document under its revision. Until then this module derives the same
//! document from the one capability table the daemon already enforces
//! (`crate::model_caps`, `hv-inference::catalog::anthropic_caps`), so the
//! route never validates against a second source. Every fact is a cell of
//! that table; nothing is guessed: a control the table cannot cite for a
//! model is reported as unknown ([`Entry::unknown`]) and stripped with
//! `catalogue_unknown`, never defaulted.
//!
//! The served revision is the table's version, `MODEL_CAPS_VERSION`
//! (`YYYY-MM-DD`), read as the integer `YYYYMMDD`: it moves exactly when a
//! row or cell changes, which is when a request validated against an older
//! catalogue must be refused.

use hv_contracts::ident::{BoundedVec, Id, Name};
use hv_contracts::model::{ModelRef, ReasoningForm};
use hv_contracts::ports::inference::{
    CatalogDocument, CatalogModel, CatalogRevision, CatalogSource, CatalogSourceKind, Control,
    ControlRange, ControlRanges, Effort, EffortLevel, ModelControls,
};

use crate::model_caps;

/// The controls the Anthropic Messages route carries at all. A control
/// outside this list is `control_unsupported_by_route` on the native route,
/// whatever the model.
pub const ROUTE_CONTROLS: [Control; 11] = [
    Control::Effort,
    Control::ThinkingBudget,
    Control::TemperatureMilli,
    Control::TopPMilli,
    Control::TopK,
    Control::MaxOutputTokens,
    Control::Stop,
    Control::ToolChoice,
    Control::ParallelToolCalls,
    Control::ServiceTier,
    Control::Betas,
];

/// The Claude listener's model list: the ids its `GET /v1/models` answers
/// for classic clients, and the models of the native catalogue document.
pub const CLAUDE_MODELS: [&str; 10] = [
    "claude-fable-5-1",
    "claude-fable-5",
    "claude-mythos-5",
    "claude-opus-5",
    "claude-sonnet-5",
    "claude-opus-4-8",
    "claude-opus-4-7",
    "claude-opus-4-6",
    "claude-sonnet-4-6",
    "claude-haiku-4-5-20251001",
];

/// The catalogue document the native socket serves at
/// `GET /hv.inference/1/catalog`:
/// the served revision and each model's controls.
pub fn document() -> CatalogDocument {
    let pool = Name::new(super::NATIVE_POOL).expect("a static token");
    let models: Vec<CatalogModel> = CLAUDE_MODELS
        .iter()
        .filter_map(|id| {
            Some(CatalogModel {
                model: ModelRef {
                    pool: pool.clone(),
                    model: Name::new(id).ok()?,
                    effort: None,
                },
                controls: entry(id).controls,
            })
        })
        .collect();
    CatalogDocument {
        revision: served_revision(),
        models: BoundedVec::new(models).unwrap_or_default(),
    }
}

/// What the catalogue says about one model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The model's controls, as the port declares them.
    pub controls: ModelControls,
    /// The effort levels the model takes, lowest first, when the table cites
    /// the complete ladder; `None` when it cannot.
    pub ladder: Option<Vec<Effort>>,
    /// Controls the model takes but whose values the table cannot cite: a
    /// request that sets one has it stripped as `catalogue_unknown`.
    pub unknown: Vec<Control>,
}

/// The catalogue revision the daemon serves.
pub fn served_revision() -> CatalogRevision {
    CatalogRevision(revision_of(model_caps::MODEL_CAPS_VERSION))
}

/// `YYYY-MM-DD` read as `YYYYMMDD`; every non-digit is skipped.
fn revision_of(version: &str) -> u64 {
    version
        .bytes()
        .filter(u8::is_ascii_digit)
        .fold(0u64, |acc, digit| {
            acc.saturating_mul(10)
                .saturating_add(u64::from(digit - b'0'))
        })
}

fn port_effort(effort: model_caps::Effort) -> Effort {
    match effort {
        model_caps::Effort::Low => Effort::Low,
        model_caps::Effort::Medium => Effort::Medium,
        model_caps::Effort::High => Effort::High,
        model_caps::Effort::Xhigh => Effort::Xhigh,
        model_caps::Effort::Max => Effort::Max,
    }
}

/// The catalogue entry of `model`.
pub fn entry(model: &str) -> Entry {
    let caps = model_caps::model_caps(model);
    let ladder: Option<Vec<Effort>> = model_caps::caps_row(model)
        .and_then(model_caps::effort_ladder)
        .map(|levels| levels.iter().copied().map(port_effort).collect());
    let mut supported = vec![
        Control::MaxOutputTokens,
        Control::Stop,
        Control::ToolChoice,
        Control::ParallelToolCalls,
        Control::ServiceTier,
        Control::Betas,
    ];
    let mut unknown = Vec::new();
    if caps.supports_effort {
        match &ladder {
            Some(levels) if !levels.is_empty() => supported.push(Control::Effort),
            // The table cites that the model takes no effort level.
            Some(_) => {}
            None => unknown.push(Control::Effort),
        }
    }
    if caps.supports_enabled_thinking {
        supported.push(Control::ThinkingBudget);
    }
    if caps.sampling_params_allowed {
        supported.extend([Control::TemperatureMilli, Control::TopPMilli, Control::TopK]);
    }
    supported.sort();
    let effort_levels: Vec<EffortLevel> = match (&ladder, supported.contains(&Control::Effort)) {
        (Some(levels), true) => levels
            .iter()
            .enumerate()
            .map(|(index, level)| EffortLevel {
                level: *level,
                family_max: index + 1 == levels.len(),
            })
            .collect(),
        _ => Vec::new(),
    };
    let reasoning_forms = if caps.supports_thinking_param {
        vec![ReasoningForm::Summary, ReasoningForm::Opaque]
    } else {
        Vec::new()
    };
    // Anthropic documents temperature and top_p on [0, 1].
    let unit = ControlRange { min: 0, max: 1000 };
    let ranges = if caps.sampling_params_allowed {
        ControlRanges {
            temperature_milli: Some(unit),
            top_p_milli: Some(unit),
            ..ControlRanges::default()
        }
    } else {
        ControlRanges::default()
    };
    let reference = match model_caps::caps_row(model) {
        Some(row) => format!("anthropic_caps:{}:{row:?}", model_caps::MODEL_CAPS_VERSION),
        None => format!("anthropic_caps:{}:unlisted", model_caps::MODEL_CAPS_VERSION),
    };
    let controls = ModelControls {
        supported: BoundedVec::new(supported).unwrap_or_default(),
        reasoning_forms: BoundedVec::new(reasoning_forms).unwrap_or_default(),
        effort_levels: BoundedVec::new(effort_levels).unwrap_or_default(),
        ranges,
        family_options: BoundedVec::empty(),
        source: CatalogSource {
            kind: CatalogSourceKind::ProviderCorpus,
            reference: Id::new(&reference)
                .unwrap_or_else(|_| Id::new("anthropic_caps").expect("a static token")),
            as_of_unix_ms: version_day_ms(model_caps::MODEL_CAPS_VERSION),
        },
    };
    Entry {
        controls,
        ladder,
        unknown,
    }
}

/// Midnight UTC of a `YYYY-MM-DD` version, in milliseconds; 0 when the
/// version is not a date.
fn version_day_ms(version: &str) -> u64 {
    let mut fields = version.split('-').map(str::parse::<i64>);
    let (Some(Ok(year)), Some(Ok(month)), Some(Ok(day))) =
        (fields.next(), fields.next(), fields.next())
    else {
        return 0;
    };
    // Days from the civil date (H. Hinnant's algorithm).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    u64::try_from(days).map_or(0, |days| days * 86_400_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_served_revision_is_the_caps_table_version() {
        assert_eq!(revision_of("2026-11-08"), 20_261_108);
        assert_eq!(
            served_revision(),
            CatalogRevision(revision_of(model_caps::MODEL_CAPS_VERSION))
        );
        assert_eq!(version_day_ms("1970-01-01"), 0);
        assert_eq!(version_day_ms("2026-11-08"), 1_794_096_000_000);
        assert_eq!(version_day_ms("not a date"), 0);
    }

    #[test]
    fn the_catalogue_document_lists_every_claude_model_at_the_served_revision() {
        let document = document();
        assert_eq!(document.revision, served_revision());
        assert_eq!(document.models.len(), CLAUDE_MODELS.len());
        for (model, id) in document.models.iter().zip(CLAUDE_MODELS) {
            assert_eq!(model.model.model.as_str(), id);
            assert_eq!(model.model.pool.as_str(), "claude");
            assert_eq!(model.controls, entry(id).controls);
        }
        // It round-trips as the port's document.
        let json = serde_json::to_string(&document).unwrap();
        assert_eq!(
            serde_json::from_str::<CatalogDocument>(&json).unwrap(),
            document
        );
    }

    #[test]
    fn the_entry_cites_the_caps_table_and_guesses_nothing() {
        // Haiku: the table cites no effort level and no thinking parameter.
        let haiku = entry("claude-haiku-4-5");
        assert!(!haiku.controls.supported.contains(&Control::Effort));
        assert!(!haiku.unknown.contains(&Control::Effort));
        assert!(haiku.controls.effort_levels.is_empty());
        // Every supported control is one the route carries.
        for model in [
            "claude-haiku-4-5",
            "claude-sonnet-4-6",
            "claude-opus-4-8",
            "unlisted",
        ] {
            let entry = entry(model);
            for control in entry.controls.supported.iter() {
                assert!(ROUTE_CONTROLS.contains(control), "{model}: {control}");
            }
            assert!(
                entry
                    .controls
                    .source
                    .reference
                    .as_str()
                    .starts_with("anthropic_caps:"),
                "{model}"
            );
            // A ladder, when cited, marks exactly its last level as the maximum.
            if let Some(ladder) = &entry.ladder {
                let maxima: Vec<_> = entry
                    .controls
                    .effort_levels
                    .iter()
                    .filter(|level| level.family_max)
                    .collect();
                assert!(ladder.is_empty() || maxima.len() == 1, "{model}");
            }
        }
    }
}
