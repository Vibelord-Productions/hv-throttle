//! The catalogue the native route validates a request's controls against:
//! PR 2b's (BEY-7585), the same document `GET /hv.inference/1/catalog`
//! serves. One source, no second read path (Integration change 6).
//!
//! Each served model is a row of the model catalogue snapshot
//! (`crate::model_catalog`) carrying its `ModelControls`, built by
//! `hv_inference::catalog::controls::model_controls` from the Claude
//! capability table and the cited provider corpus. A control absent from a
//! row's `supported` list is one of two things, and PR 2b's
//! [`control_cell`] tells them apart: a **refused** cell (the table or the
//! corpus says the model rejects it) is `control_unsupported_by_model`; an
//! **uncited** cell (neither source states it) is stripped as
//! `catalogue_unknown`, never guessed.

use hv_contracts::ports::inference::{CacheMechanism, Control, Effort, ModelControls};
use hv_inference::catalog::controls::{control_cell, Cell};

use crate::model_caps;
use crate::model_catalog::ModelCatalogSnapshot;

/// The controls the Anthropic Messages route carries at all. A control
/// outside this list is `control_unsupported_by_route` on the native route,
/// whatever the catalogue says.
pub const ROUTE_CONTROLS: [Control; 12] = [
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
    Control::FamilyOptions,
];

/// How the catalogue answers for one control of one model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The entry lists it.
    Takes,
    /// A cited cell says the model rejects it.
    Refuses,
    /// Neither source states it.
    Unknown,
}

/// What the catalogue says about one served model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The row's controls.
    pub controls: ModelControls,
    /// The model id the provider is called with (the row's
    /// `request_model`).
    pub upstream_model: String,
    /// The capability table's row, when the table knows the model: it tells
    /// a refused cell from an uncited one.
    pub row: Option<model_caps::CapsRow>,
    /// How the model's provider caches a prompt, as the served catalogue
    /// row states it; `None` when the row states no mechanism, and then the
    /// route writes no cache mark.
    pub cache_mechanism: Option<CacheMechanism>,
}

impl Entry {
    /// The catalogue's verdict on `control`.
    pub fn verdict(&self, control: Control) -> Verdict {
        if self.controls.supported.contains(&control) {
            return Verdict::Takes;
        }
        match self.row.map(|row| control_cell(row, control)) {
            Some(Cell::Refused(_)) => Verdict::Refuses,
            _ => Verdict::Unknown,
        }
    }

    /// The effort levels the model takes, lowest first.
    pub fn ladder(&self) -> Vec<Effort> {
        self.controls
            .effort_levels
            .iter()
            .map(|level| level.level)
            .collect()
    }

    /// The level `hyperthink` asks for: the one marked `family_max`.
    pub fn family_max(&self) -> Option<Effort> {
        self.controls
            .effort_levels
            .iter()
            .find(|level| level.family_max)
            .map(|level| level.level)
    }
}

/// The entry of `pool`/`model` in `snapshot`: an enabled row with
/// controls. `None` when the catalogue does not serve the model.
pub fn entry(snapshot: &ModelCatalogSnapshot, pool: &str, model: &str) -> Option<Entry> {
    let row = snapshot
        .models
        .iter()
        .find(|row| row.enabled && row.pool == pool && row.id == model)?;
    let controls = row.controls.clone()?;
    Some(Entry {
        controls,
        upstream_model: row.request_model.clone(),
        row: model_caps::caps_row(&row.request_model),
        // A row with controls is a row of the Claude table: its provider
        // takes cache marks in the request (the same value the served
        // document states, `model_catalog::catalog_document`).
        cache_mechanism: Some(super::cache_marks::mechanism()),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hv_inference::catalog::controls::{model_controls, CatalogLimits, LimitsSource};

    /// The entry PR 2b's builder gives `model` on the table's row.
    pub(crate) fn built(model: &str, output_tokens: u64) -> Entry {
        let row = model_caps::caps_row(model).expect("a table row");
        let controls = model_controls(
            row,
            &CatalogLimits {
                output_tokens,
                source: LimitsSource::Declaration,
            },
        )
        .expect("the builder serves the row");
        Entry {
            controls,
            upstream_model: model.to_owned(),
            row: Some(row),
            cache_mechanism: Some(super::super::cache_marks::mechanism()),
        }
    }

    #[test]
    fn the_verdict_tells_a_refused_cell_from_an_uncited_one() {
        // Haiku: the table cites that it rejects effort.
        let haiku = built("claude-haiku-4-5", 64_000);
        assert_eq!(haiku.verdict(Control::Effort), Verdict::Refuses);
        assert!(haiku.ladder().is_empty());
        // Opus 4.8: effort is taken but its ladder is uncited.
        let opus = built("claude-opus-4-8", 128_000);
        assert_eq!(opus.verdict(Control::Effort), Verdict::Unknown);
        // Sonnet 4.6: the legacy ladder, `max` its family maximum.
        let sonnet = built("claude-sonnet-4-6", 64_000);
        assert_eq!(sonnet.verdict(Control::Effort), Verdict::Takes);
        assert_eq!(sonnet.family_max(), sonnet.ladder().last().copied());
        assert_eq!(sonnet.verdict(Control::ThinkingBudget), Verdict::Takes);
        // Betas are uncited on every row: stripped, never refused.
        assert_eq!(sonnet.verdict(Control::Betas), Verdict::Unknown);
        // A row the table does not know has no refused cell.
        let unknown = Entry {
            row: None,
            ..sonnet.clone()
        };
        assert_eq!(unknown.verdict(Control::Verbosity), Verdict::Unknown);
        // Every control a row takes is one the route carries.
        for entry in [&haiku, &opus, &sonnet] {
            for control in entry.controls.supported.iter() {
                assert!(ROUTE_CONTROLS.contains(control), "{control}");
            }
        }
    }

    /// VIBE-3155: the catalogue's verdicts for `claude-haiku-5-5`, the
    /// API-key default: a thinking budget and every sampling parameter are
    /// refused cells, so none reaches the request; effort is taken on the
    /// cited ladder, `low` through `max`, and is sent only when a request
    /// sets one (the provider's default is `medium`).
    #[test]
    fn haiku_5_5_refuses_thinking_budget_and_sampling_and_takes_the_cited_ladder() {
        let haiku = built("claude-haiku-5-5", 128_000);
        assert_eq!(haiku.upstream_model, "claude-haiku-5-5");
        assert_eq!(haiku.row, Some(crate::model_caps::CapsRow::Haiku5));
        assert_eq!(haiku.verdict(Control::ThinkingBudget), Verdict::Refuses);
        assert_eq!(haiku.verdict(Control::TemperatureMilli), Verdict::Refuses);
        assert_eq!(haiku.verdict(Control::TopPMilli), Verdict::Refuses);
        assert_eq!(haiku.verdict(Control::TopK), Verdict::Refuses);
        assert_eq!(haiku.verdict(Control::Effort), Verdict::Takes);
        assert_eq!(haiku.ladder().len(), 5, "low, medium, high, xhigh, max");
        assert_eq!(haiku.family_max(), haiku.ladder().last().copied());
    }
}
