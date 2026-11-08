//! Bounded, durable observations of exact served models, never quota authority.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::state::RequestLog;

const MAX_ROWS: usize = 512;
const MAX_LABEL_BYTES: usize = 256;

/// Counts since this retained row's first observation, not a provider window.
/// Eviction starts a new observation period; absent rows mean unknown history.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelUsage {
    pub account: String,
    pub model: String,
    pub first_observed_ms: u64,
    pub last_observed_ms: u64,
    pub requests: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_creation_tokens: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModelUsageHistory(VecDeque<ModelUsage>);

impl ModelUsageHistory {
    /// Move the updated row to the back so eviction discards the least
    /// recently recorded model. All work is bounded by MAX_ROWS.
    pub fn record(&mut self, log: &RequestLog) {
        if log.classifier
            || log.account.is_empty()
            || log.model.is_empty()
            || log.account.len() > MAX_LABEL_BYTES
            || log.model.len() > MAX_LABEL_BYTES
        {
            return;
        }
        let mut row = self
            .0
            .iter()
            .position(|row| row.account == log.account && row.model == log.model)
            .and_then(|index| self.0.remove(index))
            .unwrap_or_else(|| ModelUsage {
                account: log.account.clone(),
                model: log.model.clone(),
                first_observed_ms: log.ts_ms,
                ..Default::default()
            });
        row.first_observed_ms = row.first_observed_ms.min(log.ts_ms);
        row.last_observed_ms = row.last_observed_ms.max(log.ts_ms);
        row.requests = row.requests.saturating_add(1);
        row.input_tokens = row.input_tokens.saturating_add(log.input_tokens);
        row.output_tokens = row.output_tokens.saturating_add(log.output_tokens);
        row.cache_read_tokens = row.cache_read_tokens.saturating_add(log.cache_read_tokens);
        row.cache_creation_tokens = row
            .cache_creation_tokens
            .saturating_add(log.cache_creation_tokens);
        while self.0.len() >= MAX_ROWS {
            self.0.pop_front();
        }
        self.0.push_back(row);
    }

    /// Resident facts only: never scan request logs on a status/Fleet poll.
    pub fn snapshot(&self) -> HashMap<String, Vec<ModelUsage>> {
        let mut accounts: HashMap<String, Vec<ModelUsage>> = HashMap::new();
        for row in self.0.iter().rev().take(MAX_ROWS) {
            accounts
                .entry(row.account.clone())
                .or_default()
                .push(row.clone());
        }
        for rows in accounts.values_mut() {
            rows.sort_by(|a, b| a.model.cmp(&b.model));
        }
        accounts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(account: &str, model: &str, ts_ms: u64) -> RequestLog {
        RequestLog {
            account: account.into(),
            model: model.into(),
            requested_model: "claude-fable-5-1".into(),
            ts_ms,
            status: 200,
            input_tokens: 10,
            output_tokens: 20,
            cache_read_tokens: 30,
            cache_creation_tokens: 40,
            ..Default::default()
        }
    }

    #[test]
    fn exact_served_models_and_accounts_keep_separate_reported_token_classes() {
        let mut history = ModelUsageHistory::default();
        history.record(&request("claude/a", "claude-fable-5-1", 1_000));
        history.record(&request("claude/a", "claude-fable-5-1", 2_000));
        history.record(&request("claude/a", "claude-fable-5", 3_000));
        history.record(&request("claude/b", "claude-fable-5-1", 4_000));
        history.record(&request("claude/a", "claude-sonnet-4-6", 5_000));
        let snapshot = history.snapshot();
        assert_eq!(snapshot["claude/a"].len(), 3);
        assert_eq!(snapshot["claude/b"][0].requests, 1);
        assert_eq!(
            snapshot["claude/a"][1],
            ModelUsage {
                account: "claude/a".into(),
                model: "claude-fable-5-1".into(),
                first_observed_ms: 1_000,
                last_observed_ms: 2_000,
                requests: 2,
                input_tokens: 20,
                output_tokens: 40,
                cache_read_tokens: 60,
                cache_creation_tokens: 80,
            }
        );
    }

    #[test]
    fn bounded_history_restarts_coverage_after_eviction_and_survives_serialization() {
        let mut history = ModelUsageHistory::default();
        for index in 0..=MAX_ROWS {
            history.record(&request(
                "claude/a",
                &format!("model-{index}"),
                index as u64,
            ));
        }
        assert_eq!(history.0.len(), MAX_ROWS);
        assert!(!history.0.iter().any(|row| row.model == "model-0"));
        history.record(&request("claude/a", "model-0", 10_000));
        let encoded = serde_json::to_vec(&history).unwrap();
        let restored: ModelUsageHistory = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(restored.snapshot(), history.snapshot());
        let row = &restored.snapshot()["claude/a"][0];
        assert_eq!((row.requests, row.first_observed_ms), (1, 10_000));
    }

    #[test]
    fn unlabeled_failures_and_classifier_calls_do_not_invent_usage_and_long_labels_stay_bounded() {
        let mut history = ModelUsageHistory::default();
        history.record(&request("", "claude-fable-5-1", 1));
        history.record(&request("claude/a", "", 2));
        history.record(&request("claude/a", &"m".repeat(MAX_LABEL_BYTES + 1), 3));
        let mut classifier = request("claude/a", "claude-sonnet-5-5", 4);
        classifier.classifier = true;
        history.record(&classifier);
        assert!(history.snapshot().is_empty());
    }
}
