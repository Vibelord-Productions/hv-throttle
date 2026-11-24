//! The fact row both adapters write, and the six tokenomics columns they
//! read back.
//!
//! [`FactRow`] is one `hv_inference.usage_facts` row without the three columns
//! the store assigns ([`STORE_ASSIGNED`]). Labels are text, not typed
//! enums, so a caller's bad label reaches the CHECK that refuses it by name,
//! as a raw insert would; [`crate::store::vocab`] holds the typed twins a
//! producer uses. [`FactRow::columns`] is the one place that maps fields to
//! columns: both adapters build their INSERT from it, and a test holds it to
//! the pinned catalogue.

use super::{require_uuid, StoreError};

/// One bound value, tagged with its logical type so each adapter can spell
/// the placeholder its dialect needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    Uuid(Option<&'a str>),
    /// Microseconds since the Unix epoch, UTC.
    Timestamp(i64),
    Int16(Option<i16>),
    Int32(Option<i32>),
    Int64(Option<i64>),
    Text(Option<&'a str>),
    Bool(Option<bool>),
}

/// The columns of `hv_inference.usage_facts` the store assigns itself, never a
/// caller: `ingested_at` (the insert's clock), `ingest_xid8` (the write
/// transaction's id in PostgreSQL, the commit sequence in SQLite) and
/// `fact_seq` (the organization's next watermark, from its cursor row, 0004).
pub const STORE_ASSIGNED: [&str; 4] = ["ingested_at", "ingest_xid8", "fact_seq", "scope_key"];

/// One usage fact, as the edge reports it. `None` is "not reported": SQL
/// NULL, never a zero or a default class.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactRow {
    // 0009
    pub id: String,
    /// Microseconds since the Unix epoch, UTC.
    pub occurred_at_us: i64,
    pub deployment_id: String,
    /// The team organization, or `None` for the personal store's `local`
    /// counting scope.
    pub organization_id: Option<String>,
    pub team_id: Option<String>,
    pub user_id: Option<String>,
    pub workspace_id: Option<String>,
    pub session_id: Option<String>,
    pub machine_id: Option<String>,
    pub authority_id: Option<String>,
    pub account_id: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub kind: String,
    pub flow_key: Option<String>,
    pub request_count: i32,
    pub input_tokens: Option<i64>,
    pub cache_write_tokens: Option<i64>,
    pub cache_read_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub settled_cost_micros: Option<i64>,
    pub latency_ms: Option<i32>,
    pub refusal_reason: Option<String>,
    pub http_status: Option<i16>,
    pub source: String,
    pub source_watermark: i64,
    // 0016
    pub source_event_id: String,
    // 0033
    pub lane: Option<String>,
    pub fast: Option<bool>,
    pub pool: Option<String>,
    pub requested_model: Option<String>,
    pub ttfb_ms: Option<i32>,
    pub failure_stage: Option<String>,
    pub list_cost_micros: Option<i64>,
    pub delivered_output_tokens: Option<i64>,
    pub attempt: Option<i32>,
    pub edge_version: Option<String>,
    pub attribution_grain: Option<String>,
    pub actor_kind: Option<String>,
    pub agent_id: Option<String>,
    pub parent_agent_id: Option<String>,
    // 0054
    pub experiment_id: Option<String>,
    pub segment_id: Option<String>,
    pub tariff_version: Option<String>,
    pub served_model: Option<String>,
    pub model_provenance: Option<String>,
    pub input_state: Option<String>,
    pub cache_write_state: Option<String>,
    pub cache_read_state: Option<String>,
    pub output_state: Option<String>,
    pub reasoning_state: Option<String>,
    pub token_vector: Option<String>,
    pub native_input_tokens: Option<i64>,
    pub native_cache_read_tokens: Option<i64>,
    pub native_cache_write_tokens: Option<i64>,
    pub native_output_tokens: Option<i64>,
    pub native_reasoning_tokens: Option<i64>,
    pub input_includes_cache: Option<bool>,
    pub output_includes_reasoning: Option<bool>,
    // This store's 0002: the runtime lane's wire pin (BEY-7571/7574/7575).
    pub native_cache_write_5m_tokens: Option<i64>,
    pub native_cache_write_1h_tokens: Option<i64>,
    pub request_class: Option<String>,
    pub capacity_class: Option<String>,
    pub client_class: Option<String>,
    pub service_tier: Option<String>,
    // This store's 0006 (team wave PR 6): the cost basis
    // (`overflow_list_price` | `subscription`; NULL when unknown), the turn
    // key (display and grouping only), the commission, and the R5 join keys
    // (`request_id`, Throttle's; `operation_id`, the engine's).
    pub basis: Option<String>,
    pub turn_key: Option<String>,
    pub commission: Option<String>,
    /// The commission id that keys the per-run inference ledger (0016).
    pub commission_id: Option<String>,
    pub request_id: Option<String>,
    pub operation_id: Option<String>,
    /// `known` | `pending` | `unknown`: how much of the fact's valuation is
    /// settled (L24 A09/A10).
    pub settlement_coverage: Option<String>,
    /// The admitted catalogue revision as 13 lowercase hex digits (0008).
    /// Absent is refused NOT NULL; admission belongs to the runtime writer.
    pub catalog_revision: Option<String>,
}

impl FactRow {
    /// A fact with its required columns set, `request_count` 1,
    /// `source_watermark` 0 and every optional column absent.
    pub fn new(
        id: &str,
        occurred_at_us: i64,
        deployment_id: &str,
        organization_id: &str,
        kind: &str,
        source: &str,
        source_event_id: &str,
    ) -> Self {
        FactRow {
            id: id.to_owned(),
            occurred_at_us,
            deployment_id: deployment_id.to_owned(),
            organization_id: Some(organization_id.to_owned()),
            kind: kind.to_owned(),
            request_count: 1,
            source: source.to_owned(),
            source_event_id: source_event_id.to_owned(),
            ..FactRow::default()
        }
    }

    /// A personal fact in the store's reserved `local` counting scope.
    pub fn new_local(
        id: &str,
        occurred_at_us: i64,
        deployment_id: &str,
        kind: &str,
        source: &str,
        source_event_id: &str,
    ) -> Self {
        FactRow {
            id: id.to_owned(),
            occurred_at_us,
            deployment_id: deployment_id.to_owned(),
            organization_id: None,
            kind: kind.to_owned(),
            request_count: 1,
            source: source.to_owned(),
            source_event_id: source_event_id.to_owned(),
            ..FactRow::default()
        }
    }

    /// Every caller-supplied column with its value, in the table's column
    /// order: the INSERT both adapters build.
    pub fn columns(&self) -> Vec<(&'static str, Value<'_>)> {
        fn uuid(v: &Option<String>) -> Value<'_> {
            Value::Uuid(v.as_deref())
        }
        fn text(v: &Option<String>) -> Value<'_> {
            Value::Text(v.as_deref())
        }
        vec![
            ("id", Value::Uuid(Some(&self.id))),
            ("occurred_at", Value::Timestamp(self.occurred_at_us)),
            ("deployment_id", Value::Uuid(Some(&self.deployment_id))),
            ("organization_id", uuid(&self.organization_id)),
            ("team_id", uuid(&self.team_id)),
            ("user_id", uuid(&self.user_id)),
            ("workspace_id", uuid(&self.workspace_id)),
            ("session_id", uuid(&self.session_id)),
            ("machine_id", uuid(&self.machine_id)),
            ("authority_id", uuid(&self.authority_id)),
            ("account_id", uuid(&self.account_id)),
            ("provider", text(&self.provider)),
            ("model", text(&self.model)),
            ("kind", Value::Text(Some(&self.kind))),
            ("flow_key", text(&self.flow_key)),
            ("request_count", Value::Int32(Some(self.request_count))),
            ("input_tokens", Value::Int64(self.input_tokens)),
            ("cache_write_tokens", Value::Int64(self.cache_write_tokens)),
            ("cache_read_tokens", Value::Int64(self.cache_read_tokens)),
            ("output_tokens", Value::Int64(self.output_tokens)),
            (
                "settled_cost_micros",
                Value::Int64(self.settled_cost_micros),
            ),
            ("latency_ms", Value::Int32(self.latency_ms)),
            ("refusal_reason", text(&self.refusal_reason)),
            ("http_status", Value::Int16(self.http_status)),
            ("source", Value::Text(Some(&self.source))),
            (
                "source_watermark",
                Value::Int64(Some(self.source_watermark)),
            ),
            ("source_event_id", Value::Text(Some(&self.source_event_id))),
            ("lane", text(&self.lane)),
            ("fast", Value::Bool(self.fast)),
            ("pool", text(&self.pool)),
            ("requested_model", text(&self.requested_model)),
            ("ttfb_ms", Value::Int32(self.ttfb_ms)),
            ("failure_stage", text(&self.failure_stage)),
            ("list_cost_micros", Value::Int64(self.list_cost_micros)),
            (
                "delivered_output_tokens",
                Value::Int64(self.delivered_output_tokens),
            ),
            ("attempt", Value::Int32(self.attempt)),
            ("edge_version", text(&self.edge_version)),
            ("attribution_grain", text(&self.attribution_grain)),
            ("actor_kind", text(&self.actor_kind)),
            ("agent_id", text(&self.agent_id)),
            ("parent_agent_id", text(&self.parent_agent_id)),
            ("experiment_id", text(&self.experiment_id)),
            ("segment_id", text(&self.segment_id)),
            ("tariff_version", text(&self.tariff_version)),
            ("served_model", text(&self.served_model)),
            ("model_provenance", text(&self.model_provenance)),
            ("input_state", text(&self.input_state)),
            ("cache_write_state", text(&self.cache_write_state)),
            ("cache_read_state", text(&self.cache_read_state)),
            ("output_state", text(&self.output_state)),
            ("reasoning_state", text(&self.reasoning_state)),
            ("token_vector", text(&self.token_vector)),
            (
                "native_input_tokens",
                Value::Int64(self.native_input_tokens),
            ),
            (
                "native_cache_read_tokens",
                Value::Int64(self.native_cache_read_tokens),
            ),
            (
                "native_cache_write_tokens",
                Value::Int64(self.native_cache_write_tokens),
            ),
            (
                "native_output_tokens",
                Value::Int64(self.native_output_tokens),
            ),
            (
                "native_reasoning_tokens",
                Value::Int64(self.native_reasoning_tokens),
            ),
            (
                "input_includes_cache",
                Value::Bool(self.input_includes_cache),
            ),
            (
                "output_includes_reasoning",
                Value::Bool(self.output_includes_reasoning),
            ),
            (
                "native_cache_write_5m_tokens",
                Value::Int64(self.native_cache_write_5m_tokens),
            ),
            (
                "native_cache_write_1h_tokens",
                Value::Int64(self.native_cache_write_1h_tokens),
            ),
            ("request_class", text(&self.request_class)),
            ("capacity_class", text(&self.capacity_class)),
            ("client_class", text(&self.client_class)),
            ("service_tier", text(&self.service_tier)),
            ("basis", text(&self.basis)),
            ("turn_key", text(&self.turn_key)),
            ("commission", text(&self.commission)),
            ("request_id", uuid(&self.request_id)),
            ("operation_id", uuid(&self.operation_id)),
            ("settlement_coverage", text(&self.settlement_coverage)),
            ("catalog_revision", text(&self.catalog_revision)),
            ("commission_id", text(&self.commission_id)),
        ]
    }
}

/// The durable facts folded for one commission and counting scope.
///
/// A fact counts in exactly one class (VIBE-3167): settled (it has a settled
/// amount); estimated (no settled amount, not on the subscription basis, a
/// list cost: a call that is or will be billed, counted at its list-price
/// estimate); unpriced (no settled amount, not on the subscription basis, no
/// list cost); unchecked (no settled amount, the subscription basis). A
/// subscription fact's list cost is the list-price equivalent of a call the
/// subscription covered, never an estimate of a billed call, so it is in no
/// sum here. A fact with an unknown basis (none stated) is treated as
/// billed: with a list cost it is estimated and counted, without one it is
/// unpriced. That is the direction a budget needs: it counts, it does not
/// hide.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunLedger {
    /// Sum of facts with a settled micro-dollar value.
    pub settled_micros: u64,
    /// Sum of the list cost of estimated facts.
    pub estimated_micros: u64,
    /// Paid or otherwise unpriced calls with no settled value and no list
    /// cost.
    pub unpriced_calls: u64,
    /// Subscription or recorded calls whose money cannot be checked here.
    pub unchecked_calls: u64,
    /// Settled and estimated facts: the calls the two sums count.
    pub counted_calls: u64,
    /// The unpriced calls an API key served: billed by the provider with no
    /// amount known here. A subset of `unpriced_calls`, never added to it.
    pub api_key_unpriced_calls: u64,
    /// Number of matching facts.
    pub facts: u64,
}

impl RunLedger {
    /// The ledger of the seven figures one adapter read, in the order of
    /// the struct's members. A figure that is below zero or does not fit is
    /// a refusal that names the figure and quotes no value: a sum that
    /// cannot be stated is never read as zero (VIBE-3167). No column
    /// constraint forbids a cost below zero, so a sum can be one.
    ///
    /// Only the adapters call it, so it is compiled where one is: the root
    /// `throttle` crate links this crate with neither adapter feature.
    #[cfg(any(test, feature = "sqlite", feature = "pg"))]
    pub(crate) fn from_sums(sums: [i64; 7]) -> Result<Self, StoreError> {
        const NAMES: [&str; 7] = [
            "settled sum",
            "estimated sum",
            "unpriced count",
            "unchecked count",
            "counted count",
            "API-key unpriced count",
            "fact count",
        ];
        let mut figures = [0u64; 7];
        for (index, sum) in sums.into_iter().enumerate() {
            figures[index] = u64::try_from(sum).map_err(|_| {
                StoreError::Backend(format!(
                    "the run ledger's {} is below zero or out of range",
                    NAMES[index]
                ))
            })?;
        }
        let [settled_micros, estimated_micros, unpriced_calls, unchecked_calls, counted_calls, api_key_unpriced_calls, facts] =
            figures;
        Ok(Self {
            settled_micros,
            estimated_micros,
            unpriced_calls,
            unchecked_calls,
            counted_calls,
            api_key_unpriced_calls,
            facts,
        })
    }
}

/// The exclusive upper end of the commission ids that begin with `prefix`:
/// `prefix` with its last byte raised by one. `prefix` is 1 to 128 bytes of
/// visible ASCII (a commission id's alphabet and bound); anything else is
/// refused, so a prefix range never folds a whole scope and never depends
/// on how a database orders text outside ASCII (VIBE-3730).
#[cfg(any(test, feature = "sqlite", feature = "pg"))]
pub(crate) fn commission_prefix_end(prefix: &str) -> Result<String, StoreError> {
    let refused = || {
        StoreError::InvalidInput("a commission prefix is 1 to 128 bytes of visible ASCII".into())
    };
    let visible = prefix.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
    if prefix.is_empty() || prefix.len() > 128 || !visible {
        return Err(refused());
    }
    let mut end = prefix.as_bytes().to_vec();
    if let Some(last) = end.last_mut() {
        *last += 1;
    }
    String::from_utf8(end).map_err(|_| refused())
}

/// Refuse, before any statement, a uuid column that is not a canonical
/// lower-case uuid: PostgreSQL would refuse it as a type error and SQLite by
/// an unnamed shape CHECK, so both adapters refuse it here, the same way.
pub fn validate_uuids(fact: &FactRow) -> Result<(), StoreError> {
    for (name, value) in fact.columns() {
        if let Value::Uuid(Some(text)) = value {
            require_uuid(name, text)?;
        }
    }
    Ok(())
}

/// The six tokenomics columns of one stored fact, as read back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactDimensions {
    pub native_cache_write_5m_tokens: Option<i64>,
    pub native_cache_write_1h_tokens: Option<i64>,
    pub request_class: Option<String>,
    pub capacity_class: Option<String>,
    pub client_class: Option<String>,
    pub service_tier: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::catalogue::{table, Logical};

    /// VIBE-3173: since 0013 the PostgreSQL cursor is keyed by the
    /// organization's id as text (`scope_key`), so the adapter no longer
    /// normalises the id's spelling through a uuid cast. Every fact writer of
    /// both adapters passes each fact through [`validate_uuids`] before its
    /// first statement, and that refuses any spelling but the canonical
    /// lower-case one, by column name.
    #[test]
    fn an_upper_case_organization_id_is_refused_before_any_statement() {
        let id = "11111111-1111-4111-8111-111111111111";
        let deployment = "22222222-2222-4222-8222-222222222222";
        let organization = "0192a4c2-7d3e-7a10-8b2c-0000000000aa";
        let canonical = FactRow::new(id, 0, deployment, organization, "request", "s", "e");
        assert!(
            validate_uuids(&canonical).is_ok(),
            "the canonical lower-case organization id passes"
        );
        let upper = FactRow::new(
            id,
            0,
            deployment,
            &organization.to_uppercase(),
            "request",
            "s",
            "e",
        );
        match validate_uuids(&upper) {
            Err(StoreError::InvalidInput(reason)) => assert!(
                reason.contains("organization_id") && reason.contains("canonical lower-case uuid"),
                "OBSERVED {reason:?}; EXPECTED the refusal to name organization_id"
            ),
            other => panic!(
                "OBSERVED {other:?}; EXPECTED the upper-case organization id refused before any statement"
            ),
        }
    }

    /// The INSERT both adapters build names every pinned column but the two
    /// the store assigns, in the table's order, each with its logical type.
    /// A field mapped to the wrong column, or a column the row forgot, fails.
    #[test]
    fn the_row_binds_every_caller_column_in_catalogue_order() {
        let row = FactRow::new("i", 0, "d", "o", "request", "s", "e");
        let bound: Vec<(&str, Logical)> = row
            .columns()
            .into_iter()
            .map(|(name, value)| {
                let logical = match value {
                    Value::Uuid(_) => Logical::Uuid,
                    Value::Timestamp(_) => Logical::Timestamp,
                    Value::Int16(_) => Logical::Int16,
                    Value::Int32(_) => Logical::Int32,
                    Value::Int64(_) => Logical::Int64,
                    Value::Text(_) => Logical::Text,
                    Value::Bool(_) => Logical::Bool,
                };
                (name, logical)
            })
            .collect();
        let pinned: Vec<(&str, Logical)> = table("usage_facts")
            .expect("usage_facts is pinned")
            .columns
            .iter()
            .filter(|column| !STORE_ASSIGNED.contains(&column.name))
            .map(|column| (column.name, column.logical))
            .collect();
        assert_eq!(bound, pinned);
    }
}
