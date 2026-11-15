//! The logical schema both dialects must produce, pinned once.
//!
//! [`TABLES`] lists every table, column, key, index and named CHECK of the
//! store with the version that adds it. [`expected`] renders it in one
//! dialect's physical types through the fixed table [`Logical`]; each
//! adapter's `catalogue()` introspects a real store into the same
//! [`Catalogue`] shape, and the parity test compares them. Defaults,
//! row-level security and the SQLite-only shape CHECKs that stand in for
//! PostgreSQL types are dialect detail and not compared.

use std::collections::{BTreeMap, BTreeSet};

use super::Dialect;

/// A column's logical type, and its physical type in each dialect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Logical {
    Uuid,
    /// Microsecond UTC instant: timestamptz, or INTEGER microseconds.
    Timestamp,
    Int16,
    Int32,
    Int64,
    Text,
    Bool,
    /// The fact's ingest watermark: xid8, or INTEGER commit sequence.
    Watermark,
    /// A UTC calendar day: date, or TEXT YYYY-MM-DD.
    Date,
}

impl Logical {
    /// Every logical type.
    pub const ALL: [Logical; 9] = [
        Logical::Uuid,
        Logical::Timestamp,
        Logical::Int16,
        Logical::Int32,
        Logical::Int64,
        Logical::Text,
        Logical::Bool,
        Logical::Watermark,
        Logical::Date,
    ];

    /// The PostgreSQL type as `information_schema.columns.data_type` reports it.
    pub const fn postgres(self) -> &'static str {
        match self {
            Logical::Uuid => "uuid",
            Logical::Timestamp => "timestamp with time zone",
            Logical::Int16 => "smallint",
            Logical::Int32 => "integer",
            Logical::Int64 => "bigint",
            Logical::Text => "text",
            Logical::Bool => "boolean",
            Logical::Watermark => "xid8",
            Logical::Date => "date",
        }
    }

    /// The SQLite STRICT storage type.
    pub const fn sqlite(self) -> &'static str {
        match self {
            Logical::Uuid | Logical::Text | Logical::Date => "TEXT",
            Logical::Timestamp
            | Logical::Int16
            | Logical::Int32
            | Logical::Int64
            | Logical::Bool
            | Logical::Watermark => "INTEGER",
        }
    }

    /// The physical type in `dialect`.
    pub const fn physical(self, dialect: Dialect) -> &'static str {
        match dialect {
            Dialect::Sqlite => self.sqlite(),
            Dialect::Postgres => self.postgres(),
        }
    }
}

/// The fixed table, read from PostgreSQL to SQLite: the SQLite type a
/// PostgreSQL column of `data_type` must have, or `None` for a type the
/// store does not use.
pub fn sqlite_type_for_postgres(data_type: &str) -> Option<&'static str> {
    Logical::ALL
        .iter()
        .find(|logical| logical.postgres() == data_type)
        .map(|logical| logical.sqlite())
}

/// One pinned column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColumnSpec {
    pub name: &'static str,
    pub logical: Logical,
    pub nullable: bool,
    /// The migration that adds it.
    pub since: u64,
}

/// One pinned table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableSpec {
    /// The logical name, without the dialect's namespace.
    pub name: &'static str,
    pub since: u64,
    pub columns: &'static [ColumnSpec],
    /// The primary key's constraint name and columns, when it has one.
    pub primary_key: Option<(&'static str, &'static [&'static str])>,
    /// Unique keys (a constraint, or in SQLite a unique index under the
    /// constraint's name): name, columns and the migration that adds it.
    pub uniques: &'static [(&'static str, &'static [&'static str], u64)],
    /// Non-unique indexes: name and columns.
    pub indexes: &'static [(&'static str, &'static [&'static str])],
    /// Named CHECKs and the migration that adds each.
    pub checks: &'static [(&'static str, u64)],
}

const fn col(name: &'static str, logical: Logical, nullable: bool, since: u64) -> ColumnSpec {
    ColumnSpec {
        name,
        logical,
        nullable,
        since,
    }
}

use Logical::{Bool, Date, Int16, Int32, Int64, Text, Timestamp, Uuid, Watermark};

const JOURNAL_COLUMNS: &[ColumnSpec] = &[
    col("version", Int64, false, 1),
    col("applied_ms", Int64, false, 1),
    col("sha256", Text, false, 1),
];

/// `hv_inference.usage_facts`, in the donor's physical column order (0009,
/// 0016, 0033, 0054), then this store's 0002.
pub const USAGE_FACT_COLUMNS: &[ColumnSpec] = &[
    // 0009
    col("id", Uuid, false, 1),
    col("occurred_at", Timestamp, false, 1),
    col("deployment_id", Uuid, false, 1),
    col("organization_id", Uuid, false, 1),
    col("team_id", Uuid, true, 1),
    col("user_id", Uuid, true, 1),
    col("workspace_id", Uuid, true, 1),
    col("session_id", Uuid, true, 1),
    col("machine_id", Uuid, true, 1),
    col("authority_id", Uuid, true, 1),
    col("account_id", Uuid, true, 1),
    col("provider", Text, true, 1),
    col("model", Text, true, 1),
    col("kind", Text, false, 1),
    col("flow_key", Text, true, 1),
    col("request_count", Int32, false, 1),
    col("input_tokens", Int64, true, 1),
    col("cache_write_tokens", Int64, true, 1),
    col("cache_read_tokens", Int64, true, 1),
    col("output_tokens", Int64, true, 1),
    col("settled_cost_micros", Int64, true, 1),
    col("latency_ms", Int32, true, 1),
    col("refusal_reason", Text, true, 1),
    col("http_status", Int16, true, 1),
    col("source", Text, false, 1),
    col("source_watermark", Int64, false, 1),
    col("ingested_at", Timestamp, false, 1),
    // 0016
    col("source_event_id", Text, false, 1),
    col("ingest_xid8", Watermark, false, 1),
    // 0033
    col("lane", Text, true, 1),
    col("fast", Bool, true, 1),
    col("pool", Text, true, 1),
    col("requested_model", Text, true, 1),
    col("ttfb_ms", Int32, true, 1),
    col("failure_stage", Text, true, 1),
    col("list_cost_micros", Int64, true, 1),
    col("delivered_output_tokens", Int64, true, 1),
    col("attempt", Int32, true, 1),
    col("edge_version", Text, true, 1),
    col("attribution_grain", Text, true, 1),
    col("actor_kind", Text, true, 1),
    col("agent_id", Text, true, 1),
    col("parent_agent_id", Text, true, 1),
    // 0054
    col("experiment_id", Text, true, 1),
    col("segment_id", Text, true, 1),
    col("tariff_version", Text, true, 1),
    col("served_model", Text, true, 1),
    col("model_provenance", Text, true, 1),
    col("input_state", Text, true, 1),
    col("cache_write_state", Text, true, 1),
    col("cache_read_state", Text, true, 1),
    col("output_state", Text, true, 1),
    col("reasoning_state", Text, true, 1),
    col("token_vector", Text, true, 1),
    col("native_input_tokens", Int64, true, 1),
    col("native_cache_read_tokens", Int64, true, 1),
    col("native_cache_write_tokens", Int64, true, 1),
    col("native_output_tokens", Int64, true, 1),
    col("native_reasoning_tokens", Int64, true, 1),
    col("input_includes_cache", Bool, true, 1),
    col("output_includes_reasoning", Bool, true, 1),
    // This store's 0002 (BEY-7571, BEY-7574, BEY-7575)
    col("native_cache_write_5m_tokens", Int64, true, 2),
    col("native_cache_write_1h_tokens", Int64, true, 2),
    col("request_class", Text, true, 2),
    col("capacity_class", Text, true, 2),
    col("client_class", Text, true, 2),
    col("service_tier", Text, true, 2),
    // This store's 0004: the per-organization watermark (team wave spec §4).
    col("fact_seq", Int64, false, 4),
    // This store's 0006 (team wave PR 6): the cost basis, the turn key
    // (display only), the commission and the R5 join keys.
    col("basis", Text, true, 6),
    col("turn_key", Text, true, 6),
    col("commission", Text, true, 6),
    col("request_id", Uuid, true, 6),
    col("operation_id", Uuid, true, 6),
    col("settlement_coverage", Text, true, 6),
    col("catalog_revision", Text, false, 8),
    col("scope_key", Text, false, 13),
];

const FACT_SEQ_CURSOR_COLUMNS: &[ColumnSpec] = &[
    col("organization_id", Uuid, false, 4),
    col("scope_key", Text, false, 13),
    col("next_seq", Int64, false, 4),
];

const REQUEST_CLASS_DAILY_COLUMNS: &[ColumnSpec] = &[
    col("bucket_date", Date, false, 3),
    col("deployment_id", Uuid, false, 3),
    col("organization_id", Uuid, false, 3),
    col("team_id", Uuid, true, 3),
    col("user_id", Uuid, true, 3),
    col("attribution_grain", Text, true, 3),
    col("grain_mask", Int16, false, 3),
    col("provider", Text, true, 3),
    col("model", Text, true, 3),
    col("capacity_class", Text, true, 3),
    col("request_class", Text, true, 3),
    col("service_tier", Text, true, 3),
    col("request_count", Int64, false, 3),
    col("refusal_count", Int64, false, 3),
    col("input_tokens_sum", Int64, true, 3),
    col("input_tokens_measured", Int64, false, 3),
    col("cache_write_tokens_sum", Int64, true, 3),
    col("cache_write_tokens_measured", Int64, false, 3),
    col("cache_read_tokens_sum", Int64, true, 3),
    col("cache_read_tokens_measured", Int64, false, 3),
    col("output_tokens_sum", Int64, true, 3),
    col("output_tokens_measured", Int64, false, 3),
    col("delivered_output_tokens_sum", Int64, true, 3),
    col("delivered_output_tokens_measured", Int64, false, 3),
    col("cache_write_5m_tokens_sum", Int64, true, 3),
    col("cache_write_5m_tokens_measured", Int64, false, 3),
    col("cache_write_1h_tokens_sum", Int64, true, 3),
    col("cache_write_1h_tokens_measured", Int64, false, 3),
    col("settled_cost_micros_sum", Int64, true, 3),
    col("settled_cost_micros_measured", Int64, false, 3),
    col("list_cost_micros_sum", Int64, true, 3),
    col("list_cost_micros_measured", Int64, false, 3),
    col("last_fact_watermark", Int64, false, 3),
];

// This store's 0005: the remote path's request record (DM-HVI-REQUEST) and
// introspection verdict (DM-HVI-INTROSPECTION), team wave PR 5.
const REQUEST_COLUMNS: &[ColumnSpec] = &[
    col("request_id", Uuid, false, 5),
    col("operation_id", Uuid, true, 5),
    col("received_at", Timestamp, false, 5),
    col("ingress", Text, false, 5),
    col("route", Text, false, 5),
    col("refusal", Text, true, 5),
    col("principal_kind", Text, true, 5),
    col("principal_id", Text, true, 5),
    col("organization_id", Uuid, true, 5),
    col("machine_id", Text, true, 5),
    col("session_method", Text, true, 5),
    col("key_thumbprint", Text, true, 5),
    col("actor_kind", Text, true, 5),
    col("actor_id", Text, true, 5),
    col("role", Text, true, 5),
    col("lane", Text, true, 5),
    col("attribution", Text, true, 5),
    col("settings_revision", Int64, true, 5),
    col("capacity_cause", Text, true, 5),
    col("capacity_scope", Text, true, 5),
    col("payload_digest", Text, true, 11),
    col("request_class", Text, true, 11),
    col("catalog_revision", Text, true, 11),
    col("outcome", Text, true, 11),
];

const INTROSPECTION_VERDICT_COLUMNS: &[ColumnSpec] = &[
    col("request_id", Uuid, false, 5),
    col("organization_id", Uuid, true, 5),
    col("verdict", Text, false, 5),
    col("answered_ms", Int64, false, 5),
];

// 0005 too: the per-person cap's admission rows (DM-HVI-ADMISSION); PR 6
// adds the budget domain's columns.
const ADMISSION_COLUMNS: &[ColumnSpec] = &[
    col("request_id", Uuid, false, 5),
    col("organization_id", Uuid, false, 5),
    col("principal_id", Text, false, 5),
    col("in_flight_before", Int32, true, 5),
    col("cap", Int32, true, 5),
    col("cap_source", Text, true, 5),
    col("verdict", Text, false, 5),
    col("cause", Text, true, 5),
    col("scope", Text, true, 5),
    col("detail", Text, true, 5),
    col("retry_after_ms", Int64, true, 5),
    col("budget_domain", Text, true, 6),
    col("reserved_micros", Int64, true, 6),
    col("burn_before_micros", Int64, true, 6),
    col("operation_id", Uuid, true, 6),
    col("catalog_revision", Text, true, 6),
];

// This store's 0006 (team wave PR 6): the policy application record
// (DM-HVI-POLICY-APPLICATION).
const POLICY_APPLICATION_COLUMNS: &[ColumnSpec] = &[
    col("organization_id", Uuid, false, 6),
    col("settings_revision", Int64, false, 6),
    col("observed_at", Timestamp, false, 6),
    col("applied_at", Timestamp, true, 6),
    col("default_model", Text, true, 6),
    col("daily_budget_pool", Text, true, 6),
    col("daily_budget_kind", Text, true, 6),
    col("daily_budget_micros", Int64, true, 6),
    col("per_person_concurrency", Int32, true, 6),
    col("cap_source", Text, false, 6),
    col("source", Text, false, 6),
    col("default_model_refusal", Text, true, 6),
    col("budget_valuation_basis", Text, true, 6),
];

// This store's 0006 (team wave PR 6): the team daily budget authority
// (DM-HVI-TEAM-BURN), one row per money domain.
const TEAM_BUDGET_BURN_COLUMNS: &[ColumnSpec] = &[
    col("organization_id", Uuid, false, 6),
    col("pool", Text, false, 6),
    col("kind", Text, false, 6),
    col("utc_day", Date, false, 6),
    col("amount_micros", Int64, false, 6),
    col("burn_micros", Int64, false, 6),
    col("held_micros", Int64, false, 6),
    col("settings_revision", Int64, false, 6),
    col("updated_at", Timestamp, false, 6),
    col("valuation_basis", Text, false, 6),
    col("burn_known_micros", Int64, false, 6),
    col("burn_unknown_micros", Int64, false, 6),
    col("settled_calls", Int64, false, 6),
    col("unknown_calls", Int64, false, 6),
    col("pending_calls", Int64, false, 6),
];

/// The one table that holds a team's budget amount, and its domain key: the
/// team daily budget is the overflow pool's cap, so no other table holds a
/// cap row (team wave PR 6; `crate::team_budget::second_authority_findings`).
pub const TEAM_BUDGET_TABLE: &str = "team_budget_burn";

/// `hv_inference.sign_audit` (DM-HVI-SIGN, 0007): the signer's audit record
/// on a `remote-client` machine.
const SIGN_AUDIT_COLUMNS: &[ColumnSpec] = &[
    col("at", Timestamp, false, 7),
    col("op", Text, false, 7),
    col("purpose", Text, false, 7),
    col("server", Text, false, 7),
    col("htm", Text, true, 7),
    col("route", Text, true, 7),
    col("peer_uid", Int64, false, 7),
    col("identified_by", Text, true, 7),
    col("artifact_id", Text, true, 7),
    col("artifact_digest", Text, true, 7),
    col("executable_path", Text, true, 7),
    col("release_id", Text, true, 7),
    col("outcome", Text, false, 7),
    col("lease_expires_at", Timestamp, true, 7),
];

/// `hv_inference.request_journal` (DM-HVI-CLIENT-JOURNAL, 0007): the client
/// journal of forwarded `infer` frames on a `remote-client` machine.
const REQUEST_JOURNAL_COLUMNS: &[ColumnSpec] = &[
    col("operation_id", Text, false, 7),
    col("request_id", Text, true, 7),
    col("server", Text, false, 7),
    col("started_at", Timestamp, false, 7),
    col("ended_at", Timestamp, true, 7),
    col("outcome", Text, true, 7),
    col("settings_revision_seen", Int64, true, 7),
];

const QUOTA_OBSERVATION_COLUMNS: &[ColumnSpec] = &[
    col("organization_id", Uuid, false, 9),
    col("pool", Text, false, 9),
    col("kind", Text, false, 9),
    col("observed_at", Timestamp, false, 9),
    col("utilisation_ppm", Int32, true, 9),
    col("source", Text, false, 9),
];
const USAGE_READ_COLUMNS: &[ColumnSpec] = &[
    col("read_id", Uuid, false, 9),
    col("read_at", Timestamp, false, 9),
    col("reader_principal_id", Text, false, 9),
    col("organization_id", Uuid, false, 9),
    col("role", Text, false, 9),
    col("window_from", Timestamp, false, 9),
    col("window_to", Timestamp, false, 9),
    col("commission", Text, true, 9),
    col("facts_through", Int64, false, 9),
];

/// Every table of the store at [`super::WRITER_SCHEMA`].
pub const TABLES: [TableSpec; 14] = [
    TableSpec {
        name: "spent_jti",
        since: 12,
        columns: &[
            col("key_thumbprint", Text, false, 12),
            col("jti", Text, false, 12),
            col("iat", Int64, false, 12),
        ],
        primary_key: Some(("spent_jti_pkey", &["key_thumbprint", "jti"])),
        uniques: &[],
        indexes: &[("spent_jti_iat_ix", &["iat"])],
        checks: &[],
    },
    TableSpec {
        name: "schema_migrations",
        since: 1,
        columns: JOURNAL_COLUMNS,
        primary_key: Some(("schema_migrations_pkey", &["version"])),
        uniques: &[],
        indexes: &[],
        checks: &[
            ("schema_migrations_version_check", 1),
            ("schema_migrations_sha256_check", 1),
        ],
    },
    TableSpec {
        name: "usage_facts",
        since: 1,
        columns: USAGE_FACT_COLUMNS,
        primary_key: Some(("usage_facts_pkey", &["id", "occurred_at"])),
        uniques: &[
            (
                "facts_source_identity",
                &["deployment_id", "source", "source_event_id", "occurred_at"],
                1,
            ),
            (
                "facts_organization_fact_seq_key",
                &["organization_id", "fact_seq"],
                4,
            ),
            ("facts_scope_fact_seq_key", &["scope_key", "fact_seq"], 13),
        ],
        indexes: &[
            (
                "facts_organization_occurred_ix",
                &["organization_id", "occurred_at"],
            ),
            ("facts_session_ix", &["session_id"]),
            ("facts_ingest_xid_ix", &["ingest_xid8"]),
        ],
        checks: &[
            ("facts_provider_check", 1),
            ("facts_kind_check", 1),
            ("facts_lane_check", 1),
            ("facts_attribution_grain_check", 1),
            ("facts_model_provenance_check", 1),
            ("facts_input_state_check", 1),
            ("facts_cache_write_state_check", 1),
            ("facts_cache_read_state_check", 1),
            ("facts_output_state_check", 1),
            ("facts_reasoning_state_check", 1),
            ("facts_token_vector_check", 1),
            ("facts_grain_user_check", 1),
            ("facts_input_state_count_check", 1),
            ("facts_cache_write_state_count_check", 1),
            ("facts_cache_read_state_count_check", 1),
            ("facts_output_state_count_check", 1),
            ("facts_reasoning_state_count_check", 1),
            ("facts_served_model_provenance_check", 1),
            ("facts_cache_write_split_sum_check", 2),
            ("facts_cache_write_split_nonnegative_check", 2),
            ("facts_request_class_check", 2),
            ("facts_capacity_class_check", 2),
            ("facts_client_class_check", 2),
            ("facts_service_tier_check", 2),
            ("facts_fact_seq_check", 4),
            ("facts_basis_check", 6),
            ("facts_commission_check", 6),
            ("facts_settlement_coverage_check", 6),
            ("facts_catalog_revision_check", 8),
            ("facts_scope_key_check", 13),
        ],
    },
    TableSpec {
        name: "request_class_daily",
        since: 3,
        columns: REQUEST_CLASS_DAILY_COLUMNS,
        primary_key: None,
        uniques: &[],
        indexes: &[
            (
                "request_class_daily_org_bucket_ix",
                &["organization_id", "grain_mask", "bucket_date"],
            ),
            (
                "request_class_daily_deployment_bucket_ix",
                &["deployment_id", "bucket_date"],
            ),
        ],
        checks: &[
            ("request_class_daily_grain_mask_check", 3),
            ("request_class_daily_capacity_class_check", 3),
            ("request_class_daily_request_class_check", 3),
            ("request_class_daily_service_tier_check", 3),
            ("request_class_daily_grain_check", 3),
        ],
    },
    TableSpec {
        name: "fact_seq_cursors",
        since: 4,
        columns: FACT_SEQ_CURSOR_COLUMNS,
        primary_key: Some(("fact_seq_cursors_pkey", &["organization_id"])),
        uniques: &[],
        indexes: &[],
        checks: &[
            ("fact_seq_cursors_next_seq_check", 4),
            ("fact_seq_cursors_scope_check", 13),
        ],
    },
    TableSpec {
        name: "requests",
        since: 5,
        columns: REQUEST_COLUMNS,
        primary_key: Some(("requests_pkey", &["request_id"])),
        uniques: &[
            (
                "requests_live_operation_key",
                &["organization_id", "operation_id"],
                11,
            ),
            ("requests_live_local_operation_key", &["operation_id"], 11),
        ],
        indexes: &[
            ("requests_operation_ix", &["operation_id"]),
            (
                "requests_organization_received_ix",
                &["organization_id", "received_at"],
            ),
        ],
        checks: &[
            ("requests_ingress_check", 5),
            ("requests_route_check", 5),
            ("requests_principal_kind_check", 5),
            ("requests_session_method_check", 5),
            ("requests_key_thumbprint_check", 5),
            ("requests_actor_kind_check", 5),
            ("requests_role_check", 5),
            ("requests_capacity_cause_check", 5),
            ("requests_capacity_scope_check", 5),
            ("requests_refusal_check", 5),
            ("requests_actor_check", 5),
            ("requests_capacity_pair_check", 5),
            ("requests_remote_stamp_check", 5),
            ("requests_outcome_check", 11),
        ],
    },
    TableSpec {
        name: "introspection_verdicts",
        since: 5,
        columns: INTROSPECTION_VERDICT_COLUMNS,
        primary_key: Some(("introspection_verdicts_pkey", &["request_id"])),
        uniques: &[],
        indexes: &[],
        checks: &[
            ("introspection_verdicts_verdict_check", 5),
            ("introspection_verdicts_answered_ms_check", 5),
        ],
    },
    TableSpec {
        name: "admissions",
        since: 5,
        columns: ADMISSION_COLUMNS,
        primary_key: Some(("admissions_pkey", &["request_id"])),
        uniques: &[],
        indexes: &[(
            "admissions_organization_principal_ix",
            &["organization_id", "principal_id"],
        )],
        checks: &[
            ("admissions_in_flight_before_check", 5),
            ("admissions_cap_check", 5),
            ("admissions_cap_source_check", 5),
            ("admissions_verdict_check", 5),
            ("admissions_cause_check", 5),
            ("admissions_scope_check", 5),
            ("admissions_detail_check", 5),
            ("admissions_retry_after_ms_check", 5),
            ("admissions_refusal_check", 5),
            ("admissions_detail_pair_check", 5),
            ("admissions_budget_domain_check", 6),
            ("admissions_reserved_micros_check", 6),
            ("admissions_burn_before_micros_check", 6),
            ("admissions_operation_id_check", 6),
            ("admissions_catalog_revision_check", 6),
        ],
    },
    TableSpec {
        name: "policy_applications",
        since: 6,
        columns: POLICY_APPLICATION_COLUMNS,
        primary_key: Some((
            "policy_applications_pkey",
            &["organization_id", "settings_revision"],
        )),
        uniques: &[],
        indexes: &[],
        checks: &[
            ("policy_applications_settings_revision_check", 6),
            ("policy_applications_default_model_check", 6),
            ("policy_applications_daily_budget_pool_check", 6),
            ("policy_applications_daily_budget_kind_check", 6),
            ("policy_applications_daily_budget_micros_check", 6),
            ("policy_applications_per_person_concurrency_check", 6),
            ("policy_applications_source_check", 6),
            ("policy_applications_daily_budget_check", 6),
            ("policy_applications_cap_source_check", 6),
            ("policy_applications_applied_check", 6),
            ("policy_applications_default_model_refusal_check", 6),
            ("policy_applications_refused_model_check", 6),
            ("policy_applications_budget_valuation_basis_check", 6),
            ("policy_applications_budget_valuation_check", 6),
        ],
    },
    TableSpec {
        name: TEAM_BUDGET_TABLE,
        since: 6,
        columns: TEAM_BUDGET_BURN_COLUMNS,
        primary_key: Some((
            "team_budget_burn_pkey",
            &["organization_id", "pool", "kind", "utc_day"],
        )),
        uniques: &[],
        indexes: &[],
        checks: &[
            ("team_budget_burn_pool_check", 6),
            ("team_budget_burn_kind_check", 6),
            ("team_budget_burn_amount_micros_check", 6),
            ("team_budget_burn_burn_micros_check", 6),
            ("team_budget_burn_held_micros_check", 6),
            ("team_budget_burn_settings_revision_check", 6),
            ("team_budget_burn_valuation_basis_check", 6),
            ("team_budget_burn_parts_check", 6),
            ("team_budget_burn_calls_check", 6),
            ("team_budget_burn_conservation_check", 6),
        ],
    },
    TableSpec {
        name: "sign_audit",
        since: 7,
        columns: SIGN_AUDIT_COLUMNS,
        primary_key: None,
        uniques: &[],
        indexes: &[("sign_audit_at_ix", &["at"])],
        checks: &[
            ("sign_audit_op_check", 7),
            ("sign_audit_purpose_check", 7),
            ("sign_audit_server_check", 7),
            ("sign_audit_peer_uid_check", 7),
            ("sign_audit_identified_by_check", 7),
            ("sign_audit_artifact_digest_check", 7),
            ("sign_audit_outcome_check", 7),
            ("sign_audit_path_beside_digest_check", 7),
            ("sign_audit_route_check", 7),
            ("sign_audit_admitted_check", 7),
            ("sign_audit_lease_check", 7),
        ],
    },
    TableSpec {
        name: "request_journal",
        since: 7,
        columns: REQUEST_JOURNAL_COLUMNS,
        primary_key: Some(("request_journal_pkey", &["operation_id", "started_at"])),
        uniques: &[],
        indexes: &[("request_journal_started_ix", &["started_at"])],
        checks: &[
            ("request_journal_operation_id_check", 7),
            ("request_journal_request_id_check", 7),
            ("request_journal_server_check", 7),
            ("request_journal_outcome_check", 7),
            ("request_journal_settings_revision_check", 7),
            ("request_journal_ended_check", 7),
        ],
    },
    TableSpec {
        name: "quota_observations",
        since: 9,
        columns: QUOTA_OBSERVATION_COLUMNS,
        primary_key: Some((
            "quota_observations_pkey",
            &["organization_id", "pool", "kind", "observed_at"],
        )),
        uniques: &[],
        indexes: &[],
        checks: &[
            ("quota_observations_pool_check", 9),
            ("quota_observations_kind_check", 9),
            ("quota_observations_utilisation_check", 9),
            ("quota_observations_source_check", 9),
        ],
    },
    TableSpec {
        name: "usage_reads",
        since: 9,
        columns: USAGE_READ_COLUMNS,
        primary_key: Some(("usage_reads_pkey", &["read_id"])),
        uniques: &[],
        indexes: &[(
            "usage_reads_organization_watermark_ix",
            &["organization_id", "facts_through"],
        )],
        checks: &[
            ("usage_reads_reader_check", 9),
            ("usage_reads_role_check", 9),
            ("usage_reads_commission_check", 9),
            ("usage_reads_facts_through_check", 9),
            ("usage_reads_window_check", 9),
        ],
    },
];

/// Indexes added to existing tables: table, name, columns and version.
pub const INDEX_ADDITIONS: &[(&str, &str, &[&str], u64)] = &[
    (
        "usage_facts",
        "facts_organization_request_ix",
        &["organization_id", "request_id"],
        9,
    ),
    (
        "usage_facts",
        "facts_organization_operation_request_ix",
        &["organization_id", "operation_id", "request_id"],
        9,
    ),
];

/// CHECKs retired by later pairs: table, name and removal version. The
/// original declaration remains pinned for historical-schema validation.
pub const CHECK_REMOVALS: &[(&str, &str, u64)] = &[("usage_facts", "facts_provider_check", 8)];

/// Unique keys removed by a later rebuild, kept here so historical catalogue
/// versions still describe the schema that their migration created.
pub const UNIQUE_REMOVALS: &[(&str, &str, u64)] =
    &[("usage_facts", "facts_organization_fact_seq_key", 13)];

/// Columns removed by a later rebuild.
pub const COLUMN_REMOVALS: &[(&str, &str, u64)] = &[("fact_seq_cursors", "organization_id", 13)];

/// Columns a later rebuild made nullable: the personal profile's facts carry
/// no organization (0013 derives `scope_key` from it, `local` when absent).
pub const NULLABLE_SINCE: &[(&str, &str, u64)] = &[("usage_facts", "organization_id", 13)];

/// The pinned spec of a logical table.
pub fn table(name: &str) -> Option<&'static TableSpec> {
    TABLES.iter().find(|table| table.name == name)
}

/// The columns of the key named `constraint` on `table` (its primary key or
/// a unique constraint), as a dialect that reports a key by name refuses it.
pub fn key_columns(table_name: &str, constraint: &str) -> Option<Vec<String>> {
    let spec = table(table_name)?;
    if table_name == "fact_seq_cursors" && constraint == "fact_seq_cursors_pkey" {
        return Some(vec!["scope_key".to_owned()]);
    }
    let columns = match spec.primary_key {
        Some((name, columns)) if name == constraint => columns,
        _ => {
            spec.uniques
                .iter()
                .find(|(name, _, _)| *name == constraint)?
                .1
        }
    };
    Some(columns.iter().map(|c| (*c).to_owned()).collect())
}

/// A store's shape, observed by introspection or rendered from [`TABLES`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Catalogue {
    /// By logical name.
    pub tables: BTreeMap<String, TableShape>,
}

/// One table's shape.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableShape {
    /// In ordinal order.
    pub columns: Vec<ColumnShape>,
    /// The primary key's columns in key order; empty when there is none.
    pub primary_key: Vec<String>,
    /// Each unique key's columns in key order: a unique constraint, or a
    /// unique index that backs no constraint (SQLite's `CREATE UNIQUE INDEX`).
    pub uniques: BTreeSet<Vec<String>>,
    /// Non-unique indexes that back no constraint: name to columns.
    pub indexes: BTreeMap<String, Vec<String>>,
    /// Named CHECK constraints.
    pub checks: BTreeSet<String>,
}

/// One column's shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnShape {
    pub name: String,
    /// The dialect's physical type, as introspection reports it.
    pub physical_type: String,
    pub nullable: bool,
}

/// The catalogue a store of `dialect` at writer schema `version` must have.
///
/// Column order is part of the pin, per dialect, and each dialect's order is
/// the one its store really has. A table's spec lists its columns in the
/// order a rebuilt table has them, which is SQLite's: a SQLite migration that
/// changes a table's shape rebuilds it. PostgreSQL alters a table in place,
/// so its columns stand in the order their migrations added them: the spec's
/// order, sorted stably by `since`. The two orders are the same for every
/// table but `fact_seq_cursors`, whose 0013 adds `scope_key` and drops
/// `organization_id` (VIBE-3173): SQLite holds `(scope_key, next_seq)`,
/// PostgreSQL `(next_seq, scope_key)`. No statement reads a table of this
/// store by position, so the order has no reader; a member that makes it
/// matter rebuilds the table in a new migration and never edits an applied
/// one.
pub fn expected(dialect: Dialect, version: u64) -> Catalogue {
    let owned = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    let mut catalogue = Catalogue::default();
    for spec in TABLES.iter().filter(|table| table.since <= version) {
        let mut columns: Vec<&ColumnSpec> = spec
            .columns
            .iter()
            .filter(|column| {
                column.since <= version
                    && !COLUMN_REMOVALS.iter().any(|(table, removed, at)| {
                        *table == spec.name && column.name == *removed && version >= *at
                    })
            })
            .collect();
        if dialect == Dialect::Postgres {
            // Stable: columns one migration added keep the spec's order.
            columns.sort_by_key(|column| column.since);
        }
        let shape = TableShape {
            columns: columns
                .into_iter()
                .map(|column| ColumnShape {
                    name: column.name.to_owned(),
                    physical_type: column.logical.physical(dialect).to_owned(),
                    nullable: column.nullable
                        || NULLABLE_SINCE.iter().any(|(table, name, at)| {
                            *table == spec.name && column.name == *name && version >= *at
                        }),
                })
                .collect(),
            primary_key: if spec.name == "fact_seq_cursors" && version >= 13 {
                owned(&["scope_key"])
            } else {
                spec.primary_key
                    .map(|(_, cols)| owned(cols))
                    .unwrap_or_default()
            },
            uniques: spec
                .uniques
                .iter()
                .filter(|(name, _, since)| {
                    *since <= version
                        && !UNIQUE_REMOVALS.iter().any(|(table, removed, at)| {
                            *table == spec.name && *name == *removed && version >= *at
                        })
                })
                .map(|(_, cols, _)| owned(cols))
                .collect(),
            indexes: spec
                .indexes
                .iter()
                .map(|(name, cols)| ((*name).to_owned(), owned(cols)))
                .chain(
                    INDEX_ADDITIONS
                        .iter()
                        .filter(|(table, _, _, since)| *table == spec.name && *since <= version)
                        .map(|(_, name, cols, _)| ((*name).to_owned(), owned(cols))),
                )
                .collect(),
            checks: spec
                .checks
                .iter()
                .filter(|(name, since)| {
                    *since <= version
                        && !CHECK_REMOVALS.iter().any(|(table, removed, at)| {
                            *table == spec.name && name == removed && version >= *at
                        })
                })
                .map(|(name, _)| (*name).to_owned())
                .collect(),
        };
        catalogue.tables.insert(spec.name.to_owned(), shape);
    }
    catalogue
}

impl Catalogue {
    /// This PostgreSQL catalogue with every column type mapped to its SQLite
    /// type by the fixed table: equal to the SQLite store's catalogue exactly
    /// when the pair agrees. A type outside the table is an error.
    pub fn postgres_as_sqlite(&self) -> Result<Catalogue, String> {
        let mut mapped = self.clone();
        for (table, shape) in &mut mapped.tables {
            for column in &mut shape.columns {
                let sqlite = sqlite_type_for_postgres(&column.physical_type).ok_or_else(|| {
                    format!(
                        "{table}.{}: PostgreSQL type {:?} is not in the fixed table",
                        column.name, column.physical_type
                    )
                })?;
                column.physical_type = sqlite.to_owned();
            }
        }
        Ok(mapped)
    }
}

/// The CHECK constraint names a SQLite `CREATE TABLE` text declares
/// (`CONSTRAINT <name> CHECK`), with `--` comments removed. SQLite keeps the
/// statement as written and appends each `ADD COLUMN` definition, so this is
/// how SQLite introspects a CHECK's name.
pub fn named_checks_in_sql(sql: &str) -> BTreeSet<String> {
    let stripped: String = sql
        .lines()
        .map(|line| line.split("--").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let tokens: Vec<&str> = stripped
        .split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ',')
        .filter(|token| !token.is_empty())
        .collect();
    tokens
        .windows(3)
        .filter(|w| w[0].eq_ignore_ascii_case("CONSTRAINT") && w[2].eq_ignore_ascii_case("CHECK"))
        .map(|w| w[1].to_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::migrations::MIGRATIONS;

    #[test]
    fn the_fixed_table_maps_every_logical_type_and_nothing_else() {
        for logical in Logical::ALL {
            assert_eq!(
                sqlite_type_for_postgres(logical.postgres()),
                Some(logical.sqlite())
            );
        }
        assert_eq!(sqlite_type_for_postgres("numeric"), None);
        assert_eq!(sqlite_type_for_postgres("USER-DEFINED"), None);
    }

    #[test]
    fn every_pinned_name_is_unique_within_its_table_and_index_names_store_wide() {
        let mut index_names = BTreeSet::new();
        for spec in &TABLES {
            let columns: BTreeSet<&str> = spec.columns.iter().map(|c| c.name).collect();
            assert_eq!(
                columns.len(),
                spec.columns.len(),
                "{}: a column repeats",
                spec.name
            );
            let checks: BTreeSet<&str> = spec.checks.iter().map(|c| c.0).collect();
            assert_eq!(
                checks.len(),
                spec.checks.len(),
                "{}: a CHECK repeats",
                spec.name
            );
            let uniques = spec.uniques.iter().map(|(name, cols, _)| (name, cols));
            for (name, cols) in spec
                .indexes
                .iter()
                .map(|(name, cols)| (name, cols))
                .chain(uniques)
                .chain(
                    INDEX_ADDITIONS
                        .iter()
                        .filter(|(table, _, _, _)| *table == spec.name)
                        .map(|(_, name, cols, _)| (name, cols)),
                )
            {
                assert!(
                    index_names.insert(*name),
                    "index {name} repeats in the store"
                );
                for column in *cols {
                    assert!(columns.contains(column), "{name}: {column} is not a column");
                }
            }
            for column in spec.columns {
                assert!(column.since >= spec.since && column.since <= crate::store::WRITER_SCHEMA);
            }
        }
    }

    /// Every named CHECK the pinned catalogue lists is declared by name in
    /// both dialects' files of the pair that adds it, and the files declare no
    /// other: the catalogue and the SQL cannot drift apart unseen.
    #[test]
    fn the_pinned_checks_are_the_checks_each_pair_declares() {
        for dialect in Dialect::ALL {
            for migration in MIGRATIONS {
                let declared = named_checks_in_sql(migration.sql(dialect));
                let mut pinned: BTreeSet<String> = TABLES
                    .iter()
                    .flat_map(|t| t.checks.iter())
                    .filter(|(_, since)| *since == migration.version)
                    .map(|(name, _)| (*name).to_owned())
                    .collect();
                // SQLite redeclares surviving CHECKs when it rebuilds a
                // table. Hold that full declaration to the versioned schema.
                for table in &TABLES {
                    if table.since < migration.version
                        && migration
                            .sql(dialect)
                            .contains(&format!("CREATE TABLE {} (", dialect.table(table.name)))
                    {
                        pinned.extend(
                            expected(dialect, migration.version).tables[table.name]
                                .checks
                                .clone(),
                        );
                    }
                }
                assert_eq!(declared, pinned, "{dialect:?} {}", migration.file_name());
            }
        }
    }

    fn column_names(dialect: Dialect, version: u64, table: &str) -> Vec<String> {
        expected(dialect, version).tables[table]
            .columns
            .iter()
            .map(|column| column.name.clone())
            .collect()
    }

    /// VIBE-3173: the explicit pin of `fact_seq_cursors`' column order, per
    /// dialect. PostgreSQL's 0013 alters the table in place (the new column
    /// stands last); SQLite's rebuilds it. Before 0013 the two agree.
    #[test]
    fn the_cursor_table_s_column_order_is_pinned_per_dialect() {
        for dialect in Dialect::ALL {
            assert_eq!(
                column_names(dialect, 12, "fact_seq_cursors"),
                ["organization_id", "next_seq"],
                "{dialect:?} before 0013"
            );
        }
        assert_eq!(
            column_names(Dialect::Sqlite, 13, "fact_seq_cursors"),
            ["scope_key", "next_seq"],
            "SQLite rebuilds the table in the spec's order"
        );
        assert_eq!(
            column_names(Dialect::Postgres, 13, "fact_seq_cursors"),
            ["next_seq", "scope_key"],
            "PostgreSQL adds scope_key in place, after next_seq"
        );
    }

    /// The PostgreSQL order (columns in the order their migrations added
    /// them) is a model of ALTER TABLE, not an exception list: at every
    /// version it differs from the spec's order for `fact_seq_cursors` from
    /// 0013 on and for no other table.
    #[test]
    fn postgres_column_order_differs_from_sqlite_only_for_the_cursor_table() {
        for version in 1..=crate::store::migrations::WRITER_SCHEMA {
            let sqlite = expected(Dialect::Sqlite, version);
            let postgres = expected(Dialect::Postgres, version);
            for (name, shape) in &sqlite.tables {
                let names = |shape: &TableShape| -> Vec<String> {
                    shape.columns.iter().map(|c| c.name.clone()).collect()
                };
                let differs = names(shape) != names(&postgres.tables[name]);
                assert_eq!(
                    differs,
                    name == "fact_seq_cursors" && version >= 13,
                    "OBSERVED the two dialects' column orders for {name} at version {version} \
                     differ = {differs}; EXPECTED a difference for fact_seq_cursors from 0013 \
                     on and nowhere else"
                );
            }
        }
    }

    #[test]
    fn the_catalogue_grows_by_version() {
        for dialect in Dialect::ALL {
            let one = expected(dialect, 1);
            assert_eq!(one.tables.len(), 2);
            assert_eq!(one.tables["usage_facts"].columns.len(), 61);
            assert_eq!(one.tables["usage_facts"].checks.len(), 18);
            let two = expected(dialect, 2);
            assert_eq!(two.tables["usage_facts"].columns.len(), 67);
            assert_eq!(two.tables["usage_facts"].checks.len(), 24);
            assert!(!two.tables.contains_key("request_class_daily"));
            let three = expected(dialect, 3);
            assert_eq!(three.tables.len(), 3);
            assert_eq!(three.tables["request_class_daily"].columns.len(), 33);
            assert_eq!(three.tables["usage_facts"].uniques.len(), 1);
            let four = expected(dialect, 4);
            assert_eq!(four.tables.len(), 4);
            assert_eq!(four.tables["usage_facts"].columns.len(), 68);
            assert_eq!(four.tables["usage_facts"].checks.len(), 25);
            assert_eq!(four.tables["usage_facts"].uniques.len(), 2);
            let eight = expected(dialect, 8);
            assert!(!eight.tables["usage_facts"]
                .checks
                .contains("facts_provider_check"));
            assert!(eight.tables["usage_facts"]
                .checks
                .contains("facts_catalog_revision_check"));
            assert_eq!(
                eight.tables["usage_facts"]
                    .columns
                    .last()
                    .expect("revision")
                    .name,
                "catalog_revision"
            );
            assert_eq!(
                four.tables["fact_seq_cursors"].primary_key,
                vec!["organization_id".to_owned()]
            );
            assert!(!four.tables.contains_key("requests"));
            let five = expected(dialect, 5);
            assert_eq!(five.tables.len(), 7);
            assert_eq!(five.tables["admissions"].columns.len(), 11);
            assert_eq!(five.tables["admissions"].checks.len(), 10);
            assert_eq!(five.tables["requests"].columns.len(), 20);
            assert_eq!(five.tables["requests"].checks.len(), 13);
            assert_eq!(
                five.tables["requests"].primary_key,
                vec!["request_id".to_owned()]
            );
            assert_eq!(
                five.tables["requests"].indexes["requests_operation_ix"],
                vec!["operation_id".to_owned()]
            );
            assert_eq!(five.tables["introspection_verdicts"].columns.len(), 4);
            assert_eq!(five.tables["introspection_verdicts"].checks.len(), 2);
            assert_eq!(five.tables["usage_facts"].columns.len(), 68);
            // Team wave PR 6: 0006 adds six fact columns, five admission
            // columns and their checks, and two tables.
            let six = expected(dialect, 6);
            assert_eq!(six.tables["usage_facts"].columns.len(), 74);
            assert_eq!(six.tables["usage_facts"].checks.len(), 28);
            assert_eq!(six.tables["admissions"].columns.len(), 16);
            assert_eq!(six.tables["admissions"].checks.len(), 15);
            assert_eq!(six.tables["policy_applications"].columns.len(), 13);
            assert_eq!(six.tables["policy_applications"].checks.len(), 14);
            assert_eq!(six.tables[TEAM_BUDGET_TABLE].columns.len(), 15);
            assert_eq!(six.tables[TEAM_BUDGET_TABLE].checks.len(), 10);
            assert_eq!(
                six.tables[TEAM_BUDGET_TABLE].primary_key,
                ["organization_id", "pool", "kind", "utc_day"]
                    .iter()
                    .map(|c| (*c).to_owned())
                    .collect::<Vec<_>>()
            );
            assert!(!expected(dialect, 4)
                .tables
                .contains_key("policy_applications"));
            assert!(!six.tables.contains_key("sign_audit"));
            let seven = expected(dialect, 7);
            assert_eq!(seven.tables.len(), 11);
            assert_eq!(seven.tables["sign_audit"].columns.len(), 14);
            assert_eq!(seven.tables["sign_audit"].checks.len(), 11);
            assert!(seven.tables["sign_audit"].primary_key.is_empty());
            assert_eq!(seven.tables["request_journal"].columns.len(), 7);
            assert_eq!(
                seven.tables["request_journal"].primary_key,
                vec!["operation_id".to_owned(), "started_at".to_owned()]
            );
            // 0007 adds tables only: the fact is unchanged.
            assert_eq!(seven.tables["usage_facts"], six.tables["usage_facts"]);
        }
        assert_eq!(
            expected(Dialect::Postgres, crate::store::WRITER_SCHEMA)
                .postgres_as_sqlite()
                .expect("mapped"),
            expected(Dialect::Sqlite, crate::store::WRITER_SCHEMA)
        );
    }

    #[test]
    fn keys_resolve_by_constraint_name() {
        assert_eq!(
            key_columns("usage_facts", "usage_facts_pkey"),
            Some(vec!["id".to_owned(), "occurred_at".to_owned()])
        );
        assert_eq!(
            key_columns("usage_facts", "facts_source_identity").map(|c| c.len()),
            Some(4)
        );
        assert_eq!(
            key_columns("usage_facts", "facts_organization_fact_seq_key"),
            Some(vec!["organization_id".to_owned(), "fact_seq".to_owned()])
        );
        assert_eq!(key_columns("usage_facts", "facts_session_ix"), None);
        assert_eq!(
            key_columns("requests", "requests_pkey"),
            Some(vec!["request_id".to_owned()])
        );
        assert_eq!(
            key_columns(TEAM_BUDGET_TABLE, "team_budget_burn_pkey").map(|c| c.len()),
            Some(4)
        );
        assert_eq!(
            key_columns("policy_applications", "policy_applications_pkey"),
            Some(vec![
                "organization_id".to_owned(),
                "settings_revision".to_owned()
            ])
        );
    }

    #[test]
    fn named_checks_are_read_from_sql_text_without_comments() {
        let sql = "CREATE TABLE t (a TEXT CONSTRAINT a_check CHECK (a IN ('x')), \
                   -- CONSTRAINT commented_check CHECK (false)\n\
                   CONSTRAINT t_pkey PRIMARY KEY (a), CONSTRAINT b_check\n CHECK (a <> 'y'))";
        let names: Vec<String> = named_checks_in_sql(sql).into_iter().collect();
        assert_eq!(names, vec!["a_check".to_owned(), "b_check".to_owned()]);
    }
}
