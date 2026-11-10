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
];

const FACT_SEQ_CURSOR_COLUMNS: &[ColumnSpec] = &[
    col("organization_id", Uuid, false, 4),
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
];

/// Every table of the store at [`super::WRITER_SCHEMA`].
pub const TABLES: [TableSpec; 7] = [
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
        checks: &[("fact_seq_cursors_next_seq_check", 4)],
    },
    TableSpec {
        name: "requests",
        since: 5,
        columns: REQUEST_COLUMNS,
        primary_key: Some(("requests_pkey", &["request_id"])),
        uniques: &[],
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
        ],
    },
];

/// The pinned spec of a logical table.
pub fn table(name: &str) -> Option<&'static TableSpec> {
    TABLES.iter().find(|table| table.name == name)
}

/// The columns of the key named `constraint` on `table` (its primary key or
/// a unique constraint), as a dialect that reports a key by name refuses it.
pub fn key_columns(table_name: &str, constraint: &str) -> Option<Vec<String>> {
    let spec = table(table_name)?;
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
pub fn expected(dialect: Dialect, version: u64) -> Catalogue {
    let owned = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    let mut catalogue = Catalogue::default();
    for spec in TABLES.iter().filter(|table| table.since <= version) {
        let shape = TableShape {
            columns: spec
                .columns
                .iter()
                .filter(|column| column.since <= version)
                .map(|column| ColumnShape {
                    name: column.name.to_owned(),
                    physical_type: column.logical.physical(dialect).to_owned(),
                    nullable: column.nullable,
                })
                .collect(),
            primary_key: spec
                .primary_key
                .map(|(_, cols)| owned(cols))
                .unwrap_or_default(),
            uniques: spec
                .uniques
                .iter()
                .filter(|(_, _, since)| *since <= version)
                .map(|(_, cols, _)| owned(cols))
                .collect(),
            indexes: spec
                .indexes
                .iter()
                .map(|(name, cols)| ((*name).to_owned(), owned(cols)))
                .collect(),
            checks: spec
                .checks
                .iter()
                .filter(|(_, since)| *since <= version)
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
            for migration in &MIGRATIONS {
                let declared = named_checks_in_sql(migration.sql(dialect));
                let pinned: BTreeSet<String> = TABLES
                    .iter()
                    .flat_map(|t| t.checks.iter())
                    .filter(|(_, since)| *since == migration.version)
                    .map(|(name, _)| (*name).to_owned())
                    .collect();
                assert_eq!(declared, pinned, "{dialect:?} {}", migration.file_name());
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
