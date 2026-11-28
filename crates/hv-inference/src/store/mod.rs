//! hv-inference's own store: usage facts and the request-class rollup.
//!
//! Throttle's ledger data lives here (A34, the coordinator's ruling of
//! 8 November 2026): an owner SQLite file on Just me and a PostgreSQL adapter
//! on team and hosted servers, under one parity test. The store design is the
//! store owner's, bw-tools.throttle-runtime (Linear BEY-7544); the platform
//! halves it carries are BEY-7571, BEY-7574 and BEY-7575.
//!
//! # Layout
//!
//! Migrations are pairs with the same number and slug, one file per dialect:
//! `crates/hv-inference/migrations/{sqlite,postgres}/NNNN_<slug>.sql`
//! ([`migrations::MIGRATIONS`]). Each dialect keeps its own journal,
//! `hv_inference_schema_migrations(version, applied_ms, sha256)` in SQLite and
//! `hv_inference.schema_migrations` in PostgreSQL, inside the store's own
//! `hv_inference` namespace and never the donor chain's `public.schema_migrations`.
//! The writer schema is the highest applied version ([`WRITER_SCHEMA`] for this
//! build); an absent journal is schema 0, an absent store.
//!
//! - 0001: the journal and `hv_inference.usage_facts` at the donor fact's shape
//!   as bw-tools e39a0c18 leaves it (not partitioned; see the file).
//! - 0002: the six nullable tokenomics columns and their CHECKs.
//! - 0003: `hv_inference.request_class_daily`, folded by store-side SQL on each
//!   adapter (`REFRESH_REQUEST_CLASS_DAILY`), and read through one bounded,
//!   organization-scoped, count-pinned read ([`rollup::ROW_PIN`]).
//! - 0004: `fact_seq`, the store-assigned per-organization watermark
//!   (unique per organization), and `hv_inference.fact_seq_cursors`, advanced
//!   inside the insert transaction (the team wave spec's R5 join; PR 6's
//!   `team_budget_burn` and `policy_applications` follow on top of this
//!   chain).
//! - 0005: the remote path's request record, `hv_inference.requests`, its
//!   introspection verdict, `hv_inference.introspection_verdicts`, and the
//!   per-person cap's admission rows, `hv_inference.admissions` (team wave
//!   PR 5; [`request`]): one request row per request the team server's
//!   remote listener received, keyed by Throttle's `request_id` and joined
//!   by the engine's `operation_id`.
//! - 0006 (team wave PR 6, the team daily budget; the number the coordinator
//!   assigned across the team chain, after PR 5's 0005): six nullable fact
//!   columns, the cost `basis` (`overflow_list_price` | `subscription`), the
//!   `turn_key` (display only), the `commission`, the `settlement_coverage`
//!   and the R5 join keys `request_id` and `operation_id`;
//!   `hv_inference.policy_applications`, the proposal/apply record of each
//!   team settings revision hv-inferenced applies; and
//!   `hv_inference.team_budget_burn`, the team budget authority: one row per
//!   `(organization_id, pool, kind, utc_day)` with its amount, burn and held
//!   micros ([`crate::team_budget`]).
//! - 0007: the two machine-local rows of a `remote-client` machine (the team
//!   wave spec's PR 7): `hv_inference.sign_audit` (DM-HVI-SIGN), one row per
//!   answer of hv-inferenced's signer and per refused forwarded frame, and
//!   `hv_inference.request_journal` (DM-HVI-CLIENT-JOURNAL), one row per
//!   forwarded `infer` frame ([`client`]). No money and no usage.
//!
//! - 0008: replace the provider CHECK with `catalog_revision`, a fixed-width
//!   digest or the `pre-catalog` sentinel on pre-migration rows. The runtime
//!   fact writer owns catalogue admission; this store checks the stored form.
//! - 0015: the singleton `owner_epochs` record starts at epoch 1. A writer
//!   take moves it to the next epoch; immutable readers leave it unchanged.
//!
//! The logical schema both dialects must produce is pinned once, in
//! [`catalogue`]; [`parity`](self) (the test module) migrates both stores,
//! introspects each, and compares the column catalogue, the CHECK behaviour
//! of one fixture set and the rollup read.
//!
//! # Adapters
//!
//! [`sqlite`] (feature `sqlite`; unit tests always have it) uses the
//! workspace's one approved SQLite build, rusqlite with
//! `bundled-sqlcipher-vendored-openssl`. `postgres` (feature `pg`) uses
//! tokio-postgres on a client the caller owns. SQLCipher key custody (control
//! store plan section 6) belongs to the composition root that opens the file.
//!
//! # Registration
//!
//! [`registration`] names the two stores, `inference-sqlite` (Just me) and
//! `inference-postgres` (team and hosted), rooted at `hv-inferenced`, with the
//! step ids of `hypervibe.migration/1`.

// The shared SQL fragments are macros so both adapters compose the same
// text into `&'static str` constants; they are defined before the adapter
// modules, which use them by textual scope.

/// The aggregate list of the request-class fold, shared by both adapters'
/// `REFRESH_REQUEST_CLASS_DAILY` so the two cannot drift: counts by kind, each
/// sum beside the count of facts that measured it, the greatest watermark.
#[allow(unused_macros)]
macro_rules! request_class_aggregates {
    () => {
        "count(*) FILTER (WHERE kind = 'request'),
       count(*) FILTER (WHERE kind = 'refusal'),
       sum(input_tokens), count(input_tokens),
       sum(cache_write_tokens), count(cache_write_tokens),
       sum(cache_read_tokens), count(cache_read_tokens),
       sum(output_tokens), count(output_tokens),
       sum(delivered_output_tokens), count(delivered_output_tokens),
       sum(native_cache_write_5m_tokens), count(native_cache_write_5m_tokens),
       sum(native_cache_write_1h_tokens), count(native_cache_write_1h_tokens),
       sum(settled_cost_micros), count(settled_cost_micros),
       sum(list_cost_micros), count(list_cost_micros),
       max(watermark)"
    };
}

/// The three grains of the request-class fold over the `src` CTE, as one
/// UNION ALL: organization (grain_mask 3), team (1), team + user (0). `$date`
/// is the dialect's bucket-date parameter and `$null_uuid` its typed NULL.
/// The class labels are grouped exactly as `src` carries them.
#[allow(unused_macros)]
macro_rules! request_class_branches {
    ($date:literal, $null_uuid:literal) => {
        concat!(
            "SELECT ",
            $date,
            ", deployment_id, organization_id, ",
            $null_uuid,
            ", ",
            $null_uuid,
            ", attribution_grain, 3,
       provider, model, capacity_class, request_class, service_tier,
       ",
            request_class_aggregates!(),
            "
  FROM src
 GROUP BY deployment_id, organization_id, attribution_grain, provider, model,
          capacity_class, request_class, service_tier
UNION ALL
SELECT ",
            $date,
            ", deployment_id, organization_id, team_id, ",
            $null_uuid,
            ", attribution_grain, 1,
       provider, model, capacity_class, request_class, service_tier,
       ",
            request_class_aggregates!(),
            "
  FROM src
 GROUP BY deployment_id, organization_id, team_id, attribution_grain, provider, model,
          capacity_class, request_class, service_tier
UNION ALL
SELECT ",
            $date,
            ", deployment_id, organization_id, team_id, user_id",
            ", attribution_grain, 0,
       provider, model, capacity_class, request_class, service_tier,
       ",
            request_class_aggregates!(),
            "
  FROM src
 GROUP BY deployment_id, organization_id, team_id, user_id, attribution_grain, provider,
          model, capacity_class, request_class, service_tier"
        )
    };
}

/// The fold target's insert column list, in the branches' select order.
#[allow(unused_macros)]
macro_rules! request_class_insert_columns {
    () => {
        "bucket_date, deployment_id, organization_id, team_id, user_id, attribution_grain,
   grain_mask, provider, model, capacity_class, request_class, service_tier,
   request_count, refusal_count,
   input_tokens_sum, input_tokens_measured,
   cache_write_tokens_sum, cache_write_tokens_measured,
   cache_read_tokens_sum, cache_read_tokens_measured,
   output_tokens_sum, output_tokens_measured,
   delivered_output_tokens_sum, delivered_output_tokens_measured,
   cache_write_5m_tokens_sum, cache_write_5m_tokens_measured,
   cache_write_1h_tokens_sum, cache_write_1h_tokens_measured,
   settled_cost_micros_sum, settled_cost_micros_measured,
   list_cost_micros_sum, list_cost_micros_measured,
   last_fact_watermark"
    };
}

/// The bounded read's select list (after the dialect's two cast columns).
#[allow(unused_macros)]
macro_rules! request_class_read_columns {
    () => {
        "c.attribution_grain, c.provider, c.model,
       c.capacity_class, c.request_class, c.service_tier,
       c.request_count, c.refusal_count,
       c.input_tokens_sum, c.input_tokens_measured,
       c.cache_write_tokens_sum, c.cache_write_tokens_measured,
       c.cache_read_tokens_sum, c.cache_read_tokens_measured,
       c.output_tokens_sum, c.output_tokens_measured,
       c.delivered_output_tokens_sum, c.delivered_output_tokens_measured,
       c.cache_write_5m_tokens_sum, c.cache_write_5m_tokens_measured,
       c.cache_write_1h_tokens_sum, c.cache_write_1h_tokens_measured,
       c.settled_cost_micros_sum, c.settled_cost_micros_measured,
       c.list_cost_micros_sum, c.list_cost_micros_measured"
    };
}

pub mod catalog_revision;
pub mod catalogue;
pub mod client;
pub mod fact;
pub mod migrations;
pub mod registration;
pub mod request;
pub mod rollup;
pub mod usage_rows;
pub mod vocab;

#[cfg(any(test, feature = "sqlite", feature = "pg"))]
mod sql;

#[cfg(any(test, feature = "sqlite"))]
pub mod sqlite;

#[cfg(feature = "pg")]
pub mod postgres;

#[cfg(test)]
mod parity;

#[cfg(test)]
mod economics_gate;

pub use migrations::{Dialect, WRITER_SCHEMA};

use std::fmt;

/// Why a store refused a row: the constraint that refused it, by the name
/// both dialects share.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Refusal {
    /// The requested row or eligible admission does not exist.
    NotFound,
    /// Another live request holds this operation, regardless of its digest.
    OperationInCustody,
    /// A terminal request of this operation has another immutable digest.
    OperationConflict,
    /// A CHECK refused the row; the constraint name.
    Check(String),
    /// A NOT NULL column was absent; the column.
    NotNull(String),
    /// A key already holds the row's value; the key's columns in order.
    Unique(Vec<String>),
    /// A refusal neither dialect classifies, with the backend's words.
    Other(String),
}

/// Why a migration did not run. Nothing was changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MigrationRefusal {
    /// The store's writer schema is newer than this build knows.
    Ahead { writer_schema: u64, known: u64 },
    /// The target is below the store's writer schema; migrations only move
    /// forward.
    Behind { writer_schema: u64, target: u64 },
    /// The target is not a version this build carries.
    UnknownTarget { target: u64 },
    /// An applied migration's recorded digest is not the embedded file's.
    Drift {
        version: u64,
        recorded: String,
        embedded: String,
    },
    /// The journal is not a prefix of the registered migration pairs.
    Gap { found: Vec<u64> },
    /// The store holds tables of this namespace but no journal.
    Foreign { detail: String },
    /// Another migrator moved the store while this one was planning.
    Concurrent { expected: u64, found: u64 },
}

/// A store operation's failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// A constraint refused the write; nothing in its transaction landed.
    Refused(Refusal),
    /// The migration runner refused; nothing changed.
    Migration(MigrationRefusal),
    /// A bounded usage read found more facts than its document can carry.
    FactsOverBound { bound: usize },
    /// An argument the store checks before any statement (an organization
    /// that is not a uuid, a day that is not YYYY-MM-DD).
    InvalidInput(String),
    /// The database failed for a reason that is not a refusal.
    Backend(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Refused(refusal) => write!(f, "refused: {refusal:?}"),
            StoreError::Migration(refusal) => write!(f, "migration refused: {refusal:?}"),
            StoreError::FactsOverBound { bound } => {
                write!(
                    f,
                    "more than {bound} usage facts exceed the run receipt bound {bound}"
                )
            }
            StoreError::InvalidInput(detail) => write!(f, "invalid input: {detail}"),
            StoreError::Backend(detail) => write!(f, "store backend: {detail}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<MigrationRefusal> for StoreError {
    fn from(refusal: MigrationRefusal) -> Self {
        StoreError::Migration(refusal)
    }
}

/// Whether `value` is a canonical lower-case uuid (8-4-4-4-12 hex digits),
/// the only uuid spelling the store binds.
pub fn is_canonical_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
        })
}

pub(crate) fn require_uuid(what: &str, value: &str) -> Result<(), StoreError> {
    if is_canonical_uuid(value) {
        Ok(())
    } else {
        Err(StoreError::InvalidInput(format!(
            "{what} {value:?} is not a canonical lower-case uuid"
        )))
    }
}

#[cfg(any(test, feature = "sqlite", feature = "pg"))]
pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_uuids_are_lower_case_8_4_4_4_12() {
        assert!(is_canonical_uuid("00000000-0000-4000-8000-000000000001"));
        assert!(!is_canonical_uuid("00000000-0000-4000-8000-00000000000A"));
        assert!(!is_canonical_uuid("000000000000-4000-8000-0000000000001"));
        assert!(!is_canonical_uuid("00000000-0000-4000-8000-00000000001"));
        assert!(!is_canonical_uuid(""));
    }
}
