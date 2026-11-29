//! The remote path's request record and introspection verdict (0005, team
//! wave PR 5): the rows both adapters write and read back.
//!
//! [`RequestRow`] is one `hv_inference.requests` row (DM-HVI-REQUEST) and
//! [`IntrospectionVerdictRow`] one `hv_inference.introspection_verdicts` row
//! (DM-HVI-INTROSPECTION). Labels are text, so a bad label reaches the CHECK
//! that refuses it by name; the closed vocabularies are the constants below.
//! [`RequestRow::columns`] and [`IntrospectionVerdictRow::columns`] are the
//! one place that maps fields to columns, in the pinned column order: both
//! adapters build their INSERT and their read from them.
//!
//! The record never holds a session id, a bearer or a DPoP proof: the stamp
//! is the live introspection answer's, and `key_thumbprint` is the thumbprint
//! of the key whose proof the caller verified.

use super::fact::Value;
use super::{require_uuid, StoreError};

/// `ingress`: the Throttle-owned Unix socket, or the team server's remote
/// listener.
pub const INGRESSES: [&str; 2] = ["uds", "remote"];

/// `route`: dispatched, or refused before any upstream byte.
pub const ROUTES: [&str; 2] = ["served", "refused"];

/// `introspection_verdicts.verdict`: `live`, the seven merged refusal
/// reasons of `hypervibe.session-introspection/1`, and `unreachable` when the
/// socket gave no valid answer.
pub const VERDICTS: [&str; 9] = [
    "live",
    "not_live",
    "scoped_session",
    "peer_refused",
    "busy",
    "too_large",
    "malformed",
    "unavailable",
    "unreachable",
];

/// `capacity_cause`: the closed cause of a `Capacity` refusal.
pub const CAPACITY_CAUSES: [&str; 3] = ["pool", "concurrency", "budget"];

/// `capacity_scope`: the closed scope of a `Capacity` refusal.
pub const CAPACITY_SCOPES: [&str; 2] = ["team", "person"];

/// `admissions.verdict`: the closed admission verdicts (DM-HVI-ADMISSION).
/// PR 5 writes the per-person cap's refusals, `refused_cap` and
/// `refused_unknown_revision`.
pub const ADMISSION_VERDICTS: [&str; 4] = [
    "admitted",
    "refused_cap",
    "refused_budget",
    "refused_unknown_revision",
];

/// One request record. `None` is "not known for this request": SQL NULL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestRow {
    /// The billing of the pool the call was admitted under (0018): the
    /// server's own word, written with a claim and never changed. `None` on
    /// a row that is no claim and on every row written before 0018.
    pub dispatch_billing: Option<String>,
    /// `admitted` is listener evidence, `terminal` releases custody, and
    /// NULL retains a running or unknown effect when a digest is present.
    pub outcome: Option<String>,
    /// The immutable native frame digest; absent on legacy or undecoded rows.
    pub payload_digest: Option<String>,
    /// The admitted request class.
    pub request_class: Option<String>,
    /// The admitted catalogue revision, when present.
    pub catalog_revision: Option<String>,
    /// Throttle's request id (a canonical uuid), the `InferenceOutcome`
    /// `request_id` a served call echoes.
    pub request_id: String,
    /// The engine's operation id (a canonical uuid), stable across retries;
    /// `None` only when the request was refused before its body was read.
    pub operation_id: Option<String>,
    /// When the listener received it, microseconds since the epoch.
    pub received_at_us: i64,
    /// One of [`INGRESSES`].
    pub ingress: String,
    /// One of [`ROUTES`].
    pub route: String,
    /// The refusal's registered code; `None` exactly when served.
    pub refusal: Option<String>,
    /// `person`, the one kind v1 stamps.
    pub principal_kind: Option<String>,
    /// The live answer's principal id (`oidc-…`).
    pub principal_id: Option<String>,
    /// The live answer's organization (a canonical uuid); the team id.
    pub organization_id: Option<String>,
    /// The live answer's machine id.
    pub machine_id: Option<String>,
    /// The live answer's session method.
    pub session_method: Option<String>,
    /// The caller's verified key thumbprint: 43 base64url characters.
    pub key_thumbprint: Option<String>,
    /// `person`, the lease actor kind v1 stamps.
    pub actor_kind: Option<String>,
    /// The lease actor id: the principal id.
    pub actor_id: Option<String>,
    /// The live answer's membership role.
    pub role: Option<String>,
    /// The claimed lane, as compact JSON; attribution, never authority.
    pub lane: Option<String>,
    /// The request's `Attribution`, as compact JSON; attribution only.
    pub attribution: Option<String>,
    /// The team settings revision the call was admitted or refused under.
    pub settings_revision: Option<i64>,
    /// One of [`CAPACITY_CAUSES`], on a `Capacity` refusal only.
    pub capacity_cause: Option<String>,
    /// One of [`CAPACITY_SCOPES`], on a `Capacity` refusal only.
    pub capacity_scope: Option<String>,
}

impl RequestRow {
    /// Every column with its value, in the table's column order.
    pub fn columns(&self) -> Vec<(&'static str, Value<'_>)> {
        fn text(v: &Option<String>) -> Value<'_> {
            Value::Text(v.as_deref())
        }
        vec![
            ("request_id", Value::Uuid(Some(self.request_id.as_str()))),
            ("operation_id", Value::Uuid(self.operation_id.as_deref())),
            ("received_at", Value::Timestamp(self.received_at_us)),
            ("ingress", Value::Text(Some(self.ingress.as_str()))),
            ("route", Value::Text(Some(self.route.as_str()))),
            ("refusal", text(&self.refusal)),
            ("principal_kind", text(&self.principal_kind)),
            ("principal_id", text(&self.principal_id)),
            (
                "organization_id",
                Value::Uuid(self.organization_id.as_deref()),
            ),
            ("machine_id", text(&self.machine_id)),
            ("session_method", text(&self.session_method)),
            ("key_thumbprint", text(&self.key_thumbprint)),
            ("actor_kind", text(&self.actor_kind)),
            ("actor_id", text(&self.actor_id)),
            ("role", text(&self.role)),
            ("lane", text(&self.lane)),
            ("attribution", text(&self.attribution)),
            ("settings_revision", Value::Int64(self.settings_revision)),
            ("capacity_cause", text(&self.capacity_cause)),
            ("capacity_scope", text(&self.capacity_scope)),
            ("payload_digest", text(&self.payload_digest)),
            ("request_class", text(&self.request_class)),
            ("catalog_revision", text(&self.catalog_revision)),
            ("outcome", text(&self.outcome)),
            ("dispatch_billing", text(&self.dispatch_billing)),
        ]
    }

    /// Whether this row claims an operation until a known terminal outcome.
    pub fn is_live_claim(&self) -> bool {
        self.route == "served" && self.outcome.is_none() && self.payload_digest.is_some()
    }

    /// Refuse, before any statement, a uuid column that is not a canonical
    /// lower-case uuid (both adapters refuse it the same way).
    pub fn validate(&self) -> Result<(), StoreError> {
        for (name, value) in self.columns() {
            if let Value::Uuid(Some(text)) = value {
                require_uuid(name, text)?;
            }
        }
        Ok(())
    }
}

/// One introspection verdict.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntrospectionVerdictRow {
    /// The request record it belongs to.
    pub request_id: String,
    /// The live answer's organization; `None` for every other verdict.
    pub organization_id: Option<String>,
    /// One of [`VERDICTS`].
    pub verdict: String,
    /// How long the socket took to answer (or to fail), milliseconds.
    pub answered_ms: i64,
}

impl IntrospectionVerdictRow {
    /// Every column with its value, in the table's column order.
    pub fn columns(&self) -> Vec<(&'static str, Value<'_>)> {
        vec![
            ("request_id", Value::Uuid(Some(self.request_id.as_str()))),
            (
                "organization_id",
                Value::Uuid(self.organization_id.as_deref()),
            ),
            ("verdict", Value::Text(Some(self.verdict.as_str()))),
            ("answered_ms", Value::Int64(Some(self.answered_ms))),
        ]
    }

    /// Refuse a non-canonical uuid, and a verdict for another request or
    /// another organization than its request record's (the row-level
    /// security of both tables reads one organization per transaction).
    pub fn validate(&self, request: &RequestRow) -> Result<(), StoreError> {
        for (name, value) in self.columns() {
            if let Value::Uuid(Some(text)) = value {
                require_uuid(name, text)?;
            }
        }
        if self.request_id != request.request_id || self.organization_id != request.organization_id
        {
            return Err(StoreError::InvalidInput(
                "an introspection verdict belongs to its own request record and organization"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// One admission row of the per-person cap (DM-HVI-ADMISSION, 0005's
/// columns; PR 6 adds the budget domain's).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmissionRow {
    /// The request record it belongs to.
    pub request_id: String,
    /// The team (a canonical uuid).
    pub organization_id: String,
    /// The person the cap is keyed on.
    pub principal_id: String,
    /// The person's calls in flight when this one was decided.
    pub in_flight_before: Option<i32>,
    /// The cap at the revision; `None` when no revision applied.
    pub cap: Option<i32>,
    /// `default` (the registered default) or `team:<revision>`.
    pub cap_source: Option<String>,
    /// One of [`ADMISSION_VERDICTS`].
    pub verdict: String,
    /// One of [`CAPACITY_CAUSES`], on a refusal.
    pub cause: Option<String>,
    /// One of [`CAPACITY_SCOPES`], on a refusal.
    pub scope: Option<String>,
    /// `settings_revision_missing` on `refused_unknown_revision`.
    pub detail: Option<String>,
    /// When to retry, milliseconds, only when known.
    pub retry_after_ms: Option<i64>,
    /// The budget domain as a JSON object with pool, kind and UTC day (0006).
    pub budget_domain: Option<String>,
    /// The conservative reservation requested by this decision (0006).
    pub reserved_micros: Option<i64>,
    /// The domain's burn before this decision (0006).
    pub burn_before_micros: Option<i64>,
    /// The stable operation identity stamped by DR-20 (0006).
    pub operation_id: Option<String>,
    /// The admitted catalogue revision, when the decision has one (0006).
    pub catalog_revision: Option<String>,
}

impl AdmissionRow {
    /// Every column with its value, in the table's column order.
    pub fn columns(&self) -> Vec<(&'static str, Value<'_>)> {
        fn text(v: &Option<String>) -> Value<'_> {
            Value::Text(v.as_deref())
        }
        vec![
            ("request_id", Value::Uuid(Some(self.request_id.as_str()))),
            (
                "organization_id",
                Value::Uuid(Some(self.organization_id.as_str())),
            ),
            (
                "principal_id",
                Value::Text(Some(self.principal_id.as_str())),
            ),
            ("in_flight_before", Value::Int32(self.in_flight_before)),
            ("cap", Value::Int32(self.cap)),
            ("cap_source", text(&self.cap_source)),
            ("verdict", Value::Text(Some(self.verdict.as_str()))),
            ("cause", text(&self.cause)),
            ("scope", text(&self.scope)),
            ("detail", text(&self.detail)),
            ("retry_after_ms", Value::Int64(self.retry_after_ms)),
            ("budget_domain", text(&self.budget_domain)),
            ("reserved_micros", Value::Int64(self.reserved_micros)),
            ("burn_before_micros", Value::Int64(self.burn_before_micros)),
            ("operation_id", Value::Uuid(self.operation_id.as_deref())),
            ("catalog_revision", text(&self.catalog_revision)),
        ]
    }

    /// Refuse a non-canonical uuid, and a row for another request or
    /// another organization than its request record's.
    pub fn validate(&self, request: &RequestRow) -> Result<(), StoreError> {
        for (name, value) in self.columns() {
            if let Value::Uuid(Some(text)) = value {
                require_uuid(name, text)?;
            }
        }
        if self.request_id != request.request_id
            || request.organization_id.as_deref() != Some(self.organization_id.as_str())
        {
            return Err(StoreError::InvalidInput(
                "an admission row belongs to its own request record and organization".to_owned(),
            ));
        }
        Ok(())
    }
}

/// The column list of a request read, in [`RequestRow::columns`] order (the
/// SQLite adapter's read; the PostgreSQL one casts each column).
#[cfg(any(test, feature = "sqlite"))]
pub(crate) fn request_column_names() -> Vec<&'static str> {
    RequestRow::default()
        .columns()
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::catalogue::table;

    #[test]
    fn the_rows_map_every_pinned_column_in_order() {
        let pinned: Vec<&str> = table("requests")
            .expect("pinned")
            .columns
            .iter()
            .map(|column| column.name)
            .collect();
        assert_eq!(request_column_names(), pinned);
        let verdict: Vec<&str> = IntrospectionVerdictRow::default()
            .columns()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        let pinned_verdict: Vec<&str> = table("introspection_verdicts")
            .expect("pinned")
            .columns
            .iter()
            .map(|column| column.name)
            .collect();
        assert_eq!(verdict, pinned_verdict);
        let admission: Vec<&str> = AdmissionRow::default()
            .columns()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        let pinned_admission: Vec<&str> = table("admissions")
            .expect("pinned")
            .columns
            .iter()
            .map(|column| column.name)
            .collect();
        assert_eq!(admission, pinned_admission);
    }

    #[test]
    fn the_vocabularies_are_the_checks_the_pair_declares() {
        use crate::store::migrations::MIGRATIONS;
        use crate::store::vocab::in_list_after;
        for dialect in crate::store::Dialect::ALL {
            let sql = MIGRATIONS[4].sql(dialect);
            for (constraint, values) in [
                ("requests_ingress_check", &INGRESSES[..]),
                ("requests_route_check", &ROUTES[..]),
                ("requests_capacity_cause_check", &CAPACITY_CAUSES[..]),
                ("requests_capacity_scope_check", &CAPACITY_SCOPES[..]),
                ("introspection_verdicts_verdict_check", &VERDICTS[..]),
                ("admissions_verdict_check", &ADMISSION_VERDICTS[..]),
                ("admissions_cause_check", &CAPACITY_CAUSES[..]),
                ("admissions_scope_check", &CAPACITY_SCOPES[..]),
            ] {
                let listed = in_list_after(sql, constraint)
                    .unwrap_or_else(|| panic!("{dialect:?}: {constraint} lists no values"));
                assert_eq!(listed, values, "{dialect:?}: {constraint}");
            }
        }
    }

    #[test]
    fn a_non_canonical_uuid_is_refused_before_any_statement() {
        let row = RequestRow {
            request_id: "not-a-uuid".to_owned(),
            ingress: "remote".to_owned(),
            route: "refused".to_owned(),
            refusal: Some("proof_invalid".to_owned()),
            ..RequestRow::default()
        };
        assert!(matches!(row.validate(), Err(StoreError::InvalidInput(_))));
    }
}
