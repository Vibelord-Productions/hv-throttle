//! `GET /hv.inference/1/usage/team` on the remote listener (team wave PR 8,
//! BEY-7686; owner @hypervibe.throttle-runtime).
//!
//! The route is read-only and authenticated exactly as the remote path's
//! other routes: one bearer and one DPoP proof, the composition root's
//! [`RemoteAdmission`](super::remote::RemoteAdmission) verifying the proof,
//! spending its `jti` and asking the session introspection, with no
//! concurrency permit. What the admission stamps (the person, the
//! organization and the role) is the reader; nothing in the query or a
//! header selects whose rows are read.
//!
//! The answer is [`hv_inference::usage`]'s: the query and window bound, the
//! reader's scope, then one snapshot of hv-inference's store read and the
//! read's audit row written in the same transaction by the composition
//! root's [`TeamUsageReader`]. A usage read is not an inference request: it
//! writes no `hv_inference.requests` row (it would count in the document it
//! reads); a served read writes its `hv_inference.usage_reads` row
//! (DM-HVI-USAGE-READ), and a refused one writes nothing.
//!
//! Refusals, each a registered row of [`USAGE_REFUSALS`]:
//!
//! - `400 usage_window_too_wide`: the typed bound body
//!   ([`hv_inference::usage::WindowTooWide`]); the route clamps nothing.
//! - `400 native_request_invalid`: a malformed query.
//! - `404 not_found`: a session outside the team's organization,
//!   one body for an unknown team and another organization's (T7).
//! - `503 unreachable`: no reader is mounted, the store or the ledger cannot
//!   be read, or the store's watermark is below one already served.
//! - `415 native_media_type_required`: no `Accept` of the route's media type.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use hv_contracts::ident::Id;
use hv_contracts::identity::{MembershipRole, PrincipalKind, PrincipalRef};
use hv_inference::usage::{
    admit_reader, ReaderScope, TeamUsageDocument, UsageLimits, UsageQuery, UsageRefusal,
};

use super::{NativeRefusalRow, NativeRetryability};

pub use hv_inference::usage::TEAM_USAGE_PATH;

/// The file every team usage refusal is registered against.
pub const USAGE_REFUSAL_FILE: &str = "src/native_inference/usage.rs";

const fn site(status: u16, code: &'static str) -> NativeRefusalRow {
    NativeRefusalRow {
        status,
        code,
        file: USAGE_REFUSAL_FILE,
        // Team usage refusals are the caller's to fix; the engine never retries them.
        retryability: NativeRetryability::Final,
    }
}

/// Every refusal the team usage route emits, one status per code. One new
/// word, `usage_window_too_wide` (Integration's ruling: Throttle mints it in
/// its own taxonomy, the shared constant belonging in `hv_contracts::refusal`,
/// which exports the shared spelling); the rest are existing words. No row is a
/// `429`.
pub const USAGE_REFUSALS: &[NativeRefusalRow] = &[
    site(400, "usage_window_too_wide"),
    site(400, "native_request_invalid"),
    site(404, "not_found"),
    site(415, "native_media_type_required"),
    site(503, "unreachable"),
];

/// One admitted read: the query, the reader's scope and the reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamUsageRead {
    /// The parsed query, inside the window bound.
    pub query: UsageQuery,
    /// What the reader sees.
    pub scope: ReaderScope,
    /// The introspected person reading.
    pub reader: PrincipalRef,
    /// The session's role.
    pub role: MembershipRole,
    /// The listener's clock, microseconds since the epoch.
    pub now_us: i64,
}

/// The future a [`TeamUsageReader`] answers with.
pub type UsageFuture<'a> =
    Pin<Box<dyn Future<Output = Result<TeamUsageDocument, UsageRefusal>> + Send + 'a>>;

/// The composition root's reader: one snapshot of hv-inference's store, the
/// economics ledger's fee period, the document, and the read's audit row,
/// for one admitted read.
pub trait TeamUsageReader: Send + Sync + 'static {
    /// The registered settings the route applies before any read.
    fn limits(&self) -> UsageLimits;

    /// Answer `read`.
    fn read(&self, read: TeamUsageRead) -> UsageFuture<'_>;
}

/// What the remote admission stamped, as the route's reader: the person,
/// the organization and the role, or `None` when the stamp lacks one.
pub fn stamped_reader(
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    role: Option<&str>,
) -> Option<(PrincipalRef, MembershipRole)> {
    stamped_reader_by_method(principal_id, organization_id, role, None)
}

/// [`stamped_reader`], with the stamp's session method. A campaign trial's
/// principal is its campaign's machine (VIBE-3730), and the method says so,
/// never a claim of the request: the reader is then that machine principal,
/// and a member's scope gives it its own rows only. Every other method
/// reads as a person.
pub fn stamped_reader_by_method(
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    role: Option<&str>,
    session_method: Option<&str>,
) -> Option<(PrincipalRef, MembershipRole)> {
    let kind = if session_method == Some(super::remote::CAMPAIGN_TRIAL_METHOD) {
        PrincipalKind::Machine
    } else {
        PrincipalKind::Person
    };
    let role = match role? {
        "member" => MembershipRole::Member,
        "admin" => MembershipRole::Admin,
        "owner" => MembershipRole::Owner,
        _ => return None,
    };
    let principal = PrincipalRef {
        kind,
        id: Id::new(principal_id?).ok()?,
        org: Id::new(organization_id?).ok()?,
    };
    Some((principal, role))
}

/// A refusal as a response: its registered status and body.
pub fn refusal_response(refusal: &UsageRefusal) -> Response {
    let mut response = Response::new(Body::from(refusal.body()));
    *response.status_mut() =
        StatusCode::from_u16(refusal.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn document_response(document: &TeamUsageDocument) -> Response {
    match serde_json::to_vec(document) {
        Ok(body) => {
            let mut response = Response::new(Body::from(body));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(super::MEDIA_TYPE),
            );
            response
        }
        Err(error) => refusal_response(&UsageRefusal::Unavailable(format!(
            "the document could not be encoded: {error}"
        ))),
    }
}

/// Answer one admitted read: the reader from the admission's stamp, the
/// query against the reader's registered bound, then the reader's snapshot.
/// `reader` is `None` when the composition root mounts none: `503`.
pub async fn answer(
    reader: Option<Arc<dyn TeamUsageReader>>,
    stamped: Option<(PrincipalRef, MembershipRole)>,
    raw_query: Option<&str>,
    now_us: i64,
) -> Response {
    let Some(service) = reader else {
        return refusal_response(&UsageRefusal::Unavailable(
            "no team usage reader is mounted on this listener".to_owned(),
        ));
    };
    // A stamp without a person, an organization or a role reads nothing:
    // the same body as a session outside the team.
    let Some((principal, role)) = stamped else {
        return refusal_response(&UsageRefusal::NotAMember);
    };
    let limits = service.limits();
    let (query, scope) = match admit_reader(raw_query, &principal, role, &limits) {
        Ok(admitted) => admitted,
        Err(refusal) => return refusal_response(&refusal),
    };
    let read = TeamUsageRead {
        query,
        scope,
        reader: principal,
        role,
        now_us,
    };
    match service.read(read).await {
        Ok(mut document) => {
            document.as_of = Some(hv_inference::usage::query::format_rfc3339(now_us));
            document_response(&document)
        }
        Err(refusal) => {
            if let UsageRefusal::Unavailable(detail) = &refusal {
                tracing::warn!(%detail, "team usage read could not be served");
            }
            if let UsageRefusal::WatermarkBackwards(moved) = &refusal {
                tracing::error!(
                    previous = moved.previous,
                    next = moved.next,
                    "team usage store watermark is below one already served; refused"
                );
            }
            refusal_response(&refusal)
        }
    }
}

/// The doctor row `inference.usage-route`: the bound and meter the route
/// applies, and what it reads.
pub fn doctor_verdict(limits: &UsageLimits, remote_enabled: bool) -> (bool, String) {
    if !hv_inference::usage::ALLOCATION_METERS.contains(&limits.allocation_meter.as_str()) {
        return (
            false,
            format!(
                "inference.usage.allocation_meter = {:?} is not one of {:?}",
                limits.allocation_meter,
                hv_inference::usage::ALLOCATION_METERS
            ),
        );
    }
    let mount = if remote_enabled {
        "served on the remote listener"
    } else {
        "not served: the remote listener is off"
    };
    (
        true,
        format!(
            "team usage route {} ({}); window bound {} s (inference.usage.team_window_max); \
             allocation meter {}; at most {} request lines a document; the economics ledger \
             through the read role hv_inference_economics_reader",
            TEAM_USAGE_PATH,
            mount,
            limits.window_max_seconds,
            limits.allocation_meter,
            hv_inference::usage::LINES_MAX
        ),
    )
}

#[cfg(feature = "sqlite")]
pub use sqlite_reader::SqliteTeamUsage;

#[cfg(feature = "sqlite")]
mod sqlite_reader {
    //! The owner SQLite store's reader: the composition root of a store
    //! that is a file (and the route's tests). The economics ledger lives
    //! only in a server's PostgreSQL database, so the fee period comes from
    //! the root ([`SqliteTeamUsage::with_economics`]); without one, every
    //! allocated share reads unknown.

    use std::sync::Arc;

    use hv_inference::store::sqlite::SqliteStore;
    use hv_inference::store::usage_rows::{SnapshotRequest, UsageReadRow};
    use hv_inference::usage::query::utc_day;
    use hv_inference::usage::{answer, EconomicsRead, UsageLimits, UsageQuery, UsageRefusal};
    use parking_lot::Mutex;

    use super::{TeamUsageRead, TeamUsageReader, UsageFuture};

    /// The economics read the root supplies for a query.
    pub type EconomicsSource = dyn Fn(&UsageQuery) -> EconomicsRead + Send + Sync;

    /// A reader over one owner SQLite store.
    pub struct SqliteTeamUsage {
        store: Arc<Mutex<SqliteStore>>,
        limits: UsageLimits,
        economics: Arc<EconomicsSource>,
    }

    impl SqliteTeamUsage {
        /// A reader over `store` under `limits`, with no fee entered.
        pub fn new(store: Arc<Mutex<SqliteStore>>, limits: UsageLimits) -> Self {
            Self {
                store,
                limits,
                economics: Arc::new(|_| EconomicsRead::default()),
            }
        }

        /// The same reader with the root's economics read.
        pub fn with_economics(mut self, economics: Arc<EconomicsSource>) -> Self {
            self.economics = economics;
            self
        }
    }

    impl TeamUsageReader for SqliteTeamUsage {
        fn limits(&self) -> UsageLimits {
            self.limits.clone()
        }

        fn read(&self, read: TeamUsageRead) -> UsageFuture<'_> {
            let store = self.store.clone();
            let limits = self.limits.clone();
            let economics = (self.economics)(&read.query);
            Box::pin(async move {
                let joined = tokio::task::spawn_blocking(move || {
                    let period = economics
                        .period
                        .as_ref()
                        .map(|period| (period.from_us, period.to_us));
                    let budget_at = read.query.to_us.saturating_sub(1).min(read.now_us);
                    let request = SnapshotRequest {
                        organization_id: read.query.team.as_str().to_owned(),
                        from_us: read.query.from_us,
                        to_us: read.query.to_us,
                        budget_day: utc_day(budget_at),
                        period,
                        allocation_meter: limits.allocation_meter.clone(),
                    };
                    let mut store = store.lock();
                    store.serve_team_usage(&request, |snapshot| {
                        let document =
                            answer(&read.query, &read.scope, snapshot, &economics, &limits)?;
                        let row = UsageReadRow {
                            read_id: uuid::Uuid::new_v4().to_string(),
                            read_at_us: read.now_us,
                            reader_principal_id: read.reader.id.as_str().to_owned(),
                            organization_id: request.organization_id.clone(),
                            role: hv_contracts::model::WireEnum::wire(read.role).to_owned(),
                            window_from_us: read.query.from_us,
                            window_to_us: read.query.to_us,
                            commission: read.query.commission.clone(),
                            facts_through: document.facts_through,
                        };
                        Ok::<_, UsageRefusal>((document, row))
                    })
                })
                .await;
                match joined {
                    Ok(Ok(answered)) => answered,
                    Ok(Err(error)) => Err(UsageRefusal::Unavailable(error.to_string())),
                    Err(error) => Err(UsageRefusal::Unavailable(format!(
                        "the store reader stopped: {error}"
                    ))),
                }
            })
        }
    }
}

/// Serve one usage read that reached the remote listener's gate (PR 5's
/// [`remote`](super::remote) mount): one bearer and one DPoP proof, the
/// route's media type, the composition root's admission with no permit,
/// then [`answer`]. A usage read is never a request record: a refusal here
/// is answered without one, and a served read writes its own audit row.
pub async fn serve_remote(
    admission: Arc<dyn super::remote::RemoteAdmission>,
    request: axum::extract::Request,
    received_ms: u64,
    forwarder_uid: u32,
) -> Response {
    let mut response = serve_remote_inner(admission, request, received_ms, forwarder_uid).await;
    response.headers_mut().insert(
        "x-hypervibe-as-of",
        HeaderValue::from_str(&hv_inference::usage::query::format_rfc3339(
            i64::try_from(received_ms)
                .unwrap_or(i64::MAX)
                .saturating_mul(1000),
        ))
        .expect("an RFC 3339 timestamp is a header value"),
    );
    response.headers_mut().insert(
        "x-hypervibe-source",
        HeaderValue::from_static("hv-inference"),
    );
    response
}

async fn serve_remote_inner(
    admission: Arc<dyn super::remote::RemoteAdmission>,
    request: axum::extract::Request,
    received_ms: u64,
    forwarder_uid: u32,
) -> Response {
    use super::remote::{
        presented_bearer, presented_proof, remote_refusal_response, RemoteCall, RemoteRefusal,
        RemoteRefused,
    };
    let (Some(bearer), Some(proof)) = (
        presented_bearer(request.headers()),
        presented_proof(request.headers()),
    ) else {
        return remote_refusal_response(&RemoteRefused::new(
            RemoteRefusal::MalformedCredential,
            "one Authorization: Bearer session id and one DPoP proof are required",
        ));
    };
    if !super::accepts_v1(request.headers()) {
        return super::refusal_response(
            super::NativeRefusal::MediaTypeRequired,
            None,
            None,
            "accept application/vnd.hypervibe.inference.v1+json",
        );
    }
    // Nothing of the request is held across the admission's await.
    let query = request.uri().query().map(str::to_owned);
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    drop(request);
    let call = RemoteCall {
        request_id: uuid::Uuid::new_v4().to_string(),
        method,
        path,
        bearer,
        proof,
        now_secs: i64::try_from(received_ms / 1000).unwrap_or(i64::MAX),
        takes_permit: false,
        forwarder_uid,
    };
    let admitted = match admission.admit(call).await {
        Ok(admitted) => admitted,
        Err(refused) => return remote_refusal_response(&refused),
    };
    // No permit was asked for; drop anything the admission held anyway.
    drop(admitted.hold);
    let stamp = &admitted.stamp;
    let stamped = stamped_reader_by_method(
        stamp.principal_id.as_deref(),
        stamp.organization_id.as_deref(),
        stamp.role.as_deref(),
        stamp.session_method.as_deref(),
    );
    let now_us = i64::try_from(received_ms)
        .unwrap_or(i64::MAX)
        .saturating_mul(1000);
    answer(admission.team_usage(), stamped, query.as_deref(), now_us).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_inference::usage::{WatermarkBackwards, WindowTooWide};

    #[test]
    fn every_team_usage_refusal_answers_a_registered_row_and_never_429() {
        let refusals = [
            UsageRefusal::Invalid("x".to_owned()),
            UsageRefusal::TooWide(WindowTooWide {
                refusal: "usage_window_too_wide".to_owned(),
                max_window_seconds: 1,
                max_lines: 1,
                window_seconds: 2,
                lines: None,
            }),
            UsageRefusal::NotAMember,
            UsageRefusal::WatermarkBackwards(WatermarkBackwards {
                previous: 2,
                next: 1,
            }),
            UsageRefusal::Unavailable("x".to_owned()),
        ];
        for refusal in refusals {
            let row = (refusal.status(), refusal.code());
            assert!(
                USAGE_REFUSALS
                    .iter()
                    .any(|site| (site.status, site.code) == row),
                "{refusal:?} answers {row:?}, which is not registered"
            );
            assert_ne!(refusal.status(), 429);
        }
    }

    /// VIBE-3730 (m4): a campaign trial reads usage as its campaign's
    /// machine principal, by its session method; every other method reads
    /// as a person, as before. The role's scope then gives a member its
    /// own rows only.
    #[test]
    fn a_campaign_trial_reads_usage_as_its_machine_principal_by_its_method() {
        let org = "00000000-0000-4000-8000-0000000000a1";
        let (principal, role) = stamped_reader_by_method(
            Some("campaign-7c1d2e9f"),
            Some(org),
            Some("member"),
            Some("campaign_trial"),
        )
        .unwrap();
        assert_eq!(principal.kind, PrincipalKind::Machine);
        assert_eq!(principal.id.as_str(), "campaign-7c1d2e9f");
        assert_eq!(role, MembershipRole::Member);
        // The member's scope is its own rows: the campaign's machine, and
        // neither a person who carries the same id, nor another campaign's
        // machine, nor a person of the team.
        let scope = hv_inference::usage::scope_for(&principal, role, org).expect("the team's");
        assert_eq!(
            scope,
            hv_inference::usage::ReaderScope::Alone(principal.clone()),
            "a trial reads alone: no total, quota movement or budget of the team"
        );
        let other = |kind, id: &str| PrincipalRef::new(kind, id, org).unwrap();
        assert!(scope.sees(&principal));
        for second in [
            other(PrincipalKind::Person, "campaign-7c1d2e9f"),
            other(PrincipalKind::Machine, "campaign-00000000"),
            other(PrincipalKind::Person, "oidc-ana"),
        ] {
            assert!(
                !scope.sees(&second),
                "OBSERVED a trial reading the rows of {second:?}; EXPECTED its own alone"
            );
        }
        for method in [Some("browser_pkce"), Some("device_code"), None] {
            let (principal, _) =
                stamped_reader_by_method(Some("oidc-ana"), Some(org), Some("member"), method)
                    .unwrap();
            assert_eq!(principal.kind, PrincipalKind::Person, "{method:?}");
        }
    }

    #[test]
    fn the_reader_is_the_stamp_and_a_partial_stamp_reads_nothing() {
        let org = "00000000-0000-4000-8000-0000000000a1";
        let (principal, role) = stamped_reader(Some("oidc-ana"), Some(org), Some("admin")).unwrap();
        assert_eq!(principal.id.as_str(), "oidc-ana");
        assert_eq!(role, MembershipRole::Admin);
        assert_eq!(stamped_reader(None, Some(org), Some("admin")), None);
        assert_eq!(stamped_reader(Some("oidc-ana"), Some(org), None), None);
        assert_eq!(
            stamped_reader(Some("oidc-ana"), Some(org), Some("node")),
            None
        );
    }

    #[tokio::test]
    async fn no_reader_is_503_and_no_stamp_is_the_one_not_admitted_body() {
        let none = answer(None, None, Some("team=x"), 0).await;
        assert_eq!(none.status(), StatusCode::SERVICE_UNAVAILABLE);
        struct Never;
        impl TeamUsageReader for Never {
            fn limits(&self) -> UsageLimits {
                UsageLimits::default()
            }
            fn read(&self, _read: TeamUsageRead) -> UsageFuture<'_> {
                Box::pin(async { Err(UsageRefusal::Unavailable("never".to_owned())) })
            }
        }
        let refused = answer(
            Some(Arc::new(Never) as Arc<dyn TeamUsageReader>),
            None,
            Some("team=x"),
            0,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(refused.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), UsageRefusal::NotAMember.body().as_slice());
    }

    #[test]
    fn the_doctor_row_names_the_bound_and_refuses_an_unknown_meter() {
        let (ok, detail) = doctor_verdict(&UsageLimits::default(), true);
        assert!(ok, "{detail}");
        assert!(detail.contains("2678400 s"), "{detail}");
        let bad = UsageLimits {
            allocation_meter: "monthly".to_owned(),
            ..UsageLimits::default()
        };
        assert!(!doctor_verdict(&bad, true).0);
    }
}
