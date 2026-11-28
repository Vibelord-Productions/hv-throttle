//! `GET /hv.inference/1/usage/team` over the team server's remote listener
//! (team wave PR 8, BEY-7686): the remote mount's socket, an admission double
//! that stamps an owner, a member, a person of another organization or a dead
//! session, and the owner SQLite store seeded with request records, usage
//! facts and quota readings. The real admission (proof, introspection,
//! settings) is hv-inferenced's `team_usage` test.
//!
//! Proven here: an owner reads every member and a member their own row and
//! the team's totals; a person of another organization gets the same `404`
//! Not found body as an unknown team; a window wider than the bound is `400
//! usage_window_too_wide` with the bound; an overflow fact of unknown price
//! is counted in `unknown_requests`, never as zero micros, and the two cost
//! bases stay apart; a served request with no fact is a `pending_fact` line;
//! a store watermark below one already served is refused `503`; a served read
//! writes one audit row and no request record, a refused read writes nothing.

#![cfg(feature = "sqlite")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use hv_contracts::identity::PrincipalRef;
use hv_contracts::ports::inference::InferenceError;
use hv_inference::admission::identity::LeaseActorIdentity;
use hv_inference::store::fact::FactRow;
use hv_inference::store::request::{AdmissionRow, IntrospectionVerdictRow, RequestRow};
use hv_inference::store::sqlite::SqliteStore;
use hv_inference::store::usage_rows::{QuotaObservationRow, UsageReadRow};
use hv_inference::team_budget::{
    Admission, Coverage, PolicyApplication, TeamSettingsDocument, DAILY_BUDGET_KEY,
};
use hv_inference::usage::{TeamUsageDocument, UsageLimits, WindowTooWide};
use throttle::native_inference::remote::{
    AdmitFuture, RemoteAdmission, RemoteAdmitted, RemoteCall, RemoteRefusal, RemoteRefused,
    RemoteStamp,
};
use throttle::native_inference::socket::NativeAdmission;
use throttle::native_inference::usage::{SqliteTeamUsage, TeamUsageReader};
use throttle::native_inference::{NativePrincipal, NativeServices, MEDIA_TYPE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const ORG: &str = "55555555-5555-4555-8555-555555555555";
const OTHER_ORG: &str = "66666666-6666-4666-8666-666666666666";
const DEPLOYMENT: &str = "77777777-7777-4777-8777-777777777777";
const ANA: &str = "oidc-ana";
const BEN: &str = "oidc-ben";
const GAMMA: &str = "oidc-gamma";
const OWNER: &str = "bearer-owner";
const ADMIN: &str = "bearer-admin";
const MEMBER: &str = "bearer-member";
const FOREIGN: &str = "bearer-foreign";
const DEAD: &str = "bearer-dead";
const PROOF: &str = "header.claims.signature";
const FORWARDER_UID: u32 = 33;
const THUMBPRINT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
const O1: &str = "01890000-0000-7000-8000-000000000001";
const O2: &str = "01890000-0000-7000-8000-000000000002";
const O3: &str = "01890000-0000-7000-8000-000000000003";
/// 2026-12-04T00:00:00Z, microseconds.
const W0: i64 = 1_796_342_400_000_000;
const HOUR: i64 = 3_600_000_000;
const WINDOW: &str = "from=2026-12-04T00:00:00Z&to=2026-12-05T00:00:00Z";

fn request_id(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

fn stamp(person: &str, org: &str, role: &str) -> RemoteStamp {
    RemoteStamp {
        principal_id: Some(person.to_owned()),
        organization_id: Some(org.to_owned()),
        machine_id: Some("machine-a".to_owned()),
        session_method: Some("browser_pkce".to_owned()),
        key_thumbprint: Some(THUMBPRINT.to_owned()),
        role: Some(role.to_owned()),
        actor: Some(LeaseActorIdentity::human(person.to_owned())),
        settings_revision: None,
        introspection: Some(("live".to_owned(), 1)),
        ..RemoteStamp::default()
    }
}

struct Double {
    usage: Arc<dyn TeamUsageReader>,
    records: Mutex<Vec<RequestRow>>,
}

impl RemoteAdmission for Double {
    fn update_projection(&self, _request: RequestRow) -> Result<(), String> {
        Err("usage reads have no request admission projection".to_owned())
    }

    fn admit(&self, call: RemoteCall) -> AdmitFuture<'_> {
        Box::pin(async move {
            assert_eq!(call.proof, PROOF);
            // A usage read takes no concurrency permit.
            assert!(!call.takes_permit);
            let (person, org, role) = match call.bearer.as_str() {
                OWNER => (ANA, ORG, "owner"),
                ADMIN => (ANA, ORG, "admin"),
                MEMBER => (BEN, ORG, "member"),
                FOREIGN => (GAMMA, OTHER_ORG, "owner"),
                DEAD => {
                    return Err(RemoteRefused::new(
                        RemoteRefusal::NotLive,
                        "no live session is bound to that bearer under the proving key",
                    ));
                }
                _ => {
                    return Err(RemoteRefused::new(
                        RemoteRefusal::MalformedCredential,
                        "the bearer is not a session id",
                    ));
                }
            };
            let principal = PrincipalRef {
                kind: hv_contracts::identity::PrincipalKind::Person,
                id: hv_contracts::ident::Id::new(person).unwrap(),
                org: hv_contracts::ident::Id::new(org).unwrap(),
            };
            Ok(RemoteAdmitted {
                principal: NativePrincipal::remote_person(&principal, call.forwarder_uid),
                stamp: stamp(person, org, role),
                hold: None,
                trial: None,
            })
        })
    }

    fn record(
        &self,
        request: RequestRow,
        _verdict: Option<IntrospectionVerdictRow>,
        _admission: Option<AdmissionRow>,
    ) -> Result<(), String> {
        self.records.lock().unwrap().push(request);
        Ok(())
    }

    fn team_usage(&self) -> Option<Arc<dyn TeamUsageReader>> {
        Some(self.usage.clone())
    }
}

struct Forwarder;

impl NativeAdmission for Forwarder {
    fn admit(&self, _peer: std::os::fd::RawFd) -> Result<NativePrincipal, String> {
        Ok(NativePrincipal::local_person(FORWARDER_UID))
    }
}

fn record(
    n: u32,
    operation: Option<&str>,
    person: &str,
    served: bool,
    turn: Option<&str>,
) -> RequestRow {
    RequestRow {
        payload_digest: None,
        request_class: None,
        catalog_revision: None,
        outcome: Some("admitted".to_owned()),
        dispatch_billing: None,
        request_id: request_id(n),
        operation_id: operation.map(str::to_owned),
        received_at_us: W0 + i64::from(n) * 60_000_000,
        ingress: "remote".to_owned(),
        route: if served { "served" } else { "refused" }.to_owned(),
        refusal: (!served).then(|| "concurrency".to_owned()),
        principal_kind: Some("person".to_owned()),
        principal_id: Some(person.to_owned()),
        organization_id: Some(ORG.to_owned()),
        machine_id: Some("machine-a".to_owned()),
        session_method: Some("browser_pkce".to_owned()),
        key_thumbprint: Some(THUMBPRINT.to_owned()),
        actor_kind: Some("person".to_owned()),
        actor_id: Some(person.to_owned()),
        role: Some("member".to_owned()),
        lane: None,
        attribution: turn.map(|turn| format!(r#"{{"turn_key":"{turn}"}}"#)),
        settings_revision: None,
        capacity_cause: (!served).then(|| "concurrency".to_owned()),
        capacity_scope: (!served).then(|| "person".to_owned()),
    }
}

struct FactSpec<'a> {
    n: u32,
    operation: &'a str,
    hours: i64,
    basis: &'a str,
    input: i64,
    output: i64,
    list: Option<i64>,
    turn: &'a str,
}

fn fact(spec: FactSpec<'_>) -> FactRow {
    let FactSpec {
        n,
        operation,
        hours,
        basis,
        input,
        output,
        list,
        turn,
    } = spec;
    let mut fact = FactRow::new(
        &request_id(100 + n),
        W0 + hours * HOUR,
        DEPLOYMENT,
        ORG,
        "request",
        "hv-inferenced",
        &request_id(n),
    );
    fact.catalog_revision = Some("0123456789abc".to_owned());
    fact.provider = Some("anthropic".to_owned());
    fact.model = Some("claude-sonnet-4-5".to_owned());
    fact.pool = Some("claude".to_owned());
    fact.team_id = Some(ORG.to_owned());
    fact.capacity_class = Some(
        if basis == "subscription" {
            "subscription"
        } else {
            "overflow"
        }
        .to_owned(),
    );
    fact.input_tokens = Some(input);
    fact.output_tokens = Some(output);
    fact.cache_read_tokens = Some(0);
    fact.cache_write_tokens = Some(0);
    fact.list_cost_micros = list;
    fact.request_class = Some("main".to_owned());
    fact.basis = Some(basis.to_owned());
    fact.turn_key = Some(turn.to_owned());
    fact.request_id = Some(request_id(n));
    fact.operation_id = Some(operation.to_owned());
    fact
}

/// Ana: two requests of one operation, a subscription fact and an overflow
/// fact of known price. Ben: an overflow fact of unknown price, a served
/// request with no fact yet, a refused request, and a subscription fact.
fn seed(store: &mut SqliteStore) {
    for row in [
        record(1, Some(O1), ANA, true, Some("turn-1")),
        record(2, Some(O1), ANA, true, Some("turn-2")),
        record(3, Some(O2), BEN, true, Some("turn-3")),
        record(4, Some(O2), BEN, true, Some("turn-4")),
        record(5, None, BEN, false, None),
        record(6, Some(O3), BEN, true, Some("turn-6")),
    ] {
        store.insert_request(&row, None, None).unwrap();
    }
    store
        .insert_facts(&[
            fact(FactSpec {
                n: 1,
                operation: O1,
                hours: 2,
                basis: "subscription",
                input: 1_000,
                output: 200,
                list: Some(5_000),
                turn: "turn-1",
            }),
            fact(FactSpec {
                n: 2,
                operation: O1,
                hours: 2,
                basis: "overflow_list_price",
                input: 2_000,
                output: 300,
                list: Some(234_567),
                turn: "turn-2",
            }),
            fact(FactSpec {
                n: 3,
                operation: O2,
                hours: 3,
                basis: "overflow_list_price",
                input: 100,
                output: 10,
                list: None,
                turn: "turn-3",
            }),
            fact(FactSpec {
                n: 6,
                operation: O3,
                hours: 4,
                basis: "subscription",
                input: 500,
                output: 50,
                list: None,
                turn: "turn-6",
            }),
        ])
        .unwrap();
    for (hours, ppm) in [(-1, 100_000), (5, 300_000)] {
        store
            .record_quota_observation(&QuotaObservationRow {
                organization_id: ORG.to_owned(),
                pool: "claude".to_owned(),
                kind: "five_hour".to_owned(),
                observed_at_us: W0 + hours * HOUR,
                utilisation_ppm: Some(ppm),
                source: "header".to_owned(),
            })
            .unwrap();
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    store_path: PathBuf,
    double: Arc<Double>,
    shutdown: CancellationToken,
    reads_started: Arc<AtomicUsize>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

struct CountingReader {
    inner: SqliteTeamUsage,
    reads_started: Arc<AtomicUsize>,
}

impl TeamUsageReader for CountingReader {
    fn limits(&self) -> UsageLimits {
        self.inner.limits()
    }
    fn read(
        &self,
        read: throttle::native_inference::usage::TeamUsageRead,
    ) -> throttle::native_inference::usage::UsageFuture<'_> {
        self.reads_started.fetch_add(1, Ordering::SeqCst);
        self.inner.read(read)
    }
}

fn now_us() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros()
        .try_into()
        .unwrap()
}

fn seed_budget(store: &mut SqliteStore) {
    let now_ms = (now_us() / 1000) as u64;
    let now = i64::try_from(now_ms).unwrap() * 1000;
    let policy = PolicyApplication::observe(
        &TeamSettingsDocument {
            organization_id: ORG.to_owned(),
            revision: 17,
            values: serde_json::Map::from_iter([(
                DAILY_BUDGET_KEY.to_owned(),
                serde_json::json!({"pool":"overflow", "kind":"daily", "amount_micros":1_000_000}),
            )]),
        },
        now,
        &|_| true,
    )
    .unwrap();
    store.record_policy_proposal(&policy).unwrap();
    store.apply_policy(ORG, 17, now_ms).unwrap();
    for (amount, coverage) in [(123_456, Coverage::Known), (20_000, Coverage::Unknown)] {
        let Admission::Admitted(hold) = store.admit_team_budget(ORG, amount, now_ms).unwrap()
        else {
            panic!("fixture budget admits the settlement");
        };
        store
            .settle_team_budget(&hold, amount, coverage, &[], now_ms)
            .unwrap();
    }
    assert!(matches!(
        store.admit_team_budget(ORG, 300_000, now_ms).unwrap(),
        Admission::Admitted(_)
    ));
}

async fn rig() -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let store_path = dir.path().join("hv-inference.sqlite");
    let mut store = SqliteStore::open(&store_path).unwrap();
    store.migrate().unwrap();
    seed(&mut store);
    seed_budget(&mut store);
    let reader = SqliteTeamUsage::new(
        Arc::new(parking_lot::Mutex::new(store)),
        UsageLimits::default(),
    );
    let reads_started = Arc::new(AtomicUsize::new(0));
    let double = Arc::new(Double {
        usage: Arc::new(CountingReader {
            inner: reader,
            reads_started: reads_started.clone(),
        }),
        records: Mutex::default(),
    });
    let socket = dir.path().join("remote.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(listener).unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(throttle::native_inference::remote::serve(
        listener,
        Router::new(),
        Arc::new(Forwarder),
        double.clone(),
        Arc::new(NativeServices::default()),
        shutdown.clone(),
    ));
    Rig {
        _dir: dir,
        socket,
        store_path,
        reads_started,
        double,
        shutdown,
    }
}

async fn get(socket: &Path, bearer: &str, query: &str) -> (u16, Vec<u8>) {
    let before = now_us();
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let request = format!(
        "GET /hv.inference/1/usage/team?{query} HTTP/1.1\r\nhost: team.example\r\n\
         authorization: Bearer {bearer}\r\ndpop: {PROOF}\r\naccept: {MEDIA_TYPE}\r\n\
         connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    assert!(!head.contains("transfer-encoding: chunked"), "{head}");
    let value = |name: &str| {
        head.lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap()
            .trim()
    };
    assert_eq!(value("x-hypervibe-source:"), "hv-inference");
    // Header names are case-insensitive; preserve the RFC 3339 value's case.
    let original = String::from_utf8_lossy(&raw[..split]);
    let as_of = original
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("x-hypervibe-as-of")
                .then_some(value.trim())
        })
        .unwrap();
    let timestamp = hv_inference::usage::query::parse_rfc3339(as_of).unwrap();
    assert!((before - 1000..=now_us()).contains(&timestamp));
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, raw[split + 4..].to_vec())
}

fn document(body: &[u8]) -> TeamUsageDocument {
    serde_json::from_slice(body)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(body)))
}

fn reads(rig: &Rig) -> Vec<(String, String, u64)> {
    SqliteStore::open(&rig.store_path)
        .unwrap()
        .usage_reads(ORG)
        .unwrap()
}

#[tokio::test]
async fn an_owner_reads_every_member_and_the_read_is_audited_never_recorded_as_a_request() {
    let rig = rig().await;
    let (status, body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let doc = document(&body);
    let members: Vec<&str> = doc
        .members
        .iter()
        .map(|m| m.principal.id.as_str())
        .collect();
    assert_eq!(members, [ANA, BEN]);
    assert_eq!(doc.facts_through, 4);
    assert_eq!(doc.totals.requests.served, 5);
    assert_eq!(doc.totals.requests.refused, 1);
    assert_eq!(doc.totals.usage.input, Some(3_600));
    assert_eq!(reads(&rig), [(ANA.to_owned(), "owner".to_owned(), 4)]);
    assert!(rig.double.records.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_member_reads_own_rows_and_team_totals_only() {
    let rig = rig().await;
    let (owner_status, owner_body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    assert_eq!(owner_status, 200);
    let (status, body) = get(&rig.socket, MEMBER, &format!("team={ORG}&{WINDOW}")).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let member = document(&body);
    let owner = document(&owner_body);
    assert_eq!(member.members.len(), 1);
    assert_eq!(member.members[0].principal.id.as_str(), BEN);
    assert_eq!(member.members[0], owner.members[1]);
    assert_eq!(member.totals, owner.totals);
    assert_eq!(member.quota_movement, owner.quota_movement);
}

#[tokio::test]
async fn a_foreign_org_member_gets_the_same_refusal_as_an_unknown_team() {
    let rig = rig().await;
    let foreign = get(&rig.socket, FOREIGN, &format!("team={ORG}&{WINDOW}")).await;
    let unknown = get(
        &rig.socket,
        OWNER,
        &format!("team=00000000-0000-4000-8000-00000000dead&{WINDOW}"),
    )
    .await;
    assert_eq!(foreign.0, 404);
    assert_eq!(foreign, unknown);
    assert_eq!(foreign.1, br#"{"error":"not_found","message":"Not found"}"#);
    let same_caller_unknown = get(
        &rig.socket,
        FOREIGN,
        &format!("team=00000000-0000-4000-8000-00000000dead&{WINDOW}"),
    )
    .await;
    assert_hidden_team(
        &foreign,
        &same_caller_unknown,
        rig.reads_started.load(Ordering::SeqCst),
    )
    .unwrap();
    // A refused read writes nothing.
    assert!(reads(&rig).is_empty());
}

#[tokio::test]
async fn a_window_wider_than_the_bound_is_400_usage_window_too_wide() {
    let rig = rig().await;
    let (status, body) = get(
        &rig.socket,
        OWNER,
        &format!("team={ORG}&from=2026-10-01T00:00:00Z&to=2026-12-05T00:00:00Z"),
    )
    .await;
    assert_eq!(status, 400, "{}", String::from_utf8_lossy(&body));
    let refused: WindowTooWide = serde_json::from_slice(&body).unwrap();
    assert_eq!(refused.refusal, "usage_window_too_wide");
    assert_eq!(refused.max_window_seconds, 2_678_400);
    assert!(refused.window_seconds > refused.max_window_seconds);
}

#[tokio::test]
async fn unknown_cost_is_unknown_requests_and_the_two_bases_are_never_summed() {
    let rig = rig().await;
    let (_, body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    let doc = document(&body);
    let ben = &doc.members[1].cost.basis;
    assert_eq!(ben.overflow_list_price.unknown_requests, 1);
    assert_eq!(ben.overflow_list_price.known_micros, 0);
    assert_eq!(ben.overflow_list_price.micros, None);
    let totals = &doc.totals.cost.basis;
    assert_eq!(totals.overflow_list_price.known_micros, 234_567);
    assert_eq!(totals.overflow_list_price.unknown_requests, 1);
    // No fee is entered on an owner store: every allocated share is unknown,
    // with no micros and no meter share.
    for row in &doc.members {
        let fee = &row.cost.basis.subscription_allocated_fee;
        assert!(fee.unknown);
        assert_eq!((fee.micros, fee.meter_share), (None, None));
    }
    let cost = serde_json::to_value(&doc.members[0].cost).unwrap();
    assert_eq!(cost.as_object().unwrap().len(), 1, "{cost}");
}

#[tokio::test]
async fn a_served_request_without_a_fact_is_a_pending_fact_line() {
    let rig = rig().await;
    let (_, body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    let doc = document(&body);
    let value = serde_json::to_value(&doc.members[1].operations).unwrap();
    let pending: Vec<&serde_json::Value> = value
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| group["requests"].as_array().unwrap())
        .filter(|line| line["unknown"]["reason"] == "pending_fact")
        .collect();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["request_id"], request_id(4));
}

#[tokio::test]
async fn a_store_watermark_below_one_already_served_is_refused_503() {
    let rig = rig().await;
    SqliteStore::open(&rig.store_path)
        .unwrap()
        .record_usage_read(&UsageReadRow {
            read_id: request_id(999),
            read_at_us: W0,
            reader_principal_id: ANA.to_owned(),
            organization_id: ORG.to_owned(),
            role: "owner".to_owned(),
            window_from_us: W0,
            window_to_us: W0 + HOUR,
            commission: None,
            facts_through: 99,
        })
        .unwrap();
    let (status, body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
    let error: InferenceError = serde_json::from_slice(&body).unwrap();
    assert_eq!(error, InferenceError::Unreachable);
    assert_eq!(reads(&rig).len(), 1);
}

#[tokio::test]
async fn a_dead_session_reads_nothing() {
    let rig = rig().await;
    let (status, body) = get(&rig.socket, DEAD, &format!("team={ORG}&{WINDOW}")).await;
    assert_eq!(status, 401, "{}", String::from_utf8_lossy(&body));
    assert!(reads(&rig).is_empty());
    assert!(rig.double.records.lock().unwrap().is_empty());
}

// A structural timing class: both refusals finish after identical admission
// and scope checks, before any store/ledger read. Wall-clock thresholds would
// measure scheduler noise instead of the existence oracle.
fn assert_hidden_team(
    foreign: &(u16, Vec<u8>),
    unknown: &(u16, Vec<u8>),
    reads: usize,
) -> Result<(), String> {
    if foreign.0 != 404
        || foreign != unknown
        || foreign.1 != br#"{"error":"not_found","message":"Not found"}"#
        || reads != 0
    {
        return Err(
            "hidden teams must share Not found bytes and the no-store-read timing class".to_owned(),
        );
    }
    Ok(())
}

#[test]
fn sabotage_a_distinct_foreign_refusal_or_existence_lookup_turns_isolation_red() {
    let hidden = (
        404,
        br#"{"error":"not_found","message":"Not found"}"#.to_vec(),
    );
    assert_hidden_team(&hidden, &hidden, 0).unwrap();
    let leaked = (
        403,
        br#"{"error":"forbidden","message":"Team exists"}"#.to_vec(),
    );
    assert!(assert_hidden_team(&leaked, &hidden, 0).is_err());
    assert!(assert_hidden_team(&hidden, &hidden, 1).is_err());
}

#[tokio::test]
async fn owners_and_admins_receive_all_members_totals_and_the_daily_budget() {
    let rig = rig().await;
    for bearer in [OWNER, ADMIN] {
        let (status, body) = get(&rig.socket, bearer, &format!("team={ORG}&{WINDOW}")).await;
        assert_eq!(status, 200);
        let doc = document(&body);
        assert_eq!(
            doc.members
                .iter()
                .map(|row| row.principal.id.as_str())
                .collect::<Vec<_>>(),
            [ANA, BEN]
        );
        assert_eq!(doc.totals.requests.served, 5);
        assert_eq!(doc.totals.requests.refused, 1);
        assert_eq!(doc.totals.usage.input, Some(3_600));
        let budget = doc.budget.unwrap();
        assert_eq!(
            (
                budget.settled_micros,
                budget.held_micros,
                budget.limit_micros
            ),
            (123_456, 300_000, 1_000_000)
        );
        assert_eq!(
            budget.burn_micros, 143_456,
            "unknown booked burn is kept apart from known settlement"
        );
        let midnight =
            hv_inference::usage::query::parse_rfc3339(&format!("{}T00:00:00Z", budget.utc_day))
                .unwrap();
        assert_eq!(
            budget.reset,
            hv_inference::usage::query::format_rfc3339(midnight + 86_400_000_000)
        );
    }
}

fn assert_unpriced_money(value: &serde_json::Value) -> Result<(), &'static str> {
    let ben = &value["members"][1];
    let money = ben.pointer("/cost/basis/overflow_list_price/micros");
    let fact = ben["operations"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| group["requests"].as_array().unwrap())
        .find(|request| request["request_id"] == request_id(3))
        .unwrap()["facts"]
        .as_array()
        .unwrap()
        .first()
        .unwrap();
    if money != Some(&serde_json::Value::Null)
        || fact.get("list_micros") != Some(&serde_json::Value::Null)
        || fact.get("settled_micros") != Some(&serde_json::Value::Null)
    {
        return Err("an unpriced member's money must be explicit null");
    }
    Ok(())
}

#[tokio::test]
async fn an_unpriced_members_money_is_explicit_null_never_zero_with_a_sabotage_twin() {
    let rig = rig().await;
    let (status, body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    assert_eq!(status, 200);
    let mut value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_unpriced_money(&value).unwrap();
    value["members"][1]["cost"]["basis"]["overflow_list_price"]["micros"] = serde_json::json!(0);
    assert!(
        assert_unpriced_money(&value).is_err(),
        "sabotage: coercing unknown money to zero must fail the same detector"
    );
    value["members"][1]["cost"]["basis"]["overflow_list_price"]["micros"] = serde_json::Value::Null;
    let fact = value["members"][1]["operations"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .flat_map(|group| group["requests"].as_array_mut().unwrap())
        .find(|request| request["request_id"] == request_id(3))
        .unwrap()["facts"]
        .as_array_mut()
        .unwrap()
        .first_mut()
        .unwrap();
    fact["list_micros"] = serde_json::json!(0);
    assert!(
        assert_unpriced_money(&value).is_err(),
        "sabotage: a zero fact price must also fail"
    );
}

#[tokio::test]
async fn every_usage_response_carries_its_as_of_time_and_source() {
    let rig = rig().await;
    let before = now_us();
    for bearer in [OWNER, ADMIN, MEMBER] {
        let (status, body) = get(&rig.socket, bearer, &format!("team={ORG}&{WINDOW}")).await;
        assert_eq!(status, 200);
        let doc = document(&body);
        assert_eq!(doc.source, "hv-inference");
        let as_of =
            hv_inference::usage::query::parse_rfc3339(doc.as_of.as_deref().unwrap()).unwrap();
        assert!((before - 1000..=now_us()).contains(&as_of));
    }
    // get() asserts both provenance headers for every response, including
    // failures before admission, window checks and store reads.
    assert_eq!(
        get(&rig.socket, FOREIGN, &format!("team={ORG}&{WINDOW}"))
            .await
            .0,
        404
    );
    assert_eq!(
        get(&rig.socket, DEAD, &format!("team={ORG}&{WINDOW}"))
            .await
            .0,
        401
    );
    assert_eq!(get(&rig.socket, OWNER, "team=bad").await.0, 400);
}

/// VIBE-3752: the route answers a window that holds a call whose cost is
/// unknown. The fact is the one the team path writes for such a call: no
/// basis, no capacity class, settlement coverage `unknown`. The call is an
/// unknown line and the totals are a lower bound: no complete figure, the
/// known subtotal as it was, one more unknown request.
#[tokio::test]
async fn a_call_whose_cost_is_unknown_is_an_unknown_line_and_the_read_answers_a_lower_bound() {
    let rig = rig().await;
    let (_, body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    let before = document(&body);
    let mut store = SqliteStore::open(&rig.store_path).unwrap();
    store
        .insert_request(&record(7, Some(O3), BEN, true, None), None, None)
        .unwrap();
    let mut row = FactRow::new(
        &request_id(107),
        W0 + 5 * HOUR,
        DEPLOYMENT,
        ORG,
        "request",
        "hv-inferenced",
        &request_id(7),
    );
    row.catalog_revision = Some("0123456789abc".to_owned());
    row.team_id = Some(ORG.to_owned());
    row.provider = Some("anthropic".to_owned());
    row.model = Some("claude-sonnet-4-5".to_owned());
    row.settlement_coverage = Some("unknown".to_owned());
    row.request_id = Some(request_id(7));
    row.operation_id = Some(O3.to_owned());
    store.insert_facts(&[row]).unwrap();
    drop(store);
    let (status, body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    assert_eq!(
        status,
        200,
        "OBSERVED {status} with {} for a window that holds one call of unknown cost; EXPECTED \
         the document",
        String::from_utf8_lossy(&body)
    );
    let doc = document(&body);
    let line = doc
        .members
        .iter()
        .flat_map(|row| &row.operations)
        .flat_map(|group| &group.requests)
        .find(|line| line.request_id.as_str() == request_id(7))
        .expect("the call's line");
    assert_eq!(line.facts.len(), 1, "the call's one fact");
    assert_eq!(
        (
            line.facts[0].capacity_basis,
            line.facts[0].basis,
            serde_json::to_value(line.facts[0].valuation).unwrap()
        ),
        (None, None, serde_json::json!("unknown")),
        "OBSERVED (capacity, basis, valuation) of the call's line; EXPECTED all unknown"
    );
    let was = &before.totals.cost.basis.overflow_list_price;
    let now = &doc.totals.cost.basis.overflow_list_price;
    assert_eq!(
        (now.micros, now.known_micros, now.unknown_requests),
        (None, was.known_micros, was.unknown_requests + 1),
        "OBSERVED (complete micros, known micros, unknown requests) of the totals; EXPECTED no \
         complete figure, the known subtotal as before and one more unknown request"
    );
}

/// The writer's half of VIBE-3752 as the read meets it: a call whose cost
/// is unknown and whose fact states the capacity its attempt recorded (no
/// basis, no amount, settlement coverage `unknown`, as the team path now
/// writes it). The read answers; the call's line carries that capacity and
/// the team as its holder; the totals are the same lower bound as for a
/// fact that states nothing.
#[tokio::test]
async fn a_call_whose_cost_is_unknown_reads_under_the_capacity_its_fact_states() {
    use hv_contracts::ports::inference::CapacityClass;
    let rig = rig().await;
    let (_, body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    let before = document(&body);
    let mut store = SqliteStore::open(&rig.store_path).unwrap();
    let cases = [
        (
            7,
            "subscription",
            Some("subscription"),
            CapacityClass::Subscription,
        ),
        (8, "api_key", None, CapacityClass::ApiKey),
        (9, "overflow", Some("paid"), CapacityClass::Overflow),
        (10, "reserved", None, CapacityClass::Reserved),
    ];
    for (n, class, lane, _) in cases {
        store
            .insert_request(&record(n, Some(O3), BEN, true, None), None, None)
            .unwrap();
        let mut row = FactRow::new(
            &request_id(100 + n),
            W0 + 5 * HOUR,
            DEPLOYMENT,
            ORG,
            "request",
            "hv-inferenced",
            &request_id(n),
        );
        row.catalog_revision = Some("0123456789abc".to_owned());
        row.team_id = Some(ORG.to_owned());
        row.provider = Some("anthropic".to_owned());
        row.model = Some("claude-sonnet-4-5".to_owned());
        row.settlement_coverage = Some("unknown".to_owned());
        row.capacity_class = Some(class.to_owned());
        row.lane = lane.map(str::to_owned);
        row.request_id = Some(request_id(n));
        row.operation_id = Some(O3.to_owned());
        store.insert_facts(&[row]).unwrap();
    }
    drop(store);
    let (status, body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    assert_eq!(
        status,
        200,
        "OBSERVED {status} with {} for a window that holds four calls of unknown cost, each \
         with its capacity stated; EXPECTED the document",
        String::from_utf8_lossy(&body)
    );
    let doc = document(&body);
    for (n, _, _, capacity) in cases {
        let line = doc
            .members
            .iter()
            .flat_map(|row| &row.operations)
            .flat_map(|group| &group.requests)
            .find(|line| line.request_id.as_str() == request_id(n))
            .expect("the call's line");
        assert_eq!(line.facts.len(), 1, "the call's one fact");
        assert_eq!(
            (
                line.facts[0].capacity_basis,
                line.facts[0].basis,
                serde_json::to_value(line.facts[0].valuation).unwrap(),
                line.facts[0].holder.as_ref().map(|holder| holder.as_str()),
            ),
            (
                Some(capacity),
                None,
                serde_json::json!("unknown"),
                Some(ORG)
            ),
            "OBSERVED (capacity, basis, valuation, holder) of the call's line; EXPECTED the \
             stated capacity, an unknown cost and the team as holder"
        );
    }
    let was = &before.totals.cost.basis.overflow_list_price;
    let now = &doc.totals.cost.basis.overflow_list_price;
    assert_eq!(
        (now.micros, now.known_micros, now.unknown_requests),
        (None, was.known_micros, was.unknown_requests + 4),
        "OBSERVED (complete micros, known micros, unknown requests) of the totals; EXPECTED no \
         complete figure, the known subtotal as before and four more unknown requests"
    );
}

#[tokio::test]
async fn every_fact_preserves_its_capacity_basis_and_team_pool_holder() {
    let rig = rig().await;
    let mut store = SqliteStore::open(&rig.store_path).unwrap();
    for (n, capacity) in [(7, "api_key"), (8, "reserved")] {
        store
            .insert_request(&record(n, Some(O3), BEN, true, None), None, None)
            .unwrap();
        let mut row = fact(FactSpec {
            n,
            operation: O3,
            hours: 5,
            basis: "overflow_list_price",
            input: 10,
            output: 1,
            list: Some(10),
            turn: "other-capacity",
        });
        row.capacity_class = Some(capacity.to_owned());
        store.insert_facts(&[row]).unwrap();
    }
    drop(store);
    let (status, body) = get(&rig.socket, OWNER, &format!("team={ORG}&{WINDOW}")).await;
    assert_eq!(status, 200);
    let doc = document(&body);
    let facts: Vec<_> = doc
        .members
        .iter()
        .flat_map(|row| &row.operations)
        .flat_map(|group| &group.requests)
        .flat_map(|request| &request.facts)
        .collect();
    assert_eq!(facts.len(), 6);
    use hv_contracts::ports::inference::CapacityClass;
    for (fact, basis) in facts.iter().zip([
        CapacityClass::Subscription,
        CapacityClass::Overflow,
        CapacityClass::Overflow,
        CapacityClass::Subscription,
        CapacityClass::ApiKey,
        CapacityClass::Reserved,
    ]) {
        assert_eq!(fact.capacity_basis, Some(basis));
        assert_eq!(fact.holder.as_ref().unwrap().as_str(), ORG);
    }
}
