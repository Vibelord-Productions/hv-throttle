//! The run ledger of one session and scope, read through both owner adapters
//! (VIBE-3289).
//!
//! A served session has no commission, so its budget's ledger is keyed by the
//! session. The fact's `session_id` holds the native session id's 128 bits in
//! canonical UUID text. The read sums the same seven figures as the
//! commission's read, over every fact that carries the session: a
//! commission's facts inside the session are in the session's sum. The rows
//! around them (another session in the same scope, the same session in
//! another scope, a fact with no session) must add nothing, and a session
//! asked for in another spelling of the same bits is refused, never read as
//! an empty ledger.
use super::{at, fact, some, ORG};
use crate::store::fact::{FactRow, RunLedger};
use crate::store::sqlite::SqliteStore;
use crate::store::StoreError;

/// A native session id's 128 bits as the writer stores them: no version and
/// no variant, so not an RFC 4122 UUID; the column's check is shape only.
const SESSION: &str = "0190a7c4-5e21-0f3b-9c6d-2a4b8e1f7d53";
const OTHER_SESSION: &str = "0190a7c4-5e21-0f3b-9c6d-2a4b8e1f7d54";
const OTHER_ORG: &str = "33333333-3333-4333-8333-333333333333";
const COMMISSION_INSIDE: &str = "commission-inside-the-session";
const COMMISSION_ALONE: &str = "commission-with-no-session";
/// Sessions whose facts carry a cost below zero: the read must not turn a
/// sum it cannot state into zero, as the commission's read does not.
const NEGATIVE_ESTIMATE: &str = "0190a7c4-5e21-0f3b-9c6d-00000000000a";
const NEGATIVE_SETTLED: &str = "0190a7c4-5e21-0f3b-9c6d-00000000000b";

fn row(n: u32, session: Option<&str>, edit: impl FnOnce(&mut FactRow)) -> FactRow {
    let mut row = fact(n, at(11, 0) + i64::from(n));
    row.session_id = session.map(str::to_owned);
    edit(&mut row);
    row
}

fn billed(row: &mut FactRow, capacity: &str, list: i64) {
    row.lane = some("paid");
    row.basis = some("overflow_list_price");
    row.capacity_class = some(capacity);
    row.list_cost_micros = Some(list);
}

/// Seven facts of `SESSION` in `ORG`, one for every class and case; one fact
/// of a commission run inside the session; then facts that must add nothing:
/// another session's, and a commission's fact that carries no session.
fn facts() -> Vec<FactRow> {
    vec![
        // Settled: its list cost is not counted a second time.
        row(9301, Some(SESSION), |row| {
            billed(row, "overflow", 55);
            row.settled_cost_micros = Some(40);
            row.settlement_coverage = some("known");
        }),
        // Estimated: a paid call whose settlement is pending.
        row(9302, Some(SESSION), |row| {
            billed(row, "overflow", 123);
            row.settlement_coverage = some("pending");
        }),
        // Estimated: a call a person's API key served, priced at list.
        row(9303, Some(SESSION), |row| billed(row, "api_key", 3)),
        // Unpriced: no settled amount, no list cost.
        row(9304, Some(SESSION), |row| {
            row.lane = some("paid");
            row.capacity_class = some("overflow");
        }),
        // Unpriced, served on an API key: billed with no amount known here.
        row(9305, Some(SESSION), |row| {
            row.lane = some("paid");
            row.capacity_class = some("api_key");
        }),
        // Unchecked: the subscription basis, with a list-price equivalent.
        row(9306, Some(SESSION), |row| {
            row.basis = some("subscription");
            row.capacity_class = some("subscription");
            row.list_cost_micros = Some(777);
        }),
        // Estimated: no basis stated, a list cost.
        row(9307, Some(SESSION), |row| {
            row.lane = some("paid");
            row.capacity_class = some("overflow");
            row.list_cost_micros = Some(11);
        }),
        // A commission drafted and run inside the session: the fact carries
        // both keys and is in the session's sum.
        row(9308, Some(SESSION), |row| {
            billed(row, "api_key", 1_000);
            row.commission_id = some(COMMISSION_INSIDE);
        }),
        // Another session in the same scope.
        row(9309, Some(OTHER_SESSION), |row| {
            billed(row, "overflow", 4);
            row.settled_cost_micros = Some(900);
            row.settlement_coverage = some("known");
        }),
        row(9310, Some(OTHER_SESSION), |row| {
            billed(row, "api_key", 9_000)
        }),
        // A fact with no session is in no session's sum.
        row(9311, None, |row| {
            billed(row, "api_key", 70_000);
            row.commission_id = some(COMMISSION_ALONE);
        }),
        row(9312, None, |row| billed(row, "api_key", 80_000)),
    ]
}

/// The same session id in another organization.
fn other_scope() -> Vec<FactRow> {
    let mut settled = row(9313, Some(SESSION), |row| {
        billed(row, "overflow", 7);
        row.settled_cost_micros = Some(5_000);
        row.settlement_coverage = some("known");
    });
    let mut estimated = row(9314, Some(SESSION), |row| billed(row, "api_key", 6_000));
    for row in [&mut settled, &mut estimated] {
        row.organization_id = some(OTHER_ORG);
    }
    vec![settled, estimated]
}

/// Facts with a cost below zero, each under a session of its own.
fn signed() -> Vec<FactRow> {
    vec![
        row(9321, Some(NEGATIVE_ESTIMATE), |row| {
            billed(row, "api_key", -5)
        }),
        row(9322, Some(NEGATIVE_SETTLED), |row| {
            billed(row, "overflow", 9);
            row.settled_cost_micros = Some(-7);
            row.settlement_coverage = some("known");
        }),
    ]
}

fn expected() -> RunLedger {
    RunLedger {
        settled_micros: 40,
        estimated_micros: 1_137,
        unpriced_calls: 2,
        unchecked_calls: 1,
        counted_calls: 5,
        api_key_unpriced_calls: 1,
        facts: 8,
    }
}

fn assert_ledger(adapter: &str, ledger: Result<RunLedger, StoreError>) {
    assert_eq!(
        ledger.as_ref().ok(),
        Some(&expected()),
        "OBSERVED the {adapter} ledger of the session as {ledger:?}; EXPECTED 40 settled, 1137 \
         estimated (123 pending paid, 3 on an API key, 11 with no basis stated and the 1000 of \
         the commission run inside the session; never the settled row's list cost, the \
         subscription row's 777, another session, another scope or a fact with no session), \
         two unpriced calls of which one on an API key, one unchecked subscription call, five \
         counted calls, eight facts"
    );
}

/// The reads of a session asked for in a spelling the writer never stores.
struct WrongForms {
    upper_case: Result<RunLedger, StoreError>,
    unhyphenated: Result<RunLedger, StoreError>,
    native_text: Result<RunLedger, StoreError>,
}

fn assert_wrong_forms(adapter: &str, read: WrongForms) {
    for (what, result) in [
        ("upper-case", &read.upper_case),
        ("unhyphenated", &read.unhyphenated),
        ("native id text", &read.native_text),
    ] {
        assert!(
            matches!(result, Err(StoreError::InvalidInput(_))),
            "OBSERVED the {adapter} ledger of a session asked for in its {what} form as \
             {result:?}; EXPECTED an invalid-input refusal: a form the writer never stores \
             finds no row, and an empty ledger would read as nothing spent"
        );
    }
}

fn assert_signed(
    adapter: &str,
    negative_estimate: Result<RunLedger, StoreError>,
    negative_settled: Result<RunLedger, StoreError>,
) {
    for (what, figure, result) in [
        ("estimated", "-5", &negative_estimate),
        ("settled", "-7", &negative_settled),
    ] {
        let error = match result {
            Err(error) => error.to_string(),
            Ok(ledger) => panic!(
                "OBSERVED the {adapter} ledger of a session whose {what} sum is below zero \
                 read as {ledger:?}; EXPECTED a refusal: a sum that cannot be stated is never \
                 zero"
            ),
        };
        assert!(
            error.contains(what) && !error.contains(figure),
            "OBSERVED the {adapter} refusal {error:?}; EXPECTED it to name the {what} figure and \
             to quote no value"
        );
    }
}

fn upper_case() -> String {
    SESSION.to_uppercase()
}

fn unhyphenated() -> String {
    SESSION.replace('-', "")
}

/// A native session id as the engine sends it: never what the column holds.
const NATIVE_TEXT: &str = "rk_01J2KW8QH1F3XSRV9A9E7Y3T2K";

fn sqlite_store() -> SqliteStore {
    let mut store = SqliteStore::open_in_memory().expect("an in-memory store");
    store.migrate().expect("the chain applies");
    store
}

#[test]
fn parity_sqlite_session_ledger_sums_every_fact_of_the_session_and_no_other() {
    let mut store = sqlite_store();
    store.insert_facts(&facts()).expect("the session's facts");
    store.insert_facts(&other_scope()).expect("the other scope");
    assert_ledger("SQLite", store.session_ledger(ORG, SESSION));
}

#[test]
fn parity_sqlite_session_ledger_refuses_a_session_in_another_spelling() {
    let mut store = sqlite_store();
    store.insert_facts(&facts()).expect("the session's facts");
    assert_wrong_forms(
        "SQLite",
        WrongForms {
            upper_case: store.session_ledger(ORG, &upper_case()),
            unhyphenated: store.session_ledger(ORG, &unhyphenated()),
            native_text: store.session_ledger(ORG, NATIVE_TEXT),
        },
    );
}

#[test]
fn parity_sqlite_session_ledger_refuses_a_sum_it_cannot_state() {
    let mut store = sqlite_store();
    store.insert_facts(&signed()).expect("the signed facts");
    assert_signed(
        "SQLite",
        store.session_ledger(ORG, NEGATIVE_ESTIMATE),
        store.session_ledger(ORG, NEGATIVE_SETTLED),
    );
}

/// The three PostgreSQL reads, taken in one database.
#[cfg(feature = "pg-tests")]
struct PgRead {
    ledger: Result<RunLedger, StoreError>,
    wrong: WrongForms,
    negative_estimate: Result<RunLedger, StoreError>,
    negative_settled: Result<RunLedger, StoreError>,
}

#[cfg(feature = "pg-tests")]
fn pg_read(url: &str) -> PgRead {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let config: tokio_postgres::Config = url.parse().unwrap();
        let (admin, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let database = format!(
            "hv_inference_parity_session_ledger_{}_{}",
            std::process::id(),
            crate::store::now_ms()
        );
        admin
            .batch_execute(&format!("CREATE DATABASE {database}"))
            .await
            .unwrap();
        let mut config = config.clone();
        config.dbname(&database);
        let (client, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
        let handle = tokio::spawn(connection);
        let mut store = crate::store::postgres::PgStore::new(client);
        super::team_usage::ledger_fixture(&store).await.unwrap();
        store.migrate().await.unwrap();
        store.insert_facts(&facts()).await.unwrap();
        store.insert_facts(&other_scope()).await.unwrap();
        store.insert_facts(&signed()).await.unwrap();
        let read = PgRead {
            ledger: store.session_ledger(ORG, SESSION).await,
            wrong: WrongForms {
                upper_case: store.session_ledger(ORG, &upper_case()).await,
                unhyphenated: store.session_ledger(ORG, &unhyphenated()).await,
                native_text: store.session_ledger(ORG, NATIVE_TEXT).await,
            },
            negative_estimate: store.session_ledger(ORG, NEGATIVE_ESTIMATE).await,
            negative_settled: store.session_ledger(ORG, NEGATIVE_SETTLED).await,
        };
        drop(store);
        let _ = handle.await;
        admin
            .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
            .await
            .unwrap();
        read
    })
}

#[cfg(feature = "pg-tests")]
#[test]
fn parity_postgres_session_ledger_matches_the_sqlite_read() {
    let Some(url) = super::pg_url() else {
        assert!(
            std::env::var_os("HV_INFERENCE_REQUIRE_PG").is_none(),
            "the PostgreSQL session ledger is required"
        );
        super::report("parity: SKIPPED session ledger PostgreSQL half: no server; this run leaves the PostgreSQL session ledger unproven");
        return;
    };
    let read = pg_read(&url);
    assert_ledger("PostgreSQL", read.ledger);
    assert_wrong_forms("PostgreSQL", read.wrong);
    assert_signed("PostgreSQL", read.negative_estimate, read.negative_settled);
}
