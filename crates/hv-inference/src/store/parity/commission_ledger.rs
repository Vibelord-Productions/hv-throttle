//! The run ledger of one commission and scope, read through both owner
//! adapters (VIBE-3167).
//!
//! The rows name every class a fact can fall in, and the rows around them
//! (another commission in the same scope, the same commission in another
//! scope) must add nothing. The subscription row carries a list cost on
//! purpose: Throttle writes a list-price equivalent on every lane, and a call
//! the subscription covered is not an estimate of a billed call.
use super::{at, fact, some, ORG};
use crate::store::fact::{FactRow, RunLedger};
use crate::store::sqlite::SqliteStore;

const COMMISSION: &str = "commission-ledger-1";
const OTHER_COMMISSION: &str = "commission-ledger-2";
const OTHER_ORG: &str = "33333333-3333-4333-8333-333333333333";
/// Commissions whose facts carry a cost below zero. No column constraint
/// forbids one and `insert_fact` does not check the sign, so the read must
/// not turn a sum it cannot state into zero (rocket-review F2, VIBE-3167).
const NEGATIVE_ESTIMATE: &str = "commission-ledger-negative-estimate";
const NEGATIVE_SETTLED: &str = "commission-ledger-negative-settled";
const MIXED_SIGNS: &str = "commission-ledger-mixed-signs";

fn row(n: u32, commission: &str, edit: impl FnOnce(&mut FactRow)) -> FactRow {
    let mut row = fact(n, at(10, 0) + i64::from(n));
    row.commission_id = some(commission);
    edit(&mut row);
    row
}

fn billed(row: &mut FactRow, capacity: &str, list: i64) {
    row.lane = some("paid");
    row.basis = some("overflow_list_price");
    row.capacity_class = some(capacity);
    row.list_cost_micros = Some(list);
}

/// Seven facts under `COMMISSION` in `ORG`, one for every class and case,
/// then one settled and one estimated fact under another commission.
fn facts() -> Vec<FactRow> {
    vec![
        // Settled: its list cost is not counted a second time.
        row(9201, COMMISSION, |row| {
            billed(row, "overflow", 55);
            row.settled_cost_micros = Some(40);
            row.settlement_coverage = some("known");
        }),
        // Estimated: a paid call whose settlement is pending.
        row(9202, COMMISSION, |row| {
            billed(row, "overflow", 123);
            row.settlement_coverage = some("pending");
        }),
        // Estimated: a call a person's API key served, priced at list.
        row(9203, COMMISSION, |row| billed(row, "api_key", 3)),
        // Unpriced: no settled amount, no list cost.
        row(9204, COMMISSION, |row| {
            row.lane = some("paid");
            row.capacity_class = some("overflow");
        }),
        // Unpriced, served on an API key: billed with no amount known here.
        row(9205, COMMISSION, |row| {
            row.lane = some("paid");
            row.capacity_class = some("api_key");
        }),
        // Unchecked: the subscription basis, with a list-price equivalent.
        row(9206, COMMISSION, |row| {
            row.basis = some("subscription");
            row.capacity_class = some("subscription");
            row.list_cost_micros = Some(777);
        }),
        // Estimated: no basis stated, a list cost. An unknown basis is
        // treated as billed, so the call counts.
        row(9211, COMMISSION, |row| {
            row.lane = some("paid");
            row.capacity_class = some("overflow");
            row.list_cost_micros = Some(11);
        }),
        row(9207, OTHER_COMMISSION, |row| {
            billed(row, "overflow", 4);
            row.settled_cost_micros = Some(900);
            row.settlement_coverage = some("known");
        }),
        row(9208, OTHER_COMMISSION, |row| billed(row, "api_key", 9_000)),
    ]
}

/// The same commission id in another organization.
fn other_scope() -> Vec<FactRow> {
    let mut settled = row(9209, COMMISSION, |row| {
        billed(row, "overflow", 7);
        row.settled_cost_micros = Some(5_000);
        row.settlement_coverage = some("known");
    });
    let mut estimated = row(9210, COMMISSION, |row| billed(row, "api_key", 6_000));
    for row in [&mut settled, &mut estimated] {
        row.organization_id = some(OTHER_ORG);
    }
    vec![settled, estimated]
}

/// Facts with a cost below zero, each under a commission of its own so the
/// seven-fact ledger above is untouched.
fn signed() -> Vec<FactRow> {
    vec![
        // The estimated sum is below zero.
        row(9221, NEGATIVE_ESTIMATE, |row| billed(row, "api_key", -5)),
        // The settled sum is below zero.
        row(9222, NEGATIVE_SETTLED, |row| {
            billed(row, "overflow", 9);
            row.settled_cost_micros = Some(-7);
            row.settlement_coverage = some("known");
        }),
        // One row below zero and a larger one above: the sum is a number.
        // That is arithmetic and not a fault of the read (the store owner's
        // case): refusing it would invite filtering rows, which hides spend.
        row(9223, MIXED_SIGNS, |row| billed(row, "api_key", -5)),
        row(9224, MIXED_SIGNS, |row| billed(row, "api_key", 12)),
    ]
}

/// The three reads of the signed commissions, as one adapter answered them.
struct Signed {
    negative_estimate: Result<RunLedger, crate::store::StoreError>,
    negative_settled: Result<RunLedger, crate::store::StoreError>,
    mixed: Result<RunLedger, crate::store::StoreError>,
}

fn assert_signed(adapter: &str, read: Signed) {
    for (what, figure, result) in [
        ("estimated", "-5", &read.negative_estimate),
        ("settled", "-7", &read.negative_settled),
    ] {
        let error = match result {
            Err(error) => error.to_string(),
            Ok(ledger) => panic!(
                "OBSERVED the {adapter} run ledger of a commission whose {what} sum is below \
                 zero read as {ledger:?}; EXPECTED a refusal: a sum that cannot be stated is \
                 never zero"
            ),
        };
        assert!(
            error.contains(what) && !error.contains(figure),
            "OBSERVED the {adapter} refusal {error:?}; EXPECTED it to name the {what} figure and \
             to quote no value"
        );
    }
    assert_eq!(
        read.mixed.as_ref().ok(),
        Some(&RunLedger {
            estimated_micros: 7,
            counted_calls: 2,
            facts: 2,
            ..RunLedger::default()
        }),
        "OBSERVED the {adapter} run ledger of one row at -5 and one at 12; EXPECTED the sum 7 \
         as a number: the refusal is about the sum, never about a row"
    );
}

fn expected() -> RunLedger {
    RunLedger {
        settled_micros: 40,
        estimated_micros: 137,
        unpriced_calls: 2,
        unchecked_calls: 1,
        counted_calls: 4,
        api_key_unpriced_calls: 1,
        facts: 7,
    }
}

fn assert_ledger(adapter: &str, ledger: RunLedger) {
    assert_eq!(
        ledger,
        expected(),
        "OBSERVED the {adapter} run ledger of {COMMISSION}; EXPECTED 40 settled, 137 estimated \
         (123 pending paid, 3 on an API key and 11 with no basis stated; never the settled \
         row's list cost, the subscription row's 777, another commission or another scope), \
         two unpriced calls of which one on an API key, one unchecked subscription call, four \
         counted calls, seven facts"
    );
}

#[test]
fn parity_sqlite_commission_ledger_sums_estimates_and_keeps_the_classes_apart() {
    let mut store = SqliteStore::open_in_memory().expect("an in-memory store");
    store.migrate().expect("the chain applies");
    store
        .insert_facts(&facts())
        .expect("the commission's facts");
    store.insert_facts(&other_scope()).expect("the other scope");
    assert_ledger(
        "SQLite",
        store
            .commission_ledger(ORG, COMMISSION)
            .expect("the ledger"),
    );
}

#[test]
fn parity_sqlite_commission_ledger_refuses_a_sum_it_cannot_state() {
    let mut store = SqliteStore::open_in_memory().expect("an in-memory store");
    store.migrate().expect("the chain applies");
    store.insert_facts(&signed()).expect("the signed facts");
    assert_signed(
        "SQLite",
        Signed {
            negative_estimate: store.commission_ledger(ORG, NEGATIVE_ESTIMATE),
            negative_settled: store.commission_ledger(ORG, NEGATIVE_SETTLED),
            mixed: store.commission_ledger(ORG, MIXED_SIGNS),
        },
    );
}

#[cfg(feature = "pg-tests")]
#[test]
fn parity_postgres_commission_ledger_refuses_a_sum_it_cannot_state() {
    let Some(url) = super::pg_url() else {
        assert!(
            std::env::var_os("HV_INFERENCE_REQUIRE_PG").is_none(),
            "the PostgreSQL run ledger is required"
        );
        super::report("parity: SKIPPED commission ledger signed-sum PostgreSQL half: no server; this run leaves the PostgreSQL refusal of a sum below zero unproven");
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let read = runtime.block_on(async {
        let config: tokio_postgres::Config = url.parse().unwrap();
        let (admin, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let database = format!(
            "hv_inference_parity_ledger_signed_{}_{}",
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
        store.insert_facts(&signed()).await.unwrap();
        let read = Signed {
            negative_estimate: store.commission_ledger(ORG, NEGATIVE_ESTIMATE).await,
            negative_settled: store.commission_ledger(ORG, NEGATIVE_SETTLED).await,
            mixed: store.commission_ledger(ORG, MIXED_SIGNS).await,
        };
        drop(store);
        let _ = handle.await;
        admin
            .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
            .await
            .unwrap();
        read
    });
    assert_signed("PostgreSQL", read);
}

#[cfg(feature = "pg-tests")]
#[test]
fn parity_postgres_commission_ledger_matches_the_sqlite_read() {
    let Some(url) = super::pg_url() else {
        assert!(
            std::env::var_os("HV_INFERENCE_REQUIRE_PG").is_none(),
            "the PostgreSQL run ledger is required"
        );
        super::report("parity: SKIPPED commission ledger PostgreSQL half: no server; this run leaves the PostgreSQL run ledger unproven");
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ledger = runtime.block_on(async {
        let config: tokio_postgres::Config = url.parse().unwrap();
        let (admin, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let database = format!(
            "hv_inference_parity_ledger_{}_{}",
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
        let ledger = store.commission_ledger(ORG, COMMISSION).await.unwrap();
        drop(store);
        let _ = handle.await;
        admin
            .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
            .await
            .unwrap();
        ledger
    });
    assert_ledger("PostgreSQL", ledger);
}
