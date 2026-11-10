//! The same R5 snapshot and audited read through both owner adapters.
use super::{at, fact, served_request, some, uuid, OPERATION, ORG};
use crate::store::sqlite::SqliteStore;
use crate::store::usage_rows::{QuotaObservationRow, SnapshotRequest, UsageReadRow};
use crate::store::StoreError;
use crate::usage::UsageSnapshot;

#[cfg(feature = "pg-tests")]
pub(super) async fn ledger_fixture(
    store: &crate::store::postgres::PgStore,
) -> Result<(), StoreError> {
    store
        .test_client()
        .batch_execute(include_str!("../../../fixtures/usage/economics-ledger.sql"))
        .await
        .map_err(|error| StoreError::Backend(error.to_string()))
}

fn request() -> SnapshotRequest {
    SnapshotRequest {
        organization_id: ORG.to_owned(),
        from_us: at(0, 0),
        to_us: at(23, 59),
        budget_day: super::DAY.to_owned(),
        period: None,
        allocation_meter: "seven_day".to_owned(),
    }
}
fn audit(snapshot: &UsageSnapshot) -> UsageReadRow {
    UsageReadRow {
        read_id: uuid(9001),
        read_at_us: at(12, 0),
        reader_principal_id: super::PERSON.to_owned(),
        organization_id: ORG.to_owned(),
        role: "owner".to_owned(),
        window_from_us: at(0, 0),
        window_to_us: at(23, 59),
        commission: None,
        facts_through: snapshot.facts_through,
    }
}
fn observation() -> QuotaObservationRow {
    QuotaObservationRow {
        organization_id: ORG.to_owned(),
        pool: "claude".to_owned(),
        kind: "seven_day".to_owned(),
        observed_at_us: at(0, 0),
        utilisation_ppm: None,
        source: "poller".to_owned(),
    }
}
fn facts() -> Vec<crate::store::fact::FactRow> {
    let mut served = fact(9101, at(11, 0));
    served.request_id = some(&uuid(9001));
    served.operation_id = some(OPERATION);
    served.basis = some("overflow_list_price");
    served.capacity_class = some("overflow");
    served.team_id = some(ORG);
    served.list_cost_micros = Some(123);
    served.settlement_coverage = some("pending");
    let mut failed = fact(9102, at(11, 1));
    failed.request_id = served.request_id.clone();
    failed.operation_id = served.operation_id.clone();
    failed.kind = "refusal".to_owned();
    failed.capacity_class = some("reserved");
    failed.team_id = some(ORG);
    failed.settlement_coverage = some("unknown");
    vec![served, failed]
}
fn assert_read(snapshot: &UsageSnapshot) {
    assert_eq!(snapshot.facts_through, 2);
    assert_eq!(snapshot.requests.len(), 2);
    assert_eq!(
        snapshot.facts.len(),
        2,
        "the failed provider attempt remains visible"
    );
    assert_eq!(snapshot.facts[0].operation_id.as_deref(), Some(OPERATION));
    assert_eq!(
        snapshot.facts[0].settlement,
        Some(crate::usage::document::Settlement::Pending)
    );
    assert_eq!(snapshot.facts[1].list_micros, None);
    use hv_contracts::ports::inference::CapacityClass;
    assert_eq!(
        snapshot.facts[0].capacity_basis,
        Some(CapacityClass::Overflow)
    );
    assert_eq!(
        snapshot.facts[1].capacity_basis,
        Some(CapacityClass::Reserved)
    );
    for fact in &snapshot.facts {
        assert_eq!(fact.holder.as_ref().unwrap().as_str(), ORG);
    }
    assert_eq!(
        snapshot.quota[0].at_from_ppm, None,
        "an unread meter is unknown"
    );
}
fn sqlite() -> Result<UsageSnapshot, StoreError> {
    let mut store = SqliteStore::open_in_memory()?;
    store.migrate()?;
    for n in [9001, 9002] {
        store.insert_request(&served_request(n), None, None)?;
    }
    store.insert_facts(&facts())?;
    store.record_quota_observation(&observation())?;
    let read = store.serve_team_usage(&request(), |snapshot| {
        Ok::<_, StoreError>((snapshot.clone(), audit(snapshot)))
    })??;
    assert_eq!(store.usage_reads(ORG)?.len(), 1);
    assert_eq!(store.team_usage_snapshot(&request())?.last_served, Some(2));
    Ok(read)
}
#[test]
fn parity_sqlite_team_usage_keeps_failed_attempts_and_audits_the_watermark() {
    assert_read(&sqlite().expect("the SQLite read runs"));
}

#[cfg(feature = "pg-tests")]
#[test]
fn parity_postgres_team_usage_matches_the_sqlite_read() {
    let Some(url) = super::pg_url() else {
        assert!(
            std::env::var_os("HV_INFERENCE_REQUIRE_PG").is_none(),
            "the PostgreSQL usage read is required"
        );
        super::report("parity: SKIPPED team usage PostgreSQL half: no server; this run leaves PostgreSQL usage unproven");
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
            "hv_inference_parity_usage_{}_{}",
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
        ledger_fixture(&store).await.unwrap();
        store.migrate().await.unwrap();
        for n in [9001, 9002] {
            store
                .insert_request(&served_request(n), None, None)
                .await
                .unwrap();
        }
        store.insert_facts(&facts()).await.unwrap();
        store
            .record_quota_observation(&observation())
            .await
            .unwrap();
        let read = store
            .serve_team_usage(&request(), |snapshot| {
                Ok::<_, StoreError>((snapshot.clone(), audit(snapshot)))
            })
            .await
            .unwrap()
            .unwrap();
        drop(store);
        let _ = handle.await;
        admin
            .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
            .await
            .unwrap();
        read
    });
    assert_read(&read);
    assert_eq!(read, sqlite().unwrap());
}
