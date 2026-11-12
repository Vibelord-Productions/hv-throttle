//! The same spend, uniqueness and strict expiry fixture on both editions.
use crate::store::{sqlite::SqliteStore, StoreError};

// (key, jti, iat, now, expected fresh). A future iat survives the entire
// acceptance window, including its final second. Another key is independent.
const SPENDS: &[(&str, &str, i64, i64, bool)] = &[
    ("key-a", "old", 999, 1_000, true),
    ("key-a", "boundary", 1_000, 1_000, true),
    ("key-a", "future", 1_300, 1_000, true),
    ("key-b", "future", 1_300, 1_000, true),
    ("key-a", "future", 1_300, 1_300, false),
    ("key-a", "boundary", 1_000, 1_300, false),
    ("key-a", "future", 1_300, 1_600, false),
    ("key-b", "future", 1_300, 1_600, false),
    ("key-c", "sweep", 1_601, 1_601, true),
];

pub(super) fn sqlite(store: &mut SqliteStore) -> Result<(), StoreError> {
    for &(key, jti, iat, now, fresh) in SPENDS {
        assert_eq!(store.spend_jti(key, jti, iat, now, 300)?, fresh);
    }
    let mut statement = store.test_connection().prepare(
        "SELECT key_thumbprint, jti, iat FROM hv_inference_spent_jti ORDER BY key_thumbprint, jti"
    ).unwrap();
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        rows,
        expected(),
        "future rows survive their final second, then the next spend deletes them"
    );
    Ok(())
}

fn expected() -> Vec<(String, String, i64)> {
    vec![("key-c".into(), "sweep".into(), 1_601)]
}

#[cfg(feature = "pg-tests")]
pub(super) async fn postgres(
    store: &mut crate::store::postgres::PgStore,
) -> Result<(), StoreError> {
    for &(key, jti, iat, now, fresh) in SPENDS {
        assert_eq!(store.spend_jti(key, jti, iat, now, 300).await?, fresh);
    }
    let rows: Vec<(String, String, i64)> = store.test_client().query(
        "SELECT key_thumbprint, jti, iat FROM hv_inference.spent_jti ORDER BY key_thumbprint, jti", &[]
    ).await.unwrap().iter().map(|row| (row.get(0), row.get(1), row.get(2))).collect();
    assert_eq!(
        rows,
        expected(),
        "future rows survive their final second, then the next spend deletes them"
    );
    Ok(())
}

#[test]
fn spent_jti_expiry_deletes_only_rows_strictly_past_the_window() {
    let mut store = SqliteStore::open_in_memory().unwrap();
    store.migrate().unwrap();
    sqlite(&mut store).unwrap();
}

#[cfg(feature = "test-support")]
#[test]
fn spent_jti_commit_fault_is_deferred_and_rolls_back_the_insert() {
    let mut store = SqliteStore::open_in_memory().unwrap();
    store.migrate().unwrap();
    store.fail_spent_jti_commit_for_test().unwrap();
    // Prove the injected fault is at COMMIT, not at INSERT.
    let connection = store.test_connection();
    connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    connection
        .execute(
            "INSERT INTO hv_inference_spent_jti VALUES ('key', 'proof', 1000)",
            [],
        )
        .expect("the insert succeeds before its deferred constraint is checked");
    assert!(connection.execute_batch("COMMIT").is_err());
    connection.execute_batch("ROLLBACK").unwrap();
    assert!(store.spend_jti("key", "proof", 1000, 1000, 300).is_err());
    assert_eq!(
        spent_rows(&store),
        Vec::new(),
        "failed commit rolls back the durable spend"
    );
}

#[test]
fn spent_jti_zero_window_and_saturating_cutoff_keep_the_boundary_row() {
    let mut store = SqliteStore::open_in_memory().unwrap();
    store.migrate().unwrap();
    assert!(store
        .spend_jti("key", "minimum", i64::MIN, i64::MIN, 300)
        .unwrap());
    assert!(!store
        .spend_jti("key", "minimum", i64::MIN, i64::MIN, 300)
        .unwrap());
    assert!(store.spend_jti("key", "now", 1000, 1000, 0).unwrap());
    assert!(!store.spend_jti("key", "now", 1000, 1000, 0).unwrap());
    assert!(store.spend_jti("key", "now", 1001, 1001, 0).unwrap());
    let rows = spent_rows(&store);
    assert_eq!(rows, vec![("key".to_owned(), "now".to_owned(), 1001)]);
}

fn spent_rows(store: &SqliteStore) -> Vec<(String, String, i64)> {
    store.test_connection().prepare(
        "SELECT key_thumbprint, jti, iat FROM hv_inference_spent_jti ORDER BY key_thumbprint, jti"
    ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap().collect::<Result<Vec<_>, _>>().unwrap()
}

#[test]
fn spent_jti_migration_0012_upgrades_0011_and_preserves_rows_on_repeat() {
    let mut store = SqliteStore::open_in_memory().unwrap();
    store.migrate_to(11).unwrap();
    assert!(store.spend_jti("key", "proof", 1000, 1000, 300).is_err());
    assert_eq!(store.migrate_to(12).unwrap(), vec![12]);
    assert!(store.spend_jti("key", "proof", 1000, 1000, 300).unwrap());
    assert_eq!(store.migrate_to(12).unwrap(), Vec::<u64>::new());
    assert_eq!(
        spent_rows(&store),
        vec![("key".to_owned(), "proof".to_owned(), 1000)]
    );
    let columns = store
        .test_connection()
        .prepare(
            "SELECT name, type, pk FROM pragma_table_info('hv_inference_spent_jti') ORDER BY name",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        columns,
        vec![
            ("iat".to_owned(), "INTEGER".to_owned(), 0),
            ("jti".to_owned(), "TEXT".to_owned(), 2),
            ("key_thumbprint".to_owned(), "TEXT".to_owned(), 1),
        ]
    );
    let indexes = store.test_connection().prepare(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'hv_inference_spent_jti' ORDER BY name"
    ).unwrap().query_map([], |row| row.get::<_, String>(0))
        .unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(
        indexes,
        [
            "spent_jti_iat_ix",
            "sqlite_autoindex_hv_inference_spent_jti_1"
        ]
    );
}

#[cfg(feature = "test-support")]
#[test]
fn spent_jti_failed_commit_rolls_back_the_expiry_sweep_as_well_as_the_insert() {
    let mut store = SqliteStore::open_in_memory().unwrap();
    store.migrate().unwrap();
    assert!(store.spend_jti("key", "old", 1000, 1000, 300).unwrap());
    store.fail_spent_jti_commit_for_test().unwrap();
    assert!(store.spend_jti("key", "new", 1301, 1301, 300).is_err());
    assert_eq!(
        spent_rows(&store),
        vec![("key".to_owned(), "old".to_owned(), 1000)]
    );
}
