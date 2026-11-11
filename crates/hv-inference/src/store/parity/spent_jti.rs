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
        "expired row deleted; boundary and future rows kept"
    );
    Ok(())
}

fn expected() -> Vec<(String, String, i64)> {
    vec![
        ("key-a".into(), "boundary".into(), 1_000),
        ("key-a".into(), "future".into(), 1_300),
        ("key-b".into(), "future".into(), 1_300),
    ]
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
        "expired row deleted; boundary and future rows kept"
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
    let count: i64 = store
        .test_connection()
        .query_row("SELECT count(*) FROM hv_inference_spent_jti", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0, "failed commit rolls back the durable spend");
}
