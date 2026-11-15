//! 0013 on PostgreSQL rebuilds the fact-sequence cursor table (VIBE-3173).
//! The cursor rows a store holds at schema 12 arrive under their `scope_key`
//! with their `next_seq`, and the rebuilt table has row security enabled and
//! forced, its one policy, its key and its two checks, and its columns in the
//! order SQLite holds them. Nothing of the old table is left.

#[cfg(feature = "pg-tests")]
#[test]
fn postgres_0013_carries_every_cursor_row_and_keeps_row_security() {
    const ORG_A: &str = "0192a4c2-7d3e-7a10-8b2c-0000000000a1";
    const ORG_B: &str = "0192a4c2-7d3e-7a10-8b2c-0000000000b2";
    let Some(url) = super::pg_url() else {
        assert!(
            std::env::var_os("HV_INFERENCE_REQUIRE_PG").is_none(),
            "the PostgreSQL cursor rebuild is required"
        );
        super::report(
            "parity: SKIPPED the 0013 cursor rebuild's PostgreSQL test: no server; this run \
             leaves the rebuild unproven",
        );
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (applied, rows, columns, security, policies, constraints, leftover) =
        runtime.block_on(async {
            let config: tokio_postgres::Config = url.parse().unwrap();
            let (admin, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
            tokio::spawn(connection);
            let database = format!(
                "hv_inference_parity_cursor_{}_{}",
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
            store.migrate_to(12).await.unwrap();
            // Two organizations with different cursors, as a store that has
            // written facts holds them at schema 12.
            store
                .test_client()
                .batch_execute(&format!(
                    "INSERT INTO hv_inference.fact_seq_cursors (organization_id, next_seq)
                     VALUES ('{ORG_A}', 7), ('{ORG_B}', 42)"
                ))
                .await
                .expect("seed two organizations' cursors at schema 12");
            let applied = store.migrate_to(13).await.unwrap();
            let client = store.test_client();
            let rows: Vec<(String, i64)> = client
                .query(
                    "SELECT scope_key, next_seq FROM hv_inference.fact_seq_cursors
                      ORDER BY scope_key",
                    &[],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect();
            let columns: Vec<String> = client
                .query(
                    "SELECT column_name::text FROM information_schema.columns
                      WHERE table_schema = 'hv_inference' AND table_name = 'fact_seq_cursors'
                      ORDER BY ordinal_position",
                    &[],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            let flags = client
                .query_one(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class
                      WHERE oid = 'hv_inference.fact_seq_cursors'::regclass",
                    &[],
                )
                .await
                .unwrap();
            let security: (bool, bool) = (flags.get(0), flags.get(1));
            let policies: Vec<(String, String, String, String)> = client
                .query(
                    "SELECT policyname::text, cmd::text,
                            coalesce(qual, ''), coalesce(with_check, '')
                       FROM pg_policies
                      WHERE schemaname = 'hv_inference' AND tablename = 'fact_seq_cursors'
                      ORDER BY policyname",
                    &[],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
                .collect();
            let constraints: Vec<String> = client
                .query(
                    "SELECT conname::text FROM pg_constraint
                      WHERE conrelid = 'hv_inference.fact_seq_cursors'::regclass
                        AND contype IN ('p', 'c')
                      ORDER BY conname",
                    &[],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            let leftover: Option<String> = client
                .query_one(
                    "SELECT to_regclass('hv_inference.fact_seq_cursors_old')::text",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            drop(store);
            let _ = handle.await;
            admin
                .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
                .await
                .unwrap();
            (
                applied,
                rows,
                columns,
                security,
                policies,
                constraints,
                leftover,
            )
        });
    assert_eq!(applied, vec![13], "0013 applies on a store at schema 12");
    assert_eq!(
        rows,
        vec![(ORG_A.to_owned(), 7), (ORG_B.to_owned(), 42)],
        "OBSERVED these cursor rows after 0013; EXPECTED both organizations' rows, each under \
         its scope_key with its next_seq (a copy made with the forced policy still on moves no \
         row and raises no error)"
    );
    assert_eq!(
        columns,
        ["scope_key", "next_seq"],
        "OBSERVED this column order; EXPECTED the order SQLite holds"
    );
    assert_eq!(
        security,
        (true, true),
        "OBSERVED (row security enabled, forced); EXPECTED both on the rebuilt table"
    );
    assert_eq!(
        policies.len(),
        1,
        "OBSERVED policies {policies:?}; EXPECTED exactly org_isolation"
    );
    let (name, command, using, check) = &policies[0];
    assert!(
        name == "org_isolation"
            && command == "ALL"
            && using.contains("scope_key")
            && using.contains("app.current_org")
            && check.contains("scope_key")
            && check.contains("app.current_org"),
        "OBSERVED policy {policies:?}; EXPECTED org_isolation FOR ALL on scope_key against \
         app.current_org, in USING and in WITH CHECK"
    );
    assert_eq!(
        constraints,
        [
            "fact_seq_cursors_next_seq_check",
            "fact_seq_cursors_pkey",
            "fact_seq_cursors_scope_check"
        ],
        "OBSERVED these key and check names; EXPECTED the three the catalogue pins"
    );
    assert_eq!(
        leftover, None,
        "OBSERVED the old cursor table still present; EXPECTED it dropped"
    );
}
