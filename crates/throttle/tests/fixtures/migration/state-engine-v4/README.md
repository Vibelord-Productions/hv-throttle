# DM-STATE-ENGINE v4 predecessor fixture

`state-engine.sqlite` is a REAL schema-version-4 store minted by the
unmodified schema-4 binary at `tools-e2e@07ac5d88603056ce8441b34f8e47068e05d8b1b8`
(the base the Lanes W15 lane-bus candidate was cut from; engine schema 4 is
also the schema of the published v0.6.53 and v0.6.54, so this is the store
every existing install upgrades from). It was produced by managed build job
`e8d55494875a4da39ea8e20beae8bc88` (worker `rd-ci`, profile `rust-node`,
receipt fetched) through a one-shot mint test that called only the production
`StateEngineStore::open` and `StateEngineStore::apply` path and was never
committed. It is NOT a hand-crafted, derived or re-labelled database (defect
class §3.1.16: a migration "predecessor" made from the current schema cannot
differ from what the current schema expects).

SHA-256: `e7a09e5178ba516cba964c549a4d6febda9969df64fa21fe6afe7c32c43a9f8a`
(212 992 bytes, WAL journal mode, checkpointed on close — no `-wal`/`-shm`).

Contents: `engine_meta.schema_version = '4'`; three `BenchEdge` events
(FiveHour, Benched, reset `1_792_803_600_000`) from source
`actuator/fixture-incarnation-4`, sequences 1–3 accepted (`claude/acct-v4-a`,
`claude/acct-v4-b`, `claude/acct-v4-a`). Row counts at mint:
`engine_events` 3, `engine_apply_receipts` 3, `engine_affected_keys` 3,
`engine_key_work` 3, `engine_dirty_keys` 2, `engine_timers` 2,
`engine_event_sources` 1, `engine_retention` 1, every other table 0. No
`lane_addresses` or `lane_messages` table and none of the migration-5 indexes
exist.

Consumed by `tests/lane_bus_registry.rs`
(`v4_fixture_upgrades_to_v5_with_both_tables_and_indexes`, arm (b)): migration
5 must add both lane-bus tables and their indexes and leave the three events
untouched. Tests copy the file to a temporary directory before opening it.
Regenerate only from a checkout of a schema-4 tree; never by editing bytes.
