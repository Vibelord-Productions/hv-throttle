# DM-STATE-ENGINE v1 predecessor fixture

`state-engine.sqlite` is a REAL schema-version-1 store minted by the
unmodified v1 binary at `main@079ce6da` (0.3.4-B2a tree, before the B2b
schema-2 migration existed), via a one-shot mint test that called only the
production `StateEngineStore::open`/`apply` path and was then deleted. It is
NOT a hand-crafted or re-labelled database (defect class §3.1.12: a migration
"predecessor" that is already the current schema proves nothing).

Contents: three `provider-observation` events from source
`actuator/fixture-incarnation-1` — sequences 1 and 2 accepted
(`claude/acct-fx-a`, FiveHour util 0.32 then SevenDay util 0.11), sequence 4
quarantined behind the durable open gap [3,3] (`claude/acct-fx-b`, FiveHour
util 0.5). Event times are fixed constants (`1_755_300_000_000` family), so
the upgrade test can reconstruct the identical `EngineEvent` values and prove
the migrated store's materialization byte-equals a fresh v2 cold replay.

Consumed by `tests/state_engine_differential.rs`
(`v1_predecessor_upgrade_backfills_and_materializes_identically`). Regenerate
only from a checkout of the pinned pre-B2b tree; never by editing bytes.
