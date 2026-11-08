# DM-STATE-ENGINE v3 predecessor fixture

`state-engine.sqlite` is a REAL schema-version-3 store minted by the
unmodified v3 binary at `main@939eb02d` (0.3.4-B2c tree, before the B2d
schema-4 migration existed), via a one-shot mint test that called only the
production `StateEngineStore::open`/`apply`/`dirty::drain` path and was then
deleted. It is NOT a hand-crafted or re-labelled database (defect class
§3.1.12: a migration "predecessor" that is already the current schema proves
nothing).

Contents: four events from source `actuator/fixture-incarnation-3`, event
times in the fixed `1_755_600_000_000` family — sequences 1–3 accepted and
fully folded at wall `1_755_600_010_000` (`claude/acct-m4-a`: FiveHour
provider observation util 0.42 reset `1_755_603_600_000`, then a Benched
`opus` family edge with reset `1_755_605_000_000`; `claude/acct-m4-b`: an
account-wide Benched edge with reset `1_755_604_000_000`), sequence 5
quarantined behind the durable open gap [4,4] (`claude/acct-m4-b`, SevenDay
util 0.2). Both keys carry materialized `engine_reducer_states` rows
(`updated_ms = 1_755_600_010_000` — the durable stamp the B2d monitor
backfill must reuse; clocks are inputs), the `keyed-reducers` cursor sits at
ordinal 3 with an empty work table, and the three B2c semantic timers are
pending. The store predates every `engine_monitor_*` table: the B2d
engine-migration-4 backfill must mint monitor records and deltas for exactly
these two reducer states, identical to a fresh v4 replay of the same events.

Consumed by `tests/state_engine_monitor.rs`
(`v3_predecessor_upgrade_backfills_monitor_records`). Regenerate only from a
checkout of the pinned pre-B2d tree; never by editing bytes.
