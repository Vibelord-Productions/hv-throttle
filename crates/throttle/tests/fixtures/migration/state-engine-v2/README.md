# DM-STATE-ENGINE v2 predecessor fixture

`state-engine.sqlite` is a REAL schema-version-2 store minted by the
unmodified v2 binary at `main@685d5e57` (0.3.4-B2b tree, before the B2c
schema-3 migration existed), via a one-shot mint test that called only the
production `StateEngineStore::open`/`apply`/`dirty::drain` path and was then
deleted. It is NOT a hand-crafted or re-labelled database (defect class
§3.1.12: a migration "predecessor" that is already the current schema proves
nothing).

Contents: four events from source `actuator/fixture-incarnation-2`, event
times in the fixed `1_755_600_000_000` family — sequences 1–3 accepted and
fully folded (`claude/acct-g5-a`: FiveHour provider observation util 0.42
reset `1_755_603_600_000`, then a Benched `opus` family edge with reset
`1_755_605_000_000`; `claude/acct-g5-b`: an account-wide Benched edge with
reset `1_755_604_000_000`), sequence 5 quarantined behind the durable open
gap [4,4] (`claude/acct-g5-b`, SevenDay util 0.2). Both keys carry
materialized `engine_reducer_states` rows and the `keyed-reducers` cursor
sits at ordinal 3 with an empty work table. The accepted events are exactly
the shapes the B2c engine-migration-3 timer backfill must arm (one
`window-reset`, one `cooldown-expiry`, one `retry-eligibility`), and the
quarantined event is the shape it must NOT arm.

Consumed by `tests/state_engine_timers.rs`
(`v2_predecessor_upgrade_arms_exactly_the_accepted_timers`). Regenerate only
from a checkout of the pinned pre-B2c tree; never by editing bytes.
