# 2026-07-16 incident corpus

Synthetic reconstructions of the 2026-07-16 storm. Tracing JSON cannot replay
attempts, so each fixture encodes the incident's **shape** from the contract's
evidence (2 roots, 13 shared lanes, ~500 attempts / 499 429s / 0 completions,
$1,109 spend under a rolled UTC day key) rather than a captured trace.

Every replay below runs **offline / in-process** through
`throttle::proxy::create_app_with_state` (the `tests/load_harness.rs` precedent):
no live provider, no real spend. The replays began as pinned broken behavior.
An accepted containment pass flips the matching expected shape and retains the
same incident input as a regression detector; an unclosed assertion keeps its
`// PHASEn-FLIP:` marker.

| Fixture | Replay test (`tests/incident_replay.rs`) | Flip phase |
|---|---|---|
| `2026-07-16-storm.json` | `storm_replay_reproduces_attempt_amplification_shape` | PHASE1-FLIP |
| `2026-07-16-cooldown-wake.json` | `cooldown_wake_replay_resweeps_fleet` | PHASE1-FLIP |
| `2026-07-16-paid-over-target.json` | `paid_over_target_replay_currently_admits_across_day_roll` | PHASE1-FLIP |
| `2026-07-16-hard-rejection.json` | `hard_rejection_replay_benches_only_by_time` | PHASE1-FLIP |
| `2026-07-16-stale-readiness.json` | `stale_readiness_reports_free_while_rejecting` | PHASE3-FLIP |
| `2026-07-16-zero-goodput.json` | `zero_goodput_replay_streams_headers_then_stalls` | PHASE3-FLIP |
| `2026-07-16-inaccessible-reserve.json` | `inaccessible_reserve_replay_now_uses_former_reserve_capacity` | PHASE6-CLOSED |
| `2026-07-16-restart.json` | `tests/daemon_lifecycle.rs` (real-binary spawn harness) | — |

`2026-07-16-restart.json` is the only shape NOT driven by the in-process replay
suite: restart integrity requires a real SIGKILL/respawn of the daemon binary,
which is Task 5's `SpawnedDaemon` harness
(`real_daemon_boots_reports_identity_and_survives_kill9_restart`). It is listed
here so the corpus is complete and the restart evidence has a documented home.

## Fixture schema

- `incident` — fixture id (matches the file stem).
- `accounts` — synthetic subscription accounts on the one mock upstream.
- `roots` — concurrent driver loops (roots) for time-boxed amplification replays.
- `request_deadline_ms` — how long each root drives before the replay stops.
- `upstream_script` — ordered rules; the mock applies the LAST rule whose
  `after_ms` (default 0) is `<= elapsed`. Fields: `status`, optional
  `retry_after_s`, `headers` map, and `body`
  (`json_error` | `json_ok` | `sse_ok` | `sse_stall`). `match` is descriptive
  ("all") — every rule matches every request.
- `priority_accounts` / `cool_non_reserve` — reserve-boundary replay knobs.
- `overflow` / `preload` — paid-lane budget replay knobs (`preload` writes spend
  under a specific UTC `day` key to reproduce the day-roll invisibility).
- `expected_shape` — the pinned present shape (`client_error_status`,
  `min_total_attempts`, `completions`, `note`).
