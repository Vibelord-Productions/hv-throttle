# Perf baseline — pre-improvement characterization freeze (0.2-C) @ ad9656ca

**Truth label: measured pre-improvement baseline (Phase 0.2-C freeze,
2026-08-16), frozen at BASE_SHA `ad9656ca6356a05fcca46b6eafe58db0e8fe9667`.**
This corpus is the oracle Phase 0.3 measures itself against
(02-core-hardening §0.2-C): 0.3.6's post-hardening envelope may improve on
these figures, never silently regress from them. Machine-readable companion:
[`perf-baseline-ad9656ca.json`](perf-baseline-ad9656ca.json)
(`throttle-v1/perf-baseline@1`), validated by
`tests/perf_baseline_freeze.rs`.

**Evidence-scope qualifier (binding).** The open evidence-custody rows
**DEF-265, DEF-266, DEF-273** qualify every figure here exactly as they
qualify the decision-envelope register: measured coverage is the **Linux
shaped-loopback Cargo integration-test debug harness** on this host — not
release binaries, not real Claude/Codex CLIs, not non-loopback networking,
not deployed topology. `status.real_cli_measured=false`,
`status.release_binary_measured=false` in the companion; flipping either
requires a schema revision, never a restamp.

## Host and method

- Host: 64-core Linux dev host (Ubuntu), kernel 6.8.0-106-generic, 64 cores,
  glibc 2.39; toolchain rustc 1.97.1 (8bab26f4f 2026-07-14) / cargo 1.97.1
  (c980f4866 2026-06-30) (identity from the promoted envelope-register
  provenance measured at `32d13d36`, whose register bytes are the ones
  committed at this tree; the drive's own `rustc -V` / `cargo -V` receipts
  live in the step logs).
- Worktree: fresh cargo worktree from pinned `BASE_SHA` (never the shared
  checkout, never `HEAD`); path
  `/home/coder/bw-tools-worktrees/rc-phase1-integration`; measured HEAD
  confirmed by `sha.txt` in the log dir
  (`ad9656ca6356a05fcca46b6eafe58db0e8fe9667`).
- Quiet-host gate (AGENTS.md §5.3): receipts recorded before AND after each
  timing-sensitive step — S6, S7, S8, and each of the three S9 arena runs —
  `pgrep -x cargo` empty and `pgrep -x rustc` empty every time
  (`quiet-receipts.txt`, pristine, in the log dir). The count/pass steps
  (S1–S5, S11) record rc + wall seconds per step in `summary.txt`.
- Exit codes per AGENTS.md §5.2: every command redirected to its own log,
  `$?` captured on the next statement (`summary.txt` carries every step's
  rc); cargo never piped through `tail`.
- Run-log convention (this freeze): the session scratchpad
  `/tmp/claude-1000/-home-coder-bw-tools/27141854-1afe-478a-8a82-60edbdda2f50/scratchpad/baseline/ad9656ca/step<N><letter>-<name>.log`
  (e.g. `step1-char.log`, `step3a-money-sqlite.log`) — **not**
  `target/perf-baseline/<sha8>/` — because this session stores run logs in
  its scratchpad. Logs are not committed; every log's sha256 digest is
  recorded in the JSON companion (`provenance.log_digests`, manifest file
  `MANIFEST.sha256` in the log dir, root digest
  `provenance.log_manifest_sha256`), and each figure cites its log name
  and/or CI run id.
- Labels: **measured** (this freeze ran it on BASE_SHA), **inferred**
  (derived/manual-sampled with named basis), **omitted** (no harness — named
  gap + owner). Carried-forward sections are measured *at their source date*
  and say so; they are not re-measured claims.

## S1 — wire/decision characterization pins (runbook step 1)

Command:
```
cargo test --no-fail-fast \
  --test serve_loop_characterization --test wire_dispatch_characterization \
  --test proxy_anthropic_characterization --test characterization_codex \
  --test compat_ingress_characterization --test forward_once_characterization \
  --test state_durability_characterization
```
Log: `step1-char.log`. Label: measured.
- `char.serve_loop_tests_passed` = **31/31** (cooldown ladder,
  exclusion-set failover, overflow spill/budget/honest-429, warm-start
  graduation, the DEF-565/566 honest-capacity pair). Prior: 31 `fn char_*`
  present at `ad9656ca` (fn inventory, not a run receipt) — inventory and
  run now agree.
- `char.wire_dispatch_tests_passed` = **19/19** (6-combo
  dispatch matrix, real app over TCP, golden-masked). Prior: suite green in
  nightly durable battery `31900143677` on `8df3f5e2`.
- `char.durability_tests_passed` = **6/6**
  (`state_durability_characterization` restart pins). Prior: same battery.
- The four sibling suites in the same run were also green: codex 12/12,
  compat ingress 3/3, forward-once 3/3, proxy-anthropic 7/7 — 71/71 total
  in `step1-char.log`.

## S2 — real provider parser fixtures (step 2)

Commands:
```
cargo test --features sqlite --test v2_calibration_real_headers
cargo test --test incident_replay
cargo test --workspace --features sqlite --lib --bins --no-fail-fast
```
Logs: `step2a-realheaders.log`, `step2b-incidents.log`, `step2c-unit.log`.
Label: measured.
- `parser.real_headers_tests_passed` = **7/7**. Prior:
  suite exists because a fixture-more-capable-than-reality header set hid a
  dead calibrator for five phases (file header).
- `parser.incident_replays_passed` = **8/8** replay tests over the
  9 real 2026-07-16 incident fixtures (`tests/fixtures/incidents/`, 9
  fixture files present at `ad9656ca`).
- `unit.tests_passed` = **2,422 passed / 2 ignored**, summed per binary:
  root lib 1,839 (+2 ignored), `throttle` bin 5, `throttle_base` 43,
  `throttle_core` 135, `throttle_providers` 70, `throttle_review_loop` 311,
  `review_loop` bin 19. (Self-respawned single-test child processes that
  print `1 passed; N filtered out` are not double-counted.) Prior: ~785
  (AGENTS.md §5.1, PR unit lane — the PR lane runs a subset).

## S3 — money / Reserved conservation (step 3)

Commands (as actually run):
```
cargo test --no-fail-fast --test reserve_never_oversubscribes_proptest \
  --test reserve_single_account_budget --test no_cross_provider_spill_proptest \
  --test v2_three_ledgers_nonfungible                       # default features
cargo test --features sqlite --test reserve_never_oversubscribes_proptest \
  --test reserve_single_account_budget --test v2_three_ledgers_nonfungible
cargo test --test reserved_capacity_no_sqlite_v1            # no-sqlite fail-closed
cargo test --features sqlite,heavy --test integration --test reserved_capacity_daemon_v1
cargo test --features sqlite,monitor --test reserved_capacity_monitor_v1 \
  --test reserved_capacity_proxy_v1
cargo test --features sqlite --test reserved_capacity_service_v1
```
(Feature fix vs the runbook: proxy/monitor v1 targets are
`required-features = ["sqlite","monitor"]` — measured, Cargo.toml.)
Logs: `step3a-money.log`, `step3a-money-sqlite.log`, `step3a2-nosqlite.log`,
`step3b-heavy-durable.log`, `step3c-reserved-svc.log`,
`step3d-reserved-mon.log`. Label: measured.
- `money.conservation_suites_passed` = **92/92 across 10 suite runs**:
  | suite (features) | passed |
  |---|---|
  | no_cross_provider_spill_proptest (default) | 1/1 |
  | reserve_never_oversubscribes_proptest (default) | **0 tests** |
  | reserve_single_account_budget (default) | **0 tests** |
  | v2_three_ledgers_nonfungible (default) | **0 tests** |
  | reserve_never_oversubscribes_proptest (sqlite) | 4/4 |
  | reserve_single_account_budget (sqlite) | 3/3 |
  | v2_three_ledgers_nonfungible (sqlite) | 14/14 |
  | reserved_capacity_no_sqlite_v1 (no sqlite) | 1/1 |
  | integration (sqlite,heavy) | 45/45 |
  | reserved_capacity_daemon_v1 (sqlite,heavy) | 3/3 |
  | reserved_capacity_service_v1 (sqlite) | 9/9 |
  | reserved_capacity_monitor_v1 (sqlite,monitor) | 1/1 |
  | reserved_capacity_proxy_v1 (sqlite,monitor) | 11/11 |

  **Honesty note (do not soften):** on default features the three
  sqlite-gated money suites (`reserve_never_oversubscribes_proptest`,
  `reserve_single_account_budget`, `v2_three_ledgers_nonfungible`) compile
  to **0 tests** — the default-tier run proves only
  `no_cross_provider_spill_proptest` (1/1). The sqlite re-run carries the
  other three (4/4, 3/3, 14/14). Prior: durable heavy cohort green in
  nightly `31900143677` on `8df3f5e2` (no committed numeric prior — first
  frozen figure).
- Shadow-plane conservation
  `money.shadow_scenario_conservation_gate` = **green (1/1)**
  (`gate_scenario_accounting_reconciles`, `v2_scenario_gates`, sqlite+heavy
  shadow cohort): read from the dispatched shadow-battery run `31918599173`
  on BASE_SHA — not run locally (tiered-authority rule). Run conclusion:
  **success**; `gate_scenario_accounting_reconciles ... ok` appears in the
  run log (as do the six sibling scenario gates). Note (measured, this
  tree): the `gate_scenario_*` suite ran green locally 8/8 during the
  DEF-575 verification — a local-verification receipt, not the freeze
  receipt; the CI run is authoritative here.

## S4 — client attachment (step 4) — honest, R-015-qualified

Command:
```
cargo test --features sqlite,heavy --test v2_p7_doctor_readiness
```
Log: `step4-attachment.log`. Label: measured.
- `attach.doctor_readiness_status` = **green 6/6**.
  **Qualifier (measured):** register row R-015 (DEF-534/539/540/541)
  remains open in the ledger — rows open; the historical R-015 red set
  (nightly `31608327408`) did **not** reproduce at this tree. This freeze
  records the drive run's status honestly; any residual fix stays owned by
  R-015 / 0.3.2, not this artifact.

## S5 — session resume argv (step 5)

Command:
```
cargo test --features sqlite --test context_cli
```
Log: `step5-sessionargv.log`. Label: measured.
- `resume.argv_pins_passed` = **9/9** (start/resume argv +
  live-endpoint identity commit; plus unit
  `src/context/launch.rs::resume_argv_is_the_exact_measured_vector_per_harness`
  inside the S2 unit run). Prior: literal argv vector pinned in
  `tests/fixtures/context/opencode/resume-attach.json`.

## S6 — serve latency, goodput, RSS plateau, write amplification (step 6)

Command:
```
cargo test --test load_harness -- --ignored --nocapture
```
Run at the default `LOAD_HARNESS_SECS` (20 s injection window, 6 s warmup;
measured full-drain window 65.3 s). The optional
`LOAD_HARNESS_SECS=1800` soak was **not** run — these are the quick-gate
operating point, mid-AIMD-ramp (the harness header documents that a long
soak yields higher throughput). Log: `step6-load.log` (the harness prints
`interactive latency ms: p50/p95/p99 (n, errors)`, `swarm latency ms:
p50/p95`, `memory: rss_warm/rss_end/growth`, write rate/amp — measured,
tests/load_harness.rs). Label: measured per figure.
- `serve.i_p50_ms` / `serve.i_p95_ms` / `serve.i_p99_ms` =
  **5,693 / 39,803 / 39,853 ms** (n=21)
- `serve.i_errors` = **0** (goodput gate: must be 0 at target load — holds)
- `serve.s_p50_ms` / `serve.s_p95_ms` = **40,916 / 48,116 ms** (n=24,
  errors=0) (fair-share: i_p95 39,803 < s_p95 48,116 — holds)
- `serve.throughput_rps` = **4.4 req/s** (completed=114, errors=0,
  upstream_max_concurrent=8); `serve.upstream_429s` =
  **16** (upstream ok=114, throttled(429)=16 — loopback-fixture-shaped
  upstream throttles)
- `serve.rss_warm_mb` / `serve.rss_end_mb` / `serve.rss_growth_mb` =
  **33 / 34 / 0.6 MB**
- `serve.write_rate_per_s` = **3.4 writes/s** (220 physical writes over
  65.3 s; invariant ≤10/s — holds);
  `serve.write_amp_per_req` = **1.9298 writes/req**
- `serve.account_spread_under_load` = **omitted** — the 9-account
  `load_harness` fixture exists but per-account served-count reporting does
  not (gap G2; harness build owner DL4, production top-2-share comparison
  owner 0.3.1 / R-006, operator-gated).
- Prior (nearest committed comparator — different harness, W6
  shaped-loopback fixture, LOAD_HARNESS_SECS=120): steady p50/p95/p99
  12,889/36,766/43,813 ms, ok=130, client_errors=0
  (`docs/evidence/decision-envelopes.json` @ `ad9656ca`, source `32d13d36`,
  register sha256 `b9ac4a00…`). No committed prior for the load_harness
  cohorts themselves — first frozen figure.
- CPU during this run: see S9 `cpu.*` (manual sampling — inferred).

## S7 — routing decision cost (step 7)

Command:
```
bash scripts/verify.sh p99
# = cargo test --features sqlite --test ledger_dispatch_p99 -- --ignored
```
Log: `step7-p99.log`. Label: measured.
- `route.acquire_dispatch_p99` = **10 ms-bound-held**
  (`acquire_dispatch_p99_under_10ms ... ok`, 3.66 s suite wall). The lane
  asserts p99 < 10 ms and prints no numeric; the figure is the held bound.
  Prior: lane green in CI; no committed numeric prior — first frozen figure.
- `route.decision_step_bound` = **omitted** — the design-§8 query-VM
  step/instruction bound on the decision path is NOT landed; only wall-time
  p99 exists (gap G6, owner DL4).

## S8 — monitor poll/build cost (step 8)

Command:
```
cargo test --features sqlite --test v2_monitor_snapshot_cost -- --ignored --nocapture
```
Log: `step8-monitor-cost.log`. Label: measured. (Not-a-gate probe. The
DEF-576 repair in #150 makes the seeded census production-shaped: 61,855
pending intents / 9,321 goal conditions / 4,660 controller actions / 67,520
settlements / 62,853 reservations / 3 receipts — measured, log header.)
- `monitor.snapshot_cold_build_ms` = **830.4 ms** — Prior: **12,009 ms**
  on 523,215 rows (performance plan §2.2; register item 3).
- `monitor.snapshot_warm_build_ms` = **825.6 ms** — Prior: **28 ms** (same
  source; against a 15-s client timeout).
- `monitor.snapshot_serialize_ms` = **10.0 ms** (first frozen figure).
- `monitor.body_bytes_total` = **176,547 bytes** slim reconciler body
  (/goals 80,000 B for 500 of 9,321 rows; /work 94,943 B for 500 of 61,855
  timers; /value_receipts 94 B; /budgets 217 B; /fable 95 B; /events 2 B) —
  Prior: slim-panel contract asserted in the probe.
- Legacy-vs-slim comparison (same fixture, printed by the probe):
  legacy body ≈ **13,184,278 bytes** vs slim **176,547 bytes**; legacy
  panel reads **2,951.5 ms** vs warm build **825.6 ms**.
- **Prior-census note (keep):** the 12,009 / 28 ms prior pair was measured
  on the 2026-08-12 production incident table at **523,215 observation
  rows** with the pre-DEF-576 synthetic census; this probe seeds the
  different production-shaped census above, so the pairs are not
  row-for-row comparable. 0.3 compares against this frozen census.

## S9 — CPU/RSS residency (step 9) — operator-adjacent input

Command (3 runs: MALLOC_ARENA_MAX unset / 2 / 1; scratch COPY named exactly
`ledger.sqlite`; the fold stage WRITES; never the live
`~/.local/share/throttle` file):
```
MALLOC_ARENA_MAX={unset|2|1} \
  THROTTLE_RESIDENCY_DB=/tmp/claude-1000/-home-coder-bw-tools/27141854-1afe-478a-8a82-60edbdda2f50/scratchpad/ledger-snapshot/work/ledger.sqlite \
  cargo test --features sqlite --test residency_probe -- --ignored --nocapture --test-threads=1
```
Snapshot custody: the probe ran against a **passive copy** of the
production ledger taken into the session scratchpad
(`scratchpad/ledger-snapshot/`, copied 2026-08-15T22:22Z; production file
mtimes unchanged by the copy; the 2.4 GB production ledger was last written
2026-08-14). The fold stage wrote only to the `work/ledger.sqlite` scratch
copy, never the snapshot master, never production.
Logs: `step9-residency-default.log`, `step9-residency-arena2.log`,
`step9-residency-arena1.log`. Label: **partial: measured stages, fold
omitted (operator-gated adoption)**.
- **Fold-stage figures are OMITTED, by mechanism, not by accident:** the
  production snapshot carries pre-adoption legacy-unclaimed quota domains,
  and the reconciler fold refuses by DESIGN —
  `DomainNamespaceCollision { claimed_by: "<legacy-unclaimed>", … }` —
  because namespace adoption is operator-gated per DEF-003. All three arena
  runs refused identically at recompute #1 (rc=101). Gap owner:
  **operator (DEF-003 adoption gate)**.
- Measured stage-1/stage-2 partials (identical shapes across all three
  arena settings — verified from the three logs):
  - raw read: **362,145 payload rows / 796,672,301 bytes** in
    **1,795 / 1,820 / 1,300 ms** (arena default / 2 / 1);
    `rss_after_raw_read` **806,856 / 807,228 / 807,120 KB**.
  - parse trajectory (default arena): RSS rises from 806,856 KB after raw
    read to **1,392,544 KB at 360k processed rows** (arena 2: 1,392,916;
    arena 1: 1,392,808 — mean 1,392,756); DONE at retained=337,707 with
    parse 27,335 / 27,036 / 27,465 ms, ~4,182–4,184 bytes RSS per retained
    row, 1.8x amplification vs payload; RSS returns to ~796.2–796.6 MB
    after the working set drops.
  - stage 2: `rss_before_reconciler` **796,228 / 796,596 / 796,488 KB**
    (arena default / 2 / 1; mean 796,437).
- `residency.rss_trajectory_per_10k_rows` = **+585,688 KB RSS over 360k
  processed rows ≈ 16,269 KB per 10k rows — the delta is identical to the
  KB at all three arena settings** (full 10k-interval series in the JSON
  companion). Prior: 25–54 KB RSS per ~1.2 KB observation row (~45×) —
  probe header (H2) — different probe stage, not directly comparable.
- `residency.steady_tick_ms` = **omitted** — the second (cursored O(new))
  recompute is unreachable while the fold refuses at recompute #1; owner:
  operator (DEF-003 adoption gate).
- `cpu.serve_pct` = **23.4%** peak — **inferred**: no CPU harness exists
  (gap G4); manual `ps` (pid/%cpu/rss/comm) sampling at ~2 s cadence during
  the S6 window (31 samples of the in-process `load_harness` test binary,
  which hosts both the harness and the served app);
  `step6-cpu-samples.log`.
- `cpu.tick_pct` = **omitted** — the sampler records whole-process %cpu
  only; the in-process harness exposes no isolated tick thread/process to
  sample (gap G4, owner 0.3.5 item 4).

## S10 — Phase-7 shapes: goodput, restart, GC, equality (step 10)

Preferred: dispatch `shadow-battery.yml` on BASE_SHA and read job wall
times — dispatched as run `31918599173` (conclusion **success**); the local
fallback (`bash scripts/verify.sh phase7-ignored`) was not needed.
(= `v2_load_shapes -- --ignored` nine shapes `--test-threads=1`, +
`v2_p7_gc_envelopes gate_a6_incident_window_growth_bounded`, +
`v2_equality_under_load` 3 gates incl. kill9 restart — measured,
scripts/verify.sh.) Source: shadow-battery run `31918599173` on
`ad9656ca` (job walls: load-phase7 01:01:09→01:16:48 = **939 s**,
shadow-heavy 01:01:09→01:17:54 = **1,005 s**; wall includes runner
setup/cache/build). Label: measured (CI-authority).
- `p7.nine_shape_lane_secs` = **346.19 s** (`v2_load_shapes` suite wall,
  9/9 passed, serialized, in the load-phase7 job) — Prior: **360.28 s**
  serialized on quiet-host source `1ac950e5` (DEF-551, performance plan
  §P1.10).
- `p7.gc_growth_gate` = **1/1**
  (`gate_a6_incident_window_growth_bounded_with_gc_ran_and_deleted ... ok`,
  suite wall 305.17 s); `p7.equality_gates` = **3/3**
  (`v2_equality_under_load`, suite wall 130.97 s) — Prior: shadow battery
  `31900125479` green on `8df3f5e2`.
- `p7.restart_behavior_pinned` = **pass** (restored superset:
  `gate_equality_survives_kill9_restart ... ok` and
  `shape_restart_under_load_survives_kill9_with_ttl_takeover_and_restores_state ... ok`
  in the run).
- `p7.restart_catchup_duration` = **omitted** — catch-up
  *duration/watermark* has no harness (behavior is pinned; timing is not) —
  gap G5, owner DL4.
- `latency.event_to_decision_p99` = **omitted** — event-to-decision latency
  p99 under the frozen Phase-7 shapes has no harness — gap G1, owner DL4
  (design §8).

## S11 — shadow-none delta (step 11)

Command:
```
cargo test --features sqlite,heavy --test v2_reconciler_mode
```
Log: `step11-reconciler-mode.log`. Label: measured.
- `shadow.none_parity_gates_passed` = **5/5**
  (`--reconciler none` serves, hosts no plane components, per-request status
  parity none-vs-shadow, live-mode refusal, nonzero-budget-day refusal).
- `shadow.none_vs_shadow_perf_delta` = **omitted** — no timed A/B harness
  exists (gap G3, owner 0.3.5 item 4: "optional shadow statistically
  indistinguishable from `none`"). Production is parked at `none`.

## S12 — decision envelopes: canonical W6 run + promotion (step 12) — MEASURED

Command:
```
bash scripts/measure-decision-envelopes.sh
```
The canonical W6 run for this freeze is **already promoted at this exact
tree**: run at source commit `32d13d367f154e78af26fab73fa08bf6afb577d3`
(the tree squash-merged as PR #149 — the parent commit of `ad9656ca`;
#150 changes tests only), promoted through the custody rule via PR #149 and
committed as `docs/evidence/decision-envelopes.json`, validated by
`gate_envelopes_recorded_and_within_measure_doc` on the promoted bytes. The
identical register bytes are the ones committed at `ad9656ca` — verified on
disk in this worktree: 19,613 B, sha256 `b9ac4a00…` matches.
Register item 1: this promotion is the **0.3 non-regression floor**.
Measurement identity: subject `39c185f7813b0b4f9d35f0fba076789d6ed896e9`,
harness `95e3ff2b`, profile `e25e849f`, equal executable endpoints
`177c94ed4a0783eb`, observed elapsed 162,236 ms. Label: **measured**;
source: `scripts/measure-decision-envelopes.sh` run at `32d13d36`; register
sha256 `b9ac4a00…`.
- `envelope.first_token_p95_ms` = **36,765 ms** (steady total-latency p95
  36,766 ms; p50/p99 12,889/43,813 ms, ok=130, client_errors=0) — Prior:
  **38,251 ms**
- `envelope.queue_p95_ms` = **36,760 ms** — Prior: **38,246 ms**
- `envelope.attempt_conservation` = **27 ≤ 35 over 61,182 ms** (holds;
  no-cooldown comparator 260) — Prior: **26 ≤ 35 over 61,426 ms**
- `envelope.full_drain_conservation` = **31 attempts = 31 emissions,
  13 client terminals, 91,141 ms window** — Prior: **31 = 31, 13 terminals,
  91,187 ms**
- `envelope.retry_after_upstream_ms` / `envelope.retry_after_client_ms` =
  **3,000 / 5,000 ms** (register `d3_retry_after`:
  `measured_upstream_retry_after_ms` / `measured_client_retry_after_ms`) —
  Prior: **3,000 / 5,000 ms**
- `envelope.artifact_identity` = **19,613 B, sha256
  `b9ac4a005c7d282057b3364f6f16db2c8936de08da191e358fa75fab0efc1690`,
  source `32d13d367f154e78af26fab73fa08bf6afb577d3`, recorded
  2026-08-16T00:14:32Z, `throttle-v2/envelopes@4`, promoted** — Prior:
  19,614 B,
  `a31ade9bd279de68d7058524d276ed4adc08a4173c1ffef53c7adad43eda1e11`,
  source `cff8557d`, 2026-08-15T21:17:55Z (measured at `6a8b94a5`).
  28,000-ms guidance defaults set by the PR #99 28,947/28,942 measurement
  (register item 1).

## S13 — battery tier durations on the freeze SHA (step 13; register item 4)

Preferred: dispatch `nightly.yml` + `shadow-battery.yml` on BASE_SHA; record
run ids + per-job wall times — both dispatched. The local fallback was not
needed. Label: measured (CI-authority). Job walls (from the runs' job
timestamps, mirrored in `nightly-jobs.txt` / `shadow-jobs.txt` in the log
dir; **job wall includes runner setup/cache/build**).
- `tier.nightly_run_id` = **31918598134** — verdict: **behavioral lanes all
  green (quality/default/sqlite/heavy/p99/review-loop); static-gates red
  SOLELY on the governance-ledger fingerprint (non-behavioral; cause: the
  #150 bump was computed in a worktree carrying then-untracked baseline
  drafts — the fingerprint includes untracked files; cure: this artifact's
  own commit tracks those files and re-bumps)**.
  `tier.shadow_battery_run_id` = **31918599173** — verdict: **success** —
  Prior precedent: `31900143677` / `31900125479` on `8df3f5e2` (0.2-D).
  The final same-SHA green pair for the exit SHA is dispatched post-merge
  and recorded in the 0.2 exit receipt.
- `tier.sqlite_secs` = **618 s** job wall (01:01:06→01:11:24) — Prior:
  **1,008 s**, six daemon-spawning suites 77% (`v2_scenario_gates` 262 s,
  `shadow_recorder_replay` 235 s, `v2_phase7_exit_acceptance` 110 s,
  `integration` 99 s, `v2_reconciler_mode` 67 s, `shadow_scheduler_host`
  64 s; nightly `31087971825`, 2026-08-06 — dated). Not row-for-row
  comparable with the prior: the #142 battery split moved the
  shadow-reconciler proving suites out of nightly into the shadow battery
  (its load-phase7/shadow-heavy jobs below).
- `tier.per_suite_secs` — job walls: nightly sqlite-tier **618 s**, quality
  **361 s**, static-gates **352 s**, default-tier **327 s**, heavy-tier
  **280 s**, load-p99 **150 s**, review-loop **141 s**; shadow battery
  load-phase7 **939 s**, shadow-heavy **1,005 s**. Biggest suite walls
  inside the sqlite-tier job (from the run log of `31918598134`): root unit
  lib 57.58 s, `v2_fable_waterfall` 25.99 s, `incident_replay` 16.10 s,
  `shadow_recorder_rotation` 13.58 s. Shadow-battery suite walls (run
  `31918599173`): `v2_load_shapes` 346.19 s, `v2_p7_gc_envelopes`
  305.17 s, `v2_equality_under_load` 130.97 s.

## Carried-forward production evidence (measured at source date; NOT re-measured here)

### P1 — DEF-565/566 honest-capacity production measurement (2026-08-15; register item 2)

Production v0.6.34, 2026-08-15 00:00–13:30 UTC, `proxy.log.2026-08-15`
(sources: defect-ledger DEF-565/DEF-566 rows;
`docs/design/honest-capacity-and-affinity-yield.md` §2 "Measured evidence"):
- `prod.codex_local_429s_2026_08_15` = **424 locally-minted codex 429s**
  (413 concentrated 04:00–06:00; codex successes 05:00–06:00 = 0).
- `prod.upstream_429s_2026_08_15` = **0 upstream OpenAI 429s** and exactly
  one upstream non-2xx (a 400) all day.
- `prod.codex_zero_request_accounts_2026_08_15` = **5 of 11** codex
  subscription accounts at zero requests.
- `prod.codex_top2_share_2026_08_15` = **two accounts ≈74% of ~25.1k** codex
  200s.
- `prod.session_single_account_share_2026_08_15` = four busiest sessions
  **93–99%** single-account.

This is the baseline the 0.3.1 acceptance observation (**R-006**,
operator-gated) compares against. Figures carried as
`carried_forward: true`, label `measured`.

### P2 — DEF-537 observation-loss counters (2026-08-12/13; register item 3)

Sources: performance plan §2.4/§2.5 (and §2.2 for the monitor pair).
- `obs.terminal_observations_2026_08_12` = 2026-08-12 ≈11:59 UTC: terminal
  observations **5,554 attempted = 859 persisted + 4,695 byte-cap drops**
  (67,060,591 / 67,108,864 permit bytes retained).
- `obs.work_intents_2026_08_12` = work intents **6,164 = 2,188 + 3,976**.
- `obs.terminal_observations_2026_08_13` = recurrence on deployed v0.6.31
  (2026-08-13): **4,596 = 672 + 3,924**.
- `obs.retained_permit_bytes_2026_08_13` = retained bytes pinned at
  **67,006,087 / 67,108,864**.
- `obs.event_cursor_stall_2026_08_13` = event cursor stalled at **692401**;
  monitor snapshot cold **12,009 ms** vs **28 ms** warm against a 15-second
  client timeout (the S8 priors).

Baseline for **R-022/R-024/R-025**. Carried as `carried_forward: true`,
label `measured`.

## G — Named gaps: required corpus with no harness (7)

| # | Gap | Status here | Owner |
|---|-----|-------------|-------|
| G1 | Event-to-decision latency p99 under frozen Phase-7 shapes | omitted | **DL4** (durable-legacy plan "Wave DL4 — performance gates"; design §8) |
| G2 | Account spread under load (per-account served counts from the 9-account `load_harness` fixture) | omitted | harness BUILD: **DL4**; production top-2-share comparison: **0.3.1 / R-006** (operator-gated) |
| G3 | Shadow-none performance delta (timed none-vs-shadow A/B) | omitted | **0.3.5 item 4** ("shadow statistically indistinguishable from `none`") |
| G4 | CPU harness (manual `ps` sampling only: `cpu.serve_pct` inferred, `cpu.tick_pct` omitted) | inferred at best | **0.3.5 item 4** (CPU/RSS frozen budgets) |
| G5 | Restart catch-up duration / watermark receipt (behavior is pinned; timing is not) | omitted | **DL4** (design §8 "restart catch-up bounded by suffix") |
| G6 | Routing decision cost as an O(eligible-candidates) instruction/step bound (only wall-time p99 exists) | wall-time only | **DL4** |
| G7 | Baseline artifact schema (`perf-baseline-*.md` + companion did not exist) | **closed by this artifact** | 0.2-C (this lane) |

(The eighth runbook item — client-attachment figure quality — is not a
no-harness gap: the harness exists and is recorded honestly under S4 /
R-015.)

## Exit-SHA record

- `BASE_SHA` = `ad9656ca6356a05fcca46b6eafe58db0e8fe9667` (the 0.2 exit SHA:
  live lanes merged or integrated; the named red closed). Filename stem
  sha8 = `ad9656ca`.
- PR lineage into the exit SHA, newest first: **#150** (DEF-575 amend —
  bounded typed-starvation rehearsal acceptance; DEF-576 monitor-cost
  census repair), **#149** (DEF-574 reserved-store WAL dead-man-switch
  custody + DEF-575 typed-loss shadow gate hardening; also promoted the
  decision-envelope register), **#146** (DEF-573 strict-turn park wait
  bound), **#145** (Phase 1 execution prompt doc), **#141** (DEF-569–572 +
  v0.6.37), **#144/#143/#142/#139–#140** (Phase 0.1/0.2 receipts, register,
  battery split).
- Battery runs on BASE_SHA: nightly `31918598134` (behavioral lanes all
  green; static-gates red solely on the governance-ledger fingerprint —
  see S13), shadow battery `31918599173` (success). The final same-SHA
  green pair for the exit SHA is dispatched post-merge and recorded in the
  0.2 exit receipt.
- Measurement worktree:
  `/home/coder/bw-tools-worktrees/rc-phase1-integration`, created
  2026-08-15T21:31Z; reclamation: **retained — this worktree continues as
  the Phase 0.3 orchestrator (reclamation recorded at program close per the
  wave contract)**.
- Log manifest: session scratchpad
  `baseline/ad9656ca/` per-log sha256 digests recorded in the JSON companion
  (`provenance.log_digests`; manifest file `MANIFEST.sha256`); root digest
  `8530f76fa6cf6bd44cede89c4f633c2f6f73739811443126bc18f65a4030949e`.
- All future RC work branches from `BASE_SHA` (0.2 exit rule).
