# Perf baseline — post-hardening envelope (0.3.6) @ 8933b20b

**Truth label: measured post-hardening envelope (Phase 0.3.6 re-measure of
the frozen 0.2-C corpus, 2026-08-17), frozen at BASE_SHA
`8933b20b9ee6a0df081559f7236eee17d3f269f5`.** Versioned successor of
[`perf-baseline-ad9656ca.md`](perf-baseline-ad9656ca.md) (the 0.2-C
pre-improvement freeze). Per 02-core-hardening §0.3.6 this artifact is the
**non-regression floor for the RC composition and 1.0**: no later
extraction, RC seam, or wave may worsen it silently. Machine-readable
companion: [`perf-baseline-8933b20b.json`](perf-baseline-8933b20b.json)
(`throttle-v1/perf-baseline@1`), validated by
`tests/perf_baseline_freeze.rs` (which validates every pair present, the
predecessor included, and fails closed on succession coverage: a
successor must carry every predecessor figure id or declare each dropped
id, with a reason, in its `dropped_figures` block — see "Dropped figures"
below).

**Evidence-scope qualifier (binding, carried verbatim).** The open
evidence-custody rows **DEF-265, DEF-266, DEF-273** qualify every figure
here exactly as they qualify the predecessor and the decision-envelope
register: measured coverage is the **Linux shaped-loopback Cargo
integration-test debug harness** on this host — not release binaries, not
real Claude/Codex CLIs, not non-loopback networking, not deployed topology.
`status.real_cli_measured=false`, `status.release_binary_measured=false` in
the companion; flipping either requires a schema revision, never a restamp.
Every latency/CPU figure below is **debug-build fixture-scale**; deltas
measured by one instrument in one session are the signal, absolute numbers
are not production predictions.

## Host, method, and measured identity

- Host: the same 64-core Linux dev host as the predecessor (Ubuntu, kernel
  6.8.0-106-generic, glibc 2.39; rustc 1.97.1 (8bab26f4f 2026-07-14) /
  cargo 1.97.1 (c980f4866 2026-06-30), from the promoted register
  provenance re-verified at this tree).
- Worktree: `/home/coder/bw-tools-worktrees/lane-034b1-inertness` (the
  0.3.6 envelope lane), measured HEAD `8933b20b` recorded in `sha.txt`.
- **Delta to exact main `ea87aa42` is four TEST files only**
  (`tests/support/cpu_meter.rs`, `tests/support/mod.rs`,
  `tests/v2_shadow_none_ab.rs`, `tests/context_ingress.rs`; `git diff
  ea87aa42..8933b20b -- src crates build.rs Cargo.toml Cargo.lock scripts`
  is empty), so the measured daemon is byte-identical to exact main; the
  test delta is the G4 instrument plus the context-ingress fixture-race
  repair (resolved at merge to main's identical #194 fix — DEF-601 second
  instance).
- Quiet-host gate (AGENTS.md §5.3): receipts before AND after every
  timing-sensitive step — the four judged A/B legs, S6, S7, S8, each S9
  arena run — `pgrep -x cargo` / `pgrep -x rustc` empty every time
  (`quiet-receipts.txt` and the in-log receipts of
  `judged-acceptance.log`). The count/pass steps record rc + wall seconds
  per step in `summary.txt`. The decision-envelope runner (S12) asserts its
  own quiet/clean start and end.
- Exit codes per AGENTS.md §5.2: every command redirected to its own log,
  `$?` captured on the next statement; cargo never piped through `tail`.
- Run-log convention: session scratchpad
  `/tmp/claude-1000/-home-coder-bw-tools/27141854-1afe-478a-8a82-60edbdda2f50/scratchpad/036/baseline/8933b20b/<log>`;
  logs are not committed; per-log sha256 digests in `MANIFEST.sha256`
  (root digest in the JSON companion,
  `provenance.log_manifest_sha256` =
  `6b5fd0f1212e40684acea249548a625d3717e37f72093d61b2278dd9a49a0e71`).
- Labels: **measured** / **inferred** / **omitted** exactly as the
  predecessor defines them. "Prior" always cites the `ad9656ca` figure
  unless a newer promoted authority is named.

## G4 — the CPU harness this artifact adds (gap G4 closed)

The predecessor could only INFER whole-process CPU from manual `ps`
sampling (`cpu.serve_pct` inferred at 23.4% peak; `cpu.tick_pct` omitted).
This re-measure closes gap G4 with `tests/support/cpu_meter.rs`: per-thread
`utime+stime` deltas from `/proc/<pid>/task/*/stat`, split serve vs
control/tick vs known-other by kernel thread name against the r035
OS-thread census, FAIL-CLOSED on any busy unrecognized thread.
Detector-first receipts (all in `g4-detectors.log`, `g4-sabotage-red.log`,
`g4-restored.log`):

- a deliberately busy `engine-host`-named thread lands in the control/tick
  bucket and a busy `tokio-rt-worker`-named thread in serve (child-process
  burn, plane 440 ms / serve 450 ms attributed);
- a busy `rogue-plane-tick` thread fails the split closed, naming itself;
- census-drop sabotage watched RED (with `engine-host` removed, the busy
  plane thread was refused — never silently bucketed into serve) then
  restored green;
- the fail-closed arm fired ONCE on REAL census facts during bring-up:
  tokio 1.52's default worker name is `tokio-rt-worker` (not the older
  `tokio-runtime-worker` the draft assumed) — the first judged invocation
  failed closed on that name and is retained VOID in
  `judged-acceptance.log`. The `tracing-appender` log-writer singleton
  never tripped the arm: it surfaced as an `idle-unknown` record at
  exactly 20 ms — AT the strict-`>` `UNKNOWN_BUSY_TOLERANCE_MS` noise
  floor, so it could not fail a split — in the superseded session-2
  control legs, and was classified known-other with source provenance as
  a proactive amendment before the accepted session. Both facts are
  recorded in the module doc.

Attribution notes (binding on every G4 figure): the serve bucket contains
tokio workers AND the blocking pool (same thread name) plus process-comm
inherited unnamed singletons and the reaped-thread residual — conservative
toward serve; the control/tick bucket is exactly the named plane singletons
(`engine-host`, `shadow-ledger-maint`, `shadow-tap-writer`,
`shadow-recorder`, `monitor-enrich`).

## S1 — wire/decision characterization pins

Command: the predecessor's seven-suite invocation. Log: `step1-char.log`.
Label: measured. rc=0, 84/84 total.
- `char.serve_loop_tests_passed` = **32/32** — Prior: 31/31 (+1: the
  DEF-596 probe-to-acquire correction detector landed post-freeze).
- `char.wire_dispatch_tests_passed` = **19/19** — Prior: 19/19.
- `char.durability_tests_passed` = **6/6** — Prior: 6/6.
- Siblings green in the same run: codex 14/14 (prior 12/12), compat
  ingress 3/3, forward-once 3/3, proxy-anthropic 7/7.

## S2 — provider parser fixtures and the unit tier

Logs: `step2a-realheaders.log`, `step2b-incidents.log`, `step2c-unit.log`,
`step2c-postpromo.log`. Label: measured.
- `parser.real_headers_tests_passed` = **7/7** — Prior: 7/7.
- `parser.incident_replays_passed` = **8/8** — Prior: 8/8.
- `unit.tests_passed` = **2,564 passed / 0 failed / 2 ignored**
  (post-promotion run) — Prior: 2,422 (+142: tests landed by the
  0.3.3–0.3.6 lanes). **Honesty note:** the first unit run at this tree
  (`step2c-unit.log`) was red on exactly one test — the fail-closed
  decision-register staleness detector
  (`shipped_decision_register_certifies_against_this_build`), because this
  lane moved `tests/support` (a register subject path). That is the
  evidence system working as designed; the owed register re-measure and
  promotion (S12) turned it green (`step2c-postpromo.log`, 2,564/0), and
  the same staleness explains the two `step4-attachment.log` reds.

## S3 — money / Reserved conservation

Commands: the predecessor's exact ten-suite set. Logs: `step3a-money.log`,
`step3a-money-sqlite.log`, `step3a2-nosqlite.log`,
`step3b-heavy-durable.log`, `step3c-reserved-svc.log`,
`step3d-reserved-mon.log`. Label: measured.
- `money.conservation_suites_passed` = **92/92** across the same ten suite
  runs as the freeze (spill 1/1 default; sqlite trio 4/4 + 3/3 + 14/14;
  no-sqlite fail-closed 1/1; integration 45/45; reserved daemon 3/3;
  service 9/9; monitor 1/1; proxy 11/11) — Prior: 92/92. The predecessor's
  honesty note stands unchanged: on default features the three
  sqlite-gated suites compile to 0 tests; the sqlite re-run carries them.
- `money.shadow_scenario_conservation_gate` = **green** — read from the
  dispatched shadow-battery run `32043889782` on exact main `ea87aa42`
  (conclusion success; the `v2_scenario_gates` suite green in the run) —
  CI-authority, not run locally. Prior: green (run `31918599173`).

## S4 — client attachment (R-015-qualified)

Command: `cargo test --features sqlite,heavy --test v2_p7_doctor_readiness`.
Logs: `step4-attachment.log` (pre-promotion, register-stale reds),
`step4-postpromo.log`. Label: measured.
- `attach.doctor_readiness_status` = **green 6/6** post-promotion — Prior:
  green 6/6. R-015 (DEF-534/539/540/541) rows remain open in the ledger;
  the historical red set again did not reproduce.

## S5 — session resume argv

Command: `cargo test --features sqlite --test context_cli`. Log:
`step5-sessionargv.log`. Label: measured.
- `resume.argv_pins_passed` = **9/9** — Prior: 9/9.

## S6 — serve latency, goodput, RSS plateau, write amplification

Command: `cargo test --test load_harness -- --ignored --nocapture` at the
default 20 s injection window (same operating point as the freeze; the
1800 s soak was again not run). Logs: `step6-load.log`,
`step6-cpu-time.log`. Label: measured per figure. rc=0, wall 64 s.
- `serve.i_p50_ms` / `serve.i_p95_ms` / `serve.i_p99_ms` =
  **12,301 / 34,834 / 36,360 ms** (n=14) — Prior: 5,693 / 39,803 /
  39,853 ms (n=21). The tail moved DOWN ~3.5 s and the median UP ~6.6 s at
  roughly half the interactive sample count; the closed-loop quick-gate
  window is queue-dominated and small-n, so this is recorded as **run
  variance, no mechanism claimed in either direction** (the fair-share and
  zero-error invariants both hold in both runs).
- `serve.i_errors` = **0** (goodput gate holds) — Prior: 0.
- `serve.s_p50_ms` / `serve.s_p95_ms` = **38,414 / 48,116 ms** (n=29,
  errors=0; fair-share i_p95 34,834 < s_p95 48,116 holds) — Prior:
  40,916 / 48,116 (n=24).
- `serve.throughput_rps` = **4.3 req/s** (completed=112, errors=0,
  upstream_max_concurrent=8) — Prior: 4.4 (completed=114).
- `serve.upstream_429s` = **15** — Prior: 16.
- `serve.rss_warm_mb` / `serve.rss_end_mb` / `serve.rss_growth_mb` =
  **33 / 34 / 0.6 MB** — Prior: identical.
- `serve.write_rate_per_s` = **3.3 writes/s** (207 physical writes over
  63.4 s; ≤10/s invariant holds) — Prior: 3.4.
- `serve.write_amp_per_req` = **1.8482 writes/req** — Prior: 1.9298.
- `cpu.load_harness_whole_process_avg_pct` = **8.0%** — **measured** (new
  figure, replacing the predecessor's manual `ps` sampling): bash `time`
  over the whole invocation, user+sys 4.303+0.785 s over 63.7 s wall
  (includes the cargo runner; the harness and served app are in-process,
  so serve/tick separation is impossible here BY MECHANISM — the G4
  serve/tick split below comes from the out-of-process A/B daemon legs).
- `serve.account_spread_under_load` = **omitted** — gap G2 unchanged
  (harness build owner DL4; production comparison 0.3.1/R-006,
  operator-gated).

## S7 — routing decision cost

Command: `bash scripts/verify.sh p99`. Log: `step7-p99.log`. Label:
measured.
- `route.acquire_dispatch_p99` = **10 ms-bound-held**
  (`acquire_dispatch_p99_under_10ms ... ok`, 3.76 s suite wall) — Prior:
  bound held.
- `route.decision_step_bound` = **omitted** — gap G6 unchanged (owner DL4).

## S8 — monitor poll/build cost

Command: `cargo test --features sqlite --test v2_monitor_snapshot_cost --
--ignored --nocapture`. Log: `step8-monitor-cost.log`. Label: measured.
Same DEF-576 production-shaped census seed as the freeze.
- `monitor.snapshot_cold_build_ms` = **845.0 ms** — Prior: 830.4 ms
  (+1.8%, within run variance; no mechanism claimed).
- `monitor.snapshot_warm_build_ms` = **827.5 ms** — Prior: 825.6 ms.
- `monitor.snapshot_serialize_ms` = **10.0 ms** — Prior: 10.0 ms.
- `monitor.body_bytes_total` = **176,547 bytes** slim body, byte-identical
  panel split to the freeze — Prior: 176,547.
- Legacy-vs-slim (same fixture, printed by the probe): legacy goals/work/
  receipts 1,491,360 / 11,691,038 / 370 bytes at 143.3 / 1,969.7 /
  228.9 ms.

## S9 — CPU/RSS residency

Same protocol as the freeze: three runs (MALLOC_ARENA_MAX unset/2/1)
against a scratch work copy of the production-ledger snapshot already in
session custody (`scratchpad/ledger-snapshot/`, copied 2026-08-15; the
work copy re-created for this session; production untouched). Logs:
`step9-residency-default.log`, `step9-residency-2.log`,
`step9-residency-1.log`. Label: **partial — measured stages, fold omitted
(operator-gated DEF-003 adoption), identical to the freeze**.
- All three runs refused at recompute #1 with the identical designed
  `DomainNamespaceCollision { claimed_by: "<legacy-unclaimed>" }` (rc=101)
  — the fold-stage figures remain **omitted by mechanism**; gap owner:
  operator (DEF-003 adoption gate).
- Measured stage partials (arena default / 2 / 1): raw read **362,145
  payload rows / 796,672,301 bytes** in 1,793 / 1,805 / 1,358 ms;
  `rss_after_raw_read` 806,944 / 806,972 / 806,780 KB; parse DONE at
  retained=337,707 in 28,235 / 28,901 / 29,075 ms, 4,184 bytes/retained
  row, 1.8x amplification; `rss_before_reconciler` 796,700 / 796,788 /
  796,596 KB — all within a fraction of a percent of the freeze.
- `residency.rss_trajectory_per_10k_rows` = **+586,072 KB over 360k
  processed rows ≈ 16,280 KB per 10k rows** (default arena; arena 2/1
  within 0.01%) — Prior: +585,688 KB ≈ 16,269 KB/10k (flat).
- `residency.steady_tick_ms` = **omitted** — unchanged (DEF-003 gate).
- `cpu.serve_pct` = **16.2% of wall** — **MEASURED** (G4; predecessor:
  23.4% peak *inferred* from `ps` on a different, in-process subject):
  the `--reconciler none` judged daemon leg's serve bucket, 18,880 ms
  serve CPU over 115,939 ms wall under the frozen paced serve workload
  (`judged-acceptance.log`, leg 2 reference).
- `cpu.tick_pct` = **0.03% (none) / 0.97% (shadow)** — **MEASURED** (G4;
  predecessor: omitted): control/tick-plane bucket 40 ms (none) vs
  1,130 ms (shadow) over the same window; the optional shadow plane's tick
  cost is now a measured figure instead of a gap.

## S10 — Phase-7 shapes: goodput, restart, GC, equality

Source: the dispatched shadow-battery run **`32043889782`** on exact main
`ea87aa42` (conclusion **success**; job walls: load-phase7 973 s,
shadow-heavy 1,833 s — wall includes runner setup/cache/build). Label:
measured (CI-authority).
- `p7.nine_shape_lane_secs` = **346.65 s** (`v2_load_shapes` 9/9,
  serialized) — Prior: 346.19 s (flat; B3's GC delta-trail work did not
  move the frozen nine-shape corpus).
- `p7.gc_growth_gate` = **1/1** (suite wall 306.18 s) — Prior: 1/1
  (305.17 s). `p7.equality_gates` = **3/3** (133.38 s, kill9-restart pin
  included) — Prior: 3/3 (130.97 s).
- `p7.restart_behavior_pinned` = **pass** — Prior: pass.
- `p7.restart_catchup_duration` = **232 ms respawn-to-healthy / 161 ms
  catch-up to the pre-kill watermark under live traffic** — measured at
  source by the 0.3.5 G5 probe (`tests/restart_catchup_watermark.rs` first
  run; carried forward, not re-run here). Predecessor status: omitted
  (gap G5). The numeric catch-up BOUND remains DL4's (register R-036).
- `latency.event_to_decision_p99` = **omitted** — gap G1 unchanged (DL4).

## S11 — shadow-none delta (gap G3 closed; judged receipts)

Untimed parity: `cargo test --features sqlite,heavy --test
v2_reconciler_mode` — log `step11-reconciler-mode.log`.
- `shadow.none_parity_gates_passed` = **7/7** — Prior: 5/5 (+2: the B2e
  hosted-engine positive controls).

Timed judged A/B (the B4 gate `tests/v2_shadow_none_ab.rs`, frozen
pre-registered budgets 758 µs / 16 bp, `THROTTLE_AB_JUDGED=1`, quiet host
before and after every leg, one session at `8933b20b` — log
`judged-acceptance.log`; this is the 0.3.6 judged receipt owed by the
DEF-608/DEF-609 rows):
- Control pair (none vs none): **green** — |Δp99| 664 µs (budget 758),
  0 bp (budget 16). The fresh floor holds the frozen protocol; budgets
  were NOT re-registered.
- `shadow.none_vs_shadow_perf_delta` = **RED — DISTINGUISHABLE**: |Δp99| =
  **3,409 µs** vs budget 758; goodput delta **23 bp** vs budget 16; p50
  shift **+652 µs** (260,303 → 260,955) — statistically unchanged from the
  pre-repair +651 µs; daemon CPU **+5,240 ms**/300 requests, G4-attributed
  **+4,150 ms serve-side** (18,880 → 23,030 ms) and **+1,090 ms
  control/tick plane** (40 → 1,130 ms). Judged hard assertion fired
  exactly as the honesty rails require; budgets untouched. **DEF-608 stays
  mitigated** — the measured verdict is that the Arc/clone repair did NOT
  move the fixture-scale serve-path cost; the residual is non-clone
  serve-side mirror/tap/rendezvous work. Prior (pre-repair, d200badb):
  |Δp99| 1,467 µs / 19 bp / p50 +651 µs / CPU +5,260 ms.
- Sabotage arm: **red as required** on this tree (|Δp99| 9,953 µs /
  150 bp) — the gate is not vacuous.
- `shadow.i4_cotenant_degradation` = **RED but halved**: |Δp99| =
  **+22,004 µs** (budget 758), goodput **−166 bp** (budget 16) against the
  clean shadow leg, under **6,819 status + 2,517 snapshot polls** (9,336
  total) served over the POLLER LIFETIME — the pollers start before the
  20-request warmup (~7.7 s, inferred from the pacing arithmetic) and the
  counters are read once at leg end, so this is not a measured-window-only
  count (the harness's original "during the measured window" print was
  wrong and is corrected in the same commit; window-only counts were not
  recorded, so none are recomputed). Co-tenant daemon CPU **199,050 ms
  over 118,118 ms wall** vs the clean co-located leg's **23,490 ms over
  116,187 ms** (`judged-acceptance.log` i4-shadow-clean — the comparator
  this figure divides against): (199,050 − 23,490) / 9,336 ≈ **18.8 ms of
  debug CPU per poll**, the predecessor's convention (co-tenant minus
  clean whole-daemon CPU over served polls). Because the denominator
  includes the warmup-period polls while the CPU delta covers only the
  measured window, the true in-window per-poll cost is slightly HIGHER
  (~6%, ≈20 ms — inferred); the stated figure is the conservative bound
  for the DEF-609 mechanism claim. G4 places the cost in the serve bucket
  because the DEF-609 `spawn_blocking` rebuild runs on the blocking pool.
  Typed receipts held: **0 lifecycle mirror losses**, every DEF-575
  identity green. Prior (pre-repair): +42,668 µs / −255 bp at
  ~21.7 ms/poll — (203,890 − 25,330) / 8,233 lifetime polls, the same
  convention with the same warmup inclusion.
  **DEF-609 stays mitigated** — the mutation-stamped cache halves the
  serve-path damage but cannot amortize under continuous serve-side state
  mutation (every ~5 ms-cadence poll cycle recomposes); the frozen budgets
  are decisively exceeded and are not widened.

## S12 — decision envelopes: the owed re-measure and promotion

This lane changed `tests/support` (a register subject path), so the W6
register re-measure was OWED and executed as the standing routine:
`bash scripts/measure-decision-envelopes.sh` on a quiet host (stale
prior-lane candidate cleaned first; the runner asserts quiet/clean at both
ends), log `step12-envelope-measure.log`, observed elapsed **162,305 ms**.
Promoted at commit `46d5359c` and validated post-promotion
(`val1-gcenv.log` 1/1, `val2-register.log` 25/25, `val3-certify.log` 1/1,
plus S4 6/6 and the whole unit tier 2,564/0). Label: measured.
- `envelope.first_token_p95_ms` = **38,768 ms** (queue
  `envelope.queue_p95_ms` = **38,763 ms**; steady p50/p95/p99
  12,129 / 38,793 / 50,868 ms) — immediately-prior promotion (subject
  `5b9a3a9e`, 2026-08-17T15:45Z): 38,796 / 38,791 (flat). Frozen-baseline
  prior (`ad9656ca` artifact, register `b9ac4a00…`): 36,765 / 36,760 —
  the interim drift arrived across the 0.3.4-B/0.3.6 repair promotions on
  this queue-dominated closed-loop instrument and is bounded by the
  register's own clamp gates, which are green post-promotion.
- `envelope.retry_after_upstream_ms` / `envelope.retry_after_client_ms` =
  **3,000 / 5,000 ms** — Prior: identical.
- `envelope.artifact_identity` = **19,611 B, sha256
  `f39de5d180a54a5e1ac1ad6ea3afb295b766f375344cf68bf4614a00d5e8358d`,
  recorded 2026-08-17T17:14:21Z, subject rev
  `c42458a1484c0934cb035dd1597e2404430851de`, harness rev `95e3ff2b…`,
  profile rev `e25e849f…`, promoted at `46d5359c`** — Prior: 19,613 B,
  `b9ac4a00…` (source `32d13d36`).

## S13 — battery tier durations on exact main

Label: measured (CI-authority; job wall includes runner setup/cache/build).
The measured SHA's src is byte-identical to exact main `ea87aa42`, so the
`ea87aa42` pair is the battery authority for this envelope.
- `tier.nightly_run_id` = **32043887664** — verdict: **red on sqlite-tier
  ONLY**, isolated to `tests/context_ingress.rs`
  (`oversize_and_content_carrying_bodies_refuse_and_persist_nothing`): the
  deliberate oversize legs poison the pooled keep-alive connection and the
  next strict post rode it into a mid-write BrokenPipe — a test-client
  fixture race, the **DEF-601 second instance** (this lane independently
  found the mechanism and converged on the identical fresh-client
  treatment; main's #194 owns the landed repair and the amended DEF-601
  row; local 10/10 green). All other lanes green (quality 394 s, static-gates 310 s,
  default 351 s, heavy 279 s, load-p99 160 s, review-loop 112 s). The
  same-SHA fan-in pair on the merged PR is the standing closure authority.
- `tier.shadow_battery_run_id` = **32043889782** — verdict: **success**.
- `tier.sqlite_secs` = **718 s** job wall — Prior: 618 s (the red suite's
  failure path adds wall; no per-suite regression mechanism identified).
- `tier.per_suite_secs` — shadow battery: load-phase7 **973 s** (prior
  939), shadow-heavy **1,833 s** (prior 1,005). The shadow-heavy growth is
  **explained instrument addition, not regression**: the B4 `verify.sh
  shadow-ab` lane (four timed paired-daemon legs, 992.5 s suite wall in
  the run) joined the cohort after the freeze, alongside
  `v2_prune_delta_scaling` (187.1 s).

## Comparison verdict vs `ad9656ca` (honest, per axis)

| Axis | Freeze (`ad9656ca`) | This envelope (`8933b20b`) | Verdict |
| --- | --- | --- | --- |
| Wire/decision pins | 81/81 (7-suite sum: 31+19+6+12+3+3+7; the freeze's own prose quoted "71/71 total" over its first five suites only) | 84/84 (same 7-suite sum: 32+19+6+14+3+3+7) | improved coverage +3 (+1 DEF-596 serve-loop, +2 codex), all green |
| Unit tier | 2,422 | 2,564 (post-promotion) | grown, green |
| Money conservation | 92/92 | 92/92 | held |
| Serve quick-gate p95/p99 | 39,803 / 39,853 ms | 34,834 / 36,360 ms | better, but small-n closed-loop — recorded as variance, not claimed |
| Serve RSS / writes | 33/34/0.6 MB; 1.93 w/req | 33/34/0.6 MB; 1.85 w/req | held |
| Routing p99 bound | held | held | held |
| Monitor snapshot | 830.4 / 825.6 / 10.0 ms | 845.0 / 827.5 / 10.0 ms | held (±2% variance) |
| Residency stages | 362,145 rows, 16,269 KB/10k | identical rows, 16,280 KB/10k | held; fold still operator-gated (DEF-003) |
| CPU | inferred 23.4% peak; tick unknown | measured: serve 16.2%, tick 0.03%/0.97% (none/shadow) | G4 closed — first measured basis |
| Nine-shape corpus | 346.19 s, 9/9 | 346.65 s, 9/9 | held |
| Shadow-none delta | unmeasured (G3) | measured, RED vs frozen budgets | DEF-608/DEF-609 named, budgets frozen |
| W6 envelope p95 | 36,765 ms (`b9ac4a00…`) | 38,768 ms (`f39de5d1…`) | drifted +5.4% across interim promotions on the queue-dominated instrument; clamp gates green — carried as the new promoted floor, drift recorded honestly |
| Battery | nightly+shadow green | shadow green; nightly red isolated to the DEF-601 second instance (repaired by #194, merged into this PR) | fan-in pair owed on the merged SHA |

## Dropped figures (declared; validator-enforced)

This successor carries 53 of the predecessor's 63 figure ids (+2 new:
`cpu.load_harness_whole_process_avg_pct`, `shadow.i4_cotenant_degradation`).
The 12 dropped ids are declared in the JSON companion's `dropped_figures`
block; `tests/perf_baseline_freeze.rs` fails closed on any UNDECLARED drop
(`successor_coverage_no_silent_figure_drops`, added with this declaration —
observed RED on this artifact's 12 then-undeclared drops, then green once
this declaration landed). Reasons:

- `envelope.attempt_conservation`, `envelope.full_drain_conservation` —
  the conservation figures live in the decision register itself
  (`docs/evidence/decision-envelopes.json` `d3_retry_after`, re-validated
  on every promotion by `v2_p8_decision_register`); a baseline-side copy
  goes stale on every register promotion, so the register stays the one
  authority (current promoted bytes: `27 <= 35` attempts over 60,590 ms;
  31 attempts = 31 emissions with 13 client terminals over 91,189 ms).
- `obs.terminal_observations_2026_08_12`, `obs.work_intents_2026_08_12`,
  `obs.terminal_observations_2026_08_13`,
  `obs.retained_permit_bytes_2026_08_13`,
  `obs.event_cursor_stall_2026_08_13` — dated one-off production
  observations of the pre-DEF-537-repair observation substrate
  (2026-08-12/13), owned by
  `docs/plans/reconciler-performance-and-continuity-2026-08-12.md`
  §2.4/§2.5; the mechanism they measured was repaired under DEF-537, so
  they are point-in-time evidence, not re-measurable at this tree.
- `prod.codex_local_429s_2026_08_15`, `prod.upstream_429s_2026_08_15`,
  `prod.codex_zero_request_accounts_2026_08_15`,
  `prod.codex_top2_share_2026_08_15`,
  `prod.session_single_account_share_2026_08_15` — dated 2026-08-15
  production-log observations (`proxy.log.2026-08-15` via the DEF-565/566
  ledger rows); point-in-time production evidence owned by its dated
  sources — the production-comparison axis stays operator-gated (gap
  G2/R-006), so these are not harness-re-measurable baseline figures.

## G — named gaps (successor status)

| # | Gap | Status at `8933b20b` | Owner |
|---|-----|----------------------|-------|
| G1 | Event-to-decision latency p99 under frozen Phase-7 shapes | omitted | **DL4** (design §8) |
| G2 | Account spread under load | omitted | harness: **DL4**; production comparison: **0.3.1 / R-006** (operator-gated) |
| G3 | Shadow-none performance delta | **closed** (B4 judged gate + this run's receipts; the acceptance AXIS is red → DEF-608) | post-0.3.6 serve-path optimization / SM2 |
| G4 | CPU harness (serve/tick split) | **closed by this artifact** (`tests/support/cpu_meter.rs`, fail-closed census split, detector-proven) | 0.3.6 (this lane) |
| G5 | Restart catch-up duration/watermark | harness landed (0.3.5 G5 probe; 232/161 ms first figures) — numeric bound open | **DL4** (R-036) |
| G6 | Routing decision O(eligible) step bound | wall-time only | **DL4** |
| G7 | Baseline artifact schema | closed at `ad9656ca`; this pair validates under the same schema | 0.2-C |

## Exit-SHA record

- `BASE_SHA` = `8933b20b9ee6a0df081559f7236eee17d3f269f5` (filename stem
  `8933b20b`); exact-main anchor `ea87aa42` (src byte-identical; delta is
  the four test files named above).
- PR lineage, newest first: **this PR** (0.3.6 envelope + exit: G4
  harness, register promotion `46d5359c`, this pair; merges main's #194),
  **#194** (DEF-601 second instance), **#191/#192** (DEF-608/DEF-609
  repairs), **#190** (B4 judged gate), **#188/#189** (B3, B2e seam
  repairs) — into exact main `ea87aa42`.
- Battery runs: nightly `32043887664` (red isolated to the DEF-601 second
  instance; repaired by #194), shadow battery `32043889782` (success), both
  on `ea87aa42`; the post-merge same-SHA pair is dispatched by the
  orchestrator at fan-in and closes the exit-receipt battery criterion.
- Measurement worktree:
  `/home/coder/bw-tools-worktrees/lane-034b1-inertness` (the standing
  0.3.4-B/0.3.6 lane worktree; reclamation stays with the lane's close-out).
- Log manifest: `MANIFEST.sha256` in the session log dir; root digest
  `6b5fd0f1212e40684acea249548a625d3717e37f72093d61b2278dd9a49a0e71`.
