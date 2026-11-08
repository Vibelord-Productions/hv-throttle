---
name: sakio-work
description: Route a plan, specification, design, campaign, prototype or product commission, or any request naming a Sakio Work run id, through the Sakio Work controller (sakio work / MCP work_* tools) instead of improvising the delivery.
---

# Sakio Work router

Sakio Work manufactures deliverables under a frozen plan: a typed commission
is interpreted into a plan, the plan becomes a run with private custody, and
every piece of work is a claimed assignment whose artifacts are submitted
with their digests and judged by the controller, never by the author's own
claim. This skill decides when to use it and how to drive it from the
current session.

## When to route here

Route the request through Sakio Work when either holds:

- The request commissions a deliverable: a plan, specification, design,
  campaign, prototype or product (also "write up the approach", "spec this",
  "design the flow", "draft the launch", "ship the feature").
- The request names a Sakio Work run id (32 lowercase hex characters) or
  asks to continue, inspect, pause, resume, amend or cancel one.

Do not route a narrow fix, a question, a code review or a one-line edit; do
those directly. When unsure, run `work_check` (or `sakio work check`) and
read the recipe deliverables it can serve: a commission whose deliverable no
recipe serves is not Sakio Work's.

## Discover the tools first

Prefer the MCP tools when a server named `sakio` is attached: `work_check`,
`work_prepare`, `work_start`, `work_next`, `work_submit`, `work_status`,
`work_control`, `material_resolve`, `material_read`. Each tool result carries
a `sakio.work-mcp-result/1` document in `structuredContent`; refusals keep
their CLI exit code and `WORK-*` symbol in `diagnostics`.

Without MCP, use the CLI with `--format json` and the same inputs:

```sh
sakio commands --available --format json      # confirms the work family is enabled
sakio work check --format json                # binary, state home, executors, install state
sakio work prepare --request @commission.json --recipe-dir DIR --material-root DIR --format json
sakio work start --plan @plan.json --executor current-session --permit EFFECT --recipe-dir DIR --material-root DIR --format json
sakio work next --run RUN_ID --driver-generation N --driver-kind current-session --format json
sakio work submit --run RUN_ID --submission @submission.json --format json
sakio work status --run RUN_ID --format json
sakio work control --run RUN_ID --action pause|resume|cancel|amend|refresh|renew|release --expected-revision N --format json
sakio material resolve --query '{"intent":"...","world":"...","craft":"..."}' --format json
sakio material read --id MATERIAL_ID --format json
```

If the family is disabled, ask the person to run
`sakio config set features.work true --scope user`; a skill cannot enable a
feature. Recipes live in the selected material pack's `recipes/` directory;
`work_check` lists the material roots in use.

## Build a typed commission

Write a `sakio.work-commission/1` document. Every field is the person's
intent restated, not your plan of work:

```json
{
  "schemaVersion": "sakio.work-commission/1",
  "purpose": "What must exist afterwards and why",
  "audience": "Who reads or uses the deliverable",
  "deliverable": "plan | specification | design | campaign | prototype | product",
  "destination": {"kind": "repository", "path": "docs/plans/example.md"},
  "completion": ["Observable conditions the deliverable must meet"],
  "constraints": ["Limits the person stated"],
  "sources": ["Paths or references the person pointed at"],
  "effects": {"requested": ["source.read", "draft.write"]},
  "unknowns": [{"question": "...", "owner": "...", "nextStep": "..."}]
}
```

Keep `effects.requested` to what the work needs. Put every open question in
`unknowns` with an owner instead of guessing. Add `recipeHint` only when the
person named a recipe. Omit `budgets` unless the person set one; recipe
defaults fill them.

## Prepare, show, start

1. Call `work_prepare` with the commission. It is read only and returns a
   frozen plan: pinned recipe and material, included and excluded stages
   with reasons, planned reviews, `assumptions`, `prerequisites`,
   `requiredEffects` and `planDigest`.
2. Show the person the included stages, the assumptions and the required
   effects before anything starts. A refusal (`WORK-INPUT-INVALID`,
   `WORK-MATERIAL-MISSING`, `WORK-PREDICATE-UNKNOWN`) is repaired in the
   commission or the inputs, never worked around.
3. Call `work_start` with the unchanged plan, `executor` (`current-session`
   when this session drives the work; `codex` or `claude` for a managed
   supervisor when `work_check` reports it supported) and one `permit` per
   required effect the person allowed. Record the returned `runId`,
   `revision` and `generation`. Never edit a plan to drop a stage: that is
   refused as `WORK-PLAN-TAMPERED`; amend the commission instead.

## Drive the run in the current session

Loop until `work_next` reports no assignment and `work_status` says
`completed`, `blocked` or `paused`:

1. `work_next` with the run id, the run's current `generation` and
   `driverKind: current-session`. The assignment names the stage, its
   purpose, required outputs, review rule, exact material pins, upstream
   artifacts, `inputDigest`, `outputDir` (relative to the run root reported
   by `work_status`) and `expiresAtMs`.
2. Read required material through `material_read` (by id or pinned ref) and
   do the assignment with the tools this session has. Do the work yourself;
   do not delegate to a fork and assume it inherits this conversation. If
   you delegate, pass the run id, attempt id, commission summary, inputs and
   material explicitly.
3. Write every output file under the assignment `outputDir` and compute its
   SHA-256 (lowercase hex).
4. Submit a `sakio.work-submission/1`: `runId`, `attemptId`, a fresh
   `idempotencyKey`, `expectedRevision` = the current run revision, and one
   `sakio.work-artifact/1` per output `{id, kind, locator, sha256,
   originatingAttempt, inputBasis}` where `locator` is relative to
   `outputDir` and `inputBasis` is the assignment `inputDigest`. When the
   stage requires a review, include a `sakio.work-review/1` naming the
   output digest, the criteria, findings and a verdict; an independent
   review must come from a different session or harness, and a verdict you
   wrote for your own output is self review only.
5. Read the transition: `accepted` continues; `needs-rework` lists findings
   to repair in a new attempt of the same stage; `review-required` means
   the stage waits for a review record; `blocked` names what a person must
   decide; a `WORK-REVISION-STALE` refusal means re-read `work_status` and
   resubmit with the current revision; a replay of a known idempotency key
   returns the original result.

Completion is the controller's verdict from `work_status`. Do not report a
run as complete because every file was written or a tool returned exit 0.

## After compaction, a new session or a harness change

Re-read `work_status` before touching the run; it carries the state,
revision, generation, live attempts, findings, remaining scope and journal
consistency. Do not trust memory of an attempt id or revision. If the
driver changed, `work_control` with `release` then `resume` fences the old
writer before this session claims work. A `needs-reconciliation` state is
resolved with `resume`, never by editing custody files.

## Material and Craft methods

Never reproduce a Craft method, template or checklist from memory. Resolve
it with `material_resolve` and read it with `material_read`, which verifies
the pinned digest and returns the provenance to cite. Material that no root
serves is a `WORK-MATERIAL-MISSING` prerequisite for the person to settle,
not a reason to write a substitute.

## Plan mode

In plan mode (or whenever the person asked for a proposal only), stop after
`work_prepare`: present the plan, assumptions, prerequisites and required
effects. Never call `work_start`, `work_next` or `work_submit`, and never
create or mutate a run, until the person leaves plan mode and approves.

## Effects and permissions

A commission's `effects.requested` grants nothing; the person's `permit`
grants at `work_start` and the harness's own permissions bound every tool
call. Publishing, deploying or sending anything to other people happens only
when it is both commissioned and permitted, and only after the concrete
result was shown. A declared target effect whose outcome is unknown stays
`completion: unknown` until the owning receipt is fetched: use `work job
--action fetch` so the evidence lands under the attempt output directory,
then name that file as the receipt's `artifactLocator` with its sha256.
