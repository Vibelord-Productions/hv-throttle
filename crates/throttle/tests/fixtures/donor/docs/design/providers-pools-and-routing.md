# Providers, pools, and routing design

**Status:** **[LEGACY-ACTUATING]**. The durable subscription path is the sole
adaptive authority; the reconciler and its oracle are retired. Historical
references below do not authorize a second runtime.

## Domain model

- A provider account is one physical upstream subscription or metered key.
- Native legacy pools are `claude`, `codex`, `kimi`, and — landed in-repo on
  the DeepSeek integration branch, unpublished — `deepseek`; each has its own
  listener, accounts, capacity, quota evidence, and routing state. No provider
  participates in the retired reconciler lifecycle. `deepseek` is an API-key
  prepaid usage lane, not a subscription pool.
- Provider aliases normalize to a canonical paid-pool label only for money.
  They remain distinct where wire behavior or calibration requires it.
- Account names are attachment identities. Team authority is metadata on the
  attachment, not a new physical account.

## September 2026 provider evidence contract

The [request/routing candidate amendment](../architecture/throttle-request-and-routing.md#september-provider-hardening-candidate-2026-09-05)
owns the exact source behavior over v0.6.45: fresh recognized paid-plan
inventory narrows Codex refusal scope; Anthropic rejected extra-usage 429s
retain their family horizon; Codex 5xx respects provider backoff; fallback
reports its routed model; and unsupported backend paths fail before dispatch.
Provider windows, subscription billing, exact-model access, and instantaneous
admission remain independent axes. A fresh paid plan never grants a specific
model, clears an operator disable, authorizes overflow spend, or re-enables a
billing-blocked attachment by itself.

The resource poll retains integer percentages by rounding down and clamping
above 100. This deliberate compatibility choice loses less than one percentage
point of display precision and preserves the exact `<100` versus `>=100`
redemption boundary. `ExplicitNotLimited` still clears old provider enforcement;
only `Unknown` preserves a still-binding previous limit. The old handoff's
proposal to preserve a limit across an explicit clear is rejected because it
would break provider reset recovery.

An inventory `/models` expansion and special misalignment-stop classification
need a provider-native schema/capture before they can become access or terminal
authority. The existing pool-wide model cache is not a per-credential grant.
No new probing or inference-based capacity grant is introduced here.

## Candidate pipeline

1. Select the request's pool and provider-compatible attachments.
2. Apply the legacy hard filters: disabled/auth-failed, provider
   billing/inference access, source-kind,
   service-tier/model compatibility, and affinity.
   Legacy subscription candidate enumeration is not team-filtered: it has no
   authenticated request
   grant carrying a team. `OverflowAuthority` separately prevents a selected or
   bound team subscription from spilling onto a differently owned metered key;
   that paid-companion guard is not a tenant firewall.
3. Apply temporary filters: cooldown, quota reset, pressure, in-flight/rate
   capacity, and request-local attempted/saturated state.
4. Score eligible accounts using health, demonstrated capacity, warm/session
   affinity, and stagger policy.
5. Admit through pool and account gates; otherwise wait for the earliest
   meaningful wake or return an honest retry hint.

**Landed amendment (2026-08-15, P1–P3):** steps 3–5 now consume the live
admission view. Headroom-partitioned ranking (ready candidates strictly ahead
of saturated ones, strategy order preserved within each partition), bounded
soft-affinity yield with rebind, a last-resort sweep before any locally-minted
429, typed refusal provenance, and the prepaid cold floor all landed per
[`honest-capacity-and-affinity-yield.md`](honest-capacity-and-affinity-yield.md);
DEF-566 and DEF-565 are closed on the named detectors. DEF-596 tightened the
sweep from a concurrency-only probe to a carried, atomic concurrency+RPM
reservation: candidates are ordered by recent-429 pressure and usable
headroom, exact ties rotate, and a lost race falls through to another lane.
Monitor quota/capacity estimates remain long-window evidence; they do not mean
that a specific lane owns an immediate admission token.

## Selectable economic plans

The legacy selector exposes six orderings behind the one `routing_strategy`
surface: `optimal`, `maximus` (default), `stagger`, `reaper`, `cushion`, and
`carousel`. Plan-oriented aliases such as `adaptive`, `maximum`, `staggered`,
`economy`, `balanced`, and `fair` resolve to those same variants; they do not
create separate controllers. Pins and conversation stickiness still precede
plan ordering.

`optimal` uses the binding 5h/7d remaining-capacity-per-remaining-time index,
weighted by relative calibrated cap and discounted by the existing burst
signals. It is a myopic online policy, not a global-optimum claim. The complete
objective, plan matrix, operation, research basis, duplicate-identity boundary,
and Milestone-C migration are specified in
[`economic-routing-plans.md`](economic-routing-plans.md).

The current legacy 429 classifier keeps transient bursts short while treating
both ordinary production window rejections and the provider's dedicated Fable
share rejection as durable exhaustion. An ordinary window binds only when its
reset is in the future and its status is adapter-derived `exhausted`, or its
verbatim Anthropic status is `rejected` with finite utilization at/above 1.0.
Generic rejections below full utilization remain bursts. The later binding
reset/`Retry-After` is preserved up to an eight-day ceiling, so a weekly account
cannot be re-probed every 15 seconds or every hour.

The Fable signal requires the complete rejected `seven_day_overage_included`
envelope: unified and `7d_oi` rejection, the 50% fallback boundary, weekly
utilization at/above that boundary, a fully used/surpassed `7d_oi` claim,
rejected org-level overage, and an authoritative `Retry-After` or `7d_oi`
reset. Near misses stay on the burst path. A match cools only
`(account, fable)` until the later provider horizon, bounded to eight days;
other model families and the account-wide health state remain eligible. The
repair is published in v0.6.19, while DEF-132 keeps live no-repeat/reset proof
open.

The same ordinary-window predicate is a hard filter for pins, sticky routing,
normal selection, `/status`, and `/ready`. Aggregate readiness does not invent
one preferred model: a subscription is usable when at least one known
family-qualified lane is not cooling, has an admission slot, and is below the
recent-429 threshold, after disabled/auth/health/quota filters. A paid lane is
ready only with a live credential and room under the effective (daily ceiling
included) budget.

Anthropic subscription authority has three independent dimensions. OAuth
validity remains `auth_failed`; billing is `unknown | active | past_due |
inactive`; inference access is `unknown | allowed | organization_blocked`.
Quota windows and timed cooldowns remain separate. Only the exact typed
Anthropic code `oauth_not_allowed_for_organization` creates a durable inference
block; a generic 403 retains the bounded 30-minute cooldown and cannot be
promoted from message prose. Startup queries `/api/oauth/profile` once per
native OAuth account. Profile JSON, profile errors, and inference-probe 403
evidence share the provider-owned 1-MiB response reader; oversized or unreadable
bodies retain status but cannot invent access authority. A blocked account
recovers only after a later profile reports active and a minimal inference probe
succeeds. The background lifecycle owns those bounded, durable-backoff rechecks;
request handling and ordinary health polling do not synchronously profile every
user request. Broker-leased credentials remain broker-owned and are excluded
from both local startup profile and recovery-probe actors.

If every compatible account is billing/policy blocked, the pool returns HTTP
403 `permission_error` with code `pool_access_blocked`, never a quota 429 or
`Retry-After`. OAuth refresh cannot clear provider access authority.

### Kimi request-window and device lifecycle

**[LEGACY-ACTUATING]** Kimi is a native Anthropic-Messages pool on port 8095,
not an alias inside Claude. Each attachment owns a stable Throttle-minted device
UUID carried on device authorization, token exchange/refresh, and managed
inference; OAuth `/usages` is the explicit no-device exception. Kimi Code's own
device file is never read. Static-key replacement preserves the UUID, and one
live credential generation supplies both bearer and device for forwarding.
Kimi model mapping surgically rewrites only the top-level `model` value after
target resolution and preserves every other request byte, because wire
compatibility does not make Claude model names valid in Kimi's namespace.

Kimi publishes no rate-limit response headers. A staggered per-account actor
polls OAuth attachments at `/coding/v1/usages`, sending only the bearer and JSON
Accept header, structurally selects the 300-minute and top-level weekly request
windows, and writes exact utilization/reset facts without token calibration.
Static keys have no established managed-usage authority and remain Unknown;
stale OAuth evidence and its reload-durable concurrency ceiling are cleared on
transition, and an in-flight predecessor usage response cannot republish them.
`parallel.limit` caps one shared admission lane across every model alias,
including a hard stop at explicit zero, while AIMD may learn a safer value
below it. The durable OAuth ceiling is restored before listener activation.
`boosterWallet` is rendered and alerted but cannot seed or debit any money
domain.

The one refresh authority covers proactive, request-401, recovery, probe, and
health paths. It serializes in-process and cross-process, rereads durable state
after locking, retries only transport/429/5xx, and compare-and-persists before
publishing live. The rotation task outlives a dropped request/probe waiter once
started, preventing an upstream token rotation from losing its local commit. An
operator replacement or deletion wins the race. Recovery recognizes a revoked
token only from the typed OAuth `invalid_grant` code, never a matching phrase in
the description.

Kimi's typed `exceeded_current_quota_error` and billing-specific wording are
durable 429 evidence; ordinary per-minute quota pressure stays transient. A
bounded 64-KiB classification copy refuses streamed overflow; unreadable or
oversized evidence stays transient and wakes the usage actor. Only OAuth
credentials perform `/usages`; static-key evidence stays Unknown.
Every 429 cooldown uses the same account-wide family as admission and routing,
so a different client model alias cannot immediately reuse the provider quota;
Anthropic's independent family cooldowns are unchanged. A
non-Anthropic 403 remains conservatively `edge_blocked` because this change has
no live captured subscription-lapse body. The complete evidence and boundary
map is
[`../superpowers/specs/2026-07-29-kimi-provider-integration-plan.md`](../superpowers/specs/2026-07-29-kimi-provider-integration-plan.md).

### DeepSeek paid lane (dsh)

**Landed in-repo (DeepSeek integration branch), unpublished.** DeepSeek is a
native OpenAI-compat chat-completions pool on port 8090
(`crates/throttle-base/src/product.rs:DefaultPorts.deepseek`; RC namespace
10090), served by its own passthrough dialect (`src/proxy.rs:DeepSeekDialect`)
— `POST /chat/completions` plus the `/v1` alias, `GET /models`/`/v1/models`
model-discovery forwarding, and `/ready`. Requests authorize with the
install-derived local client token as `Authorization: Bearer`, the carrier
dsh sends (measured, `tests/fixtures/rc/deepseek/pinned-cli-facts.json`).
Auth is static API key only (plan D1): no OAuth, no device identity, and no
subscription meter, so PlanHealth stays `Unknown` and liveness is
probe-plus-request evidence.

The provider enforces account-level concurrency, not RPM, and publishes no
rate-limit response headers (`docs/plans/deepseek-integration.md` §1,
MEASURED), so admission uses one account-wide family
(`src/proxy.rs:DEEPSEEK_ADMISSION_FAMILY`, the Codex/Kimi shape) and
Throttle's own concurrency accounting is the binding signal. 429
classification is bounded (64 KiB copy, the Kimi mould): only the measured
insufficient-balance QUOTA taxonomy in
`src/proxy.rs:is_deepseek_quota_exhausted_body` is durable exhaustion; a
generic 429 stays a transient burst, upstream `Retry-After` is honored, and
locally minted 429s carry a derived `Retry-After` (dsh honors it). A
non-Anthropic 403 remains conservatively `403:edge_blocked:`. Aggregate
readiness counts a usable DeepSeek lane through
`src/proxy.rs:has_effective_deepseek_capacity`, and the aggregate-ready
fan-out carries the `deepseek` row (`src/proxy.rs:readiness_snapshot`).

The pool is budget-fenced and money-excluded by construction; the D2 doctrine
in [`economics-budgets-and-fable.md`](economics-budgets-and-fable.md) is
authoritative. Provider evidence fixtures under
`tests/fixtures/provider/deepseek/` are shaped with
`needs_operator_capture: true`; the real-vendor capture and any real-spend
arming remain **[OPERATOR-GATED]** behind the O-DS ask
(`docs/plans/deepseek-integration.md` D2/DS-2).

### Muse Code and Z.ai subscription pools

**Built on branch `feat/muse-code-zai-providers`, unpublished.** Meta Muse
Code (`muse-code`, port 8097, RC 10097, upstream `https://api.meta.ai`) and
the Z.ai GLM Coding Plan (`zai`, port 8098, RC 10098, upstream
`https://api.z.ai/api/anthropic`) are native Anthropic-Messages subscription
pools (`src/provider/data.rs`; `crates/throttle-base/src/product.rs:DefaultPorts`).
Both use static API keys, one account-wide admission family (`other`, the Kimi
shape), and subscription-provider classification. Each listener accepts its
managed pool token as `x-api-key` or `Authorization: Bearer`
(`src/proxy.rs:AnthropicDialect::MUSE_CODE`, `ZAI`), bridges OpenAI chat
completions, adds `anthropic-version: 2023-06-01` when absent, and answers a
static `/v1/models` catalog (`native_pool_model_catalog`).

The model namespace is the vendor's. `resolve_native_namespace_model` takes a
native account pin, then a native `model_mapping` value, then a native
incoming id (suffixes such as `[1m]` kept), then the tier map
`provider_tier_model` (Muse: `opus` → `muse-wonder-1.0`, else
`muse-spark-1.3`; Z.ai: `haiku` → `glm-5.3-flash`, else `glm-5.3`). A foreign
pin or mapping value is ignored, because it would spend a pooled request on a
model the vendor cannot serve. A translating bridge always writes the resolved
target (DEF-2040, MEASURED 404 at `api.meta.ai` before the fix).

Provider evidence differs. Muse has no usage endpoint, and its per-minute
`x-ratelimit-*` headers are not projected onto the five-hour window
(`parse_rate_limits_at` is `None`), so its windows stay `Unknown` and every
Muse 429 is transient (DEF-2062). Z.ai has a polled meter
(`src/provider/zai_usage.rs`, request-denominated write through
`StateStore::update_request_rate_limits`) and a bounded 429 business-code
classifier: durable 1113, 1308–1311, 1313–1321; transient 1302, 1305, and the
rest (`is_zai_durable_quota_code`). A durable Z.ai 429 takes no AIMD decrease
and cools until the polled reset of the window the code names, else five
minutes. The wire shapes are READ from docs.z.ai and ZCode source and are
shaped fixtures (`tests/fixtures/provider/zai/`, `needs_operator_capture`,
DEF-2061).

A Muse Code account may take its key from the Muse CLI store
(`credential_source = "provider-cli"`); an upstream 401 reads the store again
and retries once with a changed key (`src/provider/muse_cli.rs`). Throttle adds
no terms-of-service or team restriction for either provider (user decision,
2026-10-16). The record is
[`../plans/2026-10-16-muse-code-zai-providers.md`](../plans/2026-10-16-muse-code-zai-providers.md).

### Production receipt

**[LEGACY-ACTUATING]** At the time of the scoped receipt below, published
`v0.6.29` was installed at its tagged commit. The current installed baseline is
`v0.6.30` at `8ed66356`; that later identity does not retroactively widen the
receipt. The scoped
[`2026-08-10 Anthropic billing/access live receipt`](../plans/anthropic-billing-access-live-receipt-2026-08-10.md)
proves the managed Claude Code attachment crossed its client-side auth gate, a
real request completed through an active subscription, and the live status
projection kept billing/access authority separate from binding quota
exhaustion. No subscription was past-due or policy-blocked during that sample,
so DEF-142 remains mitigated rather than closed.

### Codex credit lifecycle

**[LEGACY-ACTUATING]** Codex has three independently reported resource dimensions:
subscription windows, paid usage credits, and earned rate-limit reset credits.
Paid and earned credits are not interchangeable, and neither is a projection of
Throttle's metered API-overflow budget. The complete resource and redemption
contract is [`../plans/codex-reset-credit-management.md`](../plans/codex-reset-credit-management.md).

Inventory is keyed by physical provider credential, not attachment label, so
aliases cannot duplicate balances or consume one reset twice. Only a fresh,
authoritative provider exhaustion plus an available earned reset credit makes a
redemption eligible. Near-exhaustion, local cooldown, transport failure, or an
inferred shortage never consumes a reset.

The redemption worker persists its idempotency key before the provider call,
reuses that key across unknown outcomes and restart, refetches the complete
provider resource snapshot after every terminal outcome, and feeds the returned
window into `StateStore::update_rate_limits`. This last step is required for
routing correctness: Codex utilization normally arrives on a request response,
so an already-benched account cannot recover merely by waiting for another live
response. `token_invalidated` is authentication authority and becomes
`reauth_required`; it is never represented as quota exhaustion.

The current source installs this owner at daemon composition. Its provider-work
wake queue is bounded and deduplicated, status/monitor reads are resident-only,
and `THROTTLE_CODEX_AUTO_RESET=0` disables only creation of new intents. The
accepted provider outcome never substitutes for the required full refetch.

Any migrated durable-legacy substrate must preserve these filters/controllers
as one enumerated actuation unit; a parallel or piecemeal bypass would create
two actuators. Operator-disabled remains a hard filter in every mode.

## Current and future isolation boundaries

- Claude and Codex budgets are non-fungible. Kimi has no reconciler budget or
  Booster-spend authority; enabled `[pools.kimi.overflow]` configuration is
  rejected and both listener/scoped serve composition clear programmatic
  overflow state.
- DeepSeek (in-repo, unpublished) is likewise outside reconciler lifecycle and
  money projections. `[pools.deepseek.overflow]` is rejected outright — the
  pool is itself the paid lane — and a DeepSeek pool with accounts refuses to
  load without an explicit `[pools.deepseek] daily_budget_usd`
  (`src/config.rs:resolve_pool`, plan D2); scoped serve composition clears the
  shared programmatic overflow seam (`src/proxy.rs:scoped_pool_state`).
- Muse Code and Z.ai (built on a branch, unpublished) are outside reconciler
  lifecycle and money projections. `[pools.muse-code.overflow]` and
  `[pools.zai.overflow]` are rejected like Kimi's, a pool `daily_budget_usd`
  is rejected, and schema-v2+ legacy `[[accounts]]` refuses both providers.
- Classifier, paid overflow, standard, and fast traffic retain distinct
  source/access dimensions. Historical Manual-Swarm domain and workload labels
  remain decode/attribution data only; they cannot authorize or rank traffic.
- The current legacy daemon is a single-operator pool, not a multi-tenant
  gateway. Team metadata partitions shadow evidence, budgets, and the
  paid-companion guard; it does not authenticate a request or filter the shared
  subscription candidate market.
- Exact-team candidate isolation is future CAP-J01/T3 work: authentication must
  precede enumeration, and only the granted team's accounts may become
  candidates. No current legacy path may claim that tenant firewall.
- A 429 storm in one authority/family cannot open another authority's breaker.
- One physical account has one concurrency entitlement even when its team moves.
- Codex model entitlement is a per-`(account, model)` fact, never an account fact: a
  `model_refused` answer benches that lane for 30 minutes and the account keeps
  serving its other models (DEF-627); account-scoped verdicts stay witness-bound.
- Two attachment aliases for one provider email/workspace are one physical
  quota identity. Until canonical identity is enforced before enumeration,
  reports and renewal economics must not count aliases as independent capacity.
- Account moves become effective at the next UTC boundary and cannot be visible
  in both authorities.

## Paid-selection state model

The current legacy selector can fall through to the API lane when all healthy
subscription accounts are merely at their admission limit, and clustered burst
429s can drive the pressure law toward a 90% paid preference without a genuine
quota-exhaustion signal. The 2026-08-06 incident and code path are measured in
`architecture-comprehensive.md` §18.

The hardened durable-legacy selector must distinguish:

- `Busy`: healthy prepaid slots are occupied; park for the provider-pool bounded
  wait before buying;
- `CoolingBurst`: transient 429 recovery; back off and allow at most an
  operator-authorized continuity trickle;
- `Exhausted`: independent evidence says productive prepaid capacity is absent
  past the bounded wait; automatic paid continuity is appropriate;
- `OperatorEmergency`: an authenticated `grant:<id>` explicitly authorizes the high
  paid ceiling;
- `WarmSla`: an explicit product/grant policy buys first-token latency.

Every paid choice records one reason (`warm`, `busy_timeout`, `pool_exhausted`,
`operator_emergency`, or `pressure_spill`). A healthy busy account must not be
excluded in a way that makes the API `or` branch bypass the parking contract.

## Credential lifecycle

Personal attachments may use supported local/provider sources. Team attachments
must use broker-issued OAuth leases. Renewal is due before the earlier of broker
lease expiry and provider token expiry. A 401 may re-lease and atomically replace
the live credential. Denial disables use; transport outage alone may consult the
bounded grace cache.

Headless machine identities cannot discover an unknown destination team under
the current broker contract. A scheduled move therefore fails the old authority
closed until explicit reconfiguration or a future discovery contract lands.

## Open design obligations

- **[PLANNED] Durable-legacy hardening:** centralize
  admission/route/retry/settle behind one actuator API and enumerate every
  decision fence without adding a second control owner.
- **[PLANNED] Paid policy:** fold the paid-selection states/reasons above into the
  durable legacy actuator; cap burst-pressure spill separately from the emergency
  ceiling. Any interim legacy policy change requires the paid-policy operator
  decision in the master register.
- **[PLANNED] Shadow-oracle parity:** absorb the dedicated Fable share-exhaustion
  envelope and authoritative delay into the retained oracle taxonomy for
  comparison only. The shadow taxonomy must not be mistaken for the durable
  legacy retry owner repaired above.
- **[LEGACY-ACTUATING] Codex resource renewal:** bounded
  physical-credential inventory, durable exhausted-only reset redemption, and
  immediate legacy-state reconciliation are built in `src/codex_resources.rs`.
- **[PLANNED] Codex oracle parity:** retained C2/C3 comparisons consume this
  exact shared snapshot/receipt evidence; no reconciler-owned second inventory
  or redemption worker is allowed.
- **[PLANNED] Kimi oracle design:** model request-denominated windows,
  provider concurrency, lane ownership, and any Booster money authority before
  adding comparable oracle evidence. Durable legacy routing remains the sole
  Kimi actuator; oracle additions never change that boundary.
- **[PLANNED] T3:** authenticate request-scoped team grants before candidate
  enumeration and add per-member fairness.
- **[PLANNED] Hot reload:** add/remove/rotate attachments without a process
  restart while preserving generation/lease identity.

## Implementation map

- `src/config.rs`: pool/attachment schema and validation.
- `src/router.rs`: account ordering and selection.
- `src/pressure.rs`, `crates/throttle-core/src/limiter.rs`: current gates.
- `src/state.rs`: cooldown, billing/inference availability, affinity, operator
  overrides.
- `src/proxy.rs`: per-request resweep/retry and provider loops.
- `src/website.rs`: pool normalization and broker attachment lifecycle.

Cooling evidence follows the actual legacy side effect. Provider/model cooling
records the exact routed family with `scope = account_family`; the ChatGPT
`acct_is_responses` forward-error/15-second-cap arm invokes account-wide
`set_cooldown`, so it records the routed family for attribution but
`scope = account`; it also carries the actual overflow selection rather than a
fixed subscription label. The client-requested model is never substituted for
the routed family.

## Acceptance

- Characterization suites pin both provider dialects and every filter/failover
  transition before any durable-legacy selector refactor lands.
- **Future CAP-J01/T3 cross-team sabotage:** after request authentication and
  exact-team candidate filtering exist, prove team A has zero team B
  subscription candidates and cannot spill into team B's paid key. This is
  planned acceptance, not evidence about the current legacy selector.
- A move has exactly one active authority on each side of its UTC boundary.
- Renewal tests use a provider token that outlives the broker lease and still
  prove denial within one lease TTL.
- Under a durable-legacy team-gateway rehearsal, every request has exactly one
  legacy decision/settlement receipt, every v2 plan/lease serving read stays
  zero, and operator disable plus credential invalidity continue to block.
