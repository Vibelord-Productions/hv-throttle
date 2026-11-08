# Request and routing architecture

## Shared Anthropic OAuth wire profile (2026-10-18 candidate)

**[LEGACY-ACTUATING], unpublished local candidate.** Explicit
`[profiles.pools.claude] anthropic_oauth="reference"` prepares ordinary Messages
requests after provider-wire translation and live OAuth typing, before dispatch.
The canonical body stays the retry/paid-fallback source; each adapted attempt
owns its tool map and restores names before the response bridge and native usage
accounting; aliases the attempt encoded (declarations and history) decode,
never-encoded ones do not. Native/already-formatted requests and unowned
shapes (server/MCP tool blocks, `mcp_servers`, duplicate JSON keys) bypass on
the canonical wire with no decoder, never a 400; API-key, paid, Kimi and
Reserved paths are unchanged. The reference also changes attribution/system
text, as approved. OpenCode owns discovery, interception and local auth only.
[Contract](../design/anthropic-oauth-wire-profile.md);
[receipt](../artifacts/2026-10-18-shared-anthropic-oauth-profile.md).

## Lane-bus turn delivery and bridge children (Lanes W15, published in 0.6.56)

**[OPERATOR-GATED], default off.** With `[server].lane_messaging` on (or an
exact M8 measure trace), a request whose trace is exactly `lanes/<ws>/<id>`
may carry one trailing user block of pending lane messages on its eligible
OAuth subscription attempts. Codex bridge children of a lane run under
`<lane trace>/bridge` on every daemon. Caller rule, hook positions,
eligibility and failure posture: [`throttle-lane-bus.md`](throttle-lane-bus.md).

## Anthropic 429 diagnostic presentation (2026-10-17 candidate)

**[LEGACY-ACTUATING] diagnostic presentation, unpublished candidate.** The
native/Anthropic-API 429 path may keep one bounded provider error projection for
the same request, exact effective model and speed, and expose it on the existing
final local exhaustion response, which keeps HTTP 429 and its local
`Retry-After`. A new upstream attempt clears it; different terminal outcomes take
precedence; no-dispatch local refusals stay generic. Capture follows the existing
header-driven cooldown and admission updates and adds no retry, budget, account
or provider authority. The
[receipt](../artifacts/2026-10-17-claude-upstream-429-diagnostic.md) separates
this repair from the still-unexplained actual Claude rejection.

**Retry hint (2026-10-28).** Every locally minted inference-pool 429 (the
`unavailable_response` generic, provider-diagnostic and classifier fast-fail
renders, and the per-IP `RateLimited` arm) carries `x-should-retry: true`;
bodies and `Retry-After` are byte-unchanged. Without it OpenCode V2 treats a
quota-phrased diagnostic as fatal; the Stainless SDKs honour it but already
retry 429s, so only OpenCode V2's quota-phrased case changes. The 403
`pool_access_blocked` and the 401 `authentication_error` carry
`x-should-retry: false`; seat `anthropic-ratelimit-unified-*` headers never
reach clients (0.6.58 WP-2,
[interfaces](throttle-interfaces.md#claude-gateway-caller-quota-and-stateful-compatibility-0658-wp-2-unpublished-source-candidate-2026-11-04)).
Detectors: `local_429_renders_carry_x_should_retry_and_403_does_not`,
`diagnostic_quota_phrased_429_still_carries_x_should_retry`.

## OpenCode V2 catalog consumer (unpublished source candidate, 2026-10-16)

The optional V2 plugin projects automatically inventoried models onto existing
native or legacy listeners with local client tokens; account selection,
overrides/fallback, admission, retries and money remain here. The catalog adds no
dispatch authority: automatic Kimi rows are fixed points of the shared resolver
and explicit rows must agree with it. Inventory fetching is a bounded background
reader, not inference, health selection or credential refresh. Catalog-owned
providers use private whole-provider interception by default plus explicit
prefixed routes; opt-out keeps native definitions and authentication, and native
OAuth keeps its origin guard. Slash control changes only the resident routing
mode, without enqueueing inference. Discovery profiles (source-qualified
context, the Codex background client) never rewrite caller inference. Details:
[catalog contract](../design/opencode-v2-model-catalog.md); receipts for
[supported context](../artifacts/2026-10-17-native-supported-context.md),
[Astra and the auth facet](../artifacts/2026-10-17-opencode-anthropic-astra-command.md)
and [Codex discovery](../artifacts/2026-10-17-codex-discovery-profile.md).

**Z.ai native catalog pool (2026-10-28).** `listeners` seeds `zai` natively
(Messages, the `[pools.zai]` port, `auth_pool=zai`; that listener refuses the
legacy `auth_pool=claude`). Automatic rows `glm-5.3` and `glm-5.3-flash` come
from the metadata fallback surface (`src/model_catalog/METADATA.md`); live
discovery awaits an upstream capture.
`provider_id` maps `zai` to OpenCode's `zai-coding-plan`, so interception
replaces that whole provider. Only clients naming `zai` in
`x-throttle-catalog-pools` get `zai` rows. Detector:
`native_zai_automatic_rows_use_coding_plan_provider_and_zai_token_pool`.

## Relay SSE keepalive (unpublished source candidate, 2026-10-19)

The shared `Forwarder` sends a client-facing SSE comment after 15 seconds of
silence only at a complete event boundary. It tracks LF, CRLF and CR framing
across network chunks with constant memory; a partial line or event receives no
heartbeat. Upstream data and errors remain unchanged, and EOF/error terminates
the wrapper. JSON responses and responses carrying `Content-Encoding` are
untouched; this forwarder does not decode content codings, and plaintext
comments would corrupt the encoded body. Upstream idle timeout and the normal
retry/admission/money authorities remain independent. The builder can override
or disable keepalive; no `server.stream_keepalive_secs` TOML setting is wired.
This prevents one cause of idle reaping; it cannot reconnect a broken upstream.

## Anthropic paid-key headers (unpublished source candidate, 2026-10-09)

**[LEGACY-ACTUATING] source candidate.** The shared provider adapter now emits
API-key Bearer authentication for `anthropic-api`, including paid overflow,
classifier dispatch and health probes. Credential selection remains the existing
per-attempt snapshot; the shared header name does not turn an API key into OAuth
or attach OAuth-only beta/browser headers. The serve-loop tests distinguish paid
and subscription accounts by their selected credential, retaining the zero-cap,
excluded-family, one-paid-attempt and warm-start detectors. Budget admission and
settlement are unchanged. See [authentication](throttle-security.md#anthropic-paid-key-authentication-unpublished-source-candidate-2026-10-09).

## Throughput and latency (unpublished source candidate, 2026-10-03)

**[LEGACY-ACTUATING] source candidate.** One bounded admission ticket follows
an accepted request through parking, fair re-entry, retries and response-body
ownership. Pool acquisition and capacity/backoff waits share one monotonic
handler-entry deadline at the configured parking budget. Capacity waits release
serving permits; Fable pacing releases its account slot too. Account/overflow
releases wake readiness rechecks, while provider/backoff/governor timers retain
their own horizons. The paid lane enforces concurrency-only AIMD beneath its
existing hard semaphore and money limits. Health 429s record capacity rather
than account failure. Native Responses startup null usage is valid; Messages
and Responses use their exact native terminal parsers, while conversation
bridges retain compatibility evidence. The
[contract](../design/throughput-latency-hardening.md) specifies boundaries and
the [receipt](../evidence/2026-10-03-throughput-latency.md) records source proof only.

## Unattended resilience candidate (2026-09-14)

**[LEGACY-ACTUATING] source candidate.** Stream idle limits now resolve from
pool override, then explicit server override, then Codex 300 seconds / other
pools 120 seconds (`Config::stream_idle_timeout_secs`). Explicit values bind;
`/ready.stream_idle_timeout_secs` shows the resolved value.
BEY-7179: the Anthropic loop bounds header and non-streaming waits by one
per-request `request_timeout_secs` budget and replays replay-safe pre-header
faults, 500–504s and failed pre-content streams (two at most) within it
([operations](throttle-operations.md#claude-pool-resilience-bey-7179-2026-11-03-candidate)).
`RequestLog.outcome` and relay telemetry distinguish HTTP headers, native
terminal, usage completeness and client cancellation. Failed or
missing Anthropic terminals cannot clear account failure or increase admission;
Codex still owns provider success at `response.completed` even if later
transport fails. Paid reconciliation requires definitive native evidence.
The client supervisor and failure matrix:
[`unattended-harness-resilience`](../design/unattended-harness-resilience.md);
pre-commit retries, strict-turn fences and overflow budgets stay with
the actuator.

## September provider hardening candidate (2026-09-05)

**[LEGACY-ACTUATING]**, source candidate over `main@cc302242` (v0.6.45).
PR #308 supplies exact-model Codex benches and opt-in fallback, PR #310
binding-scoped waits and bounded pre-output capacity retries; this candidate
extends them without attesting publication or deployment.
The reconciler is retired; references to its lifecycle/oracle below are historical.

- A refusal stays model-scoped when the selected credential has an inventory
  poll under 15 minutes old naming a paid or workspace plan of the pinned
  Codex 0.166.0 client (`codex_entitlement::plan_entitlement`, which also
  names `promax`). `MultiModel` breadth benches
  only with a fresh `free` poll and a refused model some pool account served;
  never-served refusals are rollout evidence (BEY-7007). Typed
  `model_not_found` 400/403 bodies take this path. Stale, unknown or
  invalid-auth polls, config labels and stored tokens supply no plan authority
  (DEF-688).
- An Anthropic **429** with overage rejected (`out_of_credits`,
  `org_level_disabled*`) benches only the requested family, with no burst
  AIMD decrease, until the later of `Retry-After` and the binding reset (an
  exhausted 5h/7d window; `7d_oi` only when none is or it is itself
  `rejected` at full use), else the latest ordinary reset, 5 min-8 days
  (`overage_rejection_cooldown_ms`, DEF-684, DEF-2122). A success never
  benches; a later Fable-share horizon wins.
- Codex 5xx responses, including 529, retain provider backoff as an account
  cooldown through `codex_server_error_cooldown_ms`; `extend_cooldown`
  cannot shorten an existing account bench. Milliseconds, seconds and
  HTTP-date hints use the existing retry parser, bounded to 500 ms–eight days.
  PR #310's attempt, deadline, paid-lane, and strict-turn fences still decide
  whether the current request may retry; a cooldown is not retry permission.
- Unsupported `/backend-api/*` paths on the Codex listener return JSON 404 with
  `error.code=unsupported_codex_route` before forwarding. Supported Responses,
  compact, models and trace-summarize routes remain explicit. The forwarder
  permits `x-oai-attestation`, `x-responsesapi-include-timing-metrics`, and
  `x-models-etag` on native Codex forwarding while retaining its
  credential/identity denylist and the fixed Reserved header contract (DEF-690).
- Successful configured model fallback adds `x-throttle-model-fallback` naming
  the routed fallback. A presented strict turn key prevents downgrade even if
  its in-memory binding is absent. Buffered upstream entitlement errors survive
  the all-access-blocked terminal. Local 429 counters add `model_entitlement`,
  `strict_binding_benched`, `overflow_unpriced`, `overflow_over_budget`, and
  `lanes_binding_wait` (Lanes 2.0 D4: a Lanes binding's own `capacity_wait`);
  upstream 400/403 responses do not increment local 429 counters.
- Fractional Codex resource percentages are accepted and rounded down into the
  existing integer display field; over-100 values clamp to 100. Thus 99.9%
  cannot become reset-redemption authority. A provider `limit_reached` signal
  is still required even at 100%. Exact credit decimal strings are unchanged
  (DEF-689). Weekly status identifies the window by its seven-day duration,
  including a weekly **primary** with no secondary. The deduplicated
  `codex_weekly` summary carries observation coverage and null unknown totals.

`/status` publishes resident plan observation/freshness, bounded serve/refusal
witnesses, model benches and account `effective_free`; `/ready` adds a
model-benched subscription count. Aggregate readiness has no requested model:
an available Codex admission lane can still have a particular model benched.
Consumers must inspect `model_cooldowns` for that model. Monitor rendering and
provider PlanHealth are distinct from this immediate dispatch evidence.

The [lane handoff](../handoffs/2026-09-05-inference-provider-architecture.md)
records verification and remaining cross-lane dependencies. Test fixtures are
reconstructed provider shapes or deliberately shaped boundary controls, not
new live-provider measurements. All new status fields are resident projections;
status polling performs no provider I/O.

Under the DEF-253 authority correction, this document describes the candidate
path composed over PR #106's merged main base at `f7cf2c46`, including the
PR's architecture and plan-authority corrections, current main's
Kimi/PlanHealth and local tool-registry foundations, this branch's fixed
Reserved Capacity path, and the non-actuating Milestone-B lifecycle. The
published GitHub release and canonical npm artifact are `v0.6.30` at
`8ed66356`; deployment is not attested here.
The current source candidate includes Kimi/PlanHealth, the completed
disabled-by-default tool-registry foundation, and Reserved V1 after that tag;
all are therefore absent from the published artifact. Reserved verification
receipts from the `252d1788` composition remain historical evidence; the
implementation receipt carried across this docs-only rebase is summarized with
the fixed booking path below.
The v2 plane observes only the adaptive subscription path and does not control
it; the **[OPERATOR-GATED]** fixed Reserved authority bypasses v2 entirely.

Under the 2026-08-15 durable-legacy decision, steps 3-7 remain owned by the
legacy actuator. Its `state-engine.sqlite` substrate absorbs the proven bounded
event/reducer/timer mechanisms; the optional v2 plane mirrors the lifecycle for
oracle/evidence purposes and never becomes a pre-dispatch owner. The path below
is the durable authority, not a temporary pre-cutover shape.

## Entry and client attachment

When the configured topology includes a Claude listener, Claude Code is
attached to the local Claude pool with both
`ANTHROPIC_BASE_URL=http://127.0.0.1:8082` and an install-derived local client
token stored as `ANTHROPIC_API_KEY`. The token is not Anthropic material; it
is local credential material that allows Claude to cross its own client-side
login gate so requests reach the pool even when its provider CLI session is
expired. `src/cli.rs` reconciles both user and managed Claude settings and
`cmd_doctor` verifies the effective file through redacted booleans.
The canonical daemon owns that mutation only while the Claude listener exists;
a Codex-only topology neither writes nor guards a dead Claude attachment.

Codex uses the managed `throttle-codex` provider and obtains its local token via
`throttle client-token codex`. Client tokens authenticate only to the local
proxy and are replaced before upstream dispatch.

Kimi Code uses the managed `throttle-kimi` Anthropic provider at
`http://127.0.0.1:8095`, authenticated with the install-derived Kimi local
token. Setup installs `k3`, `kimi-for-coding`, and
`kimi-for-coding-highspeed` aliases after a Kimi credential exists; doctor
proves the exact provider/token/model graph through `kimi-client-attachment`.
Throttle never imports Kimi Code's own credential or device id.

dsh (DeepSeek Harness, in-source and unpublished) attaches two ways.
Launch-scoped: `sessions start --deepseek` spawns `dsh` with
`DEEPSEEK_BASE_URL=http://127.0.0.1:8090`, the install-derived DeepSeek local
token in `DEEPSEEK_API_KEY` and `THROTTLE_DEEPSEEK_CLIENT_TOKEN`, and
`DSH_TELEMETRY_DISABLED=1`; dsh freezes its env at launch, so a running
session's route cannot be edited out from under it. Persistent: the opt-in
guardian repairs — never creates — the managed `llm-deepseek` section of
`$DSH_HOME/settings.yaml` (default `~/.dsh/settings.yaml`), which carries only
the local `baseURL` plus `apiKeyEnv: THROTTLE_DEEPSEEK_CLIENT_TOKEN` env
indirection, never a literal secret (`src/cli.rs:MANAGED_DEEPSEEK_PROVIDER`).
Doctor proves the route through `deepseek-client-attachment`;
URL-without-token fails. dsh has no resume CLI: `sessions resume --deepseek`
returns the typed `src/context/launch.rs:ResumeUnsupported` refusal rather
than a fake argv. On the wire the DeepSeek listener is a new OpenAI-compat
chat-completions passthrough dialect (`src/proxy.rs:DeepSeekDialect`) serving
`POST /chat/completions` (with the `/v1` alias), `GET /models`, and `/ready`,
authorized by `Authorization: Bearer` with the local token.

The Muse Code (`127.0.0.1:8097`) and Z.ai (`127.0.0.1:8098`) listener and
client-attachment contract is in
[`throttle-interfaces.md`](throttle-interfaces.md#muse-code-and-zai-listeners).

For upstream Kimi dispatch, one live credential snapshot supplies both bearer
and per-account device block; a refresh cannot pair a successor token with a
predecessor device generation. Device authorization, token poll/refresh, and
managed inference carry that block. OAuth `/usages` instead follows the
first-party bearer-plus-JSON-Accept shape with no device headers. Static Kimi
keys remain valid inference attachments but are not managed-usage authority.
Revoked-refresh recovery reads the typed OAuth `error=invalid_grant` code and
never promotes matching prose into quarantine authority.

The Milestone-B shadow lifecycle constructs its production identity only after
this local authentication gate has succeeded and a real generation request has
entered the parsed request pipeline. The local client bearer and the selected
upstream credential value never enter the lifecycle protocol;
`credential_generation` is non-secret metadata about the selected upstream
credential snapshot, not either credential itself.

The accepted local authority is fixed during dialect authentication: verified
grant scope, exact remote/managed credential digest, or explicit local-open
mode. Presented-but-rejected credential-shaped junk is not identity authority
and cannot split a retry admitted by a different exact valid credential. The
process-shared retry registry hashes that authority with pool, root, and real
Claude/Codex wire identity; the explicit native request kind is also part of the
key. It retains no body, turn-state, or credential bytes. The first accepted
receipt owns the complete bounded `WorkIntent`, and later joined receipts reuse
that exact metadata rather than recomputing lane, source/access class, deadline,
attempt budget, or body/model-derived quantities.

That lifecycle paragraph is Claude/Codex-only. Kimi is authenticated and served
by the legacy Anthropic-wire path, but `lifecycle_request_kind("kimi", ...)`
returns `None`; no Kimi intent, lease, or reconciler decision is minted. The
in-source DeepSeek pool is excluded the same way: its OpenAI-compat traffic
has no `lifecycle_request_kind` mapping and mints no intent, lease, or
reconciler decision.

## Non-booking subscription request path

1. The listener authenticates the local client token and parses the native
   Anthropic or OpenAI dialect.
2. Request metadata establishes pool, model family, flow/session, access class,
   source kind, retry identity and fair-queue bucket (per session under a
   `lanes/` trace, DEF-1560).
3. **[LEGACY-ACTUATING]** pool pressure, per-account AIMD/rate state, cooldown,
   provider billing/inference access, operator disables, affinity, and routing
   scores filter and order accounts. The one selector supports the six plans
   documented in
   [`../design/economic-routing-plans.md`](../design/economic-routing-plans.md);
   `maximus` remains the default and `optimal` is opt-in. The two production
   selector boundaries fold in the live admission view (recent-429, whole-slot
   concurrency headroom, RPM tokens) using their actual limiter authority:
   account-wide for Codex, model-family-scoped for Claude, and one
   provider-entitled account-wide lane for every Kimi model alias. Candidates
   with admission headroom rank strictly ahead of saturated ones; the plan's
   quota ordering applies unchanged within each partition (DEF-566). Soft
   affinity (the Claude sticky binding, recorded and slid on each served
   success, and Codex session affinity, keyed per model) yields to an idle
   sibling after `traffic_control.affinity_yield_ms` and rebinds there; the
   strict Codex turn contract never yields. Before any locally-minted pool-exhaustion 429 a
   last-resort sweep over provider truth gets the final word: it requires both
   a whole concurrency slot and an RPM token, atomically reserves that complete
   admission contract, prefers low-429-pressure lanes, falls through when a
   concurrent request wins a candidate, and carries the reservation into
   dispatch. Only a reservation-empty sweep may mint; every mint carries a
   typed reason on
   `/status.local_429_reasons` and `throttle_local_429_total`, and the
   `pool-honesty` doctor check certifies that surface (DEF-565, DEF-596).
4. The selected attachment supplies a live credential. Broker attachments bind
   credential, team UUID, and admitted actor atomically; local configuration is
   never allowed to invent authority.
5. The proxy replaces local auth with the selected upstream credential and
   forwards bytes in the provider's native protocol.
6. Before response streaming begins, retry/failover may select another eligible
   account. After streaming begins, the request stays bound to its account.
7. Terminal outcome, provider headers, usage, latency, spend, and retry facts
   update the durable actuator state and bounded request/event records.

Codex Responses can return HTTP 200 and then emit `response.failed`. The
source candidate retries a native subscription `POST /responses` only before
client commitment: HTTP 429/503/529, or a complete SSE startup-only failure
carrying a typed capacity code (`quota::FailureClass`, incl. 0.166.0 `rate_limit_exceeded`, `policy_capacity_unavailable`).
The two overload codes bench the physical account for the standard cooldown; a
backend-wide `server_error` is not an account-capacity signal, so it retries
without an account bench (avoiding all-cooling during a provider incident) and
is counted on the monitor Errors tab (DEF-700). At most two
retries use 1-second then 2-second backoff plus request-specific jitter, respect
`Retry-After`, and remain inside the original parking deadline and upstream
attempt ceiling. A runtime-wide semaphore admits at most 32 retry owners;
serving/account slots are released during the one-shot wait. Retry ownership
is released on completion or handler cancellation. The retry route uses only
subscriptions. Strict turns retain the selected account, including an unmapped
turn-state key; unbound requests may select an eligible sibling. A sole usable
account remains eligible after its cooldown.

For an unbound request, a provider `Retry-After` is local to the refused account:
when the parking budget or retry-waiter bound cannot admit a wait, the loop
rotates to an eligible sibling instead of letting a large hint strand the pool.
Strict requests honor the selected account's horizon (DEF-693). A Codex 429
hint up to 10 minutes (any form) floors the account bench (BEY-7181).

Codex account-health guards tell an account-specific capacity flag apart from
ordinary exhaustion. A per-account refusal ring records `{attempts, refusals}`
over a rolling hour; an account is `capacity_flagged` when its refusal rate is
at least 40%, at least twice the fleet's rate, and its 7-day utilization is below
85% — refused with headroom, far worse than its siblings. That relative arm
holds the verdict off during a fleet-wide incident, when the fleet rate is itself
high, so a provider outage never flags every account. A flagged account is
benched for five minutes through `extend_cooldown` so the router stops selecting
it, and the verdict surfaces as the canonical `PlanHealth::CapacityFlagged` state
in the monitor Accounts tab, the informational `codex-account-health` doctor
check, and `capacity_flagged`/`used_7d_pct` fields on every capacity-refusal log
line. No sub-100% quota gate is added: near-exhausted accounts are still drained
last by the utilization-weighted strategy but never force-excluded, preserving
prepaid capacity (DEF-709).

Inspection is bounded at 32 KiB, 5 seconds and 4,096 chunks. Any output/tool
activity, unknown or malformed event, conflicting terminal, truncated terminal,
read error or bound flushes the original stream without replay. An output-free
`error` event qualifies only with a capacity code; model, billing, policy and
unknown codes block replay and bench; an absent code defers (DEF-2109).
Requests with a hosted, unknown or malformed declaration in top-level `tools`
or `input[]` `additional_tools`/`tool_search_output` (BEY-7181), and bodies
over 16 MiB, never enter replay. The 30 s overload cooldown remains; strict recovery waits
allow up to 45 s inside the request deadline, longer ones return a bounded
refusal. Codex local 429s carry a typed `error.code` and the uncapped
horizon ([operations](throttle-operations.md#codex-local-429-kinds)). See
[the design receipt](../design/honest-capacity-and-affinity-yield.md#9-codex-capacity-retry-amendment-2026-09-05).

After client commitment, failure bytes remain transparent and are never
replayed. Only exact SSE `/response/error/code` or canonical buffered
`/error/code` values classify Codex failure; the two overload values cool the
physical account, while `server_error` contributes capacity evidence without an
account bench and unknown failure codes do not. Failures produce no successful
request/token or AIMD samples.
`response.completed` owns Codex account-success accounting even if transport
fails after that terminal; other dialects retain their clean-EOF boundary.
Buffered JSON semantic failures keep their existing pass-through behavior.
No retired observation or shadow writer is involved.

The implementation is concentrated in `src/proxy.rs`, with provider-specific
helpers under `src/provider/**`, candidate selection in `src/router.rs`, and
durable legacy state in `src/state.rs`.

Forwarding construction fails closed on timing configuration. Parsed server
config and `Forwarder::new` independently require nonzero connection and stream-
idle timeouts, so programmatic construction cannot turn every connection or body
read into an immediate timeout. Sticky TTL and credential-expiry-warning minute
values use checked conversion to their millisecond/second domains; overflow is a
startup error rather than a debug panic or release wrap (DEF-362).

## Pools and routing constraints

- Claude, Codex, and Kimi are independent legacy pools. Capacity is never added
  into one synthetic resource; reconciler paid budgets remain Claude/Codex-only.
- Codex eligibility is model-scoped while admission stays account-wide
  (DEF-627): every Codex candidate predicate goes through
  `src/proxy.rs:codex_lane_available`. A `model_refused` entitlement answer
  (the ChatGPT "model is not supported" body from a paid, healthy account; the
  GPT-6 Astra rollout shape) benches only `(account, model)` for
  `CODEX_MODEL_REFUSED_COOLDOWN_MS` (30 minutes) in the `model_cooldown_until_ms`
  bucket keyed by the exact model id, so the account keeps serving its other
  models and a new model's pool grows as rollout completes. An account-scoped
  verdict (`AccountRefused`, witness-bound) and a bare 403 keep account-wide
  cooldowns. When every paid, healthy account is benched for the requested
  model and `pools.codex.fallback_models` is set, the request is downgraded with
  a typed `codex model fallback` log line; otherwise the buffered upstream
  entitlement diagnostic is returned, not a local 429, and a later turn inside
  the bench gets a local 404 `model_not_found` (BEY-7181; operations doc). A
  strict turn binding never rotates or downgrades (DEF-529).
- The in-source DeepSeek pool is a fourth independent pool and the one
  budget-fenced paid lane: `pools.deepseek` with accounts refuses to load
  without an explicit `daily_budget_usd`, has no overflow companion, and admits
  on one account-wide `"other"` family (`DEEPSEEK_ADMISSION_FAMILY`) because the
  provider enforces concurrency, not RPM. Unpublished; real-spend arming is
  **[OPERATOR-GATED]** (O-DS).
- The branch-built Muse Code and Z.ai pools are two more independent
  subscription pools admitted on one account-wide `"other"` family like Kimi;
  overflow and a pool `daily_budget_usd` refuse at load. Their model namespace
  is the vendor's: `resolve_native_namespace_model` keeps a native id and maps
  a Claude id through `provider_tier_model` (Muse `opus` → `muse-wonder-1.0`,
  else `muse-spark-1.3`; Z.ai `haiku` → `glm-5.3-flash`, else `glm-5.3`). Z.ai
  windows come from the quota-limit poller (`src/provider/zai_usage.rs`),
  request-denominated, with no token-cap calibration; Muse has no meter and
  stays `Unknown` (DEF-2062).
- OAuth Kimi request windows are request counts, not tokens. They bypass
  token-cap calibration, and `parallel.limit` caps one shared admission lane
  per account. Explicit zero is a hard stop; the durable OAuth ceiling is
  restored before listener activation. Static-key window/concurrency evidence
  is Unknown and stale OAuth evidence is removed on credential transition.
- Account concurrency is physical-account scoped. Team authority does not create
  a second concurrency counter for the same subscription.
- Provider/service-tier affinity, warm starts, session joins, and model-family
  incident state are preserved through retries.
- Team attachments use OAuth broker leases only before T3. Static metered API
  keys remain outside team pools because they cannot satisfy the lease
  revocation clock.
- Pre-T3 `OverflowAuthority` binds only the paid companion after selection of a
  team-owned subscription account; no authenticated request-team grant filters
  the shared subscription candidate set. This is a bounded paid-authority
  safeguard, not a tenant firewall or multi-tenant gateway.
- Classifier traffic is advisory and isolated from interactive capacity and
  billing domains.

## Fixed reserved API booking path

**[OPERATOR-GATED]**

The source candidate adds an exclusive branch after local data-plane
authentication and exact body/model parsing but before sentinel, classifier,
shadow-intent, and every legacy admission/selection/fallback decision. The
branch exists only when `X-Throttle-Capacity-Booking` is present; a refusal on
that branch never falls through.

V1 accepts exactly:

| Listener/route | Fixed upstream pool/path |
| --- | --- |
| Claude `POST /v1/messages` | `reserved-anthropic-api` → Anthropic API `/v1/messages` |
| Codex `POST /backend-api/codex/responses` | `reserved-openai-api` → OpenAI API `/v1/responses` |

Kimi is deliberately absent from this table. An authenticated Kimi request
that carries the booking header remains on the exclusive booking branch and
returns typed `unsupported_route`; it cannot fall through to Kimi selection or
open either a Kimi or fixed-pool upstream attempt, and it mutates no Kimi
PlanHealth or fixed/legacy state (DEF-507). The in-source DeepSeek pool is
likewise absent: the forwarder's reserved seam refuses to promote DeepSeek
credentials into a reserved v1 provider (`src/forwarder.rs`), and the native
pool's money control stays its own config-level budget fence.

The request also carries a 16–128 visible-ASCII `Idempotency-Key` and exact RFC
9530 SHA-256 `Content-Digest`. The digest binds the byte-identical inbound body.
The final provider body enforces the configured output-token ceiling; a missing
provider-specific field is inserted, while zero or a larger value refuses.
One shared integer price table computes a hard microdollar hold from the final
model/body/output cap before the provider effect. Requested model identifiers
must equal both an exact configured allowlist entry and an exact priced alias;
prefix, substring, family, and future-lookalike matches never inherit a rate.
Configuration is therefore necessary authorization, not a pricing oracle.

Provider beta controls fail closed at the same pre-acquisition boundary.
Anthropic accepts only beta values that this price model explicitly represents;
local v1 currently models `prompt-caching-2024-07-31` through its cache-read and
cache-creation token classes. An unknown Anthropic beta, the 1M-context beta,
or any nonempty `openai-beta` value refuses before resource acquisition and
before an upstream socket can be opened.

The provider attempt sequence is:

1. verify booking, provider/route/model, epoch/generation, digest, money, slot,
   start, and idempotency;
2. atomically persist `ACQUIRED` and exact resource debits;
3. construct the provider request without network I/O;
4. persist `SUBMITTING` immediately before consuming the one-shot prepared
   request with `.send()`; and
5. settle definitive four-class terminal usage from a successful response, or
   retain the full hold as provisional when transport/usage evidence is
   incomplete or the provider response is non-success.

The fifth step does not use a cross-provider terminal heuristic. Anthropic SSE
counts only Messages start/delta events and requires `message_stop`; a
non-streaming Anthropic success requires top-level `type=message` plus valid
Anthropic usage. OpenAI Responses SSE ignores nonterminal usage and requires
complete usage on the same `response.completed` event; an ordinary JSON
response requires both `object=response` and `status=completed`. Foreign
terminal markers, foreign usage-shaped JSON, incomplete or unknown Responses
statuses, and a completed event without its own complete usage cannot authorize
an optimistic refund. Every non-success response terminalizes from status at
the header edge: it bypasses usage parsing, settles the full hold as
`non_success` provisional consumption, releases concurrency immediately, and
drops the untrusted body without reading it. A continuously trickling rejection
therefore cannot delay settlement or hold a slot.

Successful provider bodies remain byte-transparent after bounded settlement
inspection; they are trusted provider output, not local replay authority.
Replaying a dispatch key returns a conflict/status resource and increments no
provider attempt. There is no account selection, subscription credential,
legacy overflow budget, model fallback, retry, or reconciler input on this
path. A provider 429/outage is returned as a typed failure and remains possible:
the booking is local commitment, not provider headroom.

The upstream credential is borrowed from a zeroizing runtime object loaded once
from the schema-pinned reserved custody file (`reserved-credentials.json`,
written by `throttle setup`; DEF-504). `ANTHROPIC_API_KEY` remains the
local Claude-client token described above. Before a provider success is relayed
to the caller, reserved transport removes credential-shaped response-header
names and any header value containing either configured fixed key, including
the opposite provider's key on the selected provider's response, while
preserving safe provider metadata. The relay retains at most two Arc-owned
credentials for this scan and copies no raw key string. This stricter reverse
boundary is not applied to ordinary forwarding. Every relay still strips
standard `Trailer` and `Connection`-nominated hop fields.

Implementation proof carried across the docs-only PR #106 rebase over
`f7cf2c46` includes `verify.sh fast`; 43/43 `throttle-base`, 109/109
Reserved-focused library, 9/9 service, 11/11 proxy, and 1/1 monitor tests; all
six DEF-507 filters, DEF-500/DEF-502, no-SQLite source composition,
tool-gateway custody, and all five provider/bridge boundaries at 1/1; no-SQLite
library 3/3, no-SQLite router 1/1, and the gateway-only build; and the isolation,
I3, and shadow-purity
positive gates plus their exhaustive sabotage self-tests. The I3 self-test
observed all 17 planted violations fail. PR CI, heavy/nightly execution,
publication, rollout, live Doppler/provider operations, and human TUI/operator
review remain unclaimed.
Older `252d1788` and `8ed66356` results retain their historical labels.

## Paid overflow

**[LEGACY-ACTUATING]** paid overflow reserves a conservative integer-micro-dollar
amount before dispatch and reconciles it to actual usage at terminal. Unknown
prices fail closed, counted per model in `/status.overflow.unpriced_refusals`
(BEY-6298). A crash may retain a conservative charge; it must never silently
refill the current UTC day.

`claude-fable-5-1` is priced at $10 input, $0.25 cache-read, $12.50
five-minute and $20 one-hour cache-write, $50 output per MTok; every priced
Anthropic row has a one-hour write at 2x input, OpenAI rows none. Paid
overflow refuses an unknown TTL, or `1h` without that price, before any hold;
`1h` holds at its rate and settles from the provider's TTL split. A
`count_tokens` probe never uses the paid lane or a warm start
([detail](throttle-operations.md#paid-cache-ttl-and-token-counts)). Price
table: `throttle.api-pricing.2026-11.v2`.
The OpenAI arm prices `gpt-6-astra` (released 2026-09-03) at the published
$10/MTok input, $1 cache-read, $12.50 cache-write, and $50 output rates with
fast mode at 2x, and applies the provider's long-context tier — 2x input and
cache, 1.5x output for the whole request above 272,000 input tokens — from the
token count at both the pre-dispatch hold (the 4-bytes-per-token prompt
estimate, so a large body over-reserves) and settlement (DEF-685). `claude-haiku-5-5` likewise bills a whole request above
100K prompt tokens at its higher row (BEY-6298).
`gpt-5.6-sol` is on the flat $5/$15 GPT tier; `gpt-6.1-terra` (BEY-7181)
has the same tiers at $1/$0.05/$1.25/$5, `gpt-6-sol`/`gpt-6-luna` at
$2/$10, $0.1/$0.5 (BEY-7223).

**[LANDED-SHADOW]** (historical) v2 mirrored reserve/settle with non-fungible
domains and typed receipts as evidence, never the production biller.

For DEF-246 the retired reconciler kept an identity-only shadow companion
grant for real paid-overflow selections, stamped `Overflow`, creating no
capacity and claiming no actuation (historical).

## Provider 429 classification and cooldown

**[LEGACY-ACTUATING]** Anthropic 429 handling distinguishes three current
signals before writing the existing `(account, model-family)` cooldown:

- an ordinary response with no exhausted provider window is a burst; its
  `Retry-After` is clamped to a short 2–15 second bench plus bounded anti-herd
  jitter;
- an ordinary 5-hour or 7-day window is exhausted when it has a future reset
  and either the adapter-derived status is `exhausted`, or Anthropic's real
  production status is `rejected` with finite utilization at or above `1.0`.
  The later exhausted-window reset and `Retry-After` govern, with a five-minute
  floor and an eight-day safety ceiling; and
- a Fable request carrying the dedicated rejected
  `seven_day_overage_included`/`7d_oi` share envelope is exhausted even when the
  ordinary windows remain `allowed` or `allowed_warning`. It uses the later of
  the provider's `Retry-After` and `7d_oi` reset, bounded to one weekly window
  plus reset slop, and benches only the `fable` family.

The final case prevents a long provider share reset from being truncated to the
burst ceiling and repeatedly rediscovered across every account. It does not
disable the physical account, reduce the admission limit as a burst would, or
change paid-overflow eligibility and reservation. The structured cooling log
adds `fable_share_exhausted=true` for this classifier while preserving the
existing account, duration, and exhaustion fields. The behavior is implemented
by `src/proxy.rs:fable_share_exhausted_cooldown_ms`, first published in
v0.6.19, and pinned through the real serve loop by
`tests/serve_loop_characterization.rs:char_fable_share_exhaustion_honors_provider_reset_for_fable_only`.
DEF-132 remains mitigated until a live no-repeat/reset receipt exists.

**[LEGACY-ACTUATING]** Kimi has a separate body-based 429 discriminator grounded
in the first-party Kimi Code classifier. Structured
`exceeded_current_quota_error` or billing-specific fallback wording is durable
quota/balance exhaustion; generic pressure including `token quota per minute`
stays transient. Every Kimi 429 immediately wakes that account's usage actor;
only an OAuth credential performs `/usages` I/O. Durable exhaustion follows the provider/retry horizon without an AIMD
decrease; transient pressure takes the short burst cooldown and decreases the
one account-wide Kimi admission lane. The cooldown uses that same normalized
account-wide family, so a 429 routed through one client model alias blocks every
alias sharing the provider entitlement; Anthropic remains family-isolated. The
classification copy is bounded at 64 KiB. An oversized or unreadable body stays
unknown/transient rather than manufacturing durable quota evidence, while an
OAuth usage wake supplies the authoritative correction. Static-key evidence
remains Unknown rather than probing an unsupported authority.

The in-source DeepSeek pool carries the same discriminator shape:
`src/proxy.rs:is_deepseek_quota_exhausted_body` reads at most 64 KiB and
classifies durable exhaustion only from the measured insufficient-balance
QUOTA taxonomy; every other 429 stays transient, and an oversized or
unreadable body stays transient rather than manufacturing durable balance
evidence. Locally minted DeepSeek 429s carry `Retry-After` because dsh
honors it.

The branch-built Z.ai pool has a business-code discriminator
(`src/proxy.rs:zai_business_code`, `is_zai_quota_exhausted_body`, 64 KiB
bound). Codes 1113, 1308–1311, and 1313–1321 are durable; 1302, 1305, any
other code, and an unreadable or oversized body are transient. A durable code
takes no AIMD decrease and cools until the persisted polled reset of the window
the code names (`zai_spent_window_for_code`), else five minutes; every Z.ai 429
wakes the poller. The body shapes are READ from docs.z.ai and ZCode source, not
captured (DEF-2061). Every Muse Code 429 stays transient and honors
`Retry-After`; no durable classifier exists without a captured body.

`RateLimitInfo::is_exhausted_at` and `exhaustion_reset_at` are the single
ordinary-window authority used by the 429 classifier, routing snapshot,
availability, readiness, and status. A quota-bound account renders
`status="exhausted"`, `available=false`, and is absent from both free-capacity
counts. Pool readiness requires at least one subscription account with a
dispatchable family-qualified admission lane, or a credentialed paid lane below
the effective daily ceiling; an auth-failed overflow key cannot make the pool
green.

## Codex provider resources and reset recovery

**[LEGACY-ACTUATING]** `src/codex_resources.rs` groups OpenAI attachment aliases
by a redacted physical-credential fingerprint and inventories provider usage,
exact paid-credit decimals, earned reset credits, and authentication freshness.
Startup, any Codex 429, credential replacement, and the
jittered safety poll wake one single-flight reconciliation per physical
credential. Wakeups use a bounded, drained, deduplicated queue so a rejection
storm cannot create an unbounded provider-work backlog.

Only provider `limit_reached` together with a 100%-used binding window and an
available earned reset can create a new redemption intent. The UUID and optional
opaque credit id are synchronously durable before POST; transport/unknown
outcomes reuse that UUID after restart. `reset` and `already_redeemed` are
successful terminals, while `nothing_to_reset` and `no_credit` do not
manufacture recovery. Every terminal forces a complete provider refetch and
feeds the result through `StateStore::update_rate_limits` for every alias. A
successful non-exhausted refetch clears only the stale account-wide reset bench;
model-family and operator-owned blocks remain independent.

`401 token_invalidated` is persisted as `reauth_required`, not quota
exhaustion. A provider inventory can clear only a lifecycle-owned auth block;
it cannot re-enable an attachment that was already operator-disabled. Setting
`THROTTLE_CODEX_AUTO_RESET=0` suppresses new intents but leaves read-only
inventory and same-key completion of already-pending intents active.

## Anthropic billing and inference authorization

**[LEGACY-ACTUATING]** A native Anthropic account keeps OAuth authentication,
subscription billing, inference authorization, and quota in separate state.
Startup queries the OAuth profile and records `active`, `past_due`, `inactive`,
or explicit `unknown`. Profile success/error bodies and inference-probe 403
bodies share the provider-owned 1-MiB reader; overflow/read failure preserves
the HTTP status but confers no billing or organization-block authority. The
request path recognizes the typed provider code
`oauth_not_allowed_for_organization`; it never classifies from human message
text. That exact terminal durably removes the account without setting
`auth_failed`, `disabled`, quota exhaustion, or a cooldown. Generic 403 remains
the 30-minute negative control.

The two-minute lifecycle pass is the sole recurring recovery owner. A blocked
account uses persisted exponential backoff, must first report an active profile,
then must succeed on the minimal inference request. Past-due/inactive profiles
skip the inference probe. Health polling skips blocked accounts, and token
refresh cannot clear the block. Broker-leased credentials remain owned by the
broker lifecycle and are excluded from local profile/recovery actors. When no
compatible account has access, serving
returns HTTP 403 `permission_error`/`pool_access_blocked` with no `Retry-After`.
`/status` and `/ready` expose billing/organization counts separately from
exhaustion.

## Paid-lane cost settlement

**[LEGACY-ACTUATING]** Every metered attempt is priced on five token classes
(uncached input, cache read at 0.10x, five-minute cache write at 1.25x,
one-hour cache write at 2x, output). `pricing::TokenSpend` is the only shape
the cost functions accept, so no caller can omit a class;
`TokenSpend::uncached` is the explicit escape for rows predating the split.

The pre-dispatch hold and the settlement are deliberately asymmetric:

- the **hold** cannot know the cache split, so it prices the whole prompt at
  the request TTL's cache-write rate over `reservation_prompt_tokens(body_len)`
  (4 bytes/token); it may only over-reserve (A15), and one helper supplies the
  actuator and both lifecycle mirrors; and
- the **settlement** consumes one typed pricing decision. Anthropic cache
  omission is incomplete and retains the original hold. Native OpenAI reports
  a whole-prompt total: cache creation alone is provider-schema zero, while a
  valid matching `*_tokens_details.cached_tokens <= total` splits that total
  into exact uncached and cache-read classes. An absent cached-token detail
  keeps the total as `ConservativeWholePrompt`, exposes numeric cache-read zero
  for compatibility, and marks the typed class `Unreported` rather than an
  observed zero. A malformed, mismatched, or over-total detail keeps the same
  conservative total and compatibility zero but marks the typed class
  `Invalid`, so a consumer that misses completeness cannot double-count an
  impossible nested class (DEF-520). Generic compatible providers inherit
  neither OpenAI rule. Exact observation cost and
  lifecycle quota/money actuals require `PricingDecision::Exact` after a
  non-conservative booked settlement.

Cross-protocol response translation is presentation only. Before a provider
response is rewritten for the client, the bridge retains provider-native usage,
cache-detail validity, and served model as private completion evidence. The
completion tap uses that evidence for settlement, workload, and provenance while
the translated body separately owns downstream-delivery progress. A translator's
required compatibility zero, omitted cache field, or client-facing model label
can therefore never become provider money authority. Native output is marked
delivered only when both provider and translated streams reach clean EOF, or
when a partial translated acknowledgement carries the exact same output count;
a synthetic zero cannot acknowledge later nonzero provider usage. Provider-body
errors cross every streaming translator as errors and suppress synthetic
`[DONE]`/message-stop terminals, preserving failure rather than reporting a
clean 200 EOF.

**[LEGACY-ACTUATING]** Direct OpenAI Chat routing to a proprietary ChatGPT
account composes OpenAI-to-Anthropic-to-ChatGPT on the request and
ChatGPT-to-Anthropic-to-OpenAI on the response. The in-process OpenAI Chat
self-loopback keeps client,
internal-request, and selected-account wires distinct. The outer handler first
converts OpenAI Chat to the internal Anthropic shape. From there, an Anthropic
account request is passthrough, an OpenAI-compatible account request translates
Anthropic-to-OpenAI, and a proprietary ChatGPT account request translates
Anthropic-to-ChatGPT. Their successful responses respectively translate
Anthropic-to-OpenAI, remain byte passthrough, or compose
ChatGPT-to-Anthropic-to-OpenAI inside one response bridge. Only after the selected
bridge succeeds does the serve path mark the body as satisfying the external
client wire. Sentinel and classifier prologues return before that mark and retain
one outer Anthropic-to-OpenAI conversion. The composed case captures native
provider usage only once, before either presentation transform; it never treats
the intermediate Anthropic compatibility shape as accounting or delivery
authority (DEF-440, with accounting evidence retained under DEF-135).

The enforced daily cap is `ApiOverflowConfig::effective_daily_budget_usd()` =
`min(daily_budget_usd, emergency_ceiling_usd)`, checked both when the lane is
considered eligible and again inside the atomic reservation.
`emergency_ceiling_usd = 0` disables paid dispatch outright.
Readiness evaluates that same effective cap, so a pool with no subscription
capacity cannot advertise ready solely because a paid lane is configured but
disabled by the emergency ceiling.
`overflow.excluded_model_families` (empty by default) can keep a premium family
off the lane entirely, at the deliberate cost of an honest 429 for that family
once its subscription share is exhausted.

## Fleet event and telemetry seam

The serving path records only facts that still have live consumers: durable
state/state-engine updates, request logs and bounded Fleet event cursors,
provider cooldown/window evidence, paid settlement, completion telemetry, and
the optional Platform usage sink. `RequestLog::fleet_event_cursor` is additive;
old persisted rows decode as zero. A process-stable Fleet snapshot id qualifies
the monotonic cursor, so a cursor from a restarted runtime replays from the
bounded resident ring rather than masquerading as continuity.

No request constructs or sends a reconciler observation, lifecycle command,
plan/lease identity, or JSONL shadow record. Provider classification and client
delivery accounting remain because live cooldown, billing, and diagnostics
consume them.

## Historical observation seam — retired 2026-08-24

The remainder of this section documents the deleted shadow tap/lifecycle path
for provenance only. The next current section is `Failure contract`.

The request path emits bounded facts through non-blocking channels:

- terminal and workload observations to the shadow tap;
- canonical aggregate `WorkIntent` metadata under one 1 MiB permit spanning
  both forwarding queues;
- terminal observations under one 64 MiB permit spanning clone, writer
  serialization, and SQLite persistence — released at commit; the scheduler
  consumer resumes from a durable cursor via coalesced post-commit wakes
  (DEF-537);
- definitive SQLite/JSONL terminal tails under a separate pre-detach
  512-item/64 MiB owner with aggregate and per-sink loss/duplicate receipts;
- optional high-fidelity JSONL records when explicitly armed;
- attribution-stamped completion telemetry offered without per-event spawn to
  one daemon-owned 256-item/1-MiB relay actor; at most eight HTTP futures retain
  their item/byte permits through completion, while overload is counted and
  cannot delay the response;
- durable legacy state updates.

Milestone B's versioned, metadata-only lifecycle request/reply API at the
`shadow_tap` boundary (Claude `POST /v1/messages` and Codex
`POST /backend-api/codex/responses` only; probe routes emit terminal evidence
but never enqueue/reserve) is retired with the reconciler. Its retained rules:
serving timestamps are captured before any mirror task can wait, replay is
accepted only when `event.at_ms >= binding.reserved_ms`, every terminal closes
an acknowledged lease once and a late unacknowledged reserve is reclaimed
conservatively, `cost_micros` is an independent lane hold, and each explicit
paid `domain_debits` entry mutates its quota domain exactly once.

A 2xx response-translation failure and a non-streaming response-body read
failure are also definitive producer terminals. They emit bounded SQLite and,
when armed, JSONL tails with unknown usage, so a terminal-owned deferred exact-
Enqueue cleanup is polled instead of silently losing its lifecycle owner
(DEF-481). Neither path constructs a replacement Reserve or changes the client-
visible legacy decision.

Under DEF-248, the selection and both durable terminal sinks build their lane
from the same post-override/fallback routed model and speed flag. The original
client request remains a distinct identity field, and only provider-body
evidence may populate `served_model`; neither can silently choose a different
terminal family. Current producers also persist that exact routed model in the
SQLite and JSONL observation payloads. Old rows remain readable with absent
routed evidence and `Unknown` provenance, but cannot claim decision completeness;
shadow consumers use served-or-routed identity and never requested-model
fallback.

The cheaper-model fallback is OPT-IN (DEF-1219, policy 2026-09-25). A cross-tier
downgrade (opus→`claude-sonnet-4-6`, sonnet→`claude-haiku-4-5`) silently serves a
weaker model than the caller asked for, so it fires ONLY when a runtime override
or `[server].fallback_model` EXPLICITLY names a target. With neither set — the
default — an all-tier-cooling request falls through to the honest 429 +
Retry-After path below rather than a silent downgrade, so the client waits and
retries for the model it requested (there is no model-name auto default). When a
fallback IS configured, the same capability sanitizer that keeps the rewrite
legal also folds any mid-conversation `system` message — a `role:"system"` entry
inside `messages[]`, which Claude Code sends for Opus 4.8+ — into the top-level
`system` for a target that predates that shape (`claude-sonnet-4-6`,
`claude-haiku-4-5`), so the opt-in downgrade serves instead of returning
`400 role 'system' is not supported on this model` (DEF-1216). The instruction
content is preserved (appended after the existing system prompt); its
mid-conversation position is not.

With JSONL explicitly armed, authenticated rehearsal requires
exactly one SQLite and one JSONL offer for every upstream attempt and rejects a
missing sink, duplicate sink, or any typed loss. Since the sink receipts are
process-global, the proof also requires the independently summed process-wide
upstream delta to equal the selected-pool delta; cross-pool traffic is a failed
isolation receipt, not evidence that may compensate for a missing sink.
The process denominator is accepted only from the target daemon's exact
aggregate `${CONTROL_URL%/}/metrics` route; a pool-scoped endpoint is refused.

Enqueue registers durable intent metadata without consuming an attempt. Reserve
alone increments the attempt budget and persists schema-v35 lease-to-intent
ownership. Terminal completion and lifecycle expiry/restart derive the logical
owner from that receipt in the same transaction as settlement and exact receipt
release. Expiry returns the lease/intent disposition from that commit, fails
closed if the receipt points to a missing intent, and retention keeps a
terminalized intent while any receipt-linked sibling lease is unsettled.

A terminal observation whose reserve result is exactly `Refused` or
`MirrorLost` has no lease to settle, but it still owns bounded cleanup of its
retained lifecycle intent. That path accepts only a production-shaped
definitive `Success`, `ClientDisconnect`, or `PartialDelivery` completion with
matching protocol/root/request/intent/attempt/ordinal identity and with every
plan/lease/fence/reserved/dispatch-lease field absent. Provider rejection,
transport failure, timeout, and command-only `Expired`/`Shutdown` are
ineligible. It may close the shared intent
while a receipt-backed sibling attempt remains active; the sibling keeps exact
lease and terminal ownership. Durable `Committed` or transfer to bounded
`RetryOwned` releases the source receipt. `SourceMustRetain` keeps it
terminal-pending and non-reservable under level-triggered reoffer. No lease is
minted, reconstructed, or settled by this cleanup.

Reserve authority reads are fallible. `required_current_plan`,
`required_quota_domain_family`, `required_quota_domain_identity` for complete
cold-canary owner validation, and `required_work_intent_terminalized` preserve
ordinary absence or owner mismatch as the path's normal refusal, but map read or
decode uncertainty exactly to `LifecycleReserveRefusal::FailClosed` before any
lease or debit. Current-plan authority means the single latest row's exact resource
version, spec generation, immutable plan ID, decoded JSON identity, and live
finite wall expiry; an older ID's existence cannot authorize a dispatch.
Reserve takes the SQLite write lock before sampling that wall liveness and the
monotonic intent deadline, so a boundary crossed while waiting produces no
mutation. An acknowledged current-run lease renews every 60 seconds against its
five-minute TTL. Renewal uncertainty remains due and suppresses this process's
periodic TTL expiry only while that driver owns the attempt; timeout, shutdown,
and restart continue through their owner-gone reclamation paths.

**[LANDED-SHADOW]** DEF-447 handles the cold evidence cycle without inventing
normal capacity. When the exact live plan has no matching lane grant,
`DispatchKind::HalfOpenProbe` requires `source_kind = "default"`, zero
conservative cost, and zero lane budget. When a matching grant exists, zero
economics are not required; that default-source grant must itself be
`Subscription`/`Unknown`/normal `StartRate(0)`. Its refs name the exact account
once and either no companions (explicit account-only predecessor compatibility)
or one same-account Fable share/credit pair on a common W5h or W7d window whose
complete canonical registry identities match. A family-only match cannot supply
owner authority. Duplicate, missing-account, wrong-account, unregistered, paid,
classifier, emergency, and mismatched-window shapes refuse before mutation.
Either canary debits and later recycles one already-seeded account-concurrency
unit, leaves validated Fable companions untouched, and is bounded by the
ledger's single durable per-lane `ProbePermit`. Known-zero, absent-plan, and
expired-plan requests do not borrow this path. The plan's normal start rate
stays zero, and legacy serving proceeds independently.

The DEF-244/DEF-245 compatibility repair never collapses storage uncertainty
into an absent Fable rung, unknown account, or fresh paid day:
`required_current_plan` and `required_quota_domain_remaining` (Fable),
`required_quota_domain_kind` (after an ordinary concurrency refusal) and the
transaction-local `quota_domains` query in `rollover_dispatch_window_txn` run
before paid or Fable overflow, classifier money/RPM, or seeded-emergency
rollover/debit. Historical Manual-Swarm rows are decode-only. Only
authoritative absence keeps the path-specific fallback (one bounded cold probe
for a genuinely unknown account). A read/decode error is retryable fail-closed:
no lease or debit, the exact terminal kept in the bounded active owner for
housekeeping replay. Removed and explicit-zero future targets preserve the
same-window remainder and carry non-increasing zero authority for an unkeyed or
later window across typed reserve refusal; positive refills do not.
Emergency-ceiling authority and production seeding closed under DEF-173/R-017
(2026-08-16): `[server] fleet_emergency_ceiling_usd` seeds the shared aggregate
through the real startup projection.

Before a lifecycle binding resolves, billing evidence stays with the legacy
selection: subscription proves no money hold existed, while paid-overflow proves
the selected rung but not an exact reserve amount or domain. A receipt-backed
binding then overwrites both fields with exact authority. Its
`identity.billing` provenance is `lifecycle-reserve-binding/v1`: normal reserves
inherit the plan grant's rung, while a DEF-447 no-grant canary binds the narrowly
validated `Subscription` rung. The provenance names the committed binding, not
universal proof that a matching grant existed.

This lifecycle is mirror evidence, not permission. A missing plan, bounded
timeout, full/disconnected channel, invalid transition, or shadow ledger failure
is counted and the legacy attempt proceeds unchanged. A pending reserve is not
persisted as a covered terminal, and shadow evidence cannot claim the durable
lease preceded the real socket. The pre-existing
terminal-observation reconstruction remains a compatibility fallback for
attempt families that cannot yet carry the lifecycle join; it cannot satisfy
Milestone-B acceptance.

The aggregate-intent path has its own conserved counters rather than borrowing
the lifecycle-command denominator. Its byte permit includes fixed/container and
every owned string-capacity charge, remains live across the synchronous writer
and forwarded Tokio stages, and is released on host dequeue or any typed
queue/byte/disconnect loss. None of those outcomes changes the legacy request.
Authenticated release proof requires every intent field as a nonnegative
integer; `intent_attempted` must be nonzero and equal the scenario's independent
expected client-intent count, so an all-zero conserved transport cannot pass.

The tap-writer queue shared with aggregate intents and the separate observation
host-forward queue each hold at most 4,096 items; the writer batches at most 256.
Persistence and host forwarding are separate
post-writer conservation forks on authenticated status. The one 64 MiB permit is
not released at dequeue while a later fork still owns the observation.

Lifecycle drivers retain an independent 256-item/1 MiB budget. Terminal-emitter
futures must first acquire the separate 512-item/64 MiB terminal-tail owner;
item/byte pressure, the post-listener fence, and a duplicate offer to one sink
refuse before the future is built or spawned. Those refusals increment
aggregate and per-sink terminal-tail status and map one-for-one to
`detached_terminal_item_cap`, `detached_terminal_byte_cap`,
`detached_terminal_fenced`, or `detached_terminal_duplicate_offer` JSONL
exclusions. They remain evidence loss, never a serve refusal.

Channel pressure drops shadow evidence rather than blocking production. Prompt
bodies are not stored in the ledger. Sensitive headers are removed before
persistence. A status-0 record with a real terminal timestamp is a terminal
transport outcome, not an open request.

## Failure contract

- A missing or invalid attachment is rejected before an upstream socket opens.
- Broker denial fails closed and cannot use the grace cache; broker transport
  failure may use a still-valid encrypted lease within the bounded grace window.
- Exhausted accounts produce bounded waiting or an honest retryable response;
  they do not silently use an unowned account.
- The legacy daemon has no authenticated request-level team grant and therefore
  is not a tenant-isolated gateway. Team attribution partitions shadow state,
  and the paid-overflow guard refuses a differently owned metered companion
  after subscription selection; neither filters the shared subscription
  candidate market. Exact-team authentication-before-enumeration remains
  future CAP-J01/T3 authority.
- A shadow tap, recorder, projection, or reconciler failure must not change the
  serving decision.

See [`../design/request-pipeline.md`](../design/request-pipeline.md) and
[`../design/providers-pools-and-routing.md`](../design/providers-pools-and-routing.md)
for detailed contracts and acceptance criteria.
