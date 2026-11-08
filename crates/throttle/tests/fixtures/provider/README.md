# Provider fixture corpus (0.3.2-A)

Provenance-carrying provider response shapes, one envelope per fixture. The
compiled gate `src/provider/fixture_corpus.rs` (PR unit tier) enforces the
schema, the per-name drop-controls, and the impossible-shape boundary;
`tests/support/provider_fixtures.rs` is the integration-test loader.

**No fixture byte in this corpus was invented.** Every value is either a real
in-repo capture (`real-bytes` / `real-values`, with a `captured_at` receipt) or
a `reconstructed` shape copied from an existing in-repo literal or an upstream
source contract, self-declared via `derivation` and, where a live capture would
replace it, `needs_operator_capture: true`. Capturing real bytes requires the
operator (real credentials / the production daemon are AGENTS.md §7
operator-only), so reconstructed fixtures stay reconstructed until the operator
supplies a capture — they are never silently promoted.

## Envelope schema

- `provenance` (mandatory): `provider` (`anthropic` | `codex` | `deepseek`
  | `kimi` | `zai`), `fidelity`
  (`real-bytes` | `real-values` | `reconstructed` | `shaped`), `capture`
  (free-text receipt), `captured_at` (required for real fidelity),
  `derivation` + `needs_operator_capture: true` (required when
  reconstructed or shaped; `shaped` means synthesized to a source-pinned
  contract with no raw capture at all).
- `kind`: `headers` | `body` | `sse`.
- `headers` entries carry `role: "parsed"` (must be individually load-bearing
  in a production parser — the drop-control gate proves it) or
  `role: "transport"` (carried but not read by a provider-module parser; a
  `note` says who does read it, if anyone). Since SEC-01 (subscription
  economics wave E1) the observable parse includes the record's
  `RateLimitInfo::raw` sample, so a header the parser captures only as raw
  evidence — the allowlisted Anthropic unified names
  (`ratelimit::ANTHROPIC_RAW_HEADERS`), every Codex `x-codex-*` meter — is
  `parsed`.
- `body_file` / `sse_file`: sidecar carrying exact raw bytes (envelopes stay
  JSON; raw captures stay byte-identical). Every sidecar must be referenced by
  exactly one envelope.
- `gate.now_ms`: fixed wall sample the gate parses at (determinism only).
- `impossible: true`: only under `impossible/` — permanent negative controls
  proving the banned names stay inert in every production parser.

## Real captures that exist (reusable now)

| Fixture | Fidelity | Receipt |
|---|---|---|
| `anthropic/unified-200-allowed.json` | real-values | 2026-07-26 operator live corpus (names parser-pinned, values from the live daemon's 32-account state; raw bytes unretained) |
| `kimi/usages-2026-07-29.json` | real-bytes | verbatim `GET /coding/v1/usages` body, 2026-07-29 |
| `anthropic/oauth-usage-200.json` | real-values | one `GET /api/oauth/usage` body for a Claude Max account, 2026-10-22 (values verbatim, re-indented; no account identifier) |
| `kimi/transport-omission-headers.json` | real-values | measured 200 header-name inventory, 2026-07-29 (values unretained) |

OAuth error bodies in `crates/throttle-providers/src/oauth/kimi.rs` are
real-bytes captures that remain in-place (that crate is outside this corpus).

## Needs operator capture (never invent; each row names the reconstructed stand-in it would replace)

| # | Provider | Capture needed | Replaces |
|---|---|---|---|
| 1 | Codex | raw 429 with `x-codex-rate-limit-reached-type` + `x-codex-{primary,secondary}-{used-percent,window-minutes,reset-at}` | `codex/headers-*.json` |
| 2 | Codex | raw `codex.rate_limits` SSE bytes (incl. Pro weekly-primary / `secondary: null`) | `codex/sse-rate-limits-*.json` |
| 3 | Codex | raw resource-poll inventory JSON (`UsagePayload` incl. `rate_limit_reset_credits`) | `codex/resource-poll-exhausted.json` |
| 4 | Codex | raw HTTP-200 `response.failed` SSE (`server_is_overloaded`, `slow_down`) | `codex/sse-response-failed-*.json` |
| 5 | Codex | omitted-usage vs explicit-zero-usage terminals | `codex/sse-usage-omitted.json`, `anthropic/sse-usage-zero.json` |
| 6 | Anthropic | raw unified header bytes on a 200 and a 429 | value-upgrade of `unified-200-allowed.json`; `unified-429-rejected.json` |
| 7 | Anthropic | a real Fable-share rejection (windowless `-status`, `-7d_oi-*`, `-fallback-percentage`, `-overage-disabled-reason`) | `anthropic/fable-share-rejection.json` |
| 8 | Anthropic | confirmation whether windowless `anthropic-ratelimit-unified-reset` is ever sent (read only by the substring `raw_reset_hint`, src/proxy.rs) | unverified; flagged, not banned |
| 9 | Kimi | a second `/usages` epoch (reset-crossing pair) | none yet (window-roll coverage gap) |
| 10 | Kimi | the non-OAuth credential-shape response (OAuth-only boundary proof) | none yet |
| 11 | Codex | raw header bytes for a fractional or over-100 used-percent and for a declared window that is neither 5h nor 7d (e.g. 1440 minutes) | `codex/reconstructed-fractional-overfull-headers.json`, `codex/reconstructed-1440-minute-window-headers.json` |
| 12 | Kimi | a real `/usages` body with `used > limit` or a `limits[]` window other than 300 minutes | `kimi/reconstructed-overfull-nonstandard-limit.json` |
| 13 | Z.ai | raw 429 bodies for 1308 (5h usage limit), 1302 (request rate) and 1310 (weekly) on the Anthropic wire, and 1113 on the OpenAI wire; whether the Anthropic body carries the code as `error.type` or `error.code` | `zai/429-*.json` |
| 14 | Z.ai | a raw `GET /api/monitor/usage/quota/limit` body for a personal GLM Coding Plan key (and a team-plan `CREDIT_LIMIT` one), plus the HTTP-200 error envelope for a bad key | `zai/quota-limit-success.json`, `zai/quota-limit-200-error-envelope.json`, `zai/reconstructed-quota-limit-reordered-overfull.json` |

## SEC-01 raw-evidence reconstructions (wave E1)

Reconstructed stand-ins for the raw-meter shapes the SEC-01 capture must
preserve before enforcement normalization (Q01). Each self-declares its
`derivation` and `needs_operator_capture: true` (pinned by
`fixture_corpus::tests::sec01_reconstructed_envelopes_declare_derivation_and_operator_capture`)
and is named by stem in its consuming test. They prove the parsers keep the
evidence in process; no fixture here proves a live provider sends the shape,
and nothing delivers an observation off the edge until wave E2.

| Fixture | Shape | Consumed by |
|---|---|---|
| `codex/reconstructed-fractional-overfull-headers.json` | `123.4` primary and `42.5` secondary used-percent | `provider::ratelimit::tests::q01_codex_header_raw_keeps_fractional_overfull_percent_and_declared_minutes` |
| `codex/reconstructed-1440-minute-window-headers.json` | one declared 1440-minute window with a reset beyond it | the same test |
| `kimi/reconstructed-overfull-nonstandard-limit.json` | weekly `used 150 > limit 100`; a 1-minute `limits[]` window at `12 > 10` ahead of the 300-minute one | `provider::kimi_usage::tests::q01_kimi_raw_keeps_strings_level_and_every_limit_window` |

## Z.ai stand-ins (plan D11/D12)

No Z.ai bytes exist in-repo. Every fixture under `zai/` is `shaped` (or, for
the structural edge cases, `reconstructed`) from the business-code table at
docs.z.ai/api-reference/api-code and the zai-org/ZCode client source
(`failure-provider-business-codes.ts`, `provider-finish-business-error.ts`,
`bigmodelUsageQuotaProvider.ts`, `bigmodelUsageQuotaMapper.ts`,
`codingPlanQuotaPresentation.ts`), and keeps asking for an operator capture
(rows 13 and 14 above). Pinned by
`fixture_corpus::tests::zai_envelopes_are_declared_stand_ins_citing_their_contract`.

| Fixture | Shape | Consumed by |
|---|---|---|
| `zai/429-1308-usage-limit-anthropic.json` | Anthropic `error.type: "1308"` (durable, 5h) | `proxy::tests::zai_quota_classifier_reads_the_business_code_from_every_shaped_wire_form`, `proxy::tests::zai_429_business_code_drives_durable_and_transient_cooldowns` |
| `zai/429-1302-rate-limit-anthropic.json` | Anthropic `error.type: "1302"` (transient) | the same two tests |
| `zai/429-1113-insufficient-balance-openai.json` | OpenAI `error.code: "1113"` (durable) | `proxy::tests::zai_quota_classifier_reads_the_business_code_from_every_shaped_wire_form` |
| `zai/429-1310-bracketed-message.json` | no typed field; `error.message` starts `[1310][...]` (durable, weekly) | the same test |
| `zai/quota-limit-success.json` | `{code:200,success:true,data}` with 5h + weekly `TOKENS_LIMIT` and a `TIME_LIMIT` entry; `nextResetTime` in ms | `provider::zai_usage::tests` (mapping, ms→s, actor) |
| `zai/quota-limit-200-error-envelope.json` | HTTP-200 `{code:1001,success:false}` | `provider::zai_usage::tests::a_200_error_envelope_publishes_nothing`, the actor test |
| `zai/reconstructed-quota-limit-reordered-overfull.json` | reordered limits, `CREDIT_LIMIT` 130% beside `TOKENS_LIMIT` 60%, weekly `currentValue/usage`, a non-window `unit 3, number 1` | `provider::zai_usage::tests` (structural match, clamp, higher utilization) |
