# Frozen model metadata

`metadata.json` is immutable, non-executable fallback and exact-ID lookup data
for the model-catalog implementation. It is **not** account entitlement,
availability, routing, default-model selection, pricing, or budget authority.
It neither imports an installed OpenCode catalog nor downloads runtime updates.
Unknown or incomplete records must not acquire guessed limits or tool support.

## Public snapshot and provenance

- Source: <https://models.dev/api.json>, full resolved provider-model JSON;
  inherited `base_model` values are already resolved. No raw provider TOML was
  treated as a complete model record.
- Retrieval completed **2026-10-16T17:41:27.939854Z** (local saved-file timestamp);
  the response's HTTP `Date` was `Fri, 16 Oct 2026 17:41:27 GMT`.
- Source size: **5,750,851 bytes**. Source SHA-256 / root `revision`:
  `51bcb50c9758a0544e0c20177844e59ce7b4e145e267b83d9ba85226a9ee9a4a`.
- The dynamic endpoint changed after an earlier research fetch. This projection
  uses the new byte pin above, not that earlier snapshot or its source claim.
  Repository HEAD was independently observed as
  [`1234cc191fee0e32b5bf0a864af4ac8060d50207`](https://github.com/anomalyco/models.dev/commit/1234cc191fee0e32b5bf0a864af4ac8060d50207)
  (commit timestamp `2026-10-16T17:26:17Z`). **That does not establish the API
  deployment's Git revision. No immutable Git revision is asserted for these API
  bytes.** The API hash, not a presumed repository/deployment correspondence,
  pins this dataset.
- Maintained exact-metadata projection: **586 records, 135,084 bytes**, SHA-256
  `c2915870c755a7d4901636f3831ac4aecb2e9f3dc88eb9c0e3f34a78b1a86dd8`.
  BEY-7887 adds the two supplemental Claude 5.2 records qualified below to
  `6009167bf5d2179ab709f2b3a38ea0f5734c9f9a6e551b09d07508d18c5d2155`
  (584 records, 134,630 bytes).
  That 584-record predecessor superseded `aa682d93…` (582 records, 134,170 bytes) only by adding the
  two supplemental GPT-6.1 Terra records qualified below (BEY-7181), which
  supersedes `841d0b02…` only for the seven native context/input ceilings
  qualified below, and supersedes the resulting `ae81c224…` (580 records,
  133,742 bytes) only by additionally adding the two `zai` surface records
  qualified below; record membership is otherwise unchanged and every other
  field remains unchanged.
  Records are sorted by `(surface, id)`, one compact record per line.
  Active fallback membership is separately qualified below; metadata presence
  alone is not proof of a compatible generation endpoint or active model.

### Surface mapping and counts

Source namespaces are bound explicitly to `Provider` facts in
`src/provider/data.rs`; no unknown-provider parser fallback or model-prefix
guessing is used. Legacy logical provider IDs retain the actual listener name.
Anthropic API and subscription attachments share `claude`; the supplemental
`openai-api` surface is deliberately distinct from native `codex`.

| Surface | Logical `provider_id` | models.dev provider | Scanned | Included | Explicit `tools=false` |
| --- | --- | --- | ---: | ---: | ---: |
| `claude` | `anthropic` | `anthropic` | 19 | 19 | 0 |
| `codex` | `openai` | `openai`, joined to native Codex IDs below | 15 | 14 | 0 |
| `deepseek` | `deepseek` | `deepseek` | 4 | 2 | 0 |
| `fireworks` | `fireworks` | `fireworks-ai` | 23 | 23 | 0 |
| `gemini` | `gemini` | `google` | 40 | 29 | 7 |
| `groq` | `groq` | `groq` | 16 | 12 | 5 |
| `kimi` | `kimi` | `kimi-code-plan-cn` | 4 | 4 | 0 |
| `mistral` | `mistral` | `mistral` | 42 | 16 | 0 |
| `ollama` | `ollama` | `ollama-cloud` | 26 | 26 | 0 |
| `openai-api` | `openai` | `openai` | 54 | 35 | 0 |
| `openrouter` | `openrouter` | `openrouter` | 386 | 386 | 71 |
| `together` | `together` | `togetherai` | 29 | 18 | 1 |
| `zai` | `zai-coding-plan` | `zai-coding-plan` | 7 | 2 | 0 |
| **Total across surfaces** | | | **665** | **586** | **84** |

The scanned total counts 647 provider records plus 14 native Codex candidates
from the 2026-10-16 snapshot, plus the two supplemental GPT-6.1 Terra records
(one `codex`, one `openai-api`) qualified under "Supplemental GPT-6.1 Terra
records" below; the same OpenAI model can legitimately have different
native/API surface facts. The two supplemental Claude 5.2 records below add
two to both the scanned and included totals (BEY-7887).
`local` has no bound public provider namespace: an arbitrary local server does
not inherit Ollama Cloud, LM Studio, or any other hosted inventory. No record is
invented for an absent default ID.

### Exact projection/filter

For each explicitly mapped provider, inspect the **exact** provider key and
model ID from the complete API JSON. Apply these ordered filters:

1. Exclude explicit inactive metadata: `status` or string `lifecycle` equal to
   `deprecated`, `obsolete`, `obsoleted`, or `retired`; also explicit
   `lifecycle.retired=true`, `retired=true`, or `obsoleted=true`. Retain alpha/beta
   records if otherwise valid. Do not infer retirement from dates, age, a newer
   sibling, or absence from an unrelated provider's namespace.
2. Exclude specialized non-generation `type` values. Missing type is **not**
   affirmative evidence of generation: the six exact embedding records below
   are also rejected by a separate source-attributed semantic guard, even though
   this API snapshot labels their modalities as text and supplies positive
   output numbers. Require the record's `id` to equal its provider-map key.
   Model IDs are non-whitespace, at most 256 UTF-8 bytes, and contain neither
   Unicode control characters nor `#`. Names are non-whitespace, control-free,
   and at most 256 UTF-8 bytes. Surface/provider IDs use 1..128 ASCII
   alphanumeric/dot/underscore/dash bytes.
3. Require explicit boolean `tool_call`, `limit.context`, `limit.output`, and
   `modalities.input`/`modalities.output`. Missing required facts cause a skip,
   never a default. `tool_call=false` remains `capabilities.tools=false`.
   Experimental/parallel-tool flags and sanitizer permissiveness are not tools
   evidence.
4. Require distinct, nonempty modality lists drawn only from
   `text/image/audio/video/pdf`, containing `text` on **both** input and output.
   Preserve every supported modality; normalize their order to
   `text,image,audio,video,pdf`.
5. Require context/output and any present input limit to be positive integers
   no larger than `9,007,199,254,740,991`; output/input cannot exceed context.
   A present invalid optional input is not silently discarded.
6. Copy only `surface`, `provider_id`, exact `id`, `name`, `limits`, and
   `capabilities`. No provider endpoint, auth/env/header, executable package,
   price, or credential fields are copied. Refuse duplicate `(surface,id)`
   identities or duplicate JSON keys instead of accepting last-writer wins.
   Sort records by `(surface,id)`; bound the file at 16,384 records / 8 MiB.
   The separate control-response bound is enforced by the backend, not here.

Mutually exclusive observed skips, in that order:

| Surface | Explicit inactive | Semantic non-generator | No text input and output | Invalid limits | No exact registry record |
| --- | ---: | ---: | ---: | ---: | ---: |
| `codex` | 0 | 0 | 0 | 0 | 1 |
| `deepseek` | 2 | 0 | 0 | 0 | 0 |
| `gemini` | 1 | 2 | 8 | 0 | 0 |
| `groq` | 0 | 0 | 4 | 0 | 0 |
| `mistral` | 22 | 1 | 2 | 1 | 0 |
| `openai-api` | 12 | 3 | 1 | 3 | 0 |
| `together` | 11 | 0 | 0 | 0 | 0 |
| **Total** | **48** | **6** | **15** | **4** | **1** |

All other surfaces have zero skips. Missing required fields, specialized types,
invalid identities/names, and invalid modality lists each caused **zero** skips
in this snapshot. The four invalid-limit records are
`mistral/ministral-3b-2512` and OpenAI's `chatgpt-image-latest`,
`gpt-image-1-mini`, `gpt-image-1.5`; their invalid limits are not repaired.

## Independent task, endpoint and lifecycle qualification

The original shape-only projection admitted six embeddings. That was wrong:
positive limits plus text modalities can describe an embedding endpoint, not a
chat/Responses generator. The exact semantic rejection set is:

- `gemini/gemini-embedding-001`, `gemini/gemini-embedding-2` —
  [Google `embedContent` vector models](https://ai.google.dev/gemini-api/docs/embeddings#model-versions).
- `mistral/mistral-embed` — [Mistral embeddings endpoint](https://docs.mistral.ai/resources/cookbooks/mistral-embeddings-embeddings#mistral-embeddings-api).
- `openai-api/text-embedding-3-large`, `text-embedding-3-small`,
  `text-embedding-ada-002` — [OpenAI embedding-model table](https://developers.openai.com/api/docs/guides/embeddings#embedding-models).

`metadata.rs` independently rejects reinserting any of these exact pairs, even
with valid generation-shaped fields. This is not a prefix filter or rejection
of `tools=false`: genuine false-tool generators remain. Groq explicitly serves
both Prompt Guard 2 [22M](https://console.groq.com/docs/model/meta-llama/llama-prompt-guard-2-22m)
and [86M](https://console.groq.com/docs/model/meta-llama/llama-prompt-guard-2-86m)
through Chat Completions with text `message.content`; they are specialized, not
general-purpose assistants, but their endpoint is valid.

Lookup metadata and **active fallback membership** are separate. The following
exact records remain available for metadata lookup but never seed automatic
membership or turn an ID-only inventory into a usable model on that surface:

| Surface | Exact IDs | Qualification |
| --- | --- | --- |
| native `codex` | `gpt-5.4`, `gpt-5.4-mini` | [Retired from ChatGPT-authenticated Codex, 2026-08-31](https://developers.openai.com/codex/models#deprecated-codex-models); public API support is not retired |
| native `codex` | `gpt-5.5` | [Retired from ChatGPT-authenticated Codex, 2026-10-14 19:00 UTC](https://developers.openai.com/codex/models#gpt-55-retirement) |
| native `codex` | `gpt-5.2` | [Explicitly deprecated in ChatGPT-authenticated Codex](https://developers.openai.com/codex/models#deprecated-codex-models); retirement date not established |
| `codex`, `openai-api` | `gpt-daybreak-blue-latest`, `gpt-daybreak-red-latest` | Official [Blue](https://developers.openai.com/api/docs/models/gpt-daybreak-blue-latest) and [Red](https://developers.openai.com/api/docs/models/gpt-daybreak-red-latest) pages explicitly deprecate the aliases, though Responses support remains listed |
| `openai-api` | `gpt-realtime-2.1` | [Realtime endpoint only; Responses/Chat unsupported](https://developers.openai.com/api/docs/models/gpt-realtime-2.1#endpoints) |
| `openai-api` | `gpt-5.3-codex-spark` | Public API Responses support is unqualified (model page 404); [native retirement](https://developers.openai.com/codex/models#deprecated-codex-models) does not establish a public API endpoint |

The `claude` surface has one further, price-based membership qualification.
Its pool's paid API overflow refuses any id without an exact strict price row
(`pricing::strict_api_price_rates_at`), so an advertised unpriced Claude id
fails exactly when the subscription pool cools (DEF-1216/DEF-1380 class).
Automatic `claude` membership, fallback and discovered alike, therefore also
requires that price row. At this pin one of the 17 lookup records lacks one:
the dated `claude-opus-4-5-20251101` (only the undated `claude-opus-4-5` is
priced; DEF-2099). It keeps its lookup metadata; explicit
`[[model_catalog.models]]` declarations are not filtered. No rate is invented to
readmit an id: a reviewed, sourced price row in `src/pricing.rs` readmits it
with no metadata change. `claude-haiku-5-5` was readmitted that way on
2026-10-25 from Anthropic's published pricing page (BEY-6298; the rows and the
fetched URLs are recorded beside `CLAUDE_HAIKU_5_5_RATES`). The gate's policy
marker participates in the membership-policy digest below.

**Bundle price gate (BEY-6298).** Membership filtering alone is silent: a new
unpriced id simply drops out of automatic membership, or, on a surface with no
membership price filter, is advertised and then refused by the paid lane. The
test
`metadata::tests::every_paid_overflow_surface_id_has_a_strict_price_row_or_a_reviewed_known_unpriced_entry`
therefore requires every bundled id on the three paid-overflow surfaces
(`PAID_OVERFLOW_SURFACES`: `claude`, `codex` and `openai-api`; automatic
exclusions aside) to have an exact strict price row or a reviewed
`KNOWN_UNPRICED_IDS` entry citing the Linear issue (`BEY-<n>`) that owns pricing
or retiring the id. `openai-api` is in
the gate because the Codex pool's OpenAI API account is an ordinary inventory
source: without a complete live inventory, its `fallback("openai-api")` rows
are projected as automatic `codex` listener rows with no price filter, and every
dispatch to that account reserves paid overflow budget, so an unpriced id there
is refused with the typed `overflow_unpriced` 429. The gate fails on a new
unpriced id, on a stale entry (now priced, no longer bundled, already excluded,
duplicated or on a foreign surface), on an entry without a well-formed
`BEY-<n>` key and a reason (a frozen-ledger `DEF-` id included), and on any
automatic exclusion on `claude`;
`paid_overflow_price_gate_reports_every_planted_violation` plants each
violation in an in-memory copy. The gate does not read `docs/defect-ledger.md`:
that ledger is a frozen historical record since 2026-10-25 and an issue's state
lives in Linear, so the gate checks the key's shape, not the issue's state. The
reviewed entries at this pin cite BEY-6298: the dated Opus
snapshot above; three active native Codex ids with
no sourced OpenAI API price row (`gpt-5.6-luna`, `gpt-5.6-terra`,
`gpt-6.1-sol`); and the 19 unpriced active
`openai-api` ids (`gpt-4.1`, `gpt-4.1-mini`, `gpt-4o-2024-08-06`,
`gpt-4o-2024-11-20`, `gpt-5-mini`, `gpt-5-nano`, `gpt-5-pro`, `gpt-5.1`,
`gpt-5.2`, `gpt-5.2-pro`, `gpt-5.3-codex`, `gpt-5.4-mini`, `gpt-5.4-nano`,
`gpt-5.4-pro`, `gpt-5.5-pro`, `gpt-5.6` and the same three Luna/Terra/Sol ids).
`gpt-6-sol` and `gpt-6-luna` carried BEY-7223 entries on both surfaces while
the Codex paid lane priced every request at `fast = false`: the pinned Codex
0.166.0 bundle sets their `default_service_tier` to `priority` (Fast, billed
at 2x), so a Standard row would have under-settled their default traffic by
half. BEY-7223 now prices the forwarded `service_tier` (`priority` at 2x every
class), so both are priced from OpenAI's model pages (fetched 2026-11-03) in
`src/pricing.rs`, as `gpt-6.1-terra` is, and need no entry.
A second gate, also in this module's tests, enumerates every priced `codex`
and `openai-api` id in the bundle and requires it to be an OpenAI row
(`pricing::is_openai_price_row`) whose `service_tier: "priority"` row is
exactly 2x its Standard row. Its in-memory self-test plants a new row with no
priority arm and proves the gate reports it (BEY-7223).
At runtime each such refusal is counted per model
(`/status.overflow.unpriced_refusals`, BEY-6298); these 20 distinct ids always
keep their own label.

This yields **8 active native Codex fallback IDs**, **31 public API Responses
fallback IDs** and **16 active Claude fallback IDs**, not all 14/35/17 exact
lookup records (GPT-6.1 Terra is the eighth native and 31st API id, BEY-7181). Each of the 30 API IDs has a
documented Responses endpoint at `https://developers.openai.com/api/docs/models/<id>`;
dated GPT-4o IDs inherit the explicitly listed [GPT-4o snapshots](https://developers.openai.com/api/docs/models/gpt-4o#snapshots),
and `gpt-5.6` is the documented [Sol alias](https://developers.openai.com/api/docs/models/gpt-5.6-sol).
The qualification-policy digest participates in pool scope so a corrected
retirement rule cannot be defeated by a client's missing-row preservation.
The native `codex` probe itself is opt-in (`codex_native_inventory = true`,
default `false`, 2026-10-19); by default the 8 active native Codex fallback
IDs are the `codex` surface's automatic membership, and the opt-in flag is
part of the source scope so a probe-observed cache never projects while off.
No removal is inferred merely from absence in a newer bundle or model age.

## Native field-specific evidence

### Native Codex discovery client profile (2026-10-17)

Discovery uses the source-qualified read-only **0.163.0** client profile, not
the separate CLI launch floor. OpenAI's [stable release manifest](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/Cargo.toml#L161-L162)
and [models query builder](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/codex-api/src/endpoint/models.rs#L33-L45)
qualify `client_version=0.163.0`; discovery sends the coherent
`codex_cli_rs/0.163.0` User-Agent and `originator: codex_cli_rs`. No beta header
or native credential owner is invented.

The current bundle above gives the three GPT-5.6 entries minimum client
**0.144.0**, Astra/Sol 6.1 **0.153.0**, and GPT-6 Sol/Luna **0.155.0**.
The predecessor discovery literal **0.140.0** was below all seven. The auxiliary
`codex-auto-review` instead has minimum **0.98.0** and hidden visibility; it still
has no qualified output/tool metadata here and is not manufactured into a
conversational model.

Native inventory scope includes the discovery profile. OpenAI's own
[cache reader binds client version](https://github.com/openai/codex/blob/0df4aa67781ae45a3c97befa4db48b734afe46d9/codex-rs/models-manager/src/manager.rs#L749-L755).
Old query-scoped membership cannot disable the current profile, while negative
principal quarantine remains held pending real binding validation. Other
providers' scopes and same-profile complete-empty semantics are unchanged.
See the [repair/actual-catalog receipt](../../docs/artifacts/2026-10-17-codex-discovery-profile.md).

### Codex supported ceiling is not its CLI default or public API maximum

Native lookup candidates come only from first-party bundled
`codex-rs/models-manager/models.json`, joined to exact complete `openai` registry
records. The newer bundle wins for IDs present in both bundles:

| Bundle | Immutable first-party URL | File SHA-256 |
| --- | --- | --- |
| Pinned 0.166.0 bundle (GPT-6.1 Terra only) | [OpenAI Codex `6ff1e1ca3b30fc8b914720681fcf5fe62e95f856`](https://github.com/openai/codex/blob/6ff1e1ca3b30fc8b914720681fcf5fe62e95f856/codex-rs/models-manager/models.json) (rust-v0.166.0) | `1384625c0b6b3e67d3c60da29becea2b017f2c283fc1e2d05b8edafb4698eb10` |
| Current research bundle | [OpenAI Codex `0df4aa67781ae45a3c97befa4db48b734afe46d9`](https://github.com/openai/codex/blob/0df4aa67781ae45a3c97befa4db48b734afe46d9/codex-rs/models-manager/models.json) | `943ca7fe1d19ed019054158303f0dbbd80b3bef43b3aa425a71aa7cb3fb52c2b` |
| Earlier pinned bundle | [OpenAI Codex `22781d40019779abc158723f2387cc6bce22a7ce`](https://github.com/openai/codex/blob/22781d40019779abc158723f2387cc6bce22a7ce/codex-rs/models-manager/models.json) | `dcab00231a5178a9c84b7aef4cc06a1e1359e37ee0dd7e69d5822c4b1de723b1` |

The earlier bundle supplies `gpt-5.2`, `gpt-5.4`, and `gpt-5.4-mini`, whose exact
current registry records remain valid; the newer bundle supplies the other ten
snapshot IDs, and the pinned 0.166.0 bundle supplies only the supplemental
GPT-6.1 Terra record (below). The seven current native GPT records now use the narrower of the
registry's context and native **`max_context_window`** (872,000), not the smaller
CLI default `context_window` (272,000). First-party
[`with_config_overrides`](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/models-manager/src/model_info.rs#L19-L31)
allows raising the active budget up to that maximum; its
[bundled-model test](https://github.com/openai/codex/blob/83086188ae0614bd882818ff1aa23f3194962012/codex-rs/models-manager/src/manager_tests.rs#L772-L793)
requests 1,000,000 and expects 872,000. The stable 0.163.0 bundle and the current
research bundle above are byte-identical (472,072 bytes, SHA `943ca7fe…`).
Other retired native lookup records keep their earlier qualified values; this
does not extrapolate a larger ceiling to every GPT or revive membership.

Any registry input limit is narrowed to the selected context. Native `input_modalities` replace
public API input modalities; output limit, tools boolean, name and output
modalities still come from the exact registry record.

| Native model IDs | Catalog context | Native input modalities |
| --- | ---: | --- |
| `gpt-5.2`, `gpt-5.4`, `gpt-5.4-mini`, `gpt-5.5` | 272,000 each | text, image |
| `gpt-5.6-luna`, `gpt-5.6-sol`, `gpt-5.6-terra` | 872,000 each | text, image |
| `gpt-6-astra`, `gpt-6-luna`, `gpt-6-sol`, `gpt-6.1-sol` | 872,000 each | text, image |
| `gpt-6.1-terra` (supplemental, 0.166.0 bundle) | 872,000 | text, image |
| `gpt-daybreak-blue-latest` | 272,000 | text, image |
| `gpt-daybreak-red-latest` | 372,000 | text, image |

For example, retired native `gpt-5.4` retains its 272,000 lookup context; current
`gpt-6.1-sol` advertises its supported 872,000 ceiling automatically. Its default
Codex CLI budget is still 272,000. The supplemental `openai-api` records
retain their public registry context of 1,050,000 and PDF input capability.
These are different surfaces, not contradictory limits for one surface.
Historical bundle membership does not establish current callability; active
fallback uses the independent serving-surface/lifecycle qualification above.

Live native discovery validates both positive safe fields, selects a valid
maximum when supplied, and otherwise respects the reported default. An invalid
maximum or one below the default refuses the refresh; explicit generic limits
and cross-account minima still constrain it. Neither the maximum nor tool-output
`truncation_policy.limit` invents an output budget. Do not add output tokens to
872,000 or copy the public API's 1,050,000 to manufacture a native total.
There is no inferred long-context beta header or request-body switch.

This metadata-only correction changes no source scope/query profile or cache
schema. Old normalized 272,000 cache rows stay conservatively small through
outages until accepted fresh evidence replaces them. Complete-empty/removals,
principal quarantine and unrelated sources retain their validity. A scope bump
would incorrectly discard membership authority just to increase a limit.
See [the context repair receipt](../../docs/artifacts/2026-10-17-native-supported-context.md).

**Gap:** both native bundles name `codex-auto-review`, but the current exact
`openai` registry has no matching record. Its output/tools facts are unknown,
so it is omitted. No alias, neighboring model, or parallel-tool boolean fills
that gap. Public-API-only models without native first-party evidence are not
native Codex fallback entries.

### Supplemental GPT-6.1 Terra records (BEY-7181, 2026-11-03)

`gpt-6.1-terra` is absent from the 2026-10-16 API snapshot and from both
earlier native bundles; models.dev added it on 2026-10-26 and Codex
rust-v0.166.0 bundles it. Two exact records are added beside the frozen
projection, each from immutable sources, with no other record changed:

- `openai-api/gpt-6.1-terra`: the models.dev repository record at
  [`f290f5f68cd5592b3f77d7a359fc20ce4148e5e4`](https://github.com/anomalyco/models.dev/blob/f290f5f68cd5592b3f77d7a359fc20ce4148e5e4/models/openai/gpt-6.1-terra.toml)
  (blob `62354651294b910c3fd962a329d267b76d680378`, its only change as of
  2026-11-03; the `providers/openai/models/gpt-6.1-terra.toml` binding is
  blob `bf0a20a2960e48797a232fbec9572b8b4711595a`): name `GPT-6.1 Terra`,
  context 1,050,000, input 922,000, output 128,000, tools supported, input
  text/image/PDF, output text. These are the same field rules as the snapshot
  records (`tool_call`, modalities normalized to `text,image,pdf`).
  OpenAI's [model page](https://developers.openai.com/api/docs/models/gpt-6.1-terra),
  fetched 2026-11-03, agrees on the context, input and output limits, text and
  image input, and Responses support.
- `codex/gpt-6.1-terra`: the pinned 0.166.0 bundle row (`context_window`
  500,000, `max_context_window` 872,000, `input_modalities` text/image,
  `visibility: list`, minimal client 0.153.0) joined to that record under the
  native-ceiling rule above: context `min(1,050,000, 872,000)` = 872,000, input
  narrowed to 872,000, native input modalities, registry output/tools/name.
  `with_config_overrides` still clamps a raised budget to `max_context_window`
  at that pin (`codex-rs/models-manager/src/model_info.rs`).

Terra is priced from its OpenAI page ($1 input, $0.05 cached input, $1.25
cache write, $5 output per MTok; 2x Fast; 2x input/cache and 1.5x output for a
whole request above 272K input tokens), so both records are automatic members
and need no `KNOWN_UNPRICED_IDS` entry. Tests:
`metadata::tests::gpt_6_1_terra_is_a_priced_automatic_native_and_public_row`
and `pricing::tests::gpt_6_1_terra_row_is_exact_four_class_with_fast_and_long_context_tiers`.

### Pinned hidden native models (BEY-7181)

The pinned 0.166.0 bundle marks `gpt-daybreak-blue-latest`,
`gpt-daybreak-red-latest` and `codex-auto-review` `visibility: "hide"`. The two
Daybreak ids keep exact lookup metadata at their bundle default
`context_window` (272,000 and 372,000; they are not native-ceiling records, so
neither the bundle's 872,000 Blue maximum nor the public 1,050,000 applies)
and are automatic exclusions; `codex-auto-review` has no complete registry
record and stays absent. `metadata::tests::pinned_hidden_codex_models_keep_lookup_metadata_and_never_enter_membership`
fails if a hidden id loses its metadata or its exclusion, independently of the
Daybreak deprecation that excludes them today. The native `/models` route
returns the upstream catalog bytes, including each `visibility`, unchanged
(`src/codex_models_cache.rs`).

### Claude, Kimi Coding, and DeepSeek

- Native Z.ai publishes exactly the two ids Throttle's native `zai` pool
  serves, `glm-5.3` and `glm-5.3-flash` (see `native_pool_model_catalog` in
  `src/proxy.rs`, the pool's static `/v1/models` list), each with registry
  context **1,000,000**, output **131,072**, and explicit tools support;
  `glm-5.3` accepts text, and `glm-5.3-flash` accepts text/image/video/pdf.
  The other five models in the scanned `zai-coding-plan` namespace —
  `glm-4.7`, `glm-5-turbo`, `glm-5.2`, `glm-5.2-highspeed`, and
  `glm-5.3-highspeed` — are excluded by this pool-servability qualification,
  not by the ordered filters above and not by the skip table: they are
  unproven servable through the pool's Anthropic-messages endpoint, so no
  lookup record is manufactured for an id the pool cannot serve. The two
  values come from the same pinned 2026-10-16 snapshot: in the models.dev
  repository, `providers/zai-coding-plan/models/glm-5.3.toml` (blob
  `5de1e188…`) and `providers/zai-coding-plan/models/glm-5.3-flash.toml`
  (blob `24bbe264…`), with canonical models `models/zhipuai/glm-5.3.toml`
  (blob `e8c11c17…`) and `models/zhipuai/glm-5.3-flash.toml` (blob
  `6f713eea…`); their last-change commits are dated 2026-08-14, 2026-08-26,
  and 2026-09-24, all before the retrieval, so the source files were
  byte-stable at the pin. Modality claims follow the source records: the
  flash model's image/video/pdf inputs are upstream model capabilities and
  the pool's Messages wire may not carry all of them; consistent with the
  disclaimer above, metadata presence is not endpoint proof.
- Claude includes all **17** snapshot records plus the **2** supplements below
  for exact lookup, including
  the current Sonnet and Opus families (`claude-sonnet-5-5`, `claude-opus-5-5`),
  instead of guessing one default from the existing provider's default-model
  setting. Automatic membership is the **18** of them with a strict API price
  row; see the price qualification above.
- Native Kimi uses only the `kimi-code-plan-cn` coding namespace, matching the
  existing Kimi provider target. It never borrows generic Moonshot API maxima.
  Its full resolved records are:

  | Exact ID | Context | Output | Input |
  | --- | ---: | ---: | --- |
  | `kimi-for-coding` | 1,048,576 | 32,768 | text, image, video |
  | `kimi-for-coding-highspeed` | 262,144 | 32,768 | text, image, video |
  | `k3` | 1,048,576 | 131,072 | text, image, video |
  | `k3-256k` | 262,144 | 131,072 | text, image |

  All four records explicitly support tools and text output. The backend must
  still filter IDs against the unchanged resolver for **every** configured Kimi
  account: the ordinary default is a fixed point, not permission to advertise
  the other aliases or create per-model identity mappings.
- Native DeepSeek includes only `deepseek-flash` and `deepseek-v4-pro`, each
  with registry context **1,000,000**, output **393,216**, and explicit tools
  support. Flash accepts text/image; Pro accepts text. The registry explicitly
  deprecates the older `deepseek-v4-flash` and `deepseek-v4-flash-vision-exp`
  records, so they are excluded. Retired `deepseek-chat`/`deepseek-reasoner` are
  absent and are not reintroduced. This changes neither actual provider
  defaults nor pricing. Other providers' exact namespaces are not globally
  retired just because an ID resembles a retired native model.

### Supplemental Claude 5.2 records (BEY-7887, 2026-11-10)

`claude-fable-5-2` and `claude-mythos-5-2` supplement the October snapshot;
its source `revision` remains the original API hash. The Fable record is
ported from #1038, with the corresponding Mythos record under BEY-7887:
1,000,000 context, 128,000 output, tools, text/image/PDF input and text output.
Fable's [model reference](https://platform.claude.com/docs/en/models/fable-5-2/overview)
is the source for these 5.2 metadata values; reusing them for Mythos is INFERRED.
The price and caps decisions are documented in
[request and routing](../../docs/architecture/throttle-request-and-routing.md).
These two priced records raise Claude exact lookup from 17 to 19 and automatic
membership to 18; the unpriced dated Opus 4.5 record stays lookup-only.

## Read-only validation

The stdlib-only script below reads the projection and retained public files; it
does not fetch, write, compile, run services, or inspect credentials. Supply the
API bytes with the SHA above, the two native bundles in current/earlier order,
and the pinned 0.166.0 bundle that qualifies the two supplemental GPT-6.1 Terra
records (whose sources are not in the API snapshot; their exact values are
fixed in `SUPPLEMENTAL`), alongside the two Claude 5.2 supplements above.
It checks snapshot fields against their exact sources, supplemental records
against their stated qualifications, complete eligible membership,
all 84 explicit false-tool records, bounds, native overrides, order independence,
and byte-repeatable serialization. Fifteen in-memory negative controls must
fail; no compiled source or on-disk fixture is sabotaged. These checks are data
evidence, not backend integration, publication, or live-provider proof.

```sh
python3 - src/model_catalog/metadata.json /path/to/api.json \
  /path/to/current-codex-models.json /path/to/earlier-codex-models.json \
  /path/to/codex-0.166.0-models.json <<'PY'
"""Read-only validation of the frozen data against retained public source bytes."""

from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys
import unicodedata

API_SHA = '51bcb50c9758a0544e0c20177844e59ce7b4e145e267b83d9ba85226a9ee9a4a'
CURRENT_SHA = '943ca7fe1d19ed019054158303f0dbbd80b3bef43b3aa425a71aa7cb3fb52c2b'
EARLIER_SHA = 'dcab00231a5178a9c84b7aef4cc06a1e1359e37ee0dd7e69d5822c4b1de723b1'
PINNED_SHA = '1384625c0b6b3e67d3c60da29becea2b017f2c283fc1e2d05b8edafb4698eb10'
# BEY-7181: records absent from the 2026-10-16 API snapshot, added from the
# models.dev record at f290f5f6 (blob 62354651) and the pinned 0.166.0 bundle.
SUPPLEMENTAL = {
    # BEY-7887: maintained Claude 5.2 supplements, qualified above.
    ('claude', 'claude-fable-5-2'): {
        'surface': 'claude', 'provider_id': 'anthropic', 'id': 'claude-fable-5-2',
        'name': 'Claude Fable 5.2', 'limits': {'context': 1000000, 'output': 128000},
        'capabilities': {'tools': True, 'input': ['text', 'image', 'pdf'], 'output': ['text']}},
    ('claude', 'claude-mythos-5-2'): {
        'surface': 'claude', 'provider_id': 'anthropic', 'id': 'claude-mythos-5-2',
        'name': 'Claude Mythos 5.2', 'limits': {'context': 1000000, 'output': 128000},
        'capabilities': {'tools': True, 'input': ['text', 'image', 'pdf'], 'output': ['text']}},
    ('codex', 'gpt-6.1-terra'): {
        'surface': 'codex', 'provider_id': 'openai', 'id': 'gpt-6.1-terra', 'name': 'GPT-6.1 Terra',
        'limits': {'context': 872000, 'output': 128000, 'input': 872000},
        'capabilities': {'tools': True, 'input': ['text', 'image'], 'output': ['text']}},
    ('openai-api', 'gpt-6.1-terra'): {
        'surface': 'openai-api', 'provider_id': 'openai', 'id': 'gpt-6.1-terra', 'name': 'GPT-6.1 Terra',
        'limits': {'context': 1050000, 'output': 128000, 'input': 922000},
        'capabilities': {'tools': True, 'input': ['text', 'image', 'pdf'], 'output': ['text']}},
}
SAFE = 9_007_199_254_740_991
MODES = ('text', 'image', 'audio', 'video', 'pdf')
SOURCES = {
    'claude': ('anthropic', 'anthropic'), 'deepseek': ('deepseek', 'deepseek'),
    'fireworks': ('fireworks', 'fireworks-ai'), 'gemini': ('gemini', 'google'),
    'groq': ('groq', 'groq'), 'kimi': ('kimi', 'kimi-code-plan-cn'),
    'mistral': ('mistral', 'mistral'), 'ollama': ('ollama', 'ollama-cloud'),
    'openai-api': ('openai', 'openai'), 'openrouter': ('openrouter', 'openrouter'),
    'together': ('together', 'togetherai'), 'zai': ('zai-coding-plan', 'zai-coding-plan'),
}
COUNTS = {'claude': 19, 'codex': 14, 'deepseek': 2, 'fireworks': 23,
           'gemini': 29, 'groq': 12, 'kimi': 4, 'mistral': 16, 'ollama': 26,
           'openai-api': 35, 'openrouter': 386, 'together': 18, 'zai': 2}
# The native zai pool serves only these two ids (its static /v1/models list);
# the other five zai-coding-plan snapshot models are excluded by pool
# servability, not by the ordered filters.
ZAI_SERVED = {'glm-5.3', 'glm-5.3-flash'}
NON_GENERATIVE = {('gemini', 'gemini-embedding-001'), ('gemini', 'gemini-embedding-2'),
                  ('mistral', 'mistral-embed'), ('openai-api', 'text-embedding-3-large'),
                  ('openai-api', 'text-embedding-3-small'), ('openai-api', 'text-embedding-ada-002')}
NATIVE_CEILINGS = {'gpt-5.6-luna', 'gpt-5.6-sol', 'gpt-5.6-terra', 'gpt-6-astra',
                   'gpt-6-luna', 'gpt-6-sol', 'gpt-6.1-sol'}


def unique_object(pairs):
    obj = {}
    for k, v in pairs:
        assert k not in obj, ('duplicate JSON key', k)
        obj[k] = v
    return obj


def load(path, sha=None):
    raw = Path(path).read_bytes()
    assert len(raw) <= 8 * 1024 * 1024
    if sha:
        assert hashlib.sha256(raw).hexdigest() == sha
    return json.loads(raw, object_pairs_hook=unique_object), raw


def clean(s, maximum):
    return (type(s) is str and bool(s.strip()) and len(s.encode()) <= maximum
            and not any(unicodedata.category(c) == 'Cc' for c in s))


def positive(n):
    return type(n) is int and 1 <= n <= SAFE


def valid_modes(v):
    return (type(v) is list and 1 <= len(v) <= 5
            and all(type(x) is str and x in MODES for x in v)
            and len(set(v)) == len(v))


def eligible(key, m):
    life = m.get('lifecycle')
    dead = ('deprecated', 'obsolete', 'obsoleted', 'retired')
    if (m.get('status') in dead or life in dead
            or isinstance(life, dict) and life.get('retired') is True
            or m.get('retired') is True or m.get('obsoleted') is True):
        return False
    if (m.get('type') not in (None, 'text', 'text-generation')
            or m.get('id') != key or not clean(key, 256) or '#' in key
            or not clean(m.get('name'), 256) or type(m.get('tool_call')) is not bool):
        return False
    lim, modes = m.get('limit'), m.get('modalities')
    return (type(lim) is dict and positive(lim.get('context'))
            and positive(lim.get('output')) and lim['output'] <= lim['context']
            and ('input' not in lim or positive(lim['input']) and lim['input'] <= lim['context'])
            and type(modes) is dict and all(valid_modes(modes.get(k))
            and 'text' in modes[k] for k in ('input', 'output')))


def expected_rows(api, native):
    rows = []
    for surface, (provider, source) in {**SOURCES, 'codex': ('openai', 'openai')}.items():
        assert api[source]['id'] == source
        for key, m in api[source]['models'].items():
            if ((surface, key) in NON_GENERATIVE or not eligible(key, m)
                    or surface == 'codex' and key not in native
                    or surface == 'zai' and key not in ZAI_SERVED):
                continue
            limits = {k: m['limit'][k] for k in ('context', 'output', 'input') if k in m['limit']}
            input_modes = m['modalities']['input']
            if surface == 'codex':
                n = native[key]
                assert positive(n['context_window']) and valid_modes(n['input_modalities'])
                window = n['max_context_window'] if key in NATIVE_CEILINGS else n['context_window']
                assert positive(window) and window >= n['context_window']
                limits['context'] = min(limits['context'], window)
                if 'input' in limits:
                    limits['input'] = min(limits['input'], limits['context'])
                input_modes = n['input_modalities']
            rows.append({'surface': surface, 'provider_id': provider, 'id': key, 'name': m['name'],
                         'limits': limits, 'capabilities': {'tools': m['tool_call'],
                         'input': sorted(input_modes, key=MODES.index),
                         'output': sorted(m['modalities']['output'], key=MODES.index)}})
    return sorted(rows, key=lambda r: (r['surface'], r['id']))


def validate(catalog, api, native, pinned):
    assert set(catalog) == {'schema', 'revision', 'retrieved_at', 'source_url', 'models'}
    assert catalog['schema'] == 'throttle.model-metadata.v1'
    assert catalog['revision'] == API_SHA
    assert catalog['retrieved_at'] == '2026-10-16'
    assert catalog['source_url'] == 'https://models.dev/api.json'
    rows = catalog['models']
    assert type(rows) is list and 0 < len(rows) <= 16384
    assert len(rows) == 586 and Counter(r['surface'] for r in rows) == COUNTS
    keys = [(r['surface'], r['id']) for r in rows]
    assert keys == sorted(keys) == sorted(sorted(keys)) and len(keys) == len(set(keys))
    for r in rows:
        assert set(r) == {'surface', 'provider_id', 'id', 'name', 'limits', 'capabilities'}
        for k in ('surface', 'provider_id'):
            assert re.fullmatch(r'[A-Za-z0-9._-]{1,128}', r[k])
        assert clean(r['id'], 256) and '#' not in r['id'] and clean(r['name'], 256)
        lim, caps = r['limits'], r['capabilities']
        assert {'context', 'output'} <= set(lim) <= {'context', 'output', 'input'}
        assert all(positive(v) for v in lim.values())
        assert lim['output'] <= lim['context'] and lim.get('input', 1) <= lim['context']
        assert set(caps) == {'tools', 'input', 'output'} and type(caps['tools']) is bool
        for k in ('input', 'output'):
            assert valid_modes(caps[k]) and 'text' in caps[k]
            assert caps[k] == sorted(caps[k], key=MODES.index)
    supplemental = [r for r in rows if (r['surface'], r['id']) in SUPPLEMENTAL]
    assert [(r['surface'], r['id']) for r in supplemental] == sorted(SUPPLEMENTAL)
    for r in supplemental:
        assert r == SUPPLEMENTAL[r['surface'], r['id']], 'supplemental record mismatch'
    terra, public = pinned['gpt-6.1-terra'], SUPPLEMENTAL['openai-api', 'gpt-6.1-terra']['limits']
    assert (terra['context_window'], terra['max_context_window'], terra['input_modalities'],
            terra['visibility']) == (500000, 872000, ['text', 'image'], 'list')
    ceiling = min(public['context'], terra['max_context_window'])
    assert SUPPLEMENTAL['codex', 'gpt-6.1-terra']['limits'] == {
        'context': ceiling, 'output': public['output'], 'input': min(public['input'], ceiling)}
    for slug in ('gpt-daybreak-blue-latest', 'gpt-daybreak-red-latest', 'codex-auto-review'):
        assert pinned[slug]['visibility'] == 'hide'
    expected = expected_rows(api, native)
    snapshot = [r for r in rows if (r['surface'], r['id']) not in SUPPLEMENTAL]
    assert snapshot == expected, 'source projection mismatch'
    assert {(r['surface'], r['id']) for r in rows if r['capabilities']['tools'] is False} == {
        (r['surface'], r['id']) for r in expected if r['capabilities']['tools'] is False}
    assert sum(r['capabilities']['tools'] is False for r in rows) == 84
    by_key = {(r['surface'], r['id']): r for r in rows}
    for key in ('gpt-5.4', 'gpt-6.1-sol'):
        assert by_key['codex', key]['limits']['context'] == (872000 if key in NATIVE_CEILINGS else 272000)
        assert by_key['codex', key]['capabilities']['input'] == ['text', 'image']
        assert by_key['openai-api', key]['limits']['context'] == 1050000
    assert by_key['kimi', 'kimi-for-coding']['limits'] == {'context': 1048576, 'output': 32768}
    assert by_key['kimi', 'kimi-for-coding']['capabilities']['input'] == ['text', 'image', 'video']
    assert {r['id'] for r in rows if r['surface'] == 'deepseek'} == {'deepseek-flash', 'deepseek-v4-pro'}
    assert ('codex', 'codex-auto-review') not in by_key


def main():
    catalog, raw = load(sys.argv[1])
    api, _ = load(sys.argv[2], API_SHA)
    current, _ = load(sys.argv[3], CURRENT_SHA)
    earlier, _ = load(sys.argv[4], EARLIER_SHA)
    pinned_bundle, _ = load(sys.argv[5], PINNED_SHA)
    pinned = {m['slug']: m for m in pinned_bundle['models']}
    assert len(pinned) == len(pinned_bundle['models'])
    native = {}
    for source in (earlier, current):
        keys = [m['slug'] for m in source['models']]
        assert len(keys) == len(set(keys))
        native.update({m['slug']: m for m in source['models']})
    validate(catalog, api, native, pinned)
    # Prove order independence and canonical, repeatable one-record-per-line serialization.
    reversed_api = {k: {**v, 'models': dict(reversed(list(v['models'].items())))}
                    for k, v in reversed(list(api.items()))}
    assert expected_rows(api, native) == expected_rows(reversed_api, native)
    head = ('schema', 'revision', 'retrieved_at', 'source_url')
    lines = ['{'] + ['  ' + json.dumps(k) + ': ' + json.dumps(catalog[k]) + ',' for k in head]
    lines += ['  "models": ['] + ['    ' + json.dumps(r, ensure_ascii=False, separators=(',', ':'))
              + (',' if i + 1 < len(catalog['models']) else '') for i, r in enumerate(catalog['models'])]
    encoded = ('\n'.join(lines + ['  ]', '}']) + '\n').encode()
    assert encoded == raw and len(raw) == 135084
    sabotages = [
        ('duplicate identity', lambda c: c['models'].__setitem__(1, deepcopy(c['models'][0]))),
        ('unsorted rows', lambda c: c['models'].reverse()),
        ('missing tools', lambda c: c['models'][0]['capabilities'].pop('tools')),
        ('false tools promoted', lambda c: next(r for r in c['models'] if not r['capabilities']['tools'])['capabilities'].__setitem__('tools', True)),
        ('invalid provider ID', lambda c: c['models'][0].__setitem__('provider_id', 'not/a/provider')),
        ('invalid model ID', lambda c: c['models'][0].__setitem__('id', 'bad#selector')),
        ('model byte overflow', lambda c: c['models'][0].__setitem__('id', 'é' * 129)),
        ('control in model ID', lambda c: c['models'][0].__setitem__('id', 'bad\x7fselector')),
        ('unsafe integer', lambda c: c['models'][0]['limits'].__setitem__('context', SAFE + 1)),
        ('zero output', lambda c: c['models'][0]['limits'].__setitem__('output', 0)),
        ('wrong native Codex context', lambda c: next(r for r in c['models'] if r['surface'] == 'codex')['limits'].__setitem__('context', 1050000)),
        ('wrong supplemental Terra context', lambda c: next(r for r in c['models'] if r['surface'] == 'codex' and r['id'] == 'gpt-6.1-terra')['limits'].__setitem__('context', 1050000)),
        ('wrong native Kimi output', lambda c: next(r for r in c['models'] if r['surface'] == 'kimi' and r['id'] == 'kimi-for-coding')['limits'].__setitem__('output', 131072)),
        ('executable field', lambda c: c['models'][0].__setitem__('npm', '@untrusted/package')),
    ]
    for label, sabotage in sabotages:
        broken = deepcopy(catalog)
        sabotage(broken)
        try:
            validate(broken, api, native, pinned)
        except (AssertionError, KeyError):
            continue
        raise AssertionError('detector missed ' + label)
    try:
        json.loads('{"id":"a","id":"b"}', object_pairs_hook=unique_object)
    except AssertionError:
        pass
    else:
        raise AssertionError('detector missed duplicate JSON field')
    print('PASS: 586 rows (582 snapshot + 4 supplemental), 13 surfaces, 84 explicit tools=false, stated snapshot/supplemental provenance')
    print('PASS: identity/shape/limit bounds, repeated serialization/sort, 15 isolated sabotages')
    print('metadata.json SHA256:', hashlib.sha256(raw).hexdigest())


if __name__ == '__main__':
    main()

PY
```

## Controls provenance (BEY-7585)

Since BEY-7522 wave 1 PR 2b, every `claude`-pool Messages row whose request
model resolves to a row of the Claude capability table
(`hv_inference::catalog::anthropic_caps`, re-exported as
`throttle::model_caps`) carries a catalogue entry, the hv-contracts inference
port's `ModelControls`, built by `hv_inference::catalog::controls::
model_controls`. No other row has one; the engine reads such a model as
catalogue-unknown and strips its controls as `catalogue_unknown`. The entry
is data about what the model takes; it is not entitlement, routing or
pricing authority, any more than this file is.

Each cell has exactly one of three sources, and a cell none of them states is
absent, never guessed (`uncited_controls` lists them, for BEY-7378):

- **The capability table** at `MODEL_CAPS_VERSION`: thinking support and its
  forms, the effort ladder (`effort_ladder`), the sampling parameters
  (`sampling_params_allowed`), fast mode (`supports_fast`), and the forced
  tool choice cell (`forced_tool_choice_allowed`). The table's own notes cite
  each cell.
- **The Anthropic Messages API reference**,
  <https://platform.claude.com/docs/en/api/messages>, `POST /v1/messages`
  request body, read **2026-11-08**: `max_tokens` ("minimum: 0"),
  `ThinkingConfigEnabled.budget_tokens` ("Must be ≥1024 and less than
  `max_tokens`"), `stop_sequences` ("Custom text sequences that will cause the
  model to stop generating"), and the `auto` tool choice member
  `disable_parallel_tool_use` ("If set to `true`, the model will output at
  most one tool use"). None of these carries a model restriction there. The
  request body listing read that day has no `temperature`, `top_p` or `top_k`
  entry, so no range is declared for those three controls even on the rows
  that take them.
- **This file's limits**: an entry's `max_output_tokens` range is
  `0..=limits.output` of its row, and a legacy row's thinking budget is
  `1024..=limits.output - 1`.

Per row (cells listed as taken; everything not listed is refused by a cited
cell or uncited):

| Rows | Taken | Reasoning forms | Effort levels |
|---|---|---|---|
| `Opus5` | `effort`, `max_output_tokens`, `stop`, `parallel_tool_calls`, `family_options` (`speed` = `fast`) | `opaque` | `low`, `medium`, `high`, `max` (family maximum); `xhigh` absent (measured upstream rejection) |
| `Opus4_8` | `max_output_tokens`, `stop`, `parallel_tool_calls`, `family_options` (`speed` = `fast`) | `opaque` | uncited |
| `Opus4_7`, `Sonnet5`, `Fable5_1`, `Fable5`, `Mythos5` | `max_output_tokens`, `stop`, `parallel_tool_calls` | `opaque` | uncited |
| `Opus4`, `Sonnet4`, `Claude3` | `effort`, `thinking_budget`, `temperature_milli`, `top_p_milli`, `top_k`, `max_output_tokens`, `stop`, `parallel_tool_calls` | `opaque` | `low`, `medium`, `high`, `max` (family maximum) |
| `Haiku`, `Claude3_5Haiku`, `Claude3Haiku` | `temperature_milli`, `top_p_milli`, `top_k`, `max_output_tokens`, `stop`, `parallel_tool_calls` | none | none |

Uncited on every row: `reasoning_summary`, `verbosity`, `response_format`,
`service_tier`, `betas` (the entry has no per-model beta list; fast mode is the
`speed` option, whose beta the daemon adds) and `tool_choice` (the port's
choice carries the forced modes, and no row's forced cell is cited). Uncited
where listed: the effort ladder of `Opus4_8`, `Opus4_7`, `Sonnet5`, `Fable5_1`,
`Fable5` and `Mythos5`; the `readable` and `summary` reasoning forms; the
sampling ranges. The `Opus4`, `Sonnet4` and `Claude3` rows carry the ≤4.6
semantics to every model their prefix covers; the table's notes say those
models were not measured one by one.

The entry's `source` is `provider_corpus` with the reference
`caps@<MODEL_CAPS_VERSION>;messages-api@2026-11-08;<limits>`, where `<limits>`
is `models.dev@<this file's revision>` for an automatic row whose id this file
holds, `discovery` for an automatic row it does not hold, and `declaration`
for an operator's `[[model_catalog.models]]` row. `as_of_unix_ms` is the
oldest of the reads (2026-10-16 for a `models.dev` entry).

The snapshot `revision` digests `MODEL_CAPS_VERSION` and every entry beside
the public envelope, so a table or entry change is a new revision. The
inference catalogue document (`model_catalog::catalog_document`, the
hv-contracts `CatalogDocument`) carries it as a `CatalogRevision`: the leading
52 bits of that digest, never 0 (0 means no snapshot). It is an opaque content
revision, compared only for equality, never for order. Each document model is
an enabled row with an entry, named by its pool and catalogue id; a row the
daemon cannot dispatch (no credential-backed listener, operator-disabled or
excluded) is never listed. Its other members say only what the daemon knows:
`efforts` spells the entry's cited levels (empty where the ladder is uncited;
`hyperthink` is never listed), `context_window` is the row's `limits.context`,
`output_reserve` is unknown, `aliases` is empty, and `admitted` is the answer
dispatch gives: `true` today, since no dispatch site emits
`client_not_admitted` (a test reads the dispatch sources and holds the two
equal, with `dispatch_admits_client` the one decision site), and T9's answer
later with no schema change. `admitted` answers T9, the client class, and
never peer admission: the native socket refuses a peer, a credential, a
media type or an invalid or oversized request (and PR 5 a session) with the
port's not-admitted error before any model is chosen, and none of those
changes a model's `admitted`.
A request that sets a control under any other revision is refused with
`control_unsupported_by_model` (`model_catalog::controls_revision_matches`): a
mismatch means validate again, never older or newer. The classic `/v1/model-catalog`
body does not carry the entries and keeps its members exactly: its OpenCode
reader rejects the whole document on an unknown row member.

## Licensing and attribution

The model facts are a filtered, renamed-field projection of Models.dev data.
Keep its copyright and permission notice with redistributions of this subset.
The maintained [Models.dev MIT license](https://github.com/anomalyco/models.dev/blob/1234cc191fee0e32b5bf0a864af4ac8060d50207/LICENSE)
was read on 2026-10-16; its file SHA-256 is
`dc2dc41c9fea2fd3c41c21c6f484844cab367800b88ff24781f980ad3a9d160a`.
That license citation does not assign a source commit to the API deployment.

### Models.dev MIT notice

```text
MIT License

Copyright (c) 2025 models.dev

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Native Codex attribution and license

The native-ID, active-context and input-modality facts are selected from the
OpenAI Codex bundles cited above. This is a modified factual projection:
provider-package fields, prompts, instructions, and executable code are not
copied. The relevant upstream NOTICE attribution is retained below; unrelated
Ratatui code is not included in this subset.

```text
OpenAI Codex
Copyright 2025 OpenAI
```

The [first-party Apache-2.0 license](https://github.com/openai/codex/blob/0df4aa67781ae45a3c97befa4db48b734afe46d9/LICENSE)
was read on 2026-10-16, SHA-256
`d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc`.
Its complete text follows so redistribution does not depend on a live link.

```text
                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

1.  Definitions.

    "License" shall mean the terms and conditions for use, reproduction,
    and distribution as defined by Sections 1 through 9 of this document.

    "Licensor" shall mean the copyright owner or entity authorized by
    the copyright owner that is granting the License.

    "Legal Entity" shall mean the union of the acting entity and all
    other entities that control, are controlled by, or are under common
    control with that entity. For the purposes of this definition,
    "control" means (i) the power, direct or indirect, to cause the
    direction or management of such entity, whether by contract or
    otherwise, or (ii) ownership of fifty percent (50%) or more of the
    outstanding shares, or (iii) beneficial ownership of such entity.

    "You" (or "Your") shall mean an individual or Legal Entity
    exercising permissions granted by this License.

    "Source" form shall mean the preferred form for making modifications,
    including but not limited to software source code, documentation
    source, and configuration files.

    "Object" form shall mean any form resulting from mechanical
    transformation or translation of a Source form, including but
    not limited to compiled object code, generated documentation,
    and conversions to other media types.

    "Work" shall mean the work of authorship, whether in Source or
    Object form, made available under the License, as indicated by a
    copyright notice that is included in or attached to the work
    (an example is provided in the Appendix below).

    "Derivative Works" shall mean any work, whether in Source or Object
    form, that is based on (or derived from) the Work and for which the
    editorial revisions, annotations, elaborations, or other modifications
    represent, as a whole, an original work of authorship. For the purposes
    of this License, Derivative Works shall not include works that remain
    separable from, or merely link (or bind by name) to the interfaces of,
    the Work and Derivative Works thereof.

    "Contribution" shall mean any work of authorship, including
    the original version of the Work and any modifications or additions
    to that Work or Derivative Works thereof, that is intentionally
    submitted to Licensor for inclusion in the Work by the copyright owner
    or by an individual or Legal Entity authorized to submit on behalf of
    the copyright owner. For the purposes of this definition, "submitted"
    means any form of electronic, verbal, or written communication sent
    to the Licensor or its representatives, including but not limited to
    communication on electronic mailing lists, source code control systems,
    and issue tracking systems that are managed by, or on behalf of, the
    Licensor for the purpose of discussing and improving the Work, but
    excluding communication that is conspicuously marked or otherwise
    designated in writing by the copyright owner as "Not a Contribution."

    "Contributor" shall mean Licensor and any individual or Legal Entity
    on behalf of whom a Contribution has been received by Licensor and
    subsequently incorporated within the Work.

2.  Grant of Copyright License. Subject to the terms and conditions of
    this License, each Contributor hereby grants to You a perpetual,
    worldwide, non-exclusive, no-charge, royalty-free, irrevocable
    copyright license to reproduce, prepare Derivative Works of,
    publicly display, publicly perform, sublicense, and distribute the
    Work and such Derivative Works in Source or Object form.

3.  Grant of Patent License. Subject to the terms and conditions of
    this License, each Contributor hereby grants to You a perpetual,
    worldwide, non-exclusive, no-charge, royalty-free, irrevocable
    (except as stated in this section) patent license to make, have made,
    use, offer to sell, sell, import, and otherwise transfer the Work,
    where such license applies only to those patent claims licensable
    by such Contributor that are necessarily infringed by their
    Contribution(s) alone or by combination of their Contribution(s)
    with the Work to which such Contribution(s) was submitted. If You
    institute patent litigation against any entity (including a
    cross-claim or counterclaim in a lawsuit) alleging that the Work
    or a Contribution incorporated within the Work constitutes direct
    or contributory patent infringement, then any patent licenses
    granted to You under this License for that Work shall terminate
    as of the date such litigation is filed.

4.  Redistribution. You may reproduce and distribute copies of the
    Work or Derivative Works thereof in any medium, with or without
    modifications, and in Source or Object form, provided that You
    meet the following conditions:

    (a) You must give any other recipients of the Work or
    Derivative Works a copy of this License; and

    (b) You must cause any modified files to carry prominent notices
    stating that You changed the files; and

    (c) You must retain, in the Source form of any Derivative Works
    that You distribute, all copyright, patent, trademark, and
    attribution notices from the Source form of the Work,
    excluding those notices that do not pertain to any part of
    the Derivative Works; and

    (d) If the Work includes a "NOTICE" text file as part of its
    distribution, then any Derivative Works that You distribute must
    include a readable copy of the attribution notices contained
    within such NOTICE file, excluding those notices that do not
    pertain to any part of the Derivative Works, in at least one
    of the following places: within a NOTICE text file distributed
    as part of the Derivative Works; within the Source form or
    documentation, if provided along with the Derivative Works; or,
    within a display generated by the Derivative Works, if and
    wherever such third-party notices normally appear. The contents
    of the NOTICE file are for informational purposes only and
    do not modify the License. You may add Your own attribution
    notices within Derivative Works that You distribute, alongside
    or as an addendum to the NOTICE text from the Work, provided
    that such additional attribution notices cannot be construed
    as modifying the License.

    You may add Your own copyright statement to Your modifications and
    may provide additional or different license terms and conditions
    for use, reproduction, or distribution of Your modifications, or
    for any such Derivative Works as a whole, provided Your use,
    reproduction, and distribution of the Work otherwise complies with
    the conditions stated in this License.

5.  Submission of Contributions. Unless You explicitly state otherwise,
    any Contribution intentionally submitted for inclusion in the Work
    by You to the Licensor shall be under the terms and conditions of
    this License, without any additional terms or conditions.
    Notwithstanding the above, nothing herein shall supersede or modify
    the terms of any separate license agreement you may have executed
    with Licensor regarding such Contributions.

6.  Trademarks. This License does not grant permission to use the trade
    names, trademarks, service marks, or product names of the Licensor,
    except as required for reasonable and customary use in describing the
    origin of the Work and reproducing the content of the NOTICE file.

7.  Disclaimer of Warranty. Unless required by applicable law or
    agreed to in writing, Licensor provides the Work (and each
    Contributor provides its Contributions) on an "AS IS" BASIS,
    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
    implied, including, without limitation, any warranties or conditions
    of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
    PARTICULAR PURPOSE. You are solely responsible for determining the
    appropriateness of using or redistributing the Work and assume any
    risks associated with Your exercise of permissions under this License.

8.  Limitation of Liability. In no event and under no legal theory,
    whether in tort (including negligence), contract, or otherwise,
    unless required by applicable law (such as deliberate and grossly
    negligent acts) or agreed to in writing, shall any Contributor be
    liable to You for damages, including any direct, indirect, special,
    incidental, or consequential damages of any character arising as a
    result of this License or out of the use or inability to use the
    Work (including but not limited to damages for loss of goodwill,
    work stoppage, computer failure or malfunction, or any and all
    other commercial damages or losses), even if such Contributor
    has been advised of the possibility of such damages.

9.  Accepting Warranty or Additional Liability. While redistributing
    the Work or Derivative Works thereof, You may choose to offer,
    and charge a fee for, acceptance of support, warranty, indemnity,
    or other liability obligations and/or rights consistent with this
    License. However, in accepting such obligations, You may act only
    on Your own behalf and on Your sole responsibility, not on behalf
    of any other Contributor, and only if You agree to indemnify,
    defend, and hold each Contributor harmless for any liability
    incurred by, or claims asserted against, such Contributor by reason
    of your accepting any such warranty or additional liability.

END OF TERMS AND CONDITIONS

APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

Copyright 2025 OpenAI

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```
