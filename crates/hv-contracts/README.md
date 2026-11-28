# hv-contracts

Hypervibe's shared contracts. The crate depends on no other Hypervibe crate
and does no I/O. It holds the settings descriptor model (`settings`), the
command descriptors and handler port (`command`), the money types and
arithmetic over supplied rates (`money`), the usage observation types and
the physical-account keys they name (`usage`, `account_identity`), the
refusal codes and document (`refusal`), the admitted-attempt carrier header
(`attempt`), the finite build job contracts (`build`), the run receipt
and its pure join (`run_receipt`), the
installation contracts, the machine folder's location rule and the version
report every root prints (`installation`, `installation::home`,
`installation::version`), the GraphLake contracts (`graph`), bounded wire
values (`ident`), model references and contract enums (`model`), the
evaluation contracts for one candidate (`eval`: `EvalCase`, `EvalRun` and
`Verdict`, with pure checks that refuse a mismatched source revision, a
rewritten candidate and a self-verifying producer, and `Disposition`, the
one definition of the receiver's decision: accepted, or rejected with a
`RejectReason`, whose closed `RejectCategory` the Rocket! result card
shares), the
Rocket! conversation body protocol `rocket.app/1`
(`conversation::rocket_app`), the small ports the Rocket! engine drives
(`ports`), the native tool set's typed arguments, schemas, descriptors,
footprint, resolved effect, secret references and results (`tools`), the
types an extension package may contribute to the engine (`contribution`), the
package identities: the package id and the pin a run holds (`package`), and
the one effect and exposure vocabulary (`effect`). `ident::SqlIdent` is the one
reviewed SQL identifier helper (decision L25.6 (b), BEY-7873): a name that
matches `^[a-z_][a-z0-9_]{0,62}$` enters SQL text only as `quoted()`, values
bind as `$n`, and `build/cargo-check.mjs --sql-scan` lists every other
non-test site.

## Effects and exposure

`effect` holds the one effect vocabulary and the one exposure vocabulary of
decision A47. `Effect` has nine classes, snake case on the wire: `read`,
`local_write`, `owner_record`, `authority`, `work_control`, `send`,
`external_write`, `execution` and `unknown`, the default. A package declares
one of the other eight; only the host sets `unknown`, and admission treats it
as an effect, never as a read. `Exposure` is `common`, `advanced` or
`internal`, the default.

Every other effect or exposure word is a projection: a total function from
the class, never read back into one. `Effect::effect_class` gives the
engine's `EffectClass` (`pure_read`, `workspace`, `external`, `unknown`).
`Effect::gateway_word` gives the gateway's word (`read`, `exec`, `write`)
without depending on the gateway. `Exposure::visibility_class` gives
`VisibilityClass`. `REGISTRY_EFFECT_WORDS` gives each of the command
registry's 17 effect words its class. `tests/effect.rs` checks every
projection over every class and that every effect word in
`docs/brand/command-registry.json` has a row.

## Projection facts

`projection_facts` defines `hypervibe.projection-facts/1` (VIBE-3861 section 4): the
source, attestation, freshness, coverage and action availability every added projection
carries, with one closed reason vocabulary (the contract value `projection.reasons`).
The export is [projection_facts.schema.json](schema/projection-facts/projection_facts.schema.json).
`tests/projection_facts.rs` round-trips the goldens under `tests/fixtures/projection_facts/`,
refuses every document under its `refused/`, keeps the reasons apart from every other
reason set, and checks the mappings from GraphLake's derived reads and Operations'
readings; `tests/projection_facts_export.rs` checks export drift and that the schema's members are
the encoder's. The document carries keys only: the one shared frontend wording per key is
rocket-ux-mockup's ruling of 28 November 2026 (`lanes/rocket-ux-mockup/vibe-3861-projection-facts-frontend-words-20261128.md`,
sha256 4470f3151ad0e6e8). For `over_bound` and `not_measured` the design master gives two forms, each
in its own place: the reason line (`ds-board/hypervibe/hypervibe/words/projection-facts-two-reasons-20261128.md`,
sha256 1dd0095c6998e87b) where a projection says why its coverage is not whole, and the compact value
in a figure's own place, "Unknown · too large to show" and "Unknown · nothing measures it" (Operations
rule 47, `03-operations.contract.md` lines 136 and 137). Neither replaces the other. These are the words of
record until the design system's registry carries them.

## Device grant documents

`identity::device_grant` defines `hypervibe.device-grants/1` and its read errors.
The export is [device_grants.schema.json](schema/device-grants/device_grants.schema.json),
rendered by `identity::device_grant::schema::document`.
`tests/device_grants_export.rs` checks export drift.
`tests/schema_subset.rs` checks the lanes2 subset and validates all five fixtures.
Every member is required, including empty `grants` and `withheld` lists.
Both list bounds follow `DeviceGrantId::ALL.len()`.

The decoder also checks canonical UUID grammar, duplicate JSON members,
unique and disjoint grant ids, and the aggregate byte bound.
The subset cannot express those checks.
`tests/device_grants.rs` compares the service contract's grant table with
`DeviceGrantId::ALL` and refuses a missing table or an empty table.
To regenerate the export through buildctl, run
`HV_SCHEMA_BLESS=1 HV_SCHEMA_OUT=$BUILD_ARTIFACT_DIR cargo test -p hv-contracts --test device_grants_export`.
Copy the fetched `device-grants/device_grants.schema.json` into the export directory.

## Control command documents

`control` holds feature-free wire types for the local `command.config.show`
arguments and answer, plus the `command.operation.show` arguments and status.
It is separate from `command`, which holds command descriptors and dispatch
ports. The team-layer configuration request remains a separate library contract.
This crate holds no handler. The `command.operation.show` handler is in
`apps/hv-service` (`command::operation_show`), and its host half is a seam not
yet wired.

The four checked-in documents live under `schema/control/`. The shared `schema`
module holds `WireSchema`, `WireDocument`, and the export helpers. Rocket! keeps
its original helper paths through re-exports. `tests/control_schema_drift.rs`
regenerates and compares every control schema, including missing and stale files.

Configuration answers retain explicit nulls for `workspace` and each setting's
`scope`. The existing argument `workspace: null` remains accepted. New optional
operation fields use absence for `None` and refuse present nulls. Refusal codes
are bounded names from the action's authority. A code is required exactly for
`refused`; only `applied` may include a retained answer. An absent receipt-window
end means the record stays until released. Setting values remain descriptor-defined
JSON; retained answers remain action-defined JSON. Configuration answers hold at
most `CONFIG_SHOW_SETTINGS_MAX` settings (4,096).
A configuration answer says in `stored_layers`, a required closed word, whether
the stored settings layers were read: `not_read` (a setting's `scope: null` then
says that the registered default is answered and no stored layer was looked
at) or `read` (it then says that no layer sets the value).

## The engine's fact file

`installation::engine_fact` holds `rocket.engine-fact/1`: what a serving
Rocket! engine states about itself in a small file beside its run record. The
engine writes it and an update reads it before it stages anything. It names
the session and generation, the release and digest of the engine's program,
the settings layers the engine loaded, whether the engine keeps the rule
about the update mark, and what the engine is doing now.

The document is closed and holds at most 4096 bytes. A later version of the
schema and another schema get two different refusals. `read` is the one
reader: it compares the document with the run record's session and
generation and gives one of three answers. A file that cannot be read never
reads as an engine that keeps the rule. What the engine says it is doing
words a refusal and decides nothing. This crate holds no path and does no
I/O: the engine's lane writes the file and the installer's lane reads its
bytes.

## The session list document

`conversation::session_list` holds `hv.session-list/1`: the request and the
answer of `hyper session list --json` (`command.session.list`). The answer lists
the sessions and conversations of one installation's home. The read belongs to
the engine program, not to one engine, so it is not a `rocket.app/1` method. The
module is feature-free. This crate holds the types only. Rocket! builds the
reader and the command.

An answer names the schema id, the time of the read, and one of three answers,
tagged with `kind` and `body`. A `page` holds at most 500 rows, the counts over
all sessions of the home, a revision word, and a `next` cursor when more rows
follow. `unchanged` holds no rows. `denied` holds a closed reason and is never
an empty list. A row is tagged with `readable`. A session whose journal cannot be
read stays in the list as a `readable: no` row with its reason.

Every string and list has a byte or item bound that the module names. Every
word comes from a closed set, and a member that this version does not define is
refused. `thread`, `archived_at_unix_ms`, `turn`, `last_turn` and `role` are
always present and can be `null`. Every other optional member is absent when it
is empty, and a present `null` is refused. `SessionListDocument::decode` checks
the 8 MiB document bound, the shape, and then the rules that relate members,
such as `complete: false` requiring `unread`. Each rule has a word in
`SessionListRule`.

The two checked-in schemas live under `schema/session-list/`.
`tests/session_list.rs` regenerates and compares them, and holds the recorded
answers under `tests/fixtures/session_list/`. Bless the export in a managed job:

```sh
HV_SCHEMA_BLESS=1 HV_SCHEMA_OUT="$BUILD_ARTIFACT_DIR/schema" \
  cargo test --locked -p hv-contracts --test session_list checked_in_export
```

Copy the fetched `session-list/*.schema.json` files into the export directory.

## The unresolved work body

`ports::work::unresolved` holds `hv.work-unresolved/1`. `hyper work reconcile
--json` (`command.work.reconcile`) answers this body in the `data` of its
`hyper.cli` envelope, and every other surface reads the same body. The body
states what a person owes for an outcome that the reconcile did not confirm.
This crate holds the types only.

The body has nine members: `schema`, `reference`, `kind`, `reason`, `cause`,
`act_owed`, `inspect`, `retry_helps`, and the optional `served_act`. `schema` is
always `hv.work-unresolved/1` and stands first, so a reader outside the envelope
knows the body by itself. `reference` is a typed
reference: `session:<native session id>`, then nothing, `/operation:<id>`, or
`/attempt:<id>`. `inspect` holds a registry ActionId and a reference of its own.
It never holds a command line or a path. The inspect reference names the session
of `reference`. Its target is the session alone, the operation or the attempt, as
the row of the cause allows. `served_act` is absent when the body names
no command that records a settlement made by hand, and a present `null` is
refused.

`UnresolvedCause::row` is the one table. It gives each of the fifteen causes
its reason, kind, `retry_helps`, act, and the targets that its inspect reference
may have. `WorkUnresolved::new` takes the reference, the cause, the inspect
action and the inspect reference, and reads the other members from the table. It
refuses an inspect reference of another session, and one whose target the row
does not allow. `WorkUnresolved::decode` refuses a body that disagrees with the table
in any member, and it applies the two rules of the inspect reference. It also
refuses an unknown member, an unknown word, a missing member and an over-long
reference. Each refusal has its own variant of
`WorkUnresolvedError`.

The reason `reconcile_lost` rides on a successful reconcile. The four other
reasons are refusals, and each one equals the envelope's `error.kind`. Two kinds,
`cleanup_stuck` and `obligation_unplaced`, are specified. No cause builds them
in this version.

The checked-in schema lives under `schema/work-unresolved/`. It states the table
as one alternative for each cause, with a pattern for the targets of the inspect
reference. The schema cannot state the rule of the same session. The decoder
holds that rule. `tests/work_unresolved.rs` regenerates and
compares it, and holds the recorded bodies under
`tests/fixtures/work_unresolved/`. Bless the export in a managed job:

```sh
HV_SCHEMA_BLESS=1 HV_SCHEMA_OUT="$BUILD_ARTIFACT_DIR/schema" \
  cargo test --locked -p hv-contracts --test work_unresolved checked_in_export
```

Copy the fetched `work-unresolved/work_unresolved.schema.json` file into the
export directory.

## Ports and contributions

`ports` holds feature-free, synchronous traits and the plain values that
cross them: work, inference and the Throttle-facing request and receipt
types, the model catalog, policy, capabilities and tool descriptors, hooks,
the generic inbox, session identity, the context store, settings reads and
instruction documents. No port carries provider windows, paid overflow or
other subscription economics. A policy request carries the time it is
judged at and, before dispatch, the approval a person gave it: policy
judges every grant's expiry itself (the decision source `grant_expired`),
a read-protected floor entry refuses reads as well as writes, and a
`human_only` request needs a person's approval (`allow_once` or
`allow_always`; a grant never satisfies it), refused
`human_only_requires_person` otherwise (`PolicyRefusal`, the policy's
typed refusal words).

The Work port also reads and decides commissions (E1b). `WorkPort::verdict`
answers a commission's current candidate, the latest proposed, as a
`CandidateVerdict`: the candidate's digest, an optional `eval::Verdict`
(absent reads "not run", never a word), an unverified reason only beside no
verdict or an inconclusive one, the `eval::Disposition` that stands and the
commission it revises. Its `decision_deadline_unix_ms` derives from the
recorded proposal time plus the acceptance timeout sealed at admission.
It is `None` when the sealed contract has no decision timeout. Work stores
no second expiry, and the engine uses this value for its decision request.
Proposing a candidate records its verification attempt and hands it to no
executor. `WorkPort::offer_verification` offers that attempt to the calling
session's executor, which the host names, and answers a `VerificationOffer`:
`taken`, `in_flight` (another executor has it) or `settled`. It refuses
another candidate than the current one with `candidate_mismatch`, an
executor the holder has no route to with `executor_not_registered`, and an
executor that did not take the attempt with `verification_not_taken`; that
attempt stays recorded. While the attempt is not settled the verdict read's
unverified reason is one of `VERIFICATION_PENDING` (`verification_recorded`,
`verification_handed_over`); a reader that waits keeps waiting on these and
stops on one of `VERIFICATION_ENDS`.
`WorkPort::record_disposition` records the receiver's
`eval::Disposition` or refuses it with `WorkError::Disposition` and one of
five words (`DispositionRefusal`): `not_receiver`, `candidate_mismatch`,
`decision_expired`, `already_decided` and `not_passed` (an acceptance without
a `pass` on that candidate, a `pass` bound to another candidate included; a rejection is
allowed whatever the verdict). An identical repeat answers the
original record, a decision timeout leaves the disposition `None` and the
verdict unchanged, another scope's commission is `NotFound` from both
methods, and a rework is a new `CommissionId`.
`admit_disposition` takes the owner's observation that the decision request
expired and holds the rules in their order, so a Work owner cannot drift
from them. Work answers operation replay first, without reading a clock.
For a live operation, Work reads its own clock once and records the
observation with the operation. It never trusts a caller's time, and
recovery never evaluates a disposition (L24 rule 3).
A new answer after expiry is `decision_expired`, after the scope
and candidate checks and before `already_decided` and `not_passed` (RKT-LN-12). A decision
timeout never records an inconclusive verdict (RCT-FR-68).
`tests/ports_work_ext.rs` proves each refusal and the repeat on a reference
ledger and shows each probe going red on a ledger that drops its rule.

An elicitation form with a `secret` field
(`McpElicitationRequest::asks_for_secret`) is never shown: the engine
answers it with `ElicitationAnswer::Cancel` and then stops the call, since
an answer lets the executor continue the same call.

Work also holds each commission's run attempts, numbered tries of its run
whose number is Work's and crosses no port (the E1b follow-up).
`WorkPort::record_inference` lists a model call's operation id on the
current run attempt before the engine sends the call, and
`WorkPort::begin_run_attempt` starts the next run attempt when the engine
recovers under the commission, before any new model call. Both carry ids
only and are idempotent by operation id: an identical repeat answers `Ok`
and records nothing. Each operation id is listed in exactly one run attempt,
so the same id under another commission, or one that names another Work
operation, is `WorkError::Conflicting`, and re-recording a tool attempt's own
id is a no-op. An unknown or foreign commission, and an operation id another
scope holds, are `NotFound`. A commission that is not admitted, or is
finished, is `WorkError::Commission` with `commission_not_admitted` or
`commission_closed` (`CommissionRefusal`). Both FAIL CLOSED: the engine never
sends a model call whose record failed. `tests/ports_work_ext.rs` proves each
rule on the reference ledger and shows each probe going red on a ledger that
drops it.

The inference port's documents are the ones the Throttle adapter and the
engine exchange. A message of one text part is spelled `{role, text,
provenance}` and only that way, so every message has one encoding, and a
message's parts sum to at most 32 MiB encoded; reasoning crosses by
reference and stays in Throttle's custody; an attachment crosses inline as
canonical base64 checked against its digest. `CatalogReadPort` is the one
catalogue read path: one method returns the catalogue document with each
model's controls. `tests/ports_inference.rs` round-trips the fixtures under
`tests/fixtures/ports/inference/`, decodes the refused ones under
`refused/`, pins every new wire enum's spellings and encodes the largest
legal message, request, receipt, start error and catalogue document against
their bounds. The fixtures are hand-written, not generated. `contribution` holds the tier table and the
contribution types only; manifests, signing, hosts and activation belong to
other owners. Its `ContributionKind` is the engine-hosted subset of the
`hypervibe.extension/1` vocabulary (A44): an MCP server is hosted by
`hv-capabilities`, not the engine. The declarative and process tiers allow
the kinds the table lists, and a selector preference is declarative. The
script tier is the QuickJS compatibility adapter only and allows tools and
hooks; a command stays a declarative alias (A45 as amended, PLG-FR-03). The
WASM tier allows nothing until its decision row exists.
An agent definition names actions, never MCP servers: its MCP subset is the
`external.mcp` ActionIds in its tools (RKT-CF-6).
`docs/architecture/rocket-interfaces.md` indexes every Rocket! interface, its
owner and its state.

`ports::secrets` is Throttle's envelope vault for credential values
(`SecretVaultPort`: seal, open for a scope, rotate the KEK, wipe). It names
the closed kinds and providers of migration 0034, the custody-version-1
row-identity binding with a pure `SecretBinding::aad`, the open scopes a
kind may leave custody for, and `KekSource`, which takes a KEK's name and
refuses its bytes. `KekSourceKind::Environment` is for RC and development
composition only: the composing root reads the named variable once, keeps the
redacted key, and removes the variable before it can reach a child process.
The v1 team server refuses `[platform.integrations]` during setup. `tests/ports_secrets.rs`
pins the binding byte for byte and reads 0034's CHECKs; `throttle-platform`'s
`custody::EnvelopeVault` implements the port and is proven against the imported
envelope there.

`ports::lease` is Throttle's metadata-only credential lease owner port. It
refuses requests above an eight-hour ceiling. Each implementation declares
`LeaseLimits` with `default <= max <= ceiling`; an undeclared default is
fifteen minutes. Requests above the implementation's maximum are refused.
Google declares a 600-second default and maximum, retaining its
established horizon. The port carries no value: a
`LeaseRecord`'s `material` is a zero-sized `Redacted` marker with no serde
implementation. Its timestamps are caller-supplied Unix milliseconds, so the pure
contract reads no clock. `LeaseScope` and `LeaseState` are closed enums, and
`LeasePort::list` takes the shared bounded page limit and an optional opaque
continuation from the preceding page.

`ports::check_job` asks how a check's job stands at the build service, for a
holder of the Work store about to give the check once more (M35):
`CheckJobPort` takes an attempt id and a bound and answers one of the four
words of `CheckJobState`, and only "waiting or running" spares a try. The
caller names the bound; each holder defines its own. No wire type: nothing
of it crosses a socket or is kept.

## Package identities and the run pin

`package::RunPin` is the one identity of what a run pins (AR-3): one
package generation for one run, `{run, package, generation}`. `run` is the
run as Work names it, the same `Id` that `ports::work::RunAttemptId` holds.
`package` is a `package::PackageId`: the manifest's reverse-domain id under
the `hypervibe.extension/1` `package_id` pattern, at most 128 bytes.
`generation` is the package revision digest, an `ident::Digest`. The pin is
keyed by the run, not an attempt, and covers every attempt of the run
(plugins Q4, the R5 grain); `RunPin::covers` answers for a run attempt.
Pins order by run, then package, then generation, so a pin can key a row.

Rocket!'s journal record `AdoptionRecorded` is the source fact: one fact per
adoption of a dependency-closed revision vector (RKT-PL-8), carrying every
pin of the vector. The engine does not record it yet, and its type will be
the engine's. The registry's `registry.adoptions` row is a projection of
that fact, one row per pin keyed by the `RunPin`, and never a second pin. A
Work-only job adopts nothing. The pure state machine around a pin belongs
to the lifecycle in `hv-extension-sdk`. `tests/run_pin.rs` round-trips the
golden `tests/fixtures/package/run-pin.json` byte for byte and checks the
refusals, the order and the attempt grain.

## Tools

`tools` is feature-free, so the node executor and `hv-policy` decode and
judge native tool calls without the body protocol. `tools::native` names the
twenty-one native tools and decodes their arguments into structs that
refuse unknown fields, after checking the text against the tool's schema
from `tools::schema`; both read one `NativeBounds`, so they cannot drift.
`tools::descriptors` builds the pack in its fixed order from a supplied pack
name, bounds and texts. Every bound and every model-facing text is a
parameter. `tools::effect` holds the resolved effect a decision covers; its
`effect_digest` is the second canonical digest beside the arguments digest,
and the executor recomputes both before it runs anything. Its isolation is
one typed word (`IsolationMechanism`, `none` in wave 1) shared with the
receipt. `tools::secret` holds `SecretRef`, the only way a call, an effect,
an attempt or a receipt names a secret: a scope, the workspace for a
workspace record, and a record name under Throttle's custody, never a
value. The executor obtains a lease from Throttle at dispatch, and a receipt
records the references and the lease's id (`LeaseId`) only.
`conformance/tools/` holds one attempt per native tool that reaches a port,
pure reads included, plus one MCP call, with the statuses the engine
accepts: the node executor's goldens. Each carries its scope, both digests,
its declared execution context and the footprint this crate derives (the
shell's opaque until the command parser replaces it).
`tests/no_value_in_production.rs` keeps untyped JSON values out of the
production sources of this crate and `hv-engine`, apart from six named
exemptions.

The drift tests compare serde field and variant names with
`tests/fixtures/rocket-contract-values.json`, a verbatim copy of the Rocket!
settings registry's contract values at bw-tools `3f5742997d`. They read it,
and `tests/fixtures/settings-registry.contract.json`, through
`tests/contract_values`, which applies the amendments overlay
(`tests/contract_values/amendments.json`): the words carried ahead of the
registry, each with its authority and ticket. The pinned copies stay
verbatim, and a test checks that neither holds an overlay word.

## Whose a run is

`identity::run_subject` holds the answer to whose a run is (row 5a-16). A
`RunSubject` is exactly two ids, the person's `account` and this
installation's `device`, with no other member. A `RunSubjectAnswer` names its
`outcome`: `subject` with the subject, or `no_subject` with one closed
`NoSubjectReason` (`another_user`, `no_installation`, `record_not_trusted`,
`home_in_workspace`) and no subject. hv-control's one function answers it
from the installation record and a uid the kernel read; the engine and the
service return the same value by type. The ids are derived from the
installation's operation id alone, so they are ids, never a credential or an
identity claim: the kernel's uid and the files' owners separate users, not
the ids. Nothing reads or writes the answer at the line yet.

## Session introspection

`identity::introspection` holds `hypervibe.session-introspection/1`, the
documents of the socket a team server's inference daemon asks (S2,
BEY-7637). It has two documents. The request carries a session id and the
RFC 7638 thumbprint of the key that signed the client's DPoP proof, which the
caller has verified. The answer is either a live session or a refusal
with one of seven reasons. A live session has the principal, the machine,
the grant subject, the teams, the expiry, the person's `MembershipRole`
(`member`, `admin` or `owner`) and the `SessionMethod`. The method words are
the platform's: `browser_pkce`, `device_code`, `web_pkce`,
`machine_standing` and `device_token`, plus `campaign_trial`.

v1 answers person sessions, and one machine session: a campaign trial's
(VIBE-3730). `LiveSession::new` and the decoder refuse a live answer for a
`machine_standing` or `device_token` session, and a `device_code` session
with any role but `member`. A `campaign_trial` session is built by
`LiveSession::campaign_trial` alone and is answered live only with its
`trial` member (`TrialGrant`: the trial's execution id, the one model row and
the ceiling in micro-dollars). Its principal is a dedicated machine principal,
never a person, its role is `member`, and it carries at most one team, the campaign's own; its `expires_at` is the trial's
expiry. The team gate enforces the grant. `hv-service` serves the
socket. `ports::identity::SessionIntrospectionPort` is the caller's port.

The golden documents in `tests/fixtures/identity/introspection/` are
hand-written, and the documents a decoder must refuse are in `refused/`.
`tests/identity_introspection.rs` does four things:

- round-trips every golden document byte for byte;
- pins the four wire enums;
- checks that every member the socket wrote before `role` and
  `session_method` keeps its bytes (hypervibe #226);
- plants live answers for machine sessions and checks that they are refused.

## Build contracts

`build` holds BuildCTL's job values as the owner writes them at bw-tools
`e39a0c18` (HV-REACTOR-03, BEY-7489): validated ids, the shared 19-state job
union, the custody identity, the store/epoch/sequence cursor with the
`buildctl.events/1` page and the subscribe-time observation, the cancel and
priority receipts, and the worker's admission refusal with its saved fence.
No state collapses into a generic finished flag; a derived `terminal` flag
that disagrees with its state is refused. Every wire struct refuses unknown
fields except the worker receipt, which keeps additive keys in `extra`. The
pure rules over these values are in `hv-work::build`. `run_receipt` re-exports
this one `JobState` definition. The pinned corpus stays verbatim; the explicit
`job-state-amendments.json` rows add `pending` and `reconciling` under AR-3.
Each state has an independent JSON golden in `tests/fixtures/build/job-state/`.

`tests/build_contracts.rs` round-trips `tests/fixtures/build/corpus.jsonl`,
which `tests/oracle/build_corpus.py` records from the oracle: a real
coordinator on a temporary store answers priority, cancel, event and
subscribe requests, and the oracle's own functions write the other receipt
shapes and the refusals. The gate regenerates the corpus with `python3 -I`
and passes it in `HV_CONTRACTS_BUILD_CORPUS`.

## The `conv-rocket-app` feature

`conversation::rocket_app` compiles only with the cargo feature
`conv-rocket-app`. It is the registered decoder of `rocket.app/1` bodies
(O-HC5 option (c)): the renderer and the engine enable it; node, control,
service, inference and capabilities crates never do, and
`tests/dependency_gate.rs` fails if one does. The codec takes the body bound
as an argument; the crate holds no copy of it.

## The schema export

`schema/conversation/rocket.app/` holds the protocol's JSON Schemas inside
the lanes2 schema subset, the presentation declaration `presentation.json`
(every item kind's compact form, body kinds, statuses, risk flags, action
ids and pageable content, PRD section 5B.22 rule 2) and a `DIGEST` file,
generated by `conversation::rocket_app::schema::documents` and
`schema::values`. The drift test `tests/schema_drift.rs` regenerates them
and fails on any difference. To
regenerate, run
`HV_SCHEMA_BLESS=1 HV_SCHEMA_OUT=$BUILD_ARTIFACT_DIR/schema cargo test -p hv-contracts --features conv-rocket-app --test schema_drift`
through buildctl, then copy the fetched `schema/*` files into the directory
and commit them.

## The `rocket exec` contract

`conversation::rocket_app::exec` is the headless contract of `rocket exec`
(PRD RKT-RT-8): the versioned JSONL line, the one terminal result with its
five-axis outcome, typed reason and exit code, and the exit-code table from
the registered contract values `exec.exit_codes` and `exec.outcome_exits`.
It opens no stream and spawns nothing; the `rocket` binary is not in this
crate. `tests/exec.rs` holds the table as data.

## The environment scrub

`env_scrub` holds `tools.env.scrub_keys`, the fixed contract default
of PRD RKT-SF-8 ("The scrub", BEY-7555): the variable names no process an
agent starts may receive, in eight classes (provider credentials, Throttle
credentials, socket paths, device-pairing material, grant tokens, product variables, tool credentials and other
secrets), as glob words with `*` only at either end, and `scrub_class`, the
one matcher every executor shares (`hv-agent`'s spawn path, and Reactor's
executor under `ExecutionPort`). The Rocket! settings fragment carries this default. Configured patterns may
only add to it; the executor stores additions only and refuses malformed
patterns or a resolved setting missing a default. The drift test compares
the contract, the fragment and the executor delegation.
The rule that removes a variable whose value names a protected path stays
with the process root that knows its paths (`hv_agent::child_env`).

## The conformance kit

`conformance/rocket.app/<stream>/` holds the golden item streams that web
and Swift renderers check semantically (PRD section 5B.22 rule 6): an
`events.jsonl` of `rpc_notification` frames and an `expect.json`
(`conversation::rocket_app::conformance::Expectation`) per stream, one
stream per leg C1 to C10. `tests/conformance_fixtures.rs` builds them and
fails on any difference. To regenerate both the schema export and the kit,
run
`HV_SCHEMA_BLESS=1 HV_SCHEMA_OUT=$BUILD_ARTIFACT_DIR/schema HV_CONFORMANCE_BLESS=1 HV_CONFORMANCE_OUT=$BUILD_ARTIFACT_DIR/conformance cargo test -p hv-contracts --all-features --test schema_drift --test conformance_fixtures`
through buildctl, then copy the fetched files into place and commit them.

Every stream closes each request in the order the engine writes it, by the
close's reason: an answered tool approval closes before its item ends, an
answered commission or result card completes before it closes, a request
of a turn a person interrupts closes as `cancelled` before its item ends,
and only a result card is `superseded`
(`every_request_closes_in_the_engines_order_for_its_kind` holds it). The
kit does not show two orders yet, and a client must not read it as
covering them: after a restart, the recovery ends every open item of the
turn first and then closes each open request as `generation_ended`; and a
result card replaced by a newer one completes first, then closes as
`superseded`.

The same test holds each item's start: an item whose parent the stream
holds starts after that parent has started, and start times never decrease
along the stream. A stream may end after its last turn's completion with a
result card started and its request open: the engine hangs a result card
from a turn that has ended, and no turn event follows it (`result_cards`
ends so, with a card whose cost is unknown). The client that answers a
request is sent no close for it (`approvals_race`'s own deny). A result
card with no receiver is a shape the contract allows and no engine road
writes today, so no stream holds one.

## The run receipt

`run_receipt` is `hypervibe.run-receipt/1`, one commissioned run's full
cost (BEY-7611, HV-06), and `run_receipt::assemble`, the pure join of the
service store's run and attempts, hv-inference's usage facts and Reactor's
job receipts. Every cost line is settled, estimated or unknown, and an
unknown cost never reads as zero. Its verdict is `eval::Outcome` and its
disposition `eval::Disposition`, the one definitions (AR-3); its display
maps for the verdict and the disposition are pinned to
`tokens/glyphs.json`. Each attempt is keyed by `ports::work::RunAttemptId`,
the one run-attempt type: the run and the attempt's number from 1, which
Work stores as two parts. Its text form `<run>#<number>` exists only on the
wire and in display; a repeated run and number is
`ReceiptError::DuplicateAttemptNumber`. `docs/architecture/run-receipt.md` states
the rules and what each store adapter must expose. The schema export is
`schema/run-receipt/` and the golden receipts are
`conformance/run-receipt/`; `tests/run_receipt_export.rs` regenerates both
and fails on any difference. To regenerate, run
`HV_SCHEMA_BLESS=1 HV_SCHEMA_OUT=$BUILD_ARTIFACT_DIR/schema HV_CONFORMANCE_BLESS=1 HV_CONFORMANCE_OUT=$BUILD_ARTIFACT_DIR/conformance cargo test -p hv-contracts --test run_receipt_export`
through buildctl, then copy the fetched `run-receipt/` files into place and
commit them.

`run_receipt::record` is `hypervibe.run-record/1`: the run record, the Work
half of a receipt and the first input of `run_receipt::assemble`, as one
strict, bounded document. The store's owner answers it at one cut, and the
program that composes the receipt reads it. An attempt is written by its
number; the sums of model-call operations and of jobs over all attempts are
bounded by the lines a receipt holds, by the decoder, not by the schema, and
a document that decodes always has a record. Its schema is
`schema/run-receipt/run_record.schema.json`, beside the receipt's, and its
golden documents are `conformance/run-record/`. The same test file
regenerates them; `HV_CONFORMANCE_OUT_RECORD=$BUILD_ARTIFACT_DIR/conformance-record`
names the copy of the golden documents.

## The graph contracts

`graph` holds the GraphLake contracts of L23 and HV-47 (SPEC-GL,
`docs/architecture/graphlake.md`): types and pure checks only, with no
engine client, transport or async runtime.

- `graph::vocab` is the closed vocabulary. `FactKind` names every agreed
  kind as `<domain>.<record>.<transition>` (for example
  `work.commission.admitted`), plus Reactor's and throttle-platform's
  proposed ones, and refuses any other spelling. `FACT_KINDS` gives each
  kind its owner lane, record family and authority, revision or occurrence
  rule, required identities, node and edge upserts (endpoints as data) and
  payload shape. Extension namespaces are reserved under `x.` and none is
  registered. Each kind has a `FactClass`, domain or projection
  maintenance, and `triggers_projection` is the finite trigger rule (lock
  A11, L24): maintenance facts (publications, seals, rebuilds and
  graph-maintenance Work) are kept but never schedule a projection.
- `graph::fact` is the `GraphFact` envelope. `fact_id` is the SHA-256 of a
  six-line canonical identity (kind, authority, family, owner id, revision or
  occurrence). `GraphFact::check` refuses a malformed fact, and
  `GraphFact::validate` quarantines one that misses a required identity or
  contradicts its row, naming what is missing, or whose subject or ref
  target is not the canonical spelling of the identity its family is keyed
  by. Identities without an hv-contracts type yet travel as a `PendingId`
  under their AR-3 home.
- `graph::spelling` is the one canonical spelling of each typed identity as
  the owner-issued id of the record it keys (`CanonicalSubject`): wire text
  for an operation and a run attempt (`<run>#<number>`),
  `<kind>:<id>@<org>` with an escaped org for a principal, and the owner's
  text as is for the session, the turn, a job and every pending home.
  Producers spell their subject ids with it and the projector its edge
  endpoints, so edges meet their nodes.
- `graph::feed` is the `FactFeed` port: the outbox tail by cursor, with a
  resync that names the owner's retained floor, and a snapshot the owner
  generates from its records at one read point, which the tail resumes
  after. `FactFeed::cursor_order` is the owner's cursor order; its default,
  `None`, is "coverage unknown", never covered.
- `graph::seal` is the `ProjectionSeal`: the watermark vector
  (`snapshot_complete` apart from `tail_through`; a never-read source names
  no store and is `not_started`), content versions, revisions, read basis
  and digest. `ProjectionSeal::cut_coverage` says whether a seal covers one
  component of a required source cut, given the owner's order.
- `graph::read` and `graph::products` are the derived-read envelope and
  the v1 products `graph.work.explain`, `graph.cost.explain` and
  `graph.context.discover`, whose rows carry pointers and coverage, never
  content. Money has one home: line costs are the run receipt's
  `LineCost` (extended with the `conservative` and `held` estimate bases
  and the `pending_settlement` unknown reason) and totals its `CostTotals`.
  ExplainCost's totals also carry its acceptance cohort (`AcceptanceCohort`:
  every run attempt in scope, pending and unknown outcomes apart, and no
  accepted count while any outcome is unknown). A tool call (`ProductCall`) carries only parameters and a sealed
  continuation token; the host fills the rest. The bounds are the
  registered `graph.read.*` settings (5 s, 1,000 rows, 1 MiB for the whole
  serialized result, 10,000 edges, each also the ceiling), in
  `docs/contracts/graphlake/settings-registry.json`.

`tests/graph_vocab.rs`, `tests/graph_fact.rs`, `tests/graph_feed_seal.rs`
and `tests/graph_read.rs` hold the table completeness checks, the
`fact_id` test vectors and the pinned wire form, the quarantine cases for
every required identity of every kind, and the bound refusals.
