# Teams, authority, and identity design

**Status:** broker T0, daemon T1, and observe-only T2 are implemented and
integrated. Authenticated deployment smoke, credential bootstrap, and the
actuating multi-tenant T3 gateway remain **[PLANNED]** and partly
**[OPERATOR-GATED]**.

## Identity doctrine

- Website3 SSO is the only human identity source; stable Google `sub` backs
  `website_user_id` and verified email is display/lookup data.
- Canonical `team_id` is the broker UUID. Slugs are display/CLI aliases resolved
  before daemon config or wire mutation.
- Human teams admit SSO members. Machine teams admit individually revocable
  ed25519 machine identities; owners/admins remain human SSO users.
- Every lease returns the admitted team and exactly one actor kind/id. The daemon
  stamps from that response.

## Broker contract T0

The broker owns teams, memberships, machine identities, team accounts, budgets,
scheduled moves, platform ownership, step-up, audit, and Doppler references.
Mutations and audit rows commit atomically. Destructive and identity-changing
operations require recent server-verified step-up.

Moves are effective at the next UTC boundary. Team slugs are tombstoned. Lease
and entitlement machine signatures use domain-separated resources so one signed
request cannot be replayed as another.

The broker is deployed and unauthenticated denial is proven. Authenticated
inventory/lease/entitlement/create/mutate/revoke paths are not claimed without
operator credentials and provisioned Doppler references.

Remote broker response ownership is bounded before interpretation: async daemon
and blocking CLI paths share one strict 1 MiB reader before JSON or error
extraction. Declared-length and streamed-overflow sabotage prove an oversized
response cannot publish authority or persist a session (DEF-364). The encrypted
local grace cache now has exact ciphertext/plaintext/entry/owned-memory limits
and lock-before-reload atomic mutation that preserves unrelated concurrent
leases (DEF-368). Local session/cache/machine-key data and locks use strict
bounded shipped-Unix regular-file openers; each state owns only one deterministic
pending name plus its exact released temp spelling, and immediately parent-syncs
each successful exact-residue unlink. Logout and broker-confirmed
machine revoke use lock-owned parent-synced deletion (DEF-376/378/381). Branch
machine registration holds the process/Unix lock across strict final/receipt
preflight, blocking POST, and no-clobber create-if-absent publication. A synced
exact `.pending` or `.tmp` receipt is recovered before any retry POST, and
synchronous unpublished failure compensates remotely only when local receipt
cleanup is certain. The 0.3.3 PR-3 client legs (2026-08-16) close the
revoke-intent crash gap locally: a durable fsynced
`machines/<team>.json.revoking` intent is written under the state lock before
the broker DELETE and consumed only after durable local cleanup, both
registration and revoke resume a recorded revoke first (a surviving identity
or receipt under an intent is revoke-in-progress, never recovered as live;
an already-absent machine is tolerated only under an intent), and the
registration POST carries a deterministic `Idempotency-Key` derived from
`(team_id, verifying key)` — a broker that ignores it sees unchanged behavior.
DEF-379 stays open on the broker-side legs alone. **Broker asks (Website3
repo):** (1) honor `Idempotency-Key` on `POST /teams/machines` so duplicate
submissions of one `(team_id, verifying key)` identity commit at most one
machine; (2) make machine DELETE idempotent, answering an already-revoked
machine with 404/success semantics safe to treat as committed; (3) expose an
authoritative machine lookup so a client can reconcile a lost or undecodable
2xx without a second POST. The local file formats are schema-pinned
(DEF-382 closed): absent means version 1, writers stamp the current pin, a
newer stamp is a typed refusal, and the revoke intent is born pinned.

## Daemon attachment T1

- Team accounts use `website-broker` OAuth leases only.
- Lease renewal is due before broker or provider-token expiry.
- Broker denial disables use; bounded transport grace never overrides denial.
- Human scheduled moves may be discovered through broker inventory and must be
  proven by a second lease. Machine destination discovery is not implemented.
- Same-team overflow protects mixed single-operator daemons, but it is
  not a request-level tenant firewall.
- Team CLI is thin-client state; the daemon stores no membership/role database.

Known CLI contract gaps are explicit: description, member roster, and safe
`--from-local` credential migration require broker/bootstrap contracts that do
not exist.

## Shadow isolation T2

- Lane/breaker/calibration partitions include authority.
- Paid entitlements use `(authority,pool)` domains and whole-authority refresh.
- Namespace catalog/quarantine survives restart.
- Team/account/member cumulative burn survives observation GC; member/session
  retention debt is explicit.
- Team projections are read-only; no serve path consumes team shadow budgets.
- Typed lease debit receipts make terminal/restart recycling exact.

## Gateway T3

T3 starts only after the target pool has completed Milestone-C rehearsal and
operator-authorized cutover. It adds:

1. broker-minted request grants with team, actor/member, provider scope,
   concurrency, expiry, nonce, and audience;
2. authentication before candidate enumeration;
3. router filtering to exactly the granted team's accounts;
4. actuating `(team,pool)` budgets and honest capacity waits;
5. length-prefixed per-member fairness domains;
6. authoritative per-team gateway burn;
7. static metered-key participation only because grant denial, not client key
   possession, becomes the revocation boundary.

T3 must not add tenant checks to the legacy actuator.

## Credential bootstrap

Team credentials live in per-team Doppler projects and only references cross the
broker management API. The missing safe migration must avoid secret values in
argv, shell history, logs, temp files, tracked files, and dual provider refresh
stores. Daemon is stopped during migration; broker becomes sole refresher;
rollback restores deliberately from Doppler.

## Acceptance

- Recorded fixtures are re-diffed against authenticated deployed broker
  responses per release.
- Membership, kind, enabled, step-up, scheduled move, and audit atomicity each
  have server-side denial/sabotage legs.
- Authority/actor stamping is proven through both real provider serve loops.
- Cross-team money/breaker/router/grant/revocation/fairness isolation is attacked
  under sabotage.
- Credential migration leaves zero team material in the enumerated local stores
  after a full renewal cycle and can restore from Doppler by an operator-run
  procedure.
