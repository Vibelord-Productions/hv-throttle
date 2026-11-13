//! Native MCP facade for the `credential:lease` workspace authority.
//!
//! This module mints short-lived, revocable, workspace-scoped credential
//! leases. It is the third workspace-native tool family beside `governance`
//! and `capacity`: it exposes `definitions()` and `dispatch()`, maps its
//! mutations to the `credential:lease` grant, requires a bound workspace, and
//! refuses before write-ahead capture when that grant is missing.
//!
//! It creates no credential source of its own. The actual mint/renew/revoke of
//! scoped material is an INJECTED [`LeaseBackend`] seam. The returned handle is
//! kept opaque from day one so the real backend can be swapped in without the
//! daemon noticing (see `docs/authord/architecture/identity-and-credentials.md`
//! §4). Lease material is wrapped in [`Redacted`]: its `Debug` and `Serialize`
//! are redacted and the tool results never carry raw material, so a lease can
//! never reach a log line, a `Debug` render, or the capture ledger.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::protocol::{read_tool, write_tool, ToolDescriptor};

/// Default lease lifetime when a caller names no explicit `ttlMs`.
const DEFAULT_LEASE_TTL_MS: u64 = 15 * 60 * 1_000;
/// Family-side ceiling on any lease lifetime. A backend may clamp further; it
/// may never extend past this. Matches the Throttle RC 8-hour session TTL.
const MAX_LEASE_TTL_MS: u64 = 8 * 60 * 60 * 1_000;

/// Secret lease material that must never reach a log line, a `Debug` render, or
/// the capture ledger. `Debug` and `Serialize` are redacted; the raw bytes are
/// reachable only through the explicit [`Redacted::expose`] accessor, which the
/// future transport-time resolver calls and the tool results never do.
///
/// Dropping one wipes the buffer in place ([`Redacted::wipe`]). W2 made that
/// load-bearing: an integration lease's OAuth access token now lives in this
/// type inside a cache that REPLACES entries every refresh, so without the
/// wipe each rotation would leave a readable copy of a live upstream bearer in
/// freed heap for the remainder of the process.
#[derive(Clone)]
pub struct Redacted(String);

impl Redacted {
    pub fn new(material: impl Into<String>) -> Self {
        Self(material.into())
    }

    /// The one explicit way to raw material. Named so `grep -rn '\.expose('`
    /// enumerates every site that touches a secret.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Best-effort in-place wipe of the material.
    ///
    /// [`Drop`] calls exactly this and nothing else. It is a named method
    /// rather than an inline `Drop` body so the wipe is PROVABLE: a test can
    /// drive it while the allocation is still owned, instead of reading freed
    /// memory to check what the destructor did. `String::zeroize` zeroes the
    /// bytes and then clears the length, keeping the capacity, so the
    /// assertion reads a buffer this value still owns.
    ///
    /// Best-effort by nature: a `clone()` taken earlier, a `String` the value
    /// was built from and moved out of, or a re-allocation from an earlier
    /// push are all outside its reach. It closes the common case — a replaced
    /// cache entry — not every copy the type system permits.
    fn wipe(&mut self) {
        use zeroize::Zeroize as _;
        self.0.zeroize();
    }
}

impl Drop for Redacted {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for Redacted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Redacted(<redacted>)")
    }
}

impl Serialize for Redacted {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("<redacted>")
    }
}

/// The bound workspace and principal a lease is scoped to. Together they answer
/// "who leased what, under whose grant" and bound the `leases` listing.
#[derive(Clone, Debug)]
pub struct LeaseScope {
    pub workspace: String,
    pub principal: String,
}

/// A single authority (scope) the backend will lease for a principal.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseAuthority {
    pub authority: String,
    pub description: String,
    pub max_ttl_ms: u64,
}

/// Metadata about one lease. Deliberately free of raw material, so it is safe
/// to serialize into a tool result and into the capture ledger.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseRecord {
    pub lease_id: String,
    pub authority: String,
    pub workspace: String,
    pub principal: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
}

/// An exact, family-clamped request the backend turns into scoped material.
#[derive(Clone, Debug)]
pub struct MintRequest {
    pub scope: LeaseScope,
    pub authority: String,
    pub ttl_ms: u64,
}

/// The backend's answer to a mint or renew: safe metadata, an opaque handle for
/// the caller, and the redacted scoped material for the transport-time resolver.
#[derive(Debug)]
pub struct MintedLease {
    pub record: LeaseRecord,
    /// Opaque reference the caller receives; never the material itself.
    pub handle: String,
    /// Scoped bearer, redacted. The tool results never surface this.
    pub material: Redacted,
}

/// The injected credential-source seam.
///
/// The native family owns grant-gating, refuse-before-capture, request shape
/// validation, TTL clamping, and redaction. It never owns the credential source
/// itself. The real backend (a separate, operator-gated wave — L7 / O-A) is the
/// BW platform `CreateAccessToken` / `UpdateAccessToken` / `DeleteAccessTokens`
/// surface, exchanging an OIDC subject for a token scoped to one workspace
/// (`docs/authord/architecture/identity-and-credentials.md` §4). Until it lands,
/// no backend is installed and the family is not advertised — the same
/// fail-closed posture that `tool_gateway::credentials` takes for uninstalled
/// keychain/OAuth custody providers. Transport-time resolution of a returned
/// handle back to material is the existing `CredentialProvider` path (a future
/// `CredentialRef` variant), out of scope for this wave.
pub trait LeaseBackend: Send + Sync {
    /// What this principal may lease here. Read-only; never mints.
    fn authorities(&self, scope: &LeaseScope) -> Result<Vec<LeaseAuthority>>;
    /// Mint one scoped, short-lived, revocable lease.
    fn mint(&self, request: &MintRequest) -> Result<MintedLease>;
    /// Extend an existing unexpired lease by id.
    fn renew(&self, scope: &LeaseScope, lease_id: &str, ttl_ms: u64) -> Result<MintedLease>;
    /// Revoke one lease by id, now.
    fn revoke(&self, scope: &LeaseScope, lease_id: &str) -> Result<LeaseRecord>;
    /// Active (unexpired, unrevoked) leases for the scope. Metadata only.
    fn leases(&self, scope: &LeaseScope) -> Result<Vec<LeaseRecord>>;
}

#[derive(Clone)]
pub struct CredentialMcp {
    backend: Arc<dyn LeaseBackend>,
}

impl CredentialMcp {
    pub fn new(backend: Arc<dyn LeaseBackend>) -> Self {
        Self { backend }
    }

    pub fn definitions() -> Vec<ToolDescriptor> {
        vec![
            read_tool(
                "credential__authorities",
                "List the credential authorities this bound workspace and principal may lease; this mints nothing.",
                json!({"type":"object","properties":{},"additionalProperties":false}),
            ),
            read_tool(
                "credential__preview_lease",
                "Dry-run a lease: report the scope, clamped TTL, and expiry a mint would produce without minting or capturing anything.",
                lease_request_schema(),
            ),
            write_tool(
                "credential__lease",
                "Mint one short-lived, revocable, workspace-scoped credential lease and return an opaque handle; requires the credential:lease grant.",
                lease_request_schema(),
            ),
            write_tool(
                "credential__renew",
                "Extend one unexpired lease by its id before it expires; requires the credential:lease grant.",
                json!({"type":"object","properties":{"leaseId":{"type":"string"},"ttlMs":{"type":"integer","minimum":1}},"required":["leaseId"],"additionalProperties":false}),
            ),
            write_tool(
                "credential__revoke",
                "Revoke one lease by its id immediately; requires the credential:lease grant.",
                json!({"type":"object","properties":{"leaseId":{"type":"string"}},"required":["leaseId"],"additionalProperties":false}),
            ),
            read_tool(
                "credential__leases",
                "List the active leases held for this bound workspace and principal, with their expiries; material is never returned.",
                json!({"type":"object","properties":{},"additionalProperties":false}),
            ),
        ]
    }

    pub fn dispatch(
        &self,
        name: &str,
        arguments: Value,
        workspace: &str,
        principal: &str,
    ) -> Result<Value> {
        let scope = LeaseScope {
            workspace: workspace.to_owned(),
            principal: principal.to_owned(),
        };
        match name {
            "credential__authorities" => self.authorities(&scope),
            "credential__preview_lease" => self.preview_lease(&scope, arguments),
            "credential__lease" => self.lease(&scope, arguments),
            "credential__renew" => self.renew(&scope, arguments),
            "credential__revoke" => self.revoke(&scope, arguments),
            "credential__leases" => self.leases(&scope),
            _ => bail!("unknown native credential tool '{name}'"),
        }
    }

    fn authorities(&self, scope: &LeaseScope) -> Result<Value> {
        let authorities = self.backend.authorities(scope)?;
        Ok(json!({
            "workspace":scope.workspace,
            "principal":scope.principal,
            "authorities":authorities,
        }))
    }

    fn preview_lease(&self, scope: &LeaseScope, arguments: Value) -> Result<Value> {
        let authority = string_arg(&arguments, "authority")?.to_owned();
        let requested_ttl = optional_ttl_arg(&arguments)?;
        // Read the backend's authority list so a preview refuses a scope the
        // principal cannot lease and clamps to that authority's own ceiling —
        // all without touching the mint path.
        let allowed = self.backend.authorities(scope)?;
        let matched = allowed
            .iter()
            .find(|candidate| candidate.authority == authority)
            .with_context(|| {
                format!("credential authority '{authority}' is not leasable in this workspace")
            })?;
        let ttl_ms = effective_ttl(requested_ttl).min(matched.max_ttl_ms);
        let would_expire_at_ms = now_ms().saturating_add(ttl_ms);
        Ok(json!({
            "workspace":scope.workspace,
            "principal":scope.principal,
            "authority":authority,
            "ttlMs":ttl_ms,
            "wouldExpireAtMs":would_expire_at_ms,
            "scoped":true,
            "mint":false,
        }))
    }

    fn lease(&self, scope: &LeaseScope, arguments: Value) -> Result<Value> {
        let authority = string_arg(&arguments, "authority")?.to_owned();
        let ttl_ms = effective_ttl(optional_ttl_arg(&arguments)?);
        let minted = self.backend.mint(&MintRequest {
            scope: scope.clone(),
            authority,
            ttl_ms,
        })?;
        lease_handle_response(&minted)
    }

    fn renew(&self, scope: &LeaseScope, arguments: Value) -> Result<Value> {
        let lease_id = string_arg(&arguments, "leaseId")?;
        let ttl_ms = effective_ttl(optional_ttl_arg(&arguments)?);
        let minted = self.backend.renew(scope, lease_id, ttl_ms)?;
        lease_handle_response(&minted)
    }

    fn revoke(&self, scope: &LeaseScope, arguments: Value) -> Result<Value> {
        let lease_id = string_arg(&arguments, "leaseId")?;
        let record = self.backend.revoke(scope, lease_id)?;
        Ok(serde_json::to_value(record)?)
    }

    fn leases(&self, scope: &LeaseScope) -> Result<Value> {
        let leases = self.backend.leases(scope)?;
        Ok(json!({
            "workspace":scope.workspace,
            "principal":scope.principal,
            "leases":leases,
        }))
    }
}

/// Build a lease result from safe metadata plus the opaque handle. The redacted
/// `material` is deliberately excluded, so no raw secret enters the result Value
/// that the gateway captures into its ledger.
fn lease_handle_response(minted: &MintedLease) -> Result<Value> {
    let mut value = serde_json::to_value(&minted.record)?;
    if let Some(object) = value.as_object_mut() {
        object.insert("handle".to_owned(), json!(minted.handle));
    }
    Ok(value)
}

fn lease_request_schema() -> Value {
    json!({
        "type":"object",
        "properties":{
            "authority":{"type":"string","minLength":1,"maxLength":256},
            "ttlMs":{"type":"integer","minimum":1}
        },
        "required":["authority"],
        "additionalProperties":false
    })
}

fn effective_ttl(requested: Option<u64>) -> u64 {
    match requested {
        Some(ms) => ms.clamp(1, MAX_LEASE_TTL_MS),
        None => DEFAULT_LEASE_TTL_MS,
    }
}

fn optional_ttl_arg(arguments: &Value) -> Result<Option<u64>> {
    match arguments.get("ttlMs") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .context("credential ttlMs must be a non-negative integer"),
    }
}

fn string_arg<'a>(arguments: &'a Value, name: &str) -> Result<&'a str> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string argument '{name}'"))
}

fn now_ms() -> u64 {
    crate::state::now_ms_pub()
}

/// The single authority this cupboard leases: the bound workspace's managed-local
/// bearer. Named so the scoped O-A successor can lease the SAME authority id with
/// no change to the Author consumer.
const CUPBOARD_AUTHORITY: &str = "bw:workspace";

/// PRODUCTION [`LeaseBackend`] — the sanctioned first-cut "cupboard bearer".
///
/// `docs/authord/architecture/identity-and-credentials.md` §4 keeps the lease
/// return type opaque from day one precisely so a temporary stand-in can ship
/// while the scoped BW-platform exchange is built, and explicitly sanctions that
/// stand-in: "If the scoped platform path is not ready at first cut, a cupboard
/// bearer may ship as a temporary stand-in behind the same opaque return, but the
/// target is scoped." This is that first cut — the single load-bearing change
/// that makes the `credential:lease` family LIVE for Authord/Cadence.
///
/// The leased material is the workspace's EXISTING managed-local bearer — the
/// real per-install credential the daemon already holds
/// ([`throttle_base::ManagedLocalClientTokens`]) — so a resolved lease is a
/// WORKING credential for the governed local surface, never a fabricated token.
/// Because the family's tool result excludes the material and the handle is
/// opaque, the daemon cannot tell this cupboard from the scoped successor: the
/// real backend (operator gate O-A / wave L7 — the BW `CreateAccessToken` /
/// `UpdateAccessToken` / `DeleteAccessTokens` OIDC→scoped-token exchange) swaps
/// in with no change to this family or to the Author consumer.
///
/// Known cupboard limitation, documented in §4 and accepted for the first cut:
/// the underlying bearer keeps its own lifetime, so this backend's TTL and
/// revocation are governance-layer bookkeeping ("who leased what, until when"),
/// not cryptographic scoping. The O-A successor makes them real. The security
/// posture the FAMILY owns is unchanged by that swap: [`Redacted`] material, TTL
/// clamped to DEFAULT 15m / MAX 8h, mint gated behind the `credential:lease`
/// grant, and refuse-before-capture.
pub struct CupboardLeaseBackend {
    /// The managed-local bearer handed back through a resolved lease, redacted
    /// at rest so it can never reach a `Debug`, a log line, or the ledger.
    material: Redacted,
    /// Issued leases, keyed by lease id, for renew/revoke/list bookkeeping.
    store: Mutex<BTreeMap<String, LeaseRecord>>,
}

impl CupboardLeaseBackend {
    /// Construct from an explicit managed-local bearer. Returns `None` when the
    /// bearer is empty, so an install without a usable source stays fail-closed
    /// (the family is simply not advertised), exactly as an uninstalled
    /// keychain/OAuth custody provider does.
    pub fn from_source_bearer(bearer: &str) -> Option<Self> {
        if bearer.is_empty() {
            return None;
        }
        Some(Self {
            material: Redacted::new(bearer),
            store: Mutex::new(BTreeMap::new()),
        })
    }

    /// Wire-time constructor: source the cupboard bearer from the managed-local
    /// tokens the daemon already established during its one strict install-identity
    /// transaction. `None` (fail-closed) when no bearer is available.
    pub fn from_managed_tokens(tokens: &throttle_base::ManagedLocalClientTokens) -> Option<Self> {
        Self::from_source_bearer(tokens.bridge())
    }

    /// The per-authority TTL ceiling, or `None` for an authority this cupboard
    /// does not lease (an unknown authority is refused, never silently minted).
    fn authority_ceiling(authority: &str) -> Option<u64> {
        (authority == CUPBOARD_AUTHORITY).then_some(MAX_LEASE_TTL_MS)
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, LeaseRecord>> {
        self.store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Every lease carries the same redacted managed-local bearer. Cloning the
    /// [`Redacted`] keeps the material behind its accessor; the raw string is
    /// never handled here.
    fn mint_material(&self) -> Redacted {
        self.material.clone()
    }
}

impl LeaseBackend for CupboardLeaseBackend {
    fn authorities(&self, _scope: &LeaseScope) -> Result<Vec<LeaseAuthority>> {
        Ok(vec![LeaseAuthority {
            authority: CUPBOARD_AUTHORITY.to_owned(),
            description:
                "Managed-local bearer for the bound workspace (cupboard first cut; the O-A scoped BW-platform token is the successor)."
                    .to_owned(),
            max_ttl_ms: MAX_LEASE_TTL_MS,
        }])
    }

    fn mint(&self, request: &MintRequest) -> Result<MintedLease> {
        // Clamp again at the backend even though the family already clamped to
        // the global MAX: the authority's own ceiling may be tighter, and a mint
        // must never outlive it.
        let ceiling = Self::authority_ceiling(&request.authority).with_context(|| {
            format!(
                "credential authority '{}' is not leasable in this workspace",
                request.authority
            )
        })?;
        let ttl_ms = request.ttl_ms.min(ceiling);
        let lease_id = uuid::Uuid::new_v4().to_string();
        let now = now_ms();
        let record = LeaseRecord {
            lease_id: lease_id.clone(),
            authority: request.authority.clone(),
            workspace: request.scope.workspace.clone(),
            principal: request.scope.principal.clone(),
            issued_at_ms: now,
            expires_at_ms: now.saturating_add(ttl_ms),
            revoked: false,
        };
        self.locked().insert(lease_id.clone(), record.clone());
        Ok(MintedLease {
            record,
            handle: format!("credlease:{lease_id}"),
            material: self.mint_material(),
        })
    }

    fn renew(&self, scope: &LeaseScope, lease_id: &str, ttl_ms: u64) -> Result<MintedLease> {
        let now = now_ms();
        let mut store = self.locked();
        let record = store
            .get_mut(lease_id)
            .filter(|record| {
                record.workspace == scope.workspace
                    && record.principal == scope.principal
                    && !record.revoked
                    && record.expires_at_ms > now
            })
            .context("credential lease is unknown, foreign, revoked, or expired")?;
        let ceiling = Self::authority_ceiling(&record.authority).unwrap_or(MAX_LEASE_TTL_MS);
        record.expires_at_ms = now.saturating_add(ttl_ms.min(ceiling));
        Ok(MintedLease {
            record: record.clone(),
            handle: format!("credlease:{lease_id}"),
            material: self.mint_material(),
        })
    }

    fn revoke(&self, scope: &LeaseScope, lease_id: &str) -> Result<LeaseRecord> {
        let mut store = self.locked();
        let record = store
            .get_mut(lease_id)
            .filter(|record| {
                record.workspace == scope.workspace && record.principal == scope.principal
            })
            .context("credential lease is unknown or foreign")?;
        record.revoked = true;
        Ok(record.clone())
    }

    fn leases(&self, scope: &LeaseScope) -> Result<Vec<LeaseRecord>> {
        let now = now_ms();
        Ok(self
            .locked()
            .values()
            .filter(|record| {
                record.workspace == scope.workspace
                    && record.principal == scope.principal
                    && !record.revoked
                    && record.expires_at_ms > now
            })
            .cloned()
            .collect())
    }
}

/// An in-memory [`LeaseBackend`] test double, shared by this module's tests and
/// the runtime-level refuse-before-capture detector. It counts every mint,
/// renew, and revoke so a test can prove a refused call never reached the
/// backend, and it mints a fixed canary so the redaction pin has a secret to
/// hunt for.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// The material every test-double lease carries. A grep for this string in
    /// any log, ledger, or tool result is a redaction failure.
    pub(crate) const LEASE_MATERIAL_CANARY: &str = "credential-lease-material-canary-never-log";

    pub(crate) struct CountingLeaseBackend {
        pub(crate) mints: Arc<AtomicUsize>,
        pub(crate) renews: Arc<AtomicUsize>,
        pub(crate) revokes: Arc<AtomicUsize>,
        store: Mutex<BTreeMap<String, LeaseRecord>>,
    }

    impl CountingLeaseBackend {
        pub(crate) fn new() -> Self {
            Self {
                mints: Arc::new(AtomicUsize::new(0)),
                renews: Arc::new(AtomicUsize::new(0)),
                revokes: Arc::new(AtomicUsize::new(0)),
                store: Mutex::new(BTreeMap::new()),
            }
        }

        fn known_authority(authority: &str) -> Option<LeaseAuthority> {
            match authority {
                "workspace:read" => Some(LeaseAuthority {
                    authority: authority.to_owned(),
                    description: "read the bound workspace".to_owned(),
                    max_ttl_ms: 60 * 60 * 1_000,
                }),
                "workspace:write" => Some(LeaseAuthority {
                    authority: authority.to_owned(),
                    description: "write the bound workspace".to_owned(),
                    max_ttl_ms: 15 * 60 * 1_000,
                }),
                _ => None,
            }
        }

        fn locked(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, LeaseRecord>> {
            self.store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    impl LeaseBackend for CountingLeaseBackend {
        fn authorities(&self, _scope: &LeaseScope) -> Result<Vec<LeaseAuthority>> {
            Ok(vec![
                Self::known_authority("workspace:read").unwrap(),
                Self::known_authority("workspace:write").unwrap(),
            ])
        }

        fn mint(&self, request: &MintRequest) -> Result<MintedLease> {
            if Self::known_authority(&request.authority).is_none() {
                bail!(
                    "credential authority '{}' is not leasable",
                    request.authority
                );
            }
            self.mints.fetch_add(1, Ordering::SeqCst);
            let lease_id = uuid::Uuid::new_v4().to_string();
            let now = now_ms();
            let record = LeaseRecord {
                lease_id: lease_id.clone(),
                authority: request.authority.clone(),
                workspace: request.scope.workspace.clone(),
                principal: request.scope.principal.clone(),
                issued_at_ms: now,
                expires_at_ms: now.saturating_add(request.ttl_ms),
                revoked: false,
            };
            self.locked().insert(lease_id.clone(), record.clone());
            Ok(MintedLease {
                record,
                handle: format!("lease-handle:{lease_id}"),
                material: Redacted::new(LEASE_MATERIAL_CANARY),
            })
        }

        fn renew(&self, scope: &LeaseScope, lease_id: &str, ttl_ms: u64) -> Result<MintedLease> {
            self.renews.fetch_add(1, Ordering::SeqCst);
            let mut store = self.locked();
            let record = store
                .get_mut(lease_id)
                .filter(|record| {
                    record.workspace == scope.workspace
                        && record.principal == scope.principal
                        && !record.revoked
                })
                .context("credential lease is unknown, foreign, or revoked")?;
            record.expires_at_ms = now_ms().saturating_add(ttl_ms);
            Ok(MintedLease {
                record: record.clone(),
                handle: format!("lease-handle:{lease_id}"),
                material: Redacted::new(LEASE_MATERIAL_CANARY),
            })
        }

        fn revoke(&self, scope: &LeaseScope, lease_id: &str) -> Result<LeaseRecord> {
            self.revokes.fetch_add(1, Ordering::SeqCst);
            let mut store = self.locked();
            let record = store
                .get_mut(lease_id)
                .filter(|record| {
                    record.workspace == scope.workspace && record.principal == scope.principal
                })
                .context("credential lease is unknown or foreign")?;
            record.revoked = true;
            Ok(record.clone())
        }

        fn leases(&self, scope: &LeaseScope) -> Result<Vec<LeaseRecord>> {
            let now = now_ms();
            Ok(self
                .locked()
                .values()
                .filter(|record| {
                    record.workspace == scope.workspace
                        && record.principal == scope.principal
                        && !record.revoked
                        && record.expires_at_ms > now
                })
                .cloned()
                .collect())
        }
    }
}

#[cfg(test)]
// Existing std::slice::from_raw_parts calls inspect the live allocation after wiping.
#[allow(unsafe_code)]
mod tests {
    use super::testing::{CountingLeaseBackend, LEASE_MATERIAL_CANARY};
    use super::*;
    use std::sync::atomic::Ordering;

    fn scope() -> (String, String) {
        ("calm-river-owl".to_owned(), "claude".to_owned())
    }

    fn mcp() -> (CredentialMcp, Arc<CountingLeaseBackend>) {
        let backend = Arc::new(CountingLeaseBackend::new());
        (CredentialMcp::new(backend.clone()), backend)
    }

    /// SABOTAGE-MARKER: redacted_material_is_wiped_in_place_on_drop
    ///
    /// Two halves, because neither alone is a detector:
    ///
    /// 1. **The wipe really zeroes the buffer.** Driven through
    ///    [`Redacted::wipe`] — the entire body of `Drop` — while the value
    ///    still OWNS its allocation, so the assertion reads live memory
    ///    rather than guessing what a destructor did to freed heap. Reverting
    ///    `wipe` to a no-op reds this.
    /// 2. **`Drop` is actually implemented.** The `T: Drop` bound below is a
    ///    COMPILE-time pin: delete `impl Drop for Redacted` and this file
    ///    stops compiling. Without it, half 1 would keep passing over a type
    ///    whose destructor never runs the wipe at all — exactly the arm the
    ///    plan names ("remove `impl Drop for Redacted` ⇒ red").
    #[test]
    fn redacted_material_is_wiped_in_place_on_drop() {
        const CANARY: &str = "integration-access-token-canary-never-report-0123456789";

        // `drop_bounds` suggests `std::mem::needs_drop` instead. That would be
        // VACUOUS here: `Redacted` wraps a `String`, which needs dropping
        // whether or not this type has a `Drop` impl of its own, so
        // `needs_drop::<Redacted>()` is `true` even with the wipe deleted.
        // The bound is used precisely for what the lint warns it means — "this
        // type has its own `Drop` impl" — which is the property under test.
        #[allow(drop_bounds)]
        fn requires_a_drop_impl<T: Drop>() {}
        requires_a_drop_impl::<Redacted>();

        let mut secret = Redacted::new(CANARY);
        let pointer = secret.expose().as_ptr();
        let length = secret.expose().len();
        assert_eq!(length, CANARY.len());

        secret.wipe();

        assert_eq!(secret.expose(), "", "the wipe clears the exposed material");
        // SAFETY: `secret` is alive and still owns this allocation —
        // `String::zeroize` zeroes the bytes and clears the LENGTH, keeping
        // the capacity — so `length` bytes from `pointer` stay inside a
        // buffer this value owns. Nothing freed is read.
        let buffer = unsafe { std::slice::from_raw_parts(pointer, length) };
        assert!(
            buffer.iter().all(|byte| *byte == 0),
            "the material must be zeroed in place, not merely dropped"
        );
        assert!(
            !String::from_utf8_lossy(buffer).contains(CANARY),
            "the canary must not survive the wipe"
        );
    }

    #[test]
    fn surface_is_exactly_the_six_credential_tools_with_a_read_write_split() {
        let tools = CredentialMcp::definitions();
        let names = tools
            .iter()
            .map(|tool| tool.name.clone())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            vec![
                "credential__authorities",
                "credential__preview_lease",
                "credential__lease",
                "credential__renew",
                "credential__revoke",
                "credential__leases",
            ]
        );
        assert!(names.iter().all(|name| name.starts_with("credential__")));
        // Reads (authorities/preview_lease/leases) carry no write effect; the
        // three mutations do — this is what gates them behind credential:lease.
        let effect = |name: &str| {
            tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap()
                .annotation_effect()
        };
        assert!(effect("credential__authorities").is_none());
        assert!(effect("credential__preview_lease").is_none());
        assert!(effect("credential__leases").is_none());
        assert_eq!(
            effect("credential__lease"),
            Some(super::super::registry::EffectClass::Write)
        );
        assert_eq!(
            effect("credential__renew"),
            Some(super::super::registry::EffectClass::Write)
        );
        assert_eq!(
            effect("credential__revoke"),
            Some(super::super::registry::EffectClass::Write)
        );
    }

    #[test]
    fn authorities_lists_what_may_be_leased_without_minting() {
        let (mcp, backend) = mcp();
        let (workspace, principal) = scope();
        let value = mcp
            .dispatch("credential__authorities", json!({}), &workspace, &principal)
            .unwrap();
        let listed = value["authorities"].as_array().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0]["authority"], "workspace:read");
        assert_eq!(listed[0]["maxTtlMs"], 60 * 60 * 1_000);
        assert_eq!(backend.mints.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn preview_lease_mints_nothing_and_clamps_to_the_authority_ceiling() {
        let (mcp, backend) = mcp();
        let (workspace, principal) = scope();
        // Ask for more than workspace:write's 15-minute ceiling.
        let value = mcp
            .dispatch(
                "credential__preview_lease",
                json!({"authority":"workspace:write","ttlMs": 24 * 60 * 60 * 1_000u64}),
                &workspace,
                &principal,
            )
            .unwrap();
        assert_eq!(value["mint"], json!(false));
        assert_eq!(value["scoped"], json!(true));
        assert_eq!(value["ttlMs"], json!(15 * 60 * 1_000));
        assert_eq!(backend.mints.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn preview_lease_refuses_an_unleasable_authority() {
        let (mcp, backend) = mcp();
        let (workspace, principal) = scope();
        assert!(mcp
            .dispatch(
                "credential__preview_lease",
                json!({"authority":"root:everything"}),
                &workspace,
                &principal,
            )
            .is_err());
        assert_eq!(backend.mints.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn lease_mints_once_and_returns_an_opaque_handle() {
        let (mcp, backend) = mcp();
        let (workspace, principal) = scope();
        let value = mcp
            .dispatch(
                "credential__lease",
                json!({"authority":"workspace:read"}),
                &workspace,
                &principal,
            )
            .unwrap();
        assert_eq!(backend.mints.load(Ordering::SeqCst), 1);
        assert!(value["leaseId"].as_str().is_some());
        assert!(value["handle"]
            .as_str()
            .unwrap()
            .starts_with("lease-handle:"));
        assert_eq!(value["authority"], "workspace:read");
        assert_eq!(value["revoked"], json!(false));
        // A default lease uses the family default TTL.
        assert_eq!(
            value["expiresAtMs"].as_u64().unwrap() - value["issuedAtMs"].as_u64().unwrap(),
            DEFAULT_LEASE_TTL_MS
        );
    }

    #[test]
    fn revoke_then_leases_reflects_the_revocation() {
        let (mcp, backend) = mcp();
        let (workspace, principal) = scope();
        let leased = mcp
            .dispatch(
                "credential__lease",
                json!({"authority":"workspace:read"}),
                &workspace,
                &principal,
            )
            .unwrap();
        let lease_id = leased["leaseId"].as_str().unwrap().to_owned();

        let before = mcp
            .dispatch("credential__leases", json!({}), &workspace, &principal)
            .unwrap();
        assert_eq!(before["leases"].as_array().unwrap().len(), 1);

        let revoked = mcp
            .dispatch(
                "credential__revoke",
                json!({"leaseId":lease_id}),
                &workspace,
                &principal,
            )
            .unwrap();
        assert_eq!(revoked["revoked"], json!(true));
        assert_eq!(backend.revokes.load(Ordering::SeqCst), 1);

        let after = mcp
            .dispatch("credential__leases", json!({}), &workspace, &principal)
            .unwrap();
        assert_eq!(after["leases"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn renew_extends_an_existing_lease() {
        let (mcp, backend) = mcp();
        let (workspace, principal) = scope();
        let leased = mcp
            .dispatch(
                "credential__lease",
                json!({"authority":"workspace:read","ttlMs": 60_000u64}),
                &workspace,
                &principal,
            )
            .unwrap();
        let lease_id = leased["leaseId"].as_str().unwrap().to_owned();
        let first_expiry = leased["expiresAtMs"].as_u64().unwrap();

        let renewed = mcp
            .dispatch(
                "credential__renew",
                json!({"leaseId":lease_id, "ttlMs": 60 * 60 * 1_000u64}),
                &workspace,
                &principal,
            )
            .unwrap();
        assert_eq!(backend.renews.load(Ordering::SeqCst), 1);
        assert!(renewed["expiresAtMs"].as_u64().unwrap() >= first_expiry);
    }

    // Redaction pin. The lease material is a fixed canary; prove it appears in
    // none of the four places a secret could leak: the minted type's Debug, its
    // serde form, the tool result the gateway captures, and a formatted record.
    #[test]
    fn lease_material_never_appears_in_debug_serde_or_the_tool_result() {
        let backend = CountingLeaseBackend::new();
        let (workspace, principal) = scope();
        let minted = backend
            .mint(&MintRequest {
                scope: LeaseScope {
                    workspace: workspace.clone(),
                    principal: principal.clone(),
                },
                authority: "workspace:read".to_owned(),
                ttl_ms: DEFAULT_LEASE_TTL_MS,
            })
            .unwrap();

        // The accessor is the only route to the raw material.
        assert_eq!(minted.material.expose(), LEASE_MATERIAL_CANARY);
        // Debug of the whole minted lease is redacted.
        assert!(!format!("{minted:?}").contains(LEASE_MATERIAL_CANARY));
        assert!(format!("{minted:?}").contains("<redacted>"));
        // Serialized material is redacted.
        assert_eq!(
            serde_json::to_string(&minted.material).unwrap(),
            "\"<redacted>\""
        );
        // The record carries no material at all.
        assert!(!serde_json::to_string(&minted.record)
            .unwrap()
            .contains(LEASE_MATERIAL_CANARY));

        // The tool result that the gateway records into its capture ledger never
        // carries the material.
        let mcp = CredentialMcp::new(Arc::new(backend));
        let result = mcp
            .dispatch(
                "credential__lease",
                json!({"authority":"workspace:read"}),
                &workspace,
                &principal,
            )
            .unwrap();
        assert!(!result.to_string().contains(LEASE_MATERIAL_CANARY));
    }

    #[test]
    fn unknown_tool_is_refused() {
        let (mcp, _) = mcp();
        let (workspace, principal) = scope();
        assert!(mcp
            .dispatch("credential__nope", json!({}), &workspace, &principal)
            .is_err());
    }

    // -------------------------------------------------------------------------
    // Production cupboard backend (the sanctioned first cut).
    // -------------------------------------------------------------------------

    /// A stand-in for the managed-local bearer. A grep for this string in any
    /// log, ledger, or tool result is a redaction failure.
    const CUPBOARD_CANARY: &str = "cupboard-bearer-canary-never-log";

    fn cupboard_mcp() -> CredentialMcp {
        CredentialMcp::new(Arc::new(
            CupboardLeaseBackend::from_source_bearer(CUPBOARD_CANARY).unwrap(),
        ))
    }

    #[test]
    fn cupboard_from_empty_bearer_is_none_but_a_real_bearer_constructs() {
        // The fail-closed seam: no source bearer ⇒ no backend ⇒ the family does
        // not advertise, exactly as an uninstalled custody provider.
        assert!(CupboardLeaseBackend::from_source_bearer("").is_none());
        assert!(CupboardLeaseBackend::from_source_bearer("x").is_some());
    }

    #[test]
    fn cupboard_authorities_lists_the_workspace_bearer_without_minting() {
        let mcp = cupboard_mcp();
        let (workspace, principal) = scope();
        let value = mcp
            .dispatch("credential__authorities", json!({}), &workspace, &principal)
            .unwrap();
        let listed = value["authorities"].as_array().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["authority"], CUPBOARD_AUTHORITY);
        assert_eq!(listed[0]["maxTtlMs"], MAX_LEASE_TTL_MS);
    }

    #[test]
    fn cupboard_lease_renew_revoke_and_list_round_trip() {
        let mcp = cupboard_mcp();
        let (workspace, principal) = scope();

        let leased = mcp
            .dispatch(
                "credential__lease",
                json!({"authority":CUPBOARD_AUTHORITY,"ttlMs":60_000u64}),
                &workspace,
                &principal,
            )
            .unwrap();
        let lease_id = leased["leaseId"].as_str().unwrap().to_owned();
        // The handle is opaque and never the material.
        assert!(leased["handle"].as_str().unwrap().starts_with("credlease:"));
        assert_eq!(leased["authority"], CUPBOARD_AUTHORITY);
        assert_eq!(leased["revoked"], json!(false));

        // preview mints nothing.
        let preview = mcp
            .dispatch(
                "credential__preview_lease",
                json!({"authority":CUPBOARD_AUTHORITY}),
                &workspace,
                &principal,
            )
            .unwrap();
        assert_eq!(preview["mint"], json!(false));

        let before = mcp
            .dispatch("credential__leases", json!({}), &workspace, &principal)
            .unwrap();
        assert_eq!(before["leases"].as_array().unwrap().len(), 1);

        let renewed = mcp
            .dispatch(
                "credential__renew",
                json!({"leaseId":lease_id.clone(),"ttlMs": 60 * 60 * 1_000u64}),
                &workspace,
                &principal,
            )
            .unwrap();
        assert!(
            renewed["expiresAtMs"].as_u64().unwrap() >= leased["expiresAtMs"].as_u64().unwrap()
        );

        let revoked = mcp
            .dispatch(
                "credential__revoke",
                json!({"leaseId":lease_id}),
                &workspace,
                &principal,
            )
            .unwrap();
        assert_eq!(revoked["revoked"], json!(true));

        let after = mcp
            .dispatch("credential__leases", json!({}), &workspace, &principal)
            .unwrap();
        assert_eq!(after["leases"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn cupboard_clamps_a_request_over_max_to_the_family_ceiling() {
        let mcp = cupboard_mcp();
        let (workspace, principal) = scope();
        // Ask for 24h; the family clamps to MAX (8h) and the backend re-clamps
        // to the authority ceiling, so the minted lease lives exactly MAX.
        let leased = mcp
            .dispatch(
                "credential__lease",
                json!({"authority":CUPBOARD_AUTHORITY,"ttlMs": 24 * 60 * 60 * 1_000u64}),
                &workspace,
                &principal,
            )
            .unwrap();
        assert_eq!(
            leased["expiresAtMs"].as_u64().unwrap() - leased["issuedAtMs"].as_u64().unwrap(),
            MAX_LEASE_TTL_MS
        );
    }

    #[test]
    fn cupboard_refuses_an_unknown_authority_before_minting() {
        let mcp = cupboard_mcp();
        let (workspace, principal) = scope();
        assert!(mcp
            .dispatch(
                "credential__lease",
                json!({"authority":"root:everything"}),
                &workspace,
                &principal,
            )
            .is_err());
    }

    // Redaction pin on the PRODUCTION backend: the leased managed-local bearer
    // is real (the accessor returns exactly the source), yet appears in none of
    // the four places a secret could leak — Debug, serde, the record, the result.
    #[test]
    fn cupboard_material_is_real_yet_never_in_debug_serde_or_result() {
        let backend = CupboardLeaseBackend::from_source_bearer(CUPBOARD_CANARY).unwrap();
        let (workspace, principal) = scope();
        let minted = backend
            .mint(&MintRequest {
                scope: LeaseScope {
                    workspace: workspace.clone(),
                    principal: principal.clone(),
                },
                authority: CUPBOARD_AUTHORITY.to_owned(),
                ttl_ms: DEFAULT_LEASE_TTL_MS,
            })
            .unwrap();
        // Real, usable bearer — never a fabricated token.
        assert_eq!(minted.material.expose(), CUPBOARD_CANARY);
        // Redacted in Debug, serde, and the record.
        assert!(!format!("{minted:?}").contains(CUPBOARD_CANARY));
        assert!(format!("{minted:?}").contains("<redacted>"));
        assert_eq!(
            serde_json::to_string(&minted.material).unwrap(),
            "\"<redacted>\""
        );
        assert!(!serde_json::to_string(&minted.record)
            .unwrap()
            .contains(CUPBOARD_CANARY));

        // The tool result the gateway captures into its ledger never carries it.
        let mcp = cupboard_mcp();
        let result = mcp
            .dispatch(
                "credential__lease",
                json!({"authority":CUPBOARD_AUTHORITY}),
                &workspace,
                &principal,
            )
            .unwrap();
        assert!(!result.to_string().contains(CUPBOARD_CANARY));
    }
}
