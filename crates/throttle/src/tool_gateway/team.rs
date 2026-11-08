//! Broker-signed team authority for the managed tool gateway.
//!
//! A team-looking wire name is presentation only.  This module verifies the
//! full broker UUID, actor, workspace, session, exact allowlist, expiry and
//! single-use nonce before registry resolution or downstream discovery.  Auto
//! Swarm uses this boundary as an external machine-team consumer; Throttle does
//! not acquire swarm lifecycle or orchestration authority here.

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use super::registry::stable_team_key;

pub const TEAM_GRANT_SCHEMA: &str = "throttle.tool-gateway-grant";
pub const TEAM_GRANT_VERSION: u32 = 1;
const MAX_GRANT_BYTES: usize = 64 * 1024;
const MAX_GRANT_LIFETIME_SECS: u64 = 15 * 60;
const CLOCK_SKEW_SECS: u64 = 30;
const MAX_LIVE_NONCES: usize = 4_096;
const MAX_LIVE_NONCE_BYTES: usize = 1024 * 1024;
const NONCE_ENTRY_CHARGE: usize = 96;
const MAX_ALLOWED_SERVERS: usize = 256;
const MAX_ALLOWED_TOOLS: usize = 4_096;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TeamActorKind {
    Human,
    Machine,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TeamActor {
    pub kind: TeamActorKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
}

impl TeamActor {
    pub fn id(&self) -> &str {
        match self.kind {
            TeamActorKind::Human => self
                .website_user_id
                .as_deref()
                .expect("validated human team actor has a website user id"),
            TeamActorKind::Machine => self
                .machine_id
                .as_deref()
                .expect("validated machine team actor has a machine id"),
        }
    }

    fn validate(&self) -> Result<()> {
        match self.kind {
            TeamActorKind::Human
                if self.machine_id.is_none()
                    && self
                        .website_user_id
                        .as_deref()
                        .is_some_and(|value| safe_identifier(value, 160)) =>
            {
                Ok(())
            }
            TeamActorKind::Machine
                if self.website_user_id.is_none()
                    && self.machine_id.as_deref().is_some_and(canonical_uuid) =>
            {
                Ok(())
            }
            _ => bail!(
                "team tool grant actor must carry exactly one valid human or machine identity"
            ),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TeamGrant {
    claims: TeamGrantClaims,
}

impl TeamGrant {
    pub fn grant_id(&self) -> &str {
        &self.claims.grant_id
    }

    pub fn team_id(&self) -> &str {
        &self.claims.team_id
    }

    pub fn actor(&self) -> &TeamActor {
        &self.claims.actor
    }

    pub fn workspace_alias(&self) -> &str {
        &self.claims.workspace_alias
    }

    pub fn workspace_key_sha256(&self) -> &str {
        &self.claims.workspace_key_sha256
    }

    pub fn session_id(&self) -> &str {
        &self.claims.session_id
    }

    pub fn expires_at(&self) -> u64 {
        self.claims.expires_at
    }

    pub fn stable_key(&self) -> String {
        stable_team_key(&self.claims.team_id)
            .expect("validated canonical team UUID always has a stable key")
    }

    pub fn allows_server(&self, server_id: &str) -> bool {
        self.claims.allowed_servers.contains(server_id)
    }

    pub fn allows_tool(&self, canonical: &str) -> bool {
        self.claims.allowed_tools.contains(canonical)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct TeamGrantClaims {
    schema: String,
    version: u32,
    #[serde(rename = "iss")]
    issuer: String,
    #[serde(rename = "aud")]
    audience: String,
    grant_id: String,
    team_id: String,
    actor: TeamActor,
    workspace_alias: String,
    workspace_key_sha256: String,
    session_id: String,
    allowed_servers: BTreeSet<String>,
    allowed_tools: BTreeSet<String>,
    team_concurrency: usize,
    actor_concurrency: usize,
    #[serde(rename = "iat")]
    issued_at: u64,
    #[serde(rename = "nbf")]
    not_before: u64,
    #[serde(rename = "exp")]
    expires_at: u64,
    nonce: String,
}

impl TeamGrantClaims {
    fn validate(self, now: u64) -> Result<Self> {
        if self.schema != TEAM_GRANT_SCHEMA
            || self.version != TEAM_GRANT_VERSION
            || self.issuer != "website3-fabric"
            || self.audience != "tool-gateway"
        {
            bail!("team tool grant schema, issuer, audience, or version is invalid");
        }
        if !canonical_uuid(&self.grant_id) || !canonical_uuid(&self.team_id) {
            bail!("team tool grant ids must be canonical lowercase UUIDs");
        }
        self.actor.validate()?;
        if !safe_registry_name(&self.workspace_alias)
            || self.workspace_key_sha256.len() != 64
            || !self
                .workspace_key_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !safe_identifier(&self.session_id, 160)
            || !safe_identifier(&self.nonce, 200)
        {
            bail!("team tool grant workspace, session, or nonce is invalid");
        }
        if self.allowed_servers.is_empty()
            || self.allowed_servers.len() > MAX_ALLOWED_SERVERS
            || self
                .allowed_servers
                .iter()
                .any(|value| !safe_registry_name(value))
        {
            bail!("team tool grant server allowlist is empty, invalid, or oversized");
        }
        if self.allowed_tools.is_empty()
            || self.allowed_tools.len() > MAX_ALLOWED_TOOLS
            || self.allowed_tools.iter().any(|canonical| {
                let Some((server, tool)) = canonical.split_once('/') else {
                    return true;
                };
                !safe_registry_name(server)
                    || !safe_tool_name(tool)
                    || !self.allowed_servers.contains(server)
            })
        {
            bail!("team tool grant tool allowlist is empty, invalid, or not server-bounded");
        }
        if self.team_concurrency == 0
            || self.team_concurrency > 64
            || self.actor_concurrency == 0
            || self.actor_concurrency > self.team_concurrency
        {
            bail!("team tool grant concurrency limits are invalid");
        }
        let lifetime = self
            .expires_at
            .checked_sub(self.issued_at)
            .context("team tool grant expiry precedes issued-at")?;
        if self.issued_at == 0
            || self.not_before == 0
            || self.expires_at == 0
            || self.not_before.saturating_add(CLOCK_SKEW_SECS) < self.issued_at
            || self.expires_at < self.not_before
            || lifetime > MAX_GRANT_LIFETIME_SECS
            || now.saturating_add(CLOCK_SKEW_SECS) < self.not_before
            || now >= self.expires_at
        {
            bail!("team tool grant time window is invalid or expired");
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum TeamGrantNonceError {
    Replay,
    Capacity,
}

impl std::fmt::Display for TeamGrantNonceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Replay => formatter.write_str("team tool grant nonce was already used"),
            Self::Capacity => formatter.write_str("team tool grant nonce capacity is exhausted"),
        }
    }
}

impl std::error::Error for TeamGrantNonceError {}

#[derive(Clone)]
pub struct TeamGrantVerifier {
    public_key: VerifyingKey,
    nonces: Arc<Mutex<NonceSet>>,
    revoked_grants: Arc<BTreeSet<String>>,
    revoked_machines: Arc<BTreeSet<String>>,
}

impl std::fmt::Debug for TeamGrantVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TeamGrantVerifier")
            .field("configured", &true)
            .finish()
    }
}

impl TeamGrantVerifier {
    pub fn from_base64(public_key: &str) -> Result<Self> {
        let decoded = URL_SAFE_NO_PAD
            .decode(public_key.trim())
            .context("team tool grant public key is not base64url")?;
        Self::new(decoded)
    }

    pub fn new(public_key: impl AsRef<[u8]>) -> Result<Self> {
        Self::with_revocations(public_key, BTreeSet::new(), BTreeSet::new())
    }

    pub fn with_revocations(
        public_key: impl AsRef<[u8]>,
        revoked_grants: BTreeSet<String>,
        revoked_machines: BTreeSet<String>,
    ) -> Result<Self> {
        for grant in &revoked_grants {
            if !canonical_uuid(grant) {
                bail!("revoked team tool grant id must be a canonical lowercase UUID");
            }
        }
        for machine in &revoked_machines {
            if !canonical_uuid(machine) {
                bail!("revoked team tool machine id must be a canonical lowercase UUID");
            }
        }
        Self::with_limits(
            public_key,
            MAX_LIVE_NONCES,
            MAX_LIVE_NONCE_BYTES,
            revoked_grants,
            revoked_machines,
        )
    }

    #[cfg(test)]
    pub(super) fn for_tests_at(
        public_key: impl AsRef<[u8]>,
        max_items: usize,
        max_bytes: usize,
    ) -> Result<Self> {
        Self::with_limits(
            public_key,
            max_items,
            max_bytes,
            BTreeSet::new(),
            BTreeSet::new(),
        )
    }

    fn with_limits(
        public_key: impl AsRef<[u8]>,
        max_items: usize,
        max_bytes: usize,
        revoked_grants: BTreeSet<String>,
        revoked_machines: BTreeSet<String>,
    ) -> Result<Self> {
        let bytes: [u8; 32] = public_key
            .as_ref()
            .try_into()
            .map_err(|_| anyhow::anyhow!("team tool grant public key must be 32 bytes"))?;
        Ok(Self {
            public_key: VerifyingKey::from_bytes(&bytes)
                .context("team tool grant public key is invalid")?,
            nonces: Arc::new(Mutex::new(NonceSet {
                entries: BTreeMap::new(),
                charged_bytes: 0,
                max_items,
                max_bytes,
            })),
            revoked_grants: Arc::new(revoked_grants),
            revoked_machines: Arc::new(revoked_machines),
        })
    }

    pub fn verify(&self, token: &str) -> Result<TeamGrant> {
        let grant = self.verify_claims(token)?;
        self.admit(&grant)?;
        Ok(grant)
    }

    /// Verify the broker signature and every bounded claim without consuming
    /// the request nonce. Callers use this phase before looking up a route or
    /// workspace binding, then call [`Self::admit`] only after those signed
    /// identities match. A forged or misrouted request cannot consume valid
    /// authority as a denial-of-service primitive.
    pub fn verify_claims(&self, token: &str) -> Result<TeamGrant> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_secs();
        self.verify_claims_at(token, now)
    }

    #[cfg(test)]
    fn verify_at(&self, token: &str, now: u64) -> Result<TeamGrant> {
        let grant = self.verify_claims_at(token, now)?;
        self.admit_at(&grant, now)?;
        Ok(grant)
    }

    fn verify_claims_at(&self, token: &str, now: u64) -> Result<TeamGrant> {
        let token = token.trim();
        if token.is_empty() || token.len() > MAX_GRANT_BYTES {
            bail!("team tool grant is empty or oversized");
        }
        let mut parts = token.split('.');
        let body = parts.next().context("team tool grant payload is missing")?;
        let signature = parts
            .next()
            .context("team tool grant signature is missing")?;
        if body.is_empty() || signature.is_empty() || parts.next().is_some() {
            bail!("team tool grant must contain exactly two segments");
        }
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .context("team tool grant signature is not base64url")?;
        let signature = Signature::from_slice(&signature)
            .context("team tool grant signature length is invalid")?;
        self.public_key
            .verify(body.as_bytes(), &signature)
            .map_err(|_| anyhow::anyhow!("team tool grant signature is invalid"))?;
        let payload = URL_SAFE_NO_PAD
            .decode(body)
            .context("team tool grant payload is not base64url")?;
        if payload.len() > MAX_GRANT_BYTES {
            bail!("team tool grant payload is oversized");
        }
        let claims: TeamGrantClaims =
            serde_json::from_slice(&payload).context("team tool grant payload is invalid")?;
        let claims = claims.validate(now)?;
        if self.revoked_grants.contains(&claims.grant_id)
            || (claims.actor.kind == TeamActorKind::Machine
                && claims
                    .actor
                    .machine_id
                    .as_ref()
                    .is_some_and(|machine| self.revoked_machines.contains(machine)))
        {
            bail!("team tool grant or machine authority is revoked");
        }
        Ok(TeamGrant { claims })
    }

    pub fn admit(&self, grant: &TeamGrant) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_secs();
        if now >= grant.expires_at() {
            bail!("team tool grant expired before admission");
        }
        self.admit_at(grant, now)
    }

    fn admit_at(&self, grant: &TeamGrant, now: u64) -> Result<()> {
        let nonce_key = format!(
            "{}:{}:{}",
            grant.team_id(),
            grant.grant_id(),
            grant.claims.nonce
        );
        self.nonces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit(&nonce_key, grant.claims.expires_at, now)
    }
}

struct NonceSet {
    entries: BTreeMap<String, NonceEntry>,
    charged_bytes: usize,
    max_items: usize,
    max_bytes: usize,
}

#[derive(Clone, Copy)]
struct NonceEntry {
    expires_at: u64,
    charged_bytes: usize,
}

impl NonceSet {
    fn admit(&mut self, nonce: &str, expires_at: u64, now: u64) -> Result<()> {
        let expired = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .map(|(nonce, _)| nonce.clone())
            .collect::<Vec<_>>();
        for nonce in expired {
            if let Some(entry) = self.entries.remove(&nonce) {
                self.charged_bytes = self.charged_bytes.saturating_sub(entry.charged_bytes);
            }
        }
        if self.entries.contains_key(nonce) {
            return Err(TeamGrantNonceError::Replay.into());
        }
        let charge = NONCE_ENTRY_CHARGE
            .checked_add(nonce.len())
            .context("team tool nonce ownership overflow")?;
        if self.entries.len() >= self.max_items
            || self.charged_bytes.saturating_add(charge) > self.max_bytes
        {
            return Err(TeamGrantNonceError::Capacity.into());
        }
        self.entries.insert(
            nonce.to_owned(),
            NonceEntry {
                expires_at,
                charged_bytes: charge,
            },
        );
        self.charged_bytes += charge;
        Ok(())
    }
}

#[derive(Default)]
struct ActiveTeamCalls {
    teams: BTreeMap<String, usize>,
    actors: BTreeMap<(String, String), usize>,
}

#[derive(Clone, Default)]
pub struct TeamConcurrency {
    inner: Arc<Mutex<ActiveTeamCalls>>,
}

pub struct TeamCallPermit {
    inner: Arc<Mutex<ActiveTeamCalls>>,
    team: String,
    actor: String,
}

impl TeamConcurrency {
    pub fn try_acquire(&self, grant: &TeamGrant) -> Result<TeamCallPermit> {
        let mut active = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let team_active = active.teams.get(grant.team_id()).copied().unwrap_or(0);
        let actor_key = (grant.team_id().to_owned(), grant.actor().id().to_owned());
        let actor_active = active.actors.get(&actor_key).copied().unwrap_or(0);
        if team_active >= grant.claims.team_concurrency
            || actor_active >= grant.claims.actor_concurrency
        {
            bail!("team tool concurrency is busy");
        }
        active
            .teams
            .insert(grant.team_id().to_owned(), team_active + 1);
        active.actors.insert(actor_key, actor_active + 1);
        Ok(TeamCallPermit {
            inner: Arc::clone(&self.inner),
            team: grant.team_id().to_owned(),
            actor: grant.actor().id().to_owned(),
        })
    }
}

impl Drop for TeamCallPermit {
    fn drop(&mut self) {
        let mut active = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        decrement(&mut active.teams, &self.team);
        decrement(&mut active.actors, &(self.team.clone(), self.actor.clone()));
    }
}

fn decrement<K: Ord + Clone>(map: &mut BTreeMap<K, usize>, key: &K) {
    if let Some(value) = map.get_mut(key) {
        *value = value.saturating_sub(1);
        if *value == 0 {
            map.remove(key);
        }
    }
}

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|parsed| parsed.hyphenated().to_string() == value)
}

fn safe_registry_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn safe_tool_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.contains("__")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn safe_identifier(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'@' | b'/' | b'-')
        })
}

#[cfg(test)]
pub(super) fn fixture_team_grant(team_id: &str, machine_id: &str, session_id: &str) -> TeamGrant {
    TeamGrant {
        claims: TeamGrantClaims {
            schema: TEAM_GRANT_SCHEMA.to_owned(),
            version: TEAM_GRANT_VERSION,
            issuer: "website3-fabric".to_owned(),
            audience: "tool-gateway".to_owned(),
            grant_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned(),
            team_id: team_id.to_owned(),
            actor: TeamActor {
                kind: TeamActorKind::Machine,
                website_user_id: None,
                machine_id: Some(machine_id.to_owned()),
            },
            workspace_alias: "calm-river-owl".to_owned(),
            workspace_key_sha256: "a".repeat(64),
            session_id: session_id.to_owned(),
            allowed_servers: BTreeSet::from(["seta-lifecycle".to_owned()]),
            allowed_tools: BTreeSet::from(["seta-lifecycle/seta_status".to_owned()]),
            team_concurrency: 2,
            actor_concurrency: 1,
            issued_at: 1_800_000_000,
            not_before: 1_800_000_000,
            expires_at: 1_800_000_600,
            nonce: format!("nonce-{session_id}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    const TEAM: &str = "4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f";
    const GRANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const MACHINE: &str = "11111111-2222-4333-8444-555555555555";

    fn signing() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn grant(nonce: &str) -> TeamGrantClaims {
        TeamGrantClaims {
            schema: TEAM_GRANT_SCHEMA.to_owned(),
            version: TEAM_GRANT_VERSION,
            issuer: "website3-fabric".to_owned(),
            audience: "tool-gateway".to_owned(),
            grant_id: GRANT.to_owned(),
            team_id: TEAM.to_owned(),
            actor: TeamActor {
                kind: TeamActorKind::Machine,
                website_user_id: None,
                machine_id: Some(MACHINE.to_owned()),
            },
            workspace_alias: "calm-river-owl".to_owned(),
            workspace_key_sha256: "a".repeat(64),
            session_id: "autoswarm-session-1".to_owned(),
            allowed_servers: BTreeSet::from(["seta-lifecycle".to_owned()]),
            allowed_tools: BTreeSet::from(["seta-lifecycle/seta_status".to_owned()]),
            team_concurrency: 2,
            actor_concurrency: 1,
            issued_at: 1_800_000_000,
            not_before: 1_800_000_000,
            expires_at: 1_800_000_600,
            nonce: nonce.to_owned(),
        }
    }

    fn token(grant: &TeamGrantClaims) -> String {
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(grant).unwrap());
        let signature = signing().sign(body.as_bytes());
        format!("{body}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    #[test]
    fn exact_machine_team_grant_is_single_use_and_allowlisted() {
        let verifier = TeamGrantVerifier::new(signing().verifying_key().as_bytes()).unwrap();
        let token = token(&grant("nonce-one"));
        let verified = verifier.verify_at(&token, 1_800_000_001).unwrap();
        assert_eq!(verified.team_id(), TEAM);
        assert_eq!(verified.actor().id(), MACHINE);
        assert!(verified.allows_server("seta-lifecycle"));
        assert!(verified.allows_tool("seta-lifecycle/seta_status"));
        assert!(!verified.allows_tool("seta-lifecycle/seta_cancel"));
        let replay = verifier.verify_at(&token, 1_800_000_002).unwrap_err();
        assert_eq!(
            replay.downcast_ref::<TeamGrantNonceError>(),
            Some(&TeamGrantNonceError::Replay)
        );
    }

    #[test]
    fn wrong_audience_actor_workspace_and_server_join_refuse_before_nonce() {
        let verifier = TeamGrantVerifier::new(signing().verifying_key().as_bytes()).unwrap();
        let mut wrong_audience = grant("bad-audience");
        wrong_audience.audience = "autoswarm-manual-swarm".to_owned();
        assert!(verifier
            .verify_at(&token(&wrong_audience), 1_800_000_001)
            .is_err());

        let mut wrong_actor = grant("bad-actor");
        wrong_actor.actor.website_user_id = Some("smuggled-human".to_owned());
        assert!(verifier
            .verify_at(&token(&wrong_actor), 1_800_000_001)
            .is_err());

        let mut wrong_join = grant("bad-join");
        wrong_join
            .allowed_tools
            .insert("foreign-server/seta_status".to_owned());
        assert!(verifier
            .verify_at(&token(&wrong_join), 1_800_000_001)
            .is_err());
    }

    #[test]
    fn team_and_actor_concurrency_refuse_without_queueing_and_recover_on_drop() {
        let limiter = TeamConcurrency::default();
        let one = TeamGrant {
            claims: grant("concurrency-one"),
        };
        let first = limiter.try_acquire(&one).unwrap();
        assert!(limiter.try_acquire(&one).is_err());
        drop(first);
        assert!(limiter.try_acquire(&one).is_ok());
    }

    #[test]
    fn tamper_expiry_revocation_and_nonce_capacity_fail_closed() {
        let revoked = TeamGrantVerifier::with_revocations(
            signing().verifying_key().as_bytes(),
            BTreeSet::from([GRANT.to_owned()]),
            BTreeSet::new(),
        )
        .unwrap();
        assert!(revoked
            .verify_claims_at(&token(&grant("revoked")), 1_800_000_001)
            .unwrap_err()
            .to_string()
            .contains("revoked"));

        let verifier = TeamGrantVerifier::with_limits(
            signing().verifying_key().as_bytes(),
            1,
            MAX_LIVE_NONCE_BYTES,
            BTreeSet::new(),
            BTreeSet::new(),
        )
        .unwrap();
        let first = verifier
            .verify_claims_at(&token(&grant("capacity-one")), 1_800_000_001)
            .unwrap();
        verifier.admit_at(&first, 1_800_000_001).unwrap();
        let second = verifier
            .verify_claims_at(&token(&grant("capacity-two")), 1_800_000_001)
            .unwrap();
        let capacity = verifier.admit_at(&second, 1_800_000_001).unwrap_err();
        assert_eq!(
            capacity.downcast_ref::<TeamGrantNonceError>(),
            Some(&TeamGrantNonceError::Capacity)
        );

        assert!(verifier
            .verify_claims_at(&token(&grant("expired")), 1_800_000_600)
            .unwrap_err()
            .to_string()
            .contains("expired"));

        let valid = token(&grant("tamper"));
        let mut bytes = valid.into_bytes();
        bytes[4] = if bytes[4] == b'a' { b'b' } else { b'a' };
        assert!(verifier
            .verify_claims_at(std::str::from_utf8(&bytes).unwrap(), 1_800_000_001)
            .unwrap_err()
            .to_string()
            .contains("signature"));
    }

    #[test]
    fn expired_nonce_reclaims_the_exact_admission_charge() {
        let first_nonce = "short";
        let second_nonce = "a-different-length-nonce";
        let first_key = format!("{TEAM}:{GRANT}:{first_nonce}");
        let second_key = format!("{TEAM}:{GRANT}:{second_nonce}");
        let max_bytes = NONCE_ENTRY_CHARGE + first_key.len();
        let mut nonces = NonceSet {
            entries: BTreeMap::new(),
            charged_bytes: 0,
            max_items: 1,
            max_bytes,
        };

        nonces.admit(&first_key, 10, 1).unwrap();
        assert_eq!(nonces.charged_bytes, max_bytes);
        let capacity = nonces.admit(&second_key, 20, 2).unwrap_err();
        assert_eq!(
            capacity.downcast_ref::<TeamGrantNonceError>(),
            Some(&TeamGrantNonceError::Capacity)
        );

        nonces.admit(&first_key, 30, 10).unwrap();
        assert_eq!(nonces.charged_bytes, max_bytes);
        assert_eq!(nonces.entries.len(), 1);
    }
}
