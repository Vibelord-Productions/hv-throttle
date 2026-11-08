//! Credential-reference resolution for downstream transports.
//!
//! Registry values are references, never secrets. The default runtime resolves
//! environment references only; keychain, encrypted-local, OAuth and broker
//! references fail closed until their owning custody providers are installed.

use anyhow::{bail, Context, Result};
use http::{HeaderMap, HeaderName, HeaderValue};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const CREDENTIAL_BLOCKING_CAP: usize = 8;

use super::registry::{CredentialRef, ServerDefinition};
use super::team::{TeamActorKind, TeamGrant};
use hv_inference::admission::identity::LeaseActorKind;

pub trait CredentialProvider: Send + Sync {
    fn resolve(
        &self,
        reference: &CredentialRef,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Zeroizing<String>>;
}

#[derive(Default)]
pub struct LocalCredentialProvider;

/// The message every team-grant refusal must carry, wherever it is raised.
///
/// It is a constant because W2 added a SECOND provider in front of the local
/// one: a team-scoped call that reached the integration provider and got a
/// different refusal would tell the operator the team credential path had
/// changed, when in fact the rule — team tool credentials are broker-only —
/// is exactly the same one.
const TEAM_CREDENTIALS_ARE_BROKER_ONLY: &str = "team tool credentials must use the Website broker";

impl CredentialProvider for LocalCredentialProvider {
    fn resolve(
        &self,
        reference: &CredentialRef,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Zeroizing<String>> {
        if team_grant.is_some() && !matches!(reference, CredentialRef::Broker(_)) {
            bail!("{TEAM_CREDENTIALS_ARE_BROKER_ONLY}");
        }
        match reference {
            CredentialRef::Environment(name) => {
                validate_environment_name(name)?;
                let value = std::env::var(name).with_context(|| {
                    format!("tool credential environment reference '{name}' is unavailable")
                })?;
                if value.is_empty() || value.len() > 64 * 1024 || value.contains('\0') {
                    bail!("tool credential environment reference '{name}' has an invalid value");
                }
                Ok(Zeroizing::new(value))
            }
            CredentialRef::Keychain(_) => {
                bail!("tool keychain credential provider is not installed")
            }
            CredentialRef::EncryptedLocal(_) => {
                bail!("tool encrypted-local credential provider is not installed")
            }
            CredentialRef::Oauth(_) => bail!("tool OAuth credential provider is not installed"),
            CredentialRef::Broker(credential_id) => {
                let grant = team_grant
                    .context("tool broker credential resolution requires a signed team grant")?;
                let lease = crate::website::resolve_credential(
                    &crate::website::BrokerConfig::default(),
                    credential_id,
                    Some(grant.team_id()),
                )?;
                broker_bearer_for_grant(&lease, grant)
            }
        }
    }
}

fn broker_bearer_for_grant(
    lease: &crate::config::ResolvedBrokerCredential,
    grant: &TeamGrant,
) -> Result<Zeroizing<String>> {
    let attribution = lease
        .attribution
        .as_ref()
        .context("tool broker lease omitted team attribution")?;
    if attribution.team_id != grant.team_id()
        || attribution.actor.id() != Some(grant.actor().id())
        || !matches!(
            (attribution.actor.kind, grant.actor().kind),
            (LeaseActorKind::Human, TeamActorKind::Human)
                | (LeaseActorKind::Machine, TeamActorKind::Machine)
        )
    {
        bail!("tool broker lease authority or actor does not match the signed grant");
    }
    let token = lease.credential.bearer_token();
    if token.is_empty() || token.len() > 64 * 1024 || token.contains('\0') {
        bail!("tool broker lease returned invalid bearer material");
    }
    Ok(Zeroizing::new(token.to_owned()))
}

/// Resolves `oauth:<provider>` references from a per-user integration lease.
///
/// The ONLY new behaviour is [`CredentialRef::Oauth`]. Everything else
/// delegates to [`LocalCredentialProvider`] unchanged, so installing this
/// provider cannot alter how an environment, keychain, encrypted-local or
/// broker reference resolves.
///
/// # Cache-only, by construction
///
/// It reads [`IntegrationLeaseSource::cached`] and never `refresh_due`. This
/// runs on the downstream transport path, so a mint here would put a platform
/// round trip in front of a child process launch — the off-path rule broken
/// one layer below the dispatch gate that enforces it. A cold cache is a
/// typed, fail-closed refusal; the refresher fixes it.
///
/// # Unreachable until W7, and FENCED rather than merely unused (`DEF-1069`)
///
/// It is installed on the [`CredentialResolver`] whenever a lease source
/// exists, so "inert" could never rest on the catalog alone:
/// [`CredentialRef::parse`] admits `oauth:` unconditionally and
/// `secret_env`/`secret_headers` are operator-authored, so a
/// `tool-registry.toml` carrying `Authorization = "oauth:google"` reached this
/// provider on any boot with a composed source — forwarding the human's live
/// Google bearer to an operator-chosen downstream. Nothing on that path
/// applies the `integration:write` grant, and the `actor`/`grant_id` stamp
/// that lets the capture ledger answer "whose Google authority did this
/// spend" is applied in `GatewayRuntime::call`'s BUILTIN pre-capture gate,
/// which a downstream request never passes through. So the door is shut at
/// load instead: `registry::validate_server` refuses any definition naming an
/// `oauth:` reference until W7 builds the grant check and the attribution
/// (`an_operator_definition_cannot_name_an_oauth_credential`). No catalog
/// package carries one either, and the W2/W3/W4 Google tools are
/// workspace-native builtins that read the lease directly, not downstream
/// servers with a credential reference.
///
/// Driver in a real deployment: W7's catalog package plus the grant hook that
/// lifts that refusal — never an operator edit.
pub struct IntegrationCredentialProvider {
    source: Arc<dyn super::integration::IntegrationLeaseSource>,
}

impl IntegrationCredentialProvider {
    #[must_use]
    pub fn new(source: Arc<dyn super::integration::IntegrationLeaseSource>) -> Self {
        Self { source }
    }
}

impl CredentialProvider for IntegrationCredentialProvider {
    fn resolve(
        &self,
        reference: &CredentialRef,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Zeroizing<String>> {
        // A team-scoped call is broker-only, and it is refused HERE with the
        // identical message, before the lease is even looked at. A per-user
        // integration lease is bound to one human's consent; handing it to a
        // team actor would spend one person's Google authority on a request
        // the team grant authorized, which no downstream audit could unpick.
        if team_grant.is_some() && !matches!(reference, CredentialRef::Broker(_)) {
            bail!("{TEAM_CREDENTIALS_ARE_BROKER_ONLY}");
        }
        let CredentialRef::Oauth(provider) = reference else {
            return LocalCredentialProvider.resolve(reference, team_grant);
        };
        let state = self.source.cached(provider);
        let Some(lease) = state.usable() else {
            // Fail CLOSED and ask the refresher, exactly as the dispatch gate
            // does. No inline mint.
            self.source.want(provider);
            bail!(
                "tool OAuth credential for '{provider}' is not leased ({}); \
                 the integration lease refresher mints it off the serve path",
                state.label()
            );
        };
        Ok(Zeroizing::new(format!(
            "Bearer {}",
            lease.access_token.expose()
        )))
    }
}

#[derive(Clone)]
pub struct CredentialResolver {
    provider: Arc<dyn CredentialProvider>,
    blocking_slots: Arc<Semaphore>,
}

impl Default for CredentialResolver {
    fn default() -> Self {
        Self {
            provider: Arc::new(LocalCredentialProvider),
            blocking_slots: Arc::new(Semaphore::new(CREDENTIAL_BLOCKING_CAP)),
        }
    }
}

impl CredentialResolver {
    pub fn new(provider: Arc<dyn CredentialProvider>) -> Self {
        Self {
            provider,
            blocking_slots: Arc::new(Semaphore::new(CREDENTIAL_BLOCKING_CAP)),
        }
    }

    /// Resolve child credentials off the async serving threads. Website
    /// leases use a blocking HTTP client; the fail-fast cap keeps that work
    /// from becoming an unbounded consumer of Tokio's blocking pool, whose
    /// co-tenants include DNS and other serve-critical work.
    pub async fn child_environment_async(
        &self,
        definition: &ServerDefinition,
        team_grant: Option<&TeamGrant>,
    ) -> Result<BTreeMap<String, Zeroizing<String>>> {
        let _slot = Arc::clone(&self.blocking_slots)
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("tool credential resolver is busy"))?;
        let resolver = self.clone();
        let definition = definition.clone();
        let team_grant = team_grant.cloned();
        tokio::task::spawn_blocking(move || {
            resolver.child_environment(&definition, team_grant.as_ref())
        })
        .await
        .context("tool credential resolver worker failed")?
    }

    pub async fn http_headers_async(
        &self,
        definition: &ServerDefinition,
        team_grant: Option<&TeamGrant>,
    ) -> Result<HeaderMap> {
        let _slot = Arc::clone(&self.blocking_slots)
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("tool credential resolver is busy"))?;
        let resolver = self.clone();
        let definition = definition.clone();
        let team_grant = team_grant.cloned();
        tokio::task::spawn_blocking(move || resolver.http_headers(&definition, team_grant.as_ref()))
            .await
            .context("tool credential resolver worker failed")?
    }

    pub fn child_environment(
        &self,
        definition: &ServerDefinition,
        team_grant: Option<&TeamGrant>,
    ) -> Result<BTreeMap<String, Zeroizing<String>>> {
        definition
            .secret_env
            .iter()
            .map(|(key, reference)| {
                self.provider
                    .resolve(reference, team_grant)
                    .map(|value| (key.clone(), value))
            })
            .collect()
    }

    pub fn http_headers(
        &self,
        definition: &ServerDefinition,
        team_grant: Option<&TeamGrant>,
    ) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        for (name, reference) in &definition.secret_headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("invalid tool credential header '{name}'"))?;
            let secret = self.provider.resolve(reference, team_grant)?;
            let value = HeaderValue::from_str(secret.as_str())
                .context("tool credential cannot be represented as an HTTP header")?;
            headers.insert(name, value);
        }
        if definition.oauth.is_some() {
            bail!("tool OAuth transport requires the OAuth credential provider")
        }
        Ok(headers)
    }
}

fn validate_environment_name(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        bail!("tool credential environment name must match [A-Z0-9_]+");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_inference::admission::identity::LeaseActorIdentity;
    use std::sync::atomic::Ordering;

    fn grant() -> TeamGrant {
        super::super::team::fixture_team_grant(
            "550e8400-e29b-41d4-a716-446655440000",
            "11111111-2222-4333-8444-555555555555",
            "credential-session",
        )
    }

    fn lease(
        team_id: &str,
        actor: LeaseActorIdentity,
        secret: &str,
    ) -> crate::config::ResolvedBrokerCredential {
        crate::config::ResolvedBrokerCredential {
            credential: crate::credential::Credential::Apikey {
                key: secret.to_owned(),
            },
            attribution: Some(crate::config::BrokerLeaseAttribution {
                team_id: team_id.to_owned(),
                actor,
            }),
        }
    }

    // -----------------------------------------------------------------------
    // W2 — the integration (per-user OAuth lease) provider
    // -----------------------------------------------------------------------

    use super::super::integration::testing::{
        lease as integration_lease, FakeLeaseSource, FIXTURE_TOKEN,
    };
    use super::super::integration::{IntegrationLeaseSource, LeaseState};

    fn integration() -> (IntegrationCredentialProvider, Arc<FakeLeaseSource>) {
        let source = FakeLeaseSource::new();
        (
            IntegrationCredentialProvider::new(
                Arc::clone(&source) as Arc<dyn IntegrationLeaseSource>
            ),
            source,
        )
    }

    /// SABOTAGE-MARKER: oauth_ref_fails_closed_without_source
    ///
    /// Without a lease source at all — the classic daemon's posture — an
    /// `oauth:` reference must still refuse, exactly as it did before this
    /// provider existed. Installing the seam may not turn a fail-closed
    /// reference into a working one anywhere.
    #[test]
    fn oauth_ref_fails_closed_without_source() {
        let error = LocalCredentialProvider
            .resolve(&CredentialRef::Oauth("google".to_owned()), None)
            .unwrap_err();
        assert!(
            error.to_string().contains("not installed"),
            "the classic posture is unchanged: {error}"
        );
    }

    /// A cold cache refuses and ASKS, rather than minting on the transport
    /// path. This is the off-path doctrine one layer below the dispatch gate.
    ///
    /// Arm: mint inline here ⇒ the fixture's `refresh_due` panic fires ⇒ red.
    #[test]
    fn oauth_ref_on_a_cold_cache_refuses_and_wants_without_minting() {
        let (provider, source) = integration();
        source
            .panic_on_refresh_from_dispatch
            .store(true, Ordering::SeqCst);

        let error = provider
            .resolve(&CredentialRef::Oauth("google".to_owned()), None)
            .unwrap_err();
        assert!(
            error.to_string().contains("not leased"),
            "a cold cache is a typed refusal: {error}"
        );
        assert!(
            source.wanted_providers().contains("google"),
            "and it must ask the refresher for one"
        );
        assert_eq!(source.refresh_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn oauth_ref_from_cached_lease_yields_bearer_header() {
        let (provider, source) = integration();
        source.put(
            "google",
            LeaseState::Cached(Arc::new(integration_lease("user-1", 10_000))),
        );
        let resolved = provider
            .resolve(&CredentialRef::Oauth("google".to_owned()), None)
            .expect("a cached lease resolves");
        assert_eq!(resolved.as_str(), format!("Bearer {FIXTURE_TOKEN}"));
    }

    /// SABOTAGE-MARKER: oauth_ref_with_team_grant_bails
    ///
    /// A per-user lease is one human's consent. Spending it on a team-scoped
    /// call would attribute that human's Google authority to a request the
    /// TEAM grant authorized — unpickable in any downstream audit. The refusal
    /// carries the identical message the local provider raises, so the rule
    /// reads the same from either side.
    ///
    /// Arm: drop the `team_grant.is_some()` check ⇒ a cached lease resolves
    /// for a team actor ⇒ red.
    #[test]
    fn oauth_ref_with_team_grant_bails() {
        let (provider, source) = integration();
        source.put(
            "google",
            LeaseState::Cached(Arc::new(integration_lease("user-1", 10_000))),
        );
        let grant = grant();
        let error = provider
            .resolve(&CredentialRef::Oauth("google".to_owned()), Some(&grant))
            .unwrap_err();
        assert!(
            error.to_string().contains("Website broker"),
            "a team-scoped call must refuse with the SAME broker-only message \
             the local provider raises, not a lease-specific one: {error}"
        );
        assert!(
            !error.to_string().contains(FIXTURE_TOKEN),
            "and must not leak the leased material"
        );
    }

    /// Everything that is not an `oauth:` reference behaves EXACTLY as before.
    /// This is what makes installing the provider safe: it is additive, not a
    /// replacement custody policy.
    #[test]
    fn non_oauth_references_delegate_unchanged() {
        let (provider, _source) = integration();
        for reference in [
            CredentialRef::Keychain("DEMO".to_owned()),
            CredentialRef::EncryptedLocal("DEMO".to_owned()),
            CredentialRef::Environment("not-valid".to_owned()),
        ] {
            let delegated = provider.resolve(&reference, None).unwrap_err().to_string();
            let local = LocalCredentialProvider
                .resolve(&reference, None)
                .unwrap_err()
                .to_string();
            assert_eq!(delegated, local, "delegation must be verbatim");
        }
    }

    #[test]
    fn unsupported_custody_never_falls_back_to_environment() {
        let provider = LocalCredentialProvider;
        assert!(provider
            .resolve(&CredentialRef::Keychain("DEMO".to_owned()), None)
            .is_err());
        assert!(provider
            .resolve(&CredentialRef::Broker("DEMO".to_owned()), None)
            .is_err());
    }

    #[test]
    fn invalid_environment_reference_is_refused_before_lookup() {
        let provider = LocalCredentialProvider;
        assert!(provider
            .resolve(&CredentialRef::Environment("not-valid".to_owned()), None)
            .is_err());
    }

    #[test]
    fn team_credentials_are_broker_only_and_exactly_attributed() {
        const SECRET: &str = "broker-secret-canary-never-report";
        let grant = grant();
        let provider = LocalCredentialProvider;
        let local_error = provider
            .resolve(
                &CredentialRef::Environment("TOOL_TOKEN".to_owned()),
                Some(&grant),
            )
            .unwrap_err();
        assert!(local_error.to_string().contains("Website broker"));

        let accepted = lease(
            grant.team_id(),
            LeaseActorIdentity::machine(grant.actor().id().to_owned()),
            SECRET,
        );
        assert_eq!(
            broker_bearer_for_grant(&accepted, &grant).unwrap().as_str(),
            SECRET
        );

        let foreign_team = lease(
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            LeaseActorIdentity::machine(grant.actor().id().to_owned()),
            SECRET,
        );
        let wrong_actor = lease(
            grant.team_id(),
            LeaseActorIdentity::machine("66666666-7777-4888-8999-aaaaaaaaaaaa".to_owned()),
            SECRET,
        );
        let wrong_kind = lease(
            grant.team_id(),
            LeaseActorIdentity::human(grant.actor().id().to_owned()),
            SECRET,
        );
        let missing = crate::config::ResolvedBrokerCredential {
            credential: crate::credential::Credential::Apikey {
                key: SECRET.to_owned(),
            },
            attribution: None,
        };
        for rejected in [&foreign_team, &wrong_actor, &wrong_kind, &missing] {
            let error = broker_bearer_for_grant(rejected, &grant).unwrap_err();
            assert!(!error.to_string().contains(SECRET));
        }
    }
}
