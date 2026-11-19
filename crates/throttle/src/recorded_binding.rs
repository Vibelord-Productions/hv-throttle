//! The recorded account a connect binds into the running daemon (BEY-8436
//! S5/S6, VIBE-3029 W3), kept out of `proxy.rs` by the growth rule
//! (BEY-7861): the binding derives the daemon's config once per install, and
//! the native handlers in `proxy.rs` swap in that one `Arc` per request.

use std::sync::Arc;

use tokio::sync::RwLock;

use crate::config::Config;
use crate::proxy::{configured_live_credential, LiveCredentials};

/// The daemon-owned account that a recorded connect installs at runtime.
/// The replay server itself stays in the composition root that starts it.
#[derive(Clone, Default)]
pub struct RecordedAccountBinding {
    config: Arc<RwLock<Option<Arc<Config>>>>,
    base_config: Arc<std::sync::OnceLock<Arc<Config>>>,
    credentials: Arc<std::sync::OnceLock<LiveCredentials>>,
    publication: Arc<tokio::sync::Mutex<()>>,
    /// An account named before the daemon's state existed (a start that
    /// serves a stored account, VIBE-3189): installed by [`Self::attach`].
    at_attach: Arc<std::sync::Mutex<Option<crate::config::AccountConfig>>>,
}

impl RecordedAccountBinding {
    pub fn new() -> Self {
        Self::default()
    }

    /// Serialize a recorded account's durable selection with its live binding
    /// and replay handle. Clones share this owner lock.
    pub fn publication_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.publication)
    }

    /// Bind the daemon's state. An account named for this moment by
    /// [`Self::install_at_attach`] is installed here, before the first
    /// request can be served: the state is still being built, so nothing
    /// else holds the two locks and a failed `try_write` cannot happen in a
    /// correct composition. It is reported, never passed over in silence.
    pub fn attach(&self, config: Arc<Config>, credentials: LiveCredentials) {
        let _ = self.base_config.set(config);
        let _ = self.credentials.set(credentials);
        let waiting = self
            .at_attach
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let (Some(mut account), Some(base_config)) = (waiting, self.base_config.get()) else {
            return;
        };
        resolve_installed_upstream(&mut account);
        let config = installed_config(base_config, &account);
        let credential = configured_live_credential(&account);
        let live = self
            .credentials
            .get()
            .and_then(|live| live.try_write().ok());
        match (live, self.config.try_write()) {
            (Some(mut live), Ok(mut slot)) => {
                if let Some(credential) = credential {
                    live.insert(account.name.clone(), credential);
                }
                *slot = Some(Arc::new(config));
            }
            _ => tracing::error!(
                account = %account.name,
                reason = "state_locked_at_attach",
                "stored account not installed at start"
            ),
        }
    }

    /// Name the account a start serves (VIBE-3189): installed when the
    /// daemon's state attaches, exactly as [`Self::install`] installs a
    /// connected one. Called before the state exists; a later call replaces
    /// an earlier one.
    pub fn install_at_attach(&self, account: crate::config::AccountConfig) {
        *self
            .at_attach
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(account);
    }

    pub async fn install(&self, mut account: crate::config::AccountConfig) {
        let Some(base_config) = self.base_config.get() else {
            return;
        };
        resolve_installed_upstream(&mut account);
        let config = installed_config(base_config, &account);
        if let Some(credentials) = self.credentials.get() {
            if let Some(credential) = configured_live_credential(&account) {
                credentials
                    .write()
                    .await
                    .insert(account.name.clone(), credential);
            }
        }
        *self.config.write().await = Some(Arc::new(config));
    }

    pub async fn snapshot(&self) -> Option<Arc<Config>> {
        self.config.read().await.clone()
    }
}

/// The daemon's configuration with `account` installed: the base
/// configuration without the setup placeholder and without a recorded
/// account, plus the account. Each install starts from the base, so the last
/// installed account is the one served.
fn installed_config(base: &Config, account: &crate::config::AccountConfig) -> Config {
    let mut config = base.clone();
    config
        .accounts
        .retain(|entry| entry.name != "setup-placeholder" && entry.name != "recorded");
    config.accounts.push(account.clone());
    config
}

/// An account installed at runtime names its own upstream (VIBE-3155,
/// VIBE-3161). The request path sends an account with no upstream of its own
/// to its listener's `server.upstream_url`, and no load-time resolution has
/// seen an account that did not exist at load. So the install resolves the
/// provider's default here, through the debug-only seam every
/// upstream-resolving arm calls (`config::test_upstream_override`), and a
/// debug build prints the installed account's own egress-audit line. A
/// release build has neither the seam nor the line: it resolves the
/// provider's default and prints nothing.
///
/// An upstream the caller set is kept as it is (the recorded account names
/// its loopback replay server) and is audited like any other.
fn resolve_installed_upstream(account: &mut crate::config::AccountConfig) {
    if account.upstream_url.is_none() {
        let upstream = account.provider.default_upstream_url().to_owned();
        #[cfg(debug_assertions)]
        let upstream = crate::config::test_upstream_override(&account.provider).unwrap_or(upstream);
        account.upstream_url = Some(upstream);
    }
    #[cfg(debug_assertions)]
    if std::env::var_os("THROTTLE_TEST_EGRESS_AUDIT").is_some() {
        // One `write_all` of the whole line, as the load-time audit does: a
        // harness reading the log concurrently never sees a torn line.
        use std::io::Write as _;
        let line = installed_egress_audit_line(account);
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(line.as_bytes());
        let _ = err.flush();
    }
}

/// The egress-audit line of one installed account, in the load-time audit's
/// shape: the prefix, then a JSON array of `{account, upstream}`.
#[cfg(debug_assertions)]
fn installed_egress_audit_line(account: &crate::config::AccountConfig) -> String {
    format!(
        "{}{}\n",
        crate::config::TEST_EGRESS_AUDIT_PREFIX,
        serde_json::json!([{
            "account": account.name,
            "upstream": account.upstream_url.as_deref().unwrap_or_default(),
        }])
    )
}

/// A recorded account (BEY-8436 S5) replays one daemon-owned recording, one
/// response per request. It has no provider to refresh or probe, and any
/// background call (the startup rate-limit prefetch, recovery) would consume
/// a recorded response before the run that the recording answers.
pub(crate) fn is_recorded_account(account: &crate::config::AccountConfig) -> bool {
    // The credential says so: the configured marker, or a connected
    // recording's replay key (VIBE-3092 K10). The plan type alone never does,
    // so a real key under a recorded name still refreshes.
    matches!(
        &account.credential,
        Some(crate::credential::Credential::Apikey { key })
            if crate::credential::is_recorded_key(key)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AccountConfig;
    use crate::provider::Provider;

    fn api_key_account(upstream_url: Option<&str>) -> AccountConfig {
        AccountConfig {
            name: "main".to_owned(),
            plan_type: "api-key".to_owned(),
            provider: Provider::AnthropicApi,
            credential: None,
            broker_lease: None,
            upstream_url: upstream_url.map(str::to_owned),
            model: None,
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
        }
    }

    /// VIBE-3161: an account installed with no upstream of its own never
    /// leaves the install unresolved, and what it resolves to is the debug
    /// seam's answer when the seam is set, the provider's default otherwise.
    #[test]
    fn an_installed_account_with_no_upstream_resolves_one_through_the_seam() {
        let mut account = api_key_account(None);
        resolve_installed_upstream(&mut account);
        let default = Provider::AnthropicApi.default_upstream_url().to_owned();
        #[cfg(debug_assertions)]
        let expected =
            crate::config::test_upstream_override(&Provider::AnthropicApi).unwrap_or(default);
        #[cfg(not(debug_assertions))]
        let expected = default;
        assert_eq!(account.upstream_url, Some(expected));
    }

    #[test]
    fn an_installed_account_keeps_the_upstream_its_caller_set() {
        let mut account = api_key_account(Some("http://127.0.0.1:9"));
        resolve_installed_upstream(&mut account);
        assert_eq!(account.upstream_url.as_deref(), Some("http://127.0.0.1:9"));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn the_installed_audit_line_has_the_load_time_shape() {
        let account = api_key_account(Some("http://127.0.0.1:9"));
        assert_eq!(
            installed_egress_audit_line(&account),
            "throttle-test-egress-audit [{\"account\":\"main\",\"upstream\":\"http://127.0.0.1:9\"}]\n"
        );
    }
}
