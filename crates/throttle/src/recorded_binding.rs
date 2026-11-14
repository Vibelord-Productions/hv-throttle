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
}

impl RecordedAccountBinding {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attach(&self, config: Arc<Config>, credentials: LiveCredentials) {
        let _ = self.base_config.set(config);
        let _ = self.credentials.set(credentials);
    }

    pub async fn install(&self, account: crate::config::AccountConfig) {
        let Some(base_config) = self.base_config.get() else {
            return;
        };
        let mut config = (**base_config).clone();
        config
            .accounts
            .retain(|entry| entry.name != "setup-placeholder" && entry.name != "recorded");
        config.accounts.push(account.clone());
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

/// A recorded account (BEY-8436 S5) replays one daemon-owned recording, one
/// response per request. It has no provider to refresh or probe, and any
/// background call (the startup rate-limit prefetch, recovery) would consume
/// a recorded response before the run that the recording answers.
pub(crate) fn is_recorded_account(account: &crate::config::AccountConfig) -> bool {
    // A connected recording carries the replay listener's per-start key as
    // its credential (VIBE-3092 K10); a configured one carries the marker.
    account.plan_type == "recorded"
        || matches!(
            &account.credential,
            Some(crate::credential::Credential::Apikey { key })
                if key == crate::credential::RECORDED_MARKER
        )
}
