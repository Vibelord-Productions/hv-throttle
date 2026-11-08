//! Muse Code CLI key re-read after an upstream 401 (plan D10(c), v2
//! amendments B2 and B3).
//!
//! An account declared with `credential_source = "provider-cli"` under
//! `[pools.muse-code]` has no copy of its key in the Throttle store: the key
//! lives in the Muse CLI store, and `muse login` can rotate it while the
//! daemon runs. When the upstream rejects the key that Throttle sent, the
//! serve path and the auth probe call [`muse_cli_rotated_key`] once. If the
//! store now holds a different key, the caller installs it as the live
//! credential and retries once. Nothing is persisted: the Muse CLI store stays
//! the one source of truth.
//!
//! The source kind is read from the configuration file through
//! [`crate::config::attachment_inventory`], which resolves no secret. The
//! runtime `AccountConfig` deliberately has no credential-source field.

use std::path::Path;

use crate::config::{AccountConfig, CredentialSourceKind};
use crate::provider::Provider;

/// Serializes every test that changes the process-wide `MUSE_AUTH_PATH`.
/// Config, provider and proxy tests share one library test binary, so one lock
/// covers all of them.
#[cfg(test)]
pub(crate) static MUSE_AUTH_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Return the Muse CLI store's current key when, and only when:
/// - the account is a Muse Code account,
/// - the configuration file declares its source as `provider-cli`, and
/// - the store key differs from `rejected_key`, the key the upstream refused.
///
/// The configuration and store reads run on the blocking pool. Each read is a
/// bounded small-file read, and the call happens at most once per rejected
/// request or probe. Every failure (unreadable configuration, missing store,
/// unchanged key) returns `None`, so the caller keeps its normal 401 handling.
/// Never log the returned value.
pub(crate) async fn muse_cli_rotated_key(
    config_file: &Path,
    account: &AccountConfig,
    rejected_key: &str,
) -> Option<String> {
    if account.provider != Provider::MuseCode {
        return None;
    }
    let config_file = config_file.to_path_buf();
    let account_name = account.name.clone();
    let rejected_key = rejected_key.to_owned();
    tokio::task::spawn_blocking(move || {
        muse_cli_rotated_key_blocking(&config_file, &account_name, &rejected_key)
    })
    .await
    .ok()
    .flatten()
}

fn muse_cli_rotated_key_blocking(
    config_file: &Path,
    account_name: &str,
    rejected_key: &str,
) -> Option<String> {
    if !account_reads_muse_cli_store(config_file, account_name) {
        return None;
    }
    let key = crate::oauth::read_muse_api_key()?;
    (key != rejected_key).then_some(key)
}

/// True when the configuration file declares `account_name` (the pool-scoped
/// runtime name, for example `muse-code/main`) with the `provider-cli` source.
fn account_reads_muse_cli_store(config_file: &Path, account_name: &str) -> bool {
    let Ok(inventory) = crate::config::attachment_inventory(config_file) else {
        return false;
    };
    inventory.iter().any(|attachment| {
        attachment.name == account_name
            && attachment.credential_source == CredentialSourceKind::ProviderCli.as_str()
            && Provider::from_str(&attachment.provider) == Provider::MuseCode
    })
}
