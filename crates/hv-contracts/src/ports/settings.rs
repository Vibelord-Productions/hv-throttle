//! Read-only access to resolved setting values over the descriptor model of
//! decision R10 ([`crate::settings`]).
//!
//! `hv_contracts::settings` is the one descriptor model and
//! `hv-control::profile` is the only writer (HVT-DUP-02). This port is the
//! read path: it has no write method by construction, and
//! `tests/ports_settings.rs` fails if one is added. It does not resolve
//! values across scopes itself (the settings module: "Resolving the
//! effective value across scopes is the profile writer's job"); it exposes
//! the writer's resolution.

use serde_json::Value;

use crate::settings::{Registry, Scope, SettingKey};

/// The effective value of one key.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedValue {
    /// The key.
    pub key: SettingKey,
    /// The value, already checked by the registry at the scope it came from
    /// ([`Registry::check`]).
    pub value: Value,
    /// The scope that set it; `None` when it is the descriptor's default.
    pub scope: Option<Scope>,
    /// The profile revision this resolution was made at.
    pub revision: u64,
}

/// Why a value could not be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SettingsReadError {
    /// The registry has no such key.
    #[error("unknown key {0}")]
    UnknownKey(String),
    /// The profile cannot be read now.
    #[error("settings unavailable: {reason}")]
    Unavailable {
        /// Why, for a person.
        reason: String,
    },
}

/// The settings read port.
pub trait SettingsReadPort {
    /// The registry this reader resolves against: descriptors, not values.
    fn registry(&self) -> &Registry;

    /// The effective value of `key` for the caller's principal and device,
    /// after the fallback order product, organization, account, device.
    fn value(&self, key: &str) -> Result<ResolvedValue, SettingsReadError>;

    /// The current profile revision. A change tells the reader to read again
    /// at the key's reload class.
    fn revision(&self) -> u64;
}
