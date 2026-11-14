//! Credential abstraction — supports OAuth (with refresh) and static API keys.
//!
//! All provider-specific auth is gated behind this enum so the rest of the
//! codebase stays credential-type-agnostic.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::oauth::OAuthCredential;

/// Fixed public token used by a recorded account. It is not a credential.
pub const RECORDED_MARKER: &str = "recorded:no-secret";

/// The prefix of a connected recording's replay key (VIBE-3092 K10): the
/// replay listener mints `recorded-<32 hex>` per start and the recorded
/// account carries it as its credential, so the forwarder presents it and
/// an unkeyed local request is refused.
pub const REPLAY_KEY_PREFIX: &str = "recorded-";

/// Whether an API-key credential names a recording: the configured marker
/// or a connected recording's replay key. A real provider key never does.
pub fn is_recorded_key(key: &str) -> bool {
    key == RECORDED_MARKER || key.starts_with(REPLAY_KEY_PREFIX)
}

// ---------------------------------------------------------------------------
// Credential enum
// ---------------------------------------------------------------------------

/// A single account's authentication material.
///
/// Serialized with an internal `type` tag (`"oauth"` / `"apikey"` /
/// `"kimi_api_key"`) so a credential store round-trips every variant
/// unambiguously.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Credential {
    /// OAuth credential with access + refresh tokens and an expiry.
    /// Used by Anthropic (claude.ai), OpenAI (chatgpt.com), and Kimi accounts.
    Oauth(OAuthCredential),
    /// Static API key — no expiry, no refresh.
    /// Used by Groq, Mistral, OpenRouter, Gemini, Ollama Cloud, etc.
    Apikey { key: String },
    /// Kimi static key plus the stable device identity required on every
    /// managed-coding request. Keeping this distinct from a generic API key
    /// prevents onboarding from fabricating an OAuth credential or losing the
    /// non-secret device slot across restarts.
    #[serde(rename = "kimi_api_key")]
    KimiApiKey { key: String, device_id: String },
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Oauth(inner) => f.debug_tuple("Oauth").field(inner).finish(),
            Self::Apikey { .. } => f
                .debug_struct("Apikey")
                .field("key", &"[REDACTED]")
                .finish(),
            Self::KimiApiKey { device_id, .. } => f
                .debug_struct("KimiApiKey")
                .field("key", &"[REDACTED]")
                .field("device_id", device_id)
                .finish(),
        }
    }
}

impl From<OAuthCredential> for Credential {
    fn from(inner: OAuthCredential) -> Self {
        Credential::Oauth(inner)
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        // #20: scrub a raw API key from freed memory. OAuthCredential carries
        // its own ZeroizeOnDrop, so its token fields are handled by its Drop.
        match self {
            Credential::Apikey { key } | Credential::KimiApiKey { key, .. } => key.zeroize(),
            Credential::Oauth(_) => {}
        }
    }
}

impl Credential {
    /// Whether this API-key-shaped value is the daemon's public recording marker.
    pub fn is_recorded(&self) -> bool {
        matches!(self, Credential::Apikey { key } if key == RECORDED_MARKER)
    }
    /// Borrow the inner OAuth credential, or `None` for an API key.
    pub fn as_oauth(&self) -> Option<&OAuthCredential> {
        match self {
            Credential::Oauth(inner) => Some(inner),
            Credential::Apikey { .. } | Credential::KimiApiKey { .. } => None,
        }
    }

    /// Mutably borrow the inner OAuth credential, or `None` for an API key.
    pub fn as_oauth_mut(&mut self) -> Option<&mut OAuthCredential> {
        match self {
            Credential::Oauth(inner) => Some(inner),
            Credential::Apikey { .. } | Credential::KimiApiKey { .. } => None,
        }
    }

    /// Token to place in `Authorization: Bearer <token>`.
    ///
    /// For OAuth this is always the access token — never the ID token, which
    /// describes identity rather than authorizing API calls and is rejected by
    /// the native Codex Responses backend. For an API key it is the key itself.
    pub fn bearer_token(&self) -> &str {
        match self {
            Credential::Oauth(inner) => &inner.access_token,
            Credential::Apikey { key } | Credential::KimiApiKey { key, .. } => key,
        }
    }

    /// The raw access token.
    ///
    /// Distinct from [`bearer_token`](Self::bearer_token) only in intent: used
    /// where the access token specifically is needed (401 token-rotation
    /// comparison, Anthropic auth headers). For an API key it is the key.
    pub fn access_token(&self) -> &str {
        match self {
            Credential::Oauth(inner) => &inner.access_token,
            Credential::Apikey { key } | Credential::KimiApiKey { key, .. } => key,
        }
    }

    /// Whether the credential is stale and should be refreshed before use.
    /// API keys never expire, so this is always false for them.
    pub fn needs_refresh(&self) -> bool {
        match self {
            Credential::Oauth(inner) => inner.needs_refresh(),
            Credential::Apikey { .. } | Credential::KimiApiKey { .. } => false,
        }
    }

    /// Whether a refresh token is on hand to attempt recovery.
    /// Always false for API keys.
    pub fn has_refresh_token(&self) -> bool {
        match self {
            Credential::Oauth(inner) => !inner.refresh_token.is_empty(),
            Credential::Apikey { .. } | Credential::KimiApiKey { .. } => false,
        }
    }

    /// The account email, when known. Always `None` for API keys.
    pub fn email(&self) -> Option<&str> {
        match self {
            Credential::Oauth(inner) => inner.email.as_deref(),
            Credential::Apikey { .. } | Credential::KimiApiKey { .. } => None,
        }
    }

    /// A human-facing label for status/monitor output: the account email for
    /// OAuth, or a masked `···abcd` tail for an API key.
    pub fn masked_display(&self) -> String {
        match self {
            Credential::Oauth(inner) => inner.email.clone().unwrap_or_else(|| "oauth".to_owned()),
            Credential::Apikey { key } if key == RECORDED_MARKER => "recorded".to_owned(),
            Credential::Apikey { key } | Credential::KimiApiKey { key, .. } => {
                let tail = &key[key.len().saturating_sub(4)..];
                format!("···{tail}")
            }
        }
    }

    /// Stable Kimi device identity carried by either supported Kimi auth shape.
    pub fn kimi_device_id(&self) -> Option<&str> {
        match self {
            Credential::Oauth(inner) => inner.kimi_device_id.as_deref(),
            Credential::KimiApiKey { device_id, .. } => Some(device_id),
            Credential::Apikey { .. } => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Backwards-compatible deserialization for CredentialsStore
// ---------------------------------------------------------------------------

/// Deserialize a `HashMap<String, Credential>` tolerating pre-tag entries.
///
/// Entries written before the `"type"` discriminator existed are bare
/// `OAuthCredential` objects; anything carrying a `"type"` key is a modern
/// tagged [`Credential`]. We branch per entry on the presence of that key.
///
/// - Legacy: `{ "access_token": "...", "refresh_token": "...", ... }`
/// - Tagged OAuth: `{ "type": "oauth", "access_token": "...", ... }`
/// - Tagged key: `{ "type": "apikey", "key": "..." }`
/// - Tagged Kimi key: `{ "type": "kimi_api_key", "key": "...", "device_id": "..." }`
pub fn deserialize_credential_map<'de, D>(
    deserializer: D,
) -> Result<std::collections::HashMap<String, Credential>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    use std::collections::HashMap;

    let raw = HashMap::<String, serde_json::Value>::deserialize(deserializer)?;
    let mut parsed = HashMap::with_capacity(raw.len());
    for (name, value) in raw {
        let cred = if value.get("type").is_some() {
            serde_json::from_value::<Credential>(value).map_err(D::Error::custom)?
        } else {
            // Untagged legacy record: only OAuth was ever stored that way.
            serde_json::from_value::<OAuthCredential>(value)
                .map(Credential::Oauth)
                .map_err(D::Error::custom)?
        };
        parsed.insert(name, cred);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    fn oauth(email: Option<&str>, refresh: &str) -> OAuthCredential {
        OAuthCredential {
            access_token: "acc-token".to_owned(),
            refresh_token: refresh.to_owned(),
            expires_at: u64::MAX, // far future → not stale
            email: email.map(ToOwned::to_owned),
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        }
    }

    #[test]
    fn apikey_accessors_return_the_key() {
        let c = Credential::Apikey {
            key: "sk-abcdef".to_owned(),
        };
        assert_eq!(c.bearer_token(), "sk-abcdef");
        assert_eq!(c.access_token(), "sk-abcdef");
        assert!(!c.needs_refresh());
        assert!(!c.has_refresh_token());
        assert_eq!(c.email(), None);
        assert!(c.as_oauth().is_none());
    }

    #[test]
    fn oauth_accessors_delegate_to_inner() {
        let c: Credential = oauth(Some("a@b.co"), "refresh-1").into();
        assert_eq!(c.bearer_token(), "acc-token");
        assert_eq!(c.access_token(), "acc-token");
        assert_eq!(c.email(), Some("a@b.co"));
        assert!(c.has_refresh_token());
        assert!(!c.needs_refresh());
        assert!(c.as_oauth().is_some());

        let no_refresh: Credential = oauth(None, "").into();
        assert!(!no_refresh.has_refresh_token());
        assert_eq!(no_refresh.email(), None);
    }

    #[test]
    fn masked_display_masks_key_but_shows_email() {
        let key = Credential::Apikey {
            key: "sk-verylongkey".to_owned(),
        };
        assert_eq!(key.masked_display(), "···gkey");

        let short = Credential::Apikey {
            key: "ab".to_owned(),
        };
        assert_eq!(short.masked_display(), "···ab");

        let with_email: Credential = oauth(Some("me@x.io"), "r").into();
        assert_eq!(with_email.masked_display(), "me@x.io");
        let without_email: Credential = oauth(None, "r").into();
        assert_eq!(without_email.masked_display(), "oauth");
    }

    #[test]
    fn recorded_marker_is_typed_and_never_displayed_as_a_secret() {
        let marker = Credential::Apikey {
            key: RECORDED_MARKER.to_owned(),
        };
        assert!(marker.is_recorded());
        assert_eq!(marker.masked_display(), "recorded");
        assert!(!format!("{marker:?}").contains(RECORDED_MARKER));
    }

    #[test]
    fn tagged_variants_round_trip_through_json() {
        let key = Credential::Apikey {
            key: "sk-1".to_owned(),
        };
        let json = serde_json::to_string(&key).unwrap();
        assert!(json.contains("\"type\":\"apikey\""));
        let back: Credential = serde_json::from_str(&json).unwrap();
        assert_eq!(back.bearer_token(), "sk-1");

        let oc: Credential = oauth(Some("z@z.z"), "r").into();
        let json = serde_json::to_string(&oc).unwrap();
        assert!(json.contains("\"type\":\"oauth\""));

        let kimi = Credential::KimiApiKey {
            key: "sk-kimi-1".to_owned(),
            device_id: "device-1".to_owned(),
        };
        let json = serde_json::to_string(&kimi).unwrap();
        assert!(json.contains("\"type\":\"kimi_api_key\""));
        let back: Credential = serde_json::from_str(&json).unwrap();
        assert_eq!(back.bearer_token(), "sk-kimi-1");
        assert_eq!(back.kimi_device_id(), Some("device-1"));
        assert!(!format!("{back:?}").contains("sk-kimi-1"));
    }

    #[derive(Deserialize)]
    struct StoreShape {
        #[serde(deserialize_with = "deserialize_credential_map")]
        creds: std::collections::HashMap<String, Credential>,
    }

    #[test]
    fn legacy_untagged_entries_deserialize_as_oauth() {
        // "legacy" has no `type`; "modern" is tagged apikey.
        let doc = r#"{
            "creds": {
                "legacy": {"access_token":"old-acc","refresh_token":"old-ref","expires_at":0,"email":"legacy@x.io"},
                "modern": {"type":"apikey","key":"sk-modern"}
            }
        }"#;
        let store: StoreShape = serde_json::from_str(doc).unwrap();
        let legacy = &store.creds["legacy"];
        assert_eq!(legacy.email(), Some("legacy@x.io"));
        assert_eq!(legacy.access_token(), "old-acc");
        assert!(legacy.as_oauth().is_some());
        assert_eq!(store.creds["modern"].bearer_token(), "sk-modern");
    }
}
