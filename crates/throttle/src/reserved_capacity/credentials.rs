//! File-custody credentials for the two local reserved pools.
//!
//! Reserved credentials live only in the schema-pinned custody document at
//! `throttle_base::reserved_credentials_path()`, written by `throttle setup`
//! and read here through a strict no-follow owner-only bounded open. This
//! module never reads the process environment. Raw keys are held only by the
//! zeroizing provider credential and borrowed only for provider-header
//! construction.  Persistence-facing identity is a domain-separated
//! HMAC-SHA256 fingerprint keyed by this installation.

use std::ffi::OsString;
use std::fmt;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use throttle_providers::credential::Credential;
use zeroize::Zeroizing;

use super::config::ReservedCapacityPolicy;
use super::wire::{ErrorCode, ReservedError, ReservedProvider};

const COLLISION_TAG_DOMAIN: &[u8] = b"throttle:reserved-capacity:generic-collision:v1\0";
const FINGERPRINT_BYTES: usize = 16;

/// Explicit custody-document discriminator, schema-pinned from birth
/// (DEF-382 doctrine). Any future field addition requires a `-v2` schema plus
/// an explicit migration decision; an unknown schema refuses rather than
/// guessing.
pub(crate) const RESERVED_CREDENTIALS_SCHEMA_V1: &str = "throttle-reserved-credentials-v1";
const RESERVED_CREDENTIALS_MAX_BYTES: u64 = 64 * 1024;

/// Lenient schema probe decoded before the strict v1 document so an unknown
/// custody schema refuses as an unknown schema instead of as a malformed v1
/// field set.
#[derive(serde::Deserialize)]
struct ReservedCredentialsSchemaProbe {
    #[serde(default)]
    schema: Option<String>,
}

/// Presence-only per-provider reconcile statuses (`"imported"`, `"kept"`, or
/// `"absent"`) plus whether a custody write happened.
pub(crate) type ReservedCustodyReconciliation = ([(ReservedProvider, &'static str); 2], bool);

/// Strict v1 custody document: exactly the discriminator plus one optional
/// key per provider. `deny_unknown_fields` makes any extension a typed
/// refusal until a `-v2` schema exists.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReservedCredentialsDocumentV1 {
    schema: String,
    #[serde(default)]
    anthropic: Option<String>,
    #[serde(default)]
    openai: Option<String>,
}

#[derive(Clone)]
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub(crate) struct ReservedCredential {
    provider: ReservedProvider,
    credential: Arc<Credential>,
    fingerprint: String,
    /// Process-memory-only equality tag used to detect a reserved key that is
    /// already reachable through generic account/overflow routing. The raw key
    /// is the HMAC key, the provider is domain input, and the full tag is never
    /// logged, displayed, or persisted.
    collision_tag: [u8; 32],
}

impl ReservedCredential {
    /// Narrow provider-forwarding seam. The prepared request retains this same
    /// Arc while filtering response headers, so filtering creates no additional
    /// raw-key allocation and the final owner still zeroizes on drop.
    pub(crate) fn as_provider_credential(&self) -> Arc<Credential> {
        Arc::clone(&self.credential)
    }

    /// A keyed, truncated identity used only for durable equality comparison.
    /// It must never enter capabilities, booking/snapshot wire, or the monitor.
    #[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
    pub(crate) fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

impl fmt::Debug for ReservedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReservedCredential")
            .field("provider", &self.provider)
            .field("source_kind", &"custody_file")
            .field("credential", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct ReservedCredentials {
    anthropic: Option<ReservedCredential>,
    openai: Option<ReservedCredential>,
}

impl ReservedCredentials {
    /// Read the schema-pinned custody file once, deriving durable fingerprints
    /// only from the daemon's already-captured install authority.
    ///
    /// A missing, unreadable, wrong-custody, malformed, or unknown-schema file
    /// is a typed refusal; an absent per-provider field makes only that
    /// provider absent. The generic `credentials.json` and the process
    /// environment are intentionally never consulted.
    pub(crate) fn from_custody_file_with_install_authority(
        install_authority: &throttle_base::ReservedCapacityInstallAuthority,
        path: &std::path::Path,
    ) -> Result<Self, ReservedError> {
        Self::from_custody_file_with_fingerprint_key(
            install_authority.credential_fingerprint_key(),
            path,
        )
    }

    /// Injection-keyed twin of [`Self::from_custody_file_with_install_authority`]
    /// so hermetic tests can drive the exact production reader without an
    /// install-identity sidecar.
    pub(crate) fn from_custody_file_with_fingerprint_key(
        fingerprint_key: &[u8],
        path: &std::path::Path,
    ) -> Result<Self, ReservedError> {
        let Some(bytes) = read_custody_file_strict(path)? else {
            return Err(custody_missing_refusal(path));
        };
        let document = decode_custody_document(path, &bytes)?;
        let anthropic = document.anthropic.map(Zeroizing::new);
        let openai = document.openai.map(Zeroizing::new);
        Self::from_lookup(fingerprint_key, |name| {
            let value = if name == ReservedProvider::Anthropic.credential_env() {
                anthropic.as_ref()
            } else if name == ReservedProvider::OpenAi.credential_env() {
                openai.as_ref()
            } else {
                None
            };
            value.map(|value| OsString::from(value.as_str()))
        })
    }

    pub fn from_lookup<F>(fingerprint_key: &[u8], mut lookup: F) -> Result<Self, ReservedError>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        if fingerprint_key.is_empty() {
            return Err(ReservedError::new(
                ErrorCode::CredentialDegraded,
                "reserved-capacity credential fingerprint key is unavailable",
            ));
        }
        let anthropic = load_one(
            ReservedProvider::Anthropic,
            fingerprint_key,
            lookup(ReservedProvider::Anthropic.credential_env()),
        )?;
        let openai = load_one(
            ReservedProvider::OpenAi,
            fingerprint_key,
            lookup(ReservedProvider::OpenAi.credential_env()),
        )?;
        Ok(Self { anthropic, openai })
    }

    #[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
    pub(crate) fn for_provider(&self, provider: ReservedProvider) -> Option<&ReservedCredential> {
        match provider {
            ReservedProvider::Anthropic => self.anthropic.as_ref(),
            ReservedProvider::OpenAi => self.openai.as_ref(),
        }
    }

    #[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
    pub(crate) fn has_provider(&self, provider: ReservedProvider) -> bool {
        self.for_provider(provider).is_some()
    }

    /// Refuse startup when an enabled reserved pool's exact upstream key is
    /// already present in any generic credential path. Variable-name checks
    /// alone cannot prove this boundary: a pre-existing local-store entry or a
    /// differently named environment variable can carry the same value.
    #[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
    pub(crate) fn reject_generic_collisions<'a>(
        &self,
        policy: &ReservedCapacityPolicy,
        generic_credentials: impl IntoIterator<Item = &'a Credential>,
    ) -> Result<(), ReservedError> {
        for generic in generic_credentials {
            for pool in policy.pools().into_iter().filter(|pool| pool.enabled) {
                let Some(reserved) = self.for_provider(pool.provider) else {
                    continue;
                };
                let candidate =
                    credential_collision_tag(pool.provider, generic.bearer_token().as_bytes());
                if constant_time_eq(&candidate, &reserved.collision_tag) {
                    return Err(ReservedError::new(
                        ErrorCode::CredentialDegraded,
                        "a reserved-capacity upstream credential is also present in generic credential custody",
                    ));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn local_authority_id_from_install_authority(
        install_authority: &throttle_base::ReservedCapacityInstallAuthority,
    ) -> String {
        install_authority.local_authority_id().to_owned()
    }

    /// Setup-only custody reconciliation: merge non-empty imported environment
    /// values (per provider) over a valid existing document, write atomically
    /// when anything was imported, and report presence-only per-provider
    /// status (`"imported"`, `"kept"`, or `"absent"`) plus whether a write
    /// happened. A missing file is an empty document here (setup CREATES
    /// custody); any other custody irregularity is a typed refusal so setup
    /// never silently clobbers a possibly-tampered file.
    pub(crate) fn reconcile_custody_file_imports(
        path: &std::path::Path,
        imports: [(&'static str, Option<OsString>); 2],
    ) -> Result<ReservedCustodyReconciliation, ReservedError> {
        let existing = match read_custody_file_strict(path)? {
            Some(bytes) => {
                let document = decode_custody_document(path, &bytes)?;
                [
                    document.anthropic.map(Zeroizing::new),
                    document.openai.map(Zeroizing::new),
                ]
            }
            None => [None, None],
        };
        let mut imported: [Option<Zeroizing<String>>; 2] = [None, None];
        for (name, value) in imports {
            let Some(value) = value else { continue };
            let Ok(value) = value.into_string() else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            let value = Zeroizing::new(value);
            if name == ReservedProvider::Anthropic.credential_env() {
                imported[0] = Some(value);
            } else if name == ReservedProvider::OpenAi.credential_env() {
                imported[1] = Some(value);
            }
        }
        let wrote = imported.iter().any(Option::is_some);
        let providers = [ReservedProvider::Anthropic, ReservedProvider::OpenAi];
        let mut statuses = [(ReservedProvider::Anthropic, "absent"); 2];
        let mut merged: [Option<Zeroizing<String>>; 2] = [None, None];
        for (slot, provider) in providers.into_iter().enumerate() {
            let (status, value) = match (imported[slot].take(), existing[slot].as_ref()) {
                (Some(value), _) => ("imported", Some(value)),
                (None, Some(existing)) => ("kept", Some(existing.clone())),
                (None, None) => ("absent", None),
            };
            statuses[slot] = (provider, status);
            merged[slot] = value;
        }
        if wrote {
            Self::write_custody_file_atomic(
                path,
                merged[0].as_ref().map(|value| value.as_str()),
                merged[1].as_ref().map(|value| value.as_str()),
            )?;
        }
        Ok((statuses, wrote))
    }

    /// Presence-only strict custody probe for doctor: full strict open plus
    /// decode, returning per-provider stored presence without exposing values.
    pub(crate) fn custody_file_presence_strict(
        path: &std::path::Path,
    ) -> Result<[(ReservedProvider, bool); 2], ReservedError> {
        let Some(bytes) = read_custody_file_strict(path)? else {
            return Err(custody_missing_refusal(path));
        };
        let document = decode_custody_document(path, &bytes)?;
        let anthropic = document.anthropic.map(Zeroizing::new);
        let openai = document.openai.map(Zeroizing::new);
        Ok([
            (
                ReservedProvider::Anthropic,
                anthropic.as_ref().is_some_and(|value| !value.is_empty()),
            ),
            (
                ReservedProvider::OpenAi,
                openai.as_ref().is_some_and(|value| !value.is_empty()),
            ),
        ])
    }

    /// Setup-only atomic custody write: exclusive 0600 temp in the target
    /// directory, write, fsync, atomic rename, directory fsync. Values are
    /// never logged; absent providers are omitted from the document.
    #[cfg(unix)]
    pub(crate) fn write_custody_file_atomic(
        path: &std::path::Path,
        anthropic: Option<&str>,
        openai: Option<&str>,
    ) -> Result<(), ReservedError> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        #[derive(serde::Serialize)]
        struct DocumentV1<'a> {
            schema: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            anthropic: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            openai: Option<&'a str>,
        }

        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or_else(|| {
                custody_refusal(format!(
                    "reserved credential custody path {} has no parent directory",
                    path.display()
                ))
            })?;
        std::fs::create_dir_all(directory).map_err(|error| {
            custody_refusal(format!(
                "cannot create reserved credential custody directory {}: {error}",
                directory.display()
            ))
        })?;
        let bytes = Zeroizing::new(
            serde_json::to_vec(&DocumentV1 {
                schema: RESERVED_CREDENTIALS_SCHEMA_V1,
                anthropic,
                openai,
            })
            .map_err(|_| {
                custody_refusal("cannot encode the reserved credential custody document".to_owned())
            })?,
        );
        let temp_path = directory.join(format!(".reserved-credentials-{}.tmp", std::process::id()));
        // A crashed prior run under a recycled pid may have left its temp
        // file behind; the exclusive create below must not refuse for that.
        let _ = std::fs::remove_file(&temp_path);
        let mut temp = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&temp_path)
            .map_err(|error| {
                custody_refusal(format!(
                    "cannot exclusively create reserved credential custody temp {}: {error}",
                    temp_path.display()
                ))
            })?;
        let written = temp.write_all(&bytes).and_then(|()| temp.sync_all());
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temp_path);
            return Err(custody_refusal(format!(
                "cannot write reserved credential custody temp {}: {error}",
                temp_path.display()
            )));
        }
        drop(temp);
        if let Err(error) = std::fs::rename(&temp_path, path) {
            let _ = std::fs::remove_file(&temp_path);
            return Err(custody_refusal(format!(
                "cannot publish reserved credential custody file {}: {error}",
                path.display()
            )));
        }
        if let Ok(directory_handle) = std::fs::File::open(directory) {
            let _ = directory_handle.sync_all();
        }
        Ok(())
    }

    #[cfg(not(unix))]
    pub(crate) fn write_custody_file_atomic(
        _path: &std::path::Path,
        _anthropic: Option<&str>,
        _openai: Option<&str>,
    ) -> Result<(), ReservedError> {
        Err(custody_refusal(
            "reserved credential custody requires a Unix platform with enforceable owner-only file modes"
                .to_owned(),
        ))
    }
}

impl fmt::Debug for ReservedCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReservedCredentials")
            .field("anthropic", &self.anthropic.is_some())
            .field("openai", &self.openai.is_some())
            .finish()
    }
}

fn custody_refusal(detail: String) -> ReservedError {
    ReservedError::new(ErrorCode::CredentialDegraded, detail)
}

/// Typed missing-custody refusal naming the setup remedy. Startup paths use
/// it so a missing file never silently degrades into a credential-absent
/// pool; only setup's reconcile treats absence as an empty document.
fn custody_missing_refusal(path: &std::path::Path) -> ReservedError {
    custody_refusal(format!(
        "reserved credential custody file {} is missing; re-run `throttle setup` with the reserved provider variables exported",
        path.display()
    ))
}

/// Strict custody open: no-follow, close-on-exec, regular file, owned by the
/// effective uid, owner-only mode, bounded size, bytes into zeroizing memory.
/// `Ok(None)` is returned only for a genuinely absent file; every other
/// irregularity is a typed refusal.
#[cfg(unix)]
fn read_custody_file_strict(
    path: &std::path::Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, ReservedError> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(custody_refusal(format!(
                "reserved credential custody file {} is unreadable ({error}); it must be a regular owner-only file",
                path.display()
            )));
        }
    };
    let metadata = file.metadata().map_err(|error| {
        custody_refusal(format!(
            "cannot inspect reserved credential custody file {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(custody_refusal(format!(
            "reserved credential custody file {} is not a regular file",
            path.display()
        )));
    }
    let effective_uid = unsafe { libc::geteuid() };
    if metadata.uid() != effective_uid {
        return Err(custody_refusal(format!(
            "reserved credential custody file {} is owned by uid {}; expected effective uid {}",
            path.display(),
            metadata.uid(),
            effective_uid
        )));
    }
    let mode = metadata.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(custody_refusal(format!(
            "reserved credential custody file {} has mode {mode:03o}; group and other permissions must be absent (use chmod 600)",
            path.display()
        )));
    }
    if metadata.len() > RESERVED_CREDENTIALS_MAX_BYTES {
        return Err(custody_refusal(format!(
            "reserved credential custody file {} is {} bytes; maximum is {} bytes",
            path.display(),
            metadata.len(),
            RESERVED_CREDENTIALS_MAX_BYTES
        )));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        usize::try_from(metadata.len()).unwrap_or(0),
    ));
    (&file)
        .take(RESERVED_CREDENTIALS_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            custody_refusal(format!(
                "cannot read reserved credential custody file {}: {error}",
                path.display()
            ))
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > RESERVED_CREDENTIALS_MAX_BYTES {
        return Err(custody_refusal(format!(
            "reserved credential custody file {} grew beyond the {}-byte maximum while reading",
            path.display(),
            RESERVED_CREDENTIALS_MAX_BYTES
        )));
    }
    Ok(Some(bytes))
}

#[cfg(not(unix))]
fn read_custody_file_strict(
    path: &std::path::Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, ReservedError> {
    let _ = path;
    Err(custody_refusal(
        "reserved credential custody requires a Unix platform with enforceable owner-only file modes"
            .to_owned(),
    ))
}

fn decode_custody_document(
    path: &std::path::Path,
    bytes: &[u8],
) -> Result<ReservedCredentialsDocumentV1, ReservedError> {
    let probe: ReservedCredentialsSchemaProbe = serde_json::from_slice(bytes).map_err(|_| {
        custody_refusal(format!(
            "reserved credential custody file {} is malformed JSON; re-run `throttle setup`",
            path.display()
        ))
    })?;
    match probe.schema.as_deref() {
        Some(RESERVED_CREDENTIALS_SCHEMA_V1) => {}
        Some(_) => {
            return Err(custody_refusal(format!(
                "reserved credential custody file {} carries an unknown reserved credential custody schema; refusing to guess",
                path.display()
            )));
        }
        None => {
            return Err(custody_refusal(format!(
                "reserved credential custody file {} names no custody schema; refusing to guess",
                path.display()
            )));
        }
    }
    let document: ReservedCredentialsDocumentV1 = serde_json::from_slice(bytes).map_err(|_| {
        custody_refusal(format!(
            "reserved credential custody file {} is not a valid v1 custody document; custody evolution requires a new schema plus explicit migration",
            path.display()
        ))
    })?;
    if document.schema != RESERVED_CREDENTIALS_SCHEMA_V1 {
        return Err(custody_refusal(format!(
            "reserved credential custody file {} carries an unknown reserved credential custody schema; refusing to guess",
            path.display()
        )));
    }
    Ok(document)
}

fn load_one(
    provider: ReservedProvider,
    fingerprint_key: &[u8],
    raw: Option<OsString>,
) -> Result<Option<ReservedCredential>, ReservedError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let Ok(raw) = raw.into_string() else {
        return Ok(None);
    };
    let key = Zeroizing::new(raw);
    if key.is_empty() {
        return Ok(None);
    }
    let fingerprint = credential_fingerprint(fingerprint_key, provider, key.as_bytes())?;
    let collision_tag = credential_collision_tag(provider, key.as_bytes());
    let credential = Credential::Apikey {
        key: key.to_string(),
    };
    Ok(Some(ReservedCredential {
        provider,
        credential: Arc::new(credential),
        fingerprint,
        collision_tag,
    }))
}

fn credential_collision_tag(provider: ReservedProvider, raw_credential: &[u8]) -> [u8; 32] {
    let mut message = Vec::with_capacity(COLLISION_TAG_DOMAIN.len() + 16);
    message.extend_from_slice(COLLISION_TAG_DOMAIN);
    message.extend_from_slice(provider.as_str().as_bytes());
    hmac_sha256(raw_credential, &message)
}

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

fn credential_fingerprint(
    fingerprint_key: &[u8],
    provider: ReservedProvider,
    raw_credential: &[u8],
) -> Result<String, ReservedError> {
    if fingerprint_key.is_empty() {
        return Err(ReservedError::new(
            ErrorCode::CredentialDegraded,
            "reserved-capacity credential fingerprint key is unavailable",
        ));
    }
    let mut message = Zeroizing::new(Vec::with_capacity(64 + raw_credential.len()));
    message.extend_from_slice(b"throttle:reserved-capacity:credential:v1\0");
    message.extend_from_slice(provider.as_str().as_bytes());
    message.push(0);
    message.extend_from_slice(raw_credential);
    let mac = hmac_sha256(fingerprint_key, &message);
    Ok(format!(
        "hmac-sha256:{}",
        hex::encode(&mac[..FINGERPRINT_BYTES])
    ))
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts keys of every non-empty length");
    mac.update(message);
    let digest = mac.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&digest);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap};

    fn collision_policy() -> ReservedCapacityPolicy {
        let pool = |provider, enabled, model: &str| super::super::config::ReservedPoolPolicy {
            provider,
            enabled,
            generation: 1,
            daily_authorized_micros: 1_000_000,
            concurrency_slots: 1,
            starts_per_epoch: 1,
            max_output_tokens: 1_024,
            allowed_models: BTreeSet::from([model.to_owned()]),
        };
        ReservedCapacityPolicy {
            enabled: true,
            booking_epoch_secs: 3_600,
            max_future_epochs: 24,
            projection: super::super::config::ProjectionLimits {
                booking_table_limit: 20,
                event_limit: 20,
                burn_bucket_secs: 300,
                burn_bucket_limit: 20,
            },
            anthropic: pool(ReservedProvider::Anthropic, true, "claude-sonnet-5"),
            openai: pool(ReservedProvider::OpenAi, true, "gpt-5.4"),
        }
    }

    fn lookup(values: HashMap<&'static str, &'static str>) -> impl FnMut(&str) -> Option<OsString> {
        move |name| values.get(name).map(OsString::from)
    }

    #[test]
    fn exact_environment_names_are_the_only_sources() {
        let credentials = ReservedCredentials::from_lookup(
            b"install-key",
            lookup(HashMap::from([
                ("ANTHROPIC_API_KEY", "must-not-be-used"),
                ("ANTHROPIC_API_KEY2", "anthropic-reserved"),
                ("OPENAI_API_KEY", "openai-reserved"),
            ])),
        )
        .unwrap();
        assert_eq!(
            credentials
                .for_provider(ReservedProvider::Anthropic)
                .unwrap()
                .as_provider_credential()
                .bearer_token(),
            "anthropic-reserved"
        );
        assert_eq!(
            credentials
                .for_provider(ReservedProvider::OpenAi)
                .unwrap()
                .as_provider_credential()
                .bearer_token(),
            "openai-reserved"
        );
    }

    #[test]
    fn missing_or_empty_key_degrades_only_that_pool() {
        let credentials = ReservedCredentials::from_lookup(
            b"install-key",
            lookup(HashMap::from([
                ("ANTHROPIC_API_KEY2", ""),
                ("OPENAI_API_KEY", "openai-reserved"),
            ])),
        )
        .unwrap();
        assert!(!credentials.has_provider(ReservedProvider::Anthropic));
        assert!(credentials.has_provider(ReservedProvider::OpenAi));
    }

    #[test]
    fn fingerprints_are_keyed_provider_scoped_and_redacted() {
        let raw = b"secret-key-canary";
        let a = credential_fingerprint(b"install-a", ReservedProvider::Anthropic, raw).unwrap();
        let b = credential_fingerprint(b"install-b", ReservedProvider::Anthropic, raw).unwrap();
        let o = credential_fingerprint(b"install-a", ReservedProvider::OpenAi, raw).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, o);
        assert!(!a.contains("secret"));
        assert_eq!(a.len(), "hmac-sha256:".len() + FINGERPRINT_BYTES * 2);
    }

    #[test]
    fn debug_never_contains_raw_credentials_or_durable_fingerprints() {
        let credentials = ReservedCredentials::from_lookup(
            b"install-key",
            lookup(HashMap::from([("OPENAI_API_KEY", "debug-secret-canary")])),
        )
        .unwrap();
        let openai = credentials
            .for_provider(ReservedProvider::OpenAi)
            .expect("fixture carries the OpenAI credential");
        let fingerprint = openai.fingerprint().to_owned();
        assert!(
            fingerprint.starts_with("hmac-sha256:"),
            "the negative assertion must observe a real durable fingerprint"
        );

        for rendered in [format!("{credentials:?}"), format!("{openai:?}")] {
            assert!(!rendered.contains("debug-secret-canary"));
            assert!(
                !rendered.contains(&fingerprint),
                "Debug exposed the durable equality-only fingerprint: {rendered}"
            );
        }
    }

    #[test]
    fn generic_same_value_collision_refuses_without_exposing_the_key() {
        let secret = "generic-collision-secret-canary";
        let credentials = ReservedCredentials::from_lookup(
            b"install-key",
            lookup(HashMap::from([
                ("ANTHROPIC_API_KEY2", secret),
                ("OPENAI_API_KEY", "different-openai-key"),
            ])),
        )
        .unwrap();
        let generic = Credential::Apikey {
            key: secret.to_owned(),
        };

        let error = credentials
            .reject_generic_collisions(&collision_policy(), [&generic])
            .expect_err("the same raw key in generic custody must fail closed");
        let rendered = format!("{error:?} {error}");
        assert_eq!(error.code, ErrorCode::CredentialDegraded);
        assert!(!rendered.contains(secret));

        let unrelated = Credential::Apikey {
            key: "unrelated-generic-key".to_owned(),
        };
        credentials
            .reject_generic_collisions(&collision_policy(), [&unrelated])
            .expect("a distinct generic credential must remain valid");
    }

    #[cfg(unix)]
    fn custody_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "throttle-reserved-custody-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    fn write_custody_bytes(path: &std::path::Path, bytes: &[u8], mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// DEF-382 doctrine: the physical v1 byte shape stays decodable forever.
    /// This is a byte-literal fixture, not a round-trip through the writer.
    #[cfg(unix)]
    #[test]
    fn custody_file_v1_fixture_remains_decodable() {
        let dir = custody_dir();
        let path = dir.join("reserved-credentials.json");
        write_custody_bytes(
            &path,
            br#"{"schema":"throttle-reserved-credentials-v1","anthropic":"anthropic-custody-fixture","openai":"openai-custody-fixture"}"#,
            0o600,
        );
        let credentials =
            ReservedCredentials::from_custody_file_with_fingerprint_key(b"install-key", &path)
                .expect("the pinned v1 custody fixture must decode");
        assert_eq!(
            credentials
                .for_provider(ReservedProvider::Anthropic)
                .unwrap()
                .as_provider_credential()
                .bearer_token(),
            "anthropic-custody-fixture"
        );
        assert_eq!(
            credentials
                .for_provider(ReservedProvider::OpenAi)
                .unwrap()
                .as_provider_credential()
                .bearer_token(),
            "openai-custody-fixture"
        );
        assert!(credentials
            .for_provider(ReservedProvider::Anthropic)
            .unwrap()
            .fingerprint()
            .starts_with("hmac-sha256:"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn missing_file_is_a_typed_credential_refusal() {
        let dir = custody_dir();
        let path = dir.join("reserved-credentials.json");
        let error =
            ReservedCredentials::from_custody_file_with_fingerprint_key(b"install-key", &path)
                .expect_err("a missing custody file must refuse, never silently degrade");
        assert_eq!(error.code, ErrorCode::CredentialDegraded);
        assert!(
            error.message.contains("throttle setup"),
            "the refusal must name the setup remedy: {}",
            error.message
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn unknown_schema_refuses() {
        let dir = custody_dir();
        let path = dir.join("reserved-credentials.json");
        write_custody_bytes(
            &path,
            br#"{"schema":"throttle-reserved-credentials-v2","anthropic":"future-key"}"#,
            0o600,
        );
        let error =
            ReservedCredentials::from_custody_file_with_fingerprint_key(b"install-key", &path)
                .expect_err("an unknown custody schema must refuse");
        assert_eq!(error.code, ErrorCode::CredentialDegraded);
        assert!(
            error
                .message
                .contains("unknown reserved credential custody schema"),
            "unexpected refusal: {}",
            error.message
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn unknown_field_refuses() {
        let dir = custody_dir();
        let path = dir.join("reserved-credentials.json");
        write_custody_bytes(
            &path,
            br#"{"schema":"throttle-reserved-credentials-v1","anthropic":"key","broker_lease":"x"}"#,
            0o600,
        );
        let error =
            ReservedCredentials::from_custody_file_with_fingerprint_key(b"install-key", &path)
                .expect_err("a v1 document with an unknown field must refuse");
        assert_eq!(error.code, ErrorCode::CredentialDegraded);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn group_readable_mode_refuses() {
        let dir = custody_dir();
        let path = dir.join("reserved-credentials.json");
        write_custody_bytes(
            &path,
            br#"{"schema":"throttle-reserved-credentials-v1","anthropic":"key"}"#,
            0o640,
        );
        let error =
            ReservedCredentials::from_custody_file_with_fingerprint_key(b"install-key", &path)
                .expect_err("a group-readable custody file must refuse");
        assert!(
            error.message.contains("mode"),
            "unexpected refusal: {}",
            error.message
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_refuses() {
        let dir = custody_dir();
        let target = dir.join("target.json");
        write_custody_bytes(
            &target,
            br#"{"schema":"throttle-reserved-credentials-v1","anthropic":"key"}"#,
            0o600,
        );
        let path = dir.join("reserved-credentials.json");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        ReservedCredentials::from_custody_file_with_fingerprint_key(b"install-key", &path)
            .expect_err("a custody symlink must refuse (no-follow open)");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn oversize_refuses() {
        let dir = custody_dir();
        let path = dir.join("reserved-credentials.json");
        let mut bytes = br#"{"schema":"throttle-reserved-credentials-v1","anthropic":""#.to_vec();
        bytes.extend(std::iter::repeat_n(b'a', 64 * 1024 + 1));
        bytes.extend_from_slice(br#""}"#);
        write_custody_bytes(&path, &bytes, 0o600);
        let error =
            ReservedCredentials::from_custody_file_with_fingerprint_key(b"install-key", &path)
                .expect_err("an oversized custody file must refuse before parsing");
        assert!(
            error.message.contains("maximum"),
            "unexpected refusal: {}",
            error.message
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn absent_provider_field_yields_absent_provider() {
        let dir = custody_dir();
        let path = dir.join("reserved-credentials.json");
        write_custody_bytes(
            &path,
            br#"{"schema":"throttle-reserved-credentials-v1","openai":"only-openai"}"#,
            0o600,
        );
        let credentials =
            ReservedCredentials::from_custody_file_with_fingerprint_key(b"install-key", &path)
                .expect("an absent provider field is a valid partial document");
        assert!(!credentials.has_provider(ReservedProvider::Anthropic));
        assert!(credentials.has_provider(ReservedProvider::OpenAi));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_writer_round_trips_owner_only_custody() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = custody_dir();
        let path = dir.join("reserved-credentials.json");
        ReservedCredentials::write_custody_file_atomic(&path, Some("a-key"), None)
            .expect("atomic custody write");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let presence = ReservedCredentials::custody_file_presence_strict(&path)
            .expect("strict presence probe over the written document");
        assert_eq!(
            presence,
            [
                (ReservedProvider::Anthropic, true),
                (ReservedProvider::OpenAi, false)
            ]
        );
        // Per-provider overwrite keeps the sibling value.
        ReservedCredentials::write_custody_file_atomic(&path, Some("a-key"), Some("o-key"))
            .expect("atomic custody rewrite");
        let credentials =
            ReservedCredentials::from_custody_file_with_fingerprint_key(b"install-key", &path)
                .expect("decode the rewritten custody document");
        assert!(credentials.has_provider(ReservedProvider::Anthropic));
        assert!(credentials.has_provider(ReservedProvider::OpenAi));
        let _ = std::fs::remove_dir_all(dir);
    }
}
