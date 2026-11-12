//! The envelope vault port: how Throttle keeps a credential value in custody
//! (decision A33 as amended: Throttle is the custodian of every credential;
//! the custody ruling on Linear BEY-7627: Throttle's custody on the KEK
//! envelope is the secret store, and Doppler is at most an optional backend
//! later).
//!
//! A vault seals a value under a fresh 256-bit data key (DEK) with
//! AES-256-GCM, wraps that DEK under a named key-encryption key (KEK), again
//! with AES-256-GCM, and binds the owning row's identity into both layers'
//! additional authenticated data, so a sealed value opens only for the row it
//! was sealed for. The port is what every custody implementation keeps: the
//! built-in local backend in `throttle-platform`'s `custody` module today, a
//! KMS adapter or the Just me backend later. It does no I/O and reads no
//! clock: key material, randomness and storage are the implementation's, and
//! lease expiry is the lease owner's.
//!
//! # What crosses the port
//!
//! * [`SecretVaultPort::seal`] takes a [`SecretKind`], the owner's
//!   [`SecretBinding`] and the [`SecretPlaintext`], and answers a
//!   [`SealedSecret`]: exactly the material columns of one row of
//!   `integrations.secrets`. That relation is the only home of credential
//!   ciphertext; the vault stores nothing, and its caller writes the row in
//!   the transaction that writes the row's audit event.
//! * [`SecretVaultPort::open`] takes the binding, the sealed value and the
//!   [`OpenScope`] the value leaves custody for, and answers the plaintext.
//!   A scope that does not admit the kind is refused before any key is used:
//!   a refresh token leaves only for its provider's token or revocation
//!   endpoint, never as a lease's value.
//! * [`SecretVaultPort::rotate_kek`] moves the DEK under another KEK without
//!   opening the value: the ciphertext, its nonce and the binding digest are
//!   unchanged.
//! * [`SecretVaultPort::wipe`] turns a sealed value into a [`WipedSecret`]:
//!   the four material columns go, and the KEK id and the binding digest stay.
//!   This is migration 0034's `secrets_sealed_or_wiped` rule: a row is fully
//!   sealed or fully wiped, never half.
//!
//! # The row-identity binding (custody version 1)
//!
//! Each layer's additional authenticated data is
//!
//! ```text
//! "throttle.integration.v1" 0x1f
//!     deployment (16 bytes) organization (16) connection (16) user (16)
//!     provider 0x1f layer
//! ```
//!
//! where the four identities are the row's UUIDs in RFC 4122 byte order, the
//! provider is its wire spelling and the layer is `dek` for the DEK under the
//! KEK and the kind's label for the value under the DEK (`refresh_token`,
//! `access_token_longlived`). [`SecretBinding::aad`] computes it, and
//! [`SecretBinding::digest`] is the SHA-256 of the value layer's bytes, which
//! the row stores beside the ciphertext so a re-pointed row is refused before
//! a key is touched. Every field is bound: a value sealed for one connection,
//! user, organization, deployment, provider or kind does not open for
//! another. The value of `integrations.secrets.custody_version` names this
//! layout; a later layout (the generic secret records of C4) takes the next
//! version and leaves version 1 rows as they are.
//!
//! # Key material
//!
//! A KEK is configured by naming where its bytes are, never by its bytes
//! ([`KekSource`]): a systemd credential (`LoadCredential=`) the composing
//! root reads from `$CREDENTIALS_DIRECTORY`, or a named environment variable
//! for the RC and development composition. BEY-8023 implements the team-server
//! credential requirement and removes the variable before any child is spawned.
//! A configuration value shaped like key material is refused, and the
//! refusal never repeats it. KEKs never enter a database.

use std::fmt;

use sha2::{Digest as _, Sha256};

use crate::model::wire_enum;
use crate::ports::GrammarError;

/// The custody layout these types describe
/// (`integrations.secrets.custody_version`).
pub const CUSTODY_VERSION: u16 = 1;

/// The domain-separation prefix every binding starts with.
pub const AAD_PREFIX: &[u8] = b"throttle.integration.v1";

/// The byte that separates the prefix, the identities and the layer label.
pub const AAD_SEPARATOR: u8 = 0x1f;

/// The label of the DEK layer.
pub const DEK_LAYER_LABEL: &[u8] = b"dek";

/// The AES-256-GCM nonce length of both layers.
pub const NONCE_LEN: usize = 12;

/// The length of a binding digest (SHA-256).
pub const DIGEST_LEN: usize = 32;

/// The length of a KEK written as hexadecimal digits.
pub const KEK_HEX_LEN: usize = 64;

/// The longest environment variable name or credential id a [`KekSource`]
/// takes.
pub const KEK_SOURCE_NAME_MAX: usize = 255;

/// What every rendering of a [`SecretPlaintext`] prints.
pub const REDACTED: &str = "«redacted»";

wire_enum! {
    /// The closed set of secret kinds the vault keeps, spelled as the
    /// `integrations.secrets.kind` CHECK of migration 0034 spells them.
    pub enum SecretKind {
        /// An OAuth refresh token. It leaves custody only for its provider:
        /// to mint a short-lived access token, or to be revoked.
        OauthRefreshToken = "oauth_refresh_token",
        /// A long-lived OAuth access token with no refresh (the Linear
        /// shape). Its value is the material of one lease.
        OauthAccessTokenLonglived = "oauth_access_token_longlived",
    }
}

impl SecretKind {
    /// The layer label the value layer of this kind binds.
    pub fn value_layer_label(self) -> &'static [u8] {
        match self {
            Self::OauthRefreshToken => b"refresh_token",
            Self::OauthAccessTokenLonglived => b"access_token_longlived",
        }
    }
}

wire_enum! {
    /// The closed set of providers a binding names, spelled as the
    /// `integrations.secrets.provider` CHECK of migration 0034 spells them.
    pub enum SecretProvider {
        /// Google.
        Google = "google",
        /// Linear.
        Linear = "linear",
    }
}

wire_enum! {
    /// Why a value leaves custody. [`OpenScope::admits`] says which kinds
    /// may leave for which scope.
    pub enum OpenScope {
        /// The value goes to its provider's token endpoint, which mints a
        /// short-lived access token; only that token is leased (the Google
        /// lease, at most 600 seconds in the imported `integrations::lease`).
        ProviderExchange = "provider_exchange",
        /// The value goes to its provider's revocation endpoint: a revoke, a
        /// reconnect's supersede or the revoke sweep.
        ProviderRevoke = "provider_revoke",
        /// The value is itself the material of one lease.
        LeaseValue = "lease_value",
    }
}

impl OpenScope {
    /// Whether a value of `kind` may leave custody for this scope. Every
    /// kind may be presented for revocation; a refresh token is only ever
    /// exchanged, never leased as itself; a long-lived access token is
    /// leased as itself and has nothing to exchange.
    pub fn admits(self, kind: SecretKind) -> bool {
        matches!(
            (self, kind),
            (Self::ProviderRevoke, _)
                | (Self::ProviderExchange, SecretKind::OauthRefreshToken)
                | (Self::LeaseValue, SecretKind::OauthAccessTokenLonglived)
        )
    }
}

/// One of the four row identities a binding names: a UUID's 16 bytes in RFC
/// 4122 order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BindingId(pub [u8; 16]);

/// Which layer of the envelope an additional-authenticated-data string is
/// for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AadLayer {
    /// The DEK under the KEK.
    Dek,
    /// The value of the given kind under the DEK.
    Value(SecretKind),
}

impl AadLayer {
    /// The layer's label, the last field of its binding.
    pub fn label(self) -> &'static [u8] {
        match self {
            Self::Dek => DEK_LAYER_LABEL,
            Self::Value(kind) => kind.value_layer_label(),
        }
    }
}

/// The identity of the row a value is sealed for (custody version 1). The
/// row stores every field, so its binding is rebuilt from the row alone.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SecretBinding {
    /// `integrations.secrets.deployment_id`.
    pub deployment: BindingId,
    /// `integrations.secrets.organization_id`.
    pub organization: BindingId,
    /// `integrations.secrets.connection_id`.
    pub connection: BindingId,
    /// `integrations.secrets.user_id`.
    pub user: BindingId,
    /// `integrations.secrets.provider`.
    pub provider: SecretProvider,
}

impl SecretBinding {
    /// The additional authenticated data of one layer, laid out as the
    /// module documentation states.
    pub fn aad(&self, layer: AadLayer) -> Vec<u8> {
        let provider = crate::model::WireEnum::wire(self.provider).as_bytes();
        let label = layer.label();
        let mut out = Vec::with_capacity(AAD_PREFIX.len() + 66 + provider.len() + label.len());
        out.extend_from_slice(AAD_PREFIX);
        out.push(AAD_SEPARATOR);
        for id in [
            self.deployment,
            self.organization,
            self.connection,
            self.user,
        ] {
            out.extend_from_slice(&id.0);
        }
        out.extend_from_slice(provider);
        out.push(AAD_SEPARATOR);
        out.extend_from_slice(label);
        out
    }

    /// The binding digest a row of `kind` stores: the SHA-256 of its value
    /// layer's additional authenticated data.
    pub fn digest(&self, kind: SecretKind) -> [u8; DIGEST_LEN] {
        Sha256::digest(self.aad(AadLayer::Value(kind))).into()
    }
}

/// The name a KEK is recorded under on every sealed row and verifier. It is
/// configured, never derived from the key's bytes, and it is not blank.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KekId(String);

impl KekId {
    /// Validate and wrap `id`: anything that is not blank.
    pub fn new(id: &str) -> Result<Self, GrammarError> {
        if id.trim().is_empty() {
            return Err(GrammarError { grammar: "KEK id" });
        }
        Ok(Self(id.to_owned()))
    }

    /// The id.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KekId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A credential value in the clear, between its producer and the vault or
/// between the vault and the one consumer its [`OpenScope`] names.
///
/// `Debug` prints [`REDACTED`], and there is no `Display`, `Serialize` or
/// `Clone`: [`SecretPlaintext::expose`] is the one way to the bytes, so every
/// call site is a review decision. Dropping it overwrites the bytes first.
/// That is best effort, as it is for every such wrapper: an earlier
/// reallocation of the buffer is not reached.
pub struct SecretPlaintext(Vec<u8>);

impl SecretPlaintext {
    /// Take ownership of `bytes`.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes in the clear.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The value's length, for a bound check. Never render it.
    pub fn byte_len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for SecretPlaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl Drop for SecretPlaintext {
    fn drop(&mut self) {
        self.0.fill(0);
        let _ = std::hint::black_box(&self.0);
    }
}

/// A sealed value: exactly the material columns of one
/// `integrations.secrets` row, plus its kind.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecret {
    /// `kind`.
    pub kind: SecretKind,
    /// `kek_id`: the KEK the DEK is wrapped under.
    pub kek_id: KekId,
    /// `dek_nonce`.
    pub dek_nonce: [u8; NONCE_LEN],
    /// `dek_wrapped`: the DEK under the KEK, bound to the DEK layer.
    pub dek_wrapped: Vec<u8>,
    /// `secret_nonce`.
    pub secret_nonce: [u8; NONCE_LEN],
    /// `ciphertext`: the value under the DEK, bound to the kind's layer.
    pub ciphertext: Vec<u8>,
    /// `aad_digest`: [`SecretBinding::digest`] of the row's binding.
    pub aad_digest: [u8; DIGEST_LEN],
}

impl SealedSecret {
    /// The row after a wipe: the material is gone, and the kind, the KEK id
    /// and the binding digest stay.
    pub fn into_wiped(self) -> WipedSecret {
        WipedSecret {
            kind: self.kind,
            kek_id: self.kek_id,
            aad_digest: self.aad_digest,
        }
    }
}

impl fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSecret")
            .field("kind", &self.kind)
            .field("kek_id", &self.kek_id)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// A wiped row: what stays when the four material columns are gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WipedSecret {
    /// `kind`.
    pub kind: SecretKind,
    /// `kek_id`, kept so the row still names the key it was under.
    pub kek_id: KekId,
    /// `aad_digest`, kept so the row still names the binding it was for.
    pub aad_digest: [u8; DIGEST_LEN],
}

/// Why the vault refused. Each refusal leaves the caller's row unchanged, and
/// none names a value or key bytes.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VaultRefusal {
    /// No vault is composed, or its randomness source refused.
    #[error("the vault is unavailable")]
    Unavailable,
    /// The sealed value or the rotation target names a KEK the vault does
    /// not hold.
    #[error("no configured KEK is named {kek}")]
    UnknownKek {
        /// The KEK named.
        kek: KekId,
    },
    /// The configured bytes of a KEK do not open its recorded verifier.
    #[error("the configured bytes of KEK {kek} do not open its recorded verifier")]
    KeyBytes {
        /// The KEK whose bytes disagree.
        kek: KekId,
    },
    /// The binding does not authenticate: the row was re-pointed at another
    /// identity or kind, or the KEK bytes are wrong.
    #[error("the sealed value's binding does not authenticate")]
    Binding,
    /// The value layer does not authenticate.
    #[error("the sealed value does not authenticate")]
    Integrity,
    /// The scope does not admit the kind ([`OpenScope::admits`]).
    #[error("{kind} does not leave custody for {scope}")]
    ScopeRefused {
        /// The sealed value's kind.
        kind: SecretKind,
        /// The scope asked for.
        scope: OpenScope,
    },
}

/// The envelope vault port.
///
/// An implementation keeps the module's rules: a fresh DEK and fresh nonces
/// per seal, both layers bound to the row's identity, the scope checked
/// before any key is used, and a rotation that never opens the value.
pub trait SecretVaultPort {
    /// Seal `plaintext`, of `kind`, for the row `binding` names, under the
    /// vault's active KEK.
    fn seal(
        &self,
        kind: SecretKind,
        binding: &SecretBinding,
        plaintext: &SecretPlaintext,
    ) -> Result<SealedSecret, VaultRefusal>;

    /// Open `sealed` for the row `binding` names, for `scope`.
    fn open(
        &self,
        binding: &SecretBinding,
        sealed: &SealedSecret,
        scope: OpenScope,
    ) -> Result<SecretPlaintext, VaultRefusal>;

    /// Move `sealed`'s DEK under the KEK `to` without opening the value.
    fn rotate_kek(
        &self,
        binding: &SecretBinding,
        sealed: &SealedSecret,
        to: &KekId,
    ) -> Result<SealedSecret, VaultRefusal>;

    /// Wipe `sealed`: no material survives it.
    fn wipe(&self, sealed: SealedSecret) -> WipedSecret {
        sealed.into_wiped()
    }
}

/// Where a KEK's bytes are: named, never inline.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KekSource {
    kind: KekSourceKind,
    name: String,
}

/// The two places a KEK's bytes may come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KekSourceKind {
    /// A systemd credential (`LoadCredential=` or `LoadCredentialEncrypted=`),
    /// read by the composing root from `$CREDENTIALS_DIRECTORY`.
    Credential,
    /// A named environment variable for the RC and development composition.
    /// A variable in a server's environment is inherited by every child unless
    /// removed. The team server takes its KEK from a systemd credential.
    /// BEY-8023 implements this fence: credential-only on the team server and
    /// removal of the variable before anything is spawned.
    Environment,
}

/// Why a [`KekSource`] was refused. The rendering never repeats the refused
/// text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KekSourceRefusal {
    /// The name is empty or blank.
    #[error("names nothing")]
    Blank,
    /// The text is shaped like key material: a KEK is configured by naming
    /// where its bytes are, never by its bytes.
    #[error("holds key material where a name belongs; name the credential or variable instead")]
    InlineKey,
    /// The text does not follow the name grammar of its kind.
    #[error("is not a valid name")]
    NotAName,
}

impl KekSource {
    /// A systemd credential id: a letter, digit or `_`, then letters, digits,
    /// `_`, `.` or `-`, at most [`KEK_SOURCE_NAME_MAX`] bytes.
    pub fn credential(id: &str) -> Result<Self, KekSourceRefusal> {
        Self::checked(KekSourceKind::Credential, id)
    }

    /// An environment variable name: a letter or `_`, then letters, digits or
    /// `_`, at most [`KEK_SOURCE_NAME_MAX`] bytes.
    pub fn environment(name: &str) -> Result<Self, KekSourceRefusal> {
        Self::checked(KekSourceKind::Environment, name)
    }

    /// Which kind of source this is.
    pub fn kind(&self) -> KekSourceKind {
        self.kind
    }

    /// The credential id or variable name.
    pub fn name(&self) -> &str {
        &self.name
    }

    fn checked(kind: KekSourceKind, text: &str) -> Result<Self, KekSourceRefusal> {
        if text.trim().is_empty() {
            return Err(KekSourceRefusal::Blank);
        }
        if is_kek_hex(text) {
            return Err(KekSourceRefusal::InlineKey);
        }
        let follows = match kind {
            KekSourceKind::Credential => is_credential_id(text),
            KekSourceKind::Environment => is_environment_name(text),
        };
        if !follows {
            return Err(KekSourceRefusal::NotAName);
        }
        Ok(Self {
            kind,
            name: text.to_owned(),
        })
    }
}

/// Whether `text`, trimmed, is [`KEK_HEX_LEN`] hexadecimal digits: the one
/// form a KEK's bytes take in configuration.
pub fn is_kek_hex(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.len() == KEK_HEX_LEN && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_environment_name(text: &str) -> bool {
    let mut bytes = text.bytes();
    let starts = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
    starts
        && text.len() <= KEK_SOURCE_NAME_MAX
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_credential_id(text: &str) -> bool {
    let mut bytes = text.bytes();
    let starts = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
    starts
        && text.len() <= KEK_SOURCE_NAME_MAX
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}
