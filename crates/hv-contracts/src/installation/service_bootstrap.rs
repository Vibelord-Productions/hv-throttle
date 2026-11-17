//! The service's bootstrap record, `hypervibe.service-bootstrap/1`
//! (`docs/architecture/hypervibe-service.md` section 2.4).
//!
//! Server setup writes the record once per home, at [`RELATIVE_PATH`] under
//! the machine folder. It is the one writer. Two programs read it:
//! `hv-service`, which serves from it, and `hv-inferenced migration`, which
//! reads the store block and the name of the migrator's credential and
//! nothing else. The record holds where the store is and the NAMES of the
//! credentials a process receives; it never holds a credential's value.
//!
//! This module states the document and nothing more: no file is opened here,
//! and no member is judged against what a build can serve. Which profile a
//! root serves, which route it composes and which TLS mode it accepts are
//! each reader's own rules, with each reader's own refusal sentences.
//!
//! # Two shapes, one document
//!
//! - [`TeamServerRecord`] is the document setup writes. It decodes and
//!   encodes. Every block a team server needs is required, so a value of
//!   this type is always a complete team-server record.
//! - [`Envelope`] is what a reader decodes first: any record of this
//!   schema's shape, a "Just me" record among them, so that a reader can
//!   refuse each case with a sentence of its own. It decodes only. Its
//!   `personal_installation` member is a presence marker ([`Present`]): the
//!   block's members are not read, and the envelope has no encoder, so a
//!   "Just me" record can never be written back as another document.
//!
//! # Strictness
//!
//! An unknown member refuses at every level of both shapes. `roles` and
//! `names` are maps, so their keys are data; [`KNOWN_CREDENTIALS`] lists the
//! logical names a record may map, and a reader checks them.
//!
//! # Bytes
//!
//! [`TeamServerRecord::encode`] writes two-space indented JSON with every
//! object's members in byte order of their names, then one newline. That is
//! the form setup has written since the record's first release, so the type
//! changes no stored byte. The members of the encodable types are declared
//! in that order for this reason; a member that does not apply is absent,
//! never `null`.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize};

use crate::ports::store::StoreId;

/// The schema of the record.
pub const SCHEMA: &str = "hypervibe.service-bootstrap/1";

/// Where the record is, relative to the machine folder (`$HYPER_HOME`).
pub const RELATIVE_PATH: &str = "state/hypervibe-service/bootstrap.json";

/// Bound on the record's size in bytes. A reader refuses a larger file
/// before it parses anything.
pub const MAX_BYTES: u64 = 64 * 1024;

/// The `deployment_profile` of a [`TeamServerRecord`].
pub const TEAM_SERVER_PROFILE: &str = "team-server";

/// The whole PostgreSQL connection URL of the server's login role.
pub const CREDENTIAL_DATABASE_APP: &str = "database.app";
/// The web OAuth client's secret for browser sign-in.
pub const CREDENTIAL_OIDC_WEB_CLIENT_SECRET: &str = "oidc.web_client_secret";
/// The Resend API key for invitation email.
pub const CREDENTIAL_EMAIL_RESEND_API_KEY: &str = "email.resend_api_key";
/// The migration owner's pgpass line. Only a setup or migration unit loads
/// this credential; a serving unit never does.
pub const CREDENTIAL_DATABASE_MIGRATOR: &str = "database.migrator";

/// Every logical credential name a record may map.
pub const KNOWN_CREDENTIALS: [&str; 8] = [
    CREDENTIAL_DATABASE_APP,
    "database.outbox",
    "database.usage_maint",
    "database.custody_maint",
    "vault.kek",
    CREDENTIAL_OIDC_WEB_CLIENT_SECRET,
    CREDENTIAL_EMAIL_RESEND_API_KEY,
    CREDENTIAL_DATABASE_MIGRATOR,
];

/// Whether `id` is a usable systemd credential id: 1 to 64 bytes of ASCII
/// letters, digits, `.`, `_` and `-`, not starting with `.`. Narrower than
/// systemd's own rule (no `/`), so an id is always a plain file name.
pub fn is_credential_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The store block: where the store is, never how to log in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreLocator {
    /// The CA bundle for `verify-full`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    /// Database name.
    pub database: String,
    /// Host name, address or socket directory.
    pub host: String,
    /// The configured store instance. It is distinct from the authority id
    /// and is absent in records written before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<StoreId>,
    /// The store's kind: `"postgres"` on a team server.
    pub kind: String,
    /// Port.
    pub port: u16,
    /// The group roles by use (`"app"`, `"migrator"` and the others).
    pub roles: BTreeMap<String, String>,
    /// The libpq `sslmode` the store is reached with.
    pub tls_mode: String,
}

/// The credentials block: where secret zero comes from, and the credential
/// id each logical name maps to. Never a value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    /// Logical name to credential id.
    pub names: BTreeMap<String, String>,
    /// The source: `"systemd"` on a team server.
    pub source: String,
}

impl Credentials {
    /// The credential id mapped to `logical`, if any.
    pub fn name(&self, logical: &str) -> Option<&str> {
        self.names.get(logical).map(String::as_str)
    }
}

/// The TLS block: where TLS terminates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// The certificate file of a listener that terminates TLS itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_file: Option<String>,
    /// The credential that holds such a listener's private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_credential: Option<String>,
    /// The source: `"proxy"` when a fronting proxy terminates TLS.
    pub source: String,
}

/// The team-server block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamServer {
    /// Where the service listens, a socket address.
    pub listen: String,
    /// The composition route.
    pub route: String,
}

/// The record of a team server: the document setup writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamServerRecord {
    /// The authority this server is.
    pub authority_id: String,
    /// The credential names.
    pub credentials: Credentials,
    /// [`TEAM_SERVER_PROFILE`].
    pub deployment_profile: String,
    /// [`SCHEMA`].
    pub schema: String,
    /// The store locator.
    pub store: StoreLocator,
    /// The team-server block.
    pub team_server: TeamServer,
    /// Where TLS terminates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<Tls>,
}

impl TeamServerRecord {
    /// Decode a team-server record. A record of another schema or another
    /// profile is refused, and so is one that carries a member this type
    /// does not name, a "Just me" block among them.
    pub fn decode(text: &str) -> Result<Self, RecordRefusal> {
        let record: Self = serde_json::from_str(text).map_err(unparsable)?;
        record.check()?;
        Ok(record)
    }

    /// The record's stored bytes (see the module text, "Bytes"). A record
    /// that names another schema or another profile is not a team-server
    /// record and is refused.
    pub fn encode(&self) -> Result<String, RecordRefusal> {
        self.check()?;
        let mut text = serde_json::to_string_pretty(self).map_err(unparsable)?;
        text.push('\n');
        Ok(text)
    }

    fn check(&self) -> Result<(), RecordRefusal> {
        if self.schema != SCHEMA {
            return Err(RecordRefusal::WrongSchema {
                found: self.schema.clone(),
            });
        }
        if self.deployment_profile != TEAM_SERVER_PROFILE {
            return Err(RecordRefusal::NotTeamServer {
                profile: self.deployment_profile.clone(),
            });
        }
        Ok(())
    }
}

/// A block that is present, whatever it holds. It decodes from any JSON
/// value but `null` (an optional member reads `null` as absent) and has no
/// encoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Present;

impl<'de> Deserialize<'de> for Present {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(deserializer).map(|_| Present)
    }
}

/// Any record of this schema's shape, as a reader decodes it first. Decode
/// only: see the module text.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// The schema the record names; [`decode`] has checked it.
    pub schema: String,
    /// The authority.
    pub authority_id: String,
    /// The deployment profile the record names.
    pub deployment_profile: String,
    /// The store block, when present.
    #[serde(default)]
    pub store: Option<StoreLocator>,
    /// The credentials block, when present.
    #[serde(default)]
    pub credentials: Option<Credentials>,
    /// The TLS block, when present.
    #[serde(default)]
    pub tls: Option<Tls>,
    /// The team-server block, when present.
    #[serde(default)]
    pub team_server: Option<TeamServer>,
    /// Whether the record carries the "Just me" block. Its members are not
    /// read.
    #[serde(default)]
    pub personal_installation: Option<Present>,
}

/// Decode any record of this schema's shape. The text must be JSON of the
/// shape (an unknown member is refused) and must name [`SCHEMA`]. Nothing
/// else is judged: the profile and every block are the reader's to check.
pub fn decode(text: &str) -> Result<Envelope, DecodeRefusal> {
    let envelope: Envelope =
        serde_json::from_str(text).map_err(|error| DecodeRefusal::Unparsable {
            detail: error.to_string(),
        })?;
    if envelope.schema != SCHEMA {
        return Err(DecodeRefusal::WrongSchema {
            found: envelope.schema,
        });
    }
    Ok(envelope)
}

fn unparsable(error: serde_json::Error) -> RecordRefusal {
    RecordRefusal::Unparsable {
        detail: error.to_string(),
    }
}

/// Why a text is not a record of this schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeRefusal {
    /// Not JSON of this schema's shape, an unknown member included.
    Unparsable {
        /// The parser's account: a position and a member name. The record
        /// holds names, never values, so it can repeat a line.
        detail: String,
    },
    /// Another schema.
    WrongSchema {
        /// The schema the record names.
        found: String,
    },
}

impl fmt::Display for DecodeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unparsable { detail } => {
                write!(f, "the record does not parse as {SCHEMA}: {detail}")
            }
            Self::WrongSchema { found } => {
                write!(f, "the record names schema {found:?}, not {SCHEMA:?}")
            }
        }
    }
}

impl std::error::Error for DecodeRefusal {}

/// Why a text or a value is not a team-server record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordRefusal {
    /// Not JSON of the team record's shape: an unknown member, a missing
    /// block or a "Just me" block included.
    Unparsable {
        /// The parser's account: a position and a member name.
        detail: String,
    },
    /// Another schema.
    WrongSchema {
        /// The schema the record names.
        found: String,
    },
    /// A record of another profile.
    NotTeamServer {
        /// The profile the record names.
        profile: String,
    },
}

impl fmt::Display for RecordRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unparsable { detail } => {
                write!(f, "the record does not parse as {SCHEMA}: {detail}")
            }
            Self::WrongSchema { found } => {
                write!(f, "the record names schema {found:?}, not {SCHEMA:?}")
            }
            Self::NotTeamServer { profile } => write!(
                f,
                "the record names profile {profile:?}, not {TEAM_SERVER_PROFILE:?}"
            ),
        }
    }
}

impl std::error::Error for RecordRefusal {}
