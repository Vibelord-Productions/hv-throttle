//! The `lanes.conversation-protocols/1` row of `rocket.app/1` (harness model
//! HC-3 item 3; PRD section 5B.12, "Transports and schema").
//!
//! Lanes lists each registered conversation protocol by id, version range,
//! owner, schema export, schema digest, message bound and page support. This
//! module builds Rocket!'s row as a value. The manifest file itself and its
//! registration are the Lanes registration lane's (Lanes ask L-1).

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::schema::{documents, render, values};
use super::{PROTOCOL_ID, PROTOCOL_VERSION};
use crate::ident::{Digest, Label, Name};

/// The protocol's owner in the registration.
pub const OWNER: &str = "rocket";

/// Where the schema export lives, relative to the repository root. The
/// harness model names `docs/contracts/lanes2/schema/conversation/<id>/`;
/// moving the export there is the Lanes registration lane's step.
pub const SCHEMA_EXPORT: &str = "crates/hv-contracts/schema/conversation/rocket.app/";

/// One row of `lanes.conversation-protocols/1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    /// The protocol id: `rocket.app`.
    pub id: Name,
    /// The lowest major version served.
    pub min: u32,
    /// The highest major version served.
    pub max: u32,
    /// The owning product: `rocket`.
    pub owner: Name,
    /// The schema export directory.
    pub schema_export: Label,
    /// The digest of the export ([`schema_digest`]).
    pub schema_digest: Digest,
    /// The message bound, as the caller negotiated it.
    pub max_message_bytes: u64,
    /// Whether the protocol serves item page reads.
    pub pages: bool,
}

/// The SHA-256 of the export: every document of [`documents`] in order,
/// then every value of [`values`] in order, each as its file name, a newline
/// and its rendered bytes, concatenated.
pub fn schema_digest() -> Digest {
    let mut hasher = Sha256::new();
    for (name, rendered) in documents().into_iter().chain(values()) {
        hasher.update(name.as_bytes());
        hasher.update(b"\n");
        hasher.update(render(&rendered).as_bytes());
    }
    let text = format!("sha256:{}", hex::encode(hasher.finalize()));
    match Digest::new(&text) {
        Ok(digest) => digest,
        Err(error) => unreachable!("a SHA-256 in lowercase hex is a payload digest: {error}"),
    }
}

/// Rocket!'s registration row for a message bound of `max_message_bytes`
/// (the caller's negotiated bound; this crate holds no copy of it).
pub fn registration(max_message_bytes: u64) -> Registration {
    let name = |text: &str| match Name::new(text) {
        Ok(name) => name,
        Err(error) => unreachable!("{text:?} is a valid name: {error}"),
    };
    let schema_export = match Label::new(SCHEMA_EXPORT) {
        Ok(label) => label,
        Err(error) => unreachable!("the export path is a valid label: {error}"),
    };
    Registration {
        id: name(PROTOCOL_ID),
        min: PROTOCOL_VERSION,
        max: PROTOCOL_VERSION,
        owner: name(OWNER),
        schema_export,
        schema_digest: schema_digest(),
        max_message_bytes,
        pages: true,
    }
}
