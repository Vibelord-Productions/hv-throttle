//! Pure GraphLake projector settings and activation builder.

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::fact::{AccessDomain, DomainScope};
use super::feed::wire;
use super::seal::EngineDeployment;
use super::vocab::Authority;
use crate::ident::{Id, Name, Revision};
use crate::ports::store::StoreId;

/// The settings document encoding.
pub const SETTINGS_ENCODING: &str = "hv.graph.projector-settings/1";
/// The journal path used by the supervised projector.
pub const DEFAULT_JOURNAL_PATH: &str = "state/graph/projector/journal.json";

/// A projector feed declaration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedSetting {
    /// The transport kind.
    pub kind: String,
    /// Optional transport address.
    #[serde(default)]
    pub address: Option<String>,
    /// Optional socket path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// One owner source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSetting {
    /// The source authority.
    pub authority: Authority,
    /// The owner store id.
    pub store_id: StoreId,
    /// The feed declaration.
    pub feed: FeedSetting,
}

impl SourceSetting {
    /// Resolve an owner-socket source path under `run/`.
    pub fn owner_socket_path(&self) -> Result<&str, String> {
        let Some(path) = self.feed.path.as_deref() else {
            return Err(format!(
                "store {}'s owner_socket feed names no path",
                self.store_id
            ));
        };
        wire::socket_path(Path::new(""), path)
            .map(|_| path)
            .map_err(|error| error.to_string())
    }
}

/// The graph store declaration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum StoreSetting {
    /// An in-memory store for tests.
    #[serde(rename = "mem")]
    Mem,
    /// The GraphLake engine.
    #[serde(rename = "graphlake")]
    GraphLake { base_url: String },
}

impl StoreSetting {
    /// The kind word.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Mem => "mem",
            Self::GraphLake { .. } => "graphlake",
        }
    }
}

/// Optional service bounds. The service owns their interpretation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundSettings {
    /// Facts per page.
    #[serde(default)]
    pub page_limit: Option<u32>,
    /// Tail pages per publication.
    #[serde(default)]
    pub max_tail_pages: Option<u32>,
    /// Snapshot pages per rebuild.
    #[serde(default)]
    pub max_snapshot_pages: Option<u32>,
    /// Publication bytes.
    #[serde(default)]
    pub max_publication_bytes: Option<u64>,
    /// Observation attempts.
    #[serde(default)]
    pub observe_attempts: Option<u32>,
    /// Staged facts.
    #[serde(default)]
    pub max_staged_facts: Option<u32>,
    /// Staged bytes.
    #[serde(default)]
    pub max_staged_bytes: Option<u64>,
    /// Initial backoff.
    #[serde(default)]
    pub backoff_initial_ms: Option<u64>,
    /// Maximum backoff.
    #[serde(default)]
    pub backoff_max_ms: Option<u64>,
}

/// The managed projector settings document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectorSettings {
    /// The document encoding.
    pub encoding: String,
    /// The activation writer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_by: Option<String>,
    /// The projector revision.
    #[serde(default)]
    pub projector_revision: Option<Name>,
    /// The engine deployment.
    pub deployment: EngineDeployment,
    /// The authorization revision.
    pub authorization_revision: Revision,
    /// The access domain.
    pub domain: AccessDomain,
    /// Owner sources.
    #[serde(default)]
    pub sources: Vec<SourceSetting>,
    /// Provider configuration is interpreted by the capability crate.
    #[serde(default)]
    pub providers: Option<Vec<serde_json::Value>>,
    /// The store declaration.
    #[serde(default)]
    pub store: Option<StoreSetting>,
    /// Service bounds.
    #[serde(default)]
    pub bounds: BoundSettings,
    /// The journal path.
    #[serde(default)]
    pub journal: Option<String>,
}

/// Parse a settings document and reject another encoding.
pub fn parse(bytes: &[u8]) -> Result<ProjectorSettings, serde_json::Error> {
    let settings: ProjectorSettings = serde_json::from_slice(bytes)?;
    if settings.encoding != SETTINGS_ENCODING {
        return Err(serde::de::Error::custom(format!(
            "encoding {:?} is not {:?}",
            settings.encoding, SETTINGS_ENCODING
        )));
    }
    Ok(settings)
}

/// Parse settings and require the installation's domain identity.
pub fn parse_for_installation(
    bytes: &[u8],
    installation_id: &str,
) -> Result<ProjectorSettings, String> {
    let settings = parse(bytes).map_err(|error| error.to_string())?;
    let expected = Id::new(installation_id).map_err(|error| error.to_string())?;
    if settings.domain
        != (AccessDomain {
            scope: DomainScope::Personal,
            id: expected,
        })
    {
        return Err("settings domain differs from the installation".to_owned());
    }
    Ok(settings)
}

fn service_id(installation_id: &str) -> Id {
    let mut text = installation_id
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>();
    if text.len() < 16 {
        text = Sha256::digest(installation_id.as_bytes())
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect();
    }
    Id::new(&format!("hv-{}", &text[..16])).expect("service id is bounded")
}

/// Build the activation document for the two v1 owner feeds.
pub fn projector_settings(
    base_url: impl Into<String>,
    deployment: EngineDeployment,
    installation_id: &str,
    written_by: impl Into<String>,
) -> ProjectorSettings {
    let install = Id::new(installation_id).expect("installation id is bounded");
    ProjectorSettings {
        encoding: SETTINGS_ENCODING.to_owned(),
        written_by: Some(written_by.into()),
        projector_revision: None,
        authorization_revision: Revision(1),
        domain: AccessDomain {
            scope: DomainScope::Personal,
            id: install,
        },
        deployment,
        sources: vec![
            SourceSetting {
                authority: Authority::Service,
                store_id: StoreId::new("control").expect("control store id"),
                feed: FeedSetting {
                    kind: "hv_agent_outbox".to_owned(),
                    address: None,
                    path: None,
                },
            },
            SourceSetting {
                authority: Authority::Reactor,
                store_id: StoreId::new("reactor-facts").expect("reactor store id"),
                feed: FeedSetting {
                    kind: "owner_socket".to_owned(),
                    address: None,
                    path: Some("run/reactor-facts.sock".to_owned()),
                },
            },
        ],
        providers: None,
        store: Some(StoreSetting::GraphLake {
            base_url: base_url.into(),
        }),
        bounds: BoundSettings::default(),
        journal: Some(DEFAULT_JOURNAL_PATH.to_owned()),
    }
}

/// Build the deployment identity for an installation.
pub fn deployment_for(
    installation_id: &str,
    engine_digest: crate::ident::Digest,
) -> EngineDeployment {
    EngineDeployment {
        service_id: service_id(installation_id),
        engine_digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ident::Digest;

    #[test]
    fn builder_round_trips_through_parse_byte_for_byte() {
        let settings = projector_settings(
            "http://127.0.0.1:7171",
            deployment_for(
                "installation:0123456789abcdef",
                Digest::new(&format!("sha256:{}", "0".repeat(64))).expect("digest"),
            ),
            "installation:0123456789abcdef",
            "generation-1",
        );
        let bytes = serde_json::to_vec(&settings).expect("encode");
        let parsed = parse(&bytes).expect("parse");
        assert_eq!(serde_json::to_vec(&parsed).expect("encode again"), bytes);
    }

    #[test]
    fn installation_domain_mismatch_is_refused() {
        let settings = projector_settings(
            "http://127.0.0.1:7171",
            deployment_for(
                "installation:0123456789abcdef",
                Digest::new(&format!("sha256:{}", "0".repeat(64))).expect("digest"),
            ),
            "installation:0123456789abcdef",
            "generation-1",
        );
        let bytes = serde_json::to_vec(&settings).expect("encode");
        let error = parse_for_installation(&bytes, "installation:fedcba9876543210")
            .expect_err("domain mismatch");
        assert!(
            error.contains("domain differs from the installation"),
            "{error}"
        );
    }
}
