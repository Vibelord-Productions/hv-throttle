//! Pure GraphLake projector settings and activation builder.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::fact::{AccessDomain, DomainScope};
use super::feed::wire;
use super::seal::EngineDeployment;
use super::vocab::{Authority, RecordFamily};
use crate::ident::{Id, Name, Revision};
use crate::ports::store::StoreId;

pub const SETTINGS_ENCODING: &str = "hv.graph.projector-settings/1";
pub const DEFAULT_JOURNAL_PATH: &str = "state/graph/projector/journal.json";
/// The Work store id, before and after cutover. Only its incarnation changes.
pub const WORK_STORE_ID: &str = "control-sqlite";

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SettingsError {
    #[error("the settings document is malformed: {0}")]
    Malformed(String),
    #[error("the settings document's encoding is {0:?}, not {expected:?}", expected = SETTINGS_ENCODING)]
    Encoding(String),
    #[error("{0}")]
    Feed(String),
    #[error("{0}")]
    Provider(String),
    #[error("installation id is invalid: {0}")]
    Installation(String),
    #[error("the settings document could not be encoded: {0}")]
    EncodingFailure(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    /// The installed hv-agent outbox. It has no path or address.
    HvAgentOutbox,
    /// A local owner socket under `run/`.
    OwnerSocket,
    /// An in-memory feed for tests and local use only.
    Mem,
}

impl FeedKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HvAgentOutbox => "hv_agent_outbox",
            Self::OwnerSocket => "owner_socket",
            Self::Mem => "mem",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedSetting {
    pub kind: FeedKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "rule")]
pub enum ProviderRule {
    OwnerShards { buckets: u16 },
    UtcDay,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSetting {
    pub store_id: StoreId,
    pub family: RecordFamily,
    pub rule: ProviderRule,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSetting {
    pub authority: Authority,
    pub store_id: StoreId,
    pub feed: FeedSetting,
}

impl SourceSetting {
    pub fn owner_socket_path(&self) -> Result<&str, String> {
        if self.feed.kind != FeedKind::OwnerSocket {
            return Err(format!(
                "store {}'s {:?} feed is not owner_socket",
                self.store_id, self.feed.kind
            ));
        }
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum StoreSetting {
    #[serde(rename = "mem")]
    Mem,
    #[serde(rename = "graphlake")]
    GraphLake { base_url: String },
}

impl StoreSetting {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Mem => "mem",
            Self::GraphLake { .. } => "graphlake",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tail_pages: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_snapshot_pages: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_publication_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observe_attempts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_staged_facts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_staged_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_initial_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_max_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectorSettings {
    pub encoding: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projector_revision: Option<Name>,
    pub deployment: EngineDeployment,
    pub authorization_revision: Revision,
    pub domain: AccessDomain,
    #[serde(default)]
    pub sources: Vec<SourceSetting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub providers: Option<Vec<ProviderSetting>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<StoreSetting>,
    #[serde(default)]
    pub bounds: BoundSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal: Option<String>,
}

fn check_feed(source: &SourceSetting) -> Result<(), SettingsError> {
    match source.feed.kind {
        FeedKind::OwnerSocket => source
            .owner_socket_path()
            .map(|_| ())
            .map_err(|error| SettingsError::Feed(format!("store {}: {error}", source.store_id))),
        FeedKind::HvAgentOutbox | FeedKind::Mem => {
            if source.feed.path.is_some() || source.feed.address.is_some() {
                return Err(SettingsError::Feed(format!(
                    "store {}'s {} feed takes no path or address",
                    source.store_id,
                    source.feed.kind.as_str()
                )));
            }
            Ok(())
        }
    }
}

pub fn parse(bytes: &[u8]) -> Result<ProjectorSettings, SettingsError> {
    let settings: ProjectorSettings = serde_json::from_slice(bytes)
        .map_err(|error| SettingsError::Malformed(error.to_string()))?;
    if settings.encoding != SETTINGS_ENCODING {
        return Err(SettingsError::Encoding(settings.encoding));
    }
    for source in &settings.sources {
        check_feed(source)?;
    }
    Ok(settings)
}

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

pub fn engine_service_id(installation_id: &str) -> Result<Id, SettingsError> {
    let hex = installation_id
        .strip_prefix("installation:")
        .ok_or_else(|| SettingsError::Installation("must start with installation:".to_owned()))?;
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(SettingsError::Installation(
            "must contain exactly 16 lowercase hexadecimal characters after installation:"
                .to_owned(),
        ));
    }
    Id::new(&format!("hv-{hex}")).map_err(|error| SettingsError::Installation(error.to_string()))
}

pub fn projector_settings(
    base_url: impl Into<String>,
    deployment: &EngineDeployment,
    installation_id: &str,
    written_by: impl Into<String>,
) -> Result<ProjectorSettings, SettingsError> {
    let install =
        Id::new(installation_id).map_err(|error| SettingsError::Installation(error.to_string()))?;
    let service_id = engine_service_id(installation_id)?;
    let mut deployment = deployment.clone();
    deployment.service_id = service_id;
    Ok(ProjectorSettings {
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
                store_id: StoreId::new(WORK_STORE_ID)
                    .map_err(|error| SettingsError::Malformed(error.to_string()))?,
                feed: FeedSetting {
                    kind: FeedKind::HvAgentOutbox,
                    address: None,
                    path: None,
                },
            },
            SourceSetting {
                authority: Authority::Reactor,
                store_id: StoreId::new("reactor-facts")
                    .map_err(|error| SettingsError::Malformed(error.to_string()))?,
                feed: FeedSetting {
                    kind: FeedKind::OwnerSocket,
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
    })
}

pub fn projector_settings_document(
    base_url: impl Into<String>,
    deployment: &EngineDeployment,
    installation_id: &str,
    written_by: impl Into<String>,
) -> Result<Vec<u8>, SettingsError> {
    let settings = projector_settings(base_url, deployment, installation_id, written_by)?;
    serde_json::to_vec(&settings).map_err(|error| SettingsError::EncodingFailure(error.to_string()))
}

pub fn deployment_for(
    installation_id: &str,
    engine_digest: crate::ident::Digest,
) -> Result<EngineDeployment, SettingsError> {
    Ok(EngineDeployment {
        service_id: engine_service_id(installation_id)?,
        engine_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ident::Digest;

    fn deployment() -> EngineDeployment {
        EngineDeployment {
            service_id: Id::new("hv-old").expect("service id"),
            engine_digest: Digest::new(&format!("sha256:{}", "0".repeat(64))).expect("digest"),
        }
    }

    #[test]
    fn builder_round_trips_through_parse_byte_for_byte() {
        let settings = projector_settings(
            "http://127.0.0.1:7171",
            &deployment(),
            "installation:0123456789abcdef",
            "generation-1",
        )
        .expect("settings");
        let bytes = serde_json::to_vec(&settings).expect("encode");
        let parsed = parse(&bytes).expect("parse");
        assert_eq!(serde_json::to_vec(&parsed).expect("encode again"), bytes);
    }

    #[test]
    fn an_unset_member_is_absent_never_null() {
        let settings = projector_settings(
            "http://127.0.0.1:7171",
            &deployment(),
            "installation:0123456789abcdef",
            "generation-1",
        )
        .expect("settings");
        let value: serde_json::Value = serde_json::to_value(settings).expect("value");
        for key in ["projector_revision", "providers"] {
            assert!(value.get(key).is_none(), "{key}: {value}");
        }
        assert!(value["bounds"].as_object().expect("bounds").is_empty());
    }

    #[test]
    fn installation_domain_mismatch_is_refused() {
        let bytes = projector_settings_document(
            "http://127.0.0.1:7171",
            &deployment(),
            "installation:0123456789abcdef",
            "generation-1",
        )
        .expect("document");
        let error = parse_for_installation(&bytes, "installation:fedcba9876543210")
            .expect_err("domain mismatch");
        assert!(
            error.contains("domain differs from the installation"),
            "{error}"
        );
    }

    #[test]
    fn an_out_of_bounds_installation_id_is_refused() {
        let error = projector_settings(
            "http://127.0.0.1:7171",
            &deployment(),
            "installation:bad",
            "generation-1",
        )
        .expect_err("invalid installation");
        assert!(error.to_string().contains("installation id is invalid"));
    }

    #[test]
    fn the_document_bytes_are_deterministic_and_parse_back() {
        let first = projector_settings_document(
            "http://127.0.0.1:7171",
            &deployment(),
            "installation:0123456789abcdef",
            "generation-1",
        )
        .expect("document");
        let second = projector_settings_document(
            "http://127.0.0.1:7171",
            &deployment(),
            "installation:0123456789abcdef",
            "generation-1",
        )
        .expect("document");
        assert_eq!(first, second);
        let parsed = parse(&first).expect("parse");
        let typed = projector_settings(
            "http://127.0.0.1:7171",
            &deployment(),
            "installation:0123456789abcdef",
            "generation-1",
        )
        .expect("settings");
        assert_eq!(parsed, typed);
    }

    #[test]
    fn the_engine_service_id_is_hv_plus_the_installation_hex() {
        assert_eq!(
            engine_service_id("installation:0123456789abcdef")
                .expect("service id")
                .as_str(),
            "hv-0123456789abcdef"
        );
        assert!(engine_service_id("installation:0123456789ABCDEf").is_err());
    }

    #[test]
    fn the_builder_names_the_work_store_control_sqlite() {
        let settings = projector_settings(
            "http://127.0.0.1:7171",
            &deployment(),
            "installation:0123456789abcdef",
            "generation-1",
        )
        .expect("settings");
        assert_eq!(settings.sources[0].store_id.as_str(), WORK_STORE_ID);
    }

    /// VIBE-3208: the document names a source only when this release serves
    /// its feed. Reactor's fact feed (`run/reactor-facts.sock`) is not built
    /// yet; a source nothing serves makes every idle projector cycle read
    /// `degraded` in a healthy home.
    #[test]
    fn the_builder_names_only_sources_this_release_serves() {
        let settings = projector_settings(
            "http://127.0.0.1:7171",
            &deployment(),
            "installation:0123456789abcdef",
            "generation-1",
        )
        .expect("settings");
        let sources: Vec<_> = settings
            .sources
            .iter()
            .map(|source| {
                (
                    source.authority,
                    source.store_id.as_str().to_owned(),
                    source.feed.kind,
                )
            })
            .collect();
        assert_eq!(
            sources,
            [(
                Authority::Service,
                WORK_STORE_ID.to_owned(),
                FeedKind::HvAgentOutbox
            )]
        );
        assert!(
            settings
                .sources
                .iter()
                .all(|source| source.feed.kind != FeedKind::OwnerSocket),
            "an owner-socket source is named before its socket is served"
        );
    }
}
