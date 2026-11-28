//! The service-facing `lanes.web-module/1` manifest.
//!
//! This module mirrors the Lanes W1 manifest contract without depending on
//! `lanes-protocol`. The service validates the same semantic rules before it
//! mounts a module. Asset bytes, registered actions, and grants remain owned
//! by their respective authorities.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Serialize};

use crate::ident::{BoundedVec, Id, LIST_MAX, Name, TEXT_MAX_BYTES, Token};

/// The manifest kind, independent of any numbered document registry.
pub const WEB_MODULE_KIND: &str = "lanes.web-module/1";

/// Maximum number of assets in one module manifest.
pub const MODULE_ASSETS_MAX: usize = 256;
/// Maximum file size represented by a manifest asset record.
pub const MODULE_ASSET_BYTES_MAX: u64 = 9_007_199_254_740_991;

/// A relative asset path with the service contract's text bound.
pub type AssetPath = Token<TEXT_MAX_BYTES>;
/// A route declaration with the service contract's text bound.
pub type ModuleRoute = Token<TEXT_MAX_BYTES>;

/// One asset whose complete SHA-256 the shell verifies before activation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleAsset {
    /// Relative path below the module asset root.
    pub path: AssetPath,
    /// Exactly 64 lowercase hexadecimal digits, without a prefix.
    pub sha256: Name,
    /// Exact file size in bytes.
    #[serde(deserialize_with = "deserialize_asset_bytes")]
    pub bytes: u64,
}

/// The Workspace module's build manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebModuleManifest {
    /// [`WEB_MODULE_KIND`].
    pub kind: Name,
    /// A semantic version, including optional prerelease and build identifiers.
    pub version: Name,
    /// Entry script, named in `assets`.
    pub entry: AssetPath,
    /// Every asset and its complete digest.
    pub assets: BoundedVec<ModuleAsset, MODULE_ASSETS_MAX>,
    /// Optional layout reducer, named in `assets`; explicit null is refused.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub wasm: Option<AssetPath>,
    /// The Studio prefix ([`STUDIO_PREFIX`]), a named relay class
    /// ([`RELAY_CLASSES`]), or an exact control ActionId route.
    pub routes: BoundedVec<ModuleRoute, LIST_MAX>,
    /// Registry ActionIds called through the shell fetch bridge.
    pub action_ids: BoundedVec<Id, LIST_MAX>,
    /// Grant words checked against the principal at mount.
    pub capabilities: BoundedVec<Name, LIST_MAX>,
}

/// A typed failure from the manifest's semantic or structural contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebModuleFailure {
    /// The kind is not `lanes.web-module/1`.
    Kind,
    /// The version does not follow semantic version syntax.
    Version,
    /// An asset, entry, or WASM path is not safe and relative.
    AssetPath,
    /// Two assets name the same path.
    DuplicateAsset,
    /// A digest is not 64 lowercase hexadecimal digits.
    Sha256,
    /// The entry script is not in the asset list.
    EntryNotAsset,
    /// A present WASM path is not in the asset list.
    WasmNotAsset,
    /// A route does not belong to an allowed family.
    RouteFamily,
    /// An ActionId does not follow registry syntax.
    ActionId,
    /// A control route names an ActionId absent from `action_ids`.
    UndeclaredAction,
    /// A capability does not follow grant-word syntax.
    Capability,
}

/// The result of decoding and validating a module manifest.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// The bytes do not decode as a bounded manifest.
    #[error("manifest decode: {0}")]
    Decode(#[from] serde_json::Error),
    /// The decoded manifest violates a semantic rule.
    #[error("manifest invalid: {0}")]
    Invalid(#[from] WebModuleFailure),
}

fn deserialize_asset_bytes<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let bytes = u64::deserialize(deserializer)?;
    (bytes <= MODULE_ASSET_BYTES_MAX)
        .then_some(bytes)
        .ok_or_else(|| D::Error::custom(format!("asset bytes exceed {MODULE_ASSET_BYTES_MAX}")))
}

impl fmt::Display for WebModuleFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for WebModuleFailure {}

impl WebModuleFailure {
    /// Stable failure code for logs and parity reports.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Kind => "web_module.kind",
            Self::Version => "web_module.version",
            Self::AssetPath => "web_module.asset_path",
            Self::DuplicateAsset => "web_module.duplicate_asset",
            Self::Sha256 => "web_module.sha256",
            Self::EntryNotAsset => "web_module.entry_not_asset",
            Self::WasmNotAsset => "web_module.wasm_not_asset",
            Self::RouteFamily => "web_module.route_family",
            Self::ActionId => "web_module.action_id",
            Self::UndeclaredAction => "web_module.undeclared_action",
            Self::Capability => "web_module.capability",
        }
    }
}

/// The Studio route prefix a module may declare.
pub const STUDIO_PREFIX: &str = "/api/v1/studio/";

/// The named relay classes a module may declare in `routes`. A class names a
/// road the service serves and owns, so a manifest never names a service
/// path; the service maps each class to its own route and reads this list,
/// never a copy. `lane_directory` is the lane directory projection read by
/// the Workspace module (lanes-web's row 16, 21 November 2026: Lanes' content,
/// the service's route).
pub const RELAY_CLASSES: &[&str] = &["docs", "device", "rocket", "lane_directory"];

/// A path uses nonempty ASCII file-name segments, never `.` or `..`.
pub fn is_asset_path(text: &str) -> bool {
    text.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    })
}

fn word(text: &str) -> bool {
    text.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

/// Registry IDs use a root and one or more dotted words.
pub fn is_action_id(text: &str) -> bool {
    let mut parts = text.split('.');
    matches!(parts.next(), Some("action" | "command" | "workflow"))
        && parts.clone().next().is_some()
        && parts.all(word)
}

fn is_capability(text: &str) -> bool {
    text.contains(['.', ':']) && text.split(['.', ':']).all(word)
}

fn numeric(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

fn identifiers(text: &str, prerelease: bool) -> bool {
    text.split('.').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && (!prerelease || !part.bytes().all(|byte| byte.is_ascii_digit()) || numeric(part))
    })
}

fn is_version(text: &str) -> bool {
    let (version, build) = text
        .split_once('+')
        .map_or((text, None), |(value, build)| (value, Some(build)));
    if build.is_some_and(|value| !identifiers(value, false)) {
        return false;
    }
    let (core, prerelease) = version
        .split_once('-')
        .map_or((version, None), |(value, pre)| (value, Some(pre)));
    if prerelease.is_some_and(|value| !identifiers(value, true)) {
        return false;
    }
    let mut parts = core.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(major), Some(minor), Some(patch), None)
            if numeric(major) && numeric(minor) && numeric(patch)
    )
}

impl WebModuleManifest {
    /// Decode a bounded manifest and then apply its semantic rules.
    pub fn parse(bytes: &[u8]) -> Result<Self, ManifestError> {
        let manifest: Self = serde_json::from_slice(bytes).map_err(ManifestError::Decode)?;
        manifest.validate().map_err(ManifestError::Invalid)?;
        Ok(manifest)
    }

    /// Check semantics after strict bounded deserialization.
    pub fn validate(&self) -> Result<(), WebModuleFailure> {
        if self.kind.as_str() != WEB_MODULE_KIND {
            return Err(WebModuleFailure::Kind);
        }
        if !is_version(self.version.as_str()) {
            return Err(WebModuleFailure::Version);
        }
        let mut paths = BTreeSet::new();
        for asset in &self.assets {
            if !is_asset_path(asset.path.as_str()) {
                return Err(WebModuleFailure::AssetPath);
            }
            if !paths.insert(asset.path.as_str()) {
                return Err(WebModuleFailure::DuplicateAsset);
            }
            if asset.sha256.as_str().len() != 64
                || !asset
                    .sha256
                    .as_str()
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(WebModuleFailure::Sha256);
            }
        }
        if !is_asset_path(self.entry.as_str())
            || self
                .wasm
                .as_ref()
                .is_some_and(|path| !is_asset_path(path.as_str()))
        {
            return Err(WebModuleFailure::AssetPath);
        }
        if !paths.contains(self.entry.as_str()) {
            return Err(WebModuleFailure::EntryNotAsset);
        }
        if self
            .wasm
            .as_ref()
            .is_some_and(|path| !paths.contains(path.as_str()))
        {
            return Err(WebModuleFailure::WasmNotAsset);
        }
        if self.action_ids.iter().any(|id| !is_action_id(id.as_str())) {
            return Err(WebModuleFailure::ActionId);
        }
        for route in &self.routes {
            if let Some(action) = route.as_str().strip_prefix("/api/control/v1/") {
                if !is_action_id(action) {
                    return Err(WebModuleFailure::RouteFamily);
                }
                if !self.action_ids.iter().any(|id| id.as_str() == action) {
                    return Err(WebModuleFailure::UndeclaredAction);
                }
            } else if route.as_str() != STUDIO_PREFIX && !RELAY_CLASSES.contains(&route.as_str()) {
                return Err(WebModuleFailure::RouteFamily);
            }
        }
        if self
            .capabilities
            .iter()
            .any(|capability| !is_capability(capability.as_str()))
        {
            return Err(WebModuleFailure::Capability);
        }
        Ok(())
    }
}
