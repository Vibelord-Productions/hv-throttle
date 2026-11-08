//! Managed ZCode attachment for the native Z.ai pool (plan D14, amendments
//! I2 and N4).
//!
//! ZCode (desktop app and `zcode-cli`) reads one personal provider layer,
//! `${ZCODE_DATA_BASE_DIR:-$HOME}/.zcode/v2/provider_config.json`. Throttle
//! owns exactly one rule in it, identified by `providerId = "throttle-zai"`,
//! that points ZCode at the local Z.ai listener with the managed local client
//! token. Everything else in the file belongs to the operator or to ZCode and
//! survives every Throttle write verbatim, in its original order.
//!
//! Measured schema facts (zai-org/ZCode `provider-config-file-codec.ts`):
//!
//! - Every object is zod `.strict()`. One unknown key (for example a
//!   "managed by Throttle" marker) invalidates the whole file, and ZCode then
//!   runs with an empty personal layer. So this module writes no marker key;
//!   ownership is the reserved `providerId` alone.
//! - ZCode re-encodes the document in its canonical key order and rewrites
//!   the file when `JSON.stringify(parsed) !== JSON.stringify(canonical)`, so
//!   a Throttle write uses the same canonical order and the same
//!   `JSON.stringify(value, null, 2)` layout (2-space indent, no trailing
//!   newline). serde_json's `Map` is key-sorted in this crate (no
//!   `preserve_order` feature), so the module carries its own
//!   order-preserving [`Json`] value instead of enabling that feature for the
//!   whole build.
//! - ZCode serializes read-modify-write cycles under the directory lock
//!   `provider_config.json.lock`. Throttle does not take that lock: while it
//!   exists and is younger than [`LOCK_STALE_AFTER`], a Throttle write is
//!   skipped and the guardian retries on its next tick. A lock older than the
//!   bound is a crashed writer's residue and is ignored.
//!
//! Custody (bounded no-follow reads, receipted backups, same-directory temp
//! file plus rename at 0600) stays with [`crate::client_config`]; this module
//! only plans the postimage.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context as _, Result};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};

/// Reserved identity of Throttle's managed ZCode rule.
pub const MANAGED_ZCODE_PROVIDER_ID: &str = "throttle-zai";
/// Display name of the managed rule in ZCode's model picker.
pub const MANAGED_ZCODE_PROVIDER_NAME: &str = "Throttle Z.ai";
/// The models the managed rule exposes, in picker order. Their limits come
/// from ZCode's builtin rules, so no model rule is written.
pub const MANAGED_ZCODE_MODELS: [&str; 2] = ["glm-5.3", "glm-5.3-flash"];
/// The model a newly attached rule selects, when no selection exists.
pub const MANAGED_ZCODE_DEFAULT_MODEL: &str = "glm-5.3";
/// A ZCode lock directory older than this is a crashed writer's residue.
pub const LOCK_STALE_AFTER: Duration = Duration::from_secs(60);

const PROVIDER_CONFIG_FILE: &str = "provider_config.json";
const SCHEMA_VERSION: u64 = 1;

/// The desired managed state for one reconciliation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZcodeAttachment {
    /// A credential-backed Z.ai account exists. `false` asks for removal of
    /// the managed rule and its references.
    pub credential_backed: bool,
    pub port: u16,
    pub token: String,
}

impl ZcodeAttachment {
    pub fn base_url(&self) -> String {
        managed_zcode_base_url(self.port)
    }
}

pub fn managed_zcode_base_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

/// ZCode's personal provider file for `home`, read from the process
/// environment. See [`provider_config_path_with`].
pub fn provider_config_path(home: &Path) -> PathBuf {
    provider_config_path_with(home, |name| std::env::var(name).ok())
}

/// ZCode's personal provider file with an injected environment lookup.
/// `ZCODE_PERSONAL_PROVIDER_CONFIG_FILE` is honored only together with
/// `ZCODE_BUILTIN_PROVIDER_CONFIG_FILE` (plan D14). Otherwise the file is
/// `${ZCODE_DATA_BASE_DIR:-$HOME}/.zcode/v2/provider_config.json`. Blank
/// values count as unset, as ZCode trims them.
pub fn provider_config_path_with(home: &Path, lookup: impl Fn(&str) -> Option<String>) -> PathBuf {
    let set = |name: &str| {
        lookup(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    if let (Some(_), Some(personal)) = (
        set("ZCODE_BUILTIN_PROVIDER_CONFIG_FILE"),
        set("ZCODE_PERSONAL_PROVIDER_CONFIG_FILE"),
    ) {
        return PathBuf::from(personal);
    }
    set("ZCODE_DATA_BASE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.to_owned())
        .join(".zcode")
        .join("v2")
        .join(PROVIDER_CONFIG_FILE)
}

/// ZCode's lock directory for `path` (`<file>.lock`).
pub fn lock_dir(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    path.with_file_name(name)
}

/// Whether a live ZCode writer holds the lock: the lock directory exists and
/// its mtime is younger than [`LOCK_STALE_AFTER`] at `now`. A metadata error
/// other than absence counts as held (skip and retry is always safe).
pub fn lock_is_held(path: &Path, now: SystemTime) -> bool {
    match std::fs::symlink_metadata(lock_dir(path)) {
        Ok(metadata) => match metadata.modified() {
            Ok(modified) => now
                .duration_since(modified)
                .map(|age| age < LOCK_STALE_AFTER)
                // An mtime in the future is a fresh lock, not a stale one.
                .unwrap_or(true),
            Err(_) => true,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// Plan the postimage of ZCode's provider file for one reconciliation.
///
/// - `current = None` (absent file) creates a document only when
///   `attachment.credential_backed && create`.
/// - With a credential, `create = false` (the guardian posture) repairs an
///   existing managed rule only; a file without one is left alone.
/// - Without a credential, the managed rule, its `providerOrder` entry, and a
///   `defaultModelSelection` that points at it are removed. Nothing else.
///
/// Returns `None` when nothing changes. Unparseable JSON, a schema version
/// other than 1, or a non-object `config` refuses with a path-naming error:
/// a foreign or future layer is never clobbered.
pub fn plan_provider_config(
    path: &Path,
    current: Option<&[u8]>,
    attachment: &ZcodeAttachment,
    create: bool,
) -> Result<Option<Vec<u8>>> {
    let before = match current {
        None if attachment.credential_backed && create => None,
        None => return Ok(None),
        Some(bytes) => Some(parse_document(path, bytes)?),
    };
    let mut doc = before.clone().unwrap_or_else(fresh_document);
    let config = doc
        .get_mut("config")
        .expect("validated documents carry an object config");
    if attachment.credential_backed {
        let present = managed_rule_index(config).is_some();
        if !create && !present {
            return Ok(None);
        }
        upsert_managed_rule(path, config, attachment, !present)?;
    } else {
        remove_managed_references(config);
    }
    if before.as_ref() == Some(&doc) {
        return Ok(None);
    }
    canonicalize(&mut doc);
    Ok(Some(render(&doc)?))
}

/// Whether the document names the managed rule at all (the doctor's opt-in
/// marker). Unparseable text falls back to a substring probe, so a managed
/// file that ZCode can no longer read is still reported, and reported false.
pub fn managed_rule_present(text: &str) -> bool {
    match serde_json::from_str::<Json>(text) {
        Ok(doc) => doc
            .get("config")
            .is_some_and(|config| managed_rule_index(config).is_some()),
        Err(_) => text.contains(&format!("\"{MANAGED_ZCODE_PROVIDER_ID}\"")),
    }
}

/// The doctor's exactness check: the file parses, every layer on the path to
/// the managed rule carries only keys ZCode's strict schema accepts, and the
/// rule selects the Anthropic-messages API at `expected_url` with the
/// `expected_token` API key and the managed model list. A marker key, a
/// URL-only rule, a stale port, or a stale token all answer false.
pub fn attachment_matches(text: &str, expected_url: &str, expected_token: &str) -> bool {
    let Ok(doc) = serde_json::from_str::<Json>(text) else {
        return false;
    };
    let Some(config) = doc.get("config") else {
        return false;
    };
    if doc.get("schemaVersion").and_then(Json::as_u64) != Some(SCHEMA_VERSION)
        || !only_keys(&doc, &["schemaVersion", "config"])
        || !only_keys(
            config,
            &[
                "providerOrder",
                "providerConfigRules",
                "modelConfigRules",
                "defaultModelSelection",
            ],
        )
    {
        return false;
    }
    let Some(rule) = managed_rule_index(config).and_then(|index| {
        config
            .get("providerConfigRules")?
            .get("providerRules")?
            .as_array()?
            .get(index)
    }) else {
        return false;
    };
    let Some(provider) = rule.get("config") else {
        return false;
    };
    let access = provider.get("access");
    let api = provider.get("api");
    let models = Json::Array(
        MANAGED_ZCODE_MODELS
            .iter()
            .map(|model| Json::String((*model).to_owned()))
            .collect(),
    );
    only_keys(
        rule,
        &[
            "providerId",
            "templateId",
            "providerName",
            "enabled",
            "config",
        ],
    ) && only_keys(
        provider,
        &[
            "group",
            "logo",
            "access",
            "api",
            "personalModelIds",
            "modelOrder",
            "visibility",
        ],
    ) && access.is_some_and(|access| only_keys(access, &["type", "apiKey", "apiKeyManagementUrl"]))
        && api.is_some_and(|api| only_keys(api, &["type", "baseUrl", "headers"]))
        && provider.get("group").and_then(Json::as_str) == Some("standard-personal")
        && access.and_then(|a| a.get("type")).and_then(Json::as_str) == Some("api-key")
        && access.and_then(|a| a.get("apiKey")).and_then(Json::as_str) == Some(expected_token)
        && api.and_then(|a| a.get("type")).and_then(Json::as_str) == Some("anthropic-messages")
        && api.and_then(|a| a.get("baseUrl")).and_then(Json::as_str) == Some(expected_url)
        && provider.get("personalModelIds") == Some(&models)
}

fn only_keys(value: &Json, allowed: &[&str]) -> bool {
    value.as_object().is_some_and(|entries| {
        entries
            .iter()
            .all(|(key, _)| allowed.contains(&key.as_str()))
    })
}

fn parse_document(path: &Path, bytes: &[u8]) -> Result<Json> {
    let doc: Json = serde_json::from_slice(bytes).with_context(|| {
        format!(
            "cannot parse {} — fix (or move aside) the file, then re-run",
            path.display()
        )
    })?;
    if doc.as_object().is_none() {
        bail!(
            "{} does not contain a JSON object at the top level — fix (or move aside) the \
             file, then re-run",
            path.display()
        );
    }
    if doc.get("schemaVersion").and_then(Json::as_u64) != Some(SCHEMA_VERSION) {
        bail!(
            "{} is not a ZCode provider config with schemaVersion {SCHEMA_VERSION}; refusing \
             to edit it",
            path.display()
        );
    }
    if doc.get("config").and_then(Json::as_object).is_none() {
        bail!(
            "{}: `config` is not a JSON object — fix (or move aside) the file, then re-run",
            path.display()
        );
    }
    Ok(doc)
}

fn fresh_document() -> Json {
    Json::object([
        ("schemaVersion", Json::Number(SCHEMA_VERSION.into())),
        (
            "config",
            Json::object([
                ("providerOrder", Json::Array(Vec::new())),
                (
                    "providerConfigRules",
                    Json::object([("providerRules", Json::Array(Vec::new()))]),
                ),
                ("modelConfigRules", empty_model_config_rules()),
            ]),
        ),
    ])
}

fn empty_model_config_rules() -> Json {
    Json::object([
        ("providerModelRules", Json::Array(Vec::new())),
        ("manualProviderModelRules", Json::Array(Vec::new())),
    ])
}

fn is_managed_rule(rule: &Json) -> bool {
    rule.get("providerId").and_then(Json::as_str) == Some(MANAGED_ZCODE_PROVIDER_ID)
}

fn managed_rule_index(config: &Json) -> Option<usize> {
    config
        .get("providerConfigRules")?
        .get("providerRules")?
        .as_array()?
        .iter()
        .position(is_managed_rule)
}

/// The canonical managed rule. `enabled` and `visibility` are operator
/// choices made in ZCode's UI, so an existing rule's values carry over.
fn managed_rule(attachment: &ZcodeAttachment, previous: Option<&Json>) -> Json {
    let carried = |key: &str| previous.and_then(|rule| rule.get(key)).cloned();
    let carried_config = |key: &str| {
        previous
            .and_then(|rule| rule.get("config"))
            .and_then(|config| config.get(key))
            .cloned()
    };
    let models = || {
        Json::Array(
            MANAGED_ZCODE_MODELS
                .iter()
                .map(|model| Json::String((*model).to_owned()))
                .collect(),
        )
    };
    let mut provider = vec![
        (
            "group".to_owned(),
            Json::String("standard-personal".to_owned()),
        ),
        (
            "access".to_owned(),
            Json::object([
                ("type", Json::String("api-key".to_owned())),
                ("apiKey", Json::String(attachment.token.clone())),
            ]),
        ),
        (
            "api".to_owned(),
            Json::object([
                ("type", Json::String("anthropic-messages".to_owned())),
                ("baseUrl", Json::String(attachment.base_url())),
            ]),
        ),
        ("personalModelIds".to_owned(), models()),
        ("modelOrder".to_owned(), models()),
    ];
    if let Some(visibility) = carried_config("visibility") {
        provider.push(("visibility".to_owned(), visibility));
    }
    let mut rule = vec![
        (
            "providerId".to_owned(),
            Json::String(MANAGED_ZCODE_PROVIDER_ID.to_owned()),
        ),
        (
            "providerName".to_owned(),
            Json::String(MANAGED_ZCODE_PROVIDER_NAME.to_owned()),
        ),
    ];
    if let Some(enabled) = carried("enabled") {
        rule.push(("enabled".to_owned(), enabled));
    }
    rule.push(("config".to_owned(), Json::Object(provider)));
    Json::Object(rule)
}

fn object_member<'a>(
    path: &Path,
    parent: &'a mut Json,
    key: &str,
    default: impl FnOnce() -> Json,
) -> Result<&'a mut Json> {
    if parent.get(key).is_none() {
        parent.set(key, default());
    }
    let member = parent.get_mut(key).expect("member was just ensured");
    if member.as_object().is_none() {
        bail!(
            "{}: `{key}` is not a JSON object — fix (or move aside) the file, then re-run",
            path.display()
        );
    }
    Ok(member)
}

fn upsert_managed_rule(
    path: &Path,
    config: &mut Json,
    attachment: &ZcodeAttachment,
    inserting: bool,
) -> Result<()> {
    let rules_parent = object_member(path, config, "providerConfigRules", || {
        Json::object([("providerRules", Json::Array(Vec::new()))])
    })?;
    if rules_parent.get("providerRules").is_none() {
        rules_parent.set("providerRules", Json::Array(Vec::new()));
    }
    let Some(rules) = rules_parent
        .get_mut("providerRules")
        .and_then(Json::as_array_mut)
    else {
        bail!(
            "{}: `config.providerConfigRules.providerRules` is not a JSON array — fix (or move \
             aside) the file, then re-run",
            path.display()
        );
    };
    match rules.iter().position(is_managed_rule) {
        Some(index) => {
            let next = managed_rule(attachment, Some(&rules[index]));
            rules[index] = next;
            // providerId is unique in ZCode's schema: drop any duplicate of
            // the reserved id so the file stays loadable.
            let mut seen = false;
            rules.retain(|rule| {
                if !is_managed_rule(rule) {
                    return true;
                }
                let keep = !seen;
                seen = true;
                keep
            });
        }
        None => rules.push(managed_rule(attachment, None)),
    }

    let model_rules = object_member(path, config, "modelConfigRules", empty_model_config_rules)?;
    for key in ["providerModelRules", "manualProviderModelRules"] {
        if model_rules.get(key).is_none() {
            model_rules.set(key, Json::Array(Vec::new()));
        }
    }

    if inserting {
        if let Some(order) = config.get_mut("providerOrder").and_then(Json::as_array_mut) {
            if !order
                .iter()
                .any(|id| id.as_str() == Some(MANAGED_ZCODE_PROVIDER_ID))
            {
                order.push(Json::String(MANAGED_ZCODE_PROVIDER_ID.to_owned()));
            }
        }
        if config.get("defaultModelSelection").is_none() {
            config.set(
                "defaultModelSelection",
                Json::object([
                    (
                        "providerId",
                        Json::String(MANAGED_ZCODE_PROVIDER_ID.to_owned()),
                    ),
                    (
                        "modelId",
                        Json::String(MANAGED_ZCODE_DEFAULT_MODEL.to_owned()),
                    ),
                    (
                        "options",
                        Json::object([("reasoningLevel", Json::String("high".to_owned()))]),
                    ),
                ]),
            );
        }
    }
    Ok(())
}

fn remove_managed_references(config: &mut Json) {
    if let Some(rules) = config
        .get_mut("providerConfigRules")
        .and_then(|parent| parent.get_mut("providerRules"))
        .and_then(Json::as_array_mut)
    {
        rules.retain(|rule| !is_managed_rule(rule));
    }
    if let Some(order) = config.get_mut("providerOrder").and_then(Json::as_array_mut) {
        order.retain(|id| id.as_str() != Some(MANAGED_ZCODE_PROVIDER_ID));
    }
    if config
        .get("defaultModelSelection")
        .and_then(|selection| selection.get("providerId"))
        .and_then(Json::as_str)
        == Some(MANAGED_ZCODE_PROVIDER_ID)
    {
        config.remove("defaultModelSelection");
    }
}

/// Reorder the known keys of the outer layers into ZCode's canonical order.
/// Unknown keys keep their relative order after the known ones; rule bodies
/// are never reordered (the managed rule is built canonical, foreign rules
/// stay verbatim).
fn canonicalize(doc: &mut Json) {
    doc.reorder(&["schemaVersion", "config"]);
    if let Some(config) = doc.get_mut("config") {
        config.reorder(&[
            "providerOrder",
            "providerConfigRules",
            "modelConfigRules",
            "defaultModelSelection",
        ]);
        if let Some(rules) = config.get_mut("providerConfigRules") {
            rules.reorder(&["providerRules"]);
        }
    }
}

/// `JSON.stringify(value, null, 2)` layout: 2-space indent, no trailing
/// newline (ZCode's own writer).
fn render(doc: &Json) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(doc).context("encode ZCode provider config")
}

/// Order-preserving JSON value (see the module doc for why serde_json's
/// `Value` cannot be used here). Duplicate object keys keep the first
/// position and the last value, as `JSON.parse` does.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn object<const N: usize>(entries: [(&str, Json); N]) -> Self {
        Self::Object(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        self.as_object()?
            .iter()
            .find_map(|(name, value)| (name == key).then_some(value))
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Json> {
        match self {
            Self::Object(entries) => entries
                .iter_mut()
                .find_map(|(name, value)| (name == key).then_some(value)),
            _ => None,
        }
    }

    /// Replace the value in place, or append a new key at the end.
    fn set(&mut self, key: &str, value: Json) {
        if let Self::Object(entries) = self {
            match entries.iter_mut().find(|(name, _)| name == key) {
                Some(entry) => entry.1 = value,
                None => entries.push((key.to_owned(), value)),
            }
        }
    }

    fn remove(&mut self, key: &str) {
        if let Self::Object(entries) = self {
            entries.retain(|(name, _)| name != key);
        }
    }

    fn reorder(&mut self, order: &[&str]) {
        if let Self::Object(entries) = self {
            let rank = |key: &str| {
                order
                    .iter()
                    .position(|known| *known == key)
                    .unwrap_or(order.len())
            };
            // Stable: unknown keys (equal rank) keep their relative order.
            entries.sort_by_key(|(key, _)| rank(key));
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    fn as_array_mut(&mut self) -> Option<&mut Vec<Json>> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(number) => number.as_u64(),
            _ => None,
        }
    }
}

impl Serialize for Json {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Number(number) => number.serialize(serializer),
            Self::String(value) => serializer.serialize_str(value),
            Self::Array(values) => {
                let mut seq = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    seq.serialize_element(value)?;
                }
                seq.end()
            }
            Self::Object(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (key, value) in entries {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JsonVisitor;

        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = Json;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value")
            }

            fn visit_unit<E>(self) -> Result<Json, E> {
                Ok(Json::Null)
            }

            fn visit_none<E>(self) -> Result<Json, E> {
                Ok(Json::Null)
            }

            fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Json, D::Error> {
                Json::deserialize(deserializer)
            }

            fn visit_bool<E>(self, value: bool) -> Result<Json, E> {
                Ok(Json::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Json, E> {
                Ok(Json::Number(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Json, E> {
                Ok(Json::Number(value.into()))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Json, E> {
                serde_json::Number::from_f64(value)
                    .map(Json::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Json, E> {
                Ok(Json::String(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Json, E> {
                Ok(Json::String(value))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element()? {
                    values.push(value);
                }
                Ok(Json::Array(values))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
                let mut entries: Vec<(String, Json)> = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, Json>()? {
                    match entries.iter_mut().find(|(name, _)| *name == key) {
                        Some(entry) => entry.1 = value,
                        None => entries.push((key, value)),
                    }
                }
                Ok(Json::Object(entries))
            }
        }

        deserializer.deserialize_any(JsonVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "throttle_0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab";

    fn attach(port: u16) -> ZcodeAttachment {
        ZcodeAttachment {
            credential_backed: true,
            port,
            token: TOKEN.to_owned(),
        }
    }

    fn detach() -> ZcodeAttachment {
        ZcodeAttachment {
            credential_backed: false,
            port: 0,
            token: String::new(),
        }
    }

    fn path() -> PathBuf {
        PathBuf::from("/tmp/zcode-test/.zcode/v2/provider_config.json")
    }

    /// A ZCode-written file (2-space, canonical order, no trailing newline)
    /// carrying a foreign personal rule and an `account:*` rule.
    const FOREIGN: &str = r#"{
  "schemaVersion": 1,
  "config": {
    "providerOrder": [
      "account:zai",
      "my-proxy"
    ],
    "providerConfigRules": {
      "providerRules": [
        {
          "providerId": "account:zai",
          "enabled": true,
          "config": {
            "visibility": "visible"
          }
        },
        {
          "providerId": "my-proxy",
          "templateId": "custom",
          "providerName": "My Proxy",
          "enabled": false,
          "config": {
            "group": "standard-personal",
            "access": {
              "type": "api-key",
              "apiKey": "foreign-key"
            },
            "api": {
              "type": "openai-chat-completions",
              "baseUrl": "https://example.invalid/v1",
              "headers": {
                "z-header": "1",
                "a-header": "2"
              }
            },
            "personalModelIds": [
              "m-2",
              "m-1"
            ],
            "modelOrder": [
              "m-2",
              "m-1"
            ]
          }
        }
      ]
    },
    "modelConfigRules": {
      "providerModelRules": [
        {
          "providerId": "my-proxy",
          "modelId": "m-1",
          "config": {
            "zeta": 0.5,
            "alpha": 1
          }
        }
      ],
      "manualProviderModelRules": []
    },
    "defaultModelSelection": {
      "providerId": "my-proxy",
      "modelId": "m-1"
    }
  }
}"#;

    fn plan(current: Option<&str>, attachment: &ZcodeAttachment, create: bool) -> Option<String> {
        plan_provider_config(&path(), current.map(str::as_bytes), attachment, create)
            .unwrap()
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    fn parsed(text: &str) -> Json {
        serde_json::from_str(text).unwrap()
    }

    fn rules(doc: &Json) -> Vec<Json> {
        doc.get("config")
            .and_then(|c| c.get("providerConfigRules"))
            .and_then(|c| c.get("providerRules"))
            .and_then(Json::as_array)
            .unwrap()
            .to_vec()
    }

    #[test]
    fn create_writes_the_canonical_document_exactly() {
        let created = plan(None, &attach(8098), true).expect("creation planned");
        let expected = format!(
            r#"{{
  "schemaVersion": 1,
  "config": {{
    "providerOrder": [
      "throttle-zai"
    ],
    "providerConfigRules": {{
      "providerRules": [
        {{
          "providerId": "throttle-zai",
          "providerName": "Throttle Z.ai",
          "config": {{
            "group": "standard-personal",
            "access": {{
              "type": "api-key",
              "apiKey": "{TOKEN}"
            }},
            "api": {{
              "type": "anthropic-messages",
              "baseUrl": "http://127.0.0.1:8098"
            }},
            "personalModelIds": [
              "glm-5.3",
              "glm-5.3-flash"
            ],
            "modelOrder": [
              "glm-5.3",
              "glm-5.3-flash"
            ]
          }}
        }}
      ]
    }},
    "modelConfigRules": {{
      "providerModelRules": [],
      "manualProviderModelRules": []
    }},
    "defaultModelSelection": {{
      "providerId": "throttle-zai",
      "modelId": "glm-5.3",
      "options": {{
        "reasoningLevel": "high"
      }}
    }}
  }}
}}"#
        );
        assert_eq!(created, expected);
        assert!(attachment_matches(&created, "http://127.0.0.1:8098", TOKEN));
    }

    #[test]
    fn absent_file_is_created_only_by_explicit_setup_with_a_credential() {
        assert_eq!(
            plan(None, &attach(8098), false),
            None,
            "guardian never creates"
        );
        assert_eq!(plan(None, &detach(), true), None, "no credential, no file");
        assert_eq!(plan(None, &detach(), false), None);
    }

    #[test]
    fn merge_preserves_foreign_and_account_rules_verbatim() {
        let merged = plan(Some(FOREIGN), &attach(8098), true).expect("merge planned");
        let doc = parsed(&merged);
        let foreign = parsed(FOREIGN);
        let rules_after = rules(&doc);
        let rules_before = rules(&foreign);
        assert_eq!(rules_after.len(), 3);
        // Foreign rules keep their position, content, and key order (Json
        // equality is order-sensitive for objects).
        assert_eq!(rules_after[..2], rules_before[..]);
        assert_eq!(
            rules_after[2].get("providerId").and_then(Json::as_str),
            Some(MANAGED_ZCODE_PROVIDER_ID)
        );
        let config = doc.get("config").unwrap();
        let foreign_config = foreign.get("config").unwrap();
        assert_eq!(
            config.get("modelConfigRules"),
            foreign_config.get("modelConfigRules"),
            "model rules survive verbatim"
        );
        assert_eq!(
            config.get("defaultModelSelection"),
            foreign_config.get("defaultModelSelection"),
            "an existing selection is the operator's; it is never replaced"
        );
        assert_eq!(
            config.get("providerOrder"),
            Some(&Json::Array(vec![
                Json::String("account:zai".into()),
                Json::String("my-proxy".into()),
                Json::String(MANAGED_ZCODE_PROVIDER_ID.into()),
            ]))
        );
        // The foreign text itself survives byte-for-byte inside the output.
        assert!(merged.contains(
            r#"              "headers": {
                "z-header": "1",
                "a-header": "2"
              }"#
        ));
        assert!(merged.contains(r#""zeta": 0.5,"#));
        assert!(attachment_matches(&merged, "http://127.0.0.1:8098", TOKEN));
    }

    #[test]
    fn second_run_is_byte_identical_and_plans_nothing() {
        let first = plan(Some(FOREIGN), &attach(8098), true).unwrap();
        assert_eq!(plan(Some(&first), &attach(8098), true), None);
        assert_eq!(plan(Some(&first), &attach(8098), false), None);
        let created = plan(None, &attach(8098), true).unwrap();
        assert_eq!(plan(Some(&created), &attach(8098), true), None);
    }

    #[test]
    fn guardian_repairs_only_an_existing_managed_rule() {
        assert_eq!(
            plan(Some(FOREIGN), &attach(8098), false),
            None,
            "an unattached ZCode file is never adopted by the guardian"
        );
        let attached = plan(Some(FOREIGN), &attach(8098), true).unwrap();
        // Sabotage the managed rule: stale port and a URL-only access block.
        let sabotaged = attached
            .replace("http://127.0.0.1:8098", "http://127.0.0.1:9999")
            .replace(TOKEN, "stale-token");
        assert!(!attachment_matches(
            &sabotaged,
            "http://127.0.0.1:8098",
            TOKEN
        ));
        let repaired = plan(Some(&sabotaged), &attach(8098), false).expect("repair planned");
        assert_eq!(repaired, attached, "repair restores the exact managed rule");
    }

    #[test]
    fn repair_keeps_operator_enabled_and_visibility_choices() {
        let attached = plan(None, &attach(8098), true).unwrap();
        let mut doc = parsed(&attached);
        {
            let rule = doc
                .get_mut("config")
                .and_then(|c| c.get_mut("providerConfigRules"))
                .and_then(|c| c.get_mut("providerRules"))
                .and_then(Json::as_array_mut)
                .and_then(|rules| rules.get_mut(0))
                .unwrap();
            rule.set("enabled", Json::Bool(false));
            rule.get_mut("config")
                .unwrap()
                .set("visibility", Json::String("hidden".into()));
        }
        let edited = String::from_utf8(render(&doc).unwrap()).unwrap();
        // The appended `enabled` key lands in canonical position (before
        // `config`, where ZCode writes it); a canonical file then converges.
        let canonical = plan(Some(&edited), &attach(8098), false).expect("canonicalized");
        assert!(
            canonical.find("\"enabled\": false").unwrap()
                < canonical
                    .find("\"config\": {\n            \"group\"")
                    .unwrap()
        );
        assert_eq!(plan(Some(&canonical), &attach(8098), false), None);
        let moved = plan(Some(&canonical), &attach(18098), false).expect("port change repairs");
        assert!(moved.contains(r#""enabled": false"#));
        assert!(moved.contains(r#""visibility": "hidden""#));
        assert!(attachment_matches(&moved, "http://127.0.0.1:18098", TOKEN));
    }

    #[test]
    fn removal_drops_only_the_managed_rule_and_its_references() {
        let attached = plan(Some(FOREIGN), &attach(8098), true).unwrap();
        let removed = plan(Some(&attached), &detach(), false).expect("removal planned");
        assert_eq!(
            parsed(&removed),
            parsed(FOREIGN),
            "removal restores the foreign document exactly"
        );
        assert_eq!(plan(Some(&removed), &detach(), false), None);

        // A created file whose selection points at the managed rule loses
        // the rule, the order entry, and that selection, and nothing else.
        let created = plan(None, &attach(8098), true).unwrap();
        let emptied = plan(Some(&created), &detach(), true).unwrap();
        let doc = parsed(&emptied);
        let config = doc.get("config").unwrap();
        assert!(rules(&doc).is_empty());
        assert_eq!(config.get("providerOrder"), Some(&Json::Array(Vec::new())));
        assert!(config.get("defaultModelSelection").is_none());
        assert!(config.get("modelConfigRules").is_some());
        assert!(!managed_rule_present(&emptied));
    }

    #[test]
    fn refuses_foreign_or_future_layers() {
        for bad in [
            "not json",
            "[]",
            r#"{"schemaVersion":2,"config":{}}"#,
            r#"{"config":{}}"#,
            r#"{"schemaVersion":1,"config":[]}"#,
        ] {
            assert!(
                plan_provider_config(&path(), Some(bad.as_bytes()), &attach(8098), true).is_err(),
                "{bad}"
            );
        }
        let bad_rules =
            r#"{"schemaVersion":1,"config":{"providerConfigRules":{"providerRules":{}}}}"#;
        assert!(
            plan_provider_config(&path(), Some(bad_rules.as_bytes()), &attach(8098), true).is_err()
        );
    }

    #[test]
    fn missing_collections_are_added_and_known_keys_canonicalized() {
        let sparse = r#"{"config":{"defaultModelSelection":{"providerId":"x","modelId":"y"},"providerConfigRules":{"providerRules":[]}},"schemaVersion":1}"#;
        let written = plan(Some(sparse), &attach(8098), true).unwrap();
        let doc = parsed(&written);
        let keys = |value: &Json| -> Vec<String> {
            value
                .as_object()
                .unwrap()
                .iter()
                .map(|(key, _)| key.clone())
                .collect()
        };
        assert_eq!(keys(&doc), ["schemaVersion", "config"]);
        assert_eq!(
            keys(doc.get("config").unwrap()),
            [
                "providerConfigRules",
                "modelConfigRules",
                "defaultModelSelection"
            ],
            "no providerOrder is invented for an existing file"
        );
        assert_eq!(
            doc.get("config").unwrap().get("modelConfigRules"),
            Some(&empty_model_config_rules())
        );
    }

    #[test]
    fn duplicate_managed_rules_collapse_to_one() {
        let attached = plan(None, &attach(8098), true).unwrap();
        let mut doc = parsed(&attached);
        let rule = rules(&doc)[0].clone();
        doc.get_mut("config")
            .and_then(|c| c.get_mut("providerConfigRules"))
            .and_then(|c| c.get_mut("providerRules"))
            .and_then(Json::as_array_mut)
            .unwrap()
            .push(rule);
        let doubled = String::from_utf8(render(&doc).unwrap()).unwrap();
        let repaired = plan(Some(&doubled), &attach(8098), false).unwrap();
        assert_eq!(repaired, attached);
    }

    #[test]
    fn env_path_resolution_follows_zcode() {
        let home = Path::new("/home/op");
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        assert_eq!(
            provider_config_path_with(home, env(&[])),
            PathBuf::from("/home/op/.zcode/v2/provider_config.json")
        );
        assert_eq!(
            provider_config_path_with(home, env(&[("ZCODE_DATA_BASE_DIR", "/data/z")])),
            PathBuf::from("/data/z/.zcode/v2/provider_config.json")
        );
        assert_eq!(
            provider_config_path_with(home, env(&[("ZCODE_DATA_BASE_DIR", "  ")])),
            PathBuf::from("/home/op/.zcode/v2/provider_config.json"),
            "a blank base dir is unset"
        );
        assert_eq!(
            provider_config_path_with(
                home,
                env(&[("ZCODE_PERSONAL_PROVIDER_CONFIG_FILE", "/x/personal.json")])
            ),
            PathBuf::from("/home/op/.zcode/v2/provider_config.json"),
            "the personal override alone is not honored"
        );
        assert_eq!(
            provider_config_path_with(
                home,
                env(&[
                    ("ZCODE_PERSONAL_PROVIDER_CONFIG_FILE", "/x/personal.json"),
                    ("ZCODE_BUILTIN_PROVIDER_CONFIG_FILE", "/x/builtin.json"),
                    ("ZCODE_DATA_BASE_DIR", "/data/z"),
                ])
            ),
            PathBuf::from("/x/personal.json")
        );
        assert_eq!(
            lock_dir(Path::new("/a/provider_config.json")),
            PathBuf::from("/a/provider_config.json.lock")
        );
    }

    #[test]
    fn lock_is_held_only_while_fresh() {
        let dir = std::env::temp_dir().join(format!(
            "throttle-zcode-lock-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("provider_config.json");
        let now = SystemTime::now();
        assert!(!lock_is_held(&file, now), "no lock directory");
        std::fs::create_dir(lock_dir(&file)).unwrap();
        assert!(lock_is_held(&file, now), "fresh lock directory");
        assert!(
            !lock_is_held(&file, now + LOCK_STALE_AFTER + Duration::from_secs(1)),
            "a lock older than the bound is stale residue"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn doctor_exactness_detects_each_sabotage() {
        let url = "http://127.0.0.1:8098";
        let good = plan(Some(FOREIGN), &attach(8098), true).unwrap();
        assert!(managed_rule_present(&good));
        assert!(attachment_matches(&good, url, TOKEN));
        assert!(!managed_rule_present(FOREIGN));
        assert!(!attachment_matches(FOREIGN, url, TOKEN));
        let sabotages = [
            good.replace(TOKEN, "throttle_other"),
            good.replace(url, "http://127.0.0.1:8082"),
            good.replace("\"anthropic-messages\"", "\"openai-chat-completions\""),
            // A marker key invalidates the whole file under ZCode's strict schema.
            good.replace(
                "\"providerName\": \"Throttle Z.ai\",",
                "\"providerName\": \"Throttle Z.ai\",\n          \"managedBy\": \"throttle\",",
            ),
            good.replace(
                "\"schemaVersion\": 1,",
                "\"schemaVersion\": 1,\n  \"x\": 1,",
            ),
            good.replace(
                "\"type\": \"api-key\",\n              \"apiKey\"",
                "\"type\": \"api-key\",\n              \"note\": \"x\",\n              \"apiKey\"",
            ),
            good.replace("\"glm-5.3-flash\"", "\"glm-4\""),
            good[..good.len() - 2].to_owned(),
        ];
        for (index, sabotaged) in sabotages.iter().enumerate() {
            assert_ne!(sabotaged, &good, "sabotage {index} must change the text");
            assert!(
                !attachment_matches(sabotaged, url, TOKEN),
                "sabotage {index} must make the attachment inexact"
            );
            assert!(managed_rule_present(sabotaged), "sabotage {index}");
        }
    }
}
