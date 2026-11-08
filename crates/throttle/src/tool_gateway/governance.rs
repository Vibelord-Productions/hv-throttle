//! Native workspace governance tools.
//!
//! Canonical JSON is the only mutation authority. Markdown ledgers are
//! deterministic projections for Git review and older tooling. Mutations lock
//! through the repository's common Git directory, reload after locking, check
//! the expected revision, and publish JSON before projections.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use super::governance_migration::{self, MigrationPlan, PreservedSource, SourceReceipt};
use super::protocol::{read_tool, write_tool, ToolDescriptor};
use super::registry::read_bounded_regular;

pub const GOVERNANCE_SCHEMA: &str = "throttle.governance";
pub const GOVERNANCE_VERSION: u32 = 2;
const MAX_GOVERNANCE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_COLLECTION_ITEMS: usize = 16_384;
const MAX_BULK_OPERATIONS: usize = 128;
static GOVERNANCE_PROCESS_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GovernanceDocument {
    pub schema: String,
    pub version: u32,
    pub revision: u64,
    pub updated_at_ms: u64,
    #[serde(default)]
    pub capabilities: BTreeMap<String, GovernanceRecord>,
    #[serde(default)]
    pub defects: BTreeMap<String, GovernanceRecord>,
    #[serde(default)]
    pub data_models: BTreeMap<String, GovernanceRecord>,
    #[serde(default)]
    pub migrations: Vec<MigrationReceipt>,
    #[serde(default)]
    pub idempotency: BTreeMap<String, IdempotencyReceipt>,
}

impl Default for GovernanceDocument {
    fn default() -> Self {
        Self {
            schema: GOVERNANCE_SCHEMA.to_owned(),
            version: GOVERNANCE_VERSION,
            revision: 0,
            updated_at_ms: 0,
            capabilities: BTreeMap::new(),
            defects: BTreeMap::new(),
            data_models: BTreeMap::new(),
            migrations: Vec::new(),
            idempotency: BTreeMap::new(),
        }
    }
}

impl GovernanceDocument {
    fn validate(&self) -> Result<()> {
        if self.schema != GOVERNANCE_SCHEMA || self.version != GOVERNANCE_VERSION {
            bail!("unsupported governance schema/version");
        }
        if self.capabilities.len() > MAX_COLLECTION_ITEMS
            || self.defects.len() > MAX_COLLECTION_ITEMS
            || self.data_models.len() > MAX_COLLECTION_ITEMS
            || self.migrations.len() > 256
            || self.idempotency.len() > MAX_COLLECTION_ITEMS
        {
            bail!("governance collection exceeds its bounded item count");
        }
        for (collection, rows) in [
            (Collection::Capabilities, &self.capabilities),
            (Collection::Defects, &self.defects),
            (Collection::DataModels, &self.data_models),
        ] {
            for (id, row) in rows {
                if id != &row.id || !collection.accepts_id(id) {
                    bail!("governance {collection:?} row key/id is invalid");
                }
                row.validate()?;
            }
        }
        for receipt in &self.migrations {
            receipt.validate()?;
        }
        Ok(())
    }

    fn rows(&self, collection: Collection) -> &BTreeMap<String, GovernanceRecord> {
        match collection {
            Collection::Capabilities => &self.capabilities,
            Collection::Defects => &self.defects,
            Collection::DataModels => &self.data_models,
        }
    }

    fn rows_mut(&mut self, collection: Collection) -> &mut BTreeMap<String, GovernanceRecord> {
        match collection {
            Collection::Capabilities => &mut self.capabilities,
            Collection::Defects => &mut self.defects,
            Collection::DataModels => &mut self.data_models,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GovernanceRecord {
    pub id: String,
    pub title: String,
    pub lifecycle: String,
    pub version: String,
    pub summary: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default)]
    pub consumers: BTreeSet<String>,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
    pub record_revision: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MigrationReceipt {
    pub adapter_id: String,
    pub adapter_version: u32,
    pub source_schema: String,
    pub source_files: Vec<SourceReceipt>,
    #[serde(default)]
    pub preserved_sources: Vec<PreservedSource>,
    pub source_commit: Option<String>,
    pub record_counts: BTreeMap<String, usize>,
    pub mapping_sha256: String,
    pub source_digest: String,
    pub preview_digest: String,
    pub output_digest: String,
    pub migrated_at_ms: u64,
}

impl MigrationReceipt {
    fn validate(&self) -> Result<()> {
        if self.adapter_id.is_empty()
            || self.adapter_id.len() > 128
            || self.adapter_version == 0
            || self.source_schema.is_empty()
            || self.source_schema.len() > 128
            || self.source_files.is_empty()
            || self.source_files.len() > 32
            || self.preserved_sources.len() > 8
        {
            bail!("governance migration receipt exceeds its contract bounds");
        }
        for digest in [
            &self.mapping_sha256,
            &self.source_digest,
            &self.preview_digest,
            &self.output_digest,
        ] {
            if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                bail!("governance migration receipt contains an invalid digest");
            }
        }
        for source in &self.source_files {
            validate_receipt_path(&source.path)?;
            validate_receipt_digest(&source.sha256)?;
            if source.bytes > MAX_GOVERNANCE_BYTES {
                bail!("governance migration source exceeds its byte bound");
            }
        }
        for source in &self.preserved_sources {
            validate_receipt_path(&source.path)?;
            validate_receipt_digest(&source.sha256)?;
            if source.media_type.is_empty() || source.media_type.len() > 128 {
                bail!("governance preserved source has an invalid media type");
            }
            let decoded =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &source.base64)
                    .context("decode governance preserved source")?;
            if u64::try_from(decoded.len()).unwrap_or(u64::MAX) > MAX_GOVERNANCE_BYTES
                || sha256(&decoded) != source.sha256
            {
                bail!("governance preserved source digest or byte bound is invalid");
            }
            let receipt = self
                .source_files
                .iter()
                .find(|receipt| receipt.path == source.path)
                .context("governance preserved source has no source-file receipt")?;
            if receipt.sha256 != source.sha256
                || receipt.bytes != u64::try_from(decoded.len()).unwrap_or(u64::MAX)
            {
                bail!("governance preserved/source receipt identity disagrees");
            }
        }
        Ok(())
    }
}

fn validate_receipt_digest(digest: &str) -> Result<()> {
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("governance migration receipt contains an invalid digest");
    }
    Ok(())
}

fn validate_receipt_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("governance migration receipt contains an unsafe source path");
    }
    Ok(())
}

impl GovernanceRecord {
    fn validate(&self) -> Result<()> {
        if self.title.trim().is_empty()
            || self.title.len() > 512
            || self.lifecycle.trim().is_empty()
            || self.lifecycle.len() > 64
            || self.version.trim().is_empty()
            || self.version.len() > 64
            || self.summary.len() > 16 * 1024
            || self.evidence.len() > 256
            || self.consumers.len() > 1_024
            || self.extensions.len() > 128
        {
            bail!(
                "governance record '{}' exceeds its contract bounds",
                self.id
            );
        }
        for key in self.extensions.keys() {
            if !key.contains('.') || key.len() > 128 {
                bail!("governance extension '{key}' must be a bounded namespaced key");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdempotencyReceipt {
    pub request_sha256: String,
    pub revision: u64,
    pub result: Value,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum Collection {
    #[default]
    Capabilities,
    Defects,
    DataModels,
}

impl Collection {
    pub(super) fn prefix(self) -> &'static str {
        match self {
            Self::Capabilities => "CAP-",
            Self::Defects => "DEF-",
            Self::DataModels => "DM-",
        }
    }

    pub(super) fn accepts_id(self, id: &str) -> bool {
        id.starts_with(self.prefix())
            && id.len() <= 128
            && id.bytes().all(|byte| {
                byte.is_ascii_uppercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            })
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Capabilities => "capabilities",
            Self::Defects => "defects",
            Self::DataModels => "dataModels",
        }
    }

    fn file_name(self) -> &'static str {
        match self {
            Self::Capabilities => "capability-ledger.md",
            Self::Defects => "defect-ledger.md",
            Self::DataModels => "master-datamodel.md",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MutationEnvelope {
    expected_revision: u64,
    idempotency_key: String,
    reason: String,
    #[serde(default)]
    evidence: Vec<String>,
}

impl MutationEnvelope {
    fn validate(&self) -> Result<()> {
        if !(16..=128).contains(&self.idempotency_key.len())
            || self.reason.trim().len() < 8
            || self.reason.len() > 4_096
            || self.evidence.is_empty()
            || self.evidence.len() > 128
        {
            bail!("governance mutation requires expected revision, a 16-128 byte idempotency key, reason, and bounded evidence");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PutRequest {
    #[serde(flatten)]
    envelope: MutationEnvelope,
    #[serde(skip_deserializing)]
    collection: Collection,
    record: GovernanceRecord,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TransitionRequest {
    #[serde(flatten)]
    envelope: MutationEnvelope,
    #[serde(skip_deserializing)]
    collection: Collection,
    id: String,
    #[serde(default)]
    lifecycle: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VersionRequest {
    #[serde(flatten)]
    envelope: MutationEnvelope,
    #[serde(skip_deserializing)]
    collection: Collection,
    id: String,
    version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConsumerRequest {
    #[serde(flatten)]
    envelope: MutationEnvelope,
    id: String,
    consumer: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", tag = "op")]
enum BulkOperation {
    Put {
        collection: Collection,
        record: GovernanceRecord,
    },
    Transition {
        collection: Collection,
        id: String,
        lifecycle: String,
    },
    BumpVersion {
        collection: Collection,
        id: String,
        version: String,
    },
    AddConsumer {
        id: String,
        consumer: String,
    },
    RemoveConsumer {
        id: String,
        consumer: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BulkRequest {
    #[serde(flatten)]
    envelope: MutationEnvelope,
    operations: Vec<BulkOperation>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MigrateRequest {
    #[serde(flatten)]
    envelope: MutationEnvelope,
    source_digest: String,
    preview_digest: String,
}

#[derive(Clone, Debug)]
pub struct GovernanceService {
    workspace_root: PathBuf,
    authority: String,
    actor: String,
}

impl GovernanceService {
    pub fn new(workspace_root: PathBuf, authority: &str, actor: &str) -> Result<Self> {
        if authority != "default" {
            bail!("governance team authority requires a signed attachment");
        }
        let workspace_root = workspace_root
            .canonicalize()
            .context("canonicalize governance workspace")?;
        if !workspace_root.is_dir() {
            bail!("governance workspace is not a directory");
        }
        Ok(Self {
            workspace_root,
            authority: authority.to_owned(),
            actor: actor.to_owned(),
        })
    }

    pub fn definitions() -> Vec<ToolDescriptor> {
        vec![
            read_tool("governance__summary", "Summarize canonical capability, defect, and data-model governance for this workspace.", json!({"type":"object","properties":{}})),
            read_tool("governance__schema", "Return the canonical governance JSON schema and mutation rules.", json!({"type":"object","properties":{}})),
            read_tool("governance__list", "List canonical governance records from one collection.", json!({"type":"object","properties":{"collection":{"type":"string","enum":["capabilities","defects","dataModels"]},"lifecycle":{"type":"string"}},"required":["collection"]})),
            read_tool("governance__get", "Read one canonical governance record by typed collection and ID.", json!({"type":"object","properties":{"collection":{"type":"string","enum":["capabilities","defects","dataModels"]},"id":{"type":"string"}},"required":["collection","id"]})),
            read_tool("governance__query", "Search canonical governance records after applying optional collection and lifecycle filters.", json!({"type":"object","properties":{"query":{"type":"string"},"collection":{"type":"string","enum":["capabilities","defects","dataModels"]},"lifecycle":{"type":"string"}},"required":["query"]})),
            read_tool("governance__validate", "Validate canonical governance JSON and deterministic Markdown projections without changing files.", json!({"type":"object","properties":{}})),
            read_tool("governance__diff", "Show projection drift from canonical governance JSON without changing files.", json!({"type":"object","properties":{}})),
            read_tool("governance__migration_plan", "Inspect legacy ledger inputs and return a digest-bound migration plan without changing files.", json!({"type":"object","properties":{}})),
            write_tool("governance__capability_create", "Create a typed capability with optimistic revision, idempotency, reason, and evidence.", put_schema("capabilities")),
            write_tool("governance__capability_update", "Replace a typed capability with optimistic revision, idempotency, reason, and evidence.", put_schema("capabilities")),
            write_tool("governance__capability_transition", "Transition a capability lifecycle with optimistic revision and evidence.", transition_schema("capabilities")),
            write_tool("governance__defect_create", "Create a typed defect with optimistic revision, idempotency, reason, and evidence.", put_schema("defects")),
            write_tool("governance__defect_update", "Replace a typed defect with optimistic revision, idempotency, reason, and evidence.", put_schema("defects")),
            write_tool("governance__defect_transition", "Transition a defect lifecycle with optimistic revision and evidence.", transition_schema("defects")),
            write_tool("governance__defect_close", "Close a defect while preserving its evidence and history.", close_schema("defects")),
            write_tool("governance__data_model_create", "Create a typed data-model record with optimistic revision and evidence.", put_schema("dataModels")),
            write_tool("governance__data_model_update", "Replace a typed data-model record with optimistic revision and evidence.", put_schema("dataModels")),
            write_tool("governance__data_model_bump", "Bump a governed data-model version with optimistic revision and evidence.", version_schema()),
            write_tool("governance__consumer_add", "Register a component or service as a data-model consumer.", consumer_schema()),
            write_tool("governance__consumer_remove", "Remove a data-model consumer with optimistic revision and evidence.", consumer_schema()),
            write_tool("governance__transaction", "Apply a bounded discriminated governance transaction atomically.", bulk_schema()),
            write_tool("governance__render", "Regenerate deterministic Markdown projections from canonical governance JSON.", mutation_envelope_schema()),
            write_tool("governance__migrate", "Import a digest-bound legacy ledger migration into canonical governance JSON.", migrate_schema()),
        ]
    }

    pub fn dispatch(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "governance__summary" => self.summary(),
            "governance__schema" => Ok(schema_contract()),
            "governance__list" => self.list(arguments),
            "governance__get" => self.get(arguments),
            "governance__query" => self.query(arguments),
            "governance__validate" => self.validate(),
            "governance__diff" => self.diff(),
            "governance__migration_plan" => self.migration_plan(),
            "governance__capability_create" => {
                let mut request: PutRequest = serde_json::from_value(arguments)?;
                request.collection = Collection::Capabilities;
                self.mutate(name, &request.envelope, &request, |document| {
                    put_record(
                        document,
                        request.collection,
                        request.record.clone(),
                        PutMode::Create,
                    )
                })
            }
            "governance__capability_update" => {
                let mut request: PutRequest = serde_json::from_value(arguments)?;
                request.collection = Collection::Capabilities;
                self.mutate(name, &request.envelope, &request, |document| {
                    put_record(
                        document,
                        request.collection,
                        request.record.clone(),
                        PutMode::Update,
                    )
                })
            }
            "governance__capability_transition" => {
                self.transition(arguments, Collection::Capabilities, None)
            }
            "governance__defect_create" => {
                let mut request: PutRequest = serde_json::from_value(arguments)?;
                request.collection = Collection::Defects;
                self.mutate(name, &request.envelope, &request, |document| {
                    put_record(
                        document,
                        request.collection,
                        request.record.clone(),
                        PutMode::Create,
                    )
                })
            }
            "governance__defect_update" => {
                let mut request: PutRequest = serde_json::from_value(arguments)?;
                request.collection = Collection::Defects;
                self.mutate(name, &request.envelope, &request, |document| {
                    put_record(
                        document,
                        request.collection,
                        request.record.clone(),
                        PutMode::Update,
                    )
                })
            }
            "governance__defect_transition" => {
                self.transition(arguments, Collection::Defects, None)
            }
            "governance__defect_close" => {
                self.transition(arguments, Collection::Defects, Some("closed"))
            }
            "governance__data_model_create" => {
                let mut request: PutRequest = serde_json::from_value(arguments)?;
                request.collection = Collection::DataModels;
                self.mutate(name, &request.envelope, &request, |document| {
                    put_record(
                        document,
                        request.collection,
                        request.record.clone(),
                        PutMode::Create,
                    )
                })
            }
            "governance__data_model_update" => {
                let mut request: PutRequest = serde_json::from_value(arguments)?;
                request.collection = Collection::DataModels;
                self.mutate(name, &request.envelope, &request, |document| {
                    put_record(
                        document,
                        request.collection,
                        request.record.clone(),
                        PutMode::Update,
                    )
                })
            }
            "governance__data_model_bump" => self.bump(arguments),
            "governance__consumer_add" => self.consumer(arguments, true),
            "governance__consumer_remove" => self.consumer(arguments, false),
            "governance__transaction" => self.bulk(arguments),
            "governance__render" => self.render(arguments),
            "governance__migrate" => self.migrate(arguments),
            _ => bail!("unknown native governance tool '{name}'"),
        }
    }

    fn canonical_path(&self) -> PathBuf {
        self.workspace_root
            .join("docs")
            .join("governance")
            .join("ledger.json")
    }

    fn load(&self) -> Result<GovernanceDocument> {
        let path = self.canonical_path();
        let Some(bytes) = read_bounded_regular(&path, MAX_GOVERNANCE_BYTES)? else {
            return Ok(GovernanceDocument::default());
        };
        let version = serde_json::from_slice::<Value>(&bytes)
            .with_context(|| format!("parse governance authority {}", path.display()))?
            .get("version")
            .and_then(Value::as_u64);
        if version == Some(1) {
            bail!(
                "governance authority {} is schema v1; export or remove it before an explicit empty-target v2 migration",
                path.display()
            );
        }
        let document: GovernanceDocument = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse governance authority {}", path.display()))?;
        document.validate()?;
        Ok(document)
    }

    fn summary(&self) -> Result<Value> {
        let document = self.load()?;
        Ok(json!({
            "schema":document.schema,
            "version":document.version,
            "revision":document.revision,
            "authority":self.authority,
            "actor":self.actor,
            "counts":{
                "capabilities":document.capabilities.len(),
                "defects":document.defects.len(),
                "dataModels":document.data_models.len(),
                "migrations":document.migrations.len(),
            },
            "digest":document_digest(&document)?,
            "migrationReceipts":document.migrations.iter().map(|receipt| json!({
                "adapterId":receipt.adapter_id,
                "sourceSchema":receipt.source_schema,
                "sourceDigest":receipt.source_digest,
                "previewDigest":receipt.preview_digest,
                "recordCounts":receipt.record_counts,
                "preservedSources":receipt.preserved_sources.iter().map(|source| json!({
                    "path":source.path,"sha256":source.sha256,"mediaType":source.media_type
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }))
    }

    fn list(&self, arguments: Value) -> Result<Value> {
        let collection = parse_collection(arguments.get("collection"))?;
        let lifecycle = arguments.get("lifecycle").and_then(Value::as_str);
        let document = self.load()?;
        let rows = document
            .rows(collection)
            .values()
            .filter(|row| lifecycle.is_none_or(|value| value == row.lifecycle))
            .cloned()
            .collect::<Vec<_>>();
        Ok(json!({"revision":document.revision,"records":rows}))
    }

    fn get(&self, arguments: Value) -> Result<Value> {
        let collection = parse_collection(arguments.get("collection"))?;
        let id = string_arg(&arguments, "id")?;
        let document = self.load()?;
        let row = document
            .rows(collection)
            .get(id)
            .with_context(|| format!("unknown governance record '{id}'"))?;
        Ok(json!({"revision":document.revision,"record":row}))
    }

    fn query(&self, arguments: Value) -> Result<Value> {
        let query = string_arg(&arguments, "query")?.to_ascii_lowercase();
        if query.is_empty() || query.len() > 512 {
            bail!("governance query is empty or oversized");
        }
        let selected = arguments
            .get("collection")
            .map(|value| parse_collection(Some(value)))
            .transpose()?;
        let lifecycle = arguments.get("lifecycle").and_then(Value::as_str);
        let document = self.load()?;
        let mut records = Vec::new();
        for collection in [
            Collection::Capabilities,
            Collection::Defects,
            Collection::DataModels,
        ] {
            if selected.is_some_and(|value| value != collection) {
                continue;
            }
            records.extend(document.rows(collection).values().filter(|row| {
                lifecycle.is_none_or(|value| value == row.lifecycle)
                    && format!("{} {} {}", row.id, row.title, row.summary)
                        .to_ascii_lowercase()
                        .contains(&query)
            }));
        }
        Ok(json!({"revision":document.revision,"records":records}))
    }

    fn validate(&self) -> Result<Value> {
        let document = self.load()?;
        document.validate()?;
        let drift = self.projection_drift(&document)?;
        Ok(json!({
            "ok":drift.is_empty(),
            "revision":document.revision,
            "projectionDrift":drift,
            "digest":document_digest(&document)?,
        }))
    }

    fn diff(&self) -> Result<Value> {
        let document = self.load()?;
        Ok(json!({
            "revision":document.revision,
            "projectionDrift":self.projection_drift(&document)?,
        }))
    }

    fn transition(
        &self,
        arguments: Value,
        collection: Collection,
        forced: Option<&str>,
    ) -> Result<Value> {
        let mut request: TransitionRequest = serde_json::from_value(arguments)?;
        request.collection = collection;
        if let Some(lifecycle) = forced {
            request.lifecycle = lifecycle.to_owned();
        }
        self.mutate(
            "governance transition",
            &request.envelope,
            &request,
            |document| {
                transition_record(
                    document,
                    request.collection,
                    &request.id,
                    &request.lifecycle,
                )
            },
        )
    }

    fn bump(&self, arguments: Value) -> Result<Value> {
        let mut request: VersionRequest = serde_json::from_value(arguments)?;
        request.collection = Collection::DataModels;
        self.mutate(
            "governance data-model bump",
            &request.envelope,
            &request,
            |document| bump_record(document, request.collection, &request.id, &request.version),
        )
    }

    fn consumer(&self, arguments: Value, add: bool) -> Result<Value> {
        let request: ConsumerRequest = serde_json::from_value(arguments)?;
        self.mutate(
            "governance consumer",
            &request.envelope,
            &request,
            |document| consumer_record(document, &request.id, &request.consumer, add),
        )
    }

    fn bulk(&self, arguments: Value) -> Result<Value> {
        let request: BulkRequest = serde_json::from_value(arguments)?;
        if request.operations.is_empty() || request.operations.len() > MAX_BULK_OPERATIONS {
            bail!("governance transaction has an invalid operation count");
        }
        self.mutate(
            "governance transaction",
            &request.envelope,
            &request,
            |document| {
                for operation in &request.operations {
                    apply_operation(document, operation)?;
                }
                Ok(json!({"applied":request.operations.len()}))
            },
        )
    }

    fn render(&self, arguments: Value) -> Result<Value> {
        let envelope: MutationEnvelope = serde_json::from_value(arguments)?;
        self.mutate("governance render", &envelope, &envelope, |_document| {
            Ok(json!({"rendered":true}))
        })
    }

    pub fn migration_plan(&self) -> Result<Value> {
        let plan = governance_migration::detect(&self.workspace_root)?.with_context(|| {
            "no supported legacy governance source was detected (Code has no canonical core ledger source)"
        })?;
        Ok(serde_json::to_value(plan)?)
    }

    fn migrate(&self, arguments: Value) -> Result<Value> {
        let request: MigrateRequest = serde_json::from_value(arguments)?;
        self.mutate(
            "governance migrate",
            &request.envelope,
            &request,
            |document| {
                let plan = governance_migration::detect(&self.workspace_root)?
                    .context("no supported legacy governance source was detected")?;
                if request.source_digest != plan.source_digest
                    || request.preview_digest != plan.preview_digest
                {
                    bail!("legacy governance sources changed after migration preview");
                }
                if document.revision != 0
                    || !document.capabilities.is_empty()
                    || !document.defects.is_empty()
                    || !document.data_models.is_empty()
                {
                    bail!("governance migration imports only into an empty canonical authority");
                }
                apply_migration(document, &plan)?;
                Ok(json!({
                    "imported":plan.records.len(),
                    "sourceDigest":request.source_digest,
                    "previewDigest":request.preview_digest,
                    "adapter":plan.adapter_id,
                }))
            },
        )
    }

    pub fn migrate_workspace(
        &self,
        source_digest: &str,
        preview_digest: &str,
        expected_revision: u64,
        idempotency_key: &str,
    ) -> Result<Value> {
        self.migrate(json!({
            "expectedRevision":expected_revision,
            "idempotencyKey":idempotency_key,
            "reason":"Apply the reviewed digest-bound workspace governance migration.",
            "evidence":["throttle tools governance plan"],
            "sourceDigest":source_digest,
            "previewDigest":preview_digest,
        }))
    }

    pub fn validate_workspace(&self) -> Result<Value> {
        self.validate()
    }

    pub fn restore_migration_sources(
        &self,
        source_digest: &str,
        expected_revision: u64,
    ) -> Result<Value> {
        let _process = GOVERNANCE_PROCESS_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _file = GovernanceLock::acquire(&self.workspace_root)?;
        let document = self.load()?;
        if document.revision != expected_revision {
            bail!(
                "stale governance revision: expected {}, current {}",
                expected_revision,
                document.revision
            );
        }
        let receipt = document
            .migrations
            .iter()
            .find(|receipt| receipt.source_digest == source_digest)
            .context("unknown governance migration source digest")?;
        receipt.validate()?;
        if receipt.preserved_sources.len() != receipt.source_files.len() {
            bail!("governance migration receipt lacks a byte-identical source backup");
        }

        let mut pending = Vec::<(PathBuf, Vec<u8>)>::new();
        let mut unchanged = 0usize;
        for source in &receipt.preserved_sources {
            let bytes =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &source.base64)
                    .context("decode governance preserved source")?;
            if sha256(&bytes) != source.sha256 {
                bail!("governance migration source backup digest changed");
            }
            let path = checked_restore_path(&self.workspace_root, &source.path)?;
            match read_bounded_regular(&path, MAX_GOVERNANCE_BYTES)? {
                Some(current) if sha256(&current) == source.sha256 => unchanged += 1,
                Some(_) => bail!(
                    "governance source restore refuses to overwrite later edits at {}",
                    source.path.display()
                ),
                None => pending.push((source.path.clone(), bytes)),
            }
        }
        let mut restored = 0usize;
        for (relative, bytes) in &pending {
            let path = prepare_restore_path(&self.workspace_root, relative)?;
            if atomic_create_missing(&path, bytes)? {
                restored += 1;
            } else {
                unchanged += 1;
            }
        }
        Ok(json!({
            "restored":restored,
            "unchanged":unchanged,
            "sourceDigest":source_digest,
            "revision":document.revision,
        }))
    }

    fn mutate<T: Serialize>(
        &self,
        operation: &str,
        envelope: &MutationEnvelope,
        request: &T,
        apply: impl FnOnce(&mut GovernanceDocument) -> Result<Value>,
    ) -> Result<Value> {
        envelope.validate()?;
        let request_sha256 = sha256(&serde_json::to_vec(request)?);
        let _process = GOVERNANCE_PROCESS_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _file = GovernanceLock::acquire(&self.workspace_root)?;
        let mut document = self.load()?;
        if let Some(receipt) = document.idempotency.get(&envelope.idempotency_key) {
            if receipt.request_sha256 != request_sha256 {
                bail!("governance idempotency key was already used for different bytes");
            }
            return Ok(receipt.result.clone());
        }
        if document.revision != envelope.expected_revision {
            bail!(
                "stale governance revision: expected {}, current {}",
                envelope.expected_revision,
                document.revision
            );
        }
        let result = apply(&mut document)?;
        document.revision = document
            .revision
            .checked_add(1)
            .context("governance revision exhausted")?;
        document.updated_at_ms = crate::state::now_ms_pub();
        let output = json!({
            "operation":operation,
            "revision":document.revision,
            "authority":self.authority,
            "actor":self.actor,
            "reason":envelope.reason,
            "evidence":envelope.evidence,
            "result":result,
        });
        document.idempotency.insert(
            envelope.idempotency_key.clone(),
            IdempotencyReceipt {
                request_sha256,
                revision: document.revision,
                result: output.clone(),
            },
        );
        document.validate()?;
        self.publish(&document)?;
        Ok(output)
    }

    fn publish(&self, document: &GovernanceDocument) -> Result<()> {
        let canonical = serde_json::to_vec_pretty(document)?;
        if u64::try_from(canonical.len()).unwrap_or(u64::MAX) > MAX_GOVERNANCE_BYTES {
            bail!("governance authority exceeds its byte bound");
        }
        atomic_replace(&self.canonical_path(), &canonical)?;
        for collection in [
            Collection::Capabilities,
            Collection::Defects,
            Collection::DataModels,
        ] {
            atomic_replace(
                &self
                    .workspace_root
                    .join("docs")
                    .join(collection.file_name()),
                render_projection(document, collection).as_bytes(),
            )?;
        }
        Ok(())
    }

    fn projection_drift(&self, document: &GovernanceDocument) -> Result<Vec<Value>> {
        let mut drift = Vec::new();
        for collection in [
            Collection::Capabilities,
            Collection::Defects,
            Collection::DataModels,
        ] {
            let expected = render_projection(document, collection);
            let path = self
                .workspace_root
                .join("docs")
                .join(collection.file_name());
            let actual = read_bounded_regular(&path, MAX_GOVERNANCE_BYTES)?.unwrap_or_default();
            if actual != expected.as_bytes() {
                drift.push(json!({
                    "path":path.strip_prefix(&self.workspace_root).unwrap_or(&path),
                    "expectedSha256":sha256(expected.as_bytes()),
                    "actualSha256":sha256(&actual),
                }));
            }
        }
        Ok(drift)
    }
}

fn apply_migration(document: &mut GovernanceDocument, plan: &MigrationPlan) -> Result<()> {
    if !plan.collisions.is_empty() {
        bail!(
            "governance migration refuses stable-ID collisions: {}",
            plan.collisions.join("; ")
        );
    }
    let mut counts = BTreeMap::<String, usize>::new();
    for candidate in &plan.records {
        let collection = candidate.collection;
        let id = candidate.record.id.clone();
        if document
            .rows_mut(collection)
            .insert(id.clone(), candidate.record.clone())
            .is_some()
        {
            bail!("governance migration collision at canonical id '{id}'");
        }
        *counts.entry(collection.label().to_owned()).or_default() += 1;
    }
    document.migrations.push(MigrationReceipt {
        adapter_id: plan.adapter_id.clone(),
        adapter_version: plan.adapter_version,
        source_schema: plan.source_schema.clone(),
        source_files: plan.sources.clone(),
        preserved_sources: plan.preserved_sources.clone(),
        source_commit: plan.source_commit.clone(),
        record_counts: counts,
        mapping_sha256: plan.mapping_sha256.clone(),
        source_digest: plan.source_digest.clone(),
        preview_digest: plan.preview_digest.clone(),
        output_digest: plan.output_digest.clone(),
        migrated_at_ms: crate::state::now_ms_pub(),
    });
    Ok(())
}

fn put_record(
    document: &mut GovernanceDocument,
    collection: Collection,
    mut record: GovernanceRecord,
    mode: PutMode,
) -> Result<Value> {
    if !collection.accepts_id(&record.id) {
        bail!("record id '{}' does not match its collection", record.id);
    }
    let prior = document.rows(collection).get(&record.id);
    match (mode, prior.is_some()) {
        (PutMode::Create, true) => bail!("governance record '{}' already exists", record.id),
        (PutMode::Update, false) => bail!("governance record '{}' does not exist", record.id),
        _ => {}
    }
    record.record_revision = prior.map_or(1, |row| row.record_revision.saturating_add(1));
    record.validate()?;
    let id = record.id.clone();
    let previous = document.rows_mut(collection).insert(id.clone(), record);
    Ok(json!({"id":id,"created":previous.is_none()}))
}

#[derive(Clone, Copy)]
enum PutMode {
    Create,
    Update,
    Upsert,
}

fn transition_record(
    document: &mut GovernanceDocument,
    collection: Collection,
    id: &str,
    lifecycle: &str,
) -> Result<Value> {
    if lifecycle.trim().is_empty() || lifecycle.len() > 64 {
        bail!("governance lifecycle is empty or oversized");
    }
    let row = document
        .rows_mut(collection)
        .get_mut(id)
        .with_context(|| format!("unknown governance record '{id}'"))?;
    let before = std::mem::replace(&mut row.lifecycle, lifecycle.to_owned());
    row.record_revision = row.record_revision.saturating_add(1);
    Ok(json!({"id":id,"before":before,"after":lifecycle}))
}

fn bump_record(
    document: &mut GovernanceDocument,
    collection: Collection,
    id: &str,
    version: &str,
) -> Result<Value> {
    if version.trim().is_empty() || version.len() > 64 {
        bail!("governance version is empty or oversized");
    }
    let row = document
        .rows_mut(collection)
        .get_mut(id)
        .with_context(|| format!("unknown governance record '{id}'"))?;
    let before = std::mem::replace(&mut row.version, version.to_owned());
    row.record_revision = row.record_revision.saturating_add(1);
    Ok(json!({"id":id,"before":before,"after":version}))
}

fn consumer_record(
    document: &mut GovernanceDocument,
    id: &str,
    consumer: &str,
    add: bool,
) -> Result<Value> {
    if consumer.trim().is_empty() || consumer.len() > 512 {
        bail!("data-model consumer is empty or oversized");
    }
    let row = document
        .data_models
        .get_mut(id)
        .with_context(|| format!("unknown data-model record '{id}'"))?;
    let changed = if add {
        row.consumers.insert(consumer.to_owned())
    } else {
        row.consumers.remove(consumer)
    };
    row.record_revision = row.record_revision.saturating_add(u64::from(changed));
    Ok(json!({"id":id,"consumer":consumer,"changed":changed}))
}

fn apply_operation(document: &mut GovernanceDocument, operation: &BulkOperation) -> Result<()> {
    match operation {
        BulkOperation::Put { collection, record } => {
            put_record(document, *collection, record.clone(), PutMode::Upsert)?;
        }
        BulkOperation::Transition {
            collection,
            id,
            lifecycle,
        } => {
            transition_record(document, *collection, id, lifecycle)?;
        }
        BulkOperation::BumpVersion {
            collection,
            id,
            version,
        } => {
            bump_record(document, *collection, id, version)?;
        }
        BulkOperation::AddConsumer { id, consumer } => {
            consumer_record(document, id, consumer, true)?;
        }
        BulkOperation::RemoveConsumer { id, consumer } => {
            consumer_record(document, id, consumer, false)?;
        }
    }
    Ok(())
}

fn render_projection(document: &GovernanceDocument, collection: Collection) -> String {
    let mut output = format!(
        "<!-- Generated by Throttle from docs/governance/ledger.json revision {}. Do not edit by hand. -->\n\n",
        document.revision
    );
    output.push_str(match collection {
        Collection::Capabilities => "# Capability ledger\n\n",
        Collection::Defects => "# Defect ledger\n\n",
        Collection::DataModels => "# Master data model\n\n",
    });
    output.push_str("| ID | Title | Lifecycle | Version | Summary | Evidence | Consumers |\n");
    output.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");
    for row in document.rows(collection).values() {
        output.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            escape_cell(&row.id),
            escape_cell(&row.title),
            escape_cell(&row.lifecycle),
            escape_cell(&row.version),
            escape_cell(&row.summary),
            escape_cell(&row.evidence.join("; ")),
            escape_cell(&row.consumers.iter().cloned().collect::<Vec<_>>().join("; ")),
        ));
    }
    output
}

fn escape_cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn parse_collection(value: Option<&Value>) -> Result<Collection> {
    match value.and_then(Value::as_str) {
        Some("capabilities") => Ok(Collection::Capabilities),
        Some("defects") => Ok(Collection::Defects),
        Some("dataModels") => Ok(Collection::DataModels),
        _ => bail!("collection must be capabilities, defects, or dataModels"),
    }
}

fn string_arg<'a>(arguments: &'a Value, name: &str) -> Result<&'a str> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string argument '{name}'"))
}

fn mutation_envelope_schema() -> Value {
    json!({
        "type":"object",
        "properties":{
            "expectedRevision":{"type":"integer","minimum":0},
            "idempotencyKey":{"type":"string","minLength":16,"maxLength":128},
            "reason":{"type":"string","minLength":8,"maxLength":4096},
            "evidence":{"type":"array","minItems":1,"maxItems":128,"items":{"type":"string"}}
        },
        "required":["expectedRevision","idempotencyKey","reason","evidence"],
        "additionalProperties":false
    })
}

fn put_schema(_collection: &str) -> Value {
    let mut schema = mutation_envelope_schema();
    schema["properties"]["record"] = record_schema();
    schema["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("record"));
    schema
}

fn transition_schema(_collection: &str) -> Value {
    let mut schema = mutation_envelope_schema();
    schema["properties"]["id"] = json!({"type":"string"});
    schema["properties"]["lifecycle"] = json!({"type":"string"});
    schema["required"]
        .as_array_mut()
        .unwrap()
        .extend([json!("id"), json!("lifecycle")]);
    schema
}

fn close_schema(_collection: &str) -> Value {
    let mut schema = mutation_envelope_schema();
    schema["properties"]["id"] = json!({"type":"string"});
    schema["required"].as_array_mut().unwrap().push(json!("id"));
    schema
}

fn version_schema() -> Value {
    let mut schema = mutation_envelope_schema();
    schema["properties"]["id"] = json!({"type":"string"});
    schema["properties"]["version"] = json!({"type":"string"});
    schema["required"]
        .as_array_mut()
        .unwrap()
        .extend([json!("id"), json!("version")]);
    schema
}

fn consumer_schema() -> Value {
    let mut schema = mutation_envelope_schema();
    schema["properties"]["id"] = json!({"type":"string"});
    schema["properties"]["consumer"] = json!({"type":"string"});
    schema["required"]
        .as_array_mut()
        .unwrap()
        .extend([json!("id"), json!("consumer")]);
    schema
}

fn bulk_schema() -> Value {
    let mut schema = mutation_envelope_schema();
    schema["properties"]["operations"] = json!({"type":"array","minItems":1,"maxItems":MAX_BULK_OPERATIONS,"items":{"type":"object","required":["op"]}});
    schema["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("operations"));
    schema
}

fn migrate_schema() -> Value {
    let mut schema = mutation_envelope_schema();
    schema["properties"]["sourceDigest"] = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    schema["properties"]["previewDigest"] = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    schema["required"]
        .as_array_mut()
        .unwrap()
        .extend([json!("sourceDigest"), json!("previewDigest")]);
    schema
}

fn record_schema() -> Value {
    json!({
        "type":"object",
        "properties":{
            "id":{"type":"string"},"title":{"type":"string"},"lifecycle":{"type":"string"},
            "version":{"type":"string"},"summary":{"type":"string"},
            "evidence":{"type":"array","items":{"type":"string"}},
            "consumers":{"type":"array","items":{"type":"string"}},
            "extensions":{"type":"object"},"recordRevision":{"type":"integer","minimum":0}
        },
        "required":["id","title","lifecycle","version","summary","recordRevision"],
        "additionalProperties":false
    })
}

fn schema_contract() -> Value {
    json!({
        "schema":GOVERNANCE_SCHEMA,"version":GOVERNANCE_VERSION,
        "collections":["capabilities","defects","dataModels"],
        "canonical":"docs/governance/ledger.json",
        "projections":["docs/capability-ledger.md","docs/defect-ledger.md","docs/master-datamodel.md"],
        "mutation":"expectedRevision + idempotencyKey + reason + evidence; no generic patch or delete",
        "extensions":"namespaced keys only",
        "migration":"digest-bound source adapter + preview digest; empty canonical target only",
    })
}

fn document_digest(document: &GovernanceDocument) -> Result<String> {
    Ok(sha256(&serde_json::to_vec(document)?))
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

struct GovernanceLock {
    #[cfg(unix)]
    file: File,
}

impl GovernanceLock {
    fn acquire(workspace_root: &Path) -> Result<Self> {
        let common = git_common_dir(workspace_root)?;
        // Identity-derived, not a literal: this lock lives inside the
        // WORKSPACE's git directory, which two co-tenant products would
        // otherwise share — an RC candidate governing the same repository
        // would contend on production's lock file (Phase 0.4).
        let directory = common.join(throttle_base::product::PRODUCTION_IDENTITY.app_name);
        std::fs::create_dir_all(&directory)?;
        let path = directory.join("governance.lock");
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&path)?;
            if !file.metadata()?.is_file() {
                bail!("governance lock is not a regular file");
            }
            loop {
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error).context("lock governance authority");
                }
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Ok(Self {})
        }
    }
}

#[cfg(unix)]
impl Drop for GovernanceLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn git_common_dir(workspace_root: &Path) -> Result<PathBuf> {
    let mut command = throttle_base::ordinary_child_command("git");
    command
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .current_dir(workspace_root);
    let output = command
        .output()
        .context("resolve Git common directory for governance lock")?;
    if !output.status.success() {
        bail!("governance mutations require a Git workspace");
    }
    let path = String::from_utf8(output.stdout)?;
    Ok(PathBuf::from(path.trim()))
}

fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let temp = parent.join(format!(
        ".{}.{}.pending",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("governance"),
        uuid::Uuid::new_v4()
    ));
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn checked_restore_path(workspace_root: &Path, relative: &Path) -> Result<PathBuf> {
    validate_receipt_path(relative)?;
    let mut ancestor = workspace_root.to_path_buf();
    let mut missing = false;
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            let std::path::Component::Normal(component) = component else {
                bail!("governance migration receipt contains an unsafe source path");
            };
            ancestor.push(component);
            if missing {
                continue;
            }
            match std::fs::symlink_metadata(&ancestor) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
                Ok(_) => bail!(
                    "governance source restore ancestor {} is not a real directory",
                    ancestor.display()
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => missing = true,
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(workspace_root.join(relative))
}

fn prepare_restore_path(workspace_root: &Path, relative: &Path) -> Result<PathBuf> {
    validate_receipt_path(relative)?;
    let mut ancestor = workspace_root.to_path_buf();
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            let std::path::Component::Normal(component) = component else {
                bail!("governance migration receipt contains an unsafe source path");
            };
            ancestor.push(component);
            match std::fs::symlink_metadata(&ancestor) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
                Ok(_) => bail!(
                    "governance source restore ancestor {} is not a real directory",
                    ancestor.display()
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    match std::fs::create_dir(&ancestor) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(error.into()),
                    }
                    let metadata = std::fs::symlink_metadata(&ancestor)?;
                    if !metadata.is_dir() || metadata.file_type().is_symlink() {
                        bail!(
                            "governance source restore ancestor {} is not a real directory",
                            ancestor.display()
                        );
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(workspace_root.join(relative))
}

/// Publishes a fully durable file only when the leaf is still absent.
///
/// The hard-link publication is atomic and refuses an intervening leaf write;
/// callers separately validate every workspace ancestor immediately before
/// entering this function.
fn atomic_create_missing(path: &Path, bytes: &[u8]) -> Result<bool> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp = parent.join(format!(
        ".{}.{}.restore-pending",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("governance-source"),
        uuid::Uuid::new_v4()
    ));
    let result = (|| -> Result<bool> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);

        match std::fs::hard_link(&temp, path) {
            Ok(()) => {
                std::fs::remove_file(&temp)?;
                #[cfg(unix)]
                File::open(parent)?.sync_all()?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let current = read_bounded_regular(path, MAX_GOVERNANCE_BYTES)?
                    .context("governance restore target appeared but is not readable")?;
                if current == bytes {
                    std::fs::remove_file(&temp)?;
                    Ok(false)
                } else {
                    bail!(
                        "governance source restore refuses an intervening write at {}",
                        path.display()
                    )
                }
            }
            Err(error) => Err(error.into()),
        }
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace() -> PathBuf {
        let root = std::env::temp_dir().join(format!("governance-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("docs")).unwrap();
        let status = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(status.success());
        root
    }

    fn envelope(revision: u64, key: &str) -> MutationEnvelope {
        MutationEnvelope {
            expected_revision: revision,
            idempotency_key: key.to_owned(),
            reason: "Prove the governance mutation contract.".to_owned(),
            evidence: vec!["tests/governance".to_owned()],
        }
    }

    #[test]
    fn optimistic_revision_and_idempotency_fail_closed() {
        let root = workspace();
        let service = GovernanceService::new(root.clone(), "default", "test").unwrap();
        let request = PutRequest {
            envelope: envelope(0, "governance-test-key-0001"),
            collection: Collection::Capabilities,
            record: GovernanceRecord {
                id: "CAP-001".to_owned(),
                title: "Test capability".to_owned(),
                lifecycle: "planned".to_owned(),
                version: "1".to_owned(),
                summary: "A test record.".to_owned(),
                evidence: Vec::new(),
                consumers: BTreeSet::new(),
                extensions: BTreeMap::new(),
                record_revision: 0,
            },
        };
        let first = service
            .mutate("test", &request.envelope, &request, |document| {
                put_record(
                    document,
                    request.collection,
                    request.record.clone(),
                    PutMode::Create,
                )
            })
            .unwrap();
        let replay = service
            .mutate("test", &request.envelope, &request, |_| {
                bail!("must replay")
            })
            .unwrap();
        assert_eq!(first, replay);
        let mut stale = request;
        stale.envelope.idempotency_key = "governance-test-key-0002".to_owned();
        assert!(service
            .mutate("test", &stale.envelope, &stale, |_| Ok(json!({})))
            .is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn create_update_and_close_surfaces_are_distinct() {
        let root = workspace();
        let service = GovernanceService::new(root.clone(), "default", "test").unwrap();
        let record = GovernanceRecord {
            id: "CAP-002".to_owned(),
            title: "Separate operations".to_owned(),
            lifecycle: "planned".to_owned(),
            version: "1".to_owned(),
            summary: "Creation and replacement are intentionally distinct.".to_owned(),
            evidence: vec!["tests/governance".to_owned()],
            consumers: BTreeSet::new(),
            extensions: BTreeMap::new(),
            record_revision: 0,
        };
        let update_missing = json!({
            "expectedRevision":0,
            "idempotencyKey":"governance-update-missing-0001",
            "reason":"Prove update cannot create a record.",
            "evidence":["tests/governance"],
            "record":record,
        });
        assert!(service
            .dispatch("governance__capability_update", update_missing)
            .is_err());
        let create = json!({
            "expectedRevision":0,
            "idempotencyKey":"governance-create-record-0001",
            "reason":"Create the record through the typed tool.",
            "evidence":["tests/governance"],
            "record":record,
        });
        service
            .dispatch("governance__capability_create", create.clone())
            .unwrap();
        let duplicate = json!({
            "expectedRevision":1,
            "idempotencyKey":"governance-create-record-0002",
            "reason":"Prove create cannot replace a record.",
            "evidence":["tests/governance"],
            "record":record,
        });
        assert!(service
            .dispatch("governance__capability_create", duplicate)
            .is_err());

        let close = GovernanceService::definitions()
            .into_iter()
            .find(|tool| tool.name == "governance__defect_close")
            .unwrap();
        assert!(!close.input_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field == "lifecycle" || field == "collection"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn projections_are_recoverable_from_json_and_drift_is_visible() {
        let root = workspace();
        let service = GovernanceService::new(root.clone(), "default", "test").unwrap();
        let document = GovernanceDocument::default();
        service.publish(&document).unwrap();
        assert!(service.projection_drift(&document).unwrap().is_empty());
        std::fs::write(root.join("docs/capability-ledger.md"), "sabotage").unwrap();
        assert_eq!(service.projection_drift(&document).unwrap().len(), 1);
        service.publish(&document).unwrap();
        assert!(service.projection_drift(&document).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn markdown_migration_is_digest_bound_empty_only_lossless_and_idempotent() {
        let root = workspace();
        std::fs::write(
            root.join("docs/capability-ledger.md"),
            "| Summary | ID | Capability | Operational | Version | Extra |\n| --- | --- | --- | --- | --- | --- |\n| Proof summary | cap.alpha | Alpha capability | available | 2 | keep-me |\n",
        )
        .unwrap();
        let service = GovernanceService::new(root.clone(), "default", "test").unwrap();
        let plan = service.migration_plan().unwrap();
        assert_eq!(plan["adapterId"], "markdown-ledgers/v1");
        assert_eq!(plan["records"][0]["record"]["title"], "Alpha capability");
        assert_eq!(
            plan["records"][0]["record"]["extensions"]["throttle.migration.source/v2"]["payload"]
                ["Extra"],
            "keep-me"
        );
        let source = plan["sourceDigest"].as_str().unwrap();
        let preview = plan["previewDigest"].as_str().unwrap();
        let first = service
            .migrate_workspace(source, preview, 0, "governance-migrate-test-0001")
            .unwrap();
        let replay = service
            .migrate_workspace(source, preview, 0, "governance-migrate-test-0001")
            .unwrap();
        assert_eq!(first, replay);
        let document = service.load().unwrap();
        assert_eq!(document.capabilities.len(), 1);
        assert_eq!(document.migrations.len(), 1);
        assert!(service
            .migrate_workspace(source, preview, 1, "governance-migrate-test-0002")
            .is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn migration_refuses_source_or_preview_drift_and_existing_v1_authority() {
        let root = workspace();
        let legacy = root.join("docs/capability-ledger.md");
        std::fs::write(
            &legacy,
            "| ID | Capability | Operational |\n| --- | --- | --- |\n| CAP-001 | One | available |\n",
        )
        .unwrap();
        let service = GovernanceService::new(root.clone(), "default", "test").unwrap();
        let plan = service.migration_plan().unwrap();
        std::fs::write(
            &legacy,
            "| ID | Capability | Operational |\n| --- | --- | --- |\n| CAP-001 | Changed | available |\n",
        )
        .unwrap();
        assert!(service
            .migrate_workspace(
                plan["sourceDigest"].as_str().unwrap(),
                plan["previewDigest"].as_str().unwrap(),
                0,
                "governance-migrate-drift-0001",
            )
            .is_err());
        std::fs::create_dir_all(root.join("docs/governance")).unwrap();
        std::fs::write(
            service.canonical_path(),
            r#"{"schema":"throttle.governance","version":1}"#,
        )
        .unwrap();
        assert!(service
            .validate_workspace()
            .unwrap_err()
            .to_string()
            .contains("schema v1"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn migration_plan_and_apply_refuse_duplicate_stable_ids() {
        let root = workspace();
        std::fs::write(
            root.join("docs/capability-ledger.md"),
            "| ID | Capability | Operational |\n| --- | --- | --- |\n| CAP-001 | One | available |\n| CAP-001 | Duplicate | available |\n",
        )
        .unwrap();
        let service = GovernanceService::new(root.clone(), "default", "test").unwrap();
        let plan = service.migration_plan().unwrap();
        assert_eq!(plan["collisions"].as_array().unwrap().len(), 1);
        let error = service
            .migrate_workspace(
                plan["sourceDigest"].as_str().unwrap(),
                plan["previewDigest"].as_str().unwrap(),
                0,
                "governance-collision-test-0001",
            )
            .unwrap_err();
        assert!(error.to_string().contains("stable-ID collisions"));
        assert!(!service.canonical_path().exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn migration_receipt_restores_missing_sources_and_refuses_later_edits() {
        let root = workspace();
        let legacy = root.join("docs/capability-ledger.md");
        std::fs::write(
            &legacy,
            "| ID | Capability | Operational |\n| --- | --- | --- |\n| CAP-001 | One | available |\n",
        )
        .unwrap();
        let original = std::fs::read(&legacy).unwrap();
        let service = GovernanceService::new(root.clone(), "default", "test").unwrap();
        let plan = service.migration_plan().unwrap();
        service
            .migrate_workspace(
                plan["sourceDigest"].as_str().unwrap(),
                plan["previewDigest"].as_str().unwrap(),
                0,
                "governance-restore-test-0001",
            )
            .unwrap();

        std::fs::remove_file(&legacy).unwrap();
        let restored = service
            .restore_migration_sources(plan["sourceDigest"].as_str().unwrap(), 1)
            .unwrap();
        assert_eq!(restored["restored"], 1);
        assert_eq!(std::fs::read(&legacy).unwrap(), original);

        std::fs::write(&legacy, "later user edit\n").unwrap();
        let error = service
            .restore_migration_sources(plan["sourceDigest"].as_str().unwrap(), 1)
            .unwrap_err();
        assert!(error.to_string().contains("later edits"));
        assert_eq!(
            std::fs::read_to_string(&legacy).unwrap(),
            "later user edit\n"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn migration_restore_refuses_a_symlinked_source_ancestor_without_external_write() {
        use std::os::unix::fs::symlink;

        let root = workspace();
        let reference = root.join("docs/reference");
        std::fs::create_dir_all(&reference).unwrap();
        let legacy = reference.join("capability-ledger.json");
        std::fs::write(
            &legacy,
            r#"{
  "ledgerVersion":"docx-capability-ledger/1",
  "capabilities":[{
    "capabilityId":"CAP-001",
    "title":"One",
    "runtimePosture":"bounded-editable",
    "proofStatus":{"closure":"proved"}
  }]
}"#,
        )
        .unwrap();
        let service = GovernanceService::new(root.clone(), "default", "test").unwrap();
        let plan = service.migration_plan().unwrap();
        service
            .migrate_workspace(
                plan["sourceDigest"].as_str().unwrap(),
                plan["previewDigest"].as_str().unwrap(),
                0,
                "governance-restore-symlink-test-0001",
            )
            .unwrap();

        std::fs::remove_dir_all(&reference).unwrap();
        let external = std::env::temp_dir().join(format!(
            "governance-restore-external-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&external).unwrap();
        let sentinel = external.join("sentinel");
        std::fs::write(&sentinel, "unchanged\n").unwrap();
        symlink(&external, &reference).unwrap();

        let error = service
            .restore_migration_sources(plan["sourceDigest"].as_str().unwrap(), 1)
            .unwrap_err();
        assert!(error.to_string().contains("ancestor"));
        assert!(!external.join("capability-ledger.json").exists());
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "unchanged\n");

        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(external).unwrap();
    }
}
