//! Lossless legacy-governance source adapters.
//!
//! Adapters recognize repository-owned source shapes but never grant them
//! mutation authority. A preview captures every source digest, stable ID
//! mapping, ignored row, collision, and the exact canonical payload that may be
//! installed into an empty v2 authority.

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::governance::{Collection, GovernanceRecord};
use super::registry::read_bounded_regular;

const MAX_SOURCE_BYTES: u64 = 16 * 1024 * 1024;
const LEGACY_EXTENSION: &str = "throttle.migration.source/v2";
const MAX_ID_SOURCE_BYTES: usize = 4 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceReceipt {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreservedSource {
    pub path: PathBuf,
    pub sha256: String,
    pub media_type: String,
    pub base64: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdMapping {
    pub collection: Collection,
    pub source_id: String,
    pub canonical_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MigrationCandidate {
    pub collection: Collection,
    pub source_id: String,
    pub record: GovernanceRecord,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MigrationPlan {
    pub adapter_id: String,
    pub adapter_version: u32,
    pub source_schema: String,
    pub source_commit: Option<String>,
    pub sources: Vec<SourceReceipt>,
    #[serde(skip_serializing)]
    pub preserved_sources: Vec<PreservedSource>,
    pub records: Vec<MigrationCandidate>,
    pub mappings: Vec<IdMapping>,
    pub collisions: Vec<String>,
    pub ignored_rows: Vec<String>,
    pub mapping_sha256: String,
    pub source_digest: String,
    pub preview_digest: String,
    pub output_digest: String,
}

#[derive(Clone, Debug)]
struct Builder {
    adapter_id: String,
    source_schema: String,
    source_commit: Option<String>,
    sources: Vec<SourceReceipt>,
    preserved_sources: Vec<PreservedSource>,
    records: Vec<MigrationCandidate>,
    mappings: Vec<IdMapping>,
    collisions: Vec<String>,
    ignored_rows: Vec<String>,
    ids: BTreeMap<String, String>,
}

impl Builder {
    fn new(adapter_id: &str, source_schema: &str, source_commit: Option<String>) -> Self {
        Self {
            adapter_id: adapter_id.to_owned(),
            source_schema: source_schema.to_owned(),
            source_commit,
            sources: Vec::new(),
            preserved_sources: Vec::new(),
            records: Vec::new(),
            mappings: Vec::new(),
            collisions: Vec::new(),
            ignored_rows: Vec::new(),
            ids: BTreeMap::new(),
        }
    }

    fn source(&mut self, root: &Path, path: &Path, bytes: &[u8]) {
        let relative = path.strip_prefix(root).unwrap_or(path).to_path_buf();
        let digest = sha256(bytes);
        self.sources.push(SourceReceipt {
            path: relative.clone(),
            sha256: digest.clone(),
            bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        });
        self.preserved_sources.push(PreservedSource {
            path: relative,
            sha256: digest,
            media_type: media_type(path).to_owned(),
            base64: base64::engine::general_purpose::STANDARD.encode(bytes),
        });
    }

    fn preserve_source_payload(
        &mut self,
        root: &Path,
        source_path: &Path,
        media_type: &str,
        bytes: &[u8],
    ) {
        self.source(root, source_path, bytes);
        if let Some(source) = self.preserved_sources.last_mut() {
            source.media_type = media_type.to_owned();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        collection: Collection,
        source_id: &str,
        title: String,
        lifecycle: String,
        version: String,
        summary: String,
        evidence: Vec<String>,
        consumers: BTreeSet<String>,
        payload: Value,
    ) -> Result<()> {
        let canonical_id = canonical_id(collection, source_id);
        if let Some(prior) = self.ids.insert(canonical_id.clone(), source_id.to_owned()) {
            self.collisions.push(format!(
                "{canonical_id}: '{prior}' conflicts with '{source_id}'"
            ));
            return Ok(());
        }
        let record = GovernanceRecord {
            id: canonical_id.clone(),
            title: bounded(title, 512),
            lifecycle: bounded(nonempty(lifecycle, "unknown"), 64),
            version: bounded(nonempty(version, "legacy"), 64),
            summary: bounded(summary, 16 * 1024),
            evidence,
            consumers,
            extensions: BTreeMap::from([(
                LEGACY_EXTENSION.to_owned(),
                json!({
                    "adapter": self.adapter_id,
                    "sourceSchema": self.source_schema,
                    "sourceId": source_id,
                    "payload": payload,
                }),
            )]),
            record_revision: 1,
        };
        self.mappings.push(IdMapping {
            collection,
            source_id: source_id.to_owned(),
            canonical_id,
        });
        self.records.push(MigrationCandidate {
            collection,
            source_id: source_id.to_owned(),
            record,
        });
        Ok(())
    }

    fn finish(mut self) -> Result<MigrationPlan> {
        self.sources.sort_by(|a, b| a.path.cmp(&b.path));
        self.records.sort_by(|a, b| a.record.id.cmp(&b.record.id));
        self.mappings
            .sort_by(|a, b| (&a.canonical_id, &a.source_id).cmp(&(&b.canonical_id, &b.source_id)));
        self.collisions.sort();
        self.ignored_rows.sort();
        let mapping_sha256 = digest_json(&self.mappings)?;
        let source_digest = digest_json(&json!({
            "adapterId":self.adapter_id,
            "adapterVersion":1,
            "sourceSchema":self.source_schema,
            "sourceCommit":self.source_commit,
            "sources":self.sources,
            "preservedSources":self.preserved_sources,
        }))?;
        let output_digest = digest_json(&self.records)?;
        let preview_digest = digest_json(&json!({
            "sourceDigest":source_digest,
            "mappingSha256":mapping_sha256,
            "outputDigest":output_digest,
            "collisions":self.collisions,
            "ignoredRows":self.ignored_rows,
        }))?;
        Ok(MigrationPlan {
            adapter_id: self.adapter_id,
            adapter_version: 1,
            source_schema: self.source_schema,
            source_commit: self.source_commit,
            sources: self.sources,
            preserved_sources: self.preserved_sources,
            records: self.records,
            mappings: self.mappings,
            collisions: self.collisions,
            ignored_rows: self.ignored_rows,
            mapping_sha256,
            source_digest,
            preview_digest,
            output_digest,
        })
    }
}

pub fn detect(root: &Path) -> Result<Option<MigrationPlan>> {
    for adapter in [
        autoswarm as fn(&Path) -> Result<Option<MigrationPlan>>,
        docx,
        procurement,
        design_systems,
        markdown,
    ] {
        if let Some(plan) = adapter(root)? {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

fn autoswarm(root: &Path) -> Result<Option<MigrationPlan>> {
    let base = root.join("docs/build-ledger");
    let manifest_path = base.join("manifest.json");
    let Some(manifest_bytes) = read_source(root, &manifest_path)? else {
        return Ok(None);
    };
    let manifest: Value = serde_json::from_slice(&manifest_bytes)?;
    if manifest
        .pointer("/spec/schema_version")
        .and_then(Value::as_str)
        != Some("autoswarm.buildledger/v1")
    {
        return Ok(None);
    }
    let mut builder = Builder::new(
        "autoswarm-buildledger/v1",
        "autoswarm.buildledger/v1",
        git_commit(root),
    );
    builder.source(root, &manifest_path, &manifest_bytes);
    for (file, collection) in [
        ("capabilities.json", Collection::Capabilities),
        ("data-model.json", Collection::DataModels),
    ] {
        let path = base.join(file);
        let bytes = required(root, &path)?;
        builder.source(root, &path, &bytes);
        let records: Vec<Value> = serde_json::from_slice(&bytes)?;
        for row in records {
            let spec = row.get("spec").cloned().unwrap_or(Value::Null);
            let status = row.get("status").cloned().unwrap_or(Value::Null);
            let source_id = string(&row, "id", "missing-id");
            let title = match collection {
                Collection::Capabilities => string(&spec, "title", &source_id),
                Collection::DataModels => string(&spec, "name", &source_id),
                Collection::Defects => unreachable!(),
            };
            let summary = match collection {
                Collection::Capabilities => string(&spec, "outcome", ""),
                Collection::DataModels => string(&spec, "owner_doc", ""),
                Collection::Defects => unreachable!(),
            };
            let consumers = status
                .get("consumers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|value| value.get("component").and_then(Value::as_str))
                .map(ToOwned::to_owned)
                .collect();
            builder.record(
                collection,
                &source_id,
                title,
                string(&status, "lifecycle", "unknown"),
                string(&spec, "version", "v0.1.0"),
                summary,
                vec![format!("docs/build-ledger/{file}#{source_id}")],
                consumers,
                row,
            )?;
        }
    }
    let eval_path = base.join("eval-baselines.json");
    let eval_bytes = required(root, &eval_path)?;
    builder.preserve_source_payload(root, &eval_path, "application/json", &eval_bytes);
    builder.ignored_rows.push(format!(
        "eval-baselines.json: preserved by source digest/receipt ({} bytes); not mapped into a core collection",
        eval_bytes.len()
    ));
    for (file, media_type) in [
        ("worktrees.json", "application/json"),
        ("events.jsonl", "application/x-ndjson"),
    ] {
        let path = base.join(file);
        let bytes = required(root, &path)?;
        builder.preserve_source_payload(root, &path, media_type, &bytes);
        builder.ignored_rows.push(format!(
            "{file}: preserved by source digest/receipt ({} bytes); not mapped into a core collection",
            bytes.len()
        ));
    }
    Ok(Some(builder.finish()?))
}

fn docx(root: &Path) -> Result<Option<MigrationPlan>> {
    let path = root.join("docs/reference/capability-ledger.json");
    let Some(bytes) = read_source(root, &path)? else {
        return Ok(None);
    };
    let document: Value = serde_json::from_slice(&bytes)?;
    if document.get("ledgerVersion").and_then(Value::as_str) != Some("docx-capability-ledger/1") {
        return Ok(None);
    }
    let mut builder = Builder::new(
        "docx-capability-ledger/v1",
        "docx-capability-ledger/1",
        git_commit(root),
    );
    builder.source(root, &path, &bytes);
    for row in document
        .get("capabilities")
        .and_then(Value::as_array)
        .context("Docx capability ledger has no capabilities array")?
    {
        let source_id = string(row, "capabilityId", "missing-id");
        builder.record(
            Collection::Capabilities,
            &source_id,
            string(row, "title", &source_id),
            row.pointer("/proofStatus/closure")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            "docx-capability-ledger/1".to_owned(),
            string(row, "runtimePosture", ""),
            vec![format!("docs/reference/capability-ledger.json#{source_id}")],
            BTreeSet::new(),
            row.clone(),
        )?;
    }
    Ok(Some(builder.finish()?))
}

fn procurement(root: &Path) -> Result<Option<MigrationPlan>> {
    let path = root.join("docs/architecture/groundworks-system-elements-ledger.csv");
    let Some(bytes) = read_source(root, &path)? else {
        return Ok(None);
    };
    let rows = parse_csv(&bytes)?;
    let Some(headers) = rows.first().cloned() else {
        bail!("GroundWorks CSV is empty");
    };
    let indexes = header_indexes(&headers);
    for required in ["element key", "element name", "implementation state"] {
        if !indexes.contains_key(required) {
            return Ok(None);
        }
    }
    let mut builder = Builder::new(
        "groundworks-system-elements/v1",
        "groundworks-system-elements/v1",
        git_commit(root),
    );
    builder.source(root, &path, &bytes);
    for (offset, cells) in rows.into_iter().skip(1).enumerate() {
        if cells.iter().all(|value| value.trim().is_empty()) {
            builder
                .ignored_rows
                .push(format!("CSV row {} is empty", offset + 2));
            continue;
        }
        if cells.len() != headers.len() {
            bail!(
                "GroundWorks CSV row {} has {} cells; expected {}",
                offset + 2,
                cells.len(),
                headers.len()
            );
        }
        let payload = headers
            .iter()
            .cloned()
            .zip(cells.iter().cloned())
            .collect::<BTreeMap<_, _>>();
        let source_id = cell(&cells, &indexes, "element_key");
        builder.record(
            Collection::DataModels,
            source_id,
            cell(&cells, &indexes, "element_name").to_owned(),
            cell(&cells, &indexes, "implementation_state").to_owned(),
            "groundworks/v1".to_owned(),
            cell(&cells, &indexes, "notes").to_owned(),
            vec![format!(
                "docs/architecture/groundworks-system-elements-ledger.csv#row-{}",
                offset + 2
            )],
            split_set(cell(&cells, &indexes, "read_consumers")),
            serde_json::to_value(payload)?,
        )?;
    }
    Ok(Some(builder.finish()?))
}

fn design_systems(root: &Path) -> Result<Option<MigrationPlan>> {
    let index_path = root.join("ledgers/index.json");
    let Some(index_bytes) = read_source(root, &index_path)? else {
        return Ok(None);
    };
    let index: Value = serde_json::from_slice(&index_bytes)?;
    if !index.get("systems").is_some_and(Value::is_array)
        || !index.get("prototypes").is_some_and(Value::is_array)
    {
        return Ok(None);
    }
    let classes_path = root.join("ledgers/classes.json");
    let classes_bytes = required(root, &classes_path)?;
    let classes: Value = serde_json::from_slice(&classes_bytes)?;
    let mut builder = Builder::new(
        "design-systems-ledgers/v1",
        "design-systems-ledgers/v1",
        git_commit(root),
    );
    builder.source(root, &index_path, &index_bytes);
    builder.preserve_source_payload(root, &classes_path, "application/json", &classes_bytes);
    for (kind, records) in [
        (
            "system",
            index.get("systems").and_then(Value::as_array).unwrap(),
        ),
        (
            "prototype",
            index.get("prototypes").and_then(Value::as_array).unwrap(),
        ),
    ] {
        for row in records {
            let source_id = format!("{kind}.{}", string(row, "id", "missing-id"));
            let system_id = string(row, "id", "missing-id");
            let class_summary = classes
                .get("systems")
                .and_then(Value::as_array)
                .and_then(|systems| {
                    systems.iter().find(|entry| {
                        entry.get("id").and_then(Value::as_str) == Some(system_id.as_str())
                    })
                })
                .cloned()
                .unwrap_or(Value::Null);
            builder.record(
                Collection::DataModels,
                &source_id,
                string(row, "name", &source_id),
                string(row, "status", "unknown"),
                string(row, "version", "unversioned"),
                format!("Design {kind} at {}", string(row, "path", "unknown path")),
                vec![format!("ledgers/index.json#{kind}-{system_id}")],
                split_set(row.get("dependsOn").and_then(Value::as_str).unwrap_or("")),
                json!({
                    "index":row,
                    "classLedgerSummary":class_summary,
                    "completeClassLedger":"preserved once in the migration receipt",
                }),
            )?;
        }
    }
    builder.ignored_rows.push(format!(
        "classes.json: complete payload preserved once in the migration receipt and bound by sha256:{}",
        sha256(&classes_bytes)
    ));
    Ok(Some(builder.finish()?))
}

fn markdown(root: &Path) -> Result<Option<MigrationPlan>> {
    let paths = [
        (
            Collection::Capabilities,
            root.join("docs/capability-ledger.md"),
        ),
        (Collection::Defects, root.join("docs/defect-ledger.md")),
        (
            Collection::DataModels,
            root.join("docs/master-datamodel.md"),
        ),
    ];
    if !paths.iter().any(|(_, path)| path.is_file()) {
        return Ok(None);
    }
    let mut builder = Builder::new(
        "markdown-ledgers/v1",
        "markdown-ledgers/v1",
        git_commit(root),
    );
    for (collection, path) in paths {
        let Some(bytes) = read_source(root, &path)? else {
            builder
                .ignored_rows
                .push(format!("{} is absent", path.display()));
            continue;
        };
        builder.source(root, &path, &bytes);
        let text =
            std::str::from_utf8(&bytes).context("Markdown governance source is not UTF-8")?;
        for table in markdown_tables(text) {
            let indexes = header_indexes(&table.headers);
            let Some(id_index) = find_header(&indexes, &["id", "identifier"]) else {
                continue;
            };
            for (row_index, cells) in table.rows.into_iter().enumerate() {
                let source_id = cells.get(id_index).map(String::as_str).unwrap_or("");
                if source_id.trim().is_empty() {
                    builder.ignored_rows.push(format!(
                        "{} table row {} has no ID",
                        path.display(),
                        row_index + 1
                    ));
                    continue;
                }
                let payload = table
                    .headers
                    .iter()
                    .cloned()
                    .zip(cells.iter().cloned())
                    .collect::<BTreeMap<_, _>>();
                let title = value_by_headers(&cells, &indexes, title_headers(collection))
                    .unwrap_or(source_id)
                    .to_owned();
                let lifecycle = value_by_headers(&cells, &indexes, lifecycle_headers(collection))
                    .unwrap_or("unknown")
                    .to_owned();
                let version = value_by_headers(
                    &cells,
                    &indexes,
                    &["version", "schema version", "published"],
                )
                .unwrap_or("legacy")
                .to_owned();
                let summary = value_by_headers(&cells, &indexes, summary_headers(collection))
                    .unwrap_or("")
                    .to_owned();
                builder.record(
                    collection,
                    source_id,
                    title,
                    lifecycle,
                    version,
                    summary,
                    vec![format!(
                        "{}#{}",
                        path.strip_prefix(root).unwrap_or(&path).display(),
                        source_id
                    )],
                    BTreeSet::new(),
                    serde_json::to_value(payload)?,
                )?;
            }
        }
    }
    if builder.records.is_empty() {
        return Ok(None);
    }
    Ok(Some(builder.finish()?))
}

#[derive(Debug)]
struct MarkdownTable {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

fn markdown_tables(text: &str) -> Vec<MarkdownTable> {
    let lines = text.lines().collect::<Vec<_>>();
    let mut tables = Vec::new();
    let mut index = 0;
    while index + 1 < lines.len() {
        let headers = split_markdown_row(lines[index]);
        let delimiter = split_markdown_row(lines[index + 1]);
        if headers.len() >= 2
            && delimiter.len() == headers.len()
            && delimiter.iter().all(|cell| {
                let value = cell.trim_matches(':');
                value.len() >= 3 && value.bytes().all(|byte| byte == b'-')
            })
        {
            index += 2;
            let mut rows = Vec::new();
            while index < lines.len() {
                let cells = split_markdown_row(lines[index]);
                if cells.len() != headers.len() {
                    break;
                }
                rows.push(cells);
                index += 1;
            }
            tables.push(MarkdownTable { headers, rows });
        } else {
            index += 1;
        }
    }
    tables
}

fn split_markdown_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with('|') || !trimmed.ends_with('|') {
        return Vec::new();
    }
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut escaped = false;
    for character in trimmed[1..trimmed.len() - 1].chars() {
        match character {
            '|' if !escaped => {
                cells.push(cell.trim().to_owned());
                cell.clear();
            }
            '\\' if !escaped => escaped = true,
            value => {
                if escaped {
                    cell.push('\\');
                }
                cell.push(value);
                escaped = false;
            }
        }
    }
    cells.push(cell.trim().to_owned());
    cells
}

fn parse_csv(bytes: &[u8]) -> Result<Vec<Vec<String>>> {
    let text = std::str::from_utf8(bytes).context("CSV governance source is not UTF-8")?;
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut field)),
            '\n' if !quoted => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            '\r' if !quoted && chars.peek() == Some(&'\n') => {}
            value => field.push(value),
        }
    }
    if quoted {
        bail!("CSV governance source has an unterminated quoted field");
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

fn canonical_id(collection: Collection, source_id: &str) -> String {
    if collection.accepts_id(source_id) {
        return source_id.to_owned();
    }
    let normalized = source_id
        .chars()
        .take(MAX_ID_SOURCE_BYTES)
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .split('-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let slug = if normalized.is_empty() {
        "RECORD".to_owned()
    } else {
        normalized.chars().take(88).collect()
    };
    let digest = sha256(source_id.as_bytes());
    format!(
        "{}{}-{}",
        collection.prefix(),
        slug,
        digest[..12].to_ascii_uppercase()
    )
}

fn header_indexes(headers: &[String]) -> BTreeMap<String, usize> {
    headers
        .iter()
        .enumerate()
        .map(|(index, header)| (normalize_header(header), index))
        .collect()
}

fn normalize_header(header: &str) -> String {
    header
        .trim()
        .trim_matches('`')
        .to_ascii_lowercase()
        .replace(['_', '-'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn find_header(indexes: &BTreeMap<String, usize>, names: &[&str]) -> Option<usize> {
    names.iter().find_map(|name| indexes.get(*name).copied())
}

fn value_by_headers<'a>(
    cells: &'a [String],
    indexes: &BTreeMap<String, usize>,
    names: &[&str],
) -> Option<&'a str> {
    find_header(indexes, names)
        .and_then(|index| cells.get(index))
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty())
}

fn title_headers(collection: Collection) -> &'static [&'static str] {
    match collection {
        Collection::Capabilities => &["capability", "title", "name"],
        Collection::Defects => &[
            "title",
            "defect",
            "defect / adverse observation",
            "mechanism",
        ],
        Collection::DataModels => &[
            "data model",
            "model",
            "model id",
            "artifact / boundary",
            "title",
            "name",
        ],
    }
}

fn lifecycle_headers(collection: Collection) -> &'static [&'static str] {
    match collection {
        Collection::Capabilities => &["operational", "build", "status", "lifecycle"],
        Collection::Defects => &["status", "lifecycle"],
        Collection::DataModels => &["status", "lifecycle", "state"],
    }
}

fn summary_headers(collection: Collection) -> &'static [&'static str] {
    match collection {
        Collection::Capabilities => &["authority / next gate", "summary", "evidence"],
        Collection::Defects => &[
            "mechanism / next gate",
            "closure condition",
            "summary",
            "evidence",
        ],
        Collection::DataModels => &[
            "authority / compatibility / retention",
            "authority / compatibility",
            "summary",
            "notes",
        ],
    }
}

fn required(root: &Path, path: &Path) -> Result<Vec<u8>> {
    read_source(root, path)?
        .with_context(|| format!("migration source {} is absent", path.display()))
}

fn read_source(root: &Path, path: &Path) -> Result<Option<Vec<u8>>> {
    let relative = path
        .strip_prefix(root)
        .context("governance migration source escapes its workspace")?;
    if relative.as_os_str().is_empty()
        || relative.is_absolute()
        || relative
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("governance migration source path is unsafe");
    }
    let mut ancestor = root.to_path_buf();
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            let std::path::Component::Normal(component) = component else {
                bail!("governance migration source path is unsafe");
            };
            ancestor.push(component);
            match std::fs::symlink_metadata(&ancestor) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
                Ok(_) => bail!(
                    "governance migration source ancestor {} is not a real directory",
                    ancestor.display()
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
    }
    read_bounded_regular(path, MAX_SOURCE_BYTES)
}

fn media_type(path: &Path) -> &'static str {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("md") => "text/markdown",
        _ => "application/octet-stream",
    }
}

fn git_commit(root: &Path) -> Option<String> {
    let mut command = throttle_base::ordinary_child_command("git");
    command.args(["rev-parse", "HEAD"]).current_dir(root);
    command
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn string(value: &Value, key: &str, fallback: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or(fallback)
        .to_owned()
}

fn cell<'a>(cells: &'a [String], indexes: &BTreeMap<String, usize>, name: &str) -> &'a str {
    indexes
        .get(&normalize_header(name))
        .and_then(|index| cells.get(*index))
        .map(String::as_str)
        .unwrap_or("")
}

fn split_set(value: &str) -> BTreeSet<String> {
    value
        .split(';')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn nonempty(value: String, fallback: &str) -> String {
    if value.trim().is_empty() {
        fallback.to_owned()
    } else {
        value
    }
}

fn bounded(value: String, max: usize) -> String {
    if value.len() <= max {
        return value;
    }
    let mut boundary = max;
    while !value.is_char_boundary(boundary) {
        boundary -= 1;
    }
    value[..boundary].to_owned()
}

fn digest_json<T: Serialize>(value: &T) -> Result<String> {
    let value = serde_json::to_value(value)?;
    Ok(sha256(&serde_json::to_vec(&canonicalize(&value))?))
}

fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, value)| (key.clone(), canonicalize(value)))
                .collect::<Map<_, _>>(),
        ),
        Value::Array(values) => Value::Array(values.iter().map(canonicalize).collect()),
        _ => value.clone(),
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "governance-migration-{name}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn csv_parser_accepts_rfc4180_quotes_and_newlines() {
        let rows = parse_csv(
            b"id,title,note\r\na,One,plain\r\nb,Two,\"comma, quote \"\"and\"\"\nnewline\"\r\n",
        )
        .unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2][2], "comma, quote \"and\"\nnewline");
    }

    #[test]
    fn stable_id_translation_is_typed_and_distinguishes_same_slug_sources() {
        let one = canonical_id(Collection::DataModels, "dm.party");
        let two = canonical_id(Collection::DataModels, "dm/party");
        assert!(one.starts_with("DM-"));
        assert_ne!(one, two);
        assert_eq!(canonical_id(Collection::Capabilities, "CAP-007"), "CAP-007");
    }

    #[test]
    fn markdown_uses_named_headers_and_preserves_every_cell() {
        let tables = markdown_tables("| Summary | ID | Capability | Operational | Extra |\n| --- | --- | --- | --- | --- |\n| proof | cap.alpha | Alpha | available | retained |\n");
        assert_eq!(tables.len(), 1);
        let indexes = header_indexes(&tables[0].headers);
        assert_eq!(find_header(&indexes, &["id"]), Some(1));
        assert_eq!(tables[0].rows[0][4], "retained");
    }

    #[test]
    fn docx_adapter_reads_the_production_ledger_shape_without_losing_payload() {
        let root = workspace("docx-source-shape");
        let ledger = root.join("docs/reference/capability-ledger.json");
        std::fs::create_dir_all(ledger.parent().unwrap()).unwrap();
        let source = br#"{
  "ledgerVersion": "docx-capability-ledger/1",
  "summary": "Machine-readable coordination ledger.",
  "safeActionContract": {"runtimeAuthority": "DocumentRuntime"},
  "capabilities": [{
    "capabilityId": "lane1-legal-numbering-marker-lane",
    "title": "Legal numbering marker-lane and clause-column fidelity",
    "topicId": "L03-formatting-semantics",
    "runtimePosture": "bounded-editable",
    "proofStatus": {
      "closure": "repo-safe proof plus operator-local comparison",
      "wordReopenRequired": true
    },
    "implementationAuthorities": ["src/io/ooxml/parse-numbering.ts"],
    "sourceExtension": {"nested": ["retained"]}
  }]
}"#;
        std::fs::write(&ledger, source).unwrap();

        let plan = detect(&root).unwrap().unwrap();
        assert_eq!(plan.adapter_id, "docx-capability-ledger/v1");
        assert_eq!(plan.records.len(), 1);
        assert!(plan.collisions.is_empty());
        assert_eq!(
            plan.records[0].record.extensions[LEGACY_EXTENSION]["payload"]["sourceExtension"]
                ["nested"][0],
            "retained"
        );
        assert_eq!(plan.preserved_sources.len(), 1);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&plan.preserved_sources[0].base64)
                .unwrap(),
            source
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn procurement_adapter_reads_rfc4180_production_columns_without_losing_cells() {
        let root = workspace("procurement-source-shape");
        let ledger = root.join("docs/architecture/groundworks-system-elements-ledger.csv");
        std::fs::create_dir_all(ledger.parent().unwrap()).unwrap();
        let source = b"domain,element_key,element_name,element_type,canonical_home,root_source,write_owner,read_consumers,implementation_state,notes\r\n\
strategy-policy-category-spend;intake-demand,groundworks.entity.party,Party,canonical_entity_contract,framework/content/groundworks/registry.json,Accenture GroundWorks registry 2.0.0,shared-ledger-service,contract-authoring-review;guided-buying,speced,\"Entity party@2.0.0; primary key party-id; note with comma, retained.\"\r\n";
        std::fs::write(&ledger, source).unwrap();

        let plan = detect(&root).unwrap().unwrap();
        assert_eq!(plan.adapter_id, "groundworks-system-elements/v1");
        assert_eq!(plan.records.len(), 1);
        assert!(plan.collisions.is_empty());
        assert_eq!(plan.records[0].record.title, "Party");
        assert_eq!(plan.records[0].record.lifecycle, "speced");
        assert_eq!(
            plan.records[0].record.extensions[LEGACY_EXTENSION]["payload"]["notes"],
            "Entity party@2.0.0; primary key party-id; note with comma, retained."
        );
        assert_eq!(
            plan.records[0].record.consumers,
            BTreeSet::from([
                "contract-authoring-review".to_owned(),
                "guided-buying".to_owned(),
            ])
        );
        assert_eq!(plan.preserved_sources.len(), 1);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&plan.preserved_sources[0].base64)
                .unwrap(),
            source
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn autoswarm_eval_baseline_is_preserved_once_without_fake_core_records() {
        let root = workspace("autoswarm-preserve");
        let ledger = root.join("docs/build-ledger");
        std::fs::create_dir_all(&ledger).unwrap();
        std::fs::write(
            ledger.join("manifest.json"),
            r#"{"spec":{"schema_version":"autoswarm.buildledger/v1"}}"#,
        )
        .unwrap();
        std::fs::write(
            ledger.join("capabilities.json"),
            r#"[{"id":"CAP-001","spec":{"title":"One","outcome":"kept"},"status":{"lifecycle":"built"}}]"#,
        )
        .unwrap();
        std::fs::write(
            ledger.join("data-model.json"),
            r#"[{"id":"DM-001","spec":{"name":"Model","owner_doc":"docs/model.md","version":"2"},"status":{"lifecycle":"current","consumers":[{"component":"worker"}]}}]"#,
        )
        .unwrap();
        let eval_bytes = br#"[{"scenario":"exact","score":0.75,"unknown":{"nested":true}}]"#;
        std::fs::write(ledger.join("eval-baselines.json"), eval_bytes).unwrap();
        let worktree_bytes = br#"[{"id":"worker-1","status":{"freshness":"stale"}}]"#;
        std::fs::write(ledger.join("worktrees.json"), worktree_bytes).unwrap();
        let event_bytes = b"{\"sequence\":1,\"type\":\"capability.updated\"}\n";
        std::fs::write(ledger.join("events.jsonl"), event_bytes).unwrap();

        let plan = detect(&root).unwrap().unwrap();
        assert_eq!(plan.records.len(), 2);
        assert_eq!(plan.preserved_sources.len(), 6);
        let preserved = plan
            .preserved_sources
            .iter()
            .find(|source| source.path == Path::new("docs/build-ledger/eval-baselines.json"))
            .unwrap();
        assert_eq!(
            preserved.path,
            Path::new("docs/build-ledger/eval-baselines.json")
        );
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&preserved.base64)
                .unwrap(),
            eval_bytes
        );
        assert!(plan
            .ignored_rows
            .iter()
            .any(|row| row.contains("not mapped into a core collection")));
        for (path, expected) in [
            (
                Path::new("docs/build-ledger/worktrees.json"),
                worktree_bytes.as_slice(),
            ),
            (
                Path::new("docs/build-ledger/events.jsonl"),
                event_bytes.as_slice(),
            ),
        ] {
            let preserved = plan
                .preserved_sources
                .iter()
                .find(|source| source.path == path)
                .unwrap();
            assert_eq!(
                base64::engine::general_purpose::STANDARD
                    .decode(&preserved.base64)
                    .unwrap(),
                expected
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn design_system_classes_are_preserved_once_and_summarized_per_system() {
        let root = workspace("design-preserve");
        std::fs::create_dir_all(root.join("ledgers")).unwrap();
        std::fs::write(
            root.join("ledgers/index.json"),
            r#"{"systems":[{"id":"atlas","name":"Atlas","status":"active","version":"3","path":"systems/atlas"}],"prototypes":[]}"#,
        )
        .unwrap();
        let classes_bytes =
            br#"{"systems":[{"id":"atlas","classes":["one","two"],"extension":{"keep":true}}]}"#;
        std::fs::write(root.join("ledgers/classes.json"), classes_bytes).unwrap();

        let plan = detect(&root).unwrap().unwrap();
        assert_eq!(plan.records.len(), 1);
        assert_eq!(plan.preserved_sources.len(), 2);
        let preserved = plan
            .preserved_sources
            .iter()
            .find(|source| source.path == Path::new("ledgers/classes.json"))
            .unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&preserved.base64)
                .unwrap(),
            classes_bytes
        );
        assert_eq!(
            plan.records[0].record.extensions[LEGACY_EXTENSION]["payload"]["classLedgerSummary"]
                ["extension"]["keep"],
            true
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
