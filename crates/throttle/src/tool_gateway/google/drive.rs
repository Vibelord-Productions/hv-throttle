//! The five Drive tools.
//!
//! Each takes the per-call canonical workspace root the runtime resolved and
//! the lease its pre-capture step admitted. Nothing here reads a lease from
//! anywhere else, holds a root across calls, or retries.
//!
//! # The scope profiles
//!
//! A connection is minted under one Drive scope profile
//! (`IntegrationClaims::drive_scope_profile`):
//!
//! | profile             | read                                | write (update)          |
//! |---------------------|-------------------------------------|-------------------------|
//! | `files`             | files this app created or opened    | app-created files only  |
//! | `files_and_readall` | every file the account can read     | app-created files only  |
//! | `files_and_full`    | every file the account can read     | every file it can edit  |
//!
//! Under `files` Google answers a foreign file with 404, which this module
//! renders as the typed `integration_drive_scope_insufficient{profile}` —
//! an empty or "not found" answer would teach the agent the file does not
//! exist. `google__drive_update` of a pre-existing (non-app-created) file is
//! INERT BY DESIGN under `files`/`files_and_readall`: only `files_and_full`
//! (an O-G3 consent-posture decision) ever drives it.
//!
//! Every Google number here (5 MiB multipart, 10 MB export, `drive.file`
//! visibility) is a contract assumption measured at O-G3; the fixture models
//! it and W8 records the real values.

use anyhow::{bail, Context as _, Result};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::path::{Component, Path, PathBuf};
use tokio::io::AsyncWriteExt as _;

use super::http::{GoogleHttp, GoogleStatusError};
use super::{MAX_EXPORT_BYTES, MAX_MULTIPART_UPLOAD_BYTES};
use crate::tool_gateway::integration::{IntegrationLease, IntegrationRefusal};

const GOOGLE_NATIVE_PREFIX: &str = "application/vnd.google-apps.";
const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const PPTX: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";
const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const FILE_FIELDS: &str =
    "id,name,mimeType,modifiedTime,webViewLink,size,owners(emailAddress),appProperties,capabilities(canEdit)";
const UPLOAD_FIELDS: &str = "id,name,mimeType,webViewLink,appProperties";
/// How many fresh boundaries a multipart body tries before refusing. A v4
/// UUID colliding with the media even once is astronomically unlikely; the
/// bound exists so the loop is provably finite.
const MULTIPART_BOUNDARY_ATTEMPTS: usize = 8;

// ---------------------------------------------------------------------------
// Read tools
// ---------------------------------------------------------------------------

/// `google__drive_search`.
pub async fn search(
    http: &GoogleHttp<'_>,
    arguments: &Value,
    lease: &IntegrationLease,
) -> Result<Value> {
    let query = string_arg(arguments, "query")?;
    if query.is_empty() || query.len() > 512 {
        bail!("query must be 1..=512 bytes");
    }
    let limit = match arguments.get("limit") {
        None | Some(Value::Null) => 20,
        Some(value) => value
            .as_u64()
            .filter(|limit| (1..=50).contains(limit))
            .context("limit must be an integer in 1..=50")?,
    };
    let mut clauses = vec![
        format!("fullText contains '{}'", escape_query(query)),
        "trashed = false".to_owned(),
    ];
    if let Some(kind) = optional_string(arguments, "mime_type")? {
        match kind {
            "any" => {}
            "document" | "presentation" | "spreadsheet" | "folder" => {
                clauses.push(format!("mimeType = '{GOOGLE_NATIVE_PREFIX}{kind}'"));
            }
            "pdf" => clauses.push("mimeType = 'application/pdf'".to_owned()),
            other => bail!("unknown mime_type '{other}'"),
        }
    }
    if let Some(parent) = optional_string(arguments, "parent_id")? {
        clauses.push(format!("'{}' in parents", validate_file_id(parent)?));
    }
    if let Some(after) = optional_string(arguments, "modified_after")? {
        if !is_rfc3339(after) {
            bail!("modified_after must be an RFC 3339 timestamp");
        }
        clauses.push(format!("modifiedTime > '{after}'"));
    }
    let mut request = http.get("/drive/v3/files").query(&[
        ("q", clauses.join(" and ")),
        ("pageSize", limit.to_string()),
        ("fields", format!("nextPageToken,files({FILE_FIELDS})")),
        ("supportsAllDrives", "true".to_owned()),
        ("includeItemsFromAllDrives", "true".to_owned()),
    ]);
    if let Some(token) = optional_string(arguments, "page_token")? {
        request = request.query(&[("pageToken", token)]);
    }
    let body = http.json(http.send(request).await?).await?;
    let profile = &lease.claims.drive_scope_profile;
    let files = body
        .get("files")
        .and_then(Value::as_array)
        .map(|files| {
            files
                .iter()
                .take(limit as usize)
                .map(|file| render_file(file, profile))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(json!({
        "files": files,
        "next_page_token": body.get("nextPageToken").cloned().unwrap_or(Value::Null),
        "scope_profile": profile,
    }))
}

/// `google__drive_get`.
pub async fn get(
    http: &GoogleHttp<'_>,
    arguments: &Value,
    lease: &IntegrationLease,
) -> Result<Value> {
    let file_id = validate_file_id(string_arg(arguments, "file_id")?)?;
    let file = metadata(http, file_id, lease).await?;
    Ok(render_file(&file, &lease.claims.drive_scope_profile))
}

// ---------------------------------------------------------------------------
// Write tools
// ---------------------------------------------------------------------------

/// `google__drive_export` — Write: it writes the workspace tree.
pub async fn export(
    http: &GoogleHttp<'_>,
    arguments: &Value,
    root: &Path,
    lease: &IntegrationLease,
) -> Result<Value> {
    let file_id = validate_file_id(string_arg(arguments, "file_id")?)?;
    let format = string_arg(arguments, "format")?;
    let dest_rel = string_arg(arguments, "dest_path")?;
    let overwrite = arguments
        .get("overwrite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // Refuse an escaping destination BEFORE any request: nothing is fetched
    // for a write that could never land.
    resolve_destination(root, dest_rel, false)?;

    let file = metadata(http, file_id, lease).await?;
    let mime = file
        .get("mimeType")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let request = if let Some(native) = mime.strip_prefix(GOOGLE_NATIVE_PREFIX) {
        // `original` on a Google-native file has no original bytes; any
        // other format must be in the native type's export table.
        let target = (format != "original")
            .then(|| export_mime(native, format))
            .flatten()
            .ok_or_else(|| export_format_unavailable(&mime, format))?;
        http.get(&format!("/drive/v3/files/{file_id}/export"))
            .query(&[("mimeType", target)])
    } else {
        let wanted = format_mime(format);
        // A non-native file exports only as `original` (or its own format).
        if format != "original" && wanted != Some(mime.as_str()) {
            return Err(export_format_unavailable(&mime, format));
        }
        http.get(&format!("/drive/v3/files/{file_id}"))
            .query(&[("alt", "media"), ("supportsAllDrives", "true")])
    };
    let response = http.send(request).await?;
    let written = write_atomically(response, root, dest_rel, overwrite).await?;
    Ok(json!({
        "file_id": file_id,
        "name": file.get("name").cloned().unwrap_or(Value::Null),
        "source_mime_type": mime,
        "format": format,
        "dest_path": dest_rel,
        "bytes": written.bytes,
        "sha256": written.sha256,
    }))
}

/// `google__drive_import`.
pub async fn import(http: &GoogleHttp<'_>, arguments: &Value, root: &Path) -> Result<Value> {
    let rel = string_arg(arguments, "path")?;
    let (source, bytes) = read_source_blocking(root, rel).await?;
    let source_mime = match optional_string(arguments, "source_mime_type")? {
        Some(mime) => validate_mime(mime)?.to_owned(),
        None => mime_from_extension(&source).to_owned(),
    };
    let target_mime = match optional_string(arguments, "convert_to")? {
        Some(kind) => Some(conversion_target(kind, &source_mime)?),
        None => None,
    };
    let name = match optional_string(arguments, "name")? {
        Some(name) => validate_name(name)?.to_owned(),
        None => source
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("import")
            .to_owned(),
    };
    let mut metadata = json!({
        "name": name,
        "mimeType": target_mime.clone().unwrap_or_else(|| source_mime.clone()),
        "appProperties": {"throttle_created": "1"},
    });
    if let Some(parent) = optional_string(arguments, "parent_id")? {
        metadata["parents"] = json!([validate_file_id(parent)?]);
    }
    let (boundary, body) = multipart_body(&metadata, &source_mime, &bytes)?;
    let request = http
        .post("/upload/drive/v3/files")
        .query(&[
            ("uploadType", "multipart"),
            ("supportsAllDrives", "true"),
            ("fields", UPLOAD_FIELDS),
        ])
        .header(
            reqwest::header::CONTENT_TYPE,
            format!("multipart/related; boundary={boundary}"),
        )
        .body(body);
    let created = http.json(http.send(request).await?).await?;
    Ok(render_upload(&created, bytes.len()))
}

/// `google__drive_update`.
pub async fn update(
    http: &GoogleHttp<'_>,
    arguments: &Value,
    root: &Path,
    lease: &IntegrationLease,
) -> Result<Value> {
    let file_id = validate_file_id(string_arg(arguments, "file_id")?)?;
    let rel = string_arg(arguments, "path")?;
    let (source, bytes) = read_source_blocking(root, rel).await?;
    let source_mime = match optional_string(arguments, "source_mime_type")? {
        Some(mime) => validate_mime(mime)?.to_owned(),
        None => mime_from_extension(&source).to_owned(),
    };
    let file = metadata(http, file_id, lease).await?;
    let profile = lease.claims.drive_scope_profile.as_str();
    if profile != "files_and_full" && !throttle_created(&file) {
        return Err(IntegrationRefusal::IntegrationDriveScopeInsufficient {
            profile: profile.to_owned(),
        }
        .into());
    }
    let (boundary, body) = multipart_body(&json!({}), &source_mime, &bytes)?;
    let request = http
        .patch(&format!("/upload/drive/v3/files/{file_id}"))
        .query(&[
            ("uploadType", "multipart"),
            ("supportsAllDrives", "true"),
            ("fields", UPLOAD_FIELDS),
        ])
        .header(
            reqwest::header::CONTENT_TYPE,
            format!("multipart/related; boundary={boundary}"),
        )
        .body(body);
    let updated = http.json(http.send(request).await?).await?;
    Ok(render_upload(&updated, bytes.len()))
}

// ---------------------------------------------------------------------------
// Shared pieces
// ---------------------------------------------------------------------------

/// `files.get` metadata, with a scope-shaped 404 rendered typed.
async fn metadata(http: &GoogleHttp<'_>, file_id: &str, lease: &IntegrationLease) -> Result<Value> {
    let request = http
        .get(&format!("/drive/v3/files/{file_id}"))
        .query(&[("fields", FILE_FIELDS), ("supportsAllDrives", "true")]);
    match http.send(request).await {
        Ok(response) => http.json(response).await,
        Err(error) => Err(scope_shaped(error, &lease.claims.drive_scope_profile)),
    }
}

/// Under `files`, Google hides every file the app did not create or open
/// behind a 404. That is a SCOPE answer, not an existence answer.
fn scope_shaped(error: anyhow::Error, profile: &str) -> anyhow::Error {
    let hidden = error
        .downcast_ref::<GoogleStatusError>()
        .is_some_and(|status| status.status == 404);
    if hidden && profile == "files" {
        IntegrationRefusal::IntegrationDriveScopeInsufficient {
            profile: profile.to_owned(),
        }
        .into()
    } else {
        error
    }
}

fn throttle_created(file: &Value) -> bool {
    file.pointer("/appProperties/throttle_created")
        .and_then(Value::as_str)
        == Some("1")
}

fn render_file(file: &Value, profile: &str) -> Value {
    let drive_can_edit = file
        .pointer("/capabilities/canEdit")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let created = throttle_created(file);
    json!({
        "file_id": file.get("id").cloned().unwrap_or(Value::Null),
        "name": file.get("name").cloned().unwrap_or(Value::Null),
        "mime_type": file.get("mimeType").cloned().unwrap_or(Value::Null),
        "modified_time": file.get("modifiedTime").cloned().unwrap_or(Value::Null),
        "web_view_link": file.get("webViewLink").cloned().unwrap_or(Value::Null),
        "size": file.get("size").cloned().unwrap_or(Value::Null),
        "owners": file
            .get("owners")
            .and_then(Value::as_array)
            .map(|owners| owners
                .iter()
                .filter_map(|o| o.get("emailAddress").cloned())
                .collect::<Vec<_>>())
            .unwrap_or_default(),
        "throttle_created": created,
        "can_edit": drive_can_edit && (created || profile == "files_and_full"),
    })
}

fn render_upload(file: &Value, bytes: usize) -> Value {
    json!({
        "file_id": file.get("id").cloned().unwrap_or(Value::Null),
        "name": file.get("name").cloned().unwrap_or(Value::Null),
        "mime_type": file.get("mimeType").cloned().unwrap_or(Value::Null),
        "web_view_link": file.get("webViewLink").cloned().unwrap_or(Value::Null),
        "throttle_created": throttle_created(file),
        "bytes": bytes,
    })
}

/// The multipart/related body Drive's `uploadType=multipart` takes: one JSON
/// metadata part, one media part, under a boundary minted per request.
///
/// A fixed boundary would let a workspace file that happens to contain
/// `--<boundary>` end the media part early at Google's parser — a silently
/// truncated upload reported as a whole one. Each body therefore gets a
/// fresh random boundary that is checked absent from the media; a
/// (practically impossible) repeated collision refuses rather than sends.
pub(super) fn multipart_body(
    metadata: &Value,
    media_mime: &str,
    media: &[u8],
) -> Result<(String, Vec<u8>)> {
    let candidates =
        std::iter::repeat_with(|| format!("throttle-{}", uuid::Uuid::new_v4().simple()))
            .take(MULTIPART_BOUNDARY_ATTEMPTS);
    let metadata_text = metadata.to_string();
    let boundary = pick_boundary(&[metadata_text.as_bytes(), media], candidates)
        .context("no multipart boundary absent from the upload body could be chosen")?;
    let mut body = Vec::with_capacity(media.len() + 512);
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata_text}\r\n\
             --{boundary}\r\nContent-Type: {media_mime}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(media);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok((boundary, body))
}

/// The first candidate whose delimiter (`--<boundary>`) occurs in none of
/// the `parts`, so each part can only end at its own delimiter.
pub(super) fn pick_boundary(
    parts: &[&[u8]],
    candidates: impl IntoIterator<Item = String>,
) -> Option<String> {
    candidates.into_iter().find(|boundary| {
        let delimiter = format!("--{boundary}");
        !parts.iter().any(|part| {
            part.windows(delimiter.len())
                .any(|window| window == delimiter.as_bytes())
        })
    })
}

/// `convert_to` × source MIME → the Google-native target. Anything outside
/// the table refuses rather than asking Drive to guess.
pub fn conversion_target(kind: &str, source_mime: &str) -> Result<String> {
    let allowed: &[&str] = match kind {
        "document" => &[DOCX, "text/markdown", "text/html"],
        "presentation" => &[PPTX],
        "spreadsheet" => &[XLSX, "text/csv"],
        other => bail!("unknown convert_to '{other}'"),
    };
    if !allowed.contains(&source_mime) {
        return Err(IntegrationRefusal::ConversionUnsupported {
            source_mime_type: source_mime.to_owned(),
            convert_to: kind.to_owned(),
            supported: allowed.iter().map(|mime| (*mime).to_owned()).collect(),
        }
        .into());
    }
    Ok(format!("{GOOGLE_NATIVE_PREFIX}{kind}"))
}

/// The typed `export_format_unavailable` refusal for `google__drive_export`.
fn export_format_unavailable(mime: &str, format: &str) -> anyhow::Error {
    IntegrationRefusal::ExportFormatUnavailable {
        mime_type: mime.to_owned(),
        format: format.to_owned(),
    }
    .into()
}

fn export_mime(native: &str, format: &str) -> Option<&'static str> {
    Some(match (native, format) {
        ("document", "pdf") | ("presentation", "pdf") | ("spreadsheet", "pdf") => "application/pdf",
        ("document", "docx") => DOCX,
        ("document", "md") => "text/markdown",
        ("document", "txt") | ("presentation", "txt") => "text/plain",
        ("document", "html") => "text/html",
        ("presentation", "pptx") => PPTX,
        ("spreadsheet", "xlsx") => XLSX,
        ("spreadsheet", "csv") => "text/csv",
        _ => return None,
    })
}

fn format_mime(format: &str) -> Option<&'static str> {
    Some(match format {
        "pdf" => "application/pdf",
        "docx" => DOCX,
        "pptx" => PPTX,
        "xlsx" => XLSX,
        "csv" => "text/csv",
        "md" => "text/markdown",
        "txt" => "text/plain",
        "html" => "text/html",
        _ => return None,
    })
}

pub(super) fn mime_from_extension(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("md" | "markdown") => "text/markdown",
        Some("html" | "htm") => "text/html",
        Some("csv") => "text/csv",
        Some("txt") => "text/plain",
        Some("pdf") => "application/pdf",
        Some("docx") => DOCX,
        Some("pptx") => PPTX,
        Some("xlsx") => XLSX,
        _ => "application/octet-stream",
    }
}

// ---------------------------------------------------------------------------
// Workspace paths
// ---------------------------------------------------------------------------

/// Lexically refuse anything that is not a plain relative path. The
/// canonical-prefix check below is the authority; this only keeps `..` and
/// absolute paths from ever reaching the filesystem.
fn relative_components(rel: &str) -> Result<Vec<&std::ffi::OsStr>> {
    let path = Path::new(rel);
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => components.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(IntegrationRefusal::PathOutsideWorkspace.into())
            }
        }
    }
    if components.is_empty() {
        return Err(IntegrationRefusal::PathOutsideWorkspace.into());
    }
    Ok(components)
}

/// The canonical-prefix check: `candidate` (already canonical) must lie under
/// the canonical workspace root. Every symlink escape resolves to a path
/// outside and refuses here.
fn ensure_within(root: &Path, candidate: &Path) -> Result<()> {
    if candidate.starts_with(root) {
        Ok(())
    } else {
        Err(IntegrationRefusal::PathOutsideWorkspace.into())
    }
}

/// Resolve `rel` as a destination under `root`. Each EXISTING parent
/// component is canonicalised and checked before the walk descends; with
/// `create`, a missing component is created only after its (checked) parent,
/// so nothing is ever created outside the root. Returns the destination path
/// (canonical parent + leaf).
fn resolve_destination(root: &Path, rel: &str, create: bool) -> Result<PathBuf> {
    let root = root
        .canonicalize()
        .context("the workspace root is unreadable")?;
    let components = relative_components(rel)?;
    let (leaf, parents) = components.split_last().expect("non-empty");
    let mut current = root.clone();
    let mut missing = false;
    for part in parents {
        let next = current.join(part);
        if !missing && std::fs::symlink_metadata(&next).is_err() {
            if !create {
                missing = true;
                current = next;
                continue;
            }
            std::fs::create_dir(&next).with_context(|| format!("create {}", next.display()))?;
        }
        if missing {
            current = next;
            continue;
        }
        let canonical = next
            .canonicalize()
            .context("resolve destination directory")?;
        ensure_within(&root, &canonical)?;
        if !canonical.is_dir() {
            bail!("{} is not a directory", Path::new(rel).display());
        }
        current = canonical;
    }
    let destination = current.join(leaf);
    if !missing && std::fs::symlink_metadata(&destination).is_ok() {
        let canonical = destination.canonicalize().context("resolve destination")?;
        ensure_within(&root, &canonical)?;
    }
    Ok(destination)
}

/// Read a workspace source file for upload: canonical, inside the root, a
/// regular file, and at most [`MAX_MULTIPART_UPLOAD_BYTES`] — all checked
/// BEFORE any request.
fn read_source(root: &Path, rel: &str) -> Result<(PathBuf, Vec<u8>)> {
    let canonical_root = root
        .canonicalize()
        .context("the workspace root is unreadable")?;
    relative_components(rel)?;
    let canonical = canonical_root
        .join(rel)
        .canonicalize()
        .with_context(|| format!("workspace file '{rel}' is unreadable"))?;
    ensure_within(&canonical_root, &canonical)?;
    let meta = std::fs::metadata(&canonical).context("stat workspace file")?;
    if !meta.is_file() {
        bail!("workspace path '{rel}' is not a regular file");
    }
    if meta.len() > MAX_MULTIPART_UPLOAD_BYTES as u64 {
        return Err(IntegrationRefusal::PayloadTooLarge {
            max_bytes: MAX_MULTIPART_UPLOAD_BYTES as u64,
        }
        .into());
    }
    let bytes = std::fs::read(&canonical).context("read workspace file")?;
    if bytes.len() > MAX_MULTIPART_UPLOAD_BYTES {
        return Err(IntegrationRefusal::PayloadTooLarge {
            max_bytes: MAX_MULTIPART_UPLOAD_BYTES as u64,
        }
        .into());
    }
    Ok((canonical, bytes))
}

/// [`read_source`] on the blocking pool: up to 5 MiB of `std::fs` must not
/// stall an async worker. Bounded by the family's dispatch permits.
pub(super) async fn read_source_blocking(root: &Path, rel: &str) -> Result<(PathBuf, Vec<u8>)> {
    let root = root.to_path_buf();
    let rel = rel.to_owned();
    tokio::task::spawn_blocking(move || read_source(&root, &rel))
        .await
        .context("workspace source read task failed")?
}

struct Written {
    bytes: u64,
    sha256: String,
}

/// Stream `response` into a temp file beside the destination and rename it
/// into place. A body over [`MAX_EXPORT_BYTES`] or a stream that fails
/// mid-way removes the temp file; the destination is never partially
/// written.
async fn write_atomically(
    response: reqwest::Response,
    root: &Path,
    rel: &str,
    overwrite: bool,
) -> Result<Written> {
    use futures_util::StreamExt as _;
    let too_large = || -> anyhow::Error {
        IntegrationRefusal::PayloadTooLarge {
            max_bytes: MAX_EXPORT_BYTES as u64,
        }
        .into()
    };
    if response
        .content_length()
        .is_some_and(|length| length > MAX_EXPORT_BYTES as u64)
    {
        return Err(too_large());
    }
    let destination = resolve_destination(root, rel, true)?;
    if std::fs::symlink_metadata(&destination).is_ok() && !overwrite {
        bail!("workspace path '{rel}' exists; pass overwrite:true to replace it");
    }
    let parent = destination
        .parent()
        .context("destination has no parent")?
        .to_path_buf();
    let temporary = parent.join(format!(
        ".{}.throttle-export-{}",
        destination
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("export"),
        uuid::Uuid::new_v4()
    ));
    let outcome: Result<Written> = async {
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .await
            .context("create export temp file")?;
        let mut digest = Sha256::new();
        let mut total = 0usize;
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|_| anyhow::anyhow!("google export body failed mid-stream"))?;
            total += chunk.len();
            if total > MAX_EXPORT_BYTES {
                return Err(too_large());
            }
            digest.update(&chunk);
            file.write_all(&chunk)
                .await
                .context("write export temp file")?;
        }
        file.sync_all().await.context("sync export temp file")?;
        Ok(Written {
            bytes: total as u64,
            sha256: hex::encode(digest.finalize()),
        })
    }
    .await;
    match outcome {
        Ok(written) => {
            tokio::fs::rename(&temporary, &destination)
                .await
                .context("rename export into place")?;
            Ok(written)
        }
        Err(error) => {
            let _ = tokio::fs::remove_file(&temporary).await;
            Err(error)
        }
    }
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

pub(super) fn string_arg<'a>(arguments: &'a Value, name: &str) -> Result<&'a str> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string argument '{name}'"))
}

pub(super) fn optional_string<'a>(arguments: &'a Value, name: &str) -> Result<Option<&'a str>> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => bail!("argument '{name}' must be a string"),
    }
}

/// Drive ids are URL-safe base64-ish tokens. Refusing anything else keeps an
/// id from smuggling a path segment or query into the request URL.
pub(super) fn validate_file_id(id: &str) -> Result<&str> {
    if id.is_empty()
        || id.len() > 256
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("file_id is not a Drive id");
    }
    Ok(id)
}

/// RFC 2045 `token` characters (no separators, no controls, no space).
fn is_mime_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b)
}

/// `source_mime_type` lands verbatim in a multipart part header, so it must
/// be a `type/subtype` token pair with at most a short `;`-parameter tail and
/// no CR, LF or other control byte — otherwise an argument could inject part
/// headers or a boundary terminator into the upload body. The descriptor's
/// `maxLength` is advisory: native dispatch never enforces `input_schema`.
fn validate_mime(value: &str) -> Result<&str> {
    let refuse = || anyhow::anyhow!("source_mime_type is not a type/subtype media type");
    if value.is_empty() || value.len() > 255 || value.bytes().any(|b| b.is_ascii_control()) {
        return Err(refuse());
    }
    let (essence, params) = match value.split_once(';') {
        Some((essence, params)) => (essence, Some(params)),
        None => (value, None),
    };
    let (kind, subtype) = essence.split_once('/').ok_or_else(refuse)?;
    if kind.is_empty()
        || subtype.is_empty()
        || !kind.bytes().all(is_mime_token_byte)
        || !subtype.bytes().all(is_mime_token_byte)
        || params.is_some_and(|p| p.len() > 128)
    {
        return Err(refuse());
    }
    Ok(value)
}

/// A Drive file name: 1..=512 bytes, no control bytes. (It travels inside
/// the serde-escaped JSON metadata part, so this is a bound, not an escape.)
fn validate_name(value: &str) -> Result<&str> {
    if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        bail!("name must be 1..=512 bytes with no control characters");
    }
    Ok(value)
}

/// Drive query-language string escape: backslash and single quote.
fn escape_query(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

/// `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`.
pub(super) fn is_rfc3339(value: &str) -> bool {
    let bytes = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        bytes
            .get(range)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
    };
    if bytes.len() < 20
        || !digits(0..4)
        || bytes[4] != b'-'
        || !digits(5..7)
        || bytes[7] != b'-'
        || !digits(8..10)
        || !(bytes[10] == b'T' || bytes[10] == b't')
        || !digits(11..13)
        || bytes[13] != b':'
        || !digits(14..16)
        || bytes[16] != b':'
        || !digits(17..19)
    {
        return false;
    }
    let mut rest = &value[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(fraction.len());
        if end == 0 {
            return false;
        }
        rest = &fraction[end..];
    }
    match rest.as_bytes() {
        [b'Z' | b'z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => [h1, h2, m1, m2].iter().all(|b| b.is_ascii_digit()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixture::imp::{BodyFraming, DriveFixture, FixtureFile, FixtureMode};
    use super::*;
    use crate::tool_gateway::registry::EffectClass;
    use crate::tool_gateway::runtime::google_test_support::*;

    fn refusal(error: &anyhow::Error) -> Option<&IntegrationRefusal> {
        error.downcast_ref::<IntegrationRefusal>()
    }

    fn binary_file(id: &str, bytes: usize) -> FixtureFile {
        FixtureFile {
            id: id.to_owned(),
            name: format!("{id}.pdf"),
            mime_type: "application/pdf".to_owned(),
            content: vec![b'%'; bytes],
            app_created: true,
            can_edit: true,
        }
    }

    fn listing(dir: &Path) -> Vec<String> {
        let mut names = std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    /// SABOTAGE-MARKER: drive_export_refuses_path_escape
    ///
    /// Two aliases, two roots, one runtime. `../x`, an absolute path, and a
    /// symlink inside the root pointing outside all refuse
    /// `path_outside_workspace` with nothing written; a legal export on the
    /// SECOND alias lands under the second root, never the first.
    /// Arm: drop the canonical-prefix check (`ensure_within`) ⇒ the symlink
    /// case writes outside ⇒ red.
    #[tokio::test]
    async fn drive_export_refuses_path_escape() {
        let drive = DriveFixture::start().await;
        let harness = runtime_harness(&drive, "export-escape", claims_all("files")).await;
        let outside = harness.root.parent().unwrap().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, harness.root.join("link")).unwrap();
        let absolute = outside.join("abs.md").display().to_string();
        for dest in [
            "../escaped.md",
            absolute.as_str(),
            "link/out.md",
            "link/deeper/out.md",
        ] {
            let error = harness
                .call(
                    "google__drive_export",
                    json!({"file_id":"file-created-1","format":"md","dest_path":dest}),
                )
                .await
                .expect_err(dest);
            assert_eq!(
                refusal(&error),
                Some(&IntegrationRefusal::PathOutsideWorkspace),
                "{dest}: {error:#}"
            );
        }
        assert!(
            listing(&outside).is_empty(),
            "nothing escaped: {:?}",
            listing(&outside)
        );
        assert!(!harness.root.parent().unwrap().join("escaped.md").exists());

        harness
            .call_in(
                SECOND_ALIAS,
                "google__drive_export",
                json!({"file_id":"file-created-1","format":"md","dest_path":"out/weekly.md"}),
            )
            .await
            .expect("a legal export on the second alias");
        assert_eq!(
            std::fs::read(harness.second_root.join("out/weekly.md")).unwrap(),
            b"# weekly\n"
        );
        assert!(
            !harness.root.join("out").exists(),
            "the first root is untouched"
        );
    }

    /// SABOTAGE-MARKER: drive_export_is_write_effect
    ///
    /// Export writes the workspace tree, so it is Write — `authorize_builtin`
    /// then demands `integration:write`. Arm: build it with `read_tool` ⇒ red.
    #[test]
    fn drive_export_is_write_effect() {
        let export = super::super::GoogleMcp::definitions()
            .into_iter()
            .find(|d| d.name == "google__drive_export")
            .unwrap();
        assert_eq!(export.annotation_effect(), Some(EffectClass::Write));
    }

    /// SABOTAGE-MARKER: drive_export_over_10mb_refuses
    ///
    /// A binary download has no upstream ceiling (only `files.export` does),
    /// so the tool's own cap is the bound. This is the `Content-Length`
    /// branch of `write_atomically`: the refusal fires before the body is
    /// read, so the fixture serves only a few metered chunks. Arm: delete the
    /// `content_length()` check ⇒ the stream loop reads past the cap before
    /// refusing ⇒ the served-bytes assertion reds.
    #[tokio::test]
    async fn drive_export_over_10mb_refuses() {
        let drive = DriveFixture::start().await;
        drive.set_framing(BodyFraming::Sized);
        drive.add_file(binary_file("file-big-pdf", MAX_EXPORT_BYTES + 1));
        let harness = runtime_harness(&drive, "export-cap", claims_all("files")).await;
        let error = harness
            .call(
                "google__drive_export",
                json!({"file_id":"file-big-pdf","format":"original","dest_path":"big.pdf"}),
            )
            .await
            .expect_err("over the cap");
        assert_eq!(
            refusal(&error),
            Some(&IntegrationRefusal::PayloadTooLarge {
                max_bytes: 10_000_000
            })
        );
        assert!(
            listing(&harness.root).is_empty(),
            "{:?}",
            listing(&harness.root)
        );
        let served = drive.served_body_bytes();
        assert!(
            served < MAX_EXPORT_BYTES / 2,
            "the header branch must refuse before reading the body; the fixture served {served} bytes"
        );
    }

    /// SABOTAGE-MARKER: drive_export_over_10mb_refuses_chunked
    ///
    /// The stream-accumulation branch of `write_atomically`, on a download
    /// that arrives without `Content-Length`: the header check cannot fire,
    /// so only the running total bounds it, and the temp file it had begun
    /// must be removed. Arm: delete the `total > MAX_EXPORT_BYTES` check ⇒
    /// the export succeeds and `big.pdf` lands in the root ⇒ red.
    #[tokio::test]
    async fn drive_export_over_10mb_refuses_chunked() {
        let drive = DriveFixture::start().await;
        drive.set_framing(BodyFraming::Chunked);
        drive.add_file(binary_file("file-big-pdf", MAX_EXPORT_BYTES + 1));
        let harness = runtime_harness(&drive, "export-cap-chunked", claims_all("files")).await;
        let error = harness
            .call(
                "google__drive_export",
                json!({"file_id":"file-big-pdf","format":"original","dest_path":"big.pdf"}),
            )
            .await
            .expect_err("over the cap");
        assert_eq!(
            refusal(&error),
            Some(&IntegrationRefusal::PayloadTooLarge {
                max_bytes: 10_000_000
            })
        );
        assert!(
            listing(&harness.root).is_empty(),
            "no destination and no temp file may remain: {:?}",
            listing(&harness.root)
        );
        let served = drive.served_body_bytes();
        assert!(
            served > MAX_EXPORT_BYTES,
            "the refusal must come from the stream loop, past the cap; the fixture served {served} bytes"
        );
    }

    /// SABOTAGE-MARKER: drive_export_native_over_10mb_is_googles_403_typed
    ///
    /// A Google-native export over 10 MB is refused UPSTREAM, as Google's
    /// `403 exportSizeLimitExceeded` (the fixture answers the documented JSON
    /// shape, and the tool's own cap never runs because no body arrives).
    /// That must still reach the agent as `payload_too_large`, not an untyped
    /// HTTP 403 string. Arm: drop the `exportSizeLimitExceeded` arm of
    /// `http.rs::forbidden_reason` ⇒ the error is a `GoogleStatusError` ⇒ red.
    #[tokio::test]
    async fn drive_export_native_over_10mb_is_googles_403_typed() {
        let drive = DriveFixture::start().await;
        drive.add_file(FixtureFile {
            id: "file-huge-doc".to_owned(),
            name: "huge".to_owned(),
            mime_type: "application/vnd.google-apps.document".to_owned(),
            content: vec![b'a'; MAX_EXPORT_BYTES + 1],
            app_created: true,
            can_edit: true,
        });
        let harness = runtime_harness(&drive, "export-native-cap", claims_all("files")).await;
        let error = harness
            .call(
                "google__drive_export",
                json!({"file_id":"file-huge-doc","format":"pdf","dest_path":"huge.pdf"}),
            )
            .await
            .expect_err("Google refuses the export");
        assert_eq!(
            refusal(&error),
            Some(&IntegrationRefusal::PayloadTooLarge {
                max_bytes: 10_000_000
            })
        );
        assert!(
            drive.requests().iter().any(|r| r.path.ends_with("/export")),
            "the refusal came from the export request, not a local pre-check"
        );
        assert!(
            listing(&harness.root).is_empty(),
            "{:?}",
            listing(&harness.root)
        );
    }

    /// SABOTAGE-MARKER: drive_export_original_refuses_google_native
    ///
    /// Arm: fall through to `alt=media` for a Google-native file ⇒ the
    /// fixture records the media request ⇒ red.
    #[tokio::test]
    async fn drive_export_original_refuses_google_native() {
        let drive = DriveFixture::start().await;
        let harness = runtime_harness(&drive, "export-original", claims_all("files")).await;
        let error = harness
            .call(
                "google__drive_export",
                json!({"file_id":"file-created-1","format":"original","dest_path":"x.gdoc"}),
            )
            .await
            .expect_err("no original bytes");
        assert_eq!(
            refusal(&error),
            Some(&IntegrationRefusal::ExportFormatUnavailable {
                mime_type: "application/vnd.google-apps.document".to_owned(),
                format: "original".to_owned(),
            }),
            "{error:#}"
        );
        assert!(
            !drive
                .requests()
                .iter()
                .any(|r| r.query.get("alt").map(String::as_str) == Some("media")),
            "no alt=media request may be made"
        );
        assert!(listing(&harness.root).is_empty());
    }

    /// SABOTAGE-MARKER: drive_export_writes_temp_then_renames_under_root
    ///
    /// A body that fails mid-stream leaves neither the destination nor a
    /// temp file; a whole body lands byte-exact.
    #[tokio::test]
    async fn drive_export_writes_temp_then_renames_under_root() {
        let drive = DriveFixture::start().await;
        drive.add_file(binary_file("file-small-pdf", 64 * 1024));
        let harness = runtime_harness(&drive, "export-atomic", claims_all("files")).await;
        drive.set_mode(FixtureMode::TruncatedMedia);
        let args = json!({"file_id":"file-small-pdf","format":"pdf","dest_path":"docs/a.pdf"});
        let error = harness
            .call("google__drive_export", args.clone())
            .await
            .expect_err("a truncated body fails");
        assert!(
            format!("{error:#}").contains("mid-stream"),
            "the failure must be the BODY, after the temp file exists: {error:#}"
        );
        assert!(harness.root.join("docs").is_dir(), "the write had started");
        assert!(!harness.root.join("docs/a.pdf").exists(), "no partial file");
        assert!(
            listing(&harness.root.join("docs")).is_empty(),
            "no temp file left behind: {:?}",
            listing(&harness.root.join("docs"))
        );
        drive.set_mode(FixtureMode::Normal);
        let done = harness
            .call("google__drive_export", args.clone())
            .await
            .expect("a whole body exports");
        assert_eq!(done["bytes"], 64 * 1024);
        assert_eq!(
            std::fs::read(harness.root.join("docs/a.pdf"))
                .unwrap()
                .len(),
            64 * 1024
        );
        assert_eq!(
            listing(&harness.root.join("docs")),
            vec!["a.pdf".to_owned()]
        );
        // An existing destination is not replaced without `overwrite`.
        assert!(harness.call("google__drive_export", args).await.is_err());
    }

    /// SABOTAGE-MARKER: drive_import_conversion_mime_table
    ///
    /// Each `convert_to` × source MIME records the Google-native target type,
    /// `appProperties.throttle_created == "1"`, and an explicit `fields=`
    /// carrying `webViewLink`; the result returns `web_view_link`. An
    /// unsupported pairing refuses before any request.
    #[tokio::test]
    async fn drive_import_conversion_mime_table() {
        let drive = DriveFixture::start().await;
        let harness = runtime_harness(&drive, "import-table", claims_all("files")).await;
        let cases = [
            ("document", "a.md", "text/markdown"),
            ("document", "a.html", "text/html"),
            ("document", "a.docx", DOCX),
            ("presentation", "a.pptx", PPTX),
            ("spreadsheet", "a.csv", "text/csv"),
            ("spreadsheet", "a.xlsx", XLSX),
        ];
        for (kind, file, source_mime) in cases {
            std::fs::write(harness.root.join(file), b"content").unwrap();
            let before = drive.requests().len();
            let result = harness
                .call(
                    "google__drive_import",
                    json!({"path": file, "convert_to": kind}),
                )
                .await
                .unwrap_or_else(|e| panic!("{kind} <- {file}: {e:#}"));
            let recorded = drive.requests()[before..]
                .iter()
                .find(|r| r.method == "POST")
                .cloned()
                .expect("a multipart POST");
            assert_eq!(recorded.path, "/upload/drive/v3/files");
            assert_eq!(
                recorded.query.get("uploadType").map(String::as_str),
                Some("multipart")
            );
            assert!(recorded.query["fields"]
                .split(',')
                .any(|f| f == "webViewLink"));
            let metadata = recorded.metadata.expect("metadata part");
            assert_eq!(
                metadata["mimeType"],
                format!("application/vnd.google-apps.{kind}")
            );
            assert_eq!(metadata["appProperties"]["throttle_created"], "1");
            assert_eq!(recorded.media_mime.as_deref(), Some(source_mime));
            assert!(result["web_view_link"]
                .as_str()
                .is_some_and(|l| !l.is_empty()));
            assert_eq!(result["throttle_created"], true);
        }
        std::fs::write(harness.root.join("b.md"), b"x").unwrap();
        let before = drive.requests().len();
        let error = harness
            .call(
                "google__drive_import",
                json!({"path":"b.md","convert_to":"presentation"}),
            )
            .await
            .expect_err("markdown does not convert to slides");
        assert!(
            matches!(
                refusal(&error),
                Some(IntegrationRefusal::ConversionUnsupported { source_mime_type, convert_to, .. })
                    if source_mime_type == "text/markdown" && convert_to == "presentation"
            ),
            "{error:#}"
        );
        assert_eq!(drive.requests().len(), before, "refused before any request");
    }

    /// SABOTAGE-MARKER: drive_import_over_5mib_refuses_typed
    ///
    /// Arm: drop the pre-flight size check ⇒ a request reaches the fixture ⇒
    /// red.
    #[tokio::test]
    async fn drive_import_over_5mib_refuses_typed() {
        let drive = DriveFixture::start().await;
        let harness = runtime_harness(&drive, "import-cap", claims_all("files")).await;
        std::fs::write(
            harness.root.join("big.csv"),
            vec![b'a'; MAX_MULTIPART_UPLOAD_BYTES + 1],
        )
        .unwrap();
        let error = harness
            .call(
                "google__drive_import",
                json!({"path":"big.csv","convert_to":"spreadsheet"}),
            )
            .await
            .expect_err("over 5 MiB");
        assert_eq!(
            refusal(&error),
            Some(&IntegrationRefusal::PayloadTooLarge {
                max_bytes: 5 * 1024 * 1024
            })
        );
        assert!(
            drive.requests().is_empty(),
            "ZERO requests: {:?}",
            drive.requests().len()
        );
    }

    /// SABOTAGE-MARKER: drive_import_and_update_store_boundary_bearing_content_whole
    ///
    /// A workspace file whose bytes contain a multipart delimiter — here the
    /// fixed boundary the first W3 cut used, plus a generic `--` line — must
    /// land in Drive byte-exact on import AND on update, and the reported
    /// `bytes` must equal what Drive stored. Arm: go back to one fixed
    /// boundary ⇒ the fixture's parser (which, like Google's, ends the media
    /// part at the first closing delimiter) stores a truncated body ⇒ red.
    #[tokio::test]
    async fn drive_import_and_update_store_boundary_bearing_content_whole() {
        let drive = DriveFixture::start().await;
        let harness = runtime_harness(&drive, "import-boundary", claims_all("files")).await;
        let source: &[u8] = b"line one\r\n--throttle-drive-multipart-7d1f3c--\r\n\
            tail after the old delimiter\r\n--\r\nend\n";
        std::fs::write(harness.root.join("notes.md"), source).unwrap();
        let created = harness
            .call(
                "google__drive_import",
                json!({"path":"notes.md","convert_to":"document"}),
            )
            .await
            .expect("import succeeds");
        let id = created["file_id"].as_str().expect("file id").to_owned();
        let stored = drive.file(&id).expect("fixture stored the upload").content;
        assert_eq!(stored, source, "Drive must store the whole source");
        assert_eq!(created["bytes"], stored.len());

        let updated_source = [source, b"appended\r\n--throttle-x--\r\n".as_slice()].concat();
        std::fs::write(harness.root.join("notes.md"), &updated_source).unwrap();
        let updated = harness
            .call(
                "google__drive_update",
                json!({"file_id": id, "path":"notes.md"}),
            )
            .await
            .expect("update of an app-created file succeeds");
        let stored = drive.file(&id).expect("still stored").content;
        assert_eq!(
            stored, updated_source,
            "the update must store the whole source"
        );
        assert_eq!(updated["bytes"], stored.len());

        let boundaries: Vec<String> = drive
            .requests()
            .iter()
            .filter(|r| r.path.starts_with("/upload/"))
            .filter_map(|r| r.content_type.clone())
            .collect();
        assert_eq!(boundaries.len(), 2, "{boundaries:?}");
        assert_ne!(boundaries[0], boundaries[1], "a fresh boundary per request");
    }

    /// `pick_boundary` skips a candidate whose delimiter occurs in any part
    /// and refuses (None) when every candidate collides.
    #[test]
    fn pick_boundary_skips_colliding_candidates() {
        let media: &[u8] = b"a\r\n--taken--\r\nb";
        let meta: &[u8] = b"{\"name\":\"--also\"}";
        assert_eq!(
            pick_boundary(
                &[meta, media],
                ["taken".to_owned(), "also".to_owned(), "free".to_owned()]
            ),
            Some("free".to_owned())
        );
        assert_eq!(
            pick_boundary(&[meta, media], ["taken".to_owned(), "also".to_owned()]),
            None
        );
    }

    /// SABOTAGE-MARKER: drive_files_profile_refuses_foreign_file_typed
    ///
    /// Under `files` a foreign file is Google's 404; the tool says WHY.
    /// Arm: return the 404 as a plain error ⇒ red.
    #[tokio::test]
    async fn drive_files_profile_refuses_foreign_file_typed() {
        let drive = DriveFixture::start().await;
        let harness = runtime_harness(&drive, "files-profile", claims_all("files")).await;
        let error = harness
            .call("google__drive_get", json!({"file_id":"file-foreign-1"}))
            .await
            .expect_err("hidden under files");
        assert_eq!(
            refusal(&error),
            Some(&IntegrationRefusal::IntegrationDriveScopeInsufficient {
                profile: "files".to_owned()
            })
        );
        let own = harness
            .call("google__drive_get", json!({"file_id":"file-created-1"}))
            .await
            .expect("an app-created file is visible");
        assert_eq!(own["can_edit"], true);
        assert_eq!(own["owners"][0], "person@example.test");

        // Under files_and_readall the foreign file reads, but can_edit folds
        // the profile in.
        let drive = DriveFixture::start().await;
        let harness =
            runtime_harness(&drive, "readall-profile", claims_all("files_and_readall")).await;
        let foreign = harness
            .call("google__drive_get", json!({"file_id":"file-foreign-1"}))
            .await
            .expect("readall sees it");
        assert_eq!(foreign["can_edit"], false);
    }

    /// SABOTAGE-MARKER: drive_update_refuses_pre_existing_file_under_files_profiles
    ///
    /// Arm: skip the `throttle_created` check ⇒ a PATCH reaches the fixture
    /// under `files_and_readall` ⇒ red.
    #[tokio::test]
    async fn drive_update_refuses_pre_existing_file_under_files_profiles() {
        for profile in ["files", "files_and_readall"] {
            let drive = DriveFixture::start().await;
            let harness = runtime_harness(&drive, "update-profile", claims_all(profile)).await;
            std::fs::write(harness.root.join("weekly.md"), b"# new\n").unwrap();
            let error = harness
                .call(
                    "google__drive_update",
                    json!({"file_id":"file-foreign-1","path":"weekly.md"}),
                )
                .await
                .expect_err(profile);
            assert_eq!(
                refusal(&error),
                Some(&IntegrationRefusal::IntegrationDriveScopeInsufficient {
                    profile: profile.to_owned()
                }),
                "{profile}: {error:#}"
            );
            assert!(
                !drive.requests().iter().any(|r| r.method == "PATCH"),
                "{profile}: no update request may be made"
            );
            harness
                .call(
                    "google__drive_update",
                    json!({"file_id":"file-created-1","path":"weekly.md"}),
                )
                .await
                .unwrap_or_else(|e| panic!("{profile}: an app-created file updates: {e:#}"));
            assert_eq!(drive.file("file-created-1").unwrap().content, b"# new\n");
        }
        let drive = DriveFixture::start().await;
        let harness = runtime_harness(&drive, "update-full", claims_all("files_and_full")).await;
        std::fs::write(harness.root.join("weekly.md"), b"# full\n").unwrap();
        harness
            .call(
                "google__drive_update",
                json!({"file_id":"file-foreign-1","path":"weekly.md"}),
            )
            .await
            .expect("files_and_full updates a pre-existing file");
    }

    #[tokio::test]
    async fn drive_search_is_bounded_and_folds_can_edit() {
        let drive = DriveFixture::start().await;
        let harness = runtime_harness(&drive, "search", claims_all("files")).await;
        let found = harness
            .call(
                "google__drive_search",
                json!({"query":"weekly O'Brien","limit":5,"mime_type":"document"}),
            )
            .await
            .expect("search");
        assert_eq!(
            found["files"].as_array().unwrap().len(),
            1,
            "files hides the foreign one"
        );
        let request = drive.requests().pop().unwrap();
        assert_eq!(request.query["pageSize"], "5");
        assert!(
            request.query["q"].contains("O\\'Brien"),
            "{}",
            request.query["q"]
        );
        for bad in [
            json!({"query":""}),
            json!({"query":"x","limit":51}),
            json!({"query":"x","modified_after":"yesterday"}),
        ] {
            assert!(harness.call("google__drive_search", bad).await.is_err());
        }
    }

    #[test]
    fn rfc3339_and_file_id_validation() {
        assert!(is_rfc3339("2026-09-01T00:00:00Z"));
        assert!(is_rfc3339("2026-09-01T00:00:00.123+02:00"));
        assert!(!is_rfc3339("2026-09-01"));
        assert!(validate_file_id("abc_DEF-123").is_ok());
        assert!(validate_file_id("../x").is_err());
        assert!(validate_file_id("a?b").is_err());
    }

    /// SABOTAGE-MARKER: drive_import_refuses_crlf_in_source_mime_type
    ///
    /// `source_mime_type` is written verbatim into a multipart part header,
    /// so a CR/LF (or a non-`type/subtype` value, or an unbounded one) must
    /// refuse BEFORE any upload request is made — on `drive_import` and on
    /// `drive_update` — and an over-long or empty `name` refuses too.
    /// Arm: drop `validate_mime` ⇒ the injected header reaches the fixture's
    /// recorded upload ⇒ the "no request" assert fails ⇒ red.
    #[tokio::test]
    async fn drive_import_refuses_crlf_in_source_mime_type() {
        let drive = DriveFixture::start().await;
        let harness = runtime_harness(&drive, "mime-crlf", claims_all("files")).await;
        std::fs::write(harness.root.join("weekly.md"), b"# w\n").unwrap();
        let injected = "text/plain\r\nX-Injected: 1\r\n\r\n--throttle";
        let too_long = format!("text/{}", "a".repeat(260));
        for bad in [
            injected,
            "text",
            "/plain",
            "text/",
            "te xt/plain",
            too_long.as_str(),
        ] {
            assert!(
                harness
                    .call(
                        "google__drive_import",
                        json!({"path":"weekly.md","source_mime_type":bad}),
                    )
                    .await
                    .is_err(),
                "import accepted source_mime_type {bad:?}"
            );
            assert!(
                harness
                    .call(
                        "google__drive_update",
                        json!({"file_id":"file-created-1","path":"weekly.md","source_mime_type":bad}),
                    )
                    .await
                    .is_err(),
                "update accepted source_mime_type {bad:?}"
            );
        }
        let long_name = "n".repeat(513);
        for bad in ["", long_name.as_str(), "a\nb"] {
            assert!(
                harness
                    .call(
                        "google__drive_import",
                        json!({"path":"weekly.md","name":bad}),
                    )
                    .await
                    .is_err(),
                "import accepted name {bad:?}"
            );
        }
        assert!(
            !drive
                .requests()
                .iter()
                .any(|r| r.method == "POST" || r.method == "PATCH"),
            "a refused mime or name must not reach the upload endpoint"
        );
        // The ordinary parameterised form still uploads.
        harness
            .call(
                "google__drive_import",
                json!({"path":"weekly.md","source_mime_type":"text/markdown; charset=UTF-8"}),
            )
            .await
            .expect("a well-formed media type imports");
        let upload = drive
            .requests()
            .into_iter()
            .rfind(|r| r.method == "POST")
            .expect("the upload was recorded");
        assert_eq!(
            upload.media_mime.as_deref(),
            Some("text/markdown; charset=UTF-8")
        );
    }
}
