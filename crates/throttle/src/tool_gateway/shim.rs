//! Machine-facing stdio to loopback-HTTP frontend.

use anyhow::{bail, Context, Result};
use futures_util::StreamExt as _;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use super::registry::{OperatorRegistry, RegistryPaths, RegistryStateStore};

pub async fn serve(
    paths: &RegistryPaths,
    managed_tokens: &throttle_base::ManagedLocalClientTokens,
    attachment: &str,
    workspace_override: Option<&str>,
    force_global: bool,
) -> Result<()> {
    let registry = OperatorRegistry::load(&paths.operator)?
        .context("tool gateway is not configured; create tool-registry.toml first")?;
    if !registry.gateway.enabled {
        bail!("tool gateway is disabled")
    }
    let workspace = match (force_global, workspace_override) {
        (true, _) => None,
        (false, Some(alias)) => Some(alias.to_owned()),
        (false, None) => detect_workspace_alias(paths)?,
    };
    let base = format!("http://{}", registry.gateway.listen);
    let url = workspace.as_ref().map_or_else(
        || format!("{base}/mcp"),
        |alias| format!("{base}/mcp/w/{alias}"),
    );
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        if line.len() > registry.gateway.max_request_bytes {
            bail!("tool-shim request exceeds the configured bound");
        }
        let request: serde_json::Value = match serde_json::from_str(&line) {
            Ok(request) => request,
            Err(_) => continue,
        };
        let method = request.get("method").and_then(serde_json::Value::as_str);
        let mut outgoing = client
            .post(&url)
            .bearer_auth(managed_tokens.tool_gateway())
            .header("x-throttle-attachment", attachment)
            .header("Mcp-Protocol-Version", client_revision(&request))
            .json(&request);
        if let Some(method) = method {
            outgoing = outgoing.header("Mcp-Method", method);
        }
        if method == Some("tools/call") {
            if let Some(name) = request
                .get("params")
                .and_then(|params| params.get("name"))
                .and_then(serde_json::Value::as_str)
            {
                outgoing = outgoing.header("Mcp-Name", name);
            }
        }
        let response = outgoing
            .send()
            .await
            .context("tool gateway is not running; start Throttle before using tool-shim")?;
        if response.status() == reqwest::StatusCode::ACCEPTED {
            continue;
        }
        if !response.status().is_success() {
            bail!("tool gateway returned HTTP {}", response.status());
        }
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if bytes.len().saturating_add(chunk.len()) > registry.gateway.max_output_bytes {
                bail!("tool-shim response exceeds the configured bound");
            }
            bytes.extend_from_slice(&chunk);
        }
        stdout.write_all(&bytes).await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }
    Ok(())
}

fn client_revision(request: &serde_json::Value) -> &str {
    request
        .get("_meta")
        .and_then(|meta| meta.get("protocolVersion"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            request
                .get("params")
                .and_then(|params| params.get("protocolVersion"))
                .and_then(serde_json::Value::as_str)
        })
        .unwrap_or("2024-11-05")
}

fn detect_workspace_alias(paths: &RegistryPaths) -> Result<Option<String>> {
    let root = nearest_workspace_root(&std::env::current_dir()?)?;
    let canonical = root.canonicalize()?;
    let state = RegistryStateStore::new(paths.state.clone()).load()?;
    Ok(state
        .workspaces
        .iter()
        .find(|binding| binding.canonical_root == canonical)
        .map(|binding| binding.alias.clone()))
}

fn nearest_workspace_root(start: &Path) -> Result<PathBuf> {
    let mut current = start.canonicalize()?;
    let fallback = current.clone();
    loop {
        if current.join(".git").exists() {
            return Ok(current);
        }
        if !current.pop() {
            return Ok(fallback);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_revision_prefers_per_request_metadata() {
        let request = serde_json::json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"tools/list",
            "_meta":{"protocolVersion":"2026-07-28"}
        });
        assert_eq!(client_revision(&request), "2026-07-28");
    }
}
