//! Bounded MCP JSON-RPC shapes and revision adaptation helpers.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

use super::registry::EffectClass;

pub const NATIVE_REVISION: &str = "2026-07-28";
pub const SUPPORTED_REVISIONS: [&str; 4] =
    [NATIVE_REVISION, "2025-11-25", "2025-06-18", "2024-11-05"];
pub const MAX_DESCRIPTION_BYTES: usize = 2_048;
pub const MAX_TOOL_COUNT_PER_SERVER: usize = 4_096;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestEnvelope {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default, rename = "_meta")]
    pub meta: Map<String, Value>,
}

impl RequestEnvelope {
    pub fn parse(value: Value) -> Result<Self> {
        let request: Self =
            serde_json::from_value(value).context("invalid MCP request envelope")?;
        if request.jsonrpc != "2.0" {
            bail!("MCP JSON-RPC version must be 2.0");
        }
        if request.method.is_empty() || request.method.len() > 256 {
            bail!("MCP method is empty or oversized");
        }
        Ok(request)
    }

    pub fn client_revision(&self) -> Option<&str> {
        self.meta
            .get("protocolVersion")
            .and_then(Value::as_str)
            .or_else(|| self.params.get("protocolVersion").and_then(Value::as_str))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ToolDescriptor {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    #[serde(skip_serializing_if = "Option::is_none", rename = "outputSchema")]
    pub output_schema: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
}

impl ToolDescriptor {
    pub fn parse(value: Value) -> Result<Self> {
        let object = value
            .as_object()
            .context("downstream tool definition is not an object")?;
        let name = object
            .get("name")
            .and_then(Value::as_str)
            .context("downstream tool definition has no name")?;
        if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
            bail!("downstream tool name is empty, oversized, or contains control bytes");
        }
        let description = object
            .get("description")
            .and_then(Value::as_str)
            .map(truncate_utf8)
            .transpose()?;
        let input_schema = object
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(|| json!({"type":"object"}));
        if !input_schema.is_object() {
            bail!("downstream tool '{name}' inputSchema is not an object");
        }
        let output_schema = object.get("outputSchema").cloned();
        if output_schema
            .as_ref()
            .is_some_and(|value| !value.is_object())
        {
            bail!("downstream tool '{name}' outputSchema is not an object");
        }
        let annotations = object.get("annotations").cloned();
        if annotations.as_ref().is_some_and(|value| !value.is_object()) {
            bail!("downstream tool '{name}' annotations are not an object");
        }
        Ok(Self {
            name: name.to_owned(),
            description,
            input_schema,
            output_schema,
            annotations,
        })
    }

    pub fn schema_digest(&self) -> Result<String> {
        canonical_digest(&json!({
            "inputSchema": self.input_schema,
            "outputSchema": self.output_schema,
        }))
    }

    pub fn annotation_digest(&self) -> Result<Option<String>> {
        self.annotations.as_ref().map(canonical_digest).transpose()
    }

    pub fn annotation_effect(&self) -> Option<EffectClass> {
        let annotations = self.annotations.as_ref()?.as_object()?;
        if annotations.get("destructiveHint").and_then(Value::as_bool) == Some(true)
            || annotations.get("readOnlyHint").and_then(Value::as_bool) == Some(false)
        {
            Some(EffectClass::Write)
        } else {
            None
        }
    }
}

fn truncate_utf8(value: &str) -> Result<String> {
    if value.chars().any(|ch| ch == '\0') {
        bail!("downstream tool description contains a NUL byte");
    }
    if value.len() <= MAX_DESCRIPTION_BYTES {
        return Ok(value.to_owned());
    }
    let mut boundary = MAX_DESCRIPTION_BYTES;
    while !value.is_char_boundary(boundary) {
        boundary -= 1;
    }
    Ok(value[..boundary].to_owned())
}

/// A native Read descriptor: `readOnlyHint:true`, so `annotation_effect`
/// yields no write evidence and `native_tools` resolves it to
/// `EffectClass::Read`. Shared by every workspace-native family
/// (governance, capacity, credential, google) so the annotation shape — and
/// therefore the digest pins over it — cannot drift between families.
#[must_use]
pub fn read_tool(name: &str, description: &str, input_schema: Value) -> ToolDescriptor {
    ToolDescriptor {
        name: name.to_owned(),
        description: Some(description.to_owned()),
        input_schema,
        output_schema: None,
        annotations: Some(json!({"readOnlyHint":true})),
    }
}

/// A native non-destructive Write descriptor (`readOnlyHint:false`,
/// `destructiveHint:false`) — resolved to `EffectClass::Write`, so
/// `authorize_builtin` consults the family's workspace grant.
#[must_use]
pub fn write_tool(name: &str, description: &str, input_schema: Value) -> ToolDescriptor {
    ToolDescriptor {
        name: name.to_owned(),
        description: Some(description.to_owned()),
        input_schema,
        output_schema: None,
        annotations: Some(json!({"readOnlyHint":false,"destructiveHint":false})),
    }
}

/// A native DESTRUCTIVE Write descriptor (`readOnlyHint:false`,
/// `destructiveHint:true`). Resolves to [`EffectClass::Write`] exactly as
/// [`write_tool`] does — so `authorize_builtin`'s `"integration:write"` arm
/// applies unchanged — but the extra hint tells a harness this call is not
/// undoable by re-running it: `google__gmail_send` puts a message in
/// someone's inbox, `google__calendar_event_delete` removes an event other
/// people hold. A THIRD pinned annotation digest, distinct from the Read and
/// Write ones, so a tool cannot slide between the two shapes unreviewed.
#[must_use]
pub fn destructive_write_tool(
    name: &str,
    description: &str,
    input_schema: Value,
) -> ToolDescriptor {
    ToolDescriptor {
        name: name.to_owned(),
        description: Some(description.to_owned()),
        input_schema,
        output_schema: None,
        annotations: Some(json!({"readOnlyHint":false,"destructiveHint":true})),
    }
}

pub fn parse_tools_result(result: &Value) -> Result<Vec<ToolDescriptor>> {
    let tools = result
        .get("tools")
        .and_then(Value::as_array)
        .context("downstream tools/list result has no tools array")?;
    if tools.len() > MAX_TOOL_COUNT_PER_SERVER {
        bail!("downstream tools/list exceeds the per-server tool limit");
    }
    let mut parsed = tools
        .iter()
        .cloned()
        .map(ToolDescriptor::parse)
        .collect::<Result<Vec<_>>>()?;
    parsed.sort_by(|a, b| a.name.cmp(&b.name));
    if parsed.windows(2).any(|pair| pair[0].name == pair[1].name) {
        bail!("downstream tools/list contains duplicate tool names");
    }
    Ok(parsed)
}

pub fn select_downstream_revision(offered: &[String]) -> Result<&str> {
    SUPPORTED_REVISIONS
        .into_iter()
        .find(|revision| offered.iter().any(|candidate| candidate == revision))
        .context("downstream server has no supported MCP revision")
}

pub fn success(id: Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

pub fn error(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
    let mut error = json!({"code":code,"message":message.into()});
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({"jsonrpc":"2.0","id":id,"error":error})
}

pub fn tool_result(id: Value, value: Value) -> Value {
    if value.get("content").and_then(Value::as_array).is_some() {
        let mut result = value;
        if result.get("resultType").is_none() {
            result["resultType"] = Value::String("complete".to_owned());
        }
        return success(id, result);
    }
    success(
        id,
        json!({
            "content":[{"type":"text","text":serde_json::to_string_pretty(&value).unwrap_or_else(|_| "null".to_owned())}],
            "structuredContent": value,
            "resultType":"complete"
        }),
    )
}

pub fn tool_error(id: Value, message: impl Into<String>) -> Value {
    success(
        id,
        json!({
            "isError":true,
            "content":[{"type":"text","text":message.into()}],
            "resultType":"complete"
        }),
    )
}

pub fn response_result(value: Value) -> Result<Value> {
    if let Some(error) = value.get("error") {
        bail!("downstream MCP error: {}", compact_json(error));
    }
    value
        .get("result")
        .cloned()
        .context("downstream MCP response has neither result nor error")
}

pub fn canonical_digest(value: &Value) -> Result<String> {
    let canonical = canonicalize(value);
    let bytes = serde_json::to_vec(&canonical).context("encode canonical MCP JSON")?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let ordered = object
                .iter()
                .map(|(key, value)| (key.clone(), canonicalize(value)))
                .collect::<BTreeMap<_, _>>();
            serde_json::to_value(ordered).expect("BTreeMap JSON serialization cannot fail")
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
        _ => value.clone(),
    }
}

fn compact_json(value: &Value) -> String {
    let mut rendered = serde_json::to_string(value).unwrap_or_else(|_| "invalid error".to_owned());
    if rendered.len() > 2_048 {
        rendered.truncate(2_048);
        rendered.push('…');
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ProtocolFixture {
        source: String,
        source_commit: String,
        recorded_at: String,
        revisions: Vec<RevisionFixture>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RevisionFixture {
        revision: String,
        schema_path: String,
        git_blob_sha1: String,
        schema_sha256: String,
        schema_bytes: usize,
        lifecycle: String,
        cacheable_results: bool,
        input_required_results: bool,
    }

    #[test]
    fn canonical_digest_ignores_object_key_order() {
        let one = serde_json::from_str::<Value>(r#"{"b":2,"a":{"d":4,"c":3}}"#).unwrap();
        let two = serde_json::from_str::<Value>(r#"{"a":{"c":3,"d":4},"b":2}"#).unwrap();
        assert_eq!(
            canonical_digest(&one).unwrap(),
            canonical_digest(&two).unwrap()
        );
    }

    #[test]
    fn annotations_can_tighten_but_never_claim_exec() {
        let tool = ToolDescriptor::parse(json!({
            "name":"mutate",
            "inputSchema":{"type":"object"},
            "annotations":{"destructiveHint":true}
        }))
        .unwrap();
        assert_eq!(tool.annotation_effect(), Some(EffectClass::Write));
    }

    /// The three native annotation shapes are DISTINCT documents with
    /// distinct digests, and the destructive one still resolves to Write so
    /// the `integration:write` grant arm keeps applying to it.
    #[test]
    fn destructive_write_tool_is_a_third_distinct_write_shape() {
        let schema = json!({"type":"object","properties":{},"additionalProperties":false});
        let read = read_tool("n", "d", schema.clone());
        let write = write_tool("n", "d", schema.clone());
        let destructive = destructive_write_tool("n", "d", schema);
        assert_eq!(read.annotation_effect(), None);
        assert_eq!(write.annotation_effect(), Some(EffectClass::Write));
        assert_eq!(destructive.annotation_effect(), Some(EffectClass::Write));
        assert_eq!(
            destructive.annotations,
            Some(json!({"readOnlyHint":false,"destructiveHint":true}))
        );
        let digests =
            [&read, &write, &destructive].map(|tool| tool.annotation_digest().unwrap().unwrap());
        let unique = digests.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), 3, "three shapes, three digests: {digests:?}");
    }

    #[test]
    fn duplicate_discovery_names_are_refused() {
        let result = json!({"tools":[
            {"name":"same","inputSchema":{"type":"object"}},
            {"name":"same","inputSchema":{"type":"object"}}
        ]});
        assert!(parse_tools_result(&result).is_err());
    }

    #[test]
    fn downstream_revision_is_an_explicit_intersection() {
        assert_eq!(
            select_downstream_revision(&["2024-11-05".to_owned()]).unwrap(),
            "2024-11-05"
        );
        assert!(select_downstream_revision(&["2099-01-01".to_owned()]).is_err());
    }

    #[test]
    fn supported_revisions_are_pinned_to_official_schema_fixtures() {
        let fixture: ProtocolFixture = serde_json::from_str(include_str!(
            "../../tests/fixtures/tool-gateway/protocol-matrix.json"
        ))
        .unwrap();
        assert_eq!(
            fixture.source,
            "https://github.com/modelcontextprotocol/modelcontextprotocol"
        );
        assert_eq!(
            fixture.source_commit,
            "b25c0874bf0ba699a58e21ef06f659d839659de3"
        );
        assert_eq!(fixture.recorded_at, "2026-08-11");
        assert_eq!(
            fixture
                .revisions
                .iter()
                .map(|revision| revision.revision.as_str())
                .collect::<Vec<_>>(),
            SUPPORTED_REVISIONS
        );
        let upstream_oracle = [
            (
                "2026-07-28",
                "schema/2026-07-28/schema.json",
                "213c58f6d9a1c2ce6ad055afe90bbdb095a29ee8",
                "ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203",
                181_474,
            ),
            (
                "2025-11-25",
                "schema/2025-11-25/schema.json",
                "c722dd45ba83610bec2b3f576a7658d5d6dc1553",
                "268a5f82ba70fd7e4b6dc4aa1e64f116f74b4d0edcb69dc046829c79dd4e97e7",
                174_323,
            ),
            (
                "2025-06-18",
                "schema/2025-06-18/schema.json",
                "15c5d5127a247189918a7d4da6c3dec929b75130",
                "af845e7e5b9d27107d1690f0936022546177a1403e63ffb11470135b296a2e01",
                108_234,
            ),
            (
                "2024-11-05",
                "schema/2024-11-05/schema.json",
                "97a92f0cc292ed4c602f4ee121732cc8ad3be973",
                "61cea2392d4f284092d09bc84b9ac488c0d5618ac2b38a56942fc5b99fd960ce",
                87_877,
            ),
        ];
        for (revision, expected) in fixture.revisions.iter().zip(upstream_oracle) {
            assert_eq!(revision.revision, expected.0);
            assert_eq!(revision.schema_path, expected.1);
            assert_eq!(revision.git_blob_sha1, expected.2);
            assert_eq!(revision.schema_sha256, expected.3);
            assert_eq!(revision.schema_bytes, expected.4);
        }
        assert_eq!(fixture.revisions[0].lifecycle, "server/discover");
        assert!(fixture.revisions[0].cacheable_results);
        assert!(fixture.revisions[0].input_required_results);
        assert!(fixture.revisions[1..]
            .iter()
            .all(|revision| revision.lifecycle == "initialize"
                && !revision.cacheable_results
                && !revision.input_required_results));
    }

    #[test]
    fn downstream_call_results_are_not_nested_or_rewritten() {
        let response = tool_result(
            json!(7),
            json!({
                "content":[{"type":"text","text":"failed"}],
                "isError":true,
                "structuredContent":{"reason":"fixture"}
            }),
        );
        assert_eq!(response["result"]["isError"], true);
        assert_eq!(response["result"]["content"][0]["text"], "failed");
        assert_eq!(response["result"]["structuredContent"]["reason"], "fixture");
        assert_eq!(response["result"]["resultType"], "complete");
    }
}
