//! Explicit reference formatting, not authentication or genuine SDK provenance.
//! Only current declarations authorize a named tool choice. Every alias this
//! request actually encoded (declarations and history) stays decodable for its
//! own response; a name it never encoded is not. Shapes the formatter does not
//! own bypass it unchanged instead of refusing a body the native path forwards.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bytes::Bytes;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::json::{self, Kind, Node};
use super::{ProfileError, CLAUDE_CODE_VERSION, MAX_BODY_BYTES, MAX_NAMES, MAX_NAME_BYTES};

const SDK_IDENTITY: &str = "You are a Claude agent, built on Anthropic's Claude Agent SDK.";
const NATIVE_IDENTITY: &str = "You are Claude Code, Anthropic's official CLI for Claude.";
const BILLING_PREFIX: &str = "x-anthropic-billing-header:";
const SALT: &str = "59cf53e54c78";
type Edits = Vec<(Range<usize>, Vec<u8>)>;

pub(super) enum Adaptation {
    /// Forward this attempt's canonical wire; it gets no reverse map or decoder.
    Bypass(Bypass),
    Profiled(AdaptedRequest),
}

/// Why an eligible attempt is not formatted. None of these is a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Bypass {
    /// Genuine native CLI or already reference-formatted, byte for byte.
    NativeOrFormatted,
    /// A valid Messages shape the reference formatter does not own: a non-custom
    /// tool declaration, `mcp_servers`, or a server/MCP tool block in history.
    UnownedShape,
    /// A repeated JSON object key. Which occurrence a consumer honors is not the
    /// scanner's call, so it never aliases one occurrence and sends the other.
    DuplicateKey,
}

pub(super) struct AdaptedRequest {
    pub(super) body: Bytes,
    pub(super) aliases: ToolAliases,
}

// Deliberately no Debug: source tool names are request data.
pub(super) struct ToolAliases {
    /// Every alias this request encoded, current declarations and history alike.
    encoded: BTreeMap<String, String>,
}

impl ToolAliases {
    pub(super) fn decode<'a>(&'a self, alias: &str) -> Result<&'a str, ProfileError> {
        if alias.len() > 64 {
            return Err(ProfileError::UnofferedTool);
        }
        self.encoded
            .get(alias)
            .map(String::as_str)
            .ok_or(ProfileError::UnofferedTool)
    }

    #[cfg(test)]
    pub(super) fn encoded_len(&self) -> usize {
        self.encoded.len()
    }
}

/// Internal early exit: either a typed bypass or a genuine refusal.
enum Stop {
    Bypass(Bypass),
    Refuse(ProfileError),
}

impl From<ProfileError> for Stop {
    fn from(error: ProfileError) -> Self {
        match error {
            // Only `json::parse` produces it; it is never sent as a refusal.
            ProfileError::DuplicateKey => Self::Bypass(Bypass::DuplicateKey),
            other => Self::Refuse(other),
        }
    }
}

#[derive(Default)]
struct KnownNames {
    by_alias: BTreeMap<String, String>,
    bytes: usize,
}

impl KnownNames {
    fn encode(&mut self, name: &str) -> Result<String, ProfileError> {
        if name.is_empty() {
            return Err(ProfileError::UnsupportedTools);
        }
        if name.len() > MAX_NAME_BYTES {
            return Err(ProfileError::Limit);
        }
        let alias = if name.len() <= 44 {
            format!("mcp_T{}", URL_SAFE_NO_PAD.encode(name.as_bytes()))
        } else {
            format!(
                "mcp_H{}",
                URL_SAFE_NO_PAD.encode(Sha256::digest(name.as_bytes()))
            )
        };
        if let Some(existing) = self.by_alias.get(&alias) {
            return if existing == name {
                Ok(alias)
            } else {
                Err(ProfileError::UnsupportedTools)
            };
        }
        if self.by_alias.len() >= MAX_NAMES || name.len() > MAX_NAME_BYTES - self.bytes {
            return Err(ProfileError::Limit);
        }
        self.bytes += name.len();
        self.by_alias.insert(alias.clone(), name.to_owned());
        Ok(alias)
    }
}

pub(super) fn adapt_request(body: Bytes) -> Result<Adaptation, ProfileError> {
    // This is idempotence only. Never acquire a reverse map from incoming aliases.
    // Probe SYSTEM without allocating image strings or imposing profile-only caps.
    if already_formatted(&body) {
        return Ok(Adaptation::Bypass(Bypass::NativeOrFormatted));
    }
    match profile(&body) {
        Ok(adapted) => Ok(Adaptation::Profiled(adapted)),
        Err(Stop::Bypass(reason)) => Ok(Adaptation::Bypass(reason)),
        Err(Stop::Refuse(error)) => Err(error),
    }
}

fn profile(body: &Bytes) -> Result<AdaptedRequest, Stop> {
    if body.len() > MAX_BODY_BYTES {
        return Err(ProfileError::Limit.into());
    }
    let root = json::parse(body)?;
    if root.fields().is_none()
        || root
            .get("model")
            .ok_or(ProfileError::InvalidRequest)?
            .string(body)?
            .trim()
            .is_empty()
    {
        return Err(ProfileError::InvalidRequest.into());
    }
    let messages = match root.get("messages") {
        Some(node) => node.array().ok_or(ProfileError::InvalidRequest)?,
        None => &[],
    };
    if root.get("mcp_servers").is_some() {
        // The MCP connector's server-side tools are not client tools to alias.
        return Err(Stop::Bypass(Bypass::UnownedShape));
    }
    let tools = match root.get("tools") {
        Some(tools) => tools.array().ok_or(ProfileError::UnsupportedTools)?,
        None => &[],
    };
    for tool in tools {
        if tool.fields().is_none() {
            return Err(ProfileError::UnsupportedTools.into());
        }
        if tool.get("type").is_some() && !field_is(body, tool, "type", "custom")? {
            // Server tools (web search, computer use, ...) are provider-owned.
            return Err(Stop::Bypass(Bypass::UnownedShape));
        }
    }
    // Classify history before any profile-only name cap can refuse the body.
    let mut content = Vec::new();
    for message in messages {
        if message.fields().is_none() {
            return Err(ProfileError::InvalidRequest.into());
        }
        if let Some(blocks) = message.get("content").and_then(Node::array) {
            content.extend(blocks);
        }
    }
    let mut history = Vec::new();
    while let Some(block) = content.pop() {
        let Some(kind) = block.get("type") else {
            continue;
        };
        if !matches!(kind.kind, Kind::String) {
            continue;
        }
        let kind = kind.string(body)?;
        if matches!(
            kind.as_str(),
            "tool_reference" | "server_tool_use" | "mcp_tool_use" | "mcp_tool_result"
        ) || kind.ends_with("_tool_result")
        {
            // A WebSearch/MCP turn in history must not refuse every later turn.
            return Err(Stop::Bypass(Bypass::UnownedShape));
        }
        if kind == "tool_use" {
            history.push(block);
        } else if kind == "tool_result" {
            // Real content only: input and arbitrary tool-result object fields are DATA.
            if let Some(children) = block.get("content").and_then(Node::array) {
                content.extend(children);
            }
        }
    }
    if tools.len() > MAX_NAMES {
        return Err(ProfileError::Limit.into());
    }
    let mut known = KnownNames::default();
    let mut offered = BTreeSet::new();
    let mut edits = Vec::new();
    for tool in tools {
        let alias = alias_edit(body, tool, &mut known, &mut edits)?;
        if !offered.insert(alias) {
            return Err(ProfileError::UnsupportedTools.into());
        }
    }
    for block in history {
        alias_edit(body, block, &mut known, &mut edits)?;
    }
    if let Some(choice) = root.get("tool_choice") {
        let kind = choice
            .get("type")
            .ok_or(ProfileError::UnsupportedTools)?
            .string(body)?;
        match kind.as_str() {
            "tool" => {
                let alias = alias_edit(body, choice, &mut known, &mut edits)?;
                if !offered.contains(&alias) {
                    return Err(ProfileError::UnsupportedTools.into());
                }
            }
            "auto" | "any" | "none" if choice.get("name").is_none() => {}
            _ => return Err(ProfileError::UnsupportedTools.into()),
        }
    }
    let first_user = first_user_text(body, messages)?;
    let system = rewrite_system(body, root.get("system"), first_user.as_deref())?;
    if let Some(node) = root.get("system") {
        edits.push((node.start..node.end, system));
    } else {
        let mut field = b",\"system\":".to_vec();
        field.extend(system);
        edits.push((root.end - 1..root.end - 1, field));
    }
    edits.sort_by_key(|(range, _)| range.start);
    let body = json::splice(body, edits)?;
    // History aliases stay decodable: the upstream saw them in this very request,
    // so a model reusing one must be restored, not fail after the turn was spent.
    // `offered` alone gates the named tool choice above.
    Ok(AdaptedRequest {
        body,
        aliases: ToolAliases {
            encoded: known.by_alias,
        },
    })
}

fn field_is(input: &[u8], node: &Node, field: &str, value: &str) -> Result<bool, ProfileError> {
    match node.get(field) {
        Some(node) if matches!(node.kind, Kind::String) => Ok(node.string(input)? == value),
        _ => Ok(false),
    }
}

fn string_bytes(text: &str) -> Result<Vec<u8>, ProfileError> {
    serde_json::to_vec(text).map_err(|_| ProfileError::InvalidRequest)
}

fn alias_edit(
    input: &[u8],
    node: &Node,
    known: &mut KnownNames,
    edits: &mut Edits,
) -> Result<String, ProfileError> {
    let name = node.get("name").ok_or(ProfileError::UnsupportedTools)?;
    let alias = known.encode(&name.string(input)?)?;
    edits.push((name.start..name.end, string_bytes(&alias)?));
    Ok(alias)
}

fn first_user_text(input: &[u8], messages: &[Node]) -> Result<Option<String>, ProfileError> {
    for message in messages {
        if !field_is(input, message, "role", "user")? {
            continue;
        }
        let text = match message.get("content") {
            Some(node) if matches!(node.kind, Kind::String) => node.string(input)?,
            Some(node) => {
                let mut text = String::new();
                for block in node.array().ok_or(ProfileError::InvalidRequest)? {
                    if field_is(input, block, "type", "text")? {
                        if let Some(node) = block.get("text") {
                            text = node.string(input)?;
                        }
                        break;
                    }
                }
                text
            }
            None => String::new(),
        };
        return Ok(Some(text));
    }
    Ok(None)
}

fn billing_header(text: &str) -> String {
    let mut units = [u16::from(b'0'); 3];
    for (unit, index) in units.iter_mut().zip([4, 7, 20]) {
        if let Some(value) = text.encode_utf16().nth(index) {
            *unit = value;
        }
    }
    // JS samples UTF-16 code units, then encodes their joined string lossily.
    let sample = String::from_utf16_lossy(&units);
    let suffix = format!(
        "{:x}",
        Sha256::digest(format!("{SALT}{sample}{CLAUDE_CODE_VERSION}").as_bytes())
    );
    let cch = format!("{:x}", Sha256::digest(text.as_bytes()));
    format!(
        "{BILLING_PREFIX} cc_version={CLAUDE_CODE_VERSION}.{}; cc_entrypoint=sdk-cli; cch={};",
        &suffix[..3],
        &cch[..5]
    )
}

fn sanitize(text: &str) -> String {
    static PARAGRAPHS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\n\n+").expect("static paragraph expression"));
    let mut joined = String::new();
    let mut first = true;
    for paragraph in PARAGRAPHS.split(text) {
        if [
            "You are OpenCode",
            "github.com/anomalyco/opencode",
            "opencode.ai/docs",
        ]
        .iter()
        .any(|anchor| paragraph.contains(anchor))
        {
            continue;
        }
        if !first {
            joined.push_str("\n\n");
        }
        first = false;
        joined.push_str(paragraph);
    }
    let replaced = joined
        .replacen("if OpenCode honestly", "if the assistant honestly", 1)
        .replacen(
            "Here is some useful information about the environment you are running in:",
            "Environment context you are running in:",
            1,
        );
    // ECMAScript trim includes BOM and excludes NEXT LINE.
    replaced.trim_matches(|c| matches!(c, '\u{0009}'..='\u{000d}' | ' ' | '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}'..='\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')).to_owned()
}

fn text_block(text: &str) -> Result<Vec<u8>, ProfileError> {
    let mut block = b"{\"type\":\"text\",\"text\":".to_vec();
    block.extend(string_bytes(text)?);
    block.push(b'}');
    Ok(block)
}

fn push_block(output: &mut Vec<u8>, block: &[u8]) {
    if output.len() > 1 {
        output.push(b',');
    }
    output.extend_from_slice(block);
}

fn rewrite_system(
    input: &[u8],
    system: Option<&Node>,
    first_user: Option<&str>,
) -> Result<Vec<u8>, ProfileError> {
    let mut output = vec![b'['];
    if let Some(text) = first_user {
        push_block(&mut output, &text_block(&billing_header(text))?);
    }
    push_block(&mut output, &text_block(SDK_IDENTITY)?);
    if let Some(system) = system {
        for block in system.array().unwrap_or(std::slice::from_ref(system)) {
            let text = if matches!(block.kind, Kind::String) {
                block
            } else {
                if !field_is(input, block, "type", "text")? {
                    continue;
                }
                let Some(text) = block.get("text") else {
                    continue;
                };
                if !matches!(text.kind, Kind::String) {
                    continue;
                }
                text
            };
            let cleaned = sanitize(&text.string(input)?);
            if cleaned.is_empty() || cleaned == SDK_IDENTITY || cleaned.starts_with(BILLING_PREFIX)
            {
                continue;
            }
            if matches!(block.kind, Kind::String) {
                push_block(&mut output, &text_block(&cleaned)?);
            } else {
                // Preserve cache controls, extension fields, number lexemes and signatures.
                let raw = json::splice(
                    &input[block.start..block.end],
                    vec![(
                        text.start - block.start..text.end - block.start,
                        string_bytes(&cleaned)?,
                    )],
                )?;
                push_block(&mut output, &raw);
            }
        }
    }
    output.push(b']');
    Ok(output)
}

#[derive(Deserialize)]
struct SystemProbe {
    model: String,
    system: Option<Value>,
}

#[derive(Deserialize)]
struct UserProbe {
    messages: Option<UserPresence>,
}

struct UserPresence(bool);

impl<'de> Deserialize<'de> for UserPresence {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UserPresence;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("messages array")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                #[derive(Deserialize)]
                struct Role {
                    role: Option<String>,
                }
                let mut found = false;
                while let Some(message) = seq.next_element::<Role>()? {
                    found |= message.role.as_deref() == Some("user");
                }
                Ok(UserPresence(found))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

fn already_formatted(input: &[u8]) -> bool {
    if input.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return false;
    }
    let Ok(probe) = serde_json::from_slice::<SystemProbe>(input) else {
        return false;
    };
    if probe.model.trim().is_empty() {
        return false;
    }
    let Some(system) = probe.system.as_ref() else {
        return false;
    };
    if system
        .as_str()
        .is_some_and(|text| text.starts_with(NATIVE_IDENTITY))
    {
        return true;
    }
    let Some(blocks) = system.as_array() else {
        return false;
    };
    let mut sdk = false;
    let mut native = false;
    let mut billing = false;
    static BILLING: LazyLock<Regex> = LazyLock::new(|| {
        // Genuine Claude Code 2.1.280 omits cch, whereas the pinned reference
        // peer includes it. Neither shape grants auth or reverse-map ownership.
        Regex::new(r"^x-anthropic-billing-header: cc_version=[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9a-f]{3})?; cc_entrypoint=[a-z][a-z0-9_-]{0,63};(?: cch=[0-9a-f]{5};)?$").expect("static billing expression")
    });
    for block in blocks {
        if block.get("type").and_then(Value::as_str) != Some("text") {
            return false;
        }
        let Some(text) = block.get("text").and_then(Value::as_str) else {
            return false;
        };
        sdk |= text == SDK_IDENTITY;
        native |= text.starts_with(NATIVE_IDENTITY);
        billing |= BILLING.is_match(text);
    }
    if native || (billing && sdk) {
        return true;
    }
    // The pinned helper also marks SDK bodies with no user and no billing block.
    // A second constant-space role probe still skips large image/content strings.
    sdk && serde_json::from_slice::<UserProbe>(input)
        .is_ok_and(|probe| !probe.messages.is_some_and(|messages| messages.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn adapt(value: Value) -> AdaptedRequest {
        match adapt_request(Bytes::from(serde_json::to_vec(&value).unwrap())).unwrap() {
            Adaptation::Profiled(adapted) => adapted,
            Adaptation::Bypass(reason) => panic!("unexpected bypass {reason:?}"),
        }
    }

    fn outcome(value: &Value) -> Result<Adaptation, ProfileError> {
        adapt_request(Bytes::from(serde_json::to_vec(value).unwrap()))
    }

    fn bypass(raw: &Bytes) -> Bypass {
        match adapt_request(raw.clone()) {
            Ok(Adaptation::Bypass(reason)) => reason,
            Ok(Adaptation::Profiled(_)) => panic!("formatted a body it must bypass"),
            Err(error) => panic!("refused a body it must bypass: {error}"),
        }
    }

    fn fixture(tools: Value, content: Value) -> Value {
        json!({"model":"claude-test", "tools":tools, "messages":[{"role":"user", "content":content}]})
    }

    #[test]
    fn billing_matches_pinned_pure_js_ascii_and_utf16_vectors() {
        // Captured from dist/cch.js under Bun's node:crypto at version 2.1.332,
        // no provider I/O. The official 2.1.332 binary sends suffix 9a2 for
        // "Hello", the same value.
        for (text, suffix, cch) in [
            ("", "18b", "e3b0c"),
            ("Hello", "9a2", "185f8"),
            ("abcdefghijklmnopqrstuvwxyz", "12c", "71c48"),
            ("😀😀😀😀😀😀😀😀😀😀😀", "db7", "8aee6"),
            ("abcd😀x😀abcdefghijk😀", "e73", "632e2"),
            ("\0abc😀xy0123456789012😀", "b0d", "5c15c"),
        ] {
            assert_eq!(billing_header(text), format!("x-anthropic-billing-header: cc_version=2.1.332.{suffix}; cc_entrypoint=sdk-cli; cch={cch};"));
        }
    }

    #[test]
    fn empty_and_first_user_first_text_match_reference() {
        let empty = adapt(json!({"model":"claude-test","messages":[]}));
        let value: Value = serde_json::from_slice(&empty.body).unwrap();
        assert_eq!(
            value["system"],
            json!([{"type":"text","text":SDK_IDENTITY}])
        );
        assert_eq!(empty.aliases.encoded_len(), 0);
        for (content, expected) in [
            (json!("Hello"), billing_header("Hello")),
            (json!([]), billing_header("")),
            (
                json!([{"type":"image","source":{}},{"type":"text","text":"Hello"},{"type":"text","text":"ignored"}]),
                billing_header("Hello"),
            ),
            (
                json!([{"type":"text","text":""},{"type":"text","text":"ignored"}]),
                billing_header(""),
            ),
        ] {
            let result = adapt(
                json!({"model":"claude-test","messages":[{"role":"assistant","content":"ignored"},{"role":"user","content":content},{"role":"user","content":"also ignored"}]}),
            );
            let value: Value = serde_json::from_slice(&result.body).unwrap();
            assert_eq!(value["system"][0]["text"], expected);
        }
    }

    #[test]
    fn aliases_match_reference_utf8_boundaries() {
        let mut known = KnownNames::default();
        for (name, expected) in [
            ("lookup".to_owned(), "mcp_TbG9va3Vw"),
            (
                "x".repeat(44),
                "mcp_TeHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg",
            ),
            (
                "x".repeat(45),
                "mcp_HFbUmNype6aOcjv8dNUdqokYNiL4Topnp6I9k-g4gNHc",
            ),
            (
                "é".repeat(22),
                "mcp_Tw6nDqcOpw6nDqcOpw6nDqcOpw6nDqcOpw6nDqcOpw6nDqcOpw6nDqcOpw6k",
            ),
            (
                "é".repeat(23),
                "mcp_H5w_jeVFtRSEsglHT59xLFKH0p-CTBlid-r6HWEu1hro",
            ),
        ] {
            assert_eq!(known.encode(&name).unwrap(), expected);
            assert!(expected.len() <= 64);
        }
    }

    #[test]
    fn declarations_history_and_choice_share_alias_but_not_choice_authority() {
        for name in [
            "lookup".to_owned(),
            "long_tool".repeat(12),
            "mcp_TbG9va3Vw".to_owned(),
        ] {
            let history = "retired_tool".repeat(10);
            let mut value = fixture(
                json!([{"name":name,"type":"custom","input_schema":{"type":"object"}}]),
                json!("Hello"),
            );
            value["messages"].as_array_mut().unwrap().push(json!({"role":"assistant","content":[{"type":"tool_use","id":"stable-id","name":name,"input":{"name":"data","type":"server_tool_use"}},{"type":"tool_use","id":"old","name":history,"input":{}}]}));
            value["tool_choice"] = json!({"type":"tool","name":name});
            let result = adapt(value.clone());
            let wire: Value = serde_json::from_slice(&result.body).unwrap();
            let alias = wire["tools"][0]["name"].as_str().unwrap();
            assert_eq!(wire["messages"][1]["content"][0]["name"], alias);
            assert_eq!(wire["tool_choice"]["name"], alias);
            assert_eq!(wire["messages"][1]["content"][0]["id"], "stable-id");
            assert_eq!(
                wire["messages"][1]["content"][0]["input"],
                value["messages"][1]["content"][0]["input"]
            );
            let aliases = result.aliases;
            assert_eq!(aliases.encoded_len(), 2);
            assert_eq!(aliases.decode(alias).unwrap(), name);
            // DEF-2039: the upstream saw the history alias in this request.
            let retired_alias = wire["messages"][1]["content"][1]["name"].as_str().unwrap();
            assert_ne!(retired_alias, history);
            assert_eq!(aliases.decode(retired_alias).unwrap(), history);
            // A well-formed alias this request never encoded is still an error.
            assert!(matches!(
                aliases.decode("mcp_TZm9yZ2Vk"),
                Err(ProfileError::UnofferedTool)
            ));
            // Encoding history grants no tool-choice authority.
            value["tool_choice"]["name"] = json!(history);
            assert!(matches!(
                outcome(&value),
                Err(ProfileError::UnsupportedTools)
            ));
        }
    }

    #[test]
    fn native_and_reference_bypass_are_byte_exact_without_alias_authority() {
        for identity in [SDK_IDENTITY, NATIVE_IDENTITY] {
            let value = json!({"model":"claude-test","system":[{"type":"text","text":billing_header("Hello")},{"type":"text","text":identity}],"tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[{"role":"user","content":"Hello"}]});
            let original = Bytes::from(serde_json::to_vec_pretty(&value).unwrap());
            assert_eq!(bypass(&original), Bypass::NativeOrFormatted);
        }
        let original = Bytes::from(serde_json::to_vec(&json!({"model":"claude-test","system":[{"type":"text","text":SDK_IDENTITY}],"messages":[{"role":"assistant","content":"no user"}]})).unwrap());
        assert_eq!(bypass(&original), Bypass::NativeOrFormatted);
        for system in [
            json!(format!("{NATIVE_IDENTITY}\nNative instructions.")),
            json!([{"type":"text","text":format!("{NATIVE_IDENTITY}\nNative instructions.")}]),
        ] {
            let mut value = fixture(
                json!([{"type":"web_search_20250305","name":"web_search"}]),
                json!("Hello"),
            );
            value["system"] = system;
            let original = Bytes::from(serde_json::to_vec(&value).unwrap());
            assert_eq!(bypass(&original), Bypass::NativeOrFormatted);
        }
        // Byte-for-byte output captured from the pinned dist/transform.js helper.
        let original = Bytes::from_static(br#"{"model":"claude-test","messages":[{"role":"assistant","content":"not first"},{"role":"user","content":[{"type":"image","source":{}},{"type":"text","text":"Hello"},{"type":"text","text":"ignored"}]}],"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.280.790; cc_entrypoint=sdk-cli; cch=185f8;"},{"type":"text","text":"You are a Claude agent, built on Anthropic's Claude Agent SDK."}]}"#);
        assert_eq!(bypass(&original), Bypass::NativeOrFormatted);
    }

    #[test]
    fn native_bypass_precedes_profile_body_and_tool_caps() {
        let original = Bytes::from(serde_json::to_vec(&json!({"model":"claude-test","system":[{"type":"text","text":billing_header("Hello")},{"type":"text","text":SDK_IDENTITY}],"tools":[{"type":"server_tool","name":"not-client"}],"messages":[{"role":"user","content":[{"type":"image","source":{"data":"x".repeat(MAX_BODY_BYTES)}}]}]})).unwrap());
        assert!(original.len() > MAX_BODY_BYTES);
        assert_eq!(bypass(&original), Bypass::NativeOrFormatted);
    }

    #[test]
    fn actual_native_cli_billing_without_cch_is_not_reformatted_or_given_a_decoder() {
        // Exact attribution shape from the official 2.1.280 binary against a
        // fake-key loopback server, not a reference formatter's richer fixture.
        let raw = Bytes::from_static(br#"{"model":"claude-opus-5-5","system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.280.282; cc_entrypoint=sdk-cli;"},{"type":"text","text":"You are a Claude agent, built on Anthropic's Claude Agent SDK."}],"tools":[{"type":"server_tool","name":"native-owned"}],"messages":[{"role":"user","content":"hello"}]}"#);
        assert_eq!(bypass(&raw), Bypass::NativeOrFormatted);
    }

    #[test]
    fn partial_marker_is_not_a_bypass_or_a_source_of_alias_authority() {
        for system in [
            json!([{"type":"text","text":SDK_IDENTITY}]),
            json!([{"type":"text","text":SDK_IDENTITY},{"type":"text","text":"x-anthropic-billing-header:"}]),
            json!([{"type":"text","text":billing_header("Hello")}]),
            json!([{"type":"image","text":SDK_IDENTITY},{"type":"text","text":billing_header("Hello")}]),
        ] {
            let mut value = fixture(
                json!([{"name":"mcp_TbG9va3Vw","input_schema":{}}]),
                json!("Hello"),
            );
            value["system"] = system;
            let result = adapt(value);
            let wire: Value = serde_json::from_slice(&result.body).unwrap();
            assert_eq!(wire["tools"][0]["name"], "mcp_TbWNwX1RiRzl2YTNWdw");
            let aliases = result.aliases;
            assert!(matches!(
                aliases.decode("mcp_TbG9va3Vw"),
                Err(ProfileError::UnofferedTool)
            ));
            assert_eq!(
                aliases.decode("mcp_TbWNwX1RiRzl2YTNWdw").unwrap(),
                "mcp_TbG9va3Vw"
            );
        }
    }

    #[test]
    fn span_edits_preserve_non_name_lexemes_and_system_extensions() {
        let raw = br#" {"model":"claude-test", "system":[{"type":"text", "text":"You are OpenCode.\n\nKeep if OpenCode honestly.\n\nHere is some useful information about the environment you are running in:", "cache_control":{"type":"ephemeral"},"extra":1e+09}], "tools":[{"name":"lookup", "input_schema":{"type":"object","maximum":9007199254740993}}], "messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"opaque","signature":"sig/+=\\"},{"type":"tool_use","id":"untouched","name":"lookup","input":{ "name":"lookup", "number":1e+09, "large":9007199254740993, "type":"server_tool_use"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"untouched","content":[{"type":"text","text":"OpenCode user data"}]}]}], "unknown":{ "name":"lookup", "type":"tool_reference", "n":1e+09} } "#;
        let Adaptation::Profiled(result) = adapt_request(Bytes::from_static(raw)).unwrap() else {
            panic!("an ordinary request must be formatted");
        };
        let output = std::str::from_utf8(&result.body).unwrap();
        for exact in [
            r#""input_schema":{"type":"object","maximum":9007199254740993}"#,
            r#""input":{ "name":"lookup", "number":1e+09, "large":9007199254740993, "type":"server_tool_use"}"#,
            r#""type":"thinking","thinking":"opaque","signature":"sig/+=\\""#,
            r#""cache_control":{"type":"ephemeral"},"extra":1e+09"#,
            r#""unknown":{ "name":"lookup", "type":"tool_reference", "n":1e+09}"#,
            r#""type":"tool_result","tool_use_id":"untouched","content":[{"type":"text","text":"OpenCode user data"}]"#,
        ] {
            assert!(output.contains(exact), "non-target bytes changed");
        }
        assert!(output.contains("Keep if the assistant honestly."));
        assert!(output.contains("Environment context you are running in:"));
        assert!(!output.contains("You are OpenCode."));
    }

    #[test]
    fn unowned_server_shapes_bypass_only_at_real_protocol_locations() {
        // DEF-2088: the native path forwards these bodies, so the profile must
        // step aside for the attempt instead of turning them into a 400.
        let mut remote = fixture(json!([]), json!("Hello"));
        remote["mcp_servers"] =
            json!([{"type":"url","url":"https://invalid.example/mcp","name":"remote"}]);
        let mut cases = vec![remote];
        for tool in [
            json!({"type":"web_search_20250305","name":"search"}),
            json!({"type":"computer_20250124","name":"computer"}),
        ] {
            cases.push(fixture(json!([{"name":"lookup"}, tool]), json!("Hello")));
        }
        for kind in [
            "tool_reference",
            "server_tool_use",
            "mcp_tool_use",
            "mcp_tool_result",
            "web_search_tool_result",
            "server_tool_result",
        ] {
            for content in [
                json!([{"type":kind}]),
                json!([{"type":"tool_result","tool_use_id":"same","content":[{"type":kind}]}]),
            ] {
                cases.push(fixture(json!([{"name":"lookup"}]), content));
            }
        }
        for value in cases {
            assert_eq!(
                bypass(&Bytes::from(serde_json::to_vec(&value).unwrap())),
                Bypass::UnownedShape
            );
        }
    }

    #[test]
    fn web_search_history_bypasses_before_profile_only_name_caps() {
        // A server-tool turn wins over a cap only the formatter imposes.
        let mut history = Vec::new();
        for index in 0..=MAX_NAMES {
            let name = format!("tool-{index}");
            history.push(json!({"type":"tool_use","name":name,"id":"h","input":{}}));
        }
        let mut value = fixture(json!([]), json!(history));
        let search = json!([{"type":"web_search_tool_result","tool_use_id":"s","content":[]}]);
        value["messages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"role":"assistant","content":search}));
        assert_eq!(
            bypass(&Bytes::from(serde_json::to_vec(&value).unwrap())),
            Bypass::UnownedShape
        );
    }

    #[test]
    fn duplicate_keys_bypass_instead_of_aliasing_one_occurrence() {
        // DEF-2076: serde and the upstream honor the LAST occurrence.
        for raw in [
            r#"{"model":"claude-test","tools":[{"name":"x","name":"lookup"}],"messages":[]}"#,
            r#"{"model":"claude-test","tools":[{"name":"x","na\u006de":"lookup"}],"messages":[]}"#,
            r#"{"model":"claude-test","messages":[{"role":"assistant","content":[{"type":"tool_use","name":"x","name":"lookup","input":{}}]}]}"#,
            r#"{"model":"claude-test","messages":[{"role":"user","content":[{"type":"text","text":"a","text":"b"}]}]}"#,
            r#"{"model":"claude-test","model":"claude-test","messages":[]}"#,
        ] {
            assert_eq!(
                bypass(&Bytes::from_static(raw.as_bytes())),
                Bypass::DuplicateKey,
                "{raw}"
            );
        }
    }

    #[test]
    fn malformed_tool_shapes_and_choice_authority_still_refuse() {
        for tools in [
            json!([{"name":""}]),
            json!([{"input_schema":{}}]),
            json!([7]),
        ] {
            assert!(matches!(
                outcome(&fixture(tools, json!("Hello"))),
                Err(ProfileError::UnsupportedTools)
            ));
        }
        for choice in [
            json!({"type":"tool","name":"unoffered"}),
            json!({"type":"auto","name":"lookup"}),
            json!({"type":"unknown"}),
        ] {
            let mut value = fixture(json!([{"name":"lookup","input_schema":{}}]), json!("Hello"));
            value["tool_choice"] = choice;
            assert!(matches!(
                outcome(&value),
                Err(ProfileError::UnsupportedTools)
            ));
        }
    }

    #[test]
    fn invalid_models_roots_names_and_profile_limits_fail_closed() {
        for body in [
            "null",
            "[]",
            "{}",
            "{\"model\":null}",
            "{\"model\":3}",
            "{\"model\":\"\"}",
            "{\"model\":\" \"}",
            "{",
            "{\"model\":\"claude-test\",\"tools\":[{\"name\":\"\\ud800\"}]}",
        ] {
            assert!(adapt_request(Bytes::copy_from_slice(body.as_bytes())).is_err());
        }
        let mut oversized = fixture(json!([]), json!("x".repeat(MAX_BODY_BYTES)));
        assert!(matches!(
            adapt_request(Bytes::from(serde_json::to_vec(&oversized).unwrap())),
            Err(ProfileError::Limit)
        ));
        oversized["messages"][0]["content"] = json!("small");
        oversized["tools"] = json!([{"name":"x".repeat(MAX_NAME_BYTES + 1)}]);
        assert!(matches!(
            adapt_request(Bytes::from(serde_json::to_vec(&oversized).unwrap())),
            Err(ProfileError::Limit)
        ));
        for history_only in [false, true] {
            let mut value = fixture(json!([]), json!("Hello"));
            let names: Vec<_> = (0..=MAX_NAMES)
                .map(|index| format!("tool-{index}"))
                .collect();
            if history_only {
                value["messages"][0]["content"] = json!(names
                    .iter()
                    .map(|name| json!({"type":"tool_use","name":name,"id":"history","input":{}}))
                    .collect::<Vec<_>>());
            } else {
                value["tools"] = json!(names
                    .iter()
                    .map(|name| json!({"name":name}))
                    .collect::<Vec<_>>());
            }
            assert!(matches!(
                adapt_request(Bytes::from(serde_json::to_vec(&value).unwrap())),
                Err(ProfileError::Limit)
            ));
        }
        let mut known = KnownNames::default();
        assert!(known.encode(&"x".repeat(MAX_NAME_BYTES)).is_ok());
        assert!(matches!(known.encode("next"), Err(ProfileError::Limit)));
        let mut collision = KnownNames::default();
        collision
            .by_alias
            .insert("mcp_TbG9va3Vw".to_owned(), "different".to_owned());
        assert!(matches!(
            collision.encode("lookup"),
            Err(ProfileError::UnsupportedTools)
        ));
    }

    #[test]
    fn sanitization_matches_reference_paragraphs_and_first_only_replacements() {
        assert_eq!(sanitize("\u{feff}You are OpenCode.\n\n\nKeep if OpenCode honestly if OpenCode honestly.\n\nVisit github.com/anomalyco/opencode for help.\n\nSee opencode.ai/docs.\n\nTail\u{feff}"), "Keep if the assistant honestly if OpenCode honestly.\n\nTail");
    }
}
