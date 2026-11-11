//! Request facts extracted from one JSON parse.
//!
//! The parser owns no request bytes after it returns. Callers keep the original
//! body in the I/O shell and use the returned spans for registered edits.

use std::fmt;

use hv_contracts::ident::{Name, Opaque};
use hv_contracts::model::RequestClass;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::admission::owner::core::ModelFamily;

/// A half-open byte range in the original body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteSpan {
    /// First byte of the value, inclusive.
    pub start: usize,
    /// First byte after the value, exclusive.
    pub end: usize,
}

impl ByteSpan {
    /// Creates a checked span whose end is not before its start.
    pub fn new(start: usize, end: usize) -> Result<Self, FactsError> {
        if start <= end {
            Ok(Self { start, end })
        } else {
            Err(FactsError::InvalidSpan)
        }
    }
}

/// Original-body locations for the fields that the runtime may edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestSpans {
    /// Model name and suffix location.
    pub model: Option<ByteSpan>,
    /// Anthropic output limit location.
    pub max_tokens: Option<ByteSpan>,
    /// Responses output limit location.
    pub max_output_tokens: Option<ByteSpan>,
    /// Speed value location; removal also handles its JSON member delimiters.
    pub speed: Option<ByteSpan>,
}

/// Cache lifetime intent only; it does not authorize a paid hold or report a cache hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheLifetime {
    /// The caller supplied no lifetime intent.
    Unspecified,
    /// The caller disabled cache use.
    Disabled,
    /// The five-minute cache lifetime.
    FiveMinutes,
    /// The one-hour cache lifetime.
    OneHour,
}

/// A resolved paid service-tier decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceTierDecision {
    /// No service tier was supplied or the provider default applies.
    Unspecified,
    /// The registered tier may be forwarded.
    Forward(Name),
    /// The requested tier is not authorized or has no registered price.
    Refused,
}

/// The router's lowercase SHA-256 hex digest.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub Opaque);

/// A custody-local affinity lookup identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AffinityKey(pub u64);

/// Codex affinity references without retaining request content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AffinityKeys {
    /// Session affinity, when supplied by the caller's headers.
    pub session: Option<AffinityKey>,
    /// Turn affinity, when supplied by the caller's headers.
    pub turn: Option<AffinityKey>,
    /// Prompt-cache affinity from the parsed request, when present.
    pub prompt_cache: Option<AffinityKey>,
}

/// Structural classifier inputs; these values never affect scheduling priority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifierInputs {
    /// Existing request-class attribution.
    pub class: RequestClass,
    /// Whether the request contains tool declarations.
    pub has_tools: bool,
    /// Whether the request contains images.
    pub has_images: bool,
    /// Whether the request contains prior tool results.
    pub has_tool_results: bool,
}

/// Errors returned while building facts or applying a registered edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FactsError {
    /// The body is not one valid JSON value.
    InvalidJson,
    /// The top-level JSON value is not an object.
    ExpectedObject,
    /// A required model field is absent.
    MissingModel,
    /// A field has a type or value outside its contract.
    InvalidField(&'static str),
    /// A bounded contract string could not be constructed.
    InvalidName,
    /// A span does not point into the supplied body or has reversed bounds.
    InvalidSpan,
    /// A requested edit is not registered in the facts.
    UnregisteredEdit,
}

impl fmt::Display for FactsError {
    /// Formats a stable, content-free diagnostic.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson => f.write_str("request body is not valid JSON"),
            Self::ExpectedObject => f.write_str("request body must be a JSON object"),
            Self::MissingModel => f.write_str("request body has no model"),
            Self::InvalidField(field) => write!(f, "request field {field} is invalid"),
            Self::InvalidName => f.write_str("request name exceeds its contract"),
            Self::InvalidSpan => f.write_str("request edit span is invalid"),
            Self::UnregisteredEdit => f.write_str("request edit is not registered"),
        }
    }
}

impl std::error::Error for FactsError {}

/// One registered edit applied to the original request bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FactEdit {
    /// Replace the model value, including a fallback model or model suffix.
    Model(Name),
    /// Replace the Anthropic output limit.
    MaxTokens(u64),
    /// Replace the Responses output limit.
    MaxOutputTokens(u64),
    /// Remove the speed member.
    RemoveSpeed,
}

/// One parse's routing facts; it stores no prompt, credential, headers, or body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestFacts {
    /// Registered model name, without conversation content.
    pub model: Name,
    /// The model's routing family.
    pub family: ModelFamily,
    /// Whether the caller requested streaming.
    pub stream: bool,
    /// Anthropic output cap, if supplied.
    pub max_tokens: Option<u64>,
    /// Responses output cap, if supplied.
    pub max_output_tokens: Option<u64>,
    /// Registered speed choice, if supplied.
    pub speed: Option<Name>,
    /// Resolved Codex paid-tier decision.
    pub service_tier: ServiceTierDecision,
    /// Exact router digest, or absence when no identifying content exists.
    pub fingerprint: Option<Fingerprint>,
    /// Content-free references to Codex affinity identities.
    pub affinity: AffinityKeys,
    /// Cache lifetime used by later pricing and edit steps.
    pub cache_lifetime: CacheLifetime,
    /// Structural classifier inputs, not message text.
    pub classifier: ClassifierInputs,
    /// Original-body spans; native typed ingress may have no spans.
    pub spans: RequestSpans,
}

impl RequestFacts {
    /// Parses one body and derives every fact from that parsed tree.
    pub fn parse(
        body: &[u8],
        family: ModelFamily,
        class: RequestClass,
    ) -> Result<Self, FactsError> {
        let value: Value = serde_json::from_slice(body).map_err(|_| FactsError::InvalidJson)?;
        Self::from_value(body, value, family, class)
    }

    fn from_value(
        body: &[u8],
        value: Value,
        family: ModelFamily,
        class: RequestClass,
    ) -> Result<Self, FactsError> {
        let object = value.as_object().ok_or(FactsError::ExpectedObject)?;
        let model_text = object
            .get("model")
            .and_then(Value::as_str)
            .ok_or(FactsError::MissingModel)?;
        let model = Name::new(model_text).map_err(|_| FactsError::InvalidName)?;
        let spans = scan_spans(body)?;

        let max_tokens = optional_u64(object, "max_tokens")?;
        let max_output_tokens = optional_u64(object, "max_output_tokens")?;
        let speed = optional_name(object, "speed")?;
        let service_tier = service_tier(object)?;
        let cache_lifetime = cache_lifetime(&value);
        let affinity = affinity(&value);
        let classifier = classifier(&value, class);
        let fingerprint = fingerprint(&value)?;

        Ok(Self {
            model,
            family,
            stream: object
                .get("stream")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            max_tokens,
            max_output_tokens,
            speed,
            service_tier,
            fingerprint,
            affinity,
            cache_lifetime,
            classifier,
            spans,
        })
    }

    /// Parses one body and uses its model as the routing family identity.
    pub fn from_body(body: &[u8], class: RequestClass) -> Result<Self, FactsError> {
        let value: Value = serde_json::from_slice(body).map_err(|_| FactsError::InvalidJson)?;
        let model_text = value
            .get("model")
            .and_then(Value::as_str)
            .ok_or(FactsError::MissingModel)?;
        let family = ModelFamily(Name::new(model_text).map_err(|_| FactsError::InvalidName)?);
        Self::from_value(body, value, family, class)
    }

    /// Applies one registered edit without serializing the parsed request tree.
    pub fn edit(
        &self,
        body: &[u8],
        edit: FactEdit,
        output: &mut Vec<u8>,
    ) -> Result<(), FactsError> {
        match edit {
            FactEdit::Model(model) => replace_json_span(
                body,
                self.spans.model.ok_or(FactsError::UnregisteredEdit)?,
                serde_json::to_string(model.as_str())
                    .map_err(|_| FactsError::InvalidField("model"))?
                    .as_bytes(),
                output,
            ),
            FactEdit::MaxTokens(value) => replace_json_span(
                body,
                self.spans.max_tokens.ok_or(FactsError::UnregisteredEdit)?,
                value.to_string().as_bytes(),
                output,
            ),
            FactEdit::MaxOutputTokens(value) => replace_json_span(
                body,
                self.spans
                    .max_output_tokens
                    .ok_or(FactsError::UnregisteredEdit)?,
                value.to_string().as_bytes(),
                output,
            ),
            FactEdit::RemoveSpeed => remove_json_member(
                body,
                self.spans.speed.ok_or(FactsError::UnregisteredEdit)?,
                output,
            ),
        }
    }
}

/// Parses one request body into facts without retaining the body.
pub fn parse_request(
    body: &[u8],
    family: ModelFamily,
    class: RequestClass,
) -> Result<RequestFacts, FactsError> {
    RequestFacts::parse(body, family, class)
}

/// Replaces one previously recorded value span and preserves all other bytes.
pub fn replace_span(
    body: &[u8],
    span: ByteSpan,
    replacement: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), FactsError> {
    replace_json_span(body, span, replacement, output)
}

fn optional_u64(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<Option<u64>, FactsError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or(FactsError::InvalidField(key)),
    }
}

fn optional_name(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<Option<Name>, FactsError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .ok_or(FactsError::InvalidField(key))
            .and_then(|text| Name::new(text).map_err(|_| FactsError::InvalidName))
            .map(Some),
    }
}

fn service_tier(
    object: &serde_json::Map<String, Value>,
) -> Result<ServiceTierDecision, FactsError> {
    let Some(value) = object.get("service_tier") else {
        return Ok(ServiceTierDecision::Unspecified);
    };
    match value {
        Value::Null => Ok(ServiceTierDecision::Unspecified),
        Value::String(tier) if matches!(tier.as_str(), "default" | "auto") => {
            Ok(ServiceTierDecision::Unspecified)
        }
        Value::String(tier) if tier == "priority" => Name::new("priority")
            .map(ServiceTierDecision::Forward)
            .map_err(|_| FactsError::InvalidName),
        _ => Ok(ServiceTierDecision::Refused),
    }
}

fn cache_lifetime(value: &Value) -> CacheLifetime {
    // The legacy paid path prices a request with no explicit TTL as the
    // provider's default five-minute cache write. Keep that default in the
    // facts so the owner sees the same cache class without reparsing.
    let mut lifetime = CacheLifetime::FiveMinutes;
    walk_values(value, &mut |candidate| {
        if candidate.get("cache_control").is_some() {
            if let Some(ttl) = candidate
                .get("cache_control")
                .and_then(|v| v.get("ttl"))
                .and_then(Value::as_str)
            {
                lifetime = match ttl {
                    "1h" => CacheLifetime::OneHour,
                    "5m" => CacheLifetime::FiveMinutes,
                    _ => CacheLifetime::Unspecified,
                };
            }
        }
    });
    lifetime
}

fn affinity(value: &Value) -> AffinityKeys {
    AffinityKeys {
        session: None,
        turn: value
            .get("conversation_id")
            .and_then(Value::as_str)
            .map(affinity_key),
        prompt_cache: value
            .get("prompt_cache_key")
            .and_then(Value::as_str)
            .map(affinity_key),
    }
}

fn affinity_key(value: &str) -> AffinityKey {
    let digest = Sha256::digest(value.as_bytes());
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    AffinityKey(u64::from_be_bytes(bytes))
}

fn classifier(value: &Value, class: RequestClass) -> ClassifierInputs {
    let mut inputs = ClassifierInputs {
        class,
        has_tools: value
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|v| !v.is_empty()),
        has_images: false,
        has_tool_results: false,
    };
    walk_values(value, &mut |candidate| {
        inputs.has_images |= candidate.get("type").and_then(Value::as_str) == Some("image");
        inputs.has_tool_results |= candidate.get("role").and_then(Value::as_str) == Some("tool")
            || candidate.get("type").and_then(Value::as_str) == Some("tool_result");
    });
    inputs
}

fn fingerprint(value: &Value) -> Result<Option<Fingerprint>, FactsError> {
    let system = extract_text(value.get("system"));
    let first_user = value
        .get("messages")
        .and_then(Value::as_array)
        .map(|messages| {
            messages
                .iter()
                .find(|message| message.get("role").and_then(Value::as_str) == Some("user"))
                .map(|message| extract_text(message.get("content")))
                .unwrap_or_default()
        })
        .unwrap_or_default();
    if system.is_empty() && first_user.is_empty() {
        return Ok(None);
    }
    let tools = canonical_tools(value.get("tools"));
    let combined = format!("{system}\x00{first_user}\x00{tools}");
    let digest = format!("x{}", hex_lower(&Sha256::digest(combined.as_bytes())));
    Ok(Some(Fingerprint(
        Opaque::new(&digest).map_err(|_| FactsError::InvalidName)?,
    )))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn extract_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .filter(|item| item.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|item| item.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

fn canonical_tools(value: Option<&Value>) -> String {
    let Some(Value::Array(items)) = value else {
        return "null".to_owned();
    };
    let mut names = items
        .iter()
        .filter_map(|item| item.get("name").and_then(Value::as_str))
        .collect::<Vec<_>>();
    names.sort_unstable();
    names.join(",")
}

fn walk_values(value: &Value, visit: &mut impl FnMut(&serde_json::Map<String, Value>)) {
    match value {
        Value::Object(object) => {
            visit(object);
            for child in object.values() {
                walk_values(child, visit);
            }
        }
        Value::Array(items) => {
            for child in items {
                walk_values(child, visit);
            }
        }
        _ => {}
    }
}

fn scan_spans(body: &[u8]) -> Result<RequestSpans, FactsError> {
    let mut cursor = Cursor::new(body);
    cursor.skip_ws();
    if cursor.byte() != Some(b'{') {
        return Err(FactsError::ExpectedObject);
    }
    cursor.pos += 1;
    let mut spans = RequestSpans {
        model: None,
        max_tokens: None,
        max_output_tokens: None,
        speed: None,
    };
    loop {
        cursor.skip_ws();
        if cursor.byte() == Some(b'}') {
            break;
        }
        let key_start = cursor.pos;
        let key_end = cursor.string_end()?;
        let key: String = serde_json::from_slice(&body[key_start..key_end])
            .map_err(|_| FactsError::InvalidJson)?;
        cursor.skip_ws();
        if cursor.byte() != Some(b':') {
            return Err(FactsError::InvalidJson);
        }
        cursor.pos += 1;
        cursor.skip_ws();
        let value_start = cursor.pos;
        let value_end = cursor.value_end()?;
        let span = ByteSpan::new(value_start, value_end)?;
        match key.as_str() {
            "model" => spans.model = Some(span),
            "max_tokens" => spans.max_tokens = Some(span),
            "max_output_tokens" => spans.max_output_tokens = Some(span),
            "speed" => spans.speed = Some(span),
            _ => {}
        }
        cursor.skip_ws();
        match cursor.byte() {
            Some(b',') => cursor.pos += 1,
            Some(b'}') => break,
            _ => return Err(FactsError::InvalidJson),
        }
    }
    Ok(spans)
}

fn replace_json_span(
    body: &[u8],
    span: ByteSpan,
    replacement: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), FactsError> {
    if span.start > span.end || span.end > body.len() {
        return Err(FactsError::InvalidSpan);
    }
    output.clear();
    output.extend_from_slice(&body[..span.start]);
    output.extend_from_slice(replacement);
    output.extend_from_slice(&body[span.end..]);
    Ok(())
}

fn remove_json_member(body: &[u8], span: ByteSpan, output: &mut Vec<u8>) -> Result<(), FactsError> {
    if span.start > span.end || span.end > body.len() {
        return Err(FactsError::InvalidSpan);
    }
    let mut key_end = span.start;
    while key_end > 0 && body[key_end - 1].is_ascii_whitespace() {
        key_end -= 1;
    }
    if key_end == 0 || body[key_end - 1] != b':' {
        return Err(FactsError::InvalidSpan);
    }
    key_end -= 1;
    while key_end > 0 && body[key_end - 1].is_ascii_whitespace() {
        key_end -= 1;
    }
    if key_end == 0 || body[key_end - 1] != b'"' {
        return Err(FactsError::InvalidSpan);
    }
    key_end -= 1;
    let mut key_start = key_end;
    while key_start > 0 {
        key_start -= 1;
        if body[key_start] == b'"' && (key_start == 0 || body[key_start - 1] != b'\\') {
            break;
        }
    }
    let mut start = key_start;
    while start > 0 && body[start - 1].is_ascii_whitespace() {
        start -= 1;
    }
    let mut end = span.end;
    while end < body.len() && body[end].is_ascii_whitespace() {
        end += 1;
    }
    if end < body.len() && body[end] == b',' {
        end += 1;
    } else if start > 0 && body[start - 1] == b',' {
        start -= 1;
    }
    output.clear();
    output.extend_from_slice(&body[..start]);
    output.extend_from_slice(&body[end..]);
    Ok(())
}

struct Cursor<'a> {
    body: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(body: &'a [u8]) -> Self {
        Self { body, pos: 0 }
    }

    fn byte(&self) -> Option<u8> {
        self.body.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while self.byte().is_some_and(|byte| byte.is_ascii_whitespace()) {
            self.pos += 1;
        }
    }

    fn string_end(&mut self) -> Result<usize, FactsError> {
        if self.byte() != Some(b'"') {
            return Err(FactsError::InvalidJson);
        }
        self.pos += 1;
        while let Some(byte) = self.byte() {
            self.pos += 1;
            match byte {
                b'"' => return Ok(self.pos),
                b'\\' => {
                    self.pos += 1;
                    if self.byte().is_none() {
                        return Err(FactsError::InvalidJson);
                    }
                }
                _ => {}
            }
        }
        Err(FactsError::InvalidJson)
    }

    fn value_end(&mut self) -> Result<usize, FactsError> {
        match self.byte() {
            Some(b'"') => self.string_end(),
            Some(b'{') => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.byte() == Some(b'}') {
                        self.pos += 1;
                        return Ok(self.pos);
                    }
                    self.string_end()?;
                    self.skip_ws();
                    if self.byte() != Some(b':') {
                        return Err(FactsError::InvalidJson);
                    }
                    self.pos += 1;
                    self.skip_ws();
                    self.value_end()?;
                    self.skip_ws();
                    match self.byte() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(self.pos);
                        }
                        _ => return Err(FactsError::InvalidJson),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.byte() == Some(b']') {
                        self.pos += 1;
                        return Ok(self.pos);
                    }
                    self.value_end()?;
                    self.skip_ws();
                    match self.byte() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(self.pos);
                        }
                        _ => return Err(FactsError::InvalidJson),
                    }
                }
            }
            Some(_) => {
                let start = self.pos;
                while self.byte().is_some_and(|byte| {
                    !byte.is_ascii_whitespace() && !matches!(byte, b',' | b'}' | b']')
                }) {
                    self.pos += 1;
                }
                (self.pos > start)
                    .then_some(self.pos)
                    .ok_or(FactsError::InvalidJson)
            }
            None => Err(FactsError::InvalidJson),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(body: &[u8]) -> RequestFacts {
        RequestFacts::from_body(body, RequestClass::Main).expect("facts parse")
    }

    #[test]
    fn derives_facts_and_sorted_fingerprint_inputs_once() {
        let body = br#"{"model":"gpt-5","stream":true,"max_tokens":12,"speed":"fast","service_tier":"priority","prompt_cache_key":"cache","system":"sys","messages":[{"role":"user","content":"hello"}],"tools":[{"name":"z"},{"name":"a"}]}"#;
        let parsed = facts(body);
        assert_eq!(parsed.model.as_str(), "gpt-5");
        assert!(parsed.stream);
        assert_eq!(parsed.max_tokens, Some(12));
        assert_eq!(parsed.speed.as_ref().map(Name::as_str), Some("fast"));
        assert_eq!(
            parsed.service_tier,
            ServiceTierDecision::Forward(Name::new("priority").unwrap())
        );
        assert_eq!(
            parsed.fingerprint.as_ref().map(|value| value.0.as_str()),
            Some("8eb8070903d1fb42a90f47166e5a2a463df2ae012d9539b7b2afd2b92943c750")
        );
        assert!(parsed.affinity.prompt_cache.is_some());
        assert!(parsed.classifier.has_tools);
    }

    #[test]
    fn registered_edits_preserve_a_parseable_body() {
        let body = br#"{"model":"old","max_tokens":12,"max_output_tokens":7,"speed":"fast","messages":[]}"#;
        let parsed = facts(body);
        let mut output = Vec::new();
        parsed
            .edit(
                body,
                FactEdit::Model(Name::new("new").unwrap()),
                &mut output,
            )
            .unwrap();
        let value: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["model"], "new");
        parsed
            .edit(body, FactEdit::MaxTokens(24), &mut output)
            .unwrap();
        let value: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["max_tokens"], 24);
        parsed
            .edit(body, FactEdit::MaxOutputTokens(15), &mut output)
            .unwrap();
        let value: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["max_output_tokens"], 15);
        parsed
            .edit(body, FactEdit::RemoveSpeed, &mut output)
            .unwrap();
        let value: Value = serde_json::from_slice(&output).unwrap();
        let keys = value
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            keys,
            vec!["max_output_tokens", "max_tokens", "messages", "model"]
        );
    }

    #[test]
    fn empty_identifying_fields_have_no_fingerprint() {
        let parsed = facts(br#"{"model":"m","messages":[]}"#);
        assert_eq!(parsed.fingerprint, None);
    }
}
