//! Presentation-only restoration. The body owns request-local aliases, never a
//! global lease, and never turns an upstream failure into a successful terminal.

use std::ops::Range;

use axum::body::{Body, BodyDataStream};
use axum::response::Response;
use bytes::{Buf, Bytes};
use futures_util::{stream, StreamExt};

use super::json::{self, Node};
use super::request::ToolAliases;
use super::{ProfileError, MAX_BODY_BYTES, MAX_NAMES, MAX_NAME_BYTES, MAX_OUTPUT_BYTES};

const MAX_LINE_BYTES: usize = 5 * 1024 * 1024;
// Bound source-offset metadata independently of the raw event byte cap.
const MAX_DATA_LINES: usize = 100_000;
type Edit = (Range<usize>, Vec<u8>);

#[derive(Clone, Copy)]
enum Media {
    Json,
    Sse,
}

pub(super) fn restore(response: Response, aliases: ToolAliases) -> Result<Response, ProfileError> {
    if !response.status().is_success() {
        return Ok(response);
    }
    let mut types = response.headers().get_all("content-type").iter();
    let content_type = types
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(ProfileError::InvalidResponse)?;
    if types.next().is_some() {
        return Err(ProfileError::InvalidResponse);
    }
    let essence = content_type.split(';').next().unwrap_or("").trim();
    let media = if essence.eq_ignore_ascii_case("text/event-stream") {
        Media::Sse
    } else if essence.split_once('/').is_some_and(|(kind, subtype)| {
        kind.eq_ignore_ascii_case("application")
            && !subtype.is_empty()
            && subtype
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            && (subtype.eq_ignore_ascii_case("json")
                || subtype.rsplit_once('+').is_some_and(|(prefix, suffix)| {
                    !prefix.is_empty() && suffix.eq_ignore_ascii_case("json")
                }))
    }) {
        Media::Json
    } else {
        return Err(ProfileError::InvalidResponse);
    };
    let (mut parts, body) = response.into_parts();
    for header in [
        "content-length",
        "content-encoding",
        "content-md5",
        "content-digest",
        "repr-digest",
        "digest",
        "etag",
        "content-range",
        "accept-ranges",
        "last-modified",
        "signature",
        "signature-input",
        "trailer",
        "transfer-encoding",
    ] {
        parts.headers.remove(header);
    }
    let owner = AliasOwner {
        aliases,
        #[cfg(test)]
        dropped: None,
    };
    Ok(Response::from_parts(
        parts,
        restoring_body(body, owner, media),
    ))
}

struct AliasOwner {
    aliases: ToolAliases,
    #[cfg(test)]
    dropped: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

#[cfg(test)]
impl Drop for AliasOwner {
    fn drop(&mut self) {
        if let Some(dropped) = &self.dropped {
            dropped.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

fn restoring_body(body: Body, owner: AliasOwner, media: Media) -> Body {
    let mut upstream = body.into_data_stream();
    match media {
        Media::Json => Body::from_stream(stream::once(async move {
            let mut raw = Vec::new();
            while let Some(chunk) = upstream.next().await {
                let chunk = chunk?;
                if chunk.len() > MAX_BODY_BYTES - raw.len() {
                    return Err(axum::Error::new(ProfileError::Limit));
                }
                raw.extend_from_slice(&chunk);
            }
            let edits = name_edits(&raw, &owner.aliases, false).map_err(axum::Error::new)?;
            json::splice(&raw, edits)
                .map_err(response_error)
                .map_err(axum::Error::new)
        })),
        Media::Sse => {
            let state = SseBody {
                upstream,
                owner,
                framer: Framer::default(),
                chunk: Bytes::new(),
                eof: false,
                first: true,
            };
            // try_unfold consumes the entire state on EOF/error, releasing aliases
            // before reporting the terminal. No task polls upstream on our behalf.
            Body::from_stream(stream::try_unfold(state, |mut state| async move {
                loop {
                    if let Some(frame) = state
                        .framer
                        .read(&mut state.chunk, state.eof)
                        .map_err(axum::Error::new)?
                    {
                        let output = restore_event(frame, &state.owner.aliases, state.first)
                            .map_err(axum::Error::new)?;
                        state.first = false;
                        return Ok::<_, axum::Error>(Some((output, state)));
                    }
                    if state.eof {
                        return Ok(None);
                    }
                    match state.upstream.next().await {
                        Some(Ok(chunk)) => state.chunk = chunk,
                        Some(Err(error)) => return Err(error),
                        None => state.eof = true,
                    }
                }
            }))
        }
    }
}

fn response_error(error: ProfileError) -> ProfileError {
    match error {
        // A duplicate response key is never resolved to either occurrence.
        ProfileError::InvalidRequest | ProfileError::DuplicateKey => ProfileError::InvalidResponse,
        other => other,
    }
}

fn kind(node: &Node, raw: &[u8]) -> Result<Option<String>, ProfileError> {
    node.get("type")
        .map(|n| n.string(raw).map_err(response_error))
        .transpose()
}

fn name_edits(raw: &[u8], aliases: &ToolAliases, sse: bool) -> Result<Vec<Edit>, ProfileError> {
    let root = json::parse(raw).map_err(response_error)?;
    if root.fields().is_none() {
        return Err(ProfileError::InvalidResponse);
    }
    let mut edits = Vec::new();
    let mut output_size = raw.len();
    let mut block = |block: &Node| -> Result<(), ProfileError> {
        if kind(block, raw)?.as_deref() != Some("tool_use") {
            return Ok(());
        }
        let name = block.get("name").ok_or(ProfileError::InvalidResponse)?;
        if edits.len() == MAX_NAMES || name.end - name.start > 6 * MAX_NAME_BYTES + 2 {
            return Err(ProfileError::Limit);
        }
        let encoded = name.string(raw).map_err(response_error)?;
        if encoded.len() > MAX_NAME_BYTES {
            return Err(ProfileError::Limit);
        }
        let original = aliases.decode(&encoded)?;
        // Check exact JSON-string expansion before allocating a replacement.
        let size = original
            .bytes()
            .try_fold(2usize, |size, byte| {
                size.checked_add(match byte {
                    b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 8 | 12 => 2,
                    0..=0x1f => 6,
                    _ => 1,
                })
            })
            .ok_or(ProfileError::Limit)?;
        output_size = output_size
            .checked_sub(name.end - name.start)
            .and_then(|n| n.checked_add(size))
            .filter(|&n| n <= MAX_OUTPUT_BYTES)
            .ok_or(ProfileError::Limit)?;
        edits.push((
            name.start..name.end,
            serde_json::to_vec(original).map_err(|_| ProfileError::InvalidResponse)?,
        ));
        Ok(())
    };
    let message = match kind(&root, raw)?.as_deref() {
        Some("message") => Some(&root),
        Some("message_start") if sse => root.get("message"),
        Some("content_block_start") if sse => {
            block(
                root.get("content_block")
                    .ok_or(ProfileError::InvalidResponse)?,
            )?;
            None
        }
        _ => None,
    };
    if let Some(content) = message.and_then(|message| message.get("content")) {
        if let Some(items) = content.array() {
            for item in items {
                block(item)?;
            }
        } else if &raw[content.start..content.end] != b"null" {
            return Err(ProfileError::InvalidResponse);
        }
    }
    Ok(edits)
}

struct SseBody {
    upstream: BodyDataStream,
    owner: AliasOwner,
    framer: Framer,
    chunk: Bytes,
    eof: bool,
    first: bool,
}

#[derive(Default)]
struct Framer {
    raw: Vec<u8>,
    line_start: usize,
    pending_cr: bool,
}

impl Framer {
    fn push(&mut self, byte: u8) -> Result<(), ProfileError> {
        if self.raw.len() == MAX_BODY_BYTES
            || (!matches!(byte, b'\r' | b'\n')
                && self.raw.len() - self.line_start == MAX_LINE_BYTES)
        {
            return Err(ProfileError::Limit);
        }
        self.raw.push(byte);
        Ok(())
    }

    fn end_line(&mut self, end: usize) -> Option<Vec<u8>> {
        let empty = end == self.line_start;
        self.line_start = self.raw.len();
        if empty {
            self.line_start = 0;
            Some(std::mem::take(&mut self.raw))
        } else {
            None
        }
    }

    fn read(&mut self, chunk: &mut Bytes, eof: bool) -> Result<Option<Vec<u8>>, ProfileError> {
        // Each input byte is visited once, including one-byte upstream chunks.
        // A CR waits for one byte (or EOF), retaining split CRLF exactly.
        while !chunk.is_empty() || (eof && self.pending_cr) {
            if self.pending_cr {
                let end = self.raw.len() - 1;
                if chunk.first() == Some(&b'\n') {
                    self.push(b'\n')?;
                    chunk.advance(1);
                }
                self.pending_cr = false;
                if let Some(frame) = self.end_line(end) {
                    return Ok(Some(frame));
                }
            }
            let Some(&byte) = chunk.first() else { break };
            let end = self.raw.len();
            self.push(byte)?;
            chunk.advance(1);
            match byte {
                b'\r' => self.pending_cr = true,
                b'\n' => {
                    if let Some(frame) = self.end_line(end) {
                        return Ok(Some(frame));
                    }
                }
                _ => {}
            }
        }
        if eof && !self.raw.is_empty() {
            return Err(ProfileError::InvalidResponse);
        }
        Ok(None)
    }
}

struct DataSpan {
    json: Range<usize>,
    raw_start: usize,
}

fn restore_event(raw: Vec<u8>, aliases: &ToolAliases, first: bool) -> Result<Bytes, ProfileError> {
    std::str::from_utf8(&raw).map_err(|_| ProfileError::InvalidResponse)?;
    // SSE ignores exactly one initial BOM, but the original bytes remain intact.
    let start = if first && raw.starts_with(b"\xef\xbb\xbf") {
        3
    } else {
        0
    };
    let (mut cursor, mut data, mut spans) = (start, Vec::new(), Vec::new());
    while cursor < raw.len() {
        let start = cursor;
        while cursor < raw.len() && !matches!(raw[cursor], b'\r' | b'\n') {
            cursor += 1;
        }
        let end = cursor;
        if raw.get(cursor) == Some(&b'\r') {
            cursor += 1;
        }
        if raw.get(cursor) == Some(&b'\n') {
            cursor += 1;
        }
        let line = &raw[start..end];
        let Some(value) = line
            .strip_prefix(b"data:")
            .or_else(|| (line == b"data").then_some(b"".as_slice()))
        else {
            continue;
        };
        let value = value.strip_prefix(b" ").unwrap_or(value);
        let separator = usize::from(!spans.is_empty());
        if spans.len() == MAX_DATA_LINES
            || data
                .len()
                .checked_add(separator)
                .and_then(|n| n.checked_add(value.len()))
                .is_none_or(|n| n > MAX_BODY_BYTES)
        {
            return Err(ProfileError::Limit);
        }
        if separator != 0 {
            data.push(b'\n');
        }
        let json_start = data.len();
        spans.push(DataSpan {
            json: json_start..json_start + value.len(),
            raw_start: end - value.len(),
        });
        data.extend_from_slice(value);
    }
    if spans.is_empty() {
        return Ok(Bytes::from(raw));
    }
    let mut edits = name_edits(&data, aliases, true)?;
    let mut span_index = 0;
    for (range, _) in &mut edits {
        while spans
            .get(span_index)
            .is_some_and(|span| span.json.end <= range.start)
        {
            span_index += 1;
        }
        let span = spans.get(span_index).ok_or(ProfileError::InvalidResponse)?;
        if range.start < span.json.start || range.end > span.json.end {
            // Crossing an inserted SSE LF would change framing, not just a name.
            return Err(ProfileError::InvalidResponse);
        }
        *range = span.raw_start + range.start - span.json.start
            ..span.raw_start + range.end - span.json.start;
    }
    json::splice(&raw, edits).map_err(response_error)
}

#[cfg(test)]
mod tests {
    use super::super::request::{adapt_request, Adaptation, AdaptedRequest};
    use super::*;
    use std::{
        io,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };

    fn profiled(raw: &'static [u8]) -> AdaptedRequest {
        match adapt_request(Bytes::from_static(raw)).unwrap() {
            Adaptation::Profiled(adapted) => adapted,
            Adaptation::Bypass(reason) => panic!("unexpected bypass {reason:?}"),
        }
    }

    fn fixture() -> (ToolAliases, String) {
        let adapted = profiled(br#"{"model":"claude-test","max_tokens":32,"messages":[{"role":"user","content":"hello"}],"tools":[{"name":"lookup_weather","input_schema":{"type":"object","properties":{}}}]}"#);
        let body = json::parse(&adapted.body).unwrap();
        let name = body.get("tools").unwrap().array().unwrap()[0]
            .get("name")
            .unwrap()
            .string(&adapted.body)
            .unwrap();
        assert_ne!(
            name, "lookup_weather",
            "fixture must exercise a real name rewrite"
        );
        let aliases = adapted.aliases;
        assert_eq!(aliases.decode(&name).unwrap(), "lookup_weather");
        (aliases, name)
    }

    fn response(body: Body, media: &str) -> Response {
        Response::builder()
            .header("content-type", media)
            .body(body)
            .unwrap()
    }

    async fn collect(response: Response) -> Bytes {
        axum::body::to_bytes(response.into_body(), MAX_OUTPUT_BYTES * 2)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn json_changes_only_semantic_names_and_representation_headers() {
        let (aliases, alias) = fixture();
        let raw = format!(
            r#" {{ "content":[{{"input":{{"name":"{alias}","n":1e+09,"big":3402823669209384634633746074317682114550,"zero":-0,"opaque":"\uD800"}},"na\u006de":"{alias}","type":"tool_use"}},{{"type":"thinking","signature":"{alias}"}},{{"type":"text","text":"{alias}"}}],"ty\u0070e":"message","name":"{alias}" }} "#
        );
        let expected = format!(
            r#" {{ "content":[{{"input":{{"name":"{alias}","n":1e+09,"big":3402823669209384634633746074317682114550,"zero":-0,"opaque":"\uD800"}},"na\u006de":"lookup_weather","type":"tool_use"}},{{"type":"thinking","signature":"{alias}"}},{{"type":"text","text":"{alias}"}}],"ty\u0070e":"message","name":"{alias}" }} "#
        );
        let response = Response::builder()
            .header(
                "content-type",
                "application/vnd.anthropic+json; charset=utf-8",
            )
            .header("content-length", raw.len())
            .header("etag", "old")
            .header("content-encoding", "gzip")
            .header("content-digest", "old")
            .header("x-request-id", "keep")
            .body(Body::from(raw))
            .unwrap();
        let restored = restore(response, aliases).unwrap();
        assert_eq!(restored.headers()["x-request-id"], "keep");
        for header in [
            "content-length",
            "etag",
            "content-encoding",
            "content-digest",
        ] {
            assert!(!restored.headers().contains_key(header));
        }
        assert_eq!(collect(restored).await, expected);
    }

    #[tokio::test]
    async fn sse_all_byte_splits_multiline_crlf_cr_and_no_synthetic_terminal() {
        let (_, alias) = fixture();
        for ending in ["\n", "\r\n", "\r"] {
            let raw = format!(": keep 雪🌦️{ending}id: x{ending}{ending}event: content_block_start{ending}data: {{\"content_block\":{{\"name\":\"{alias}\",\"input\":{{\"n\":1e+09}},\"type\":\"tool_use\"}},{ending}data: \"type\":\"content_block_start\"}}{ending}{ending}");
            let expected = format!(": keep 雪🌦️{ending}id: x{ending}{ending}event: content_block_start{ending}data: {{\"content_block\":{{\"name\":\"lookup_weather\",\"input\":{{\"n\":1e+09}},\"type\":\"tool_use\"}},{ending}data: \"type\":\"content_block_start\"}}{ending}{ending}");
            for split in 0..=raw.len() {
                let (aliases, _) = fixture();
                let chunks = [
                    Bytes::copy_from_slice(&raw.as_bytes()[..split]),
                    Bytes::copy_from_slice(&raw.as_bytes()[split..]),
                ];
                let body = Body::from_stream(stream::iter(chunks.map(Ok::<_, io::Error>)));
                assert_eq!(
                    collect(restore(response(body, "text/event-stream"), aliases).unwrap()).await,
                    expected
                );
            }
            let (aliases, _) = fixture();
            let chunks: Vec<_> = raw
                .as_bytes()
                .chunks(1)
                .map(|b| Ok::<_, io::Error>(Bytes::copy_from_slice(b)))
                .collect();
            assert_eq!(
                collect(
                    restore(
                        response(Body::from_stream(stream::iter(chunks)), "text/event-stream"),
                        aliases
                    )
                    .unwrap()
                )
                .await,
                expected
            );
        }
    }

    #[test]
    fn message_start_escaped_alias_and_unknown_safe_event() {
        let (aliases, alias) = fixture();
        let first = alias.as_bytes()[0];
        let escaped = format!("\\u{first:04x}{}", &alias[1..]);
        let raw = format!(
            r#"{{"message":{{"content":[{{"name":"{escaped}","type":"tool_use"}}]}},"type":"message_start"}}"#
        );
        let edits = name_edits(raw.as_bytes(), &aliases, true).unwrap();
        assert_eq!(json::splice(raw.as_bytes(), edits).unwrap(), br#"{"message":{"content":[{"name":"lookup_weather","type":"tool_use"}]},"type":"message_start"}"#.as_slice());
        let raw = br#"data: {"type":"future_metadata","name":"unknown","n":1e999999999}

"#;
        assert_eq!(
            restore_event(raw.to_vec(), &aliases, true).unwrap(),
            raw.as_slice()
        );
        let raw = format!("\u{feff}data: {{\"type\":\"content_block_start\",\"content_block\":{{\"type\":\"tool_use\",\"name\":\"{alias}\"}}}}\n\n");
        assert_eq!(restore_event(raw.into_bytes(), &aliases, true).unwrap(), "\u{feff}data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"name\":\"lookup_weather\"}}\n\n");
    }

    #[tokio::test]
    async fn invalid_unknown_tools_partial_frames_and_buffer_limit_are_errors() {
        for raw in [
            br#"{"type":"message","content":[{"type":"tool_use","name":"not-offered"}]}"#
                .as_slice(),
            br#"{"type":"message","type":"message"}"#,
            b"{",
            b"\xff",
        ] {
            let (aliases, _) = fixture();
            let restored = restore(
                response(Body::from(raw.to_vec()), "application/json"),
                aliases,
            )
            .unwrap();
            assert!(axum::body::to_bytes(restored.into_body(), MAX_OUTPUT_BYTES)
                .await
                .is_err());
        }
        for raw in [b"data: {}".as_slice(), b"data: {}\n", b": comment", b"data: [DONE]\n\n", b"data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"name\":\"not-offered\"}}\n\n", b"data: \xff\n\n"] {
            let (aliases, _) = fixture();
            let restored = restore(response(Body::from(raw.to_vec()), "text/event-stream"), aliases).unwrap();
            assert!(axum::body::to_bytes(restored.into_body(), MAX_OUTPUT_BYTES).await.is_err());
        }
        let (aliases, _) = fixture();
        let restored = restore(
            response(
                Body::from(vec![b' '; MAX_BODY_BYTES + 1]),
                "application/json",
            ),
            aliases,
        )
        .unwrap();
        assert!(axum::body::to_bytes(restored.into_body(), MAX_OUTPUT_BYTES)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn history_alias_restores_and_never_encoded_alias_still_errors() {
        // DEF-2039: the upstream saw `historical_only`'s alias in this request, so
        // a model reusing it is restored instead of failing after the turn ran.
        let request = br#"{"model":"claude-test","max_tokens":32,"tools":[{"name":"lookup_weather","input_schema":{"type":"object"}}],"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"old","name":"historical_only","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"old","content":"done"}]}]}"#;
        let adapted = profiled(request);
        let root = json::parse(&adapted.body).unwrap();
        let history = root.get("messages").unwrap().array().unwrap()[0]
            .get("content")
            .unwrap()
            .array()
            .unwrap()[0]
            .get("name")
            .unwrap()
            .string(&adapted.body)
            .unwrap();
        assert_ne!(history, "historical_only", "history must be encoded");
        let raw =
            format!(r#"{{"type":"message","content":[{{"type":"tool_use","name":"{history}"}}]}}"#);
        let restored = restore(
            response(Body::from(raw), "application/json"),
            adapted.aliases,
        )
        .unwrap();
        assert_eq!(
            collect(restored).await,
            r#"{"type":"message","content":[{"type":"tool_use","name":"historical_only"}]}"#
        );

        // A well-formed alias of a name this request never sent stays an error.
        let never = profiled(request).aliases;
        let other = profiled(br#"{"model":"claude-test","tools":[{"name":"never_sent"}]}"#);
        let root = json::parse(&other.body).unwrap();
        let unencoded = root.get("tools").unwrap().array().unwrap()[0]
            .get("name")
            .unwrap()
            .string(&other.body)
            .unwrap();
        assert!(matches!(
            never.decode(&unencoded),
            Err(ProfileError::UnofferedTool)
        ));
        let raw = format!(
            r#"{{"type":"message","content":[{{"type":"tool_use","name":"{unencoded}"}}]}}"#
        );
        let restored = restore(response(Body::from(raw), "application/json"), never).unwrap();
        assert!(axum::body::to_bytes(restored.into_body(), MAX_OUTPUT_BYTES)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn non_success_is_unchanged_and_unknown_success_media_refuses() {
        let (aliases, _) = fixture();
        let original = Response::builder()
            .status(429)
            .header("content-type", "text/plain")
            .header("content-length", "8")
            .header("etag", "keep")
            .body(Body::from("rejected"))
            .unwrap();
        let original_headers = original.headers().clone();
        let restored = restore(original, aliases).unwrap();
        assert_eq!(restored.status(), 429);
        assert_eq!(restored.headers(), &original_headers);
        assert_eq!(collect(restored).await, "rejected");
        for media in ["text/plain", "application/notjson", "application/+json"] {
            let (aliases, _) = fixture();
            assert!(matches!(
                restore(response(Body::empty(), media), aliases),
                Err(ProfileError::InvalidResponse)
            ));
        }
    }

    fn watched(body: Body) -> (Body, Arc<AtomicUsize>) {
        let (aliases, _) = fixture();
        let dropped = Arc::new(AtomicUsize::new(0));
        let owner = AliasOwner {
            aliases,
            dropped: Some(dropped.clone()),
        };
        (restoring_body(body, owner, Media::Sse), dropped)
    }

    #[tokio::test]
    async fn lazy_ownership_drops_before_poll_mid_event_eof_and_upstream_error() {
        let polls = Arc::new(AtomicUsize::new(0));
        let polled = polls.clone();
        let upstream = stream::poll_fn(move |_| {
            polled.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::<Option<Result<Bytes, io::Error>>>::Pending
        });
        let (body, dropped) = watched(Body::from_stream(upstream));
        assert_eq!(polls.load(Ordering::SeqCst), 0);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        drop(body);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);

        let upstream = stream::iter([Ok::<_, io::Error>(Bytes::from_static(b"data: {"))])
            .chain(stream::pending());
        let (body, dropped) = watched(Body::from_stream(upstream));
        let mut stream = body.into_data_stream();
        assert!(futures_util::poll!(stream.next()).is_pending());
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        drop(stream);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);

        let upstream = stream::iter([
            Ok(Bytes::from_static(b": delivered\n\n")),
            Err(io::Error::other("upstream failed")),
        ]);
        let (body, dropped) = watched(Body::from_stream(upstream));
        let mut stream = body.into_data_stream();
        assert_eq!(stream.next().await.unwrap().unwrap(), ": delivered\n\n");
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        assert!(stream
            .next()
            .await
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("upstream failed"));
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert!(stream.next().await.is_none());

        let (body, dropped) = watched(Body::from("data: {}\n"));
        let mut stream = body.into_data_stream();
        assert!(stream.next().await.unwrap().is_err());
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert!(stream.next().await.is_none());

        let (body, dropped) = watched(Body::from(": eof\n\n"));
        assert_eq!(axum::body::to_bytes(body, 1024).await.unwrap(), ": eof\n\n");
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn framer_enforces_line_and_event_caps_and_complete_cr_at_eof() {
        let mut framer = Framer::default();
        let mut chunk = Bytes::from(vec![b'x'; MAX_LINE_BYTES + 1]);
        assert!(matches!(
            framer.read(&mut chunk, false),
            Err(ProfileError::Limit)
        ));
        assert_eq!(framer.raw.len(), MAX_LINE_BYTES);
        let mut framer = Framer::default();
        let mut raw = vec![b'x'; MAX_LINE_BYTES];
        raw.push(b'\n');
        raw.extend(vec![b'y'; MAX_BODY_BYTES - raw.len() + 1]);
        assert!(matches!(
            framer.read(&mut Bytes::from(raw), false),
            Err(ProfileError::Limit)
        ));
        assert_eq!(framer.raw.len(), MAX_BODY_BYTES);
        let mut framer = Framer::default();
        assert!(framer
            .read(&mut Bytes::from_static(b": ok\r\r"), false)
            .unwrap()
            .is_none());
        assert_eq!(
            framer.read(&mut Bytes::new(), true).unwrap().unwrap(),
            b": ok\r\r"
        );
        assert!(framer.read(&mut Bytes::new(), true).unwrap().is_none());
    }

    #[test]
    fn output_amplification_names_and_data_line_caps_bind() {
        let (aliases, _) = fixture();
        let raw = format!(
            r#"{{"type":"message","content":[{{"type":"tool_use","name":"{}"}}]}}"#,
            "a".repeat(6 * MAX_NAME_BYTES + 1)
        );
        assert!(matches!(
            name_edits(raw.as_bytes(), &aliases, false),
            Err(ProfileError::Limit)
        ));
        let raw = format!("{}\n", "data:\n".repeat(MAX_DATA_LINES + 1));
        assert!(matches!(
            restore_event(raw.into_bytes(), &aliases, true),
            Err(ProfileError::Limit)
        ));
        let raw = b"x";
        assert!(matches!(
            json::splice(raw, vec![(0..1, vec![b'x'; MAX_OUTPUT_BYTES + 1])]),
            Err(ProfileError::Limit)
        ));
    }
}
