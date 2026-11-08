//! The four Gmail tools (W4).
//!
//! `google__gmail_search`, `google__gmail_get` (Read),
//! `google__gmail_draft` (Write) and `google__gmail_send` (Write,
//! `destructiveHint`). Each takes the lease the runtime's pre-capture step
//! admitted; nothing here reads a lease from anywhere else or retries.
//!
//! # Truth label
//!
//! BUILT W4 and FIXTURE-PROVEN ONLY: every test in this file drives the
//! in-process fixture in `fixture.rs`, and no request from this code has
//! reached a Google endpoint. The family is INERT in the deployment until
//! O-G4 (KEK, custody, migration 0034, the maintenance role grant) and O-G5
//! (the first real connect, `throttle-rc tools init|bind`, `tools grant
//! <alias> integration:write`). The real driver is `throttle-rc agent`
//! composing `PlatformIntegrationLeaseSource`, reached through
//! `throttle-rc tools shim`. Demo D2 — draft, the human reads it in Gmail,
//! then send — is measured live at O-G5 / W8.
//!
//! # The draft-first law
//!
//! `google__gmail_send` takes `{draft_id}` and nothing else. There is no
//! argument shape that composes and sends in one act, so every message that
//! leaves is one the human could have opened in Gmail first. The law is
//! enforced AT THIS GATEWAY ONLY: Google's `gmail.compose` scope also
//! permits `drafts.send` directly, so another client holding the same grant
//! is not bound by it (`DEF-730`, accepted residual — closed by a narrower
//! scope, not by more code here).
//!
//! # What this module refuses to do
//!
//! * It never fetches attachment BYTES. `google__gmail_get` lists what is
//!   attached — id, name, type, size — and stops. A tool that pulled a
//!   stranger's attachment into the workspace on the agent's own initiative
//!   would be a different consent conversation than the one the human had.
//! * It never invents a `From:`. Gmail fills it from the account, so the
//!   message header cannot claim an identity this code chose.
//! * It never returns the `raw` message it built. A draft result carries
//!   the ids, the recipients and the byte count.
//!
//! # Bounds, all re-checked in Rust
//!
//! Native dispatch never enforces `input_schema`, so every bound in the
//! descriptor is checked again here, BEFORE a request is built: the search
//! query (512 bytes) and limit (25), the `google__gmail_get` body ceiling
//! ([`MAX_GMAIL_BODY_BYTES`], 256 KiB), the recipient list lengths, and the
//! total RFC 822 size against [`MAX_MULTIPART_UPLOAD_BYTES`] (5 MiB — a
//! Throttle bound on the whole draft, not Google's own multipart ceiling).
//!
//! That last one is checked on the ENCODED message, in two steps, so that
//! an over-size reply costs Google nothing at all: a cheap lower bound on
//! the base64 payload, then the exact unthreaded message plus
//! [`MAX_REPLY_HEADER_BYTES`]. Counting the body raw under-counted it by
//! ~94 KiB and let a band of sizes reach `fetch_threading` (`DEF-1182`).

use anyhow::{bail, Context as _, Result};
use base64::Engine as _;
use serde_json::{json, Value};
use std::path::Path;

use super::drive::{
    mime_from_extension, multipart_body, optional_string, pick_boundary, read_source_blocking,
    string_arg,
};
use super::http::GoogleHttp;
use super::{
    bounded_int, email_list, validate_header_text, DISPATCH_DEADLINE_STATE,
    MAX_MULTIPART_UPLOAD_BYTES,
};
use crate::tool_gateway::integration::IntegrationRefusal;

/// The SHARED budget `google__gmail_search` may spend on its metadata
/// fan-out — all of it, not one leg of it.
///
/// The search is the family's only multi-request READ: one `messages.list`
/// and then one `format=metadata` GET per hit, up to `limit` = 25 of them,
/// every one of them holding the same dispatch permit. Bounding each leg at
/// [`super::GOOGLE_HTTP_TIMEOUT`] bounded the fan-out at 25 × 30 s, which is
/// what widened the family's per-permit hold ~13× over W3's two-request
/// shape (`DEF-1184`). With this budget the tool's worst case is one 30 s
/// list plus 30 s of fan-out — the SAME hold W3's Drive tools had.
///
/// Elapsing REFUSES typed and retryable. It deliberately does not answer the
/// hits gathered so far: a partial page that looked like a complete one
/// would be a search result the agent could not tell from the truth.
pub const GMAIL_SEARCH_METADATA_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// The encoding Gmail's `raw` field takes.
const B64URL: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE;
/// Standard base64, for MIME part bodies.
const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

/// How much message body `google__gmail_get` will ever return. A larger
/// answer is TRUNCATED and says so; it is never silently cut.
pub const MAX_GMAIL_BODY_BYTES: usize = 256 * 1024;
/// How deep a MIME tree this module will walk. A message nested deeper than
/// this is answered from what was found above the bound rather than
/// recursing without a limit.
const MAX_MIME_DEPTH: usize = 20;
/// Base64 body lines are folded at this width, as RFC 2045 requires.
const B64_LINE: usize = 76;
/// How many fresh MIME boundaries a message tries before refusing.
const BOUNDARY_ATTEMPTS: usize = 8;

/// The headers `google__gmail_search` asks for per hit.
const SEARCH_HEADERS: [&str; 5] = ["From", "To", "Subject", "Date", "Message-ID"];
/// The headers a reply needs from the message it threads onto.
const THREAD_HEADERS: [&str; 3] = ["Message-ID", "References", "Subject"];
/// The headers `google__gmail_get` returns.
const GET_HEADERS: [&str; 7] = [
    "From",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "References",
];

// ---------------------------------------------------------------------------
// Read tools
// ---------------------------------------------------------------------------

/// `google__gmail_search`.
pub async fn search(
    http: &GoogleHttp<'_>,
    arguments: &Value,
    metadata_budget: std::time::Duration,
) -> Result<Value> {
    let query = string_arg(arguments, "query")?;
    if query.is_empty() || query.len() > 512 {
        bail!("query must be 1..=512 bytes");
    }
    let limit = bounded_int(arguments, "limit", 1, 25, 10)?;
    let mut request = http
        .get("/gmail/v1/users/me/messages")
        .query(&[("q", query.to_owned()), ("maxResults", limit.to_string())]);
    for label in string_list(arguments, "label_ids", 10, 64)? {
        request = request.query(&[("labelIds", label)]);
    }
    if let Some(token) = page_token(arguments)? {
        request = request.query(&[("pageToken", token)]);
    }
    let listed = http.json(http.send(request).await?).await?;
    let ids = listed
        .get("messages")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .take(limit as usize)
                .filter_map(|row| row.get("id").and_then(Value::as_str).map(str::to_owned))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    // One metadata GET per hit, bounded by `limit`, never by the page size
    // Google felt like returning — and the WHOLE fan-out bounded by ONE
    // shared budget, not by each leg's socket timeout. `limit` admits 25
    // hits, so a per-leg bound alone would let this tool hold its dispatch
    // permit for 25 × `GOOGLE_HTTP_TIMEOUT` and four such searches would
    // starve every other Gmail, Calendar and Drive tool (`DEF-1184`).
    let fan_out = async {
        let mut messages = Vec::with_capacity(ids.len());
        for id in ids {
            let id = validate_gmail_id(&id, "message_id")?.to_owned();
            let message = fetch_metadata(http, &id, &SEARCH_HEADERS).await?;
            let headers = header_map(&message);
            messages.push(json!({
                "message_id": message.get("id").cloned().unwrap_or(Value::Null),
                "thread_id": message.get("threadId").cloned().unwrap_or(Value::Null),
                "from": header(&headers, "from"),
                "to": header(&headers, "to"),
                "subject": header(&headers, "subject"),
                "date": header(&headers, "date"),
                "snippet": message.get("snippet").cloned().unwrap_or(Value::Null),
                "label_ids": message.get("labelIds").cloned().unwrap_or_else(|| json!([])),
            }));
        }
        Ok::<_, anyhow::Error>(messages)
    };
    let messages = match tokio::time::timeout(metadata_budget, fan_out).await {
        Ok(gathered) => gathered?,
        Err(_elapsed) => {
            return Err(IntegrationRefusal::IntegrationLeaseRefused {
                retryable: true,
                state: DISPATCH_DEADLINE_STATE.to_owned(),
            }
            .into())
        }
    };
    Ok(json!({
        "messages": messages,
        "next_page_token": listed.get("nextPageToken").cloned().unwrap_or(Value::Null),
    }))
}

/// `google__gmail_get`.
pub async fn get(http: &GoogleHttp<'_>, arguments: &Value) -> Result<Value> {
    let message_id = validate_gmail_id(string_arg(arguments, "message_id")?, "message_id")?;
    let format = match optional_string(arguments, "format")? {
        None => "text",
        Some(value @ ("metadata" | "text")) => value,
        Some(other) => bail!("unknown format '{other}'"),
    };
    let max_body_bytes = bounded_int(
        arguments,
        "max_body_bytes",
        1,
        MAX_GMAIL_BODY_BYTES as u64,
        MAX_GMAIL_BODY_BYTES as u64,
    )? as usize;

    let request = http
        .get(&format!("/gmail/v1/users/me/messages/{message_id}"))
        .query(&[("format", "full")]);
    let message = http.json(http.send(request).await?).await?;
    let headers = header_map(&message);

    let mut walk = MimeWalk::default();
    if let Some(payload) = message.get("payload") {
        walk.visit(payload, 0);
    }

    let mut answer = json!({
        "message_id": message.get("id").cloned().unwrap_or(Value::Null),
        "thread_id": message.get("threadId").cloned().unwrap_or(Value::Null),
        "snippet": message.get("snippet").cloned().unwrap_or(Value::Null),
        "label_ids": message.get("labelIds").cloned().unwrap_or_else(|| json!([])),
        "headers": GET_HEADERS
            .iter()
            .filter_map(|name| {
                header(&headers, &name.to_ascii_lowercase())
                    .as_str()
                    .map(|value| (name.to_owned().to_owned(), json!(value)))
            })
            .collect::<serde_json::Map<_, _>>(),
        // Listed, never fetched: no request path in this module contains
        // `/attachments/`.
        "attachments": walk.attachments,
    });
    if format == "text" {
        // text/plain wins; an HTML-only message is stripped to text HERE,
        // so the agent never has to parse markup and a tracking pixel's URL
        // never becomes part of the answer.
        let (body, from_html) = match (walk.plain, walk.html) {
            (Some(plain), _) => (plain, false),
            // Off the async worker, like `drive::read_source_blocking`: the
            // strip is linear but the part is a third party's, up to
            // `MAX_GOOGLE_RESPONSE_BYTES` (MEASURED 93 ms for 3.8 MB), and
            // the caller is holding one of the family's four dispatch
            // permits for the whole dispatch.
            (None, Some(html)) => (html_to_text_blocking(html).await?, true),
            (None, None) => (String::new(), false),
        };
        let (body, truncated) = truncate_utf8(&body, max_body_bytes);
        answer["body"] = json!(body);
        answer["truncated"] = json!(truncated);
        answer["body_from_html"] = json!(from_html);
    }
    Ok(answer)
}

// ---------------------------------------------------------------------------
// Write tools
// ---------------------------------------------------------------------------

/// `google__gmail_draft` — Write: it leaves a draft in the human's mailbox.
/// Nothing is sent.
pub async fn draft(http: &GoogleHttp<'_>, arguments: &Value, root: &Path) -> Result<Value> {
    let to = email_list(arguments, "to", 50)?;
    if to.is_empty() {
        bail!("to must name at least one address");
    }
    let cc = email_list(arguments, "cc", 50)?;
    let bcc = email_list(arguments, "bcc", 50)?;
    let subject =
        validate_header_text(string_arg(arguments, "subject")?, "subject", 998)?.to_owned();
    let body = body_argument(arguments)?;

    // Attachments are read FIRST and from the workspace only: the path
    // rules (`..`, absolute, symlink escape ⇒ `path_outside_workspace`) and
    // the per-file 5 MiB ceiling are `drive::read_source_blocking`'s, reused
    // rather than reimplemented.
    //
    // The RUNNING total is what bounds the heap. `read_source_blocking` caps
    // each file at `MAX_MULTIPART_UPLOAD_BYTES` INDIVIDUALLY, and
    // `string_list` admits ten of them, so reading the whole list before
    // checking the size made 10 × 5 MiB = 50 MiB resident on a call the
    // total refuses anyway — ~5× the per-call heap this family documents
    // (`DEF-1185`). Counting as we go refuses BEFORE the next read, so the
    // most workspace source that can ever be resident is the cap plus the
    // one file that crossed it.
    let mut attachments = Vec::new();
    let mut payload = encoded_len(body.len());
    for rel in string_list(arguments, "attachments", 10, 1024)? {
        if payload > MAX_MULTIPART_UPLOAD_BYTES {
            return Err(IntegrationRefusal::PayloadTooLarge {
                max_bytes: MAX_MULTIPART_UPLOAD_BYTES as u64,
            }
            .into());
        }
        let (path, bytes) = read_source_blocking(root, &rel).await?;
        payload += encoded_len(bytes.len());
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(sanitize_filename)
            .unwrap_or_else(|| "attachment".to_owned());
        let mime = mime_from_extension(&path).to_owned();
        attachments.push(Attachment {
            filename,
            mime,
            bytes,
        });
    }

    // The size refusal happens BEFORE any request — including before the
    // threading fetch — so an over-size draft costs Google nothing, not
    // even one threading-metadata GET, and the agent gets a typed
    // `payload_too_large` instead of an upstream 413.
    //
    // It takes two steps, because the only number that can be compared
    // against the cap honestly is the one `build_rfc822` itself produces,
    // and building is not free:
    //
    // 1. A cheap LOWER bound: the base64 payload, which the message
    //    carries verbatim. Over the cap here and nothing is built at all,
    //    so ten 5 MiB attachments cost one arithmetic pass rather than a
    //    67 MiB assembly. `encoded_len` — NOT `body.len()`: base64 and its
    //    76-column folds grow a 256 KiB body to 358_728 bytes, and
    //    counting the body raw left a ~94 KiB band in which the pre-check
    //    passed, the threading GET went out, and only the post-build check
    //    refused (`DEF-1182`).
    // 2. The EXACT unthreaded message, plus the worst case the reply
    //    headers can add ([`MAX_REPLY_HEADER_BYTES`]). `build_rfc822` is
    //    the authority on its own size, so this projection cannot drift
    //    from the bytes that would be sent. On the non-reply path the
    //    projection IS the message and the buffer is reused; on the reply
    //    path it is conservative by at most that allowance, which is the
    //    price of refusing BEFORE the GET rather than after it.
    //
    // Step 1 is the `payload` the attachment loop accumulated: the same
    // arithmetic, now spent one file at a time so the last read is the last
    // allocation rather than the tenth.
    if payload > MAX_MULTIPART_UPLOAD_BYTES {
        return Err(IntegrationRefusal::PayloadTooLarge {
            max_bytes: MAX_MULTIPART_UPLOAD_BYTES as u64,
        }
        .into());
    }
    let reply_to = match optional_string(arguments, "reply_to_message_id")? {
        Some(id) => Some(validate_gmail_id(id, "reply_to_message_id")?),
        None => None,
    };
    let unthreaded = build_rfc822(&to, &cc, &bcc, &subject, &body, &attachments, None)?;
    let projected = unthreaded.len()
        + if reply_to.is_some() {
            MAX_REPLY_HEADER_BYTES
        } else {
            0
        };
    if projected > MAX_MULTIPART_UPLOAD_BYTES {
        return Err(IntegrationRefusal::PayloadTooLarge {
            max_bytes: MAX_MULTIPART_UPLOAD_BYTES as u64,
        }
        .into());
    }

    let threading = match reply_to {
        Some(id) => Some(fetch_threading(http, id).await?),
        None => None,
    };
    // `subject` travels back out of the match: the answer reports the
    // subject the DRAFT carries, which for a reply is the ORIGINAL's,
    // `Re: `-prefixed — not the agent's own words.
    //
    // `threaded` travels with it. Gmail honours a `threadId` only for a
    // message that ALSO carries the RFC 2822 reply headers and a matching
    // `Subject` (Gmail API guide, Sending Email → Threads; a GOOGLE
    // contract this tree has not measured — O-G5). Two of the three are
    // ours to guarantee, and `draft()` guarantees what it can and REPORTS
    // what it cannot: with the original's `Message-ID` dropped by
    // `admissible_upstream_header`, or its `Subject` unusable, the reply
    // will land in a new thread, and saying otherwise would be a claim
    // about someone else's mailbox this code cannot back (`DEF-1189`).
    let (raw, subject, threaded) = match threading.as_ref() {
        // The projection above WAS this message: reuse it rather than
        // encoding several megabytes a second time.
        None => (unthreaded, subject, None),
        Some(thread) => {
            // Released before the threaded message is built: `projected`
            // already read its length, and holding both would put two
            // ≤ 5 MiB copies of the same mail on the heap at once.
            drop(unthreaded);
            let subject = reply_subject(thread.subject.as_deref(), &subject);
            let raw = build_rfc822(&to, &cc, &bcc, &subject, &body, &attachments, Some(thread))?;
            let threaded = thread.message_id.is_some() && thread.subject.is_some();
            (raw, subject, Some(threaded))
        }
    };
    // The backstop. With the allowance above this cannot fire — every
    // over-size message has already been refused without a request — and
    // it stays because a future header added to `build_rfc822` without a
    // matching allowance must refuse rather than send.
    if raw.len() > MAX_MULTIPART_UPLOAD_BYTES {
        return Err(IntegrationRefusal::PayloadTooLarge {
            max_bytes: MAX_MULTIPART_UPLOAD_BYTES as u64,
        }
        .into());
    }

    let created = if attachments.is_empty() {
        // The base64 copy is built HERE and only here: the upload branch
        // below sends `raw` as a `message/rfc822` media part and never reads
        // this field, so encoding it unconditionally added a ≤ 6.7 MiB
        // buffer to exactly the calls that could least afford one.
        let mut message = json!({"raw": B64URL.encode(&raw)});
        if let Some(thread) = threading.as_ref() {
            message["threadId"] = json!(thread.thread_id);
        }
        let request = http
            .post("/gmail/v1/users/me/drafts")
            .json(&json!({"message": message}));
        http.json(http.send(request).await?).await?
    } else {
        // The upload URI, with the JSON metadata part and the whole message
        // as a `message/rfc822` media part.
        let mut metadata = json!({"message": {}});
        if let Some(thread) = threading.as_ref() {
            metadata["message"]["threadId"] = json!(thread.thread_id);
        }
        let (boundary, envelope) = multipart_body(&metadata, "message/rfc822", &raw)?;
        let request = http
            .post("/upload/gmail/v1/users/me/drafts")
            .query(&[("uploadType", "multipart")])
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/related; boundary={boundary}"),
            )
            .body(envelope);
        http.json(http.send(request).await?).await?
    };

    let mut answer = json!({
        "draft_id": created.get("id").cloned().unwrap_or(Value::Null),
        "message_id": created.pointer("/message/id").cloned().unwrap_or(Value::Null),
        "thread_id": created.pointer("/message/threadId").cloned().unwrap_or(Value::Null),
        "to": to,
        "subject": subject,
        "bytes": raw.len(),
    });
    // Present only on a reply, where it has something to say. `thread_id`
    // is Gmail's own answer either way, so an agent that reads neither
    // still sees the thread the draft actually landed in.
    if let Some(threaded) = threaded {
        answer["threaded"] = json!(threaded);
    }
    Ok(answer)
}

/// `google__gmail_send` — Write, destructive. Takes a `draft_id` and
/// nothing else.
pub async fn send(http: &GoogleHttp<'_>, arguments: &Value) -> Result<Value> {
    let draft_id = validate_gmail_id(string_arg(arguments, "draft_id")?, "draft_id")?;
    let request = http
        .post("/gmail/v1/users/me/drafts/send")
        .json(&json!({"id": draft_id}));
    let sent = http.json(http.send(request).await?).await?;
    Ok(json!({
        "message_id": sent.get("id").cloned().unwrap_or(Value::Null),
        "thread_id": sent.get("threadId").cloned().unwrap_or(Value::Null),
        "label_ids": sent.get("labelIds").cloned().unwrap_or_else(|| json!([])),
    }))
}

// ---------------------------------------------------------------------------
// Upstream reads this module shares
// ---------------------------------------------------------------------------

async fn fetch_metadata(http: &GoogleHttp<'_>, id: &str, headers: &[&str]) -> Result<Value> {
    let mut request = http
        .get(&format!("/gmail/v1/users/me/messages/{id}"))
        .query(&[("format", "metadata")]);
    for name in headers {
        request = request.query(&[("metadataHeaders", *name)]);
    }
    http.json(http.send(request).await?).await
}

/// What a reply needs from the message it threads onto.
struct Threading {
    thread_id: String,
    message_id: Option<String>,
    references: Option<String>,
    subject: Option<String>,
}

/// The widest `References` chain this code will copy into a reply.
///
/// A chain is one `<id>` per ancestor, so 8 KiB is a very deep thread. Past
/// it the header is dropped rather than carried: `In-Reply-To` alone still
/// satisfies Gmail's reply-header criterion, and an unbounded upstream
/// string does not get to grow every message this agent writes.
const MAX_REFERENCES_BYTES: usize = 8192;

/// The most the reply headers can add to a message, over the SAME message
/// built with no threading — the allowance that lets `draft()` refuse an
/// over-size reply BEFORE the threading-metadata GET, when the true header
/// bytes are still unknown.
///
/// Derived from what [`build_rfc822`] can emit, not estimated:
/// * `In-Reply-To: ` + a `Message-ID` at RFC 5322's 998-byte line ceiling
///   (`admissible_upstream_header` drops anything longer) + CRLF.
/// * `References: ` + a chain at [`MAX_REFERENCES_BYTES`] + a space + that
///   same `Message-ID` + CRLF.
/// * The growth of the `Subject:` line. `reply_subject` yields at most
///   `"Re: "` plus the INHERITED subject, which `admissible_upstream_header`
///   bounds at 998 bytes (as `validate_header_text` bounds the agent's own
///   fallback); `encode_header_value` splits 1002 bytes into at
///   most 24 encoded words (a word takes at least 42 input bytes) of 72
///   bytes joined by 3, i.e. 1797 bytes even if the pre-reply subject
///   encoded to nothing. 2048 covers it with room.
///
/// The cost of the allowance is that a reply within ~12 KiB of the cap is
/// refused although it would have fitted. That is the deliberate trade: a
/// conservative refusal costs the agent a retry with a smaller attachment,
/// while an optimistic one costs a third party's mailbox a request.
const MAX_REPLY_HEADER_BYTES: usize = ("In-Reply-To: ".len() + 998 + 2)
    + ("References: ".len() + MAX_REFERENCES_BYTES + 1 + 998 + 2)
    + 2048;

/// A header value GOOGLE returned, admitted only if it can safely become a
/// header LINE.
///
/// These three values are a THIRD PARTY's bytes — whoever sent the message
/// being replied to chose them — and [`build_rfc822`] writes them straight
/// into the header block of a message that may later be SENT under the
/// human's authority. Whether Gmail's API can hand back a value containing
/// CR/LF (unfolded, or simply passed through) is an unmeasured GOOGLE
/// contract, so this refuses rather than assumes: a value carrying a line
/// break could add a `Bcc:` nobody asked for. Dropping the `Message-ID`
/// costs the reply its `In-Reply-To`/`References`, and with them its
/// THREADING: Gmail honours a `threadId` only for a message that also
/// carries those headers (Gmail API guide, Sending Email → Threads —
/// Google's contract, unmeasured here, O-G5). That is the trade, and
/// [`draft`] does not hide it — the answer says `threaded: false` and the
/// `thread_id` it reports is the one Gmail actually assigned (`DEF-1189`).
/// A detached reply costs the human a thread; an injected `Bcc:` costs them
/// a recipient they never named.
fn admissible_upstream_header(value: Option<String>, max: usize) -> Option<String> {
    value
        .filter(|text| !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control))
}

async fn fetch_threading(http: &GoogleHttp<'_>, id: &str) -> Result<Threading> {
    let original = fetch_metadata(http, id, &THREAD_HEADERS).await?;
    let headers = header_map(&original);
    Ok(Threading {
        thread_id: original
            .get("threadId")
            .and_then(Value::as_str)
            .context("the message to reply to carries no threadId")?
            .to_owned(),
        // 998 is RFC 5322's line-length ceiling; `References` gets its own,
        // wider bound because a chain legitimately grows with the thread.
        message_id: admissible_upstream_header(header_text(&headers, "message-id"), 998),
        references: admissible_upstream_header(
            header_text(&headers, "references"),
            MAX_REFERENCES_BYTES,
        ),
        subject: admissible_upstream_header(header_text(&headers, "subject"), 998),
    })
}

// ---------------------------------------------------------------------------
// RFC 822
// ---------------------------------------------------------------------------

struct Attachment {
    filename: String,
    mime: String,
    bytes: Vec<u8>,
}

/// The message Gmail will store.
///
/// `From` is DELIBERATELY ABSENT: Gmail fills it from the authenticated
/// account, so no header this code writes can claim an identity.
///
/// Every value reaching a header line here has already been refused control
/// bytes: the AGENT's arguments by [`super::validate_email`] and
/// [`super::validate_header_text`], and the three UPSTREAM values carried
/// from the message being replied to (`Message-ID`, `References`, and the
/// subject a reply inherits) by [`admissible_upstream_header`], which drops
/// rather than writes anything that could open a line of its own. So
/// neither an argument nor a third party's mail can inject a header.
fn build_rfc822(
    to: &[String],
    cc: &[String],
    bcc: &[String],
    subject: &str,
    body: &str,
    attachments: &[Attachment],
    threading: Option<&Threading>,
) -> Result<Vec<u8>> {
    let mut head = String::new();
    head.push_str(&format!("To: {}\r\n", to.join(", ")));
    if !cc.is_empty() {
        head.push_str(&format!("Cc: {}\r\n", cc.join(", ")));
    }
    if !bcc.is_empty() {
        head.push_str(&format!("Bcc: {}\r\n", bcc.join(", ")));
    }
    head.push_str(&format!("Subject: {}\r\n", encode_header_value(subject)));
    head.push_str(&format!("Date: {}\r\n", rfc2822_now()));
    head.push_str("MIME-Version: 1.0\r\n");
    if let Some(thread) = threading {
        if let Some(message_id) = thread.message_id.as_deref() {
            head.push_str(&format!("In-Reply-To: {message_id}\r\n"));
            let references = match thread.references.as_deref() {
                Some(existing) => format!("{existing} {message_id}"),
                None => message_id.to_owned(),
            };
            head.push_str(&format!("References: {references}\r\n"));
        }
    }

    let mut message = Vec::new();
    if attachments.is_empty() {
        head.push_str("Content-Type: text/plain; charset=\"UTF-8\"\r\n");
        head.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        message.extend_from_slice(head.as_bytes());
        message.extend_from_slice(fold_base64(&B64.encode(body)).as_bytes());
        return Ok(message);
    }

    let parts = attachments
        .iter()
        .map(|attachment| attachment.bytes.as_slice())
        .chain(std::iter::once(body.as_bytes()))
        .collect::<Vec<_>>();
    let boundary = pick_boundary(
        &parts,
        std::iter::repeat_with(|| format!("throttle-mail-{}", uuid::Uuid::new_v4().simple()))
            .take(BOUNDARY_ATTEMPTS),
    )
    .context("no MIME boundary absent from the message body could be chosen")?;
    head.push_str(&format!(
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
    ));
    message.extend_from_slice(head.as_bytes());
    message.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Type: text/plain; charset=\"UTF-8\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n"
        )
        .as_bytes(),
    );
    message.extend_from_slice(fold_base64(&B64.encode(body)).as_bytes());
    message.extend_from_slice(b"\r\n");
    for attachment in attachments {
        message.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: {}\r\nContent-Transfer-Encoding: base64\r\n\
                 Content-Disposition: attachment; filename=\"{}\"\r\n\r\n",
                attachment.mime, attachment.filename
            )
            .as_bytes(),
        );
        message.extend_from_slice(fold_base64(&B64.encode(&attachment.bytes)).as_bytes());
        message.extend_from_slice(b"\r\n");
    }
    message.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok(message)
}

/// RFC 2045 line folding for a base64 body.
fn fold_base64(encoded: &str) -> String {
    let mut out = String::with_capacity(encoded.len() + encoded.len() / B64_LINE * 2);
    let bytes = encoded.as_bytes();
    let mut offset = 0;
    while offset < bytes.len() {
        let end = (offset + B64_LINE).min(bytes.len());
        out.push_str(&encoded[offset..end]);
        out.push_str("\r\n");
        offset = end;
    }
    out
}

/// Base64 length with its fold overhead — the conservative estimate the
/// pre-request size refusal uses.
fn encoded_len(raw: usize) -> usize {
    let encoded = raw.div_ceil(3) * 4;
    encoded + encoded.div_ceil(B64_LINE) * 2
}

/// RFC 2047 for a non-ASCII header value, folded into encoded words a
/// receiving client will accept. An ASCII value is written verbatim.
fn encode_header_value(value: &str) -> String {
    if value.is_ascii() {
        return value.to_owned();
    }
    let mut words = Vec::new();
    let mut chunk = String::new();
    for ch in value.chars() {
        if chunk.len() + ch.len_utf8() > 45 {
            words.push(format!("=?UTF-8?B?{}?=", B64.encode(&chunk)));
            chunk.clear();
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", B64.encode(&chunk)));
    }
    words.join("\r\n ")
}

/// The `Subject` a REPLY carries: the ORIGINAL's, `Re: ` once, never twice.
///
/// The inherited subject leads and the agent's own is only the fallback,
/// because Gmail honours a `threadId` for a message whose `Subject` matches
/// the thread's — so an agent that titled its reply `Numbers` would have
/// detached it from `Weekly sync` into a thread of its own (`DEF-1189`).
/// The agent's words are not lost: they belong in the body, and the answer
/// reports the subject the draft really carries.
///
/// `agent` fires only when `admissible_upstream_header` refused the
/// original's `Subject` — absent, over-long or control-bearing. A reply
/// built from it matches nothing, so [`draft`] reports `threaded: false`
/// rather than claiming a thread it cannot guarantee.
///
/// `base.get(..3)` rather than `base[..3]`: a subject is UTF-8 —
/// [`super::validate_header_text`] admits any non-control UTF-8, and so
/// does an inbound mail's own header — so byte 3 is routinely inside a
/// multi-byte char (`"Grüße"`) and slicing there would panic out of the
/// dispatch, after `record_call` and before `record_result`, leaving the
/// capture row with no outcome at all.
fn reply_subject(inherited: Option<&str>, agent: &str) -> String {
    let base = match inherited {
        Some(original) if !original.is_empty() => original,
        _ => agent,
    };
    if base
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("re:"))
    {
        base.to_owned()
    } else {
        format!("Re: {base}")
    }
}

/// `Tue, 23 Sep 2026 10:00:00 +0000`, from the wall clock. UTC only: a mail
/// header is not the place to leak which timezone the agent host sits in.
fn rfc2822_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default();
    rfc2822_from_epoch(secs)
}

fn rfc2822_from_epoch(secs: u64) -> String {
    const DAY_NAMES: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTH_NAMES: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs / 86_400;
    let rest = secs % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} +0000",
        DAY_NAMES[(days % 7) as usize],
        day,
        MONTH_NAMES[(month - 1) as usize],
        year,
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60,
    )
}

/// Howard Hinnant's `civil_from_days`: days since the Unix epoch to
/// `(year, month, day)`, with no calendar dependency.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------------------------------------------------------------------
// MIME reading
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MimeWalk {
    plain: Option<String>,
    html: Option<String>,
    attachments: Vec<Value>,
}

impl MimeWalk {
    fn visit(&mut self, part: &Value, depth: usize) {
        if depth > MAX_MIME_DEPTH {
            return;
        }
        let mime = part
            .get("mimeType")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let filename = part
            .get("filename")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let attachment_id = part.pointer("/body/attachmentId").and_then(Value::as_str);
        if attachment_id.is_some() || !filename.is_empty() {
            self.attachments.push(json!({
                "attachment_id": attachment_id,
                "filename": filename,
                "mime_type": mime,
                "size": part.pointer("/body/size").and_then(Value::as_u64).unwrap_or(0),
            }));
        } else if mime == "text/plain" && self.plain.is_none() {
            self.plain = decode_part(part);
        } else if mime == "text/html" && self.html.is_none() {
            self.html = decode_part(part);
        }
        if let Some(parts) = part.get("parts").and_then(Value::as_array) {
            for child in parts {
                self.visit(child, depth + 1);
            }
        }
    }
}

fn decode_part(part: &Value) -> Option<String> {
    let data = part.pointer("/body/data")?.as_str()?;
    let bytes = B64URL
        .decode(data)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(data))
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Markup to text, edge-side. Scripts and styles go entirely (their bodies
/// are not prose); block-ish tags become newlines; remaining tags are
/// dropped and the handful of entities a mail client actually emits are
/// decoded LAST, so a decoded `&lt;b&gt;` can never be mistaken for a tag.
async fn html_to_text_blocking(html: String) -> Result<String> {
    tokio::task::spawn_blocking(move || html_to_text(&html))
        .await
        .context("html-to-text task failed")
}

fn html_to_text(html: &str) -> String {
    let stripped = drop_elements(&drop_elements(html, "script"), "style");
    let mut out = String::with_capacity(stripped.len());
    let mut chars = stripped.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '<' {
            out.push(ch);
            continue;
        }
        let mut tag = String::new();
        for inner in chars.by_ref() {
            if inner == '>' {
                break;
            }
            tag.push(inner);
        }
        let name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "br" | "p" | "div" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "table"
        ) {
            out.push('\n');
        }
    }
    let decoded = out
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    let mut collapsed = String::with_capacity(decoded.len());
    let mut blank = 0usize;
    for line in decoded.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
        } else {
            blank = 0;
        }
        collapsed.push_str(line);
        collapsed.push('\n');
    }
    collapsed.trim().to_owned()
}

/// Remove `<name …> … </name>` spans, contents included.
/// Drop every `<name ...>...</name>` element, case-insensitively.
///
/// LINEAR in the input, deliberately: the body is a third party's mail, so
/// `k` (the tag count) is attacker-chosen and an O(k x n) strip is a
/// shared-bounded-resource starvation lever — this runs on the async worker
/// while the caller holds one of the family's four dispatch permits. The
/// case fold therefore happens ONCE, up front, and the scan walks a
/// monotonically advancing cursor. ASCII case folding is byte-length
/// preserving, so an index into `lower` indexes `html` identically and is a
/// char boundary in both.
fn drop_elements(html: &str, name: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let open = format!("<{}", name.to_ascii_lowercase());
    let close = format!("</{}>", name.to_ascii_lowercase());
    let mut out = String::with_capacity(html.len());
    let mut cursor = 0usize;
    while let Some(offset) = lower[cursor..].find(&open) {
        let start = cursor + offset;
        out.push_str(&html[cursor..start]);
        match lower[start..].find(&close) {
            Some(end) => cursor = start + end + close.len(),
            // An unclosed element swallows the remainder, which is the safe
            // reading: its content is not prose.
            None => return out,
        }
    }
    out.push_str(&html[cursor..]);
    out
}

/// Cut to at most `max` bytes on a char boundary, saying whether it cut.
fn truncate_utf8(text: &str, max: usize) -> (String, bool) {
    if text.len() <= max {
        return (text.to_owned(), false);
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

/// Exactly one of `body_text` / `body_markdown`.
///
/// Both are carried as `text/plain; charset="UTF-8"`: Markdown IS plain text
/// to a mail client, and declaring `text/markdown` would make ordinary
/// clients offer the body as a download instead of showing it.
fn body_argument(arguments: &Value) -> Result<String> {
    let text = optional_string(arguments, "body_text")?;
    let markdown = optional_string(arguments, "body_markdown")?;
    let body = match (text, markdown) {
        (Some(_), Some(_)) => bail!("pass exactly one of body_text or body_markdown, not both"),
        (Some(body), None) | (None, Some(body)) => body,
        (None, None) => bail!("pass exactly one of body_text or body_markdown"),
    };
    if body.len() > MAX_GMAIL_BODY_BYTES {
        return Err(IntegrationRefusal::PayloadTooLarge {
            max_bytes: MAX_GMAIL_BODY_BYTES as u64,
        }
        .into());
    }
    Ok(body.to_owned())
}

/// An optional array of bounded strings, refusing an over-long list typed so
/// the agent is told which argument to shorten.
fn string_list(
    arguments: &Value,
    name: &str,
    max_items: u32,
    max_len: usize,
) -> Result<Vec<String>> {
    let Some(value) = arguments.get(name) else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("argument '{name}' must be an array of strings"))?;
    if items.len() > max_items as usize {
        return Err(IntegrationRefusal::TooManyItems {
            argument: name.to_owned(),
            max: max_items,
        }
        .into());
    }
    items
        .iter()
        .map(|item| {
            let text = item
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("every '{name}' entry must be a string"))?;
            if text.is_empty() || text.len() > max_len {
                bail!("every '{name}' entry must be 1..={max_len} bytes");
            }
            Ok(text.to_owned())
        })
        .collect()
}

fn page_token(arguments: &Value) -> Result<Option<&str>> {
    match optional_string(arguments, "page_token")? {
        Some(token) if token.len() > 1024 => bail!("page_token must be at most 1024 bytes"),
        other => Ok(other),
    }
}

/// Gmail ids are URL-safe tokens. Refusing anything else keeps an id from
/// smuggling a path segment or a query into the request URL.
fn validate_gmail_id<'a>(id: &'a str, name: &str) -> Result<&'a str> {
    if id.is_empty()
        || id.len() > 256
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("{name} is not a Gmail id");
    }
    Ok(id)
}

/// A filename lands inside a quoted `Content-Disposition` parameter, so a
/// quote, a backslash or a control byte in it would end the parameter early.
fn sanitize_filename(name: &str) -> String {
    let cleaned = name
        .chars()
        .filter(|ch| !ch.is_control() && *ch != '"' && *ch != '\\')
        .collect::<String>();
    if cleaned.is_empty() {
        "attachment".to_owned()
    } else {
        cleaned.chars().take(255).collect()
    }
}

/// `payload.headers` as a lowercase-keyed map.
fn header_map(message: &Value) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    if let Some(headers) = message
        .pointer("/payload/headers")
        .and_then(Value::as_array)
    {
        for entry in headers {
            let (Some(name), Some(value)) = (
                entry.get("name").and_then(Value::as_str),
                entry.get("value").cloned(),
            ) else {
                continue;
            };
            map.entry(name.to_ascii_lowercase()).or_insert(value);
        }
    }
    map
}

fn header(headers: &serde_json::Map<String, Value>, lower_name: &str) -> Value {
    headers.get(lower_name).cloned().unwrap_or(Value::Null)
}

fn header_text(headers: &serde_json::Map<String, Value>, lower_name: &str) -> Option<String> {
    headers
        .get(lower_name)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::super::super::integration::testing::FIXTURE_TOKEN;
    use super::super::super::runtime::google_test_support::*;
    use super::super::fixture::imp::DriveFixture;
    use super::*;

    /// The Gmail draft the fixture stored, decoded back to RFC 822 text.
    fn stored_raw(fixture: &DriveFixture, draft_id: &str) -> String {
        String::from_utf8(fixture.draft_raw(draft_id).expect("the draft was stored"))
            .expect("the draft is UTF-8")
    }

    /// SABOTAGE-MARKER: gmail_reply_never_copies_an_injected_threading_header
    ///
    /// `Message-ID` and `References` on the message being replied to are a
    /// THIRD PARTY's bytes. A value carrying CR/LF would, copied verbatim
    /// into the header block, add a header line — a `Bcc:` — to a message
    /// that may later be SENT under the human's authority.
    ///
    /// Arm 1 (`msg-injected-1`, hostile `Message-ID`): the threading block
    /// is dropped entirely and the stored message carries no `Bcc:`. With
    /// no `In-Reply-To`/`References` the reply CANNOT be threaded — Gmail
    /// honours a `threadId` only alongside them — so the draft lands in a
    /// new thread and the answer says `threaded: false` rather than
    /// claiming the thread it did not get (`DEF-1189`).
    /// Arm 2 (`msg-injected-2`, hostile `References`, clean `Message-ID`):
    /// `In-Reply-To` is still written, `References` falls back to that id
    /// alone — the poisoned chain is not carried — and the reply threads.
    ///
    /// Arm: pass the fetched values straight through (delete the
    /// `admissible_upstream_header` calls in `fetch_threading`) ⇒ a
    /// `Bcc: silent@example.test` line appears in the stored raw ⇒ red.
    #[tokio::test]
    async fn gmail_reply_never_copies_an_injected_threading_header() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-inject", claims_all("files")).await;

        let first = harness
            .call(
                "google__gmail_draft",
                json!({
                    "to": ["stranger@example.test"],
                    "subject": "Invoice",
                    "body_text": "Looking into it.",
                    "reply_to_message_id": "msg-injected-1"
                }),
            )
            .await
            .expect("the draft is created");
        assert_eq!(
            first["threaded"],
            json!(false),
            "a reply with no In-Reply-To/References is not threaded, and says so: {first}"
        );
        assert_ne!(
            first["thread_id"], "thread-4",
            "without the reply headers Gmail starts a new thread; the answer reports \
             the thread the draft actually landed in: {first}"
        );
        let raw = stored_raw(&fixture, first["draft_id"].as_str().expect("a draft id"));
        assert!(
            !raw.contains("Bcc:"),
            "no recipient the agent did not name may appear: {raw}"
        );
        assert!(
            !raw.contains("In-Reply-To:") && !raw.contains("References:"),
            "a Message-ID that cannot be a header line is dropped, not written: {raw}"
        );

        let second = harness
            .call(
                "google__gmail_draft",
                json!({
                    "to": ["stranger@example.test"],
                    "subject": "Statement",
                    "body_text": "Received.",
                    "reply_to_message_id": "msg-injected-2"
                }),
            )
            .await
            .expect("the draft is created");
        let raw = stored_raw(&fixture, second["draft_id"].as_str().expect("a draft id"));
        assert!(
            !raw.contains("Bcc:") && !raw.contains("silent@example.test"),
            "the poisoned References chain reaches no header line: {raw}"
        );
        assert!(
            raw.contains("In-Reply-To: <clean-2@mail.example.test>\r\n"),
            "a clean Message-ID is still carried: {raw}"
        );
        assert!(
            raw.contains("References: <clean-2@mail.example.test>\r\n"),
            "References falls back to the one id it can vouch for: {raw}"
        );
        assert_eq!(
            second["thread_id"], "thread-5",
            "a clean Message-ID plus the inherited Subject threads: {second}"
        );
        assert_eq!(second["threaded"], json!(true), "{second}");
        harness.shutdown().await;
    }

    /// The bound and the refusal `fetch_threading` applies to Google's
    /// bytes, stated once where it is cheap to read.
    #[test]
    fn upstream_header_values_are_bounded_and_control_free() {
        assert_eq!(
            admissible_upstream_header(Some("<a@b.test>".to_owned()), 998).as_deref(),
            Some("<a@b.test>")
        );
        assert_eq!(
            admissible_upstream_header(Some("<a@b.test>\r\nBcc: x@y.test".to_owned()), 998),
            None,
            "a CR/LF value could open a header line of its own"
        );
        assert_eq!(
            admissible_upstream_header(Some("<a@b.test>\tx".to_owned()), 998),
            None,
            "any control character, not only CR/LF"
        );
        assert_eq!(
            admissible_upstream_header(
                Some("x".repeat(MAX_REFERENCES_BYTES + 1)),
                MAX_REFERENCES_BYTES
            ),
            None,
            "an unbounded chain is dropped rather than grown into every reply"
        );
        assert_eq!(
            admissible_upstream_header(Some(String::new()), 998),
            None,
            "an empty value is no value"
        );
        assert_eq!(admissible_upstream_header(None, 998), None);
    }

    /// SABOTAGE-MARKER: gmail_draft_rfc822_threading_and_no_header_leak
    ///
    /// A reply reads the original's threading headers FIRST and carries
    /// them: `In-Reply-To` is the original `Message-ID`, `References` is the
    /// original chain plus that id, and the draft joins the original thread.
    /// The stored message carries no bearer, no lease id, and no `From:`
    /// this code invented — Gmail fills that from the account. The result
    /// document never carries the raw.
    ///
    /// The agent asks for a subject of its OWN (`Numbers`) and does not get
    /// it: Gmail honours a `threadId` only for a message whose `Subject`
    /// matches the thread's, so a reply inherits the ORIGINAL's subject and
    /// the answer reports the subject the draft really carries
    /// (`DEF-1189`).
    ///
    /// Arms: drop the `In-Reply-To`/`References` block from `build_rfc822`
    /// ⇒ red; build the reply subject from the AGENT's argument instead of
    /// the inherited one ⇒ the subject and `thread_id` assertions red,
    /// because the fixture then refuses the `threadId` as Gmail would.
    #[tokio::test]
    async fn gmail_draft_rfc822_threading_and_no_header_leak() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-thread", claims_all("files")).await;
        let result = harness
            .call(
                "google__gmail_draft",
                json!({
                    "to": ["colleague@example.test"],
                    "subject": "Numbers",
                    "body_text": "Numbers attached tomorrow.",
                    "reply_to_message_id": "msg-thread-1"
                }),
            )
            .await
            .expect("the draft is created");

        let draft_id = result["draft_id"].as_str().expect("a draft id");
        assert_eq!(result["thread_id"], "thread-1", "{result}");
        assert_eq!(result["threaded"], json!(true), "{result}");
        assert_eq!(
            result["subject"], "Re: Weekly sync",
            "a reply inherits the ORIGINAL subject, Re:-prefixed once — the agent's \
             own `Numbers` would have detached the thread: {result}"
        );
        assert!(
            result.get("raw").is_none() && result.get("message").is_none(),
            "the result never carries the built message: {result}"
        );

        // The threading GET preceded the draft POST, and asked for exactly
        // the three headers a reply needs.
        let paths = fixture
            .requests()
            .iter()
            .map(|request| (request.method.clone(), request.path.clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            paths,
            vec![
                (
                    "GET".to_owned(),
                    "/gmail/v1/users/me/messages/msg-thread-1".to_owned()
                ),
                ("POST".to_owned(), "/gmail/v1/users/me/drafts".to_owned()),
            ],
            "one metadata read, then one draft write"
        );

        let raw = stored_raw(&fixture, draft_id);
        assert!(
            raw.contains("In-Reply-To: <orig-1@mail.example.test>"),
            "the reply must point at the original: {raw}"
        );
        assert!(
            raw.contains("References: <root-0@mail.example.test> <orig-1@mail.example.test>"),
            "the chain is the original's References plus its Message-ID: {raw}"
        );
        assert!(
            !raw.contains(FIXTURE_TOKEN),
            "the message must carry none of the bearer"
        );
        assert!(
            !raw.contains("lease-user-word-id-1"),
            "the message must carry no lease id"
        );
        assert!(
            !raw.to_ascii_lowercase().contains("\nfrom:")
                && !raw.to_ascii_lowercase().starts_with("from:"),
            "we never invent a From:; Gmail fills it: {raw}"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: gmail_draft_with_attachments_uses_upload_uri_and_5mib_cap
    ///
    /// Attachments go through the upload URI with a `message/rfc822` media
    /// part; a total over 5 MiB is the TYPED `payload_too_large` refusal
    /// with ZERO requests, not an upstream 413.
    ///
    /// Arms: delete the size check that sits ABOVE `fetch_threading` ⇒ the
    /// over-size REPLY case reds, because a metadata GET goes out before the
    /// post-build check refuses; delete both size checks ⇒ the fixture
    /// answers 413 and the typed-refusal assertion reds.
    #[tokio::test]
    async fn gmail_draft_with_attachments_uses_upload_uri_and_5mib_cap() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-upload", claims_all("files")).await;
        std::fs::write(harness.root.join("one.csv"), b"a,b\n1,2\n").unwrap();
        std::fs::write(harness.root.join("two.md"), b"# notes\n").unwrap();
        let result = harness
            .call(
                "google__gmail_draft",
                json!({
                    "to": ["colleague@example.test"],
                    "subject": "Numbers",
                    "body_text": "Attached.",
                    "attachments": ["one.csv", "two.md"]
                }),
            )
            .await
            .expect("a draft with attachments");
        assert!(result["draft_id"].is_string(), "{result}");

        let upload = fixture
            .requests()
            .into_iter()
            .find(|request| request.path == "/upload/gmail/v1/users/me/drafts")
            .expect("attachments go through the upload URI");
        assert_eq!(
            upload.query.get("uploadType").map(String::as_str),
            Some("multipart")
        );
        assert_eq!(upload.media_mime.as_deref(), Some("message/rfc822"));
        let raw = stored_raw(&fixture, result["draft_id"].as_str().unwrap());
        assert!(raw.contains("multipart/mixed"), "{raw}");
        assert!(raw.contains("filename=\"one.csv\""), "{raw}");
        assert!(raw.contains("filename=\"two.md\""), "{raw}");

        // Over the cap: refused typed, before any request at all.
        let over = DriveFixture::start().await;
        let second = runtime_harness(&over, "gmail-oversize", claims_all("files")).await;
        std::fs::write(second.root.join("big-a.bin"), vec![b'a'; 2 * 1024 * 1024]).unwrap();
        std::fs::write(second.root.join("big-b.bin"), vec![b'b'; 2 * 1024 * 1024]).unwrap();
        let error = second
            .call(
                "google__gmail_draft",
                json!({
                    "to": ["colleague@example.test"],
                    "subject": "Too much",
                    "body_text": "x",
                    "attachments": ["big-a.bin", "big-b.bin"]
                }),
            )
            .await
            .expect_err("4 MiB of attachments is over 5 MiB once base64-encoded");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::PayloadTooLarge {
                max_bytes: 5_242_880
            }),
            "{error:#}"
        );
        assert!(
            over.requests().is_empty(),
            "the size refusal precedes every request: {:?}",
            over.requests()
        );

        // And it precedes the THREADING read too, which is the whole reason
        // the size check sits above `fetch_threading` rather than only
        // below `build_rfc822`: an over-size reply must cost Google
        // nothing, not one metadata GET. This is the assertion that makes
        // the pre-check observable — the post-build check alone would still
        // refuse typed, but only after the GET had gone out.
        let error = second
            .call(
                "google__gmail_draft",
                json!({
                    "to": ["colleague@example.test"],
                    "subject": "Too much, as a reply",
                    "body_text": "x",
                    "reply_to_message_id": "msg-thread-1",
                    "attachments": ["big-a.bin", "big-b.bin"]
                }),
            )
            .await
            .expect_err("an over-size reply refuses too");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::PayloadTooLarge {
                max_bytes: 5_242_880
            }),
            "{error:#}"
        );
        assert!(
            over.requests().is_empty(),
            "not even the threading metadata GET: {:?}",
            over.requests()
        );

        // The BAND between the two checks. A 256 KiB body costs 358_728
        // bytes once base64-encoded and folded, so an estimate that
        // counted the body RAW under-counted the message by ~94 KiB and
        // let a total in that band walk past the pre-check into
        // `fetch_threading`. These inputs sit squarely inside it:
        //
        //   raw body + encoded attachment = 262_144 + 4_929_054
        //                                 = 5_191_198  <= 5 MiB   (old: pass)
        //   encoded body + encoded attachment = 358_728 + 4_929_054
        //                                 = 5_287_782  >  5 MiB   (refuse)
        //
        // and the message `build_rfc822` would produce is larger still, so
        // the refusal is the honest answer and not a widened bound.
        let band = DriveFixture::start().await;
        let third = runtime_harness(&band, "gmail-band", claims_all("files")).await;
        std::fs::write(third.root.join("band.bin"), vec![b'c'; 3_602_000]).unwrap();
        let error = third
            .call(
                "google__gmail_draft",
                json!({
                    "to": ["colleague@example.test"],
                    "subject": "Just inside the old blind spot",
                    "body_text": "x".repeat(MAX_GMAIL_BODY_BYTES),
                    "reply_to_message_id": "msg-thread-1",
                    "attachments": ["band.bin"]
                }),
            )
            .await
            .expect_err("the encoded body pushes the message over 5 MiB");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::PayloadTooLarge {
                max_bytes: 5_242_880
            }),
            "{error:#}"
        );
        assert!(
            band.requests().is_empty(),
            "the band refuses before the threading GET too: {:?}",
            band.requests()
        );

        harness.shutdown().await;
        second.shutdown().await;
        third.shutdown().await;
    }

    /// SABOTAGE-MARKER: gmail_draft_attachment_refuses_path_escape
    ///
    /// Attachments come from the workspace and nowhere else: `..`, an
    /// absolute path and a symlink pointing out all refuse
    /// `path_outside_workspace` with no request.
    ///
    /// Arm: skip `ensure_within` in `drive::read_source` ⇒ red.
    #[tokio::test]
    async fn gmail_draft_attachment_refuses_path_escape() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-escape", claims_all("files")).await;
        let outside = harness.root.parent().unwrap().join("outside.txt");
        std::fs::write(&outside, b"secret\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, harness.root.join("link.txt")).unwrap();

        for path in [
            "../outside.txt",
            outside.to_str().unwrap(),
            #[cfg(unix)]
            "link.txt",
        ] {
            let error = harness
                .call(
                    "google__gmail_draft",
                    json!({
                        "to": ["colleague@example.test"],
                        "subject": "Nope",
                        "body_text": "x",
                        "attachments": [path]
                    }),
                )
                .await
                .expect_err("an escaping attachment path refuses");
            assert_eq!(
                error.downcast_ref::<IntegrationRefusal>(),
                Some(&IntegrationRefusal::PathOutsideWorkspace),
                "{path}: {error:#}"
            );
        }
        assert!(
            fixture.requests().is_empty(),
            "the path refusal precedes every request"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: gmail_get_body_bounded_256k
    ///
    /// A 300 KiB body comes back at most 256 KiB, on a char boundary, with
    /// `truncated:true`; a smaller `max_body_bytes` is honoured; an
    /// HTML-only message is stripped to text edge-side.
    ///
    /// `google__gmail_get` TRUNCATES and never refuses: the `expect` on the
    /// over-size read is the assertion — an `Err` there, `payload_too_large`
    /// included, reds this test. Three documents claimed the opposite until
    /// `DEF-1183`; the only Gmail `payload_too_large` sites are
    /// `gmail_draft`'s body argument and its RFC 822 total.
    ///
    /// Arm: drop the cap (return the whole body) ⇒ red.
    #[tokio::test]
    async fn gmail_get_body_bounded_256k() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-body", claims_all("files")).await;

        let big = harness
            .call("google__gmail_get", json!({"message_id": "msg-long-1"}))
            .await
            .expect("the long message reads");
        let body = big["body"].as_str().expect("a body");
        assert_eq!(big["truncated"], true, "{big}");
        assert!(
            body.len() <= MAX_GMAIL_BODY_BYTES,
            "the body is bounded at 256 KiB, got {}",
            body.len()
        );
        assert!(body.is_char_boundary(body.len()), "cut on a char boundary");

        let small = harness
            .call(
                "google__gmail_get",
                json!({"message_id": "msg-long-1", "max_body_bytes": 1024}),
            )
            .await
            .expect("a tighter bound is honoured");
        assert!(small["body"].as_str().unwrap().len() <= 1024, "{small}");
        assert_eq!(small["truncated"], true);

        let html = harness
            .call("google__gmail_get", json!({"message_id": "msg-html-1"}))
            .await
            .expect("the HTML-only message reads");
        let text = html["body"].as_str().expect("a body");
        assert_eq!(html["body_from_html"], true, "{html}");
        assert!(!text.contains('<'), "tags are stripped: {text}");
        assert!(
            !text.contains("tracker()"),
            "script bodies are dropped whole: {text}"
        );
        assert!(
            text.contains("Quarterly & final"),
            "entities decode: {text}"
        );

        // `metadata` answers headers without a body at all.
        let metadata = harness
            .call(
                "google__gmail_get",
                json!({"message_id": "msg-thread-1", "format": "metadata"}),
            )
            .await
            .expect("metadata reads");
        assert!(metadata.get("body").is_none(), "{metadata}");
        assert_eq!(metadata["headers"]["Subject"], "Weekly sync", "{metadata}");
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: gmail_get_lists_attachments_never_fetches_them
    ///
    /// The attachment LIST is populated from the message's parts, and no
    /// request path in the whole call contains `/attachments/`. The fixture
    /// answers any such path with a 500 marker, so a fetch would also fail
    /// loudly.
    ///
    /// Arm: fetch the part in `MimeWalk::visit` ⇒ red.
    #[tokio::test]
    async fn gmail_get_lists_attachments_never_fetches_them() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-attach", claims_all("files")).await;
        let message = harness
            .call("google__gmail_get", json!({"message_id": "msg-thread-1"}))
            .await
            .expect("the message reads");
        let attachments = message["attachments"].as_array().expect("a list");
        assert_eq!(attachments.len(), 1, "{message}");
        assert_eq!(attachments[0]["filename"], "figures.csv");
        assert_eq!(attachments[0]["mime_type"], "text/csv");
        assert_eq!(attachments[0]["attachment_id"], "att-1");
        assert!(attachments[0]["size"].as_u64().unwrap() > 0);
        assert!(
            !message["body"].as_str().unwrap().is_empty(),
            "the text part is still read: {message}"
        );
        for request in fixture.requests() {
            assert!(
                !request.path.contains("/attachments/"),
                "attachment bytes are never fetched: {}",
                request.path
            );
        }
        harness.shutdown().await;
    }

    /// Search re-checks the descriptor's bounds in Rust, because native
    /// dispatch never enforces `input_schema`; and it makes exactly one
    /// metadata GET per hit, never one per id the page happened to hold.
    #[tokio::test]
    async fn gmail_search_bounds_limit_and_query() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-search", claims_all("files")).await;

        for (arguments, expected) in [
            (json!({"query": "weekly", "limit": 26}), "limit must be"),
            (json!({"query": "x".repeat(513)}), "query must be"),
        ] {
            let error = harness
                .call("google__gmail_search", arguments)
                .await
                .expect_err("an out-of-bounds argument refuses");
            assert!(
                format!("{error:#}").contains(expected),
                "expected {expected}: {error:#}"
            );
        }
        assert!(
            fixture.requests().is_empty(),
            "an argument refusal precedes every request"
        );

        let found = harness
            .call(
                "google__gmail_search",
                json!({"query": "subject:weekly", "limit": 2}),
            )
            .await
            .expect("the search answers");
        let messages = found["messages"].as_array().expect("messages");
        assert!(!messages.is_empty(), "{found}");
        assert_eq!(messages[0]["subject"], "Weekly sync", "{found}");
        assert!(messages[0]["snippet"].is_string(), "{found}");
        let metadata_gets = fixture
            .requests()
            .iter()
            .filter(|request| {
                request.path.starts_with("/gmail/v1/users/me/messages/")
                    && request.query.get("format").map(String::as_str) == Some("metadata")
            })
            .count();
        assert_eq!(
            metadata_gets,
            messages.len(),
            "one metadata GET per returned hit"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: gmail_search_fan_out_shares_one_budget
    ///
    /// `google__gmail_search` is the family's only multi-request READ: one
    /// `messages.list` and then one `format=metadata` GET per hit, up to 25
    /// of them, every one holding the SAME dispatch permit. Bounding each
    /// leg at `GOOGLE_HTTP_TIMEOUT` left the hold at 25 × 30 s, so four slow
    /// searches could wedge every Gmail, Calendar and Drive tool for ~13
    /// minutes (`DEF-1184`, the shared-bounded-resource starvation class).
    ///
    /// With the fixture stalling every `/messages/<id>` leg, the whole
    /// fan-out shares ONE budget: the call refuses typed and retryable with
    /// the `deadline_exceeded` state, it returns long before the stall would
    /// have, and it stops after the FIRST leg rather than paying the stall
    /// once per hit. The refusal is not a partial page — a search that
    /// answered the hits it managed to gather would be indistinguishable
    /// from a complete one.
    ///
    /// Arm: await the fan-out loop directly again (drop the
    /// `tokio::time::timeout` around it) ⇒ the call blocks for
    /// hits × stall and this arm's elapsed assertion goes red.
    #[tokio::test]
    async fn gmail_search_fan_out_shares_one_budget() {
        const STALL: std::time::Duration = std::time::Duration::from_millis(3_000);
        const BUDGET: std::time::Duration = std::time::Duration::from_millis(150);
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-search-budget", claims_all("files"))
            .await
            .with_test_deadlines(std::time::Duration::from_secs(30), BUDGET);
        fixture.set_mode(super::super::fixture::imp::FixtureMode::Stall {
            path_contains: "/messages/".to_owned(),
            millis: STALL.as_millis() as u64,
        });

        let started = std::time::Instant::now();
        let error = harness
            .call(
                "google__gmail_search",
                json!({"query": "anything", "limit": 5}),
            )
            .await
            .expect_err("a stalled fan-out must refuse rather than hold the permit");
        let elapsed = started.elapsed();
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::IntegrationLeaseRefused {
                retryable: true,
                state: "deadline_exceeded".to_owned(),
            }),
            "{error:#}"
        );
        assert!(
            elapsed < STALL,
            "the budget, not the stall, ended the call: {elapsed:?}"
        );
        let metadata_gets = fixture
            .requests()
            .iter()
            .filter(|request| {
                request.path.starts_with("/gmail/v1/users/me/messages/")
                    && request.query.get("format").map(String::as_str) == Some("metadata")
            })
            .count();
        assert_eq!(
            metadata_gets, 1,
            "the budget is SHARED: the fan-out stops at the first stalled leg, \
             it does not pay it once per hit"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: gmail_draft_refuses_before_reading_past_the_cap
    ///
    /// `drive::read_source_blocking` caps each attachment at 5 MiB
    /// INDIVIDUALLY and `string_list` admits ten of them, so reading the
    /// whole list before checking the total made 50 MiB resident on a call
    /// the total refuses anyway — ~5× the per-call heap this family
    /// documents (`DEF-1185`). The running total refuses BEFORE the next
    /// read, so at most the cap plus the one file that crossed it is ever
    /// held.
    ///
    /// The detector is a THIRD attachment that does not exist. Two 3 MiB
    /// files already carry the encoded total past 5 MiB, so a loop that
    /// still refuses after reading everything would answer the missing
    /// file's read error; only a loop that refuses before that read answers
    /// the typed `payload_too_large`.
    ///
    /// Arm: move the size check back below the loop ⇒ the answer becomes
    /// the third file's read error ⇒ red.
    #[tokio::test]
    async fn gmail_draft_refuses_before_reading_past_the_cap() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-running-total", claims_all("files")).await;
        for name in ["first.bin", "second.bin"] {
            std::fs::write(harness.root.join(name), vec![b'z'; 3 * 1024 * 1024]).unwrap();
        }
        // third.bin is deliberately NEVER created.
        assert!(!harness.root.join("third.bin").exists());
        let error = harness
            .call(
                "google__gmail_draft",
                json!({
                    "to": ["colleague@example.test"],
                    "subject": "Three files, two reads",
                    "body_text": "x",
                    "attachments": ["first.bin", "second.bin", "third.bin"]
                }),
            )
            .await
            .expect_err("6 MiB of attachments is over the 5 MiB total");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::PayloadTooLarge {
                max_bytes: 5_242_880
            }),
            "the third file must never be read: {error:#}"
        );
        assert!(
            fixture.requests().is_empty(),
            "the size refusal still precedes every request: {:?}",
            fixture.requests()
        );
        harness.shutdown().await;
    }

    /// An unknown draft is the fixture's 404, carried as the typed
    /// `GoogleStatusError` with its body scrubbed — and the capture row for
    /// a failed WRITE is `unknown_outcome`, because a send that errored may
    /// still have landed upstream.
    #[tokio::test]
    async fn gmail_send_unknown_draft_is_typed_upstream_error() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-send-404", claims_all("files")).await;
        let error = harness
            .call("google__gmail_send", json!({"draft_id": "draft-nope"}))
            .await
            .expect_err("an unknown draft refuses");
        let status = error
            .downcast_ref::<super::super::http::GoogleStatusError>()
            .expect("a typed upstream status error");
        assert_eq!(status.status, 404, "{error:#}");
        assert!(!status.body.contains(FIXTURE_TOKEN));
        let outbox = harness.shutdown().await;
        assert!(
            outbox.contains("\"unknown_outcome\""),
            "a failed write is unknown_outcome:\n{outbox}"
        );
    }

    /// SABOTAGE-MARKER: gmail_draft_reply_subject_admits_non_ascii
    ///
    /// A reply to a message whose subject is ordinary non-ASCII prose
    /// drafts instead of panicking the dispatch task: the subject is
    /// INHERITED from that original, `Re: ` is prefixed, the POST is made,
    /// and the stored header is RFC 2047 encoded — and still threads,
    /// because the encoded word decodes back to the thread's subject.
    ///
    /// Arm: restore `base[..3]` in `reply_subject` ⇒ the task panics and
    /// this call never returns a draft ⇒ red.
    #[tokio::test]
    async fn gmail_draft_reply_subject_admits_non_ascii() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "gmail-utf8-reply", claims_all("files")).await;
        let result = harness
            .call(
                "google__gmail_draft",
                json!({
                    "to": ["colleague@example.test"],
                    "subject": "Kurz",
                    "body_text": "Kurz und gut.",
                    "reply_to_message_id": "msg-utf8-1"
                }),
            )
            .await
            .expect("a non-ASCII reply subject drafts");
        assert_eq!(
            result["subject"], "Re: Grüße",
            "the reply is Re:-prefixed once, on a char boundary: {result}"
        );
        assert_eq!(
            result["thread_id"], "thread-6",
            "an RFC 2047 encoded inherited subject still matches the thread: {result}"
        );
        assert_eq!(result["threaded"], json!(true), "{result}");
        let draft_id = result["draft_id"].as_str().expect("a draft id");
        assert!(
            fixture
                .requests()
                .iter()
                .any(|request| request.method == "POST"
                    && request.path == "/gmail/v1/users/me/drafts"),
            "the draft POST was issued"
        );
        let raw = stored_raw(&fixture, draft_id);
        assert!(
            raw.contains("Subject: =?UTF-8?B?"),
            "a non-ASCII subject ships RFC 2047 encoded: {raw}"
        );
        assert!(
            !raw.contains("Subject: Re: Grüße"),
            "the raw header is never the bare UTF-8 text: {raw}"
        );
    }

    /// SABOTAGE-MARKER: gmail_html_strip_is_linear_in_tag_count
    ///
    /// `html_to_text` runs OFF the async worker — `html_to_text_blocking`
    /// hands it to `spawn_blocking` (review-fix cycle 1, DEF-1174, and the
    /// one censused concurrency primitive W4 adds) — while the caller holds
    /// one of the family's four dispatch permits, over the whole decoded
    /// part (bounded by `MAX_GOOGLE_RESPONSE_BYTES`, 8 MiB — the 256 KiB
    /// body cap applies only afterwards). Moving it off the worker bounds
    /// WHO it can starve, not how long it takes: the tag count is chosen by
    /// whoever emailed the connected human, so the strip must not be
    /// quadratic in it either. This test calls `html_to_text` directly,
    /// which is that scan without the pool hop.
    ///
    /// Arm: restore the per-tag `haystack.to_ascii_lowercase()` in the
    /// element scan ⇒ this input takes minutes ⇒ red on the budget.
    #[test]
    fn gmail_html_strip_is_linear_in_tag_count() {
        // ~4 MiB of nothing but script elements: 200k tags.
        let html = "<script>xx</script>".repeat(200_000);
        assert!(html.len() > 3 * 1024 * 1024, "the input is multi-MiB");
        let started = std::time::Instant::now();
        let text = html_to_text(&html);
        let elapsed = started.elapsed();
        assert!(!text.contains("xx"), "every script body is dropped");
        // MEASURED on this host: 93 ms for the whole `html_to_text` over
        // this 3.8 MB input. The quadratic form this replaced took 6.3 s at
        // 64k tags and grew x16 per x4 of input, i.e. ~60 s here. The 5 s
        // budget therefore sits ~50x above the measurement (a loaded CI box
        // cannot flake it) and ~12x below the regression.
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "stripping {} bytes took {elapsed:?} — the scan is not linear",
            html.len()
        );
    }

    #[test]
    fn rfc2822_dates_and_reply_subjects_are_stable() {
        // 2026-09-23T00:00:00Z
        assert_eq!(
            rfc2822_from_epoch(1_790_121_600),
            "Wed, 23 Sep 2026 00:00:00 +0000"
        );
        assert_eq!(rfc2822_from_epoch(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        // The INHERITED subject leads: the agent's own words never decide
        // a reply's Subject while the original has one, because Gmail
        // threads on a matching Subject (`DEF-1189`).
        assert_eq!(
            reply_subject(Some("Weekly sync"), "Numbers"),
            "Re: Weekly sync"
        );
        assert_eq!(reply_subject(Some("Re: Weekly"), "Numbers"), "Re: Weekly");
        assert_eq!(reply_subject(Some("RE: Weekly"), "Numbers"), "RE: Weekly");
        // The agent's subject is the fallback, and ONLY that: an original
        // whose own Subject `admissible_upstream_header` refused.
        assert_eq!(reply_subject(None, "Weekly"), "Re: Weekly");
        assert_eq!(reply_subject(Some(""), "Weekly"), "Re: Weekly");
        assert_eq!(reply_subject(None, "Re: Weekly"), "Re: Weekly");
        // A subject is UTF-8 on both sides — `validate_header_text` admits
        // non-ASCII and so does an inbound mail's own header — so byte 3 is
        // routinely mid-char. Slicing there used to panic OUT of the
        // dispatch — after `record_call`, before `record_result` — so the
        // capture row lost its outcome and the agent got a dropped
        // connection instead of a draft.
        assert_eq!(reply_subject(Some("Grüße"), "Kurz"), "Re: Grüße");
        assert_eq!(reply_subject(None, "ää"), "Re: ää");
        assert_eq!(reply_subject(None, "é"), "Re: é");
        assert_eq!(reply_subject(None, "re:"), "re:");
        assert_eq!(reply_subject(Some("Re: Grüße"), "Kurz"), "Re: Grüße");
    }

    #[test]
    fn header_values_refuse_injection_and_encode_non_ascii() {
        // The control-byte refusal is what stops an argument adding a header.
        assert!(super::super::validate_header_text("a\r\nBcc: x@y.test", "subject", 998).is_err());
        assert!(super::super::validate_email("a@b.test\r\nBcc: c@d.test").is_err());
        assert!(super::super::validate_email("Someone <a@b.test>").is_err());
        assert!(super::super::validate_email("a@b.test, c@d.test").is_err());
        assert_eq!(
            super::super::validate_email("a@b.test").unwrap(),
            "a@b.test"
        );
        assert_eq!(encode_header_value("plain"), "plain");
        assert!(encode_header_value("Grüße").starts_with("=?UTF-8?B?"));
    }

    #[test]
    fn html_stripping_drops_scripts_and_decodes_entities() {
        let text = html_to_text(
            "<html><head><style>p{color:red}</style></head><body><script>tracker()</script>\
             <p>Hello &amp; welcome</p><p>&lt;not a tag&gt;</p></body></html>",
        );
        assert!(!text.contains("tracker()"), "{text}");
        assert!(!text.contains("color:red"), "{text}");
        assert!(text.contains("Hello & welcome"), "{text}");
        assert!(text.contains("<not a tag>"), "{text}");
    }
}
