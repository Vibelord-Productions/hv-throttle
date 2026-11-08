//! An in-process Google fixture for the family's tests.
//!
//! It records every request and models the Google contract ASSUMPTIONS the
//! Drive, Gmail and Calendar tools depend on — nothing more capable than
//! that (the fixtures-more-capable-than-reality defect class):
//!
//! * per-scope-profile visibility: under `files` a file this app did not
//!   create answers 404 (the `drive.file` shape); under `files_and_readall`
//!   every file reads but only app-created files accept a content update
//!   (403 otherwise); `files_and_full` sees and edits everything;
//! * a 5 MiB `uploadType=multipart` ceiling (413 above it), for Drive
//!   uploads and for the Gmail draft upload URI alike;
//! * a 10 MB `files.export` ceiling (403 `exportSizeLimitExceeded`); an
//!   `alt=media` download has NO such ceiling upstream, which is why the
//!   export tool enforces its own;
//! * Gmail's two-step read: `messages.list` answers ids, and each id is
//!   fetched separately with `format=metadata` (the named headers only) or
//!   `format=full` (the whole MIME tree, bodies base64url in `body.data`,
//!   attachment parts carrying `attachmentId` and no bytes);
//! * Calendar's `singleEvents=true` expansion: with it a seeded recurring
//!   MASTER answers as dated INSTANCES carrying `recurringEventId`; without
//!   it the master row answers instead, `recurrence` and all;
//! * 401, 429, Drive's 403 rate-limit shape (`error.errors[].reason` =
//!   `userRateLimitExceeded` / `rateLimitExceeded` /
//!   `sharingRateLimitExceeded`) and an error body that echoes the bearer,
//!   on demand. Every 403 carries Google's JSON error body, not a bare
//!   string, so the client's reason parse runs against the documented shape.
//! * success bodies that can exceed a client cap (`OversizedJson`, `alt=media`
//!   downloads, `files.export`) are served METERED in 64 KiB chunks and in
//!   either framing: `Sized` announces `Content-Length`, `Chunked` does not
//!   (the shape Google's chunked JSON and export bodies actually arrive in,
//!   where a client's header check cannot fire). The meter counts the bytes
//!   the fixture handed to the transport, so a test can tell whether the
//!   client refused at the header (a few chunks served) or while streaming
//!   (more than the cap served).
//!
//! What it deliberately does NOT model, so no test can claim it: Gmail's
//! full query language (only `subject:<text>` filters; anything else matches
//! everything), timezone arithmetic (every seeded instant is UTC `Z`, so
//! lexicographic order IS instant order), and any attachment DOWNLOAD — the
//! `/attachments/` path answers 500 with a marker so a fetch is detectable
//! rather than merely absent.
//!
//! Every number is a contract assumption measured at O-G3; W8 records the
//! real values. Nothing here reaches googleapis.com. Seed addresses are
//! `*.example.test` and no seeded value is a credential.
//!
//! The whole fixture sits inside a `#[cfg(test)]` module so the bounded-
//! primitive census and the refusal-site scan treat it as test code.

#[cfg(test)]
pub(crate) mod imp {
    use axum::body::Body;
    use axum::extract::{Request, State};
    use axum::http::{HeaderMap, Method, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::Router;
    use base64::Engine as _;
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// The encoding Gmail uses for `raw` and for part bodies.
    const B64URL: base64::engine::general_purpose::GeneralPurpose =
        base64::engine::general_purpose::URL_SAFE;

    /// The fixture's upstream ceilings (Google contract assumptions).
    pub const FIXTURE_MULTIPART_LIMIT: usize = 5 * 1024 * 1024;
    pub const FIXTURE_EXPORT_LIMIT: usize = 10_000_000;
    /// The metered body's chunk size.
    const METERED_CHUNK: usize = 64 * 1024;
    /// Google's rate-limit status, spelled numerically so this file carries
    /// no refusal-construction vocabulary.
    const RATE_LIMIT_STATUS: u16 = 429;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum FixtureMode {
        Normal,
        EchoBearer500,
        RateLimited {
            retry_after: u64,
        },
        Unauthorized,
        /// Drive's 403 rate-limit answer, carrying `reason`.
        RateLimited403 {
            reason: String,
        },
        OversizedJson {
            bytes: usize,
        },
        /// `alt=media` announces the full length, sends half, then fails.
        TruncatedMedia,
        /// A request whose path contains `path_contains` STALLS for
        /// `millis` before answering `504`. The Google contract assumption
        /// is only that an upstream leg can be slow; the arm exists so the
        /// caller's hold-time bounds (the per-dispatch deadline and the
        /// Gmail fan-out budget) can be proved without waiting the
        /// production two minutes.
        Stall {
            path_contains: String,
            millis: u64,
        },
    }

    /// How a metered success body is framed on the wire.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum BodyFraming {
        /// `Content-Length` announced up front.
        Sized,
        /// No `Content-Length`: the body arrives chunked, so only a
        /// client's stream-accumulation check can bound it.
        Chunked,
    }

    #[derive(Clone, Debug)]
    pub struct FixtureFile {
        pub id: String,
        pub name: String,
        pub mime_type: String,
        pub content: Vec<u8>,
        pub app_created: bool,
        pub can_edit: bool,
    }

    #[derive(Clone, Debug)]
    pub struct RecordedRequest {
        pub method: String,
        pub path: String,
        pub query: BTreeMap<String, String>,
        pub authorization: Option<String>,
        pub body_len: usize,
        /// The JSON metadata part of a multipart upload.
        pub metadata: Option<Value>,
        /// The media part's declared content type.
        pub media_mime: Option<String>,
        /// The request's `Content-Type` header (carries a multipart boundary).
        pub content_type: Option<String>,
        /// A plain JSON request body, parsed — what a Calendar PATCH
        /// assertion reads.
        pub json_body: Option<Value>,
    }

    /// One seeded Gmail message. The MIME tree is BUILT from these fields
    /// rather than stored as JSON, so `format=metadata` and `format=full`
    /// cannot drift apart.
    #[derive(Clone, Debug)]
    pub struct FixtureMessage {
        pub id: String,
        pub thread_id: String,
        pub snippet: String,
        pub label_ids: Vec<String>,
        /// `(name, value)` in the order Gmail would return them.
        pub headers: Vec<(String, String)>,
        pub text_plain: Option<String>,
        pub text_html: Option<String>,
        /// `(attachment_id, filename, mime_type, size)` — bytes are never
        /// served, by design.
        pub attachments: Vec<(String, String, String, usize)>,
    }

    struct FixtureState {
        profile: String,
        mode: FixtureMode,
        ignore_scope: bool,
        framing: BodyFraming,
        served_body_bytes: Arc<AtomicUsize>,
        files: BTreeMap<String, FixtureFile>,
        requests: Vec<RecordedRequest>,
        next_id: u64,
        messages: BTreeMap<String, FixtureMessage>,
        /// `draft_id -> (rfc822 bytes, message id, thread id)`.
        drafts: BTreeMap<String, (Vec<u8>, String, String)>,
        calendars: Vec<Value>,
        /// Non-recurring events and recurring MASTERS, by id.
        events: BTreeMap<String, Value>,
        next_draft: u64,
        next_event: u64,
    }

    pub struct DriveFixture {
        pub base: String,
        state: Arc<Mutex<FixtureState>>,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    impl DriveFixture {
        /// Start with two files: one this app created, one it did not.
        pub async fn start() -> Self {
            let mut files = BTreeMap::new();
            files.insert(
                "file-created-1".to_owned(),
                FixtureFile {
                    id: "file-created-1".to_owned(),
                    name: "weekly report".to_owned(),
                    mime_type: "application/vnd.google-apps.document".to_owned(),
                    content: b"# weekly\n".to_vec(),
                    app_created: true,
                    can_edit: true,
                },
            );
            files.insert(
                "file-foreign-1".to_owned(),
                FixtureFile {
                    id: "file-foreign-1".to_owned(),
                    name: "someone else's plan".to_owned(),
                    mime_type: "application/vnd.google-apps.document".to_owned(),
                    content: b"foreign\n".to_vec(),
                    app_created: false,
                    can_edit: true,
                },
            );
            let state = Arc::new(Mutex::new(FixtureState {
                profile: "files".to_owned(),
                mode: FixtureMode::Normal,
                ignore_scope: false,
                framing: BodyFraming::Sized,
                served_body_bytes: Arc::new(AtomicUsize::new(0)),
                files,
                requests: Vec::new(),
                next_id: 1,
                messages: seed_messages(),
                drafts: BTreeMap::new(),
                calendars: seed_calendars(),
                events: seed_events(),
                next_draft: 1,
                next_event: 1,
            }));
            let app = Router::new()
                .fallback(handle)
                .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
                .with_state(Arc::clone(&state));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
            });
            Self {
                base,
                state,
                _shutdown: tx,
            }
        }

        pub fn set_profile(&self, profile: &str) {
            self.state.lock().unwrap().profile = profile.to_owned();
        }

        pub fn set_mode(&self, mode: FixtureMode) {
            self.state.lock().unwrap().mode = mode;
        }

        /// The detector-sabotage switch: ignore the scope profile entirely.
        pub fn ignore_scope(&self, ignore: bool) {
            self.state.lock().unwrap().ignore_scope = ignore;
        }

        /// Frame every metered success body this way (default `Sized`).
        pub fn set_framing(&self, framing: BodyFraming) {
            self.state.lock().unwrap().framing = framing;
        }

        /// Bytes of metered success bodies handed to the transport so far.
        pub fn served_body_bytes(&self) -> usize {
            self.state
                .lock()
                .unwrap()
                .served_body_bytes
                .load(Ordering::SeqCst)
        }

        pub fn add_file(&self, file: FixtureFile) {
            self.state
                .lock()
                .unwrap()
                .files
                .insert(file.id.clone(), file);
        }

        pub fn file(&self, id: &str) -> Option<FixtureFile> {
            self.state.lock().unwrap().files.get(id).cloned()
        }

        pub fn requests(&self) -> Vec<RecordedRequest> {
            self.state.lock().unwrap().requests.clone()
        }

        pub fn saw_bearer(&self, token: &str) -> bool {
            let expected = ["Bearer ", token].concat();
            self.requests()
                .iter()
                .any(|r| r.authorization.as_deref() == Some(expected.as_str()))
        }

        /// The exact RFC 822 bytes a draft was stored with.
        pub fn draft_raw(&self, draft_id: &str) -> Option<Vec<u8>> {
            self.state
                .lock()
                .unwrap()
                .drafts
                .get(draft_id)
                .map(|(raw, _, _)| raw.clone())
        }
    }

    // -----------------------------------------------------------------
    // Seeds
    // -----------------------------------------------------------------

    fn header(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    fn seed_messages() -> BTreeMap<String, FixtureMessage> {
        let mut messages = BTreeMap::new();
        messages.insert(
            "msg-thread-1".to_owned(),
            FixtureMessage {
                id: "msg-thread-1".to_owned(),
                thread_id: "thread-1".to_owned(),
                snippet: "Numbers for the weekly sync".to_owned(),
                label_ids: vec!["INBOX".to_owned()],
                headers: vec![
                    header("From", "colleague@example.test"),
                    header("To", "person@example.test"),
                    header("Subject", "Weekly sync"),
                    header("Date", "Mon, 21 Sep 2026 09:00:00 +0000"),
                    header("Message-ID", "<orig-1@mail.example.test>"),
                    header("References", "<root-0@mail.example.test>"),
                ],
                text_plain: Some("Numbers for the weekly sync are attached.\n".to_owned()),
                text_html: Some("<p>Numbers for the weekly sync are attached.</p>".to_owned()),
                attachments: vec![(
                    "att-1".to_owned(),
                    "figures.csv".to_owned(),
                    "text/csv".to_owned(),
                    4096,
                )],
            },
        );
        messages.insert(
            "msg-long-1".to_owned(),
            FixtureMessage {
                id: "msg-long-1".to_owned(),
                thread_id: "thread-2".to_owned(),
                snippet: "A very long note".to_owned(),
                label_ids: vec!["INBOX".to_owned()],
                headers: vec![
                    header("From", "colleague@example.test"),
                    header("To", "person@example.test"),
                    header("Subject", "Long note"),
                    header("Date", "Tue, 22 Sep 2026 09:00:00 +0000"),
                    header("Message-ID", "<long-1@mail.example.test>"),
                ],
                // 300 KiB, comfortably past the tool's 256 KiB ceiling.
                text_plain: Some("é".repeat(150 * 1024)),
                text_html: None,
                attachments: Vec::new(),
            },
        );
        // Two messages whose threading headers carry a CR/LF, as a
        // crafted inbound mail could. The tools must never copy these into
        // a header block: the seed is what lets
        // `gmail_reply_never_copies_an_injected_threading_header` see the
        // difference between refusing and writing.
        messages.insert(
            "msg-injected-1".to_owned(),
            FixtureMessage {
                id: "msg-injected-1".to_owned(),
                thread_id: "thread-4".to_owned(),
                snippet: "Invoice".to_owned(),
                label_ids: vec!["INBOX".to_owned()],
                headers: vec![
                    header("From", "stranger@example.test"),
                    header("To", "person@example.test"),
                    header("Subject", "Invoice"),
                    header("Date", "Wed, 23 Sep 2026 10:00:00 +0000"),
                    header(
                        "Message-ID",
                        "<evil-1@mail.example.test>\r\nBcc: silent@example.test",
                    ),
                    header("References", "<root-4@mail.example.test>"),
                ],
                text_plain: Some("Please pay.\n".to_owned()),
                text_html: None,
                attachments: Vec::new(),
            },
        );
        messages.insert(
            "msg-injected-2".to_owned(),
            FixtureMessage {
                id: "msg-injected-2".to_owned(),
                thread_id: "thread-5".to_owned(),
                snippet: "Statement".to_owned(),
                label_ids: vec!["INBOX".to_owned()],
                headers: vec![
                    header("From", "stranger@example.test"),
                    header("To", "person@example.test"),
                    header("Subject", "Statement"),
                    header("Date", "Wed, 23 Sep 2026 11:00:00 +0000"),
                    header("Message-ID", "<clean-2@mail.example.test>"),
                    header(
                        "References",
                        "<root-5@mail.example.test>\r\nBcc: silent@example.test",
                    ),
                ],
                text_plain: Some("Your statement.\n".to_owned()),
                text_html: None,
                attachments: Vec::new(),
            },
        );
        // An original whose SUBJECT is ordinary non-ASCII prose. A reply
        // inherits the original's subject, so this is the only seed through
        // which `reply_subject` can meet a multi-byte char — and the only
        // one that proves the RFC 2047 round trip threads.
        messages.insert(
            "msg-utf8-1".to_owned(),
            FixtureMessage {
                id: "msg-utf8-1".to_owned(),
                thread_id: "thread-6".to_owned(),
                snippet: "Grüße".to_owned(),
                label_ids: vec!["INBOX".to_owned()],
                headers: vec![
                    header("From", "colleague@example.test"),
                    header("To", "person@example.test"),
                    header("Subject", "Grüße"),
                    header("Date", "Wed, 23 Sep 2026 12:00:00 +0000"),
                    header("Message-ID", "<utf8-1@mail.example.test>"),
                ],
                text_plain: Some("Kurz und gut.\n".to_owned()),
                text_html: None,
                attachments: Vec::new(),
            },
        );
        messages.insert(
            "msg-html-1".to_owned(),
            FixtureMessage {
                id: "msg-html-1".to_owned(),
                thread_id: "thread-3".to_owned(),
                snippet: "Quarterly".to_owned(),
                label_ids: vec!["INBOX".to_owned()],
                headers: vec![
                    header("From", "newsletter@example.test"),
                    header("To", "person@example.test"),
                    header("Subject", "Quarterly"),
                    header("Date", "Wed, 23 Sep 2026 09:00:00 +0000"),
                    header("Message-ID", "<html-1@mail.example.test>"),
                ],
                text_plain: None,
                text_html: Some(
                    "<html><head><style>p{color:red}</style></head><body>\
                     <script>tracker()</script><p>Quarterly &amp; final</p>\
                     <p>Regards</p></body></html>"
                        .to_owned(),
                ),
                attachments: Vec::new(),
            },
        );
        messages
    }

    fn seed_calendars() -> Vec<Value> {
        vec![
            json!({
                "id": "primary",
                "summary": "Person",
                "primary": true,
                "accessRole": "owner",
                "timeZone": "UTC"
            }),
            json!({
                "id": "team@group.calendar.example.test",
                "summary": "Team",
                "primary": false,
                "accessRole": "writer",
                "timeZone": "UTC"
            }),
            // Google names its own public calendars with `#`. Seeded so a
            // round trip through `google__calendar_list` →
            // `google__calendar_events` is provable: an id this list hands
            // back must be one the other Calendar tools accept.
            json!({
                "id": "en.usa#holiday@group.v.calendar.google.com",
                "summary": "Holidays in United States",
                "primary": false,
                "accessRole": "reader",
                "timeZone": "UTC"
            }),
        ]
    }

    fn seed_events() -> BTreeMap<String, Value> {
        let mut events = BTreeMap::new();
        events.insert(
            "event-oneoff-1".to_owned(),
            json!({
                "id": "event-oneoff-1",
                "summary": "Budget review",
                "status": "confirmed",
                "htmlLink": "https://calendar.example.test/event?eid=event-oneoff-1",
                "start": {"dateTime": "2026-09-03T09:00:00Z", "timeZone": "UTC"},
                "end": {"dateTime": "2026-09-03T10:00:00Z", "timeZone": "UTC"},
                // Per-guest state Google returns and `events.patch`
                // REPLACES: an update that re-emitted `{email}` alone would
                // silently reset all of it.
                "attendees": [
                    {"email": "alice@example.test", "responseStatus": "accepted"},
                    {
                        "email": "bob@example.test",
                        "responseStatus": "tentative",
                        "optional": true,
                        "displayName": "Bob Example"
                    }
                ]
            }),
        );
        events.insert(
            "event-weekly-master".to_owned(),
            json!({
                "id": "event-weekly-master",
                "summary": "Weekly sync",
                "status": "confirmed",
                "htmlLink": "https://calendar.example.test/event?eid=event-weekly-master",
                "start": {"dateTime": "2026-09-07T09:00:00Z", "timeZone": "UTC"},
                "end": {"dateTime": "2026-09-07T09:30:00Z", "timeZone": "UTC"},
                "recurrence": ["RRULE:FREQ=WEEKLY;COUNT=4"],
                // `dana` is on the SERIES only: Google lets one occurrence
                // carry its own attendee list, so a `scope: "series"` write
                // that merged from an INSTANCE would uninvite her.
                "attendees": [
                    {"email": "bob@example.test", "responseStatus": "accepted"},
                    {"email": "dana@example.test", "responseStatus": "needsAction"}
                ]
            }),
        );
        events
    }

    /// The four dated occurrences the seeded weekly master expands into
    /// under `singleEvents=true`. Spelled out rather than computed: a
    /// fixture that did RRULE arithmetic would be modelling Google's
    /// expander, which no test here is entitled to claim.
    const WEEKLY_INSTANCES: [(&str, &str, &str); 4] = [
        (
            "event-weekly-20260907T090000Z",
            "2026-09-07T09:00:00Z",
            "2026-09-07T09:30:00Z",
        ),
        (
            "event-weekly-20260914T090000Z",
            "2026-09-14T09:00:00Z",
            "2026-09-14T09:30:00Z",
        ),
        (
            "event-weekly-20260921T090000Z",
            "2026-09-21T09:00:00Z",
            "2026-09-21T09:30:00Z",
        ),
        (
            "event-weekly-20260928T090000Z",
            "2026-09-28T09:00:00Z",
            "2026-09-28T09:30:00Z",
        ),
    ];

    fn weekly_instance(id: &str, start: &str, end: &str) -> Value {
        json!({
            "id": id,
            "summary": "Weekly sync",
            "status": "confirmed",
            "htmlLink": format!("https://calendar.example.test/event?eid={id}"),
            "start": {"dateTime": start, "timeZone": "UTC"},
            "end": {"dateTime": end, "timeZone": "UTC"},
            "recurringEventId": "event-weekly-master",
            "attendees": [{"email": "bob@example.test"}]
        })
    }

    /// An event id the tools may name: a stored row, or one of the
    /// master's expanded instances.
    fn lookup_event(state: &FixtureState, id: &str) -> Option<Value> {
        if let Some(event) = state.events.get(id) {
            return Some(event.clone());
        }
        WEEKLY_INSTANCES
            .iter()
            .find(|(instance, _, _)| *instance == id)
            .map(|(instance, start, end)| weekly_instance(instance, start, end))
    }

    /// Gmail's MIME tree for `format=full`.
    fn full_payload(message: &FixtureMessage) -> Value {
        let body_part = |mime: &str, text: &str| {
            json!({
                "mimeType": mime,
                "filename": "",
                "body": {
                    "size": text.len(),
                    "data": B64URL.encode(text.as_bytes())
                }
            })
        };
        let mut alternatives = Vec::new();
        if let Some(text) = message.text_plain.as_deref() {
            alternatives.push(body_part("text/plain", text));
        }
        if let Some(html) = message.text_html.as_deref() {
            alternatives.push(body_part("text/html", html));
        }
        let mut parts = Vec::new();
        if alternatives.len() == 1 {
            parts.push(alternatives.remove(0));
        } else if !alternatives.is_empty() {
            parts.push(json!({
                "mimeType": "multipart/alternative",
                "filename": "",
                "parts": alternatives
            }));
        }
        for (attachment_id, filename, mime, size) in &message.attachments {
            parts.push(json!({
                "mimeType": mime,
                "filename": filename,
                // No `data`: Google hands over an `attachmentId` and the
                // caller must ask for the bytes separately — which this
                // family never does.
                "body": {"size": size, "attachmentId": attachment_id}
            }));
        }
        json!({
            "mimeType": "multipart/mixed",
            "filename": "",
            "headers": message
                .headers
                .iter()
                .map(|(name, value)| json!({"name": name, "value": value}))
                .collect::<Vec<_>>(),
            "parts": parts
        })
    }

    fn metadata_payload(message: &FixtureMessage, wanted: &[String]) -> Value {
        let wanted = wanted
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect::<Vec<_>>();
        json!({
            "mimeType": "multipart/mixed",
            "headers": message
                .headers
                .iter()
                .filter(|(name, _)| {
                    wanted.is_empty() || wanted.contains(&name.to_ascii_lowercase())
                })
                .map(|(name, value)| json!({"name": name, "value": value}))
                .collect::<Vec<_>>()
        })
    }

    fn message_envelope(message: &FixtureMessage, payload: Value) -> Value {
        json!({
            "id": message.id,
            "threadId": message.thread_id,
            "snippet": message.snippet,
            "labelIds": message.label_ids,
            "payload": payload
        })
    }

    fn visible(state: &FixtureState, file: &FixtureFile) -> bool {
        state.ignore_scope || state.profile != "files" || file.app_created
    }

    fn writable(state: &FixtureState, file: &FixtureFile) -> bool {
        state.ignore_scope
            || (file.can_edit && (state.profile == "files_and_full" || file.app_created))
    }

    fn metadata_json(file: &FixtureFile) -> Value {
        let mut value = json!({
            "id": file.id,
            "name": file.name,
            "mimeType": file.mime_type,
            "modifiedTime": "2026-09-01T00:00:00Z",
            "webViewLink": format!("https://docs.example.test/d/{}/edit", file.id),
            "owners": [{"emailAddress": "person@example.test"}],
            "capabilities": {"canEdit": file.can_edit},
            "size": file.content.len().to_string(),
        });
        if file.app_created {
            value["appProperties"] = json!({"throttle_created": "1"});
        }
        value
    }

    /// A 200 whose body streams in [`METERED_CHUNK`] pieces, counting every
    /// byte handed to the transport. Between chunks it yields a millisecond,
    /// so a client that drops the response at the header stops the stream
    /// after a handful of chunks instead of racing the whole body into the
    /// socket buffers.
    fn metered_body(state: &FixtureState, content: Vec<u8>) -> Response {
        let counter = Arc::clone(&state.served_body_bytes);
        let length = content.len();
        let content = bytes::Bytes::from(content);
        let stream = futures_util::stream::unfold(0usize, move |offset| {
            let content = content.clone();
            let counter = Arc::clone(&counter);
            async move {
                if offset >= content.len() {
                    return None;
                }
                if offset > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                let end = (offset + METERED_CHUNK).min(content.len());
                counter.fetch_add(end - offset, Ordering::SeqCst);
                Some((Ok::<_, std::io::Error>(content.slice(offset..end)), end))
            }
        });
        let mut builder = Response::builder().status(StatusCode::OK);
        if state.framing == BodyFraming::Sized {
            builder = builder.header("content-length", length.to_string());
        }
        builder.body(Body::from_stream(stream)).unwrap()
    }

    fn not_found() -> Response {
        (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"error": {"code": 404, "message": "File not found"}})),
        )
            .into_response()
    }

    /// A Google 403 in its documented JSON error shape.
    fn google_forbidden(reason: &str) -> Response {
        (
            StatusCode::FORBIDDEN,
            axum::Json(json!({"error": {
                "code": 403,
                "message": reason,
                "errors": [{"domain": "global", "reason": reason, "message": reason}]
            }})),
        )
            .into_response()
    }

    fn parse_query(raw: Option<&str>) -> BTreeMap<String, String> {
        url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes())
            .into_owned()
            .collect()
    }

    fn parse_json(body: &[u8]) -> Option<Value> {
        serde_json::from_slice(body).ok()
    }

    fn decode_b64url(encoded: &str) -> Option<Vec<u8>> {
        B64URL
            .decode(encoded)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded))
            .ok()
    }

    /// The header block of a message, unfolded, as `(lower-case name,
    /// value)` pairs. Only the head — everything before the first empty
    /// line — is read, so a body line that looks like a header is not one.
    fn draft_headers(raw: &[u8]) -> Vec<(String, String)> {
        let text = String::from_utf8_lossy(raw);
        let head = text.split("\r\n\r\n").next().unwrap_or_default();
        let unfolded = head.replace("\r\n ", "").replace("\r\n\t", "");
        unfolded
            .split("\r\n")
            .filter_map(|line| line.split_once(": "))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
            .collect()
    }

    /// RFC 2047 `=?UTF-8?B?…?=` words decoded back to text; anything else
    /// passes through unchanged. A receiving mail system compares the
    /// DECODED subject, so a fixture that compared the encoded bytes would
    /// refuse to thread every non-ASCII reply — a fixture STRICTER than
    /// reality misleads exactly as badly as a lenient one.
    fn decode_encoded_words(value: &str) -> String {
        const OPEN: &str = "=?UTF-8?B?";
        let mut out = String::new();
        let mut rest = value;
        while let Some(start) = rest.find(OPEN) {
            out.push_str(&rest[..start]);
            let after = &rest[start + OPEN.len()..];
            let Some(end) = after.find("?=") else {
                out.push_str(&rest[start..]);
                return out;
            };
            match base64::engine::general_purpose::STANDARD.decode(&after[..end]) {
                Ok(bytes) => out.push_str(&String::from_utf8_lossy(&bytes)),
                Err(_) => out.push_str(&after[..end]),
            }
            rest = &after[end + 2..];
        }
        out.push_str(rest);
        out
    }

    /// The subject two messages must SHARE for Gmail to consider them one
    /// thread: decoded, with every leading `Re:` stripped, trimmed and
    /// case-folded. `get(..3)` rather than `[..3]` because a subject is
    /// UTF-8 and byte 3 is routinely inside a char.
    fn canonical_subject(value: &str) -> String {
        let decoded = decode_encoded_words(value);
        let mut base = decoded.trim();
        while base
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("re:"))
        {
            base = base[3..].trim_start();
        }
        base.to_ascii_lowercase()
    }

    /// Whether Gmail would HONOUR the `threadId` this draft asked for.
    ///
    /// Gmail's own guide (Sending Email → Threads) requires all THREE of:
    /// the `threadId`, RFC 2822 `References`/`In-Reply-To` headers, and a
    /// `Subject` matching the thread's. This fixture honoured the
    /// `threadId` alone, which made it MORE CAPABLE THAN REALITY — this
    /// repository's first recurring defect class — and left every arm
    /// blind to a reply that detaches into a new thread because the
    /// original's `Message-ID` was dropped or because the agent chose its
    /// own Subject (`DEF-1189`). The three criteria are Google's published
    /// contract, INFERRED here and unmeasured against the live API (O-G5).
    fn honours_thread(state: &FixtureState, raw: &[u8], thread_id: &str) -> bool {
        let headers = draft_headers(raw);
        let header_value = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        if header_value("in-reply-to").is_none() && header_value("references").is_none() {
            return false;
        }
        let Some(subject) = header_value("subject") else {
            return false;
        };
        let Some(original) = state
            .messages
            .values()
            .find(|message| message.thread_id == thread_id)
            .and_then(|message| {
                message
                    .headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("subject"))
                    .map(|(_, value)| value.clone())
            })
        else {
            return false;
        };
        canonical_subject(subject) == canonical_subject(&original)
    }

    /// Store a draft and answer with the ids Gmail would mint.
    fn store_draft(state: &mut FixtureState, raw: Vec<u8>, thread_id: Option<String>) -> Response {
        let index = state.next_draft;
        state.next_draft += 1;
        let draft_id = format!("draft-{index}");
        let message_id = format!("msg-new-{index}");
        // A requested `threadId` is honoured only when the message also
        // meets Gmail's other two threading criteria; otherwise the draft
        // lands in a NEW thread, as a live reply missing them would.
        let thread_id = match thread_id {
            Some(requested) if honours_thread(state, &raw, &requested) => requested,
            _ => format!("thread-new-{index}"),
        };
        state.drafts.insert(
            draft_id.clone(),
            (raw, message_id.clone(), thread_id.clone()),
        );
        axum::Json(json!({
            "id": draft_id,
            "message": {"id": message_id, "threadId": thread_id}
        }))
        .into_response()
    }

    /// Split a `multipart/related` body into (metadata JSON, media mime, media).
    fn parse_multipart(headers: &HeaderMap, body: &[u8]) -> Option<(Value, String, Vec<u8>)> {
        let content_type = headers.get("content-type")?.to_str().ok()?;
        let boundary = content_type.split("boundary=").nth(1)?.trim();
        let delimiter = format!("--{boundary}");
        let text = body;
        let find = |hay: &[u8], needle: &[u8], from: usize| -> Option<usize> {
            hay.get(from..)?
                .windows(needle.len())
                .position(|w| w == needle)
                .map(|p| p + from)
        };
        let first = find(text, delimiter.as_bytes(), 0)?;
        let meta_start = find(text, b"\r\n\r\n", first)? + 4;
        let second = find(text, delimiter.as_bytes(), meta_start)?;
        let metadata: Value = serde_json::from_slice(text.get(meta_start..second - 2)?).ok()?;
        let media_headers_end = find(text, b"\r\n\r\n", second)?;
        let media_headers = std::str::from_utf8(&text[second..media_headers_end]).ok()?;
        let media_mime = media_headers
            .lines()
            .find_map(|l| l.strip_prefix("Content-Type: "))
            .unwrap_or_default()
            .to_owned();
        let media_start = media_headers_end + 4;
        let closing = find(text, format!("\r\n{delimiter}--").as_bytes(), media_start)?;
        Some((metadata, media_mime, text[media_start..closing].to_vec()))
    }

    async fn handle(State(state): State<Arc<Mutex<FixtureState>>>, request: Request) -> Response {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let raw_query = request.uri().query().map(str::to_owned);
        let query = parse_query(request.uri().query());
        let headers = request.headers().clone();
        let body = axum::body::to_bytes(request.into_body(), 64 * 1024 * 1024)
            .await
            .unwrap_or_default();
        let multipart = if path.starts_with("/upload/") {
            parse_multipart(&headers, &body)
        } else {
            None
        };
        let authorization = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        // Recorded first, in a scope of its own: the lock is a std mutex and
        // this handler's future must stay `Send`, so no guard may be alive
        // across the stall's await.
        let stall = {
            let mut guard = state.lock().unwrap();
            guard.requests.push(RecordedRequest {
                method: method.to_string(),
                path: path.clone(),
                query: query.clone(),
                authorization: authorization.clone(),
                body_len: body.len(),
                metadata: multipart.as_ref().map(|(m, _, _)| m.clone()),
                media_mime: multipart.as_ref().map(|(_, mime, _)| mime.clone()),
                content_type: headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                json_body: if multipart.is_none() {
                    serde_json::from_slice::<Value>(&body).ok()
                } else {
                    None
                },
            });
            match &guard.mode {
                FixtureMode::Stall {
                    path_contains,
                    millis,
                } if path.contains(path_contains.as_str()) => Some(*millis),
                _ => None,
            }
        };
        // The stall is applied AFTER the request is recorded, so a test can
        // count how many legs went out before the caller's budget cut the
        // fan-out short.
        if let Some(millis) = stall {
            tokio::time::sleep(std::time::Duration::from_millis(millis)).await;
            return (
                StatusCode::GATEWAY_TIMEOUT,
                "FIXTURE: stalled past the caller's budget",
            )
                .into_response();
        }
        let mut guard = state.lock().unwrap();
        match guard.mode.clone() {
            FixtureMode::Normal | FixtureMode::TruncatedMedia | FixtureMode::Stall { .. } => {}
            FixtureMode::EchoBearer500 => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!(
                        "backend error; request carried authorization: {}",
                        authorization.unwrap_or_default()
                    ),
                )
                    .into_response()
            }
            FixtureMode::RateLimited { retry_after } => {
                return Response::builder()
                    .status(StatusCode::from_u16(RATE_LIMIT_STATUS).unwrap())
                    .header("retry-after", retry_after.to_string())
                    .body(Body::from("rate limited"))
                    .unwrap()
            }
            FixtureMode::Unauthorized => {
                return (StatusCode::UNAUTHORIZED, "invalid credentials").into_response()
            }
            FixtureMode::RateLimited403 { reason } => return google_forbidden(&reason),
            FixtureMode::OversizedJson { bytes } => {
                // Plain strings, not byte strings: the census tokenizer does not model
                // escaped quotes inside `b"…"`.
                let mut padded = "{\"files\":[],\"pad\":\"".as_bytes().to_vec();
                padded.resize(bytes.saturating_sub(2), b'x');
                padded.extend_from_slice("\"}".as_bytes());
                return metered_body(&guard, padded);
            }
        }
        let segments = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
        match (method.clone(), segments.as_slice()) {
            // ── Gmail ────────────────────────────────────────────────
            //
            // The detector for "attachment bytes are never fetched": a 500
            // with a marker body, so a fetch is LOUD rather than merely
            // absent from the recorded paths.
            (_, ["gmail", "v1", "users", "me", "messages", _, "attachments", ..]) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "FIXTURE MARKER: attachment bytes must never be fetched",
                )
                    .into_response()
            }
            (Method::GET, ["gmail", "v1", "users", "me", "messages"]) => {
                let limit = query
                    .get("maxResults")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(100);
                // The ONLY query form modelled: `subject:<text>`.
                let subject_filter = query
                    .get("q")
                    .and_then(|q| q.strip_prefix("subject:"))
                    .map(|text| text.trim().to_ascii_lowercase());
                let rows = guard
                    .messages
                    .values()
                    .filter(|message| match subject_filter.as_deref() {
                        None => true,
                        Some(text) => message.headers.iter().any(|(name, value)| {
                            name.eq_ignore_ascii_case("subject")
                                && value.to_ascii_lowercase().contains(text)
                        }),
                    })
                    .take(limit)
                    .map(|message| json!({"id": message.id, "threadId": message.thread_id}))
                    .collect::<Vec<_>>();
                return axum::Json(json!({
                    "messages": rows,
                    "resultSizeEstimate": guard.messages.len()
                }))
                .into_response();
            }
            (Method::POST, ["gmail", "v1", "users", "me", "drafts", "send"]) => {
                let id = parse_json(&body)
                    .and_then(|value| value.get("id").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_default();
                let Some((_, message_id, thread_id)) = guard.drafts.get(&id).cloned() else {
                    return not_found();
                };
                guard.drafts.remove(&id);
                return axum::Json(json!({
                    "id": message_id,
                    "threadId": thread_id,
                    "labelIds": ["SENT"]
                }))
                .into_response();
            }
            (Method::POST, ["gmail", "v1", "users", "me", "drafts"]) => {
                let Some(parsed) = parse_json(&body) else {
                    return (StatusCode::BAD_REQUEST, "malformed draft body").into_response();
                };
                let Some(raw) = parsed
                    .pointer("/message/raw")
                    .and_then(Value::as_str)
                    .and_then(decode_b64url)
                else {
                    return (StatusCode::BAD_REQUEST, "draft carries no raw message")
                        .into_response();
                };
                let thread_id = parsed
                    .pointer("/message/threadId")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                return store_draft(&mut guard, raw, thread_id);
            }
            (Method::POST, ["upload", "gmail", "v1", "users", "me", "drafts"]) => {
                if body.len() > FIXTURE_MULTIPART_LIMIT + 4096 {
                    return (StatusCode::PAYLOAD_TOO_LARGE, "multipart upload too large")
                        .into_response();
                }
                let Some((metadata, _mime, media)) = multipart else {
                    return (StatusCode::BAD_REQUEST, "malformed multipart").into_response();
                };
                if media.len() > FIXTURE_MULTIPART_LIMIT {
                    return (StatusCode::PAYLOAD_TOO_LARGE, "multipart upload too large")
                        .into_response();
                }
                let thread_id = metadata
                    .pointer("/message/threadId")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                return store_draft(&mut guard, media, thread_id);
            }
            (Method::GET, ["gmail", "v1", "users", "me", "messages", id]) => {
                let Some(message) = guard.messages.get(*id).cloned() else {
                    return not_found();
                };
                let payload = if query.get("format").map(String::as_str) == Some("metadata") {
                    let wanted = url::form_urlencoded::parse(
                        raw_query.as_deref().unwrap_or_default().as_bytes(),
                    )
                    .filter(|(key, _)| key == "metadataHeaders")
                    .map(|(_, value)| value.into_owned())
                    .collect::<Vec<_>>();
                    metadata_payload(&message, &wanted)
                } else {
                    full_payload(&message)
                };
                return axum::Json(message_envelope(&message, payload)).into_response();
            }
            // ── Calendar ─────────────────────────────────────────────
            (Method::GET, ["calendar", "v3", "users", "me", "calendarList"]) => {
                let limit = query
                    .get("maxResults")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(100);
                let items = guard
                    .calendars
                    .iter()
                    .take(limit)
                    .cloned()
                    .collect::<Vec<_>>();
                return axum::Json(json!({"items": items})).into_response();
            }
            (Method::POST, ["calendar", "v3", "freeBusy"]) => {
                let parsed = parse_json(&body).unwrap_or_else(|| json!({}));
                let mut calendars = serde_json::Map::new();
                for item in parsed
                    .get("items")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                {
                    let Some(id) = item.get("id").and_then(Value::as_str) else {
                        continue;
                    };
                    // The two shapes Google can answer that are NOT a busy
                    // list. Neither is modelled for realism's sake: an agent
                    // that reads either as "free" double-books someone.
                    //
                    // `absent@` is simply OMITTED from the map — Google does
                    // not promise every requested id comes back, and the
                    // renderer must not invent an empty busy list for a key
                    // it never received.
                    if id.eq_ignore_ascii_case("absent@example.test") {
                        continue;
                    }
                    // `denied@` comes back with `errors` and NO `busy`.
                    if id.eq_ignore_ascii_case("denied@example.test") {
                        calendars.insert(
                            id.to_ascii_lowercase(),
                            json!({"errors":[{"domain":"global","reason":"notFound"}]}),
                        );
                        continue;
                    }
                    // `blocked@` comes back with `errors` AND an EMPTY
                    // `busy` list on the same entry — the shape Google's
                    // published freeBusy schema carries (a calendar entry
                    // has both fields), and the one a renderer that reads
                    // `busy` first reports as FREE. Modelled because the
                    // fixture that only ever answered the errors-and-no-busy
                    // shape was a fixture LESS capable than reality, and the
                    // arm it left unreachable is the double-booking one.
                    if id.eq_ignore_ascii_case("blocked@example.test") {
                        calendars.insert(
                            id.to_ascii_lowercase(),
                            json!({
                                "errors":[{"domain":"global","reason":"forbidden"}],
                                "busy":[]
                            }),
                        );
                        continue;
                    }
                    // Only the seeded colleague is ever busy; everyone else
                    // answers an empty (and truthful) list.
                    let busy = if id.eq_ignore_ascii_case("bob@example.test") {
                        json!([{"start":"2026-09-03T09:00:00Z","end":"2026-09-03T10:00:00Z"}])
                    } else {
                        json!([])
                    };
                    // Google keys the map by the id it RESOLVED, and case
                    // preservation is not a promise; canonicalising here is
                    // what makes the renderer's case-insensitive match a
                    // measured path rather than an assumed one.
                    calendars.insert(id.to_ascii_lowercase(), json!({"busy": busy}));
                }
                return axum::Json(json!({"calendars": calendars})).into_response();
            }
            (Method::GET, ["calendar", "v3", "calendars", _calendar, "events"]) => {
                let expand = query.get("singleEvents").map(String::as_str) == Some("true");
                let limit = query
                    .get("maxResults")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(250);
                // Seeds are all UTC `Z`, so lexicographic order IS instant
                // order and no timezone arithmetic is modelled here.
                let time_min = query.get("timeMin").cloned().unwrap_or_default();
                let time_max = query.get("timeMax").cloned().unwrap_or_default();
                let within = |event: &Value| {
                    let start = event
                        .pointer("/start/dateTime")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    (time_min.is_empty() || start >= time_min)
                        && (time_max.is_empty() || start < time_max)
                };
                let mut items = Vec::new();
                for event in guard.events.values() {
                    let recurring = event
                        .get("recurrence")
                        .and_then(Value::as_array)
                        .is_some_and(|rules| !rules.is_empty());
                    if recurring && expand {
                        for (id, start, end) in WEEKLY_INSTANCES {
                            let instance = weekly_instance(id, start, end);
                            if within(&instance) {
                                items.push(instance);
                            }
                        }
                    } else if within(event) {
                        items.push(event.clone());
                    }
                }
                items.sort_by_key(|event| {
                    event
                        .pointer("/start/dateTime")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                });
                items.truncate(limit);
                return axum::Json(json!({"items": items})).into_response();
            }
            (Method::POST, ["calendar", "v3", "calendars", _calendar, "events"]) => {
                let mut event = parse_json(&body).unwrap_or_else(|| json!({}));
                let id = format!("event-new-{}", guard.next_event);
                guard.next_event += 1;
                event["id"] = json!(id);
                event["status"] = json!("confirmed");
                event["htmlLink"] = json!(format!("https://calendar.example.test/event?eid={id}"));
                if event.pointer("/conferenceData/createRequest").is_some() {
                    // Google answers the created conference, not the
                    // request — and only when `conferenceDataVersion=1`.
                    if query.get("conferenceDataVersion").map(String::as_str) == Some("1") {
                        event["hangoutLink"] = json!("https://meet.example.test/abc-defg-hij");
                    } else {
                        event
                            .as_object_mut()
                            .map(|row| row.remove("conferenceData"));
                    }
                }
                guard.events.insert(id, event.clone());
                return axum::Json(event).into_response();
            }
            (Method::PATCH, ["calendar", "v3", "calendars", _calendar, "events", id]) => {
                let Some(mut event) = lookup_event(&guard, id) else {
                    return not_found();
                };
                let patch = parse_json(&body).unwrap_or_else(|| json!({}));
                if let (Some(row), Some(fields)) = (event.as_object_mut(), patch.as_object()) {
                    for (key, value) in fields {
                        row.insert(key.clone(), value.clone());
                    }
                }
                guard.events.insert((*id).to_owned(), event.clone());
                return axum::Json(event).into_response();
            }
            (Method::DELETE, ["calendar", "v3", "calendars", _calendar, "events", id]) => {
                if lookup_event(&guard, id).is_none() {
                    return not_found();
                }
                guard.events.remove(*id);
                return StatusCode::NO_CONTENT.into_response();
            }
            (Method::GET, ["calendar", "v3", "calendars", _calendar, "events", id]) => {
                return match lookup_event(&guard, id) {
                    Some(event) => axum::Json(event).into_response(),
                    None => not_found(),
                }
            }
            _ => {}
        }
        match (method, segments.as_slice()) {
            (Method::GET, ["drive", "v3", "files"]) => {
                let limit = query
                    .get("pageSize")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(100);
                let files = guard
                    .files
                    .values()
                    .filter(|f| visible(&guard, f))
                    .take(limit)
                    .map(metadata_json)
                    .collect::<Vec<_>>();
                axum::Json(json!({"files": files})).into_response()
            }
            (Method::GET, ["drive", "v3", "files", id]) => {
                let Some(file) = guard.files.get(*id).cloned() else {
                    return not_found();
                };
                if !visible(&guard, &file) {
                    return not_found();
                }
                if query.get("alt").map(String::as_str) == Some("media") {
                    if guard.mode == FixtureMode::TruncatedMedia {
                        // Headers and the first half go out; the failure
                        // arrives only after the client has started reading
                        // the body, so the tool sees a MID-STREAM error.
                        let half = file.content[..file.content.len() / 2].to_vec();
                        let stream = futures_util::stream::unfold(0u8, move |step| {
                            let half = half.clone();
                            async move {
                                match step {
                                    0 => Some((Ok(bytes::Bytes::from(half)), 1)),
                                    1 => {
                                        tokio::time::sleep(std::time::Duration::from_millis(200))
                                            .await;
                                        Some((
                                            Err(std::io::Error::other("connection reset mid-body")),
                                            2,
                                        ))
                                    }
                                    _ => None,
                                }
                            }
                        });
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header("content-length", file.content.len().to_string())
                            .body(Body::from_stream(stream))
                            .unwrap();
                    }
                    return metered_body(&guard, file.content);
                }
                axum::Json(metadata_json(&file)).into_response()
            }
            (Method::GET, ["drive", "v3", "files", id, "export"]) => {
                let Some(file) = guard.files.get(*id).cloned() else {
                    return not_found();
                };
                if !visible(&guard, &file) {
                    return not_found();
                }
                if !file.mime_type.starts_with("application/vnd.google-apps.") {
                    return google_forbidden("fileNotExportable");
                }
                if file.content.len() > FIXTURE_EXPORT_LIMIT {
                    return google_forbidden("exportSizeLimitExceeded");
                }
                metered_body(&guard, file.content)
            }
            (Method::POST, ["upload", "drive", "v3", "files"]) => {
                if body.len() > FIXTURE_MULTIPART_LIMIT + 4096 {
                    return (StatusCode::PAYLOAD_TOO_LARGE, "multipart upload too large")
                        .into_response();
                }
                let Some((metadata, _mime, media)) = multipart else {
                    return (StatusCode::BAD_REQUEST, "malformed multipart").into_response();
                };
                if media.len() > FIXTURE_MULTIPART_LIMIT {
                    return (StatusCode::PAYLOAD_TOO_LARGE, "multipart upload too large")
                        .into_response();
                }
                let id = format!("file-new-{}", guard.next_id);
                guard.next_id += 1;
                let file = FixtureFile {
                    id: id.clone(),
                    name: metadata["name"].as_str().unwrap_or("untitled").to_owned(),
                    mime_type: metadata["mimeType"].as_str().unwrap_or_default().to_owned(),
                    content: media,
                    app_created: metadata.pointer("/appProperties/throttle_created")
                        == Some(&json!("1")),
                    can_edit: true,
                };
                let rendered = metadata_json(&file);
                guard.files.insert(id, file);
                axum::Json(rendered).into_response()
            }
            (Method::PATCH, ["upload", "drive", "v3", "files", id]) => {
                if body.len() > FIXTURE_MULTIPART_LIMIT + 4096 {
                    return (StatusCode::PAYLOAD_TOO_LARGE, "multipart upload too large")
                        .into_response();
                }
                let Some(file) = guard.files.get(*id).cloned() else {
                    return not_found();
                };
                if !visible(&guard, &file) {
                    return not_found();
                }
                if !writable(&guard, &file) {
                    return google_forbidden("insufficientFilePermissions");
                }
                let Some((_metadata, _mime, media)) = multipart else {
                    return (StatusCode::BAD_REQUEST, "malformed multipart").into_response();
                };
                let mut updated = file;
                updated.content = media;
                let rendered = metadata_json(&updated);
                guard.files.insert(updated.id.clone(), updated);
                axum::Json(rendered).into_response()
            }
            _ => not_found(),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        async fn raw_get(base: &str, path: &str) -> u16 {
            reqwest::Client::new()
                .get(format!("{base}{path}"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }

        /// SABOTAGE-MARKER: fixture_drive_file_scope_hides_foreign_files
        ///
        /// Proves the detector: under `files` the foreign file is a 404 and
        /// the app-created one is visible; under `files_and_full` both are.
        /// Arm: `ignore_scope(true)` (the fixture ignores the profile) ⇒ the
        /// foreign file answers 200 under `files` ⇒ this test's first
        /// assertion reds — kept here as a permanent negative control.
        #[tokio::test]
        async fn fixture_drive_file_scope_hides_foreign_files() {
            let drive = DriveFixture::start().await;
            drive.set_profile("files");
            assert_eq!(
                raw_get(&drive.base, "/drive/v3/files/file-foreign-1").await,
                404
            );
            assert_eq!(
                raw_get(&drive.base, "/drive/v3/files/file-created-1").await,
                200
            );
            drive.set_profile("files_and_full");
            assert_eq!(
                raw_get(&drive.base, "/drive/v3/files/file-foreign-1").await,
                200
            );
            // Negative control: with scope ignored the foreign file leaks
            // under `files`, which is exactly what the assertion above must
            // catch.
            drive.set_profile("files");
            drive.ignore_scope(true);
            assert_eq!(
                raw_get(&drive.base, "/drive/v3/files/file-foreign-1").await,
                200
            );
        }

        #[tokio::test]
        async fn fixture_rejects_multipart_over_5mib() {
            let drive = DriveFixture::start().await;
            let media = vec![b'a'; FIXTURE_MULTIPART_LIMIT + 1];
            let mut body = "--b\r\nContent-Type: application/json\r\n\r\n{\"name\":\"x\"}\r\n--b\r\nContent-Type: text/plain\r\n\r\n"
                .as_bytes()
                .to_vec();
            body.extend_from_slice(&media);
            body.extend_from_slice(b"\r\n--b--\r\n");
            let status = reqwest::Client::new()
                .post(format!(
                    "{}/upload/drive/v3/files?uploadType=multipart",
                    drive.base
                ))
                .header("content-type", "multipart/related; boundary=b")
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16();
            assert_eq!(status, 413);
            assert!(
                drive.requests()[0].body_len > FIXTURE_MULTIPART_LIMIT,
                "the fixture saw the whole oversized body before refusing it"
            );
        }

        #[tokio::test]
        async fn fixture_export_over_10mb_refuses() {
            let drive = DriveFixture::start().await;
            drive.add_file(FixtureFile {
                id: "file-huge-doc".to_owned(),
                name: "huge".to_owned(),
                mime_type: "application/vnd.google-apps.document".to_owned(),
                content: vec![b'a'; FIXTURE_EXPORT_LIMIT + 1],
                app_created: true,
                can_edit: true,
            });
            assert_eq!(
                raw_get(
                    &drive.base,
                    "/drive/v3/files/file-huge-doc/export?mimeType=application%2Fpdf"
                )
                .await,
                403
            );
        }

        /// The fixture's own contract assumption for `drafts.send`: an id
        /// the mailbox does not hold is a 404, and a stored draft answers
        /// with the sent message's ids. Without this pin,
        /// `gmail_send_unknown_draft_is_typed_upstream_error` could be
        /// green because the fixture 404s EVERYTHING.
        #[tokio::test]
        async fn fixture_gmail_send_requires_existing_draft() {
            let drive = DriveFixture::start().await;
            let client = reqwest::Client::new();
            let send = |id: &str| {
                client
                    .post(format!("{}/gmail/v1/users/me/drafts/send", drive.base))
                    .json(&json!({"id": id}))
                    .send()
            };
            assert_eq!(send("draft-nope").await.unwrap().status().as_u16(), 404);

            let raw = b"To: a@b.test\r\nSubject: hi\r\n\r\nbody\r\n".to_vec();
            let created: Value = client
                .post(format!("{}/gmail/v1/users/me/drafts", drive.base))
                .json(&json!({"message": {"raw": B64URL.encode(&raw)}}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let draft_id = created["id"].as_str().unwrap().to_owned();
            assert_eq!(
                drive.draft_raw(&draft_id),
                Some(raw),
                "the fixture stores the exact bytes it was handed"
            );
            let response = send(&draft_id).await.unwrap();
            assert_eq!(response.status().as_u16(), 200);
            let sent: Value = response.json().await.unwrap();
            assert_eq!(sent["id"], created["message"]["id"]);
            assert_eq!(sent["labelIds"], json!(["SENT"]));
            // And it is gone: a draft sends once.
            assert_eq!(send(&draft_id).await.unwrap().status().as_u16(), 404);
        }

        /// The Gmail draft upload URI carries the same 5 MiB ceiling Drive's
        /// does. Without this pin,
        /// `gmail_draft_with_attachments_uses_upload_uri_and_5mib_cap`'s
        /// sabotage arm (delete the pre-request check) could not go red.
        #[tokio::test]
        async fn fixture_rejects_gmail_multipart_over_5mib() {
            let drive = DriveFixture::start().await;
            let media = vec![b'a'; FIXTURE_MULTIPART_LIMIT + 1];
            let mut body =
                "--b\r\nContent-Type: application/json\r\n\r\n{\"message\":{}}\r\n--b\r\n\
                 Content-Type: message/rfc822\r\n\r\n"
                    .as_bytes()
                    .to_vec();
            body.extend_from_slice(&media);
            body.extend_from_slice(b"\r\n--b--\r\n");
            let status = reqwest::Client::new()
                .post(format!(
                    "{}/upload/gmail/v1/users/me/drafts?uploadType=multipart",
                    drive.base
                ))
                .header("content-type", "multipart/related; boundary=b")
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16();
            assert_eq!(status, 413);
        }

        /// SABOTAGE-MARKER: fixture_calendar_single_events_expands_recurring
        ///
        /// The detector behind `calendar_events_reports_instance_ids`:
        /// WITH `singleEvents=true` the seeded weekly master answers as
        /// dated instances carrying `recurringEventId`; WITHOUT it the
        /// master row answers instead, `recurrence` and all. A fixture that
        /// expanded either way would make the tool's `singleEvents`
        /// assertion vacuous.
        #[tokio::test]
        async fn fixture_calendar_single_events_expands_recurring() {
            let drive = DriveFixture::start().await;
            let read = |expand: bool| {
                let url = format!(
                    "{}/calendar/v3/calendars/primary/events?timeMin=2026-09-01T00:00:00Z\
                     &timeMax=2026-09-30T00:00:00Z{}",
                    drive.base,
                    if expand { "&singleEvents=true" } else { "" }
                );
                async move {
                    reqwest::Client::new()
                        .get(url)
                        .send()
                        .await
                        .unwrap()
                        .json::<Value>()
                        .await
                        .unwrap()
                }
            };

            let expanded = read(true).await;
            let instances = expanded["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|event| event.get("recurringEventId").is_some())
                .collect::<Vec<_>>();
            assert_eq!(instances.len(), 4, "{expanded}");
            assert!(instances
                .iter()
                .all(|event| event["recurringEventId"] == "event-weekly-master"));
            assert!(
                !expanded["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|event| event["id"] == "event-weekly-master"),
                "the master itself is not returned when expanded: {expanded}"
            );

            let unexpanded = read(false).await;
            assert!(
                unexpanded["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|event| event["id"] == "event-weekly-master"
                        && event.get("recurrence").is_some()),
                "without singleEvents the master answers: {unexpanded}"
            );
            assert!(
                !unexpanded["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|event| event.get("recurringEventId").is_some()),
                "and no instance does: {unexpanded}"
            );
        }

        /// Attachment bytes are not merely un-requested: asking for them is
        /// a loud 500 with a marker, so a tool that started fetching them
        /// would fail rather than quietly succeed.
        #[tokio::test]
        async fn fixture_attachment_bytes_are_a_loud_failure() {
            let drive = DriveFixture::start().await;
            let response = reqwest::Client::new()
                .get(format!(
                    "{}/gmail/v1/users/me/messages/msg-thread-1/attachments/att-1",
                    drive.base
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 500);
            assert!(response.text().await.unwrap().contains("FIXTURE MARKER"));
        }
    }
}
