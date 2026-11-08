//! The `google__*` workspace-native tool family.
//!
//! # What is here
//!
//! * `google__status` (W2, this file) — the tool an agent calls to find out
//!   why the other Google tools are not answering. It must NEVER refuse.
//! * The five Drive tools (W3, [`drive`]): `google__drive_search`,
//!   `google__drive_get` (Read), `google__drive_export`,
//!   `google__drive_import`, `google__drive_update` (Write). Export is Write
//!   because it writes the workspace tree.
//! * The four Gmail tools (W4, [`gmail`]): `google__gmail_search`,
//!   `google__gmail_get` (Read), `google__gmail_draft` (Write),
//!   `google__gmail_send` (Write, `destructiveHint`). Send takes a
//!   `draft_id` and NOTHING else, so the only message that can leave is one
//!   the human could read in Gmail first.
//! * The six Calendar tools (W4, [`calendar`]): `google__calendar_list`,
//!   `google__calendar_events`, `google__calendar_freebusy` (Read),
//!   `google__calendar_event_create`, `google__calendar_event_update`
//!   (Write), `google__calendar_event_delete` (Write, `destructiveHint`).
//! * [`http`] — the bounded client every Google call goes through: 30 s
//!   timeout, no redirects, capped response bodies, bearer-scrubbed error
//!   text, a `401` that invalidates the cached lease, and the ONE registered
//!   Google `429` comparison.
//! * [`BUNDLED_SKILLS`] — the six skill corpora the RC launcher projects
//!   (`crate::tool_gateway::skills`).
//!
//! # Truth label — BUILT, FIXTURE-PROVEN, INERT in the deployed daemon
//!
//! Every Drive, Gmail and Calendar tool is proven against the in-process
//! fixture in `fixture.rs` only; no test here reaches googleapis.com. The
//! real driver is `throttle-rc agent` composing
//! `PlatformIntegrationLeaseSource` with a cached lease (after operator
//! gates O-G4 — KEK, custody, migration 0034, the maintenance role grant —
//! and O-G5 — the first real connect plus `throttle-rc tools init|bind` and
//! `tools grant <alias> integration:write`), reached through
//! `throttle-rc tools shim` from a real harness. The deployed classic daemon
//! composes no lease source, so the family is ABSENT there
//! (`runtime::builtin_tools`). The first live Google call is Demo D1 at
//! O-G5 / W8; Demo D2 — draft, the human reads it in Gmail, then send — is
//! the W4 acceptance and is measured live at the same gate.
//!
//! Three W4 seams are worth naming here because they cannot be closed in
//! this tree:
//!
//! * `google__gmail_send`'s DRAFT-ONLY law is enforced at this gateway only.
//!   Google's `gmail.compose` scope also permits `drafts.send` directly, so
//!   another client on the same grant is not bound by it (`DEF-730`,
//!   accepted residual). The real proof of the law as the agent experiences
//!   it is Demo D2 at O-G5 / W8.
//! * An `integration_write_disabled` refusal for `google__gmail_send` or a
//!   Calendar write renders `by: "unknown"`. The lease wire carries
//!   provenance for the DRIVE write toggle only
//!   (`IntegrationClaims::drive_write_disabled_by`); no field names who
//!   disabled Gmail send or Calendar write. `unknown` is the honest
//!   rendering, never a guessed `user`. Driver of the fix: a platform lane
//!   adding `gmail.send_disabled_by` / `calendar.write_disabled_by`
//!   (`DEF-1171`, a NEW open S3 — the tree's highest at authoring time was
//!   `DEF-1170`; re-check before the ledger row lands, main moves hourly).
//! * A connection minted before the W4 calendar scope widening (granted
//!   `calendar.events` alone, where the product now needs
//!   `calendar.readonly` too) loses the whole `calendar` PRODUCT, not two
//!   tools: `lease::effective_claims` admits a product only when
//!   `product_scopes ⊆ scopes_granted`, so `calendar` leaves
//!   `claims.products` at the next lease and ALL SIX `google__calendar_*`
//!   tools refuse `integration_product_not_connected{products_required:
//!   ["calendar"]}` at this gateway, before any request. The human must
//!   RECONNECT — enabling calendar at `connect_url` cannot help, since it
//!   is already enabled. Measured by symbol on this tree. Whether
//!   `calendarList.list` and `freeBusy.query` answer under the WIDENED pair
//!   is the separate Google contract measured at O-G3(e) (`freeBusy` under
//!   `calendar.readonly`, with `…/auth/calendar.freebusy` recorded as the
//!   fallback) and O-G5.
//!
//! # Bounded primitives
//!
//! A builtin family takes no downstream permit (`tool.server` is `None`), and
//! the HTTP router adds no concurrency layer, so this family carries its OWN
//! admission bound: [`GoogleMcp::build`] constructs one
//! `Semaphore::new(GOOGLE_DISPATCH_PERMITS)` (per runtime, when a lease
//! source is composed). The runtime acquires a permit with
//! [`GoogleMcp::admit`] after the lease/claim gate and BEFORE
//! `record_call` — exactly where the downstream permit is taken — and holds
//! it through dispatch. Saturation is a typed retryable
//! `IntegrationLeaseRefused { state: "busy" }`, never a wait and never a 429.
//! `google__status` is exempt: it allocates nothing and must never refuse.
//!
//! The permit count bounds HOW MANY calls run at once; two further bounds
//! decide what one permit can cost.
//!
//! * HOLD TIME. [`GOOGLE_HTTP_TIMEOUT`] bounds one request, not a tool that
//!   issues several in sequence, so [`GoogleMcp::dispatch`] carries a
//!   per-call deadline ([`GOOGLE_DISPATCH_DEADLINE`], 120 s) and
//!   `google__gmail_search`'s metadata fan-out carries a tighter SHARED
//!   budget ([`gmail::GMAIL_SEARCH_METADATA_BUDGET`], 30 s across all of its
//!   ≤ 25 legs). Elapsing either is the same typed retryable refusal the
//!   saturation path raises, under the distinct state label
//!   [`DISPATCH_DEADLINE_STATE`]. Without them the family's worst-case hold
//!   was 26 × 30 s (`DEF-1184`).
//! * HEAP. Per admitted call: ≤ 5 MiB workspace source plus a ≤ 5 MiB
//!   multipart copy (Drive import/update), an ≤ 8 MiB JSON body, a ≤ 10 MB
//!   export streamed chunk-wise to a temp file, or — `google__gmail_draft`,
//!   the one tool that reads SEVERAL workspace files — the 5 MiB cap plus
//!   the one attachment that crossed it, because the attachment loop keeps a
//!   running encoded total and refuses BEFORE the next read (`DEF-1185`;
//!   reading all ten first made 50 MiB resident). An accepted draft then
//!   holds the ≤ 5 MiB message and one copy of it: its base64 field on the
//!   no-attachment path, or its multipart envelope on the upload path, never
//!   both. So the per-call ceiling is ~15 MiB and the per-runtime one
//!   ~60 MiB.
//!
//! [`drive`] adds one `spawn_blocking` (the ≤ 5 MiB workspace source read)
//! and streams exports through `tokio::fs`, so no Drive call blocks an async
//! worker on the filesystem; both are blocking-pool tenants bounded by the
//! same permits. The census block and the bounds table carry the row
//! "Google Drive dispatch".
//!
//! # Why `google__status` cannot refuse
//!
//! Every other tool in the family refuses on a cold cache, because using a
//! lease that is not there is impossible. `google__status` is the tool that
//! EXPLAINS that refusal: `{connected:false, lease_state:"cold", refusal:…}`
//! is its successful answer. A `google__status` that could refuse would leave
//! an agent with a refused tool call and no way to learn whether the human
//! needs to connect Google, flip agent access, or simply wait for a warm-up.

use anyhow::Result;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::integration::{IntegrationLease, IntegrationLeaseSource, IntegrationRefusal};
use super::protocol::{destructive_write_tool, read_tool, write_tool, ToolDescriptor};
use super::skills::BundledSkill;

pub(crate) mod calendar;
pub(crate) mod drive;
pub(crate) mod gmail;
pub(crate) mod http;

#[cfg(test)]
pub(crate) mod fixture;

/// Every Google response body is read through this cap.
pub const MAX_GOOGLE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Drive's `uploadType=multipart` ceiling *(Google contract, measured at
/// O-G3)*. `google__drive_import`/`_update` refuse a larger source BEFORE any
/// request is made.
pub const MAX_MULTIPART_UPLOAD_BYTES: usize = 5 * 1024 * 1024;
/// Drive's `files.export` ceiling *(Google contract, measured at O-G3)*; the
/// same cap bounds an `alt=media` download written by `google__drive_export`.
pub const MAX_EXPORT_BYTES: usize = 10_000_000;
/// Request timeout for every Google call.
pub const GOOGLE_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest one admitted call may HOLD its dispatch permit.
///
/// [`GOOGLE_HTTP_TIMEOUT`] bounds one request; it does not bound a tool that
/// issues several in sequence, and the permit is held for the whole dispatch.
/// Without this deadline the family's worst-case hold was
/// `sends × GOOGLE_HTTP_TIMEOUT` — 26 × 30 s for `google__gmail_search`'s
/// metadata fan-out (`DEF-1184`), which four stalled searches could turn
/// into a ~13-minute wedge of every Gmail, Calendar AND Drive tool.
///
/// The value sits ABOVE the summed request timeouts of every tool that can
/// CREATE upstream state — `google__drive_import`, `google__gmail_draft`,
/// `google__gmail_send` and `google__calendar_event_create` issue at most two
/// requests (≤ 60 s), and `google__calendar_event_update`'s three (≤ 90 s)
/// are an idempotent PATCH — so a deadline cancellation can never orphan a
/// create: no create-shaped call can reach it without every one of its legs
/// having already stalled to the socket timeout.
pub const GOOGLE_DISPATCH_DEADLINE: Duration = Duration::from_secs(120);
/// The `state` label a hold-time refusal carries, so an agent (and the
/// capture ledger) can tell a call that RAN OUT OF TIME apart from one the
/// family was too busy to admit (`state: "busy"`). Both are the same typed
/// retryable `integration_lease_refused`; only the label differs.
pub const DISPATCH_DEADLINE_STATE: &str = "deadline_exceeded";
/// The production API origin. Tests substitute the fixture's loopback origin.
pub const GOOGLE_API_BASE: &str = "https://www.googleapis.com";
/// How many non-status Google calls one runtime admits at once. A saturated
/// family refuses the next call typed and retryable (`state: "busy"`).
pub const GOOGLE_DISPATCH_PERMITS: usize = 4;

/// The six skill corpora bundled with the family: the hub, the three Drive
/// authoring skills, and the two W4 operations skills. Projected by the RC
/// launcher (`Step::ProjectSkills`), never by this family's dispatch path.
///
/// The Codex leg writes `<worktree>/.agents/skills/<name>`; the Claude leg
/// writes `attach::claude_home(..)/skills/<name>` and is INERT until O-G7
/// (whether the pinned harness generation discovers those roots). A negative
/// O-G7 withdraws the root — never a worktree `.claude` fallback.
pub const BUNDLED_SKILLS: &[BundledSkill] = &[
    super::skills::GOOGLE_WORKSPACE_TOOLS,
    super::skills::GOOGLE_DOCS_AUTHORING,
    super::skills::GOOGLE_SLIDES_AUTHORING,
    super::skills::GOOGLE_SHEETS_AUTHORING,
    super::skills::GMAIL_OPS,
    super::skills::GOOGLE_CALENDAR_OPS,
];

/// The per-tool claim the lease must carry before capture.
///
/// One variant per (product, effect) pair the platform intersects into
/// [`super::integration::IntegrationClaims`]. Gmail has three rather than
/// two because DRAFTING and SENDING are separately consentable: a human may
/// let an agent compose mail in their name and still keep the act of sending
/// it for themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoogleClaim {
    DriveRead,
    DriveWrite,
    GmailRead,
    GmailDraft,
    GmailSend,
    CalendarRead,
    CalendarWrite,
}

impl GoogleClaim {
    /// The product name a pre-capture refusal puts in `products_required`.
    #[must_use]
    pub fn product(self) -> &'static str {
        match self {
            Self::DriveRead | Self::DriveWrite => "drive",
            Self::GmailRead | Self::GmailDraft | Self::GmailSend => "gmail",
            Self::CalendarRead | Self::CalendarWrite => "calendar",
        }
    }
}

/// The workspace-native Google family.
pub struct GoogleMcp {
    source: Arc<dyn IntegrationLeaseSource>,
    http: reqwest::Client,
    api_base: String,
    permits: Arc<Semaphore>,
    /// How long one dispatch may hold its permit ([`GOOGLE_DISPATCH_DEADLINE`]
    /// in production; a test may shorten it so a stall arm runs in
    /// milliseconds).
    dispatch_deadline: Duration,
    /// The shared budget `google__gmail_search` spends on its metadata
    /// fan-out ([`gmail::GMAIL_SEARCH_METADATA_BUDGET`] in production).
    gmail_search_budget: Duration,
}

impl GoogleMcp {
    /// The bundled corpora, reachable as an associated constant too.
    pub const BUNDLED_SKILLS: &'static [BundledSkill] = BUNDLED_SKILLS;

    #[must_use]
    pub fn new(source: Arc<dyn IntegrationLeaseSource>) -> Self {
        Self::build(source, GOOGLE_API_BASE)
    }

    /// The same family against the in-process Drive fixture. Test-only: no
    /// production constructor can point the lease bearer at another origin.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_api_base(source: Arc<dyn IntegrationLeaseSource>, api_base: &str) -> Self {
        Self::build(source, api_base)
    }

    fn build(source: Arc<dyn IntegrationLeaseSource>, api_base: &str) -> Self {
        // No silent fallback to a default client: a default client follows
        // redirects and has no timeout, which is exactly what this module
        // exists not to be. The builder fails only when the TLS backend
        // cannot initialise, which no request could survive anyway.
        let http = reqwest::Client::builder()
            .timeout(GOOGLE_HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("the bounded Google HTTP client builds (rustls, no redirects, 30 s)");
        Self {
            source,
            http,
            api_base: api_base.trim_end_matches('/').to_owned(),
            permits: Arc::new(Semaphore::new(GOOGLE_DISPATCH_PERMITS)),
            dispatch_deadline: GOOGLE_DISPATCH_DEADLINE,
            gmail_search_budget: gmail::GMAIL_SEARCH_METADATA_BUDGET,
        }
    }

    /// Test seam: shorten the two hold-time bounds so an upstream-stall arm
    /// proves them in milliseconds rather than in the production two
    /// minutes. There is no production caller — the deadlines are consts on
    /// the module, not configuration.
    #[cfg(test)]
    pub(crate) fn set_test_deadlines(&mut self, dispatch: Duration, gmail_search: Duration) {
        self.dispatch_deadline = dispatch;
        self.gmail_search_budget = gmail_search;
    }

    /// Admit one non-status call, or refuse it typed and retryable.
    ///
    /// Never waits: a queued Drive call would hold its caller's MCP request
    /// open behind someone else's 30 s upstream socket. The permit is held by
    /// the runtime from before `record_call` until the dispatch returns, so a
    /// busy refusal manufactures no capture event.
    pub fn admit(&self) -> Result<OwnedSemaphorePermit, IntegrationRefusal> {
        Arc::clone(&self.permits).try_acquire_owned().map_err(|_| {
            IntegrationRefusal::IntegrationLeaseRefused {
                retryable: true,
                state: "busy".to_owned(),
            }
        })
    }

    /// Every tool the family advertises, in the pinned order: status, the
    /// five Drive tools, the four Gmail tools, the six Calendar tools.
    #[must_use]
    pub fn definitions() -> Vec<ToolDescriptor> {
        let file_id = json!({"type":"string","minLength":1,"maxLength":256});
        let relative_path = json!({"type":"string","minLength":1,"maxLength":1024});
        let page_token = json!({"type":"string","maxLength":1024});
        let email = json!({"type":"string","format":"email","minLength":3,"maxLength":254});
        let rfc3339 = json!({"type":"string","format":"date-time","minLength":20,"maxLength":64});
        let calendar_id =
            json!({"type":"string","minLength":1,"maxLength":256,"default":"primary"});
        let event_id = json!({"type":"string","minLength":1,"maxLength":1024});
        let send_updates =
            json!({"type":"string","enum":["none","all","externalOnly"],"default":"none"});
        let recurring_scope = json!({"type":"string","enum":["instance","series"]});
        let time_point = json!({
            "type":"object",
            "properties":{
                "date_time":rfc3339,
                "time_zone":{"type":"string","minLength":1,"maxLength":64}
            },
            "required":["date_time"],
            "additionalProperties":false
        });
        vec![
            read_tool(
                "google__status",
                "Google integration status for this workspace: whether the human has \
                 connected it, which products and claims the agent may use, the current \
                 lease state, and — when something is refusing — the exact reason and the \
                 URL the human visits to fix it. Never refuses. Call it first.",
                json!({"type":"object","properties":{},"additionalProperties":false}),
            ),
            read_tool(
                "google__drive_search",
                "Drive search: find files the connected Google account can see, by full-text \
                 query and optional type, parent folder and modified-after filters. Under the \
                 `files` profile only files this app created or the human opened with it are \
                 visible.",
                json!({
                    "type":"object",
                    "properties":{
                        "query":{"type":"string","minLength":1,"maxLength":512},
                        "mime_type":{"type":"string","enum":["document","presentation","spreadsheet","folder","pdf","any"]},
                        "parent_id":file_id,
                        "modified_after":{"type":"string","format":"date-time","maxLength":64},
                        "limit":{"type":"integer","minimum":1,"maximum":50,"default":20},
                        "page_token":{"type":"string","maxLength":1024}
                    },
                    "required":["query"],
                    "additionalProperties":false
                }),
            ),
            read_tool(
                "google__drive_get",
                "Drive file metadata: name, type, owners, modified time, web link, and \
                 `can_edit` — true only when Drive grants edit AND this integration may \
                 update the file under the connection's scope profile.",
                json!({
                    "type":"object",
                    "properties":{"file_id":file_id},
                    "required":["file_id"],
                    "additionalProperties":false
                }),
            ),
            write_tool(
                "google__drive_export",
                "Drive export: download a file into this workspace at a workspace-relative \
                 path. Google Docs/Slides/Sheets convert to the requested format; other files \
                 download as-is (`original`). Writes the workspace tree, so it needs the \
                 workspace grant `integration:write`. At most 10 MB.",
                json!({
                    "type":"object",
                    "properties":{
                        "file_id":file_id,
                        "format":{"type":"string","enum":["pdf","docx","pptx","xlsx","csv","md","txt","html","original"]},
                        "dest_path":relative_path,
                        "overwrite":{"type":"boolean","default":false}
                    },
                    "required":["file_id","format","dest_path"],
                    "additionalProperties":false
                }),
            ),
            write_tool(
                "google__drive_import",
                "Drive import: upload a workspace file as a NEW Drive file, optionally \
                 converting it to a Google Doc, Slides deck or Sheet, and return its web \
                 link. At most 5 MiB. Marks the file as created by this integration.",
                json!({
                    "type":"object",
                    "properties":{
                        "path":relative_path,
                        "name":{"type":"string","minLength":1,"maxLength":512},
                        "convert_to":{"type":"string","enum":["document","presentation","spreadsheet"]},
                        "parent_id":file_id,
                        "source_mime_type":{"type":"string","maxLength":255}
                    },
                    "required":["path"],
                    "additionalProperties":false
                }),
            ),
            write_tool(
                "google__drive_update",
                "Drive update: replace the content of an existing Drive file with a workspace \
                 file. Under the `files` and `files_and_readall` profiles only files this \
                 integration created may be updated. At most 5 MiB.",
                json!({
                    "type":"object",
                    "properties":{
                        "file_id":file_id,
                        "path":relative_path,
                        "source_mime_type":{"type":"string","maxLength":255}
                    },
                    "required":["file_id","path"],
                    "additionalProperties":false
                }),
            ),
            read_tool(
                "google__gmail_search",
                "Gmail search: find messages in the connected mailbox with Gmail's own query \
                 syntax (`from:`, `to:`, `subject:`, `after:`, `has:attachment`, …) and return \
                 one header line plus a snippet per hit. Bodies are NOT read here; call \
                 `google__gmail_get` for one message's text.",
                json!({
                    "type":"object",
                    "properties":{
                        "query":{"type":"string","minLength":1,"maxLength":512},
                        "label_ids":{"type":"array","items":{"type":"string","minLength":1,"maxLength":64},"maxItems":10},
                        "limit":{"type":"integer","minimum":1,"maximum":25,"default":10},
                        "page_token":page_token
                    },
                    "required":["query"],
                    "additionalProperties":false
                }),
            ),
            read_tool(
                "google__gmail_get",
                "Gmail message: the headers, the plain-text body (HTML is stripped to text \
                 edge-side) truncated at `max_body_bytes` with `truncated`, and the \
                 attachment LIST — names, types and sizes only. Attachment bytes are never \
                 fetched. The threading headers come back so a reply can be drafted.",
                json!({
                    "type":"object",
                    "properties":{
                        "message_id":{"type":"string","minLength":1,"maxLength":256},
                        "format":{"type":"string","enum":["metadata","text"],"default":"text"},
                        "max_body_bytes":{"type":"integer","minimum":1,"maximum":262144,"default":262144}
                    },
                    "required":["message_id"],
                    "additionalProperties":false
                }),
            ),
            write_tool(
                "google__gmail_draft",
                "Gmail draft: compose a message as the connected human and leave it in their \
                 Drafts — nothing is sent. Give `reply_to_message_id` to thread it onto an \
                 existing message: a reply INHERITS that message's subject (`Re: …`), \
                 because Gmail only threads a reply whose subject matches, and the answer's \
                 `threaded` says whether it really joined the thread. Attachments come from \
                 this workspace only; the whole message is at most 5 MiB. Returns the \
                 `draft_id` that `google__gmail_send` takes.",
                json!({
                    "type":"object",
                    "properties":{
                        "to":{"type":"array","items":email,"minItems":1,"maxItems":50},
                        "cc":{"type":"array","items":email,"maxItems":50},
                        "bcc":{"type":"array","items":email,"maxItems":50},
                        "subject":{"type":"string","minLength":1,"maxLength":998},
                        "body_text":{"type":"string","maxLength":262144},
                        "body_markdown":{"type":"string","maxLength":262144},
                        "reply_to_message_id":{"type":"string","minLength":1,"maxLength":256},
                        "attachments":{"type":"array","items":relative_path,"maxItems":10}
                    },
                    "required":["to","subject"],
                    "additionalProperties":false
                }),
            ),
            destructive_write_tool(
                "google__gmail_send",
                "Gmail send: send a draft this workspace already created, by its `draft_id`. \
                 It takes NO other argument — there is no way to send a message the human \
                 could not have read in Gmail first. Sending is not undoable, so confirm the \
                 draft with the human before calling it.",
                json!({
                    "type":"object",
                    "properties":{
                        "draft_id":{"type":"string","minLength":1,"maxLength":256}
                    },
                    "required":["draft_id"],
                    "additionalProperties":false
                }),
            ),
            read_tool(
                "google__calendar_list",
                "Calendar list: the calendars the connected account can see, with each one's \
                 id, summary, access role and time zone. Use it to find the `calendar_id` the \
                 other Calendar tools take; `primary` is the human's own calendar.",
                json!({
                    "type":"object",
                    "properties":{
                        "limit":{"type":"integer","minimum":1,"maximum":50,"default":20},
                        "page_token":page_token
                    },
                    "additionalProperties":false
                }),
            ),
            read_tool(
                "google__calendar_events",
                "Calendar events in a bounded window (at most 62 days). Recurring series are \
                 expanded into instances, so each result carries `is_instance` and \
                 `recurring_event_id` — the two facts a later update or delete needs to say \
                 whether it means one occurrence or the whole series.",
                json!({
                    "type":"object",
                    "properties":{
                        "calendar_id":calendar_id,
                        "time_min":rfc3339,
                        "time_max":rfc3339,
                        "query":{"type":"string","minLength":1,"maxLength":512},
                        "limit":{"type":"integer","minimum":1,"maximum":100,"default":50},
                        "page_token":page_token
                    },
                    "required":["time_min","time_max"],
                    "additionalProperties":false
                }),
            ),
            read_tool(
                "google__calendar_freebusy",
                "Calendar free/busy for up to 20 people over at most 14 days: busy intervals \
                 only, never event titles or attendees. Call it BEFORE proposing a time — it \
                 is the cheapest read in the family and the one that stops a double booking.",
                json!({
                    "type":"object",
                    "properties":{
                        "emails":{"type":"array","items":email,"minItems":1,"maxItems":20},
                        "time_min":rfc3339,
                        "time_max":rfc3339
                    },
                    "required":["emails","time_min","time_max"],
                    "additionalProperties":false
                }),
            ),
            write_tool(
                "google__calendar_event_create",
                "Calendar event create: put a new event on a calendar, optionally with \
                 attendees and a Meet link. `send_updates` decides whether attendees are \
                 emailed — leave it `none` while you are still iterating on the time.",
                json!({
                    "type":"object",
                    "properties":{
                        "calendar_id":calendar_id,
                        "summary":{"type":"string","minLength":1,"maxLength":1024},
                        "start":time_point,
                        "end":time_point,
                        "attendees":{"type":"array","items":email,"maxItems":100},
                        "description":{"type":"string","maxLength":8192},
                        "location":{"type":"string","maxLength":1024},
                        "add_conference":{"type":"boolean","default":false},
                        "send_updates":send_updates
                    },
                    "required":["summary","start","end"],
                    "additionalProperties":false
                }),
            ),
            write_tool(
                "google__calendar_event_update",
                "Calendar event update: change fields of an existing event, and add or remove \
                 attendees by email — the tool reads the event first and merges, so it can \
                 never drop guests you did not name. A recurring event needs `scope` \
                 (`instance` or `series`); there is deliberately no default. `instance` \
                 must name ONE occurrence id from `google__calendar_events` — the series \
                 master with `instance` is refused, never widened.",
                json!({
                    "type":"object",
                    "properties":{
                        "calendar_id":calendar_id,
                        "event_id":event_id,
                        "patch":{
                            "type":"object",
                            "properties":{
                                "summary":{"type":"string","minLength":1,"maxLength":1024},
                                "start":time_point,
                                "end":time_point,
                                "description":{"type":"string","maxLength":8192},
                                "location":{"type":"string","maxLength":1024}
                            },
                            "additionalProperties":false
                        },
                        "add_attendees":{"type":"array","items":email,"maxItems":100},
                        "remove_attendees":{"type":"array","items":email,"maxItems":100},
                        "scope":recurring_scope,
                        "send_updates":send_updates
                    },
                    "required":["event_id"],
                    "additionalProperties":false
                }),
            ),
            destructive_write_tool(
                "google__calendar_event_delete",
                "Calendar event delete: remove an event. Not undoable, and other people may \
                 hold it — the tool reads the event first and echoes its `summary` back so \
                 you can confirm to the human WHAT was deleted. A recurring event needs \
                 `scope` (`instance` deletes one occurrence, `series` the whole thing). \
                 `instance` must name ONE occurrence id from `google__calendar_events`; \
                 the series master with `instance` is refused, never widened to the \
                 series.",
                json!({
                    "type":"object",
                    "properties":{
                        "calendar_id":calendar_id,
                        "event_id":event_id,
                        "scope":recurring_scope,
                        "send_updates":send_updates
                    },
                    "required":["event_id"],
                    "additionalProperties":false
                }),
            ),
        ]
    }

    /// The lease claim a tool needs before capture. `None` for
    /// `google__status` (exempt) and for names outside the family (which the
    /// dispatch arm refuses).
    #[must_use]
    pub fn required_claim(name: &str) -> Option<GoogleClaim> {
        match name {
            "google__drive_search" | "google__drive_get" | "google__drive_export" => {
                Some(GoogleClaim::DriveRead)
            }
            "google__drive_import" | "google__drive_update" => Some(GoogleClaim::DriveWrite),
            "google__gmail_search" | "google__gmail_get" => Some(GoogleClaim::GmailRead),
            "google__gmail_draft" => Some(GoogleClaim::GmailDraft),
            "google__gmail_send" => Some(GoogleClaim::GmailSend),
            "google__calendar_list" | "google__calendar_events" | "google__calendar_freebusy" => {
                Some(GoogleClaim::CalendarRead)
            }
            "google__calendar_event_create"
            | "google__calendar_event_update"
            | "google__calendar_event_delete" => Some(GoogleClaim::CalendarWrite),
            _ => None,
        }
    }

    /// Dispatch one call.
    ///
    /// `root` is the per-call canonical workspace root the runtime resolved
    /// from the bound alias; there is deliberately no root on the struct, so
    /// two aliases in one runtime can never share one. `lease` is whatever the
    /// runtime's pre-capture step resolved — `None` for `google__status`.
    pub async fn dispatch(
        &self,
        name: &str,
        arguments: Value,
        root: &Path,
        lease: Option<&IntegrationLease>,
    ) -> Result<Value> {
        if name == "google__status" {
            return Ok(self.status());
        }
        let lease = match (Self::required_claim(name), lease) {
            (Some(_), Some(lease)) => lease,
            (Some(_), None) => anyhow::bail!("google tool '{name}' was dispatched without a lease"),
            (None, _) => anyhow::bail!("unknown google tool '{name}'"),
        };
        let http = http::GoogleHttp::new(
            &self.http,
            &lease.access_token,
            self.source.as_ref(),
            &self.api_base,
        );
        // THE PERMIT HOLD IS BOUNDED HERE, not only by the per-request
        // socket timeout. The runtime holds one of `GOOGLE_DISPATCH_PERMITS`
        // across this whole call, so a tool that issues several requests in
        // sequence would otherwise hold it for `sends × GOOGLE_HTTP_TIMEOUT`
        // and four of them would wedge the family (`DEF-1184`). Elapsing is
        // the family's existing TYPED RETRYABLE refusal, with its own state
        // label so a deadline is never read as saturation.
        let dispatched = tokio::time::timeout(self.dispatch_deadline, async {
            match name {
                "google__drive_search" => drive::search(&http, &arguments, lease).await,
                "google__drive_get" => drive::get(&http, &arguments, lease).await,
                "google__drive_export" => drive::export(&http, &arguments, root, lease).await,
                "google__drive_import" => drive::import(&http, &arguments, root).await,
                "google__drive_update" => drive::update(&http, &arguments, root, lease).await,
                "google__gmail_search" => {
                    gmail::search(&http, &arguments, self.gmail_search_budget).await
                }
                "google__gmail_get" => gmail::get(&http, &arguments).await,
                "google__gmail_draft" => gmail::draft(&http, &arguments, root).await,
                "google__gmail_send" => gmail::send(&http, &arguments).await,
                "google__calendar_list" => calendar::list(&http, &arguments).await,
                "google__calendar_events" => calendar::events(&http, &arguments).await,
                "google__calendar_freebusy" => calendar::freebusy(&http, &arguments).await,
                "google__calendar_event_create" => calendar::event_create(&http, &arguments).await,
                "google__calendar_event_update" => calendar::event_update(&http, &arguments).await,
                "google__calendar_event_delete" => calendar::event_delete(&http, &arguments).await,
                other => anyhow::bail!("unknown google tool '{other}'"),
            }
        })
        .await;
        match dispatched {
            Ok(answer) => answer,
            Err(_elapsed) => Err(IntegrationRefusal::IntegrationLeaseRefused {
                retryable: true,
                state: DISPATCH_DEADLINE_STATE.to_owned(),
            }
            .into()),
        }
    }

    /// The status document — and the `want` that makes calling it useful.
    ///
    /// Asking for status is itself a signal that the agent intends to use
    /// Google, so this marks the provider wanted before rendering. An agent
    /// that polls `google__status` therefore drives its own warm-up instead of
    /// waiting for something else to ask first.
    fn status(&self) -> Value {
        self.source.want("google");
        let status = self.source.status("google");
        serde_json::to_value(status)
            .unwrap_or_else(|_| json!({"connected": false, "lease_state": "cold"}))
    }
}

// ---------------------------------------------------------------------------
// Shared argument helpers
//
// NATIVE DISPATCH NEVER ENFORCES `input_schema`: the descriptor's `minimum`,
// `maximum`, `maxItems` and `maxLength` are advertised to the harness, and the
// harness may or may not honour them. Every bound the family depends on is
// therefore re-checked HERE, in Rust, before a request is built. These live in
// the family root because both [`gmail`] and [`calendar`] need them; the Drive
// helpers they complement are `pub(super)` in [`drive`].
// ---------------------------------------------------------------------------

/// An optional integer argument inside `min..=max`, or `default` when absent.
/// A present-but-out-of-range value REFUSES; it is never clamped, because a
/// silently clamped `limit` would answer a question the agent did not ask.
pub(super) fn bounded_int(
    arguments: &Value,
    name: &str,
    min: u64,
    max: u64,
    default: u64,
) -> Result<u64> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => value
            .as_u64()
            .filter(|found| (min..=max).contains(found))
            .ok_or_else(|| anyhow::anyhow!("{name} must be an integer in {min}..={max}")),
    }
}

/// An address that may be placed in a mail header or a Calendar attendee
/// list.
///
/// The load-bearing refusals are the CONTROL BYTES: `gmail.rs` writes these
/// verbatim into RFC 822 header lines, so a `\r\n` in an address would let an
/// argument inject headers — a `Bcc:` the human never saw — into a message
/// sent with their authority. Angle brackets, commas and semicolons are
/// refused for the same reason: one argument is one address.
pub(super) fn validate_email(value: &str) -> Result<&str> {
    let refuse = || anyhow::anyhow!("'{value}' is not a single plain email address");
    if value.len() < 3 || value.len() > 254 {
        return Err(refuse());
    }
    if value
        .bytes()
        .any(|b| b.is_ascii_control() || b" <>,;\"\\".contains(&b))
    {
        return Err(refuse());
    }
    let (local, domain) = value.split_once('@').ok_or_else(refuse)?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(refuse());
    }
    Ok(value)
}

/// A required or optional array of addresses, each validated, bounded by
/// `max`. An over-long list is the typed `too_many_items{argument,max}` so
/// the agent is told which argument to shorten.
pub(super) fn email_list(arguments: &Value, name: &str, max: u32) -> Result<Vec<String>> {
    let Some(value) = arguments.get(name) else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("argument '{name}' must be an array of email addresses"))?;
    if items.len() > max as usize {
        return Err(IntegrationRefusal::TooManyItems {
            argument: name.to_owned(),
            max,
        }
        .into());
    }
    items
        .iter()
        .map(|item| {
            let text = item
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("every '{name}' entry must be a string"))?;
            validate_email(text).map(str::to_owned)
        })
        .collect()
}

/// Text that lands in a single RFC 822 header line, or in a JSON body Google
/// echoes into one: bounded, and with no control byte that could end the line
/// early. (`bytes`, not chars: a header line's limit is octets.)
///
/// This is the HEADER-LINE rule, and `char::is_control` refuses `\n` with it,
/// so it belongs only on values that really are one line: a Gmail `subject`,
/// a Calendar `summary`, `location`, `time_zone` or `q`. A free-text body
/// field takes [`validate_body_text`] instead — see `DEF-1186`.
pub(super) fn validate_header_text<'a>(value: &'a str, name: &str, max: usize) -> Result<&'a str> {
    if value.is_empty() || value.len() > max {
        anyhow::bail!("{name} must be 1..={max} bytes");
    }
    if value.chars().any(char::is_control) {
        anyhow::bail!("{name} must not contain control characters");
    }
    Ok(value)
}

/// Free text that lands in a JSON body field the upstream renders as a
/// multi-line block — today a Calendar event's `description`. It is NOT a
/// header line: `serde_json` escapes every byte it writes, so a newline here
/// is ordinary content and cannot end a line early the way it could in a
/// `subject`. Refusing it was `DEF-1186` — an agenda is normally several
/// paragraphs, and both the published corpus bound and the tool's own arg
/// schema (`{"type":"string","maxLength":8192}`) promise a byte cap and
/// nothing more.
///
/// So this refuses exactly two things: the byte cap (`bytes`, not chars,
/// matching the advertised `maxLength`) and the control bytes that are never
/// legitimate prose — everything outside `\n`, `\r` and `\t`. Empty is
/// ADMITTED: the published bound is `≤ max` with no minimum, and sending
/// `""` is how a patch clears a description it no longer wants.
pub(super) fn validate_body_text<'a>(value: &'a str, name: &str, max: usize) -> Result<&'a str> {
    if value.len() > max {
        anyhow::bail!("{name} must be at most {max} bytes");
    }
    if value
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        anyhow::bail!(
            "{name} must not contain control characters other than newline, \
             carriage return or tab"
        );
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::super::integration::testing::FakeLeaseSource;
    use super::super::integration::{IntegrationLeaseSource, IntegrationRefusal, LeaseState};
    use super::super::registry::EffectClass;
    use super::*;
    use std::sync::atomic::Ordering;

    fn family() -> (GoogleMcp, Arc<FakeLeaseSource>) {
        let source = FakeLeaseSource::new();
        (
            GoogleMcp::new(Arc::clone(&source) as Arc<dyn IntegrationLeaseSource>),
            source,
        )
    }

    fn scratch_root() -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("google-mod-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        root.canonicalize().unwrap()
    }

    /// SABOTAGE-MARKER: google_family_is_status_plus_fifteen_tools_with_pinned_effects
    ///
    /// The family is `google__status` plus exactly fifteen tools — five
    /// Drive, four Gmail, six Calendar — in this order, with pinned effects.
    /// The list IS the assertion: a seventeenth tool, or a tool whose effect
    /// moved, cannot appear without this literal moving in the same commit.
    ///
    /// Also pins the contract every descriptor shares: a closed argument
    /// object, a `maximum` on every list read's `limit`, a description that
    /// begins with its product noun, and a claim mapping for every
    /// non-status name.
    ///
    /// Arms: add a seventeenth descriptor ⇒ red; drop a `required_claim`
    /// arm ⇒ the claim-mapping assertion reds.
    #[test]
    fn google_family_is_status_plus_fifteen_tools_with_pinned_effects() {
        let definitions = GoogleMcp::definitions();
        let resolved = definitions
            .iter()
            .map(|d| {
                (
                    d.name.as_str(),
                    d.annotation_effect().unwrap_or(EffectClass::Read),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            resolved,
            vec![
                ("google__status", EffectClass::Read),
                ("google__drive_search", EffectClass::Read),
                ("google__drive_get", EffectClass::Read),
                ("google__drive_export", EffectClass::Write),
                ("google__drive_import", EffectClass::Write),
                ("google__drive_update", EffectClass::Write),
                ("google__gmail_search", EffectClass::Read),
                ("google__gmail_get", EffectClass::Read),
                ("google__gmail_draft", EffectClass::Write),
                // Write via `destructiveHint`, not via `readOnlyHint:false`
                // alone — `authorize_builtin` still reaches the
                // `integration:write` arm for it.
                ("google__gmail_send", EffectClass::Write),
                ("google__calendar_list", EffectClass::Read),
                ("google__calendar_events", EffectClass::Read),
                ("google__calendar_freebusy", EffectClass::Read),
                ("google__calendar_event_create", EffectClass::Write),
                ("google__calendar_event_update", EffectClass::Write),
                ("google__calendar_event_delete", EffectClass::Write),
            ]
        );
        for descriptor in &definitions {
            assert_eq!(
                descriptor.input_schema["additionalProperties"], false,
                "{} must refuse unknown arguments",
                descriptor.name
            );
            if let Some(limit) = descriptor.input_schema["properties"].get("limit") {
                assert!(
                    limit.get("maximum").is_some(),
                    "{}: every list read bounds its limit",
                    descriptor.name
                );
            }
            let description = descriptor.description.as_deref().unwrap_or_default();
            let noun = match descriptor.name.as_str() {
                "google__status" => "Google",
                name if name.starts_with("google__drive_") => "Drive",
                name if name.starts_with("google__gmail_") => "Gmail",
                name if name.starts_with("google__calendar_") => "Calendar",
                other => panic!("{other} is outside the family's four product nouns"),
            };
            assert!(
                description.starts_with(noun),
                "{}: descriptions begin with their product noun: {description}",
                descriptor.name
            );
            // Every non-status tool carries a claim; a tool that appeared
            // without one would pass the pre-capture gate unchecked.
            assert_eq!(
                GoogleMcp::required_claim(&descriptor.name).is_some(),
                descriptor.name != "google__status",
                "{} claim mapping",
                descriptor.name
            );
            // And the claim it carries names its own product, so a
            // pre-capture `products_required` can never send the human to
            // connect the wrong thing.
            if let Some(claim) = GoogleMcp::required_claim(&descriptor.name) {
                assert!(
                    descriptor
                        .name
                        .starts_with(&format!("google__{}_", claim.product())),
                    "{} claims {:?}, whose product is {}",
                    descriptor.name,
                    claim,
                    claim.product()
                );
            }
        }
        assert_eq!(
            GoogleMcp::required_claim("google__drive_export"),
            Some(GoogleClaim::DriveRead),
            "export READS Drive; its write is to the workspace, gated by integration:write"
        );
        assert_eq!(
            GoogleMcp::required_claim("google__drive_import"),
            Some(GoogleClaim::DriveWrite)
        );
        assert_eq!(
            GoogleMcp::required_claim("google__gmail_draft"),
            Some(GoogleClaim::GmailDraft),
            "drafting and sending are separately consentable"
        );
        assert_eq!(
            GoogleMcp::required_claim("google__gmail_send"),
            Some(GoogleClaim::GmailSend)
        );
    }

    /// SABOTAGE-MARKER: gmail_send_schema_is_draft_id_only
    ///
    /// The draft-first law, expressed in the schema: `google__gmail_send`
    /// takes `draft_id` and NOTHING else, so there is no shape of arguments
    /// that sends a message the human could not have read in Gmail first.
    ///
    /// Arm: add a `to` property to the send schema ⇒ red here AND in
    /// `google_tool_schema_digests_pinned`.
    #[test]
    fn gmail_send_schema_is_draft_id_only() {
        let send = GoogleMcp::definitions()
            .into_iter()
            .find(|d| d.name == "google__gmail_send")
            .expect("gmail_send is advertised");
        let properties = send.input_schema["properties"]
            .as_object()
            .expect("an object schema");
        assert_eq!(
            properties.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["draft_id"],
            "gmail_send takes exactly one argument: {:?}",
            properties.keys().collect::<Vec<_>>()
        );
        assert_eq!(send.input_schema["required"], json!(["draft_id"]));
        assert_eq!(send.input_schema["additionalProperties"], json!(false));
    }

    /// SABOTAGE-MARKER: gmail_send_and_calendar_delete_carry_destructive_hint
    ///
    /// Exactly two tools in the family are not undoable by re-running them:
    /// sending mail into someone's inbox and deleting an event other people
    /// hold. Those two carry `destructiveHint:true`; every other Write
    /// carries `false`, and every Read carries `readOnlyHint:true`.
    ///
    /// Arm: build `google__gmail_send` with `write_tool` ⇒ red.
    #[test]
    fn gmail_send_and_calendar_delete_carry_destructive_hint() {
        let destructive = ["google__gmail_send", "google__calendar_event_delete"];
        for descriptor in GoogleMcp::definitions() {
            let annotations = descriptor
                .annotations
                .as_ref()
                .expect("every native descriptor is annotated");
            let hint = annotations
                .get("destructiveHint")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            assert_eq!(
                hint,
                destructive.contains(&descriptor.name.as_str()),
                "{} destructiveHint",
                descriptor.name
            );
            if descriptor.annotation_effect().is_none() {
                assert_eq!(
                    annotations.get("readOnlyHint"),
                    Some(&json!(true)),
                    "{} is a Read",
                    descriptor.name
                );
            }
        }
    }

    /// SABOTAGE-MARKER: google_tool_schema_digests_pinned
    ///
    /// The sixteen (schema, annotation) digest pairs. A reviewed contract
    /// change moves these literals in the same commit; an accidental one
    /// reds here. Three annotation digests exist — Read, Write, and the
    /// destructive Write — so a tool cannot slide between the shapes.
    ///
    /// Arm (= `gmail_send_schema_is_draft_id_only`): add a `to` property to
    /// the `google__gmail_send` schema ⇒ red.
    #[test]
    fn google_tool_schema_digests_pinned() {
        let digests = GoogleMcp::definitions()
            .iter()
            .map(|d| {
                (
                    d.name.clone(),
                    d.schema_digest().unwrap(),
                    d.annotation_digest().unwrap().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let expected: [(&str, &str, &str); 16] = PINNED_DIGESTS;
        let rendered = digests
            .iter()
            .map(|(n, s, a)| format!("(\"{n}\", \"{s}\", \"{a}\"),"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            digests
                .iter()
                .map(|(n, s, a)| (n.as_str(), s.as_str(), a.as_str()))
                .collect::<Vec<_>>(),
            expected.to_vec(),
            "google descriptor digests drifted; if the change is reviewed, pin:\n{rendered}"
        );
        let shapes = digests
            .iter()
            .map(|(_, _, a)| a.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            shapes.len(),
            3,
            "exactly three annotation shapes: Read, Write, destructive Write"
        );
    }

    const READ_ANNOTATION: &str =
        "8803fb4b4971327e527bfc007f694c25d5553baffc4acd00784c86ae97dfd056";
    const WRITE_ANNOTATION: &str =
        "963db71338b52b0d231085705659a299fa0283f434df69cb18193960a4dfd4d4";
    /// The third shape: `{"readOnlyHint":false,"destructiveHint":true}`.
    const DESTRUCTIVE_ANNOTATION: &str =
        "d1b84d42d82a80d600c4bb21918330d5d6716ef4ce0985c57562cbb15ded04d8";
    const PINNED_DIGESTS: [(&str, &str, &str); 16] = [
        (
            "google__status",
            "9864334491f500de7a98dc8ab6beb4a7321d383cd0d8c10850e13a6b23280f7b",
            READ_ANNOTATION,
        ),
        (
            "google__drive_search",
            "77887a2b090e5fdf334dc3530f27d4a6448425fb05ef02b5b2bc28a397cd80e0",
            READ_ANNOTATION,
        ),
        (
            "google__drive_get",
            "bc547fa74a3c6728e79934bd48725b778a1131fbf5747054e90fc482750d36c3",
            READ_ANNOTATION,
        ),
        (
            "google__drive_export",
            "2a83e5f6ac7959e1766a2f3cd97549977baf57b97fe1340cb6f200203c161993",
            WRITE_ANNOTATION,
        ),
        (
            "google__drive_import",
            "8045eeb1c8e93d12ae7e4114b1e4c995923f377d002813fde741f2c176ed2b64",
            WRITE_ANNOTATION,
        ),
        (
            "google__drive_update",
            "a2919bb3bd32361b4740e6cc64aaa974a2abafd66c4962bff31287dd710a2ffc",
            WRITE_ANNOTATION,
        ),
        (
            "google__gmail_search",
            "2d09034beb12ea500c09ed8c2f73b2920166c8e5c69d479a44a1affb51d02755",
            READ_ANNOTATION,
        ),
        (
            "google__gmail_get",
            "bf971762f60ecc322d29a767b053519f4ca0e8dca51b32240946ae78bf547052",
            READ_ANNOTATION,
        ),
        (
            "google__gmail_draft",
            "81173837ef360cd672f88b79550832a9e7a8f77b09346040f828d3fa38ed8658",
            WRITE_ANNOTATION,
        ),
        (
            "google__gmail_send",
            "8b345a71842431de5c5c4d608defa107fe6ba64ef4cfc39e04154182c5bbfcf1",
            DESTRUCTIVE_ANNOTATION,
        ),
        (
            "google__calendar_list",
            "4ddddcc9d3304f874103798883605ef0bdb8a9393166a3e38efa9cbfd9e0e1d9",
            READ_ANNOTATION,
        ),
        (
            "google__calendar_events",
            "27205c9e6d372a3e2f95f6978bf62b13668d979f96006d9fad11798fd90a42cd",
            READ_ANNOTATION,
        ),
        (
            "google__calendar_freebusy",
            "f1e41385e7c7133b419711ee547441475db92d0a54787de35d3403c2e3c4a52b",
            READ_ANNOTATION,
        ),
        (
            "google__calendar_event_create",
            "9962240a13f87e2fb8c5a0fd2d9819bad15c1b8e962a33db792eb2a1bd703f1a",
            WRITE_ANNOTATION,
        ),
        (
            "google__calendar_event_update",
            "6d091e5083522cc6730d35c1a929425a2d684305cdb63b69e26758a6cf39d19f",
            WRITE_ANNOTATION,
        ),
        (
            "google__calendar_event_delete",
            "ec7a2ab55a113c044aa415a0fb2420092889481862d5e786c76a7c4a425f610b",
            DESTRUCTIVE_ANNOTATION,
        ),
    ];

    /// No money path is reachable from the Google family. The needles are
    /// spelled by concatenation so this file itself passes arm 6 of
    /// `scripts/rc-usage-evidence-gate.sh`, which scans it whole.
    ///
    /// Arm: add a `use` of any needle to a `google/*.rs` file ⇒ red.
    #[test]
    fn google_module_imports_no_money_paths() {
        let needles = [
            ["crate::", "proxy"].concat(),
            ["crate::", "reserved_", "capacity"].concat(),
            ["crate::", "pri", "cing"].concat(),
            ["crate::", "usage_", "fact"].concat(),
        ];
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tool_gateway/google");
        let mut scanned = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            scanned += 1;
            let text = std::fs::read_to_string(&path).unwrap();
            for needle in &needles {
                assert!(
                    !text.contains(needle.as_str()),
                    "{} reaches a money path ({needle})",
                    path.display()
                );
            }
        }
        assert!(
            scanned >= 6,
            "the scan must see the whole family: {scanned}"
        );
    }

    /// SABOTAGE-MARKER: google_status_never_refuses
    ///
    /// An absent connection is a DOCUMENT, not an error. The fixture is set to
    /// its most hostile shape — nothing connected, a refusal cached — and the
    /// tool must still answer. Re-run in W3 with the Drive family present and
    /// a live Drive fixture: status still makes no Google request.
    ///
    /// Arm: return `Err` from the `google__status` arm ⇒ red.
    #[tokio::test]
    async fn google_status_never_refuses() {
        let drive = fixture::imp::DriveFixture::start().await;
        let source = FakeLeaseSource::new();
        let google = GoogleMcp::with_api_base(
            Arc::clone(&source) as Arc<dyn IntegrationLeaseSource>,
            &drive.base,
        );
        source.status_is_absent.store(true, Ordering::SeqCst);
        source.put(
            "google",
            LeaseState::Refused(
                IntegrationRefusal::IntegrationAgentAccessOff {
                    connect_url: "http://rc.test/user".to_owned(),
                },
                0,
            ),
        );

        let answered = google
            .dispatch("google__status", json!({}), &scratch_root(), None)
            .await
            .expect("google__status must never refuse");

        assert_eq!(answered["connected"], false);
        assert_eq!(answered["lease_state"], "refused");
        assert_eq!(
            answered["refusal"]["code"], "integration_agent_access_off",
            "the document must name the reason the human can act on: {answered}"
        );
        assert_eq!(answered["connect_url"], "http://rc.test/user");
        assert!(
            drive.requests().is_empty(),
            "status never calls Google: {:?}",
            drive.requests()
        );
    }

    /// Calling status is itself an intent signal, so it warms the provider.
    #[tokio::test]
    async fn google_status_marks_the_provider_wanted() {
        let (google, source) = family();
        assert!(source.wanted_providers().is_empty());
        google
            .dispatch("google__status", json!({}), &scratch_root(), None)
            .await
            .expect("status");
        assert!(source.wanted_providers().contains("google"));
        assert_eq!(
            source.refresh_calls.load(Ordering::SeqCst),
            0,
            "but it must still not mint on the dispatch path"
        );
    }

    /// An unknown name in the family refuses rather than silently answering.
    #[tokio::test]
    async fn unknown_google_tools_refuse() {
        let (google, _source) = family();
        let lease = super::super::integration::testing::lease("u", u64::MAX);
        assert!(google
            .dispatch(
                "google__drive_read",
                json!({}),
                &scratch_root(),
                Some(&lease)
            )
            .await
            .is_err());
    }
}
