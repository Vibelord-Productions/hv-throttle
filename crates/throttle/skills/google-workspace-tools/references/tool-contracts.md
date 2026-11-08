# Google tool contracts (all sixteen)

Arguments are closed objects (`additionalProperties: false`). Paths are
workspace-relative; `..`, absolute paths and symlinks out of the workspace
refuse `path_outside_workspace`. Every bound here is re-checked in Rust
before a request is built, because native dispatch does not enforce the
schema a harness was shown.

## `google__status` — Read, never refuses

`{}` → `{connected, external_email?, products, claims, lease_state,
lease_expires_at?, connect_url, refusal?, self_document}`.

## Drive

### `google__drive_search` — Read, `drive_read`

`{query (1..512, required), mime_type? ∈ [document, presentation, spreadsheet,
folder, pdf, any], parent_id?, modified_after? (RFC 3339), limit 1..50 = 20,
page_token?}` → `{files: [{file_id, name, mime_type, modified_time,
web_view_link, owners, throttle_created, can_edit}], next_page_token,
scope_profile}`. Under `files` the list holds only visible files; an empty
list is an answer, never `integration_drive_scope_insufficient`.

### `google__drive_get` — Read, `drive_read`

`{file_id}` → one file as above. `can_edit` is true only when Drive grants
edit AND (the file was created by this integration OR the profile is
`files_and_full`).

### `google__drive_export` — Write (the workspace), `drive_read` + `integration:write`

`{file_id, format ∈ [pdf, docx, pptx, xlsx, csv, md, txt, html, original],
dest_path, overwrite = false}` → `{file_id, name, source_mime_type, format,
dest_path, bytes, sha256}`.

| Source | Formats |
| --- | --- |
| Google Doc | pdf, docx, md, txt, html |
| Google Slides | pdf, pptx, txt |
| Google Sheet | pdf, xlsx, csv (first sheet) |
| Any other file | `original` (or its own format) |

`original` on a Google-native file, or a format outside its row, refuses
`export_format_unavailable{mime_type,format}`. At most 10 MB; the file is
written to a temporary name and renamed into place, so a failed export never
leaves a partial file.

### `google__drive_import` — Write, `drive_write` + `integration:write`

`{path, name?, convert_to? ∈ [document, presentation, spreadsheet],
parent_id?, source_mime_type?}` → `{file_id, name, mime_type, web_view_link,
throttle_created, bytes}`. At most 5 MiB.

| `convert_to` | Accepted sources |
| --- | --- |
| `document` | `.docx`, `.md` (text/markdown), `.html` (text/html) |
| `presentation` | `.pptx` |
| `spreadsheet` | `.xlsx`, `.csv` (text/csv) |

The source MIME type is taken from the extension unless `source_mime_type`
names it.

### `google__drive_update` — Write, `drive_write` + `integration:write`

`{file_id, path, source_mime_type?}` → as import. Replaces the content of an
existing file. Under `files` and `files_and_readall` only files this
integration created may be updated
(`integration_drive_scope_insufficient{profile}` otherwise). At most 5 MiB.

## Gmail

### `google__gmail_search` — Read, `gmail_read`

`{query (1..512, required), label_ids? (≤ 10, each ≤ 64), limit 1..25 = 10,
page_token?}` → `{messages: [{message_id, thread_id, from, to, subject, date,
snippet, label_ids}], next_page_token}`. Gmail's own query syntax. One
metadata read happens per returned hit, so `limit` is the call's real cost —
and those reads share ONE 30-second budget. A slow upstream therefore
refuses `integration_lease_refused{retryable:true, state:"deadline_exceeded"}`
rather than holding the family open; narrow the query or lower `limit` and
retry.

### `google__gmail_get` — Read, `gmail_read`

`{message_id (required), format ∈ [metadata, text] = text,
max_body_bytes 1..262144 = 262144}` → `{message_id, thread_id, snippet,
label_ids, headers, attachments, body?, truncated?, body_from_html?}`.

`text/plain` is preferred; an HTML-only message is stripped to text
edge-side. The body is cut at `max_body_bytes` on a character boundary with
`truncated: true`. `attachments` is `[{attachment_id, filename, mime_type,
size}]` — a LIST. **Attachment bytes are never fetched; no tool downloads
them.** `headers` carries `Message-ID`, `References` and `In-Reply-To` for
threading.

### `google__gmail_draft` — Write, `gmail_draft` + `integration:write`

`{to (1..50, required), cc? (≤ 50), bcc? (≤ 50), subject (1..998, required),
body_text? | body_markdown? (exactly one, ≤ 256 KiB), reply_to_message_id?,
attachments? (≤ 10 workspace paths)}` → `{draft_id, message_id, thread_id,
to, subject, bytes}`. The built message is never returned. Attachments are
read one at a time against the running 5 MiB total, so an over-size list
refuses `payload_too_large{max_bytes}` without reading the rest of it.

`From` is never set — Gmail fills it. With `reply_to_message_id` the tool
reads the original's `Message-ID`, `References` and `Subject` first, then
sets `In-Reply-To` and `References`, joins the original thread, and prefixes
`Re: ` if the subject lacks it. The TOTAL RFC 822 message (body plus
base64-encoded attachments) is at most 5 MiB; over it the tool refuses
`payload_too_large{max_bytes: 5242880}` before any request.

### `google__gmail_send` — Write, destructive, `gmail_send` + `integration:write`

`{draft_id}` — the only property, and required — → `{message_id, thread_id,
label_ids}`. Draft first, always. The draft-only law is enforced at this
gateway; Google's `gmail.compose` scope would also permit a direct
`drafts.send` from another client (`DEF-730`, accepted residual).

## Calendar

### `google__calendar_list` — Read, `calendar_read`

`{limit 1..50 = 20, page_token?}` → `{calendars: [{calendar_id, summary,
primary, access_role, time_zone}], next_page_token}`.

### `google__calendar_events` — Read, `calendar_read`

`{calendar_id? = primary, time_min (required), time_max (required), query?,
limit 1..100 = 50, page_token?}` → `{calendar_id, events: [{event_id,
summary, start, end, attendees, html_link, status, is_instance,
recurring_event_id}], next_page_token}`.

Window ≤ **62 days**, else `window_too_wide{argument: "time_max",
max_days: 62}` before any request. Always `singleEvents=true&
orderBy=startTime`, so a series arrives as dated instances.

### `google__calendar_freebusy` — Read, `calendar_read`

`{emails (1..20, required), time_min, time_max}` → `{calendars: {<email>:
{busy: [{start, end}], errors?}}}`. Over 20 addresses:
`too_many_items{argument: "emails", max: 20}`. Window ≤ **14 days**, else
`window_too_wide{max_days: 14}`. Busy intervals only — no titles, no
attendees.

### `google__calendar_event_create` — Write, `calendar_write` + `integration:write`

`{calendar_id?, summary (1..1024, required), start (required), end
(required), attendees? (≤ 100), description? (≤ 8192), location? (≤ 1024),
add_conference = false, send_updates ∈ [none, all, externalOnly] = none}` →
`{event_id, html_link, status, start, end, attendees, conference_uri?}`.

`start`/`end` are `{date_time (RFC 3339), time_zone? (≤ 64)}`. The request
always carries `conferenceDataVersion=1`; `add_conference: true` sends
`conferenceData.createRequest{requestId, conferenceSolutionKey}`.

`description` is free text — multi-line, may be blank, bounded only by the
8192 bytes and the control bytes that are never prose. `summary`, `location`
and `time_zone` are single lines and refuse every control byte.

### `google__calendar_event_update` — Write, `calendar_write` + `integration:write`

`{calendar_id?, event_id (required), patch? {summary?, start?, end?,
description?, location?}, add_attendees? (≤ 100), remove_attendees? (≤ 100),
scope? ∈ [instance, series], send_updates = none}` — at least one of
`patch` / `add_attendees` / `remove_attendees`.

Fetch-then-merge: the event is read first; attendees become
`existing ∪ add − remove` (case-insensitive on the address) and the caller's
array is never sent; only the named fields reach the PATCH body.

### `google__calendar_event_delete` — Write, destructive, `calendar_write` + `integration:write`

`{calendar_id?, event_id (required), scope?, send_updates = none}` →
`{deleted: true, event_id, summary}`. The event is read first so the result
can echo its `summary`.

### The recurrence rule (update and delete alike)

An event carrying `recurringEventId` is an INSTANCE; one carrying
`recurrence` is the series MASTER. Either one, named without `scope`,
refuses `recurring_scope_required{event_id}` and writes nothing.
`scope: "series"` on an instance retargets the write to
`recurring_event_id`. The MASTER named with `scope: "instance"` refuses the
same way rather than widening: the master id *is* the series, so writing it
would delete or rewrite every occurrence. Name an occurrence `event_id`
from `google__calendar_events`.

## Not in this release

Folder creation, sharing and permissions, comments, element-level
Docs/Slides/Sheets APIs, resumable uploads, mail attachment downloads, label
management, calendar creation or sharing, and every Linear tool.

## Truth label

Every shape above is proven against an in-process fixture. No request from
this code has reached `googleapis.com`; the family is inert in the deployed
daemon until operator gates O-G4 and O-G5.
