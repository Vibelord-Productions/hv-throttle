---
name: google-workspace-tools
description: Use the connected human's Google Workspace — Drive, Gmail and Calendar — through Throttle's governed google__* tools. Use when a task needs a Drive search or export, a Docs/Slides/Sheets import, a mail search or draft, a calendar window or a meeting — and whenever a google__* tool refuses.
---

# Google Workspace tools (hub)

These tools act with a HUMAN's Google authority, leased to this workspace for
minutes at a time. Every call is captured with the human as the actor and the
lease as the grant. Treat them like the human's own hands: never paste a
token, never work around a refusal, never retry a write you cannot see the
result of.

## The three-call disclosure ritual

Run it once per session, before the first Google task.

1. `tools_describe` with exactly these sixteen canonical names, verbatim (the
   call answers for all of them or refuses as a whole):

   ```
   throttle/google__status
   throttle/google__drive_search
   throttle/google__drive_get
   throttle/google__drive_export
   throttle/google__drive_import
   throttle/google__drive_update
   throttle/google__gmail_search
   throttle/google__gmail_get
   throttle/google__gmail_draft
   throttle/google__gmail_send
   throttle/google__calendar_list
   throttle/google__calendar_events
   throttle/google__calendar_freebusy
   throttle/google__calendar_event_create
   throttle/google__calendar_event_update
   throttle/google__calendar_event_delete
   ```

2. If step 1 answers "unavailable in this view" (this workspace is unbound,
   or the host composes no Google family), call
   `tools_invoke throttle/google__status` with `{}` and act on what it says.
3. Only then call the tool the task needs, using a name step 1 described.

## `google__status` first

`google__status` never refuses. Read, in order:

- `connected` — false means the human has not connected Google; send them to
  `connect_url` (the connected-accounts panel, `/user#connected-accounts`).
- `lease_state` — `cached`/`refreshing` = ready; `warming` or `cold` = wait
  two seconds and retry once; `refused` = read `refusal`.
- `claims` — which products (drive, gmail, calendar) and which of
  read/draft/send/write the human allowed.
- `refusal.code` — map it with the table below.
- `connect_url` — the page the human visits to fix any of it. Always take it
  from `google__status`; never guess a host.

## The composition law

Author locally, import once, link back.

1. Write the artifact in the workspace (`reports/weekly.md`, a `.pptx`, a
   `.csv`) with your ordinary file tools.
2. `google__drive_import` it ONCE, converting when a Google-native file is
   wanted. Keep the returned `file_id` and `web_view_link`.
3. Hand the human the `web_view_link`. To revise, edit the local file and
   `google__drive_update` the same `file_id`; do not import a second copy.

## The effect ladder

| Rung | Tools | Needs |
| --- | --- | --- |
| Explain | `google__status` | nothing — always answers |
| Read | `google__drive_search`, `google__drive_get`, `google__gmail_search`, `google__gmail_get`, `google__calendar_list`, `google__calendar_events`, `google__calendar_freebusy` | a cached lease with that product's read claim |
| Write the workspace | `google__drive_export` | Drive read claim AND the workspace grant `integration:write` |
| Write Google | `google__drive_import`, `google__drive_update`, `google__gmail_draft`, `google__calendar_event_create`, `google__calendar_event_update` | that product's write (or draft) claim AND `integration:write` |
| Send / Destroy | `google__gmail_send`, `google__calendar_event_delete` | the send / calendar-write claim AND `integration:write` — and a human who said yes |

The top rung is not undoable. `google__gmail_send` takes a `draft_id` and
nothing else: always `google__gmail_draft` first, show the human the draft,
send only when they say so. `google__calendar_event_delete` echoes the
event's `summary` back — quote it to the human before you call it, not after.

A write that returns an error may still have landed upstream: check with a
read (`google__drive_get`, `google__gmail_search`, `google__calendar_events`)
before trying again.

## The Drive visibility matrix

The human's organization chooses one Drive scope profile.

| Profile | search / get / export see | update may change |
| --- | --- | --- |
| `files` | only files this integration created, or the human opened with it | only files this integration created |
| `files_and_readall` | every file the account can read | only files this integration created |
| `files_and_full` | every file the account can read | every file the account can edit |

Under `files`, a pre-existing Doc is invisible. `google__drive_search`
returns only the files you can see, so an empty list is a truthful answer,
not an error. Naming an invisible `file_id` to `google__drive_get`,
`google__drive_export` or `google__drive_update` refuses
`integration_drive_scope_insufficient{profile}` instead of pretending the file
does not exist. `google__drive_get` reports `can_edit` already folded with the
profile, so trust it over Drive's own sharing UI.

## Refusal → human action

| Refusal code | What to do |
| --- | --- |
| `integration_unavailable` | This host composes no integration source. Tell the operator; nothing to retry. |
| `integration_not_connected` | Ask the human to connect Google at `connect_url`. |
| `integration_agent_access_off` | Ask the human to turn on agent access at `connect_url`. |
| `integration_product_not_connected{products_required}` | Ask the human to connect or enable the named product (drive, gmail or calendar) at `connect_url`. If they say it is already enabled, the connection's granted scopes fall short of that product's current set — ask them to RECONNECT at the same place. |
| `integration_write_disabled{by}` | `by: user` — the human's own toggle is off; ask them to turn it on at `connect_url`. `by: org`/`team` — an admin's policy; flipping the human's toggle cannot help, so tell the human which admin owns it. `by: unknown` — the platform did not say; send the human to `connect_url`, which shows whose setting it is. Gmail-send and Calendar-write always render `unknown` today: the lease carries provenance for the Drive toggle only. |
| `integration_disabled_by_policy{by}` | An org or team policy forbids it; tell the human, do not retry. |
| `integration_revoked{revoked_by}` | The connection was revoked; the human reconnects at `connect_url`. |
| `integration_reconnect_required` | Google needs fresh consent; the human reconnects at `connect_url`. |
| `integration_session_expired` | Run `throttle-rc login`. |
| `integration_unauthenticated` / `integration_machine_not_enrolled` | Run `throttle-rc login` on this machine. |
| `integration_lease_refused{retryable,state}` | Retry once after `google__status`; then tell the operator. |
| `integration_drive_scope_insufficient{profile}` | Ask an admin to widen the Drive scope profile, or open the file via Drive first. |
| `payload_too_large{max_bytes}` | Shrink it (compress images, split the data, drop an attachment) below `max_bytes`. |
| `window_too_wide{argument,max_days}` | Narrow the named argument so the window is at most `max_days`, and walk the range in several calls. |
| `too_many_items{argument,max}` | Shorten the named list to `max` entries and ask again in batches. |
| `recurring_scope_required{event_id}` | The event recurs. Ask the human whether they mean this occurrence or the whole series, then pass `scope: "instance"` (with an occurrence `event_id`, never the series master) or `scope: "series"`. Never guess. |
| `upstream_rate_limited{retry_after_secs}` | Google is rate limiting; wait `retry_after_secs`, then retry once. |
| `path_outside_workspace` | Use a workspace-relative path with no `..` and no symlink out. |
| `export_format_unavailable{mime_type,format}` | Pick a format the file's `mime_type` supports (see the authoring skills). |
| `conversion_unsupported{source_mime_type,convert_to,supported}` | Convert from one of the `supported` source types, or import without `convert_to`. |
| "workspace lacks operator grant `integration:write`" | The operator runs `throttle-rc tools grant <alias> integration:write`; you cannot. |

## Hard rules

- Never paste, log, or ask for a Google token. The lease never reaches you.
- Never widen your own authority: no retry loop, no alternate tool, no
  browser automation to get past a refusal.
- One import per artifact; updates go to the same `file_id`.
- Draft before you send; read an event before you change or delete it.
- Name the file, link, draft or event you touched in your final message to
  the human.

## Related skills

- `gmail-ops` — searching, reading, drafting and sending mail.
- `google-calendar-ops` — windows, free/busy, events and recurrence.
- `google-docs-authoring` — Markdown/DOCX/HTML to Google Docs.
- `google-slides-authoring` — PPTX to Google Slides.
- `google-sheets-authoring` — CSV/XLSX to Google Sheets.
- References: [`references/tool-contracts.md`](references/tool-contracts.md).
