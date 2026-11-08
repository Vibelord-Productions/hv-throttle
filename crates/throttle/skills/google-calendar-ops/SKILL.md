---
name: google-calendar-ops
description: Read calendars, check free/busy, and create, change or delete events as the connected human through Throttle's google__calendar_* tools. Use when a task needs to find a time, look at a window of events, book a meeting, move one, or cancel one.
---

# Google Calendar operations

You are writing to calendars **other people also hold**. An event you create
appears in their day; an event you delete disappears from it. Read
[`google-workspace-tools`](../google-workspace-tools/SKILL.md) first; this
skill is the Calendar half of it.

## Find the time before you book it

`google__calendar_freebusy` is the cheapest read in the family and the one
that stops a double booking. Call it first, always.

```json
{"emails": ["a@example.com", "b@example.com"],
 "time_min": "2026-10-05T00:00:00Z", "time_max": "2026-10-09T00:00:00Z"}
```

- At most **20 emails**, at most a **14-day** window.
- It returns busy INTERVALS only — never titles, never attendees. That is
  why it is safe to ask about colleagues.
- An `errors` entry for someone means their calendar could not be read (not
  shared, or not in the organization). Say so; do not treat silence as free.
- The tool will not let you mistake silence for freedom: an address Google
  answered nothing for renders `"busy": null` with
  `errors: [{"reason": "missing_in_response"}]`, and an entry carrying any
  `errors` renders `"busy": null` too — even when Google sent an empty
  `busy` list alongside the error, because the error is the authoritative
  half. **`null` means unknown; only `[]` means free.**

## Windows are bounded

| Tool | Window bound |
| --- | --- |
| `google__calendar_events` | 62 days |
| `google__calendar_freebusy` | 14 days |

A wider request refuses `window_too_wide{argument, max_days}` before any
request is made. Walk a longer range in several calls rather than asking for
it at once — an unbounded window is an unbounded walk through someone's
whole calendar history.

## Times are RFC 3339, and time zones are explicit

`time_min` / `time_max` are RFC 3339 instants: `2026-10-05T09:00:00Z` or
`2026-10-05T11:00:00+02:00`. Both mean a moment, not a wall-clock reading.

When you WRITE an event, give both:

```json
{"date_time": "2026-10-05T09:00:00+02:00", "time_zone": "Europe/Copenhagen"}
```

`date_time` fixes the instant; `time_zone` is the IANA zone the event is
anchored to, which is what makes it survive a daylight-saving change. Ask the
human which zone the meeting is *in* if it is not obvious — do not assume UTC
and do not assume yours.

## Reading events: instances, not series

`google__calendar_events` always sends `singleEvents=true`, so a recurring
series arrives as dated occurrences. Each result carries:

- `event_id` — the id of THIS occurrence,
- `is_instance` — true when it is one occurrence of a series,
- `recurring_event_id` — the id of the series master.

Those two facts are what a later change or deletion needs. Keep them.

## Writing: `send_updates` while you iterate

`send_updates` decides whether Google emails the attendees: `none` (the
default), `all`, or `externalOnly`.

**Leave it `none` while you are still working out the time.** Every `all`
sends mail to everyone invited; three attempts at a slot is three
notifications each. Set `all` once, on the call that settles it, and tell the
human you are about to notify people.

## Attendees are merged, never replaced

`google__calendar_event_update` takes `add_attendees` and `remove_attendees`,
both lists of plain addresses. The tool reads the event first and computes
`existing ∪ add − remove` (matching case-insensitively), so it cannot drop a
guest nobody mentioned. There is deliberately **no way to send a raw
attendee array** — that is how agents uninvite people by accident.

`existing` is the row that will actually be written. Under
`scope: "series"` on an occurrence that is the SERIES MASTER, not the
occurrence you named — Google lets one occurrence carry its own guest list,
so the tool reads the master before merging. Guests who were already on the
event keep their RSVP and their optional/display fields; only genuinely new
addresses are added.

`add_conference: true` on create asks Google for a Meet link; the answer
comes back as `conference_uri`.

## Recurring events need a decision

A recurring event named without `scope` refuses
`recurring_scope_required{event_id}` — on update and on delete, whether you
named an occurrence or the series master. There is no default, on purpose.

- `scope: "instance"` — this occurrence only, and the `event_id` must BE an
  occurrence (`is_instance: true`, from `google__calendar_events`). The
  series master with `instance` refuses `recurring_scope_required` rather
  than widening to the series.
- `scope: "series"` — the whole series. Naming an occurrence with `series`
  retargets the write to `recurring_event_id`.

**Ask the human which they mean.** "Cancel Tuesday's standup" and "cancel
the standup" are different sentences and the second one is not recoverable.

## Never delete without echoing the summary

`google__calendar_event_delete` reads the event first and returns
`{deleted, event_id, summary}`. Quote the `summary` to the human **before**
you call it — "this will delete *Weekly sync* on 7 October, and notify the
two other attendees" — and quote it again afterwards. An id is not something
a human can check.

## Refusals you will see

| Code | What to do |
| --- | --- |
| `integration_not_connected` | Ask the human to connect Google at `connect_url` (`/user#connected-accounts`). |
| `integration_agent_access_off` | Ask them to turn on agent access at `connect_url`. |
| `integration_product_not_connected{products_required}` | Calendar is not enabled for this agent. Ask them to enable it at `connect_url` — or, if they say it already is, to RECONNECT there (see the scope note below). |
| `integration_write_disabled{by}` | `by: user` — their own toggle; `org`/`team` — an admin's ceiling; `unknown` — the platform did not say. Calendar writes render `unknown` today, because the lease carries provenance for the Drive toggle only. Send the human to `connect_url` rather than guessing. |
| `integration_revoked{revoked_by}` | The connection was revoked; the human reconnects at `connect_url`. |
| `integration_reconnect_required` | Google needs fresh consent; the human reconnects at `connect_url`. |
| `integration_session_expired` | Run `throttle-rc login`. |
| `integration_lease_refused{retryable,state}` | Retry once after `google__status`; then tell the operator. |
| `window_too_wide{argument,max_days}` | Narrow the named argument and walk the range in several calls. |
| `too_many_items{argument,max}` | Ask about at most `max` people at a time. |
| `recurring_scope_required{event_id}` | Ask the human: this occurrence, or the series? Then pass `scope` — and for `instance`, an occurrence `event_id` from `google__calendar_events`, never the master. |
| `payload_too_large{max_bytes}` | NOT a field bound here. No Calendar tool raises it for an argument: the only Calendar source is Google's own response running past the 8 MiB read cap — narrow the window or lower `limit`, then retry once. A Calendar field over its cap (`summary`/`location` 1024, `description` 8192, `time_zone` 64, `query` 512) refuses with a plain message naming the field and its cap; shorten that field. |
| `upstream_rate_limited{retry_after_secs}` | Wait `retry_after_secs`, retry once. |
| "workspace lacks operator grant `integration:write`" | The operator runs `throttle-rc tools grant <alias> integration:write`; you cannot. |

Always read `connect_url` from `google__status`; never write a host yourself.

Since W4 the connect flow asks for calendar read access alongside event
write. A connection made before that carries the narrower scope, and it does
not lose two tools — it loses the whole `calendar` product at its next lease.
ALL SIX `google__calendar_*` tools then refuse
`integration_product_not_connected{products_required:["calendar"]}` here at
the gateway, before any request reaches Google. The fix is a RECONNECT at
`connect_url`, not enabling calendar there: calendar is already enabled, and
it is the granted scopes that fall short.

## Hard rules

- Free/busy first, then propose, then book.
- `send_updates: "none"` until the time is settled.
- Never guess a recurrence scope, and never guess a time zone.
- Echo the event summary before and after a delete.
- Never paste or log a token, and never work around a refusal.

References: [`references/windows-and-recurrence.md`](references/windows-and-recurrence.md).
