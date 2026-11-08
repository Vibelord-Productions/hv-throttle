# Windows, recurrence and the exact shapes

Every argument object is closed (`additionalProperties: false`). The bounds
below are re-checked in Rust before any request, because native dispatch does
not enforce the schema.

## `google__calendar_list` — Read, `calendar_read`

`{limit 1..50 = 20, page_token?}` → `{calendars: [{calendar_id, summary,
primary, access_role, time_zone}], next_page_token}`.

`primary: true` is the human's own calendar; `primary` is also the literal
default `calendar_id` every other tool takes.

## `google__calendar_events` — Read, `calendar_read`

```json
{"calendar_id": "primary",
 "time_min": "2026-10-05T00:00:00Z", "time_max": "2026-10-12T00:00:00Z",
 "limit": 50}
```

| Argument | Bound |
| --- | --- |
| `calendar_id` | ≤ 256, default `primary` |
| `time_min`, `time_max` | required, RFC 3339 |
| `query` | ≤ 512 |
| `limit` | 1..100, default 50 |

`time_max - time_min` ≤ **62 days**, else `window_too_wide{argument:
"time_max", max_days: 62}` with no request made.

The request always carries `singleEvents=true&orderBy=startTime`. Each event
comes back as `{event_id, summary, start, end, attendees, html_link, status,
is_instance, recurring_event_id}`; `start` and `end` are
`{date_time, date, time_zone}` (an all-day event has `date`, not
`date_time`).

## `google__calendar_freebusy` — Read, `calendar_read`

`{emails 1..20, time_min, time_max}` → `{calendars: {<email>: {busy:
[{start, end}], errors?}}}`.

Over 20 addresses: `too_many_items{argument: "emails", max: 20}`. Over 14
days: `window_too_wide{argument: "time_max", max_days: 14}`. Both refuse
before any request.

## `google__calendar_event_create` — Write, `calendar_write` + `integration:write`

```json
{"summary": "Design review",
 "start": {"date_time": "2026-10-05T09:00:00+02:00", "time_zone": "Europe/Copenhagen"},
 "end":   {"date_time": "2026-10-05T10:00:00+02:00", "time_zone": "Europe/Copenhagen"},
 "attendees": ["b@example.com"], "add_conference": true, "send_updates": "none"}
```

| Argument | Bound |
| --- | --- |
| `summary` | required, 1..1024 |
| `start`, `end` | required, `{date_time (RFC 3339), time_zone? ≤ 64}` |
| `attendees` | at most 100 |
| `description` | ≤ 8192 bytes, may be blank, multi-line |
| `location` | ≤ 1024 |
| `add_conference` | default false |
| `send_updates` | `none` (default), `all`, `externalOnly` |

The request carries `conferenceDataVersion=1` always — without it Google
silently drops a requested Meet link with no error at all. With
`add_conference: true` the body carries
`conferenceData.createRequest{requestId, conferenceSolutionKey}` and the
answer carries `conference_uri`.

## `google__calendar_event_update` — Write, `calendar_write` + `integration:write`

```json
{"event_id": "abc123", "scope": "instance",
 "patch": {"start": {"date_time": "2026-10-05T10:00:00Z"}},
 "add_attendees": ["c@example.com"], "remove_attendees": ["a@example.com"]}
```

At least one of `patch`, `add_attendees`, `remove_attendees` is required.
`patch` admits only `summary`, `start`, `end`, `description`, `location`.

`description` is free text, not a header line: newlines and tabs are content
and reach the event verbatim, so write the agenda as paragraphs. The only
refusals are the 8192-byte cap and control bytes that are never prose.
`summary` and `location` ARE single lines and refuse any control byte.
Patching `description` to `""` clears it.

**Fetch, then merge.** The tool reads the event first. Attendees become
`existing ∪ add_attendees − remove_attendees`, matched case-insensitively on
the address, and only the merged list is sent. The caller's array never
reaches Google, so an update cannot uninvite someone it did not name. Only
the fields you named are in the PATCH body.

`existing` is the row the PATCH targets. When `scope: "series"` retargets an
occurrence to its master, the tool reads the MASTER and merges against that
list — an occurrence may carry a different guest list, and Google's
`events.patch` replaces the whole collection. Existing guests are carried
over whole, so an RSVP you did not touch is not reset.

One thing the merge does not cover: `patch.start` / `patch.end` under
`scope: "series"` move the SERIES, not one occurrence. Say so to the human
before you call it.

**Calendar ids.** `google__calendar_list` can hand back ids containing `#`
(Google's own public calendars, e.g. `en.usa#holiday@group.v.calendar.google.com`).
Pass them through unchanged; every Calendar tool accepts them.

## `google__calendar_event_delete` — Write, destructive, `calendar_write` + `integration:write`

`{calendar_id?, event_id, scope?, send_updates?}` → `{deleted: true,
event_id, summary}`.

The pre-read is what makes the recurring refusal possible and what lets the
result echo `summary`. Quote that summary to the human before you call it.

## The recurrence rule, exactly

An event is recurring when either is true:

- it carries `recurringEventId` — it is one expanded INSTANCE of a series;
- it carries `recurrence` — it is the series MASTER.

In either case, an update or delete without `scope` refuses
`recurring_scope_required{event_id}` and issues no write.

| You named | `scope` | What is written |
| --- | --- | --- |
| an instance | `instance` | that occurrence |
| an instance | `series` | the master (`recurring_event_id`) |
| the master | `instance` | nothing — refused `recurring_scope_required{event_id}` |
| the master | `series` | the master row as given |

The master with `instance` is REFUSED, not narrowed: the master id *is* the
series, so writing it would delete or rewrite every occurrence while you
believe you touched one. Name an occurrence id — `google__calendar_events`
returns them, each with `is_instance: true` and its own `event_id`.

## Time arithmetic

Window checks convert both bounds to epoch seconds and compare; an offset
form (`+02:00`) and a `Z` form of the same instant are the same number. A
malformed timestamp refuses before any request.

## Truth label

These shapes are proven against an in-process fixture only. No request from
this code has reached Google Calendar. Two contract questions stay open until
operator gate O-G3(e): whether `calendarList.list` answers under the event
scope alone, and whether `freeBusy` needs `calendar.readonly` (with
`…/auth/calendar.freebusy` recorded as the fallback). Separately, and not a
Google contract at all: a connection minted before W4 widened the requested
scopes drops the whole `calendar` product at its next lease, so all six
`google__calendar_*` tools refuse
`integration_product_not_connected{products_required:["calendar"]}` at the
gateway until the human RECONNECTS.
