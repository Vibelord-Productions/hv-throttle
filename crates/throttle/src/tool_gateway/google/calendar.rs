//! The six Calendar tools (W4).
//!
//! `google__calendar_list`, `google__calendar_events`,
//! `google__calendar_freebusy` (Read), `google__calendar_event_create`,
//! `google__calendar_event_update` (Write) and
//! `google__calendar_event_delete` (Write, `destructiveHint`).
//!
//! # Truth label
//!
//! BUILT W4 and FIXTURE-PROVEN ONLY: every test here drives the in-process
//! fixture, and no request from this code has reached a Google endpoint.
//! INERT in the deployment until O-G4 and O-G5; the real driver is
//! `throttle-rc agent` composing `PlatformIntegrationLeaseSource`, reached
//! through `throttle-rc tools shim`.
//!
//! # A connection minted before the calendar scope widening
//!
//! W4 widened the requested calendar scopes from `calendar.events` alone to
//! `calendar.readonly` + `calendar.events`. A connection minted before that
//! does NOT lose two tools at Google — it loses the whole PRODUCT here, and
//! ALL SIX calendar tools refuse. `lease::effective_claims` admits a product
//! only when `scopes::product_scopes(product) ⊆ connection.scopes_granted`,
//! so the narrower grant drops `calendar` from `claims.products` at the next
//! lease; `runtime.rs`'s pre-capture gate then answers every
//! `GoogleClaim::Calendar*` tool with
//! `integration_product_not_connected{products_required:["calendar"]}` at
//! THIS gateway, before a request is built. Refresh can only narrow it
//! further: `lease.rs` replaces `scopes_granted` with the downscoped
//! intersection, so the set never grows. The human's action is a RECONNECT
//! at `connect_url` — enabling calendar there changes nothing, because the
//! product is already enabled and it is the granted SCOPES that fall short.
//! MEASURED on this tree by symbol (`effective_claims`' subset gate plus the
//! runtime arm), not at Google; no deployment carries a real calendar
//! connection yet, so nobody has received the refusal.
//!
//! Whether `calendarList.list` and `freeBusy.query` answer under the WIDENED
//! scope pair is a separate question and a Google contract: measured at
//! O-G3(e) (`freeBusy` under `calendar.readonly`, `…/auth/calendar.freebusy`
//! recorded as the fallback) and O-G5. Nothing in this tree can measure that
//! half.
//!
//! # Three rules the reads exist to enforce
//!
//! * **Bounded windows.** `time_max - time_min` is at most 62 days for
//!   events and 14 for free/busy, refused typed
//!   ([`IntegrationRefusal::WindowTooWide`]) BEFORE any request. An
//!   unbounded window is not a slow call — it is an unbounded page walk
//!   through someone's whole calendar history.
//! * **Silence is not freedom, and an error is not silence.**
//!   `google__calendar_freebusy` renders an address Google answered nothing
//!   for — an omitted `calendars` key — as `busy: null` plus a synthesised
//!   `errors` entry, and renders ANY entry carrying a non-empty `errors`
//!   array as `busy: null` too, whatever that entry's own `busy` field
//!   holds: a calendar entry carries both fields, so `errors` is the
//!   authoritative one (`DEF-1188`). Never `busy: []`. An empty busy list is
//!   a positive claim that the person is free, and it is the one claim this
//!   tool exists to get right (`calendar_entry`).
//! * **Instances are named.** Every event read goes out with
//!   `singleEvents=true`, so a recurring series arrives as instances, and
//!   each result carries `is_instance` and `recurring_event_id`. Those two
//!   facts are what let a later update or delete say whether it means one
//!   occurrence or the whole series.
//!
//! # And the rule the writes exist to enforce
//!
//! A recurring event named without `scope` REFUSES
//! ([`IntegrationRefusal::RecurringScopeRequired`]). There is deliberately no
//! default: silently deleting a weekly meeting because the agent named one
//! occurrence is the irreversible mistake, and it is other people's calendars
//! too. `google__calendar_event_update` also FETCHES THEN MERGES — attendees
//! are `existing ∪ add_attendees − remove_attendees`, never the caller's raw
//! array — so an update cannot drop a guest nobody mentioned.
//!
//! Two exactness rules make that merge true rather than merely stated:
//!
//! * **The merge source is the row that will be WRITTEN.** Under
//!   `scope: "series"` on an occurrence the PATCH targets the MASTER, and
//!   Google lets one occurrence carry a different attendee list from its
//!   master — so merging the occurrence's list into a master PATCH would
//!   uninvite exactly the guests the guarantee exists to protect. The
//!   master is fetched with one more bounded GET, and only when attendees
//!   actually move.
//! * **Existing attendee OBJECTS survive verbatim.** `events.patch`
//!   REPLACES the whole `attendees` collection with what is sent, so
//!   reducing each existing guest to `{email}` would silently reset
//!   `responseStatus`, `optional`, `displayName`, `comment` and
//!   `additionalGuests` on people the agent never named. Only genuinely new
//!   addresses are written as `{email}`.
//!
//! What the merge does NOT cover: `patch.start` / `patch.end` under
//! `scope: "series"` rewrite the SERIES ANCHOR, not one occurrence — the
//! agent asked for the series, and moving a series is what Google does with
//! a master PATCH. The bundled corpus says so; nothing here silently
//! narrows it.

use anyhow::{bail, Context as _, Result};
use serde_json::{json, Value};
use std::borrow::Cow;

use super::drive::{is_rfc3339, optional_string, string_arg};
use super::http::GoogleHttp;
use super::{bounded_int, email_list, validate_body_text, validate_header_text};
use crate::tool_gateway::integration::IntegrationRefusal;

/// The widest `google__calendar_events` window.
pub const MAX_EVENTS_WINDOW_DAYS: u32 = 62;
/// The widest `google__calendar_freebusy` window.
pub const MAX_FREEBUSY_WINDOW_DAYS: u32 = 14;
/// How many people one free/busy question may name.
pub const MAX_FREEBUSY_EMAILS: u32 = 20;
/// How many attendees an event write may name.
const MAX_ATTENDEES: u32 = 100;

const SECONDS_PER_DAY: i64 = 86_400;

// ---------------------------------------------------------------------------
// Read tools
// ---------------------------------------------------------------------------

/// `google__calendar_list`.
pub async fn list(http: &GoogleHttp<'_>, arguments: &Value) -> Result<Value> {
    let limit = bounded_int(arguments, "limit", 1, 50, 20)?;
    let mut request = http
        .get("/calendar/v3/users/me/calendarList")
        .query(&[("maxResults", limit.to_string())]);
    if let Some(token) = page_token(arguments)? {
        request = request.query(&[("pageToken", token)]);
    }
    let body = http.json(http.send(request).await?).await?;
    let calendars = body
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .take(limit as usize)
                .map(|item| {
                    json!({
                        "calendar_id": item.get("id").cloned().unwrap_or(Value::Null),
                        "summary": item.get("summary").cloned().unwrap_or(Value::Null),
                        "primary": item.get("primary").and_then(Value::as_bool).unwrap_or(false),
                        "access_role": item.get("accessRole").cloned().unwrap_or(Value::Null),
                        "time_zone": item.get("timeZone").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(json!({
        "calendars": calendars,
        "next_page_token": body.get("nextPageToken").cloned().unwrap_or(Value::Null),
    }))
}

/// `google__calendar_events`.
pub async fn events(http: &GoogleHttp<'_>, arguments: &Value) -> Result<Value> {
    let calendar_id = calendar_id_arg(arguments)?;
    let (time_min, time_max) = window(arguments, MAX_EVENTS_WINDOW_DAYS)?;
    let limit = bounded_int(arguments, "limit", 1, 100, 50)?;
    let mut request = http
        .get(&format!(
            "/calendar/v3/calendars/{}/events",
            encode_segment(&calendar_id)
        ))
        .query(&[
            ("timeMin", time_min.clone()),
            ("timeMax", time_max.clone()),
            // Not optional: without it a weekly series arrives as ONE master
            // row and the agent cannot name a single occurrence.
            ("singleEvents", "true".to_owned()),
            ("orderBy", "startTime".to_owned()),
            ("maxResults", limit.to_string()),
        ]);
    if let Some(query) = optional_string(arguments, "query")? {
        request = request.query(&[("q", validate_header_text(query, "query", 512)?)]);
    }
    if let Some(token) = page_token(arguments)? {
        request = request.query(&[("pageToken", token)]);
    }
    let body = http.json(http.send(request).await?).await?;
    let items = body
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .take(limit as usize)
                .map(render_event)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(json!({
        "calendar_id": calendar_id,
        "events": items,
        "next_page_token": body.get("nextPageToken").cloned().unwrap_or(Value::Null),
    }))
}

/// `google__calendar_freebusy`.
pub async fn freebusy(http: &GoogleHttp<'_>, arguments: &Value) -> Result<Value> {
    let emails = email_list(arguments, "emails", MAX_FREEBUSY_EMAILS)?;
    if emails.is_empty() {
        bail!("emails must name at least one address");
    }
    let (time_min, time_max) = window(arguments, MAX_FREEBUSY_WINDOW_DAYS)?;
    let request = http.post("/calendar/v3/freeBusy").json(&json!({
        "timeMin": time_min,
        "timeMax": time_max,
        "items": emails.iter().map(|email| json!({"id": email})).collect::<Vec<_>>(),
    }));
    let body = http.json(http.send(request).await?).await?;
    // Busy INTERVALS only — never a title, never an attendee. That is the
    // whole reason this is a cheap read an agent may make freely.
    //
    // SILENCE IS NOT FREE. Rendering a missing answer as `busy: []` would
    // tell the agent the person is available on the one tool whose stated
    // purpose is stopping a double booking, and the bundled corpus tells the
    // agent in as many words never to treat silence as free. So an address
    // Google did not answer for renders `busy: null` plus a synthesised
    // `errors` entry, exactly as an unreadable calendar does.
    let mut calendars = serde_json::Map::new();
    for email in &emails {
        let entry = calendar_entry(&body, email);
        let busy = entry.and_then(|value| value.get("busy")).cloned();
        // An `errors` field that carries no error is no error: an empty
        // array falls through to the synthesised `no_busy_in_response`
        // below rather than dressing an answerless entry as a failure.
        let errors = entry
            .and_then(|value| value.get("errors"))
            .filter(|errors| !matches!(errors.as_array(), Some(items) if items.is_empty()))
            .filter(|errors| !errors.is_null())
            .cloned();
        let mut rendered = serde_json::Map::new();
        match (busy, errors) {
            (None, None) => {
                rendered.insert("busy".to_owned(), Value::Null);
                rendered.insert(
                    "errors".to_owned(),
                    json!([{
                        "domain": "throttle",
                        "reason": if entry.is_some() {
                            "no_busy_in_response"
                        } else {
                            "missing_in_response"
                        },
                    }]),
                );
            }
            (_, Some(errors)) => {
                // `errors` is AUTHORITATIVE, and it OVERRIDES whatever
                // `busy` holds. A Google calendar entry carries both
                // fields, so an unreadable calendar can come back as
                // `{"errors":[…],"busy":[]}` as easily as with no `busy`
                // at all — and reading `busy` first turns "I could not
                // read this calendar" into "this person is free" on the
                // one tool whose purpose is stopping a double booking.
                // `null` says unknown; only `[]` says free (`DEF-1188`).
                rendered.insert("busy".to_owned(), Value::Null);
                rendered.insert("errors".to_owned(), errors);
            }
            (busy, None) => {
                rendered.insert("busy".to_owned(), busy.unwrap_or(Value::Null));
            }
        }
        calendars.insert(email.clone(), Value::Object(rendered));
    }
    Ok(json!({"calendars": calendars}))
}

/// The `calendars` entry Google answered for `email`, if it answered one.
///
/// Google keys the response map by the id it RESOLVED, and neither the
/// preservation of case nor the presence of every requested key is a
/// contract this tree can measure (O-G5). An exact hit is taken first; a
/// case-insensitive hit is taken next, because an address differing only in
/// case is the same mailbox and treating it as absent would manufacture a
/// spurious error. Anything else is genuinely absent, and the caller says so.
fn calendar_entry<'a>(body: &'a Value, email: &str) -> Option<&'a Value> {
    let calendars = body.get("calendars")?.as_object()?;
    if let Some(found) = calendars.get(email) {
        return Some(found);
    }
    calendars
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(email))
        .map(|(_, value)| value)
}

// ---------------------------------------------------------------------------
// Write tools
// ---------------------------------------------------------------------------

/// `google__calendar_event_create`.
pub async fn event_create(http: &GoogleHttp<'_>, arguments: &Value) -> Result<Value> {
    let calendar_id = calendar_id_arg(arguments)?;
    let summary = validate_header_text(string_arg(arguments, "summary")?, "summary", 1024)?;
    let start = google_time_point(arguments.get("start"), "start")?;
    let end = google_time_point(arguments.get("end"), "end")?;
    let attendees = email_list(arguments, "attendees", MAX_ATTENDEES)?;
    let send_updates = send_updates_arg(arguments)?;

    let mut body = json!({"summary": summary, "start": start, "end": end});
    if !attendees.is_empty() {
        body["attendees"] = attendee_array(&attendees);
    }
    if let Some(description) = optional_string(arguments, "description")? {
        body["description"] = json!(validate_body_text(description, "description", 8192)?);
    }
    if let Some(location) = optional_string(arguments, "location")? {
        body["location"] = json!(validate_header_text(location, "location", 1024)?);
    }
    if flag(arguments, "add_conference")? {
        body["conferenceData"] = json!({
            "createRequest": {
                "requestId": uuid::Uuid::new_v4().to_string(),
                "conferenceSolutionKey": {"type": "hangoutsMeet"}
            }
        });
    }

    let request = http
        .post(&format!(
            "/calendar/v3/calendars/{}/events",
            encode_segment(&calendar_id)
        ))
        // Always 1: without it Google silently drops `conferenceData`, so a
        // requested Meet link would go missing with no error at all.
        .query(&[
            ("conferenceDataVersion", "1"),
            ("sendUpdates", send_updates),
        ])
        .json(&body);
    let created = http.json(http.send(request).await?).await?;
    Ok(render_written_event(&created))
}

/// `google__calendar_event_update` — fetch, then merge.
pub async fn event_update(http: &GoogleHttp<'_>, arguments: &Value) -> Result<Value> {
    let calendar_id = calendar_id_arg(arguments)?;
    let event_id = event_id_arg(arguments)?;
    let send_updates = send_updates_arg(arguments)?;
    let add = email_list(arguments, "add_attendees", MAX_ATTENDEES)?;
    let remove = email_list(arguments, "remove_attendees", MAX_ATTENDEES)?;
    let patch = match arguments.get("patch") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_object()
                .context("argument 'patch' must be an object")?,
        ),
    };
    if patch.is_none_or(serde_json::Map::is_empty) && add.is_empty() && remove.is_empty() {
        bail!("pass at least one of patch, add_attendees or remove_attendees");
    }

    let existing = fetch_event(http, &calendar_id, &event_id).await?;
    let target = resolve_recurring_target(&existing, &event_id, arguments)?;

    let mut body = serde_json::Map::new();
    if let Some(patch) = patch {
        for (key, value) in patch {
            match key.as_str() {
                "summary" => {
                    let text = value.as_str().context("patch.summary must be a string")?;
                    body.insert(
                        "summary".to_owned(),
                        json!(validate_header_text(text, "patch.summary", 1024)?),
                    );
                }
                "description" => {
                    let text = value
                        .as_str()
                        .context("patch.description must be a string")?;
                    body.insert(
                        "description".to_owned(),
                        json!(validate_body_text(text, "patch.description", 8192)?),
                    );
                }
                "location" => {
                    let text = value.as_str().context("patch.location must be a string")?;
                    body.insert(
                        "location".to_owned(),
                        json!(validate_header_text(text, "patch.location", 1024)?),
                    );
                }
                "start" => {
                    body.insert(
                        "start".to_owned(),
                        google_time_point(Some(value), "patch.start")?,
                    );
                }
                "end" => {
                    body.insert(
                        "end".to_owned(),
                        google_time_point(Some(value), "patch.end")?,
                    );
                }
                other => bail!("unknown patch field '{other}'"),
            }
        }
    }
    if !add.is_empty() || !remove.is_empty() {
        // Merge against the row the PATCH will actually rewrite. When
        // `scope: "series"` retargeted an occurrence to its master, the
        // occurrence's attendee list is NOT the master's, and `events.patch`
        // replaces the whole collection — so merging the wrong row would
        // uninvite the master's extra guests. One extra bounded GET, taken
        // only when attendees move.
        let target_row = if target == event_id {
            Cow::Borrowed(&existing)
        } else {
            Cow::Owned(fetch_event(http, &calendar_id, &target).await?)
        };
        body.insert(
            "attendees".to_owned(),
            Value::Array(merge_attendees(&target_row, &add, &remove)),
        );
    }

    let request = http
        .patch(&format!(
            "/calendar/v3/calendars/{}/events/{}",
            encode_segment(&calendar_id),
            encode_segment(&target)
        ))
        .query(&[
            ("conferenceDataVersion", "1"),
            ("sendUpdates", send_updates),
        ])
        .json(&Value::Object(body));
    let updated = http.json(http.send(request).await?).await?;
    Ok(render_written_event(&updated))
}

/// `google__calendar_event_delete` — Write, destructive.
pub async fn event_delete(http: &GoogleHttp<'_>, arguments: &Value) -> Result<Value> {
    let calendar_id = calendar_id_arg(arguments)?;
    let event_id = event_id_arg(arguments)?;
    let send_updates = send_updates_arg(arguments)?;

    // The pre-read is not an optimisation: it is what makes the recurring
    // refusal possible, and what lets the result echo the summary so the
    // agent can tell the human WHAT was deleted rather than an opaque id.
    let existing = fetch_event(http, &calendar_id, &event_id).await?;
    let target = resolve_recurring_target(&existing, &event_id, arguments)?;
    let summary = existing.get("summary").cloned().unwrap_or(Value::Null);

    let request = http
        .delete(&format!(
            "/calendar/v3/calendars/{}/events/{}",
            encode_segment(&calendar_id),
            encode_segment(&target)
        ))
        .query(&[("sendUpdates", send_updates)]);
    // A 204 carries no body; nothing here reads one.
    http.send(request).await?;
    Ok(json!({"deleted": true, "event_id": target, "summary": summary}))
}

// ---------------------------------------------------------------------------
// Shared pieces
// ---------------------------------------------------------------------------

async fn fetch_event(http: &GoogleHttp<'_>, calendar_id: &str, event_id: &str) -> Result<Value> {
    let request = http.get(&format!(
        "/calendar/v3/calendars/{}/events/{}",
        encode_segment(calendar_id),
        encode_segment(event_id)
    ));
    http.json(http.send(request).await?).await
}

/// Which event id the write actually targets, or the refusal that says the
/// agent has not decided.
///
/// `recurringEventId` present ⇒ this is an expanded INSTANCE; `recurrence`
/// present ⇒ this is the series MASTER. Either way, a write without `scope`
/// refuses. `series` on an instance retargets to the master; `instance` on
/// an instance stays where it is; `instance` on a MASTER refuses, because
/// the master row is the whole series and writing it is the irreversible
/// widening the refusal exists to stop.
fn resolve_recurring_target(existing: &Value, event_id: &str, arguments: &Value) -> Result<String> {
    let recurring_event_id = existing
        .get("recurringEventId")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let is_master = existing
        .get("recurrence")
        .and_then(Value::as_array)
        .is_some_and(|rules| !rules.is_empty());
    if recurring_event_id.is_none() && !is_master {
        return Ok(event_id.to_owned());
    }
    let scope = match optional_string(arguments, "scope")? {
        None => {
            return Err(IntegrationRefusal::RecurringScopeRequired {
                event_id: event_id.to_owned(),
            }
            .into())
        }
        Some(value @ ("instance" | "series")) => value,
        Some(other) => bail!("unknown scope '{other}'"),
    };
    Ok(match (scope, recurring_event_id) {
        ("series", Some(master)) => master,
        // A MASTER named with `instance` has no occurrence to act on: the
        // id the agent gave IS the series, so writing it would delete or
        // rewrite every occurrence while the agent — and the bundled skill
        // — believe one occurrence was touched. That is exactly the
        // irreversible mistake this refusal exists to prevent, so it is
        // refused rather than silently widened; the agent narrows by
        // naming an occurrence id from `google__calendar_events`.
        ("instance", None) if is_master => {
            return Err(IntegrationRefusal::RecurringScopeRequired {
                event_id: event_id.to_owned(),
            }
            .into())
        }
        _ => event_id.to_owned(),
    })
}

/// `existing ∪ add − remove`, matched case-insensitively on the address.
///
/// The caller's arrays are never sent: an update that replaced the attendee
/// list with `add_attendees` would uninvite everyone the agent did not
/// happen to name.
///
/// `existing` must be the row the PATCH will WRITE (see [`event_update`]),
/// and each surviving attendee is carried over as the WHOLE object Google
/// gave us. `events.patch` replaces the collection, so emitting `{email}`
/// for a guest who already answered would reset their `responseStatus`,
/// `optional`, `displayName`, `comment` and `additionalGuests` — the same
/// accidental-uninvite class the merge exists to prevent, one field down.
/// Only an address that is genuinely new is written as `{email}`.
fn merge_attendees(existing: &Value, add: &[String], remove: &[String]) -> Vec<Value> {
    let removed = remove
        .iter()
        .map(|email| email.to_ascii_lowercase())
        .collect::<std::collections::BTreeSet<_>>();
    let mut merged: Vec<Value> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    if let Some(rows) = existing.get("attendees").and_then(Value::as_array) {
        for row in rows {
            let Some(email) = row.get("email").and_then(Value::as_str) else {
                continue;
            };
            let key = email.to_ascii_lowercase();
            if removed.contains(&key) || !seen.insert(key) {
                continue;
            }
            merged.push(row.clone());
        }
    }
    for email in add {
        let key = email.to_ascii_lowercase();
        if removed.contains(&key) || !seen.insert(key) {
            continue;
        }
        merged.push(json!({"email": email}));
    }
    merged
}

fn attendee_array(emails: &[String]) -> Value {
    json!(emails
        .iter()
        .map(|email| json!({"email": email}))
        .collect::<Vec<_>>())
}

fn render_event(event: &Value) -> Value {
    let recurring_event_id = event.get("recurringEventId").cloned();
    json!({
        "event_id": event.get("id").cloned().unwrap_or(Value::Null),
        "summary": event.get("summary").cloned().unwrap_or(Value::Null),
        "start": render_time_point(event.get("start")),
        "end": render_time_point(event.get("end")),
        "attendees": event
            .get("attendees")
            .and_then(Value::as_array)
            .map(|rows| rows
                .iter()
                .filter_map(|row| row.get("email").cloned())
                .collect::<Vec<_>>())
            .unwrap_or_default(),
        "html_link": event.get("htmlLink").cloned().unwrap_or(Value::Null),
        "status": event.get("status").cloned().unwrap_or(Value::Null),
        "is_instance": recurring_event_id.is_some(),
        "recurring_event_id": recurring_event_id.unwrap_or(Value::Null),
    })
}

fn render_written_event(event: &Value) -> Value {
    let mut rendered = render_event(event);
    if let Some(uri) = conference_uri(event) {
        rendered["conference_uri"] = json!(uri);
    }
    rendered
}

fn conference_uri(event: &Value) -> Option<String> {
    if let Some(link) = event.get("hangoutLink").and_then(Value::as_str) {
        return Some(link.to_owned());
    }
    event
        .pointer("/conferenceData/entryPoints")?
        .as_array()?
        .iter()
        .find_map(|entry| entry.get("uri").and_then(Value::as_str).map(str::to_owned))
}

fn render_time_point(point: Option<&Value>) -> Value {
    let Some(point) = point else {
        return Value::Null;
    };
    json!({
        "date_time": point.get("dateTime").cloned().unwrap_or(Value::Null),
        "date": point.get("date").cloned().unwrap_or(Value::Null),
        "time_zone": point.get("timeZone").cloned().unwrap_or(Value::Null),
    })
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

/// `time_min`/`time_max`, both RFC 3339, ordered, and no wider than
/// `max_days`. Refused BEFORE any request.
fn window(arguments: &Value, max_days: u32) -> Result<(String, String)> {
    let time_min = string_arg(arguments, "time_min")?;
    let time_max = string_arg(arguments, "time_max")?;
    let min = rfc3339_epoch_secs(time_min, "time_min")?;
    let max = rfc3339_epoch_secs(time_max, "time_max")?;
    if max < min {
        bail!("time_max must not be before time_min");
    }
    if max - min > i64::from(max_days) * SECONDS_PER_DAY {
        return Err(IntegrationRefusal::WindowTooWide {
            argument: "time_max".to_owned(),
            max_days,
        }
        .into());
    }
    Ok((time_min.to_owned(), time_max.to_owned()))
}

/// RFC 3339 to epoch seconds. The SHAPE check is `drive::is_rfc3339` — the
/// same one `google__drive_search` uses — so a timestamp this family accepts
/// means the same thing in both products.
pub(super) fn rfc3339_epoch_secs(value: &str, name: &str) -> Result<i64> {
    if !is_rfc3339(value) {
        bail!("{name} must be an RFC 3339 timestamp");
    }
    let number = |range: std::ops::Range<usize>| -> i64 {
        value[range]
            .parse::<i64>()
            .expect("is_rfc3339 checked digits")
    };
    let (year, month, day) = (number(0..4), number(5..7) as u32, number(8..10) as u32);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        bail!("{name} names no real date");
    }
    let (hour, minute, second) = (number(11..13), number(14..16), number(17..19));
    if hour > 23 || minute > 59 || second > 60 {
        bail!("{name} names no real time");
    }
    let mut epoch =
        days_from_civil(year, month, day) * SECONDS_PER_DAY + hour * 3600 + minute * 60 + second;
    // Strip the optional fraction, then read the offset the shape check
    // already proved is `Z` or `±HH:MM`.
    let mut rest = &value[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(fraction.len());
        rest = &fraction[end..];
    }
    if !matches!(rest.as_bytes(), [b'Z' | b'z']) {
        let sign = if rest.starts_with('-') { 1 } else { -1 };
        let offset_hours = rest[1..3].parse::<i64>().unwrap_or(0);
        let offset_minutes = rest[4..6].parse::<i64>().unwrap_or(0);
        epoch += sign * (offset_hours * 3600 + offset_minutes * 60);
    }
    Ok(epoch)
}

/// Howard Hinnant's `days_from_civil`: a proleptic Gregorian date to days
/// since the Unix epoch, with no calendar dependency.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn calendar_id_arg(arguments: &Value) -> Result<String> {
    let value = optional_string(arguments, "calendar_id")?.unwrap_or("primary");
    Ok(validate_path_token(value, "calendar_id", 256)?.to_owned())
}

fn event_id_arg(arguments: &Value) -> Result<String> {
    Ok(validate_path_token(string_arg(arguments, "event_id")?, "event_id", 1024)?.to_owned())
}

/// An id that lands in a URL PATH segment. Control bytes, spaces, `/`, `?`
/// and `\` are refused outright, so no argument can add a segment or a query
/// of its own, and the DOT SEGMENTS `.` and `..` are refused too, so no
/// argument can REMOVE one either; what remains is percent-encoded by
/// [`encode_segment`], because a calendar id may legitimately carry `@`,
/// `.`, `+` — and `#`.
///
/// The dot-segment refusal is not belt-and-braces. [`encode_segment`] leaves
/// `.` verbatim (it is in the unreserved set), and the URL this helper feeds
/// is built by `GoogleHttp::url` as `format!("{base}{path}")` and then PARSED
/// by reqwest through `url::Url` — which applies WHATWG dot-segment
/// normalization. MEASURED against that algorithm:
/// `/calendar/v3/calendars/<cal>/events/..` normalizes to
/// `/calendar/v3/calendars/<cal>/`, the calendars resource itself. Admitting
/// `..` as an `event_id` would therefore have pointed the one
/// `destructiveHint` tool in the family — `google__calendar_event_delete` —
/// at `calendars.delete` (DEF-1180).
///
/// A percent-encoded dot segment cannot sneak past the literal check: `%` is
/// re-encoded to `%25` by [`encode_segment`], so `%2e%2e` reaches Google as
/// `%252e%252e`, an ordinary opaque segment.
///
/// `#` is NOT refused: Google's own public calendars are named with it
/// (`en.usa#holiday@group.v.calendar.google.com`,
/// `addressbook#contacts@group.v.calendar.google.com`), so refusing it here
/// would let `google__calendar_list` hand the agent an id every other
/// Calendar tool then rejects. [`encode_segment`] already emits it as `%23`,
/// so it can never start a fragment; `%` is likewise re-encoded to `%25`.
fn validate_path_token<'a>(value: &'a str, name: &str, max: usize) -> Result<&'a str> {
    if value.is_empty() || value.len() > max {
        bail!("{name} must be 1..={max} bytes");
    }
    if value
        .bytes()
        .any(|b| b.is_ascii_control() || b" /?\\".contains(&b))
    {
        bail!("{name} is not a Calendar id");
    }
    if matches!(value, "." | "..") {
        bail!("{name} is not a Calendar id");
    }
    Ok(value)
}

/// Percent-encode everything outside the unreserved set, so a validated id
/// reaches Google as exactly one path segment.
fn encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn send_updates_arg(arguments: &Value) -> Result<&'static str> {
    match optional_string(arguments, "send_updates")? {
        None | Some("none") => Ok("none"),
        Some("all") => Ok("all"),
        Some("externalOnly") => Ok("externalOnly"),
        Some(other) => bail!("unknown send_updates '{other}'"),
    }
}

fn flag(arguments: &Value, name: &str) -> Result<bool> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => bail!("argument '{name}' must be a boolean"),
    }
}

fn page_token(arguments: &Value) -> Result<Option<&str>> {
    match optional_string(arguments, "page_token")? {
        Some(token) if token.len() > 1024 => bail!("page_token must be at most 1024 bytes"),
        other => Ok(other),
    }
}

fn google_time_point(value: Option<&Value>, name: &str) -> Result<Value> {
    let value = value.with_context(|| format!("missing object argument '{name}'"))?;
    let object = value
        .as_object()
        .with_context(|| format!("'{name}' must be an object"))?;
    for key in object.keys() {
        if !matches!(key.as_str(), "date_time" | "time_zone") {
            bail!("unknown field '{key}' in '{name}'");
        }
    }
    let date_time = object
        .get("date_time")
        .and_then(Value::as_str)
        .with_context(|| format!("'{name}.date_time' must be an RFC 3339 timestamp"))?;
    if !is_rfc3339(date_time) {
        bail!("'{name}.date_time' must be an RFC 3339 timestamp");
    }
    let mut point = json!({"dateTime": date_time});
    if let Some(zone) = object.get("time_zone") {
        let zone = zone
            .as_str()
            .with_context(|| format!("'{name}.time_zone' must be a string"))?;
        point["timeZone"] = json!(validate_header_text(zone, "time_zone", 64)?);
    }
    Ok(point)
}

#[cfg(test)]
mod tests {
    use super::super::super::runtime::google_test_support::*;
    use super::super::fixture::imp::DriveFixture;
    use super::*;

    /// SABOTAGE-MARKER: calendar_events_requires_bounded_window
    ///
    /// 63 days refuses typed with NO request; 62 days makes exactly one GET,
    /// carrying `singleEvents=true&orderBy=startTime`.
    ///
    /// Arm: delete the window check in `window` ⇒ the 63-day call reaches
    /// the fixture ⇒ red.
    #[tokio::test]
    async fn calendar_events_requires_bounded_window() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-window", claims_all("files")).await;
        let error = harness
            .call(
                "google__calendar_events",
                json!({
                    "time_min": "2026-01-01T00:00:00Z",
                    "time_max": "2026-03-05T00:00:00Z"
                }),
            )
            .await
            .expect_err("63 days is too wide");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::WindowTooWide {
                argument: "time_max".to_owned(),
                max_days: 62
            }),
            "{error:#}"
        );
        assert!(
            fixture.requests().is_empty(),
            "the window refusal precedes every request"
        );

        harness
            .call(
                "google__calendar_events",
                json!({
                    "time_min": "2026-01-01T00:00:00Z",
                    "time_max": "2026-03-04T00:00:00Z"
                }),
            )
            .await
            .expect("62 days is admitted");
        let requests = fixture.requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(
            requests[0].query.get("singleEvents").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            requests[0].query.get("orderBy").map(String::as_str),
            Some("startTime")
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: calendar_events_reports_instance_ids
    ///
    /// The seeded weekly series expands into instances, each carrying
    /// `is_instance:true` and its master's id — the two facts a later
    /// scoped update or delete needs.
    ///
    /// Arm: drop `singleEvents` from the query ⇒ the fixture answers the
    /// master row ⇒ red.
    #[tokio::test]
    async fn calendar_events_reports_instance_ids() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-instances", claims_all("files")).await;
        let answer = harness
            .call(
                "google__calendar_events",
                json!({
                    "time_min": "2026-09-01T00:00:00Z",
                    "time_max": "2026-09-30T00:00:00Z"
                }),
            )
            .await
            .expect("the window reads");
        let events = answer["events"].as_array().expect("events");
        let instances = events
            .iter()
            .filter(|event| event["is_instance"] == true)
            .collect::<Vec<_>>();
        assert!(
            instances.len() >= 2,
            "the weekly master expands into instances: {answer}"
        );
        for instance in &instances {
            assert_eq!(
                instance["recurring_event_id"], "event-weekly-master",
                "{instance}"
            );
            assert_ne!(instance["event_id"], "event-weekly-master");
        }
        assert!(
            events.iter().any(|event| event["is_instance"] == false),
            "the one-off event is not an instance: {answer}"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: calendar_update_merges_attendees
    ///
    /// Existing `[a, b]`, add `[c]`, remove `[a]` ⇒ the PATCH body carries
    /// `[b, c]`, and the GET preceded the PATCH. `b` is carried over as the
    /// WHOLE object Google returned — `responseStatus`, `optional` and
    /// `displayName` included — because `events.patch` replaces the
    /// collection and a `{email}`-only rewrite would reset a guest who had
    /// already answered.
    ///
    /// Arm: send the caller's raw `add_attendees` array ⇒ red (b is
    /// uninvited). Arm: reduce each existing attendee to `{email}` ⇒ red
    /// (b's answer is reset).
    #[tokio::test]
    async fn calendar_update_merges_attendees() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-merge", claims_all("files")).await;
        let updated = harness
            .call(
                "google__calendar_event_update",
                json!({
                    "event_id": "event-oneoff-1",
                    "add_attendees": ["carol@example.test"],
                    "remove_attendees": ["alice@example.test"]
                }),
            )
            .await
            .expect("the update lands");
        assert_eq!(
            updated["attendees"],
            json!(["bob@example.test", "carol@example.test"]),
            "{updated}"
        );
        let requests = fixture.requests();
        let methods = requests
            .iter()
            .map(|request| request.method.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            methods,
            vec!["GET", "PATCH"],
            "fetch, then merge, then write"
        );
        let body = requests[1].json_body.clone().expect("a PATCH body");
        assert_eq!(
            body["attendees"],
            json!([
                {
                    "email": "bob@example.test",
                    "responseStatus": "tentative",
                    "optional": true,
                    "displayName": "Bob Example"
                },
                {"email": "carol@example.test"}
            ]),
            "the merged list is what is sent, never the caller's array, and \
             an existing guest keeps every field Google gave us: {body}"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: calendar_series_update_merges_from_the_master
    ///
    /// `scope: "series"` on an OCCURRENCE retargets the PATCH to the
    /// master, so the attendee merge must read the MASTER's list. The
    /// fixture's master carries `dana`, whom no occurrence carries — a
    /// per-instance attendee edit, which Google allows. Merging from the
    /// occurrence would send `master_list := instance ∪ add − remove` and
    /// uninvite her, the exact failure `existing ∪ add − remove` exists to
    /// prevent.
    ///
    /// Arm: merge from the fetched OCCURRENCE instead of the target row ⇒
    /// `dana` vanishes from the PATCH body ⇒ red.
    #[tokio::test]
    async fn calendar_series_update_merges_from_the_master() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-series-merge", claims_all("files")).await;
        harness
            .call(
                "google__calendar_event_update",
                json!({
                    "event_id": "event-weekly-20260907T090000Z",
                    "scope": "series",
                    "add_attendees": ["carol@example.test"],
                    "remove_attendees": ["bob@example.test"]
                }),
            )
            .await
            .expect("a series attendee update");
        let requests = fixture.requests();
        let patch = requests
            .iter()
            .find(|request| request.method == "PATCH")
            .expect("a PATCH");
        assert_eq!(
            patch.path, "/calendar/v3/calendars/primary/events/event-weekly-master",
            "series retargets to the master"
        );
        assert_eq!(
            patch.json_body.clone().expect("a PATCH body")["attendees"],
            json!([
                {"email": "dana@example.test", "responseStatus": "needsAction"},
                {"email": "carol@example.test"}
            ]),
            "the merge source is the row that gets written — the master — so \
             a guest only the master carries survives: {patch:?}"
        );
        let gets = requests
            .iter()
            .filter(|request| request.method == "GET")
            .map(|request| request.path.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            gets,
            vec![
                "/calendar/v3/calendars/primary/events/event-weekly-20260907T090000Z",
                "/calendar/v3/calendars/primary/events/event-weekly-master",
            ],
            "the occurrence is read to decide the scope, the master to merge"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: calendar_ids_may_carry_a_hash
    ///
    /// Google's own public calendars are named
    /// `en.usa#holiday@group.v.calendar.google.com`. An id
    /// `google__calendar_list` hands back must be one every other Calendar
    /// tool accepts, and it must reach Google percent-encoded as ONE path
    /// segment.
    ///
    /// Arm: put `#` back in `validate_path_token`'s refused byte set ⇒ the
    /// events read refuses "calendar_id is not a Calendar id" ⇒ red.
    #[tokio::test]
    async fn calendar_ids_may_carry_a_hash() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-hash-id", claims_all("files")).await;
        let listed = harness
            .call("google__calendar_list", json!({}))
            .await
            .expect("the calendar list reads");
        let holiday = listed["calendars"]
            .as_array()
            .expect("calendars")
            .iter()
            .find_map(|row| row["calendar_id"].as_str().filter(|id| id.contains('#')))
            .expect("a public calendar id carrying '#'")
            .to_owned();
        assert_eq!(holiday, "en.usa#holiday@group.v.calendar.google.com");

        harness
            .call(
                "google__calendar_events",
                json!({
                    "calendar_id": holiday,
                    "time_min": "2026-09-01T00:00:00Z",
                    "time_max": "2026-09-30T00:00:00Z"
                }),
            )
            .await
            .expect("an id the list handed back is readable");
        let path = fixture
            .requests()
            .into_iter()
            .find(|request| request.path.contains("/events"))
            .expect("an events GET")
            .path;
        assert_eq!(
            path, "/calendar/v3/calendars/en.usa%23holiday%40group.v.calendar.google.com/events",
            "the id is ONE percent-encoded path segment: '#' can never open \
             a fragment"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: calendar_update_sends_conference_data_version
    ///
    /// Create and PATCH both carry `conferenceDataVersion=1`, and
    /// `add_conference:true` sends a `createRequest` with a request id.
    ///
    /// Arm: drop the query parameter ⇒ red.
    #[tokio::test]
    async fn calendar_update_sends_conference_data_version() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-conference", claims_all("files")).await;
        let created = harness
            .call(
                "google__calendar_event_create",
                json!({
                    "summary": "Design review",
                    "start": {"date_time": "2026-10-01T09:00:00Z", "time_zone": "UTC"},
                    "end": {"date_time": "2026-10-01T10:00:00Z", "time_zone": "UTC"},
                    "attendees": ["bob@example.test"],
                    "add_conference": true
                }),
            )
            .await
            .expect("the event is created");
        assert!(
            created["conference_uri"]
                .as_str()
                .is_some_and(|uri| uri.starts_with("https://")),
            "{created}"
        );
        let create_request = fixture
            .requests()
            .into_iter()
            .find(|request| request.method == "POST")
            .expect("a create POST");
        assert_eq!(
            create_request
                .query
                .get("conferenceDataVersion")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            create_request.query.get("sendUpdates").map(String::as_str),
            Some("none"),
            "iterating on a time must not email the guests"
        );
        let body = create_request.json_body.expect("a create body");
        assert!(
            body.pointer("/conferenceData/createRequest/requestId")
                .and_then(Value::as_str)
                .is_some_and(|id| id.len() >= 32),
            "{body}"
        );

        harness
            .call(
                "google__calendar_event_update",
                json!({"event_id": "event-oneoff-1", "patch": {"location": "Room 2"}}),
            )
            .await
            .expect("the update lands");
        let patch = fixture
            .requests()
            .into_iter()
            .find(|request| request.method == "PATCH")
            .expect("a PATCH");
        assert_eq!(
            patch.query.get("conferenceDataVersion").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            patch.json_body.expect("a patch body"),
            json!({"location": "Room 2"}),
            "only the named fields are sent"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: calendar_event_create_admits_multiline_description
    ///
    /// A Calendar `description` lands in a JSON body field Google renders as
    /// a multi-line block — NOT in an RFC 822 header line. The published
    /// bound is `≤ 8192` bytes with no newline restriction (the tool's own
    /// arg schema says `{"type":"string","maxLength":8192}`), and an agenda
    /// is ordinarily multi-paragraph. Create and PATCH both carry the text
    /// VERBATIM, newlines and tabs included; the bytes that are never
    /// content — a NUL, a BEL — are still refused, before any request.
    ///
    /// Arm: route `description` / `patch.description` back through
    /// `validate_header_text` ⇒ `'\n'.is_control()` is true ⇒ both writes
    /// refuse and the `expect`s go red.
    #[tokio::test]
    async fn calendar_event_create_admits_multiline_description() {
        const AGENDA: &str = "Agenda\n\n1. Scope\n2. Risks\n\tand owners\n";
        const REVISED: &str = "Revised agenda\n\n1. Scope only\n";
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-description", claims_all("files")).await;

        harness
            .call(
                "google__calendar_event_create",
                json!({
                    "summary": "Design review",
                    "start": {"date_time": "2026-10-01T09:00:00Z", "time_zone": "UTC"},
                    "end": {"date_time": "2026-10-01T10:00:00Z", "time_zone": "UTC"},
                    "description": AGENDA
                }),
            )
            .await
            .expect("a multi-paragraph description is ordinary agent input");
        let created = fixture
            .requests()
            .into_iter()
            .find(|request| request.method == "POST")
            .expect("a create POST")
            .json_body
            .expect("a create body");
        assert_eq!(
            created["description"],
            json!(AGENDA),
            "the description reaches Google byte-for-byte: {created}"
        );

        harness
            .call(
                "google__calendar_event_update",
                json!({
                    "event_id": "event-oneoff-1",
                    "patch": {"description": REVISED}
                }),
            )
            .await
            .expect("a patched description is multi-line too");
        let patched = fixture
            .requests()
            .into_iter()
            .find(|request| request.method == "PATCH")
            .expect("a PATCH")
            .json_body
            .expect("a patch body");
        assert_eq!(patched, json!({"description": REVISED}), "{patched}");

        // The bound that IS real: a byte cap, and the control bytes that are
        // never legitimate body content. Both refuse before any request.
        let writes = |fixture: &DriveFixture| {
            fixture
                .requests()
                .into_iter()
                .filter(|request| request.method == "POST" || request.method == "PATCH")
                .count()
        };
        let before = writes(&fixture);
        for (description, expected) in [
            ("Agenda\u{7}bell".to_owned(), "control"),
            ("a".repeat(8193), "8192"),
        ] {
            let error = harness
                .call(
                    "google__calendar_event_create",
                    json!({
                        "summary": "Design review",
                        "start": {"date_time": "2026-10-01T09:00:00Z", "time_zone": "UTC"},
                        "end": {"date_time": "2026-10-01T10:00:00Z", "time_zone": "UTC"},
                        "description": description
                    }),
                )
                .await
                .expect_err("the remaining description bounds still bind");
            assert!(
                format!("{error:#}").contains(expected),
                "expected a '{expected}' refusal, got {error:#}"
            );
        }
        assert_eq!(
            writes(&fixture),
            before,
            "both refusals precede the request"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: calendar_delete_requires_scope_for_recurring
    ///
    /// A recurring instance without `scope` refuses and issues NO DELETE;
    /// `series` deletes the master, `instance` deletes the occurrence, and
    /// the result echoes the summary so the human can be told what went.
    /// The series MASTER named with `instance` refuses too — there is no
    /// occurrence to delete, and deleting the master takes the whole
    /// series.
    ///
    /// Arm: skip the pre-GET ⇒ the refusal cannot be computed ⇒ red. Arm:
    /// let master+`instance` fall through to the master id ⇒ a third
    /// DELETE appears ⇒ red.
    #[tokio::test]
    async fn calendar_delete_requires_scope_for_recurring() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-delete", claims_all("files")).await;
        let error = harness
            .call(
                "google__calendar_event_delete",
                json!({"event_id": "event-weekly-20260907T090000Z"}),
            )
            .await
            .expect_err("a recurring instance needs a scope");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::RecurringScopeRequired {
                event_id: "event-weekly-20260907T090000Z".to_owned()
            }),
            "{error:#}"
        );
        assert!(
            !fixture
                .requests()
                .iter()
                .any(|request| request.method == "DELETE"),
            "nothing is deleted while the agent has not decided"
        );

        // The MASTER named with `instance` refuses too: the id IS the
        // series, so honouring `instance` would DELETE every occurrence
        // while the agent believes it dropped one. Checked here, before
        // anything is deleted, so the refusal is measured against a master
        // that still exists.
        let error = harness
            .call(
                "google__calendar_event_delete",
                json!({
                    "event_id": "event-weekly-master",
                    "scope": "instance"
                }),
            )
            .await
            .expect_err("a master cannot be an occurrence");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::RecurringScopeRequired {
                event_id: "event-weekly-master".to_owned()
            }),
            "{error:#}"
        );
        assert!(
            !fixture
                .requests()
                .iter()
                .any(|request| request.method == "DELETE"),
            "a refused master+instance delete issues no DELETE"
        );

        let one = harness
            .call(
                "google__calendar_event_delete",
                json!({
                    "event_id": "event-weekly-20260907T090000Z",
                    "scope": "instance"
                }),
            )
            .await
            .expect("an instance delete");
        assert_eq!(one["deleted"], true);
        assert_eq!(one["event_id"], "event-weekly-20260907T090000Z");
        assert_eq!(one["summary"], "Weekly sync", "the summary is echoed back");

        let series = harness
            .call(
                "google__calendar_event_delete",
                json!({
                    "event_id": "event-weekly-20260914T090000Z",
                    "scope": "series"
                }),
            )
            .await
            .expect("a series delete");
        assert_eq!(
            series["event_id"], "event-weekly-master",
            "series retargets to the master: {series}"
        );
        let deletes = fixture
            .requests()
            .into_iter()
            .filter(|request| request.method == "DELETE")
            .map(|request| request.path)
            .collect::<Vec<_>>();
        assert_eq!(
            deletes,
            vec![
                "/calendar/v3/calendars/primary/events/event-weekly-20260907T090000Z".to_owned(),
                "/calendar/v3/calendars/primary/events/event-weekly-master".to_owned(),
            ],
            "the refused master+instance delete added no third DELETE"
        );
        harness.shutdown().await;
    }

    /// A dot segment never reaches the wire (DEF-1180).
    ///
    /// `encode_segment` leaves `.` verbatim, `GoogleHttp::url` concatenates
    /// base and path, and reqwest parses the result through `url::Url`,
    /// which applies WHATWG dot-segment normalization — so an admitted
    /// `event_id: ".."` would have sent the one `destructiveHint` tool in
    /// the family a `DELETE` against
    /// `/calendar/v3/calendars/<cal>/`, the calendars resource, after a GET
    /// on the same traversed path. The fixture's router matches exact
    /// segments and would merely 404, so the refusal is asserted where it
    /// belongs: BEFORE the first request.
    ///
    /// Arm: drop the `matches!(value, "." | "..")` refusal from
    /// `validate_path_token` ⇒ the calls stop refusing and `requests()` is
    /// no longer empty ⇒ red. MEASURED that way, through reqwest, on this
    /// tree: `google__calendar_event_delete {event_id: ".."}` recorded a
    /// single wire request `GET /calendar/v3/calendars/primary/` — the
    /// events segment gone — before the fixture's exact-segment router
    /// answered 404.
    #[tokio::test]
    async fn calendar_ids_refuse_a_dot_segment_before_any_request() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-dot-segment", claims_all("files")).await;
        for (tool, arguments) in [
            ("google__calendar_event_delete", json!({"event_id": ".."})),
            (
                "google__calendar_event_delete",
                json!({"calendar_id": "..", "event_id": "event-standup"}),
            ),
            ("google__calendar_event_delete", json!({"event_id": "."})),
            (
                "google__calendar_events",
                json!({"calendar_id": "..", "time_min": "2026-09-01T00:00:00Z", "time_max": "2026-09-08T00:00:00Z"}),
            ),
            (
                "google__calendar_event_update",
                json!({"event_id": "..", "patch": {"location": "Room 3"}}),
            ),
        ] {
            let error = harness
                .call(tool, arguments.clone())
                .await
                .expect_err("a dot segment is not a Calendar id");
            assert!(
                format!("{error:#}").contains("is not a Calendar id"),
                "{tool} {arguments}: {error:#}"
            );
        }
        assert!(
            fixture.requests().is_empty(),
            "no dot segment reached the wire: {:?}",
            fixture
                .requests()
                .into_iter()
                .map(|request| request.path)
                .collect::<Vec<_>>()
        );
        harness.shutdown().await;
    }

    /// The same rule for PATCH: a recurring event named without `scope`
    /// refuses, `series` retargets the write to the master, and the master
    /// named with `instance` refuses rather than rewriting every
    /// occurrence behind the agent's back.
    #[tokio::test]
    async fn calendar_update_requires_scope_for_recurring() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-update-scope", claims_all("files")).await;
        let error = harness
            .call(
                "google__calendar_event_update",
                json!({
                    "event_id": "event-weekly-20260907T090000Z",
                    "patch": {"location": "Room 3"}
                }),
            )
            .await
            .expect_err("a recurring instance needs a scope");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::RecurringScopeRequired {
                event_id: "event-weekly-20260907T090000Z".to_owned()
            }),
            "{error:#}"
        );
        assert!(
            !fixture
                .requests()
                .iter()
                .any(|request| request.method == "PATCH"),
            "nothing is written while the agent has not decided"
        );

        harness
            .call(
                "google__calendar_event_update",
                json!({
                    "event_id": "event-weekly-20260907T090000Z",
                    "patch": {"location": "Room 3"},
                    "scope": "series"
                }),
            )
            .await
            .expect("a series update");
        let patch = fixture
            .requests()
            .into_iter()
            .find(|request| request.method == "PATCH")
            .expect("a PATCH");
        assert_eq!(
            patch.path, "/calendar/v3/calendars/primary/events/event-weekly-master",
            "series retargets to the master"
        );

        // A master named without scope refuses too — it is recurring by
        // `recurrence`, not by `recurringEventId`.
        let error = harness
            .call(
                "google__calendar_event_update",
                json!({
                    "event_id": "event-weekly-master",
                    "patch": {"location": "Room 4"}
                }),
            )
            .await
            .expect_err("the master is recurring too");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::RecurringScopeRequired {
                event_id: "event-weekly-master".to_owned()
            }),
            "{error:#}"
        );

        // And the master named WITH `instance` refuses as well: there is no
        // occurrence to patch, so the write would silently rewrite every
        // one of them.
        let error = harness
            .call(
                "google__calendar_event_update",
                json!({
                    "event_id": "event-weekly-master",
                    "patch": {"location": "Room 5"},
                    "scope": "instance"
                }),
            )
            .await
            .expect_err("a master cannot be an occurrence");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::RecurringScopeRequired {
                event_id: "event-weekly-master".to_owned()
            }),
            "{error:#}"
        );
        let patches = fixture
            .requests()
            .into_iter()
            .filter(|request| request.method == "PATCH")
            .map(|request| request.path)
            .collect::<Vec<_>>();
        assert_eq!(
            patches,
            vec!["/calendar/v3/calendars/primary/events/event-weekly-master".to_owned()],
            "only the explicit `series` update wrote; neither refusal did"
        );
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: calendar_freebusy_bounds
    ///
    /// 21 people refuses `too_many_items`; a 15-day window refuses
    /// `window_too_wide{max_days:14}`; a valid question makes exactly one
    /// POST.
    ///
    /// Arm: drop either bound ⇒ the refusal does not fire ⇒ red.
    #[tokio::test]
    async fn calendar_freebusy_bounds() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-freebusy", claims_all("files")).await;
        let many = (0..21)
            .map(|index| format!("p{index}@example.test"))
            .collect::<Vec<_>>();
        let error = harness
            .call(
                "google__calendar_freebusy",
                json!({
                    "emails": many,
                    "time_min": "2026-09-01T00:00:00Z",
                    "time_max": "2026-09-02T00:00:00Z"
                }),
            )
            .await
            .expect_err("21 is over the bound");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::TooManyItems {
                argument: "emails".to_owned(),
                max: 20
            }),
            "{error:#}"
        );

        let error = harness
            .call(
                "google__calendar_freebusy",
                json!({
                    "emails": ["bob@example.test"],
                    "time_min": "2026-09-01T00:00:00Z",
                    "time_max": "2026-09-16T00:00:00Z"
                }),
            )
            .await
            .expect_err("15 days is too wide for free/busy");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::WindowTooWide {
                argument: "time_max".to_owned(),
                max_days: 14
            }),
            "{error:#}"
        );
        assert!(
            fixture.requests().is_empty(),
            "both refusals precede every request"
        );

        let answer = harness
            .call(
                "google__calendar_freebusy",
                json!({
                    "emails": ["bob@example.test"],
                    "time_min": "2026-09-01T00:00:00Z",
                    "time_max": "2026-09-08T00:00:00Z"
                }),
            )
            .await
            .expect("a valid free/busy question");
        assert!(
            answer["calendars"]["bob@example.test"]["busy"]
                .as_array()
                .is_some_and(|busy| !busy.is_empty()),
            "{answer}"
        );
        let requests = fixture.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/calendar/v3/freeBusy");
        assert_eq!(requests[0].method, "POST");
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: calendar_freebusy_silence_is_not_free
    ///
    /// The renderer must never present an address Google did not answer for,
    /// or could not read, as `busy: []`. Four shapes in one call: a key
    /// Google returned LOWER-CASED (the same mailbox, so it matches), a key
    /// Google OMITTED, a key Google answered with `errors` and no `busy`,
    /// and a key Google answered with `errors` AND an empty `busy: []` on
    /// the same entry — the shape its published freeBusy schema carries,
    /// and the one on which "read `busy` first" quietly says FREE. Only the
    /// first carries a busy list; the other three carry `busy: null` and an
    /// `errors` entry, which is what `skills/google-calendar-ops/SKILL.md`
    /// tells the agent to report rather than treat as free.
    ///
    /// Arms: render the absent key as `json!([])` again ⇒ the
    /// `absent@` assertions red; drop the `errors`-are-authoritative
    /// override from the `(busy, errors)` arm (render `busy` as given) ⇒
    /// the `blocked@` assertion reds.
    #[tokio::test]
    async fn calendar_freebusy_silence_is_not_free() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-freebusy-silence", claims_all("files")).await;
        let answer = harness
            .call(
                "google__calendar_freebusy",
                json!({
                    "emails": [
                        "Bob@example.test",
                        "absent@example.test",
                        "denied@example.test",
                        "blocked@example.test"
                    ],
                    "time_min": "2026-09-01T00:00:00Z",
                    "time_max": "2026-09-08T00:00:00Z"
                }),
            )
            .await
            .expect("a valid free/busy question");
        let calendars = &answer["calendars"];

        // The case-only difference is the same mailbox, and it keeps its
        // busy list rather than becoming a spurious error.
        assert!(
            calendars["Bob@example.test"]["busy"]
                .as_array()
                .is_some_and(|busy| !busy.is_empty()),
            "{answer}"
        );
        assert!(
            calendars["Bob@example.test"].get("errors").is_none(),
            "a matched calendar carries no synthesised error: {answer}"
        );

        // Omitted by Google: unknown, never free.
        assert_eq!(
            calendars["absent@example.test"]["busy"],
            Value::Null,
            "an unanswered address must not render an empty busy list: {answer}"
        );
        assert_eq!(
            calendars["absent@example.test"]["errors"][0]["reason"],
            json!("missing_in_response"),
            "{answer}"
        );

        // Answered with `errors` and no `busy`: also unknown, never free.
        assert_eq!(
            calendars["denied@example.test"]["busy"],
            Value::Null,
            "an errored calendar must not render an empty busy list: {answer}"
        );
        assert_eq!(
            calendars["denied@example.test"]["errors"][0]["reason"],
            json!("notFound"),
            "the upstream error survives verbatim: {answer}"
        );

        // Answered with `errors` AND `busy: []` on one entry. `errors` is
        // authoritative: an empty busy list next to an error is Google
        // saying it could not read the calendar, not that the person is
        // free, and rendering it as `[]` would double-book them.
        assert_eq!(
            calendars["blocked@example.test"]["busy"],
            Value::Null,
            "an errored calendar is unknown even when it also carries an empty busy list: {answer}"
        );
        assert_eq!(
            calendars["blocked@example.test"]["errors"][0]["reason"],
            json!("forbidden"),
            "the upstream error survives verbatim: {answer}"
        );
        harness.shutdown().await;
    }

    /// The list read re-checks its own bound and passes the default
    /// through, because native dispatch never enforces `input_schema`.
    #[tokio::test]
    async fn calendar_list_bounds_limit() {
        let fixture = DriveFixture::start().await;
        let harness = runtime_harness(&fixture, "cal-list", claims_all("files")).await;
        let error = harness
            .call("google__calendar_list", json!({"limit": 51}))
            .await
            .expect_err("51 is over the bound");
        assert!(format!("{error:#}").contains("limit must be"), "{error:#}");
        assert!(fixture.requests().is_empty());

        let answer = harness
            .call("google__calendar_list", json!({}))
            .await
            .expect("the calendar list reads");
        assert!(
            answer["calendars"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|row| row["primary"] == true)),
            "{answer}"
        );
        assert_eq!(
            fixture.requests()[0]
                .query
                .get("maxResults")
                .map(String::as_str),
            Some("20"),
            "the default is 20, sent explicitly"
        );
        harness.shutdown().await;
    }

    #[test]
    fn rfc3339_epoch_matches_known_instants_and_offsets() {
        assert_eq!(rfc3339_epoch_secs("1970-01-01T00:00:00Z", "t").unwrap(), 0);
        assert_eq!(
            rfc3339_epoch_secs("2026-09-23T00:00:00Z", "t").unwrap(),
            1_790_121_600
        );
        // The same instant, expressed with an offset.
        assert_eq!(
            rfc3339_epoch_secs("2026-09-23T02:00:00+02:00", "t").unwrap(),
            rfc3339_epoch_secs("2026-09-23T00:00:00Z", "t").unwrap()
        );
        assert_eq!(
            rfc3339_epoch_secs("2026-09-22T22:00:00-02:00", "t").unwrap(),
            rfc3339_epoch_secs("2026-09-23T00:00:00Z", "t").unwrap()
        );
        assert!(rfc3339_epoch_secs("not-a-time", "t").is_err());
        assert!(rfc3339_epoch_secs("2026-13-01T00:00:00Z", "t").is_err());
    }

    #[test]
    fn path_tokens_refuse_traversal_and_encode_the_rest() {
        assert!(validate_path_token("../../etc", "calendar_id", 256).is_err());
        // The SINGLE-segment dot segments, which the `/` rule above cannot
        // see. `encode_segment` leaves `.` verbatim, and reqwest parses the
        // concatenated URL through `url::Url`, which normalizes them away:
        // `/calendar/v3/calendars/<cal>/events/..` becomes
        // `/calendar/v3/calendars/<cal>/`. Refused here, before any request
        // (DEF-1180).
        assert!(validate_path_token("..", "event_id", 1024).is_err());
        assert!(validate_path_token(".", "event_id", 1024).is_err());
        assert!(validate_path_token("..", "calendar_id", 256).is_err());
        assert!(validate_path_token(".", "calendar_id", 256).is_err());
        // A dot segment is refused; an id that merely CONTAINS dots is not,
        // and a percent-encoded one is inert because `%` is re-encoded.
        assert_eq!(
            validate_path_token("..a", "event_id", 1024).expect("not a dot segment"),
            "..a"
        );
        assert_eq!(encode_segment("%2e%2e"), "%252e%252e");
        assert!(validate_path_token("a?b=c", "calendar_id", 256).is_err());
        assert!(validate_path_token("a b", "calendar_id", 256).is_err());
        assert!(validate_path_token("a\\b", "calendar_id", 256).is_err());
        assert!(validate_path_token("a\rb", "calendar_id", 256).is_err());
        // Structural bytes are refused; `#` is not one of them — Google
        // mints public calendar ids that carry it, and `encode_segment`
        // emits it as `%23`.
        assert_eq!(
            validate_path_token(
                "en.usa#holiday@group.v.calendar.google.com",
                "calendar_id",
                256
            )
            .expect("a public Google calendar id is a Calendar id"),
            "en.usa#holiday@group.v.calendar.google.com"
        );
        assert_eq!(
            encode_segment("en.usa#holiday@group.v.calendar.google.com"),
            "en.usa%23holiday%40group.v.calendar.google.com"
        );
        assert_eq!(encode_segment("primary"), "primary");
    }

    #[test]
    fn attendee_merge_is_case_insensitive_and_order_stable() {
        let existing = json!({"attendees":[
            {"email":"Alice@Example.test","responseStatus":"accepted"},
            {"email":"bob@example.test","responseStatus":"tentative","optional":true}
        ]});
        assert_eq!(
            merge_attendees(
                &existing,
                &[
                    "carol@example.test".to_owned(),
                    "BOB@example.test".to_owned()
                ],
                &["alice@EXAMPLE.test".to_owned()],
            ),
            vec![
                json!({"email":"bob@example.test","responseStatus":"tentative","optional":true}),
                json!({"email":"carol@example.test"}),
            ],
            "a differently-cased duplicate is not added twice, removal matches \
             case-insensitively, and a surviving guest keeps every field"
        );
    }
}
