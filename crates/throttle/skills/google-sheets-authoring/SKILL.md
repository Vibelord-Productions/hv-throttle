---
name: google-sheets-authoring
description: Author a Google Sheet from a workspace CSV (one table) or XLSX (several sheets) with google__drive_import convert_to spreadsheet, and bring Sheet data back with google__drive_export format csv. Use when the human wants a Google Sheet or data from one.
---

# Google Sheets authoring

Read `google-workspace-tools` first: it carries the disclosure ritual, the
refusal table and the effect ladder. This skill is only the Sheets recipe.

## Pick the source format

| Want | Write locally |
| --- | --- |
| One table, values only | `.csv` (UTF-8, header row, comma-separated) |
| Several sheets, formulas, number formats, frozen header | `.xlsx` |

Keep the source under 5 MiB (`payload_too_large{max_bytes}` otherwise);
split very large data into several files or summarise it first.

## Create

1. `google__status` — confirm `connected`, the Drive write claim, and a
   usable `lease_state`.
2. Write `data/results.csv` (or `.xlsx`) in the workspace.
3. Import once:

   ```json
   {"path": "data/results.csv", "convert_to": "spreadsheet", "name": "Results"}
   ```

   via `google__drive_import`. Keep `file_id` and `web_view_link`.
4. Give the human the `web_view_link`.

## Bring data back

`google__drive_export` with `format: "csv"` exports the FIRST sheet only;
use `format: "xlsx"` for every sheet. Both need the workspace grant
`integration:write` because export writes the workspace. Pass
`overwrite: true` only when you mean to replace the local file.

## Revise

Regenerate the local file and `google__drive_update` the same `file_id`.
An update replaces the whole Sheet, including edits the human made in the
browser — ask first. Under `files` / `files_and_readall` only Sheets this
integration created can be updated.

## Checks before you report done

- Numbers are numbers in the source (no thousands separators in CSV, no
  currency symbols in value cells).
- Dates are ISO 8601 (`2026-09-23`) so Sheets parses them as dates.
- You gave the returned `web_view_link` and named the local source.

## When a `google__*` tool refuses

The full table lives in
[`google-workspace-tools`](../google-workspace-tools/SKILL.md); these are the
codes you will meet here. `connect_url` always comes from `google__status`
(the connected-accounts panel, `/user#connected-accounts`) — never a host you
wrote yourself.

| Code | What to do |
| --- | --- |
| `integration_not_connected` | Ask the human to connect Google at `connect_url`. |
| `integration_agent_access_off` | Ask them to turn on agent access at `connect_url`. |
| `integration_product_not_connected{products_required}` | Ask them to enable the named product at `connect_url`. |
| `integration_write_disabled{by}` | `user` = their own toggle; `org`/`team` = an admin's ceiling; `unknown` = the platform did not say. Send them to `connect_url` rather than guessing. |
| `integration_revoked{revoked_by}` / `integration_reconnect_required` | The human reconnects at `connect_url`. |
| `integration_session_expired` | Run `throttle-rc login`. |
| `integration_lease_refused{retryable,state}` | Retry once after `google__status`; then tell the operator. |
| `integration_drive_scope_insufficient{profile}` | Ask an admin to widen the Drive scope profile, or open the file via Drive first. |
| `payload_too_large{max_bytes}` | Shrink the source below `max_bytes`. |
| "workspace lacks operator grant `integration:write`" | The operator runs `throttle-rc tools grant <alias> integration:write`; you cannot. |
