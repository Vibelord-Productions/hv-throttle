---
name: google-docs-authoring
description: Author a Google Doc from a workspace file — Markdown for prose, DOCX when structure matters, HTML for tables — with google__drive_import convert_to document, then revise it with google__drive_update. Use when the human wants a Google Doc (not a Slides deck or a Sheet).
---

# Google Docs authoring

Read `google-workspace-tools` first: it carries the disclosure ritual, the
refusal table and the effect ladder. This skill is only the Docs recipe.

## Pick the source format

| Want | Write locally | Why |
| --- | --- | --- |
| Prose, headings, lists, links | `.md` | Converts cleanly; easiest to revise. |
| Precise styles, headers/footers, page breaks, tracked structure | `.docx` | Docs keeps Word structure better than Markdown. |
| Tables with merged cells or column widths | `.html` | Markdown tables lose widths; HTML keeps them. |

Keep the source under 5 MiB (`payload_too_large{max_bytes}` otherwise).
Link images by URL or compress them; embedded images are the usual reason a
DOCX crosses the cap.

## Create

1. `google__status` — confirm `connected`, the Drive write claim, and a
   usable `lease_state`.
2. Write the file in the workspace, e.g. `reports/weekly.md`.
3. Import once:

   ```json
   {"path": "reports/weekly.md", "convert_to": "document", "name": "Weekly report"}
   ```

   via `google__drive_import`. Keep `file_id` and `web_view_link`.
4. Give the human the `web_view_link`.

## Revise

Edit the local file, then `google__drive_update` with the SAME `file_id`:

```json
{"file_id": "<from the import>", "path": "reports/weekly.md"}
```

Under the `files` and `files_and_readall` profiles only files this
integration created can be updated; a Doc the human made elsewhere refuses
`integration_drive_scope_insufficient{profile}`. Say so and offer a new
import instead — never try to copy its content around the refusal.

## Read a Doc back

`google__drive_export` with `format: "md"` (or `docx`, `pdf`, `txt`, `html`)
and a workspace `dest_path`. `original` refuses on a Google-native Doc.
Export writes the workspace, so it needs the workspace grant
`integration:write` like every write.

## Checks before you report done

- The link you give is the `web_view_link` the tool returned, not one you
  built by hand.
- You imported once; the second pass was an update.
- You named the local source path and the Drive file in your message.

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
