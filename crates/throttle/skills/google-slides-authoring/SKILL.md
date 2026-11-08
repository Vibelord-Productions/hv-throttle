---
name: google-slides-authoring
description: Author a Google Slides deck from a workspace PPTX with google__drive_import convert_to presentation, keep it under the 5 MiB source cap, and read it back as PDF with google__drive_export. Use when the human wants a Google Slides deck.
---

# Google Slides authoring

Read `google-workspace-tools` first: it carries the disclosure ritual, the
refusal table and the effect ladder. This skill is only the Slides recipe.

## The source is always PPTX

Google Slides converts from `.pptx` only. Build the deck locally as PPTX
(16:9, one idea per slide, speaker notes in the notes pane). Markdown and
HTML do not convert to Slides; a request that names them gets a PPTX first.

## Stay under 5 MiB

The multipart upload cap is 5 MiB (`payload_too_large{max_bytes}` above
it). Decks cross it through images:

- export images at the size they are shown (1920 px wide is enough for a
  full-bleed 16:9 slide);
- prefer JPEG for photos and PNG only for flat graphics;
- remove unused layouts and hidden slides before import.

## Create

1. `google__status` — confirm `connected`, the Drive write claim, and a
   usable `lease_state`.
2. Build `decks/review.pptx` in the workspace.
3. Import once:

   ```json
   {"path": "decks/review.pptx", "convert_to": "presentation", "name": "Quarterly review"}
   ```

   via `google__drive_import`. Keep `file_id` and `web_view_link`.
4. Give the human the `web_view_link`.

## Revise

Edit the local PPTX and `google__drive_update` the same `file_id`. Edits the
human made in Slides are REPLACED by the update — ask before overwriting a
deck they have touched. Under `files` / `files_and_readall` only decks this
integration created can be updated.

## Read back

`google__drive_export` with `format: "pdf"` to check layout, or `pptx` to
continue editing locally; `txt` gives the slide text only. `original`
refuses on a Google-native deck.

## Checks before you report done

- The PPTX opened without repair prompts locally before import.
- The source was under 5 MiB.
- You gave the returned `web_view_link` and named the local PPTX.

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
