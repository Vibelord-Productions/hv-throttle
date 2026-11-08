---
name: gmail-ops
description: Search, read, draft and send mail as the connected human through Throttle's google__gmail_* tools. Use when a task needs to find a message, read its text, compose a reply, attach a workspace file, or send a draft the human has approved.
---

# Gmail operations

You are composing and sending mail **as a person**, with their name on it.
A message you send cannot be recalled, and the people who receive it will
answer the human, not you. Read [`google-workspace-tools`](../google-workspace-tools/SKILL.md)
first; this skill is the Gmail half of it.

## The draft-first law

`google__gmail_send` takes `{draft_id}` and nothing else. There is no way to
compose and send in one call, and that is on purpose.

1. `google__gmail_draft` — compose. It returns `draft_id`, `message_id`,
   `thread_id`, the recipients and the byte count. Nothing has been sent.
2. Show the human what you wrote: the recipients, the subject, the body, and
   any attachment names. Quote it; do not summarise it.
3. Only when they say send: `google__gmail_send {draft_id}`.

If they want changes, draft again and send the NEW `draft_id`. A draft sends
once; a second send of the same id refuses with a 404-shaped upstream error.

## Searching

`google__gmail_search {query, label_ids?, limit 1..25 = 10, page_token?}`
takes Gmail's own query language:

- `from:someone@example.com`, `to:`, `cc:`
- `subject:invoice`
- `after:2026/09/01 before:2026/10/01` (dates, not timestamps)
- `has:attachment`, `is:unread`, `in:anywhere`, `label:client-work`
- quote phrases: `subject:"quarterly review"`

Each hit carries `message_id`, `thread_id`, `from`, `to`, `subject`, `date`,
`snippet` and `label_ids` — enough to decide which one to open. Narrow the
query before you raise `limit`; a wide search costs the human's quota.

## Reading one message

`google__gmail_get {message_id, format = "text", max_body_bytes = 262144}`.

- `format: "text"` returns the plain-text body. An HTML-only message is
  stripped to text for you — do not ask for markup and do not parse it.
- The body is bounded at **256 KiB**. A longer message comes back cut on a
  character boundary with `truncated: true`. When that happens, say so to the
  human rather than summarising a message you only half read; pass a smaller
  `max_body_bytes` if you only need the opening.
- `attachments` lists `attachment_id`, `filename`, `mime_type` and `size`.
  **The bytes are never fetched.** There is no tool that downloads a mail
  attachment. If the human needs one, tell them to open the message.
- `headers` carries `Message-ID`, `References` and the rest — you do not need
  to read them to reply; pass `reply_to_message_id` instead.

## Drafting

`google__gmail_draft {to, cc?, bcc?, subject, body_text | body_markdown,
reply_to_message_id?, attachments?}`.

- `to` is required, 1..50 addresses; `cc` and `bcc` at most 50 each. Each
  entry is ONE plain address — no display names, no angle brackets, no
  comma-separated lists inside one string.
- Exactly one of `body_text` or `body_markdown`, at most 256 KiB. Both go out
  as plain text; Markdown will be READ as Markdown source by the recipient,
  so use it only when they expect it.
- `subject` is 1..998 bytes and cannot contain a newline.
- **Threading:** pass `reply_to_message_id` and the draft joins the original
  thread with the right `In-Reply-To` and `References`. The reply also
  INHERITS the original's subject (`Re: <original>`) — Gmail threads a reply
  only when the subject matches, so your own `subject` is ignored on a reply;
  put what you wanted to say in the body. Do not hand-build those headers.
  The answer carries `threaded`: `false` means the reply could not be
  threaded (the original's `Message-ID` was unusable) and landed in the new
  `thread_id` the answer reports — say so rather than telling the human it
  is on the old thread.
- **Attachments come from this workspace only**, at most 10 files, and the
  WHOLE message — body plus base64-encoded attachments — is at most 5 MiB. A
  `..`, an absolute path or a symlink out of the workspace refuses
  `path_outside_workspace`. Over the size, you get
  `payload_too_large{max_bytes}` before anything is uploaded: compress,
  split, or put the file in Drive with `google__drive_import` and send the
  link instead. That is usually the better answer anyway.
- No `From:` is ever set here; Gmail fills it from the human's account.

## Who turned it off

Gmail carries three separate claims, and a human may hold any of them back:
`gmail_read`, `gmail_draft` and `gmail_send`. Letting an agent compose is not
letting it send.

`integration_write_disabled{by}` on a send names who disabled it — `user`
(their own toggle, fixable at `connect_url`), `org` or `team` (an admin's
ceiling; the human's toggle cannot override it), or `unknown`. **Gmail-send
refusals render `unknown` today** because the lease wire carries provenance
for the Drive toggle only. `unknown` means "the platform did not say" — send
the human to `connect_url`, which shows whose setting it is. Never guess
`user`: telling someone to flip a switch an admin's policy overrides wastes
their time and hides the real owner.

## Refusals you will see

| Code | What to do |
| --- | --- |
| `integration_not_connected` | Ask the human to connect Google at `connect_url` (`/user#connected-accounts`). |
| `integration_agent_access_off` | Ask them to turn on agent access at `connect_url`. |
| `integration_product_not_connected{products_required}` | Gmail is not enabled for this agent. Ask them to enable it at `connect_url`. |
| `integration_write_disabled{by}` | See above. Report `by` honestly, including `unknown`. |
| `integration_revoked{revoked_by}` | The connection was revoked; the human reconnects at `connect_url`. |
| `integration_reconnect_required` | Google needs fresh consent; the human reconnects at `connect_url`. |
| `integration_session_expired` | Run `throttle-rc login`. |
| `integration_lease_refused{retryable,state}` | Retry once after `google__status`; then tell the operator. On `state:"deadline_exceeded"` the call ran out of time, so narrow the query or lower `limit` before retrying; on `state:"busy"` simply retry. |
| `payload_too_large{max_bytes}` | The draft is over 5 MiB, or a body is over 256 KiB. Shrink it or link to Drive. |
| `too_many_items{argument,max}` | Shorten the named list and send in batches. |
| `path_outside_workspace` | Attach a workspace-relative path with no `..` and no symlink out. |
| `upstream_rate_limited{retry_after_secs}` | Wait `retry_after_secs`, retry once. |
| "workspace lacks operator grant `integration:write`" | The operator runs `throttle-rc tools grant <alias> integration:write`; you cannot. |

Always read `connect_url` from `google__status`. Never write a host into a
message to the human.

## Hard rules

- Draft, show, then send. Never send a draft the human has not seen.
- Never `bcc` someone the human did not name.
- Never fetch attachment bytes; there is no tool for it.
- Never paste or log a token, and never work around a refusal.
- Report what you sent — recipients, subject, and the `message_id` — in your
  final message.

References: [`references/draft-and-send.md`](references/draft-and-send.md).
