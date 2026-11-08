# Drafting and sending: the exact shapes

Every argument object is closed (`additionalProperties: false`). The bounds
below are re-checked in Rust before any request, because native dispatch does
not enforce the schema.

## `google__gmail_search` — Read, `gmail_read`

```json
{"query": "from:colleague@example.com has:attachment", "limit": 10}
```

| Argument | Bound |
| --- | --- |
| `query` | required, 1..512 bytes |
| `label_ids` | at most 10, each ≤ 64 bytes |
| `limit` | 1..25, default 10 |
| `page_token` | ≤ 1024 bytes |

Returns `{messages: [{message_id, thread_id, from, to, subject, date,
snippet, label_ids}], next_page_token}`. One metadata read happens per hit,
so `limit` is what the call actually costs.

## `google__gmail_get` — Read, `gmail_read`

```json
{"message_id": "18f...", "format": "text", "max_body_bytes": 262144}
```

| Argument | Bound |
| --- | --- |
| `message_id` | required, 1..256 |
| `format` | `metadata` or `text`, default `text` |
| `max_body_bytes` | 1..262144, default 262144 |

Returns `{message_id, thread_id, snippet, label_ids, headers, attachments,
body?, truncated?, body_from_html?}`.

- `text/plain` is preferred; an HTML-only message is stripped to text and
  `body_from_html` is true.
- `truncated: true` means the body was cut at `max_body_bytes` on a character
  boundary. Say so; do not present a truncated message as the whole one.
- `attachments` is `[{attachment_id, filename, mime_type, size}]` and is a
  LIST, not a download. No tool in this family fetches attachment bytes.
- `format: "metadata"` returns no `body` at all.

## `google__gmail_draft` — Write, `gmail_draft` + `integration:write`

```json
{
  "to": ["colleague@example.com"],
  "subject": "Weekly numbers",
  "body_markdown": "## Weekly\n\nAttached.\n",
  "reply_to_message_id": "18f...",
  "attachments": ["reports/weekly.csv"]
}
```

| Argument | Bound |
| --- | --- |
| `to` | required, 1..50 plain addresses |
| `cc`, `bcc` | at most 50 each |
| `subject` | required, 1..998 bytes, no newline; IGNORED on a reply (see Threading) |
| `body_text` / `body_markdown` | exactly one, ≤ 256 KiB |
| `reply_to_message_id` | ≤ 256 |
| `attachments` | at most 10 workspace-relative paths, ≤ 1024 bytes each |

Returns `{draft_id, message_id, thread_id, to, subject, bytes}`, plus
`threaded` on a reply. The built message is never returned.

**Threading.** Gmail puts a reply on a thread only when all three of these
hold: the `threadId`, the RFC 2822 `In-Reply-To`/`References` headers, and a
`Subject` matching the thread's. With `reply_to_message_id` the tool reads
the original's `Message-ID`, `References` and `Subject` first, then sets
`In-Reply-To: <original Message-ID>`,
`References: <original References> <original Message-ID>`, puts the draft on
the original's thread, and gives it the ORIGINAL's subject with a `Re: `
prefix. Your own `subject` argument is not used on a reply — a reply titled
with your words would start a thread of its own — so say what you mean in the
body. The answer reports the subject the draft really carries.

Those three upstream values are whatever the SENDER of the original put
there, so the tool admits them only if they can safely be one header line:
empty, over-long (`References` over 8 KiB) or control-bearing values are
DROPPED rather than copied. Dropping the `Message-ID` costs the reply its
threading, and the tool says so: the answer carries `threaded: false` and a
`thread_id` that is a NEW thread. Do not tell the human the mail is on the
old thread when it is not — offer to send it as a fresh message, or ask them
to reply by hand.

**Size.** The TOTAL RFC 822 message — headers, body, and attachments after
base64 encoding — must be at most **5 MiB** (`5242880`). Base64 grows a file
by about a third, so roughly 3.7 MiB of source fits. Over it, the tool
refuses `payload_too_large{max_bytes: 5242880}` before a single byte is
uploaded. Attach nothing you could link instead: `google__drive_import` plus
the `web_view_link` is cheaper for everyone.

**Paths.** Attachments are read from the bound workspace with the same rules
`google__drive_import` uses: no `..`, no absolute path, no symlink pointing
out. Any of those refuses `path_outside_workspace`.

## `google__gmail_send` — Write, destructive, `gmail_send` + `integration:write`

```json
{"draft_id": "r-88..."}
```

`draft_id` is the ONLY property, and it is required. Returns
`{message_id, thread_id, label_ids}`.

This is the one call in the family that puts something in another person's
inbox. It is annotated `destructiveHint: true`, it is not undoable, and a
draft sends once — a repeat is an upstream 404.

## What the gateway enforces, and what it does not

The draft-first law is enforced HERE, at Throttle's gateway. Google's own
`gmail.compose` scope would also permit sending a draft directly, so a
different client holding the same grant is not bound by this rule. That is a
recorded, accepted residual (`DEF-730`): the law protects the human from the
agent's mistakes, not from every possible client.

Truth label: these shapes are proven against an in-process fixture only. No
request from this code has reached Gmail; the first real send is Demo D2 at
operator gate O-G5.
