#!/usr/bin/env python3
"""Propose Throttle terminal annotations for a workspace's .vscode/terminals.json.

Offline, one-time annotator (repo tool, never a runtime dependency; python3
stdlib only). Authority: docs/plans/workspace-session-registry-native-resume.md
sections 4.1-4.3 plus the measured extension facts in
tests/fixtures/context/terminals-extension/parser-tolerance.json — the file is
JSONC (comments and trailing commas tolerated), a parse failure silently
disables EVERY terminal, and the display name is the extension's identity key.

Modes:
  (default)   print the proposed root-level "throttle" object plus a unified
              diff of the surgical insertion, for human review
  --write     splice the object in as the first key of the root object,
              preserving every other byte (comments survive); refuses to write
              unless the spliced result re-parses with the same tolerant parser
  --check     exit 1 if the manifest is unannotated or any tmux field is
              null/TODO; exit 0 when fully annotated
  --force     propose (and with --write, replace) even when a root "throttle"
              object already exists
"""

import argparse
import difflib
import json
import re
import sys
from pathlib import Path

MAX_BYTES = 256 * 1024
HARNESSES = ("claude", "codex", "kimi", "opencode")
TODO_KEY = "TODO"
TODO_NOTE = "no explicit 'tmux -L <name>' / 'new-session -s <name>' pattern; fill in manually"
SOCKET_RE = re.compile(r"\btmux\b[^|;&\n]*?\s-L[ =]([A-Za-z0-9._-]+)")
SESSION_RES = (
    re.compile(r"\bnew-session\b[^|;&\n]*?\s-s[ =]([A-Za-z0-9._-]+)"),
    re.compile(r"-A\s+-s[ =]([A-Za-z0-9._-]+)"),
)


def strip_comments(text):
    """Drop // line and /* */ block comments outside string literals."""
    out, i, n, state = [], 0, len(text), "code"
    while i < n:
        c = text[i]
        if state == "code":
            if c == '"':
                state, _ = "str", out.append(c)
            elif c == "/" and text[i : i + 2] == "//":
                state, i = "line", i + 1
            elif c == "/" and text[i : i + 2] == "/*":
                state, i = "block", i + 1
            else:
                out.append(c)
        elif state == "str":
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                state = "code"
        elif state == "line":
            if c == "\n":
                state, _ = "code", out.append(c)
        elif state == "block":
            if c == "*" and text[i : i + 2] == "*/":
                state, i = "code", i + 1
            elif c == "\n":
                out.append(c)
        i += 1
    return "".join(out)


def strip_trailing_commas(text):
    """Drop a ',' whose next non-whitespace char is '}' or ']' (outside strings)."""
    out, i, n, in_str, esc = [], 0, len(text), False, False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str, _ = True, out.append(c)
        elif c == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            out.append(" " if j < n and text[j] in "}]" else ",")
        else:
            out.append(c)
        i += 1
    return "".join(out)


def parse_jsonc(text):
    """The extension's tiny-jsonc order: strict JSON first, stripped retry."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(strip_trailing_commas(strip_comments(text)))


def code_tokens(text):
    """Yield ("str", start, end, content) for string literals and ("ch", i, c)
    for code characters; comments are skipped entirely."""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            yield ("str", i, j + 1, text[i + 1 : j])
            i = j + 1
        elif c == "/" and text[i : i + 2] == "//":
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
        elif c == "/" and text[i : i + 2] == "/*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            yield ("ch", i, c)
            i += 1


def locate(text):
    """Return (root '{' index, span of an existing root-level "throttle"
    member including one trailing comma, or None)."""
    toks, root_open, depth = list(code_tokens(text)), None, 0
    for k, t in enumerate(toks):
        if t[0] == "ch" and t[2] in "{[":
            depth += 1
            if root_open is None and t[2] == "{":
                root_open = t[1]
        elif t[0] == "ch" and t[2] in "}]":
            depth -= 1
        elif t[0] == "str" and depth == 1 and t[3] == "throttle":
            j = k + 1
            while j < len(toks) and toks[j][0] == "ch" and toks[j][2].isspace():
                j += 1
            if j < len(toks) and toks[j][0] == "ch" and toks[j][2] == ":":
                return root_open, member_span(text, toks, k, j)
    if root_open is None:
        sys.exit("error: terminals.json has no root object")
    return root_open, None


def member_span(text, toks, key_idx, colon_idx):
    """Byte span of one root member: key through value plus a trailing comma."""
    j = colon_idx + 1
    while j < len(toks) and toks[j][0] == "ch" and toks[j][2].isspace():
        j += 1
    if j >= len(toks):
        sys.exit("error: malformed manifest (throttle key with no value)")
    t, end = toks[j], None
    if t[0] == "str":
        end = t[2]
    elif t[2] in "{[":
        depth = 0
        while j < len(toks):
            u = toks[j]
            if u[0] == "ch" and u[2] in "{[":
                depth += 1
            elif u[0] == "ch" and u[2] in "}]":
                depth -= 1
                if depth == 0:
                    end = u[1] + 1
                    break
            j += 1
    else:  # scalar: runs to the next ',' or '}' at this level
        while j < len(toks) and not (toks[j][0] == "ch" and toks[j][2] in ",}"):
            j += 1
        end = toks[j][1] if j < len(toks) else None
    if end is None:
        sys.exit("error: malformed manifest (unterminated throttle value)")
    start, k = toks[key_idx][1], end
    while k < len(text) and text[k] in " \t":
        k += 1
    return (start, k + 1) if k < len(text) and text[k] == "," else (start, end)


def splice(original, proposal):
    """Insert (or replace) the "throttle" member as the root object's first
    key by pure text splice: every other original byte survives."""
    root_open, existing = locate(original)
    text = original
    if existing is not None:
        text = text[: existing[0]] + text[existing[1] :]
        root_open, _ = locate(text)
    rendered = json.dumps(proposal, indent=2).replace("\n", "\n  ")
    insert = f'\n  "throttle": {rendered},'
    nxt = next(
        (t for t in code_tokens(text[root_open + 1 :]) if not (t[0] == "ch" and t[2].isspace())),
        None,
    )
    if nxt is not None and nxt[0] == "ch" and nxt[2] == "}":
        insert = insert[:-1]  # otherwise-empty root object: no trailing comma
    return text[: root_open + 1] + insert + text[root_open + 1 :]


def slugify(name, used):
    slug = re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-.") or "terminal"
    candidate, k = slug[:64], 2
    while candidate in used:
        candidate, k = f"{slug[:60]}-{k}", k + 1
    used.add(candidate)
    return candidate


def command_text(terminal):
    parts = [terminal.get("command")]
    commands = terminal.get("commands")
    if isinstance(commands, list):
        parts.extend(commands)
    return " ".join(p for p in parts if isinstance(p, str))


def propose(config):
    entries, used = {}, set()
    terminals = config.get("terminals")
    for terminal in terminals if isinstance(terminals, list) else []:
        if not isinstance(terminal, dict) or not isinstance(terminal.get("name"), str):
            continue
        name = terminal["name"]
        if name in entries:  # the extension's identity key is already broken
            print(f"warning: duplicate terminal name {name!r} skipped", file=sys.stderr)
            continue
        cmd = command_text(terminal)
        socket = SOCKET_RE.search(cmd)
        session = next((m for rx in SESSION_RES if (m := rx.search(cmd))), None)
        entry = {"bindingId": slugify(name, used)}
        harnesses = sorted(h for h in HARNESSES if re.search(rf"\b{h}\b", cmd))
        if harnesses:
            entry["expectedHarnesses"] = harnesses
        tmux = {
            "socketName": socket.group(1) if socket else None,
            "sessionName": session.group(1) if session else None,
        }
        if tmux["socketName"] is None or tmux["sessionName"] is None:
            tmux[TODO_KEY] = TODO_NOTE
        entry["tmux"] = tmux
        entries[name] = entry
    return {"terminalBindingsVersion": 1, "terminals": entries}


def check(config):
    throttle = config.get("throttle")
    if not isinstance(throttle, dict):
        return 1, "unannotated: no root throttle object"
    terminals = throttle.get("terminals")
    if not isinstance(terminals, dict) or not terminals:
        return 1, "unannotated: empty throttle.terminals"
    for name, entry in terminals.items():
        tmux = entry.get("tmux") if isinstance(entry, dict) else None
        if not isinstance(tmux, dict):
            return 1, f"incomplete: {name!r} has no tmux object"
        if TODO_KEY in tmux or not tmux.get("socketName") or not tmux.get("sessionName"):
            return 1, f"incomplete: {name!r} tmux is null/TODO"
    return 0, f"annotated: {len(terminals)} terminal(s)"


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("workspace_root", type=Path, help="workspace root to annotate")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="splice the annotation in")
    mode.add_argument("--check", action="store_true", help="verify complete annotation")
    parser.add_argument("--force", action="store_true", help="proceed when already annotated")
    args = parser.parse_args()

    path = args.workspace_root / ".vscode" / "terminals.json"
    if not path.is_file():
        sys.exit(f"error: {path} not found")
    raw = path.read_text(encoding="utf-8")
    if len(raw.encode("utf-8")) > MAX_BYTES:
        sys.exit(f"error: {path} exceeds the {MAX_BYTES}-byte bound")
    try:
        config = parse_jsonc(raw)
    except json.JSONDecodeError as err:
        sys.exit(
            f"error: {path} does not parse even tolerantly ({err}); the extension "
            "is already silently rejecting it — repair it by hand first"
        )
    if not isinstance(config, dict):
        sys.exit(f"error: {path} root is not an object")

    if args.check:
        code, message = check(config)
        print(message)
        sys.exit(code)

    if isinstance(config.get("throttle"), dict) and not args.force:
        print("already annotated")
        sys.exit(0)

    proposal = propose(config)
    new_text = splice(raw, proposal)
    # Measured extension fact: a parse failure silently disables every
    # terminal, so the spliced result must survive the same tolerant parse
    # BEFORE it may replace the manifest (or even be proposed).
    try:
        reparsed = parse_jsonc(new_text)
    except json.JSONDecodeError as err:
        sys.exit(f"error: refusing — the spliced result does not parse ({err})")
    if reparsed.get("throttle") != proposal:
        sys.exit("error: refusing — the spliced result lost or mangled the annotation")

    if args.write:
        path.write_text(new_text, encoding="utf-8")
        print(f"annotated {path}")
    else:
        print(json.dumps({"throttle": proposal}, indent=2))
        sys.stdout.writelines(
            difflib.unified_diff(
                raw.splitlines(keepends=True),
                new_text.splitlines(keepends=True),
                fromfile=str(path),
                tofile=f"{path} (proposed)",
            )
        )


if __name__ == "__main__":
    main()
