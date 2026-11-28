#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for the VIBE-3682 review (class C): the terminal line logs the
# provider's stop reason as a closed word, never the raw string. Each plant
# puts one wrong shape back:
#   P1 the raw word is logged with Display again (the reviewed shape);
#   P2 an unknown word is kept beside `other` but not escaped.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
gate_file=crates/throttle/src/native_inference.rs

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

PATH = "crates/throttle/src/native_inference.rs"
PLANTS = {
    "P1": (
        "        let (stop, stop_raw) = stop_word(decoder.stop_reason());\n"
        "        tracing::info!(\n"
        "            request_id = %context.request_id(),\n"
        "            stop_reason = %stop,\n"
        "            stop_raw = stop_raw.as_deref().map(tracing::field::display),\n",
        "        let (stop, stop_raw) = stop_word(decoder.stop_reason());\n"
        "        let _ = (stop, stop_raw); // PLANTED: the provider's raw word with Display\n"
        "        tracing::info!(\n"
        "            request_id = %context.request_id(),\n"
        "            stop_reason = %decoder.stop_reason().unwrap_or(\"none\"),\n",
    ),
    "P2": (
        "            shown.extend(c.escape_default());\n",
        "            shown.push(c); // PLANTED: the unknown word unescaped\n",
    ),
}

mode = sys.argv[1]
if mode == "count":
    text = Path(PATH).read_text()
    for label, (old, _) in PLANTS.items():
        count = text.count(old)
        if count != 1:
            print(f"{label} anchor occurs {count} times, not once")
            sys.exit(1)
elif mode == "put":
    label = sys.argv[2]
    old, new = PLANTS[label]
    text = Path(PATH).read_text()
    if text.count(old) != 1:
        raise SystemExit(f"{label} anchor does not occur once")
    Path(PATH).write_text(text.replace(old, new))
else:
    raise SystemExit("mode is count or put")
PY
}

if [ "${1:-}" = "--anchors" ]; then
    if why=$(plants count); then
        echo "ANCHORS $called_as ok"
        exit 0
    fi
    echo "ANCHORS $called_as cannot be planted: $why"
    exit 1
fi

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/stop-word-raw-sabotage"
mkdir -p "$out"
cp "$gate_file" "$out/native_inference.rs.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a failed
    # restore or a failed closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/native_inference.rs.original" "$gate_file"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --lib --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

T=native_inference::tests
LINE="$T::a_stop_reason_holding_a_newline_and_an_escape_logs_one_line_with_neither_raw"
WORD="$T::the_logged_stop_word_is_closed_and_an_unknown_word_is_escaped_and_cut"
ENDED="$T::a_completed_call_logs_its_stop_reason_and_block_counts_once"

tests=0
reds=0
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label.log"
    local want="test $name ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p throttle --lib --no-fail-fast -- "$name" --exact \
        > "$log" 2>&1 || true
    if grep -Fq "$want" "$log"; then
        if [ "$expected" = "FAILED" ]; then
            reds=$((reds + 1))
            echo "STATUS $label=... RED AS PLANTED"
        else
            echo "STATUS $label=ok"
        fi
        return 0
    fi
    echo "STATUS $label=FAILED"
    return 1
}

restore() {
    cp "$out/native_inference.rs.original" "$gate_file"
    cmp -s "$out/native_inference.rs.original" "$gate_file" \
        || { echo "STATUS $1=restore_failed" >&2; exit 1; }
    echo "STATUS $1=restored"
}

planted() {
    plants put "$1" > "$out/$1.plant.log" 2>&1
    if cmp -s "$out/native_inference.rs.original" "$gate_file"; then
        echo "STATUS $1=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $1=planted"
}

run_test baseline_line "$LINE" ok
run_test baseline_word "$WORD" ok
run_test baseline_ended "$ENDED" ok

planted P1
run_test P1 "$LINE" FAILED
run_test P1_ended "$ENDED" ok
restore P1

planted P2
run_test P2 "$LINE" FAILED
run_test P2_word "$WORD" FAILED
restore P2

test "$tests" -eq 7
test "$reds" -eq 3
echo "plants=2 red_by_name=$reds"
