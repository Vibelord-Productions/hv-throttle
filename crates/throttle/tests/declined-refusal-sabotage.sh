#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for VIBE-3682 part 1b: a declined call hands the engine the
# provider's refusal, and its explanation, outside text, is cleaned and
# bounded for the outcome and never reaches a log line. Each plant puts one
# wrong shape back:
#   P1 the explanation keeps its control characters (the cleaner skipped);
#   P2 the outcome carries no refusal again (read by the plain decline and
#      by a decline after part of an answer, testing's F-c22-1);
#   P3 the explanation is written on the "native call ended" line.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
route_file=crates/throttle/src/native_inference.rs
stream_file=crates/throttle/src/native_inference/stream.rs

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

ROUTE = "crates/throttle/src/native_inference.rs"
STREAM = "crates/throttle/src/native_inference/stream.rs"
PLANTS = {
    "P1": (
        STREAM,
        "        let c = if c.is_control() && c != '\\n' && c != '\\t' {\n",
        "        let c = if false && c.is_control() && c != '\\n' && c != '\\t' { // PLANTED: no cleaning\n",
    ),
    "P2": (
        ROUTE,
        "        refusal: provider_refusal(decoder),\n",
        "        refusal: {\n            let _ = provider_refusal(decoder);\n            None // PLANTED: no refusal\n        },\n",
    ),
    "P3": (
        ROUTE,
        "            stop_category = %stop_category_word(decoder.stop_details()),\n",
        "            stop_category = %stop_category_word(decoder.stop_details()),\n"
        "            explanation = ?decoder.refusal_explanation(), // PLANTED: the explanation logged\n",
    ),
}

mode = sys.argv[1]
if mode == "count":
    for label, (path, old, _) in PLANTS.items():
        count = Path(path).read_text().count(old)
        if count != 1:
            print(f"{label} anchor occurs {count} times in {path}, not once")
            sys.exit(1)
elif mode == "put":
    label = sys.argv[2]
    path, old, new = PLANTS[label]
    text = Path(path).read_text()
    if text.count(old) != 1:
        raise SystemExit(f"{label} anchor does not occur once")
    Path(path).write_text(text.replace(old, new))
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/declined-refusal-sabotage"
mkdir -p "$out"
cp "$route_file" "$out/route.original"
cp "$stream_file" "$out/stream.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a failed
    # restore or a failed closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/route.original" "$route_file" || ! cp "$out/stream.original" "$stream_file"; then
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
DECLINED="$T::a_declined_call_completes_with_the_providers_refusal"
LINE="$T::a_refusal_logs_its_category_as_a_closed_word_and_never_its_explanation"
AFTER="$T::a_decline_after_answer_text_keeps_the_text_and_ends_refused"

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
    cp "$out/route.original" "$route_file"
    cp "$out/stream.original" "$stream_file"
    cmp -s "$out/route.original" "$route_file" && cmp -s "$out/stream.original" "$stream_file" \
        || { echo "STATUS $1=restore_failed" >&2; exit 1; }
    echo "STATUS $1=restored"
}

planted() {
    plants put "$1" > "$out/$1.plant.log" 2>&1
    if cmp -s "$out/route.original" "$route_file" && cmp -s "$out/stream.original" "$stream_file"; then
        echo "STATUS $1=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $1=planted"
}

run_test baseline_declined "$DECLINED" ok
run_test baseline_line "$LINE" ok
run_test baseline_after "$AFTER" ok

planted P1
run_test P1 "$DECLINED" FAILED
restore P1

planted P2
run_test P2 "$DECLINED" FAILED
run_test P2_after "$AFTER" FAILED
restore P2

planted P3
run_test P3 "$LINE" FAILED
restore P3

test "$tests" -eq 7
test "$reds" -eq 4
echo "plants=3 red_by_name=$reds"
