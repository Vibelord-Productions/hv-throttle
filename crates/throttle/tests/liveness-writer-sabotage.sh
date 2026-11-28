#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for VIBE-3629 M2: the native route writes liveness lines to a reader
# that takes them while the provider's stream is quiet, and to no other.
#   P1 the writer is never armed: a quiet call sends nothing to any reader;
#   P2 the writer is armed for every reader, asked or not.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
source_file=crates/throttle/src/proxy.rs

plants() {
    python3 -I - "$source_file" "$@" <<'PY'
import sys
from pathlib import Path

PLANTS = {
    "P1": (
        "            liveness_every: takes_liveness\n",
        "            liveness_every: false\n",
    ),
    "P2": (
        "    let takes_liveness = req\n",
        "    let takes_liveness = true || req\n",
    ),
}

path = Path(sys.argv[1])
mode = sys.argv[2]
text = path.read_text()
if mode == "count":
    for label, (old, _) in PLANTS.items():
        count = text.count(old)
        if count != 1:
            print(f"{label} anchor occurs {count} times, not once")
            sys.exit(1)
elif mode == "put":
    label = sys.argv[3]
    old, new = PLANTS[label]
    if text.count(old) != 1:
        raise SystemExit(f"{label} anchor does not occur once")
    path.write_text(text.replace(old, new))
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/liveness-writer-sabotage"
mkdir -p "$out"
cp "$source_file" "$out/proxy.rs.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a
    # failed restore or closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/proxy.rs.original" "$source_file"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --features "sqlite test-support" --test native_inference_route --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

TOOL=a_quiet_tool_input_sends_liveness_lines_to_a_reader_that_takes_them
THINK=a_silent_thinking_block_sends_liveness_lines_to_a_reader_that_takes_them
ASKED=a_reader_that_did_not_ask_gets_no_liveness_line

tests=0
reds=0
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label.log"
    local want="test $name ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p throttle --features "sqlite test-support" --test native_inference_route --no-fail-fast -- \
        "$name" --exact > "$log" 2>&1 || true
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

plant_one() {
    local label="$1"
    plants put "$label" > "$out/$label.plant.log" 2>&1
    if cmp -s "$out/proxy.rs.original" "$source_file"; then
        echo "STATUS $label=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $label=planted"
}

restore() {
    cp "$out/proxy.rs.original" "$source_file"
    cmp -s "$out/proxy.rs.original" "$source_file" || { echo "STATUS $1=restore_failed" >&2; exit 1; }
    echo "STATUS $1=restored"
}

run_test baseline_tool "$TOOL" ok
run_test baseline_think "$THINK" ok
run_test baseline_asked "$ASKED" ok

plant_one P1
run_test P1 "$TOOL" FAILED
run_test P1b "$THINK" FAILED
restore P1

plant_one P2
run_test P2 "$ASKED" FAILED
restore P2

test "$tests" -eq 6
test "$reds" -eq 3
echo "plants=2 red_by_name=$reds"
