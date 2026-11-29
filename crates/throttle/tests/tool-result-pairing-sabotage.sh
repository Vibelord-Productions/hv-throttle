#!/usr/bin/env bash
# plant-anchors: yes
#
# VIBE-3628: the native route's tool-result pairing check. The plant switches
# the check off; each refusal test must fail by name and each admit test must
# stay green. Use --anchors to count the source replacement.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
source_file=crates/throttle/src/native_inference/validate.rs

plants() {
    python3 -I - "$source_file" "$@" <<'PY'
import sys
from pathlib import Path

PLANTS = {
    "P1": (
        "    if !tool_results_pair(&request.messages) {",
        "    if false && !tool_results_pair(&request.messages) {",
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/tool-result-pairing-sabotage"
mkdir -p "$out"
cp "$source_file" "$out/validate.rs.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a
    # failed restore or closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/validate.rs.original" "$source_file"; then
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

find crates/throttle/src -name '*.rs' -exec touch {} +

tests=0
reds=0
module=native_inference::validate::tests
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label.log"
    local want="test $module::$name ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p throttle --lib --no-fail-fast -- \
        "$module::$name" --exact > "$log" 2>&1 || true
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

REFUSE="native_inference_refuses_a_tool_result_stored_before_its_call native_inference_refuses_a_tool_call_without_its_result native_inference_refuses_a_second_result_for_one_call native_inference_refuses_a_result_for_a_call_never_made"
ADMIT="native_inference_admits_parallel_calls_answered_in_both_shapes native_inference_admits_calls_answered_one_by_one"

for name in $REFUSE $ADMIT; do run_test "baseline_$name" "$name" ok; done

plants put P1 > "$out/P1.plant.log" 2>&1
if cmp -s "$out/validate.rs.original" "$source_file"; then
    echo "STATUS P1=a plant that changes nothing ends the script" >&2
    exit 1
fi
echo "STATUS P1=planted"
for name in $REFUSE; do run_test "P1_$name" "$name" FAILED; done
for name in $ADMIT; do run_test "P1_$name" "$name" ok; done
cp "$out/validate.rs.original" "$source_file"
cmp -s "$out/validate.rs.original" "$source_file" || { echo "STATUS P1=restore_failed" >&2; exit 1; }
echo "STATUS P1=restored"

test "$tests" -eq 12
test "$reds" -eq 4
echo "plants=1 red_by_name=$reds"
