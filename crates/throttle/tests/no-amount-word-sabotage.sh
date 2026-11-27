#!/usr/bin/env bash
# plant-anchors: yes
#
# The plant for the refusal word of an earlier call with no recorded amount
# (VIBE-3651's second road): the plant puts it back under the unpriced word,
# which blames a missing price. The test that must fail by name is
# `an_api_key_call_with_no_amount_that_no_hold_counts_refuses_the_next_call`.
# With the file restored the same test passes.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
target=crates/throttle/src/native_inference/run_budget.rs
test_name=an_api_key_call_with_no_amount_that_no_hold_counts_refuses_the_next_call

# One definition serves anchor counting and planting.
plant() {
    python3 -I - "$target" "$@" <<'PY'
import sys
from pathlib import Path

OLD = "                detail: short(CALL_NO_AMOUNT_DETAIL),\n"
NEW = "                detail: short(UNPRICED_DETAIL),\n"
path = Path(sys.argv[1])
text = path.read_text()
count = text.count(OLD)
if sys.argv[2] == "count":
    if count != 1:
        print(f"the word of an earlier call with no amount occurs {count} times, not once")
        sys.exit(1)
elif sys.argv[2] == "put":
    if count != 1:
        raise SystemExit("the anchor does not occur once")
    path.write_text(text.replace(OLD, NEW))
else:
    raise SystemExit("mode is count or put")
PY
}

# --anchors must not read the artifact directory. It counts and prints one line.
if [ "${1:-}" = "--anchors" ]; then
    if why=$(plant count); then
        echo "ANCHORS $called_as ok"
        exit 0
    fi
    echo "ANCHORS $called_as cannot be planted: $why"
    exit 1
fi

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/no-amount-word-sabotage"
mkdir -p "$out"
cp "$target" "$out/run_budget.rs.original"

restore_and_rebuild() {
    # Keep the status: a failed restore or closing build makes a passing run
    # fail, and never hides a failing one.
    local primary=$?
    if ! cp "$out/run_budget.rs.original" "$target"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --features sqlite --lib --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

reds=0
run_test() {
    local label="$1" expected="$2"
    local log="$out/$label.log"
    timeout 3000 cargo test --locked -p throttle --features sqlite --lib --no-fail-fast -- \
        "$test_name" > "$log" 2>&1 || true
    if grep -Eq "^test ([A-Za-z0-9_]+::)*$test_name \.\.\. $expected\$" "$log"; then
        if [ "$expected" = "FAILED" ]; then
            reds=$((reds + 1))
            echo "STATUS $label RED AS PLANTED: $test_name"
        else
            echo "STATUS $label ok: $test_name"
        fi
        return 0
    fi
    # Said without the result words a receipt's reader filters on.
    if [ "$expected" = "FAILED" ]; then
        echo "STATUS $label DID NOT TURN RED: $test_name"
    else
        echo "STATUS $label IS NOT GREEN: $test_name"
    fi
    grep -E "^test .* \.\.\. |could not compile" "$log" | sed -e 's/FAILED/failed/' | head -6 | cut -c1-200
    return 1
}

miss=0
run_test baseline ok || miss=1
plant put > "$out/plant.log" 2>&1
if cmp -s "$out/run_budget.rs.original" "$target"; then
    echo "STATUS a plant that changes nothing ends the script" >&2
    exit 1
fi
run_test planted FAILED || miss=1
cp "$out/run_budget.rs.original" "$target"
run_test restored ok || miss=1

echo "PLANTS 1, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$reds" -eq 1 ]
