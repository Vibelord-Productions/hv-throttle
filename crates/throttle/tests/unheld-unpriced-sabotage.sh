#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for VIBE-3651: an API-key call that ended with no amount is never
# read as zero against a commission's ceiling. Each plant puts one half back:
#   P1 the gate no longer refuses beside an unheld API-key call with no
#      amount (it is summed as nothing again);
#   P2 a served name with no row of its own is no longer priced by the row it
#      was admitted under;
#   P3 (part 3, C2) any served name with no row is priced by the admitted row
#      again, not only the admitted model's dated twin.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
gate_file=crates/throttle/src/native_inference/run_budget.rs
fact_file=apps/hv-inferenced/src/lib.rs

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

PLANTS = {
    "P1": (
        "crates/throttle/src/native_inference/run_budget.rs",
        "        let unheld = held.unheld_api_key_calls(key, &ledger) > 0;\n",
        "        let unheld = held.unheld_api_key_calls(key, &ledger) > u64::MAX;\n",
    ),
    "P2": (
        "apps/hv-inferenced/src/lib.rs",
        "            throttle::pricing::strict_api_cost_micros(admitted_model, spend)\n",
        "            throttle::pricing::strict_api_cost_micros(served_model, spend)\n",
    ),
    "P3": (
        "apps/hv-inferenced/src/lib.rs",
        "        .is_some_and(|date| date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit()))\n",
        "        .is_some_and(|_| true) || !served.is_empty()\n",
    ),
}

mode = sys.argv[1]
if mode == "count":
    for label, (path, old, _) in PLANTS.items():
        count = Path(path).read_text().count(old)
        if count != 1:
            print(f"{label} anchor occurs {count} times, not once")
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/unheld-unpriced-sabotage"
mkdir -p "$out"
cp "$gate_file" "$out/run_budget.rs.original"
cp "$fact_file" "$out/lib.rs.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a
    # failed restore of either file or a failed closing build makes a
    # passing run fail. Both files are restored whatever the first does.
    local primary=$?
    local restored=0
    cp "$out/run_budget.rs.original" "$gate_file" || restored=1
    cp "$out/lib.rs.original" "$fact_file" || restored=1
    if [ "$restored" -ne 0 ]; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p hv-inferenced --lib --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

GATE=native_inference::run_budget::tests::an_api_key_call_with_no_amount_that_no_hold_counts_refuses_the_next_call
RESTART=personal_usage_tests::after_a_restart_no_api_key_call_without_an_amount_is_read_as_zero
SERVED=personal_usage_tests::a_served_name_with_no_price_row_is_priced_by_the_row_it_was_admitted_under
TWIN=personal_usage_tests::only_the_admitted_models_dated_twin_is_priced_by_its_row

tests=0
reds=0
run_test() {
    local label="$1" package="$2" name="$3" expected="$4"
    local log="$out/$label.log"
    local want="test $name ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p "$package" --lib --no-fail-fast -- "$name" --exact \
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
    cp "$out/run_budget.rs.original" "$gate_file"
    cp "$out/lib.rs.original" "$fact_file"
    cmp -s "$out/run_budget.rs.original" "$gate_file" && cmp -s "$out/lib.rs.original" "$fact_file" \
        || { echo "STATUS $1=restore_failed" >&2; exit 1; }
    echo "STATUS $1=restored"
}

planted() {
    plants put "$1" > "$out/$1.plant.log" 2>&1
    if cmp -s "$out/run_budget.rs.original" "$gate_file" && cmp -s "$out/lib.rs.original" "$fact_file"; then
        echo "STATUS $1=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $1=planted"
}

run_test baseline_gate throttle "$GATE" ok
run_test baseline_restart hv-inferenced "$RESTART" ok
run_test baseline_served hv-inferenced "$SERVED" ok
run_test baseline_twin hv-inferenced "$TWIN" ok

planted P1
run_test P1 throttle "$GATE" FAILED
run_test P1b hv-inferenced "$RESTART" FAILED
restore P1

planted P2
run_test P2 hv-inferenced "$SERVED" FAILED
run_test P2b hv-inferenced "$RESTART" FAILED
restore P2

planted P3
run_test P3 hv-inferenced "$TWIN" FAILED
run_test P3_served hv-inferenced "$SERVED" ok
restore P3

test "$tests" -eq 10
test "$reds" -eq 5
echo "plants=3 red_by_name=$reds"
