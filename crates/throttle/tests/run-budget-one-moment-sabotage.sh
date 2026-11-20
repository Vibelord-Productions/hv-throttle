#!/usr/bin/env bash
# plant-anchors: yes
# Bug hunt A1, VIBE-3523. Use --anchors to count the source replacements.
# Run inside a managed job to exercise the moving-ledger tests with each fault.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
target=crates/throttle/src/native_inference/run_budget.rs

plants() {
    python3 -I - "$target" "$@" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
specs = {
    "P1": (
        "            if after == Some(before) {",
        "            if true { // PLANTED: skip the same-key reread",
    ),
    "P2": (
        "        for _ in 0..LEDGER_READS_MAX {\n            let before = self.lock().watch(key);",
        "        for _ in 0..=LEDGER_READS_MAX { // PLANTED: one extra reread\n            let before = self.lock().watch(key);",
    ),
}
mode = sys.argv[2]
if mode == "count":
    for label, (old, _) in specs.items():
        count = path.read_text().count(old)
        if count != 1:
            print(f"{label} occurs {count} times")
            sys.exit(1)
elif mode == "put":
    label = sys.argv[3]
    old, new = specs[label]
    source = path.read_text()
    if source.count(old) != 1:
        raise SystemExit(f"{label} anchor count differs from one")
    path.write_text(source.replace(old, new, 1))
else:
    raise SystemExit("mode is count or put")
PY
}

if [ "${1:-}" = --anchors ]; then
    if why=$(plants count); then
        echo "ANCHORS $called_as ok"
        exit 0
    fi
    echo "ANCHORS $called_as cannot be planted: $why"
    exit 1
fi

find crates/throttle/src crates/throttle/tests apps/hv-inferenced/src apps/hv-inferenced/tests -name '*.rs' -exec touch {} +

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/run-budget-one-moment-sabotage"
mkdir -p "$out"
backup="$out/run_budget.rs.original"
cp "$target" "$backup"

plant_count=0
red_count=0
fail=0

state() {
    local stdout="$1" stderr="$2" name="$3"
    if grep -Fq "test $name ... ok" "$stdout" || grep -Fq "test $name ... ok" "$stderr"; then
        echo ok
    elif grep -Fq "test $name ... FAILED" "$stdout" || grep -Fq "test $name ... FAILED" "$stderr"; then
        echo FAILED
    else
        echo absent
    fi
}

run_test() {
    local tag="$1" name="$2"
    timeout 3000 cargo test --locked -p throttle --lib "$name" -- --exact --nocapture >"$out/$tag.stdout" 2>"$out/$tag.stderr"
}

baseline() {
    local name="$1"
    local tag="baseline-${name##*::}"
    if run_test "$tag" "$name" \
        && [ "$(state "$out/$tag.stdout" "$out/$tag.stderr" "$name")" = ok ]; then
        echo "BASELINE GREEN BY NAME $name"
    else
        echo "BASELINE NOT GREEN BY NAME $name" >&2
        return 1
    fi
}

expect_red() {
    local label="$1" name="$2" message="$3" status=0
    run_test "$label" "$name" || status=$?
    if [ "$status" -ne 101 ]; then
        echo "$label $name detector status $status" >&2
        return 1
    fi
    if [ "$(state "$out/$label.stdout" "$out/$label.stderr" "$name")" != FAILED ]; then
        echo "$label $name was not red by name" >&2
        return 1
    fi
    if ! grep -Fq "$message" "$out/$label.stdout" && ! grep -Fq "$message" "$out/$label.stderr"; then
        echo "$label $name did not show its named assertion" >&2
        return 1
    fi
    echo "RED BY NAME $name"
    red_count=$((red_count + 1))
}

restore() {
    cp "$backup" "$target"
    git diff --quiet -- "$target"
}

finish() {
    local status=$? restored=0 unit_build=0 route_build=0
    trap - EXIT
    restore || restored=$?
    timeout 3000 cargo test --locked -p throttle --lib --no-run >"$out/closing-unit.stdout" 2>"$out/closing-unit.stderr" || unit_build=$?
    timeout 3000 cargo test --locked -p throttle --all-features --test native_inference_route --no-run >"$out/closing-route.stdout" 2>"$out/closing-route.stderr" || route_build=$?
    if [ "$restored" -ne 0 ] || [ "$unit_build" -ne 0 ] || [ "$route_build" -ne 0 ]; then
        status=1
    fi
    echo "plants=$plant_count red_by_name=$red_count"
    [ "$status" -eq 0 ] && [ "$plant_count" -eq 2 ] && [ "$red_count" -eq 2 ]
}
trap finish EXIT

moving_commission=native_inference::run_budget::tests::a_charge_that_moves_from_reserved_to_settled_during_the_read_is_counted_for_a_commission
moving_bound=native_inference::run_budget::tests::reservations_that_keep_settling_refuse_the_call_with_no_figures
baseline "$moving_commission" || fail=1
baseline "$moving_bound" || fail=1

if plants put P1 && ! git diff --quiet -- "$target"; then
    plant_count=$((plant_count + 1))
    expect_red P1 "$moving_commission" "EXPECTED the over-budget refusal with its figures" || fail=1
else
    echo "P1 could not be planted" >&2
    fail=1
fi
restore || fail=1

if plants put P2 && ! git diff --quiet -- "$target"; then
    plant_count=$((plant_count + 1))
    expect_red P2 "$moving_bound" "EXPECTED a refusal: a reservation of the commission was settled during every one of the" || fail=1
else
    echo "P2 could not be planted" >&2
    fail=1
fi
restore || fail=1

[ "$fail" -eq 0 ]
