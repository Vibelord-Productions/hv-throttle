#!/usr/bin/env bash
# plant-anchors: yes
# VIBE-3561. The run-budget reservation must happen after the catalogue plan.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
# A plant job starts by touching every Rust source in the owned test areas.
find crates/throttle/src crates/throttle/tests apps/hv-inferenced/src apps/hv-inferenced/tests -name '*.rs' -exec touch {} +

source_file=crates/throttle/src/proxy.rs
test_name=a_stale_revision_budget_refusal_holds_nothing_and_retry_holds_once

plants() {
    python3 -I - "$source_file" "$@" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
anchor = """    let planned = native::plan(&request, &env, entry.as_ref(), &mut |block_ref, key| {
"""
insert = """    if let (Some(budget), Some(commission_id), Some(native::run_budget::RunBudgetMount(gate))) = (
        request.run_budget.as_ref(),
        request.attribution.commission.as_ref(),
        connection.services.run_budget.clone(),
    ) {
        if let Ok(hold) = gate.admit_for(
            "local",
            commission_id.as_str(),
            budget,
            1,
            native::run_budget::PoolBilling::SubscriptionOnly,
        ) {
            std::mem::forget(hold);
        }
    }
    let planned = native::plan(&request, &env, entry.as_ref(), &mut |block_ref, key| {
"""
mode = sys.argv[2]
if mode == "count":
    count = path.read_text().count(anchor)
    if count != 1:
        print(f"run_budget_before_plan occurs {count} times")
        raise SystemExit(1)
elif mode == "put":
    source = path.read_text()
    if source.count(anchor) != 1:
        raise SystemExit("run_budget_before_plan anchor count differs from one")
    path.write_text(source.replace(anchor, insert, 1))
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/revision-refusal-holds-nothing-sabotage"
mkdir -p "$out"
cp "$source_file" "$out/proxy.rs.original"

restore() {
    cp "$out/proxy.rs.original" "$source_file"
    git diff --quiet -- "$source_file"
}

close_build() {
    local status=$? restored=0 throttle_build=0 inferenced_build=0
    trap - EXIT
    restore || restored=$?
    timeout 3000 cargo test --locked -p throttle --all-targets --all-features --no-run > "$out/closing-throttle.stdout" 2> "$out/closing-throttle.stderr" || throttle_build=$?
    timeout 3000 cargo test --locked -p hv-inferenced --test boot --no-run > "$out/closing-inferenced.stdout" 2> "$out/closing-inferenced.stderr" || inferenced_build=$?
    echo "restore=$restored throttle_build=$throttle_build inferenced_build=$inferenced_build"
    [ "$restored" -eq 0 ] && [ "$throttle_build" -eq 0 ] && [ "$inferenced_build" -eq 0 ] || exit 1
    exit "$status"
}
trap close_build EXIT

run_test() {
    local label="$1" status=0
    timeout 3000 cargo test --locked -p hv-inferenced --test boot --no-fail-fast -- "$test_name" \
        > "$out/$label.stdout" 2> "$out/$label.stderr" || status=$?
    return "$status"
}

baseline_status=0
run_test baseline || baseline_status=$?
if [ "$baseline_status" -ne 0 ] \
    || ! grep -Fxq "test $test_name ... ok" "$out/baseline.stdout"; then
    echo "baseline $test_name did not pass"
    exit 1
fi
echo "baseline $test_name"

plants put
if git diff --quiet -- "$source_file"; then
    echo "run_budget_before_plan changed nothing" >&2
    exit 1
fi

red_status=0
run_test planted || red_status=$?
if [ "$red_status" -eq 0 ] \
    || ! grep -Fxq "test $test_name ... FAILED" "$out/planted.stdout"; then
    echo "run_budget_before_plan detector mismatch (exit $red_status)" >&2
    exit 1
fi
grep -F "test $test_name ... FAILED" "$out/planted.stdout"
echo "run_budget_before_plan ... RED AS PLANTED"

restore
echo "plants=1 red_by_name=1"
