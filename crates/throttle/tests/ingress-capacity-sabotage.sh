#!/usr/bin/env bash
# plant-anchors: yes
# plant-detectors: crates/throttle/tests/native_inference_route.rs a_local_ingress_refusal_after_custody_is_the_capacity_answer
# plant-detectors: crates/throttle/src/native_inference.rs a_local_intake_refusal_with_no_attempt_is_the_capacity_answer
# plant-detectors: crates/throttle/src/native_inference.rs a_real_upstream_503_stays_a_failed_call
#
# Plants for VIBE-4059: a refusal of the model service's own intake after the
# claim, before any provider attempt, is the port's capacity answer under
# `concurrency`; a provider's 503 stays a failed call. Each plant has one
# anchor in crates/throttle/src/native_inference.rs; a plant that cannot find
# it refuses to run. Each requires its named tests to fail by name:
#   C1 the intake arm off: the route test and the unit capacity test.
#   C2 the no-attempt guard off: an intake code after a provider attempt is
#      capacity (the counterexample test).
#   C3 the cause put back to `pool` (the route test's cause).
# The script closes on "plants=3 red_by_name=4", restores the source with a
# new mtime and builds the tests again.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
source_file=crates/throttle/src/native_inference.rs
features=(--features sqlite,test-support)
route=a_local_ingress_refusal_after_custody_is_the_capacity_answer
unit=native_inference::tests::a_local_intake_refusal_with_no_attempt_is_the_capacity_answer
counter=native_inference::tests::a_real_upstream_503_stays_a_failed_call

plants() {
    python3 -I - "$source_file" "$@" <<'PY'
import sys
from pathlib import Path

PLANTS = {
    "C1": (
        "    if status == StatusCode::SERVICE_UNAVAILABLE\n        && attempts.is_empty()\n",
        "    if false\n        && status == StatusCode::SERVICE_UNAVAILABLE\n        && attempts.is_empty()\n",
    ),
    "C2": (
        "    if status == StatusCode::SERVICE_UNAVAILABLE\n        && attempts.is_empty()\n",
        "    if status == StatusCode::SERVICE_UNAVAILABLE\n        && (true || attempts.is_empty())\n",
    ),
    "C3": (
        "            capacity_response_with(CapacityCause::Concurrency, headers, code)\n",
        "            capacity_response_with(CapacityCause::Pool, headers, code)\n",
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/ingress-capacity-sabotage"
mkdir -p "$out"
cp "$source_file" "$out/native_inference.rs.original"

# Restore with plain cp (a new mtime, so cargo rebuilds the restored source),
# keep the script's status, and build the tests once more.
restore_and_rebuild() {
    local primary=$?
    if ! cp "$out/native_inference.rs.original" "$source_file"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle "${features[@]}" --lib --test native_inference_route --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

lib() { timeout 3000 cargo test --locked -p throttle "${features[@]}" --lib --no-fail-fast -- "$1" --exact > "$2" 2>&1 || true; }
routed() { timeout 3000 cargo test --locked -p throttle "${features[@]}" --test native_inference_route --no-fail-fast -- "$1" --exact > "$2" 2>&1 || true; }

reds=0
check() {
    local label="$1" name="$2" expected="$3" log="$4"
    if grep -Fq "test $name ... $expected" "$log"; then
        if [ "$expected" = "FAILED" ]; then
            reds=$((reds + 1))
            echo "RED BY NAME $name ($label)"
        else
            echo "GREEN $name ($label)"
        fi
        return 0
    fi
    echo "SABOTAGE MISSED: $label ($name, expected $expected)"
    return 1
}

routed "$route" "$out/baseline-route.log"; check baseline "$route" ok "$out/baseline-route.log"
lib "$unit" "$out/baseline-unit.log"; check baseline "$unit" ok "$out/baseline-unit.log"
lib "$counter" "$out/baseline-counter.log"; check baseline "$counter" ok "$out/baseline-counter.log"
put() {
    plants put "$1" > "$out/$1.plant.log" 2>&1
    if cmp -s "$out/native_inference.rs.original" "$source_file"; then
        echo "a plant that changes nothing ends the script: $1"
        exit 1
    fi
}
put C1
routed "$route" "$out/C1-route.log"; check C1 "$route" FAILED "$out/C1-route.log"
lib "$unit" "$out/C1-unit.log"; check C1 "$unit" FAILED "$out/C1-unit.log"
cp "$out/native_inference.rs.original" "$source_file"
put C2
lib "$counter" "$out/C2-counter.log"; check C2 "$counter" FAILED "$out/C2-counter.log"
cp "$out/native_inference.rs.original" "$source_file"
put C3
routed "$route" "$out/C3-route.log"; check C3 "$route" FAILED "$out/C3-route.log"
cp "$out/native_inference.rs.original" "$source_file"
routed "$route" "$out/restored-route.log"; check restored "$route" ok "$out/restored-route.log"
if [ -n "$(git status --porcelain -- "$source_file")" ]; then
    echo "TREE NOT CLEAN after restore"
    exit 1
fi
test "$reds" -eq 4
echo "plants=3 red_by_name=$reds"
