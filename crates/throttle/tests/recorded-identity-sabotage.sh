#!/usr/bin/env bash
# plant-anchors: yes
# VIBE-3561, the recorded account's source identity names no listener address.
# Use --anchors to count the replacements. Run inside a managed job to exercise
# the real tests with each regression.
set -euo pipefail
called_as="$0"
cd "$(dirname "$0")/../../.."
catalog=crates/throttle/src/model_catalog/discovery.rs

plants() {
    python3 -I - "$catalog" "$@" <<'PY'
import sys
from pathlib import Path

catalog = Path(sys.argv[1])
anchor = "    if crate::recorded_binding::is_recorded_account(account) {"
plants = {
    # The listener's address is the recorded account's identity again.
    "R1": (catalog, anchor, "    if false && crate::recorded_binding::is_recorded_account(account) {"),
    # No account's target is its identity any more.
    "R2": (catalog, anchor, "    if true || crate::recorded_binding::is_recorded_account(account) {"),
}
mode = sys.argv[2]
if mode == "count":
    for label, (path, old, _) in plants.items():
        count = path.read_text().count(old)
        if count != 1:
            print(f"{label} occurs {count} times")
            sys.exit(1)
elif mode == "put":
    label = sys.argv[3]
    path, old, new = plants[label]
    source = path.read_text()
    if source.count(old) != 1:
        raise SystemExit(f"{label} anchor count differs from one")
    changed = source.replace(old, new)
    if changed == source:
        raise SystemExit(f"{label} changed nothing")
    path.write_text(changed)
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/recorded-identity-sabotage"
mkdir -p "$out"
sources=("$catalog")
for file in "${sources[@]}"; do
    cp "$file" "$out/${file##*/}.original"
done

restore() {
    local file
    for file in "${sources[@]}"; do
        if ! cmp -s "$out/${file##*/}.original" "$file"; then
            cp "$out/${file##*/}.original" "$file" || return 1
        fi
    done
    git diff --quiet -- "${sources[@]}"
}

leave_the_restored_build() {
    local status=$? restored=0 unit_build=0 service_build=0
    trap - EXIT
    restore || restored=$?
    timeout 3000 cargo test --locked -p throttle --lib --no-run > "$out/closing-unit.log" 2>&1 || unit_build=$?
    timeout 3000 cargo test --locked -p hv-inferenced --lib --no-run > "$out/closing-service.log" 2>&1 || service_build=$?
    echo "restore=$restored unit_build=$unit_build service_build=$service_build"
    [ "$restored" -eq 0 ] && [ "$unit_build" -eq 0 ] && [ "$service_build" -eq 0 ] || exit 1
    exit "$status"
}
trap leave_the_restored_build EXIT

plant_count=0
red_count=0
plant() {
    plants put "$1"
    if git diff --quiet -- "${sources[@]}"; then
        echo "$1 changed nothing" >&2
        exit 1
    fi
    plant_count=$((plant_count + 1))
}

# The test harness writes its result lines to standard output; a service's
# log lines go to standard error and are kept in a file of their own, so
# that none lands inside a result line.
unit_test() {
    timeout 3000 cargo test --locked -p throttle --lib --no-fail-fast -- "$@"
}
service_test() {
    timeout 3000 cargo test --locked -p hv-inferenced --lib --no-fail-fast -- "$@"
}

moved=model_catalog::discovery::tests::a_recorded_accounts_revision_does_not_move_with_its_replay_listeners_address
standing=model_catalog::discovery::tests::source_scope_is_opaque_stable_on_rotation_ports_and_health_not_identity_constraints
again=custody::socket::tests::connecting_an_equal_recording_again_leaves_the_catalogue_revision_as_it_was

# Require every detector by name, green, before changing any source.
baseline() {
    local kind="$1" name="$2" log="$out/baseline.${2##*::}.log"
    "${kind}_test" --exact "$name" > "$log" 2> "$log.err" || return 1
    grep -Fxq "test $name ... ok" "$log" || return 1
    echo "baseline $name"
}

expect_red() {
    local label="$1" kind="$2" name="$3" status=0
    local log="$out/$label.${3##*::}.log"
    "${kind}_test" --exact "$name" > "$log" 2> "$log.err" || status=$?
    if [ "$status" -ne 101 ] || ! grep -Fxq "test $name ... FAILED" "$log"; then
        echo "$label $name detector mismatch (exit $status)" >&2
        return 1
    fi
    sed -n 's/^test \(.*\) \.\.\. FAILED$/\1 ... RED AS PLANTED/p' "$log"
    red_count=$((red_count + 1))
}

b_moved=0
baseline unit "$moved" || b_moved=$?
b_standing=0
baseline unit "$standing" || b_standing=$?
b_again=0
baseline service "$again" || b_again=$?
if [ "$b_moved" -ne 0 ] || [ "$b_standing" -ne 0 ] || [ "$b_again" -ne 0 ]; then
    echo "baseline moved=$b_moved standing=$b_standing again=$b_again"
    exit 1
fi

plant R1
r1_moved=0
expect_red R1 unit "$moved" || r1_moved=$?
r1_again=0
expect_red R1 service "$again" || r1_again=$?
restore

plant R2
r2_standing=0
expect_red R2 unit "$standing" || r2_standing=$?
r2_moved=0
expect_red R2 unit "$moved" || r2_moved=$?
restore

echo "plants=$plant_count red_by_name=$red_count"
[ "$r1_moved" -eq 0 ] && [ "$r1_again" -eq 0 ] && [ "$r2_standing" -eq 0 ] && [ "$r2_moved" -eq 0 ] && [ "$plant_count" -eq 2 ] && [ "$red_count" -eq 4 ]
