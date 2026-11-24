#!/usr/bin/env bash
# plant-anchors: yes
#
# Plant for VIBE-3690 member 3: a usage fact carries its request's session
# as canonical UUID text. The plant puts the old shape back:
#   P1 fact_session_id never returns a session (no fact carries one, and the
#      session ledger reads zero again).
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
source_file=crates/throttle/src/native_inference/team_budget.rs

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

PATH = "crates/throttle/src/native_inference/team_budget.rs"
PLANTS = {
    "P1": (
        "    let text = attribution.session.as_deref()?;\n",
        "    let text = attribution.session.as_deref().filter(|_| false)?; // PLANTED: no session kept\n",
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/session-fill-sabotage"
mkdir -p "$out"
cp "$source_file" "$out/team_budget.rs.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a failed
    # restore or a failed closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/team_budget.rs.original" "$source_file"; then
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

TEAM=native_inference::team_budget::tests::a_settled_fact_carries_the_requests_session_only_as_a_canonical_uuid
PERSONAL=personal_usage_tests::a_personal_fact_carries_its_requests_session_so_the_session_ledger_counts_it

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

run_test baseline_team throttle "$TEAM" ok
run_test baseline_personal hv-inferenced "$PERSONAL" ok

plants put P1 > "$out/P1.plant.log" 2>&1
if cmp -s "$out/team_budget.rs.original" "$source_file"; then
    echo "STATUS P1=a plant that changes nothing ends the script" >&2
    exit 1
fi
echo "STATUS P1=planted"
run_test P1_team throttle "$TEAM" FAILED
run_test P1_personal hv-inferenced "$PERSONAL" FAILED
cp "$out/team_budget.rs.original" "$source_file"
cmp -s "$out/team_budget.rs.original" "$source_file" || { echo "STATUS P1=restore_failed" >&2; exit 1; }
echo "STATUS P1=restored"

test "$tests" -eq 4
test "$reds" -eq 2
echo "plants=1 red_by_name=$reds"
