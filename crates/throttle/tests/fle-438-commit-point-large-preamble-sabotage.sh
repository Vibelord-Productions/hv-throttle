#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for FLE-438 member 3 on our crate (the twin of bw-tools'
# scripts/codex-commit-point-large-preamble-sabotage.sh at b677662c632a,
# without its plant of the commit note, which our copy does not carry). Each
# plant puts one wrong shape back in crates/throttle/src/codex_retry.rs,
# never in a test, and the unit test named beside it must go red by name:
#   P1  the plain inspection holds the whole prefix only to the small bound;
#   P2  the lane-shaped inspection does the same (the second entry);
#   P3  an event named as a kind the inspection does not hold is held;
#   P4  an event with no name is held to the bound of the whole prefix.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

RETRY = "crates/throttle/src/codex_retry.rs"
PLANTS = {
    "P1": (
        RETRY,
        "    inspect_with_bounds(response, PREAMBLE_PREFIX_BYTES, PREFIX_WAIT).await\n",
        "    inspect_with_bounds(response, PREFIX_BYTES, PREFIX_WAIT).await // PLANTED\n",
    ),
    "P2": (
        RETRY,
        "    inspect_prefix(response, PREAMBLE_PREFIX_BYTES, PREFIX_WAIT, lane).await\n",
        "    inspect_prefix(response, PREFIX_BYTES, PREFIX_WAIT, lane).await // PLANTED\n",
    ),
    "P3": (
        RETRY,
        "                if !HELD_KINDS.iter().any(|held| held.as_bytes() == name) {\n",
        "                if name.is_empty() && !HELD_KINDS.iter().any(|held| held.as_bytes() == name) { // PLANTED\n",
    ),
    "P4": (
        RETRY,
        "        if self.event.is_none() && self.data.len() + self.line.len() > PREFIX_BYTES {\n",
        "        if self.event.is_some() && self.data.len() + self.line.len() > PREFIX_BYTES { // PLANTED\n",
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
        raise SystemExit(f"{label} anchor does not occur once in {path}")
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

retry=crates/throttle/src/codex_retry.rs
out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/fle-438-commit-point-large-preamble-sabotage"
mkdir -p "$out"
cp "$retry" "$out/codex_retry.rs.original"

restore_and_rebuild() {
    # Keep the status: the script's own status stands, and a failed restore
    # or a failed closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/codex_retry.rs.original" "$retry"; then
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

LARGE=codex_retry::tests::a_preamble_larger_than_the_small_bound_then_a_capacity_failure_is_replayable
LANE=codex_retry::tests::a_lane_shaped_attempt_holds_the_same_large_preamble
NAMED=codex_retry::tests::an_event_named_as_a_kind_the_inspection_does_not_hold_commits_on_its_name
UNNAMED=codex_retry::tests::an_event_with_no_name_is_held_for_at_most_the_small_bound_of_its_own_data

tests=0
reds=0
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label.log"
    local want="test $name ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p throttle --lib --no-fail-fast \
        -- "$name" --exact > "$log" 2>&1 || true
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
    cp "$out/codex_retry.rs.original" "$retry"
    cmp -s "$out/codex_retry.rs.original" "$retry" \
        || { echo "STATUS $1=restore_failed" >&2; exit 1; }
    echo "STATUS $1=restored"
}

planted() {
    plants put "$1" > "$out/$1.plant.log" 2>&1
    if cmp -s "$out/codex_retry.rs.original" "$retry"; then
        echo "STATUS $1=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $1=planted"
}

run_test baseline_large "$LARGE" ok
run_test baseline_lane "$LANE" ok
run_test baseline_named "$NAMED" ok
run_test baseline_unnamed "$UNNAMED" ok

planted P1
run_test P1 "$LARGE" FAILED
restore P1

planted P2
run_test P2 "$LANE" FAILED
restore P2

planted P3
run_test P3 "$NAMED" FAILED
restore P3

planted P4
run_test P4 "$UNNAMED" FAILED
restore P4

test "$tests" -eq 8
test "$reds" -eq 4
echo "fle-438-commit-point-large-preamble-sabotage self-test ok: 4 plants, each red by its named test ($reds of 4)"
