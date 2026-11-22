#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for VIBE-3660a: a call cut by a stop is counted against its
# commission, never read as zero. Each plant puts one wrong shape back:
#   P1 the daemon's own calls are subtracted as a COUNT, not matched by
#      request id (an unrelated call in flight cancels a leftover);
#   P2 the ledger and the fact check are two reads, not one snapshot;
#   P3 the refusal answers the unpriced word, which blames a missing price.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
gate_file=crates/throttle/src/native_inference/run_budget.rs

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

PATH = "crates/throttle/src/native_inference/run_budget.rs"
PLANTS = {
    "P1": (
        "        unsettled\n"
        "            .iter()\n"
        "            .filter(|id| {\n"
        "                !open.is_some_and(|ids| ids.contains(*id))\n"
        "                    && !kept.is_some_and(|ids| ids.contains(*id))\n"
        "            })\n"
        "            .count()\n",
        "        // PLANTED: a count of the daemon's own calls, not their ids\n"
        "        unsettled\n"
        "            .len()\n"
        "            .saturating_sub(open.map_or(0, HashSet::len) + kept.map_or(0, HashSet::len))\n",
    ),
    "P2": (
        "                    .and_then(|ids| {\n"
        "                        self.usage\n"
        "                            .commission_ledger_with_facts(scope, commission_id, &ids)\n"
        "                            .map(|(ledger, with_fact)| (ledger, ids, with_fact))\n"
        "                    })\n",
        "                    .and_then(|ids| {\n"
        "                        // PLANTED: the ledger in a snapshot of its own\n"
        "                        let ledger = self.usage.commission_ledger(scope, commission_id)?;\n"
        "                        self.usage\n"
        "                            .commission_ledger_with_facts(scope, commission_id, &ids)\n"
        "                            .map(|(_, with_fact)| (ledger, ids, with_fact))\n"
        "                    })\n",
    ),
    "P3": (
        "                detail: short(CALL_UNSETTLED_DETAIL),\n",
        "                detail: short(UNPRICED_DETAIL), // PLANTED: the unpriced word\n",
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/cut-call-counted-sabotage"
mkdir -p "$out"
cp "$gate_file" "$out/run_budget.rs.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a failed
    # restore or a failed closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/run_budget.rs.original" "$gate_file"; then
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

T=native_inference::run_budget::tests
CUT="$T::a_call_cut_by_a_stop_refuses_the_commissions_next_call_after_a_restart"
SNAPSHOT="$T::a_cut_call_with_its_fact_is_counted_once_in_one_snapshot"
LEFTOVER="$T::a_leftover_is_not_cancelled_by_an_unrelated_call_in_flight"
IN_FLIGHT="$T::a_call_in_flight_in_this_daemon_refuses_nothing"
KEPT="$T::a_kept_call_is_not_counted_twice"

tests=0
reds=0
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label.log"
    local want="test $name ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p throttle --lib --no-fail-fast -- "$name" --exact \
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
    cmp -s "$out/run_budget.rs.original" "$gate_file" \
        || { echo "STATUS $1=restore_failed" >&2; exit 1; }
    echo "STATUS $1=restored"
}

planted() {
    plants put "$1" > "$out/$1.plant.log" 2>&1
    if cmp -s "$out/run_budget.rs.original" "$gate_file"; then
        echo "STATUS $1=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $1=planted"
}

run_test baseline_cut "$CUT" ok
run_test baseline_snapshot "$SNAPSHOT" ok
run_test baseline_leftover "$LEFTOVER" ok
run_test baseline_in_flight "$IN_FLIGHT" ok
run_test baseline_kept "$KEPT" ok

planted P1
run_test P1 "$LEFTOVER" FAILED
run_test P1_in_flight "$IN_FLIGHT" ok
run_test P1_kept "$KEPT" ok
restore P1

planted P2
run_test P2 "$SNAPSHOT" FAILED
restore P2

planted P3
run_test P3 "$CUT" FAILED
run_test P3b "$LEFTOVER" FAILED
restore P3

test "$tests" -eq 11
test "$reds" -eq 4
echo "plants=3 red_by_name=$reds"
