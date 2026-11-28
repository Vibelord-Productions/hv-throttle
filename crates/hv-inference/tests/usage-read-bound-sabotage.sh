#!/usr/bin/env bash
# plant-anchors: yes
#
# The plants for VIBE-3864 and VIBE-3864 b: the personal usage read is bound
# at the run receipt's line bound plus one (crates/hv-inference/src/store/
# sqlite.rs, FACTS_FOR_OPERATIONS_PROBE_SQL, FACTS_FOR_OPERATIONS_SQL and
# facts_for_operations). Three detectors in store::sqlite::tests:
# facts_for_operations_reads_at_most_the_bound_plus_one_row (the bound),
# an_oversized_usage_read_is_refused_before_any_row_is_decoded (the probe's
# early refusal) and the_usage_read_probe_runs_on_the_operation_index_without_a_sort
# (the probe's plan).
#
#   P1 the probe's refusal off AND the ordered read's LIMIT gone: a read of
#      8,192 matching facts decodes all of them before it is refused. The
#      bound's detector fails by name on its decoded count. (With the probe
#      on, an oversized read never reaches the ordered read, so the LIMIT is
#      planted with the probe off.)
#   P2 the bound is the limit itself, not the bound plus one: 4,097 matching
#      facts read as 4,096 and are answered. The bound's detector fails by
#      name on the 4,097 refusal.
#   P3 the probe's refusal off: an oversized read decodes the bound plus one
#      before the ordered read refuses it. The probe's detector fails by name
#      on its decoded count.
#   P4 the probe sorted (ORDER BY fact_seq + 0): it would visit every matching
#      row first. The plan's detector fails by name on the temporary B-tree.
#
# With the file restored the detector passes. The test program is built again
# from the restored file before the script ends.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
target=crates/hv-inference/src/store/sqlite.rs
bound=store::sqlite::tests::facts_for_operations_reads_at_most_the_bound_plus_one_row
early=store::sqlite::tests::an_oversized_usage_read_is_refused_before_any_row_is_decoded
plan=store::sqlite::tests::the_usage_read_probe_runs_on_the_operation_index_without_a_sort

# One definition serves anchor counting and planting.
plant() {
    python3 -I - "$target" "$@" <<'PY'
import sys
from pathlib import Path

path, mode, which = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
PROBE_OFF = ("        if matching > RUN_RECEIPT_LINES_MAX {\n",
             "        if false && matching > RUN_RECEIPT_LINES_MAX {\n")
LIMIT_GONE = ('              ORDER BY fact_seq + 0\n              LIMIT ?3";',
              '              ORDER BY fact_seq + 0\n              LIMIT ?3 + 1000000";')
PLANTS = {
    "P1": [PROBE_OFF, LIMIT_GONE],
    "P2": [("        let read_at_most = i64::try_from(RUN_RECEIPT_LINES_MAX + 1)\n",
            "        let read_at_most = i64::try_from(RUN_RECEIPT_LINES_MAX)\n")],
    "P3": [PROBE_OFF],
    "P4": [("                AND operation_id IN (SELECT value FROM json_each(?2))\n              LIMIT ?3\";",
            "                AND operation_id IN (SELECT value FROM json_each(?2))\n              ORDER BY fact_seq + 0\n              LIMIT ?3\";")],
}
text = path.read_text()
if mode == "count":
    problems = [f"{name}'s anchor occurs {text.count(old)} times, not once"
                for name, pairs in PLANTS.items() for old, _ in pairs
                if text.count(old) != 1]
    if problems:
        print("; ".join(problems))
        sys.exit(1)
elif mode == "put":
    for old, new in PLANTS[which]:
        if text.count(old) != 1:
            raise SystemExit(f"{which}'s anchor does not occur once")
        text = text.replace(old, new)
    path.write_text(text)
else:
    raise SystemExit("mode is count or put")
PY
}

# --anchors must not read the artifact directory. It counts and prints one line.
if [ "${1:-}" = "--anchors" ]; then
    if why=$(plant count all); then
        echo "ANCHORS $called_as ok"
        exit 0
    fi
    echo "ANCHORS $called_as cannot be planted: $why"
    exit 1
fi

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/usage-read-bound-sabotage"
mkdir -p "$out"
cp "$target" "$out/sqlite.rs.original"

restore_and_rebuild() {
    # Keep the status: a failed restore or closing build makes a passing run
    # fail, and never hides a failing one.
    local primary=$?
    if ! cp "$out/sqlite.rs.original" "$target"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p hv-inference --lib --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

reds=0
# run_test LABEL DETECTOR EXPECTED [WORDS]: a red must also print WORDS.
run_test() {
    local label="$1" detector="$2" expected="$3" words="${4:-}"
    local log="$out/$label-${detector##*::}.log"
    timeout 3000 cargo test --locked -p hv-inference --lib --no-fail-fast -- "$detector" --exact \
        > "$log" 2>&1 || true
    if grep -Eq "^test $detector \.\.\. $expected\$" "$log" \
            && { [ -z "$words" ] || grep -Fq "$words" "$log"; }; then
        if [ "$expected" = "FAILED" ]; then
            reds=$((reds + 1))
            echo "STATUS $label RED AS PLANTED: $detector"
        else
            echo "STATUS $label ok: $detector"
        fi
        return 0
    fi
    # Said without the result words a receipt's reader filters on.
    if [ "$expected" = "FAILED" ]; then
        echo "STATUS $label DID NOT TURN RED FOR ITS REASON: $detector"
    else
        echo "STATUS $label IS NOT GREEN: $detector"
    fi
    grep -E "^test .* \.\.\. |could not compile|panicked at|OBSERVED" "$log" | sed -e 's/FAILED/failed/' \
        | head -6 | cut -c1-240
    return 1
}

planted() {
    plant put "$1" > "$out/plant-$1.log" 2>&1
    if cmp -s "$out/sqlite.rs.original" "$target"; then
        echo "STATUS a plant that changes nothing ends the script" >&2
        exit 1
    fi
}

miss=0
for detector in "$bound" "$early" "$plan"; do
    run_test baseline "$detector" ok || miss=1
done

planted P1
run_test P1 "$bound" FAILED "rows decoded for a refused read of 8,192 matching facts" || miss=1
cp "$out/sqlite.rs.original" "$target"

planted P2
run_test P2 "$bound" FAILED "OBSERVED an answer for 4,097 matching facts" || miss=1
cp "$out/sqlite.rs.original" "$target"

planted P3
run_test P3 "$early" FAILED "rows decoded for a refused read of 4,097 matching facts; EXPECTED none" || miss=1
run_test P3 "$plan" ok || miss=1
cp "$out/sqlite.rs.original" "$target"

planted P4
run_test P4 "$plan" FAILED "EXPECTED no temporary B-tree" || miss=1
cp "$out/sqlite.rs.original" "$target"

for detector in "$bound" "$early" "$plan"; do
    run_test restored "$detector" ok || miss=1
done

echo "PLANTS 4, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$reds" -eq 4 ]
