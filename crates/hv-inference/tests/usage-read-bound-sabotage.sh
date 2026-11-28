#!/usr/bin/env bash
# plant-anchors: yes
#
# The plants for VIBE-3864: the personal usage read is bound at the run
# receipt's line bound plus one (crates/hv-inference/src/store/sqlite.rs,
# FACTS_FOR_OPERATIONS_SQL and facts_for_operations). The detector is
# store::sqlite::tests::facts_for_operations_reads_at_most_the_bound_plus_one_row.
#
#   P1 the LIMIT is gone: a read of 8,192 matching facts decodes all of them
#      before it is refused. The detector fails by name on its decoded count.
#   P2 the bound is the limit itself, not the bound plus one: 4,097 matching
#      facts read as 4,096 and are answered. The detector fails by name on
#      the 4,097 refusal.
#
# With the file restored the detector passes. The test program is built again
# from the restored file before the script ends.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
target=crates/hv-inference/src/store/sqlite.rs
detector=store::sqlite::tests::facts_for_operations_reads_at_most_the_bound_plus_one_row

# One definition serves anchor counting and planting.
plant() {
    python3 -I - "$target" "$@" <<'PY'
import sys
from pathlib import Path

path, mode, which = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
PLANTS = {
    "P1": ('              ORDER BY fact_seq + 0\n              LIMIT ?3";',
           '              ORDER BY fact_seq + 0\n              LIMIT ?3 + 1000000";'),
    "P2": ("        let read_at_most = i64::try_from(RUN_RECEIPT_LINES_MAX + 1)\n",
           "        let read_at_most = i64::try_from(RUN_RECEIPT_LINES_MAX)\n"),
}
text = path.read_text()
if mode == "count":
    problems = [f"{name}'s anchor occurs {text.count(old)} times, not once"
                for name, (old, _) in PLANTS.items() if text.count(old) != 1]
    if problems:
        print("; ".join(problems))
        sys.exit(1)
elif mode == "put":
    old, new = PLANTS[which]
    if text.count(old) != 1:
        raise SystemExit(f"{which}'s anchor does not occur once")
    path.write_text(text.replace(old, new))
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
# run_test LABEL EXPECTED [WORDS]: a red must also print WORDS.
run_test() {
    local label="$1" expected="$2" words="${3:-}"
    local log="$out/$label.log"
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
run_test baseline ok || miss=1

planted P1
run_test P1 FAILED "rows decoded for a refused read of 8,192 matching facts" || miss=1
cp "$out/sqlite.rs.original" "$target"

planted P2
run_test P2 FAILED "OBSERVED an answer for 4,097 matching facts" || miss=1
cp "$out/sqlite.rs.original" "$target"

run_test restored ok || miss=1

echo "PLANTS 2, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$reds" -eq 2 ]
