#!/usr/bin/env bash
# plant-anchors: yes
#
# The plants for the recorded replay that keeps its place across a restart
# (crates/throttle/src/recorded_upstream.rs; chain 31's look F2, the fixture's
# part). Each plant is one wrong rule; its detectors must fail by name.
#
#   P1 the place is not read at a restart (every start begins at nothing
#      claimed): a_restarted_replay_that_keeps_its_place_answers_the_next_
#      response_in_file_order fails by name.
#   P2 a claim does not write the place: the same test fails by name.
#   P3 a fresh connect reads the place instead of writing it as nothing
#      claimed: a_fresh_connect_starts_its_replay_at_the_first_response fails
#      by name.
#   P4 the digests compared before the place's form is checked (VIBE-3866's
#      cause): a damaged digest reads as other bytes and the replay starts
#      again at its first response. a_damaged_place_refuses_the_start_and_
#      never_starts_at_nothing_claimed fails by name.
#   P5 a count that is not the writer's decimal form accepted: the same test
#      fails by name (another digest with a signed count starts the replay
#      again).
#
# With the file restored every test passes. The test program is built again
# from the restored file before the script ends.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
target=crates/throttle/src/recorded_upstream.rs
restart_test=a_restarted_replay_that_keeps_its_place_answers_the_next_response_in_file_order
fresh_test=a_fresh_connect_starts_its_replay_at_the_first_response
damaged_test=a_damaged_place_refuses_the_start_and_never_starts_at_nothing_claimed

# One definition serves anchor counting and planting.
plant() {
    python3 -I - "$target" "$@" <<'PY'
import sys
from pathlib import Path

path, mode, which = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
PLANTS = {
    "P1": ("                read_place(&place_for_read, &digest_for_read)\n",
           "                Ok(0)\n"),
    "P2": ("                            write_place(&path, &digest, index + 1)\n",
           "                            Ok::<(), std::io::Error>({ let _ = (&path, &digest, index); })\n"),
    "P3": ("            if fresh {\n",
           "            if fresh && false {\n"),
    "P4": ("    if !digest_holds {\n        return Err(invalid());\n    }\n"
           "    if kept_digest != digest {\n        return Ok(0);\n    }\n",
           "    if kept_digest != digest {\n        return Ok(0);\n    }\n"
           "    if !digest_holds {\n        return Err(invalid());\n    }\n"),
    "P5": ("        .filter(|parsed| parsed.to_string() == kept_count)\n",
           "        .filter(|_| !kept_count.is_empty())\n"),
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/recorded-place-sabotage"
mkdir -p "$out"
cp "$target" "$out/recorded_upstream.rs.original"

restore_and_rebuild() {
    # Keep the status: a failed restore or closing build makes a passing run
    # fail, and never hides a failing one.
    local primary=$?
    if ! cp "$out/recorded_upstream.rs.original" "$target"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --features recorded-upstream --lib --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

reds=0
# run_test LABEL NAME EXPECTED
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label-$name.log"
    timeout 3000 cargo test --locked -p throttle --features recorded-upstream --lib --no-fail-fast -- \
        "recorded_upstream::tests::$name" --exact > "$log" 2>&1 || true
    if grep -Eq "^test recorded_upstream::tests::$name \.\.\. $expected\$" "$log"; then
        if [ "$expected" = "FAILED" ]; then
            reds=$((reds + 1))
            echo "STATUS $label RED AS PLANTED: $name"
        else
            echo "STATUS $label ok: $name"
        fi
        return 0
    fi
    # Said without the result words a receipt's reader filters on.
    if [ "$expected" = "FAILED" ]; then
        echo "STATUS $label DID NOT TURN RED: $name"
    else
        echo "STATUS $label IS NOT GREEN: $name"
    fi
    grep -E "^test .* \.\.\. |could not compile|panicked at" "$log" | sed -e 's/FAILED/failed/' \
        | head -6 | cut -c1-240
    return 1
}

planted() {
    plant put "$1" > "$out/plant-$1.log" 2>&1
    if cmp -s "$out/recorded_upstream.rs.original" "$target"; then
        echo "STATUS a plant that changes nothing ends the script" >&2
        exit 1
    fi
}

miss=0
run_test baseline "$restart_test" ok || miss=1
run_test baseline "$fresh_test" ok || miss=1
run_test baseline "$damaged_test" ok || miss=1

planted P1
run_test P1 "$restart_test" FAILED || miss=1
cp "$out/recorded_upstream.rs.original" "$target"

planted P2
run_test P2 "$restart_test" FAILED || miss=1
cp "$out/recorded_upstream.rs.original" "$target"

planted P3
run_test P3 "$fresh_test" FAILED || miss=1
cp "$out/recorded_upstream.rs.original" "$target"

planted P4
run_test P4 "$damaged_test" FAILED || miss=1
cp "$out/recorded_upstream.rs.original" "$target"

planted P5
run_test P5 "$damaged_test" FAILED || miss=1
cp "$out/recorded_upstream.rs.original" "$target"

run_test restored "$restart_test" ok || miss=1
run_test restored "$fresh_test" ok || miss=1
run_test restored "$damaged_test" ok || miss=1

echo "PLANTS 5, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$reds" -eq 5 ]
