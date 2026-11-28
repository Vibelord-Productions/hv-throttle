#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for the configuration refusal that repeats no value of the file
# (the coordinator's row on the residual class C of VIBE-3641 follow-on (1)).
# Each plant puts one old behaviour back:
#   P1 no value is withheld: a sentence that repeats a file value is kept
#      as the loader said it (the census goes red).
#   P2 a parse refusal is not reworded: `invalid type` keeps serde's form,
#      so it lands on the fallback instead of the ruled words.
#   P3 the shared drawable rule is not applied: an ESC and a U+202E stay in
#      the reason.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
source_file=crates/throttle/src/config.rs

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

PATH = "crates/throttle/src/config.rs"
PLANTS = {
    "P1": (
        "            repeated.then_some(value)\n",
        "            repeated.then_some(value).filter(|_| false) // PLANTED: nothing withheld\n",
    ),
    "P2": (
        "    if let Some(rest) = message.strip_prefix(\"invalid type: \") {\n",
        "    if let Some(rest) = message.strip_prefix(\"invalid type: \").filter(|_| false) { // PLANTED\n",
    ),
    "P3": (
        "                .filter(|c| hv_contracts::ident::is_drawable_char(*c))\n",
        "                .filter(|c| hv_contracts::ident::is_drawable_char(*c) || !c.is_whitespace()) // PLANTED\n",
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/config-refusal-values-sabotage"
mkdir -p "$out"
cp "$source_file" "$out/config.rs.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a failed
    # restore or a failed closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/config.rs.original" "$source_file"; then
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

CENSUS=config::tests::a_refused_configurations_record_repeats_no_value_of_the_file
WORDS=config::tests::a_refusal_names_the_key_and_the_kind_in_the_ruled_words_and_never_the_value
DRAWN=config::tests::a_refusal_reason_drops_undrawable_characters_and_cuts_without_a_space_before_the_mark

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

plant() {
    local label="$1" name="$2"
    plants put "$label" > "$out/$label.plant.log" 2>&1
    if cmp -s "$out/config.rs.original" "$source_file"; then
        echo "STATUS $label=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $label=planted"
    run_test "$label" "$name" FAILED
    cp "$out/config.rs.original" "$source_file"
    cmp -s "$out/config.rs.original" "$source_file" || { echo "STATUS $label=restore_failed" >&2; exit 1; }
    echo "STATUS $label=restored"
}

run_test baseline_census "$CENSUS" ok
run_test baseline_words "$WORDS" ok
run_test baseline_drawn "$DRAWN" ok

plant P1 "$CENSUS"
plant P2 "$WORDS"
plant P3 "$DRAWN"

test "$tests" -eq 6
test "$reds" -eq 3
echo "plants=3 red_by_name=$reds"
