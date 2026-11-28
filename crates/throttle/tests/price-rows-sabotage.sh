#!/usr/bin/env bash
# plant-anchors: yes
# plant-detectors: crates/throttle/src/pricing.rs the_price_rows_of_sonnet_5_sonnet_5_5_fable_5_2_and_the_two_mythos_models_are_the_providers
# plant-detectors: crates/throttle/src/model_catalog/metadata.rs the_three_newly_priced_claude_models_are_eligible_and_two_of_them_are_bundled
#
# Plants for THR-PRICE-ROWS: each puts one wrong figure back into the price
# table (`crates/throttle/src/pricing.rs`) and requires the test that prices
# five models against the provider's pricing page to fail by name. A price row
# is also what admits a Claude model from a provider listing, so R4 requires
# the membership test to fail as well; under every other plant it stays green.
# With the file restored both tests pass again at the end of the run.
#
#   R1  claude-sonnet-5 back on the older Sonnet figures, 3 and 15 dollars
#   R2  claude-sonnet-5-5's cache read back at 0.20 dollars a million tokens
#   R3  claude-fable-5-2's plain input at 10 dollars, not 8
#   R4  claude-mythos-5-1 with no row
#   R5  claude-mythos-5-2 at speed fast priced as standard
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
target=crates/throttle/src/pricing.rs
price_test=the_price_rows_of_sonnet_5_sonnet_5_5_fable_5_2_and_the_two_mythos_models_are_the_providers
member_test=the_three_newly_priced_claude_models_are_eligible_and_two_of_them_are_bundled

# One definition serves anchor counting and planting.
plants() {
    python3 -I - "$target" "$@" <<'PY'
import sys
from pathlib import Path

PLANTS = {
    "R1": (
        '    if model == "claude-sonnet-5" {\n'
        "        return Some(ApiPriceRates::from_base(2_000_000, 10_000_000));\n",
        '    if model == "claude-sonnet-5" {\n'
        "        return Some(ApiPriceRates::from_base(3_000_000, 15_000_000));\n",
    ),
    "R2": (
        '    if model == "claude-sonnet-5-5" {\n'
        "        return Some(ApiPriceRates {\n"
        "            input: 2_000_000,\n"
        "            cache_read: 100_000,\n",
        '    if model == "claude-sonnet-5-5" {\n'
        "        return Some(ApiPriceRates {\n"
        "            input: 2_000_000,\n"
        "            cache_read: 200_000,\n",
    ),
    "R3": (
        '    if model == "claude-fable-5-2" {\n'
        "        let multiplier = if fast { 2 } else { 1 };\n"
        "        return Some(ApiPriceRates {\n"
        "            input: 8_000_000 * multiplier,\n",
        '    if model == "claude-fable-5-2" {\n'
        "        let multiplier = if fast { 2 } else { 1 };\n"
        "        return Some(ApiPriceRates {\n"
        "            input: 10_000_000 * multiplier,\n",
    ),
    "R4": (
        '    if model == "claude-mythos-5-1" {\n',
        '    if model == "claude-mythos-5-1-with-no-row" {\n',
    ),
    "R5": (
        '    if model == "claude-mythos-5-2" {\n'
        "        let multiplier = if fast { 2 } else { 1 };\n",
        '    if model == "claude-mythos-5-2" {\n'
        "        let multiplier = if fast { 1 } else { 1 };\n",
    ),
}
path = Path(sys.argv[1])
text = path.read_text()
mode = sys.argv[2]
if mode == "list":
    print("\n".join(PLANTS))
elif mode == "count":
    wrong = [f"{label}: {text.count(old)}" for label, (old, _) in PLANTS.items() if text.count(old) != 1]
    if wrong:
        print("an anchor does not occur once: " + ", ".join(wrong))
        sys.exit(1)
elif mode == "put":
    old, new = PLANTS[sys.argv[3]]
    if text.count(old) != 1:
        raise SystemExit("the anchor does not occur once")
    path.write_text(text.replace(old, new))
else:
    raise SystemExit("mode is list, count or put")
PY
}

# --anchors must not read the artifact directory. It counts and prints one line.
if [ "${1:-}" = "--anchors" ]; then
    if why=$(plants count); then
        echo "ANCHORS $called_as ok"
        exit 0
    fi
    echo "ANCHORS $called_as cannot be planted: $why"
    exit 1
fi

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/price-rows-sabotage"
mkdir -p "$out"
cp "$target" "$out/pricing.rs.original"

restore_and_rebuild() {
    # Keep the status: a failed restore or closing build makes a passing run
    # fail, and never hides a failing one.
    local primary=$?
    if ! cp "$out/pricing.rs.original" "$target"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --features sqlite --lib --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

planted=0
reds=0
# One build and one run of both tests for a label; each test is then read by
# name against the result the label expects of it. A plant counts as red by
# name when every test it names failed and the other stayed green.
run_tests() {
    local label="$1" price_expected="$2" member_expected="$3"
    local log="$out/$label.log" missed=0 pair test expected
    timeout 3000 cargo test --locked -p throttle --features sqlite --lib --no-fail-fast -- \
        "$price_test" "$member_test" > "$log" 2>&1 || true
    for pair in "$price_test=$price_expected" "$member_test=$member_expected"; do
        test="${pair%%=*}"
        expected="${pair##*=}"
        if grep -Eq "^test ([A-Za-z0-9_]+::)*$test \.\.\. $expected\$" "$log"; then
            if [ "$expected" = "FAILED" ]; then
                echo "STATUS $label RED AS PLANTED: $test"
            else
                echo "STATUS $label ok: $test"
            fi
            continue
        fi
        missed=1
        # Said without the result words a receipt reader filters on.
        if [ "$expected" = "FAILED" ]; then
            echo "STATUS $label DID NOT TURN RED: $test"
        else
            echo "STATUS $label IS NOT GREEN: $test"
        fi
        grep -E "^test .* \.\.\. |could not compile" "$log" | sed -e 's/FAILED/failed/' | head -6 | cut -c1-200
    done
    return "$missed"
}

mapfile -t labels < <(plants list)
miss=0
run_tests baseline ok ok || miss=1
for label in "${labels[@]}"; do
    plants put "$label" > "$out/$label.plant.log" 2>&1
    if cmp -s "$out/pricing.rs.original" "$target"; then
        echo "STATUS $label: a plant that changes nothing ends the script" >&2
        exit 1
    fi
    planted=$((planted + 1))
    member_expected=ok
    [ "$label" != "R4" ] || member_expected=FAILED
    if run_tests "$label" FAILED "$member_expected"; then
        reds=$((reds + 1))
    else
        miss=1
    fi
    if ! cp "$out/pricing.rs.original" "$target" || ! cmp -s "$out/pricing.rs.original" "$target"; then
        echo "STATUS $label: restore failed" >&2
        exit 1
    fi
done
run_tests restored ok ok || miss=1

echo "PLANTS $planted, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$planted" -eq "$reds" ] && [ "$planted" -eq "${#labels[@]}" ]
