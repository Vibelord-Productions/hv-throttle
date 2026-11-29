#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for MODEL-CAPS-NEWEST: each takes away one thing the member adds for
# Claude Fable 5.2 or Claude Mythos 5.2 and requires the tests that ask for it
# to fail by name, while the tests it does not touch stay green. With the
# three files restored every test passes again at the end of the run.
#
#   P1  the Fable 5.2 capability row without fast mode
#   P2  the Mythos 5.2 capability row without fast mode
#   P3  the Fable 5.2 record out of the bundled list
#   P4  claude-mythos-5-2 out of the static model list
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
caps=crates/hv-inference/src/catalog/anthropic_caps.rs
bundled=crates/throttle/src/model_catalog/metadata.json
proxy=crates/throttle/src/proxy.rs

# One definition serves anchor counting and planting.
plants() {
    python3 -I - "$caps" "$bundled" "$proxy" "$@" <<'PY'
import sys
from pathlib import Path

caps, bundled, proxy = sys.argv[1:4]
PLANTS = {
    "P1": (
        caps,
        "const FABLE_5_2: ModelCaps = ModelCaps {\n    supports_fast: true,\n",
        "const FABLE_5_2: ModelCaps = ModelCaps {\n    supports_fast: false,\n",
    ),
    "P2": (
        caps,
        "const MYTHOS_5_2: ModelCaps = ModelCaps {\n    supports_fast: true,\n",
        "const MYTHOS_5_2: ModelCaps = ModelCaps {\n    supports_fast: false,\n",
    ),
    "P3": (
        bundled,
        '    {"surface":"claude","provider_id":"anthropic","id":"claude-fable-5-2","name":"Claude Fable 5.2","limits":{"context":1000000,"output":128000},"capabilities":{"tools":true,"input":["text","image","pdf"],"output":["text"]}},\n',
        "",
    ),
    "P4": (
        proxy,
        '            { "id": "claude-mythos-5-2",           "object": "model", "owned_by": "anthropic" },\n',
        "",
    ),
}
mode = sys.argv[4]
if mode == "list":
    print("\n".join(PLANTS))
elif mode == "count":
    wrong = []
    for label, (path, old, _) in PLANTS.items():
        n = Path(path).read_text().count(old)
        if n != 1:
            wrong.append(f"{label}: {n}")
    if wrong:
        print("an anchor does not occur once: " + ", ".join(wrong))
        sys.exit(1)
elif mode == "put":
    path, old, new = PLANTS[sys.argv[5]]
    text = Path(path).read_text()
    if text.count(old) != 1:
        raise SystemExit("the anchor does not occur once")
    Path(path).write_text(text.replace(old, new))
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/model-caps-newest-sabotage"
mkdir -p "$out"
cp "$caps" "$out/anthropic_caps.rs.original"
cp "$bundled" "$out/metadata.json.original"
cp "$proxy" "$out/proxy.rs.original"

restore() {
    cp "$out/anthropic_caps.rs.original" "$caps" &&
        cp "$out/metadata.json.original" "$bundled" &&
        cp "$out/proxy.rs.original" "$proxy" &&
        cmp -s "$out/anthropic_caps.rs.original" "$caps" &&
        cmp -s "$out/metadata.json.original" "$bundled" &&
        cmp -s "$out/proxy.rs.original" "$proxy"
}

restore_and_rebuild() {
    # Keep the status: a failed restore or closing build makes a passing run
    # fail, and never hides a failing one.
    local primary=$?
    if ! restore; then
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

# The tests read, by crate. The first four are hv-inference's, the last four
# the throttle library's.
cells=capability_cells_match_the_release_notes
gates=effort_and_speed_injection_gates
strips=sanitizer_strips_speed_where_fast_is_unsupported
rows=the_fable_5_2_and_mythos_5_2_rows_keep_thinking_on_and_take_the_speed_option
census=claude_automatic_membership_requires_a_strict_api_price_row
pin=the_three_newly_priced_claude_models_are_eligible_and_two_of_them_are_bundled
served=the_served_catalogue_lists_fable_5_2_and_mythos_5_2_with_the_speed_option
static_list=models_catalog_lists_the_opus_5_line

# What a label expects, as words of `name=result`. A test a plant does not
# touch is expected green: that is the plant's control.
expectations() {
    case "$1" in
        baseline | restored)
            echo "$cells=ok $gates=ok $strips=ok $rows=ok $census=ok $pin=ok $served=ok $static_list=ok" ;;
        P1 | P2)
            echo "$cells=FAILED $gates=FAILED $strips=FAILED $rows=FAILED $census=ok $pin=ok $served=FAILED $static_list=ok" ;;
        P3)
            echo "$cells=ok $gates=ok $strips=ok $rows=ok $census=FAILED $pin=FAILED $served=FAILED $static_list=ok" ;;
        P4)
            echo "$cells=ok $gates=ok $strips=ok $rows=ok $census=ok $pin=ok $served=ok $static_list=FAILED" ;;
        *)
            echo "no expectation for $1" >&2
            return 1 ;;
    esac
}

# Both crates are built and run once for a label; each test is then read by
# name against the result the label expects of it. A plant counts as red by
# name when every test it names failed and every other one stayed green.
run_tests() {
    local label="$1" log="$out/$1.log" missed=0 pair test expected
    {
        timeout 3000 cargo test --locked -p hv-inference --lib --no-fail-fast -- \
            "$cells" "$gates" "$strips" "$rows" || true
        timeout 3000 cargo test --locked -p throttle --features sqlite --lib --no-fail-fast -- \
            "$census" "$pin" "$served" "$static_list" || true
    } > "$log" 2>&1
    for pair in $(expectations "$label"); do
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
        grep -E "^test .*$test \.\.\. |could not compile" "$log" | sed -e 's/FAILED/failed/' | head -4 | cut -c1-200
    done
    return "$missed"
}

mapfile -t labels < <(plants list)
planted=0
reds=0
miss=0
run_tests baseline || miss=1
for label in "${labels[@]}"; do
    plants put "$label" > "$out/$label.plant.log" 2>&1
    if cmp -s "$out/anthropic_caps.rs.original" "$caps" &&
        cmp -s "$out/metadata.json.original" "$bundled" &&
        cmp -s "$out/proxy.rs.original" "$proxy"; then
        echo "STATUS $label: a plant that changes nothing ends the script" >&2
        exit 1
    fi
    planted=$((planted + 1))
    if run_tests "$label"; then
        reds=$((reds + 1))
    else
        miss=1
    fi
    if ! restore; then
        echo "STATUS $label: restore failed" >&2
        exit 1
    fi
done
run_tests restored || miss=1

echo "PLANTS $planted, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$planted" -eq "$reds" ] && [ "$planted" -eq "${#labels[@]}" ]
