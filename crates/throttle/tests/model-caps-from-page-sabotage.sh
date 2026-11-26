#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for MODEL-CAPS-FROM-PAGE: each takes away one cell the member cites
# from the provider's page for Claude Opus 5.5, Claude Sonnet 5.5, Claude
# Fable 5.2 or Claude Mythos 5.2, and requires the tests that ask for it to
# fail by name while the other named tests stay green. With the file restored
# every named test passes again at the end of the run.
#
#   Q1  claude-opus-5-5 on the cells of the Opus 5 row again
#   Q2  claude-sonnet-5-5 without its cell: thinking off is forwarded
#   Q3  `between_tools` is forwarded above the bound on claude-sonnet-5-5
#   Q4  the side call's gate ignores the cell
#   Q5  the two 5.2 rows cite no effort ladder
#   Q6  claude-opus-5-5 on the ladder that has no xhigh
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
caps=crates/hv-inference/src/catalog/anthropic_caps.rs

# One definition serves anchor counting and planting.
plants() {
    python3 -I - "$caps" "$@" <<'PY'
import sys
from pathlib import Path

caps = sys.argv[1]
LADDER = (
    "        CapsRow::Opus5 => Some(LADDER_WITHOUT_XHIGH),\n"
    "        CapsRow::Opus4 | CapsRow::Sonnet4 | CapsRow::Claude3 => Some(LADDER_WITHOUT_XHIGH),\n"
    "        CapsRow::Haiku | CapsRow::Claude3_5Haiku | CapsRow::Claude3Haiku => Some(NO_EFFORT),\n"
    "        CapsRow::Haiku5\n"
    "        | CapsRow::Opus5_5\n"
    "        | CapsRow::Sonnet5_5\n"
    "        | CapsRow::Fable5_2\n"
    "        | CapsRow::Mythos5_2 => Some(LADDER_FULL),\n"
    "        CapsRow::Opus4_8\n"
)
PLANTS = {
    "Q1": (
        '    Opus5_5 => "claude-opus-5-5", OPUS_5_5;\n',
        '    Opus5_5 => "claude-opus-5-5", OPUS_5;\n',
    ),
    "Q2": (
        "    between_tools_instead_of_disabled: Some(Effort::High),\n    ..SONNET_5\n",
        "    between_tools_instead_of_disabled: None,\n    ..SONNET_5\n",
    ),
    "Q3": (
        '            } else if thinking_type.as_deref() == Some("between_tools")\n'
        "                && effort.is_some_and(|e| e > max)\n",
        '            } else if thinking_type.as_deref() == Some("between_tools")\n'
        "                && effort.is_some_and(|e| e > max && e < max)\n",
    ),
    "Q4": (
        "        && !caps.thinking_always_on\n"
        "        && caps.between_tools_instead_of_disabled.is_none()\n",
        "        && !caps.thinking_always_on\n",
    ),
    "Q5": (
        LADDER,
        "        CapsRow::Opus5 => Some(LADDER_WITHOUT_XHIGH),\n"
        "        CapsRow::Opus4 | CapsRow::Sonnet4 | CapsRow::Claude3 => Some(LADDER_WITHOUT_XHIGH),\n"
        "        CapsRow::Haiku | CapsRow::Claude3_5Haiku | CapsRow::Claude3Haiku => Some(NO_EFFORT),\n"
        "        CapsRow::Haiku5 | CapsRow::Opus5_5 | CapsRow::Sonnet5_5 => Some(LADDER_FULL),\n"
        "        CapsRow::Fable5_2\n"
        "        | CapsRow::Mythos5_2\n"
        "        | CapsRow::Opus4_8\n",
    ),
    "Q6": (
        LADDER,
        "        CapsRow::Opus5 | CapsRow::Opus5_5 => Some(LADDER_WITHOUT_XHIGH),\n"
        "        CapsRow::Opus4 | CapsRow::Sonnet4 | CapsRow::Claude3 => Some(LADDER_WITHOUT_XHIGH),\n"
        "        CapsRow::Haiku | CapsRow::Claude3_5Haiku | CapsRow::Claude3Haiku => Some(NO_EFFORT),\n"
        "        CapsRow::Haiku5\n"
        "        | CapsRow::Sonnet5_5\n"
        "        | CapsRow::Fable5_2\n"
        "        | CapsRow::Mythos5_2 => Some(LADDER_FULL),\n"
        "        CapsRow::Opus4_8\n",
    ),
}
mode = sys.argv[2]
text = Path(caps).read_text()
if mode == "list":
    print("\n".join(PLANTS))
elif mode == "count":
    wrong = [
        f"{label}: {text.count(old)}"
        for label, (old, _) in PLANTS.items()
        if text.count(old) != 1
    ]
    if wrong:
        print("an anchor does not occur once: " + ", ".join(wrong))
        sys.exit(1)
elif mode == "put":
    old, new = PLANTS[sys.argv[3]]
    if text.count(old) != 1:
        raise SystemExit("the anchor does not occur once")
    Path(caps).write_text(text.replace(old, new))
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/model-caps-from-page-sabotage"
mkdir -p "$out"
cp "$caps" "$out/anthropic_caps.rs.original"

restore() {
    cp "$out/anthropic_caps.rs.original" "$caps" && cmp -s "$out/anthropic_caps.rs.original" "$caps"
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

# The named tests: five of hv-inference, one of the throttle library.
opus=opus_5_5_keeps_its_thinking_on_and_takes_all_five_effort_levels
sonnet=sonnet_5_5_rejects_thinking_off_and_takes_between_tools_at_high_or_below
ladders=fable_5_2_and_mythos_5_2_cite_all_five_effort_levels
override=thinking_injection_plan_covers_every_override_model_cell
rows=the_fable_5_2_and_mythos_5_2_rows_keep_thinking_on_and_take_the_speed_option
served=the_served_catalogue_offers_all_five_effort_levels_on_the_newest_models
inference_tests=("$opus" "$sonnet" "$ladders" "$override" "$rows")
throttle_tests=("$served")

# The tests a label turns red. Every other named test is expected green:
# that is the plant's control.
reds_of() {
    case "$1" in
        baseline | restored) echo "" ;;
        Q1) echo "$opus $override" ;;
        Q2) echo "$sonnet $override" ;;
        Q3 | Q4) echo "$sonnet" ;;
        Q5) echo "$ladders $rows $served" ;;
        Q6) echo "$opus $served" ;;
        *)
            echo "no expectation for $1" >&2
            return 1 ;;
    esac
}

# Both crates are built and run once for a label; each test is then read by
# name against the result the label expects of it. A plant counts as red by
# name when every test it names failed and every other named test stayed
# green.
run_tests() {
    local label="$1" log="$out/$1.log" missed=0 test expected reds
    {
        timeout 3000 cargo test --locked -p hv-inference --lib --no-fail-fast -- \
            "${inference_tests[@]}" || true
        timeout 3000 cargo test --locked -p throttle --features sqlite --lib --no-fail-fast -- \
            "${throttle_tests[@]}" || true
    } > "$log" 2>&1
    reds=" $(reds_of "$label") "
    for test in "${inference_tests[@]}" "${throttle_tests[@]}"; do
        expected=ok
        [[ "$reds" != *" $test "* ]] || expected=FAILED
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
    if cmp -s "$out/anthropic_caps.rs.original" "$caps"; then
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
