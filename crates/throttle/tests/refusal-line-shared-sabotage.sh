#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for VIBE-3798, the model service's half: each breaks one thing the
# shared refusal line rests on at this end and requires the tests that hold
# it to fail by name, while the other named tests stay green. With the two
# files restored every named test passes again at the end of the run.
#
#   V1  the model service prints the line with another prefix
#   V2  the loader's shared record carries the reason where the path belongs
#   V3  a NUL is left in a text the shared record refuses
#   V4  the start exits with the general failure code, not the shared one
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
loader=crates/throttle/src/config.rs
program=apps/hv-inferenced/src/main.rs

# One definition serves anchor counting and planting.
plants() {
    python3 -I - "$loader" "$program" "$@" <<'PY'
import sys
from pathlib import Path

loader, program = sys.argv[1:3]
PLANTS = {
    "V1": (
        program,
        '                eprintln!("{}", refusal.to_line());\n',
        '                eprintln!("{}", refusal.to_line().replacen("refused ", "refused: ", 1));\n',
    ),
    "V2": (
        loader,
        "            path: refusal_text(&self.path.to_string_lossy()),\n"
        "            reason: refusal_text(&self.reason),\n",
        "            path: refusal_text(&self.reason),\n"
        "            reason: refusal_text(&self.path.to_string_lossy()),\n",
    ),
    "V3": (
        loader,
        "    let mut kept: String = value.chars().filter(|c| *c != '\\0').collect();\n",
        "    let mut kept: String = value.to_owned();\n",
    ),
    "V4": (
        program,
        "                ExitCode::from(config_refusal::EXIT_CODE)\n",
        "                ExitCode::FAILURE\n",
    ),
}
mode = sys.argv[3]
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
    path, old, new = PLANTS[sys.argv[4]]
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/refusal-line-shared-sabotage"
mkdir -p "$out"
cp "$loader" "$out/config.rs.original"
cp "$program" "$out/main.rs.original"

restore() {
    cp "$out/config.rs.original" "$loader" &&
        cp "$out/main.rs.original" "$program" &&
        cmp -s "$out/config.rs.original" "$loader" &&
        cmp -s "$out/main.rs.original" "$program"
}

restore_and_rebuild() {
    # Keep the status: a failed restore or closing build makes a passing run
    # fail, and never hides a failing one.
    local primary=$?
    if ! restore; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p hv-inferenced --test boot --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

# The named tests: two of the throttle library, one of the model service's
# boot program (it starts the real program and reads its last line).
census=a_refused_configurations_record_repeats_no_value_of_the_file
arm=a_refusal_with_a_nul_or_an_overlong_text_still_prints_a_line_the_shared_reader_takes
boot=a_refused_configuration_ends_the_start_with_one_line_naming_the_file_the_line_and_the_reason
loader_tests=("$census" "$arm")
boot_tests=("$boot")

# The tests a label turns red. Every other named test is expected green:
# that is the plant's control.
reds_of() {
    case "$1" in
        baseline | restored) echo "" ;;
        V1 | V4) echo "$boot" ;;
        V2) echo "$census $arm $boot" ;;
        V3) echo "$arm" ;;
        *)
            echo "no expectation for $1" >&2
            return 1 ;;
    esac
}

# Both programs are built and run once for a label; each test is then read
# by name against the result the label expects of it. A plant counts as red
# by name when every test it names failed and every other named test stayed
# green.
run_tests() {
    local label="$1" log="$out/$1.log" missed=0 test expected reds
    {
        timeout 3000 cargo test --locked -p throttle --features sqlite --lib --no-fail-fast -- \
            "${loader_tests[@]}" || true
        timeout 3000 cargo test --locked -p hv-inferenced --test boot --no-fail-fast -- \
            "${boot_tests[@]}" || true
    } > "$log" 2>&1
    reds=" $(reds_of "$label") "
    for test in "${loader_tests[@]}" "${boot_tests[@]}"; do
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
    if cmp -s "$out/config.rs.original" "$loader" && cmp -s "$out/main.rs.original" "$program"; then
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
