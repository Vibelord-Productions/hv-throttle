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
#   V5  the loader hands the shared record the path's lossy text, not its
#       own bytes (the path carried exactly, REFUSAL-LINE-PATH-EXACT)
#   V6  a path the shared record refuses is said as the reason, not as its
#       cut text
#   V7  the model service reads its arguments as text again, so a start by a
#       path that is no text ends before any word is read
#       (MODEL-SERVICE-STARTS-UNDER-A-HOME-WHOSE-PATH-IS-NOT-TEXT)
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
        "        if let Ok(exact) = Shared::for_path(own, line, reason.clone()) {\n",
        "        if let Ok(exact) = Shared::for_path(reason.as_str().as_bytes(), line, reason.clone()) {\n",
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
    "V5": (
        loader,
        "        let own = self.path.as_os_str().as_encoded_bytes();\n",
        "        let own = self.path.to_string_lossy();\n        let own = own.as_bytes();\n",
    ),
    "V6": (
        loader,
        "        Shared::for_path(text.as_str().as_bytes(), line, reason)\n",
        "        Shared::for_path(reason.as_str().as_bytes(), line, text)\n",
    ),
    "V7": (
        program,
        "    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();\n"
        "    let words: Option<Vec<&str>> = args.iter().map(|arg| arg.to_str()).collect();\n",
        "    let args: Vec<String> = std::env::args().skip(1).collect();\n"
        "    let words: Option<Vec<&str>> = Some(args.iter().map(String::as_str).collect());\n",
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

# The named tests: four of the throttle library, five of the model service's
# boot program (each starts the real program and reads its last line; the
# second on a home whose name holds a byte that is no text, held to the
# shared definition's exact-form fixture; the third on two such homes whose
# names differ in that one byte, VIBE-3814).
census=a_refused_configurations_record_repeats_no_value_of_the_file
arm=a_refusal_with_a_nul_or_an_overlong_text_still_prints_a_line_the_shared_reader_takes
exact=the_refusal_record_carries_a_path_that_is_no_text_by_its_own_bytes
cut=a_path_the_shared_record_refuses_is_still_said_as_its_cut_text
boot=a_refused_configuration_ends_the_start_with_one_line_naming_the_file_the_line_and_the_reason
stray=a_refused_file_under_a_home_with_a_stray_byte_prints_the_exact_form_line
names=two_refused_files_whose_names_differ_in_a_byte_that_is_no_text_are_told_apart
argv=the_program_started_by_a_path_that_is_no_text_reads_its_arguments
inst=a_service_installed_under_a_path_that_is_no_text_starts_and_refuses_as_under_any_other
loader_tests=("$census" "$arm" "$exact" "$cut")
boot_tests=("$boot" "$stray" "$names" "$argv" "$inst")

# The tests a label turns red. Every other named test is expected green:
# that is the plant's control.
reds_of() {
    case "$1" in
        baseline | restored) echo "" ;;
        V1 | V4) echo "$boot $stray $names $inst" ;;
        V2) echo "$census $arm $exact $cut $boot $stray $names $inst" ;;
        V3) echo "$arm $cut" ;;
        V5) echo "$exact $stray $names $inst" ;;
        V6) echo "$cut" ;;
        V7) echo "$argv $inst" ;;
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
