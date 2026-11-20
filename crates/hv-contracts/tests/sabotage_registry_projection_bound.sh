#!/usr/bin/env bash
# Prove the projection's bound and installed tests read red, each by name:
# (a) a projection that stops the process above its 512-entry bound fails
#     `a_view_over_the_entry_bound_is_refused_by_name_and_count` and
#     `the_largest_snapshot_the_wire_admits_is_refused_and_does_not_stop_the_process`;
# (b) active views that ignore the installed fact fail
#     `a_revision_not_installed_is_absent_from_active_views_and_listed_as_not_installed`.
# plant-anchors: yes
set -euo pipefail
script="$0"
cd "$(dirname "$0")/../../.."
source_file=crates/hv-contracts/src/registry/mod.rs

# One definition of the anchors: `plant <anchors|bound|installed>`.
plant() {
    python3 -I - "$source_file" "$1" "$script" <<'PLANT'
from pathlib import Path
import sys

path, mode, script = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text()
anchors = {
    "bound": (
        """    let entries = BoundedVec::new(output).map_err(|_| ProjectionError::TooManyEntries {
        view: view.as_str(),
        entries: listed,
        max: PROJECTION_ENTRIES_MAX,
    })?;
""",
        """    let _ = listed;
    let entries = BoundedVec::new(output).unwrap_or_else(|_| unreachable!());
""",
    ),
    "installed": (
        """        && package.installed
""",
        "",
    ),
}
if mode == "anchors":
    for name, (needle, _) in anchors.items():
        count = text.count(needle)
        if count != 1:
            print(f"ANCHORS {script} cannot be planted: {name} occurs {count} times, not once")
            raise SystemExit(1)
    print(f"ANCHORS {script} ok")
    raise SystemExit(0)
needle, replacement = anchors[mode]
if text.count(needle) != 1:
    raise SystemExit(f"error: expected one {mode} sabotage anchor, found {text.count(needle)}")
path.write_text(text.replace(needle, replacement))
PLANT
}

if [ "${1:-}" = "--anchors" ]; then
    plant anchors
    exit $?
fi

out="${BUILD_ARTIFACT_DIR:?BUILD_ARTIFACT_DIR is required}/registry-projection-bound-sabotage"
mkdir -p "$out"
backup="$out/mod.rs.original"
cp "$source_file" "$backup"
restore() { cp "$backup" "$source_file"; }
trap restore EXIT

target=capability_projection
run_detector() {
    timeout 900 cargo test --locked -p hv-contracts --test "$target" -- --exact "$1"
}
expect() { # expect <ok|FAILED> <detector> <log name>
    grep -Fxq "running 1 test" "$out/$3"
    grep -Fxq "test $2 ... $1" "$out/$3"
}

declare -A detectors=(
    [bound]="a_view_over_the_entry_bound_is_refused_by_name_and_count the_largest_snapshot_the_wire_admits_is_refused_and_does_not_stop_the_process"
    [installed]="a_revision_not_installed_is_absent_from_active_views_and_listed_as_not_installed"
)

for name in bound installed; do
    for detector in ${detectors[$name]}; do
        if ! run_detector "$detector" 2>&1 | tee "$out/baseline.$detector.log"; then
            echo "error: registry-projection-bound: baseline of $detector did not pass" >&2
            exit 1
        fi
        expect ok "$detector" "baseline.$detector.log"
    done

    plant "$name"

    for detector in ${detectors[$name]}; do
        if run_detector "$detector" 2>&1 | tee "$out/sabotage.$detector.log"; then
            echo "error: registry-projection-bound: plant $name did not fail $detector" >&2
            exit 1
        fi
        # The red is the test's own, not a build error: the test ran and failed.
        expect FAILED "$detector" "sabotage.$detector.log"
    done
    restore
    cmp -s "$backup" "$source_file"
    git diff --exit-code -- "$source_file"
done

for name in bound installed; do
    for detector in ${detectors[$name]}; do
        if ! run_detector "$detector" 2>&1 | tee "$out/restored.$detector.log"; then
            echo "error: registry-projection-bound: restored run of $detector did not pass" >&2
            exit 1
        fi
        expect ok "$detector" "restored.$detector.log"
    done
done
echo "registry-projection-bound self-test ok: plant bound failed 2 detectors by name, plant installed failed 1, restored source passes all 3"
