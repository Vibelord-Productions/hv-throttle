#!/usr/bin/env bash
# Prove the projection's bound and installed tests read red, each by name:
# (a) a projection that stops the process above its 512-entry bound fails
#     `a_view_over_the_entry_bound_is_refused_by_name_and_count` and
#     `the_largest_snapshot_the_wire_admits_is_refused_and_does_not_stop_the_process`;
# (b) active views that ignore the installed fact fail
#     `a_revision_not_installed_is_absent_from_active_views_and_listed_as_not_installed`.
set -euo pipefail
cd "$(dirname "$0")/../../.."

out="${BUILD_ARTIFACT_DIR:?BUILD_ARTIFACT_DIR is required}/registry-projection-bound-sabotage"
mkdir -p "$out"
source_file=crates/hv-contracts/src/registry/mod.rs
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

for plant in bound installed; do
    for detector in ${detectors[$plant]}; do
        if ! run_detector "$detector" 2>&1 | tee "$out/baseline.$detector.log"; then
            echo "error: registry-projection-bound: baseline of $detector did not pass" >&2
            exit 1
        fi
        expect ok "$detector" "baseline.$detector.log"
    done

    python3 -I - "$source_file" "$plant" <<'PY'
from pathlib import Path
import sys

path, plant = Path(sys.argv[1]), sys.argv[2]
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
needle, replacement = anchors[plant]
if text.count(needle) != 1:
    raise SystemExit(f"error: expected one {plant} sabotage anchor, found {text.count(needle)}")
path.write_text(text.replace(needle, replacement))
PY

    for detector in ${detectors[$plant]}; do
        if run_detector "$detector" 2>&1 | tee "$out/sabotage.$detector.log"; then
            echo "error: registry-projection-bound: plant $plant did not fail $detector" >&2
            exit 1
        fi
        # The red is the test's own, not a build error: the test ran and failed.
        expect FAILED "$detector" "sabotage.$detector.log"
    done
    restore
    cmp -s "$backup" "$source_file"
    git diff --exit-code -- "$source_file"
done

for plant in bound installed; do
    for detector in ${detectors[$plant]}; do
        if ! run_detector "$detector" 2>&1 | tee "$out/restored.$detector.log"; then
            echo "error: registry-projection-bound: restored run of $detector did not pass" >&2
            exit 1
        fi
        expect ok "$detector" "restored.$detector.log"
    done
done
echo "registry-projection-bound self-test ok: plant bound failed 2 detectors by name, plant installed failed 1, restored source passes all 3"
