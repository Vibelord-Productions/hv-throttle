#!/usr/bin/env bash
# Prove the last-check tests of the capability registry contract read red:
# a package listing that reports every revision's last check as passed fails
# `a_revision_nothing_has_checked_reads_not_checked_never_passed` and
# `the_last_check_reaches_the_package_listing_with_its_time_and_reason`, each
# by its name.
set -euo pipefail
cd "$(dirname "$0")/../../.."

out="${BUILD_ARTIFACT_DIR:?BUILD_ARTIFACT_DIR is required}/registry-last-check-sabotage"
mkdir -p "$out"
source_file=crates/hv-contracts/src/registry/mod.rs
backup="$out/mod.rs.original"
cp "$source_file" "$backup"
restore() { cp "$backup" "$source_file"; }
trap restore EXIT

# test target, detector
legs=(
    "capability_projection a_revision_nothing_has_checked_reads_not_checked_never_passed"
    "capability_projection the_last_check_reaches_the_package_listing_with_its_time_and_reason"
)

run_detector() {
    timeout 900 cargo test --locked -p hv-contracts --test "$1" -- --exact "$2"
}

for leg in "${legs[@]}"; do
    read -r target detector <<<"$leg"
    if ! run_detector "$target" "$detector" 2>&1 | tee "$out/baseline.$target.log"; then
        echo "registry-last-check: baseline of $detector did not pass" >&2
        exit 1
    fi
    grep -Fxq "running 1 test" "$out/baseline.$target.log"
    grep -Fxq "test $detector ... ok" "$out/baseline.$target.log"
done

python3 -I - "$source_file" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
needle = """                    last_check: package.last_check.clone(),
"""
replacement = """                    last_check: LastCheck::Passed { at_unix_ms: 0 },
"""
if text.count(needle) != 1:
    raise SystemExit(f"expected one sabotage anchor, found {text.count(needle)}")
path.write_text(text.replace(needle, replacement))
PY

for leg in "${legs[@]}"; do
    read -r target detector <<<"$leg"
    if run_detector "$target" "$detector" 2>&1 | tee "$out/sabotage.$target.log"; then
        echo "registry-last-check: a listing that reports every check as passed did not fail $detector" >&2
        exit 1
    fi
    # The red is the assertion's, not a build error: the test ran and failed.
    grep -Fxq "running 1 test" "$out/sabotage.$target.log"
    grep -Fxq "test $detector ... FAILED" "$out/sabotage.$target.log"
done
restore
cmp -s "$backup" "$source_file"
git diff --exit-code -- "$source_file"

for leg in "${legs[@]}"; do
    read -r target detector <<<"$leg"
    if ! run_detector "$target" "$detector" 2>&1 | tee "$out/restored.$target.log"; then
        echo "registry-last-check: restored run of $detector did not pass" >&2
        exit 1
    fi
    grep -Fxq "running 1 test" "$out/restored.$target.log"
    grep -Fxq "test $detector ... ok" "$out/restored.$target.log"
done
