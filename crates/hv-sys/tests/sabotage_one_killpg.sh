#!/usr/bin/env bash
# plant-anchors: yes
# One killpg call behind every group signal of crates/hv-sys/src/process.rs
# (Reactor, RCT-hv-sys-one-killpg; rocket-review's nit on 06260e8b99b7). Each
# leg puts one fault into that file, shows its named detector red, restores
# the file and shows the detector green again:
#   refusal-kind-changed   the shared refusal of group 0 and 1 answers with
#                          another error kind (the found form reads it too)
#   gone-group-is-error    the shared reading of a group that is gone takes
#                          another errno for it
#   second-killpg-call     a second killpg call is written in the module
# No leg removes a refusal: a planted file never signals group 0 or 1, and
# the second call of the last leg is in a function nothing calls.
# `--anchors` only counts each leg's anchor in its file (build/plant-anchors.mjs).
# Otherwise run only in a managed job.
set -euo pipefail
cd "$(dirname "$0")/../../.."

# The legs, one definition: name, file, anchor, planted text, then the cargo
# test target and the detector.
legs() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

P = "crates/hv-sys/src/process.rs"
T = "process::tests::"
LEGS = [
    ("refusal-kind-changed", P,
     "            std::io::ErrorKind::InvalidInput,\n            \"refusing to signal process group 0 or 1\",",
     "            std::io::ErrorKind::PermissionDenied,\n            \"refusing to signal process group 0 or 1\",",
     "lib", T + "signal_group_found_refuses_this_group_init_and_out_of_range_ids"),
    ("gone-group-is-error", P,
     "    if error.raw_os_error() == Some(libc::ESRCH) {",
     "    if error.raw_os_error() == Some(libc::ENOSYS) {",
     "lib", T + "signal_group_found_says_whether_the_group_had_a_member"),
    ("second-killpg-call", P,
     "fn killpg_found(pgid: u32, signal: libc::c_int) -> std::io::Result<bool> {",
     "#[allow(dead_code)]\nfn a_second_call(pgid: libc::pid_t) -> libc::c_int {\n"
     "    // SAFETY: a plant; nothing calls it, and signal 0 sends nothing.\n"
     "    unsafe { libc::killpg(pgid, 0) }\n}\n\n#[cfg(unix)]\n"
     "fn killpg_found(pgid: u32, signal: libc::c_int) -> std::io::Result<bool> {",
     "lib", T + "every_group_signal_goes_through_the_one_killpg_call"),
]
mode = sys.argv[1]
if mode == "list":
    for name, path, _, _, target, detector in LEGS:
        print(name, path, target, detector)
elif mode == "anchors":
    bad = []
    for name, path, anchor, _, _, _ in LEGS:
        found = Path(path).read_text().count(anchor)
        if found != 1:
            bad.append(f"{name}: the anchor in {path} occurs {found} times, not once")
    print("; ".join(bad))
    sys.exit(1 if bad else 0)
elif mode == "plant":
    name = sys.argv[2]
    (path, anchor, planted) = next((p, a, t) for n, p, a, t, _, _ in LEGS if n == name)
    text = Path(path).read_text()
    if text.count(anchor) != 1:
        raise SystemExit(f"{name}: expected one anchor in {path}, found {text.count(anchor)}")
    Path(path).write_text(text.replace(anchor, planted))
PY
}

if [ "${1:-}" = "--anchors" ]; then
    if problems=$(legs anchors); then
        echo "ANCHORS $0 ok"
        exit 0
    fi
    echo "ANCHORS $0 cannot be planted: $problems"
    exit 1
fi

out="${BUILD_ARTIFACT_DIR:?BUILD_ARTIFACT_DIR is required}/one-killpg-sabotage"
mkdir -p "$out"
planted_file=""
restore() {
    if [ -n "$planted_file" ]; then
        cp "$out/original" "$planted_file"
        planted_file=""
    fi
}
trap restore EXIT

# The detector of a leg: one unit test of the crate's library, by its exact
# name, so a planted file runs no other test.
run_detector() {
    timeout 1800 cargo test --locked -p hv-sys --lib -- --exact "$2"
}

legs anchors
plants=0
red_by_name=0
while read -r name file target detector; do
    log="$out/$name"
    if ! run_detector "$target" "$detector" > "$log.baseline.log" 2>&1; then
        cat "$log.baseline.log"
        echo "$name: baseline did not pass" >&2
        exit 1
    fi
    grep -Fxq "test $detector ... ok" "$log.baseline.log"
    cp "$file" "$out/original"
    planted_file="$file"
    legs plant "$name"
    plants=$((plants + 1))
    status=0
    run_detector "$target" "$detector" > "$log.planted.log" 2>&1 || status=$?
    restore
    if [ "$status" -eq 0 ] || ! grep -Fxq "test $detector ... FAILED" "$log.planted.log" || grep -Eq '^error\[|could not compile' "$log.planted.log"; then
        cat "$log.planted.log"
        echo "$name: the named detector must fail after compilation" >&2
        exit 1
    fi
    red_by_name=$((red_by_name + 1))
    git diff --exit-code -- "$file"
    if ! run_detector "$target" "$detector" > "$log.restored.log" 2>&1; then
        cat "$log.restored.log"
        echo "$name: restored run did not pass" >&2
        exit 1
    fi
    grep -Fxq "test $detector ... ok" "$log.restored.log"
    echo "PLANT $name detected by $detector"
done < <(legs list)
echo "SUMMARY $(basename "$0"): PLANTS $plants, RED BY NAME $red_by_name"
test "$plants" = 3
test "$red_by_name" = 3
