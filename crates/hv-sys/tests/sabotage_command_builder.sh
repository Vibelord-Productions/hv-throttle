#!/usr/bin/env bash
# Run only in a managed job. Three plants in the opaque builders of
# crates/hv-sys/src/command.rs, each watched by its detector in that file's
# test module by exact name. The detectors run with every feature on, because
# the Tokio builder and its tests exist only behind the `tokio` feature.
# Every plant takes the same steps:
#   1. the detector passes on the clean source, and exactly one test runs;
#   2. its anchor occurs exactly once, and the plant changes the file;
#   3. the detector is reported FAILED by its exact name, as the only
#      failure, with no compile error;
#   4. the source is restored with no diff left, and the detector is green
#      again.
set -euo pipefail
cd "$(dirname "$0")/../../.."

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/command-builder-sabotage"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
source_file=crates/hv-sys/src/command.rs
cp "$source_file" "$out/command.rs.original"
restore() { cp "$out/command.rs.original" "$source_file"; }
trap restore EXIT

run_detector() {
  cargo test --locked -p hv-sys --all-features --lib "$1" -- --exact
}

green() {
  local name=$1 log=$2
  run_detector "$name" > "$log" 2>&1 || { cat "$log"; echo "$name: not green" >&2; exit 1; }
  grep -Fxq "test $name ... ok" "$log" || { cat "$log"; echo "$name: not reported ok" >&2; exit 1; }
  grep -q 'test result: ok. 1 passed' "$log" || { cat "$log"; echo "$name: not exactly one test ran" >&2; exit 1; }
}

plant() {
  local label=$1 name=$2 anchor=$3 replacement=$4
  green "$name" "$out/$label-baseline.log"
  python3 -I - "$source_file" "$anchor" "$replacement" <<'PY'
import sys
from pathlib import Path
path, anchor, replacement = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text()
if text.count(anchor) != 1:
    raise SystemExit(f"the anchor occurs {text.count(anchor)} times, expected exactly once: {anchor!r}")
path.write_text(text.replace(anchor, replacement, 1))
PY
  cmp -s "$out/command.rs.original" "$source_file" && { echo "$label: the plant was not applied" >&2; exit 1; }
  if run_detector "$name" > "$out/$label.log" 2>&1; then
    cat "$out/$label.log"; echo "$label: the detector did not fail" >&2; exit 1
  fi
  if grep -E '^error(\[|:)|could not compile' "$out/$label.log" | grep -vqF 'error: test failed, to rerun pass'; then
    cat "$out/$label.log"; echo "$label: the plant broke the build, which is not a detection" >&2; exit 1
  fi
  grep -Fxq "test $name ... FAILED" "$out/$label.log" || { cat "$out/$label.log"; echo "$label: $name was not reported FAILED" >&2; exit 1; }
  grep -q 'test result: FAILED. 0 passed; 1 failed' "$out/$label.log" || { cat "$out/$label.log"; echo "$label: not exactly the one detector failed" >&2; exit 1; }
  echo "$label: detected ($name FAILED)"
  restore
  git diff --exit-code -- "$source_file"
  green "$name" "$out/$label-restored.log"
  echo "$label: restored, $name ok"
}

# (a) `exec` replaces the process without the last removal of the reserved
# names: a name set after construction reaches the program it runs.
plant exec-unscrubbed command::tests::exec_scrubs_reserved_names_before_it_replaces_the_process \
  $'        self.scrub_before_launch();\n        self.command.exec()' \
  $'        self.command.exec()'
# (b) `create_new_session` installs nothing: the child stays in its parent's
# session.
plant new-session-not-installed command::tests::a_child_with_a_new_session_leads_it \
  $'        crate::process::ChildCommandExt::create_new_session(&mut self.command);\n        self' \
  $'        let _ = &mut self.command;\n        self'
# (c) the Tokio builder's `inherit_liveness_lock` forwards nothing: the lock
# stays close-on-exec and never reaches the child.
plant tokio-liveness-lock-not-forwarded command::tests::an_ordinary_tokio_child_inherits_the_liveness_lock \
  $'        crate::process::ChildCommandExt::inherit_liveness_lock(self.command.as_std_mut(), file)?;\n        Ok(self)' \
  $'        let _ = file;\n        Ok(self)'

echo "command builder sabotage: all plants detected and the source restored"
