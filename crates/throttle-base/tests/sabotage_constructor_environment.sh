#!/usr/bin/env bash
# Run only in a managed job. Ten plants in the process constructors of
# crates/throttle-base/src/lib.rs, each watched by its detector in
# tests/constructor_environment.rs by exact name (VIBE-2330's negative leg).
# Every plant takes the same steps:
#   1. the detector passes on the clean source, and exactly one test runs;
#   2. its anchor occurs exactly once, and the plant changes the file;
#   3. the detector is reported FAILED by its exact name, as the only
#      failure, with no compile error;
#   4. the source is restored with no diff left, and the detector is green
#      again.
set -euo pipefail
cd "$(dirname "$0")/../../.."

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/constructor-environment-sabotage"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
source_file=crates/throttle-base/src/lib.rs
cp "$source_file" "$out/lib.rs.original"
restore() { cp "$out/lib.rs.original" "$source_file"; }
trap restore EXIT

run_detector() {
  cargo test --locked -p throttle-base --test constructor_environment "$1" -- --exact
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
  cmp -s "$out/lib.rs.original" "$source_file" && { echo "$label: the plant was not applied" >&2; exit 1; }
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

# (a) the shared scrub forgets one reserved-provider name: the second of the
# two reaches an ordinary child.
plant scrub-forgets-a-name the_ordinary_child_keeps_all_but_the_reserved_names \
  $'    for key in RESERVED_PROVIDER_ENV_NAMES {\n        command.env_remove(key);' \
  $'    for key in &RESERVED_PROVIDER_ENV_NAMES[..1] {\n        command.env_remove(key);'
# (b) the Tokio builder stops scrubbing at its terminal operations, so a
# reserved name set after construction reaches the child.
plant tokio-terminal-scrub-gone the_ordinary_tokio_child_keeps_all_but_the_reserved_names \
  $'    fn scrub_before_launch(&mut self) {\n        scrub_reserved_provider_environment(self.command.as_std_mut());' \
  $'    fn scrub_before_launch(&mut self) {\n        let _ = self.command.as_std_mut();'
# (c) the daemon handoff is built as an ordinary child: its parent's reserved
# names are scrubbed (the rewrite that was backed out on 11 November 2026).
plant replacement-daemon-scrubbed the_replacement_daemon_keeps_its_parents_whole_environment \
  $'pub fn replacement_daemon_command(program: impl AsRef<OsStr>) -> Command {\n    Command::new(program)\n}' \
  $'pub fn replacement_daemon_command(program: impl AsRef<OsStr>) -> Command {\n    let mut command = Command::new(program);\n    scrub_reserved_provider_environment(&mut command);\n    command\n}'

# (d) to (h): one terminal operation launches without the scrub. The scrub at
# construction cannot see a name set afterwards, so each terminal has its own
# detector.
plant std-spawn-unscrubbed the_ordinary_child_scrubs_at_spawn \
  $'    pub fn spawn(&mut self) -> std::io::Result<Child> {\n        self.scrub_before_launch();\n        self.command.spawn()' \
  $'    pub fn spawn(&mut self) -> std::io::Result<Child> {\n        self.command.spawn()'
plant std-output-unscrubbed the_ordinary_child_scrubs_at_output \
  $'    pub fn output(&mut self) -> std::io::Result<Output> {\n        self.scrub_before_launch();\n        self.command.output()\n' \
  $'    pub fn output(&mut self) -> std::io::Result<Output> {\n        self.command.output()\n'
plant std-exec-unscrubbed the_ordinary_child_scrubs_at_exec \
  $'        self.scrub_before_launch();\n        self.command.exec()' \
  $'        self.command.exec()'
plant tokio-spawn-unscrubbed the_ordinary_tokio_child_scrubs_at_spawn \
  $'    pub fn spawn(&mut self) -> std::io::Result<tokio::process::Child> {\n        self.scrub_before_launch();\n        self.command.spawn()' \
  $'    pub fn spawn(&mut self) -> std::io::Result<tokio::process::Child> {\n        self.command.spawn()'
plant tokio-output-unscrubbed the_ordinary_tokio_child_scrubs_at_output \
  $'    pub async fn output(&mut self) -> std::io::Result<Output> {\n        self.scrub_before_launch();\n        self.command.output().await' \
  $'    pub async fn output(&mut self) -> std::io::Result<Output> {\n        self.command.output().await'

# (i) and (j): `status` launches without the scrub, on each builder. The
# detector is the builder's three-row test: its rows end with `status`, and
# the row that sets the reserved names after construction is the red one.
plant std-status-unscrubbed the_ordinary_child_keeps_all_but_the_reserved_names \
  $'    pub fn status(&mut self) -> std::io::Result<ExitStatus> {\n        self.scrub_before_launch();\n        self.command.status()\n' \
  $'    pub fn status(&mut self) -> std::io::Result<ExitStatus> {\n        self.command.status()\n'
plant tokio-status-unscrubbed the_ordinary_tokio_child_keeps_all_but_the_reserved_names \
  $'    pub async fn status(&mut self) -> std::io::Result<ExitStatus> {\n        self.scrub_before_launch();\n        self.command.status().await' \
  $'    pub async fn status(&mut self) -> std::io::Result<ExitStatus> {\n        self.command.status().await'

echo "constructor environment sabotage: all plants detected and the source restored"
