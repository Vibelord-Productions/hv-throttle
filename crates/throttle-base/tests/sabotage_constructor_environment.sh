#!/usr/bin/env bash
# Run only in a managed job. Eleven plants under the process constructors
# that throttle-base exports, each watched by its detector in
# tests/constructor_environment.rs by exact name (VIBE-2330's negative leg).
#
# Two source files carry the plants, because the constructors stand in two
# places since A25 step 2:
#   - crates/hv-sys/src/command.rs holds the synchronous ordinary builder,
#     which throttle-base re-exports under its own names. A plant there must
#     turn a throttle-base detector red: that is the proof that the re-export
#     reaches hv-sys's scrub.
#   - crates/throttle-base/src/lib.rs holds the Tokio ordinary builder, the
#     shared scrub it uses, and the replacement daemon's constructor.
#
# Every plant takes the same steps:
#   1. the detector passes on the clean source, and exactly one test runs;
#   2. its anchor occurs exactly once in its file, and the plant changes it;
#   3. the detector is reported FAILED by its exact name, as the only
#      failure, with no compile error;
#   4. the file is restored with no diff left, and the detector is green
#      again.
set -euo pipefail
cd "$(dirname "$0")/../../.."

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/constructor-environment-sabotage"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
base_file=crates/throttle-base/src/lib.rs
sys_file=crates/hv-sys/src/command.rs
cp "$base_file" "$out/lib.rs.original"
cp "$sys_file" "$out/command.rs.original"
restore() {
  cp "$out/lib.rs.original" "$base_file"
  cp "$out/command.rs.original" "$sys_file"
}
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
  local label=$1 name=$2 file=$3 anchor=$4 replacement=$5
  green "$name" "$out/$label-baseline.log"
  python3 -I - "$file" "$anchor" "$replacement" <<'PY'
import sys
from pathlib import Path
path, anchor, replacement = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text()
if text.count(anchor) != 1:
    raise SystemExit(f"the anchor occurs {text.count(anchor)} times in {path}, expected exactly once: {anchor!r}")
path.write_text(text.replace(anchor, replacement, 1))
PY
  if git diff --quiet -- "$file"; then echo "$label: the plant was not applied" >&2; exit 1; fi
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
  git diff --exit-code -- "$base_file" "$sys_file"
  green "$name" "$out/$label-restored.log"
  echo "$label: restored, $name ok"
}

# --- The synchronous builder: hv-sys's, reached through throttle-base. ---

# (a) hv-sys's scrub forgets one reserved-provider name: the second of the
# two reaches an ordinary child that throttle-base's name built.
plant sys-scrub-forgets-a-name the_ordinary_child_keeps_all_but_the_reserved_names "$sys_file" \
  $'    for name in RESERVED_PROVIDER_ENV {\n        command.env_remove(name);' \
  $'    for name in &RESERVED_PROVIDER_ENV[..1] {\n        command.env_remove(name);'
# (b) to (e): one terminal operation launches without the scrub. The scrub at
# construction cannot see a name set afterwards, so each terminal has its own
# detector; `status` is read by the builder's three-row test, whose rows end
# with `status`.
plant std-spawn-unscrubbed the_ordinary_child_scrubs_at_spawn "$sys_file" \
  $'    pub fn spawn(&mut self) -> std::io::Result<Child> {\n        self.scrub_before_launch();\n        self.command.spawn()' \
  $'    pub fn spawn(&mut self) -> std::io::Result<Child> {\n        self.command.spawn()'
plant std-status-unscrubbed the_ordinary_child_keeps_all_but_the_reserved_names "$sys_file" \
  $'    pub fn status(&mut self) -> std::io::Result<ExitStatus> {\n        self.scrub_before_launch();\n        self.command.status()\n' \
  $'    pub fn status(&mut self) -> std::io::Result<ExitStatus> {\n        self.command.status()\n'
plant std-output-unscrubbed the_ordinary_child_scrubs_at_output "$sys_file" \
  $'    pub fn output(&mut self) -> std::io::Result<Output> {\n        self.scrub_before_launch();\n        self.command.output()\n' \
  $'    pub fn output(&mut self) -> std::io::Result<Output> {\n        self.command.output()\n'
plant std-exec-unscrubbed the_ordinary_child_scrubs_at_exec "$sys_file" \
  $'        self.scrub_before_launch();\n        self.command.exec()' \
  $'        self.command.exec()'

# --- The Tokio builder and the replacement daemon: throttle-base's own. ---

# (f) throttle-base's shared scrub forgets one reserved-provider name: the
# second of the two reaches an ordinary Tokio child.
plant base-scrub-forgets-a-name the_ordinary_tokio_child_keeps_all_but_the_reserved_names "$base_file" \
  $'    for key in RESERVED_PROVIDER_ENV_NAMES {\n        command.env_remove(key);' \
  $'    for key in &RESERVED_PROVIDER_ENV_NAMES[..1] {\n        command.env_remove(key);'
# (g) the Tokio builder stops scrubbing at its terminal operations, so a
# reserved name set after construction reaches the child.
plant tokio-terminal-scrub-gone the_ordinary_tokio_child_keeps_all_but_the_reserved_names "$base_file" \
  $'    fn scrub_before_launch(&mut self) {\n        scrub_reserved_provider_environment(self.command.as_std_mut());' \
  $'    fn scrub_before_launch(&mut self) {\n        let _ = self.command.as_std_mut();'
# (h) the daemon handoff is built as an ordinary child: its parent's reserved
# names are scrubbed (the rewrite that was backed out on 11 November 2026).
plant replacement-daemon-scrubbed the_replacement_daemon_keeps_its_parents_whole_environment "$base_file" \
  $'pub fn replacement_daemon_command(program: impl AsRef<OsStr>) -> Command {\n    Command::new(program)\n}' \
  $'pub fn replacement_daemon_command(program: impl AsRef<OsStr>) -> Command {\n    let mut command = Command::new(program);\n    scrub_reserved_provider_environment(&mut command);\n    command\n}'
# (i) to (k): one Tokio terminal operation launches without the scrub.
plant tokio-spawn-unscrubbed the_ordinary_tokio_child_scrubs_at_spawn "$base_file" \
  $'    pub fn spawn(&mut self) -> std::io::Result<tokio::process::Child> {\n        self.scrub_before_launch();\n        self.command.spawn()' \
  $'    pub fn spawn(&mut self) -> std::io::Result<tokio::process::Child> {\n        self.command.spawn()'
plant tokio-status-unscrubbed the_ordinary_tokio_child_keeps_all_but_the_reserved_names "$base_file" \
  $'    pub async fn status(&mut self) -> std::io::Result<ExitStatus> {\n        self.scrub_before_launch();\n        self.command.status().await' \
  $'    pub async fn status(&mut self) -> std::io::Result<ExitStatus> {\n        self.command.status().await'
plant tokio-output-unscrubbed the_ordinary_tokio_child_scrubs_at_output "$base_file" \
  $'    pub async fn output(&mut self) -> std::io::Result<Output> {\n        self.scrub_before_launch();\n        self.command.output().await' \
  $'    pub async fn output(&mut self) -> std::io::Result<Output> {\n        self.command.output().await'

echo "constructor environment sabotage: all plants detected and the source restored"
