#!/usr/bin/env bash
# Run only in a managed job. The planted empty-delta construction must make the test fail.
set -euo pipefail
out=${BUILD_ARTIFACT_DIR:?managed job artifact directory required}/empty-delta-sabotage
mkdir -p "$out"
source_file=crates/throttle/src/native_inference/stream.rs
cp "$source_file" "$out/stream.rs.original"
trap 'cp "$out/stream.rs.original" "$source_file"' EXIT

python3 - "$source_file" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
old = """    // Providers may send an empty text delta between real chunks. TextDelta
    // carries at least one byte, so an empty provider delta has no port event.
    if text.is_empty() {
        return Vec::new();
    }
"""
new = """    // sabotage: an empty provider delta reaches bounded content construction.
"""
assert text.count(old) == 1, "empty-delta guard changed"
path.write_text(text.replace(old, new))
PY

status=0
cargo test --locked -p throttle --lib \
    native_inference_empty_text_delta_emits_no_event_and_one_byte_delta_emits_one_event \
    -- --exact > "$out/wrong-empty-delta.log" 2>&1 || status=$?
test "$status" -eq 101
grep -Fq "test native_inference::stream::tests::native_inference_empty_text_delta_emits_no_event_and_one_byte_delta_emits_one_event ... FAILED" "$out/wrong-empty-delta.log"
printf 'SABOTAGE DETECTED: empty text delta construction fails the zero-event assertion\n'
