#!/usr/bin/env bash
# The local service's refusal record (crates/hv-contracts/src/installation/service_refusal.rs; the register row
# LOCAL-SERVICE-JUDGED-AS-THE-STORES-ONE-WRITER-AFTER-THE-CROSSING): one closed word on one line, read only as the
# writer's own bytes and only beside the exit of the word's class. Each plant takes one of those rules away, and its
# named tests must turn red by name. Run the plants only in a managed job, from the repository root. The source is
# restored after every plant.
# plant-anchors: yes
# Called with `--anchors` it only counts each plant's anchors in the source as it stands and says whether every
# plant can still be put in: no build, no write, no artifact folder (build/plant-anchors.mjs asks every opted-in
# script that). Both modes read the same strings, from the one list PLANTS below. A test's stdout and stderr are
# kept apart: the verdict lines are read from stdout, the compiler's refusals from stderr.
set -euo pipefail
cd "$(dirname "$0")/../../.."
mode=plant
artifacts=""
if [ "${1:-}" = "--anchors" ]; then
    mode=anchors
else
    artifacts="${BUILD_ARTIFACT_DIR:?run inside a managed job}"
fi
python3 -I - "$mode" "$0" "$artifacts" <<'PY'
from pathlib import Path
import subprocess
import sys

mode, script, artifacts = sys.argv[1], sys.argv[2], sys.argv[3]
RECORD = Path('crates/hv-contracts/src/installation/service_refusal.rs')
SOURCES = [RECORD]
originals = {path: path.read_bytes() for path in SOURCES}
BOUND_S = 3000
# Each test runner: the cargo command before the names.
RUNNERS = {
    'record': ['cargo', 'test', '--locked', '--no-fail-fast', '-p', 'hv-contracts', '--test',
               'installation_service_refusal', '--', '--exact'],
}
NAMES = ('record', 'the_names_and_the_exits_the_two_ends_share')
LIST = ('record', 'the_closed_list_is_these_words_in_these_classes')
EVERY = ('record', 'every_word_writes_one_line_and_reads_it_back_with_its_class')
AGREE = ('record', 'a_word_reads_only_beside_the_exit_of_its_class')
LINE_END = ('record', 'the_line_reads_with_or_without_its_line_end')
BYTES = ('record', 'bytes_other_than_the_writers_are_no_record')
EPOCH = ('record', 'the_epoch_word_reads_beside_the_epoch_exit_only')
ALL = [NAMES, LIST, EVERY, AGREE, LINE_END, BYTES, EPOCH]

# key, what it takes away, [(source, the text, what stands in its place)], the tests that must go red by name.
PLANTS = [
    ('exit-ignored', 'a word is read whatever the role\'s exit was',
     [(RECORD, '    (exit == RoleExit::Code(class.exit_code())).then_some(ServiceRefusal { word, class })\n',
       '    let _ = exit;\n    Some(ServiceRefusal { word, class })\n')],
     [AGREE, EPOCH]),
    ('hold-words-retried', 'the fifteen hold words are classed retry',
     [(RECORD, '            | Self::WebPortFileNotPrivate => RefusalClass::Hold,\n',
       '            | Self::WebPortFileNotPrivate => RefusalClass::Retry,\n')],
     [LIST, AGREE]),
    ('retry-words-held', 'the nine retry words are classed hold, so a cause that passes by itself waits for a person',
     [(RECORD, '            | Self::WebBindFailed => RefusalClass::Retry,\n',
       '            | Self::WebBindFailed => RefusalClass::Hold,\n')],
     [LIST]),
    ('epoch-word-retried', 'the epoch word is classed retry, off the bounded window',
     [(RECORD, '            Self::EpochMoved => RefusalClass::EpochMoved,\n',
       '            Self::EpochMoved => RefusalClass::Retry,\n')],
     [LIST, EPOCH]),
    ('line-read-by-its-end', 'a line that only ends with a record is read as one',
     [(RECORD, '        .find(|word| word.to_line() == line)?;\n',
       '        .find(|word| line.ends_with(&word.to_line()))?;\n')],
     [BYTES]),
    ('a-second-member', 'the record carries a second member',
     [(RECORD, '        format!("{LINE_PREFIX}{{\\"code\\":\\"{}\\"}}", self.wire())\n',
       '        format!("{LINE_PREFIX}{{\\"code\\":\\"{}\\",\\"detail\\":\\"\\"}}", self.wire())\n')],
     [EVERY, LINE_END]),
    ('line-end-kept', 'the line is read with its line end still on it',
     [(RECORD, '    let line = last_line\n'
       '        .strip_suffix(\'\\n\')\n'
       '        .map_or(last_line, |line| line.strip_suffix(\'\\r\').unwrap_or(line));\n',
       '    let line = last_line;\n')],
     [LINE_END]),
    ('any-trailing-space-trimmed', 'a space or a tab after the record is trimmed and the line read',
     [(RECORD, '    let line = last_line\n'
       '        .strip_suffix(\'\\n\')\n'
       '        .map_or(last_line, |line| line.strip_suffix(\'\\r\').unwrap_or(line));\n',
       '    let line = last_line.trim_end();\n')],
     [BYTES]),
    ('hold-exit-moved', 'the hold exit is another number than the service\'s refused code',
     [(RECORD, 'pub const HOLD_EXIT: i32 = 3;\n',
       'pub const HOLD_EXIT: i32 = 78;\n')],
     [NAMES]),
    ('a-word-respelled', 'one word of the closed list is spelled another way',
     [(RECORD, '        StoreKey = "store_key",\n',
       '        StoreKey = "store-key",\n')],
     [LIST]),
]

if mode == 'anchors':
    for key, _words, edits, _tests in PLANTS:
        for source, old, _new in edits:
            count = originals[source].decode().count(old)
            if count != 1:
                print(f'ANCHORS {script} cannot be planted: {key} in {source} occurs {count} times, not once')
                sys.exit(1)
    print(f'ANCHORS {script} ok')
    sys.exit(0)

out = Path(artifacts) / 'service-refusal-sabotage'
out.mkdir(parents=True, exist_ok=True)


def run(tag, tests):
    """The named tests, one cargo run a runner; (all exit 0, ok names, red names, compiled)."""
    clean, ok, red, compiled = True, set(), set(), True
    for runner in sorted({runner for runner, _name in tests}):
        names = [name for r, name in tests if r == runner]
        try:
            done = subprocess.run([*RUNNERS[runner], *names], capture_output=True, text=True, timeout=BOUND_S)
            code, stdout, stderr = done.returncode, done.stdout, done.stderr
        except subprocess.TimeoutExpired:
            code, stdout, stderr = 124, '', 'the run passed its bound'
        (out / f'{tag}.{runner}.stdout').write_text(stdout)
        (out / f'{tag}.{runner}.stderr').write_text(stderr)
        clean = clean and code == 0
        compiled = compiled and 'could not compile' not in stderr and 'error[' not in stderr
        lines = stdout.splitlines()
        ok |= {(runner, name) for name in names if f'test {name} ... ok' in lines}
        red |= {(runner, name) for name in names if f'test {name} ... FAILED' in lines}
    return clean, ok, red, compiled


def restore():
    for path, data in originals.items():
        path.write_bytes(data)


planted = 0
try:
    clean, ok, _red, _compiled = run('baseline', ALL)
    if not clean or len(ok) != len(ALL):
        raise AssertionError(f'the {len(ALL)} detectors are not all green before the plants ({len(ok)} ok)')
    print(f'baseline: {len(ALL)} of {len(ALL)} detectors ok', flush=True)
    for key, words, edits, tests in PLANTS:
        try:
            for source, old, new in edits:
                text = source.read_text()
                if text.count(old) != 1:
                    raise AssertionError(f'{key}: the plant must match exactly once in {source}, matched {text.count(old)}')
                source.write_text(text.replace(old, new))
            clean, _ok, red, compiled = run(key, tests)
            if clean or not compiled or len(red) != len(tests):
                print(f'{key}: exit 0 {clean}, compiled {compiled}, red by name {len(red)} of {len(tests)}; the logs are kept')
                raise AssertionError(f'{key}: its detectors did not all fail by name')
            print(f'PLANT {key}: red by name {len(red)} of {len(tests)} ({words})', flush=True)
        finally:
            restore()
        planted += 1
    clean, ok, _red, _compiled = run('restored', ALL)
    if not clean or len(ok) != len(ALL):
        raise AssertionError(f'the {len(ALL)} detectors are not all green after the restore')
    print(f'restored: {len(ALL)} of {len(ALL)} detectors ok', flush=True)
finally:
    restore()
for path, data in originals.items():
    if path.read_bytes() != data:
        raise AssertionError(f'{path}: a plant was not restored')
print(f'service-refusal-sabotage self-test ok: {planted} of {len(PLANTS)} plants red by name, restored')
PY
