#!/usr/bin/env bash
# plant-anchors: yes
# Run only in a managed job. Plant one fault at a time in the installation
# record's contract (row 5a-16, member 2): the judge no longer names a link
# before the kind; the wrong-kind phrase of a step and of the record swapped;
# a record readable by others named as writable; and a refused record said in
# the parser's words. Each named test must fail for its fault. The moved
# custody verdicts keep member 1b's plants (hv-control's
# sabotage-record-trust.sh), which plant in this file too.
#
# Called with `--anchors` it only counts each plant's anchor in the sources as
# they stand, with no build and no write (build/plant-anchors.mjs asks this of
# every opted-in script): the plants below are the one definition of the
# anchors, and in that mode `plant` counts and plants nothing.
set -euo pipefail
cd "$(dirname "$0")/../../../.."

script=sabotage-installation-record.sh
anchors_only=0
if [ "${1:-}" = "--anchors" ]; then
  anchors_only=1
  out=
else
  out="${BUILD_ARTIFACT_DIR:?managed job artifact directory required}/installation-record-sabotage"
  mkdir -p "$out"
fi
files=(crates/hv-contracts/src/installation_record.rs)
plants=0
red_by_name=0
if [ "$anchors_only" -eq 0 ]; then
  for f in "${files[@]}"; do cp "$f" "$out/$(basename "$f").original"; done
fi
restore() {
  for f in "${files[@]}"; do cp "$out/$(basename "$f").original" "$f"; done
}
unchanged() {
  for f in "${files[@]}"; do cmp -s "$out/$(basename "$f").original" "$f" || return 1; done
}
if [ "$anchors_only" -eq 0 ]; then
  trap 'restore; echo "SUMMARY $script: plants=$plants red_by_name=$red_by_name"' EXIT
fi

rust_test() {
  timeout 1200 cargo test --locked -p hv-contracts --lib -- --exact "installation_record::tests::$1" >"$2" 2>"$3"
}
node_test() {
  timeout 600 node --test --test-reporter=tap --test-name-pattern "^$1\$" apps/hv-service/web/shell/shell.test.mjs >"$2" 2>"$3"
}

# One detector run, then its verdict by name: "ok", "red" or "other".
verdict() {
  local kind="$1" name="$2" stdout="$3" stderr="$4"
  if [ "$kind" = rust ]; then
    if rust_test "$name" "$stdout" "$stderr"; then
      grep -Fxq "running 1 test" "$stdout" && grep -Fxq "test installation_record::tests::$name ... ok" "$stdout" && { echo ok; return; }
    else
      grep -Fxq "running 1 test" "$stdout" && grep -Fxq "test installation_record::tests::$name ... FAILED" "$stdout" && { echo red; return; }
    fi
  else
    # A test the pattern does not match may still print as a skipped "ok … # SKIP" line, so the
    # name is matched whole and the red count is of "not ok" lines alone.
    if node_test "$name" "$stdout" "$stderr"; then
      [ "$(grep -c -E '^not ok [0-9]+ - ' "$stdout")" = 0 ] && grep -Eq "^ok [0-9]+ - $name\$" "$stdout" && { echo ok; return; }
    else
      [ "$(grep -c -E '^not ok [0-9]+ - ' "$stdout")" = 1 ] && grep -Eq "^not ok [0-9]+ - $name\$" "$stdout" && { echo red; return; }
    fi
  fi
  echo other
}

passes() {
  local stage="$1" kind="$2" name="$3" tag="$4"
  local v
  v=$(verdict "$kind" "$name" "$out/$stage-$tag.stdout" "$out/$stage-$tag.stderr")
  [ "$v" = ok ] || { cat "$out/$stage-$tag.stdout"; echo "installation-record: $stage run of $tag did not pass by name ($v)" >&2; exit 1; }
}

plant() {
  local label="$1" kind="$2" name="$3" file="$4" needle="$5" replacement="$6" what="$7"
  plants=$((plants + 1))
  if [ "$anchors_only" -eq 1 ]; then
    python3 -I - "$0" "$label" "$file" "$needle" <<'PY'
import sys
from pathlib import Path
script, label, path, needle = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
count = Path(path).read_text().count(needle) if Path(path).is_file() else 0
if count != 1:
    print(f"ANCHORS {script} cannot be planted: the anchor of plant {label} occurs {count} times in {path}, not once")
    sys.exit(1)
PY
    return 0
  fi
  python3 -I - "$file" "$needle" "$replacement" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
needle, replacement = sys.argv[2], sys.argv[3]
source = path.read_text()
assert replacement
assert source.count(needle) == 1, source.count(needle)
path.write_text(source.replace(needle, replacement))
PY
  if unchanged; then echo "installation-record $label: fault was not applied" >&2; exit 1; fi
  local v
  v=$(verdict "$kind" "$name" "$out/sabotage-$label.stdout" "$out/sabotage-$label.stderr")
  [ "$v" = red ] || { cat "$out/sabotage-$label.stdout"; echo "installation-record $label: detector not red by name ($v)" >&2; exit 1; }
  echo "detector $label: $name red by name ($what)"
  red_by_name=$((red_by_name + 1))
  restore
  unchanged || { echo "installation-record $label: source was not restored" >&2; exit 1; }
}

JUDGE=the_judge_looks_at_the_kind_before_the_custody
PHRASE=each_cause_has_its_one_rule_phrase
CAUSE=each_refusal_names_its_cause
PLAIN=a_refused_record_is_said_in_plain_words_never_the_parsers
LEAD=a_start_refused_on_its_own_record_leads_then_says_the_readiness

all_pass() {
  passes "$1" rust "$JUDGE" judge
  passes "$1" rust "$PHRASE" phrase
  passes "$1" rust "$CAUSE" cause
  passes "$1" rust "$PLAIN" plain
  passes "$1" rust "$LEAD" lead
}

if [ "$anchors_only" -eq 0 ]; then
  find crates/hv-contracts -name '*.rs' -exec touch {} +
  all_pass baseline
fi

plant link-as-kind rust "$JUDGE" crates/hv-contracts/src/installation_record.rs \
  '        (StepKind::Link, _) => Err(Untrusted::new(UntrustedCause::Link, "is a link")),' \
  '        // the link arm is gone: a link on the way falls to the wrong kind' \
  'a link is named a link before any other rule'
plant wrong-kind-phrase rust "$PHRASE" crates/hv-contracts/src/installation_record.rs \
  '        UntrustedCause::WrongKind if last => "is not a file",' \
  '        UntrustedCause::WrongKind if !last => "is not a file",' \
  'a wrong kind reads by where it is: a folder on the way, the record a file'
plant readable-as-writable rust "$CAUSE" crates/hv-contracts/src/installation_record.rs \
  '        let cause = if file_mode & 0o022 != 0 {' \
  '        let cause = if file_mode & 0o077 != 0 {' \
  'a record only others can read is named readable, never writable'
plant plain-is-parser rust "$PLAIN" crates/hv-contracts/src/installation_record.rs \
  '            Self::Unparsable { .. } => "it is not a well-formed installation record".to_owned(),' \
  '            Self::Unparsable { detail } => detail.clone(),' \
  'a refused record is said in plain words, never the parser'"'"'s'

plant lead-dropped rust "$LEAD" crates/hv-contracts/src/installation_record.rs \
  '        format!("{OWN_RECORD_LEAD} {}", self.sentence())' \
  '        self.sentence()' \
  'the own-record sentence is r6'"'"'s lead then the readiness sentence'

if [ "$anchors_only" -eq 1 ]; then
  [ "$plants" -eq 5 ]
  echo "ANCHORS $0 ok"
  exit 0
fi

all_pass restored
[ "$plants" -eq 5 ] && [ "$red_by_name" -eq 5 ]
