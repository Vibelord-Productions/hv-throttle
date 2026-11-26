#!/usr/bin/env bash
# plant-anchors: yes
# HV-TRR-38 (simulation half): the admission owner simulation's plants, kept
# so a receipt can run them again at any head. Managed job only, on a clean
# tree, under its own lane name. The simulation binary is ok first; then five
# plants in the owner core, each red by the name of its guard test with the
# guard's own invariant message, the file put back after each and the guard ok
# again; the whole binary ok at the end.
#   inv03:          the fair queue takes the NEWEST eligible ticket of a key
#                   (queue.rs); reds inv03_guard_finds_newer_ticket_of_the_same_key.
#   inv13-failed:   a Failed release keeps its lease (core.rs release);
#                   reds inv13_guard_finds_a_lease_that_was_not_released.
#   inv13-unknown:  a release of an id that is not live frees the oldest live
#                   lease; reds inv13_guard_finds_an_unknown_or_repeated_release_that_frees_capacity.
#   inv14:          a release frees the slot and serves nobody; reds
#                   inv14_guard_finds_an_eligible_waiter_left_parked.
#   ct2:            a release returns its first wake-up twice; reds
#                   ct2_guard_finds_an_extra_release_wakeup.
set -euo pipefail
cd "$(dirname "$0")/../../.."
script=crates/hv-inference/tests/admission-owner-simulation-sabotage.sh
core=crates/hv-inference/src/admission/owner/core.rs
queue=crates/hv-inference/src/admission/owner/queue.rs
binary=admission_owner_simulation

queue_anchor='            q.iter().enumerate().find_map(|(index, waiting)| {'
queue_newest='            q.iter().enumerate().rev().find_map(|(index, waiting)| {'
release_anchor='    pub fn release(&mut self, now: Tick, lease: LeaseId, _outcome: LeaseOutcome) -> Step {
        self.leases.remove(&lease);
        self.tick(now)
    }'
release_keeps_failed='    pub fn release(&mut self, now: Tick, lease: LeaseId, outcome: LeaseOutcome) -> Step {
        if !matches!(outcome, LeaseOutcome::Failed) {
            self.leases.remove(&lease);
        }
        self.tick(now)
    }'
release_unknown_frees='    pub fn release(&mut self, now: Tick, lease: LeaseId, _outcome: LeaseOutcome) -> Step {
        if self.leases.remove(&lease).is_none() {
            self.leases.pop_first();
        }
        self.tick(now)
    }'
release_serves_nobody='    pub fn release(&mut self, _now: Tick, lease: LeaseId, _outcome: LeaseOutcome) -> Step {
        self.leases.remove(&lease);
        Step {
            grants: Vec::new(),
            expired: Vec::new(),
            next_wake: None,
        }
    }'
release_wakes_twice='    pub fn release(&mut self, now: Tick, lease: LeaseId, _outcome: LeaseOutcome) -> Step {
        self.leases.remove(&lease);
        let mut step = self.tick(now);
        let duplicate = step.grants.first().map(|grant| Grant {
            ticket: grant.ticket,
            lease: Lease {
                id: grant.lease.id,
                account: grant.lease.account.clone(),
                family: grant.lease.family.clone(),
                paid: grant.lease.paid,
                waits: grant.lease.waits.clone(),
            },
        });
        if let Some(duplicate) = duplicate {
            step.grants.push(duplicate);
        }
        step
    }'

if [ "${1:-}" = "--anchors" ]; then
  python3 -I - "$script" "$queue" "$queue_anchor" "$core" "$release_anchor" <<'PY'
import sys
from pathlib import Path
script = sys.argv[1]
checks = [(sys.argv[2], sys.argv[3], "the fair queue's oldest-first scan"),
          (sys.argv[4], sys.argv[5], "the release function")]
for path, needle, label in checks:
    count = Path(path).read_text().count(needle)
    if count != 1:
        print(f"ANCHORS {script} cannot be planted: {label} occurs {count} times, not once")
        sys.exit(1)
print(f"ANCHORS {script} ok")
PY
  exit 0
fi

out="${BUILD_ARTIFACT_DIR:?BUILD_ARTIFACT_DIR is required}/admission-owner-simulation-sabotage"
mkdir -p "$out"
for f in "$core" "$queue"; do cp "$f" "$out/$(basename "$f").original"; done
restore() {
  for f in "$core" "$queue"; do cp "$out/$(basename "$f").original" "$f"; done
}
trap restore EXIT

plants=0
reds=0

# detect STEM PIN EXPECTED [MESSAGE]: PIN empty runs the whole binary.
detect() {
  local stem="$1" pin="$2" expected="$3" message="${4:-}" status=0
  local stdout="$out/$stem.stdout" stderr="$out/$stem.stderr"
  if [ -z "$pin" ]; then
    timeout 1500 cargo test --locked -p hv-inference --test "$binary" -- --nocapture \
      >"$stdout" 2>"$stderr" || status=$?
    [ "$status" -eq 0 ] || { cat "$stdout" "$stderr"; echo "$stem: cargo test exited $status" >&2; exit 1; }
    grep -Eq '^test result: ok\. [1-9][0-9]* passed; 0 failed' "$stdout" \
      || { cat "$stdout" "$stderr"; echo "$stem: no passing result line" >&2; exit 1; }
    echo "$stem: $(grep -E '^test result:' "$stdout")"
    return
  fi
  timeout 1500 cargo test --locked -p hv-inference --test "$binary" "$pin" -- --exact \
    >"$stdout" 2>"$stderr" || status=$?
  grep -Fxq "running 1 test" "$stdout" || { cat "$stdout" "$stderr"; echo "$stem: the detector did not run one test" >&2; exit 1; }
  grep -Fxq "test $pin ... $expected" "$stdout" || { cat "$stdout" "$stderr"; echo "$stem: no '$pin ... $expected' line" >&2; exit 1; }
  if [ "$expected" = ok ]; then
    [ "$status" -eq 0 ] || { cat "$stdout" "$stderr"; echo "$stem: cargo test exited $status" >&2; exit 1; }
  else
    [ "$status" -ne 0 ] || { cat "$stdout" "$stderr"; echo "$stem: the detector did not fail" >&2; exit 1; }
    grep -Fq "$message" "$stdout" || { cat "$stdout" "$stderr"; echo "$stem: red, but not by its own message '$message'" >&2; exit 1; }
  fi
  echo "$stem: $pin ... $expected"
}

plant() {
  local stem="$1" file="$2" anchor="$3" replacement="$4" pin="$5" message="$6" what="$7" before after
  before="$(sha256sum < "$file" | cut -c1-12)"
  PLANT_FILE="$file" PLANT_ANCHOR="$anchor" PLANT_REPLACEMENT="$replacement" python3 -I - <<'PY'
import os
from pathlib import Path
path = Path(os.environ["PLANT_FILE"])
text = path.read_text()
needle = os.environ["PLANT_ANCHOR"]
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
path.write_text(text.replace(needle, os.environ["PLANT_REPLACEMENT"]))
PY
  after="$(sha256sum < "$file" | cut -c1-12)"
  [ "$before" != "$after" ] || { echo "plant $stem was not applied" >&2; exit 1; }
  plants=$((plants + 1))
  echo "changed: $file $before -> $after"
  echo "plant $stem: $what"
  detect "sabotage-$stem" "$pin" FAILED "$message"
  reds=$((reds + 1))
  restore
  git diff --exit-code -- "$core" "$queue"
  detect "restored-$stem" "$pin" ok
}

inv03=inv03_guard_finds_newer_ticket_of_the_same_key
inv13_failed=inv13_guard_finds_a_lease_that_was_not_released
inv13_unknown=inv13_guard_finds_an_unknown_or_repeated_release_that_frees_capacity
inv14=inv14_guard_finds_an_eligible_waiter_left_parked
ct2=ct2_guard_finds_an_extra_release_wakeup

detect baseline "" ok
plant inv03 "$queue" "$queue_anchor" "$queue_newest" "$inv03" \
  "INV-03: a newer ticket skipped an older eligible ticket" "the fair queue takes the newest eligible ticket"
plant inv13-failed "$core" "$release_anchor" "$release_keeps_failed" "$inv13_failed" \
  "INV-13: a failed release of a live lease freed no capacity" "a Failed release keeps its lease"
plant inv13-unknown "$core" "$release_anchor" "$release_unknown_frees" "$inv13_unknown" \
  "INV-13: an unknown or already released lease freed capacity" "an unknown release frees the oldest live lease"
plant inv14 "$core" "$release_anchor" "$release_serves_nobody" "$inv14" \
  "INV-14: an eligible waiter remains parked with free capacity" "a release serves nobody"
plant ct2 "$core" "$release_anchor" "$release_wakes_twice" "$ct2" \
  "CT-2: a release returned the same wake-up more than once" "a release returns its first wake-up twice"
detect closing "" ok
git diff --exit-code -- "$core" "$queue"

echo "SUMMARY $script: plants=$plants red_by_name=$reds"
[ "$plants" -eq 5 ] && [ "$reds" -eq 5 ]
