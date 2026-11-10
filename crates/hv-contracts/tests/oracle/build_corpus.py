#!/usr/bin/env python3
"""The hv-contracts::build round-trip corpus, written by the BuildCTL oracle.

    python3 -I -B crates/hv-contracts/tests/oracle/build_corpus.py --out PATH

The oracle is the imported tools/buildctl/agent_build (bw-tools e39a0c18),
stdlib-only. A real Coordinator runs on a temporary queue store: rows are
inserted, prioritised, cancelled and moved through states, and its own
set_priority, cancel, read_events and subscribe answers are recorded, with
events.cancel_receipt over every receipt shape, admission.refuse for every
refusal reason and its saved fence, protocol.identity and the
ContinuationStore's resume cursors. Worker receipts are shaped like
worker.write_receipt, which needs systemd and Docker to run.

Output: one JSON object per line, {"kind": ..., "value": ...}. Store ids,
epochs, attempt ids and times differ between runs; the shapes do not.
"""
import sys

sys.dont_write_bytecode = True

import argparse
import json
from pathlib import Path
import tempfile

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools" / "buildctl"))

from agent_build import admission, coordinator, events  # noqa: E402
from agent_build.common import TERMINAL, read_json  # noqa: E402
from agent_build.protocol import identity  # noqa: E402

ORACLE = "bw-tools e39a0c18 tools/buildctl/agent_build"
SNAPSHOT = "9f2c" + "0" * 60
STATES = ["queued", "staging", "ready", "dispatching", "starting", "preparing", "running", "cancelling",
          "draining", "passed", "failed", "cancelled", "timeout", "lost", "rejected", "inspected",
          "integrity-error"]


def spec(job_id, lane, protocol=3):
    value = {"id": job_id, "lane": lane, "profile": "test", "memory_gib": 8, "cpus": 4, "timeout": 60,
             "argv": ["true"], "snapshot": {"id": SNAPSHOT, "head": "4b1e" + "0" * 36}}
    if protocol is not None:
        value["protocol"] = protocol
    return value


def worker_receipt(job_id, lane, state, exit_code, **extra):
    """Shaped like worker.write_receipt plus the owner's timing keys."""
    receipt = {"id": job_id, "state": state, "created": 1800000000.5, "snapshot": SNAPSHOT, "lane": lane,
               "worker": "w-a", "image": "sha256:" + "a" * 64, "exit_code": exit_code,
               "source_revision": "4b1e" + "0" * 36, "worker_revision": "source-checkout",
               "slice": "workload-agentbuild-j" + "0" * 24 + ".slice"}
    receipt.update(extra)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    corpus = []

    def emit(kind, value):
        corpus.append({"kind": kind, "value": value})

    emit("sets", {"terminal": sorted(TERMINAL), "undispatched": sorted(events.UNDISPATCHED), "states": STATES})
    for state in STATES:
        emit("state", state)

    with tempfile.TemporaryDirectory(prefix="hv-build-corpus-") as scratch:
        root = Path(scratch) / "owner"
        config = {"root": str(root), "enabled": True,
                  "profiles": {"test": {"enabled": True, "memory_gib": 8, "cpus": 4, "timeout": 60,
                                        "measured": True}},
                  "workers": {"w-a": {"enabled": True, "memory_gib": 24, "cpus": 8, "max_jobs": 2,
                                      "profiles": ["test"]}}}
        owner = coordinator.Coordinator(config)
        try:
            def insert(job_id, lane, state, protocol=3, worker=None, attempt=None, generation=None, receipt=None):
                with owner.mutex, owner.db:
                    owner.db.execute(
                        "INSERT INTO jobs(id,spec,state,worker,created,updated,attempt_id,lease_generation,receipt) "
                        "VALUES(?,?,?,?,?,?,?,?,?)",
                        (job_id, json.dumps(spec(job_id, lane, protocol)), state, worker, 1800000000.25,
                         1800000000.25, attempt, generation, json.dumps(receipt) if receipt else None))
                    events.record_identity(owner.db, job_id, SNAPSHOT, lane)

            insert("q1", "lane-a", "queued")
            insert("r1", "/home/coder/src/proj", "ready")
            insert("legacy", "ci go", "running", protocol=None, worker="w-a")
            insert("p3", "lane-b", "running", worker="w-a", attempt="a" * 32, generation=1)
            insert("done", "lane-b", "passed", worker="w-a", attempt="b" * 32, generation=2,
                   receipt=worker_receipt("done", "lane-b", "passed", 0, attempt_id="b" * 32, lease_generation=2,
                                          started=1800000001.0, finished=1800000009.75, elapsed_seconds=8.75,
                                          staging_seconds=0.5, queue_seconds=1.25))

            # Priority receipts: applied, then the same principal's replay; an
            # in-process change with no principal.
            request = {"id": "r1", "snapshot": SNAPSHOT, "lane": "/home/coder/src/proj", "priority": 3,
                       "expected_revision": 0, "actor": "operator", "reason": "release train"}
            emit("priority_receipt", owner.set_priority(dict(request), principal="unix:uid=1000,gid=1000"))
            emit("priority_receipt", owner.set_priority(dict(request), principal="unix:uid=1000,gid=1000"))
            emit("priority_receipt", owner.set_priority(
                {"id": "q1", "snapshot": SNAPSHOT, "lane": "lane-a", "priority": -10, "expected_revision": 0,
                 "actor": "fleet", "reason": "background"}))

            # The owner's own cancellations: before dispatch, and a running
            # bound attempt that awaits the worker.
            emit("cancel_receipt", owner.cancel({"id": "q1"})["cancel_receipt"])
            emit("cancel_receipt", owner.cancel({"id": "p3", "snapshot": SNAPSHOT, "lane": "lane-b",
                                                 "attempt_id": "a" * 32, "lease_generation": 1})["cancel_receipt"])
            emit("cancel_receipt", owner.cancel({"id": "legacy"})["cancel_receipt"])
            emit("cancel_receipt", owner.cancel({"id": "done"})["cancel_receipt"])

            # Every other cancel-receipt shape, from the owner's function.
            base = {"id": "x1", "snapshot": SNAPSHOT, "lane": "lane-a", "worker": "w-a", "attempt_id": "c" * 32,
                    "lease_generation": 1, "cancel_requested_at": 1800000002.5}
            shapes = [
                {"state": "cancelled", "receipt": worker_receipt("x1", "lane-a", "cancelled", 125)},
                {"state": "cancelled", "receipt": None, "admission_refusal": {"reason": "host_pressure"}},
                {"state": "cancelled", "receipt": worker_receipt("x1", "lane-a", "failed", 1)},
                {"state": "lost", "receipt": None},
                {"state": "timeout", "receipt": worker_receipt("x1", "lane-a", "timeout", 124)},
                {"state": "failed", "receipt": worker_receipt("x1", "lane-a", "running", None)},
                {"state": "inspected", "receipt": worker_receipt("x1", "lane-a", "inspected", 0)},
                {"state": "integrity-error", "receipt": None},
                {"state": "draining", "receipt": None, "cancel_requested_at": None},
                {"state": "cancelled", "receipt": None, "worker": None, "attempt_id": None,
                 "lease_generation": None},
            ]
            for shape in shapes:
                row = {**base, **shape}
                emit("cancel_receipt", events.cancel_receipt(row, identity(row)))

            # State events, including attempt rebinding, then the pages.
            owner.change("p3", state="cancelled")
            owner.change("r1", state="dispatching", worker="w-a", attempt_id="d" * 32, lease_generation=1)
            owner.change("r1", state="starting")
            owner.change("r1", state="integrity-error")
            emit("event_page", owner.read_events({"after": 0}))
            first = owner.read_events({"after": 0, "limit": 2})
            emit("event_page", first)
            emit("event_page", owner.read_events({"after": first["next"], "store": first["store"], "limit": 3}))
            emit("event_page", owner.read_events({"after": 0, "limit": 5}, job_id="r1"))
            for job_id, lane in (("r1", "/home/coder/src/proj"), ("done", "lane-b"), ("legacy", "ci go")):
                subscription = owner.subscribe({"id": job_id, "snapshot": SNAPSHOT, "lane": lane})
                emit("observation", subscription["reconciled"])
                emit("store_token", subscription["store"])

            # Continuation cursors: before any observation, and after one.
            store = events.ContinuationStore(str(Path(scratch) / "continuations.sqlite3"))
            try:
                store.bind("wait-1", "done", SNAPSHOT, lane="lane-b")
                emit("event_cursor", store.resume("wait-1"))
                store.observe("wait-1", owner.subscribe({"id": "done", "snapshot": SNAPSHOT,
                                                         "lane": "lane-b"})["reconciled"])
                emit("event_cursor", store.resume("wait-1"))
            finally:
                store.close()
        finally:
            owner.pool.shutdown(wait=True)
            owner.stage_pool.shutdown(wait=True)
            owner.cold_pool.shutdown(wait=True)
            owner.db.close()

        # Identities: protocol 2 (four keys) and protocol 3.
        emit("identity", identity({"id": "legacy", "snapshot": SNAPSHOT, "lane": "ci go", "worker": None}))
        emit("identity", identity({"id": "p3", "snapshot": SNAPSHOT, "lane": "lane-b", "worker": "w-a",
                                   "attempt_id": "a" * 32, "lease_generation": 1}))

        # The worker's refusals and saved fences, one per reason.
        fences = Path(scratch) / "worker"
        for index, reason in enumerate(sorted(admission.REASONS)):
            bound = {**spec(f"f{index}", "lane-a"), "attempt_id": "e" * 32, "lease_generation": index + 1}
            try:
                admission.refuse(fences, bound, "w-a", reason, opted_in=True)
            except admission.Refused as refused:
                emit("admission_refusal", refused.refusal)
            emit("saved_fence", read_json(admission.fence_path(fences, bound)))

    # Worker receipts: running with a null exit, terminal with cgroup
    # readings and additive keys, and an old receipt without identity keys.
    emit("job_receipt", worker_receipt("j1", "lane-a", "starting", None))
    emit("job_receipt", worker_receipt("j1", "lane-a", "running", None, attempt_id="f" * 32, lease_generation=1,
                                       phase="restoring-inference", execution_state="passed"))
    emit("job_receipt", worker_receipt("j1", "lane-a", "failed", 137, reason="job memory budget exhausted",
                                       oom_killed=True, **{"memory.peak": "1024", "pids.peak": "12"}))
    emit("job_receipt", {"id": "old", "state": "passed", "exit_code": 0, "created": 1700000000.5,
                         "finished": 1700000010.5})

    with open(args.out, "w") as out:
        out.write(json.dumps({"kind": "header", "oracle": ORACLE, "documents": len(corpus)}, sort_keys=True) + "\n")
        for item in corpus:
            out.write(json.dumps(item, sort_keys=True) + "\n")
    print(f"{args.out}: {len(corpus)} documents, oracle {ORACLE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
