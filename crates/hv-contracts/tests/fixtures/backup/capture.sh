export CARGO_TARGET_DIR=/tmp/JOBNAME
#!/usr/bin/env bash
set -euo pipefail
# VIBE-4031 (option b), a reading: capture one-file SQLite copies of a WAL database in four forms and print the header
# bytes the shared byte rule reads (magic 0-15, page size 16-17, write/read versions 18-19, change counter 24-27, page
# count 28-31, version-valid-for 92-95). Fixtures come back in the artifact for hv-contracts' tests. No cargo.
mkdir -p /build-results/fixtures
python3 - /build-results/fixtures <<'PY'
import hashlib, os, shutil, sqlite3, sys, tempfile
out = sys.argv[1]
print("sqlite", sqlite3.sqlite_version)
work = tempfile.mkdtemp(prefix="vibe4031-")
src = os.path.join(work, "store.sqlite")
con = sqlite3.connect(src, isolation_level=None)
con.execute("PRAGMA page_size=512")
assert con.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
con.execute("PRAGMA wal_autocheckpoint=0")
con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body BLOB)")
for i in range(3):
    con.execute("INSERT INTO t(body) VALUES (?)", (bytes([i]) * 100,))
con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
# The uncheckpointed write: two rows of 600 bytes, so new pages exist only in the WAL.
con.execute("BEGIN")
con.execute("INSERT INTO t(body) VALUES (?)", (b"w" * 600,))
con.execute("INSERT INTO t(body) VALUES (?)", (b"x" * 600,))
con.execute("COMMIT")
wal = os.path.getsize(src + "-wal")
print(f"source: wal bytes {wal} (frames of the uncheckpointed write), rows 5")
assert wal > 0
shutil.copyfile(src, os.path.join(out, "raw-wal-copy.sqlite"))
con.execute(f"VACUUM INTO '{os.path.join(out, 'vacuum-into.sqlite')}'")
dst = sqlite3.connect(os.path.join(out, "backup-api.sqlite"))
con.backup(dst); dst.close()
busy, log, ckpt = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
print(f"truncate checkpoint: busy {busy} log {log} checkpointed {ckpt}; wal bytes after {os.path.getsize(src + '-wal')}")
shutil.copyfile(src, os.path.join(out, "truncate-copy.sqlite"))
con.close()
for name in ["raw-wal-copy", "truncate-copy", "vacuum-into", "backup-api"]:
    path = os.path.join(out, name + ".sqlite")
    data = open(path, "rb").read()
    ps = int.from_bytes(data[16:18], "big"); ps = 65536 if ps == 1 else ps
    pages = int.from_bytes(data[28:32], "big")
    sibling = [s for s in ("-wal", "-shm", "-journal") if os.path.exists(path + s)]
    probe = os.path.join(work, name + "-probe.sqlite"); shutil.copyfile(path, probe)
    rows = sqlite3.connect(f"file:{probe}?mode=ro&immutable=1", uri=True).execute("SELECT count(*) FROM t").fetchone()[0]
    print(f"{name}: bytes {len(data)} magic_ok {data[:16] == b'SQLite format 3' + bytes(1)} page_size {ps} "
          f"write_ver {data[18]} read_ver {data[19]} change {int.from_bytes(data[24:28], 'big')} pages {pages} "
          f"valid_for {int.from_bytes(data[92:96], 'big')} pages_x_size_eq_len {pages * ps == len(data)} "
          f"siblings {sibling or 'none'} rows {rows} sha256 {hashlib.sha256(data).hexdigest()}")
shutil.rmtree(work)
PY
ls -l /build-results/fixtures
echo "vibe4031 capture reading ok: four copy forms captured"
