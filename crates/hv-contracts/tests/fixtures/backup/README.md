# One-file backup copies (VIBE-4031)

One WAL store (page size 512, three rows checkpointed, then a write of two
rows left in its WAL) copied four ways by the managed reading
`integration-335e20d9ee78-b4031cap` (SQLite 3.45.1, Python's `sqlite3`).
The job ran `capture.sh` beside this file (JOBNAME filled in). `tests/migration.rs`
(`an_owners_backup_copy_is_one_file_that_stands_alone`) judges them with
`sqlite_copy_form`.

| File | How it was taken | Bytes 18-19 | Rows | sha256 |
|---|---|---|---|---|
| `raw-wal-copy.sqlite` | the main file copied while the write was in the WAL | 2 2 | 3 of 5 | `14f9e283993dc3d674959f2096b6b15cd96462cd5c5800367e24a3c87423a0fe` |
| `truncate-copy.sqlite` | the main file copied after `wal_checkpoint(TRUNCATE)` | 2 2 | 5 | `337566a86904ac895f2596eb064360df3a0de89810cf74b6b364b4afeeee8cf2` |
| `vacuum-into.sqlite` | `VACUUM INTO` | 1 1 | 5 | `05a7a401d46efd9e9940171fd5dc950f67abff3dfecdcc21d747880aa93e8de2` |
| `backup-api.sqlite` | the online backup API into a new file | 2 2 | 5 | `895443bf3fcc9cb4e73ba25a658a221b9f8774ab4b56a8efc28e06bf9d3b86f9` |

Every file's page count times its page size is its length, so only the
journal-mode bytes tell the raw copy apart.
