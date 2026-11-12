# Throttle verification

Run `bash crates/throttle/scripts/verify-sqlite-targets.sh` through buildctl to test the unreached SQLite configurations.
The script reads targets and features from `bazel/inventory.json` at the job's head.
It preserves each Cargo step's exit status and prints nonzero test counts per target and configuration.
Its receipt provides lane review evidence.
Under L16, targets provide gate evidence only after L25.3 admits them to the shard.
Retire the script when the shard runs these targets.
The shard already runs `pre_dispatch_durability` and the native inference durability targets; cite that receipt alongside this script's receipt.
