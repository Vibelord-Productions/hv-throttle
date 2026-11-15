#!/usr/bin/env bash
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
source_file=crates/hv-sys/src/crypto_init.rs
inference_file=crates/hv-inference/src/store/sqlite.rs
before_crypto=$(git diff --binary)
restore() {
  python3 -I - "$source_file" "$inference_file" <<'PY'
import pathlib
import sys
for path in sys.argv[1:]:
    original = pathlib.Path(path + '.crypto-init-original')
    if original.exists():
        pathlib.Path(path).write_bytes(original.read_bytes())
        original.unlink()
PY
}
trap restore EXIT

python3 -I - "$source_file" <<'PY'
import pathlib
import sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
anchor = 'const OPENSSL_INIT_NO_LOAD_CONFIG: c_ulong = 0x0000_0080;'
assert text.count(anchor) == 1, text.count(anchor)
path.with_name(path.name + '.crypto-init-original').write_text(text)
path.write_text(text.replace(anchor, 'const OPENSSL_INIT_NO_LOAD_CONFIG: c_ulong = 0;', 1))
PY
set +e
cargo test --locked -p hv-inferenced --test crypto_init -- --nocapture 2>&1 | tee crypto-init-sabotage-no-config.log
rc=${PIPESTATUS[0]}
set -e
test "$rc" -ne 0
grep -F 'hv_inferenced_store_opens_with_observable_config_plant ... FAILED' crypto-init-sabotage-no-config.log
restore

python3 -I - "$inference_file" <<'PY'
import pathlib
import sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
anchor = 'crypto_init(&provider_search_dir)'
assert text.count(anchor) == 1, text.count(anchor)
path.with_name(path.name + '.crypto-init-original').write_text(text)
path.write_text(text.replace(anchor, 'Ok(())', 1))
PY
set +e
node build/cargo-check.mjs --crypto-init-scan 2>&1 | tee crypto-init-sabotage-scan.log
scan_rc=${PIPESTATUS[0]}
set -e
test "$scan_rc" -ne 0
grep -F 'crates/hv-inference/src/store/sqlite.rs' crypto-init-sabotage-scan.log
set +e
cargo test --locked -p hv-inferenced --test crypto_init -- --nocapture 2>&1 | tee crypto-init-sabotage-open.log
open_rc=${PIPESTATUS[0]}
set -e
test "$open_rc" -ne 0
grep -F 'hv_inferenced_store_opens_with_observable_config_plant ... FAILED' crypto-init-sabotage-open.log
restore
test "$(git diff)" = "$before_crypto"
