#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
if [[ -n "${VD_COMPILE_LOG:-}" ]]; then
    mkdir -p "$VD_COMPILE_LOG"
    install -Dm755 scripts/record_rustc.py "$RUSTC_WRAPPER"
fi
sha256sum -c --quiet inputs/SHA256SUMS
for sums in baselines/fdaac_cr/reference_python/upstream.sha256 third_party/bplib/upstream.sha256; do
    sha256sum -c --quiet "$sums"
done
bash scripts/prepare_reference.sh
python baselines/capagent/ffi/build_capagent.py
(cd veridele && cargo rustc --lib --crate-type cdylib --locked --release --features measure)
cargo rustc --lib --crate-type cdylib --locked --release -p pairing_ffi
if [[ -n "${VD_COMPILE_LOG:-}" ]]; then
    python scripts/check_build.py
fi
