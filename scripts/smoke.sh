#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
unset VD_RUN VD_EXPERIMENT VD_E5_BASE
source scripts/env.sh
export CARGO_NET_OFFLINE=true
mkdir -p .local/smoke
out=$(mktemp -d "$PWD/.local/smoke/check.XXXXXXXX")
echo "Smoke diagnostics: $out"
exec > >(tee "$out/check.log") 2>&1
python -B -m unittest discover -s harness/tests
cargo test --offline --locked --release --workspace --features veridele_crypto/measure
cargo test --offline --locked --release -p veridele_crypto --lib
cargo test --offline --locked --release -p veridele_crypto --lib --features e3
cargo test --offline --locked --release -p veridele_crypto --lib \
    v10::tests::degeneracy_v94_decisions_and_lengths -- --exact
# Build the ablation library first. build_all restores the standard measure library.
(cd veridele && cargo rustc --lib --crate-type cdylib --offline --locked --release --features e3)
python -B -m harness.checks.smoke E3 "$out"
bash scripts/build_all.sh
lib="$CARGO_TARGET_DIR/release"
gcc -std=c11 -Wall -Wextra -Werror -Iveridele/include veridele/tests/tree_abi.c \
    -L"$lib" -Wl,-rpath,"$lib" -lveridele_crypto -o "$out/tree_abi"
"$out/tree_abi"
echo "C tree ABI PASS"
python -B -m harness.checks.check_baselines
for exp in E5 E4 E1 E2; do
    python -B -m harness.checks.smoke "$exp" "$out"
done
echo "SMOKE PASS"
