#!/usr/bin/env bash
# Internal worker. harness.run reserves the directory and supplies the experiment.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
exp="${VD_EXPERIMENT:?}"
out="$PWD/results/$VD_RESULTS_DIR/${VD_RUN:?}"
pre="$out/logs/preflight"
meta="$out/metadata"
test -f "$meta/revision.json"
cp inputs/SHA256SUMS "$meta/inputs.sha256"
sha256sum -c --quiet "$meta/inputs.sha256"
cp -R configs "$meta/"
cp Cargo.lock "$meta/"
{ date -Ins; uname -a; lscpu; df -T .; rustc -Vv; cargo -V; gcc --version; python -V; python -m pip freeze; } > "$meta/environment.txt"
for var in RAYON_NUM_THREADS OMP_NUM_THREADS OPENBLAS_NUM_THREADS MKL_NUM_THREADS RUST_TEST_THREADS; do
    printf '%s=%s\n' "$var" "${!var}"
done >> "$meta/environment.txt"
python -B -m unittest harness.tests.test_shared "harness.tests.test_$exp" 2>&1 | tee "$pre/$exp-structure.log"
case "$exp" in
    e3|e5)
        mkdir -p "$VD_COMPILE_LOG"
        install -Dm755 scripts/record_rustc.py "$RUSTC_WRAPPER"
        if [[ "$exp" == e3 ]]; then
            (cd veridele && cargo rustc --lib --crate-type cdylib --locked --release --features e3) 2>&1 | tee "$pre/build.log"
            python -B scripts/check_build.py --e3 2>&1 | tee "$pre/flags.log"
        fi ;;
    e1|e2|e4)
        cp baselines/dac/dock-source.json "$meta/"
        cat baselines/fdaac_cr/patches/*.patch > "$meta/fdaac.patch"
        bash scripts/build_all.sh 2>&1 | tee "$pre/build.log"
        python -B -m harness.checks.check_baselines 2>&1 | tee "$pre/baselines.log" ;;
    *) exit 2 ;;
esac

if [[ "$exp" == e5 ]]; then
    VD_COMPILE_PHASE=E5 python -B -u -m harness.e5.decisions 2>&1 | tee "$out/logs/decisions-final.log"
else
    cat "$meta/binaries.sha256" >> "$meta/environment.txt"
    blocks=$(python -B -c 'from harness.public_init import BLOCKS; print(*BLOCKS)')
    for block in $blocks; do
        sha256sum -c --quiet "$meta/binaries.sha256"
        case "$exp" in
            e1|e2) worker=(harness.experiments.e1_run "$block" "${exp^^}") ;;
            e3|e4) worker=("harness.experiments.${exp}_run" "$block") ;;
        esac
        python -B -u -m "${worker[@]}" 2>&1 | tee "$out/logs/block-$block.log"
    done
    sha256sum -c --quiet "$meta/binaries.sha256"
    python -B -m "harness.analysis.$exp"
fi
(cd "$out" && find raw summary logs metadata -type f ! -name output.sha256 -print0 | sort -z | xargs -0 sha256sum > metadata/output.sha256)
