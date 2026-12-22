#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
echo '[Setup 1/4] Checking system toolchains and C libraries (python3, cargo, gcc, openssl, libcjson)...'
command -v python3 >/dev/null
command -v cargo >/dev/null
command -v gcc >/dev/null
pkg-config --exists openssl libcjson
test -f "$ROOT/baselines/fdaac_cr/reference_python/upstream/core/dac_cr.py"
echo '[Setup 2/4] Creating Python virtual environment and installing locked runtime packages...'
python3 -m venv "$ROOT/.venv"
PY="$ROOT/.venv/bin/python"
"$PY" -m pip install --upgrade pip setuptools wheel
"$PY" -c 'from pathlib import Path; import sys; p=Path(sys.argv[1]); q=Path(sys.argv[2]); q.write_text("\n".join(x for x in p.read_text().splitlines() if not x.startswith(("bplib==", "coconut-lib==")))+"\n")' "$ROOT/requirements.lock" "$ROOT/.venv/requirements-runtime.txt"
"$PY" -m pip install -r "$ROOT/.venv/requirements-runtime.txt"
echo '[Setup 3/4] Building pinned OpenSSL-compatible bplib (BN256) and installing coconut-lib==1.3.1 (--no-deps)...'
# The retained bplib compatibility source is pinned and uses native BN256.
mkdir -p "$ROOT/.local"
bp=$(mktemp -d "$ROOT/.local/bp.XXXXXXXX")
cp -R "$ROOT/third_party/bplib/upstream" "$bp/bplib"
"$PY" -m pip install --no-build-isolation "$bp/bplib"
"$PY" -m pip install --no-deps coconut-lib==1.3.1
"$PY" "$ROOT/baselines/capagent/ffi/fetch.py"
echo '[Setup 4/4] Building native libraries...'
bash "$ROOT/scripts/build_all.sh"
echo 'ENVIRONMENT READY'
