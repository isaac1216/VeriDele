#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
[[ "$(uname -m)" == x86_64 && "$(python3 -c 'import sys;print(sys.version[:4])')" == 3.10 ]] || { echo "Expected x86_64 Linux with Python 3.10" >&2; exit 1; }
for x in python3 gcc pkg-config cargo rustc git; do command -v "$x" >/dev/null || { echo "Missing required command: $x" >&2; exit 1; }; done
pkg-config --exists openssl libcjson libffi
if [[ -f MANIFEST.sha256 ]];then sha256sum -c --quiet MANIFEST.sha256;fi
mkdir -p .local/cargo .local/logs
python3 -m venv .venv
source .venv/bin/activate
export PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
w="$PWD/offline/wheels"
python -m pip install --no-index --no-deps --find-links "$w" pip==26.3.1 setuptools==84.2.1 packaging==26.4 wheel==0.48.0
grep -v '^bplib==' requirements.lock > .local/runtime.txt
python -m pip install --no-deps --no-index --find-links "$w" -r .local/runtime.txt
b=$(mktemp -d "$PWD/.local/bp.XXXXXXXX")
cp -R third_party/bplib/upstream "$b/bplib"
python -m pip install --no-index --no-deps --no-build-isolation "$b/bplib"
python -m pip check
python - <<'PY'
import importlib.metadata as m

for line in open("requirements.lock"):
    if not line.strip():
        continue
    n, v = line.strip().split("==")
    assert m.version(n) == v, (n, v, m.version(n))
print("Python lock verified")
PY
printf '[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\ndirectory = "%s/offline/vendor"\n' "$PWD" >.local/cargo/config.toml
export CARGO_HOME="$PWD/.local/cargo" CARGO_NET_OFFLINE=true
bash scripts/build_all.sh
python -c 'import agentdojo,bplib,petlib,scipy;from harness.backends import capagent,pairing;from harness.experiments.e1_run import VD'
echo 'SETUP OK'
