#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
unset VD_RUN VD_EXPERIMENT
source scripts/env.sh
exec python -B -m harness.run "$@"
