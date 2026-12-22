#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
src="$PWD/baselines/fdaac_cr"
mkdir -p .local
ref=.local/fdaac_reference
if [[ ! -d "$ref" ]]; then
    stage=$(mktemp -d .local/reference.XXXXXXXX)
    while read -r digest file; do
        install -D -m 644 "$src/reference_python/upstream/$file" "$stage/$file"
    done < "$src/patches/reference.sha256"
    for change in "$src"/patches/*.patch; do
        patch -s --fuzz=0 -d "$stage" -p1 < "$change"
    done
    (cd "$stage" && sha256sum -c --quiet "$src/patches/reference.sha256")
    mv -T "$stage" "$ref"
fi
(cd "$ref" && sha256sum -c --quiet "$src/patches/reference.sha256")
