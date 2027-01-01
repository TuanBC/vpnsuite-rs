#!/usr/bin/env bash
# Bring both lock files, the product's and that of fuzz/, up to what the manifests
# ask for, keeping every version that still fits. Run it after a dependency changed
# in a manifest, by hand or by a pull request that updated only one of them.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

for manifest in Cargo.toml fuzz/Cargo.toml; do
    cargo metadata --manifest-path "$manifest" --format-version 1 >/dev/null
done
git diff --stat -- Cargo.lock fuzz/Cargo.lock
