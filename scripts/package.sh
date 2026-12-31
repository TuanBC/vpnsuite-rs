#!/usr/bin/env bash
# Build everything that a release contains into dist/release:
# the .deb, a bill of materials (SBOM) and SHA256SUMS.
#
#   scripts/package.sh [nightly]
#
# Needs the engine sources (scripts/fetch-openvpn3-core.sh) and Trivy
# (scripts/security-scan.sh trivy).
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

VPNSUITE_VERSION="$(scripts/version.sh "$@")"
export VPNSUITE_VERSION # compiled into the programs
out=dist/release
rm -rf "$out"
mkdir -p "$out"

cmake -S engine -B engine/build/engine -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build engine/build/engine
cargo build --locked --release --workspace
cargo build --locked --release -p ovpn-engine --example connect # tested like the rest
OUT_DIR="$out" VERSION="$VPNSUITE_VERSION" packaging/linux/build-deb.sh
rm -rf "$out"/stage-*

# Trivy lists the Rust crates. OpenVPN 3 Core is built from source and unknown to it.
core="$(sed -n 's|^readonly CORE_TAG="release/\(.*\)"|\1|p' scripts/fetch-openvpn3-core.sh)"
target/tools/trivy fs --quiet --format cyclonedx --skip-dirs target --skip-dirs dist --skip-dirs engine/third_party . |
    jq --arg core "$core" --arg version "$VPNSUITE_VERSION" '
        .metadata.component.name = "vpnsuite" | .metadata.component.version = $version
        | .components += [{type: "library", name: "openvpn3-core", version: $core, "bom-ref": "openvpn3-core",
            cpe: "cpe:2.3:a:openvpn:openvpn_3:\($core):*:*:*:*:*:*:*", licenses: [{license: {id: "MPL-2.0"}}]}]
    ' >"$out/vpnsuite_${VPNSUITE_VERSION}.cdx.json"

(cd "$out" && sha256sum -- * >SHA256SUMS)
echo "== $out"
cat "$out/SHA256SUMS"
