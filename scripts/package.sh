#!/usr/bin/env bash
# Build everything that a release contains into dist/release:
# the .deb, a bill of materials (SBOM) and SHA256SUMS.
#
#   scripts/package.sh [nightly]
#
# Needs the engine sources (scripts/fetch-openvpn3-core.sh) and Trivy
# (scripts/security-scan.sh trivy). The programs record the crates they were built
# from (cargo-auditable), so that scanners can tell what is inside a binary.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

VPNSUITE_VERSION="$(scripts/version.sh "$@")"
export VPNSUITE_VERSION # compiled into the programs
out=dist/release
rm -rf "$out"
mkdir -p "$out"

scripts/build-tools.sh
export PATH="$PWD/target/tools:$PATH"
# ENGINE_REUSE=1: the engine there was built earlier from these sources, see
# .github/workflows/package.yml.
if [[ "${ENGINE_REUSE:-}" == 1 ]]; then
    [[ -x engine/build/engine/ovpn3-engine ]] || { echo "there is no engine to reuse" >&2; exit 1; }
    engine/build/engine/ovpn3-engine --version
else
    cmake -S engine -B engine/build/engine -G Ninja -DCMAKE_BUILD_TYPE=Release
    cmake --build engine/build/engine
fi
cargo auditable build --locked --release --workspace
cargo auditable build --locked --release -p ovpn-engine --example connect # tested like the rest
TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}" OUT_DIR="$out" VERSION="$VPNSUITE_VERSION" packaging/linux/build-deb.sh
rm -rf "$out"/stage-*

# Trivy lists the Rust crates. OpenVPN 3 Core is built from source and unknown to it,
# as are the header-only libraries in the engine. The libraries it loads are packages
# of the system, which the .deb depends on. fuzz/ has a lock file of its own for
# programs that do not ship.
core="$(sed -n 's|^readonly CORE_TAG="release/\(.*\)"|\1|p' scripts/fetch-openvpn3-core.sh)"
asio="$(dpkg-query -W -f='${Version}' libasio-dev)"
xxhash="$(dpkg-query -W -f='${Version}' libxxhash-dev)"
target/tools/trivy fs --quiet --format cyclonedx --skip-dirs target --skip-dirs dist --skip-dirs engine/third_party --skip-dirs fuzz . |
    jq --arg core "$core" --arg version "$VPNSUITE_VERSION" --arg asio "$asio" --arg xxhash "$xxhash" '
        def header($name; $version; $licence): {type: "library", name: $name, version: $version,
            "bom-ref": $name, purl: "pkg:deb/ubuntu/\($name)@\($version)", licenses: [{license: {id: $licence}}]};
        .metadata.component.name = "vpnsuite" | .metadata.component.version = $version
        | .components += [{type: "library", name: "openvpn3-core", version: $core, "bom-ref": "openvpn3-core",
            # The CVE database files the Core under either name; scanners read both.
            cpe: "cpe:2.3:a:openvpn:openvpn:\($core):*:*:*:*:*:*:*",
            properties: [{name: "syft:cpe23", value: "cpe:2.3:a:openvpn:openvpn_3:\($core):*:*:*:*:*:*:*"}],
            licenses: [{license: {id: "MPL-2.0"}}]},
            header("libasio-dev"; $asio; "BSL-1.0"), header("libxxhash-dev"; $xxhash; "BSD-2-Clause")]
    ' >"$out/vpnsuite_${VPNSUITE_VERSION}.cdx.json"

# GitHub renames an uploaded file with "~" in its name, and then the checksums
# would not fit what people download.
for file in "$out"/*~*; do
    if [[ -e "$file" ]]; then mv "$file" "${file//\~/.}"; fi
done
(cd "$out" && sha256sum -- * >SHA256SUMS)
echo "== $out"
cat "$out/SHA256SUMS"
