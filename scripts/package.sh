#!/usr/bin/env bash
# Build everything that a release contains for this system into dist/release: the
# .deb (on Fedora the .rpm), a bill of materials (SBOM) and SHA256SUMS. On arm64
# and Fedora, the names of the last two say so, to sit beside the others.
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

# The same sources give the same files (scripts/reproduce.sh checks it): times come
# from the last commit, and the programs do not say where they were built.
# Without git, as in a source archive, the time of the build has to do.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
target_dir="${CARGO_TARGET_DIR:-$PWD/target}"
# Not RUSTFLAGS: cargo hashes those into the symbol names, and they would differ with
# the paths, so the programs would still differ. The last remap that fits wins, so
# the target directory goes after the sources.
mkdir -p "$target_dir"
remap="$target_dir/remap-rustc"
{
    printf '#!/usr/bin/env bash\nexec %s "$@"' "${RUSTC_WRAPPER:+$(printf '%q' "$RUSTC_WRAPPER")}"
    for pair in "$cargo_home=/cargo" "$PWD=/vpnsuite" "$target_dir=/target"; do
        printf ' %q' "--remap-path-prefix=$pair"
    done
    printf '\n'
} >"$remap"
chmod +x "$remap"
export RUSTC_WRAPPER="$remap"
# Cargo does not see the wrapper, and would reuse what a plain build left. This flag,
# the same everywhere, keeps the two apart.
export RUSTFLAGS="${RUSTFLAGS:-} -Cmetadata=vpnsuite-package"
export CFLAGS="${CFLAGS:-} -ffile-prefix-map=$cargo_home=/cargo -ffile-prefix-map=$PWD=/vpnsuite -ffile-prefix-map=$target_dir=/target"

if command -v dpkg >/dev/null; then
    format=deb
    suffix=""
    [[ "$(dpkg --print-architecture)" == amd64 ]] || suffix="-$(dpkg --print-architecture)"
else
    format=rpm
    suffix=-fedora
    [[ "$(uname -m)" == x86_64 ]] || suffix="-fedora-$(uname -m)"
fi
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
# cargo-auditable wraps the compiler, and cargo does hash where that wrapper is: run
# it from the same place in every checkout. Only a directory of our own will do.
fixed=/tmp/vpnsuite-auditable
mkdir -m 700 "$fixed" 2>/dev/null || true
[[ -d "$fixed" && ! -L "$fixed" && -O "$fixed" ]] || {
    echo "error: $fixed is not a directory of yours" >&2
    exit 1
}
install -m 755 target/tools/cargo-auditable "$fixed/cargo-auditable"
"$fixed/cargo-auditable" auditable build --locked --release --workspace
"$fixed/cargo-auditable" auditable build --locked --release -p ovpn-engine --example connect # tested like the rest
TARGET_DIR="$target_dir" OUT_DIR="$out" VERSION="$VPNSUITE_VERSION" "packaging/linux/build-$format.sh"
rm -rf "$out"/stage-*

# Trivy lists the Rust crates. OpenVPN 3 Core is built from source and unknown to it,
# as are the header-only libraries in the engine. The libraries it loads are packages
# of the system, which the .deb depends on. fuzz/ has a lock file of its own for
# programs that do not ship.
core="$(sed -n 's|^readonly CORE_TAG="release/\(.*\)"|\1|p' scripts/fetch-openvpn3-core.sh)"
if [[ $format == deb ]]; then
    distro=ubuntu asio_name=libasio-dev xxhash_name=libxxhash-dev
    asio="$(dpkg-query -W -f='${Version}' libasio-dev)"
    xxhash="$(dpkg-query -W -f='${Version}' libxxhash-dev)"
else
    distro=fedora asio_name=asio-devel xxhash_name=xxhash-devel
    asio="$(rpm -q --qf '%{VERSION}-%{RELEASE}' asio-devel)"
    xxhash="$(rpm -q --qf '%{VERSION}-%{RELEASE}' xxhash-devel)"
fi
target/tools/trivy fs --quiet --format cyclonedx --skip-dirs target --skip-dirs dist --skip-dirs engine/third_party --skip-dirs fuzz . |
    jq --arg core "$core" --arg version "$VPNSUITE_VERSION" --arg asio "$asio" --arg xxhash "$xxhash" \
        --arg purl "pkg:$format/$distro" --arg asio_name "$asio_name" --arg xxhash_name "$xxhash_name" \
        --argjson epoch "$SOURCE_DATE_EPOCH" '
        def header($name; $version; $licence): {type: "library", name: $name, version: $version,
            "bom-ref": $name, purl: "\($purl)/\($name)@\($version)", licenses: [{license: {id: $licence}}]};
        # Trivy gives the document and some entries random ids and the time of the run,
        # and lists them in no fixed order.
        def uuid: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";
        def ordered: .components |= sort_by([.type, .name, .version, .purl])
            | if .dependencies then .dependencies |= (map(.dependsOn |= (. // [] | sort))) else . end;
        def stable: ([.. | strings | select(test(uuid))] | reduce .[] as $id ({}; .[$id] //= "id-\(length)")) as $ids
            | walk(if type == "string" then $ids[.] // . else . end);
        .metadata.component.name = "vpnsuite" | .metadata.component.version = $version
        | .components += [{type: "library", name: "openvpn3-core", version: $core, "bom-ref": "openvpn3-core",
            # The CVE database files the Core under either name; scanners read both.
            cpe: "cpe:2.3:a:openvpn:openvpn:\($core):*:*:*:*:*:*:*",
            properties: [{name: "syft:cpe23", value: "cpe:2.3:a:openvpn:openvpn_3:\($core):*:*:*:*:*:*:*"}],
            licenses: [{license: {id: "MPL-2.0"}}]},
            header($asio_name; $asio; "BSL-1.0"), header($xxhash_name; $xxhash; "BSD-2-Clause")]
        | del(.serialNumber) | .metadata.timestamp = ($epoch | todate) | ordered | stable
        | if .dependencies then .dependencies |= (map(.dependsOn |= sort) | sort_by(.ref)) else . end
    ' >"$out/vpnsuite_${VPNSUITE_VERSION}$suffix.cdx.json"

# GitHub renames an uploaded file with "~" in its name, and then the checksums
# would not fit what people download.
for file in "$out"/*~*; do
    if [[ -e "$file" ]]; then mv "$file" "${file//\~/.}"; fi
done
(cd "$out" && sha256sum -- * >"SHA256SUMS$suffix")
echo "== $out"
cat "$out/SHA256SUMS$suffix"
