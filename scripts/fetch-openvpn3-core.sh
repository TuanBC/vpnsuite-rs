#!/usr/bin/env bash
# Fetch the OpenVPN 3 Core library at a pinned release tag into
# engine/third_party/openvpn3-core and verify the exact commit.
#
# Idempotent: exits early when the checkout already sits at the pinned commit.
# Asio: the system libasio-dev (1.28.1 on Ubuntu 24.04) is used; the core's
# upstream-patched asio 1.24 is not required for the Linux build.
set -euo pipefail

readonly CORE_REPO="https://github.com/OpenVPN/openvpn3.git"
readonly CORE_TAG="release/3.11.9"
readonly CORE_COMMIT="268396ca6762d0fbc29f3a5fa619765c3a664fa1"

log() {
    printf '[fetch-openvpn3-core] %s\n' "$*"
}

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
engine_dir="${script_dir}/../engine"
mkdir -p -- "${engine_dir}/third_party"
engine_dir="$(cd -- "${engine_dir}" && pwd)"
dest="${engine_dir}/third_party/openvpn3-core"

if [[ -d "${dest}/.git" ]] &&
    [[ "$(git -C "${dest}" rev-parse --verify -q 'HEAD^{commit}' || true)" == "${CORE_COMMIT}" ]]; then
    log "already at ${CORE_TAG} (${CORE_COMMIT}); nothing to do"
    exit 0
fi

tmp=""
cleanup() {
    if [[ -n "${tmp}" ]]; then
        rm -rf -- "${tmp}"
    fi
}
trap cleanup EXIT

tmp="$(mktemp -d "${engine_dir}/third_party/.core-fetch.XXXXXX")"
git init -q -- "${tmp}"
git -C "${tmp}" remote add origin "${CORE_REPO}"
log "fetching ${CORE_TAG} from ${CORE_REPO}"
git -C "${tmp}" fetch -q --depth 1 origin "refs/tags/${CORE_TAG}:refs/tags/${CORE_TAG}"

fetched="$(git -C "${tmp}" rev-parse --verify -q "refs/tags/${CORE_TAG}^{commit}" || true)"
if [[ "${fetched}" != "${CORE_COMMIT}" ]]; then
    log "ERROR: ${CORE_TAG} resolves to '${fetched}', expected ${CORE_COMMIT}" >&2
    exit 1
fi

git -C "${tmp}" -c advice.detachedHead=false checkout -q "${CORE_COMMIT}"
if [[ ! -f "${tmp}/CMakeLists.txt" ]]; then
    log "ERROR: checkout is missing CMakeLists.txt" >&2
    exit 1
fi

rm -rf -- "${dest}"
mv -- "${tmp}" "${dest}"
tmp=""
log "OK: ${CORE_TAG} at ${CORE_COMMIT} -> ${dest}"
