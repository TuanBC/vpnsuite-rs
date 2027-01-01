#!/usr/bin/env bash
# Build the .rpm on Fedora and test it there, in containers. Needs Docker. The
# files land in dist/release, as scripts/package.sh leaves them.
#
#   tests/rpm/run.sh [nightly]
#   tests/rpm/run.sh toolchain    only build the image and print the name of the
#                                 tools in it that build the engine
#
# The engine is left in dist/rpm-engine. ENGINE_REUSE=1 takes it from there instead
# of building it; only for one built from these sources with the same tools, see
# .github/workflows/package.yml.
#
# DOCKER_BUILD_ARGS and DOCKER_RUN_ARGS add arguments to "docker build" and to the
# container that builds, for example for a proxy.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."

image=vpnsuite-fedora
read -ra build_args <<<"${DOCKER_BUILD_ARGS:-}"
read -ra run_args <<<"${DOCKER_RUN_ARGS:-}"
if [[ "${1:-}" == toolchain ]]; then
    docker build "${build_args[@]}" --tag "$image" tests/rpm >&2 # only the name on standard output
    exec docker run --rm --network=none --volume "$PWD:/src:ro" "$image" /src/scripts/engine-toolchain.sh fedora
fi
docker build "${build_args[@]}" --tag "$image" tests/rpm
rm -rf dist/release dist/rpm-test
docker run --rm "${run_args[@]}" --env "ENGINE_REUSE=${ENGINE_REUSE:-}" --volume "$PWD:/src" --workdir /src "$image" tests/rpm/build.sh "$@"

# A system of its own, with systemd and without any network but what the test
# makes. Privileged, for the namespaces, the tunnel device and the packet filter.
container="$(docker run --detach --privileged --network=none --cgroupns=private \
    --tmpfs /run --tmpfs /tmp:exec --volume "$PWD:/src:ro" "$image" /usr/sbin/init)"
trap 'docker rm --force "$container" >/dev/null' EXIT
docker exec "$container" /src/tests/rpm/installed.sh || { docker logs "$container"; exit 1; }
