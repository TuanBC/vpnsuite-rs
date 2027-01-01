#!/usr/bin/env bash
# Build the .rpm on Fedora and test it there, in containers. Needs Docker. The
# files land in dist/release, as scripts/package.sh leaves them.
#
#   tests/rpm/run.sh [nightly]
#
# DOCKER_BUILD_ARGS and DOCKER_RUN_ARGS add arguments to "docker build" and to the
# container that builds, for example for a proxy.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."

image=vpnsuite-fedora
read -ra build_args <<<"${DOCKER_BUILD_ARGS:-}"
read -ra run_args <<<"${DOCKER_RUN_ARGS:-}"
docker build "${build_args[@]}" --tag "$image" tests/rpm
rm -rf dist/release dist/rpm-test
docker run --rm "${run_args[@]}" --volume "$PWD:/src" --workdir /src "$image" tests/rpm/build.sh "$@"

# A system of its own, with systemd and without any network but what the test
# makes. Privileged, for the namespaces, the tunnel device and the packet filter.
container="$(docker run --detach --privileged --network=none --cgroupns=private \
    --tmpfs /run --tmpfs /tmp:exec --volume "$PWD:/src:ro" "$image" /usr/sbin/init)"
trap 'docker rm --force "$container" >/dev/null' EXIT
docker exec "$container" /src/tests/rpm/installed.sh || { docker logs "$container"; exit 1; }
