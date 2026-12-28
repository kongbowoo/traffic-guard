#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $(id -u) != 0 ]] || { echo "Build as an unprivileged user" >&2; exit 1; }
cmake -S . -B build-lite -DUSE_DPDK=OFF -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build-lite --parallel 1
ctest --test-dir build-lite --output-on-failure
env -u TG_DATABASE_URL TG_POLICY_LIB="$PWD/build-lite/libtg_policy.so" TG_PROCESS_TEST=1 python3 -m unittest discover -s web
build-lite/traffic-guard --help
