#!/usr/bin/env bash
# Runs clang-tidy (checks in .clang-tidy) on the library and the host programs, with the flags
# of the native environment. Any warning fails.
set -euo pipefail
cd "$(dirname "$0")/.."
clang-tidy-18 --quiet lib/secure_link/src/*.cpp tools/gen_vectors/main.cpp examples/host_demo/main.cpp \
  -- -std=gnu++17 -Ilib/secure_link/include
