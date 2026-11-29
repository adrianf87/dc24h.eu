#!/usr/bin/env bash
set -euo pipefail

# Standalone native Stage III runner; no project CMake configuration is needed.
# All qualification jobs invoke this against their exact checked-out SHA.
cd "$(dirname "$0")/../.."
mkdir -p build/stage3-tool
"${CXX:-c++}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -pthread \
  scripts/stage3/evidence.cpp scripts/stage3/fixtures.cpp \
  scripts/stage3/public_checks.cpp scripts/stage3/run.cpp \
  -lssl -lcrypto -ldl -o build/stage3-tool/stage3
