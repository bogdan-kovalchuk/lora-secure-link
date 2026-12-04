#!/usr/bin/env bash
# Line coverage of lib/secure_link and of the demo payload code over all host test suites.
# PlatformIO rebuilds the library for each suite, so each suite's gcov data is collected before
# the next one runs, then merged.
set -euo pipefail
out=.pio/coverage
rm -rf "$out" .pio/build/native_coverage
mkdir -p "$out"
for suite in test/test_*/; do
    name=$(basename "$suite")
    pio test -e native_coverage -f "$name"
    gcovr -r . --filter lib/secure_link/ --filter examples/common/demo_payload.h \
        --object-directory .pio/build/native_coverage --json "$out/$name.json"
    find .pio/build/native_coverage -name '*.gcda' -delete
done
gcovr --add-tracefile "$out/test_*.json" --txt --fail-under-line 90
