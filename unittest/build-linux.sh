#!/bin/sh
# Build SSF on Linux via ninja (uses build-linux.ninja which adds -Wlogical-op
# and -lpthread compared to the macOS configuration).
# Runs from unittest/ (its own directory) wherever it is called from; ./ssf lands there.
# Pass any ninja flags as arguments (e.g. -j 4, -t clean, -t targets).
cd "$(dirname -- "$0")" || exit 1
exec ninja -f build-linux.ninja "$@"
