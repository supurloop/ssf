#!/bin/sh
# Build SSF on macOS via ninja.
# Runs from unittest/ (its own directory) wherever it is called from; ./ssf lands there.
# Pass any ninja flags as arguments (e.g. -j 4, -t clean, -t targets).
cd "$(dirname -- "$0")" || exit 1
exec ninja "$@"
