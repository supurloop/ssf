#!/bin/sh
# Find configuration options that do nothing: a #define in _opt/*.h that no library source reads.
#
# An option counts as read when its name appears, as a whole word, in a tracked .c or .h file
# outside _opt/ and unittest/, or in another line of an _opt/ header (an option used to build
# another, e.g. SSF_VTED_LINE_ENDING in SSF_VTED_PROMPT_STR). Unit-test uses don't count: an
# option only a test reads changes nothing in the library. The exception is an option named
# *_UNIT_TEST*, which exists to configure the tests, so a read under unittest/ counts for it.
#
# Allowlist (ALLOW below): macros an application calls rather than the library, such as the
# ssflptask and ssfsm wake APIs. Include guards (*_OPT_H_INCLUDE) are skipped.
#
# Usage:  ./tools/optcheck/run.sh
#
# Exit:   0 if every option is read; 1 if any is dead (each is listed with its header).
#         Run from anywhere; paths are relative to the repo root.

set -u

repo_root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root" || exit 2

ALLOW="SSF_MAIN_THREAD_WAKE_INIT SSF_MAIN_THREAD_WAKE_DEINIT SSF_MAIN_THREAD_WAKE_FD
SSF_MAIN_THREAD_WAKE_DRAIN SSF_SM_THREAD_WAKE_WAIT"

srcs=$(git ls-files '*.c' '*.h' | grep -v '^_opt/' | grep -v '^unittest/')
tsrcs=$(git ls-files 'unittest/*.c' 'unittest/*.h')
opts=$(git ls-files '_opt/*.h')

n=0
dead=0
for mac in $(grep -ho '^#define [A-Za-z_0-9]*' $opts | awk '{print $2}' | sort -u); do
    case "$mac" in *_OPT_H_INCLUDE) continue ;; esac
    n=$((n + 1))
    case " $(echo $ALLOW) " in *" $mac "*) continue ;; esac
    if echo "$srcs" | xargs grep -qw -- "$mac" 2>/dev/null; then continue; fi
    case "$mac" in
        *UNIT_TEST*) if echo "$tsrcs" | xargs grep -qw -- "$mac" 2>/dev/null; then continue; fi ;;
    esac
    if grep -hw -- "$mac" $opts | grep -vq "^#define $mac\\b"; then continue; fi
    hdr=$(grep -l "^#define $mac\\b" $opts | head -1)
    echo "[optcheck] dead: $mac ($hdr)"
    dead=$((dead + 1))
done

if [ "$dead" -eq 0 ]; then
    echo "[optcheck] $n options, 0 dead: pass"
    exit 0
fi
echo "[optcheck] $n options, $dead dead: fail"
exit 1
