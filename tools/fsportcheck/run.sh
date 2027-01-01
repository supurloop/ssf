#!/bin/sh
# Host test of the port check (fsportcheck.c, spec T14). The check passes on ports that keep the
# contract: ssffssim erasing at once and erasing in flight, and ssfnand over ssfnandsim. It fails
# on each control: a port wrapper around ssffssim with one fault (a read or a program that does not
# wait for an erase, or only for one sector's; a program that wraps at a page boundary, splits at
# the first only, writes past its range or aborts an erase; a read that rounds its offset, is cut
# short or writes past its buffer; a device unit larger than the program unit; an erase that also
# erases the next sector, a byte read back blank).
#
# Configurations: the SSF_FS_PORT_ macros at program unit 1 and 16; the SSF_FSR_PORT_ macros at
# ssffsr's defaults and at program unit 16 with 4 KB sectors; ssfnand at program unit 1 and 16.
# Built with AddressSanitizer and UBSan.
#
# Usage:  ./tools/fsportcheck/run.sh
#
# Exit:   0 if every configuration passes; 1 if any fails or a build does, its output listed.
#         Binaries and logs go to unittest/build-cov/fsportcheck/.

cd "$(dirname "$0")/../.." || exit 1

cc=${CC:-gcc}
out=unittest/build-cov/fsportcheck
rm -rf "$out"
mkdir -p "$out" || exit 1
cflags="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined
    -fno-omit-frame-pointer -Wall -Wextra -Werror -DSSF_CONFIG_HAVE_OPENSSL=0"
includes="-I. -I_time -I_codec -I_crypto -I_ecc -I_edc -I_fsm -I_debug -I_storage -I_struct -I_ui
    -I_osal -I_opt -I_net -Itools/fsportcheck"
common="ssfport.c _edc/ssfcrc16.c _edc/ssfcrc32.c _crypto/ssfprng.c _crypto/ssfaes.c
    _crypto/ssfcrypt.c _crypto/ssfaesctr.c _crypto/ssfhkdf.c _crypto/ssfhmac.c _crypto/ssfsha2.c
    _crypto/ssfsha1.c _struct/ssfbfifo.c _codec/ssfstr.c"
failed=0

# check NAME SOURCES FLAGS...: builds $out/NAME and runs it
check() {
    name=$1 srcs=$2
    shift 2
    # shellcheck disable=SC2086
    if ! $cc $cflags "$@" $includes tools/fsportcheck/fsportcheck_test.c $srcs $common \
        -o "$out/$name" -lm -lpthread > "$out/build_$name.txt" 2>&1; then
        echo "BUILD FAILED: $name"
        cat "$out/build_$name.txt"
        failed=1
        return
    fi
    if "$out/$name" > "$out/run_$name.txt" 2>&1; then
        tail -n 1 "$out/run_$name.txt"
    else
        echo "FAILED: $name"
        cat "$out/run_$name.txt"
        failed=1
    fi
}

nor=_storage/ssffssim.c
nand="_storage/ssfnand.c _storage/ssfnandsim.c"
check fs_p1 "$nor" -DSSF_FS_PROGRAM_UNIT=1
check fs_p16 "$nor" -DSSF_FS_PROGRAM_UNIT=16
check fsr_default "$nor" -DSSF_FSPC_FOR_FSR=1
check fsr_p16s4k "$nor" -DSSF_FSPC_FOR_FSR=1 -DSSF_FSR_PROGRAM_UNIT=16 \
    -DSSF_FSR_SECTOR_SIZE=4096 -DSSF_FSR_MAX_RECORD=1024
check nand_p1 "$nand" -DFSPC_TEST_NAND=1 -DSSF_FS_PROGRAM_UNIT=1 -DSSF_FSPC_BUF_SIZE=4096
check nand_p16 "$nand" -DFSPC_TEST_NAND=1 -DSSF_FS_PROGRAM_UNIT=16 -DSSF_FSPC_BUF_SIZE=4096
exit $failed
