#!/bin/sh
# Build checks of ssffs, ssffsr, ssfnand and ssfcfg options (spec C11): each #error guard in
# _opt/ssffs_opt.h, _opt/ssffsr_opt.h, _opt/ssfnand_opt.h, ssffs.c, ssffsr.c, ssffsr.h, ssfnand.c
# and ssfcfg.c fails the build for a value just past its limit, with its own message, and a value
# at the limit compiles.
# Then options.py compares the option tables of the storage documents, defaults and ranges, with
# the option files.
# Compiles only (-fsyntax-only).
#
# Usage:  tools/fsbuildcheck/run.sh
# Exit:   0 if every case is as listed and the documents agree; 1 otherwise, each wrong case listed
#         with the output. Needs python3.

cd "$(dirname "$0")/../.." || exit 1
cc=${CC:-gcc}
inc="-I. -I_time -I_codec -I_crypto -I_ecc -I_edc -I_fsm -I_debug -I_storage -I_struct -I_ui
    -I_osal -I_opt -I_net"
out=$(mktemp)
trap 'rm -f "$out"' EXIT
bad=0
n=0

# case MODULE EXPECT FLAGS...: EXPECT is "ok" (compiles clean) or text the #error must print
case_() {
    mod=$1 want=$2
    shift 2
    n=$((n + 1))
    # shellcheck disable=SC2086
    if $cc -fsyntax-only -DSSF_CONFIG_HAVE_OPENSSL=0 $inc "$@" "_storage/$mod.c" > "$out" 2>&1
    then
        [ "$want" = ok ] && return
    else
        [ "$want" != ok ] && grep -qF "#error $want" "$out" && return
    fi
    echo "WRONG: $mod $* (want: $want)"
    cat "$out"
    bad=$((bad + 1))
}

# ssffs: program unit, sector size, sectors, files, file size, extent, buffer, flags
case_ ssffs ok -DSSF_FS_PROGRAM_UNIT=16
case_ ssffs "SSF_FS_PROGRAM_UNIT must be" -DSSF_FS_PROGRAM_UNIT=3
case_ ssffs "SSF_FS_PROGRAM_UNIT must be" -DSSF_FS_PROGRAM_UNIT=32
case_ ssffs ok -DSSF_FS_SECTOR_SIZE=512 -DSSF_FS_MAX_FILE_SIZE=1024 -DSSF_FS_MIN_EXTENT=64
case_ ssffs "SSF_FS_SECTOR_SIZE must be" -DSSF_FS_SECTOR_SIZE=256 -DSSF_FS_MIN_EXTENT=64
case_ ssffs ok -DSSF_FS_SECTOR_SIZE=65536
case_ ssffs "SSF_FS_SECTOR_SIZE must be" -DSSF_FS_SECTOR_SIZE=131072
case_ ssffs "SSF_FS_SECTOR_SIZE must be" -DSSF_FS_SECTOR_SIZE=4100 -DSSF_FS_PROGRAM_UNIT=8
case_ ssffs ok -DSSF_FS_MAX_SECTORS=2
case_ ssffs "SSF_FS_MAX_SECTORS must be" -DSSF_FS_MAX_SECTORS=1
case_ ssffs ok -DSSF_FS_MAX_SECTORS=65535
case_ ssffs "SSF_FS_MAX_SECTORS must be" -DSSF_FS_MAX_SECTORS=65536
case_ ssffs ok -DSSF_FS_MAX_FILES=1
case_ ssffs "SSF_FS_MAX_FILES must be" -DSSF_FS_MAX_FILES=0
case_ ssffs ok -DSSF_FS_MAX_FILES=32767
case_ ssffs "SSF_FS_MAX_FILES must be" -DSSF_FS_MAX_FILES=32768
case_ ssffs ok -DSSF_FS_MAX_FILE_SIZE=1
case_ ssffs "SSF_FS_MAX_FILE_SIZE must be at least 1" -DSSF_FS_MAX_FILE_SIZE=0
case_ ssffs ok -DSSF_FS_MIN_EXTENT=1 -DSSF_FS_MAX_FILE_SIZE=253
case_ ssffs "SSF_FS_MIN_EXTENT must be" -DSSF_FS_MIN_EXTENT=0
case_ ssffs "SSF_FS_MIN_EXTENT must be" -DSSF_FS_MIN_EXTENT=4096
# The extent count is bounded by SSF_FS_MAX_EXTENTS, whatever SSF_FS_MIN_EXTENT is (A4-06)
case_ ssffs ok -DSSF_FS_MIN_EXTENT=1 -DSSF_FS_MAX_FILE_SIZE=254
case_ ssffs ok -DSSF_FS_MIN_EXTENT=1 -DSSF_FS_MAX_FILE_SIZE=65024 -DSSF_FS_SECTOR_SIZE=65536
case_ ssffs ok -DSSF_FS_WORK_BUF_SIZE=16 -DSSF_FS_PROGRAM_UNIT=16
case_ ssffs "SSF_FS_WORK_BUF_SIZE must be" -DSSF_FS_WORK_BUF_SIZE=8 -DSSF_FS_PROGRAM_UNIT=16
case_ ssffs "SSF_FS_WORK_BUF_SIZE must be" -DSSF_FS_WORK_BUF_SIZE=24 -DSSF_FS_PROGRAM_UNIT=16
case_ ssffs "SSF_FS_ENABLE_STORAGE_SIM must be" -DSSF_FS_ENABLE_STORAGE_SIM=2
case_ ssffs "SSF_FS_ENABLE_STORAGE_SIM is 0: define" -DSSF_FS_ENABLE_STORAGE_SIM=0
case_ ssffs ok -DSSF_FS_SIM_MAX_UNREADABLE=255
case_ ssffs "SSF_FS_SIM_MAX_UNREADABLE must be" -DSSF_FS_SIM_MAX_UNREADABLE=0
case_ ssffs "SSF_FS_SIM_MAX_UNREADABLE must be" -DSSF_FS_SIM_MAX_UNREADABLE=256
case_ ssffs "SSF_FS_EXHAUSTIVE_UNIT_TEST must be" -DSSF_FS_EXHAUSTIVE_UNIT_TEST=2
case_ ssffs "SSF_FS_ENDURANCE_TEST must be" -DSSF_FS_ENDURANCE_TEST=2
case_ ssffs ok -DSSF_FS_ENABLE_ENCRYPTION=0
case_ ssffs "SSF_FS_ENABLE_ENCRYPTION must be" -DSSF_FS_ENABLE_ENCRYPTION=2
case_ ssffs ok -DSSF_FS_STACK_WIPE_SIZE=0
case_ ssffs ok -DSSF_FS_STACK_WIPE_SIZE=8
case_ ssffs ok -DSSF_FS_STACK_WIPE_SIZE=4194304
case_ ssffs "SSF_FS_STACK_WIPE_SIZE must be" -DSSF_FS_STACK_WIPE_SIZE=12
case_ ssffs "SSF_FS_STACK_WIPE_SIZE must be" -DSSF_FS_STACK_WIPE_SIZE=4194312
# Derived: extents of the largest file at 512-byte sectors; the 24-bit index length
case_ ssffs ok -DSSF_FS_SECTOR_SIZE=512 -DSSF_FS_MAX_FILE_SIZE=9469
case_ ssffs "SSF_FS_MAX_EXTENTS (derived from the options) must be at most 32" \
    -DSSF_FS_SECTOR_SIZE=512 -DSSF_FS_MAX_FILE_SIZE=9470
case_ ssffs "SSF_FS_MAX_FILE_SIZE + SSF_FS_TAG_SIZE must fit" -DSSF_FS_MAX_FILE_SIZE=16777200 \
    -DSSF_FS_SECTOR_SIZE=65536 -DSSF_FS_MIN_EXTENT=65535

# ssfcfg: sector size, unchanged-check chunk (A2-06), sector count
case_ ssfcfg ok -DSSF_CFG_MAX_SECTORS=1
case_ ssfcfg "SSF_CFG_MAX_SECTORS must be" -DSSF_CFG_MAX_SECTORS=0
case_ ssfcfg ok -DSSF_CFG_MAX_SECTORS=4294967295 -DSSF_CFG_ENABLE_STORAGE_RAM=0
case_ ssfcfg "SSF_CFG_MAX_SECTORS must be" -DSSF_CFG_MAX_SECTORS=4294967296 \
    -DSSF_CFG_ENABLE_STORAGE_RAM=0
case_ ssfcfg ok -DSSF_CFG_MAX_STORAGE_SIZE=17
case_ ssfcfg "SSF_CFG_MAX_STORAGE_SIZE must be" -DSSF_CFG_MAX_STORAGE_SIZE=16
case_ ssfcfg "SSF_CFG_MAX_STORAGE_SIZE must be" -DSSF_CFG_MAX_STORAGE_SIZE=8
case_ ssfcfg ok -DSSF_CFG_MAX_STORAGE_SIZE=65536
case_ ssfcfg "SSF_CFG_MAX_STORAGE_SIZE must be" -DSSF_CFG_MAX_STORAGE_SIZE=65537
case_ ssfcfg ok -DSSF_CFG_WRITE_CHECK_CHUNK_SIZE=1
case_ ssfcfg "SSF_CFG_WRITE_CHECK_CHUNK_SIZE must be" -DSSF_CFG_WRITE_CHECK_CHUNK_SIZE=0
case_ ssfcfg ok -DSSF_CFG_WRITE_CHECK_CHUNK_SIZE=65535
case_ ssfcfg "SSF_CFG_WRITE_CHECK_CHUNK_SIZE must be" -DSSF_CFG_WRITE_CHECK_CHUNK_SIZE=65536

# ssffsr: program unit, sector size, record size, buffer, consumers, flags
case_ ssffsr ok -DSSF_FSR_PROGRAM_UNIT=16
case_ ssffsr "SSF_FSR_PROGRAM_UNIT must be" -DSSF_FSR_PROGRAM_UNIT=6
case_ ssffsr ok -DSSF_FSR_SECTOR_SIZE=512 -DSSF_FSR_MAX_RECORD=100
case_ ssffsr "SSF_FSR_SECTOR_SIZE must be" -DSSF_FSR_SECTOR_SIZE=256 -DSSF_FSR_MAX_RECORD=100
case_ ssffsr ok -DSSF_FSR_SECTOR_SIZE=16777216
case_ ssffsr "SSF_FSR_SECTOR_SIZE must be" -DSSF_FSR_SECTOR_SIZE=33554432
case_ ssffsr "SSF_FSR_SECTOR_SIZE must be" -DSSF_FSR_SECTOR_SIZE=4100 -DSSF_FSR_PROGRAM_UNIT=8
case_ ssffsr ok -DSSF_FSR_MAX_RECORD=1
case_ ssffsr "SSF_FSR_MAX_RECORD must be" -DSSF_FSR_MAX_RECORD=0
case_ ssffsr ok -DSSF_FSR_MAX_RECORD=65535 -DSSF_FSR_SECTOR_SIZE=131072
case_ ssffsr "SSF_FSR_MAX_RECORD must be" -DSSF_FSR_MAX_RECORD=65536 -DSSF_FSR_SECTOR_SIZE=131072
case_ ssffsr "SSF_FSR_MAX_RECORD must be" -DSSF_FSR_SECTOR_SIZE=4096 -DSSF_FSR_MAX_RECORD=4096
case_ ssffsr ok -DSSF_FSR_SECTOR_SIZE=4096 -DSSF_FSR_MAX_RECORD=3944
case_ ssffsr "SSF_FSR_MAX_RECORD plus record overhead must fit" -DSSF_FSR_SECTOR_SIZE=4096 \
    -DSSF_FSR_MAX_RECORD=3945
case_ ssffsr ok -DSSF_FSR_WORK_BUF_SIZE=16 -DSSF_FSR_PROGRAM_UNIT=16
case_ ssffsr "SSF_FSR_WORK_BUF_SIZE must be" -DSSF_FSR_WORK_BUF_SIZE=8 -DSSF_FSR_PROGRAM_UNIT=16
case_ ssffsr "SSF_FSR_WORK_BUF_SIZE must be" -DSSF_FSR_WORK_BUF_SIZE=24 -DSSF_FSR_PROGRAM_UNIT=16
# A work buffer smaller than the 8-byte record header builds (A6-08)
case_ ssffsr ok -DSSF_FSR_WORK_BUF_SIZE=4
case_ ssffsr ok -DSSF_FSR_WORK_BUF_SIZE=6 -DSSF_FSR_PROGRAM_UNIT=2
# The largest one, with and without encryption: past it the default stack wipe is too large (C6-04)
case_ ssffsr ok -DSSF_FSR_WORK_BUF_SIZE=15872
case_ ssffsr ok -DSSF_FSR_WORK_BUF_SIZE=15872 -DSSF_FSR_PROGRAM_UNIT=16 \
    -DSSF_FSR_ENABLE_ENCRYPTION=0
case_ ssffsr "SSF_FSR_WORK_BUF_SIZE must be" -DSSF_FSR_WORK_BUF_SIZE=15873
case_ ssffsr "SSF_FSR_WORK_BUF_SIZE must be" -DSSF_FSR_WORK_BUF_SIZE=16384 \
    -DSSF_FSR_ENABLE_ENCRYPTION=0
case_ ssffsr ok -DSSF_FSR_MAX_CONSUMERS=4
case_ ssffsr "SSF_FSR_MAX_CONSUMERS must be" -DSSF_FSR_MAX_CONSUMERS=0
case_ ssffsr "SSF_FSR_MAX_CONSUMERS must be" -DSSF_FSR_MAX_CONSUMERS=5
case_ ssffsr ok -DSSF_FSR_ENABLE_ENCRYPTION=0
case_ ssffsr "SSF_FSR_ENABLE_ENCRYPTION must be" -DSSF_FSR_ENABLE_ENCRYPTION=2
case_ ssffsr ok -DSSF_FSR_STACK_WIPE_SIZE=0
case_ ssffsr ok -DSSF_FSR_STACK_WIPE_SIZE=8
case_ ssffsr ok -DSSF_FSR_STACK_WIPE_SIZE=65536
case_ ssffsr "SSF_FSR_STACK_WIPE_SIZE must be" -DSSF_FSR_STACK_WIPE_SIZE=12
case_ ssffsr "SSF_FSR_STACK_WIPE_SIZE must be" -DSSF_FSR_STACK_WIPE_SIZE=65544
case_ ssffsr "SSF_FSR_ENABLE_STORAGE_SIM must be" -DSSF_FSR_ENABLE_STORAGE_SIM=2
case_ ssffsr "SSF_FSR_ENABLE_STORAGE_SIM is 0: define" -DSSF_FSR_ENABLE_STORAGE_SIM=0
case_ ssffsr "SSF_FSR_EXHAUSTIVE_UNIT_TEST must be" -DSSF_FSR_EXHAUSTIVE_UNIT_TEST=2
case_ ssffsr "SSF_FSR_ENDURANCE_TEST must be" -DSSF_FSR_ENDURANCE_TEST=2

# ssfnand: device and partition limits, blocks erased ahead, spare blocks, simulator, port
case_ ssfnand ok -DSSF_NAND_MAX_BLOCKS=2
case_ ssfnand "SSF_NAND_MAX_BLOCKS must be" -DSSF_NAND_MAX_BLOCKS=1
case_ ssfnand ok -DSSF_NAND_MAX_BLOCKS=65534
case_ ssfnand "SSF_NAND_MAX_BLOCKS must be" -DSSF_NAND_MAX_BLOCKS=65535
case_ ssfnand ok -DSSF_NAND_MAX_PAGES_PER_BLOCK=4
case_ ssfnand "SSF_NAND_MAX_PAGES_PER_BLOCK must be" -DSSF_NAND_MAX_PAGES_PER_BLOCK=3
case_ ssfnand ok -DSSF_NAND_MAX_PAGES_PER_BLOCK=65535
case_ ssfnand "SSF_NAND_MAX_PAGES_PER_BLOCK must be" -DSSF_NAND_MAX_PAGES_PER_BLOCK=65536
case_ ssfnand ok -DSSF_NAND_MAX_PAGE_SIZE=512
case_ ssfnand "SSF_NAND_MAX_PAGE_SIZE must be" -DSSF_NAND_MAX_PAGE_SIZE=511
case_ ssfnand ok -DSSF_NAND_MAX_PAGE_SIZE=16384
case_ ssfnand "SSF_NAND_MAX_PAGE_SIZE must be" -DSSF_NAND_MAX_PAGE_SIZE=16385
case_ ssfnand ok -DSSF_NAND_MAX_SPARE_SIZE=1
case_ ssfnand "SSF_NAND_MAX_SPARE_SIZE must be" -DSSF_NAND_MAX_SPARE_SIZE=0
case_ ssfnand ok -DSSF_NAND_MAX_SPARE_SIZE=2048
case_ ssfnand "SSF_NAND_MAX_SPARE_SIZE must be" -DSSF_NAND_MAX_SPARE_SIZE=2049
case_ ssfnand ok -DSSF_NAND_MAX_SECTORS=1
case_ ssfnand "SSF_NAND_MAX_SECTORS must be" -DSSF_NAND_MAX_SECTORS=0
case_ ssfnand ok -DSSF_NAND_MAX_SECTORS=65534
case_ ssfnand "SSF_NAND_MAX_SECTORS must be" -DSSF_NAND_MAX_SECTORS=65535
case_ ssfnand ok -DSSF_NAND_MAX_PARTS=1
case_ ssfnand "SSF_NAND_MAX_PARTS must be" -DSSF_NAND_MAX_PARTS=0
case_ ssfnand ok -DSSF_NAND_MAX_PARTS=255
case_ ssfnand "SSF_NAND_MAX_PARTS must be" -DSSF_NAND_MAX_PARTS=256
case_ ssfnand ok -DSSF_NAND_PRE_ERASED=0
case_ ssfnand ok -DSSF_NAND_PRE_ERASED=65534
case_ ssfnand "SSF_NAND_PRE_ERASED must be" -DSSF_NAND_PRE_ERASED=65535
case_ ssfnand ok -DSSF_NAND_SPARE_BLOCKS=0
case_ ssfnand ok -DSSF_NAND_SPARE_BLOCKS=65533
case_ ssfnand "SSF_NAND_SPARE_BLOCKS must be" -DSSF_NAND_SPARE_BLOCKS=65534
case_ ssfnand ok -DSSF_NAND_SIM_MAX_ERRORS=1
case_ ssfnand "SSF_NAND_SIM_MAX_ERRORS must be" -DSSF_NAND_SIM_MAX_ERRORS=0
case_ ssfnand ok -DSSF_NAND_SIM_MAX_ERRORS=65535
case_ ssfnand "SSF_NAND_SIM_MAX_ERRORS must be" -DSSF_NAND_SIM_MAX_ERRORS=65536
case_ ssfnand ok -DSSF_NAND_SIM_MAX_CODEWORDS=1
case_ ssfnand "SSF_NAND_SIM_MAX_CODEWORDS must be" -DSSF_NAND_SIM_MAX_CODEWORDS=0
case_ ssfnand ok -DSSF_NAND_SIM_MAX_CODEWORDS=16
case_ ssfnand "SSF_NAND_SIM_MAX_CODEWORDS must be" -DSSF_NAND_SIM_MAX_CODEWORDS=17
case_ ssfnand "SSF_NAND_ENABLE_STORAGE_SIM must be" -DSSF_NAND_ENABLE_STORAGE_SIM=2
case_ ssfnand "SSF_NAND_ENABLE_STORAGE_SIM is 0: define" -DSSF_NAND_ENABLE_STORAGE_SIM=0
# Each of the three port macros is asked for, and the three are enough
nandport="-DSSF_NAND_ENABLE_STORAGE_SIM=0 -DSSF_NAND_PORT_READ(c,b,p,d,s,e,n)=false"
nandprog="-DSSF_NAND_PORT_PROGRAM(c,b,p,d,s)=false"
nanderase="-DSSF_NAND_PORT_ERASE(c,b)=false"
# shellcheck disable=SC2086
{
case_ ssfnand ok $nandport $nandprog $nanderase
case_ ssfnand "SSF_NAND_ENABLE_STORAGE_SIM is 0: define" $nandport $nandprog
case_ ssfnand "SSF_NAND_ENABLE_STORAGE_SIM is 0: define" $nandport $nanderase
case_ ssfnand "SSF_NAND_ENABLE_STORAGE_SIM is 0: define" -DSSF_NAND_ENABLE_STORAGE_SIM=0 \
    $nandprog $nanderase
}

python3 tools/fsbuildcheck/options.py || bad=$((bad + 1))
echo "fsbuildcheck: $n cases, $bad wrong"
[ $bad -eq 0 ]
