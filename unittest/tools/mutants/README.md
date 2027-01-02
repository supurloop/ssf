# ssffs, ssffsr and ssfnand mutants

Each patch here breaks one promise in a copy of `_storage/ssffs.c` (its standard is
`wip/ssffs_standard.txt`, entry LT10) or `_storage/ssffsr.c` (`wip/ssffsr_standard.txt`, entry
RT11). The module's own unit test is the judge: a
mutant is caught when the test fails or runs past the time limit in any of the module's builds.
This shows that each promise is checked by a test, not only stated. The modules themselves
never change. A few promises are checked by a tool instead (`tools/deadstack`,
`tools/ctcheck`, `tools/fsrace`, `tools/fsresources`); their mutants survive the unit tests
and are caught by the tool.

The `ssfnand_*` patches do the same for `_storage/ssfnand.c`. Their promises are those of the
NAND standard (`wip/ssfnand_standard.txt`); see [ssfnand](#ssfnand) below.

The hostile-image controls in `unittest/tools/fuzz/controls` do the same for the fuzzers.

## Running

```sh
unittest/tools/mutants/run.sh                 # all 196, about 8 minutes on 24 CPUs
unittest/tools/mutants/run.sh 'ssffsr_RA07'   # those whose name matches a regex
```

`JOBS` sets the parallel builds and runs (default: the CPU count), `TMPDIR` where they are kept
(hundreds of MB: a disk, if `/tmp` is RAM and small), `LIMIT` the seconds per run (default
120). Needs gcc and git; `git apply` applies the patches and no repository is needed for that.
The script first checks that the unmodified modules pass in every build. It then prints one
line per mutant and exits 1 if any result differs from what its patch says.

`TRACE=<file>` also records which unit test catches each mutant (the case under
`SSFFSUnitTest()`, `SSFFSRUnitTest()` or `SSFNANDUnitTest()`, found with gdb), and
`trace.py <file>` turns that into the traceability table `wip/fs_t01_trace.txt`,
without the ssfnand mutants:

```sh
TRACE=/var/tmp/trace.txt unittest/tools/mutants/run.sh
unittest/tools/mutants/trace.py /var/tmp/trace.txt
```

Builds: ssffs at program unit 1 in 4 KB sectors, ssffsr there with its default geometry, both at
program unit 16 (4 KB sectors), and with 512-byte sectors; ssffsr also with 1-byte records. At 512
bytes the ssffs unit test runs only the cases that fit such small sectors, which catch 12 of its
mutants, and with 1-byte records
the ssffsr unit test runs only its case of the shortest records, which catches 10 of the mutants.
Each of the other three ssffsr builds catches every ssffsr mutant that is caught, but
`ssffsr_RA12_pad`, which needs a program unit above 1.
ssfnand is built with its default options and with the largest blocks and pages; each build
catches every ssfnand mutant that is caught ([ssfnand](#ssfnand)).

## A patch

```
Control: A failed Mount leaves its state in the volume object.
Entry: LA06
Caught-by: unit

--- a/_storage/ssffs.c
+++ b/_storage/ssffs.c
...
```

`Entry` names every entry the mutant breaks (entries of the module's standard); the file
name need hold only one of them, and the tables below count the mutant under each (ssfnand: the
first).
`Caught-by` is one of:

- `unit`: the unit tests must catch it.
- `argued`: it survives, and the reason is below.
- `deadstack`: it survives the unit tests; `tools/deadstack/run.sh <patch>` must fail.
- `ctcheck`: it survives the unit tests; `tools/ctcheck/ctcheck.py --patch <patch>` must fail.
- `fsrace`: it survives the unit tests; `tools/fsrace/run.sh <patch>` must fail.
- `fsresources`: it survives the unit tests; `tools/fsresources/run.sh <patch>` must fail.

The script reports a patch that no longer applies as BROKEN, and an expected survivor that is
now caught as NOW CAUGHT. Either one means the patch or this file needs an update.

To add a mutant, copy `_storage/ssffs.c` to a scratch directory, make the change, and write the
patch with `diff -u --label a/_storage/ssffs.c --label b/_storage/ssffs.c` (and `-F '^[a-zA-Z].*('`
for function names in the hunks). Put the three header lines above it. A new mutant that
survives is a missing test: write the test, show it failing on the mutant, then add the patch.

## By entry

113 mutants of ssffs and ssffsr cover the 61 entries below: LA and LR are those of ssffs,
RA and RR those of ssffsr. The unit tests catch 97; the tools catch 15 more; 1 is argued. The last
column names the mutants that survive the unit tests; the sections after the table say why.

| Entry | Promise | Mutants | Caught | Survive |
|---|---|---|---|---|
| LA01 | Durable | 2 | 2 |  |
| LA02 | All or nothing | 1 | 1 |  |
| LA04 | Damaged content is never returned as good | 1 | 1 |  |
| LA05 | One decay event costs at most one change, and never stops Mount or another file | 4 | 4 |  |
| LA06 | Mount writes nothing, and a failed Mount leaves the volume object all zero | 2 | 2 |  |
| LA07 | Flash that does not answer is not blank | 2 | 2 |  |
| LA08 | A bad read loses nothing | 3 | 3 |  |
| LA09 | Format is all or nothing over a volume of this geometry | 3 | 3 |  |
| LA10 | Unchanged costs no program and no erase | 1 | 1 |  |
| LA11 | The promise | 4 | 4 |  |
| LA12 | Flash rules | 3 | 3 |  |
| LA13 | Verified | 3 | 3 |  |
| LA14 | No trap, hang or reset from LF02 to LF06 | 3 | 3 |  |
| LA15 | Compatibility | 1 | 1 |  |
| LA16 | Misuse traps through SSF_REQUIRE before any output or flash change (LF10) | 2 | 2 |  |
| LA17 | Threads | 2 | 0 | `ssffs_LA17_nolock`, `ssffs_LA17_stat` |
| LA18 | No heap, no static RAM, bounded stack | 2 | 0 | `ssffs_LA18_stack`, `ssffs_LA18_static` |
| LA19 | Cost | 2 | 2 |  |
| LA20 | File content reaches flash only as AES-256-SIV ciphertext, bound to the file's name and the sequence of its change | 1 | 1 |  |
| LA21 | Content counts only under its record's tag | 2 | 2 |  |
| LA22 | On AUTH_FAIL no unauthenticated plaintext is left in the caller's buffer | 1 | 1 |  |
| LA23 | A missing or wrong key, or a key for an unencrypted volume, gives KEY and writes nothing | 1 | 1 |  |
| LA24 | No key, derived key or decrypted data is left on the stack after any call | 3 | 1 | `ssffs_LA24_ctr`, `ssffs_LA24_wipe` |
| LA25 | No branch or early exit depends on key or content, and writing needs no random numbers | 1 | 0 | `ssffs_LA25_tag` |
| LR09 | Search | 1 | 1 |  |
| LR10 | Sequence | 1 | 1 |  |
| RA01 | Durable | 1 | 1 |  |
| RA02 | What a cut costs | 2 | 2 |  |
| RA03 | What decay costs | 2 | 2 |  |
| RA04 | Mount is reliable | 2 | 2 |  |
| RA05 | Order | 2 | 2 |  |
| RA06 | Damaged content is never returned as good | 5 | 4 | `ssffsr_RA06_read` |
| RA07 | Cursors never skip | 6 | 6 |  |
| RA08 | Flash that does not answer is not blank | 1 | 1 |  |
| RA09 | Format leaves nothing behind | 2 | 2 |  |
| RA10 | Unchanged costs nothing | 1 | 1 |  |
| RA11 | Space | 1 | 1 |  |
| RA12 | Flash rules | 2 | 2 |  |
| RA14 | Wear is even | 1 | 1 |  |
| RA15 | No trap, hang or reset from RF02 to RF06 | 3 | 3 |  |
| RA16 | Compatibility | 1 | 1 |  |
| RA17 | Misuse traps through SSF_REQUIRE before any output or flash change (RF10) | 3 | 3 |  |
| RA18 | Threads | 2 | 0 | `ssffsr_RA18_append`, `ssffsr_RA18_stat` |
| RA19 | No heap, no static RAM, bounded stack | 2 | 0 | `ssffsr_RA19_stack`, `ssffsr_RA19_static` |
| RA20 | Payloads, cursors included, reach flash only as AES-256-SIV ciphertext | 1 | 1 |  |
| RA21 | A record counts only with a good tag over its content, length, type, client and offset | 5 | 5 |  |
| RA22 | On AUTH_FAIL no unauthenticated plaintext is left in the caller's buffer | 1 | 1 |  |
| RA23 | A missing or wrong key, or a key for an unencrypted volume, gives KEY and writes nothing | 3 | 3 |  |
| RA24 | No key, derived key or decrypted data is left on the stack after any call | 4 | 1 | `ssffsr_RA24_ctr`, `ssffsr_RA24_tag`, `ssffsr_RA24_wipe` |
| RA25 | No branch or early exit depends on key or content, and writing needs no random numbers | 1 | 0 | `ssffsr_RA25_tag` |
| RR01 | Ring | 2 | 2 |  |
| RR02 | Sector | 1 | 1 |  |
| RR03 | Mount | 6 | 6 |  |
| RR04 | Walk | 4 | 4 |  |
| RR05 | Open or closed | 2 | 2 |  |
| RR06 | Opening a sector (Append or Service, when the record does not fit or the newest is closed) | 3 | 3 |  |
| RR07 | Writing a record | 1 | 1 |  |
| RR08 | Cursors | 6 | 6 |  |
| RR09 | Reads | 1 | 0 | `ssffsr_RA06_read` |
| RR10 | Readers | 6 | 6 |  |
| RR11 | Sequence | 2 | 2 |  |

## ssfnand

40 mutants, each named after the first entry of the NAND standard it breaks. The unit test catches
37, each in both builds, and `tools/fsrace` the 3 without the lock. The table is of first entries.
`unittest/_storage/ssfnand_upper_main.c`, ssffs and ssffsr on the layer (NA14), fails too with 15
of the 37.

| Entry | Promise | Mutants | Caught | Survive |
|---|---|---|---|---|
| NA01 | Durable | 7 | 7 |  |
| NA02 | What a cut costs | 2 | 2 |  |
| NA03 | What a failure costs | 3 | 3 |  |
| NA04 | Never wrong data as good | 6 | 6 |  |
| NA05 | What decay costs | 2 | 2 |  |
| NA06 | Writes come back | 2 | 2 |  |
| NA07 | Mount succeeds, and writes nothing | 1 | 1 |  |
| NA08 | An outage looks like an outage | 1 | 1 |  |
| NA09 | NAND rules | 6 | 6 |  |
| NA10 | Bad blocks are passed over | 2 | 2 |  |
| NA11 | Wear is spread | 1 | 1 |  |
| NA12 | Bounded work | 1 | 1 |  |
| NA13 | Misuse, crafted flash and threads | 6 | 3 | `ssfnand_NA13_lockerase`, `ssfnand_NA13_lockprogram`, `ssfnand_NA13_lockread` |

- `ssfnand_NA13_lock*`: a call without the lock. The unit test has one thread. `tools/fsrace` runs
  two partitions on two threads, and reports each of the three.
- NA12's other promises (no heap, no static RAM, stack) are about the build: `tools/fsresources`.
- NA14 has no mutant of its own: it holds if the entries above do, and its test is the upper
  modules' own on the layer.
- `tools/fsnandcheck/run.sh faults` checks that the exhaustive and the random searches of
  `tools/fsnandcheck` find 26 of the mutants too; `tools/fsfuzz` (nandfuzz) finds 20 in a short run.

## Why the survivors survive

A second guard: the code checks the same thing twice, and the mutant removes only the check that
no fault of the standard can reach.

- `ssffsr_RA06_read`: the payload of a record that did not read is not marked bad. The CRC of
  the record, and with a key its tag, is checked next, over what the read left in the buffer;
  a port that returns false has not delivered the stored bytes (RP02), so that check fails.

Caught by a tool:

- `ssffs_LA24_ctr`, `ssffsr_RA24_ctr`: the key schedule of a write left on the stack. Results
  are the same; `tools/deadstack` finds it after WriteFile and Append, on x86-64 and Cortex-M.
- `ssffs_LA24_wipe`, `ssffsr_RA24_wipe`: any call of ssffs, or Append, without the end-of-call stack wipe.
  `tools/deadstack` finds what the compiler spilled in many of its builds with the wipe on; the
  others spill nothing in that call.
- `ssffsr_RA24_tag`: the tag that Mount works out for a sector header, left on the stack. For a
  header changed without the key it is the tag that would make the header count.
  `tools/deadstack` mounts such a header and finds the tag in the builds that keep it in
  Mount's own frame.
- `ssffs_LA25_tag`, `ssffsr_RA25_tag`: memcmp in place of a constant-time compare (every tag
  and the key check value of ssffs; the tag of a sector header). Results are the same; the
  `tools/ctcheck` case that forges that data (fs-forged-dir; fsr-forged-header, fsr-forged-head) sees the trace
  change with the position of the first difference, on Cortex-M4 and M0+.
- `ssffs_LA17_nolock`, `ssffs_LA17_stat`, `ssffsr_RA18_stat`, `ssffsr_RA18_append`: a call without the lock. The unit
  tests' threads see no wrong result; `tools/fsrace`, built with ThreadSanitizer, reports the
  race at both program units.
- `ssffs_LA18_static`, `ssffs_LA18_stack`, `ssffsr_RA19_static`, `ssffsr_RA19_stack`: static RAM
  and a frame some KB larger change no result. These are promises about the build, not
  behaviour: `tools/fsresources` compiles each module for Cortex-M4 -Os at its doc's low and high
  configurations and fails on an allocator reference, a .data or .bss section, a VLA or alloca,
  recursion, or a peak stack above the doc's range.

## Entries with no mutant

- LA03 of ssffs (files are independent) has no mutant of its own: the mutants of LA05, LA08 and
  LA21 each lose or change a file that the change or the damage was not about, and the checks
  that catch them are LA03's. The rules LR01 to LR08 and LR11 to LR13 have none either: the LA
  mutants break them; and a limit (LN) is no promise. The same holds for the RR and RN entries of
  ssffsr that the table does not list.
- RA13 (ssffsr) is withdrawn: nothing is read back.
- A changed construction (another key derivation label, another input to a tag) changes every
  tag or ciphertext. The unit tests check the flash bytes against volumes made outside SSF
  (`unittest/_storage/fs_oracle.h` and `fsr_oracle.h`, from `unittest/tools/gen_fs_oracle.py`
  and `gen_fsr_oracle.py`), which then fail.

## The simulators

The tests of ssffs, ssffsr and ssfnand trust `_storage/ssffssim.c` and `_storage/ssfnandsim.c`, so
their own unit tests were checked the same way: every comparison, constant, flag and statement
changed, one at a time, the unit test run plain and with sanitizers, on 2026-12-27. No patch is
kept here.

| Simulator | Mutants | Do not compile | Survive |
|---|---|---|---|
| ssffssim | 984 | 67 | 47 |
| ssfnandsim | 627 | 49 | 9 |

Those of ssffssim that survive fall into these groups:

- Checks at the start of static functions (pointers, a length above 0, the kind of cut, an erase
  in progress): each caller has made the same check or cannot break it.
- The random mask is filled at most 16 bytes at a time, and no mask is longer: one pass does it.
- Values nothing reads before they are set again: the first mask, change and flip counts; the
  silent erase flag cleared when an erase ends, as each start sets it; the generator's context
  wiped just before it is zeroed or started again.
- The search for a bit that an op changes goes one byte further only where the op changes none.
- `offset <= size` for `<` in a call with a length above 0: the check of the length refuses it.
- The mark of a programmed unit cleared where it is clear already.
- The limits of a device of 4 GB, and of 512 MB for marginal bits: too large for a test.

Those of ssfnandsim:

- The same pass of the random mask, and the generator's context, as above.
- The bytes of the largest geometry overflow `size_t` only where that has 32 bits; the test expects
  the trap there and the exact size elsewhere.
- Of the pages of an erased block, only the first forgets that a read showed its errors: the erase
  has cleared the states of all.
- `>=` for `>` in the worst codeword's count: a tie.
- Page 0 of a block made factory bad is marked programmed: nothing can program or erase it after.
