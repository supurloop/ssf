# ssffs, ssffsr and ssfnand mutants

Each patch here breaks one promise of the spec (`wip/fs_fsr_assurance_spec.txt`, entry T05) in a
copy of `_storage/ssffs.c` or `_storage/ssffsr.c`. The module's own unit test is the judge: a
mutant is caught when the test fails or runs past the time limit in any of the module's builds.
This shows that each promise is checked by a test, not only stated. The modules themselves
never change. A few promises are checked by a tool instead (`tools/deadstack`,
`tools/ctcheck`, `tools/fsrace`, `tools/fsresources`); their mutants survive the unit tests
and are caught by the tool.

The `ssfnand_*` patches do the same for `_storage/ssfnand.c`. Their promises are those of the
NAND standard (`wip/fs_nand_assurance_spec.txt`); see [ssfnand](#ssfnand) below.

The hostile-image controls in `unittest/tools/fuzz/controls` do the same for the fuzzers (C03,
C04).

## Running

```sh
unittest/tools/mutants/run.sh                 # all 560, about 10 minutes on 24 CPUs
unittest/tools/mutants/run.sh 'ssffsr_LR14'   # those whose name matches a regex
```

`JOBS` sets the parallel builds and runs (default: the CPU count), `TMPDIR` where they are kept
(hundreds of MB: a disk, if `/tmp` is RAM and small), `LIMIT` the seconds per run (default
120). Needs gcc and git; `git apply` applies the patches and no repository is needed for that.
The script first checks that the unmodified modules pass in every build. It then prints one
line per mutant and exits 1 if any result differs from what its patch says.

`TRACE=<file>` also records which unit test catches each mutant (the case under
`SSFFSUnitTest()`, `SSFFSRUnitTest()` or `SSFNANDUnitTest()`, found with gdb), and
`trace.py <file>` turns that into the traceability table `wip/fs_t01_trace.txt` (spec T01),
without the ssfnand mutants:

```sh
TRACE=/var/tmp/trace.txt unittest/tools/mutants/run.sh
unittest/tools/mutants/trace.py /var/tmp/trace.txt
```

Builds: each module at program unit 1 with its default geometry, at program unit 16
(ssffsr: 4 KB sectors), and with 512-byte sectors; ssffsr also with 1-byte records. The ssffs
unit test runs the cases whose sizes follow the sector size at 512 bytes, about half of them; the
others need 4 KB sectors. Today, the first two
builds catch every mutant that is caught but `ssffsr_LR07_short`, which needs 1-byte records.
ssfnand is built with its default options, with no spare and no pre-erased block, and with the
largest blocks and pages; each build catches every ssfnand mutant that is caught, but for
five in the one with no spare and no pre-erased block ([ssfnand](#ssfnand)).

## A patch

```
Control: A failed write gives its sequence number back, so the next write reuses it.
Entry: AR03
Caught-by: unit

--- a/_storage/ssffs.c
+++ b/_storage/ssffs.c
...
```

`Entry` names every spec entry the mutant breaks (for ssfnand, entries of the NAND standard); the file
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

473 mutants of ssffs and ssffsr cover 74 of the 76 entries. The unit tests catch 448; the
tools catch 20 more. The last column names the mutants that survive the unit tests; the
sections after the table say why.

| Entry | Promise | Mutants | Caught | Survive |
|---|---|---|---|---|
| C01 | Outcome contract | 13 | 13 |  |
| C02 | Misuse traps | 12 | 12 |  |
| C03 | No trap, hang or reset from damage | 4 | 4 |  |
| C04 | Memory safety against any flash contents | 18 | 17 | `ssffsr_C04_fit` |
| C05 | Mount writes nothing | 2 | 2 |  |
| C06 | Failed Mount is clean | 2 | 2 |  |
| C07 | Unmount writes nothing and is optional | 2 | 2 |  |
| C08 | Flash rules | 16 | 16 |  |
| C09 | Verified writes | 6 | 6 |  |
| C10 | Damage does not stop the volume | 13 | 12 | `ssffs_C10_held` |
| C11 | Build and volume compatibility | 6 | 6 |  |
| C12 | Thread safety | 5 | 3 | `ssffs_C12_size`, `ssffsr_C12_stat` |
| C13 | No heap, bounded RAM | 6 | 0 | `ssffs_C13_heap`, `ssffs_C13_ssfheap`, `ssffs_C13_static`, `ssffs_C13_stack`, `ssffsr_C13_vla`, `ssffsr_C13_rec` |
| C14 | No busy loop | 3 | 3 |  |
| C15 | Volumes are independent | 4 | 3 | `ssffs_C15_shared` |
| AR01 | Durability | 8 | 8 |  |
| AR02 | Atomic replace | 2 | 2 |  |
| AR03 | A failed change is not made | 6 | 6 |  |
| AR04 | Isolation between files | 2 | 2 |  |
| AR05 | Marginal records never win | 30 | 29 | `ssffs_AR05_AR11_noretired` |
| AR06 | Damaged content is detected | 10 | 10 |  |
| AR07 | Fallback to the previous version | 7 | 7 |  |
| AR08 | One decay event damages at most one file | 11 | 11 |  |
| AR09 | The volume stays mountable | 2 | 2 |  |
| AR10 | Reclaim loses nothing | 10 | 10 |  |
| AR11 | Deletion lasts | 29 | 28 | `ssffs_AR05_AR11_noretired` |
| AR12 | Format is all or nothing | 16 | 16 |  |
| AR13 | Too large, too many, too full are refused whole | 2 | 2 |  |
| AR14 | Space promises hold | 12 | 12 |  |
| AR15 | Unchanged write costs nothing | 4 | 4 |  |
| AR16 | Listing is stable | 1 | 1 |  |
| AR17 | Worn sectors are fenced off and reported | 21 | 21 |  |
| AR18 | Counter exhaustion is safe | 3 | 3 |  |
| AR19 | A transient bad read does not become a loss | 11 | 11 |  |
| AR20 | Flash that does not answer is not a blank volume | 14 | 14 |  |
| AS01 | Content confidentiality | 1 | 1 |  |
| AS02 | Content authenticity, bound to the name | 1 | 1 |  |
| AS03 | Authentication failure is closed | 2 | 2 |  |
| AS04 | Key check | 1 | 1 |  |
| AS05 | Volumes have their own keys | 1 | 1 |  |
| AS06 | Keys leave RAM | 3 | 1 | `ssffs_AS06_src`, `ssffs_AS06_wipe` |
| AS07 | No randomness needed to write | 1 | 1 |  |
| AS08 | No timing leak of secrets through branches | 2 | 0 | `ssffs_AS08_ct`, `ssffs_AS08_tag` |
| AS09 | Standard constructions | 0 | 0 | No mutant: see below |
| AS10 | Records and headers are authentic | 20 | 19 | `ssffs_AS10_k_live_unchecked` |
| LR01 | Durability | 17 | 17 |  |
| LR02 | Atomic append | 6 | 6 |  |
| LR03 | Records read back exactly, in order | 12 | 12 |  |
| LR04 | Failed append | 4 | 4 |  |
| LR05 | Offsets only increase | 4 | 4 |  |
| LR06 | Bounded, oldest-first loss in the ring | 6 | 6 |  |
| LR07 | At-least-once service | 5 | 5 |  |
| LR08 | A cursor is always a record boundary | 3 | 3 |  |
| LR09 | Damaged data is detected | 3 | 3 |  |
| LR10 | Decay has a bounded reach | 2 | 2 |  |
| LR11 | Format is all or nothing | 10 | 10 |  |
| LR12 | Reset is all or nothing | 3 | 3 |  |
| LR13 | Flash that does not answer is not a blank volume | 11 | 10 | `ssffsr_LR13_noreread` |
| LR14 | One bad read is not a loss | 20 | 20 |  |
| LR15 | A lasting bad unit or sector never stops the log | 27 | 27 |  |
| LR16 | The spare is known blank before use | 3 | 3 |  |
| LR17 | Even wear | 2 | 2 |  |
| LR18 | Bounded work per call | 2 | 2 |  |
| LR19 | Newest record | 5 | 5 |  |
| LR20 | Service records do not hide data | 2 | 2 |  |
| LR21 | Counter exhaustion is safe | 3 | 3 |  |
| LS01 | Record confidentiality | 1 | 1 |  |
| LS02 | Record authenticity, bound to its place | 3 | 3 |  |
| LS03 | Headers, window and cursors are authentic | 4 | 4 |  |
| LS04 | Authentication failure is closed | 2 | 2 |  |
| LS05 | The keystream never repeats | 2 | 2 |  |
| LS06 | Key check | 1 | 1 |  |
| LS07 | Separate keys | 2 | 2 |  |
| LS08 | Keys leave RAM | 5 | 2 | `ssffsr_LS08_ctr`, `ssffsr_LS08_fmt`, `ssffsr_LS08_wipe` |
| LS09 | No timing leak of secrets through branches | 4 | 0 | `ssffsr_LS09_ct`, `ssffsr_LS09_hdr`, `ssffsr_LS09_head`, `ssffsr_LS09_rec` |
| LS10 | Standard constructions | 0 | 0 | No mutant: see below |

## ssfnand

87 mutants, each named after the first entry of the NAND standard it breaks. The unit tests catch
82, each in every build but `ssfnand_NA12_aheadused`, `ssfnand_NA12_aheaddecay`, `ssfnand_NA15_ties`
and `ssfnand_NA07_aheadoutage`, which need a pre-erased block, and `ssfnand_NA14_erasecache`, which
the build with no spare block misses, and `tools/fsrace` the 5 without the lock. The table is of first entries.
Every NA entry has one. For NA17 `unittest/_storage/ssfnand_upper_main.c`, ssffs and ssffsr on the
layer, fails too with `ssfnand_NA17_append`, and with 26 of the 79 others
without `lock` in the name that there were on 2026-12-28.

| Entry | Promise | Mutants | Caught | Survive |
|---|---|---|---|---|
| NA01 | Durability | 17 | 17 |  |
| NA02 | A cut op is done or not done | 1 | 1 |  |
| NA03 | A cut op is settled before anything is built on it | 7 | 7 |  |
| NA04 | A failed call changes nothing | 2 | 2 |  |
| NA05 | No wrong data as success | 3 | 3 |  |
| NA06 | Programmed data does not turn into erased | 4 | 4 |  |
| NA07 | Writes come back | 7 | 7 |  |
| NA08 | A new mount is asked for only when it helps | 1 | 1 |  |
| NA09 | Mount succeeds | 2 | 2 |  |
| NA10 | An outage looks like an outage | 3 | 3 |  |
| NA11 | Damage stays where it is | 1 | 1 |  |
| NA12 | NAND rules | 5 | 5 |  |
| NA13 | Reads write nothing | 2 | 2 |  |
| NA14 | Verify, retire, scrub | 16 | 16 |  |
| NA15 | Bounded work and even wear | 5 | 5 |  |
| NA16 | Misuse, crafted flash and threads | 8 | 3 | `ssfnand_NA16_lockerase`, `ssfnand_NA16_lockprogram`, `ssfnand_NA16_lockread`, `ssfnand_NA16_lockremount`, `ssfnand_NA16_locktask` |
| NA17 | The upper volumes keep their promises | 1 | 1 |  |
| NP13 | Spare blocks: what Format checks | 2 | 2 |  |

- `ssfnand_NA16_lock*`: a call without the lock. The unit test has one thread. `tools/fsrace` runs
  two partitions on two threads with the task on a third, and reports each of the five.
- `tools/fsnandcheck/run.sh faults` checks that the exhaustive and the random searches of
  `tools/fsnandcheck` find 25 of the mutants too, among them
  the faults C3-01 to C3-05, C3-09 and C3-20 of `wip/fs_audit_3.txt` put back.

Changing every comparison, constant, flag and statement of `ssfnand.c`, one at a time, gave 1251
changes, before the fixes of 2026-12-28. The unit test at its default options catches 1119, 9 do not build and 2 give the same
code. 121 survive. None is kept here. They fall into these groups:

- Ties, and first or last steps that change nothing: `<` for `<=` between equal counts, epochs or
  sequences; a loop that also visits one block or sector past the last, whose state is 0; the
  patrol's count of tries.
- Values set twice, or that nothing reads: buffers and headers cleared before every field used
  is written, the unused rest of a page, a change's page count and flags when it has no block.
- Second guards. A page's kind, epoch and commit are checked where only its place in the block can
  give another. A block's cached page is forgotten before a program, though the erase before it
  did so. `SSF_ERROR()` after a search that always finds.
- `pages < pagesPerBlock` in a program to a sector with no block: a sector's image fits in all but
  one page, and one program is at most a sector, so it is always true.
- Port results outside the interface: an ECC result past the enumeration, and a retry that does
  not set the ECC result. The simulator returns neither.
- A margin. The rules below have an argument, but no search of `tools/fsnandcheck` found a history
  that needs them: the epoch and commit stamped on data (one more or less), the floor raised when a
  session's map is written (the next mount does it too), the block of a map that an outage stopped
  held, a failed block that a visible map names not marked held in place of failed, and the
  session no longer settled after a log page failed. All five concern a page that no mount saw; a
  map of which only one copy is there never counts.
- Work done twice: a second map or a second move after a first that already did the scrub.

## Why the survivors survive

Second guards: the code checks the same thing twice, and the mutant removes only the check
that a fault in the spec cannot reach.

- `ssffsr_C04_fit`: the reader's check that a record fits in its sector. Within a sector, the
  offset and the position move together, so the window-bound check just before it gives the
  same answer. They can differ only if a header changed since Mount, which F09 rules out: it
  writes the flash only while the device is off.
- `ssffs_C10_held`: a suspect's entry is taken without the check that a sector waiting for its
  erase, or excluded, still holds the name (FS-45). Since A4-01 the records of the name are
  voided before the entry goes: that voids one in a sector waiting for its erase, and refuses
  while an excluded sector may hold one, so the entry is not given away in either case.
- `ssffs_AR05_AR11_noretired`: voiding skips sectors already marked obsolete. That can bring a
  removed file back only after two marginal cuts (FS-32).
- `ssffs_AS10_k_live_unchecked`: relocation reads a live slot again without its tag. The slot
  passed its tag at Mount. Under F09 it can change after that only by decay, and decay that
  keeps the CRC good but breaks the tag has odds of about 1 in 2^32 (audit AS10, N13).
- `ssffsr_LR13_noreread`: Mount does not repeat a failed read once the flash answers.
  `_SSFFSRReadAgain`, the older retry, repeats it, and its mutant `ssffsr_LR14_again` is
  caught (FS-34).

Caught by a tool:

- `ssffs_AS06_src`, `ssffsr_LS08_fmt`, `ssffsr_LS08_ctr`: key material left on the stack.
  Results are the same; `tools/deadstack` finds it after WriteFile, Format and ReadRecord in
  each of its 100 builds with the end-of-call stack wipe off, on x86-64 and Cortex-M.
- `ssffs_AS06_wipe`, `ssffsr_LS08_wipe`: ReadFile or Append without the end-of-call stack wipe
  (FS-38). `tools/deadstack` finds what the compiler spilled in 58 and 68 of its 100 builds with
  the wipe on; the others spill nothing in that call.
- `ssffs_AS08_ct`, `ssffs_AS08_tag`, `ssffsr_LS09_ct`, `ssffsr_LS09_hdr`, `ssffsr_LS09_head`,
  `ssffsr_LS09_rec`: memcmp in place of a constant-time compare (stored content; header and
  slot tags; ReadRecord's tag; sector headers after Mount and at Mount; records at Mount).
  Results are the same; the `tools/ctcheck` case that forges that data (fs-rewrite,
  fs-forged-slot and fs-forged-header, fsr-forged, fsr-forged-header, fsr-forged-head,
  fsr-forged-mount) sees the trace change with the position of the first difference, on
  Cortex-M4 and M0+ at -Os and -O2.
- `ssffs_C12_size`, `ssffsr_C12_stat`: a read-only call without the lock. The unit tests'
  threads see no wrong result; `tools/fsrace`, built with ThreadSanitizer, reports the race
  between its watcher thread (read-only calls only) and the writers, at both program units.
- `ssffs_C15_shared`: a static that every volume counts in, outside the lock. No result changes;
  `tools/fsrace`, whose volumes run on their own threads, reports the race at both program units.
- `ssffs_C13_heap`, `ssffs_C13_ssfheap`, `ssffs_C13_static`, `ssffs_C13_stack`, `ssffsr_C13_vla`,
  `ssffsr_C13_rec`: heap, the heap of `ssfheap`, static RAM, a frame 256 bytes larger, a VLA and
  recursion change no result. C13 is a promise about the build, not behaviour: `tools/fsresources` compiles each module for
  Cortex-M4 -Os at its doc's low and high configurations and fails on an allocator reference,
  a .data or .bss section, a VLA or alloca, recursion, or a peak stack above the doc's range
  (the heap one only with encryption, where the buffer's wipe keeps the allocation).

One check has no mutant because no caller can reach it: `_SSFFSReclaimPlan` gives false when no
step can take the sector's live records. The space step and the release step both take a victim
only after the same `_SSFFSStepPlan` has found a plan for it, and nothing changes the sectors in
between. It stays, so that a new caller gets an outcome and not a wrong plan.

## Entries with no mutant

- AS09 (standard constructions, ssffs): a changed construction changes every tag and
  ciphertext. The unit test pins an image made outside SSF, which then fails, as it does for
  the key-derivation mutants (`ssffs_AS01_kcv`, `ssffs_AS10_6_siv_key`).
- LS10 (standard constructions, ssffsr): a changed construction changes every tag or
  ciphertext. The unit test checks keys, header tags and records against vectors made outside
  SSF (`unittest/_storage/fsr_oracle.h`, from `unittest/tools/gen_fsr_oracle.py`), which then
  fail, as they do for `ssffsr_LS02_non` and `ssffsr_LS07_hdr`.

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
