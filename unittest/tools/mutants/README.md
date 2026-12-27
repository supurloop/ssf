# ssffs, ssffsr and ssfnand mutants

Each patch here breaks one promise of the spec (`wip/fs_fsr_assurance_spec.txt`, entry T05) in a
copy of `_storage/ssffs.c` or `_storage/ssffsr.c`. The module's own unit test is the judge: a
mutant is caught when the test fails or runs past the time limit in any of the module's builds.
This shows that each promise is checked by a test, not only stated. The modules themselves
never change. A few promises are checked by a tool instead (`tools/deadstack`,
`tools/ctcheck`, `tools/fsrace`, `tools/fsresources`); their mutants survive the unit tests
and are caught by the tool.

The `ssfnand_*` patches do the same for `_storage/ssfnand.c`. Their promises are those of the
NAND plan (`wip/nand_layer_plan.txt`); see [ssfnand](#ssfnand) below.

The hostile-image controls in `unittest/tools/fuzz/controls` do the same for the fuzzers (C03,
C04).

## Running

```sh
unittest/tools/mutants/run.sh                 # all 364, about 4 minutes on 24 CPUs
unittest/tools/mutants/run.sh 'ssffsr_LR14'   # those whose name matches a regex
```

`JOBS` sets the parallel runs (default: the CPU count), `LIMIT` the seconds per run (default
120). Needs gcc and git; `git apply` applies the patches and no repository is needed for that.
The script first checks that the unmodified modules pass in every build. It then prints one
line per mutant and exits 1 if any result differs from what its patch says.

`TRACE=<file>` also records which unit test catches each mutant (the case under
`SSFFSUnitTest()`, `SSFFSRUnitTest()` or `SSFNANDUnitTest()`, found with gdb), and
`trace.py <file>` turns that into the traceability table `wip/fs_t01_trace.txt` (spec T01),
without the ssfnand mutants:

```sh
TRACE=/tmp/trace.txt unittest/tools/mutants/run.sh
unittest/tools/mutants/trace.py /tmp/trace.txt
```

Builds: each module at program unit 1 with its default geometry, at program unit 16
(ssffsr: 4 KB sectors), and with 512-byte sectors; ssffsr also with 1-byte records. The ssffs
unit test is written for 4 KB sectors and skips most cases at 512 bytes. Today, the first two
builds catch every mutant that is caught but `ssffsr_LR07_short`, which needs 1-byte records.
ssfnand is built with its default options, with no spare and no pre-erased block, and with the
largest blocks and pages; each build catches every ssfnand mutant that is caught.

## A patch

```
Control: A failed write gives its sequence number back, so the next write reuses it.
Entry: AR03
Caught-by: unit

--- a/_storage/ssffs.c
+++ b/_storage/ssffs.c
...
```

`Entry` names the spec entries the mutant breaks (for ssfnand, entries of the NAND plan).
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

314 mutants of ssffs and ssffsr cover 74 of the 76 entries. The unit tests catch 287; the
tools catch 18 more. The last column names the mutants that survive the unit tests; the
sections after the table say why.

| Entry | Promise | Mutants | Caught | Survive |
|---|---|---|---|---|
| C01 | Outcome contract | 8 | 8 |  |
| C02 | Misuse traps | 12 | 12 |  |
| C03 | No trap, hang or reset from damage | 2 | 2 |  |
| C04 | Memory safety against any flash contents | 7 | 5 | `ssffs_C04_rd`, `ssffsr_C04_fit` |
| C05 | Mount writes nothing | 2 | 2 |  |
| C06 | Failed Mount is clean | 2 | 2 |  |
| C07 | Unmount writes nothing and is optional | 2 | 2 |  |
| C08 | Flash rules | 7 | 7 |  |
| C09 | Verified writes | 4 | 4 |  |
| C10 | Damage does not stop the volume | 11 | 10 | `ssffs_C10_held` |
| C11 | Build and volume compatibility | 6 | 6 |  |
| C12 | Thread safety | 5 | 3 | `ssffs_C12_size`, `ssffsr_C12_stat` |
| C13 | No heap, bounded RAM | 5 | 0 | `ssffs_C13_heap`, `ssffs_C13_static`, `ssffs_C13_stack`, `ssffsr_C13_vla`, `ssffsr_C13_rec` |
| C14 | No busy loop | 2 | 2 |  |
| C15 | Volumes are independent | 3 | 3 |  |
| AR01 | Durability | 3 | 3 |  |
| AR02 | Atomic replace | 2 | 2 |  |
| AR03 | A failed change is not made | 2 | 2 |  |
| AR04 | Isolation between files | 1 | 1 |  |
| AR05 | Marginal records never win | 21 | 20 | `ssffs_AR05_AR11_noretired` |
| AR06 | Damaged content is detected | 2 | 1 | `ssffs_AR06` |
| AR07 | Fallback to the previous version | 5 | 5 |  |
| AR08 | One decay event damages at most one file | 11 | 11 |  |
| AR09 | The volume stays mountable | 2 | 2 |  |
| AR10 | Reclaim loses nothing | 7 | 7 |  |
| AR11 | Deletion lasts | 16 | 15 | `ssffs_AR05_AR11_noretired` |
| AR12 | Format is all or nothing | 4 | 4 |  |
| AR13 | Too large, too many, too full are refused whole | 2 | 2 |  |
| AR14 | Space promises hold | 7 | 7 |  |
| AR15 | Unchanged write costs nothing | 2 | 2 |  |
| AR16 | Listing is stable | 1 | 1 |  |
| AR17 | Worn sectors are fenced off and reported | 2 | 2 |  |
| AR18 | Counter exhaustion is safe | 2 | 2 |  |
| AR19 | A transient bad read does not become a loss | 9 | 8 | `ssffs_AR19_twice` |
| AR20 | Flash that does not answer is not a blank volume | 10 | 10 |  |
| AS01 | Content confidentiality | 1 | 1 |  |
| AS02 | Content authenticity, bound to the name | 1 | 1 |  |
| AS03 | Authentication failure is closed | 1 | 1 |  |
| AS04 | Key check | 1 | 1 |  |
| AS05 | Volumes have their own keys | 1 | 1 |  |
| AS06 | Keys leave RAM | 3 | 1 | `ssffs_AS06_src`, `ssffs_AS06_wipe` |
| AS07 | No randomness needed to write | 1 | 1 |  |
| AS08 | No timing leak of secrets through branches | 2 | 0 | `ssffs_AS08_ct`, `ssffs_AS08_tag` |
| AS09 | Standard constructions | 0 | 0 | No mutant: see below |
| AS10 | Records and headers are authentic | 19 | 18 | `ssffs_AS10_k_live_unchecked` |
| LR01 | Durability | 5 | 5 |  |
| LR02 | Atomic append | 6 | 6 |  |
| LR03 | Records read back exactly, in order | 9 | 9 |  |
| LR04 | Failed append | 1 | 1 |  |
| LR05 | Offsets only increase | 3 | 3 |  |
| LR06 | Bounded, oldest-first loss in the ring | 6 | 6 |  |
| LR07 | At-least-once service | 3 | 3 |  |
| LR08 | A cursor is always a record boundary | 2 | 2 |  |
| LR09 | Damaged data is detected | 2 | 2 |  |
| LR10 | Decay has a bounded reach | 2 | 2 |  |
| LR11 | Format is all or nothing | 3 | 3 |  |
| LR12 | Reset is all or nothing | 3 | 3 |  |
| LR13 | Flash that does not answer is not a blank volume | 7 | 6 | `ssffsr_LR13_noreread` |
| LR14 | One bad read is not a loss | 16 | 15 | `ssffsr_LR14_failflag` |
| LR15 | A lasting bad unit or sector never stops the log | 12 | 12 |  |
| LR16 | The spare is known blank before use | 2 | 2 |  |
| LR17 | Even wear | 2 | 2 |  |
| LR18 | Bounded work per call | 1 | 1 |  |
| LR19 | Newest record | 5 | 5 |  |
| LR20 | Service records do not hide data | 1 | 1 |  |
| LR21 | Counter exhaustion is safe | 2 | 2 |  |
| LS01 | Record confidentiality | 1 | 1 |  |
| LS02 | Record authenticity, bound to its place | 3 | 3 |  |
| LS03 | Headers, window and cursors are authentic | 3 | 3 |  |
| LS04 | Authentication failure is closed | 1 | 1 |  |
| LS05 | The keystream never repeats | 2 | 2 |  |
| LS06 | Key check | 1 | 1 |  |
| LS07 | Separate keys | 2 | 2 |  |
| LS08 | Keys leave RAM | 4 | 1 | `ssffsr_LS08_ctr`, `ssffsr_LS08_fmt`, `ssffsr_LS08_wipe` |
| LS09 | No timing leak of secrets through branches | 4 | 0 | `ssffsr_LS09_ct`, `ssffsr_LS09_hdr`, `ssffsr_LS09_head`, `ssffsr_LS09_rec` |
| LS10 | Standard constructions | 0 | 0 | No mutant: see below |

## ssfnand

50 mutants, each named after the first entry it breaks: `U` (what an upper volume needs), `DR`
and `ND` entries of the NAND plan. The unit tests catch 45 and `tools/fsrace` the 5 without the
lock. The table is of first entries.

| Entry | Promise | Mutants | Caught | Survive |
|---|---|---|---|---|
| U5 | Read, program and erase tell a failure of the device | 6 | 6 |  |
| U8 | Geometry and partition limits | 4 | 4 |  |
| DR04 | Page headers, whatever they hold | 7 | 7 |  |
| ND04 | A torn or marginal page is rewritten before it is relied on | 2 | 2 |  |
| ND06 | A record counts only when it is whole | 3 | 3 |  |
| ND07 | Two header copies; a page with neither is known lost | 2 | 2 |  |
| ND08 | Programs are read back; a copy that reads serves | 2 | 2 |  |
| ND10 | The reserve Format checks | 2 | 2 |  |
| ND13 | One lock for each instance | 5 | 0 | `ssfnand_ND13_erase`, `ssfnand_ND13_program`, `ssfnand_ND13_read`, `ssfnand_ND13_remount`, `ssfnand_ND13_task` |
| ND14 | Format leaves no mounted state | 1 | 1 |  |
| ND15 | Even wear | 3 | 3 |  |
| ND16 | Failed blocks are remembered | 1 | 1 |  |
| ND17 | Bytes that do not read stay unreadable | 3 | 3 |  |
| ND19 | A log page no mount saw | 1 | 1 |  |
| ND20 | A commit no mount saw | 2 | 2 |  |
| ND21 | The last page is settled once | 1 | 1 |  |
| ND22 | What a mount saw | 1 | 1 |  |
| ND23 | A rewrite still due | 1 | 1 |  |
| ND24 | Which kept block goes first | 1 | 1 |  |
| ND25 | One scrub in a patrol round | 1 | 1 |  |
| ND26 | A bad mark that did not read | 1 | 1 |  |

- `ssfnand_ND13_*`: a call without the lock. The unit test has one thread. `tools/fsrace` runs two
  partitions on two threads with the task on a third, and reports each of the five.

Changing every comparison, constant, flag and statement of `ssfnand.c`, one at a time, gave 1432
mutants. 73 of them survive the unit test in six builds (three with sanitizers). None is kept
here. They fall into these groups:

- Ties and first or last steps that change nothing: `<` for `<=` between equal counts or
  sequences, a loop that also visits the commit page or the page after the last (their record
  length is 0), a fourth rewrite pass (nothing is left for it).
- Values set twice, or that nothing reads: buffers and headers cleared before every field used
  is written, the unused rest of a commit page, a free block's state of 0, a first generation
  of 0 in place of 1, the last generation not used.
- Second guards. A program forgets the cached page, but an erase already did, and a page is
  programmed once after it. A pending record is dropped at a page with no header; it could not
  go on past that page anyway. The offset and length of an indexed page are checked again when
  it is read; they differ only if the device changed while mounted.
- `pages >= pagesPerBlock` in a program to a sector with no block: a sector's image fits in all
  but two pages, and one program is at most a sector, so it is never true.
- Port results outside the interface: an ECC result past the enumeration, and a retry that does
  not set the ECC result. The simulator returns neither.
- The partition size of 2^32 - 1 bytes exactly, and a spare size of 0, are refused by another
  check or cannot be built on the host.
- A sector with no block, or whose commit decayed, marked for a rewrite: it is rewritten as it
  reads, erased or unreadable, at the cost of one block.
- The mutex created and destroyed: on the host a zeroed mutex works, and destroying it frees
  nothing.
- Variables read before they are set (the header of a cached page whose payload is bad, the
  patrol's old flags, a retired block's number): the stack still holds the right value. The
  compiler warns of the last two.

## Why the survivors survive

Second guards: the code checks the same thing twice, and the mutant removes only the check
that a fault in the spec cannot reach.

- `ssffs_C04_rd`: ReadFile's check that an extent ends within the file length. Mount built the
  length from the same slots. A slot read again has to pass its CRC and match name, sequence,
  index and count. To give a different length it would have to change, with a good CRC, while
  the volume is mounted. F09 writes the flash only while the device is off.
- `ssffsr_C04_fit`: the reader's check that a record fits in its sector. Within a sector, the
  offset and the position move together, so the window-bound check just before it gives the
  same answer. They can differ only if a header changed since Mount, which is again outside F09.
- `ssffs_AR06`: ReadFile without the file CRC. Every extent is still checked against its own
  CRC on every read, and Mount accepted the version only with its file CRC good. The file CRC
  fails at read time only for an extent that passes its own CRC with other bytes: a CRC-32
  escape, or the flash changed while mounted.
- `ssffs_AR19_twice`: Mount checks a whole version once, not twice. Each slot and data read
  inside the check is already made again when it fails (three mutants caught), so one wrong
  read cannot fail the check.
- `ssffs_C10_held`: a suspect's entry is taken without the check that a sector waiting for its
  erase, or excluded, still holds the name (FS-45). Since A4-01 the records of the name are
  voided before the entry goes: that voids one in a sector waiting for its erase, and refuses
  while any sector is excluded, so the entry is not given away in either case.
- `ssffs_AR05_AR11_noretired`: voiding skips sectors already marked obsolete. That can bring a
  removed file back only after two marginal cuts (FS-32).
- `ssffs_AS10_k_live_unchecked`: relocation reads a live slot again without its tag. The slot
  passed its tag at Mount. Under F09 it can change after that only by decay, and decay that
  keeps the CRC good but breaks the tag has odds of about 1 in 2^32 (audit AS10, N13).
- `ssffsr_LR13_noreread`: Mount does not repeat a failed read once the flash answers.
  `_SSFFSRReadAgain`, the older retry, repeats it, and its mutant `ssffsr_LR14_again` is
  caught (FS-34).
- `ssffsr_LR14_failflag`: one failed sector-header read counts as both reads failing. Only
  Format uses that flag, and only to give DEVICE when every sector fails. So the mutant can
  turn OK into DEVICE, a refusal that writes nothing, and only if every sector's header read
  fails once. The simulator arms one read fault at a time.

Caught by a tool:

- `ssffs_AS06_src`, `ssffsr_LS08_fmt`, `ssffsr_LS08_ctr`: key material left on the stack.
  Results are the same; `tools/deadstack` finds it after WriteFile, Format and ReadRecord in
  each of its 100 builds with the end-of-call stack wipe off, on x86-64 and Cortex-M.
- `ssffs_AS06_wipe`, `ssffsr_LS08_wipe`: ReadFile or Append without the end-of-call stack wipe
  (FS-38). `tools/deadstack` finds what the compiler spilled in 58 and 56 of its 100 builds with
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
- `ssffs_C13_heap`, `ssffs_C13_static`, `ssffs_C13_stack`, `ssffsr_C13_vla`, `ssffsr_C13_rec`:
  heap, static RAM, a frame 256 bytes larger, a VLA and recursion change no result. C13 is a
  promise about the build, not behaviour: `tools/fsresources` compiles each module for
  Cortex-M4 -Os at its doc's low and high configurations and fails on an allocator reference,
  a .data or .bss section, a VLA or alloca, recursion, or a peak stack above the doc's range
  (the heap one only with encryption, where the buffer's wipe keeps the allocation).

## Entries with no mutant

- AS09 (standard constructions, ssffs): a changed construction changes every tag and
  ciphertext. The unit test pins an image made outside SSF, which then fails, as it does for
  the key-derivation mutants (`ssffs_AS01_kcv`, `ssffs_AS10_6_siv_key`).
- LS10 (standard constructions, ssffsr): a changed construction changes every tag or
  ciphertext. The unit test checks keys, header tags and records against vectors made outside
  SSF (`unittest/_storage/fsr_oracle.h`, from `unittest/tools/gen_fsr_oracle.py`), which then
  fail, as they do for `ssffsr_LS02_non` and `ssffsr_LS07_hdr`.
