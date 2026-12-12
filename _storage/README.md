# Storage

[SSF](../README.md)

Reliable non-volatile storage interfaces.

| Module | Description | Source Files | Documentation |
|--------|-------------|--------------|---------------|
| ssfcfg | Version-controlled configuration blocks in NV storage, one block per sector, CRC-protected, redundant writes suppressed | ssfcfg.c, ssfcfg.h | [ssfcfg.md](../docs/_storage/ssfcfg.md) |
| ssffs | Power-fail-safe file system for small configuration files on NOR flash: atomic replace, previous-version fallback, wear levelling, optional AES-SIV encryption | ssffs.c, ssffs.h | [ssffs.md](../docs/_storage/ssffs.md) |
| ssffsr | Power-fail-safe record log for event and data logging on NOR flash: atomic appends, a ring with even wear, persistent service cursors, optional AES-CTR / AES-CMAC encryption | ssffsr.c, ssffsr.h | [ssffsr.md](../docs/_storage/ssffsr.md) |
| ssfnand | NAND-to-NOR layer: runs ssffs and ssffsr unchanged on raw SLC NAND, with whole-page writes, power-cut safety, bad-block retirement, ECC scrubbing and wear spreading | ssfnand.c, ssfnand.h | [ssfnand.md](../docs/_storage/ssfnand.md) |
| ssffssim | Strict NOR flash simulator with power-cut and fault injection, for host builds and tests of ssffs and ssffsr | ssffssim.c, ssffssim.h | [ssffssim.md](../docs/_storage/ssffssim.md) |
| ssfnandsim | Strict SLC NAND flash simulator with ECC, power-cut, fault and bad-block injection, for host builds and tests of the NAND-to-NOR layer | ssfnandsim.c, ssfnandsim.h, ssfnand.h | [ssfnandsim.md](../docs/_storage/ssfnandsim.md) |
