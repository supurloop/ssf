# Storage

[SSF](../README.md)

Reliable non-volatile storage interfaces.

| Module | Description | Source Files | Documentation |
|--------|-------------|--------------|---------------|
| ssfcfg | Version-controlled configuration blocks in NV storage, one block per sector, CRC-protected, redundant writes suppressed | ssfcfg.c, ssfcfg.h | [ssfcfg.md](ssfcfg.md) |
| ssffs | Power-fail-safe file system for small configuration files on NOR flash: atomic replace, previous-version fallback, wear levelling, optional AES-SIV encryption | ssffs.c, ssffs.h | [ssffs.md](ssffs.md) |
| ssffssim | Strict NOR flash simulator with power-cut and fault injection, for host builds and tests of ssffs | ssffssim.c, ssffssim.h | [ssffssim.md](ssffssim.md) |
