# ssfcrc16 — 16-bit XMODEM/CCITT-16 CRC

[SSF](../../README.md) | [EDC](../../_edc/README.md)

16-bit CRC, polynomial `0x1021`, initial value `0x0000`, not reflected, no final XOR (XMODEM /
CCITT-16; `"123456789"` gives `0x31C3`). Not the FCS-16 of RFC 1662. Table-driven; chunks can be
accumulated.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfcrc16.h -->

<a id="dependencies"></a>

## [↑](#ssfcrc16--16-bit-xmodemccitt-16-crc) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfcrc16--16-bit-xmodemccitt-16-crc) Notes

- Start with [`SSF_CRC16_INITIAL`](#ssf-crc16-initial); pass each return value to the next
  chunk. The result equals one call over the concatenated data.
- Often used after [Reed-Solomon ECC](../../_ecc/README.md) to confirm the correction. For
  stronger detection see [ssfcrc32](ssfcrc32.md).

<a id="configuration"></a>

## [↑](#ssfcrc16--16-bit-xmodemccitt-16-crc) Configuration

None.

<a id="resources"></a>

## [↑](#ssfcrc16--16-bit-xmodemccitt-16-crc) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 580 B | — | 8 B | — |

- No levers. Flash includes a 512 B lookup table.

<a id="api-summary"></a>

## [↑](#ssfcrc16--16-bit-xmodemccitt-16-crc) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`uint16_t SSFCRC16(in, inLen, crc)`](#ssfcrc16fn) | Compute or continue a CRC |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-crc16-initial"></a>`SSF_CRC16_INITIAL` | Constant | `0` — `crc` for the first chunk |

<a id="function-reference"></a>

## [↑](#ssfcrc16--16-bit-xmodemccitt-16-crc) Function Reference

<a id="ssfcrc16fn"></a>

### [↑](#functions) [`uint16_t SSFCRC16()`](#functions)

```c
uint16_t SSFCRC16(const uint8_t *in, uint16_t inLen, uint16_t crc);
```

Computes the CRC of `in`, continuing from `crc`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `in` | in | `const uint8_t *` | Data. Non-`NULL`, even when `inLen` is `0`. |
| `inLen` | in | `uint16_t` | Data length, `0`–`65535` |
| `crc` | in | `uint16_t` | [`SSF_CRC16_INITIAL`](#ssf-crc16-initial), or the previous return value |

**Returns:** the updated CRC.

**Example:**

<!-- doccheck: body -->
```c
uint16_t crc;

crc = SSFCRC16((uint8_t *)"abcde", 5, SSF_CRC16_INITIAL);
/* crc == 0x3EE1 */

/* Same result in chunks */
crc = SSFCRC16((uint8_t *)"a",   1, SSF_CRC16_INITIAL);
crc = SSFCRC16((uint8_t *)"bcd", 3, crc);
crc = SSFCRC16((uint8_t *)"e",   1, crc);
/* crc == 0x3EE1 */

uint8_t  packet[]  = {0x01u, 0x02u, 0x03u, 0x04u};
uint16_t expected  = 0x0D03u;
if (SSFCRC16(packet, sizeof(packet), SSF_CRC16_INITIAL) == expected)
{
    /* intact */
}
```
