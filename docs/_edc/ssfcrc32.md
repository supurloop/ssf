# ssfcrc32 — 32-bit CCITT-32 CRC

[SSF](../../README.md) | [EDC](../../_edc/README.md)

32-bit CRC, polynomial `0x04C11DB7`, reflected, with register preset and final XOR
`0xFFFFFFFF` done inside each call (CCITT-32, ISO 3309, RFC 1952; `"123456789"` gives
`0xCBF43926`), table-driven. Chunked calls give the same result as one call over the
whole data.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfcrc32.h -->

<a id="dependencies"></a>

## [↑](#ssfcrc32--32-bit-ccitt-32-crc) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfcrc32--32-bit-ccitt-32-crc) Notes

- Start each sequence with [`SSF_CRC32_INITIAL`](#ssf-crc32-initial); pass the previous return
  value for each later chunk.
- Use a CRC-32 alongside [Reed-Solomon ECC](../../_ecc/README.md): Reed-Solomon can correct to the
  wrong message without detecting it.
- [ssfcrc16](ssfcrc16.md) is lighter, with a smaller table.

<a id="configuration"></a>

## [↑](#ssfcrc32--32-bit-ccitt-32-crc) Configuration

None.

<a id="resources"></a>

## [↑](#ssfcrc32--32-bit-ccitt-32-crc) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.1 KB | — | 8 B | — |

- No levers. Flash includes a 1 KB lookup table.

<a id="api-summary"></a>

## [↑](#ssfcrc32--32-bit-ccitt-32-crc) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`uint32_t SSFCRC32(in, inLen, crc)`](#ssfcrc32fn) | Compute or continue a CRC-32 |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-crc32-initial"></a>`SSF_CRC32_INITIAL` | Constant | `0` — `crc` for the first call |

<a id="function-reference"></a>

## [↑](#ssfcrc32--32-bit-ccitt-32-crc) Function Reference

<a id="ssfcrc32fn"></a>

### [↑](#functions) [`uint32_t SSFCRC32()`](#functions)

```c
uint32_t SSFCRC32(const uint8_t *in, uint32_t inLen, uint32_t crc);
```

Computes the CRC of `in`, continuing from `crc`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `in` | in | `const uint8_t *` | Data. Non-`NULL`, even when `inLen` is `0`. |
| `inLen` | in | `uint32_t` | Data length |
| `crc` | in | `uint32_t` | [`SSF_CRC32_INITIAL`](#ssf-crc32-initial) to start, else the previous return value |

**Returns:** the updated CRC.

**Example:**

<!-- doccheck: body -->
```c
uint32_t crc;

crc = SSFCRC32((uint8_t *)"abcde", 5, SSF_CRC32_INITIAL);
/* crc == 0x8587D865 */

/* Same result in chunks */
crc = SSFCRC32((uint8_t *)"a",   1, SSF_CRC32_INITIAL);
crc = SSFCRC32((uint8_t *)"bcd", 3, crc);
crc = SSFCRC32((uint8_t *)"e",   1, crc);
/* crc == 0x8587D865 */

uint8_t  packet[]  = {0x01u, 0x02u, 0x03u, 0x04u};
uint32_t expected  = 0xB63CFBCDu;
if (SSFCRC32(packet, sizeof(packet), SSF_CRC32_INITIAL) == expected)
{
    /* intact */
}
```
