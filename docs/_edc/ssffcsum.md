# ssffcsum — 16-bit Fletcher Checksum

[SSF](../../README.md) | [EDC](../../_edc/README.md)

16-bit Fletcher checksum: weaker than a 16-bit CRC, with less code and no lookup table. A `0x00`
byte changed to `0xFF`, or back, is not detected: `00000000` and `FFFFFFFF` both give 0.
Chunked calls give the same result as one call over the whole data.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssffcsum.h -->

<a id="dependencies"></a>

## [↑](#ssffcsum--16-bit-fletcher-checksum) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssffcsum--16-bit-fletcher-checksum) Notes

- Start with [`SSF_FCSUM_INITIAL`](#ssf-fcsum-initial); pass each return value as the next
  call's `initial`.
- For stronger detection use [ssfcrc16](ssfcrc16.md) or [ssfcrc32](ssfcrc32.md).

<a id="configuration"></a>

## [↑](#ssffcsum--16-bit-fletcher-checksum) Configuration

This module has no compile-time configuration options in `ssfoptions.h`.

<a id="resources"></a>

## [↑](#ssffcsum--16-bit-fletcher-checksum) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 88 B | — | 16 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssffcsum--16-bit-fletcher-checksum) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`uint16_t SSFFCSum16(in, inLen, initial)`](#ssffcsum16fn) | Compute or continue a checksum |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-fcsum-initial"></a>`SSF_FCSUM_INITIAL` | Constant | `0` — `initial` for a new checksum |

<a id="function-reference"></a>

## [↑](#ssffcsum--16-bit-fletcher-checksum) Function Reference

<a id="ssffcsum16fn"></a>

### [↑](#functions) [`uint16_t SSFFCSum16()`](#functions)

```c
uint16_t SSFFCSum16(const uint8_t *in, size_t inLen, uint16_t initial);
```

Checksums `inLen` bytes of `in`, continuing from `initial`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `in` | in | `const uint8_t *` | Data. Non-`NULL`, even if `inLen` is `0`. |
| `inLen` | in | `size_t` | Data length. May be `0`. |
| `initial` | in | `uint16_t` | [`SSF_FCSUM_INITIAL`](#ssf-fcsum-initial), or the previous call's return value |

**Returns:** the checksum; `initial` unchanged if `inLen` is `0`.

**Example:**

<!-- doccheck: body -->
```c
uint16_t fc;

fc = SSFFCSum16((uint8_t *)"abcde", 5, SSF_FCSUM_INITIAL);   /* 0xC8F0 */

fc = SSFFCSum16((uint8_t *)"a",   1, SSF_FCSUM_INITIAL);
fc = SSFFCSum16((uint8_t *)"bcd", 3, fc);
fc = SSFFCSum16((uint8_t *)"e",   1, fc);                     /* 0xC8F0 */

uint8_t  packet[]  = {0x01u, 0x02u, 0x03u, 0x04u};
uint16_t expected  = 0x140Au;
if (SSFFCSum16(packet, sizeof(packet), SSF_FCSUM_INITIAL) == expected)
{
    /* intact */
}
```
