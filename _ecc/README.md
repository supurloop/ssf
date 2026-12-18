# ssfrs — Reed-Solomon FEC Encoder/Decoder

[SSF](../README.md)

Reed-Solomon forward error correction over GF(256): the encoder writes ECC bytes for each chunk of
a message; the decoder corrects up to `eccNumBytes / 2` byte errors per chunk in place.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfrs.h -->

<a id="dependencies"></a>

## [↑](#ssfrs--reed-solomon-fec-encoderdecoder) Dependencies

- [`ssfport.h`](../ssfport.h)
- [`_opt/ssfrs_opt.h`](../_opt/ssfrs_opt.h) (aggregated through `ssfoptions.h`)

<a id="notes"></a>

## [↑](#ssfrs--reed-solomon-fec-encoderdecoder) Notes

- **Check a CRC over the decoded message** ([`ssfcrc16`](../docs/_edc/ssfcrc16.md),
  [`ssfcrc32`](../docs/_edc/ssfcrc32.md)): with too many errors, RS can "correct" to a wrong
  message and still return `true`.
- Wire format: the message, then the ECC bytes, with nothing between.
- Errors only; erasures (known error locations) are not supported.
- A smaller `chunkSize` costs more ECC bytes per message. Stack is set by the `SSF_RS_MAX_*`
  options, not by `chunkSize`.

<a id="configuration"></a>

## [↑](#ssfrs--reed-solomon-fec-encoderdecoder) Configuration

Options are in [`ssfrs_opt.h`](../_opt/ssfrs_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_RS_ENABLE_ENCODING` | `1` | `0` omits `SSFRSEncode()` |
| `SSF_RS_ENABLE_DECODING` | `1` | `0` omits `SSFRSDecode()`, the larger part of the flash and stack |
| `SSF_RS_MAX_MESSAGE_SIZE` | `1024` | Largest message the buffer-size macros allow for. `<= 2048`. |
| `SSF_RS_MAX_CHUNK_SIZE` | `127` | Largest `chunkSize`. `<= 253`; `SSF_RS_MAX_CHUNK_SIZE + SSF_RS_MAX_SYMBOLS <= 254`. |
| `SSF_RS_MAX_SYMBOLS` | `8` | Largest `eccNumBytes`. Even, 2–254. |
| `SSF_RS_ENABLE_GF_MUL_OPT` | `1` | `1`: faster GF multiply using lookup tables (more flash) |

`SSF_RS_MAX_CHUNKS` is derived: `SSF_RS_MAX_MESSAGE_SIZE / SSF_RS_MAX_CHUNK_SIZE`, rounded up.
Buffers that fit any message: ECC `SSF_RS_MAX_SYMBOLS * SSF_RS_MAX_CHUNKS` bytes; receive
`SSF_RS_MAX_MESSAGE_SIZE + SSF_RS_MAX_SYMBOLS * SSF_RS_MAX_CHUNKS` bytes.

<a id="resources"></a>

## [↑](#ssfrs--reed-solomon-fec-encoderdecoder) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.0–4.3 KB | — | 488 B–1.8 KB | — |

- **Flash and Peak Stack:** the low end is encode-only with `SSF_RS_ENABLE_GF_MUL_OPT` `0`.
- **Peak Stack:** per byte of `SSF_RS_MAX_CHUNK_SIZE` or `SSF_RS_MAX_SYMBOLS`, the decoder grows by
  about 12 B and the encoder by 3 B. Each working polynomial holds at least
  `2 * SSF_RS_MAX_SYMBOLS + 1` bytes, which costs extra only when `SSF_RS_MAX_CHUNK_SIZE` is at
  most `SSF_RS_MAX_SYMBOLS`.

<a id="api-summary"></a>

## [↑](#ssfrs--reed-solomon-fec-encoderdecoder) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFRSEncode(msg, msgLen, eccBufOut, eccBufSize, eccBufLenOut, eccNumBytes, chunkSize)`](#ssfrsencode) | Write the ECC bytes for a message |
| [`bool SSFRSDecode(rxInOut, rxLen, msgLenOut, eccNumBytes, chunkSize)`](#ssfrsdecode) | Correct message + ECC in place |

<a id="function-reference"></a>

## [↑](#ssfrs--reed-solomon-fec-encoderdecoder) Function Reference

<a id="ssfrsencode"></a>

### [↑](#functions) [`void SSFRSEncode()`](#functions)

```c
void SSFRSEncode(const uint8_t *msg, uint16_t msgLen, uint8_t *eccBufOut, uint16_t eccBufSize,
                 uint16_t *eccBufLenOut, uint8_t eccNumBytes, uint8_t chunkSize);
```

Writes `eccNumBytes` ECC bytes for each `chunkSize`-byte chunk of `msg` (the last chunk may be
shorter). Send `msg`, then `eccBufOut[0..*eccBufLenOut-1]`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `msg` | in | `const uint8_t *` | Message. Non-`NULL`. |
| `msgLen` | in | `uint16_t` | Message length. `> 0`. |
| `eccBufOut` | out | `uint8_t *` | ECC bytes. Non-`NULL`. |
| `eccBufSize` | in | `uint16_t` | Size of `eccBufOut`. `>= eccNumBytes` × chunk count, else traps; `SSF_RS_MAX_SYMBOLS * SSF_RS_MAX_CHUNKS` always fits. |
| `eccBufLenOut` | out | `uint16_t *` | ECC bytes written. Non-`NULL`. |
| `eccNumBytes` | in | `uint8_t` | ECC bytes per chunk. Even, 2 to `SSF_RS_MAX_SYMBOLS`. |
| `chunkSize` | in | `uint8_t` | Message bytes per chunk. 1 to `SSF_RS_MAX_CHUNK_SIZE`. |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
uint8_t  msg[SSF_RS_MAX_MESSAGE_SIZE];
uint8_t  ecc[SSF_RS_MAX_SYMBOLS * SSF_RS_MAX_CHUNKS];
uint16_t eccLen;

memset(msg, 0xaau, sizeof(msg));

SSFRSEncode(msg, (uint16_t)sizeof(msg), ecc, (uint16_t)sizeof(ecc), &eccLen,
            SSF_RS_MAX_SYMBOLS, SSF_RS_MAX_CHUNK_SIZE);
/* send msg, then ecc[0..eccLen-1] */
```

---

<a id="ssfrsdecode"></a>

### [↑](#functions) [`bool SSFRSDecode()`](#functions)

```c
bool SSFRSDecode(uint8_t *rxInOut, uint16_t rxLen, uint16_t *msgLenOut, uint8_t eccNumBytes,
                 uint8_t chunkSize);
```

Corrects the message part of `rxInOut` (message then ECC) in place. `eccNumBytes` and `chunkSize`
must match the encode call. A `true` return still needs a CRC check ([Notes](#notes)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `rxInOut` | in-out-untrusted | `uint8_t *` | Message then ECC; corrected in place. Non-`NULL`. |
| `rxLen` | in | `uint16_t` | Message length + `*eccBufLenOut` from encode, exactly |
| `msgLenOut` | out | `uint16_t *` | Message length, without ECC; valid on `true`. Non-`NULL`. |
| `eccNumBytes` | in | `uint8_t` | `eccNumBytes` used to encode |
| `chunkSize` | in | `uint8_t` | `chunkSize` used to encode |

**Returns:** `false` if a chunk has more than `eccNumBytes / 2` errors or `rxLen` does not fit the
chunk layout; `rxInOut` is then partly corrected and unusable.

**Example:**

<!-- doccheck: body -->
```c
uint8_t  msg[SSF_RS_MAX_MESSAGE_SIZE];
uint8_t  ecc[SSF_RS_MAX_SYMBOLS * SSF_RS_MAX_CHUNKS];
uint16_t eccLen;

memset(msg, 0xaau, sizeof(msg));
SSFRSEncode(msg, (uint16_t)sizeof(msg), ecc, (uint16_t)sizeof(ecc), &eccLen,
            SSF_RS_MAX_SYMBOLS, SSF_RS_MAX_CHUNK_SIZE);

uint8_t  rx[SSF_RS_MAX_MESSAGE_SIZE + (SSF_RS_MAX_SYMBOLS * SSF_RS_MAX_CHUNKS)];
uint16_t rxMsgLen;

memcpy(rx, msg, sizeof(msg));
memcpy(&rx[sizeof(msg)], ecc, eccLen);

/* two byte errors */
rx[0]   ^= 0xffu;
rx[100] ^= 0x55u;

if (SSFRSDecode(rx, (uint16_t)(sizeof(msg) + eccLen), &rxMsgLen,
                SSF_RS_MAX_SYMBOLS, SSF_RS_MAX_CHUNK_SIZE))
{
    /* rx[0..rxMsgLen-1] is the corrected message; now check its CRC */
}
else
{
    /* a chunk had more than SSF_RS_MAX_SYMBOLS / 2 errors */
}
```
