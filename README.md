# ssf

Small System Framework

A hardened, easily portable, API consistent, C source code library of production ready functionality for small memory embedded systems.

[Overview](#overview) | [Design Principles](#designprinciples) | [Porting](#porting) | [Interfaces](#interfaces) | [Conclusion](#conclusion)

<a id="overview"></a>

## Overview

This code framework was specifically designed:

1. To run on embedded systems that have constrained program and data memories.
2. To minimize the potential for common coding errors and immediately detect and report runtime errors.

Microprocessors with >4KB RAM and >32KB program memory should easily be able to utilize this framework.
Portions of the framework will work on even smaller microcontrollers.

<a id="designprinciples"></a>

## Claude Code

Core code modules in versions <= 0.1.7 were coded with little to no assistance from Claude Code. The main exceptions being some unit test enhancements, and documentation where Claude was used to significantly improve them.

Going forward Claude is being used more extensively for coding core code modules. I will personally continue to ensure the same level of quality and consistency that SSF had prior to this change in development strategy.

## Design Principles

### No Dependencies 

When you use the SSF, you just need the SSF and not a single other external dependency except for a few C standard library calls. No new definitions for basic data types that complicate your code base and cloud your mind; SSF uses <stdint.h> and <stdbool.h> for basic data types.

### No Error Codes

Too often API error codes are ignored in part or in whole, or improperly handled due to overloaded encodings (ex. <0=error, 0=ignored, >0=length)

Either a SSF API call will always succeed, or it will return a boolean: true on success and false on failure.
That's it. Any function outputs are handled via the parameter list.
This makes application error handling simple to implement, and much less prone to errors.

### Militant Buffer and C String Overrun Protection

All SSF interfaces require the total allocated size of buffers and C strings to be passed as arguments.
The SSF API will never write beyond the end of a buffer or C string.
All C strings returned by a successful SSF API call are guaranteed to be NULL terminated.

Use the Safe C string SSF API to replace crash inducing strlen(), strcat(), strcpy(), and strcmp(), and other "safe" C library calls that don't always ensure NULL termination like strncpy().

### Design by Contract

To help ensure correctness the framework uses Design by Contract techniques to immediately catch common errors that tend to creep into systems and cause problems at the worst possible times.

Design by Contract uses assertions, conditional code that ensures that the state of the system at runtime is operating within the allowable tolerances. The assertion interface uses several macros that hint at the assertions purpose. SSF_REQUIRE() is used to check function input parameters. SSF_ENSURE() is used to check the return result of a function. SSF_ASSERT() is used to check any other system state. SSF_ERROR() always forces an assertion.

The framework does NOT use assertions when operating on inputs that likely come from external sources. For example, the SSF JSON parser will NOT assert if the input string is not valid JSON syntax, but it will assert if a NULL pointer is passed in as the pointer to the input.

The framework will also detect common errors like using interfaces before they have been properly initialized.

### Hardened and Tested

For the main port testing platforms of Windows, Linux, and Mac OS, all relevant compiler warnings are turned on. SSF compiles cleanly on them all.

SSF is linted using Visual Studio's static analysis tool with no warnings.
 
SSF has been reviewed for buffer overflows and general correctness by Claude Code.
 
Every SSF interface has a suite of unit tests that MUST PASS completely on all of the main port testing platforms.
 
The author uses various modules of SSF in several different commercial products using a variety of microcontrollers and toolchains.
 
<a id="porting"></a>

## Porting

This framework has been successfully ported and unit tested on the following platforms: Windows Visual Studio 32/64-bit, Linux 32/64-bit (GCC), MAC OS X, PIC32 (XC32), PIC24 (XC16), MSP430 (TI 15.12.3.LTS), and many others. You should only need to change [`ssfport.c` and `ssfport.h`](ssfport.md) to implement a successful port.

The code will compile cleanly and not report any analyzer(Lint) warnings under Windows in Visual Studio using the unittest/ssf.sln solution file.
The code will compile cleanly under Linux. unittest/build-linux.sh will create the ssf executable in the unittest directory.
The code will compile cleanly under OS X. unittest/build-macos.sh will create the ssf executable in the unittest directory.

The Windows, Linux, and Mac OS builds are setup to output all compiler warnings.

For other platforms there are only a few essential tasks that must be completed:

-   Copy the top level source files and some or all of the submodules into your project sources and add them to your build environment.
-   In ssfport.h make sure SSF_TICKS_PER_SEC is set to the number of system ticks per second on your platform.
-   Map SSFPortGetTick64() to an existing function that returns the number of system ticks since boot, or
    implement SSFPortGetTick64() in ssfport.c if a simple mapping is not possible.
-   In ssfport.h make sure to follow the instructions for the byte order macros.
-   Run the unit tests for the modules you intend to use.

Only a few modules in the framework use system ticks, so you can stub out SSFPortGetTick64() if it is not needed.
If the framework runs in a multi-threaded environment and uses non-reentrant modules define SSF_CONFIG_ENABLE_THREAD_SUPPORT and implement the OS synchronization primitives.

### SSFPortAssert()

For a production ready embedded system you should properly implement SSFPortAssert().

First, I recommend that it should somehow safely record the file and line number where the assertion occurred so that it can be reported on the next boot.

Second, the system should be automatically reset rather than sitting forever in a loop.

Third, the system should have a safe boot mode that kicks in if the system reboots quickly many times in a row.

### RTOS Support

You may have heard the terms bare-metal or superloop to describe single thread of execution systems that lack an OS.
This library is designed to primarily* run in a single thread of execution which avoids much of the overhead and pitfalls associated with RTOSes.
(*See Byte FIFO Interface for an explanation of how to deal with interrupts.)

Very few small memory systems need to have a threaded/tasked/real-time capable OS.
RTOSes introduce significant complexity, and in particular a dizzying amount of opportunity for introducing subtle race conditions (BUGS) that are easy to create and difficult to find and fix.

That said this framework can run perfectly fine with an RTOS, Windows, or Linux, so long as some precautions are taken.

Except for the finite state machine, RTC, and heap modules, all interfaces are reentrant.
This means that calls into those interfaces from different execution contexts will not interfere with each other.

For example, you can have linked list object A in task 1 and linked list object B in task 2 and they will be managed independently and correctly, so long as they are only accessed from the context of their respective task.

To ensure safe operation of the non-reentrant modules in a multi-threaded system SSF_CONFIG_ENABLE_THREAD_SUPPORT must be enabled and synchronization macros must be implemented.

### Deinitialization

This library has added support to deinitialize interfaces that have initialization functions. Primarily deinitialization was added to allow the library to better integrate with unit test frameworks.

<a id="interfaces"></a>

## Interfaces

> **Resource figures** are measured on ARM Cortex-M4 (Thumb-2) with arm-none-eabi-gcc 15.2 at
> `-Os` by [`tools/stack-usage/ranges.py`](tools/stack-usage/ranges.py). A range runs from the
> smallest configuration of the module's `_opt` levers that still does its job (optional
> features off) to the largest one the tests exercise; the module doc's Resources section names
> the levers. **Flash** is the module's own code, constants and initialized data; its SSF
> dependencies are counted in their own rows. **Static RAM** is memory the module itself holds
> for the life of the program; objects and buffers the caller owns are excluded. **Peak Stack**
> is the deepest call chain of any public function, dependencies included; a call through a
> function pointer (an application callback, a transport) adds that function's own stack.
> **Heap** is the typical amount allocated at run time; the module doc gives the formula.
> **Reentrant** indicates whether the module can be safely called from independent execution
> contexts simultaneously — i.e., it holds no shared mutable state between calls.

#### [Data Structures](_struct/README.md)

Efficient data structure primitives for embedded systems, designed to avoid dynamic memory fragmentation and catch misuse at runtime.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Byte FIFO](_struct/ssfbfifo.md) | Interrupt-safe byte FIFO with single-byte and multi-byte put/get | 490–760 B | — | 16 B | — | Yes |
| [Linked List](_struct/ssfll.md) | Doubly-linked list supporting FIFO and stack behaviors | 680 B | — | 24 B | — | Yes |
| [Sorted Linked List](_struct/ssfsll.md) | Doubly-linked list with caller-supplied comparison + ascending/descending sort order | 890 B | — | 24 B⁵¹ | — | Yes |
| [Memory Pool](_struct/ssfmpool.md) | Fixed-size block memory pool with no fragmentation | 640 B | — | 56 B | [blocks × (size + 20 B)](_struct/ssfmpool.md#resources) | Yes |
| [Heap](_struct/ssfheap.md) | Integrity-checked heap with double-free detection and mark-based ownership tracking | 1.7 KB | — | 160 B | — | No¹⁹ |

#### [Codecs](_codec/README.md)

Encoding and decoding interfaces for common data formats, all with strict buffer size enforcement and null-terminated output guarantees.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [ASN.1 DER](_codec/ssfasn1.md) | ASN.1 DER encoder/decoder (zero-copy decode + measure-then-write encode; X.509 / PKCS#1 / SEC 1 wire formats) | ~3.5 KB | — | ~160 B⁵² | — | Yes |
| [X.509](_codec/ssfx509.md) | X.509 v3 certificate parser (zero-copy), generator, PKCS#10 CSR generator, and RFC 5280 chain verifier (ECDSA / RSA / Ed25519, name constraints, hostname matching) | ~11 KB | ~8 B⁵⁹ | ~14 KB⁵⁸ | — | Yes⁵⁹ |
| [PEM](_codec/ssfpem.md) | RFC 7468 PEM block decoder and encoder (multi-block buffers, strict Base64, OpenSSL line layout, output wiped on failure) | ~1.1 KB | — | ~140 B | — | Yes |
| [Private Key](_codec/ssfpkey.md) | Private key codec: PKCS#8 / SEC 1 / PKCS#1 in PEM or DER (RSA, P-256, P-384, Ed25519), validated, public key checked; EC key from a raw scalar; encoder writes the OpenSSL layouts | ~3.5 KB | — | ~7 KB EC, ~19 KB RSA | — | Yes |
| [Base64](_codec/ssfbase64.md) | Base64 encoder/decoder | ~700 B | — | ~64 B | — | Yes |
| [Base64URL](_codec/ssfbase64url.md) | RFC 4648 §5 URL-safe Base64 encoder/decoder (unpadded output, strict decode; JWT convention) | ~300 B | — | ~1.1 KB⁵⁶ | — | Yes |
| [Hex ASCII](_codec/ssfhex.md) | Binary-to-hex ASCII encoder/decoder | ~600 B | — | ~64 B | — | Yes |
| [JSON](_codec/ssfjson.md) | JSON parser/generator with path-based field access and in-place update | ~7 KB | — | ~650 B⁹ | — | Yes |
| [TLV](_codec/ssftlv.md) | Type-Length-Value encoder/decoder | ~1.2 KB | — | ~96 B | — | Yes |
| [INI](_codec/ssfini.md) | INI file parser/generator | ~3.5 KB | — | ~64 B | — | Yes |
| [UBJSON](_codec/ssfubjson.md) | Universal Binary JSON parser/generator | ~9 KB | — | ~270 B¹⁰ | — | Yes |
| [Decimal](_codec/ssfdec.md) | Integer-to-decimal string converter | ~2.5 KB | — | ~96 B | — | Yes |
| [Safe Strings](_codec/ssfstr.md) | Safe C string interface replacing crash-prone standard functions | ~1.2 KB | — | ~64 B | — | Yes |
| [UTF-8](_codec/ssfutf8.md) | Strict RFC 3629 UTF-8 validator, decoder and encoder; UTF-16 surrogate pair joining | ~550 B | — | ~64 B | — | Yes |
| [URI](_codec/ssfuri.md) | Strict RFC 3986 URI parser (zero-copy components, IPv4/IPv6 hosts), http(s) URI to host/port/target (RFC 9110 4.2), reference resolution, dot-segment removal, percent codec | ~3.8 KB | — | ~240 B | — | Yes |
| [Pattern Matching](_codec/ssfmatch.md) | Case-insensitive compare, `*`/`?` glob, URI path templates with `{param}` extraction | ~600 B | — | ~100 B⁵⁷ | — | Yes |
| [Generic Object](_codec/ssfgobj.md) | BETA: Hierarchical generic object parser/generator for cross-codec in-memory representation | ~3 KB | ~8 B | ~160 B¹¹ | yes¹⁵ | Yes¹⁷ |

⁹ Recursive parser; stack scales with `SSF_JSON_CONFIG_MAX_IN_DEPTH` (default 10). Estimate uses the default depth; each additional nesting level adds ~64 B.

¹⁰ Recursive parser; stack scales with `SSF_UBJSON_CONFIG_MAX_IN_DEPTH` (default 4). Estimate uses the default depth; each additional nesting level adds ~68 B.

¹¹ Recursive iteration; stack scales with `SSF_GOBJ_CONFIG_MAX_IN_DEPTH` (default 4). Estimate uses the default depth; each additional nesting level adds ~40 B.

⁵⁶ Peak is in `SSFBase64URLDecode`, whose frame holds a `char[SSF_BASE64URL_CONFIG_MAX_ENCODED_LEN]` re-padding buffer (default 1024) plus the nested `SSFBase64Decode` frame. Setting the option to `256` drops the peak to ~300 B; `SSFBase64URLEncode` peaks under ~100 B regardless.

⁵⁷ All functions are iterative, including `SSFMatchGlob` / `SSFMatchGlobI`, which retry only the most recent `*`, so stack is a small fixed frame regardless of pattern or input length and peaks under ~100 B.

⁵⁸ Peak is in `SSFX509VerifyChain`, which holds two parsed `SSFX509Cert_t` structures whatever the chain depth (the certificate being checked and the one that issued or constrains it; ~1 KB each on 32-bit targets, ~1.6 KB on 64-bit; larger when the SAN / extension / Name Constraints limits are raised; path certificates are parsed again from their DER for the checks made after the path is built) and the signature-verification chain of `ssfecdsa` / `ssfrsa` / `ssfed25519` (footnotes ⁴², ⁴⁸). On Cortex-M4 (arm-none-eabi-gcc -Os, reachable call-graph peak) that is a 2.1 KB verifier frame over an ECDSA signature check, about 9.9 KB in all; an RSA check is shallower at every RSA cap (about 6.4 KB in all at the default RSA-4096 cap; OPTIMIZE BN-02). Each `SSF_X509_CONFIG_MAX_CHAIN_DEPTH` entry (default 6; also the TLS client's chain limit) adds 2 bytes. `SSFX509Parse` alone peaks around ~600 B. Generation (`SSFX509EncodeTBS` / `SSFX509EncodeCert`, and the CSR encoders `SSFX509EncodeCSRInfo` / `SSFX509EncodeCSR`) writes every element directly into the caller's buffer with no scratch arrays, so it peaks at well under ~2 KB regardless of `SSF_X509_CONFIG_MAX_CERT_SIZE`.

⁵⁹ The only static state is the trace callback, its user pointer, and an internal adapter pointer installed by `SSFX509SetTraceCtx` (three pointers, compiled out when `SSF_TLS_CONFIG_ENABLE_TRACE` is `0`). Parsing, generation, and verification hold all state in caller-supplied structures and on the stack, so they are safe to run concurrently as long as the trace callback is not changed while verifications are in flight.

¹⁷ No shared mutable state in production builds. Reentrancy depends on the platform `malloc`/`free` implementation; most production C libraries provide thread-safe allocators.

#### [Error Detection Codes (EDC)](_edc/README.md)

Data integrity interfaces for detecting transmission and storage errors.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Fletcher Checksum](_edc/ssffcsum.md) | 16-bit Fletcher checksum | ~120 B | — | ~48 B | — | Yes |
| [CRC-16](_edc/ssfcrc16.md) | 16-bit CRC (XMODEM/CCITT-16) | ~650 B¹ | — | ~32 B | — | Yes |
| [CRC-32](_edc/ssfcrc32.md) | 32-bit CRC (CCITT-32) | ~1.2 KB² | — | ~32 B | — | Yes |

¹ Includes 512 B lookup table. ² Includes 1 KB lookup table.

#### [Error Correction Codes (ECC)](_ecc/README.md)

Forward error correction for recovering data corrupted during transmission or storage.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Reed-Solomon](_ecc/README.md) | Reed-Solomon forward error correction encoder/decoder | ~4.5 KB³ | — | ~600 B¹² | — | Yes |

³ Includes ~768 B of GF(256) logarithm, exponent, and inverse lookup tables.

¹² Peak stack occurs in the error locator function, which holds four `GFPoly_t` working polynomials on the stack. Each polynomial is `SSF_RS_MAX_CHUNK_SIZE + SSF_RS_MAX_SYMBOLS` bytes (default 135 B). Stack scales with these configuration constants.

#### [Cryptography](_crypto/README.md)

Cryptographic primitives for hashing, encryption, and random number generation.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [SHA-1](_crypto/ssfsha1.md) | SHA-1 hash (RFC 3174; legacy-protocol use only — e.g., RFC 6455 WebSocket handshake) | ~1.5 KB²⁶ | — | ~400 B²⁷ | — | Yes |
| [SHA-2](_crypto/ssfsha2.md) | SHA-2 hash (SHA-224/256/384/512/512-224/512-256), one-shot and incremental | ~3 KB⁴ | — | ~800 B¹³ | — | Yes |
| [SHA-3](_crypto/ssfsha3.md) | SHA-3 hash (SHA3-224/256/384/512) and SHAKE128/256 XOF (FIPS 202), one-shot and incremental; public sponge and Keccak-f[1600] for other Keccak functions | ~2.1 KB⁶² | — | ~460 B⁶³ | — | Yes |
| [AES](_crypto/ssfaes.md) | AES block cipher (128/192/256-bit key) | ~2 KB⁵ | — | ~300 B¹⁴ | — | Yes |
| [AES-GCM](_crypto/ssfaesgcm.md) | AES-GCM authenticated encryption/decryption | ~3.5 KB⁶ | — | ~128 B | — | Yes |
| [AES-CCM](_crypto/ssfaesccm.md) | AES-CCM AEAD (RFC 3610, NIST SP 800-38C) | ~1.5 KB³⁶ | — | ~450 B³⁷ | — | Yes |
| [AES-CTR](_crypto/ssfaesctr.md) | AES-CTR confidentiality-only stream cipher (NIST SP 800-38A §6.5) | ~600 B | — | ~120 B | — | Yes |
| [HMAC](_crypto/ssfhmac.md) | HMAC (RFC 2104) keyed-hash MAC over SHA-1 / SHA-256 / SHA-384 / SHA-512, optionally SHA3-224..512 | ~1 KB²⁸ | — | ~2.0 KB²⁹ | — | Yes |
| [HKDF](_crypto/ssfhkdf.md) | HKDF (RFC 5869) HMAC-based extract-and-expand key derivation | ~600 B³⁰ | — | ~2.3 KB³¹ | — | Yes |
| [Poly1305](_crypto/ssfpoly1305.md) | Poly1305 one-time MAC (RFC 7539/8439) | ~1.2 KB | — | ~250 B³² | — | Yes |
| [ChaCha20](_crypto/ssfchacha20.md) | ChaCha20 stream cipher (RFC 7539/8439) | ~1 KB | — | ~250 B³³ | — | Yes |
| [ChaCha20-Poly1305](_crypto/ssfchacha20poly1305.md) | ChaCha20-Poly1305 AEAD (RFC 7539/8439) | ~700 B³⁴ | — | ~400 B³⁵ | — | Yes |
| [Crypto Helpers](_crypto/ssfcrypt.md) | Constant-time byte-buffer equality and secure zeroize for sensitive memory | ~80 B | — | ~32 B | — | Yes |
| [Big Number](_crypto/ssfbn.md) | Multi-precision big-number arithmetic; foundation for RSA, ECC, and DH | ~10 KB | — | ~12 KB³⁸ | — | Yes |
| [Elliptic Curve](_crypto/ssfec.md) | NIST P-256 / P-384 point arithmetic (constant-time scalar mul, SEC 1 codec) | ~10 KB³⁹ | — | ~7 KB⁴⁰ | — | Yes |
| [ECDSA / ECDH](_crypto/ssfecdsa.md) | ECDSA signatures (RFC 6979 deterministic) + ECDH over NIST P-256 / P-384 | ~3.5 KB⁴¹ | — | ~16.5 KB⁴² | — | Yes |
| [X25519](_crypto/ssfx25519.md) | X25519 key agreement over Curve25519 (RFC 7748) — constant-time, no ssfbn dependency | ~4 KB⁴³ | — | ~1.6 KB⁴⁴ | — | Yes |
| [Ed25519](_crypto/ssfed25519.md) | Ed25519 signatures (RFC 8032 pure mode) — deterministic; uses SHA-512 from ssfsha2 | ~7 KB⁴⁵ | — | ~3.3 KB⁴⁶ | — | Yes |
| [RSA](_crypto/ssfrsa.md) | RSA-2048/3072/4096 signatures (PKCS#1 v1.5 and PSS) + key generation; PKCS#1 DER key format | ~15 KB⁴⁷ | — | ~12 KB⁴⁸ | — | Yes |
| [CMS](_crypto/ssfcms.md) | RFC 5652 CMS SignedData verifier (zero-copy parse; detached file signatures verified by digest; ECDSA / RSA / Ed25519; RFC 6211 algorithm protection) | ~6 KB | ~8 B⁶¹ | ~16 KB⁶⁰ | — | Yes⁶¹ |
| [TLS 1.3](_crypto/ssftls.md) | TLS 1.3 core building blocks (key schedule, transcript hash, record layer); not a full TLS stack | ~2.5 KB⁴⁹ | — | ~1 KB⁵⁰ | — | Yes |
| [PRNG](_crypto/ssfprng.md) | Cryptographically capable pseudo-random number generator | ~500 B | — | ~96 B | — | Yes |

⁴ Includes ~896 B of SHA-256 and SHA-512 round constants. ⁵ Includes 512 B S-box and inverse S-box tables. ⁶ Requires AES module; figure is for GCM logic only.

¹³ SHA-512 block processing (`_SSFSHA2_64Block`) dominates: the message schedule `w[80]` of `uint64_t` alone consumes 640 B of stack. SHA-256 peak is ~400 B.

¹⁴ The AES key schedule is expanded into a local `w[60]` array of `uint32_t` (240 B) on every encrypt/decrypt call. The AES-256 key schedule is the worst case.

²⁶ No lookup tables; round constants are four 32-bit immediates inlined into the compression function. Code size is dominated by the 80-round block function.

²⁷ `_SSFSHA1ProcessBlock` allocates the message schedule `w[80]` as a local `uint32_t` array (320 B); the working variables and the call frame make up the remainder.

²⁸ Requires SHA-1 and SHA-2; figure is for HMAC dispatch, padding, and key-handling logic only (Cortex-M4 928 B, Cortex-M0+ 964 B, arm-none-eabi-gcc `-Os`). HMAC-SHA3 is off by default: with `SSF_HMAC_CONFIG_ENABLE_SHA3` set to 1 the module is about 100 B larger, the context 16 B larger, and every image that links HMAC also links [`ssfsha3`](_crypto/ssfsha3.md) (~1.6 KB).

²⁹ Measured with tools/stack-usage (static call graph, arm-none-eabi-gcc `-Os`): `SSFHMAC()` peaks at 1,968 B on Cortex-M4 and 2,000 B on Cortex-M0+, on the HMAC-SHA-512 long-key path: `SSFHMAC` (its own `SSFHMACContext_t`) > `SSFHMACBegin` (`keyPrime` and `iKeyPad`, one block each, plus a temporary `SSFHMACContext_t` for the oversized-key pre-hash) > the SHA-512 block function (~800 B). With `SSF_HMAC_CONFIG_ENABLE_SHA3` set to 1 the block buffers are 144 B rather than 128 B (+48 B in all).

³⁰ Requires HMAC and SHA modules; figure is for HKDF extract/expand logic only.

³¹ Measured as in ²⁹: `SSFHKDF()` peaks at 2,248 B on Cortex-M4 and 2,272 B on Cortex-M0+, through `SSFHKDFExpand`, whose frame holds `tPrev[64]`, `tCurr[64]` and a live `SSFHMACContext_t` across the iteration loop, then the HMAC-SHA-512 path of ²⁹.

³² Single-function implementation. The frame holds the 5 × 26-bit accumulator limbs, the clamped `r` and `s` halves of the key, the precomputed `r * 5` reduction operands, 64-bit multiply-accumulate working values, and a 16-byte partial-block buffer.

³³ `SSFChaCha20Encrypt` holds the 16-word `state` (64 B) and a 64-byte keystream `block` buffer; the nested `_SSFChaCha20Block` adds a 16-word working `x` array (64 B). No lookup tables — the round function uses only 32-bit add/XOR/rotate, which is why ChaCha20 is naturally constant-time.

³⁶ Requires AES module; figure is for CCM orchestration, the B₀ / counter block formatting, and CBC-MAC / CTR drivers only.

³⁷ Each outer frame (`SSFAESCCMEncrypt` or `Decrypt`) carries one or two 16-byte tag buffers, then calls `_SSFAESCCMComputeTag` or `_SSFAESCCMCtr` (each with two 16-byte working buffers), which in turn call `SSFAESXXXBlockEncrypt` whose key-schedule expansion dominates the path at ~300 B. The CCM-specific framing is small; the AES backend sets the peak.

³⁸ Peak occurs in `SSFBNModExp` performing a modular exponentiation: a constant-time fixed-window (k = `SSF_BN_MODEXP_WIN_K`, default 4) Montgomery exponentiation whose working set is dominated by a 16-entry table of Montgomery powers. `SSF_BN_CONFIG_MAX_BITS` is **auto-derived in `ssfbn.h`** from the enabled algorithm flags: `SSF_RSA_CONFIG_ENABLE_4096` → 8192, `RSA-3072` → 6144, `RSA-2048` → 4096, EC P-384 → 768, P-256-only → 512. Every Montgomery buffer is sized by `SSF_BN_MAX_MOD_LIMBS`, half the cap and the widest modulus any enabled algorithm uses (OPTIMIZE RSA-STK): on Cortex-M4 (arm-none-eabi-gcc -Os) at the default RSA-4096 cap, `SSFBNModExp`'s own frame (its `SSFBNMont_t`) is about 1.1 KB, `SSFBNModExpMont`'s 9.2 KB (table 8 KB plus two working values, with its 0.2 KB shared core; OPTIMIZE BN-04), `SSFBNModExpHalf`'s 4.7 KB (the table and one working value at prime width and `R²`: it keeps its running value in the result and reads the modulus where it lies; RSA's CRT uses it, OPTIMIZE BN-01), and the `SSFBNMontMul` / `SSFBNMontSquare` scratch 0.6 / 1.1 KB. Stack scales linearly with `SSF_BN_CONFIG_MAX_BITS`: roughly halved at the RSA-2048-only cap (4096), and ~1/10 at the ECC-only cap (768); `SSF_BN_MODEXP_WIN_K` (1 to 8, default 4) sets the table at 2^k entries: the `SSF_CRYPT_PROFILE_MIN_MEMORY` profile uses 3 (keygen peak about 1.1 KB lower at the RSA-4096 cap and RSA sign unchanged, since the blinding inverse and not the table sets it; RSA private ops about 5% slower) and `MAX_PERF` 5 (about 4.2 / 4.1 KB higher, 0-3% faster); any k is valid since SAFE-03. The table value is an earlier x86-64 measurement.

³⁹ Flash is dominated by the optional fixed-base Lim-Lee comb tables for `SSFECScalarMulBase{P256,P384}` (~12 KB rodata combined at the default `SSF_EC_FIXED_BASE_COMB_H = 6`). The NIST curve parameter constants (six `SSFBN_t` per curve — `p`, `a`, `b`, `gₓ`, `gᵧ`, `n`) are sized to the curve's actual limb count (8 limbs / 32 bytes for P-256, 12 limbs / 48 bytes for P-384) and do NOT scale with `SSF_BN_CONFIG_MAX_BITS` — the rodata cost is ~0.5 KB combined regardless of the BN cap. Disabling `SSF_EC_CONFIG_ENABLE_P384` auto-disables `SSF_EC_CONFIG_FIXED_BASE_P384` and drops ~6 KB; setting `SSF_EC_FIXED_BASE_COMB_H = 4` shrinks the remaining tables to ~2.6 KB at a ~22 % runtime cost in `[k]G`.

⁴⁰ Peak is in `SSFECScalarMul`. ssfec.c's own locals are sized at `SSF_EC_MAX_LIMBS` (8 / 12 limbs for P-256 / P-384), NOT `SSF_BN_MAX_LIMBS` — so the EC-layer frames are independent of the BN cap (a few hundred bytes total: two `SSFECPoint_t` outer + six `SSFBN_t` working values inside `_SSFECPointAddFull`). The field multiply (`SSFBNModMulNISTPrime`, with no generic fallback to link or to appear in the call graph, OPTIMIZE BN-08) and add (`SSFBNModAdd`) size their scratch at curve width as well (OPTIMIZE BN-O6), so the scalar-multiply chain no longer scales with the BN cap: on Cortex-M4 (arm-none-eabi-gcc -Os, reachable call-graph peak, default RSA-4096 cap) `SSFECScalarMul` is about 6.7 KB and `SSFECScalarMulDualBase` about 9.2 KB, down from 9.6 KB and 12.1 KB. The table value is an earlier x86-64 measurement.

⁴¹ Requires ECC and BN modules; figure is for sign / verify / ECDH orchestration, RFC 6979 deterministic-nonce HMAC-DRBG, and DER signature codec only. Key-gen pulls in [`ssfprng`](_crypto/ssfprng.md) too.

⁴² Peak is the scalar multiply. Every modular inverse and mod-n product in ssfec / ssfecdsa runs at curve width through `SSFBNModInvSmall` / `SSFBNModMulSmall` (OPTIMIZE EC-O3), whose storage is sized by `SSF_BN_SMALL_MAX_LIMBS` rather than the BN cap, and the field arithmetic is curve-width too (footnote ⁴⁰). On Cortex-M4 (arm-none-eabi-gcc -Os, reachable call-graph peak, default RSA-4096 cap) that is about 7.8 KB for verify (the dual scalar multiply), 6.1 KB for sign, 5.6 KB for ECDH and 5.1 KB for keygen, down from about 18 KB when the inverse ran through the full-width `SSFBNModExp`. The table value is an earlier x86-64 measurement. Verify was refactored in 2026 into three helpers (`_SSFECDSAVerifyInit`, `_SSFECDSAVerifyGetR`, `_SSFECDSAVerifyCheckR`) so that stage-local `SSFBN_t`s (`s`, `e`, `w` in Init; `G` in GetR; `Rx`, `Ry`, `v` in CheckR) are released at helper boundaries and don't compound with the deep scalar-multiply chain. ssfecdsa.c also sizes its `SSFBN_t` and `SSFECPoint_t` locals at `SSF_EC_MAX_LIMBS` (curve-specific 8 / 12 limbs), so the ECDSA-layer frames are independent of `SSF_BN_CONFIG_MAX_BITS`. `SSFECDSASign` uses `SSFECScalarMul` (not Dual) and peaks below Verify; `SSFECDHComputeSecret` peaks lower still.

⁴³ No `ssfbn` or `ssfec` dependency. GF(2²⁵⁵−19) arithmetic over 8 × 32-bit limbs (`SSFFE25519_t` = 32 B) from the internal `ssffe25519` module, which ssfed25519 shares (OPTIMIZE FE-O2: a build with both links one copy, about 0.7 KB less on Cortex-M4; a build with only one module carries about 0.1-0.2 KB more than the former private copy), a constant-time Montgomery ladder, one 32-byte field-prime constant, no lookup tables. Flash is largely independent of other config knobs.

⁴⁴ Peak is set by the post-call stack scrub: `SSF_X25519_CONFIG_STACK_SCRUB_SIZE` (default 1536 B) plus a small entry frame, measured ~1.6 KB (gcc x86-64, `-O0`..`-O3`). With `SSF_X25519_CONFIG_ENABLE_STACK_SCRUB` set to 0 the peak is the ladder chain itself (`_SSFX25519ScalarMul`'s field-element locals plus the nested `SSFFE25519Inv` / `SSFFE25519Mul` frames), measured ~1.0-1.3 KB. Fixed regardless of `SSF_BN_CONFIG_MAX_BITS` (this module does not use `ssfbn`).

⁴⁵ Requires SHA-512 from `ssfsha2` and the GF(2²⁵⁵−19) field arithmetic of the internal `ssffe25519` module (shared with ssfx25519, footnote ⁴³); own twisted-Edwards point arithmetic and scalar-field reduction mod `L`, no `ssfbn` dependency. No precomputed base-point table — Sign and Verify compute scalar multiplication from the base point by double-and-add on demand. Flash is independent of `SSF_BN_CONFIG_MAX_BITS`. Measured text: x86-64 `-Os` 7.2 KB, Cortex-M4 4.3 KB, Cortex-M0+ 4.7 KB (arm-none-eabi-gcc `-Os`); the scalar arithmetic mod `L` is one loop-based reduction shared by reduce and multiply-add (OPTIMIZE ED-O1), replacing ref10's unrolled code (previously 15.2 / 15.8 / 18.1 KB).

⁴⁶ Peak is along the Sign path: Sign's own ~1 KB frame (`h`, `r_hash`, `hram`, `a`, `nonce`, a `_ge_t R` and a full `SSFSHA2_64Context_t`) plus the verify-after-sign chain, whose SHA-512 block processing is the deepest callee (footnote ¹³); measured ~2.4-3.3 KB (gcc x86-64, `-O0`..`-O3`), 2.5 KB on Cortex-M4 (arm-none-eabi-gcc `-Os`, call graph). The optional stack scrub (`SSF_ED25519_CONFIG_STACK_SCRUB_SIZE`, default 1536 B) runs within that envelope, so disabling it does not lower the peak. Verify alone is lower. Fixed regardless of `SSF_BN_CONFIG_MAX_BITS`.

⁴⁷ Requires BN, SHA-2, ASN.1, and PRNG modules; figure is for the RSA module itself — key parsing, PKCS#1 v1.5 + PSS padding, MGF1, CRT dispatch, prime generation, and Miller-Rabin. Disabling `SSF_RSA_CONFIG_ENABLE_KEYGEN` removes ~3 KB; disabling either signature scheme removes another ~1–2 KB.

⁴⁸ Peaks (Cortex-M4, arm-none-eabi-gcc -Os, call graph): at the default RSA-4096-capable configuration, RSA-2048 PKCS#1 sign about 9.1 KB, PSS sign 9.3 KB, key generation 9.2 KB, verify 3.9 KB (PSS 4.2 KB; 3.4 and 3.7 KB when the public exponent is 65537 or another `2^k + 1`), private-key validation 8.4 KB; in an RSA-2048-only build (`SSF_RSA_CONFIG_ENABLE_3072` and `_4096` = 0) 4.9, 5.2, 5.0 and 2.1 KB (2.5 KB). Stack is fixed at compile time by the largest enabled key size, not by the key in use. The sign chain is `SSFRSASignPKCS1` (`n`, `e`, `p`, `q` decoded at modulus / prime width; `dp`, `dq`, `qInv` and the encoded message are read where they lie, in the key DER and the `sig` buffer) → `_SSFRSAPrivateOpCRT` (CRT and blinding values in three reused modulus-width buffers, the prime-sized ones side by side in one of them) → `SSFBNModInvCT` (the blinding inverse) or, within 0.1 KB of it at the default window, `SSFBNModExpHalf` (the exponentiation at prime width, OPTIMIZE BN-01; footnote ³⁸); key generation's peak runs through the prime-width Miller-Rabin exponentiation under `SSFBNGenPrimeHalf`. Neither links extended Euclid: signing's blinding inverse and keygen's `q⁻¹ mod p` are the constant-time safegcd `SSFBNModInvCT`, and keygen derives `d` from λ(n) directly (OPTIMIZE BN-07). Locals are sized from `SSF_RSA_MAX_KEY_BITS`, not the BN cap (OPTIMIZE RSA-STK). Verify is the cheapest because `e = 65537` is only 17 bits. The table value is an earlier x86-64 measurement.

⁴⁹ Requires HMAC, SHA-2, and one or more AEAD backends (AES-GCM / AES-CCM / ChaCha20-Poly1305); figure is for the TLS 1.3 primitives themselves — HKDF-Expand-Label, Derive-Secret, traffic-key derivation, transcript hash wrappers, and record-layer nonce construction + AEAD dispatch. No handshake state machine, certificate validation, or transport I/O is included.

⁶⁰ Peak is chain verification: `SSFX509VerifyChainPurpose`, which carries the ssfx509 chain peak (footnote ⁵⁸) and the signature primitives, under a slim verifier frame (the chain arrays). The parsed signer `SSFX509Cert_t` (~1 KB on 32-bit targets, ~1.6 KB on 64-bit) and the `SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN` (default 512 B) re-tagging buffer live only in helpers that run before and after it (OPTIMIZE CMS-01). About 10.2 KB on Cortex-M4 (arm-none-eabi-gcc -Os, reachable call-graph peak) at every RSA cap (the ECDSA check is the deepest); raising `SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN` grows only the signature step's frame, which sits about 0.5 KB below that peak at the defaults. `SSFCMSParse` alone peaks at a few hundred bytes. Requires ASN.1, X.509, SHA-2, crypt and whichever of ECDSA / RSA / Ed25519 the signatures use.

⁶¹ The only static state is the trace callback, its user pointer, and an internal adapter pointer installed by `SSFCMSSetTraceCtx` (three pointers, compiled out when `SSF_TLS_CONFIG_ENABLE_TRACE` is `0`). Parsing and verification hold all state in caller-supplied structures and on the stack.

⁶² Whole module linked: Cortex-M4 2,080 B, Cortex-M0+ 1,972 B (arm-none-eabi-gcc `-Os`, `--gc-sections`); an image that calls only `SSFSHA3_256()` links 1.8 KB, only `SSFSHAKE128()` 1.8 KB. About 250 B of that is constant tables (24 round constants, the rho and pi orders, a mod-5 table). Written for size: one Keccak-f[1600] permutation is about 51,000 instructions on Thumb-2 and 74,000 on ARMv6-M (QEMU counts, `-Os`), one per 72 to 168 bytes of input or SHAKE output by rate, so SHA3-256 costs about 6.5 times SHA-256 per byte on 32-bit ARM. Constant time; no static state. Figures in [ssfsha3.md](_crypto/ssfsha3.md#cost).

⁶³ Peak is the one-shot `SSFSHA3()` / `SSFSHA3Shake()`: a 216 B `SSFSHA3Context_t` on its own frame plus the permutation's 152 B of temporaries; 456 B on Cortex-M4, 464 B on Cortex-M0+ (arm-none-eabi-gcc `-Os`, static call graph; confirmed by stack painting under QEMU). The incremental API with a caller-owned context peaks at 208-224 B below the caller.

⁵⁰ Peak is inherited from whichever AEAD backend the active cipher suite selects. All five supported suites now have comparable stack footprints in the few-hundred-byte range: AES-GCM and AES-CCM routes through the AES-backed dispatch (~450 B peak, dominated by the AES key schedule), and the ChaCha20-Poly1305 route (~400 B peak, dominated by the Poly1305 context and the ChaCha20 working state after the 2025 streaming refactor). The key-schedule and transcript-hash primitives on their own stay under ~1 KB. Overall TLS 1.3 record-layer peak is ~1 KB regardless of cipher suite.

³⁴ Requires ChaCha20 and Poly1305 modules; figure is for AEAD orchestration and the `_SSFChaCha20Poly1305ComputeTag` construction helper only.

³⁵ `_SSFChaCha20Poly1305ComputeTag` now streams the `auth ‖ pad ‖ ct ‖ pad ‖ lengths` construction through the incremental Poly1305 Begin/Update/End interface rather than materialising the full concatenation on the stack. Peak is ~`sizeof(SSFPoly1305Context_t)` (~100 B) + the per-message one-time-key buffer (32 B) + the nested ChaCha20 frame's working state — total ~400 B, independent of record size. (Before the 2025 refactor to the streaming Poly1305 API, the construction buffer was configurable via `SSF_CCP_POLY1305_MAX_INPUT` and defaulted to 17408 B.)

#### [Storage](_storage/README.md)

Reliable non-volatile storage with versioning and integrity checking for configuration data.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Storage](_storage/README.md) | Version-controlled interface for reliably storing configuration to NV storage | ~1.2 KB | — | ~100 B | — | Yes |

#### [Finite State Machine](_fsm/README.md)

Event-driven state machine framework suitable for both bare-metal and RTOS environments.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Finite State Machine](_fsm/README.md) | Event-driven finite state machine framework with optional RTOS integration | ~2.5 KB | ~150 B⁷ | ~64 B | yes¹⁶ | No¹⁹ |

⁷ Static RAM scales with `SSF_SM_MAX` (number of configured state machines). Estimate is for the default single-SM configuration; excludes user-supplied event and timer pool memory.

¹⁶ Events and timers are allocated from user-configured fixed-size pools (no heap). System `malloc` is called only when an event carries a data payload larger than `sizeof(pointer)` (4 B on ARM).

¹⁹ Enable `SSF_CONFIG_ENABLE_THREAD_SUPPORT` and implement the corresponding synchronization macros in `ssfport.h` to make this module safe for concurrent multi-context use.

#### [Debug](_debug/README.md)

Debug and diagnostic interfaces for runtime tracing.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Debug Trace](_debug/ssftrace.md) | FIFO-backed debug trace buffer with automatic oldest-byte discard and optional mutex protection | ~200 B | — | ~48 B | — | Yes²⁰ |

²⁰ Each `SSFTrace_t` instance is independent. When `SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1`, the macros acquire and release a per-instance mutex around each access, making concurrent use from multiple contexts safe.

#### [OS Abstraction](_osal/README.md)

OS abstraction layer interfaces — primitives that wrap platform-specific threading, synchronization, and scheduling so application code can stay platform-neutral.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Low-Priority Task Queue](_osal/ssflptask.md) | Singleton FIFO worker-thread queue for offloading blocking / CPU-intensive work from the main loop; FIFO order, bounded queue depth, optional completion callback | ~1.2 KB | ~450 B⁵³ | ~120 B⁵⁴ | — | Yes⁵⁵ |

⁵³ Static RAM scales with `SSF_LPTASK_CONFIG_MAX_QUEUE_DEPTH` (default `8`). Holds an entry pool sized at the depth (~36 B per entry on 32-bit), two `SSFLL_t` lists, the queue mutex, and the worker-wake primitive (semaphore on Windows; `pthread_cond` + `pthread_mutex` on POSIX). Setting the depth to `2` cuts the entry pool to ~80 B; setting it to `32` raises it to ~1.2 KB.

⁵⁴ Framework-level peak; the user-supplied `workFn(ctx)` and `completeFn(ctx)` add their own peaks on top, executed in the worker-thread context.

⁵⁵ Singleton — one process-wide queue, no per-instance handle. The public API is thread-safe (operations protected by an internal mutex). Multiple priority queues require multiple application-layer worker threads, each with its own [`ssfll`](_struct/ssfll.md)-based queue.

#### [Time](_time/README.md)

Time management interfaces covering raw tick time, calendar conversion, and ISO 8601 string formatting.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [RTC](_time/ssfrtc.md) | Unix time real-time clock interface | ~900 B | ~20 B⁸ | ~48 B | — | Yes¹⁸ |
| [Date/Time](_time/ssfdtime.md) | Unix time to calendar date/time struct conversion | ~1.6 KB | — | ~96 B | — | Yes |
| [ISO 8601](_time/ssfiso8601.md) | ISO 8601 date/time string formatting and parsing with timezone support | ~1.8 KB | — | ~120 B | — | Yes |

#### [User Interface](_ui/README.md)

User-facing input parsing and presentation interfaces.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Argv Parser](_ui/ssfargv.md) | BETA: Command line string to gobj parser with `/opt val`, `//opt`, and backslash-escaped argument support | ~2 KB | — | ~120 B²¹ | yes²² | Yes |
| [CLI Framework](_ui/ssfcli.md) | BETA: Interactive CLI with command registration, argv dispatch, command history, and built-in help | ~2.5 KB | — | ~200 B²⁵ | yes²² | Yes²⁴ |
| [VT100 Line Editor](_ui/ssfvted.md) | BETA: ANSI/VT100 terminal line editor with cursor movement, character insert/delete, backspace, and configurable prompt | ~1.5 KB | — | ~80 B²³ | — | Yes²⁴ |

²¹ Excludes the recursive cost of `SSFGObjFindPath` if used by the caller to walk the result tree.

²² Each `SSFArgvInit` call allocates one mutable copy of the input command line via `SSF_MALLOC` (freed before return) plus per-node `SSFGObj_t` allocations (~48 B per cmd / opts / args / per-opt / per-arg) via `ssfgobj`. The full result tree is freed by `SSFArgvDeInit`.

²³ Peak stack is dominated by `strlen` calls after buffer mutations; bounded by `lineSize`. The escape-decoder state machine itself uses only a handful of bytes on the stack.

²⁴ Each `SSFVTEdContext_t` is fully self-contained and holds no shared state. Multiple independent contexts can be driven concurrently from separate threads; a single context must be accessed from only one thread at a time.

²⁵ Peak stack is dominated by the `SSFArgvInit` call inside `SSFCLIProcessChar` (local gobj pointers, path array, and the argv parser's own stack frame). Excludes the recursive cost of `SSFGObjFindPath` and the caller's command handler.

⁸ RTC static RAM holds two initialization flags and two 64-bit tick reference values.

¹⁵ Each `SSFGObjInit` call allocates one `SSFGObj_t` node struct (~48 B) via system `malloc`. `SSFGObjSetLabel` and `SSFGObjSet*` add further per-field allocations for labels and value data.

¹⁸ Concurrent calls to `SSFRTCGetUnixNow` from multiple contexts are safe (read-only after init). Enable `SSF_CONFIG_ENABLE_THREAD_SUPPORT` if `SSFRTCSetUnixNow` may be called concurrently with `SSFRTCGetUnixNow`.

⁵¹ Plus the caller's compare function, called during insertion.

⁵² Peak stack is in the time decoders (`SSFASN1DecGetTime`, `SSFASN1DecGetDateTime`) — the frame holds a `SSFDTimeStruct_t` (~32 B) plus a handful of `uint32_t` field locals (year/month/day/hour/minute/second) plus the parent TLV cursor. All other decoders peak well under this; the encoder pass uses a smaller frame.

<a id="conclusion"></a>

## Conclusion

I built this framework for primarily myself, although I hope you can find a good use for it.

Special thanks to my son, Calvin, for researching, implementing, and debugging the AES Block and AES-GCM interfaces!

Drop me a line if you have a question or comment.

Jim Higgins

President

Supurloop Software

jim@supurloop.com
