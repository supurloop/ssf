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

This framework has been successfully ported and unit tested on the following platforms: Windows Visual Studio 32/64-bit, Linux 32/64-bit (GCC), MAC OS X, PIC32 (XC32), PIC24 (XC16), MSP430 (TI 15.12.3.LTS), and many others. A port supplies the functions in [`ssfport.c`](docs/ssfport.md) and sets options in its own header ([Configuring SSF](#configuring-ssf)); no other SSF file changes.

The code will compile cleanly and not report any analyzer(Lint) warnings under Windows in Visual Studio using the unittest/ssf.sln solution file.
The code will compile cleanly under Linux. unittest/build-linux.sh will create the ssf executable in the unittest directory.
The code will compile cleanly under OS X. unittest/build-macos.sh will create the ssf executable in the unittest directory.

The Windows, Linux, and Mac OS builds are setup to output all compiler warnings.

For other platforms there are only a few essential tasks that must be completed:

-   Copy the top level source files and some or all of the submodules into your project sources and add them to your build environment.
-   In your option file set SSF_TICKS_PER_SEC to the number of system ticks per second on your platform.
-   Map SSFPortGetTick64() to an existing function that returns the number of system ticks since boot, or
    implement SSFPortGetTick64() in ssfport.c if a simple mapping is not possible.
-   Check the byte order settings (SSF_CONFIG_BYTE_ORDER_MACROS, SSF_CONFIG_LITTLE_ENDIAN in [ssfport](docs/ssfport.md)); set them in your option file if the defaults are wrong for your target.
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

<a id="configuring-ssf"></a>

## Configuring SSF

Every option has its default in `ssfport.h` or `_opt/<module>_opt.h`, behind `#ifndef`. Do not
edit those files. Put your values in one header in your own repository and name it on the
compiler command line:

```
-DSSF_CONFIG_USER_FILE=\"app_ssf_opt.h\"
```

`ssfport.h` includes it before any default, so your values win and taking a new SSF release is a
replace of the SSF tree with no merge. Without the `-D` every default applies.

<!-- doccheck: skip a user option file is included through SSF_CONFIG_USER_FILE, before ssfport.h -->
```c
/* app_ssf_opt.h */
#define SSF_TICKS_PER_SEC (100ull)              /* ssfport */
#define SSF_CONFIG_ENABLE_THREAD_SUPPORT (0u)   /* ssfport: bare metal */
#define SSF_CONFIG_RSA_UNIT_TEST (0u)           /* ssfport: one per module; 0 in production */
#define SSF_FS_SECTOR_SIZE (65536u)             /* _opt/ssffs_opt.h */
#define SSF_SM_USER_MACHINES SSF_SM_APP_MAIN,   /* ssfsm: the application's machines */
#define SSF_SM_USER_EVENTS SSF_SM_EVENT_APP_GO, SSF_SM_EVENT_APP_STOP,
```

- Each module's options are in the Configuration table of its doc. Values marked derived are
  computed from others; do not set them.
- A misspelled option, or one a newer SSF renamed or dropped, is silently ignored by the build.
  [`tools/optcheck/run.sh`](tools/optcheck/run.sh) `--user app_ssf_opt.h` lists every `SSF*`
  name your file defines that SSF does not read, with the closest known name; run it after
  each SSF update.
- Port code replaces a whole group: define the first macro and SSF skips its own block, so the
  rest of the group must be defined too.

| Define | Also define | Replaces |
|--------|-------------|----------|
| `SSF_MUTEX_DECLARATION` | `SSFMutex_t`, `SSF_MUTEX_INIT`, `_DEINIT`, `_ACQUIRE`, `_RELEASE` | The Windows / pthread mutex ([ssfport](docs/ssfport.md)) |
| `SSFPortGetTick64` | | The tick function, as a macro |
| `SSF_SM_THREAD_WAKE_DECLARATION` | `SSF_SM_THREAD_WAKE_INIT`, `_DEINIT`, `_POST`, `_WAIT` | ssfsm's wake semaphore ([ssfsm](_fsm/README.md#configuration)) |
| `SSF_LPTASK_THREAD_WAKE_DECLARATION` | `SSF_LPTASK_THREAD_WAKE_INIT`, `_DEINIT`, `_POST`, `_WAIT` | ssflptask's worker wake |
| `SSF_MAIN_THREAD_WAKE_DECLARATION` | `SSF_MAIN_THREAD_WAKE_INIT`, `_DEINIT`, `_POST` (`_FD`, `_DRAIN` if used) | ssflptask's main-loop wake |
| `SSF_CFG_ERASE_STORAGE` | `SSF_CFG_WRITE_STORAGE`, `SSF_CFG_READ_STORAGE`; `SSF_CFG_ENABLE_STORAGE_RAM` `0` | ssfcfg's blank-storage stubs ([ssfcfg](docs/_storage/ssfcfg.md)) |
| `SSF_RTC_WRITE` | `SSF_RTC_READ`; `SSF_RTC_ENABLE_SIM` `0` | ssfrtc's empty device macros ([ssfrtc](docs/_time/ssfrtc.md)) |

- `ssfport.c` holds the port's functions (`SSFPortAssert()`, `SSFPortGetTick64()`,
  `SSFPortGetEntropy()`); keep your own copy with your sources and build it instead.

<a id="interfaces"></a>

## Interfaces

> **Resource figures** are measured on ARM Cortex-M4 (Thumb-2) with arm-none-eabi-gcc 15.2 at
> `-Os`, thread support off, by [`tools/stack-usage/ranges.py`](tools/stack-usage/ranges.py). A range runs from the
> smallest configuration of the module's `_opt` levers that still does its job (optional
> features off) to the largest one the tests exercise; the module doc's Resources section names
> the levers. **Flash** is the module's own code, constants and initialized data; its SSF
> dependencies are counted in their own rows. **Static RAM** is memory the module itself holds
> for the life of the program; objects and buffers the caller owns are excluded. **Peak Stack**
> is the deepest call chain of any public function, dependencies included; a call through a
> function pointer (an application callback, a transport) adds that function's own stack.
> **Heap** says whether the module allocates at run time; its module doc gives the typical
> amount and the formula.
> **n/a** marks a module that needs an operating system (threads or sockets) and is not measured.
> **Reentrant** indicates whether the module can be safely called from independent execution
> contexts simultaneously — i.e., it holds no shared mutable state between calls.

#### [Data Structures](_struct/README.md)

Efficient data structure primitives for embedded systems, designed to avoid dynamic memory fragmentation and catch misuse at runtime.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Byte FIFO](docs/_struct/ssfbfifo.md) | Interrupt-safe byte FIFO with single-byte and multi-byte put/get | 510–780 B | — | 16 B | — | Yes |
| [Linked List](docs/_struct/ssfll.md) | Doubly-linked list supporting FIFO and stack behaviors | 700 B | — | 24 B | — | Yes |
| [Sorted Linked List](docs/_struct/ssfsll.md) | Doubly-linked list with caller-supplied comparison + ascending/descending sort order | 910 B | — | 24 B | — | Yes |
| [Memory Pool](docs/_struct/ssfmpool.md) | Fixed-size block memory pool with no fragmentation | 670 B | — | 56 B | [Yes](docs/_struct/ssfmpool.md#resources) | Yes |
| [Heap](docs/_struct/ssfheap.md) | Integrity-checked heap with double-free detection and mark-based ownership tracking | 1.8 KB | — | 160 B | — | No¹⁹ |

#### [Codecs](_codec/README.md)

Encoding and decoding interfaces for common data formats, all with strict buffer size enforcement and null-terminated output guarantees.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [ASN.1 DER](docs/_codec/ssfasn1.md) | ASN.1 DER encoder/decoder (zero-copy decode + measure-then-write encode; X.509 / PKCS#1 / SEC 1 wire formats) | 5.0 KB | — | 200–220 B | — | Yes |
| [X.509](docs/_codec/ssfx509.md) | X.509 v3 certificate parser (zero-copy), generator, PKCS#10 CSR generator, and RFC 5280 chain verifier (ECDSA / RSA / Ed25519 / HSS-LMS / ML-DSA / SLH-DSA, name constraints, hostname matching), public key files | 18.1–19.1 KB | — | 5.8–10.0 KB | — | Yes⁵⁹ |
| [PEM](docs/_codec/ssfpem.md) | RFC 7468 PEM block decoder and encoder (multi-block buffers, strict Base64, OpenSSL line layout, output wiped on failure) | 1.3 KB | — | 150 B | — | Yes |
| [Private Key](docs/_codec/ssfpkey.md) | Private key codec: PKCS#8 / SEC 1 / PKCS#1 in PEM or DER (RSA, P-256, P-384, Ed25519; ML-DSA decode only), validated, public key checked; EC key from a raw scalar, ML-DSA key from its seed; encoder writes the OpenSSL layouts | 3.6–4.4 KB | — | 4.6–8.5 KB | — | Yes |
| [Base64](docs/_codec/ssfbase64.md) | Base64 encoder/decoder | 760 B | — | 76 B | — | Yes |
| [Base64URL](docs/_codec/ssfbase64url.md) | RFC 4648 §5 URL-safe Base64 encoder/decoder (unpadded output, strict decode; JWT convention) | 500–510 B | — | 400 B–1.1 KB | — | Yes |
| [Hex ASCII](docs/_codec/ssfhex.md) | Binary-to-hex ASCII encoder/decoder | 480 B | — | 48 B | — | Yes |
| [JSON](docs/_codec/ssfjson.md) | JSON parser/generator with path-based field access | 4.2–6.2 KB | — | 1.1–3.6 KB | [Yes](docs/_codec/ssfjson.md#resources) | Yes |
| [TLV](docs/_codec/ssftlv.md) | Type-Length-Value encoder/decoder | 420–900 B | — | 32–40 B | — | Yes |
| [INI](docs/_codec/ssfini.md) | INI file parser/generator | 2.0–2.8 KB | — | 220 B–1.1 KB | [Yes](docs/_codec/ssfini.md#resources) | Yes |
| [UBJSON](docs/_codec/ssfubjson.md) | Universal Binary JSON parser/generator | 4.4 KB | — | 1.4 KB | — | Yes |
| [Decimal](docs/_codec/ssfdec.md) | Integer-to-decimal string converter | 1.8 KB | — | 170 B | — | Yes |
| [Safe Strings](docs/_codec/ssfstr.md) | Safe C string interface replacing crash-prone standard functions | 830 B | — | 48 B | — | Yes |
| [UTF-8](docs/_codec/ssfutf8.md) | Strict RFC 3629 UTF-8 validator, decoder and encoder; UTF-16 surrogate pair joining | 550 B | — | 56 B | — | Yes |
| [URI](docs/_codec/ssfuri.md) | Strict RFC 3986 URI parser (zero-copy components, IPv4/IPv6 hosts), http(s) URI to host/port/target (RFC 9110 4.2), reference resolution, dot-segment removal, percent codec | 3.7 KB | — | 240 B | — | Yes |
| [Pattern Matching](docs/_codec/ssfmatch.md) | Case-insensitive compare, `*`/`?` glob, URI path templates with `{param}` extraction | 600 B | — | 32 B | — | Yes |
| [Generic Object](docs/_codec/ssfgobj.md) | BETA: Hierarchical generic object parser/generator for cross-codec in-memory representation | 2.3 KB | — | 220–280 B | [Yes](docs/_codec/ssfgobj.md#resources) | Yes¹⁷ |

⁵⁹ The only static state is the trace callback, its user pointer, and an internal adapter pointer installed by `SSFX509SetTraceCtx` (three pointers, compiled out when `SSF_TLS_CONFIG_ENABLE_TRACE` is `0`). Parsing, generation, and verification hold all state in caller-supplied structures and on the stack, so they are safe to run concurrently as long as the trace callback is not changed while verifications are in flight.

¹⁷ No shared mutable state in production builds. Reentrancy depends on the platform `malloc`/`free` implementation; most production C libraries provide thread-safe allocators.

#### [Error Detection Codes (EDC)](_edc/README.md)

Data integrity interfaces for detecting transmission and storage errors.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Fletcher Checksum](docs/_edc/ssffcsum.md) | 16-bit Fletcher checksum | 88 B | — | 16 B | — | Yes |
| [CRC-16](docs/_edc/ssfcrc16.md) | 16-bit CRC (XMODEM/CCITT-16) | 580 B | — | 8 B | — | Yes |
| [CRC-32](docs/_edc/ssfcrc32.md) | 32-bit CRC (CCITT-32) | 1.1 KB | — | 8 B | — | Yes |

#### [Error Correction Codes (ECC)](_ecc/README.md)

Forward error correction for recovering data corrupted during transmission or storage.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Reed-Solomon](_ecc/README.md) | Reed-Solomon forward error correction encoder/decoder | 1.8–7.2 KB | — | 800 B–2.3 KB | — | Yes |

#### [Cryptography](_crypto/README.md)

Cryptographic primitives for hashing, encryption, and random number generation.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [SHA-1](docs/_crypto/ssfsha1.md) | SHA-1 hash (RFC 3174; legacy-protocol use only — e.g., RFC 6455 WebSocket handshake) | 840 B | — | 520 B | — | Yes |
| [SHA-2](docs/_crypto/ssfsha2.md) | SHA-2 hash (SHA-224/256/384/512/512-224/512-256), one-shot and incremental | 3.8 KB | — | 1.2 KB | — | Yes |
| [SHA-3](docs/_crypto/ssfsha3.md) | SHA-3 hash (SHA3-224/256/384/512) and SHAKE128/256 XOF (FIPS 202), one-shot and incremental; public sponge and Keccak-f[1600] for other Keccak functions | 2.2–3.2 KB | — | 460–590 B | — | Yes |
| [ML-KEM](docs/_crypto/ssfmlkem.md) | ML-KEM post-quantum key encapsulation (FIPS 203), ML-KEM-512/768/1024, with the FIPS 203 input checks; keys as a 64-byte seed or expanded | 4.6–4.7 KB | — | 3.8–5.0 KB | — | Yes |
| [ML-DSA](docs/_crypto/ssfmldsa.md) | ML-DSA post-quantum digital signatures (FIPS 204), ML-DSA-44/65/87: key generation, signing and verification, one-shot and streaming; keys as a 32-byte seed or expanded; verify-only option | 3.8–8.2 KB | — | 4.5–17.0 KB | — | Yes |
| [LMS / HSS](docs/_crypto/ssflms.md) | LMS / HSS post-quantum hash-based signature verification (RFC 8554, RFC 9858, NIST SP 800-208), SHA-256, SHA-256/192 and SHAKE256 families, up to 8 levels, one-shot and streaming | 1.7–2.4 KB | — | 1.1–1.4 KB | — | Yes |
| [SLH-DSA](docs/_crypto/ssfslhdsa.md) | SLH-DSA post-quantum hash-based signature verification (FIPS 205), all twelve SHA2 and SHAKE sets, one-shot and streaming | 2.9–3.0 KB | — | 2.5 KB | — | Yes |
| [AES](docs/_crypto/ssfaes.md) | AES block cipher (128/192/256-bit key) | 2.9 KB | — | 420 B | — | Yes |
| [AES-GCM](docs/_crypto/ssfaesgcm.md) | AES-GCM authenticated encryption/decryption | 2.9 KB | — | 540 B | — | Yes |
| [AES-CCM](docs/_crypto/ssfaesccm.md) | AES-CCM AEAD (RFC 3610, NIST SP 800-38C) | 1.4 KB | — | 530 B | — | Yes |
| [AES-CTR](docs/_crypto/ssfaesctr.md) | AES-CTR confidentiality-only stream cipher (NIST SP 800-38A §6.5) | 500 B | — | 460 B | — | Yes |
| [AES-CMAC](docs/_crypto/ssfaescmac.md) | AES-CMAC message authentication (RFC 4493, NIST SP 800-38B), AES-128/192/256, one-shot and incremental | 880 B | — | 480 B | — | Yes |
| [AES-SIV](docs/_crypto/ssfaessiv.md) | AES-SIV deterministic, nonce-misuse-resistant AEAD (RFC 5297), 256/384/512-bit keys, with tag-only and streaming CTR | 1.4 KB | — | 580 B | — | Yes |
| [HMAC](docs/_crypto/ssfhmac.md) | HMAC (RFC 2104) keyed-hash MAC over SHA-1 / SHA-256 / SHA-384 / SHA-512, optionally SHA3-224..512 | 950 B–1.0 KB | — | 1.9 KB | — | Yes |
| [HKDF](docs/_crypto/ssfhkdf.md) | HKDF (RFC 5869) HMAC-based extract-and-expand key derivation | 570 B | — | 2.1–2.2 KB | — | Yes |
| [Poly1305](docs/_crypto/ssfpoly1305.md) | Poly1305 one-time MAC (RFC 8439) | 1.5 KB | — | 280 B | — | Yes |
| [ChaCha20](docs/_crypto/ssfchacha20.md) | ChaCha20 stream cipher (RFC 8439) | 890 B | — | 290 B | — | Yes |
| [ChaCha20-Poly1305](docs/_crypto/ssfchacha20poly1305.md) | ChaCha20-Poly1305 AEAD (RFC 8439) | 710 B | — | 430 B | — | Yes |
| [Crypto Helpers](docs/_crypto/ssfcrypt.md) | Constant-time byte-buffer equality and secure zeroize for sensitive memory | 160 B | — | 24 B | — | Yes |
| [Big Number](docs/_crypto/ssfbn.md) | Multi-precision big-number arithmetic; foundation for RSA, ECC, and DH | 18–19 KB | — | 4.9–21 KB | — | Yes |
| [Elliptic Curve](docs/_crypto/ssfec.md) | NIST P-256 / P-384 point arithmetic (constant-time scalar mul, SEC 1 codec) | 4.6–17 KB | — | 3.3–6.6 KB | — | Yes |
| [ECDSA / ECDH](docs/_crypto/ssfecdsa.md) | ECDSA signatures (RFC 6979 deterministic) + ECDH over NIST P-256 / P-384 | 1.8–3.8 KB | — | 3.6–8.3 KB | — | Yes |
| [X25519](docs/_crypto/ssfx25519.md) | X25519 key agreement over Curve25519 (RFC 7748) — constant-time, no ssfbn dependency | 2.0 KB | — | 860 B–1.5 KB | — | Yes |
| [Ed25519](docs/_crypto/ssfed25519.md) | Ed25519 signatures (RFC 8032 pure mode) — deterministic; uses SHA-512 from ssfsha2 | 4.5 KB | — | 2.6 KB | — | Yes |
| [RSA](docs/_crypto/ssfrsa.md) | RSA-2048/3072/4096 signatures (PKCS#1 v1.5 and PSS) + key generation; PKCS#1 DER key format | 3.7–7.4 KB | — | 4.8–13 KB | — | Yes |
| [CMS](docs/_crypto/ssfcms.md) | RFC 5652 CMS SignedData verifier (zero-copy parse; detached file signatures verified by digest or streamed; ECDSA / RSA / Ed25519 / HSS-LMS (RFC 9708) / ML-DSA (RFC 9882) / SLH-DSA (RFC 9814); SHAKE256 / SHAKE128 digests; RFC 6211 algorithm protection) | 6.7–6.9 KB | — | 6.1–10.3 KB | — | Yes⁶¹ |
| [TLS 1.3](docs/_crypto/ssftls.md) | TLS 1.3 core building blocks (key schedule, transcript hash, record layer); not a full TLS stack | 2.0 KB | — | 2.5 KB | — | Yes |
| [PRNG](docs/_crypto/ssfprng.md) | Cryptographically capable pseudo-random number generator | 360–390 B | — | 510–530 B | — | Yes |

⁶¹ The only static state is the trace callback, its user pointer, and an internal adapter pointer installed by `SSFCMSSetTraceCtx` (three pointers, compiled out when `SSF_TLS_CONFIG_ENABLE_TRACE` is `0`). Parsing and verification hold all state in caller-supplied structures and on the stack.

#### [Network](_net/README.md)

Non-blocking network protocol clients, an HTTP server, and the byte stream transports they run on (TCP/UDP, TLS 1.3, WebSocket).

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Transport Interface](_net/README.md#ssfnet-transport-interface) | Non-blocking byte stream transport interface every client and transport implements (header only) | — | — | — | — | — |
| [TCP/UDP Transport](_net/README.md#ssfnetsock-tcp-and-udp-transport) | Plaintext TCP or UDP over BSD sockets or Winsock, with non-blocking name resolution | n/a | n/a | n/a | — | No⁶⁵ |
| [TLS 1.3 Client](_net/README.md#ssftlsc-tls-13-client) | TLS 1.3 client transport (RFC 8446) over another transport; server and optional client certificates, ML-DSA included | 10.0–11.4 KB | — | 5.9–17.4 KB | — | Yes |
| [TLS 1.3 Server](docs/_net/ssftlsd.md) | TLS 1.3 server (RFC 8446) as a listener over another listener: HTTPS with the HTTP server; ALPN, optional client certificates, ML-DSA and hybrid groups included | 9.3–10.3 KB | — | 7.6–17.3 KB | — | Yes |
| [TLS Record](docs/_net/ssftlsrec.md) | TLS 1.3 record connection shared by the client and server: records, alerts, KeyUpdate, close_notify, certificate checks, trust store | 6.3–6.6 KB | — | 4.4–7.7 KB | — | Yes |
| [WebSocket](docs/_net/ssfnetws.md) | WebSocket client transport (RFC 6455): ws:// over TCP, wss:// over TLS | 3.7 KB | — | 770 B–2.2 KB | — | Yes |
| [HTTP Header](docs/_net/ssfhttphdr.md) | HTTP/1.1 request head builder, strict response head parser (RFC 9112), body framing checks and chunked codec | 7.1 KB | — | 230 B | — | Yes |
| [HTTP Client](docs/_net/ssfhttpc.md) | HTTP/1.1 client: several connections, plaintext, TLS or mutual TLS; keep-alive, retry, streamed bodies | 8.5–8.8 KB | 340 B–21 KB | 1.1–4.6 KB | [Yes](docs/_net/ssfhttpc.md#resources) | No⁶⁴ |
| [HTTP Server](docs/_net/ssfhttpd.md) | HTTP/1.1 server for browser (AJAX) apps: several listeners and connections, routes, streamed bodies, Server-Sent Events, CORS, static files | 11.5–16.4 KB | 2.1 KB–8.1 MB | 760 B–1.1 KB | — | No⁷³ |
| [MQTT Packet](docs/_net/ssfmqttc.md#resources) | MQTT 3.1.1 control packet framing, encoding and decoding | 2.8 KB | — | 170 B | — | Yes |
| [MQTT Client](docs/_net/ssfmqttc.md) | MQTT 3.1.1 client, QoS 0 and 1, single connection | 8.3 KB | 380 B | 480–510 B | [Yes](docs/_net/ssfmqttc.md#resources) | No⁶⁴ |
| [SNTP Client](docs/_net/ssfsntpc.md) | SNTPv4 client (RFC 5905) over UDP: up to 3 servers, failover, retry backoff, Kiss-o'-Death | 4.0–4.1 KB | 350 B–1.1 KB | 740–750 B | — | No⁶⁴ |
| [AWS Fleet Provisioning](docs/_net/ssfawsprov.md) | AWS IoT Core Fleet Provisioning over MQTT (CreateCertificateFromCsr, RegisterThing) | 8.7–8.9 KB | 32 B | 3.7–9.0 KB | — | No⁶⁴ |

⁶⁴ Singleton client driven by [ssfsm](_fsm/README.md): call it from the thread that runs `SSFSMTask()`.

⁶⁵ Instances share static name-lookup slots: use every instance from one thread.

⁷³ One server per build: call every SSFHTTPD function from the thread that calls `SSFHTTPDTask()`.

#### [Storage](_storage/README.md)

Reliable non-volatile storage with versioning and integrity checking for configuration data, files and logs.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Storage](docs/_storage/ssfcfg.md) | Versioned, CRC-checked configuration blocks in NV storage, one sector and one copy each; a power cut during a write can lose the block | 550–590 B | 4.0–12 KB | 140 B | — | Yes⁷⁴ |
| [Flash File System](docs/_storage/ssffs.md) | Power-fail-safe file system for small configuration files on NOR flash: atomic replace, previous-version fallback, wear levelling, optional AES-SIV encryption | 22.2–24.6 KB | — | 1.1–2.9 KB⁶⁸ | — | Yes⁶⁶ |
| [Flash Record Log](docs/_storage/ssffsr.md) | Power-fail-safe record log for event and data logging on NOR flash: atomic appends, a ring with even wear, persistent service cursors for uploaders, optional AES-CTR / AES-CMAC encryption | 12.2–14.9 KB | — | 1.1–2.9 KB⁷⁰ | — | Yes⁶⁹ |
| [NAND-to-NOR Layer](docs/_storage/ssfnand.md) | Runs the file system and record log unchanged on raw SLC NAND: whole-page writes, power-cut safe, bad-block retirement, ECC scrubbing, wear spread over the device | 9.2 KB | — | 512 B⁷¹ | — | Yes⁷² |
| [NOR Flash Simulator](docs/_storage/ssffssim.md) | Strict NOR flash simulator with power-cut and fault injection, for host builds and tests of the file system and record log | 5.7 KB | — | 700–720 B | — | No⁶⁷ |
| [SLC NAND Flash Simulator](docs/_storage/ssfnandsim.md) | Strict SLC NAND flash simulator with ECC, power-cut, fault and bad-block injection, for host builds and tests of the NAND-to-NOR layer | 4.0 KB | — | 640–656 B | — | No⁶⁷ |

⁶⁶ Each mounted volume has its own lock with `SSF_CONFIG_ENABLE_THREAD_SUPPORT` enabled; `SSFFSFormat()` takes none, and two volumes on one device need the port to lock the bus. See [ssffs Threads](docs/_storage/ssffs.md#notes).

⁶⁷ An instance has no lock; one `ssffs` or `ssffsr` volume per instance is safe because the volume lock covers it. An `ssfnandsim` instance has no lock either: serialize its calls.

⁶⁸ ssffs's own frames; add the port's program call. With [`ssffssim`](docs/_storage/ssffssim.md) as the port the measured peak is 1.8–2.9 KB, for up to 32 files. See [ssffs Resources](docs/_storage/ssffs.md#resources).

⁶⁹ Each mounted volume has its own lock with `SSF_CONFIG_ENABLE_THREAD_SUPPORT` enabled; a reader is used by one thread at a time; `SSFFSRFormat()` takes no lock, and two volumes on one device need the port to lock the bus. See [ssffsr Threads](docs/_storage/ssffsr.md#notes).

⁷⁰ ssffsr's own frames; add the port's program call. With [`ssffssim`](docs/_storage/ssffssim.md) as the port the measured peak is 1.8–2.9 KB. See [ssffsr Resources](docs/_storage/ssffsr.md#resources).

⁷¹ Without the port, which is called up to 456 B deep: add what its deepest call uses over 56 B. With [`ssfnandsim`](docs/_storage/ssfnandsim.md) as the port the measured peak is 1.0 KB. See [ssfnand Resources](docs/_storage/ssfnand.md#resources).

⁷² Each mounted instance has one lock with `SSF_CONFIG_ENABLE_THREAD_SUPPORT` enabled, held for each whole call; `SSFNANDFormat()` takes none. See [ssfnand Threads](docs/_storage/ssfnand.md#notes).

⁷⁴ One lock for the module with `SSF_CONFIG_ENABLE_THREAD_SUPPORT` enabled; without it, calls on the same block must not overlap, nor on different blocks unless the port's macros may. See [ssfcfg Notes](docs/_storage/ssfcfg.md#notes).

#### [Finite State Machine](_fsm/README.md)

Event-driven state machine framework suitable for both bare-metal and RTOS environments.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Finite State Machine](_fsm/README.md) | Event-driven finite state machine framework with optional RTOS integration | 2.8 KB | 170–670 B | 250 B | [Yes](_fsm/README.md#resources) | No¹⁹ |

¹⁹ Enable `SSF_CONFIG_ENABLE_THREAD_SUPPORT` and implement the corresponding synchronization macros in `ssfport.h` to make this module safe for concurrent multi-context use.

#### [Debug](_debug/README.md)

Debug and diagnostic interfaces for runtime tracing.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Debug Trace](docs/_debug/ssftrace.md) | FIFO-backed debug trace buffer with automatic oldest-byte discard and optional mutex protection | 150 B | — | 24 B | — | Yes²⁰ |

²⁰ Each `SSFTrace_t` instance is independent. When `SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1`, the macros acquire and release a per-instance mutex around each access, making concurrent use from multiple contexts safe.

#### [OS Abstraction](_osal/README.md)

OS abstraction layer interfaces — primitives that wrap platform-specific threading, synchronization, and scheduling so application code can stay platform-neutral.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Low-Priority Task Queue](docs/_osal/ssflptask.md) | Singleton FIFO worker-thread queue for offloading blocking / CPU-intensive work from the main loop; FIFO order, bounded queue depth, optional completion callback | n/a | n/a | n/a | — | Yes⁵⁵ |

⁵⁵ Singleton — one process-wide queue, no per-instance handle. The public API is thread-safe (operations protected by an internal mutex). Multiple priority queues require multiple application-layer worker threads, each with its own [`ssfll`](docs/_struct/ssfll.md)-based queue.

#### [Time](_time/README.md)

Time management interfaces covering raw tick time, calendar conversion, and ISO 8601 string formatting.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [RTC](docs/_time/ssfrtc.md) | Unix time real-time clock interface | 380 B | 26 B | 24 B | — | Yes¹⁸ |
| [Date/Time](docs/_time/ssfdtime.md) | Unix time to calendar date/time struct conversion | 940 B–1.0 KB | — | 32–64 B | — | Yes |
| [ISO 8601](docs/_time/ssfiso8601.md) | ISO 8601 date/time string formatting and parsing with timezone support | 1.7 KB | — | 250–260 B | — | Yes |

#### [User Interface](_ui/README.md)

User-facing input parsing and presentation interfaces.

| Module | Description | Flash | Static RAM | Peak Stack | Heap | Reentrant |
|--------|-------------|-------|------------|------------|------|-----------|
| [Argv Parser](docs/_ui/ssfargv.md) | BETA: Command line string to gobj parser with `/opt val`, `//opt`, and backslash-escaped argument support | 950 B | — | 170–190 B | [Yes](docs/_ui/ssfargv.md#resources) | Yes |
| [CLI Framework](docs/_ui/ssfcli.md) | BETA: Interactive CLI with command registration, argv dispatch, command history, and built-in help | 2.2 KB | — | 290–320 B | [Yes](docs/_ui/ssfcli.md#resources) | Yes²⁴ |
| [VT100 Line Editor](docs/_ui/ssfvted.md) | BETA: ANSI/VT100 terminal line editor with cursor movement, character insert/delete, backspace, and configurable prompt | 910 B | — | 32 B | — | Yes²⁴ |

²⁴ Each `SSFVTEdContext_t` is fully self-contained and holds no shared state. Multiple independent contexts can be driven concurrently from separate threads; a single context must be accessed from only one thread at a time.

¹⁸ Concurrent calls to `SSFRTCGetUnixNow` from multiple contexts are safe (read-only after init). Enable `SSF_CONFIG_ENABLE_THREAD_SUPPORT` if `SSFRTCSetUnixNow` may be called concurrently with `SSFRTCGetUnixNow`.

<a id="conclusion"></a>

## Conclusion

I built this framework for primarily myself, although I hope you can find a good use for it.

Special thanks to my son, Calvin, for researching, implementing, and debugging the AES Block and AES-GCM interfaces!

Drop me a line if you have a question or comment.

Jim Higgins

President

Supurloop Software

jim@supurloop.com
