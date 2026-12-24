# ssfport — Platform Port

[SSF](../README.md)

Platform layer every SSF module depends on: ticks, byte order, heap, assertions, entropy and
mutexes. A port supplies `ssfport.c` and sets options in its own header
([Configuring SSF](../README.md#configuring-ssf)); it does not edit `ssfport.h`.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfsm.h -->

<a id="dependencies"></a>

## [↑](#ssfport--platform-port) Dependencies

None.

<a id="notes"></a>

## [↑](#ssfport--platform-port) Notes

- **`SSFPortAssert()` must never return**; log the location and reset. Returning is undefined
  behaviour in SSF modules.
- `SSFPortGetTick64()` must increase monotonically at `SSF_TICKS_PER_SEC`.
- **On an embedded target, back [`SSFPortGetEntropy()`](#ssfportgetentropy) with a TRNG.** Key
  generation and nonces depend on it. Condition the raw output (a health-tested source and a
  hash or DRBG, as the part's manual describes); SSF uses the bytes as they are.
- **On Linux, do not make long-term keys early in a first boot.** `/dev/urandom` does not wait for
  the kernel's pool to be initialized, so those bytes could be predictable. Wait until
  `getrandom()` or a read of `/dev/random` returns, or make the port call `getrandom()`.
- `SSF_REQUIRE()` checks inputs, `SSF_ENSURE()` results, `SSF_ASSERT()` other state;
  `SSF_ERROR()` always fires. All call `SSFPortAssert()`.
- `SSF_ASSUME(x)` checks nothing: it tells the optimizer that `x` holds, and is undefined behaviour
  if it does not. Pair it with `SSF_REQUIRE()`. It passes a callee's precondition to the value-range
  analysis of the caller, which silences false `-Warray-bounds` warnings.
- **No DBC in the per-word helpers of `ssf.h`:** `SSF_GETU32LE`, `SSF_PUTU32LE`, `SSF_GETU64LE`,
  `SSF_PUTU64LE`, `SSF_GETU32BE`, `SSF_PUTU32BE`, `SSF_GETU64BE` and `SSF_PUTU64BE` run once per
  word in the cipher and hash loops; the pointer must be non-`NULL` with all 4 or 8 bytes valid.
- Byte order: on Apple the platform `<arpa/inet.h>` macros are used; elsewhere `ssfport.h`
  defines them, taking endianness from `__BYTE_ORDER__`. Compilers without it get little
  endian; set `SSF_CONFIG_LITTLE_ENDIAN` to `0` in the option file on such a big-endian target.
- `SSF_CONFIG_ENABLE_THREAD_SUPPORT` lets ssfsm events and ssfcfg calls come from several
  contexts; it needs the [mutex macros](#ssf-mutex-declaration).
- Set `SSF_CONFIG_ENABLE_UNIT_TESTS` to `0` in production builds. It is the default for every
  `SSF_CONFIG_*_UNIT_TEST`, `SSF_CONFIG_HAVE_OPENSSL` and `SSF_CONFIG_MQTTC_UNIT_TEST_BROKER`;
  a module's own setting still overrides it.
- `SSF_NOINLINE` gives a function its own frame (stack-scrub and side-channel helpers).
- `SSF_OPTIMIZER_BARRIER(p)` makes the compiler materialize `p` and fences memory. The stack-scrub
  helpers use it so their scratch array is not optimized away. `SSFCryptSecureZero` does not need
  it: every store is through a `volatile` pointer, which no compiler, MSVC included, may drop.
  On compilers other than GCC, clang and MSVC it does nothing; check the stack scrubs there.
- `SSF_CT_VALUE_BARRIER(x)` hides a register-width value from the optimizer so a constant-time
  masked select is not turned into a branch (seen on Cortex-M0/M0+/M23). Used by the crypto
  modules and the `SSFCryptCT*` predicates of [ssfcrypt](_crypto/ssfcrypt.md#notes). On
  compilers other than GCC and clang it copies through a 32-bit `volatile`, and a wider operand
  fails to build.

<a id="configuration"></a>

## [↑](#ssfport--platform-port) Configuration

Defaults are in `ssfport.h`; set any of them in the option file named by
`SSF_CONFIG_USER_FILE` ([Configuring SSF](../README.md#configuring-ssf)), which `ssfport.h`
includes first.

### Core Port Settings

| Setting | Default | Description |
|---------|---------|-------------|
| `SSFPortTick_t` | `uint64_t` | Tick type; must be 64-bit unsigned |
| `SSF_TICKS_PER_SEC` | `1000` | Rate of `SSFPortGetTick64()` |
| `SSF_MALLOC` / `SSF_FREE` | `malloc` / `free` | Heap functions; replace as a pair |
| `SSF_CONFIG_BYTE_ORDER_MACROS` | `1` (`0` on Apple) | `1`: `ssfport.h` defines `htons`/`htonl`/`htonll`. `0`: include the platform header. |
| `SSF_CONFIG_LITTLE_ENDIAN` | detected | Used only when the macros are defined here |
| `SSF_CONFIG_ENABLE_THREAD_SUPPORT` | `1` | `1` compiles in and requires the `SSF_MUTEX_*` macros |
| `SSF_CONFIG_HAVE_OPENSSL` | master | `1` cross-checks against linked libcrypto in the unit tests; cross builds pass `0` |
| `SSF_CONFIG_MQTTC_UNIT_TEST_BROKER` | master | `1` adds a round trip to a public broker (needs internet; an unreachable broker is skipped, other failures assert) |
| `SSF_CONFIG_UT_VERBOSE` | `0` | `1` prints unit-test diagnostics through `SSF_UT_PRINTF()`; `0` compiles them out |
| `SSF_CONFIG_USER_FILE` | not defined | Quoted header name, set with `-D`: the application's option file |

### Unit Test Enables

| Setting | Default | Description |
|---------|---------|-------------|
| `SSF_CONFIG_ENABLE_UNIT_TESTS` | `1` | Master: the default of every row marked "master"; set `0` in production |
| `SSF_CONFIG_<MODULE>_UNIT_TEST` | master | Include that module's unit test |
| `SSF_CONFIG_UNIT_TEST` | derived | `1` if any is enabled; do not set |

### Mutex Macros

Required when `SSF_CONFIG_ENABLE_THREAD_SUPPORT` is `1`; see
[the reference](#ssf-mutex-declaration).

<a id="api-summary"></a>

## [↑](#ssfport--platform-port) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`void SSFPortAssert(file, line)`](#ssfportassert) | Assertion handler; never returns |
| [`SSFPortTick_t SSFPortGetTick64()`](#ssfportgettick64) | Monotonic tick count |
| [`bool SSFPortGetEntropy(bufOut, bufLen)`](#ssfportgetentropy) | Fill a buffer from a CSPRNG |
| [`void SSF_ASSERT(x)` / `void SSF_REQUIRE(x)` / `void SSF_ENSURE(x)` / `void SSF_ERROR()`](#ssf-assert) | Contract checks |
| [`uint16_t htons(x)` / `uint16_t ntohs(x)`](#htons) | 16-bit byte order |
| [`uint32_t htonl(x)` / `uint32_t ntohl(x)`](#htonl) | 32-bit byte order |
| [`uint64_t htonll(x)` / `uint64_t ntohll(x)`](#htonll) | 64-bit byte order |
| [`SSF_UNUSED_PTR(x)` / `SSF_UNUSED_INT(x)`](#ssf-unused-ptr) | Silence unused parameters |
| [`void SSF_MUTEX_DECLARATION(m)` / `void SSF_MUTEX_INIT(m)` / `void SSF_MUTEX_DEINIT(m)` / `void SSF_MUTEX_ACQUIRE(m)` / `void SSF_MUTEX_RELEASE(m)`](#ssf-mutex-declaration) | Mutex primitives (thread support only) |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssfporttick-t"></a>`SSFPortTick_t` | Typedef (`uint64_t`) | Tick count |
| `SSF_TICKS_PER_SEC` | Constant | Ticks per second |
| `SSF_MALLOC` | Macro | Allocator |
| `SSF_FREE` | Macro | Deallocator |
| <a id="ssfcstrin-t"></a>`SSFCStrIn_t` | Typedef (`const char *`) | Input C string |
| <a id="ssfcstrout-t"></a>`SSFCStrOut_t` | Typedef (`char *`) | Output C string buffer |
| `SSFVoidFn_t` | Typedef (`void (*)(void)`) | Generic function pointer |
| `SSF_MAX(x, y)` | Macro | Larger value |
| `SSF_MIN(x, y)` | Macro | Smaller value |
| `SSFIsDigit(c)` | Macro | Non-zero for `'0'`–`'9'` |
| <a id="def-ssf-unused-ptr"></a>`SSF_UNUSED_PTR(x)` | Macro | See [above](#ssf-unused-ptr) |
| <a id="def-ssf-unused-int"></a>`SSF_UNUSED_INT(x)` | Macro | See [above](#ssf-unused-ptr) |

<a id="function-reference"></a>

## [↑](#ssfport--platform-port) Function Reference

<a id="ssfportassert"></a>

### [↑](#functions) [`void SSFPortAssert()`](#functions)

```c
void SSFPortAssert(const char *file, unsigned int line);
```

Called by [`SSF_ASSERT()`](#ssf-assert) and its aliases when a check fails. Implement in
`ssfport.c`; log the location and reset.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `file` | in | `const char *` | `__FILE__` |
| `line` | in | `unsigned int` | `__LINE__` |

**Returns:** never (declared `noreturn`). Unit-test builds `longjmp()` back to the test.

**Example:**

```c
/* ssfport.c — minimal production implementation */
void MyNVLog(const char *file, unsigned int line);
void MySystemReset(void);

void SSFPortAssert(const char *file, unsigned int line)
{
    MyNVLog(file, line);

    MySystemReset();
    for (;;) {}                                   /* never return */
}
```

---

<a id="ssfportgettick64"></a>

### [↑](#functions) [`SSFPortTick_t SSFPortGetTick64()`](#functions)

```c
SSFPortTick_t SSFPortGetTick64(void);
```

Ticks since boot at [`SSF_TICKS_PER_SEC`](#configuration), monotonic. The default port maps it
to `GetTickCount64()` on Windows and `clock_gettime(CLOCK_MONOTONIC)` on POSIX.

A port of your own that runs the unit tests must return `*ssfUnitTestTickOpt` while that pointer
is not `NULL`, as `ssfport.c` does: `SSFMQTTCUnitTest()` runs its own clock and asserts otherwise.

**Returns:** the tick count.

**Example:**

```c
/* ssfport.c, POSIX, SSF_TICKS_PER_SEC 1000 */
SSFPortTick_t SSFPortGetTick64(void)
{
    struct timespec ticks;
    clock_gettime(CLOCK_MONOTONIC, &ticks);
    return (SSFPortTick_t)((((SSFPortTick_t)ticks.tv_sec) * 1000u) +
                           (ticks.tv_nsec / 1000000u));
}
```

<!-- doccheck: body -->
```c
SSFPortTick_t start = SSFPortGetTick64();
/* ... do work ... */
SSFPortTick_t elapsed = SSFPortGetTick64() - start;
/* ticks; divide by SSF_TICKS_PER_SEC for seconds */
```

---

<a id="ssfportgetentropy"></a>

### [↑](#functions) [`bool SSFPortGetEntropy()`](#functions)

```c
bool SSFPortGetEntropy(uint8_t *bufOut, uint16_t bufLen);
```

Fills `bufOut` from the platform CSPRNG: `BCryptGenRandom` on Windows, `/dev/urandom` on POSIX.
Port it to a TRNG on embedded targets. On Linux at first boot, see [Notes](#notes).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bufOut` | out | `uint8_t *` | Output. Non-`NULL`. |
| `bufLen` | in | `uint16_t` | Bytes wanted |

**Returns:** `true` if `bufLen` bytes were written; `false` if the source could not be read.

---

<a id="ssf-assert"></a>

### [↑](#functions) [`void SSF_ASSERT()` / `void SSF_REQUIRE()` / `void SSF_ENSURE()` / `void SSF_ERROR()`](#functions)

<!-- doccheck: skip the macros from ssfassert.h, shown for reference -->
```c
#define SSF_ASSERT(x)  do { if (!(x)) SSFPortAssert(__FILE__, (uint32_t)__LINE__); } while (0)
#define SSF_REQUIRE(x) SSF_ASSERT(x)
#define SSF_ENSURE(x)  SSF_ASSERT(x)
#define SSF_ERROR()    SSF_ASSERT(0)
```

All four call [`SSFPortAssert()`](#ssfportassert) on failure; they differ only in intent:

| Macro | Intended use |
|-------|-------------|
| `SSF_REQUIRE(x)` | Input parameters |
| `SSF_ENSURE(x)` | Results and post-conditions |
| `SSF_ASSERT(x)` | Other state |
| `SSF_ERROR()` | Unreachable code; always fires |

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `x` | in | expression | Condition that must be non-zero |

**Returns:** nothing; does not return if `x` is zero.

**Example:**

<!-- doccheck: skip uses application-supplied functions and state -->
```c
bool MyFunc(const uint8_t *buf, size_t len)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(len > 0u);

    size_t computed = ComputeLen(buf, len);
    SSF_ASSERT(computed <= len);

    bool ok = DoWork(buf, len);

    SSF_ENSURE(ok == true || ok == false);
    return ok;
}

switch (state)
{
    case STATE_A: HandleA(); break;
    case STATE_B: HandleB(); break;
    default:      SSF_ERROR(); break;
}
```

---

<a id="ssf-unused-ptr"></a>

### [↑](#functions) [`SSF_UNUSED_PTR()` / `SSF_UNUSED_INT()`](#functions)

```c
#define SSF_UNUSED_PTR(x) ssfUnusedPtr = (void *)(x)
#define SSF_UNUSED_INT(x) ssfUnusedInt = (uint64_t)(x)
```

Silence an unused parameter by assigning it to a global sink, which works on toolchains that
still warn on `(void)x`.

| Macro | Parameter | Type | Description |
|-------|-----------|------|-------------|
| `SSF_UNUSED_PTR(x)` | `x` | any pointer | Pointer parameter |
| `SSF_UNUSED_INT(x)` | `x` | any integer | Integer parameter |

**Returns:** nothing.

**Example:**

```c
void MyStateHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                    SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    switch (eid)
    {
        case SSF_SM_EVENT_ENTRY: /* handle entry */ break;
        case SSF_SM_EVENT_EXIT:  /* handle exit */  break;
        default: break;
    }
}
```

---

<a id="htons"></a>

### [↑](#functions) [`uint16_t htons()` / `uint16_t ntohs()`](#functions)

<!-- doccheck: skip the macros from ssfport.h, shown for reference -->
```c
uint16_t htons(uint16_t x);   /* host to network (big-endian) byte order, 16-bit */
uint16_t ntohs(uint16_t x);   /* network to host byte order, 16-bit */
```

Convert between host and network (big-endian) order: a byte swap on little-endian targets, a
no-op on big-endian. Defined here when `SSF_CONFIG_BYTE_ORDER_MACROS` is `1`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `x` | in | `uint16_t` | Value |

**Returns:** `x` in the other byte order.

**Example:**

<!-- doccheck: body -->
```c
uint16_t hostVal = 0x1234u;

uint16_t netVal = htons(hostVal);                 /* 0x3412 on little-endian */
uint16_t recovered = ntohs(netVal);
/* recovered == 0x1234 */
```

---

<a id="htonl"></a>

### [↑](#functions) [`uint32_t htonl()` / `uint32_t ntohl()`](#functions)

<!-- doccheck: skip the macros from ssfport.h, shown for reference -->
```c
uint32_t htonl(uint32_t x);   /* host to network byte order, 32-bit */
uint32_t ntohl(uint32_t x);   /* network to host byte order, 32-bit */
```

As [`htons()`](#htons), 32-bit.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `x` | in | `uint32_t` | Value |

**Returns:** `x` in the other byte order.

**Example:**

<!-- doccheck: body -->
```c
uint32_t hostVal = 0x12345678u;

uint32_t netVal  = htonl(hostVal);
/* On little-endian: netVal == 0x78563412 */

uint32_t recovered = ntohl(netVal);
/* recovered == 0x12345678 */
```

---

<a id="htonll"></a>

### [↑](#functions) [`uint64_t htonll()` / `uint64_t ntohll()`](#functions)

<!-- doccheck: skip the macros from ssfport.h, shown for reference -->
```c
uint64_t htonll(uint64_t x);  /* host to network byte order, 64-bit */
uint64_t ntohll(uint64_t x);  /* network to host byte order, 64-bit */
```

As [`htons()`](#htons), 64-bit. Not POSIX.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `x` | in | `uint64_t` | Value |

**Returns:** `x` in the other byte order.

**Example:**

<!-- doccheck: body -->
```c
uint64_t hostVal = 0x0102030405060708ull;

uint64_t netVal  = htonll(hostVal);
/* On little-endian: netVal == 0x0807060504030201 */

uint64_t recovered = ntohll(netVal);
/* recovered == 0x0102030405060708 */
```

---

<a id="ssf-mutex-declaration"></a>

### [↑](#functions) [`void SSF_MUTEX_DECLARATION()` / `void SSF_MUTEX_INIT()` / `void SSF_MUTEX_DEINIT()` / `void SSF_MUTEX_ACQUIRE()` / `void SSF_MUTEX_RELEASE()`](#functions)

<!-- doccheck: skip the macros from ssfport.h, shown for reference -->
```c
/* Requires SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1 */
#define SSF_MUTEX_DECLARATION(mutex)  /* declare mutex variable */
#define SSF_MUTEX_INIT(mutex)         /* initialize mutex */
#define SSF_MUTEX_DEINIT(mutex)       /* destroy mutex */
#define SSF_MUTEX_ACQUIRE(mutex)      /* lock mutex — blocks until acquired */
#define SSF_MUTEX_RELEASE(mutex)      /* unlock mutex */
```

Adapt SSF locking to the platform. `ssfport.h` provides Windows and pthread versions; to
replace them, define all five and the `SSFMutex_t` type in the option file when
`SSF_CONFIG_ENABLE_THREAD_SUPPORT` is `1` (`ssfport.h` skips its own once
`SSF_MUTEX_DECLARATION` is defined). **The mutex must be recursive** (pthreads
`PTHREAD_MUTEX_RECURSIVE`, a FreeRTOS recursive mutex). Assert on failure; nothing returns an
error.

| Macro | Parameter | Description |
|-------|-----------|-------------|
| `SSF_MUTEX_DECLARATION(mutex)` | `mutex` — variable name | Declares it, e.g. `pthread_mutex_t mutex` |
| `SSF_MUTEX_INIT(mutex)` | `mutex` — declared variable | Initialize before first use |
| `SSF_MUTEX_DEINIT(mutex)` | `mutex` — initialized variable | Destroy |
| `SSF_MUTEX_ACQUIRE(mutex)` | `mutex` — initialized variable | Lock; blocks |
| `SSF_MUTEX_RELEASE(mutex)` | `mutex` — acquired variable | Unlock |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip the macros from ssfport.h, shown for reference -->
```c
/* ssfport.h, pthreads */
#define SSF_MUTEX_DECLARATION(mutex) pthread_mutex_t mutex
#define SSF_MUTEX_INIT(mutex)    { \
    pthread_mutexattr_t attr; \
    SSF_ASSERT(pthread_mutexattr_init(&attr) == 0); \
    SSF_ASSERT(pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) == 0); \
    SSF_ASSERT(pthread_mutex_init(&mutex, &attr) == 0); \
}
#define SSF_MUTEX_DEINIT(mutex)  { SSF_ASSERT(pthread_mutex_destroy(&mutex) == 0); }
#define SSF_MUTEX_ACQUIRE(mutex) { SSF_ASSERT(pthread_mutex_lock(&mutex)    == 0); }
#define SSF_MUTEX_RELEASE(mutex) { SSF_ASSERT(pthread_mutex_unlock(&mutex)  == 0); }
```

<!-- doccheck: body -->
```c
/* SSF modules use them internally; direct use is rare */
SSF_MUTEX_DECLARATION(myMutex);

SSF_MUTEX_INIT(myMutex);

SSF_MUTEX_ACQUIRE(myMutex);
/* ... access shared resource ... */
SSF_MUTEX_RELEASE(myMutex);

SSF_MUTEX_DEINIT(myMutex);
```
