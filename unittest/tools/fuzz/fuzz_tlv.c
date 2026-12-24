/* libFuzzer harness: the ssftlv codec against a reader written from docs/_codec/ssftlv.md.
 *
 * Input: byte 0 modulo 4 = the instance to read, byte 1 = the value buffer size and the write
 * buffer size less one, rest = an encoded buffer. Every buffer is a heap block of exactly its
 * length, so ASan sees any access past it. Checks, aborting on the first disagreement:
 *   - SSFTLVFind and SSFTLVGet give what the reference gives, for tags taken from the buffer;
 *     Get fails when the value is longer than its buffer;
 *   - SSFTLVPut succeeds exactly when the item fits, a refused one leaves the length as it was,
 *     and every item written is read back.
 * Both modes work: build with -DSSF_TLV_ENABLE_FIXED_MODE=1u for the fixed one. Only
 * contract-legal arguments are passed, so a failed SSF_REQUIRE is a finding too.
 *
 * Run:
 *   ./fuzz_tlv -max_total_time=300 corpus_dir
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "ssfport.h"
#include "ssfassert.h"
#include "ssftlv.h"

#define FUZZ_TLV_READS (8u)
#define FUZZ_TLV_PUTS (8u)

/* An item found by the reference, or written */
typedef struct
{
    uint32_t tag;
    const uint8_t *val;
    uint32_t len;
} FuzzTLVItem_t;

/* Reads the tag or length field at buf[0..len); returns its size, or 0 if it is cut short */
static size_t _FuzzTLVField(const uint8_t *buf, size_t len, uint32_t *valOut)
{
#if SSF_TLV_ENABLE_FIXED_MODE == 1
    if (len == 0u) return 0;
    *valOut = buf[0];
    return 1u;
#else
    size_t n;
    size_t i;

    if (len == 0u) return 0;
    n = (size_t)(buf[0] >> 6) + 1u;
    if (n > len) return 0;
    *valOut = buf[0] & 0x3Fu;
    for (i = 1u; i < n; i++) *valOut = (*valOut << 8) | buf[i];
    return n;
#endif
}

/* Returns the encoded size of a field */
static uint32_t _FuzzTLVFieldSize(uint32_t val)
{
#if SSF_TLV_ENABLE_FIXED_MODE == 1
    (void)val;
    return 1u;
#else
    if (val < (1ul << 6)) return 1u;
    if (val < (1ul << 14)) return 2u;
    if (val < (1ul << 22)) return 3u;
    return 4u;
#endif
}

/* Reference: finds an instance of itemOut->tag */
static bool _FuzzTLVFind(const uint8_t *buf, size_t len, uint32_t instance, FuzzTLVItem_t *itemOut)
{
    uint32_t tag;
    uint32_t valLen;
    size_t n;

    while ((n = _FuzzTLVField(buf, len, &tag)) != 0u)
    {
        buf += n;
        len -= n;
        n = _FuzzTLVField(buf, len, &valLen);
        if (n == 0u) return false;
        buf += n;
        len -= n;
        if (valLen > len) return false;
        if (tag == itemOut->tag)
        {
            if (instance == 0u)
            {
                itemOut->val = buf;
                itemOut->len = valLen;
                return true;
            }
            instance--;
        }
        buf += valLen;
        len -= valLen;
    }
    return false;
}

/* Reads tags taken from places in buf and compares each result with the reference */
static void _FuzzTLVRead(uint8_t *buf, size_t len, uint16_t instance, uint32_t valSize)
{
    SSFTLV_t tlv;
    FuzzTLVItem_t item;
    uint8_t *out = (uint8_t *)malloc((valSize == 0u) ? 1u : valSize);
    uint8_t *ptr;
    SSFTLVVar_t valLen;
    size_t pos = 0;
    uint32_t i;
    bool found;

    if (out == NULL) abort();
    memset(&tlv, 0, sizeof(tlv));
    SSFTLVInit(&tlv, buf, (uint32_t)len, (uint32_t)len);
    for (i = 0; i < FUZZ_TLV_READS; i++)
    {
        memset(&item, 0, sizeof(item));
        if (_FuzzTLVField(&buf[pos], len - pos, &item.tag) == 0u) item.tag = i;
        found = _FuzzTLVFind(buf, len, instance, &item);

        ptr = NULL;
        if (SSFTLVFind(&tlv, (SSFTLVVar_t)item.tag, instance, &ptr, &valLen) != found) abort();
        if (found && ((ptr != item.val) || (valLen != item.len))) abort();

        found = found && (item.len <= valSize);
        if (SSFTLVGet(&tlv, (SSFTLVVar_t)item.tag, instance, out, valSize, &valLen) != found)
        {
            abort();
        }
        if (found && ((valLen != item.len) || (memcmp(out, item.val, item.len) != 0))) abort();
        pos = (pos + 1u + i) % len;
    }
    SSFTLVDeInit(&tlv);
    free(out);
}

/* Writes items taken from buf into a buffer of size bytes, then reads each one back */
static void _FuzzTLVWrite(const uint8_t *buf, size_t len, uint32_t size)
{
    SSFTLV_t tlv;
    FuzzTLVItem_t items[FUZZ_TLV_PUTS];
    uint8_t *out = (uint8_t *)malloc(size);
    uint8_t *ptr;
    SSFTLVVar_t valLen;
    uint32_t count = 0;
    uint32_t need;
    uint32_t before;
    uint16_t instance;
    uint32_t i;
    uint32_t j;

    if (out == NULL) abort();
    memset(&tlv, 0, sizeof(tlv));
    SSFTLVInit(&tlv, out, size, 0);
    for (i = 0; i < FUZZ_TLV_PUTS; i++)
    {
        FuzzTLVItem_t *item = &items[count];

        if (_FuzzTLVField(&buf[i % len], len - (i % len), &item->tag) == 0u) item->tag = i;
        item->val = buf;
        item->len = (uint32_t)(buf[(i * 3u) % len] % (len + 1u));
        need = _FuzzTLVFieldSize(item->tag) + _FuzzTLVFieldSize(item->len) + item->len;
        before = tlv.bufLen;
        if (SSFTLVPut(&tlv, (SSFTLVVar_t)item->tag, item->val, (SSFTLVVar_t)item->len))
        {
            if ((need > (size - before)) || (tlv.bufLen != (before + need))) abort();
            count++;
        }
        else if ((need <= (size - before)) || (tlv.bufLen != before)) abort();
    }
    for (i = 0; i < count; i++)
    {
        instance = 0;
        for (j = 0; j < i; j++) { if (items[j].tag == items[i].tag) instance++; }
        if (!SSFTLVFind(&tlv, (SSFTLVVar_t)items[i].tag, instance, &ptr, &valLen)) abort();
        if ((valLen != items[i].len) || (memcmp(ptr, items[i].val, valLen) != 0)) abort();
    }
    SSFTLVDeInit(&tlv);
    free(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t *buf;
    size_t len;

    if (size < 3u) return 0;
    len = size - 2u;
    buf = (uint8_t *)malloc(len);
    if (buf == NULL) abort();
    memcpy(buf, &data[2], len);
    _FuzzTLVRead(buf, len, data[0] % 4u, data[1]);
    _FuzzTLVWrite(buf, len, (uint32_t)data[1] + 1u);
    free(buf);
    return 0;
}
