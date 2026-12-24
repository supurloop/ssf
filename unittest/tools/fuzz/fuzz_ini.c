/* libFuzzer harness: the ssfini parser against a reader written from docs/_codec/ssfini.md.
 *
 * Input: byte 0 = bits 0..1 the index, bit 2 search the global scope, bits 3.. the value buffer
 * size less one; then a section, a NUL, a name, a NUL and the INI text. Every string is a heap
 * block of exactly its length, so ASan sees any over-read. Checks, aborting on the first
 * disagreement:
 *   - SSFINIIsNameValuePresent, SSFINIIsSectionPresent, SSFINIGetStrValue and
 *     SSFINIGetBoolValue give what the reference gives;
 *   - SSFINIGetIntValue reads only a value that is there, and plain digits as strtoll does;
 *   - what SSFINIGObjPrint writes is read by SSFINIGObjCreate and prints the same again.
 * Only contract-legal arguments are passed, so a failed SSF_REQUIRE is a finding too.
 *
 * Run:
 *   ./fuzz_ini -max_total_time=300 corpus_dir
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "ssfport.h"
#include "ssfassert.h"
#include "ssfini.h"
#include "ssfgobj.h"

#define FUZZ_INI_PRINT_SIZE (8192u)
#define FUZZ_INI_MAX_CHILDREN (16u)

/* What the reference found */
typedef struct
{
    const char *val;
    size_t valLen;
    bool nameFound;
    bool sectionFound;
} FuzzINIResult_t;

static bool _FuzzINIIsSpace(char c) { return (c == ' ') || (c == '\t'); }
static bool _FuzzINIIsEnd(char c) { return (c == '\n') || (c == '\r') || (c == '\0'); }

/* Returns the first character at or after p that is not whitespace */
static const char *_FuzzINISkip(const char *p)
{
    while (_FuzzINIIsSpace(*p)) p++;
    return p;
}

/* Returns the first c at or after p in its line, else the line's end */
static const char *_FuzzINIFind(const char *p, char c)
{
    while (!_FuzzINIIsEnd(*p) && (*p != c)) p++;
    return p;
}

/* True if the word at p, ended by whitespace, end of line or stop, is exactly str */
static bool _FuzzINIWordIs(const char *p, char stop, const char *str)
{
    const char *end = p;

    while (!_FuzzINIIsEnd(*end) && !_FuzzINIIsSpace(*end) && (*end != stop)) end++;
    return (strlen(str) == (size_t)(end - p)) && (memcmp(str, p, (size_t)(end - p)) == 0);
}

/* Reference: looks for the index-th name in a section, or in the global scope if NULL */
static void _FuzzINIRef(const char *ini, const char *section, const char *name, uint32_t index,
                        FuzzINIResult_t *out)
{
    const char *p = ini;
    const char *eq;
    bool inScope = (section == NULL);

    memset(out, 0, sizeof(*out));
    if (strlen(ini) > SSF_INI_CONFIG_MAX_IN_LEN) return;
    while (true)
    {
        p = _FuzzINISkip(p);
        eq = _FuzzINIFind(p, '=');
        /* A '[' line is a section only if it is closed */
        if ((*p == '[') && (*_FuzzINIFind(p, ']') == ']'))
        {
            inScope = (section != NULL) && _FuzzINIWordIs(_FuzzINISkip(p + 1), ']', section);
            if (inScope) out->sectionFound = true;
        }
        else if ((*p != ';') && (*p != '#') && (*eq == '=') && inScope &&
                 !out->nameFound && _FuzzINIWordIs(p, '=', name))
        {
            if (index == 0u)
            {
                out->nameFound = true;
                out->val = _FuzzINISkip(eq + 1);
                while (!_FuzzINIIsEnd(out->val[out->valLen]) &&
                       !_FuzzINIIsSpace(out->val[out->valLen])) out->valLen++;
            }
            else index--;
        }
        while (!_FuzzINIIsEnd(*p)) p++;
        if (*p == '\0') return;
        p++;
    }
}

/* True if the value found is one of four words, in any case */
static bool _FuzzINIIsWord(const FuzzINIResult_t *ref, const char *const words[4])
{
    size_t i;

    for (i = 0; ref->nameFound && (i < 4u); i++)
    {
        if ((strlen(words[i]) == ref->valLen) &&
            (strncasecmp(words[i], ref->val, ref->valLen) == 0)) return true;
    }
    return false;
}

/* Compares every lookup with the reference */
static void _FuzzINILookups(const char *ini, const char *section, const char *name, uint8_t index,
                            size_t strSize)
{
    static const char *const trueWords[4] = { "1", "yes", "true", "on" };
    static const char *const falseWords[4] = { "0", "no", "false", "off" };
    FuzzINIResult_t ref;
    char *str = (char *)malloc(strSize);
    size_t strLen = 0;
    int64_t i64;
    bool b = false;
    bool isTrue;
    bool fits;

    if (str == NULL) abort();
    _FuzzINIRef(ini, section, name, index, &ref);
    if (SSFINIIsNameValuePresent(ini, section, name, index) != ref.nameFound) abort();
    if ((section != NULL) && (SSFINIIsSectionPresent(ini, section) != ref.sectionFound)) abort();

    fits = ref.nameFound && (ref.valLen < strSize);
    if (SSFINIGetStrValue(ini, section, name, index, str, strSize, &strLen) != fits) abort();
    if (fits && ((strLen != ref.valLen) || (memcmp(str, ref.val, strLen) != 0) ||
                 (str[strLen] != '\0'))) abort();

    isTrue = _FuzzINIIsWord(&ref, trueWords);
    if (SSFINIGetBoolValue(ini, section, name, index, &b) !=
        (isTrue || _FuzzINIIsWord(&ref, falseWords))) abort();
    if (b != isTrue) abort();

    if (SSFINIGetIntValue(ini, section, name, index, &i64))
    {
        if (!ref.nameFound) abort();
        if ((strspn(ref.val, "-0123456789") >= ref.valLen) &&
            (i64 != strtoll(ref.val, NULL, 10))) abort();
    }
    free(str);
}

/* What is printed from a tree must be read back and print the same */
static void _FuzzINIGObj(const char *ini)
{
    static char first[FUZZ_INI_PRINT_SIZE];
    static char second[FUZZ_INI_PRINT_SIZE];
    SSFGObj_t *gobj = NULL;
    size_t firstLen = 0;
    size_t secondLen = 0;
    bool printed = false;

    if (SSFINIGObjCreate(ini, &gobj, FUZZ_INI_MAX_CHILDREN))
    {
        printed = SSFINIGObjPrint(gobj, first, sizeof(first), &firstLen, SSF_INI_BOOL_1_0,
                                  SSF_INI_LF);
    }
    if (gobj != NULL) SSFGObjDeInit(&gobj);
    /* The text printed may be longer than the parser takes */
    if (!printed || (firstLen > SSF_INI_CONFIG_MAX_IN_LEN)) return;

    if (!SSFINIGObjCreate(first, &gobj, FUZZ_INI_MAX_CHILDREN)) abort();
    if (!SSFINIGObjPrint(gobj, second, sizeof(second), &secondLen, SSF_INI_BOOL_1_0,
                         SSF_INI_LF)) abort();
    if ((firstLen != secondLen) || (memcmp(first, second, firstLen) != 0)) abort();
    SSFGObjDeInit(&gobj);
}

/* Copies data[0..len) into a block of its own and adds a NUL */
static char *_FuzzINIStr(const uint8_t *data, size_t len)
{
    char *str = (char *)malloc(len + 1u);

    if (str == NULL) abort();
    memcpy(str, data, len);
    str[len] = '\0';
    return str;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *sectionEnd;
    const uint8_t *nameEnd;
    char *section;
    char *name;
    char *ini;
    bool isGlobal;

    if (size < 4u) return 0;
    sectionEnd = (const uint8_t *)memchr(&data[1], 0, size - 1u);
    if (sectionEnd == NULL) return 0;
    nameEnd = (const uint8_t *)memchr(sectionEnd + 1, 0, size - (size_t)(sectionEnd + 1 - data));
    /* An empty name is not a legal argument */
    if ((nameEnd == NULL) || (nameEnd == (sectionEnd + 1))) return 0;

    section = _FuzzINIStr(&data[1], (size_t)(sectionEnd - &data[1]));
    name = _FuzzINIStr(sectionEnd + 1, (size_t)(nameEnd - (sectionEnd + 1)));
    ini = _FuzzINIStr(nameEnd + 1, size - (size_t)(nameEnd + 1 - data));
    /* Nor is an empty section */
    isGlobal = ((data[0] & 4u) != 0u) || (section[0] == '\0');
    _FuzzINILookups(ini, isGlobal ? NULL : section, name, data[0] & 3u,
                    (size_t)(data[0] >> 3) + 1u);
    _FuzzINIGObj(ini);
    free(ini);
    free(name);
    free(section);
    return 0;
}
