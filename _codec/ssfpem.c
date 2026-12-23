/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfpem.c                                                                                      */
/* Provides a PEM (RFC 7468) block decoder.                                                      */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2026 Supurloop Software LLC                                                         */
/*                                                                                               */
/* Redistribution and use in source and binary forms, with or without modification, are          */
/* permitted provided that the following conditions are met:                                     */
/*                                                                                               */
/* 1. Redistributions of source code must retain the above copyright notice, this list of        */
/* conditions and the following disclaimer.                                                      */
/* 2. Redistributions in binary form must reproduce the above copyright notice, this list of     */
/* conditions and the following disclaimer in the documentation and/or other materials provided  */
/* with the distribution.                                                                        */
/* 3. Neither the name of the copyright holder nor the names of its contributors may be used to  */
/* endorse or promote products derived from this software without specific prior written         */
/* permission.                                                                                   */
/*                                                                                               */
/* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS   */
/* OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF               */
/* MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE    */
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL      */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#include <string.h>
#include "ssfassert.h"
#include "ssfpem.h"
#include "ssfbase64.h"
#include "ssfcrypt.h"

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_PEM_DASHES     "-----"
#define SSF_PEM_DASHES_LEN (5u)
#define SSF_PEM_BEGIN      "-----BEGIN "
#define SSF_PEM_BEGIN_LEN  (11u)
#define SSF_PEM_END_TAG    "-----END "
#define SSF_PEM_END_LEN    (9u)
#define SSF_PEM_BOM        "\xEF\xBB\xBF" /* UTF-8 byte order mark */
#define SSF_PEM_BOM_LEN    (3u)

#if SSF_CONFIG_PEM_UNIT_TEST == 1
void (*_ssfPEMUTScrubHook)(const char *quad, size_t quadSize, const uint8_t *tri,
                           size_t triSize) = NULL;
#endif

/* --------------------------------------------------------------------------------------------- */
/* Returns true if pem[i..i+cmpLen) is inside pemLen and equals cmp.                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPEMAt(const char *pem, size_t pemLen, size_t i, const char *cmp, size_t cmpLen)
{
    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(i <= pemLen);
    SSF_REQUIRE(cmp != NULL);

    return (((pemLen - i) >= cmpLen) && (memcmp(&pem[i], cmp, cmpLen) == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true for a line-end character.                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPEMIsEol(char ch)
{
    return ((ch == '\n') || (ch == '\r'));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the offset past an END line's blanks and line end, or of a BEGIN or the end; else 0.  */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFPEMEndLineEnd(const char *pem, size_t pemLen, size_t i)
{
    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(i <= pemLen);

    while ((i < pemLen) && ((pem[i] == ' ') || (pem[i] == '\t'))) i++;
    /* Is the end of input or the next block's BEGIN reached? */
    if ((i == pemLen) || (_SSFPEMAt(pem, pemLen, i, SSF_PEM_BEGIN, SSF_PEM_BEGIN_LEN))) return i;
    /* Is the line end a CR, optionally followed by LF? */
    if (pem[i] == '\r')
    {
        /* Yes, consume the CR and any LF */
        i++;
        /* Does an LF follow? */
        if ((i < pemLen) && (pem[i] == '\n')) i++;
        return i;
    }
    if (pem[i] == '\n') return (i + 1u);
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true for whitespace allowed in a PEM body.                                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPEMIsSpace(char ch)
{
    return ((ch == ' ') || (ch == '\t') || (_SSFPEMIsEol(ch)));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a line, or pos, starts at i or at a UTF-8 byte order mark right before it.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPEMIsLineStart(const char *pem, size_t pemLen, size_t pos, size_t i)
{
    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(pos <= i);
    SSF_REQUIRE(i <= pemLen);

    /* Is there a byte order mark right before i? */
    if (((i - pos) >= SSF_PEM_BOM_LEN) &&
        (_SSFPEMAt(pem, pemLen, i - SSF_PEM_BOM_LEN, SSF_PEM_BOM, SSF_PEM_BOM_LEN)))
    {
        /* Yes, the line starts at the mark */
        i -= SSF_PEM_BOM_LEN;
    }
    return ((i == pos) || (_SSFPEMIsEol(pem[i - 1u])));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the offset of the next "-----BEGIN " at pos or a line start; pemLen if there is none. */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFPEMFindBegin(const char *pem, size_t pemLen, size_t pos)
{
    size_t i;

    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(pos <= pemLen);

    for (i = pos; i < pemLen; i++)
    {
        /* Is there a BEGIN here, at a line start? */
        if ((_SSFPEMAt(pem, pemLen, i, SSF_PEM_BEGIN, SSF_PEM_BEGIN_LEN)) &&
            (_SSFPEMIsLineStart(pem, pemLen, pos, i))) break;
    }
    return i;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a valid label and its closing dashes are at pem[*iInOut], moved past them.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPEMLabel(const char *pem, size_t pemLen, size_t *iInOut, size_t *labelLenOut)
{
    size_t label;
    size_t i;

    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(iInOut != NULL);
    SSF_REQUIRE(*iInOut <= pemLen);
    SSF_REQUIRE(labelLenOut != NULL);

    label = *iInOut;
    for (i = label; (i < pemLen) && (!_SSFPEMAt(pem, pemLen, i, SSF_PEM_DASHES,
                                                 SSF_PEM_DASHES_LEN)); i++)
    {
        /* Is the character outside printable ASCII? */
        if ((pem[i] < ' ') || (pem[i] > '~')) return false;
    }
    *labelLenOut = i - label;
    /* Are the closing dashes missing or is the label length out of range? */
    if ((i == pemLen) || (*labelLenOut == 0u) || (*labelLenOut > SSF_PEM_MAX_LABEL_LEN))
    {
        return false;
    }
    *iInOut = i + SSF_PEM_DASHES_LEN;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the offset past the END line at pem[i] that repeats the label; 0 if it is not one.    */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFPEMEndLine(const char *pem, size_t pemLen, size_t i, size_t label,
                             size_t labelLen)
{
    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(i <= pemLen);
    SSF_REQUIRE(label <= pemLen);
    SSF_REQUIRE(labelLen <= (pemLen - label));

    if (!_SSFPEMAt(pem, pemLen, i, SSF_PEM_END_TAG, SSF_PEM_END_LEN)) return 0;
    i += SSF_PEM_END_LEN;
    if (!_SSFPEMAt(pem, pemLen, i, &pem[label], labelLen)) return 0;
    i += labelLen;
    if (!_SSFPEMAt(pem, pemLen, i, SSF_PEM_DASHES, SSF_PEM_DASHES_LEN)) return 0;
    return _SSFPEMEndLineEnd(pem, pemLen, (i + SSF_PEM_DASHES_LEN));
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes the group quad into tri, the scratch, and appends it to derOutOpt at *writtenInOut.   */
/* --------------------------------------------------------------------------------------------- */
static SSFPEMResult_t _SSFPEMPutGroup(const char *quad, uint8_t *tri, uint8_t *derOutOpt,
                                     size_t derSize, size_t *writtenInOut, bool *paddedOut)
{
    size_t triLen;

    SSF_REQUIRE(quad != NULL);
    SSF_REQUIRE(tri != NULL);
    SSF_REQUIRE(writtenInOut != NULL);
    SSF_REQUIRE((derOutOpt == NULL) || (*writtenInOut <= derSize));
    SSF_REQUIRE(paddedOut != NULL);

    /* Is the group invalid Base64? */
    if ((!SSFBase64Decode(quad, 4u, tri, 3u, &triLen)) || (triLen == 0u)) return SSF_PEM_ERR;
    if (triLen < 3u) *paddedOut = true;
    /* Is output requested? */
    if (derOutOpt != NULL)
    {
        /* Yes, fail if the group does not fit */
        if ((derSize - *writtenInOut) < triLen) return SSF_PEM_ERR_SIZE;
        memcpy(&derOutOpt[*writtenInOut], tri, triLen);
    }
    *writtenInOut += triLen;
    return SSF_PEM_BLOCK;
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes the next PEM block at or after *posInOut; see ssfpem.h.                               */
/* --------------------------------------------------------------------------------------------- */
SSFPEMResult_t SSFPEMDecodeNext(const char *pem, size_t pemLen, size_t *posInOut,
                                const char **labelOut, size_t *labelLenOut,
                                uint8_t *derOutOpt, size_t derSize, size_t *derLenOut)
{
    SSFPEMResult_t result = SSF_PEM_ERR;
    SSFPEMResult_t group;
    size_t i;
    size_t label;
    size_t labelLen;
    size_t written = 0;
    char quad[4] = { 0 };
    uint8_t quadLen = 0;
    uint8_t tri[3] = { 0 };
    bool padded = false;

    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(posInOut != NULL);
    SSF_REQUIRE(*posInOut <= pemLen);
    SSF_REQUIRE(labelOut != NULL);
    SSF_REQUIRE(labelLenOut != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    /* Is there no BEGIN line? */
    i = _SSFPEMFindBegin(pem, pemLen, *posInOut);
    if (i == pemLen) { result = SSF_PEM_END; goto out; }

    /* Label: printable characters up to the closing dashes, on the BEGIN line */
    label = i + SSF_PEM_BEGIN_LEN;
    i = label;
    if (!_SSFPEMLabel(pem, pemLen, &i, &labelLen)) goto fail;

    /* Body: Base64 in groups of four characters, whitespace anywhere (none needed), up to END */
    while (i < pemLen)
    {
        char ch = pem[i];

        /* Is the character whitespace? */
        if (_SSFPEMIsSpace(ch)) { i++; continue; }
        /* Is this the start of the END line? */
        if (ch == '-')
        {
            /* Yes, it must follow a complete group and repeat the label */
            if (quadLen != 0u) goto fail;
            i = _SSFPEMEndLine(pem, pemLen, i, label, labelLen);
            if (i == 0u) goto fail;

            *posInOut = i;
            *labelOut = &pem[label];
            *labelLenOut = labelLen;
            *derLenOut = written;
            result = SSF_PEM_BLOCK;
            goto out;
        }

        /* A Base64 character; nothing may follow a padded group */
        if (padded) goto fail;
        quad[quadLen++] = ch;
        i++;
        if (quadLen < 4u) continue;
        quadLen = 0;
        group = _SSFPEMPutGroup(quad, tri, derOutOpt, derSize, &written, &padded);
        if (group != SSF_PEM_BLOCK) { result = group; goto fail; }
    }
    /* No END line */

fail:
    /* Is there output to wipe? */
    if ((derOutOpt != NULL) && (derSize > 0u)) SSFCryptSecureZero(derOutOpt, derSize);
out:
    /* The scratch holds key bytes (Base64 and decoded): wipe it on every return */
    SSFCryptSecureZero(quad, sizeof(quad));
    SSFCryptSecureZero(tri, sizeof(tri));
#if SSF_CONFIG_PEM_UNIT_TEST == 1
    if (_ssfPEMUTScrubHook != NULL) _ssfPEMUTScrubHook(quad, sizeof(quad), tri, sizeof(tri));
#endif
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if label[0..labelLen) equals the C string cmpStr.                                */
/* --------------------------------------------------------------------------------------------- */
bool SSFPEMLabelIs(const char *label, size_t labelLen, const char *cmpStr)
{
    SSF_REQUIRE(label != NULL);
    SSF_REQUIRE(cmpStr != NULL);

    return ((strlen(cmpStr) == labelLen) && (memcmp(label, cmpStr, labelLen) == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if labelStr is a label SSFPEMDecodeNext() accepts; sets *labelLenOut.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPEMLabelIsValid(const char *labelStr, size_t *labelLenOut)
{
    size_t i;
    size_t dashes = 0;

    SSF_REQUIRE(labelStr != NULL);
    SSF_REQUIRE(labelLenOut != NULL);

    for (i = 0; labelStr[i] != 0; i++)
    {
        uint8_t ch = (uint8_t)labelStr[i];

        /* Is the label too long, or is this character outside printable ASCII? */
        if ((i >= SSF_PEM_MAX_LABEL_LEN) || (ch < 0x20u) || (ch > 0x7Eu)) return false;
        /* Is this character a dash? */
        if (ch == '-')
        {
            /* Yes, refuse a run of five, which would read as the closing dashes */
            dashes++;
            if (dashes >= SSF_PEM_DASHES_LEN) return false;
        }
        else
        {
            /* No, the run of dashes ends */
            dashes = 0;
        }
    }
    *labelLenOut = i;
    return ((i > 0u) && (dashes == 0u));
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes one PEM block; see ssfpem.h.                                                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFPEMEncode(const char *labelStr, const uint8_t *derOpt, size_t derLen, char *pemOutOpt,
                  size_t pemSize, size_t *pemLenOut)
{
    size_t labelLen = 0;
    size_t need;
    size_t w;
    size_t chunk;
    size_t lineLen;
    bool isValid;

    SSF_REQUIRE(labelStr != NULL);
    SSF_REQUIRE(pemLenOut != NULL);
    SSF_REQUIRE((derOpt != NULL) || (derLen == 0u));
    SSF_REQUIRE(derLen <= (SIZE_MAX / 2u));
    isValid = _SSFPEMLabelIsValid(labelStr, &labelLen);
    SSF_REQUIRE(isValid);
    SSF_REQUIRE((pemOutOpt == NULL) || (pemSize == 0u) || (derLen == 0u) ||
                ((((uintptr_t)pemOutOpt) + pemSize) <= ((uintptr_t)derOpt)) ||
                ((((uintptr_t)derOpt) + derLen) <= ((uintptr_t)pemOutOpt)));
    SSF_REQUIRE((pemOutOpt == NULL) || (pemSize == 0u) ||
                ((((uintptr_t)pemOutOpt) + pemSize) <= ((uintptr_t)labelStr)) ||
                ((((uintptr_t)labelStr) + labelLen) <= ((uintptr_t)pemOutOpt)));

    need = (SSF_PEM_ENCODE_SIZE(labelLen, derLen) - 1u);
    *pemLenOut = need;
    /* Is this only a measure? */
    if (pemOutOpt == NULL) return true;
    /* Is the buffer too small for the block and its NUL? */
    if (pemSize <= need)
    {
        /* Yes, zero the buffer and fail */
        if (pemSize > 0u) SSFCryptSecureZero(pemOutOpt, pemSize);
        return false;
    }

    /* BEGIN line */
    memcpy(pemOutOpt, SSF_PEM_BEGIN, SSF_PEM_BEGIN_LEN);
    w = SSF_PEM_BEGIN_LEN;
    memcpy(&pemOutOpt[w], labelStr, labelLen);
    w += labelLen;
    memcpy(&pemOutOpt[w], SSF_PEM_DASHES "\n", (SSF_PEM_DASHES_LEN + 1u));
    w += (SSF_PEM_DASHES_LEN + 1u);

    /* Body: 48 bytes per 64-character line; each line's NUL from SSFBase64Encode() becomes LF */
    while (derLen > 0u)
    {
        chunk = ((derLen > 48u) ? 48u : derLen);
        isValid = SSFBase64Encode(derOpt, chunk, &pemOutOpt[w], (pemSize - w), &lineLen);
        SSF_ASSERT((isValid) && (lineLen == (4u * ((chunk + 2u) / 3u))));
        w += lineLen;
        pemOutOpt[w] = '\n';
        w++;
        derOpt += chunk;
        derLen -= chunk;
    }

    /* END line and NUL */
    memcpy(&pemOutOpt[w], SSF_PEM_END_TAG, SSF_PEM_END_LEN);
    w += SSF_PEM_END_LEN;
    memcpy(&pemOutOpt[w], labelStr, labelLen);
    w += labelLen;
    memcpy(&pemOutOpt[w], SSF_PEM_DASHES "\n", (SSF_PEM_DASHES_LEN + 2u));
    w += (SSF_PEM_DASHES_LEN + 1u);
    SSF_ENSURE(w == need);
    return true;
}
