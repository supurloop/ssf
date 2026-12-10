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

#if SSF_CONFIG_PEM_UNIT_TEST == 1
void (*_ssfPEMUTScrubHook)(const char *quad, size_t quadSize, const uint8_t *tri,
                           size_t triSize) = NULL;
#endif

/* --------------------------------------------------------------------------------------------- */
/* Returns true if pem[i..i+cmpLen) is inside pemLen and equals cmp.                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPEMAt(const char *pem, size_t pemLen, size_t i, const char *cmp, size_t cmpLen)
{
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
/* Returns offset past an END line's trailing blanks and its line end, or of the input end or a  */
/* next "-----BEGIN " there; else 0.                                                            */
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
        if ((i < pemLen) && (pem[i] == '\n')) i++;
        return i;
    }
    if (pem[i] == '\n') return (i + 1u);
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes the next PEM block at or after *posInOut; see ssfpem.h.                               */
/* --------------------------------------------------------------------------------------------- */
SSFPEMResult_t SSFPEMDecodeNext(const char *pem, size_t pemLen, size_t *posInOut,
                                const char **labelOut, size_t *labelLenOut,
                                uint8_t *derOutOpt, size_t derSize, size_t *derLenOut)
{
    SSFPEMResult_t result = SSF_PEM_ERR;
    size_t i;
    size_t label;
    size_t labelLen;
    size_t written = 0;
    char quad[4] = { 0 };
    uint8_t quadLen = 0;
    uint8_t tri[3] = { 0 };
    size_t triLen;
    bool padded = false;

    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(posInOut != NULL);
    SSF_REQUIRE(*posInOut <= pemLen);
    SSF_REQUIRE(labelOut != NULL);
    SSF_REQUIRE(labelLenOut != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    /* Find the next BEGIN: "-----BEGIN " at *posInOut, at the start of input or of a line */
    for (i = *posInOut; i < pemLen; i++)
    {
        if (((i == *posInOut) || (_SSFPEMIsEol(pem[i - 1u]))) &&
            _SSFPEMAt(pem, pemLen, i, SSF_PEM_BEGIN, SSF_PEM_BEGIN_LEN)) break;
    }
    /* Is there no BEGIN line? */
    if (i == pemLen) { result = SSF_PEM_END; goto out; }

    /* Label: printable characters up to the closing dashes, on the BEGIN line */
    label = i + SSF_PEM_BEGIN_LEN;
    for (i = label; (i < pemLen) && (!_SSFPEMAt(pem, pemLen, i, SSF_PEM_DASHES,
                                                 SSF_PEM_DASHES_LEN)); i++)
    {
        if ((pem[i] < ' ') || (pem[i] > '~')) goto fail;
    }
    labelLen = i - label;
    /* Are the closing dashes missing or is the label length out of range? */
    if ((i == pemLen) || (labelLen == 0u) || (labelLen > SSF_PEM_MAX_LABEL_LEN)) goto fail;
    i += SSF_PEM_DASHES_LEN;

    /* Body: Base64 in groups of four characters, whitespace anywhere (none needed), up to END */
    while (i < pemLen)
    {
        char ch = pem[i];

        /* Is the character whitespace? */
        if ((ch == ' ') || (ch == '\t') || (ch == '\r') || (ch == '\n')) { i++; continue; }
        /* Is this the start of the END line? */
        if (ch == '-')
        {
            /* Yes, it must follow a complete group and repeat the label */
            if ((quadLen != 0u) || (!_SSFPEMAt(pem, pemLen, i, SSF_PEM_END_TAG, SSF_PEM_END_LEN)))
            {
                goto fail;
            }
            i += SSF_PEM_END_LEN;
            if (!_SSFPEMAt(pem, pemLen, i, &pem[label], labelLen)) goto fail;
            i += labelLen;
            if (!_SSFPEMAt(pem, pemLen, i, SSF_PEM_DASHES, SSF_PEM_DASHES_LEN)) goto fail;
            i = _SSFPEMEndLineEnd(pem, pemLen, (i + SSF_PEM_DASHES_LEN));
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
        /* Is the group invalid Base64? */
        if ((!SSFBase64Decode(quad, sizeof(quad), tri, sizeof(tri), &triLen)) || (triLen == 0u))
        {
            goto fail;
        }
        if (triLen < 3u) padded = true;
        /* Is output requested? */
        if (derOutOpt != NULL)
        {
            /* Yes, fail if the group does not fit */
            if ((derSize - written) < triLen) { result = SSF_PEM_ERR_SIZE; goto fail; }
            memcpy(&derOutOpt[written], tri, triLen);
        }
        written += triLen;
    }
    /* No END line */

fail:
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
/* Returns true if labelStr is a label SSFPEMDecodeNext() accepts; sets *labelLenOut.           */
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
