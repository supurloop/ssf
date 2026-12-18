/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfrs_ut.c                                                                                    */
/* Provides unit tests for ssfrs's Reed Solomon encoder/decoder interface.                       */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2021 Supurloop Software LLC                                                         */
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
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include "ssfrs.h"
#include "ssfport.h"
#include "ssfassert.h"

#if SSF_CONFIG_RS_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Performs unit test on ssfrs's external interface.                                             */
/* --------------------------------------------------------------------------------------------- */
void SSFRSUnitTest(void)
{
    /* Iterators */
    uint16_t msgLen;
    uint8_t chunkSize;
    uint8_t eccSize;
    uint16_t i;
    uint16_t j;

    srand((unsigned int)SSFPortGetTick64());

    /* Buffers */
    uint8_t msg[SSF_RS_MAX_MESSAGE_SIZE + (SSF_RS_MAX_SYMBOLS * SSF_RS_MAX_CHUNKS)];
    uint8_t msgCopy[SSF_RS_MAX_MESSAGE_SIZE];
    uint8_t eccBuf[SSF_RS_MAX_SYMBOLS * SSF_RS_MAX_CHUNKS];
    uint16_t eccBufLen;
    uint16_t len;
    uint16_t numChunks;
    uint32_t byteErrorsCorrected;

    /* Totals */
    uint32_t totalEncodeDecode = 0;

    /* Verify that API assertions are functioning */
    SSF_ASSERT_TEST(SSFRSEncode(NULL, SSF_RS_MAX_MESSAGE_SIZE, eccBuf, (uint16_t)sizeof(eccBuf),
                                &eccBufLen, SSF_RS_MAX_SYMBOLS, SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSEncode(msg, 0, eccBuf, (uint16_t)sizeof(eccBuf),
                                &eccBufLen, SSF_RS_MAX_SYMBOLS, SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSEncode(msg, SSF_RS_MAX_MESSAGE_SIZE, NULL, (uint16_t)sizeof(eccBuf),
                                &eccBufLen, SSF_RS_MAX_SYMBOLS, SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSEncode(msg, SSF_RS_MAX_MESSAGE_SIZE, eccBuf, SSF_RS_MAX_SYMBOLS - 1,
                                &eccBufLen, SSF_RS_MAX_SYMBOLS, SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSEncode(msg, SSF_RS_MAX_MESSAGE_SIZE, eccBuf, (uint16_t)sizeof(eccBuf),
                                NULL, SSF_RS_MAX_SYMBOLS, SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSEncode(msg, SSF_RS_MAX_MESSAGE_SIZE, eccBuf, (uint16_t)sizeof(eccBuf),
                                &eccBufLen, 0, SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSEncode(msg, SSF_RS_MAX_MESSAGE_SIZE, eccBuf, (uint16_t)sizeof(eccBuf),
                                &eccBufLen, SSF_RS_MAX_SYMBOLS + 1, SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSEncode(msg, SSF_RS_MAX_MESSAGE_SIZE, eccBuf, (uint16_t)sizeof(eccBuf),
                                &eccBufLen, SSF_RS_MAX_SYMBOLS, 0));
    SSF_ASSERT_TEST(SSFRSEncode(msg, SSF_RS_MAX_MESSAGE_SIZE, eccBuf, (uint16_t)sizeof(eccBuf),
                                &eccBufLen, SSF_RS_MAX_SYMBOLS, SSF_RS_MAX_CHUNK_SIZE + 1));
    SSF_ASSERT_TEST(SSFRSEncode(msg, SSF_RS_MAX_MESSAGE_SIZE, eccBuf, (uint16_t)sizeof(eccBuf),
                                &eccBufLen, SSF_RS_MAX_SYMBOLS-1, SSF_RS_MAX_CHUNK_SIZE));

    SSF_ASSERT_TEST(SSFRSDecode(NULL, SSF_RS_MAX_MESSAGE_SIZE, &len, SSF_RS_MAX_SYMBOLS,
                                SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSDecode(msg, 0, &len, SSF_RS_MAX_SYMBOLS,
                                SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSDecode(msg, SSF_RS_MAX_MESSAGE_SIZE, NULL, SSF_RS_MAX_SYMBOLS,
                                SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSDecode(msg, SSF_RS_MAX_MESSAGE_SIZE, &len, 0,
                                SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSDecode(msg, SSF_RS_MAX_MESSAGE_SIZE, &len, SSF_RS_MAX_SYMBOLS + 1,
                                SSF_RS_MAX_CHUNK_SIZE));
    SSF_ASSERT_TEST(SSFRSDecode(msg, SSF_RS_MAX_MESSAGE_SIZE, &len, SSF_RS_MAX_SYMBOLS,
                                0));
    SSF_ASSERT_TEST(SSFRSDecode(msg, SSF_RS_MAX_MESSAGE_SIZE, &len, SSF_RS_MAX_SYMBOLS,
                                SSF_RS_MAX_CHUNK_SIZE + 1));
    SSF_ASSERT_TEST(SSFRSDecode(msg, SSF_RS_MAX_MESSAGE_SIZE, &len, SSF_RS_MAX_SYMBOLS - 1,
                                SSF_RS_MAX_CHUNK_SIZE));

    /* Always seed with 0 so that pseudo random values are consistent between runs to aid debug */
    srand(0);

    /* Iterate over all possible message combinations and check for successful encode/decode */
    for (msgLen = 1; msgLen <= SSF_RS_MAX_MESSAGE_SIZE; msgLen++)
    {
        for (chunkSize = 1; (chunkSize <= SSF_RS_MAX_CHUNK_SIZE) && (chunkSize != 0); chunkSize++)
        {
            for (eccSize = 2; eccSize <= SSF_RS_MAX_SYMBOLS; eccSize+=2)
            {
                /* Compute the number of chunks */
                numChunks = (uint16_t)(msgLen / chunkSize);
                if (msgLen % chunkSize != 0) numChunks++;

                /* Skip if chunkSize not valid for msgLen */
                if (numChunks > SSF_RS_MAX_CHUNKS) continue;

                /* Proceed with encoding/decoding */
                totalEncodeDecode++;

                /* Generate a random message of msgLen length, and make a copy */
                for (i = 0; i < msgLen; i++)
                {
                    msg[i] = msgCopy[i] = (uint8_t) rand();
                }

                /* Encode the message */
                SSFRSEncode(msg, msgLen, eccBuf, (uint16_t)sizeof(eccBuf), &eccBufLen, eccSize,
                            chunkSize);

                /* Tack on the ECC to the end of the message */
                memcpy(&msg[msgLen], eccBuf, eccBufLen);

                /* Flip all the bits in eccSize/2 bytes of each chunk to sim max correctable err */
                byteErrorsCorrected = 0;
                for (i = 0; i < numChunks; i++)
                {
                    for (j = 0; j < (eccSize >> 1); j++)
                    {
                        /* Is there enough message to corrupt? */
                        if (j < (msgLen - (i * chunkSize)))
                        {
                            /* Yes, corrupt message byte */
                            msg[(i * chunkSize) + j] ^= (uint8_t)0xff;
                        }
                        else
                        {
                            /* No, corrupt ecc symbol byte */
                            msg[(i * chunkSize) + (i * eccSize) + j] ^= (uint8_t)0xff;
                        }
                        byteErrorsCorrected += 1;
                    }
                }
                SSF_ASSERT(byteErrorsCorrected == (uint32_t)((eccSize >> 1) * numChunks));

                /* Decode the error containing message */
                SSF_ASSERT(SSFRSDecode(msg, msgLen + (eccSize * numChunks), &len, eccSize,
                                       chunkSize));
                SSF_ASSERT(len == msgLen);
                SSF_ASSERT(memcmp(msg, msgCopy, msgLen) == 0);
            }
        }
    }

    /* Decode without any errors (clean round-trip, _RSCheck returns true immediately) */
    {
        uint8_t m[10] = {0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x57, 0x6F, 0x72, 0x6C, 0x64};
        uint8_t mCopy[10];
        uint8_t ecc[SSF_RS_MAX_SYMBOLS * 10];
        uint16_t eccLen;
        uint8_t combined[10 + SSF_RS_MAX_SYMBOLS * 10];

        memcpy(mCopy, m, 10);
        SSFRSEncode(m, 10, ecc, (uint16_t)sizeof(ecc), &eccLen, 4, SSF_RS_MAX_CHUNK_SIZE);
        memcpy(combined, m, 10);
        memcpy(&combined[10], ecc, eccLen);
        /* No corruption -- decode should succeed immediately */
        SSF_ASSERT(SSFRSDecode(combined, 10 + eccLen, &len, 4, SSF_RS_MAX_CHUNK_SIZE));
        SSF_ASSERT(len == 10);
        SSF_ASSERT(memcmp(combined, mCopy, 10) == 0);
    }

    /* Decode fails when too many errors exceed correction capacity */
    {
        uint8_t m[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
        uint8_t ecc[SSF_RS_MAX_SYMBOLS * 10];
        uint16_t eccLen;
        uint8_t combined[8 + SSF_RS_MAX_SYMBOLS * 10];

        SSFRSEncode(m, 8, ecc, (uint16_t)sizeof(ecc), &eccLen, 4, SSF_RS_MAX_CHUNK_SIZE);
        memcpy(combined, m, 8);
        memcpy(&combined[8], ecc, eccLen);
        /* Corrupt eccSize/2 + 1 = 3 bytes of the first code word (max correctable is 2): */
        /* its message bytes first, then its ECC bytes when the chunk is shorter than 3   */
        for (i = 0; i < 3u; i++)
        {
            if (i < SSF_RS_MAX_CHUNK_SIZE) { combined[i] ^= 0xFF; }
            else { combined[8u + i - SSF_RS_MAX_CHUNK_SIZE] ^= 0xFF; }
        }
        SSF_ASSERT(SSFRSDecode(combined, 8 + eccLen, &len, 4, SSF_RS_MAX_CHUNK_SIZE) == false);
    }

    /* Decode returns false for message too small (msgSize <= eccNumBytes) */
    {
        uint8_t tiny[4] = {0x01, 0x02, 0x03, 0x04};

        SSF_ASSERT(SSFRSDecode(tiny, 4, &len, 4, SSF_RS_MAX_CHUNK_SIZE) == false);
        SSF_ASSERT(SSFRSDecode(tiny, 2, &len, 2, SSF_RS_MAX_CHUNK_SIZE) == false);
        SSF_ASSERT(SSFRSDecode(tiny, 1, &len, 2, SSF_RS_MAX_CHUNK_SIZE) == false);
    }

#if SSF_RS_MAX_CHUNK_SIZE >= 16u
    /* Known fixed message: encode, verify ECC is non-trivial, decode clean (one chunk) */
    {
        uint8_t m[5] = {'H', 'e', 'l', 'l', 'o'};
        uint8_t mCopy[5];
        uint8_t ecc[SSF_RS_MAX_SYMBOLS * 2];
        uint16_t eccLen;
        uint8_t combined[5 + SSF_RS_MAX_SYMBOLS * 2];
        uint8_t zeros[SSF_RS_MAX_SYMBOLS * 2];

        memcpy(mCopy, m, 5);
        memset(zeros, 0, sizeof(zeros));
        SSFRSEncode(m, 5, ecc, (uint16_t)sizeof(ecc), &eccLen, 4, SSF_RS_MAX_CHUNK_SIZE);
        SSF_ASSERT(eccLen == 4);
        SSF_ASSERT(memcmp(ecc, zeros, eccLen) != 0);
        memcpy(combined, m, 5);
        memcpy(&combined[5], ecc, eccLen);

        /* Corrupt 1 byte (well within eccSize/2=2 correction capacity) */
        combined[2] ^= 0xFF;
        SSF_ASSERT(SSFRSDecode(combined, 5 + eccLen, &len, 4, SSF_RS_MAX_CHUNK_SIZE));
        SSF_ASSERT(len == 5);
        SSF_ASSERT(memcmp(combined, mCopy, 5) == 0);
    }

    /* Known answers: generator roots 2^0..2^(n-1) over GF(2^8) with polynomial 0x11D */
    {
        static const uint8_t kat[] = "SSF Reed-Solomon";
        static const uint8_t ecc2[] = { 0x82, 0xAC };
        static const uint8_t ecc4[] = { 0x82, 0x88, 0x6C, 0x48 };
        static const uint8_t ecc6[] = { 0x65, 0x89, 0x99, 0x58, 0xFC, 0xFF };
        static const uint8_t ecc8[] = { 0x58, 0x3A, 0x72, 0xC1, 0x27, 0x10, 0x9F, 0x57 };
        static const uint8_t ecc4Chunk5[] =
        {
            0x2B, 0xF5, 0x16, 0xFC, 0x8E, 0x11, 0x20, 0xA5,
            0xD0, 0x49, 0xD9, 0x2E, 0x40, 0x96, 0x3A, 0x82
        };
        const uint8_t *expected[] = { ecc2, ecc4, ecc6, ecc8 };
        uint8_t ecc[SSF_RS_MAX_SYMBOLS * 4];
        uint16_t eccLen;

        for (eccSize = 2; eccSize <= SSF_RS_MAX_SYMBOLS; eccSize += 2)
        {
            SSFRSEncode(kat, 16, ecc, (uint16_t)sizeof(ecc), &eccLen, eccSize,
                        SSF_RS_MAX_CHUNK_SIZE);
            SSF_ASSERT(eccLen == eccSize);
            SSF_ASSERT(memcmp(ecc, expected[(eccSize >> 1) - 1], eccSize) == 0);
        }
        SSFRSEncode(kat, 16, ecc, (uint16_t)sizeof(ecc), &eccLen, 4, 5);
        SSF_ASSERT(eccLen == sizeof(ecc4Chunk5));
        SSF_ASSERT(memcmp(ecc, ecc4Chunk5, sizeof(ecc4Chunk5)) == 0);
    }
#endif /* SSF_RS_MAX_CHUNK_SIZE >= 16u */

    /* Decode corrects 1..eccSize/2 errors at random distinct positions, ECC bytes included */
    {
        #define _UT_RS_ONE_LEN ((SSF_RS_MAX_CHUNK_SIZE < 40u) ? SSF_RS_MAX_CHUNK_SIZE : 40u)
        uint8_t m[_UT_RS_ONE_LEN];
        uint8_t mCopy[_UT_RS_ONE_LEN];
        uint8_t ecc[SSF_RS_MAX_SYMBOLS];
        uint16_t eccLen;
        uint8_t combined[_UT_RS_ONE_LEN + SSF_RS_MAX_SYMBOLS];
        uint8_t used[_UT_RS_ONE_LEN + SSF_RS_MAX_SYMBOLS];
        uint16_t trial;
        uint8_t nErr;
        uint8_t pos;

        srand(0);
        for (trial = 0; trial < 2000; trial++)
        {
            eccSize = (uint8_t)(((rand() % (SSF_RS_MAX_SYMBOLS >> 1)) + 1) << 1);
            msgLen = (uint16_t)((rand() % _UT_RS_ONE_LEN) + 1);
            for (i = 0; i < msgLen; i++) { m[i] = mCopy[i] = (uint8_t)rand(); }
            SSFRSEncode(m, msgLen, ecc, (uint16_t)sizeof(ecc), &eccLen, eccSize,
                        SSF_RS_MAX_CHUNK_SIZE);
            memcpy(combined, m, msgLen);
            memcpy(&combined[msgLen], ecc, eccLen);
            memset(used, 0, sizeof(used));
            nErr = (uint8_t)((rand() % (eccSize >> 1)) + 1);
            for (j = 0; j < nErr; j++)
            {
                do { pos = (uint8_t)(rand() % (msgLen + eccLen)); } while (used[pos] != 0);
                used[pos] = 1;
                combined[pos] ^= (uint8_t)((rand() % 255) + 1);
            }
            SSF_ASSERT(SSFRSDecode(combined, (uint16_t)(msgLen + eccLen), &len, eccSize,
                                   SSF_RS_MAX_CHUNK_SIZE));
            SSF_ASSERT(len == msgLen);
            SSF_ASSERT(memcmp(combined, mCopy, msgLen) == 0);
        }
        #undef _UT_RS_ONE_LEN
    }

    /* More errors than eccSize/2 in one chunk of the largest size: decode refuses the word or */
    /* changes at most eccSize/2 bytes, and never asserts (repo audit RS-1)                     */
    {
        #define _UT_RS_BIG_LEN ((SSF_RS_MAX_CHUNK_SIZE < 40u) ? SSF_RS_MAX_CHUNK_SIZE : 40u)
        uint8_t m[_UT_RS_BIG_LEN];
        uint8_t rx[_UT_RS_BIG_LEN];
        uint8_t ecc[SSF_RS_MAX_SYMBOLS];
        uint16_t eccLen;
        uint8_t combined[_UT_RS_BIG_LEN + SSF_RS_MAX_SYMBOLS];
        uint8_t used[_UT_RS_BIG_LEN + SSF_RS_MAX_SYMBOLS];
        uint16_t wordLen;
        uint16_t changed;
        uint16_t trial;
        uint8_t nErr;
        uint8_t pos;

        srand(0);
        msgLen = _UT_RS_BIG_LEN;
        for (trial = 0; trial < 20000u; trial++)
        {
            eccSize = (uint8_t)(((rand() % (SSF_RS_MAX_SYMBOLS >> 1)) + 1) << 1);
            wordLen = (uint16_t)(msgLen + eccSize);
            for (i = 0; i < msgLen; i++) { m[i] = (uint8_t)rand(); }
            SSFRSEncode(m, msgLen, ecc, (uint16_t)sizeof(ecc), &eccLen, eccSize,
                        SSF_RS_MAX_CHUNK_SIZE);
            SSF_ASSERT(eccLen == eccSize);
            memcpy(combined, m, msgLen);
            memcpy(&combined[msgLen], ecc, eccLen);
            memset(used, 0, sizeof(used));
            nErr = (uint8_t)((eccSize >> 1) + 1u +
                             (rand() % (wordLen - (eccSize >> 1))));
            for (j = 0; j < nErr; j++)
            {
                do { pos = (uint8_t)(rand() % wordLen); } while (used[pos] != 0);
                used[pos] = 1;
                combined[pos] ^= (uint8_t)((rand() % 255) + 1);
            }
            memcpy(rx, combined, msgLen);
            if (SSFRSDecode(combined, wordLen, &len, eccSize, SSF_RS_MAX_CHUNK_SIZE))
            {
                SSF_ASSERT(len == msgLen);
                for (changed = 0, i = 0; i < msgLen; i++) { changed += (rx[i] != combined[i]); }
                SSF_ASSERT(changed <= (eccSize >> 1));
            }
        }
        #undef _UT_RS_BIG_LEN
    }
}
#endif /* SSF_CONFIG_RS_UNIT_TEST */
