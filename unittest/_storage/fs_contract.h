/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* fs_contract.h                                                                                 */
/* Outcome contract of ssffs and ssffsr (spec C01) for the test harnesses: per call, the         */
/* outcomes its doc Returns line lists with true and with false. tools/fscontract/check.py      */
/* checks these rows against docs/_storage/ssffs.md and ssffsr.md.                               */
/*                                                                                               */
/* Use: include after ssffs.h (with FSC_WRAP_FS defined) or ssffsr.h (FSC_WRAP_FSR), and define  */
/* static void FSContractFail(const char *call, bool result, int outcome). Each public call with */
/* an outcome is then replaced, in the including file only, by a wrapper that calls it with an   */
/* outcome of its own, checks the pair against its row, and passes the outcome on. A NULL      */
/* outcome is passed to the module as NULL, so its NULL paths run unchanged; such a call is not  */
/* checked.                                                                                      */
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
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,     */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#ifndef FS_CONTRACT_H_INCLUDE
#define FS_CONTRACT_H_INCLUDE

static void FSContractFail(const char *call, bool result, int outcome);

/* --------------------------------------------------------------------------------------------- */
/* Returns true if outcome is in mask and agrees with result; calls FSContractFail if not.       */
/* --------------------------------------------------------------------------------------------- */
static bool FSContractCheck(const char *call, bool result, int outcome, int max,
                            unsigned long onTrue, unsigned long onFalse)
{
    unsigned long mask = result ? onTrue : onFalse;

    if ((outcome < 0) || (outcome >= max) || ((mask & (1ul << outcome)) == 0))
    {
        FSContractFail(call, result, outcome);
        return false;
    }
    return true;
}

#ifdef FSC_WRAP_FS
/* --------------------------------------------------------------------------------------------- */
/* ssffs rows, as docs/_storage/ssffs.md Returns lines                                           */
/* --------------------------------------------------------------------------------------------- */
#define FSC_FS(o) (1ul << SSF_FS_OUTCOME_##o)
#define FSC_FS_FORMAT_TRUE (FSC_FS(OK))
#define FSC_FS_FORMAT_FALSE (FSC_FS(DEVICE) | FSC_FS(MISMATCH))
#define FSC_FS_MOUNT_TRUE (FSC_FS(OK))
#define FSC_FS_MOUNT_FALSE (FSC_FS(NOT_FORMATTED) | FSC_FS(MISMATCH) | FSC_FS(KEY) | \
                            FSC_FS(TOO_MANY_FILES) | FSC_FS(DEVICE))
#define FSC_FS_READFILE_TRUE (FSC_FS(OK) | FSC_FS(OLDER_VERSION))
#define FSC_FS_READFILE_FALSE (FSC_FS(NOT_FOUND) | FSC_FS(BUF_TOO_SMALL) | FSC_FS(CORRUPT) | \
                               FSC_FS(AUTH_FAIL) | FSC_FS(DEVICE))
#define FSC_FS_WRITEFILE_TRUE (FSC_FS(OK) | FSC_FS(UNCHANGED))
#define FSC_FS_WRITEFILE_FALSE (FSC_FS(FULL) | FSC_FS(TOO_MANY_FILES) | FSC_FS(TOO_LARGE) | \
                                FSC_FS(DEVICE))
#define FSC_FS_SIZE_TRUE (FSC_FS(OK) | FSC_FS(OLDER_VERSION))
#define FSC_FS_SIZE_FALSE (FSC_FS(NOT_FOUND))
#define FSC_FS_REMOVE_TRUE (FSC_FS(OK) | FSC_FS(NOT_FOUND))
#define FSC_FS_REMOVE_FALSE (FSC_FS(FULL) | FSC_FS(DEVICE))
#define FSC_FS_LISTNEXT_TRUE (FSC_FS(OK))
#define FSC_FS_LISTNEXT_FALSE (FSC_FS(NOT_FOUND))
#define FSC_FS_RECLAIM_TRUE (FSC_FS(OK) | FSC_FS(UNCHANGED))
#define FSC_FS_RECLAIM_FALSE (FSC_FS(DEVICE))

#define FSC_FS_CHECK(call, row, r, o) \
    (void)FSContractCheck(call, r, (int)(o), (int)SSF_FS_OUTCOME_MAX, FSC_FS_##row##_TRUE, \
                          FSC_FS_##row##_FALSE)

static bool FSCFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                      const uint8_t *saltOpt, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t o = SSF_FS_OUTCOME_MAX;
    bool r = SSFFSFormat(ctxOpt, sectorCount, keyOpt, keyLen, saltOpt,
                         (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FS_CHECK("SSFFSFormat", FORMAT, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                     size_t keyLen, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t o = SSF_FS_OUTCOME_MAX;
    bool r = SSFFSMount(vol, ctxOpt, sectorCount, keyOpt, keyLen,
                        (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FS_CHECK("SSFFSMount", MOUNT, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *bufOut, size_t bufSize,
                        size_t *readLenOut, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t o = SSF_FS_OUTCOME_MAX;
    bool r = SSFFSReadFile(vol, nameStr, bufOut, bufSize, readLenOut,
                           (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FS_CHECK("SSFFSReadFile", READFILE, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                         SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t o = SSF_FS_OUTCOME_MAX;
    bool r = SSFFSWriteFile(vol, nameStr, data, dataLen, (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FS_CHECK("SSFFSWriteFile", WRITEFILE, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLenOut,
                    SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t o = SSF_FS_OUTCOME_MAX;
    bool r = SSFFSSize(vol, nameStr, fileLenOut, (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FS_CHECK("SSFFSSize", SIZE, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t o = SSF_FS_OUTCOME_MAX;
    bool r = SSFFSRemove(vol, nameStr, (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FS_CHECK("SSFFSRemove", REMOVE, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCListNext(SSFFSVol_t *vol, char *nameStrInOut, size_t nameStrSize,
                        size_t *fileLenOutOpt, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t o = SSF_FS_OUTCOME_MAX;
    bool r = SSFFSListNext(vol, nameStrInOut, nameStrSize, fileLenOutOpt,
                           (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FS_CHECK("SSFFSListNext", LISTNEXT, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCReclaim(SSFFSVol_t *vol, bool *moreWorkOutOpt, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t o = SSF_FS_OUTCOME_MAX;
    bool r = SSFFSReclaim(vol, moreWorkOutOpt, (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FS_CHECK("SSFFSReclaim", RECLAIM, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

#define SSFFSFormat FSCFormat
#define SSFFSMount FSCMount
#define SSFFSReadFile FSCReadFile
#define SSFFSWriteFile FSCWriteFile
#define SSFFSSize FSCSize
#define SSFFSRemove FSCRemove
#define SSFFSListNext FSCListNext
#define SSFFSReclaim FSCReclaim
#endif /* FSC_WRAP_FS */

#ifdef FSC_WRAP_FSR
/* --------------------------------------------------------------------------------------------- */
/* ssffsr rows, as docs/_storage/ssffsr.md Returns lines                                         */
/* --------------------------------------------------------------------------------------------- */
#define FSC_FSR(o) (1ul << SSF_FSR_OUTCOME_##o)
#define FSC_FSR_FORMAT_TRUE (FSC_FSR(OK))
#define FSC_FSR_FORMAT_FALSE (FSC_FSR(DEVICE) | FSC_FSR(MISMATCH))
#define FSC_FSR_MOUNT_TRUE (FSC_FSR(OK))
#define FSC_FSR_MOUNT_FALSE (FSC_FSR(NOT_FORMATTED) | FSC_FSR(MISMATCH) | FSC_FSR(KEY) | \
                             FSC_FSR(DEVICE))
#define FSC_FSR_APPEND_TRUE (FSC_FSR(OK))
#define FSC_FSR_APPEND_FALSE (FSC_FSR(DEVICE) | FSC_FSR(MISMATCH))
#define FSC_FSR_RESET_TRUE (FSC_FSR(OK) | FSC_FSR(UNCHANGED))
#define FSC_FSR_RESET_FALSE (FSC_FSR(DEVICE) | FSC_FSR(MISMATCH))
#define FSC_FSR_TASK_TRUE (FSC_FSR(OK) | FSC_FSR(UNCHANGED))
#define FSC_FSR_TASK_FALSE (FSC_FSR(DEVICE))
#define FSC_FSR_READRECORD_TRUE (FSC_FSR(OK))
#define FSC_FSR_READRECORD_FALSE (FSC_FSR(END) | FSC_FSR(BUF_TOO_SMALL) | FSC_FSR(DEVICE) | \
                                  FSC_FSR(LOST) | FSC_FSR(CORRUPT) | FSC_FSR(AUTH_FAIL))
#define FSC_FSR_SERVICE_TRUE (FSC_FSR(OK) | FSC_FSR(UNCHANGED))
#define FSC_FSR_SERVICE_FALSE (FSC_FSR(DEVICE) | FSC_FSR(MISMATCH))

#define FSC_FSR_CHECK(call, row, r, o) \
    (void)FSContractCheck(call, r, (int)(o), (int)SSF_FSR_OUTCOME_MAX, FSC_FSR_##row##_TRUE, \
                          FSC_FSR_##row##_FALSE)

static bool FSCRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                       const uint8_t *saltOpt, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t o = SSF_FSR_OUTCOME_MAX;
    bool r = SSFFSRFormat(ctxOpt, sectorCount, keyOpt, keyLen, saltOpt,
                          (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FSR_CHECK("SSFFSRFormat", FORMAT, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                      size_t keyLen, const uint8_t *seedOpt, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t o = SSF_FSR_OUTCOME_MAX;
    bool r = SSFFSRMount(vol, ctxOpt, sectorCount, keyOpt, keyLen, seedOpt,
                         (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FSR_CHECK("SSFFSRMount", MOUNT, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCRAppend(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                       SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t o = SSF_FSR_OUTCOME_MAX;
    bool r = SSFFSRAppend(vol, data, dataLen, (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FSR_CHECK("SSFFSRAppend", APPEND, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCRReset(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t o = SSF_FSR_OUTCOME_MAX;
    bool r = SSFFSRReset(vol, (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FSR_CHECK("SSFFSRReset", RESET, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCRTask(SSFFSRVol_t *vol, bool *moreWorkOutOpt, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t o = SSF_FSR_OUTCOME_MAX;
    bool r = SSFFSRTask(vol, moreWorkOutOpt, (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FSR_CHECK("SSFFSRTask", TASK, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCRReadRecord(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *bufOut,
                           size_t bufSize, size_t *recordLenOut, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t o = SSF_FSR_OUTCOME_MAX;
    bool r = SSFFSRReadRecord(vol, reader, bufOut, bufSize, recordLenOut,
                              (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FSR_CHECK("SSFFSRReadRecord", READRECORD, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

static bool FSCRService(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                        SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t o = SSF_FSR_OUTCOME_MAX;
    bool r = SSFFSRService(vol, consumer, throughOffset, (outcomeOutOpt != NULL) ? &o : NULL);

    if (outcomeOutOpt != NULL)
    {
        FSC_FSR_CHECK("SSFFSRService", SERVICE, r, o);
        *outcomeOutOpt = o;
    }
    return r;
}

#define SSFFSRFormat FSCRFormat
#define SSFFSRMount FSCRMount
#define SSFFSRAppend FSCRAppend
#define SSFFSRReset FSCRReset
#define SSFFSRTask FSCRTask
#define SSFFSRReadRecord FSCRReadRecord
#define SSFFSRService FSCRService
#endif /* FSC_WRAP_FSR */

#endif /* FS_CONTRACT_H_INCLUDE */
