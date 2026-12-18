/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsm_ut.c                                                                                    */
/* Provides unit tests for ssfsm's state machine framework.                                      */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2020 Supurloop Software LLC                                                         */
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
#include "ssfsm.h"
#include "ssfport.h"
#include "ssfassert.h"

#if SSF_CONFIG_SM_UNIT_TEST == 1

#if (SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1) && !defined(_WIN32)
#ifndef SSF_SM_THREAD_PTHREAD_CLOCK_MONOTONIC
#error SSF_SM_THREAD_PTHREAD_CLOCK_MONOTONIC must be defined by ssfsm_opt.h
#endif
#endif

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
/* ssfsm's lock, for the test to release after an assertion made with it held */
extern SSF_SM_THREAD_SYNC_DECLARATION;
#define SSFSM_UT_MAX_EVENTS (5u)
#else
#define SSFSM_UT_MAX_EVENTS (4u)
#endif
#define SSFSM_UT_MAX_TIMERS (2u)
#define SSFSM_UT_NUM_SMS (SSF_SM_UNIT_TEST_2 + 1u)
#define SSFSM_UT_NUM_HANDLERS (2u)
#define SSFSM_UT_NUM_EVENTS (SSF_SM_EVENT_UTX_2 + 1u)
/* Host OS scheduling delay tolerated on top of a requested wait */
#define SSFSM_UT_SCHED_SLACK (SSF_TICKS_PER_SEC * 2u)
/* Wait so long that a missed wake signal cannot pass for scheduling delay */
#define SSFSM_UT_SIGNALLED_WAIT (SSF_TICKS_PER_SEC * 10u)
#define SSF_ASSERT_CLEAR(sm, sh, ev) \
    SSF_ASSERT(_ssfsmFlags[sm][sh][ev]); \
    _ssfsmFlags[sm][sh][ev] = false;

static bool _ssfsmFlags[SSFSM_UT_NUM_SMS][SSFSM_UT_NUM_HANDLERS][SSFSM_UT_NUM_EVENTS];
static uint8_t _utTrace[255];
static uint16_t _utTraceIndex;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if all flags are cleared, else false.                                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSMFlagsAreCleared(void)
{
    uint8_t i;
    uint8_t j;
    uint8_t k;

    for (i = 0; i < SSFSM_UT_NUM_SMS; i++)
    {
        for (j = 0; j < SSFSM_UT_NUM_HANDLERS; j++)
        {
            for (k = 0; k < SSFSM_UT_NUM_EVENTS; k++)
            {
                if (_ssfsmFlags[i][j][k] == true) return false;
            }
        }
    }
    return true;
}

/* State handler prototypes */
void UT1TestHandler1(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler);
void UT1TestHandler2(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler);
void UT2TestHandler1(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler);
void UT2TestHandler2(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler);
void UT3TestHandler1(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler);
void UT3TestHandler2(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler);
void UT3TestHandler3(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler);
void UT3TestHandler4(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler);

/* --------------------------------------------------------------------------------------------- */
/* State machine 1 test handler 1.                                                               */
/* --------------------------------------------------------------------------------------------- */
void UT1TestHandler1(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler)
{
    SSF_ASSERT(_ssfsmFlags[SSF_SM_UNIT_TEST_1][0][eid] == false);
    SSF_UNUSED_PTR(superHandler);
    _ssfsmFlags[SSF_SM_UNIT_TEST_1][0][eid] = true;
    if (eid == SSF_SM_EVENT_SUPER) { SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_SUPER); }

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        break;
    case SSF_SM_EVENT_EXIT:
        break;
    case SSF_SM_EVENT_UT1_1:
        break;
    case SSF_SM_EVENT_UT1_2:
        SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1);
        SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_1);
        SSFSMPutEvent(SSF_SM_UNIT_TEST_2, SSF_SM_EVENT_UT1_1);
        SSFSMPutEvent(SSF_SM_UNIT_TEST_2, SSF_SM_EVENT_UT1_2);
        /* DeInitHandler from within a state handler must trip the reentrancy guard */
        SSF_ASSERT_TEST(SSFSMDeInitHandler(SSF_SM_UNIT_TEST_2));
        break;
    case SSF_SM_EVENT_UTX_1:
        /* Is single-byte event data present? */
        if ((data != NULL) && (dataLen == 1))
        {
            char ed;
            SSF_SM_EVENT_DATA_ALIGN(ed);
            if (ed == 't')
            {
                SSFSMStartTimer(SSF_SM_EVENT_UT1_1, SSF_TICKS_PER_SEC);
                SSFSMStartTimerData(SSF_SM_EVENT_UTX_2, SSF_TICKS_PER_SEC << 1,
                                    (SSFSMData_t *)"a", 1);
                SSF_ASSERT_TEST(SSFSMStartTimer(SSF_SM_EVENT_UT1_2, SSF_TICKS_PER_SEC << 1));
            }
        }
        break;
    case SSF_SM_EVENT_UTX_2:
        /* Is single-byte event data present? */
        if ((data != NULL) && (dataLen == 1))
        {
            char ed;
            SSF_SM_EVENT_DATA_ALIGN(ed);
            if (ed == 'a') SSFSMTran(UT1TestHandler2);
            SSF_ASSERT_TEST(SSFSMTran(UT1TestHandler1));
        }
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* State machine 1 test handler 2.                                                               */
/* --------------------------------------------------------------------------------------------- */
void UT1TestHandler2(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler)
{
    SSF_ASSERT(_ssfsmFlags[SSF_SM_UNIT_TEST_1][1][eid] == false);
    SSF_UNUSED_PTR(superHandler);
    _ssfsmFlags[SSF_SM_UNIT_TEST_1][1][eid] = true;
    if (eid == SSF_SM_EVENT_SUPER) { SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 1, SSF_SM_EVENT_SUPER); }

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        break;
    case SSF_SM_EVENT_EXIT:
        break;
    case SSF_SM_EVENT_UT1_1:
        break;
    case SSF_SM_EVENT_UT1_2:
        break;
    case SSF_SM_EVENT_UTX_1:
        break;
    case SSF_SM_EVENT_UTX_2:
        SSF_ASSERT_TEST(SSFSMTran(UT1TestHandler2));
        /* Is 10-byte event data present? */
        if ((data != NULL) && (dataLen == 10))
        {
            char ed[10];
            SSF_SM_EVENT_DATA_ALIGN(ed);
            if (memcmp(ed, "1234567890", 10) == 0) SSFSMTran(UT1TestHandler1);
            SSF_ASSERT_TEST(SSFSMTran(UT1TestHandler1));
        }
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* State machine 2 test handler 1.                                                               */
/* --------------------------------------------------------------------------------------------- */
void UT2TestHandler1(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler)
{
    SSF_ASSERT(_ssfsmFlags[SSF_SM_UNIT_TEST_2][0][eid] == false);
    SSF_UNUSED_PTR(superHandler);
    _ssfsmFlags[SSF_SM_UNIT_TEST_2][0][eid] = true;
    if (eid == SSF_SM_EVENT_SUPER) { SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 0, SSF_SM_EVENT_SUPER); }

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        break;
    case SSF_SM_EVENT_EXIT:
        break;
    case SSF_SM_EVENT_UT2_1:
        /* Is single-byte event data present? */
        if ((data != NULL) && (dataLen == 1))
        {
            char ed;
            SSF_SM_EVENT_DATA_ALIGN(ed);
            if (ed == 'd')
            {
                SSFSMStartTimerData(SSF_SM_EVENT_UTX_1, SSF_TICKS_PER_SEC * 4,
                                    (SSFSMData_t *)"1234567890", 10);
                SSFSMStartTimerData(SSF_SM_EVENT_UTX_2, SSF_TICKS_PER_SEC * 4,
                                    (SSFSMData_t *)"1234567890", 10);
                SSFSMTran(UT2TestHandler2);
            }
        }
        break;
    case SSF_SM_EVENT_UT2_2:
        break;
    case SSF_SM_EVENT_UTX_1:
        SSFSMStopTimer(SSF_SM_EVENT_UT1_1);
        break;
    case SSF_SM_EVENT_UTX_2:
        /* Is single-byte event data present? */
        if ((data != NULL) && (dataLen == 1))
        {
            char ed;
            SSF_SM_EVENT_DATA_ALIGN(ed);
            if (ed == 't')
            {
                SSFSMStartTimer(SSF_SM_EVENT_UT1_1, SSF_TICKS_PER_SEC * 2);
                SSFSMStartTimerData(SSF_SM_EVENT_UTX_1, SSF_TICKS_PER_SEC, (SSFSMData_t *)"a", 1);
                SSFSMStartTimerData(SSF_SM_EVENT_UTX_1, SSF_TICKS_PER_SEC * 2, (SSFSMData_t *)"b", 1);
                SSFSMStartTimerData(SSF_SM_EVENT_UTX_1, SSF_TICKS_PER_SEC * 3, (SSFSMData_t *)"c", 1);
                SSFSMStartTimerData(SSF_SM_EVENT_UTX_1, SSF_TICKS_PER_SEC * 4,
                                    (SSFSMData_t *)"1234567890", 10);
                SSFSMStartTimerData(SSF_SM_EVENT_UTX_1, SSF_TICKS_PER_SEC * 5,
                                    (SSFSMData_t *)"12345678901234567890", 20);
                SSFSMStartTimerData(SSF_SM_EVENT_UTX_1, SSF_TICKS_PER_SEC,
                                    (SSFSMData_t *)"123456789012345678901234567890", 30);
                SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1, (SSFSMData_t *)"p", 1);
                SSF_ASSERT_TEST(SSFSMStartTimer(SSF_SM_EVENT_UT1_2, SSF_TICKS_PER_SEC << 1));
            }
        }
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* State machine 2 test handler 2.                                                               */
/* --------------------------------------------------------------------------------------------- */
void UT2TestHandler2(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler)
{
    SSF_ASSERT(_ssfsmFlags[SSF_SM_UNIT_TEST_2][1][eid] == false);
    SSF_UNUSED_PTR(superHandler);
    _ssfsmFlags[SSF_SM_UNIT_TEST_2][1][eid] = true;
    if (eid == SSF_SM_EVENT_SUPER) { SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 1, SSF_SM_EVENT_SUPER); }

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        SSFSMStartTimerData(SSF_SM_EVENT_UT2_2, SSF_TICKS_PER_SEC * 2,
                            (SSFSMData_t *)"12345678901234567890", 20);
        break;
    case SSF_SM_EVENT_EXIT:
        break;
    case SSF_SM_EVENT_UT2_1:
        break;
    case SSF_SM_EVENT_UT2_2:
        /* Is 20-byte event data present? */
        if ((data != NULL) && (dataLen == 20))
        {
            char ed[20];
            SSF_SM_EVENT_DATA_ALIGN(ed);
            SSF_ASSERT(memcmp(ed, (SSFSMData_t *)"12345678901234567890", 10) == 0);
            SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT2_2);
        }
        break;
    case SSF_SM_EVENT_UTX_1:
        break;
    case SSF_SM_EVENT_UTX_2:
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* State machine 3 test handler 1 super.                                                         */
/* --------------------------------------------------------------------------------------------- */
void UT3TestHandler1Super(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                          SSFVoidFn_t *superHandler)
{
    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 2;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_EXIT:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 4;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_UNIT_TEST_2:
        SSFSMTran(UT3TestHandler1);
        break;
    case SSF_SM_EVENT_UTX_1:
        /* Reached by delegation from a child; the timer must be owned by this super state */
        SSFSMStartTimer(SSF_SM_EVENT_UT1_1, SSF_TICKS_PER_SEC >> 2);
        break;
    case SSF_SM_EVENT_UT1_1:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 7;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_UT1_2:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 8;
        _utTraceIndex++;
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* State machine 3 test handler 1.                                                               */
/* --------------------------------------------------------------------------------------------- */
void UT3TestHandler1(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler)
{
    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 1;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_EXIT:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 3;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_UNIT_TEST_1:
        SSFSMTran(UT3TestHandler3);
        break;
    case SSF_SM_EVENT_UNIT_TEST_2:
        SSFSMTran(UT3TestHandler1Super);
        break;
    case SSF_SM_EVENT_UTX_2:
        /* Child-owned timer; must be cancelled when this child exits */
        SSFSMStartTimer(SSF_SM_EVENT_UT1_2, SSF_TICKS_PER_SEC >> 2);
        break;
    case SSF_SM_EVENT_UT2_1:
        SSFSMTran(UT3TestHandler4);
        break;
    default:
        SSF_SM_SUPER(UT3TestHandler1Super);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* State machine 3 test handler 4: sibling of handler 1 under handler 1 super.                   */
/* --------------------------------------------------------------------------------------------- */
void UT3TestHandler4(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler)
{
    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 9;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_EXIT:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 10;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_UNIT_TEST_1:
        SSFSMTran(UT3TestHandler3);
        break;
    default:
        SSF_SM_SUPER(UT3TestHandler1Super);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* State machine 3 test handler 3.                                                               */
/* --------------------------------------------------------------------------------------------- */
void UT3TestHandler3(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler)
{
    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 5;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_EXIT:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 6;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_UNIT_TEST_1:
        SSFSMTran(UT3TestHandler1);
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* State machine 3 test handler 2 super.                                                         */
/* --------------------------------------------------------------------------------------------- */
void UT3TestHandler2Super(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                          SSFVoidFn_t *superHandler)
{
    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 2;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_EXIT:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 4;
        _utTraceIndex++;
        break;
    default:
        SSF_SM_SUPER(UT3TestHandler1);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* State machine 3 test handler 2.                                                               */
/* --------------------------------------------------------------------------------------------- */
void UT3TestHandler2(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler)
{
    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 1;
        _utTraceIndex++;
        break;
    case SSF_SM_EVENT_EXIT:
        SSF_ASSERT(_utTraceIndex < sizeof(_utTrace));
        _utTrace[_utTraceIndex] = 3;
        _utTraceIndex++;
        break;
    default:
        SSF_SM_SUPER(UT3TestHandler2Super);
        break;
    }
}

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
/* --------------------------------------------------------------------------------------------- */
/* State machine 4 test handler 2.                                                               */
/* --------------------------------------------------------------------------------------------- */
void UT4TestHandler2(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler)
{
    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        break;
    case SSF_SM_EVENT_EXIT:
        break;
    case SSF_SM_EVENT_STATE_TIMER_UT4:
        SSF_ERROR();
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* State machine 4 test handler 1.                                                               */
/* --------------------------------------------------------------------------------------------- */
void UT4TestHandler1(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                     SSFVoidFn_t *superHandler)
{
    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        SSFSMStartTimer(SSF_SM_EVENT_STATE_TIMER_UT4, 100);
        break;
    case SSF_SM_EVENT_EXIT:
        break;
    case SSF_SM_EVENT_ABORT_UT4:
        SSFSMTran(UT4TestHandler2);
        break;
    default:
        break;
    }
}
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1 */

#if (SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1) && !defined(_WIN32)
/* How long after its start _SSFSMUTWakeThread() posts the wake signal */
#define SSFSM_UT_POST_DELAY (SSF_TICKS_PER_SEC / 5u)

/* --------------------------------------------------------------------------------------------- */
/* Thread: posts the wake signal after SSFSM_UT_POST_DELAY.                                      */
/* --------------------------------------------------------------------------------------------- */
static void *_SSFSMUTWakeThread(void *arg)
{
    struct timespec ts;

    ts.tv_sec = 0;
    ts.tv_nsec = 200000000l;
    (void)nanosleep(&ts, NULL);
    SSF_SM_THREAD_WAKE_POST();
    return arg;
}

/* --------------------------------------------------------------------------------------------- */
/* Tests that a long wait blocks until woken, and that short ones last as long as asked (SM-1).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTWakeWait(void)
{
    static const SSFSMTimeout_t longs[] =
    {
        SSF_SM_MAX_TIMEOUT, SSF_SM_MAX_TIMEOUT - 1u, SSF_SM_MAX_TIMEOUT / 2u,
        SSF_SM_MAX_TIMEOUT / 1000u, (SSF_SM_MAX_TIMEOUT / 1000u) + 1u,
        SSF_SM_MAX_TIMEOUT / 1000000u, 0x100000000ull, SSF_TICKS_PER_SEC * 60u
    };
    static const SSFSMTimeout_t shorts[] =
    {
        0, 1u, SSF_TICKS_PER_SEC / 4u, (SSF_TICKS_PER_SEC * 3u) / 2u
    };
    SSFSMTimeout_t start;
    SSFSMTimeout_t delta;
    pthread_t thread;
    uint32_t i;

    for (i = 0; i < (sizeof(longs) / sizeof(longs[0])); i++)
    {
        start = SSFPortGetTick64();
        SSF_ASSERT(pthread_create(&thread, NULL, _SSFSMUTWakeThread, NULL) == 0);
        SSF_SM_THREAD_WAKE_WAIT(longs[i]);
        delta = SSFPortGetTick64() - start;
        SSF_ASSERT(delta >= ((SSFSM_UT_POST_DELAY * 9u) / 10u));
        SSF_ASSERT(delta < (SSFSM_UT_POST_DELAY + SSFSM_UT_SCHED_SLACK));
        SSF_ASSERT(pthread_join(thread, NULL) == 0);
    }
    for (i = 0; i < (sizeof(shorts) / sizeof(shorts[0])); i++)
    {
        start = SSFPortGetTick64();
        SSF_SM_THREAD_WAKE_WAIT(shorts[i]);
        delta = SSFPortGetTick64() - start;
        SSF_ASSERT((delta + 1u) >= shorts[i]);
        SSF_ASSERT(delta < (shorts[i] + SSFSM_UT_SCHED_SLACK));
    }
}
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT && !_WIN32 */

/* --------------------------------------------------------------------------------------------- */
/* Running-timer handler: on UT1_1 starts maxTimers timers, the first with heap-held data.       */
/* --------------------------------------------------------------------------------------------- */
static void UT1TimerHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                            SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    uint32_t ei;
    SSFSMData_t timerData[2u * sizeof(SSFSMData_t *)];

    SSF_REQUIRE((eid >= SSF_SM_EVENT_ENTRY) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE(dataLen == 0);
    SSF_UNUSED_PTR(data);
    SSF_REQUIRE(superHandler != NULL);
    SSF_ASSERT((SSF_SM_EVENT_UT2_1 + SSFSM_UT_MAX_TIMERS) <= SSF_SM_EVENT_MAX);

    /* Is this the event that starts the timers? */
    if (eid == SSF_SM_EVENT_UT1_1)
    {
        /* Yes, data longer than a pointer is heap-allocated, so DeInit must free it too */
        memset(timerData, 0x5a, sizeof(timerData));
        SSFSMStartTimerData(SSF_SM_EVENT_UT2_1, 1000000u, timerData,
                            (SSFSMDataLen_t)sizeof(timerData));
        for (ei = 1; ei < SSFSM_UT_MAX_TIMERS; ei++)
        { SSFSMStartTimer((SSFSMEventId_t)(SSF_SM_EVENT_UT2_1 + ei), 1000000u); }
    }
    /* No, ENTRY and SUPER need no action */
}

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 0
/* --------------------------------------------------------------------------------------------- */
/* Event-pool capacity handler: on UT1_1 fills the pool with timers and events, then overflows.  */
/* --------------------------------------------------------------------------------------------- */
static void UT1CapacityHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                               SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    uint32_t ei;

    SSF_REQUIRE((eid >= SSF_SM_EVENT_ENTRY) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE(dataLen == 0);
    SSF_UNUSED_PTR(data);
    SSF_REQUIRE(superHandler != NULL);
    SSF_ASSERT((SSF_SM_EVENT_UT2_1 + SSFSM_UT_MAX_TIMERS) <= SSF_SM_EVENT_MAX);

    /* Is this the event that starts the capacity fill? */
    if (eid == SSF_SM_EVENT_UT1_1)
    {
        /* Yes, hold maxTimers event-pool slots with running timers */
        for (ei = 0; ei < SSFSM_UT_MAX_TIMERS; ei++)
        { SSFSMStartTimer((SSFSMEventId_t)(SSF_SM_EVENT_UT2_1 + ei), 1000000u); }

        /* Queue maxEvents events; inside a handler they queue rather than dispatch */
        for (ei = 0; ei < SSFSM_UT_MAX_EVENTS; ei++)
        { SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_1); }

        /* Pool is full, so one more event must assert */
        SSF_ASSERT_TEST(SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_1));
    }
    /* No, ENTRY, SUPER and the queued events need no action */
}
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT == 0 */

/* Longer than a pointer, so ssfsm keeps it in the heap */
#define SSFSM_UT_DROP_LONG (2u * sizeof(SSFSMData_t *))

/* What the queued-event tests' handlers post, and the events they saw */
typedef struct
{
    bool isPostOnEntry;              /* ENTRY of machine 1 queues 3 events to each machine */
    bool isPostOnExit;               /* EXIT of child and parent queues events to their machine */
    uint32_t seen1;                  /* Events machine 1 got */
    uint32_t seen2;                  /* Events machine 2 got, in order */
} SSFSMUTDrop_t;
static SSFSMUTDrop_t _utDrop;

/* --------------------------------------------------------------------------------------------- */
/* Queues event k (0..2) to smid: without data, with data in the pointer, with data in the heap. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTDropPost(SSFSMId_t smid, uint32_t k)
{
    SSFSMData_t data[SSFSM_UT_DROP_LONG];

    memset(data, (int)(k + 1u), sizeof(data));
    SSFSMPutEventData(smid, (SSFSMEventId_t)(SSF_SM_EVENT_UT1_1 + (int32_t)k),
                      (k == 0) ? NULL : data,
                      (k == 0) ? 0 : ((k == 1u) ? 1u : (SSFSMDataLen_t)sizeof(data)));
}

/* --------------------------------------------------------------------------------------------- */
/* Parent state of the queued-event tests: its EXIT posts to its own machine if asked.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTDropParent(SSFSMEventId_t eid, const SSFSMData_t *data,
                               SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    if ((eid == SSF_SM_EVENT_EXIT) && _utDrop.isPostOnExit)
    { _SSFSMUTDropPost(SSFSMGetActive(), 1u); }
}

/* --------------------------------------------------------------------------------------------- */
/* State of the queued-event tests: posts as _utDrop asks and checks and counts what it gets.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTDropHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                                SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    uint32_t k;

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        if ((SSFSMGetActive() != SSF_SM_UNIT_TEST_1) || (_utDrop.isPostOnEntry == false)) break;
        for (k = 0; k < 3u; k++)
        {
            _SSFSMUTDropPost(SSF_SM_UNIT_TEST_1, k);
            _SSFSMUTDropPost(SSF_SM_UNIT_TEST_2, k);
        }
        break;
    case SSF_SM_EVENT_EXIT:
        if (_utDrop.isPostOnExit) _SSFSMUTDropPost(SSFSMGetActive(), 2u);
        break;
    case SSF_SM_EVENT_SUPER:
        SSF_SM_SUPER(_SSFSMUTDropParent);
        break;
    default:
        if (SSFSMGetActive() == SSF_SM_UNIT_TEST_1)
        {
            _utDrop.seen1++;
            break;
        }
        /* Machine 2 gets its events in order, with their data */
        SSF_ASSERT(eid == (SSFSMEventId_t)(SSF_SM_EVENT_UT1_1 + (int32_t)_utDrop.seen2));
        _utDrop.seen2++;
        SSF_ASSERT(dataLen == ((eid == SSF_SM_EVENT_UT1_1) ? 0 :
                               ((_utDrop.seen2 == 2u) ? 1u : SSFSM_UT_DROP_LONG)));
        for (k = 0; k < dataLen; k++) SSF_ASSERT(data[k] == _utDrop.seen2);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Tests that SSFSMDeInitHandler() discards its machine's queued events, and only those (SM-2).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTDropEvents(void)
{
    uint32_t i;

    /* Few enough pool entries that leaked events would run it out */
    SSFSMInit(8u, 1u);
    for (i = 0; i < 40u; i++)
    {
        bool isRestart = ((i & 1u) != 0);

        memset(&_utDrop, 0, sizeof(_utDrop));
        _utDrop.isPostOnExit = ((i & 2u) != 0);
        SSFSMInitHandler(SSF_SM_UNIT_TEST_2, _SSFSMUTDropHandler);
        _utDrop.isPostOnEntry = true;
        SSFSMInitHandler(SSF_SM_UNIT_TEST_1, _SSFSMUTDropHandler);
        _utDrop.isPostOnEntry = false;
        SSFSMDeInitHandler(SSF_SM_UNIT_TEST_1);

        /* Started again, the machine gets nothing sent to it before */
        if (isRestart) SSFSMInitHandler(SSF_SM_UNIT_TEST_1, _SSFSMUTDropHandler);
        (void)SSFSMTask(NULL);
        SSF_ASSERT((_utDrop.seen1 == 0) && (_utDrop.seen2 == 3u));

        /* It works as before */
        if (isRestart)
        {
            SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1);
            (void)SSFSMTask(NULL);
            SSF_ASSERT(_utDrop.seen1 == 1u);
            SSFSMDeInitHandler(SSF_SM_UNIT_TEST_1);
        }
        SSFSMDeInitHandler(SSF_SM_UNIT_TEST_2);
        (void)SSFSMTask(NULL);
    }
    SSFSMDeInit();
}

/* Ticks the slow timer handler works, and the interval of the timer it then starts */
#define SSFSM_UT_SLOW_WORK (SSF_TICKS_PER_SEC / 50u)
#define SSFSM_UT_SLOW_NEXT (SSF_TICKS_PER_SEC / 20u)
static uint32_t _utSlowSeen;
static uint32_t _utMaxSeen;
static bool _utSlowIsOn;                     /* ENTRY starts the slow test's timer */

/* --------------------------------------------------------------------------------------------- */
/* Handler: ENTRY starts a timer that is due at once; its handler works SSFSM_UT_SLOW_WORK ticks */
/* and then starts a timer of SSFSM_UT_SLOW_NEXT ticks. UT2_1 starts the longest timer, UT2_2.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTSlowHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                                SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFPortTick_t start;

    SSF_UNUSED_PTR(data);
    (void)dataLen;
    SSF_REQUIRE(superHandler != NULL);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        if (_utSlowIsOn) SSFSMStartTimer(SSF_SM_EVENT_UT1_1, 0u);
        break;
    case SSF_SM_EVENT_UT2_1:
        SSFSMStartTimer(SSF_SM_EVENT_UT2_2, SSF_SM_MAX_TIMEOUT);
        break;
    case SSF_SM_EVENT_UT2_2:
        _utMaxSeen++;
        break;
    case SSF_SM_EVENT_UT1_1:
        _utSlowSeen++;
        start = SSFPortGetTick64();
        while ((SSFPortGetTick64() - start) < SSFSM_UT_SLOW_WORK) { /* Work */ }
        SSFSMStartTimer(SSF_SM_EVENT_UT1_2, SSFSM_UT_SLOW_NEXT);
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Tests that the time to the next timer is counted from after the handlers ran (SM-4).          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTSlowHandlerTimeout(void)
{
    SSFPortTick_t to = SSF_SM_MAX_TIMEOUT;

    _utSlowSeen = 0;
    _utSlowIsOn = true;
    SSFSMInit(4u, 2u);
    SSFSMInitHandler(SSF_SM_UNIT_TEST_1, _SSFSMUTSlowHandler);
    SSF_ASSERT(SSFSMTask(&to) == true);
    SSF_ASSERT(_utSlowSeen == 1u);
    /* Not SSFSM_UT_SLOW_WORK + SSFSM_UT_SLOW_NEXT, which would wake the caller that much late */
    SSF_ASSERT(to <= SSFSM_UT_SLOW_NEXT);
    SSFSMDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Tests that a timer of SSF_SM_MAX_TIMEOUT, the largest interval, does not fire (SM-5).          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTMaxTimeout(void)
{
    SSFPortTick_t to = SSF_SM_MAX_TIMEOUT;
    uint32_t i;

    _utMaxSeen = 0;
    _utSlowIsOn = false;
    SSFSMInit(4u, 2u);
    SSFSMInitHandler(SSF_SM_UNIT_TEST_1, _SSFSMUTSlowHandler);
    (void)SSFSMTask(NULL);
    SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT2_1);
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(SSFSMTask(&to) == true);
        SSF_ASSERT(_utMaxSeen == 0u);
    }
    /* Due no sooner than any interval a timer could be started with */
    SSF_ASSERT(to > (SSF_SM_MAX_TIMEOUT >> 1));
    SSFSMDeInit();
}

#if (SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1) && !defined(_WIN32)
/* Events the stress thread posts while the test thread starts and stops a machine */
#define SSFSM_UT_LOCK_POSTS (5000u)

/* Shared with the posting threads, under _utLockMutex */
static pthread_mutex_t _utLockMutex = PTHREAD_MUTEX_INITIALIZER;
static uint32_t _utLockPosted;               /* Events posted to machine 2 */
static uint32_t _utLockGot;                  /* Events machine 2 got; test thread only */
static bool _utLockIsProbe;                  /* ENTRY of machine 1 checks that posting waits */
static bool _utLockIsProbed;                 /* It did */
static pthread_t _utLockThread;

/* --------------------------------------------------------------------------------------------- */
/* Returns _utLockPosted after adding n to it.                                                   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFSMUTLockPosted(uint32_t n)
{
    uint32_t posted;

    SSF_ASSERT(pthread_mutex_lock(&_utLockMutex) == 0);
    _utLockPosted += n;
    posted = _utLockPosted;
    SSF_ASSERT(pthread_mutex_unlock(&_utLockMutex) == 0);
    return posted;
}

/* --------------------------------------------------------------------------------------------- */
/* Thread: posts *arg events to machine 2, pausing now and then.                           */
/* --------------------------------------------------------------------------------------------- */
static void *_SSFSMUTLockPoster(void *arg)
{
    struct timespec ts;
    uint32_t count = *(const uint32_t *)arg;
    uint32_t i;

    for (i = 0; i < count; i++)
    {
        SSFSMPutEvent(SSF_SM_UNIT_TEST_2, SSF_SM_EVENT_UT1_1);
        (void)_SSFSMUTLockPosted(1u);
        if ((i % 100u) != 99u) continue;
        ts.tv_sec = 0;
        ts.tv_nsec = 100000l;
        (void)nanosleep(&ts, NULL);
    }
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Handler of both machines: machine 1's ENTRY uses the pools, machine 2 counts its events.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTLockHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                                SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    static const uint32_t one = 1u;
    struct timespec ts;

    SSF_UNUSED_PTR(data);
    SSF_UNUSED_INT(dataLen);
    SSF_UNUSED_PTR(superHandler);

    if (SSFSMGetActive() == SSF_SM_UNIT_TEST_2)
    {
        if (eid == SSF_SM_EVENT_UT1_1) _utLockGot++;
        return;
    }
    if (eid != SSF_SM_EVENT_ENTRY) return;
    SSFSMStartTimer(SSF_SM_EVENT_UT2_1, 1000000u);

    /* Must another thread's post wait until this handler returns? */
    if (_utLockIsProbe)
    {
        /* Yes, give it time to get in */
        SSF_ASSERT(pthread_create(&_utLockThread, NULL, _SSFSMUTLockPoster, (void *)&one) == 0);
        ts.tv_sec = 0;
        ts.tv_nsec = 100000000l;
        (void)nanosleep(&ts, NULL);
        SSF_ASSERT(_SSFSMUTLockPosted(0) == 0);
        _utLockIsProbed = true;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Tests that other threads can post while the SSFSMTask() thread starts machines (SM-3).        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTLock(void)
{
    static const uint32_t posts = SSFSM_UT_LOCK_POSTS;
    struct timespec ts;

    SSFSMInit(SSFSM_UT_LOCK_POSTS + 8u, 2u);
    _utLockPosted = 0;
    _utLockGot = 0;
    SSFSMInitHandler(SSF_SM_UNIT_TEST_2, _SSFSMUTLockHandler);

    /* A post made while ENTRY runs waits for it, then is delivered */
    _utLockIsProbe = true;
    _utLockIsProbed = false;
    SSFSMInitHandler(SSF_SM_UNIT_TEST_1, _SSFSMUTLockHandler);
    _utLockIsProbe = false;
    SSF_ASSERT(_utLockIsProbed);
    SSF_ASSERT(pthread_join(_utLockThread, NULL) == 0);
    SSFSMDeInitHandler(SSF_SM_UNIT_TEST_1);
    (void)SSFSMTask(NULL);
    SSF_ASSERT((_SSFSMUTLockPosted(0) == 1u) && (_utLockGot == 1u));

    /* Machines started and stopped while a thread posts: no event is lost */
    SSF_ASSERT(pthread_create(&_utLockThread, NULL, _SSFSMUTLockPoster, (void *)&posts) == 0);
    while (_SSFSMUTLockPosted(0) < (SSFSM_UT_LOCK_POSTS + 1u))
    {
        SSFSMInitHandler(SSF_SM_UNIT_TEST_1, _SSFSMUTLockHandler);
        SSFSMDeInitHandler(SSF_SM_UNIT_TEST_1);
        (void)SSFSMTask(NULL);

        /* Leave the lock free for a moment, or the posting thread may starve */
        ts.tv_sec = 0;
        ts.tv_nsec = 1000l;
        (void)nanosleep(&ts, NULL);
    }
    SSF_ASSERT(pthread_join(_utLockThread, NULL) == 0);
    (void)SSFSMTask(NULL);
    SSF_ASSERT(_utLockGot == (SSFSM_UT_LOCK_POSTS + 1u));
    SSFSMDeInit();
}
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT && !_WIN32 */

/* --------------------------------------------------------------------------------------------- */
/* Shared-handler test: two machines run one handler set and record SSFSMGetActive() each call.  */
/* --------------------------------------------------------------------------------------------- */
#define SSFSM_UT_SHARED_S (1u)
#define SSFSM_UT_SHARED_A (2u)
#define SSFSM_UT_SHARED_B (3u)
#define SSFSM_UT_SHARED_MAX_LOG (24u)

typedef struct
{
    uint8_t handler;
    SSFSMEventId_t eid;
} SSFSMUTSharedLog_t;

static SSFSMUTSharedLog_t _utSharedLog[SSFSM_UT_NUM_SMS][SSFSM_UT_SHARED_MAX_LOG];
static uint8_t _utSharedLogLen[SSFSM_UT_NUM_SMS];

/* Expected calls per machine: init, an event passed to the super, a transition, a timer, deinit */
static const SSFSMUTSharedLog_t _utSharedExpected[] =
{
    { SSFSM_UT_SHARED_A, SSF_SM_EVENT_SUPER }, { SSFSM_UT_SHARED_S, SSF_SM_EVENT_SUPER },
    { SSFSM_UT_SHARED_S, SSF_SM_EVENT_ENTRY }, { SSFSM_UT_SHARED_A, SSF_SM_EVENT_ENTRY },
    { SSFSM_UT_SHARED_A, SSF_SM_EVENT_UT1_1 }, { SSFSM_UT_SHARED_S, SSF_SM_EVENT_UT1_1 },
    { SSFSM_UT_SHARED_A, SSF_SM_EVENT_UTX_1 }, { SSFSM_UT_SHARED_A, SSF_SM_EVENT_SUPER },
    { SSFSM_UT_SHARED_B, SSF_SM_EVENT_SUPER }, { SSFSM_UT_SHARED_A, SSF_SM_EVENT_EXIT },
    { SSFSM_UT_SHARED_S, SSF_SM_EVENT_EXIT }, { SSFSM_UT_SHARED_B, SSF_SM_EVENT_ENTRY },
    { SSFSM_UT_SHARED_B, SSF_SM_EVENT_UTX_2 }, { SSFSM_UT_SHARED_B, SSF_SM_EVENT_SUPER },
    { SSFSM_UT_SHARED_B, SSF_SM_EVENT_EXIT },
};

/* --------------------------------------------------------------------------------------------- */
/* Records a call of a shared handler under the machine SSFSMGetActive() reports.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTSharedLog(uint8_t handler, SSFSMEventId_t eid)
{
    SSFSMId_t smid = SSFSMGetActive();

    SSF_ASSERT((smid == SSF_SM_UNIT_TEST_1) || (smid == SSF_SM_UNIT_TEST_2));
    SSF_ASSERT(_utSharedLogLen[smid] < SSFSM_UT_SHARED_MAX_LOG);
    _utSharedLog[smid][_utSharedLogLen[smid]].handler = handler;
    _utSharedLog[smid][_utSharedLogLen[smid]].eid = eid;
    _utSharedLogLen[smid]++;
}

/* --------------------------------------------------------------------------------------------- */
/* Shared super state S: records every call.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void UTSharedS(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                      SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid >= SSF_SM_EVENT_ENTRY) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE(dataLen == 0);
    SSF_UNUSED_PTR(data);
    SSF_REQUIRE(superHandler != NULL);

    _SSFSMUTSharedLog(SSFSM_UT_SHARED_S, eid);
}

/* --------------------------------------------------------------------------------------------- */
/* Shared state B, declared for A's transition.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void UTSharedB(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                      SSFVoidFn_t *superHandler);

/* --------------------------------------------------------------------------------------------- */
/* Shared state A under S: passes UT1_1 to S, and moves to B on UTX_1.                           */
/* --------------------------------------------------------------------------------------------- */
static void UTSharedA(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                      SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid >= SSF_SM_EVENT_ENTRY) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE(dataLen == 0);
    SSF_UNUSED_PTR(data);
    SSF_REQUIRE(superHandler != NULL);

    _SSFSMUTSharedLog(SSFSM_UT_SHARED_A, eid);
    /* Is S asked for, or does S handle this event too? */
    if ((eid == SSF_SM_EVENT_SUPER) || (eid == SSF_SM_EVENT_UT1_1))
    {
        /* Yes */
        SSF_SM_SUPER(UTSharedS);
    }
    else if (eid == SSF_SM_EVENT_UTX_1)
    {
        /* No, move to B, leaving S */
        SSFSMTran(UTSharedB);
    }
    else { /* No, nothing more to do */ }
}

/* --------------------------------------------------------------------------------------------- */
/* Shared state B, no super: starts a one-tick timer on entry.                                   */
/* --------------------------------------------------------------------------------------------- */
static void UTSharedB(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen,
                      SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid >= SSF_SM_EVENT_ENTRY) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE(dataLen == 0);
    SSF_UNUSED_PTR(data);
    SSF_REQUIRE(superHandler != NULL);

    _SSFSMUTSharedLog(SSFSM_UT_SHARED_B, eid);
    if (eid == SSF_SM_EVENT_ENTRY) SSFSMStartTimer(SSF_SM_EVENT_UTX_2, 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFSMGetActive() for two machines sharing handlers, and outside any handler.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSMUTGetActive(void)
{
    SSFPortTick_t deadline;
    size_t expectedLen = sizeof(_utSharedExpected) / sizeof(_utSharedExpected[0]);
    SSFSMId_t smid;
    size_t i;

    memset(_utSharedLog, 0, sizeof(_utSharedLog));
    memset(_utSharedLogLen, 0, sizeof(_utSharedLogLen));
    SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS);

    /* Not inside a handler */
    SSF_ASSERT_TEST(SSFSMGetActive());

    /* Both machines on one handler set; their events interleaved */
    SSFSMInitHandler(SSF_SM_UNIT_TEST_1, UTSharedA);
    SSFSMInitHandler(SSF_SM_UNIT_TEST_2, UTSharedA);
    SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1);
    SSFSMPutEvent(SSF_SM_UNIT_TEST_2, SSF_SM_EVENT_UT1_1);
    SSFSMPutEvent(SSF_SM_UNIT_TEST_2, SSF_SM_EVENT_UTX_1);
    SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_1);

    /* Run until both one-tick timers have fired */
    deadline = SSFPortGetTick64() + SSF_TICKS_PER_SEC;
    while (((_utSharedLogLen[SSF_SM_UNIT_TEST_1] < (expectedLen - 2u)) ||
            (_utSharedLogLen[SSF_SM_UNIT_TEST_2] < (expectedLen - 2u))) &&
           (SSFPortGetTick64() < deadline))
    {
        (void)SSFSMTask(NULL);
    }
    SSF_ASSERT_TEST(SSFSMGetActive());
    SSFSMDeInitHandler(SSF_SM_UNIT_TEST_1);
    SSFSMDeInitHandler(SSF_SM_UNIT_TEST_2);
    SSF_ASSERT_TEST(SSFSMGetActive());

    /* Every call was recorded under its own machine, in the expected order */
    for (smid = SSF_SM_UNIT_TEST_1; smid <= SSF_SM_UNIT_TEST_2; smid++)
    {
        SSF_ASSERT(_utSharedLogLen[smid] == expectedLen);
        for (i = 0; i < expectedLen; i++)
        {
            SSF_ASSERT(_utSharedLog[smid][i].handler == _utSharedExpected[i].handler);
            SSF_ASSERT(_utSharedLog[smid][i].eid == _utSharedExpected[i].eid);
        }
    }
    SSFSMDeInit();

    /* Not initialized */
    SSF_ASSERT_TEST(SSFSMGetActive());
}

/* --------------------------------------------------------------------------------------------- */
/* Performs unit test on ssfsm's external interface.                                             */
/* --------------------------------------------------------------------------------------------- */
void SSFSMUnitTest(void)
{
    SSFSMTimeout_t nextTimeout;
    SSFSMTimeout_t lastTimeout;
    SSFSMTimeout_t start;
    SSFSMTimeout_t delta;

    SSF_ASSERT_TEST(SSFSMDeInit());
    memset(_ssfsmFlags, 0, sizeof(_ssfsmFlags));
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSF_ASSERT_TEST(SSFSMInitHandler(SSF_SM_UNIT_TEST_1, UT1TestHandler1));
    SSF_ASSERT_TEST(SSFSMInitHandler(SSF_SM_UNIT_TEST_2, UT2TestHandler1));
    SSF_ASSERT_TEST(SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1));
    SSF_ASSERT_TEST(SSFSMTask(NULL));
    SSF_ASSERT_TEST(SSFSMTask(&nextTimeout));

    SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    start = SSFPortGetTick64();
    SSF_SM_THREAD_WAKE_WAIT(SSF_TICKS_PER_SEC);
    delta = SSFPortGetTick64() - start;
    SSF_ASSERT((delta > (SSF_TICKS_PER_SEC * 0.9)) &&
               (delta < (SSF_TICKS_PER_SEC + SSFSM_UT_SCHED_SLACK)));
#if !defined(_WIN32)
    _SSFSMUTWakeWait();
#endif
#endif

    SSF_ASSERT_TEST(SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS));
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSFSMInitHandler(SSF_SM_UNIT_TEST_1, UT1TestHandler1);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_ENTRY);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    start = SSFPortGetTick64();
    SSF_SM_THREAD_WAKE_WAIT(SSFSM_UT_SIGNALLED_WAIT);
    delta = SSFPortGetTick64() - start;
    SSF_ASSERT(delta < SSFSM_UT_SCHED_SLACK);

    start = SSFPortGetTick64();
    SSF_SM_THREAD_WAKE_WAIT(SSF_TICKS_PER_SEC);
    delta = SSFPortGetTick64() - start;
    SSF_ASSERT((delta > (SSF_TICKS_PER_SEC * 0.9)) &&
               (delta < (SSF_TICKS_PER_SEC + SSFSM_UT_SCHED_SLACK)));
#endif

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    while (SSFSMTask(NULL));
#endif

    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_UT1_1);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSFSMInitHandler(SSF_SM_UNIT_TEST_2, UT2TestHandler1);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 0, SSF_SM_EVENT_ENTRY);
    SSF_ASSERT(_SSFSMFlagsAreCleared());

    SSF_ASSERT_TEST(SSFSMTran(UT1TestHandler2));
    SSF_ASSERT_TEST(SSFSMStartTimerData(SSF_SM_EVENT_UT1_1, 1, (SSFSMData_t *)"a", 1));
    SSF_ASSERT_TEST(SSFSMStartTimer(SSF_SM_EVENT_UT1_1, 1));
    SSF_ASSERT_TEST(SSFSMStopTimer(SSF_SM_EVENT_UT1_1));
    SSF_ASSERT_TEST(SSFSMPutEvent(SSF_SM_MIN, SSF_SM_EVENT_UT1_1));
    SSF_ASSERT_TEST(SSFSMPutEvent(SSF_SM_MAX, SSF_SM_EVENT_UT1_1));
    SSF_ASSERT_TEST(SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_MIN));
    SSF_ASSERT_TEST(SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_MAX));
    SSF_ASSERT_TEST(SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_ENTRY));
    SSF_ASSERT_TEST(SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_EXIT));
    SSF_ASSERT_TEST(SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_SUPER));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_MIN, SSF_SM_EVENT_UT1_1, NULL, 0));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_MAX, SSF_SM_EVENT_UT1_1, NULL, 0));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_MIN, NULL, 0));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_MAX, NULL, 0));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_ENTRY, NULL, 0));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_EXIT, NULL, 0));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_SUPER, NULL, 0));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1, (SSFSMData_t *)"a", 0));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1, NULL, 1));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_MIN, SSF_SM_EVENT_UT1_1, (SSFSMData_t *)"a", 1));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_MAX, SSF_SM_EVENT_UT1_1, (SSFSMData_t *)"a", 1));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_MIN, (SSFSMData_t *)"a", 1));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_MAX, (SSFSMData_t *)"a", 1));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_ENTRY, (SSFSMData_t *)"a", 1));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_EXIT, (SSFSMData_t *)"a", 1));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_SUPER, (SSFSMData_t *)"a", 1));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_MIN, SSF_SM_EVENT_UT1_1,
                                      (SSFSMData_t *)"1234567890", 10));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_MAX, SSF_SM_EVENT_UT1_1,
                                      (SSFSMData_t *)"1234567890", 10));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_MIN,
                                      (SSFSMData_t *)"1234567890", 10));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_MAX,
                                      (SSFSMData_t *)"1234567890", 10));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_ENTRY,
                                      (SSFSMData_t *)"1234567890", 10));
    SSF_ASSERT_TEST(SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_EXIT,
                                      (SSFSMData_t *)"1234567890", 10));
    SSF_ASSERT(SSFSMTask(NULL) == false);
    nextTimeout = SSF_SM_MAX_TIMEOUT;
    SSF_ASSERT(SSFSMTask(&nextTimeout) == false);
    SSF_ASSERT(nextTimeout == SSF_SM_MAX_TIMEOUT);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_2);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    while (SSFSMTask(NULL));
#endif

    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_UT1_2);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    while (SSFSMTask(NULL));
#else
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    nextTimeout = SSF_SM_MAX_TIMEOUT;
    SSF_ASSERT(SSFSMTask(&nextTimeout) == false);
    SSF_ASSERT(nextTimeout == SSF_SM_MAX_TIMEOUT);
#endif
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_UT1_1);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_UTX_1);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 0, SSF_SM_EVENT_UT1_1);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 0, SSF_SM_EVENT_UT1_2);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_2);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    while (SSFSMTask(NULL));
#endif

    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_UTX_2);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_2, NULL, 0);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    while (SSFSMTask(NULL));
#endif

    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_UTX_2);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_2, (SSFSMData_t *)"a", 1);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    while (SSFSMTask(NULL));
#endif

    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_UTX_2);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_EXIT);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 1, SSF_SM_EVENT_ENTRY);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_2, NULL, 0);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    while (SSFSMTask(NULL));
#endif

    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 1, SSF_SM_EVENT_UTX_2);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_2, (SSFSMData_t *)"a", 1);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    while (SSFSMTask(NULL));
#endif

    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 1, SSF_SM_EVENT_UTX_2);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_2, (SSFSMData_t *)"1234567890", 10);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    while (SSFSMTask(NULL));
#endif

    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 1, SSF_SM_EVENT_UTX_2);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 1, SSF_SM_EVENT_EXIT);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_ENTRY);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    start = SSFPortGetTick64();
    SSFSMPutEventData(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UTX_1, (SSFSMData_t *)"t", 1);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSFSMTask(NULL);
#endif

    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_UTX_1);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    nextTimeout = SSF_SM_MAX_TIMEOUT;
    SSF_ASSERT(SSFSMTask(&nextTimeout) == true);
    delta = nextTimeout;
    SSF_ASSERT((delta > (0.9 * SSF_TICKS_PER_SEC)) && (delta <= SSF_TICKS_PER_SEC));
    lastTimeout = nextTimeout;
    while (lastTimeout >= nextTimeout)
    {
        lastTimeout = nextTimeout;
        nextTimeout = SSF_SM_MAX_TIMEOUT;
        SSF_ASSERT(SSFSMTask(&nextTimeout) == true);
    }
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_UT1_1);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    delta = nextTimeout;
    SSF_ASSERT((delta > (0.9 * SSF_TICKS_PER_SEC)) && (delta < (1.1 * SSF_TICKS_PER_SEC)));
    while (lastTimeout >= nextTimeout)
    {
        lastTimeout = nextTimeout;
        nextTimeout = SSF_SM_MAX_TIMEOUT;
        SSFSMTask(&nextTimeout);
    }
    lastTimeout = nextTimeout;
    while (lastTimeout >= nextTimeout)
    {
        lastTimeout = nextTimeout;
        nextTimeout = SSF_SM_MAX_TIMEOUT;
        SSFSMTask(&nextTimeout);
    }
    delta = SSFPortGetTick64() - start;
    SSF_ASSERT((delta > (1.9 * SSF_TICKS_PER_SEC)) &&
               (delta < ((2u * SSF_TICKS_PER_SEC) + SSFSM_UT_SCHED_SLACK)));
    SSF_ASSERT(SSFSMTask(&nextTimeout) == false);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_UTX_2);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_EXIT);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 1, SSF_SM_EVENT_ENTRY);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSF_ASSERT(SSFSMTask(&nextTimeout) == false);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    start = SSFPortGetTick64();
    SSFSMPutEventData(SSF_SM_UNIT_TEST_2, SSF_SM_EVENT_UTX_2, (SSFSMData_t *)"t", 1);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSFSMTask(&nextTimeout);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 0, SSF_SM_EVENT_UTX_2);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 1, SSF_SM_EVENT_UT1_1);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
#else
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 0, SSF_SM_EVENT_UTX_2);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSF_ASSERT(SSFSMTask(&nextTimeout) == true);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 1, SSF_SM_EVENT_UT1_1);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
#endif

    delta = nextTimeout;
    SSF_ASSERT((delta > (SSF_TICKS_PER_SEC * 0.9)) && (delta < (SSF_TICKS_PER_SEC * 1.1)));
    lastTimeout = nextTimeout;
    while (lastTimeout >= nextTimeout)
    {
        lastTimeout = nextTimeout;
        nextTimeout = SSF_SM_MAX_TIMEOUT;
        SSFSMTask(&nextTimeout);
    }
    SSF_ASSERT(SSFSMTask(&nextTimeout) == false);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 0, SSF_SM_EVENT_UTX_1);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSF_ASSERT(SSFSMTask(&nextTimeout) == false);
    start = SSFPortGetTick64();
    SSFSMPutEventData(SSF_SM_UNIT_TEST_2, SSF_SM_EVENT_UT2_1, (SSFSMData_t *)"d", 1);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSFSMTask(&nextTimeout);
#endif
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 0, SSF_SM_EVENT_UT2_1);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 0, SSF_SM_EVENT_EXIT);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 1, SSF_SM_EVENT_ENTRY);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSF_ASSERT(SSFSMTask(&nextTimeout) == true);
    delta = nextTimeout;
    SSF_ASSERT((delta > (SSF_TICKS_PER_SEC * 1.9)) && (delta < (SSF_TICKS_PER_SEC * 2.1)));
    lastTimeout = nextTimeout;
    while (lastTimeout >= nextTimeout)
    {
        lastTimeout = nextTimeout;
        nextTimeout = SSF_SM_MAX_TIMEOUT;
        SSFSMTask(&nextTimeout);
    }
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_2, 1, SSF_SM_EVENT_UT2_2);
    SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 1, SSF_SM_EVENT_UT2_2);
    SSF_ASSERT(_SSFSMFlagsAreCleared());
    SSF_ASSERT(SSFSMTask(&nextTimeout) == false);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    start = SSFPortGetTick64();
    SSF_SM_THREAD_WAKE_WAIT(SSFSM_UT_SIGNALLED_WAIT);
    delta = SSFPortGetTick64() - start;
    SSF_ASSERT(delta < SSFSM_UT_SCHED_SLACK);

    start = SSFPortGetTick64();
    SSF_SM_THREAD_WAKE_WAIT(SSF_TICKS_PER_SEC);
    delta = SSFPortGetTick64() - start;
    SSF_ASSERT((delta > (SSF_TICKS_PER_SEC * 0.9)) &&
               (delta < (SSF_TICKS_PER_SEC + SSFSM_UT_SCHED_SLACK)));
#endif
    SSF_ASSERT_TEST(SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS));
    SSFSMDeInit();
    SSF_ASSERT_TEST(SSFSMDeInit());
    SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS);
    SSF_ASSERT_TEST(SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS));
    SSFSMDeInit();
    SSF_ASSERT_TEST(SSFSMDeInit());

    /* Test SSFSMDeInitHandler() assertions */
    SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS);
    SSF_ASSERT_TEST(SSFSMDeInitHandler(SSF_SM_MIN));
    SSF_ASSERT_TEST(SSFSMDeInitHandler(SSF_SM_MAX));
    SSF_ASSERT_TEST(SSFSMDeInitHandler(SSF_SM_UNIT_TEST_3));
    SSFSMDeInit();
    SSF_ASSERT_TEST(SSFSMDeInitHandler(SSF_SM_UNIT_TEST_3));

    /* Test nested states */
    SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS);

    /* Verify that super cannot have a super */
    SSF_ASSERT_TEST(SSFSMInitHandler(SSF_SM_UNIT_TEST_3, UT3TestHandler2));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_SM_THREAD_SYNC_RELEASE();
#endif

    /* Reset the framework left mid-init by the asserting SSFSMInitHandler call above */
    SSFSMDeInit();
    SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS);

    /* Verify that super entry called for nested initial state */
    _utTraceIndex = 0;
    memset(_utTrace, 0, sizeof(_utTrace));
    SSFSMInitHandler(SSF_SM_UNIT_TEST_3, UT3TestHandler1);
    SSF_ASSERT_TEST(SSFSMInitHandler(SSF_SM_UNIT_TEST_3, UT3TestHandler1));
    SSF_ASSERT(_utTraceIndex == 2);
    SSF_ASSERT(_utTrace[0] == 2);
    SSF_ASSERT(_utTrace[1] == 1);

    /* Verify that super exit called for nested state */
    _utTraceIndex = 0;
    memset(_utTrace, 0, sizeof(_utTrace));
    SSFSMDeInitHandler(SSF_SM_UNIT_TEST_3);
    SSF_ASSERT(_utTraceIndex == 2);
    SSF_ASSERT(_utTrace[0] == 3);
    SSF_ASSERT(_utTrace[1] == 4);

    /* Verify that super entry called for nested initial state */
    _utTraceIndex = 0;
    memset(_utTrace, 0, sizeof(_utTrace));
    SSFSMInitHandler(SSF_SM_UNIT_TEST_3, UT3TestHandler1);
    SSF_ASSERT(_utTraceIndex == 2);
    SSF_ASSERT(_utTrace[0] == 2);
    SSF_ASSERT(_utTrace[1] == 1);

    /* Verify super exit/entry on runtime transitions between states with and without a super */
    {
        /* Tran Handler1 (super = Handler1Super) -> Handler3 (no super) */
        _utTraceIndex = 0;
        memset(_utTrace, 0, sizeof(_utTrace));
        SSFSMPutEvent(SSF_SM_UNIT_TEST_3, SSF_SM_EVENT_UNIT_TEST_1);
        while (SSFSMTask(NULL));
        SSF_ASSERT(_utTrace[0] == 3);   /* Handler1 EXIT */
        SSF_ASSERT(_utTrace[1] == 4);   /* Handler1Super EXIT */
        SSF_ASSERT(_utTrace[2] == 5);   /* Handler3 ENTRY */

        /* Tran Handler3 (no super) -> Handler1 (super) */
        _utTraceIndex = 0;
        memset(_utTrace, 0, sizeof(_utTrace));
        SSFSMPutEvent(SSF_SM_UNIT_TEST_3, SSF_SM_EVENT_UNIT_TEST_1);
        while (SSFSMTask(NULL));
        SSF_ASSERT(_utTrace[0] == 6);   /* Handler3 EXIT */
        SSF_ASSERT(_utTrace[1] == 2);   /* Handler1Super ENTRY */
        SSF_ASSERT(_utTrace[2] == 1);   /* Handler1 ENTRY */
    }

    /* Verify super-owned timers survive sibling transitions and child-owned timers do not */
    {
        /* Arm the super timer twice and a child timer, then move to sibling Handler4 */
        _utTraceIndex = 0;
        memset(_utTrace, 0, sizeof(_utTrace));
        SSFSMPutEvent(SSF_SM_UNIT_TEST_3, SSF_SM_EVENT_UTX_1);
        SSFSMPutEvent(SSF_SM_UNIT_TEST_3, SSF_SM_EVENT_UTX_1);
        SSFSMPutEvent(SSF_SM_UNIT_TEST_3, SSF_SM_EVENT_UTX_2);
        (void)SSFSMTask(NULL);   /* Drain events; do not wait on timers */
        SSF_ASSERT(_utTraceIndex == 0);
        SSFSMPutEvent(SSF_SM_UNIT_TEST_3, SSF_SM_EVENT_UT2_1);
        (void)SSFSMTask(NULL);   /* Drain events; do not wait on timers */
        SSF_ASSERT(_utTraceIndex == 2);
        SSF_ASSERT(_utTrace[0] == 3);   /* Handler1 EXIT; no super exit/entry */
        SSF_ASSERT(_utTrace[1] == 9);   /* Handler4 ENTRY */

        nextTimeout = SSFPortGetTick64() + (SSF_TICKS_PER_SEC >> 1);
        while (nextTimeout > SSFPortGetTick64());
        (void)SSFSMTask(NULL);   /* Drain events; do not wait on timers */
        SSF_ASSERT(_utTraceIndex == 3);
        SSF_ASSERT(_utTrace[2] == 7);   /* Super timer fired exactly once; child timer did not */

        /* Re-arm the super timer from Handler4, then leave the super: timer must be cancelled */
        _utTraceIndex = 0;
        memset(_utTrace, 0, sizeof(_utTrace));
        SSFSMPutEvent(SSF_SM_UNIT_TEST_3, SSF_SM_EVENT_UTX_1);
        SSFSMPutEvent(SSF_SM_UNIT_TEST_3, SSF_SM_EVENT_UNIT_TEST_1);
        (void)SSFSMTask(NULL);   /* Drain events; do not wait on timers */
        SSF_ASSERT(_utTraceIndex == 3);
        SSF_ASSERT(_utTrace[0] == 10);  /* Handler4 EXIT */
        SSF_ASSERT(_utTrace[1] == 4);   /* Handler1Super EXIT */
        SSF_ASSERT(_utTrace[2] == 5);   /* Handler3 ENTRY */
        nextTimeout = SSFPortGetTick64() + (SSF_TICKS_PER_SEC >> 1);
        while (nextTimeout > SSFPortGetTick64());
        (void)SSFSMTask(NULL);   /* Drain events; do not wait on timers */
        SSF_ASSERT(_utTraceIndex == 3); /* Nothing fired */
    }

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSFSMInitHandler(SSF_SM_UNIT_TEST_4, UT4TestHandler1);
    SSFSMPutEvent(SSF_SM_UNIT_TEST_4, SSF_SM_EVENT_ABORT_UT4);
    nextTimeout = SSFPortGetTick64() + (SSF_TICKS_PER_SEC >> 2);
    while (nextTimeout > SSFPortGetTick64());
    while (SSFSMTask(NULL));
#endif

    /* SSFSMTask returns false with no handlers initialized (only framework inited) */
    SSFSMDeInit();
    SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS);
    SSF_ASSERT(SSFSMTask(NULL) == false);
    nextTimeout = SSF_SM_MAX_TIMEOUT;
    SSF_ASSERT(SSFSMTask(&nextTimeout) == false);
    SSF_ASSERT(nextTimeout == SSF_SM_MAX_TIMEOUT);

    /* Verify the event pool holds maxEvents + maxTimers entries */
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    {
        uint32_t ei;
        SSFSMInitHandler(SSF_SM_UNIT_TEST_1, UT1TestHandler1);
        SSF_ASSERT_CLEAR(SSF_SM_UNIT_TEST_1, 0, SSF_SM_EVENT_ENTRY);
        SSF_ASSERT(_SSFSMFlagsAreCleared());
        for (ei = 0; ei < (SSFSM_UT_MAX_EVENTS + SSFSM_UT_MAX_TIMERS); ei++)
        { SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1); }
    }
#else
    /* Without threads, events posted outside a handler dispatch at once, so fill from a handler */
    SSFSMInitHandler(SSF_SM_UNIT_TEST_1, UT1CapacityHandler);
    SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1);
#endif

    /* DeInit with timers still running must return their events to the event pool */
    SSFSMDeInit();
    SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS);
    SSFSMInitHandler(SSF_SM_UNIT_TEST_1, UT1TimerHandler);
    SSFSMPutEvent(SSF_SM_UNIT_TEST_1, SSF_SM_EVENT_UT1_1);
    SSF_ASSERT(SSFSMTask(NULL) == true);
    SSFSMDeInit();
    SSFSMInit(SSFSM_UT_MAX_EVENTS, SSFSM_UT_MAX_TIMERS);

    /* End test */
    SSFSMDeInit();
    SSF_ASSERT_TEST(SSFSMDeInit());

    _SSFSMUTDropEvents();
    _SSFSMUTSlowHandlerTimeout();
    _SSFSMUTMaxTimeout();
#if (SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1) && !defined(_WIN32)
    _SSFSMUTLock();
#endif

    _SSFSMUTGetActive();
}
#endif /* SSF_CONFIG_SM_UNIT_TEST */
