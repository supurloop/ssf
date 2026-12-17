/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfsm state machine configuration                                   */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_SM_OPT_H_INCLUDE
#define SSF_SM_OPT_H_INCLUDE

#include "ssfport.h"        /* SSF_CONFIG_ENABLE_THREAD_SUPPORT, SSF_TICKS_PER_SEC, etc. */
#include "ssfassert.h"

#ifdef __cplusplus
extern "C" {
#endif

/* To synchronize event signals from other contexts the following macros must be implemented. */
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
#define SSF_SM_THREAD_SYNC_DECLARATION SSF_MUTEX_DECLARATION(_ssfsmSyncMutex)
#define SSF_SM_THREAD_SYNC_INIT() SSF_MUTEX_INIT(_ssfsmSyncMutex)
#define SSF_SM_THREAD_SYNC_DEINIT() SSF_MUTEX_DEINIT(_ssfsmSyncMutex)
#define SSF_SM_THREAD_SYNC_ACQUIRE() SSF_MUTEX_ACQUIRE(_ssfsmSyncMutex)
#define SSF_SM_THREAD_SYNC_RELEASE() SSF_MUTEX_RELEASE(_ssfsmSyncMutex)

/* Port: to supply another wake mechanism, define SSF_SM_THREAD_WAKE_DECLARATION and also       */
/* SSF_SM_THREAD_WAKE_INIT, _DEINIT, _POST and _WAIT(timeout), plus extern declarations of its */
/* objects.                                                                                     */
#if defined(SSF_SM_THREAD_WAKE_DECLARATION)
/* Supplied by SSF_CONFIG_USER_FILE */
#elif defined(_WIN32)
#define SSF_SM_THREAD_WAKE_DECLARATION HANDLE gssfsmWakeSem
#define SSF_SM_THREAD_WAKE_INIT() { \
    gssfsmWakeSem = CreateSemaphore(NULL, 0, 1, NULL); \
    SSF_ASSERT(gssfsmWakeSem != NULL); \
}
#define SSF_SM_THREAD_WAKE_DEINIT() { \
    CloseHandle(gssfsmWakeSem); \
    gssfsmWakeSem = NULL; \
}
#define SSF_SM_THREAD_WAKE_POST() { ReleaseSemaphore(gssfsmWakeSem, 1, NULL); }
/* A timeout over the DWORD range waits as long as it can; SSF_MAX_NEXT_TIMEOUT is INFINITE */
#define SSF_SM_THREAD_WAKE_WAIT(timeout) { \
    DWORD waitResult; \
    SSFPortTick_t waitTo = (timeout); \
    if (waitTo == SSF_MAX_NEXT_TIMEOUT) waitTo = INFINITE; \
    else if (waitTo >= INFINITE) waitTo = INFINITE - 1u; \
    waitResult = WaitForSingleObject(gssfsmWakeSem, (DWORD)waitTo); \
    SSF_ASSERT((waitResult == WAIT_OBJECT_0) || (waitResult == WAIT_TIMEOUT)); \
}
extern HANDLE gssfsmWakeSem;
#else /* WIN32 */
/* 1 to time wake waits on CLOCK_MONOTONIC (recommended), 0 to use CLOCK_REALTIME */
#ifndef SSF_SM_THREAD_PTHREAD_CLOCK_MONOTONIC
/* Does the platform lack pthread_condattr_setclock()? */
#if defined(__APPLE__)
/* Yes, fall back to CLOCK_REALTIME */
#define SSF_SM_THREAD_PTHREAD_CLOCK_MONOTONIC (0u)
#else
/* No, use CLOCK_MONOTONIC */
#define SSF_SM_THREAD_PTHREAD_CLOCK_MONOTONIC (1u)
#endif
#endif
#include <pthread.h>
#define SSF_SM_THREAD_WAKE_DECLARATION \
    bool gssfsmIsWakeSignalled; \
    pthread_cond_t gssfsmWakeCond; \
    pthread_mutex_t gssfsmWakeMutex
extern bool gssfsmIsWakeSignalled;
extern pthread_cond_t gssfsmWakeCond;
extern pthread_mutex_t gssfsmWakeMutex;

#if SSF_SM_THREAD_PTHREAD_CLOCK_MONOTONIC == 1
#define SSF_SM_THREAD_PTHREAD_CLOCK CLOCK_MONOTONIC
#define SSF_SM_THREAD_WAKE_INIT() { \
    pthread_condattr_t attr; \
    SSF_ASSERT(pthread_condattr_init(&attr) == 0); \
    SSF_ASSERT(pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0); \
    SSF_ASSERT(pthread_cond_init(&gssfsmWakeCond, &attr) == 0); \
    SSF_ASSERT(pthread_mutex_init(&gssfsmWakeMutex, NULL) == 0); \
}
#else
#define SSF_SM_THREAD_PTHREAD_CLOCK CLOCK_REALTIME
#define SSF_SM_THREAD_WAKE_INIT() { \
    SSF_ASSERT(pthread_cond_init(&gssfsmWakeCond, NULL) == 0); \
    SSF_ASSERT(pthread_mutex_init(&gssfsmWakeMutex, NULL) == 0); \
}
#endif
#define SSF_SM_THREAD_WAKE_DEINIT() { \
    SSF_ASSERT(pthread_mutex_destroy(&gssfsmWakeMutex) == 0); \
    SSF_ASSERT(pthread_cond_destroy(&gssfsmWakeCond) == 0); \
}
#define SSF_SM_THREAD_WAKE_POST() { \
    SSF_ASSERT(pthread_mutex_lock(&gssfsmWakeMutex) == 0); \
    gssfsmIsWakeSignalled = true; \
    SSF_ASSERT(pthread_cond_signal(&gssfsmWakeCond) == 0); \
    SSF_ASSERT(pthread_mutex_unlock(&gssfsmWakeMutex) == 0); \
}

/* Longest timed wait (1 year), so the deadline fits a 32-bit time_t */
#define SSF_SM_THREAD_WAKE_MAX_SEC (31536000ul)
/* SSF_MAX_NEXT_TIMEOUT (no timer running) waits without a deadline */
#define SSF_SM_THREAD_WAKE_WAIT(timeout) { \
    SSFPortTick_t waitTo = (timeout); \
    SSF_ASSERT(pthread_mutex_lock(&gssfsmWakeMutex) == 0); \
    if ((gssfsmIsWakeSignalled == false) && (waitTo == SSF_MAX_NEXT_TIMEOUT)) { \
        SSF_ASSERT(pthread_cond_wait(&gssfsmWakeCond, &gssfsmWakeMutex) == 0); } \
    else if (gssfsmIsWakeSignalled == false) { \
        uint64_t sec = waitTo / SSF_TICKS_PER_SEC; \
        uint64_t ns = ((waitTo % SSF_TICKS_PER_SEC) * 1000000000ull) / SSF_TICKS_PER_SEC; \
        struct timespec ts; \
        int rc; \
        if (sec > SSF_SM_THREAD_WAKE_MAX_SEC) sec = SSF_SM_THREAD_WAKE_MAX_SEC; \
        SSF_ASSERT(clock_gettime(SSF_SM_THREAD_PTHREAD_CLOCK, &ts) == 0); \
        ns += (uint64_t)ts.tv_nsec; \
        if (ns >= 1000000000ull) { \
            ns -= 1000000000ull; \
            sec++; } \
        ts.tv_sec += (time_t)sec; \
        ts.tv_nsec = (long int)ns; \
        rc = pthread_cond_timedwait(&gssfsmWakeCond, &gssfsmWakeMutex, &ts); \
        SSF_ASSERT((rc == 0) || (rc == ETIMEDOUT)); } \
    gssfsmIsWakeSignalled = false; \
    SSF_ASSERT(pthread_mutex_unlock(&gssfsmWakeMutex) == 0); \
}
#endif /* WIN32 */
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */

/* Maximum number of simultaneously queued events for all state machines. */
/* Sized for ssfmqttc (8) + ssfhttpc at 4 connections (16) + ssfsntpc (3); see each module's .md */
#ifndef SSF_SM_MAX_ACTIVE_EVENTS
#define SSF_SM_MAX_ACTIVE_EVENTS (27u)
#endif

/* Maximum number of simultaneously running timers for all state machines. */
/* Sized for ssfmqttc (4) + ssfhttpc at 4 connections (8) + ssfsntpc (1); see each module's .md */
#ifndef SSF_SM_MAX_ACTIVE_TIMERS
#define SSF_SM_MAX_ACTIVE_TIMERS (13u)
#endif

/* Defines the state machine identifiers. The application lists its own machines in          */
/* SSF_SM_USER_MACHINES (in SSF_CONFIG_USER_FILE), each followed by a comma, e.g.:             */
/*     #define SSF_SM_USER_MACHINES SSF_SM_APP_MAIN, SSF_SM_APP_UI,                            */
typedef enum
{
    SSF_SM_MIN = -1,
#if SSF_CONFIG_SM_UNIT_TEST == 1
    SSF_SM_UNIT_TEST_1,
    SSF_SM_UNIT_TEST_2,
    SSF_SM_UNIT_TEST_3,
    SSF_SM_UNIT_TEST_4,
#endif /* SSF_CONFIG_SM_UNIT_TEST */
#ifdef SSF_SM_USER_MACHINES
    SSF_SM_USER_MACHINES
#elif SSF_CONFIG_SM_UNIT_TEST == 0
    SSF_SM_USER_1,
#endif /* SSF_SM_USER_MACHINES */
    SSF_SM_MQTTC,        /* _net/ssfmqttc MQTT client */
    SSF_SM_AWSPROV,      /* _net/ssfawsprov AWS IoT fleet provisioning */
    SSF_SM_HTTPC,        /* _net/ssfhttpc HTTP client: one machine per connection slot */
    SSF_SM_HTTPC_LAST = SSF_SM_HTTPC + SSF_HTTPC_CONFIG_MAX_CONNS - 1,
    SSF_SM_SNTPC,        /* _net/ssfsntpc SNTP client */
    SSF_SM_MAX
} SSFSMList_t;

/* Defines the event identifiers for all state machines. The application lists its own events */
/* in SSF_SM_USER_EVENTS (in SSF_CONFIG_USER_FILE), each followed by a comma, e.g.:            */
/*     #define SSF_SM_USER_EVENTS SSF_SM_EVENT_APP_GO, SSF_SM_EVENT_APP_STOP,                  */
typedef enum
{
    SSF_SM_EVENT_MIN = -1,
    /* Required SSF events */
    SSF_SM_EVENT_ENTRY,  /* Signalled on entry to state handler */
    SSF_SM_EVENT_EXIT,   /* Signalled on exit of state handler */
    SSF_SM_EVENT_SUPER,  /* Signalled to determine parent of current state handler */
    /* User defined events */
#if SSF_CONFIG_SM_UNIT_TEST == 1
    SSF_SM_EVENT_UT1_1,
    SSF_SM_EVENT_UT1_2,
    SSF_SM_EVENT_UT2_1,
    SSF_SM_EVENT_UT2_2,
    SSF_SM_EVENT_UTX_1,
    SSF_SM_EVENT_UTX_2,
    SSF_SM_EVENT_UNIT_TEST_1,
    SSF_SM_EVENT_UNIT_TEST_2,
    SSF_SM_EVENT_ABORT_UT4,
    SSF_SM_EVENT_STATE_TIMER_UT4,
#endif /* SSF_CONFIG_SM_UNIT_TEST */
#ifdef SSF_SM_USER_EVENTS
    SSF_SM_USER_EVENTS
#endif /* SSF_SM_USER_EVENTS */

    /* _net/ssfmqttc MQTT client (SSF_SM_MQTTC) */
    SSF_SM_EVENT_MQTTC_START,              /* API: SSFMQTTCStart() */
    SSF_SM_EVENT_MQTTC_STOP,               /* API: SSFMQTTCStop() */
    SSF_SM_EVENT_MQTTC_TRANSPORT_OPEN,     /* Pump: transport connected */
    SSF_SM_EVENT_MQTTC_LINK_FAIL,          /* Pump: transport closed on fatal error; reason */
    SSF_SM_EVENT_MQTTC_RX_CONNACK,         /* Pump: decoded CONNACK; SSFMQTTCEvConnAck_t */
    SSF_SM_EVENT_MQTTC_RX_SUBACK,          /* Pump: decoded SUBACK; SSFMQTTCEvSubAck_t */
    SSF_SM_EVENT_MQTTC_RX_PUBACK,          /* Pump: decoded PUBACK; SSFMQTTCEvPubAck_t */
    SSF_SM_EVENT_MQTTC_RX_PINGRESP,        /* Pump: PINGRESP received */
    SSF_SM_EVENT_MQTTC_TX_DRAINED,         /* Pump: tx queue emptied while STOPPING */
    SSF_SM_EVENT_MQTTC_TO_CONNECT,         /* Timer: transport open + CONNACK */
    SSF_SM_EVENT_MQTTC_TO_SUBSCRIBE,       /* Timer: SUBACK */
    SSF_SM_EVENT_MQTTC_TO_KEEPALIVE,       /* Timer: send PINGREQ */
    SSF_SM_EVENT_MQTTC_TO_PINGRESP,        /* Timer: PINGRESP */
    SSF_SM_EVENT_MQTTC_TO_TX_PUBLISH,      /* Timer: txPublish deadline check */
    SSF_SM_EVENT_MQTTC_TO_RECONNECT,       /* Timer: reconnect backoff */
    SSF_SM_EVENT_MQTTC_TO_STOP,            /* Timer: STOPPING flush limit */
    SSF_SM_EVENT_MQTTC_TO_SUB_RETRY,       /* Timer: re-subscribe refused filters */

    /* _net/ssfawsprov AWS IoT fleet provisioning (SSF_SM_AWSPROV) */
    SSF_SM_EVENT_AWSPROV_START,            /* API: SSFAWSProvStart() */
    SSF_SM_EVENT_AWSPROV_STOP,             /* API: SSFAWSProvStop() */
    SSF_SM_EVENT_AWSPROV_READY,            /* ssfmqttc: READY, every filter granted */
    SSF_SM_EVENT_AWSPROV_SUB_REFUSED,      /* ssfmqttc: READY with a refused filter */
    SSF_SM_EVENT_AWSPROV_LINK_LOST,        /* ssfmqttc: DISCONNECTED */
    SSF_SM_EVENT_AWSPROV_CONNECT_FAILED,   /* ssfmqttc: CONNECT_FAILED, transient */
    SSF_SM_EVENT_AWSPROV_CONNECT_REFUSED,  /* ssfmqttc: CONNECT_FAILED, CONNACK 1, 2, 4 or 5 */
    SSF_SM_EVENT_AWSPROV_RESPONSE,         /* Rx: a response for the step is in the work set */
    SSF_SM_EVENT_AWSPROV_TO_RESPONSE,      /* Timer: response */
    SSF_SM_EVENT_AWSPROV_TO_BACKOFF,       /* Timer: retry backoff */
    SSF_SM_EVENT_AWSPROV_TO_DEADLINE,      /* Timer: overall deadline */

    /* _net/ssfhttpc HTTP client (SSF_SM_HTTPC .. SSF_SM_HTTPC_LAST) */
    SSF_SM_EVENT_HTTPC_CLOSE,              /* API: SSFHTTPCClose() */
    SSF_SM_EVENT_HTTPC_REQUEST,            /* API: SSFHTTPCRequest() accepted a request */
    SSF_SM_EVENT_HTTPC_TRANSPORT_OPEN,     /* Pump: pollOpen() succeeded */
    SSF_SM_EVENT_HTTPC_LINK_FAIL,          /* Pump: the transport failed; data: the result */
    SSF_SM_EVENT_HTTPC_TO_CONNECT,         /* Timer: connectTimeout expired */
    SSF_SM_EVENT_HTTPC_SENT,               /* Pump: the last request byte was accepted */
    SSF_SM_EVENT_HTTPC_HEAD,               /* Pump: a final response head is complete */
    SSF_SM_EVENT_HTTPC_TO_RESPONSE,        /* Timer: responseTimeout expired */
    SSF_SM_EVENT_HTTPC_BODY,               /* Pump: body bytes, or the server's close, to handle */
    SSF_SM_EVENT_HTTPC_TO_IDLE,            /* Timer: idleTimeout check */
    SSF_SM_EVENT_HTTPC_TO_TOTAL,           /* Timer: the request's totalTimeoutOpt expired */
    SSF_SM_EVENT_HTTPC_TO_KEEPALIVE,       /* Timer: a READY connection idle for keepAliveIdle */
    SSF_SM_EVENT_HTTPC_BODY_OUT,           /* Pump: the next streamed body piece is wanted */
    SSF_SM_EVENT_HTTPC_CANCEL,             /* API: SSFHTTPCCancel() ended the request */
    SSF_SM_EVENT_HTTPC_SHUT_DONE,          /* Pump: shutdown() finished or failed */
    SSF_SM_EVENT_HTTPC_TO_SHUTDOWN,        /* Timer: the shutdown took SHUTDOWN_TICKS */

    /* _net/ssfsntpc SNTP client (SSF_SM_SNTPC) */
    SSF_SM_EVENT_SNTPC_START,              /* API: SSFSNTPCStart() */
    SSF_SM_EVENT_SNTPC_STOP,               /* API: SSFSNTPCStop() */
    SSF_SM_EVENT_SNTPC_TO_WAIT,            /* Timer: start delay, poll or retry wait over */
    SSF_SM_EVENT_SNTPC_TO_QUERY,           /* Timer: resolve or reply timeout */
    SSF_SM_EVENT_SNTPC_SENT,               /* Pump: the request was sent */
    SSF_SM_EVENT_SNTPC_REPLY,              /* Pump: a reply from the server, checked */
    SSF_SM_EVENT_SNTPC_IO_FAIL,            /* Pump: open, send or recv failed */
    SSF_SM_EVENT_MAX
} SSFSMEventList_t;

#ifdef __cplusplus
}
#endif

#endif /* SSF_SM_OPT_H_INCLUDE */
