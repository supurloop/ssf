/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftlsd.h                                                                                     */
/* Provides a TLS 1.3 server (RFC 8446) as a listener over another listener.                     */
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
#ifndef SSF_TLSD_H_INCLUDE
#define SSF_TLSD_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssftls.h"
#include "ssfnet.h"
#include "ssftlsrec.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
/* The receive buffer's data room: one record plaintext and its inner content type */
#define SSF_TLSD_HSBUF_SIZE (SSF_TLSD_CONFIG_MAX_RECV_RECORD + 1u)

/* Where an accepted child is */
typedef enum
{
    SSF_TLSD_CONN_MIN = -1,
    SSF_TLSD_CONN_IDLE,              /* Initialized or closed; may be accepted into */
    SSF_TLSD_CONN_WAIT_PERMIT,       /* Accepted; waits for a handshake permit */
    SSF_TLSD_CONN_HANDSHAKE,         /* Holds a permit; the handshake is running */
    SSF_TLSD_CONN_CONNECTED,         /* Handshake complete; application data flows */
    SSF_TLSD_CONN_ERROR,             /* Failed; every call but close() returns ERROR or CLOSED */
    SSF_TLSD_CONN_MAX
} SSFTLSDConnState_t;

typedef struct SSFTLSDConn SSFTLSDConn_t;

/* A TLS listener: pass &ls->listener to a server. Its children are SSFTLSDConn_t. */
typedef struct SSFTLSDListener
{
    SSFNetListener_t listener;       /* Must be first; this is what a server is handed */
    SSFNetListener_t *inner;         /* The listener the connections arrive on (TCP) */
    SSFPortTick_t hsTimeout;         /* Most time a child holds a handshake permit */
    SSFTLSTraceCtx_t trace;          /* Copied into each child at accept() */
    SSFTLSDConn_t *holder[SSF_TLSD_CONFIG_MAX_HANDSHAKES]; /* Permit holders; NULL = free */
    uint16_t attached;               /* Children accepted and not yet closed */
    uint32_t magic;
} SSFTLSDListener_t;

/* A TLS child: one per connection, paired with an idle child of the inner listener */
struct SSFTLSDConn
{
    SSFNetTransport_t transport;     /* Must be first; this is what the server is handed */
    SSFTLSRec_t rec;                 /* The record connection, role server */
    SSFTLSDConnState_t state;
    SSFTLSDListener_t *listener;     /* The listener that accepted it, until close() */
    SSFPortTick_t hsDeadline;        /* When the permit expires, in HANDSHAKE */

    /* rec's buffers: receive (records decrypted in place, messages reassembled) and send */
    uint8_t hsBuf[SSF_TLSD_HSBUF_SIZE + SSF_TLS_AEAD_TAG_SIZE];
    uint8_t sendRecordBuf[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSD_CONFIG_MAX_SEND_RECORD + 1u +
                          SSF_TLS_AEAD_TAG_SIZE];
    uint32_t magic;
};

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
/* Prepares a TLS listener over inner; hsTimeout > 0 bounds each handshake from its permit */
void SSFTLSDListenerInit(SSFTLSDListener_t *ls, SSFNetListener_t *inner, SSFPortTick_t hsTimeout);

/* Stops listening and releases the listener; every child it accepted must be closed first */
void SSFTLSDListenerDeInit(SSFTLSDListener_t *ls);

/* Sets an optional trace callback for the children accepted from now; NULL disables tracing */
void SSFTLSDListenerSetTrace(SSFTLSDListener_t *ls, SSFTLSTraceFn_t traceFnOpt,
                             void *traceCtxOpt);

/* Prepares a TLS child over inner, an idle child of the inner listener's kind */
void SSFTLSDConnInit(SSFTLSDConn_t *c, SSFNetTransport_t *inner);

/* Closes any connection and wipes the child */
void SSFTLSDConnDeInit(SSFTLSDConn_t *c);

/* Returns where the child is */
SSFTLSDConnState_t SSFTLSDConnGetState(const SSFTLSDConn_t *c);

#if SSF_CONFIG_TLSD_UNIT_TEST == 1
void SSFTLSDUnitTest(void);
#endif /* SSF_CONFIG_TLSD_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_TLSD_H_INCLUDE */
