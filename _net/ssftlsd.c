/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftlsd.c                                                                                     */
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
#include <string.h>
#include <stddef.h>
#include "ssfassert.h"
#include "ssftlsd.h"
#include "ssfcrypt.h"
#include "ssfnet.h"

/* --------------------------------------------------------------------------------------------- */
/* Module defines                                                                                */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLSD_LISTENER_MAGIC (0x544c534cul)   /* 'TLSL' */
#define SSF_TLSD_CONN_MAGIC (0x544c5344ul)       /* 'TLSD' */

/* --------------------------------------------------------------------------------------------- */
/* Returns the listener whose table is l.                                                        */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSDListener_t *_SSFTLSDListenerSelf(SSFNetListener_t *l)
{
    SSFTLSDListener_t *ls;

    SSF_REQUIRE(l != NULL);
    ls = (SSFTLSDListener_t *)(void *)l;
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);
    return ls;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the child whose table is t.                                                           */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSDConn_t *_SSFTLSDSelf(SSFNetTransport_t *t)
{
    SSFTLSDConn_t *c;

    SSF_REQUIRE(t != NULL);
    c = (SSFTLSDConn_t *)(void *)t;
    SSF_REQUIRE(c->magic == SSF_TLSD_CONN_MAGIC);
    return c;
}

/* --------------------------------------------------------------------------------------------- */
/* Points the record connection at the child's buffers and sets its limits.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDRecSetup(SSFTLSDConn_t *c)
{
    SSF_REQUIRE(c != NULL);

    c->rec.role = SSF_TLSREC_ROLE_SERVER;
    c->rec.buf = c->hsBuf;
    c->rec.bufRoom = SSF_TLSD_HSBUF_SIZE;
    c->rec.io.sendBuf = c->sendRecordBuf;
    c->rec.io.sendBufSize = sizeof(c->sendRecordBuf);
    c->rec.maxRecvRecord = SSF_TLSD_CONFIG_MAX_RECV_RECORD;
    c->rec.maxSendRecord = SSF_TLSD_CONFIG_MAX_SEND_RECORD;
    c->rec.maxHandshakeMsg = 0;
    c->rec.keyUpdateRecords = SSF_TLSD_CONFIG_KEY_UPDATE_RECORDS;
}

/* --------------------------------------------------------------------------------------------- */
/* Wipes all per-connection state, keys included, and returns the child to IDLE.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDReset(SSFTLSDConn_t *c)
{
    SSFNetTransport_t transport;
    SSFNetTransport_t *inner;
    uint32_t magic;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->listener == NULL);

    /* Keep the configuration across the wipe */
    transport = c->transport;
    inner = c->rec.inner;
    magic = c->magic;

    if (c->rec.sendStateInited) SSFTLSRecordStateDeInit(&c->rec.sendState);
    if (c->rec.recvStateInited) SSFTLSRecordStateDeInit(&c->rec.recvState);
    SSFCryptSecureZero(c, sizeof(*c));

    c->transport = transport;
    c->rec.inner = inner;
    c->magic = magic;
    _SSFTLSDRecSetup(c);
    c->state = SSF_TLSD_CONN_IDLE;
}

/* --------------------------------------------------------------------------------------------- */
/* Gives back the child's handshake permit if it holds one.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDReleasePermit(SSFTLSDConn_t *c)
{
    uint16_t i;

    SSF_REQUIRE(c != NULL);

    /* Does it hold a permit? */
    if ((c->state == SSF_TLSD_CONN_HANDSHAKE) && (c->listener != NULL))
    {
        /* Yes, find it in the listener's table */
        for (i = 0; i < SSF_TLSD_CONFIG_MAX_HANDSHAKES; i++)
        {
            /* Is this its permit? */
            if (c->listener->holder[i] == c)
            {
                /* Yes, free it */
                c->listener->holder[i] = NULL;
                return;
            }
        }
        SSF_ERROR();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Takes a free handshake permit; false if the listener has none.                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDTakePermit(SSFTLSDConn_t *c, SSFPortTick_t now)
{
    uint16_t i;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->state == SSF_TLSD_CONN_WAIT_PERMIT);
    SSF_REQUIRE(c->listener != NULL);

    for (i = 0; i < SSF_TLSD_CONFIG_MAX_HANDSHAKES; i++)
    {
        /* Is this permit free? */
        if (c->listener->holder[i] == NULL)
        {
            /* Yes, the handshake timeout runs from now */
            c->listener->holder[i] = c;
            c->state = SSF_TLSD_CONN_HANDSHAKE;
            c->hsDeadline = now + c->listener->hsTimeout;
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a failed connection; returns CLOSED if the peer closed, else ERROR.                      */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDFail(SSFTLSDConn_t *c)
{
    SSFNetIOResult_t nr;

    SSF_REQUIRE(c != NULL);

    nr = SSFTLSRecFail(&c->rec);
    _SSFTLSDReleasePermit(c);
    c->state = SSF_TLSD_CONN_ERROR;
    return nr;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a handshake that held its permit too long: user_canceled, close_notify (RFC 8446 6.1).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDExpire(SSFTLSDConn_t *c)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->state == SSF_TLSD_CONN_HANDSHAKE);

    SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "Handshake timed out");
    SSFTLSRecClose(&c->rec, true);
    SSFTLSRecWipe(&c->rec);
    _SSFTLSDReleasePermit(c);
    c->state = SSF_TLSD_CONN_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Advances the server handshake.                                                                */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDDrive(SSFTLSDConn_t *c)
{
    const uint8_t *msg = NULL;
    size_t bodyLen = 0;
    uint8_t hsType = 0;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->state == SSF_TLSD_CONN_HANDSHAKE);

    r = SSFTLSRecRecvHandshakeOnce(&c->rec, &msg, &bodyLen, &hsType, false);
    if (r == SSF_TLS_IO_WANT_READ) return SSF_NET_IO_WANT_READ;
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r != SSF_TLS_IO_SUCCESS) return _SSFTLSDFail(c);
    /* Is the first message other than a ClientHello? */
    if (hsType != SSF_TLS_HS_CLIENT_HELLO)
    {
        /* Yes */
        SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "Expected ClientHello, got handshake type %u",
                               hsType);
        SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_UNEXPECTED_MSG);
        return _SSFTLSDFail(c);
    }
    /* No, the server flight is not built yet */
    SSF_TLS_TRACE_HS_ERROR(&c->rec.trace, "ClientHello of %lu bytes: server handshake not built",
                           (unsigned long)bodyLen);
    SSFTLSRecSetAlert(&c->rec, SSF_TLS_ALERT_INTERNAL_ERROR);
    return _SSFTLSDFail(c);
}

/* --------------------------------------------------------------------------------------------- */
/* Moves the child toward CONNECTED; SUCCESS once there, else WANT_READ/WANT_WRITE/CLOSED/ERROR. */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDAdvance(SSFTLSDConn_t *c)
{
    SSFPortTick_t now;

    SSF_REQUIRE(c != NULL);

    if (c->state == SSF_TLSD_CONN_CONNECTED) return SSF_NET_IO_SUCCESS;
    /* Is it failed or not accepted? */
    if ((c->state == SSF_TLSD_CONN_ERROR) || (c->state == SSF_TLSD_CONN_IDLE))
    {
        /* Yes, it has no connection */
        return SSF_NET_IO_ERROR;
    }
    now = SSFPortGetTick64();
    /* No, is it still waiting for a permit and none is free? */
    if ((c->state == SSF_TLSD_CONN_WAIT_PERMIT) && (_SSFTLSDTakePermit(c, now) == false))
    {
        /* Yes, its ClientHello stays unread */
        return SSF_NET_IO_WANT_READ;
    }
    /* No, has its permit expired? */
    if (now >= c->hsDeadline)
    {
        /* Yes */
        _SSFTLSDExpire(c);
        return SSF_NET_IO_ERROR;
    }
    return _SSFTLSDDrive(c);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns false: a server child is only accepted, never opened.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize,
                         uint16_t port)
{
    SSF_REQUIRE(hostStr != NULL);
    SSF_REQUIRE(hostSize > 0);
    SSF_UNUSED_INT(hostSize);
    SSF_UNUSED_INT(port);
    (void)_SSFTLSDSelf(t);

    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns ERROR: a server child is only accepted, never opened.                                 */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDPollOpen(SSFNetTransport_t *t)
{
    (void)_SSFTLSDSelf(t);

    return SSF_NET_IO_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SUCCESS with up to one record's worth of bytes accepted, else WANT_WRITE/CLOSED/ERROR */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                     size_t *sentOut)
{
    SSFTLSDConn_t *c;
    SSFNetIOResult_t nr;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen > 0);
    SSF_REQUIRE(sentOut != NULL);
    c = _SSFTLSDSelf(t);

    *sentOut = 0;
    nr = _SSFTLSDAdvance(c);
    /* Is the handshake still running? */
    if ((nr == SSF_NET_IO_WANT_READ) || (nr == SSF_NET_IO_WANT_WRITE))
    {
        /* Yes, no application byte can be taken yet */
        return SSF_NET_IO_WANT_WRITE;
    }
    if (nr != SSF_NET_IO_SUCCESS) return nr;
    if (c->rec.closeNotifySent) return SSF_NET_IO_ERROR;

    r = SSFTLSRecAppSend(&c->rec, buf, bufLen, sentOut);
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r != SSF_TLS_IO_SUCCESS) return _SSFTLSDFail(c);
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SUCCESS with application bytes, else WANT_READ/WANT_WRITE/CLOSED/ERROR.               */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDRecv(SSFNetTransport_t *t, uint8_t *bufOut, size_t bufSize,
                                     size_t *gotOut)
{
    SSFTLSDConn_t *c;
    SSFNetIOResult_t nr;
    SSFTLSIOResult_t r;

    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufSize > 0);
    SSF_REQUIRE(gotOut != NULL);
    c = _SSFTLSDSelf(t);

    *gotOut = 0;
    nr = _SSFTLSDAdvance(c);
    if (nr != SSF_NET_IO_SUCCESS) return nr;

    r = SSFTLSRecAppRecv(&c->rec, bufOut, bufSize, gotOut);
    if (r == SSF_TLS_IO_WANT_READ) return SSF_NET_IO_WANT_READ;
    if (r != SSF_TLS_IO_SUCCESS) return _SSFTLSDFail(c);
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes sending: the partly written record, close_notify, then the inner shutdown().         */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDShutdown(SSFNetTransport_t *t)
{
    SSFTLSDConn_t *c;
    SSFTLSIOResult_t r;

    c = _SSFTLSDSelf(t);
    if (c->state != SSF_TLSD_CONN_CONNECTED) return SSF_NET_IO_ERROR;

    r = SSFTLSRecShutdown(&c->rec);
    if (r == SSF_TLS_IO_SUCCESS) return SSF_NET_IO_SUCCESS;
    if (r == SSF_TLS_IO_WANT_WRITE) return SSF_NET_IO_WANT_WRITE;
    if (r == SSF_TLS_IO_WANT_READ) return SSF_NET_IO_WANT_READ;
    return _SSFTLSDFail(c);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends the connection without blocking: permit back, best-effort alert, inner close, wipe.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDClose(SSFNetTransport_t *t)
{
    SSFTLSDConn_t *c;
    bool isHandshaking;

    c = _SSFTLSDSelf(t);
    isHandshaking = ((c->state == SSF_TLSD_CONN_WAIT_PERMIT) ||
                     (c->state == SSF_TLSD_CONN_HANDSHAKE));

    _SSFTLSDReleasePermit(c);
    /* Was it accepted from a listener? */
    if (c->listener != NULL)
    {
        /* Yes, detach from it */
        SSF_ASSERT(c->listener->attached > 0u);
        c->listener->attached--;
        c->listener = NULL;
    }
    SSFTLSRecClose(&c->rec, isHandshaking);
    _SSFTLSDReset(c);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the inner listener is listening at *localInOut.                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSDListen(SSFNetListener_t *l, SSFNetAddr_t *localInOut, uint16_t backlog)
{
    SSFTLSDListener_t *ls;

    SSF_REQUIRE(localInOut != NULL);
    ls = _SSFTLSDListenerSelf(l);

    return ls->inner->listen(ls->inner, localInOut, backlog);
}

/* --------------------------------------------------------------------------------------------- */
/* Fails every permit holder whose handshake timed out.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDReap(SSFTLSDListener_t *ls, SSFPortTick_t now)
{
    uint16_t i;

    SSF_REQUIRE(ls != NULL);

    for (i = 0; i < SSF_TLSD_CONFIG_MAX_HANDSHAKES; i++)
    {
        SSFTLSDConn_t *c = ls->holder[i];

        /* Has this holder's permit expired? */
        if ((c != NULL) && (now >= c->hsDeadline))
        {
            /* Yes, fail its handshake */
            _SSFTLSDExpire(c);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SUCCESS when a connection was adopted into child, else WANT_READ/ERROR.               */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSDAccept(SSFNetListener_t *l, SSFNetTransport_t *child,
                                       SSFNetAddr_t *peerOutOpt)
{
    SSFTLSDListener_t *ls;
    SSFTLSDConn_t *c;
    SSFNetIOResult_t nr;

    ls = _SSFTLSDListenerSelf(l);
    c = _SSFTLSDSelf(child);
    SSF_REQUIRE(c->state == SSF_TLSD_CONN_IDLE);
    SSF_REQUIRE(ls->attached < UINT16_MAX);

    /* Handshakes nobody polls still give their permits back */
    _SSFTLSDReap(ls, SSFPortGetTick64());
    nr = ls->inner->accept(ls->inner, c->rec.inner, peerOutOpt);
    if (nr != SSF_NET_IO_SUCCESS) return nr;

    c->rec.innerOpen = true;
    /* The client speaks first, so a failure is always announced with its alert */
    c->rec.helloSent = true;
    c->rec.trace = ls->trace;
    c->listener = ls;
    ls->attached++;
    c->state = SSF_TLSD_CONN_WAIT_PERMIT;
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Stops the inner listener; accepted children are not affected.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDListenerClose(SSFNetListener_t *l)
{
    SSFTLSDListener_t *ls;

    ls = _SSFTLSDListenerSelf(l);
    ls->inner->close(ls->inner);
}

/* --------------------------------------------------------------------------------------------- */
/* Prepares a TLS listener over inner.                                                           */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDListenerInit(SSFTLSDListener_t *ls, SSFNetListener_t *inner, SSFPortTick_t hsTimeout)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic != SSF_TLSD_LISTENER_MAGIC);
    SSF_REQUIRE(inner != NULL);
    SSF_REQUIRE(inner->listen != NULL);
    SSF_REQUIRE(inner->accept != NULL);
    SSF_REQUIRE(inner->close != NULL);
    SSF_REQUIRE(hsTimeout > 0u);

    memset(ls, 0, sizeof(*ls));
    ls->listener.listen = _SSFTLSDListen;
    ls->listener.accept = _SSFTLSDAccept;
    ls->listener.close = _SSFTLSDListenerClose;
    ls->inner = inner;
    ls->hsTimeout = hsTimeout;
    ls->magic = SSF_TLSD_LISTENER_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Stops listening and releases the listener.                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDListenerDeInit(SSFTLSDListener_t *ls)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);
    SSF_REQUIRE(ls->attached == 0u);

    ls->inner->close(ls->inner);
    memset(ls, 0, sizeof(*ls));
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the trace callback copied into each child at accept().                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDListenerSetTrace(SSFTLSDListener_t *ls, SSFTLSTraceFn_t traceFnOpt,
                             void *traceCtxOpt)
{
    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(ls->magic == SSF_TLSD_LISTENER_MAGIC);

    ls->trace.fn = traceFnOpt;
    ls->trace.userCtx = traceCtxOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Prepares a TLS child over inner.                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDConnInit(SSFTLSDConn_t *c, SSFNetTransport_t *inner)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->magic != SSF_TLSD_CONN_MAGIC);
    SSF_REQUIRE(inner != NULL);
    SSF_REQUIRE(inner->send != NULL);
    SSF_REQUIRE(inner->recv != NULL);
    SSF_REQUIRE(inner->shutdown != NULL);
    SSF_REQUIRE(inner->close != NULL);

    memset(c, 0, sizeof(*c));
    c->transport.open = _SSFTLSDOpen;
    c->transport.pollOpen = _SSFTLSDPollOpen;
    c->transport.send = _SSFTLSDSend;
    c->transport.recv = _SSFTLSDRecv;
    c->transport.shutdown = _SSFTLSDShutdown;
    c->transport.close = _SSFTLSDClose;
    c->rec.inner = inner;
    _SSFTLSDRecSetup(c);
    c->state = SSF_TLSD_CONN_IDLE;
    c->magic = SSF_TLSD_CONN_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Closes any connection and wipes the child.                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDConnDeInit(SSFTLSDConn_t *c)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->magic == SSF_TLSD_CONN_MAGIC);

    _SSFTLSDClose(&c->transport);
    SSFCryptSecureZero(c, sizeof(*c));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns where the child is.                                                                   */
/* --------------------------------------------------------------------------------------------- */
SSFTLSDConnState_t SSFTLSDConnGetState(const SSFTLSDConn_t *c)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->magic == SSF_TLSD_CONN_MAGIC);

    return c->state;
}
