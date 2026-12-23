/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhttphdr.h                                                                                  */
/* Builds and parses HTTP/1.1 request and response heads (RFC 9112); no I/O.                     */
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
#ifndef SSF_HTTPHDR_H_INCLUDE
#define SSF_HTTPHDR_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssf.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HTTP_HDR_MAX_HEAD_SIZE (65535u)
#define SSF_HTTP_HDR_DATE_SIZE (30u)      /* IMF-fixdate "Sun, 06 Nov 1994 08:49:37 GMT" + NUL */

/* A field to send: name and value, both NUL terminated and app owned */
typedef struct
{
    SSFCStrIn_t name;                /* A token (RFC 9110 5.1) */
    SSFCStrIn_t value;               /* Visible characters, spaces and tabs inside; may be "" */
} SSFHTTPHdrField_t;

/* A parsed field: offsets into the parsed buffer */
typedef struct
{
    uint16_t nameOff;
    uint16_t nameLen;                /* >= 1 */
    uint16_t valueOff;
    uint16_t valueLen;               /* May be 0 */
} SSFHTTPHdrFieldRef_t;

/* A parsed response head, valid only after ParseResponse() returns COMPLETE */
typedef struct
{
    uint16_t headLen;                /* Status line through the empty line, inclusive */
    uint16_t status;                 /* 100..599 */
    uint8_t versionMajor;            /* Digits of "HTTP/x.y" */
    uint8_t versionMinor;
    uint16_t reasonOff;              /* Reason phrase; may be empty */
    uint16_t reasonLen;
    uint16_t fieldCount;
    SSFHTTPHdrFieldRef_t fields[SSF_HTTP_CONFIG_MAX_FIELDS];
} SSFHTTPHdrResponse_t;

/* Why ParseRequest() returned MALFORMED */
typedef enum
{
    SSF_HTTP_HDR_REQ_ERR_NONE,
    SSF_HTTP_HDR_REQ_ERR_LINE,           /* Request line or a leading empty line not valid */
    SSF_HTTP_HDR_REQ_ERR_FIELD,          /* A field line or the final empty line not valid */
    SSF_HTTP_HDR_REQ_ERR_TOO_MANY_FIELDS, /* More than SSF_HTTP_CONFIG_MAX_FIELDS fields */
    SSF_HTTP_HDR_REQ_ERR_TOO_LARGE       /* No end within SSF_HTTP_HDR_MAX_HEAD_SIZE bytes */
} SSFHTTPHdrReqError_t;

/* A parsed request head: offsets into the parsed buffer */
typedef struct
{
    uint16_t headLen;                /* Leading empty lines through the final empty line */
    uint16_t lineOff;                /* Start of the request line */
    uint16_t lineLen;                /* Request line without CRLF; 0 until its LF is parsed */
    uint16_t methodOff;
    uint16_t methodLen;              /* >= 1 */
    uint16_t targetOff;
    uint16_t targetLen;              /* >= 1 */
    uint8_t versionMajor;            /* Digits of "HTTP/x.y" */
    uint8_t versionMinor;
    SSFHTTPHdrReqError_t error;      /* Set when MALFORMED */
    uint16_t fieldCount;
    SSFHTTPHdrFieldRef_t fields[SSF_HTTP_CONFIG_MAX_FIELDS];
} SSFHTTPHdrRequest_t;

typedef enum
{
    SSF_HTTP_HDR_MALFORMED,          /* Not a valid head, or over a limit; stream unusable */
    SSF_HTTP_HDR_INCOMPLETE,         /* Valid so far; more bytes needed */
    SSF_HTTP_HDR_COMPLETE            /* A whole head starts the buffer; see headLen */
} SSFHTTPHdrParse_t;

typedef enum
{
    SSF_HTTP_HDR_CL_NONE,            /* No Content-Length field */
    SSF_HTTP_HDR_CL_VALID,           /* One value, possibly repeated; see *lenOut */
    SSF_HTTP_HDR_CL_INVALID          /* Not a valid Content-Length; framing is unrecoverable */
} SSFHTTPHdrCL_t;

typedef enum
{
    SSF_HTTP_HDR_TE_NONE,            /* No Transfer-Encoding field */
    SSF_HTTP_HDR_TE_CHUNKED,         /* chunked is the only coding */
    SSF_HTTP_HDR_TE_CODED_CHUNKED,   /* Other codings, then chunked as the final one */
    SSF_HTTP_HDR_TE_OTHER,           /* Codings present, chunked not final: close-delimited */
    SSF_HTTP_HDR_TE_INVALID          /* Not a valid Transfer-Encoding; framing unrecoverable */
} SSFHTTPHdrTE_t;

/* Significant hex digits of the largest chunk-size held, a uint64_t */
#define SSF_HTTP_HDR_CHUNK_SIZE_MAX_DIGITS (2u * sizeof(uint64_t))

/* Longest chunk-size line SSFHTTPHdrChunkBegin() writes: the digits and CRLF */
#define SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN (SSF_HTTP_HDR_CHUNK_SIZE_MAX_DIGITS + 2u)

typedef enum
{
    SSF_HTTP_HDR_CHUNK_MORE,         /* Progress made; call again with the rest, or more input */
    SSF_HTTP_HDR_CHUNK_DONE,         /* Last chunk, trailers and final CRLF consumed */
    SSF_HTTP_HDR_CHUNK_MALFORMED     /* Not a valid chunked body; the stream is unusable */
} SSFHTTPHdrChunk_t;

/* Chunked decoder state; caller owned, set up by SSFHTTPHdrChunkedInit(); fields are private */
typedef struct
{
    uint8_t state;
    uint8_t digitCount;              /* Significant chunk-size digits held */
    char digits[SSF_HTTP_HDR_CHUNK_SIZE_MAX_DIGITS];
    uint16_t lineLen;                /* chunk-size line bytes so far */
    uint16_t trailerLen;             /* Trailer-section bytes so far */
    uint64_t remain;                 /* chunk-data bytes left in this chunk */
    uint32_t magic;
} SSFHTTPHdrChunked_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
/* Writes the request line and Host field at bufOut[0]; false with *lenOut 0 if invalid or no fit */
bool SSFHTTPHdrReqBegin(uint8_t *bufOut, size_t bufSize, size_t *lenOut, SSFCStrIn_t methodStr,
                        SSFCStrIn_t targetStr, SSFCStrIn_t hostStr, uint16_t portOpt);

/* Appends "name: value CRLF"; false with *lenInOut unchanged if invalid or no fit */
bool SSFHTTPHdrReqAddField(uint8_t *bufOut, size_t bufSize, size_t *lenInOut, SSFCStrIn_t nameStr,
                           SSFCStrIn_t valueStr);

/* Appends the empty line that ends the head */
bool SSFHTTPHdrReqEnd(uint8_t *bufOut, size_t bufSize, size_t *lenInOut);

/* Writes the status line "HTTP/1.1 status reason" CRLF at bufOut[0]; false if invalid or no fit */
bool SSFHTTPHdrRespBegin(uint8_t *bufOut, size_t bufSize, size_t *lenOut, uint16_t status,
                         SSFCStrIn_t reasonStrOpt);

/* Returns the standard reason phrase of status (RFC 9110 15), or "" if it has none */
SSFCStrIn_t SSFHTTPHdrReasonPhrase(uint16_t status);

/* Writes unixSys as an IMF-fixdate (RFC 9110 5.6.7); false with "" if out of range or no fit */
bool SSFHTTPHdrDate(SSFPortTick_t unixSys, SSFCStrOut_t dateStrOut, size_t dateStrSize);

/* Parses a response head at the start of buf; COMPLETE, INCOMPLETE or MALFORMED */
SSFHTTPHdrParse_t SSFHTTPHdrParseResponse(const uint8_t *buf, size_t bufLen,
                                          SSFHTTPHdrResponse_t *respOut);

/* Finds the next field named nameStr at or after *indexInOut, case-insensitively */
bool SSFHTTPHdrFindField(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp, SSFCStrIn_t nameStr,
                         uint16_t *indexInOut, const uint8_t **valueOut, size_t *valueLenOut);

/* Returns how many fields are named nameStr */
uint16_t SSFHTTPHdrFieldCount(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                              SSFCStrIn_t nameStr);

/* Returns true if exactly one field is named nameStr and its value equals valueStr */
bool SSFHTTPHdrFieldIsOnly(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                           SSFCStrIn_t nameStr, SSFCStrIn_t valueStr, bool isCaseInsensitive);

/* Returns true if a list element of any field named nameStr equals tokenStr case-insensitively */
bool SSFHTTPHdrFieldHasToken(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                             SSFCStrIn_t nameStr, SSFCStrIn_t tokenStr);

/* Judges every Content-Length field of a parsed head; VALID sets *lenOut */
SSFHTTPHdrCL_t SSFHTTPHdrContentLength(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                                       uint64_t *lenOut);

/* Classifies the Transfer-Encoding fields of a parsed head */
SSFHTTPHdrTE_t SSFHTTPHdrTransferEncoding(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp);

/* Parses a request head at the start of buf; COMPLETE, INCOMPLETE or MALFORMED (see error) */
SSFHTTPHdrParse_t SSFHTTPHdrParseRequest(const uint8_t *buf, size_t bufLen,
                                         SSFHTTPHdrRequest_t *reqOut);

/* SSFHTTPHdrFindField() for a parsed request head */
bool SSFHTTPHdrReqFindField(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                            SSFCStrIn_t nameStr, uint16_t *indexInOut, const uint8_t **valueOut,
                            size_t *valueLenOut);

/* SSFHTTPHdrFieldCount() for a parsed request head */
uint16_t SSFHTTPHdrReqFieldCount(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                                 SSFCStrIn_t nameStr);

/* SSFHTTPHdrFieldIsOnly() for a parsed request head */
bool SSFHTTPHdrReqFieldIsOnly(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                              SSFCStrIn_t nameStr, SSFCStrIn_t valueStr, bool isCaseInsensitive);

/* SSFHTTPHdrFieldHasToken() for a parsed request head */
bool SSFHTTPHdrReqFieldHasToken(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                                SSFCStrIn_t nameStr, SSFCStrIn_t tokenStr);

/* SSFHTTPHdrContentLength() for a parsed request head */
SSFHTTPHdrCL_t SSFHTTPHdrReqContentLength(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                                          uint64_t *lenOut);

/* SSFHTTPHdrTransferEncoding() for a parsed request head */
SSFHTTPHdrTE_t SSFHTTPHdrReqTransferEncoding(const uint8_t *buf, const SSFHTTPHdrRequest_t *req);

/* Prepares dec to decode one chunked body */
void SSFHTTPHdrChunkedInit(SSFHTTPHdrChunked_t *dec);

/* Consumes chunked framing from in; returns at most one chunk-data span, pointing into in */
SSFHTTPHdrChunk_t SSFHTTPHdrChunkedDecode(SSFHTTPHdrChunked_t *dec, const uint8_t *in,
                                         size_t inLen, size_t *usedOut,
                                         const uint8_t **dataOut, size_t *dataLenOut);

/* Appends the chunk-size line "HEX CRLF" for chunkLen > 0 data octets */
bool SSFHTTPHdrChunkBegin(uint8_t *bufOut, size_t bufSize, size_t *lenInOut, uint64_t chunkLen);

/* Appends the CRLF that ends a chunk's data */
bool SSFHTTPHdrChunkEnd(uint8_t *bufOut, size_t bufSize, size_t *lenInOut);

/* Appends the last chunk and the empty trailer section: "0" CRLF CRLF */
bool SSFHTTPHdrChunkLast(uint8_t *bufOut, size_t bufSize, size_t *lenInOut);

#if SSF_CONFIG_HTTPHDR_UNIT_TEST == 1
void SSFHTTPHdrUnitTest(void);
#endif /* SSF_CONFIG_HTTPHDR_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_HTTPHDR_H_INCLUDE */
