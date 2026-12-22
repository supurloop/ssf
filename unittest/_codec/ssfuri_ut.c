/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfuri_ut.c                                                                                   */
/* Unit tests for the strict RFC 3986 URI parser, resolver and percent codec.                    */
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
#include <stdio.h>
#include <string.h>
#include "ssfassert.h"
#include "ssfport.h"
#include "ssfuri.h"
#include "ssfhttphdr.h"

#if SSF_CONFIG_URI_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
/* Character sets written out from RFC 3986 2.2, 2.3 and 3.1, independent of ssfuri.c */
#define SSF_URI_UT_ALPHA "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
#define SSF_URI_UT_DIGIT "0123456789"
#define SSF_URI_UT_UNRESERVED SSF_URI_UT_ALPHA SSF_URI_UT_DIGIT "-._~"
#define SSF_URI_UT_SUB_DELIMS "!$&'()*+,;="
#define SSF_URI_UT_SCHEME SSF_URI_UT_ALPHA SSF_URI_UT_DIGIT "+-."
#define SSF_URI_UT_REG_NAME SSF_URI_UT_UNRESERVED SSF_URI_UT_SUB_DELIMS
#define SSF_URI_UT_USERINFO SSF_URI_UT_REG_NAME ":"
#define SSF_URI_UT_PCHAR SSF_URI_UT_USERINFO "@"
#define SSF_URI_UT_PATH SSF_URI_UT_PCHAR "/"
#define SSF_URI_UT_QUERY SSF_URI_UT_PATH "?"

/* Expected components of a parsed reference; NULL means the component is absent */
typedef struct
{
    const char *uri;
    bool isRelativeAllowed;
    const char *scheme;
    const char *userinfo;
    const char *host;
    const char *port;
    const char *path;
    const char *query;
    const char *fragment;
    SSFURIHost_t hostType;
} SSFURIUTParse_t;

/* --------------------------------------------------------------------------------------------- */
/* Vectors                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_URI_UT_REG SSF_URI_HOST_REG_NAME
#define SSF_URI_UT_V4 SSF_URI_HOST_IPV4
#define SSF_URI_UT_V6 SSF_URI_HOST_IPV6
#define SSF_URI_UT_VF SSF_URI_HOST_IPVFUTURE
#define SSF_URI_UT_NONE SSF_URI_HOST_NONE

static const SSFURIUTParse_t _ssfURIUTParseOk[] =
{
    /* RFC 3986 1.1.2 examples */
    { "ftp://ftp.is.co.za/rfc/rfc1808.txt", false,
      "ftp", NULL, "ftp.is.co.za", NULL, "/rfc/rfc1808.txt", NULL, NULL, SSF_URI_UT_REG },
    { "http://www.ietf.org/rfc/rfc2396.txt", false,
      "http", NULL, "www.ietf.org", NULL, "/rfc/rfc2396.txt", NULL, NULL, SSF_URI_UT_REG },
    { "ldap://[2001:db8::7]/c=GB?objectClass?one", false,
      "ldap", NULL, "2001:db8::7", NULL, "/c=GB", "objectClass?one", NULL, SSF_URI_UT_V6 },
    { "mailto:John.Doe@example.com", false,
      "mailto", NULL, NULL, NULL, "John.Doe@example.com", NULL, NULL, SSF_URI_UT_NONE },
    { "news:comp.infosystems.www.servers.unix", false,
      "news", NULL, NULL, NULL, "comp.infosystems.www.servers.unix", NULL, NULL,
      SSF_URI_UT_NONE },
    { "tel:+1-816-555-1212", false,
      "tel", NULL, NULL, NULL, "+1-816-555-1212", NULL, NULL, SSF_URI_UT_NONE },
    { "telnet://192.0.2.16:80/", false,
      "telnet", NULL, "192.0.2.16", "80", "/", NULL, NULL, SSF_URI_UT_V4 },
    { "urn:oasis:names:specification:docbook:dtd:xml:4.1.2", false,
      "urn", NULL, NULL, NULL, "oasis:names:specification:docbook:dtd:xml:4.1.2", NULL, NULL,
      SSF_URI_UT_NONE },

    /* RFC 3986 3 examples */
    { "foo://example.com:8042/over/there?name=ferret#nose", false,
      "foo", NULL, "example.com", "8042", "/over/there", "name=ferret", "nose", SSF_URI_UT_REG },
    { "urn:example:animal:ferret:nose", false,
      "urn", NULL, NULL, NULL, "example:animal:ferret:nose", NULL, NULL, SSF_URI_UT_NONE },

    /* RFC 3986 Appendix B example */
    { "http://www.ics.uci.edu/pub/ietf/uri/#Related", false,
      "http", NULL, "www.ics.uci.edu", NULL, "/pub/ietf/uri/", NULL, "Related", SSF_URI_UT_REG },

    /* RFC 3986 3.2.2: the empty reg-name of a "file" URI */
    { "file:///etc/hosts", false,
      "file", NULL, "", NULL, "/etc/hosts", NULL, NULL, SSF_URI_UT_REG },

    /* RFC 3986 4.2: "./this:that" is a relative reference, "this:that" has a scheme */
    { "./this:that", true, NULL, NULL, NULL, NULL, "./this:that", NULL, NULL, SSF_URI_UT_NONE },
    { "this:that", true, "this", NULL, NULL, NULL, "that", NULL, NULL, SSF_URI_UT_NONE },

    /* RFC 3986 5.4.1 references, base "http://a/b/c/d;p?q" */
    { "g:h", true, "g", NULL, NULL, NULL, "h", NULL, NULL, SSF_URI_UT_NONE },
    { "g", true, NULL, NULL, NULL, NULL, "g", NULL, NULL, SSF_URI_UT_NONE },
    { "./g", true, NULL, NULL, NULL, NULL, "./g", NULL, NULL, SSF_URI_UT_NONE },
    { "g/", true, NULL, NULL, NULL, NULL, "g/", NULL, NULL, SSF_URI_UT_NONE },
    { "/g", true, NULL, NULL, NULL, NULL, "/g", NULL, NULL, SSF_URI_UT_NONE },
    { "//g", true, NULL, NULL, "g", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "?y", true, NULL, NULL, NULL, NULL, "", "y", NULL, SSF_URI_UT_NONE },
    { "g?y", true, NULL, NULL, NULL, NULL, "g", "y", NULL, SSF_URI_UT_NONE },
    { "#s", true, NULL, NULL, NULL, NULL, "", NULL, "s", SSF_URI_UT_NONE },
    { "g#s", true, NULL, NULL, NULL, NULL, "g", NULL, "s", SSF_URI_UT_NONE },
    { "g?y#s", true, NULL, NULL, NULL, NULL, "g", "y", "s", SSF_URI_UT_NONE },
    { ";x", true, NULL, NULL, NULL, NULL, ";x", NULL, NULL, SSF_URI_UT_NONE },
    { "g;x", true, NULL, NULL, NULL, NULL, "g;x", NULL, NULL, SSF_URI_UT_NONE },
    { "g;x?y#s", true, NULL, NULL, NULL, NULL, "g;x", "y", "s", SSF_URI_UT_NONE },
    { "", true, NULL, NULL, NULL, NULL, "", NULL, NULL, SSF_URI_UT_NONE },
    { ".", true, NULL, NULL, NULL, NULL, ".", NULL, NULL, SSF_URI_UT_NONE },
    { "./", true, NULL, NULL, NULL, NULL, "./", NULL, NULL, SSF_URI_UT_NONE },
    { "..", true, NULL, NULL, NULL, NULL, "..", NULL, NULL, SSF_URI_UT_NONE },
    { "../", true, NULL, NULL, NULL, NULL, "../", NULL, NULL, SSF_URI_UT_NONE },
    { "../g", true, NULL, NULL, NULL, NULL, "../g", NULL, NULL, SSF_URI_UT_NONE },
    { "../..", true, NULL, NULL, NULL, NULL, "../..", NULL, NULL, SSF_URI_UT_NONE },
    { "../../", true, NULL, NULL, NULL, NULL, "../../", NULL, NULL, SSF_URI_UT_NONE },
    { "../../g", true, NULL, NULL, NULL, NULL, "../../g", NULL, NULL, SSF_URI_UT_NONE },

    /* RFC 3986 5.4.2 references */
    { "../../../g", true, NULL, NULL, NULL, NULL, "../../../g", NULL, NULL, SSF_URI_UT_NONE },
    { "/./g", true, NULL, NULL, NULL, NULL, "/./g", NULL, NULL, SSF_URI_UT_NONE },
    { "/../g", true, NULL, NULL, NULL, NULL, "/../g", NULL, NULL, SSF_URI_UT_NONE },
    { "g.", true, NULL, NULL, NULL, NULL, "g.", NULL, NULL, SSF_URI_UT_NONE },
    { ".g", true, NULL, NULL, NULL, NULL, ".g", NULL, NULL, SSF_URI_UT_NONE },
    { "g..", true, NULL, NULL, NULL, NULL, "g..", NULL, NULL, SSF_URI_UT_NONE },
    { "..g", true, NULL, NULL, NULL, NULL, "..g", NULL, NULL, SSF_URI_UT_NONE },
    { "g;x=1/./y", true, NULL, NULL, NULL, NULL, "g;x=1/./y", NULL, NULL, SSF_URI_UT_NONE },
    { "g?y/./x", true, NULL, NULL, NULL, NULL, "g", "y/./x", NULL, SSF_URI_UT_NONE },
    { "g#s/../x", true, NULL, NULL, NULL, NULL, "g", NULL, "s/../x", SSF_URI_UT_NONE },
    { "http:g", true, "http", NULL, NULL, NULL, "g", NULL, NULL, SSF_URI_UT_NONE },

    /* RFC 2732 2 examples (IPv6 literals in URLs) */
    { "http://[FEDC:BA98:7654:3210:FEDC:BA98:7654:3210]:80/index.html", false,
      "http", NULL, "FEDC:BA98:7654:3210:FEDC:BA98:7654:3210", "80", "/index.html", NULL, NULL,
      SSF_URI_UT_V6 },
    { "http://[1080:0:0:0:8:800:200C:417A]/index.html", false,
      "http", NULL, "1080:0:0:0:8:800:200C:417A", NULL, "/index.html", NULL, NULL,
      SSF_URI_UT_V6 },
    { "http://[3ffe:2a00:100:7031::1]", false,
      "http", NULL, "3ffe:2a00:100:7031::1", NULL, "", NULL, NULL, SSF_URI_UT_V6 },
    { "http://[1080::8:800:200C:417A]/foo", false,
      "http", NULL, "1080::8:800:200C:417A", NULL, "/foo", NULL, NULL, SSF_URI_UT_V6 },
    { "http://[::192.9.5.5]/ipng", false,
      "http", NULL, "::192.9.5.5", NULL, "/ipng", NULL, NULL, SSF_URI_UT_V6 },
    { "http://[::FFFF:129.144.52.38]:80/index.html", false,
      "http", NULL, "::FFFF:129.144.52.38", "80", "/index.html", NULL, NULL, SSF_URI_UT_V6 },
    { "http://[2010:836B:4179::836B:4179]", false,
      "http", NULL, "2010:836B:4179::836B:4179", NULL, "", NULL, NULL, SSF_URI_UT_V6 },

    /* RFC 3986 3.2.2 IPvFuture; "v" is case-insensitive (RFC 5234 2.3) */
    { "s://[v1.fe80::a+en1]/", false,
      "s", NULL, "v1.fe80::a+en1", NULL, "/", NULL, NULL, SSF_URI_UT_VF },
    { "s://[VF.x]", false, "s", NULL, "VF.x", NULL, "", NULL, NULL, SSF_URI_UT_VF },

    /* RFC 3986 3.2.1, 3.2.3: userinfo, empty port, empty authority */
    { "s://u:p%41@h:/", false, "s", "u:p%41", "h", "", "/", NULL, NULL, SSF_URI_UT_REG },
    { "s://@h", false, "s", "", "h", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://", false, "s", NULL, "", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://:", false, "s", NULL, "", "", "", NULL, NULL, SSF_URI_UT_REG },
    { "s://h:0123456789/", false, "s", NULL, "h", "0123456789", "/", NULL, NULL,
      SSF_URI_UT_REG },

    /* RFC 3986 3.2.2: first match wins, so these numeric hosts are reg-names */
    { "s://0.0.0.0", false, "s", NULL, "0.0.0.0", NULL, "", NULL, NULL, SSF_URI_UT_V4 },
    { "s://255.255.255.255", false, "s", NULL, "255.255.255.255", NULL, "", NULL, NULL,
      SSF_URI_UT_V4 },
    { "s://9.10.99.100", false, "s", NULL, "9.10.99.100", NULL, "", NULL, NULL, SSF_URI_UT_V4 },
    { "s://199.200.249.250", false, "s", NULL, "199.200.249.250", NULL, "", NULL, NULL,
      SSF_URI_UT_V4 },
    { "s://256.1.1.1", false, "s", NULL, "256.1.1.1", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://1.2.3.04", false, "s", NULL, "1.2.3.04", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://01.2.3.4", false, "s", NULL, "01.2.3.4", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://00.2.3.4", false, "s", NULL, "00.2.3.4", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://1.2.3", false, "s", NULL, "1.2.3", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://1.2.3.4.5", false, "s", NULL, "1.2.3.4.5", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://1.2.3.", false, "s", NULL, "1.2.3.", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://1..2.3", false, "s", NULL, "1..2.3", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://1234.1.1.1", false, "s", NULL, "1234.1.1.1", NULL, "", NULL, NULL, SSF_URI_UT_REG },
    { "s://%41.b", false, "s", NULL, "%41.b", NULL, "", NULL, NULL, SSF_URI_UT_REG },

    /* RFC 3986 3.3: path forms */
    { "s:/a//b", false, "s", NULL, NULL, NULL, "/a//b", NULL, NULL, SSF_URI_UT_NONE },
    { "s:", false, "s", NULL, NULL, NULL, "", NULL, NULL, SSF_URI_UT_NONE },
    { "s:?", false, "s", NULL, NULL, NULL, "", "", NULL, SSF_URI_UT_NONE },
    { "s:#", false, "s", NULL, NULL, NULL, "", NULL, "", SSF_URI_UT_NONE },
    { "s:?#", false, "s", NULL, NULL, NULL, "", "", "", SSF_URI_UT_NONE },
    { "s:a%2Fb%2f?q%20#f%7E", false, "s", NULL, NULL, NULL, "a%2Fb%2f", "q%20", "f%7E",
      SSF_URI_UT_NONE },
    { "s:/@:/?/?#/?", false, "s", NULL, NULL, NULL, "/@:/", "/?", "/?", SSF_URI_UT_NONE },
    { "a+b-c.d1:x", false, "a+b-c.d1", NULL, NULL, NULL, "x", NULL, NULL, SSF_URI_UT_NONE },
};

/* Inputs that are not valid; the flag says whether a relative reference was allowed */
typedef struct
{
    const char *uri;
    bool isRelativeAllowed;
} SSFURIUTParseBad_t;

static const SSFURIUTParseBad_t _ssfURIUTParseBad[] =
{
    /* Relative references where a URI is required (RFC 3986 3, 4.3) */
    { "g", false }, { "//g", false }, { "", false }, { "/a", false }, { "?q", false },
    { "#f", false },
    /* Bad scheme, or a ':' in the first segment of a relative path (RFC 3986 3.1, 4.2) */
    { ":a", true }, { "1a:b", true }, { "a_b:c", true }, { "a%41:b", true },
    { "this/is:ok?", false },
    /* Bad percent-encoding (RFC 3986 2.1) */
    { "s:%", false }, { "s:%4", false }, { "s:%G1", false }, { "s:%1G", false },
    { "s:?%", false }, { "s:#%4", false }, { "s://%/", false }, { "s://u%@h", false },
    /* Characters outside every component set (RFC 3986 2) */
    { "s:a b", false }, { "s:a\"b", false }, { "s:a<b", false }, { "s:a>b", false },
    { "s:a\\b", false }, { "s:a^b", false }, { "s:a`b", false }, { "s:a{b", false },
    { "s:a|b", false }, { "s:a}b", false }, { "s:a\x7f", false }, { "s:\xc3\xa9", false },
    { "s:a[b", false }, { "s:a]b", false }, { "s:#a#b", false }, { "s://h/a[", false },
    /* Authority errors (RFC 3986 3.2) */
    { "s://u@v@h", false }, { "s://h:8a", false }, { "s://h:-1", false }, { "s://h:8:9", false },
    { "s://h[1]", false }, { "s://[::1", false }, { "s://[::1]x", false }, { "s://[]", false },
    { "s://[::1]:8a", false }, { "s://::1/", false }, { "s://h]/", false },
    /* IPvFuture errors (RFC 3986 3.2.2) */
    { "s://[v.x]", false }, { "s://[v1x]", false }, { "s://[v1.]", false },
    { "s://[vg.x]", false }, { "s://[v1.x%41]", false }, { "s://[v1.x/]", false },
    { "s://[w1.x]", false }, { "s://[v1]", false }, { "s://[v]", false },
};

/* IPv6address (RFC 3986 3.2.2) text forms, valid and not, tested as "s://[...]/" */
static const char *_ssfURIUTIPv6Ok[] =
{
    /* RFC 4291 2.2 */
    "2001:DB8:0:0:8:800:200C:417A", "FF01:0:0:0:0:0:0:101", "0:0:0:0:0:0:0:1",
    "0:0:0:0:0:0:0:0", "2001:DB8::8:800:200C:417A", "FF01::101", "::1", "::",
    "0:0:0:0:0:0:13.1.68.3", "0:0:0:0:0:FFFF:129.144.52.38", "::13.1.68.3",
    "::FFFF:129.144.52.38",
    /* Each grammar alternative, and "::" at each position */
    "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "::2:3:4:5:6:7:8", "::3:4:5:6:7:1.2.3.4",
    "1::3:4:5:6:7:8", "1::4:5:6:7:1.2.3.4", "1:2::4:5:6:7:8", "1:2:3::5:6:7:8",
    "1:2:3:4::6:7:8", "1:2:3:4:5::7:8", "1:2:3:4:5:6::8", "1:2:3:4:5:6:7::", "1::",
    "1::8", "1::1.2.3.4", "1:2:3:4:5::1.2.3.4", "abcd:ABCD:0:ffff::", "0000:00:0::",
    "a::b:c", "::a:b", "a:b::",
};

static const char *_ssfURIUTIPv6Bad[] =
{
    "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8",
    "1::2::3", ":::", "::::", ":1::", "1::2:", ":1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:",
    "12345::", "g::", "1:2:3:4:5:6:7:1.2.3.4", "1.2.3.4::", "1.2.3.4:1::", "::1.2.3",
    "::1.2.3.256", "::01.2.3.4", "::1.2.3.4:5", "::1.2.3.4.5", "1:2:3:4:5:6:7::1.2.3.4",
    "::%41", "::1%25eth0", ":", "1", "1:", "::1.2.3.4x", "", "1:2:3:4:5:6:7:8:1.2.3.4",
    "1::2:3:4:5:6:7:8", "::ffff:1.2.3.4:5", "1x2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8x",
};

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the component [off, off + len) equals expStr, or is absent when expStr NULL.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIUTCompIs(const char *uri, bool isPresent, uint16_t off, uint16_t len,
                            const char *expStr)
{
    if (expStr == NULL) return ((isPresent == false) && (off == 0u) && (len == 0u));
    return (isPresent && (strlen(expStr) == len) && (memcmp(&uri[off], expStr, len) == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Rebuilds a reference from its parts (RFC 3986 5.3) and checks it equals the input.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTRecompose(const char *uri, const SSFURIRef_t *ref)
{
    static char out[SSF_URI_MAX_LEN + 1u];
    size_t n = 0;
    bool isLiteral = (ref->hostType == SSF_URI_HOST_IPV6) ||
                     (ref->hostType == SSF_URI_HOST_IPVFUTURE);

#define SSF_URI_UT_PUT(p, l) { memcpy(&out[n], (p), (l)); n += (l); }
    if (ref->schemeLen > 0u)
    {
        SSF_URI_UT_PUT(&uri[ref->schemeOff], ref->schemeLen);
        SSF_URI_UT_PUT(":", 1u);
    }
    if (ref->hasAuthority)
    {
        SSF_URI_UT_PUT("//", 2u);
        if (ref->hasUserinfo)
        {
            SSF_URI_UT_PUT(&uri[ref->userinfoOff], ref->userinfoLen);
            SSF_URI_UT_PUT("@", 1u);
        }
        if (isLiteral) SSF_URI_UT_PUT("[", 1u);
        SSF_URI_UT_PUT(&uri[ref->hostOff], ref->hostLen);
        if (isLiteral) SSF_URI_UT_PUT("]", 1u);
        if (ref->hasPort)
        {
            SSF_URI_UT_PUT(":", 1u);
            SSF_URI_UT_PUT(&uri[ref->portOff], ref->portLen);
        }
    }
    else
    {
        SSF_ASSERT(ref->hostType == SSF_URI_HOST_NONE);
        SSF_ASSERT((ref->hasUserinfo == false) && (ref->hasPort == false));
    }
    SSF_URI_UT_PUT(&uri[ref->pathOff], ref->pathLen);
    if (ref->hasQuery)
    {
        SSF_URI_UT_PUT("?", 1u);
        SSF_URI_UT_PUT(&uri[ref->queryOff], ref->queryLen);
    }
    if (ref->hasFragment)
    {
        SSF_URI_UT_PUT("#", 1u);
        SSF_URI_UT_PUT(&uri[ref->fragmentOff], ref->fragmentLen);
    }
#undef SSF_URI_UT_PUT
    SSF_ASSERT(n == strlen(uri));
    SSF_ASSERT(memcmp(out, uri, n) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that a failed parse leaves *ref cleared.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTIsCleared(const SSFURIRef_t *ref)
{
    SSFURIRef_t zero;

    memset(&zero, 0, sizeof(zero));
    zero.hostType = SSF_URI_HOST_NONE;
    SSF_ASSERT(memcmp(ref, &zero, sizeof(zero)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFURIParse() against the component vectors and the invalid inputs.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTParseVectors(void)
{
    SSFURIRef_t ref;
    size_t i;

    for (i = 0; i < (sizeof(_ssfURIUTParseOk) / sizeof(_ssfURIUTParseOk[0])); i++)
    {
        const SSFURIUTParse_t *v = &_ssfURIUTParseOk[i];
        size_t size = strlen(v->uri) + 1u;

        memset(&ref, 0xa5, sizeof(ref));
        SSF_ASSERT(SSFURIParse(v->uri, size, v->isRelativeAllowed, &ref));
        SSF_ASSERT(_SSFURIUTCompIs(v->uri, (ref.schemeLen > 0u), ref.schemeOff, ref.schemeLen,
                                   v->scheme));
        SSF_ASSERT(_SSFURIUTCompIs(v->uri, ref.hasUserinfo, ref.userinfoOff, ref.userinfoLen,
                                   v->userinfo));
        SSF_ASSERT(_SSFURIUTCompIs(v->uri, ref.hasAuthority, ref.hostOff, ref.hostLen,
                                   v->host));
        SSF_ASSERT(_SSFURIUTCompIs(v->uri, ref.hasPort, ref.portOff, ref.portLen, v->port));
        SSF_ASSERT(_SSFURIUTCompIs(v->uri, true, ref.pathOff, ref.pathLen, v->path));
        SSF_ASSERT(_SSFURIUTCompIs(v->uri, ref.hasQuery, ref.queryOff, ref.queryLen, v->query));
        SSF_ASSERT(_SSFURIUTCompIs(v->uri, ref.hasFragment, ref.fragmentOff, ref.fragmentLen,
                                   v->fragment));
        SSF_ASSERT(ref.hostType == v->hostType);
        _SSFURIUTRecompose(v->uri, &ref);

        /* A URI is also a valid URI-reference */
        if (v->isRelativeAllowed == false)
        {
            SSF_ASSERT(SSFURIParse(v->uri, size, true, &ref));
        }
        /* A size that cuts off the NUL is not a string */
        SSF_ASSERT(SSFURIParse(v->uri, size - 1u, true, &ref) == false);
        _SSFURIUTIsCleared(&ref);
    }

    for (i = 0; i < (sizeof(_ssfURIUTParseBad) / sizeof(_ssfURIUTParseBad[0])); i++)
    {
        const SSFURIUTParseBad_t *v = &_ssfURIUTParseBad[i];

        memset(&ref, 0xa5, sizeof(ref));
        SSF_ASSERT(SSFURIParse(v->uri, strlen(v->uri) + 1u, v->isRelativeAllowed, &ref) == false);
        _SSFURIUTIsCleared(&ref);
    }

    /* uriSize 0 holds no string */
    SSF_ASSERT(SSFURIParse("s:", 0u, true, &ref) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFURIParse() on the IPv6address forms.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTParseIPv6(void)
{
    SSFURIRef_t ref;
    char uri[64];
    size_t i;
    size_t len;

    for (i = 0; i < (sizeof(_ssfURIUTIPv6Ok) / sizeof(_ssfURIUTIPv6Ok[0])); i++)
    {
        len = strlen(_ssfURIUTIPv6Ok[i]);
        SSF_ASSERT((len + 8u) <= sizeof(uri));
        memcpy(uri, "s://[", 5u);
        memcpy(&uri[5], _ssfURIUTIPv6Ok[i], len);
        memcpy(&uri[5u + len], "]/", 3u);
        SSF_ASSERT(SSFURIParse(uri, sizeof(uri), false, &ref));
        SSF_ASSERT(ref.hostType == SSF_URI_HOST_IPV6);
        SSF_ASSERT((ref.hostOff == 5u) && (ref.hostLen == len));
        _SSFURIUTRecompose(uri, &ref);
    }
    for (i = 0; i < (sizeof(_ssfURIUTIPv6Bad) / sizeof(_ssfURIUTIPv6Bad[0])); i++)
    {
        len = strlen(_ssfURIUTIPv6Bad[i]);
        SSF_ASSERT((len + 8u) <= sizeof(uri));
        memcpy(uri, "s://[", 5u);
        memcpy(&uri[5], _ssfURIUTIPv6Bad[i], len);
        memcpy(&uri[5u + len], "]/", 3u);
        SSF_ASSERT(SSFURIParse(uri, sizeof(uri), false, &ref) == false);
        _SSFURIUTIsCleared(&ref);
    }
}

/* Templates for the exhaustive byte test: X marks the byte under test */
typedef enum
{
    SSF_URI_UT_AT_SCHEME,
    SSF_URI_UT_AT_USERINFO,
    SSF_URI_UT_AT_HOST,
    SSF_URI_UT_AT_PORT,
    SSF_URI_UT_AT_PATH,
    SSF_URI_UT_AT_FIRST_SEGMENT,
    SSF_URI_UT_AT_QUERY,
    SSF_URI_UT_AT_FRAGMENT,
    SSF_URI_UT_AT_IPVFUTURE,
    SSF_URI_UT_AT_MAX
} SSFURIUTAt_t;

/* --------------------------------------------------------------------------------------------- */
/* Checks every byte value at every component position against the RFC 3986 sets.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTParseBytes(void)
{
    static const char *tmpl[SSF_URI_UT_AT_MAX] =
    {
        "aX:b", "s://X@h", "s://X/", "s://h:X/", "s:/aXb", "aXb", "s:?aX", "s:#aX", "s://[v1.X]/"
    };
    static const char *set[SSF_URI_UT_AT_MAX] =
    {
        SSF_URI_UT_SCHEME, SSF_URI_UT_USERINFO, SSF_URI_UT_REG_NAME, SSF_URI_UT_DIGIT,
        SSF_URI_UT_PATH, SSF_URI_UT_PATH, SSF_URI_UT_QUERY, SSF_URI_UT_QUERY,
        SSF_URI_UT_REG_NAME ":"
    };
    SSFURIRef_t ref;
    char uri[16];
    uint32_t at;
    uint32_t c;

    for (at = 0; at < SSF_URI_UT_AT_MAX; at++)
    {
        size_t x = (size_t)(strchr(tmpl[at], 'X') - tmpl[at]);
        size_t size = strlen(tmpl[at]) + 1u;

        for (c = 0; c < 256u; c++)
        {
            bool isParsed;
            bool isMatch = false;
            bool isExpected = ((c != 0u) && (strchr(set[at], (int)c) != NULL));

            memcpy(uri, tmpl[at], size);
            uri[x] = (char)c;
            isParsed = SSFURIParse(uri, size, (at == SSF_URI_UT_AT_FIRST_SEGMENT), &ref);
            /* Did the byte land, alone, in the component the template targets? */
            if (isParsed)
            {
                switch (at)
                {
                case SSF_URI_UT_AT_SCHEME:
                    isMatch = (ref.schemeLen == 2u);
                    break;
                case SSF_URI_UT_AT_USERINFO:
                    isMatch = (ref.hasUserinfo && (ref.userinfoLen == 1u));
                    break;
                case SSF_URI_UT_AT_HOST:
                    isMatch = ((ref.hostLen == 1u) && (ref.hostType == SSF_URI_HOST_REG_NAME));
                    break;
                case SSF_URI_UT_AT_PORT:
                    isMatch = (ref.hasPort && (ref.portLen == 1u));
                    break;
                case SSF_URI_UT_AT_PATH:
                    isMatch = ((ref.pathLen == 4u) && (ref.hasQuery == false) &&
                               (ref.hasFragment == false));
                    break;
                case SSF_URI_UT_AT_FIRST_SEGMENT:
                    isMatch = ((ref.schemeLen == 0u) && (ref.pathLen == 3u) &&
                               (ref.hasQuery == false) && (ref.hasFragment == false));
                    break;
                case SSF_URI_UT_AT_QUERY:
                    isMatch = (ref.hasQuery && (ref.queryLen == 2u) &&
                               (ref.hasFragment == false));
                    break;
                case SSF_URI_UT_AT_FRAGMENT:
                    isMatch = (ref.hasFragment && (ref.fragmentLen == 2u));
                    break;
                default:
                    isMatch = ((ref.hostType == SSF_URI_HOST_IPVFUTURE) && (ref.hostLen == 4u));
                    break;
                }
                _SSFURIUTRecompose(uri, &ref);
            }
            else
            {
                _SSFURIUTIsCleared(&ref);
            }
            /* ':' in the first segment of a relative path makes it a scheme instead */
            if ((at == SSF_URI_UT_AT_FIRST_SEGMENT) && (c == ':')) isExpected = false;
            SSF_ASSERT(isMatch == isExpected);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks every byte value where only a hex digit or a letter is allowed.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTParseHexAlpha(void)
{
    static const char *tmpl[] = { "s:%X0", "s:%0X", "s://[vX.a]/", "Xa:b" };
    static const char *set[] =
    {
        SSF_URI_UT_DIGIT "ABCDEFabcdef", SSF_URI_UT_DIGIT "ABCDEFabcdef",
        SSF_URI_UT_DIGIT "ABCDEFabcdef", SSF_URI_UT_ALPHA
    };
    SSFURIRef_t ref;
    char uri[16];
    size_t t;
    uint32_t c;

    for (t = 0; t < (sizeof(tmpl) / sizeof(tmpl[0])); t++)
    {
        size_t x = (size_t)(strchr(tmpl[t], 'X') - tmpl[t]);
        size_t size = strlen(tmpl[t]) + 1u;

        for (c = 0; c < 256u; c++)
        {
            bool isExpected = ((c != 0u) && (strchr(set[t], (int)c) != NULL));
            bool isParsed;

            memcpy(uri, tmpl[t], size);
            uri[x] = (char)c;
            isParsed = SSFURIParse(uri, size, false, &ref);
            /* The scheme template also parses with a ':' in a path; it must hold the scheme */
            if (isParsed && (t == 3u)) isParsed = (ref.schemeLen == 2u);
            SSF_ASSERT(isParsed == isExpected);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFURIParse() at the SSF_URI_MAX_LEN limit.                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTParseLimits(void)
{
    static char big[SSF_URI_MAX_LEN + 2u];
    SSFURIRef_t ref;

    /* SSF_URI_MAX_LEN characters, with the last component ending at offset 65535 */
    memset(big, 'b', sizeof(big));
    memcpy(big, "s:/", 3u);
    big[SSF_URI_MAX_LEN - 2u] = '#';
    big[SSF_URI_MAX_LEN] = '\0';
    SSF_ASSERT(SSFURIParse(big, sizeof(big), false, &ref));
    SSF_ASSERT((ref.pathOff == 2u) && (ref.pathLen == (SSF_URI_MAX_LEN - 4u)));
    SSF_ASSERT((ref.fragmentOff == (SSF_URI_MAX_LEN - 1u)) && (ref.fragmentLen == 1u));
    _SSFURIUTRecompose(big, &ref);

    /* One character more */
    big[SSF_URI_MAX_LEN] = 'b';
    big[SSF_URI_MAX_LEN + 1u] = '\0';
    SSF_ASSERT(SSFURIParse(big, sizeof(big), false, &ref) == false);
    _SSFURIUTIsCleared(&ref);
}

/* Expected SSFURIRemoveDotSegments() results */
typedef struct
{
    const char *in;
    const char *out;
} SSFURIUTDots_t;

static const SSFURIUTDots_t _ssfURIUTDots[] =
{
    /* RFC 3986 5.2.4 examples */
    { "/a/b/c/./../../g", "/a/g" }, { "mid/content=5/../6", "mid/6" },
    /* One case per step of the 5.2.4 algorithm */
    { "../a", "a" }, { "./a", "a" }, { "/./a", "/a" }, { "/.", "/" }, { "/../a", "/a" },
    { "/..", "/" }, { ".", "" }, { "..", "" }, { "", "" }, { "/", "/" }, { "a", "a" },
    { "a/..", "/" }, { "/a/b/..", "/a/" }, { "/a/b/../..", "/" }, { "/a/./b/./c", "/a/b/c" },
    { "...", "..." }, { "/a/..b", "/a/..b" }, { "/a/b./", "/a/b./" }, { "/%2E/a", "/%2E/a" },
    { "//a/../b", "//b" }, { "../../..", "" }, { "/../../a/", "/a/" },
};

/* Expected SSFURIParseHTTP() results */
typedef struct
{
    const char *uri;
    bool isTLS;
    const char *host;
    uint16_t port;
    const char *target;
} SSFURIUTHTTP_t;

static const SSFURIUTHTTP_t _ssfURIUTHTTPOk[] =
{
    /* RFC 9110 4.2.3 (and RFC 3986 6.2.3): one resource, three spellings */
    { "http://example.com:80/~smith/home.html", false, "example.com", 80u, "/~smith/home.html" },
    { "http://EXAMPLE.com/%7Esmith/home.html", false, "example.com", 80u, "/%7Esmith/home.html" },
    { "http://EXAMPLE.com:/%7esmith/home.html", false, "example.com", 80u,
      "/%7esmith/home.html" },
    /* Schemes and default ports (RFC 9110 4.2.1, 4.2.2) */
    { "https://example.com/", true, "example.com", 443u, "/" },
    { "HTTPS://h:/", true, "h", 443u, "/" },
    { "HtTp://h", false, "h", 80u, "/" },
    /* Ports */
    { "http://h:1/", false, "h", 1u, "/" },
    { "http://h:65535/", false, "h", 65535u, "/" },
    { "https://h:000080/", true, "h", 80u, "/" },
    { "http://h:443/", false, "h", 443u, "/" },
    /* Hosts */
    { "http://192.0.2.16:8080/x", false, "192.0.2.16", 8080u, "/x" },
    { "http://1.2.3.04/", false, "1.2.3.04", 80u, "/" },
    { "http://a~b_c-d.E9/", false, "a~b_c-d.e9", 80u, "/" },
    { "http://ExAmPle.COM", false, "example.com", 80u, "/" },
    /* Targets (RFC 9112 3.2.1; RFC 3986 5.2.2, 6.2.3) */
    { "http://h?", false, "h", 80u, "/?" },
    { "http://h?q", false, "h", 80u, "/?q" },
    { "http://h#f", false, "h", 80u, "/" },
    { "http://h/p?q#f", false, "h", 80u, "/p?q" },
    { "http://h/a/./b/../c", false, "h", 80u, "/a/c" },
    { "http://h/..", false, "h", 80u, "/" },
    { "http://h/a/..?x=/../y", false, "h", 80u, "/?x=/../y" },
    { "http://h/%2E%2E/a", false, "h", 80u, "/%2E%2E/a" },
    { "http://h/a:b@c;d=e,f/!$&'()*+", false, "h", 80u, "/a:b@c;d=e,f/!$&'()*+" },
    { "http://h/?/?:@", false, "h", 80u, "/?/?:@" },
};

static const char *_ssfURIUTHTTPBad[] =
{
    /* Not http or https (RFC 9110 4.2) */
    "ftp://h/", "httpx://h/", "htt://h/", "http+s://h/", "shttp://h/",
    /* No authority or an empty host (RFC 9110 4.2.1) */
    "http:/p", "http:p", "http:", "http:///p", "http://:80/", "http://?q", "http://#f",
    "http://",
    /* Userinfo (RFC 9110 4.2.4) */
    "http://u@h/", "http://@h/", "http://u:p@h/",
    /* IPv6 and IPvFuture hosts: SSF is IPv4 only */
    "http://[::1]/", "http://[v1.x]/",
    /* reg-names that are not DNS names */
    "http://%41/", "http://a!b/", "http://a,b/", "http://a=b/",
    /* Ports */
    "http://h:0/", "http://h:00000/", "http://h:65536/", "http://h:99999999999999999999/",
    /* Not a URI at all */
    "http://h/a b", "/p", "",
};

/* --------------------------------------------------------------------------------------------- */
/* Reference remove_dot_segments written from RFC 3986 5.2.4 with separate buffers.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTRefDots(const char *inStr, char *outStr, size_t outSize)
{
    char in[64];
    size_t inLen = strlen(inStr);
    size_t outLen = 0;

    SSF_ASSERT((inLen < sizeof(in)) && (inLen < outSize));
    memcpy(in, inStr, inLen + 1u);
    while (inLen > 0u)
    {
        if (strncmp(in, "../", 3) == 0) { memmove(in, &in[3], inLen - 2u); inLen -= 3u; }
        else if (strncmp(in, "./", 2) == 0) { memmove(in, &in[2], inLen - 1u); inLen -= 2u; }
        else if (strncmp(in, "/./", 3) == 0) { memmove(in, &in[2], inLen - 1u); inLen -= 2u; }
        else if (strcmp(in, "/.") == 0) { in[1] = '\0'; inLen = 1u; }
        else if ((strncmp(in, "/../", 4) == 0) || (strcmp(in, "/..") == 0))
        {
            if (inLen == 3u) { in[1] = '\0'; inLen = 1u; }
            else { memmove(in, &in[3], inLen - 2u); inLen -= 3u; }
            while ((outLen > 0u) && (outStr[outLen - 1u] != '/')) outLen--;
            if (outLen > 0u) outLen--;
        }
        else if ((strcmp(in, ".") == 0) || (strcmp(in, "..") == 0)) { in[0] = '\0'; inLen = 0; }
        else
        {
            size_t n = (in[0] == '/') ? 1u : 0u;

            while ((n < inLen) && (in[n] != '/')) n++;
            memcpy(&outStr[outLen], in, n);
            outLen += n;
            memmove(in, &in[n], inLen - n + 1u);
            inLen -= n;
        }
    }
    outStr[outLen] = '\0';
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFURIRemoveDotSegments() on vectors and on every short path over "/.a".               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTRemoveDots(void)
{
    char path[32];
    char expected[32];
    size_t i;
    size_t len;
    uint32_t n;

    for (i = 0; i < (sizeof(_ssfURIUTDots) / sizeof(_ssfURIUTDots[0])); i++)
    {
        len = strlen(_ssfURIUTDots[i].in);
        memset(path, 'x', sizeof(path));
        memcpy(path, _ssfURIUTDots[i].in, len + 1u);
        SSF_ASSERT(SSFURIRemoveDotSegments(path, len + 1u) == strlen(_ssfURIUTDots[i].out));
        SSF_ASSERT(strcmp(path, _ssfURIUTDots[i].out) == 0);
        _SSFURIUTRefDots(_ssfURIUTDots[i].in, expected, sizeof(expected));
        SSF_ASSERT(strcmp(expected, _ssfURIUTDots[i].out) == 0);
    }

    /* Every string of length 0..8 over '/', '.', 'a' against the reference */
    for (len = 0; len <= 8u; len++)
    {
        uint32_t count = 1;

        for (i = 0; i < len; i++) count *= 3u;
        for (n = 0; n < count; n++)
        {
            uint32_t v = n;
            size_t outLen;

            for (i = 0; i < len; i++)
            {
                path[i] = "/.a"[v % 3u];
                v /= 3u;
            }
            path[len] = '\0';
            _SSFURIUTRefDots(path, expected, sizeof(expected));
            outLen = SSFURIRemoveDotSegments(path, sizeof(path));
            SSF_ASSERT((outLen == strlen(expected)) && (strcmp(path, expected) == 0));
            SSF_ASSERT(outLen <= len);
            /* Idempotent */
            SSF_ASSERT(SSFURIRemoveDotSegments(path, sizeof(path)) == outLen);
            SSF_ASSERT(strcmp(path, expected) == 0);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that a failed SSFURIParseHTTP() cleared every output.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTHTTPIsCleared(bool isTLS, const char *host, uint16_t port,
                                   const char *target)
{
    SSF_ASSERT((isTLS == false) && (port == 0u) && (host[0] == '\0') && (target[0] == '\0'));
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFURIParseHTTP() on vectors, output sizes and the ssfhttphdr contract.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTParseHTTP(void)
{
    char host[64];
    char target[64];
    uint8_t req[256];
    size_t reqLen;
    bool isTLS;
    uint16_t port;
    size_t i;

    for (i = 0; i < (sizeof(_ssfURIUTHTTPOk) / sizeof(_ssfURIUTHTTPOk[0])); i++)
    {
        const SSFURIUTHTTP_t *v = &_ssfURIUTHTTPOk[i];
        size_t size = strlen(v->uri) + 1u;
        size_t hostSize = strlen(v->host) + 1u;
        size_t targetSize = strlen(v->target) + 1u;
        SSFURIRef_t ref;

        /* The target buffer must also hold the path as written, before dot removal */
        SSF_ASSERT(SSFURIParse(v->uri, size, false, &ref));
        if ((ref.pathLen + 1u) > targetSize) targetSize = ref.pathLen + 1u;

        memset(host, 'x', sizeof(host));
        memset(target, 'x', sizeof(target));
        SSF_ASSERT(SSFURIParseHTTP(v->uri, size, &isTLS, host, sizeof(host), &port, target,
                                   sizeof(target)));
        SSF_ASSERT((isTLS == v->isTLS) && (port == v->port));
        SSF_ASSERT((strcmp(host, v->host) == 0) && (strcmp(target, v->target) == 0));

        /* The outputs build a request head ssfhttphdr accepts */
        SSF_ASSERT(SSFHTTPHdrReqBegin(req, sizeof(req), &reqLen, "GET", target, host, port));

        /* Exact-fit outputs succeed; one byte short fails with every output cleared */
        SSF_ASSERT(SSFURIParseHTTP(v->uri, size, &isTLS, host, hostSize, &port, target,
                                   targetSize));
        SSF_ASSERT((strcmp(host, v->host) == 0) && (strcmp(target, v->target) == 0));
        SSF_ASSERT(SSFURIParseHTTP(v->uri, size, &isTLS, host, hostSize - 1u, &port, target,
                                   targetSize) == false);
        _SSFURIUTHTTPIsCleared(isTLS, host, port, target);
        SSF_ASSERT(SSFURIParseHTTP(v->uri, size, &isTLS, host, hostSize, &port, target,
                                   targetSize - 1u) == false);
        _SSFURIUTHTTPIsCleared(isTLS, host, port, target);

        /* A size that cuts off the NUL is not a string */
        SSF_ASSERT(SSFURIParseHTTP(v->uri, size - 1u, &isTLS, host, sizeof(host), &port, target,
                                   sizeof(target)) == false);
        _SSFURIUTHTTPIsCleared(isTLS, host, port, target);
    }

    for (i = 0; i < (sizeof(_ssfURIUTHTTPBad) / sizeof(_ssfURIUTHTTPBad[0])); i++)
    {
        memset(host, 'x', sizeof(host));
        memset(target, 'x', sizeof(target));
        isTLS = true;
        port = 1u;
        SSF_ASSERT(SSFURIParseHTTP(_ssfURIUTHTTPBad[i], strlen(_ssfURIUTHTTPBad[i]) + 1u, &isTLS,
                                   host, sizeof(host), &port, target, sizeof(target)) == false);
        _SSFURIUTHTTPIsCleared(isTLS, host, port, target);
    }

    /* The target buffer must hold the path as written, before dot segments are removed */
    SSF_ASSERT(SSFURIParseHTTP("http://h/a/../b", 16u, &isTLS, host, sizeof(host), &port, target,
                               8u));
    SSF_ASSERT(strcmp(target, "/b") == 0);
    SSF_ASSERT(SSFURIParseHTTP("http://h/a/../b", 16u, &isTLS, host, sizeof(host), &port, target,
                               7u) == false);
    _SSFURIUTHTTPIsCleared(isTLS, host, port, target);
}

/* Expected SSFURIResolve() results; out NULL means the call fails */
typedef struct
{
    const char *base;
    const char *ref;
    const char *out;
} SSFURIUTResolve_t;

#define SSF_URI_UT_BASE "http://a/b/c/d;p?q"

static const SSFURIUTResolve_t _ssfURIUTResolve[] =
{
    /* RFC 3986 5.4.1 normal examples */
    { SSF_URI_UT_BASE, "g:h", "g:h" },
    { SSF_URI_UT_BASE, "g", "http://a/b/c/g" },
    { SSF_URI_UT_BASE, "./g", "http://a/b/c/g" },
    { SSF_URI_UT_BASE, "g/", "http://a/b/c/g/" },
    { SSF_URI_UT_BASE, "/g", "http://a/g" },
    { SSF_URI_UT_BASE, "//g", "http://g" },
    { SSF_URI_UT_BASE, "?y", "http://a/b/c/d;p?y" },
    { SSF_URI_UT_BASE, "g?y", "http://a/b/c/g?y" },
    { SSF_URI_UT_BASE, "#s", "http://a/b/c/d;p?q#s" },
    { SSF_URI_UT_BASE, "g#s", "http://a/b/c/g#s" },
    { SSF_URI_UT_BASE, "g?y#s", "http://a/b/c/g?y#s" },
    { SSF_URI_UT_BASE, ";x", "http://a/b/c/;x" },
    { SSF_URI_UT_BASE, "g;x", "http://a/b/c/g;x" },
    { SSF_URI_UT_BASE, "g;x?y#s", "http://a/b/c/g;x?y#s" },
    { SSF_URI_UT_BASE, "", "http://a/b/c/d;p?q" },
    { SSF_URI_UT_BASE, ".", "http://a/b/c/" },
    { SSF_URI_UT_BASE, "./", "http://a/b/c/" },
    { SSF_URI_UT_BASE, "..", "http://a/b/" },
    { SSF_URI_UT_BASE, "../", "http://a/b/" },
    { SSF_URI_UT_BASE, "../g", "http://a/b/g" },
    { SSF_URI_UT_BASE, "../..", "http://a/" },
    { SSF_URI_UT_BASE, "../../", "http://a/" },
    { SSF_URI_UT_BASE, "../../g", "http://a/g" },

    /* RFC 3986 5.4.2 abnormal examples (strict parser: "http:g" keeps its scheme) */
    { SSF_URI_UT_BASE, "../../../g", "http://a/g" },
    { SSF_URI_UT_BASE, "../../../../g", "http://a/g" },
    { SSF_URI_UT_BASE, "/./g", "http://a/g" },
    { SSF_URI_UT_BASE, "/../g", "http://a/g" },
    { SSF_URI_UT_BASE, "g.", "http://a/b/c/g." },
    { SSF_URI_UT_BASE, ".g", "http://a/b/c/.g" },
    { SSF_URI_UT_BASE, "g..", "http://a/b/c/g.." },
    { SSF_URI_UT_BASE, "..g", "http://a/b/c/..g" },
    { SSF_URI_UT_BASE, "./../g", "http://a/b/g" },
    { SSF_URI_UT_BASE, "./g/.", "http://a/b/c/g/" },
    { SSF_URI_UT_BASE, "g/./h", "http://a/b/c/g/h" },
    { SSF_URI_UT_BASE, "g/../h", "http://a/b/c/h" },
    { SSF_URI_UT_BASE, "g;x=1/./y", "http://a/b/c/g;x=1/y" },
    { SSF_URI_UT_BASE, "g;x=1/../y", "http://a/b/c/y" },
    { SSF_URI_UT_BASE, "g?y/./x", "http://a/b/c/g?y/./x" },
    { SSF_URI_UT_BASE, "g?y/../x", "http://a/b/c/g?y/../x" },
    { SSF_URI_UT_BASE, "g#s/./x", "http://a/b/c/g#s/./x" },
    { SSF_URI_UT_BASE, "g#s/../x", "http://a/b/c/g#s/../x" },
    { SSF_URI_UT_BASE, "http:g", "http:g" },

    /* RFC 3986 5.2.2 / 5.2.3 branches not reached by the examples above */
    { SSF_URI_UT_BASE, "?", "http://a/b/c/d;p?" },
    { SSF_URI_UT_BASE, "#", "http://a/b/c/d;p?q#" },
    { SSF_URI_UT_BASE, "s://h/a/../b?q#f", "s://h/b?q#f" },
    { SSF_URI_UT_BASE, "//h:1/x/../y?q#f", "http://h:1/y?q#f" },
    { SSF_URI_UT_BASE, "//u@[::1]:8/p", "http://u@[::1]:8/p" },
    { SSF_URI_UT_BASE, "//[v1.x]", "http://[v1.x]" },
    { "http://a", "g", "http://a/g" },
    { "http://a", "", "http://a" },
    { "http://a?q", "?y", "http://a?y" },
    { "http://u@[::1]:8/a/b", "c", "http://u@[::1]:8/a/c" },
    { "s:a/b", "c", "s:a/c" },
    { "s:a", "c", "s:c" },
    { "s:", "../c", "s:c" },
    { "s:/a/b", "../../../c", "s:/c" },
    { "http://a/b#f", "", "http://a/b" },
    { "http://a/b#f", "#g", "http://a/b#g" },
    { "HTTP://A/%7e/b", "c", "HTTP://A/%7e/c" },

    /* Failures: base not absolute or not valid, reference not valid */
    { "/a/b", "c", NULL },
    { "//a/b", "c", NULL },
    { "http://a/ b", "c", NULL },
    { SSF_URI_UT_BASE, "a b", NULL },
    { SSF_URI_UT_BASE, "1a:b", NULL },
    /* A result whose path would start "//" with no authority is not the URI it denotes */
    { "s:/a/b", "..//c", NULL },
    { "s:/a/b", "/.//c", NULL },
    { "s:/a/b", "..//", NULL },
};

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFURIResolve() on vectors, output sizes and the properties of every result.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTResolveVectors(void)
{
    char out[128];
    char again[128];
    SSFURIRef_t ref;
    size_t i;
    size_t len;
    size_t againLen;
    size_t size;

    for (i = 0; i < (sizeof(_ssfURIUTResolve) / sizeof(_ssfURIUTResolve[0])); i++)
    {
        const SSFURIUTResolve_t *v = &_ssfURIUTResolve[i];
        size_t baseSize = strlen(v->base) + 1u;
        size_t refSize = strlen(v->ref) + 1u;
        size_t minSize = 0;

        memset(out, 'x', sizeof(out));
        len = 99u;
        /* Does the vector expect a failure? */
        if (v->out == NULL)
        {
            /* Yes, with the output cleared */
            SSF_ASSERT(SSFURIResolve(v->base, baseSize, v->ref, refSize, out, sizeof(out),
                                     &len) == false);
            SSF_ASSERT((out[0] == '\0') && (len == 0u));
            continue;
        }
        SSF_ASSERT(SSFURIResolve(v->base, baseSize, v->ref, refSize, out, sizeof(out), &len));
        SSF_ASSERT((len == strlen(v->out)) && (strcmp(out, v->out) == 0));

        /* The result is an absolute URI, and resolving it again changes nothing */
        SSF_ASSERT(SSFURIParse(out, len + 1u, false, &ref));
        SSF_ASSERT(SSFURIResolve(v->base, baseSize, out, len + 1u, again, sizeof(again),
                                 &againLen));
        SSF_ASSERT((againLen == len) && (strcmp(again, out) == 0));

        /* Success from one size up, with the same result; failure, cleared, below it */
        for (size = 1u; size <= (len + 32u); size++)
        {
            size_t sizedLen = 99u;
            bool isOk;

            memset(again, 'x', sizeof(again));
            isOk = SSFURIResolve(v->base, baseSize, v->ref, refSize, again, size, &sizedLen);
            if (isOk && (minSize == 0u)) minSize = size;
            SSF_ASSERT(isOk == ((minSize != 0u) && (size >= minSize)));
            if (isOk) SSF_ASSERT((sizedLen == len) && (strcmp(again, out) == 0));
            else SSF_ASSERT((again[0] == '\0') && (sizedLen == 0u));
        }
        SSF_ASSERT(minSize >= (len + 1u));

        /* Sizes that cut off either NUL are not strings */
        SSF_ASSERT(SSFURIResolve(v->base, baseSize - 1u, v->ref, refSize, out, sizeof(out),
                                 &len) == false);
        SSF_ASSERT(SSFURIResolve(v->base, baseSize, v->ref, refSize - 1u, out, sizeof(out),
                                 &len) == false);
        SSF_ASSERT((out[0] == '\0') && (len == 0u));
    }
}

/* Percent-encoding pairs: raw bytes and their encoding */
typedef struct
{
    const char *raw;
    size_t rawLen;
    const char *enc;
} SSFURIUTPct_t;

static const SSFURIUTPct_t _ssfURIUTPct[] =
{
    /* RFC 3986 2.1: SP is "%20" */
    { " ", 1u, "%20" },
    /* RFC 3986 2.5: U+00C0 and U+30A2 as UTF-8 octets */
    { "A\xc3\x80", 3u, "A%C3%80" },
    { "\xe3\x82\xa2", 3u, "%E3%82%A2" },
    /* RFC 3986 2.3: unreserved characters are never encoded */
    { SSF_URI_UT_UNRESERVED, sizeof(SSF_URI_UT_UNRESERVED) - 1u, SSF_URI_UT_UNRESERVED },
    /* RFC 3986 2.2: reserved characters are encoded as data */
    { ":/?#[]@!$&'()*+,;=", 18u, "%3A%2F%3F%23%5B%5D%40%21%24%26%27%28%29%2A%2B%2C%3B%3D" },
    /* NUL, '%' and the empty string */
    { "a\0b", 3u, "a%00b" },
    { "%", 1u, "%25" },
    { "", 0u, "" },
};

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFURIPctEncode() and SSFURIPctDecode() on vectors, every byte and sizes.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTPct(void)
{
    char enc[256];
    char expected[8];
    uint8_t raw[256];
    uint8_t buf[256];
    size_t len;
    size_t i;
    uint32_t c;

    for (i = 0; i < (sizeof(_ssfURIUTPct) / sizeof(_ssfURIUTPct[0])); i++)
    {
        const SSFURIUTPct_t *v = &_ssfURIUTPct[i];
        size_t encLen = strlen(v->enc);

        /* Encode, exact fit and one short */
        SSF_ASSERT(SSFURIPctEncode((const uint8_t *)v->raw, v->rawLen, enc, encLen + 1u, &len));
        SSF_ASSERT((len == encLen) && (strcmp(enc, v->enc) == 0));
        if (encLen > 0u)
        {
            SSF_ASSERT(SSFURIPctEncode((const uint8_t *)v->raw, v->rawLen, enc, encLen, &len) ==
                       false);
            SSF_ASSERT((len == 0u) && (enc[0] == '\0'));
        }

        /* Decode, exact fit and one short; a failed decode leaves the output untouched */
        memset(raw, 0xa5, sizeof(raw));
        SSF_ASSERT(SSFURIPctDecode(v->enc, encLen, raw, v->rawLen, &len));
        SSF_ASSERT((len == v->rawLen) && (memcmp(raw, v->raw, len) == 0));
        if (v->rawLen > 0u)
        {
            memset(raw, 0xa5, sizeof(raw));
            len = 99u;
            SSF_ASSERT(SSFURIPctDecode(v->enc, encLen, raw, v->rawLen - 1u, &len) == false);
            SSF_ASSERT((len == 0u) && (raw[0] == 0xa5u));
        }
    }

    /* Lower case hex digits decode too (RFC 3986 2.1); '+' is not a space */
    SSF_ASSERT(SSFURIPctDecode("%c3%80+%7e", 10u, raw, sizeof(raw), &len));
    SSF_ASSERT((len == 4u) && (memcmp(raw, "\xc3\x80+~", 4u) == 0));

    /* Every single byte: unreserved as itself, anything else as "%XX" in upper case */
    for (c = 0; c < 256u; c++)
    {
        uint8_t b = (uint8_t)c;

        if ((c != 0u) && (strchr(SSF_URI_UT_UNRESERVED, (int)c) != NULL))
        {
            expected[0] = (char)c;
            expected[1] = '\0';
        }
        else (void)snprintf(expected, sizeof(expected), "%%%02X", (unsigned int)c);
        SSF_ASSERT(SSFURIPctEncode(&b, 1u, enc, sizeof(enc), &len));
        SSF_ASSERT((len == strlen(expected)) && (strcmp(enc, expected) == 0));
        SSF_ASSERT(SSFURIPctDecode(enc, len, raw, sizeof(raw), &len));
        SSF_ASSERT((len == 1u) && (raw[0] == b));
    }

    /* Every two-byte string round trips, and its encoding is a valid path segment */
    for (c = 0; c < 65536u; c++)
    {
        uint8_t two[2];
        SSFURIRef_t ref;

        two[0] = (uint8_t)(c >> 8);
        two[1] = (uint8_t)c;
        memcpy(enc, "s:", 2u);
        SSF_ASSERT(SSFURIPctEncode(two, 2u, &enc[2], sizeof(enc) - 2u, &len));
        SSF_ASSERT(SSFURIParse(enc, sizeof(enc), false, &ref));
        SSF_ASSERT((ref.pathLen == len) && (ref.hasQuery == false) && (ref.hasFragment == false));
        SSF_ASSERT(SSFURIPctDecode(&enc[2], len, raw, 2u, &len));
        SSF_ASSERT((len == 2u) && (memcmp(raw, two, 2u) == 0));
    }

    /* Strict decoding: '%' must be followed by two hex digits */
    {
        static const char *bad[] = { "%", "%4", "%4G", "%G4", "a%", "%%41", "%x0", "ab%2" };

        for (i = 0; i < (sizeof(bad) / sizeof(bad[0])); i++)
        {
            memset(raw, 0xa5, sizeof(raw));
            len = 99u;
            SSF_ASSERT(SSFURIPctDecode(bad[i], strlen(bad[i]), raw, sizeof(raw), &len) == false);
            SSF_ASSERT((len == 0u) && (raw[0] == 0xa5u));
        }
    }
    for (c = 0; c < 256u; c++)
    {
        char in[3];
        bool isHex = ((c != 0u) && (strchr(SSF_URI_UT_DIGIT "ABCDEFabcdef", (int)c) != NULL));

        in[0] = '%';
        in[1] = (char)c;
        in[2] = '0';
        SSF_ASSERT(SSFURIPctDecode(in, 3u, raw, sizeof(raw), &len) == isHex);
        in[1] = '0';
        in[2] = (char)c;
        SSF_ASSERT(SSFURIPctDecode(in, 3u, raw, sizeof(raw), &len) == isHex);
    }

    /* Decoding in place, and the length counts bytes, not a C string */
    memcpy(buf, "a%20b%00c", 9u);
    SSF_ASSERT(SSFURIPctDecode((const char *)buf, 9u, buf, sizeof(buf), &len));
    SSF_ASSERT((len == 5u) && (memcmp(buf, "a b\0c", 5u) == 0));

    /* Empty inputs: an empty string, and nothing decoded into no room */
    SSF_ASSERT(SSFURIPctEncode(raw, 0u, enc, 1u, &len));
    SSF_ASSERT((len == 0u) && (enc[0] == '\0'));
    SSF_ASSERT(SSFURIPctDecode("", 0u, raw, 0u, &len));
    SSF_ASSERT(len == 0u);
    SSF_ASSERT(SSFURIPctDecode("a", 1u, raw, 0u, &len) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that every SSF_REQUIRE of every function asserts.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTContracts(void)
{
    SSFURIRef_t ref;
    bool isTLS;
    uint16_t port;
    char host[16];
    char target[16];
    char out[16];
    char path[8];
    uint8_t bin[16];
    size_t len;

    /* SSFURIParse */
    SSF_ASSERT_TEST(SSFURIParse(NULL, 4u, false, &ref));
    SSF_ASSERT_TEST(SSFURIParse("a:b", 4u, false, NULL));

    /* SSFURIParseHTTP: NULL pointers and empty outputs */
    SSF_ASSERT_TEST(SSFURIParseHTTP(NULL, 9u, &isTLS, host, sizeof(host), &port, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, NULL, host, sizeof(host), &port, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, NULL, sizeof(host), &port, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, host, 0u, &port, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, host, sizeof(host), NULL, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, host, sizeof(host), &port, NULL,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, host, sizeof(host), &port, target,
                                    0u));

    /* SSFURIParseHTTP: outputs overlapping each other or the input */
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, out, 8u, &port, &out[4],
                                    8u));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, out, 8u, &port, out, 8u));
    (void)memcpy(out, "http://h", 9u);
    SSF_ASSERT_TEST(SSFURIParseHTTP(out, 9u, &isTLS, &out[8], 8u, &port, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP(out, 9u, &isTLS, host, sizeof(host), &port, out, 9u));

    /* SSFURIResolve: NULL pointers and empty output */
    SSF_ASSERT_TEST(SSFURIResolve(NULL, 9u, "g", 2u, out, sizeof(out), &len));
    SSF_ASSERT_TEST(SSFURIResolve("http://a/", 10u, NULL, 2u, out, sizeof(out), &len));
    SSF_ASSERT_TEST(SSFURIResolve("http://a/", 10u, "g", 2u, NULL, sizeof(out), &len));
    SSF_ASSERT_TEST(SSFURIResolve("http://a/", 10u, "g", 2u, out, 0u, &len));
    SSF_ASSERT_TEST(SSFURIResolve("http://a/", 10u, "g", 2u, out, sizeof(out), NULL));

    /* SSFURIResolve: output overlapping an input */
    (void)memcpy(out, "http://a/", 10u);
    SSF_ASSERT_TEST(SSFURIResolve(out, 10u, "g", 2u, &out[4], 12u, &len));
    (void)memcpy(target, "g", 2u);
    SSF_ASSERT_TEST(SSFURIResolve("http://a/", 10u, target, 2u, target, sizeof(target), &len));

    /* SSFURIRemoveDotSegments */
    SSF_ASSERT_TEST(SSFURIRemoveDotSegments(NULL, sizeof(path)));
    (void)memcpy(path, "/a/./b", 7u);
    SSF_ASSERT_TEST(SSFURIRemoveDotSegments(path, 0u));
    SSF_ASSERT_TEST(SSFURIRemoveDotSegments(path, 6u));

    /* SSFURIPctEncode */
    SSF_ASSERT_TEST(SSFURIPctEncode(NULL, 1u, out, sizeof(out), &len));
    SSF_ASSERT_TEST(SSFURIPctEncode(bin, 1u, NULL, sizeof(out), &len));
    SSF_ASSERT_TEST(SSFURIPctEncode(bin, 1u, out, 0u, &len));
    SSF_ASSERT_TEST(SSFURIPctEncode(bin, 1u, out, sizeof(out), NULL));
    SSF_ASSERT_TEST(SSFURIPctEncode((const uint8_t *)&out[2], 4u, out, sizeof(out), &len));

    /* SSFURIPctDecode */
    SSF_ASSERT_TEST(SSFURIPctDecode(NULL, 1u, bin, sizeof(bin), &len));
    SSF_ASSERT_TEST(SSFURIPctDecode("a", 1u, NULL, sizeof(bin), &len));
    SSF_ASSERT_TEST(SSFURIPctDecode("a", 1u, bin, sizeof(bin), NULL));
    (void)memcpy(bin, "abcd", 4u);
    SSF_ASSERT_TEST(SSFURIPctDecode((const char *)bin, 4u, &bin[1], 8u, &len));
    SSF_ASSERT_TEST(SSFURIPctDecode((const char *)&bin[1], 3u, bin, 8u, &len));
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that an exact alias of input and output is allowed for SSFURIPctDecode().              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTDecodeAlias(void)
{
    uint8_t buf[8];
    size_t len;

    (void)memcpy(buf, "abc", 4u);
    (void)SSFURIPctDecode((const char *)buf, 3u, buf, sizeof(buf), &len);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that SSFURIResolve() refuses a result longer than SSF_URI_MAX_LEN (repo audit URI-1).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTResolveLimit(void)
{
    static char base[SSF_URI_MAX_LEN + 1u];
    static char ref[SSF_URI_MAX_LEN + 1u];
    static char out[(2u * SSF_URI_MAX_LEN) + 1u];
    static const size_t refLens[] = { SSF_URI_MAX_LEN - 40000u, (SSF_URI_MAX_LEN - 40000u) + 1u,
                                      SSF_URI_MAX_LEN };
    SSFURIRef_t parsed;
    size_t len;
    size_t i;

    /* A base of 40000 characters ending in "/", so the result is that and the reference */
    memset(base, 'a', sizeof(base));
    memcpy(base, "http://h/", 9u);
    base[39999u] = '/';
    base[40000u] = '\0';
    for (i = 0; i < (sizeof(refLens) / sizeof(refLens[0])); i++)
    {
        bool isOk = (i == 0);

        memset(ref, 'b', refLens[i]);
        ref[refLens[i]] = '\0';
        out[0] = 'x';
        len = 1u;
        SSF_ASSERT(SSFURIResolve(base, sizeof(base), ref, sizeof(ref), out, sizeof(out), &len) ==
                   isOk);
        SSF_ASSERT(len == (isOk ? SSF_URI_MAX_LEN : 0u));
        SSF_ASSERT(strlen(out) == len);
        if (isOk) SSF_ASSERT(SSFURIParse(out, sizeof(out), false, &parsed));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that a reference with no path keeps the base's path as written, dot segments and all  */
/* (RFC 3986 5.2.2: T.path = Base.path); the vector table cannot hold these, since resolving    */
/* such a result again removes them.                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTResolveBasePath(void)
{
    char out[64];
    size_t len;

    SSF_ASSERT(SSFURIResolve("http://a/b/../c", 16u, "#f", 3u, out, sizeof(out), &len));
    SSF_ASSERT((len == 17u) && (strcmp(out, "http://a/b/../c#f") == 0));
    SSF_ASSERT(SSFURIResolve("s:/./a?q", 9u, "", 1u, out, sizeof(out), &len));
    SSF_ASSERT((len == 8u) && (strcmp(out, "s:/./a?q") == 0));
    SSF_ASSERT(SSFURIResolve("s:/./a?q", 9u, "?y", 3u, out, sizeof(out), &len));
    SSF_ASSERT((len == 8u) && (strcmp(out, "s:/./a?y") == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the ssfuri unit tests.                                                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFURIUnitTest(void)
{
    _SSFURIUTContracts();
    _SSFURIUTDecodeAlias();
    _SSFURIUTParseVectors();
    _SSFURIUTParseIPv6();
    _SSFURIUTParseBytes();
    _SSFURIUTParseHexAlpha();
    _SSFURIUTParseLimits();
    _SSFURIUTRemoveDots();
    _SSFURIUTParseHTTP();
    _SSFURIUTResolveVectors();
    _SSFURIUTResolveLimit();
    _SSFURIUTResolveBasePath();
    _SSFURIUTPct();
}
#endif /* SSF_CONFIG_URI_UNIT_TEST */
