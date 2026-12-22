/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfargv.c                                                                                     */
/* Parses a command line string into a gobj struct.                                              */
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
/*                                                                                               */
/* <cmd> (//<opt> | /<opt> <arg> | <arg>)...                                                     */
/* cmd - [A-Za-z0-9]+                                                                            */
/* opt - [A-Za-z0-9]+                                                                            */
/* arg - (ASCII printable, ' ', '\', and leading '/' escaped by '\')                             */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stdbool.h>
#include <ctype.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfgobj.h"
#include "ssfargv.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_ARGV_ROOT_NUM_CHILDREN (3u)
#define SSF_ARGV_CMD_NUM_CHILDREN (1u)

#define SSF_ARGV_OPT_CHAR '/'

/* --------------------------------------------------------------------------------------------- */
/* Returns c moved past any spaces.                                                              */
/* --------------------------------------------------------------------------------------------- */
static SSFCStrOut_t _SSFArgvSkipSpace(SSFCStrOut_t c)
{
    SSF_REQUIRE(c != NULL);

    while (*c == ' ') c++;
    return c;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns c moved past a cmd or opt name, [A-Za-z0-9]*.                                         */
/* --------------------------------------------------------------------------------------------- */
static SSFCStrOut_t _SSFArgvNameEnd(SSFCStrOut_t c)
{
    SSF_REQUIRE(c != NULL);

    while (((*c >= 'A') && (*c <= 'Z')) || ((*c >= 'a') && (*c <= 'z')) ||
           ((*c >= '0') && (*c <= '9'))) c++;
    return c;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with *endOut past the arg at c, which ends at a space or the end: printable      */
/* characters, with a space, '\' or '/' escaped by '\'. False on any other character.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFArgvArgEnd(SSFCStrOut_t c, SSFCStrOut_t *endOut)
{
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(endOut != NULL);

    while ((*c != 0) && (*c != ' '))
    {
        /* Escape? */
        if (*c == '\\')
        {
            /* Yes, only of a space, '\' or '/' */
            c++;
            if ((*c != ' ') && (*c != '\\') && (*c != SSF_ARGV_OPT_CHAR)) return false;
        }
        /* No, must be printable */
        else if (isprint((unsigned char)*c) == 0) return false;
        c++;
    }
    *endOut = c;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the token ending at *cursorInOut is followed by a space or the end; then ends */
/* it with a NUL and moves *cursorInOut past the space. Else false.                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFArgvEndToken(SSFCStrOut_t *cursorInOut)
{
    SSF_REQUIRE(cursorInOut != NULL);
    SSF_REQUIRE(*cursorInOut != NULL);

    /* Is the token followed by the end? */
    if (**cursorInOut == 0) return true;
    /* No, it must be a space */
    if (**cursorInOut != ' ') return false;
    **cursorInOut = 0;
    (*cursorInOut)++;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Removes the escaping '\' from each escaped character of the NUL-terminated arg str.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFArgvUnescape(SSFCStrOut_t str)
{
    SSF_REQUIRE(str != NULL);

    while (*str != 0)
    {
        if (*str == '\\') memmove(str, str + 1, strlen(str + 1) + 1u);
        str++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with a child of parent, labelled label, of type STR (""), OBJECT or ARRAY, with  */
/* room for maxChildren; *childOutOpt (if given) points at it. Else false, nothing added.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFArgvNewChild(SSFGObj_t *parent, SSFCStrIn_t label, SSFObjType_t type,
                             uint16_t maxChildren, SSFGObj_t **childOutOpt)
{
    SSFGObj_t *child = NULL;
    bool ok;

    SSF_REQUIRE(parent != NULL);
    SSF_REQUIRE(label != NULL);
    SSF_REQUIRE((type == SSF_OBJ_TYPE_STR) || (type == SSF_OBJ_TYPE_OBJECT) ||
                (type == SSF_OBJ_TYPE_ARRAY));

    if (SSFGObjInit(&child, maxChildren) == false) return false;
    ok = SSFGObjSetLabel(child, label);
    if (ok)
    {
        if (type == SSF_OBJ_TYPE_STR) ok = SSFGObjSetString(child, "");
        else if (type == SSF_OBJ_TYPE_OBJECT) ok = SSFGObjSetObject(child);
        else ok = SSFGObjSetArray(child);
    }
    ok = ok && SSFGObjInsertChild(parent, child);
    /* Was the child not added? */
    if (ok == false)
    {
        /* Yes, free it */
        SSFGObjDeInit(&child);
        return false;
    }
    if (childOutOpt != NULL) *childOutOpt = child;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with arg str appended to the args array, else false, nothing added.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFArgvAddArg(SSFGObj_t *args, SSFCStrIn_t str)
{
    SSFGObj_t *arg = NULL;

    SSF_REQUIRE(args != NULL);
    SSF_REQUIRE(str != NULL);

    if (SSFGObjInit(&arg, 0) == false) return false;
    /* Was the arg not set or not added? */
    if ((SSFGObjSetString(arg, str) == false) || (SSFGObjInsertChild(args, arg) == false))
    {
        /* Yes, free it */
        SSFGObjDeInit(&arg);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Parses the opts and args after the cmd at cursor into opts and args. Returns true if all are  */
/* valid and every /opt has its arg, else false.                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFArgvParseRest(SSFCStrOut_t cursor, SSFGObj_t *opts, SSFGObj_t *args)
{
    SSFGObj_t *pendingOpt = NULL;
    SSFCStrOut_t marker;
    bool isOptWithNoArg;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(args != NULL);

    for (;;)
    {
        cursor = _SSFArgvSkipSpace(cursor);
        /* At the end? Then an /opt must not still wait for its arg */
        if (*cursor == 0) return (pendingOpt == NULL);

        /* Is it an option, //opt or /opt <arg>? */
        if (*cursor == SSF_ARGV_OPT_CHAR)
        {
            /* Yes; is the previous /opt missing its arg? */
            if (pendingOpt != NULL) return false;
            isOptWithNoArg = (cursor[1] == SSF_ARGV_OPT_CHAR);
            cursor += (isOptWithNoArg ? 2u : 1u);
            marker = cursor;
            cursor = _SSFArgvNameEnd(cursor);
            if ((marker == cursor) || (_SSFArgvEndToken(&cursor) == false) ||
                (_SSFArgvNewChild(opts, marker, SSF_OBJ_TYPE_STR, 0, &pendingOpt) == false))
            {
                return false;
            }
            if (isOptWithNoArg) pendingOpt = NULL;
        }
        else
        {
            /* No, an arg: an /opt's value or the next in args */
            marker = cursor;
            if ((_SSFArgvArgEnd(marker, &cursor) == false) || (marker == cursor) ||
                (_SSFArgvEndToken(&cursor) == false)) return false;
            _SSFArgvUnescape(marker);
            /* Is an /opt waiting for its arg? */
            if (pendingOpt != NULL)
            {
                /* Yes */
                if (SSFGObjSetString(pendingOpt, marker) == false) return false;
                pendingOpt = NULL;
            }
            else if (_SSFArgvAddArg(args, marker) == false) return false;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if command line valid and parsed into gobjOut, else false.                       */
/* --------------------------------------------------------------------------------------------- */
bool SSFArgvInit(SSFCStrIn_t cmdLineStr, size_t cmdLineStrSize, SSFGObj_t **gobjOut,
                 uint8_t maxOpts, uint8_t maxArgs)
{
    bool retVal = false;
    SSFGObj_t *gobjCmd;
    SSFGObj_t *gobjOpts;
    SSFGObj_t *gobjArgs;
    SSFCStrOut_t cmdLineCopy = NULL;
    SSFCStrOut_t cursor;
    SSFCStrOut_t marker;
    size_t len;

    SSF_REQUIRE(cmdLineStr != NULL);
    SSF_REQUIRE(gobjOut != NULL);
    SSF_REQUIRE(*gobjOut == NULL);

    /* The ARGV object: cmd (""), opts {} and args [] */
    if ((SSFGObjInit(gobjOut, SSF_ARGV_ROOT_NUM_CHILDREN) == false) ||
        (SSFGObjSetObject(*gobjOut) == false) ||
        (_SSFArgvNewChild(*gobjOut, SSF_ARGV_CMD_STR, SSF_OBJ_TYPE_STR,
                          SSF_ARGV_CMD_NUM_CHILDREN, &gobjCmd) == false) ||
        (_SSFArgvNewChild(*gobjOut, SSF_ARGV_OPTS_STR, SSF_OBJ_TYPE_OBJECT, maxOpts,
                          &gobjOpts) == false) ||
        (_SSFArgvNewChild(*gobjOut, SSF_ARGV_ARGS_STR, SSF_OBJ_TYPE_ARRAY, maxArgs,
                          &gobjArgs) == false)) goto SSFArgvInitExit;

    /* Copy the command line, which parsing splits in place */
    if (SSFStrLen(cmdLineStr, cmdLineStrSize, &len) == false) goto SSFArgvInitExit;
    cmdLineCopy = SSF_MALLOC(len + 1);
    if (cmdLineCopy == NULL) goto SSFArgvInitExit;
    memcpy(cmdLineCopy, cmdLineStr, len + 1);

    /* The cmd, which is required, then the opts and args */
    marker = _SSFArgvSkipSpace(cmdLineCopy);
    cursor = _SSFArgvNameEnd(marker);
    retVal = ((marker != cursor) && _SSFArgvEndToken(&cursor) &&
              SSFGObjSetString(gobjCmd, marker) && _SSFArgvParseRest(cursor, gobjOpts, gobjArgs));

SSFArgvInitExit:
    /* Failed? */
    if ((retVal == false) && (*gobjOut != NULL))
    {
        /* Yes, free the ARGV object and all it holds */
        SSFGObjDeInit(gobjOut);
    }
    if (cmdLineCopy != NULL) SSF_FREE(cmdLineCopy);
    return retVal;
}

/* --------------------------------------------------------------------------------------------- */
/* Deinits a gobj allocated by SSFArgvInit().                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFArgvDeInit(SSFGObj_t **gobjInOut)
{
    SSF_REQUIRE(gobjInOut != NULL);
    SSF_REQUIRE(*gobjInOut != NULL);

    SSFGObjDeInit(gobjInOut);
}

