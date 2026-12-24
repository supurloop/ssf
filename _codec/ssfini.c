/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfini.c                                                                                      */
/* Provides parser/generator interface for basic INI file format.                                */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2022 Supurloop Software LLC                                                         */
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
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include "ssfport.h"
#include "ssfini.h"
#include "ssfstr.h"
#if SSF_INI_GOBJ_ENABLE == 1
#include "ssfgobj.h"
#endif /* SSF_INI_GOBJ_ENABLE */
#include "ssfdec.h"

typedef struct
{
    const char *line;
    size_t lineLen;
    const char *section;
    size_t sectionLen;
    const char *name;
    size_t nameLen;
    const char *value;
    size_t valueLen;
    const char *iniEnd;
} SSFINIContext_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if unprocessed line found and context updated, else false.                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFINIFindNextLine(SSFCStrIn_t ini, SSFINIContext_t *contextInOut)
{
    const char *eol;
    const char *eol2;

    SSF_REQUIRE(ini != NULL);
    SSF_REQUIRE(contextInOut != NULL);

    /* Is context uninitialized? */
    if (contextInOut->line == NULL)
    {
        /* Yes, find the end of the INI and start at its first line */
        const char *nul = (const char *)memchr(ini, '\x00',
                                               (size_t)SSF_INI_CONFIG_MAX_IN_LEN + 1u);
        if (nul == NULL) return false;
        contextInOut->iniEnd = nul;
        contextInOut->line = ini;
    }
    else
    {
        /* No, advance to next potential line */
        contextInOut->line += contextInOut->lineLen;
        if (contextInOut->line < contextInOut->iniEnd) contextInOut->line++;
    }

    eol = strchr(contextInOut->line, '\n');
    eol2 = strchr(contextInOut->line, '\r');
    /* Is there no line terminator? */
    if ((eol == NULL) && (eol2 == NULL))
    {
        /* Yes, find end of INI */
        eol = strchr(contextInOut->line, '\x00');
        SSF_ASSERT(eol != NULL);

        /* If we are already at end of INI, then no new line found */
        if (eol == contextInOut->line) return false;

        /* Otherwise there is a final line to process */
        contextInOut->lineLen = eol - contextInOut->line;
    }
    else
    {
        /* No, there is another line to process; are both terminator kinds present? */
        if ((eol != NULL) && (eol2 != NULL))
        {
            /* Yes, line ends at the nearer one */
            if (eol < eol2) contextInOut->lineLen = eol - contextInOut->line;
            else contextInOut->lineLen = eol2 - contextInOut->line;
        }
        /* No, line ends at the one present */
        else if (eol != NULL) contextInOut->lineLen = eol - contextInOut->line;
        else contextInOut->lineLen = eol2 - contextInOut->line;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Advances str past whitespace and compensates *strLenInOut.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFINISkipWhiteSpace(SSFCStrIn_t *strInOut, size_t *strLenInOut)
{
    char c;

    SSF_REQUIRE(strInOut != NULL);
    SSF_REQUIRE(*strInOut != NULL);
    SSF_REQUIRE(strLenInOut != NULL);

    c = **strInOut;
    /* Is there more to look at and is the current char WS? */
    while ((*strLenInOut > 0) && ((c == ' ') || (c == '\t')))
    {
        /* Yes, advance past it */
        (*strInOut)++;
        (*strLenInOut)--;
        c = **strInOut;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if parsing found a section or name value pair and context updated, else false.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFINIParseSection(SSFINIContext_t *context)
{
    char c;
    const char *line;
    const char *lineEnd;
    size_t lineLen;
    const char *section;
    const char *endOfName = NULL;

    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->line != NULL);

    c = *(context->line);
    line = context->line;
    lineEnd = context->line + context->lineLen;
    lineLen = context->lineLen;
    if (c == '[')
    {
        line++;
        lineLen--;
        _SSFINISkipWhiteSpace(&line, &lineLen);
        section = line;
        while (line <= lineEnd)
        {
            /* Is this char WS? */
            if ((*line == ' ') || (*line == '\t'))
            {
                /* Yes, the first WS ends the section name */
                if (endOfName == NULL) endOfName = line;
            }
            else if (*line == ']')
            {
                /* No, found a section */
                context->section = section;
                if (endOfName == NULL) context->sectionLen = line - section;
                else context->sectionLen = endOfName - section;

                /* Reset name/value context */
                context->name = NULL;
                context->nameLen = 0;
                context->value = NULL;
                context->valueLen = 0;
                return true;
            }
            line++;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if parsing found a section or name value pair else false.                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFINIParseNameValue(SSFINIContext_t *context)
{
    const char *line;
    const char *lineEnd;
    size_t lineLen;
    const char *name;
    const char *endOfName = NULL;

    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->line != NULL);

    line = context->line;
    lineEnd = context->line + context->lineLen;
    lineLen = context->lineLen;
    name = line;
    while (line <= lineEnd)
    {
        /* Is this char WS? */
        if ((*line == ' ') || (*line == '\t'))
        {
            /* Yes, the first WS ends the name */
            if (endOfName == NULL) endOfName = line;
        }
        else if (*line == '=')
        {
            /* No, found the name/value separator */
            context->name = name;
            if (endOfName == NULL) { context->nameLen = line - name; }
            else { context->nameLen = endOfName - name; }
            line++;
            context->valueLen = 0;
            if (line > lineEnd) return true;

            lineLen = lineEnd - line;
            _SSFINISkipWhiteSpace(&line, &lineLen);
            context->value = line;

            /* Parse value */
            while (line <= lineEnd)
            {
                /* End of value? */
                if ((*line == ' ') || (*line == '\t') || (*line == '\n') || (*line == '\r') ||
                    (*line == '\x00'))
                {
                    /* Yes, found white space or end of line */
                    return true;
                }
                context->valueLen++;
                line++;
            }
            return true;
        }
        line++;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if parsing found a section or name value pair else false.                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFINIParseLine(SSFINIContext_t *context)
{
    SSF_REQUIRE(context != NULL);

    /* Skip all leading WS */
    _SSFINISkipWhiteSpace(&(context->line), &(context->lineLen));

    /* Something in line to process? */
    if (context->lineLen > 0)
    {
        /* Yes, is line a comment? */
        if ((*(context->line) == ';') || (*(context->line) == '#'))
        {
            /* Yes, didn't find a section or name/value pair */
            return false;
        }
    }

    /* Is line a [section]? */
    if (_SSFINIParseSection(context) == false)
    {
        /* No, is it a name=value pair? */
        return _SSFINIParseNameValue(context);
    }

    /* Line was a section */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the section and name/value is found, else false.                              */
/* --------------------------------------------------------------------------------------------- */
bool _SSFINIIsNameValuePresent(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name,
                               uint8_t index, SSFINIContext_t *contextOut)
{
    size_t sectionLen = 0;
    size_t nameLen;

    SSF_REQUIRE(ini != NULL);
    if (section != NULL)
    {
        sectionLen = strlen(section);
        SSF_REQUIRE(sectionLen > 0);
    }
    SSF_REQUIRE(name != NULL);
    nameLen = strlen(name);
    SSF_REQUIRE(nameLen > 0);
    SSF_REQUIRE(contextOut != NULL);

    /* Init context */
    memset(contextOut, 0, sizeof(SSFINIContext_t));

    /* Iterate over lines */
    while (_SSFINIFindNextLine(ini, contextOut))
    {
        /* Found a section or name/value? */
        if (_SSFINIParseLine(contextOut))
        {
            /* Yes, is match in global unnamed section? */
            if ((contextOut->section == NULL) && (section == NULL) && (contextOut->name != NULL) &&
                (nameLen == contextOut->nameLen) && (memcmp(name, contextOut->name, nameLen) == 0))
            {
                /* Yes, is correct index? */
                if (index == 0) { return true; }
                index--;
            }
            /* No, is match in named section? */
            else if ((contextOut->section != NULL) && (section != NULL) &&
                (contextOut->sectionLen == sectionLen) &&
                (memcmp(section, contextOut->section, sectionLen) == 0) &&
                (contextOut->name != NULL) && (nameLen == contextOut->nameLen) &&
                (memcmp(name, contextOut->name, nameLen) == 0))
            {
                /* Yes, is correct index? */
                if (index == 0) { return true; }
                index--;
            }
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the section is found, else false.                                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIIsSectionPresent(SSFCStrIn_t ini, SSFCStrIn_t section)
{
    SSFINIContext_t context;
    size_t sectionLen;

    SSF_REQUIRE(ini != NULL);
    if (section != NULL)
    {
        sectionLen = strlen(section);
        SSF_REQUIRE(sectionLen > 0);
    }
    /* Every INI has a global section */
    else return true;

    memset(&context, 0, sizeof(context));
    while (_SSFINIFindNextLine(ini, &context))
    {
        /* Parsing find something? */
        if (_SSFINIParseLine(&context))
        {
            /* Yes, section match? */
            if ((context.section != NULL) && (context.sectionLen == sectionLen) &&
                (memcmp(section, context.section, sectionLen) == 0))
            {
                /* Yes, found section */
                return true;
            }
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the section with name field is found, else false.                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIIsNameValuePresent(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name,
                              uint8_t index)
{
    SSFINIContext_t context;

    SSF_REQUIRE(ini != NULL);
    SSF_REQUIRE(name != NULL);

    return _SSFINIIsNameValuePresent(ini, section, name, index, &context);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the string value of [section].name[index] is found/copied to out, else false. */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIGetStrValue(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name, uint8_t index,
                       SSFCStrOut_t strOut, size_t strSize, size_t *strLenOutOpt)
{
    SSFINIContext_t context;

    SSF_REQUIRE(ini != NULL);
    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE(strOut != NULL);
    SSF_REQUIRE(strSize >= 1);

    if (_SSFINIIsNameValuePresent(ini, section, name, index, &context) == false) return false;
    if (strLenOutOpt != NULL) *strLenOutOpt = context.valueLen;
    if (strSize < (context.valueLen + 1)) { strOut[0] = 0; return false; }
    memcpy(strOut, context.value, context.valueLen);
    strOut[context.valueLen] = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if valid bool value of [section].name[index] is found/set to out, else false.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIGetBoolValue(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name, uint8_t index,
                        bool *valueOut)
{
    SSFINIContext_t context;
    char lcv[6] = "";
    char *lcvp = lcv;

    SSF_REQUIRE(ini != NULL);
    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE(valueOut != NULL);

    /* Find name/value? */
    if (_SSFINIIsNameValuePresent(ini, section, name, index, &context) == false) return false;

    /* Is value longer than a boolean should be? */
    if (context.valueLen > (sizeof(lcv) - 1)) return false;

    /* Convert value to lowercase */
    memcpy(lcv, context.value, context.valueLen);
    lcv[context.valueLen] = 0;
    while (*lcvp != 0)
    {
        *lcvp = SSFStrCharToLower(*lcvp);
        lcvp++;
    }

    /* Is it a true word? */
    if ((SSFStrCmp(lcv, sizeof(lcv), "1", sizeof("1"))) ||
        (SSFStrCmp(lcv, sizeof(lcv), "yes", sizeof("yes"))) ||
        (SSFStrCmp(lcv, sizeof(lcv), "true", sizeof("true"))) ||
        (SSFStrCmp(lcv, sizeof(lcv), "on", sizeof("on"))))
    {
        /* Yes */
        *valueOut = true;
        return true;
    }
    /* No, is it a false word? */
    if ((SSFStrCmp(lcv, sizeof(lcv), "0", sizeof("0"))) ||
        (SSFStrCmp(lcv, sizeof(lcv), "no", sizeof("no"))) ||
        (SSFStrCmp(lcv, sizeof(lcv), "false", sizeof("false"))) ||
        (SSFStrCmp(lcv, sizeof(lcv), "off", sizeof("off"))))
    {
        /* Yes */
        *valueOut = false;
        return true;
    }
    /* No, not a boolean; the output keeps the caller's default */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the first character after the number that starts str, as SSFDecStrToInt() reads it.   */
/* --------------------------------------------------------------------------------------------- */
static SSFCStrIn_t _SSFINISkipNumber(SSFCStrIn_t str)
{
    SSF_REQUIRE(str != NULL);

    if (*str == '-') str++;
    while (SSFIsDigit(*str)) str++;
    if (*str == '.') str++;
    while (SSFIsDigit(*str)) str++;
    /* Is there an exponent? */
    if ((*str == 'e') || (*str == 'E'))
    {
        /* Yes, skip it */
        str++;
        /* Does it have a sign? */
        if ((*str == '-') || (*str == '+')) str++;
        while (SSFIsDigit(*str)) str++;
    }
    return str;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if valid long int value in [section].name[index] found/set to out, else false.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIGetIntValue(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name, uint8_t index,
                       int64_t *valueOut)
{
    SSFINIContext_t context;
    char li[32];

    SSF_REQUIRE(ini != NULL);
    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE(valueOut != NULL);

    /* Is name/value found? */
    if (_SSFINIIsNameValuePresent(ini, section, name, index, &context) == false) return false;

    /* Does value length make sense for a long integer? */
    if (context.valueLen == 0) return false;
    if (context.valueLen > (sizeof(li) - 1)) return false;

    /* Try to convert the whole value to long int */
    memcpy(li, context.value, context.valueLen);
    li[context.valueLen] = 0;

    /* Is there anything after the number? */
    if (*_SSFINISkipNumber(li) != 0)
    {
        /* Yes, not an integer */
        return false;
    }
    return SSFDecStrToInt(li, valueOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if comment added to ini, else false. Can be used to add comment strings to INI.  */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIPrintComment(SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut, SSFCStrIn_t text,
                        SSFINIComment_t commentType, SSFINILineEnd_t lineEnding)
{
    size_t textLen;
    size_t newLen = 0;
    size_t remainingLen = 0;

    SSF_REQUIRE(iniOut != NULL);
    SSF_REQUIRE(iniSize > 0);
    SSF_REQUIRE(iniLenInOut != NULL);
    SSF_REQUIRE(text != NULL);
    SSF_REQUIRE((commentType > SSF_INI_COMMENT_MIN) && (commentType < SSF_INI_COMMENT_MAX));
    SSF_REQUIRE((lineEnding > SSF_INI_LINE_ENDING_MIN) && (lineEnding < SSF_INI_LINE_ENDING_MAX));

    /* Is there any room in ini to add anything else? */
    if ((iniSize - 1) <= *iniLenInOut) return false;

    /* Determine how much can still be added */
    remainingLen = (iniSize - 1) - *iniLenInOut;

    /* Determine how much is to be added to ini */
    textLen = strlen(text);
    newLen += textLen;
    if (commentType != SSF_INI_COMMENT_NONE) newLen += 1;
    if (lineEnding == SSF_INI_LF) newLen += 1;
    else newLen += 2;

    /* Is there room to add requested comment? */
    if (remainingLen < newLen) return false;

    /* Copy comment char to ini */
    if (commentType == SSF_INI_COMMENT_SEMI) { iniOut[*iniLenInOut] = ';'; }
    else if (commentType == SSF_INI_COMMENT_HASH) { iniOut[*iniLenInOut] = '#'; }
    if (commentType != SSF_INI_COMMENT_NONE) *iniLenInOut += 1;

    /* Copy text to ini */
    memcpy(&iniOut[*iniLenInOut], text, textLen);
    *iniLenInOut += textLen;

    /* Add line ending */
    if (lineEnding == SSF_INI_CRLF) { iniOut[*iniLenInOut] = '\r'; *iniLenInOut += 1; }
    iniOut[*iniLenInOut] = '\n'; *iniLenInOut += 1; iniOut[*iniLenInOut] = 0;

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str has no line terminator, so it cannot add a line to an INI, else false.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFINIIsOneLine(SSFCStrIn_t str)
{
    SSF_REQUIRE(str != NULL);

    return (strchr(str, '\n') == NULL) && (strchr(str, '\r') == NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if section added to ini, else false.                                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIPrintSection(SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut,
                        SSFCStrIn_t section, SSFINILineEnd_t lineEnding)
{
    size_t sectionLen;
    size_t newLen = 0;
    size_t remainingLen = 0;

    SSF_REQUIRE(iniOut != NULL);
    SSF_REQUIRE(iniSize > 0);
    SSF_REQUIRE(iniLenInOut != NULL);
    SSF_REQUIRE(section != NULL);
    sectionLen = strlen(section);
    SSF_REQUIRE(sectionLen > 0);
    SSF_REQUIRE((lineEnding > SSF_INI_LINE_ENDING_MIN) && (lineEnding < SSF_INI_LINE_ENDING_MAX));

    if (_SSFINIIsOneLine(section) == false) return false;

    /* Is there any room in ini to add anything else? */
    if ((iniSize - 1) <= *iniLenInOut) return false;

    /* Determine how much can still be added */
    remainingLen = (iniSize - 1) - *iniLenInOut;

    /* Determine how much is to be added to ini */
    newLen += sectionLen + 2;
    if (lineEnding == SSF_INI_LF) newLen += 1;
    else newLen += 2;

    /* Is there room to add requested section? */
    if (remainingLen < newLen) return false;

    /* Add section */
    iniOut[*iniLenInOut] = '[';
    *iniLenInOut += 1;
    memcpy(&iniOut[*iniLenInOut], section, sectionLen);
    *iniLenInOut += sectionLen;
    iniOut[*iniLenInOut] = ']';
    *iniLenInOut += 1;

    /* Add line ending */
    if (lineEnding == SSF_INI_CRLF) { iniOut[*iniLenInOut] = '\r'; *iniLenInOut += 1; }
    iniOut[*iniLenInOut] = '\n'; *iniLenInOut += 1; iniOut[*iniLenInOut] = 0;

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if name/string value added to ini, else false.                                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIPrintNameStrValue(SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut,
                             SSFCStrIn_t name, SSFCStrIn_t value, SSFINILineEnd_t lineEnding)
{
    size_t nameLen;
    size_t newLen = 0;
    size_t valueLen = 0;
    size_t remainingLen = 0;

    SSF_REQUIRE(iniOut != NULL);
    SSF_REQUIRE(iniSize > 0);
    SSF_REQUIRE(iniLenInOut != NULL);
    SSF_REQUIRE(name != NULL);
    nameLen = strlen(name);
    SSF_REQUIRE(nameLen > 0);
    SSF_REQUIRE(value != NULL);
    SSF_REQUIRE((lineEnding > SSF_INI_LINE_ENDING_MIN) && (lineEnding < SSF_INI_LINE_ENDING_MAX));

    /* Would the name or the value add lines of its own? */
    if ((_SSFINIIsOneLine(name) == false) || (_SSFINIIsOneLine(value) == false)) return false;

    /* Is there any room in ini to add anything else? */
    if ((iniSize - 1) <= *iniLenInOut) return false;

    /* Determine how much can still be added */
    remainingLen = (iniSize - 1) - *iniLenInOut;

    /* Determine how much is to be added to ini */
    valueLen = strlen(value);
    newLen += (nameLen + valueLen) + 1;
    if (lineEnding == SSF_INI_LF) newLen += 1;
    else newLen += 2;

    /* Is there enough room? */
    if (remainingLen < newLen) return false;

    /* Add name and value */
    memcpy(&iniOut[*iniLenInOut], name, nameLen);
    *iniLenInOut += nameLen;
    iniOut[*iniLenInOut] = '=';
    *iniLenInOut += 1;
    memcpy(&iniOut[*iniLenInOut], value, valueLen);
    *iniLenInOut += valueLen;

    /* Add line ending */
    if (lineEnding == SSF_INI_CRLF) { iniOut[*iniLenInOut] = '\r'; *iniLenInOut += 1; }
    iniOut[*iniLenInOut] = '\n'; *iniLenInOut += 1; iniOut[*iniLenInOut] = 0;

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if name/bool value added to ini, else false.                                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIPrintNameBoolValue(SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut,
                              SSFCStrIn_t name, bool value, SSFINIBool_t boolType,
                              SSFINILineEnd_t lineEnding)
{
    char *bstr = NULL;

    SSF_REQUIRE(iniOut != NULL);
    SSF_REQUIRE(iniSize > 0);
    SSF_REQUIRE(iniLenInOut != NULL);
    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE((boolType > SSF_INI_BOOL_MIN) && (boolType < SSF_INI_BOOL_MAX));
    SSF_REQUIRE((lineEnding > SSF_INI_LINE_ENDING_MIN) && (lineEnding < SSF_INI_LINE_ENDING_MAX));

    /* Convert boolean value to requested string type */
    switch (boolType)
    {
    case SSF_INI_BOOL_1_0:
        if (value) bstr = "1";
        else bstr = "0";
        break;
    case SSF_INI_BOOL_YES_NO:
        if (value) bstr = "yes";
        else bstr = "no";
        break;
    case SSF_INI_BOOL_ON_OFF:
        if (value) bstr = "on";
        else bstr = "off";
        break;
    case SSF_INI_BOOL_TRUE_FALSE:
        if (value) bstr = "true";
        else bstr = "false";
        break;
    default:
        SSF_ERROR();
    }
    return SSFINIPrintNameStrValue(iniOut, iniSize, iniLenInOut, name, bstr, lineEnding);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if name/long int value added to ini, else false.                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIPrintNameIntValue(SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut,
                             SSFCStrIn_t name, int64_t value, SSFINILineEnd_t lineEnding)
{
    char nstr[32];
    size_t len;

    SSF_REQUIRE(iniOut != NULL);
    SSF_REQUIRE(iniSize > 0);
    SSF_REQUIRE(iniLenInOut != NULL);
    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE((lineEnding > SSF_INI_LINE_ENDING_MIN) && (lineEnding < SSF_INI_LINE_ENDING_MAX));

    len = SSFDecIntToStr(value, nstr, sizeof(nstr));
    if (len == 0) return false;
    if (len >= ((int)sizeof(nstr))) return false;
    return SSFINIPrintNameStrValue(iniOut, iniSize, iniLenInOut, name, nstr, lineEnding);
}

#if SSF_INI_GOBJ_ENABLE == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true with *sectionOut set to root's child for the context's section, else false.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFINIGObjAddSection(SSFGObj_t *root, const SSFINIContext_t *context,
                                  uint16_t maxChildren, char *strBuf, SSFGObj_t **sectionOut)
{
    SSFGObj_t *child = NULL;
    SSFGObj_t *foundParent = NULL;
    SSFGObj_t *foundChild = NULL;
    SSFGPath_t findPath[SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1];

    SSF_REQUIRE(root != NULL);
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(strBuf != NULL);
    SSF_REQUIRE(sectionOut != NULL);

    /* Is the section name empty or too long for the buffer? */
    if ((context->sectionLen == 0) || (context->sectionLen > SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE))
    {
        /* Yes, invalid */
        return false;
    }
    /* No, null-terminate section name */
    memcpy(strBuf, context->section, context->sectionLen);
    strBuf[context->sectionLen] = 0;

    /* Look for existing section object in root */
    memset(findPath, 0, sizeof(findPath));
    SSF_GPATH_SET_KEY(findPath[0], strBuf);
    /* Does a root child with this name already exist? */
    if (SSFGObjFindPath(root, findPath, &foundParent, &foundChild))
    {
        /* Yes, is it a global name, which would hide the section from a path? */
        if (SSFGObjGetType(foundChild) != SSF_OBJ_TYPE_OBJECT)
        {
            /* Yes, invalid */
            return false;
        }
        /* No, reuse existing section */
        *sectionOut = foundChild;
        return true;
    }
    /* No, create new section object */
    if (SSFGObjInit(&child, maxChildren) == false) return false;
    /* Does setting it up or adding it to root fail? */
    if ((SSFGObjSetLabel(child, strBuf) == false) || (SSFGObjSetObject(child) == false) ||
        (SSFGObjInsertChild(root, child) == false))
    {
        /* Yes, free it */
        SSFGObjDeInit(&child);
        return false;
    }
    *sectionOut = child;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the name/value pair in context is added to section, else false.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFINIGObjAddNameValue(SSFGObj_t *section, const SSFINIContext_t *context,
                                    char *strBuf)
{
    SSFGObj_t *child = NULL;

    SSF_REQUIRE(section != NULL);
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(strBuf != NULL);

    /* Is the name empty or too long for the buffer? */
    if ((context->nameLen == 0) || (context->nameLen > SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE))
    {
        /* Yes, invalid */
        return false;
    }
    /* No, null-terminate name */
    memcpy(strBuf, context->name, context->nameLen);
    strBuf[context->nameLen] = 0;

    /* Create child node */
    if (SSFGObjInit(&child, 0u) == false) return false;
    /* Is the label refused, or the value too long for the buffer? */
    if ((SSFGObjSetLabel(child, strBuf) == false) ||
        (context->valueLen > SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE))
    {
        /* Yes */
        SSFGObjDeInit(&child);
        return false;
    }
    /* No, null-terminate value and set as string */
    if (context->valueLen > 0) memcpy(strBuf, context->value, context->valueLen);
    strBuf[context->valueLen] = 0;
    /* Does setting the value or adding the child to section fail? */
    if ((SSFGObjSetString(child, strBuf) == false) ||
        (SSFGObjInsertChild(section, child) == false))
    {
        /* Yes, free it */
        SSFGObjDeInit(&child);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if INI string successfully converted to gobjOut representation, else false.      */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIGObjCreate(SSFCStrIn_t ini, SSFGObj_t **gobjOut, uint16_t maxChildren)
{
    SSFINIContext_t context;
    SSFGObj_t *root = NULL;
    SSFGObj_t *curSection = NULL;
    char strBuf[SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE + 1]; /* Scratch for the helpers */

    SSF_REQUIRE(ini != NULL);
    SSF_REQUIRE(gobjOut != NULL);

    /* Is the INI over the length limit? */
    if (memchr(ini, 0, (size_t)SSF_INI_CONFIG_MAX_IN_LEN + 1u) == NULL)
    {
        /* Yes, refuse it; _SSFINIFindNextLine() would find no line, as in an empty INI */
        return false;
    }

    /* Create root object */
    if (SSFGObjInit(&root, maxChildren) == false) return false;
    if (SSFGObjSetObject(root) == false) { SSFGObjDeInit(&root); return false; }

    curSection = root;
    memset(&context, 0, sizeof(context));

    /* Iterate over lines in INI string */
    while (_SSFINIFindNextLine(ini, &context))
    {
        /* Is it a line other than a section or name/value? */
        if (!_SSFINIParseLine(&context)) continue;
        /* No, is it a section declaration that cannot be added? */
        if ((context.name == NULL) &&
            (!_SSFINIGObjAddSection(root, &context, maxChildren, strBuf, &curSection)))
        {
            /* Yes, invalid */
            SSFGObjDeInit(&root);
            return false;
        }
        /* No, is it a name/value pair that cannot be added? */
        if ((context.name != NULL) && (!_SSFINIGObjAddNameValue(curSection, &context, strBuf)))
        {
            /* Yes, invalid */
            SSFGObjDeInit(&root);
            return false;
        }
        /* No */
    }

    *gobjOut = root;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a gobj child's value is printed as a name=value line, else false.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFINIGObjPrintChild(SSFGObj_t *child, SSFCStrOut_t iniOut, size_t iniSize,
                                  size_t *iniLenInOut, SSFINIBool_t boolType,
                                  SSFINILineEnd_t lineEnding)
{
    char label[SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE + 1];
    char strVal[SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE + 1];
    int64_t intVal;
    bool boolVal;

    SSF_REQUIRE(child != NULL);
    SSF_REQUIRE(iniOut != NULL);
    SSF_REQUIRE(iniSize > 0);
    SSF_REQUIRE(iniLenInOut != NULL);
    SSF_REQUIRE((boolType > SSF_INI_BOOL_MIN) && (boolType < SSF_INI_BOOL_MAX));
    SSF_REQUIRE((lineEnding > SSF_INI_LINE_ENDING_MIN) && (lineEnding < SSF_INI_LINE_ENDING_MAX));

    /* Get the child's label as the name; INI has no empty name */
    if (SSFGObjGetLabel(child, label, sizeof(label)) == false) return false;
    if (label[0] == 0) return false;

    /* Print based on data type */
    switch (SSFGObjGetType(child))
    {
    case SSF_OBJ_TYPE_STR:
        if (SSFGObjGetString(child, strVal, sizeof(strVal)) == false) return false;
        return SSFINIPrintNameStrValue(iniOut, iniSize, iniLenInOut, label, strVal, lineEnding);
    case SSF_OBJ_TYPE_INT:
        if (SSFGObjGetInt(child, &intVal) == false) return false;
        return SSFINIPrintNameIntValue(iniOut, iniSize, iniLenInOut, label, intVal, lineEnding);
    case SSF_OBJ_TYPE_BOOL:
        if (SSFGObjGetBool(child, &boolVal) == false) return false;
        return SSFINIPrintNameBoolValue(iniOut, iniSize, iniLenInOut, label, boolVal, boolType,
                                       lineEnding);
    default:
        return false;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if gobj representation successfully converted to INI string, else false.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFINIGObjPrint(SSFGObj_t *gobj, SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut,
                     SSFINIBool_t boolType, SSFINILineEnd_t lineEnding)
{
    SSFLLItem_t *item;
    SSFLLItem_t *sectionItem;
    SSFGObj_t *child;
    char label[SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE + 1];

    SSF_REQUIRE(gobj != NULL);
    SSF_REQUIRE(iniOut != NULL);
    SSF_REQUIRE(iniSize > 0);
    SSF_REQUIRE(iniLenInOut != NULL);
    SSF_REQUIRE((boolType > SSF_INI_BOOL_MIN) && (boolType < SSF_INI_BOOL_MAX));
    SSF_REQUIRE((lineEnding > SSF_INI_LINE_ENDING_MIN) && (lineEnding < SSF_INI_LINE_ENDING_MAX));

    /* Is there no room for the NUL? */
    if (*iniLenInOut >= iniSize) return false;
    /* No, terminate here, as a tree with nothing to print adds no line that would */
    iniOut[*iniLenInOut] = 0;

    /* Root must be an object */
    if (SSFGObjGetType(gobj) != SSF_OBJ_TYPE_OBJECT) return false;

    /* First pass: print global (non-OBJECT) children as name=value */
    item = SSF_LL_HEAD(&(gobj->children));
    while (item != NULL)
    {
        child = (SSFGObj_t *)item;
        if (SSFGObjGetType(child) != SSF_OBJ_TYPE_OBJECT)
        {
            if (_SSFINIGObjPrintChild(child, iniOut, iniSize, iniLenInOut, boolType, lineEnding) ==
                false)
            { return false; }
        }
        item = SSF_LL_NEXT_ITEM(item);
    }

    /* Second pass: print OBJECT children as [section] with their name=value children */
    item = SSF_LL_HEAD(&(gobj->children));
    while (item != NULL)
    {
        child = (SSFGObj_t *)item;
        if (SSFGObjGetType(child) == SSF_OBJ_TYPE_OBJECT)
        {
            /* Print [section] header; INI has no empty section name */
            if (SSFGObjGetLabel(child, label, sizeof(label)) == false) return false;
            if (label[0] == 0) return false;
            if (SSFINIPrintSection(iniOut, iniSize, iniLenInOut, label, lineEnding) == false)
            {
                return false;
            }

            /* Print section's children as name=value */
            sectionItem = SSF_LL_HEAD(&(child->children));
            while (sectionItem != NULL)
            {
                if (_SSFINIGObjPrintChild((SSFGObj_t *)sectionItem, iniOut, iniSize, iniLenInOut,
                                          boolType, lineEnding) == false)
                { return false; }
                sectionItem = SSF_LL_NEXT_ITEM(sectionItem);
            }
        }
        item = SSF_LL_NEXT_ITEM(item);
    }

    return true;
}
#endif /* SSF_INI_GOBJ_ENABLE */
