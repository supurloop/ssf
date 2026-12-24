/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfgobj_ut.c                                                                                  */
/* Unit test for flexible API to r/w/modify structured data & conversion from & to other codecs. */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2024 Supurloop Software LLC                                                         */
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
#include <string.h>
#include "ssfport.h"
#include "ssfgobj.h"

#define SSFGOBJ_UT_NUM_OBJS (4u)
static const char *_checkPathCStrs[SSFGOBJ_UT_NUM_OBJS] =
{
    "",
    ".child1",
    ".child1[0]",
    ".child1[0].child3"
};

static const SSFObjType_t _checkPathTypes[SSFGOBJ_UT_NUM_OBJS] =
{
    SSF_OBJ_TYPE_OBJECT,
    SSF_OBJ_TYPE_ARRAY,
    SSF_OBJ_TYPE_OBJECT,
    SSF_OBJ_TYPE_INT
};

uint8_t _ssfgobj_utPathIndex;

/* --------------------------------------------------------------------------------------------- */
/* Checks the path context.                                                                      */
/* --------------------------------------------------------------------------------------------- */
void checkPath(SSFLL_t *path)
{
    SSFGObjPathItem_t *pi;
    SSFLLItem_t *item;
    SSFLLItem_t *next;
    size_t len;
    char pathCStr[128] = "";

    SSF_REQUIRE(path != NULL);

    item = SSF_LL_HEAD(path);
    while (item != NULL)
    {
        next = SSF_LL_NEXT_ITEM(item);
        pi = (SSFGObjPathItem_t *)item;
        if (pi->gobj->labelStr != NULL)
        {
            len = strlen(pathCStr);
            snprintf(pathCStr + len, sizeof(pathCStr) - len, ".%s", pi->gobj->labelStr);
        }
        if (pi->index >= 0)
        {
            len = strlen(pathCStr);
            snprintf(pathCStr + len, sizeof(pathCStr) - len, "[%ld]", (long)pi->index);
        }
        item = next;
    }
    SSF_ASSERT(_ssfgobj_utPathIndex < SSFGOBJ_UT_NUM_OBJS);
    len = SSF_MIN(strlen(pathCStr), strlen(_checkPathCStrs[_ssfgobj_utPathIndex]));
    SSF_ASSERT(strncmp(pathCStr, _checkPathCStrs[_ssfgobj_utPathIndex], len + 1) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Iterate callback.                                                                             */
/* --------------------------------------------------------------------------------------------- */
void iterateCallback(SSFGObj_t *gobj, SSFLL_t *path)
{
    SSF_REQUIRE(gobj != NULL);

    checkPath(path);
    SSF_ASSERT(_ssfgobj_utPathIndex < SSFGOBJ_UT_NUM_OBJS);
    SSF_ASSERT(SSFGObjGetType(gobj) == _checkPathTypes[_ssfgobj_utPathIndex]);
    SSF_ASSERT(gobj->dataType == _checkPathTypes[_ssfgobj_utPathIndex]);
    _ssfgobj_utPathIndex++;
}

#if SSF_CONFIG_GOBJ_UNIT_TEST == 1
static size_t _ssfgobjUTNumVisited;

/* --------------------------------------------------------------------------------------------- */
/* Returns a new child of parent labelled label; asserts on failure.                             */
/* --------------------------------------------------------------------------------------------- */
static SSFGObj_t *_SSFGObjUTChild(SSFGObj_t *parent, SSFCStrIn_t label, uint16_t maxChildren)
{
    SSFGObj_t *child = NULL;

    SSF_REQUIRE(parent != NULL);

    SSF_ASSERT(SSFGObjInit(&child, maxChildren));
    if (label != NULL) { SSF_ASSERT(SSFGObjSetLabel(child, label)); }
    SSF_ASSERT(SSFGObjInsertChild(parent, child));
    return child;
}

/* --------------------------------------------------------------------------------------------- */
/* Tests that a removed node is the root of its own tree, with room for the full depth.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFGObjUTRemoveDepth(void)
{
    SSFGObj_t *chain[SSF_GOBJ_CONFIG_MAX_IN_DEPTH];
    SSFGObj_t *leaf = NULL;
    SSFGObj_t *deep = NULL;
    size_t i;

    /* The deepest chain, chain[0] being the root */
    for (i = 0; i < SSF_GOBJ_CONFIG_MAX_IN_DEPTH; i++)
    {
        chain[i] = NULL;
        SSF_ASSERT(SSFGObjInit(&chain[i], 2u));
        SSF_ASSERT(SSFGObjSetObject(chain[i]));
        if (i > 0) SSF_ASSERT(SSFGObjInsertChild(chain[i - 1u], chain[i]));
        SSF_ASSERT(SSFGObjGetDepth(chain[i]) == i);
    }
    SSF_ASSERT(SSFGObjInit(&leaf, 2u));
    SSF_ASSERT(SSFGObjSetInt(leaf, 1));
    SSF_ASSERT(SSFGObjInit(&deep, 0));
    SSF_ASSERT(SSFGObjSetInt(deep, 2));

    /* A failed removal changes no depth */
    SSF_ASSERT(SSFGObjRemoveChild(chain[0], chain[2]) == false);
    SSF_ASSERT(SSFGObjGetDepth(chain[2]) == 2u);

    /* The removed node is a root, and the nodes below it follow */
    SSF_ASSERT(SSFGObjRemoveChild(chain[0], chain[1]));
    for (i = 1; i < SSF_GOBJ_CONFIG_MAX_IN_DEPTH; i++)
    {
        SSF_ASSERT(SSFGObjGetDepth(chain[i]) == (i - 1u));
    }

    /* Its tree has room for one more level, and no more */
    SSF_ASSERT(SSFGObjInsertChild(chain[SSF_GOBJ_CONFIG_MAX_IN_DEPTH - 1u], leaf));
    SSF_ASSERT(SSFGObjGetDepth(leaf) == (SSF_GOBJ_CONFIG_MAX_IN_DEPTH - 1u));
    SSF_ASSERT(SSFGObjInsertChild(chain[0], chain[1]) == false);
    SSF_ASSERT(SSFGObjGetDepth(chain[1]) == 0);
    SSF_ASSERT(SSFGObjSetObject(leaf));
    SSF_ASSERT(SSFGObjInsertChild(leaf, deep) == false);

    /* Without that level it goes back, at its old depth */
    SSF_ASSERT(SSFGObjRemoveChild(chain[SSF_GOBJ_CONFIG_MAX_IN_DEPTH - 1u], leaf));
    SSF_ASSERT(SSFGObjGetDepth(leaf) == 0);
    SSF_ASSERT(SSFGObjInsertChild(chain[0], chain[1]));
    for (i = 0; i < SSF_GOBJ_CONFIG_MAX_IN_DEPTH; i++)
    {
        SSF_ASSERT(SSFGObjGetDepth(chain[i]) == i);
    }
    SSFGObjDeInit(&deep);
    SSFGObjDeInit(&leaf);
    SSFGObjDeInit(&chain[0]);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());
}

/* --------------------------------------------------------------------------------------------- */
/* Counts the nodes visited.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFGObjUTCountCallback(SSFGObj_t *gobj, SSFLL_t *path)
{
    SSF_REQUIRE(gobj != NULL);
    SSF_REQUIRE(path != NULL);

    _ssfgobjUTNumVisited++;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of nodes that iterating from gobj visits.                                  */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFGObjUTCount(SSFGObj_t *gobj)
{
    SSF_REQUIRE(gobj != NULL);

    _ssfgobjUTNumVisited = 0;
    SSF_ASSERT(SSFGObjIterate(gobj, _SSFGObjUTCountCallback));
    return _ssfgobjUTNumVisited;
}

/* --------------------------------------------------------------------------------------------- */
/* Tests that a container set to a plain value frees its children, and only then.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFGObjUTSetFreesChildren(void)
{
    SSFGObj_t *root = NULL;
    SSFGObj_t *node;
    SSFGObj_t *child;
    uint8_t bin[2] = { 1u, 2u };
    char str[8];
    size_t i;

    SSF_ASSERT(SSFGObjInit(&root, 2u));
    SSF_ASSERT(SSFGObjSetObject(root));
    node = _SSFGObjUTChild(root, "n", 2u);

    /* Each plain type, from an object and from an array, with children at two levels */
    for (i = 0; i < 18u; i++)
    {
        SSF_ASSERT(((i & 1u) != 0) ? SSFGObjSetArray(node) : SSFGObjSetObject(node));
        child = _SSFGObjUTChild(node, "a", 1u);
        SSF_ASSERT(SSFGObjSetObject(child));
        SSF_ASSERT(SSFGObjSetInt(_SSFGObjUTChild(child, "b", 0), 1));
        SSF_ASSERT(SSFGObjSetString(_SSFGObjUTChild(node, "c", 0), "text"));
        SSF_ASSERT(_SSFGObjUTCount(root) == 5u);

        /* A change of container type, or of the label, keeps them */
        SSF_ASSERT(((i & 1u) != 0) ? SSFGObjSetObject(node) : SSFGObjSetArray(node));
        SSF_ASSERT(SSFGObjSetLabel(node, "m"));
        SSF_ASSERT(_SSFGObjUTCount(root) == 5u);

        switch (i / 2u)
        {
        case 0: SSF_ASSERT(SSFGObjSetNone(node)); break;
        case 1u: SSF_ASSERT(SSFGObjSetString(node, "s")); break;
        case 2u: SSF_ASSERT(SSFGObjSetUInt(node, 5u)); break;
        case 3u: SSF_ASSERT(SSFGObjSetInt(node, 5)); break;
        case 4u: SSF_ASSERT(SSFGObjSetFloat(node, 5.0)); break;
        case 5u: SSF_ASSERT(SSFGObjSetBool(node, true)); break;
        case 6u: SSF_ASSERT(SSFGObjSetBin(node, bin, sizeof(bin))); break;
        case 7u: SSF_ASSERT(SSFGObjSetNull(node)); break;
        default:
            /* The value may be a child's own string */
            SSF_ASSERT(SSFGObjSetString(node, child->labelStr));
            SSF_ASSERT(SSFGObjGetString(node, str, sizeof(str)));
            SSF_ASSERT(strcmp(str, "a") == 0);
            break;
        }
        SSF_ASSERT(_SSFGObjUTCount(root) == 2u);

        /* They stay gone once it is a container again */
        SSF_ASSERT(SSFGObjSetObject(node));
        SSF_ASSERT(_SSFGObjUTCount(root) == 2u);
    }
    SSFGObjDeInit(&root);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());
}

/* --------------------------------------------------------------------------------------------- */
/* Tests that inserting a node into its own subtree traps and changes nothing.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFGObjUTInsertCycle(void)
{
    SSFGObj_t *root = NULL;
    SSFGObj_t *other = NULL;
    SSFGObj_t *child;
    SSFGObj_t *grandchild;

    SSF_ASSERT(SSFGObjInit(&root, 3u));
    SSF_ASSERT(SSFGObjSetObject(root));
    SSF_ASSERT_TEST(SSFGObjInsertChild(root, root));
    SSF_ASSERT(_SSFGObjUTCount(root) == 1u);

    /* The nodes searched for are not the first of their parents */
    SSF_ASSERT(SSFGObjSetInt(_SSFGObjUTChild(root, "a", 0), 1));
    child = _SSFGObjUTChild(root, "b", 3u);
    SSF_ASSERT(SSFGObjSetArray(child));
    SSF_ASSERT(SSFGObjSetInt(_SSFGObjUTChild(child, NULL, 0), 2));
    grandchild = _SSFGObjUTChild(child, NULL, 3u);
    SSF_ASSERT(SSFGObjSetObject(grandchild));

    SSF_ASSERT_TEST(SSFGObjInsertChild(root, root));
    SSF_ASSERT_TEST(SSFGObjInsertChild(child, root));
    SSF_ASSERT_TEST(SSFGObjInsertChild(grandchild, root));
    SSF_ASSERT_TEST(SSFGObjInsertChild(child, child));

    /* So does a node that already has a parent */
    SSF_ASSERT(SSFGObjInit(&other, 3u));
    SSF_ASSERT(SSFGObjSetObject(other));
    SSF_ASSERT_TEST(SSFGObjInsertChild(other, child));
    SSF_ASSERT_TEST(SSFGObjInsertChild(root, child));

    /* The tree is unchanged, and a separate node still goes in */
    SSF_ASSERT(_SSFGObjUTCount(root) == 5u);
    SSF_ASSERT(_SSFGObjUTCount(other) == 1u);
    SSF_ASSERT(SSFGObjGetDepth(root) == 0);
    SSF_ASSERT(SSFGObjGetDepth(grandchild) == 2u);
    SSF_ASSERT(SSFGObjInsertChild(grandchild, other));
    SSF_ASSERT(SSFGObjGetDepth(other) == 3u);
    SSF_ASSERT(_SSFGObjUTCount(root) == 6u);
    SSFGObjDeInit(&root);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());
}

/* --------------------------------------------------------------------------------------------- */
/* Unit test for Generic Object interface, does not return on failure.                           */
/* --------------------------------------------------------------------------------------------- */
void SSFGObjUnitTest(void)
{
    char cStr[20];
    uint8_t bin[32];
    uint8_t binOut[32];
    int64_t i64;
    uint64_t u64;
    double f64;
    bool b;
    size_t binLen;
    SSFGObj_t *gobj = (SSFGObj_t *)1;
    SSFGObj_t *gobjChild1 = NULL;
    SSFGObj_t *gobjChild2 = NULL;
    SSFGObj_t *gobjChild3 = NULL;
    SSFGObj_t *gobjParentOut = NULL;
    SSFGObj_t *gobjChildOut = NULL;
    size_t aidx1;
    size_t aidx2;
    uint32_t numChildren;
    SSFGPath_t path[SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1];

    /* Test SSFGObjInit() and SSFGObjDeInit() */
    SSF_ASSERT_TEST(SSFGObjInit(NULL, 0));
    SSF_ASSERT_TEST(SSFGObjInit(&gobj, 0));

    gobj = NULL;
    SSF_ASSERT(SSFGObjInit(&gobj, 0));
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    SSF_ASSERT(SSFGObjInit(&gobj, 1));
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjGetType() and SSFGObjGetSize() */
    SSF_ASSERT_TEST(SSFGObjGetType(NULL));
    SSF_ASSERT_TEST(SSFGObjGetSize(NULL));

    /* Test SSFGObjSetLabel() and SSFGObjGetLabel() */
    SSF_ASSERT(SSFGObjInit(&gobj, 1));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    SSF_ASSERT_TEST(SSFGObjSetLabel(NULL, "label"));

    SSF_ASSERT(SSFGObjSetLabel(gobj, "label"));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    SSF_ASSERT(SSFGObjGetLabel(gobj, cStr, sizeof(cStr)));
    SSF_ASSERT(strlen(cStr) == 5);
    SSF_ASSERT(memcmp(cStr, "label", 6) == 0);
    memset(cStr, 0, sizeof(cStr));
    SSF_ASSERT(SSFGObjGetLabel(gobj, cStr, 0) == false);
    SSF_ASSERT(SSFGObjGetLabel(gobj, cStr, 5) == false);
    SSF_ASSERT(SSFGObjGetLabel(gobj, cStr, 6));
    SSF_ASSERT(strlen(cStr) == 5);
    SSF_ASSERT(memcmp(cStr, "label", 6) == 0);
    SSF_ASSERT(SSFGObjSetLabel(gobj, NULL));
    SSF_ASSERT(SSFGObjGetLabel(gobj, cStr, 6) == false);
    SSF_ASSERT(SSFGObjSetLabel(gobj, "label"));
    SSF_ASSERT(strlen(cStr) == 5);
    SSF_ASSERT(memcmp(cStr, "label", 6) == 0);
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjSetString() and SSFGObjGetString() */
    SSF_ASSERT(SSFGObjInit(&gobj, 1));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    SSF_ASSERT_TEST(SSFGObjSetString(NULL, "value"));

    SSF_ASSERT(SSFGObjSetString(gobj, "value"));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_STR);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 6);
    SSF_ASSERT(SSFGObjGetString(gobj, cStr, sizeof(cStr)));
    SSF_ASSERT(strlen(cStr) == 5);
    SSF_ASSERT(memcmp(cStr, "value", 6) == 0);
    memset(cStr, 0, sizeof(cStr));
    SSF_ASSERT(SSFGObjGetString(gobj, cStr, 0) == false);
    SSF_ASSERT(SSFGObjGetString(gobj, cStr, 5) == false);
    SSF_ASSERT(SSFGObjGetString(gobj, cStr, 6));
    SSF_ASSERT(strlen(cStr) == 5);
    SSF_ASSERT(memcmp(cStr, "value", 6) == 0);
    SSF_ASSERT_TEST(SSFGObjSetString(gobj, NULL));
    SSF_ASSERT(SSFGObjSetNone(gobj));
    SSF_ASSERT(SSFGObjGetString(gobj, cStr, 6) == false);
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    SSF_ASSERT(SSFGObjSetString(gobj, "value"));
    SSF_ASSERT(strlen(cStr) == 5);
    SSF_ASSERT(memcmp(cStr, "value", 6) == 0);
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_STR);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 6);

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjSetInt() and SSFGObjGetInt() */
    SSF_ASSERT(SSFGObjInit(&gobj, 1));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);

    SSF_ASSERT_TEST(SSFGObjSetInt(NULL, 0));
    SSF_ASSERT_TEST(SSFGObjGetInt(NULL, &i64));
    SSF_ASSERT_TEST(SSFGObjGetInt(gobj, NULL));

    SSF_ASSERT(SSFGObjSetInt(gobj, 0));
    i64 = 1;
    SSF_ASSERT(SSFGObjGetInt(gobj, &i64));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_INT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(int64_t));
    SSF_ASSERT(i64 == 0);

    SSF_ASSERT(SSFGObjSetInt(gobj, 1));
    i64 = 0;
    SSF_ASSERT(SSFGObjGetInt(gobj, &i64));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_INT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(int64_t));
    SSF_ASSERT(i64 == 1);

    SSF_ASSERT(SSFGObjSetInt(gobj, 9223372036854775807ull));
    i64 = 0;
    SSF_ASSERT(SSFGObjGetInt(gobj, &i64));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_INT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(int64_t));
    SSF_ASSERT(i64 == 9223372036854775807ull);

    SSF_ASSERT(SSFGObjSetInt(gobj, (int64_t)(-9223372036854775807ll)));
    i64 = 0;
    SSF_ASSERT(SSFGObjGetInt(gobj, &i64));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_INT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(int64_t));
    SSF_ASSERT(i64 == (int64_t)(-9223372036854775807ll));

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjSetUInt() and SSFGObjGetUInt() */
    SSF_ASSERT(SSFGObjInit(&gobj, 1));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);

    SSF_ASSERT_TEST(SSFGObjSetUInt(NULL, 0));
    SSF_ASSERT_TEST(SSFGObjGetUInt(NULL, &u64));
    SSF_ASSERT_TEST(SSFGObjGetUInt(gobj, NULL));

    SSF_ASSERT(SSFGObjSetUInt(gobj, 0));
    u64 = 1;
    SSF_ASSERT(SSFGObjGetUInt(gobj, &u64));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_UINT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(uint64_t));
    SSF_ASSERT(u64 == 0);

    SSF_ASSERT(SSFGObjSetUInt(gobj, 1));
    u64 = 0;
    SSF_ASSERT(SSFGObjGetUInt(gobj, &u64));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_UINT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(uint64_t));
    SSF_ASSERT(u64 == 1);

    SSF_ASSERT(SSFGObjSetUInt(gobj, 18446744073709551615ull));
    u64 = 0;
    SSF_ASSERT(SSFGObjGetUInt(gobj, &u64));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_UINT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(uint64_t));
    SSF_ASSERT(u64 == 18446744073709551615ull);

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjSetFloat() and SSFGObjGetFloat() */
    SSF_ASSERT(SSFGObjInit(&gobj, 1));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);

    SSF_ASSERT_TEST(SSFGObjSetFloat(NULL, 0));
    SSF_ASSERT_TEST(SSFGObjGetFloat(NULL, &f64));
    SSF_ASSERT_TEST(SSFGObjGetFloat(gobj, NULL));

    SSF_ASSERT(SSFGObjSetFloat(gobj, 0));
    f64 = 1.0;
    SSF_ASSERT(SSFGObjGetFloat(gobj, &f64));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_FLOAT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(double));
    SSF_ASSERT(f64 == 0.0);

    SSF_ASSERT(SSFGObjSetFloat(gobj, 1.23));
    f64 = 0.0;
    SSF_ASSERT(SSFGObjGetFloat(gobj, &f64));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_FLOAT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(double));
    SSF_ASSERT(f64 == 1.23);

    SSF_ASSERT(SSFGObjSetFloat(gobj, -1.23));
    f64 = 0.0;
    SSF_ASSERT(SSFGObjGetFloat(gobj, &f64));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_FLOAT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(double));
    SSF_ASSERT(f64 == -1.23);

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjSetBool() and SSFGObjGetBool() */
    SSF_ASSERT(SSFGObjInit(&gobj, 1));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);

    SSF_ASSERT_TEST(SSFGObjSetBool(NULL, 0));
    SSF_ASSERT_TEST(SSFGObjGetBool(NULL, &b));
    SSF_ASSERT_TEST(SSFGObjGetBool(gobj, NULL));

    SSF_ASSERT(SSFGObjSetBool(gobj, true));
    b = false;
    SSF_ASSERT(SSFGObjGetBool(gobj, &b));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_BOOL);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(bool));
    SSF_ASSERT(b == true);

    SSF_ASSERT(SSFGObjSetBool(gobj, false));
    b = true;
    SSF_ASSERT(SSFGObjGetBool(gobj, &b));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_BOOL);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(bool));
    SSF_ASSERT(b == false);

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjSetNull(), SSFGObjSetObject(), and SSFGObjSetArray() */
    SSF_ASSERT(SSFGObjInit(&gobj, 1));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);

    SSF_ASSERT_TEST(SSFGObjSetNull(NULL));
    SSF_ASSERT_TEST(SSFGObjSetObject(NULL));
    SSF_ASSERT_TEST(SSFGObjSetArray(NULL));

    SSF_ASSERT(SSFGObjSetNull(gobj));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NULL);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);

    SSF_ASSERT(SSFGObjSetObject(gobj));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_OBJECT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);

    SSF_ASSERT(SSFGObjSetArray(gobj));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_ARRAY);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjSetBool() and SSFGObjGetBool() */
    SSF_ASSERT(SSFGObjInit(&gobj, 1));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);

    SSF_ASSERT_TEST(SSFGObjSetBin(NULL, bin, sizeof(bin)));
    SSF_ASSERT_TEST(SSFGObjSetBin(gobj, NULL, sizeof(bin)));
    SSF_ASSERT_TEST(SSFGObjGetBin(NULL, binOut, sizeof(binOut), &binLen));
    SSF_ASSERT_TEST(SSFGObjGetBin(gobj, NULL, sizeof(binOut), NULL));

    memset(bin, 0x11, sizeof(bin));
    SSF_ASSERT(SSFGObjSetBin(gobj, bin, sizeof(bin)));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_BIN);
    SSF_ASSERT(SSFGObjGetSize(gobj) == sizeof(bin));
    memset(binOut, 0, sizeof(binOut));
    binLen = 0;
    SSF_ASSERT(SSFGObjGetBin(gobj, binOut, sizeof(binOut), &binLen));
    SSF_ASSERT(binLen == sizeof(bin));
    SSF_ASSERT(memcmp(binOut, bin, sizeof(binOut)) == 0);

    memset(bin, 0x11, sizeof(bin));
    SSF_ASSERT(SSFGObjSetBin(gobj, bin, 0));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_BIN);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    memset(binOut, 0, sizeof(binOut));
    binLen = 1;
    SSF_ASSERT(SSFGObjGetBin(gobj, binOut, sizeof(binOut), &binLen));
    SSF_ASSERT(binLen == 0);
    SSF_ASSERT(memcmp(binOut, bin, 0) == 0);

    memset(bin, 0x11, sizeof(bin));
    SSF_ASSERT(SSFGObjSetBin(gobj, bin, 1));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_BIN);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 1);
    memset(binOut, 0, sizeof(binOut));
    binLen = 0;
    SSF_ASSERT(SSFGObjGetBin(gobj, binOut, sizeof(binOut), NULL));
    SSF_ASSERT(binLen == 0);
    SSF_ASSERT(memcmp(binOut, bin, 1) == 0);

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjInsertChild() and SSFGObjRemoveChild() */
    SSF_ASSERT(SSFGObjInit(&gobj, 2));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    SSF_ASSERT(SSFGObjInit(&gobjChild1, 0));
    SSF_ASSERT(SSFGObjGetType(gobjChild1) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobjChild1) == 0);
    SSF_ASSERT(SSFGObjInit(&gobjChild2, 0));
    SSF_ASSERT(SSFGObjGetType(gobjChild2) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobjChild2) == 0);
    SSF_ASSERT(SSFGObjInit(&gobjChild3, 0));
    SSF_ASSERT(SSFGObjGetType(gobjChild3) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobjChild3) == 0);

    SSF_ASSERT_TEST(SSFGObjInsertChild(NULL, gobjChild1));
    SSF_ASSERT_TEST(SSFGObjInsertChild(gobj, gobjChild1));
    SSF_ASSERT(SSFGObjSetObject(gobj));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_OBJECT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    SSF_ASSERT_TEST(SSFGObjInsertChild(gobj, NULL));
    SSF_ASSERT(SSFGObjSetArray(gobj));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_ARRAY);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    SSF_ASSERT_TEST(SSFGObjInsertChild(gobj, NULL));
    SSF_ASSERT(SSFGObjSetNone(gobj));

    SSF_ASSERT_TEST(SSFGObjRemoveChild(NULL, gobjChild1));
    SSF_ASSERT_TEST(SSFGObjRemoveChild(gobj, gobjChild1));
    SSF_ASSERT(SSFGObjSetObject(gobj));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_OBJECT);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    SSF_ASSERT_TEST(SSFGObjRemoveChild(gobj, NULL));
    SSF_ASSERT(SSFGObjSetArray(gobj));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_ARRAY);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    SSF_ASSERT_TEST(SSFGObjRemoveChild(gobj, NULL));
    SSF_ASSERT(SSFGObjSetNone(gobj));

    SSF_ASSERT(SSFGObjSetObject(gobj));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild1));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild2));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild3) == false);
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild3) == false);
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild2));
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild2) == false);
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild3));
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild1));
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild1) == false);
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild3));
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild3) == false);
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild2));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild1));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild3) == false);

    SSFGObjDeInit(&gobj);
    SSFGObjDeInit(&gobjChild3);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* (Hardening) InsertChild rejects any insert that would push a node past the depth limit */
    {
        SSFGObj_t *chain[SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1];
        SSFGObj_t *deep = NULL;
        SSFGObj_t *root = NULL;
        uint32_t d;

        /* Build the deepest legal chain: one child per level, deepest node at MAX_IN_DEPTH-1 */
        for (d = 0; d < SSF_GOBJ_CONFIG_MAX_IN_DEPTH; d++)
        {
            chain[d] = NULL;
            SSF_ASSERT(SSFGObjInit(&chain[d], 1));
            if (d > 0)
            {
                SSF_ASSERT(SSFGObjSetObject(chain[d - 1]));
                SSF_ASSERT(SSFGObjInsertChild(chain[d - 1], chain[d]));
            }
        }

        /* One more level would land the new node at depth MAX_IN_DEPTH -> must be rejected. */
        SSF_ASSERT(SSFGObjInit(&deep, 0));
        SSF_ASSERT(SSFGObjSetObject(chain[SSF_GOBJ_CONFIG_MAX_IN_DEPTH - 1]));
        SSF_ASSERT(SSFGObjInsertChild(chain[SSF_GOBJ_CONFIG_MAX_IN_DEPTH - 1], deep) == false);

        /* The whole chain under a fresh root would reach depth MAX_IN_DEPTH -> rejected */
        SSF_ASSERT(SSFGObjInit(&root, 1));
        SSF_ASSERT(SSFGObjSetObject(root));
        SSF_ASSERT(SSFGObjInsertChild(root, chain[0]) == false);

        /* Free the unattached nodes separately; chain[0] frees the chain; memory must balance */
        SSFGObjDeInit(&deep);
        SSFGObjDeInit(&root);
        SSFGObjDeInit(&chain[0]);
        SSF_ASSERT(SSFGObjIsMemoryBalanced());
    }

    _SSFGObjUTRemoveDepth();
    _SSFGObjUTSetFreesChildren();
    _SSFGObjUTInsertCycle();

    /* ---- AUDIT GOBJ-1: a path only matches a tree of its shape ---- */
    /* Keys never match array nodes, indexes never match object nodes, scalars match nothing */
    {
        SSFGObj_t *root = NULL;
        SSFGObj_t *node;
        SSFGObj_t *leaf;
        SSFGObj_t *foundParent;
        SSFGObj_t *found;
        static const char keyA[8] = "a";
        char key[4];
        char sv[4];
        size_t i0 = 0u;
        uint32_t k;
        int64_t iv = 0;

        memcpy(key, "hex", sizeof(key));

        /* {"a":[1,2]} a.hex: a key at an array is not found and is not read as an index */
        SSF_ASSERT(SSFGObjInit(&root, 2));
        SSF_ASSERT(SSFGObjSetObject(root));
        node = _SSFGObjUTChild(root, "a", 2);
        SSF_ASSERT(SSFGObjSetArray(node));
        for (k = 0u; k < 2u; k++)
        {
            leaf = _SSFGObjUTChild(node, NULL, 0);
            SSF_ASSERT(SSFGObjSetInt(leaf, (int64_t)k + 1));
        }
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_GPATH_SET_KEY(path[1], key);
        foundParent = NULL; found = NULL;
        SSF_ASSERT(SSFGObjFindPath(root, path, &foundParent, &found) == false);
        SSFGObjDeInit(&root);

        /* {"cfg":[1000..1099]} cfg.a: a key whose bytes read as index 97 selects nothing */
        SSF_ASSERT(SSFGObjInit(&root, 1));
        SSF_ASSERT(SSFGObjSetObject(root));
        node = _SSFGObjUTChild(root, "cfg", 100);
        SSF_ASSERT(SSFGObjSetArray(node));
        for (k = 0u; k < 100u; k++)
        {
            leaf = _SSFGObjUTChild(node, NULL, 0);
            SSF_ASSERT(SSFGObjSetInt(leaf, 1000 + (int64_t)k));
        }
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "cfg");
        SSF_GPATH_SET_KEY(path[1], keyA);
        foundParent = NULL; found = NULL;
        SSF_ASSERT(SSFGObjFindPath(root, path, &foundParent, &found) == false);
        SSFGObjDeInit(&root);

        /* {"a":{"":1}} a[0]: an index at an object is not compared as a label */
        SSF_ASSERT(SSFGObjInit(&root, 1));
        SSF_ASSERT(SSFGObjSetObject(root));
        node = _SSFGObjUTChild(root, "a", 1);
        SSF_ASSERT(SSFGObjSetObject(node));
        leaf = _SSFGObjUTChild(node, "", 0);
        SSF_ASSERT(SSFGObjSetInt(leaf, 1));
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_GPATH_SET_INDEX(path[1], &i0);
        foundParent = NULL; found = NULL;
        SSF_ASSERT(SSFGObjFindPath(root, path, &foundParent, &found) == false);
        SSFGObjDeInit(&root);

        /* {"a":"s"}: a is found; a path past the scalar is not, whatever its next entry */
        SSF_ASSERT(SSFGObjInit(&root, 1));
        SSF_ASSERT(SSFGObjSetObject(root));
        leaf = _SSFGObjUTChild(root, "a", 0);
        SSF_ASSERT(SSFGObjSetString(leaf, "s"));
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a");
        foundParent = NULL; found = NULL;
        SSF_ASSERT(SSFGObjFindPath(root, path, &foundParent, &found) == true);
        SSF_ASSERT((found == leaf) && (foundParent == root));
        SSF_ASSERT(SSFGObjGetString(found, sv, sizeof(sv)) && (strcmp(sv, "s") == 0));
        SSF_GPATH_SET_KEY(path[1], "a");
        foundParent = NULL; found = NULL;
        SSF_ASSERT(SSFGObjFindPath(root, path, &foundParent, &found) == false);
        SSF_GPATH_SET_KEY(path[1], "b");
        foundParent = NULL; found = NULL;
        SSF_ASSERT(SSFGObjFindPath(root, path, &foundParent, &found) == false);
        SSFGObjDeInit(&root);

        /* Duplicate labels: the first occurrence is found */
        SSF_ASSERT(SSFGObjInit(&root, 2));
        SSF_ASSERT(SSFGObjSetObject(root));
        leaf = _SSFGObjUTChild(root, "a", 0);
        SSF_ASSERT(SSFGObjSetInt(leaf, 1));
        leaf = _SSFGObjUTChild(root, "a", 0);
        SSF_ASSERT(SSFGObjSetInt(leaf, 2));
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a");
        foundParent = NULL; found = NULL;
        SSF_ASSERT(SSFGObjFindPath(root, path, &foundParent, &found) == true);
        SSF_ASSERT(SSFGObjGetInt(found, &iv) && (iv == 1));

        /* Typed entries: a key needs a name, an index a variable, and the kind must be known */
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], NULL);
        foundParent = NULL; found = NULL;
        SSF_ASSERT_TEST(SSFGObjFindPath(root, path, &foundParent, &found));
        SSF_GPATH_SET_INDEX(path[0], NULL);
        foundParent = NULL; found = NULL;
        SSF_ASSERT_TEST(SSFGObjFindPath(root, path, &foundParent, &found));
        path[0].kind = SSF_GPATH_MAX;
        foundParent = NULL; found = NULL;
        SSF_ASSERT_TEST(SSFGObjFindPath(root, path, &foundParent, &found));
        SSFGObjDeInit(&root);
        SSF_ASSERT(SSFGObjIsMemoryBalanced());
        memset(path, 0, sizeof(path));
    }

    /* Test SSFGObjFindPath() */
    SSF_ASSERT(SSFGObjInit(&gobj, 3));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobj) == 0);
    gobjChild1 = NULL;
    SSF_ASSERT(SSFGObjInit(&gobjChild1, 3));
    SSF_ASSERT(SSFGObjGetType(gobjChild1) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobjChild1) == 0);
    gobjChild2 = NULL;
    SSF_ASSERT(SSFGObjInit(&gobjChild2, 3));
    SSF_ASSERT(SSFGObjGetType(gobjChild2) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobjChild2) == 0);
    gobjChild3 = NULL;
    SSF_ASSERT(SSFGObjInit(&gobjChild3, 3));
    SSF_ASSERT(SSFGObjGetType(gobjChild3) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetSize(gobjChild3) == 0);

    memset(path, 0, sizeof(path));
    SSF_ASSERT_TEST(SSFGObjFindPath(NULL, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT_TEST(SSFGObjFindPath(gobj, NULL, &gobjParentOut, &gobjChildOut));
    SSF_GPATH_SET_KEY(path[SSF_GOBJ_CONFIG_MAX_IN_DEPTH], "x");
    SSF_ASSERT_TEST(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_GPATH_SET_END(path[SSF_GOBJ_CONFIG_MAX_IN_DEPTH]);
    SSF_ASSERT_TEST(SSFGObjFindPath(gobj, path, NULL, &gobjChildOut));
    gobjParentOut = (void *)1;
    SSF_ASSERT_TEST(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    gobjParentOut = NULL;
    SSF_ASSERT_TEST(SSFGObjFindPath(gobj, path, &gobjParentOut, NULL));
    gobjChildOut = (void *)1;
    SSF_ASSERT_TEST(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    gobjChildOut = NULL;

    /* {c1, c2, c3} */
    SSF_ASSERT(SSFGObjSetObject(gobj));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild1));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild2));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild3));
    SSF_ASSERT(SSFGObjSetLabel(gobjChild1, "child1"));
    SSF_ASSERT(SSFGObjSetLabel(gobjChild2, "child2"));
    SSF_ASSERT(SSFGObjSetLabel(gobjChild3, "child3"));
    SSF_ASSERT(SSFGObjSetInt(gobjChild1, 1));
    SSF_ASSERT(SSFGObjSetInt(gobjChild2, 2));
    SSF_ASSERT(SSFGObjSetInt(gobjChild3, 3));

    SSF_GPATH_SET_KEY(path[0], "child1");
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobj);
    SSF_ASSERT(gobjChildOut == gobjChild1);

    SSF_GPATH_SET_KEY(path[0], "child2");
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobj);
    SSF_ASSERT(gobjChildOut == gobjChild2);

    SSF_GPATH_SET_KEY(path[0], "child3");
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobj);
    SSF_ASSERT(gobjChildOut == gobjChild3);

    SSF_GPATH_SET_KEY(path[0], "child4");
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSF_ASSERT(gobjParentOut == NULL);
    SSF_ASSERT(gobjChildOut == NULL);

    /* [c1, c2, c3] */
    SSF_ASSERT(SSFGObjSetArray(gobj));

    SSF_GPATH_SET_INDEX(path[0], &aidx1);
    aidx1 = 0;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobj);
    SSF_ASSERT(gobjChildOut == gobjChild1);

    aidx1 = 1;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobj);
    SSF_ASSERT(gobjChildOut == gobjChild2);

    aidx1 = 2;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobj);
    SSF_ASSERT(gobjChildOut == gobjChild3);

    aidx1 = 3;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSF_ASSERT(gobjParentOut == NULL);
    SSF_ASSERT(gobjChildOut == NULL);

    /* {c1:{c2:[c3]}} */
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild2));
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild3));
    SSF_ASSERT(SSFGObjSetObject(gobj));
    SSF_ASSERT(SSFGObjSetObject(gobjChild1));
    SSF_ASSERT(SSFGObjInsertChild(gobjChild1, gobjChild2));
    SSF_ASSERT(SSFGObjSetArray(gobjChild2));
    SSF_ASSERT(SSFGObjInsertChild(gobjChild2, gobjChild3));

    SSF_GPATH_SET_KEY(path[0], "child1");
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobj);
    SSF_ASSERT(gobjChildOut == gobjChild1);

    SSF_GPATH_SET_KEY(path[1], "child2");
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobjChild1);
    SSF_ASSERT(gobjChildOut == gobjChild2);

    SSF_GPATH_SET_INDEX(path[2], &aidx1);
    aidx1 = 0;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobjChild2);
    SSF_ASSERT(gobjChildOut == gobjChild3);

    aidx1 = 1;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSF_ASSERT(gobjParentOut == NULL);
    SSF_ASSERT(gobjChildOut == NULL);

    SSF_GPATH_SET_KEY(path[0], "child2");
    aidx1 = 0;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSF_ASSERT(gobjParentOut == NULL);
    SSF_ASSERT(gobjChildOut == NULL);

    SSF_GPATH_SET_KEY(path[0], "child1");
    SSF_GPATH_SET_KEY(path[1], "child3");
    aidx1 = 0;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSF_ASSERT(gobjParentOut == NULL);
    SSF_ASSERT(gobjChildOut == NULL);

    /* {c1:[c2:[c3]]} */
    SSF_ASSERT(SSFGObjSetArray(gobjChild1));
    SSF_GPATH_SET_KEY(path[0], "child1");
    SSF_GPATH_SET_INDEX(path[1], &aidx1);
    SSF_GPATH_SET_INDEX(path[2], &aidx2);
    aidx1 = 0;
    aidx2 = 0;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobjChild2);
    SSF_ASSERT(gobjChildOut == gobjChild3);

    aidx2 = 1;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSF_ASSERT(gobjParentOut == NULL);
    SSF_ASSERT(gobjChildOut == NULL);

    SSF_GPATH_SET_END(path[2]);
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobjChild1);
    SSF_ASSERT(gobjChildOut == gobjChild2);

    aidx1 = 1;
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSF_ASSERT(gobjParentOut == NULL);
    SSF_ASSERT(gobjChildOut == NULL);

    SSF_GPATH_SET_END(path[1]);
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut));
    SSF_ASSERT(gobjParentOut == gobj);
    SSF_ASSERT(gobjChildOut == gobjChild1);

    SSF_GPATH_SET_KEY(path[0], "child2");
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSF_ASSERT(gobjParentOut == NULL);
    SSF_ASSERT(gobjChildOut == NULL);

    /* Test SSFGObjIterate() {c1:[c2:{c3}]} */
    SSFGObjSetObject(gobjChild2);
    SSFGObjSetLabel(gobjChild2, NULL);

    SSF_ASSERT_TEST(SSFGObjIterate(NULL, iterateCallback));
    SSF_ASSERT_TEST(SSFGObjIterate(gobj, NULL));
    SSF_ASSERT(SSFGObjIterate(gobj, iterateCallback));
    SSF_ASSERT(_ssfgobj_utPathIndex == SSFGOBJ_UT_NUM_OBJS);

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjGetBin with insufficient output buffer */
    SSF_ASSERT(SSFGObjInit(&gobj, 0));
    memset(bin, 0xAA, sizeof(bin));
    SSF_ASSERT(SSFGObjSetBin(gobj, bin, 10));
    SSF_ASSERT(SSFGObjGetBin(gobj, binOut, 10, &binLen) == true);
    SSF_ASSERT(binLen == 10);
    SSF_ASSERT(SSFGObjGetBin(gobj, binOut, 9, &binLen) == false);
    SSF_ASSERT(SSFGObjGetBin(gobj, binOut, 0, &binLen) == false);
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test cross-type get failures */
    SSF_ASSERT(SSFGObjInit(&gobj, 0));
    SSF_ASSERT(SSFGObjSetString(gobj, "hello"));
    SSF_ASSERT(SSFGObjGetInt(gobj, &i64) == false);
    SSF_ASSERT(SSFGObjGetUInt(gobj, &u64) == false);
    SSF_ASSERT(SSFGObjGetFloat(gobj, &f64) == false);
    SSF_ASSERT(SSFGObjGetBool(gobj, &b) == false);
    SSF_ASSERT(SSFGObjGetBin(gobj, binOut, sizeof(binOut), &binLen) == false);
    SSF_ASSERT(SSFGObjSetInt(gobj, 42));
    SSF_ASSERT(SSFGObjGetString(gobj, cStr, sizeof(cStr)) == false);
    SSF_ASSERT(SSFGObjGetUInt(gobj, &u64) == false);
    SSF_ASSERT(SSFGObjGetFloat(gobj, &f64) == false);
    SSF_ASSERT(SSFGObjGetBool(gobj, &b) == false);
    SSF_ASSERT(SSFGObjSetBool(gobj, true));
    SSF_ASSERT(SSFGObjGetString(gobj, cStr, sizeof(cStr)) == false);
    SSF_ASSERT(SSFGObjGetInt(gobj, &i64) == false);
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test overwriting a value with a different type */
    SSF_ASSERT(SSFGObjInit(&gobj, 0));
    SSF_ASSERT(SSFGObjSetString(gobj, "test"));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_STR);
    SSF_ASSERT(SSFGObjSetInt(gobj, 99));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_INT);
    i64 = 0;
    SSF_ASSERT(SSFGObjGetInt(gobj, &i64));
    SSF_ASSERT(i64 == 99);
    SSF_ASSERT(SSFGObjGetString(gobj, cStr, sizeof(cStr)) == false);
    SSF_ASSERT(SSFGObjSetFloat(gobj, 3.14));
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_FLOAT);
    SSF_ASSERT(SSFGObjGetInt(gobj, &i64) == false);
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjSetLabel overwriting an existing label */
    SSF_ASSERT(SSFGObjInit(&gobj, 0));
    SSF_ASSERT(SSFGObjSetLabel(gobj, "first"));
    SSF_ASSERT(SSFGObjGetLabel(gobj, cStr, sizeof(cStr)));
    SSF_ASSERT(memcmp(cStr, "first", 6) == 0);
    SSF_ASSERT(SSFGObjSetLabel(gobj, "second"));
    SSF_ASSERT(SSFGObjGetLabel(gobj, cStr, sizeof(cStr)));
    SSF_ASSERT(memcmp(cStr, "second", 7) == 0);
    SSF_ASSERT(SSFGObjSetLabel(gobj, "x"));
    SSF_ASSERT(SSFGObjGetLabel(gobj, cStr, sizeof(cStr)));
    SSF_ASSERT(memcmp(cStr, "x", 2) == 0);
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjInsertChild on object/array with maxChildren=0 */
    SSF_ASSERT(SSFGObjInit(&gobj, 0));
    gobjChild1 = NULL;
    SSF_ASSERT(SSFGObjInit(&gobjChild1, 0));
    SSF_ASSERT(SSFGObjSetObject(gobj));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild1) == false);
    SSF_ASSERT(SSFGObjSetArray(gobj));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild1) == false);
    SSFGObjDeInit(&gobjChild1);
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjFindPath on non-object/array root */
    SSF_ASSERT(SSFGObjInit(&gobj, 0));
    SSF_ASSERT(SSFGObjSetInt(gobj, 42));
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "key");
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSF_ASSERT(SSFGObjSetString(gobj, "hello"));
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSF_ASSERT(SSFGObjSetNull(gobj));
    gobjParentOut = NULL;
    gobjChildOut = NULL;
    SSF_ASSERT(SSFGObjFindPath(gobj, path, &gobjParentOut, &gobjChildOut) == false);
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjRemoveChild on completely empty object/array */
    SSF_ASSERT(SSFGObjInit(&gobj, 2));
    gobjChild1 = NULL;
    SSF_ASSERT(SSFGObjInit(&gobjChild1, 0));
    SSF_ASSERT(SSFGObjSetObject(gobj));
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild1) == false);
    SSF_ASSERT(SSFGObjSetArray(gobj));
    SSF_ASSERT(SSFGObjRemoveChild(gobj, gobjChild1) == false);
    SSFGObjDeInit(&gobjChild1);
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Test SSFGObjGetObjectLen() and SSFGObjGetArrayLen() */
    SSF_ASSERT(SSFGObjInit(&gobj, 2));
    SSF_ASSERT_TEST(SSFGObjGetObjectLen(NULL, &numChildren));
    SSF_ASSERT_TEST(SSFGObjGetObjectLen(gobj, NULL));
    SSF_ASSERT_TEST(SSFGObjGetArrayLen(NULL, &numChildren));
    SSF_ASSERT_TEST(SSFGObjGetArrayLen(gobj, NULL));

    /* Wrong type: NONE returns false for both */
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetType(gobj) == SSF_OBJ_TYPE_NONE);
    SSF_ASSERT(SSFGObjGetObjectLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);
    SSF_ASSERT(SSFGObjGetArrayLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);

    /* Wrong type: STR returns false for both */
    SSF_ASSERT(SSFGObjSetString(gobj, "hello"));
    SSF_ASSERT(SSFGObjGetObjectLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);
    SSF_ASSERT(SSFGObjGetArrayLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);

    /* Wrong type: INT returns false for both */
    SSF_ASSERT(SSFGObjSetInt(gobj, 42));
    SSF_ASSERT(SSFGObjGetObjectLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);
    SSF_ASSERT(SSFGObjGetArrayLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);

    /* Cross-type rejection: GetObjectLen on an ARRAY returns false */
    SSF_ASSERT(SSFGObjSetArray(gobj));
    SSF_ASSERT(SSFGObjGetObjectLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetArrayLen(gobj, &numChildren));
    SSF_ASSERT(numChildren == 0);

    /* Cross-type rejection: GetArrayLen on an OBJECT returns false */
    SSF_ASSERT(SSFGObjSetObject(gobj));
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetArrayLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);
    SSF_ASSERT(SSFGObjGetObjectLen(gobj, &numChildren));
    SSF_ASSERT(numChildren == 0);

    /* Populated OBJECT with 2 children */
    gobjChild1 = NULL;
    SSF_ASSERT(SSFGObjInit(&gobjChild1, 0));
    SSF_ASSERT(SSFGObjSetLabel(gobjChild1, "a"));
    SSF_ASSERT(SSFGObjSetInt(gobjChild1, 1));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild1));
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetObjectLen(gobj, &numChildren));
    SSF_ASSERT(numChildren == 1);

    gobjChild2 = NULL;
    SSF_ASSERT(SSFGObjInit(&gobjChild2, 0));
    SSF_ASSERT(SSFGObjSetLabel(gobjChild2, "b"));
    SSF_ASSERT(SSFGObjSetInt(gobjChild2, 2));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild2));
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetObjectLen(gobj, &numChildren));
    SSF_ASSERT(numChildren == 2);

    /* GetArrayLen on populated OBJECT still rejected */
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetArrayLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Populated ARRAY with 2 children */
    SSF_ASSERT(SSFGObjInit(&gobj, 2));
    SSF_ASSERT(SSFGObjSetArray(gobj));
    gobjChild1 = NULL;
    SSF_ASSERT(SSFGObjInit(&gobjChild1, 0));
    SSF_ASSERT(SSFGObjSetInt(gobjChild1, 10));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild1));
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetArrayLen(gobj, &numChildren));
    SSF_ASSERT(numChildren == 1);

    gobjChild2 = NULL;
    SSF_ASSERT(SSFGObjInit(&gobjChild2, 0));
    SSF_ASSERT(SSFGObjSetInt(gobjChild2, 20));
    SSF_ASSERT(SSFGObjInsertChild(gobj, gobjChild2));
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetArrayLen(gobj, &numChildren));
    SSF_ASSERT(numChildren == 2);

    /* GetObjectLen on populated ARRAY still rejected */
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetObjectLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);

    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Zero-capacity OBJECT: must return 0 without asserting */
    SSF_ASSERT(SSFGObjInit(&gobj, 0));
    SSF_ASSERT(SSFGObjSetObject(gobj));
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetObjectLen(gobj, &numChildren));
    SSF_ASSERT(numChildren == 0);
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetArrayLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());

    /* Zero-capacity ARRAY: must return 0 without asserting */
    SSF_ASSERT(SSFGObjInit(&gobj, 0));
    SSF_ASSERT(SSFGObjSetArray(gobj));
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetArrayLen(gobj, &numChildren));
    SSF_ASSERT(numChildren == 0);
    numChildren = 999;
    SSF_ASSERT(SSFGObjGetObjectLen(gobj, &numChildren) == false);
    SSF_ASSERT(numChildren == 999);
    SSFGObjDeInit(&gobj);
    SSF_ASSERT(SSFGObjIsMemoryBalanced());
}
#endif /* SSF_CONFIG_GOBJ_UNIT_TEST */
