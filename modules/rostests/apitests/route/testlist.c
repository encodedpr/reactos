/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Test list for route.exe
 */

#define STANDALONE
#include <apitest.h>

extern void func_add(void);

const struct test winetest_testlist[] =
{
    { "add", func_add },
    { 0, 0 }
};
