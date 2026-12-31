/*
 * PROJECT:     ReactOS MSV1_0 API Tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test list
 * COPYRIGHT:   See the project history for authorship
 */

#define STANDALONE
#include <apitest.h>

extern void func_lifecycle(void);
extern void func_initialize(void);

const struct test winetest_testlist[] =
{
    { "initialize", func_initialize },
    { "lifecycle", func_lifecycle },
    { 0, 0 }
};
