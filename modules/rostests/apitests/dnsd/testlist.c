/*
 * PROJECT:     ReactOS API tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Native DNS server test list
 * COPYRIGHT:   See COPYING in the top level directory
 */

#define STANDALONE
#include <apitest.h>

extern void func_Forward(void);
extern void func_Wire(void);

const struct test winetest_testlist[] =
{
    { "Forward", func_Forward },
    { "Wire", func_Wire },
    { 0, 0 }
};
