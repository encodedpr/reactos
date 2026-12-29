/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     DHCP server regression tests
 * COPYRIGHT:   See COPYING in the top level directory
 */

#define STANDALONE
#include <apitest.h>

extern void func_Lease(void);

const struct test winetest_testlist[] =
{
    { "Lease", func_Lease },
    { 0, 0 }
};
