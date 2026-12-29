/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     DHCP client test registration
 * COPYRIGHT:   See COPYING in the top level directory
 */

#define STANDALONE
#include <apitest.h>

extern void func_client(void);

const struct test winetest_testlist[] =
{
    { "client", func_client },
    { 0, 0 }
};
