/*
 * PROJECT:     ReactOS Secur32 API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Test list
 * COPYRIGHT:   See project history for authorship
 */

#define STANDALONE
#include <apitest.h>

extern void func_ntlm(void);

const struct test winetest_testlist[] =
{
    { "ntlm", func_ntlm },
    { 0, 0 }
};
