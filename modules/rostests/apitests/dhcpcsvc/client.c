/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     DHCP client ABI and offline parameter validation
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include <windows.h>
#include <dhcpcsdk.h>
#include <apitest.h>

/* DhcpRequestParams passes both option arrays by value. */
C_ASSERT(sizeof(DHCPCAPI_PARAMS_ARRAY) == 2 * sizeof(void *));
C_ASSERT(FIELD_OFFSET(DHCPCAPI_PARAMS_ARRAY, Params) == sizeof(void *));
C_ASSERT(sizeof(DHCPCAPI_PARAMS) == (sizeof(void *) == 4 ? 20 : 32));
C_ASSERT(FIELD_OFFSET(DHCPCAPI_PARAMS, Data) == (sizeof(void *) == 4 ? 12 : 16));
C_ASSERT(sizeof(DHCPCAPI_CLASSID) == 3 * sizeof(void *));

START_TEST(client)
{
    WCHAR Adapter[] = L"{00000000-0000-0000-0000-000000000000}";
    DHCPCAPI_PARAMS Option = {0, OPTION_SUBNET_MASK, FALSE, NULL, 0};
    DHCPCAPI_PARAMS_ARRAY Send = {0, NULL};
    DHCPCAPI_PARAMS_ARRAY Receive = {1, &Option};
    BYTE Buffer[256];
    DWORD Size = sizeof(Buffer), Version = 0, Reserved = 0, Status;

    Status = DhcpCApiInitialize(&Version);
    ok(Status == ERROR_SUCCESS, "DhcpCApiInitialize returned %lu\n", Status);
    if (Status != ERROR_SUCCESS)
        return;

    ok(Version != 0, "Missing DHCP client version\n");

    /* Reject the reserved argument without requesting a lease on a real adapter. */
    Status = DhcpRequestParams(DHCPCAPI_REQUEST_SYNCHRONOUS, &Reserved, Adapter, NULL,
                               Send, Receive, Buffer, &Size, NULL);
    ok(Status == ERROR_INVALID_PARAMETER, "Non-NULL Reserved returned %lu\n", Status);
    DhcpCApiCleanup();

    Version = 0;
    Status = DhcpCApiInitialize(&Version);
    ok(Status == ERROR_SUCCESS && Version, "Reinitialize returned %lu, version %lu\n",
       Status, Version);
    if (Status == ERROR_SUCCESS)
        DhcpCApiCleanup();
}
