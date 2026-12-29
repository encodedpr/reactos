/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Default gateway changes during DHCP renewal
 * COPYRIGHT:   Copyright 2026 Samuel Serapion
 */

#include <apitest.h>
#include <winsock2.h>
#include <iphlpapi.h>

/* Use an isolated DHCP server that renews the same address every five seconds.
 * Cycle lease durations 600..603 with option 3 set to A, B, omitted, then A.
 * The duration identifies the ACK independently of the route under test. */
static DWORD
FindLease(const char *Address, ULONG Duration, char *Name)
{
    PIP_ADAPTER_INFO Adapters, Adapter;
    ULONG Size = 0, Index = 0;

    if (GetAdaptersInfo(NULL, &Size) != ERROR_BUFFER_OVERFLOW)
        return 0;
    Adapters = HeapAlloc(GetProcessHeap(), 0, Size);
    if (!Adapters)
        return 0;

    if (GetAdaptersInfo(Adapters, &Size) == NO_ERROR)
    {
        for (Adapter = Adapters; Adapter; Adapter = Adapter->Next)
        {
            if (Adapter->DhcpEnabled &&
                !strcmp(Adapter->IpAddressList.IpAddress.String, Address) &&
                Adapter->LeaseExpires - Adapter->LeaseObtained == Duration)
            {
                Index = Adapter->Index;
                strcpy(Name, Adapter->AdapterName);
                break;
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, Adapters);
    return Index;
}

static void
CheckGateway(DWORD Index, const char *Name, const char *Gateway)
{
    MIB_IPFORWARDTABLE *Routes;
    DWORD Size = 0, Error, Count = 0, i;
    char Path[MAX_ADAPTER_NAME_LENGTH + 80], Value[64] = {0};
    HKEY Key;

    Error = GetIpForwardTable(NULL, &Size, FALSE);
    ok(Error == ERROR_INSUFFICIENT_BUFFER, "GetIpForwardTable size returned %lu\n", Error);
    if (Error != ERROR_INSUFFICIENT_BUFFER)
        return;
    Routes = HeapAlloc(GetProcessHeap(), 0, Size);
    ok(Routes != NULL, "Could not allocate route table\n");
    if (!Routes)
        return;
    Error = GetIpForwardTable(Routes, &Size, FALSE);
    ok(!Error, "GetIpForwardTable returned %lu\n", Error);
    if (!Error)
    {
        for (i = 0; i < Routes->dwNumEntries; i++)
        {
            MIB_IPFORWARDROW *Row = &Routes->table[i];
            if (Row->dwForwardIfIndex != Index || Row->dwForwardDest || Row->dwForwardMask)
                continue;
            Count++;
            if (Gateway)
                ok(Row->dwForwardNextHop == inet_addr(Gateway),
                   "Unexpected next hop %08lx, expected %s\n", Row->dwForwardNextHop, Gateway);
        }
        ok(Count == (Gateway != NULL), "Found %lu default routes for %s\n", Count, Name);
    }
    HeapFree(GetProcessHeap(), 0, Routes);

    strcpy(Path, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\");
    strcat(Path, Name);
    Error = RegOpenKeyExA(HKEY_LOCAL_MACHINE, Path, 0, KEY_QUERY_VALUE, &Key);
    ok(!Error, "Opening %s returned %lu\n", Name, Error);
    if (Error)
        return;
    Size = sizeof(Value) - 1;
    Error = RegQueryValueExA(Key, "DhcpDefaultGateway", NULL, NULL, (BYTE *)Value, &Size);
    RegCloseKey(Key);
    if (Gateway)
        ok(!Error && !strcmp(Gateway, Value), "DhcpDefaultGateway '%s', error %lu\n", Value, Error);
    else
        ok(Error == ERROR_FILE_NOT_FOUND || (!Error && !*Value),
           "DhcpDefaultGateway still set to '%s', error %lu\n", Value, Error);
}

START_TEST(GetIpForwardTable_Dhcp)
{
    char **Argv, Name[MAX_ADAPTER_NAME_LENGTH + 4];
    const char *Gateways[4];
    DWORD Start, Index, Step = 0;

    if (winetest_get_mainargs(&Argv) != 5)
    {
        skip("DHCP fixture required: GetIpForwardTable_Dhcp <address> <gateway A> <gateway B>\n");
        return;
    }
    Gateways[0] = Gateways[3] = Argv[3];
    Gateways[1] = Argv[4];
    Gateways[2] = NULL;
    Start = GetTickCount();
    while (Step < ARRAYSIZE(Gateways) && GetTickCount() - Start < 45000)
    {
        Index = FindLease(Argv[2], 600 + Step, Name);
        Sleep(250);
        /* The lease timestamps may be published before the route changes. */
        if (Index && Index == FindLease(Argv[2], 600 + Step, Name))
        {
            trace("Lease %lu, expected gateway %s\n", 600 + Step,
                  Gateways[Step] ? Gateways[Step] : "none");
            CheckGateway(Index, Name, Gateways[Step]);
            Step++;
        }
    }
    ok(Step == ARRAYSIZE(Gateways), "Timed out waiting for lease %lu\n", 600 + Step);
}
