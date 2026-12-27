/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     IPv4 adapter enumeration with DHCP server flags (CORE-13077)
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include <winsock2.h>
#include <iphlpapi.h>
#include <apitest.h>

static BOOL
HasAddress(PIP_ADAPTER_ADDRESSES Adapter, DWORD Address)
{
    PIP_ADAPTER_UNICAST_ADDRESS Unicast;

    for (Unicast = Adapter->FirstUnicastAddress; Unicast; Unicast = Unicast->Next)
    {
        const SOCKADDR_IN *Addr = (const SOCKADDR_IN *)Unicast->Address.lpSockaddr;

        if (Addr && Unicast->Address.iSockaddrLength >= (int)sizeof(*Addr) &&
            Addr->sin_family == AF_INET && Addr->sin_addr.s_addr == Address)
        {
            return TRUE;
        }
    }
    return FALSE;
}

static void
CheckAdapters(PMIB_IPADDRTABLE Table, ULONG Flags)
{
    PIP_ADAPTER_ADDRESSES List, Adapter;
    ULONG Size = 0;
    DWORD Error, i, Count = 0;

    Error = GetAdaptersAddresses(AF_INET, Flags, NULL, NULL, &Size);
    ok(Error == ERROR_BUFFER_OVERFLOW && Size >= sizeof(*List),
       "Flags %#lx: size query returned %lu, size %lu\n", Flags, Error, Size);
    if (Error != ERROR_BUFFER_OVERFLOW || Size < sizeof(*List))
        return;

    List = HeapAlloc(GetProcessHeap(), 0, Size);
    if (!List)
    {
        skip("Unable to allocate adapter list\n");
        return;
    }
    Error = GetAdaptersAddresses(AF_INET, Flags, NULL, List, &Size);
    ok(Error == NO_ERROR, "GetAdaptersAddresses(%#lx) returned %lu\n", Flags, Error);
    if (Error == NO_ERROR)
    {
        /* Neither list has a specified order. Match each configured address by index. */
        for (i = 0; i < Table->dwNumEntries; ++i)
        {
            const MIB_IPADDRROW *Row = &Table->table[i];

            if (Row->dwAddr == INADDR_ANY)
                continue;
            ++Count;
            for (Adapter = List; Adapter; Adapter = Adapter->Next)
            {
                if (Adapter->IfIndex == Row->dwIndex)
                    break;
            }
            ok(Adapter != NULL, "Flags %#lx: missing interface %lu\n", Flags, Row->dwIndex);
            if (!Adapter)
                continue;
            ok(HasAddress(Adapter, Row->dwAddr),
               "Flags %#lx: missing address %#lx on interface %lu\n",
               Flags, Row->dwAddr, Row->dwIndex);
            ok(Adapter->FirstPrefix != NULL, "Flags %#lx: no prefix on interface %lu\n",
               Flags, Row->dwIndex);
            if (Flags & GAA_FLAG_SKIP_MULTICAST)
            {
                ok(!Adapter->FirstMulticastAddress, "Unexpected multicast on interface %lu\n",
                   Row->dwIndex);
            }
        }
        if (!Count)
            skip("No configured IPv4 addresses to compare for flags %#lx\n", Flags);
    }
    HeapFree(GetProcessHeap(), 0, List);
}

START_TEST(GetAdaptersAddresses)
{
    PMIB_IPADDRTABLE Table;
    ULONG Size = 0;
    DWORD Error;

    Error = GetIpAddrTable(NULL, &Size, FALSE);
    ok(Error == ERROR_INSUFFICIENT_BUFFER, "GetIpAddrTable size query returned %lu\n", Error);
    if (Error != ERROR_INSUFFICIENT_BUFFER)
        return;
    Table = HeapAlloc(GetProcessHeap(), 0, Size);
    if (!Table)
    {
        skip("Unable to allocate IPv4 address table\n");
        return;
    }
    Error = GetIpAddrTable(Table, &Size, FALSE);
    ok(Error == NO_ERROR, "GetIpAddrTable returned %lu\n", Error);
    if (Error == NO_ERROR)
    {
        CheckAdapters(Table, GAA_FLAG_INCLUDE_PREFIX);
        CheckAdapters(Table, GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_MULTICAST);
    }
    HeapFree(GetProcessHeap(), 0, Table);
}
