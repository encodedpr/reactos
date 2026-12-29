/*
 * iphlpapi dll implementation -- Setting and storing route information
 *
 * These are stubs for functions that set routing information on the target
 * operating system.  They are grouped here because their implementation will
 * vary widely by operating system.
 *
 * Copyright (C) 2004 Art Yerkes
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

#include <config.h>
#include "iphlpapi_private.h"

#define IP_FORWARD_ADD 3
#define IP_FORWARD_DEL 2

WINE_DEFAULT_DEBUG_CHANNEL(iphlpapi);

/* An interface index is not an ordinal in the TDI entity list. */
static
NTSTATUS
GetRouteEntity(
    _In_ HANDLE TcpFile,
    _In_ DWORD Index,
    _Out_ TDIEntityID *Entity)
{
    TDIEntityID *Entities;
    DWORD Count, i;
    NTSTATUS Status;

    Status = tdiGetEntityIDSet(TcpFile, &Entities, &Count);
    if (!NT_SUCCESS(Status))
        return Status;

    for (i = 0; i < Count; ++i)
    {
        IPAddrEntry *Addresses;
        DWORD AddressCount, j;

        if (Entities[i].tei_entity != CL_NL_ENTITY)
            continue;

        Status = tdiGetIpAddrsForIpEntity(TcpFile, &Entities[i], &Addresses, &AddressCount);
        if (!NT_SUCCESS(Status))
            break;

        for (j = 0; j < AddressCount; ++j)
        {
            if (Addresses[j].iae_index == Index)
                break;
        }
        tdiFreeThingSet(Addresses);

        if (j < AddressCount)
        {
            *Entity = Entities[i];
            tdiFreeThingSet(Entities);
            return STATUS_SUCCESS;
        }
    }

    tdiFreeThingSet(Entities);
    return NT_SUCCESS(Status) ? STATUS_INVALID_PARAMETER : Status;
}

static
DWORD
ChangeIpForwardEntry(
    _In_ PMIB_IPFORWARDROW Route,
    _In_ DWORD Type)
{
    TCP_REQUEST_SET_INFORMATION_EX_ROUTE_ENTRY Request = TCP_REQUEST_SET_INFORMATION_INIT;
    IPRouteEntry *Entry = (IPRouteEntry *)Request.Req.Buffer;
    TDIEntityID Entity;
    HANDLE TcpFile;
    NTSTATUS Status;
    DWORD BytesReturned, Error = NO_ERROR;

    Status = openTcpFile(&TcpFile, FILE_READ_DATA | FILE_WRITE_DATA);
    if (!NT_SUCCESS(Status))
        return RtlNtStatusToDosError(Status);

    Status = GetRouteEntity(TcpFile, Route->dwForwardIfIndex, &Entity);
    if (!NT_SUCCESS(Status))
    {
        closeTcpFile(TcpFile);
        return RtlNtStatusToDosError(Status);
    }

    Request.Req.ID.toi_class = INFO_CLASS_PROTOCOL;
    Request.Req.ID.toi_type = INFO_TYPE_PROVIDER;
    Request.Req.ID.toi_id = IP_MIB_ARPTABLE_ENTRY_ID;
    Request.Req.ID.toi_entity = Entity;
    Request.Req.BufferSize = sizeof(*Entry);

    Entry->ire_dest = Route->dwForwardDest;
    Entry->ire_mask = Route->dwForwardMask;
    Entry->ire_gw = Route->dwForwardNextHop;
    Entry->ire_index = Route->dwForwardIfIndex;
    Entry->ire_type = Type;
    Entry->ire_proto = Route->dwForwardProto;
    Entry->ire_age = Route->dwForwardAge;
    Entry->ire_metric1 = Route->dwForwardMetric1;
    Entry->ire_metric2 = Type == IP_FORWARD_ADD ? Route->dwForwardMetric2 : INADDR_NONE;
    Entry->ire_metric3 = Type == IP_FORWARD_ADD ? Route->dwForwardMetric3 : INADDR_NONE;
    Entry->ire_metric4 = Type == IP_FORWARD_ADD ? Route->dwForwardMetric4 : INADDR_NONE;
    Entry->ire_metric5 = Type == IP_FORWARD_ADD ? Route->dwForwardMetric5 : INADDR_NONE;

    if (!DeviceIoControl(TcpFile, IOCTL_TCP_SET_INFORMATION_EX,
                         &Request, sizeof(Request), NULL, 0, &BytesReturned, NULL))
    {
        Error = GetLastError();
    }

    closeTcpFile(TcpFile);
    return Error;
}

DWORD
createIpForwardEntry(PMIB_IPFORWARDROW pRoute)
{
    return ChangeIpForwardEntry(pRoute, IP_FORWARD_ADD);
}

DWORD setIpForwardEntry( PMIB_IPFORWARDROW pRoute ) {
    FIXME(":stub\n");
    return (DWORD) 0;
}

DWORD
deleteIpForwardEntry(PMIB_IPFORWARDROW pRoute)
{
    return ChangeIpForwardEntry(pRoute, IP_FORWARD_DEL);
}
