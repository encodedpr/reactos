/*
 * PROJECT:     ReactOS DNS Server
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Local lease names and upstream configuration
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include "../lan/service.h"
#include "server.h"
#include <stdio.h>

const WCHAR ServiceName[] = L"DNS";

BOOL
DnsClientAllowed(ULONG Address)
{
    return !((Address ^ Lan.Address) & Lan.Mask) && (Address & ~Lan.Mask) &&
           (Address | Lan.Mask) != INADDR_NONE && LanBound();
}

static BOOL
ReverseAddress(PCSTR Name, ULONG *Address)
{
    UINT Part, Value;
    PCSTR Start = Name;

    *Address = 0;
    for (Part = 0; Part < 4; Part++)
    {
        Value = 0;
        Start = Name;
        while (*Name >= '0' && *Name <= '9')
        {
            Value = Value * 10 + (*Name++ - '0');
            if (Value > 255 || Name - Start > 3)
                return FALSE;
        }
        if (Name == Start || *Name++ != '.')
            return FALSE;
        *Address |= Value << (8 * Part);
    }
    *Address = htonl(*Address);
    return !strcmp(Name, "in-addr.arpa");
}

BOOL
DnsLookup(const CHAR *Name, USHORT Type, ULONG *Address, CHAR *PtrName, ULONG *Ttl)
{
    static LAN_TABLE Table;
    ULONG i, Reverse = 0;
    SIZE_T Length = strlen(Name), Domain = strlen(Lan.Domain);
    BOOL Ptr = ReverseAddress(Name, &Reverse);
    ULONGLONG Now = LanTime();

    if (Ptr)
    {
        if ((Reverse ^ Lan.Address) & Lan.Mask)
            return FALSE;
    }
    else if (Length < Domain || (Length > Domain && Name[Length - Domain - 1] != '.') ||
             _stricmp(Name + Length - Domain, Lan.Domain))
        return FALSE;

    *Address = *Ttl = 0;
    PtrName[0] = 0;
    if (LanRead(&Table) != ERROR_SUCCESS)
        return TRUE;
    for (i = 0; i < Table.Count; i++)
    {
        DHCP_LEASE *Entry = &Table.Entries[i];
        CHAR Host[256];

        if (Entry->State != LEASE_ACTIVE || Entry->Expires <= Now || !Entry->Name[0] ||
            strlen(Entry->Name) + 1 + Domain > 253)
            continue;
        sprintf(Host, "%s.%s", Entry->Name, Lan.Domain);
        if (Ptr ? Entry->Address != Reverse : _stricmp(Name, Host) != 0)
            continue;
        *Ttl = (ULONG)min(Entry->Expires - Now, 60);
        if (!Ptr && Type == 1)
            *Address = Entry->Address;
        else if (Ptr && Type == 12)
            strcpy(PtrName, Host);
        break;
    }
    return TRUE;
}

DWORD
LanRun(HANDLE Stop, HKEY Config)
{
    SOCKADDR_IN Listen = {0}, Upstream = {0};
    DWORD Port;
    ULONG Address;

    if (!LanIPv4(Config, "Upstream", &Address) ||
        !LanNumber(Config, "UpstreamPort", &Port) || !Port || Port > 65535)
        return ERROR_INVALID_DATA;
    Listen.sin_family = Upstream.sin_family = AF_INET;
    Listen.sin_port = htons(53);
    Listen.sin_addr.s_addr = Lan.Address;
    Upstream.sin_port = htons((USHORT)Port);
    Upstream.sin_addr.s_addr = Address;
    return DnsRun(Stop, &Listen, &Upstream);
}
