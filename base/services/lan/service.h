/*
 * PROJECT:     ReactOS Router services
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Private LAN service configuration and lease snapshot
 * COPYRIGHT:   See COPYING in the top level directory
 */

#pragma once
#include <winsock2.h>
#include "../dhcpd/lease.h"

#define LAN_KEY "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\RouterLan"
#define LAN_MAX_LEASES 256

typedef struct
{
    ULONG Version, Server, Mask, Count;
    DHCP_LEASE Entries[LAN_MAX_LEASES];
} LAN_TABLE;

typedef struct
{
    ULONG Address, Mask, Index;
    CHAR Adapter[128], Domain[254];
    WCHAR Path[MAX_PATH];
} LAN_CONFIG;

extern LAN_CONFIG Lan;
extern const WCHAR ServiceName[];
DWORD LanRun(HANDLE Stop, HKEY Config);
VOID LanReady(VOID);
BOOL LanBound(VOID);
BOOL LanParseIPv4(PCSTR Text, ULONG *Address);
BOOL LanIPv4(HKEY Key, PCSTR Name, ULONG *Address);
BOOL LanNumber(HKEY Key, PCSTR Name, DWORD *Number);
BOOL LanLabel(PCSTR Name);
ULONGLONG LanTime(VOID);
DWORD LanRead(LAN_TABLE *Table);
DWORD LanSave(const LAN_TABLE *Table);
