/*
 * PROJECT:     ReactOS DNS Server
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Private LAN DNS listener
 * COPYRIGHT:   See COPYING in the top level directory
 */

#pragma once
#include <winsock2.h>

VOID LanReady(VOID);
BOOL DnsClientAllowed(ULONG ClientAddress);
BOOL DnsLookup(const CHAR *Name, USHORT Type, ULONG *Address, CHAR *PtrName, ULONG *Ttl);
DWORD DnsRun(HANDLE Stop, const SOCKADDR_IN *Listen, const SOCKADDR_IN *Upstream);
