/*
 * PROJECT:     ReactOS DHCP Server
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Private DHCPv4 scope and lease state
 * COPYRIGHT:   See COPYING in the top level directory
 */

#pragma once

#define LEASE_FREE     0
#define LEASE_OFFERED  1
#define LEASE_ACTIVE   2
#define LEASE_DECLINED 3

/* IPv4 fields use network byte order. Expires uses UTC seconds. */
typedef struct
{
    ULONG Server, Mask, First, Last, Router, Dns, Seconds;
    CHAR Domain[254];
} DHCP_SCOPE;

typedef struct
{
    ULONG Address;
    ULONGLONG Expires;
    BYTE State, KeyLen, Key[256];
    CHAR Name[64];
    BYTE ReservedMac[6];
} DHCP_LEASE;

BOOL DhcpValidScope(const DHCP_SCOPE *Scope);
/* Routing destination. Unconfigured clients still need a limited broadcast on the wire. */
ULONG DhcpReplyAddress(const DHCP_SCOPE *Scope, ULONG Client, BOOL Broadcast);

/* Distinct request and reply buffers. Persist changes before sending any reply. */
INT DhcpReply(const DHCP_SCOPE *Scope, DHCP_LEASE *Leases, ULONG Count, ULONGLONG Now,
              const BYTE *Request, INT Length, BYTE *Reply, INT Capacity, BOOL *Changed);
