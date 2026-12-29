/*
 * PROJECT:     ReactOS DNS Server
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Private DNS message interface
 * COPYRIGHT:   See COPYING in the top level directory
 */

#pragma once

#include <winsock2.h>

typedef struct _DNS_QUESTION
{
    CHAR Name[256];
    USHORT Type, Class, UdpSize;
    INT End;
} DNS_QUESTION;

INT DnsQuestion(const BYTE *Data, INT Size, DNS_QUESTION *Question);
BOOL DnsResponse(const BYTE *Data, INT Size, const BYTE *Query, INT QuerySize);
INT DnsAnswer(const BYTE *Query, INT QuerySize, BYTE *Reply, INT Capacity,
              INT Rcode, ULONG Address, const CHAR *PtrName, ULONG Ttl);
