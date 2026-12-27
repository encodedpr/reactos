/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Local controls for IPv4 DNS resolution (CORE-14028)
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include <winsock2.h>
#include <windns.h>
#include <stdio.h>
#include <apitest.h>

START_TEST(DnsQueryLocal)
{
    PDNS_RECORD Records = NULL;
    DNS_STATUS Status;
    CHAR Name[64];

    /* An IPv4 literal should resolve without a configured server or a cache entry. */
    Status = DnsQuery_A("192.0.2.30", DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, NULL,
                        &Records, NULL);
    ok(Status == ERROR_SUCCESS, "IPv4 literal query returned %lu\n", Status);
    ok(Records != NULL, "Missing IPv4 literal record\n");
    if (Records)
    {
        ok(Records->wType == DNS_TYPE_A, "Unexpected type %u\n", Records->wType);
        ok(Records->wDataLength == sizeof(DNS_A_DATA), "Length %u\n", Records->wDataLength);
        ok(Records->Data.A.IpAddress == inet_addr("192.0.2.30"),
           "Wrong IPv4 address %#lx\n", Records->Data.A.IpAddress);
        ok(!Records->pNext, "Unexpected additional records\n");
        DnsRecordListFree(Records, DnsFreeRecordList);
    }

    /* Exercise the resolver cache without relying on any particular upstream server. */
    sprintf(Name, "core-14028-%lu-%lu.test.", GetCurrentProcessId(), GetTickCount());
    Records = NULL;
    Status = DnsQuery_A(Name, DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, NULL, &Records, NULL);
    ok(Status == DNS_INFO_NO_RECORDS || Status == DNS_ERROR_RCODE_NAME_ERROR,
       "Cache-only query returned %lu\n", Status);
    ok(!Records, "Unexpected answer for %s\n", Name);
    if (Records)
        DnsRecordListFree(Records, DnsFreeRecordList);
}
