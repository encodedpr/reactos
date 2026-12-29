/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     DHCPv4 lease ownership and request transitions without a live NIC
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include <winsock2.h>
#include <apitest.h>
#include "lease.h"

static DHCP_SCOPE Scope;
static DHCP_LEASE Pool[2];
static BYTE Request[300], Reply[548];

static VOID
Exchange(BYTE Mac, BYTE Xid, ULONG Now, ULONG Ciaddr, const BYTE *Options,
         INT Size, BYTE Expected, BOOL ExpectChange)
{
    BOOL Changed;
    INT Length;

    ZeroMemory(Request, sizeof(Request));
    Request[0] = Request[1] = 1;
    Request[2] = 6;
    Request[7] = Xid;
    Request[28] = 2;
    Request[33] = Mac;
    memcpy(Request + 12, &Ciaddr, 4);
    memcpy(Request + 236, "\x63\x82\x53\x63", 4);
    memcpy(Request + 240, Options, Size);
    Length = DhcpReply(&Scope, Pool, 2, Now, Request, 240 + Size, Reply, sizeof(Reply), &Changed);
    ok(Changed == ExpectChange, "xid %u changed %d, expected %d\n", Xid, Changed, ExpectChange);
    if (!Expected)
    {
        ok(Length == 0, "xid %u unexpected reply length %d\n", Xid, Length);
        return;
    }

    ok(Length >= 300 && Length <= (INT)sizeof(Reply), "xid %u length %d\n", Xid, Length);
    ok(Reply[0] == 2 && Reply[7] == Xid && Reply[33] == Mac, "xid %u wrong header\n", Xid);
    ok(Reply[240] == 53 && Reply[241] == 1 && Reply[242] == Expected,
       "xid %u reply type %u, expected %u\n", Xid, Reply[242], Expected);
}

START_TEST(Lease)
{
    static const BYTE Discover[] = {53, 1, 1, 12, 3, 'p', 'c', '1', 255};
    static const BYTE Select[] = {53, 1, 3, 54, 4, 192, 0, 2, 1, 50, 4, 192, 0, 2, 100, 255};
    static const BYTE Second[] = {53, 1, 3, 54, 4, 192, 0, 2, 1, 50, 4, 192, 0, 2, 101, 255};
    static const BYTE Other[] = {53, 1, 3, 54, 4, 192, 0, 2, 2, 50, 4, 192, 0, 2, 101, 255};
    static const BYTE Renew[] = {53, 1, 3, 255};
    static const BYTE Reboot[] = {53, 1, 3, 50, 4, 192, 0, 2, 100, 255};
    static const BYTE Release[] = {53, 1, 7, 54, 4, 192, 0, 2, 1, 255};
    static const BYTE Decline[] = {53, 1, 4, 54, 4, 192, 0, 2, 1, 50, 4, 192, 0, 2, 100, 255};
    static const BYTE Inform[] = {53, 1, 8, 255};
    static const BYTE Bad[] = {53, 1, 1, 61, 9, 1, 255};
    static const BYTE Identified[] = {53, 1, 1, 61, 3, 0, 8, 9, 255};
    static const BYTE Reserved[] = {2, 0, 0, 0, 0, 4};
    static const BYTE LeaseOptions[] =
    {
        54, 4, 192, 0, 2, 1,     /* server */
        51, 4, 0, 0, 14, 16,      /* lease 3600 */
        58, 4, 0, 0, 7, 8,        /* T1 1800 */
        59, 4, 0, 0, 12, 78,      /* T2 3150 */
        1, 4, 255, 255, 255, 0,
        3, 4, 192, 0, 2, 1,
        6, 4, 192, 0, 2, 1,
        15, 9, 'h', 'o', 'm', 'e', '.', 'a', 'r', 'p', 'a',
        255
    };

    Scope.Server = Scope.Dns = Scope.Router = htonl(0xc0000201);
    Scope.Mask = htonl(0xffffff00);
    Scope.First = Pool[0].Address = htonl(0xc0000264);
    Scope.Last = Pool[1].Address = htonl(0xc0000265);
    Scope.Seconds = 3600;
    strcpy(Scope.Domain, "home.arpa");
    ok(DhcpValidScope(&Scope), "Valid scope rejected\n");
    ok(DhcpReplyAddress(&Scope, 0, FALSE) == htonl(0xc00002ff), "Wrong offer destination\n");
    ok(DhcpReplyAddress(&Scope, Scope.First, FALSE) == Scope.First, "Expected unicast reply\n");
    Scope.Mask = htonl(0xffffff80);
    ok(DhcpReplyAddress(&Scope, Scope.First, TRUE) == htonl(0xc000027f), "Wrong /25 broadcast\n");
    Scope.Mask = htonl(0xc0000000);
    ok(!DhcpValidScope(&Scope), "Scope with all-interface broadcast accepted\n");
    Scope.Mask = htonl(0xff00ff00);
    ok(!DhcpValidScope(&Scope), "Noncontiguous mask accepted\n");
    Scope.Mask = htonl(0xffffff00);

#define SEND(mac, xid, now, ip, opts, type, change) \
    Exchange(mac, xid, now, ip, opts, sizeof(opts), type, change)
    SEND(1, 10, 1, 0, Bad, 0, FALSE);
    SEND(1, 10, 1, 0, Discover, 2, TRUE);
    ok(!memcmp(Reply + 16, &Scope.First, 4), "Wrong first offer\n");
    SEND(2, 10, 1, 0, Discover, 2, TRUE);
    ok(!memcmp(Reply + 16, &Scope.Last, 4), "Shared transaction ID reused first lease\n");
    SEND(3, 11, 2, 0, Discover, 0, FALSE);
    SEND(1, 10, 2, 0, Select, 5, TRUE);
    ok(Pool[0].State == LEASE_ACTIVE && !strcmp(Pool[0].Name, "pc1"), "Lost hostname\n");
    ok(!memcmp(Reply + 243, LeaseOptions, sizeof(LeaseOptions)), "Wrong ACK options\n");
    SEND(2, 10, 2, 0, Second, 5, TRUE);
    ok(!memcmp(Reply + 16, &Scope.Last, 4), "Shared transaction ID confirmed first lease\n");
    SEND(2, 11, 2, Scope.Last, Release, 0, TRUE);
    SEND(2, 11, 2, 0, Discover, 2, TRUE);
    SEND(2, 11, 2, 0, Other, 0, TRUE);
    SEND(1, 12, 3, Scope.First, Renew, 5, TRUE);
    ok(Reply[10] == 0, "Renewal ACK unexpectedly requests broadcast\n");
    ok(Pool[0].Expires == 3603, "Renewal did not extend the lease\n");
    SEND(1, 13, 4, 0, Reboot, 5, TRUE);
    SEND(2, 13, 5, Scope.First, Renew, 6, FALSE);
    ok(Reply[10] == 0x80, "NAK must be broadcast\n");
    SEND(2, 14, 5, Scope.First, Release, 0, FALSE);
    SEND(1, 15, 6, Scope.First, Inform, 5, FALSE);
    ok(Pool[0].Expires == 3604, "Unrelated requests altered active lease\n");
    SEND(1, 16, 7, Scope.First, Release, 0, TRUE);
    ok(Pool[0].State == LEASE_FREE, "Release retained binding\n");
    memcpy(Pool[1].ReservedMac, Reserved, sizeof(Reserved));
    SEND(4, 17, 8, 0, Discover, 2, TRUE);
    ok(!memcmp(Reply + 16, &Scope.Last, 4), "Reservation ignored\n");
    SEND(4, 17, 8, 0, Second, 5, TRUE);
    SEND(1, 18, 9, 0, Discover, 2, TRUE);
    SEND(1, 18, 10, 0, Select, 5, TRUE);
    ok(!Pool[0].Name[0] && !strcmp(Pool[1].Name, "pc1"), "Duplicate name displaced owner\n");
    SEND(1, 19, 11, 0, Decline, 0, TRUE);
    ok(Pool[0].State == LEASE_DECLINED, "Missing quarantine\n");
    SEND(3, 20, 12, 0, Discover, 0, FALSE);
    SEND(4, 20, 13, Scope.Last, Release, 0, TRUE);
    ok(!memcmp(Pool[1].ReservedMac, Reserved, 6), "Reservation lost on release\n");
    memset(Pool[1].ReservedMac, 0xff, 6);
    SEND(4, 20, 14, 0, Discover, 0, FALSE);
    SEND(3, 21, 4000, 0, Identified, 2, TRUE);
    ok(Pool[0].KeyLen == 3 && !memcmp(Pool[0].Key, Identified + 5, 3),
       "Missing client identifier\n");
    ok(!memcmp(Reply + 249, Identified + 3, 5), "Reply did not echo option 61\n");
    SEND(4, 22, 4060, 0, Discover, 2, TRUE);
    SEND(4, 22, 4060, 0, Select, 5, TRUE);
    SEND(1, 23, 7659, 0, Discover, 0, FALSE);
    SEND(1, 24, 7660, 0, Discover, 2, TRUE);
    ok(!memcmp(Reply + 16, &Scope.First, 4), "Expired lease unavailable\n");

    /* T1 and T2 both carry ciaddr without a server ID or requested address. */
    SEND(1, 24, 7660, 0, Select, 5, TRUE);
    SEND(1, 25, 9460, Scope.First, Renew, 5, TRUE);
    ok(Pool[0].Expires == 13060, "T1 did not renew from the request time\n");
    SEND(2, 26, 11260, 0, Discover, 0, FALSE);
    /* The next renewal was lost. Rebind at T2 of the renewed lease. */
    SEND(1, 27, 12610, Scope.First, Renew, 5, TRUE);
    ok(Pool[0].Expires == 16210 && !memcmp(Reply + 16, &Scope.First, 4),
       "T2 did not extend the same binding\n");
    SEND(2, 28, 13060, 0, Discover, 0, FALSE);

    SEND(1, 29, 13061, Scope.First, Release, 0, TRUE);
    SEND(2, 30, 13061, 0, Discover, 2, TRUE);
    SEND(2, 30, 13061, 0, Select, 5, TRUE);
    SEND(1, 29, 13062, Scope.First, Release, 0, FALSE);
    SEND(1, 31, 13062, Scope.First, Renew, 6, FALSE);
    ok(Pool[0].State == LEASE_ACTIVE && Pool[0].Expires == 16661,
       "Old client changed the reassigned lease\n");
#undef SEND
}
