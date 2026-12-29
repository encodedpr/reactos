/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     DNS questions, local answers and forwarding checks
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include <winsock2.h>
#include <apitest.h>
#include "wire.h"

static const BYTE Query[] = {
    0x52, 0x17, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
    1, 'A', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1
};

static VOID
TestQuestion(VOID)
{
    BYTE Data[300] = {0};
    DNS_QUESTION Question;
    INT Index;

    for (Index = 0; Index < (INT)sizeof(Query); ++Index)
        ok(!DnsQuestion(Query, Index, &Question), "Accepted %d-byte query\n", Index);
    ok(DnsQuestion(Query, sizeof(Query), &Question) &&
       !strcmp(Question.Name, "a.test") && Question.End == sizeof(Query) &&
       Question.Type == 1 && Question.Class == 1 && Question.UdpSize == 512,
       "Incorrect question\n");

    memcpy(Data, Query, sizeof(Query));
    Data[12] = 0xc0;
    Data[13] = 12;
    ok(!DnsQuestion(Data, sizeof(Query), &Question), "Compressed question\n");
    Data[12] = 1;
    Data[13] = '.';
    ok(!DnsQuestion(Data, sizeof(Query), &Question), "Ambiguous literal dot\n");
    Data[13] = 0;
    ok(!DnsQuestion(Data, sizeof(Query), &Question), "Embedded NUL\n");
    Data[12] = 0;
    Data[13] = 0;
    Data[14] = 2;
    Data[15] = 0;
    Data[16] = 1;
    ok(DnsQuestion(Data, 17, &Question) && !Question.Name[0], "Root query failed\n");

    memset(Data + 12, 'a', 256);
    Data[12] = Data[76] = Data[140] = 63;
    Data[204] = 61;
    Data[266] = 0;
    memcpy(Data + 267, "\0\1\0\1", 4);
    ok(DnsQuestion(Data, 271, &Question), "Rejected 255-byte name\n");
    Data[204] = 62;
    Data[266] = 'a';
    Data[267] = 0;
    memcpy(Data + 268, "\0\1\0\1", 4);
    ok(!DnsQuestion(Data, 272, &Question), "Accepted 256-byte name\n");
}

static VOID
TestAnswer(VOID)
{
    BYTE Reply[512], Request[sizeof(Query)];
    ULONG Address = htonl(0xc000022a);
    INT Length, Index, Offset = sizeof(Query);

    Length = DnsAnswer(Query, sizeof(Query), Reply, sizeof(Reply), 0, Address, NULL, 90);
    ok(Length == Offset + 16, "Answer size %d\n", Length);
    if (Length != Offset + 16)
        return;
    ok(!memcmp(Reply + Offset, "\xc0\x0c\0\1\0\1\0\0\0\x5a\0\4\xc0\0\2\x2a", 16),
       "Wrong A answer\n");
    ok(DnsResponse(Reply, Length, Query, sizeof(Query)), "Rejected valid reply\n");
    for (Index = 0; Index < Length; ++Index)
        ok(!DnsResponse(Reply, Index, Query, sizeof(Query)), "Accepted %d-byte reply\n", Index);
    Reply[Length] = 0;
    ok(!DnsResponse(Reply, Length + 1, Query, sizeof(Query)), "Accepted trailing data\n");
    Reply[0]++;
    ok(!DnsResponse(Reply, Length, Query, sizeof(Query)), "Accepted wrong ID\n");
    Reply[0]--;
    Reply[13] = 'b';
    ok(!DnsResponse(Reply, Length, Query, sizeof(Query)), "Accepted wrong question\n");
    Reply[13] = 'a';
    ok(DnsResponse(Reply, Length, Query, sizeof(Query)), "Rejected case change\n");
    Reply[Offset + 1] = (BYTE)Offset;
    ok(!DnsResponse(Reply, Length, Query, sizeof(Query)), "Accepted compression loop\n");
    Reply[Offset + 1] = 12;
    Reply[Offset + 11] = 5;
    ok(!DnsResponse(Reply, Length, Query, sizeof(Query)), "Accepted short RDATA\n");
    Reply[2] |= 2;
    ok(DnsResponse(Reply, Offset, Query, sizeof(Query)), "Rejected truncated UDP response\n");
    ok(!DnsAnswer(Query, sizeof(Query), Reply, Length - 1, 0, Address, NULL, 90),
       "Insufficient answer capacity\n");

    memcpy(Request, Query, sizeof(Query));
    Request[Offset - 3] = 12;
    Length = DnsAnswer(Request, Offset, Reply, sizeof(Reply), 0, 0, "pc.home.arpa", 30);
    ok(Length == Offset + 26 && !memcmp(Reply + Offset + 12, "\2pc\4home\4arpa\0", 14) &&
       DnsResponse(Reply, Length, Request, Offset), "Bad PTR reply size %d\n", Length);
    ok(!DnsAnswer(Request, Offset, Reply, sizeof(Reply), 0, 0, "a..b", 30),
       "Accepted empty PTR label\n");
    Length = DnsAnswer(Query, Offset, Reply, sizeof(Reply), 3, 0, NULL, 0);
    ok(Length == Offset && (Reply[3] & 15) == 3 && !Reply[7] &&
       DnsResponse(Reply, Length, Query, Offset), "Bad NXDOMAIN\n");
}

static VOID
TestEdns(VOID)
{
    static const BYTE Opt[] = {0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 4, 0, 12, 0, 0};
    BYTE Data[sizeof(Query) + 2 * sizeof(Opt)], Reply[512];
    DNS_QUESTION Question;
    INT Size = sizeof(Query) + sizeof(Opt), Length;

    memcpy(Data, Query, sizeof(Query));
    Data[11] = 1;
    memcpy(Data + sizeof(Query), Opt, sizeof(Opt));
    ok(DnsQuestion(Data, Size, &Question) && Question.UdpSize == 1232 &&
       Question.End == sizeof(Query), "EDNS query\n");
    Length = DnsAnswer(Data, Size, Reply, sizeof(Reply), 0, 0, NULL, 0);
    ok(Length == sizeof(Query) + 11 && Reply[11] == 1 &&
       DnsResponse(Reply, Length, Data, Size), "EDNS NODATA reply\n");
    Data[Size - 1] = 1;
    ok(!DnsQuestion(Data, Size, &Question), "Accepted truncated EDNS option\n");
    Data[Size - 1] = 0;
    Data[11] = 2;
    memcpy(Data + Size, Opt, sizeof(Opt));
    ok(!DnsQuestion(Data, sizeof(Data), &Question), "Accepted duplicate OPT\n");
}

START_TEST(Wire)
{
    TestQuestion();
    TestAnswer();
    TestEdns();
}
