/*
 * PROJECT:     ReactOS API tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Check DNS forwarding and local negative answers over loopback
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include <winsock2.h>
#include <apitest.h>
#include "server.h"
#include "wire.h"

/* Run two copies of the listener. Only the upstream knows probe.router.test. */
static HANDLE Stop, Ready;
static DWORD PeerId;
static LONG UpstreamQueries, DropNext;
static SOCKADDR_IN Peer, Local;
static const BYTE Probe[] = "\005probe\006router\004test\0\0\1\0\1";
static const BYTE Absent[] = "\006absent\004home\004arpa\0\0\1\0\1";

VOID
LanReady(VOID)
{
    SetEvent(Ready);
}

BOOL
DnsClientAllowed(ULONG Address)
{
    if (GetCurrentThreadId() == PeerId && InterlockedExchange(&DropNext, 0))
        return FALSE;
    return Address == htonl(INADDR_LOOPBACK);
}

BOOL
DnsLookup(const CHAR *Name, USHORT Type, ULONG *Address, CHAR *PtrName, ULONG *Ttl)
{
    if (GetCurrentThreadId() != PeerId)
        return !strcmp(Name, "absent.home.arpa");

    InterlockedIncrement(&UpstreamQueries);
    if (Type == 1 && !strcmp(Name, "probe.router.test"))
    {
        *Address = htonl(0xc000022a);
        *Ttl = 30;
    }
    else if (Type == 12)
    {
        strcpy(PtrName, Name);
        *Ttl = 30;
    }
    return TRUE;
}

static DWORD WINAPI
Listener(void *Argument)
{
    SOCKADDR_IN *Address = Argument, Upstream = Peer;
    if (Address == &Peer)
    {
        PeerId = GetCurrentThreadId();
        /* The peer answers every query locally. */
        Upstream.sin_port = htons(1);
    }
    return DnsRun(Stop, Address, &Upstream);
}

static HANDLE
StartListener(SOCKADDR_IN *Address)
{
    SOCKET Sock;
    INT Size = sizeof(*Address);
    HANDLE Thread, Events[2];

    Address->sin_family = AF_INET;
    Address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    Sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (Sock == INVALID_SOCKET)
        return NULL;
    if (bind(Sock, (SOCKADDR *)Address, Size) ||
        getsockname(Sock, (SOCKADDR *)Address, &Size))
    {
        closesocket(Sock);
        return NULL;
    }
    closesocket(Sock);
    Thread = CreateThread(NULL, 0, Listener, Address, 0, NULL);
    if (!Thread)
        return NULL;
    Events[0] = Ready;
    Events[1] = Thread;
    if (WaitForMultipleObjects(2, Events, FALSE, 5000) != WAIT_OBJECT_0)
    {
        SetEvent(Stop);
        WaitForSingleObject(Thread, INFINITE);
        CloseHandle(Thread);
        return NULL;
    }
    return Thread;
}

/* Share a deadline across the TCP length prefix and all response fragments. */
static INT
ReadReply(SOCKET Socket, BOOL Tcp, BYTE *Reply, INT Capacity)
{
    DWORD Start = GetTickCount();
    INT Received = 0, Needed = Tcp ? 2 : Capacity;
    BOOL Prefix = Tcp;

    while (Received < Needed)
    {
        DWORD Elapsed = GetTickCount() - Start;
        struct timeval Timeout;
        fd_set Read;
        INT Count;

        if (Elapsed >= 3000)
            return -1;
        Timeout.tv_sec = (3000 - Elapsed) / 1000;
        Timeout.tv_usec = ((3000 - Elapsed) % 1000) * 1000;
        FD_ZERO(&Read);
        FD_SET(Socket, &Read);
        if (select(0, &Read, NULL, NULL, &Timeout) != 1)
            return -1;
        Count = recv(Socket, (CHAR *)Reply + Received, Needed - Received, 0);
        if (!Tcp || Count <= 0)
            return Count;
        Received += Count;
        if (Prefix && Received == 2)
        {
            Needed = (Reply[0] << 8) | Reply[1];
            if (Needed > Capacity)
                return -1;
            Received = 0;
            Prefix = FALSE;
        }
    }
    return Received;
}

static VOID
TestQuery(const SOCKADDR_IN *Server, BOOL Tcp, BOOL Local)
{
    static const BYTE Address[] = {192, 0, 2, 42};
    const INT QuestionSize = Local ? sizeof(Absent) - 1 : sizeof(Probe) - 1;
    const INT MessageSize = 12 + QuestionSize;
    BYTE Query[14 + sizeof(Probe) + sizeof(Absent)] = {0, 0, 0x52, 0, 1, 0, 0, 1};
    BYTE Reply[512];
    ULONG Nonblocking = 1;
    SOCKET Socket;
    INT Size, Offset;
    BOOL Valid;

    trace("%s %s\n", Tcp ? "TCP" : "UDP", Local ? "absent.home.arpa" : "probe.router.test");
    Query[1] = (BYTE)MessageSize;
    Query[3] = (BYTE)(1 + 2 * Tcp + Local);
    memcpy(Query + 14, Local ? Absent : Probe, QuestionSize);

    Socket = socket(AF_INET, Tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    ok(Socket != INVALID_SOCKET, "socket failed, error %d\n", WSAGetLastError());
    if (Socket == INVALID_SOCKET)
        return;

    if (ioctlsocket(Socket, FIONBIO, &Nonblocking))
    {
        ok(0, "ioctlsocket failed, error %d\n", WSAGetLastError());
        goto Cleanup;
    }
    if (connect(Socket, (const SOCKADDR *)Server, sizeof(*Server)) != 0)
    {
        INT Error = WSAGetLastError();
        struct timeval Timeout = {3, 0};
        fd_set Write, Except;

        FD_ZERO(&Write);
        FD_SET(Socket, &Write);
        Except = Write;
        if (Error != WSAEWOULDBLOCK || select(0, NULL, &Write, &Except, &Timeout) != 1 ||
            !FD_ISSET(Socket, &Write))
        {
            ok(0, "Cannot connect to dnsd on loopback port %u\n", ntohs(Server->sin_port));
            goto Cleanup;
        }
    }

    Size = MessageSize + (Tcp ? 2 : 0);
    if (send(Socket, (CHAR *)Query + (Tcp ? 0 : 2), Size, 0) != Size)
    {
        ok(0, "Failed to send %d bytes\n", Size);
        goto Cleanup;
    }
    Size = ReadReply(Socket, Tcp, Reply, sizeof(Reply));
    ok(Size >= MessageSize, "Missing or incomplete DNS reply, length %d\n", Size);
    if (Size < MessageSize)
        goto Cleanup;

    Valid = !memcmp(Reply, Query + 2, 2) && (Reply[2] & 0xfb) == 0x81 &&
            (Reply[3] & 0xf) == (Local ? 3 : 0) &&
            Reply[4] == 0 && Reply[5] == 1 && Reply[6] == 0 && Reply[7] == !Local &&
            !memcmp(Reply + 12, Query + 14, QuestionSize);
    ok(Valid, "Unexpected ID, flags %02x%02x, counts or question\n", Reply[2], Reply[3]);
    if (!Valid || Local)
        goto Cleanup;

    /* The owner can repeat the question name or point to its first label. */
    Offset = MessageSize;
    if (Size >= Offset + 2 && Reply[Offset] == 0xc0 && Reply[Offset + 1] == 12)
        Offset += 2;
    else if (Size >= Offset + QuestionSize - 4 &&
             !memcmp(Reply + Offset, Probe, QuestionSize - 4))
        Offset += QuestionSize - 4;
    else
    {
        ok(0, "Unexpected answer owner\n");
        goto Cleanup;
    }

    ok(Size >= Offset + 14 && !memcmp(Reply + Offset, "\0\1\0\1", 4) &&
       Reply[Offset + 8] == 0 && Reply[Offset + 9] == 4 &&
       !memcmp(Reply + Offset + 10, Address, sizeof(Address)),
       "Expected an IN A answer for 192.0.2.42\n");

Cleanup:
    closesocket(Socket);
}

static VOID
TestRetry(VOID)
{
    BYTE Queries[2][12 + sizeof(Probe)] = {{0x52, 0, 1, 0, 0, 1}, {0x52, 1, 1, 0, 0, 1}};
    INT Sizes[] = {12 + sizeof(Probe) - 1, 12 + sizeof(Absent) - 1};
    BYTE Ptr[12 + 4 * 61 + 5] = {0x52, 2, 1, 0, 0, 1}, Reply[512];
    INT Index, Length, Seen = 0;
    LONG Before = UpstreamQueries;
    SOCKET Socket = socket(AF_INET, SOCK_DGRAM, 0);

    ok(Socket != INVALID_SOCKET, "UDP socket failed, error %d\n", WSAGetLastError());
    if (Socket == INVALID_SOCKET)
        return;
    if (connect(Socket, (SOCKADDR *)&Local, sizeof(Local)))
    {
        ok(0, "UDP connect failed, error %d\n", WSAGetLastError());
        goto Cleanup;
    }

    /* Leave both requests outstanding. Only the forwarded question should time out. */
    memcpy(Queries[0] + 12, Probe, sizeof(Probe) - 1);
    memcpy(Queries[1] + 12, Absent, sizeof(Absent) - 1);
    InterlockedExchange(&DropNext, 1);
    for (Index = 0; Index < 2; Index++)
        ok(send(Socket, (CHAR *)Queries[Index], Sizes[Index], 0) == Sizes[Index],
           "Failed to send query %d\n", Index);
    for (Index = 0; Index < 2; Index++)
    {
        INT Id;

        Length = ReadReply(Socket, FALSE, Reply, sizeof(Reply));
        if (Length < 12 || Reply[1] > 1)
            break;
        Id = Reply[1];
        ok(DnsResponse(Reply, Length, Queries[Id], Sizes[Id]) && (Reply[3] & 15) == 2 + Id &&
           !(Reply[2] & 2) && !Reply[6] && !Reply[7], "Wrong error reply for ID %d\n", Id);
        Seen |= 1 << Id;
    }
    ok(Seen == 3 && !DropNext, "Expected SERVFAIL and NXDOMAIN, received mask %d\n", Seen);
    TestQuery(&Local, FALSE, FALSE);
    ok(UpstreamQueries == Before + 1, "Expected a fresh lookup after SERVFAIL\n");

    /* Four 60-byte labels make a 518-byte PTR answer, exceeding the UDP limit. */
    memset(Ptr + 12, 'a', 4 * 61);
    for (Index = 0; Index < 4; Index++)
        Ptr[12 + Index * 61] = 60;
    memcpy(Ptr + sizeof(Ptr) - 5, "\0\0\014\0\1", 5);
    Before = UpstreamQueries;
    ok(send(Socket, (CHAR *)Ptr, sizeof(Ptr), 0) == sizeof(Ptr), "PTR send failed\n");
    Length = ReadReply(Socket, FALSE, Reply, sizeof(Reply));
    ok(Length == sizeof(Ptr) && DnsResponse(Reply, Length, Ptr, sizeof(Ptr)) &&
       (Reply[2] & 2) && !(Reply[3] & 15) && !Reply[6] && !Reply[7],
       "Expected a truncated PTR reply with no partial records, got %d bytes\n", Length);
    ok(UpstreamQueries == Before + 2, "Expected UDP followed by TCP retry\n");

Cleanup:
    InterlockedExchange(&DropNext, 0);
    closesocket(Socket);
}

START_TEST(Forward)
{
    WSADATA Data;
    HANDLE Resolver = NULL, Forwarder = NULL;
    INT Result = WSAStartup(MAKEWORD(2, 2), &Data);

    ok(Result == 0, "WSAStartup returned %d\n", Result);
    if (Result)
        return;
    Stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    Ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (Stop && Ready)
        Resolver = StartListener(&Peer);
    if (Resolver)
        Forwarder = StartListener(&Local);
    ok(Forwarder != NULL, "Could not start isolated DNS listeners\n");
    if (Forwarder)
    {
        TestQuery(&Local, FALSE, FALSE);
        TestQuery(&Local, TRUE, FALSE);
        TestQuery(&Local, FALSE, TRUE);
        TestQuery(&Local, TRUE, TRUE);
        ok(UpstreamQueries == 2, "Expected two forwarded queries, got %ld\n", UpstreamQueries);
        TestRetry();
    }
    if (Stop)
        SetEvent(Stop);
    if (Forwarder)
    {
        WaitForSingleObject(Forwarder, INFINITE);
        CloseHandle(Forwarder);
    }
    if (Resolver)
    {
        WaitForSingleObject(Resolver, INFINITE);
        CloseHandle(Resolver);
    }
    if (Ready)
        CloseHandle(Ready);
    if (Stop)
        CloseHandle(Stop);
    WSACleanup();
}
