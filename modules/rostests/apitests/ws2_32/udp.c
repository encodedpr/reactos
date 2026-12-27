/*
 * PROJECT:     ReactOS API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Connected UDP default and explicit destinations on IPv4 loopback
 * COPYRIGHT:   Copyright 2026 Samuel Serapion <samcharly@hotmail.com>
 */

#include "ws2_32.h"

typedef struct
{
    SOCKET Sender;
    SOCKET Receiver;
    SOCKADDR_IN Address;
} UDP_PAIR;

static CHAR Payload[] = "ABCDEFGH";
static LPWSAOVERLAPPED ExpectedRequest;
static DWORD Completions, BytesSent;

static VOID
ClosePair(UDP_PAIR *Pair)
{
    if (Pair->Sender != INVALID_SOCKET)
        closesocket(Pair->Sender);
    if (Pair->Receiver != INVALID_SOCKET)
        closesocket(Pair->Receiver);
    WSACleanup();
}

static BOOL
OpenPair(UDP_PAIR *Pair)
{
    WSADATA Data;
    INT Result, Length = sizeof(Pair->Address);
    ULONG NonBlocking = 1;

    Result = WSAStartup(MAKEWORD(2, 2), &Data);
    ok(Result == 0, "WSAStartup returned %d\n", Result);
    if (Result)
        return FALSE;

    Pair->Receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Pair->Sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (Pair->Receiver == INVALID_SOCKET || Pair->Sender == INVALID_SOCKET)
        goto Failed;

    ZeroMemory(&Pair->Address, sizeof(Pair->Address));
    Pair->Address.sin_family = AF_INET;
    Pair->Address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(Pair->Receiver, (SOCKADDR *)&Pair->Address, Length) ||
        getsockname(Pair->Receiver, (SOCKADDR *)&Pair->Address, &Length) ||
        ioctlsocket(Pair->Receiver, FIONBIO, &NonBlocking) ||
        ioctlsocket(Pair->Sender, FIONBIO, &NonBlocking))
        goto Failed;

    if (Length == sizeof(Pair->Address) && Pair->Address.sin_family == AF_INET &&
        Pair->Address.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && Pair->Address.sin_port)
        return TRUE;

    ok(0, "Unexpected UDP loopback address\n");
    ClosePair(Pair);
    return FALSE;

Failed:
    ok(0, "UDP socket setup failed, error %d\n", WSAGetLastError());
    ClosePair(Pair);
    return FALSE;
}

static BOOL
WaitForPacket(SOCKET Receiver)
{
    struct timeval Timeout = {2, 0};
    fd_set Readers;
    INT Result;

    FD_ZERO(&Readers);
    FD_SET(Receiver, &Readers);
    Result = select(0, &Readers, NULL, NULL, &Timeout);
    ok(Result == 1, "select returned %d, error %d\n", Result, WSAGetLastError());
    return Result == 1;
}

static VOID
CheckSource(SOCKET Sender, const SOCKADDR_IN *Source, INT Length)
{
    SOCKADDR_IN Local;
    INT Result, Size = sizeof(Local);

    Result = getsockname(Sender, (SOCKADDR *)&Local, &Size);
    ok(!Result, "getsockname failed, error %d\n", WSAGetLastError());
    if (!Result)
    {
        ok(Length == sizeof(*Source), "Source length %d\n", Length);
        ok(Source->sin_family == AF_INET && Source->sin_addr.s_addr == htonl(INADDR_LOOPBACK),
           "Unexpected datagram source address\n");
        ok(Source->sin_port && Source->sin_port == Local.sin_port,
           "Source port %u, expected %u\n", ntohs(Source->sin_port), ntohs(Local.sin_port));
    }
}

static VOID
CheckPacket(UDP_PAIR *Pair, const CHAR *Expected, INT Size)
{
    SOCKADDR_IN Source = {0};
    INT Result, Length = sizeof(Source);
    CHAR Buffer[16];

    if (!WaitForPacket(Pair->Receiver))
        return;
    Result = recvfrom(Pair->Receiver, Buffer, sizeof(Buffer), 0, (SOCKADDR *)&Source, &Length);
    ok(Result == Size, "recvfrom returned %d, expected %d\n", Result, Size);
    if (Result == Size)
    {
        ok(!memcmp(Buffer, Expected, Size), "Wrong datagram payload\n");
        CheckSource(Pair->Sender, &Source, Length);
    }
}

static BOOL
ConnectSender(UDP_PAIR *Pair)
{
    INT Result = connect(Pair->Sender, (SOCKADDR *)&Pair->Address, sizeof(Pair->Address));
    ok(!Result, "UDP connect failed, error %d\n", WSAGetLastError());
    return !Result;
}

static VOID CALLBACK
SendCompleted(DWORD Error, DWORD Transferred, LPWSAOVERLAPPED Request, DWORD Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    ++Completions;
    BytesSent = Transferred;
    ok(Request == ExpectedRequest, "Unexpected OVERLAPPED %p\n", Request);
    ok(!Error, "Send completion error %lu\n", Error);
}

static VOID
TestAsyncSend(UDP_PAIR *Pair, WSABUF *Buffers, DWORD Count, LPWSAOVERLAPPED Request)
{
    DWORD Start, Wait;
    INT Result, Error;
    CHAR Extra[16];

    /* A completion routine must still run when hEvent is non-NULL. */
    Request->hEvent = WSACreateEvent();
    ok(Request->hEvent != NULL, "WSACreateEvent failed, error %d\n", WSAGetLastError());
    if (!Request->hEvent)
        return;

    ExpectedRequest = Request;
    Completions = BytesSent = 0;
    Result = WSASendTo(Pair->Sender, Buffers, Count, NULL, 0, NULL, 0, Request, SendCompleted);
    Error = WSAGetLastError();
    ok(!Result || (Result == SOCKET_ERROR && Error == WSA_IO_PENDING),
       "%lu buffers: WSASendTo returned %d, error %d\n", Count, Result, Error);
    if (!Result || (Result == SOCKET_ERROR && Error == WSA_IO_PENDING))
    {
        Start = GetTickCount();
        while (!Completions && GetTickCount() - Start < 3000)
            SleepEx(20, TRUE);
        SleepEx(0, TRUE);
        ok(Completions == 1, "%lu buffers: got %lu send completions\n", Count, Completions);
        Wait = WaitForSingleObject(Request->hEvent, 0);
        ok(Wait == WAIT_TIMEOUT, "Event wait returned %lu\n", Wait);

        ok(BytesSent == 8, "%lu buffers: send completed with %lu bytes\n", Count, BytesSent);
        CheckPacket(Pair, Payload, 8);

        Result = recv(Pair->Receiver, Extra, sizeof(Extra), 0);
        Error = WSAGetLastError();
        ok(Result == SOCKET_ERROR && Error == WSAEWOULDBLOCK,
           "Unexpected extra datagram: recv returned %d, error %d\n", Result, Error);
    }
}

START_TEST(sendto)
{
    static WSAOVERLAPPED SingleRequest, SplitRequest;
    static CHAR First[] = "!ABC!", Last[] = "!DEFGH!";
    WSABUF Single = {8, Payload};
    WSABUF Split[] = {{3, First + 1}, {5, Last + 1}};
    UDP_PAIR Pair;
    INT Result, Error, Length;
    SOCKADDR_IN Alternate = {0};
    SOCKET Other = INVALID_SOCKET;

    if (!OpenPair(&Pair))
        return;

    Result = sendto(Pair.Sender, Payload, 8, 0, NULL, 0);
    Error = WSAGetLastError();
    ok(Result == SOCKET_ERROR && Error == WSAENOTCONN,
       "Without a peer sendto returned %d, error %d\n", Result, Error);

    if (!ConnectSender(&Pair))
        goto Cleanup;

    Result = sendto(Pair.Sender, Payload, 8, 0, NULL, 0);
    ok(Result == 8, "Default peer returned %d, error %d\n", Result, WSAGetLastError());
    if (Result == 8)
        CheckPacket(&Pair, Payload, 8);

    /* The override must reach a different port without changing the default peer. */
    Other = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Alternate.sin_family = AF_INET;
    Alternate.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    Length = sizeof(Alternate);
    if (Other == INVALID_SOCKET || bind(Other, (SOCKADDR *)&Alternate, Length) ||
        getsockname(Other, (SOCKADDR *)&Alternate, &Length))
    {
        ok(0, "Alternate receiver setup failed, error %d\n", WSAGetLastError());
        goto Cleanup;
    }
    Result = sendto(Pair.Sender, "control", 7, 0, (SOCKADDR *)&Alternate, sizeof(Alternate));
    ok(Result == 7, "Explicit destination returned %d, error %d\n", Result, WSAGetLastError());
    if (Result == 7)
    {
        UDP_PAIR Override = Pair;
        Override.Receiver = Other;
        CheckPacket(&Override, "control", 7);
    }
    TestAsyncSend(&Pair, &Single, 1, &SingleRequest);
    TestAsyncSend(&Pair, Split, ARRAYSIZE(Split), &SplitRequest);
    ok(!memcmp(First, "!ABC!", sizeof(First)) && !memcmp(Last, "!DEFGH!", sizeof(Last)),
       "Send buffers were modified\n");

Cleanup:
    if (Other != INVALID_SOCKET)
        closesocket(Other);
    ClosePair(&Pair);
    if (SingleRequest.hEvent)
        WSACloseEvent(SingleRequest.hEvent);
    if (SplitRequest.hEvent)
        WSACloseEvent(SplitRequest.hEvent);
}

START_TEST(WSASendTo)
{
    static CHAR First[] = "!ABC!";
    static CHAR Last[] = "!DEFGH!";
    static CHAR Block[32754];
    WSABUF Single = {8, Payload};
    WSABUF Split[] = {{3, First + 1}, {5, Last + 1}};
    WSABUF Sparse[] = {{3, First + 1}, {0, NULL}, {5, Last + 1}};
    WSABUF Large[] = {{sizeof(Block), Block}, {sizeof(Block), Block}};
    WSABUF *Cases[] = {&Single, Split, Sparse};
    UDP_PAIR Pair;
    DWORD Count, Bytes;
    INT Result, Error;

    if (!OpenPair(&Pair))
        return;
    for (Count = 1; Count <= ARRAYSIZE(Cases); ++Count)
    {
        Bytes = 0;
        Result = WSASendTo(Pair.Sender, Cases[Count - 1], Count, &Bytes, 0,
                           (SOCKADDR *)&Pair.Address, sizeof(Pair.Address), NULL, NULL);
        ok(!Result && Bytes == 8, "%lu buffers returned %d, %lu bytes, error %d\n",
           Count, Result, Bytes, WSAGetLastError());
        if (!Result)
            CheckPacket(&Pair, Payload, 8);
    }

    /* Each segment fits individually, but the total exceeds the IPv4 UDP limit by one. */
    Result = WSASendTo(Pair.Sender, Large, 2, &Bytes, 0,
                       (SOCKADDR *)&Pair.Address, sizeof(Pair.Address), NULL, NULL);
    Error = WSAGetLastError();
    ok(Result == SOCKET_ERROR && Error == WSAEMSGSIZE,
       "Oversize datagram returned %d, error %d\n", Result, Error);

    ok(!memcmp(First, "!ABC!", sizeof(First)) && !memcmp(Last, "!DEFGH!", sizeof(Last)),
       "Send buffers were modified\n");
    ClosePair(&Pair);
}

static VOID
TestScatter(UDP_PAIR *Pair, DWORD Count, BOOL Truncate)
{
    CHAR First[] = "!........!";
    CHAR Last[] = "!.....!";
    WSABUF Buffers[] = {{3, First + 1}, {0, NULL}, {5, Last + 1}};
    SOCKADDR_IN Source = {0};
    DWORD Bytes = 0, Flags = 0;
    INT Result, Error, Length = sizeof(Source);

    if (Count == 1)
        Buffers[0].len = 8;
    if (Count == 2)
        Buffers[1] = Buffers[2];
    if (Truncate)
        Buffers[Count - 1].len--;

    Result = sendto(Pair->Sender, Payload, 8, 0, (SOCKADDR *)&Pair->Address,
                    sizeof(Pair->Address));
    ok(Result == 8, "sendto returned %d, error %d\n", Result, WSAGetLastError());
    if (Result != 8 || !WaitForPacket(Pair->Receiver))
        return;
    Result = WSARecvFrom(Pair->Receiver, Buffers, Count, &Bytes, &Flags,
                         (SOCKADDR *)&Source, &Length, NULL, NULL);
    Error = WSAGetLastError();
    if (Truncate)
    {
        ok(Result == SOCKET_ERROR && Error == WSAEMSGSIZE,
           "Short receive returned %d, error %d\n", Result, Error);
    }
    else
    {
        ok(!Result && Bytes == 8, "%lu buffers returned %d, %lu bytes, error %d\n",
           Count, Result, Bytes, Error);
    }
    CheckSource(Pair->Sender, &Source, Length);
    ok(!memcmp(First, Count == 1 ? "!ABCDEFGH!" : "!ABC.....!", sizeof(First)),
       "Wrong first buffer or guard bytes with %lu buffers\n", Count);
    ok(!memcmp(Last, Count == 1 ? "!.....!" : Truncate ? "!DEFG.!" : "!DEFGH!", sizeof(Last)),
       "Wrong last buffer or guard bytes with %lu buffers, truncated %d\n", Count, Truncate);
}

START_TEST(WSARecvFrom)
{
    UDP_PAIR Pair;
    INT Result;

    if (!OpenPair(&Pair))
        return;
    TestScatter(&Pair, 1, FALSE);
    TestScatter(&Pair, 2, FALSE);
    TestScatter(&Pair, 3, FALSE);
    TestScatter(&Pair, 2, TRUE);

    /* A short receive discards the remainder of that datagram. */
    Result = sendto(Pair.Sender, "Z", 1, 0, (SOCKADDR *)&Pair.Address, sizeof(Pair.Address));
    ok(Result == 1, "Marker send returned %d, error %d\n", Result, WSAGetLastError());
    if (Result == 1)
        CheckPacket(&Pair, "Z", 1);
    ClosePair(&Pair);
}
