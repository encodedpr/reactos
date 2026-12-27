/*
 * PROJECT:     ReactOS API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     UDP destination and scatter/gather tests on IPv4 loopback
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 */

#include "ws2_32.h"

typedef struct
{
    SOCKET Sender;
    SOCKET Receiver;
    SOCKADDR_IN Address;
} UDP_PAIR;

static CHAR Payload[] = "ABCDEFGH";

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

START_TEST(sendto)
{
    UDP_PAIR Pair;
    INT Result, Error;

    if (!OpenPair(&Pair))
        return;

    Result = sendto(Pair.Sender, Payload, 8, 0, NULL, 0);
    Error = WSAGetLastError();
    ok(Result == SOCKET_ERROR && Error == WSAENOTCONN,
       "Without a peer sendto returned %d, error %d\n", Result, Error);

    if (ConnectSender(&Pair))
    {
        Result = sendto(Pair.Sender, "control", 7, 0, (SOCKADDR *)&Pair.Address,
                        sizeof(Pair.Address));
        ok(Result == 7, "Explicit destination returned %d, error %d\n", Result, WSAGetLastError());
        if (Result == 7)
            CheckPacket(&Pair, "control", 7);

        Result = sendto(Pair.Sender, Payload, 8, 0, NULL, 0);
        ok(Result == 8, "Default peer returned %d, error %d\n", Result, WSAGetLastError());
        if (Result == 8)
            CheckPacket(&Pair, Payload, 8);
    }
    ClosePair(&Pair);
}

static WSAOVERLAPPED Overlapped;
static DWORD Completions;

static VOID CALLBACK
SendCompleted(DWORD Error, DWORD Transferred, LPWSAOVERLAPPED Request, DWORD Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    ++Completions;
    ok(Request == &Overlapped, "Unexpected OVERLAPPED %p\n", Request);
    ok(!Error, "Send completion error %lu\n", Error);
    ok(Transferred == 8, "Send completion reported %lu bytes\n", Transferred);
}

static VOID
TestAsyncSend(UDP_PAIR *Pair, WSABUF *Buffers)
{
    INT Result, Error;
    DWORD Start, Bytes;

    if (!ConnectSender(Pair))
        return;

    /* A completion routine must still run when hEvent is non-NULL. */
    Overlapped.hEvent = WSACreateEvent();
    ok(Overlapped.hEvent != NULL, "WSACreateEvent failed, error %d\n", WSAGetLastError());
    if (!Overlapped.hEvent)
        return;
    Result = WSASendTo(Pair->Sender, Buffers, 2, &Bytes, 0, NULL, 0, &Overlapped, SendCompleted);
    Error = WSAGetLastError();
    ok(!Result || Error == WSA_IO_PENDING, "WSASendTo returned %d, error %d\n", Result, Error);
    if (!Result || Error == WSA_IO_PENDING)
    {
        Start = GetTickCount();
        while (!Completions && GetTickCount() - Start < 2000)
            SleepEx(20, TRUE);
        SleepEx(0, TRUE);
        ok(Completions == 1, "Got %lu send completions\n", Completions);
        CheckPacket(Pair, Payload, 8);
    }
    WSACloseEvent(Overlapped.hEvent);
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

    TestAsyncSend(&Pair, Split);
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
