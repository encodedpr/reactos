/*
 * PROJECT:     ReactOS API tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     IPv4 packet information on a wildcard UDP listener (CORE-13077)
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 */

#include "ws2_32.h"
#include <iphlpapi.h>
#include <mswsock.h>

static
VOID
TestReceive(SOCKET Listener, SOCKET Sender, SOCKADDR_IN *Dest, LPFN_WSARECVMSG RecvMsg)
{
    struct timeval Timeout = { 2, 0 };
    SOCKADDR_IN From = { 0 };
    INT FromLen = sizeof(From);
    CHAR Data[8] = { 0 };
    WSABUF Buffer = { sizeof(Data), Data };
    WSAMSG Msg = { 0 };
    union
    {
        WSACMSGHDR Align;
        CHAR Bytes[WSA_CMSG_SPACE(sizeof(IN_PKTINFO))];
    } Control = { 0 };
    PWSACMSGHDR Header;
    PIN_PKTINFO Info;
    DWORD Bytes = 0, Index;
    fd_set ReadSet;
    INT Result;

    Result = sendto(Sender, "ping", 4, 0, (SOCKADDR *)Dest, sizeof(*Dest));
    ok(Result == 4, "sendto returned %d, error %d\n", Result, WSAGetLastError());
    if (Result != 4)
        return;

    FD_ZERO(&ReadSet);
    FD_SET(Listener, &ReadSet);
    Result = select(0, &ReadSet, NULL, NULL, &Timeout);
    ok(Result == 1, "select returned %d\n", Result);
    if (Result != 1)
        return;

    if (!RecvMsg)
    {
        Result = recvfrom(Listener, Data, sizeof(Data), 0, (SOCKADDR *)&From, &FromLen);
        ok(Result == 4, "recvfrom returned %d, error %d\n", Result, WSAGetLastError());
    }
    else
    {
        Msg.name = (SOCKADDR *)&From;
        Msg.namelen = sizeof(From);
        Msg.lpBuffers = &Buffer;
        Msg.dwBufferCount = 1;
        Msg.Control.buf = Control.Bytes;
        Msg.Control.len = sizeof(Control.Bytes);
        Result = RecvMsg(Listener, &Msg, &Bytes, NULL, NULL);
        ok(Result == 0, "WSARecvMsg failed, error %d\n", WSAGetLastError());
        if (Result != 0)
            return;
        ok(Bytes == 4, "Received %lu bytes\n", Bytes);
        ok(Msg.dwFlags == 0, "Unexpected flags %#lx\n", Msg.dwFlags);
    }
    ok(!memcmp(Data, "ping", 4), "Unexpected payload\n");
    ok(From.sin_family == AF_INET && From.sin_addr.s_addr == Dest->sin_addr.s_addr &&
       From.sin_port != 0, "Unexpected sender %s:%u\n", inet_ntoa(From.sin_addr),
       ntohs(From.sin_port));
    if (!RecvMsg)
        return;

    Header = WSA_CMSG_FIRSTHDR(&Msg);
    ok(Header && Msg.Control.len == sizeof(Control.Bytes),
       "Unexpected control length %lu\n", Msg.Control.len);
    if (!Header || Msg.Control.len != sizeof(Control.Bytes))
        return;
    ok(Header->cmsg_level == IPPROTO_IP && Header->cmsg_type == IP_PKTINFO &&
       Header->cmsg_len == WSA_CMSG_LEN(sizeof(IN_PKTINFO)),
       "Unexpected control message level %d, type %d, length %Iu\n",
       Header->cmsg_level, Header->cmsg_type, Header->cmsg_len);
    Info = (PIN_PKTINFO)WSA_CMSG_DATA(Header);
    ok(Info->ipi_addr.s_addr == Dest->sin_addr.s_addr,
       "Unexpected destination %s\n", inet_ntoa(Info->ipi_addr));
    ok(Info->ipi_ifindex != 0, "Missing interface index\n");
    if (GetBestInterface(Dest->sin_addr.s_addr, &Index) == NO_ERROR)
        ok(Info->ipi_ifindex == Index, "Interface %lu, expected %lu\n", Info->ipi_ifindex, Index);
}

START_TEST(recvmsg)
{
    GUID Guid = WSAID_WSARECVMSG;
    LPFN_WSARECVMSG RecvMsg = NULL;
    SOCKET Listener, Sender, Reply;
    SOCKADDR_IN Addr = { 0 };
    INT Length = sizeof(Addr);
    BOOL Enable = TRUE;
    WSADATA Data;
    DWORD Bytes;
    INT Result;

    Result = WSAStartup(MAKEWORD(2, 2), &Data);
    ok(Result == 0, "WSAStartup failed, error %d\n", Result);
    if (Result != 0)
        return;

    Listener = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Reply = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ok(Listener != INVALID_SOCKET && Sender != INVALID_SOCKET && Reply != INVALID_SOCKET,
       "Failed to create UDP sockets, error %d\n", WSAGetLastError());
    if (Listener == INVALID_SOCKET || Sender == INVALID_SOCKET || Reply == INVALID_SOCKET)
        goto Cleanup;

    Result = setsockopt(Listener, SOL_SOCKET, SO_REUSEADDR, (PCHAR)&Enable, sizeof(Enable));
    ok(Result == 0, "SO_REUSEADDR failed, error %d\n", WSAGetLastError());
    Addr.sin_family = AF_INET;
    Result = bind(Listener, (SOCKADDR *)&Addr, sizeof(Addr));
    ok(Result == 0, "Wildcard bind failed, error %d\n", WSAGetLastError());
    if (Result != 0)
        goto Cleanup;
    Result = getsockname(Listener, (SOCKADDR *)&Addr, &Length);
    ok(Result == 0 && Addr.sin_port != 0, "No listener port, error %d\n", WSAGetLastError());
    if (Result != 0 || !Addr.sin_port)
        goto Cleanup;

    Result = setsockopt(Listener, IPPROTO_IP, IP_PKTINFO, (PCHAR)&Enable, sizeof(Enable));
    ok(Result == 0, "IP_PKTINFO failed, error %d\n", WSAGetLastError());
    Result = WSAIoctl(Listener, SIO_GET_EXTENSION_FUNCTION_POINTER, &Guid, sizeof(Guid),
                      &RecvMsg, sizeof(RecvMsg), &Bytes, NULL, NULL);
    ok(Result == 0 && RecvMsg && Bytes == sizeof(RecvMsg),
       "WSARecvMsg lookup failed, error %d\n", WSAGetLastError());
    Addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (Result == 0 && RecvMsg && Bytes == sizeof(RecvMsg))
        TestReceive(Listener, Sender, &Addr, RecvMsg);
    TestReceive(Listener, Sender, &Addr, NULL);

    /* A DHCP server binds a separate reply socket to the incoming interface. */
    Result = setsockopt(Reply, SOL_SOCKET, SO_REUSEADDR, (PCHAR)&Enable, sizeof(Enable));
    ok(Result == 0, "Reply SO_REUSEADDR failed, error %d\n", WSAGetLastError());
    Result = bind(Reply, (SOCKADDR *)&Addr, sizeof(Addr));
    ok(Result == 0, "Reply bind failed, error %d\n", WSAGetLastError());
    if (Result == 0)
    {
        SOCKADDR_IN Bound = { 0 };
        Length = sizeof(Bound);
        Result = getsockname(Reply, (SOCKADDR *)&Bound, &Length);
        ok(Result == 0 && Bound.sin_port == Addr.sin_port &&
           Bound.sin_addr.s_addr == Addr.sin_addr.s_addr,
           "Reply socket bound to %s:%u instead of loopback port %u\n",
           inet_ntoa(Bound.sin_addr), ntohs(Bound.sin_port), ntohs(Addr.sin_port));
        Result = setsockopt(Reply, SOL_SOCKET, SO_BROADCAST, (PCHAR)&Enable, sizeof(Enable));
        ok(Result == 0, "SO_BROADCAST failed, error %d\n", WSAGetLastError());
    }

Cleanup:
    if (Reply != INVALID_SOCKET)
        closesocket(Reply);
    if (Sender != INVALID_SOCKET)
        closesocket(Sender);
    if (Listener != INVALID_SOCKET)
        closesocket(Listener);
    WSACleanup();
}
