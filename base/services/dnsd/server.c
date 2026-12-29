/*
 * PROJECT:     ReactOS DNS Server
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     LAN DNS listeners and forwarding to an explicit IPv4 resolver
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include "server.h"
#include "wire.h"
#include <ntsecapi.h>
#include <string.h>

#define DNS_MAX_MESSAGE 65535
#define DNS_TIMEOUT_MS 2000

/* A single deadline covers short transfers and the upstream TCP retry. */
static BOOL
WaitSocket(SOCKET Socket, BOOL Write, DWORD Start)
{
    DWORD Elapsed = GetTickCount() - Start;
    struct timeval Timeout;
    fd_set Ready, Failed;

    if (Elapsed >= DNS_TIMEOUT_MS)
        return FALSE;
    Timeout.tv_sec = (DNS_TIMEOUT_MS - Elapsed) / 1000;
    Timeout.tv_usec = ((DNS_TIMEOUT_MS - Elapsed) % 1000) * 1000;
    FD_ZERO(&Ready);
    FD_SET(Socket, &Ready);
    Failed = Ready;
    return select(0, Write ? NULL : &Ready, Write ? &Ready : NULL, &Failed, &Timeout) == 1 &&
           FD_ISSET(Socket, &Ready);
}

static BOOL
Transfer(SOCKET Socket, BOOL Write, BYTE *Data, INT Size, DWORD Start)
{
    while (Size > 0)
    {
        INT Count;

        if (!WaitSocket(Socket, Write, Start))
            return FALSE;
        Count = Write ? send(Socket, (CHAR *)Data, Size, 0) :
                        recv(Socket, (CHAR *)Data, Size, 0);
        if (Count == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK)
            continue;
        if (Count <= 0)
            return FALSE;
        Data += Count;
        Size -= Count;
    }
    return TRUE;
}

static INT
TcpRead(SOCKET Socket, BYTE *Data, DWORD Start)
{
    USHORT Length;

    if (!Transfer(Socket, FALSE, (BYTE *)&Length, sizeof(Length), Start))
        return 0;
    Length = ntohs(Length);
    return Transfer(Socket, FALSE, Data, Length, Start) ? Length : 0;
}

static BOOL
TcpWrite(SOCKET Socket, BYTE *Data, INT Size, DWORD Start)
{
    USHORT Length = htons((USHORT)Size);

    return Transfer(Socket, TRUE, (BYTE *)&Length, sizeof(Length), Start) &&
           Transfer(Socket, TRUE, Data, Size, Start);
}

static INT
Exchange(const SOCKADDR_IN *Upstream, BOOL Tcp, BYTE *Query, INT Size, BYTE *Reply, DWORD Start)
{
    SOCKET Socket = socket(AF_INET, Tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    ULONG Nonblocking = 1;
    INT Length = 0;

    if (Socket == INVALID_SOCKET)
        return 0;
    if (ioctlsocket(Socket, FIONBIO, &Nonblocking))
        goto Done;
    if (connect(Socket, (const SOCKADDR *)Upstream, sizeof(*Upstream)) &&
        (WSAGetLastError() != WSAEWOULDBLOCK || !WaitSocket(Socket, TRUE, Start)))
        goto Done;

    if (Tcp)
    {
        if (TcpWrite(Socket, Query, Size, Start))
        {
            Length = TcpRead(Socket, Reply, Start);
            if (!DnsResponse(Reply, Length, Query, Size) || (Reply[2] & 2))
                Length = 0;
        }
    }
    else if (send(Socket, (CHAR *)Query, Size, 0) == Size)
    {
        while (WaitSocket(Socket, FALSE, Start))
        {
            SOCKADDR_IN Peer;
            INT PeerSize = sizeof(Peer);
            INT Count = recvfrom(Socket, (CHAR *)Reply, DNS_MAX_MESSAGE, 0,
                                 (SOCKADDR *)&Peer, &PeerSize);

            if (Count == SOCKET_ERROR)
                break;
            if (PeerSize == sizeof(Peer) && Peer.sin_family == AF_INET &&
                Peer.sin_addr.s_addr == Upstream->sin_addr.s_addr &&
                Peer.sin_port == Upstream->sin_port && DnsResponse(Reply, Count, Query, Size))
            {
                Length = Count;
                break;
            }
        }
    }
Done:
    closesocket(Socket);
    return Length;
}

static INT
Resolve(const SOCKADDR_IN *Upstream, BOOL Tcp, BYTE *Query, INT Size, BYTE *Reply)
{
    DNS_QUESTION Question;
    CHAR PtrName[256] = {0};
    ULONG Address = 0, Ttl = 0;
    BYTE Id[2];
    INT Length = 0;

    if (Size < 12 || !DnsQuestion(Query, Size, &Question))
        return 0;
    if (Question.Class != 1)
        return DnsAnswer(Query, Size, Reply, DNS_MAX_MESSAGE, 5, 0, NULL, 0);
    if (DnsLookup(Question.Name, Question.Type, &Address, PtrName, &Ttl))
    {
        Length = DnsAnswer(Query, Size, Reply, DNS_MAX_MESSAGE, Ttl ? 0 : 3,
                           Address, PtrName[0] ? PtrName : NULL, Ttl);
    }
    else
    {
        DWORD Start = GetTickCount();

        memcpy(Id, Query, sizeof(Id));
        if (RtlGenRandom(Query, sizeof(Id)))
        {
            Length = Exchange(Upstream, Tcp, Query, Size, Reply, Start);
            if (!Tcp && Length && (Reply[2] & 2))
                Length = Exchange(Upstream, TRUE, Query, Size, Reply, Start);
        }
        memcpy(Query, Id, sizeof(Id));
        if (!Length)
            return DnsAnswer(Query, Size, Reply, DNS_MAX_MESSAGE, 2, 0, NULL, 0);
        memcpy(Reply, Id, sizeof(Id));
    }

    if (!Tcp && Length > min(Question.UdpSize, 1232))
    {
        /* Request a TCP retry without splitting a resource record. */
        Length = DnsAnswer(Query, Size, Reply, DNS_MAX_MESSAGE, 0, 0, NULL, 0);
        if (Length)
            Reply[2] |= 2;
    }
    return Length;
}

static SOCKET
OpenListener(const SOCKADDR_IN *Address, INT Type)
{
    SOCKET Socket = socket(AF_INET, Type, 0);
    BOOL Exclusive = TRUE;
    ULONG Nonblocking = 1;

    if (Socket == INVALID_SOCKET)
        return INVALID_SOCKET;
    if ((setsockopt(Socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (CHAR *)&Exclusive,
                    sizeof(Exclusive)) && WSAGetLastError() != WSAENOPROTOOPT) ||
        ioctlsocket(Socket, FIONBIO, &Nonblocking) ||
        bind(Socket, (const SOCKADDR *)Address, sizeof(*Address)) ||
        (Type == SOCK_STREAM && listen(Socket, SOMAXCONN)))
    {
        INT Error = WSAGetLastError();
        closesocket(Socket);
        WSASetLastError(Error);
        return INVALID_SOCKET;
    }
    return Socket;
}

DWORD
DnsRun(HANDLE Stop, const SOCKADDR_IN *Listen, const SOCKADDR_IN *Upstream)
{
    SOCKET Udp, Tcp;
    BYTE *Query, *Reply;
    DWORD Status = ERROR_SUCCESS;

    if (Listen->sin_family != AF_INET || Upstream->sin_family != AF_INET ||
        !Listen->sin_addr.s_addr || !Listen->sin_port ||
        !Upstream->sin_addr.s_addr || !Upstream->sin_port ||
        (Listen->sin_addr.s_addr == Upstream->sin_addr.s_addr &&
         Listen->sin_port == Upstream->sin_port))
        return ERROR_INVALID_PARAMETER;

    Udp = OpenListener(Listen, SOCK_DGRAM);
    if (Udp == INVALID_SOCKET)
        return WSAGetLastError();
    Tcp = OpenListener(Listen, SOCK_STREAM);
    if (Tcp == INVALID_SOCKET)
    {
        Status = WSAGetLastError();
        closesocket(Udp);
        return Status;
    }

    Query = HeapAlloc(GetProcessHeap(), 0, 2 * DNS_MAX_MESSAGE);
    if (!Query)
    {
        Status = ERROR_NOT_ENOUGH_MEMORY;
        goto Done;
    }
    Reply = Query + DNS_MAX_MESSAGE;
    LanReady();
    /* shortcut: serialize requests until concurrent LAN load warrants a worker pool. */
    while (WaitForSingleObject(Stop, 0) == WAIT_TIMEOUT)
    {
        fd_set Read;
        struct timeval Timeout = {0, 200000};
        SOCKADDR_IN Peer;
        INT PeerSize = sizeof(Peer), Size;

        FD_ZERO(&Read);
        FD_SET(Udp, &Read);
        FD_SET(Tcp, &Read);
        if (select(0, &Read, NULL, NULL, &Timeout) == SOCKET_ERROR)
        {
            Status = WSAGetLastError();
            break;
        }
        if (FD_ISSET(Udp, &Read))
        {
            Size = recvfrom(Udp, (CHAR *)Query, DNS_MAX_MESSAGE, 0,
                            (SOCKADDR *)&Peer, &PeerSize);
            if (Size > 0 && PeerSize == sizeof(Peer) && Peer.sin_family == AF_INET &&
                DnsClientAllowed(Peer.sin_addr.s_addr))
            {
                Size = Resolve(Upstream, FALSE, Query, Size, Reply);
                if (Size)
                    sendto(Udp, (CHAR *)Reply, Size, 0, (SOCKADDR *)&Peer, PeerSize);
            }
        }
        if (FD_ISSET(Tcp, &Read) && WaitForSingleObject(Stop, 0) == WAIT_TIMEOUT)
        {
            SOCKET Client;
            ULONG Nonblocking = 1;

            PeerSize = sizeof(Peer);
            Client = accept(Tcp, (SOCKADDR *)&Peer, &PeerSize);
            if (Client == INVALID_SOCKET)
                continue;
            if (PeerSize == sizeof(Peer) && Peer.sin_family == AF_INET &&
                DnsClientAllowed(Peer.sin_addr.s_addr) &&
                !ioctlsocket(Client, FIONBIO, &Nonblocking))
            {
                Size = TcpRead(Client, Query, GetTickCount());
                Size = Resolve(Upstream, TRUE, Query, Size, Reply);
                if (Size)
                    TcpWrite(Client, Reply, Size, GetTickCount());
            }
            closesocket(Client);
        }
    }
    HeapFree(GetProcessHeap(), 0, Query);
Done:
    closesocket(Tcp);
    closesocket(Udp);
    return Status;
}
