/*
 * PROJECT:     ReactOS API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Check UDP receive queues, sender information and socket lifetime
 * COPYRIGHT:   Copyright 2026 Samuel Serapion <samcharly@hotmail.com>
 */

#include "ws2_32.h"

static BOOL
WaitReadable(SOCKET Socket, const char *What)
{
    struct timeval Timeout = {2, 0};
    fd_set Readable;
    int Ret;

    FD_ZERO(&Readable);
    FD_SET(Socket, &Readable);
    Ret = select(0, &Readable, NULL, NULL, &Timeout);
    ok(Ret == 1, "%s: select returned %d\n", What, Ret);
    return Ret == 1;
}

static void
TestQueue(int Window, int Size, int Count, BOOL Peek, BOOL Pending)
{
    static char Data[65507], Buffer[65508];
    SOCKADDR_IN Address = {0}, Source = {0}, Local;
    SOCKET Sender, Receiver;
    int Length = sizeof(Address), FromLength = sizeof(Source);
    int Ret, Error, i, Requested = Window, Actual = 0, OptLen = sizeof(Actual);
    int Index;
    BOOL Seen[32] = {FALSE};
    ULONG NonBlocking = 1, Available = 0;
    DWORD Bytes, Flags = 0, Start;
    WSABUF Buf = {sizeof(Buffer), Buffer};
    static WSAOVERLAPPED Overlapped;
    BOOL InFlight = FALSE;

    trace("window %d, %d x %d bytes, peek %d, pending %d\n",
          Window, Count, Size, Peek, Pending);
    Sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Address.sin_family = AF_INET;
    Address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (Sender == INVALID_SOCKET || Receiver == INVALID_SOCKET ||
        bind(Sender, (SOCKADDR *)&Address, Length) ||
        getsockname(Sender, (SOCKADDR *)&Local, &Length) ||
        (!Pending && setsockopt(Receiver, SOL_SOCKET, SO_RCVBUF, (char *)&Window, sizeof(Window))) ||
        bind(Receiver, (SOCKADDR *)&Address, Length) ||
        (Pending && setsockopt(Receiver, SOL_SOCKET, SO_RCVBUF, (char *)&Window, sizeof(Window))) ||
        getsockname(Receiver, (SOCKADDR *)&Address, &Length) ||
        ioctlsocket(Receiver, FIONBIO, &NonBlocking))
    {
        ok(0, "Socket setup failed: %d\n", WSAGetLastError());
        goto done;
    }

    ok(Window == Requested, "setsockopt modified %d to %d\n", Requested, Window);
    Ret = getsockopt(Receiver, SOL_SOCKET, SO_RCVBUF, (char *)&Actual, &OptLen);
    ok(!Ret && Actual == Requested, "SO_RCVBUF returned %d, got %d, expected %d\n",
       Ret, Actual, Requested);

    if (Pending)
    {
        ZeroMemory(&Overlapped, sizeof(Overlapped));
        Overlapped.hEvent = WSACreateEvent();
        ok(Overlapped.hEvent != NULL, "WSACreateEvent failed: %d\n", WSAGetLastError());
        if (!Overlapped.hEvent)
            goto done;

        memset(Buffer, 0xcc, sizeof(Buffer));
        Ret = WSARecvFrom(Receiver, &Buf, 1, NULL, &Flags, (SOCKADDR *)&Source,
                          &FromLength, &Overlapped, NULL);
        Error = WSAGetLastError();
        InFlight = Ret == SOCKET_ERROR && Error == WSA_IO_PENDING;
        ok(InFlight, "Expected a pending receive, got %d, error %d\n", Ret, Error);
        if (!InFlight)
            goto done;
    }

    for (i = 0; i < Count; i++)
    {
        memset(Data, 'A' + i, Size);
        if (Size)
            Data[Size - 1] = (char)i;
        Ret = sendto(Sender, Data, Size, 0, (SOCKADDR *)&Address, Length);
        ok(Ret == Size, "sendto returned %d, expected %d\n", Ret, Size);
        if (Ret != Size)
            goto done;
    }

    if (Count == 2)
    {
        /* Wait for both datagrams to be queued before consuming either. */
        Start = GetTickCount();
        do
        {
            Ret = ioctlsocket(Receiver, FIONREAD, &Available);
            if (Ret || Available == Count * Size)
                break;
            Sleep(10);
        } while (GetTickCount() - Start < 2000);
        ok(!Ret && Available == Count * Size, "FIONREAD returned %d, %lu bytes\n",
           Ret, Available);
    }

    for (i = 0; i < Count; i++)
    {
        if (Pending)
        {
            Ret = WaitForSingleObject(Overlapped.hEvent, 2000);
            ok(Ret == WAIT_OBJECT_0, "Receive wait returned %d\n", Ret);
            if (Ret != WAIT_OBJECT_0)
                goto done;
            InFlight = FALSE;
            Ret = WSAGetOverlappedResult(Receiver, &Overlapped, &Bytes, FALSE, &Flags);
            ok(Ret, "WSAGetOverlappedResult failed: %d\n", WSAGetLastError());
            if (!Ret)
                goto done;
            Ret = Bytes;
        }
        else
        {
            if (!WaitReadable(Receiver, "data"))
                goto done;
            if (Peek)
            {
                int j;
                for (j = 0; j < 2; ++j)
                {
                    memset(Buffer, 0xcc, sizeof(Buffer));
                    Ret = recv(Receiver, Buffer, sizeof(Buffer), MSG_PEEK);
                    ok(Ret == Size && !memcmp(Data, Buffer, Size),
                       "Peek %d returned %d, expected %d bytes\n", j, Ret, Size);
                    Ret = ioctlsocket(Receiver, FIONREAD, &Available);
                    /* An empty datagram is readable and counts as one byte. */
                    ok(!Ret && Available == (Size ? Size : 1),
                       "After peek %d: %lu bytes\n", j, Available);
                }
            }
            memset(Buffer, 0xcc, sizeof(Buffer));
            if (Count > 1)
                Ret = recv(Receiver, Buffer, sizeof(Buffer), 0);
            else
                Ret = recvfrom(Receiver, Buffer, sizeof(Buffer), 0,
                               (SOCKADDR *)&Source, &FromLength);
        }
        Index = i;
        if (Count > 2 && Ret == Size)
        {
            /* Concurrent receive workers may deliver a burst out of order. */
            Index = Buffer[0] - 'A';
            if (Index < 0 || Index >= Count || Index >= ARRAYSIZE(Seen) || Seen[Index])
            {
                ok(0, "Invalid or duplicate datagram %d at position %d\n", Index, i);
                goto done;
            }
            Seen[Index] = TRUE;
        }
        memset(Data, 'A' + Index, Size);
        if (Size)
            Data[Size - 1] = (char)Index;
        ok(Ret == Size && !memcmp(Data, Buffer, Size),
           "Datagram %d: got %d bytes, expected %d with matching data\n", i, Ret, Size);
        if (Ret != Size)
            goto done;
    }

    if (Count == 1)
    {
        ok(FromLength == sizeof(Source) && Source.sin_family == AF_INET &&
           Source.sin_addr.s_addr == Local.sin_addr.s_addr && Source.sin_port == Local.sin_port,
           "Source length %d, family %d, address %08lx, port %u, expected port %u\n",
           FromLength, Source.sin_family, ntohl(Source.sin_addr.s_addr),
           ntohs(Source.sin_port), ntohs(Local.sin_port));
    }

    /* Send only after the queue has been drained. */
    Ret = sendto(Sender, "!", 1, 0, (SOCKADDR *)&Address, Length);
    ok(Ret == 1, "Marker send returned %d\n", Ret);
    if (Ret == 1 && WaitReadable(Receiver, "marker"))
    {
        Ret = recv(Receiver, Buffer, sizeof(Buffer), 0);
        ok(Ret == 1 && Buffer[0] == '!', "Unexpected marker, got %d bytes\n", Ret);
    }

done:
    if (Receiver != INVALID_SOCKET)
        closesocket(Receiver);
    if (Sender != INVALID_SOCKET)
        closesocket(Sender);
    if (InFlight)
        WaitForSingleObject(Overlapped.hEvent, 2000);
    if (Pending && Overlapped.hEvent)
        WSACloseEvent(Overlapped.hEvent);
}

static void
TestResize(void)
{
    static char Data[8192], Buffer[8192];
    SOCKADDR_IN Address = {0}, Local, Source;
    SOCKET Sender, Receiver;
    int Length = sizeof(Address), Window = 8192, Ret;
    ULONG Available = 0, NonBlocking = 1;
    DWORD Start;

    Sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Address.sin_family = AF_INET;
    Address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (Sender == INVALID_SOCKET || Receiver == INVALID_SOCKET ||
        bind(Sender, (SOCKADDR *)&Address, Length) ||
        getsockname(Sender, (SOCKADDR *)&Local, &Length) ||
        setsockopt(Receiver, SOL_SOCKET, SO_RCVBUF, (char *)&Window, sizeof(Window)) ||
        bind(Receiver, (SOCKADDR *)&Address, Length) ||
        getsockname(Receiver, (SOCKADDR *)&Address, &Length) ||
        ioctlsocket(Receiver, FIONBIO, &NonBlocking))
    {
        ok(0, "Socket setup failed: %d\n", WSAGetLastError());
        goto done;
    }

    memset(Data, 'Q', sizeof(Data));
    Ret = sendto(Sender, Data, sizeof(Data), 0, (SOCKADDR *)&Address, Length);
    ok(Ret == sizeof(Data), "sendto returned %d\n", Ret);
    if (!WaitReadable(Receiver, "before resize"))
        goto done;

    Window = 4096;
    Ret = setsockopt(Receiver, SOL_SOCKET, SO_RCVBUF, (char *)&Window, sizeof(Window));
    ok(!Ret, "Shrink failed: %d\n", WSAGetLastError());
    Ret = ioctlsocket(Receiver, FIONREAD, &Available);
    ok(!Ret && Available == 4096, "After shrink: %lu bytes\n", Available);

    Window = 262144;
    Ret = setsockopt(Receiver, SOL_SOCKET, SO_RCVBUF, (char *)&Window, sizeof(Window));
    ok(!Ret && Window == 262144, "Grow returned %d, argument %d\n", Ret, Window);
    Length = sizeof(Window);
    Ret = getsockopt(Receiver, SOL_SOCKET, SO_RCVBUF, (char *)&Window, &Length);
    ok(!Ret && Window == 262144, "Post-bind receive size: %d\n", Window);
    Length = sizeof(Address);
    /* Queue the marker from a different source port. */
    ok(Local.sin_port != Address.sin_port, "Sender ports must differ\n");
    Ret = sendto(Receiver, "!", 1, 0, (SOCKADDR *)&Address, Length);
    ok(Ret == 1, "Marker send returned %d\n", Ret);
    Start = GetTickCount();
    do
    {
        Ret = ioctlsocket(Receiver, FIONREAD, &Available);
        if (Ret || Available == sizeof(Data) + 1)
            break;
        Sleep(10);
    } while (GetTickCount() - Start < 2000);
    ok(!Ret && Available == sizeof(Data) + 1, "After grow: %lu bytes\n", Available);

    ZeroMemory(&Source, sizeof(Source));
    Length = sizeof(Source);
    Ret = recvfrom(Receiver, Buffer, sizeof(Buffer), 0, (SOCKADDR *)&Source, &Length);
    ok(Source.sin_port == Local.sin_port && Source.sin_addr.s_addr == Local.sin_addr.s_addr,
       "Wrong data source port %u, expected %u\n", ntohs(Source.sin_port), ntohs(Local.sin_port));
    ok(Ret == sizeof(Data) && !memcmp(Data, Buffer, sizeof(Data)), "Queued data: %d\n", Ret);
    ZeroMemory(&Source, sizeof(Source));
    Length = sizeof(Source);
    Ret = recvfrom(Receiver, Buffer, sizeof(Buffer), 0, (SOCKADDR *)&Source, &Length);
    ok(Source.sin_port == Address.sin_port && Source.sin_addr.s_addr == Address.sin_addr.s_addr,
       "Wrong marker source port %u, expected %u\n",
       ntohs(Source.sin_port), ntohs(Address.sin_port));
    ok(Ret == 1 && Buffer[0] == '!', "Queued marker: %d\n", Ret);

    /* Change the limit after draining the queue, then close a full queue. */
    Window = 8192;
    Ret = setsockopt(Receiver, SOL_SOCKET, SO_RCVBUF, (char *)&Window, sizeof(Window));
    ok(!Ret, "Resize after drain failed: %d\n", WSAGetLastError());
    Ret = sendto(Sender, Data, sizeof(Data), 0, (SOCKADDR *)&Address, Length);
    ok(Ret == sizeof(Data), "Final send returned %d\n", Ret);
    if (WaitReadable(Receiver, "full queue"))
    {
        Ret = recv(Receiver, Buffer, sizeof(Buffer), MSG_PEEK);
        ok(Ret == sizeof(Data) && !memcmp(Data, Buffer, sizeof(Data)), "Peek: %d\n", Ret);
    }

done:
    if (Receiver != INVALID_SOCKET)
        closesocket(Receiver);
    if (Sender != INVALID_SOCKET)
        closesocket(Sender);
}

static void
TestSharedBind(int CloseIndex)
{
    SOCKADDR_IN Address = {0};
    SOCKET Sockets[2], Sender;
    int Length = sizeof(Address), Reuse = 1, Ret, i;
    static WSAOVERLAPPED Overlapped;
    static char Byte;
    WSABUF Buffer = {1, &Byte};
    DWORD Flags = 0;
    int Error;
    fd_set Readable;
    struct timeval Timeout = {2, 0};

    Address.sin_family = AF_INET;
    Address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    Sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Sockets[0] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Sockets[1] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    for (i = 0; i < 2; ++i)
    {
        if (Sockets[i] == INVALID_SOCKET ||
            setsockopt(Sockets[i], SOL_SOCKET, SO_REUSEADDR, (char *)&Reuse, sizeof(Reuse)) ||
            bind(Sockets[i], (SOCKADDR *)&Address, Length) ||
            getsockname(Sockets[i], (SOCKADDR *)&Address, &Length))
        {
            ok(0, "Shared bind %d failed: %d\n", i, WSAGetLastError());
            goto done;
        }
    }

    if (CloseIndex < 0)
    {
        /* Check the number of copies without depending on which socket wins. */
        Ret = sendto(Sender, "S", 1, 0, (SOCKADDR *)&Address, Length);
        ok(Ret == 1, "Shared send returned %d\n", Ret);
        FD_ZERO(&Readable);
        FD_SET(Sockets[0], &Readable);
        FD_SET(Sockets[1], &Readable);
        Ret = select(0, &Readable, NULL, NULL, &Timeout);
        ok(Ret == 1, "Expected one shared unicast receiver, got %d\n", Ret);
        if (Ret <= 0)
            goto done;
        i = FD_ISSET(Sockets[0], &Readable) ? 0 : 1;
        trace("Shared unicast received by socket %d of 0 and 1\n", i);
        Ret = recv(Sockets[i], &Byte, 1, 0);
        ok(Ret == 1 && Byte == 'S', "Shared receiver %d returned %d\n", i, Ret);
        FD_ZERO(&Readable);
        FD_SET(Sockets[0], &Readable);
        FD_SET(Sockets[1], &Readable);
        Timeout.tv_sec = 0;
        Timeout.tv_usec = 100000;
        Ret = select(0, &Readable, NULL, NULL, &Timeout);
        ok(!Ret, "Unexpected duplicate unicast, select returned %d\n", Ret);
        goto done;
    }

    /* Closing a socket with a pending receive must leave its peer usable. */
    ZeroMemory(&Overlapped, sizeof(Overlapped));
    Overlapped.hEvent = WSACreateEvent();
    ok(Overlapped.hEvent != NULL, "WSACreateEvent failed: %d\n", WSAGetLastError());
    if (!Overlapped.hEvent)
        goto done;
    Ret = WSARecvFrom(Sockets[CloseIndex], &Buffer, 1, NULL, &Flags, NULL, NULL,
                      &Overlapped, NULL);
    Error = WSAGetLastError();
    ok(Ret == SOCKET_ERROR && Error == WSA_IO_PENDING,
       "Expected a pending receive, got %d, error %d\n", Ret, Error);
    Ret = closesocket(Sockets[CloseIndex]);
    ok(!Ret, "closesocket failed: %d\n", WSAGetLastError());
    Sockets[CloseIndex] = INVALID_SOCKET;
    Ret = WaitForSingleObject(Overlapped.hEvent, 2000);
    ok(Ret == WAIT_OBJECT_0, "Cancelled receive wait returned %d\n", Ret);
    if (Ret == WAIT_OBJECT_0)
        ok(Overlapped.Internal == STATUS_CANCELLED, "Cancel status %Ix\n", Overlapped.Internal);
    WSACloseEvent(Overlapped.hEvent);
    if (Ret != WAIT_OBJECT_0)
        goto done;

    Ret = sendto(Sender, "X", 1, 0, (SOCKADDR *)&Address, Length);
    ok(Ret == 1, "Send returned %d, error %d\n", Ret, WSAGetLastError());
    if (Ret == 1 && WaitReadable(Sockets[1 - CloseIndex], "shared socket"))
    {
        Ret = recv(Sockets[1 - CloseIndex], &Byte, 1, 0);
        ok(Ret == 1 && Byte == 'X', "Expected one byte, got %d\n", Ret);
    }

done:
    if (Sender != INVALID_SOCKET)
        closesocket(Sender);
    for (i = 0; i < 2; ++i)
        if (Sockets[i] != INVALID_SOCKET)
            closesocket(Sockets[i]);
}

typedef struct
{
    SOCKET Sender;
    SOCKADDR_IN Address;
    LONG Stop;
    LONG Sent;
} SEND_CONTEXT;

static DWORD WINAPI
SendLoop(void *Parameter)
{
    SEND_CONTEXT *Context = Parameter;
    DWORD Start = GetTickCount();

    while (!InterlockedCompareExchange(&Context->Stop, 0, 0) &&
           GetTickCount() - Start < 5000)
    {
        if (sendto(Context->Sender, "X", 1, 0, (SOCKADDR *)&Context->Address,
                   sizeof(Context->Address)) != 1)
            return WSAGetLastError();
        if (!(InterlockedIncrement(&Context->Sent) % 16))
            Sleep(1);
    }
    return 0;
}

static void
TestReceiveLifetime(BOOL Shutdown)
{
    static SEND_CONTEXT Contexts[2];
    SEND_CONTEXT *Context = &Contexts[!!Shutdown];
    SOCKET Receiver;
    HANDLE Thread;
    ULONG NonBlocking = 1;
    DWORD ExitCode, Start;
    int Length = sizeof(Context->Address), Ret, Error;
    LONG Sent;
    char Byte;

    ZeroMemory(Context, sizeof(*Context));
    Receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Context->Sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Context->Address.sin_family = AF_INET;
    Context->Address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (Receiver == INVALID_SOCKET || Context->Sender == INVALID_SOCKET ||
        bind(Receiver, (SOCKADDR *)&Context->Address, Length) ||
        getsockname(Receiver, (SOCKADDR *)&Context->Address, &Length) ||
        ioctlsocket(Receiver, FIONBIO, &NonBlocking))
    {
        ok(0, "Socket setup failed: %d\n", WSAGetLastError());
        goto done;
    }

    Thread = CreateThread(NULL, 0, SendLoop, Context, 0, NULL);
    ok(Thread != NULL, "CreateThread failed: %lu\n", GetLastError());
    if (!Thread)
        goto done;

    if (WaitReadable(Receiver, "continuous send"))
    {
        Ret = recv(Receiver, &Byte, 1, 0);
        ok(Ret == 1 && Byte == 'X', "Initial receive returned %d\n", Ret);
        if (Shutdown)
        {
            Ret = shutdown(Receiver, SD_RECEIVE);
            ok(!Ret, "shutdown failed: %d\n", WSAGetLastError());
        }
        else
        {
            Ret = closesocket(Receiver);
            ok(!Ret, "Close failed: %d\n", WSAGetLastError());
            Receiver = INVALID_SOCKET;
        }

        /* Make sure traffic continued across shutdown or close. */
        Sent = InterlockedCompareExchange(&Context->Sent, 0, 0);
        Start = GetTickCount();
        while (InterlockedCompareExchange(&Context->Sent, 0, 0) <= Sent &&
               GetTickCount() - Start < 2000)
            Sleep(1);
        ok(InterlockedCompareExchange(&Context->Sent, 0, 0) > Sent,
           "Sender stopped after %ld datagrams\n", Sent);
        if (Shutdown)
        {
            Ret = recv(Receiver, &Byte, 1, 0);
            Error = WSAGetLastError();
            ok(Ret == SOCKET_ERROR && Error == WSAESHUTDOWN,
               "recv after shutdown returned %d, error %d\n", Ret, Error);
            Ret = recvfrom(Receiver, &Byte, 1, 0, NULL, NULL);
            Error = WSAGetLastError();
            ok(Ret == SOCKET_ERROR && Error == WSAESHUTDOWN,
               "recvfrom after shutdown returned %d, error %d\n", Ret, Error);
        }
    }

    InterlockedExchange(&Context->Stop, 1);
    Ret = WaitForSingleObject(Thread, 6000);
    ok(Ret == WAIT_OBJECT_0, "Sender wait returned %d\n", Ret);
    ExitCode = STILL_ACTIVE;
    ok(GetExitCodeThread(Thread, &ExitCode) && !ExitCode, "Sender exited with %lu\n", ExitCode);
    CloseHandle(Thread);

done:
    if (Receiver != INVALID_SOCKET)
        closesocket(Receiver);
    if (Context->Sender != INVALID_SOCKET)
        closesocket(Context->Sender);
}

START_TEST(udpqueue)
{
    WSADATA Data;
    int Ret = WSAStartup(MAKEWORD(2, 2), &Data);

    ok(!Ret, "WSAStartup returned %d\n", Ret);
    if (Ret)
        return;

    TestQueue(8192, 8191, 1, FALSE, FALSE);
    TestQueue(8192, 8192, 1, FALSE, FALSE);
    TestQueue(8192, 4096, 2, FALSE, FALSE);
    TestQueue(4096, 4096, 1, TRUE, FALSE);
    TestQueue(8192, 8192, 1, FALSE, TRUE);
    TestQueue(262144, 8193, 1, FALSE, FALSE);
    TestQueue(262144, 32768, 1, FALSE, FALSE);
    TestQueue(262144, 32768, 1, FALSE, TRUE);
    TestQueue(262144, 32768, 2, FALSE, FALSE);
    TestQueue(8192, 8193, 1, FALSE, FALSE);
    TestQueue(8192, 65507, 1, FALSE, FALSE);
    TestQueue(262144, 65507, 1, FALSE, FALSE);
    TestQueue(262144, 65507, 1, FALSE, TRUE);
    TestQueue(8192, 0, 1, TRUE, FALSE);
    TestQueue(8192, 0, 1, FALSE, TRUE);
    TestQueue(65536, 64, 32, FALSE, FALSE);
    TestResize();
    TestSharedBind(-1);
    TestSharedBind(0);
    TestSharedBind(1);
    TestReceiveLifetime(TRUE);
    TestReceiveLifetime(FALSE);
    WSACleanup();
}
