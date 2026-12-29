/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Test completion notification modes on an overlapped TCP listener
 * COPYRIGHT:   Copyright 2026 Samuel Serapion
 */

#include "ws2_32.h"

#ifndef FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
#define FILE_SKIP_COMPLETION_PORT_ON_SUCCESS 0x1
#define FILE_SKIP_SET_EVENT_ON_HANDLE        0x2
#endif

START_TEST(socket_completion)
{
    BOOL (WINAPI *SetModes)(HANDLE, UCHAR);
    WSAPROTOCOL_INFOW Protocol;
    INT Length = sizeof(Protocol);
    struct sockaddr_in Address = {0};
    WSADATA Data;
    SOCKET Socket;
    HANDLE Port = NULL, Result;
    ULONG Nonblocking = 1;
    DWORD Error;
    BOOL Success;
    INT Ret;

    SetModes = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                     "SetFileCompletionNotificationModes");
    Ret = WSAStartup(MAKEWORD(2, 2), &Data);
    ok(Ret == 0, "WSAStartup failed: %d\n", Ret);
    if (Ret)
        return;

    Socket = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
    ok(Socket != INVALID_SOCKET, "WSASocketW failed: %d\n", WSAGetLastError());
    if (Socket == INVALID_SOCKET)
        goto Cleanup;

    Ret = getsockopt(Socket, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&Protocol, &Length);
    ok(Ret == 0, "SO_PROTOCOL_INFOW failed: %d\n", WSAGetLastError());
    if (Ret)
        goto Cleanup;

    Ret = ioctlsocket(Socket, FIONBIO, &Nonblocking);
    ok(Ret == 0, "FIONBIO failed: %d\n", WSAGetLastError());
    Success = SetHandleInformation((HANDLE)Socket, HANDLE_FLAG_INHERIT, 0);
    ok(Success, "SetHandleInformation failed: %lu\n", GetLastError());

    Port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    ok(Port != NULL, "Creating completion port failed: %lu\n", GetLastError());
    if (!Port)
        goto Cleanup;
    Result = CreateIoCompletionPort((HANDLE)Socket, Port, Socket, 0);
    ok(Result == Port, "Associating socket failed: %lu\n", GetLastError());
    if (Result != Port)
        goto Cleanup;

    /* Applications can configure both modes before binding an IFS socket. */
    if (!SetModes)
        win_skip("SetFileCompletionNotificationModes is unavailable\n");
    else if (!(Protocol.dwServiceFlags1 & XP1_IFS_HANDLES))
        skip("Provider does not return IFS handles\n");
    else
    {
        Success = SetModes((HANDLE)Socket, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS |
                                           FILE_SKIP_SET_EVENT_ON_HANDLE);
        Error = Success ? ERROR_SUCCESS : GetLastError();
        trace("SetFileCompletionNotificationModes(3): success %d, error %lu\n", Success, Error);
        ok(Success, "SetFileCompletionNotificationModes failed: %lu\n", Error);
    }

    Address.sin_family = AF_INET;
    Address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    Ret = bind(Socket, (struct sockaddr *)&Address, sizeof(Address));
    ok(Ret == 0, "bind failed: %d\n", WSAGetLastError());
    if (!Ret)
    {
        Ret = listen(Socket, SOMAXCONN);
        ok(Ret == 0, "listen failed: %d\n", WSAGetLastError());
    }

Cleanup:
    if (Socket != INVALID_SOCKET)
        closesocket(Socket);
    if (Port)
        CloseHandle(Port);
    WSACleanup();
}
