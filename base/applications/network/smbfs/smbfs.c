/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Serve a synthetic or SMB2/3 drive through the SMBFS bridge
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include "remote.h"
#include <winioctl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static const char Greeting[] = "Hello from SMBFS!\r\n";
static const struct
{
    ULONG Parent;
    PCWSTR Path;
    ULONG Attributes;
    ULONG Size;
} Nodes[] =
{
    {0, L"", FILE_ATTRIBUTE_DIRECTORY, 0},
    {1, L"hello.txt", FILE_ATTRIBUTE_READONLY, sizeof(Greeting) - 1},
    {1, L"documents", FILE_ATTRIBUTE_DIRECTORY, 0},
    {3, L"documents\\example.bin", FILE_ATTRIBUTE_READONLY, 65573}
};

static HANDLE Stop;

static BOOL WINAPI
ControlHandler(DWORD Event)
{
    return (Event == CTRL_C_EVENT || Event == CTRL_BREAK_EVENT) && SetEvent(Stop);
}

static void
ServeSynthetic(const SMBFS_REQUEST *Request, SMBFS_REPLY *Reply)
{
    ULONG Index, Size, Length;
    ULONGLONG Offset = Request->Offset;
    PCWSTR Path = Request->Path;
    PCWSTR Name;

    if (Request->Operation == SMBFS_CLOSE)
    {
        Reply->Id = Request->Id;
        return;
    }
    if (Request->Operation == SMBFS_READ)
    {
        if ((Request->Id != 2 && Request->Id != 4) || Request->Length > sizeof(Reply->Data))
            return;
        Reply->Id = Request->Id;
        Size = Nodes[Request->Id - 1].Size;
        if (Offset >= Size)
            return;
        Length = min(Request->Length, Size - (ULONG)Offset);
        Reply->Size = Length;
        if (Request->Id == 2)
            memcpy(Reply->Data, Greeting + (ULONG)Offset, Length);
        else
        {
            for (Index = 0; Index < Length; ++Index)
                Reply->Data[Index] = (BYTE)(((ULONG)Offset + Index) % 251);
        }
        return;
    }

    if (Request->Operation == SMBFS_LOOKUP)
    {
        if (*Path == L'\\')
            ++Path;
        for (Index = 0; Index < ARRAYSIZE(Nodes); ++Index)
            if (!_wcsnicmp(Nodes[Index].Path, Path, ARRAYSIZE(Request->Path) - 1))
                break;
    }
    else if (Request->Operation == SMBFS_ENUM && Request->Id)
    {
        for (Index = 0; Index < ARRAYSIZE(Nodes); ++Index)
            if (Nodes[Index].Parent == Request->Id && Offset-- == 0)
                break;
    }
    else
        return;

    if (Index == ARRAYSIZE(Nodes))
        return;
    Name = wcsrchr(Nodes[Index].Path, L'\\');
    Name = Name ? Name + 1 : Nodes[Index].Path;
    if (wcslen(Name) >= ARRAYSIZE(Reply->Name))
        return;
    wcscpy(Reply->Name, Name);
    Reply->Id = Index + 1;
    Reply->Action = 1; /* FILE_OPENED */
    Reply->FileId = Reply->Id;
    Reply->Attributes = Nodes[Index].Attributes;
    Reply->Size = Nodes[Index].Size;
}

int
main(int argc, char **argv)
{
    WCHAR Target[MAX_PATH];
    HANDLE Device = INVALID_HANDLE_VALUE;
    static SMBFS_REQUEST Request;
    static SMBFS_REPLY Reply;
    DWORD Bytes, Wait, ReplyBytes;
    BOOL Writable = FALSE;
    int Result = 1;

    if (QueryDosDeviceW(L"Z:", Target, ARRAYSIZE(Target)) || GetLastError() != ERROR_FILE_NOT_FOUND)
    {
        fputs("SMBFS requires an unused Z: drive.\n", stderr);
        return 1;
    }
    if (argc > 1)
    {
        int Status = MountShare(argc, argv, &Writable);
        if (Status == 2)
            fputs("Usage: smbfs [-U USER [-W DOMAIN] [-e] [--write] SERVER SHARE]\n", stderr);
        if (Status)
            return Status;
    }
    Device = CreateFileW(L"\\\\?\\GLOBALROOT\\Device\\Smbfs", GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (Device == INVALID_HANDLE_VALUE)
        goto Done;
    Stop = CreateEventW(NULL, TRUE, FALSE, L"Local\\SmbfsStop");
    if (!Stop || GetLastError() == ERROR_ALREADY_EXISTS ||
        !SetConsoleCtrlHandler(ControlHandler, TRUE))
        goto Done;
    if (!DeviceIoControl(Device, IOCTL_SMBFS_START, NULL, 0, NULL, 0, &Bytes, NULL) ||
        !DeviceIoControl(Device, Writable ? IOCTL_SMBFS_MOUNT_WRITE : IOCTL_SMBFS_MOUNT,
                         NULL, 0, NULL, 0, &Bytes, NULL))
        goto Done;

    puts("SMBFS mounted Z:");
    fflush(stdout);
    while ((Wait = WaitForSingleObject(Stop, 0)) == WAIT_TIMEOUT)
    {
        if (!DeviceIoControl(Device, IOCTL_SMBFS_GET, NULL, 0, &Request, sizeof(Request),
                             &Bytes, NULL))
            goto Done;
        if (!Bytes)
            continue;
        if (Bytes < SMBFS_REQUEST_HEADER || Request.Length > SMBFS_DATA_SIZE ||
            Bytes - SMBFS_REQUEST_HEADER !=
                (Request.Operation == SMBFS_WRITE ? Request.Length : 0) ||
            Request.Path[ARRAYSIZE(Request.Path) - 1])
        {
            SetLastError(ERROR_INVALID_DATA);
            goto Done;
        }
        if (Request.Operation == SMBFS_POLL)
        {
            SMBFS_CHANGE Change;
            Change.Id = Request.Id;
            Change.Filter = argc > 1 ? PollDirectory(Change.Id) : 0;
            if (Change.Filter &&
                !DeviceIoControl(Device, IOCTL_SMBFS_CHANGED, &Change, sizeof(Change),
                                 NULL, 0, &Bytes, NULL))
                goto Done;
            continue;
        }
        ZeroMemory(&Reply, SMBFS_REPLY_HEADER);
        Reply.Serial = Request.Serial;
        if (argc == 1)
            ServeSynthetic(&Request, &Reply);
        else if (!ServeRemote(&Request, &Reply))
        {
            SetLastError(ERROR_NETNAME_DELETED);
            goto Done;
        }
        ReplyBytes = SMBFS_REPLY_HEADER;
        if (Request.Operation == SMBFS_READ && Reply.Error == SMBFS_OK)
        {
            if (Reply.Size > Request.Length)
            {
                SetLastError(ERROR_INVALID_DATA);
                goto Done;
            }
            ReplyBytes += (DWORD)Reply.Size;
        }
        if (!DeviceIoControl(Device, IOCTL_SMBFS_REPLY, &Reply, ReplyBytes, NULL, 0,
                             &Bytes, NULL))
            goto Done;
    }
    if (Wait == WAIT_OBJECT_0)
        Result = 0;

Done:
    if (Result)
        fprintf(stderr, "SMBFS failed (error %lu)\n", GetLastError());
    if (Device != INVALID_HANDLE_VALUE)
        CloseHandle(Device);
    if (Stop)
    {
        SetConsoleCtrlHandler(ControlHandler, FALSE);
        CloseHandle(Stop);
    }
    if (!UnmountShare())
        Result = 1;
    return Result;
}
