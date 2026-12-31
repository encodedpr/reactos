/*
 * PROJECT:     ReactOS
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Read-only SMBFS redirector
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#pragma once

#define SMBFS_IOCTL(n) CTL_CODE(FILE_DEVICE_NETWORK_FILE_SYSTEM, n, METHOD_BUFFERED, \
                                FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SMBFS_START SMBFS_IOCTL(0x800)
#define IOCTL_SMBFS_MOUNT SMBFS_IOCTL(0x801)
#define IOCTL_SMBFS_GET   SMBFS_IOCTL(0x802)
#define IOCTL_SMBFS_REPLY SMBFS_IOCTL(0x803)

enum { SMBFS_LOOKUP, SMBFS_ENUM, SMBFS_READ, SMBFS_CLOSE };
enum { SMBFS_OK, SMBFS_DENIED, SMBFS_IO_ERROR, SMBFS_BUSY, SMBFS_BAD_NAME, SMBFS_SHARING };

typedef struct
{
    ULONG Serial, Operation, Id, Length;
    ULONGLONG Offset;
    WCHAR Path[512];
} SMBFS_REQUEST;

typedef struct
{
    ULONG Serial, Id, Attributes, Error;
    ULONGLONG Size, FileId;
    WCHAR Name[256];
    UCHAR Data[4096];
} SMBFS_REPLY;
