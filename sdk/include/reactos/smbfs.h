/*
 * PROJECT:     ReactOS
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMBFS redirector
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

#define IOCTL_SMBFS_MOUNT_WRITE SMBFS_IOCTL(0x804)
#define IOCTL_SMBFS_CHANGED SMBFS_IOCTL(0x805)
#define SMBFS_MAX_HANDLES 128

typedef struct
{
    ULONG Id, Filter;
} SMBFS_CHANGE;

enum
{
    SMBFS_LOOKUP, SMBFS_ENUM, SMBFS_READ, SMBFS_CLOSE,
    SMBFS_WRITE, SMBFS_FLUSH, SMBFS_RENAME, SMBFS_DELETE, SMBFS_POLL
};
enum
{
    SMBFS_OK, SMBFS_DENIED, SMBFS_IO_ERROR, SMBFS_BUSY, SMBFS_BAD_NAME, SMBFS_SHARING,
    SMBFS_EXISTS, SMBFS_NOT_EMPTY, SMBFS_NOT_DIR, SMBFS_IS_DIR, SMBFS_DISK_FULL, SMBFS_MISSING
};

/* One upcall can supply four independent single-credit SMB requests. */
#define SMBFS_DATA_SIZE (4 * 64 * 1024)

typedef struct
{
    ULONG Serial, Operation, Id, Length;
    ULONGLONG Offset;
    ULONG Access, Disposition, Options, ShareAccess;
    WCHAR Path[512];
    UCHAR Data[SMBFS_DATA_SIZE];
} SMBFS_REQUEST;

typedef struct
{
    ULONG Serial, Id, Attributes, Error, Action;
    ULONGLONG Size, FileId;
    WCHAR Name[256];
    UCHAR Data[SMBFS_DATA_SIZE];
} SMBFS_REPLY;

/* Only writes carry request data and only successful reads carry reply data. */
#define SMBFS_REQUEST_HEADER ((ULONG)FIELD_OFFSET(SMBFS_REQUEST, Data))
#define SMBFS_REPLY_HEADER   ((ULONG)FIELD_OFFSET(SMBFS_REPLY, Data))
