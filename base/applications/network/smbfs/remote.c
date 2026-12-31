/*
 * PROJECT:     ReactOS
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Read-only SMB2/3 operations for SMBFS
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include "remote.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/smb2-errors.h>

/* One serialized connection. Slot numbers are private to a single mount. */
typedef struct
{
    struct smb2fh *File;
    struct smb2dir *Dir;
    ULONG Next;
} OPEN_ENTRY;

static struct smb2_context *Session;
static OPEN_ENTRY Handles[128];

int
MountShare(int argc, char **argv)
{
    char *User, *Domain = NULL;
    BOOL Encrypt = FALSE;
    WSADATA Data;
    int Status;

    if (argc < 5 || strcmp(argv[1], "-U") || !*argv[2] || getenv("NTLM_USER_FILE"))
        return 2;
    User = argv[2];
    argc -= 3;
    argv += 3;
    if (argc >= 4 && !strcmp(argv[0], "-W") && *argv[1])
    {
        Domain = argv[1];
        argc -= 2;
        argv += 2;
    }
    if (argc == 3 && !strcmp(argv[0], "-e"))
    {
        Encrypt = TRUE;
        --argc;
        ++argv;
    }
    if (argc != 2 || !*argv[0] || !*argv[1] || strpbrk(argv[0], "\\/") ||
        strpbrk(argv[1], "\\/") || !_stricmp(argv[1], "IPC$"))
        return 2;
    if (WSAStartup(MAKEWORD(2, 2), &Data))
        return 1;
    Status = ConnectShare(&Session, argv[0], argv[1], User, Domain, SMB2_VERSION_ANY, Encrypt);
    if (Status)
        WSACleanup();
    return Status;
}

static BOOL
Release(OPEN_ENTRY *Open)
{
    BOOL Ok = !Open->File || !smb2_close(Session, Open->File);
    if (Open->Dir)
        smb2_closedir(Session, Open->Dir);
    ZeroMemory(Open, sizeof(*Open));
    return Ok;
}

BOOL
UnmountShare(void)
{
    BOOL Ok = TRUE;
    ULONG Index;

    if (!Session)
        return TRUE;
    for (Index = 0; Index < ARRAYSIZE(Handles); ++Index)
        if (!Release(&Handles[Index]))
        {
            /* Avoid a separate close timeout for every file on a lost connection. */
            Ok = FALSE;
            break;
        }
    if (Ok)
        Ok = DisconnectShare(Session);
    else
        smb2_destroy_context(Session);
    ZeroMemory(Handles, sizeof(Handles));
    Session = NULL;
    WSACleanup();
    return Ok;
}

static ULONG
RemoteError(int Status)
{
    if (Status == -ENOENT)
        return SMBFS_OK; /* Zero Id means missing. */
    /* A transport failure also returns -1, indistinguishable from -EPERM. */
    if (Status == -EACCES)
        return SMBFS_DENIED;
    switch ((ULONG)smb2_get_nterror(Session))
    {
        case SMB2_STATUS_NO_SUCH_FILE:
        case SMB2_STATUS_OBJECT_NAME_NOT_FOUND:
        case SMB2_STATUS_OBJECT_PATH_NOT_FOUND:
            return SMBFS_OK;
        case SMB2_STATUS_ACCESS_DENIED:
        case SMB2_STATUS_PRIVILEGE_NOT_HELD:
            return SMBFS_DENIED;
        case SMB2_STATUS_SHARING_VIOLATION:
            return SMBFS_SHARING;
        default:
            return SMBFS_IO_ERROR;
    }
}

static BOOL
Supported(const struct smb2_stat_64 *Info)
{
    return !(Info->smb2_attributes & SMB2_FILE_ATTRIBUTE_REPARSE_POINT) &&
           (Info->smb2_type == SMB2_TYPE_FILE || Info->smb2_type == SMB2_TYPE_DIRECTORY);
}

static void
Describe(SMBFS_REPLY *Reply, ULONG Id, const struct smb2_stat_64 *Info)
{
    Reply->Id = Id;
    Reply->FileId = Info->smb2_ino;
    if (Info->smb2_type == SMB2_TYPE_DIRECTORY)
        Reply->Attributes = FILE_ATTRIBUTE_DIRECTORY;
    else
    {
        Reply->Attributes = FILE_ATTRIBUTE_READONLY;
        Reply->Size = Info->smb2_size;
    }
}

static BOOL
ValidName(PCWSTR Name)
{
    size_t Length = wcslen(Name);
    return Length && Name[Length - 1] != L'.' && Name[Length - 1] != L' ' &&
           !wcspbrk(Name, L"\\/:*?\"<>|");
}

static BOOL
SharePath(PCWSTR Name, char *Path, int Capacity)
{
    WCHAR Part[256];
    const WCHAR *End;
    size_t Length;
    char *Slash;

    if (*Name == L'\\')
        ++Name;
    End = Name;
    while (*End)
    {
        Length = wcscspn(End, L"\\");
        if (Length >= ARRAYSIZE(Part))
            return FALSE;
        memcpy(Part, End, Length * sizeof(WCHAR));
        Part[Length] = 0;
        if (!ValidName(Part))
            return FALSE;
        End += Length;
        if (*End)
            ++End;
    }
    if (!WideCharToMultiByte(CP_UTF8, 0, Name, -1, Path, Capacity, NULL, NULL))
        return FALSE;
    for (Slash = Path; *Slash; ++Slash)
        if (*Slash == '\\')
            *Slash = '/';
    return TRUE;
}

static ULONG
Lookup(const SMBFS_REQUEST *Request, SMBFS_REPLY *Reply)
{
    char Path[3 * ARRAYSIZE(Request->Path)];
    struct smb2_stat_64 Info;
    OPEN_ENTRY *Open;
    ULONG Index;
    int Status;

    if (!SharePath(Request->Path, Path, sizeof(Path)))
        return SMBFS_BAD_NAME;
    for (Index = 0; Index < ARRAYSIZE(Handles); ++Index)
        if (!Handles[Index].File && !Handles[Index].Dir)
            break;
    if (Index == ARRAYSIZE(Handles))
        return SMBFS_BUSY;

    Open = &Handles[Index];
    smb2_set_error(Session, "");
    Status = smb2_stat(Session, Path, &Info);
    if (Status)
        return RemoteError(Status);
    if (!Supported(&Info))
        return SMBFS_DENIED;

    /* Only use an NT status from the operation that failed. */
    smb2_set_error(Session, "");
    if (Info.smb2_type == SMB2_TYPE_DIRECTORY)
    {
        Open->Dir = smb2_opendir(Session, Path);
        if (!Open->Dir)
            return RemoteError(0);
    }
    else
    {
        Open->File = smb2_open(Session, Path, _O_RDONLY);
        if (!Open->File)
            return RemoteError(0);
        Status = smb2_fstat(Session, Open->File, &Info);
        if (Status || !Supported(&Info) || Info.smb2_type != SMB2_TYPE_FILE)
        {
            Release(Open);
            return SMBFS_IO_ERROR;
        }
    }
    Describe(Reply, Index + 1, &Info);
    return SMBFS_OK;
}

static void
Enumerate(OPEN_ENTRY *Open, ULONGLONG Index, SMBFS_REPLY *Reply)
{
    struct smb2dirent *Entry;

    if (Index < Open->Next)
    {
        smb2_rewinddir(Session, Open->Dir);
        Open->Next = 0;
    }
    while ((Entry = smb2_readdir(Session, Open->Dir)) != NULL)
    {
        if (!Supported(&Entry->st) || !Entry->name ||
            !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, Entry->name, -1,
                                 Reply->Name, ARRAYSIZE(Reply->Name)) || !ValidName(Reply->Name))
            continue;
        if (Open->Next++ == Index)
        {
            Describe(Reply, Open->Next, &Entry->st);
            return;
        }
    }
}

void
ServeRemote(const SMBFS_REQUEST *Request, SMBFS_REPLY *Reply)
{
    OPEN_ENTRY *Open;
    int Count;

    if (Request->Operation == SMBFS_LOOKUP)
    {
        Reply->Error = Lookup(Request, Reply);
        return;
    }
    if (!Request->Id || Request->Id > ARRAYSIZE(Handles))
    {
        Reply->Error = SMBFS_IO_ERROR;
        return;
    }
    Open = &Handles[Request->Id - 1];
    if (Request->Operation == SMBFS_ENUM && Open->Dir)
        Enumerate(Open, Request->Offset, Reply);
    else if (Request->Operation == SMBFS_CLOSE)
    {
        Reply->Id = Request->Id;
        if (!Release(Open))
            Reply->Error = SMBFS_IO_ERROR;
    }
    else if (Request->Operation == SMBFS_READ && Open->File &&
             Request->Length <= sizeof(Reply->Data))
    {
        Count = smb2_pread(Session, Open->File, Reply->Data,
                           min(Request->Length, smb2_get_max_read_size(Session)), Request->Offset);
        if (Count < 0)
            Reply->Error = SMBFS_IO_ERROR;
        else
        {
            Reply->Id = Request->Id;
            Reply->Size = Count;
        }
    }
    else
        Reply->Error = SMBFS_IO_ERROR;
}
