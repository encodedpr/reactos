/*
 * PROJECT:     ReactOS
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMB2/3 operations for SMBFS
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include "remote.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/smb2-errors.h>
#include <smb2/libsmb2-raw.h>

/* One serialized connection. Slot numbers are private to a single mount. */
typedef struct
{
    struct smb2fh *File;
    struct smb2dir *Dir, *Snapshot;
    char Path[3 * sizeof(((SMBFS_REQUEST *)0)->Path) / sizeof(WCHAR)];
    ULONG Next;
} OPEN_ENTRY;

static struct smb2_context *Session;
static OPEN_ENTRY Handles[SMBFS_MAX_HANDLES];
static BOOL WriteEnabled;

int
MountShare(int argc, char **argv, BOOL *Writable)
{
    char *User, *Domain = NULL;
    BOOL Encrypt = FALSE, Write = FALSE;
    WSADATA Data;
    int Status;

    WriteEnabled = *Writable = FALSE;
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
    if (argc >= 3 && !strcmp(argv[0], "-e"))
    {
        Encrypt = TRUE;
        --argc;
        ++argv;
    }
    if (argc == 3 && !strcmp(argv[0], "--write"))
    {
        Write = TRUE;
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
    else
        WriteEnabled = *Writable = Write;
    return Status;
}

static BOOL
Release(OPEN_ENTRY *Open)
{
    BOOL Ok = !Open->File || !smb2_close(Session, Open->File);
    if (Open->Dir)
        smb2_closedir(Session, Open->Dir);
    if (Open->Snapshot)
        smb2_closedir(Session, Open->Snapshot);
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
RemoteError(ULONG Status)
{
    switch (Status)
    {
        case SMB2_STATUS_SUCCESS:
            return SMBFS_OK;
        case SMB2_STATUS_OBJECT_NAME_COLLISION:
            return SMBFS_EXISTS;
        case SMB2_STATUS_DIRECTORY_NOT_EMPTY:
            return SMBFS_NOT_EMPTY;
        case SMB2_STATUS_FILE_IS_A_DIRECTORY:
            return SMBFS_IS_DIR;
        case SMB2_STATUS_NOT_A_DIRECTORY:
            return SMBFS_NOT_DIR;
        case SMB2_STATUS_DISK_FULL:
            return SMBFS_DISK_FULL;
        case SMB2_STATUS_NO_SUCH_FILE:
        case SMB2_STATUS_OBJECT_NAME_NOT_FOUND:
        case SMB2_STATUS_OBJECT_PATH_NOT_FOUND:
            return SMBFS_MISSING;
        case SMB2_STATUS_CANNOT_DELETE:
        case SMB2_STATUS_ACCESS_DENIED:
        case SMB2_STATUS_PRIVILEGE_NOT_HELD:
            return SMBFS_DENIED;
        case SMB2_STATUS_SHARING_VIOLATION:
            return SMBFS_SHARING;
        default:
            return SMBFS_IO_ERROR;
    }
}

static ULONG
LastIoError(void)
{
    ULONG Status = smb2_get_nterror(Session);
    return Status ? RemoteError(Status) : SMBFS_IO_ERROR;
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
        Reply->Attributes = WriteEnabled && !(Info->smb2_attributes & FILE_ATTRIBUTE_READONLY)
                            ? FILE_ATTRIBUTE_NORMAL : FILE_ATTRIBUTE_READONLY;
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
    struct smb2_create_request Create = {0};
    uint32_t Action, Status;
    ULONG Index;

    if (!SharePath(Request->Path, Path, sizeof(Path)))
        return SMBFS_BAD_NAME;
    if (Request->Disposition < SMB2_FILE_OPEN || Request->Disposition > SMB2_FILE_OVERWRITE_IF ||
        (!WriteEnabled && Request->Disposition != SMB2_FILE_OPEN &&
         Request->Disposition != SMB2_FILE_OPEN_IF))
        return SMBFS_DENIED;
    for (Index = 0; Index < ARRAYSIZE(Handles); ++Index)
        if (!Handles[Index].File && !Handles[Index].Dir)
            break;
    if (Index == ARRAYSIZE(Handles))
        return SMBFS_BUSY;

    /* NT and SMB2 use the same disposition, access and sharing bits. */
    Create.name = Path;
    Create.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
    Create.create_disposition = Request->Disposition;
    Create.share_access = Request->ShareAccess;
    Create.desired_access = Request->Access | FILE_READ_ATTRIBUTES;
    if (!WriteEnabled)
    {
        /* Notepad requests OPEN_ALWAYS even for reads. Never create on a read-only mount. */
        Create.create_disposition = SMB2_FILE_OPEN;
        Create.desired_access &= FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    }
    Create.create_options = SMB2_FILE_OPEN_REPARSE_POINT |
        (Request->Options & (SMB2_FILE_DIRECTORY_FILE | SMB2_FILE_NON_DIRECTORY_FILE |
                             SMB2_FILE_WRITE_THROUGH));

    Open = &Handles[Index];
    Status = smb2_cmd_create_sync(Session, &Create, &Open->File, &Action);
    if (Status)
        return RemoteError(Status);
    if (smb2_fstat(Session, Open->File, &Info) || !Supported(&Info))
    {
        Release(Open);
        return SMBFS_IO_ERROR;
    }
    if (Info.smb2_type == SMB2_TYPE_DIRECTORY && (Create.desired_access & FILE_LIST_DIRECTORY))
    {
        /* opendir opens the path itself. Only rename and delete need the original handle. */
        if (!(Create.desired_access & DELETE) && !Release(Open))
            return SMBFS_IO_ERROR;
        Open->Dir = smb2_opendir(Session, Path);
        if (!Open->Dir)
        {
            Release(Open);
            return SMBFS_IO_ERROR;
        }
        memcpy(Open->Path, Path, strlen(Path) + 1);
    }
    Reply->Action = Action;
    Describe(Reply, Index + 1, &Info);
    return SMBFS_OK;
}

/* Compare snapshots without moving a caller's directory enumeration cursor. */
ULONG
PollDirectory(ULONG Id)
{
    OPEN_ENTRY *Open;
    struct smb2dir *Previous, *Current;
    struct smb2dirent *A, *B;
    ULONG Filter = 0;
    long Position;

    if (!Id || Id > ARRAYSIZE(Handles))
        return 0;
    Open = &Handles[Id - 1];
    if (!Open->Dir)
        return 0;
    Current = smb2_opendir(Session, Open->Path);
    if (!Current)
        return 0;
    Previous = Open->Snapshot ? Open->Snapshot : Open->Dir;
    Position = smb2_telldir(Session, Previous);
    smb2_rewinddir(Session, Previous);
    for (;;)
    {
        A = smb2_readdir(Session, Previous);
        B = smb2_readdir(Session, Current);
        if (!A && !B)
            break;
        if (!A || !B || !A->name || !B->name || A->st.smb2_type != B->st.smb2_type ||
            strcmp(A->name, B->name))
        {
            Filter |= FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME;
            break;
        }
        if (A->st.smb2_size != B->st.smb2_size)
            Filter |= FILE_NOTIFY_CHANGE_SIZE;
        if (A->st.smb2_attributes != B->st.smb2_attributes)
            Filter |= FILE_NOTIFY_CHANGE_ATTRIBUTES;
        if (A->st.smb2_mtime != B->st.smb2_mtime || A->st.smb2_mtime_nsec != B->st.smb2_mtime_nsec)
            Filter |= FILE_NOTIFY_CHANGE_LAST_WRITE;
        if (A->st.smb2_btime != B->st.smb2_btime || A->st.smb2_btime_nsec != B->st.smb2_btime_nsec)
            Filter |= FILE_NOTIFY_CHANGE_CREATION;
    }
    if (Open->Snapshot)
        smb2_closedir(Session, Previous);
    else
        smb2_seekdir(Session, Previous, Position);
    Open->Snapshot = Current;
    return Filter;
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

static ULONG
SetInfo(OPEN_ENTRY *Open, const SMBFS_REQUEST *Request)
{
    struct smb2_set_info_request Set = {0};
    struct smb2_file_disposition_info Disposition;
    struct smb2_file_rename_info Rename = {0};
    char Path[3 * ARRAYSIZE(Request->Path)];

    Set.info_type = SMB2_0_INFO_FILE;
    memcpy(Set.file_id, *smb2_get_file_id(Open->File), sizeof(Set.file_id));
    if (Request->Operation == SMBFS_RENAME)
    {
        if (!SharePath(Request->Path, Path, sizeof(Path)) || !*Path)
            return SMBFS_BAD_NAME;
        Rename.file_name = (const uint8_t *)Path;
        Set.file_info_class = SMB2_FILE_RENAME_INFORMATION;
        Set.input_data = &Rename;
    }
    else
    {
        Disposition.delete_pending = Request->Length != 0;
        Set.file_info_class = SMB2_FILE_DISPOSITION_INFORMATION;
        Set.input_data = &Disposition;
    }
    return RemoteError(smb2_cmd_set_info_sync(Session, &Set));
}

BOOL
ServeRemote(const SMBFS_REQUEST *Request, SMBFS_REPLY *Reply)
{
    OPEN_ENTRY *Open;
    int Count;

    if (Request->Operation == SMBFS_LOOKUP)
    {
        Reply->Error = Lookup(Request, Reply);
        return TRUE;
    }
    if (!Request->Id || Request->Id > ARRAYSIZE(Handles))
    {
        Reply->Error = SMBFS_IO_ERROR;
        return TRUE;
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
    else if (Open->File && Request->Length <= SMBFS_DATA_SIZE &&
             (Request->Operation == SMBFS_READ ||
              (WriteEnabled && Request->Operation == SMBFS_WRITE)))
    {
        smb2_set_error(Session, "");
        Count = smb2_transfer_batch(&Session, Open->File,
                                    Request->Operation == SMBFS_READ ? Reply->Data : NULL,
                                    Request->Operation == SMBFS_WRITE ? Request->Data : NULL,
                                    Request->Length, Request->Offset);
        if (!Session)
        {
            ZeroMemory(Handles, sizeof(Handles));
            WSACleanup();
            return FALSE;
        }
        if (Count < 0)
            Reply->Error = LastIoError();
        else
        {
            Reply->Id = Request->Id;
            Reply->Size = Count;
        }
    }
    else if (WriteEnabled && Open->File)
    {
        Reply->Id = Request->Id;
        switch (Request->Operation)
        {
            case SMBFS_FLUSH:
                smb2_set_error(Session, "");
                if (smb2_fsync(Session, Open->File))
                    Reply->Error = LastIoError();
                break;
            case SMBFS_RENAME:
            case SMBFS_DELETE:
                Reply->Error = SetInfo(Open, Request);
                break;
            default:
                Reply->Error = SMBFS_IO_ERROR;
        }
    }
    else
        Reply->Error = SMBFS_IO_ERROR;
    return TRUE;
}
