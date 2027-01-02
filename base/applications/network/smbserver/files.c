/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Disk operations for one writable SMB2 share
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 */

#include "server.h"

ULONG NTAPI RtlIsDosDeviceName_U(PCWSTR Name);

static WCHAR Root[MAX_PATH];
static uint64_t NextId;

static int
DiskError(struct smb2_context *Context, uint16_t Command, DWORD Error)
{
    uint32_t Status;

    switch (Error)
    {
        case ERROR_FILE_NOT_FOUND: Status = SMB2_STATUS_OBJECT_NAME_NOT_FOUND; break;
        case ERROR_PATH_NOT_FOUND: Status = SMB2_STATUS_OBJECT_PATH_NOT_FOUND; break;
        case ERROR_FILE_EXISTS:
        case ERROR_ALREADY_EXISTS: Status = SMB2_STATUS_OBJECT_NAME_COLLISION; break;
        case ERROR_DIR_NOT_EMPTY: Status = SMB2_STATUS_DIRECTORY_NOT_EMPTY; break;
        case ERROR_SHARING_VIOLATION: Status = SMB2_STATUS_SHARING_VIOLATION; break;
        case ERROR_DISK_FULL: Status = SMB2_STATUS_DISK_FULL; break;
        case ERROR_ACCESS_DENIED: Status = SMB2_STATUS_ACCESS_DENIED; break;
        default: Status = SMB2_STATUS_IO_DEVICE_ERROR; break;
    }
    return SmbError(Context, Command, Status);
}

/* Check every component, including the administrator-supplied share root. */
static BOOL
SafePath(WCHAR *Path, BOOL NewLeaf)
{
    WCHAR *Start = Path + 3, *End;
    DWORD Attr;

    for (;;)
    {
        End = wcschr(Start, L'\\');
        if (End)
            *End = 0;
        if (!*Start || wcspbrk(Start, L"/:*?\"<>|") || RtlIsDosDeviceName_U(Start) ||
            Start[wcslen(Start) - 1] == L'.' || Start[wcslen(Start) - 1] == L' ')
            return FALSE;
        Attr = GetFileAttributesW(Path);
        if (Attr == INVALID_FILE_ATTRIBUTES)
            return !End && NewLeaf && GetLastError() == ERROR_FILE_NOT_FOUND;
        if (Attr & FILE_ATTRIBUTE_REPARSE_POINT)
            return FALSE;
        if (!End)
            return TRUE;
        if (!(Attr & FILE_ATTRIBUTE_DIRECTORY))
            return FALSE;
        *End = L'\\';
        Start = End + 1;
    }
}

BOOL
SetRoot(const char *Path)
{
    WCHAR Drive[4] = L"A:\\";
    if (!MultiByteToWideChar(CP_ACP, 0, Path, -1, Root, MAX_PATH) ||
        !iswalpha(Root[0]) || Root[1] != L':' || Root[2] != L'\\' || !Root[3])
        return FALSE;
    Drive[0] = Root[0];
    return GetDriveTypeW(Drive) == DRIVE_FIXED && SafePath(Root, FALSE) &&
           (GetFileAttributesW(Root) & FILE_ATTRIBUTE_DIRECTORY);
}

static BOOL
Resolve(WCHAR *Path, const WCHAR *Name, size_t Length, BOOL NewLeaf)
{
    size_t Prefix = wcslen(Root);

    if (Prefix + Length + 2 > MAX_PATH)
        return FALSE;
    wcscpy(Path, Root);
    if (Length)
    {
        Path[Prefix++] = L'\\';
        memcpy(Path + Prefix, Name, Length * sizeof(WCHAR));
        Path[Prefix + Length] = 0;
        if (wcslen(Path) != Prefix + Length)
            return FALSE;
    }
    return SafePath(Path, NewLeaf);
}

SERVER_FILE *
SmbLookup(struct smb2_context *Context, const uint8_t *FileId)
{
    SERVER_FILE *File = smb2_get_opaque(Context);
    static const unsigned char Related[16] =
        {255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255};

    if (!File || !File->Connected || !File->Handle)
        return NULL;
    if (memcmp(File->Id, FileId, sizeof(File->Id)) &&
        !(File->Compound && !memcmp(FileId, Related, sizeof(Related))))
        return NULL;
    File->Compound = smb2_pdu_is_compound(Context);
    return File;
}

void
ReleaseFile(SERVER_FILE *File)
{
    if (File->Find && File->Find != INVALID_HANDLE_VALUE)
        FindClose(File->Find);
    File->Find = NULL;
    if (File->Handle)
        CloseHandle(File->Handle);
    File->Handle = NULL;
}

int
OpenFileRequest(COMMAND(create))
{
    SERVER_FILE *File = smb2_get_opaque(Context);
    BOOL New = Request->create_disposition == SMB2_FILE_CREATE;
    BOOL OpenIf = Request->create_disposition == SMB2_FILE_OPEN_IF;
    BOOL Directory = !!(Request->create_options & SMB2_FILE_DIRECTORY_FILE);
    BOOL Remove = !!(Request->create_options & SMB2_FILE_DELETE_ON_CLOSE);
    BOOL Rename = !Remove && !!(Request->desired_access & SMB2_DELETE);
    WCHAR Name[MAX_PATH] = {0};
    HANDLE Handle;
    BY_HANDLE_FILE_INFORMATION Info;
    DWORD Access = GENERIC_READ, Disposition = OPEN_EXISTING;
    size_t Length = Request->name_length / 2;

    if (!File || !File->Connected)
        return SmbError(Context, SMB2_CREATE, SMB2_STATUS_ACCESS_DENIED);
    if (File->Handle)
        return SmbError(Context, SMB2_CREATE, SMB2_STATUS_TOO_MANY_OPENED_FILES);
    if ((!New && !OpenIf && Request->create_disposition != SMB2_FILE_OPEN) ||
        (OpenIf && (Directory || Remove || Rename)))
        return SmbError(Context, SMB2_CREATE, SMB2_STATUS_NOT_SUPPORTED);
    if ((Request->name_length & 1) ||
        (Length && (!Request->name || !MultiByteToWideChar(CP_UTF8, 0, Request->name, -1,
                                                           Name, MAX_PATH))) ||
        wcslen(Name) != Length || (!Length && (New || OpenIf || Remove || Rename)) ||
        (New && (Remove || Rename)) || (Remove && !(Request->desired_access & SMB2_DELETE)) ||
        !Resolve(File->Path, Name, Length, TRUE))
        return SmbError(Context, SMB2_CREATE, SMB2_STATUS_ACCESS_DENIED);

    if (New && Directory && !CreateDirectoryW(File->Path, NULL))
        return DiskError(Context, SMB2_CREATE, GetLastError());
    if (OpenIf)
    {
        Disposition = OPEN_ALWAYS;
        if (Request->desired_access &
            (SMB2_FILE_WRITE_DATA | SMB2_GENERIC_WRITE | SMB2_GENERIC_ALL))
            Access |= GENERIC_WRITE;
    }
    else if (New && !Directory)
    {
        Disposition = CREATE_NEW;
        Access |= GENERIC_WRITE;
    }
    Handle = CreateFileW(File->Path, Access, FILE_SHARE_READ | (Rename ? FILE_SHARE_DELETE : 0),
                         NULL, Disposition,
                         FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (Handle == INVALID_HANDLE_VALUE)
        return DiskError(Context, SMB2_CREATE, GetLastError());
    if (OpenIf)
        New = GetLastError() != ERROR_ALREADY_EXISTS;
    File->Handle = Handle;
    if (!GetFileInformationByHandle(Handle, &Info) ||
        (Info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
    {
        ReleaseFile(File);
        return SmbError(Context, SMB2_CREATE, SMB2_STATUS_ACCESS_DENIED);
    }
    File->Directory = !!(Info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
    if ((Directory && !File->Directory) ||
        (File->Directory && (OpenIf || (Request->create_options & SMB2_FILE_NON_DIRECTORY_FILE))) ||
        (Remove && File->Directory != !!(Request->file_attributes & SMB2_FILE_ATTRIBUTE_DIRECTORY)))
    {
        ReleaseFile(File);
        return SmbError(Context, SMB2_CREATE, File->Directory ? SMB2_STATUS_FILE_IS_A_DIRECTORY
                                                             : SMB2_STATUS_NOT_A_DIRECTORY);
    }
    File->Writable = !!(Access & GENERIC_WRITE);
    File->CanRename = Rename;
    File->Delete = Remove;
    File->Compound = smb2_pdu_is_compound(Context);
    File->Data.cFileName[0] = 0;
    ++NextId;
    memcpy(File->Id, &NextId, sizeof(NextId));
    memcpy(Reply->file_id, File->Id, sizeof(File->Id));
    Reply->create_action = New ? 2 : 1;
    Reply->file_attributes = Info.dwFileAttributes;
    Reply->end_of_file = Reply->allocation_size =
        ((uint64_t)Info.nFileSizeHigh << 32) | Info.nFileSizeLow;
    printf("%s %s\n", New ? (Directory ? "MKDIR" : "CREATE") : "OPEN",
           Length ? Request->name : ".");
    return 0;
}

int
CloseRequest(COMMAND(close))
{
    SERVER_FILE *File = SmbLookup(Context, Request->file_id);
    if (!File)
        return SmbError(Context, SMB2_CLOSE, SMB2_STATUS_FILE_CLOSED);
    ReleaseFile(File);
    if (File->Delete)
    {
        if (!(File->Directory ? RemoveDirectoryW(File->Path) : DeleteFileW(File->Path)))
            return DiskError(Context, SMB2_CLOSE, GetLastError());
        puts(File->Directory ? "RMDIR" : "DELETE");
    }
    return 0;
}

int
RenameRequest(REQUEST(set_info))
{
    SERVER_FILE *File = SmbLookup(Context, Request->file_id);
    const BYTE *Data = Request->input_data;
    DWORD Size;
    WCHAR Path[MAX_PATH];
    static const BYTE Zero[8] = {0};

    if (!File || !File->CanRename)
        return SmbError(Context, SMB2_SET_INFO, SMB2_STATUS_ACCESS_DENIED);
    if (Request->info_type != SMB2_0_INFO_FILE ||
        Request->file_info_class != SMB2_FILE_RENAME_INFORMATION ||
        !Data || Request->buffer_length < 20 || Data[0] || memcmp(Data + 8, Zero, sizeof(Zero)))
        return SmbError(Context, SMB2_SET_INFO, SMB2_STATUS_NOT_SUPPORTED);
    memcpy(&Size, Data + 16, sizeof(Size));
    if (!Size || (Size & 1) || Size > Request->buffer_length - 20 ||
        !Resolve(Path, (const WCHAR *)(Data + 20), Size / 2, TRUE))
        return SmbError(Context, SMB2_SET_INFO, SMB2_STATUS_OBJECT_NAME_INVALID);
    if (!MoveFileW(File->Path, Path))
        return DiskError(Context, SMB2_SET_INFO, GetLastError());
    wcscpy(File->Path, Path);
    puts("RENAME");
    return 0;
}

int
QueryInfo(COMMAND(query_info))
{
    static struct smb2_file_all_info Info;
    SERVER_FILE *File = SmbLookup(Context, Request->file_id);
    LARGE_INTEGER Size = {0};

    if (!File)
        return SmbError(Context, SMB2_QUERY_INFO, SMB2_STATUS_FILE_CLOSED);
    if (Request->info_type != SMB2_0_INFO_FILE ||
        Request->file_info_class != SMB2_FILE_ALL_INFORMATION)
        return SmbError(Context, SMB2_QUERY_INFO, SMB2_STATUS_NOT_SUPPORTED);
    if (!File->Directory && !GetFileSizeEx(File->Handle, &Size))
        return DiskError(Context, SMB2_QUERY_INFO, GetLastError());
    Info.basic.file_attributes = File->Directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    Info.standard.directory = File->Directory;
    Info.standard.end_of_file = Info.standard.allocation_size = Size.QuadPart;
    Info.standard.number_of_links = 1;
    Info.name = (uint8_t *)"";
    Reply->output_buffer_length = sizeof(Info);
    Reply->output_buffer = &Info;
    return 0;
}

static BOOL
Seek(SERVER_FILE *File, uint64_t Offset, DWORD Count)
{
    LARGE_INTEGER Position;

    Position.QuadPart = Offset;
    return Count && Count <= 65536 && Position.QuadPart >= 0 &&
           SetFilePointerEx(File->Handle, Position, NULL, FILE_BEGIN);
}

int
ReadRequest(COMMAND(read))
{
    SERVER_FILE *File = SmbLookup(Context, Request->file_id);
    DWORD Count;

    if (!File || File->Directory || !Seek(File, Request->offset, Request->length))
        return SmbError(Context, SMB2_READ, SMB2_STATUS_INVALID_PARAMETER);
    Reply->data = malloc(Request->length);
    if (!Reply->data)
        return SmbError(Context, SMB2_READ, SMB2_STATUS_INSUFFICIENT_RESOURCES);
    if (!ReadFile(File->Handle, Reply->data, Request->length, &Count, NULL))
    {
        DWORD Error = GetLastError();
        free(Reply->data);
        return DiskError(Context, SMB2_READ, Error);
    }
    if (!Count)
    {
        free(Reply->data);
        return SmbError(Context, SMB2_READ, SMB2_STATUS_END_OF_FILE);
    }
    Reply->data_length = Count;
    printf("READ  %lu bytes\n", Count);
    return 0;
}

int
WriteRequest(COMMAND(write))
{
    SERVER_FILE *File = SmbLookup(Context, Request->file_id);
    DWORD Count;

    if (!File || !File->Writable || !Request->buf || !Seek(File, Request->offset, Request->length))
        return SmbError(Context, SMB2_WRITE, SMB2_STATUS_ACCESS_DENIED);
    if (!WriteFile(File->Handle, Request->buf, Request->length, &Count, NULL))
        return DiskError(Context, SMB2_WRITE, GetLastError());
    Reply->count = Count;
    printf("WRITE %lu bytes\n", Count);
    return 0;
}

int
FlushRequest(REQUEST(flush))
{
    SERVER_FILE *File = SmbLookup(Context, Request->file_id);
    if (!File || !File->Writable)
        return SmbError(Context, SMB2_FLUSH, SMB2_STATUS_ACCESS_DENIED);
    if (!FlushFileBuffers(File->Handle))
        return DiskError(Context, SMB2_FLUSH, GetLastError());
    return 0;
}
