/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMB2 directory enumeration
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include "server.h"
#include <wchar.h>

static uint64_t
FileTimeValue(FILETIME Time)
{
    return ((uint64_t)Time.dwHighDateTime << 32) | Time.dwLowDateTime;
}

/* NULL starts a search. INVALID_HANDLE_VALUE keeps subsequent reads at EOF. */
static DWORD
NextEntry(SERVER_FILE *File)
{
    WIN32_FIND_DATAW *Data = &File->Data;
    WCHAR Pattern[MAX_PATH];
    DWORD Error;

    if (File->Find == INVALID_HANDLE_VALUE)
        return ERROR_NO_MORE_FILES;

    if (!File->Find)
    {
        size_t Length = wcslen(File->Path);
        DWORD Attributes = GetFileAttributesW(File->Path);

        if (Attributes == INVALID_FILE_ATTRIBUTES)
            return GetLastError();
        if (Attributes & FILE_ATTRIBUTE_REPARSE_POINT)
            return ERROR_ACCESS_DENIED;
        if (Length && File->Path[Length - 1] == L'\\')
            --Length;
        if (Length + 3 > MAX_PATH)
            return ERROR_FILENAME_EXCED_RANGE;
        memcpy(Pattern, File->Path, Length * sizeof(WCHAR));
        wcscpy(Pattern + Length, L"\\*");
        File->Find = FindFirstFileW(Pattern, Data);
        if (File->Find == INVALID_HANDLE_VALUE)
        {
            Error = GetLastError();
            if (Error == ERROR_FILE_NOT_FOUND)
                return ERROR_NO_MORE_FILES;
            File->Find = NULL;
            return Error;
        }
    }

    /* A short output buffer leaves the current name pending for retry. */
    while (!Data->cFileName[0] || (Data->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
           !wcscmp(Data->cFileName, L".") || !wcscmp(Data->cFileName, L".."))
    {
        if (!FindNextFileW(File->Find, Data))
        {
            Error = GetLastError();
            FindClose(File->Find);
            File->Find = INVALID_HANDLE_VALUE;
            return Error;
        }
    }
    return ERROR_SUCCESS;
}

int
QueryDirectory(struct smb2_server *Server, struct smb2_context *Context,
               struct smb2_query_directory_request *Request,
               struct smb2_query_directory_reply *Reply)
{
    /* The single-threaded libsmb2 dispatcher encodes the reply on callback return. */
    static struct smb2_fileidbothdirectoryinformation Entry;
    static char Name[3 * MAX_PATH];
    SERVER_FILE *File = SmbLookup(Context, Request->file_id);
    WIN32_FIND_DATAW *Data;
    DWORD Error;
    size_t Size;

    if (!File)
        return SmbError(Context, SMB2_QUERY_DIRECTORY, SMB2_STATUS_FILE_CLOSED);
    if (!File->Directory)
        return SmbError(Context, SMB2_QUERY_DIRECTORY, SMB2_STATUS_NOT_A_DIRECTORY);
    if (Request->file_information_class != SMB2_FILE_ID_FULL_DIRECTORY_INFORMATION ||
        (Request->flags & ~(SMB2_RESTART_SCANS | SMB2_REOPEN | SMB2_RETURN_SINGLE_ENTRY)) ||
        (Request->file_name_length &&
         (Request->file_name_length != sizeof(WCHAR) || !Request->name ||
          strcmp(Request->name, "*"))))
        return SmbError(Context, SMB2_QUERY_DIRECTORY, SMB2_STATUS_NOT_SUPPORTED);

    if (Request->flags & (SMB2_RESTART_SCANS | SMB2_REOPEN))
    {
        if (File->Find && File->Find != INVALID_HANDLE_VALUE)
            FindClose(File->Find);
        File->Find = NULL;
    }
    Error = NextEntry(File);
    if (Error == ERROR_NO_MORE_FILES)
        return 0; /* libsmb2 maps an empty reply to STATUS_NO_MORE_FILES. */
    if (Error == ERROR_FILENAME_EXCED_RANGE)
        return SmbError(Context, SMB2_QUERY_DIRECTORY, SMB2_STATUS_NAME_TOO_LONG);
    if (Error == ERROR_ACCESS_DENIED)
        return SmbError(Context, SMB2_QUERY_DIRECTORY, SMB2_STATUS_ACCESS_DENIED);
    if (Error)
        return SmbError(Context, SMB2_QUERY_DIRECTORY, SMB2_STATUS_IO_DEVICE_ERROR);

    Data = &File->Data;
    Size = SMB2_FILEID_FULL_DIRECTORY_INFORMATION_SIZE + wcslen(Data->cFileName) * sizeof(WCHAR);
    if (((Size + 7) & ~(size_t)7) > Request->output_buffer_length)
        return SmbError(Context, SMB2_QUERY_DIRECTORY, SMB2_STATUS_BUFFER_TOO_SMALL);
    if (!WideCharToMultiByte(CP_UTF8, 0, Data->cFileName, -1, Name, sizeof(Name), NULL, NULL))
        return SmbError(Context, SMB2_QUERY_DIRECTORY, SMB2_STATUS_OBJECT_NAME_INVALID);

    /* libsmb2 uses the ID_BOTH native record for all wire information classes. */
    Entry.name = Name;
    Entry.file_attributes = Data->dwFileAttributes;
    Entry.end_of_file = ((uint64_t)Data->nFileSizeHigh << 32) | Data->nFileSizeLow;
    Entry.allocation_size = Entry.end_of_file;
    smb2_win_to_timeval(FileTimeValue(Data->ftCreationTime), &Entry.creation_time);
    smb2_win_to_timeval(FileTimeValue(Data->ftLastAccessTime), &Entry.last_access_time);
    smb2_win_to_timeval(FileTimeValue(Data->ftLastWriteTime), &Entry.last_write_time);
    Entry.change_time = Entry.last_write_time;
    Reply->output_buffer = (uint8_t *)&Entry;
    Reply->output_buffer_length = sizeof(Entry);
    Data->cFileName[0] = 0;
    return 0;
}
