/*
 * PROJECT:     ReactOS Win32 Base API
 * LICENSE:     LGPL-2.1-or-later
 * PURPOSE:     Set file information using Win32 information classes
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 */

#include "k32_vista.h"

static
NTSTATUS
BasepRenameFileByHandle(
    _In_ HANDLE File,
    _In_reads_bytes_(Size) PFILE_RENAME_INFO Input,
    _In_ DWORD Size)
{
    const ULONG Offset = FIELD_OFFSET(FILE_RENAME_INFO, FileName);
    PFILE_RENAME_INFORMATION Rename;
    IO_STATUS_BLOCK Io;
    UNICODE_STRING Path;
    NTSTATUS Status;
    PWSTR Name;
    ULONG Length;

    if (Size < sizeof(*Input))
        return STATUS_INFO_LENGTH_MISMATCH;

    Length = Input->FileNameLength;
    if (!Length || Length > Size - Offset || Length % sizeof(WCHAR) ||
        Length > MAXUSHORT - sizeof(WCHAR))
    {
        return STATUS_INVALID_PARAMETER;
    }

    /* Relative names and alternate streams are already in native form. */
    if (Input->RootDirectory || Input->FileName[0] == L':')
        return NtSetInformationFile(File, &Io, Input, Size, FileRenameInformation);

    /* FILE_RENAME_INFO is counted. The DOS path converter needs a terminator. */
    Name = HeapAlloc(GetProcessHeap(), 0, Length + sizeof(WCHAR));
    if (!Name)
        return STATUS_NO_MEMORY;

    CopyMemory(Name, Input->FileName, Length);
    Name[Length / sizeof(WCHAR)] = UNICODE_NULL;
    if (wcslen(Name) * sizeof(WCHAR) != Length ||
        !RtlDosPathNameToNtPathName_U(Name, &Path, NULL, NULL))
    {
        HeapFree(GetProcessHeap(), 0, Name);
        return STATUS_OBJECT_NAME_INVALID;
    }
    HeapFree(GetProcessHeap(), 0, Name);

    Size = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) + Path.Length;
    Rename = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Size);
    if (!Rename)
    {
        RtlFreeUnicodeString(&Path);
        return STATUS_NO_MEMORY;
    }

    Rename->ReplaceIfExists = Input->ReplaceIfExists;
    Rename->FileNameLength = Path.Length;
    CopyMemory(Rename->FileName, Path.Buffer, Path.Length);
    RtlFreeUnicodeString(&Path);
    Status = NtSetInformationFile(File, &Io, Rename, Size, FileRenameInformation);
    HeapFree(GetProcessHeap(), 0, Rename);
    return Status;
}

BOOL
WINAPI
SetFileInformationByHandle(
    _In_ HANDLE hFile,
    _In_ FILE_INFO_BY_HANDLE_CLASS FileInformationClass,
    _In_reads_bytes_(dwBufferSize) LPVOID lpFileInformation,
    _In_ DWORD dwBufferSize)
{
    FILE_INFORMATION_CLASS Class;
    IO_STATUS_BLOCK Io;
    NTSTATUS Status;

    if (!lpFileInformation)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    switch (FileInformationClass)
    {
        case FileBasicInfo:
            Class = FileBasicInformation;
            break;
        case FileDispositionInfo:
            Class = FileDispositionInformation;
            break;
        case FileAllocationInfo:
            Class = FileAllocationInformation;
            break;
        case FileEndOfFileInfo:
            Class = FileEndOfFileInformation;
            break;
        case FileRenameInfo:
            Status = BasepRenameFileByHandle(hFile, lpFileInformation, dwBufferSize);
            goto Done;
        case FileIoPriorityHintInfo:
        {
            FILE_IO_PRIORITY_HINT_INFO *Info = lpFileInformation;

            /* The NT 5.2 I/O manager has no FileIoPriorityHintInformation. */
            if (dwBufferSize < sizeof(*Info))
                SetLastError(ERROR_BAD_LENGTH);
            else if ((ULONG)Info->PriorityHint >= MaximumIoPriorityHintType)
                SetLastError(ERROR_INVALID_PARAMETER);
            else
                SetLastError(ERROR_NOT_SUPPORTED);
            return FALSE;
        }
        default:
            SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
    }

    Status = NtSetInformationFile(hFile, &Io, lpFileInformation, dwBufferSize, Class);
Done:
    if (NT_SUCCESS(Status))
        return TRUE;

    SetLastError(RtlNtStatusToDosError(Status));
    return FALSE;
}
