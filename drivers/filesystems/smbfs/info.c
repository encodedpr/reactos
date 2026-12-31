/*
 * PROJECT:     ReactOS
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMBFS file, volume and directory queries
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include "smbfs_driver.h"

#define TAG_SMBFS_ENTRY 'EbmS'

static BOOLEAN
SmbPrepareInfo(PRX_CONTEXT Context, LONG Size)
{
    if (Context->Info.LengthRemaining < Size)
        return FALSE;

    RtlZeroMemory(Context->Info.Buffer, Size);
    Context->Info.LengthRemaining -= Size;
    return TRUE;
}

NTSTATUS NTAPI
SmbQueryFile(PRX_CONTEXT Context)
{
    SMBFS_OPEN *Open = Context->pFobx->Context;
    PVOID Buffer = Context->Info.Buffer;

    if (!SmbMounted(Open))
        return STATUS_NETWORK_NAME_DELETED;

    switch (Context->Info.FileInformationClass)
    {
        case FileBasicInformation:
            if (!SmbPrepareInfo(Context, sizeof(FILE_BASIC_INFORMATION)))
                return STATUS_BUFFER_TOO_SMALL;
            ((PFILE_BASIC_INFORMATION)Buffer)->FileAttributes = Open->Attributes;
            break;

        case FileStandardInformation:
        {
            PFILE_STANDARD_INFORMATION Info = Buffer;

            if (!SmbPrepareInfo(Context, sizeof(*Info)))
                return STATUS_BUFFER_TOO_SMALL;
            Info->AllocationSize = Context->pFcb->Header.AllocationSize;
            Info->EndOfFile = Context->pFcb->Header.FileSize;
            Info->NumberOfLinks = 1;
            Info->DeletePending = Context->CurrentIrpSp->FileObject->DeletePending;
            Info->Directory = BooleanFlagOn(Open->Attributes, FILE_ATTRIBUTE_DIRECTORY);
            break;
        }

        case FileInternalInformation:
            if (!SmbPrepareInfo(Context, sizeof(FILE_INTERNAL_INFORMATION)))
                return STATUS_BUFFER_TOO_SMALL;
            ((PFILE_INTERNAL_INFORMATION)Buffer)->IndexNumber.QuadPart = Open->FileId;
            break;

        case FileEaInformation:
            if (!SmbPrepareInfo(Context, sizeof(FILE_EA_INFORMATION)))
                return STATUS_BUFFER_TOO_SMALL;
            break;

        case FileNetworkOpenInformation:
        {
            PFILE_NETWORK_OPEN_INFORMATION Info = Buffer;

            if (!SmbPrepareInfo(Context, sizeof(*Info)))
                return STATUS_BUFFER_TOO_SMALL;
            Info->AllocationSize = Context->pFcb->Header.AllocationSize;
            Info->EndOfFile = Context->pFcb->Header.FileSize;
            Info->FileAttributes = Open->Attributes;
            break;
        }

        case FileAttributeTagInformation:
            if (!SmbPrepareInfo(Context, sizeof(FILE_ATTRIBUTE_TAG_INFORMATION)))
                return STATUS_BUFFER_TOO_SMALL;
            ((PFILE_ATTRIBUTE_TAG_INFORMATION)Buffer)->FileAttributes = Open->Attributes;
            break;

        default:
            return STATUS_INVALID_INFO_CLASS;
    }
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI
SmbQueryVolume(PRX_CONTEXT Context)
{
    static const WCHAR Label[] = L"SMBFS";
    const ULONG LabelBytes = sizeof(Label) - sizeof(WCHAR);
    SMBFS_OPEN *Open = Context->pFobx->Context;
    PVOID Buffer = Context->Info.Buffer;

    if (!SmbMounted(Context->pFobx->Context))
        return STATUS_NETWORK_NAME_DELETED;

    switch (Context->Info.FsInformationClass)
    {
        case FileFsDeviceInformation:
        {
            PFILE_FS_DEVICE_INFORMATION Info = Buffer;

            if (!SmbPrepareInfo(Context, sizeof(*Info)))
                return STATUS_BUFFER_TOO_SMALL;
            Info->DeviceType = FILE_DEVICE_DISK;
            Info->Characteristics = FILE_REMOTE_DEVICE;
            if (!Open->Writable)
                Info->Characteristics |= FILE_READ_ONLY_DEVICE;
            break;
        }

        case FileFsVolumeInformation:
        {
            PFILE_FS_VOLUME_INFORMATION Info = Buffer;
            ULONG Size = FIELD_OFFSET(FILE_FS_VOLUME_INFORMATION, VolumeLabel) + LabelBytes;

            if (!SmbPrepareInfo(Context, Size))
                return STATUS_BUFFER_OVERFLOW;
            Info->VolumeSerialNumber = Open->Generation;
            Info->VolumeLabelLength = LabelBytes;
            RtlCopyMemory(Info->VolumeLabel, Label, LabelBytes);
            break;
        }

        case FileFsAttributeInformation:
        {
            PFILE_FS_ATTRIBUTE_INFORMATION Info = Buffer;
            ULONG Size = FIELD_OFFSET(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName) + LabelBytes;

            if (!SmbPrepareInfo(Context, Size))
                return STATUS_BUFFER_OVERFLOW;
            Info->FileSystemAttributes = FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK;
            if (!Open->Writable)
                Info->FileSystemAttributes |= FILE_READ_ONLY_VOLUME;
            Info->MaximumComponentNameLength = RTL_NUMBER_OF(((SMBFS_ENTRY *)0)->Name) - 1;
            Info->FileSystemNameLength = LabelBytes;
            RtlCopyMemory(Info->FileSystemName, Label, LabelBytes);
            break;
        }

        default:
            return STATUS_INVALID_INFO_CLASS;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS
SmbQueryEntry(PRX_CONTEXT Context, SMBFS_ENTRY *Entry)
{
    SMBFS_OPEN *Open = Context->pFobx->Context;
    FILE_INFORMATION_CLASS Class = Context->Info.FileInformationClass;
    PVOID Buffer = Context->Info.Buffer;
    UNICODE_STRING Name;
    ULONG Header, Index;
    NTSTATUS Status;

    if (!BooleanFlagOn(Open->Attributes, FILE_ATTRIBUTE_DIRECTORY))
        return STATUS_NOT_A_DIRECTORY;

    switch (Class)
    {
        case FileNamesInformation:
            Header = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName);
            break;
        case FileDirectoryInformation:
            Header = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileName);
            break;
        case FileFullDirectoryInformation:
            Header = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileName);
            break;
        case FileBothDirectoryInformation:
            Header = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileName);
            break;
        case FileIdFullDirectoryInformation:
            Header = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileName);
            break;
        case FileIdBothDirectoryInformation:
            Header = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileName);
            break;
        default:
            return STATUS_INVALID_INFO_CLASS;
    }

    if (Context->QueryDirectory.InitialQuery || Context->QueryDirectory.RestartScan)
        Open->Index = 0;

    for (Index = Open->Index; ; ++Index)
    {
        if (BooleanFlagOn(Context->Flags, RX_CONTEXT_FLAG_CANCELLED))
            return STATUS_CANCELLED;
        Status = SmbEnumerate(Open, Index, Entry);
        if (Status == STATUS_NO_MORE_FILES && Context->QueryDirectory.InitialQuery)
            return STATUS_NO_SUCH_FILE;
        if (!NT_SUCCESS(Status))
            return Status;
        /* Bound scans even if a broken worker never reports end of directory. */
        if (Index >= 65536)
            return STATUS_DATA_ERROR;

        RtlInitUnicodeString(&Name, Entry->Name);
        if (FsRtlIsNameInExpression(&Context->pFobx->UnicodeQueryTemplate, &Name, TRUE, NULL))
            break;
    }

    if (!SmbPrepareInfo(Context, Header + Name.Length))
        return STATUS_BUFFER_TOO_SMALL;

    if (Class == FileNamesInformation)
    {
        PFILE_NAMES_INFORMATION Info = Buffer;
        Info->FileIndex = Index;
        Info->FileNameLength = Name.Length;
    }
    else
    {
        /* All the directory information classes share the prefix through FileNameLength. */
        PFILE_DIRECTORY_INFORMATION Info = Buffer;
        Info->FileIndex = Index;
        Info->EndOfFile.QuadPart = Entry->Size;
        Info->AllocationSize.QuadPart = Entry->Size;
        Info->FileAttributes = Entry->Attributes;
        Info->FileNameLength = Name.Length;
        if (Class == FileIdFullDirectoryInformation)
            ((PFILE_ID_FULL_DIR_INFORMATION)Buffer)->FileId.QuadPart = Entry->FileId;
        if (Class == FileIdBothDirectoryInformation)
            ((PFILE_ID_BOTH_DIR_INFORMATION)Buffer)->FileId.QuadPart = Entry->FileId;
    }
    RtlCopyMemory((PUCHAR)Buffer + Header, Name.Buffer, Name.Length);
    Open->Index = Index + 1;
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI
SmbQueryDirectory(PRX_CONTEXT Context)
{
    SMBFS_ENTRY *Entry;
    NTSTATUS Status;

    Entry = ExAllocatePoolWithTag(PagedPool, sizeof(*Entry), TAG_SMBFS_ENTRY);
    if (!Entry)
        return STATUS_INSUFFICIENT_RESOURCES;
    Status = SmbQueryEntry(Context, Entry);
    ExFreePoolWithTag(Entry, TAG_SMBFS_ENTRY);
    return Status;
}
