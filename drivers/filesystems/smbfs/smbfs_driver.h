/*
 * PROJECT:     ReactOS
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMBFS redirector
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#pragma once
#define MINIRDR__NAME "smbfs"
#include <rx.h>
#include <smbfs.h>

typedef struct
{
    ULONG Id, Attributes, Index, Generation;
    ULONGLONG Size, FileId;
    ACCESS_MASK Access;
    BOOLEAN Writable;
} SMBFS_OPEN;

typedef struct
{
    ULONG Attributes;
    ULONGLONG Size, FileId;
    WCHAR Name[RTL_NUMBER_OF(((SMBFS_REPLY *)0)->Name)];
} SMBFS_ENTRY;

BOOLEAN SmbMounted(SMBFS_OPEN *Open);
NTSTATUS SmbEnumerate(SMBFS_OPEN *Open, ULONG Index, SMBFS_ENTRY *Entry);
NTSTATUS NTAPI SmbQueryFile(PRX_CONTEXT Context);
NTSTATUS NTAPI SmbQueryVolume(PRX_CONTEXT Context);
NTSTATUS NTAPI SmbQueryDirectory(PRX_CONTEXT Context);
